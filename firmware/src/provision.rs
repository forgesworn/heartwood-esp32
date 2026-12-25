// firmware/src/provision.rs
//
// Multi-master provisioning handler.
//
// Frame 0x01 (PROVISION_ADD): [mode_u8][label_len_u8][label...][secret_32]
//   - Legacy compat: if payload is exactly 32 bytes, treat as tree-mnemonic with label "default".
// Frame 0x04 (PROVISION_REMOVE): [slot_u8]
// Frame 0x05 (PROVISION_LIST): (empty) → responds with 0x07 (PROVISION_LIST_RESPONSE)
// Frame 0x60 (DERIVE_IDENTITY): [parent_slot_u8][name utf8...] → responds with 0x61

use crate::serial::SerialPort;
use esp_idf_svc::nvs::{EspNvs, NvsDefault};
use secp256k1::Secp256k1;
use std::sync::Arc;

use heartwood_common::encoding::encode_npub;
use heartwood_common::frame::Frame;
use heartwood_common::types::{
    MasterMode, FRAME_TYPE_ACK, FRAME_TYPE_DERIVE_IDENTITY_RESPONSE, FRAME_TYPE_NACK,
    FRAME_TYPE_PROVISION_LIST_RESPONSE,
};

use crate::button::Gesture;
use crate::masters::{self, LoadedMaster};
use crate::oled::{self, Display};
use crate::protocol;
use heartwood_common::recovery_words::{
    create_mnemonic_recovery_words_for_root, decode_recovery_words, recovery_word_role,
    restore_recovery_words, RecoveryWordRole,
};
use heartwood_common::restore::{restore_root, Choice, WordEntry};

/// Handle a PROVISION_ADD frame (0x01). Returns the new `LoadedMaster` on success.
///
/// The host pushes the seed, so a physical hold gates the write (FW-M3) —
/// the same authority bar as removal: a bare USB frame must not be able to
/// fill identity slots on an unattended signer. The OLED names the label
/// being added; deny/timeout NACKs.
pub fn handle_add(
    usb: &mut SerialPort<'_>,
    frame: &Frame,
    nvs: &mut EspNvs<NvsDefault>,
    secp: &Arc<Secp256k1<secp256k1::SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) -> Option<LoadedMaster> {
    // Legacy format: exactly 32 bytes = tree-mnemonic with label "default".
    let (mode, label, secret) = if frame.payload.len() == 32 {
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&frame.payload);
        (MasterMode::TreeMnemonic, "default".to_string(), secret)
    } else if frame.payload.len() >= 2 + 32 {
        let mode_byte = frame.payload[0];
        let mode = match MasterMode::from_u8(mode_byte) {
            Some(m) => m,
            None => {
                log::warn!("Unknown provision mode byte: 0x{:02x}", mode_byte);
                protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
                return None;
            }
        };

        let label_len = frame.payload[1] as usize;
        if frame.payload.len() < 2 + label_len + 32 {
            log::warn!("Provision payload too short for label ({} bytes) + secret", label_len);
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return None;
        }

        let label = String::from_utf8_lossy(&frame.payload[2..2 + label_len]).to_string();
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&frame.payload[2 + label_len..2 + label_len + 32]);

        (mode, label, secret)
    } else {
        log::warn!(
            "Provision payload is {} bytes, expected exactly 32 or >= 34",
            frame.payload.len()
        );
        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        return None;
    };

    // Physical approval before the host-pushed seed is written. The label is
    // what the owner is admitting — show it, truncated for the small panel.
    // 30 s window, matching removal and the other USB prompts, so existing
    // host tools' response timeouts still cover the hold.
    let short_label: String = label.chars().take(18).collect();
    let prompt = format!("Add identity?\n'{short_label}'");
    let approval = crate::approval::run_approval_loop(display, buttons, 30, |d, remaining| {
        oled::show_change_approval(d, &prompt, remaining, 30);
    });
    if !matches!(approval, crate::approval::ApprovalResult::Approved) {
        log::info!("PROVISION_ADD denied or timed out on device");
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"denied");
        return None;
    }

    match store_master(nvs, secret, label, mode, secp) {
        Ok(master) => {
            let npub = encode_npub(&master.pubkey);
            log::info!("Provisioned slot {}: {} ({npub})", master.slot, master.label);
            oled::show_npub(display, None, &npub, None);
            protocol::write_frame(usb, FRAME_TYPE_ACK, &[]);
            Some(master)
        }
        Err(e) => {
            log::error!("Provision add failed: {e}");
            oled::show_error(display, "Provision failed");
            protocol::write_frame(usb, FRAME_TYPE_NACK, e.as_bytes());
            None
        }
    }
}

/// Derive the x-only pubkey from a 32-byte root secret and persist the master to
/// NVS. No display, no ACK — the caller decides what to show (the npub for an
/// import, typed recovery words for a self-generated identity). Crate-visible so
/// the relay's `derive_identity` management method stores through the same path.
///
/// At-rest encryption (FW-M5): when any slot already carries an encrypted seed
/// blob, a new plaintext secret must NOT be written next to them — but the
/// unlock secret that could wrap it is deliberately zeroized at unlock and
/// never session-held, so there is nothing safe to wrap under this session.
/// Refuse with guidance rather than silently break the encrypted-at-rest
/// contract (`pin.rs`): one plaintext slot would survive a flash dump.
pub(crate) fn store_master(
    nvs: &mut EspNvs<NvsDefault>,
    secret: [u8; 32],
    label: String,
    mode: MasterMode,
    secp: &Arc<Secp256k1<secp256k1::SignOnly>>,
) -> Result<LoadedMaster, String> {
    if masters::encryption_at_rest_active(nvs) {
        return Err(
            "at-rest encryption active: clear the PIN/vault key, add the identity, then re-enable"
                .to_string(),
        );
    }
    let keypair = secp256k1::Keypair::from_seckey_slice(secp, &secret)
        .map_err(|_| "invalid secret key".to_string())?;
    let (xonly, _) = keypair.x_only_public_key();
    let pubkey = xonly.serialize();
    let slot = masters::add_master(nvs, &secret, &label, mode, &pubkey)?;
    Ok(LoadedMaster {
        slot,
        secret,
        label,
        mode,
        derivation_version: mode.derivation_version(),
        pubkey,
        locked: false,
        operator: None,
    })
}

/// Handle a DERIVE_IDENTITY frame (0x60): [parent_slot][name utf8...].
///
/// Derives the nsec-tree child at purpose = name, index 0 from the parent
/// master's tree root — the same chain NIP-46 heartwood_derive uses (mode →
/// tree root → derive) — and stores the child as a new bunker-mode master
/// labelled with the name. The host never sees any secret: the beauty of the
/// tree is that the device already holds the root. Responds with 0x61 JSON
/// { slot, label, npub, parent_slot, purpose, existing }.
///
/// Idempotent: deriving a name that already has a master slot (same pubkey)
/// reports that slot with existing=true instead of duplicating it.
///
/// Storing a NEW child is a master-set change pushed by the host, so it is
/// gated on a physical hold (FW-M3), consistent with add and removal; the
/// idempotent re-derive lookup changes nothing and needs no approval.
pub fn handle_derive(
    usb: &mut SerialPort<'_>,
    frame: &Frame,
    nvs: &mut EspNvs<NvsDefault>,
    secp: &Arc<Secp256k1<secp256k1::SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    loaded: &[LoadedMaster],
) -> Option<LoadedMaster> {
    if frame.payload.len() < 2 {
        log::warn!("DERIVE_IDENTITY payload too short");
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"payload too short");
        return None;
    }
    let parent_slot = frame.payload[0];
    let name = match core::str::from_utf8(&frame.payload[1..]) {
        Ok(n) => n.trim(),
        Err(_) => {
            protocol::write_frame(usb, FRAME_TYPE_NACK, b"name is not valid UTF-8");
            return None;
        }
    };
    if let Err(e) = heartwood_common::validate::validate_raw_derive_purpose(name) {
        log::warn!("DERIVE_IDENTITY invalid name: {e}");
        protocol::write_frame(usb, FRAME_TYPE_NACK, e.as_bytes());
        return None;
    }

    let Some(parent) = loaded.iter().find(|m| m.slot == parent_slot) else {
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"no such parent slot");
        return None;
    };
    if parent.locked {
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"parent identity is PIN-locked");
        return None;
    }

    let (child_secret, child_pubkey) =
        match crate::nip46_handler::derive_identity(&parent.secret, parent.mode, name, 0) {
            Ok(pair) => pair,
            Err(e) => {
                log::error!("DERIVE_IDENTITY derivation failed: {e}");
                protocol::write_frame(usb, FRAME_TYPE_NACK, b"derivation failed");
                return None;
            }
        };

    let respond = |usb: &mut SerialPort<'_>, slot: u8, label: &str, npub: &str, existing: bool| {
        let json = serde_json::json!({
            "slot": slot,
            "label": label,
            "npub": npub,
            "parent_slot": parent_slot,
            "purpose": name,
            "existing": existing,
        });
        protocol::write_frame(usb, FRAME_TYPE_DERIVE_IDENTITY_RESPONSE, json.to_string().as_bytes());
    };

    // Re-deriving the same name from the same root lands on the same key —
    // report the slot it already lives in rather than burning another one.
    if let Some(existing) = loaded.iter().find(|m| m.pubkey == child_pubkey) {
        let npub = encode_npub(&existing.pubkey);
        log::info!("DERIVE_IDENTITY '{name}' already provisioned in slot {}", existing.slot);
        respond(usb, existing.slot, &existing.label, &npub, true);
        return None;
    }

    // A new master is about to be written on the host's say-so — physical
    // hold first, naming the branch being derived (FW-M3). 30 s window, as
    // for removal, so host tools' response timeouts still cover the hold.
    let short_name: String = name.chars().take(18).collect();
    let prompt = format!("Derive identity?\n'{short_name}'");
    let approval = crate::approval::run_approval_loop(display, buttons, 30, |d, remaining| {
        oled::show_change_approval(d, &prompt, remaining, 30);
    });
    if !matches!(approval, crate::approval::ApprovalResult::Approved) {
        log::info!("DERIVE_IDENTITY '{name}' denied or timed out on device");
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"denied");
        return None;
    }

    match store_master(nvs, *child_secret, name.to_string(), MasterMode::Bunker, secp) {
        Ok(master) => {
            let npub = encode_npub(&master.pubkey);
            log::info!(
                "Derived identity '{name}' from slot {parent_slot} into slot {}: {npub}",
                master.slot
            );
            oled::show_npub(display, Some(name), &npub, None);
            respond(usb, master.slot, &master.label, &npub, false);
            Some(master)
        }
        Err(e) => {
            log::error!("DERIVE_IDENTITY store failed: {e}");
            oled::show_error(display, "Derive failed");
            protocol::write_frame(usb, FRAME_TYPE_NACK, e.as_bytes());
            None
        }
    }
}

/// Handle a GENERATE_IDENTITY frame (0x57). The device generates its OWN seed
/// from stacked entropy, derives the tree root, stores it, and shows the
/// typed recovery words on its OLED for the owner to write down. The words
/// are NEVER sent to the host — only the public npub is discoverable (via
/// PROVISION_LIST). Payload is optional `[label_len][label][words?]`: empty ⇒
/// "default" label, a 12-word payload; the trailing byte selects a 12/24-word
/// payload, displayed as 19/31 typed recovery words.
pub fn handle_generate(
    usb: &mut SerialPort<'_>,
    frame: &Frame,
    nvs: &mut EspNvs<NvsDefault>,
    secp: &Arc<Secp256k1<secp256k1::SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) -> Option<LoadedMaster> {
    let (label, words) = if frame.payload.is_empty() {
        ("default".to_string(), 12u8)
    } else {
        let label_len = frame.payload[0] as usize;
        if frame.payload.len() < 1 + label_len {
            log::warn!("GENERATE_IDENTITY label length overruns payload");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return None;
        }
        // Optional trailing word count. Anything else trailing is a NACK:
        // silently ignoring unrecognised bytes is how protocol drift starts.
        let words = match frame.payload.len() - (1 + label_len) {
            0 => 12,
            1 if matches!(frame.payload[1 + label_len], 12 | 24) => {
                frame.payload[1 + label_len]
            }
            n => {
                log::warn!("GENERATE_IDENTITY bad words byte (trailing {n} byte(s))");
                protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
                return None;
            }
        };
        (
            String::from_utf8_lossy(&frame.payload[1..1 + label_len]).to_string(),
            words,
        )
    };
    let entropy_len = if words == 24 { 32 } else { 16 };

    // At-rest encryption cannot wrap a fresh seed this session (FW-M5) —
    // refuse before the owner plays the entropy game for nothing.
    if masters::encryption_at_rest_active(nvs) {
        log::warn!("GENERATE_IDENTITY refused: at-rest encryption active");
        oled::show_error(display, "Disable PIN/vault\nbefore adding");
        protocol::write_frame(
            usb,
            FRAME_TYPE_NACK,
            b"at-rest encryption active: clear the PIN/vault key, add the identity, then re-enable",
        );
        return None;
    }

    // The RNG self-test ran at boot, so its verdict is already known. Refuse
    // now, not after the owner has played the whole game for nothing (a
    // fresh install's full erase always lands here once). stacked_entropy
    // below checks again after the game.
    if !crate::entropy::rng_ok() {
        refuse_generate_rng(usb, display);
        return None;
    }

    // Offer the entropy game: the owner's button timing becomes a second,
    // independent entropy source, stacked with the hardware RNG draw so
    // neither alone can bias the key. Optional — hold skips to hardware-only.
    let game_digest = crate::entropy_game::run(display, &buttons.a);
    // The game consumed a stream of taps; drop the last latched edge so it
    // cannot replay as a phantom page once the relay loop resumes.
    crate::button::clear_press_edge();

    // Feedback while the (multi-second) entropy draw + PBKDF2 + derivation +
    // NVS write run, so the device isn't silently stuck on the previous screen.
    oled::show_generating(display);

    // Stacked entropy — 128 bits → 12 words, 256 bits → 24 words. Mixes a
    // fresh SAR-ADC draw (provisioning runs before the Wi-Fi radio is up, so
    // esp_random alone would be only pseudo-random here) with the game digest
    // when the owner played. Hard-refuses if the boot RNG self-test failed.
    let mut entropy = [0u8; 32];
    if !crate::entropy::stacked_entropy(game_digest.as_ref(), &mut entropy[..entropy_len]) {
        if let Some(mut d) = game_digest {
            d.iter_mut().for_each(|b| *b = 0);
        }
        refuse_generate_rng(usb, display);
        return None;
    }
    if let Some(mut d) = game_digest {
        d.iter_mut().for_each(|b| *b = 0);
    }

    let (phrase, root) = match heartwood_common::mnemonic::generate(&entropy[..entropy_len]) {
        Ok(pair) => pair,
        Err(e) => {
            entropy.iter_mut().for_each(|b| *b = 0);
            log::error!("on-device generate failed: {e}");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return None;
        }
    };
    entropy.iter_mut().for_each(|b| *b = 0);

    let recovery_words = match create_mnemonic_recovery_words_for_root(&phrase, false, &root) {
        Ok(words) => words,
        Err(e) => {
            let mut root = root;
            root.iter_mut().for_each(|b| *b = 0);
            log::error!("on-device recovery words encode failed: {e}");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return None;
        }
    };
    let mut root = root; // own it so we can zeroize after storing
    let result = store_master(nvs, root, label, MasterMode::TreeMnemonic, secp);
    root.iter_mut().for_each(|b| *b = 0);

    match result {
        Ok(master) => {
            let npub = encode_npub(&master.pubkey);
            log::info!("Self-generated identity slot {}: {} ({npub})", master.slot, master.label);
            // ACK carries the public npub (only the public key leaves the device)
            // so the host can address it over the relay without a separate fetch.
            // Sent now so the host advances to its "write it down" step while the
            // owner steps through the words on the device.
            protocol::write_frame(usb, FRAME_TYPE_ACK, npub.as_bytes());
            // Walk the owner through the typed words one big word at a time and block
            // the caller from redrawing (or, for a wifi device, rebooting) until
            // they confirm with a hold. The phrase only ever appears here.
            walk_recovery_phrase(display, buttons, &recovery_words);
            drop(recovery_words);
            drop(phrase); // Zeroizing: phrase bytes are wiped on drop
            Some(master)
        }
        Err(e) => {
            drop(recovery_words);
            drop(phrase); // Zeroizing: phrase bytes are wiped on drop
            log::error!("Generate-identity store failed: {e}");
            oled::show_error(display, "Generate failed");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            None
        }
    }
}

/// Refuse a GENERATE_IDENTITY because the boot RNG self-test does not allow
/// new keys: screen, log and a NACK carrying the reason.
///
/// Two very different situations share this exit. A post-wipe boot has simply
/// not earned its continuity proof yet and needs one power-cycle; saying
/// "self-test failed" there sends an owner hunting a dead board.
fn refuse_generate_rng(usb: &mut SerialPort<'_>, display: &mut Display<'_>) {
    let state = crate::entropy::rng_state();
    log::error!("on-device generate refused: {}", state.refusal());
    oled::show_error(
        display,
        match state {
            crate::entropy::RngState::NeedsSecondBoot => "Power-cycle once\nthen generate",
            _ => "RNG CHECK FAILED\nrefusing new keys",
        },
    );
    protocol::write_frame(usb, FRAME_TYPE_NACK, state.refusal().as_bytes());
}

/// Walk the owner through the freshly-generated typed recovery sequence one large word
/// at a time, advancing on a PRG tap, then gate completion behind a deliberate
/// hold on a final confirm screen.
///
/// This is the only moment the recovery sequence is ever visible, and a wifi-standalone
/// device reboots within a second of provisioning, so we must NOT return (and
/// let the caller redraw or reboot) until the owner confirms. There is no
/// timeout: an unconfirmed phrase staying on screen is the safe failure mode —
/// dismissing it early would lose the key for good. A short tap on the confirm
/// screen restarts the walkthrough so the owner can re-check; only a hold
/// (which `wait_for_press` returns once the button is released) ends it, so the
/// confirm hold can't be re-read by the post-reboot "hold PRG = USB" prompt.
fn walk_recovery_phrase(
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    phrase: &str,
) {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    let total = words.len();

    loop {
        // Say up front that the opening words repeat, before the owner reaches
        // them and draws the wrong conclusion. Skipped for a sequence that is
        // not a typed envelope, where there is no fixed prefix to explain.
        if recovery_word_role(1, total).is_some() {
            oled::show_recovery_prefix_notice(display);
            let _ = press_blocking(buttons);
        }

        // Step through every word; any press advances to the next.
        for (i, word) in words.iter().enumerate() {
            oled::show_recovery_word(display, i + 1, total, word, word_role_caption(i + 1, total));
            let _ = press_blocking(buttons);
        }

        // Confirm with the same 0–100% hold bar used for signing: a full hold
        // saves, a short tap restarts the review.
        if confirm_recovery_save(display, buttons, total) {
            oled::show_result(display, "SAVED");
            return;
        }
    }
}

/// Caption for word `index` of the walkthrough, or `""` when the sequence is
/// not a typed envelope and nothing can be said honestly about its shape.
///
/// Words 1-2 are magic and version: byte-identical on every ForgeSworn key
/// ever generated. Saying so is the whole point of the caption — an operator
/// who is not told reads the repeat as a stuck RNG.
fn word_role_caption(index: usize, total: usize) -> &'static str {
    match recovery_word_role(index, total) {
        Some(RecoveryWordRole::Format) => "SAME ON EVERY KEY",
        Some(RecoveryWordRole::Header) => "HEADER, NOT SECRET",
        Some(RecoveryWordRole::Secret) => "SECRET",
        None => "",
    }
}

/// Final save gate for the recovery walkthrough. Mirrors the signing approval:
/// a press fills a 0–100% bar over two seconds (the shared `show_hold_progress`
/// screen), completing the save; releasing early restarts the review. Waits for
/// release before returning so the confirm hold isn't re-read by the post-reboot
/// "hold PRG = USB" prompt. Returns true to save, false to show the words again.
fn confirm_recovery_save(
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    total: usize,
) -> bool {
    oled::show_recovery_done(display, total);
    hold_to_confirm(display, buttons)
}

/// Run a 0–100% hold-to-confirm over the shared `show_hold_progress` bar,
/// returning true once a full two-second hold completes (draining to release so
/// the hold can't be re-read), or false if the button is released early. The
/// caller must have already drawn the prompt screen this overlays — used by
/// both the recovery-save and restore-save confirmations.
fn hold_to_confirm(
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) -> bool {
    use esp_idf_hal::delay::FreeRtos;
    use std::time::Instant;

    const HOLD_MS: u32 = 2000;
    const POLL_MS: u32 = 20;

    let mut pressed = false;
    let mut press_start = Instant::now();
    let mut last_pct = 101u32; // force first bar draw

    loop {
        // No timeout here (an unconfirmed phrase staying up is the safe
        // failure), so the watchdog must be fed: an owner checking 31 written
        // words on this screen for a minute would otherwise reset the board.
        crate::wdt::feed();
        let low = buttons.a.is_low();
        if low && !pressed {
            pressed = true;
            press_start = Instant::now();
            last_pct = 101;
        } else if low && pressed {
            let held = press_start.elapsed().as_millis() as u32;
            if held >= HOLD_MS {
                oled::show_hold_progress(display, 100);
                // Fed too: on a restore, store_master runs after this, so a
                // watchdog reset during a long hold would lose the phrase.
                while buttons.a.is_low() {
                    crate::wdt::feed();
                    FreeRtos::delay_ms(POLL_MS);
                }
                // Press consumed here — drop the sampler's latched edge so it
                // cannot replay as a phantom page in the relay loop.
                crate::button::clear_press_edge();
                return true;
            }
            let pct = (held * 100 / HOLD_MS).min(100);
            if pct / 5 != last_pct / 5 {
                oled::show_hold_progress(display, pct);
                last_pct = pct;
            }
        } else if !low && pressed {
            crate::button::clear_press_edge();
            return false; // released before the hold completed
        }
        FreeRtos::delay_ms(POLL_MS);
    }
}

/// Two-button save confirm: **hold B** saves (returns `true`), **hold A**
/// returns to review (`false`). Taps are ignored so a stray nudge can't save
/// the wrong account. The confirm screen (the derived npub) is already drawn by
/// the caller; this only reads the deliberate choice.
fn confirm_two_button(
    button_a: &esp_idf_hal::gpio::PinDriver<'_, esp_idf_hal::gpio::Input>,
    button_b: &esp_idf_hal::gpio::PinDriver<'_, esp_idf_hal::gpio::Input>,
) -> bool {
    loop {
        match crate::button::read_two_button_gesture(button_a, button_b) {
            crate::button::TwoBtn::Select => return true, // hold B = save
            crate::button::TwoBtn::Back => return false,  // hold A = back
            _ => {} // taps ignored on the irreversible save screen
        }
    }
}

/// Block until the PRG button is pressed and released, reporting whether it was
/// a long hold (`Approve`) or a short tap (`Deny`). Re-arms on the (deliberately
/// long) timeout so it never returns on its own.
fn press_blocking(
    buttons: &crate::button::Buttons<'_>,
) -> crate::button::ButtonResult {
    loop {
        if let Some(r) = crate::button::wait_for_press(&buttons.a, std::time::Duration::from_secs(3600)) {
            return r;
        }
    }
}

/// Handle a RESTORE_IDENTITY frame (0x58). The owner re-enters existing typed
/// ForgeSworn recovery words (19/22/25/28/31) or an explicit legacy BIP-39
/// phrase (12/15/18/21/24) on the device itself via the buttons — the
/// phrase is never typed into or sent from the host (the host only triggers the
/// flow and learns the resulting public npub). The device drives an on-screen
/// one-button picker (tap = next choice, double-tap = pick, hold = go back),
/// lets the owner review and edit every word, validates the typed checksum and
/// public fingerprint, shows the derived npub to confirm the account, then
/// stores it with the embedded mode. Payload is
/// `[label_len][label][word_count?]`; an absent count keeps legacy 12-word behaviour.
pub fn handle_restore(
    usb: &mut SerialPort<'_>,
    frame: &Frame,
    nvs: &mut EspNvs<NvsDefault>,
    secp: &Arc<Secp256k1<secp256k1::SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) -> Option<LoadedMaster> {
    // Second button, present on boards that have one (the T-Display). When
    // set, word entry runs the two-button picker (A = move, B = pick, no
    // timing); single-button boards (Heltec, C6) keep the gesture picker.
    let button_b = buttons.b.as_ref();
    let (label, total) = if frame.payload.is_empty() {
        ("default".to_string(), 12usize)
    } else {
        let label_len = frame.payload[0] as usize;
        if frame.payload.len() < 1 + label_len {
            log::warn!("RESTORE_IDENTITY label length overruns payload");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return None;
        }
        let total = match frame.payload.len() - (1 + label_len) {
            0 => 12,
            1 if matches!(
                frame.payload[1 + label_len],
                12 | 15 | 18 | 19 | 21 | 22 | 24 | 25 | 28 | 31
            ) => {
                frame.payload[1 + label_len] as usize
            }
            n => {
                log::warn!("RESTORE_IDENTITY bad word-count byte (trailing {n} byte(s))");
                protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
                return None;
            }
        };
        (
            String::from_utf8_lossy(&frame.payload[1..1 + label_len]).to_string(),
            total,
        )
    };

    // At-rest encryption cannot wrap a restored seed this session (FW-M5) —
    // refuse before the owner enters the words for nothing.
    if masters::encryption_at_rest_active(nvs) {
        log::warn!("RESTORE_IDENTITY refused: at-rest encryption active");
        oled::show_error(display, "Disable PIN/vault\nbefore adding");
        protocol::write_frame(
            usb,
            FRAME_TYPE_NACK,
            b"at-rest encryption active: clear the PIN/vault key, add the identity, then re-enable",
        );
        return None;
    }

    oled::show_restore_intro(display, button_b.is_some());
    esp_idf_hal::delay::FreeRtos::delay_ms(2200);

    let mut words: Vec<&'static str> = Vec::with_capacity(total);

    // Sequential entry of every selected word. Holding "back" past the start of an empty
    // word steps to the previous one; stepping back past word 1 cancels the restore.
    while words.len() < total {
        let idx = words.len() + 1;
        match enter_one_word(display, buttons, button_b, idx, total) {
            WordResult::Accepted(w) => words.push(w),
            WordResult::Back => {
                if words.pop().is_none() {
                    return cancel_restore(usb, display);
                }
            }
        }
    }

    // Review + save loop. The owner can page through every word and re-edit any
    // one before committing; SAVE validates the checksum (a failure marks the
    // list so they can hunt the wrong word) and then confirms the derived npub.
    let mut invalid = false;
    loop {
        match review_phrase(display, buttons, button_b, &mut words, invalid) {
            ReviewOutcome::Cancel => return cancel_restore(usb, display),
            ReviewOutcome::Save => {
                let phrase = zeroize::Zeroizing::new(words.join(" "));
                let (mut root, mode) = if matches!(total, 19 | 22 | 25 | 28 | 31) {
                    if decode_recovery_words(&phrase)
                        .map(|decoded| decoded.passphrase_required)
                        .unwrap_or(false)
                    {
                        oled::show_error(display, "Passphrase\nrequired. Use\nSapwood paste");
                        esp_idf_hal::delay::FreeRtos::delay_ms(2200);
                        invalid = true;
                        continue;
                    }
                    match restore_recovery_words(&phrase, "") {
                        Ok(restored) => (*restored.secret, restored.mode),
                        Err(_) => {
                            invalid = true;
                            continue;
                        }
                    }
                } else {
                    match restore_root(&phrase) {
                        Ok(root) => (root, MasterMode::TreeMnemonic),
                        Err(_) => {
                            invalid = true;
                            continue;
                        }
                    }
                };
                invalid = false;

                let npub = match npub_from_secret(&root, secp) {
                    Some(n) => n,
                    None => {
                        root.iter_mut().for_each(|b| *b = 0);
                        log::error!("restore: derived secret rejected by secp");
                        oled::show_error(display, "Restore failed");
                        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
                        return None;
                    }
                };

                // Verify the account before committing; a "back" returns to
                // review (e.g. right checksum, wrong account). Two-button boards
                // confirm with B (A = back); single-button boards use the
                // deliberate 2-second save hold.
                oled::show_restore_confirm(display, &npub, button_b.is_some());
                let confirmed = match button_b {
                    Some(b) => confirm_two_button(&buttons.a, b),
                    None => hold_to_confirm(display, buttons),
                };
                if !confirmed {
                    root.iter_mut().for_each(|b| *b = 0);
                    continue;
                }

                let result = store_master(nvs, root, label, mode, secp);
                root.iter_mut().for_each(|b| *b = 0);
                return match result {
                    Ok(master) => {
                        log::info!("Restored identity slot {}: {} ({npub})", master.slot, master.label);
                        protocol::write_frame(usb, FRAME_TYPE_ACK, npub.as_bytes());
                        oled::show_result(display, "RESTORED");
                        Some(master)
                    }
                    Err(e) => {
                        log::error!("Restore store failed: {e}");
                        oled::show_error(display, "Restore failed");
                        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
                        None
                    }
                };
            }
        }
    }
}

/// NACK + acknowledge a cancelled restore on screen.
fn cancel_restore(usb: &mut SerialPort<'_>, display: &mut Display<'_>) -> Option<LoadedMaster> {
    log::info!("restore cancelled by operator");
    oled::show_result(display, "Cancelled");
    protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
    None
}

/// The result of entering (or editing) a single word.
enum WordResult {
    /// A BIP-39 word was accepted.
    Accepted(&'static str),
    /// Hold "back" past the first choice on an empty prefix — the caller decides
    /// what "back" means (step to the previous word, or abandon an edit keeping
    /// the old word).
    Back,
}

/// Entry of a single word. Two input styles share one draw loop:
///
/// * **Two-button** (T-Display, `button_b = Some`): the ring is the valid next
///   letters, the whole word once it resolves, and a trailing **⌫ back** item.
///   Button A moves the highlight, button B picks it. No timing — no
///   double-taps, no holds. Picking a letter extends the prefix, the word
///   accepts, ⌫ removes the last letter (or, on an empty prefix, returns
///   [`WordResult::Back`]).
/// * **One-button** (`button_b = None`): a single tap moves, a double-tap
///   picks, and a hold goes back one step (from the first choice it deletes the
///   last letter, or on an empty prefix returns [`WordResult::Back`]). Once the
///   prefix resolves to the sole word, a single tap accepts it.
fn enter_one_word(
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    button_b: Option<&esp_idf_hal::gpio::PinDriver<'_, esp_idf_hal::gpio::Input>>,
    index: usize,
    total: usize,
) -> WordResult {
    let two = button_b.is_some();
    let mut entry = WordEntry::new();
    let mut sel = 0usize;

    loop {
        let choices = entry.choices();
        let n = choices.len();
        if n == 0 || sel >= n {
            sel = 0;
        }
        // One-button only: the sole resolved word accepts on a single tap.
        let sole_word = !two && n == 1 && matches!(choices[0], Choice::Word(_));

        match choices[sel] {
            Choice::Letter(c) => {
                let mut text = entry.prefix().to_string();
                text.push(c);
                // Two-button boards lost "holdB pick" from the legend on any
                // panel too narrow to draw it, so the pick gesture is carried
                // here, where the string is short and per-state.
                let sub = if two {
                    format!("{} left   holdB=pick", entry.candidate_count())
                } else {
                    format!("{} left   2tap=pick", entry.candidate_count())
                };
                oled::show_word_entry(display, index, total, &text, oled::Highlight::Letter, &sub, false, two);
            }
            Choice::Word(w) => {
                let sub = if two {
                    "hold B = use this word"
                } else if sole_word {
                    "tap = use this word"
                } else {
                    "2tap = use this word"
                };
                oled::show_word_entry(display, index, total, w, oled::Highlight::Word, sub, sole_word, two);
            }
        }

        if let Some(b) = button_b {
            // A tap = prev, B tap = next, hold B = pick, hold A = backspace
            // (delete a letter, or on an empty prefix step to the previous word).
            match crate::button::read_two_button_gesture(&buttons.a, b) {
                crate::button::TwoBtn::Prev => sel = (sel + n - 1) % n,
                crate::button::TwoBtn::Next => sel = (sel + 1) % n,
                crate::button::TwoBtn::Select => match choices[sel] {
                    Choice::Letter(c) => {
                        entry.push(c);
                        sel = 0;
                    }
                    Choice::Word(w) => return WordResult::Accepted(w),
                },
                crate::button::TwoBtn::Back => {
                    if !entry.backspace() {
                        return WordResult::Back;
                    }
                    sel = 0;
                }
            }
            continue;
        }

        match next_gesture(buttons) {
            Gesture::Single => {
                if sole_word {
                    if let Choice::Word(w) = choices[0] {
                        return WordResult::Accepted(w);
                    }
                }
                sel = (sel + 1) % n;
            }
            Gesture::Double => match choices[sel] {
                Choice::Letter(c) => {
                    entry.push(c);
                    sel = 0;
                }
                Choice::Word(w) => return WordResult::Accepted(w),
            },
            Gesture::Long => {
                if sel > 0 {
                    sel -= 1;
                } else if !entry.backspace() {
                    return WordResult::Back;
                } else {
                    sel = 0;
                }
            }
        }
    }
}

/// What the review screen returns.
enum ReviewOutcome {
    Save,
    Cancel,
}

/// Page through the entered words (plus SAVE / CANCEL items) and act on one.
/// Two-button boards move with A and act with B; one-button boards tap to move,
/// hold to move back, and double-tap to act. Acting on a word re-enters that one
/// slot in place. `invalid` shows a banner when the phrase last failed its
/// checksum, so the owner knows a wrong word is still hiding in the list.
fn review_phrase(
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    button_b: Option<&esp_idf_hal::gpio::PinDriver<'_, esp_idf_hal::gpio::Input>>,
    words: &mut [&'static str],
    invalid: bool,
) -> ReviewOutcome {
    let two = button_b.is_some();
    let n = words.len();
    let total_items = n + 2; // words + SAVE + CANCEL
    let mut sel = 0usize;

    loop {
        if sel < n {
            oled::show_review_word(display, sel + 1, n, words[sel], invalid, two);
        } else if sel == n {
            oled::show_review_action(display, "SAVE", if two { "hold B = save" } else { "2tap = save" }, two);
        } else {
            oled::show_review_action(display, "CANCEL", if two { "hold B = discard" } else { "2tap = discard" }, two);
        }

        // `act` is set when the highlighted item should be actioned (hold B, or
        // a double-tap). Movement is handled inline.
        let act = if let Some(b) = button_b {
            // A tap = prev, B tap = next, hold B = act, hold A = jump to CANCEL.
            match crate::button::read_two_button_gesture(&buttons.a, b) {
                crate::button::TwoBtn::Prev => {
                    sel = (sel + total_items - 1) % total_items;
                    false
                }
                crate::button::TwoBtn::Next => {
                    sel = (sel + 1) % total_items;
                    false
                }
                crate::button::TwoBtn::Select => true,
                crate::button::TwoBtn::Back => {
                    sel = total_items - 1; // CANCEL
                    false
                }
            }
        } else {
            match next_gesture(buttons) {
                Gesture::Single => {
                    sel = (sel + 1) % total_items;
                    false
                }
                Gesture::Long => {
                    sel = (sel + total_items - 1) % total_items;
                    false
                }
                Gesture::Double => true,
            }
        };

        if act {
            if sel < n {
                // Re-enter this slot; a Back keeps the existing word.
                if let WordResult::Accepted(w) = enter_one_word(display, buttons, button_b, sel + 1, n) {
                    words[sel] = w;
                }
            } else if sel == n {
                return ReviewOutcome::Save;
            } else {
                return ReviewOutcome::Cancel;
            }
        }
    }
}

/// Block until one gesture is read, re-arming on the (deliberately long) idle
/// timeout so it never returns on its own. (Distinct from `press_blocking`,
/// which reports the approve/deny `ButtonResult` used by the generate walkthrough.)
fn next_gesture(
    buttons: &crate::button::Buttons<'_>,
) -> Gesture {
    loop {
        if let Some(g) = crate::button::read_gesture(&buttons.a, std::time::Duration::from_secs(3600)) {
            return g;
        }
    }
}

/// Derive the npub for a root secret without storing it, so the owner can
/// confirm the restored identity before it is persisted. Returns None only if
/// the secret is not a valid secp256k1 key (a derived BIP-32 root always is).
fn npub_from_secret(secret: &[u8; 32], secp: &Arc<Secp256k1<secp256k1::SignOnly>>) -> Option<String> {
    let keypair = secp256k1::Keypair::from_seckey_slice(secp, secret).ok()?;
    let (xonly, _) = keypair.x_only_public_key();
    Some(encode_npub(&xonly.serialize()))
}

/// Handle a PROVISION_REMOVE frame (0x04).
///
/// Physical approval is mandatory: without a backup, removal destroys the
/// identity's key for good, so a bare USB frame must never be enough. The
/// OLED shows exactly WHICH identity (slot + npub) and the owner holds PRG to
/// confirm — the same gate as signing and factory reset. Deny/timeout NACKs.
///
/// The removal is journalled across every slot-indexed authority record. The
/// caller must reboot after `true` so all in-memory caches reload from the
/// completed transaction — which is why this takes the master list
/// immutably: no in-memory fixup survives the restart, so none is done.
pub fn handle_remove(
    usb: &mut SerialPort<'_>,
    frame: &Frame,
    nvs: &mut EspNvs<NvsDefault>,
    loaded: &[LoadedMaster],
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) -> bool {
    if frame.payload.len() != 1 {
        log::warn!(
            "PROVISION_REMOVE payload is {} bytes, expected 1",
            frame.payload.len()
        );
        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        return false;
    }

    let slot = frame.payload[0];

    // The identity must exist AND be shown before any state changes. The npub
    // on screen is what the owner is approving — never a bare slot number.
    let Some(master) = loaded.iter().find(|m| m.slot == slot) else {
        log::warn!("PROVISION_REMOVE for unknown slot {slot}");
        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        return false;
    };
    let npub = encode_npub(&master.pubkey);
    // A titled card, never show_sign_request: that renderer drops its preview
    // and reads "HOLD TO SIGN", so the npub this comment promises was never
    // drawn and the hold looked like a signature.
    let detail = format!("ERASE slot {slot}\n{}...", &npub[..16]);
    let approval = crate::approval::run_approval_loop(display, buttons, 30, |d, remaining| {
        oled::show_titled_approval(d, "REMOVE IDENTITY", &detail, remaining, 30);
    });
    if !matches!(approval, crate::approval::ApprovalResult::Approved) {
        log::info!("PROVISION_REMOVE slot {slot} denied or timed out on device");
        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        return false;
    }

    match masters::remove_master(nvs, slot) {
        Ok(()) => {
            // The removed identity's seed (sealed or plaintext) and every
            // shifted copy are erased entries now; zero them before the ACK.
            // The reboot that follows runs the boot pass as well.
            crate::nvs_scrub::run("identity removal");
            // NVS slots below the removed one have shifted; the caller reboots
            // before any further signing so every in-memory, slot-indexed
            // cache reloads from the completed journal transaction.
            let msg = format!("Removed slot {slot}");
            oled::show_error(display, &msg);
            protocol::write_frame(usb, FRAME_TYPE_ACK, &[]);
            true
        }
        Err(e) => {
            log::error!("Remove master slot {slot} failed: {e}");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            if masters::removal_pending(nvs) {
                // Never resume signing against a partial transaction. Boot
                // recovery retries the persisted journal before state loads.
                oled::show_error(display, "REMOVE FAILED\nRebooting...");
                esp_idf_hal::delay::FreeRtos::delay_ms(400);
                unsafe { esp_idf_svc::sys::esp_restart() }
            }
            false
        }
    }
}

/// Handle a PROVISION_LIST frame (0x05). Responds with frame 0x07 containing
/// a JSON array of `{slot, label, mode, npub, apps}` objects.
pub fn handle_list(
    usb: &mut SerialPort<'_>,
    loaded: &[LoadedMaster],
    personas: &[crate::personas::LoadedPersona],
    // None in the PIN-locked boot loop, where the policy engine is not built
    // yet — the row then simply omits the count.
    policy_engine: Option<&crate::policy::PolicyEngine>,
) {
    let mut infos: Vec<serde_json::Value> = loaded
        .iter()
        .map(|m| {
            let mut row = serde_json::json!({
                "slot": m.slot,
                "label": m.label,
                "mode": m.mode as u8,
                "derivation_version": m.derivation_version,
                "npub": encode_npub(&m.pubkey),
                // True while the seed is still encrypted at rest (pre-unlock).
                // Hosts use this to show the "awaiting unlock" state.
                "locked": m.locked,
            });
            // Per-identity app count, so managers can show a true total
            // instead of only the selected identity's table.
            if let Some(pe) = policy_engine {
                row["apps"] = pe.list_slots(m.slot).len().into();
            }
            row
        })
        .collect();

    // Derived personas are each addressable by their own bunker URI. The bridge
    // subscribes to every npub reported here, so listing them makes persona
    // connections reachable (and they survive reboot via the NVS registry).
    for p in personas {
        infos.push(serde_json::json!({
            "slot": p.master_slot,
            "label": p.name.clone().unwrap_or_else(|| p.purpose.clone()),
            "npub": encode_npub(&p.pubkey),
            "persona": true,
        }));
    }

    let json = serde_json::to_string(&infos).unwrap_or_else(|_| "[]".to_string());
    protocol::write_frame(usb, FRAME_TYPE_PROVISION_LIST_RESPONSE, json.as_bytes());
}

/// Handle a FACTORY_RESET frame (0x24).
///
/// Erases the flash-time `config` partition and the complete NVS partition,
/// then reboots the device. Requires physical button approval (2-second hold)
/// — this is irreversible.
pub fn handle_factory_reset(
    usb: &mut SerialPort<'_>,
    _nvs: &mut EspNvs<NvsDefault>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) {
    let result = crate::approval::run_approval_loop(
        display,
        buttons,
        30,
        |d, remaining| {
            // Never show_sign_request: it drops its preview, so this card read
            // "HOLD TO SIGN / Factory / Profile / kind 0" and never said ERASE
            // (the 2026-08-19 wipe card in main.rs made the same mistake).
            crate::oled::show_titled_approval(d, "FACTORY RESET", "ERASE ALL KEYS\nnotes and pairings too", remaining, 30);
        },
    );

    match result {
        crate::approval::ApprovalResult::Approved => {
            log::warn!("Factory reset approved — erasing all persistent state");
            crate::oled::show_error(display, "Erasing...");
            erase_all_and_reboot(usb, display);
        }
        crate::approval::ApprovalResult::Denied => {
            log::info!("Factory reset denied");
            crate::oled::show_result(display, "Reset cancelled");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        }
        crate::approval::ApprovalResult::TimedOut => {
            log::info!("Factory reset timed out");
            crate::oled::show_result(display, "Timed out");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        }
    }
}

/// Once a destructive erase begins, never return to a signing loop with
/// partially-erased state. A transient flash failure is reported with NACK and
/// retried in-place; a permanent failure remains fail-closed for USB recovery.
fn erase_all_and_reboot(usb: &mut SerialPort<'_>, display: &mut Display<'_>) -> ! {
    let mut failure_reported = false;
    loop {
        crate::wdt::feed();
        match crate::persistent_wipe::erase_all() {
            Ok(()) => {
                crate::oled::show_error(display, "Reset complete\nRebooting...");
                protocol::write_frame(usb, FRAME_TYPE_ACK, &[]);
                esp_idf_hal::delay::FreeRtos::delay_ms(1000);
                unsafe { esp_idf_svc::sys::esp_restart() }
            }
            Err(e) => {
                log::error!("Factory reset erase failed: {e}");
                crate::oled::show_error(display, "ERASE FAILED\nRetrying...");
                if !failure_reported {
                    protocol::write_frame(usb, FRAME_TYPE_NACK, b"erase_failed");
                    failure_reported = true;
                }
                esp_idf_hal::delay::FreeRtos::delay_ms(2000);
            }
        }
    }
}
