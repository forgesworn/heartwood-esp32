// firmware/src/transport.rs
//
// On-device NIP-44 transport encryption/decryption with inline envelope signing.
//
// Decrypts inbound 0x10 frames, routes to the NIP-46 handler, then
// re-encrypts the response, builds a signed kind:24133 envelope event,
// and returns it as a 0x35 frame. The daemon publishes the event as-is,
// eliminating the SIGN_ENVELOPE round-trip that previously caused silent
// ESP32 reboots on large sign_event responses (~7KB exceeding the 4KB
// USB-Serial-JTAG buffers).

use crate::serial::SerialPort;
use esp_idf_svc::nvs::{EspNvs, NvsDefault};
use secp256k1::{Secp256k1, SignOnly};
use std::sync::Arc;

use heartwood_common::frame::Frame;
use heartwood_common::hex::hex_encode;
use heartwood_common::nip44;
use heartwood_common::nip46::{self, SignedEvent, UnsignedEvent};
use heartwood_common::request_cost;
use heartwood_common::types::{
    FRAME_TYPE_NACK, FRAME_TYPE_SIGN_ENVELOPE_RESPONSE, MasterMode,
};
use zeroize::Zeroizing;

use crate::masters::LoadedMaster;
use crate::oled::Display;
use crate::policy::PolicyEngine;
use crate::protocol;

/// Persist cache identities not yet in the registry (the shared post-request
/// hook of every NIP-46 transport: plaintext USB, encrypted USB, relay). The
/// handler pre-checks capacity, so a failure here is unexpected and logged
/// rather than silently skipped — a persona the client was told exists must
/// not quietly evaporate at reboot.
pub fn persist_fresh_identities(
    nvs: &mut EspNvs<NvsDefault>,
    identity_caches: &[crate::identity_cache::IdentityCache],
    personas: &mut Vec<crate::personas::LoadedPersona>,
    owning_slot: u8,
) {
    let Some(cache) = identity_caches.iter().find(|c| c.master_slot == owning_slot) else {
        return;
    };
    let fresh: Vec<(String, u32, Option<String>, [u8; 32])> = cache
        .identities
        .iter()
        .filter(|id| !crate::personas::contains_pubkey(personas, &id.public_key))
        .map(|id| (id.purpose.clone(), id.index, id.persona_name.clone(), id.public_key))
        .collect();
    for (purpose, index, name, pubkey) in fresh {
        match crate::personas::add(
            nvs,
            owning_slot,
            &purpose,
            index,
            name.as_deref(),
            &pubkey,
            crate::personas::AvatarRoom::Drop,
        ) {
            Ok(()) => personas.push(crate::personas::LoadedPersona {
                master_slot: owning_slot,
                purpose,
                index,
                name,
                pubkey,
            }),
            Err(e) => log::error!("failed to persist derived persona {purpose}: {e}"),
        }
    }
}

/// Handle an encrypted NIP-46 request frame (0x10).
///
/// Payload layout: [master_pubkey_32][client_pubkey_32][created_at_u64_be_8][ciphertext_b64...]
///
/// `bundle_only`: see the parameter.
///
/// Decrypts the NIP-44 ciphertext using the target master's secret,
/// dispatches to the NIP-46 handler, re-encrypts the response, then
/// builds and signs a kind:24133 envelope event inline. The signed
/// event JSON is returned as a 0x35 (SIGN_ENVELOPE_RESPONSE) frame.
/// The daemon publishes it directly — no SIGN_ENVELOPE round-trip.
pub fn handle_encrypted_request(
    usb: &mut SerialPort<'_>,
    frame: &Frame,
    masters: &[LoadedMaster],
    personas: &mut Vec<crate::personas::LoadedPersona>,
    secp: &Arc<Secp256k1<SignOnly>>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    policy_engine: &mut PolicyEngine,
    identity_caches: &mut Vec<crate::identity_cache::IdentityCache>,
    nvs: &mut EspNvs<NvsDefault>,
    // WiFi loop only: the screen is busy with a relay card, and that card
    // is FULL ACCESS. Only a `heartwood_approve_bundle` is dispatched (it is
    // refused before any card of its own, and closes the relay card); any
    // other request gets "approval on screen", as it did before the decrypt.
    bundle_only: bool,
    // WiFi loop only: whether a request (client hex, addressed identity,
    // request) is a copy of the bundle a waiting relay FULL ACCESS card
    // holds, or of the bundle whose card closed inside the last minute
    // (review round 3, S2). The USB-bridged loop has no relay cards and
    // passes a check that never matches.
    is_waiting_copy: &dyn Fn(&str, &[u8; 32], &nip46::Nip46Request) -> bool,
    // WiFi loop only: site links are answered on the relay, so a cable copy
    // of one is NACKed (`site_link::cable_nacks`).
    relay_loop: bool,
) {
    if frame.payload.len() < 73 {
        log::warn!("Encrypted request too short ({} bytes)", frame.payload.len());
        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        return;
    }

    let master_pubkey: [u8; 32] = frame.payload[..32].try_into().unwrap();
    let client_pubkey: [u8; 32] = frame.payload[32..64].try_into().unwrap();
    let created_at = u64::from_be_bytes(frame.payload[64..72].try_into().unwrap());
    let ciphertext_bytes = &frame.payload[72..];

    // Resolve the target pubkey to the identity it addresses: a provisioned
    // master, or a derived persona of one. Each identity's own key does both the
    // NIP-44 transport and the envelope signing, so one connection == one
    // identity (mirrors the software sidecar's #p routing). A persona's signing
    // key is re-derived from its owning master; a master uses its secret directly.
    let (signing_secret, owning_slot, owning_label, owning_mode, is_persona): (
        Zeroizing<[u8; 32]>,
        u8,
        String,
        MasterMode,
        bool,
    ) = if let Some(idx) = crate::masters::find_by_pubkey(masters, &master_pubkey) {
        let m = &masters[idx];
        (Zeroizing::new(m.secret), m.slot, m.label.clone(), m.mode, false)
    } else if let Some(pidx) = crate::personas::find_by_pubkey(personas, &master_pubkey) {
        let p = &personas[pidx];
        let owning = match masters.iter().find(|m| m.slot == p.master_slot) {
            Some(m) => m,
            None => {
                log::warn!("Persona's owning master slot {} not loaded", p.master_slot);
                protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
                return;
            }
        };
        match crate::nip46_handler::derive_identity(&owning.secret, owning.mode, &p.purpose, p.index)
        {
            // Cards name the identity served, not its owning master.
            Ok((secret, _pubkey)) => (
                secret,
                owning.slot,
                crate::nip46_handler::identity_label_for(personas, "", &p.pubkey, None),
                owning.mode,
                true,
            ),
            Err(e) => {
                log::error!("Persona key derivation failed: {e}");
                protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
                return;
            }
        }
    } else {
        log::warn!("Encrypted request for unknown identity");
        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        return;
    };

    // Derive conversation key.
    let conversation_key = match nip44::get_conversation_key(&signing_secret, &client_pubkey) {
        Ok(ck) => ck,
        Err(e) => {
            log::error!("Conversation key derivation failed: {e}");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return;
        }
    };

    // Ciphertext is base64-encoded NIP-44.
    let ciphertext_b64 = match std::str::from_utf8(ciphertext_bytes) {
        Ok(s) => s,
        Err(_) => {
            log::error!("Ciphertext is not valid UTF-8");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return;
        }
    };

    // The request's id is inside the ciphertext, so a payload there is no
    // memory to decrypt can only be NACKed.
    if !crate::relay::heap_now().fits(request_cost::decrypt_cost(ciphertext_b64.len())) {
        log::warn!("No memory to decrypt a {} B request", ciphertext_b64.len());
        protocol::write_frame(usb, FRAME_TYPE_NACK, request_cost::LOW_MEMORY_ERROR.as_bytes());
        return;
    }

    let plaintext_json = match nip44::decrypt(&conversation_key, ciphertext_b64) {
        Ok(pt) => pt,
        Err(e) => {
            log::error!("NIP-44 decrypt failed: {e}");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return;
        }
    };

    log::info!("Decrypted NIP-46 request ({} bytes)", plaintext_json.len());

    // Bound the request BEFORE serde_json sees it, exactly as the relay does.
    //
    // This path had no bound at all, and it runs the same parse: unescaping the
    // event NIP-46 carries as a string grows a Vec by doubling, so an oversize
    // request asks for twice the content in one contiguous block and Rust's
    // alloc-error path aborts the chip. A reboot, not a refusal. The guard in
    // handle_parsed_request cannot help, because parsing is what dies.
    //
    // Reachable over the network wherever a bridge is running, so it is not
    // merely a local-cable concern.
    let request_budget = nip46::request_ceiling(
        &plaintext_json,
        crate::board::MAX_SIGN_BYTES,
        crate::board::MAX_SIGN_BYTES_OBJECT,
    ) + heartwood_common::types::SIGN_RESPONSE_OVERHEAD;
    // The same two limits as the relay's: the byte ceiling, then what the
    // request would take of the heap as it is now.
    if let Err(refusal) =
        request_cost::admit_request(&plaintext_json, request_budget, crate::relay::heap_now())
    {
        log::warn!(
            "NIP-46 request of {} bytes refused ({refusal:?}; byte budget {request_budget})",
            plaintext_json.len(),
        );
        // Answered on the request's own id, as an unreadable request is
        // below, and NACKed where that one is. Beside the relay loop a
        // low-memory one is NACKed too (`Refusal::cable_nacks`).
        match request_cost::refusal_response(&plaintext_json, refusal) {
            Some(response) if !bundle_only && !refusal.cable_nacks(relay_loop) => {
                drop(plaintext_json);
                send_encrypted_reply(
                    usb,
                    secp,
                    &signing_secret,
                    &conversation_key,
                    hex_encode(&client_pubkey),
                    created_at,
                    response,
                );
            }
            _ => protocol::write_frame(usb, FRAME_TYPE_NACK, refusal.message().as_bytes()),
        }
        return;
    }

    let request = match nip46::parse_request(plaintext_json.as_bytes()) {
        Ok(request) => request,
        Err(e) => {
            log::warn!("Failed to parse decrypted NIP-46 request: {e}");
            // Answer the request's own id through the normal encrypted reply,
            // so the client can match the refusal instead of waiting out its
            // timeout. Nothing has touched session or slot state yet. Without
            // a usable id there is nothing to correlate, so it is NACKed; and
            // while a relay card holds the screen (`bundle_only`) only the
            // bundle is answered, so it is NACKed then too.
            match nip46::recover_request_id(plaintext_json.as_bytes()) {
                Some(id) if !bundle_only => {
                    let response = nip46::build_invalid_request_response(id, -3);
                    drop(plaintext_json);
                    send_encrypted_reply(
                        usb,
                        secp,
                        &signing_secret,
                        &conversation_key,
                        hex_encode(&client_pubkey),
                        created_at,
                        response,
                    );
                }
                _ => protocol::write_frame(usb, FRAME_TYPE_NACK, &[]),
            }
            return;
        }
    };
    drop(plaintext_json);

    if bundle_only && request.method != heartwood_common::owner_pairing::BUNDLE_METHOD {
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"approval on screen");
        return;
    }

    // A copy of the bundle a relay FULL ACCESS card already holds (the
    // owner's own bundle, bridged over the cable as well as heard on the
    // relay) is not a second bundle and must not close that card (review
    // round 3, S2); a late copy of the bundle whose card just closed must
    // not be answered `shown recently`. It is NACKed before dispatch, so the one-card rule never
    // sees it. A NACK and not silence: heartwoodd waits up to 60 s for a
    // reply and then shuts its serial session down, and it logs a NACK and
    // publishes nothing, so the phone hears only the card's real outcome
    // for this request id. A NIP-46 error here would be signed and
    // published as that outcome.
    // A site-link request over the cable in the WiFi loop is heartwoodd
    // bridging the request the board also hears on the relay, where its
    // card is raised. Answered here, its `RelayOnly` refusal would be
    // published and could reach the phone before the relay card is held; a
    // NACK publishes nothing. It is empty and unlogged, as a request that
    // fails to decrypt (or to parse, with no id to answer) is NACKed, so
    // neither heartwoodd's log (it
    // reads an empty NACK as `request denied`) nor the device's says which
    // client used a site-link method. The USB-bridged loop dispatches it,
    // and answers `RelayOnly`.
    if heartwood_common::site_link::cable_nacks(&request.method, relay_loop) {
        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        return;
    }

    if is_waiting_copy(&hex_encode(&client_pubkey), &master_pubkey, &request) {
        log::info!("heartwood_approve_bundle {} over the cable is a copy of the bundle on its card; NACK", request.id);
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"bundle already on screen");
        return;
    }

    // A persona connection must operate as the persona for every inner method,
    // so clear any session active-identity (set by a legacy heartwood_switch)
    // that would otherwise double-derive on top of the persona secret. Only
    // once the frame has decrypted as this client's (only the holder of its
    // key can make that ciphertext) and is going to be dispatched: any host
    // on the cable can name any client key in the header, and must not reach
    // another client's session state with garbage, under a card or not.
    if is_persona {
        if let Some(session) = policy_engine.get_or_create_session(client_pubkey, owning_slot) {
            session.active_identity = None;
        }
    }

    // Running out of memory later on is no more an answer to publish than it
    // was at admission.
    let nack_low_memory = request_cost::Refusal::LowMemory.cable_nacks(relay_loop);

    let client_pubkey_hex = hex_encode(&client_pubkey);
    let request_id = request.id.clone();
    let slot_snapshot = {
        let method = nip46::Nip46Method::from_str(&request.method);
        let event_kind = if matches!(method, nip46::Nip46Method::SignEvent) {
            nip46::unsigned_event_kind(&request.params)
        } else {
            None
        };
        let login = matches!(method, nip46::Nip46Method::SignEvent)
            && nip46::unsigned_event_is_login_challenge(&request.params);
        let tier = policy_engine.check_for_event(owning_slot, &client_pubkey_hex, &method, event_kind, login);
        let owner_pairing = policy_engine
            .find_slot_by_pubkey(owning_slot, &client_pubkey_hex)
            .is_some_and(heartwood_common::owner_pairing::is_owner_pairing);
        if crate::nip46_handler::request_may_mutate_slot_state(&request, tier, owner_pairing) {
            let Some(snap) = policy_engine.try_snapshot_slot_state(owning_slot) else {
                if nack_low_memory {
                    protocol::write_frame(usb, FRAME_TYPE_NACK, b"device low on memory; retry shortly");
                    return;
                }
                let err_json = nip46::build_error_response(
                    &request_id,
                    -4,
                    "device low on memory; retry shortly",
                )
                .unwrap_or_default();
                send_encrypted_reply(
                    usb,
                    secp,
                    &signing_secret,
                    &conversation_key,
                    client_pubkey_hex,
                    created_at,
                    err_json,
                );
                return;
            };
            Some(snap)
        } else {
            None
        }
    };

    // Breadcrumb the in-flight request so a crash while handling it is
    // attributable on the next boot (see crash_crumb). Cleared after publish.
    {
        let mut crumb = format!("usb {}", request.method);
        if matches!(
            nip46::Nip46Method::from_str(&request.method),
            nip46::Nip46Method::SignEvent
        ) {
            if let Some(kind) = nip46::unsigned_event_kind(&request.params) {
                crumb.push_str(&format!(" kind {kind}"));
            }
        }
        crate::crash_crumb::set(&crumb);
    }

    // Dispatch to the handler — always returns a JSON response string.
    let mut response_json = crate::nip46_handler::handle_parsed_request(
        request,
        &signing_secret,
        &owning_label,
        owning_mode,
        owning_slot,
        secp,
        display,
        buttons,
        policy_engine,
        identity_caches,
        Some(&client_pubkey),
        nvs,
        personas,
    );

    // A connect response or first-sign success must never advertise authority
    // that exists only in RAM. Roll the whole master slot table back and return
    // an encrypted error when its NVS write fails.
    if !policy_engine.persist_slots(nvs, owning_slot) {
        if let Some(snapshot) = slot_snapshot {
            let rollback_durable =
                policy_engine.restore_slot_state_durably(nvs, snapshot);
            let error = if rollback_durable {
                log::error!(
                    "Slot authority for NIP-46 request {request_id} was not durable; prior authority restored durably"
                );
                "client policy could not be saved; request was not applied"
            } else {
                log::error!(
                    "FATAL: slot authority for NIP-46 request {request_id} was not durable and prior authority could not be restored durably"
                );
                "fatal storage error: prior client policy could not be restored; take the device offline for USB recovery"
            };
            response_json = nip46::build_error_response(
                &request_id,
                -4,
                error,
            )
            .unwrap_or_default();
        }
    }

    // Persist any identities derived during this request (e.g. via
    // heartwood_derive_persona) to the persona registry, so they survive reboot
    // and become addressable by their own bunker URI. The bridge picks them up
    // on its next discovery.
    persist_fresh_identities(nvs, identity_caches, personas, owning_slot);

    // Heap guard: a large response (e.g. a big nip44_decrypt plaintext) would
    // need several transient buffers a few times its size to re-encrypt and
    // frame — enough to abort the allocator on a fragmented no-PSRAM heap.
    // Substitute a small error rather than crash. See relay::response_transportable.
    let transportable = crate::relay::response_transportable(response_json.len());
    if nack_low_memory
        && (!transportable
            || nip46::response_error(&response_json).as_deref() == Some(crate::nip46_handler::REPLY_TOO_LARGE))
    {
        log::warn!("No memory to answer {request_id} over the cable; NACK");
        protocol::write_frame(usb, FRAME_TYPE_NACK, crate::nip46_handler::REPLY_TOO_LARGE.as_bytes());
        crate::crash_crumb::clear();
        return;
    }
    if !transportable {
        log::warn!(
            "response ({} B) too large for free heap; returning error instead of risking a crash",
            response_json.len()
        );
        response_json = nip46::build_error_response(
            &request_id,
            -4,
            "response too large for this signer's memory; the request was not completed",
        )
        .unwrap_or_default();
    }

    send_encrypted_reply(
        usb,
        secp,
        &signing_secret,
        &conversation_key,
        client_pubkey_hex,
        created_at,
        response_json,
    );

    // Handled without a crash — retire the breadcrumb.
    crate::crash_crumb::clear();
}

/// Re-encrypt `response_json` to the client, then build and sign the
/// kind:24133 envelope as the addressed identity and send it as a 0x35
/// frame for the daemon to publish. A NACK if any step fails.
fn send_encrypted_reply(
    usb: &mut SerialPort<'_>,
    secp: &Arc<Secp256k1<SignOnly>>,
    signing_secret: &[u8; 32],
    conversation_key: &[u8; 32],
    client_pubkey_hex: String,
    created_at: u64,
    response_json: String,
) {
    // Re-encrypt the response, then build and sign the kind:24133 envelope
    // event inline. This eliminates the SIGN_ENVELOPE round-trip that
    // previously required the daemon to send the ~7KB ciphertext back to the
    // device for signing — a pattern that caused silent ESP32 reboots.
    let nonce = random_nonce_32();
    match nip44::encrypt_owned(conversation_key, response_json, &nonce) {
        Ok(ciphertext_b64) => {
            // Derive the author pubkey from the master secret (never trust
            // the lookup pubkey from the frame for the event's pubkey field).
            let keypair = match secp256k1::Keypair::from_seckey_slice(secp, &signing_secret[..]) {
                Ok(kp) => kp,
                Err(_) => {
                    log::error!("Inline envelope: invalid master secret");
                    protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
                    return;
                }
            };
            let (xonly, _) = keypair.x_only_public_key();
            let author_pubkey_hex = hex_encode(&xonly.serialize());
            let unsigned = UnsignedEvent {
                pubkey: author_pubkey_hex,
                created_at,
                kind: NIP46_ENVELOPE_KIND,
                tags: vec![vec!["p".to_string(), client_pubkey_hex]],
                content: ciphertext_b64,
            };

            let event_id_bytes = nip46::compute_event_id(&unsigned);
            let sig_bytes = match crate::sign::sign_hash(secp, signing_secret, &event_id_bytes) {
                Ok(sig) => sig,
                Err(e) => {
                    log::error!("Inline envelope: sign failed: {e}");
                    protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
                    return;
                }
            };

            let signed = SignedEvent {
                id: hex_encode(&event_id_bytes),
                pubkey: unsigned.pubkey,
                created_at: unsigned.created_at,
                kind: unsigned.kind,
                tags: unsigned.tags,
                content: unsigned.content,
                sig: hex_encode(&sig_bytes),
            };

            match protocol::write_json_frame(
                usb,
                FRAME_TYPE_SIGN_ENVELOPE_RESPONSE,
                &signed,
            ) {
                Ok(event_len) => {
                    log::info!("Inline envelope: signed {event_len} byte event");
                }
                Err(e) => {
                    log::error!("Inline envelope: JSON serialise failed: {e}");
                    protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
                }
            }
        }
        Err(e) => {
            log::error!("NIP-44 encrypt response failed: {e}");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        }
    }
}

/// Fill a 32-byte buffer with cryptographically random bytes. Used as the
/// NIP-44 per-message nonce — routed through `fill_random` so the radio-off
/// USB tier still gets a true entropy source.
fn random_nonce_32() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    crate::fill_random(&mut nonce);
    nonce
}

/// Kind number for NIP-46 envelope events. Hardcoded here (not read from
/// the frame) so the host cannot coerce the device into signing a kind other
/// than an NIP-46 envelope via this frame type. Arbitrary event signing
/// still goes through the NIP-46 sign_event path with button approval.
const NIP46_ENVELOPE_KIND: u64 = 24133;

/// Handle a SIGN_ENVELOPE frame (0x34).
///
/// Builds a NIP-46 kind:24133 envelope event on-device, signs it with the
/// matching master's secret, and returns the fully serialised signed event.
/// The host provides the target master pubkey as a lookup hint, the client
/// pubkey to p-tag, the `created_at` timestamp, and the NIP-44 ciphertext
/// that should go in the event content.
///
/// Security notes:
/// - The host provides ONLY the lookup key, the p-tag target, the timestamp,
///   and the content ciphertext. The device builds the rest of the event
///   structure itself: kind is hardcoded to 24133, the author pubkey is
///   recomputed from the master's actual secret (not taken from the frame),
///   and tags contain exactly one `p` tag with the client pubkey. A malicious
///   bridge cannot ask the device to sign an arbitrary event via this path.
/// - No button approval is required. NIP-46 envelope events are signed many
///   times per user operation (once per response) and button-gating each
///   would make the user experience unusable. Security for user-visible
///   event signing remains with the NIP-46 sign_event method, which IS
///   button-gated and operates on the inner NIP-46 `sign_event` request.
/// - The frame is accepted only when `bridge_authenticated` is true (the
///   caller in main.rs enforces this, same as ENCRYPTED_REQUEST).
///
/// Payload layout:
///   [master_pubkey_32][client_pubkey_32][created_at_u64_be_8][ciphertext_bytes...]
///
/// The ciphertext is copied into the event content as a UTF-8 string (it is
/// base64-encoded NIP-44 v2 payload emitted by `handle_encrypted_request`'s
/// re-encryption step or an equivalent bridge-side encryption, so it is
/// already ASCII).
pub fn handle_sign_envelope(
    usb: &mut SerialPort<'_>,
    frame: &Frame,
    masters: &[LoadedMaster],
    secp: &Arc<Secp256k1<SignOnly>>,
) {
    // 32 (master pub) + 32 (client pub) + 8 (created_at) = 72 minimum header
    if frame.payload.len() < 72 {
        log::warn!("SIGN_ENVELOPE payload too short ({} bytes, need >= 72)", frame.payload.len());
        protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
        return;
    }

    let master_pubkey: [u8; 32] = frame.payload[..32].try_into().unwrap();
    let client_pubkey: [u8; 32] = frame.payload[32..64].try_into().unwrap();
    let created_at = u64::from_be_bytes(frame.payload[64..72].try_into().unwrap());
    let ciphertext_bytes = &frame.payload[72..];

    let master_idx = match crate::masters::find_by_pubkey(masters, &master_pubkey) {
        Some(idx) => idx,
        None => {
            log::warn!("SIGN_ENVELOPE for unknown master pubkey");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return;
        }
    };
    let master = &masters[master_idx];

    let ciphertext_str = match std::str::from_utf8(ciphertext_bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            log::error!("SIGN_ENVELOPE ciphertext is not valid UTF-8");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return;
        }
    };

    // Recompute the author pubkey from the master secret directly. We do NOT
    // trust the `master_pubkey` bytes from the frame for this; they were only
    // used as a lookup hint above. This prevents a malicious host from
    // passing a lookup-matching pubkey and then having the device emit an
    // event whose `pubkey` field differs.
    let keypair = match secp256k1::Keypair::from_seckey_slice(secp, &master.secret) {
        Ok(kp) => kp,
        Err(_) => {
            log::error!("SIGN_ENVELOPE: invalid master secret in slot");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return;
        }
    };
    let (xonly, _) = keypair.x_only_public_key();
    let author_pubkey_hex = hex_encode(&xonly.serialize());

    let client_pubkey_hex = hex_encode(&client_pubkey);

    let unsigned = UnsignedEvent {
        pubkey: author_pubkey_hex,
        created_at,
        kind: NIP46_ENVELOPE_KIND,
        tags: vec![vec!["p".to_string(), client_pubkey_hex]],
        content: ciphertext_str,
    };

    let event_id_bytes = nip46::compute_event_id(&unsigned);
    let sig_bytes = match crate::sign::sign_hash(secp, &master.secret, &event_id_bytes) {
        Ok(sig) => sig,
        Err(e) => {
            log::error!("SIGN_ENVELOPE: sign_hash failed: {e}");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return;
        }
    };

    let signed = SignedEvent {
        id: hex_encode(&event_id_bytes),
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
        sig: hex_encode(&sig_bytes),
    };

    let event_json = match serde_json::to_string(&signed) {
        Ok(s) => s,
        Err(e) => {
            log::error!("SIGN_ENVELOPE: JSON serialise failed: {e}");
            protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            return;
        }
    };

    log::info!("SIGN_ENVELOPE: built and signed {} byte event", event_json.len());
    protocol::write_frame(usb, FRAME_TYPE_SIGN_ENVELOPE_RESPONSE, event_json.as_bytes());
}
