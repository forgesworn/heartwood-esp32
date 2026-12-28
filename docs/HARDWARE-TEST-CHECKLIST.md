# Hardware-in-the-loop test checklist

Things that can only be confirmed on a real board — the on-device gestures, the
OLED, OTA, and the USB/WiFi mode transitions. CI covers the host logic and that
the firmware builds and fits; this covers everything CI can't reach.

Run this on every supported target before release and record the board under
test. Have Sapwood open (Chrome/Edge for Web Serial). Where a step says
"approve on the device", use that board's local confirmation control; on the
Heltec boards this is a 2-second hold of **PRG**.

Sections 1–5 and 7 are the ESP32 WiFi signer; **§6 is the USB-tethered ESP8266**
(NodeMCU+OLED) — a different device and flow, with its own board and gestures.

**Reading the device log.** A standard build prints no log at all. The console
is compiled out on every board (`CONFIG_ESP_CONSOLE_NONE`; the V4 also needs
`CONFIG_ESP_CONSOLE_SECONDARY_NONE`, since #113 on 2026-09-06), because log
bytes on the USB port corrupt the frame protocol. `scripts/serial-log.mjs`
therefore shows nothing on a standard build. Where a step below quotes a log
line, it is extra detail visible only on a bench build with the console routed
to a UART probe on spare GPIOs (`CONFIG_ESP_CONSOLE_UART_DEFAULT=y` in the
board's `sdkconfig.defaults.*`; never USB-Serial-JTAG, which carries the
frames). Each step also names what you can observe without one: the panel,
FIRMWARE_INFO, `heartwood_note_list`, or relay traffic via
`scripts/fetch-events.mjs`. Bench records dated before 2026-09-06 quote log
lines that did reach USB at the time; they are accurate for their date.

## Bench record — 2026-07-12 T-Display

Non-destructive checks completed on a provisioned classic ESP32-D0WDQ6
T-Display. Public identity and credential values are deliberately omitted.

- [x] Read and validated the pre-flash factory application image. SHA-256:
      `2266d4fe43239397edfe6ca4df108dd1383605d71db227eef1566f6fd6d39279`. <!-- pragma: allow-secret — public SHA-256 -->
- [x] Built the `tdisplay` release image; it targets classic ESP32, validates as
      an ESP32 application with embedded version `0.12.0`, and fits the 3 MiB
      factory partition with 134,720 bytes spare. Final bench SHA-256:
      `f9c9492b17eaeab8b8e6577a5a3868afd66226cb6f7f74acfa88ef78b8a10274`. <!-- pragma: allow-secret — public SHA-256 -->
- [x] Flashed only the factory application at `0x10000`; the programmer's
      written-data hash verification passed. NVS and the separate config
      partition were not erased or written.
- [x] Post-flash protocol read-back reports firmware `0.12.0`, board
      `tdisplay`, one master named `test` in mode `0`, and one connection slot.
      This proves the existing provisioned inventory survived the application
      update without publishing its npub or client material.
- [x] New USB redacted-state read-back reports WiFi mode, four relays, a stored
      password boolean, a configured operator, no pending trial, and healthy
      recovery. The decoded response contains no `password` field or value.
- [x] A stale-revision network patch and a 32-byte non-curve operator key were
      NACKed before approval. Revision and operator remained byte-for-byte
      unchanged on the next read-back.
- [ ] Confirm the display is visually normal after reboot.
- [ ] Run the authenticated relay, unattended-policy, phone handoff, network
      transaction, replay, and power-cut checks in §7. These require the matching
      operator credential and disposable test network/identity state; the safe
      application-only flash is not evidence for them.

## 1. Flash + first identity (generate)

- [ ] Flash from Sapwood (Flash tab). Board reboots into the boot animation.
- [ ] Setup shows **Create a fresh key** and **Restore a key I already have**.
- [ ] Create → name → "Create it on my device". OLED shows **NEW IDENTITY / Working**.
- [ ] OLED walks the recovery words one at a time (**WORD n OF 19**, or 31 for the
      longer option; big font). Tap advances.
- [ ] After the last word, **ALL 19 SHOWN** (or **ALL 31 SHOWN**): the count matches
      the walkthrough; a short tap re-shows the words; a 2-second hold saves (**SAVED**).
- [ ] Sapwood shows the npub and moves to "write it down". npub matches the device.

## 2. On-device restore (the new path)

Pick a **known test phrase** with a known npub (e.g. the all-zero vector
`abandon …× 11 … about`). Do **not** use a real key for the first run.

Gestures (firmware v0.9.4+): **single tap = next, double-tap = pick, hold = go
back.** (Hold steps the highlight back one choice; the only *other* hold is the
deliberate 2-second save at the very end.) Once a word fully resolves (the sole
choice), a **single tap accepts it**.

- [ ] Setup → **Restore from my 12 words** → name → **Restore on my device**.
- [ ] OLED shows the intro (1 tap = next / 2 taps = pick / hold = go back) then **WORD 1/12**.
- [ ] Entering a word:
  - [ ] A **single tap** moves forward through the choices: valid next letters, then the
        whole word (underlined) once it resolves.
  - [ ] **Hold = back (the headline fix):** overshoot a letter (tap a→b), then **hold**
        — the highlight steps back (b→a) in one gesture, NOT a full lap and NOT a jump
        to the previous word.
  - [ ] A **double-tap** picks the highlight — a letter extends the prefix; the
        underlined word accepts it. Typing `a` `b` `a` offers **abandon** within ≤4 letters.
  - [ ] **Single-tap accept:** once the prefix resolves to one word (shown alone,
        underlined, legend reads **tap=pick**), a **single tap** accepts it directly —
        no double-tap needed. (A double-tap still works too.)
  - [ ] **Delete a letter:** with the highlight on the first choice, a **hold** removes
        the last committed letter; on an empty word it steps back to the previous word.
- [ ] After word 12, OLED shows the **REVIEW** screen:
  - [ ] A **single tap** pages forward through all 12 words, then **SAVE**, then **CANCEL**;
        a **hold** pages back one item.
  - [ ] A **double-tap** on a word re-enters *just that word* in place, returning to review.
  - [ ] A **double-tap** on **SAVE** validates the phrase.
- [ ] Valid phrase → **THIS ACCOUNT?** with the derived npub:
  - [ ] The npub matches the expected one for the test phrase.
  - [ ] A **tap** returns to review; a 2-second **hold** saves (**RESTORED**).
- [ ] Sapwood shows the same npub and completes.

### Restore edge cases

- [ ] **Wrong word recovery (the headline fix):** deliberately accept a wrong word,
      finish the 12, hit SAVE → on the REVIEW screen, page to the wrong word, double-tap
      to re-enter it correctly, SAVE again → succeeds.
- [ ] **Bad checksum:** 12 valid words with a wrong checksum → SAVE returns to
      **REVIEW** with a **"! phrase invalid - fix a word"** banner (not a dead-end);
      fixing the bad word and SAVE then succeeds.
- [ ] **Cancel:** REVIEW → **CANCEL** (double-tap), or during entry **hold** to step
      back past word 1 → restore cancels cleanly, device returns to normal, no master stored
      (Sapwood reports "cancelled / didn't check out").
- [ ] **Real phrase round-trip:** restore a phrase generated in step 1 on a
      factory-reset board → the npub matches the original identity.

## 3. OTA over USB (fresh / USB device)

- [ ] Update firmware shows **"On your signer vX / Bundled vY"** and an **Update to vY**
      button (hand-picking a `.bin` is under **Advanced**).
- [ ] **Update to vY** → OLED shows **FIRMWARE UPDATE** + size + countdown.
- [ ] Approve on the device (2-second hold) → Sapwood streams (progress to 100%).
- [ ] OLED shows **VERIFYING** then **VERIFIED / Rebooting**; device boots the new
      version (check the boot-screen version string).
- [ ] **Tamper check:** corrupt one byte of the `.bin` first → device reports a
      checksum failure and keeps the current firmware (rolls back).

## 4. OTA on a deployed WiFi signer (no re-flash)

- [ ] Start from a provisioned WiFi signer running its relay loop (manages over WiFi).
- [ ] In Sapwood, Update firmware on a relay connection shows the **USB-only**
      guidance (no upload button).
- [ ] Power-cycle / RESET the board; while it shows **"Hold PRG = USB"** (3s window),
      hold PRG until **"USB mode"** appears.
- [ ] Connect over USB in Sapwood, then run the OTA as in §3.
- [ ] After reboot, the signer rejoins WiFi on the new firmware.

## 5. Two-phrases sanity

- [ ] The **operator phrase** (shown in Sapwood at flash time) and the **device
      recovery phrase** (shown on the device's screen) are different 12-word sets.
      Confirm the Flash screen calls this out so they aren't conflated.

## 6. ESP8266 tethered signer (first-flash bench pass)

A different device and flow from §1–5: the ESP8266 has no WiFi and no on-device
key generation. It is flashed with public firmware, provisioned **offline** over
USB (`heartwood-provision`, or the Sapwood tethered wizard), and reaches Nostr
only through a `heartwood-bridge` daemon. Use the NodeMCU+OLED (CH340) board.

The boot **POST is the critical gate** — it recomputes a frozen pubkey/sig/persona
vector on the real lx106 and refuses to run if k256 is byte-wrong. If §6.2 passes,
the bare-metal crypto is proven and everything after is plumbing.

### 6.1 Flash (online OK — public firmware)

- [ ] Sapwood `/flash` → **USB-tethered ESP8266** → Flash (pick the CH340 port;
      install the CH340 driver if no port appears). Progress to 100%, then RESET.

### 6.2 Boot POST — the critical gate

- [ ] Press RESET. The OLED flickers **self-test...** then settles.
- [ ] **PASS:** `Heartwood signer / unprovisioned / provision over USB` (no key yet).
- [ ] **FAIL = the k256-on-lx106 risk is real — stop and capture the exact text:**
  - `SELF-TEST FAILED / pubkey mismatch` or `sign mismatch` → k256 returns wrong
    bytes (unaligned-access corruption).
  - Stuck on `self-test...` forever → k256 hard-faulted.
  - `nip44 roundtrip` / `persona mismatch` → a narrower AEAD/derivation drift.
- [ ] (Blank/garbled OLED → check SDA=GPIO14/D6, SCL=GPIO12/D5. Garbled serial →
      the 80 MHz→115200 divisor assumption is wrong for this board.)

### 6.3 Provision offline (the key)

Take the host offline (Wi-Fi off, cable out), device plugged in:

- [ ] `heartwood-provision --port <PORT> generate --gen-bridge-secret` — writes 12
      words (write them on paper), type `yes`; prints `Pubkey: npub1…` and a bridge
      secret hex (keep it for §6.4).
- [ ] OLED: `PROVISION SEED? / hold FLASH = approve` → **hold the FLASH button (GPIO0)**.
- [ ] CLI: `✓ Seed provisioned` → `✓ Bridge secret paired` → `✓ Device confirms
      identity: npub1…` — the readback npub matches `Pubkey` above.
- [ ] (Restore instead: `provision --mode tree-mnemonic` / `--mode tree-nsec`; for the
      `abandon …× 11 … about` vector the master npub is
      `npub186c5ke7vjsk98z8qx4ctdrggsl2qlu627g6xvg6yumrj5c5c6etqcfaclx`.)
- [ ] Reboot → the OLED now shows the **npub**, not "unprovisioned".

### 6.4 Bridge bring-up (online host)

- [ ] Move the board to the always-on host; find its port there.
- [ ] In `HEARTWOOD_DATA_DIR`: `master.payload` = `hsm:<port>`, `bridge.secret` = the
      hex, `config.json` = `{"relays":["wss://…"]}` (Sapwood's bridge step renders these).
- [ ] `HEARTWOOD_DATA_DIR=<dir> heartwood-bridge` → it `SESSION_AUTH`s and advertises a
      `bunker://` URI.

### 6.5 Sign once (end-to-end)

- [ ] Point a NIP-46 client (Nostrudel / nak) at the `bunker://` URI → `get_public_key`
      returns the npub; `sign_event` (kind 1) returns a signed event the client posts.
- [ ] (A `heartwood_*` persona request derives a child identity — the boot POST already
      proved that path with the social vector
      `npub1qdztfxg9z46k8qg4707n747y9rt7kl3f954lju2pneesmc3ypf2q83gm0e`.)

### Known risks to watch

- [ ] **k256 unaligned access on lx106** (§6.2) — the headline Phase-0 risk; the POST is the canary.
- [ ] **UART 115200 divisor** assumes an 80 MHz CPU — garbled serial means the clock/divisor is off.
- [ ] **NIP-44 nonce entropy** on bare-metal (`sign_path::random_nonce`) — flagged for review;
      affects signing safety, not the POST.

## 7. Remote policy + network transaction bench pass

These are required real-board checks for the operator-management changes. They
are intentionally unchecked here; this document update is not evidence that the
hardware tests ran. Use throwaway identities, WiFi credentials, and relays.

### 7.1 Exact strict v2 policy

- [ ] Over authenticated relay management, create a v2 client with
      `auto_approve=true`, `allowed_methods=[get_public_key,sign_event]`, and one
      test event kind. `list_clients` reports `strict_permissions=true` and the
      exact echoed method/kind lists.
- [ ] That client signs the allowed kind unattended. A different event kind and
      an unlisted encryption method are denied without a PRG fallback.
- [ ] A pre-v2/legacy slot still uses its historical button fallback; approving
      signing does not broaden its existing encryption-method or kind ceiling.
- [ ] Attempts over operator management to replace/export the seed, change
      `op_mgmt`, switch to USB-only mode, change the PIN, or start OTA fail and
      leave state unchanged. The firmware UI continues to describe OTA as USB-only.

### 7.2 Good staged network commit

- [ ] Record active A, revision N, operator pubkey, and remembered relays. A
      `get_network_config` response contains SSID/relays/`password_set`, but no
      password field or password value.
- [ ] Stage candidate B with a fresh transaction id and `base_revision=N`.
      Response is revision N+1; the device does not reboot and remains on A.
- [ ] Drop or corrupt the stage reply after persistence. Sapwood resolves the
      exact staged transaction from `get_network_config`; it does not resend the
      mutation under a fresh management challenge.
- [ ] Activate the same transaction + revision. The response arrives before
      reboot; on candidate boot, trial state is `trying` with `attempted=true`.
- [ ] Commit through one of B's configured primary relays. A request delivered
      only through an old or client-pinned relay does not commit.
- [ ] Final read-back is active B, no trial, and `last_result` is the same
      transaction/revision with `outcome=committed`. Sapwood remembers only B's
      relays after this point; the operator pubkey is unchanged.
- [ ] Drop the commit reply after the device has persisted it. Sapwood reads the
      exact terminal transaction/revision on B and completes without attempting
      to abort an already-committed change.

### 7.2a Durable management replay challenge

- [ ] Capture a valid encrypted `revoke_client` request, execute it once, then
      send at least 65 newer management requests and reboot. Replaying the
      capture returns a stale-challenge error and does not touch the current
      occupant of that numeric slot.
- [ ] Fetch one challenge on two trusted managers. After manager A mutates the
      device, manager B's pending mutation is rejected without dispatch; Sapwood
      reports the conflict and refreshes state before the user retries.
- [ ] Cut power after the next challenge is persisted but before the requested
      slot mutation dispatches. After reboot the old request remains stale, no
      partial slot change exists, and a newly discovered challenge works.
- [ ] Against pre-challenge firmware, current Sapwood reports that a USB firmware
      update is required and never falls back to sending an unprotected mutation.

### 7.3 Bad candidate + power-loss recovery

- [ ] Stage and activate an unreachable SSID, wrong password, or unusable relay.
      Sapwood never reports success or replaces the remembered A relays; the
      signer returns to A and reports the transaction as rolled back.
- [ ] Power-cycle after **stage but before activate**: it boots A and preserves an
      inert staged transaction. Sapwood offers **Discard pending change**; abort
      removes it without changing A.
- [ ] Power-cycle on candidate B **before commit**: the next boot selects A, not B,
      and terminal state records `rolled_back`.
- [ ] Interrupt power during commit/cleanup and reconnect on both routes. Durable
      active/trial/terminal state resolves to exactly one outcome: committed B if
      the committed marker became authoritative, otherwise rolled-back A; no
      endless retry of B and no ambiguous UI success.
- [ ] Kill/reload the mobile browser after activation and again just after commit
      publish. Recovery retains enough non-secret transaction + old/candidate
      relay state to find the signer, read its terminal outcome, and remember the
      winning route; the WiFi password is never journalled.

### 7.4 Password handling + unattended reboot

- [ ] Blank password means **keep** only when SSID is unchanged; changing SSID
      requires an explicit new password or **clear/open** choice. Password values
      never appear in read-back, Sapwood storage, or relay plaintext captures.
- [ ] Confirm a relay capture contains NIP-44 ciphertext, then (using only the
      throwaway test password) confirm a raw flash/NVS inspection can recover the
      plaintext network credential while NVS encryption is disabled. Record this
      as the accepted at-rest limitation, not an encryption pass.
- [ ] With a boot PIN enabled, reboot leaves relay signing/management unavailable
      until the PIN is entered over USB. Remote network activation is rejected
      before mutation/reboot. Do not describe that configuration as capable of
      unattended power-loss recovery.

### 7.4b Vault key (host-held encrypted at rest)

- [x] Flash v0.14.0 (vault build) on Heltec V4: boot healthy, FIRMWARE_INFO
      and PROVISION_LIST respond, `locked:false` present on every master row,
      SESSION_AUTH with a zero secret rejected (0x01), VAULT_SET without bridge
      auth NACKs "bridge auth required", VAULT_UNLOCK while unlocked NACKs
      "already unlocked". (2026-08-08, automated frame harness.)
- [ ] **Enable over USB**: Sapwood Device > Security > Encrypt at rest (or
      `heartwoodd --vault-enable` with the bridge secret). OLED shows
      "Enable vault? (host-held key)"; confirm with the hold. ACK, Sapwood
      shows the escrow prompt. Reboot: OLED shows "Locked — Await unlock…",
      PROVISION_LIST rows report `locked:true`, signing frames NACK.
- [x] **Auto-unlock (USB-bridged)**: with `vault.key` in heartwoodd's data
      dir, start the daemon; the device unlocks after SESSION_AUTH and serves
      signing normally. Verified on a three-master Heltec V4 through a local
      relay and Bark: get public key, relay discovery, event signing, and
      signature verification all passed after a real locked reboot. The
      multi-master KDF took about 26 seconds, so startup allows 60 seconds and
      re-authenticates the normal policy session after leaving the locked boot
      loop. (2026-08-13.)
- [ ] **Vault status reporting**: after auto-unlock,
      `GET /api/vault/status` reports `key_present:true`.
- [ ] **Wrong vault key**: corrupt a copy of `vault.key` and attempt unlock
      (Sapwood paste flow). NACK "wrong vault key", NO wipe-counter increment,
      device stays locked, correct key still unlocks afterwards.
- [ ] **WiFi-standalone remote unlock**: with a wifi-mode locked signer, open
      Sapwood from another network; the kind-24135 announcement appears as
      "Signer is locked" within ~60 s; tap unlock; the device unwraps and the
      banner clears. A relay capture shows only ephemeral kind-24135/24136
      events, never a standing ciphertext.
- [ ] **Escrow restore**: clear the browser's vault store, unlock with the
      exported hex via the paste flow; Sapwood remembers it afterwards.
- [ ] **Disable**: Sapwood "Disable encryption" → OLED confirm → reboot boots
      straight through unlocked and `locked:false` everywhere.
- [ ] **PIN coexistence**: set a boot PIN while vault-enabled (or vice versa);
      both unlock paths work; five wrong PINs still wipes (use a test device).
- [ ] Repeat 7.5's power-cut matrix against a vault-locked device: a power cut
      mid-VAULT_SET leaves either fully-plaintext or fully-encrypted blobs,
      never a torn mixture that refuses both keys.

### 7.5 Destructive persistence and master-removal recovery
- [ ] Put a recognisable SSID/operator key in the raw `config` partition and a
      different runtime config plus identities/clients/personas in NVS. Approve
      physical factory reset; verify `config` is blank before NVS, both regions
      read back entirely as `0xff`, ACK arrives only after verification, and the
      reboot cannot re-seed either old configuration.
- [ ] Repeat through the fifth wrong PIN. Verify the same two-region erase and
      that a reset/power cut at the threshold never grants another PIN guess.
- [ ] Fault-inject config erase, NVS erase, and verification-read failures.
      Confirm the display says erase failed, USB receives NACK where applicable,
      no completion is claimed, and no signing loop resumes while retrying.
- [ ] With three masters, distinct client slots/legacy policy/display metadata,
      personas on every master, and client-pinned relays, remove slot 0, then a
      middle slot, then the last slot in separate fixtures. After each reboot,
      surviving keys retain exactly their own policy/metadata; target personas
      and pinned entries are gone; higher persona/pinned owner slots decrement.
- [ ] Cut power before/after every `rm_journal` cursor transition and repeat cuts
      within slot copy, persona rewrite, terminal cleanup, and count commit.
      Boot must finish idempotently before loading a signer and must never bind
      stale authority to a survivor or newly added master.
- [ ] Corrupt `rm_journal` or a required persona record. Boot remains
      fail-closed and offers a clearly-labelled two-second PRG hold for a full
      persistent wipe; it never auto-wipes. Corrupt only `pinned_rly`; removal
      succeeds by discarding that non-authoritative reachability cache.

## Bench record — 2026-08-14 Heltec V4 (16 MB variant), v0.16.0

Run on a provisioned V4 (3 identities, 2 app pairings, WiFi mode, encrypted at
rest with a host-held vault key).

- [x] **Root-caused a fleet-relevant OTA failure**: the device carried an
      early bring-up partition table (one 16000K `factory` slot, no
      `otadata`/`ota_0`/`ota_1`), so `esp_ota_get_next_update_partition`
      returned null and every OTA died at OTA_BEGIN with ERR_WRITE ("couldn't
      prepare its update slot"). Any other early-flashed V4 will behave the
      same. Its NVS also used the legacy 24K size — the standard table's 16K
      nvs would truncate live page 4, so **do not** blind-reflash such units
      with the fleet layout.
- [x] Repaired via `firmware/partitions-v4-16mb-legacy-nvs.csv`: keeps the
      24K NVS at 0x9000, real 2MB A/B slots, config at the standard 0x410000,
      otadata relocated to 0x414000. Wrote table + signed v0.16.0 app with
      espflash after taking a raw NVS backup (deleted after verification).
- [x] v0.16.0 boots from the new table; all 3 identities and both app
      pairings survived; vault unlock via Sapwood works.
- [x] Sapwood shows signer v0.16.0 = bundled v0.16.0, no update banner
      (correct no-op case for the new update check).
- [x] Idle carousel confirmed in WiFi mode: press wakes to the identity card,
      further presses page NETWORK (SSID + status) and DEVICE (version,
      board, uptime).
- [ ] Known rough edge: a wake press during WiFi (re)association or a
      degraded relay session waits for the blocking connect/read — poll the
      button in the retry-wait loops (follow-up).
- [ ] OTA into ota_1 on this repaired unit (Re-install button) — exercise
      when the next release lands.

## 8. Field-test feedback fixes + multi-network (added 2026-08-14, not yet bench-run)

Covers the 2026-08-14 approval/wake fixes and the new features. Run on a
T-Display (two buttons) and one Heltec (single button).

Approval flow (both boards):
- [ ] Trigger a network change from Sapwood and let the prompt expire
      untouched. The screen must show "Expired / no change made" — not
      a stale countdown — and after display sleep, waking must show the idle
      card, never the dead prompt.
- [ ] T-Display: the prompt names the buttons ("hold lower 2s = yes / tap
      upper = no"). Holding the lower (GPIO 0) button 2 s approves with the
      progress bar; tapping the upper (GPIO 35) button shows CANCELLED and
      Sapwood reports the denial.
- [ ] T-Display clone check: on a board whose GPIO 35 floats (no external
      pull-up), approvals behave single-button — B must never self-cancel
      prompts. (A console build also logs "leaving it unregistered" at boot.)
- [ ] After a Sapwood web flash, without replugging: the display wakes on a
      button PRESS (not release) and the device never looks dead while the
      serial bridge holds GPIO 0.

Idle carousel (both boards, USB and WiFi modes):
- [ ] Short presses cycle identity/status → NETWORK → DEVICE → back. NETWORK
      shows mode + SSID + live stage (WiFi mode) or "radio off" (USB mode);
      DEVICE shows version, board, uptime. Sleep resets to the first page.
- [ ] A short press never triggers or interferes with a signing approval.

Multi-network WiFi (T-Display or Heltec in WiFi mode):
- [ ] Over USB, add two fallback networks in Sapwood (e.g. phone hotspot +
      second AP), reorder them, save, and read back: the list survives the
      reboot and the redacted state shows ssid + password_set only.
- [ ] Power the primary AP off. The signer scans and tries the strongest visible
      saved AP first (survey bounded to 8 s), then rotates on failure (up to
      15 s for association, another 15 s for DHCP, and
      3 s backoff per failed candidate) and comes online — Sapwood and paired apps
      reach it again. (A console build also names each candidate as "wifi
      network N/M".)
- [ ] Promote a fallback to primary in Sapwood using its saved password (no
      password typed). With it the strongest visible saved network, the device
      joins it after reboot; saved position alone no longer overrides signal.
- [ ] Encrypted-at-rest + WiFi: with the vault locked, the device now joins
      WiFi during the locked phase (previously the station never associated)
      and publishes its kind-24135 unlock announcement.

Strongest-network selection and roaming (2026-10-04):
- [x] Host policy tests cover strongest-first ranking, stable ties, hidden
      fallbacks, a failed strong AP not starving a weaker one, fresh selection
      after link loss, two-scan hysteresis and failed-target suppression.
- [ ] With two saved APs visible, boot locked and unlocked: join the stronger
      one regardless of saved position, retaining USB responsiveness during scan.
- [ ] While connected, make another saved AP at least 10 dB stronger for two
      scans. Verify the board switches and the relay reconnects without reboot.
- [ ] Fluctuate the advantage below 10 dB, or change the winner between scans:
      the current connection stays put. Repeat while an approval is displayed;
      no proactive switch occurs until the approval/result has cleared.
- [ ] Give the stronger AP incorrect credentials: recover to the working AP
      and suppress further proactive attempts at the failed AP for five minutes.
- [ ] The open WiFi page shows scanning, the actual join candidate, then the
      connected SSID and signal; connectivity cards do not displace that page.

Location-change regression (2026-10-04; partial T-Display bench verification):
- [x] App-only update on the connected T-Display: installed factory partition
      at `0x10000`, size `0x300000`, verified before writing. The 2,204,416-byte
      patched beta.21 app was read back byte-for-byte (SHA-256
      `c78855d42ca11df688a6bbce64e8f8aae86e61e610f13a1a861c4b9e8fa24501`). <!-- # pragma: allow-secret (public firmware image SHA-256) -->
      Previous app captured for recovery; bootloader, partition table and
      persistent data partitions were not written.
- [x] Unlocked boot with the existing four saved networks: observed
      `network_not_found` (201), then `wifi_ready` with `wifi_index: 2`, then
      `online` on relay index 0. During WiFi retry, all 25 sampled USB network
      status requests answered (median 88 ms, maximum 91 ms). Three earlier
      requests before boot service started timed out; relay dial later took
      2.44 s for one reply. The same identity, two pairings, network revision
      6 and saved network/relay lists were present after the update.
      This proves boot fallback and relay reconnection on this unlocked
      T-Display; the follow-up handoff evidence is recorded below.
- [x] Follow-up at approximately 12:12 UTC: the same T-Display reported
      `online`, `wifi_index: 3` (Pixel hotspot) and `relay_index: 3`, with
      configuration revision 6 unchanged. Firmware uptime was 5,809 seconds,
      consistent with the approximately 10:35 UTC verification boot above:
      evidence of hotel-to-hotspot recovery within the same boot. The exact
      transition and retry timing were not captured. Identity, two pairings
      and NVS entry counts remained unchanged. Locked boot and other boards
      are still unverified.
- [x] Return handoff after the larger WiFi-page update (`defb792`): observed
      Pixel hotspot online at 12:24 UTC, then hotel WiFi online at 12:30 UTC.
      Uptime of 576 seconds at approximately 12:32 UTC matches that image's
      12:22 verification boot, so the return happened without a reboot.
      Identity, two pairings and configuration revision 6 remained intact.
      The owner accepted the larger layout but reported an unavailable SSID
      during retries: the page incorrectly fell back to the primary name
      whenever the joined index was cleared. The follow-up tracks the actual
      candidate separately and keeps the open network page visible through
      connectivity changes; its on-device retry-name check remains pending.
- [ ] Save three networks A/B/C. With only C available, cold boot both locked
      and unlocked; verify C joins and USB remains responsive during retries.
- [ ] Unlock on C, then leave it powered while disabling C and enabling B.
      Verify it cycles C/A/B, reconnects the relay, and reports B's correct
      `runtime.wifi_index`. Repeat B to A and A to C without rebooting.
- [ ] Let A associate but withhold DHCP; leave B working. Verify timeout on A
      cancels its association and B receives an IP and serves paired apps.
- [ ] Use wrong credentials for A and B; C must still join. Restore A, remove
      C, and verify the next full rotation recovers without a power cycle.
- [ ] With one saved AP, take it away and restore it. Verify retry recovery;
      with every AP absent, verify cable configuration recovery stays usable.

Quick USB update (T-Display / C6):
- [ ] Sapwood's Firmware section offers "Update to vX over USB" for the
      factory-layout board; the flow writes app-only, and after reset the
      device keeps identity, Wi-Fi settings and slots (verify via read-back).
- [ ] The device panel shows the update banner when the bundle is newer, and
      after the update + reconnect Sapwood prints the confirmed version line.

Demo game (spare T-Display):
- [ ] `scripts/build-firmware.sh demo --release`, flash `heartwood-demo.elf`
      at 0x10000. Title screen brands Heartwood, names the flash URL, and the
      button-check labels light while held. A jumps, B ducks, collisions end
      the run, score/best display. It must never expose signer frames on USB.

Signing confirmation hold (#60, both boards, USB and WiFi modes):
- [x] Button-approved sign: after the hold, the SIGNED card names the
      requester and event kind and stays up ~5 s before the idle card
      returns on its own. The client must receive the response immediately
      (no heartwoodd timeout — the hold must never delay the response).
- [x] NIP-17 DM send (the recipient seal and the self-copy seal auto-sign
      back-to-back; the gift wraps sign client-side with ephemeral keys):
      two AUTO-SIGNED cards show ~5 s each in order, then the idle card
      returns. Neither flashes past unread.
- [x] A short press during a held card dismisses straight to the idle card;
      the next press pages the carousel as normal.

      Bench 2026-08-14, Heltec V4, WiFi-standalone, hold tuned 3 s → 5 s:
      client was bray in true bunker mode (BUNKER_URI only, no local key)
      over the relay path. First DM send: seal 1 button-approved mid-window
      and the signed response was published 0.28 s after the press (hold
      never delayed it); seal 2 auto-signed 1.2 s later and queued behind
      the held SIGNED card. Second send on the upgraded slot: both seals
      auto-approved 1.25 s apart (serial-log timed), two AUTO-SIGNED cards
      queued in order. Both DMs delivered and decrypted back through the
      device (`dm-read` exercises on-device nip44_decrypt of the wraps).

      Follow-up bench same day (#61/#62 fixes, commits 7f12385 + b1468fc):
      an expired request's outcome card measured 32.2 s on screen before
      burn-in blanking (`sign_event: timed out` → `display blanked after
      inactivity` on the serial tap) — pre-fix it blanked within moments.
      The dismiss-tap item now self-reports over serial (`confirm: card
      run dismissed by press`), so closing it needs one short press while
      a card is held, with the tap running — no OLED observation needed.
      Note the semantics: a short press is only "dismiss" while a card is
      held; during an approval prompt it remains deny.

      Dismiss-tap confirmed same day: two held-card runs (relay-path DM
      auto-signs), two taps, two `dismissed by press` lines 2.9 s and
      2.4 s after each run's first card — pre-fix the tap usually did
      nothing in WiFi mode (#61 closed).

## 9. Packed persona registry + storage gauge (added 2026-08-14, not yet bench-run)

Family-bunker Phase 1 (see signet-plans
`2026-08-14-heartwood-family-bunker-migration-design.md` §11.2/§11.3). Run on
a Heltec (cap 32) AND a T-Display (cap 64); the migration case needs a board
carrying personas created by pre-packed firmware.

- [x] **Boot migration.** Flash a board that already holds `p{n}_*` personas.
      First boot logs "Migrating N persona(s) to the packed registry layout"
      then "migration complete"; PROVISION_LIST shows the same personas with
      the same npubs; a paired app addressed to a persona still signs.
      (2026-08-14, T-Display 0.13.7 → 0.16.0 app-only reflash: legacy
      persona `bark-check`, 3 masters and 4 pairings all carried across
      with identical npubs; packed round-trips on the migrated registry
      passed 8/8, and slot-0 derives matched the Heltec V4's byte-for-byte
      — cross-device parity confirmed live. Signing re-check pending the
      UI click-through.)
- [ ] **Migration power-cut.** Repeat on a board with several personas, but
      cut power mid-boot (first boot after flashing). Every subsequent boot
      resumes the journal; the registry ends identical to the uncut run.
- [ ] **Sapwood pairing ceremony.** Identity panel → Add a persona. First use
      creates the "Sapwood manager" slot: the device shows the policy-update
      confirm; one press. Persona appears in the identity list with its own
      npub; reboot; still there.
- [ ] **Create / rename / remove round-trip.** Create `bench-a`, rename its
      label, remove it. PROVISION_LIST reflects each step; after remove, a
      NIP-46 request addressed to `bench-a`'s pubkey is NACKed; re-deriving
      `bench-a` reproduces the SAME npub as before removal.
- [ ] **Remove mid-power-cut.** With 3+ personas, remove the middle one and
      cut power between the OLED activity and the Sapwood confirmation.
      Boot resumes the removal journal; exactly one persona is gone, the
      others' npubs are unchanged (compare a pre-cut PROVISION_LIST dump).
- [ ] **Registry cap.** Script `heartwood_derive_persona` to the board cap
      (32 Heltec / 64 T-Display). The cap-plus-one derive returns the
      "identity storage full" error, not a timeout, and the device stays up.
- [ ] **Storage gauge.** Device panel shows "Identity & app storage" over USB
      and (WiFi tier) over the relay; the percentage moves as personas are
      added/removed; warn copy appears past 80%.
- [ ] **Master removal still clean.** With personas owned by two masters,
      remove a master (existing §journal flow): its personas disappear, the
      other master's personas survive with owners remapped, and a cut during
      the removal still resumes to the same end state.
- [ ] **Regression sweep.** Section 1–3 basics still pass on the same build:
      provision, pairing, sign, backup export/import, OTA.

`scripts/bench-personas.mjs` semi-automates the non-physical items over the
cable (round-trip, post-reboot persistence, cap): run its three phases in
order with an `espflash reset` between round-trip and post-reboot. It drives
the plaintext NIP-46 path, so a vault-locked signer NACKs it — unlock first.

Bench record — 2026-08-14 Heltec V4 (16 MB variant), packed-registry build:

- Flashed over USB with NVS preserved (3 masters, 6 app pairings carried
  across). Boot completed cleanly through `migrate_if_needed` on an empty
  legacy registry (no-op path) into the vault-locked boot loop.
- FIRMWARE_INFO now reports the storage stats on real hardware:
  `nvs_used_entries 520 / total 756, free 236, max_personas 32` — the gauge's
  wire format confirmed end-to-end.
- PROVISION_LIST serves correctly on the new registry module (3 masters,
  0 personas, locked flags accurate).
- Remaining phases (derive/rename/remove round-trips, post-reboot
  persistence, cap refusal) blocked on this board's vault unlock: slot 0 is
  encrypted at rest and the plaintext path correctly NACKs while locked.
  Run the script's three phases after unlocking. Migration-with-data and
  the power-cut items additionally need a board carrying `p{n}_*` personas
  from pre-packed firmware.

Bench record — 2026-08-14 (same board, later, encrypted path): full pass
via `scripts/bench-personas-nip46.mjs` (0x10/0x35 — the transport the
Sapwood manager pairing uses; vault-unlocks itself, needs a sibling
sapwood checkout for deps):

- ✔ Pairing ceremony live: CONNSLOT_CREATE, button-confirmed manager
  ceiling, NIP-46 connect with the slot secret.
- ✔ Derive / rename / list / idempotent re-derive; packed growth measured
  at ~5 NVS entries per persona (536 → 546 for two).
- ✔ Reboot: personas and the rename survive; re-derive returns the same
  key; removal is registry-only (same npub back on re-derive).
- ✔ Cap: 32/32 created, the 33rd refused with the "identity storage full"
  text, device healthy at cap (nvs 609/756), full cleanup to zero.
- ✔ All of the above SILENT after the pairing press — this run caught and
  then verified the fix for `policy.rs check()` returning ButtonRequired
  for slot-listed extensions (a listed method + auto_approve now defers to
  `evaluate_slot_policy`; consent is the button-confirmed ceiling install).
  First attempt burned a thumb on ~35 per-request prompts.
- Chaos power-cut runs, same day (T-Display, live cable yanks during
  registry churn — derive/remove bursts at ~5 ops/s): two cuts at distinct
  points (mid-derive-burst; at the removal boundary), and after each the
  board booted to a CONSISTENT registry — 3 masters, the migrated persona,
  no duplicate pubkeys, mid-flight personas landing atomically on one side
  of the cut. A cut-adjacent removal resumed invisibly from its journal at
  boot. Honest scope: hand-timed pulls sample arbitrary cut points; the
  per-step cut coverage lives in the host models
  (`persona_pack` cut-after-every-step tests), which these runs corroborate.
- Sapwood store-path click-through equivalent, same day: 5/5 on the Heltec
  via a vitest harness driving the EXACT store functions the Identity/Device
  panels call (real SerialTransport over node-serialport; only the Web
  Serial chooser and DOM clicks bypassed): pairing recognition without a
  fresh ceremony, create, rename, remove with same-key re-derive, and the
  gauge from live firmware stats. The harness caught a real bug on the way:
  an existing pairing skipped session auth, refusing the first persona
  action of any fresh browser session (fixed, sapwood 4a660bc).
- **CP1: SIGNED OFF.** Every §9 behaviour is hardware-verified on both
  board classes. The only untested residue: literal DOM clicks/Chrome Web
  Serial (thin, type-checked), and a hand-timed cut during a first-boot
  MIGRATION (host cut-models cover it; revisit if another legacy-persona
  board appears).

## 10. Path B family recovery — words-only enrolment (bench-run 2026-08-14)

Sapwood-side Phase 2 of the family-bunker plan: rebuild a family onto the
signer from the guardian's recovery words plus the encrypted roster on the
sync relay. Zero firmware changes — the run exercises the existing 0x10
NIP-46 path (`heartwood_derive_persona`, `heartwood_rename_persona`,
`nip44_decrypt`) behind the Sapwood manager slot policy.

Bench record — 2026-08-14 evening, Heltec V4 v0.16.0 (wifi-standalone,
vault-encrypted at rest), harness `sapwood/hardware-recovery.test.ts`
(vitest over node-serialport driving the exact wizard store functions):
**6/6 PASSED**, one button press total (the manager-pairing ceiling).

- Throwaway guardian: fresh 12 words each run; the host derives the whole
  family (same maths as My Signet), publishes a real `signet:dependants`
  kind-30078 roster to the relay, self-encrypted to the natural person, and
  verifies it by fetch-back before touching the device.
- Provision rode the wifi-standalone REBOOT semantics (master-set changes
  reboot the signer to re-subscribe): port reopen, SESSION_AUTH +
  VAULT_UNLOCK (slow unseal), then a CONNSLOT_LIST poll until the relay
  loop serves USB again. Same ride after each cleanup removal.
- Natural-person parity: the on-chip derive matched the host derivation
  from the words byte-for-byte, then the signer decrypted the fetched
  roster itself (target = peer = NP; the key never left the chip). The
  widened manager ceiling (now including `nip44_decrypt`) upgraded and
  enforced as designed.
- Enrolment: 7 identities (guardian persona + professional blind, two
  dependants' np/persona, one extra) all derived on-chip and verified
  against the roster's expected pubkeys; display-name renames applied and
  visible in the registry; 1 view-only record correctly reported as
  unrecoverable. Cleanup removed personas, revoked the pairing, and removed
  the bench master — board back on its original master set.
- Bench-infrastructure gotchas (not firmware): sapwood's unit-test
  `InertWebSocket` stub must be swapped for a real `ws` client in the
  hardware config (vite's browser resolve condition serves ws's throwing
  shim unless aliased to `ws/index.js`); nostr-tools `publish` can resolve
  with a "connection failure:" string, so the roster publish is only
  trusted after a fetch-back.
- Noted for a later firmware cycle: some button-approval windows (e.g. the
  CONNSLOT_UPDATE ceiling confirm) run their timeout without the usual
  countdown graphics.

### CP2: SIGNED OFF (joint gate closed 2026-08-15)

Both halves of the spec §12 CP2 checkpoint have now run on real hardware:

- **Path B (words-only, this repo's half):** 6/6 above (2026-08-14).
- **Path A (live phone, app side):** passed 2026-08-15 on the orange
  T-Display (0.16.0, last-green c064029) — full family enrolled 6/6 with
  the one-way strip, every derived npub matching the manifest, venue-entry
  NP signing on-device, persona kind-0 publish/retract on the persona
  slot, and a child app re-paired straight to the device via a
  persona-addressed bunker URI and signing (five child-authored events
  verified on the relay, no guardian phone in the loop). Full record: the
  CP2 sign-off note in the signet-app branch doc.

Firmware findings from the Path A run tracked as #64 (approval window
blocks the transports; unapproved sign_events serialise), #65
(unprovisioned board watchdog reboot on idle serial) and #66 (first-boot
setup screen rejects SET_NET_CONFIG). The persona-addressed pairing mint
(D2) is recorded in the signet-plans design doc.

## 11. C4 escalation + C5 audit rail (v0.17.0; button-free half bench-run 2026-08-15)

Firmware under test: `heartwood-esp32` 0.17.0 (C4 park/notify/resolve,
C5 gift-wrapped audit rail, countdown bar on every approval window).
Driver: `sapwood/hardware-escalation.test.ts` (committed), run with
`npx vitest run --config vitest.hardware.config.ts hardware-escalation.test.ts`.

### 11a. Autonomous half — PASSED 5/5, twice, desk Heltec V4 (2026-08-15, no button presses)

- App-only reflash to 0.17.0 over USB-JTAG (`espflash save-image` +
  `write-bin 0x10000`; this board carries the single-factory table, so no
  otadata dance), vault re-unlock, relay loop re-served — FIRMWARE_INFO
  confirms the running version.
- Bench-manager pairing (slot 6, CP1) still drives the registry silently:
  `natural-person` and `dependant-9-np` derived over NIP-46-USB.
- A fresh `CONNECT_SAFE` slot (bridge-session create, no button) paired
  over the live relay (`connect` echoes the secret) and a `nip44_encrypt`
  addressed to the dependant persona auto-approved — the policy-decided
  outcome the C5 rail exists to record.
- The C5 kind-1059 wrap arrived on the same relay addressed to the
  guardian NP, was decrypted BY the signer (NP persona as its own
  oracle over the same client slot: wrap layer peer = ephemeral author,
  seal layer NP⇄NP), and matched the ratified §2 shape exactly: rumor
  kind 31000, author NP, empty content, computed id, no sig; tags
  `t:audit`, `d:<dep>:<created_at*1000+seq>`, `method:nip44_encrypt`,
  `outcome:auto-approved`, `p:<peer>`; seal kind 13 SIGNED by the real
  guardian NP key (verifies), wrap by an ephemeral key (verifies), no
  expiration on an audit wrap, request-derived stamp, seal/wrap jitter
  only backwards.
- Cleanup: slot revoked, bench personas removed, registry byte-identical
  to the pre-run state.
- Quirk found (minor, tracked): PROVISION_LIST can serve one stale
  persona row immediately after `heartwood_remove_persona`; the next
  list corrects itself. The bench sweeps until stable.
- Harness gotchas: kind 24133 is ephemeral (forward-only — poll-based
  fetch impossible); the pinned nostr-tools `subscribeMany` takes ONE
  filter, not an array (an array becomes a REQ the relay NACKs with
  "could not parse command"); the bench subscribes with raw WebSocket
  REQs and publishes via SimplePool.
- **Countdown bar visually confirmed 2026-08-15 on the T-Display**
  (0.17.0, two-button board): the SET_BRIDGE_SECRET approval drew the
  draining bar with the `hold lower=yes up=no` hint, and the hold
  progress ran to an approve. Same pass surfaced the next polish item —
  change SUCCESS messages were rendered on the red `show_error` fault
  screen ("Bridge secret set!", "PIN set!", "Unlocked!" etc.); all now
  use the styled green `show_change_done` card (DONE header + title +
  hint, network-card framing), verified live on the T-Display.
  Bench access note: the T-Display's bridge secret was re-keyed under
  physical approval to `~/heartwood-bench/tdisplay-bridge.secret`, so
  future benches can open a session on this board. The desk Heltec still
  runs the pre-success-card 0.17.0 build — reflash it at the §11b
  session.

### 11b. Interactive half — PASSED 2026-08-16 (steps 2–9 + 11, machine-driven; T-Display pass owed for CP5)

Escalation flags can only be installed by an operator (`create_client_v2`
/ `update_client` / `resolve_approval` policy writes) or a button-confirmed
USB `CONNSLOT_UPDATE` (0x17.0 carries `escalate`, `petition_on_deny`,
`audit_child_wrap`, `bound_identity`), so this half cannot run unattended:

1. **Flag a slot**: CONNSLOT_UPDATE with `{"escalate": true}` on a
   dependant-bound client slot — button-confirm; check the prompt now
   draws the countdown bar (the §10 gap this cycle fixed) and says
   "family" in its change list.
2. **Fast path**: client sends an interactive request → device parks
   (no button window, loop stays live), kind-31001 `t:approval` notice
   arrives at the guardian NP (24 h expiration on the wrap, `park`,
   `client`, `identity`, `method`, `k`, `park-ttl` tags); operator sends
   `resolve_approval {park, action: approve-once}` within the client's
   wait → original request completes, response `{"park":"live",
   "applied":"completed"}`, C5 records `approved`.
3. **Slow path**: park again, let the client time out, resolve after →
   `{"park":"live","applied":"completed"}` still publishes the (ignored)
   response; the client's RETRY sails through on the transient allow.
4. **Expired park**: resolve after the 600 s TTL →
   `{"park":"expired","applied":"window"}`; retry sails through.
5. **Reboot with parked requests**: power-cycle mid-park; the verdict
   after reboot resolves cleanly `{"park":"expired","applied":"none"}`.
6. **approve-remember**: verdict carries `policy` → slot policy replaced
   durably (verify via `list_clients`: flags echo back), retry silent.
7. **deny**: parked request NACKed `user denied`; C5 records `denied`.
8. **Petitions**: strict-deny slot with `petition_on_deny` → repeated
   asks coalesce (`count` climbs), 7-day expiration, deny stays enforced.
9. **Child wrap**: slot with `audit_child_wrap` + `bound_identity` set to
   the dependant → the same rumor arrives wrapped to that slot's client
   pubkey as well.
10. Run the pass on the T-Display too before calling CP5.
11. **D2 persona-addressed mint** (operator channel, no button):
    `create_client_v2` with `params.identity` = a dependant persona →
    returned `bunker_uri`/`npub_hex` addressed to the persona and
    `bound_identity` defaulted to it; a client pairing on that URI gets
    `get_public_key` = the persona. `client_uri` with `params.identity`
    re-issues an existing slot's URI persona-addressed. `nostrconnect_v2`
    with `params.identity` publishes its connect ACK authored BY the
    persona (the app pins the persona as its signer). A persona of a
    different master, or junk hex, is rejected without touching the slot
    table. Gate on `pairing_identity_v1` in `get_status.capabilities`.

### Bench record — 2026-08-16, desk Heltec V4, machine-driven over the operator channel

One button press total (SET_OPERATOR install of a fresh bench operator key —
`scripts/set-operator.mjs`, key files in the bench folder). Everything else ran
headless over kind 24134 (`~/heartwood-bench/mgmt-request.mjs`) plus a bench
NIP-46 relay client (`nip46-client.mjs`), with the serial tap as the
machine-verifiable witness. Steps 2–9 and 11 PASSED:

- **Step 1 (flags install)**: via operator `create_client_v2`/`update_client`
  rather than the button-confirmed CONNSLOT_UPDATE (that variant and its
  countdown bar were already confirmed on the T-Display, §11a). Semantics
  pinned on hardware: a strict slot's out-of-ceiling kind is a strict DENY
  (petition territory), the parking tier is an in-ceiling kind with
  `auto_approve: false`; the exact envelope accepts only TOFU-safe methods,
  so a manager slot (heartwood_* extensions) is minted v1 + legacy
  `update_client` widen.
- **Step 2 (fast path)**: parked (serial: "parked interactive sign_event …
  awaiting guardian verdict"), loop stayed live (operator `get_status`
  answered mid-park), notice published; verdict `approve-once` at ~8 s →
  client received the persona-signed event at 13.6 s, well inside its wait.
  Notice unwrapped via the NP oracle: rumor kind 31001, unsigned, tags
  exactly `t:approval / d:<client>:<seq> / park / client / identity /
  method / k / park-ttl:600`; wrap expiration 24 h.
- **Step 3 (slow path)**: client timed out at 110 s, late verdict →
  `{"park":"live","applied":"completed"}`, retry sailed through silently
  (881 ms) on the transient allow. Measured semantics: the approve-once
  allow is 600 s per (client, kind) — a second same-kind ask inside the
  window auto-signs rather than re-parking.
- **Step 4 (expired park)**: park left unresolved; sweep logged "park for
  sign_event expired unresolved" at TTL; verdict after →
  `{"park":"expired","applied":"window"}`; retry sailed (1.1 s).
- **Step 5 (reboot mid-park)**: app-only reflash as the power-cycle; park
  cleared; post-reboot verdict → `{"park":"expired","applied":"none"}`.
- **Step 6 (approve-remember)**: verdict carried a full v2 policy → parked
  client completed at 13.3 s, policy replaced durably (list_clients echoes
  kinds/auto/escalate/petition/bound_identity exactly), follow-up sign
  silent at 828 ms.
- **Step 7 (deny)**: parked client received "user denied" at 11.2 s;
  verdict answered `{"park":"live","applied":"none"}`.
- **Step 8 (petitions)**: three out-of-ceiling asks → three `unauthorised`
  (~1.1 s each, deny enforced), three petition notices coalescing on one
  replaceable `d` (`<client>:<kind>`) with `count` climbing 1 → 2 → 3;
  wrap expiration ~7 days.
- **Step 9 (child wrap)**: `audit_child_wrap` + `bound_identity` → one
  silent in-policy sign fanned the same rumor to BOTH the guardian NP and
  the child slot's client pubkey. The child copy was decrypted host-side
  (client key held): seal kind 13 signed by the real NP (verifies), rumor
  kind 31000, unsigned, `t:audit / d:<dep>:<stamp> / k:30078 /
  outcome:auto-approved`.
- **Step 11 (D2 mint)**: all assertions above ran verbatim — mint addressed
  to the persona, `bound_identity` defaulted, `get_public_key` = persona
  over the minted pairing, junk hex / cross-master persona / v1-with-identity
  all rejected cleanly.
- Step 10 (T-Display pass) still owed before CP5.

**Findings:** (a) #67 — a dependant persona whose registry chunk write
failed at derive time was served all session then evaporated at reboot
(the derive had answered success); the free-entry count looked healthy, so
suspect blob-page pressure on this board's legacy 24K NVS. (b) Fixed on
main same day: a persona persisted by the management path's retry hook
(park completion) never joined the live `#p` filters until reboot — the
NP oracle was unreachable mid-session because of it. (c) Creating an 11th
connection slot failed cleanly at NVS persist ("could not persist client
creation; request was not applied") with a held rollback — the practical
slot ceiling on the legacy table sits below MAX_CONNECT_SLOTS. Cleanup:
bench slots revoked (NVS 548/756 used, better than found);
`natural-person` deliberately left registered — C4 notices wrap to it, so
the guardian NP should stay addressable.

## 12. Non-blocking approval cards (#64; added 2026-08-16, not yet bench-run)

Firmware under test: the WiFi-standalone signer after #64 — an interactive
ask no longer blocks the relay loop. The card is held and serviced from the
loop, the hold is measured by the button sampler thread, and same-client asks
for the same identity collapse onto one card. Bench this on the desk V4 in
WiFi-standalone mode, vault unlocked.

**Most of this is machine-driven.** `scripts/bench-approval-cards.mjs` runs
steps 1, 2, 6, 8, 9, 10, 11, 14 and 16 over the operator channel with no
button presses at all — it mints a disposable TOFU slot, raises cards, probes
the cable and the relay while they are up, and revokes the slot afterwards:

```bash
node scripts/bench-approval-cards.mjs --master <npub>          # everything
node scripts/bench-approval-cards.mjs --master <npub> --only usb
```

Note it mints with legacy `create_client`, deliberately. Naming `sign_event`
in an operator-installed v2 exact policy IS the operator approving it, so a v2
slot answers "signing pre-approved by operator" and auto-signs — no card ever
appears, and every liveness probe would pass against a signer that never
stopped. The script asserts `signing_approved: false` at mint for that reason.

Only the button steps (3-5, 7, 12, 13) and the T-Display pass (15) need a
person at the desk. The individual tools are `scripts/nip46-client.mjs`,
`scripts/mgmt-request.mjs`, `scripts/fetch-events.mjs` and
`scripts/device-status.mjs` if a step needs driving by hand.

### Baseline before the fix — 2026-08-16, desk Heltec V4 on 0.17.0

Run against the pre-#64 firmware to prove the harness measures the right
thing. All three of the issue's bullets reproduced:

| Step | Result | Measured |
|------|--------|----------|
| 1 cable under a card | FAIL | 4 probes, worst 10090 ms (want < 6000) |
| 2 relay under a card | FAIL | 2 probes, neither answered within 12 s |
| 6 card expires | PASS | `timeout` after ~32 s — the control |
| 8 batch shares a card | FAIL | three same-kind asks answered **64 s apart** — a window each |
| 9 one expiry answers all | FAIL | three separate `timeout`s, not one decision |
| 10 second client waits | PASS | A answered, then B 32 s later — ordering already holds |
| 11 caps refuse | FAIL | 0 of 10 answered busy; all ten queued and ran a window each |
| 14 late reply stamp | FAIL | reply `created_at` 0 s after a request answered 32 s later |

Step 8's 64 s is issue #64's second bullet on hardware: two full serialised
windows for what the operator sees as one decision. Every FAIL above must
flip on the fixed firmware, with 6 and 10 staying green.

Step 11 is slow to run against pre-#64 firmware for the same reason — ten
queued asks take a window each, so the phase spends five minutes draining
before it can clean up. That is expected, not a hang.

### Bench note — run the machine-driven phases unattended

Part-way through the same session the desk V4 began answering button-required
requests ~5 s after each arrived, where earlier ones had sat out their full
window. The serial tap:

```
15:54:12.985 NIP-46 request: method=sign_event id=2bb067e3 master_slot=0
15:54:18.492 sign_event: approved
```

**It was the operator pressing the button.** They were at the desk and
approved each card as it appeared — the device was working exactly as
designed. The first reading of this log was that GPIO 0 must be stuck low,
because `sign_event: approved` needs two continuous seconds of it and no
press, wake or carousel line appears nearby. That reasoning was wrong: a
person pressing the button produces the same log, and the absent lines only
mean the panel was already awake. The same mistake was made earlier in the
session over SET_OPERATOR ("timeouts NACK as denied"), and it has the same
root — inferring a fault from timing when the real variable is whether
somebody is standing there.

The lesson that survives is about the harness, not the hardware:

- **Run the machine-driven phases unattended.** Every one of them measures
  what the signer does with a card *nobody answers*. A helpful press turns a
  batch-collapse check green whatever the firmware does.
- On pre-#64 firmware a press is doubly misleading: the first approved
  `sign_event` upgrades the slot to signing (TOFU), so the rest of a burst
  auto-signs and lands together — which looks exactly like the batch collapse
  being tested. Only an unpressed run tells collapse from that upgrade.
- `bench-approval-cards.mjs` raises one card at the start and aborts if
  anything answers it, naming both possible causes. If that fires because you
  pressed, just let the next run alone.

The point of every step is that **the rest of the device keeps working while
the card is up** — that is the whole fix, and it cannot be seen from the card
itself.

1. **Cable stays live under a card.** Send a `sign_event` on a slot that needs
   the button. While the card is on screen, run `device-status.mjs` over USB:
   it must answer within a second or two. Before #64 it answered nothing until
   the card resolved.
2. **Relay stays live under a card.** With the card still up, watch the relay
   with `fetch-events.mjs --live`: the signer must keep answering other
   traffic (a `get_public_key` from a second, auto-approved client returns
   while the card waits).
3. **Approve.** Hold the button 2 s. Card shows the fill bar, then APPROVED,
   then the SIGNED confirmation card; the response publishes and the event
   verifies on the relay.
4. **Deny by early release.** New ask, press and release inside 2 s: answers
   `user denied` promptly.
5. **Deny by B (two-button boards).** New ask, press B: answers `user denied`.
6. **Expiry.** New ask, touch nothing for 30 s: the terminal "Expired"
   card appears and the client gets `timeout`.
7. **Fast hold between passes.** Press and hold for ~2.5 s in one motion,
   releasing quickly. The relay loop only samples once a second, so this is
   the case the sampler thread exists for: it must approve, not be missed.
8. **Batch collapse.** Fire 3 `sign_event`s of the **same kind** back to back
   from one client on a slot that needs the button. One card appears, showing
   the count (`app x3`) and that kind; one hold answers all three, and three
   signed responses publish. Then repeat with **mixed kinds**: those must NOT
   collapse — each kind gets its own card, because the card can only name one.
9. **Batch fast-deny.** Repeat step 8 and deny once: all three answer
   `user denied` — not three separate windows.
10. **Second client queues.** With a card up from client A, have client B ask.
    B waits; when A's card resolves, B's card appears with a full window.
11. **Busy refusal.** Push past the caps (9+ asks from one client, or more
    than 4 other clients waiting): the extra asks answer "signer is busy with
    another approval; retry shortly" rather than the device growing RAM.
12. **Press during a card is not a carousel page.** With a card up, a short
    press must not page the idle carousel — it belongs to the decision (and,
    being under 2 s, denies).
13. **Card wins the screen.** With a SIGNED confirmation card still held from
    an earlier sign, a new ask must take the screen immediately.
14. **Reply timestamps.** After a 25-second-held approval, check the response
    event's `created_at` on the relay: it must be within a second or two of
    when the button was pressed, not of when the request arrived.
15. **T-Display pass** of steps 3-7 before CP5 (B-button path is board-specific).

16. **USB signing does not steal the screen.** With a relay card up, send a
    NIP-46 sign request over the cable: it must be refused with
    `approval on screen` rather than painting over the card. The card then
    resolves normally, and the same USB request succeeds once it is gone.

Regression watch, all still on the USB-bridged tier, which deliberately keeps
the blocking loop (the host is waiting on the reply frame): a USB `sign_event`
approval, a `SET_NET_CONFIG` confirmation and a factory-reset confirmation must
behave exactly as before.

## 13. Bearer-note locker (added 2026-08-18; relay-path half bench-run same day)

**Bench record — 2026-08-18, Heltec V4 (16 MB, bench unit), firmware
0.17.0+note-locker (main + IDLE0-yield fix), app-only flash into the new
`partitions-v4-16mb-legacy-nvs-bigapp.csv` layout (4 MB single app slot —
the release app outgrew the 2 MB OTA slot, see that CSV's header; table +
otadata-erase + app written 0x8000/0x414000/0x10000, all live NVS/config
preserved, verified by masters and pairings surviving).**

Bench-found bug, fixed and verified in-session: the nk mint's PBKDF2 runs
starved the IDLE0 task watchdog (two task-wdt reboots, backtrace into
`seed_cipher::derive_km ← sync_sealed`); `wdt::feed` alone was insufficient
— the fix yields (`FreeRtos::delay_ms(20)`) beside every KDF feed in
`notes::sync_sealed` and `pin.rs`'s per-slot loop. After the fix: unlock →
`[notes] sealed state in sync` → relay subscribed, no watchdog. The nk blob
persisted (NVS 550 → 555 entries). Neither crash tore any state — verify-
before-write held both times. Also observed (pre-existing, not ours):
"Persona chunk 0 short (1 of 2 entries)" on this board's registry.

- [x] Item 13 PASS: 0x70 in wifi mode → NACK `use heartwood_note_* over
      the relay` (exact string).
- [x] Item 14 PASS (notes-held half): SET_PIN → NACK `at-rest changes need
      USB mode while notes are held`, no card, no state change. No-notes
      half not run.
- [x] Item 15 PASS: bound client (fresh legacy slot) round-tripped
      heartwood_note_new (701 ms, hash-only), _confirm, _list (one
      CONFIRMED note, no secrets in any response), _export; an unbound
      fresh client got `unauthorised` for _list. Not exercised: _import,
      _new_pair, _spent, _discard.
- [x] Item 16 PASS, both halves: unattended export card timed out (~30 s)
      with `timeout` and the note untouched — twice; a measured ~5 s hold
      released `k1` — twice (serial log: card raised, "dispatching on a
      hold already completed"). EXTRA, worth keeping: the approve-once
      transient window from a completed export hold did NOT silently
      release a repeat export — the next ask raised its own card. The
      CRITICAL auto-approve-slot variant is NOT yet run (needs an
      operator-installed exact policy naming the method).
- [x] Item 17 PASS: two parallel exports collapsed onto one card ("joins
      the open approval card (2 asks)" in the log); a single hold answered
      both; an unanswered collapsed pair timed out as one card.
- Item 7 PARTIAL: nk minted, wrapped, verified and persisted on real
  flash; the note created after key-set is sealed-on-write, but the
  flash-dump HWNS/no-plaintext check is not yet run.
- Item 8 second half PASS (incidental, same evening): after a reflash +
  power cycle the sealed note survived, the unlock unwrapped the nk and
  `[notes] sealed state in sync (1 note(s) under the note key)` reported
  it; heartwood_note_list over the relay then returned it intact. Locked
  get_info / NACK-"locked" checks still not run.
- Size diet verified on this board same evening: common cert bundle +
  no-SoftAP + no-IPv6 (sdkconfig.defaults) took the release app from
  2,105 KB to 1,990 KB — back inside the 2 MB OTA slot with ~107 KB
  headroom. "Certificate validated" + TLS + subscribe + a relay note_list
  all confirmed on the trimmed bundle against the board's relay 1.
- Items 1–6, 8–12 and the no-notes half of 14: NOT YET BENCH-RUN (USB-mode
  items need the board switched to usb mode; sealing round-trip items need
  a reboot/unlock cycle with notes held).

Firmware under test: the note locker — LUD-25 bearer-note custody over the
`FRAME_TYPE_NOTE_CMD` (0x70) USB frame, lnurl-vault JSON command set, notes
sealed at rest under a note key wrapped by the same PIN/vault secret as the
seeds. Design and decisions: docs/plans/2026-08-18-note-locker-goal.md.
Drive every step with `scripts/note-cmd.mjs` (node-serialport, no
reset-on-open); gated commands wait on a 30 s approval card.

All items NOT YET BENCH-RUN.

USB tier, unlocked, no at-rest:

1. `get_info` answers version/board/storage/counts; `new_secret` then
   `confirm` then `list_notes` shows one CONFIRMED note. NOT YET BENCH-RUN.
1a. Cable identity, including while PIN-locked: send
    `{"cmd":"identify","nonce":"0123456789abcdef0123456789abcdef"}` and
    verify the returned 64-hex-character `pubkey` and 128-hex-character `sig`
    over `lnurlvault-id-v1 || 0x00 || nonce`. A fresh nonce must yield a
    verifiable proof from the same pubkey; a different test board must have a
    different pubkey. After a full factory/PIN wipe and reprovisioning, the
    old pubkey must no longer verify a new proof. Do this only on a
    non-production USB board: it is a trust-on-first-use board identity, not a
    Nostr identity, note key, or firmware-signing key. NOT YET BENCH-RUN.
1b. `{"cmd":"get_info","tag":"a1"}` comes back carrying `"tag":"a1"`, and the
   same `get_info` with no tag comes back with no `tag` field at all. Then
   `{"cmd":"get_info","tag":""}` is refused `bad_request` and that refusal
   carries no tag. The point of the check on real hardware rather than in the
   native suite: the tag has to survive the framing, which is where a lost or
   torn reply happens in the first place. **PASSED 2026-09-06** (Heltec V4,
   USB mode): `bench-zulu` echoed verbatim; no tag leaves the reply with no
   `tag` field; empty and 33-byte tags both refused `bad_request` with no tag
   on the refusal; and the tag is echoed on error replies too (a card that
   timed out came back carrying its tag). The straggler case turned up for
   real in passing: a client with no tag filtering picked up the previous
   request's late reply, which is precisely what the field prevents.

1d. Idle locker summary: on a non-production board, short-press through the
   four idle pages in both USB and WiFi-standalone modes. The fourth page is
   `NOTES`, with only `held`, `received` and `pending` counts plus `4/4`.
   Create one test secret and confirm it: before confirmation the card must
   agree with `get_info` that one note is held and one is pending; afterwards
   it must show one held and zero pending. Receive one disposable test wrap
   and confirm that `received` advances. The card must show no amount, mint,
   sender, note id or secret, and a sealed-at-rest record must remain included
   in `held` before unlock. NOT YET BENCH-RUN.

1c. LUD-25 seed-recoverable note secrets, end to end. **PASSED 2026-09-06**
   (Heltec V4, USB mode, after the `Storage` delegation fix in #109 — before
   it, `provision_cash_node` failed `storage_full` on a board with 156 free
   NVS entries, because the write never reached NVS at all):
   `provision_cash_node` with `lnurlcash-conformance` 0.7.0's own domain node
   for `mint.example` raised a held-button card and persisted;
   `new_secret --host mint.example` derived index 0 to
   `h=7db9da2845cd45c1c3c2e302d6135da46823e245f756b830ef59ac324b769e02`,
   byte-identical to that vector's published value, from 64 bytes the device
   treats as opaque; the counter advanced 0 to 1 and survived a reboot; and a
   refusal raised before an index is taken (`admit_creation`, locker at
   `MAX_NOTES`) burnt no index.

   Index 1 followed on the same board once `MAX_SPENT` and the mint-path
   eviction landed: `h=99b98cb845940e0d6401e176aaca1446365aa315201803861e17f3c530ed1dcf`,
   again byte-identical to the published vector, with the ladder at
   `next_index: 2`. The mint that produced it is itself the proof of the
   eviction fix — the locker was at `MAX_NOTES` and the same call had returned
   `storage_full` minutes earlier.
2. `export_secret` raises a card headed `RELEASE NOTE` whose title is the
   money — `<amount> @ <host>`, the action having moved into the header so
   both title lines are available to the amount and the mint — hold
   approves and returns 64-hex `k1`; short press denies (`user_declined`);
   unattended card times out (`timeout`) with the note untouched. NOT YET
   BENCH-RUN.
2b. Amount rendering, on the panel, against dni's rules
    (`common/src/note_fmt.rs`, mirroring lnurl-vault's
    `src/proto/note_display.h`). Confirm a note at each of these and read
    the RELEASE card: 1 000 msat shows `1 sat` (singular), 21 000 shows
    `21 sats`, 2 100 000 shows `2 100 sats` (grouped, so it cannot be
    misread as 21 000), 999 shows `999 msat` and NOT `0 sats`, 1 999 shows
    `1 999 msat`. Then confirm one against a long host
    (`mint.forgesworn.example.com/u/alice/w`): the amount must be complete
    and unclipped; the host shortened out of the MIDDLE with a leading `..`
    so that both the registrable domain with its TLD and the whole withdraw
    path survive (PR #77 — two tenants of one mint must never draw the same
    card); and on the 128 px Heltec the amount and the host must fall on
    separate lines rather than one centred line running off both edges.
    Confirm a second note at `.../u/bob/w` and check the two cards differ.
    NOT YET BENCH-RUN.
3. Destructive gating: `mark_spent` / `discard` / `rename` / `delete` each
   raise a card; wrong-state commands answer `invalid_state` with NO card
   (watch the OLED; the serial answer alone does not prove it). Run the
   `mark_spent` here on a note this session has NOT just exported, or it
   rides that export's hold and shows no card by design (#129, section 17).
   NOT YET BENCH-RUN.
4. Full spend shape: `import_secret` (mint preimage) → `new_secret` rotate →
   confirm → mark_spent → `new_secret_pair` split → confirm both →
   mark_spent → delete housekeeping; counts and states correct throughout.
   NOT YET BENCH-RUN.
5. Cap refusal at 16 notes (`storage_full`), and a re-import of a held
   secret returning the existing id with nothing restated. NOT YET
   BENCH-RUN.
6. Backup exclusion: BACKUP_EXPORT with notes held, restore onto the same
   board after a wipe — pairings return, notes do NOT, and nothing in the
   backup file contains a note secret. NOT YET BENCH-RUN.

Sealing (enable at-rest with notes held):

7. SET_PIN (or VAULT_SET) with notes held seals them: power-cycle, dump the
   `hw_notes` namespace — every note blob starts `HWNS`, an `nk` blob
   exists, no plaintext `HWNB` remains. NOT YET BENCH-RUN.
8. Locked boot: `get_info` answers with `note_count` including sealed notes;
   every other note command NACKs with reason `locked`. After PIN_UNLOCK /
   VAULT_UNLOCK (expect one extra PBKDF2 run in the unlock time), the same
   notes list and export correctly — the seal round-tripped real money.
   NOT YET BENCH-RUN.
9. PIN change with sealed notes: notes remain readable after unlock with the
   NEW pin (the note key was re-wrapped, not regenerated). NOT YET
   BENCH-RUN.
10. Disable at-rest: notes return to plaintext `HWNB`, `nk` removed,
    everything still spends. With a note this boot cannot read (for
    instance one written by a newer firmware), SET_PIN or VAULT_SET with an
    empty payload instead NACKs with reason `at-rest stays on while notes
    cannot be read` before any card, the seeds stay sealed, `nk` stays, and
    `get_info` carries `unreadable_count` (note_count plus it reaches 16
    before `storage_full`). NOT YET BENCH-RUN.
11. Torn-enable self-heal: cut power between the seed-seal and note-seal
    passes (or flash a state with sealed seeds + plaintext notes + no
    `nk`); the next unlock seals the stragglers without losing any. NOT
    YET BENCH-RUN.
12. Power-cut during a split (between `new_secret_pair` and `confirm`):
    reboot, unlock — the PENDING pair is still there, never auto-discarded,
    and the wallet-side confirm/discard converges. NOT YET BENCH-RUN.

WiFi-standalone tier:

13. Every 0x70 frame NACKs with reason `use heartwood_note_* over the
    relay` (the frame surface is USB-mode; the locker itself is served as
    NIP-46 extensions there — items 15–17). NOT YET BENCH-RUN.
14. With notes held (notes this boot cannot read count), SET_PIN and
    VAULT_SET over the cable NACK with reason
    `at-rest changes need USB mode while notes are held`; with no notes
    they behave as before. NOT YET BENCH-RUN.

Relay path (`heartwood_note_*`, advertised as `note_locker_v1` in
get_status and in heartwood_capabilities; drive with the
scripts/nip46-client.mjs conventions):

15. From a bound slot: `heartwood_note_list` / `_new` / `_confirm` /
    `_import` round-trip over the relay with no button; an unbound client
    gets `unauthorised` for every note method. NOT YET BENCH-RUN.
16. `heartwood_note_export` raises a card and waits (deferred — the relay
    loop stays live underneath, same as a #64 sign ask); hold approves and
    the result carries `k1`; deny and timeout answer as errors. CRITICAL:
    repeat on a slot whose policy names the method with auto-approve — the
    card MUST still appear (pinned always-ask; a silent export here is a
    security regression, stop and file). NOT YET BENCH-RUN.
17. Same-method batch collapse: several `heartwood_note_export` asks from
    the same client collapse onto one card whose single hold answers the
    batch; a concurrent `sign_event` ask gets its OWN card — one hold must
    never cover both a signature and a disclosure. BENCH-RUN 2026-08-21
    (web wallet collecting three notes) and it exposed a lie: the card
    read `RELEASE NOTE / 12 sats` while the hold released three notes
    worth 1,110 sats. Now: a batched note card reads `RELEASE 3 NOTES /
    1 110 sats @ <host>` (or `@ 2 mints`), the count and total re-drawn as
    each ask joins, and a join DISARMS the card so a press already under
    way is discarded and the operator presses again on the card that names
    the batch. Sends to different recipients never share a card. Verify:
    collect three notes from the web wallet; the card must name `3 NOTES`
    and the sum before you hold, then `SPEND 3 NOTES` the same way. The
    firmware logs the wording each join produced, but since #113 that log
    reaches only a console build, so on a standard build this needs eyes on
    the panel. Seen on the v4 board 2026-08-21
    21:27 UTC, and the hold that followed answered both asks:
    `joins the open approval card (2 asks); card reads 'RELEASE 2 NOTES'
    / '24 sats @ mint.forgesworn.dev/w'`.

Regression watch: a USB `sign_event` approval and a factory reset must behave
exactly as before; FIRMWARE_INFO's nvs entry stats now include the
`hw_notes` namespace's usage.

### Locker capacity, measured 2026-09-06

The bench V4 sits AT `MAX_NOTES` (16). Fifteen of those slots held SPENT
records — `mint.forgesworn.dev` (sunset 27 Aug) and `moneyer.dev` — against a
single live CONFIRMED note of 994,000 msat. `admit_creation` then refuses every
new mint with `storage_full`, which is correct behaviour but means the device
had been one note away from refusing all along, in ordinary use, with nothing
saying so.

This was issue #96 (spent records prunable only over a cable, and not at all in
WiFi mode) biting in practice rather than in principle. Freeing a slot cost one
held-button `delete` card per record, which is a poor answer for fifteen of them.

**Addressed the same day.** `MAX_SPENT` caps spent records at the spend
transition, and `evict_spent_for_room` now runs on the mint paths as well as
`receive` — the asymmetry was that a full locker accepted a note someone sent
it and refused to mint one of its own. Verified on this board: a mint that had
returned `storage_full` succeeded, `note_count` held at `MAX_NOTES`, and a
spent record gave way. The backlog drains one slot per mint rather than all at
once, which is deliberate: nothing removes a record the owner has not caused a
state change to.

**One path was missed, fixed 2026-09-12 (NOT YET BENCH-RUN).** `import_secret`
was the last creation path without the eviction, and it is the ordinary one:
the browser wallet pays the mint and hands the preimage over with
`heartwood_note_import`. So a locker that would happily mint still refused the
note the owner had just paid for. Verify on the board:

1. Get the locker to `MAX_NOTES` with at least one SPENT record in it. Four
   is the most it will hold now, so mint, `confirm` and `heartwood_note_spent`
   four notes, then fill the rest with live ones.
2. Note the id and `updated_at` of the oldest spent record from
   `heartwood_note_list`.
3. Pay a small note at the mint from the web wallet and let it import. The
   import must SUCCEED, not answer `storage_full`.
4. `heartwood_note_list` again: `note_count` still `MAX_NOTES`, the new note
   present, and the record from step 2 gone. No CONFIRMED or PENDING note may
   have moved.
5. Replay the same import (the wallet re-sending it, or `note-cmd.mjs` run
   twice). It must return the SAME id, `created: false`, and `note_count`
   must not drop: the dedupe sits ahead of the eviction, so a replay never
   costs a record.
6. With sixteen LIVE notes and no spent record, an import must still be
   refused `storage_full`. Nothing here may evict money.

## 14. Bearer notes over Nostr (added 2026-08-21; NOT YET BENCH-RUN)

`note_wrap_v1` in get_status. A kind-1059 gift wrap addressed to a master
npub, carrying a kind-2525 rumor whose content is a LUD-25 note URL
(`common/src/note_wrap.rs`), puts a RECEIVE card up; `heartwood_note_send`
seals one of the locker's own notes to a recipient on-device and hands the
client an opaque wrap to relay. Drive the receive half with
`scripts/send-note-wrap.mjs` (or notecase `send <sats> --to <device npub>`);
the send half with `scripts/nip46-client.mjs --method heartwood_note_send
--params '[{"id":"<note id>","to":"<64hex>"}]'` from a bound slot, or
notecase `heartwood send`.

1. Wrap a test-mint note to the device's master npub while it sits on the
   relays with no host attached. Expect: panel wakes, amber card headed
   RECEIVE NOTE, first line `<amount> @ <host>`, second `from
   <npub8>..<npub8>`; no NIP-46 response is published to anyone. Hold:
   green "<amount> received / wallet collects it", back to idle after ~3 s;
   `heartwood_note_list` shows the note CONFIRMED with `from` set and
   `get_info.received_count` 1. Tap (B) or let it expire: nothing stored,
   count unchanged.
2. Replay: publish the SAME wrap again (relay replay, or two sessions).
   Expect no second card (`wrap_seen`). After a reboot it must NOT come
   back either: the hold went to the persisted ledger (`wrap_ledger`), and
   the connect-time catch-up REQ skips it before any decrypt. Same for a
   wrap the owner declined with (B). A wrap that merely lapsed DOES come
   back: at the next connect, and ten minutes after each lapse while the
   device stays up, until it is held or declined.
2a. Catch-up: power the device OFF, wrap a note to its master npub, wait
   for the relay to confirm, power ON. Expect the RECEIVE card within a few
   seconds of `subscribed on`, with no sender action. Then: with ONE held
   decision in the ledger, wrap a note, power-cycle, and confirm the REQ on
   the wire carries `"since":<mark - 172800>,"limit":16` and the card still
   comes up; with an empty ledger the REQ carries `"limit":16` and no
   `since`. The keepalive re-REQ 2 min later (40 s before 2026-10-08) must be back
   to `"limit":0`.
3. Not for us: a wrap to a persona pubkey, a kind-14 DM whose text has no
   note (or two), a wrap whose rumor claims a different author than the
   seal signer, and a rumor whose URL has no amount. Expect: silent drop —
   no card, no wake, and nothing new in `heartwood_note_list`. (A console build
   also logs one `[relay] gift wrap ... not for us / is not a note` line.)
2b. Trusted sender: `notecase heartwood trust <mint npub>` puts up a
   TRUST SENDER card (npub, both ends visible); hold. `heartwood trusted`
   lists it; it survives a reboot. A wrap sealed by that key now stores
   on arrival with NO card: a three-second "N sats received / from
   <host>" toast, and
   the ledger has it — `heartwood_note_list` shows it (reboot: no re-offer). A
   console build also logs `note ... received from trusted sender`. A wrap from anyone else still
   gets the card. A trusted sender is not bound by the 4-note letterbox,
   only by the locker's 16, and a spent record is not a note: with the
   locker full of spent notes, the next received note evicts the oldest
   spent one (seen live: sixteen collected zaps filled it and every zap
   after was deferred). With four received notes held, a fifth from
   the trusted mint stores; a fifth from a stranger is deferred (`dropped
   until there is room`), never silently lost, and arrives by itself once
   a collect frees a slot (seen on the bench: two deferred zaps landed
   380 ms apart the moment the collect finished). `heartwood untrust` needs no hold and the next wrap from
   that key gets a card again.
2c. Pair from a wallet: from a bound wallet (`notecase heartwood pair
   phone`, or the web wallet's Settings → Hardware signer → Pair another
   device). Expect a PAIR NEW WALLET card ("for 'phone' / it will see your
   notes"); hold. The response is a bunker URI whose relays match
   GET_NET_CONFIG and whose secret is fresh; a second wallet links with it
   and `heartwood notes` works there. An unbound client, or a USB NIP-46
   session with no client, gets `unauthorised`: there is still no way onto
   the device without a binding or the cable.
3a. From a stranger's client: on a phone running any NIP-17 client
   (0xchat, Amethyst), resolve the device's NIP-05, and DM it a note as
   plain text, once as `lnurlw://...`, once as bech32 `LNURL1...`, once
   with a `lightning:` prefix, once wrapped in a sentence. Expect the same
   RECEIVE card each time, with the sender's npub on it. A DM carrying two
   notes is dropped (`more than one note in the message`).
4. Letterbox cap: with MAX_RECEIVED (4) received notes held, a fifth wrap
   raises no card and `heartwood_note_list` still shows four received notes. (A
   console build also logs `letterbox full; dropped until there is room`.)
   Mark one spent over the relay: WITHOUT sending again, the catch-up
   re-runs and the fifth wrap's card comes up on its own. Also: two wraps
   in quick succession raise ONE card (`a note is already waiting on the
   button; wrap deferred`); settle it, and the second's card follows
   without anyone resending. A `sign_event` ask arriving behind a RECEIVE
   card still queues and gets its own card after it.
5. Collect: from notecase, `heartwood link <bunker>` then `heartwood
   collect`. Expect RELEASE NOTE card (amount @ host), hold; notecase
   claims it at the mint (the wrapped secret is now burned); SPEND NOTE
   card, hold; `heartwood_note_list` shows it SPENT.
6. Send: `heartwood_note_send` on a CONFIRMED note of the device's own.
   Expect SEND NOTE card, `<amount> @ <host>` / `to <hex8>..<hex8>`; hold
   returns `{"ok":true,"event":{...kind 1059...}}` and NO `k1` anywhere in
   the response; the note lists as CONFIRMED with `sent_to`. Repeat on the
   same note: `invalid_state` with no card. `heartwood_note_export` on it
   still raises a card (unsend path). A received note (`from` set) answers
   `invalid_state` to send with no card.
7. The wrap from 6, published to the recipient's inbox relays, opens in
   notecase (`inbox`) and on a second heartwood (RECEIVE card) — the same
   bytes, both ends.
8. Over USB, `{"cmd":"send",...}` on the 0x70 frame answers `bad_request`
   "send is not available on this surface" without a card.
9. Regression: a `sign_event` card, a non-note extension card and a C4 park
   all behave exactly as in §12; the REQ now carries a fourth filter and the
   keepalive re-REQ still lands (every 2 min since 2026-10-08, with the
   kind-0 filter at `"limit":0`, so no profile replay; edit the profile to
   see it arrive live).

## 15. Notes paid to the device's own keys (LUD-25 Part 2; added 2026-09-11, items 1, 2, 3 and 6's scan bench-run the same day)

Bench record, 2026-09-11, Heltec V4 (e8:f6:0a:c9:e7:b4), app-only flash of this
branch's release build, unlocked over WiFi, on real sats at moneyer.dev:
two operator names owned by the master npub pointed at its keys (one
kind-27235 hold each; the mint echoed the cx1, and both names share it). 21
sats to the first was minted to key 0 and stored with no card as `(its own
key #0)` from the trusted mint key. `heartwood address scan` found key 0 live and already held.
`heartwood collect <id>` released a ck1 on one hold, the mint burned the note
(`notes.state = burned`), SPEND NOTE on a second hold. Seen on the way: a
spent record stamped just after a reboot sorted as the OLDEST (the clock is
seconds since boot) and was the first trimmed; the store's stamps now never
go backwards (`NoteStore::stamp`).

`heartwood_note_address` and `heartwood_note_claim` in `heartwood_capabilities`.
A lightning address whose owner is a master npub can be paid to keys the
device derives from that identity key (`common/src/cash_key.rs`): seed =
HMAC-SHA256(identity key, `LNURLcash/nostr-seed`), then lnurl-wallet's
`m/139'/1'/d1..d4` for the mint. The mint holds only the watch-only `cx1`,
mints each payment to the next key, and wraps `https://<mint>/w?p=<cp1>&
amount=&sig=<cs1>&i=<index>`: no secret on any relay. Drive it with notecase
from a bound slot and a mint that pays names to keys (moneyer >= 0.13.1).

1. `notecase heartwood address keys <name> --mint <host>`, for a name the
   master npub owns. Expect NO card for the address (it spends nothing), then
   a HOLD TO SIGN card for kind 27235 (the NIP-98 request); hold within a
   minute. The mint now pays the name to that `cx1` (moneyer: the
   `zap_names.cx1` column), and a second `heartwood_note_address` for the same
   host returns the same `cx1` (deterministic).
2. Pay the name a few sats (a zap or `<name>@<host>` from any wallet). With
   the mint's zap key trusted: a "N sats received / from <host>" toast, no
   card, `note ... received from trusted sender (new: true, paid to a key)` in
   the log. Untrusted: the RECEIVE card as in 14.1. `heartwood notes` lists it
   CONFIRMED with `(its own key #0)`; the list JSON carries `p` (the `cp1` the
   wrap named) and `index` 0, and the note's `sig` is a `cs1`.
3. `heartwood collect`: RELEASE NOTE card, hold; the k1 notecase receives is a
   `ck1` (starts `ck1`), never 64 hex, and the mint accepts it; SPEND NOTE
   card, hold; the note lists SPENT. The mint's `/stats` outstanding count is
   unchanged by the collect (one note burned, one minted to notecase).
4. Replay and reboot: the same wrap again raises nothing, and after a reboot
   the note is still listed with its `p` and `index` (a v3 blob; a plain note
   written before this is still v2 and still reads).
5. Not ours: a wrap whose `p` is some other key (edit the index, or wrap a
   note paid to another npub's branch) raises no card, does not appear in
   `heartwood_note_list`, and is not offered again. (A console build also logs
   `is not a note: that note is paid to a key this device does not hold`.)
6. Lost wrap: pay the name while the device is powered off, then delete the
   wrap from the relays (or pay a second name pointed at the same `cx1` with
   no relay reachable). `heartwood address scan --mint <host>` reports the
   device kept it at key #N; no card (a claim discloses nothing). A second
   scan keeps nothing twice. `heartwood_note_claim` with a `p` the device
   would not derive answers `bad_request`.
7. `heartwood_note_send` on a key note answers `invalid_state` with no card:
   its secret is a key, not a k1, and a wallet rotates it first.
8. Over USB, `cash_address` and `claim_key_note` on the 0x70 frame answer
   `bad_request` ("not available on this surface"): there is no identity on
   the cable.
9. `heartwood address custodial <name>`: one HOLD TO SIGN card; the next
   payment arrives as a plain note sealed to the npub, as in 14.

## 16. A second configured relay (#92; added 2026-09-11, items 1-3 bench-run)

Bench record, 2026-09-11, Heltec V4 (e8:f6:0a:c9:e7:b4), app-only flash of this
branch's release build: online on relay 0 with `secondary_index` 1 within 40 s
of the WiFi unlock; heap with both sessions free 188,024 B, largest block
92,160 B (one session: 209,480 B and 143,360 B), so a second TLS session costs
about 21 KB. A `ping` sent to ONE relay at a time from an unbound client was
answered on relay 0 and relay 1 and not on relay 3, and the note locker
listed intact over the relay. Items 4 (pairing) and 5 (T-Display) not yet run.

Failover bench record, 2026-09-12, same board, firmware v0.18.0-beta.4. A
relay the bench could kill was needed, so a throwaway in-memory relay was put
behind TLS at `wss://relaybench.forgesworn.dev` and patched in as relay 0 with
`scripts/net-relays.mjs`; the other three were left alone. After the reboot
and unlock the device was `stage=online`, `relay_index` 0, `secondary_index`
1. Killing the relay PROCESS (so the live socket closed, rather than a relay
that merely cannot be dialled) promoted the secondary: at the next reading
`relay_index` was 1 with a new `secondary_index` 2, `stage` never left
`online`, and `heartwood_note_list` over the relay answered immediately
after, so the signer was serving on the promoted session. The relay list was
patched back afterwards and the device came up on its usual relays.

Two honest limits on that record: the cable was polled every few seconds, so
"promoted at once" is bounded by a 15 s reading rather than measured, and the
"about 3 s later" figure for the replacement secondary was not timed. A
tighter run wants the device's own log, not `net-config` polling.

The signer used to serve one configured relay at a time, so a relay that
silently stopped delivering hid every wrap and request sent there, while
clients and senders publish to all of them. It now keeps a SECOND configured
relay live when the slot is free and the heap can spare it (at least 120 KB
free and a 48 KB block; shed below a 32 KB block). A pinned relay (a client's,
from pairing) always takes precedence. `scripts/net-config.mjs` reports
`runtime.secondary_index` next to `relay_index`.

1. Boot and unlock with four configured relays. About 15 s after the primary
   comes up, `net-config` shows `secondary_index` set to another relay, and
   the heap log reads `2 session(s)` with free heap still well above 120 KB.
2. Deafness: from a client, publish a NIP-46 request ONLY to the secondary's
   relay (a one-relay bunker URI for it). The signer answers. Then only to the
   primary's. It answers. The same request published to both is answered
   once (dedupe), and a wrap published to both raises one card or toast.
3. Failover (bench-run 2026-09-12, see the record above; a relay you can stop
   the process of beats blocking at the router, and beats a WAF rule, which
   does not close a WebSocket that is already open): make the primary's relay
   unreachable (block it at the router,
   or pick a relay you can take down). The secondary is promoted at once:
   `relay_index` becomes the old `secondary_index` with no offline gap, and a
   new secondary is dialled on the next relay about 3 s later.
4. Pairing: with a secondary live, pair a client whose relay is none of the
   configured four (`nostrconnect://` with its own relay). The pairing
   succeeds; the secondary gives up its slot to the pin, and `secondary_index`
   is null while the pin holds it. Revoke the client: the secondary returns.
5. Heap pressure: on the T-Display (no PSRAM), confirm no secondary is ever
   dialled (`secondary_index` stays null) and nothing else regresses.

## 17. One hold per collect (#129; added 2026-09-11, NOT YET BENCH-RUN)

A collect is `heartwood_note_export` then `heartwood_note_spent`, and both are
pinned ButtonRequired, so the owner held the button twice for one note. The
second hold bought nothing: the mint has already burned the note by the time
it runs, and the card guarded only against a paired client lying "that one is
spent". An approved export now leaves a single-use grant in RAM, and the spend
mark for THAT note, from THAT client, within two minutes, runs with no card.

Drive it with notecase from a bound slot (`heartwood collect <id>`), or over
the cable with `scripts/note-cmd.mjs`. Nothing in the wallet changed: the
grant is entirely device-side.

1. One note, one hold: `heartwood collect <id>` on a CONFIRMED note. Expect
   exactly ONE card (RELEASE NOTE), one hold, and the note listed SPENT
   afterwards with NO SPEND NOTE card at any point. Watch the OLED, not only
   the CLI: the serial answer alone does not prove a card was skipped.
2. Reboot in between: export a note (`heartwood_note_export`, hold), RESET the
   board, let it come back up and unlock, then `heartwood_note_spent` the same
   note. The SPEND NOTE card is back and the hold is required: grants live in
   RAM only and never in NVS.
3. Never exported: `heartwood_note_spent` on a CONFIRMED note this boot has
   not exported. SPEND NOTE card, as before.
4. Expiry: export a note, hold, then wait more than two minutes before the
   spend mark. The card is back.
5. Another client: pair a second wallet, export from wallet A (hold), then
   spend-mark the same note from wallet B. The card is back. (Wallet A's grant
   is untouched by B's attempt.)
6. Never widens: with a note just exported and its grant live,
   `heartwood_note_send` for that same note still raises a SEND NOTE card, and
   so does a rename of it (`heartwood_note_rename` over the relay, `rename`
   over the cable): RENAME NOTE, every time. (`discard` and `delete` need a
   PENDING and a SPENT note respectively, so they cannot share an export's
   grant at all; neither is ever covered by one.)
7. Batch: `heartwood collect` with several notes held (up to eight, which is
   `approval_queue::MAX_BATCH` and already the cap on one card). Expect ONE
   hold for the release of all of them and NO second card for the write-offs,
   where it used to be two holds. The grant table holds exactly one card's
   worth, so it is never the binding limit; a ninth ask is refused `busy` at
   the release stage as it always was.

## 18. Renaming a note over the relay (#96; added 2026-09-12, NOT YET BENCH-RUN)

`rename` was cable-only, and a WiFi-standalone board NACKs the whole 0x70
surface, so on that tier a label typed wrong could not be corrected by any
route. `heartwood_note_rename` maps onto the same wire command the cable runs,
so this is checking the relay wrapper, not the rename.

Drive it with `notecase heartwood rename <id> <label>` from a bound slot, or
with the scripts/nip46-client.mjs conventions.

1. Rename a CONFIRMED note. Expect a RENAME NOTE card showing that note's
   amount and mint (the new label is deliberately not on the card: the device
   never draws a label, and the decision is that this note's label changes),
   one hold, `{"ok":true}`, and the new label in the next
   `heartwood_note_list`. Watch the OLED, not only the CLI.
2. Decline it, and let one time out. Both answer as errors and the label is
   unchanged in the next list.
3. A label the device refuses (33 bytes or more) must answer `bad_request`
   with NO card at any point. This is the one that matters: the validation
   runs before the prompt so a hold is never spent on a command that could
   never land.
4. Any state: repeat item 1 on a PENDING note (the card names it by id, since
   a pending note has no confirmed amount yet) and on a SPENT record. Both
   rename.
5. Pinned always-ask: repeat item 1 on a slot whose policy names
   `heartwood_note_rename` with auto-approve. The card MUST still appear.
6. Never on a grant: see section 17 item 6. A rename inside a live export
   grant still raises its own card, and the grant survives for the spend mark.
7. Unbound client: `heartwood_note_rename` from a client with no slot gets
   `unauthorised`, like every other note method.
8. USB tier unchanged: on a USB-bridged board, `node scripts/note-cmd.mjs
   --port ... '{"cmd":"rename","id":"...","label":"..."}'` behaves exactly as
   before, and a direct-USB NIP-46 `heartwood_note_rename` (no bound client)
   answers `unauthorised`: the relay methods serve bound clients, the cable
   has the frame.

## 19. An approved reply survives a reconnect (#82; added 2026-09-12, NOT YET BENCH-RUN)

This reproduces the §14 bench failure of 2026-08-21: the owner held the
button, the card resolved, the relay session went away, and the wallet was
told `heartwood_note_export` "did not answer in time" for a release the
device had already performed. An approved reply is now sealed to its client
and kept in RAM for up to 60 s, so the next session carries it.

Two boards are not needed; one bound wallet and a way to break the socket
are. Easiest reconnect trigger with no second machine: `scripts/patch-relay-list.mjs`
to point the device at a relay that is not there, or pull the AP, and let the
join loop come back. `scripts/nip46-client.mjs` drives the calls.

1. **The original failure.** Ask for `heartwood_note_export` on a CONFIRMED
   note, hold the button, and force the reconnect within a second or two of
   the card resolving (drop the AP as the "approved" screen appears). Expect
   the reply to arrive once the device is back on a relay, inside the 60 s
   window, and the wallet to report the `ck1` rather than a timeout. On a
   standard build the wallet reporting the `ck1` after the reconnect is the
   evidence; a console build also logs `held for the next session` then
   `delivered on a later session`.
2. **Delivered once.** Same run: watch for exactly one reply event. A second
   flush pass must not republish it, and `heartwood_note_list` must show one
   note, still CONFIRMED (an export mutates nothing).
3. **No session at all.** Take the relays away entirely (bad relay list), then
   raise a card over the cable's paired client, or simply let a queued card
   resolve while the device is between sessions. The work now happens and the
   answer waits; before this change the card resolved, the OLED said
   approved, and nothing at all was dispatched.
4. **It expires.** Repeat item 1 but keep the device off the air for more
   than 60 s. The reply is dropped (a console build logs `expired undelivered`),
   the wallet times out, and the note is still CONFIRMED, so asking again works.
   Nothing must be published after the window.
5. **A reboot loses it.** Approve an export, force the reconnect, and RESET
   the board before it comes back. Nothing is published after boot and no
   `ck1` appears anywhere. This is the one that matters: a held export reply
   is spending authority and must never reach flash.
6. **Only its own client.** With two wallets bound, approve an export for
   wallet A and force the reconnect. Wallet B must see nothing: no event
   addressed to it, and nothing it can decrypt. (It could not read A's reply
   in any case; the ciphertext is sealed to A's conversation key.)
7. **Nothing held for a refusal.** Decline a card, and let another time out,
   each with the session breaking as it resolves. Both are errors and neither
   is retried on the next session; the log must show no `held for the next
   session` line.
8. **Revoked in between.** Approve an export, force the reconnect, and revoke
   that client's slot over the cable before the device reconnects. The held
   reply is dropped (`that client is no longer bound`), not delivered.
9. **The grant still lines up.** After a successful item 1, the wallet melts
   the `ck1` and calls `heartwood_note_spent` for that note. With the reply
   delivered inside the 60 s window there is still grant left (#129's window
   is 120 s from the approval), so the write-off takes no second card. Past
   that, the SPEND NOTE card is back, which is the safe direction.
10. **The secondary carries it.** With two relays live (§16), break only the
    primary as a card resolves. The reply should go straight out on the
    secondary with no hold at all. Watch it with `node scripts/fetch-events.mjs
    --live --relay <secondary> --filter '{"kinds":[24133]}'` (NIP-46 replies
    are ephemeral, so only a live subscription sees them): the reply lands as
    the card resolves, not after a reconnect. A console build also logs
    `would not take the reply` for the dead relay, and no `held` line.

## 20. The spend grant starts at the handover (#137; added 2026-09-12, NOT YET BENCH-RUN)

Section 17 pinned what the #129 grant may and may not cover. This pins *when*
it starts: the moment the reply carrying the `ck1` is handed to the caller,
not the moment the secret is generated. A released secret that never arrives
now grants nothing, so the following `heartwood_note_spent` raises its own
card the way it did before #129.

Same drivers as section 17 and section 19: notecase from a bound slot, or
`scripts/nip46-client.mjs`, with `scripts/patch-relay-list.mjs` or pulling the
AP to break the session.

1. **Unchanged in the normal case.** `heartwood collect <id>` on a healthy
   link. Still exactly ONE card, still SPENT afterwards with no SPEND NOTE
   card. Section 17 item 1 must still read exactly the same on the OLED.
2. **A lost reply grants nothing.** Export a note and force the reconnect so
   the reply is held (section 19 item 1), then, before the flush lands, send
   `heartwood_note_spent` for that note. Expect a SPEND NOTE card. This is the
   one this section exists for: before #137 that write-off ran silently.
3. **An expired reply grants nothing.** Export, force the reconnect, and keep
   the device off the air past the 60 s held-reply window. When it comes back,
   `heartwood_note_spent` for that note raises a card, and the note is still
   CONFIRMED and still exportable.
4. **A delivered held reply does grant.** Export, force a reconnect short
   enough that the flush lands (section 19 item 1), then mark spent within two
   minutes of the *delivery*. No card. Evidence on a standard build: the wallet
   reports the `ck1` after the reconnect, and only then is the spend mark sent
   (a console build also logs `delivered on a later session` first).
5. **The window runs from the handover.** Repeat item 4 but let the reply sit
   held for most of a minute before the flush. The write-off must still be
   free for a full two minutes after it arrives, not two minutes after the
   hold. Time it from the `delivered on a later session` line.
6. **A revoked client grants nothing.** Section 19 item 8: approve an export,
   force the reconnect, revoke that slot over the cable, let the device
   reconnect. Re-pair and confirm the note is still CONFIRMED, and that a
   spend mark for it raises a card.
7. **Cable unchanged.** On a USB-bridged board, `node scripts/note-cmd.mjs
   --port ... '{"cmd":"export_secret","id":"..."}'` then the matching
   `mark_spent`: one card for the export, none for the write-off, exactly as
   section 17 item 1 records it. The cable writes its frame synchronously, so
   nothing about its timing changed.
8. **Reboot still clears it.** Section 17 item 2 unchanged: export, hold,
   RESET, unlock, spend mark. The card is back.

## 21. The entropy game is playable (#141; added 2026-09-12, not bench-run)

The game asked for 64 presses inside a 90 s cap while spawning about one
obstacle every three seconds, so an owner who played as the intro tells them
to ("tap: jump the blocks") could never finish, and it felt endless. It also
blitted the whole 1 KiB buffer over 400 kHz I2C on every physics step, about
25 ms of a 33 ms frame, and the button is only polled between steps, so taps
landed late and short ones could be missed. Obstacles now spawn about every
0.8 s and the panel redraws at 15 fps while physics stays at 30.

1. Provision a board and take the game at the intro. Jumping only at
   obstacles, reach 64 presses well inside the 90 s cap, and time how long it
   actually takes.
2. Every tap registers: the counter rises on each press, including quick
   double taps 30 ms or more apart. Nothing is dropped mid-blit.
3. The world does not visibly stutter at the lower redraw rate, and a
   collision still flashes.
4. Hold to skip still aborts to hardware-only stacking, and the 30 s intro
   timeout still defaults to skip.
5. The seed the board then generates is still accepted, and the log still
   reports the press count it collected.

## 22. The RNG gate and the recovery-word labels (added 2026-09-12, NOT YET BENCH-RUN)

Two findings from a field report where a fresh key looked like a repeat of the
last one.

The boot RNG self-test compares this boot's draw against a hash stored in NVS
from the previous boot, but a factory reset erases that proof along with
everything else — and the boot straight after a reset is exactly the boot an
owner provisions on. A post-wipe boot now seeds the proof and stays
UNVERIFIED: signing continues, minting refuses until one more boot proves the
draw changed.

Separately, every ForgeSworn recovery sequence opens "edge obtain" because
magic and version fill the first two words entirely. Walking a fresh phrase
therefore starts identically to every phrase the board has ever shown, which
reads as a stuck RNG. The walk now names what each word is, after a one-off
screen that says so before the words start.

Build first (release ELFs, ready to flash):

```
bash scripts/build-firmware.sh v4 --release   # -> firmware/target/heartwood-v4.elf
bash scripts/build-firmware.sh v3 --release   # -> firmware/target/heartwood-v3.elf
```

1. **A wipe costs one power-cycle.** Factory reset a board. When it comes back,
   ask for a new identity over the cable. It must refuse with `Power-cycle
   once / then generate` on the screen and a NACK naming the same reason —
   NOT `RNG CHECK FAILED / refusing new keys`, which means a fault.
2. **The second boot clears it.** Power-cycle, then `node scripts/device-status.mjs
   --port ...` must show `"rng":"verified","rng_cause":"draw_moved"`. Generate.
   It proceeds. (Not the serial log: the console is compiled out on every board,
   so `RNG self-test passed` is never emitted where you can read it.)
3. **Signing never stopped.** Between items 1 and 2, an existing master still
   signs. The gate covers new key material only.
4. **A genuinely stuck RNG is still caught.** Run this FIRST, before trusting
   any key the board has made:

   ```
   node scripts/rng-check.mjs
   ```

   It reads `rng` and `rng_cause` from FIRMWARE_INFO, never writes DTR/RTS
   (so it cannot reset a signer), and prints a verdict. A boot that followed
   another boot is already a comparison, so usually no reset is needed; on the
   first boot after a flash or a wipe it asks for one RST press. Exit 0 = the
   draw moved. Exit 1 on `draw_repeated` or `constant_draw` means stop, and
   treat every key the board generated as reproducible. Exit 2 = no verdict;
   `proof_unreadable`/`proof_write_failed` are storage faults, not evidence
   against the RNG.

   A boot straight after a firmware change compares against a proof the OLD
   firmware stored. A boot-seeded PRNG can pass that comparison if the two
   versions consume randomness in a different order before the self-test, so
   treat it as provisional: press RST once more and confirm `draw_moved` again
   on the same version. (Done on the one-off legacy V4 on 2026-09-13: beta.5 ->
   beta.8 read `draw_moved`, then beta.8 -> beta.8 across an RST read
   `draw_moved` again.)

   Firmware up to 0.18.0-beta.7 cannot be checked at all: its only report was
   a log line, and the log console is compiled out. The first version of this
   script waited for that line and could never have seen it (found on a real
   V4, 2026-09-13). Flash first. The proof key, namespace and hash are unchanged
   since beta.5 and so is the partition table, so an app flash keeps the masters
   and the first boot compares against the last proof the old firmware stored.
5. **Slot secrets are gated too.** On the post-wipe boot, `CONNSLOT_CREATE`
   and the relay's `create_client` both refuse with the power-cycle reason.
6. **The prefix notice appears once.** Generate an identity: before word 1
   the screen reads `BEFORE YOU WRITE / Words 1-7 are format, not key. / Same
   start every time`, and a tap moves on. Restarting the review from the
   final confirm shows it again.
7. **Each word is captioned.** Words 1-2 read `SAME ON EVERY KEY`, words 3-7
   `HEADER, NOT SECRET`, words 8+ `SECRET`. Words 1 and 2 really are `edge`
   and `obtain`; word 3 is a `d`-word.
8. **The caption never touches the word.** Check on whichever panel the board
   has. `ui-preview` renders all three, but confirm on glass.
8b. **The shortened error cards are not clipped.** The five cards that were
   over the 18-glyph budget now fit; `ui-preview`'s scan enforces it, but read
   the RNG ones on the actual panel — they are the cards that tell you whether
   to trust the board.
9. **The word is bigger on a colour panel.** On a T-Display or C6, the word in
   both the write-down walk and the restore picker is drawn at 2x (3x on a
   landscape C6). On the 128x64 OLED it must look exactly as it did before.
   Check the longest case: restore a phrase containing an 8-letter word such
   as `announce` and confirm it neither overflows nor is clipped.
10. **The picker legend fits.** On a two-button board, the legend under the
    subtitle reads in full with nothing cut off at the right edge or the
    bottom row. On a narrow panel it reads `A/B move  holdA back` and the
    pick gesture appears in the subtitle instead.

## 23. A pairing acts only as the identities it was approved for (added 2026-09-17; core path bench-run 2026-09-17, desk Heltec V4)

**Bench run 2026-09-17** (V4, 16 MB legacy-NVS bigapp layout, app-only flash at
0x10000, vault re-unlocked, fresh legacy slot 11 "idscope-bench" over the relay,
revoked afterwards):

- Items 1, 2: first sign as the master raised its card and one hold approved it;
  later kind-1 signs answered in ~1.8 s with no card.
- Item 3: `sign_event` with a context for `nostr:persona:natural-person` raised a
  card, signed as `2ed46ab2..` (not the master), and the next one was silent
  (~2.3 s).
- Item 4: an unregistered child's context raised a card and was approved.
- Items 15: a card left to expire answered `timeout`, and the slot recorded
  nothing (`approved_identities` unchanged).
- Item 17: `revoke_client_identity` with the 16-hex tag answered
  `changed: true` and dropped the tag; the same call again answered
  `changed: false`; the master still signed silently; the revoked identity's
  next sign raised its card again. `revoke_client` then removed the bench slot.
- Not yet bench-run: items 5 to 14, 11b, 11c, 16.

The whole decision is one pure function, `heartwood_common::policy::gate_request`,
host-tested as a full matrix; the relay's pre-dispatch plan and the handler both
call it. Card labels and headings are host-tested in `common/src/encoding.rs`.
Approved identities are stored per slot as 16-hex-char tags in the slot JSON's
`ids` field (up to 16) and listed read-only as `approved_identities` in
`list_clients`. Needs a board with at least one persona and an app paired to the
master on a legacy slot that already signs silently.

1. **Upgrade prompts once.** After flashing, the app's first sign as the master
   raises a sign card headed `ALLOW AS <master label>?`, with the app, the kind
   line (`k<kind> <name>`) and `<label> npub1xxxxxxxx..`. One hold signs and
   approves the identity; the next sign is silent. An approved identity whose
   sign still needs a hold by policy reads `HOLD TO SIGN` as before.
2. **Approval covers every method.** After step 1, `nip44_decrypt` as the master
   is silent (policy permitting).
3. **Another identity prompts.** `sign_event` with a top-level `heartwood`
   context for `nostr:persona:natural-person` reads `ALLOW AS natural-p?`. Tap to
   deny: `user denied`, a retry prompts again. Hold on the retry: further signs,
   encrypts and decrypts as it are silent.
4. **Unregistered child.** A context for a purpose not in the registry reads
   `ALLOW AS ?<tail>#<index>?` (index shown when not 0).
5. **Relay addressing.** `#p` to a persona's own pubkey from the master-paired
   app: same card, same one-time approval. Non-identity cards on that connection
   (for example `heartwood_derive`) read `SIGN AS <persona label>?`, never the
   master's label.
6. **Contextual pubkey.** `get_public_key` with a context for an unapproved
   identity reads `NPUB AS <label>?` with the app and short npub; after the hold
   it is answered and nothing is recorded (it prompts again next time).
   Without a context it stays silent.
7. **Crypto card.** `nip44_decrypt` with a context for an unapproved identity
   reads `ALLOW AS <label>? / <app> / npub1xxxxxxxx..`.
8. **Note methods.** `heartwood_note_address` as an unapproved identity raises
   `ALLOW AS`; after the hold it answers. `heartwood_note_send` as an unapproved
   identity raises `ALLOW AS`, then the `SEND NOTE` card over USB; over the relay
   the first request answers `identity approved; send the request again`, and
   the retry raises `SEND NOTE` alone.
9. **heartwood_list_identities.** On a legacy pairing that does not list it:
   `LIST IDS FOR <app>?`. After the hold the method is in the slot's
   `allowed_methods` and answers silently. On a strict slot it stays
   `unauthorised` unless listed. Bark: see the note on its 5 s connect probe.
10. **heartwood_switch.** Switching reads `SWITCH TO <label>?` with the short
    npub below. The hold switches and approves the target, so the app's
    following `get_public_key` and first sign as it raise no card (Bark: one
    press per switch, as before). A switch a slot policy lets through silently,
    or a guardian verdict, records nothing.
11. **Rebind seeds; wallet pairing does not.** A signing slot's rebind hold (a
    new client key with the slot secret) clears the old approvals and seeds the
    served identity. `heartwood_pair_wallet` records nothing: the new wallet's
    first note method raises `ALLOW AS`. A never-seen key binding to a slot
    whose previous key was removed also clears its approvals.
11b. **A card acts only as it said.** Put up a `HOLD TO SIGN` or `ALLOW AS` card
    over the relay for the master, then (before holding) switch the same app to
    a persona silently (a slot that lists `heartwood_switch` with auto-approve).
    Hold: the request answers `unauthorised`, nothing is signed or recorded.
    A deferred `SWITCH TO` whose persona is removed before the hold answers
    `identity not found in cache`; otherwise it switches to exactly the pubkey
    the card showed, even if another persona now shares the name.
11c. **Backups keep grants.** Export a legacy slot holding the LIST IDS grant
    and approved identities, restore it: both survive (signing is stripped as
    before).
12. **Binding change clears.** Change a slot's `bound_identity` (USB
    CONNSLOT_UPDATE or `update_client`): `approved_identities` is empty and the
    new binding signs without a card.
13. **Strict slots.** On a D2 persona-addressed pairing, the bound persona is
    silent; another identity prompts once (or parks for the guardian on an
    `escalate` slot, with the notice's `identity` tag naming it). An explicit
    `heartwood` context is still `unauthorised` with no card.
14. **Seventeenth identity.** With 16 approved on one slot, a seventeenth
    prompts on every request and is never recorded.
15. **Timeout leaves nothing behind.** Let any of these cards expire: the slot is
    unchanged and a retry prompts.
16. **USB unchanged.** Direct USB requests (no client pubkey) behave as before.
17. **Revoke one identity, or all.** With the master and a persona approved on
    a legacy slot, `revoke_client_identity` (`slot_index`,
    `expected_secret_fingerprint`, `identity` as the persona's npub, fresh
    `mutation_challenge`, no button): the result has `changed: true` and
    `list_clients` no longer lists its tag; the master still signs silently and
    the persona's next sign reads `ALLOW AS` again. The same call again answers
    `changed: false`. An approval by its `list_clients` tag (16 hex, either
    case) revokes the same way. Revoking a strict slot's `bound_identity`, by
    pubkey or by its tag, answers
    `bound_identity: identity is the slot's binding; change the binding
    instead` and changes nothing. `clear_client_identities` empties the list,
    the binding still signs silently, and the slot's methods, kinds and client
    keys are unchanged. Put a `HOLD TO SIGN` card up for an approved identity,
    revoke it before holding: the hold answers `approval changed while waiting;
    send the request again`. On an `escalate` slot, approve-once a parked sign
    as the persona, revoke the persona inside the verdict's window: the result
    shows `verdicts_dropped: 1` and the next sign of that kind parks again
    instead of riding the verdict.

### Retained-client reconnect regression (added 2026-09-21, NOT YET BENCH-RUN)

Use a disposable signing slot with two already-authorised client keys, A and B.
Pair both first, then approve the test identity: adding an unknown client still
clears the slot-wide identity grants in this firmware. Record the slot's
authorised keys and approved identities without exporting its secret.

1. Reconnect A, then B, then A using their existing credentials. No rebind card
   appears. Each becomes the displayed current client and the other remains
   authorised. The approved identity list stays unchanged. Make three requests
   within the installed method/kind policy after each reconnect: all succeed
   without a new approval card.
2. Reconnect the current client again. It remains silent. Reboot/unlock the
   signer and repeat A → B → A: the retained keys and identity grants survive.
3. Connect an unknown C to the used signing slot. A physical rebind card is
   still required. Deny it, then separately let it time out: neither outcome
   adds C or changes the existing keys/grants. Repeat with a revoked or
   FIFO-evicted key; it must not be treated as a retained client.
4. With a bench fixture for a previously-used signing slot whose current key
   is absent, an unknown key still needs the rebind hold. A retained authorised
   key is silent. A genuinely unused operator-issued slot retains its existing
   first-connect behaviour. Do not edit a live user's NVS to create a fixture.
5. Use a controlled slot-write failure/rollback bench fixture on a retained-key
   reconnect: no successful connect acknowledgement is sent unless the updated
   slot state is durable. Preparing that fixture is part of bench acceptance;
   do not corrupt a live user's storage. Also check a deferred rebind after
   slot removal or policy change; it must use the live slot state.
6. Separately verify an ordinary app update and relay reconnect on the user's
   actual routes: Kithmoot → Bark, Kithmoot → Cambium on Android, and the other
   consumer → My Signet. Record installed versions, the credential fingerprint,
   persona, policy, prompt heading and observed result. Distinct app pairings
   need not share a slot; the two-client bench case above is separate evidence.

Host classifier tests and a firmware build do not establish these outcomes.

## 24. A guardian verdict answers a note card too (#160; added 2026-09-17, NOT YET BENCH-RUN)

Escalation exists so the family's guardian can answer when nobody is at the
board. A bearer-note disclosure or destruction owes its own card whatever the
slot policy says, and that card used to go up on the board even after the
guardian had approved the park: the request completed through the interactive
handler, sat on a 30 s `SEND NOTE` card nobody was there to press, blocked the
relay loop for the whole window and then answered `timeout`. The verdict is now
what answers that card, for the one request the notice named and nothing else.

Needs an `escalate` legacy slot on a board holding at least one CONFIRMED note,
the guardian channel of section 11 (`scripts/guardian.mjs` or the operator
channel driver used there), and a note client (notecase, or
`scripts/nip46-client.mjs`).

1. **A parked note send completes with no press.** From the escalate slot, send
   `heartwood_note_send`. The board shows no card; the guardian receives the
   approval-needed notice naming the client, `heartwood_note_send` and the
   identity, **and carrying the card the device would have shown**: a `card`
   tag reading `SEND NOTE` and a `detail` tag with the amount, the mint and
   `to <recipient>`, the same text as the OLED card in section 13. Check the
   amount and recipient match the request before answering. Answer
   `approve-once`. The note is wrapped and sent, the client gets its reply,
   and **no card ever appears on the OLED**. The verdict answers
   `applied: "completed"`, `park: "live"`.
1b. **No preview, no verdict.** A pinned note request the device cannot build a
   preview for (for example `heartwood_note_send` naming a note id the locker
   does not hold) must NOT park: it raises the card on the board as it always
   did, and the guardian is not asked to approve a method name. The log line
   reads `no card preview to show the guardian`.
2. **The loop stayed live throughout.** While the park waits, and again while
   the verdict is being applied, a second app on another slot signs a kind 1
   and is answered normally. Before this fix the second app timed out for the
   30 s the dead card held the loop.
3. **The verdict covers that request only.** Immediately after item 1, inside
   the verdict's window, send a second `heartwood_note_send` from the same
   client for the same identity. It must NOT go silently: it parks again and
   the guardian is notified again. (A non-pinned method, a `sign_event` of the
   same kind, does ride the window, which is unchanged.)
4. **An unapproved identity still needs its own approval.** With the identity
   absent from the slot's `approved_identities`, repeat item 1. The notice's
   `identity` tag names it, the verdict completes the send, and afterwards
   `list_clients` shows `approved_identities` UNCHANGED: the verdict released
   one request, it did not enrol the identity.
5. **Denial and expiry.** Answer `deny`: the client gets `user denied`, no card,
   nothing sent. Let another park expire unanswered (10 min) and then answer
   `approve-once`: `applied: "window"`, nothing is sent, and the client's own
   retry parks again rather than riding the late verdict.
6. **Export and the destructive methods.** Repeat item 1 for
   `heartwood_note_export` (the `ck1` reaches the client, no card) and for
   `heartwood_note_spent` inside the export's grant window (still no second
   card, section 17 unchanged). `heartwood_note_discard` and
   `heartwood_note_rename` park and complete the same way.
7. **A slot policy still cannot silence a note method.** On the same escalate
   slot, add `heartwood_note_send` to `allowed_methods` with `auto_approve`.
   The next send must still park for the guardian, never run silently, and
   never fall through to a card on the board.
8. **No regression off the escalate path.** On a normal legacy slot (no
   `escalate`), `heartwood_note_send` still raises `SEND NOTE` on the board and
   still needs the physical hold; section 13 and section 23 item 8 read exactly
   as they did.
9. **USB unchanged.** `node scripts/note-cmd.mjs --port ...
   '{"cmd":"send", ...}'` still shows its card and waits for the hold. The
   cable has no guardian and is not escalated.
10. **A verdict cannot answer for the device.** On the same escalate slot,
   send `heartwood_provision_rendezvous` and then `heartwood_pair_wallet`.
   Each must be refused IMMEDIATELY, with `this request must be approved at
   the device; a guardian verdict cannot answer it`, no card on the OLED, no
   notice to the guardian, and no park (`get_status` shows none pending).
   Time the reply: it comes back in the usual second or two, not after 30 s,
   and another app signing on a second slot is answered throughout.
11. **The same two still work at the device.** Clear the slot's `escalate`
   flag and repeat item 10: `PROVISION RENDEZVOUS` and `PAIR NEW WALLET`
   raise their cards on the board and one hold completes each, exactly as
   section 11b and the note-locker sections record them. Nothing about the
   cabled or non-escalated path changed.
12. **A sign still needs its own approval.** On the escalate slot, park a
   `sign_event` of a kind the slot does not auto-approve and answer
   `approve-once`: it completes as it did before this change (the approve-once
   window is what lifts it, no card is owed). Revoke the identity inside the
   window first and the retry parks again, as section 23 item 17 records.

## 25. The sealed-seed KDF on the SHA accelerator (#121; added 2026-09-18, NOT YET BENCH-RUN)

`derive_km` now runs on the chip's SHA peripheral on the ESP32-S3 Heltecs and
the C6, instead of the pure-Rust `sha2` software path. The iteration count is
unchanged at 100,000 and the on-disk blob format is untouched, so this is a
speed change and nothing else, which is exactly what has to be proved. See
`docs/2026-09-18-pbkdf2-cost-and-sha-acceleration.md` and
`firmware/src/sha_accel.rs`.

Two items are gates. Item 1 is the **concurrency** gate: the accelerator is
exclusive only because every other user of it, TLS included, takes
`esp_sha_acquire_hardware` first, and that assumption is only testable with a
live TLS session passing traffic while a derivation runs. Item 6 is the
**correctness** gate: an old sealed blob still opening, because a hardware path
that derives a *different* key is the one genuinely dangerous failure here. Do
not sign off this section without both, and do not run any of it on a board
whose seed you cannot re-provision.

1. **Unseal while a relay session is live on WiFi.** FIRST, because everything
   else assumes it. This is the contention case the shared SHA/AES lock
   creates, and it only exists in the WiFi-standalone tier. Provision a board
   for WiFi-standalone with a vault key, reboot it locked, and let it come up
   and announce its ephemeral unlock pubkey (kind 24135): the TLS session to
   the relay is live at that moment. Deliver the vault key with `node
   scripts/vault-unlock-wifi.mjs` and confirm the device unlocks, the relay
   session does NOT drop or error, a `sign_event` sent immediately afterwards
   is answered normally, and the next boot reports no crash crumb.

   Then do it with TLS actually busy rather than merely open: with the board
   unlocked and an app signing through the relay in a loop (`node
   scripts/nip46-sign.mjs` repeatedly, or `scripts/bench-personas-nip46.mjs`),
   trigger a fresh `derive_km` by changing the at-rest secret (`VAULT_SET` or a
   PIN change, which reseals every slot). Neither side may stall for more than
   a second or two, no relay frame may be dropped, no signature may be wrong,
   and the board must not reboot. A log line `SHA accelerator contended -
   finishing this derivation in software` is the retreat working, not a
   failure; note how often it fires. Repeat on a board with the note locker
   enabled, which adds the `nk` re-wrap to the same window.
2. **Timed unseal, per slot, before and after.** Flash the previous release,
   set a PIN on a single-master board, power-cycle, and time the unlock from
   the `PIN_UNLOCK` frame to the ACK (`scripts/device-status.mjs`, or the
   Sapwood unlock spinner, or a stopwatch on the OLED's `Unsealing 1/1`
   card). Record it: the figure on record is ~29 s a slot on a V4. Flash this
   release and repeat with the SAME PIN on the SAME board. Expect roughly
   0.7-2 s a slot; anything above about 5 s means the accelerator is not in
   the path and item 3's log line will say so. Record both numbers for the V4,
   the V3 and the T-Display. The T-Display has no accelerated path by design
   (its SHA cannot resume from a saved digest state), so its number should be
   unchanged: that is a pass, not a failure.
3. **The self-check ran and passed.** On a bench build with the console on a
   UART probe, the first unlock after boot logs `SHA accelerator self-check
   passed - sealed-seed KDF is hardware-backed`. On the T-Display the boot line
   instead reads `accelerator not available on this board - software path`.
   Without a console, item 2's timing is the observable.
4. **A three-master unlock.** On a board with three sealed masters, unlock once
   and confirm: all three slots open on one PIN entry, the OLED progress card
   counts `1/3`, `2/3`, `3/3`, the total is roughly three times item 2's
   per-slot figure, and there is NO watchdog reboot (`FIRMWARE_INFO` reports no
   `task-watchdog` crash crumb on the next boot). Repeat with the bearer-note
   locker enabled: that is a fourth `derive_km` for the `nk` wrap, so four
   stretches, not three.
5. **The seal path still verifies in software.** Enabling at-rest encryption
   re-derives each blob through the REFERENCE KDF to check its own work, so a
   `SET_PIN` or `VAULT_SET` on a sealed board is fast-then-slow per slot: about
   a second of hardware sealing followed by the old ~29 s software verify.
   That is expected and is what guarantees a committed blob opens without the
   accelerator. Time it on a three-master board and confirm no watchdog reboot.
6. **An old sealed blob still opens.** THE CORRECTNESS GATE. Take a board
   sealed by a PREVIOUS release: ideally one sealed months ago, and at minimum
   one sealed
   by the release under test in item 2's "before" half, which must not be
   re-sealed in between. Flash this release WITHOUT wiping NVS and unlock with
   the original PIN. The seed must come back byte-identical: confirm by npub,
   not by "it unlocked". `get_status` must report the same master npubs it
   reported before the flash, and a `sign_event` must verify against them. Do
   this for both blob lengths if you have them: a 92-byte legacy record and a
   101-byte current one (a board provisioned before #155 has the former).
7. **The self-check mismatch path.** Build with the bench-only feature that
   deliberately corrupts the hardware answer:

   ```
   cd firmware
   export MCU=esp32s3
   export ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.heltec-v4"
   cargo build --target xtensa-esp32s3-espidf --release --no-default-features \
     --features heltec-v4,sha-selfcheck-fail --bin heartwood-esp32
   ```

   Flash it to a SCRATCH board (not one holding keys) that has a sealed seed,
   and unlock. It must: log `SHA accelerator self-check FAILED - known-answer
   mismatch`, fall back to software for the rest of the session, take the OLD
   ~29 s per slot, and still unlock correctly to the right npub. It must never
   report a wrong PIN and must never produce a different key. Reboot and
   confirm the message repeats: the fallback is per session, not sticky
   across boots. Then reflash the normal image and confirm item 2's timing
   comes back.
8. **The iteration ceiling.** `MAX_PBKDF2_ITERATIONS` is now 150,000 rather
   than 1,000,000. With a hex editor on an NVS dump from a scratch board, set
   the `rounds` field of a 101-byte blob to 200,000 and put it back. The
   unlock must fail FAST, within the usual frame timeout rather than after
   minutes, with the blob refused before any KDF work, and the board must not reboot.
   The failed-attempt counter behaviour is unchanged (this is a malformed
   blob, and it still burns an attempt, as it did before).
9. **Nothing else moved.** Sanity-sweep the paths that share the KDF: enable
   at-rest encryption from scratch (`SET_PIN`), disable it, enable the
   bearer-note locker on a PIN-locked board and confirm its `nk` wrap unwraps,
   and run one Sapwood backup export/import round trip. All of these call
   `encrypt_seed`/`decrypt_seed` and all must behave exactly as sections 7 and
   13 record them.
## 26. A backup carries the note inventory and restores none of it (#86; added 2026-09-18, NOT YET BENCH-RUN)

A bearer note IS its secret, so a restored copy of one is a double spend and
notes will never be in a backup as money. But a board that dies silently
taking value with it is the worst kind of loss: unbounded and unprovable. So a
backup now carries a non-spendable INVENTORY - per readable note, the public
commitment its mint already files it under, plus amount, mint, state and
timestamps - and nothing that can move a satoshi. This section checks both
halves on real hardware: that the inventory is there and honest, and that a
restore cannot bring a note back.

Needs a board holding at least two notes in different states (mint one and
confirm it, receive or import a second, mark a third spent if convenient),
Sapwood's Backup panel, and a text editor for the decrypted file.

1. **The export card says what is leaving.** Sapwood -> Backup -> Export.
   The board's CONFIRM CHANGE card reads `Export backup?` over
   `<n>m <n>sl <n>nt+amt/mint` when the locker holds notes - the `+amt/mint`
   clause is there because the inventory carries amounts and mint hosts as
   well as commitments - and the familiar `<n> masters/<n> slots` when the
   locker is empty. Hold to approve; the done card repeats the same line.
   Sapwood's success message ends "plus a non-spendable inventory of N notes".

2. **The file says the same thing.** Decrypt the downloaded backup with its
   passphrase (Sapwood's import preview is enough) and read `note_inventory`.
   One entry per note the card counted, each with exactly these eight fields:
   `id`, `commitment`, `state`, `amount_msat`, `host`, `key_index`,
   `created_at`, `updated_at`. There is no `secret_hash` (the field is called
   `commitment` because for a key note it is a public key, not a hash of
   anything). The ids and amounts match `heartwood_note_list` /
   `scripts/note-cmd.mjs '{"cmd":"list"}'` exactly. With every note readable,
   there is no `note_inventory_unreadable` key at all.

3. **The commitment is the mint's own handle.** For an ordinary note, compare
   `commitment` with the `h` the wallet registered when the note was minted
   (`note-cmd.mjs` prints it at `new`; the mint's ledger calls it the note id).
   They are the same 64 hex characters. For a note paid to one of the device's
   own keys (section 15), `key_index` is non-null and `commitment` is the
   note's PUBLIC key, not a hash - check it against the `p` the mint holds for
   that index.

4. **No secret is anywhere in the file.** Export a note's secret over the
   cable (`{"cmd":"export_secret","id":"<id>"}`, one hold) and search the
   DECRYPTED backup text for that `k1`, for it uppercased, and for the first
   eight characters of it. Zero hits. Do the same for a key note's key.
   Nothing but commitments leaves the board.

5. **A locked board is honest about what it cannot see, IN THE FILE.** With
   at-rest encryption enabled and at least two notes held, reboot and export
   BEFORE unlocking. Every record is sealed, so:
   - the card reads `<n>m <n>sl 0nt <u> UNREAD` with `<u>` the sealed count,
     not the plain `masters/slots` line;
   - the serial log carries `note record(s) unreadable this boot`;
   - and, the point of this item, the DECRYPTED file carries
     `"note_inventory": []` **together with** `"note_inventory_unreadable": <u>`.
   Without that second key the file would be byte-identical to one taken on
   an empty locker, and an owner would read a nil loss where the truth is an
   unknown one. Unlock, export again: the inventory is complete and the
   `note_inventory_unreadable` key is gone. A sealed record is never invented
   into the file, and never silently omitted from it either.

6. **A restore creates no note.** On a SECOND board (or the same board after
   a factory reset and re-provision), import the backup from step 2. The slots
   restore as section 5 records. `heartwood_note_list` on that board returns
   exactly what it held before the import - nothing added, nothing changed,
   no id from the inventory present. The serial log shows
   `ignoring a <n>-entry note inventory ... notes are never restored`.

7. **A doctored inventory changes nothing either.** Edit the decrypted payload
   before re-encrypting: change an `amount_msat`, corrupt a `commitment` to
   `not-a-hash`, and add an entry with an id the board has never seen. Import
   it. The slot restore still succeeds, the log reports the malformed count,
   and `heartwood_note_list` is unchanged. There is no path from a backup file
   to a note, and this is what that looks like from outside.

7b. **A broken inventory cannot cost an owner their pairings.** Repeat item 7
   but replace the whole `note_inventory` value with junk a parser cannot
   read: first `"note_inventory": 42`, then `"note_inventory": {"not":"a
   list"}`, then an entry using the pre-release name `secret_hash` instead of
   `commitment`. Each import must still restore the app slots, and the log
   must say `the note inventory is in no shape this firmware reads; ignoring
   it. Identities and app slots are unaffected.` A record of money that is
   already gone must never be able to block the recovery of the things that
   are not.

8. **Old and new meet in both directions.** Import a backup taken before this
   firmware (no `note_inventory` at all): it restores exactly as it always
   did. Then take a NEW backup and import it on a board running pre-#86
   firmware: the unknown field is ignored and the slots restore. Neither
   direction needs a flag.

9. **A locker with no notes still exports.** Spend or discard everything, then
   export on an UNLOCKED board. The card reads `<n> masters/<n> slots` again
   and the file carries `"note_inventory": []` with no
   `note_inventory_unreadable` key - an empty inventory, which is a
   statement, not an absence. Compare the file with the one from item 5: same
   empty array, different second key, different meaning.

## 27. Unlock phones follow a relay change (added 2026-09-25, NOT YET BENCH-RUN)

A phone listens on the relays it has been told about. A board that moves to
relays its phones never heard of would, at its next locked restart, announce
where no phone listens. The board now records the relays the phones were last
told (`ph_relays`) and, while its live list has a relay missing from that
record, tells them on the OLD relays (logic and host tests:
`common/src/phone_relays.rs`):

- locked, it repeats each phone's lock announcement on one old relay per
  announce interval, in the pass straight after the live announcement (a
  dial blocks for at most about 35 s, so it ends before the next
  announcement); each relay rests 5 minutes after a dial, and a failing one
  backs off (10, 20, 40, then 60 minutes);
- unlocked, it posts a relay update (a 24135 like any other, sealed `t` =
  `relays`) on each old relay in six rounds: the first a random 2 to 20
  minutes after the board comes online, then after gaps of about 2 min,
  13 min, 45 min, 5 h and 18 h, each randomised by a quarter either way. Every
  update goes out on a publish-only connection of its own, never on a session
  carrying the signer's subscription. The secondary relay stays closed for
  the round; with the primary and a pinned relay both live the round waits,
  and after 10 minutes the pinned relay steps aside for one dial and
  redials 15 s later, once it has been quiet for 5 s with nothing buffered.
  The round count is saved after each round, so a restart resumes. A round in
  which the heap was too tight for every dial does not count and comes back
  later. After the sixth round the live list is recorded and the drift ends,
  but only if some round had an event accepted by an old relay; until then
  the sixth round repeats about every 18 h. A revoke of the last phone, or an
  enrolment after that, ends the update at once without touching the new
  record.

**Release note (next beta):** phones enrolled on beta.17 before a relay
change also made on beta.17 are not told about it (beta.17 kept no record,
and the first boot on this firmware records the live list as what they know):
re-enrol them.

Needs a WiFi board with a vault key and one phone enrolled with
`scripts/phone-unlock.mjs enrol` while the board used relay set A, a second
relay set C sharing no relay with A, and a relay capture on A (any client
subscribed to `{"kinds":[24135]}`).

1. **In step, nothing extra.** Reset the board. The serial log has no
   "relays changed" line and no "old relay" line; A carries only the usual
   announcements.

2. **Change to C, restart locked.** Point the board at C (Sapwood's network
   editor or `SET_NET_CONFIG`). After the restart the log reads "relays changed
   since the phones were told; telling them on N old relay(s), 0 of 6 update
   rounds already sent", then, straight after an announcement on C,
   "announced on old relay ..." for one A relay (the next A relay a minute
   later). The capture on A shows a 24135 per phone with one `h` tag and no
   `p` tag, from the same one-time author as the board's announcements on C.

3. **The phone hears it on A and unlocks over C.** Run `phone-unlock.mjs
   listen` with the state file still listing only A. It prompts once (the
   repeat on C, if it listens there, is a duplicate), prints "following the
   board to" the C relays, and delivers; the board shows "Unlocked by"
   typically within 5 s of the delivery, and within 40 s at most (the outer
   bound, when an old-relay dial to a slow or dead relay started just before
   the delivery), and never announces again after it.

4. **A dead old relay decays.** Add an unreachable `wss://` URL to A before
   the change (or stop one of A's relays). Its "old relay ... failed" lines
   come 10, 20, 40 and then 60 minutes apart, and a heartwoodd or Sapwood PIN
   unlock over USB still succeeds between them.

5. **Unlocked, the rounds go out on their own connections.** With the board
   unlocked on C, "relay update round 1 of 6" appears 2 to 20 minutes after
   the board came online, with one "relay update on old relay" line per A
   relay ("(n accepted)"); round 2 follows 90 to 150 s later. The capture on A
   shows each round's 24135s from a new author, each the same length as the
   lock announcements of step 2, arriving on a connection that sent no `REQ`.
   A second `listen` run against a copy of the state file that lists only A
   prints "relay update: ..." and does NOT prompt.

6. **A restart resumes.** Reset after round 2 and unlock. The boot log says
   "2 of 6 update rounds already sent" and round 3 goes out 2 to 20 minutes
   after the board comes online.

7. **Ceiling.** With a pinned relay live beside the primary (a nostrconnect
   pairing on a relay outside C), the log says "relay update waiting: the
   primary and a pinned relay fill the session ceiling" once; about 10
   minutes later, at a moment the pinned relay has been quiet for 5 s,
   "pinned ... steps aside for one relay update dial", the dial, and the
   pinned relay rejoining about 15 s later. At no point are three
   relay sessions open (heap log: "2 session(s)" at most).

8. **Revoked and zero-phone boards say nothing.** Revoke the phone
   (`phone-unlock.mjs revoke`) while an update is pending, then reset. The
   boot log has no "relays changed" line (the record went with the last
   phone), and A sees no further 24135 from the board. Enrol again on C and
   reset: still no "relays changed" line.

   8b. **The same in one unlocked boot, no reset.** With an update pending
   (after step 5's round 1, before round 6), revoke every phone, then enrol
   a new one on C (`phone-unlock.mjs enrol`, one press). Within a second of
   the last revoke the log says "phones' relay record changed (revoke or
   enrolment); relay update ended", and the enrolment after it starts no
   update. Keep the capture on A running for at
   least 20 minutes (past the next round's latest time): A sees no further
   24135 from the board. A reset afterwards has no "relays changed" line.

9. **The record ends the drift.** Optional, about 24 h: leave the board
   unlocked through round 6. The log says "phones told about the relay
   change; recorded", and a reset afterwards has no "relays changed" line.

10. **`phone_relays` (Sapwood follow-up) tracks the drift above.** Query
    FIRMWARE_INFO (USB, any mode) and get_status (Sapwood, once unlocked) at
    each point:
    - Before step 2 (in step) and after step 9 (drift settled): both read
      `"current"`.
    - Right after step 2 (drift recorded, nothing accepted yet): both read
      `"pending"`.
    - From the first "(n accepted)" old-relay line in step 3 or step 5
      onward, even with five of six rounds still to run, both flip to
      `"current"`. It stays `"current"` through step 6's restart and step 7's
      ceiling wait: a resumed or deferred round never regresses it.
    - Step 8 (last phone revoked): both read `"current"` (no phones enrolled),
      whatever the now-removed record said.
    - Second-change regression: repeat step 2 (A -> C, one round accepted, so
      `phone_relays` reads `"current"`), then before round 2 fires point the
      board at a THIRD relay set D (sharing no relay with A or C) and restart.
      The boot log resets to "0 of 6 update rounds already sent" for the new
      change, and `phone_relays` reads `"pending"` again; the earlier
      acceptance must not carry over to the new drift.
    - Damage: with the board unlocked, corrupt the `ph_relays` NVS entry
      directly (a raw NVS write, or interrupt a write mid-flash) and confirm
      both FIRMWARE_INFO and get_status read `"unknown"`. A subsequent reset
      logs "phones' relay record not readable by this firmware" and starts no
      update: the status read must not have repaired or overwritten it.

## 29. Adding an unlock phone over the relay (added 2026-09-25; steps 1, 2, 2b and 10d bench-run 2026-09-25, step 1 by the reversed path 2026-09-26, desk Heltec V4)

**Bench run 2026-09-25** (V4, legacy-NVS bigapp layout, signed v0.18.0-beta.19 written app-only at
0x10000, readback identical):

- Step 1 on the real path: live Sapwood connected over the relay, Cambium 0.6.0 on a GrapheneOS
  Pixel. The card's five words matched the phone's, PHONE ADDED showed the same check code as the
  phone, and after a reset the Pixel unlocked the board with the new record. The Pixel's old
  record was revoked from Sapwood.
- Step 2: a tap after the gate declined ("refused: declined on the board"); left alone, the card
  expired ("not confirmed on the board in time"). Neither added a record.
- Step 2b: a hold from page 3 until about 17 s did nothing; after letting go, a fresh hold
  approved (record revoked afterwards).
- Step 10d: with PRG held under a relay enrol card, a cable `PATCH_NET_CONFIG` restating the
  current relays answered the relay card Expired and raised "Change network?", which the held
  button did not approve; a tap after letting go declined it (NACK).
- Not run: 1b, 3 to 9, 10 (a to h), 10b, 10c, 11 and 12.
- Found: the computer running Sapwood could not scan Cambium's QR, and the phone's "Copy code"
  only reaches the phone's clipboard, so the code had to be carried across by hand (the phone can
  scan a QR on the computer, so the flow should run that way); and Cambium hides its check code once it says Done (the owner saw it under the
  PIN prompt). Both are Cambium and Sapwood follow-ups.

**Bench run 2026-09-26** (same V4 on beta.19, live Sapwood over the relay, Cambium 0.7.1 on the
Pixel): step 1 by the reversed path. Sapwood showed its invite QR and Cambium scanned it. The five
words matched on Sapwood, the phone and the board's card, the check code matched on the board,
Sapwood and Cambium, and it stayed on Cambium's Done screen. After a reset the Pixel unlocked the
board with the new record. Its earlier records and the bench script's "bench phone" record were
revoked from Sapwood, leaving one record. Both follow-ups found on 2026-09-25 are fixed.

- Found: a hold started after reading page 3 but before its dwell ended did nothing and showed
  nothing (no hold bar), and a tap after letting go also did nothing, since it was still before
  the gate. A later hold of about 2 s approved. This is the gate working as designed (as in
  step 2b), but the only sign of it is the hint changing from "compare all 5 words" to "on
  phone? hold PRG". Follow-up: show "let go, still reading" while A is held before the gate,
  make the arming visible, and reconsider a tap declining once armed, since the owner's next tap
  would have declined.


`enrol_unlock_phone` does over the relay what `PHONE_UNLOCK_CMD` (0x64)
`{"op":"enrol"}` does over the cable, on the deferred card queue (#64), so the
relay loop keeps serving while the card is up. Device operator only, behind the
one-time mutation challenge. The enrol card, cable and relay alike, stays up
45 s (every other card keeps 30 s). It has a small top line `ADD "<label>"?`, then the request
code, five words from the phone's enrolment key, a page at a time: words 1
and 2 (0-3 s after the card opens), then 3 and 4 (4-7 s), then 5 (8-11 s),
and round again, with no press. A page gives way only after it has been on
screen its full 4 s, so a loop that stalls (a relay redial, a WiFi rejoin)
leaves the page up longer rather than skipping the next. Each word has its own line with its place
number beside it, in 12 px letters on the Heltec (FONT_6X10 at 2x). Below
them the hint, then the countdown row: the page marker ("1-2 of 5", "3-4 of
5", "5 of 5"), the bar and the seconds. Until every page has had its full
dwell on screen and 12 s have passed (one cycle, longer after a stall), the
card cannot be approved: the hint reads "compare all 5 words", a hold that
starts then never counts (however long it runs), and a short press does
nothing (it neither declines nor spends the key); B/NO on a T-Display still
cancels. A card whose pages could not all be shown in its 45 s expires
("Expired"), adding nothing. Once the cycle has been shown and the button
is up, the hint reads
"on phone? hold PRG" (or YES, or the board's own button words). Nothing
touches the button tags, with the screen either way up. The owner compares
the board with the phone that made the key, never with the browser. The
result screen (PHONE ADDED with the check code in large letters and "else
revoke N", or NOT DONE) stays up until a fresh press, 5 minutes at most. For
its first 20 s it holds the screen as before: a relay card queued behind it
waits, and in WiFi mode a cable command that puts up its own card is
refused "approval on screen". After that a queued relay card takes over and the result is gone,
while a cable command runs over the top of it and the result comes back
about 2 s after (the release of that command's hold does not dismiss it); a
network status or a note banner likewise shows and hands back.
Logic and host tests: `common/src/phone_unlock.rs` (relay enrolment section),
`common/src/spoken_words.rs`; the card's geometry on every panel, orientation
and page: `firmware/src/layout.rs` and `ui-preview` (`cargo test`, and
`cargo run` renders `out/enrol-*-page{1,2,3}.png`, `out/enrol-*-armed.png` and
`out/phone-added-*.png`).

Sapwood and Cambium support are pending follow-ups, and this firmware must
not ship without them (SECURITY-MODEL, "Adding an unlock phone"). Until they
land, the bench script stands in for both (`enrol` is itself the phone and
prints the words to compare; `enrol-for` needs a Cambium that shows the
words).

Needs a WiFi board with a vault key, unlocked, the device operator key in
`~/heartwood-bench/operator.key`, `HEARTWOOD_RELAYS` (or `--mgmt-relay`) set to
the board's relays, and `HEARTWOOD_MASTER` set to a master it serves.

1. **Enrol over the relay.** `node scripts/phone-unlock.mjs enrol
   --over-relay --label "relay phone"`. The script (the phone here) prints
   five words; the board's card shows the same five words under `ADD "relay
   phone"?`, two a page ("1 <word>", "2 <word>", then 3 and 4, then 5, with
   "1-2 of 5" and so on beside the bar), stepping every 4 s without a press,
   and the owner can read every word off the OLED at arm's length without a
   camera. The countdown starts at 45 s over the relay (44 s on the cable,
   whose first draw comes a moment after the card starts); page 1 lasts 4 s
   either way. The hint reads "compare all 5 words" until page 1 comes round
   again at 12 s, then "on phone? hold PRG".
   Nothing prints over the "<PRG" tag (or "NO>"/"YES>" on a T-Display); turn
   the screen round (`set_display_flip`) and repeat: nothing prints over
   "PRG>" either. While the card is up, a USB `FIRMWARE_INFO` and a
   `get_status` over the relay both answer. Hold: PHONE ADDED shows "check
   code", the code in large letters and "else revoke N", and stays up, well
   past 20 s, until a fresh press (up to 5 minutes; the panel does not blank
   under it); the script prints the same check code and "enrolled as id N",
   and `list` shows the phone. Reset the board and run `listen`: it unlocks.

1b. **A hand-off that never arrived.** Run `enrol-for` with a phone code,
   but stop the phone's screen before the hand-off arrives (close Cambium).
   The board still shows PHONE ADDED with "else revoke N"; the phone never
   shows the check code, so revoke N (`revoke --id N`) and `list` no longer
   shows it. The check code confirms delivery and catches mix-ups; it cannot
   catch a swap (the five words are the only defence against one).

2. **Decline and expiry add nothing.** Repeat with a new run and, after the
   hint has changed to "on phone? hold PRG", press B (or a short press): the
   script says "refused: declined on the board"; another run left alone:
   "refused: not confirmed on the board in time" after 45 s, and the board
   shows "Expired". `list` shows no new record either time.

2b. **No approval before all five words.** New run. When page 3 ("5 of 5")
   comes up, 8-11 s in, start holding PRG and keep holding until about 16 s
   (a hold that starts before the gate and runs well past it): nothing
   happens, no hold bar, the card stays and the pages keep turning, and the
   hint still reads "compare all 5 words" while the button is down. Let go:
   the hint changes to "on phone? hold PRG", and a fresh 2 s hold approves.
   On another run, tap PRG during the first 12 s: nothing happens either, no
   decline, and the same run can still be approved (the key is not spent).
   Repeat both over the cable (`enrol` without `--over-relay`): the same. On
   a T-Display, NO during the first 12 s cancels at once ("declined on the
   board").

3. **One at a time; a key once.** Start two runs a few seconds apart: the
   second is refused at once ("another phone is already waiting for a press
   on the board") while the first card is up. Resend the first run's request
   by hand after it resolves (same `enrol_pubkey`, fresh challenge): refused
   at once ("this enrolment key was already used"), no card.

4. **Replay.** Capture the first run's kind-24134 request event and publish
   it again: no card, and the board logs a replay (inside the RAM id set) or
   answers `stale_management_challenge`. Reset the board, unlock, and publish
   it again: `stale_management_challenge`, no card.

5. **Delegates never.** With a per-identity operator set on one identity
   (`set_identity_operator`), send `enrol_unlock_phone` from that key: refused
   with "enrol_unlock_phone is a device-level operation and requires the
   device operator", no card.

6. **Refused before any card.** Each answers at once with no card: a label
   with a newline or a non-ASCII letter ("label must be printable ASCII"), a
   board with at-rest encryption off ("set a PIN or vault key first"), and a
   board already holding 16 phones ("16 phones already enrolled; revoke one
   first"; the legacy V4 storage-limit run in the phase 6 list can share this
   setup).

7. **No live relay at the press adds nothing.** A relay counts as live for
   30 s after it was last heard from (the 20 s ping interval plus 10 s of
   grace); liveness is judged once, at the press, whatever the card's window.
   The enrol card's 45 s window leaves room to stage this on the card itself
   (at 30 s it had to wait behind a sign card): start an enrolment and, as
   soon as its card is up, cut the board's WiFi uplink at the access point
   (the board keeps its association, so its sockets stay open but hear
   nothing). Wait until at least 30 s have passed since the cut, with the
   card still up (hold with 10 s or less on the countdown). The card turns to
   NOT DONE "No phone added / see Sapwood", which stays until a press, the
   log says "no relay was live to carry the answer", and `list`, once the
   uplink is back, shows no new record. Two things can spoil the run, and
   neither adds a phone: after 50 s of silence the board drops and redials
   the session, and a redial with the uplink cut can block the loop past the
   card's window, so the board may show "Expired" (the script: "not
   confirmed on the board in time") instead of NOT DONE; start again and
   cut sooner. If it keeps happening, stage it as before: behind an
   unapproved sign request, cutting while the sign card is up.
   Also in this step: a quiet but healthy relay (no cut, no other traffic)
   must NOT trip this; step 1 run after a minute of idle, holding late in the
   window, covers it, since the pings every 20 s keep it heard from.

8. **Not sent names the record.** Harder to stage, optional: make the
   answer's publish fail after the record is written (for example, a relay
   that closes the socket on any EVENT, as the only configured relay). The
   board shows NOT DONE "Not sent / revoke id N", the log names N, and
   `revoke --id N` removes it.

9. **Restart mid-card.** Start an enrolment and reset the board while the card
   is up. After the unlock, `list` shows no new record and the script times
   out; a fresh `enrol-for` run from the same phone code is accepted, since
   the key is remembered in RAM only.

10. **The result screen holds, and lets go.** In WiFi mode unless said
    otherwise; each sub-step starts from a fresh PHONE ADDED.
    a. Leave PHONE ADDED alone: it is still up after 2 minutes and goes
       after 5 (back to the idle screen). A fresh press ends it sooner; the
       release of the approving hold does not.
    b. While it is up: a USB `FIRMWARE_INFO` answers at any time and PHONE
       ADDED stays. An auto-approved request (a kind the client's policy
       allows) shows its AUTO-SIGNED card for 5 s, then PHONE ADDED comes
       back.
    c. A cable NIP-46 request that needs a card is refused "approval on
       screen" for the first 20 s. After that its card runs over PHONE
       ADDED, and once answered with a hold, PHONE ADDED comes back after
       that card's own result (2 s, or the SIGNED card's 5 s) and is not
       dismissed by that hold's release.
    d. A second cable enrolment within 20 s of the result is refused
       "approval on screen", like any cable command that raises a card.
       After 20 s: one with a used code (refused before any card) leaves
       PHONE ADDED up; one that raises its card and is left to expire
       shows "Expired" for about 3 s, then the idle screen, not the old
       PHONE ADDED.
    e. Queue a relay sign request behind an enrolment card (any client,
       unapproved kind). After the press, PHONE ADDED stays up about 20 s
       before the sign card appears, or goes as soon as the button is
       pressed again; a sign request that arrives a minute after the press
       takes over at once. Repeat with a cable enrolment
       (`phone-unlock.mjs enrol` without `--over-relay`): the same.
    f. Right after a PHONE ADDED, turn the access point off: a press still
       dismisses it (a few seconds late at worst, while a rejoin attempt
       blocks the loop), and after 20 s a cable NIP-46 request is served.
       Then, with the access point still off, raise a relay card just before
       turning it off (an unapproved sign request): the card still counts
       down, can be declined, and expires on time ("Expired"). To show the
       expiry is what frees the cable, use a frame that is refused under a
       relay card, not a recovery frame (those take the screen whatever the
       card is doing): a plaintext USB sign request, `node
       scripts/nip46-sign.mjs --port <port> --kind 1 --content "offline"`
       (as `bench-approval-cards.mjs` step 16 sends it), is refused
       "approval on screen" while the card is still counting down, and the
       same command sent after "Expired" raises its own sign card (decline
       it; no power cycle needed). Run it on a board no host has authenticated
       since boot (Sapwood included; restart first if unsure): the plaintext
       path is NACKed outright once the bridge is authenticated, which would
       look like the refusal. (`SET_PIN` will
       not do: the WiFi loop NACKs it while notes are held; nor will
       `CONNSLOT_UPDATE`, which needs bridge auth.)
    g. After the cable enrol card of step 11 (45 s with the loop held), the
       log shows no "silent (no data/pong); reconnecting" for a quiet relay
       straight after, and a ping goes out on the next pass.
    h. Optional, needs section 11's dependant persona: raise a relay card
       for that persona's action, turn the access point off, then approve
       it. The card shows "Offline / Nothing was done", not APPROVED, and
       once the access point is back no reply and no audit rail go out.

10b. **A cable card cannot answer a relay card.** With a relay enrol card up
    (any page, before or after its gate), send each card-raising cable
    frame in turn: a `CONNSLOT_UPDATE`, a `BACKUP_EXPORT_REQUEST`, a
    `SET_OPERATOR`, a `SET_PIN` and a plaintext NIP-46 `sign_event`. Each
    is refused at once with "approval on screen" and no card of its own;
    the relay card stays, keeps its page, and is neither approved nor
    declined. A `PHONE_UNLOCK_CMD` `list` is answered as normal. (The
    classification is `phone_unlock::cable_frame_claim`; `ui-preview`'s
    tests check it against every cable arm that can reach the button.)

10d. **Recovery takes the screen over.** Only while the relay card is not
    armed, since a hold on an armed card is followed to its 2 s by the
    relay loop without reading the cable, and approves it: use an enrol
    card mid-gate (before "on phone? hold PRG"), or raise a relay card
    (an unapproved sign request, or a RECEIVE card) while PRG is already
    held, so the hold began before the card armed. Holding PRG, send a
    cable `SET_NET_CONFIG` that keeps the stored `op_mgmt` (`node
    scripts/net-config.mjs --port <port> --set-config cfg.json`, where
    cfg.json holds the board's current ssid, password, relays and mode; the
    script copies op_mgmt from the board and prints the card to expect).
    Repeat with `PATCH_NET_CONFIG` (`net-relays.mjs --relays` naming the
    current list), a correctly signed `OTA_BEGIN` (the `ota` tool) and
    `FACTORY_RESET` (`node scripts/factory-reset-card.mjs --port <port>`), declining each: the relay card is answered Expired at once (its client
    or the operator gets the usual expiry), and the cable card comes up
    but does not start its hold bar while the button is still down; only a
    fresh press after letting go counts. Then, each with a relay card up:
    - a `SET_NET_CONFIG` that does not parse, a `PATCH_NET_CONFIG` with a
      stale `base_revision` and an `OTA_BEGIN` with a bad signature or
      length (send one a second for 10 s) are each answered with their
      error and cancel nothing: the relay card keeps counting down and
      can still be approved;
    - a `SET_NET_CONFIG` whose `op_mgmt` differs from the stored one
      (`--set-config cfg.json --op-mgmt <another key>`, or `--op-mgmt none`)
      is refused "approval on screen", like 10b. Sent with no card up, its
      card reads "Replace operator?" with the new key's first 8 hex digits
      and "+network" (or "Remove operator?"); decline it. On a USB-bridged
      board the same card appears. With no relay card up, one whose `op_mgmt`
      is not a 64 hex digit public key is NACKed "invalid config" with no
      card (under a relay card it reads as an operator removal and is
      refused "approval on screen"; no bench script sends one);
    - with a result younger than 20 s on screen (PHONE ADDED, or "Not sent /
      revoke id N"), a `FACTORY_RESET` still raises its card; decline it,
      and the result comes back about 2 s later and waits for a press.
    Every other card-raising frame is still refused, as in 10b.

10c. **Time under another screen is not reading time.** Over an
    authenticated cable, send `DISPLAY_FLIP` every 2 s during an enrol
    card's first 12 s (any frame that repaints works; repeated auto-signs do
    not, since only the first confirmation draws while a card is up). After
    each flip the enrol card is drawn again at once (turned round) on the
    same page, and that page then stays a full 4 s from the redraw, so the
    hint stays "compare all 5 words" well past 12 s. Keep flipping for the
    whole window: the card never arms and ends "Expired". Stop flipping
    mid-way instead: the pages resume, and the card arms once each has had
    a full 4 s.

11. **Cable card matches.** `phone-unlock.mjs enrol` over USB: the same card
    layout, pages, markers, gate, five words and 45 s window, and PHONE ADDED
    shows the check code and the id and stays until a press. On a USB-bridged
    (not WiFi) board as well: PHONE ADDED is not replaced by the "SIGNER
    READY" screen when the command returns, survives other cable frames (it
    is drawn again after each), keeps the panel lit, and a press returns to
    the idle card. Approve a cable sign request while it is up: the hold
    that approves it does not dismiss PHONE ADDED, which comes back once
    the SIGNED card has had its 5 s.

12. **Wire capture.** Subscribe to `{"kinds":[24134,24137]}` during step 1:
    the only new traffic is the operator's 24134 request, the board's 24134
    answer (both one `p` tag) and, for `enrol-for`, the 24137 tagged with the
    one-off rendezvous tag. No event carries the label, the enrolment key or
    the phone's id in the clear.

## 30. Destructive cards say ERASE (added 2026-09-25; 30a bench-run 2026-09-25, 30b 2026-09-26, on beta.19)

**Bench run 2026-09-25** (V4, v0.18.0-beta.19): 30a read "FACTORY RESET / ERASE ALL KEYS / notes
and pairings too" with its countdown; a tap denied it (NACK after 6 s) and every identity, phone and
NVS entry was unchanged. 30b was run on 2026-09-26 from live Sapwood over the relay: the card read
REMOVE IDENTITY / ERASE slot N with the slot's npub prefix, it was left to expire, and the slot stayed.


The factory reset and identity removal cards used a renderer that dropped its
text and drew "HOLD TO SIGN / Factory / Profile / kind 0". Both now draw a
titled card. Deny each one; do not hold PRG on either.

- [ ] **30a. Factory reset.** Send a factory reset over USB (Sapwood, or
  `node scripts/factory-reset-card.mjs --port <port>`, which never plays the
  press prompt). Expected: "FACTORY RESET / ERASE ALL KEYS /
  notes and pairings too", a 30 s countdown and the hold hint. Tap to deny;
  the board NACKs and keeps every key.
- [x] **30b. Identity removal.** Remove a non-default slot from Sapwood.
  Expected: "REMOVE IDENTITY / ERASE slot N / npub1..." with the first 16
  characters of that slot's npub, matching Sapwood. Let it time out; the slot
  stays.

## 31. The info page names the network joined (added 2026-09-30, NOT YET BENCH-RUN)

With a fallback list the board can be online through a network other than the
primary. The WiFi info page used to show the primary SSID regardless, and
GET_NET_CONFIG's runtime said `wifi_connected` without saying which network.
The runtime block now carries `wifi_index` (0 = the top-level `ssid`, n =
`networks[n-1]`, `null` while WiFi is down), the relay's operator-only
`get_network_config` reply carries the same `wifi_index` at top level, and the
info page and Sapwood's Connectivity panel both name that network.

- [ ] **31a.** WiFi mode with a primary out of range and a reachable fallback.
  Once online, short-press to the network page: it names the fallback, not the
  primary. GET_NET_CONFIG (`node scripts/net-config.mjs --port <port>`) shows
  `runtime.wifi_index` naming that fallback (1 for the first entry in
  `networks`, 2 for the second).
- [ ] **31b.** Bring the primary back and reboot: the page names the primary and
  `wifi_index` is 0. Drop WiFi altogether: `wifi_index` reads `null` and the page
  falls back to the primary SSID.
- [ ] **31c.** Over the relay (Sapwood's Connectivity panel on a WiFi board, or
  `get_network_config` on the 24134 channel as the device operator): the reply
  carries a top-level `wifi_index` matching 31a, and Sapwood reads "Currently on
  <fallback>, one of the fallback networks". Over USB the same line appears from
  GET_NET_CONFIG's `runtime.wifi_index`.

## 32. The cable is served during a WiFi join (added 2026-10-02; 32a bench-run 2026-10-02, T-Display)

A failed join used to hold the loop for the whole 15 s `BlockingWifi::connect`
limit (it ignores the disconnect that reports a missing network), so a WiFi
board with its networks out of range read USB for 3 s in every 18 and Sapwood's
connect probe gave it up as dead. Joins are now polled (relay.rs `WifiJoin`), in
the main loop and the locked phase.

- [x] **32a.** WiFi mode, two configured networks out of range ahead of a
  reachable fallback. Reset the board and query FIRMWARE_INFO every 300 ms for
  70 s, recording the longest gap between replies. Bench, 2026-10-02: beta.20
  showed 17.7 s twice (one per failed join); the fix shows no gap over 2 s
  except 4.1 s at the relay TLS dial, which still blocks. The board still
  rotates to the fallback and comes online.
- [ ] **32b.** Same setup, Sapwood over USB during the failed joins: it
  connects and lists the identity without "isn't answering over the cable".
  Transport half bench-run 2026-10-02 (T-Display): Sapwood's own
  SerialTransport and connect probe (sapwood a3dbdbf), driven from Node
  through a Web Serial shim straight after a reset, answered the probe at
  13.2 s (normal boot), then 38 reads over the join window with 0 failures,
  slowest 3.3 s (the relay TLS dial), session open throughout, across
  `wifi_connecting` / `network_not_found` to `online`. Still to do: the same
  in the browser, watching the screens.
- [ ] **32c.** Locked board (PIN or vault) in WiFi mode with its networks out of
  range: PIN_UNLOCK / VAULT_UNLOCK over USB are answered within a couple of
  seconds at any point in the join cycle.

## 33. Approve from my phone, per app (added 2026-10-04, NOT YET BENCH-RUN)

The owner's opt-in for the C4 park (section 11b) on their own apps, not only a
dependant's: Sapwood's Apps panel gains an "Approve from my phone" switch per
app (the slot's `escalate`), off by default, behind a written acknowledgement
of what it gives away. Firmware: the relay's `update_client` now honours
`escalate` on a legacy (non-strict) slot too, as the cable's CONNSLOT_UPDATE
always has, so a slot flagged at the cable can be unflagged from the phone;
the cable card names the change ("PHONE MAY OK" / "BUTTON ONLY") instead of
"family" when `escalate` is the only family key sent.

Side effect on upgrade: Signet's C3 policy push already sends `escalate`
(true on dependant slots). On a legacy dependant slot that used to be dropped;
on this firmware it takes effect, so such a slot starts parking where it used
to draw a card. That is what Signet always asked for, but it is a change.
Only MANUAL pairings are affected by the switch: an AUTO pairing's requests
dispatch without a card, so nothing parks.

- [ ] **33a.** WiFi board over USB, a legacy slot: Sapwood > Apps > Approve
  from my phone > Turn on, tick the acknowledgement, Turn on. The board shows
  `Update <label>? / PHONE MAY OK`; hold to approve. Sapwood shows ON, and
  CONNSLOT_LIST reports `escalate: true`. Declining the card leaves it OFF with
  "the press on the signer was declined or timed out".
- [ ] **33b.** Same slot, Sapwood over the relay: Turn off. `list_clients`
  reports `escalate: false` (before this firmware it stayed true and Sapwood
  says so, pointing at USB). Turn on again over the relay: read back true.
- [ ] **33c.** End to end for the owner: with 33a's slot on, the app sends a
  request that needs the button. The board shows no card, the Signet app
  (bunker-connected to this signer, holding its operator key, with its
  natural-person route resolving to this board's `natural-person` persona,
  which is what decrypts the notice) shows the ask in its inbox. From the
  code (2026-10-04), an owner who has only ever used Sapwood needs exactly
  what the Sapwood review lists: Signet paired by Heartwood connect (so it
  reads `heartwood_list_identities` and listens on the `natural-person`
  key, not the master), and the operator key imported under Settings,
  Advanced. Confirm that is enough, and that the ask shows under "Waiting for
  approval" as "<your name> (you)", with a phone notification reading "An app
  wants to sign as <name>" (signet-app #17; older Signet says Family asks). Then approve-once there, the app gets its answer. A second same-kind
  ask within 10 minutes signs without asking (the window the acknowledgement
  names).
- [ ] **33d.** USB-mode board over USB: the switch shows OFF with no Turn on
  button, and the "needs the signer in WiFi mode" reason.
- [ ] **33e.** `heartwood_pair_wallet` on a flagged slot is refused with "must
  be approved at the device", never parked.
- [ ] **33f.** Sapwood's own "Sapwood manager" pairing shows no Approve from
  my phone control.
- [ ] **33g.** Signet switch (signet-app #18): in Signet, Advanced settings,
  under the operator key, the owner's own app is listed and the Signet
  guardian pairing and any dependant pairing are not. Turn the app on from the
  phone (tick, Turn on), then Sapwood shows the same pairing ON; turn it off
  from the phone, Sapwood shows OFF and every other field of that pairing
  (methods, kinds, auto) is unchanged. With the operator key forgotten, the
  section says to import it and reads nothing from the board.

## 34. Address proofs (LUD-25; added 2026-10-05, NOT YET BENCH-RUN)

SUPERSEDED 2026-11-04 by section 39: the message, the signing key and the
request shape below are gone (`note_address_proof_v1` is no longer
advertised; `note_address_v2` replaces it). Items 3 to 9 (refusal before the card, decline, pinned
always-ask, never batched, escalate refused, the USB-bridged card, unbound)
still describe the gating, and section 39 reruns them on the new shape.

Since LUD-25 `50d740a` (moneyer 0.17) a mint changes or clears a name's `cx1`
only with `"sig"`: a BIP-340 signature by the purpose-0 index-0 key of the
branch CURRENTLY on file, over `sha256("LNURLcash:<register|unregister>:
<domain>:<name>")`. A name registered before then is on file with this
device's superseded `m/139'/1'` branch (section 15), so without this it could
not be moved to the current one. `heartwood_note_address_proof`
`{host, name, action, cx1}` signs it with whichever of the served identity's
two branches at `host` has that `cx1`, and refuses any other; it answers
`{ok, host, domain, name, action, cx1, branch, sig, pubkey}`, never a key.
Advertised in `heartwood_capabilities` and as `note_address_proof_v1` in
get_status.

Drive it with scripts/nip46-client.mjs from a bound slot (`--method
heartwood_note_address_proof --params '[{"host":"moneyer.dev","name":"<name>",
"action":"register","cx1":"<cx1>"}]'`) until notecase grows the command, and
take the `cx1` on file from the mint (moneyer: `zap_names.cx1`) or from
`heartwood_note_address`.

1. Move a name off the superseded branch: for a name whose `zap_names.cx1` is
   the old branch, ask for a `register` proof naming THAT `cx1`. Expect an
   ADDRESS PROOF card reading `<name>@moneyer.dev` over `register, old keys`
   (watch the OLED, not only the CLI); hold. The reply's `branch` is
   `superseded`. POST the registration with the new `cx1` (from
   `heartwood_note_address`), the returned `sig` and the owner's NIP-98 (its
   own HOLD TO SIGN card for kind 27235): moneyer answers `updated: true` and
   `zap_names.cx1` is now the current branch. A zap then lands on a key of the
   current branch (section 15 item 2).
2. A `register` proof naming the current branch's `cx1` reads `register,
   current keys` and answers `branch: current`; an `unregister` proof reads
   `unregister, ...` and, POSTed with `cx1: null`, clears the name's branch.
3. Refused with NO card, `bad_request` each time: a `cx1` of another npub, this
   npub's `cx1` at another mint, a `cx1` that is not one (`cx1nope`), an
   uppercase or two-letter name, `action` other than register/unregister, and
   a host with a scheme or path. This is the one that matters: a hold is
   never spent on a proof that could not be signed.
4. Decline it, and let one time out: both answer as errors, no `sig`.
5. Pinned always-ask: on a slot whose policy names
   `heartwood_note_address_proof` with auto-approve, the card MUST still
   appear.
6. Never batched: two proofs sent back to back from one client raise two
   cards, one after the other, each with its own address and action; one hold
   never answers both.
7. Escalate slot (section 24): the proof is refused outright, not parked. It
   is device-press-only (`Nip46Method::device_press_only`), like a wallet
   pairing: a proof is a standing authority over where a name pays, so no
   guardian verdict may stand in for the owner at the board.
7a. Two `heartwood_note_trust` asks for different senders, back to back from
   one client, raise two TRUST SENDER cards, each with its own npub; one hold
   never trusts both (they used to batch onto the first card).
8. USB-bridged board through heartwoodd: the card is the extension card
   (master heading, the method name, then the preview), not the titled
   ADDRESS PROOF card. KNOWN: `show_master_sign_request` cuts the preview to
   one small line's worth of characters, so the address shows and the action
   is cut to `regi...` / `unre...`, as every note card's second line is cut on
   that path today (trust loses "notes skip the hold"). Record what the panel
   shows; a titled card on that path is a follow-up for all note cards. Over
   the cable's 0x70 frame, `cash_address_proof` answers `bad_request` ("not
   available on this surface"), as `cash_address` does.
9. Unbound client: `unauthorised`, like every other note method.

## 35. The relay loop proves delivery, not liveness (added 2026-10-08, NOT YET BENCH-RUN)

Field failure, 2026-10-07, T-Display on v0.18.0-beta.25 in WiFi mode: the
network page said online and the button worked, but an unpaired client's
`ping` (normally `pong` in about 0.7 s, no press) went unanswered on all four
configured relays, probed from two networks. The relay-health watchdog never
fired, so a session existed and the heap was fine. A power cycle cured it;
there are no logs from the stall. The keepalive (ping every 20 s, re-REQ every
40 s, 50 s silence limit) proves the socket, not the subscription: pongs and
the EOSE each re-REQ provokes keep `last_rx` fresh on a session whose EVENTs
have stopped reaching the handler.

Each live session now publishes a probe that its own subscription must
deliver back (`common/src/delivery_probe.rs`): kind 24133 (the NIP-46
filter), authored by a per-boot ephemeral key and p-tagged to that same key,
which the live REQ adds to the 24133 filter's `#p` list, with a
`["hwprobe", "<nonce>"]` tag. No served identity is addressed, so another
signer of the same master never receives one. The first goes out 30 s after the
subscription, then every 3 min. A probe not back within 20 s is a miss
(`delivery self-check: probe not delivered back` at warn), and the next one
goes out 30 s later; two misses in a row drop the session (`delivery
self-check failed (selfcheck <host> r<index> d<s since delivered> rx<last_rx
age> q<re-REQs> h<free>k/<largest>k)`) and the ordinary reconnect path redials
it, rotating the primary. Nothing is sent or judged while a card is open, an
OTA runs or a network trial runs, and a wait that spans a blocked loop is
restarted, not counted. A relay that answers the probe `OK false` turns the
check off for that session; a relay that has never delivered a probe this boot
gets one redial for it and is then left alone (it may not echo events to
their publisher). Three self-check redials in a row with no probe delivered
on any session in between, at least one of them on a relay that has delivered
this boot, take the relay-health watchdog's controlled restart, crumb `relay
watchdog: selfcheck x3 ...`, which `get_status.crashed_during` reports after
the reboot. `get_status` carries `delivery_selfcheck: {redials, streak,
last_reason}` and the capability `relay_delivery_selfcheck_v1`.

1. Idle soak. Flash, unlock, leave the board idle on its usual relays with the
   serial tap running (`scripts/serial-log.mjs`). From another machine, run an
   unpaired ping once a minute, each to ONE relay in turn, for at least two
   hours:
   `node scripts/nip46-client.mjs --target <master hex> --client-key-file
   /tmp/soak.key --method ping --relay wss://<relay> --timeout 10000`.
   Every ping is answered. The log shows `delivery probe N back on <host>`
   about every 3 min per live session and no `delivery self-check` warning.
   `scripts/mgmt-request.mjs --method get_status` shows `delivery_selfcheck`
   at `redials: 0`, `streak: 0`, `last_reason: null`, and the capability.
2. Nothing user-visible: through the soak the panel blanks on time and stays
   blank (a probe never wakes it), the sign audit has no probe in it, and no
   card ever appears for one. A Pi heartwoodd (or any other signer) serving
   the same master logs nothing for the probes.
3. A forced deaf session. Run a throwaway relay you control behind TLS, as
   section 16's failover record did at `wss://relaybench.forgesworn.dev`,
   patched in as relay 0 with `scripts/net-relays.mjs`, built to stop
   delivering EVENTs to existing subscriptions on a signal (SIGUSR1, say)
   while it keeps answering pings, REQs (with EOSE) and `OK` for publishes.
   That is the 2026-10-07 state. Once the device is online on it and its
   probes are coming back, send the signal. Within about 4 min the log shows
   two misses then `delivery self-check failed (selfcheck <bench host> r0 ...)`,
   the primary rotates to relay 1 (`net-config` `relay_index` 1), a ping on
   relay 1 is answered, and `get_status` shows `redials: 1` with that reason.
   Do not use a router block or a killed relay process instead: both end the
   socket, which is the silence limit's case, not this one.
4. Escalation (needs the bench relay in 3 to drop every subscription, and the
   other relays removed from the list so rotation only finds it): three
   self-check redials in a row and the board restarts, logging
   `restarting, as the relay-health watchdog does`; after the reboot
   `get_status.crashed_during` reads `relay watchdog: selfcheck x3 ...` and
   `last_reset` is `software-restart`.
5. Refusal: patch in a relay that refuses unknown authors (`OK false`, an
   allowlisted or paid relay). The log shows `refused the delivery probe;
   self-check off for this session` once per connection and the session is
   never redialled for it.
6. Suppression: with an approval card on screen past a probe's due time, no
   probe goes out until the card resolves; a cable enrol card (about 55 s)
   held across an outstanding probe never produces a miss.
7. T-Display (no PSRAM): the heap log does not drift through the soak, and the
   largest block stays where it was before the soak began.
8. A relay that refuses us is left alone. On the bench relay from 3, make it
   answer the device's REQ with `["CLOSED","hw","rate-limited: slow down"]`
   (or a `NOTICE` saying `banned: ...`). The log shows `relay refused us
   (rate-limited) on <host>; leaving it 15 min` (60 min for `banned`), once;
   the primary rotates to relay 1 and does not come back to the bench relay
   until the cooldown ends, and no secondary is dialled to it meanwhile.
   `net-config` shows `last_error_class: relay_refused`. An HTTP 429 on the
   upgrade does the same at dial time.
9. Every relay refusing: with the bench relay as the only relay, refusing
   every connection, the primary still dials it, once a minute (`every relay
   refused us recently; trying <host>`), never every 3 s. A refusal after the
   socket opens never restarts the board; one at the upgrade (no session at
   all) still takes the health watchdog's restart after 5 min, as any dead
   relay list does.
10. Lighter keepalive. With the serial tap at debug, the keepalive re-REQ
   (`re-subscribed on <host> (keepalive)`) goes out every 2 min per session,
   and its kind-0 filter reads `"limit":0`; the connect-time REQ keeps
   `"limit":1` and the idle screen still shows the profile name. Publishing a
   new kind-0 for the master while the board is up updates the name live.
   Under a relay you control, count the device's REQs over 30 min: about 15
   per session, not 45.
11. Back to relay 1. Make relay 1 drop the board once (restart the bench
   relay from 3, or block it for a minute) so the primary rotates to relay
   2, then let relay 1 come back. Within about 15 min the log shows `back to
   <relay 1>: ...`: `dialling it beside the primary` on a board with room for
   a second session (Heltec), or `one session fits, so leaving <relay 2> for
   it` (T-Display, where `secondary_index` stays null), and a ping on relay 1
   is answered again. With relay 1 kept down, the attempts come 15, 30, 60
   and then every 120 min, each costing at most one reconnect, and no attempt
   happens while an approval card is on screen.

## 36. The setup hold refuses before the card when the pairing cannot be saved (added 2026-10-19, BENCH-RUN 2026-10-21)

Bench failure, 2026-10-19, orange T-Display: NVS stats read 756 total, 627
used, 129 free entries; master 0 held 5 slots and its `connslots_0` blob was
over 5 KB. The owner held the FULL ACCESS card for 5 s, then `persist_slots`
failed and the reply was `could not persist client policy; request was not
applied`. A plain CONNSLOT_CREATE on the same master failed too
(`storage_unavailable`). After 3 slots were revoked (225 free) the same bundle
succeeded.

`heartwood_approve_bundle` now projects the master's slot table as the press
would leave it, serialises it as `persist_slots` does, and refuses with `no
room to save this pairing` (code -4), before any card, when the press's
writes do not fit in `free_entries` less the page ESP-IDF keeps free for
garbage collection (`common/src/nvs_room.rs`). The writes are modelled in
order: each persona registration the press makes first (a whole packed-chunk
rewrite plus the count blob) at its peak, then the slot table beside the old
one. Each blob is charged a chunk header on every page it could touch (6 on
the bench's 756 entries) and, for a skipped first page, up to 13 entries
(no more than its own data entries, none for a one-entry blob). An
unreadable persona registry refuses a bundle that registers a name. Cached
avatars count as room for the slot table only, since only `persist_slots`
drops them before its second try. The post-hold `persist_bind_or_rollback`
path is unchanged and still decides.

1. Tight partition, no card. Recreate the bench state (5 pairings on master 0,
   `get_status` or FIRMWARE_INFO showing about 129 free entries). Send a
   setup hold from My Signet over the relay: the reply is `no room to save
   this pairing`, no FULL ACCESS card appears, and the log shows
   `slot table would not fit in NVS (Some((129, 0)))` or close to it. Repeat
   over the cable (USB-bridged): the same reply, no card.
2. A guess learns nothing. In the state of 1, send the bundle with
   `create:false` and a right `expect`, then a wrong one: both get `no room
   to save this pairing`.
3. Room again. Revoke 3 pairings (free about 225) and send the same bundle:
   the FULL ACCESS card appears, the 5 s hold succeeds, and the slot survives
   a reboot. At 225 free the check lets through a projected table of up to
   2528 bytes (79 data entries + 6 + 1 + 13 = 99); record the `connslots_0`
   length if it is refused here.
4. The edge. Between 1 and 3, revoke one pairing at a time and note the
   free entries at which the check first lets the card through. If any
   bundle passes the check and then fails after the hold with `could not
   persist client policy; request was not applied`, record the free entries
   and the `connslots_0` length: the margin (a chunk header per page, up to
   13 entries for a skipped first page, one reserved page) is too thin.
5. Cached avatars. With the state of 1 plus cached avatars (`imav0`), check
   that a bundle refused without them is let through when the avatars would
   cover it, and that the save then drops them (log `dropped cached avatars,
   retrying`). A `create:true` bundle naming an unregistered persona is still
   refused when only the avatars would make room: the registry write comes
   before the slot write and cannot use them.
6. A derive. On the tight partition, a `create:true` bundle naming an
   unregistered persona is refused before the card (by `storage full` while
   the persona gate's 128-entry headroom is not met, else by `no room to
   save this pairing`), and nothing is registered.
7. Unchanged answers. CONNSLOT_CREATE and `heartwood_owner_narrow` on the
   tight partition still give their existing messages.

Bench run, 2026-10-21, orange T-Display on 7d6869e, laptop clients over the
relay unless stated. Every verdict below matched a prediction made from the
model above (need = data entries + 20 at 6 pages; available = free - 126,
plus cached-avatar entries for the slot table only). The mark added 131 bytes
to the table each time, and the saved table matched the projection exactly
both times.

- 1 PASS. A fresh client at 197 and again at 192 free (2536 and 2668 bytes)
  got `no room to save this pairing` in about 2 s with no card. Over the
  cable (encrypted USB path, same client key) at 177 free: the same reply in
  under a second, no card. The log line could not be checked: the T-Display
  release build has no console.
- 2 PASS. A right and a wrong `expect` both got `no room to save this
  pairing`.
- 3 PASS. At 221 free with a 1738-byte table the card appeared, the 5 s hold
  granted it, and the mark survived a reset.
- 4 PASS, at the exact edge. With a client whose label set the table size to
  the byte: 213 free and a 2015-byte table (need 88, available 87) was
  refused; 213 free and a 2013-byte table (need 87, available 87) raised the
  card, the hold saved a 2144-byte table, and it survived a reset. In that
  same state a bundle also naming natural-person was refused. No hold was
  followed by a failed save anywhere in the run; the check sits roughly 20
  entries above the real write.
- 5 PASS, without the drop. On a throwaway master with nothing registered,
  a cached avatar worth 63 entries at 136 free (table fits only with it,
  registry needs 14 of 10 free-only) refused a `create:true` bundle: the
  registry write does not use the avatars. With a 42-entry avatar at 158 free
  (free-only 32, table 54) the card appeared and the hold registered the
  persona and saved the table. The real save fitted first time, so the
  avatars were kept and `dropped cached avatars, retrying` was not exercised.
- 6 PASS. On the same throwaway master, `create:true` naming persona got
  `storage full` at about 128 free (the persona gate) and `no room to save
  this pairing` at 149 free. No card either time, nothing registered.
- 7 PASS. CONNSLOT_CREATE succeeded at 192 free and failed with
  `storage_unavailable: pairing was not saved` at 129; `heartwood_owner_narrow`
  at 173 free answered `changed:true` as before. Neither path has the bundle
  check.

### 36b. One FULL ACCESS card at a time: every refusal is seen, and a cable copy does not close the card (added 2026-10-21, BENCH-RUN 2026-10-22; the enrol-card half of 9 is not run, as it needs a board with a PIN)

Review round 3. S1: a FULL ACCESS card the one-card rule closed before it
reached the screen used to close silently, yet still restarted the 60 s rule,
so a client racing its own bundles could keep pairing blocked with nothing on
the board. Every such card now draws `NOT DONE / Pairing blocked / 2nd
request`, opened or still queued, and so does a FULL ACCESS card that closes
without ever reaching the screen for any other reason (it expired in the
queue). The refusal stays up at least 1.5 s before any card draws over it.
Over another card it is an overdraw, so
that card's page dwell starts again and a press held across the refusal does
not count. S2: a cable copy of the bundle on a relay FULL ACCESS card (same
client key, identity, inner id and params) is now NACKed `bundle already on
screen` before dispatch, instead of closing the card. A late copy of the
bundle whose card closed inside the last minute, whatever the outcome, is
dropped on the relay with no reply and no card, NACKed on the cable in both
the WiFi loop and the USB-bridged loop, and does not restart the minute. Client C below has its
own bound, exclusive Everything slot; a laptop script sends its bundles.

8. Queued, then refused. Put a sign card from another client on screen. C
   sends bundle A on one relay (it queues behind the sign card), then bundle
   B, with a new inner id, on another. Both get `another full access request
   arrived`. `NOT DONE / Pairing blocked / 2nd request` draws over the sign
   card and stays legible for about 1.5 s (time it), then the sign card comes
   back with its countdown still running. No
   FULL ACCESS card ever shows. A bundle from C inside the next 60 s gets
   `full access card shown recently`.
9. A hold across the refusal. Repeat 8 several times, starting a hold on the
   sign card as near as you can to the moment B is sent. A card follows a
   hold already under way to its end within one pass, so most tries end
   APPROVED before B is read, which is correct. The check is the other case:
   if the refusal is seen on the glass while the finger is still down, the
   sign card must not then show APPROVED without a fresh hold after release.
   Repeat with an enrol card on screen instead: after the refusal, the page
   on screen stays up for its full dwell again from the redraw.
10. Nothing on screen. Board idle, C sends A and B on two relays with no
    delay. Both get `another full access request arrived`. The refusal draws
    on the idle board, and the identity screen returns after about 5 s. An
    owner bundle from My Signet inside 60 s gets `full access card shown
    recently`, and the board has shown the refusal it refers to. After 60 s
    the owner's bundle raises its card.
11. Cable copy, relay first. A WiFi board with an authenticated heartwoodd
    on the cable, bridging the same master on overlapping relays. Send a
    setup hold from My Signet. One FULL ACCESS card shows. When the cable copy
    reaches the board, heartwoodd logs `device rejected encrypted request:
    bundle already on screen` and publishes nothing. The card stays up, the 5
    s hold grants, and the phone gets one reply, the success. A different
    bundle from the same client over the cable still closes the card with
    `another full access request arrived`.
12. Cable copy, cable first. With the setup of 11, have heartwoodd's copy
    reach the board first (or send the bundle over the cable, then the same
    encrypted request on the relay while the card is up). The cable card
    shows and blocks the relay loop. Hold 5 s: it grants, and the phone gets
    one reply, the success, with no `full access card shown recently`. The
    relay copy, read after the card closes, gets no reply and no card. Then
    a bundle from My Signet with a new inner id inside 60 s of the close
    still gets `full access card shown recently`, and one after 60 s raises
    its card: the dropped copy did not restart the minute.

13. Expired in the queue. Queue a FULL ACCESS card from C behind enough
    other cards (three 30 s sign cards, left unanswered) that it waits past the
    90 s queue limit without reaching the screen. When it is dropped, it is
    answered as expired, and `NOT DONE / Pairing blocked / 2nd request` draws
    over the card then on screen for about 1.5 s. A bundle from C inside the
    next 60 s gets `full access card shown recently`. If the card queue
    refuses the bundle busy first, record that, and use fewer cards ahead.

The T-Display release build has no console, so these steps are judged by the
screen, the replies and heartwoodd's log.

Bench run, 2026-10-22, orange T-Display on 7697b0c (WiFi mode, one relay),
laptop clients. heartwoodd was not used: a bench script sent one request (one
inner id, one set of params) over both the relay and the encrypted cable path
(0x10), standing in for its cable copy, and counted the relay replies. "Two
relays" ran as back-to-back sends on the one relay. Because of the save-room
rule (36), master 0 held only the sign-card client and one fresh bundle client
per step: with five pairings there, every bundle got `no room to save this
pairing` first.

- 8 PASS. Both bundles got `another full access request arrived`. The refusal
  drew over the sign card (seen, not timed), and the sign card came back and
  ran out its 30 s. No FULL ACCESS card. A bundle 10 s later got `full access
  card shown recently`.
- 9 sign card: correct on all four runs, but the case it is after was not
  reproduced. Untouched, the card timed out. With a hold already under way,
  APPROVED came before the bundles were read (their refusals came about 3 s
  late, while the board finished the hold). After a finger was lifted, the
  card re-armed and took the next hold. A sign card needs only a 2 s hold, so
  a hand press never landed with the finger still down when the refusal drew.
  Seen on the way: when the refusal draws over a held APPROVED result, the
  owner saw "several screens flash, too fast to read". The 1.5 s minimum holds
  back a card's next tick, not the result's redraw.
- 9 enrol card: NOT RUN. `enrol_unlock_phone` is refused on a board with no
  PIN (`phone unlock opens encrypted storage: set a PIN or vault key first`).
- 10 PASS. Both bundles got `another full access request arrived`. The refusal
  drew on the idle board, and the identity screen was back after about 5 s.
  20 s later a bundle got `full access card shown recently`, with nothing on
  screen. After 60 s a bundle raised its card.
- 11 PASS. The cable copy got the NACK `bundle already on screen` in 0.9 s and
  the card stayed up. After the 5 s hold, the relay sent exactly one reply,
  the success (`owner:true`, everyday).
- 12 PASS on the re-run (14:46), with the bench laptop's USB autosuspend off
  for the board (TLP `USB_DENYLIST="1a86:55d4"`, see below). The cable card
  showed, the 5 s hold granted, and the cable got the success at 21 s
  (`owner:true`, everyday). The relay copy, published 4 s after the cable
  copy, got no reply: none in 75 s. A bundle with a new inner id, sent as the
  card closed, got `full access card shown recently`. A bundle 68 s later
  raised its card (declined), so the dropped copy did not restart the minute.
  The first run, before the fix, lost the cable answer: the grant was saved,
  but no reply arrived (see below).
- Relay note for this run: the board's relay 1 started refusing every write
  that was not from its operator (`blocked: this relay accepts writes only
  from its operator`). The re-run went over wss://relay.primal.net, which is
  now the board's first relay (net config revision 10: primal, then
  the old relay 1).
- 13 PASS, with four cards, not three. Behind three 30 s sign cards, the last
  one closed at 88 s, still inside the 90 s limit, so the bundle opened its
  own card. Behind four, it expired in the queue: the reply was `timeout`
  after about 91 s, the owner saw `Pairing blocked`, and no FULL ACCESS card
  showed. The queue took four sign cards plus the bundle without answering
  busy.

**Found in the first run of 12 (the cause was the laptop; see the root cause
below): cable requests that go through the slot policy got no answer in WiFi
mode.** origin/main (b0d74ac) did the same. Over 0x10, bridge-authenticated, with every byte captured:
- `get_public_key` and `heartwood_owner_status` were answered in 0.2–1.2 s.
- These got nothing back after the 0x22 auth ack, not a byte:
  `nip44_encrypt` from an auto-approve slot (no card, screen dark), a
  `sign_event` that needed the button (approved, or timed out "Not signed"),
  and `heartwood_approve_bundle` (approved, grant saved).
- The board did not reset (uptime unbroken, `last_reset` power-on).

A code read of the 0x10 arm, `handle_encrypted_request` and dispatch found no
branch that ends without writing a frame. Next checks: the same requests in
USB-bridged mode, and `ping`. heartwoodd depends on these answers: as things
stand, a pairing approved over the cable is saved, but the phone only learns
of it by re-reading `heartwood_owner_status`.

**Root cause, 2026-10-22: the bench laptop, not the firmware.** The laptop
runs TLP, which sets the CH9102 (1a86:55d4, `cdc_acm`) to USB autosuspend:
`power/control` = `auto`, `autosuspend_delay_ms` = 2000. With the port open
and no traffic for 2 s, the bridge suspends. Every request that held the
board longer than that (any card) was answered into a suspended bridge.
- A firmware build that buffered its trace in RAM showed the board writing
  the 0x35 reply at about 32 s (`T writing`, `T done`). The host got 364
  scrambled bytes as the bridge resumed: the frame's tail, a middle slice,
  the tail again. No reader can parse that, so the reply looked lost.
- On the unmodified 7697b0c image, `power/runtime_status` read `suspended`
  for the whole 30 s card, and `active` again only when the reply landed.
- Same image, host sends one 0x00 byte a second while it waits (the frame
  reader drops non-magic bytes): the bridge stayed `active`, and the reply
  arrived whole. `nip44_encrypt` and `sign_event` each answered
  `{"error":"timeout"}` at 33.2 s (613 bytes, frame CRC good).
  `get_public_key` answered in 1.1 s either way.
- The `nip44_encrypt` "no card" was really an identity card. A fresh slot
  records no identities (`ids` empty), so the gate shows ALLOW AS for the
  master's key. The firmware called the card's draw every second and timed
  out on schedule. The screen read dark at the bench, and whether the panel
  was lit is still unchecked: that needs someone at the board.

No firmware change. A host that bridges a UART board must keep autosuspend
off for the bridge: `power/control` = `on` (a udev rule, or the TLP USB
denylist). Otherwise heartwoodd loses every reply that follows a card.
`echo on` was not tried, since it needs root on the bench laptop. The
native-USB boards (V4, C6) were not checked.

**Bench 2026-11-08, T-Display, 7697b0c image: "the first FULL ACCESS card
did not draw".** In the morning, with the board up about 2 h 20 min, the
phone's first one-hold bundle left the panel backlit and black for about
45 s. The phone then read "wasn't approved", and a retry 86 s after the
first got `full access card shown recently`, so the card had opened and
timed out. A retry about 90 s later drew normally. Rerun from the laptop
in the afternoon, with a webcam on the panel at one frame a second and no
button press at any point:

| Run | Result |
|---|---|
| Fresh board (power-on 13:04), bundle at 13:10 | Card drew within about 1 s, paged its words, armed, and showed `Expired / no change made` at 45 s. |
| `heartwood_capabilities` with the panel dark, 13:11 | **FAIL (fixed in this PR).** The backlight came on over a black frame and stayed on for the full 30 s blank timeout, with nothing drawn. Any request or cable frame that draws nothing does the same in the WiFi loop. That is the backlit-black screen seen in the morning, and probably the "screen read dark" ALLOW AS card above. |
| Idle 13:12-15:45, untouched (webcam frame each minute) | The panel stayed dark throughout. |
| Bundle after 2 h 33 min idle, uptime 2 h 40 min, 15:45 | **PASS, not reproduced.** The card drew, paged, and expired on time. It went up about 7 s after the send (1 s when fresh). The reply came in at 52.5 s, against 46.8 s when fresh. |

The code agrees with what the webcam saw. A card that times out after
45 s has been ticked, and every tick redraws it as the countdown changes.
Nothing in the firmware sleeps or re-initialises the ST7789 controller, and
there is no power management. So the morning's missing card is not
explained. One possible reading: the phone's `connect` and capabilities
requests had left the panel backlit and black, and the card came up some
seconds later than expected (the afternoon's took 7 s after the idle; that
run did not show whether the relay or the board's session was the slow
part). Not proven. The fix
draws the idle screen whenever a request or cable frame wakes the panel,
so a backlit black panel no longer appears. If a FULL ACCESS card ever
again fails to draw, it will now show as the idle screen staying up rather
than as black.

Bench setup notes: the save-room check refused the test bundle at 216 free
entries (`no room to save this pairing`, before any card) until five old
bench slots were revoked (330 free). Moving the board pulled its USB cable,
which is a power-on reset that restarts any idle being measured.

## 40. A PIN guess is counted before it is checked (#254; added 2026-10-28, NOT YET BENCH-RUN)

Beta.29 wrote the wipe counter only after a wrong PIN was refused, so a power
cut between the refusal and the write made that guess free, as often as
wanted. A guess is now counted on flash, and read back, before it is checked;
the counter is written in place (never erased first); a vault key that is a
PIN padded with zeros is refused on every unlock path; and the fifth guess
warns on screen. Use a board with a PIN set (Heltec and T-Display both, for
item 6), and USB.

1. A wrong PIN raises the count: the log reads `PIN incorrect — attempt n/5`,
   rising by one per wrong guess, and the screen shows `Wrong PIN` with the
   attempts left.
2. The count survives a power cut. Enter a wrong PIN, cut the power while the
   board is checking it (during the key stretch), power on: the count includes
   that guess.
3. The right PIN clears the count. After two wrong guesses, enter the right
   PIN: the board unlocks and the count reads 0 after a reboot.
4. Five wrong PINs wipe the board, as before.
5. A vault unlock with a zero-padded PIN is refused. Send VAULT_UNLOCK with the
   PIN's ASCII digits followed by zero bytes to make 32 (for "1234",
   31 32 33 34 then 28 x 00): NACK, the board stays locked, and the PIN count
   is unchanged. On an unlocked board, VAULT_SET with such a key answers
   `weak vault key`.
6. The last attempt warns. After four wrong guesses, enter the right PIN: while
   it is checked, the screen reads LAST ATTEMPT above "Keep power on", inside
   the panel on both boards and in both orientations. The board unlocks and the
   count reads 0. (Do not cut the power here: with the count at 5 on flash the
   next boot wipes the board, which is the case the warning is for.)
7. A guess the board cannot count is refused untried. Only if a board with a
   full NVS is to hand (since #197 the count is a one-entry `u8` item, so a
   raise needs one free entry and the refusal is rarer than it was): the PIN
   is refused with `storage_full: the PIN was not tried` (heartwoodd says "PIN
   not tried"), the count is unchanged, and nothing is wiped.

## 42. NVS values are replaced in place, under an entry budget (#197; added 2026-10-28, NOT YET BENCH-RUN)

esp-idf-svc's `set_blob`/`set_str` erase a key before writing it, so a power
cut between the two left no value at all. Every blob write now replaces in
place, is planned against the partition's entry budget first, and falls back
to erasing first only for keys whose old value is recoverable elsewhere. A
refusal for lack of room now says `storage_full:` rather than reading as a
fault. Use a spare V4 with the legacy-nvs-bigapp layout, filled to about 17
available entries (the bench V4's state), never the owner's board. The
section 40 headed "A PIN guess is counted before it is checked" (#254) covers
the PIN counter; run it first.

1. Upgrade from beta.17 with one failed PIN guess recorded: the count carries
   over.
2. Revoke a pairing over USB and over the relay: the client stays refused after
   a power cycle, and no legacy default pairing appears.
3. Cut the power during that revoke: after the boot the table is the narrower
   one or empty, never the wider one, and the board does not boot-loop.
4. Remove a persona, then an identity, on the full board.
5. Make a relay management change with 5 to 8 entries available.
6. Try a network change and a bridge-secret replace on the full board: both
   come back storage full, and the old values are kept after a reboot.
7. Reconnect a client with a new key on the full board.
8. A new pairing on the full board is refused before any card with `storage_full:
   not enough storage left for another pairing; remove an unused pairing, persona
   or avatar first` (USB CONNSLOT_CREATE, and relay `create_client` /
   `nostrconnect`). A new phone and an avatar are refused the same way, with
   their own wording.
9. A persona bundle that would not fit is refused before its card, not after
   the hold: with room for one registration but a two-name bundle, the
   approval is refused up front. The refusal threshold is about 3 entries
   higher than before (section 36 item 6 was recorded at 149 free).
10. A revocation whose save failed says what helps. Hard to stage; record what
    the board answers if it happens:
    - lack of room: `storage_full: ... there was no room to save it; free some
      room (remove an unused pairing, persona or avatar), then repeat the
      request`; after freeing room, the repeated revoke answers success and
      the client stays refused after a power cycle;
    - an identity whose table cannot be read or written: `storage_unavailable:
      ... restart the device, then repeat the request if the pairing is still
      listed`;
    - any other failure: `storage_unavailable: ... repeat the request to try
      the save again`, and the repeat then saves it.

## Notes

- Restore and OTA are **USB-only** by design; remote OTA is not implemented.
- The recovery phrase only ever appears on the device's OLED — never in the browser.
- If a step wedges, RESET the board; an unsaved phrase staying on screen is the
  safe failure (nothing is stored until the final hold).

## 38. Relay sign-in, NIP-42 (added 2026-10-22; benched 2026-10-22 on strfry; re-benched against khatru 2026-11-02)

Benched 2026-10-22: a T-Display flashed with this build signed through the
gated strfry relay (allowlisted masters) and served clients on it. The
2026-11-01 review found the sign-in went out as an `["EVENT", …]` frame, which
strfry accepts as auth but a strictly-NIP-42 relay does not; it now goes out
as `["AUTH", <event>]`.

**Re-bench against a strict relay, 2026-11-02.** Same T-Display, firmware
0.18.0-beta.29 (merged main with the AUTH frame fix), bench relay a
purpose-built khatru v0.19.1 service behind Caddy on the project box, at a
throwaway DNS name created for the day (name and container removed after
the run; the bench service itself was kept out of the repositories). khatru verifies
the 22242's signature, challenge and relay tag itself (its `ServiceURL` was
set to the exact URL the board dialled), so an accepted sign-in proves the
frame end to end; the relay logged every REQ decision, every accepted
identity per connection, and every event it was offered. One bench note for
the next operator: this release artifact compiles logging out entirely
(`log/release_max_level_off` is a default feature), so no serial lines
exist on it; relay-side logs and read-only `net-config` runtime reads stand
in below. The relay stored nothing except kind 24133 in its store mode, so
the profile-name clause of step 2 had no profile to serve. Per step:

1. **Relay that never asks — pass.** Gate off: the board's catch-up REQs
   (kinds 0, 1059) were served, and not one kind-22242 arrived at the relay
   in any frame. The board signs in when asked, never unasked.
2. **Allowlisted masters — pass.** Gate on, the master in the allowance. A
   clean dial: REQ closed `auth-required:` after the hold, the board
   answered the challenge, the relay accepted the master first and the
   per-boot probe key second (two valid 22242s), the REQ was re-sent and
   served, and an unpaired bench client's NIP-46 `ping` over this relay was
   answered (`pong`). No persona key ever signed in, then or in any step.
   Recorded caveat: khatru keeps exactly one authed identity per connection
   (the latest AUTH), so the probe, signing second, is the identity the
   session then holds; on this union-style gate the master carried, on a
   stricter one-identity gate it would not. Filed as #264 with the log.
3. **Late sign-in** — not isolated this run; the REQ hold ran at 2 s
   throughout and the re-send-after-OKs path fired on every gated dial,
   which is the host-tested half of the step.
4. **Refused — pass.** Authed but unserved `restricted:`: the session
   dropped with runtime class `relay_refused`, the host cooled, and the
   board redialled exactly once a minute (dials at 08:52:46, :53:46,
   :54:46, :55:46, :56:46), never every 3 s, never restarting while a
   session opened. Once the allowance returned, the next full sign-in was
   served again (observed 60 s later).
5. **Every key refused** — not reachable on stock khatru, which decides
   AUTH validity itself and never answers a valid 22242 with OK false; the
   same refusal family is covered by step 4 and the host tests.
6. **Challenge spam — pass relay-side.** Ten repeat challenges, one a
   second, from connect: the board signed its two sign-ins (master, probe)
   at the start and answered none of the eight that followed, while the REQ
   stayed served throughout.
7. **Locked** — not re-run: the board is `at_rest: none`, and the locked
   phase signs through the same `ws_send_auth` that steps 1-6 just proved.
   Recorded, not re-proven.
8. **Publish-only** — not re-run: this board has no phones enrolled
   (`unlock_phone_count: 0`), so no relay-update round can run. The
   publish-only connections still build no AUTH by construction, which the
   framing fix did not touch.

At the close the board was patched back to its live list
(the project's own gated relay first, then relay.primal.net, nostr.mom and
offchain.pub; revision 16)
and returned home onto relay 1 through the NIP-42 gate as its first act —
the gated path serving the strict-verified build.


The relay loop answers a relay's `["AUTH", <challenge>]` itself (no button):
kind 22242, tags `relay` (the URL the board dialled) and `challenge`, empty
content; masters plus the per-boot probe key when unlocked, the one-time
unlock key when locked. Needs a relay you control that sends a challenge on
connect, holds a REQ about 5 s for a sign-in, and answers `auth-required:` /
`restricted:` (below, `wss://auth.example.com`), with the serial tap open.

1. Relay that never asks. On a relay that sends no `AUTH`, the serial log has
   no `signing in` line, and the relay's own log shows no kind-22242 from the
   board. Everything in section 35 behaves as before.
2. Allowlisted masters. Add the board's masters to the relay's allowlist and
   make it the only relay. The log shows `signing in to auth.example.com as
   <masters + 1> key(s)`, the relay answers each with `OK true`, the held "hw"
   REQ is served (EOSE, profile name on the idle screen), and an unpaired
   client's NIP-46 `ping` is answered. In the relay's log every 22242 carries
   exactly the two tags, `relay` equal to the configured URL as typed, and an
   empty content; no persona key signs in.
3. Late sign-in. Make the relay close the REQ at once (`["CLOSED","hw",
   "auth-required: sign in"]`) before the `OK`s. The log shows `signed in to
   auth.example.com; subscription re-sent` once, then EOSE.
4. Refused. Take the masters off the allowlist (the board has personas, or
   the relay applies only the allowlist): the REQ is closed `restricted:`,
   re-sent once, closed again, and the log shows `relay refused us (sign-in
   refused) on auth.example.com; leaving it 10 min`. With it the only relay,
   the board redials it once a minute (`every relay refused us recently`),
   never every 3 s, and never restarts while a session opens. Put the masters
   back: within about a minute the board is served again.
5. Every key refused. Make the relay answer every 22242 `OK false` and close
   the REQ `auth-required:`: the same 10-minute back-off, no second sign-in on
   that connection.
6. Challenge spam. Make the relay send a fresh `AUTH` every second: the board
   signs in at most twice per connection, and the log shows `not answered:
   repeat, in flight, or past the per-connection cap` for the rest.
7. Locked. With a vault-locked board and the relay requiring sign-in for the
   `locked` REQ (`#p` = the unlock key) but not allowlisting it: the log shows
   `locked: signing in to auth.example.com as the unlock key`, the 22242's
   author is the same key the kind-24135 announcement carries, and a Sapwood
   unlock (kind 24136) arrives and unlocks the board.
8. Publish-only. During a phone relay-update round (section 29's relay
   change) on this relay, the publish-only connection sends no 22242.

## 39. LUD-26 shares and address proofs (added 2026-11-04; items 1-4 and 6-9 run in part 2026-11-05 on a T-Display)

For current LUD-26 mints (conformance 0.19.0), send `proof_format: "tagged"`
in the `heartwood_note_address_proof` parameters and check for the same
field in the reply. An omitted format preserves the legacy proof, including
for Moneyer's NIP-98 `/names` route. On a bench signer linked to Notecase and a
loopback Moneyer 0.24.0 with fake Lightning, register a share-owned name,
move it and unregister it. Confirm each action still needs one address
proof card, both PUT signatures are accepted, and declining the card sends
no mutation. A signer that ignores the format should get a firmware update
message in Notecase before it sends the address mutation.

Pay the test name through the fake Lightning backend and check the key note
has a timed `cs1`. Accept its RECEIVE card and check the note lists with its
certificate intact. Pay again and scan from Notecase before the second wrap
reaches the signer. The scan should claim the second note with its certificate
intact. Export a key note and redeem it at the test mint. Use a separate
signer or restore a backup taken before this test when downgrading to firmware
that only reads legacy certificates.

**Run 2026-11-05, on the owner's live T-Display, not the bench V4.** CI's
`app-tdisplay` artifact from `01e2b5f`, app-only at 0x10000 (partitions-4mb:
factory 0x10000, 3 MB) after a full 4 MB read-back kept as the rollback; the
version string is unchanged (0.18.0-beta.29), so the build is told apart by
behaviour. Driven by notecase's `feat/heartwood-lud26-shares` over the relay.
- Item 1, partly: every stored note listed in the same state after the flash.
  Not yet run: collecting a key note to show its `ck1` still releases.
- Item 2: share 0 is a 113-character `cx1`, the same on a second ask; share 1
  differs; share 20 is `bad_request`; `legacy` is the 112-character branch the
  mint has on file, `superseded` another. The no-`share` and both-fields cases
  were left to the host tests.
- Item 3: two live names at moneyer.dev moved off the legacy branch, one card
  each, onto shares 0 and 1; the mint then held each share's 113-character
  `cx1`. A scan of 188 keys afterwards found nothing unpaid.
- Item 7: all ten refusals (whole-branch register, wrong share, a stranger's
  `cx1`, this npub's at another mint, update onto the share on file,
  unregister with `cx1` or `share`, register with `on_file`, `moneyer.dev.`,
  `:8443`) answered `bad_request` in 1.7 s each, a plain round trip: no card.
- Item 9, junk half: ten gift-wrapped key notes for keys the device does not
  hold, published to the relay it was serving (its own gated relay, found by
  pinging through each relay alone; damus and nos.lol were unreachable from the
  bench). A no-card ping every 1.5 s held at 1.7 s (worst 3.3 s, as before
  the batch), none unanswered. After `espflash reset` it answered within about
  30 s and then at 1.7 s throughout two minutes of catch-up: no stall, so no
  RAM cache of share keys is needed for this. The timing of a real wrap on
  share 0 against one on old keys waits on item 4.
- Item 4, partly: a 26 sat payment to a moved name was minted to its share 1,
  key 0, and the mint published the wrap 1 s later. No RECEIVE card was seen
  (the device trusts no senders, and the card's 30 s had likely run out before
  anyone looked), so the note came in by scan instead: `heartwood_note_claim`
  derived share 1's key and stored it CONFIRMED (item 6's positive case). Then
  the wrap itself: after `espflash reset` the catch-up re-read it and the
  RECEIVE card for it was seen (a card follows only a key found, so it opened
  on share 1); left to time out, the device still held the one note.
- Item 8, partly, on the signed beta.30 image (same T-Display, same live
  pairing), with register proofs for an unused name on shares 18 and 19, none
  ever posted. Section 34 item 4: a decline answered `user denied` and a card
  left alone answered `timeout` after its 30 s, neither with a `sig`. Item 6:
  two proofs sent together from one client raised two cards, one after the
  other, each with its own name and share; left to time out, they answered
  separately at 32 s and 62 s. Item 9: a client key the device never bound got
  `unauthorised` for a share and for a proof, with no card. Item 8, cable half:
  this board runs WiFi-standalone, so the 0x70 frame NACKs `cash_address_proof`
  and `cash_address` alike ("use heartwood_note_* over the relay") before
  parsing them; the surface's own `bad_request` needs a board in the USB tier.
  The relay answered at 1.7 s after the port was opened.
- Not yet run: 5 (moneyer.dev has registration closed, and a fresh share is
  spent for life); from item 8, section 34 items 5 (pinned always-ask on an
  auto-approve slot), 7 (escalate slot) and the heartwoodd-bridged card, each
  of which needs the board reconfigured (the gating code is unchanged since
  beta.29; host tests pin `pinned_physical` and `device_press_only` for the
  proof); and nothing on the V4 (only CI's size gate, 2,352 B spare).


moneyer 0.22.0 and dni's lnurl-mint take only LUD-26 (luds `92e430f`): a
name is registered to a share's 65-byte `cx1`, `S/0'/2/n'` below
`S = m/139'/d1..d4` (d1..d4 hashed from the mint's hostname WITHOUT its
port), and its notes are `S/0'/2/n'/i`, plain BIP-32. Advertised as
`note_address_v2` in get_status (no `note_address_proof_v1`). Shares are 0 to 19. Drive it with
scripts/nip46-client.mjs from a bound slot until notecase grows the
commands. Release build only, app-only flash on the bench V4 (its one-off
partition table, see the V4 notes); the stored notes must survive it.

1. Stored notes survive: before flashing, record `heartwood_note_list`; after,
   every note is still listed in the same state, and a key note collected
   (`heartwood collect`) still releases a `ck1` the mint accepts (the key is
   stored; nothing is re-derived).
2. `heartwood_note_address` with `{"host":"moneyer.dev","share":0}` answers
   `share` 0 and a 113-character `cx1` starting `cx1`,
   with NO card; the same request again answers the same `cx1`; `share` 1
   answers a different one. With no `share`, or `share` 20, it answers
   `bad_request` and no `cx1`. `{"host":"moneyer.dev","branch":"legacy"}`
   answers `branch` and the 112-character whole-branch `cx1` the bench names
   are on file with (compare it with the mint's record); `superseded` the
   older one; both `share` and `branch` is `bad_request`.
3. Move a legacy name (one of the bench names at moneyer.dev, on file with the
   64-byte whole branch): `heartwood_note_address_proof` with
   `{"host":"moneyer.dev","name":"<name>","action":"update","share":0,
   "cx1":"<share 0 cx1>","on_file":"<item 2's branch cx1>"}`. Expect ONE
   ADDRESS PROOF card reading `<name>@moneyer.dev` over
   `move: old keys > share 0` (watch the OLED); hold. The reply has `sig`,
   `pubkey` (x(P) of the branch, the key its 64-byte cx1 carries) and
   `newsig`, `newpubkey`. PUT `cx1`, `sig`, `newsig` to
   `/.well-known/lnurlp/<name>`: moneyer answers `{"status":"OK"}` and the
   name's cx1 is now the share's (moneyer's `shares.ts` takes a legacy row's
   proof from the branch key x(P), the first of its `proofKeys`).
4. Pay the moved name a few sats: the wrap opens to a note on share 0 (no
   card from a trusted mint key, as in 15.2), and `heartwood_note_list` shows
   it CONFIRMED with its `p` and `index`. A payment that landed on the old
   branch before the move still opens (15.2 again, on old keys).
5. Register a fresh name: `action` `register` with `share` 1 and its `cx1`
   reads `register, share 1`; POST `cx1` and `sig` to the spec route (or
   `/names` with NIP-98): moneyer answers OK (or a `pr` for the address fee).
   A name of 30 characters reads as its head and tail around `..` beside the
   whole `@moneyer.dev`.
   Unregister it: `{"action":"unregister","on_file":"<share 1 cx1>"}` reads
   `unregister, share 1`; DELETE with `sig` clears the share.
6. `heartwood_note_claim` with `{"host":"moneyer.dev/w","index":<i>,
   "amount_msat":<m>,"p":"<cp1>"}` for a share note found by a scan answers
   `share` n; one for a note on old keys answers `branch` `legacy`. Without
   `p` it needs `share`, else `bad_request`.
7. Refused with NO card, `bad_request` each time: a register naming the
   64-byte whole branch, a `cx1` that is not the named `share`, another npub's
   `cx1` or this npub's at another mint, an update whose `on_file` is the
   share it moves to, an unregister carrying `cx1` or `share` (the v1 shape),
   a register carrying `on_file`, a host `moneyer.dev.` or `:8443`, and
   section 34's name and host cases.
8. Rerun section 34 items 4 to 9 on the new shape (decline and timeout sign
   nothing; pinned always-ask with an auto-approve policy; two proofs back to
   back raise two cards; an escalate slot refuses outright; the USB-bridged
   card is the generic extension card; an unbound client is `unauthorised`).
9. Timing: a wrap for a key on old keys is found only after all twenty
   shares are tried. Note how long the RECEIVE toast takes for one on share 0
   and one on old keys, and that the relay loop keeps answering meanwhile.
   Then send a batch of ten junk wraps (a key note for a key the device does
   not hold) and reboot: each is searched on all twenty shares and both old
   branches before any card, and again on every catch-up after a reboot.
   Time the relay loop through the batch; if it stalls noticeably, cache each
   mint's share public keys in RAM before release.

## 40. Crash detail, and list_clients in one buffer (added 2026-11-13; items 1, 6 and 7 run in part 2026-11-13, item 3 on 2026-11-14, on a T-Display)

Why: a T-Display on 0.18.0-beta.34 reset with `last_reset` `panic` and
`crashed_during` "relay mgmt list_clients", and recorded nothing more. The
cause is not confirmed. Host measurement (`common/tests/list_clients_memory.rs`,
64-bit) puts the old reply build at about 60 KB of heap for a 5 KB reply of
five ordinary apps, which a no-PSRAM board with its TLS sessions up may not
have; the new build peaks at about 6.4 KB, and 14.5 KB through encryption.

Crash detail:
1. Power-cycle the board. FIRMWARE_INFO carries no `crash_detail`, and
   `get_status` (device operator) has `crash_detail` `null`.
2. A planned restart (an identity change, or the relay watchdog) also shows
   no `crash_detail`, while `crashed_during` keeps naming a watchdog restart
   as before.
3. After the next crash reset on any board on this build, record
   `last_reset`, `crashed_during` and `crash_detail`. `alloc-failed` with
   `alloc_failed_bytes` near a reply's size points at heap exhaustion in that
   operation; `rust-panic` names the line; `unrecorded` means neither hook
   fired (watchdog, stack overflow, CPU exception, C abort).
4. A per-identity delegate's `get_status`, full and low-heap, carries no
   `crash_detail` key.
5. `panic_site` never shows more than the path after `src/` and a line: no
   home directory, no message.

list_clients:
6. Sapwood's clients view on the T-Display lists every app with the same
   fields as before (labels, kinds, methods, approvals), and the USB slot
   list (frame 0x42, also rebuilt on the new serialiser; heartwoodd reads
   it) agrees.
7. Leave the clients view open for 10 minutes on the T-Display with all its
   relays live, polling as Sapwood does. No reset; note `get_status`
   `free_heap` and `largest_free_block` before and after.
8. If a reply ever reads "device low on memory; state unchanged, retry
   shortly", it should clear on a later poll; note the heap figures.

**Run 2026-11-13, on the owner's live T-Display.** CI's `app-tdisplay`
artifact from `d02223c` (app.bin SHA-256 `f2deea06…`), written app-only at
0x10000 with esptool at 115,200 baud; esptool's hash check passed. A first
attempt at 460,800 failed mid-read on the CH9102, before any write. The
board's own partition table was read first (factory at 0x10000, 3 MB). Only
the app slot was read back as the rollback, not the full 4 MB: with `at_rest`
`none` the NVS holds the seed in the clear. That slot was the
v0.18.0-beta.34 release's `app-tdisplay.bin` byte for byte, so the rollback
is that asset at 0x10000. The version string is unchanged (0.18.0-beta.34).
Before the flash, 25,575 s up on beta.34: free heap 62,432, largest block
47,104. Driven by USB frames and by `scripts/mgmt-request.mjs` with the
board's operator key over its own gated relay; Sapwood's screens were not
looked at.
- Item 1: after the flash's power-on reset, FIRMWARE_INFO had no
  `crash_detail` key, and the operator's `get_status` had `crash_detail`
  `null`, as it did in all 86 polls of item 7.
- Item 6, without Sapwood: `list_clients` over the relay returned all five
  apps, a reply of about 7.8 KB. The USB slot list (0x42) returned 7,914
  bytes of valid JSON with every `secret` empty. Every field the two share
  was equal, slot for slot; `ids`, `secret` and `wb` are USB-only, as
  before. Free heap was the same before and after the USB read.
- Item 7: `get_status` then `list_clients` every 4 s for 10 minutes, as
  Sapwood's relay view polls. 86 of 86 rounds answered; uptime went from
  2,541 s to 3,139 s with no reset. `free_heap` was 66,068 at the start and
  settled at about 63,300 from round 30 (last 61,904); `largest_free_block`
  was 61,440 in most rounds and dipped twice to 32,768. Idle over USB
  afterwards: 70,896 free, largest block 65,536. Ten minutes does not rule out
  a slow leak, and the cause of the original reset is still unconfirmed.
- Item 8: the low-memory reply was never seen.
- Not run: item 2 (it restarts the live signer), items 3 and 5 (no crash on
  this build yet), item 4 (host-tested only).
- Sapwood, from its code: a relay refusal shows in its log as "WiFi status
  refresh failed: client list too large for one reply (…)", but over USB any
  0x42 NACK shows as "Slot list read denied", dropping the reason ("slot list
  too large", "low memory"). A Sapwood follow-up.

**Run 2026-11-13, the v0.18.0-beta.35 release image, on the same T-Display.**
beta.35 is #279 (the `d02223c` build above) plus #280, which makes a mutation
whose reply does not fit the heap say the change was applied. The draft
prerelease's `app-tdisplay.bin` (SHA-256 `f2566e6c…`; `image-info` reports
0.18.0-beta.35 with a valid hash), its ed25519 signature checked locally
against `firmware/ota-release-pubkey.hex` for board `tdisplay`. Before the
write, the partition table read back byte-equal to the release's
`partition-table-tdisplay.bin`, and `verify-flash` confirmed the installed app
was the `d02223c` build, the rollback image. Written app-only at 0x10000 at
115,200 baud; esptool's hash check passed. Checked against the release gates
at the end of `docs/dev-state-recovery.md`, by USB frames and by
`scripts/mgmt-request.mjs` over its own gated relay; Sapwood's screens were
not looked at.
- Retained state: 56 minutes after the flash, FIRMWARE_INFO reported
  0.18.0-beta.35, `at_rest` `none` (so the gates' unlock steps do not apply)
  and NVS 542 of 756 entries used. It read 544 at the `d02223c` flash, and no
  reading in between places the change. One master with 5 apps, as before; the
  USB slot list was 7,914 bytes with every `secret` empty. The note count was
  not read: a WiFi-standalone board NACKs NOTE_CMD and relay management has no
  note method, so it needs the switch to USB mode.
- Reboot: a chip reset through esptool's RTS line at 11:54:39Z, with no
  write; not a cable unplug. At 12 s up: `last_reset` `power-on`, no
  `crash_detail` key (item 1 again), NVS 542, the same master and apps, the
  same 7,914-byte slot list; free heap 107,176, largest block 106,496. The
  first relay `get_status` timed out while WiFi came up; the retry answered at
  103 s with beta.35 and `crash_detail` `null`, and `list_clients` returned all
  five apps.
- Heap, item 7's question over a longer span: relay `get_status` once a minute
  for an hour. 60 of 60 answered; uptime went from 1,026 s to 4,390 s with no
  reset, `crash_detail` `null` throughout. Free heap was 74,428 at 103 s and
  54,224 at 1,026 s, then fell steadily to 52,176 at the end, about 35 bytes a
  round (2 KB an hour); the lowest was 51,552. The largest block was 43,008,
  then 40,960 from 28 minutes in. That is below the `d02223c` run (about
  63,300 settled, under heavier polling) and beta.34 before the flash (62,432
  after seven hours up), and it had not levelled off within the hour. Whether
  the fall comes with each request or is state filling to a bound is not
  known; the 32-entry sign audit ring records signing requests, not these
  reads. A reading some hours on would tell.
- Heap, some hours on: one more relay `get_status` at 20:00:02Z, 6.87 hours
  after the hour's last round, with nothing from this test polling the board
  in between. Uptime 29,122 s, `last_reset` `power-on`, `crash_detail` `null`.
  Free heap was 47,196, down 4,980 (about 725 bytes an hour, a third of the
  rate while polled), and the largest block 34,816, down 6,144. The fall goes
  on without these reads, more slowly, and the largest block is shrinking
  faster than free heap. One client the board does not authorise was sending
  it a request every 30 seconds throughout, logged as refused from 13:30Z on.
  The same client had been failing at that rate, its error printed blank,
  since before the beta.34 boot above, so it ran through the `d02223c` run
  too. Whether that traffic or time-based work accounts for the fall is not
  yet known.
- Not run: items 2 to 5, as before; item 8's reply was not seen.
- Settlement: the small-value mint-confirm-export-melt-spent round trip was not
  run; the owner set it aside.
- The Sapwood follow-up above is done: Sapwood shows why a 0x42 read was
  refused (sapwood#192).

**Overnight 2026-11-13 to 14, and a crash, on the same T-Display on beta.35.**
Relay `get_status` every 30 minutes from 20:15Z, by `scripts/mgmt-request.mjs`
with the device operator key.
- A new pairing was made between 20:46Z and 21:49Z: a slot for the client the
  board had been refusing (run above). NVS went from 543 to 567 entries across
  it, and 569 by 22:19Z. That client's own log, which has no timestamps,
  shows the same NIP-46 `connect` refused as "unauthorised" every 30 seconds
  from its 13:30Z restart, 879 attempts, then a restart onto the new slot and
  a successful connect. 879 attempts 30 s or more apart end at 20:50Z or
  later, and its process started at 21:05:48Z, inside that window. After it
  connected, five of its relay sign-in requests through the board timed out;
  the log was last written at 08:12Z.
- From 21:49Z to 07:53Z, 20 of 21 rounds answered (06:23Z timed out). Free
  heap held at about 45,000: between 44,288 and 45,376, apart from 43,028 at
  01:50Z and 41,520 at 07:23Z, each back by the next round. The largest block
  was 32,768 in most rounds (34,816 in two early ones, 31,744 and 30,720 at the
  two dips). No reset, `crash_detail` `null`, uptime 71,927 s at the last
  round. The evening's fall did not go on overnight, with the refused
  client gone.
- Item 3, run: at about 08:09:35Z (uptime 834 s at 08:23:29Z) the board reset
  with `last_reset` `panic`, `crashed_during` "relay envelope kind 24134" and
  `crash_detail` `{"cause": "alloc-failed", "alloc_failed_bytes": 14526,
  "alloc_failed_caps": 6144, "alloc_failures": 1, "panic_site": null}`. Three
  seconds earlier a relay `list_clients` had been sent with the operator key;
  it timed out. After the new pairing the reply's plaintext had grown into
  NIP-44's 8,193 to 10,240 B padding band, a 13,744-byte ciphertext, and
  `ws_send_framed` then asked for one frame of 14 + 13,744 + 768 = 14,526
  bytes while the event still held the ciphertext. `response_transportable`
  allows for one allocation that size, not two. Item 6's five-app reply (about
  7.8 KB) was in the band below and went out. #286 streams the frame through a
  512-byte buffer instead (run below).
- After the reset: free heap 66,256, largest block 65,536, and NVS 603 entries,
  up from 569. The crash record is kept in RTC memory, so this run does not
  account for the rise.
- Refused-connect soak, run 09:19Z to 10:49Z on the same boot: an unpaired
  client key sent a NIP-46 `connect` with a wrong secret every 3 seconds, the
  same request and "unauthorised" reply as the client refused overnight. 1,799
  sent, every one answered, no reconnect, no reset. Relay `get_status` every
  10 minutes: free heap 46,876 at the start and between 46,672 and 46,852 in
  eight of the nine rounds after; 44,912 at 80 minutes, back to 46,676 by the
  next. Largest block 34,816 throughout (36,864 at the start). Twice the
  overnight client's refusals in 90 minutes, with no fall, so refused
  `connect`s are unlikely to explain the evening's drop. Stopped at 90 of a
  planned 120 minutes once the dip had recovered.
- #286, run: CI's `app-tdisplay` artifact from `0e3d511` (app.bin SHA-256
  `c0a2068a…`) written app-only at 0x10000 at 11:02Z, replacing the signed
  beta.35 release image, which `verify-flash` matched first and which is the
  rollback. The version string is unchanged (0.18.0-beta.35). After the
  power-on reset: no `crash_detail`, and NVS 569 entries, the figure before
  the panic. At 1,046 s up, free heap 68,816 and largest block 59,392; one
  relay `list_clients` then listed six apps, an estimated 8,680 B of
  plaintext and so a 13,744-byte ciphertext, the size that panicked (worked
  from the decrypted reply, not measured on the wire). No reset; 68,660
  and 59,392 after, 68,748 five minutes on. With that much heap the old
  whole-frame build might have passed too, so this shows the streamed frame
  arriving intact; that the second content-sized allocation is gone rests on
  `common/tests/ws_frame_memory.rs`.

## 43. Site links made with a hold (added 2026-11-14, NOT YET BENCH-RUN)

`heartwood_link_create`, `heartwood_link_status` and `heartwood_link_revoke`
over the relay (WiFi-standalone only; the USB-bridged NIP-46 path answers
`site links are made over the board's relay connection`, and in WiFi mode a
copy heartwoodd bridges over the cable gets an empty NACK, item 22). A phone
paired with full access asks for a site's `bunker://` link; the board refuses
everything it can before the card, shows `LINK ?<site>?`, `AS <identity>`
(with ` M<n>` when the identity is on another master), the scope line and
`FROM <phone's slot label>`, and writes the strict slot only on a 2 s hold.
For 60 s after the hold the site's first bind of that slot also gets the
identity grant, so its first signature asks nothing. RAM only: a restart
forgets the window and the cooldowns. Use a test board in WiFi mode with two
masters, a test phone paired with the one-hold pairing (full access) and
**no** operator key, and My Signet or a scripted client.

Acceptance: My Signet on the owner's phone, with no operator key, signs in
to KithMoot desktop as the master-1 identity with one hold at sign-in, and
KithMoot joins a room with no further press.

1. Persona on master 0: one hold at creation; the first signature is silent,
   and so are later ones.
2. Identity on master 1 through a strict, relay-made slot: as item 1. Again
   through a USB-made (non-strict) slot.
3. Decline (short press or B): `user denied`, every card's denial (not the
   design's `declined`), no slot is made, and a second ask from the phone within 60 s answers
   `shown recently` with no card.
4. No press: `timeout`, no slot; a second ask within 60 s answers
   `shown recently`. The same for a LINK card that waits out the 90 s queue
   TTL behind other cards without reaching the screen.
5. Table full (16 slots on the identity's master; 32 on firmware advertising
   `list_clients_paged_v1`): `no room` before the card.
   NVS nearly full: `no room` before the card. A same-label retry of the link
   that took the last slot still answers that link (item 11).
6. Restart between the hold and the site's first bind: the first signature
   shows `REMEMBER AS`.
7. A second link ask while a LINK card is queued or up: the second answers
   `another link request arrived`, and the waiting card closes as `NOT DONE /
   Link blocked / 2nd request` and answers the same. Both phones then answer
   `shown recently` for 60 s, so asking again cannot keep a card up.
8. Ceiling: with the phone's master-1 slot limited to some kinds, an any-kind
   request answers `wider than this phone's access` before the card, and a
   request inside those kinds works. An owner pairing in Extra careful style
   is refused an any-kind link.
9. A child-direct slot and a site link (strict, unmarked) each ask: `not an
   owner pairing`, no card. A slot with a family flag: `family slot`.
10. A real identity (`natural-person`, `dependant-<n>-np`): `real identity`,
    no card.
11. A lost reply: a retry with the same label and identity inside the 60 s
    answers the same link (same slot, same secret) with no card; status and
    revoke by label work inside the 60 s and answer `unknown link` after it.
12. Revoke by `slot_index` and `expected_secret_fingerprint`; a wrong
    fingerprint answers `stale_client_slot`; an owner pairing answers `not a
    site link: owner pairing`, and nothing is removed.
13. Revoke a link made earlier through the operator route, with no operator
    key on the phone.
14. Older firmware: `heartwood_capabilities` does not list the three methods,
    and My Signet shows "needs an update" (no operator key) or uses the
    operator route (key present). heartwoodd Soft mode answers `method not
    supported`.
15. A site using one client key for two personas on one master: the second
    link's bind takes the key from the first, as today
    (`authorize_pubkey_on_unique_slot`).
16. The first-sign press seen in the 2026-11-14 test is gone: time from
    Approve to signed in.
17. A phone whose master-1 slot uses a different client key from its owner
    pairing: `not approved for identity`, before the card.
18. Inherit window: a first bind 61 s after the hold gets `REMEMBER AS`; a
    same-label retry inside the window does not move the deadline; a revoke
    inside the window clears the entry.
19. An authority change (a new key, a revoke, a policy change) on the
    identity's master (not the asking one) while the LINK card waits: the
    card closes at once as `NOT DONE / Link blocked / Slots changed`, answers
    `approval_changed`, and no slot is made. The phone is not cooled: sending
    again raises a fresh card. A second such close inside the minute does
    cool it (`shown recently` for 60 s), even when the bind that moved the
    epoch and the re-ask arrive together: two cards a minute, never three. A label rename on that master does
    not close the card.
20. The `AS` line shows ` M1` for an identity on master 1 asked from master 0,
    and no master for one on the asking master. On every board and in both
    orientations the card stays inside the panel and the span (ui-preview
    pins this; check the T-Display, which shows no button tags on this card).
    A link with `nip44_decrypt` shows a scope line starting `DECRYPT` (for
    example `DECRYPT, NO SIGN, NO ASK`), whole, on every panel.
21. Escalate or strict asking slot: refused before the card, never parked for
    a guardian verdict.
22. WiFi mode with heartwoodd also bridging the board over the cable: a link
    create raises one card; heartwoodd logs `request denied` for the cable
    copy (no site-link wording) and publishes nothing, and the phone hears only the card's outcome (check
    the phone does not report `site links are made over the board's relay
    connection`). The same for status and revoke.

## 44. Thin LTO in the release profile (added 2026-11-14, NOT YET BENCH-RUN)

Why: the Heltec images sat about 9-13 KB under their 2 MiB app slot, and
`lto = "thin"` buys lasting room there (figures in `firmware/Cargo.toml`'s
release profile). It was held back because cross-crate inlining merges Rust
frames, which changes how deep each task's stack goes and how long its work
takes. The profile is global: merging ships thin LTO in the next tagged
release on every board, so this section must pass on each board class that
ships, not only the Heltec whose slot prompted it:

- Heltec V3 or V4 (ESP32-S3), on the standard 2 MiB OTA layout (not a V4
  legacy-nvs board, which cannot OTA);
- T-Display (classic ESP32), which matters most: one reset with `last_reset`
  `panic` on beta.34 is still unexplained (section 40, "Crash detail, and
  list_clients in one buffer"; the checklist has two sections numbered 40,
  and "the crash-detail section 40" below always means this one);
- C6 (ESP32-C6, RISC-V).

The `heartwood-demo` bin (`scripts/build-firmware.sh demo --release`) is
built with the same profile, so it gets thin LTO too; it has its own smoke
step at the end.

Each board runs in WiFi-standalone mode with a disposable identity, a PIN set,
the operator key installed (`scripts/set-operator.mjs`), the bridge secret set
for the cable steps (`scripts/set-bridge-secret.mjs`, or Sapwood's tethered
wizard) and, if one is enrolled, an unlock phone. heartwoodd takes the same
bridge secret as `HEARTWOOD_BRIDGE_SECRET` (README.md, "Run heartwoodd").
Spare boards only.

**Baseline.** Main firmware has no `stack_free`, so it cannot be the
baseline, and nor can the current release image. The baseline is the stack
reporting on its own: CI's `app-<board>` artifact from the
`feat/task-stack-marks` PR (or from main once that PR has merged), or this
branch built with `CARGO_PROFILE_RELEASE_LTO=false` on the same toolchain as
the image under test. The image under test is CI's `app-<board>` artifact
from this branch's PR. CI artifacts are not release-signed, so both are
written app-only (step 1), not by OTA.

**Download every artifact first.** CI keeps `app-<board>` and `elf-<board>`
for 7 days, which a run of this section on three board classes with its
12-hour soaks can outlast. At the start, download both artifacts for every
board class from both runs (the baseline's and this branch's), and record
each `app-<board>.bin`'s SHA-256 and the CI run it came from.

**Image check, before any board (each board class).** Take the
`elf-<board>` artifacts of both images and use the toolchain under
`firmware/.embuild/espressif/tools` (`xtensa-esp-elf-*` for the Heltec and
T-Display, `riscv32-esp-elf-*` for the C6):

- Same compiler: `readelf -p .comment` on each ELF. The `rustc version`
  lines must be identical. CI installs the latest Xtensa Rust on every run,
  so a toolchain release between the baseline's run and this branch's
  changes code generation by itself and would confound the stack
  comparison. If they differ, rebuild both images in one CI run (re-run the
  baseline's workflow and this branch's back to back and check again) or
  build both from this branch on one machine in one session, once with
  `CARGO_PROFILE_RELEASE_LTO=false`, and use those.
- Placement: `objdump -t`, filtering for
  `on_alloc_failed|crash_crumb.*(CRUMB|WINDOW|PANIC|ALLOC)| app_main$`. In
  both images `on_alloc_failed` must sit in `.iram0.text` (the
  failed-allocation callback can run with the flash cache off), all four
  crash records in `.rtc_noinit` (they must survive the reset they
  describe), and `app_main` must be present. LTO must not move or drop any
  of them.
- Nothing it calls is in flash: disassemble `on_alloc_failed` (`objdump -d
  --start-address=<its address> --stop-address=<address + size>`, both from
  the `-t` line; `--disassemble=<symbol>` does not find the Rust symbol).
  There must be no `call`/`callx` (Xtensa) or `jal`/`jalr` (RISC-V), nor a
  jump, to any address outside IRAM or ROM; its `l32r` literals may point
  only at the RTC records (0x5000xxxx) and constants.

M4 builds on esp 1.87.0.0 (heltec-v4, heltec-v3, tdisplay and c6, each with
and without LTO, eight ELFs) passed all three: one `rustc version` string
across all eight, the placements above, and an `on_alloc_failed` with no
call or jump, ending in `retw.n` (Xtensa, whose only `l32r` literals are the
two RTC records and one constant) or `ret` (RISC-V). CI's toolchain is what
ships.

**Reading the marks:** `node scripts/mgmt-request.mjs --method get_status`
(the device operator's full reply). `stack_free` gives each task's bytes of
stack never used since it started, `min_free_heap` the free-heap low-water
mark:

| Key | Task | Stack (bytes) | Set in |
|-----|------|---------------|--------|
| `main` | main: USB and relay loops, signing, TLS, the cable frames served in WiFi mode | 33,280 | `CONFIG_ESP_MAIN_TASK_STACK_SIZE` (32,768), `firmware/sdkconfig.defaults` |
| `btn_latch` | button sampler (a std thread, "pthread" to FreeRTOS) | 3,072 | `.stack_size(3072)`, `firmware/src/button.rs` |
| `sys_evt` | default event loop: the WiFi event subscription in `relay.rs` | 2,816 | `CONFIG_ESP_SYSTEM_EVENT_TASK_STACK_SIZE` (2,304), ESP-IDF default |
| `esp_timer` | esp_timer callbacks, C only (control) | 4,096 | `CONFIG_ESP_TIMER_TASK_STACK_SIZE` (3,584), ESP-IDF default |
| `tcpip` | lwIP `tiT`, C only (control) | 3,584 | `CONFIG_LWIP_TCPIP_TASK_STACK_SIZE` (3,072), ESP-IDF default |

ESP-IDF's `esp_task.h` adds `TASK_EXTRA_STACK_SIZE` (512 B) to each of its
own tasks when `CONFIG_NEWLIB_NANO_FORMAT` is off, as it is on every board
here, so those four are 512 B over their setting; `btn_latch` gets exactly
what `button.rs` asks for. To raise one, change the setting named.

`null` means the task is not running (`btn_latch` failed to spawn, say), or
that it was on FreeRTOS's pending-ready list at that instant, which
`xTaskGetHandle` does not search: read once more before treating a `null` as
a failure. The
marks only ever fall, and a reset of any kind starts them again, so read them
after each step below and before anything that restarts the board. A reply
with `truncated` (the low-heap fallback) carries no marks: read again. An
interrupt saves its context on the stack of whichever task it interrupts, so
the same step on the same image can leave a mark a few hundred bytes apart
from one run to the next: treat a difference of 256 bytes or less as noise.
Where a comparison misses by more, repeat that step on both images and use
each image's lower mark. The `esp_timer` and `tcpip` marks move with the
workload, not with this change; if they differ by more than the noise between
the two images, the runs were not alike.

Run the steps on each board twice, in the same order: first on the baseline,
then on the image under test. Record every mark and `min_free_heap` after
each step, in a table with one column per image.

1. Write the image for this run (the baseline, then the image under test)
   app-only, after reading the board's partition table back and confirming
   it is the standard one for its class.
   - Heltec (`firmware/partitions.csv`: otadata at 0xd000, `ota_0` at
     0x10000): write the image at 0x10000 and erase otadata (0xd000, 8 KB),
     so the bootloader takes `ota_0` whichever slot ran before. Writing
     `ota_0` alone leaves a board that last booted `ota_1` running that.
   - T-Display and C6 (`firmware/partitions-4mb.csv`): write the image at
     0x10000, the factory slot, as in the crash-detail section 40's runs.

   Both images report the same version string, so FIRMWARE_INFO cannot tell
   them apart: confirm the write against the SHA-256 recorded at download
   (esptool's hash check, or a verify of the app slot, as in the crash-detail
   section 40's records).
   Power on: the board boots locked, and FIRMWARE_INFO reports the version,
   the board and `at_rest` `pin`.
2. PIN unlock over USB: one wrong PIN (`Wrong PIN`, 4 attempts left), then
   the right one. The relay loop starts; read the marks.
3. Signing: from a paired NIP-46 client, sign an event that needs the button
   (hold PRG to approve), one denied with a short press, and an encrypt and
   decrypt. Read the marks.
4. Relay: let the board reach all its configured relays (the secondary up),
   then run the management reads Sapwood polls (`get_status`, `list_clients`,
   `get_network_config`) and one mutation with `--challenge` and its card.
   Read the marks.
5. Sapwood over USB, the board still in WiFi mode: open it, read the status,
   identities and client list, and leave it polling for 5 minutes. Read the
   marks over the relay.
6. Hard-mode signing over the cable, the board still in WiFi mode: with
   heartwoodd in Hard mode on the USB port (`--mode hard`, the bridge secret
   in `HEARTWOOD_BRIDGE_SECRET`; README.md, "Run heartwoodd"), sign one
   event and run one NIP-44 decrypt through it. Each arrives as an
   `ENCRYPTED_REQUEST`, which the relay loop serves on the main task
   (`relay.rs`, `FRAME_TYPE_ENCRYPTED_REQUEST`). Read the marks over the
   relay.
7. Backup over the cable, the board still in WiFi mode: export a backup, then
   import that same file with its button hold (section 26 has the
   procedure). Both run on the main task (`FRAME_TYPE_BACKUP_EXPORT_REQUEST`,
   `FRAME_TYPE_BACKUP_IMPORT_REQUEST`) and need the bridge secret. Read the
   marks.
8. Note store: a note receive or claim, a list, and an export with its hold
   (section 13). Read the marks.
9. A failed OTA on the main task, the board still in WiFi mode with its relay
   loop running. Take the current release's signed `app-<board>.bin` and its
   `.sig` and send it with one byte flipped, about half-way into the image:
   `heartwood-ota --port <port> --firmware app-<board>.bin --flip-byte
   <offset>`. The tool hashes the file as released, so the signature checks
   out at `OTA_BEGIN`, and only the bytes sent differ.
   - Heltec: approve the card. Every chunk is written, then the tool reports
     `SHA-256 mismatch (0x10)` ("Hash mismatch" at `OTA_FINISH`). The board
     keeps the image under test and does not restart (`uptime_s` keeps
     counting). This covers the signature check, every flash write and the
     SHA-256 of the whole image. Read the marks.
   - T-Display and C6: their 4 MB layout has one app slot, so `OTA_BEGIN`
     is refused after its signature check, before any card (`No OTA
     partition`, 0x12). Read the marks; that is all OTA reaches there.
   - If the transfer stalls in WiFi mode on either image, record it, and run
     this step in USB-bridged mode instead (switched as in step 13); the
     marks cannot be read there.
10. Phone unlock, if a phone is enrolled: reboot and let the phone unlock it
    (kind 24136). Read the marks; the reboot reset them, so compare with the
    same step on the baseline.
11. Crash records (the crash-detail section 40, item 2): take a planned
    restart (an identity change, or the relay watchdog's controlled
    restart). Afterwards FIRMWARE_INFO carries no `crash_detail` and
    `get_status` reads `crash_detail` `null`, while `crashed_during` names a
    watchdog restart as it does on the baseline. Then that section's item 1:
    power-cycle, and neither carries crash detail. Run it on both images;
    the image under test must behave as the baseline does.
12. Soak: 12 hours or more on the relays with Sapwood's poll and a few
    signatures through it. No reset (`uptime_s` keeps counting, `last_reset`
    unchanged). Read the marks at the end.

Steps 13 and 14 run on the image under test only. The USB-bridged loop runs
the same signing and cable code on the main task with the radios off, and
`get_status` is not served there, so they check only that nothing resets.

13. USB-bridged smoke. Switch the board to `mode` `usb` (Sapwood's network
    settings, or `scripts/net-config.mjs --set-config` with a file whose
    `mode` is `usb`, which keeps the operator) and approve its card; the
    board saves, restarts and comes up in the USB-bridged loop with its
    radios off. Read FIRMWARE_INFO (`node scripts/device-status.mjs --port
    <port>`) and record `last_reset` and `uptime_s`. Then:
    - Hard-mode signing through heartwoodd (`--mode hard`, as in step 6,
      with the PIN in `HEARTWOOD_PIN` so it unlocks the board): sign one
      event and run one NIP-44 decrypt through its bunker URI. Stop
      heartwoodd to free the port.
    - A note command over the cable: `node scripts/note-cmd.mjs --port
      <port> '{"cmd":"get_info"}'`, then `'{"cmd":"list_notes"}'`; both
      answer (the crash-detail section 40 records note that a
      WiFi-standalone board NACKs this frame, which is why it runs here).

    Pass: FIRMWARE_INFO afterwards shows the same `last_reset` as before
    and an `uptime_s` larger by at least the time the step took, so the
    board did not reset. On a board behind a USB-UART bridge (the V3's
    CP2102, the T-Display's CH9102) the bench scripts release DTR and RTS
    after opening the port (`scripts/lib/port.mjs`) and heartwoodd never
    asserts them, but a port open can still reset the chip there: a reset
    reading `external-reset` or `usb-peripheral-reset` at a port open is the
    cable, not the firmware. Any reset here (one of those included, if it
    recurs) is checked by repeating the step on the baseline before it
    counts against thin LTO; `panic` or a watchdog that the baseline does
    not show is a failure. Boards that skip step 14 go back to `mode`
    `wifi` the same way afterwards.
14. A successful USB OTA (Heltec only; last, because it restarts), the
    board still in USB-bridged mode: from the image under test to the
    current signed release asset and its `.sig`, as in step 9 without
    `--flip-byte`. It must verify and reboot into that release with no
    rollback: FIRMWARE_INFO then shows the release's version and
    `last_reset` `software-restart`, not `panic` or a watchdog. The board
    now runs `ota_1`. Step 9 already took the WiFi-mode transfer through
    every write and the hash check; this one covers the switch of boot slot
    and the restart. CI artifacts are unsigned, so the way back is step 1's
    Heltec write, otadata erase included, confirmed by hash, then `mode`
    `wifi` again; the first signed prerelease with thin LTO repeats this
    step in the other direction.

**Demo bin (T-Display, once).** Neither CI nor the release builds it, and
on main as on this branch it does not compile: `st7789.rs` calls
`crate::oled::note_draw()` (since #195), and the demo bin has no `oled`
module. Once that is fixed, build `scripts/build-firmware.sh demo
--release` from this branch, write it app-only at 0x10000 as in step 1, and
boot it: the title screen comes up, the game plays with the button for a
minute or two, and FIRMWARE_INFO is not needed (the demo is not the
signer). No reset while playing. Write the signer image back afterwards.

Pass, on every board class, on the image under test, after every step:
`btn_latch` and `sys_evt` each keep at least 1,024 bytes unused, and `main` at
least 4,096. Where the baseline is already under that floor on one of them,
the image under test must be no more than 256 bytes below the baseline.
`esp_timer` and `tcpip` are informational. No reset in any step except the
planned ones (steps 10, 11, the mode switch in 13, and 14), and no `last_reset` of `panic` or a
watchdog. The margin, because the bench samples paths, not the deepest one:
rare branches (a restore, a failed TLS handshake, the panic hook) go
unmeasured, and an extra mbedTLS or libsecp256k1 call chain on the main task
is a kilobyte or two. The overflow check
(`CONFIG_FREERTOS_CHECK_STACKOVERFLOW_CANARY`) only notices at a context
switch, after memory past the stack may already be overwritten, so the mark is
the real safety margin. Also note, though not a failure on its own: a Rust
task (`main`, `btn_latch`, `sys_evt`) with more than 1,280 bytes less unused
than on the baseline (1 KiB beyond the noise), and any change in how the
button feels or how long a signature takes.

On failure: record the board, the step, the marks and `min_free_heap` for both
images, and `last_reset`, `crashed_during` and `crash_detail` after any reset.
Write the board back to the image it ran before. Do not merge this branch;
either revert `lto = "thin"` or raise the short task's stack (the setting in
the table above; it costs internal RAM, not app image) and run this section
again on every board class.

## 45. One-byte-a-pixel framebuffer on the colour panels (added 2026-11-15, NOT YET BENCH-RUN)

Why: the T-Display kept its colour framebuffer as `Rgb565`, 64.8 KB of a
classic ESP32 that settles near 45 KB free heap with a ~32 KB largest block on
the relay. The framebuffer now stores one byte a pixel, an index into the
256-entry table in `firmware/src/pixel8.rs`: every `palette.rs` colour (and
black and white) stored exactly, the rest of the table the RGB332 cube, and is
widened back to `Rgb565` as `flush()` streams it. Expected gain on the
T-Display: about 32 KB of heap. The screens are unchanged. Host tests pin the
table (palette round trip, cube round trip, error bound, flip order); only the
look and the heap need a board.

T-Display first (the change is there). The C6 (`jd9853.rs`, 110 KB down to
55 KB) takes the same change in its own commit; run steps 1-4 on it too, and
step 5 for `free_heap` if a board is to hand. Spare board, WiFi-standalone with the relay online for step 5.

1. Walk every screen the board can show (ready, npub with and without a
   picture, approval cards of each kind, enrol card and PHONE ADDED, network
   screen, offline QR, an error card, the idle sleep and wake). Colours read
   the same as beta.38: text white-ish, muted grey, green accent and OK,
   amber warning, red danger. No screen shows banding, a wrong tint or a
   dark/bright edge round text.
2. Boot animation and the entropy game: cat sprites and the rainbow bar look
   right (orange ghost cat, purple Nostr cat). The rainbow's magenta and
   indigo bands may sit a shade off the beta.38 colours (two blue levels in
   the cube); note it if it looks wrong rather than slightly different.
3. Identity picture: provision a 64x64 picture (Rgb565) and, with the RGB332
   picture format if that is on the board, an RGB332 one. Each should look
   like the source, smooth areas without visible steps beyond the RGB332 look
   already seen on the picture format.
4. Flip: turn the picture through 180 degrees (display flip) and back. Every
   screen above is the right way up, nothing mirrored, none of it shifted.
5. Heap: with the relay online, read `get_status` `free_heap` and
   `largest_block` at 12 s after boot and again once the relay is connected
   and settled, on this image and on beta.38 (same board, same relays, same
   identity). Record all four pairs. Expected: roughly 32 KB more free heap
   and a larger largest block on this image. Leave it running for an hour
   and note the settled figures; no `last_reset` of `panic`.
6. `scripts/build-firmware.sh tdisplay --release` app image size is no larger
   than beta.38's (the table and codec add a few hundred bytes of code and
   512 bytes of RAM).

On failure: record the screen, a photo of it beside beta.38's, and the heap
figures. A wrong palette colour is a bug in `pixel8.rs` (the host test should
have caught it: add the case there).

## 46. Identity pictures kept beside a full pairing table (added 2026-11-15, NOT YET BENCH-RUN)

Why: a T-Display on 0.18.0-beta.38 with six pairings on master 0 lost its
identity picture and could not take it back: Sapwood got `storage_full: not
enough storage left for the avatar; the pairings need the room`. #197 dropped
cached pictures before every tight pairing-table save, and stored a 48x48
picture as 4,610 bytes of Rgb565 (charged 165 entries at write time). Now a
picture is dropped only when the save would otherwise be refused or lost
after its erase, or could then be rewritten in place rather than erased
first (an in-place-only save, such as the network config, only when that
lets it land); a persona or phone the growth gate would refuse drops it first when
that alone makes the room (not a bundle's personas); a picture must leave
room for a full-size network config rewrite (50 entries), and counts the
name written before it when the name changes; and a picture is stored at one
byte a pixel, `[0x00][0x01][w][h]` then RGB332, so 48x48 is 2,308 bytes and
64x64 is 4,100. The gate charges a write its worst case (`blob_entries`: 91
entries for 48x48, 149 for 64x64); what a stored 48x48 picture keeps in use
is 75 entries, or 76 if it spans a page. On the wire (0x5B and the relay
`set_identity_meta`) the length picks the format, #278's rule: `w*h*2` bytes
is Rgb565, converted on the device; `w*h` is RGB332, stored as it came; any
other length is refused. Host tests: `common/src/identity_avatar.rs`,
`nvs_budget.rs` and the board model in `firmware_policy_host_tests.rs`
(`BOARD_AVAILABLE` = 176). The model's six-pairing table is 5,280 bytes; the
real `connslots_0` length is not known here, and 48x48 is accepted at 176
free entries only beside a table of at least 4,993 bytes, one that could not
go in place anyway. Step 1 reads it from the new `nvs_blobs` status field,
which reports stored lengths only (`largest_hot`, `largest_hot_key`, and
`avatars` by master slot), never contents. FIRMWARE_INFO gives the key name
and `avatars` only once the bridge has passed `SESSION_AUTH`, which needs a
stored bridge secret (a board paired to heartwoodd); before that, and on a
board with no bridge secret, it reports `largest_hot` alone. The 48x48
acceptance also needs at least 159 available entries beside that table (166
when Sapwood sends a changed 15-byte name), and no other hot blob (the phone
records, a persona chunk) between 1,729 and 4,992 bytes, which `nvs_blobs`
does not show, since it names only the largest.

The owner's T-Display (beta.38, one master, six pairings, `get_status` about
176 available entries). Over the cable or the relay, as Sapwood does it.

1. Flash this image (app only, 0x10000). The board boots with its six
   pairings and no picture. Read `get_status` (relay, device operator):
   record the `nvs` figures (available is free less one
   page, 126 entries) and `nvs_blobs`. Expected: `largest_hot_key`
   `connslots_0`, `avatars` `{}`. Record `largest_hot`: at 4,993 bytes or
   more step 2 should be accepted, below that it is refused. If
   `largest_hot_key` is anything else, record the key and length: the field
   then does not give the `connslots_0` length, so make no prediction and
   record step 2's outcome as it comes. Also read FIRMWARE_INFO over the
   cable without `SESSION_AUTH`: expected `"nvs_blobs":{"largest_hot":N}`,
   the same N, and no key name or `avatars`. Nothing here reads NVS beyond
   what the board reports.
2. Re-provision the 48x48 picture from Sapwood: ACK, the npub screen shows it,
   colours close to the source with the RGB332 steps already seen on section
   45's screens. Record available entries after: the model predicts 75 or
   76 fewer, so about 100 left (the gate charged it 91 before the write).
   `nvs_blobs.avatars` reads `{"0":2308}`. Optional, if the #278 Sapwood
   draft is to hand (it sends RGB332 over the cable only): send the same
   picture that way (2,304 pixel bytes): ACK, the same 2,308 stored. The
   refusal half needs #278's `scripts/identity-meta-params.mjs`, which is
   not on this branch; run it from a checkout of `feat/avatar-rgb332`
   through `scripts/mgmt-request.mjs` over the relay, with
   `--format rgb332 --size 48 --bytes 2303`, then `--bytes 2305`: both
   refused, the picture kept. Without that checkout, skip the refusal half;
   the host tests cover it.
   If it is refused with the same `storage_full` text, record the free entries
   and the table length. Below 159 available entries (166 with a changed
   name; the same name sent again costs nothing) the board is too full
   whatever the table. Otherwise either the table is shorter than 4,993
   bytes, and freeing one pairing will not help (the band 3,489 to 5,120
   bytes refuses it too), or, with `largest_hot` at 4,993 or more, another
   hot blob of 1,729 to 4,992 bytes (the phone records or a persona chunk)
   could go in place without the picture and not with it; record the
   enrolled phone and persona counts.
3. A change to one of the six: rename a pairing, or change its policy. It
   saves, and the picture is still there after a reboot. Only adding a
   pairing is growth-gated; a six-pairing table this size erases first
   whether the picture is there or not, so nothing drops it, even for a
   change that lengthens the table a little.
4. A seventh pairing is refused (`no room to save this pairing`), with or
   without the picture; the picture is still there afterwards. The model needs
   272 available entries for it.
5. A revocation that drops one of the six may drop the picture (the five-pairing
   table then goes in place only without it); the log shows `dropped cached
   avatars` with a count. Re-sending the picture is then refused with the
   `storage_full` text. Record the free entries at both points. Re-add the
   pairing afterwards.
6. 64x64 is refused at 176 available (41 entries short of the table's
   erase-first rewrite with room for a network config; it would need 347
   beside this table); record the reply.
7. With the 48x48 picture stored, make a real network config change over
   the cable or the relay (`scripts/net-config.mjs`; for instance move a
   fallback network up the list, then back in a second change, recording
   the revision each time): both are written, `net-config` reads each back,
   and the picture is still there.
8. Downgrade note, do not run on the owner's board: beta.38 reads the new
   picture as none and shows no npub card name either until the picture is
   sent again; a picture stored by beta.38 is read by this image as it is.

On failure: record the reply, the `get_status` NVS figures before and after,
and the `connslots_0` length; the threshold arithmetic is
`nvs_budget::avatar_allowed`.

## 47. NIP-46 switch_relays answers the configured relays (added 2026-11-23, NOT YET BENCH-RUN)

Why: `switch_relays` answered `"{}"`, which no client can read as a relay list
(Cambium rejects it as invalid), although `heartwood_capabilities` advertises
the method. NIP-46 has the signer answer its relays, or `null` for nothing to
change. The relay loop now answers from its own configured relays
(`ctx.relays`, the list its bunker URIs carry), in preference order, to a
client with a slot on the addressed identity. It answers `null` to a client
without one, which is the board's own rule rather than NIP-46's, and on a
network-trial boot, whose candidate relays roll back unless committed. The USB
paths answer `null` too, since heartwoodd or the cable owns the transport
there. Host tests: `nip46::switch_relays_result` in `common/src/nip46.rs`.

What it does not do: carry a client across a relay change that removes every
relay the client knows. The board restarts onto its new list and listens
nowhere else (only the phone-unlock notice goes out on old relays). To move a
board's relays, add the new relay first, let the apps check in, and remove the
old one later.

One board in WiFi mode with two configured relays, and the bench client
`scripts/nip46-client.mjs`.

1. Flash this image. Pair a bench client over the first relay only
   (`--relay` set to it, `--method connect` with a slot secret), then send
   `--method switch_relays --params '[]'` the same way. Expected: a result
   string that parses to both configured relays, the first relay first, and
   no error.
2. Send the same from a fresh client key that has not run `connect`.
   Expected: the result `"null"`, no error.
3. Through heartwoodd or the cable, send `switch_relays`. Expected: `"null"`.
4. Optional: stage and activate a Sapwood network change that adds a third
   relay, and send `switch_relays` during the trial boot, before it commits.
   Expected: `"null"`. After the commit: all three relays.
5. Cambium 0.9.x paired with a one-relay URI: force-stop and reopen Cambium,
   then tap Reconnect on the pairing. Cambium checks relays on a reconnect at
   most once an hour per session, and reopening starts a new one. Expected: the
   pairing then lists both relays.
6. Coracle, logging in with the bunker URI. Expected: the handshake completes,
   and Coracle then talks to the board on its configured relays (it switches
   on any non-empty list).

On failure: record the raw result string, the relay the request went out on,
and whether the client had a slot (`list_clients`).

## 48. Compact pairing record (added 2026-12-04, NOT YET BENCH-RUN)

Why: each identity's pairing table (`connslots_N`) was one JSON blob of
about 885 bytes per typical pairing, and since #197 the growth gate wants
room for a further full copy of it, so the owner's T-Display (beta.38, one
master, six pairings, about 176 entries free) refused a seventh pairing.
The table is now a binary record in the same key
(`common/src/pairing_record.rs`): the model's six pairings go from 5,280
bytes to 816, and the board should gain about 139 entries (176 + 167 - 28 in
the model). The first boot rewrites the JSON as a record in place, beside
the JSON, and serves the JSON if that does not land; firmware from
beta.13 quarantines an identity whose table is a record (the empty record
included), and beta.12 and older read it as no pairings. Host tests:
`common/src/pairing_record_host_tests.rs` and the compact-record block of
`firmware_policy_host_tests.rs` (`the_owners_board_migrates_in_place_and_gains_room`,
`on_the_migrated_board_pairings_fill_to_the_cap`, the migration fault tests,
`a_cut_anywhere_in_the_format_migration_leaves_one_valid_table`,
`older_firmware_quarantines_a_record_and_the_pairings_return_on_upgrade`).

A T-Display with pairings on at least one identity, ideally the owner's
board as above. The previous beta's app image to hand for step 6.

1. Before flashing: export a Sapwood backup. Read `get_status` (relay,
   device operator) or FIRMWARE_INFO: record `nvs` and `nvs_blobs`
   (`largest_hot` should be the JSON table's length, `largest_hot_key`
   `connslots_0`), and `list_clients` for each identity.
2. Flash this image (app only, 0x10000) and let it boot. Expected: every
   pairing listed as before (labels, methods in the same order, kinds, keys)
   and each paired app signs as before without a new card. `nvs_blobs`:
   `largest_hot` now about a sixth of step 1's (816 for the model's six),
   and `nvs` available up by roughly the difference in entries. The
   T-Display builds with its console off (`CONFIG_ESP_CONSOLE_NONE`), so
   read the outcome from `nvs_blobs`, not a log line. Reboot once more:
   the same.
3. Add pairings on that identity until the slot cap refuses one (the
   runner's `fill` does this and stops there). The cap is the board's
   FIRMWARE_INFO `max_client_slots`: 32 from phase C (section 49), 16 on
   firmware that does not name one, such as beta.43. Expected: each is
   saved up to the cap; the next is refused for the slot cap, not
   `storage_full`, at the cap the board names. Read `nvs` and `nvs_blobs`
   after the 16th (the model's sixteen typical pairings take about
   2.2 KB). Revoke the extra pairings afterwards.
4. Power cut during the first boot, scratch board only (never the owner's
   board): put the previous beta on it with a few pairings, so its table is
   JSON, flash this image, and pull the power within a second or two of the
   boot starting; repeat at a few different moments, flashing the previous
   beta and re-pairing in between whenever a boot has completed the
   migration. Expected after each power-up: every
   pairing served, none missing and no `default` pairing; `largest_hot` is
   either the JSON length (the migration had not landed; it runs again) or
   the record length.
5. Downgrade (to a beta.13 or later image only; beta.12 and older read a
   record as no pairings and may overwrite it): flash the previous beta's
   app image. Expected: that identity
   serves no pairing (its apps get no answer), no `default` pairing
   appears even if `master_0_conn` is still
   on flash, and `largest_hot` is unchanged (nothing rewrote the table).
   Other identities still on JSON, if any, work as before.
6. Re-upgrade: flash this image again. Expected: every pairing back, as in
   step 2, with nothing re-paired.
7. Optional, scratch board: restore the step 1 backup on the previous beta
   and on this image. Expected: both restore it (after the physical hold);
   on this image the restored table is a record.

A table this image cannot hold as a record (a slot with no grant snapshot,
or a client key listed twice) stays JSON; nothing in Sapwood makes one, so
it is host-tested only (`a_table_the_record_cannot_hold_is_still_saved_as_json`).

With only the owner's board: run steps 1, 2, 3, 5 and 6, and skip 4 and
7. Keep step 1's backup to hand throughout. On the previous beta (step 5)
change nothing on that identity: pairing changes are refused while it is
quarantined, and a backup restore there replaces the record with the
backup's pairings. If anything does not match, flash this image again and
restore step 1's backup.

`scripts/bench-pairing-record.mjs` automates steps 1, 2, 3, 5 and 6 on a
T-Display against one throwaway identity (`--bench-master`, never slot 0;
the owner's identities are only read and compared). Its header lists the
prerequisites and the subcommands (`snapshot`, `upgrade`, `sign-check`,
`fill`, `reboot`, `downgrade-cycle`, `cleanup`, `all`); its tests are
`scripts/lib/bench-pairing-record.test.mjs`. NOT YET RUN on hardware.

On failure: keep the board as it is and record `nvs`, `nvs_blobs` and
`list_clients` (and the first boot's log lines on a board with a
console). A raw NVS dump holds slot
secrets (and the seeds on a board without a PIN or vault key): take one only
from a scratch board, and treat it as key material.

## 49. Cap of 32 pairings and paged slot lists (added 2026-12-04, NOT YET BENCH-RUN)

Why: the family goal (three identities, about 50 apps on a T-Display) needs
more than 16 pairings on an identity, and a full table of 32 does not fit in
one `list_clients` reply on a board without PSRAM (32 typical pairings: a
32,940-byte reply, about 96 KB through NIP-44 on the host) nor in one USB
frame. Phase C raises the cap to 32 and lets both lists answer a page at a
time. Contract: `docs/2026-12-04-pairing-cap-32-and-paged-lists.md`. Host
tests: `mgmt::tests` (pages, cursor, params), `common/tests/list_clients_memory.rs`,
`common/tests/pairing_heap.rs`, and in `firmware_policy_host_tests.rs`
`what_the_real_gate_admits_at_the_cap_of_32`,
`the_cap_16_firmware_quarantines_a_table_past_sixteen_and_the_pairings_return_on_upgrade`
and `a_backup_export_is_one_frame_which_holds_fewer_pairings_than_the_board`.

A T-Display in WiFi-standalone mode with the bench operator key and a
throwaway bench identity (section 48's prerequisites; never fill the owner's
live identity), and the previous beta's app image for step 8.

1. Before flashing: export a Sapwood backup. Read `get_status` (device
   operator): `capabilities` (no `list_clients_paged_v1`), `nvs`,
   `nvs_blobs`, `free_heap`, `min_free_heap`; and `list_clients` for every
   identity.
2. Flash this image (app only, 0x10000). Expected: `capabilities` includes
   `list_clients_paged_v1`; `get_status` and FIRMWARE_INFO carry
   `"max_client_slots": 32`, and a delegate's `get_status` does not;
   `list_clients` with no params answers every pairing exactly as in step 1
   (same entries, same order).
3. Paged read on each identity: `node scripts/mgmt-request.mjs --method
   list_clients --params '{"from":0}'` (plus `--target` for a non-primary
   identity), then again with `from` set to each reply's `next` until it is
   `null`. Expected: the pages together hold exactly step 2's entries, in
   `slot_index` order; every page is answered.
4. Bad cursors: `--params '{"from":32}'` and `'{"from":null}'`. Expected:
   the error `invalid params.from: expected a slot index from 0 to 31`.
5. Fill the bench identity: `node scripts/bench-pairing-record.mjs
   sign-check`, then `fill --keep-fills` (it reads lists a page at a time,
   and `--keep-fills` leaves the pairings for steps 6 to 9). Expected: every
   pairing saved up to 32 and the 33rd refused `slot table full`, or
   `storage_full` first on a board with other identities' pairings: record
   how many fitted. Record `nvs` and `nvs_blobs` after the last.
6. With the bench identity full: read `list_clients` with no params, then
   paged as in step 3, three times each. Expected: the paged walk is always
   answered, with no reset (`last_reset` unchanged); the whole list is
   either answered or refused `device low on memory; state unchanged, retry
   shortly`, never a reset. Record which, and `free_heap`, `min_free_heap`
   and `largest_free_block` before and after.
7. USB, if a host for frame 0x42 is to hand (heartwoodd in Hard mode,
   `GET /api/slots/<master>`, walks the pages): with the bench identity
   full, `[master]` is expected to NACK `slot list too large` and `[master, 0]`
   onwards to page through every pairing.
8. Downgrade with the bench identity still full (more than 16 fitted in
   step 5; with 16 or fewer there is nothing to see, since a table below
   index 16 reads on beta.42): `node scripts/bench-pairing-record.mjs
   downgrade-cycle --old-image <beta.42 or later> --new-image <this>`.
   Expected: on the old image the bench identity serves no pairing
   (bench-sign gets no signature), no `default` pairing appears, and
   `largest_hot` is unchanged; every other identity, at 16 or fewer below
   index 16, serves as before. Do not restore a backup there: a backup
   holding more than 16 pairings for one identity (any pairing at index 16
   or more) will not import on the older firmware. It is expected to be
   refused as unreadable (code 1, Sapwood's "could not read this backup")
   with nothing written; that is read from the old import code and pinned
   only as far as `a_backup_past_sixteen_is_unreadable_to_the_cap_16_firmware`
   goes, not bench-run. Back on this image: every pairing back, field for
   field, nothing re-paired.
9. Backup export with the bench identity full. Expected: it exports (32
   typical pairings on one identity fit one frame, with 64 bytes spare), or,
   with many pairings on other identities too, the board refuses `backup
   too large for one frame` and shows "Backup too large / for one frame"
   BEFORE any export card: no hold is asked for, and no reset
   (`last_reset` unchanged). It must not show "Backup exported" without
   sending. Record the export's size, and `free_heap` and `min_free_heap`
   before and after.
10. Labels: `create_client` with a 65-byte label is refused `label too
    long: at most 64 bytes` and nothing is made; a 64-byte one is saved
    whole. `nostrconnect` with a 100-byte `params.label` makes the pairing
    with its first 64 bytes. An `update_client` with no label on a pairing
    whose label is longer (from older firmware or a restore) leaves it
    whole.
11. Revoke the bench pairings (`bench-pairing-record.mjs cleanup`).

On failure: record the request, its raw reply or error, `last_reset`,
`crashed_during`, the heap figures and `nvs`.


## 50. Streamed backup export and import (added 2026-12-04, NOT YET BENCH-RUN)

Why: at the family target (three identities, about 15 personas, about 50
pairings) a backup no longer fits one 32 KB frame, and building it whole
costs more heap than a T-Display has. The board now streams it as whole
records (frames 0x68 to 0x6E) after one hold each way. Contract and
measured host peaks: `docs/2026-12-04-chunked-backup-design.md` section 13.
Host tests: `common/src/backup_stream_tests.rs`, the restore-apply sweeps in
`firmware_policy_host_tests.rs`, `common/tests/backup_memory.rs`,
`heartwoodd/src/backend/backup_stream_tests.rs`,
`scripts/lib/backup-stream.test.mjs`. Bench driver:
`node scripts/backup-stream.mjs info|export|import --port <port>
--secret-file <bridge secret file>`.

A T-Display with this image, the bench bridge secret, and only throwaway
bench identities (never the owner's live ones: `--out` writes every
pairing's secret in plaintext). Run each step in USB-bridged mode and again
in WiFi-standalone mode unless it says otherwise. Read FIRMWARE_INFO's
`free_heap` and `largest_block` before and after every transfer.

1. `info`. Expected: "The board streams (backup_stream_v1)"; FIRMWARE_INFO
   carries `"capabilities":["backup_stream_v1"]` beside `max_client_slots`,
   locked or not; in WiFi mode the device operator's `get_status`
   capabilities list it too.
2. Fill the bench identities to the family target with section 49's
   `bench-pairing-record.mjs fill` (about 17, 17 and 16 pairings). Record
   `nvs` and the heap.
3. `export --compare` on a board whose backup still fits one frame (fewer
   pairings, or before step 2). Expected: one hold, "Sending backup", the
   chunks, "Backup exported"; then a second hold for the one-frame export;
   "The streamed export equals the one-frame export."
4. `export --out <file>` at the family target. Expected: one hold, the
   stream checked against its SHA-256, counts matching the board; the old
   one-frame request (Sapwood before this change) refused `backup too large
   for one frame` before any card. Record the chunk count, the time taken,
   and `free_heap`, `largest_block` and `min_free_heap` after. No reset.
5. Change during an export (WiFi mode; timed by hand, so record whether it
   landed): run `export` at the family target and, while the chunks flow,
   rename a pairing from a second terminal (`mgmt-request.mjs --method
   update_client`). Expected, if it lands mid-walk: `backup changed; export
   again` and no file written. Then `export --stop-after 2` followed at once
   by a fresh `export`: the second request ends the first session and
   completes.
6. Restore onto a wiped board: factory-reset, re-provision the same bench
   identities, then `import --in <file>`. Expected: chunks ACKed, one
   RESTORE hold ("Restore N slots? / Renew app consent"), the bridge-secret
   card if the file carries a different one, "Restore complete"; every
   pairing back with signing stripped. Record the heap before BEGIN and
   after COMMIT. No reset.
7. Restore over full tables: `import --in <file>` again on the filled board.
   Expected: as step 6; the tables equal the file's.
8. Abandon: `import --in <file> --stop-after 2`, then nothing for 40 s.
   Expected: no card, nothing changed (`list_clients` as before), the log
   line "Backup transfer idle; session ended", and the heap back to its
   level before BEGIN.
9. Damage: `import --in <file> --corrupt`. Expected: COMMIT answered code 10
   ("backup transfer incomplete; nothing was changed"), no card, nothing
   changed.
10. Pull the cable mid-import (after a few chunks) and plug it back.
    Expected: the board unchanged; after 30 s the staging is gone.
11. WiFi mode only: start an import, and with relay cards holding the
    screen for more than 30 s after the last chunk (a phone enrolment over
    the relay, `scripts/phone-unlock.mjs enrol --over-relay`, whose card
    stands 45 s; or two signing requests from the bench client queued back
    to back, 30 s each) let the driver send COMMIT. Expected: `approval on
    screen`, then "A relay card holds the screen; offering COMMIT again
    every 2 s."; once the cards are answered or expire, the next COMMIT
    raises the RESTORE card and restores as step 7: each refused COMMIT kept
    the staging past the 30 s idle end. No secondary relay dial while the transfer is open
    (`runtime.secondary_index` stays null), and one afterwards.
12. Decline: hold nothing on the RESTORE card. Expected: code 7, nothing
    changed.
12a. Emptying: a file holding identity 0 with no pairings (export from a
    board whose identity 0 has none), imported onto a board whose identity
    0 has pairings. Expected: the card reads "Empty 1 identity? / backup
    holds no slots" (with pairings for another identity too, "Restore N
    slots? / and empty 1 identity"); hold, and identity 0's table is empty.
    The same file onto a board whose identity 0 is already empty raises no
    RESTORE card and changes no table (only the bridge-secret card, if the
    secret differs).
    (The 3-minute session cap, and that a chunk sent again is not
    progress, are host-tested only: `only_progress_keeps_a_session_open_and_
    nothing_keeps_it_past_its_cap`. The driver cannot drive them.)
13. Low memory: if the board can be brought low (a second relay session and
    a large `list_clients` in flight), an import refused code 11 changes
    nothing. Record whether it could be provoked.
14. heartwoodd in Hard mode, if to hand: `POST /api/backup/export` then
    `/api/backup/import` at the family target. Expected: both stream; the
    endpoint answers are shaped as before.
15. Delete every plaintext file `--out` wrote, and revoke the bench pairings.

On failure: record the step, the driver's output, `last_reset`,
`crashed_during`, `crash_detail` and the heap figures.

## 51. Persona registry in backups (added 2026-12-04, NOT YET BENCH-RUN)

Why: a restore brought every pairing back but not the persona registry, so
a pairing bound to a persona came back deaf. Stream version 2 carries the
registry as `P` records; a restore adds the personas the board lacks, with
one commit point (`pcnt`). Design, owner decisions and as-built record:
`docs/2026-12-04-persona-registry-backup-design.md` (section 7). Host
tests: `common/src/backup_stream_tests.rs`, the registry sweeps in
`firmware_policy_host_tests.rs`, `common/tests/persona_backup_memory.rs`,
`heartwoodd/src/backend/backup_stream_tests.rs`,
`scripts/lib/backup-stream.test.mjs`. Bench driver: section 50's
`scripts/backup-stream.mjs`, which now chooses the version.

A T-Display with this image, the bench bridge secret, and throwaway bench
identities only. Derive bench personas with `scripts/bench-personas.mjs`
(section 9) or `heartwood_derive_persona`. Read FIRMWARE_INFO's `free_heap`
and `largest_block` before and after each transfer.

1. `info`. Expected: "It carries personas (backup_personas_v1): stream
   version 2."; FIRMWARE_INFO `capabilities` lists `backup_stream_v1` and
   `backup_personas_v1`, locked or not; in WiFi mode the operator's
   `get_status` lists both, and a delegate's `get_status` carries no new
   key and no `backup_*` capability.
2. First, while the backup still fits one frame (a few pairings, a few
   personas): `export --compare`. Expected: "BEGIN: version 2", then the
   one-frame export's hold, and "The streamed export equals the one-frame
   export." (compared without personas; the one frame carries none). Then
   the family target: three identities, about 15 personas across them (some
   with labels, one without), about 50 pairings, some bound to personas.
   `export --out <file>`. Expected: the export card's second line counts
   personas (`3m 50sl 15p`, read whole on the panel either way up); the
   driver's summary names the personas. Record the time taken and the heap
   after.
3. Restore onto a wiped board: factory-reset, re-provision the same
   identities in the same modes, `import --in <file>`. Expected: the
   RESTORE card reads "Restore N slots? / and add 15 personas"; hold;
   PROVISION_LIST lists every persona with its label; a client paired to a
   persona signs as it. Time from the hold to the answer (the
   re-derivation of every persona happens after the hold, before the
   writes). In WiFi mode, a request to a restored
   persona is answered without a reboot.
4. Restore again onto the same board. Expected: no persona added; the card
   is the pairings' alone ("Restore N slots? / Renew app consent"); with no
   pairings in the file, no card and nothing changed.
5. Merge: on the restored board rename one persona and derive one more;
   restore the file. Expected: nothing added (the rename stands: the
   board's label wins), the new persona stays.
6. A mismatched mode: re-provision identity 0's same 32-byte secret under
   the other mode (bunker against a tree mode: the master's pubkey is the
   stored secret's in every mode, but the personas differ). Confirm
   PROVISION_LIST shows the same npub as before, then restore. Expected:
   the RESTORE card appears as for a good file (the check is after the
   hold, so it answers nothing without a press); hold; "Restore refused /
   Personas differ", code 12, "backup holds a persona this board's
   identity does not derive; restore without personas"; nothing changed.
   Declining the card instead answers code 7 and tells nothing. (A different master pubkey would be code 6
   instead.) Then `import --in <file> --without-personas`: the pairings
   restore, no persona added.
7. Room: on a board holding enough personas that the file's would pass the
   cap (64 on the T-Display), restore. Expected: code 13 before any card,
   "board has no room for the backup's personas, or its persona storage
   needs repair or a restart (follow the board's screen); restore without
   personas", nothing changed; then
   `--without-personas` restores the pairings. The same refusal answers a
   board whose registry holds data past its count (step 9's power cut can
   leave that); the log names which. Correction (after beta.46): an empty
   chunk past the count, which removing personas down to a chunk boundary
   or removing the only one leaves, is not data; remove to 16 (or to 0)
   and restore: it must succeed.
8. Locked board: with a PIN or vault set and the board locked, try the
   restore. Expected: the locked loop does not serve the stream frames
   (no BEGIN ACK); unlock, and it restores as step 3. (An identity still
   locked inside the main loop would refuse code 12 after the hold; that
   path is not reachable on the bench, and the glue is firmware, though
   `verify_personas` refusing an identity that cannot derive is
   host-tested.)
9. Power cuts, timed by hand (record where each landed): pull the cable
   (USB power) during the "Restoring" screen after the hold, on a wiped
   board and on a board with a few personas. Expected after boot: the
   registry is either as before the restore or with every addition, never
   some; the log shows the boot trim when it ran; every persona the board
   held before is still listed with its label. A chunk wholly past the
   count may stay on flash (the boot trim no longer removes one), so
   FIRMWARE_INFO's `nvs` free entries may be a chunk lower than after a
   clean restore; one ordinary derive afterwards must still succeed.
   (Codes 8 and 9 are host-tested by fault injection only: a pulled cable
   leaves no 0x53 answer to read, so this step checks the registry, not
   the code. Code 8 only when the board is exactly as it was; entries its
   rollback could not clear, or a count that could not be put back,
   answer code 9.)
9a. Retry after a cut (HOST-TESTED ONLY so far: a hand-timed pull cannot
   be aimed between the chunk writes and the count, so the bench may never
   land one; record whether it did). After any step 9 pull, before any
   ordinary derive, `import --in <file>` with the SAME file. Expected: no
   code 13; the RESTORE card as in step 3; hold; PROVISION_LIST lists every
   persona once, with its label, and nothing twice. Then, on a board left
   the same way, a DIFFERENT file whose personas differ: code 13 before
   any card, nothing changed (FIRMWARE_INFO's `nvs` figures as before),
   and `--without-personas` still restores its pairings. A restore that
   answers code 9 with "Restore failed / Retry the restore" on the board
   (entries left past the count) is cleared the same way at once; one that
   shows "Restart board / then retry" (a key the retry writes failed over
   one NVS chunk this boot and is blocked until a restart) is cleared only
   after a restart: retry first without one and expect code 8 and the
   board showing "Restart board / then retry" again, not "Restore failed /
   Storage error"; then restart and retry, and expect the restore. A code
   8 that shows "Restart board / then retry" (ending (a) with such a key)
   behaves the same way, and one that shows "Restore failed / Storage
   error" can be retried at once (host-tested only,
   `ending_b_with_a_blocked_key_says_restart_then_retry` and
   `ending_a_with_a_blocked_key_says_restart_then_retry`; the bench cannot
   aim that fault). Design 7.9 items 14 to 16; host tests `the_same_backup_retried_after_a_cut_restore_succeeds`
   and its neighbours in `firmware_policy_host_tests.rs`.
10. A beta.45 board (or a board flashed with it): `info`, `export`,
    `import --in <file>` with a version 2 file. Expected: version 1 both
    ways, "N personas left out (the board does not list
    backup_personas_v1)", pairings restored, registry untouched.
11. One frame: Sapwood without the stream, or the driver's `--compare`
    half, on this firmware. Expected: the one-frame export carries no
    `personas`; a one-frame import of a file that does is restored without
    them and nothing about the registry changes.
12. heartwoodd in Hard mode, if to hand: `POST /api/backup/export`, then
    `/api/backup/import` onto a wiped board. Expected: the answer carries
    `personas_left_out: 0`, each master's `persona_count`, and
    `persona_lists_unreadable: 0`, `persona_registry_unreadable`; within
    about 5 s heartwoodd logs
    "Subscribed to N new master pubkey(s)" and a request to a restored
    persona through it is answered without a restart.
    `?without_personas=true` restores the pairings alone, and the same
    import run twice reads no identity list the second time (nothing new
    to add; heartwoodd logs no "Subscribed").
13. Delete every plaintext file and revoke the bench pairings and personas.

On failure: record the step, the driver's output, `last_reset`,
`crashed_during`, `crash_detail` and the heap figures.

## 52. Deleted NVS entries are zeroed (added 2026-09-25, ported to main 2026-12-25, NOT YET BENCH-RUN)

ESP-IDF marks a deleted or replaced NVS value erased and leaves its bytes
until the sector is collected. The firmware now zeroes every erased entry at
boot, after a phone or pairing revoke, an identity removal, a backup import
and every at-rest change (SECURITY-MODEL.md, *Leftover bytes in NVS*; logic and
host tests: `common/src/nvs_scrub.rs`). Nothing here has run on hardware.

Needs a sacrificial V4 on the previous firmware, sealed with a vault key, with
two phones enrolled, two or three pairings and a few changes behind it (a
network edit, a revoked pairing), so the partition has residue; ESP-IDF's
`nvs_tool.py` (in the build tree:
`firmware/.embuild/espressif/esp-idf/v5.3.2/components/nvs_flash/nvs_partition_tool/nvs_tool.py`,
run with the IDF Python env); a way to read the NVS partition (`espflash
read-flash` or `esptool.py read_flash`, offset `0x9000`, length `0x4000` on
the release table, `0x6000` on the legacy V4 tables); and, for step 6, a
switched USB power supply or hub.

1. **Residue exists today.** On the previous firmware, dump NVS to
   `before.bin` and run `nvs_tool.py -d all -i before.bin`. Expect entries in
   state `Erased` that still show a key and readable data (old `dk_ph`,
   `connslots_N`, `net_config`, and `master_N_secret` if an identity was
   added before sealing). Record how many; this measures the residual the
   scrub closes. Keep `before.bin` for step 6.

2. **The boot pass.** App-only flash the scrub build (NVS untouched) and let
   it boot. `FIRMWARE_INFO` shows
   `"nvs_scrub":{"zeroed":N,"pages_skipped":0,"complete":true}` with N > 0.
   Dump to `after.bin`: in `nvs_tool.py -d all -i after.bin` every `Erased`
   entry shows an empty key and all-zero data; `-i` reports every page's
   CRC32 OK and nothing `before.bin` did not already report. `nvs_tool.py -d
   written` of both dumps differs only in keys a boot rewrites (`rng_proof`,
   `lk_boots` on a locked boot). Unlock with the vault key, then restart and
   unlock with each phone: both work. A second restart shows a small
   `zeroed` (the boot's own rewrites) and `complete: true`.

3. **A phone revoke answers with the scrub.** Revoke one phone
   (`scripts/phone-unlock.mjs revoke`, or Sapwood). The answer is
   `{"revoked":<id>,"scrub":{"zeroed":n,"pages_skipped":0,"complete":true}}`
   with n > 0 (the old `dk_ph` copy at least). Dump: no `Erased` entry holds
   a non-zero byte. Restart: the revoked phone's unlock answers are ignored;
   the other phone still unlocks the board.

4. **A pairing revoke.** Over the relay as the device operator,
   `revoke_client` answers with the same `scrub` object; as a per-identity
   delegate, the answer has no `scrub` key. Over USB, `CONNSLOT_REVOKE` still
   answers `ok`, and `FIRMWARE_INFO`'s `nvs_scrub` changes afterwards.
   `get_status.capabilities` includes `nvs_scrub_v1`.

5. **At-rest changes and removal.** Change the vault key (`VAULT_SET`, hold),
   clear it, set a PIN, then remove an identity (`PROVISION_REMOVE`, hold):
   after each, a dump shows no `Erased` entry with non-zero data, and the
   board unlocks with whatever secret is now current. After sealing, no
   32-byte run of any identity's plaintext seed appears anywhere in the dump.

6. **Pull power during a boot-time pass, repeatedly.** Write `before.bin`
   back to the NVS partition (the dirty image), power on, and cut power at a
   varied delay after power-on (sweep about 100 ms to 1.5 s in 50 ms steps;
   the pass runs after the boot animation and the journal recoveries). Power
   on again and let it boot fully. Each time: the board boots and unlocks
   with the vault key and with each phone; `FIRMWARE_INFO` shows `complete:
   true`; a dump's `nvs_tool.py -d written` matches step 2's `after.bin`
   except the boot-rewritten keys, and `-i` adds no complaint. Note roughly
   how much longer a dirty boot takes than a clean one.

7. **PHY calibration is off NVS.** This firmware builds with
   `CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE=n`. On a WiFi board, compare
   time from reset to "relay connected" with the previous firmware (expect
   about 100 ms more, a full calibration each boot) and check WiFi joins and
   holds as before. On a board that had stored calibration, `nvs_tool.py -d
   all` still lists the `phy` namespace (`cal_data`, `cal_mac`,
   `cal_version`) as written entries, unchanged across several boots with
   WiFi: nothing writes them any more. On a freshly wiped board no `phy`
   namespace appears at all.

8. **Size.** Record the release `app.bin` size against the previous baseline build.

## 53. Large requests and free memory (added 2026-12-25, NOT YET BENCH-RUN)

A request is now refused on what it would cost in memory, not only on its
bytes, and the relay path holds fewer copies of it. Host tests:
`common/tests/request_memory.rs`. Record `last_reset`, `crashed_during`,
`crash_detail` and free heap before and after each item; no item may restart
the board.

1. **The reported sizes.** Over a relay, sign events of 174 and 240
   `["x", <64 hex>]` tags with `sign_event_compact` in object form, five times
   each, then 174 tags as a string-form `sign_event`. Each is signed, answered
   with an error on its own id, or dropped with a log line when there is no
   memory to decrypt it. A dropped one times out at the client. The
   string-form one is over the byte ceiling, so it is never signed: it answers
   `request is too large for this signer` if it could be decrypted.

2. **A tight heap.** Repeat item 1 on a T-Display. Expect most of the larger
   ones to be dropped, or `request is too large for this signer's free memory`,
   and a small event signed straight after each.

3. **Two relay sessions.** On a board with a secondary session up, repeat item
   1. No message, of any size, closes either session.

4. **A request that waits.** Park a large `sign_event` for a guardian, approve
   it, and check it is signed or refused on its own id. If refused, the
   guardian's reply says `window` (or `policy`), not `completed`, and
   `get_status` lists the request with its error. Hold a
   `nip44_encrypt` of about 8 KB on a card, approve it: the same.

5. **NIP-04.** `nip04_encrypt` and `nip04_decrypt` of 100 B, 8,193 B and
   12,000 B: each answered, and each round-trips with another client.

6. **Ordinary use is unchanged.** Pair, sign a small event, approve on the
   button, set a 48 px identity picture, encrypt and decrypt a long message.

7. **USB.** Send the 240-tag request over the cable. With WiFi off: signed, or
   an error on its own id. With WiFi on and the heap too low for it, or for its
   reply: a NACK, and the only published answer is the relay's. Decrypt 12,000 B
   over the cable: the whole reply arrives, and other cable commands still work.

## 54. Inbound events and free memory (added 2026-12-26, NOT YET BENCH-RUN)

Events the board reads from a relay are checked against free memory before
each decrypt and parse. The host tests (`mod nested` in
`common/tests/request_memory.rs`) build the oversized ones used here. Use a
relay on the bench and a test identity, never a board with real keys. Record
`last_reset`, `crashed_during` and free heap before and after each item; no
item may restart the board.

1. **An event too large to open.** The board logs `no memory to open`, stays
   connected and signs a small event straight after. Reconnect the relay: it is
   dropped again, with no restart.

2. **One more try.** Leave the board from item 1 connected for ten minutes. It
   asks for stored wraps again once, not repeatedly. A real note sent meanwhile
   shows its card.

3. **An oversized delivery while locked.** On a board locked with a PIN and an
   enrolled phone, then on one locked with a vault key: the board neither
   unlocks nor restarts, and a delivery with a wrong signature logs `delivery
   ignored`. Straight afterwards unlock it over USB: it works at the first
   attempt.

4. **Real deliveries still work.** Restart and unlock over the relay, once from
   the enrolled phone and once by the operator's vault delivery.

Emulator record, 2026-12-26: the T-Display build under QEMU, with the heap a
relay session leaves, did not restart on any of these where the previous
release did, and every genuine unlock worked at the first attempt. That says
nothing about the radio, timing or a real heap layout.

## 55. The bridge and a wrong boot PIN (added 2026-12-26, NOT YET BENCH-RUN)

`heartwoodd` used to send `HEARTWOOD_PIN` at every start, so under a supervisor
a wrong one could erase the signer in five restarts. It now asks first whether
the signer is locked, and notes each try in `<data-dir>/pin-refused`. The tests
in `heartwoodd/tests/boot_pin.rs` run the real daemon against a simulated signer,
not a board. Use a test identity and a board with a PIN set, never one with real
keys. Run `heartwoodd` under a unit with `Restart=always`, and read the count
from the board's log (`attempt n/5`).

1. **A wrong PIN goes out once.** Set a wrong `HEARTWOOD_PIN`, restart the unit
   ten times and power the board off and on twice. The count reaches 1 and stays
   there, the board keeps its identities, and the daemon's log says why the PIN
   was not sent.

2. **Correcting it is enough.** Set the right PIN and restart: the board unlocks,
   `pin-refused` is gone, and the bridge signs an event.

3. **An open board is not sent it.** Restart the unit with the board unlocked: the
   daemon's log does not say that the signer accepted the boot PIN. Repeat after
   unlocking it from a phone.

4. **The slowest check.** On a T-Display or C6 with the most identities it holds,
   the right PIN unlocks it at the first attempt, with no restart of the daemon
   while the board is still working.

5. **A cable pulled during the check.** Pull it while the PIN is being checked,
   twice. The PIN goes out at most twice in all, then the log says to delete
   `pin-refused`.

6. **Old firmware.** If a board with v0.8 to v0.14 is to hand, repeat items 1 to
   3 without a bridge secret.

## 56. The bridge finds its signer again (added 2026-12-26, NOT YET BENCH-RUN)

`heartwoodd` used to need a restart whenever the signer stopped answering,
restarted or was replugged. It now turns requests away until the signer is back,
then opens the port and the bridge session again. The tests in
`heartwoodd/tests/reconnect.rs` use a simulated signer on a pseudo-terminal, which
says nothing about how a real port goes away, what name it comes back with, or
whether opening it restarts a board. Do not restart `heartwoodd` in any item.
Repeat items 1 to 3 on a board with its own USB (V4 or C6, with `--port` under
`/dev/serial/by-id/`) and on one behind a USB serial chip (V3 or T-Display).

1. **The cable.** Pull it, wait ten seconds, put it back. `/api/status` answers 503
   with `reconnecting`, then 200 again, and an app can sign.

2. **A restart.** Press the board's reset button. The same, though the first
   request on a V3 or T-Display may be refused.

3. **One restart only.** After item 1 the board's `last_reset` and uptime show
   that being opened again did not restart it. If it did, the log must not show
   it going round and round.

4. **A battery.** On a board with one, pull the cable while a card waits for the
   button, put it back, then press. The next change made through the API gets its
   own answer.

5. **A long silence.** On a signer that uses WiFi as well, leave a card on the
   screen until the request over the cable times out, then answer it. The bridge
   carries on, and the late answer is not taken for another request's.

6. **Another signer.** Plug a board with another bridge secret into the same port.
   Every request answers 503 saying that it refuses the secret. Put the first one
   back and it works.

7. **Changes that restart it.** Remove an identity and update the firmware through
   the API. Both report success, and `/api/status` shows the new firmware version.

8. **A signer that locks.** Set a boot PIN, start `heartwoodd` with it, and do items
   1 and 2 again. The signer comes back unlocked each time, an app can sign, and
   `pin-refused` is not left in the data folder. Then the same with a vault key.

9. **A wrong PIN.** Only on a signer that holds nothing you need, because the fifth
   wrong PIN erases it. Start `heartwoodd` with a wrong PIN, then pull the cable six
   times. The signer counts one wrong PIN, and never a second.

## 57. A new device on a full pairing (added 2026-12-27, NOT YET BENCH-RUN)

A pairing remembers eight devices, and a ninth pushes the oldest out. The signer
used to ask for a hold first only on a pairing that can sign. It now asks on every
full one (#228). Host tests cover the rule (`policy::connect_card`) and that the
card's words fit every panel. That the card goes up, and that nothing is bound
without the hold, is checked here. Use a pairing made for this, never one in use,
and a NIP-46 client that takes a fresh key each time.

1. **Room left.** Make a pairing that cannot sign and connect eight keys to it, one
   after another. Each is answered at once with no card, and from the second on the
   screen shows `reconnected`.

2. **The ninth, refused.** Connect a ninth key. The card reads `ADD DEVICE`,
   `replaces oldest`, the key's first eight characters and the pairing's name. Tap:
   the client is refused. Connect it again and let the card run out: refused again.
   `list_clients` still shows the same eight keys.

3. **The ninth, held.** Connect it again and hold. The client is answered, and
   `list_clients` shows the ninth key and no longer the first. The ninth key's first
   `nip44_encrypt` still raises `ALLOW AS`.

4. **A device it remembers.** Reconnect one of the eight. There is no card.

5. **A pairing that can sign.** With room, the card's second line is still `connect`.
   Full, it is `replaces oldest`, and after the hold the new key signs without
   another card.

6. **Over the cable.** Items 2 and 3 through `heartwoodd`, on a signer in USB mode.

## 58. The bridge asks for a backup only if it can keep one (added 2026-12-27, NOT YET BENCH-RUN)

`heartwoodd` used to ask the signer for a backup after every change to a pairing, and
throw it away if no backup passphrase was set. Tried so far only against a simulated
signer. Use a signer in USB mode behind `heartwoodd`, and a data directory with no
`backup-passphrase.json` in it.

1. **No passphrase.** In Sapwood, over the bridge, connect an app, change what it may do,
   and disconnect it. The signer asks about the permissions, and `Export backup?` never
   goes up. The log says `Auto-snapshot: none made` each time.

2. **A passphrase.** Set one in Sapwood, under Device > Backup, and connect another app.
   `Export backup?` goes up. Hold: the log says `backup saved`, and Sapwood shows the
   time of the backup.

3. **Asked for.** Press `Back up now` there. `Export backup?` goes up, and Sapwood says to
   hold the button. A short press: Sapwood says there is no new backup, and the time stays
   as it was. Again, and hold: the time moves on. Then change the passphrase: the signer
   shows nothing, and the time stays as it was.
