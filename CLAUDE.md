# Heartwood ESP32

Hardware signing device for Nostr on a Heltec WiFi LoRa 32 (ESP32-S3). Both the V3 (CP2102 UART bridge) and V4 (native USB-Serial-JTAG) boards are supported from the same codebase via the `heltec-v3` / `heltec-v4` cargo features. See `firmware/src/serial.rs` for the transport abstraction. The operating mode is selected at runtime from the NVS network config (`NetConfig.mode`), not a build flag:

- **USB-bridged mode** (default) — USB-attached to a Pi, holds master secrets, all radios disabled; the Pi handles networking.
- **WiFi-standalone mode** (opt-in) — the ESP32 joins WiFi and talks to Nostr relays directly, running the full NIP-46 signing loop on-chip with no Pi. Enabled only when provisioned with an SSID + relay list; the USB cable stays fully live in parallel. See `firmware/src/relay.rs`. NIP-46 `switch_relays` answers that relay list, in order, to a client with a slot on the addressed identity, and `null` to anyone else, on a network-trial boot and on the USB paths (`nip46::switch_relays_result`; checklist section 47). It cannot carry a client across a change that drops every relay the client knows, so add a new relay before removing an old one.
- **Portable mode** (roadmap, not built) — battery-powered, holds a child key, BLE for phone signing.

## Security model

- **Physical approval required** — OLED shows the request, button press to sign. No silent signing. Applies in every mode, including WiFi-standalone. The one exception is the board's own NIP-42 relay sign-in (kind 22242, fixed shape, its own dialled URL, only when the relay challenges; see "Relay sign-in" below and docs/SECURITY-MODEL.md), which signs in its own connection rather than signing anything for anyone.
- **USB-bridged mode (high-assurance default):** all radios disabled, USB serial only. Pi compromise is survivable — keys live on the ESP32, and in device-decrypts mode the Pi only ever sees ciphertext.
- **WiFi-standalone mode (opt-in convenience tier):** WiFi *is* enabled and the device reaches relays directly — a deliberately larger attack surface, accepted in exchange for dropping the Pi. Keys still never leave the chip, NIP-44 is still decrypted on-device, and every signature is still button-gated, except the board's own NIP-42 sign-in to a relay that asks (kind 22242, fixed shape). Relay-side device management (kind 24134) is authenticated to a provisioned operator pubkey and replay-protected. Don't enable this tier where the USB high-assurance model is required.
- **Portable mode** (roadmap, not built) — would enable only BLE (short range) and hold a child key, never the master.
- **JTAG remains enabled** — disabling it requires eFuse burning, which permanently locks the chip and is deliberately rejected (see `docs/memory/feedback_no_efuse.md`); physical security is the protection model, including against debug-port key extraction.

## Feature flags & mode selection

Operating mode (USB-bridged vs WiFi-standalone) is selected **at runtime** from `NetConfig.mode` in NVS (`common/src/net_config.rs`: `"usb"` default, `"wifi"` opt-in) — it is **not** a cargo feature. Cargo features select the board (`heltec-v3` / `heltec-v4`) and the crypto backend (`k256-backend` for host tools/tests, `secp256k1-backend` for firmware — see Known issues below). The future `portable` (BLE) tier is not built.

## Current state

Phase 5 (flash-once production) complete (2026-04-03). Seven crates: `common/` (shared crypto + frame protocol + NIP-46 types + NIP-44/NIP-04 encryption + policy types), `firmware/` (ESP32), `provision/` (host CLI), `sign-test/` (signing test harness), `heartwoodd/` (Pi-side daemon -- Soft and Hard modes), `ota/` (Pi-side serial OTA tool), `sapwood/` (web management UI, separate repo). Multi-master NVS storage (up to 8 masters, three provisioning modes: bunker/tree-mnemonic/tree-nsec). On-device NIP-44 transport encryption -- the Pi is zero-trust in Hard mode, only sees ciphertext (including sign_event responses). Connection slot policies (NVS-persisted on ESP32, Argon2id keyfile on Pi). Full NIP-46 method set (16 methods: 8 standard + 8 heartwood extensions; proof methods stubbed, `heartwood_capabilities` advertises the served set per signer). Connect secret validation per NIP-46 spec. Serial OTA with SHA-256 verification and automatic rollback. Factory reset with button confirmation. Firmware uses libsecp256k1 (C FFI) for all signing.

Heartwood Soft mode: `heartwoodd` runs standalone on a Pi with no ESP32. Keys encrypted at rest with Argon2id + XChaCha20-Poly1305, unlocked via Sapwood. Policy-based auto-approve with Sapwood approval queue for out-of-policy requests. Same management API, same Sapwood UI, same NIP-46 signing -- just software-backed instead of hardware-backed.

Encrypted backup/restore of connection slots and policies via Sapwood -- MANUAL export/import only (there is no auto-snapshot: `runExport` is a button in Backup.svelte, and nothing captures slots on change; a board wiped without a prior manual export loses every pairing, since `create_client` always mints a fresh secret on-device and no raw NVS dump can restore a slot), Argon2id + XChaCha20-Poly1305 encrypted backup file, physical button confirmation on restore. Dedicated backup passphrase (default "heartwood", changeable via Sapwood). Works in both Hard and Soft modes.

Streamed backup (2026-12-04, checklist section 50, NOT YET BENCH-RUN; design and as-built record: docs/2026-12-04-chunked-backup-design.md section 13). A backup past one 32 KB frame (the family target) now travels as whole records, `[tag][len u16][JSON]`: `H` header, `M` and its `S` pairings per identity, `I` note inventory (`P` the persona registry, stream version 2, below). Export: 0x50 with `[0x01]` (empty is the one frame, unchanged) measures the stream over the redacted view before the card (a pairing too large to travel refused by name), again after the hold, then 0x68 BEGIN (random 8-byte session, records, bytes, SHA-256); the host pulls 0x6A chunks with 0x69, each served only while the whole stream still counts and hashes to that manifest (no generation counter), and closes with `from` 0xFFFF. Import: 0x6B declares count, bytes and SHA-256 (admitted only if the heap can stage it), 0x6D chunks are staged in RAM with a heap check before every step, 0x6E checks the declaration then runs the one frame's own code (`backup::plan_restore`, the RESTORE card, `PolicyEngine::apply_backup_restore` with rollback across identities, the bridge-secret card); new 0x53 codes 10 (transfer incomplete) and 11 (low memory). Nothing is written before COMMIT and its hold, and a restore with no RESTORE card writes no table: the card is due whenever pairings are written or a matched identity is emptied (the backup holds none of its pairings and the board holds some or cannot read the table, `PolicyEngine::restore_replaces`, a quarantined table counting), and says so (`backup::restore_card`: "Empty 1 identity?", "and empty 2 identities"); a `bridge_secret` that is not 64 hex digits counts as none on both paths (`backup::bridge_secret_bytes`). One transfer at a time, RAM only, ended 30 s after its last progress (an export chunk served from further on, an import chunk that moved the cursor, or a COMMIT the WiFi loop refused "approval on screen", which keeps the staging; hosts offer COMMIT every 2 s for 90 s) and 3 min after it opened whatever arrives (`SESSION_MAX_MS`). A pairing's lists are read to at most four times their caps (`slot_codec::bounded`; not the caps, since the golden corpus pins a legacy table the reader takes and the loader refuses) and the lenient inventory fields without a `serde_json::Value` tree, so a hostile list in a record costs at most about 3 KB in one allocation, not up to 1 MB; a one-frame file keeps at most 32 pairings per identity (the rest read, wiped and refused code 3, `backup::capped_slots`) and 32 identities (`MAX_BACKUP_IDENTITIES`, past that code 1), so its largest allocation is a full table's; a single long string still costs its length, so the board asks for one block of twice the record before each parse (`HeapRoom::block_for`, `largest_free_block`) (`common/tests/backup_record_memory.rs`); staged secrets, the bridge secret included, are wiped on every refusal (`backup::StagedSlots`). In the WiFi loop the generic card gate in `poll_usb_frame` is where a COMMIT under a relay card is refused, so `commit_deferred` runs there, for an authenticated bridge session only (ui-preview pins it). Pure halves `common/src/backup_stream.rs` (host-tested, splicing and truncation included) and `backup.rs`'s shared staging; `FIRMWARE_INFO.capabilities` and `get_status.capabilities` list `backup_stream_v1`. heartwoodd streams both ways when the board lists it and never falls back to 0x52 then; bench driver `scripts/backup-stream.mjs`. The board's backup is plaintext over USB to a bridge-authenticated host, as ever; the file's encryption is the host's (SECURITY-MODEL). T-Display image on the M4 2,354,816 B against main's 2,327,344 at 6ccd921 (+27,472; the two review rounds are 5,200 of it). Heltec images not built: the stream code is in them too, so read CI's Heltec V4 size before merging.

Persona registry in backups (2026-12-04, checklist section 51, NOT YET BENCH-RUN; design, owner decisions and as-built record: docs/2026-12-04-persona-registry-backup-design.md section 7). A restore used to bring the pairings back without the registry, so a pairing bound to a persona came back deaf. Stream version 2 (capability `backup_personas_v1` in FIRMWARE_INFO and the operator's `get_status`; a delegate's lists no `backup_*`, `at_rest_status::delegate_capability`; export request `[0x02]`, 0x68 and `H.v` 2) carries each identity's registry as `P` records after its `M` (`M.personas` counts them; `H.personas_unreadable` is the stored count less those exported): `{purpose, index, name?, pubkey}`, the pubkey as the check value, labels carried. The file keeps v1 and gains an optional `personas` list inside each master (read leniently: anything but an array of well-formed entries, at most 64, is unreadable) and `persona_registry_unreadable`. A version 2 import BEGIN is 41 bytes and declares the persona count (at most 64 in all, `MAX_BACKUP_PERSONAS`), which admission prices (`import_admission_bytes_for`; the old bytes-only formula under-asked for a registry-heavy restore, `common/tests/persona_backup_memory.rs`); `P` records are 104 to 1,536 bytes, read by bounded visitors, no key twice nor an identity's own. Before the card, deriving nothing, `RestorePlan::plan_personas` keeps only the carried personas the board lacks (merge, add only; the board's label wins) and refuses code 13 past the registry's room (the additions and their `loaded_personas` places reserved fallibly, code 11) or when any chunk wholly past the count holds data (at least one entry, or bytes that do not decode; an empty chunk, which a removal to a chunk boundary leaves, is not data, a beta.46 bug fixed after release; every chunk, with no `pcnt`: `personas::past_count_check`, so a lost or lowered count never lets a restore start the owner's chunk afresh; the bytes stay for a raw-dump recovery), unless the chunk's entries are exactly a prefix of what this restore writes there, whole entries position by position (`persona_pack::retry_rewrites_identically` over `persona_pack::fresh_batch_chunk`, from `persona_pack::batch_layout`, the one layout `BatchCursor` also writes by): so a retry of the same backup clears what a cut try, a rollback that could not clear, or a cut `add` at a chunk boundary left, and a lost count over chunks holding exactly what the backup writes is repaired (only where the registry was made identity by identity, the backup's order), while a different backup or personas newer than it are still refused, byte for byte (design 7.9 item 14; stateless, checked before the card and again at the hold, deriving nothing; so the board's screen for a code 9 that left entries past a count that is back reads "Restore failed / Retry the restore", or "Restart board / then retry" when a key that retry writes is blocked until a restart (`personas::retry_needs_restart`; code 8 shows it too in that case), `backup::restore_failure_screen`; design 7.9 item 15 also records the follow-ups: every count read that places or sizes a write is strict (`read_count_key_strict`; R1 had `add` over an unreadable `pcnt` cut ten personas to one), the restart hold (`REGISTRY_NEEDS_RESTART`, "persona storage could not be read; restart the board, then try again", also set by a boot load that fails any read, and answered to a bundle that would register a name) refuses every `add`, `add` answers a key already stored under the count on flash as stored rather than writing it twice, boot's `reconcile_count` lowers the count only over a chunk that is absent, short, or undecodable on two reads, never on a failed read (item 16), export carries each key once (`backup::export_selection`) while import stays strict, and code 13's host words add "or a restart (follow the board's screen)"), and `personas::restore_room` checks the chunks and `pcnt` through the growth gate with the hot floor raised to the largest table record the restore writes next. Only after the RESTORE card's hold, before any write, `RestorePlan::verify_personas` re-derives every carried persona under the board's matched identity in its own mode (firmware `verify_staged_personas`: one `derive::persona_root` per identity, `derive::derives_to`, zeroised; a locked identity does not derive) and refuses the whole restore code 12 on any mismatch, nothing written (moved after the hold on 2026-12-04: before the card it was a press-free oracle for "is this key this identity's persona"; a restore with no card derives nothing). Codes 12 and 13 both end "restore without personas", the host's cue. An export skips (and counts unreadable) an entry whose purpose or label a restore would refuse (`backup::exportable_persona`; entries from before purpose validation). The RESTORE card names the additions (`backup::restore_card(n, m, k)`: "Restore N slots? / and add K personas", "Add K personas? / backup holds no slots", ...); the export card's summary counts them in 24 glyphs (`backup::export_summary`). After the hold `personas::restore_with` writes `pcnt` = 0 in place first on a board with none, the chunks in place past the count with read-back, then `pcnt` once in place (the commit), then the tables; a failed table apply puts the count back and, once it is verified, clears the chunks it wrote (none if it wrote none): the wholly-past ones highest first, each tried whatever became of the one before, the count's own chunk cut back last (the boot trim's anyway); unless the tables' rollback failed too (`StorageFault`, code 9), when the registry stays new (`personas::TableRollback`) so a restored table is not left deaf. A failure after the first write reports what flash then holds (`personas::RegistryEnd`: the count re-read against base and total, and any entries left wholly past it; one refused before any write is `UNCHANGED`, which it is), the count's put-back judged by what `pcnt` reads afterwards rather than by what its write returned, and the pure `backup::restore_answer` turns that and the tables' end into the answer: code 8 only when the board is exactly as it was, otherwise code 9, and the additions served exactly when the count on flash is the new total; a count that cannot be read at all (`RegistryEnd::wait_for_restart`) holds every persona restore until a restart (`personas::RESTORE_RESTART_FIRST`, code 13 before the card, the board showing "Restart board / then restore"; pairings alone still restore), so a count that went back neither way is never re-added by a retry, and heartwoodd reads the identity list again after a code 9 when personas went (`backup_stream::reread_identities`); boot cuts back only the chunk the count ends inside (`personas::trim_past_count`: nothing with no `pcnt`, under a removal journal or the legacy layout), so an erase-first `pcnt` rewrite or a damaged `pc0` can never cost ordinary personas; host sweeps cut after every write of the apply, of the rollback and of the boot trim, comparing every entry in full. Restored personas join `loaded_personas` only once on flash; the WiFi loop re-subscribes. The one-frame export and import are unchanged (0x52 skips a nested `personas` through `OneFramePayload`). heartwoodd chooses the version by capability for export and import, drops persona lists for any other board and reports `personas_left_out` and, for a list it cannot read, `persona_count: null` with `personas_unreadable` and `persona_lists_unreadable` (never zero), offers `?without_personas=true`, and re-reads PROVISION_LIST after a Hard-mode import only when personas went and one is not among the keys last listed (`restore_may_add_keys`), so its relay subscription takes the new keys (`SerialBackend::signing_pubkeys`); the bench library's persona reader matches Rust's, graded against `common/tests/fixtures/persona-entry-cases.json`; its Hard-mode import also used to match no master at all (rows carry `npub`, not `pubkey`), fixed. Bench driver `scripts/backup-stream.mjs` chooses the version too. Image on the M4: T-Display 2,375,984 B, +21,280 over 6569060 (after the PR #327 review fixes; the C6 and Heltec figures that follow predate them); C6 2,311,792 B, fits (no baseline built); Heltec V3 2,140,256 B, 43,104 over (no baseline built); Heltec V4 6569060 is already 29,552 B over its slot and this adds 15,168 B, so no feature gate was added (it would not make it fit).

Encrypted at rest on-device (opt-in): either a human PIN (P5, wipes after 5 failures) or a host-held 32-byte vault key (VAULT_SET 0x62 / VAULT_UNLOCK 0x63) that heartwoodd or Sapwood delivers — unattended reboot with ciphertext on flash. WiFi-standalone locked devices announce a per-boot ephemeral unlock pubkey (kind 24135) and receive the vault key live from the operator (kind 24136). Spec: docs/specs/2026-08-08-encrypted-at-rest-unlock-design.md. Seeds sealed under the data key (82-byte `HWDK` blobs, from v0.18.0-beta.17) are unreadable to beta.16 and older, which know only seed_cipher's 92- and 101-byte records, so a board with a PIN or vault key must have it turned off (`SET_PIN` / `VAULT_SET` with an empty payload, button hold, unlocked) before such a downgrade; docs/SECURITY-MODEL.md has the note. FIRMWARE_INFO and get_status report the at-rest state directly (`at_rest`: `none`/`pin`/`vault`/`encrypted`, plus `unlock_phone_count`), so a manager stops inferring the mode from side effects it happened to witness — resolved in one place, `heartwood_common::at_rest_status::resolve` (pure, host-tested, including the size-damage cases), behind a single firmware read, `firmware/src/pin.rs::at_rest_status`, that all three call sites (FIRMWARE_INFO, get_status's full and low-heap-fallback replies) share instead of each composing it themselves. FIRMWARE_INFO answers this while locked (any USB host, any mode), get_status only once unlocked and only to the device operator, never a per-identity delegate (including its low-heap `minimal_status_json` fallback) — both delegate reply shapes are keyed off `at_rest_status::DELEGATE_STATUS_KEYS`/`DELEGATE_STATUS_FALLBACK_KEYS`, host-tested so the fallback can never carry a data key the normal reply does not. Since the wrapped data key does not itself record which secret wrapped it, distinguishing PIN from vault needed a marker (`at_rest_kind` in `common/src/data_key.rs`, over `BlobStore` so the existing power-cut model tests cover it): kind byte plus the first 8 bytes of SHA-256(dk_sec), so a marker that no longer matches the wrapper on flash — a cut between the wrap write and the marker write, a failed write, a secret changed on firmware without this marker, any re-wrap it missed — reports `encrypted` (kind unknown) rather than a guess. `encrypted`, not a `pin` fallback: only a PIN_UNLOCK guess counts towards the 5-failure wipe, so mislabelling a vault board as PIN-protected would invite typed guesses into a counter it was never meant to arm. A board's own next successful unlock (PIN_UNLOCK, VAULT_UNLOCK, or the relay's 24136 operator vault delivery — all three run through `pin::try_unlock`) self-repairs a missing or wrong marker from the secret's length (4-8 digits or 32 bytes settles it) via `data_key::repair_secret_kind`, which takes the `Unlocked` proof a real unlock produces so it cannot run ahead of one; a phone-slot unlock never sees the secret and never touches the marker. `try_unlock` clears the PIN wipe counter immediately once the secret is proven correct, before migration or the marker repair — the two optional writes that follow — so a power cut during either can never catch the counter mid-way stale. `unlock_phone_count` is `null`, not `0`, over a damaged phone blob (never mistake damage for no phones), except once `at_rest` is `none`, which always reports `0` — removing the last identity leaves `dk_ph` behind (`provision.rs`, `masters.rs`), and a mode of "none" makes any leftover blob moot. The count itself walks and validates the blob (`PhoneSet::count`) rather than allocating a full `PhoneSet::decode`, sized from the NVS blob's actual length rather than a fixed 2,166-byte buffer, since this runs in the same low-heap path `minimal_status_json` exists for. Phone unlock (common/src/phone_unlock.rs) adds per-phone 24135s (one-time author, `["h", hint]` only, sealed content with `t` = `locked`) answered by a throwaway-key 24136; a relay-list change is told to the phones on their old relays as the same message with `t` = `relays` (common/src/phone_relays.rs: NVS `ph_relays` records what they were told and how many update rounds have gone out; locked boots repeat the announcement there, one old relay per announce interval straight after the live announcement, with per-relay backoff; unlocked boots post six randomly delayed update rounds over about a day, each on a publish-only connection that never carries the signer's subscription and never makes a third TLS session, resuming after a restart, then record the live list).

FIRMWARE_INFO and get_status also report `phone_relays` (`current`/`pending`/
`unknown`, 2026-09-25, plan G2's Sapwood follow-up, third bullet), alongside
`at_rest` and `unlock_phone_count` above and built the same way: a pure
function (`heartwood_common::phone_relays::relay_status`, host-tested for
every state) behind a single firmware read (`pin::phone_relay_status`) that
never writes, shared by all three call sites, and excluded from both delegate
reply shapes via the same `DELEGATE_STATUS_KEYS`/`DELEGATE_STATUS_FALLBACK_KEYS`
mechanism. `current`: no phones, no configured relay, or the recorded relay
list matches what is in use. This includes once an old relay has accepted an
update for a change still mid-update (an old relay has accepted an update,
not proof every phone heard it; later rounds still run regardless).
`pending`: a live relay the phones were never told about, and nothing has
accepted a delivery for this change yet. This can persist indefinitely if
every old relay is dead or refuses the kind-24135 delivery, and the only way
out is revoking and re-enrolling the phones. `unknown`: the `ph_relays`
record exists, or the enrolled-phone count could not be read, but this
firmware cannot make sense of it; never confused with no record at all or
genuinely zero phones, both of which are `current` (nothing yet known to be
wrong). Compares against the relay list the relay loop is actually running
(`ctx.relays` on the relay.rs call sites; a shared read of the committed
network trial or active config on FIRMWARE_INFO's USB-only call sites, which
have no running list of their own), not a fresh net-config parse per poll,
and only trusts a recorded acceptance that belongs to the same relay change
`current` names (a stale acceptance from an earlier, superseded change is
never carried over). No rounds count is exposed: Sapwood's one decision
("does anyone need a nudge") does not need it, and it would need its own
damage handling for a number nobody asked for.

A phone can be added over the relay (2026-09-25, checklist section 29, not bench-run; Sapwood and Cambium support are PENDING follow-ups): `enrol_unlock_phone {enrol_pubkey, label?}` on the kind-24134 management channel, the cable's frame-0x64 enrolment moved onto the #64 deferred card queue (relay.rs `queue_phone_enrol` / `resolve_phone_enrol_card`) so the loop keeps serving while the owner walks to the board. Device operator only (a per-identity delegate is refused before anything else is looked at; a NIP-46 client has no route to management), behind the one-time mutation challenge, which is spent before the card goes up, so a request raises at most one card, before or after a restart. Then, in the host-tested order of `phone_unlock::admit_relay_enrol`: one enrolment waiting at a time, the request, the board, room in the queue, and last the claim on the enrolment key (used once per boot). The card (cable and relay alike, `oled::show_enrol_approval`, layout from `phone_unlock::enrol_card`) leads with the request code: FIVE words of spoken-token's en-v1 list (`common/src/spoken_words.txt`, compiled in and read by the Node bench library), `deriveToken(P, 'heartwood-unlock:enrol-request', 0, {format:'words', count:5})`, 55 bits, a page at a time (`phone_unlock::EnrolGate`, stepped by both loops: words 1-2, 3-4, 5, each page on screen for its full `ENROL_PAGE_SECS` = 4 s before the next, however long a stalled pass took, and round again, no press needed, with a "1-2 of 5" marker beside the bar), one word a line with its place number, as large as the span allows (`Layout::enrol_geometry`: FONT_6X10 at 2x on the Heltec, after the 2026-09-25 bench found the old two-a-line 6 px words unreadable in time), under a small top line `ADD "<label>"?`, with the hint (`phone_unlock::enrol_hint`: "compare all 5 words" until the gate, then "on phone? hold PRG") and a countdown, everything inside the span clear of the button tags either way up (`Layout::text_span`; ui-preview mirrors the card and PHONE ADDED and checks no piece meets a tag or another piece on every panel, orientation and page). The enrol card's window is `phone_unlock::ENROL_CARD_SECS` = 45 s, cable and relay (relay.rs `card_window`); every other card keeps 30 s. Neither card can be approved until every page has had its full dwell on screen and `ENROL_GATE_MS` = 12 s have passed (`EnrolGate`, host-tested including a stalled loop): a hold that STARTS before then never counts, however long it runs, and a short press does nothing, so it cannot decline and spend the key (B still cancels); relay.rs `tick_button_card` (the card's `enrol_gate`, drawn the moment its page changes), the cable via `approval::run_enrol_approval_loop`, which also needs the button up 30 ms before arming, as every cable card now does (`run_approval_loop` too; the rule is `heartwood_common::button_arm::ButtonArm`, host-tested). A card whose pages could not all be shown expires; the window is not extended. button.rs publishes a release before clearing the hold (Release/Acquire), so no reader sees "up, nothing released" mid-hold. The owner compares the BOARD with the PHONE, which made P; a browser's copy proves nothing, since whoever holds the operator key or the browser could swap in a key of their own, and a compromised browser can grind a matching key for as long as the owner waits (55 bits is weeks on one GPU, hours on a large rack; 44 was half an hour). Labels are printable ASCII only, quoted, and never share a line with a word. At the press the configured sessions heard from within PING_INTERVAL plus 10 s are noted once (`phone_unlock::heard_recently`), and that one snapshot both gates the enrolment and counts the delivery; the board is read again (phone set decoded once) and decided by `relay_enrol_completion` (still the device operator, a live relay, unlocked, a data key, relays, fewer than 16 phones); the hand-off is sealed in RAM and the record written only if the answer fits the heap (`response_transportable`), so nothing is written before the press and a card declined, expired (45 s on screen, 90 s queue TTL) or lost to a restart leaves no record. The answer is the cable's (`id`, `ephemeral_pubkey`, `sealed`), offered to every configured session; `phone_unlock::enrol_result` picks the screen: PHONE ADDED with the check code and "else revoke N" (if the phone never shows that code, revoke that record; the check code confirms delivery and catches mix-ups, but the hand-off comes from an unauthenticated one-off key, so it cannot prove the board sent it: the five words are the only defence against a swap, and an authenticated hand-off, the board signing (E, P) with its paired identity, is a parked follow-up), or "Not sent / revoke id N" when no live session took it (the answer is not held in the #82 outbox), or "No phone added". PHONE ADDED shows the check code at the card words' size. A cable enrolment waits for the approving press to be released before returning, so that press never dismisses PHONE ADDED. Every pressed result, and a cable enrolment's in either mode, holds the display until a fresh press (`phone_unlock::ResultHold`, `RESULT_HOLD_MAX_MS` = 5 min at most, the panel kept lit); nothing waiting for the screen waits longer than the old 20 s hold (`RESULT_HOLD_MS`, relay.rs `screen_busy`): a queued relay card takes over once the result has stood 20 s and ends it; a cable command that puts up its own card is refused "approval on screen" for those 20 s (`cable_card_refused`) and after them runs over the result, which `poll_usb` draws again 2 s after any frame (`interrupt_held_result`; after a frame that held the loop 2 s or more, `ResultHold::await_release` so that card's approving hold does not dismiss it); an auto-approved confirmation, a network status or a note banner likewise show over it and hand back, and the relay update round waits only on `screen_busy`. A cable frame that held the loop 2 s or more also moves every session's `silence_from` on (the SILENCE_LIMIT credit; a cable enrol card can hold the loop about 55 s), leaving `last_rx` honest for the liveness snapshot and `last_ping` alone so a ping goes out on the next idle tick. A cable enrolment replaces or releases a held result only once its own card was shown (`phone_unlock_cmd::Screen`); after one that added nothing (a refusal after the press now draws "No phone added"), the USB-bridged loop always shows its ready screen 3 s later, so "Expired" is read, and the WiFi loop does so only when a result was being held (otherwise it leaves the outcome up, as before). In WiFi mode every cable frame that may raise a card (`phone_unlock::cable_frame_claim` over `types::cable_frame_card`, pinned by a ui-preview test that scans relay.rs for any arm reaching the button through `ctx.buttons`, bare `ctx` or `crate::button::`) is refused "approval on screen" while a relay card or a result younger than 20 s is up, so a cable hold can never be read as a relay card's approval; the owner's recovery frames (`PATCH_NET_CONFIG`, `OTA_BEGIN`, `FACTORY_RESET`, and `SET_NET_CONFIG` only while its `op_mgmt` names the stored operator, `net_config::set_net_config_keeps_operator`; one that changes or drops the operator is an ordinary card, refused under a relay card) instead take the screen over, since anyone can keep a relay card up by publishing to the board. The takeover (`phone_unlock::take_screen_for_recovery` over relay.rs `RelayScreen`, host-tested: every relay card answered Expired, the press edge cleared, a held result left standing for `poll_usb` to draw again after the recovery card) runs inside the recovery arm straight before its card, after the handler's own checks (`net_config_store::check_set_net_config` / `check_patch_net_config`, `ota::check_ota_begin`: parse, signature, revision, slot), so a refused or garbage frame touches no relay card; a ui-preview scan pins that order. FACTORY_RESET checks nothing and takes the screen at once. The SET_NET_CONFIG card names an operator change in every mode (`net_config::set_net_config_title`: "Replace operator? / <8 hex>... +network", "New operator?" only where there was none, or "Remove operator?"), and `validate_local_net_config` refuses a non-empty `op_mgmt` that is not 64 hex digits (a stored one that does not decode still reads as no operator); bench driver `scripts/net-config.mjs --set-config` (pure half `scripts/lib/net-config.mjs`, node-tested). Any USB host can still take the screen with a signed OTA_BEGIN, a FACTORY_RESET, or a PATCH/SET_NET_CONFIG built from GET_NET_CONFIG's answer, within the "USB is physical" model (SECURITY-MODEL); every cable card (approval.rs) now arms only once the button has been seen up for 30 ms; the WiFi-down waits tick relay cards with no session so they expire on time, and `screen_busy` ignores a front card whose window has passed; a cable frame that held the loop 2 s or more also disarms the front relay card and clears the latched press, and the enrol card re-arms only with the button up. The enrol gate's dwell also ignores time under another screen: every panel flush bumps `oled::draw_generation`, and a card drawn over redraws itself at once and `EnrolGate::restart_page` restarts the page's dwell (cable and relay), so continuous overdraw only expires the card; the `show_npub` redraws and the WiFi-down waits' carousel are held off while a card is up. `session_step` no longer stamps `last_rx` for a frame drained from its buffer (it credits `silence_from` instead), so `last_rx` is always the last actual read. The hold is stepped at the top of every relay loop pass and from `service_button`'s WiFi-down waits, so an outage cannot keep it standing or deaf to a press. In the USB-bridged loop (main.rs `held_result`) nothing is refused: frames are served as ever and PHONE ADDED is drawn again after each, instead of the "SIGNER READY" screen that used to replace it at once; after any frame the button is ignored until it has been seen up (`button_settle_until`, at most 10 s), so another card's approving hold does not dismiss it. ROLLOUT: ship this firmware only together with the Cambium release that shows the five words and keeps labels to printable ASCII, and the Sapwood release that tells the owner to compare with the phone; older Cambium labels outside printable ASCII are refused. Capability `phone_enrol_relay_v1`; bench client `scripts/phone-unlock.mjs enrol|enrol-for --over-relay`.

Field-test feedback landed 2026-08-14 (see docs/plans/2026-08-14-field-test-feedback-triage.md): approval loop hardened (B button = explicit cancel on two-button boards with on-screen hints, debounce, terminal "request expired" card so a stale countdown can never wedge the screen, 45 s browser-driven windows), wake-on-press (a serial bridge pinning GPIO 0 after a web flash no longer makes the device look dead), paged idle carousel (identity / network / device pages on short press), multiple prioritised WiFi networks (`NetConfig.networks` fallback list, per-SSID password `keep`, join-loop rotation incl. the locked vault-unlock phase, which previously never associated the station), and a `demo-game` bin (`scripts/build-firmware.sh demo`) — a branded board-check jump-and-duck game for pre-flashing handed-out T-Displays, deliberately not the signer. Sapwood gained the network-list editor, an app-only quick USB update for factory-layout boards, an update banner, and post-flash DTR/RTS release.

Family-bunker Phase 1 landed 2026-08-14 (signet-plans design doc §11.2): the persona registry moved to packed NVS chunks (`pc{c}` + `pcnt`, codec + power-cut models host-tested in `common/src/persona_pack.rs`) with a journalled one-time boot migration from the `p{n}_*` keys; per-board caps (Heltec 8/32, T-Display 8/64); NVS entry stats in FIRMWARE_INFO and get_status for the Sapwood storage gauge; derive refuses cleanly ("identity storage full") with policy headroom reserved; and `heartwood_remove_persona` / `heartwood_rename_persona` NIP-46 extensions (journalled removal, registry-only). Checklist section 9 ran and CP1 signed off 2026-08-14. C4 escalation + C5 audit rail landed 2026-08-15 as v0.17.0 (checklist section 11; button-free half benched); CP2 joint gate closed 2026-08-15 (checklist section 10 records the ack, Path A findings tracked as #64–#66). `get_status.capabilities` advertises `client_policy_flags_v1` for the C3 compiler push and `pairing_identity_v1` for the D2 persona-addressed pairing mint (`params.identity` on `create_client_v2` / `nostrconnect_v2` / `client_uri`; hardware verify is checklist §11b item 11 — needs the bench operator install, one button press, see scripts/set-operator.mjs).

CP2's Path A findings are closed on our side: #65 (idle watchdog reboot on an unprovisioned board) and #67 (derive answering success while the registry write failed) landed 2026-08-16, as did #66 (the first-boot setup screen now accepts a staged `SET_NET_CONFIG` before the first identity, and NACKs everything else with a reason). #64 followed the same day: in WiFi-standalone mode an interactive ask no longer blocks the relay loop. `nip46_handler::dispatch` takes an `ApprovalDecision` and hands a `Deferred` caller the ask back instead of putting the card up itself; relay.rs holds it the way a C4 park is held, the button sampler thread measures the hold so a loop running at ~1 Hz can judge one, and same-client asks for the same identity collapse onto one card whose single hold answers the batch (caps and admission rule host-tested in `common/src/approval_queue.rs`). Replies are stamped via `common/src/reply_clock.rs` for when they are sent rather than when the ask arrived. The USB tier deliberately keeps the blocking loop — the host is waiting on the reply frame. None of it is bench-run: checklist section 12.

Bearer-note locker landed 2026-08-18 (all five phases device-side; design and
per-phase record in docs/plans/2026-08-18-note-locker-goal.md): heartwood
custodies LUD-25 (LNURLcash) bearer notes as a sidecar to signing — the
browser wallet (a dni/lnurl-wallet fork, branch heartwood-transport) does all
mint HTTP, the device generates replacement secrets and discloses only their
SHA-256 until the mint confirms, and every plaintext export needs the button.
Lifecycle model + wire protocol host-tested in common/src/{note_store,
note_cmd}.rs (power-cut torture pins persist-before-disclose); USB surface is
one frame pair (NOTE_CMD 0x70 / NOTE_RESP 0x71, lnurl-vault's JSON command
set verbatim, bench driver scripts/note-cmd.mjs); notes are sealed at rest
under a random note key wrapped by the same PIN/vault secret as the seeds
(common/src/note_seal.rs, nk blob in the hw_notes namespace, one extra PBKDF2
at unlock, notes::sync_sealed converges every torn state and never deletes
what it cannot read). The locker self-tidies: MAX_SPENT (4) caps spent records
at the spend transition, and every creation path (both mint calls, receive,
import and claim) makes room out of the oldest spent record first, so the
locker cannot fill with dead records and no one has to prune by hand (#96,
#111). Live notes are never evicted for any reason: a full locker of
CONFIRMED notes still refuses, and a request eviction cannot make room
for is refused before any spent record goes. A note whose blob is on
flash but this boot cannot read (a newer record format, a sealed blob
that will not open, a failed read) keeps its index place, its slot and
its id through every rewrite; get_info reports those as
`unreadable_count` (omitted when zero; locked or unlocked, note_count
plus it is what the cap counts), and turning at-rest off over USB
(empty SET_PIN / VAULT_SET) is refused before the card while any exist,
NACK `at-rest stays on while notes cannot be read`, because one may be
sealed under the key that would be forgotten. No delete path for them
exists yet. Relay path: heartwood_note_* NIP-46 extensions
(advertised note_locker_v1), gated methods pinned ButtonRequired ahead of the
generic extension gate so no slot policy can silence a disclosure, riding the
#64 deferred machinery. heartwood_note_rename joined that set (#96, checklist
section 18): it touches a LIVE note and no amount of pruning corrects a label
typed wrong, so a tier with no cable needs it; heartwood_note_delete
deliberately did not, because MAX_SPENT retires the record it would remove. Note SECRETS are deliberately NOT in backups and never
will be (restore onto two boards = double-spend), so a dead board's money is
still gone: the locker is a TILL, not a vault - collect promptly. What a
backup DOES carry since #86 is a non-spendable INVENTORY: an optional
top-level `note_inventory` array (common/src/backup.rs NoteInventoryEntry, at
most 16, built by build_note_inventory from NoteStore::commitments) holding,
per readable note, `id`, `commitment`, `state`, `amount_msat`, `host`,
`key_index`, `created_at`, `updated_at` and nothing else. `commitment` is the
public identifier the issuing mint already files the note under
(note_store::note_commitment_hex - sha256(k1) for a Part 1 note, the note's
own x-only pubkey for a Part 2 key note, since that is what the mint recovers
from a ck1; key_index non-null tells them apart). It is NOT called
`secret_hash`: for a key note it is not a hash of anything. A second optional
top-level `note_inventory_unreadable` (u32, omitted when zero) counts notes
the exporting board held but could not read - sealed at rest, a record this
boot could not read for another reason, or an unloadable index - because otherwise an export from a locked board is byte-identical to
one from an empty locker, which is the false completeness the feature exists
to remove; the export card shows it as `<u> UNREAD`. It restores NOTHING -
BACKUP_IMPORT shape-checks via inspect_imported_inventory, logs and drops, and
no code path from the import reaches the locker. The inventory is also
LENIENT on read (backup::NoteInventory is an untagged Entries-or-Unreadable
enum): a record of money already gone must never block the restore of
identities and slots, so any shape that does not parse becomes
`unreadable_field` and the masters/slots stay exactly as strict as they were.
Pre-#86 backups still import (serde default), and a new backup still imports
on pre-#86 firmware (no deny_unknown_fields, pinned by a test). Sapwood's
parser (src/lib/backup.ts) is the matching reader (SECURITY-MODEL.md); destructive commands (mark_spent/discard/rename/
delete) are button-gated like lnurl-vault gates them, with ONE runtime
exception (#129): an approved export_secret leaves a single-use, RAM-only
grant (note_cmd::SpendGrant, 120 s, same note, same client) so the mark_spent
that completes a collect costs no second hold. The method policy pin is
unchanged - heartwood_note_spent still answers always_requires_button(). Notes also travel as
NIP-59 gift wraps (common/src/note_wrap.rs, kind-2525 rumor = LUD-25 URL):
a 1059 to a master npub raises a RECEIVE card (relay.rs handle_note_wrap,
stored CONFIRMED with Peer::From, MAX_RECEIVED cap, never re-sent);
heartwood_note_send seals on-device via nip59::gift_wrap (Peer::To recorded
before the wrap leaves, so once only). Advertised note_wrap_v1. WiFi tier NACKs the USB
note frames (use the relay methods) and refuses at-rest changes while notes
are held. Nothing bench-run: checklist section 13.

The spend grant starts at the handover (#137, 2026-09-12, checklist section
20): #129 minted the grant inside the dispatch, where the secret is generated,
so a reply lost or held in transit left a live card-free write-off for a note
whose ck1 the caller never received, and mark_spent takes a note out of
exportable state for good. The export arm now only records what a DELIVERED
reply would earn (note_cmd::SpendGrant::earn, one pending slot, nothing can be
spent against it); the surface that publishes arms it (SpendGrant::arm), and
the 120 s window runs from there, so a reply held across a reconnect does not
spend most of its window in RAM. A dropped, refused, expired or too-large
reply arms nothing, and a held reply carries the note id so its delivery is
what grants. The cable arms after write_frame, which is the same instant it
always was. Failure direction: anything that forgets to arm costs a card,
never a silent write-off. Nothing bench-run.

An approved reply outlives its session (#82, 2026-09-12, checklist section 19):
a NIP-46 reply is addressed to a client pubkey, not to a socket, so a reconnect
between the owner's hold and the publish no longer throws the answer away. A
card's approved reply is sealed once and offered to every live session; if none
takes it, it waits in a RAM-only outbox (`common/src/held_reply.rs`: 4 entries,
4 KB, 60 s, two publication attempts, delivered once and only to the pubkey it
was sealed to, dropped if that client's slot has since gone) for the next
session. A card that resolves with no session at all now dispatches and holds
instead of being abandoned, EXCEPT for a dependant persona, whose C5 audit rail
needs a live socket (the card then shows "Offline / Nothing was done" in place
of the APPROVED its hold drew; checklist section 29 step 10h). Denials, expiries and `busy` refusals are never held. The
same hold catches a failed park completion; the guardian's `applied` value is
unchanged. Nothing bench-run.

A guardian verdict answers a note card too (#160, 2026-09-17, checklist section
24): on an `escalate` slot the approved park completed through the INTERACTIVE
handler, so a bearer-note method, pinned ButtonRequired whatever the slot
policy says, put its 30 s card up on a board nobody was standing at, blocked
the relay loop for the whole window and then refused. The verdict is an
approval of that one request (the park id IS the request event's id), so the
completion now dispatches `ButtonApproved` carrying what the notice showed, and
the handler's existing `Resume` check refuses fast if the request has since
changed identity or needs a different card. It widens nothing else: the
transient allow on its own still cannot silence a pinned method, so a second
note ask inside the verdict's window parks again rather than riding it, and a
pinned method on an escalate slot now parks even where the slot policy lifted
its tier instead of falling through to a card no one will press.

Two limits keep that narrow. A verdict answers the own card of the
bearer-note set only (`ApprovalDecision::VerdictApproved` refuses any other
card instead of pressing it by proxy), and the methods whose card only a press
can answer (`Nip46Method::device_press_only`: `heartwood_provision_rendezvous`,
which hands over a derived scalar, and `heartwood_pair_wallet`, which mints a
slot secret) are refused outright on an escalate slot rather than parked, so
the loop is never held for them either. And the approver has to see what they
release: the notice carries the device card itself (`card` and `detail` tags,
`nip59::ApprovalCard`, the same text `notes::relay_card` draws), and a request
whose preview cannot be built is not parked at all, it keeps its card. Pure
halves are `common::escalate::{route_request, park_completion,
park_verdict_matches}` and `nip46::Nip46Method::{pinned_physical,
device_press_only, verdict_may_answer_card}`, host-tested. Nothing bench-run.

A second configured relay (#92, 2026-09-11, checklist section 16): besides
the primary, the relay loop keeps one more configured relay live when the
second session slot is free and the heap can spare it (SECONDARY_MIN_* in
relay.rs), is promoted when the primary drops, gives its slot to a pinned
relay or a pairing, and is shed when the largest block falls below 32 KB.
net-config reports runtime.secondary_index. It also reports
runtime.wifi_index (0 = the primary `ssid`, n = `networks[n-1]`, null while
WiFi is down), the network the station actually joined, as does the relay's
operator-only `get_network_config` reply (top-level `wifi_index`, only that
runtime field); the WiFi info page and Sapwood's Connectivity panel name that
network rather than the primary (checklist section 31).

The relay loop proves delivery, not liveness (2026-10-08, checklist section
35, NOT YET BENCH-RUN). A T-Display on beta.25 went deaf on 2026-10-07 with a
live session: online, button working, health watchdog quiet, yet no `ping`
answered on any relay until a power cycle, because pongs and the EOSE each
re-REQ provokes keep `last_rx` fresh on a session whose EVENTs have stopped.
Each live session now publishes a probe its own subscription must deliver
back: kind 24133, authored by a per-boot RAM-only key (relay.rs `ProbeKey`,
zeroised on drop) and p-tagged to that same key, which `build_sub_req` adds
to the `#p` list of the live 24133 filter (`delivery_probe::nip46_p_values`,
so the connect, keepalive and persona re-subscribe REQs all carry it; the
locked-boot and catch-up REQs do not), with a `hwprobe` nonce tag. So it
proves the very filter that carries requests while addressing no served
identity: another signer of the same master (a Pi heartwoodd) never sees it.
Recognised in `process_event` (author and `p` both the probe key,
`delivery_probe::our_probe_nonce`) before the dedupe, the dispatch, the panel
wake and the reply clock. First 30 s after the subscription, then every
3 min; 20 s to come back; two misses in a row drop the session through the
ordinary reconnect path (primary rotates, secondary/pinned back off), logged
at warn with a crumb and `get_status.delivery_selfcheck` `{redials, streak,
last_reason}` (full reply only, so neither delegate shape widens; capability
`relay_delivery_selfcheck_v1`). Not while a card is open, an OTA runs or a
trial runs; a blocked loop (a cable card, a dial, a gap of over 5 s between
idle ticks) restarts the wait; a heap below `response_transportable` or no
wall clock defers the probe. An `OK false` turns the check off for that
session, a relay that has never delivered a probe this boot gets one redial
and is then left alone, and three self-check redials in a row with nothing
delivered in between (one at least on a relay that has delivered this boot)
take the health watchdog's controlled restart under a `relay watchdog:
selfcheck` crumb. All of it is `common/src/delivery_probe.rs`
(`SessionProbe`, `SelfCheckLedger`), host-tested; relay.rs
`delivery_selfcheck` is the glue.

Heap-fall diagnostics: the full `get_status` reply (device operator only, not
the low-heap fallback or either delegate shape) also carries `min_free_heap`,
the free-heap low-water mark since boot (`esp_get_minimum_free_heap_size`), and
`relay_connects`, how many relay sessions `connect_relay_raw` has returned
`Ok` for since boot (relay.rs `RELAY_CONNECTS`; primary, secondary, pinned,
publish-only and locked-boot dials all pass through it, so it includes sessions
opened before unlock; a dial that fails part-way is not counted). Both are
read-only and additive.

Stack diagnostics (2026-11-14, NOT YET BENCH-RUN): the same full reply
carries `stack_free`, each task's FreeRTOS stack high-water mark, the bytes it
has never used since it started (`uxTaskGetStackHighWaterMark`), keyed `main`
(33,280 B, the USB and relay loops), `btn_latch` (3,072 B, the button sampler,
which records its own task handle since std names every ESP-IDF thread
"pthread"), `sys_evt` (2,816 B, the event loop task running the WiFi event
subscription), and two C-only controls, `esp_timer` (4,096 B) and `tcpip`
(lwIP's `tiT`, 3,584 B); `null` for a task not running. The four ESP-IDF tasks
are 512 B larger than their sdkconfig values (`CONFIG_ESP_MAIN_TASK_STACK_SIZE`
32,768 and so on), because `esp_task.h` adds `TASK_EXTRA_STACK_SIZE` whenever
`CONFIG_NEWLIB_NANO_FORMAT` is off, as it is on every board here; the button
sampler's 3,072 is `button.rs`'s own `stack_size`, with nothing added. Keys and task names
are `common/src/task_stacks.rs` (host-tested, including that neither delegate
shape carries it), the read is relay.rs `stack_free`. Read-only and additive,
like the two above; used as the baseline for the thin LTO bench. A reset starts
the marks again, and get_status answers only in WiFi-standalone mode once
unlocked, so the marks cover what the WiFi relay loop runs, including the
cable frames it serves on the main task (Hard-mode requests, backup export and
import, an OTA that fails its hash check); a USB-bridged session, and anything
before the restart that ends a successful OTA, cannot be read this way. Its own
bench is one read: on any board in WiFi-standalone mode, unlocked, the
operator's `get_status` carries all five keys, each a number below that task's
stack size. A `null` there may be a task caught on FreeRTOS's pending-ready
list, which `xTaskGetHandle` does not search, so read `get_status` once more
before taking a `null` as a failure.

A relay that refuses this client is left alone (2026-10-08, checklist section
35 items 8-9, NOT YET BENCH-RUN). relay.damus.io was found answering `banned:
too many rate-limit violations` to the owner's home address on 2026-10-08;
the cause is not known, but the loop used to answer every refusal by
reconnecting (a `CLOSED` re-sent the connect-time REQ at once, catch-up
included), which is what a violation counter punishes. `relay_cooldown::classify`
reads the relay's own words (a `NOTICE`, a `CLOSED`, an `OK false`, or the
upgrade's status line): `banned` cools the host 60 min, `rate-limited:`, the
same in words, or an HTTP 429 cools it 15 min; `blocked:`, `restricted:` and
`auth-required:` are about an event or an author and are never classified
(an allowlisted relay's `OK false` still only makes the probe inert); a
subscription closed `auth-required:`/`restricted:` is the NIP-42 sign-in's
(below), which cools the host 10 min (`Refusal::AuthRefused`) only once a
sign-in failed or did not help. The
session drops with a `relay refused us` error (runtime class
`relay_refused`; Sapwood has no label for it yet). A cooling host is never the
secondary or a pinned dial, and the primary rotation passes it by; when every
configured relay is cooling, the primary dials the one ending soonest, at most
once a minute, because a board with no session takes the health watchdog's
restart, which would forget every cooldown. RAM only; pure half
`common/src/relay_cooldown.rs` (`RelayCooldowns::pick`), host-tested.
The keepalive got lighter the same day (checklist section 35 item 10): the
re-REQ goes out every 2 min, not 40 s (`RESUB_INTERVAL`), since the
self-check now catches a session that stops delivering, and its kind-0
profile filter is `"limit":0` (the connect-time REQ keeps `"limit":1`), so a
relay no longer replays the profile at every re-REQ. On a relay where the
self-check is inert, a silently dropped subscription now lasts up to 2 min.

Relay 1 is the home relay (2026-10-09, checklist section 35 item 11, NOT YET
BENCH-RUN). The rotation only ever moved on, so a board that left relay 1
stayed away: the soak T-Display left its relay 1 at 21:51 on
2026-10-08 and served relay.primal.net alone all night (its heap rarely
spares a second TLS session), while a client that knows only relay 1 (the
Archipelago link) could not reach it. `home_relay::HomeReturn` (pure,
host-tested) runs each loop pass before the dials: while no session is on
relay 1, 15 min after leaving it (then 30, 60, 120 min while attempts fail;
reset once home), it dials home beside the primary if a second session fits,
closes a secondary on another relay to make room if one is live, or, when
one session is all the board can hold, drops the primary and dials home, the
ordinary rotation carrying on if home fails. Never while a card is open, an
OTA, a network trial or a relay update round runs, a session is degraded, or
relay 1 is cooling after refusing us.

Relay sign-in, NIP-42 (2026-10-22, checklist section 38, benched 2026-10-22 on the T-Display against the gated strfry relay — sign-in confirmed through it; 2026-11-01 review then caught the answer framed as EVENT where the NIP says ["AUTH", event]: strfry tolerates both, a strict relay does not, so the frame is now AUTH; re-benched 2026-11-02 against a throwaway khatru bench relay, which verified each 22242 itself and served the board — one caveat recorded as #264: khatru keeps one authed identity per connection, and the probe signs last). A
relay may refuse every REQ until the connection signs in: it sends `["AUTH",
<challenge>]`, holds a REQ for a few seconds, then closes it `auth-required:`
(or `restricted:` when the keys signed in may not read it). The board now
answers on every subscribing session (primary, secondary, pinned, and the
locked phase's), never on a publish-only `publish_once` connection (phone
relay updates, old-relay lock announcements: nothing there may name the
signer), and never unasked. No button: it is signing in its own connection.
The event is `relay_auth::auth_event`'s fixed shape: kind 22242, tags exactly
`relay` (the session's own dialled URL, `s.url`, never anything the relay
sent) and `challenge`, empty content. Unlocked (relay.rs `answer_auth`): one
per unlocked master plus one for the per-boot probe key, stamped from
`session_wall_clock` (the probe's clock); the masters are what the relay's
allowlist admits, and the probe key costs one signature and completes the
24133 filter's `#p` on a relay applying only the authors/`#p` rule when the
board has no personas. Personas are deliberately never signed in: a
re-derivation and signature each per connect, and a shared challenge would
prove persona and master are held together. Locked (`locked_relay_auth`):
the one-time unlock key only, the `#p` of the `locked` REQ, from the Date
header clock. Challenges must be printable ASCII up to 256 bytes, are never
answered twice, at most two per connection. `relay_auth::RelayAuth` (pure,
host-tested, one per session) then decides: a subscription closed for sign-in
while the `OK`s are outstanding is re-sent when they arrive (any key
accepted), one closed after sign-in is re-sent at once, each at most once per
sign-in ("hw" goes out as the connect-time catch-up REQ again; a closed
`wrappage` just ends the catch-up pass; the locked phase re-sends `locked`);
a second refusal, every key refused or unanswered within 10 s with a
subscription closed for it, or `auth-required:` with no challenge within 5 s
backs off: the session drops as `relay refused us (sign-in refused)` and the
host cools 10 min (`relay_cooldown::Refusal::AuthRefused`; in the locked
phase, a phase-local `RelayCooldowns` drives its rotation). A sign-in refused
with nothing closed changes nothing; any other `CLOSED`, and `restricted:`
from a relay that never challenged, keep their old handling. The owner's
relay needs the masters on its allowlist before this helps.

LUD-25 Part 2 key notes (2026-09-11, checklist section 15, receive/scan/spend bench-run on real sats; the
derivation below is now legacy, see LUD-26 shares further down): a
lightning address owned by a master npub can be paid to keys the device
derives from that identity key (common/src/cash_key.rs: seed =
HMAC-SHA256(identity key, "LNURLcash/nostr-seed"), then LUD-25's
m/139'/d1..d4 and its purposed tweak, graded against lnurlcash-conformance
0.15.0's part2.json and nostr-seed.json in tests/fixtures on both curve
backends). The mint holds only the cx1 (heartwood_note_address, no hold); a
key-note wrap carries p/i/c and no secret, and is opened only if the key is
ours (note_wrap::open_note_rumor). A key note stores its key as the secret plus
KeyNote {index, pubkey} (a v3 blob, written only for key notes), exports a
ck1 (never the key), cannot be sent, and a scan claim (heartwood_note_claim,
optional `purpose`, default 2) derives the key itself.

Moved to LUD-25 `50d740a` / `6e865b1` on 2026-10-04 (moneyer 0.17 had
stranded a zap: the board ignored the wrap). Three changes: the tweak hashes
`ser32(purpose)` before the index (0 wallet, 1 change, 2 Lightning Address,
which is what a mint mints to and so what a wrap is on); the branch is
`m/139'/d1..d4` with the hashing key at `m/139'/0`, not lnurl-wallet's
`m/139'/1'/...`; and a ck1 is `Q || BIP-340` (aux_rand zero) over the BIP-341
key-path sighash of the canonical spend bound to the mint's domain
(cash_key::key_path_sighash), not a recoverable ECDSA signature. A mint
certificate's hrp now carries its amount (`cs210n1...`) and travels as `c`
(`sig` still read). A claim that names its key falls back to the superseded
`m/139'/1'` branch, because a mint keeps paying the cx1 a name was registered
with; nothing new is handed out there, so re-register a name
(`heartwood address keys`) to move it to the current branch. The ECDSA
`recovery`/`ecdsa` backend features are gone.

LUD-26 shares (2026-11-04, luds `lnurlcash` `92e430f`, checklist section 39,
NOT YET BENCH-RUN): moneyer 0.22.0 and lnurl-mint refuse the whole-branch
`cx1` and the index-0 proof above, so the device now hands out shares. From
the same seed, `S = m/139'/d1..d4` with `d1..d4` from HMAC(m/139'/0, domain),
the domain being the mint's hostname lowercased WITHOUT its port (the whole
branch hashed the host as stored, port included); share n is `S/0'/2/n'`,
exported as the 65-byte `cx1 = bech32m("cx", chainCode || P)` (113 chars);
note i of share n is `S/0'/2/n'/i`, plain BIP-32, no tweak; the ck1 is
unchanged (`cash_key::share_node`, `share_cx1_of`, `share_note_key`, graded
on both backends against lnurlcash-conformance 0.16.2's `part2.json`,
`nostr-seed.json` and `spec-vectors.json` `lud26`, fixtures
`common/tests/fixtures/lud26-*.json`). Account 0 only, and only its share
chain: `S/0'/0` and `S/0'/1` (a wallet's own notes) are never derived here.
Shares are 0 to 19 (`cash_key::SHARE_LIMIT`) everywhere, a lifetime budget
per mint rather than a count of names: moneyer and lnurl-mint burn every share
key they accept and keep it burnt after a move or unregister ("cx1 already
used"), so each register and each move spends one for good. The device records
none; hosts keep the count (notecase's `heartwoodShares`). A wrap names the
note index and not the share, so `open_key_note` and a `p`-naming claim try
every share the device can hand out, then both legacy branches on the purposed
and the pre-purpose tweak (`cash_key::claim_note_key`), where the names
registered before LUD-26 are still paid. Stored notes need no migration: a key note's secret IS
its key, and nothing re-derives it to spend. Wire (one capability,
`note_address_v2`, for all three methods, replacing `note_address_proof_v1`;
a second string measured once at about 850 B of image, the capability list
being a json! array):
`heartwood_note_address` takes exactly one of `{host, share}`, answering
`{ok, host, share, cx1, pubkey}` with the share's 65-byte cx1, or `{host,
branch: "legacy"|"superseded"}`, answering `{ok, host, branch, cx1, pubkey}`
with that whole branch's 64-byte cx1 (hashed on the host as stored), which a
host needs as `on_file` to move or clear a name still registered to it and to
scan it for payments whose wrap never arrived; neither (an old host) is
`bad_request`. No card either way: both are watch-only, and go only to paired
clients, as before; `heartwood_note_claim` takes an
optional `share` (tried first; required when there is no `p`) and answers
`share` or `branch` (`legacy`/`superseded`) for where the key was.
`heartwood_note_address_proof {host, name, action, ...}`: `register` takes
`cx1` and `share` (signed by that share's own key `p` over
`LNURLcash:register:<domain>:<name>:<cx1>`); `update` takes `cx1` and `share`
(the new share) plus `on_file`, the `cx1` on file (`on_file_share` optional;
a 64-byte one is a legacy branch), and answers `sig` by the key on file over
`LNURLcash:update:<domain>:<name>:<new cx1>` AND `newsig` by the new share
over the register message, on ONE hold; `unregister` takes `on_file` only.
A legacy branch signs with its branch key, x(P) of its 64-byte cx1 (what dni's
reference reads; moneyer takes it or the old index-0 key). A field the action
does not take, a whole-branch `cx1` to register, a bound `cx1` that is not the
named share, an update onto the share on file, and any key not this
identity's are refused by `note_cmd::address_proof_ask` before the card,
relay precheck and dispatcher alike. Reply: `{ok, share?, cx1?, sig, pubkey,
newsig?, newpubkey?}`, no echo of the request; the message is bound to the
portless domain and the cx1 is the device's lowercase spelling. Release
image cost of the change, CI's V4 gate at `24ad6f6`: +5,760 B, leaving 2,352 B
spare (2,094,800 of 2,097,152; main had 8,112 B spare at `d4a59df`). The card is ADDRESS PROOF over
`<name>@<domain>` and `register, share 3`, `move: old keys > share 3` or
`unregister, share 3` (at most 25 chars, pinned by a test). Line one always
shows the WHOLE domain; past 25 chars the name is cut to its head and tail
around `..` (`note_cmd::card_address`), and a domain that leaves room for
fewer than three of the name's characters is refused before the card rather
than shown in part. A host whose portless domain is empty (`:8443`) or starts
or ends with a dot is refused by `cash_key::valid_mint_host` in
`cash_address` and `address_proof_ask` alike. A `:` in a mint host brings a
decimal port, 1 to 65535, no leading zero, and nothing else
(`cash_store::valid_host`): `moneyer.dev:x`, `::443`, `:0`, `:0443` and
`:65536` are refused at `provision_cash_node`, at `cash_address` for a share,
and at a claim, a wrap or a proof whose key is a share. A share ignores the
port, so nothing is lost. A legacy branch hashes the host as stored and was
handed out under the old rule (any run of `:`, digits and letters), so
`cash_address` for a branch, and a claim, wrap or proof whose key is on one,
keep that rule (`valid_stored_mint_host`), as does the registry's decode.
A registry entry stored under the old rule still loads, draws, lists and
forgets, but cannot be provisioned again in place (nor after a torn blob):
forget it and provision the host spelt correctly. Re-claiming a share note
already stored at such a spelling gets `bad_request`; a claim at the correct
spelling reaches the same note and returns `created: false`.
Every gating rule below is unchanged.

Address proofs (2026-10-05, checklist section 34; its message and key are
superseded by LUD-26 above, its gating is not): since
`50d740a` a mint changes or clears a name's cx1 only with `"sig"`, a BIP-340
signature by the key on file, so a name on the
superseded branch can be moved only with that branch's agreement.
`heartwood_note_address_proof` (wire command `cash_address_proof`) signs it
only with keys of the served identity at `host` (compared as decoded bytes;
any other cx1 is refused), aux_rand zero, and never answers a key.
Everything that could refuse is checked by the one pure `note_cmd::address_proof_ask` before
the card, on the relay precheck and in the dispatcher alike; the card
(`note_cmd::address_proof_card`) is ADDRESS PROOF over `<name>@<domain>`.
Pinned ButtonRequired like the other
note mutations, and device-press-only (`Nip46Method::device_press_only`, as a
wallet pairing is): a proof never expires and decides where a name pays, so no
guardian verdict may answer it and an escalate slot is refused outright. It
never shares a card (`approval_queue::never_shares_card`), and nor, since the
same change, does `heartwood_note_trust`, which used to batch so one hold
trusted every sender behind the first npub shown; scoped to the served key (`method_uses_served_key`), and an
ask never shares a card (`approval_queue::never_shares_card`): a batch card
speaks in notes and sats and could not name a second proof. The cable has no
identity, so `cash_address_proof` there refuses before the card, as
`cash_address` does; on the USB-bridged NIP-46 path the card is the generic
extension card, as for every note method.

Crash detail beside the breadcrumb (2026-11-13, checklist section 40; item
1 run on a T-Display, no crash yet to record). A T-Display on beta.34 reset with `last_reset` `panic` and
the crumb "relay mgmt list_clients", and nothing else to go on: every board
builds with its console off, so the panic message went nowhere. Two RTC
noinit records now sit beside the crumb (`firmware/src/crash_crumb.rs`,
rules in `common/src/crash_record.rs`, host-tested). A Rust panic hook keeps
the panic's `file:line`, the path after its last `src/`, at most 40 bytes,
never the message: FIRMWARE_INFO answers any USB host while locked, and a
formatted message can carry request data. ESP-IDF's failed-allocation
callback (`heap_caps_register_failed_alloc_callback`; in IRAM, RTC writes
only) keeps the last failed allocation's size and caps, and a count. Both are
stamped with the crumb window, which every `set` and `clear` bumps, and only
final-window records count, since TLS and WiFi survive failed allocations. A
Rust out-of-memory never reaches the panic hook on stable std (it prints and
aborts, which resets as a panic), so a failed allocation with no panic, on a
panic reset, is the out-of-memory signature; after a watchdog or brownout it
is only a fact about the window. A stack overflow, CPU exception, C abort or
watchdog fires neither and reads `unrecorded`. Reported after a crash reset as
`crash_detail` `{cause: rust-panic|alloc-failed|unrecorded, panic_site,
alloc_failed_bytes, alloc_failed_caps, alloc_failures}` beside
`crashed_during`: in FIRMWARE_INFO, and in the device operator's
`get_status`, full and low-heap, never a delegate's.

`list_clients` in one buffer (2026-11-13, checklist section 40; items 6-7
run on a T-Display, 10 minutes at Sapwood's pace, no reset). The relay reply was a `serde_json` tree per slot, copied into a
second tree by each `json!` wrap and serialised with two trees alive:
`common/tests/list_clients_memory.rs` measures about 60 KB of heap for the
5 KB reply of five ordinary apps (host, 64-bit). `mgmt::encode_list_clients_reply`
(behind common's new `std` feature, which the firmware enables for
serde_json's writer) counts the reply, reserves one buffer fallibly
(`try_reserve_exact`; a failure returns the usual "device low on memory;
state unchanged, retry shortly") at the size NIP-44 needs for it
(`nip44::owned_capacity`, so `encrypt_owned` pads and frames it in place),
then writes it without regrowing: about 6.4 KB at peak for that reply, and
14.5 KB through encryption against the old 60 KB. The bytes are the same as
before (host-tested against `client_summary`). The USB slot list (frame
0x42) built the same trees and now goes through the same serialiser
(`mgmt::encode_usb_slot_list`, sized for its frame and framed in place by
`write_owned_frame`), so the firmware no longer links `client_summary` at
all. Both passes of the encoder write through serde_json's `Vec<u8>` writer,
the one the rest of the firmware already uses (counting runs each slot
through a scratch buffer, so it briefly holds up to about twice the largest
slot's JSON), and `crash_detail` is hand-written JSON rather than serde, to
keep the Heltec images inside their 2 MB slot (main left the V4 about 2 KB
spare). A reply NIP-44 cannot carry (over 65,535 bytes; 16
maximum-size slots come to about 105 KB) is refused after the count as
"client list too large for one reply", not "retry shortly". `relay.rs`
handles the method before `dispatch_mgmt`, as it does phone enrolment, and
the transport guard still runs on the finished reply. That heap exhaustion
caused the T-Display reset is unconfirmed, since the board recorded nothing
beyond the crumb. Paging the list would change the wire format Sapwood reads;
it has not been done.

The low-memory reply no longer denies a change (2026-11-13). When a
management reply does not fit the heap, the guard in `relay.rs` used to
answer "device low on memory; state unchanged, retry shortly" whatever the
method had done, though a mutation that succeeded is already on the board
with its one-time challenge spent. `mgmt::low_memory_reply` (host-tested)
now answers "device low on memory; the change was applied but its reply
could not be sent, read the state before retrying" for a mutating method
that returned a result, and the old text for a read, a refusal or a failure.
Both keep the "device low on memory" prefix Sapwood matches.

Site links made with a hold (2026-11-14, checklist section 43, NOT YET
BENCH-RUN; design: signet-plans "Site links made by the Heartwood, with a
hold"). A phone paired with full access can ask the board for a site's
`bunker://` sign-in link with no operator key: `heartwood_link_create
{identity, label, policy: {allowed_methods, allowed_kinds, auto_approve}}`
answers `create_client_v2`'s fields (less `note`) after a 2 s hold, and
`heartwood_link_status` / `heartwood_link_revoke` take `{identity, slot_index,
expected_secret_fingerprint}` or, for a link this phone made inside the last
minute, `{identity, label}`. Relay only: `relay.rs` answers them in
`handle_nip46_event` before any tier, policy or escalate routing
(`firmware/src/relay/site_link.rs`), and `nip46_handler::dispatch` refuses
them on the USB-bridged path. In the WiFi loop a cable copy (heartwoodd
bridging the same request) is NACKed before dispatch
(`site_link::cable_nacks`), so nothing is published ahead of the relay
card. All rules are pure and
host-tested in `common/src/site_link.rs`, in the design's order, every one
before the card: an owner pairing with no family flag asking
(`owner_pairing::is_owner_pairing`), an identity served by an unlocked master,
the asking key already signing as it there, no family flag on that slot, no
Rule D real identity, the policy within what that slot does silently
(`within_phone`, the policy evaluator itself), an idempotent same-label
retry answered with no card (before room, so a lost reply is answered even
when its link took the last slot), room in the table and NVS, a 60 s cooldown
after any close of the phone's LINK card without a hold (a decline, its window
or the 90 s queue TTL running out, a second ask; not the first card in a
minute an authority change overtook, counted as `refuse_stale` marks it,
`LinkLedger::overtaken`), and one LINK card at a time (a second ask refuses both and cools
both phones; the waiting card closes as "Link blocked / 2nd request").
`site_link::gate`, `before_card`, `check` (card or hold) and `card_step` (a
copy of the waiting card's own request ignored first, then the gate, then
refuse both) hold that order; `against_waiting` (stale cards refused first,
and not counted as a second ask), `refuse_both` and `refuse_stale` work on the
queue through the `WaitingCard` trait; a refused card carries a typed
`LinkRefusal`, which draws its words (`LinkClose::blocked`); `ask_weight` its queue weight (params plus 256 B); list sizes
are capped while parsing (four methods, 64 kinds). The firmware glue only
reads tables and the queue; `take_closed_card` cools before
`resolve_button_card` does anything else. The card (`oled::show_link_request`, the extension card's rows via
`show_header_body_small`; ui-preview checks every panel and orientation) shows
`LINK ?<site>?` (the site from the phone's label, unchecked, tail kept),
`AS <identity>` with ` M<n>` for another master, the device's own scope line
(led by `DECRYPT` whenever the link may decrypt, at most 24 characters), and `FROM <phone's slot label>` in the hint row, with no button tags. It rides
the #64 queue (`AskCard::SiteLink`) and `resolve_button_card`'s own reply
loop. An authority change on any master's slots (a new key, a revoke, a
policy change; a label rename, for one, is not) moves the approval
epoch, and a LINK card it overtook is refused `approval_changed` while it
waits (`site_link::refuse_stale`, drawn "Link blocked / Slots changed", no
cooldown the first time in a minute); the hold checks the epoch again, re-runs the gate against the
tables as they are then, and only then writes the strict slot.
For 60 s after the hold the first key to bind that slot also gets the identity
grant (the bind hook in `nip46_handler`, `LinkLedger::take_on_bind`, same
credential only). The ledger and cooldowns are a RAM-only static: no slot
field, marker or codec change, nothing in PERSISTENT-STATE. Advertised by name
in `heartwood_capabilities`' methods list. Replies differ from the design's
draft strings in two places: a decline answers every card's `user denied`, and
the wider refusal is the plain text with no ceiling named. IMAGE COST, M4
release builds against `52fc099` (the M4's absolute sizes run about 30 KB
above CI's for the same source, so only the deltas carry over): heltec-v4
+20,080 B, heltec-v3 +20,880 B, T-Display +19,536 B (of 3,145,728) before the
merge of main; the third review round added V4 +112 B and V3 +160 B on top
of that merge. The Heltec images do NOT fit on this branch alone: read the
branch's CI sizes, and make room, before this merges.

Pairing tables are compact records on flash (2026-12-04, phase A of the
compact pairing record, checklist section 48, NOT YET BENCH-RUN). Each
identity's `connslots_N` was one JSON blob of about 885 bytes per typical
pairing, so the growth gate refused the owner's T-Display a seventh pairing;
it is now `common/src/pairing_record.rs`'s binary record in the same key,
about 141 bytes per typical pairing (816 bytes for that board's six), which
the gate lets fill to the 16-per-identity cap. Layout: a magic byte (0xB5,
never JSON's first byte), version 1, count, the slots, CRC-32. A slot is its
index, the eight booleans in one byte, a presence byte, a LEB128-prefixed
label, the raw secret, a 32-bit mask over the frozen `METHODS_V1` name table
(permanent format, pinned by a test; any other name is stored as a string,
and an order list only when the stored order is not the table's), LEB128
kinds, the bound identity, then the grant snapshot in its binary form
(`GrantSnapshot::encode_binary_into`, the bytes its hex form always carried),
whose member list is the slot's only copy of its client keys; the current key
and `authorized_pubkeys` are indices into it. The decoder is strict and
canonical (one encoding per table: it streams a re-encoding against the bytes
it read, allocating nothing, and refuses any difference), runs
`validate_slot_table`, and names the rule that refused a table
(`pairing_record::DecodeError`, which the tests pin rule by rule). Only
snapshot-bearing slots are representable; since the client-grants migration
every slot that reaches a save has one, and a valid table that cannot be a
record (no snapshot, or a key listed twice) is still saved as JSON. No record
is written while the pre-migration `master_N_conn` credential is on flash
(`encode_for_storage`'s `record_allowed`): beside a present table the save
removes it first, beside none it keeps it and writes JSON, and backup
recovery writes `[]` rather than the empty record while it stays, and
writes it in place only (`replace_blob_in_place`, #316): an erase-first write
with the credential still on flash would leave a cut with no table beside it,
and the next boot would rebuild its auto-approving default pairing. With no
room beside the old table recovery returns false, the table is untouched and
the restore refuses and rolls back. Saves
encode straight from the slots: the output buffer is the encoder's only
allocation, sized by a counting pass and reserved fallibly
(`try_reserve_exact`); `validate_slot_table`'s working lists, the decoded
slots and the save's read-back buffer are ordinary infallible allocations.
The empty table is the 7-byte empty record. Every reader of the key takes either codec
(`pairing_record::decode_stored`), and `slot_table_unsaved` compares in the
stored codec. Boot migration (`PolicyEngine::migrate_table_format`): a JSON
table whose slots needed no repair is rewritten as a record in place only,
never erased first, after `clear_legacy_connection`, once the record decodes
back to the RAM table, and compared byte for byte on read-back (length
first, a buffer the record's size, no second decode); any failure serves the
JSON and retries next boot, never quarantines (a write that fails part-way
blocks the key for the boot, and a record that does not read back is replaced
by the JSON again; if that write also fails, the next boot reads whichever
table is on flash, and a record that is truly damaged quarantines, as any
unreadable table does). A table the client-grants migration or ambiguity removal
changed is still persisted through the save path and quarantines on failure,
as before. Downgrade, from 0.18.0-beta.13 (`ce6bf30`) on: older firmware
reads a record, the 7-byte empty one included (which it would have read as
`[]`, no pairings), as an unreadable table and quarantines that identity
without resurrecting `master_N_conn`; the pairings return on re-upgrade, and
a backup (JSON, unchanged) restores on either. Up to beta.12 there is no
quarantine: a record reads as an absent table, so the identity serves no
pairings and its next pairing overwrites the record, losing the old ones;
since no record is ever written beside `master_N_conn`, it rebuilds no
default pairing either, so no authority is gained. OTA has no version floor,
so nothing stops such a downgrade.
Host-tested in `common/src/pairing_record_host_tests.rs` and
`firmware_policy_host_tests.rs` (migration faults, a power cut at every write,
both older loaders copied by hand, no record beside the credential, sizes and
capacity). The in-RAM `ConnectSlot`,
the cap, `list_clients` and the growth gate are unchanged (phase B is the
in-RAM struct). Image cost, M4 release builds against `fd790af`: T-Display
+12,032 B (2,298,576 to 2,310,608 of 3,145,728), heltec-v4 +9,584 B
(2,077,936 to 2,087,520 on the M4, whose absolute sizes differ from CI's for
the same source). Main's V4 had about 2 KB spare on CI, so the Heltec images
very likely no longer fit their 2,097,152-byte slot: read the branch's CI
sizes, and make room, before this merges. heltec-v3 was not built.

Pairings hold less RAM (2026-12-04, phase B, NOT YET BENCH-RUN). A
`ConnectSlot`'s `allowed_methods` is a `MethodSet` (`common/src/method_set.rs`:
a mask over the record's METHODS_V1 table, a packed order word, and a boxed
part only for other names, repeats, or an order of more than sixteen, so a
typical list holds no heap), and its secret, current key and authorised keys are
`[u8; 32]`, `Option<[u8; 32]>` and `Vec<[u8; 32]>`, turned back into
lowercase hex at every wire and file (`HexKey`, `key_hex`;
`hex::parse_key_hex` accepts exactly what `validate_slot` accepted). Every
serialised form is byte-identical to phase A (golden corpus
`common/tests/fixtures/pairing-golden-v1.json`, Soft's
`heartwoodd/tests/fixtures/soft-golden-v1.json`) except one: binding a
non-canonical key on a never-migrated legacy slot is now refused instead of
stored. The legacy JSON reader now refuses a secret or client key that is
not lowercase 64-hex, which `validate_slot` used to refuse only after it:
firmware boot quarantines that identity either way. A firmware backup import
carrying a malformed secret used to pass the import checks, reach the RESTORE
card and fail only at the write after the hold; it is now refused before any
card as `Malformed` (code 1), and only a malformed client key was
`InvalidSlot` (code 4) before. Soft's backup import used to copy slots in
unchecked; it now refuses such a file whole before anything is written, and
at unlock a keyfile slot holding such a secret or key is dropped, with a
warning naming the master and slot index, while the master and its other
slots load (any client key it shared with another slot is removed from that
slot too, so the drop only removes authority; it reaches the keyfile at the
next save; `heartwoodd/src/backend/soft_store.rs`
`read_connection_slots`). Heap per typical app in a table of
sixteen, host 64-bit (`common/tests/pairing_heap.rs`, which pins it):
836 B and 14.1 blocks before, 448 B and 4.1 blocks after;
`size_of::<ConnectSlot>()` 320 to 336 B (180 to 224 B on wasm32, nearest
to the ESP32's layout). T-Display image +11,568 B against phase A
(2,310,432 to 2,322,000, M4 release builds). heltec-v4 measured 2,097,216 B
on the M4, over its 2,097,152-byte slot: this widens the overflow #317
already caused, while Heltec releases are paused. The cap of 16 is
unchanged.

Cap of 32 pairings per identity, and paged slot lists (2026-12-04, phase C,
NOT YET BENCH-RUN; checklist section 49; wire contract and Sapwood's list in
docs/2026-12-04-pairing-cap-32-and-paged-lists.md). `MAX_CONNECT_SLOTS`, the
JSON codec's `MAX_SLOT_INDEX` and the record's `MAX_SLOTS` are one constant,
32; the record stays version 1, so a table of at most 16 slots at indices
below 16 is the bytes beta.42 writes. The growth gate is unchanged: through
the real engine on the modelled T-Display (344 entries for pairing tables),
one identity reaches 32 and three hold 50 between them (17/17/16) before
`storage_full`; beside 32 on one identity a persona and a phone still fit,
a cached picture does not (`what_the_real_gate_admits_at_the_cap_of_32`,
`on_the_migrated_board_pairings_fill_to_the_cap`). Heap at 32 typical
pairings, host 64-bit (`common/tests/pairing_heap.rs`): 14,365 B held (448 B
a pairing); the save reserves the 4,356-byte record, `validate_slot_table`
peaks at 192 B, `migrate_client_grants` at about 5.4 KB (a candidate per
slot, even on a migrated table). `list_clients` takes an opt-in
`params.from` (a slot index, 0 to 31; anything else, `null` included, is
`invalid params.from: expected a slot index from 0 to 31`) and answers one
page, `{"clients":[...],"next":N|null}`, slots in index order from `from`,
filled to 8 KB of reply (`mgmt::LIST_CLIENTS_PAGE_BUDGET`), one slot at
least; without `from` it answers exactly as before. The USB slot list takes
`[master, from]` for the same page as a JSON object (older firmware reads
only the master byte and answers its bare array, so a host tells them apart
by shape); heartwoodd's Hard-mode `list_slots` walks it. Advertised as
`list_clients_paged_v1`. Measured (`common/tests/list_clients_memory.rs`): 32
typical pairings whole are 32,940 B, peaking at 95.7 KB through NIP-44; paged,
5 pages, the worst 7,270 B at 19.3 KB; the largest slot the caps allow
(64-byte label) is a 6,609-byte page at 16.9 KB. New and renamed slot
labels are capped at 64 bytes (`policy::MAX_SLOT_LABEL_LEN`, at a character
boundary): refused `label too long: at most 64 bytes` where the owner or
operator typed it (`create_client`/`_v2`, `update_client`, USB 0x40/0x44
before the card, Soft mode as HTTP 422), cut where an app named itself
(`nostrconnect`, `connect` metadata; `policy::truncate_slot_label`), and cut
again by the engine's create and rename as a backstop. A stored label of any
length still loads, lists, exports and imports, and nothing rewrites it, so
one of tens of KB still pages alone, and one over NIP-44's limit still stops
the walk there. FIRMWARE_INFO and the device operator's full `get_status`
carry `max_client_slots` (32; `mgmt::MAX_CLIENT_SLOTS_KEY`), in neither
delegate shape; a host reads it, else the capability, else 16. The
device-wide session table holds 64 (`MAX_SESSIONS`, was 32). A session holds
only the persona its client switched in and a recency stamp (the unwired
60-a-minute rate counter and its fields are gone): 56 B on the ESP32
(measured from a T-Display build), 3,584 B full, one vector that grows by
`try_reserve` (`room_for_session`; a stranger decides when, with a
throwaway key per connect), and evicts into the capacity it holds when the
grow fails. A full table evicts the least recently used session with no
persona switched in (`session_to_evict`), and one with a persona only when
every session has one: an evicted switched session's app is served as the
master on its next request until it switches again, as after a reboot.
heartwoodd passes a NACK's reason through (`BackendError::Refused`, HTTP
422) instead of 500 `ESP32 sent NACK`, except the owner saying no: `denied`
(provision, derive, network config) is 403 and a declined backup export 409,
as a declined slot update and import always were. Downgrade: every release up to beta.43 holds 16. Those
that read the record quarantine an identity whose table holds more than 16
slots or any index of 16 or more (record or JSON alike; pinned against a
hand copy of the old rule,
`the_cap_16_firmware_quarantines_a_table_past_sixteen_and_the_pairings_return_on_upgrade`),
as does beta.13 onwards before the record; beta.12 and older read it as no
table and overwrite it at the next pairing. A quarantined table returns on
re-upgrade unless a backup is restored on the old firmware first: that runs
`recover_pairings_for_backup_restore`, which empties it after the hold, and
the pairings past 16 are gone. Revoking down to 16 is not enough while a
pairing holds index 16 or more. Such firmware answers a backup with any
pairing at index 16 or more as code 1 (`Malformed`): every exported slot is
extended (`g4`), whose reader refuses the index while parsing (read from the
old code; the test pins the shape and the rule, not the old parser).
heartwoodd before this refuses a Soft keyfile with an extended slot at index
16 or more, failing the whole unlock. A backup export is still one
32,768-byte frame for every identity, now with 64 bytes spare for
heartwoodd's `created_at` (`backup::EXPORT_IMPORT_MARGIN`): 32 typical
pairings on one identity fit, about 36 over three (30 persona-bound family
apps). The board sizes it before the card by counting a borrowing,
secret-redacted `backup::ExportView` (`export_len`: the view with no tables,
then one slot at a time in a scratch buffer, through the same `Vec<u8>`
writer, since a counting writer of its own cost about 6 KB of image), never
by building it, and refuses `backup too large for one frame` before any
hold: 5.6 KB peak at the family target (17/17/16, 53,002 B) against 130 KB
with a 64 KB block for building it whole (`common/tests/backup_export_memory.rs`,
the family fixture of the backup-chunks design). The count adds each slot's
label and method names at their escaped length (`policy::slot_json_floor`;
a control byte is six bytes as `\u00XX`) before writing the slot, and stops
with a lower bound once the frame is passed, so an uncapped stored label is
never copied for it (40,000 bytes, or 20,000 control bytes: under 5 KB
peak). The `list_clients` and USB slot list counters stop on the same floor,
answering `too large` with "at least <n> bytes". A fitting export is written once into one
buffer reserved fallibly at its counted length plus the frame
(`backup::encode_export`) and framed in place, NACK `low memory` if there is
no block; a chunked backup is not built. A pairing request that may change
slot authority clones its identity's whole table first
(`snapshot_slot_state`, infallible; only when
`request_may_mutate_slot_state` says so, and every management mutation):
14,365 B in 129 blocks at 32 typical pairings on the host, the largest the
table vector (10,752 B, 336 B a slot), a known peak; a bounded alternative
would need an error path at a dozen call sites. Image: T-Display
+5,232 B against `origin/main` `4805b5b` (2,321,744 to 2,326,976 of
3,145,728, M4 release builds of the merged tree); Heltec not built (paused).

Next: bench the note locker (checklist section 13) and the remaining hardware verification of the encrypted-at-rest flows (USB auto-unlock and Hard-mode signing passed on real hardware 2026-08-13; see docs/HARDWARE-TEST-CHECKLIST.md section 7), the 2026-08-14 fixes and features (checklist section 8, not yet bench-run), and the Soft-mode approval path (fixed 2026-08-08: approvals were re-queued and the signed envelope dropped). Task watchdog landed 2026-08-08 (60 s, panic → crash crumb, fed by every blocking loop). JTAG disable is deliberately excluded — it requires eFuse burning, which permanently locks the chip (see docs/memory/feedback_no_efuse.md); physical security is the model. Sapwood tier badge/unlock/approvals/backup UI is in the sapwood repo.

## Build & flash

Five crates — build each from its own directory:

```bash
# common's tests assume the `cash` feature: note_store's test call sites pass
# new_secret's cfg-gated `cash` argument unconditionally, so without it the test
# target does not compile (35 arity errors). Use the two invocations CI uses:
cargo test --manifest-path common/Cargo.toml --no-default-features --features mnemonic-gen,cash
cargo test --manifest-path common/Cargo.toml --features nip44,nip46,nip04,ota-sign,seed-encrypt,cash
# Each line is a subshell, so it can be run from the repository root in sequence.
(cd ui-preview && cargo test)              # screen geometry + the show_error clipping guard
(cd provision && cargo build)              # host CLI tool
(cd sign-test && cargo build)              # signing test harness
(cd heartwoodd && cargo build)             # Pi-side daemon (Soft or Hard mode)
(cd ota && cargo build)                    # Pi-side serial OTA tool
(cd firmware && cargo build)               # ESP32 firmware (needs ESP toolchain)
(cd firmware && espflash flash target/xtensa-esp32s3-espidf/debug/heartwood-esp32)
```

Requires the ESP Rust toolchain for firmware: `espup install`, then `source ~/export-esp.sh`.

## Conventions

- British English in all prose and comments
- No secrets in logs, serial output, or display — npub only
- Zeroize all private key material after use
- Git commits: `type: description` (feat:, fix:, docs:, refactor:, test:, chore:)
- No `Co-Authored-By` lines in commits
- Private docs (plans, session memory) live in gitignored directories

## Frozen protocol

The nsec-tree derivation MUST match heartwood-core byte-for-byte. The test vector in `common/src/derive.rs` asserts this. The mnemonic derivation path (`m/44'/1237'/727'/0'/0'`) is tested in `provision/src/main.rs`. If derivation logic changes, update both repos.

## GPIO pin assignments (Heltec V3 and V4)

Common to both boards:

| Function | GPIO | Verified |
|----------|------|----------|
| OLED SDA | 17 | Yes -- Heltec factory test, Meshtastic |
| OLED SCL | 18 | Yes -- Heltec factory test, Meshtastic |
| OLED RST | 21 | Yes -- must stay HIGH after init or display blanks |
| Vext (OLED power) | 36 | Yes -- active LOW, must be set before I2C init |
| White LED | 35 | Yes -- active HIGH |
| PRG button | 0 | Active LOW, internal pull-up |
| LoRa NSS | 8 | Not yet used |
| LoRa RST | 12 | Not yet used |
| LoRa DIO1 | 14 | Not yet used |

Board-specific (host transport):

| Board | Mechanism | GPIO |
|-------|-----------|------|
| V4 | Native USB-Serial-JTAG | 19 (D-), 20 (D+) |
| V3 | UART0 via CP2102 bridge | 43 (TX), 44 (RX) |

V4-only (not present on V3):

| Function | GPIO | Verified |
|----------|------|----------|
| GNSS TX | 34 | Not yet used |
| GNSS RX | 33 | Not yet used |

**PSRAM uses GPIO 26-32 on the V4 (S3R2).** V3 (S3FN8) has no PSRAM. Never drive those pins on V4.

## Known issues

### k256 LoadStoreAlignment on Xtensa (RESOLVED)

k256's field arithmetic does unaligned memory accesses that hang on Xtensa LX7.
No amount of thread/alignment tricks fixes it reliably — `SigningKey::from_bytes()`
hangs deterministically, with one-off successes depending on exact binary layout.

**Resolution:** Firmware now uses the `secp256k1` crate (C FFI wrapping Bitcoin
Core's libsecp256k1) which is alignment-safe on all architectures. The `common`
crate has a feature flag: `k256-backend` (default, for host tools/tests) and
`secp256k1-backend` (for firmware). Both backends produce identical outputs —
verified by the frozen test vector in `common/src/derive.rs`.

### Toolchain and dependency pins (2026-10-28)

- CI and release.yml run on `ubuntu-24.04`, not `ubuntu-latest`: 26.04 has no
  `libxml2.so.2`, which the ESP toolchain's esp-clang 16.0.1 links against,
  so every firmware build failed with `Could not install esp-idf`.
- k256 is 0.14.0 (exact pin) with a crypto-bigint floor of 0.7.6 for
  RUSTSEC-2026-0387, so the effective Rust floor is 1.87. `vmls-core` is pinned
  by rev in common/ and firmware/ to `1c0adece` (6 Nov), a commit on vmls-core
  main 13 commits after its v0.1.2 tag. vmls-core is a mirror published from
  vennel (`scripts/publish-vmls-core.mjs`). deny.toml allows it only as a git
  source (`[sources] allow-git`) and carries no advisory exception for it.
- esp8266-firmware's pinned esp toolchain reports `1.87.0-nightly`, which Cargo
  ranks below crypto-bigint's 1.87, so its CI build passes
  `--ignore-rust-version`, and builds `--locked` on sha2 0.11.0 (0.11.1 needs
  Rust 1.88's `slice_as_chunks`). esp 1.95 drops the build-std feature the
  lx106 build needs, so the toolchain stays put.
- Heavy builds and full test suites run on the M4 (workspace CLAUDE.md). Host
  crates there need `--target aarch64-apple-darwin`. For firmware there, leave
  `firmware/.embuild/espressif/tools/esp-clang/*/esp-clang/lib/libclang.*` in
  place: on 2026-12-04 the M4's esp toolchain was arm64 and a fresh build
  failed with it moved aside. Move it aside only if esp-idf-sys reports an
  architecture clash with the cargo it runs under (an x86_64 esp toolchain
  did). rsync keeps old mtimes: touch the sources after a branch switch or
  cargo reuses stale binaries.

## Dependencies

All crypto crates are no_std-compatible but we use the ESP-IDF std framework:

| Crate | Why |
|-------|-----|
| secp256k1 | libsecp256k1 C FFI — BIP-340 Schnorr (firmware) |
| k256 | secp256k1 pure Rust — BIP-340 Schnorr (host tools/tests) |
| hmac + sha2 | HMAC-SHA256 child key derivation |
| zeroize | Deterministic secret cleanup |
| bech32 | npub encoding |
| bip39 + bip32 | Mnemonic derivation (provision CLI only) |
| `common::crc32` (in-crate) | Serial protocol and record checksums: standard CRC-32 from a 64-byte table, in place of crc32fast's 16 KiB one |
| esp-idf-svc + esp-idf-hal | ESP-IDF std framework (I2C, GPIO, NVS, logging) |
| ssd1306 + embedded-graphics | OLED driver and text rendering |
