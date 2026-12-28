# Heartwood ESP32

Hardware signing device for Nostr on a Heltec WiFi LoRa 32 (ESP32-S3). Both the V3 (CP2102 UART bridge) and V4 (native USB-Serial-JTAG) boards are supported from the same codebase via the `heltec-v3` / `heltec-v4` cargo features. See `firmware/src/serial.rs` for the transport abstraction. The operating mode is selected at runtime from the NVS network config (`NetConfig.mode`), not a build flag:

- **USB-bridged mode** (default) — USB-attached to a Pi, holds master secrets, all radios disabled; the Pi handles networking.
- **WiFi-standalone mode** (opt-in) — the ESP32 joins WiFi and talks to Nostr relays directly, running the full NIP-46 signing loop on-chip with no Pi. Enabled only when provisioned with an SSID + relay list; the USB cable stays fully live in parallel. See `firmware/src/relay.rs`. NIP-46 `switch_relays` answers that relay list, in order, to a client with a slot on the addressed identity, and `null` to anyone else, on a network-trial boot and on the USB paths (`nip46::switch_relays_result`; checklist section 47). It cannot carry a client across a change that drops every relay the client knows, so add a new relay before removing an old one.
- **Portable mode** (roadmap, not built) — battery-powered, holds a child key, BLE for phone signing.

## Security model

- **Physical approval required:** OLED shows the request, button press to sign. No silent signing. Applies in every mode, including WiFi-standalone. The one exception is the board's own NIP-42 relay sign-in (kind 22242, fixed shape, its own dialled URL, only when the relay challenges; see `Current state` below, `docs/implementation-history.md`, and `docs/SECURITY-MODEL.md`), which signs in its own connection rather than signing anything for anyone.
- **USB-bridged mode (high-assurance default):** all radios disabled, USB serial only. Pi compromise is survivable — keys live on the ESP32, and in device-decrypts mode the Pi only ever sees ciphertext.
- **WiFi-standalone mode (opt-in convenience tier):** WiFi *is* enabled and the device reaches relays directly — a deliberately larger attack surface, accepted in exchange for dropping the Pi. Keys still never leave the chip, NIP-44 is still decrypted on-device, and every signature is still button-gated, except the board's own NIP-42 sign-in to a relay that asks (kind 22242, fixed shape). Relay-side device management (kind 24134) is authenticated to a provisioned operator pubkey and replay-protected. Don't enable this tier where the USB high-assurance model is required.
- **Portable mode** (roadmap, not built) — would enable only BLE (short range) and hold a child key, never the master.
- **JTAG remains enabled** — disabling it requires eFuse burning, which permanently locks the chip and is deliberately rejected (see `docs/memory/feedback_no_efuse.md`); physical security is the protection model, including against debug-port key extraction.

## Feature flags & mode selection

Operating mode (USB-bridged vs WiFi-standalone) is selected **at runtime** from `NetConfig.mode` in NVS (`common/src/net_config.rs`: `"usb"` default, `"wifi"` opt-in) — it is **not** a cargo feature. Cargo features select the board (`heltec-v3` / `heltec-v4` / `tdisplay` / `c6`) and the crypto backend (`k256-backend` for host tools/tests, `secp256k1-backend` for firmware; see Known issues below). The future `portable` (BLE) tier is not built.

## Current state

Phase 5 (flash-once production) complete (2026-04-03), alongside `heartwoodd` Soft/Hard daemon support and multi-board firmware targets. Multi-master NVS storage holds up to 8 masters (bunker / tree-mnemonic / tree-nsec), with on-device NIP-44 transport encryption so the Pi is zero-trust in Hard mode and only sees ciphertext (including `sign_event` responses). Connection slot policies persist in NVS on ESP32 and in the Argon2id keyfile on Pi, covering the 16-method NIP-46 set (`heartwood_capabilities` advertises the served set per signer), connect secret validation, serial OTA with SHA-256 verification and automatic rollback, and button-confirmed factory reset. Firmware uses libsecp256k1 (C FFI) for all signing.

Heartwood Soft mode: `heartwoodd` runs standalone on a Pi with no ESP32. Keys encrypted at rest with Argon2id + XChaCha20-Poly1305, unlocked via Sapwood. Policy-based auto-approve with Sapwood approval queue for out-of-policy requests. Same management API, same Sapwood UI, same NIP-46 signing -- just software-backed instead of hardware-backed.

Encrypted backup/restore of connection slots and policies via Sapwood -- MANUAL export/import only (Sapwood takes no snapshot: `runExport` is a button in Backup.svelte, and nothing in it captures slots on change; a board wiped without a prior manual export loses every pairing, since `create_client` always mints a fresh secret on-device and no raw NVS dump can restore a slot), Argon2id + XChaCha20-Poly1305 encrypted backup file, physical button confirmation on export and restore. `heartwoodd` keeps its own backup, in both Hard and Soft modes, and makes one after every slot change (`trigger_auto_snapshot`), but only once a passphrase is set with `PUT /api/backup/passphrase`: there is no default (`heartwood`, which versions before 8 August 2026 stored by themselves, counts as none), Sapwood sets it for a board under Device > Backup, and the board asks for a hold each time. Sapwood does not offer it for a Soft signer: its pairings are in `keystore.json` with its keys, and an import only goes back onto keys it still holds, so a copy of that file is the backup.

Active crates (`10` active crates, each standalone; no workspace root): `common/`, `firmware/`, `esp8266-firmware/`, `heartwoodd/`, `provision/`, `sign-test/`, `ota/`, `ota-sign/`, `ui-preview/`, and `sprite-gen/` (plus the historical `esp8266-spike/` prototype).

- **Multi-master & policy**: Up to 8 masters (bunker / tree-mnemonic / tree-nsec), per-client exact v2 policies in compact binary `connslots_N` records (up to 32 pairings per identity with paged `list_clients`, `list_clients_paged_v1`), per-identity operator delegation (`per_identity_operator_v1`), site links (`relay/site_link.rs`), and C4 escalation / C5 audit rail.
- **Relay transport (`firmware/src/relay.rs`)**: Modularised into `relay/ws.rs` (TLS / RFC 6455 streaming), `relay/auth.rs` (NIP-42 `AUTH` + `delivery_probe` self-check), `relay/locked.rs` (locked-boot vault & phone unlock announcements + relay-update rounds), `relay/mgmt.rs` (kind-24134 management dispatch), and `relay/site_link.rs`. For NIP-42 `AUTH` (`#264`), `answer_auth` signs the per-boot probe key first and masters in reverse order so the primary master authenticates last.
- **At-rest & hygiene**: Opt-in PIN or vault-key sealing (`HWDK` data key, `common/src/data_key.rs`), USB & relay phone unlock (`phone_unlock_v1`, `phone_enrol_relay_v1`), bearer-note locker & gift wraps (`note_locker_v1`, `note_wrap_v1`, `note_address_v2`), streamed backup export/import with persona registry (`backup_stream_v1`, `backup_personas_v1`), and **NVS scrub (`nvs_scrub_v1`, `firmware/src/nvs_scrub.rs`)** which zeroes erased NVS entries at boot, after revokes, identity removal, backup import, and at-rest changes (with `CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE=n` so PHY never writes NVS concurrently).

For the full Aug–Dec 2026 chronological implementation log and bench notes, see [`docs/implementation-history.md`](docs/implementation-history.md).

## Build & flash

Independent crates (no workspace root; build each from its own directory or via `--manifest-path`):

```bash
# common's tests require the `cash` feature: note_store test call sites pass
# new_secret's cfg-gated `cash` argument unconditionally. Run the two CI passes:
cargo +stable test --manifest-path common/Cargo.toml --no-default-features --features mnemonic-gen,cash
cargo +stable test --manifest-path common/Cargo.toml --features nip44,nip46,nip04,ota-sign,device-identity,seed-encrypt,cash,compact-hashes,std
# Host crates:
cargo +stable test --manifest-path heartwoodd/Cargo.toml
cargo +stable test --manifest-path provision/Cargo.toml
cargo +stable test --manifest-path ui-preview/Cargo.toml
cargo +stable test --manifest-path ota-sign/Cargo.toml
cargo +stable test --manifest-path ota/Cargo.toml
(cd sign-test && cargo +stable build)
# Firmware (needs ESP toolchain sourced via `source ~/export-esp.sh`):
./scripts/build-firmware.sh v4 --release
./scripts/build-firmware.sh tdisplay --release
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
