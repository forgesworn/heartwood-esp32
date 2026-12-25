# Contributing

## Prerequisites

- Rust stable (for host crates: `common`, `heartwoodd`, `provision`, `sign-test`, `ota`, `ota-sign`, `ui-preview`, `sprite-gen`)
- ESP Rust toolchain (for `firmware` only):
  ```bash
  cargo install espup ldproxy espflash
  espup install
  source ~/export-esp.sh
  ```
- Heltec WiFi LoRa 32 V3/V4, LilyGO/TENSTAR T-Display, or Waveshare ESP32-C6-LCD-1.47 board (for firmware development)

## Setup

```bash
git clone git@github.com:forgesworn/heartwood-esp32.git
cd heartwood-esp32
```

Each crate is independent; build from its own directory.

## Development

| Crate | Build | Test |
|-------|-------|------|
| `common` | `cargo +stable build --manifest-path common/Cargo.toml --features nip44,nip46,nip04,ota-sign,device-identity,seed-encrypt,cash,compact-hashes,std` | See Pass 1 and Pass 2 below (`cash` is required) |
| `heartwoodd` | `cargo +stable build --manifest-path heartwoodd/Cargo.toml` | `cargo +stable test --manifest-path heartwoodd/Cargo.toml` |
| `provision` | `cargo +stable build --manifest-path provision/Cargo.toml` | `cargo +stable test --manifest-path provision/Cargo.toml` |
| `ui-preview` | `cargo +stable build --manifest-path ui-preview/Cargo.toml` | `cargo +stable test --manifest-path ui-preview/Cargo.toml` |
| `ota-sign` | `cargo +stable build --manifest-path ota-sign/Cargo.toml` | `cargo +stable test --manifest-path ota-sign/Cargo.toml` |
| `ota` | `cargo +stable build --manifest-path ota/Cargo.toml` | `cargo +stable test --manifest-path ota/Cargo.toml` |
| `sign-test` | `cargo +stable build --manifest-path sign-test/Cargo.toml` | manual: requires flashed device |
| `firmware` | `./scripts/build-firmware.sh v4 --release` | manual: flash and inspect display |

**CI runs** the host test suites (`common` across k256 and secp256k1 passes, `heartwoodd`, `provision`, `ui-preview`, `ota-sign`, `ota`), JS/Python script tests, `cargo-deny` across active crates, and release firmware builds. Hardware behaviour is verified manually against `docs/HARDWARE-TEST-CHECKLIST.md`.

### Running common tests

```bash
cd common
# Pass 1: secp256k1 backend (firmware curve) + mnemonic-gen + cash
cargo +stable test --no-default-features --features mnemonic-gen,cash
# Pass 2: k256 backend + data-plane crypto, policy, backup, std
cargo +stable test --features nip44,nip46,nip04,ota-sign,device-identity,seed-encrypt,cash,compact-hashes,std
```

The frozen test vector in `common/src/derive.rs` MUST pass. Do not change expected values; the derivation output must match `heartwood-core` byte-for-byte.

### Flashing for manual testing

The firmware requires a board feature flag (`heltec-v4`, `heltec-v3`, `tdisplay`, or `c6`) plus a matching sdkconfig fragment. Use the wrapper script so both stay in sync and it writes `firmware/target/heartwood-<board>.elf`:

```bash
./scripts/build-firmware.sh v4 --release        # Heltec V4 (default)
./scripts/build-firmware.sh v3 --release        # Heltec V3
./scripts/build-firmware.sh tdisplay --release  # LilyGO/TENSTAR T-Display (classic ESP32)
./scripts/build-firmware.sh c6 --release        # Waveshare ESP32-C6 (RISC-V)
./scripts/build-firmware.sh demo --release      # T-Display board-check game (not the signer)
espflash flash firmware/target/heartwood-v4.elf
```

Or the manual form if you need to pass additional cargo arguments:

```bash
cd firmware
# V4 (default feature)
cargo build --release
# V3 (must override ESP_IDF_SDKCONFIG_DEFAULTS and disable defaults)
ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.heltec-v3" \
    cargo build --release --no-default-features --features heltec-v3
espflash flash target/xtensa-esp32s3-espidf/release/heartwood-esp32
```

After flash, use `sign-test` to exercise the signing flow:

```bash
cd sign-test
cargo run -- --port /dev/cu.usbserial-*
```

## Making Changes

1. Branch: `git checkout -b type/short-description`
2. Make changes. Ensure `common`, affected host crates, and `ui-preview` pass.
3. For firmware changes: build with `./scripts/build-firmware.sh <board> --release` and check hardware output and button behaviour when changing UI or hardware paths.
4. Commit using conventional commits:
   - `feat:` new feature
   - `fix:` bug fix
   - `docs:` documentation only
   - `refactor:` no behaviour change
   - `test:` test additions or fixes
   - `chore:` build or tooling changes
5. Open a pull request against `main`.

## Code Conventions

- British English in all prose and comments
- No secrets in log output, serial frames, or OLED display: npub only, never nsec
- Zeroize all private key material after use (use the `zeroize` crate)
- Firmware: use `secp256k1-backend` feature; host tools use `k256-backend` (default)
- Do not use the `k256` crate in firmware; it causes alignment faults on Xtensa LX7 (see `CLAUDE.md` Known issues)

## Frozen Protocol

The nsec-tree derivation context string and the mnemonic derivation path (`m/44'/1237'/727'/0'/0'`) are frozen. Any change must be coordinated with `heartwood-core` and both test vectors updated simultaneously.

## Project Structure

```
common/             Shared crypto, derivation, NIP-44/04, NIP-46 types, frame protocol, policy types
firmware/           ESP32 firmware for Heltec V3/V4, T-Display, and Waveshare C6
heartwoodd/         Pi/host daemon: Hard mode (bridges USB device) and Soft mode (software signer)
provision/          Host CLI: push mnemonic or nsec to a freshly flashed device
sign-test/          End-to-end test harness: send NIP-46 requests over serial
ota/                Pi-side serial OTA tool: push firmware updates with SHA-256 verification
ota-sign/           Release-key tool: ed25519 keygen, sign, and verify for firmware images
ui-preview/         Host renderer and layout/clipping guard for device screens
esp8266-firmware/   Bare-metal USB-tethered signer for the ESP8266
docs/specs/         Design specifications (HSM, provisioning, signing oracle)
docs/plans/         Implementation plans and hardening roadmap
```
