# Heartwood owner-controlled signer prototype

The prototype runs a USB-only signer as a local Rust model. The owner enrols a
public firmware trust key at provisioning. From boot, the device accepts a
short Nostr note, shows exactly what it will sign, and waits for a fresh button
press. An offline Heartwood backup recovers the identity on a second device
with its own firmware trust key.

```mermaid
flowchart LR
    Host[USB host] -->|Request or update| Parse
    subgraph Device[Signer]
        Boot[Verify the selected firmware] --> Approval[Approval gate]
        Parse[Validate and freeze the request] --> Approval
        Approval -->|Frozen digest| Display[Trusted display]
        Display -->|Digest currently visible| Approval
        Button[Dedicated button] --> Approval
        Approval -->|Approve the frozen digest once| Sign[Sign using the local identity]
    end
    Sign -->|Signed Nostr event| Host
```

The model accepts NIP-46 `sign_event` payloads for kind 1 notes with no tags
and up to 80 printable ASCII characters. It presents the complete event,
including the signing identity and creation time. This gives the first
display design a bounded review flow. The virtual cable can submit a request
or signed firmware image. Display completion, button samples and recovery
word entry are device-local inputs. Reading the frozen prompt leaves the
gate disarmed. The renderer must confirm that the matching digest is visible
before a button release and fresh press can approve it. Losing that visible
digest clears the arming state. The model uses synthetic keys and runs without
a relay or an account.

The firmware signature covers the target, version and image bytes. After
the owner approves the displayed version and digest, the device writes the
alternate slot. Readback must match the approved digest before the selector
advances. A reset before that commit leaves the previous image selected. The
model assumes protected storage for the selector and an atomic commit of its
slot, version and digest. A damaged selected image fails verification and
leaves the signer locked.

## Run the virtual device

From the Heartwood worktree root, run the full suite. Add
`owner_journey -- --nocapture` after `--target-dir common/target` to see the
four milestones in order.

```sh
cargo +stable test --locked --manifest-path owner-signer/Cargo.toml --target-dir common/target
```

The signer tests cover boot verification, event signature verification,
request replacement, missing or mismatched display confirmation, a button
held before the prompt, cancellation and reset, display limits, firmware
signature and rollback checks, interrupted updates, readback mismatch and
recovery to the same `npub`.

## Verify the approval circuit

From this directory, use Yosys 0.71. The recorded run used PyPI's
`yowasp-yosys==0.71.0.0.post1285` with `yowasp-yosys` in place of `yosys`.

```sh
yosys -Q -s rtl/verify.ys
yosys -Q -p 'read_verilog -sv rtl/approval_gate.sv; synth_ice40 -top approval_gate -noabc; stat'
```

Yosys proved the clocked approval assertions by induction and verified a
concrete sequence from reset to approval. The assertions cover clearing
pending state, freezing the digest, checking the visible digest and
requiring a button release after the display is valid. The iCE40 mapping
used 178 four-input LUTs and 258 flip-flops for the gate.

The circuit expects a trusted parser and renderer, a synchronous verified
boot signal, and a synchronised, debounced button. The firmware must freeze
the complete request in protected memory and sign only the digest released
by the gate. The renderer reports the digest of the card it has fully drawn
and clears its valid signal when the display changes.

## FPGA boot and recovery without eFuses

A separate supervisor starts from immutable boot code and owns the FPGA's
reset and configuration pins. The owner provisions the public firmware
verification key into private nonvolatile memory after checking its SHA-256
fingerprint against an offline copy. The private signing key for bitstream
updates stays offline. An enrolled device keeps its boot key for its lifetime.
The USB host and FPGA can access neither the supervisor's key store nor its
boot journal. This follows the separation of firmware protection, detection
and recovery in NIST's platform firmware guidelines.
[NIST SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final)

```mermaid
flowchart LR
    Host[Host supplies signed images] --> Boot[Independent boot supervisor]
    Local[Local enrolment and recovery controls] --> Boot
    Boot <-->|Read and write images| Flash[Untrusted configuration flash A and B]
    Boot <-->|Private bus| Storage[Owner public key and boot journal]
    Boot -->|Reset and verified configuration| FPGA[FPGA approval circuit]
    FPGA -->|Configuration done| Boot
    Boot -->|Signer enable| Signer[Signer and private identity storage]
    FPGA -->|Approved request digest| Signer
```

**Normal boot.** The supervisor selects the exact committed version and digest.
It reads the bitstream into private RAM and verifies the owner's Ed25519
signature over the target, version and image bytes, using Heartwood's existing
image signing code. The prototype profile accepts up to 256 KiB. The supervisor
loads that same verified copy through the FPGA's SPI peripheral interface.
Signing opens after a complete transfer and a fresh CDONE transition with
power-good asserted. Signer enable defaults low at reset. Hardware must latch
power loss from the start of the transfer and any subsequent loss of CDONE
once configuration is complete. A latched loss clears signer enable until
another verified boot. The identity stays with the signer, which accepts an
approved digest for its own frozen request. For an iCE40 implementation, the
configuration bus belongs to the supervisor and the profile uses volatile
configuration with Cold Boot and Warm Boot disabled.
[Lattice iCE40 programming and configuration guide](https://www.latticesemi.com/api/document/download?id=46502)

**Commit and rollback.** Private nonvolatile memory holds two 73-byte records,
one per configuration slot. Each stores a marker, a version, the image digest
and a checksum bound to the owner key and slot. Boot uses the highest committed
version. The supervisor invalidates the inactive record's marker, reads it
back, writes and verifies the body, then commits with one final marker write.
An interrupted draft leaves the current record selected. A corrupt committed
record locks the signer and cannot reopen enrolment. If a committed bitstream
disappears or is damaged, boot stays locked with the same version floor.

**Owner recovery.** The local recovery control opens the supervisor's own
repair interface with the signer disabled, even with a blank FPGA. A package
at the current floor repairs the active slot only when its digest matches the
journal. A newer owner-signed package goes to the other slot. The supervisor
checks the exact bytes read back and loads a trial configuration while signing
is disabled. Only a successful trial can advance the record. A regular verified
boot is required afterwards. If the owner loses the update key, a saved signed
copy can still repair the same release. A replacement device can enrol a new
boot key and recover the Nostr identity from its separate Heartwood backup.

The Rust model in `src/fpga_boot.rs` exercises the supervisor against replaceable
flash, a simulated FPGA port and a byte-addressed boot journal. Run the
supervisor tests from the Heartwood worktree root.

```sh
cargo +stable test --locked --manifest-path owner-signer/Cargo.toml \
  --target-dir common/target fpga_boot -- --nocapture
```

All 18 tests in the full owner-signer suite passed on macOS, including eight
for the FPGA supervisor. The boot model rejects changed images, wrong keys,
wrong targets and stale configuration signals. Local signed repair restores a
damaged slot at the committed version or advances it after a successful trial
of a newer image. Across 75 simulated power-cut boundaries when reusing a journal
bank, version 2 remained selected until version 3 committed. Each of the 584
possible single-bit errors in the latest record locked the signer despite a
valid older record. The supervisor test path uses zero eFuses.

The hardware design assumes an immutable or independently write-protected
first boot stage, a private memory bus, and a marker write that leaves the old
or new byte through a power cut. A custom chip can put that first stage in mask
ROM. A bench board must demonstrate those properties and rule out alternate
boot, configuration and debug paths with the signer connected. If signing or
display code is programmable, its boot path also needs verification anchored
in trusted code. The model covers hostile USB and configuration flash. It
trusts that the owner controls the offline key and that the supervisor, its
protected memory and the interlock hardware remain intact. SPI timing, initial
enrolment under power loss and electrical fault tolerance need physical
validation.

### External signing interlock

`rtl/signer_interlock.sv` models the hardware between the boot supervisor and
the signer. The first latch records a fresh boot attempt and clears if a
monitored rail falls or the supervisor closes the attempt window. The second
latch accepts the supervisor's verified pulse in normal mode with CDONE high.
It clears if CDONE falls, the attempt clears or the supervisor leaves normal
mode. Restoring power or CDONE leaves signing locked. The supervisor opens the
window before starting an attempt and pulses verified only after loading the
verified bitstream and seeing a fresh CDONE transition.

From `owner-signer/`, run `yosys -Q -s rtl/verify-interlock.ys`. Yosys 0.71
proved the latch assertions by induction and checked two concrete sequences.
A healthy load reaches signer enable. A rail drop during a load leaves signer
enable low even after the rail and CDONE recover and a late verified pulse
arrives.

For the first bench run, monitor the FPGA's 3.3 V rail and signer enable with
a two-channel scope. Use a dummy load for signer enable and power the interlock
independently of the FPGA. Pull the supervisor's control lines low during reset
and check for back-power through the configuration I/O during the cut.
A breadboard implementation uses one SN74HC74N, two SN74HC08N ICs in DIP
packages and a voltage supervisor. The interlock must keep signer enable low
until a fresh verified boot after each cut. Measure brownout response and reset
timing on the bench.

The Olimex iCE40HX1K-EVB Rev B exposes the configuration signals on PGM1. Its
onboard SPI flash shares those lines and must be isolated before the supervisor
can own configuration. A Pico can serve as the bench loader. The first-stage
write protection, exclusive configuration path and debug isolation remain to
be demonstrated on hardware.
[Olimex Rev B schematic](https://github.com/OLIMEX/iCE40HX1K-EVB/blob/master/iCE40HX1K-EVB_Rev_B.pdf)

## ESP32-S3 secure boot

ESP32-S3 is the first microcontroller candidate because Heartwood already
targets it and Espressif's emulator supports Secure Boot v2. [Espressif's QEMU guide](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-guides/tools/qemu.html)

A minimal C application built with ESP-IDF v5.3.2 and ran in Espressif QEMU
`esp_develop_9.2.2_20250817`. On its first boot, the trusted fixture enrolled
the digest of a freshly generated RSA-3072 test key in emulated eFuses. The
subsequent runs started from identical copies of that enrolled state.

| Case | Observed result |
| --- | --- |
| First boot with factory-default virtual eFuses | Enrolled the test key and reached the application with Secure Boot v2 enabled |
| Cold boot with the enrolled key | ROM verified the bootloader and the bootloader verified the application |
| Application signed with a second key | ROM accepted the bootloader, which rejected the application signature |
| Bootloader signed with a second key | ROM rejected the bootloader before it started |

The 4 MiB fixture placed the partition table at `0xc000` to accommodate the
40 KiB signed bootloader. The 196 KiB signed app ran from the factory slot.
Those measurements describe the secure-boot fixture.

## ESP32-S3 update and repair fixture

`esp32s3-update/` uses ESP-IDF's OTA APIs and Secure Boot v2 on a virtual
board with 4 MiB of flash. Each 1,769,472-byte slot holds one signed fixture
application of about 260 KiB. The harness stages images in a test partition.
The trial app confirms only after checking a synthetic marker in persistent
storage. [ESP-IDF update and rollback behaviour](https://docs.espressif.com/projects/esp-idf/en/v5.3.2/esp32s3/api-reference/system/ota.html#anti-rollback)

- QEMU stops after the inactive slot is erased, after 4 KiB is written, and
  after signature verification but before selection. The old app must boot
  in every case. A separate check simulates an incomplete selection record
  by clearing its CRC to erased flash bytes.
- An unconfirmed trial must fall back to the previous slot. A confirmed
  trial raises the minimum security version from 1 to 2. The update API and
  the bootloader must both refuse version 1 after confirmation.
- After damage to the accepted slot, Espressif's esp-emu runs the ROM UART
  downloader in Secure Download Mode against the saved flash image and
  emulated eFuse registers. It transfers two repair images in turn. QEMU
  cold-boots the board after each transfer. Secure boot must reject the
  image signed by a different key and boot the owner-signed copy of
  version 2 with the NVS data and eFuses intact. [Espressif emulator CLI](https://github.com/espressif/esp-emulator/blob/v1.3.0/docs/guides/CLI.md)

Export the ESP-IDF v5.3.2 environment and run from `owner-signer/` with
Espressif QEMU `esp_develop_9.2.2_20250817` and esp-emu v1.3.0.
The test uses OpenSSL to generate signing keys and esptool v4.13.0 for
the ROM transfer. QEMU records its serial output in a file for checkpoint
detection.

```sh
python esp32s3-update/verify.py \
  --qemu /path/to/qemu-system-xtensa \
  --esp-emu /path/to/esp-emu
```

The macOS run on 29 November 2026 passed all 12 plaintext checks. After serial repair,
the recovered board booted security version 2 with byte-for-byte identical
NVS data and eFuses.

## Encrypted update and repair

Run the same fixture with Release-mode flash encryption and NVS encryption.

```sh
python esp32s3-update/verify.py --encrypted \
  --qemu /path/to/qemu-system-xtensa \
  --esp-emu /path/to/esp-emu
```

The macOS run passed all six checks. The owner enrolled a separate AES-XTS
flash key. The ciphertext written on first boot and during an update matched
the output of Espressif's host tool for the enrolled key and slot address.
The device rejected a version below the confirmed security floor when the
selected slot was damaged. It also rejected a repair encrypted with another
device's key and a correctly encrypted repair signed by another owner.
The owner-signed repair restored version 2 through ROM Secure Download Mode
and preserved the encrypted NVS data, its key partition and the eFuses.

The pinned QEMU build stalled during trial confirmation. The next
cold boot read the persisted VALID record and established security floor 2.
The harness requires this result before proceeding with the repair.

Offline repair in Release mode needs the board's retained flash key as well
as an owner-signed image at or above the board's security floor. The host
encrypts the signed image for the destination slot's exact address. Keep a
separate flash key for each board. The Heartwood identity backup is used to
restore the signing identity on a second board with its own firmware and
flash keys. [Espressif's host encryption procedure](https://docs.espressif.com/projects/esp-idf/en/v5.3.2/esp32s3/security/flash-encryption.html#manually-encrypting-files)

The fixture creates disposable test keys and removes the temporary builds
and virtual board state on exit.

### Prepare a repair image offline

For the full signer's two-slot layout, retain the owner's signed app, the
32-byte Secure Boot key digest and the board's 32-byte XTS-AES key. Record the
SHA-256 fingerprint of that flash key at enrolment and record the security
floor each time the board confirms a new security version. Espressif's
`espsecure digest_sbv2_public_key` produces the enrolment digest from the
owner's public key. [Espressif's host-based security workflows](https://docs.espressif.com/projects/esp-idf/en/v5.3/esp32s3/security/host-based-security-workflows.html)

Use the enrolled values for the board you are repairing. Run with the same
Espressif Python environment as the fixture.

```sh
python esp32s3-update/prepare_repair.py \
  --slot ota_1 --signed-app signed-heartwood.bin \
  --boot-digest owner-boot.digest --flash-key board-xts.key \
  --flash-key-sha256 "$BOARD_FLASH_KEY_SHA256" \
  --security-floor "$BOARD_SECURITY_FLOOR" --output ota_1-repair.bin
```

The tool verifies the actual RSA signature against the enrolled digest and
checks the app's security version and flash-key fingerprint. It emits one
encrypted app for the selected slot and prints that slot's address and
the output's SHA-256. The signing private key stays in the owner's signing
environment. ROM transfer and boot verification follow on the target device.

The offline checks rejected a wrong owner, a damaged RSA signature with a
valid block CRC, another board's flash key, an old security version and
images that were truncated or too large. The two slot addresses produced
different ciphertext. Each decrypted to the same signed app at its own
address. A retry preserved an existing output.

## Full Heartwood images

The existing Heltec V3 firmware has a USB-to-UART bridge mode and includes
Wi-Fi support. I used it to measure the complete firmware footprint while
keeping the owner-approval work in the Rust model and RTL. With Secure Boot
padding and signature, the standard V3 image measured 2,101,248 bytes. Two
copies already exceed the entire capacity of a 4 MiB device.

The Release-encrypted candidate with diagnostic UART measured 2,166,784 bytes
including its signature. The 8 MiB layout leaves 978,944 bytes free in each
3 MiB slot. The signed bootloader, partition table, encrypted configuration,
NVS and its key partition are outside the slots.

| Slot | Flash address | Result |
| --- | --- | --- |
| `ota_0` | `0x20000` | Secure Boot verified the full image and reached the application entry point with Release encryption enabled |
| `ota_1` | `0x320000` | Same boot check, followed by damage, host-encrypted ROM repair and a verified cold boot |

Export the ESP-IDF v5.3.2 and Xtensa Rust build environments before running the
full test from this directory. It uses the same emulator versions as the
fixture and builds with the local `esp-195` toolchain and cached Cargo dependencies.

```sh
python esp32s3-update/verify_signer.py \
  --qemu /path/to/qemu-system-xtensa \
  --esp-emu /path/to/esp-emu
```

The harness defaults to `heltec-v3`. Pass `--board heltec-v4` to build the
existing V4 firmware against the same two-slot layout. Both are diagnostic
builds with logs on UART0. On 29 November 2026 the V4 run measured the signed
image at 2,166,784 bytes and verified entry to the application from each
slot. The harness discards the temporary boot signing key before building
each offline repair payload. It compares the payloads with the bootloader's
own encrypted flash and uses the `ota_1` payload to recover that slot through
the virtual ROM. Native USB framing is a separate hardware test.

## Hardware decision

Physical eFuse programming is prohibited, including automatic programming
on first boot. Use reversible bench firmware on physical boards. Secure
Boot provisioning, Release-mode flash encryption and hardware anti-rollback
trials use virtual eFuses in the emulator.

A spare ESP32-S3 with at least 8 MiB flash and an accessible ROM downloader
is enough for reversible bring-up and ROM repair rehearsals. A Heltec V3 can use
its onboard USB-to-UART bridge. Restoring the same `npub` on a replacement
signer needs a second device.

### Heltec on the M4

On 29 November 2026 the M4 read an ESP32-S3 revision 0.2 with 16 MiB flash,
2 MiB embedded PSRAM and native USB Serial/JTAG. The connected board ran the
`heltec-v4` profile. The printed PCB revision is unknown.

After the authorised flash erase, Heartwood `0.18.0-beta.41` from
`b3f9ab7` responded to the framed USB firmware query in these configurations.

| Boot test | Result |
| --- | --- |
| Only `ota_1` installed at `0x320000` | Heartwood entered provision-wait mode and saved its first-boot RNG proof |
| Only `ota_0` bootable at `0x20000` | Heartwood entered provision-wait mode and the RNG continuity check passed using the stored proof |
| Both slots installed | Heartwood responded after the final reset and again at 74 seconds of uptime, ready for provisioning |

The 2,048,480-byte bench image uses the V4 native USB transport and a
disposable OTA verification key. Secure Boot, flash encryption and
anti-rollback were disabled for this build. The ROM security flags, key
purposes and flash-encryption counter matched before and after the trial.

The installed Heartwood build refused a USB request to add a public test key
after 30.05 seconds without a PRG hold. It then reported no identity and
refused a USB signing request.

### Exact note review fixture

The separate `heartwood-owner-signer-bench` binary uses the V4 USB transport,
OLED and PRG button with the model's parser and signing gate. It keeps a public
fixture key in memory and does not load identities or use a relay. The OLED
shows all four lines of a maximum-length note, its byte count, the full author
key and the creation timestamp in UTC epoch seconds. The renderer reports the
digest after a successful OLED flush. PRG must then settle up and be held for
two seconds.
An unanswered card expires after 30 seconds. The model verifies a synthetic
firmware record in memory. The board uses its existing reversible bootloader.

From `firmware/` with the ESP-IDF v5.3.2 and Xtensa Rust environments loaded,
build the application with the bench overlay for the M4's partition layout.

```sh
ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.heltec-v4;../owner-signer/heltec-v4-bench.defaults" \
  cargo +esp-195 build --locked --release --no-default-features \
    --features owner-signer-bench --bin heartwood-owner-signer-bench
```

Check the generated SDK configuration for disabled Secure Boot, flash and
NVS encryption, and hardware anti-rollback. Export the ELF as an unsigned app
image and use only an application slot on a spare with a verified backup and
a reversible bootloader.

The USB test checks fixture identity before sending any signing request. Run
it from the worktree root using the board's serial device. It checks that the
fixture refuses a USB approval message, an oversized note and an unanswered
80-byte note.

```sh
node owner-signer/test-heltec.mjs --port /dev/cu.usbmodem1101
```

For a physical signing check, add `--approve`. Compare all four lines on the
OLED with the host output, then hold PRG for two seconds. The host checks that
the returned event matches the exact note and verifies its ID and BIP-340
signature with `nostr-tools`.

On 29 November 2026, the M4 installed the 562,400-byte fixture in `ota_1` at
`0x320000`. It refused a USB approval message and an 81-byte note. The OLED
driver reported a successful flush for the 80-byte note, and the request
expired after 30.08 seconds without a PRG hold. With the operator at the
board, a fresh hold returned the entire note, timestamp and author key over
USB. The M4 matched every event field and independently verified the BIP-340
signature for event
`8dcd5bdd30cee3013d569ab401c1ceefa1dbf8b742fd3309843672ebecc112d5`. <!-- pragma: allow-secret -->

A USB disconnect interrupted the first full-image restore. Four sector-aligned
writes restored the saved `ota_1` image, and the ROM verified both application
slots. The OTA selector and ROM security readout matched the preflight. After
a watchdog reset, Heartwood `0.18.0-beta.41` answered over USB in its original
unprovisioned state. The trial used zero physical eFuse writes.

### Native USB ROM rehearsal

The Heltec on the M4 booted and answered over USB with the backup slot's
first sector erased. The ROM downloader then restored all 2,048,480 bytes
of `ota_1` over the existing cable using esptool 5.3.0 with `--no-stub` and
`--no-compress`. Both slots verified against the original app and the ROM
security readout matched the preflight. This used the plaintext bench build.

UART0 provides a separate route for a reversible ROM repair rehearsal.

### UART0 fallback preflight

On a confirmed Heltec WiFi LoRa 32 V4.2, USB-C connects to the chip's native
USB port. For the UART recovery test, power the board via USB-C and connect
these three signals on a 3.3 V logic USB-to-UART adapter. Confirm the printed
board revision against its pinout before wiring. A native USB Serial/JTAG
descriptor identifies the interface. The board marking identifies the
revision. [Heltec V4.2 schematic](https://resource.heltec.cn/download/WiFi_LoRa_32_V4/Schematic/WiFi_LoRa_32_V4.2.pdf)

| Heltec signal | Adapter signal |
| --- | --- |
| GPIO43 / UART0 TX | RX |
| GPIO44 / UART0 RX | TX |
| GND | GND |

For the UART preflight on a spare, hold PRG, press and release RESET,
then release PRG to start the ROM downloader. From the Mac, use esptool 5
on the adapter's serial port to read the security state. Reset again to
return to the installed firmware after the check.
[Espressif ROM boot mode and serial connection](https://docs.espressif.com/projects/esp-idf/en/v5.3.2/esp32s3/get-started/establish-serial-connection.html)

```sh
esptool --chip esp32s3 --port /dev/cu.usbserial-ADAPTER --no-stub \
  --before no-reset --after no-reset get-security-info
```

The preflight records the chip and current security state and verifies the
UART route. Physical validation can cover USB, the UART0 fallback,
interrupted updates and entropy with reversible builds.
