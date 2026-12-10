#!/usr/bin/env python3
"""Fit, boot and recover a signed Heartwood image on an 8 MiB virtual board."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from verify import (
    Board, ESPSECURE, ESPTOOL, NO_BOOTABLE_APP, SECTOR,
    expect, partitions, provision_flash_key, require,
)


def build_signer(root, work, toolchain, board_profile):
    key = work / "owner-signing.pem"
    subprocess.run(["openssl", "genrsa", "-out", str(key), "3072"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    overrides = work / "sdkconfig.signer-paths"
    overrides.write_text(
        f'CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="{root / "signer-partitions.csv"}"\n'
        f'CONFIG_SECURE_BOOT_SIGNING_KEY="{key}"\n'
    )
    firmware = root.parent.parent / "firmware"
    defaults = [
        firmware / "sdkconfig.defaults", firmware / f"sdkconfig.defaults.{board_profile}",
        root / "sdkconfig.encrypted", root / "sdkconfig.signer", overrides,
    ]
    ota_pubkey = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    build_env = {
        **os.environ,
        "ESP_IDF_TOOLS_INSTALL_DIR": "fromenv",
        "ESP_IDF_SDKCONFIG": str(work / "sdkconfig"),
        "ESP_IDF_SDKCONFIG_DEFAULTS": ";".join(map(str, defaults)),
        "HEARTWOOD_OTA_PUBKEY": ota_pubkey,
        "MCU": "esp32s3",
        "CMAKE_BUILD_PARALLEL_LEVEL": "4",
    }
    command = [
        "cargo", f"+{toolchain}", "build", "--offline", "--locked", "--release",
        "--target", "xtensa-esp32s3-espidf", "--no-default-features", "--features", board_profile,
        "--bin", "heartwood-esp32", "-j", "4", "--message-format=json-render-diagnostics",
    ]
    print(f"Building signed Heartwood for {board_profile}", flush=True)
    result = subprocess.run(command, cwd=firmware, env=build_env, check=True,
                            stdout=subprocess.PIPE, text=True)
    elf = sdk_build = None
    for line in result.stdout.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message["reason"] == "compiler-artifact" and message.get("executable"):
            elf = Path(message["executable"])
        if message["reason"] == "build-script-executed":
            out = Path(message["out_dir"])
            if out.parent.name.startswith("esp-idf-sys-"):
                sdk_build = out / "build"
    require(elf is not None and sdk_build is not None, "Missing the firmware ELF or ESP-IDF build")

    unsigned, signed = work / "unsigned.bin", work / "signed.bin"
    subprocess.run(ESPTOOL + [
        "elf2image", "--flash_size", "8MB", "--secure-pad-v2", "--output", str(unsigned), str(elf),
    ], check=True)
    subprocess.run(ESPSECURE + [
        "sign_data", "--version", "2", "--keyfile", str(key), "--output", str(signed), str(unsigned),
    ], check=True)
    boot_digest = work / "owner-boot.digest"
    subprocess.run(ESPSECURE + [
        "digest_sbv2_public_key", "--keyfile", str(key), "--output", str(boot_digest),
    ], check=True, stdout=subprocess.DEVNULL)
    key.unlink()
    return (signed, sdk_build / "bootloader/bootloader.bin",
            sdk_build / "partition_table/partition-table.bin", boot_digest)


def verify_signer(root, work, qemu, esp_emu, toolchain, board_profile):
    signed, bootloader, table, boot_digest = build_signer(root, work, toolchain, board_profile)
    layout = partitions(root / "signer-partitions.csv")
    image = signed.read_bytes()
    print(f"Signed application is {len(image):,} bytes. Each slot is {layout['ota_0'][1]:,} bytes.",
          flush=True)
    for slot in ("ota_0", "ota_1"):
        address, capacity = layout[slot]
        require(len(image) <= capacity, f"Signed Heartwood does not fit {slot}")
        slot_work = work / slot
        slot_work.mkdir()
        # Leave the other slot empty so we exercise each physical flash address.
        board = Board(qemu, layout, slot_work / "initial.flash", slot_work / "initial.efuses")
        subprocess.run(ESPTOOL + [
            "merge_bin", "--output", str(board.flash), "--fill-flash-size", "8MB",
            "0x0", str(bootloader), "0xc000", str(table), hex(address), str(signed),
        ], check=True, stdout=subprocess.DEVNULL)

        flash_key = provision_flash_key(slot_work, board.fuses)
        expect(board.boot("Resetting with flash encryption enabled"), "Using pre-loaded flash encryption key")
        payload = slot_work / "offline-repair.bin"
        flash_key_sha256 = hashlib.sha256(flash_key.read_bytes()).hexdigest()
        subprocess.run([
            sys.executable, str(root / "prepare_repair.py"), "--slot", slot,
            "--signed-app", str(signed), "--boot-digest", str(boot_digest),
            "--flash-key", str(flash_key), "--flash-key-sha256", flash_key_sha256,
            "--security-floor", "1", "--output", str(payload),
        ], check=True)
        ciphertext = payload.read_bytes()
        require(board.read(slot, len(image)) == ciphertext,
                f"The offline repair image does not match encrypted flash in {slot}")
        marker = f"Loaded app from partition at offset {hex(address)}"
        trace = board.boot("Calling app_main()")
        for expected in (marker, "Signature verified successfully", "Flash encryption mode is RELEASE"):
            expect(trace, expected)
        print(f"PASS verified Heartwood entered app_main from {slot} at {hex(address)}", flush=True)

        if slot == "ota_1":
            saved_fuses = board.fuses.read_bytes()
            board.write(slot, b"\xff" * SECTOR)
            expect(board.boot(NO_BOOTABLE_APP), "Secure version (from eFuse) = 1")
            board.repair(esp_emu, ciphertext, slot, encrypted=True)
            trace = board.boot("Calling app_main()")
            expect(trace, marker)
            expect(trace, "Signature verified successfully")
            require(board.fuses.read_bytes() == saved_fuses, "Repair changed the enrolled eFuses")
            print("PASS encrypted ROM repair restored the full signed Heartwood image", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-xtensa")
    parser.add_argument("--esp-emu", default="esp-emu")
    parser.add_argument("--toolchain", default="esp-195")
    parser.add_argument("--board", choices=("heltec-v3", "heltec-v4"), default="heltec-v3")
    args = parser.parse_args()
    qemu = shutil.which(args.qemu)
    esp_emu = shutil.which(args.esp_emu)
    require(qemu and esp_emu, "Espressif QEMU and esp-emu executables are required")
    require(os.environ.get("IDF_PATH"), "Run with the ESP-IDF and Rust Xtensa environments exported")
    with tempfile.TemporaryDirectory(prefix="heartwood-qemu-signer-") as directory:
        verify_signer(Path(__file__).resolve().parent, Path(directory),
                      qemu, esp_emu, args.toolchain, args.board)


if __name__ == "__main__":
    main()
