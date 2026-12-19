#!/usr/bin/env python3
"""Build signed fixture images and exercise them on a disposable virtual board."""

import argparse
import csv
import os
from pathlib import Path
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time


SECTOR = 4096
PROVISION, CUT_AFTER_ERASE, CUT_AFTER_BLOCK, CUT_AFTER_VERIFY, INSTALL, CONFIRM = range(1, 7)
REQUEST_MAGIC = 0x48575550
TEST_MARKER = "4e505542"
OTA_PENDING_VERIFY = 1
OTA_VALID = 2
NO_BOOTABLE_APP = "No bootable app partitions in the partition table"
ESPTOOL = [sys.executable, "-m", "esptool", "--chip", "esp32s3"]
ESPSECURE = [sys.executable, "-m", "espsecure"]
ESP32S3_EFUSE_READ_START = 0x02C
ESP32S3_EFUSE_BYTES = 336
ESP32S3_RD_DIS_KEY0 = 0x030
ESP32S3_KEY0_START = 0x09C
QEMU_CACHE_FAULT = bytes.fromhex("be ad de ef") * 8


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def expect(output, line):
    require(line in output, f"Missing {line!r} in emulator output:\n{output[-6000:]}")


def app_boot(slot, version, state, floor):
    return f"BOOT slot={slot} version={version} state={state} floor={floor} marker={TEST_MARKER}"


def wait_for(process, line, timeout):
    marker = line.encode()
    output = bytearray()
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as ready:
        ready.register(process.stdout, selectors.EVENT_READ)
        while ready.select(timeout=max(0, deadline - time.monotonic())):
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                break
            output.extend(chunk)
            if marker in output:
                return output.decode(errors="replace")
            if time.monotonic() >= deadline:
                break
    raise RuntimeError(f"Emulator did not reach {line!r}\n"
                       + output.decode(errors="replace")[-6500:])


def build_images(root, work, encrypted=False):
    project = work / "project"
    project.mkdir()
    for name in ("CMakeLists.txt", "sdkconfig.defaults", "partitions.csv"):
        shutil.copyfile(root / name, project / name)
    if encrypted:
        shutil.copyfile(root / "sdkconfig.encrypted", project / "sdkconfig.encrypted")
    shutil.copytree(root / "main", project / "main")
    for key in ("owner-test.pem", "other-test.pem"):
        subprocess.run(["openssl", "genrsa", "-out", key, "3072"], cwd=project,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

    builds = {}
    idf = Path(os.environ["IDF_PATH"]) / "tools/idf.py"
    for version in (1, 2):
        print(f"Building security version {version}", flush=True)
        override = project / f"version-{version}.defaults"
        override.write_text(f"CONFIG_BOOTLOADER_APP_SECURE_VERSION={version}\n")
        defaults = ["sdkconfig.defaults", override.name]
        if encrypted:
            defaults.append("sdkconfig.encrypted")
        build = work / f"build-{version}"
        command = [
            sys.executable, str(idf), "-B", str(build),
            "-D", f"SDKCONFIG={project / f'sdkconfig.{version}'}",
            "-D", f"SDKCONFIG_DEFAULTS={';'.join(defaults)}",
            "-D", "CMAKE_JOB_POOLS=compile=4;link=1",
            "-D", "CMAKE_JOB_POOL_COMPILE=compile",
            "-D", "CMAKE_JOB_POOL_LINK=link",
            "build",
        ]
        log = work / f"build-{version}.log"
        with log.open("w") as output:
            result = subprocess.run(command, cwd=project, stdout=output,
                                    stderr=subprocess.STDOUT, timeout=240)
        require(result.returncode == 0, log.read_text()[-7000:])
        builds[version] = build

    images = {
        version: (build / "heartwood_update_fixture.bin").read_bytes()
        for version, build in builds.items()
    }
    other_image = work / "other-v2.bin"
    subprocess.run(ESPSECURE + [
        "sign_data", "--version", "2",
        "--keyfile", str(project / "other-test.pem"), "--output", str(other_image),
        str(builds[2] / "heartwood_update_fixture-unsigned.bin"),
    ], check=True, stdout=subprocess.DEVNULL)
    other = other_image.read_bytes()
    require(images[2][:-SECTOR] == other[:-SECTOR] and images[2] != other,
            "The wrong-key fixture must change only the signature sector")

    flash = work / "initial.flash"
    subprocess.run(ESPTOOL + [
        "merge_bin", "--output", str(flash), "--fill-flash-size", "4MB", "@flash_args",
    ], cwd=builds[1], check=True, stdout=subprocess.DEVNULL)
    return flash, images[1], images[2], other


def partitions(path):
    with path.open() as rows:
        return {
            name.strip(): (int(offset, 0), int(size, 0))
            for name, _type, _subtype, offset, size, *_flags in csv.reader(
                line for line in rows if line.strip() and not line.startswith("#")
            )
        }


class Board:
    def __init__(self, qemu, layout, flash, fuses):
        self.qemu = qemu
        self.layout = layout
        self.flash = flash
        self.fuses = fuses

    def copy(self, name):
        board = Board(self.qemu, self.layout, self.flash.with_name(f"{name}.flash"),
                      self.fuses.with_name(f"{name}.efuses"))
        shutil.copyfile(self.flash, board.flash)
        shutil.copyfile(self.fuses, board.fuses)
        return board

    def read(self, partition, length=None):
        address, size = self.layout[partition]
        with self.flash.open("rb") as flash:
            flash.seek(address)
            return flash.read(size if length is None else length)

    def write(self, partition, data, offset=0):
        address, size = self.layout[partition]
        require(0 <= offset and offset + len(data) <= size, f"Write exceeds {partition}")
        with self.flash.open("r+b") as flash:
            flash.seek(address + offset)
            flash.write(data)

    def stage(self, action, image=b""):
        request = struct.pack("<III", REQUEST_MAGIC, action, len(image))
        self.write("fixture", request.ljust(SECTOR, b"\xff") + image)

    def boot(self, until, *, finish_on=()):
        uart = self.flash.with_suffix(".uart.log")
        diagnostics = self.flash.with_suffix(".qemu.log")
        marker = until.encode()
        uart.unlink(missing_ok=True)
        # A dedicated UART file avoids the stdio console losing output on macOS.
        command = [
            self.qemu, "-M", "esp32s3", "-display", "none", "-monitor", "none",
            "-serial", f"file:{uart}", "-nic", "none", "-no-reboot",
            "-accel", "tcg,thread=multi",
            "-drive", f"file={self.flash},if=mtd,format=raw,cache=writethrough",
            "-drive", f"file={self.fuses},if=none,format=raw,id=efuse,cache=writethrough",
            "-global", "driver=nvram.esp32s3.efuse,property=drive,value=efuse",
        ]
        with diagnostics.open("wb") as log, subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        ) as qemu:
            try:
                deadline = time.monotonic() + 12
                while True:
                    output = uart.read_bytes() if uart.exists() else b""
                    if marker in output and (not finish_on or any(end in output for end in finish_on)):
                        return output.decode(errors="replace")
                    if qemu.poll() is not None or time.monotonic() >= deadline:
                        break
                    time.sleep(0.03)
                raise RuntimeError(
                    f"QEMU did not reach {until!r}\n" + diagnostics.read_text(errors="replace")[-1000:]
                    + output[-6500:].decode(errors="replace")
                )
            finally:
                if qemu.poll() is None:
                    qemu.kill()
                qemu.wait()

    def repair(self, esp_emu, image, slot, *, encrypted=False):
        address, size = self.layout[slot]
        require(len(image) <= size, f"Repair image exceeds {slot}")
        previous_flash = self.flash.read_bytes()
        flash_mib = len(previous_flash) // (1024 * 1024)
        timeout = max(25, 12 + (len(image) + 32767) // 32768)
        repair_image = self.flash.with_name("repair.bin")
        repair_image.write_bytes(image)
        # Export the ESP32-S3 registers without the padding in QEMU's drive image.
        fuse_registers = self.fuses.read_bytes()[:ESP32S3_EFUSE_BYTES]
        rom_fuses = self.fuses.with_suffix(".rom.efuses")
        rom_fuses.write_bytes(fuse_registers)
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
        command = [
            esp_emu, "--chip", "esp32s3", "--firmware", str(self.flash),
            "--efuse", str(rom_fuses), "--strap-mode", "0x02",
            "--uart-tcp", f"127.0.0.1:{port}", "--net", "user,restrict=yes",
            "--save-state", "--timeout", f"{timeout}s",
        ]
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT,
                              env={**os.environ, "ESP_EMU_DISABLE_AUTOUPDATES": "1"}) as rom:
            try:
                startup = wait_for(rom, "UART TCP server listening on", timeout=8)
                transfer = ESPTOOL + [
                    "--port", f"socket://127.0.0.1:{port}", "--no-stub",
                    "--before", "no_reset", "--after", "no_reset",
                    "--connect-attempts", "5",
                    "write_flash", "--flash_size", f"{flash_mib}MB", "--no-compress",
                ]
                # esptool cannot tell pre-encrypted bytes from plaintext in secure mode.
                if encrypted:
                    transfer.append("--force")
                transfer.extend([hex(address), str(repair_image)])
                result = subprocess.run(transfer, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        text=True, timeout=timeout - 1)
                require(result.returncode == 0, result.stdout)
                expect(result.stdout.lower(), "secure download mode")
                output, _ = rom.communicate(timeout=timeout + 3)
                require(rom.returncode == 0, startup + output.decode(errors="replace"))
            finally:
                if rom.poll() is None:
                    rom.kill()
                    rom.wait()
        updated_flash = self.flash.read_bytes()
        end = address + size
        require(updated_flash[address:address + len(image)] == image,
                "ROM write did not persist")
        require(updated_flash[:address] == previous_flash[:address]
                and updated_flash[end:] == previous_flash[end:],
                "ROM write changed flash outside the selected slot")
        require(rom_fuses.read_bytes() == fuse_registers, "ROM write changed emulated eFuses")


def verify(work, qemu, esp_emu, root):
    flash, old, new, wrong_key = build_images(root, work)
    base = Board(qemu, partitions(root / "partitions.csv"), flash, work / "initial.efuses")
    slot_size = base.layout["ota_0"][1]
    print(f"Fixture signed applications: {len(old)} and {len(new)} bytes in {slot_size}-byte slots.",
          flush=True)
    base.fuses.write_bytes(bytes(1024))
    # A stale image gives the erase-only case actual flash bytes to remove.
    base.write("ota_1", old)
    base.stage(PROVISION)
    original_boot = app_boot("ota_0", 1, OTA_VALID, 1)
    base.boot(original_boot)
    print("PASS owner secure boot at security version 1", flush=True)

    for action, checkpoint, written in (
        (CUT_AFTER_ERASE, "erased", 0),
        (CUT_AFTER_BLOCK, "one-block-written", SECTOR),
        (CUT_AFTER_VERIFY, "verified-unselected", len(new)),
    ):
        cut = base.copy(checkpoint)
        cut.stage(action, new)
        expect(cut.boot(f"CHECKPOINT {checkpoint}"), original_boot)
        require(cut.read("ota_1", len(new)) == new[:written].ljust(len(new), b"\xff"),
                f"Unexpected flash progress at {checkpoint}")
        cut.boot(original_boot)
        print(f"PASS abrupt stop at {checkpoint}, previous slot boots", flush=True)

    rejected = base.copy("wrong-update-key")
    rejected.stage(INSTALL, wrong_key)
    expect(rejected.boot("CHECKPOINT image-rejected"), original_boot)
    rejected.boot(original_boot)
    print("PASS wrong-key update rejected before selection", flush=True)

    selected = base.copy("selected")
    selected.stage(INSTALL, new)
    expect(selected.boot("CHECKPOINT selected"), original_boot)

    torn = selected.copy("torn-selection")
    original_metadata = base.read("otadata")
    chosen_metadata = selected.read("otadata")
    changed = [offset for offset in (0, SECTOR)
               if original_metadata[offset:offset + SECTOR] != chosen_metadata[offset:offset + SECTOR]]
    require(len(changed) == 1, "The slot selection must leave one OTA sector intact")
    # The stock ESP-IDF select entry ends with a four-byte sequence CRC.
    torn.write("otadata", b"\xff" * 4, changed[0] + 28)
    torn.boot(original_boot)
    print("PASS incomplete OTA selection record falls back", flush=True)

    candidate_boot = app_boot("ota_1", 2, OTA_PENDING_VERIFY, 1)
    interrupted = selected.copy("interrupted-trial")
    interrupted.boot(candidate_boot)
    interrupted.boot(original_boot)
    print("PASS unconfirmed trial falls back with the previous security floor", flush=True)

    accepted = selected.copy("accepted")
    accepted.stage(CONFIRM)
    expect(accepted.boot("CONFIRMED floor=2"), candidate_boot)
    accepted_boot = app_boot("ota_1", 2, OTA_VALID, 2)
    accepted.boot(accepted_boot)
    print("PASS confirmed trial raises the security floor and persists after reboot", flush=True)

    downgrade = accepted.copy("downgrade")
    downgrade.stage(INSTALL, old)
    expect(downgrade.boot("CHECKPOINT older-update-rejected"), accepted_boot)
    downgrade.boot(accepted_boot)
    print("PASS updater refuses a signed image below the confirmed security floor", flush=True)

    recovery = accepted.copy("recovery")
    recovery.write("ota_1", b"\xff" * SECTOR)
    expect(recovery.boot(NO_BOOTABLE_APP), "Secure version (from eFuse) = 2")
    print("PASS bootloader refuses the old signed slot when the accepted slot is damaged", flush=True)

    saved_data = recovery.read("nvs")
    saved_fuses = recovery.fuses.read_bytes()
    recovery.repair(esp_emu, wrong_key, "ota_1")
    expect(recovery.boot(NO_BOOTABLE_APP), "Secure boot signature verification failed")
    print("PASS bootloader refuses a wrong-key image transferred through ROM UART", flush=True)
    recovery.repair(esp_emu, new, "ota_1")
    recovery.boot(accepted_boot)
    require(recovery.read("nvs") == saved_data, "Repair changed saved application data")
    require(recovery.fuses.read_bytes() == saved_fuses, "Repair changed the enrolled eFuses")
    print("PASS ROM UART repair boots the owner-signed image only and preserves saved data", flush=True)


def provision_flash_key(work, fuses):
    key = work / "fixture-flash.key"
    key_data = os.urandom(32)
    key.write_bytes(key_data)
    registers = work / "espefuse.registers"
    subprocess.run([
        sys.executable, "-m", "espefuse", "--chip", "esp32s3", "--virt",
        "--path-efuse-file", str(registers), "--do-not-confirm", "burn_key",
        "BLOCK_KEY0", str(key), "XTS_AES_128_KEY", "--no-read-protect",
    ], check=True, stdout=subprocess.DEVNULL)
    virtual_registers = registers.read_bytes()
    require(len(virtual_registers) == 512, "Unexpected espefuse register file size")
    # The espefuse virtual export masks read-protected keys. Export before read
    # protection, then set RD_DIS.KEY0 in the raw virtual board register image.
    mmio = bytearray(virtual_registers[::-1])
    require(mmio[ESP32S3_KEY0_START:ESP32S3_KEY0_START + len(key_data)] == key_data[::-1],
            "The owner key is missing from the emulated eFuse export")
    mmio[ESP32S3_RD_DIS_KEY0] |= 1
    # QEMU stores the S3's read registers in little-endian order without the MMIO prefix.
    packed = mmio[ESP32S3_EFUSE_READ_START:ESP32S3_EFUSE_READ_START + ESP32S3_EFUSE_BYTES]
    fuses.write_bytes(packed.ljust(1024, b"\0"))
    return key


def encrypt_for_address(work, key, address, image):
    signed = work / "repair.signed.bin"
    ciphertext = work / "repair.encrypted.bin"
    signed.write_bytes(image)
    subprocess.run(ESPSECURE + [
        "encrypt_flash_data", "--aes_xts", "--keyfile", str(key),
        "--address", hex(address), "--output", str(ciphertext), str(signed),
    ], check=True, stdout=subprocess.DEVNULL)
    return ciphertext.read_bytes()


def verify_encrypted(work, qemu, esp_emu, root):
    flash, old, new, wrong_owner = build_images(root, work, encrypted=True)
    base = Board(qemu, partitions(root / "partitions.csv"), flash, work / "initial.efuses")
    key = provision_flash_key(work, base.fuses)
    base.stage(PROVISION)
    trace = base.boot("Resetting with flash encryption enabled")
    expect(trace, "Using pre-loaded flash encryption key in efuse")
    expect(base.boot(app_boot("ota_0", 1, OTA_VALID, 1)), "FLASH_ENCRYPTION release")
    require(base.read("ota_0", len(old)) == encrypt_for_address(work, key, base.layout["ota_0"][0], old),
            "First-boot encryption does not match the owner key and flash address")
    saved_nvs = base.read("nvs")
    marker = bytes.fromhex(TEST_MARKER)[::-1]
    require(marker not in saved_nvs, "Fixture marker is plaintext in NVS")
    require(base.read("nvs_keys", SECTOR) != b"\xff" * SECTOR, "NVS key partition is empty")
    print("PASS release-mode encryption and encrypted NVS with owner-provisioned flash key", flush=True)

    base.stage(INSTALL, new)
    expect(base.boot("CHECKPOINT selected"), "FLASH_ENCRYPTION release")
    address, _ = base.layout["ota_1"]
    repair = encrypt_for_address(work, key, address, new)
    require(base.read("ota_1", len(new)) == repair, "OTA ciphertext differs from the host encryption")
    base.stage(CONFIRM)
    trial = app_boot("ota_1", 2, OTA_PENDING_VERIFY, 1)
    # This QEMU can lose its mapped cache after the VALID metadata write.
    # A fresh boot must confirm the persisted state and the new security floor.
    confirmed = b"CONFIRMED floor=2"
    trace = base.boot(trial, finish_on=(confirmed, QEMU_CACHE_FAULT))
    if confirmed.decode() not in trace:
        print("QEMU cache fault during confirmation. Checking the persisted state on cold boot.",
              flush=True)
    accepted = app_boot("ota_1", 2, OTA_VALID, 2)
    expect(base.boot(accepted), "FLASH_ENCRYPTION release")
    print("PASS signed update is encrypted at rest and confirms security version 2", flush=True)

    base.write("ota_1", b"\xff" * SECTOR)
    expect(base.boot(NO_BOOTABLE_APP), "Secure version (from eFuse) = 2")
    print("PASS damaged accepted slot and the obsolete signed slot both fail to boot", flush=True)
    saved_fuses = base.fuses.read_bytes()
    saved_nvs_keys = base.read("nvs_keys")

    # An owner signature is insufficient if ciphertext belongs to another board.
    other_key = work / "other-flash.key"
    other_key.write_bytes(os.urandom(32))
    base.repair(esp_emu, encrypt_for_address(work, other_key, address, new), "ota_1", encrypted=True)
    base.boot(NO_BOOTABLE_APP)
    print("PASS installed ciphertext encrypted with another device key cannot boot", flush=True)

    base.repair(esp_emu, encrypt_for_address(work, key, address, wrong_owner), "ota_1", encrypted=True)
    expect(base.boot(NO_BOOTABLE_APP), "Secure boot signature verification failed")
    print("PASS correct encryption does not authorise firmware signed by another owner", flush=True)

    base.repair(esp_emu, repair, "ota_1", encrypted=True)
    expect(base.boot(accepted), "FLASH_ENCRYPTION release")
    require(base.read("ota_1", len(repair)) == repair, "Repaired flash differs from ciphertext")
    require(base.read("nvs") == saved_nvs, "Repair changed encrypted NVS data")
    require(base.read("nvs_keys") == saved_nvs_keys, "Repair changed NVS keys")
    require(base.fuses.read_bytes() == saved_fuses, "Repair changed release-mode eFuses")
    print("PASS owner-encrypted ROM repair boots and preserves encrypted state", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-xtensa", help="Espressif QEMU executable")
    parser.add_argument("--esp-emu", default="esp-emu", help="Espressif esp-emu executable")
    parser.add_argument("--encrypted", action="store_true",
                        help="exercise release-mode flash encryption and ciphertext repair")
    args = parser.parse_args()
    qemu = shutil.which(args.qemu)
    esp_emu = shutil.which(args.esp_emu)
    require(qemu is not None, "Espressif QEMU executable was not found")
    require(esp_emu is not None, "Espressif esp-emu executable was not found")
    require(os.environ.get("IDF_PATH"), "Run with the ESP-IDF environment exported")
    with tempfile.TemporaryDirectory(prefix="heartwood-qemu-update-") as directory:
        run = verify_encrypted if args.encrypted else verify
        run(Path(directory), qemu, esp_emu, Path(__file__).resolve().parent)


if __name__ == "__main__":
    main()
