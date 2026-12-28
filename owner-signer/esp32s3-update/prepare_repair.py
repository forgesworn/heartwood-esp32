#!/usr/bin/env python3
"""Prepare an offline, encrypted ESP32-S3 repair image for one signer slot."""

import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from espsecure import SIG_BLOCK_VERSION_RSA, validate_signature_block

from verify import ESPSECURE, SECTOR, partitions, require


def verify_owner_signature(image, boot_digest):
    # ESP32-S3 Secure Boot V2 can carry three signature blocks. Check the
    # signature in the same block whose public-key digest matches enrolment.
    image_digest = hashlib.sha256(image[:-SECTOR]).digest()
    for index in range(3):
        block = validate_signature_block(image, index)
        if not block or block[1] != SIG_BLOCK_VERSION_RSA or block[4:36] != image_digest:
            continue
        public_key = block[36:812]
        if hashlib.sha256(public_key).digest() != boot_digest:
            continue
        modulus, exponent = struct.unpack_from("<384sI", public_key)
        key = rsa.RSAPublicNumbers(exponent, int.from_bytes(modulus, "little")).public_key()
        require(key.key_size == 3072, "The enrolled boot key must be RSA-3072")
        try:
            key.verify(
                block[812:1196][::-1],
                image_digest,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                utils.Prehashed(hashes.SHA256()),
            )
        except InvalidSignature:
            continue
        return
    raise RuntimeError("The app has no valid signature from the enrolled boot key")


def prepare(args):
    layout = partitions(Path(__file__).with_name("signer-partitions.csv"))
    address, capacity = layout[args.slot]
    with args.signed_app.open("rb") as source:
        image = source.read(capacity + 1)
    require(2 * SECTOR <= len(image) <= capacity and len(image) % SECTOR == 0,
            f"Expected a sector-aligned signed app that fits {args.slot}")
    # ESP-IDF's 24-byte image header and 8-byte first segment header
    # precede the application descriptor and its security version.
    chip_id, = struct.unpack_from("<H", image, 12)
    magic, security_version = struct.unpack_from("<II", image, 32)
    require(image[0] == 0xe9 and chip_id == 9 and magic == 0xabcd5432,
            "Expected an ESP32-S3 application image")
    require(args.security_floor <= security_version <= 16,
            f"App security version {security_version} is outside the allowed range "
            f"{args.security_floor}–16")
    with args.boot_digest.open("rb") as source:
        boot_digest = source.read(33)
    require(len(boot_digest) == 32, "Expected the 32-byte enrolled boot key digest")
    verify_owner_signature(image, boot_digest)

    with args.flash_key.open("rb") as source:
        flash_key = source.read(33)
    require(len(flash_key) == 32, "Expected this signer's 32-byte XTS-AES key")
    require(hashlib.sha256(flash_key).hexdigest() == args.flash_key_sha256.lower(),
            "The flash key fingerprint does not match this signer's enrolment record")

    with tempfile.TemporaryDirectory(prefix=".heartwood-repair-", dir=args.output.parent) as directory:
        signed = Path(directory) / "signed.bin"
        ciphertext = Path(directory) / "encrypted.bin"
        signed.write_bytes(image)
        subprocess.run(ESPSECURE + [
            "encrypt_flash_data", "--aes_xts", "--keyfile", "-",
            "--address", hex(address), "--output", str(ciphertext), str(signed),
        ], input=flash_key, stdout=subprocess.DEVNULL, check=True)
        encrypted = ciphertext.read_bytes()
        require(len(encrypted) == len(image), "Unexpected encrypted image size")
        ciphertext.chmod(0o600)
        # Publish the completed payload atomically. A retry cannot clobber an
        # existing package, key, or signed image.
        os.link(ciphertext, args.output)
    print(f"{args.slot} at {address:#x}, security version {security_version}, {len(image)} bytes")
    print(f"Encrypted app SHA-256 {hashlib.sha256(encrypted).hexdigest()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slot", required=True, choices=("ota_0", "ota_1"))
    parser.add_argument("--signed-app", required=True, type=Path)
    parser.add_argument("--boot-digest", required=True, type=Path,
                        help="32-byte Secure Boot digest saved at enrolment")
    parser.add_argument("--flash-key", required=True, type=Path)
    parser.add_argument("--flash-key-sha256", required=True,
                        help="Hex fingerprint saved at this board's enrolment")
    parser.add_argument("--security-floor", required=True, type=int, choices=range(1, 17),
                        metavar="1–16", help="The board's confirmed security version")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        prepare(args)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Repair image: {error}\n")


if __name__ == "__main__":
    main()
