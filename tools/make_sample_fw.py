#!/usr/bin/env python3
"""
make_sample_fw.py - Generate a synthetic sample firmware blob.

The output is NOT a real device's firmware and will not boot anything.
It is a deliberately constructed test file that mimics the *layout*
of a typical embedded firmware image so fw_analyze.py has realistic
structure to triage:

    offset 0x0000  fake bootloader header + U-Boot-style strings
    offset 0x0400  plain-text configuration / version strings
    offset 0x0800  high-entropy region (os.urandom - stands in for
                   compressed or encrypted payload data)
    ...            a real gzip member (compressible text inside)
    ...            PEM certificate header string (fake, no real key)
    ...            zero padding to a round size

Usage:
    python3 tools/make_sample_fw.py
    python3 tools/make_sample_fw.py --output samples/sample_firmware.bin
    python3 tools/make_sample_fw.py --seed 42   # reproducible layout
"""

from __future__ import annotations

import argparse
import gzip
import io
import os
import random
import struct
import sys

HEADER_SIZE = 0x0400
CONFIG_SIZE = 0x0400
RANDOM_SIZE = 0x1000
TOTAL_SIZE = 0x4000  # 16 KiB

BOOTLOADER_STRINGS = [
    b"U-Boot 2023.07 (Jul 10 2023 - 00:00:00 +0000) SAMPLE BUILD\x00",
    b"CPU:   ARMv7 Processor [410fc075] revision 5 (ARMv7), cr=10c5387d\x00",
    b"Model: Sample Board Rev A (hardware-security-lab)\x00",
    b"DRAM:  512 MiB\x00",
    b"Flash: 16 MiB\x00",
    b"Loading Environment from SPI Flash...\x00",
    b"Hit any key to stop autoboot: \x00",
]

CONFIG_STRINGS = [
    b"bootargs=console=ttyS0,115200 root=/dev/mtdblock2 rootfstype=squashfs\x00",
    b"mtdparts=spi0.0:256k(boot),4m(kernel),-(rootfs)\x00",
    b"Linux version 5.15.0-sample (builder@localhost) (gcc version 12.2.0) #1\x00",
    b"BusyBox v1.36.1 multi-call binary.\x00",
    b"/bin/sh\x00",
    b"OpenWrt SAMPLE 22.03.0, r19685-512e76967f\x00",
    b"hostname=sample-board\x00",
    b"Copyright (c) 2023 Sample Project Contributors\x00",
]

FAKE_PEM = (
    b"-----BEGIN CERTIFICATE-----\x00"
    b"MIIBszCCAVmgAwIBAgIUSAMPLEONLYNOTAREALCERTIFICATE000\x00"
    b"-----END CERTIFICATE-----\x00"
)


def build_sample(seed: int) -> bytes:
    rng = random.Random(seed)
    # os.urandom is not seedable; use the seeded RNG for reproducibility
    # while keeping the bytes statistically random for entropy purposes.
    random_region = bytes(rng.getrandbits(8) for _ in range(RANDOM_SIZE))

    buf = bytearray(b"\x00" * TOTAL_SIZE)

    # --- Fake bootloader header at offset 0 -------------------------------
    # Magic resembling a generic vendor header, a version, and a load address.
    # This is invented for this sample; it is not any vendor's real format.
    struct.pack_into(">4sHHIII", buf, 0,
                     b"SMPB",   # sample magic
                     1,         # header version
                     HEADER_SIZE,
                     0x80008000,  # fictional load address
                     TOTAL_SIZE,
                     0)           # checksum left 0 in the sample
    offset = 32
    for s in BOOTLOADER_STRINGS:
        buf[offset:offset + len(s)] = s
        offset += len(s)

    # --- Config / strings region ------------------------------------------
    offset = HEADER_SIZE
    for s in CONFIG_STRINGS:
        buf[offset:offset + len(s)] = s
        offset += len(s)

    # --- High-entropy region ----------------------------------------------
    start = HEADER_SIZE + CONFIG_SIZE
    buf[start:start + RANDOM_SIZE] = random_region

    # --- Real gzip member ---------------------------------------------------
    payload = (
        b"This is compressible text inside a gzip member embedded in a "
        b"synthetic firmware sample. It stands in for a compressed "
        b"kernel, ramdisk, or filesystem payload. " * 8
    )
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(payload)
    gz_bytes = gz_buf.getvalue()
    gz_offset = start + RANDOM_SIZE + 0x100
    buf[gz_offset:gz_offset + len(gz_bytes)] = gz_bytes

    # --- Fake PEM block -----------------------------------------------------
    pem_offset = gz_offset + len(gz_bytes) + 0x100
    buf[pem_offset:pem_offset + len(FAKE_PEM)] = FAKE_PEM

    # A simple additive checksum over everything else, stored in the header
    checksum = sum(buf[32:]) & 0xFFFFFFFF
    struct.pack_into(">I", buf, 20, checksum)

    return bytes(buf)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a synthetic sample firmware blob for fw_analyze.py."
    )
    parser.add_argument(
        "--output",
        default=os.path.join("samples", "sample_firmware.bin"),
        help="output path (default: samples/sample_firmware.bin, "
             "relative to the current directory)",
    )
    parser.add_argument("--seed", type=int, default=1234,
                        help="RNG seed for the random region (default: 1234)")
    args = parser.parse_args(argv)

    data = build_sample(args.seed)

    out_dir = os.path.dirname(os.path.abspath(args.output))
    os.makedirs(out_dir, exist_ok=True)
    with open(args.output, "wb") as fh:
        fh.write(data)

    print(f"Wrote {len(data)} bytes to {args.output}")
    print(f"Seed: {args.seed}")
    print("Layout:")
    print(f"  0x0000  fake bootloader header + U-Boot-style strings ({HEADER_SIZE} bytes)")
    print(f"  0x{HEADER_SIZE:04x}  configuration / version strings ({CONFIG_SIZE} bytes)")
    print(f"  0x{HEADER_SIZE + CONFIG_SIZE:04x}  high-entropy random region ({RANDOM_SIZE} bytes)")
    print("          + real gzip member and fake PEM header after it")
    print(f"  total size padded with zeros to {TOTAL_SIZE} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
