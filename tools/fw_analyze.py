#!/usr/bin/env python3
"""
fw_analyze.py - Firmware image analysis tool (pure Python, stdlib only)

Given a binary blob (firmware dump, bootloader image, filesystem image,
or any opaque binary), report:
  - file size and SHA-256
  - Shannon entropy overall and per-block, with a text sparkline
  - detected magic signatures (containers, executables, filesystems)
  - printable strings (like `strings(1)`)
  - likely architecture hints from strings and known header bytes

This is an analysis / triage tool for hardware security research on
devices you own or are authorised to assess. It does not modify the
input file.

Usage:
    python3 tools/fw_analyze.py samples/sample_firmware.bin
    python3 tools/fw_analyze.py --block-size 4096 --min-string 6 firmware.bin
    python3 tools/fw_analyze.py --no-strings firmware.bin
"""

from __future__ import annotations

import argparse
import hashlib
import math
import os
import re
import sys
from collections import Counter

# ---------------------------------------------------------------------------
# Magic signatures: (name, bytes, description)
# Offsets are searched anywhere in the file unless noted.
# ---------------------------------------------------------------------------
SIGNATURES = [
    ("gzip", b"\x1f\x8b\x08", "gzip compressed data"),
    ("zip / APK / JAR", b"PK\x03\x04", "ZIP local file header"),
    ("bzip2", b"BZh", "bzip2 compressed data"),
    ("xz", b"\xfd7zXZ\x00", "xz compressed data"),
    ("LZMA (alone)", b"\x5d\x00\x00", "LZMA stream properties byte (common)"),
    ("zstd", b"\x28\xb5\x2f\xfd", "Zstandard frame"),
    ("ELF", b"\x7fELF", "ELF executable / shared object / core"),
    ("Mach-O 32-bit", b"\xfe\xed\xfa\xce", "Mach-O 32-bit (big-endian magic)"),
    ("Mach-O 64-bit", b"\xfe\xed\xfa\xcf", "Mach-O 64-bit (big-endian magic)"),
    ("Mach-O 32-bit (LE)", b"\xce\xfa\xed\xfe", "Mach-O 32-bit, little-endian"),
    ("Mach-O 64-bit (LE)", b"\xcf\xfa\xed\xfe", "Mach-O 64-bit, little-endian"),
    ("Mach-O fat binary", b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"),
    ("uImage", b"\x27\x05\x19\x56", "U-Boot legacy uImage header"),
    ("Device Tree Blob (DTB/FDT)", b"\xd0\x0d\xfe\xed", "Flattened Device Tree"),
    ("SquashFS", b"hsqs", "SquashFS filesystem, little-endian"),
    ("SquashFS (BE)", b"sqsh", "SquashFS filesystem, big-endian"),
    ("JFFS2 (LE)", b"\x85\x19", "JFFS2 node magic, little-endian (heuristic)"),
    ("CramFS", b"\x45\x3d\xcd\x28", "CramFS filesystem"),
    ("ext filesystem", b"\x53\xef", "ext2/3/4 superblock magic (at offset 1080)"),
    ("PEM certificate", b"-----BEGIN CERTIFICATE-----", "PEM-encoded X.509 certificate"),
    ("PEM private key", b"-----BEGIN ", "PEM-encoded key / certificate block"),
    ("OpenSSH public key", b"ssh-rsa", "SSH RSA public key string"),
    ("Android boot image", b"ANDROID!", "Android boot / recovery image header"),
    ("Android sparse image", b"\x3a\xff\x26\xed", "Android sparse image"),
    ("Qualcomm / ELF-like", b"\x7fELF", "See ELF"),
    ("PNG image", b"\x89PNG\r\n\x1a\n", "PNG image (often a logo / splash)"),
    ("JPEG image", b"\xff\xd8\xff", "JPEG image (often a logo / splash)"),
    ("TAR archive", b"ustar", "ustar tar header (at offset 257 in a block)"),
    ("cpio archive", b"070701", "cpio newc archive"),
    ("UBI image", b"UBI#", "UBI erase-counter header"),
    ("UBIFS / UBI volume", b"\x31\x18\x10\x06", "UBI volume table / UBIFS node magic"),
    ("Microsoft PE/COFF", b"MZ", "DOS MZ / PE executable header (offset 0)"),
    ("SQLite database", b"SQLite format 3\x00", "SQLite database file"),
]

# Strings that commonly appear in bootloader / firmware images
INTERESTING_STRING_PATTERNS = [
    (r"U-Boot", "U-Boot bootloader"),
    (r"Das U-Boot", "U-Boot bootloader"),
    (r"barebox", "barebox bootloader"),
    (r"RedBoot", "RedBoot bootloader"),
    (r"CFE>", "Broadcom CFE bootloader"),
    (r"Linux version [0-9]", "Linux kernel version string"),
    (r"BusyBox", "BusyBox userland"),
    (r"OpenWrt", "OpenWrt firmware"),
    (r"DD-WRT", "DD-WRT firmware"),
    (r"root:", "passwd-style root entry hint"),
    (r"/bin/sh", "shell path"),
    (r"console=tty", "kernel console parameter"),
    (r"mtdparts=", "kernel MTD partition layout"),
    (r"bootargs", "bootloader boot arguments variable"),
    (r"Flattened Device Tree|device tree", "device tree reference"),
    (r"Copyright", "copyright string"),
]

ARCH_HINTS = [
    # (pattern in strings, hint)
    (r"\bARM\b|aarch64|armv7|armv8|cortex", "ARM / AArch64"),
    (r"\bMIPS\b|mipsel|mips64", "MIPS"),
    (r"\bPowerPC\b|\bppc\b|ppc64", "PowerPC"),
    (r"\bRISC-V\b|riscv64|riscv32", "RISC-V"),
    (r"\bx86_64\b|amd64", "x86-64"),
    (r"\bi386\b|\bi686\b|x86", "x86 (32-bit)"),
    (r"\bSH4\b|SuperH", "SuperH"),
    (r"\bXtensa\b|ESP32|ESP8266", "Xtensa (Espressif)"),
    (r"AVR|ATmega", "AVR"),
]

SPARK_CHARS = " .:-=+*#%@"


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def entropy_label(entropy: float) -> str:
    if entropy < 1.0:
        return "very low (sparse / structured / mostly zero or repeated bytes)"
    if entropy < 4.0:
        return "low (structured data, text, or uncompressed code)"
    if entropy < 6.0:
        return "medium (mixed code and data)"
    if entropy < 7.2:
        return "high (dense code or lightly compressed data)"
    if entropy < 7.9:
        return "very high (compressed or encrypted data is likely)"
    return "near-maximum (compressed, encrypted, or random data)"


def sparkline(values: list[float], max_value: float = 8.0) -> str:
    if not values:
        return ""
    chars = []
    top = len(SPARK_CHARS) - 1
    for v in values:
        idx = int(round((v / max_value) * top))
        idx = max(0, min(top, idx))
        chars.append(SPARK_CHARS[idx])
    return "".join(chars)


def find_signatures(data: bytes) -> list[tuple[str, int, str]]:
    """Return (name, offset, description) for every signature hit."""
    hits: list[tuple[str, int, str]] = []
    seen: set[tuple[str, int]] = set()
    for name, magic, desc in SIGNATURES:
        start = 0
        while True:
            idx = data.find(magic, start)
            if idx == -1:
                break
            # Special-case noisy short magics
            if name.startswith("JFFS2") and idx % 4 != 0:
                start = idx + 1
                continue
            if name.startswith("Microsoft PE") and idx != 0:
                start = idx + 1
                continue
            if name.startswith("ext filesystem") and idx != 1080:
                start = idx + 1
                continue
            key = (name, idx)
            if key not in seen:
                seen.add(key)
                hits.append((name, idx, desc))
            start = idx + 1
            if len([h for h in hits if h[0] == name]) >= 8:
                break
    hits.sort(key=lambda h: h[1])
    return hits


def extract_strings(data: bytes, min_length: int = 4) -> list[tuple[int, str]]:
    """Extract printable ASCII strings, returning (offset, string)."""
    pattern = rb"[\x20-\x7e]{%d,}" % min_length
    results: list[tuple[int, str]] = []
    for m in re.finditer(pattern, data):
        try:
            text = m.group().decode("ascii")
        except UnicodeDecodeError:
            continue
        results.append((m.start(), text))
    return results


def elf_arch_hint(data: bytes) -> str | None:
    """If an ELF header is present at offset 0, decode its class/machine."""
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    ei_class = {1: "32-bit", 2: "64-bit"}.get(data[4], f"class={data[4]}")
    ei_data = {1: "little-endian", 2: "big-endian"}.get(data[5], f"encoding={data[5]}")
    # e_machine is endian-dependent; read both ways and report the raw value
    if data[5] == 2:
        machine = int.from_bytes(data[18:20], "big")
    else:
        machine = int.from_bytes(data[18:20], "little")
    machines = {
        3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64",
        40: "ARM", 50: "IA-64", 62: "x86-64", 75: "VAX",
        164: "Qualcomm Hexagon", 183: "AArch64", 243: "RISC-V",
    }
    machine_name = machines.get(machine, f"unknown e_machine={machine}")
    return f"ELF header at 0: {ei_class}, {ei_data}, machine={machine_name}"


def analyse(path: str, block_size: int, min_string: int, show_strings: bool,
            max_strings: int) -> int:
    if not os.path.isfile(path):
        print(f"error: no such file: {path}", file=sys.stderr)
        return 2

    with open(path, "rb") as fh:
        data = fh.read()

    size = len(data)
    digest = hashlib.sha256(data).hexdigest()
    overall = shannon_entropy(data)

    print("=" * 72)
    print(f"Firmware analysis: {path}")
    print("=" * 72)
    print(f"Size:        {size} bytes ({size / 1024:.2f} KiB)")
    print(f"SHA-256:     {digest}")
    print(f"Entropy:     {overall:.4f} bits/byte - {entropy_label(overall)}")
    print()

    # Per-block entropy
    print(f"Per-block entropy (block size = {block_size} bytes):")
    print(f"  {'Block':>5}  {'Offset':>10}  {'Entropy':>8}  Assessment")
    block_entropies: list[float] = []
    num_blocks = (size + block_size - 1) // block_size if size else 0
    for i in range(num_blocks):
        chunk = data[i * block_size:(i + 1) * block_size]
        ent = shannon_entropy(chunk)
        block_entropies.append(ent)
        print(f"  {i:>5}  0x{i * block_size:08x}  {ent:8.4f}  {entropy_label(ent)}")
    if block_entropies:
        print(f"  Sparkline (0-8 bits/byte): |{sparkline(block_entropies)}|")
    print()

    # Signatures
    print("Detected signatures:")
    hits = find_signatures(data)
    if hits:
        for name, offset, desc in hits:
            print(f"  0x{offset:08x}  {name:<28} {desc}")
    else:
        print("  (none found)")
    print()

    elf_hint = elf_arch_hint(data)
    if elf_hint:
        print(f"Header analysis: {elf_hint}")
        print()

    # Strings
    strings = extract_strings(data, min_length=min_string)
    print(f"Printable strings (min length {min_string}): {len(strings)} found")

    joined = "\n".join(text for _, text in strings)

    print("Interesting strings:")
    interesting_found = False
    for pattern, label in INTERESTING_STRING_PATTERNS:
        for offset, text in strings:
            if re.search(pattern, text):
                print(f"  0x{offset:08x}  [{label}] {text[:120]}")
                interesting_found = True
                break
    if not interesting_found:
        print("  (none matched the built-in patterns)")
    print()

    # Architecture hints
    print("Architecture hints:")
    arch_found = False
    if elf_hint:
        print(f"  - {elf_hint}")
        arch_found = True
    for pattern, hint in ARCH_HINTS:
        if re.search(pattern, joined, re.IGNORECASE):
            print(f"  - {hint} (from strings matching /{pattern}/)")
            arch_found = True
    if not arch_found:
        print("  (none - no ELF header at offset 0 and no architecture strings)")
    print()

    if show_strings:
        print(f"All strings (showing up to {max_strings}):")
        for offset, text in strings[:max_strings]:
            print(f"  0x{offset:08x}  {text}")
        if len(strings) > max_strings:
            print(f"  ... and {len(strings) - max_strings} more "
                  f"(raise --max-strings to see them)")
        print()

    print("Notes:")
    print("  - High-entropy regions are usually compressed or encrypted;")
    print("    low-entropy regions are usually code, strings, or padding.")
    print("  - Signature offsets are candidates for carving / extraction,")
    print("    not proof of a valid embedded file - verify each one.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analyse a firmware / binary blob: entropy, signatures, strings."
    )
    parser.add_argument("file", help="path to the binary file to analyse")
    parser.add_argument("--block-size", type=int, default=1024,
                        help="entropy block size in bytes (default: 1024)")
    parser.add_argument("--min-string", type=int, default=4,
                        help="minimum printable string length (default: 4)")
    parser.add_argument("--max-strings", type=int, default=200,
                        help="maximum strings to print with --strings (default: 200)")
    parser.add_argument("--strings", action="store_true",
                        help="print all extracted strings")
    parser.add_argument("--no-strings", action="store_true",
                        help="(kept for clarity; strings are counted either way, "
                             "use --strings to print them)")
    args = parser.parse_args(argv)

    if args.block_size <= 0:
        parser.error("--block-size must be positive")
    if args.min_string < 1:
        parser.error("--min-string must be >= 1")

    return analyse(
        path=args.file,
        block_size=args.block_size,
        min_string=args.min_string,
        show_strings=args.strings,
        max_strings=args.max_strings,
    )


if __name__ == "__main__":
    raise SystemExit(main())
