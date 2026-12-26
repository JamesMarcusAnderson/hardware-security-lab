# SPI Flash Dumping and Analysis Workflow

Most embedded boards boot from a serial NOR flash chip. Reading that
chip — on hardware you own or are authorised to assess — gives you
the bootloader, kernel, filesystem, configuration, and any embedded
credentials in one artefact, and is the standard first step in a
firmware security review.

## 1. Chip identification

Common packages and parts:

- **SOIC-8 (208 mil or 150 mil)** — the classic 8-pin package:
  Winbond W25Q series, Macronix MX25L series, GigaDevice GD25Q
  series, Micron/Numonyx M25P/N25Q series.
- **SOIC-16, WSON-8, BGA** — larger capacities; WSON has no leads to
  clip onto and usually means desoldering or test-point access.

Read the top marking and look up the datasheet. From it you need:

| Property | Why it matters |
|---|---|
| Capacity (e.g. W25Q128 = 128 Mbit = 16 MiB) | Expected dump size — a dump of any other size is wrong |
| Operating voltage (commonly 3.3 V or 1.8 V) | Wrong voltage = corrupted reads or a damaged chip |
| Pinout | Standard SPI NOR pinout is nearly universal for SOIC-8, but verify /WP and /HOLD positions |
| Supported commands / JEDEC ID | `flashrom` reports the JEDEC ID it read; it should match the datasheet |

Standard SOIC-8 SPI NOR pinout (chip viewed from top, dot at pin 1):

```text
        ┌──∪──┐
 /CS  1 │     │ 8  VCC
  DO  2 │     │ 7  /HOLD (or /RESET)
 /WP  3 │     │ 6  CLK
 GND  4 │     │ 5  DI
        └─────┘
  DI = MOSI, DO = MISO
```

Verify against your specific datasheet — do not trust memory alone.

## 2. In-circuit (SOIC-8 clip) vs. desoldering

### SOIC-8 test clip (e.g. Pomona 5250)

Clip onto the chip while it is still soldered down and read it with a
programmer (CH341A, Raspberry Pi SPI, Bus Pirate, Dediprog, FT2232
board).

Advantages: fast, non-destructive, board stays intact.

Problems, all common:

- **The rest of the board interferes.** Your programmer powers the
  flash chip's rail — and often the SoC and everything else on that
  rail. The SoC may boot, hold the flash's /CS line, or drive the SPI
  bus while you are trying to read.
- **Back-powering.** Feeding 3.3 V into the rail can partially power
  peripherals in unintended states.
- Mitigations that often help: hold the SoC in reset (find its reset
  test point), power the board normally and clip on while preventing
  the SoC from accessing flash, use a programmer that can supply
  enough current for the whole rail, or accept the next option.

### Desoldering

Remove the chip (hot air, low-melt solder, or a rework station),
read it in a socket adapter on the programmer, then resolder it or
fit a socket.

Advantages: electrically clean, reliable reads, no bus contention.
This is the reference method when a clip read is unstable.

Costs: risk of lifted pads, heat damage, and a board that no longer
works if your rework is poor. Practice on scrap boards first, use
flux, photograph orientation, and mark pin 1 before removal.

Rule of thumb: try the clip first, verify rigorously (below), and
desolder if verification fails.

## 3. Reading with flashrom

[flashrom](https://flashrom.org/) is the standard open-source tool
and supports hundreds of chips and programmers.

Detect the chip:

```bash
flashrom -p ch341a_spi
# or: flashrom -p linux_spi:dev=/dev/spidev0.0,spispeed=1000
# or: flashrom -p ft2232_spi:type=232H
```

Read the full chip (use the chip's exact `-c` name if flashrom
asks you to choose between variants):

```bash
flashrom -p ch341a_spi -r dump1.bin
flashrom -p ch341a_spi -r dump2.bin
flashrom -p ch341a_spi -r dump3.bin
```

Notes:

- Slow the SPI clock down if reads are flaky (`spispeed=` on
  programmers that support it). Short clip leads help more than
  any software setting.
- Cheap CH341A programmers are notorious for a design flaw that puts
  5 V logic on some units' data lines despite a 3.3 V supply —
  measure your specific unit before connecting it to a 3.3 V (and
  especially a 1.8 V) chip. 1.8 V parts need a proper level shifter
  or a programmer with native 1.8 V support.
- flashrom's own verification after a write (`-v`) exists, but for
  assessment work the multi-read hash comparison below is the
  evidence you keep.

## 4. Verifying dumps — non-negotiable

A single read proves nothing. In-circuit reads fail silently.

1. Take **at least three independent reads**, reseating the clip
   between them.
2. Hash each one:

   ```bash
   sha256sum dump1.bin dump2.bin dump3.bin
   ls -l dump*.bin
   ```

3. Accept the dump only when **all hashes are identical and the size
   equals the datasheet capacity exactly**.
4. If hashes differ, compare where they differ
   (`cmp -l dump1.bin dump2.bin | head`) — differences clustered in
   one region suggest bus contention or a marginal clip contact;
   differences everywhere suggest a voltage or speed problem. Fix
   the physical setup; do not "vote" between bad dumps.
5. Sanity-check content: run `strings` / the analyser in this repo
   and confirm you see plausible bootloader text, not periodic
   garbage:

   ```bash
   python3 tools/fw_analyze.py --strings dump1.bin | head -100
   ```

6. Keep the verified dump read-only and work on copies:

   ```bash
   chmod 444 dump-verified.bin
   cp dump-verified.bin work.bin
   ```

## 5. What to do with a dump

A verified dump is raw bytes; structure comes from analysis:

- **Entropy map first.** High-entropy regions are compressed or
  encrypted payloads; low-entropy regions are code, text, and
  padding. `tools/fw_analyze.py` in this repo reports per-block
  entropy and signature offsets as the triage step.
- **Signature carving (binwalk-style).** Scan for embedded magic
  numbers — SquashFS (`hsqs`), JFFS2 nodes, gzip/xz streams, U-Boot
  uImage headers (`27 05 19 56`), device-tree blobs (`d0 0d fe ed`),
  PEM blocks — and carve each candidate region out for separate
  inspection. Tools like binwalk, unblob, and jefferson automate
  this; the concept matters more than the tool: *every hit is a
  hypothesis to verify*, because magic bytes also occur by chance
  inside compressed data.
- **Filesystem extraction.** Mount or extract SquashFS with
  `unsquashfs`, JFFS2 with jefferson, UBIFS with ubi_reader. Then
  audit the extracted root filesystem: `/etc/passwd` and
  `/etc/shadow`, init scripts, web-server configuration, update
  mechanisms, hardcoded credentials, private keys (search for
  `BEGIN.*PRIVATE KEY`), and setuid binaries.
- **Bootloader environment.** Search strings for `bootargs`,
  `mtdparts=`, and console parameters — the partition layout tells
  you how to split the dump into bootloader / kernel / rootfs /
  data regions, and the environment often contains the most
  security-relevant configuration on the device.
- **Compare across versions.** Diffing dumps from two firmware
  versions (e.g. with `diffoscope` or by extracting both) shows
  exactly what an update changed — the fastest route to finding
  both patched and newly introduced issues.

## 6. Pitfalls checklist

- **Voltage**: confirm the chip's voltage from the datasheet and
  measure your programmer's actual logic levels. 1.8 V chips are
  increasingly common and unforgiving.
- **Write-protect (/WP) and /HOLD pins**: if they are tied low or
  floating in-circuit, reads can fail or writes can be blocked.
  Know what your clip/programmer drives them to. For read-only
  assessment, that blocking is a feature — leave it alone unless
  you understand the circuit.
- **Status-register write protection**: many chips ship with block-
  protection bits and an OTP security register set. Even with a
  programmer attached, protected regions will refuse to erase or
  write until the status register is changed — record the register
  state before changing anything, on hardware you own.
- **/CS contention**: if the SoC is not held in reset, it may drive
  chip-select mid-read. Symptom: dumps that differ in bursts.
- **Clip contact**: oxidised legs and worn clips are the #1 cause of
  bad dumps. Clean, reseat, re-verify.
- **Counterfeit / remarked chips**: markings lie on grey-market
  parts. Trust the JEDEC ID flashrom reads over the printing.
- **Writing back**: never write to the original chip until you have
  a verified dump stored in two places and a recovery plan (a second
  chip, a socket, or a known-good programmer setup). A failed write
  to a sole boot flash is how boards become paperweights.
- **Encryption**: if the whole dump is uniformly high-entropy with
  no signatures or strings, the firmware may be encrypted at rest
  or the flash may be a different memory type (e.g. NAND with ECC /
  OOB data interleaved, which needs a different reader and ECC
  handling). Recognising that early saves hours.

## 7. Reporting

For each assessed device, record: chip marking and JEDEC ID, package
and access method (clip / desoldered), programmer and voltage used,
number of reads and their SHA-256 hashes, dump size vs. datasheet
capacity, the partition/signature map you derived, and what sensitive
material (if any) was recoverable without authentication. That record
is what turns "I read the flash" into a reproducible security finding.
