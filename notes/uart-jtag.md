# UART / JTAG Identification Methodology

How to find, identify, and safely interact with UART and JTAG debug
interfaces on a board you own or are authorised to assess. This is the
board-level starting point for most embedded hardware security work:
a UART console often gives you bootloader logs and sometimes a shell,
and JTAG/SWD gives you CPU-level debug access.

## Safety first

- Work on your own hardware, or hardware you have written authorisation
  to test. Debug interfaces bypass most software controls by design.
- Never connect a board to a programmer or adapter until you know the
  board's logic voltage. Connecting a 5 V adapter to a 1.8 V target
  can destroy it.
- Use ESD precautions, power the board from its normal supply unless a
  procedure specifically says otherwise, and current-limit bench
  supplies when powering a board yourself.

## 1. Visual inspection

Before powering anything:

1. Photograph both sides of the board at high resolution.
2. Look for unpopulated or populated header rows of 3–6 pins (UART
   candidate) or 10/14/20 pins (JTAG candidate), test points in a row,
   and silkscreen labels: `TX`, `RX`, `GND`, `3V3`, `TCK`, `TMS`,
   `TDI`, `TDO`, `TRST`, `SWDIO`, `SWCLK`, `DBG`, `CONSOLE`.
3. Note the main SoC part number and any SPI/I2C flash packages —
   datasheets for those parts tell you the CPU architecture, likely
   debug protocol (JTAG vs. ARM SWD), and logic voltage.
4. Look for obviously removed components near a header footprint —
   manufacturers sometimes depopulate pull-ups or series resistors to
   disable a debug port late in production.

Silkscreen is a hint, not proof. Verify every pin electrically.

## 2. Pin identification with a multimeter

Power the board off, then work in continuity / resistance mode first:

| Test | Expected result |
|---|---|
| Continuity to a known ground (USB shield, mounting hole, large ground pour) | Identifies **GND** — usually the pin with a solid beep and ~0 Ω |
| Resistance to the main supply rail | Identifies **VCC / VDD** — do **not** connect your adapter's VCC to it until you know the voltage; on most targets you should not power the board from the adapter at all |
| Resistance to ground on remaining pins | TX / clock lines are often pulled up (a few kΩ to tens of kΩ); RX / input lines are often higher impedance |

Then power the board on and switch to DC voltage mode:

- **VCC**: steady at the logic rail (commonly 3.3 V, 1.8 V, 2.5 V, or 5 V).
- **UART TX (from the board's point of view)**: idles high at the logic
  rail and dips during boot as log data is transmitted. On a multimeter
  you see an average voltage slightly below the rail during boot bursts.
- **UART RX**: usually idles high or floats near the rail, with no
  boot-time activity of its own.
- **JTAG TCK / SWCLK**: idle (low or high, steady) unless a debugger is
  actively clocking it.
- **JTAG TDO / SWDIO**: TDO changes only during debug transactions;
  SWDIO is bidirectional and idles in a defined state per the probe.

A pin that sits at 0 V, is not ground, and never moves is often an
enable, a reset line, or genuinely unused. Do not guess — move to a
logic analyser.

## 3. Confirming signals with a logic analyser

A cheap 24 MHz / 8-channel USB logic analyser (Saleae-style or clone)
plus PulseView / sigrok is enough for UART and slow JTAG work:

1. Connect ground first, then one probe per candidate pin.
2. Capture from power-on — boot logs are the highest-signal moment.
3. UART appears as bursts on a single channel, idle-high, with a clear
   start-bit pattern. JTAG appears as a clock channel (TCK) with
   synchronous activity on TMS/TDI/TDO.

sigrok / PulseView protocol decoders will decode UART once you supply
the baud rate, and can decode JTAG and SWD transfers as well.

## 4. Baud-rate detection

Standard rates cover almost everything: **115200** (by far the most
common for bootloaders and Linux consoles), then 57600, 38400, 9600,
921600, and occasionally 1500000.

Three ways to determine it, in order of reliability:

1. **Measure it.** On a logic analyser or oscilloscope, measure the
   shortest pulse width in a TX burst. Baud ≈ 1 / shortest pulse.
   A ~8.68 µs bit period is 115200 baud.
2. **Autobaud / brute force.** Tools such as a Bus Pirate, or a script
   cycling a USB-UART adapter through standard rates looking for
   printable ASCII, work — but garbage output at the wrong rate can
   look superficially structured, so confirm with sustained readable
   text (boot logs, a login prompt).
3. **Read the firmware.** If you already have a flash dump (see
   `spi-flash.md`), search the strings for `console=ttyS0,115200` or
   equivalent bootloader environment variables. This states the rate
   outright.

Also determine framing: 8 data bits, no parity, 1 stop bit (8N1) is
the overwhelming default. Confirm the logic level and whether the
signal is inverted (true RS-232 levels are inverted and ± voltage —
you need a MAX3232-style level shifter, not a TTL adapter, for a real
RS-232 port; most board headers are non-inverted TTL/CMOS).

## 5. Connecting to UART

- Adapter: any 3.3 V USB-UART bridge (FTDI FT232, CP2102, CH340) with
  selectable or confirmed voltage matching the target.
- Wiring is crossed: adapter **TX → board RX**, adapter **RX → board
  TX**, **GND → GND**. Do not connect adapter VCC to a self-powered
  board.
- Terminal: `screen /dev/ttyUSB0 115200`, `minicom`, `picocom`, or
  PuTTY. Disable hardware and software flow control unless the board
  is known to use RTS/CTS.
- Capture the full boot log to a file from a cold power-on. Bootloader
  prompts ("Hit any key to stop autoboot") have a short window —
  automate the keypress or hold the key before applying power.
- Record what the console gives you before trying to change anything:
  read-only observation first, interaction second.

## 6. JTAG chain discovery

JTAG (IEEE 1149.1) is a chain: multiple devices can be wired in series
on TDI → TDO, sharing TCK and TMS.

### Concepts

- **TAP controller**: a 16-state finite-state machine in each device,
  moved by TMS on rising TCK edges. Every JTAG interaction is TAP
  state navigation.
- **Instruction register (IR)** and **data registers (DR)**: shifting
  an instruction selects which data register is connected between
  TDI and TDO.
- **IDCODE**: an optional but near-universal 32-bit data register read
  after TAP reset if present. Bit 0 is always 1; it encodes version
  (bits 31–28), part number (27–12), and manufacturer ID (11–1,
  a JEDEC code where bit 0 of the bank is a continuation/parity bit).
- **BYPASS**: a mandatory 1-bit register. Counting bypass bits is how
  you determine chain length when a device has no IDCODE.

### Discovery workflow

1. Confirm voltages and identify TCK, TMS, TDI, TDO, and (if present)
   TRST and SRST, using the multimeter/analyser method above, the
   SoC datasheet, or a known reference design. Automated pin-finders
   (e.g. JTAGulator) sweep candidate pin assignments and watch for a
   valid IDCODE response — effective, but sweep only on hardware you
   can afford to stress, and never while other peripherals could be
   damaged by random toggling.
2. With OpenOCD and a supported probe (J-Link, FTDI-based adapter,
   CMSIS-DAP, ST-Link for SWD), start with autodetection:

   ```text
   openocd -f interface/ftdi.cfg -c "transport select jtag" \
           -c "adapter speed 1000" -c "init; scan_chain; shutdown"
   ```

   `scan_chain` reports each TAP position, its IDCODE (or bypass),
   and the IR length it was able to measure or was told to expect.
3. Keep the adapter speed low (100–1000 kHz) until the chain is
   stable; raise it later. Signal-integrity problems on flying leads
   are the most common cause of flaky scans.
4. Match IDCODE manufacturer/part fields against the physical chip
   markings and public IDCODE databases. A mismatch usually means
   wrong pin assignment, not an exotic chip.
5. For ARM parts, expect SWD to be the more useful transport even when
   JTAG pins exist: SWD needs only SWDIO + SWCLK (plus ground and
   reset), and OpenOCD / pyOCD can enumerate the Debug Port (DPIDR)
   and discover Access Ports on the internal bus.

### Common failure modes

- **All-ones / all-zero IDCODE**: wrong TDO pin, no power to the
  target, TCK too fast, or the port is disabled/fused off.
- **Chain length instability**: floating TMS/TDI, missing pull-ups,
  or ground not shared between probe and target.
- **IR capture mismatch**: OpenOCD reports expected vs. actual IR
  capture patterns — a real signal you have the wrong TAP order or
  an extra device in the chain.
- **Port present but CPU won't halt**: debug may be gated by lifecycle
  / fuse state, by a security subsystem that must authenticate first,
  or by firmware that reconfigures the pins as GPIO at boot. That is
  a finding in itself — record it, do not assume a wiring error.

## 7. Responsible assessment workflow

1. **Scope**: confirm ownership/authorisation and which interfaces
   are in scope.
2. **Document before touching**: photos, chip markings, measured
   voltages, pin maps with how each pin was identified.
3. **Observe**: passive logic-analyser capture and UART boot logs
   before transmitting anything.
4. **Interact minimally**: stop the bootloader, print its environment
   and help text, and record the command surface before using any
   write-capable command.
5. **Preserve originals**: if you dump flash, hash and back it up
   before any experiment (see `spi-flash.md`). Never write to a
   target you cannot restore.
6. **Report**: interface found, access level obtained (boot log only /
   bootloader shell / Linux console / CPU debug), whether the port
   appears intentionally enabled, and the remediation (disable or
   authenticate the port in production, blow the relevant fuses,
   remove population, require signed debug certificates where the
   silicon supports them).

The deliverable of this work is a defensible statement of what an
attacker with physical access and commodity tools can reach — which
is exactly what a hardware security review is for.
