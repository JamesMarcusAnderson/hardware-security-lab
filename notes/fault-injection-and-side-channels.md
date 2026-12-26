# Fault Injection and Side-Channel Analysis — Research Notes

Conceptual notes from the public literature, for understanding attack
classes that hardware security roles (secure silicon, product security,
evaluation labs) are expected to reason about and defend against.

**Scope:** this document explains *what these attacks are, what they
have publicly been shown to do, and how products defend against them*.
It deliberately contains no step-by-step procedure for attacking any
specific real product, no target-specific timing or parameter values,
and no bypass instructions. The framing is the one used in published
papers, conference talks, vendor security documentation, and
certification schemes such as Common Criteria / EMVCo, where these
techniques are part of the standard evaluation methodology.

## 1. Why physical attacks matter

Software security assumes the CPU executes the program as written,
in order, and that secrets do not leak except through intended
outputs. Physical attacks break both assumptions:

- **Fault injection** makes the hardware mis-execute — skip an
  instruction, corrupt a value, misread memory — at a chosen moment.
- **Side-channel analysis** observes physical side effects of
  computation — power draw, electromagnetic emanation, timing — that
  correlate with secret data.

Both are in scope for any product whose threat model includes an
attacker holding the device: payment terminals, secure elements,
game consoles, automotive controllers, phones with on-device secrets,
and locked-down IoT hardware.

## 2. Fault injection

### 2.1 Voltage glitching

Momentarily driving a device's supply outside its nominal range
(dropping it, spiking it, or crowding the regulator) during a chosen
instruction window can cause setup/hold-time violations in the CPU.
Published effects include skipped instructions, corrupted register
loads, and mis-decoded opcodes. The classic security consequence is
turning a single conditional branch — "if signature valid, then
boot" — into a coin flip that sometimes lands on the wrong side.

Public literature: the technique has been documented since the
smartcard era (e.g. Anderson & Kuhn's work on tamper resistance in
the 1990s) and is a standard chapter in modern hardware-security
texts. The community-maintained **chip.fail** resource catalogues
publicly disclosed fault-injection results against real products,
and is a useful index of what has been demonstrated and disclosed
responsibly.

### 2.2 Clock glitching

Substituting or disturbing the target's clock for one or a few cycles
— an over-short cycle, an extra edge — produces the same class of
timing violations as voltage glitching, localised in time rather than
in supply. It requires control of the target's clock source, so it
applies mainly where the clock is external or can be influenced.

### 2.3 Electromagnetic fault injection (EMFI)

A short, intense electromagnetic pulse induced in a coil placed near
the die couples current into a localised region of the silicon. The
appeal in the published research is spatial selectivity: faults can
be biased toward one block (a CPU core, a crypto accelerator) without
disturbing the whole chip, and no electrical contact with the power
rail is required. Research platforms and papers from academic groups
and labs such as Riscure (now part of Keysight) document EMFI against
microcontrollers and SoCs, including secure-boot and debug-lock
targets, at a methodological level.

### 2.4 Optical / laser fault injection

Focused light on decapsulated silicon generates photocurrents that
can flip bits in registers, SRAM, or logic. It is the most precise
and most lab-intensive technique (it requires package opening and a
microscope/laser station) and features prominently in high-assurance
evaluations of smartcards and secure elements. Sergei Skorobogatov's
published work is a standard reference for optical techniques and for
the semi-invasive attack category generally.

### 2.5 What the public record shows, at a high level

Well-known *disclosed* examples frequently cited in the literature
include:

- Fault-injection research against secure-boot flows, where a single
  glitched comparison or loop counter changed the boot decision —
  the recurring lesson is that a security decision resting on one
  unprotected branch is fragile.
- Published glitching work on consumer devices catalogued at
  chip.fail and presented at conferences such as Black Hat, DEF CON,
  and Hardwear.io, typically disclosed with vendor coordination or
  against end-of-life products.
- The long smartcard tradition: payment and ID chips have been
  evaluated against glitching under EMVCo and Common Criteria
  schemes for decades, which is why countermeasures below are
  standard in that industry.

The transferable point is not any individual result; it is that
*if a secret or a security decision can be reached by corrupting one
instruction, a motivated physical attacker should be assumed able
to corrupt that instruction eventually*, because glitching is a
statistical process repeated thousands of times.

## 3. Side-channel analysis

### 3.1 Timing analysis

If execution time depends on secret data — early-exit comparisons,
data-dependent branches, cache behaviour — an observer who can
measure time learns the secret incrementally. Paul Kocher's 1996
paper introduced timing attacks on Diffie–Hellman, RSA, and DSS
implementations and remains the canonical reference. The defence
(constant-time code) is now a baseline expectation in cryptographic
libraries.

### 3.2 Simple power analysis (SPA)

A single power-consumption trace of a device executing cryptography
can visually reveal structure: the sequence of operations in an RSA
square-and-multiply, for example, differs visibly between the
"bit = 0" and "bit = 1" paths in a naive implementation. SPA is
primarily an argument for not letting secret-dependent control flow
exist in the first place.

### 3.3 Differential power analysis (DPA)

Kocher, Jaffe, and Jun (1999) showed that *statistical* analysis
over many power traces can recover key material even when a single
trace shows nothing obvious: hypothesise a small piece of the key,
predict an intermediate value for each trace, and correlate the
prediction with measured consumption (often modelled as Hamming
weight / Hamming distance of the value on a bus or in a register).
The correct key hypothesis correlates; the wrong ones wash out.
Correlation power analysis (CPA), using the Pearson correlation
coefficient against a leakage model, is the form most commonly taught
and used today. The same statistical approach applies to
electromagnetic emanations (DEMA) when a probe over the die gives a
cleaner signal than the power rail.

Key ideas a defender must internalise:

- Leakage is usually a property of *implementations*, not algorithms:
  AES is not "broken by DPA"; an unprotected software or hardware
  implementation of AES leaks.
- Trace count is the attacker's budget: good implementations push
  the required number of traces from thousands into the millions or
  make the signal unmeasurable in practice.
- Evaluation labs quantify this with leakage-detection methodology
  such as TVLA (test vector leakage assessment) — a statistical
  "does anything leak at all" test run before attempting key recovery.

### 3.4 Higher-order and profiled attacks (concepts)

Masking splits secrets into random shares so first-order statistics
reveal nothing; higher-order attacks combine leakage from multiple
points in the computation. Profiled attacks (including template
attacks and, in recent literature, machine-learning-based analysis)
build a leakage model on an identical open device, then apply it to
the target. These are named here so the vocabulary is familiar;
their details belong to the papers and textbooks cited below.

## 4. Defences

### Software / firmware level

- **Constant-time, branch-free cryptographic code**; no secret-
  dependent memory indexing where caches are observable.
- **Redundant security checks**: verify a signature or a lock state
  more than once, in different code, with the results combined so a
  single fault cannot flip the outcome; check the *same* decision
  again after acting on it.
- **Randomised delays and dummy operations** to destroy the attacker's
  ability to align a fault or a trace to a precise instruction —
  a mitigation that raises cost, not a proof of security.
- **Fail secure**: on any inconsistency (bad counter, impossible
  state, failed integrity check), default to the locked state, and
  make security-critical counters monotonic and integrity-protected.
- **Masking / blinding** in cryptographic implementations (e.g. RSA
  message blinding, AES masking schemes) so intermediates are
  decorrelated from the real secret.

### Silicon / hardware level

- **Voltage, clock, temperature, and light sensors** that detect
  out-of-spec conditions and reset or zeroise the device.
- **Glitch-resistant design**: dual-rail / asynchronous logic styles,
  error-detecting computation, hardened state machines that encode
  states so a single bit flip lands in an invalid (locking) state
  rather than an unlocked one.
- **Active shield meshes** over the die surface that detect probing
  and decapsulation attempts.
- **True random number generators** with health testing — masking,
  blinding, and randomised delays are only as good as their entropy
  source.
- **Secure boot with hardware root of trust**, so even a successful
  runtime fault does not persist across reset or substitute unsigned
  code permanently.

### Process level

- Include physical attacks in the threat model from the start;
  retrofitting countermeasures onto finished silicon is not possible.
- Budget for independent evaluation (Common Criteria with AVA_VAN.5,
  EMVCo, FIPS 140-3 physical-security levels, SESIP) where the
  product's claims warrant it.
- Design the debug lifecycle alongside the security architecture:
  how debug is authenticated, how RMA re-opens a device without
  creating a universal bypass, and how keys are provisioned and
  destroyed. (See `uart-jtag.md` for the interface side of this.)

## 5. How to study this legitimately

- Read the primary literature: Kocher (1996, timing); Kocher, Jaffe
  & Jun (1999, DPA); Anderson & Kuhn (tamper resistance); Skorobogatov
  (semi-invasive attacks); the CHES workshop proceedings for current
  work.
- Follow the public disclosure record at **chip.fail** and talks from
  Hardwear.io, Black Hat, and DEF CON's hardware hacking villages.
- Practise evaluation methodology on open, purpose-built training
  targets (e.g. the ChipWhisperer ecosystem from NewAE Technology,
  which is designed and sold explicitly for learning side-channel
  analysis and glitching on its own target boards) and on your own
  devices — never on third-party products holding other people's data.
- Study the defence side in vendor security documentation for secure
  elements and modern SoCs, and in certification reports, which
  describe evaluated countermeasures in unusual detail.

## 6. Summary

Fault injection asks, "what happens if the hardware lies to the
software once?" Side-channel analysis asks, "what does the hardware
tell an observer while it computes?" A hardware security engineer
is expected to be able to state a product's exposure to both, name
the countermeasures present (or missing), and point to the public
evaluation evidence. These notes are the conceptual map; the papers
above are the territory.
