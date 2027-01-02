#!/usr/bin/env python3
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def derived():
    with open(os.path.join(ROOT, "tools", "sample-output.txt")) as fh:
        out = fh.read()
    entropy = re.search(r"^Entropy:\s+([\d.]+)", out, re.M).group(1)
    strings = int(re.search(
        r"Printable strings \(min length 4\): (\d+) found", out).group(1))
    with open(os.path.join(ROOT, "samples", "sample_firmware.bin"),
              "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    return {"entropy": entropy, "strings": strings, "sha256": digest}


def drifts():
    d = derived()
    with open(os.path.join(ROOT, "README.md")) as fh:
        readme = fh.read()
    out = []
    m = re.search(r"Entropy:\s+([\d.]+) bits/byte", readme)
    if not m or m.group(1) != d["entropy"]:
        out.append({"path": "README.md",
                    "old": m.group(0) if m else "",
                    "new": "Entropy:     %s bits/byte" % d["entropy"],
                    "claim": "entropy"})
    m = re.search(r"Strings: \*\*(\d+) found\*\*", readme)
    if not m or int(m.group(1)) != d["strings"]:
        out.append({"path": "README.md",
                    "old": m.group(0) if m else "",
                    "new": "Strings: **%d found**" % d["strings"],
                    "claim": "strings"})
    m = re.search(r"SHA-256:\s+([0-9a-f]{64})", readme)
    if not m or m.group(1) != d["sha256"]:
        out.append({"path": "README.md",
                    "old": m.group(0) if m else "",
                    "new": "SHA-256:     %s" % d["sha256"],
                    "claim": "sha256"})
    return out


def main():
    d = drifts()
    score = 1000 - 100 * len(d)
    if not os.path.isfile(os.path.join(ROOT, "AUTONOMY.md")):
        score -= 25
    if len(sys.argv) > 1 and sys.argv[1] == "--edits":
        print(json.dumps([e for e in d if e["old"]]))
    else:
        print(score)
    return 0


if __name__ == "__main__":
    sys.exit(main())
