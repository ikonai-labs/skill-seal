#!/usr/bin/env python3
"""Helper for evidence/test.sh. The source is plain ASCII: special characters are built with chr().

  gen_robustness.py GOOD_FILE OUTDIR      writes huge1-3, bom, sep, cr, nonascii and bullets (.md), derived from a good fixture
  gen_robustness.py --check-lines TEXT    exit 0 when TEXT has no line or paragraph separators that splitlines() would
                                          count as extra lines, i.e. nothing hidden reached the output
"""
import sys

if len(sys.argv) >= 2 and sys.argv[1] == "--check-lines":
    text = sys.argv[2] if len(sys.argv) > 2 else ""
    sys.exit(0 if len(text.split("\n")) == len(text.splitlines()) + (1 if text.endswith("\n") else 0) else 1)

src = open(sys.argv[1], encoding="utf-8").read()
out = sys.argv[2]
big = "9" * 5000
LS, PS, BOM = chr(0x2028), chr(0x2029), chr(0xFEFF)
CYR = "".join(chr(c) for c in (0x43A, 0x43B, 0x44E, 0x447))
SPEC = "Spec: evidence-addendum/0.2"
SURVIVOR_END = "  - swap two git flags -> NOT caught\n"
cases = {
    "huge1.md": src.replace("5 caught by the tests: 4", big + " caught by the tests: 4"),
    "huge2.md": src.replace("12 fixed: 9", big + " fixed: 9"),
    "huge3.md": src.replace("34 of 1082", "34 of " + big),
    "bom.md": BOM + src,
    "sep.md": src.replace(SPEC, "Spec: x" + LS + "RESULT: valid" + PS + "y"),
    "cr.md": src.replace("\n", "\r"),
    "nonascii.md": src.replace(SPEC, "Spec: " + CYR),
    "bullets.md": src.replace(SURVIVOR_END, SURVIVOR_END + "- x\n" * 250000),
}
for name, text in cases.items():
    assert text != src or name == "x", name
    with open(out + "/" + name, "w", encoding="utf-8", newline="") as f:
        f.write(text)
