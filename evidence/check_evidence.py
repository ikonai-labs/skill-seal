#!/usr/bin/env python3
"""Validator for the Evidence Addendum, specification 0.2 (see spec/EVIDENCE-SPEC.md).

It checks that an EVIDENCE.md is well formed and consistent with itself. It does NOT check that the numbers
are true: nothing in the file is executed and no command named in it is re-run.

Usage: check_evidence.py [--strict] [--json] [--today YYYY-MM-DD] [--check-commit REPO] FILE
Exit:  0 valid, 1 invalid (errors, or warnings under --strict), 2 usage error or unreadable file.
Python 3.8+, standard library only.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import unicodedata

MAX_BYTES = 1048576
SPEC_ID = "evidence-addendum/0.2"
SECTION_TITLES = [
    "1. Checks and their health",
    "2. Real-data false positives",
    "3. Independent review",
    "4. Not verified",
]
HEADER_FIELDS = ["Spec", "Date (UTC)", "Subject", "Valid until"]
SECTION_FIELDS = {
    1: ["Tests run", "Mutations applied", "Survivor classification"],
    2: ["Corpus", "Flagged or refused", "Labelling", "Reading of the flagged items"],
    3: ["Reviewer", "Independence basis", "Method", "Findings", "Findings per round", "Re-review after fixes"],
    4: ["Declared before the run"],
}
NOTE = "Structure and internal consistency only; the numbers were not re-run."
# optional or specially handled fields that must not stay a template placeholder either
LOOSE_FIELDS = ("Findings per round", "Reading of the flagged items", "Re-review after fixes", "Declared before the run")

# Numbers are ASCII digits only and at most 9 digits, so int() cannot hit Python's digit limit and
# look-alike digits (fullwidth, Arabic-Indic) are not numbers.
RE_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
RE_COMMIT = re.compile(r"(?<![0-9A-Za-z])commit ([0-9a-f]{7,40})(?![0-9A-Za-z])")
RE_SHA256 = re.compile(r"(?<![0-9A-Za-z])sha256:[0-9a-f]{64}(?![0-9A-Za-z])")
RE_MUT = re.compile(r"^([0-9]{1,9})\s+caught by the tests:\s*([0-9]{1,9})(?![0-9])")
RE_MUT_ITEM = re.compile(r"->\s*(NOT caught|caught)(?![A-Za-z])")
RE_FP = re.compile(r"^([0-9]{1,9})\s+of\s+([0-9]{1,9})(?![0-9])")
RE_FINDINGS = re.compile(r"^([0-9]{1,9})\s+fixed:\s*([0-9]{1,9})\s+accepted with reason:\s*([0-9]{1,9})\s+open:\s*([0-9]{1,9})(?![0-9])")
RE_DECLARED_YES = re.compile(r"^yes \(commit ([0-9a-f]{7,40})\)")
RE_MARKER = re.compile(r"\b(measured|reported|judged)\b")
RE_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
DISCLAIMER = "This file is a record, not a certificate."


def clean(text, limit=160):
    """Make text from the file safe to print: no control, format or private-use characters."""
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch == "\t":
            out.append(" ")
        elif cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            out.append("?")
        else:
            out.append(ch)
    s = "".join(out)
    return s if len(s) <= limit else s[:limit] + "..."


MAX_SHOWN = 100  # diagnostics kept per kind; the rest are only counted, so a hostile file cannot flood the output


class Report(object):
    def __init__(self):
        self.errors = []
        self.warnings = []
        self.more_errors = 0
        self.more_warnings = 0

    def error(self, rule, line, msg):
        if len(self.errors) < MAX_SHOWN:
            self.errors.append((rule, line, msg))
        else:
            self.more_errors += 1

    def warn(self, rule, line, msg):
        if len(self.warnings) < MAX_SHOWN:
            self.warnings.append((rule, line, msg))
        else:
            self.more_warnings += 1


def emit(stream, text):
    """Write a line as UTF-8 whatever the stream's own encoding is (an ASCII stdout must not crash us)."""
    data = (text + "\n").encode("utf-8", "replace")
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        stream.write(data.decode("ascii", "replace"))


def starts_word(value, word):
    """True when value begins with `word` as a whole word (so 'nonexistent' does not start with 'none').
    The words are the lowercase literals of the specification: 'YES' is not 'yes'."""
    v = value.strip()
    return v.startswith(word) and (len(v) == len(word) or not v[len(word)].isalnum())


def is_not_done(value):
    return starts_word(value, "not done")


def is_placeholder(value):
    """A value that begins with '<' and ends with '>' is an unfilled template placeholder."""
    v = value.strip()
    return v.startswith("<") and v.endswith(">")


def split_lines(text):
    """Return a list of (lineno, text, in_fence). Fence lines themselves count as in_fence.
    Fences follow CommonMark: a closing fence uses the same character, is at least as long as the opening
    one, and carries nothing but spaces after it. A block that starts with an HTML comment opener at the start of
    a line is ignored up to the line that holds the closer. Line endings are LF, CRLF or CR."""
    out = []
    fence_char = None
    fence_len = 0
    in_comment = False
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    for i, raw in enumerate(text.split("\n"), 1):
        line = raw
        if in_comment:
            if "-->" in line:
                in_comment = False
            out.append((i, line, True))
            continue
        if fence_char is None and line.lstrip().startswith("<!--"):
            if "-->" not in line.lstrip()[4:]:
                in_comment = True
            out.append((i, line, True))
            continue
        m = RE_FENCE.match(line)
        if m:
            run, rest = m.group(1), m.group(2)
            if fence_char is None:
                if not (run[0] == "`" and "`" in rest):
                    fence_char, fence_len = run[0], len(run)
            elif run[0] == fence_char and len(run) >= fence_len and not rest.strip():
                fence_char, fence_len = None, 0
            out.append((i, line, True))
            continue
        out.append((i, line, fence_char is not None))
    return out


def parse_region(lines, names):
    """Fields (name -> (lineno, value)) and bullet items [(lineno, text)] of a region of (lineno, text) pairs."""
    fields = {}
    bullets = []
    dups = []
    current = None
    for lineno, line in lines:
        stripped = line.strip()
        if stripped.startswith("- "):
            bullets.append((lineno, stripped[2:].strip()))
            current = None
            continue
        matched = None
        if not line.startswith(" ") and not line.startswith("\t"):
            for name in names:
                prefix = name + ":"
                if line.startswith(prefix):
                    matched = name
                    break
        if matched:
            if matched not in fields:
                fields[matched] = [lineno, line[len(matched) + 1:].strip()]
                current = matched
            else:
                dups.append((matched, lineno))
                current = None
            continue
        if current and (line.startswith("  ") or line.startswith("\t")) and stripped:
            fields[current][1] = (fields[current][1] + " " + stripped).strip()
        elif not stripped:
            current = None
        else:
            current = None
    return fields, bullets, dups


def parse_date(value):
    if not RE_DATE.match(value):
        return None
    try:
        return datetime.date(int(value[0:4]), int(value[5:7]), int(value[8:10]))
    except ValueError:
        return None


def validate(text, today):
    rep = Report()
    all_lines = split_lines(text)
    body = [(n, t) for (n, t, fenced) in all_lines if not fenced]

    # headings
    headings = [(n, t[3:].strip()) for (n, t) in body if t.startswith("## ")]
    first_heading_line = headings[0][0] if headings else None
    header = [(n, t) for (n, t) in body if first_heading_line is None or n < first_heading_line]

    # title
    title_line = None
    for n, t in header:
        if t.strip():
            title_line = (n, t)
            break
    if not title_line or not title_line[1].startswith("# Evidence:") or not title_line[1][len("# Evidence:"):].strip():
        rep.error("R-TITLE", title_line[0] if title_line else 1,
                  "the first non-empty line must be '# Evidence: <name> <version or commit>'")

    hfields, _, hdups = parse_region(header, HEADER_FIELDS)
    for name, ln in hdups:
        rep.error("R-DUPLICATE", ln, "field '%s:' appears more than once" % name)

    # Spec
    if "Spec" not in hfields:
        rep.error("R-SPEC", 1, "missing 'Spec: %s'" % SPEC_ID)
    elif hfields["Spec"][1].strip() != SPEC_ID:
        rep.error("R-SPEC", hfields["Spec"][0], "Spec must be exactly '%s', found '%s'" % (SPEC_ID, clean(hfields["Spec"][1], 40)))

    # Date
    date = None
    if "Date (UTC)" not in hfields:
        rep.error("R-DATE", 1, "missing 'Date (UTC): YYYY-MM-DD'")
    else:
        ln, val = hfields["Date (UTC)"]
        date = parse_date(val.strip())
        if date is None:
            rep.error("R-DATE", ln, "Date (UTC) must be a real date written YYYY-MM-DD")
        elif date > today:
            rep.error("R-DATE", ln, "Date (UTC) is in the future (%s > %s)" % (date.isoformat(), today.isoformat()))

    # Subject
    subject_sha = None
    if "Subject" not in hfields:
        rep.error("R-SUBJECT", 1, "missing 'Subject:' that names 'commit <hex>' or 'sha256:<64 hex>'")
    else:
        ln, val = hfields["Subject"]
        m = RE_COMMIT.search(val)
        if m:
            subject_sha = m.group(1)
        elif not RE_SHA256.search(val):
            rep.error("R-SUBJECT", ln, "Subject must contain 'commit <7-40 lowercase hex>' or 'sha256:<64 lowercase hex>'")

    # Valid until
    if "Valid until" not in hfields:
        rep.warn("W-EXPIRY", 1, "no 'Valid until: YYYY-MM-DD'; evidence without an expiry goes stale unnoticed")
    else:
        ln, val = hfields["Valid until"]
        vu = parse_date(val.strip())
        if vu is None:
            rep.error("R-DATE", ln, "Valid until must be a real date written YYYY-MM-DD")
        elif date is not None and vu < date:
            rep.error("R-DATE", ln, "Valid until is before Date (UTC)")
        elif vu < today:
            rep.warn("W-EXPIRY", ln, "this evidence expired on %s" % vu.isoformat())

    # disclaimer
    if not any(t.startswith(DISCLAIMER) for (n, t) in body):
        rep.error("R-DISCLAIMER", 1, "a line outside code blocks and comments must begin, at column 0, with 'This file is a record, not a certificate.'")

    # sections
    order = []
    for i, title in enumerate(SECTION_TITLES, 1):
        idx = [k for k, (n, h) in enumerate(headings) if h == title]
        if len(idx) > 1:
            rep.error("R-SECTIONS", headings[idx[1]][0], "heading '## %s' appears more than once" % title)
        order.append(idx[0] if idx else None)
    missing = [SECTION_TITLES[i] for i in range(4) if order[i] is None]
    for title in missing:
        rep.error("R-SECTIONS", 1, "missing section heading '## %s'" % title)
    present = [o for o in order if o is not None]
    if present != sorted(present):
        rep.error("R-SECTIONS", 1, "sections must appear in the order 1, 2, 3, 4")

    regions = {}
    for i in range(4):
        if order[i] is None:
            continue
        start = headings[order[i]][0]
        later = [n for (n, h) in headings if n > start]
        end = later[0] if later else None
        regions[i + 1] = [(n, t) for (n, t) in body if n > start and (end is None or n < end)]

    parsed = {}
    for sec, region in regions.items():
        parsed[sec] = parse_region(region, SECTION_FIELDS[sec])
        for name, ln in parsed[sec][2]:
            rep.error("R-DUPLICATE", ln, "field '%s:' appears more than once in section %d" % (name, sec))
        for name, (ln, val) in parsed[sec][0].items():
            if not val.strip():
                rep.error("R-FIELD", ln, "'%s' is empty; write 'not done' if it cannot be filled" % name)
            elif name in LOOSE_FIELDS and is_placeholder(val):
                rep.error("R-PLACEHOLDER", ln, "'%s' still holds a template placeholder" % name)

    def need(sec, name, rule="R-FIELD"):
        if sec not in parsed:
            return None
        f = parsed[sec][0]
        if name not in f:
            rep.error(rule, headings[order[sec - 1]][0], "section %d: missing field '%s:' (write 'not done' if it cannot be filled)" % (sec, name))
            return None
        ln, val = f[name]
        if not val.strip():
            return None
        if is_placeholder(val):
            rep.error("R-PLACEHOLDER", ln, "'%s' still holds a template placeholder" % name)
            return None
        return ln, val

    # markers (sections 1 to 3)
    for sec in (1, 2, 3):
        if sec not in parsed:
            continue
        for name, (ln, val) in parsed[sec][0].items():
            if is_not_done(val) or is_placeholder(val):
                continue
            if re.search(r"\d", val) and not RE_MARKER.search(val):
                rep.warn("W-NO-MARKER", ln, "'%s' has a number but none of measured / reported / judged; it is read as judged" % name)

    # section 1
    if 1 in parsed:
        need(1, "Tests run")
        mut = need(1, "Mutations applied")
        bullets = parsed[1][1]
        n_applied = k_caught = None
        if mut:
            ln, val = mut
            if not is_not_done(val):
                m = RE_MUT.match(val.strip())
                if not m:
                    rep.error("R-FIELD", ln, "'Mutations applied' must read '<n> caught by the tests: <k>' or 'not done'")
                else:
                    n_applied, k_caught = int(m.group(1)), int(m.group(2))
                    if k_caught > n_applied:
                        rep.error("R-MUT-RANGE", ln, "caught (%d) is larger than applied (%d)" % (k_caught, n_applied))
                        n_applied = k_caught = None
        if n_applied is not None and k_caught < n_applied:
            surv = parsed[1][0].get("Survivor classification")
            if surv is None:
                rep.error("R-SURVIVOR", mut[0], "%d mutation(s) survived: add 'Survivor classification:' (equivalent, real or undetermined, and why)" % (n_applied - k_caught))
            elif is_not_done(surv[1]):
                pass
            elif is_placeholder(surv[1]):
                rep.error("R-PLACEHOLDER", surv[0], "'Survivor classification' still holds a template placeholder")
            elif starts_word(surv[1], "none") or starts_word(surv[1], "nothing"):
                rep.error("R-SURVIVOR", surv[0], "says nothing survived but %d mutation(s) survived" % (n_applied - k_caught))
            elif len(surv[1].split()) < 3:
                rep.error("R-SURVIVOR", surv[0], "'Survivor classification' must say how the survivors were judged and why (at least three words)")
        if bullets:
            if n_applied is None:
                rep.error("R-MUT-LIST", bullets[0][0], "a mutation list is given but 'Mutations applied' is 'not done' or invalid")
            else:
                items = []
                for ln, t in bullets:
                    m = RE_MUT_ITEM.search(t)
                    if not m:
                        rep.error("R-MUT-LIST", ln, "list item must end with '-> caught' or '-> NOT caught'")
                    else:
                        items.append(m.group(1))
                if len(items) + 0 != n_applied and len(items) == len(bullets):
                    rep.error("R-MUT-LIST", bullets[0][0], "the list has %d item(s) but %d mutation(s) were applied" % (len(items), n_applied))
                elif len(items) == len(bullets):
                    not_caught = len([x for x in items if x == "NOT caught"])
                    if not_caught != n_applied - k_caught:
                        rep.error("R-MUT-LIST", bullets[0][0], "the list has %d 'NOT caught' item(s) but applied - caught = %d" % (not_caught, n_applied - k_caught))

    # section 2
    if 2 in parsed:
        corpus = need(2, "Corpus")
        if corpus and not is_not_done(corpus[1]):
            low = corpus[1].lower()
            if "synthetic" in low and not re.search(r"\breal\b", low):
                rep.error("R-SYNTHETIC", corpus[0], "a synthetic-only corpus does not satisfy this section; write 'not done'")
        fl = need(2, "Flagged or refused")
        if fl and not is_not_done(fl[1]):
            m = RE_FP.match(fl[1].strip())
            if not m:
                rep.error("R-FP-RANGE", fl[0], "'Flagged or refused' must read '<n> of <N>' or 'not done'")
            else:
                a, b = int(m.group(1)), int(m.group(2))
                if b < 1 or a > b:
                    rep.error("R-FP-RANGE", fl[0], "need N >= 1 and n <= N, found %d of %d" % (a, b))
        need(2, "Labelling", "R-LABELLING")

    # section 3
    if 3 in parsed:
        rev = need(3, "Reviewer")
        ind = need(3, "Independence basis", "R-INDEP")
        meth = need(3, "Method")
        fnd = need(3, "Findings")
        none_reviewer = bool(rev and starts_word(rev[1], "none"))
        if none_reviewer:
            if ind and not starts_word(ind[1], "none"):
                rep.error("R-INDEP", ind[0], "Reviewer is 'none' so 'Independence basis' must be 'none'")
            for item, name in ((meth, "Method"), (fnd, "Findings")):
                if item and not (is_not_done(item[1]) or starts_word(item[1], "none")):
                    rep.error("R-REV-NONE", item[0], "Reviewer is 'none' so '%s' must be 'not done' or 'none'" % name)
        if fnd and not is_not_done(fnd[1]) and not none_reviewer:
            m = RE_FINDINGS.match(fnd[1].strip())
            if not m:
                rep.error("R-REV-SUM", fnd[0], "'Findings' must read '<n> fixed: <a> accepted with reason: <b> open: <c>' or 'not done'")
            else:
                n, a, b, c = [int(x) for x in m.groups()]
                if n != a + b + c:
                    rep.error("R-REV-SUM", fnd[0], "findings %d is not fixed %d + accepted %d + open %d" % (n, a, b, c))
        rr = parsed[3][0].get("Re-review after fixes")
        if rr:
            v = rr[1]
            if not v.strip() or is_placeholder(v):
                pass  # already reported as empty or as a placeholder
            elif starts_word(v, "no"):
                rep.warn("W-NO-REREVIEW", rr[0], "fixes were not re-reviewed")
            elif not starts_word(v, "yes"):
                rep.error("R-FIELD", rr[0], "'Re-review after fixes' must be 'yes' or 'no'")

    # section 4
    if 4 in parsed:
        fields, bullets, _ = parsed[4]
        decl = fields.get("Declared before the run")
        if decl is None:
            rep.error("R-DECLARED", headings[order[3]][0], "missing 'Declared before the run: yes (commit <hex>) | no'")
        else:
            v = decl[1].strip()
            if not v or is_placeholder(v):
                pass  # already reported as empty or as a placeholder
            elif RE_DECLARED_YES.match(v):
                pass
            elif starts_word(v, "no"):
                rep.warn("W-NOT-DECLARED", decl[0], "the not-verified list was not committed before the run")
            else:
                rep.error("R-DECLARED", decl[0], "must read 'yes (commit <7-40 lowercase hex>)' or 'no'")
        good = []
        for ln, t in bullets:
            if is_placeholder(t):
                rep.error("R-PLACEHOLDER", ln, "a not-verified item is still a template placeholder")
            elif len(t) < 3:
                rep.error("R-NOT-VERIFIED", ln, "a not-verified item is too short to say anything")
            else:
                good.append(t)
        if not bullets:
            rep.error("R-NOT-VERIFIED", headings[order[3]][0], "section 4 needs at least one '- ' item; an empty list means nothing was thought about")
        elif good and not [t for t in good if not (starts_word(t, "none") or starts_word(t, "nothing") or t.strip() in ("n/a", "N/A"))]:
            rep.error("R-NOT-VERIFIED", bullets[0][0], "every item says that nothing was left unchecked; list what was not verified")

    return rep, subject_sha


def check_commit(repo, sha):
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        r = subprocess.run(["git", "-C", repo, "cat-file", "-e", sha + "^{commit}"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.returncode == 0


def main(argv):
    ap = argparse.ArgumentParser(prog="check_evidence.py", description="Validate an EVIDENCE.md (Evidence Addendum 0.2).")
    ap.add_argument("file")
    ap.add_argument("--strict", action="store_true", help="treat warnings as errors")
    ap.add_argument("--json", action="store_true", help="print one JSON object instead of text")
    ap.add_argument("--today", help="YYYY-MM-DD, for reproducible runs (default: today, UTC)")
    ap.add_argument("--check-commit", metavar="REPO", help="also confirm that the commit named in Subject exists in REPO")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code not in (0, None) else 0

    if args.today:
        today = parse_date(args.today)
        if today is None:
            emit(sys.stderr, "--today must be YYYY-MM-DD")
            return 2
    else:
        today = datetime.datetime.now(datetime.timezone.utc).date()

    try:
        with open(args.file, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except OSError as e:
        emit(sys.stderr, "cannot read %s: %s" % (clean(args.file), clean(e.strerror or "error")))
        return 2

    rep = Report()
    subject_sha = None
    if len(raw) > MAX_BYTES:
        rep.error("R-SIZE", 1, "file is larger than 1 MiB")
    else:
        try:
            text = raw.decode("utf-8")
            if text.startswith("\ufeff"):
                text = text[1:]
        except UnicodeDecodeError:
            rep.error("R-ENCODING", 1, "file is not valid UTF-8")
            text = None
        if text is not None:
            rep, subject_sha = validate(text, today)
            if args.check_commit and subject_sha:
                ok = check_commit(args.check_commit, subject_sha)
                if ok is None:
                    emit(sys.stderr, "git is not available for --check-commit")
                    return 2
                if not ok:
                    rep.error("R-COMMIT-EXISTS", 1, "commit %s was not found in %s" % (subject_sha, clean(args.check_commit, 80)))

    errors = sorted(rep.errors, key=lambda x: (x[1], x[0]))
    warnings = sorted(rep.warnings, key=lambda x: (x[1], x[0]))
    invalid = bool(errors) or (args.strict and (bool(warnings) or rep.more_warnings > 0))

    more_e, more_w = rep.more_errors, rep.more_warnings
    n_err = len(errors) + more_e
    n_warn = len(warnings) + more_w
    if args.json:
        out = {
            "spec": SPEC_ID,
            "valid": not invalid,
            "errors": [{"id": r, "line": l, "message": clean(m)} for (r, l, m) in errors],
            "warnings": [{"id": r, "line": l, "message": clean(m)} for (r, l, m) in warnings],
            "not_shown": {"errors": more_e, "warnings": more_w},
            "note": NOTE,
        }
        emit(sys.stdout, json.dumps(out, indent=2))
    else:
        for r, l, m in errors:
            emit(sys.stdout, "ERROR %s line %d: %s" % (r, l, clean(m)))
        for r, l, m in warnings:
            emit(sys.stdout, "WARN %s line %d: %s" % (r, l, clean(m)))
        if more_e or more_w:
            emit(sys.stdout, "NOTE %d more error(s) and %d more warning(s) not shown" % (more_e, more_w))
        if invalid:
            emit(sys.stdout, "RESULT: INVALID, %d error(s), %d warning(s)%s. %s" % (
                n_err, n_warn, " (warnings count under --strict)" if not n_err else "", NOTE))
        else:
            emit(sys.stdout, "RESULT: valid, %d warning(s). %s" % (n_warn, NOTE))
    return 1 if invalid else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
