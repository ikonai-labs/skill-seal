#!/usr/bin/env bash
# Tests for the Evidence Addendum validator. The fixtures in evidence/fixtures/ are the conformance suite:
#   good/  must be accepted (exit 0)
#   bad/   must be rejected (exit 1) and the report must name the rule that is in the file name before "__"
#   warn/  must be accepted (exit 0) and the report must name the warning in the file name before "__"
# Works with bash 3.2 (macOS) and bash 5.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
CHK="python3 $HERE/check_evidence.py"
FIX="$HERE/fixtures"
TODAY="2026-12-15"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
pass=0; fail=0
ok()  { pass=$((pass+1)); printf 'PASS %s\n' "$1"; }
bad() { fail=$((fail+1)); printf 'FAIL %s\n' "$1"; }

for f in "$FIX"/good/*.md; do
  n=$(basename "$f")
  out=$($CHK --today "$TODAY" --strict "$f" 2>&1); rc=$?
  if [ "$rc" = 0 ] && ! printf '%s\n' "$out" | grep -qE '^(ERROR|WARN)'; then ok "good/$n accepted, no warnings"; else bad "good/$n accepted, no warnings (rc=$rc) $out"; fi
done

for f in "$FIX"/bad/*.md; do
  n=$(basename "$f"); rule="${n%%__*}"
  out=$($CHK --today "$TODAY" "$f" 2>&1); rc=$?
  if [ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q "^ERROR $rule "; then ok "bad/$n rejected with $rule"; else bad "bad/$n rejected with $rule (rc=$rc) $out"; fi
done

for f in "$FIX"/warn/*.md; do
  n=$(basename "$f"); rule="${n%%__*}"
  out=$($CHK --today "$TODAY" "$f" 2>&1); rc=$?
  if [ "$rc" = 0 ] && printf '%s\n' "$out" | grep -q "^WARN $rule "; then ok "warn/$n accepted with $rule"; else bad "warn/$n accepted with $rule (rc=$rc) $out"; fi
  $CHK --today "$TODAY" --strict "$f" >/dev/null 2>&1; rc=$?
  if [ "$rc" = 1 ]; then ok "warn/$n rejected under --strict"; else bad "warn/$n rejected under --strict (rc=$rc)"; fi
done

# every rule named in the spec has at least one bad or warn fixture
for rule in $(grep -oE '\b(R|W)-[A-Z][A-Z-]*' "$HERE/../spec/EVIDENCE-SPEC.md" | sort -u); do
  case "$rule" in R-COMMIT-EXISTS|R-SIZE|R-ENCODING) continue;; esac
  found=0
  for p in "$FIX"/bad/"$rule"__* "$FIX"/warn/"$rule"__*; do [ -e "$p" ] && found=1; done
  if [ "$found" = 1 ]; then ok "rule $rule has a fixture"; else bad "rule $rule has no fixture"; fi
done

# robustness: size, encoding, control characters, missing file, usage
head -c 1100000 /dev/zero | tr '\0' 'a' > "$T/big.md"
out=$($CHK --today "$TODAY" "$T/big.md" 2>&1); rc=$?
if [ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q '^ERROR R-SIZE '; then ok "file over 1 MiB rejected (R-SIZE)"; else bad "file over 1 MiB rejected (rc=$rc)"; fi
printf '# Evidence: x 1\n\377\376\n' > "$T/bin.md"
out=$($CHK --today "$TODAY" "$T/bin.md" 2>&1); rc=$?
if [ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q '^ERROR R-ENCODING '; then ok "invalid UTF-8 rejected (R-ENCODING)"; else bad "invalid UTF-8 rejected (rc=$rc)"; fi
out=$($CHK "$T/does-not-exist.md" 2>&1); rc=$?
if [ "$rc" = 2 ]; then ok "missing file exits 2"; else bad "missing file exits 2 (rc=$rc)"; fi
out=$($CHK 2>&1); rc=$?
if [ "$rc" = 2 ]; then ok "no argument exits 2"; else bad "no argument exits 2 (rc=$rc)"; fi

# control characters from the file never reach the terminal
python3 - "$FIX/good/full.md" "$T/esc.md" <<'PY'
import sys
s = open(sys.argv[1], encoding="utf-8").read()
s = s.replace("Spec: evidence-addendum/0.2", "Spec: \x1b[2J\x1b]0;pwned\x07evil")
open(sys.argv[2], "w", encoding="utf-8").write(s)
PY
out=$($CHK --today "$TODAY" "$T/esc.md" 2>&1); rc=$?
if [ "$rc" = 1 ] && ! printf '%s' "$out" | grep -q "$(printf '\033')" && ! printf '%s' "$out" | grep -q "$(printf '\007')"; then ok "escape characters are not echoed"; else bad "escape characters are not echoed (rc=$rc)"; fi

# JSON output parses and agrees with the exit code
$CHK --today "$TODAY" --json "$FIX/bad/R-REV-SUM__does-not-add-up.md" > "$T/j.json" 2>&1; rc=$?
if python3 -c "import json,sys; d=json.load(open('$T/j.json')); assert d['valid'] is False and d['errors'][0]['id']=='R-REV-SUM'" 2>/dev/null && [ "$rc" = 1 ]; then ok "--json agrees with exit code"; else bad "--json agrees with exit code (rc=$rc)"; fi
$CHK --today "$TODAY" --json "$FIX/good/full.md" > "$T/j2.json" 2>&1; rc=$?
if python3 -c "import json; d=json.load(open('$T/j2.json')); assert d['valid'] is True and d['errors']==[]" 2>/dev/null && [ "$rc" = 0 ]; then ok "--json valid file"; else bad "--json valid file (rc=$rc)"; fi

# the validator says out loud that it checked structure only
out=$($CHK --today "$TODAY" "$FIX/good/full.md" 2>&1)
if printf '%s\n' "$out" | grep -q 'not re-run'; then ok "result line says the numbers were not re-run"; else bad "result line says the numbers were not re-run"; fi

# --check-commit: a commit that exists, one that does not
if command -v git >/dev/null 2>&1; then
  ( cd "$T" && git init -q repo && cd repo && git -c user.name=t -c user.email=t@t commit -q --allow-empty -m m ) >/dev/null 2>&1
  sha=$(git -C "$T/repo" rev-parse --short=12 HEAD)
  sed "s/1a2b3c4d5e6f/$sha/; s/yes (commit 1a2b3c4)/yes (commit $sha)/" "$FIX/good/full.md" > "$T/real.md"
  out=$($CHK --today "$TODAY" --check-commit "$T/repo" "$T/real.md" 2>&1); rc=$?
  if [ "$rc" = 0 ]; then ok "--check-commit accepts an existing commit"; else bad "--check-commit accepts an existing commit (rc=$rc) $out"; fi
  out=$($CHK --today "$TODAY" --check-commit "$T/repo" "$FIX/good/full.md" 2>&1); rc=$?
  if [ "$rc" = 1 ] && printf '%s\n' "$out" | grep -q '^ERROR R-COMMIT-EXISTS '; then ok "--check-commit rejects an unknown commit"; else bad "--check-commit rejects an unknown commit (rc=$rc)"; fi
fi

# huge numbers must not crash the validator (Python 3.11+ limits int() to 4300 digits); BOM accepted; separators not echoed
python3 "$HERE/gen_robustness.py" "$FIX/good/full.md" "$T"
for n in huge1 huge2 huge3; do
  out=$($CHK --today "$TODAY" "$T/$n.md" 2>&1); rc=$?
  if [ "$rc" = 1 ] && ! printf '%s' "$out" | grep -q Traceback; then ok "$n: 5000-digit number rejected without a traceback"; else bad "$n: 5000-digit number rejected without a traceback (rc=$rc)"; fi
done
out=$($CHK --today "$TODAY" --strict "$T/bom.md" 2>&1); rc=$?
if [ "$rc" = 0 ]; then ok "UTF-8 BOM accepted"; else bad "UTF-8 BOM accepted (rc=$rc) $out"; fi
out=$($CHK --today "$TODAY" "$T/sep.md" 2>&1)
if python3 "$HERE/gen_robustness.py" --check-lines "$out"; then ok "line and paragraph separators are not echoed"; else bad "line and paragraph separators are not echoed"; fi

out=$($CHK --today "$TODAY" --strict "$T/cr.md" 2>&1); rc=$?
if [ "$rc" = 0 ]; then ok "lone CR line endings accepted"; else bad "lone CR line endings accepted (rc=$rc)"; fi
out=$(PYTHONIOENCODING=ascii $CHK --today "$TODAY" "$T/nonascii.md" 2>&1); rc=$?
if [ "$rc" = 1 ] && ! printf '%s' "$out" | grep -q Traceback; then ok "non-ASCII text on an ASCII stdout does not crash"; else bad "non-ASCII text on an ASCII stdout does not crash (rc=$rc)"; fi
out=$($CHK --today "$TODAY" "$T/bullets.md" 2>&1); rc=$?
n=$(printf '%s\n' "$out" | wc -l | tr -d ' ')
if [ "$rc" = 1 ] && [ "$n" -lt 400 ]; then ok "250000 bad list items give a capped report ($n lines)"; else bad "250000 bad list items give a capped report (rc=$rc lines=$n)"; fi

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
