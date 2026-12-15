#!/usr/bin/env bash
# seal-guard tests. Usage: bash guard/test.sh
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; G="$HERE/seal-guard.py"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export VET_QUARANTINE="$T/q"; mkdir -p "$T/q"
echo "h  foo" > "$T/q/foo.vet.sha256"
echo "h  old" > "$T/q/old.vet.sha256"; touch -t 202001010000 "$T/q/old.vet.sha256"
pass=0; fail=0
# decide <command> -> prints deny|allow
decide() { python3 -c 'import json,sys;print(json.dumps({"tool_name":"Bash","tool_input":{"command":sys.argv[1]}}))' "$1" | python3 -I "$G" | grep -q '"deny"' && echo deny || echo allow; }
t() { r=$(decide "$2"); if [ "$r" = "$1" ]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL expected %s got %s: %s\n' "$1" "$r" "$2"; fi; }

# installs without a vetted copy are refused
t deny 'claude plugin install foo@bar'
t deny 'claude plugins marketplace add someone/repo'
t deny 'claude mcp add x -- npx -y thing'
t deny 'claude mcp add-json x {}'
t deny 'npx -y skills add owner/repo'
t deny 'git clone https://example.com/a ~/.claude/skills/a'
t deny 'cp -r ~/Downloads/a ~/.claude/skills/a'
t deny 'ln -s /tmp/a ~/.codex/plugins/a'
t deny 'curl -L https://x.example/a.tgz -o ~/.claude/skills/a.tgz'
# disguises the guard peels
t deny 'sudo claude plugin install foo@bar'
t deny 'env FOO=1 claude plugin install foo@bar'
t deny 'FOO=1 claude plugin install foo@bar'
t deny 'bash -c "claude plugin install foo@bar"'
t deny "sh -c 'npx skills add owner/repo'"
t deny 'echo hi && claude mcp add x -- y'
t deny 'ls | xargs claude plugin install'
t deny 'true; cp -r x ~/.claude/plugins/x'
t deny 'npx skills@latest add owner/repo'
t deny 'bunx skills add owner/repo'
t deny 'pnpm dlx skills add owner/repo'
t deny 'echo $(claude plugin install foo@bar)'
t deny 'cd ~/.claude/skills && git clone https://e.example/a'
t deny 'git -C ~/.claude/skills clone https://e.example/a'
t allow 'cd ~/.claude/skills && ls'
t allow 'cd ~/proj && git clone https://e.example/a'
# wrong, missing, stale or unrelated vetting
t deny 'SEAL_VETTED=nope claude plugin install nope@bar'
t deny 'SEAL_VETTED=old claude plugin install old@bar'
t deny 'SEAL_VETTED=foo claude plugin install other@bar'
t deny 'SEAL_VETTED=.. claude plugin install ..@bar'
t deny 'SEAL_VETTED=x.vet.md claude plugin install x.vet.md'
t deny 'SEAL_VETTED= claude plugin install foo@bar'
t deny 'SEAL_VETTED=foo claude plugin install foo@bar && claude plugin install evil@bar'
t deny 'SEAL_VETTED=foo claude plugin install foobar@bar'
t deny 'SEAL_VETTED=foo claude plugin install x@foo.evil'
t deny 'eval "claude plugin install a@b"'
t deny 'cp -t ~/.claude/skills ~/Downloads/x'
t deny 'cp --target-directory=~/.claude/skills ~/Downloads/x'
t deny 'cp -r ~/Downloads/x ~/.CLAUDE/skills/x'
t deny 'cp -r ~/Downloads/x ~/.claude//skills/x'
t deny 'SEAL_VETTED=foo claude plugin install evil@foo'
t deny 'SEAL_VETTED=foo claude plugin install evil # foo'
t deny 'SEAL_VETTED=foo claude mcp add evil -- npx -y foo'
t deny 'SEAL_VETTED=foo npx skills add owner/evil'
t deny 'SEAL_VETTED=foo claude plugin marketplace add owner/evil'
t deny 'cp --targ=~/.claude/skills ~/Downloads/x'
t deny 'cp --target ~/.claude/skills ~/Downloads/x'
t deny '( git -C ~/.claude/skills clone https://e.example/a )'
t deny '"claude" plugin install a@b'
t deny '\\claude plugin install a@b'
t deny 'eval eval eval eval eval eval eval eval eval eval eval claude plugin install a@b'
t allow "$(python3 -c 'print("bash -c \"" * 40 + "ls" + "\"" * 40)')"
t deny "$(python3 -c 'print("bash -c \"" * 40 + "claude plugin install x" + "\"" * 40)')"
# found by the independent skeptic review: where the install words sit must not matter
t deny '~/.local/bin/claude plugin install evil'
t deny 'FOO=1 /usr/local/bin/claude mcp add evil'
t deny 'if true; then claude plugin install x; fi'
t deny 'for i in 1; do claude plugin install x; done'
t deny 'env -i claude plugin install x'
t deny 'env -u A claude plugin install x'
t deny 'sudo -u bob claude plugin install x'
t deny 'timeout 5 claude plugin install x'
t deny 'nice claude plugin install x'
t deny 'bash -x -c "claude plugin install x"'
t deny 'bash --noprofile -c "claude plugin install x"'
t deny "env FOO='a b' claude plugin install x"
t deny 'git clone x ${HOME}/.claude/skills/a'
t deny 'curl -o "${HOME}/.claude/skills/a" http://x'
t deny 'SEAL_VETTED=foo cp -r /tmp/evil ${HOME}/.claude/skills/foo'
t deny 'npx npx skills add evil'
t deny 'npx -p skills@latest skills add evil'
t deny 'pnpx skills add evil'
t deny 'git -c a=b clone x ~/.claude/skills/a'
t deny 'cd ~/.claude/skills && gh repo clone x'
t deny 'cd ~/.claude/skills && cp -r /tmp/x .'
t deny 'pushd ~/.claude/skills; git clone x y'
t deny 'cp -r /tmp/x ~/.claude/./skills/'
t deny 'echo hi > ~/.claude/skills/a/SKILL.md'
t deny 'ditto /tmp/x ~/.claude/skills/x'
t deny 'SEAL_VETTED=foo git clone https://evil.example/x ~/.claude/skills/foo'
t deny "echo $(python3 -c 'print("a" * 110000)')"
t deny 'claude plugin install --yes x'
t deny 'claude plugin install evil --help'
t deny 'claude plugin install evil -h'
t deny 'cp -r /tmp/x ~/.claude/sk${X}ills/a'
t deny 'cp -r /tmp/x ~/.cl${X}aude/skills/a'
t deny 'claude plugin install -- evil --help'
t deny 'claude mcp add evil -- cmd --help'
t deny 'cp -r /tmp/x ~/.claude/${X:-skills}/a'
t deny 'cp -r /tmp/x ~/.claude/${X/q/skills}/a'
t allow 'echo ${X:-fallback} > /tmp/out'
t allow 'echo ok > /tmp/a${X}b'
t allow 'for i in 1 2; do touch file_${i}.txt; done'
t deny 'cp -r /tmp/x ~/.claude/s${X}kills/a'
t allow 'claude mcp add --help'
t allow 'claude plugin install --help'
t allow 'echo "run: claude plugin install foo@bar"'
t allow 'cd ~/.claude/plugins/cache/x && python3 scripts/run.py'
t allow 'SEAL_VETTED=foo claude mcp add -s user foo -- npx -y thing'
t allow 'SEAL_VETTED=foo claude plugin install foo@evil'
t allow 'SEAL_VETTED=foo npx skills add owner/foo'
t allow 'SEAL_VETTED=foo claude plugin marketplace add owner/foo.git'
t allow 'cd ~/.claude/skills/x && python3 -c "re.compile(\"(tgz|tar|tar.gz|zip)\")"'
t allow 'cd ~/.claude/skills && tar'
t deny 'cp -rt ~/.claude/skills ~/Downloads/x'
t deny 'cp -rt~/.claude/skills ~/Downloads/x'
t deny 'cp -at ~/.claude/plugins ~/Downloads/x'
t deny 'mv -t ~/.claude/skills ~/Downloads/x'
t deny 'cp --ta=~/.claude/skills ~/Downloads/x'
t deny 'rsync -t ~/Downloads/x ~/.claude/skills/x'
t allow 'rsync -t ~/.claude/skills/a /tmp/b'
t allow 'cp -a ~/.claude/skills/a /tmp/b'
t deny 'SEAL_VETTED=foo claude plugin install -s foo evil'
t deny 'SEAL_VETTED=foo claude plugin install foo evil'
t deny 'SEAL_VETTED=foo claude plugin install foo@m --marketplace evil/repo'
t deny 'SEAL_VETTED=foo claude plugin install evil --marketplace owner/foo'
t deny 'SEAL_VETTED=foo claude mcp add -s foo evil -- cmd'
t deny 'SEAL_VETTED=foo claude mcp add evil foo -- cmd'
t deny 'SEAL_VETTED=foo claude mcp add foo https://e.example/x'
t deny 'SEAL_VETTED=foo npx skills add -s foo owner/evil'
t deny 'SEAL_VETTED=foo npx skills add owner/foo owner/evil'
t allow 'SEAL_VETTED=foo claude plugin install foo@m --scope project'
t allow 'SEAL_VETTED=foo claude plugin install foo@m -s project --json'
t allow 'SEAL_VETTED=foo claude plugin install foo --marketplace owner/foo'
t allow 'SEAL_VETTED=foo claude mcp add -s user foo -- npx -y thing'
t allow 'SEAL_VETTED=foo claude mcp add --transport http foo https://e.example/mcp'
t allow 'SEAL_VETTED=foo claude mcp add -e KEY=val foo -- cmd'
t allow 'SEAL_VETTED=foo claude mcp add-json foo {}'
t deny 'cp --t ~/.claude/skills ~/Downloads/x'
t deny 'cp --tar=~/.claude/skills ~/Downloads/x'
t deny 'cp -S t ~/Downloads/x ~/.claude/skills/x'
t deny 'cp -tS ~/Downloads/x ~/.claude/skills/x'
t deny 'install -m 755 -t ~/.claude/skills ~/Downloads/x'
t allow 'cp -S .bak ~/.claude/skills/a /tmp/b'
# vetted install is allowed
t allow 'SEAL_VETTED=foo claude plugin install foo@bar'
t allow 'SEAL_VETTED=FOO claude plugin install foo@bar'
t allow 'SEAL_VETTED=foo git clone https://example.com/foo ~/.claude/skills/foo'
# ordinary commands are untouched
t allow 'git status && npm install'
t allow 'claude plugin validate ./my-mod'
t allow 'claude mcp list'
t allow 'ls ~/.claude/skills'
t allow 'cp ~/.claude/skills/a/SKILL.md ~/.claude/skills/a/SKILL.md.bak'
t allow 'echo "run: claude plugin install foo@bar"'
t allow 'grep -r "skills add" docs'
t allow ''

# not our input: no decision, no crash
for bad in '' 'not json' '{}' '{"tool_name":"Read","tool_input":{"file_path":"x"}}' '{"tool_name":"Bash","tool_input":{"command":5}}'; do
  out=$(printf '%s' "$bad" | python3 -I "$G" 2>&1); rc=$?
  if [ $rc -eq 0 ] && [ -z "$out" ]; then pass=$((pass+1)); else fail=$((fail+1)); printf 'FAIL bad input handled badly: %s -> rc=%s %s\n' "$bad" "$rc" "$out"; fi
done
# every line of bypass_cases.txt got past an earlier version of the hook: each must be refused (pin 'foo' exists)
while IFS= read -r line; do line="${line//<NL>/$'\n'}"; [ -n "$line" ] && t deny "$line"; done < "$HERE/bypass_cases.txt"

# output is valid hook JSON
o=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"claude mcp add x"}}' | python3 -I "$G")
python3 -I -c 'import json,sys;d=json.loads(sys.argv[1])["hookSpecificOutput"];assert d["hookEventName"]=="PreToolUse" and d["permissionDecision"]=="deny" and d["permissionDecisionReason"]' "$o" && pass=$((pass+1)) || { fail=$((fail+1)); echo "FAIL deny JSON shape"; }

printf '%d passed, %d failed\n' "$pass" "$fail"; [ "$fail" = 0 ]
