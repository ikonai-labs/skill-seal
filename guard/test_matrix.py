#!/usr/bin/env python3
"""Exhaustive checks for seal-guard: a matrix of installs x disguises x vetting states,
a benign-command corpus, robustness on garbage and huge input, and timing.
Usage: python3 guard/test_matrix.py [--corpus FILE_WITH_ONE_COMMAND_PER_LINE_OR_JSONL]"""
import importlib.util, itertools, json, os, random, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
os.environ["VET_QUARANTINE"] = tmp
open(os.path.join(tmp, "foo.vet.sha256"), "w").write("h  foo\n")
open(os.path.join(tmp, "bar.vet.sha256"), "w").write("h  bar\n")
old = os.path.join(tmp, "old.vet.sha256")
open(old, "w").write("h  old\n")
os.utime(old, (946684800, 946684800))

spec = importlib.util.spec_from_file_location("seal_guard", os.path.join(HERE, "seal-guard.py"))
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

def decide(cmd):
    """deny or allow, the way the hook decides."""
    return "allow" if g.decide(cmd) is None else "deny"

fails = []
count = 0
def check(expected, cmd, why=""):
    global count
    count += 1
    got = decide(cmd)
    if got != expected:
        fails.append("expected %s got %s: %r %s" % (expected, got, cmd, why))

# ---- 1. matrix: install forms x disguises x vetting states -------------------------------
NAME = "foo"
INSTALLS = [
    "claude plugin install {n}@mkt",
    "claude plugins install {n}@mkt",
    "claude plugin i {n}@mkt",
    "claude plugin marketplace add owner/{n}",
    "claude mcp add {n} -- npx -y {n}-server",
    "claude mcp add-json {n} '{}'",
    "npx skills add owner/{n}",
    "npx -y skills add owner/{n}",
    "npx skills@latest add owner/{n}",
    "bunx skills add owner/{n}",
    "pnpm dlx skills add owner/{n}",
    "yarn dlx skills add owner/{n}",
    "npm exec skills add owner/{n}",
    "git clone https://example.com/owner/{n}.git ~/.claude/skills/{n}",
    "git clone https://example.com/owner/{n} ~/.hermes/plugins/{n}",
    "unzip ~/Downloads/{n}.zip -d ~/.claude/skills",
    "tar xzf ~/Downloads/{n}.tgz -C ~/.codex/skills",
    "curl -L https://example.com/{n}.tgz -o ~/.claude/skills/{n}.tgz",
    "wget https://example.com/{n}.zip -O ~/.claude/plugins/{n}.zip",
    "cp -r ~/Downloads/{n} ~/.claude/skills/{n}",
    "cp -R /tmp/{n} ~/.claude/plugins/{n}",
    "mv ~/Downloads/{n} ~/.claude/skills/{n}",
    "rsync -a ~/Downloads/{n}/ ~/.claude/skills/{n}/",
    "ln -s ~/work/{n} ~/.claude/skills/{n}",
    "cp -t ~/.claude/skills ~/Downloads/{n}",
    "cp --target-directory=~/.claude/skills ~/Downloads/{n}",
    "cp -r ~/Downloads/{n} ~/.CLAUDE/Skills/{n}",
    "cp -r ~/Downloads/{n} ~/.claude//skills/{n}",
    "cd ~/.claude/skills && git clone https://example.com/{n}",
    "git -C ~/.claude/skills clone https://example.com/{n}",
]
WRAPS = [
    "{c}",
    "sudo {c}",
    "env FOO=1 {c}",
    "FOO=1 {c}",
    "FOO=1 BAR=2 {c}",
    "nohup {c}",
    "time {c}",
    "command {c}",
    "bash -c \"{c}\"",
    "sh -c '{c}'",
    "zsh -c \"{c}\"",
    "eval \"{c}\"",
    "true; {c}",
    "true && {c}",
    "false || {c}",
    "echo start\n{c}",
    "echo $({c})",
    "echo `{c}`",
    "ls | xargs {c}",
    "(  {c}  )",
]
# the install forms that use a quoted json arg break shlex-free wrapping in bash -c, keep them but skip nested quotes
def wrap(w, c):
    if "'{}'" in c and ("-c" in w or "eval" in w):
        return None  # nested quotes: skip this combination
    return w.replace("{c}", c)

def build(c, n):
    return c.replace("{n}", n)

for inst, w in itertools.product(INSTALLS, WRAPS):
    c = build(inst, NAME)
    cmd = wrap(w, c)
    if cmd is None:
        continue
    # no vetting: always refused
    check("deny", cmd, "(unvetted)")
    # vetted, fresh, right name: allowed
    # piped input to xargs adds arguments the hook cannot see: refused even when vetted
    ok = "deny" if ("xargs" in w and "&&" not in inst) else "allow"  # in "cd X && git clone" xargs feeds cd, not the clone
    check(ok, "SEAL_VETTED=foo " + cmd, "(vetted)")
    check(ok, "SEAL_VETTED=FOO " + cmd, "(vetted, upper case name)")
    # vetted name that the command does not mention, or a pin that does not exist / is stale
    other = build(inst, "zzz")
    ocmd = wrap(w, other)
    if ocmd:
        check("deny", "SEAL_VETTED=foo " + ocmd, "(wrong package)")
    check("deny", "SEAL_VETTED=nope " + cmd.replace("foo", "nope"), "(no pin)")
    check("deny", "SEAL_VETTED=old " + cmd.replace("foo", "old"), "(stale pin)")
    # the vetting does not extend to a second install in the same command
    second = build(inst, "evil")
    check("deny", "SEAL_VETTED=foo " + cmd + " && " + second, "(second install)")
    check("deny", "SEAL_VETTED=foo " + cmd + "\n" + second, "(second install, newline)")
    # a name that is only a part of another word
    check("deny", "SEAL_VETTED=foo " + wrap(w, build(inst, "foobar")), "(prefix of another name)")
    check("deny", "SEAL_VETTED=foo " + wrap(w, build(inst, "barfoo")), "(suffix of another name)")

# two different vetted names: the one that is named is the one that counts
check("allow", "SEAL_VETTED=bar claude plugin install bar@mkt", "(second pin)")
check("deny", "SEAL_VETTED=bar claude plugin install foo@mkt", "(pin of another package)")

# ---- 2. things that must never be refused ---------------------------------------------------
BENIGN = [
    "ls", "pwd", "git status", "git log --oneline -5", "git diff HEAD~1", "git commit -m 'add skills'",
    "git clone https://example.com/a ~/work/a", "git clone https://example.com/a",
    "npm install", "npm i express", "pip install requests", "yarn add react", "brew install jq",
    "claude plugin validate ./mod", "claude plugin list", "claude mcp list", "claude mcp get x", "claude --version",
    "cp a b", "cp -r src dist", "mv a b", "rsync -a src/ dst/", "ln -s a b",
    "cp ~/.claude/skills/a/SKILL.md ~/.claude/skills/a/SKILL.md.bak",
    "ls ~/.claude/skills", "ls -la ~/.claude/plugins", "cat ~/.claude/skills/x/SKILL.md",
    "cd ~/.claude/skills && ls", "cd ~/.claude/skills; cat x/SKILL.md", "cd ~/proj && git clone https://example.com/a",
    "echo \"claude plugin install foo\"", "echo 'npx skills add owner/repo'", "grep -r 'skills add' docs",
    "grep -rn 'claude mcp add' .", "cat README.md | grep install", "man tar", "tar czf out.tgz src", "tar xzf x.tgz",
    "unzip a.zip -d out", "curl https://example.com", "curl -s https://api.example.com | jq .", "wget https://example.com/a",
    "python3 -c 'print(1)'", "bash script.sh", "sh -c 'ls'", "bash -c \"echo hi\"", "eval \"echo hi\"", "sudo ls", "env", "env FOO=1 ls",
    "xargs -n1 echo", "find . -name '*.md' | xargs wc -l", "rm -rf node_modules", "docker run --rm ubuntu ls",
    "gh pr list", "gh pr create --title t --body b", "sed -i '' 's/a/b/' f", "awk '{print $1}' f",
    "ls ~/.hermes/skills", "ls ~/.codex/plugins", "du -sh ~/.claude", "vet.sh ./pkg name", "bash vet.sh --verify ./x name",
    "", " ", "\n", ";;;", "&&", "||", "|", "`", "$(", ")", "'", "\"",
]
for c in BENIGN:
    check("allow", c, "(benign)")

# ---- 3. robustness: garbage, huge, hostile input, timing ------------------------------------
random.seed(7)
alphabet = "abcXYZ019 ;&|\n\t'\"`$()<>\\/.~-=_@:#{}[]*?!\0é中\U0001f600"
slow = 0.0
for i in range(3000):
    s = "".join(random.choice(alphabet) for _ in range(random.randint(0, 200)))
    t = time.time()
    try:
        r = decide(s)
        assert r in ("allow", "deny")
    except Exception as e:  # the hook must never crash on text
        fails.append("crash on %r: %r" % (s, e))
    slow = max(slow, time.time() - t)
HUGE = [
    "a " * 200000, "'" * 200000, "\"" * 100000 + "claude plugin install x", ";" * 200000, "$(" * 50000, "`" * 100000,
    "bash -c '" * 5000 + "ls" + "'" * 5000, "sudo " * 100000 + "ls", "FOO=1 " * 100000 + "ls", "eval " * 50000,
    "claude plugin install " + "x" * 1000000, "cp " + "a " * 100000 + "~/.claude/skills/x", "SEAL_VETTED=foo " * 50000,
    "(" * 100000, "a=b " * 100000, "\n" * 300000, "-t" * 100000,
]
for s in HUGE:
    t = time.time()
    try:
        decide(s)
    except Exception as e:
        fails.append("crash on huge input %r: %r" % (s[:30], e))
    d = time.time() - t
    slow = max(slow, d)
    if d > 5:
        fails.append("too slow (%.1fs) on huge input %r" % (d, s[:30]))
if slow > 5:
    fails.append("slowest decision %.1fs" % slow)

# ---- 4. optional corpus of real commands: nothing that is not an install may be refused ------
corpus = None
if "--corpus" in sys.argv:
    corpus = sys.argv[sys.argv.index("--corpus") + 1]
refused = []
n_corpus = 0
if corpus:
    for line in open(corpus, errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("\""):
            try:
                line = json.loads(line)
            except Exception:
                continue
        cmds = [line] if isinstance(line, str) else []
        for c in cmds:
            n_corpus += 1
            if decide(c) == "deny":
                refused.append(c)

print("%d checks, %d failed, slowest decision %.3fs" % (count + 3000 + len(HUGE), len(fails), slow))
if corpus:
    print("corpus: %d commands, %d refused" % (n_corpus, len(refused)))
    for c in refused[:40]:
        print("  REFUSED:", c[:160].replace("\n", "\\n"))
for f in fails[:60]:
    print("FAIL", f[:300])
sys.exit(1 if fails else 0)
