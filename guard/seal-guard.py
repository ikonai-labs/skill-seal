#!/usr/bin/env python3
"""seal-guard: a Claude Code PreToolUse hook for the Bash tool.

It refuses commands that put outside code into Claude (plugin, MCP server and skill installs,
copies into ~/.claude/skills or ~/.claude/plugins) unless the command starts with
SEAL_VETTED=<name> and skill-seal has pinned a fresh vetted copy called <name>.

This is a speed bump for an agent that forgets to vet, NOT a security boundary: it reads
command text, and text can be disguised. See the README.
"""
import json, os, re, shlex, sys, time

MAX_AGE_H = float(os.environ.get("SEAL_MAX_AGE_HOURS", "24"))
QUARANTINE = os.environ.get("VET_QUARANTINE") or os.path.expanduser("~/.skill-seal/quarantine")

TARGET = r"(?i:\.(claude|hermes|codex)/+(skills|plugins)\b)"
INSTALLS = [
    r"^claude\s+plugins?\s+(install|i|marketplace\s+add)\b",
    r"^claude\s+mcp\s+add(-json)?\b",
    r"^(npx|bunx|pnpm\s+dlx|yarn\s+dlx|npm\s+exec)\s+(-\S+\s+)*skills(@\S+)?\s+(add|install)\b",
    r"^npx\s+(-\S+\s+)*claude-code-templates\b",
    r"^(git\s+clone|unzip|tar|curl|wget)\b[^\n]*" + TARGET,
]
COPIERS = ("cp", "mv", "rsync", "ln", "install")
WRAPPERS = {"sudo", "env", "command", "exec", "time", "nohup", "xargs", "builtin"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
EVALS = {"eval"}

class TooComplex(Exception):
    pass

def segments(cmd, depth=0):
    """Split on ; & | newlines ` ( ) { } $(, then peel env assignments, wrappers, eval and `bash -c '...'`."""
    if depth > 8:
        raise TooComplex("nested too deep")
    out = []
    for part in re.split(r"[;&|\n`(){}]+|\$\(", cmd):
        part = re.sub(r"['\"\\]", "", part).strip().lstrip("!").strip()  # quotes and backslashes name nothing
        for _ in range(8):
            part = re.sub(r"^(\w+=\S*\s+)+", "", part)          # VAR=x cmd
            words = part.split(None, 1)
            if not words:
                break
            w = os.path.basename(words[0])
            rest = words[1] if len(words) > 1 else ""
            if w in WRAPPERS:
                part = rest.lstrip("-").strip() if rest.startswith("-") and w == "env" else rest
                continue
            if w in EVALS:
                out.extend(segments(rest.strip().strip("'\""), depth + 1))
                part = ""
                break
            if w in SHELLS and re.match(r"-\w*c\b", rest):
                inner = re.sub(r"^-\w*c\s+", "", rest).strip()
                out.extend(segments(inner.strip("'\""), depth + 1))
                part = ""
            break
        else:
            raise TooComplex("too many wrappers")
        out.append(part)
    return out

def copies_in(seg):
    """cp/mv/rsync/ln/install whose DESTINATION is a skills or plugins folder and which takes a source from outside them.
    The destination is the value of -t / --t* (--target-directory and its unambiguous prefixes), else the last path."""
    try:
        words = shlex.split(seg)
    except ValueError:
        words = seg.split()
    if not words or os.path.basename(words[0]) not in COPIERS:
        return False
    rest = [w for w in words[1:] if w != "--"]
    dest, srcs, i = None, [], 0
    while i < len(rest):
        w = rest[i]
        m = re.match(r"^(?:--t[a-z-]*=|-t)(.+)$", w)
        if m:
            dest = m.group(1)
        elif re.match(r"^(?:--t[a-z-]*|-t)$", w) and i + 1 < len(rest):
            dest = rest[i + 1]
            i += 1
        elif not w.startswith("-"):
            srcs.append(w)
        i += 1
    if dest is None:
        if len(srcs) < 2:
            return False
        dest, srcs = srcs[-1], srcs[:-1]
    return bool(re.search(TARGET, dest)) and any(not re.search(TARGET, x) for x in srcs)

FETCHERS = r"^(git\s+clone|unzip|tar|curl|wget)\s+\S"

def install_segments(cmd):
    """Every segment that installs something. The single source of truth for what counts as an install."""
    segs = segments(cmd)
    in_target = bool(re.search(r"\bcd\s+\S*" + TARGET, cmd))
    found = []
    for s in segs:
        if (any(re.search(p, s) for p in INSTALLS) or copies_in(s)
                or re.search(r"^git\s+-C\s+\S*" + TARGET + r"\S*\s+clone\b", s)
                or (in_target and re.search(FETCHERS, s))):
            found.append(s)
    return found

def is_install(cmd):
    return bool(install_segments(cmd))

def primary_name(seg):
    """For plugin / MCP / skills-CLI installs, the name of the thing being installed; None for other forms."""
    def base(x):
        x = x.split("@", 1)[0] if "@" in x and "/" not in x.split("@", 1)[0] else x
        x = x.rstrip("/").rsplit("/", 1)[-1]
        return re.sub(r"\.git$", "", x).lower()
    m = re.match(r"^claude\s+plugins?\s+(?:install|i)\s+(?:-\S+\s+)*(\S+)", seg)
    if m:
        return base(m.group(1))
    m = re.match(r"^claude\s+plugins?\s+marketplace\s+add\s+(?:-\S+\s+)*(\S+)", seg)
    if m:
        return base(m.group(1))
    m = re.match(r"^claude\s+mcp\s+add(?:-json)?\s+(.*)$", seg)
    if m:
        pre = m.group(1).split(" -- ", 1)[0]
        return [w for w in pre.split() if not w.startswith("-")]  # list: any of the words before `--`
    m = re.match(r"^(?:npx|bunx|pnpm\s+dlx|yarn\s+dlx|npm\s+exec)\s+(?:-\S+\s+)*skills(?:@\S+)?\s+(?:add|install)\s+(?:-\S+\s+)*(\S+)", seg)
    if m:
        return base(m.group(1))
    return None

def names_vetted(seg, name):
    seg = re.sub(r"\s#.*$", "", seg)  # a shell comment names nothing
    prim = primary_name(seg)
    if isinstance(prim, list):
        return name in [p.lower() for p in prim]
    if prim is not None:
        return prim == name
    token = r"(?<![A-Za-z0-9._-])" + re.escape(name) + r"(?:\.(?:git|zip|tgz|tar|tar\.gz))?(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9])"
    return bool(re.search(token, seg.lower()))

def refusal(cmd):
    how = ("seal-guard: vet it first. 1) run skill-seal's vet.sh on the source (it copies into quarantine "
           "and never runs it); 2) read the report and get the owner's yes; "
           "3) repeat the command starting with SEAL_VETTED=<name> (the name given to vet.sh).")
    m = re.match(r"^\s*SEAL_VETTED=([A-Za-z0-9._-]+)\s+(.*)$", cmd, re.S)
    if not m:
        return how
    name = m.group(1).lower()
    if name in ("", ".", "..") or ".vet." in name:
        return "seal-guard: bad name '%s'. %s" % (name, how)
    for seg in install_segments(cmd):
        if not names_vetted(seg, name):
            return "seal-guard: every install in the command must be the vetted '%s'; this one is not: %s. %s" % (name, seg[:80], how)
    pin = os.path.join(QUARANTINE, name + ".vet.sha256")
    try:
        age = time.time() - os.stat(pin).st_mtime
    except OSError:
        return "seal-guard: no vetted copy '%s' in %s. %s" % (name, QUARANTINE, how)
    if age < 0 or age > MAX_AGE_H * 3600:
        return "seal-guard: the vetting of '%s' is older than %g h. %s" % (name, MAX_AGE_H, how)
    return None

def decide(cmd):
    """None to let the command through, or the reason to refuse it. Fails closed if the command cannot be analysed."""
    try:
        if not is_install(cmd):
            return None
        return refusal(cmd)
    except Exception as e:
        return "seal-guard: could not analyse this command (%s); refusing to be safe." % type(e).__name__

def main():
    try:
        data = json.load(sys.stdin)
        cmd = data["tool_input"]["command"]
        if data.get("tool_name", "Bash") != "Bash" or not isinstance(cmd, str):
            return
    except Exception:
        return  # not our input: no decision
    why = decide(cmd)
    if why is None:
        return
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
          "permissionDecision": "deny", "permissionDecisionReason": why}}))

if __name__ == "__main__":
    main()
