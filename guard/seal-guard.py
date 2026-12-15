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

def segments(cmd):
    """Split on ; & | and newlines, then peel env assignments, wrappers and `bash -c '...'`."""
    out = []
    for part in re.split(r"[;&|\n`]+|\$\(|\)", cmd):
        part = part.strip()
        for _ in range(6):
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
                out.extend(segments(rest.strip().strip("'\"")))
                part = ""
                break
            if w in SHELLS and re.match(r"-\w*c\b", rest):
                inner = re.sub(r"^-\w*c\s+", "", rest).strip()
                out.extend(segments(inner.strip("'\"")))
                part = ""
            break
        out.append(part)
    return out

def copies_in(seg):
    """cp/mv/rsync/ln/install touching a skills or plugins folder together with a path outside them."""
    try:
        words = shlex.split(seg)
    except ValueError:
        words = seg.split()
    if not words or os.path.basename(words[0]) not in COPIERS:
        return False
    args = [w for w in words[1:] if w != "--"]
    # -t DIR, -tDIR, --target-directory DIR, --target-directory=DIR
    flat = []
    for w in args:
        if w.startswith("--target-directory="):
            w = w.split("=", 1)[1]
        elif w.startswith("-t") and len(w) > 2 and not w.startswith("--"):
            w = w[2:]
        elif w.startswith("-"):
            continue
        flat.append(w)
    inside = [bool(re.search(TARGET, a)) for a in flat]
    return any(inside) and not all(inside)

FETCHERS = r"^(git\s+clone|unzip|tar|curl|wget)\b"

def install_segments(cmd):
    segs = segments(cmd)
    found = [s for s in segs if any(re.search(p, s) for p in INSTALLS) or copies_in(s)]
    in_target = bool(re.search(r"\bcd\s+\S*" + TARGET, cmd))
    git_c = [s for s in segs if re.search(r"^git\s+-C\s+\S*" + TARGET + r"\S*\s+clone\b", s)]
    found += git_c
    if in_target:
        found += [s for s in segs if re.search(FETCHERS, s) and s not in found]
    return found

def is_install(cmd):
    segs = segments(cmd)
    if any(re.search(p, s) for s in segs for p in INSTALLS) or any(copies_in(s) for s in segs):
        return True
    # `cd ~/.claude/skills && git clone ...` or `git -C ~/.claude/skills clone ...`
    in_target = bool(re.search(r"\bcd\s+\S*" + TARGET, cmd))
    git_c = bool(re.search(r"\bgit\s+-C\s+\S*" + TARGET + r"\S*\s+clone\b", cmd))
    return git_c or (in_target and any(re.search(FETCHERS, s) for s in segs))

def refusal(cmd):
    m = re.match(r"^\s*SEAL_VETTED=([A-Za-z0-9._-]+)\s+(.*)$", cmd, re.S)
    how = ("seal-guard: vet it first. 1) run skill-seal's vet.sh on the source (it copies into quarantine "
           "and never runs it); 2) read the report and get the owner's yes; "
           "3) repeat the command starting with SEAL_VETTED=<name> (the name given to vet.sh).")
    if not m:
        return how
    name, rest = m.group(1).lower(), m.group(2)
    if name in ("", ".", "..") or ".vet." in name:
        return "seal-guard: bad name '%s'. %s" % (name, how)
    token = r"(?<![A-Za-z0-9._-])" + re.escape(name) + r"(?:\.git)?(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9])"
    for seg in install_segments(cmd):
        if not re.search(token, seg.lower()):
            return "seal-guard: every install in the command must name '%s' as a whole word; this one does not: %s. %s" % (name, seg[:80], how)
    pin = os.path.join(QUARANTINE, name + ".vet.sha256")
    try:
        age = time.time() - os.stat(pin).st_mtime
    except OSError:
        return "seal-guard: no vetted copy '%s' in %s. %s" % (name, QUARANTINE, how)
    if age < 0 or age > MAX_AGE_H * 3600:
        return "seal-guard: the vetting of '%s' is older than %g h. %s" % (name, MAX_AGE_H, how)
    return None

def main():
    try:
        data = json.load(sys.stdin)
        cmd = data["tool_input"]["command"]
        if data.get("tool_name", "Bash") != "Bash" or not isinstance(cmd, str):
            return
    except Exception:
        return  # not our input: no decision
    if not is_install(cmd):
        return
    why = refusal(cmd)
    if why is None:
        return
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
          "permissionDecision": "deny", "permissionDecisionReason": why}}))

main()
