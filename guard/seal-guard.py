#!/usr/bin/env python3
"""seal-guard: a Claude Code PreToolUse hook for the Bash tool.

It refuses commands that put outside code into Claude (plugin, MCP server and skill installs,
anything that writes into ~/.claude/skills or ~/.claude/plugins) unless the command starts with
SEAL_VETTED=<name> and skill-seal has pinned a fresh vetted copy called <name>.

This is a reminder for an agent that forgets to vet, NOT a security boundary: it reads
command text, and text can be disguised. See the README.

Design: the words of an install are looked for ANYWHERE in the command (after quotes, `${...}`,
`/./` and `//` are normalised), not only at the start of a segment, so wrappers, keywords,
full paths and shell flags do not hide them. Anything the hook cannot analyse is refused.
"""
import json, os, re, shlex, sys, time

MAX_AGE_H = float(os.environ.get("SEAL_MAX_AGE_HOURS", "24"))
QUARANTINE = os.environ.get("VET_QUARANTINE") or os.path.expanduser("~/.skill-seal/quarantine")
MAX_LEN = 100000  # longer commands are refused: analysing them is not worth the time

TARGET = r"(?i:\.(claude|hermes|codex)/+(skills|plugins)\b)"
DOTDIR = r"(?i:\.(claude|hermes|codex)/*(?=\s|$))"

# Installs through a CLI: searched anywhere in the normalised command, up to the next separator.
CLI_PATTERNS = [
    r"\bclaude\b[^;&|\n]*?\bplugins?\s+(?:install|i|marketplace\s+add)\b",
    r"\bclaude\b[^;&|\n]*?\bmcp\s+add(?:-json)?\b",
    r"\b(?:npx|bunx|pnpx|pnpm|yarn|npm)\b[^;&|\n]*?\bskills(?:@\S+)?\s+(?:add|install|i)\b",
    r"\bnpx\b[^;&|\n]*?\bclaude-code-templates\b",
]
COPIERS = ("cp", "mv", "rsync", "ln", "install", "ditto")
WRITERS = {"unzip", "tar", "bsdtar", "curl", "wget", "ditto", "tee", "dd", "gh", "npm", "npx", "pnpm", "pnpx",
           "yarn", "uv", "bunx"}
NOT_EXECUTED = {"echo", "printf", "grep", "rg"}
GIT_WRITE = ("clone", "submodule", "pull", "fetch", "checkout", "worktree", "init", "apply", "am")
READONLY = {"ls", "cat", "grep", "rg", "find", "stat", "head", "tail", "wc", "diff", "du", "file", "tree"}


class TooComplex(Exception):
    pass


def normalise(cmd, empty=False):
    """Make different spellings of the same path look alike. Quotes and backslashes name nothing.
    A ${...} expansion is read as a placeholder, or (empty=True) as nothing, so s${X}kills is also seen as skills."""
    cmd = re.sub(r"\$\{[^}]*\}", "" if empty else "$V", cmd)
    cmd = re.sub(r"['\"\\]", "", cmd)
    cmd = re.sub(r"/(\./)+", "/", cmd)
    cmd = re.sub(r"/{2,}", "/", cmd)
    return cmd


def segments(norm):
    """Split a normalised command on ; & | newline ` ( ) $( and brace groups."""
    out = []
    for part in re.split(r"[;&|\n`()]+|\$\(|(?:^|\s)\{\s|\s\}(?:\s|$)", norm):
        part = (part or "").strip()
        if part:
            out.append(part)
    return out


def words_of(seg):
    try:
        return shlex.split(seg)
    except ValueError:
        return seg.split()


def copies_in(seg, in_target):
    """cp/mv/ln/install/rsync/ditto whose DESTINATION is a skills or plugins folder and which takes a source from
    outside them. Destination: the value of -t / --t* (also in clusters), else the last path ('.' counts as the
    target after a cd into it). Ambiguous option clusters are judged under both readings."""
    words = words_of(seg)
    idx = next((i for i, w in enumerate(words) if os.path.basename(w) in COPIERS), None)
    if idx is None:
        return False
    tool = os.path.basename(words[idx])
    rest = [w for w in words[idx + 1:] if w != "--"]
    dest, srcs, i = None, [], 0
    while i < len(rest):
        w = rest[i]
        m = re.match(r"^--t[a-z-]*=(.+)$", w)
        c = re.match(r"^-[A-Za-z]*t(.*)$", w) if tool != "rsync" and not w.startswith("--") else None
        if m:
            dest = m.group(1)
        elif tool != "rsync" and re.match(r"^--t[a-z-]*$", w) and i + 1 < len(rest):
            dest = rest[i + 1]
            i += 1
        elif c:
            if c.group(1):
                dest = c.group(1)
            elif i + 1 < len(rest):
                dest = rest[i + 1]
                i += 1
        elif not w.startswith("-"):
            srcs.append(w)
        i += 1
    allpos = [w for w in rest if not w.startswith("-")]
    readings = []
    if dest is not None:
        readings.append((dest, srcs))
    if len(allpos) >= 2:
        readings.append((allpos[-1], allpos[:-1]))

    def is_target(d):
        return bool(re.search(TARGET, d)) or (in_target and d in (".", "./", "*"))

    return any(is_target(d) and any(not re.search(TARGET, x) for x in ss) for d, ss in readings)


def has_writer(seg):
    words = [os.path.basename(w) for w in words_of(seg)]
    for i, w in enumerate(words):
        if w in WRITERS and i + 1 < len(words):   # a bare `tar` names nothing to fetch
            return True
    return "git" in words and any(g in words for g in GIT_WRITE)


def first_word(seg):
    w = seg.split(None, 1)
    return os.path.basename(w[0]) if w else ""


def cli_installs(segs):
    """Every CLI install, from the CLI name to the end of its segment. Text that is only printed is not run."""
    found = []
    for seg in segs:
        if first_word(seg) in NOT_EXECUTED:
            continue
        for pat in CLI_PATTERNS:
            m = re.search(pat, seg)
            if m:
                found.append(seg[m.start():].strip())
                break
    return found


def install_segments(cmd):
    """Every piece of the command that installs something. The single source of truth for what counts as one.
    A command with an expansion is read twice (expansion as placeholder, expansion as nothing)."""
    if len(cmd) > MAX_LEN:
        raise TooComplex("command too long")
    if re.search(r"\$\{[A-Za-z0-9_]*[^A-Za-z0-9_}][^}]*\}", cmd) and re.search(r"(?i)skills|plugins|\.claude|\.hermes|\.codex|\.cl\$|\.he\$|\.co\$", cmd):
        raise TooComplex("expansion with an operator next to a sensitive word")   # ${X:-skills} builds the word
    found = _scan(normalise(cmd))
    if "${" in cmd:
        found += [s for s in _scan(normalise(cmd, empty=True)) if s not in found]
    return found


def _scan(norm):
    segs = segments(norm)
    # only a bare help request is exempt: the help flag must come right after the subcommand and end the piece
    found = [s for s in cli_installs(segs)
             if not re.fullmatch(r"claude\s+(?:plugins?\s+(?:install|i|marketplace\s+add)|mcp\s+add(?:-json)?)\s+(?:--help|-h)", s.strip())]
    in_target = bool(re.search(r"\b(?:cd|pushd)\s+\S*" + TARGET, norm))
    in_dot = bool(re.search(r"\b(?:cd|pushd)\s+\S*" + DOTDIR, norm))
    for s in segs:
        if s in found or any(f in s for f in found):
            continue
        mentions = bool(re.search(TARGET, s))
        if first_word(s) in NOT_EXECUTED and not (mentions and re.search(r">>?\s*\S*" + TARGET, s)):
            continue
        hit = (
            copies_in(s, in_target)
            or (mentions and has_writer(s) and first_word(s) not in READONLY)
            or (mentions and bool(re.search(r">>?\s*\S*" + TARGET, s)))
            or (in_target and has_writer(s) and first_word(s) not in READONLY)
            or (in_dot and re.search(r"\b(skills|plugins)\b", s) and (has_writer(s) or copies_in(s, True)))
            or bool(re.search(r"\bgit\b[^;&|]*\s-C\s+\S*" + TARGET + r"\S*\s+(clone|submodule|pull)\b", s))
        )
        if hit:
            found.append(s)
    return found


def is_install(cmd):
    return bool(install_segments(cmd))


VALUE_FLAGS = {
    "plugin": ("-s", "--scope", "--config", "--accept-command", "--marketplace"),
    "mcp": ("-s", "--scope", "-t", "--transport", "-e", "--env", "-H", "--header"),
}


def parse_args(words, value_flags):
    """-> (positionals, {flag: value}). A flag in value_flags takes the next word (or --flag=value); others take none."""
    pos, vals, i = [], {}, 0
    while i < len(words):
        w = words[i]
        if w.startswith("-") and "=" in w and w.split("=", 1)[0] in value_flags:
            vals[w.split("=", 1)[0]] = w.split("=", 1)[1]
        elif w in value_flags and i + 1 < len(words):
            vals[w] = words[i + 1]
            i += 1
        elif not w.startswith("-"):
            pos.append(w)
        i += 1
    return pos, vals


def base_name(x):
    x = x.split("@", 1)[0] if "@" in x and "/" not in x.split("@", 1)[0] else x
    x = x.rstrip("/").rsplit("/", 1)[-1]
    return re.sub(r"\.git$", "", x).lower()


def token_in(text, name):
    token = r"(?<![A-Za-z0-9._-])" + re.escape(name) + r"(?:\.(?:git|zip|tgz|tar|tar\.gz))?(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9])"
    return bool(re.search(token, text.lower()))


def known_form(seg, name):
    """True/False for the plugin, MCP and skills-CLI forms (exactly one thing is installed and it must be `name`);
    None for any other form. A plugin or MCP install cannot be tied to the vetted SOURCE, only to the name."""
    m = re.search(r"\bclaude\b[^;&|\n]*?\bplugins?\s+(?:install|i)\b(.*)$", seg)
    if m:
        pos, vals = parse_args(m.group(1).split(), VALUE_FLAGS["plugin"])
        if len(pos) != 1 or base_name(pos[0]) != name:
            return False
        return "--marketplace" not in vals or token_in(vals["--marketplace"], name)
    m = re.search(r"\bclaude\b[^;&|\n]*?\bplugins?\s+marketplace\s+add\b(.*)$", seg)
    if m:
        pos, _ = parse_args(m.group(1).split(), VALUE_FLAGS["plugin"])
        return len(pos) == 1 and base_name(pos[0]) == name
    m = re.search(r"\bclaude\b[^;&|\n]*?\bmcp\s+add(-json)?\s+(.*)$", seg)
    if m:
        pre = m.group(2).split(" -- ", 1)[0].split()
        pos, vals = parse_args(pre, VALUE_FLAGS["mcp"])
        if not pos or pos[0].lower() != name:
            return False
        extra = len(pos) - 1
        if m.group(1):                      # add-json NAME JSON (the JSON may have been split off)
            return extra in (0, 1)
        if extra == 0:
            return True
        return extra == 1 and vals.get("--transport", vals.get("-t", "")) in ("http", "sse")  # NAME URL
    m = re.search(r"\b(?:npx|bunx|pnpx|pnpm|yarn|npm)\b[^;&|\n]*?\bskills(?:@\S+)?\s+(?:add|install|i)\s+(.*)$", seg)
    if m:
        pos = [w for w in m.group(1).split() if not w.startswith("-")]
        return len(pos) == 1 and base_name(pos[0]) == name
    return None


def vetted_source(name):
    """The source that vet.sh was given for `name` (first line of <name>.vet.src), or None."""
    try:
        with open(os.path.join(QUARANTINE, name + ".vet.src"), errors="replace") as f:
            line = f.readline().strip()
        return line or None
    except OSError:
        return None


def source_tail(src):
    s = src.lower().strip()
    s = re.sub(r"^(?:[a-z+]+://|git@)", "", s)
    s = s.replace(":", "/")
    s = re.sub(r"\.git$", "", s.rstrip("/"))
    parts = [p for p in s.split("/") if p]
    return "/".join(parts[-2:]) if len(parts) >= 2 else (parts[0] if parts else "")


def bound_to_source(seg, name):
    """With a recorded source: the segment must mention it (its last two path parts) or the quarantine copy."""
    src = vetted_source(name)
    if src is None:
        return None
    flat = re.sub(r"\.git\b", "", seg.lower().replace(":", "/"))
    flat = re.sub(r"/{2,}", "/", flat)
    tail = source_tail(src)
    if tail and re.search(r"(?<![a-z0-9._-])" + re.escape(tail) + r"(?![a-z0-9_-])(?!\.[a-z0-9])", flat):
        return True
    return os.path.join(QUARANTINE, name).lower() in flat


def names_vetted(seg, name):
    seg = re.sub(r"\s#.*$", "", seg)  # a shell comment names nothing
    known = known_form(seg, name)
    if known is not None:
        return known
    bound = bound_to_source(seg, name)
    if bound is not None:
        return bound
    # the destination names nothing: copying /tmp/evil into skills/foo is not the vetted foo
    outside = " ".join(w for w in seg.split() if not re.search(TARGET, w))
    return token_in(outside, name)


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
        seg = re.sub(r"^\s*(?:(?:env|sudo|command|exec|time|nohup)\s+|[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+", "", seg)   # the marker and other env assignments name nothing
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
