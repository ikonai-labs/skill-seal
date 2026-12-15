#!/usr/bin/env python3
"""seal-guard: a Claude Code PreToolUse hook for the Bash tool.

It refuses commands that put outside code into Claude (plugin, MCP server and skill installs,
anything that writes into ~/.claude/skills or ~/.claude/plugins) unless the command starts with
SEAL_VETTED=<name> and skill-seal has pinned a fresh vetted copy called <name>.

This is a reminder for an agent that forgets to vet, NOT a security boundary: it reads
command text, and text can be disguised. See the README.

Design: the command is split into simple commands by a small shell lexer (quotes, escapes, $'..',
${..}, $(..), backticks, redirections, ; & | newline, bash -c / eval / env -S / ssh strings), then the
word lists are analysed in one linear pass. Nothing runs a regular expression over the whole command,
so a long hostile input cannot make the hook slow. Anything the hook cannot analyse is refused.
"""
import fnmatch, json, os, re, sys, time

MAX_AGE_H = float(os.environ.get("SEAL_MAX_AGE_HOURS", "24"))
QUARANTINE = os.environ.get("VET_QUARANTINE") or os.path.expanduser("~/.skill-seal/quarantine")
MAX_LEN = 100000      # longer commands are refused: analysing them is not worth the risk
MAX_DEPTH = 8         # nested bash -c / eval / $( ) levels
MAX_WORDS = 1500      # one simple command with more words than this is refused
MAX_TOTAL_WORDS = 50000   # all words of the whole command, carriers included
MAX_TOTAL_CHARS = 400000  # all text the lexer reads, carriers included (stops eval fan-out)
MAX_EXTRA = 300       # bash -c / eval / ssh strings in one command
BUDGET = {"words": 0, "chars": 0}

TARGET = re.compile(r"\.(?:claude|hermes|codex)/+(?:skills|plugins)\b", re.I)
DOTDIR = re.compile(r"\.(?:claude|hermes|codex)/*$", re.I)
INTERNAL = re.compile(r"^(?:~|\$V|\$HOME|/(?:Users|home)/[^/]+|/root)/\.(?:claude|hermes|codex)/+(?:skills|plugins)\b", re.I)
KEYWORDS = ("claude", ".claude", ".hermes", ".codex", "skills", "plugins")
SUBCMDS = ("plugin", "install", "i", "add", "add-json", "marketplace", "mcp", "update", "upgrade")
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
COPIERS = {"cp", "mv", "rsync", "ln", "install", "ditto"}
NOT_EXECUTED = {"echo", "printf", "grep", "rg"}
PLAIN_FETCHERS = {"cpio", "pax", "bsdcpio", "aria2c", "axel", "degit", "gdown", "unzip", "bsdtar", "7z", "7za", "7zr", "wget", "ditto", "tee", "dd", "scp", "sftp", "rclone",
                  "aws", "gsutil", "svn", "hg"}
PKG_MANAGERS = {"npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "pip", "pip3", "pipx", "uv"}
CARRIER_TOOLS = {"ssh", "su", "sudo", "watch", "timeout", "parallel", "tmux", "script", "flock", "doas", "runuser", "setsid",
                 "nohup", "nice", "chroot", "docker", "kubectl", "lxc", "sg", "stdbuf", "screen", "busybox", "command",
                 "builtin", "time", "exec"}
GIT_FETCH = {"clone", "submodule", "pull", "fetch", "worktree", "remote"}
PLACEHOLDER = "$V"    # a ${...} expansion
SUBST = "\x01"        # a $(...) or backtick substitution

# options that take a value, per tool: the value does not name the package
VALUE_OPTS = {
    "curl": {"-A", "-H", "-o", "-d", "-X", "-e", "-u", "-b", "-F", "--user-agent", "--header", "--output", "--data",
             "--request", "--referer", "--user", "--cookie", "--output-dir", "--proxy", "-x"},
    "wget": {"-O", "-P", "-U", "-e", "--header", "--user-agent", "--output-document", "--directory-prefix"},
    "git": {"-b", "--branch", "-c", "--config", "--depth", "-o", "--origin", "--template", "-j", "--jobs", "-C", "--reference"},
    "cp": {"-S", "--suffix", "-t", "--target-directory"},
    "mv": {"-S", "--suffix", "-t", "--target-directory"},
    "tar": {"-C", "--directory", "-f", "--file", "--exclude", "--strip-components"},
    "unzip": {"-d", "-x", "-P"},
}


def ansi_decode(t):
    """Decode the escapes of $'...' the way bash does (enough of them: \\xHH, \\NNN, \\uHHHH, \\UHHHHHHHH, \\n ...)."""
    out, i, n = [], 0, len(t)
    simple = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v",
              "\\": "\\", "'": "'", '"': '"', "?": "?"}
    while i < n:
        c = t[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        d = t[i + 1]
        if d in simple:
            out.append(simple[d])
            i += 2
        elif d == "x":
            m = re.match(r"[0-9A-Fa-f]{1,2}", t[i + 2:])
            if m:
                out.append(chr(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
            else:
                out.append("\\x")
                i += 2
        elif d in "01234567":
            m = re.match(r"[0-7]{1,3}", t[i + 1:])
            out.append(chr(int(m.group(0), 8) & 0xFF))
            i += 1 + len(m.group(0))
        elif d in "uU":
            m = re.match(r"[0-9A-Fa-f]{1,%d}" % (4 if d == "u" else 8), t[i + 2:])
            if m:
                try:
                    out.append(chr(int(m.group(0), 16)))
                except (ValueError, OverflowError):
                    out.append("?")
                i += 2 + len(m.group(0))
            else:
                out.append("\\" + d)
                i += 2
        else:
            out.append("\\" + d)
            i += 2
    return "".join(out)


def brace_variants(w, limit=64):
    """The words that bash would make of a word with {a,b} groups (at most `limit`)."""
    out = [w]
    for _ in range(6):
        nxt, changed = [], False
        for v in out:
            m = re.search(r"\{([^{}]*,[^{}]*)\}", v)
            if m:
                changed = True
                for a in m.group(1).split(","):
                    nxt.append(v[:m.start()] + a + v[m.end():])
            else:
                nxt.append(v)
        out = nxt[:limit]
        if not changed:
            break
    return out


class TooComplex(Exception):
    pass


# ---------------------------------------------------------------- lexer

class Lexer:
    """Splits shell text into simple commands: (words, redirections, piped). Quotes and escapes are removed."""

    def __init__(self, empty, out, flags, depth):
        if depth > MAX_DEPTH:
            raise TooComplex("nested too deep")
        self.empty, self.out, self.flags, self.depth = empty, out, flags, depth
        self.words, self.redirs, self.cur, self.have = [], [], [], False
        self.pending, self.piped, self.next_piped = None, False, False
        self.heredocs = []

    def endword(self):
        if self.have:
            w = "".join(self.cur)
            if self.pending is not None:
                self.redirs.append((self.pending, w))
                if self.pending == "<<":
                    self.heredocs.append(w)
                self.pending = None
            else:
                self.words.append(w)
                BUDGET["words"] += 1
                if len(self.words) > MAX_WORDS or BUDGET["words"] > MAX_TOTAL_WORDS:
                    raise TooComplex("too many words")

        self.cur, self.have = [], False

    def endcmd(self, pipe=False):
        self.endword()
        self.pending = None
        if self.words or self.redirs:
            self.out.append((self.words, self.redirs, self.piped))
        self.words, self.redirs = [], []
        self.piped = self.next_piped
        self.next_piped = pipe
        self.piped = pipe if pipe else False

    def sub(self, text):
        Lexer(self.empty, self.out, self.flags, self.depth + 1).run(text)

    def paren_end(self, text, i):
        depth = 1
        n = len(text)
        while i < n:
            c = text[i]
            if c == "\\":
                i += 2
                continue
            if c == "'":
                j = text.find("'", i + 1)
                i = n if j < 0 else j + 1
                continue
            if c == '"':
                j = i + 1
                while j < n and text[j] != '"':
                    j += 2 if text[j] == "\\" else 1
                i = j + 1
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return i
            i += 1
        return n

    def brace_end(self, text, i):
        """index of the } that closes the ${ at text[i:i+2], looking through quotes and nested braces"""
        n, k, depth = len(text), i + 2, 1
        while k < n:
            c = text[k]
            if c == "\\":
                k += 2
                continue
            if c == "'":
                j = text.find("'", k + 1)
                k = n if j < 0 else j + 1
                continue
            if c == '"':
                j = k + 1
                while j < n and text[j] != '"':
                    j += 2 if text[j] == "\\" else 1
                k = j + 1
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return k
            k += 1
        return n

    def expansion(self, text, i):
        """text[i] is the '$' of ${...}; returns the index after the closing brace."""
        j = self.brace_end(text, i)
        inner = text[i + 2:j]
        if re.search(r"[^A-Za-z0-9_]", inner):
            self.flags.add("dyn")
        if not self.empty:
            self.cur.append(PLACEHOLDER)
        self.have = True
        return j + 1

    def substitution(self, text, i):
        """text[i:i+2] == '$(' ; lex the inside separately, keep a marker in the current word."""
        k = self.paren_end(text, i + 2)
        self.flags.add("subst")
        self.sub(text[i + 2:k])
        self.cur.append(SUBST)
        self.have = True
        return k + 1

    def backtick(self, text, i):
        k = text.find("`", i + 1)
        if k < 0:
            k = len(text)
        self.flags.add("subst")
        self.sub(text[i + 1:k])
        self.cur.append(SUBST)
        self.have = True
        return k + 1

    def dquote(self, text, i):
        n = len(text)
        j = i + 1
        self.have = True
        while j < n and text[j] != '"':
            ch = text[j]
            if ch == "\\" and j + 1 < n:
                nx = text[j + 1]
                if nx == "\n":
                    j += 2
                    continue
                if nx in '"\\$`':
                    self.cur.append(nx)
                    j += 2
                    continue
                self.cur.append("\\")
                j += 1
                continue
            if ch == "$" and text[j + 1:j + 2] == "(":
                j = self.substitution(text, j)
                continue
            if ch == "$" and text[j + 1:j + 2] == "{":
                j = self.expansion(text, j)
                continue
            if ch == "`":
                j = self.backtick(text, j)
                continue
            self.cur.append(ch)
            j += 1
        return j + 1

    def heredoc_body(self, text, i):
        """Read the bodies of the here-documents opened on the line just ended. Each body line is analysed as a
        command line of its own (an apostrophe in a body must not swallow the rest of the command)."""
        n = len(text)
        for delim in self.heredocs:
            while i < n:
                j = text.find("\n", i)
                line = text[i:] if j < 0 else text[i:j]
                i = n if j < 0 else j + 1
                while line.endswith("\\") and i < n:
                    j2 = text.find("\n", i)
                    nxt = text[i:] if j2 < 0 else text[i:j2]
                    i = n if j2 < 0 else j2 + 1
                    line = line[:-1] + nxt
                if line.lstrip("\t") == delim:
                    break
                self.sub(line)
        self.heredocs = []
        return i

    def run(self, text):
        n, i = len(text), 0
        BUDGET["chars"] += n
        if BUDGET["chars"] > MAX_TOTAL_CHARS:
            raise TooComplex("too much text")
        while i < n:
            c = text[i]
            if c == "#" and not self.have:
                j = text.find("\n", i)
                i = n if j < 0 else j
                continue
            if c == "\\":
                if i + 1 < n:
                    if text[i + 1] != "\n":
                        self.cur.append(text[i + 1])
                        self.have = True
                    i += 2
                else:
                    i += 1
                continue
            if c == "'":
                j = text.find("'", i + 1)
                if j < 0:
                    j = n
                self.cur.append(text[i + 1:j])
                self.have = True
                i = j + 1
                continue
            if c == '"':
                i = self.dquote(text, i)
                continue
            if c == "$":
                nx = text[i + 1:i + 2]
                if nx == '"':  # $"..." is a plain double-quoted string for our purposes
                    i += 1
                    continue
                if nx == "'":
                    j, buf = i + 2, []
                    while j < n and text[j] != "'":
                        if text[j] == "\\" and j + 1 < n:
                            buf.append(text[j])
                            j += 1
                        buf.append(text[j])
                        j += 1
                    self.cur.append(ansi_decode("".join(buf)))
                    self.have = True
                    i = j + 1
                    continue
                if nx == "(":
                    i = self.substitution(text, i)
                    continue
                if nx == "{":
                    i = self.expansion(text, i)
                    continue
                self.cur.append("$")
                self.have = True
                i += 1
                continue
            if c == "`":
                i = self.backtick(text, i)
                continue
            if c in " \t":
                self.endword()
                i += 1
                continue
            if c in ";\n":
                self.endcmd()
                i += 1
                if c == "\n" and self.heredocs:
                    i = self.heredoc_body(text, i)
                continue
            if c == "&":
                if text[i + 1:i + 2] == ">":
                    self.endword()
                    j = i + 2
                    if text[j:j + 1] == ">":
                        j += 1
                    self.pending = "&>"
                    i = j
                    continue
                self.endcmd()
                i += 1
                continue
            if c == "|":
                self.endcmd(pipe=True)
                i += 1
                continue
            if c in "()":
                self.endcmd()
                i += 1
                continue
            if c in "{}" and not self.have and (i + 1 >= n or text[i + 1] in " \t\n;"):
                i += 1
                continue
            if c in "<>":
                if self.have and "".join(self.cur).isdigit():
                    self.cur, self.have = [], False
                self.endword()
                j, op = i + 1, c
                nx = text[j:j + 1]
                if nx == "(":
                    self.flags.add("subst")
                    k = self.paren_end(text, j + 1)
                    self.sub(text[j + 1:k])
                    self.cur.append(SUBST)
                    self.have = True
                    i = k + 1
                    continue
                if c == ">" and nx in (">", "|"):
                    op += nx
                    j += 1
                elif c == ">" and nx == "&":
                    j += 1
                    k = j
                    while k < n and text[k] in "0123456789-":
                        k += 1
                    if k > j:
                        i = k
                        continue
                elif c == "<" and nx == "<":
                    j += 1
                    if text[j:j + 1] == "<":
                        j += 1
                        op = "<<<"
                    else:
                        if text[j:j + 1] == "-":
                            j += 1
                        op = "<<"
                self.pending = op
                i = j
                continue
            self.cur.append(c)
            self.have = True
            i += 1
        self.endcmd()


def lex_all(cmd, empty):
    BUDGET["words"] = BUDGET["chars"] = 0
    out, flags = [], set()
    Lexer(empty, out, flags, 0).run(cmd)
    return out, flags


# ---------------------------------------------------------------- helpers

def basename(w):
    return w.rstrip("/").rsplit("/", 1)[-1].lstrip("\\")


def normpath(w):
    w = re.sub(r"/(?:\./)+", "/", w)
    return re.sub(r"/{2,}", "/", w)


def _brace(m):
    for a in m.group(1).split(","):
        if a in KEYWORDS or a in SUBCMDS:
            return a
    return m.group(0)


def canon(w):
    """Spell a word the same way regardless of ./ // and glob or {a,b} disguises of the keywords."""
    if "{" in w and "," in w:
        for v in brace_variants(w):
            if tgt(v) or v in KEYWORDS or v in SUBCMDS or basename(v) in ("claude", "claude-code", "skills", "openskills", "add-skill"):
                w = v
                break
    if "*" in w or "?" in w or "[" in w:
        parts = w.split("/")
        for k, p in enumerate(parts):
            if ("*" in p or "?" in p or "[" in p) and len(re.sub(r"[*?\[\]]", "", p)) >= 1:
                for kw in KEYWORDS:
                    if fnmatch.fnmatchcase(kw, p):
                        parts[k] = kw
                        break
        w = "/".join(parts)
    return normpath(w)


def tgt(w):
    return bool(TARGET.search(w))


def is_assign(w):
    return bool(re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w))


def first_real(cw):
    for k, w in enumerate(cw):
        if not is_assign(w):
            return k
    return len(cw)


def after(s, j, subs):
    """index of the first non-option word after position j if it is one of subs, else None"""
    k = j + 1
    while k < len(s) and s[k].startswith("-"):
        k += 1
    return k if k < len(s) and s[k] in subs else None


# ---------------------------------------------------------------- detection

def cli_hit(cw):
    """Words of a CLI install (from the CLI word on), or None."""
    n = len(cw)
    for i, w in enumerate(cw):
        b = basename(w)
        if b in ("claude", "claude-code") or SUBST in w or ("claude-code" in w and "templates" not in w):
            rest = cw[i:]
            for j, x in enumerate(rest):
                if j == 0:
                    continue
                if x in ("plugin", "plugins"):
                    k = after(rest, j, ("install", "i", "marketplace", "update", "upgrade"))
                    if k is not None and (rest[k] != "marketplace" or after(rest, k, ("add",)) is not None):
                        return cw[i:]
                if x == "mcp" and after(rest, j, ("add", "add-json")) is not None:
                    return cw[i:]
        if b == "gh" and len(cw) > i + 2 and cw[i + 1] in ("skill", "skills") and cw[i + 2] in ("install", "add", "i"):
            return cw[i:]
        if b in ("skills", "openskills", "add-skill") or b.startswith("skills@"):
            if b == "add-skill" or after(cw, i, ("add", "install", "i")) is not None:
                return cw[i:]
        if "claude-code-templates" in b:
            return cw[i:]
    return None


def is_help_only(hit):
    return len(hit) >= 2 and hit[-1] in ("--help", "-h") and not any(
        x not in ("claude", "plugin", "plugins", "install", "i", "marketplace", "add", "mcp", "add-json", "--help", "-h")
        and not x.startswith("-") for x in [basename(hit[0])] + hit[1:])


def copies_in(tool, args, in_target):
    """cp/mv/ln/install/rsync/ditto whose DESTINATION is a skills or plugins folder and which takes a source from
    outside them. Destination: the value of -t / --t* (also in clusters), else the last path ('.' counts as the
    target after a cd into it). Ambiguous option clusters are judged under both readings."""
    rest = [w for w in args if w not in ("--", ";", "+")]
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
        return tgt(d) or (in_target and d in (".", "./", "*"))

    return any(is_target(d) and any((not INTERNAL.match(x)) or (".." in x.split("/")) for x in ss) for d, ss in readings)


def git_sub(args):
    k = 0
    while k < len(args):
        a = args[k]
        if a in ("-c", "-C"):
            k += 2
            continue
        if a.startswith("-"):
            k += 1
            continue
        return a
    return None


HEAVY = COPIERS | PLAIN_FETCHERS | PKG_MANAGERS | {"curl", "tar", "gtar", "bsdtar", "git", "gh", "python", "python3"}


def fs_hit(cw, redirs, in_t):
    """True when the command writes foreign code into a skills or plugins folder."""
    for op, t in redirs:
        if op in ("<", "<<", "<<<"):
            continue
        t = canon(t)
        if tgt(t) or (in_t and not t.startswith(("/", "~", "$"))):
            return True
    mentions = any(tgt(w) for w in cw)
    heavy = 0
    for i, w in enumerate(cw):
        b = basename(w)
        if b in HEAVY:
            heavy += 1
            if heavy > 40:
                raise TooComplex("too many copy or fetch words in one command")
        args = cw[i + 1:]
        if b in COPIERS and copies_in(b, args, in_t):
            return True
        if not (mentions or in_t):
            continue
        if b in PLAIN_FETCHERS and args:
            return True
        if b == "curl" and any(a in ("-o", "-O", "-J", "-OJ", "--output", "--output-dir", "--remote-name") or a.startswith("--output") or re.fullmatch(r"-[A-Za-z]*[oOJ][A-Za-z0-9._/~-]*", a) for a in args):
            return True
        if b in ("tar", "gtar", "bsdtar") and args:
            if re.fullmatch(r"[A-Za-z]*x[A-Za-z]*", args[0]) or any(re.fullmatch(r"-[A-Za-z]*x[A-Za-z]*", a) for a in args) or "--extract" in args or "--get" in args:
                return True
        if b == "git" and (git_sub(args) in GIT_FETCH or (git_sub(args) in ("checkout", "apply", "am", "restore", "reset", "merge", "rebase")
                                                          and (in_t or mentions or any(a == "-C" or a.startswith("--work-tree") for a in args)))):
            return True
        if b.startswith("python") and "-m" in args and any(a in ("zipfile", "tarfile", "shutil", "pip") for a in args):
            return True
        if b == "gh" and (args[:2] == ["repo", "clone"] or "download" in args[:3]):
            return True
        if b in PKG_MANAGERS and any(a in ("install", "i", "add", "ci", "update", "dlx", "exec") for a in args):
            return True
    return False


def expand_carriers(cmds, flags, empty, depth=0):
    """Add the commands hidden in bash -c STRING, eval ..., env -S STRING and ssh host 'STRING'."""
    extra = []
    for words, redirs, piped in cmds:
        for i, w in enumerate(words):
            b = basename(w)
            if i + 1 < len(words) and re.fullmatch(r"-[A-Za-z]*c", w) and re.search(r"\s", words[i + 1]):
                extra.append(words[i + 1])
            if b in SHELLS:
                for j in range(i + 1, min(i + 40, len(words))):
                    if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", words[j]):
                        k = j + 1
                        while k < len(words) and words[k] == "--":
                            k += 1
                        if k < len(words):
                            extra.append(words[k])
                        break
            elif b == "eval":
                extra.append(" ".join(words[i + 1:]))
            elif b == "env":
                for j in range(i + 1, min(i + 8, len(words))):
                    if words[j].startswith("-S") and len(words[j]) > 2:
                        extra.append(words[j][2:])
                    elif words[j] in ("-S", "--split-string") and j + 1 < len(words):
                        extra.append(words[j + 1])
            elif b in CARRIER_TOOLS:
                extra.extend(x for x in words[i + 1:] if " " in x)
    if not extra:
        return cmds
    if len(extra) > MAX_EXTRA:
        raise TooComplex("too many nested command strings")
    if depth >= MAX_DEPTH:
        raise TooComplex("nested too deep")
    new = []
    for text in extra:
        out = []
        Lexer(empty, out, flags, depth + 1).run(text)
        new.extend(out)
    return cmds + expand_carriers(new, flags, empty, depth + 1)


def analyse(cmd, empty):
    """-> (list of hits, flags). A hit is ('cli', words) or ('fs', words)."""
    cmds, flags = lex_all(cmd, empty)
    cmds = expand_carriers(cmds, flags, empty)
    hits = []
    in_t = in_dot = False
    for words, redirs, piped in cmds:
        cw = [canon(w) for w in words]
        if piped and any(basename(w) == "xargs" for w in cw):
            for q, w in enumerate(cw):  # the sources arrive on stdin and cannot be seen: add one after the copier
                if basename(w) in COPIERS:
                    cw = cw[:q + 1] + ["/dev/stdin"] + cw[q + 1:]
                    break
        for i, w in enumerate(cw):
            if basename(w) in ("cd", "pushd") and i + 1 < len(cw):
                a = [x for x in cw[i + 1:] if not x.startswith("-")]
                a = a[0] if a else ""
                if tgt(a + "/") or (in_dot and a.strip("./") in ("skills", "plugins")):
                    in_t, in_dot = True, False
                elif DOTDIR.search(a):
                    in_t, in_dot = False, True
                else:
                    in_t = in_dot = False
                break
        if in_dot:  # after cd into ~/.claude, a relative skills/ or plugins/ path is the target
            cw = [".claude/" + w.lstrip("./") if re.match(r"^(?:\./)?(?:skills|plugins)(?:/|$)", w) else w for w in cw]
        k = first_real(cw)
        text_only = k < len(cw) and basename(cw[k]) in NOT_EXECUTED
        redir_hit = fs_hit([], redirs, in_t) if redirs else False
        if text_only:
            if redir_hit:
                hits.append(("fs", cw, piped))
            continue
        px = bool(piped) and any(basename(w) == "xargs" for w in cw)
        h = cli_hit(cw)
        if h is not None and not is_help_only(h):
            hits.append(("cli", h, px))
            continue
        if redir_hit or fs_hit(cw, redirs, in_t):
            hits.append(("fs", cw, px))
            continue
        # fallback: a quoted word with spaces may hide a command ("bash -c claude" ...): split it and look again
        flat = [p for w in cw for p in (w.split() if re.search(r"\s", w) else [w])]
        if len(flat) != len(cw):
            h = cli_hit(flat)
            if h is not None and not is_help_only(h):
                hits.append(("cli", h, px))
            elif fs_hit(flat, [], in_t):
                hits.append(("fs", flat, px))
    return hits, flags


def hits_of(cmd):
    if len(cmd) > MAX_LEN:
        raise TooComplex("command too long")
    hits, flags = analyse(cmd, False)
    if "${" in cmd:
        more, f2 = analyse(cmd, True)
        for h in more:
            if h not in hits:
                hits.append(h)
        flags |= f2
    if "dyn" in flags and re.search(r"skills|plugins|\.claude|\.hermes|\.codex|\.(?:cl|he|co)\$", cmd):
        raise TooComplex("operator expansion near a skills or plugins path")
    return hits, flags


def install_segments(cmd):
    """Every piece of the command that installs something, as text (for tests and messages)."""
    hits, _ = hits_of(cmd)
    return [" ".join(h[1]) for h in hits]


def is_install(cmd):
    return bool(hits_of(cmd)[0])


# ---------------------------------------------------------------- vetting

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


def known_form(s, name):
    """True/False for the plugin, MCP and skills-CLI forms (exactly one thing is installed and it must be `name`);
    None for any other form. A plugin or MCP install cannot be tied to the vetted SOURCE, only to the name."""
    if any(SUBST in x for x in s):
        return False
    for j, x in enumerate(s):
        if j == 0:
            continue
        if x in ("plugin", "plugins"):
            k = after(s, j, ("install", "i"))
            if k is not None:
                pos, vals = parse_args(s[k + 1:], VALUE_FLAGS["plugin"])
                if len(pos) != 1 or base_name(pos[0]) != name:
                    return False
                return "--marketplace" not in vals or token_in(vals["--marketplace"], name)
            k = after(s, j, ("marketplace",))
            if k is not None and after(s, k, ("add",)) is not None:
                pos, _ = parse_args(s[after(s, k, ("add",)) + 1:], VALUE_FLAGS["plugin"])
                return len(pos) == 1 and base_name(pos[0]) == name
        if x == "mcp":
            k = after(s, j, ("add", "add-json"))
            if k is not None:
                args = s[k + 1:]
                pre = args[:args.index("--")] if "--" in args else args
                pos, vals = parse_args(pre, VALUE_FLAGS["mcp"])
                if not pos or pos[0].lower() != name:
                    return False
                extra = len(pos) - 1
                if s[k] == "add-json":
                    return extra in (0, 1)
                if extra == 0:
                    return True
                return extra == 1 and vals.get("--transport", vals.get("-t", "")) in ("http", "sse")
    for i, w in enumerate(s):
        b = basename(w)
        if b == "skills" or b.startswith("skills@"):
            k = after(s, i, ("add", "install", "i"))
            if k is not None:
                pos = [x for x in s[k + 1:] if not x.startswith("-")]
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


def source_words(cw):
    """The words that can name what is being fetched: no env assignments, options and their values, destinations."""
    cw = [w for w in cw if not is_assign(w) and basename(w) not in ("env", "sudo", "command", "exec", "time", "nohup", "nice", "xargs")]
    tool = basename(cw[0]) if cw else ""
    for w in cw:
        if basename(w) in VALUE_OPTS:
            tool = basename(w)
            break
    vopts = VALUE_OPTS.get(tool, set())
    out, skip = [], False
    for w in cw:
        if skip:
            skip = False
            continue
        if w.startswith("-"):
            skip = w in vopts
            continue
        if tgt(w) or w in (".", "./", "*"):
            continue
        out.append(re.split(r"[?#]", w, maxsplit=1)[0])
    return out[1:]  # the first word is the command itself


def bound_to_source(words, name):
    src = vetted_source(name)
    if src is None:
        return None
    flat = " ".join(words).lower().replace(":", "/")
    flat = re.sub(r"\.git\b", "", flat)
    flat = re.sub(r"/{2,}", "/", flat)
    tail = source_tail(src)
    if tail and re.search(r"(?<![a-z0-9._-])" + re.escape(tail) + r"(?![a-z0-9_-])(?!\.[a-z0-9])", flat):
        return True
    q = os.path.join(QUARANTINE, name).lower()
    return bool(re.search(re.escape(q) + r"(?![a-z0-9_.-])", flat))


def names_vetted(kind, words, name):
    if kind == "cli":
        known = known_form(words, name)
        if known is not None:
            return known
    sw = source_words(words)
    if any(".." in w.split("/") for w in sw):
        return False
    bound = bound_to_source(sw, name)
    if bound is not None:
        return bound
    return token_in(" ".join(sw), name)


def refusal(cmd, hits, flags):
    how = ("seal-guard: vet it first. 1) run skill-seal's vet.sh on the source (it copies into quarantine "
           "and never runs it); 2) read the report and get the owner's yes; "
           "3) repeat the command starting with SEAL_VETTED=<name> (the name given to vet.sh).")
    m = re.match(r"^\s*SEAL_VETTED=([A-Za-z0-9._-]+)\s+(.*)$", cmd, re.S)
    if not m:
        return how
    name = m.group(1).lower()
    if name in ("", ".", "..") or ".vet." in name:
        return "seal-guard: bad name '%s'. %s" % (name, how)
    for kind, words, px in hits:
        if px:
            return "seal-guard: piped input to xargs adds arguments the hook cannot see. %s" % how
        if not names_vetted(kind, words, name):
            return "seal-guard: every install in the command must be the vetted '%s'; this one is not: %s. %s" % (
                name, " ".join(words)[:80], how)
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
        hits, flags = hits_of(cmd)
        if not hits:
            return None
        return refusal(cmd, hits, flags)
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
