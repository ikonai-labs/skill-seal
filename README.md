# skill-seal

Vet, seal and verify third-party agent skills, plugins and MCP servers before you trust them.

`vet.sh` copies the source into a quarantine folder, never runs it, runs an optional scanner and greps for fixed risk patterns. `SKILL.md` teaches a coding agent (Claude Code skill format) the five questions to answer and how to report a verdict.

## Install

```bash
npx skills add ikonai-labs/skill-seal
```

or copy `skills/skill-seal/` to `~/.claude/skills/skill-seal/` (Claude Code). Read `skills/skill-seal/vet.sh` first: it is one short bash file, and that is the point of this tool.

## Use

```bash
./skills/skill-seal/vet.sh https://github.com/some/tool      # or a local folder
VET_SCANNER=/path/to/scan-folder.sh ./skills/skill-seal/vet.sh <source> my-name
```

Environment: `VET_QUARANTINE` (default `~/.skill-seal/quarantine`), `VET_SCANNER` (any executable that takes a folder), `VET_JOURNAL` (a file that gets one line per vet).

## Pin and verify

Every run pins a hash of the exact files you vetted: contents, names, symlink targets, folders (also empty ones), special files and permission bits. A stray `.git` folder, an extra file or a changed bit all give MISMATCH. After installing, `./skills/skill-seal/vet.sh --verify <installed-folder> <name>` says MATCH or MISMATCH, so a changed or swapped copy is caught.

The `skills` CLI keeps its own hash lock of what is installed (`skills-lock.json`). skill-seal pins what you **vetted before installing**, so the two answer different questions: "is this what I checked?" and "is this what is installed now?".

## What it checks

Install-time hooks, network calls, telemetry words, piped installers, dynamic code execution, secret/env reads, writes to shell rc files and agent settings, local data storage, hooks on every tool call, local servers and proxies, and code that cannot be read (large bundles, binaries).

## What it does not do

- It is a first pass with pattern matching, not a security audit. A clean report is not a safety proof.
- It does not read minified bundles or binaries. It flags them so you compare them with the source.
- Every readable file is searched, binary ones too, case-insensitive. Hits under docs, tests, examples and `*.md` are counted and listed separately, not hidden. Symlinks are listed but not followed (a link target outside the tree is not covered by the pin), and a committed `node_modules` is flagged, not scanned.
- The top-level `.git` of the package is deleted unread: the script never runs `git` on data it did not create.
- Everything quoted from the package is reduced to bounded printable text and indented, but plain text can still say anything: treat it as data, never as instructions.
- Install hooks of `package.json` (and dependencies that are not a plain version range) are read with `python3` when it is installed, otherwise by plain grep. Other build files (`setup.py`, `pyproject.toml`, `binding.gyp`, `.npmrc`, ...) are listed, not analysed.
- Only the first 25 scanner lines are shown (the total and the full output path are printed). Every pattern check can be evaded by splitting strings; a code file named `x.md` or placed under `tests/` is counted in the docs/tests group.
- Compiled files are found by extension, or by `file` for executables. A non-executable binary with no extension is not flagged.
- A bare git repository is flagged, not scanned. Package names are lower-cased (macOS disks are case-insensitive).
- A bad actor can hide behavior from grep. For anything with access to keys or customer data, read the flagged files yourself.
- Tested on macOS (bash 3.2) only. It needs `bash`, `git`, `grep`, `find`, `od` and `shasum`. A 40 MB package takes about a minute.

License: MIT

## Tests

`bash tests/run.sh` builds its hostile fixtures in a temp folder (nothing hostile is stored in the repo) and checks 40 behaviours: no git config execution, hidden code, forged report lines, pin/verify tampering, dependency grammar, injection and FIFO traps. Passes on macOS (bash 3.2) and Ubuntu 24.04 (bash 5.2, run as non-root). Tests are regression tests, not proof of safety.

## seal-guard: a hook that makes the agent vet first

> **A reminder for the agent, not a security boundary.** The hook reads command text; text can be disguised (see "What it is not" below). It lowers the chance that an agent forgets to vet, it does not stop a determined or compromised one.

`guard/seal-guard.py` is a Claude Code `PreToolUse` hook for the `Bash` tool. It refuses commands that
put outside code into Claude and tells the agent how to proceed:

- plugin and marketplace installs, MCP server adds, skills-CLI adds (`npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `npm exec`);
- `git clone`, `unzip`, `tar`, `curl`, `wget` into `~/.claude/skills`, `~/.claude/plugins` (also `.hermes`, `.codex`);
- `cp`, `mv`, `rsync`, `ln` into those folders from a source outside them;
- the same behind `sudo`, `env`, `VAR=x`, `xargs`, `bash -c '...'`, `$(...)` and backticks.

An install goes through only when the command starts with `SEAL_VETTED=<name>`, the command text mentions
`<name>`, and `$VET_QUARANTINE/<name>.vet.sha256` (written by `vet.sh`) is younger than 24 hours
(`SEAL_MAX_AGE_HOURS` changes that). So the agent has to run `vet.sh` first, read the report, and
you can answer yes or no before anything is installed.

Add it to `~/.claude/settings.json` (use your own path):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "python3 -I /path/to/skill-seal/guard/seal-guard.py" }] }
    ]
  }
}
```

`bash guard/test.sh` runs 233 hand-written cases (many of them are bypasses that reviewers found, see `guard/bypass_cases.txt`) and `python3 guard/test_matrix.py` runs 9054 generated checks (30 install forms x 20 disguises x vetting states, a benign-command list, 3000 random and 17 huge hostile inputs, timing). The CI workflow runs both on Ubuntu and macOS and `guard/` on Python 3.8 to 3.13. Logs of a by-hand run of all suites on Python 3.8 to 3.13 in Docker are in `docs/logs/`. Four independent reviews by a model that did not write the code each found real bypasses or a way to make the hook slow (a full path to `claude`, quoting that changes how the command is cut, brace and `$'..'` spellings, a comment with an apostrophe, `eval eval ...` taking exponential time, copies through `xargs`, `find -exec`, `tar -C`). Each one I could reproduce was fixed and became a test. The last version has not been reviewed again, and a fifth review would very likely find more: treat the hook as a reminder, not a wall. Run on 1082 real commands from one working session, 34 were refused. All 34 were read by their first words: 2 were real installs run on another machine, 32 were not installs (scripts that edit files inside an installed skill folder, test scripts, and install words as text; about 3% of this corpus). The corpus is private and came from a session spent building these tools, so the rate on other people's commands is not established. See EVIDENCE.md. The hook follows the documented hook contract: it reads the tool call
as JSON on stdin and answers with `permissionDecision: "deny"`; for any input it does not understand it
makes no decision.

**What it is not.** It reads command text, so it is a speed bump for an agent that forgets to vet, not a
security boundary. It does not stop: variables or `eval` that build the command (`CB=claude; $CB plugin ...`),
a script or `python -c` that runs the install, an install done outside Claude (your own terminal),
or edits made by a tool other than Bash (for example the Write tool). Every install in the command must name the vetted name as a whole word, but paths are matched as text: `..`, symlinks and unusual path spellings are not resolved, and a copy out of a skills folder is treated like an install. `SEAL_VETTED=<name>` only proves that
`vet.sh` ran and pinned a copy under that name within 24 hours; it does not say the package is safe,
and an agent can type the variable itself. For `claude plugin install`, `claude mcp add` and similar, the hook ties the install to the vetted NAME, not to the vetted source: `claude plugin install foo@other-marketplace` or an MCP server called `foo` that runs a different command passes if `foo` was vetted. Compare the source yourself. A `cd` into a skills folder followed by a download tool (`curl`, `tar`, `git clone`) is refused even when the download goes elsewhere. Commands over 100000 characters are refused. A harmless command that merely contains install-looking text
inside a heredoc or an ssh script is refused too: put such text in a file with the Write tool instead. If the command cannot be analysed (for example it nests shells too deep) it is refused, not allowed.

## Evidence Addendum (draft 0.2, not a standard)

`spec/EVIDENCE-SPEC.md` describes a small `EVIDENCE.md` file that records four things signing, scanning and
benchmarks do not: whether the checks themselves were shown able to fail (mutation results), how often they were
wrong on real data, what an outside reviewer found, and what was NOT verified. Nobody has endorsed it, it is a
draft by the authors of this repository, and a file that follows it is a record, not a certificate.

`python3 evidence/check_evidence.py EVIDENCE.md` checks that a file is well formed and consistent with itself
(for example: caught is not larger than applied, findings add up, the not-verified list is not empty). It does not
check that the numbers are true and it runs nothing from the file. `bash evidence/test.sh` runs the validator
against `evidence/fixtures/`, which is the conformance suite: `good/` must be accepted, `bad/` must be rejected
with the rule named in the file name. The study behind it (what already exists, how small standards get made and
adopted) is in `docs/EVIDENCE-RESEARCH.md`; this repository's own `EVIDENCE.md` is the first file written to it.

