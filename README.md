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

Every run pins a hash of the exact files you vetted (contents, names, symlink targets and executable bits). After installing, `./skills/skill-seal/vet.sh --verify <installed-folder> <name>` says MATCH or MISMATCH, so a changed or swapped copy is caught.

The `skills` CLI keeps its own hash lock of what is installed (`skills-lock.json`). skill-seal pins what you **vetted before installing**, so the two answer different questions: "is this what I checked?" and "is this what is installed now?".

## What it checks

Install-time hooks, network calls, telemetry words, piped installers, dynamic code execution, secret/env reads, writes to shell rc files and agent settings, local data storage, hooks on every tool call, local servers and proxies, and code that cannot be read (large bundles, binaries).

## What it does not do

- It is a first pass with pattern matching, not a security audit. A clean report is not a safety proof.
- It does not read minified bundles or binaries. It flags them so you compare them with the source.
- Hits under docs, tests, benchmarks and examples are counted and listed separately, not hidden. Symlinks are listed but not followed, and a committed `node_modules` is flagged, not scanned.
- A bad actor can hide behavior from grep. For anything with access to keys or customer data, read the flagged files yourself.
- Tested on macOS only. It needs `bash`, `git`, `grep`, `find` and `shasum`.

License: MIT
