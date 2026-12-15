---
name: skill-seal
description: "Vet a third-party skill, plugin or MCP server before installing it: quarantine copy, scan, fixed risk checks, a pinned hash of the vetted files, and --verify to detect a changed copy. Use when the user shares something to install or asks if a tool is safe. Never runs the code under review."
---

# skill-seal

Nothing from the internet is installed until it has passed this. The code under review is never executed.

## Steps

1. Run `vet.sh <git-url-or-folder> [name]` (in this skill's folder). It copies the source into the quarantine folder (`$VET_QUARANTINE`, default `~/.skill-seal/quarantine`), with git hooks off and no submodules, runs the scanner if one is set (`$VET_SCANNER`) and greps for fixed risk patterns. It writes `<name>.vet.md` next to the copy and pins a hash of the exact files that were vetted (`<name>.vet.sha256`). Set `$VET_JOURNAL` to append a line to your journal automatically.
   - For a big repository the scanner can take minutes: run it in the background.
2. Read the hits yourself in the files. Scanner verdicts are generic pattern matches, not proof of malice: say which hits are real and which are test samples or docs.
3. Answer these five questions with evidence (file and line):
   - Does it run anything at install time (preinstall, postinstall, build scripts)?
   - What goes over the network, to where, and is it opt-in?
   - What does it store locally, for how long, and can secrets end up in it (commands, tool output)?
   - Does it sit between the agent and every command or file (hooks, proxies)? Then it sees everything. The report's section 5 lists local storage, hooks and local servers: a tool that both hooks every command and stores data keeps your keys.
   - Is there code you could not read (minified bundles, binaries) and does a checksum or source match exist?
4. Give a verdict in four short lines: SAFE / USE WITH LIMITS / DO NOT INSTALL, the main reason, what was not checked, and the rollback command if it is installed.
5. Install only after the owner says yes. Then run `vet.sh --verify <installed-folder> <name>`: MATCH means the installed files are exactly what was vetted; MISMATCH (or any later update) means vet it again before trusting it. This catches a swapped or changed copy.

## Rules

- Never run the code, its tests, its installer or `npx` of it during vetting.
- Never put secrets or customer data into the tool being tested.
- Say what you did NOT verify. A scan with no findings is not a safety proof.
