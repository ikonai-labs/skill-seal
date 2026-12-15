# Evidence: skill-seal (vet.sh) and seal-guard (main at dc16e23 plus the unpublished rewrite described below)
Date (UTC):            2026-12-15
Subject:               skills/skill-seal/vet.sh as merged in main; guard/seal-guard.py REWRITTEN after review (lexer based), not yet in main
Words after a figure:  measured = copied from command output; reported = someone else's, not rerun; judged = a reading

## 1. Checks and their health
Tests run (measured):  bash tests/run.sh -> 40/40, macOS bash 3.2 and Ubuntu 24.04 bash 5.2 (Docker, non-root)
                       bash guard/test.sh -> 233/233; python3 guard/test_matrix.py -> 9054 checks, 0 failed, slowest
                       decision 0.06 s. All three suites on Python 3.8, 3.9, 3.10, 3.11, 3.12, 3.13 (Docker images
                       python:X-slim), one log per version in docs/logs/ (the working tree, not a published commit).
                       GitHub Actions on main dc16e23 (the OLD seal-guard): success,
                       https://github.com/ikonai-labs/skill-seal/actions/runs/49487234976
                       GitHub Actions on PR #4 (commit 549ad3c): Python 3.8 to 3.13 jobs and Ubuntu passed; the
                       macOS job of that commit was still queued when this was written (read from gh pr checks).
Mutations applied (measured): vet.sh 3: 2 caught, 1 not (cosmetic: two git flags swapped)
                       seal-guard (rewritten version) 11: 9 caught by test.sh, 2 only by test_matrix.py (a third,
                       "word limit", is unreachable because the length limit comes first; the mutation did not apply)
  - vet.sh: remove "-D skip" from grep -> caught; stop hashing directory permission bits -> caught;
    swap two git flags -> NOT caught (cosmetic)
  - seal-guard: no flat-word fallback, no operator-expansion refusal, no length limit, no relative path after cd,
    no python -m, name check counts option values, substitution not marked, fail open on exception -> caught by test.sh
  - seal-guard: no xargs refusal, no filter of env assignments in the name check -> caught only by test_matrix.py

## 2. Real-data false positives
seal-guard (measured)
  Corpus:              1082 Bash commands from one real working session of the author (private, not published).
                       Bias: the session was spent building and testing these tools, so many commands are the
                       author's own scripts about skills and installs.
  Refused (OLD version):  29 of 1082 (2.7%). All 29 were read one by one (judged):
                       2 real installs, correctly refused (a `claude mcp add` run on another Mac over ssh);
                       27 not installs: 16 here-documents that create or patch vet.sh, skill-vet or the tests,
                       5 test scripts or one-liners with install words or `${X:-...}` expansions, 2 status
                       commands that read a local config folder with such an expansion, 2 journal entries and
                       2 `gh repo edit` texts that mention `npx skills add` as plain text.
  Refused (rewritten version): 34 of 1082 (3.1%): the same 2 real installs, and 32 that are not installs
                       (read by their first words only, not line by line: scripts that edit files inside an installed
                       skill folder after `cd`, test scripts, text). False-positive share about 3.0% of this corpus; on commands that are not scripts about skills the
                       share was not measured.
vet.sh over real installed packages (measured)
  Corpus:              147 real packages on this Mac (87 skill folders and 60 plugin versions), read-only.
  Result:              146 exit 0; 1 exit 1 ("nothing to vet": the folder is empty, expected); no crashes.
  Hit rates:           50 of 147 packages have at least one "in code" hit in some category. Per category,
                       packages with a hit: reads env/secrets 34, telemetry words 29, eval/exec 29, stores data
                       locally 25, outbound HTTP 24, obfuscation markers 23, local server 20, install-time
                       helpers 16, hooks into every command 14, writes outside project 13, curl|sh 1.
  Limit:               these are hit rates, not false-positive rates: nobody labelled the 147 packages as
                       good or bad, and vet.sh gives a checklist, not a verdict.
Synthetic check (not real data): vet.sh dependency grammar, 15/15 plain version strings not flagged, 13/13
                       malformed ones flagged (measured)

## 3. Independent review
Reviewer:              separate sub-agents ("skeptics") that did not write the code, read-only, no network, plus
                       repeated automated security-review rounds on pushed commits
Method:                told to find unvetted installs, wrong-package passes, crashes, slow inputs and false positives;
                       known limits were listed so they would not report them
Findings (seal-guard): round 1 (old regex version): 6 groups of blocking bypasses, 23 of 24 reproduced cases closed.
                       round 2 (same version after fixes): 29 more bypass strings and run times up to 52 s on 100 KB
                       inputs; fixed by rewriting the hook around a small shell lexer.
                       round 3 (rewrite): exponential time on `eval eval ...` (100 characters), a comment with an
                       apostrophe hiding an install, `{install,}` and `$"install"` spellings, 6 ways to write into a
                       skills folder, 6 other ways to name the CLI; 23 strings, all fixed.
                       round 4: lexer disagreeing with bash (quotes inside `$(..)` and `${..}`, `$'\x63..'`, brace words,
                       `\<newline>` in here-documents), quadratic time on lines of `cp`, `xargs cp -t`, `cpio`, `pax`,
                       `git --work-tree`, `bash -c --`, more command carriers; 24 strings, all fixed (the author re-ran
                       the strings he could reproduce, all are refused; bypass_cases.txt holds them; strings that
                       were only described in prose by a reviewer may be missing from it).
                       vet.sh: 18 findings from earlier rounds confirmed fixed by a second sub-agent review, which added
                       8 new minor findings (fixed or documented).
                       Every round found something, so the next round very likely would too.
Outside human review:  none. All reviewers above are models or tools.
Re-review after fixes: seal-guard: NO for the version described here (the round-4 fixes); vet.sh: yes

## 4. Not verified
- seal-guard running inside a real Claude Code session with the hook installed (a headless run failed: the
  nested `claude` login had expired; the hook was checked as a process with the stdin/stdout contract, 8 of 8)
- the new CI workflow (Python 3.8 to 3.13 matrix) on GitHub
- a review of the round-4 fixes
- vet.sh cloning from a network URL on Linux
- the official skills-ref validator against the SKILL.md
- the case `plugin install foo@other-marketplace` (the hook ties an install to a name, not to a source)
- false positives of seal-guard on commands from other people's sessions
- whether any of the 147 packages is actually unsafe (no labels)
Note: after the PR was opened, an automated review of the pushed commit raised four medium points (curl option
clusters, a `..` segment in a source path, git checkout/apply inside a skills folder, npx/pnpx as fetchers). All four
were fixed and added to bypass_cases.txt; test.sh now has 233 cases. The Python logs in docs/logs/ were made at 227 cases.
