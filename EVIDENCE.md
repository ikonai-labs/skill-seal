# Evidence: skill-seal (vet.sh and seal-guard) at commit 37416cc
Spec: evidence-addendum/0.2
Date (UTC): 2026-12-15
Subject: skills/skill-seal/vet.sh and guard/seal-guard.py at commit 37416cc (main after PR #4)
Valid until: 2027-03-15

This file is a record, not a certificate. It says what was done to the checks of this package and what was not; it
does not show that the package is safe to run. The author wrote the code and this file. Words after a number:
measured (copied from command output on the date above), reported (someone else's figure, not re-run), judged
(a reading by a person or model).

## 1. Checks and their health
Tests run: bash tests/run.sh -> 40/40; bash guard/test.sh -> 233/233; python3 guard/test_matrix.py -> 9054 checks,
  0 failed, slowest decision 0.06 s (measured, macOS bash 3.2 and Ubuntu 24.04 bash 5.2 in Docker, non-root).
  The three suites also ran on Python 3.8, 3.9, 3.10, 3.11, 3.12 and 3.13 (Docker images python:X-slim); the logs in
  docs/logs/ were made at 227 cases, an earlier revision (measured). GitHub Actions at commit 37416cc: Ubuntu and
  Python 3.8 to 3.13 jobs passed; the macOS job was cancelled after 15 minutes without running a step and its re-run
  was still queued when this was written (measured, read with gh run view).
Mutations applied: 13 caught by the tests: 12 (measured). One more seal-guard mutation, "word limit", did not apply
  because the length limit is reached first, so it is not counted. An earlier version of this file said 9 + 2 of 11;
  that was an over-count, corrected here by re-running the script (measured).
Survivor classification: the one survivor swaps two git flags in vet.sh; judged cosmetic because no behaviour change
  was found, not proven equivalent (judged).
  - vet.sh: remove "-D skip" from grep -> caught
  - vet.sh: stop hashing directory permission bits -> caught
  - vet.sh: swap two git flags -> NOT caught
  - seal-guard: no flat-word fallback -> caught
  - seal-guard: no operator-expansion refusal -> caught
  - seal-guard: no length limit -> caught
  - seal-guard: no relative path after cd -> caught
  - seal-guard: no python -m handling -> caught
  - seal-guard: name check counts option values -> caught
  - seal-guard: substitution not marked -> caught
  - seal-guard: fail open on exception -> caught
  - seal-guard: no xargs refusal -> caught
  - seal-guard: no filter of env assignments in the name check -> caught

## 2. Real-data false positives
Corpus: 1082 Bash commands from one real working session of the author, private, not published. Bias: the session
  was spent building and testing these tools, so many commands are the author's own scripts about skills and installs
  (measured). A second corpus, 147 real packages on the author's Mac (87 skill folders, 60 plugin versions), was run
  through vet.sh read-only: 146 exit 0, 1 exit 1 ("nothing to vet", an empty folder, expected), no crashes (measured).
Flagged or refused: 34 of 1082 (measured), 3.1% of this corpus.
Labelling: the author read the flagged commands; the 2 real installs in full, the other 32 by their first words only,
  no second labeller. The 147 packages were not labelled good or bad at all (judged).
Reading of the flagged items: 2 true positives (real installs run on another Mac over ssh, correctly refused) and
  32 that are not installs (scripts that edit files inside an installed skill folder, test scripts, text that mentions
  an install command). False-positive share about 3.0% of this corpus; on commands that are not scripts about skills it
  was not measured (judged). For vet.sh, 50 of 147 packages have at least one "in code" hit; these are hit rates,
  not false-positive rates (measured).

## 3. Independent review
Reviewer: separate sub-agents ("skeptics") that did not write the code, plus automated security-review rounds on
  pushed commits, plus a second assistant for the wording of this file (judged).
Independence basis: fresh sessions with no access to the author's reasoning, read-only, no network; but they are
  models of the same family as the author, so the independence is weak and they may fail the same way (judged).
Method: the skeptics were told to find unvetted installs, wrong-package passes, crashes, slow inputs and false
  positives, with the known limits listed so they would not report them. Not counted below: 18 earlier vet.sh findings
  confirmed fixed by a second sub-agent review that added 8 minor ones, and 5 points from the automated review (curl
  option clusters, a `..` segment in a source path, git checkout inside a skills folder, npx as a fetcher, curl `-o`
  with an attached path), all fixed and added to guard/bypass_cases.txt (judged).
Findings: 100 fixed: 99 accepted with reason: 1 open: 0 (measured). One finding unit is one reported case string for
  seal-guard rounds 1 to 4; the 1 accepted is a documented limit that still passes.
Findings per round: 24, 29, 23, 24 (measured). Every round found something, so the next round would very likely
  find more.
Re-review after fixes: no

## 4. Not verified
Declared before the run: no
- seal-guard inside a real Claude Code session with the hook installed (a headless run failed because the nested
  login had expired); the hook was checked only as a process with the stdin/stdout contract, 8 of 8 cases
- a review of the round-4 fixes and of the automated-review fixes made after them
- the macOS job of GitHub Actions at commit 37416cc (cancelled once, re-run queued)
- vet.sh cloning from a network URL on Linux
- the official skills-ref validator against SKILL.md
- the case `plugin install foo@other-marketplace` (the hook ties an install to a name, not to a source)
- false positives of seal-guard on commands from other people's sessions
- whether any of the 147 packages is actually unsafe (no labels)
- that anyone but the author re-ran the numbers in this file
