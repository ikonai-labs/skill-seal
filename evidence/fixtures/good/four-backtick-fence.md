# Evidence: example-skill 1.2.0
Spec: evidence-addendum/0.2
Date (UTC): 2026-12-10
Subject: skills/example/ at commit 1a2b3c4d5e6f
Valid until: 2027-06-10

This file is a record, not a certificate.

## 1. Checks and their health
Tests run: bash tests/run.sh -> 40/40 on macOS and Ubuntu (measured)
Mutations applied: 5 caught by the tests: 4 (measured)
Survivor classification: the one survivor swaps two git flags; judged equivalent because the output is identical (judged)
  - remove the -D skip flag -> caught
  - stop hashing permission bits -> caught
  - drop the length limit -> caught
  - disable the name check -> caught
  - swap two git flags -> NOT caught

## 2. Real-data false positives
Corpus: 1082 commands from one real working session of the author, private (measured)
Flagged or refused: 34 of 1082 (measured)
Labelling: every flagged item was read one by one by the author, no second labeller (judged)
Reading of the flagged items: 2 true positives and 32 not (judged)

## 3. Independent review
Reviewer: a second model run with a different prompt (judged)
Independence basis: a different model family, no access to the author's notes; independence is a claim (judged)
Method: read-only access to the repository, asked to find bypasses (judged)
Findings: 12 fixed: 9 accepted with reason: 2 open: 1 (measured)
Findings per round: 5, 4, 3 (measured)
Re-review after fixes: yes

## 4. Not verified
Declared before the run: yes (commit 1a2b3c4)
- behaviour inside a live session of the host agent
- false-positive rate on commands of other people

Longer fence that contains a shorter fence line; everything inside is ignored:

````
```
- <each thing you did not check>
## 3. Independent review
Flagged or refused: <n> of <N>
````
