# Evidence Addendum, specification 0.2 (draft)

Status: draft by the skill-seal authors. Nobody has endorsed it, it is not a standard, and a file that
conforms to it is not certified by anyone. The words MUST, SHOULD and MAY are used as in RFC 2119.

Why and what it is compared with: `docs/EVIDENCE-ADDENDUM.md`, `docs/EVIDENCE-RESEARCH.md`.

## 1. Purpose and non-purpose

An Evidence Addendum is one text file, `EVIDENCE.md`, at the root of a skill, plugin or MCP server. It is a
**record** of four things that signing, scanning and benchmarks do not record:

1. whether the package's own checks were shown able to fail (mutation results),
2. how often those checks were wrong on real data,
3. what an outside reviewer found and what became of it,
4. what was NOT verified.

It is not a certificate, not a safety claim, and not proof that the package has no malicious code. It is
self-reported unless Section 3 of the file names a real outside reviewer. Every conforming file MUST say so
(rule R-DISCLAIMER).

**Valid is not true.** A validator can check that the file is well formed and internally consistent. It cannot
check that the numbers are real. Only a person or a tool that re-runs the commands can do that.

## 2. File format

UTF-8 text (R-ENCODING; a leading byte-order mark is ignored), at most 1 MiB (R-SIZE), Markdown headings and plain
`Name: value` fields.

- A field name is matched exactly, with its capital letters, at the very start of a line, followed by a colon. An
  indented line is never a field. A field appears once in its place (R-DUPLICATE).
- A field's value is the rest of its line plus the lines after it that are indented by two or more spaces and are
  not list items. Free text may follow the numbers a field asks for; it is not checked.
- A list item is a line whose first non-space characters are `- `, at any indentation. In Section 1 every list item
  is a mutation item (see below); in Section 4 every list item is a not-verified item.
- Lines inside a fenced code block are ignored by validators. Fences follow CommonMark: a closing fence uses the same
  character, is at least as long as the opening one, and has nothing after it. Lines from an HTML comment opener at
  the start of a line up to the line holding the closer are ignored too. Indented code blocks are not recognised:
  the disclaimer and every field name must start at column 0.
- Lines end with LF, CRLF or CR.
- Numbers are ASCII digits, at most 9 digits each. Other digit characters are not numbers.
- The words `none`, `nothing`, `yes`, `no` and `not done` are the lowercase literals and count only as a whole word at
  the start of a value: `nonexistent` does not start with `none`, and `YES` is not `yes`.
- A field with nothing after the colon is empty and is an error (R-FIELD); write `not done` instead.
- A missing field is reported with the rule id of its row when the row names one (R-LABELLING, R-INDEP, R-SURVIVOR,
  R-DECLARED) and with R-FIELD otherwise.

### 2.1 Header (before the first `##` heading)

| Line | Rule |
|---|---|
| `# Evidence: <name> <version or commit>` | first non-empty line, R-TITLE |
| `Spec: evidence-addendum/0.2` | MUST, R-SPEC |
| `Date (UTC): YYYY-MM-DD` | MUST, not in the future, R-DATE |
| `Subject: ...` | MUST contain `commit <7-40 lowercase hex>` or `sha256:<64 lowercase hex>`, R-SUBJECT. It binds every number below to one artifact. |
| `Valid until: YYYY-MM-DD` | SHOULD, not before Date; a validator warns when it is missing or past (W-EXPIRY) |

### 2.2 Sections, in this order, with exactly these headings

```
## 1. Checks and their health
## 2. Real-data false positives
## 3. Independent review
## 4. Not verified
```

A missing, misspelt, out-of-order or repeated heading is an error (R-SECTIONS). Every field below is required unless it is marked SHOULD. A field that cannot be filled is written `not done`. It is never
left out (R-FIELD) and never left as a template placeholder: a value that begins with `<` and ends with `>` is read as
one (R-PLACEHOLDER).

**Section 1**

| Field | Rule |
|---|---|
| `Tests run:` | command, result `passed/total`, environments |
| `Mutations applied:` | `<n> caught by the tests: <k>` with k <= n (R-MUT-RANGE), or `not done` |
| `Survivor classification:` | MUST be present when k < n: how each surviving mutation was judged (equivalent, real, or undetermined) and on what basis, in at least three words and not starting with `none` or `nothing` (`not done` is allowed); `none survived` when k = n, and only then (R-SURVIVOR) |
| mutation list | SHOULD: lines `- <description> -> caught` or `- <description> -> NOT caught`. When present, the number of lines MUST equal n and the number of `NOT caught` lines MUST equal n - k (R-MUT-LIST) |

**Section 2**

| Field | Rule |
|---|---|
| `Corpus:` | what the real inputs are, how many, where they came from, public or private. A corpus described only as synthetic does not satisfy this section: write `not done` (R-SYNTHETIC, a heuristic: a validator reads the word `synthetic` without the word `real` and cannot judge what the text means) |
| `Flagged or refused:` | `<n> of <N>` with n <= N and N >= 1, or `not done` (R-FP-RANGE) |
| `Labelling:` | how true and false positives were decided (who or what is the ground truth), or `not done` (R-LABELLING) |
| `Reading of the flagged items:` | SHOULD: how many were true positives and how many not |

**Section 3**

| Field | Rule |
|---|---|
| `Reviewer:` | who or what reviewed (person, model, tool), or `none` |
| `Independence basis:` | why the reviewer is considered independent of the author (for example a different model, a different prompt, a different person). It is a claim, not a proof; independently written work often fails the same way. `none` when Reviewer is `none` (R-INDEP) |
| `Method:` | what the reviewer was told and could touch |
| `Findings:` | `<n> fixed: <a> accepted with reason: <b> open: <c>` with n = a + b + c (R-REV-SUM), or `not done` |
| `Findings per round:` | SHOULD, e.g. `4, 7, 3, 2` |
| `Re-review after fixes:` | SHOULD: `yes` or `no`. `no` is allowed and a validator warns (W-NO-REREVIEW) |

When `Reviewer:` is `none`, `Findings:` and `Method:` MUST be `not done` or `none` (R-REV-NONE). A review outcome
is a record of what was found. It is not an estimate of what is left.

**Section 4**

| Field | Rule |
|---|---|
| `Declared before the run:` | `yes (commit <hex>)` or `no`. `yes` means the bullet list below was committed before the checks were run, and the commit proves it. `no` is allowed and a validator warns (R-DECLARED, W-NOT-DECLARED) |
| bullets | one or more lines starting with `- `, each one thing that was not checked. An empty list is an error, and so is a list whose items all say `none`, `nothing` or `n/a` (R-NOT-VERIFIED). Limits found after the run are added with their own date and are not merged silently into the earlier list |

### 2.3 Marking numbers

Every field in Sections 1 to 3 whose value contains a digit and is not `not done` SHOULD contain one of the
words `measured` (copied from command output on the Date above), `reported` (someone else's figure, not
re-run) or `judged` (a reading by a person or model). A value without such a word is read as `judged` and a
validator warns (W-NO-MARKER).

### 2.4 Disclaimer

The file MUST contain a line, outside code blocks, that begins with the sentence
`This file is a record, not a certificate.` exactly as written (R-DISCLAIMER). The sentence inside inline code or an
HTML comment does not count.

### 2.5 What a validator cannot judge

A validator reads words, not meaning. It cannot tell whether `Reviewer: nobody` is honest next to a full review block,
whether a corpus described as real is real, or whether a number was measured. Such cases are left to the reader; the
rules above only reject what can be rejected by form and by internal consistency.

## 3. Conformance

- A file **conforms to 0.2** when a validator reports no errors. Warnings do not change conformance.
- A validator MUST NOT execute anything found in the file and MUST NOT print raw control characters, line separators (U+2028, U+2029) or other format characters from it, and MUST NOT crash on any input up to 1 MiB, whatever encoding its output stream has. It SHOULD cap the number of diagnostics it prints and say how many it left out.
- Rule identifiers (R-..., W-...) are stable within 0.x. Adding a rule is a minor version; removing or
  changing one is a new minor version with a note in `CHANGELOG.md`.
- Optional check: if the validator is given the repository, it MAY confirm that the commit named in Subject exists
  (R-COMMIT-EXISTS). That still does not show the numbers are true.

## 4. What this specification does not define

A signature format, a registry, a score, a badge, an in-toto predicate (a custom predicate URI can carry the same
four sections later), or any rule about what counts as a good result. Counting, not grading.

## 5. Exit from draft

The draft becomes 1.0 only when at least one implementation written by someone other than the authors accepts and
rejects the same fixtures, and at least one outside package publishes a conforming file. Until then everything
here may change.
