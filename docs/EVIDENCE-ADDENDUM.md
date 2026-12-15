# Evidence Addendum (draft 0.1, superseded by spec/EVIDENCE-SPEC.md 0.2)

The normative text is `spec/EVIDENCE-SPEC.md`. This page is the original sketch and the comparison with other
work; where it differs from the specification, the specification wins.

A small, human-readable file that sits next to a skill, plugin or MCP server and answers four
questions that signing, scanning and benchmarks do not answer. It is meant to be used together with
existing artifacts, not instead of them (see "Where it fits" below).

Status: draft by the skill-seal authors. Nobody has endorsed it. Nothing here is a certification.

## The four questions

1. **Did the checks themselves work?** A checker that has never been shown to fail proves little.
   Record the deliberate breakages ("mutations") you applied to your own checker and how many
   the test suite caught.
2. **How often does it cry wolf on real data?** Run the checker on real inputs that are known to be
   ordinary and record how many it refused or flagged, and why. Synthetic test inputs do not count.
3. **Did someone who did not write it try to break it?** Record who reviewed (a different person, a
   different model, or a different tool), what they found, and what became of each finding. If no
   independent review happened, say so in this field.
4. **What was NOT verified?** A required section. An empty one means the authors did not think about it.

## Format

A file called `EVIDENCE.md` in the package root, with these headings in this order. Every number needs
its conditions (command, count of runs, environment) on the same line or the next one, and one of the
words from "Marking each number" below.

```
# Evidence: <package name> <version or commit>
Date (UTC):            <date>
Subject:               <path or commit the evidence is about>

## 1. Checks and their health
Tests run:             <command> -> <passed>/<total>, <environments>
Mutations applied:     <n>   caught by the tests: <k>
  - <short description of each mutation> -> caught | NOT caught

## 2. Real-data false positives
Corpus:                <what it is, how many items, where it came from, whether private>
Flagged or refused:    <n of N>
Reading of the flagged items: <how many were true positives, how many not, how you decided>

## 3. Independent review
Reviewer:              <person | model | tool, and that it did not write the code>
Method:                <what it was told, what it could touch>
Findings:              <n>   fixed: <a>   accepted with reason: <b>   open: <c>
Re-review after fixes: yes | no

## 4. Not verified
- <each thing you did not check, one line each>
```

Rules: a field you cannot fill is written "not done", never left out. Numbers are copied from command
output, not estimated. A mutation that was not caught stays in the list.

## Where it fits

Existing work already covers other parts of the picture. This addendum does not repeat them.

| Need | Existing artifact |
|---|---|
| Is this the directory that was reviewed? | Signing (for example the model-signing scheme NVIDIA describes in its skill-signing docs; in-toto / Sigstore attestations) |
| Is the content risky? | Scanners (SkillSpector, Snyk agent-scan) |
| Does the skill make the agent better? | Evaluation with and without the skill (the NVIDIA trust pipeline writes a `BENCHMARK.md`, https://docs.nvidia.com/skills/evaluating-agent-skills.md) |
| What does it do, who owns it, what are its limits? | Skill card / plugin card (NVIDIA), model cards |
| How was the build produced? | SLSA provenance |

In the pages the authors read, no document asks for all four of these together; two come close to one part
each: mendmark-evals counts killed and surviving mutations of agent-evaluation checkers, and Assay's Trust
Card marks claims as verified, self-reported, inferred or absent with frozen non-goals. That is a finding
from a limited search, not proof that none exists. Sources and how far each was read:
`docs/EVIDENCE-RESEARCH.md`.

## Marking each number

Borrowing the idea from Assay's claim classes (credit to them), put one word after every number or claim:
`measured` (copied from command output on the date above), `reported` (someone else's figure, not rerun),
or `judged` (a reading by a person or model, such as "all harmless"). A line without a word is read as `judged`.

## Encoding it for machines (optional)

In-toto lets you choose your own `predicateType` URI without a registry
(https://github.com/in-toto/attestation/blob/main/docs/new_predicate_guidelines.md). Its `test-result` v0.1
predicate (https://github.com/in-toto/attestation/blob/main/spec/predicates/test-result.md) has a required
result (PASSED, WARNED, FAILED) and configuration, and optional lists of test names and a URL; the page
defines no counts and no list of what was not run. The four sections could
therefore be carried as a custom predicate next to `test-result`, so the file is signed with the package.
Stryker's mutation report schema
(https://github.com/stryker-mutator/mutation-testing-elements/blob/master/packages/report-schema/src/mutation-testing-report-schema.json)
already has per-mutant statuses that section 1 can be derived from. This draft does
not define the predicate.

## Limits of this idea

- It is self-reported unless section 3 names a real outside reviewer.
- Mutation counts depend on which mutations you chose; picking easy ones inflates the number.
- It says nothing about whether the package is safe to run.
