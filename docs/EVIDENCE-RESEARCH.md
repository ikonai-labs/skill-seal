# Evidence Addendum: what already exists (checked 2026-12-15)

Method: web surveys by sub-agents, then the primary pages below were opened and read (by a second round of
sub-agents and by the author). Each item says how far it was read. Licences are given only when a page showed one.

## Read in full or nearly (primary pages)
- NVIDIA agent-skills documentation, from https://docs.nvidia.com/skills/agent-skill-trust-pipeline (the
  pipeline), https://docs.nvidia.com/skills/skill-cards.md, https://docs.nvidia.com/skills/evaluating-agent-skills.md,
  https://docs.nvidia.com/skills/release-checklist.md, https://docs.nvidia.com/skills/signing-agent-skills.md.
  Skill card headings: description, owner, licence, use case, deployment geography, requirements, known risks and
  mitigations, references, output, version, ethical considerations. Plugin card adds: compatible agents,
  components, capability and permission summary, data flow and security, disable and revoke, "Testing completed"
  (a link to the benchmark report). Scan, evaluation with and without the skill, and signing are separate
  artifacts. None of these pages records mutation results of the checkers, false-positive counts, the outcome of
  an independent review, or a required "not verified" list. Not opened: the SkillEvaluator docs and the card
  template on GitHub (NVIDIA/Trustworthy-AI); the plugin-card template page does not exist at the guessed URL.
- in-toto attestation: Statement v1 has `subject`, `predicateType` (a URI you choose, no registry needed),
  `predicate`. The `test-result` predicate (v0.1) has a PASSED/WARNED/FAILED result, a configuration and name
  lists; no counts and no list of tests not run. Other predicates in the folder include `scai`, `svr`, `vsa`,
  `vuln`, `provenance`. Source: https://github.com/in-toto/attestation (spec/v1/statement.md, spec/predicates).
- SLSA verification summary, https://slsa.dev/spec/v1.1/verification_summary (page marked retired; v1.2 not
  opened): verifier, policy, verificationResult, verifiedLevels; producers may add extension fields named by URI.
- Stryker mutation report schema (mutation-testing-elements): per-mutant status values Killed, Survived,
  NoCoverage, CompileError, RuntimeError, Timeout, Ignored, Pending; no summary counts in the schema.
- OpenSSF Scorecard, https://github.com/ossf/scorecard/blob/main/docs/checks.md: 20 checks (list read); none
  records mutation, false-positive or review outcomes; Code-Review is a repository-level check.
- Assay (MIT), https://docs.getassay.dev/ and its README: a "Trust Card" built from a Trust Basis, with claim
  classes `verified`, `self_reported`, `inferred`, `absent` and frozen non-goals. Closest existing idea to a
  "not verified" statement; no mutation results, no false-positive counts, no recorded independent review.
- OWASP Agentic Skills Top 10 (CC BY-SA 4.0 per the page footer), skill-development guide and scanner
  integration page, https://owasp.github.io/www-project-agentic-skills-top-10/: review checklists without
  recorded results; false-positive handling is advice ("implement confidence scoring"), not a record.
## Read in part (word search or truncated page)
- Agent Skills specification, https://agentskills.io/specification: word search found no integrity, attestation, provenance or
  tested fields in what was searched; fields seen: licence, compatibility, metadata, allowed-tools.
- mendmark-evals 0.7.2 (MIT), https://pypi.org/project/mendmark-evals/: mutation testing of agent evaluators,
  reports mutations, killed, survived, kill rate. It covers the question "do the checks of an agent evaluation
  work" for evaluators. It does not cover skills or plugins, false positives, or review outcomes. Page body was
  truncated when read.
- DAG-TOML / agent-assurance (Apache-2.0), https://github.com/verivus-oss/agent-assurance: a data format for how
  agents plan work, cite evidence and prove readiness for human review; its own repository requires an
  independent multi-LLM review for substantive changes. It is about agent work plans, not about evidence for a
  package. The README was searched for the four topics, not read line by line.

## Skimmed only
https://github.com/KellerAI/llm-agent-assurance-standard and https://github.com/ax4-io/agent-assurance-protocol-spec
(runtime action assurance for agents; README searched for the four topics only).

## Link-checked only (page opens; contents taken from the first survey)
PromptSign draft, MCP Registry "about", Snyk agent-scan, OpenSSF Best Practices criteria, Model Cards
(arXiv 1810.03993), Datasheets (1803.09010), EvalCards (2511.21695), BetterBench (2411.12990), Holistic Agent
Leaderboard (2510.11977), NIST AI 600-1, LongMemEval and LoCoMo repositories. The papers
https://arxiv.org/abs/2606.01494 and https://arxiv.org/abs/2603.16572 exist under the titles used; their figures
were not re-derived. The Sigstore cosign attestation docs link returned 404 and is not relied on.

## Not readable
The test-provenance-guard skill page returns HTTP 410 (gone).

## Names
"Agent Passport" is a Workday product, "test passport" appears in an unrelated open-source credential project,
"Trust Card" is Assay's, "skill card" and "plugin card" are NVIDIA's. This draft uses none of them. The name
"Evidence Addendum" was searched twice, not exhaustively.

## What is and is not already covered (after reading)
- Mutation results of the checker: covered for agent-evaluation scoring by mendmark-evals and as a per-mutant
  status by Stryker. Not found in any skill or plugin document read (NVIDIA, Agent Skills, OWASP, Assay).
- False positives on a real corpus: not found in any document read.
- Recorded outcome of an independent review: not found as a field. verivus-oss uses an independent review as a
  rule for its own repository, which is a process, not a published record.
- "Not verified" list: partly present as Assay's frozen non-goals and claim classes; not found as a required
  itemised list.
These are findings from the pages listed above, not proof that nothing else exists.
