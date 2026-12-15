# Changelog

## Evidence Addendum specification

### 0.2 (draft)
- First machine-checkable version: spec/EVIDENCE-SPEC.md, validator evidence/check_evidence.py, conformance
  fixtures evidence/fixtures/.
- New required fields over the 0.1 sketch: `Spec`, a `Subject` that names a commit or a sha256 digest,
  `Survivor classification` (when mutations survive), `Labelling` (how true and false positives were decided),
  `Independence basis`, `Declared before the run`, and a disclaimer sentence.
- New optional fields: `Valid until`, `Findings per round`.
- Rule identifiers (R-..., W-...) are stable within 0.x.
- After an independent review of the validator: R-DUPLICATE added; numbers are ASCII digits of at most 9 digits;
  whole-word matching for none, yes, no, not done; CommonMark fence rules; BOM ignored; the disclaimer must begin a
  line; 'none survived' is accepted only when nothing survived.
- After round 2: HTML comments and indented code are not read as fields or as the disclaimer; empty values and
  placeholders in every field are errors; a survivor explanation needs three words and may not say none; a
  repeated section heading is R-SECTIONS; the words are lowercase literals; CR line endings; output cap; output
  survives an ASCII terminal.

### 0.1 (sketch)
- docs/EVIDENCE-ADDENDUM.md: four questions and a free-form layout.
