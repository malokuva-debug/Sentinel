# SENTINEL AI R14 DEV1

R14 adds a private, context-aware local AI security analyst.

## Highlights
- Local Ollama runtime detection, model inventory/details, explicit model selection and pull progress jobs.
- No default model tag is hardcoded; model must be installed and explicitly selected.
- Loopback-only inference; no cloud model calls.
- Authorized project context across assets, scope, findings, tool results, identity relationships, validation runs, analysis metadata, event sets and forensic evidence metadata.
- Project-scoped knowledge documents, bounded chunking and lexical retrieval with source references.
- Evidence-citation allowlisting, secret redaction and untrusted-content prompt-injection policy.
- Chat, structured plan generation, executive and technical report drafts.
- AI plans are scope-validated proposals only; execution is disabled and human authorization remains separate.
- Additive schema 14 migration; R3–R13 retained.

## Verification
See `R14_TEST_RESULTS.txt`. 227 backend tests pass; 13 TSX files pass syntax transpilation. Live Ollama inference/model downloads and the full frontend production build were not verified.
