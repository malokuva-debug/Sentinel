# Changelog — R17.7

## Local AI analyst completion

- Expanded local Ollama discovery, installed/running model verification, selected-model revalidation, model RAM/VRAM estimates, bounded context/inference concurrency and failure handling.
- Added local PDF, DOCX, TXT, Markdown, source-code and structured evidence ingestion with project-scoped chunking, SHA-256 provenance, secret redaction and prompt-injection line quarantine.
- Added optional Ollama local embeddings, persisted chunk vectors and hybrid lexical/semantic retrieval with lexical fallback.
- Expanded analyst context with R6 linked evidence, progress summaries, candidate finding correlations, missing-evidence indicators, false-positive review indicators and contradiction candidates.
- Added per-sentence citation/unsupported-claim auditing, invalid-reference removal and heuristic unsafe recommendation blocking.
- Kept AI analysis-only: no model tool interface, no AI approval endpoint, no AI execution endpoint; R17.2 unified execution remains independently authorization- and reviewer-gated.
- Added seven-case repeatable policy evaluation suite and persistent results.
- Added additive SQLite migration 21; preserved schema 20 data and prior migrations.
- Updated R14 analyst frontend with file ingestion, embedding selection, model fit estimates and evaluation controls.

## Verification

- 386 backend tests passed across six bounded batches.
- Python compilation and TSX syntax transpilation passed.
- Live Ollama/model/embedding and frontend production build not available in this environment.
