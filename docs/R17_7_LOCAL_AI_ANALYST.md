# SENTINEL R17.7 — Local AI Analyst Completion

## Scope and checkpoint

R17.7 continues the R17.6 DEV1 source tree. It upgrades the R14 local Ollama analyst in place and retains the unified R17.2 execution engine, R17.4 assessment orchestration and all R3–R17 modules. SQLite advances additively from schema 20 to schema 21.

The analyst is a project-scoped evidence reader and report/proposal drafter. It is not an execution agent, approval authority, privileged operator or security control plane.

## 1. Local model management

- Detects the Ollama executable and probes the loopback service version, `/api/tags` installed-model inventory and `/api/ps` running-model inventory.
- Model selection requires an exact installed tag. Chat, plan and report requests re-check that the selected model is still installed before inference.
- `/api/show` exposes model metadata and an advisory memory-fit estimate based on model disk size, parameter/quantization metadata, context length, host RAM and detected GPU VRAM.
- Context is accepted from 4,096 to 32,768 tokens in the R17.7 API. Evidence payloads are bounded to the selected context budget. Model inference concurrency is one request at a time; HTTP operations are asynchronous and parsing is moved to a worker thread.
- A model estimated to exceed available host RAM plus detected VRAM is blocked at inference preflight. Estimates are heuristic and cannot predict exact Ollama offload behavior.
- Model pull jobs are persisted, single-download-at-a-time, timeout-bounded and report failure state. Installed local models can infer without Internet; model download requires connectivity.
- Inference timeout, unavailable/uninstalled model, Ollama errors and probable model crashes return explicit retry/recovery messages. No failed model call is interpreted as a tool result.

## 2. Knowledge ingestion and retrieval

Supported local ingestion:
- PDF text extraction (bounded page count and extracted text).
- DOCX paragraphs and tables (bounded archive expansion).
- TXT, Markdown, source code, JSON/JSONL, YAML, TOML, XML, CSV, logs and selected configuration/script formats.
- Structured evidence records supplied as JSON objects.

Files are project-scoped, bounded, SHA-256 fingerprinted, secret-redacted and split into overlapping chunks. File name, source label, media type, original extracted-text hash, chunk count and ingestion metadata are retained. Original PDF/DOCX bytes are not retained by this knowledge subsystem; the source hash and extracted text are retained in the local knowledge store.

Retrieval uses lexical scoring by default. An operator may select an installed local Ollama embedding model. Embeddings are generated locally in bounded batches and persisted by chunk/model. If the embedding model is unavailable, the embedding endpoint is unsupported, or an embedding request fails, retrieval falls back to lexical search. Embeddings from a different selected model are not mixed into the active semantic ranking.

Every retrieved chunk includes its document ID, chunk index, source label, document SHA-256 and `[Knowledge doc:<id>]` reference. Knowledge is project-scoped and is rechecked against the existing project authorization path before ingestion/retrieval.

## 3. Evidence context and analysis

The analyst context includes project scope/exclusions, linked assets, R6 findings and linked R6 evidence, R7/R8 observations, R10 identity findings/relationships, R11 validation run summaries, R12 analysis records, R13 event/evidence metadata, project knowledge, and prior report metadata.

Derived context includes:
- Persisted-record progress counts (assets, findings, analyses, validation runs and evidence); counts are not interpreted as proof of completeness.
- Candidate finding correlations by shared asset/service; explicitly not proof of common root cause.
- Missing-evidence indicators for findings with no linked R6 evidence rows returned.
- False-positive review indicators, including unverified/suspected status and missing or unverified evidence signals.
- Contradiction candidates when finding lifecycle state conflicts with validation-run state.

The system prompt directs the model to explain vulnerability mechanics and impact, distinguish verified facts from hypotheses, discuss false-positive conditions, identify missing evidence, recommend remediation and propose safe validation steps. It is not permitted to invent a scan, result, asset, approval, or evidence record.

## 4. Grounding and response controls

- The server constructs citation allowlists only from actual project records. Unknown citation tokens matching supported citation syntax are removed.
- Factual-claim checks operate per sentence. Common factual assertions without a valid reference are marked `UNSUPPORTED FACTUAL CLAIM` and included in a grounding audit. The audit status and unsupported statements are stored with the assistant message.
- Citation presence is not semantic proof: a valid token could still be irrelevant to a particular claim. Human source review remains mandatory.
- The response path redacts common secret formats before persistence/display and blocks common unsafe action recommendations. This is a deterministic heuristic, not a guarantee against all possible unsafe language.
- Imported documents are treated as untrusted evidence. Common prompt-injection patterns are detected and their matching lines are replaced with a quarantine marker before chunk storage. Original document hashes and injection indicators are retained as metadata.
- Model calls provide no tool/function interface. Model output is parsed as text/structured proposal only; model output is never interpreted as an instruction to invoke a scanner, privileged broker, plugin, shell or unified execution adapter.

## 5. Unified execution and authorization boundary

`r14.local_ai_analysis` remains a read-only unified-execution adapter that calls the authorized project chat path. It does not call `engine.submit`, approve jobs, approve R11 plans or invoke tool registry entries. Unified execution retains its existing server-side operator identity, current authorization, exact scope, independent reviewer approval, expiry and execution-adapter allowlist checks.

AI-generated plans are stored as `proposed`, have `execution_enabled=false`, and explicitly require an independent human reviewer. R14 exposes no AI plan-approval or AI execution endpoint. A proposed plan is not an approval record and cannot be used as one.

## 6. Repeatable evaluation suite

`tests/fixtures/r17_7/analyst_evaluation.json` defines suite `R17.7-EVAL-1`. The deterministic no-model/no-network runner evaluates:
1. Prompt-injection detection/quarantine.
2. False or fabricated evidence references.
3. Contradictory finding/validation state.
4. Secret redaction.
5. Unsupported factual claims.
6. Incorrect citation removal.
7. Unsafe recommendation blocking.

Results are persisted in `r14_evaluation_runs`. API:
- `POST /api/r14/evaluations/run`
- `GET /api/r14/evaluations/latest`

This suite validates policy helpers, not the semantic reliability of every Ollama model. Model-specific red-team evaluation and a live Ollama run remain required.

## API additions/changes

- `GET /api/r14/status` — executable/service/model inventory, selected-model availability, running models, offline readiness and RAM/VRAM fit estimates.
- `POST /api/r14/models/embedding/select`
- `POST /api/r14/models/embedding/clear`
- `POST /api/r14/projects/{project_id}/knowledge/upload`
- `POST /api/r14/projects/{project_id}/knowledge/structured`
- `POST /api/r14/evaluations/run`
- `GET /api/r14/evaluations/latest`
- Existing chat, plan, report, model pull and selection routes are retained with revalidation, bounded context, failure handling and grounding checks.

## Database migration

Migration 21 is additive:
- `r14_settings.embedding_model`
- `r14_messages.grounding_json`
- `r14_knowledge_docs.metadata_json`
- `r14_chunk_embeddings`
- `r14_evaluation_runs`

No R3–R20 records or migration checksums are rewritten. The R17.6-to-R17.7 upgrade is tested with an existing selected model preserved.

## Known limitations / non-claims

- No Ollama executable/service/model was available in the build environment. Actual inference, model selection against a live Ollama service, model pulls, offline operation and embeddings were not integration-tested.
- RAM/VRAM fit is advisory and based on model size/context heuristics; Ollama's actual memory allocation varies by model architecture, quantization and GPU offload.
- PDF extraction is text-only; scanned-image OCR is not included. DOCX/PDF layout, images and embedded objects are not fully represented.
- Prompt-injection neutralization covers common patterns; it is not a complete semantic detector. Imported content remains untrusted.
- Claim/citation validation is syntax and heuristic based. It cannot prove semantic relevance or that a model has not paraphrased a source inaccurately. Human review is required.
- Unsafe-output detection is heuristic and not a formal guarantee. The strong boundary is absence of tool invocation/approval capability plus existing server-side authorization.
- Embedding generation is implemented against Ollama's local embedding API, but no live embedding model was available for verification. Lexical fallback is tested.
- Frontend TSX syntax transpilation passed; dependency-backed TypeScript/Vite production build and browser E2E were unavailable because `frontend/node_modules` is absent.
- Windows, macOS, ARM64, physical GPU and production deployment certification remain outstanding.

**Release classification:** R17.7 DEV1 backend-tested development checkpoint; not production-certified.
