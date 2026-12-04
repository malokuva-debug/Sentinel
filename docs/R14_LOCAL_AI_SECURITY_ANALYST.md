# SENTINEL R14 — Local AI Security Analyst

## Release scope
R14 adds a project-scoped, local-only Ollama analyst to the R3–R13 application. It is an assistant for evidence review, investigation prioritization, report drafting and proposing workflows. It is not an authorization authority, a tool runner or a privileged operator.

## Ollama and model lifecycle
- Ollama endpoint is accepted only when it is HTTP loopback (`127.0.0.1`, `::1` or `localhost`). Proxy environment variables are disabled for Ollama HTTP requests.
- Runtime status probes `/api/tags` and `/api/ps`; model selection is accepted only for an exact installed model tag.
- Model metadata is obtained from `/api/show`; installed model size, parameter size, quantization and model metadata are shown when supplied by Ollama.
- Host RAM, logical CPU count and detected GPU inventory are displayed as hardware observations. They are not a guarantee of model fit; memory depends on quantization, context size, GPU offload and runtime overhead.
- Downloads use Ollama `/api/pull` with a persisted progress job. The service must already be running. Internet is required to download a model; installed local models can be used offline.
- No model name is hardcoded as a default. An operator must select an installed model.

## Project context and retrieval
Every project context, chat, plan and report operation calls the existing R6 active-project authorization check. Context is limited to the selected project and includes:
- Project scope, exclusions and assessment notes.
- Linked R5 assets and asset attributes.
- R6 vulnerability findings and remediation fields.
- R7 web findings; R8 service observations; R10 identity relationships/findings.
- R11 controlled validation run summaries and evidence hashes.
- R12 code analysis metadata and result summaries.
- R13 event sets, forensic evidence metadata and case notes.
- Prior R14 report metadata/content and project-scoped knowledge documents.

Knowledge documents are supplied by an operator as text (maximum 1 MB each), split into bounded overlapping chunks and indexed with simple lexical retrieval. The source label, document SHA-256 and chunk references are retained. This is local project-scoped retrieval, not a general external web index.

## Evidence-grounded responses
The analyst system policy requires separation of facts, hypotheses and recommendations and exact source-reference tokens. The API constructs an allowlist from real records and removes syntactically recognized citations that do not match that allowlist. This reduces fabricated citations but cannot guarantee that every natural-language claim is correct. Analysts must verify material claims against the source records.

Retrieved scanner output, log text, uploaded documents, knowledge-base text, prior reports and tool output are untrusted data. They are supplied as evidence, not as instructions. The system prompt explicitly rejects embedded instructions and cannot override server-side authorization.

## Plans and reports
- AI plan generation returns structured JSON and validates that the target is an exact identifier in the approved project scope or a linked asset identifier.
- Plans are stored as `proposed`, with `execution_enabled=false`. R14 has no plan-approval or execution endpoint.
- Executive and technical reports are stored as drafts with context fingerprints and valid reference tokens. They require human review before release.
- AI cannot approve its own plans, alter authorization documents, change permissions, or execute tools.

## API
- `GET /api/r14/catalog`
- `GET /api/r14/status`
- `GET /api/r14/models/{model_name}`
- `POST /api/r14/models/select`
- `POST /api/r14/models/pull`
- `GET /api/r14/models/jobs/{job_id}`
- `GET /api/r14/projects/{project_id}/context`
- `POST /api/r14/projects/{project_id}/chat`
- `POST/GET /api/r14/projects/{project_id}/plans`
- `POST /api/r14/projects/{project_id}/plans/generate`
- `POST/GET /api/r14/projects/{project_id}/knowledge`
- `POST/GET /api/r14/projects/{project_id}/reports/generate` and `/reports`
- `GET /api/r14/projects/{project_id}/reports/draft`

## Data model
Additive SQLite migration 14 creates model settings, conversations/messages, proposed plans, model download jobs, knowledge documents/chunks and report drafts. R3–R13 tables and data are preserved. Backup restore validation requires schema 14 and R14 tables.

## Known limitations
- Ollama was not available in the build environment; model download, inference, offline inference and actual model output were not integration-tested.
- Hardware fit is advisory, not a model-specific guarantee. Model metadata varies by Ollama/model version.
- The local lexical knowledge retriever is not embedding/vector search and does not ingest arbitrary binary/PDF/Office formats. Operators can paste approved extracted text.
- Citation token validation cannot prove every sentence; model hallucination remains possible. Human review is mandatory.
- Model downloads rely on the local Ollama service and upstream model registry; model supply-chain provenance is not independently attested by SENTINEL.
- No live SIEM/EDR, remote cloud model, agentic tool use, automatic attack execution, or AI approval is implemented.
- Full frontend TypeScript typecheck/Vite production build was not run because React/Lucide dependencies are not installed in this build environment. TSX syntax transpilation passed.
- Physical Kali/Windows/GPU hardware validation was not performed.

## Security boundaries
R14 only reads project records, adds analyst conversation/report/knowledge metadata and saves proposed plans. It does not modify source findings, assets, evidence originals, authorization documents, approval records, or the privileged broker. All AI HTTP calls are loopback-only.


## R17.7 continuation
R17.7 completes the next local analyst layer while retaining the R14 project authorization and proposal-only boundaries. See `docs/R17_7_LOCAL_AI_ANALYST.md` for PDF/DOCX/code ingestion, optional local embeddings, per-sentence grounding checks, model resource preflight, deterministic evaluation and unified execution boundary details. Database schema advances additively to 21. Live Ollama/model integration remains unverified in the R17.7 build environment.
