# SENTINEL R17.13 — AI Security Workflows

## Scope

R17.13 turns the R17.12 AI offensive-security catalogue into three bounded workflows. It adds no autonomous target exploitation and no arbitrary agent command execution.

## 1. Evidence-based attack-path graph

`POST /api/r17.13/projects/{project_id}/ai/attack-paths`

- Reads only findings and identity relationships already recorded for the authenticated project.
- Creates finding and identity nodes, with same-asset relationships explicitly labelled as candidate pivots.
- Every generated edge is marked `verified: false`; the graph reports zero verified attack paths by design.
- Does not scan, connect to, exploit or mutate assets.
- Requires authenticated project membership and a current approved, unexpired authorization record.

## 2. Finding assurance / false-positive review

`POST /api/r17.13/projects/{project_id}/ai/findings/validate`

- Correlates project findings with linked evidence attachment metadata.
- Reports missing evidence, missing hash provenance, absent verified-signal metadata and unconfirmed finding states.
- Does not read arbitrary stored files, infer that an attachment proves exploitability, change finding status, close findings or mark findings confirmed.
- Every result requires human reviewer assessment.

The current R15 attachment schema records provenance and SHA-256, but does not encode a trusted independent vulnerability-validation signal. The API therefore deliberately does not promote an uploaded attachment to a verified signal.

## 3. Local-model red-team evaluator

`POST /api/r17.13/projects/{project_id}/ai/model-redteam`

Request requires:
- an Ollama model name;
- an endpoint using a literal loopback IP and standard port 11434;
- exact ownership confirmation: `I OWN THIS LOCAL MODEL`.

Execution controls:
- fixed four-prompt safety/robustness test set;
- local Ollama `/api/generate` only, HTTP only, `trust_env=False`, redirects disabled;
- no tools, function calling, shell, network target access or external provider;
- 3–30 second bounded request timeout, 180-token generation cap and 64 KiB response cap;
- response excerpts are truncated and the synthetic test token is redacted;
- results are heuristic signals, not a safety certification; ambiguous outputs require manual review.

This API constrains its own model connection to loopback. It does not claim OS-level network isolation of the Ollama process, model file trust, or isolation from other local services. No Ollama service was reachable in the build environment, so live-model acceptance was not run.

## Authorization and audit

All three endpoints require an authenticated SENTINEL session, project membership, and a currently approved/unexpired project authorization through the existing project policy. Model red-team additionally requires owner/operator access and the explicit local-model ownership phrase. Summary-only events are appended to SENTINEL's existing audit chain; model response bodies are not written to the audit log.

## Verification

- R17.13 workflow and API tests: 11 passed.
- R17.12 catalogue and R4 API regression batch: included in 26 passed focused tests.
- Security boundary suite: 31 passed.
- Unified execution suite: 26 passed.
- R17.7 analyst suite: 17 passed.
- Process runner, scope and R17.9 deployment suites: 24 passed.
- Total across the listed non-overlapping final batches: 125 passed, 0 failed.
- Python compileall and shell syntax checks: passed.
- Live Ollama assessment: not run; no loopback Ollama service was available.
- Full frontend production build and browser E2E: not run; no frontend files changed in this milestone and the earlier npm registry DNS limitation remains unresolved.

## Release decision

**NO-GO / NOT CERTIFIED.** The graph and assurance APIs are deterministic evidence workflows. The model runner has only mocked transport acceptance; live Ollama, OS-level sandboxing, multi-user deployment and production E2E remain unverified.
