# SENTINEL AI R17.14 — AI Agent Orchestration

Version: `17.14.0-dev1`  
Database schema: `23` (additive migration)  
Release status: development / not certified

## What is implemented

R17.14 adds a persisted, review-gated agent workflow to the existing R17.13 source. It does not replace the earlier project, authorization, unified-execution, worker-gateway, reporting, or AI evidence workflows.

### Coordinator and specialist roles

- AI COO: creates a fixed, bounded plan and coordinates task ordering.
- Scope Guard: enforced through the existing session, project membership, approved authorization and expiry policy before run creation, review, and each task execution.
- Recon Analyst: summarizes already registered project assets and recorded relationships. No live recon.
- Web/API Analyst: categorizes and summarizes existing web/API findings.
- Code Security Researcher: categorizes and summarizes existing code, dependency and secret findings.
- Cloud Posture Analyst: categorizes and summarizes existing cloud/identity findings.
- Attack-Path Analyst: invokes the R17.13 evidence graph; candidate edges remain unverified.
- Finding Validator: invokes the R17.13 evidence assurance workflow; never changes finding status.
- Remediation Advisor: produces defensive remediation suggestions from recorded finding metadata.
- Report Synthesizer: creates a draft status summary that requires human review.

### Lifecycle and API

1. `GET /api/r17.14/agents/catalog` — list the implemented coordinator and specialist roles and their execution boundary.
2. `POST /api/r17.14/projects/{project_id}/ai/agents/runs` — create a persisted plan and eight queued specialist tasks. No agent executes at this stage.
3. `POST /api/r17.14/projects/{project_id}/ai/agents/runs/{run_id}/review` — a reviewer account or reviewer project member, different from the requester, approves or rejects the plan.
4. `POST /api/r17.14/projects/{project_id}/ai/agents/runs/{run_id}/execute` — owner/operator executes an approved run. Authorization is revalidated before each specialist task.
5. `GET /api/r17.14/projects/{project_id}/ai/agents/runs/{run_id}` — retrieve plan, task states, results, append-only events and memory references.
6. `GET /api/r17.14/projects/{project_id}/ai/agents/memory` — retrieve bounded project-specific agent memory summaries.

### Persistence and audit

- Migration 23 adds run, task, independent review, append-only event and agent-memory tables.
- Agent event records include sequence numbers, previous hashes and SHA-256 event digests. Review decisions, memory summaries and events are protected by append-only database triggers. Restore validation verifies the event chain and requires those triggers.
- Agent memory stores task/result references, hashes and bounded metrics, not raw model transcripts or raw evidence content.
- Specialist task results are stored with the run and are visible only through normal project access controls.
- A second reviewer decision for a run is rejected. The requester cannot approve their own run.

## Safety boundary and limitations

- R17.14 workers are deterministic local Python workers, not LLM-backed autonomous agents. No model is selected or invoked by these workflows yet; model selection and local Ollama-backed reasoning remain future work pending a live, pinned-model acceptance test.
- Tasks run sequentially in-process. They do not have OS/container-level isolation; the security boundary is that these task implementations have no shell, network, MCP, browser, exploit-tool or arbitrary code-execution interface. Do not describe this as a hardened disposable sandbox.
- No external AI agent project is installed or launched.
- No target is contacted; no discovery scan, exploit, credential attack, persistence, lateral movement or data extraction is performed.
- Existing findings and evidence metadata are analyzed read-only. Findings and project records are never changed by specialist outputs.
- Memory is summary metadata and is not used as authoritative evidence. Current project records remain the source of truth.
- The report output is a draft and requires human review.

## Database backup compatibility

The restore validator now requires schema 23, the R17.14 orchestration tables and append-only agent event/review/memory triggers, and validates each R17.14 event hash chain in addition to the existing audit, R17.2 and R17.4 chains.

## Verification

See `BUILD_STATUS.md` for exact test batches, failed/timeout invocations, environment limitations and the release decision. A passing API/unit test does not certify production deployment or provide OS-level isolation.
