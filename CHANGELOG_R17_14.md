# R17.14 DEV1 — AI Agent Orchestration

- Added AI COO and eight deterministic specialist tasks with fixed task ordering.
- Added persisted run/task lifecycle: create, independent review, execute, inspect.
- Enforced distinct reviewer identity and reviewer account/project membership.
- Revalidated existing project authorization before every specialist task.
- Added project-specific agent memory summaries with hashes and bounded metrics; review, memory and event records are append-only.
- Added append-only, hash-chained orchestration events and backup restore verification.
- Added additive SQLite migration 23 and updated restore compatibility checks.
- Updated the R17.12 catalogue with the implemented COO and R17.14 capability group.
- Added API and unit tests for review gating, rejection, execution, memory, event integrity and bounded read-only behavior.

Limitations: no LLM-backed task reasoning/model selection, no OS/container isolation, no third-party autonomous agent runtime, no frontend UI, no live target interaction and no production certification.
