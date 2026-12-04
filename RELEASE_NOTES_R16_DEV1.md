# SENTINEL AI R16 DEV1 — Automation and Extensibility

R16 adds a project-scoped visual workflow workspace, persisted dependency graph execution, retries/timeouts, cancellation, reviewer approval checkpoints, recurring schedules, asset-change event synchronization, signed webhook intake, CI security-check event intake, a declarative plugin registry/SDK contract, and registered local worker identities with project assignments and short-lived leases.

All workflows require an enabled workflow and a currently approved project authorization. Authorization is checked before each workflow node, on resume, at scheduled start and on worker claim/completion. Sensitive workflow nodes pause for human approval. CI events are recorded but do not launch scans.

R16 DEV1 is deliberately conservative: node handlers read existing inventory/findings/evidence. It does not execute arbitrary plugins, shell commands, active vulnerability scans, exploits, or report publication. Remote worker transport is not enabled because the API remains loopback-only.
