# R17.13 DEV1 — AI Security Workflows

- Added evidence-linked attack-path graph generation from existing project findings and identity edges.
- Added deterministic finding assurance checks using linked evidence provenance; no automatic finding status changes.
- Added fixed-probe local Ollama red-team runner with literal-loopback-only endpoint, ownership confirmation, no tools, bounded generation, bounded response and redacted test-token excerpts.
- Added authenticated project-scoped API endpoints and summary-only audit events.
- Added R17.13 unit/API boundary tests and workflow documentation.
- No database migration; no frontend changes; no third-party autonomous agent execution.
- Live Ollama acceptance unavailable; release remains NO-GO.
