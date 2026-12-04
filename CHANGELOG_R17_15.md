# R17.15 DEV1

- Added digest-pinned loopback-only Ollama adapter for optional local agent annotations.
- Added bounded, redacted metadata prompts and strict structured JSON validation; model output remains advisory and tool-free.
- Added one-shot resource-limited subprocess workers for each deterministic specialist task.
- Preserved deterministic fallback when local model inference is disabled, unavailable or fails validation.
- Added authenticated runtime capability and provider identity-check APIs.
- No database migration; R17.14 append-only run events and memory continue to record task outcomes.
- Live Ollama and Windows-host acceptance tests remain outstanding; process isolation is not represented as a hardened network sandbox.
