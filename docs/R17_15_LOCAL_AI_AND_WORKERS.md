# SENTINEL AI R17.15 — Local AI Intelligence and Disposable Workers

Version: `17.15.0-dev1`  
Database schema: `23` (no migration; uses existing append-only R17.14 run events and memory)  
Release status: development / not certified

## Implemented

### Local Ollama provider

- Dedicated configuration, separate from the general R14 Ollama settings:
  - `SENTINEL_AGENT_LLM_ENABLED=1`
  - `SENTINEL_AGENT_OLLAMA_URL=http://127.0.0.1:11434`
  - `SENTINEL_AGENT_OLLAMA_MODEL=<exact-local-model-name>`
  - `SENTINEL_AGENT_OLLAMA_DIGEST=<exact-64-character-SHA256-digest>`
- Endpoint validation accepts only plain HTTP on a literal loopback IP and the standard Ollama port 11434. DNS names, non-loopback addresses, custom paths, redirects and environment proxy use are rejected/disabled.
- Every annotation checks `/api/tags` and requires an exact model-name and SHA-256 digest match before generation.
- Generation uses `/api/generate`, `stream=false`, JSON output format, temperature zero, a 420-token generation budget, a 25-second default timeout and a 64 KiB response cap.
- Model input is bounded to 24 KiB, metadata-only, recursively sanitized and secret-redacted. At most 24 finding metadata samples are included; raw evidence files, credentials, evidence contents, auth tokens and target access are not supplied.
- Strict output schema: `observations`, `remediation_notes`, `uncertainties`; each is at most five strings of 300 characters. Unknown fields, malformed JSON and schema violations are rejected.
- Model output is treated as untrusted advice. It cannot call tools, execute commands, contact targets, update findings or approve actions.
- If the provider is disabled/unconfigured or fails during a task, the deterministic worker remains the fallback and the result records the fallback status/error class.

### Disposable specialist process

- Every specialist deterministic task now runs in a fresh Python subprocess using an exact fixed task registry; no shell invocation, user-supplied code or arbitrary command argument exists.
- The subprocess receives JSON on stdin, runs isolated Python mode (`-I -S -B`), has a minimal environment, a temporary working directory, a timeout, bounded input/output, and no inherited application secrets or model endpoint variables.
- On POSIX, best-effort limits include CPU 5 seconds, address space 512 MiB, file size 0, 16 file descriptors, no-new-privileges, restrictive umask, and dropping root to `nobody` when available.
- This is a resource-limited process boundary, **not** a hardened sandbox. Network namespace isolation is not implemented; OS/container isolation still requires a separately reviewed sandbox such as a correctly configured bubblewrap/namespace worker or disposable VM. The API reports this limitation explicitly. On non-POSIX systems, POSIX resource limits and privilege dropping are not applied.

## API

- `GET /api/r17.15/agents/runtime` — reports actual worker/provider configuration and isolation limitations.
- `POST /api/r17.15/agents/provider/check` — authenticated pinned-model identity check; fails closed if provider is not configured or digest does not match.
- Existing R17.14 create/review/execute/run APIs are preserved. Approved R17.14 specialist execution now uses disposable subprocesses and optionally adds pinned local-model annotations.

All R17.14 authorization checks, independent plan approval, per-task authorization revalidation, append-only event chains and hashed memory summaries remain in force. No schema migration was needed.

## Windows setup (PowerShell)

1. Start Ollama locally and pull the model you intend to use, for example `ollama pull qwen2.5:3b`.
2. Read its exact local name and digest:

```powershell
$inventory = Invoke-RestMethod http://127.0.0.1:11434/api/tags
$inventory.models | Format-Table name, digest
```

3. Configure the exact name and digest from that output, then restart SENTINEL:

```powershell
setx SENTINEL_AGENT_LLM_ENABLED 1
setx SENTINEL_AGENT_OLLAMA_URL http://127.0.0.1:11434
setx SENTINEL_AGENT_OLLAMA_MODEL qwen2.5:3b
setx SENTINEL_AGENT_OLLAMA_DIGEST "PASTE_THE_EXACT_64_HEX_DIGEST_HERE"
```

The example model name must match the actual installed model name. Replace the digest placeholder with the exact value returned by `/api/tags`; do not paste the placeholder literally. A sample variable file is provided at `config/agent-ollama.env.example`. Do not use a guessed digest. Use the runtime endpoint and provider-check endpoint to confirm the exact pin before creating a run. If these variables are absent, the deterministic specialist workers continue to operate.

## Verification and limitations

- Unit tests cover loopback endpoint rejection, digest mismatch, mocked Ollama model identity and JSON generation, secret redaction, disposable worker execution and honest reporting of process/network isolation boundaries.
- The live Ollama endpoint was not available in the build environment; no live model acceptance run is claimed.
- This environment is POSIX/Linux. Windows-specific process execution has not been live-tested on the user's Windows host.
- No frontend agent dashboard was added in R17.15.
- No third-party autonomous agent, shell tool, exploit tool or live target interaction was enabled.
- Production certification remains NO-GO / NOT CERTIFIED.
