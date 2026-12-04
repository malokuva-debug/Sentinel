# SENTINEL R17.11 — AI-era security toolchain snapshot

**Reviewed:** 2026-11-30  
**Scope:** upstream release verification and registry discoverability only.  
**Release status:** development increment; not production certification.

## Verified upstream release snapshot

These are the latest releases confirmed from the projects' upstream release pages during this review. OpenSSF Scorecard is excluded from this verified list and shown separately below because its exact upstream release tag could not be independently confirmed. The versions are not a claim that the binaries are installed in this SENTINEL environment, that the tool was executed, or that every release is suitable for every deployment.

| Tool | Upstream version | Primary use | SENTINEL state in this increment |
|---|---:|---|---|
| Trivy | 0.76.2 | Filesystem, dependency, secret and IaC scanning | Existing registry; prior local adapter; no fresh runtime binary test |
| Semgrep | 1.187.0 | SAST and data-flow analysis | Existing registry; discovery only |
| OSV-Scanner | 2.7.1 | Dependency/lockfile advisory matching | Existing registry and local adapter; no fresh runtime binary test |
| Syft | 1.57.2 | SBOM generation | Existing registry; discovery only |
| Grype | 0.122.1 | SBOM/package vulnerability matching | Existing registry; discovery only |
| Cosign | 3.1.6 | Artifact signatures and attestations | New registry entry; discovery only |
| NVIDIA garak | 0.17.1 | LLM vulnerability probing and safety evaluation | New registry entry; discovery only; no model probes run |
| Microsoft PyRIT | 1.2.1 | Repeatable generative-AI red-team scenarios and scoring | Release catalog only; no installation or execution adapter |

## Candidate awaiting upstream confirmation

- OpenSSF Scorecard `5.7.0` was reported by a third-party release tracker on 2026-11-18. The official release page was not independently retrievable during this review, so the version is marked `candidate` and must not be treated as upstream-verified. The executable registry entry remains discovery-only.

## Architecture changes

- Added upstream release metadata to the local tool registry, including exact version, release date, upstream URL, signature/provenance note, purpose and SENTINEL integration state. Candidate versions that are not independently verified are returned separately.
- Added `GET /api/r4/toolchain/releases`.
- Included `verified_release_catalog` in `GET /api/r4/tools` so the existing tools screen can consume the release snapshot without a schema migration.
- Added local executable discovery entries for Cosign, OpenSSF Scorecard, garak and PyRIT. Their only exposed operation is `version_check`; discovery never launches a model probe, repository scan, artifact verification or target assessment.
- Added regression tests to ensure catalog versions remain exact and AI tool entries do not advertise scan execution.

## Supply-chain handling policy

- Install from official project release artifacts or trusted distribution repositories only.
- Verify published checksums, Sigstore bundles/attestations or signed immutable release metadata where supplied.
- Pin exact artifact version and digest in the deployment manifest before enabling installation.
- Never use mutable `latest` tags or unpinned GitHub Action tags in release workflows.
- Keep scanner databases/templates on an explicit update schedule and record their freshness in each run.
- Do not treat an upstream signed release as proof that a local executable is installed, uncompromised, or operational.

## AI model assessment boundary

Garak and PyRIT are high-value frameworks for authorized model and agent safety/security evaluations. Their attack scenarios can generate adversarial prompts and tool-use attempts. They are therefore catalogued as discovery-only in this increment. Before execution is enabled, SENTINEL must implement:

1. Explicit model endpoint registration, ownership and assessment authorization.
2. Loopback-only local model default; remote endpoints require TLS, allowlisted egress and separate reviewer approval.
3. Dedicated disposable worker/container with no host mounts, no secrets, bounded CPU/memory/time/output and strict egress policy.
4. Dataset/probe pinning, reproducible run manifest, model/provider/version capture and test-case provenance.
5. Redaction of credentials and personal data; evidence retention controls; human review of findings.
6. A dry-run validation mode and adversarial regression suite before any model-facing probe can be scheduled.

No AI red-team probes were run in this increment.

## Known limitations

- The environment cannot resolve `registry.npmjs.org` (`curl` DNS failure: `Could not resolve host: registry.npmjs.org`). Frontend lockfile generation and production build remain blocked.
- No external security-tool binaries were present on PATH in the working build container; therefore no fresh local tool self-tests were possible.
- This increment adds a release snapshot and discovery metadata, not new scan execution engines. Semgrep/Gitleaks/Checkov, Syft/Grype, Cosign, garak and PyRIT require separately reviewed operational adapters and isolated tests before they can be called integrated.
- Existing OSV/Trivy adapter code remains as previously implemented; it was not exercised against real external binaries in this increment.
- No database migration was made.

## Upstream references

- Trivy v0.76.2: https://github.com/aquasecurity/trivy/releases/tag/v0.76.2
- Semgrep v1.187.0: https://github.com/semgrep/semgrep/releases/tag/v1.187.0
- OSV-Scanner v2.7.1: https://github.com/google/osv-scanner/releases/tag/v2.7.1
- Syft v1.57.2: https://github.com/anchore/syft/releases/tag/v1.57.2
- Grype v0.122.1: https://github.com/anchore/grype/releases/tag/v0.122.1
- Cosign v3.1.6: https://github.com/sigstore/cosign/releases/tag/v3.1.6
- NVIDIA garak v0.17.1: https://github.com/NVIDIA/garak/releases/tag/v0.17.1
- Microsoft PyRIT v1.2.1: https://github.com/microsoft/PyRIT/releases/tag/v1.2.1
- OpenSSF Scorecard: third-party release tracker reports v5.7.0 on 2026-11-18; the upstream release tag could not be independently fetched during this review. It is exposed separately as a candidate, not a verified release: https://www.sechot.net/releases
