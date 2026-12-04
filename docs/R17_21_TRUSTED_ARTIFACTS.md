# R17.21 — Trusted artifact and offline advisory analysis

## Implemented

- Ed25519 verification for operator-supplied SBOM and advisory snapshots. Verification is performed over deterministic canonical JSON; public keys are explicit asset trust anchors and are not inferred from the artifact.
- Exact Package URL (PURL) plus conservative numeric dotted-version range matching against a signed, locally supplied advisory snapshot. The advisory range uses inclusive `introduced` and exclusive `fixed` bounds.
- Container image SBOM provenance verification when an image SBOM and a distinct configured trust anchor/signature are supplied.
- Cloud IAM snapshot binding checks require exact registered provider and account ID, `read_only` mode, collection timestamp and identity reference. The analyzer does not claim provider authenticity or effective-permission simulation.
- Assessment acceptance profile advanced to v5; previous acceptances must be previewed and explicitly accepted again.

## Input contract

Registered asset `attributes` may contain:

- `sbom`: object with a `components` list; each component can include `purl` and `version`.
- `vulnerability_advisory_snapshot`: object with `feed_id`, `updated`, and `advisories` list. Each advisory uses exact `purl`, `id`, optional `introduced`, and optional `fixed`.
- `artifact_trust`: base64 Ed25519 `sbom_signature` + `sbom_public_key`, `advisory_signature` + `advisory_public_key`, and optional `image_sbom_signature` + `image_sbom_public_key`.
- `container_image_sbom`: separately supplied SBOM object.
- `cloud_iam_snapshot`: snapshot with `provider`, `account_id`, `access_mode: read_only`, `collected_at`, `identity_reference`, and bounded `policies`; expected `cloud_provider` and `cloud_account_id` must match the registered asset attributes.

Signatures cover canonical JSON with sorted keys, compact separators, UTF-8 and non-ASCII characters preserved. Keys are 32-byte Ed25519 public keys, signatures are 64 bytes, both base64 encoded.

## Security and limitations

- No advisory feed is downloaded or silently trusted. Operators must provide and maintain the signed snapshot and trust anchor.
- Version matching supports only numeric dotted versions (up to six segments); other schemes are counted as unresolved rather than guessed. Exact PURL equality is required.
- A match is a candidate advisory match, not proof of reachability, runtime loading, exploitability or compromise. Confirmed vulnerability count remains zero.
- The cloud snapshot is only structurally bound to the registered account. It is not cryptographically signed by the cloud provider, fetched through a provider API, or simulated using provider-native IAM policy simulation.
- Database posture remains supplied evidence only. No database credentials or live DB connector were introduced in this milestone.
- Container image SBOM analysis verifies a supplied detached signature; it does not pull images, contact registries or generate an SBOM.
- No secrets, credentials, arbitrary commands, package downloads, policy changes, exploit payloads, persistence or data extraction are used.
