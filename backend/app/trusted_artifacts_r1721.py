"""R17.21 trusted SBOM provenance and offline advisory correlation.

No network access, package installation, credential handling or target interaction.
Trust anchors and advisory snapshots are supplied by the operator and verified
with Ed25519 before their contents are used.
"""
from __future__ import annotations
import base64, hashlib, json
from typing import Any

MAX_BYTES = 4 * 1024 * 1024
MAX_ADVISORIES = 100_000
MAX_COMPONENTS = 5_000


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _decode_b64(value: str, label: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid {label} base64 encoding") from exc
    return raw


def verify_ed25519(document: Any, signature_b64: str, public_key_b64: str) -> dict:
    payload = canonical_json(document)
    if len(payload) > MAX_BYTES:
        raise ValueError("Signed artifact exceeds 4 MiB")
    sig = _decode_b64(signature_b64, "signature")
    pub = _decode_b64(public_key_b64, "public key")
    if len(sig) != 64 or len(pub) != 32:
        raise ValueError("Ed25519 signature/public key has invalid length")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, payload)
    except ImportError as exc:
        raise RuntimeError("cryptography package is required for signature verification") from exc
    except Exception as exc:
        raise ValueError("Ed25519 signature verification failed") from exc
    return {"verified": True, "algorithm": "Ed25519", "payload_sha256": hashlib.sha256(payload).hexdigest()}


def _version_tuple(value: str):
    # Conservative numeric dotted versions only. Unknown schemes are not guessed.
    import re
    value = str(value or "")
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,5}", value):
        return None
    return tuple(int(x) for x in value.split("."))


def _affected(version: str, advisory: dict) -> bool | None:
    current = _version_tuple(version)
    low = _version_tuple(advisory.get("introduced")) if advisory.get("introduced") else None
    high = _version_tuple(advisory.get("fixed")) if advisory.get("fixed") else None
    if current is None or (advisory.get("introduced") and low is None) or (advisory.get("fixed") and high is None):
        return None
    # Pad tuples so 1.2 and 1.2.0 compare consistently.
    n = max(len(current), len(low or ()), len(high or ()), 1)
    pad = lambda x: (x or ()) + (0,) * (n - len(x or ()))
    cur, lo, hi = pad(current), pad(low), pad(high)
    return (low is None or cur >= lo) and (high is None or cur < hi)


def validate_sbom(sbom: dict, signature_b64: str, trusted_public_key_b64: str) -> dict:
    if not isinstance(sbom, dict) or not isinstance(sbom.get("components"), list):
        raise ValueError("SBOM must contain a components list")
    if len(sbom["components"]) > MAX_COMPONENTS:
        raise ValueError("SBOM exceeds component limit")
    verified = verify_ed25519(sbom, signature_b64, trusted_public_key_b64)
    return {"status": "trusted_sbom", "provenance": verified,
            "components": len(sbom["components"]), "source": "operator_supplied_trust_anchor"}


def match_advisories(sbom: dict, feed: dict, signature_b64: str, trusted_public_key_b64: str) -> dict:
    if not isinstance(feed, dict) or not isinstance(feed.get("advisories"), list):
        raise ValueError("Advisory snapshot must contain an advisories list")
    if len(feed["advisories"]) > MAX_ADVISORIES:
        raise ValueError("Advisory snapshot exceeds 100000 entries")
    verified = verify_ed25519(feed, signature_b64, trusted_public_key_b64)
    if not isinstance(sbom, dict) or not isinstance(sbom.get("components"), list):
        raise ValueError("SBOM must contain a components list")
    by_purl: dict[str, list[dict]] = {}
    for adv in feed["advisories"]:
        if not isinstance(adv, dict):
            continue
        purl = str(adv.get("purl") or "")[:1024]
        if purl:
            by_purl.setdefault(purl, []).append(adv)
    matches, unknown = [], 0
    for idx, comp in enumerate(sbom["components"][:MAX_COMPONENTS]):
        if not isinstance(comp, dict):
            continue
        purl, version = str(comp.get("purl") or "")[:1024], str(comp.get("version") or "")[:128]
        for adv in by_purl.get(purl, []):
            affected = _affected(version, adv)
            if affected is None:
                unknown += 1
            elif affected:
                matches.append({"component_index": idx, "purl": purl, "installed_version": version,
                                "advisory_id": str(adv.get("id") or "")[:128],
                                "fixed_version": adv.get("fixed"), "classification": "version_range_match_requires_triage"})
    return {"status": "analyzed", "feed_provenance": verified,
            "feed_id": str(feed.get("feed_id") or "")[:128], "feed_updated": str(feed.get("updated") or "")[:64],
            "matches": matches, "unresolved_version_scheme_count": unknown,
            "confirmed_vulnerabilities": 0,
            "limitation": "Matches are exact-PURL and conservative numeric version-range comparisons. They are candidate advisory matches, not proof of reachability or exploitability."}


def analyze_readonly_provider_snapshot(snapshot: dict, expected_provider: str, expected_account: str) -> dict:
    """Validate provenance binding for already-collected cloud IAM snapshots.

    The provider API call is deliberately outside this pure analyzer; a future
    connector must supply authenticated identity and request provenance.
    """
    if not isinstance(snapshot, dict):
        raise ValueError("Provider snapshot must be an object")
    provider = str(snapshot.get("provider") or "")
    account = str(snapshot.get("account_id") or "")
    if provider != expected_provider or account != expected_account or not account:
        raise ValueError("Provider/account binding mismatch")
    if snapshot.get("access_mode") != "read_only":
        raise ValueError("Only read-only provider snapshots are accepted")
    if not snapshot.get("collected_at") or not snapshot.get("identity_reference"):
        raise ValueError("Provider snapshot lacks collection identity provenance")
    policies = snapshot.get("policies", [])
    if not isinstance(policies, list) or len(policies) > 2000:
        raise ValueError("Provider policy snapshot exceeds bounds")
    return {"status": "provider_snapshot_bound", "provider": provider, "account_id": account,
            "policies_reviewed": len(policies), "snapshot_sha256": hashlib.sha256(canonical_json(snapshot)).hexdigest(),
            "effective_permissions_simulated": False,
            "limitation": "Snapshot provenance is bound, but provider API authenticity and effective permissions require a separately implemented live connector and provider-native simulation."}
