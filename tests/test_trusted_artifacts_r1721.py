import base64
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from backend.app.trusted_artifacts_r1721 import canonical_json, verify_ed25519, validate_sbom, match_advisories, analyze_readonly_provider_snapshot


def signed(obj):
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    sig = key.sign(canonical_json(obj))
    return base64.b64encode(sig).decode(), base64.b64encode(pub).decode()


def test_valid_ed25519_artifact():
    doc = {"components": [{"purl": "pkg:pypi/demo", "version": "1.2.0"}]}
    sig, pub = signed(doc)
    assert validate_sbom(doc, sig, pub)["status"] == "trusted_sbom"


def test_tampered_artifact_rejected():
    doc = {"components": []}
    sig, pub = signed(doc)
    with pytest.raises(ValueError):
        verify_ed25519({"components": [{"name": "tampered"}]}, sig, pub)


def test_advisory_version_range_exact_purl():
    sbom = {"components": [{"purl": "pkg:pypi/demo", "version": "1.2.0"}, {"purl": "pkg:pypi/other", "version": "1.2.0"}]}
    feed = {"feed_id": "test-feed", "updated": "2026-12-03", "advisories": [{"id": "ADV-1", "purl": "pkg:pypi/demo", "introduced": "1.0.0", "fixed": "1.3.0"}]}
    sig, pub = signed(feed)
    result = match_advisories(sbom, feed, sig, pub)
    assert len(result["matches"]) == 1
    assert result["matches"][0]["advisory_id"] == "ADV-1"
    assert result["confirmed_vulnerabilities"] == 0


def test_invalid_cloud_account_binding_rejected():
    snapshot = {"provider": "aws", "account_id": "111", "access_mode": "read_only", "collected_at": "2026-12-03T00:00:00Z", "identity_reference": "role/session", "policies": []}
    with pytest.raises(ValueError):
        analyze_readonly_provider_snapshot(snapshot, "aws", "222")


def test_cloud_snapshot_requires_read_only_mode():
    snapshot = {"provider": "aws", "account_id": "111", "access_mode": "admin", "collected_at": "now", "identity_reference": "role", "policies": []}
    with pytest.raises(ValueError):
        analyze_readonly_provider_snapshot(snapshot, "aws", "111")


def test_cloud_snapshot_bounded_and_bound():
    snapshot = {"provider": "aws", "account_id": "111", "access_mode": "read_only", "collected_at": "2026-12-03T00:00:00Z", "identity_reference": "role/session", "policies": [{}]}
    assert analyze_readonly_provider_snapshot(snapshot, "aws", "111")["status"] == "provider_snapshot_bound"
