import base64
import pytest
from backend.app.offensive_assessment_r1723 import (
    build_safe_test_plan, research_candidates, create_canary_challenge,
    verify_canary_attestation, build_assessment_report,
)


def test_research_maps_findings_to_safe_playbooks_without_exploit_code():
    rows = research_candidates(findings=[{"id":1,"check_id":"idor_candidate"}, {"id":2,"check_id":"ssrf_candidate"}])
    assert len(rows) == 2
    assert all(x["exploit_code_supplied"] is False for x in rows)
    assert all("two_test_accounts" in x["preconditions"] or "callback_sink" in x["preconditions"] for x in rows)


def test_safe_plan_generates_candidate_paths_but_executes_nothing():
    plan = build_safe_test_plan(asset_id=7, asset_type="api", identifier="api.lab.test",
        findings=[{"id":1,"check_id":"idor_candidate"}], services=[{"state":"open","port":443}])
    assert plan["candidate_attack_paths"]
    assert plan["safe_test_plan"][0]["status"] == "planned_not_executed"
    assert plan["execution"]["exploit_payloads_executed"] == 0
    assert len(plan["evidence_sha256"]) == 64


def test_invalid_or_unbounded_input_rejected():
    with pytest.raises(ValueError):
        build_safe_test_plan(asset_id=0, asset_type="api", identifier="x", findings=[], services=[])
    with pytest.raises(ValueError):
        research_candidates(findings=[{}] * 501)


def test_canary_receipt_requires_exact_challenge_binding_and_signature():
    cryptography = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from backend.app.trusted_artifacts_r1721 import canonical_json
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    challenge = create_canary_challenge(asset_id=4, job_id="job-1", target_reference="lab-vm-4")
    receipt = {"asset_id":4,"job_id":"job-1","target_reference":"lab-vm-4","nonce":challenge["nonce"],
               "result":"canary_verified","proof_type":"preinstalled_agent_receipt","environment":"isolated_lab"}
    sig = base64.b64encode(private.sign(canonical_json(receipt))).decode()
    pub = base64.b64encode(public).decode()
    result = verify_canary_attestation(challenge=challenge, attestation=receipt, signature_b64=sig, trusted_public_key_b64=pub)
    assert result["status"] == "lab_canary_attestation_verified"
    assert result["arbitrary_code_execution_proven"] is False
    receipt["asset_id"] = 5
    with pytest.raises(PermissionError):
        verify_canary_attestation(challenge=challenge, attestation=receipt, signature_b64=sig, trusted_public_key_b64=pub)


def test_report_does_not_overclaim_compromise():
    report = build_assessment_report(project_id=3, asset_reports=[])
    assert report["confirmed_exploits"] == 0
    assert "No exploit execution" in report["executive_summary"]


def test_cloud_attack_path_is_hypothesis_not_effective_permission_claim():
    plan = build_safe_test_plan(asset_id=12, asset_type="cloud_account", identifier="acct-123",
        findings=[{"id":9,"check_id":"identity.broad_iam_policy"}], services=[],
        identity_edges=[{"relation":"assume_role","source_id":"user-a","target_id":"role-b"}])
    cloud = next(x for x in plan["candidate_attack_paths"] if x["path_id"] == "AP-CLOUD-IAM-01")
    assert cloud["confidence"] == "candidate"
    assert "no role assumption" in cloud["validation"]
    assert plan["execution"]["state_mutations"] == 0
