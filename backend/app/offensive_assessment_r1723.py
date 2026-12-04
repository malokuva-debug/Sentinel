"""R17.23 offensive assessment planning, attack-path analysis and lab proof verification.

This module makes assessment workflows actionable without shipping exploit payloads,
credential attacks, persistence, stealth, destructive actions or data extraction.
All target interaction remains in separately approved, bounded adapters.
"""
from __future__ import annotations
import hashlib, json, secrets
from datetime import datetime, timezone
from typing import Any

MAX_FINDINGS = 500
MAX_EDGES = 1000
MAX_ADVISORIES = 5000

# A playbook is a test design, not an exploit implementation. It deliberately
# requires operator-provided test identities and non-production canary objects.
PLAYBOOKS = {
    "missing_hsts": {"area":"web_transport", "test":"verify_https_redirect_and_hsts_on_exact_origin", "impact":"transport downgrade exposure", "requires":"exact_origin_and_tls_evidence"},
    "missing_csp": {"area":"web_headers", "test":"review_script_policy_against_application_asset_inventory", "impact":"browser content injection defense gap", "requires":"approved_test_page_and_asset_inventory"},
    "cors_origin_reflection": {"area":"web_api_authorization", "test":"compare_cors_response_for_two_operator_controlled_origins", "impact":"cross-origin data exposure risk", "requires":"two_operator_controlled_origins_and_non_sensitive_canary_endpoint"},
    "cors_wildcard_credentials": {"area":"web_api_authorization", "test":"inspect_cors_credentials_and_origin_policy_without_session_reuse", "impact":"credentialed cross-origin exposure risk", "requires":"non-production_test_account"},
    "sql_injection_candidate": {"area":"input_validation", "test":"review_parameterization_and_use_vendor_safe_test_harness", "impact":"possible database query manipulation", "requires":"isolated_clone_and_synthetic_data; specialist approval"},
    "ssrf_candidate": {"area":"server_side_request", "test":"verify_egress_policy_using_operator_owned_callback_sink", "impact":"server-side request boundary risk", "requires":"operator_owned_callback_sink; no metadata or internal network access"},
    "idor_candidate": {"area":"api_authorization", "test":"compare_two_test_accounts_on_two_synthetic_objects", "impact":"object-level authorization failure", "requires":"two_test_accounts_and_synthetic_objects"},
    "authz_bypass_candidate": {"area":"api_authorization", "test":"compare_role_matrix_for_non_privileged_test_roles", "impact":"function-level authorization failure", "requires":"dedicated_test_roles_and_non-production_endpoint"},
    "weak_tls": {"area":"web_transport", "test":"inspect_negotiated_tls_and_certificate_chain", "impact":"transport confidentiality or integrity risk", "requires":"exact_approved_origin"},
}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _bounded_rows(value: Any, maximum: int, label: str) -> list[dict]:
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{label} must be a list of at most {maximum} records")
    return [x for x in value if isinstance(x, dict)]


def research_candidates(*, findings: list[dict], advisory_matches: list[dict] | None = None) -> list[dict]:
    """Map evidence/advisory identifiers to bounded research questions, not exploit code."""
    findings = _bounded_rows(findings, MAX_FINDINGS, "findings")
    advisories = _bounded_rows(advisory_matches or [], MAX_ADVISORIES, "advisory_matches")
    out, seen = [], set()
    for row in findings:
        check = str(row.get("check_id") or "")[:128]
        if check in PLAYBOOKS:
            key = ("check", check, str(row.get("id") or ""))
            if key not in seen:
                seen.add(key)
                p = PLAYBOOKS[check]
                out.append({"source":"registered_finding", "source_id":row.get("id"), "check_id":check,
                            "research_area":p["area"], "validation_question":p["test"],
                            "impact_hypothesis":p["impact"], "preconditions":p["requires"],
                            "exploit_code_supplied":False, "status":"candidate_requires_validation"})
    for row in advisories:
        advisory_id = str(row.get("advisory_id") or "")[:128]
        purl = str(row.get("purl") or "")[:1024]
        if advisory_id:
            out.append({"source":"signed_advisory_match", "advisory_id":advisory_id, "purl":purl,
                        "installed_version":str(row.get("installed_version") or "")[:128],
                        "fixed_version":row.get("fixed_version"),
                        "research_area":"component_vulnerability", "validation_question":"verify reachability, configuration and vendor-documented prerequisites in an isolated clone",
                        "preconditions":"verified_signed_advisory_and_exact_component_provenance; isolated_clone",
                        "exploit_code_supplied":False, "status":"candidate_requires_triage"})
    return out[:MAX_FINDINGS + MAX_ADVISORIES]


def build_safe_test_plan(*, asset_id: int, asset_type: str, identifier: str,
                         findings: list[dict], services: list[dict], identity_edges: list[dict] | None = None) -> dict:
    if not isinstance(asset_id, int) or asset_id <= 0 or not str(identifier or "").strip():
        raise ValueError("An exact registered asset ID and identifier are required")
    findings = _bounded_rows(findings, MAX_FINDINGS, "findings")
    services = _bounded_rows(services, 256, "services")
    identity_edges = _bounded_rows(identity_edges or [], MAX_EDGES, "identity_edges")
    research = research_candidates(findings=findings)
    tests = []
    for item in research:
        tests.append({"test_id":f"R1723-{len(tests)+1:03d}", "area":item["research_area"],
                      "procedure":item["validation_question"], "preconditions":item["preconditions"],
                      "execution_mode":"manual_or_separately_registered_safe_adapter",
                      "approval":"independent_reviewer_and_exact_asset_authorization_required",
                      "status":"planned_not_executed"})
    paths = []
    if any(x.get("check_id") in {"authz_bypass_candidate", "idor_candidate"} for x in findings):
        paths.append({"path_id":"AP-API-AUTHZ-01", "stages":["public_api_surface", "identity_or_role_boundary", "synthetic_object_access"],
                      "hypothesis":"API authorization boundary may be inconsistent", "confidence":"candidate",
                      "validation":"two dedicated test accounts and synthetic objects only"})
    if any(x.get("check_id") in {"sql_injection_candidate", "ssrf_candidate"} for x in findings):
        paths.append({"path_id":"AP-INPUT-BOUNDARY-01", "stages":["untrusted_input", "server_side_component", "restricted_resource_boundary"],
                      "hypothesis":"Input handling may cross a trust boundary", "confidence":"candidate",
                      "validation":"isolated clone or operator-owned callback sink; no internal network or production data"})
    cloud_checks = {"identity.broad_permission", "identity.broad_iam_policy", "identity.sensitive_group", "identity.disabled_privileged"}
    cloud_findings = [x for x in findings if x.get("check_id") in cloud_checks]
    privilege_edges = [x for x in identity_edges if str(x.get("relation") or "").casefold() in
                       {"assume_role", "can_impersonate", "member_of", "grants", "has_role", "owner_of", "admin_of"}]
    if cloud_findings or privilege_edges:
        paths.append({"path_id":"AP-CLOUD-IAM-01", "stages":["principal_or_group", "role_or_policy_edge", "resource_permission_boundary"],
                      "hypothesis":"Registered identity evidence suggests a possible privilege or trust path", "confidence":"candidate",
                      "evidence_counts":{"broad_permission_findings":len(cloud_findings),"relevant_relationship_edges":len(privilege_edges)},
                      "validation":"provider-native effective-permission analysis for the exact approved principal/resource; no role assumption or policy change"})
    if any(x.get("state") in {"open", "open_tls_error"} for x in services):
        paths.append({"path_id":"AP-EXPOSURE-01", "stages":["registered_asset", "observed_service", "service_specific_configuration_review"],
                      "hypothesis":"An exposed service may require configuration review", "confidence":"observation_only",
                      "validation":"service fingerprint and configuration evidence; reachability alone is not a vulnerability"})
    report = {
        "milestone":"R17.23 DEV1", "asset":{"id":asset_id,"type":str(asset_type)[:64],"identifier":str(identifier)[:512]},
        "research_candidates":research, "safe_test_plan":tests, "candidate_attack_paths":paths,
        "coverage":{"web_api":sum(1 for x in tests if x["area"] in {"web_transport","web_headers","web_api_authorization","api_authorization","input_validation","server_side_request"}),
                    "component_advisories":sum(1 for x in research if x["source"]=="signed_advisory_match"),
                    "attack_paths":len(paths), "cloud_identity_edges_reviewed":len(identity_edges)},
        "execution":{"tests_executed":0,"exploit_payloads_executed":0,"credentials_attempted":0,"state_mutations":0,"data_extracted":0},
        "limitations":["This stage researches and plans validation; it does not execute exploits.",
                       "Attack paths are hypotheses derived from registered evidence, not proof of a reachable chain.",
                       "All active validation requires a separately registered adapter, exact scope revalidation and independent reviewer approval.",
                       "Only dedicated test accounts, synthetic objects, isolated clones and operator-owned canary sinks may be used for proof-of-impact."],
    }
    report["evidence_sha256"] = _digest(report)
    return report


def create_canary_challenge(*, asset_id: int, job_id: str, target_reference: str) -> dict:
    """Create a one-time challenge for a pre-installed lab agent; no target access occurs."""
    if not isinstance(asset_id, int) or asset_id <= 0 or not str(job_id).strip() or not str(target_reference).strip():
        raise ValueError("Exact asset, job and target reference are required")
    challenge = {"asset_id":asset_id,"job_id":str(job_id)[:128],"target_reference":str(target_reference)[:256],
                 "nonce":secrets.token_urlsafe(32),"created_at":datetime.now(timezone.utc).isoformat(),
                 "purpose":"isolated_lab_canary_execution_attestation"}
    challenge["challenge_sha256"] = _digest(challenge)
    return challenge


def verify_canary_attestation(*, challenge: dict, attestation: dict, signature_b64: str,
                              trusted_public_key_b64: str) -> dict:
    """Verify a lab-agent-signed canary receipt bound to this exact challenge."""
    if not isinstance(challenge, dict) or not isinstance(attestation, dict):
        raise ValueError("Challenge and attestation must be objects")
    required = {"asset_id", "job_id", "target_reference", "nonce", "result", "proof_type", "environment"}
    if not required.issubset(attestation):
        raise ValueError("Canary attestation is missing required binding fields")
    for key in ("asset_id", "job_id", "target_reference", "nonce"):
        if attestation.get(key) != challenge.get(key):
            raise PermissionError(f"Canary attestation does not match challenge field: {key}")
    if attestation.get("result") != "canary_verified" or attestation.get("proof_type") != "preinstalled_agent_receipt" or attestation.get("environment") != "isolated_lab":
        raise PermissionError("Only isolated-lab preinstalled-agent canary receipts are accepted")
    from .trusted_artifacts_r1721 import verify_ed25519
    verified = verify_ed25519(attestation, signature_b64, trusted_public_key_b64)
    return {"status":"lab_canary_attestation_verified", "asset_id":challenge["asset_id"],
            "job_id":challenge["job_id"], "target_reference":challenge["target_reference"],
            "attestation_sha256":verified["payload_sha256"], "signature_algorithm":"Ed25519",
            "proof_scope":"preinstalled_canary_agent_only", "arbitrary_code_execution_proven":False,
            "production_access_proven":False}


def build_assessment_report(*, project_id: int, asset_reports: list[dict], generated_by: str = "SENTINEL") -> dict:
    if not isinstance(project_id, int) or project_id <= 0:
        raise ValueError("A valid project ID is required")
    reports = _bounded_rows(asset_reports, 20, "asset_reports")
    return {"title":"SENTINEL Offensive Security Assessment — R17.23", "project_id":project_id,
            "generated_by":str(generated_by)[:128], "generated_at":datetime.now(timezone.utc).isoformat(),
            "executive_summary":"Evidence-led assessment planning and bounded validation design. No exploit execution is claimed by this report.",
            "scope":{"registered_assets":len(reports),"asset_ids":[x.get("asset",{}).get("id") for x in reports]},
            "methodology":["Exact registered asset evidence correlation", "Signed advisory candidate research", "Candidate attack-path hypothesis generation", "Reviewer-gated safe validation planning", "Cryptographically verified isolated-lab canary receipts when supplied"],
            "findings_and_plans":reports, "confirmed_exploits":0, "confirmed_vulnerabilities":0,
            "limitations":["No exploit payloads or unauthorized access attempts were performed.", "Candidate paths and advisory matches require specialist validation.", "Lab canary receipts prove only the preinstalled agent's signed claim, not arbitrary code execution or production compromise."],
            "report_sha256":_digest(reports)}
