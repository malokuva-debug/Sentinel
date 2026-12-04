"""R17.18 multi-infrastructure autonomous assessment planning primitives.

This module plans fixed, read-only assessments across registered infrastructure.
It never accepts caller-supplied commands, arbitrary ports, payloads or URLs.
Execution remains behind the R17.2 reviewer-gated job engine.
"""
from __future__ import annotations
import hashlib, json

PROFILE_ID = "r17.autonomous_infrastructure_assessment:v10"
MAX_ASSETS = 20
TCP_PORTS = (22, 53, 80, 135, 139, 443, 445, 389, 3389, 5432, 6379, 8080, 8443, 9200, 27017)
UDP_PORTS = (53, 123, 161)

ASSET_MODULES = {
    "web": ("web_api_readonly", "existing_web_records", "controlled_candidate_evidence_validation"),
    "website": ("web_api_readonly", "existing_web_records", "controlled_candidate_evidence_validation"),
    "api": ("web_api_readonly", "existing_web_records", "controlled_candidate_evidence_validation"),
    "domain": ("dns", "tcp_connect", "tls_verify", "web_api_readonly", "controlled_candidate_evidence_validation"),
    "subdomain": ("dns", "tcp_connect", "tls_verify", "web_api_readonly", "controlled_candidate_evidence_validation"),
    "host": ("dns", "tcp_connect", "tls_verify", "web_api_readonly", "local_os_posture_if_exact_local_host", "local_container_inventory_if_exact_local_host", "controlled_candidate_evidence_validation"),
    "ipv4": ("tcp_connect", "tls_verify", "udp_metadata", "controlled_candidate_evidence_validation"),
    "ipv6": ("tcp_connect", "tls_verify", "udp_metadata", "controlled_candidate_evidence_validation"),
    "network_device": ("tcp_connect", "tls_verify", "udp_metadata", "controlled_candidate_evidence_validation"),
    "cloud_resource": ("configured_cloud_inventory", "configured_kubernetes_inventory", "controlled_candidate_evidence_validation"),
    "wifi": ("approved_wireless_inventory_snapshot", "controlled_candidate_evidence_validation"),
    "bluetooth": ("approved_wireless_inventory_snapshot", "controlled_candidate_evidence_validation"),
    "iot_device": ("tcp_connect", "controlled_candidate_evidence_validation"),
    "database": ("database_profile_and_service_inventory", "database_findings_correlation", "controlled_candidate_evidence_validation"),
    "identity_domain": ("identity_directory_inventory_snapshot", "identity_findings_correlation", "controlled_candidate_evidence_validation"),
    "cloud_tenant": ("identity_directory_inventory_snapshot", "identity_findings_correlation", "controlled_candidate_evidence_validation"),
    "cloud_account": ("identity_directory_inventory_snapshot", "identity_findings_correlation", "controlled_candidate_evidence_validation"),
    "cloud_project": ("identity_directory_inventory_snapshot", "identity_findings_correlation", "controlled_candidate_evidence_validation"),
    "windows_host": ("local_windows_posture_if_exact_local_host", "identity_directory_inventory_snapshot", "controlled_candidate_evidence_validation"),
    "container": ("local_container_inventory_if_exact_local_host", "container_evidence_correlation", "controlled_candidate_evidence_validation"),
}


def acceptance_digest(project_id: int, authorization_sha256: str, scope_json: str,
                      asset_rows: list[dict], exclusions=None) -> str:
    scope = json.loads(scope_json) if isinstance(scope_json, str) else scope_json
    excluded = json.loads(exclusions) if isinstance(exclusions, str) else (exclusions or [])
    if not isinstance(scope, (list, dict)) or not isinstance(excluded, (list, dict)):
        raise ValueError("Project scope and exclusions must be structured values.")
    if len(asset_rows) > MAX_ASSETS:
        raise ValueError(f"R17.18 is limited to {MAX_ASSETS} registered assets per run.")
    assets = [{"id": int(x["id"]), "type": str(x["asset_type"]),
               "identifier_sha256": hashlib.sha256(str(x["identifier"]).encode()).hexdigest(),
               "attributes_sha256": hashlib.sha256(str(x.get("attributes") or "{}").encode()).hexdigest(),
               "modules": list(ASSET_MODULES.get(str(x["asset_type"]), ("inventory_only", "controlled_candidate_evidence_validation")))}
              for x in sorted(asset_rows, key=lambda a: int(a["id"]))]
    payload = {"profile": PROFILE_ID, "project_id": int(project_id),
               "authorization_sha256": str(authorization_sha256), "scope": scope,
               "exclusions": excluded, "assets": assets,
               "fixed_tcp_ports": list(TCP_PORTS), "fixed_udp_ports": list(UDP_PORTS),
               "mutating_tests": False, "exploit_payloads": False, "candidate_evidence_validation": "read_only_reproducibility_only", "profile_revision": 10,
               "r17_24_capabilities": ["isolated_lab_loopback_web_validation", "r15_report_draft_persistence"],
               "r17_25_capabilities": ["azure_rbac_snapshot_with_deny_precedence", "gcp_iam_hierarchy_snapshot_with_deny_precedence", "two_synthetic_principal_canary_matrix", "ephemeral_secret_reference_database_connectors", "allowlisted_oci_manifest_fetch"],
               "r17_27_capabilities": ["authenticated_two_synthetic_principal_loopback_lab_http_matrix"],
               "credential_attempts": False, "data_extraction": False}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_plan(asset_rows: list[dict]) -> dict:
    if not isinstance(asset_rows, list) or len(asset_rows) > MAX_ASSETS:
        raise ValueError(f"Provide no more than {MAX_ASSETS} registered assets.")
    assets = []
    for item in sorted(asset_rows, key=lambda x: int(x["id"])):
        kind = str(item.get("asset_type") or "")
        modules = ASSET_MODULES.get(kind, ("inventory_only", "controlled_candidate_evidence_validation"))
        assets.append({"asset_id": int(item["id"]), "asset_type": kind,
                       "target": str(item.get("identifier") or ""),
                       "modules": list(modules), "execution": "independent_reviewer_approved_job"})
    return {"profile": PROFILE_ID, "asset_count": len(assets), "assets": assets,
            "fixed_network_profile": {"tcp_connect_ports": list(TCP_PORTS),
                                      "udp_empty_datagram_ports": list(UDP_PORTS),
                                      "web_requests_per_web_asset_max": 8},
            "global_limits": {"max_assets": MAX_ASSETS, "max_tcp_ports_per_asset": len(TCP_PORTS),
                              "max_udp_ports_per_asset": len(UDP_PORTS),
                              "redirects_followed": 0, "mutating_methods": False,
                              "exploit_payloads": False, "credential_attempts": False,
                              "data_extraction": False},
            "coverage_note": "Cloud and Kubernetes checks run only when the exact provider/context is explicitly registered in asset attributes. Wireless checks inventory approved records; no pairing, connection or radio transmission is initiated. Local container inventory runs only when the registered host exactly matches this SENTINEL machine.",
            "review_gate": "Each per-asset job requires independent reviewer approval and revalidates current authorization before each operation."}
