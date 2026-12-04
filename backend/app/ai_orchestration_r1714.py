"""R17.14 bounded, evidence-only specialist-agent orchestration.

Agents are deterministic local workers. They consume already-recorded project
records only: no network discovery, shell, MCP, exploit tools or external models.
Their outputs are untrusted analysis data and never change finding state or policy.
"""
from __future__ import annotations
import hashlib
from typing import Any

MAX_FINDINGS = 500
MAX_ASSETS = 2000
MAX_EVIDENCE = 50000

AGENTS = {
    "coo": {"name": "AI COO", "purpose": "Create a bounded plan, delegate specialist analysis and summarize results."},
    "scope_guard": {"name": "Scope Guard", "purpose": "Check the project authorization and scope gate before execution."},
    "recon_analyst": {"name": "Recon Analyst", "purpose": "Summarize registered assets and recorded relationships; no live recon."},
    "web_api_analyst": {"name": "Web/API Analyst", "purpose": "Review existing web/API findings and evidence metadata."},
    "code_researcher": {"name": "Code Security Researcher", "purpose": "Review existing code, dependency and secret findings."},
    "cloud_posture_analyst": {"name": "Cloud Posture Analyst", "purpose": "Review existing cloud and identity posture records."},
    "attack_path_analyst": {"name": "Attack-Path Analyst", "purpose": "Build evidence-linked candidate relationships without asserting exploit paths."},
    "finding_validator": {"name": "Finding Validator", "purpose": "Assess evidence completeness without changing finding states."},
    "remediation_advisor": {"name": "Remediation Advisor", "purpose": "Suggest defensive fixes from recorded finding metadata."},
    "report_synthesizer": {"name": "Report Synthesizer", "purpose": "Produce a traceable summary from specialist outputs."},
}

TASKS = (
    ("recon_analyst", "asset_inventory"),
    ("web_api_analyst", "web_api_review"),
    ("code_researcher", "code_security_review"),
    ("cloud_posture_analyst", "cloud_posture_review"),
    ("attack_path_analyst", "attack_path_analysis"),
    ("finding_validator", "finding_assurance"),
    ("remediation_advisor", "remediation_advice"),
    ("report_synthesizer", "report_synthesis"),
)


def _s(value: Any, limit: int = 500) -> str:
    return str(value or "").strip()[:limit]


def build_plan(project_id: int, title: str, created_by: int) -> dict:
    safe_title = _s(title, 160) or f"Assessment {project_id}"
    return {
        "schema": "sentinel.ai-agent-plan.v1",
        "project_id": int(project_id),
        "title": safe_title,
        "coordinator": "coo",
        "execution_mode": "local_read_only_evidence_analysis",
        "model_backend": "deterministic_specialist_workers",
        "tasks": [
            {"agent_id": agent, "task_type": task, "sequence": i + 1,
             "depends_on": ["finding_assurance"] if task in ("remediation_advice", "report_synthesis") else [],
             "requires_network": False, "requires_shell": False, "writes_project_findings": False}
            for i, (agent, task) in enumerate(TASKS)
        ],
        "approval": {"required": True, "independent_reviewer": True, "reviewer_must_differ_from_requester": True},
        "created_by": int(created_by),
        "limits": {"max_findings": MAX_FINDINGS, "max_assets": MAX_ASSETS,
                   "max_evidence_records": MAX_EVIDENCE, "parallel_workers": 1},
        "notice": "Plan only. No task runs until an independent reviewer approves it.",
    }


def _finding_category(f: dict) -> str:
    text = " ".join(_s(f.get(k), 300).lower() for k in ("title", "summary", "asset", "category", "source"))
    if any(x in text for x in ("cloud", "iam", "identity", "role", "s3", "azure", "aws", "gcp", "kubernetes", "terraform")): return "cloud"
    if any(x in text for x in ("source code", "dependency", "package", "secret", "credential", "hardcoded", "sast", "cwe", "commit")): return "code"
    if any(x in text for x in ("http", "web", "api", "header", "cors", "cookie", "csrf", "xss", "sql injection", "endpoint")): return "web"
    return "other"


def execute_task(task_type: str, context: dict) -> dict:
    """Run one deterministic specialist against bounded, preloaded project data."""
    findings = context.get("findings") or []
    assets = context.get("assets") or []
    evidence = context.get("evidence") or []
    if len(findings) > MAX_FINDINGS or len(assets) > MAX_ASSETS or len(evidence) > MAX_EVIDENCE:
        raise ValueError("Project evidence exceeds the bounded agent input limits.")
    if task_type == "asset_inventory":
        counts: dict[str, int] = {}
        for a in assets: counts[_s(a.get("asset_type"), 40) or "unknown"] = counts.get(_s(a.get("asset_type"), 40) or "unknown", 0) + 1
        return {"asset_count": len(assets), "asset_types": counts, "relationship_count": len(context.get("relationships") or []),
                "source": "registered_project_inventory_only", "live_discovery_performed": False}
    if task_type in ("web_api_review", "code_security_review", "cloud_posture_review"):
        category = {"web_api_review":"web", "code_security_review":"code", "cloud_posture_review":"cloud"}[task_type]
        selected = [f for f in findings if _finding_category(f) == category]
        return {"category": category, "finding_count": len(selected),
                "finding_refs": [f.get("id") for f in selected[:MAX_FINDINGS]],
                "severity_counts": _severity_counts(selected), "analysis_mode": "metadata_and_existing_evidence_only"}
    if task_type == "attack_path_analysis":
        from .ai_workflows_r1713 import build_attack_path_graph
        graph = build_attack_path_graph(findings, context.get("identity_edges") or [])
        return {"graph": graph, "verified_attack_paths": 0, "requires_human_interpretation": True}
    if task_type == "finding_assurance":
        from .ai_workflows_r1713 import validate_finding_assurance
        normalized = [{"finding_id": e.get("finding_id"), "sha256": e.get("sha256"), "verified_signal": False}
                      for e in evidence]
        results = validate_finding_assurance(findings, normalized)
        return {"finding_count": len(results), "results": results,
                "notice": "Evidence metadata review only; no finding status changes."}
    if task_type == "remediation_advice":
        recommendations = []
        for f in findings:
            title = _s(f.get("title"), 240)
            text = (title + " " + _s(f.get("summary"), 500)).lower()
            if any(x in text for x in ("secret", "credential", "api key", "password")):
                action = "Rotate exposed credentials, remove them from source/history, and add secret scanning to CI."
            elif any(x in text for x in ("dependency", "package", "cve", "vulnerable library")):
                action = "Upgrade to a supported patched version, pin the dependency and rerun the dependency scan."
            elif any(x in text for x in ("header", "tls", "cookie", "cors")):
                action = "Apply the relevant secure HTTP/TLS configuration and verify it with a fresh authorized test."
            elif any(x in text for x in ("iam", "role", "permission", "cloud", "access")):
                action = "Apply least privilege, remove unnecessary trust/permissions and review the change with the resource owner."
            else:
                action = "Have an engineer validate the root cause, apply the vendor-recommended fix and record a controlled retest."
            recommendations.append({"finding_id": f.get("id"), "title": title, "suggested_action": action,
                                    "priority": _s(f.get("severity"), 20).lower() or "unrated",
                                    "requires_engineer_validation": True})
        return {"recommendation_count": len(recommendations), "recommendations": recommendations}
    if task_type == "report_synthesis":
        outputs = context.get("prior_outputs") or {}
        return {"project_id": context.get("project_id"), "finding_count": len(findings), "asset_count": len(assets),
                "specialist_outputs": sorted(outputs.keys()),
                "unverified_attack_paths": sum(1 for x in outputs.values() if x.get("verified_attack_paths") == 0),
                "report_status": "draft_requires_independent_human_review",
                "limitations": ["No live target interaction", "No exploitation", "No automatic finding status changes", "Deterministic local analysis"]}
    raise ValueError("Unknown or unsupported specialist task.")


def _severity_counts(findings: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        sev = _s(f.get("severity"), 20).lower() or "unrated"
        out[sev] = out.get(sev, 0) + 1
    return out


def event_digest(previous_hash: str, run_id: str, sequence: int, event_type: str, payload_json: str) -> str:
    raw = "|".join((previous_hash, run_id, str(sequence), event_type, payload_json))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
