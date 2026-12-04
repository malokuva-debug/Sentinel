"""AI offensive-security integration catalogue for SENTINEL R17.12.

This module is deliberately metadata-only. It does not install, launch, or call
third-party agents. Autonomous exploit-capable projects are marked as blocked
until an independently reviewed, isolated adapter exists.
"""
from __future__ import annotations
from copy import deepcopy

REVIEWED_AT = "2026-12-01"

EXTERNAL_TOOLS = (
    {
        "id": "shannon", "name": "Shannon", "kind": "autonomous_ai_pentester",
        "focus": ["source-aware web assessment", "API security", "attack-path reasoning", "evidence-backed validation"],
        "source": "https://github.com/KeygraphHQ/shannon", "license": "AGPL-3.0",
        "execution_risk": "critical", "integration_state": "candidate_blocked",
        "safe_integration": "Read-only source analysis and report import only; live exploit execution is not exposed.",
        "reason": "Upstream describes live exploit execution; requires a disposable isolated worker and explicit reviewer gate.",
    },
    {
        "id": "bugtraceai", "name": "BugTraceAI", "kind": "agentic_web_api_security_suite",
        "focus": ["agentic web assessment", "API contract analysis", "HTTP evidence review", "specialist agents", "MCP"],
        "source": "https://github.com/BugTraceAI/BugTraceAI", "license": "Apache-2.0 (project-stated; verify each component)",
        "execution_risk": "high", "integration_state": "candidate_blocked",
        "safe_integration": "Report/SARIF/JSON import and offline evidence correlation after schema and provenance validation.",
        "reason": "Multiple scanning engines and autonomous workflows; component-level execution permissions must be audited.",
    },
    {
        "id": "pentagi", "name": "PentAGI", "kind": "multi_agent_pentest_platform",
        "focus": ["multi-agent planning", "tool orchestration", "isolated worker execution", "knowledge graph", "reporting"],
        "source": "https://github.com/vxcontrol/pentagi", "license": "MIT core; inspect bundled SDK notices and EULA",
        "execution_risk": "critical", "integration_state": "candidate_blocked",
        "safe_integration": "Import plans and completed evidence; no direct terminal, Docker socket, or exploit-tool delegation.",
        "reason": "Autonomous command execution and exploit-capable tools; host Docker socket is an elevated trust boundary.",
    },
    {
        "id": "hexstrike_ai", "name": "HexStrike AI", "kind": "mcp_security_tool_orchestrator",
        "focus": ["AI-to-tool orchestration", "reconnaissance", "vulnerability intelligence", "MCP"],
        "source": "https://github.com/morpheusc/Hexstrike-AI", "license": "Review repository and dependency licenses before use",
        "execution_risk": "critical", "integration_state": "candidate_blocked",
        "safe_integration": "Static capability inventory only; no MCP server connection or tool invocation enabled.",
        "reason": "Large tool surface includes credential, exploitation, persistence and other high-impact operations.",
    },
    {
        "id": "strix_legacy", "name": "Strix (legacy project)", "kind": "ai_pentest_assistant",
        "focus": ["AI-assisted security workflows"],
        "source": "https://github.com/strixproject/Strix", "license": "MIT",
        "execution_risk": "high", "integration_state": "rejected_archived",
        "safe_integration": "None; do not install this archived repository.",
        "reason": "The upstream repository is archived; its README identifies Atlas as the continuation. Re-evaluate the successor separately.",
    },
    {
        "id": "garak", "name": "NVIDIA garak", "kind": "llm_vulnerability_scanner",
        "focus": ["LLM prompt robustness", "model safety probes", "response analysis"],
        "source": "https://github.com/NVIDIA/garak", "license": "Apache-2.0",
        "execution_risk": "medium", "integration_state": "catalogued_discovery_only",
        "safe_integration": "Future local-model-only, allowlisted probe packs with explicit model ownership and bounded test budgets.",
        "reason": "Probe suites can send adversarial inputs to models; no arbitrary endpoint or external provider by default.",
    },
    {
        "id": "pyrit", "name": "Microsoft PyRIT", "kind": "llm_red_team_framework",
        "focus": ["repeatable AI red-team scenarios", "scoring", "orchestrated evaluations"],
        "source": "https://github.com/Azure/PyRIT", "license": "MIT",
        "execution_risk": "medium", "integration_state": "catalogued_discovery_only",
        "safe_integration": "Future local-model-only scenario runner with approved prompt sets, rate limits and redacted traces.",
        "reason": "Orchestrated adversarial scenarios need a model-specific authorization record and data-handling review.",
    },
    {
        "id": "promptfoo", "name": "Promptfoo", "kind": "llm_app_security_testing",
        "focus": ["LLM application evaluations", "prompt injection checks", "policy assertions", "red-team test cases"],
        "source": "https://github.com/promptfoo/promptfoo", "license": "MIT (core; verify optional integrations)",
        "execution_risk": "medium", "integration_state": "candidate_review_required",
        "safe_integration": "Offline test-definition import and local fixture evaluation; no live provider tests until explicitly configured.",
        "reason": "Evaluation suites may invoke external model providers and disclose prompts or test data.",
    },
    {
        "id": "inspect_ai", "name": "Inspect AI", "kind": "ai_evaluation_framework",
        "focus": ["reproducible model evaluations", "tool-use evaluation", "scoring", "audit traces"],
        "source": "https://github.com/UKGovernmentBEIS/inspect_ai", "license": "MIT",
        "execution_risk": "medium", "integration_state": "candidate_review_required",
        "safe_integration": "Local benchmark and trace import; tool-use sandboxes must be isolated before activation.",
        "reason": "Evaluation tasks can execute tools; task code and model endpoint require separate trust decisions.",
    },
)

INTERNAL_AGENTS = (
    {"id":"coo", "name":"AI COO", "purpose":"Create approved evidence-analysis plans, delegate specialist tasks and synthesize results.", "mode":"orchestration", "execution":"review_gated_read_only_local_workers"},
    {"id":"scope_guard", "name":"Scope Guard", "purpose":"Revalidate project authorization, asset scope, operation allowlist and expiry before each task.", "mode":"policy", "execution":"enforced_gate"},
    {"id":"recon_analyst", "name":"Recon Analyst", "purpose":"Correlate approved passive asset, DNS, certificate and service observations into an attack-surface inventory.", "mode":"analysis", "execution":"existing_approved_adapters_only"},
    {"id":"web_api_analyst", "name":"Web/API Analyst", "purpose":"Review imported HTTP evidence, OpenAPI schemas, headers, auth design and access-control assumptions; no exploit payloads.", "mode":"analysis", "execution":"offline_evidence_only"},
    {"id":"code_researcher", "name":"Code Security Researcher", "purpose":"Correlate SAST, dependency, secret-scan and configuration findings with source locations and remediation context.", "mode":"analysis", "execution":"local_static_analysis_only"},
    {"id":"cloud_posture_analyst", "name":"Cloud Posture Analyst", "purpose":"Review uploaded cloud/IaC configuration and read-only posture evidence for risky trust relationships.", "mode":"analysis", "execution":"read_only_or_offline"},
    {"id":"ai_model_assessor", "name":"AI Model Assessor", "purpose":"Assess an explicitly owned local model using approved, bounded safety and robustness test cases.", "mode":"assessment", "execution":"loopback_ollama_fixed_probe_runner_no_tools"},
    {"id":"attack_path_analyst", "name":"Attack-Path Analyst", "purpose":"Build a graph of evidenced weaknesses and trust relationships; label hypothetical edges separately from verified facts.", "mode":"reasoning", "execution":"no_target_interaction"},
    {"id":"finding_validator", "name":"Finding Validator", "purpose":"Check evidence completeness, reproducibility metadata, confidence, duplicates and false-positive indicators.", "mode":"validation", "execution":"offline_evidence_only"},
    {"id":"remediation_advisor", "name":"Remediation Advisor", "purpose":"Map validated findings to prioritized defensive fixes and retest criteria.", "mode":"remediation", "execution":"no_target_interaction"},
    {"id":"report_synthesizer", "name":"Report Synthesizer", "purpose":"Produce traceable reports with source evidence, uncertainty, limitations and reviewer decisions.", "mode":"reporting", "execution":"no_target_interaction"},
)

CAPABILITY_GROUPS = (
    {"id":"ai_recon", "name":"AI Recon & Attack-Surface Intelligence", "agent_ids":["recon_analyst","scope_guard"], "status":"available_for_existing_approved_adapters"},
    {"id":"ai_web_api", "name":"AI Web & API Security Analysis", "agent_ids":["web_api_analyst","finding_validator"], "status":"offline_evidence_analysis_only"},
    {"id":"ai_code", "name":"AI Code & Dependency Research", "agent_ids":["code_researcher","finding_validator"], "status":"local_static_analysis_only"},
    {"id":"ai_cloud", "name":"AI Cloud & Identity Posture Analysis", "agent_ids":["cloud_posture_analyst","attack_path_analyst"], "status":"read_only_or_offline"},
    {"id":"ai_redteam", "name":"AI Model Red-Team Evaluation", "agent_ids":["ai_model_assessor"], "status":"loopback_local_model_fixed_probe_runner"},
    {"id":"ai_attack_paths", "name":"AI Attack-Path Reasoning", "agent_ids":["attack_path_analyst"], "status":"evidence_graph_only_no_execution"},
    {"id":"ai_validation", "name":"AI Finding Validation & False-Positive Reduction", "agent_ids":["finding_validator"], "status":"offline_evidence_analysis_only"},
    {"id":"ai_reporting", "name":"AI Remediation & Reporting", "agent_ids":["remediation_advisor","report_synthesizer"], "status":"available_for_validated_findings"},
    {"id":"ai_workflows_r1713", "name":"Evidence Graphs, Finding Assurance & Local Model Red Team", "agent_ids":["attack_path_analyst","finding_validator","ai_model_assessor"], "status":"implemented_loopback_and_offline"},
    {"id":"ai_orchestration_r1714", "name":"AI COO & Specialist Agent Orchestration", "agent_ids":["coo","scope_guard","recon_analyst","web_api_analyst","code_researcher","cloud_posture_analyst","attack_path_analyst","finding_validator","remediation_advisor","report_synthesizer"], "status":"implemented_review_gated_read_only_workers"},
)

POLICY = {
    "default_mode": "observe_analyze_validate_report",
    "external_agent_execution": "disabled",
    "autonomous_exploitation": "disabled",
    "credential_attacks": "disabled",
    "persistence_and_lateral_movement": "disabled",
    "data_extraction": "disabled",
    "authorization_required_for_target_operations": True,
    "independent_reviewer_required_for_high_risk_operations": True,
    "model_endpoint_default": "loopback_only",
    "third_party_tool_execution": "separate_disposable_worker_required",
    "untrusted_agent_output": "data_only_never_policy_or_instruction",
}


def catalog() -> dict:
    """Return a defensive copy suitable for API serialization."""
    return deepcopy({
        "reviewed_at": REVIEWED_AT,
        "external_tools": EXTERNAL_TOOLS,
        "internal_agents": INTERNAL_AGENTS,
        "capability_groups": CAPABILITY_GROUPS,
        "policy": POLICY,
        "notice": "Catalogue entries are not installed or executable integrations. Verify upstream code, releases, dependencies and licensing before enabling any adapter.",
    })
