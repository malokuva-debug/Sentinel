"""R17.20 deterministic posture analysis for explicitly registered, sanitized artifacts.

No live credentials, network calls, package downloads, or policy mutations. Inputs are
bounded structured evidence stored on the exact registered asset.
"""
from __future__ import annotations
import hashlib, json

MAX_COMPONENTS = 5000
MAX_POLICIES = 200
MAX_SETTINGS = 200

def _digest(value) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(raw).hexdigest()

def analyze_sbom(sbom):
    if not isinstance(sbom, dict) or not sbom.get("components"):
        return {"status":"not_provided", "components_reviewed":0, "observations":[]}
    components = sbom.get("components", [])
    if not isinstance(components, list) or len(components) > MAX_COMPONENTS:
        raise ValueError("SBOM components must be a list of at most 5000 entries.")
    observations=[]
    for i, item in enumerate(components):
        if not isinstance(item, dict):
            continue
        purl=str(item.get("purl") or "")[:512]
        name=str(item.get("name") or "")[:256]
        version=str(item.get("version") or "")[:128]
        cves=item.get("known_vulnerabilities", [])
        if not isinstance(cves,list): cves=[]
        valid=[str(x)[:32] for x in cves if isinstance(x,str) and x.startswith("CVE-")][:100]
        if valid:
            observations.append({"component_index":i,"component":name,"version":version,"purl":purl,
                "reported_cve_ids":valid,"classification":"reported_vulnerability_reference",
                "requires_advisory_verification":True})
    return {"status":"analyzed", "components_reviewed":len(components),
            "observations":observations,"artifact_sha256":_digest(sbom),
            "limitation":"CVE identifiers are taken from the supplied SBOM; no external advisory database or version-range validation was queried."}

def analyze_iam_policies(policies):
    if not isinstance(policies,list) or len(policies)>MAX_POLICIES:
        raise ValueError("IAM policies must be a list of at most 200 documents.")
    if not policies:
        return {"status":"not_provided","policies_reviewed":0,"observations":[]}
    observations=[]
    for idx, doc in enumerate(policies):
        if not isinstance(doc,dict): continue
        statements=doc.get("Statement",doc.get("statement",[]))
        if isinstance(statements,dict): statements=[statements]
        if not isinstance(statements,list): continue
        for st in statements:
            if not isinstance(st,dict): continue
            action=st.get("Action",st.get("action",[])); resource=st.get("Resource",st.get("resource",[]))
            principal=st.get("Principal",st.get("principal"))
            actions=[action] if isinstance(action,str) else action if isinstance(action,list) else []
            resources=[resource] if isinstance(resource,str) else resource if isinstance(resource,list) else []
            if "*" in actions or "*" in resources:
                observations.append({"policy_index":idx,"classification":"wildcard_action_or_resource",
                    "wildcard_action":"*" in actions,"wildcard_resource":"*" in resources,
                    "effect":str(st.get("Effect",st.get("effect","")))[:32],"requires_contextual_review":True})
            if principal == "*" or (isinstance(principal,dict) and any(v=="*" or (isinstance(v,list) and "*" in v) for v in principal.values())):
                observations.append({"policy_index":idx,"classification":"wildcard_principal",
                    "requires_contextual_review":True})
    return {"status":"analyzed","policies_reviewed":len(policies),"observations":observations,
            "artifact_sha256":_digest(policies),"limitation":"Static policy pattern checks only; no effective-permission simulation, trust-chain resolution or provider API query."}

def analyze_database_settings(settings):
    if not isinstance(settings,dict) or not settings:
        return {"status":"not_provided","settings_reviewed":0,"observations":[]}
    if len(settings)>MAX_SETTINGS: raise ValueError("Database settings exceed 200 entries.")
    # Deliberately avoid logging values that could contain secrets.
    checks={"tls_required":("require_ssl",True),"remote_admin_disabled":("remote_admin",False),
            "public_bind_disabled":("public_bind",False),"audit_logging_enabled":("audit_logging",True)}
    observations=[]
    for control,(key,expected) in checks.items():
        if key in settings and settings[key] is not expected:
            observations.append({"control":control,"classification":"configuration_deviation_observed",
                                 "expected":expected,"observed_type":type(settings[key]).__name__})
    return {"status":"analyzed","settings_reviewed":len(settings),"observations":observations,
            "artifact_sha256":_digest(settings),
            "limitation":"Only explicitly supplied boolean posture fields are checked; no database connection or authentication was attempted."}

def analyze_registered_artifacts(attributes):
    if isinstance(attributes,str): attributes=json.loads(attributes or "{}")
    if not isinstance(attributes,dict): attributes={}
    # Explicitly named, structured evidence only. Never interpret paths or commands.
    result={"milestone":"R17.20 DEV1","sbom":analyze_sbom(attributes.get("sbom")),
            "iam":analyze_iam_policies(attributes.get("iam_policy_documents",[])),
            "database":analyze_database_settings(attributes.get("database_security_settings"))}
    result["confirmed_vulnerabilities"]=0
    result["status"]="artifact_posture_analyzed" if any(x["status"]=="analyzed" for x in (result["sbom"],result["iam"],result["database"])) else "no_supported_artifacts"
    return result
