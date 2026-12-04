"""SENTINEL R16 workflow validation, plugin trust and webhook primitives.

This module deliberately does not execute arbitrary plugin code or shell commands.
"""
from __future__ import annotations
import hashlib, hmac, json, re, secrets
from datetime import datetime, timezone
from typing import Any

NODE_TYPES = {
    "discovery": {"label": "Discovery", "risk": "safe", "handler": "inventory_snapshot"},
    "inventory": {"label": "Inventory", "risk": "safe", "handler": "inventory_snapshot"},
    "vulnerability_assessment": {"label": "Vulnerability assessment", "risk": "assessment", "handler": "vulnerability_summary"},
    "web_assessment": {"label": "Web assessment", "risk": "assessment", "handler": "safe_web_assessment"},
    "infrastructure_assessment": {"label": "Infrastructure assessment", "risk": "assessment", "handler": "pinned_infrastructure_assessment"},
    "code_analysis": {"label": "Source code analysis", "risk": "assessment", "handler": "static_source_analysis"},
    "validation": {"label": "Controlled validation", "risk": "approval_required", "handler": "approval_checkpoint"},
    "evidence_collection": {"label": "Evidence collection", "risk": "safe", "handler": "evidence_manifest"},
    "reporting": {"label": "Reporting", "risk": "approval_required", "handler": "report_draft"},
    "report_generation": {"label": "Report generation", "risk": "approved_draft", "handler": "report_draft"},
    "approval": {"label": "Human approval checkpoint", "risk": "approval_required", "handler": "approval_checkpoint"},
}

class WorkflowError(ValueError): pass

def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def validate_workflow(document: dict) -> dict:
    if not isinstance(document, dict): raise WorkflowError("Workflow must be an object.")
    nodes = document.get("nodes"); edges = document.get("edges", [])
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= 40: raise WorkflowError("Workflow must contain 1–40 nodes.")
    if not isinstance(edges, list) or len(edges) > 100: raise WorkflowError("Workflow may contain at most 100 dependencies.")
    normalized = {}; indegree = {}; outgoing = {}
    for n in nodes:
        if not isinstance(n, dict): raise WorkflowError("Invalid workflow node.")
        nid = n.get("id"); kind = n.get("type")
        if not isinstance(nid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", nid): raise WorkflowError("Node IDs must be 1–48 safe characters.")
        if nid in normalized: raise WorkflowError("Duplicate node ID.")
        if kind not in NODE_TYPES: raise WorkflowError(f"Unsupported node type: {kind}.")
        config = n.get("config", {})
        if not isinstance(config, dict) or len(canonical_json(config)) > 4000: raise WorkflowError("Node config must be a small JSON object.")
        config_allow={
            "discovery":{"asset_id","ports"},"inventory":{"asset_id"},"vulnerability_assessment":{"asset_id","adapter_id"},
            "web_assessment":{"asset_id","url","method","headers"},"infrastructure_assessment":{"asset_id","ports"},
            "code_analysis":{"asset_id"},"evidence_collection":{"asset_id"},
            "report_generation":{"title","report_type"},"reporting":{"title","report_type"},
            "validation":{"asset_id"},"approval":{"asset_id"}}
        if set(config)-config_allow.get(kind,set()): raise WorkflowError("Node config contains unsupported fields.")
        if "asset_id" in config and (type(config["asset_id"]) is not int or config["asset_id"]<1): raise WorkflowError("Node asset_id must be a positive integer.")
        if "ports" in config and (not isinstance(config["ports"],list) or not 1<=len(config["ports"])<=100 or any(type(x) is not int or not 1<=x<=65535 for x in config["ports"])): raise WorkflowError("Ports must be 1–100 integer TCP ports.")
        if "adapter_id" in config and (kind!="vulnerability_assessment" or config["adapter_id"] not in ("osv_scanner","trivy")): raise WorkflowError("Vulnerability assessment adapter must be osv_scanner or trivy.")
        if "url" in config and (not isinstance(config["url"],str) or len(config["url"])>2048 or not config["url"].startswith(("https://","http://"))): raise WorkflowError("Web assessment URL must be HTTP(S).")
        if "method" in config and config["method"] not in ("GET","HEAD","OPTIONS"): raise WorkflowError("Web workflow methods are limited to GET, HEAD and OPTIONS.")
        if "headers" in config and (not isinstance(config["headers"],dict) or len(config["headers"])>20): raise WorkflowError("Web headers must be a bounded object.")
        if "report_type" in config and config["report_type"] not in ("executive","technical","combined"): raise WorkflowError("Invalid report type.")
        if "title" in config and (not isinstance(config["title"],str) or not 2<=len(config["title"])<=180): raise WorkflowError("Report title must be 2–180 characters.")
        timeout = n.get("timeout_seconds", 300); retries = n.get("retries", 0)
        if not isinstance(timeout, int) or not 5 <= timeout <= 3600: raise WorkflowError("Node timeout must be 5–3600 seconds.")
        if not isinstance(retries, int) or not 0 <= retries <= 3: raise WorkflowError("Retries must be 0–3.")
        if retries and kind not in {"discovery","inventory","vulnerability_assessment","web_assessment","infrastructure_assessment","evidence_collection","report_generation","reporting"}: raise WorkflowError("Retries are permitted only for idempotent workflow node types.")
        if retries and kind=="vulnerability_assessment" and isinstance(n.get("config"),dict) and n["config"].get("adapter_id"): raise WorkflowError("Active local vulnerability scans cannot be automatically retried by a workflow.")
        normalized[nid] = {"id":nid,"type":kind,"config":config,"timeout_seconds":timeout,"retries":retries,"condition":n.get("condition")}
        indegree[nid]=0; outgoing[nid]=[]
    seen=set()
    for e in edges:
        if not isinstance(e, dict): raise WorkflowError("Invalid edge.")
        a,b=e.get("from"),e.get("to")
        if a not in normalized or b not in normalized or a==b: raise WorkflowError("Dependency references an invalid node.")
        if (a,b) in seen: raise WorkflowError("Duplicate dependency.")
        seen.add((a,b)); outgoing[a].append(b); indegree[b]+=1
    queue=[n for n,d in indegree.items() if d==0]; order=[]
    while queue:
        n=queue.pop(0); order.append(n)
        for child in outgoing[n]:
            indegree[child]-=1
            if indegree[child]==0: queue.append(child)
    if len(order)!=len(normalized): raise WorkflowError("Workflow contains a dependency cycle.")
    # Conditions are deliberately limited to simple result/status comparisons.
    positions={node_id:i for i,node_id in enumerate(order)}
    for n in normalized.values():
        c=n["condition"]
        if c is not None and (not isinstance(c,dict) or set(c)-{"node","field","equals"} or c.get("node") not in normalized or c.get("field") not in ("status","count","changed")):
            raise WorkflowError("Condition must reference a prior node and a supported result field.")
        if c is not None and positions[c["node"]]>=positions[n["id"]]: raise WorkflowError("Condition source must precede the dependent node.")
        if c is not None and not isinstance(c.get("equals"),(str,int,float,bool,type(None))): raise WorkflowError("Condition comparison value must be scalar.")
        if c is not None and isinstance(c.get("equals"),str) and len(c["equals"])>128: raise WorkflowError("Condition comparison text exceeds 128 characters.")
    return {"name":str(document.get("name","Untitled workflow"))[:120],"nodes":list(normalized.values()),"edges":[{"from":a,"to":b} for a,b in sorted(seen)],"order":order}

def plugin_manifest_digest(manifest: dict) -> str:
    clean={k:v for k,v in manifest.items() if k != "signature"}
    return hashlib.sha256(canonical_json(clean).encode()).hexdigest()

def sign_plugin_manifest(manifest: dict, key: str) -> str:
    return hmac.new(key.encode(), plugin_manifest_digest(manifest).encode(), hashlib.sha256).hexdigest()

def verify_plugin_manifest(manifest: dict, key: str) -> bool:
    if not key or not isinstance(manifest,dict): return False
    signature=manifest.get("signature","")
    return isinstance(signature,str) and hmac.compare_digest(signature,sign_plugin_manifest(manifest,key))

def webhook_signature(secret: str, timestamp: str, body: bytes) -> str:
    payload=timestamp.encode()+b"."+body
    return "sha256="+hmac.new(secret.encode(),payload,hashlib.sha256).hexdigest()

def verify_webhook(secret: str, timestamp: str, body: bytes, supplied: str, now: int|None=None) -> bool:
    import time
    try: ts=int(timestamp)
    except Exception: return False
    current=int(time.time()) if now is None else now
    if abs(current-ts)>300 or len(body)>256_000: return False
    return hmac.compare_digest(webhook_signature(secret,timestamp,body),supplied or "")

def new_secret() -> str: return secrets.token_urlsafe(36)
