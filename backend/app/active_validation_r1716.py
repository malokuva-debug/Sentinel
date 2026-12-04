"""R17.16 active validation primitives.

This milestone performs bounded, non-mutating HTTP observation against one exact
registered project asset. It deliberately does not turn version matches or
missing headers into confirmed exploitation claims.
"""
from __future__ import annotations
from urllib.parse import urlsplit, urlunsplit
import hashlib, json

MAX_BODY_CHARS = 12000
# Fixed, read-only discovery locations. No user-controlled path lists are accepted.
SAFE_DISCOVERY_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
)
CORS_PROBE_ORIGIN = "https://sentinel.invalid"


def url_for_probe(base_url: str, path: str) -> str:
    """Build a fixed-path URL while preserving the authorized origin only."""
    if path not in SAFE_DISCOVERY_PATHS and path != "/":
        raise ValueError("Probe path is not in the fixed read-only discovery list.")
    parsed = urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("A validated HTTP(S) base URL is required.")
    return urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def evaluate_cors_observation(response: dict, probe_origin: str = CORS_PROBE_ORIGIN) -> list[dict]:
    """Detect suspicious CORS reflection without claiming browser exploitability."""
    headers = {str(k).lower(): str(v).strip() for k, v in (response.get("response_headers") or {}).items()}
    allow_origin = headers.get("access-control-allow-origin", "")
    allow_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    out = []
    if allow_origin == probe_origin:
        out.append({
            "check_id": "cors_origin_reflection",
            "status": "suspected",
            "severity": "medium" if allow_credentials else "low",
            "title": "CORS response reflected the controlled test Origin",
            "detail": "The response allowed the sentinel.invalid test origin" + (" and enabled credentials" if allow_credentials else " without credential permission"),
            "verified_vulnerability": False,
        })
    elif allow_origin == "*" and allow_credentials:
        out.append({
            "check_id": "cors_wildcard_credentials",
            "status": "observed",
            "severity": "info",
            "title": "CORS returned wildcard origin and credential permission",
            "detail": "Browsers do not permit credentialed reads with Access-Control-Allow-Origin: *; review actual browser behavior and related responses.",
            "verified_vulnerability": False,
        })
    return out


def evaluate_discovery_probe(path: str, response: dict) -> dict:
    if path not in SAFE_DISCOVERY_PATHS:
        raise ValueError("Unknown discovery path.")
    status = response.get("status_code")
    headers = {str(k).lower(): str(v) for k, v in (response.get("response_headers") or {}).items()}
    if isinstance(status, int) and 200 <= status < 300:
        classification = "public_resource_found"
    elif status in (401, 403):
        classification = "resource_requires_access"
    elif status == 404:
        classification = "not_found"
    elif status in (301, 302, 303, 307, 308):
        classification = "redirect_not_followed"
    else:
        classification = "http_response_observed"
    return {"path": path, "status_code": status, "classification": classification,
            "content_type": headers.get("content-type", "")[:160],
            "verified_vulnerability": False}


def base_url_for_asset(identifier: str, scheme: str = "https") -> str:
    if not isinstance(identifier, str) or not identifier.strip() or len(identifier) > 2048:
        raise ValueError("A single registered web asset is required.")
    raw = identifier.strip()
    if "://" in raw:
        parsed = urlsplit(raw)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Only HTTP(S) web assets are supported.")
        if parsed.username or parsed.password:
            raise ValueError("Credentials in target URLs are not accepted.")
        return f"{parsed.scheme}://{parsed.netloc}/"
    if scheme not in ("http", "https"):
        raise ValueError("Unsupported URL scheme.")
    if any(c in raw for c in ("/", "?", "#", "@")):
        raise ValueError("A hostname, not a path or URL fragment, is required.")
    return f"{scheme}://{raw}/"


def evaluate_http_observation(response: dict) -> dict:
    """Classify observable HTTP configuration signals, never exploitability."""
    if not isinstance(response, dict) or not isinstance(response.get("response_headers"), dict):
        raise ValueError("Malformed HTTP observation.")
    headers = {str(k).lower(): str(v) for k, v in response["response_headers"].items()}
    status = response.get("status_code")
    observations = []
    checks = [
        ("strict-transport-security", "missing_hsts", "Strict-Transport-Security was not observed"),
        ("content-security-policy", "missing_csp", "Content-Security-Policy was not observed"),
        ("x-content-type-options", "missing_nosniff", "X-Content-Type-Options was not observed"),
        ("referrer-policy", "missing_referrer_policy", "Referrer-Policy was not observed"),
    ]
    for header, check_id, title in checks:
        if header not in headers:
            observations.append({"check_id": check_id, "status": "suspected", "severity": "low", "title": title,
                                 "verified_vulnerability": False})
    server = headers.get("server")
    if server:
        observations.append({"check_id": "server_banner", "status": "observed", "severity": "info",
                              "title": "Server response banner disclosed", "detail": server[:300],
                              "verified_vulnerability": False})
    powered = headers.get("x-powered-by")
    if powered:
        observations.append({"check_id": "technology_banner", "status": "observed", "severity": "info",
                              "title": "Technology response banner disclosed", "detail": powered[:300],
                              "verified_vulnerability": False})
    body = response.get("response_body") or ""
    return {
        "http_status": status,
        "duration_ms": response.get("duration_ms"),
        "observations": observations,
        "observation_count": len(observations),
        "response_excerpt": str(body)[:MAX_BODY_CHARS],
        "response_truncated": bool(response.get("response_truncated")),
        "assessment": "active_http_observation",
        "verification": "No exploit payload was sent. Missing headers and banners are observations, not proof of compromise.",
        "confirmed_exploits": 0,
        "cors_observations": [],
        "discovery_resources": [],
    }


def disclosure_summary(asset: str, result: dict) -> dict:
    return {
        "title": f"Active web/API discovery — {asset[:200]}",
        "asset": asset[:500],
        "status": "completed",
        "confirmed_vulnerabilities": 0,
        "suspected_observations": result.get("observation_count", 0) + len(result.get("cors_observations", [])),
        "public_resources_observed": len(result.get("discovery_resources", [])),
        "limitations": ["A fixed set of read-only GET/OPTIONS probes was performed.",
                        "No authentication bypass, injection, exploit chain or data access was attempted.",
                        "Public resource discovery and CORS signals are not proof of compromise.",
                        "Results require contextual review before disclosure."],
        "evidence": result,
    }


def acceptance_digest(project_id: int, authorization_sha256: str, scope_json: str, asset_ids: list[int], scheme: str = "https", exclusions=None) -> str:
    scope_value = json.loads(scope_json) if isinstance(scope_json, str) else scope_json
    if not isinstance(scope_value, (list, dict)):
        raise ValueError("Project scope must be a JSON list or object.")
    if scheme not in ("http", "https"):
        raise ValueError("Unsupported acceptance protocol.")
    exclusions_value = json.loads(exclusions) if isinstance(exclusions, str) else (exclusions or [])
    if not isinstance(exclusions_value, (list, dict)):
        raise ValueError("Project exclusions must be a JSON list or object.")
    payload = {"project_id": int(project_id), "authorization_sha256": str(authorization_sha256),
               "scope": scope_value, "exclusions": exclusions_value,
               "asset_ids": sorted(int(x) for x in asset_ids), "scheme": scheme,
               "test_profile": "r17.active_web_baseline:v2"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_disclosure_report(project_id: int, jobs: list[dict]) -> dict:
    """Build a report only from completed, structured execution results."""
    terminal = {"completed", "failed", "timed_out", "permission_denied", "cancelled"}
    if any(job.get("status") not in terminal for job in jobs):
        raise ValueError("Assessment jobs are still running or awaiting review.")
    completed = [job for job in jobs if job.get("status") == "completed"]
    observations = []
    targets = []
    for job in completed:
        result = job.get("result") or {}
        data = result.get("data") if isinstance(result, dict) else None
        if not isinstance(data, dict) or data.get("job_type") == "invalid":
            continue
        target = str(data.get("target") or "")[:500]
        if target:
            targets.append(target)
        active_result = data.get("result") or {}
        if isinstance(active_result, dict):
            for item in (active_result.get("observations", []) + active_result.get("cors_observations", [])):
                observations.append({"job_id": job.get("id"), "asset_id": job.get("asset_id"),
                                     "target": target, **item})
            for item in active_result.get("discovery_resources", []):
                observations.append({"job_id": job.get("id"), "asset_id": job.get("asset_id"),
                                     "target": target, "check_id": "public_resource_discovery", **item})
    return {
        "report_type": "responsible_disclosure_active_web_api_discovery",
        "project_id": int(project_id),
        "status": "ready_for_independent_review",
        "targets_tested": sorted(set(targets)),
        "jobs_total": len(jobs),
        "jobs_completed": len(completed),
        "jobs_not_completed": len(jobs) - len(completed),
        "observations": observations,
        "confirmed_exploits": 0,
        "conclusion": "This assessment performed bounded read-only HTTP/OPTIONS observations and fixed-path public resource discovery only. It did not attempt or establish system compromise.",
        "limitations": ["A fixed set of read-only GET/OPTIONS probes was used per registered web asset.",
                        "No exploit payloads, authentication attempts, mutation or data extraction.",
                        "Public documentation and CORS signals are observations, not proof of unauthorized access.",
                        "Observations are not automatically promoted to confirmed vulnerabilities."],
        "requires_human_review_before_disclosure": True,
    }
