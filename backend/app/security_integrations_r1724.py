"""R17.24 bounded security integrations and isolated-lab validators.

Provider policy results are interpreted only from provider-supplied read-only
simulation/evaluation documents. Database access is callback-injected and
metadata-only. OCI attestations are verified against explicit trust anchors.
Active HTTP probes are restricted to loopback lab services and safe GET/HEAD.
"""
from __future__ import annotations
import asyncio, hashlib, ipaddress, json, re, urllib.request, urllib.error
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
_PG_SCHEMAS = {"public", "information_schema"}
_DB_SQL = {
    "database": "SELECT current_database()",
    "schemas": "SELECT schema_name FROM information_schema.schemata WHERE schema_name NOT IN ('pg_catalog') ORDER BY schema_name LIMIT 100",
    "tables": "SELECT table_schema, table_name FROM information_schema.tables WHERE table_type='BASE TABLE' AND table_schema NOT IN ('pg_catalog') ORDER BY table_schema, table_name LIMIT 250",
}


def _stamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def evaluate_aws_simulation(document: Any, *, expected_account: str, expected_principal_arn: str,
                            expected_resource_arn: str, requested_actions: list[str]) -> dict:
    """Validate exact AWS IAM SimulatePrincipalPolicy output; no wildcard scope."""
    if not re.fullmatch(r"\d{12}", str(expected_account)):
        raise ValueError("AWS account must be the exact 12-digit approved account")
    if not expected_principal_arn.startswith(f"arn:aws:iam::{expected_account}:"):
        raise PermissionError("Principal ARN is outside the approved AWS account")
    if not expected_resource_arn.startswith(f"arn:aws:") or "*" in expected_resource_arn:
        raise ValueError("A concrete AWS resource ARN is required")
    if not requested_actions or len(requested_actions) > 100 or any(not re.fullmatch(r"[A-Za-z0-9]+:[A-Za-z0-9*]+", x) or "*" in x for x in requested_actions):
        raise ValueError("Use 1-100 explicit AWS action names; wildcards are forbidden")
    if not isinstance(document, dict) or not isinstance(document.get("EvaluationResults"), list):
        raise ValueError("AWS simulation response is malformed")
    results = document["EvaluationResults"]
    indexed = {}
    for item in results:
        if not isinstance(item, dict):
            continue
        if item.get("EvalDecision") not in {"allowed", "explicitDeny", "implicitDeny"}:
            continue
        if item.get("EvalResourceName") != expected_resource_arn:
            continue
        action = item.get("EvalActionName")
        if action in requested_actions:
            indexed[action] = item.get("EvalDecision")
    if set(indexed) != set(requested_actions):
        raise ValueError("Simulation did not return every exact requested action/resource pair")
    return {"provider":"aws", "status":"evaluated", "account_id":expected_account,
            "principal_arn":expected_principal_arn, "resource_arn":expected_resource_arn,
            "decisions":indexed, "allowed_actions":[a for a,d in indexed.items() if d == "allowed"],
            "access_mode":"provider_simulation_read_only", "evaluated_at":_stamp(),
            "limitations":["IAM simulation is not proof that a real request succeeds; resource policies, boundaries, SCPs and runtime conditions may differ."]}


def evaluate_azure_role_snapshot(*, tenant_id: str, expected_tenant_id: str, subscription_id: str,
                                 expected_subscription_id: str, principal_id: str, assignments: list[dict],
                                 role_definitions: dict[str, dict], requested_actions: list[str]) -> dict:
    """Conservative Azure role assignment analysis; conditional/deny semantics stay indeterminate."""
    if tenant_id.casefold() != expected_tenant_id.casefold() or subscription_id.casefold() != expected_subscription_id.casefold():
        raise PermissionError("Azure tenant/subscription does not match exact approved context")
    if not principal_id or not requested_actions or len(requested_actions) > 100:
        raise ValueError("Exact principal and bounded requested action set are required")
    matched, uncertain, allowed = [], [], set()
    for a in assignments[:2000]:
        if not isinstance(a, dict) or str(a.get("principalId", "")).casefold() != principal_id.casefold():
            continue
        role_id = str(a.get("roleDefinitionId") or "").rstrip("/").split("/")[-1]
        definition = role_definitions.get(role_id)
        scope = str(a.get("scope") or "")
        if not scope.startswith(f"/subscriptions/{subscription_id}"):
            continue
        if a.get("condition") or a.get("conditionVersion"):
            uncertain.append({"role_definition_id":role_id,"scope":scope,"reason":"conditional_assignment"}); continue
        if not isinstance(definition, dict):
            uncertain.append({"role_definition_id":role_id,"scope":scope,"reason":"role_definition_missing"}); continue
        matched.append({"role_definition_id":role_id,"scope":scope})
        for permission in definition.get("permissions", [])[:100]:
            if not isinstance(permission, dict): continue
            actions = [x for x in permission.get("actions", []) if isinstance(x, str)]
            not_actions = [x for x in permission.get("notActions", []) if isinstance(x, str)]
            for action in requested_actions:
                if any(_azure_pattern(p, action) for p in actions) and not any(_azure_pattern(p, action) for p in not_actions):
                    allowed.add(action)
    return {"provider":"azure", "status":"partial_or_indeterminate" if uncertain else "role_snapshot_evaluated",
            "tenant_id":tenant_id,"subscription_id":subscription_id,"principal_id":principal_id,
            "candidate_allowed_actions":sorted(allowed),"assignments":matched,"uncertain_assignments":uncertain,
            "access_mode":"read_only_snapshot_analysis","evaluated_at":_stamp(),
            "limitations":["This is a conservative role snapshot, not Azure's complete effective authorization engine; deny assignments, PIM activation, inheritance and resource-specific conditions may change effective access."]}


def _azure_pattern(pattern: str, action: str) -> bool:
    p = pattern.casefold(); a = action.casefold()
    if p == "*": return True
    if p.endswith("/*"): return a.startswith(p[:-1])
    return p == a


def evaluate_gcp_iam_snapshot(*, project_id: str, expected_project_id: str, principal: str,
                              policy: dict, role_permissions: dict[str, list[str]], requested_permissions: list[str]) -> dict:
    if project_id != expected_project_id:
        raise PermissionError("GCP project does not match exact approved project")
    if not principal or not requested_permissions or len(requested_permissions) > 100:
        raise ValueError("Exact GCP principal and bounded permission set are required")
    grants, uncertain, candidate = [], [], set()
    for binding in (policy.get("bindings", []) if isinstance(policy, dict) else [])[:2000]:
        if not isinstance(binding, dict) or principal not in binding.get("members", []): continue
        role = str(binding.get("role") or "")
        if binding.get("condition"):
            uncertain.append({"role":role,"reason":"conditional_binding"}); continue
        perms = role_permissions.get(role)
        if perms is None:
            uncertain.append({"role":role,"reason":"role_permissions_missing"}); continue
        grants.append(role)
        candidate.update(set(requested_permissions).intersection(perms))
    return {"provider":"gcp","status":"partial_or_indeterminate" if uncertain else "policy_snapshot_evaluated",
            "project_id":project_id,"principal":principal,"roles":grants,
            "candidate_allowed_permissions":sorted(candidate),"uncertain_bindings":uncertain,
            "access_mode":"read_only_snapshot_analysis","evaluated_at":_stamp(),
            "limitations":["Custom role definitions, deny policies, conditions, inherited organization/folder policies and service-specific checks must be included for authoritative effective access."]}


async def collect_postgres_metadata(connection_factory: Callable[..., Awaitable[Any]], *,
                                    expected_database: str, ssl_required: bool = True) -> dict:
    """Run fixed metadata-only SQL via injected asyncpg-like factory, never raw user SQL."""
    if not expected_database or len(expected_database) > 128:
        raise ValueError("Exact expected database name is required")
    conn = await connection_factory()
    try:
        tx = conn.transaction(readonly=True)
        await tx.start()
        try:
            ssl = await conn.fetchval("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
            dbname = await conn.fetchval(_DB_SQL["database"])
            if dbname != expected_database:
                raise PermissionError("Connected database does not match exact approved database")
            if ssl_required and ssl is not True:
                raise PermissionError("TLS is required for this database connector")
            schemas = await conn.fetch(_DB_SQL["schemas"])
            tables = await conn.fetch(_DB_SQL["tables"])
            await tx.commit()
        except Exception:
            await tx.rollback(); raise
        safe_tables = [{"schema":str(x.get("table_schema", ""))[:128],"table":str(x.get("table_name", ""))[:128]} for x in tables[:250] if isinstance(x, dict)]
        return {"provider":"postgresql","status":"metadata_collected","database":dbname,"tls":bool(ssl),
                "schemas":[str(x.get("schema_name", ""))[:128] for x in schemas[:100] if isinstance(x, dict)],
                "tables":safe_tables,"rows_read":0,"data_exported":False,"writes_performed":False,
                "queries_executed":list(_DB_SQL.values()),"collected_at":_stamp()}
    finally:
        close = getattr(conn, "close", None)
        if close:
            result = close()
            if hasattr(result, "__await__"): await result


def validate_oci_manifest(reference: str, manifest: bytes, *, expected_registry: str,
                          expected_repository: str, expected_digest: str) -> dict:
    """Verify immutable OCI manifest reference and content-addressed digest."""
    if not _SHA256.fullmatch(expected_digest): raise ValueError("Expected immutable sha256 digest is required")
    if len(manifest) > 4 * 1024 * 1024: raise ValueError("OCI manifest exceeds 4 MiB limit")
    prefix = f"{expected_registry}/{expected_repository}@"
    if not reference.startswith(prefix) or not reference.endswith(expected_digest):
        raise PermissionError("OCI reference must exactly match approved registry, repository and digest")
    actual = "sha256:" + hashlib.sha256(manifest).hexdigest()
    if actual != expected_digest: raise PermissionError("OCI manifest content digest does not match immutable reference")
    try: parsed = json.loads(manifest)
    except Exception as exc: raise ValueError("OCI manifest is not valid JSON") from exc
    if not isinstance(parsed, dict) or parsed.get("schemaVersion") != 2:
        raise ValueError("Unsupported OCI manifest schema")
    return {"status":"manifest_digest_verified","reference":reference,"digest":actual,
            "media_type":str(parsed.get("mediaType") or "")[:160],
            "layer_count":len(parsed.get("layers", [])) if isinstance(parsed.get("layers"), list) else 0,
            "image_executed":False,"layers_downloaded":False,"verified_at":_stamp()}


def verify_oci_attestation(payload: dict, signature_b64: str, public_key_b64: str, *, expected_digest: str,
                           expected_repository: str) -> dict:
    if payload.get("subject_digest") != expected_digest or payload.get("repository") != expected_repository:
        raise PermissionError("OCI attestation subject does not match exact approved image digest/repository")
    from .trusted_artifacts_r1721 import verify_ed25519
    result = verify_ed25519(payload, signature_b64, public_key_b64)
    return {"status":"signed_attestation_verified","payload_sha256":result["payload_sha256"],
            "subject_digest":expected_digest,"repository":expected_repository,"algorithm":"Ed25519"}


def _loopback_host(host: str) -> bool:
    try: return ipaddress.ip_address(host).is_loopback
    except ValueError: return host.casefold() == "localhost"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None


def _loopback_request(url: str, method: str, origin: str | None, max_bytes: int) -> dict:
    from urllib.parse import urlsplit
    p = urlsplit(url)
    if p.scheme not in {"http", "https"} or not p.hostname or not _loopback_host(p.hostname):
        raise PermissionError("Active R17.24 HTTP validators are restricted to loopback lab services")
    if p.username or p.password or p.port is None or not 1024 <= p.port <= 65535:
        raise ValueError("Loopback lab URL must use an explicit unprivileged port and no embedded credentials")
    if method not in {"GET", "HEAD"}: raise ValueError("Only GET and HEAD probes are supported")
    headers = {"User-Agent":"SENTINEL-R17.24-LabValidator/1.0", "Accept":"*/*"}
    if origin: headers["Origin"] = origin
    req = urllib.request.Request(url, headers=headers, method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=3) as response:
            body = response.read(max_bytes + 1)
            if len(body) > max_bytes: raise ValueError("Lab response exceeds configured byte cap")
            return {"status_code":response.status,"headers":{k.casefold():v[:512] for k,v in response.headers.items()},"body_bytes":len(body)}
    except urllib.error.HTTPError as exc:
        return {"status_code":exc.code,"headers":{k.casefold():v[:512] for k,v in exc.headers.items()},"body_bytes":0}


async def validate_loopback_web(*, url: str, asset_id: int, environment: str,
                                test_origin: str = "https://sentinel.invalid") -> dict:
    if not isinstance(asset_id, int) or asset_id <= 0 or environment != "isolated_lab":
        raise PermissionError("Active validators require an exact asset and explicit isolated_lab environment")
    baseline = await asyncio.to_thread(_loopback_request, url, "GET", None, 65536)
    cors = await asyncio.to_thread(_loopback_request, url, "GET", test_origin, 65536)
    h = baseline["headers"]; ch = cors["headers"]
    findings = []
    if url.startswith("https://") and "strict-transport-security" not in h: findings.append("missing_hsts")
    if "x-content-type-options" not in h: findings.append("missing_nosniff")
    acao = ch.get("access-control-allow-origin", "")
    if acao == "*" or acao == test_origin:
        findings.append("cors_origin_permitted_for_synthetic_origin")
    return {"status":"lab_probe_completed","asset_id":asset_id,"environment":environment,
            "target":"loopback_only","http_status":baseline["status_code"],"cors_status":cors["status_code"],
            "candidate_signals":findings,"cookies_sent":False,"authorization_headers_sent":False,
            "payloads_sent":False,"response_body_retained":False,"data_extracted":False,
            "limitations":["Loopback-only safe GET checks do not prove exploitability or test authenticated authorization boundaries."]}
