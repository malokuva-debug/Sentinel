"""R17.25 expanded provider snapshot analysis and isolated-lab controls.

No provider SDK or credentials are required by the policy evaluators. Live
connectors use injected secret resolvers/factories and never persist secrets.
Registry retrieval is HTTPS-only, exact-host/repository/digest allowlisted,
redirect-blocked and metadata-only. Lab authorization checks are loopback-only
and use two synthetic principals plus canary identifiers.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import quote, urlsplit

from .security_integrations_r1724 import validate_oci_manifest, _NoRedirect, _loopback_host

_UUID = re.compile(r"^[0-9a-fA-F-]{36}$")
_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
_CANARY = re.compile(r"^canary-[a-f0-9]{16,64}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _scope_contains(parent: str, child: str) -> bool:
    p = parent.rstrip("/").casefold()
    c = child.rstrip("/").casefold()
    return c == p or c.startswith(p + "/")


def _azure_match(pattern: str, action: str) -> bool:
    p, a = pattern.casefold(), action.casefold()
    return p == "*" or p == a or (p.endswith("/*") and a.startswith(p[:-1]))


def evaluate_azure_effective_snapshot(*, tenant_id: str, expected_tenant_id: str,
        subscription_id: str, expected_subscription_id: str, principal_id: str,
        target_scope: str, assignments: list[dict], role_definitions: dict[str, dict],
        deny_assignments: list[dict], requested_actions: list[str],
        pim_eligible_role_ids: set[str] | None = None,
        ancestor_scopes: list[str] | None = None) -> dict:
    """Evaluate a bounded Azure RBAC snapshot with inheritance and deny precedence.

    Conditions, PIM eligibility without active assignment, unsupported scope
    forms and malformed policy data are reported as indeterminate, never
    silently treated as an allow.
    """
    if tenant_id.casefold() != expected_tenant_id.casefold() or subscription_id.casefold() != expected_subscription_id.casefold():
        raise PermissionError("Azure tenant/subscription does not match approved context")
    if not _UUID.fullmatch(tenant_id) or not _UUID.fullmatch(subscription_id) or not principal_id:
        raise ValueError("Valid exact tenant, subscription and principal identifiers are required")
    root = f"/subscriptions/{subscription_id}"
    if not _scope_contains(root, target_scope) or ".." in target_scope.split("/"):
        raise PermissionError("Azure target scope is outside the approved subscription")
    if not requested_actions or len(requested_actions) > 100 or any(not isinstance(x, str) or not re.fullmatch(r"[A-Za-z0-9.]+/[A-Za-z0-9*/]+", x) for x in requested_actions):
        raise ValueError("Provide 1-100 explicit Azure operation names")
    eligible = pim_eligible_role_ids or set()
    # Provider-collected ancestor scopes may include management groups. They are
    # explicit evidence, not guessed from a display name or arbitrary URL.
    ancestors = {root.casefold(), target_scope.rstrip("/").casefold()}
    ancestors.update(str(x).rstrip("/").casefold() for x in (ancestor_scopes or []) if isinstance(x, str) and x.startswith("/"))
    def applies(scope: str) -> bool:
        folded = scope.rstrip("/").casefold()
        return folded in ancestors or _scope_contains(scope, target_scope)
    allows: set[str] = set(); denies: set[str] = set(); uncertain: list[dict] = []; matched = []
    for assignment in assignments[:5000]:
        if not isinstance(assignment, dict) or str(assignment.get("principalId", "")).casefold() != principal_id.casefold():
            continue
        scope = str(assignment.get("scope") or "")
        if not scope.startswith("/") or not applies(scope):
            continue
        role_id = str(assignment.get("roleDefinitionId") or "").rstrip("/").split("/")[-1]
        if role_id in eligible or assignment.get("pimStatus") in {"eligible", "inactive"}:
            uncertain.append({"role_id": role_id, "reason": "pim_not_confirmed_active"}); continue
        if assignment.get("condition") or assignment.get("conditionVersion"):
            uncertain.append({"role_id": role_id, "reason": "conditional_assignment"}); continue
        role = role_definitions.get(role_id)
        if not isinstance(role, dict):
            uncertain.append({"role_id": role_id, "reason": "role_definition_missing"}); continue
        matched.append({"role_id": role_id, "scope": scope})
        for perm in role.get("permissions", [])[:100]:
            if not isinstance(perm, dict): continue
            allow_patterns = [p for field in ("actions", "dataActions") for p in perm.get(field, []) if isinstance(p, str)]
            exclude_patterns = [p for field in ("notActions", "notDataActions") for p in perm.get(field, []) if isinstance(p, str)]
            for action in requested_actions:
                if any(_azure_match(p, action) for p in allow_patterns) and not any(_azure_match(p, action) for p in exclude_patterns):
                    allows.add(action)
    for deny in deny_assignments[:2000]:
        if not isinstance(deny, dict): continue
        principals = deny.get("principals", [])
        excluded = deny.get("excludePrincipals", [])
        if principal_id in excluded or (principal_id not in principals and "*" not in principals): continue
        scope = str(deny.get("scope") or "")
        if not scope.startswith("/") or not applies(scope): continue
        if deny.get("condition"):
            uncertain.append({"deny_id": str(deny.get("id", ""))[:128], "reason": "conditional_deny_assignment"}); continue
        for perm in deny.get("permissions", [])[:100]:
            if not isinstance(perm, dict): continue
            deny_patterns = [p for field in ("actions", "dataActions") for p in perm.get(field, []) if isinstance(p, str)]
            except_patterns = [p for field in ("notActions", "notDataActions") for p in perm.get(field, []) if isinstance(p, str)]
            for action in requested_actions:
                if any(_azure_match(p, action) for p in deny_patterns) and not any(_azure_match(p, action) for p in except_patterns):
                    denies.add(action)
    candidate = sorted(allows - denies)
    status = "indeterminate" if uncertain else "snapshot_evaluated"
    return {"provider":"azure", "status":status, "tenant_id":tenant_id,
        "subscription_id":subscription_id, "principal_id":principal_id,
        "target_scope":target_scope, "candidate_allowed_actions":candidate,
        "explicitly_denied_actions":sorted(denies), "matched_assignments":matched,
        "uncertainties":uncertain, "access_mode":"read_only_snapshot_analysis",
        "evaluated_at":_now(), "limitations":[
            "Snapshot analysis is not an authoritative Azure authorization decision.",
            "Management-group inheritance, resource-provider-specific semantics, PIM state freshness and all condition expressions must be represented accurately."]}


def evaluate_gcp_hierarchy_snapshot(*, project_id: str, expected_project_id: str,
        principal: str, policy_chain: list[dict], role_permissions: dict[str, list[str]],
        requested_permissions: list[str], deny_policies: list[dict] | None = None,
        group_memberships: set[str] | None = None) -> dict:
    """Evaluate supplied org/folder/project policy chain; deny wins, conditions uncertain."""
    if project_id != expected_project_id or not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project_id):
        raise PermissionError("GCP project does not match exact approved project")
    if not principal or not requested_permissions or len(requested_permissions) > 100:
        raise ValueError("Exact principal and 1-100 requested permissions are required")
    members = set(group_memberships or set()) | {principal}
    grants: set[str] = set(); denied: set[str] = set(); uncertain: list[dict] = []; roles = []
    for policy in policy_chain[:100]:
        if not isinstance(policy, dict):
            uncertain.append({"source":"unknown", "reason":"malformed_policy"}); continue
        source = str(policy.get("resource") or "")[:256]
        for binding in policy.get("bindings", [])[:2000]:
            if not isinstance(binding, dict): continue
            if not members.intersection(x for x in binding.get("members", []) if isinstance(x, str)): continue
            role = str(binding.get("role") or "")
            if binding.get("condition"):
                uncertain.append({"resource":source,"role":role,"reason":"conditional_binding"}); continue
            perms = role_permissions.get(role)
            if perms is None:
                uncertain.append({"resource":source,"role":role,"reason":"role_permissions_missing"}); continue
            roles.append({"resource":source,"role":role})
            grants.update(set(requested_permissions).intersection(perms))
    for policy in (deny_policies or [])[:1000]:
        if not isinstance(policy, dict): continue
        denied_principals = set(x for x in policy.get("deniedPrincipals", []) if isinstance(x, str))
        exception_principals = set(x for x in policy.get("exceptionPrincipals", []) if isinstance(x, str))
        if members.intersection(exception_principals): continue
        if not members.intersection(denied_principals) and "principalSet://goog/public:all" not in denied_principals: continue
        if policy.get("condition") or policy.get("denialCondition"):
            uncertain.append({"policy":str(policy.get("name", ""))[:128],"reason":"conditional_deny_policy"}); continue
        denied_patterns = [x for x in policy.get("deniedPermissions", []) if isinstance(x, str)]
        exception_patterns = [x for x in policy.get("exceptionPermissions", []) if isinstance(x, str)]
        for permission in requested_permissions:
            matches_deny = any(_gcp_permission_match(pattern, permission) for pattern in denied_patterns)
            matches_exception = any(_gcp_permission_match(pattern, permission) for pattern in exception_patterns)
            if matches_deny and not matches_exception: denied.add(permission)
    return {"provider":"gcp", "status":"indeterminate" if uncertain else "hierarchy_snapshot_evaluated",
        "project_id":project_id,"principal":principal,"roles":roles,
        "candidate_allowed_permissions":sorted(grants-denied),
        "explicitly_denied_permissions":sorted(denied),"uncertainties":uncertain,
        "access_mode":"read_only_snapshot_analysis","evaluated_at":_now(),
        "limitations":["All organization/folder/project policies, group memberships, custom role versions, deny policies and condition context must be complete and current.","This is not a provider-issued effective-access decision."]}


def _gcp_permission_match(pattern: str, permission: str) -> bool:
    if pattern == "*": return True
    if pattern.endswith(".*"): return permission.startswith(pattern[:-1])
    return pattern == permission


async def collect_postgres_metadata_from_secret_ref(*, secret_ref: str,
        secret_resolver: Callable[[str], Awaitable[dict]], connection_factory: Callable[..., Awaitable[Any]],
        expected_host: str, expected_database: str) -> dict:
    """Resolve an opaque vault reference ephemerally; never return or persist credentials."""
    if not re.fullmatch(r"(?:vault|aws-secretsmanager|azure-keyvault|gcp-secretmanager)://[A-Za-z0-9._/-]{1,240}", secret_ref):
        raise ValueError("Use a supported opaque secret-manager reference, not inline credentials")
    secret = await secret_resolver(secret_ref)
    if not isinstance(secret, dict): raise ValueError("Secret resolver returned invalid material")
    try:
        if secret.get("host") != expected_host or secret.get("database") != expected_database:
            raise PermissionError("Resolved database endpoint does not match approved host/database")
        if not secret.get("username") or not secret.get("password"):
            raise ValueError("Secret reference must resolve a database username and password")
        if secret.get("sslmode") not in {"verify-full", "verify-ca", "require"}:
            raise PermissionError("Database TLS must be enabled by the secret reference")
        async def factory():
            return await connection_factory(host=secret["host"], database=secret["database"],
                user=secret["username"], password=secret["password"], sslmode=secret["sslmode"])
        result = await _collect_pg_with_host(factory, expected_database, expected_host)
        result["secret_source"] = "external_secret_manager_reference"
        result["secret_value_persisted"] = False
        return result
    finally:
        for key in ("password", "token", "client_secret", "private_key"):
            if key in secret: secret[key] = None


async def _collect_pg_with_host(factory, database: str, host: str) -> dict:
    from .security_integrations_r1724 import collect_postgres_metadata
    result = await collect_postgres_metadata(factory, expected_database=database, ssl_required=True)
    result["host_binding"] = host
    return result


async def collect_mysql_metadata(connection_factory: Callable[..., Awaitable[Any]], *,
        expected_database: str, expected_host: str) -> dict:
    """Fixed read-only MySQL metadata queries; connection must report TLS cipher."""
    if not expected_database or not expected_host: raise ValueError("Exact host and database are required")
    conn = await connection_factory()
    try:
        tx = conn.transaction()
        await conn.execute("SET TRANSACTION READ ONLY")
        await tx.start()
        try:
            db = await conn.fetchval("SELECT DATABASE()")
            host = await conn.fetchval("SELECT @@hostname")
            cipher = await conn.fetchval("SELECT VARIABLE_VALUE FROM performance_schema.session_status WHERE VARIABLE_NAME='Ssl_cipher'")
            if db != expected_database or host != expected_host:
                raise PermissionError("MySQL connection does not match exact approved host/database")
            if not cipher or (isinstance(cipher, str) and not cipher.strip()):
                raise PermissionError("MySQL TLS is required")
            schemas = await conn.fetch("SELECT schema_name FROM information_schema.schemata ORDER BY schema_name LIMIT 100")
            tables = await conn.fetch("SELECT table_schema, table_name FROM information_schema.tables WHERE table_type='BASE TABLE' ORDER BY table_schema, table_name LIMIT 250")
            await tx.commit()
        except Exception:
            await tx.rollback(); raise
        return {"provider":"mysql","status":"metadata_collected","host":host,"database":db,
            "tls":True,"schemas":[str(x.get("schema_name", ""))[:128] for x in schemas[:100] if isinstance(x,dict)],
            "tables":[{"schema":str(x.get("table_schema",""))[:128],"table":str(x.get("table_name",""))[:128]} for x in tables[:250] if isinstance(x,dict)],
            "rows_read":0,"data_exported":False,"writes_performed":False,"collected_at":_now()}
    finally:
        close = getattr(conn,"close",None)
        if close:
            value=close()
            if hasattr(value,"__await__"): await value


class _NoRedirectOCI(_NoRedirect):
    pass


def _fetch_oci_manifest_sync(*, registry: str, repository: str, digest: str,
        allowed_registries: set[str], bearer_token: str | None, timeout: float, max_bytes: int) -> bytes:
    if registry not in allowed_registries or not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?", registry):
        raise PermissionError("OCI registry is not in the explicit hostname allowlist")
    if not _SHA256.fullmatch(digest) or not re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*", repository):
        raise ValueError("Exact OCI repository and immutable SHA-256 digest are required")
    if bearer_token is not None and ("\r" in bearer_token or "\n" in bearer_token or len(bearer_token)>8192):
        raise ValueError("Invalid ephemeral registry bearer token")
    url=f"https://{registry}/v2/{quote(repository,safe='/')}/manifests/{digest}"
    headers={"Accept":"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"}
    if bearer_token: headers["Authorization"]="Bearer "+bearer_token
    req=urllib.request.Request(url,headers=headers,method="GET")
    opener=urllib.request.build_opener(_NoRedirectOCI)
    with opener.open(req,timeout=timeout) as response:
        body=response.read(max_bytes+1)
        if len(body)>max_bytes: raise ValueError("OCI manifest exceeds configured size cap")
        return body


async def fetch_allowlisted_oci_manifest(*, registry: str, repository: str, digest: str,
        allowed_registries: set[str], expected_reference: str,
        token_resolver: Callable[[], Awaitable[str]] | None = None) -> dict:
    """Fetch only an exact allowlisted OCI manifest; never pulls layers or executes images."""
    expected=f"{registry}/{repository}@{digest}"
    if expected_reference != expected: raise PermissionError("OCI reference does not match exact approved immutable reference")
    token=await token_resolver() if token_resolver else None
    try:
        body=await asyncio.to_thread(_fetch_oci_manifest_sync,registry=registry,repository=repository,
            digest=digest,allowed_registries=allowed_registries,bearer_token=token,timeout=5.0,max_bytes=4*1024*1024)
        result=validate_oci_manifest(expected,body,expected_registry=registry,
            expected_repository=repository,expected_digest=digest)
        result.update({"retrieval":"live_https_manifest_get","registry_allowlisted":True,
            "layers_downloaded":False,"token_persisted":False})
        return result
    finally:
        token=None


def evaluate_two_principal_canary_matrix(*, environment: str, principal_a: str, principal_b: str,
        canary_a: str, canary_b: str, observations: list[dict]) -> dict:
    """Evaluate synthetic two-user object isolation observations; no customer data."""
    if environment != "isolated_lab": raise PermissionError("Authorization matrix requires isolated_lab")
    if not principal_a or not principal_b or principal_a == principal_b or not _CANARY.fullmatch(canary_a) or not _CANARY.fullmatch(canary_b) or canary_a == canary_b:
        raise ValueError("Two distinct principals and distinct synthetic canary IDs are required")
    expected={(principal_a,canary_a):"allow",(principal_a,canary_b):"deny",
              (principal_b,canary_a):"deny",(principal_b,canary_b):"allow"}
    seen={}; invalid=[]
    for row in observations[:8]:
        if not isinstance(row,dict): continue
        key=(row.get("principal"),row.get("object_id")); decision=row.get("decision")
        if key not in expected or key in seen or decision not in {"allow","deny"}:
            invalid.append("unexpected_or_duplicate_observation"); continue
        if decision == "allow" and row.get("returned_canary_id") != key[1]:
            invalid.append("allowed_response_missing_exact_canary_binding")
        if decision == "deny" and row.get("returned_canary_id") is not None:
            invalid.append("denied_response_leaked_canary_identifier")
        seen[key]=decision
    missing=sorted(f"{p}:{o}" for (p,o) in expected if (p,o) not in seen)
    violations=[f"{p}:{o}" for (p,o),want in expected.items() if seen.get((p,o)) not in {None,want}]
    status="matrix_passed" if not missing and not violations and not invalid else "matrix_incomplete_or_failed"
    return {"status":status,"environment":environment,"principals_tested":2,
        "synthetic_objects_tested":2,"observations":len(seen),"missing_cases":missing,
        "authorization_violations":violations,"invalid_observations":invalid,"evidence_integrity_sha256":hashlib.sha256(
            json.dumps({"seen":sorted((p,o,d) for (p,o),d in seen.items()),"invalid":invalid},sort_keys=True,separators=(",",":")).encode()).hexdigest(),
        "customer_data_accessed":False,"credentials_retained":False,
        "limitations":["This evaluates supplied lab observations; it does not independently authenticate to an application or establish production authorization behavior."]}
