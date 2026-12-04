"""R17.26 deployment-bound secret rotation and pinned OCI egress.

All credentials are supplied by deployment callbacks and held only for one
operation. Registry requests pin the TCP destination to a validated DNS answer
while retaining TLS SNI/hostname verification for the registry name.
"""
from __future__ import annotations

import asyncio
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable
from urllib.parse import quote

from .security_integrations_r1725 import (
    _SHA256, _fetch_oci_manifest_sync, _collect_pg_with_host,
)

_SECRET_REF = re.compile(r"(?:vault|aws-secretsmanager|azure-keyvault|gcp-secretmanager)://[A-Za-z0-9._/-]{1,240}\Z")
_REGISTRY = re.compile(r"[A-Za-z0-9.-]+(?::[0-9]{1,5})?\Z")
_REPOSITORY = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*\Z")


def _clear_secret(secret: dict) -> None:
    for key in tuple(secret):
        if any(word in key.casefold() for word in ("password", "token", "secret", "private_key", "client_key")):
            secret[key] = None


async def collect_postgres_metadata_rotating(*, secret_ref: str,
        secret_resolver: Callable[[str], Awaitable[dict]],
        connection_factory: Callable[..., Awaitable[Any]],
        expected_host: str, expected_database: str) -> dict:
    """Resolve credentials per run and require PostgreSQL verify-full TLS."""
    if not _SECRET_REF.fullmatch(secret_ref):
        raise ValueError("An opaque supported secret-manager reference is required")
    secret = await secret_resolver(secret_ref)
    if not isinstance(secret, dict):
        raise ValueError("Secret resolver returned invalid material")
    try:
        if secret.get("host") != expected_host or secret.get("database") != expected_database:
            raise PermissionError("Resolved PostgreSQL endpoint differs from the approved host/database")
        if secret.get("sslmode") != "verify-full":
            raise PermissionError("PostgreSQL requires TLS certificate and hostname verification (verify-full)")
        if not secret.get("username") or not secret.get("password"):
            raise ValueError("Secret reference must resolve a username and password")
        async def factory():
            return await connection_factory(host=expected_host, database=expected_database,
                user=secret["username"], password=secret["password"], sslmode="verify-full",
                server_hostname=expected_host)
        result = await _collect_pg_with_host(factory, expected_database, expected_host)
        result.update({"secret_source":"external_secret_manager_reference",
            "secret_rotation":"resolved_per_operation", "tls_hostname_verification":True,
            "secret_value_persisted":False})
        return result
    finally:
        _clear_secret(secret)


async def collect_mysql_metadata_rotating(*, secret_ref: str,
        secret_resolver: Callable[[str], Awaitable[dict]],
        connection_factory: Callable[..., Awaitable[Any]],
        expected_host: str, expected_database: str) -> dict:
    """Create a per-operation MySQL connection with cert + hostname validation."""
    if not _SECRET_REF.fullmatch(secret_ref):
        raise ValueError("An opaque supported secret-manager reference is required")
    secret = await secret_resolver(secret_ref)
    if not isinstance(secret, dict):
        raise ValueError("Secret resolver returned invalid material")
    try:
        if secret.get("host") != expected_host or secret.get("database") != expected_database:
            raise PermissionError("Resolved MySQL endpoint differs from the approved host/database")
        if not secret.get("username") or not secret.get("password") or not secret.get("ssl_ca"):
            raise ValueError("MySQL secret must include credentials and a trusted CA reference")
        conn = await connection_factory(host=expected_host, database=expected_database,
            user=secret["username"], password=secret["password"], ssl=True,
            ssl_ca=secret["ssl_ca"], ssl_verify_cert=True, ssl_verify_identity=True)
        try:
            tx = conn.transaction()
            await conn.execute("SET TRANSACTION READ ONLY")
            await tx.start()
            try:
                database = await conn.fetchval("SELECT DATABASE()")
                host = await conn.fetchval("SELECT @@hostname")
                cipher = await conn.fetchval("SELECT VARIABLE_VALUE FROM performance_schema.session_status WHERE VARIABLE_NAME='Ssl_cipher'")
                if database != expected_database or host != expected_host:
                    raise PermissionError("MySQL server identity does not match the approved host/database")
                if not cipher or not str(cipher).strip():
                    raise PermissionError("MySQL TLS session is not active")
                schemas = await conn.fetch("SELECT schema_name FROM information_schema.schemata ORDER BY schema_name LIMIT 100")
                tables = await conn.fetch("SELECT table_schema, table_name FROM information_schema.tables WHERE table_type='BASE TABLE' ORDER BY table_schema, table_name LIMIT 250")
                await tx.commit()
            except Exception:
                await tx.rollback()
                raise
            return {"provider":"mysql", "status":"metadata_collected", "host":host,
                "database":database, "tls":True, "tls_hostname_verification":True,
                "secret_source":"external_secret_manager_reference",
                "secret_rotation":"resolved_per_operation", "schemas":[str(x.get("schema_name",""))[:128] for x in schemas[:100] if isinstance(x,dict)],
                "tables":[{"schema":str(x.get("table_schema",""))[:128],"table":str(x.get("table_name",""))[:128]} for x in tables[:250] if isinstance(x,dict)],
                "rows_read":0,"data_exported":False,"writes_performed":False,
                "secret_value_persisted":False,"collected_at":datetime.now(timezone.utc).isoformat()}
        finally:
            close = getattr(conn,"close",None)
            if close:
                value=close()
                if hasattr(value,"__await__"):
                    await value
    finally:
        _clear_secret(secret)


def resolve_registry_addresses(registry: str, allowed_cidrs: set[str],
        resolver: Callable[[str, int], list[str]] | None = None) -> list[str]:
    """Resolve once and reject every address outside deployment egress CIDRs."""
    if not _REGISTRY.fullmatch(registry):
        raise ValueError("Registry must be an exact hostname and optional port")
    if not allowed_cidrs:
        raise PermissionError("Explicit registry egress CIDRs are required")
    networks = [ipaddress.ip_network(x, strict=False) for x in allowed_cidrs]
    host, _, port_text = registry.partition(":")
    port = int(port_text) if port_text else 443
    if not 1 <= port <= 65535:
        raise ValueError("Invalid registry port")
    if resolver:
        values = resolver(host, port)
    else:
        values = sorted({x[4][0] for x in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    parsed = sorted({ipaddress.ip_address(x) for x in values}, key=lambda x: (x.version, int(x)))
    if not parsed:
        raise PermissionError("Registry DNS returned no addresses")
    if any(not any(ip.version == net.version and ip in net for net in networks) for ip in parsed):
        raise PermissionError("At least one registry DNS answer is outside the approved egress CIDRs")
    return [str(x) for x in parsed]


def _fetch_oci_manifest_pinned_sync(*, registry: str, pinned_ip: str,
        repository: str, digest: str, bearer_token: str | None,
        timeout: float = 5.0, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    """HTTPS GET with a pinned TCP IP and normal certificate/SNI hostname checks."""
    if not _REGISTRY.fullmatch(registry) or not _SHA256.fullmatch(digest) or not _REPOSITORY.fullmatch(repository):
        raise ValueError("Invalid exact OCI registry/repository/digest")
    ipaddress.ip_address(pinned_ip)
    host, _, port_text = registry.partition(":")
    port = int(port_text) if port_text else 443
    if bearer_token is not None and ("\r" in bearer_token or "\n" in bearer_token or len(bearer_token) > 8192):
        raise ValueError("Invalid ephemeral workload-identity token")
    context = ssl.create_default_context()
    class PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self):
            raw = socket.create_connection((pinned_ip, port), timeout=self.timeout)
            self.sock = context.wrap_socket(raw, server_hostname=host)
    conn = PinnedHTTPSConnection(host, port=port, timeout=timeout, context=context)
    path = f"/v2/{quote(repository,safe='/')}/manifests/{digest}"
    headers = {"Accept":"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
        "Host":registry, "Connection":"close"}
    if bearer_token:
        headers["Authorization"] = "Bearer " + bearer_token
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        if response.status != 200:
            raise PermissionError(f"OCI registry returned HTTP {response.status}")
        body = response.read(max_bytes + 1)
        if len(body) > max_bytes:
            raise ValueError("OCI manifest exceeds the configured size cap")
        return body
    finally:
        conn.close()


async def fetch_allowlisted_oci_manifest_pinned(*, registry: str, repository: str,
        digest: str, expected_reference: str, allowed_registries: set[str],
        allowed_egress_cidrs: set[str],
        token_resolver: Callable[[], Awaitable[dict]] | None = None,
        dns_resolver: Callable[[str, int], list[str]] | None = None,
        fetcher: Callable[..., bytes] | None = None) -> dict:
    """Fetch only an immutable manifest after registry + resolved-IP allowlisting."""
    expected = f"{registry}/{repository}@{digest}"
    if expected_reference != expected or registry not in allowed_registries:
        raise PermissionError("OCI reference or registry does not match exact approved allowlist")
    if not _SHA256.fullmatch(digest) or not _REPOSITORY.fullmatch(repository):
        raise ValueError("Exact repository and immutable SHA-256 digest are required")
    addresses = resolve_registry_addresses(registry, allowed_egress_cidrs, dns_resolver)
    # Reject mixed DNS responses; never select a convenient allowed address from a poisoned set.
    if len(addresses) != 1:
        raise PermissionError("Registry must resolve to exactly one approved pinned address")
    token = None
    material = None
    try:
        if token_resolver:
            material = await token_resolver()
            if not isinstance(material, dict):
                raise ValueError("Workload identity must return token metadata")
            token = material.get("access_token")
            expires = material.get("expires_at_epoch")
            if not isinstance(token, str) or not token or not isinstance(expires, (int,float)):
                raise ValueError("Workload identity token or expiry is missing")
            import time
            if expires <= time.time() + 30:
                raise PermissionError("Workload identity token is expired or too close to expiry")
        fetch = fetcher or _fetch_oci_manifest_pinned_sync
        body = await asyncio.to_thread(fetch, registry=registry, pinned_ip=addresses[0],
            repository=repository, digest=digest, bearer_token=token,
            timeout=5.0, max_bytes=4*1024*1024)
        if not isinstance(body, bytes) or len(body) > 4*1024*1024:
            raise ValueError("Registry manifest response is invalid or oversized")
        from .security_integrations_r1724 import validate_oci_manifest
        result = validate_oci_manifest(expected, body, expected_registry=registry,
            expected_repository=repository, expected_digest=digest)
        result.update({"retrieval":"https_pinned_ip", "registry_allowlisted":True,
            "egress_cidr_enforced":True, "dns_answers_pinned":addresses,
            "workload_identity":"short_lived_token" if token else "anonymous_allowlisted_registry",
            "token_persisted":False,"layers_downloaded":False,"image_executed":False})
        return result
    finally:
        token = None
        if isinstance(material, dict):
            material["access_token"] = None
