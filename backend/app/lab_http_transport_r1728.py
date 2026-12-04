"""R17.28 concrete bounded HTTPX transport for R17.27 isolated labs.

The authentication provider remains deployment-owned. A fresh client is created
per request so cookies/connections cannot persist between synthetic principals.
"""
from __future__ import annotations

import ipaddress
import json
import os
import ssl
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx


async def bounded_loopback_get(*, method: str, url: str, headers: dict[str, str],
        allow_redirects: bool, trust_env: bool, verify_tls: bool,
        cookie_jar: bool, retries: int, timeout_seconds: int,
        max_response_bytes: int, ca_bundle: str | None = None) -> dict[str, Any]:
    """Execute only the fixed bounded GET contract passed by R17.27."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").strip("[]").casefold()
    is_loopback = host == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
    if not is_loopback or parsed.scheme not in {"http", "https"}:
        raise PermissionError("Transport accepts loopback HTTP(S) only")
    if parsed.username or parsed.password or parsed.fragment:
        raise ValueError("URL credentials and fragments are forbidden")
    if method != "GET" or allow_redirects is not False or trust_env is not False:
        raise ValueError("Transport policy mismatch")
    if verify_tls is not True or cookie_jar is not False or retries != 0:
        raise ValueError("Transport security policy mismatch")
    if not (1 <= timeout_seconds <= 10) or not (1 <= max_response_bytes <= 16384):
        raise ValueError("Transport bounds exceed the approved profile")
    if set(headers) - {"Authorization", "Accept"} or headers.get("Accept") != "application/json":
        raise ValueError("Only bearer authorization and JSON accept headers are permitted")
    authorization = headers.get("Authorization", "")
    if not authorization.startswith("Bearer ") or len(authorization) > 8200:
        raise ValueError("A bounded bearer token is required")

    verify: bool | ssl.SSLContext = True
    if ca_bundle is not None:
        # Trust roots are deployment-managed, never supplied by an assessment payload.
        if not isinstance(ca_bundle, str) or not os.path.isabs(ca_bundle):
            raise ValueError("A deployment-managed absolute CA bundle path is required")
        ca_path = Path(ca_bundle)
        if not ca_path.is_file() or ca_path.is_symlink():
            raise ValueError("Configured CA bundle must be a regular non-symlink file")
        verify = ssl.create_default_context(cafile=str(ca_path))

    timeout = httpx.Timeout(float(timeout_seconds), connect=min(3.0, float(timeout_seconds)))
    limits = httpx.Limits(max_connections=1, max_keepalive_connections=0)
    # A new client per request prevents cookie-jar and connection reuse across principals.
    async with httpx.AsyncClient(timeout=timeout, limits=limits, follow_redirects=False,
            trust_env=False, verify=verify, cookies={}, max_redirects=0) as client:
        async with client.stream("GET", url, headers=headers) as response:
            if 300 <= response.status_code < 400:
                return {"status_code": response.status_code, "json": None}
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > max_response_bytes:
                    raise ValueError("Lab response exceeded the 16 KiB cap")
                chunks.append(chunk)
            raw = b"".join(chunks)
            content_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if response.status_code == 200:
                if content_type != "application/json":
                    return {"status_code": response.status_code, "json": None}
                try:
                    body = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    body = None
                return {"status_code": response.status_code, "json": body if isinstance(body, dict) else None}
            # For deny responses, do not return body content to the caller.
            return {"status_code": response.status_code, "json": None}


def configure_httpx_lab_runtime(*, auth_resolver, ca_bundle: str | None = None):
    """Wire a deployment-owned synthetic-identity issuer to the concrete transport.

    The issuer must validate that requested identities belong to the registered
    isolated lab and return short-lived bearer tokens. No token storage is added.
    `ca_bundle`, when set, is an absolute deployment-managed PEM trust bundle;
    certificate and hostname verification remain enabled.
    """
    if not callable(auth_resolver):
        raise TypeError("A deployment-owned synthetic-principal issuer is required")
    from functools import partial
    from .security_integrations_r1727 import configure_lab_http_runtime
    requester = partial(bounded_loopback_get, ca_bundle=ca_bundle) if ca_bundle is not None else bounded_loopback_get
    # Validate the configured trust bundle at startup, not on the first assessment.
    if ca_bundle is not None:
        if not isinstance(ca_bundle, str) or not os.path.isabs(ca_bundle):
            raise ValueError("A deployment-managed absolute CA bundle path is required")
        ca_path = Path(ca_bundle)
        if not ca_path.is_file() or ca_path.is_symlink():
            raise ValueError("Configured CA bundle must be a regular non-symlink file")
        ssl.create_default_context(cafile=str(ca_path))
    configure_lab_http_runtime(auth_resolver=auth_resolver, requester=requester)
