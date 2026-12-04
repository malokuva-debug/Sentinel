"""R17.27 authenticated synthetic-principal HTTP checks for isolated labs.

This module performs only four fixed GET requests against a registered loopback
lab origin. It never accepts arbitrary paths, payloads, production hosts or
customer identifiers. Authentication and transport are injected by the trusted
deployment; redirects are disabled and response bodies are tightly bounded.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any, Awaitable, Callable
from urllib.parse import quote, urlsplit

_CANARY = re.compile(r"^canary-[a-f0-9]{16,64}$")
_PRINCIPAL = re.compile(r"^synthetic:[A-Za-z0-9][A-Za-z0-9._+-]{0,100}$")
_LAB_RUNTIME: dict[str, Callable[..., Any]] = {}

def configure_lab_http_runtime(*, auth_resolver: Callable[[str], Awaitable[str]],
                               requester: Callable[..., Awaitable[dict[str, Any]]]) -> None:
    """Install deployment-owned auth/HTTP adapters; call only during trusted startup."""
    if not callable(auth_resolver) or not callable(requester):
        raise TypeError("Trusted lab authentication and HTTP callbacks are required")
    _LAB_RUNTIME.clear()
    _LAB_RUNTIME.update({"auth_resolver": auth_resolver, "requester": requester})

def get_lab_http_runtime() -> dict[str, Callable[..., Any]] | None:
    if set(_LAB_RUNTIME) != {"auth_resolver", "requester"}:
        return None
    return dict(_LAB_RUNTIME)


def _is_loopback(host: str) -> bool:
    value = host.rstrip(".").casefold()
    if value == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _validate_origin(origin: str, registered_identifier: str) -> str:
    if not isinstance(origin, str) or len(origin) > 512:
        raise ValueError("A bounded exact lab origin is required")
    parsed = urlsplit(origin)
    host = (parsed.hostname or "").strip("[]")
    if parsed.scheme not in {"http", "https"} or not _is_loopback(host):
        raise PermissionError("Authenticated lab checks are restricted to loopback origins")
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
        raise ValueError("Lab origin cannot contain credentials, path, query or fragment")
    if host.casefold() != registered_identifier.strip().strip("[]").casefold():
        raise PermissionError("Lab origin does not match the exact registered asset identifier")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid lab origin port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Invalid lab origin port")
    return f"{parsed.scheme}://{parsed.netloc}"


async def run_two_principal_lab_http_check(*, environment: str, isolated_lab: bool,
        registered_identifier: str, registered_origin: str,
        principal_a: str, principal_b: str, canary_a: str, canary_b: str,
        auth_resolver: Callable[[str], Awaitable[str]],
        requester: Callable[..., Awaitable[dict[str, Any]]]) -> dict:
    """Check own-object allow and cross-object deny with two synthetic users.

    `auth_resolver` must return a short-lived bearer token for one of the two
    synthetic principals. `requester` must enforce TLS verification, no proxy,
    no cookie jar, no retries, no redirects and a 16 KiB response cap. The
    function passes those constraints explicitly and accepts only JSON canary
    responses. The requester is deployment-supplied and must be independently
    tested before live use.
    """
    if environment != "isolated_lab" or isolated_lab is not True:
        raise PermissionError("Active two-principal checks require an explicitly isolated lab")
    origin = _validate_origin(registered_origin, registered_identifier)
    if not _PRINCIPAL.fullmatch(principal_a) or not _PRINCIPAL.fullmatch(principal_b) or principal_a == principal_b:
        raise ValueError("Two distinct synthetic principal identifiers are required")
    if not _CANARY.fullmatch(canary_a) or not _CANARY.fullmatch(canary_b) or canary_a == canary_b:
        raise ValueError("Two distinct synthetic canary identifiers are required")

    cases = [
        (principal_a, canary_a, 200, "allow"),
        (principal_a, canary_b, (403, 404), "deny"),
        (principal_b, canary_a, (403, 404), "deny"),
        (principal_b, canary_b, 200, "allow"),
    ]
    observations: list[dict[str, Any]] = []
    transport_errors: list[str] = []
    for principal, object_id, expected_status, expected_decision in cases:
        token = await auth_resolver(principal)
        if not isinstance(token, str) or not token or len(token) > 8192 or "\r" in token or "\n" in token:
            raise PermissionError("Synthetic principal token is invalid")
        url = f"{origin}/__sentinel/canary/{quote(object_id, safe='')}"
        try:
            response = await requester(method="GET", url=url,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                allow_redirects=False, trust_env=False, verify_tls=True,
                cookie_jar=False, retries=0, timeout_seconds=5, max_response_bytes=16384)
        finally:
            token = None
        if not isinstance(response, dict) or not isinstance(response.get("status_code"), int):
            transport_errors.append("invalid_transport_response")
            continue
        status = response["status_code"]
        body = response.get("json")
        returned_id = body.get("canary_id") if isinstance(body, dict) else None
        if status == 200 and expected_status == 200:
            decision = "allow" if returned_id == object_id else "invalid"
        elif status in expected_status if isinstance(expected_status, tuple) else status == expected_status:
            decision = "deny" if body in (None, {}) else "invalid"
        else:
            decision = "invalid"
        observations.append({"principal": principal, "object_id": object_id,
            "decision": decision, "expected": expected_decision,
            "returned_canary_id": returned_id if decision == "allow" else None,
            "http_status": status})

    violations = [x for x in observations if x["decision"] != x["expected"]]
    missing = max(0, 4 - len(observations))
    evidence = {"observations": observations, "transport_errors": transport_errors}
    return {"status": "matrix_passed" if not violations and not missing and not transport_errors else "matrix_incomplete_or_failed",
        "environment": "isolated_lab", "origin": origin, "principals_tested": 2,
        "synthetic_objects_tested": 2, "requests_sent": len(observations) + len(transport_errors),
        "observations": observations, "authorization_violations": len(violations),
        "missing_cases": missing, "transport_errors": transport_errors,
        "evidence_integrity_sha256": hashlib.sha256(json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "customer_data_accessed": False, "credentials_persisted": False,
        "request_profile": {"method": "GET", "redirects_followed": 0, "retries": 0,
            "response_cap_bytes": 16384, "cookie_jar": False, "tls_verification": True},
        "limitations": ["Synthetic canary isolation test only; not proof of general application security.",
            "Deployment-provided authentication and transport callbacks require independent live acceptance."]}
