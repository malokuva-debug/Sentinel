"""R17.22 provider identity binding helpers for fixed read-only cloud CLI calls.

No credentials are accepted or persisted. Callers must use the existing
reviewer-approved R10 connector permission and operator confirmation gates.
"""
from __future__ import annotations
import re
from datetime import datetime, timezone
from typing import Any

AWS_ACCOUNT_RE = re.compile(r"^[0-9]{12}$")
AZURE_TENANT_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
GCP_PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")


def _stamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def bind_aws_identity(document: Any, expected_account: str) -> dict:
    if not AWS_ACCOUNT_RE.fullmatch(str(expected_account or "")):
        raise ValueError("Approved AWS account identifier must be exactly 12 digits.")
    if not isinstance(document, dict):
        raise ValueError("AWS STS identity response must be an object.")
    account = str(document.get("Account") or "")
    arn = str(document.get("Arn") or "")
    if account != expected_account or not re.match(r"^arn:aws(?:-[a-z0-9-]+)?:", arn) or f":{account}:" not in arn:
        raise PermissionError("Authenticated AWS identity does not match the exact approved account.")
    return {"provider": "aws", "account_id": account, "principal_reference": arn,
            "identity_verified": True, "verified_at": _stamp(),
            "verification_source": "AWS STS GetCallerIdentity"}


def bind_azure_identity(document: Any, expected_tenant: str) -> dict:
    if not AZURE_TENANT_RE.fullmatch(str(expected_tenant or "")):
        raise ValueError("Approved Entra ID tenant must be a GUID.")
    if not isinstance(document, dict):
        raise ValueError("Azure account identity response must be an object.")
    tenant = str(document.get("tenantId") or "")
    if tenant.casefold() != expected_tenant.casefold():
        raise PermissionError("Authenticated Azure CLI tenant does not match the exact approved tenant.")
    subscription = str(document.get("id") or "")
    if subscription and not re.fullmatch(r"[0-9a-fA-F-]{36}", subscription):
        subscription = ""
    return {"provider": "entra_id", "tenant_id": tenant,
            "subscription_id": subscription or None,
            "cloud_environment": str(document.get("environmentName") or "AzureCloud")[:64],
            "identity_verified": True, "verified_at": _stamp(),
            "verification_source": "Azure CLI account show"}


def bind_gcp_project(document: Any, expected_project: str) -> dict:
    if not GCP_PROJECT_RE.fullmatch(str(expected_project or "")):
        raise ValueError("Approved GCP asset must be an exact project ID.")
    if not isinstance(document, dict):
        raise ValueError("GCP project description must be an object.")
    project_id = str(document.get("projectId") or "")
    lifecycle = str(document.get("lifecycleState") or "")
    if project_id != expected_project:
        raise PermissionError("GCP project description does not match the exact approved project.")
    if lifecycle and lifecycle != "ACTIVE":
        raise PermissionError("GCP project is not ACTIVE; connector will not continue.")
    number = str(document.get("projectNumber") or "")
    if number and not number.isdigit():
        raise ValueError("GCP project number is malformed.")
    return {"provider": "gcp", "project_id": project_id,
            "project_number": number or None, "lifecycle_state": lifecycle or "unknown",
            "identity_verified": True, "verified_at": _stamp(),
            "verification_source": "Google Cloud Resource Manager projects describe"}


def provenance_summary(identity: dict, operation: str, evidence_sha256: str) -> dict:
    if not identity.get("identity_verified"):
        raise ValueError("Provider identity must be verified before evidence is attributed.")
    if not re.fullmatch(r"[0-9a-f]{64}", str(evidence_sha256 or "")):
        raise ValueError("Evidence digest must be a SHA-256 hex digest.")
    if operation not in {"iam_inventory", "directory_inventory", "resource_inventory"}:
        raise ValueError("Unsupported read-only cloud operation.")
    return {"identity": identity, "operation": operation,
            "evidence_sha256": evidence_sha256,
            "access_mode": "read_only", "credentials_persisted": False}
