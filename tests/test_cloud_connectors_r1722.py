import pytest
from backend.app.cloud_connectors_r1722 import (
    bind_aws_identity, bind_azure_identity, bind_gcp_project, provenance_summary,
)


def test_aws_identity_is_bound_to_exact_account_and_principal():
    identity = bind_aws_identity({"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:role/audit"}, "123456789012")
    assert identity["identity_verified"] is True
    assert identity["account_id"] == "123456789012"
    assert "credentials" not in identity


def test_aws_wrong_account_rejected():
    with pytest.raises(PermissionError):
        bind_aws_identity({"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:role/audit"}, "210987654321")


def test_aws_malformed_arn_rejected():
    with pytest.raises(PermissionError):
        bind_aws_identity({"Account": "123456789012", "Arn": "not-an-arn"}, "123456789012")


def test_azure_tenant_binding_and_minimal_identity_metadata():
    tenant = "11111111-2222-3333-4444-555555555555"
    identity = bind_azure_identity({"tenantId": tenant, "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "user": {"name": "private@example.test"}}, tenant)
    assert identity["tenant_id"] == tenant
    assert identity["subscription_id"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    assert "private@example.test" not in str(identity)


def test_azure_wrong_tenant_rejected():
    with pytest.raises(PermissionError):
        bind_azure_identity({"tenantId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}, "11111111-2222-3333-4444-555555555555")


def test_gcp_project_exact_match_and_active_state():
    identity = bind_gcp_project({"projectId": "example-project", "projectNumber": "123456789", "lifecycleState": "ACTIVE"}, "example-project")
    assert identity["project_id"] == "example-project"
    assert identity["project_number"] == "123456789"


def test_gcp_wrong_or_deleted_project_rejected():
    with pytest.raises(PermissionError):
        bind_gcp_project({"projectId": "other-project", "lifecycleState": "ACTIVE"}, "example-project")
    with pytest.raises(PermissionError):
        bind_gcp_project({"projectId": "example-project", "lifecycleState": "DELETE_REQUESTED"}, "example-project")


def test_provenance_requires_verified_identity_and_digest():
    identity = bind_gcp_project({"projectId": "example-project", "lifecycleState": "ACTIVE"}, "example-project")
    result = provenance_summary(identity, "iam_inventory", "a" * 64)
    assert result["access_mode"] == "read_only"
    assert result["credentials_persisted"] is False
    with pytest.raises(ValueError):
        provenance_summary({"identity_verified": False}, "iam_inventory", "a" * 64)
    with pytest.raises(ValueError):
        provenance_summary(identity, "iam_inventory", "not-a-hash")
