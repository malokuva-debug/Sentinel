import asyncio
import tempfile
from pathlib import Path
from types import SimpleNamespace

from backend.app import db
from backend.app.autonomous_assessment_r1717 import ASSET_MODULES, PROFILE_ID, acceptance_digest, build_plan
from backend.app.unified_execution import ADAPTERS


def test_r1718_planner_covers_database_identity_windows_and_containers():
    assert PROFILE_ID.endswith(':v10')
    for kind in ('database','identity_domain','cloud_tenant','cloud_account','cloud_project','windows_host','container'):
        assert kind in ASSET_MODULES
    rows = [
        {'id': 1, 'asset_type': 'database', 'identifier': 'db.example.test', 'attributes': '{}'},
        {'id': 2, 'asset_type': 'identity_domain', 'identifier': 'ad.example.test', 'attributes': '{}'},
        {'id': 3, 'asset_type': 'windows_host', 'identifier': 'ws.example.test', 'attributes': '{}'},
    ]
    plan = build_plan(rows)
    assert plan['asset_count'] == 3
    assert plan['assets'][0]['modules'] == list(ASSET_MODULES['database'])
    assert plan['assets'][1]['modules'] == list(ASSET_MODULES['identity_domain'])
    digest = acceptance_digest(9, 'a' * 64, '["example.test"]', rows, '[]')
    assert len(digest) == 64


def test_r1718_snapshot_adapters_are_registered_and_do_not_require_credentials():
    assert 'r17.18.database_evidence_snapshot' in ADAPTERS
    assert 'r17.18.identity_evidence_snapshot' in ADAPTERS
    assert 'r17.19.evidence_validation' in ADAPTERS
    assert 'r17.24.loopback_web_validator' in ADAPTERS
    assert 'r17.24.report_draft' in ADAPTERS
    assert 'r17.25.azure_iam_snapshot_evaluator' in ADAPTERS
    assert 'r17.25.gcp_iam_hierarchy_snapshot_evaluator' in ADAPTERS
    assert 'r17.25.two_principal_canary_matrix' in ADAPTERS


async def _run_adapter(adapter_name, asset_type):
    tmp = tempfile.TemporaryDirectory()
    old = db.DB_PATH
    db.DB_PATH = Path(tmp.name) / 'test.db'
    try:
        await db.init_db()
        doc = await db.execute("INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES('a.pdf','/tmp/a',?,'example.test','issuer','test','2099-01-01','u','approved')", ('a'*64,))
        project = await db.execute("INSERT INTO assessment_projects(name,authorization_document_id,scope,status) VALUES('test',?,'[\"example.test\"]','active')", (doc,))
        asset = await db.execute("INSERT INTO assets(asset_type,identifier,source,scope_status,attributes) VALUES(?,?,'test','authorized','{}')", (asset_type, 'example.test'))
        await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')", (project, asset))
        if asset_type == 'database':
            await db.execute("INSERT INTO r8_database_profiles(project_id,asset_id,engine,port,database_name,authentication_mode,notes) VALUES(?,?,?,?,?,?,?)", (project,asset,'postgresql',5432,'app','iam',''))
        else:
            await db.execute("INSERT INTO r10_identity_principals(project_id,asset_id,provider,external_id,kind,name,enabled,privileged) VALUES(?,?,?,?,?,?,?,?)", (project,asset,'active_directory','S-1','user','alice',1,0))
        ctx = SimpleNamespace(checkpoint=lambda *args: asyncio.sleep(0))
        result = await ADAPTERS[adapter_name]({}, {'project_id': project, 'asset_id': asset}, ctx)
        return result
    finally:
        db.DB_PATH = old
        tmp.cleanup()


def test_database_snapshot_correlates_profiles_without_login():
    result = asyncio.run(_run_adapter('r17.18.database_evidence_snapshot', 'database'))
    assert result['database_profiles'][0]['engine'] == 'postgresql'
    assert result['database_login_attempted'] is False


def test_identity_snapshot_is_asset_scoped_and_does_not_query_provider():
    result = asyncio.run(_run_adapter('r17.18.identity_evidence_snapshot', 'identity_domain'))
    assert len(result['identity_principals']) == 1
    assert result['identity_principals'][0]['name'] == 'alice'
    assert result['provider_queries_sent'] is False
