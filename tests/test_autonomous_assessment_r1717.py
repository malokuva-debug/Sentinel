import asyncio
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch

from backend.app import db
from backend.app.autonomous_assessment_r1717 import (
    ASSET_MODULES, MAX_ASSETS, PROFILE_ID, TCP_PORTS, UDP_PORTS,
    acceptance_digest, build_plan,
)
from backend.app.unified_execution import ADAPTERS, UnifiedExecutionEngine


def _assets():
    return [
        {'id': 2, 'asset_type': 'cloud_resource', 'identifier': '123456789012',
         'attributes': '{"provider":"aws_ec2","account_id":"123456789012"}'},
        {'id': 1, 'asset_type': 'web', 'identifier': 'app.example.test', 'attributes': '{}'},
        {'id': 3, 'asset_type': 'wifi', 'identifier': 'corp-wifi', 'attributes': '{}'},
    ]


def test_plan_selects_infrastructure_specific_modules_without_arbitrary_commands():
    plan = build_plan(_assets())
    assert plan['profile'] == PROFILE_ID
    assert plan['asset_count'] == 3
    assert plan['assets'][0]['modules'] == list(ASSET_MODULES['web'])
    assert 'configured_cloud_inventory' in plan['assets'][1]['modules']
    assert plan['assets'][2]['modules'] == list(ASSET_MODULES['wifi'])
    assert plan['fixed_network_profile']['tcp_connect_ports'] == list(TCP_PORTS)
    assert plan['fixed_network_profile']['udp_empty_datagram_ports'] == list(UDP_PORTS)
    assert plan['global_limits']['exploit_payloads'] is False
    assert plan['global_limits']['credential_attempts'] is False


def test_acceptance_digest_binds_asset_identifiers_attributes_scope_and_authorization():
    assets = _assets()
    base = acceptance_digest(7, 'a' * 64, '["example.test"]', assets, '[]')
    assert base == acceptance_digest(7, 'a' * 64, '["example.test"]', list(reversed(assets)), '[]')
    assert base != acceptance_digest(7, 'b' * 64, '["example.test"]', assets, '[]')
    assert base != acceptance_digest(7, 'a' * 64, '["other.test"]', assets, '[]')
    changed = [dict(x) for x in assets]
    changed[0]['attributes'] = '{"provider":"gcp_compute"}'
    assert base != acceptance_digest(7, 'a' * 64, '["example.test"]', changed, '[]')


def test_plan_enforces_project_job_quota_and_rejects_unknown_unbounded_inputs():
    many = [{'id': i, 'asset_type': 'unknown', 'identifier': f'asset-{i}', 'attributes': '{}'}
            for i in range(MAX_ASSETS + 1)]
    try:
        build_plan(many)
        assert False, 'expected asset cap'
    except ValueError:
        pass
    assert build_plan([{'id': 1, 'asset_type': 'unknown', 'identifier': 'x'}])['assets'][0]['modules'] == ['inventory_only', 'controlled_candidate_evidence_validation']


class R1717CoordinatorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_db = db.DB_PATH
        db.DB_PATH = Path(self.tmp.name) / 'r1717.db'
        await db.init_db()
        expiry = date(date.today().year + 1, 1, 1).isoformat()
        self.doc = await db.execute("INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES('auth.pdf','/tmp/auth',?,'example.test','client','R17.17',?,'uploader','approved')", ('a'*64, expiry))
        self.owner = await db.execute("INSERT INTO r15_users(username,display_name,password_hash,role,active) VALUES('operator','Operator','x','operator',1)")
        self.reviewer = await db.execute("INSERT INTO r15_users(username,display_name,password_hash,role,active) VALUES('reviewer','Reviewer','x','reviewer',1)")
        self.project = await db.execute("INSERT INTO assessment_projects(name,authorization_document_id,scope,status) VALUES('r1717 test',?,'[\"example.test\"]','active')", (self.doc,))
        await db.execute("INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?,'owner',?)", (self.project, self.owner, self.owner))
        await db.execute("INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?,'reviewer',?)", (self.project, self.reviewer, self.owner))
        self.asset = await db.execute("INSERT INTO assets(asset_type,identifier,source,scope_status,attributes) VALUES('domain','example.test','test','authorized','{}')")
        await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')", (self.project, self.asset))
        assets = await db.rows("SELECT a.id,a.asset_type,a.identifier,a.attributes FROM project_assets pa JOIN assets a ON a.id=pa.asset_id WHERE pa.project_id=? AND pa.relationship='in_scope' AND a.scope_status='authorized' ORDER BY a.id", (self.project,))
        self.digest = acceptance_digest(self.project, 'a'*64, '["example.test"]', assets, '[]')
        await db.audit('r17.19.user_acceptance', f'project={self.project} user_id={self.owner} digest={self.digest}')
        self.engine = UnifiedExecutionEngine(concurrency=1, project_concurrency=1)

    async def asyncTearDown(self):
        await self.engine.stop()
        db.DB_PATH = self.old_db
        self.tmp.cleanup()

    async def test_per_asset_job_runs_fixed_adapters_after_reviewer_approval(self):
        calls = []
        async def fake_asset(payload, row, ctx): calls.append('asset'); return {'count': 1}
        async def fake_findings(payload, row, ctx): calls.append('findings'); return {'count': 0}
        async def fake_services(payload, row, ctx): calls.append('services'); return {'count': 0}
        async def fake_dns(payload, row, ctx): calls.append('dns'); return {'status': 'ok'}
        async def fake_tcp(payload, row, ctx):
            calls.append(('tcp', payload['ports']))
            return {'observations': [{'port':443,'state':'open'}]}
        async def fake_tls(payload, row, ctx): calls.append('tls'); return {'status':'verified'}
        async def fake_web(payload, row, ctx): calls.append(('web', payload['_acceptance_digest'])); return {'confirmed_exploits':0}
        async def fake_web_inventory(payload, row, ctx): calls.append('web_inventory'); return {'requests_sent':0}
        replacements = {
            'r5.asset_inventory': fake_asset, 'r6.finding_inventory': fake_findings,
            'r8.service_inventory': fake_services, 'r8.dns_assessment': fake_dns,
            'r8.tcp_assessment': fake_tcp, 'r8.tls_assessment': fake_tls,
            'r17.active_web_baseline': fake_web, 'r7.web_inventory': fake_web_inventory,
        }
        job = await self.engine.submit(project_id=self.project, owner_user_id=self.owner,
            authorization_id=self.doc, job_type='r17.autonomous_infrastructure_assessment',
            module='r17.19', payload={'_acceptance_digest':self.digest}, asset_id=self.asset, timeout_seconds=60)
        await self.engine.approve(job['id'], self.reviewer)
        with patch.dict(ADAPTERS, replacements):
            await self.engine.start()
            await asyncio.wait_for(self.engine.queue.join(), 5)
        final = await self.engine.get(job['id'])
        self.assertEqual(final['status'], 'completed', final.get('error') or final)
        self.assertIn('dns', calls)
        self.assertIn('tls', calls)
        self.assertIn('web_inventory', calls)
        tcp = next(x for x in calls if isinstance(x, tuple) and x[0] == 'tcp')
        self.assertEqual(tcp[1], list(TCP_PORTS))
        web = next(x for x in calls if isinstance(x, tuple) and x[0] == 'web')
        self.assertEqual(len(web[1]), 64)
        self.assertEqual(final['result']['data']['confirmed_exploits'], 0)
        saved = await db.rows("SELECT status,content_sha256 FROM r15_reports WHERE project_id=? ORDER BY id DESC LIMIT 1", (self.project,))
        self.assertEqual(saved[0]['status'], 'draft')
        self.assertEqual(len(saved[0]['content_sha256']), 64)

    async def test_missing_acceptance_fails_closed_before_any_nested_adapter(self):
        job = await self.engine.submit(project_id=self.project, owner_user_id=self.owner,
            authorization_id=self.doc, job_type='r17.autonomous_infrastructure_assessment',
            module='r17.19', payload={'_acceptance_digest':'0'*64}, asset_id=self.asset, timeout_seconds=60)
        await self.engine.approve(job['id'], self.reviewer)
        calls = []
        async def fake(*args): calls.append(True); return {}
        with patch.dict(ADAPTERS, {'r5.asset_inventory':fake}):
            await self.engine.start()
            await asyncio.wait_for(self.engine.queue.join(), 5)
        final = await self.engine.get(job['id'])
        self.assertEqual(final['status'], 'permission_denied')
        self.assertEqual(calls, [])


def test_new_api_routes_and_adapter_are_registered():
    assert 'r17.autonomous_infrastructure_assessment' in ADAPTERS
    from backend.app.main import app
    paths = {route.path for route in app.routes}
    assert '/api/r17.17/catalog' in paths
    assert '/api/r17.17/projects/{project_id}/preview' in paths
    assert '/api/r17.17/projects/{project_id}/run' in paths
    assert '/api/r17.17/projects/{project_id}/report' in paths
    assert '/api/r17.18/catalog' in paths
    assert '/api/r17.19/catalog' in paths
    assert '/api/r17.19/projects/{project_id}/preview' in paths
    assert '/api/r17.19/projects/{project_id}/run' in paths
    assert '/api/r17.19/projects/{project_id}/report' in paths
    assert 'r17.19.evidence_validation' in ADAPTERS
    assert '/api/r17.18/projects/{project_id}/preview' in paths
    assert '/api/r17.18/projects/{project_id}/run' in paths
    assert '/api/r17.18/projects/{project_id}/report' in paths
