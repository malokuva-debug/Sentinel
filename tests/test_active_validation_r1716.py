import pytest
from backend.app.active_validation_r1716 import base_url_for_asset, evaluate_http_observation, acceptance_digest, disclosure_summary


def test_base_url_normalizes_host_and_scheme():
    assert base_url_for_asset('example.test') == 'https://example.test/'
    assert base_url_for_asset('http://example.test/path?q=1') == 'http://example.test/'
    assert base_url_for_asset('example.test', 'http') == 'http://example.test/'


@pytest.mark.parametrize('value', ['', 'https://user:pass@example.test', 'example.test/path', 'example.test?x=1', 'ftp://example.test'])
def test_base_url_rejects_ambiguous_or_unsafe_target(value):
    with pytest.raises(ValueError):
        base_url_for_asset(value)


def test_http_evaluation_only_reports_observations_not_exploits():
    result = evaluate_http_observation({'status_code': 200, 'duration_ms': 20,
        'response_headers': {'Server': 'nginx/1.2', 'X-Powered-By': 'PHP'},
        'response_body': 'ok'})
    assert result['confirmed_exploits'] == 0
    assert result['observation_count'] == 6
    assert all(x['verified_vulnerability'] is False for x in result['observations'])
    assert result['assessment'] == 'active_http_observation'


def test_fixed_discovery_urls_and_cors_reflection_are_classified_not_confirmed():
    from backend.app.active_validation_r1716 import (SAFE_DISCOVERY_PATHS, url_for_probe,
        evaluate_cors_observation, evaluate_discovery_probe, CORS_PROBE_ORIGIN)
    assert url_for_probe('https://example.test/', '/openapi.json') == 'https://example.test/openapi.json'
    with pytest.raises(ValueError):
        url_for_probe('https://example.test/', '/.env')
    cors = evaluate_cors_observation({'response_headers': {
        'Access-Control-Allow-Origin': CORS_PROBE_ORIGIN,
        'Access-Control-Allow-Credentials': 'true'}})
    assert cors[0]['check_id'] == 'cors_origin_reflection'
    assert cors[0]['severity'] == 'medium'
    assert cors[0]['verified_vulnerability'] is False
    item = evaluate_discovery_probe('/openapi.json', {'status_code': 200,
        'response_headers': {'Content-Type': 'application/json'}})
    assert item['classification'] == 'public_resource_found'
    assert item['verified_vulnerability'] is False
    assert len(SAFE_DISCOVERY_PATHS) == 6


def test_acceptance_digest_is_order_independent_but_scope_bound():
    a = acceptance_digest(7, 'a' * 64, '["example.test"]', [1, 2])
    assert a == acceptance_digest(7, 'a' * 64, '["example.test"]', [2, 1])
    assert a != acceptance_digest(7, 'b' * 64, '["example.test"]', [1, 2])
    assert a != acceptance_digest(7, 'a' * 64, '["other.test"]', [1, 2])
    assert a != acceptance_digest(7, 'a' * 64, '["example.test"]', [1, 2], 'http')
    assert a != acceptance_digest(7, 'a' * 64, '["example.test"]', [1, 2], 'https', ['admin.example.test'])


def test_disclosure_summary_does_not_claim_compromise():
    summary = disclosure_summary('example.test', {'observation_count': 2})
    assert summary['confirmed_vulnerabilities'] == 0
    assert 'contextual review' in summary['limitations'][-1]


import asyncio
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch
from backend.app import db
from backend.app.unified_execution import UnifiedExecutionEngine


class ActiveValidationExecutionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_db = db.DB_PATH
        db.DB_PATH = Path(self.tmp.name) / 'active.db'
        await db.init_db()
        expiry = date(date.today().year + 1, 1, 1).isoformat()
        self.doc = await db.execute("INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES('auth.pdf','/tmp/auth',?,'example.test','client','R17.16',?,'uploader','approved')", ('a'*64, expiry))
        self.owner = await db.execute("INSERT INTO r15_users(username,display_name,password_hash,role,active) VALUES('operator','Operator','x','operator',1)")
        self.reviewer = await db.execute("INSERT INTO r15_users(username,display_name,password_hash,role,active) VALUES('reviewer','Reviewer','x','reviewer',1)")
        self.project = await db.execute("INSERT INTO assessment_projects(name,authorization_document_id,scope,status) VALUES('active test',?,'[\"example.test\"]','active')", (self.doc,))
        await db.execute("INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?,'owner',?)", (self.project, self.owner, self.owner))
        await db.execute("INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?,'reviewer',?)", (self.project, self.reviewer, self.owner))
        self.asset = await db.execute("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('domain','example.test','test','authorized')")
        await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')", (self.project, self.asset))
        self.digest = acceptance_digest(self.project, 'a'*64, '["example.test"]', [self.asset], 'https', '[]')
        await db.audit('r17.16.user_acceptance', f'project={self.project} user_id={self.owner} digest={self.digest}')
        self.engine = UnifiedExecutionEngine(concurrency=1, project_concurrency=1)

    async def asyncTearDown(self):
        await self.engine.stop()
        db.DB_PATH = self.old_db
        self.tmp.cleanup()

    async def test_active_job_performs_one_get_and_keeps_observation_unconfirmed(self):
        job = await self.engine.submit(project_id=self.project, owner_user_id=self.owner,
            authorization_id=self.doc, job_type='r17.active_web_baseline', module='r17.16',
            payload={'scheme':'https', '_acceptance_digest':self.digest}, asset_id=self.asset, timeout_seconds=30)
        await self.engine.approve(job['id'], self.reviewer)
        calls = []
        async def fake_fetch(project_id, asset, url, method, headers, body, allow_loopback_test=False):
            calls.append((method, url, headers))
            return {'url':url,'status_code':200,'duration_ms':10,
                    'response_headers':({'Server':'test-server'} if url.endswith('/') and method == 'GET' else
                                        {'Access-Control-Allow-Origin':'https://sentinel.invalid','Access-Control-Allow-Credentials':'true'} if method == 'OPTIONS' else
                                        {'Content-Type':'application/json'}),
                    'response_body':'ok','response_truncated':False}
        from backend.app import main
        with patch.object(main, 'r7_http_fetch', side_effect=fake_fetch):
            await self.engine.start()
            await asyncio.wait_for(self.engine.queue.join(), 3)
        final = await self.engine.get(job['id'])
        self.assertEqual(final['status'], 'completed')
        data = final['result']['data']
        self.assertEqual(data['execution_limits']['requests'], 8)
        self.assertEqual(data['execution_limits']['max_requests'], 8)
        self.assertEqual(len(calls), 8)
        self.assertEqual([x[0] for x in calls].count('OPTIONS'), 1)
        self.assertEqual(data['result']['confirmed_exploits'], 0)
        self.assertEqual(data['result']['observation_count'], 5)
        self.assertEqual(data['result']['cors_observations'][0]['check_id'], 'cors_origin_reflection')
        self.assertEqual(len(data['result']['discovery_resources']), 6)

    async def test_expired_authorization_prevents_all_probe_requests(self):
        from datetime import timedelta
        job = await self.engine.submit(project_id=self.project, owner_user_id=self.owner,
            authorization_id=self.doc, job_type='r17.active_web_baseline', module='r17.16',
            payload={'scheme':'https', '_acceptance_digest':self.digest}, asset_id=self.asset, timeout_seconds=30)
        await self.engine.approve(job['id'], self.reviewer)
        yesterday = (date.today() - timedelta(days=1)).isoformat()
        await db.execute("UPDATE authorization_documents SET valid_until=? WHERE id=?", (yesterday, self.doc))
        from backend.app import main
        with patch.object(main, 'r7_http_fetch') as fetch:
            await self.engine.start()
            await asyncio.wait_for(self.engine.queue.join(), 3)
            fetch.assert_not_called()
        final = await self.engine.get(job['id'])
        self.assertEqual(final['status'], 'permission_denied')

    async def test_acceptance_digest_mismatch_prevents_network_request(self):
        job = await self.engine.submit(project_id=self.project, owner_user_id=self.owner,
            authorization_id=self.doc, job_type='r17.active_web_baseline', module='r17.16',
            payload={'scheme':'https', '_acceptance_digest':'0'*64}, asset_id=self.asset, timeout_seconds=30)
        await self.engine.approve(job['id'], self.reviewer)
        from backend.app import main
        with patch.object(main, 'r7_http_fetch') as fetch:
            await self.engine.start()
            await asyncio.wait_for(self.engine.queue.join(), 3)
            fetch.assert_not_called()
        final = await self.engine.get(job['id'])
        self.assertEqual(final['status'], 'permission_denied')


def test_disclosure_report_waits_for_terminal_jobs_and_includes_only_completed_evidence():
    with pytest.raises(ValueError):
        from backend.app.active_validation_r1716 import build_disclosure_report
        build_disclosure_report(1, [{'status':'queued'}])
    from backend.app.active_validation_r1716 import build_disclosure_report
    report = build_disclosure_report(1, [
        {'id':'j1','status':'completed','asset_id':4,'result':{'data':{'target':'example.test','result':{'observations':[{'check_id':'missing_csp','verified_vulnerability':False}]}}}},
        {'id':'j2','status':'failed','asset_id':5,'result':None},
    ])
    assert report['status'] == 'ready_for_independent_review'
    assert report['confirmed_exploits'] == 0
    assert report['jobs_not_completed'] == 1
    assert report['observations'][0]['check_id'] == 'missing_csp'


def test_r1716_api_routes_and_adapter_are_registered():
    from backend.app import main
    from backend.app.unified_execution import ADAPTERS
    paths = {getattr(route, "path", "") for route in main.app.routes}
    assert '/api/r17.16/catalog' in paths
    assert '/api/r17.16/projects/{project_id}/web-validation/preview' in paths
    assert '/api/r17.16/projects/{project_id}/web-validation' in paths
    assert '/api/r17.16/projects/{project_id}/disclosure-report' in paths
    assert 'r17.active_web_baseline' in ADAPTERS
