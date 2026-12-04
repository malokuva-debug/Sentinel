import json, unittest
from backend.app import automation_r16 as r16

class WorkflowValidationTests(unittest.TestCase):
    def test_valid_linear_workflow(self):
        d=r16.validate_workflow({'name':'test','nodes':[{'id':'a','type':'inventory'},{'id':'b','type':'evidence_collection'}],'edges':[{'from':'a','to':'b'}]})
        self.assertEqual(d['order'],['a','b'])
    def test_rejects_cycle(self):
        with self.assertRaises(r16.WorkflowError):
            r16.validate_workflow({'nodes':[{'id':'a','type':'inventory'},{'id':'b','type':'discovery'}],'edges':[{'from':'a','to':'b'},{'from':'b','to':'a'}]})
    def test_rejects_unknown_node(self):
        with self.assertRaises(r16.WorkflowError): r16.validate_workflow({'nodes':[{'id':'x','type':'shell'}]})
    def test_rejects_duplicate_ids(self):
        with self.assertRaises(r16.WorkflowError): r16.validate_workflow({'nodes':[{'id':'x','type':'inventory'},{'id':'x','type':'discovery'}]})
    def test_rejects_bad_timeout_and_retry(self):
        with self.assertRaises(r16.WorkflowError): r16.validate_workflow({'nodes':[{'id':'x','type':'inventory','timeout_seconds':99999}]})
        with self.assertRaises(r16.WorkflowError): r16.validate_workflow({'nodes':[{'id':'x','type':'inventory','retries':4}]})
        with self.assertRaises(r16.WorkflowError): r16.validate_workflow({'nodes':[{'id':'x','type':'vulnerability_assessment','retries':1,'config':{'adapter_id':'local-scanner'}}]})
    def test_rejects_invalid_condition(self):
        with self.assertRaises(r16.WorkflowError): r16.validate_workflow({'nodes':[{'id':'x','type':'inventory','condition':{'node':'missing','field':'status','equals':'ok'}}]})
    def test_condition_must_reference_prior_node(self):
        with self.assertRaises(r16.WorkflowError): r16.validate_workflow({'nodes':[{'id':'a','type':'inventory','condition':{'node':'b','field':'status','equals':'ok'}},{'id':'b','type':'inventory'}]})
    def test_condition_field_allowlist(self):
        with self.assertRaises(r16.WorkflowError): r16.validate_workflow({'nodes':[{'id':'a','type':'inventory'},{'id':'b','type':'inventory','condition':{'node':'a','field':'secret','equals':'x'}}]})

class PluginTrustTests(unittest.TestCase):
    def test_signed_manifest(self):
        m={'id':'example.plugin','version':'1.0.0','api_version':'16','trusted_source':'organization_signed','permissions':['asset.read'],'capabilities':['inventory']}
        m['signature']=r16.sign_plugin_manifest(m,'k'*32)
        self.assertTrue(r16.verify_plugin_manifest(m,'k'*32))
        self.assertFalse(r16.verify_plugin_manifest(m,'x'*32))
        m['version']='2.0.0'; self.assertFalse(r16.verify_plugin_manifest(m,'k'*32))
        m['version']='1.0.0';m['trusted_source']='sentinel_builtin';self.assertFalse(r16.verify_plugin_manifest(m,'k'*32))

class WebhookTests(unittest.TestCase):
    def test_signature_and_replay_window(self):
        body=b'{"event":"ci.security_check"}'; ts='1700000000'; sig=r16.webhook_signature('secret',ts,body)
        self.assertTrue(r16.verify_webhook('secret',ts,body,sig,now=1700000000))
        self.assertFalse(r16.verify_webhook('secret',ts,body,sig,now=1700000400))
        self.assertFalse(r16.verify_webhook('wrong',ts,body,sig,now=1700000000))
    def test_oversized_body_rejected(self):
        body=b'x'*256001; ts='1700000000'; sig=r16.webhook_signature('secret',ts,body)
        self.assertFalse(r16.verify_webhook('secret',ts,body,sig,now=1700000000))

if __name__=='__main__': unittest.main()

class R16MigrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_r15_to_r16_additive_migration(self):
        import tempfile
        from pathlib import Path
        from backend.app import db
        old_path=db.DB_PATH; old_migrations=db.MIGRATIONS
        with tempfile.TemporaryDirectory() as td:
            db.DB_PATH=Path(td)/'r16-upgrade.db'
            try:
                db.MIGRATIONS=[m for m in old_migrations if m[0]<=16]
                await db.init_db(); self.assertEqual((await db.integrity_check())['schema_version'],16)
                db.MIGRATIONS=old_migrations; await db.init_db()
                state=await db.integrity_check(); self.assertEqual(state['schema_version'],23); self.assertTrue(state['ok'])
                tables={x['name'] for x in await db.rows("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertTrue({'r16_workflows','r16_runs','r16_node_runs','r16_approvals','r16_schedules','r16_plugins','r16_workers','r16_worker_jobs','r16_webhooks','r178_worker_credentials','r178_worker_leases','r178_plugin_trust_keys','r178_webhook_outbox'}.issubset(tables))
            finally:
                db.MIGRATIONS=old_migrations; db.DB_PATH=old_path
