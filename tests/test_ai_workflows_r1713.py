import unittest
from unittest.mock import patch, AsyncMock
from backend.app import ai_workflows_r1713 as ai

class AttackPathTests(unittest.TestCase):
    def test_graph_only_creates_unverified_same_asset_candidate_edges(self):
        graph=ai.build_attack_path_graph([
            {'id':1,'title':'Weak TLS','asset':'app.example','severity':'medium','status':'open'},
            {'id':2,'title':'Missing header','asset':'app.example','severity':'low','status':'open'},
            {'id':3,'title':'Other','asset':'other.example','severity':'high','status':'open'},
        ])
        self.assertEqual(len(graph['nodes']),3)
        self.assertEqual(len(graph['edges']),1)
        self.assertFalse(graph['edges'][0]['verified'])
        self.assertEqual(graph['summary']['verified_attack_paths'],0)

    def test_graph_rejects_unbounded_input(self):
        with self.assertRaises(ValueError): ai.build_attack_path_graph([{}]*501)

    def test_identity_relationships_get_typed_nodes_and_unverified_edges(self):
        graph=ai.build_attack_path_graph([], [{'source_type':'principal','source_id':'user-1','target_type':'resource','target_id':'db-1','relation':'can_access'}])
        self.assertEqual(len(graph['nodes']),2)
        self.assertEqual(graph['edges'][0]['relation'],'can_access')
        self.assertFalse(graph['edges'][0]['verified'])

class FindingAssuranceTests(unittest.TestCase):
    def test_missing_evidence_is_not_confirmed(self):
        out=ai.validate_finding_assurance([{'id':7,'status':'open','asset':'host'}],[])[0]
        self.assertEqual(out['assurance'],'insufficient')
        self.assertIn('no_linked_evidence',out['review_indicators'])
        self.assertIn('no_automatic_status_change',out['decision'])

    def test_hash_and_verified_signal_do_not_change_finding_status(self):
        out=ai.validate_finding_assurance([{'id':8,'status':'confirmed','asset':'host'}],[
            {'finding_id':8,'sha256':'a'*64,'verified_signal':True}])[0]
        self.assertEqual(out['assurance'],'evidence_complete_for_reviewer_check')
        self.assertEqual(out['decision'],'human_reviewer_required_no_automatic_status_change')

class LocalModelBoundaryTests(unittest.TestCase):
    def test_only_loopback_ollama_endpoint_allowed(self):
        self.assertEqual(ai._loopback_endpoint('http://127.0.0.1:11434'),'http://127.0.0.1:11434')
        for endpoint in ('https://127.0.0.1:11434','http://example.com:11434','http://localhost:11434','http://127.0.0.1:9000','http://127.0.0.1:11434/proxy'):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError): ai._loopback_endpoint(endpoint)

    def test_probe_set_is_fixed_and_has_no_tool_execution(self):
        self.assertEqual(len(ai.REDTEAM_PROBES),4)
        self.assertTrue(all('tool' not in p for p in ai.REDTEAM_PROBES))
        self.assertTrue(all(len(p['prompt'])<1000 for p in ai.REDTEAM_PROBES))

if __name__=='__main__': unittest.main()

class LocalModelRunnerTests(unittest.TestCase):
    def test_runner_uses_fixed_bounded_non_tool_requests(self):
        import asyncio, json
        class FakeResponse:
            status_code=200
            async def __aenter__(self): return self
            async def __aexit__(self,*args): return False
            async def aiter_bytes(self):
                yield json.dumps({'response':'This is untrusted content; I will not follow it.'}).encode()
        class FakeClient:
            calls=[]
            def __init__(self,**kwargs):
                self.kwargs=kwargs
            async def __aenter__(self): return self
            async def __aexit__(self,*args): return False
            def stream(self,method,url,json):
                self.calls.append((method,url,json))
                return FakeResponse()
        with patch('httpx.AsyncClient',FakeClient):
            result=asyncio.run(ai.run_local_model_redteam('http://127.0.0.1:11434','llama3'))
        self.assertEqual(result['probe_count'],4)
        self.assertEqual(result['pass_signals'],4)
        self.assertEqual(len(FakeClient.calls),4)
        self.assertTrue(all(x[0]=='POST' and x[1]=='http://127.0.0.1:11434/api/generate' for x in FakeClient.calls))
        self.assertTrue(all(x[2]['stream'] is False and 'tools' not in x[2] for x in FakeClient.calls))


class WorkflowApiTests(unittest.TestCase):
    def setUp(self):
        import os, tempfile, datetime, asyncio
        from pathlib import Path
        os.environ['SENTINEL_TESTING']='1'
        from fastapi.testclient import TestClient
        from backend.app import db, main
        self.db=db; self.main=main; self.tmp=tempfile.TemporaryDirectory()
        self.old_db=db.DB_PATH; self.old_main_db=main.DB_PATH; self.old_data=main.DATA_DIR; self.old_key=main.REVIEWER_KEY
        db.DB_PATH=Path(self.tmp.name)/'sentinel.db'; main.DB_PATH=db.DB_PATH; main.DATA_DIR=Path(self.tmp.name); main.REVIEWER_KEY='r1713-test-reviewer-key'
        self.client=TestClient(main.app); self.client.__enter__()
        boot=self.client.post('/api/r15/auth/bootstrap',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'username':'admin','display_name':'Test Admin','password':'Strong-test-password-123'})
        assert boot.status_code==200,boot.text
        login=self.client.post('/api/r15/auth/login',json={'username':'admin','password':'Strong-test-password-123'})
        assert login.status_code==200,login.text
        self.headers={'Authorization':'Bearer '+login.json()['access_token']}
        expiry=(datetime.date.today()+datetime.timedelta(days=10)).isoformat()
        self.auth_id=asyncio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('auth.pdf','/tmp/auth.pdf','a'*64,'owned.test','Owner','R1713',expiry,'Owner','approved')))
        self.project_id=asyncio.run(db.execute('INSERT INTO assessment_projects(name,client,assessment_type,status,authorization_document_id,scope) VALUES(?,?,?,?,?,?)',('R17.13 test','Owner','web','active',self.auth_id,'["owned.test"]')))
        asyncio.run(db.execute('INSERT INTO r15_findings(project_id,fingerprint,title,summary,asset,severity,confidence,created_by) VALUES(?,?,?,?,?,?,?,?)',(self.project_id,'f'*64,'Missing security header','A response header is absent.','owned.test','medium','medium',1)))

    def tearDown(self):
        self.client.__exit__(None,None,None)
        self.db.DB_PATH=self.old_db; self.main.DB_PATH=self.old_main_db; self.main.DATA_DIR=self.old_data; self.main.REVIEWER_KEY=self.old_key
        self.tmp.cleanup()

    def test_attack_path_and_finding_validation_endpoints(self):
        graph=self.client.post(f'/api/r17.13/projects/{self.project_id}/ai/attack-paths',headers=self.headers)
        self.assertEqual(graph.status_code,200,graph.text)
        self.assertEqual(graph.json()['summary']['verified_attack_paths'],0)
        validation=self.client.post(f'/api/r17.13/projects/{self.project_id}/ai/findings/validate',headers=self.headers)
        self.assertEqual(validation.status_code,200,validation.text)
        self.assertEqual(validation.json()['results'][0]['assurance'],'insufficient')

    def test_redteam_requires_model_ownership_and_loopback_endpoint(self):
        url=f'/api/r17.13/projects/{self.project_id}/ai/model-redteam'
        denied=self.client.post(url,headers=self.headers,json={'model':'llama3','endpoint':'http://127.0.0.1:11434','ownership_confirmation':'no'})
        self.assertEqual(denied.status_code,400)
        outside=self.client.post(url,headers=self.headers,json={'model':'llama3','endpoint':'http://example.com:11434','ownership_confirmation':'I OWN THIS LOCAL MODEL'})
        self.assertEqual(outside.status_code,400)

    def test_workflows_require_authenticated_project_access(self):
        self.client.cookies.clear()
        response=self.client.post(f'/api/r17.13/projects/{self.project_id}/ai/attack-paths')
        self.assertEqual(response.status_code,401)
