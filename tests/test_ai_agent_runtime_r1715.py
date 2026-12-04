import asyncio, hashlib, json, os, unittest
import httpx
from backend.app import ai_agent_runtime_r1715 as runtime

DIGEST = 'a' * 64

class AgentRuntimeTests(unittest.TestCase):
    def test_loopback_only_endpoint(self):
        self.assertEqual(runtime.loopback_base('http://127.0.0.1:11434'), 'http://127.0.0.1:11434')
        for endpoint in ('https://127.0.0.1:11434', 'http://localhost:11434', 'http://192.168.1.2:11434', 'http://127.0.0.1:11434/proxy'):
            with self.assertRaises(ValueError): runtime.loopback_base(endpoint)

    def test_secret_redaction(self):
        value = runtime.redact_text('token=abc123456789012345 sk-abcdefghijklmnop AKIA1234567890ABCDEF')
        self.assertNotIn('abc123456789012345', value)
        self.assertNotIn('sk-abcdefghijklmnop', value)
        self.assertNotIn('AKIA1234567890ABCDEF', value)

    def test_worker_is_one_shot_and_fixed_task_only(self):
        result = runtime.run_disposable_worker('asset_inventory', {'assets':[{'asset_type':'web'}], 'relationships':[]})
        self.assertEqual(result['asset_count'], 1)
        self.assertFalse(result['live_discovery_performed'])
        with self.assertRaises(RuntimeError): runtime.run_disposable_worker('shell_exec', {})

    def test_runtime_reports_process_not_network_sandbox(self):
        data = runtime.runtime_capabilities()
        self.assertEqual(data['worker']['mode'], 'one_shot_subprocess')
        self.assertFalse(data['worker']['network_namespace_isolation'])
        self.assertFalse(data['worker']['shell_access'])

    def test_model_identity_pin_and_annotation(self):
        calls=[]
        def handler(request):
            calls.append(request)
            if request.url.path == '/api/tags':
                return httpx.Response(200, json={'models':[{'name':'qwen2.5:7b','digest':DIGEST}]})
            body=json.loads(request.content)
            self.assertEqual(body['stream'], False)
            self.assertEqual(body['format'], 'json')
            self.assertNotIn('tools', body)
            return httpx.Response(200, json={'response':json.dumps({'observations':['Evidence is incomplete.'],'remediation_notes':['Review manually.'],'uncertainties':['No live validation.']})})
        transport=httpx.MockTransport(handler)
        async def go():
            return await runtime.annotate_with_local_model('web_api_review', {'finding_count':1},
                [{'id':1,'title':'Token=verysecretvalue123456','summary':'Header absent','asset':'app.test','severity':'medium','status':'open'}],
                endpoint='http://127.0.0.1:11434', model='qwen2.5:7b', expected_digest=DIGEST, transport=transport)
        result=asyncio.run(go())
        self.assertEqual(result['model_digest'], DIGEST)
        self.assertEqual(result['annotation']['observations'][0], 'Evidence is incomplete.')
        prompt=json.loads(calls[1].content)['prompt']
        self.assertNotIn('verysecretvalue123456', prompt)
        self.assertNotIn('supersecretvalue12345', prompt)
        self.assertEqual(len(calls), 2)

    def test_digest_mismatch_fails_closed(self):
        transport=httpx.MockTransport(lambda request: httpx.Response(200,json={'models':[{'name':'model:latest','digest':'b'*64}]}))
        async def go():
            await runtime.verify_model_identity('http://127.0.0.1:11434','model:latest',DIGEST,transport=transport)
        with self.assertRaises(RuntimeError): asyncio.run(go())

if __name__ == '__main__': unittest.main()
