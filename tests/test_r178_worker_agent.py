import asyncio, unittest
from unittest.mock import patch
from backend.app import worker_agent_r178 as agent
from backend.app.automation_r178 import worker_proxy_signature,validate_object_instance,PluginContractError
from backend.app.worker_gateway_r178 import _ALLOWED

class WorkerAgentTests(unittest.IsolatedAsyncioTestCase):
    def lease(self,kind='r8.tcp_assessment',asset=None,payload=None):
        return {'job_id':'job','job_type':kind,'asset':asset or {'id':1,'asset_type':'domain','identifier':'assess.example.test','scope_status':'authorized','relationship':'in_scope'},'payload':payload or {'ports':[443]},'approved_scope':['assess.example.test'],'authorization_expires':'2099-01-01'}

    async def test_rejects_unregistered_job_types(self):
        with self.assertRaises(PermissionError): await agent.execute_claimed_job(self.lease('r17.plugin_execute'))

    async def test_requires_exact_authorized_asset(self):
        lease=self.lease(asset={'id':1,'asset_type':'domain','identifier':'assess.example.test','scope_status':'unverified','relationship':'in_scope'})
        with self.assertRaises(PermissionError): await agent.execute_claimed_job(lease)

    async def test_tcp_connect_pins_dns_and_never_sends_application_payload(self):
        class Writer:
            def __init__(self): self.closed=False
            def get_extra_info(self,name): return None
            def close(self): self.closed=True
            async def wait_closed(self): return None
        writer=Writer()
        async def fake_open(ip,port,**kwargs): return None,writer
        with patch.object(agent.socket,'getaddrinfo',return_value=[(2,1,6,'',('93.184.216.34',0))]),patch.object(agent.asyncio,'open_connection',side_effect=fake_open) as opened:
            result=await agent.tcp_connect_assessment(self.lease())
        self.assertEqual(result['observations'][0]['state'],'open')
        self.assertEqual(opened.call_args.args,('93.184.216.34',443))
        self.assertIn('no application payload',result['observations'][0]['method'].lower())
        self.assertTrue(writer.closed)

    async def test_tcp_worker_rejects_loopback_dns(self):
        with patch.object(agent.socket,'getaddrinfo',return_value=[(2,1,6,'',('127.0.0.1',0))]):
            with self.assertRaises(PermissionError): await agent.tcp_connect_assessment(self.lease())

    async def test_http_worker_rejects_host_mismatch_and_unsafe_methods(self):
        lease=self.lease('r7.safe_http_request',payload={'url':'https://outside.example.test/','method':'GET'})
        with self.assertRaises(PermissionError): await agent.safe_http_request(lease)
        lease['payload']={'url':'https://assess.example.test/','method':'POST'}
        with self.assertRaises(ValueError): await agent.safe_http_request(lease)

    def test_mtls_gateway_signature_binds_fingerprint_timestamp_and_route(self):
        fp='a'*64; secret='worker-proxy-secret-'*3; ts=1800000000; path='/api/r17.8/workers/claim'
        sig=worker_proxy_signature(secret,fp,ts,path)
        self.assertEqual(sig,worker_proxy_signature(secret,fp,ts,path))
        self.assertNotEqual(sig,worker_proxy_signature(secret,'b'*64,ts,path))
        self.assertNotEqual(sig,worker_proxy_signature(secret,fp,ts,path+'/other'))
        self.assertTrue(_ALLOWED.fullmatch(path)); self.assertFalse(_ALLOWED.fullmatch('/api/r17.2/projects/1/jobs'))

    def test_plugin_input_and_output_schemas_validate_nested_values(self):
        schema={'type':'object','properties':{'metadata':{'type':'object','properties':{'name':{'type':'string','maxLength':20}},'required':['name'],'additionalProperties':False},'ports':{'type':'array','maxItems':3,'items':{'type':'integer'}}},'required':['metadata','ports'],'additionalProperties':False}
        validate_object_instance({'metadata':{'name':'demo'},'ports':[80,443]},schema)
        with self.assertRaises(PluginContractError): validate_object_instance({'metadata':{'name':'demo','extra':'x'},'ports':[80]},schema)
        with self.assertRaises(PluginContractError): validate_object_instance({'metadata':{'name':'demo'},'ports':['443']},schema)

    def test_worker_transport_requires_https_and_token(self):
        with self.assertRaises(ValueError): agent.SentinelWorkerAgent('http://127.0.0.1:3210','x','cert','key','ca','worker')
        with self.assertRaises(ValueError): agent.SentinelWorkerAgent('https://127.0.0.1:3210','','cert','key','ca','worker')

if __name__=='__main__': unittest.main()
