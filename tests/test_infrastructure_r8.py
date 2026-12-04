import unittest, socket
from unittest.mock import patch, AsyncMock
from backend.app import infrastructure_r8 as r8

class R8InfrastructureHelperTests(unittest.TestCase):
 def test_port_allowlist_and_bounds(self):
  self.assertEqual(r8.validate_ports([443,22]),[22,443])
  for ports in ([],[4444],[22,22],['22'],list(range(1,34))):
   with self.assertRaises(ValueError): r8.validate_ports(ports)
 def test_service_catalog_covers_required_categories(self):
  cats={r8.classify_port(p)['category'] for p in (22,21,445,2049,3389,443,53,110,5432,389,1194,6443)}
  self.assertTrue({'ssh','ftp','smb','nfs','remote-access','https','dns','mail','database','directory','vpn','kubernetes'}<=cats)
 def test_cloud_metadata_and_local_addresses_rejected(self):
  with patch.object(r8.socket,'getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('169.254.169.254',0))]):
   with self.assertRaisesRegex(ValueError,'metadata|link-local'): r8.safe_addresses('metadata.test')
  with patch.object(r8.socket,'getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',0))]):
   with self.assertRaises(ValueError): r8.safe_addresses('localhost')
 def test_adapter_catalog_never_advertises_write_operations(self):
  for item in r8.adapter_status().values(): self.assertFalse(item['writes'])
 def test_database_inventory_ports_are_standard(self):
  self.assertEqual(r8.PORT_SERVICES[5432][0],'postgresql')
  self.assertEqual(r8.PORT_SERVICES[27017][0],'mongodb')
  self.assertEqual(r8.PORT_SERVICES[6379][0],'redis')

 def test_windows_audit_uses_fixed_readonly_powershell_and_parses_results(self):
  payload={'firewall':[{'Name':'Public','Enabled':False}],'smb':{'EnableSMB1Protocol':True,'RequireSecuritySignature':False},'rdp_disabled':0,'administrators':[],'remote_services':[]}
  proc=type('P',(),{'returncode':0,'stdout':__import__('json').dumps(payload)})()
  with patch.object(r8.platform,'system',return_value='Windows'), patch.object(r8.subprocess,'run',return_value=proc) as run:
   report=r8.local_windows_audit()
  self.assertEqual(report['mode'],'read-only')
  checks={x['check'] for x in report['findings']}
  self.assertTrue({'firewall_Public','smb1_enabled','smb_signing_not_required','rdp_enabled'}<=checks)
  args,kwargs=run.call_args
  self.assertFalse(kwargs['shell']); self.assertEqual(args[0][0],'powershell.exe')
  self.assertIn('Get-NetFirewallProfile',args[0][-1]); self.assertNotIn('Set-NetFirewallProfile',args[0][-1])

class R8NetworkProbeIntegrationTests(unittest.IsolatedAsyncioTestCase):
 async def test_tcp_observation_connects_to_local_fixture_without_payload(self):
  import asyncio
  accepted=[]
  async def handler(reader,writer):
   accepted.append(True)
   try: await asyncio.wait_for(reader.read(1),0.15)
   except asyncio.TimeoutError: pass
   writer.close(); await writer.wait_closed()
  server=await asyncio.start_server(handler,'127.0.0.1',0)
  port=server.sockets[0].getsockname()[1]
  try:
   with patch.object(r8,'safe_addresses',return_value=['127.0.0.1']):
    result=await r8.observe_tcp('fixture.internal',port)
   self.assertEqual(result['state'],'open'); self.assertEqual(len(accepted),1)
  finally:
   server.close(); await server.wait_closed()

if __name__=='__main__': unittest.main()
