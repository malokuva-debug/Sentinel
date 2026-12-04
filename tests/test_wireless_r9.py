import os, unittest, tempfile, datetime, asyncio, hashlib
from pathlib import Path
from unittest.mock import patch
os.environ['SENTINEL_TESTING']='1'
from fastapi.testclient import TestClient
from backend.app import wireless_r9 as r9
from backend.app import db, main

class R9HelperTests(unittest.TestCase):
 def test_hardware_inventory_gracefully_handles_missing_tools(self):
  with patch.object(r9.shutil,'which',return_value=None):
   result=r9.hardware_inventory()
  self.assertEqual(result['wifi_adapters'],[])
  self.assertEqual(result['bluetooth_controllers'],[])
  self.assertEqual(result['summary']['sdr_candidate_count'],0)
  self.assertIn('not treated as a verified',result['limitations'][0].lower())
 def test_unsupported_chipset_not_claimed_supported(self):
  with patch.object(r9.os.path,'isdir',return_value=True), patch.object(r9.os,'listdir',return_value=['wlan0']), patch.object(r9.os.path,'exists',side_effect=lambda p: p.endswith('/wireless')):
   result=r9.hardware_inventory()
  self.assertEqual(result['wifi_adapters'][0]['chipset'],'unknown')
  self.assertEqual(result['wifi_adapters'][0]['packet_injection']['status'],'unknown')
 def test_monitor_mode_is_only_driver_reported(self):
  with patch.object(r9.shutil,'which',side_effect=lambda x:'/usr/sbin/iw' if x=='iw' else None), patch.object(r9.subprocess,'run',return_value=type('P',(),{'returncode':0,'stdout':'Supported interface modes:\n * managed\n * monitor\n','stderr':''})()):
   with patch.object(r9.os.path,'isdir',return_value=False): result=r9.hardware_inventory()
  self.assertEqual(result['wifi_adapters'],[])
  self.assertEqual(result['tools']['iw']['available'],True)
 def test_wifi_security_fields_are_derived_only_from_advertisement(self):
  def fake_run(argv,timeout=8,limit=200000):
   if argv[0]=='nmcli': return {'status':'ok','stdout':r'yes:Lab:AA\:BB\:CC\:DD\:EE\:FF:6:2437 MHz:54 Mbit/s:80:WPA2 PSK CCMP'}
   return {'status':'unavailable','reason':'iw unavailable'}
  with patch('backend.app.wireless_r9.shutil.which',return_value='/usr/bin/nmcli'), patch('backend.app.wireless_r9.run',new=fake_run):
   result=r9.wifi_inventory()
  self.assertEqual(result['observations'][0]['authentication_mode'],'personal (advertised)')
  self.assertEqual(result['observations'][0]['encryption'],'CCMP')
  self.assertEqual(result['observations'][0]['channel_utilization'],'unknown')
 def test_capture_signature_and_size_validation(self):
  with self.assertRaises(ValueError): r9.analyze_capture(b'not a capture','bad.pcap')
  with self.assertRaises(ValueError): r9.analyze_capture(b'x'*(r9.MAX_CAPTURE_BYTES+1),'huge.pcap')
 def test_capture_analysis_reports_tshark_unavailable_without_claiming_parsed(self):
  data=b'\xd4\xc3\xb2\xa1'+bytes([2,0,4,0])+b'\x00'*16
  with patch.object(r9.shutil,'which',return_value=None): result=r9.analyze_capture(data,'fixture.pcap')
  self.assertEqual(result['status'],'unavailable'); self.assertNotIn('frame_count',result)
 def test_offline_iq_fft_validation_and_spectrum_bins(self):
  result=r9.analyze_iq_u8(bytes([128,128])*256,2400000,100000000)
  self.assertEqual(result['samples_analyzed'],256)
  self.assertEqual(result['status'],'ok'); self.assertEqual(len(result['spectrum_bins']),256); self.assertIn('no RF transmission',result['analysis'])
  with self.assertRaises(ValueError): r9.analyze_iq_u8(b'bad',2400000,100000000)
  with self.assertRaises(ValueError): r9.analyze_iq_u8(bytes(512),0,100000000)
 def test_rtl_sdr_receive_adapter_is_bounded_and_shell_free(self):
  with patch.object(r9.shutil,'which',return_value=None):
   self.assertEqual(r9.capture_rtl_sdr('SERIAL-01',1000000,100000000)['status'],'unavailable')
  with self.assertRaises(ValueError): r9.capture_rtl_sdr('serial;bad',1000000,100000000)
  fake=type('P',(),{'returncode':0,'stdout':bytes([128,128])*256,'stderr':b''})()
  with patch.object(r9.shutil,'which',return_value='/usr/bin/rtl_sdr'), patch.object(r9.subprocess,'run',return_value=fake) as run_mock:
   result=r9.capture_rtl_sdr('SERIAL-01',1000000,100000000)
  self.assertEqual(result['status'],'ok'); self.assertTrue(result['receive_only'])
  args,kwargs=run_mock.call_args; self.assertIn('SERIAL-01',args[0]); self.assertFalse(kwargs['shell']); self.assertEqual(args[0][-1],'-')
 def test_bluez_service_parser_validates_mac(self):
  with self.assertRaises(ValueError): r9.bluetooth_services('not-a-mac')

class R9ApiTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory(); self.old_db=db.DB_PATH; self.old_main_db=main.DB_PATH; self.old_data=main.DATA_DIR; self.old_key=main.REVIEWER_KEY
  db.DB_PATH=Path(self.temp.name)/'sentinel.db'; main.DB_PATH=db.DB_PATH; main.DATA_DIR=Path(self.temp.name); main.REVIEWER_KEY='r9-test-reviewer-key'
  self.client=TestClient(main.app); self.client.__enter__()
  expiry=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
  self.did=asyncio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('r9.pdf','/tmp/r9.pdf','e'*64,'radio.test','Client','R9-01',expiry,'Uploader','approved')))
  p=self.client.post('/api/r5/projects',json={'name':'R9 lab','client':'Client','assessment_type':'wireless','authorization_document_id':self.did,'scope':['radio.test'],'status':'active'})
  self.assertEqual(p.status_code,200,p.text); self.pid=p.json()['id']
  reg=self.client.post(f'/api/r9/projects/{self.pid}/assets/register',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'device_kind':'wifi','exact_identifier':'AA:BB:CC:DD:EE:FF','reviewer':'Independent Reviewer'})
  self.assertEqual(reg.status_code,200,reg.text); self.aid=reg.json()['asset_id']
 def tearDown(self):
  self.client.__exit__(None,None,None); db.DB_PATH=self.old_db; main.DB_PATH=self.old_main_db; main.DATA_DIR=self.old_data; main.REVIEWER_KEY=self.old_key; self.temp.cleanup()
 def test_r9_hardware_wifi_and_sdr_routes_handle_missing_tools(self):
  with patch('backend.app.wireless_r9.shutil.which',return_value=None):
   self.assertEqual(self.client.get('/api/r9/hardware').status_code,200)
   wifi=self.client.get('/api/r9/wifi'); self.assertEqual(wifi.status_code,200); self.assertEqual(wifi.json()['status'],'unavailable')
   self.assertEqual(self.client.get('/api/r9/sdr').status_code,200)
 def test_permission_denial_exact_device_and_explicit_confirmation(self):
  no_permission=self.client.post(f'/api/r9/projects/{self.pid}/wifi/record',json={'asset_id':self.aid,'operation':'wifi_inventory','operator':'Tester','confirmation':'RECORD WIFI INVENTORY AA:BB:CC:DD:EE:FF'})
  self.assertEqual(no_permission.status_code,403)
  grant=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':self.aid,'device_kind':'wifi','exact_identifier':'AA:BB:CC:DD:EE:FF','operations':['wifi_inventory'],'reviewer':'Independent Reviewer'})
  self.assertEqual(grant.status_code,200,grant.text)
  wrong=self.client.post(f'/api/r9/projects/{self.pid}/wifi/record',json={'asset_id':self.aid,'operation':'wifi_inventory','operator':'Tester','confirmation':'wrong'})
  self.assertEqual(wrong.status_code,400)
 def test_reviewer_uploader_cannot_register_and_wrong_key_denied(self):
  bad=self.client.post(f'/api/r9/projects/{self.pid}/assets/register',headers={'X-Sentinel-Reviewer-Key':'bad'},json={'device_kind':'bluetooth','exact_identifier':'00:11:22:33:44:55','reviewer':'Independent Reviewer'})
  self.assertEqual(bad.status_code,403)
  same=self.client.post(f'/api/r9/projects/{self.pid}/assets/register',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'device_kind':'bluetooth','exact_identifier':'00:11:22:33:44:55','reviewer':'Uploader'})
  self.assertEqual(same.status_code,403)
 def test_revoked_and_expired_document_denied(self):
  asyncio.run(db.execute("UPDATE authorization_documents SET status='revoked' WHERE id=?",(self.did,)))
  r=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':self.aid,'device_kind':'wifi','exact_identifier':'AA:BB:CC:DD:EE:FF','operations':['wifi_inventory'],'reviewer':'Independent Reviewer'})
  self.assertEqual(r.status_code,403)
 def test_permission_revocation_blocks_action(self):
  grant=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':self.aid,'device_kind':'wifi','exact_identifier':'AA:BB:CC:DD:EE:FF','operations':['wifi_inventory'],'reviewer':'Independent Reviewer'})
  self.assertEqual(grant.status_code,200)
  pid=grant.json()['permission_ids'][0]
  rev=self.client.post(f'/api/r9/projects/{self.pid}/permissions/{pid}/revoke',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},data={'reviewer':'Independent Reviewer','notes':'Test revoke'})
  self.assertEqual(rev.status_code,200)
  denied=self.client.post(f'/api/r9/projects/{self.pid}/wifi/record',json={'asset_id':self.aid,'operation':'wifi_inventory','operator':'Tester','confirmation':'RECORD WIFI INVENTORY AA:BB:CC:DD:EE:FF'})
  self.assertEqual(denied.status_code,403)
 def test_unsupported_operation_and_out_of_project_asset_denied(self):
  bad=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':self.aid,'device_kind':'wifi','exact_identifier':'AA:BB:CC:DD:EE:FF','operations':['gatt_write'],'reviewer':'Independent Reviewer'})
  self.assertEqual(bad.status_code,400)
  out=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':99999,'device_kind':'wifi','exact_identifier':'AA:BB:CC:DD:EE:FF','operations':['wifi_inventory'],'reviewer':'Independent Reviewer'})
  self.assertEqual(out.status_code,403)
 def test_wifi_cached_observation_recorded_and_security_review_audited(self):
  grant=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':self.aid,'device_kind':'wifi','exact_identifier':'AA:BB:CC:DD:EE:FF','operations':['wifi_inventory','wifi_security_review'],'reviewer':'Independent Reviewer'})
  self.assertEqual(grant.status_code,200,grant.text)
  fake={'status':'ok','observations':[{'bssid':'AA:BB:CC:DD:EE:FF','ssid':'LabNet','channel':'6','frequency':'2437 MHz','signal':'80','security':'WEP','authentication_mode':'unknown','channel_utilization':'not available'}]}
  with patch('backend.app.wireless_r9.wifi_inventory',return_value=fake):
   record=self.client.post(f'/api/r9/projects/{self.pid}/wifi/record',json={'asset_id':self.aid,'operation':'wifi_inventory','operator':'Tester','confirmation':'RECORD WIFI INVENTORY AA:BB:CC:DD:EE:FF'})
   self.assertEqual(record.status_code,200,record.text)
   review=self.client.post(f'/api/r9/projects/{self.pid}/wifi/security-review',json={'asset_id':self.aid,'operation':'wifi_security_review','operator':'Tester','confirmation':'REVIEW WIFI SECURITY AA:BB:CC:DD:EE:FF','details':{'wps':'enabled','api_token':'must-not-persist'}})
  self.assertEqual(review.status_code,200,review.text); self.assertEqual(review.json()['issues'][0]['severity'],'critical')
  self.assertEqual(asyncio.run(db.rows('SELECT COUNT(*) n FROM r9_device_activity'))[0]['n'],2)
  self.assertEqual(asyncio.run(db.rows('SELECT COUNT(*) n FROM r9_wifi_observations'))[0]['n'],1)
  wifi_evidence=asyncio.run(db.rows("SELECT evidence_json FROM r8_observations WHERE check_id='r9_wifi_security_review'"))[0]['evidence_json']
  self.assertNotIn('must-not-persist',wifi_evidence); self.assertIn('[REDACTED]',wifi_evidence)
 def test_capture_requires_permission_and_explicit_confirmation(self):
  cap=self.client.post(f'/api/r9/projects/{self.pid}/assets/register',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'device_kind':'capture','exact_identifier':'radio.test','reviewer':'Independent Reviewer'})
  self.assertEqual(cap.status_code,200,cap.text); aid=cap.json()['asset_id']
  data={'asset_id':str(aid),'operator':'Tester','confirmation':'ANALYZE CAPTURE radio.test'}
  denied=self.client.post(f'/api/r9/projects/{self.pid}/captures/analyze',data=data,files={'capture':('x.pcap',b'\xd4\xc3\xb2\xa1'+bytes([2,0,4,0])+b'\x00'*16,'application/octet-stream')})
  self.assertEqual(denied.status_code,403)
  grant=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':aid,'device_kind':'capture','exact_identifier':'radio.test','operations':['capture_analyze'],'reviewer':'Independent Reviewer'})
  self.assertEqual(grant.status_code,200,grant.text)
  bad=self.client.post(f'/api/r9/projects/{self.pid}/captures/analyze',data={**data,'confirmation':'wrong'},files={'capture':('x.pcap',b'\xd4\xc3\xb2\xa1'+bytes([2,0,4,0])+b'\x00'*16,'application/octet-stream')})
  self.assertEqual(bad.status_code,400)
  with patch('backend.app.wireless_r9.analyze_capture',return_value={'status':'ok','sha256':hashlib.sha256(b'\xd4\xc3\xb2\xa1'+bytes([2,0,4,0])+b'\x00'*16).hexdigest(),'frame_count':0,'analysis':'fixture'}):
   saved=self.client.post(f'/api/r9/projects/{self.pid}/captures/analyze',data=data,files={'capture':('x.pcap',b'\xd4\xc3\xb2\xa1'+bytes([2,0,4,0])+b'\x00'*16,'application/octet-stream')})
  self.assertEqual(saved.status_code,200,saved.text)
  cid=saved.json()['capture_id']
  download=self.client.get(f'/api/r9/projects/{self.pid}/captures/{cid}/download')
  self.assertEqual(download.status_code,200); self.assertEqual(download.content,b'\xd4\xc3\xb2\xa1'+bytes([2,0,4,0])+b'\x00'*16)
 def test_gatt_adapter_unavailable_is_audited_without_interaction(self):
  bt=self.client.post(f'/api/r9/projects/{self.pid}/assets/register',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'device_kind':'bluetooth','exact_identifier':'11:22:33:44:55:66','reviewer':'Independent Reviewer'})
  grant=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':bt.json()['asset_id'],'device_kind':'bluetooth','exact_identifier':'11:22:33:44:55:66','operations':['gatt_read'],'reviewer':'Independent Reviewer'})
  self.assertEqual(grant.status_code,200,grant.text)
  r=self.client.post(f'/api/r9/projects/{self.pid}/bluetooth/action',json={'asset_id':bt.json()['asset_id'],'operation':'gatt_read','operator':'Tester','confirmation':'GATT_READ 11:22:33:44:55:66'})
  self.assertEqual(r.status_code,501)
  self.assertTrue(any(x['event']=='r9.bluetooth.gatt_unavailable' for x in asyncio.run(db.rows('SELECT event FROM audit'))))
 def test_sdr_iq_analysis_requires_approved_exact_device_and_confirmation(self):
  reg=self.client.post(f'/api/r9/projects/{self.pid}/assets/register',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'device_kind':'sdr','exact_identifier':'RTL-SDR-UNIT-01','reviewer':'Independent Reviewer'})
  self.assertEqual(reg.status_code,200,reg.text); aid=reg.json()['asset_id']
  files={'iq_file':('samples.iq',bytes([128,128])*256,'application/octet-stream')}
  form={'asset_id':str(aid),'operator':'Tester','confirmation':'ANALYZE SDR IQ RTL-SDR-UNIT-01','sample_rate_hz':'2400000','center_frequency_hz':'100000000'}
  denied=self.client.post(f'/api/r9/projects/{self.pid}/sdr/analyze-iq',data=form,files=files)
  self.assertEqual(denied.status_code,403)
  grant=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':aid,'device_kind':'sdr','exact_identifier':'RTL-SDR-UNIT-01','operations':['sdr_receive_analysis'],'reviewer':'Independent Reviewer'})
  self.assertEqual(grant.status_code,200,grant.text)
  bad=self.client.post(f'/api/r9/projects/{self.pid}/sdr/analyze-iq',data={**form,'confirmation':'wrong'},files=files)
  self.assertEqual(bad.status_code,400)
  ok=self.client.post(f'/api/r9/projects/{self.pid}/sdr/analyze-iq',data=form,files=files)
  self.assertEqual(ok.status_code,200,ok.text); self.assertEqual(len(ok.json()['spectrum_bins']),256)
 def test_live_rtl_sdr_capture_requires_exact_permission_and_confirmation(self):
  reg=self.client.post(f'/api/r9/projects/{self.pid}/assets/register',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'device_kind':'sdr','exact_identifier':'RTL-SDR-SERIAL-1','reviewer':'Independent Reviewer'})
  aid=reg.json()['asset_id']; payload={'asset_id':aid,'operation':'sdr_receive_analysis','operator':'Tester','confirmation':'CAPTURE SDR RECEIVE RTL-SDR-SERIAL-1','details':{'sample_rate_hz':1000000,'center_frequency_hz':100000000}}
  denied=self.client.post(f'/api/r9/projects/{self.pid}/sdr/receive',json=payload); self.assertEqual(denied.status_code,403)
  grant=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':aid,'device_kind':'sdr','exact_identifier':'RTL-SDR-SERIAL-1','operations':['sdr_receive_analysis'],'reviewer':'Independent Reviewer'})
  self.assertEqual(grant.status_code,200,grant.text)
  with patch('backend.app.wireless_r9.capture_rtl_sdr',return_value={'status':'ok','receive_only':True,'spectrum':{'spectrum_bins':[{'frequency_hz':100000000,'power_dbfs':-20}]}}):
   ok=self.client.post(f'/api/r9/projects/{self.pid}/sdr/receive',json=payload)
  self.assertEqual(ok.status_code,200,ok.text); self.assertFalse(ok.json()['transmit_enabled'])
 def test_authorization_expiry_denied(self):
  old=(datetime.date.today()-datetime.timedelta(days=1)).isoformat()
  asyncio.run(db.execute('UPDATE authorization_documents SET valid_until=? WHERE id=?',(old,self.did)))
  r=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':self.aid,'device_kind':'wifi','exact_identifier':'AA:BB:CC:DD:EE:FF','operations':['wifi_inventory'],'reviewer':'Independent Reviewer'})
  self.assertEqual(r.status_code,403)
 def test_disconnected_adapter_does_not_pair_or_connect(self):
  bt=self.client.post(f'/api/r9/projects/{self.pid}/assets/register',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'device_kind':'bluetooth','exact_identifier':'11:22:33:44:55:66','reviewer':'Independent Reviewer'})
  self.assertEqual(bt.status_code,200)
  grant=self.client.post(f'/api/r9/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'project_id':self.pid,'asset_id':bt.json()['asset_id'],'device_kind':'bluetooth','exact_identifier':'11:22:33:44:55:66','operations':['connect'],'reviewer':'Independent Reviewer'})
  self.assertEqual(grant.status_code,200)
  with patch('backend.app.wireless.bluetooth_action',new=__import__('unittest').mock.AsyncMock(side_effect=RuntimeError('bluetoothctl unavailable'))):
   r=self.client.post(f'/api/r9/projects/{self.pid}/bluetooth/action',json={'asset_id':bt.json()['asset_id'],'operation':'connect','operator':'Tester','confirmation':'CONNECT 11:22:33:44:55:66'})
  self.assertEqual(r.status_code,409)
  self.assertEqual(asyncio.run(db.rows('SELECT COUNT(*) n FROM r9_device_activity'))[0]['n'],0)

if __name__=='__main__': unittest.main()
