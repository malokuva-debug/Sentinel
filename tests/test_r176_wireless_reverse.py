import json, unittest
from unittest.mock import patch
from backend.app import wireless_r9 as w
from backend.app import code_security_r12 as c

class R176WirelessTests(unittest.TestCase):
 def test_capture_metadata_validation(self):
  pcap=b'\xd4\xc3\xb2\xa1'+bytes([2,0,4,0])+bytes(16)
  self.assertEqual(w.validate_capture_metadata(pcap,'lab.pcap')['format'],'pcap')
  with self.assertRaises(ValueError): w.validate_capture_metadata(b'bad','bad.pcap')
 def test_pcapng_short_header_flagged(self):
  x=w.validate_capture_metadata(b'\x0a\x0d\x0d\x0a'+bytes(30),'x.pcapng')
  self.assertTrue(x['truncated_or_malformed'])
 def test_driver_firmware_inventory_handles_empty_sysfs(self):
  with patch.object(w.os.path,'isdir',return_value=False):
   self.assertEqual(w.firmware_and_driver_inventory()['devices'],[])
 def test_gatt_requires_existing_connected_resolved_device(self):
  with patch.object(w,'bluetooth_services',return_value={'status':'ok','properties':{'Connected':'no','ServicesResolved':'no'},'advertised_services':[]}):
   x=w.bluetooth_gatt_inventory('11:22:33:44:55:66')
  self.assertEqual(x['status'],'not_available'); self.assertEqual(x['gatt_services'],[])

class R176CodeTests(unittest.TestCase):
 def test_all_requested_language_families_have_findings(self):
  files=[{'path':'x.js','content':'eval(userInput)'},{'path':'x.ts','content':'eval(x)'},{'path':'X.java','content':'Runtime.getRuntime().exec(cmd);'},{'path':'x.c','content':'strcpy(dst,src);'},{'path':'x.cpp','content':'sprintf(buf,fmt);'},{'path':'x.go','content':'exec.Command("sh", "-c", input)'},{'path':'x.rs','content':'Command::new("sh")'},{'path':'x.cs','content':'new BinaryFormatter()'},{'path':'x.py','content':'eval(x)'}]
  r=c.analyze_source_r176(files)
  self.assertTrue({'python','javascript','typescript','java','c','cpp','go','rust','csharp'}.issubset(set(r['supported_languages'])))
  self.assertTrue(any(f['rule_id']=='java.runtime_exec' for f in r['findings']))
  self.assertFalse(any(f['rule_id']=='python.eval' and f['path']=='x.js' for f in r['findings']))
  self.assertTrue(all('confidence' in f and 'line' in f for f in r['findings']))
 def test_false_positive_suppression_is_explicit(self):
  f=[{'path':'a.py','content':'eval(x)'}]
  x=c.analyze_source_r176(f,[{'rule_id':'python.eval','path':'a.py','line':1,'reason':'reviewed test fixture'}])
  self.assertEqual(x['findings'][0]['status'],'false_positive_suppressed')
  self.assertEqual(x['summary']['high'],0)
 def test_cyclonedx_and_spdx_validation(self):
  cd=c.validate_sbom({'bomFormat':'CycloneDX','specVersion':'1.5','version':1,'components':[{'name':'lib','version':'1'}]})
  self.assertTrue(cd['valid']); self.assertEqual(cd['component_count'],1)
  sp=c.validate_sbom({'spdxVersion':'SPDX-2.3','SPDXID':'SPDXRef-DOCUMENT','name':'sample','packages':[{'name':'lib','SPDXID':'SPDXRef-lib','licenseConcluded':'MIT'}]})
  self.assertTrue(sp['valid']); self.assertIn('MIT',sp['license_inventory'])
 def test_lockfile_transitive_records(self):
  x=c.parse_lockfiles({'package-lock.json':json.dumps({'packages':{'':{},'node_modules/a':{'version':'1.0'},'node_modules/a/node_modules/b':{'version':'2.0'}}})})
  self.assertEqual(len(x),2); self.assertTrue(any(v['dependency_depth']=='transitive' for v in x))
 def test_firmware_filesystem_signature(self):
  x=c.inspect_firmware_r176(b'prefixhsqs'+bytes(100),'rootfs.img')
  self.assertTrue(any(v['filesystem']=='SquashFS' for v in x['filesystem_signatures']))
  self.assertFalse(x['extraction_performed'])
 def test_firmware_embedded_package_inventory_without_extraction(self):
  b=__import__('io').BytesIO()
  import zipfile
  with zipfile.ZipFile(b,'w') as z:
   z.writestr('etc/os-release','NAME=LabOS\nVERSION_ID=1.2')
   z.writestr('var/lib/dpkg/status','Package: openssl\nVersion: 3.0.1\nStatus: install ok installed\n')
  pkgs=c.firmware_package_inventory(b.getvalue())
  self.assertTrue(any(p['name']=='openssl' and p['version']=='3.0.1' for p in pkgs))
 def test_reverse_analysis_fails_closed_without_sandbox(self):
  with patch.object(c,'reverse_tool_inventory',return_value={}):
   with patch('shutil.which',return_value=None): x=c.reverse_analyze_sample(b'benign sample','sample.bin')
  self.assertEqual(x['status'],'sandbox_unavailable'); self.assertFalse(x['sample_executed'])

if __name__=='__main__': unittest.main()
