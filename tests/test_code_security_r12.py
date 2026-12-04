import io, json, tarfile, unittest, zipfile
from backend.app import code_security_r12 as r

class R12SourceTests(unittest.TestCase):
 def test_secret_values_masked(self):
  x=r.analyze_source([{'path':'app.py','content':'API_KEY="abcdefghijk123456"\n'}])
  self.assertTrue(x['secret_values_masked']); self.assertNotIn('abcdefghijk123456',json.dumps(x)); self.assertGreaterEqual(x['summary']['high'],1)
 def test_unquoted_secret_masked(self):
  x=r.analyze_source([{'path':'config.env','content':'API_TOKEN=supersecret123456'}]); self.assertNotIn('supersecret123456',json.dumps(x))
 def test_rules_and_lines(self):
  x=r.analyze_source([{'path':'a.py','content':'x=1\nsubprocess.run(cmd, shell=True)\n'}])
  self.assertTrue(any(f['rule_id']=='python.subprocess_shell' and f['line']==2 for f in x['findings']))
 def test_path_traversal_rejected(self):
  with self.assertRaises(ValueError): r.analyze_source([{'path':'../secret','content':'x'}])
 def test_source_size_limit(self):
  with self.assertRaises(ValueError): r.analyze_source([{'path':'x','content':'a'*(r.MAX_FILE_BYTES+1)}])
 def test_no_execution_claim(self): self.assertFalse(r.analyze_source([{'path':'a','content':'print(1)'}])['execution_performed'])

class R12DependencyTests(unittest.TestCase):
 def test_requirements_and_package_json(self):
  c=r.parse_dependencies({'requirements.txt':'requests==2.31.0\nflask>=2.0','package.json':'{"dependencies":{"react":"^18.0.0"}}'})
  self.assertEqual(len(c),3); self.assertEqual({x['ecosystem'] for x in c},{'pypi','npm'})
 def test_cyclonedx_and_diff(self):
  a=r.make_sbom([{'ecosystem':'pypi','name':'requests','version':'2.0'}]); b=r.make_sbom([{'ecosystem':'pypi','name':'requests','version':'3.0'},{'ecosystem':'npm','name':'react','version':'18'}])
  d=r.compare_sbom(a,b); self.assertEqual(d['summary'],{'added':1,'removed':0,'changed':1})
 def test_maven_go_cargo(self):
  c=r.parse_dependencies({'go.mod':'module x\nrequire example.com/lib v1.2.3','Cargo.toml':'[dependencies]\nserde = "1.0"','pom.xml':'<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId><version>1</version></dependency></dependencies></project>'})
  self.assertEqual(len(c),3)

class R12BinaryFirmwareTests(unittest.TestCase):
 def test_unknown_binary_hash_only(self):
  x=r.analyze_binary(b'plain sample binary string','unknown.bin'); self.assertEqual(x['format'],'unknown'); self.assertFalse(x['execution_performed'])
 def test_pe_header(self):
  b=bytearray(512); b[:2]=b'MZ'; b[0x3c:0x40]=(0x80).to_bytes(4,'little'); b[0x80:0x84]=b'PE\0\0'; b[0x84:0x86]=(0x8664).to_bytes(2,'little'); b[0x86:0x88]=(1).to_bytes(2,'little'); b[0x94:0x96]=(0).to_bytes(2,'little')
  x=r.analyze_binary(bytes(b)); self.assertEqual(x['format'],'PE'); self.assertEqual(x['architecture'],'x86_64')
 def test_zip_path_traversal_flagged(self):
  z=io.BytesIO()
  with zipfile.ZipFile(z,'w') as f:f.writestr('../etc/passwd','bad')
  x=r.inspect_firmware(z.getvalue(),'fw.zip'); self.assertTrue(any('traversal' in f['title'].lower() for f in x['findings'])); self.assertFalse(x['extracted'])
 def test_tar_links_flagged(self):
  z=io.BytesIO()
  with tarfile.open(fileobj=z,mode='w') as t:
   m=tarfile.TarInfo('link');m.type=tarfile.SYMTYPE;m.linkname='/etc/passwd';t.addfile(m)
  x=r.inspect_firmware(z.getvalue(),'fw.tar'); self.assertTrue(any('unsafe' in f['title'].lower() for f in x['findings']))
 def test_firmware_limit(self):
  with self.assertRaises(ValueError): r.inspect_firmware(b'x'*(50_000_001))

 def test_docker_save_archive_metadata(self):
  b=io.BytesIO()
  with tarfile.open(fileobj=b,mode='w') as t:
   manifest=json.dumps([{'Config':'config.json','RepoTags':['demo:latest'],'Layers':['layer.tar']}]).encode(); m=tarfile.TarInfo('manifest.json');m.size=len(manifest);t.addfile(m,io.BytesIO(manifest))
   cfg=json.dumps({'architecture':'amd64','os':'linux','config':{'User':'0','Env':['API_TOKEN=supersecret123'],'ExposedPorts':{'8080/tcp':{}}}}).encode();m=tarfile.TarInfo('config.json');m.size=len(cfg);t.addfile(m,io.BytesIO(cfg))
  x=r.analyze_container_image(b.getvalue()); self.assertEqual(x['format'],'docker-save'); self.assertIn('demo:latest',x['tags']); self.assertNotIn('supersecret123',json.dumps(x)); self.assertTrue(any('root' in f['title'].lower() for f in x['findings']))


class R12GitTests(unittest.TestCase):
 def test_git_review_is_snapshot_only(self):
  x=r.git_review([{'path':'.env','content':'TOKEN="abcdefghijk123456"'}],{'commits':[{'hash':'abc','author':'A','subject':'disable TLS verification'}],'diff':'+verify = False'}); self.assertEqual(x['review_mode'],'uploaded_snapshot_no_git_execution'); self.assertIn('.env',x['sensitive_paths']); self.assertNotIn('abcdefghijk123456',json.dumps(x)); self.assertTrue(x['commit_history'][0]['risk_indicators']); self.assertTrue(x['diff_risk_indicators'])

if __name__=='__main__': unittest.main()
