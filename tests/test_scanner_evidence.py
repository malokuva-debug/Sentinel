import tempfile, unittest, hashlib
from pathlib import Path
from backend.app import db
from backend.app.scanner import ScanManager

class SharedEvidenceTests(unittest.IsolatedAsyncioTestCase):
 async def asyncSetUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.old=db.DB_PATH; db.DB_PATH=Path(self.tmp.name)/'sentinel.db'; await db.init_db()
 async def asyncTearDown(self):
  db.DB_PATH=self.old; self.tmp.cleanup()
 async def test_scan_finding_is_linked_to_shared_asset_and_evidence(self):
  target_id=await db.execute("INSERT INTO targets(name,url,host,authorization) VALUES('approved','https://approved.test','approved.test','document:1')")
  asset_id=await db.execute("INSERT INTO assets(asset_type,identifier,display_name,source,scope_status,attributes) VALUES('web','approved.test','approved','test','authorized','{}')")
  scan_id='scan-evidence-test'; await db.execute('INSERT INTO scans(id,target_id,status,modules) VALUES(?,?,?,?)',(scan_id,target_id,'queued','["dns"]'))
  class FakeManager(ScanManager):
   async def run_module(self,*args): return [{'severity':'info','title':'Test observation','detail':'Observed header','evidence':'Header: x-test'}]
  manager=FakeManager(); await manager.run(scan_id,target_id,'https://approved.test','approved.test',['dns'])
  finding=(await db.rows('SELECT id FROM findings WHERE scan_id=?',(scan_id,)))[0]
  evidence=(await db.rows('SELECT * FROM evidence WHERE scan_id=?',(scan_id,)))[0]
  self.assertEqual(evidence['asset_id'],asset_id); self.assertEqual(evidence['finding_id'],finding['id'])
  self.assertEqual(evidence['content_sha256'],hashlib.sha256(b'Header: x-test').hexdigest())
  self.assertEqual(evidence['evidence_type'],'scanner_observation')
