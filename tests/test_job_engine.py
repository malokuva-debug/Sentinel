import asyncio, tempfile, unittest
from unittest.mock import patch
from pathlib import Path
from backend.app import db
from backend.app.job_engine import JobEngine

class JobEngineTests(unittest.IsolatedAsyncioTestCase):
 async def asyncSetUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.old=db.DB_PATH; db.DB_PATH=Path(self.tmp.name)/'jobs.db'; await db.init_db(); self.engine=JobEngine()
 async def asyncTearDown(self):
  await self.engine.stop(); db.DB_PATH=self.old; self.tmp.cleanup()
 async def test_unavailable_broker_fails_without_package_changes(self):
  jid=await self.engine.submit('tool_install',{'tool_ids':['nmap'],'broker_available':False,'action':'install'}); await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),3)
  job=(await db.rows('SELECT status,error FROM jobs WHERE id=?',(jid,)))[0]
  self.assertEqual(job['status'],'failed'); self.assertIn('No package changes',job['error'])
 async def test_unregistered_tool_is_rejected_by_job_adapter(self):
  jid=await self.engine.submit('tool_install',{'tool_ids':['/bin/sh'],'broker_available':True}); await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),3)
  job=(await db.rows('SELECT status,error FROM jobs WHERE id=?',(jid,)))[0]
  self.assertEqual(job['status'],'failed'); self.assertIn('Unregistered tool',job['error'])
 async def test_installation_log_is_saved_as_hashed_artifact(self):
  import backend.app.job_engine as module
  old_data=module.DATA_DIR; module.DATA_DIR=Path(self.tmp.name)
  async def fake_install(packages,action,on_output):
   await on_output('apt: unpacking nmap\n')
   return {'ok':True,'returncode':0,'output':'apt: unpacking nmap\n'}
  try:
   with patch('backend.app.privileged_client.install_packages',side_effect=fake_install):
    jid=await self.engine.submit('tool_install',{'tool_ids':['nmap'],'broker_available':True,'action':'install'}); await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),3)
   artifact=(await db.rows('SELECT name,path,sha256 FROM job_artifacts WHERE job_id=?',(jid,)))[0]
   self.assertEqual(artifact['name'],'install.log'); self.assertTrue(Path(artifact['path']).is_file()); self.assertEqual(len(artifact['sha256']),64)
   result=(await db.rows('SELECT result FROM jobs WHERE id=?',(jid,)))[0]['result']; self.assertNotIn('output',result)
  finally: module.DATA_DIR=old_data

 async def test_queued_job_can_be_cancelled_before_execution(self):
  jid=await self.engine.submit('tool_install',{'tool_ids':['nmap'],'broker_available':True}); await self.engine.cancel(jid); await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),3)
  job=(await db.rows('SELECT status FROM jobs WHERE id=?',(jid,)))[0]
  self.assertEqual(job['status'],'cancelled')

# Keep the job engine's error classification contract explicit.
