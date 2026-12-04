"""Exercise shipped SQLite DDL using stdlib SQLite, independent of optional aiosqlite."""
import ast, sqlite3, unittest, tempfile, os
from pathlib import Path

DB_SOURCE=Path(__file__).resolve().parents[1]/'backend/app/db.py'
TREE=ast.parse(DB_SOURCE.read_text())
def literal(name):
 node=next(n for n in TREE.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in n.targets))
 if name=='MIGRATIONS':
  base=literal('BASE_SCHEMA')
  class Replace(ast.NodeTransformer):
   def visit_Name(self,n): return ast.copy_location(ast.Constant(base),n) if n.id=='BASE_SCHEMA' else n
  node.value=Replace().visit(node.value)
 return ast.literal_eval(node.value)

class R4MigrationTests(unittest.TestCase):
 def test_migrations_preserve_r3_rows_and_add_job_registry(self):
  migrations=literal('MIGRATIONS'); con=sqlite3.connect(':memory:'); con.execute('PRAGMA foreign_keys=ON')
  con.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,name TEXT,checksum TEXT)')
  for version,name,sql in sorted(migrations,key=lambda x:x[0]):
   if version in (4,5): continue
   for statement in sql.split(';'):
    if statement.strip(): con.execute(statement)
   con.execute('INSERT INTO schema_migrations VALUES(?,?,?)',(version,name,'test'))
  con.execute("INSERT INTO targets(name,url,host,authorization) VALUES('legacy','https://example.test','example.test','document:1')")
  # Apply R4 schema exactly as declared.
  sql=next(x[2] for x in migrations if x[0]==4)
  for statement in sql.split(';'):
   if statement.strip(): con.execute(statement)
  self.assertEqual(con.execute('SELECT name FROM targets').fetchone()[0],'legacy')
  tables={x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
  self.assertTrue({'jobs','tool_health','job_artifacts','assets','evidence','targets','wireless_assets'}<=tables)
  self.assertEqual(con.execute('PRAGMA foreign_key_check').fetchall(),[])
  con.close()
 def test_backup_restore_roundtrip_integrity(self):
  with tempfile.TemporaryDirectory() as d:
   src=sqlite3.connect(os.path.join(d,'source.db')); src.execute('CREATE TABLE sample(value TEXT)'); src.execute("INSERT INTO sample VALUES('preserved')"); src.commit()
   backup=sqlite3.connect(os.path.join(d,'backup.db')); src.backup(backup); backup.close(); src.close()
   restored=sqlite3.connect(os.path.join(d,'restored.db')); incoming=sqlite3.connect(os.path.join(d,'backup.db')); incoming.backup(restored)
   self.assertEqual(restored.execute('PRAGMA integrity_check').fetchone()[0],'ok')
   self.assertEqual(restored.execute('SELECT value FROM sample').fetchone()[0],'preserved')
   restored.close(); incoming.close()


class LiveDatabaseMigrationTests(unittest.IsolatedAsyncioTestCase):
 async def asyncSetUp(self):
  import tempfile
  from pathlib import Path
  from backend.app import db
  self.temp=tempfile.TemporaryDirectory(); self.old_path=db.DB_PATH; db.DB_PATH=Path(self.temp.name)/'sentinel.db'; self.db=db
  # Seed an actual pre-migration R3 database and a row that must survive upgrades.
  con=sqlite3.connect(db.DB_PATH)
  for statement in literal('BASE_SCHEMA').split(';'):
   if statement.strip(): con.execute(statement)
  con.execute("INSERT INTO targets(name,url,host,authorization) VALUES('R3 legacy','https://legacy.test','legacy.test','document:7')")
  con.commit(); con.close()
 async def asyncTearDown(self):
  self.db.DB_PATH=self.old_path; self.temp.cleanup()
 async def test_upgrade_preserves_data_foreign_keys_and_audit(self):
  await self.db.init_db()
  self.assertEqual((await self.db.rows('SELECT name FROM targets'))[0]['name'],'R3 legacy')
  self.assertEqual((await self.db.integrity_check())['schema_version'],23)
  await self.db.audit('test.event','migration-check')
  self.assertTrue((await self.db.verify_audit_chain())['valid'])
  with self.assertRaises(sqlite3.IntegrityError): await self.db.execute("INSERT INTO findings(scan_id,tool,severity,title,detail) VALUES('missing','x','info','x','x')")
  with sqlite3.connect(self.db.DB_PATH) as con:
   with self.assertRaises(sqlite3.DatabaseError): con.execute("UPDATE audit SET detail='tampered' WHERE id=1")
 async def test_online_backup_is_integral_and_restorable(self):
  await self.db.init_db(); await self.db.execute("INSERT INTO targets(name,url,host,authorization) VALUES('backup','https://backup.test','backup.test','document:8')")
  dest=self.temp.name+'/backup.db'; info=await self.db.backup_database(dest)
  self.assertTrue(info['sha256']); self.assertGreater(info['size_bytes'],0)
  with sqlite3.connect(dest) as con:
   self.assertEqual(con.execute('PRAGMA integrity_check').fetchone()[0],'ok')
   self.assertEqual(con.execute("SELECT COUNT(*) FROM targets WHERE name='backup'").fetchone()[0],1)

class Dev3DatabaseUpgradeTests(unittest.IsolatedAsyncioTestCase):
 async def test_dev3_migration_checksums_and_data_are_preserved(self):
  import tempfile, hashlib
  from pathlib import Path
  from backend.app import db
  temp=tempfile.TemporaryDirectory(); old=db.DB_PATH; db.DB_PATH=Path(temp.name)/'dev3.db'
  try:
   with db._connection() as con:
    con.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,name TEXT NOT NULL,checksum TEXT NOT NULL,applied_at TEXT DEFAULT CURRENT_TIMESTAMP)')
    for version,name,sql in (m for m in db.MIGRATIONS if m[0]<3): db._apply_sql(con,version,name,sql)
    target_id=con.execute("INSERT INTO targets(name,url,host,authorization) VALUES('DEV3 target','https://dev3.test','dev3.test','document:2')").lastrowid
    con.execute("INSERT INTO scans(id,target_id,status,modules) VALUES('dev3-scan',?,'completed','[]')",(target_id,))
    con.execute("INSERT INTO findings(scan_id,tool,severity,title,detail,evidence) VALUES('dev3-scan','nmap','info','legacy finding','old observation','legacy evidence')")
    doc_id=con.execute("INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES('wireless.pdf','/tmp/w.pdf',?,'dev3.test','Client','ENG','2099-01-01','uploader','approved')",('b'*64,)).lastrowid
    con.execute("INSERT INTO wireless_assets(document_id,kind,identifier,operations,status,reviewer) VALUES(?,?,?,?,?,?)",(doc_id,'bluetooth','AA:BB:CC:DD:EE:FF','[\"inspect\"]','approved','reviewer'))
    con.commit()
    con.execute('BEGIN IMMEDIATE'); db._apply_audit_chain(con)
    con.execute('INSERT INTO schema_migrations(version,name,checksum) VALUES(3,?,?)',('tamper_evident_audit_chain',hashlib.sha256(b'audit-chain-v1').hexdigest())); con.commit()
   await db.init_db()
   self.assertEqual((await db.rows('SELECT name FROM targets'))[0]['name'],'DEV3 target')
   self.assertEqual((await db.integrity_check())['schema_version'],23)
   legacy_evidence=await db.rows("SELECT e.evidence_type,e.content,a.scope_status FROM evidence e JOIN assets a ON a.id=e.asset_id")
   self.assertEqual(legacy_evidence[0]['evidence_type'],'legacy_finding'); self.assertEqual(legacy_evidence[0]['content'],'legacy evidence'); self.assertEqual(legacy_evidence[0]['scope_status'],'legacy')
   wireless_asset=await db.rows("SELECT scope_status FROM assets WHERE asset_type='bluetooth'")
   self.assertEqual(wireless_asset[0]['scope_status'],'authorized')
  finally:
   db.DB_PATH=old; temp.cleanup()

class R6ToR7MigrationTests(unittest.IsolatedAsyncioTestCase):
 async def test_r6_projects_findings_and_intelligence_survive_r7_migration(self):
  import tempfile,hashlib
  from pathlib import Path
  from backend.app import db
  temp=tempfile.TemporaryDirectory(); old=db.DB_PATH; db.DB_PATH=Path(temp.name)/'r6.db'
  try:
   with db._connection() as con:
    con.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,name TEXT NOT NULL,checksum TEXT NOT NULL,applied_at TEXT DEFAULT CURRENT_TIMESTAMP)')
    for version,name,sql in (m for m in db.MIGRATIONS if m[0]<3 or m[0] in (4,5,6)): db._apply_sql(con,version,name,sql)
    db._apply_audit_chain(con)
    con.execute('INSERT INTO schema_migrations(version,name,checksum) VALUES(3,?,?)',('tamper_evident_audit_chain',hashlib.sha256(b'audit-chain-v1').hexdigest()))
    did=con.execute("INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES('a.pdf','/tmp/a','a'*64,'r6.test','Client','R6','2099-01-01','operator','approved')").lastrowid
    pid=con.execute("INSERT INTO assessment_projects(name,authorization_document_id,scope,status) VALUES('R6 preserved',?,'[\"r6.test\"]','active')",(did,)).lastrowid
    aid=con.execute("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('domain','r6.test','migration-test','authorized')").lastrowid
    con.execute('INSERT INTO project_assets(project_id,asset_id) VALUES(?,?)',(pid,aid))
    con.execute("INSERT INTO r6_vulnerabilities(cve,description) VALUES('CVE-2024-12345','fixture advisory')")
    vid=con.execute("SELECT id FROM r6_vulnerabilities WHERE cve='CVE-2024-12345'").fetchone()[0]
    con.execute("INSERT INTO r6_findings(project_id,asset_id,vulnerability_id,dedup_key,title,status) VALUES(?,?,?,'preserved','Existing R6 finding','Suspected')",(pid,aid,vid))
    con.commit()
   await db.init_db()
   self.assertEqual((await db.integrity_check())['schema_version'],23)
   self.assertEqual((await db.rows("SELECT title FROM r6_findings WHERE dedup_key='preserved'"))[0]['title'],'Existing R6 finding')
   self.assertTrue(await db.rows("SELECT name FROM sqlite_master WHERE type='table' AND name='r7_http_history'"))
  finally:
   db.DB_PATH=old; temp.cleanup()

if __name__=='__main__': unittest.main()

class R9ToR10MigrationTests(unittest.IsolatedAsyncioTestCase):
 async def test_r9_wireless_records_survive_additive_r10_migration(self):
  import tempfile, hashlib
  from pathlib import Path
  from backend.app import db
  temp=tempfile.TemporaryDirectory(); old=db.DB_PATH; db.DB_PATH=Path(temp.name)/'r9-to-r10.db'
  try:
   with db._connection() as con:
    con.execute('CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,name TEXT NOT NULL,checksum TEXT NOT NULL,applied_at TEXT DEFAULT CURRENT_TIMESTAMP)')
    for version,name,sql in (m for m in db.MIGRATIONS if m[0]<3): db._apply_sql(con,version,name,sql)
    db._apply_audit_chain(con)
    con.execute('INSERT INTO schema_migrations(version,name,checksum) VALUES(3,?,?)',('tamper_evident_audit_chain',hashlib.sha256(b'audit-chain-v1').hexdigest())); con.commit()
    for version,name,sql in (m for m in db.MIGRATIONS if 4<=m[0]<=9): db._apply_sql(con,version,name,sql)
    did=con.execute("INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES('r9.pdf','/tmp/r9','a'*64,'radio.test','Client','R9','2099-01-01','operator','approved')").lastrowid
    pid=con.execute("INSERT INTO assessment_projects(name,authorization_document_id,scope,status) VALUES('R9 retained',?,'[\"radio.test\"]','active')",(did,)).lastrowid
    aid=con.execute("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('bluetooth','AA:BB:CC:DD:EE:FF','r9-migration','authorized')").lastrowid
    con.execute('INSERT INTO project_assets(project_id,asset_id) VALUES(?,?)',(pid,aid))
    perm=con.execute("INSERT INTO r9_device_permissions(project_id,asset_id,authorization_document_id,device_kind,exact_identifier,operation,reviewer) VALUES(?,?,?,?,?,?,?)",(pid,aid,did,'bluetooth','AA:BB:CC:DD:EE:FF','inspect','reviewer')).lastrowid
    con.execute("INSERT INTO r9_device_activity(permission_id,project_id,asset_id,device_kind,exact_identifier,operation,operator,confirmation_sha256,outcome) VALUES(?,?,?,?,?,?,?,?,?)",(perm,pid,aid,'bluetooth','AA:BB:CC:DD:EE:FF','inspect','operator','b'*64,'completed'))
    con.commit()
   await db.init_db()
   self.assertEqual((await db.integrity_check())['schema_version'],23)
   self.assertEqual((await db.rows('SELECT COUNT(*) n FROM r9_device_permissions'))[0]['n'],1)
   self.assertEqual((await db.rows('SELECT COUNT(*) n FROM r9_device_activity'))[0]['n'],1)
   self.assertTrue(await db.rows("SELECT name FROM sqlite_master WHERE type='table' AND name='r10_identity_principals'"))
  finally:
   db.DB_PATH=old; temp.cleanup()

class R172ExecutionMigrationTests(unittest.IsolatedAsyncioTestCase):
 async def test_r18_to_r20_additive_upgrade_preserves_rows(self):
  import tempfile
  from backend.app import db
  from pathlib import Path
  old_path=db.DB_PATH; old_migrations=db.MIGRATIONS
  temp=tempfile.TemporaryDirectory(); db.DB_PATH=Path(temp.name)/'upgrade.db'
  try:
   db.MIGRATIONS=tuple(m for m in old_migrations if m[0]<=18)
   await db.init_db()
   import datetime
   document=await db.execute("INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES('auth.pdf','/tmp/auth','a'*64,'example.com','client','upgrade',?,'reviewer','approved')",((datetime.date.today()+datetime.timedelta(days=30)).isoformat(),))
   project=await db.execute("INSERT INTO assessment_projects(name,authorization_document_id,scope,status) VALUES('pre-R17.2 project',?,'[]','planned')",(document,))
   db.MIGRATIONS=old_migrations
   await db.init_db()
   state=await db.integrity_check()
   self.assertEqual(state['schema_version'],23); self.assertTrue(state['ok'])
   self.assertEqual((await db.rows('SELECT name FROM assessment_projects WHERE id=?',(project,)))[0]['name'],'pre-R17.2 project')
   names={r['name'] for r in await db.rows("SELECT name FROM sqlite_master WHERE type='table'")}
   triggers={r['name'] for r in await db.rows("SELECT name FROM sqlite_master WHERE type='trigger'")}
   self.assertTrue({'r17_jobs','r17_job_approvals','r17_job_events'}.issubset(names))
   self.assertTrue({'r17_job_events_no_update','r17_job_events_no_delete'}.issubset(triggers))
   self.assertEqual(await db.rows('PRAGMA foreign_key_check'),[])
  finally:
   db.DB_PATH=old_path; db.MIGRATIONS=old_migrations; temp.cleanup()
