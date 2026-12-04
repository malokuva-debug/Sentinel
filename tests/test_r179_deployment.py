import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys_path = ROOT / "packaging"
import sys
sys.path.insert(0, str(sys_path))
import deploy_doctor
import validate_config
ADMIN = ROOT / "packaging" / "sentinel-admin.sh"


class R179DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sentinel-r179-")
        self.base = Path(self.tmp.name) / "opt" / "sentinel-ai"
        self.app = self.base / "app"
        self.data = Path(self.tmp.name) / "var" / "lib" / "sentinel-ai"
        self.config = Path(self.tmp.name) / "etc" / "sentinel-ai"
        self.backups = Path(self.tmp.name) / "var" / "backups" / "sentinel-ai"
        self.systemd = Path(self.tmp.name) / "systemd"
        self.logrotate = Path(self.tmp.name) / "logrotate"
        self.tmpfiles = Path(self.tmp.name) / "tmpfiles"
        self.bindir = Path(self.tmp.name) / "bin"
        self.libdir = Path(self.tmp.name) / "lib" / "sentinel-ai"
        for path in (self.app, self.data, self.config, self.backups, self.systemd,
                     self.logrotate, self.tmpfiles, self.bindir, self.libdir):
            path.mkdir(parents=True, exist_ok=True)
        (self.app / "app.py").write_text("deployment fixture")
        (self.app / "packaging").mkdir()
        import shutil
        shutil.copy2(ROOT / "packaging" / "validate_config.py", self.app / "packaging" / "validate_config.py")
        (self.base / "venv").mkdir()
        (self.data / "projects").mkdir()
        (self.data / "evidence").mkdir()
        (self.data / "reports").mkdir()
        (self.data / "authorization-documents").mkdir()
        (self.data / "audit-records.jsonl").write_text("audit-entry-before\n")
        (self.data / "projects" / "project.json").write_text("project-before")
        (self.data / "evidence" / "evidence.bin").write_bytes(b"evidence-before")
        (self.data / "reports" / "report.pdf").write_bytes(b"report-before")
        (self.data / "authorization-documents" / "authorization.pdf").write_bytes(b"authorization-before")
        env_lines = [f"{key}={'s' * 48}" for key in ("SENTINEL_REVIEWER_KEY", "SENTINEL_WEBHOOK_MASTER_KEY", "SENTINEL_CI_WEBHOOK_KEY", "SENTINEL_WORKER_PROXY_SECRET")]
        env_lines += ["SENTINEL_DATA_DIR=/var/lib/sentinel-ai", "SENTINEL_ALLOW_PRIVATE_TARGETS=0", "SENTINEL_REMOTE_MODE=0", "SENTINEL_REMOTE_ALLOWED_HOSTS="]
        (self.config / "sentinel.env").write_text("\n".join(env_lines) + "\n")
        (self.config / "sentinel.env").chmod(0o640)
        self.env = os.environ.copy()
        self.env.update({
            "SENTINEL_TEST_MODE": "1", "SENTINEL_BASE": str(self.base),
            "SENTINEL_APP_DIR": str(self.app), "SENTINEL_DATA_DIR": str(self.data),
            "SENTINEL_CONFIG_DIR": str(self.config), "SENTINEL_BACKUP_DIR": str(self.backups),
            "SENTINEL_SYSTEMD_DIR": str(self.systemd), "SENTINEL_LOGROTATE_DIR": str(self.logrotate),
            "SENTINEL_TMPFILES_DIR": str(self.tmpfiles), "SENTINEL_BIN_DIR": str(self.bindir),
            "SENTINEL_LIB_DIR": str(self.libdir),
        })

    def tearDown(self):
        self.tmp.cleanup()

    def run_admin(self, *args, check=True):
        result = subprocess.run(["bash", str(ADMIN), *args], env=self.env,
                                text=True, capture_output=True)
        if check and result.returncode:
            self.fail(f"admin {args} failed: {result.stdout}\n{result.stderr}")
        return result

    def test_backup_restore_and_non_destructive_uninstall(self):
        backup_result = self.run_admin("backup")
        backups = list(self.backups.glob("sentinel-manual-*.tar.gz"))
        self.assertEqual(len(backups), 1, backup_result.stdout)
        self.assertTrue(backups[0].stat().st_mode & 0o077 == 0)

        (self.data / "projects" / "project.json").write_text("mutated-project")
        (self.data / "evidence" / "evidence.bin").write_bytes(b"mutated-evidence")
        (self.config / "sentinel.env").write_text("SENTINEL_REVIEWER_KEY=mutated\n")
        denied = self.run_admin("restore", str(backups[0]), check=False)
        self.assertNotEqual(denied.returncode, 0)
        self.assertEqual((self.data / "projects" / "project.json").read_text(), "mutated-project")

        self.run_admin("restore", str(backups[0]), "--confirm-restore")
        self.assertEqual((self.data / "projects" / "project.json").read_text(), "project-before")
        self.assertEqual((self.data / "evidence" / "evidence.bin").read_bytes(), b"evidence-before")
        self.assertEqual((self.data / "reports" / "report.pdf").read_bytes(), b"report-before")
        self.assertEqual((self.data / "audit-records.jsonl").read_text(), "audit-entry-before\n")
        self.assertEqual((self.data / "authorization-documents" / "authorization.pdf").read_bytes(), b"authorization-before")
        self.assertIn("SENTINEL_REVIEWER_KEY=" + "s" * 48, (self.config / "sentinel.env").read_text())

        self.run_admin("uninstall")
        self.assertFalse(self.app.exists())
        self.assertTrue(self.data.exists())
        self.assertTrue(self.config.exists())
        self.assertTrue((self.data / "projects" / "project.json").exists())
        self.assertTrue(list(self.backups.glob("*.tar.gz")))




    def test_remote_proxy_requires_explicit_mode_and_exact_host(self):
        code = "import asyncio,httpx\nfrom app.main import app\nfrom app.db import init_db\nasync def main():\n await init_db()\n async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://sentinel.example.com') as c:\n  a=await c.get('/api/health'); assert a.status_code==403,(a.status_code,a.text[:100])\n  import os; os.environ['SENTINEL_REMOTE_MODE']='1'; os.environ['SENTINEL_REMOTE_ALLOWED_HOSTS']='sentinel.example.com'\n  b=await c.get('/api/health'); assert b.status_code==200,(b.status_code,b.text[:100])\nasyncio.run(main())"
        env = os.environ.copy()
        env.update({"PYTHONPATH": str(ROOT / "backend"), "SENTINEL_TESTING": "1",
                    "SENTINEL_DATA_DIR": str(Path(self.tmp.name) / "remote-test-data"),
                    "SENTINEL_REMOTE_MODE": "0", "SENTINEL_REMOTE_ALLOWED_HOSTS": ""})
        result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + "\n" + result.stderr)

    def test_repair_migrates_database_and_preserves_project_files(self):
        import shutil
        self.env["SENTINEL_APP_DIR"] = str(ROOT)
        venv_python = self.base / "venv" / "bin" / "python"
        venv_python.parent.mkdir(parents=True, exist_ok=True)
        venv_python.symlink_to(sys.executable)
        self.run_admin("repair")
        self.assertEqual((self.data / "projects" / "project.json").read_text(), "project-before")
        self.assertTrue((self.data / "sentinel.db").exists())
        import sqlite3
        db = sqlite3.connect(self.data / "sentinel.db")
        self.assertEqual(db.execute("select max(version) from schema_migrations").fetchone()[0], 23)
        db.close()
        self.assertTrue((self.bindir / "sentinel-api-run").exists())



    def test_private_config_validator_checks_secrets_remote_allowlist_and_permissions(self):
        cfg = self.config / "sentinel.env"
        self.assertEqual(validate_config.validate(cfg), [])
        original = cfg.read_text()
        cfg.write_text(original.replace("SENTINEL_REMOTE_MODE=0", "SENTINEL_REMOTE_MODE=1").replace("SENTINEL_REMOTE_ALLOWED_HOSTS=", "SENTINEL_REMOTE_ALLOWED_HOSTS=*.example.com"))
        self.assertTrue(any("exact remote hostname" in e or "allowlist" in e for e in validate_config.validate(cfg)))
        cfg.write_text(original.replace("SENTINEL_REVIEWER_KEY=" + "s" * 48, "SENTINEL_REVIEWER_KEY=short"))
        self.assertTrue(any("SENTINEL_REVIEWER_KEY" in e for e in validate_config.validate(cfg)))
        cfg.write_text(original); cfg.chmod(0o644)
        self.assertTrue(any("other users" in e for e in validate_config.validate(cfg)))

    def test_upgrade_dispatch_preserves_stored_install_profile(self):
        capture = Path(self.tmp.name) / "upgrade-args.txt"
        fake_installer = self.app / "install.sh"
        fake_installer.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$UPGRADE_CAPTURE\"\n")
        fake_installer.chmod(0o750)
        (self.config / "install-profile").write_text("full\n")
        self.env["UPGRADE_CAPTURE"] = str(capture)
        self.run_admin("upgrade")
        self.assertEqual(capture.read_text().splitlines(), ["--profile", "full", "--non-interactive"])

    def test_restore_rejects_symlink_archive_entries(self):
        import tarfile
        malicious = self.backups / "malicious.tar.gz"
        with tarfile.open(malicious, "w:gz") as tf:
            for name in ("./data", "./config"):
                info = tarfile.TarInfo(name); info.type = tarfile.DIRTYPE; tf.addfile(info)
            link = tarfile.TarInfo("./data/escape"); link.type = tarfile.SYMTYPE; link.linkname = "../../etc/passwd"; tf.addfile(link)
        result = self.run_admin("restore", str(malicious), "--confirm-restore", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.data / "projects" / "project.json").read_text(), "project-before")

    def test_purge_requires_two_explicit_flags_and_keeps_backup(self):
        denied = self.run_admin("uninstall", "--purge-data", check=False)
        self.assertNotEqual(denied.returncode, 0)
        self.assertTrue(self.data.exists())
        self.assertTrue(self.config.exists())
        self.run_admin("uninstall", "--purge-data", "--confirm-delete-data")
        self.assertFalse(self.data.exists())
        self.assertFalse(self.config.exists())
        self.assertTrue(list(self.backups.glob("sentinel-pre-purge-*.tar.gz")))

    def test_installer_and_admin_shell_syntax_and_systemd_hardening(self):
        for script in (ROOT / "install.sh", ADMIN):
            result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        installer = (ROOT / "install.sh").read_text()
        self.assertIn("npm ci", installer)
        self.assertNotIn("npm install --no-audit", installer)
        self.assertIn("package-lock.json is missing", installer)
        unit = (ROOT / "packaging" / "systemd" / "sentinel-api.service").read_text()
        for directive in ("User=sentinel", "NoNewPrivileges=true", "ProtectSystem=strict",
                          "ProtectHome=true", "CapabilityBoundingSet=", "Restart=on-failure",
                          "MemoryMax=2G", "CPUQuota=200%", "127.0.0.1", "--forwarded-allow-ips=127.0.0.1"):
            self.assertIn(directive, unit)
        self.assertNotIn("0.0.0.0", unit)
        proxy = (ROOT / "packaging" / "nginx" / "sentinel.conf.example").read_text()
        self.assertIn("proxy_set_header X-Forwarded-Proto $scheme", proxy)
        self.assertNotIn("proxy_set_header X-Forwarded-For", proxy)



    def test_backend_serves_production_ui_and_assets_same_origin(self):
        dist = ROOT / "frontend" / "dist"
        existed = dist.exists()
        previous = None
        import shutil
        if existed:
            previous = Path(tempfile.mkdtemp()) / "dist-backup"
            shutil.copytree(dist, previous)
        try:
            if dist.exists(): shutil.rmtree(dist)
            (dist / "assets").mkdir(parents=True)
            (dist / "index.html").write_text("<!doctype html><html><body>R179_UI_TEST</body></html>")
            (dist / "assets" / "app.js").write_text("window.R179_UI_TEST=true;")
            code = "import asyncio,httpx\nfrom app.main import app\nfrom app.db import init_db\nasync def main():\n await init_db()\n async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://testserver') as c:\n  a=await c.get('/') ; b=await c.get('/assets/app.js'); d=await c.get('/api/not-a-real-route')\n  assert a.status_code==200 and 'R179_UI_TEST' in a.text,(a.status_code,a.text[:100])\n  assert b.status_code==200 and 'window.R179_UI_TEST' in b.text,(b.status_code,b.text[:100])\n  assert d.status_code in (401,404) and 'application/json' in d.headers.get('content-type',''),(d.status_code,d.text[:100])\nasyncio.run(main())"
            env = os.environ.copy()
            env.update({"PYTHONPATH": str(ROOT / "backend"), "SENTINEL_TESTING": "1", "SENTINEL_DATA_DIR": str(Path(self.tmp.name) / "ui-test-data")})
            result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + "\n" + result.stderr)
        finally:
            if dist.exists(): shutil.rmtree(dist)
            if existed and previous and previous.exists(): shutil.copytree(previous, dist)

    def test_missing_frontend_dependency_is_reported_without_mutation(self):
        real_which = deploy_doctor.shutil.which
        def fake_which(name):
            if name in ('node', 'npm'):
                return None
            return real_which(name)
        with patch.object(deploy_doctor.shutil, 'which', side_effect=fake_which):
            result = deploy_doctor.detect(require_frontend_build=True, which=fake_which)
        self.assertFalse(result['ready'])
        self.assertIn('node', result['required_dependencies_missing'])
        self.assertIn('npm', result['required_dependencies_missing'])
        self.assertIn('architecture', result)
        self.assertIn('kernel', result)

    def test_frontend_preflight_requires_reviewed_lockfile(self):
        root = Path(tempfile.mkdtemp())
        (root / "frontend").mkdir()
        (root / "frontend" / "package.json").write_text('{"private":true}')
        real_which = deploy_doctor.shutil.which
        with patch.object(deploy_doctor.shutil, 'which', side_effect=lambda name: real_which(name)):
            result = deploy_doctor.detect(root=str(root), require_frontend_build=True)
        self.assertFalse(result['ready'])
        self.assertIn('frontend/package-lock.json (reproducible npm ci required)', result['required_dependencies_missing'])

    def test_frontend_uses_same_origin_api_and_secure_websocket_scheme(self):
        sources = list((ROOT / "frontend" / "src").glob("*.tsx"))
        joined = "\n".join(p.read_text(errors="ignore") for p in sources)
        self.assertNotIn("http://127.0.0.1:8765/api", joined)
        self.assertNotIn("ws://127.0.0.1:8765", joined)
        self.assertIn("const API='/api'", joined)
        self.assertIn("window.location.protocol === 'https:' ? 'wss:' : 'ws:'", joined)


if __name__ == "__main__":
    unittest.main()
