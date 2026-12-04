import unittest
from unittest.mock import patch
from backend.app import platform as runtime

class RuntimeDetectionTests(unittest.TestCase):
    @patch.object(runtime, '_read_os_release', return_value={'ID':'kali','PRETTY_NAME':'Kali GNU/Linux Rolling','VERSION_ID':'2026.3'})
    @patch.object(runtime, '_network_capability', return_value={'status':'dns_unavailable_or_blocked','method':'DNS resolution only','destination':'pypi.org'})
    @patch.object(runtime, '_gpu_inventory', return_value=[])
    @patch.object(runtime, '_memory', return_value={'total_mb':8192,'available_mb':4096})
    @patch.object(runtime, '_tool_status', return_value={'available':False,'status':'missing'})
    def test_runtime_report_has_required_capabilities(self, *_):
        report = runtime.detect_runtime()
        self.assertTrue(report['os']['is_kali'])
        self.assertEqual(report['os']['version_id'], '2026.3')
        self.assertIn(report['architecture']['supported_tier'], ('primary','supported_when_dependencies_allow','unverified'))
        for key in ('kernel','package_manager','python','permissions','network','memory','disk','hardware','tools'):
            self.assertIn(key, report)
        self.assertIn('nmap', report['tools'])

    @patch.object(runtime.shutil, 'which', return_value=None)
    def test_missing_tool_is_not_reported_installed(self, _):
        result = runtime._tool_status('nmap', 'nmap', ['--version'])
        self.assertFalse(result['available'])
        self.assertEqual(result['status'], 'missing')

    @patch.object(runtime.shutil, 'which', return_value='/usr/bin/nmap')
    @patch.object(runtime, 'bounded_probe', return_value=('Nmap version 7.95',0))
    def test_tool_version_probe_uses_argument_array_and_timeout(self, probe, _):
        result = runtime._tool_status('nmap','nmap',['--version'])
        self.assertTrue(result['available'])
        self.assertIn('7.95', result['version'])
        self.assertEqual(probe.call_args.kwargs['timeout'],3)
        self.assertEqual(probe.call_args.args[0], ['/usr/bin/nmap','--version'])


class AuditHashTests(unittest.TestCase):
    def test_hash_is_deterministic_and_chain_sensitive(self):
        from backend.app.audit_chain import audit_digest
        a = audit_digest('0' * 64, 1, 'target.created', 'host=example.test', '2026-11-25 12:00:00')
        b = audit_digest('0' * 64, 1, 'target.created', 'host=example.test', '2026-11-25 12:00:00')
        c = audit_digest('1' * 64, 1, 'target.created', 'host=example.test', '2026-11-25 12:00:00')
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(len(a), 64)

class DesktopAndRollingTests(unittest.TestCase):
    @patch.dict('os.environ', {'XDG_CURRENT_DESKTOP':'KDE:Plasma','XDG_SESSION_DESKTOP':'plasma'})
    def test_kde_desktop_detection(self):
        self.assertEqual(runtime._desktop_environment()['detected'],'KDE Plasma')
    @patch.dict('os.environ', {'XDG_CURRENT_DESKTOP':'','XDG_SESSION_DESKTOP':'','DESKTOP_SESSION':''})
    def test_headless_desktop_is_not_blank(self):
        self.assertEqual(runtime._desktop_environment()['detected'],'headless/unknown')

class KaliRollingTests(unittest.TestCase):
    def test_kali_rolling_detected_from_codename_or_source(self):
        self.assertTrue(runtime._is_kali_rolling('kali',{'VERSION_CODENAME':'kali-rolling'}))
        self.assertTrue(runtime._is_kali_rolling('kali',{'VERSION_ID':'2026.3'},'deb http://http.kali.org/kali kali-rolling main'))
        self.assertFalse(runtime._is_kali_rolling('debian',{'VERSION_CODENAME':'kali-rolling'}))


if __name__=='__main__': unittest.main()
