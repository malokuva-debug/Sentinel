import unittest
from unittest.mock import patch
from backend.app import tool_registry as tr

class OperationalRegistryTests(unittest.TestCase):
    def test_registry_covers_required_tool_families(self):
        categories={x.category for x in tr.SPECS}
        self.assertTrue({'recon','web','vulnerability','infrastructure','wireless','identity','code_security','database'} <= categories)
        for item in tr.SPECS:
            self.assertTrue(item.executable, item.id)
            self.assertTrue(item.supported_os, item.id)
            self.assertTrue(item.operations, item.id)
            self.assertTrue(item.argument_schema, item.id)
            self.assertTrue(item.output_parser, item.id)
            self.assertTrue(item.error_parser, item.id)
            self.assertGreater(item.timeout_seconds,0)
            self.assertTrue(item.resource_limits)
            self.assertTrue(item.authorization)

    def test_wrong_httpx_executable_identity_is_not_reported_operational(self):
        spec=tr.BY_ID['httpx']
        result=tr._discover_one(spec)
        if result['executable_path']:
            self.assertEqual(result['health_status'],'wrong_executable_identity')
            self.assertFalse(result['tested'])

    def test_safe_test_is_fixed_argument_array(self):
        spec=tr.BY_ID['openssl']
        with patch.object(tr.shutil,'which',return_value='/usr/bin/openssl'), patch.object(tr,'_version',return_value=('OpenSSL 3.0.0',0)), patch.object(tr,'bounded_probe',return_value=('OpenSSL 3.0.0\n',0)) as probe:
            result=tr._discover_one(spec)
        self.assertEqual(result['safe_test']['status'],'passed')
        self.assertEqual(probe.call_args.args[0],['/usr/bin/openssl','version'])

    def test_timeout_and_nonzero_exit_are_distinguished(self):
        spec=tr.BY_ID['nmap']
        with patch.object(tr,'bounded_probe',side_effect=tr.ProbeTimeout()):
            self.assertEqual(tr._safe_test(spec,'/bin/true')['status'],'timeout')
        with patch.object(tr,'bounded_probe',return_value=('unknown option',2)):
            result=tr._safe_test(spec,'/bin/true')
        self.assertEqual(result['status'],'failed')
        self.assertEqual(result['error']['kind'],'invalid_arguments')




    def test_live_preflight_classifies_httpx_name_collision_before_exit_code(self):
        spec=tr.BY_ID['httpx']
        with patch.object(tr.shutil,'which',return_value='/opt/pyvenv/bin/httpx'), patch.object(tr,'_version',return_value=('Usage: httpx [OPTIONS] URL',2)):
            result=tr.verify_executable('httpx')
        self.assertEqual(result['status'],'wrong_executable_identity')

    def test_require_verified_tool_blocks_wrong_identity(self):
        with patch.object(tr,'verify_executable',return_value={'tool_id':'httpx','status':'wrong_executable_identity','reason':'Python HTTPX CLI'}):
            with self.assertRaisesRegex(RuntimeError,'Python HTTPX CLI'):
                tr.require_verified_tool('httpx')

    def test_legacy_scanner_refuses_wrong_httpx_before_process_launch(self):
        import asyncio
        from backend.app.scanner import ScanManager
        with patch('backend.app.tool_registry.require_verified_tool',side_effect=RuntimeError('wrong ProjectDiscovery identity')) as verify, patch('backend.app.scanner.run_bounded') as run:
            with self.assertRaisesRegex(RuntimeError,'wrong ProjectDiscovery identity'):
                asyncio.run(ScanManager().run_cmd(['httpx','-u','https://example.invalid/']))
            verify.assert_called_once_with('httpx')
            run.assert_not_called()

    def test_malformed_json_output_is_a_failed_safe_test(self):
        spec=tr.BY_ID['kubectl']
        with patch.object(tr,'bounded_probe',return_value=('{' ,0)):
            result=tr._safe_test(spec,'/bin/true')
        self.assertEqual(result['status'],'malformed_output')
        self.assertEqual(result['error']['kind'],'malformed_output')

    def test_operation_schema_rejects_unknown_args_and_bad_urls(self):
        with self.assertRaises(ValueError): tr.validate_operation('nmap','authorized_tcp_discovery',{'target':'example.org','extra':';id'})
        with self.assertRaises(ValueError): tr.validate_operation('nmap','authorized_tcp_discovery',{'target':'example.org;id'})
        with self.assertRaises(ValueError): tr.validate_operation('whatweb','authorized_low_aggression_http_fingerprint',{'url':'file:///etc/passwd'})
        with self.assertRaises(ValueError): tr.validate_operation('whatweb','authorized_low_aggression_http_fingerprint',{'url':'https://user:pass@example.org/'})
        with self.assertRaises(ValueError): tr.validate_operation('osv_scanner','local_lockfile_scan',{'path':'../../etc/passwd'})

    def test_operation_schema_accepts_typed_target_but_still_requires_authz(self):
        result=tr.validate_operation('nmap','authorized_tcp_discovery',{'target':'192.0.2.10'})
        self.assertTrue(result['validated'])
        self.assertTrue(result['authorization_required'])
        self.assertIn('fixed-argument',result['execution'])

    def test_verified_ai_era_release_catalog_is_explicit_and_non_executable(self):
        releases=tr.verified_release_catalog()
        by_id={item['tool_id']:item for item in releases}
        self.assertTrue({'trivy','semgrep','osv_scanner','syft','grype','cosign','garak','pyrit'} <= set(by_id))
        self.assertEqual(by_id['trivy']['version'],'0.76.2')
        self.assertEqual(by_id['semgrep']['version'],'1.187.0')
        self.assertEqual(by_id['osv_scanner']['version'],'2.7.1')
        self.assertEqual(by_id['syft']['version'],'1.57.2')
        self.assertEqual(by_id['grype']['version'],'0.122.1')
        self.assertEqual(by_id['cosign']['version'],'3.1.6')
        self.assertEqual(by_id['garak']['version'],'0.17.1')
        self.assertEqual(by_id['pyrit']['version'],'1.2.1')
        candidates={item['tool_id']:item for item in tr.candidate_release_catalog()}
        self.assertEqual(candidates['scorecard']['observed_version'],'5.7.0')
        self.assertEqual(candidates['scorecard']['verification_status'],'third_party_tracker_observed_upstream_tag_not_independently_verified')
        for item in releases:
            self.assertTrue(item['source'].startswith('https://github.com/'))
            self.assertIn('integration_state',item)

    def test_ai_red_team_tool_specs_do_not_advertise_scan_execution(self):
        for tool_id in ('garak','pyrit','cosign','scorecard'):
            spec=tr.BY_ID[tool_id]
            self.assertEqual(spec.operations,('version_check',))
            result=tr._discover_one(spec,run_tests=False)
            self.assertEqual(result['safe_test']['status'],'not_run')
            self.assertEqual(result['adapter_implementation_status'],'discovery_only')

    def test_remote_cve_sources_are_explicitly_not_tested(self):
        sources=tr.intelligence_sources()
        self.assertTrue({'osv_api','nvd_api','cisa_kev','github_advisories'} <= {x['id'] for x in sources})
        self.assertTrue(all(x['status']=='not_tested' and x['safe_test']=='not_run' for x in sources))

    def test_missing_executable_has_exact_reason_and_no_fake_test(self):
        with patch.object(tr.shutil,'which',return_value=None):
            result=tr._discover_one(tr.BY_ID['nmap'])
        self.assertEqual(result['health_status'],'missing')
        self.assertIsNone(result['executable_path'])
        self.assertFalse(result['tested'])

if __name__=='__main__': unittest.main()

class ExistingParserSmokeTests(unittest.TestCase):
    def test_r3_nmap_and_testssl_parsers_normalize_actual_text_shapes(self):
        from backend.app.scanner import ScanManager
        manager=ScanManager()
        nmap=manager.parse_nmap('PORT   STATE SERVICE VERSION\n443/tcp open https nginx 1.25\n22/tcp filtered ssh')
        self.assertEqual(len(nmap),2)
        self.assertTrue(all(x['severity']=='info' and x['title']=='Nmap service observation' for x in nmap))
        tls=manager.parse_testssl('TLS 1.0 offered (NOT ok)\nTLS 1.3 offered (OK)')
        self.assertEqual(len(tls),2)
        self.assertEqual(tls[0]['severity'],'medium')
        self.assertEqual(tls[1]['severity'],'info')

    def test_r3_nuclei_jsonl_parser_normalizes_finding(self):
        from backend.app.scanner import ScanManager
        import json
        item={'template-id':'tls-test','info':{'name':'TLS observation','severity':'low','description':'sample'},'matched-at':'https://example.invalid/'}
        parsed=ScanManager().parse_nuclei(json.dumps(item))
        self.assertEqual(len(parsed),1)
        self.assertEqual(parsed[0]['title'],'TLS observation')
        self.assertEqual(parsed[0]['severity'],'low')
