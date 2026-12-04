import unittest
from backend.app import web_security as web

class R7RedactionTests(unittest.TestCase):
 def test_url_query_secrets_are_redacted(self):
  safe=web.redact_url('https://a.test/x?access_token=abc&user=alice&api_key=xyz')
  self.assertNotIn('abc',safe); self.assertNotIn('xyz',safe); self.assertIn('user=alice',safe)
 def test_sensitive_headers_are_redacted(self):
  out=web.redact_headers({'Authorization':'Bearer abc','Cookie':'sid=123','Accept':'text/html'})
  self.assertEqual(out['Authorization'],'[REDACTED]'); self.assertEqual(out['Cookie'],'[REDACTED]'); self.assertEqual(out['Accept'],'text/html')
 def test_sensitive_body_values_are_redacted(self):
  value=web.redact_text('access_token=abc123; sessionid=xyz; password: secret')
  self.assertNotIn('abc123',value); self.assertNotIn('xyz',value); self.assertNotIn('secret',value)
 def test_json_redacts_secret_keys_recursively(self):
  value=web.redact_json({'access_token':'abc','nested':{'api_key':'def','name':'safe'}})
  self.assertEqual(value['access_token'],'[REDACTED]'); self.assertEqual(value['nested']['api_key'],'[REDACTED]'); self.assertEqual(value['nested']['name'],'safe')
 def test_page_parser_finds_links_forms_and_scripts(self):
  parsed=web.parse_page('https://unit.test/','<a href="/a">A</a><form action="/login"><input name="user"></form><script src="/x.js"></script>')
  self.assertEqual(parsed['links'],['https://unit.test/a']); self.assertEqual(parsed['forms'][0]['fields'][0]['name'],'user'); self.assertEqual(parsed['scripts'],['https://unit.test/x.js'])
 def test_same_origin_crawler_boundary(self):
  self.assertTrue(web.same_origin('https://a.test','https://a.test/x'))
  self.assertFalse(web.same_origin('https://a.test','https://b.test/x'))
  self.assertFalse(web.same_origin('https://a.test','http://a.test/x'))
 def test_missing_headers_and_cors_checks_are_passive(self):
  found=web.passive_checks('https://a.test/',200,{'Content-Type':'text/html','Access-Control-Allow-Origin':'*','Access-Control-Allow-Credentials':'true'})
  keys={x['check'] for x in found}
  self.assertIn('missing_hsts',keys); self.assertIn('cors_wildcard_credentials',keys)
  self.assertTrue(all(x['confidence'] in ('low','medium','high') for x in found))
 def test_passive_indicators_never_claim_exploit_confirmation(self):
  url='https://a.test/search?q=benign-marker&file=report.txt&url=https%3A%2F%2Fother.test'
  body='Search: benign-marker SQL syntax error near input'
  forms=[{'method':'POST','fields':[{'name':'email','type':'text'}]},{'method':'POST','fields':[{'name':'upload','type':'file'}]}]
  found=web.passive_checks(url,200,{'Location':'https://external.test/landing'},body,forms)
  keys={x['check'] for x in found}
  self.assertTrue({'reflected_input','database_error_disclosure','ssrf_parameter_surface','path_parameter_surface','external_redirect','csrf_token_not_observed','file_upload_surface'}<=keys)
  self.assertTrue(all(x['confidence']=='low' for x in found if x['check'] in {'reflected_input','database_error_disclosure','ssrf_parameter_surface','path_parameter_surface','external_redirect','csrf_token_not_observed'}))
 def test_cookie_values_not_in_evidence(self):
  found=web.passive_checks('https://a.test/',200,{'Set-Cookie':'sessionid=secret; Path=/'})
  cookie=next(x for x in found if x['check']=='cookie_flags')
  self.assertNotIn('secret',cookie['evidence'])
 def test_openapi_and_postman_import(self):
  api=web.parse_api_document({'paths':{'/users':{'get':{'summary':'List users'},'post':{'summary':'Create user'}}}},'openapi')
  self.assertEqual(len(api),2); self.assertEqual(api[0]['method'],'GET')
  postman=web.parse_api_document({'item':[{'name':'health','request':{'method':'GET','url':{'raw':'https://a.test/health'}}}]},'postman')
  self.assertEqual(postman[0]['url'],'https://a.test/health')
 def test_graphql_soap_and_websocket_inventory(self):
  self.assertEqual(web.parse_api_document({'operations':[{'name':'getUser'}]},'graphql')[0]['method'],'POST')
  self.assertEqual(web.parse_api_document({'endpoint':'/soap','operations':['GetUser']},'soap')[0]['path'],'/soap')
  self.assertEqual(web.parse_api_document({'url':'/socket'},'websocket')[0]['path'],'/socket')
 def test_unsupported_methods_not_safe(self): self.assertNotIn('POST',web.SAFE_METHODS)
 def test_url_rejects_credentials_and_non_http(self):
  with self.assertRaises(ValueError): web.normalize_base_url('ftp://a.test')
  with self.assertRaises(ValueError): web.normalize_base_url('https://user:pass@a.test')
 def test_fingerprint_stable_and_parameter_sensitive(self):
  a=web.finding_fingerprint(1,2,'https://a.test/x','GET','cors')
  self.assertEqual(a,web.finding_fingerprint(1,2,'https://a.test/x','GET','cors'))
  self.assertNotEqual(a,web.finding_fingerprint(1,2,'https://a.test/x','GET','xss','q'))

if __name__=='__main__': unittest.main()
