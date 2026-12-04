import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from app.scope import normalize_target, validate_authorization, ScopeError
class ScopeTests(unittest.TestCase):
 def test_url_normalization(self):
  u,h=normalize_target('https://example.com/path'); self.assertEqual(h,'example.com'); self.assertEqual(u,'https://example.com/path')
 def test_add_scheme(self): self.assertEqual(normalize_target('example.com')[0],'https://example.com/')
 def test_reject_wildcard(self):
  with self.assertRaises(ScopeError): normalize_target('https://*.example.com')
 def test_reject_credentials(self):
  with self.assertRaises(ScopeError): normalize_target('https://user:pass@example.com')
 def test_reject_bad_scheme(self):
  with self.assertRaises(ScopeError): normalize_target('ftp://example.com')
 def test_authorization_minimum(self):
  with self.assertRaises(ScopeError): validate_authorization('yes')
if __name__=='__main__': unittest.main()
