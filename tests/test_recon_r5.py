import unittest
from backend.app.recon_r5 import canonical_asset,project_scope_allows

class AssetCanonicalizationTests(unittest.TestCase):
 def test_ipv4_ipv6_cidr_canonical(self):
  self.assertEqual(canonical_asset('ipv4','192.0.2.1'),'192.0.2.1')
  self.assertEqual(canonical_asset('ipv6','2001:0db8::1'),'2001:db8::1')
  self.assertEqual(canonical_asset('cidr','192.0.2.33/24'),'192.0.2.0/24')
 def test_invalid_address_family(self):
  with self.assertRaises(ValueError): canonical_asset('ipv4','2001:db8::1')
  with self.assertRaises(ValueError): canonical_asset('ipv6','192.0.2.1')
 def test_bad_dns_and_wildcard(self):
  with self.assertRaises(ValueError): canonical_asset('domain','*.example.com')
  with self.assertRaises(ValueError): canonical_asset('domain','bad..domain')
 def test_cidr_boundary_enforced(self):
  self.assertEqual(project_scope_allows(['192.0.2.0/24'],'192.0.2.255','ipv4'),'192.0.2.255')
  with self.assertRaises(ValueError): project_scope_allows(['192.0.2.0/24'],'192.0.3.1','ipv4')
  with self.assertRaises(ValueError): project_scope_allows(['192.0.2.0/24'],'192.0.0.0/16','cidr')
 def test_exact_domain_scope_no_implicit_subdomain(self):
  self.assertEqual(project_scope_allows(['example.com'],'example.com','domain'),'example.com')
  with self.assertRaises(ValueError): project_scope_allows(['example.com'],'sub.example.com','subdomain')
 def test_cidr_size_limit(self):
  with self.assertRaises(ValueError): canonical_asset('cidr','0.0.0.0/0')
if __name__=='__main__': unittest.main()
