import unittest
from backend.app.privileged_broker import validate_request
class PrivilegedBrokerTests(unittest.TestCase):
 def test_fixed_package_allowlist(self):
  self.assertEqual(validate_request({'operation':'install_packages','packages':['nmap'],'action':'install'}),('install_packages','install',['nmap']))
 def test_rejects_shell_or_arbitrary_package(self):
  for package in ('/bin/sh','bash','apt-get','nmap;id'):
   with self.assertRaises(ValueError): validate_request({'operation':'install_packages','packages':[package]})
 def test_update_is_only_allowlisted_action(self):
  with self.assertRaises(ValueError): validate_request({'operation':'install_packages','packages':['nmap'],'action':'remove'})
 def test_repository_refresh_has_no_package_arguments(self):
  self.assertEqual(validate_request({'operation':'refresh_repositories'}),('refresh_repositories','refresh',[]))
if __name__=='__main__': unittest.main()
