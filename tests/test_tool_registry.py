import unittest
from unittest.mock import patch
from backend.app import tool_registry

class ToolRegistryTests(unittest.TestCase):
 def test_every_tool_has_unique_id_and_explicit_install_source(self):
  ids=[x.id for x in tool_registry.SPECS]
  self.assertEqual(len(ids),len(set(ids)))
  self.assertEqual(set(ids),set(tool_registry.BY_ID))
  self.assertTrue(all(x.install_source for x in tool_registry.SPECS))
 def test_profile_only_references_registered_tools(self):
  for profile in tool_registry.PROFILES.values():
   self.assertTrue(profile['tools'])
   self.assertTrue(set(profile['tools']) <= set(tool_registry.BY_ID))
 def test_missing_executable_is_reported_missing(self):
  with patch.object(tool_registry.shutil,'which',return_value=None):
   result=tool_registry.discover_tools()
  self.assertTrue(all(x['health_status'] in ('missing','unsupported_platform') for x in result))
  self.assertTrue(all(x['executable_path'] is None for x in result))
 def test_invalid_executable_path_never_executed(self):
  with patch.object(tool_registry.shutil,'which',return_value=None), patch.object(tool_registry,'bounded_probe') as probe:
   version,rc=tool_registry._version('/tmp/not-a-real-executable')
   probe.assert_not_called()
  self.assertIsNone(version); self.assertEqual(rc,126)


class CompatibilityTests(unittest.TestCase):
 def test_exact_major_version_compatibility(self):
  self.assertEqual(tool_registry._compatibility('7.x','Nmap version 7.95'),'compatible')
  self.assertEqual(tool_registry._compatibility('7.x','Nmap version 6.40'),'incompatible')
 def test_minimum_major_version_compatibility(self):
  self.assertEqual(tool_registry._compatibility('20.x+','Docker version 28.0.1'),'compatible')
  self.assertEqual(tool_registry._compatibility('20.x+','Docker version 19.0.1'),'incompatible')

class DependencyTests(unittest.TestCase):
 def test_missing_java_is_reported_for_zap(self):
  def which(name): return '/usr/bin/zap-baseline.py' if name=='zap-baseline.py' else None
  with patch.object(tool_registry.shutil,'which',side_effect=which):
   items=tool_registry.discover_tools()
  zap=next(x for x in items if x['id']=='zap')
  self.assertEqual(zap['missing_dependencies'],['java'])
  self.assertEqual(zap['health_status'],'dependency_missing')


if __name__=='__main__': unittest.main()
