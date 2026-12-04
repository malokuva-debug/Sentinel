import sys, unittest
from backend.app.probe import bounded_probe, ProbeTimeout, ProbeOutputLimit
class BoundedProbeTests(unittest.TestCase):
 def test_probe_returns_bounded_output_and_exit_code(self):
  output,rc=bounded_probe([sys.executable,'-c','print("sentinel-probe")'],timeout=2,max_output_bytes=1024)
  self.assertIn('sentinel-probe',output); self.assertEqual(rc,0)
 def test_probe_terminates_on_output_overflow(self):
  with self.assertRaises(ProbeOutputLimit): bounded_probe([sys.executable,'-c','print("x"*5000)'],timeout=2,max_output_bytes=1024)
 def test_probe_terminates_on_timeout(self):
  with self.assertRaises(ProbeTimeout): bounded_probe([sys.executable,'-c','import time; time.sleep(5)'],timeout=.1,max_output_bytes=1024)
 def test_probe_rejects_shell_string_as_command(self):
  with self.assertRaises(ValueError): bounded_probe('echo unsafe')
if __name__=='__main__': unittest.main()
