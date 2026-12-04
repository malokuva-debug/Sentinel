import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from app.wireless import normalize_mac, split_nmcli

class WirelessValidationTests(unittest.TestCase):
    def test_normalizes_mac(self):
        self.assertEqual(normalize_mac('aa:bb:cc:dd:ee:ff'),'AA:BB:CC:DD:EE:FF')
    def test_rejects_non_mac(self):
        with self.assertRaises(ValueError): normalize_mac('not-a-device')
    def test_rejects_short_mac(self):
        with self.assertRaises(ValueError): normalize_mac('AA:BB:CC')
    def test_nmcli_escaped_bssid(self):
        self.assertEqual(split_nmcli(r'yes:Office:AA\:BB\:CC\:DD\:EE\:FF:6:2437:54:80:WPA2'), ['yes','Office','AA:BB:CC:DD:EE:FF','6','2437','54','80','WPA2'])

if __name__=='__main__': unittest.main()
