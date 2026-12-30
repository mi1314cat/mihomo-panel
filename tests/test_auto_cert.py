"""ensure_cert: 无域名自动选真证书；无真证书自签+显式警告。"""
import os, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import mihomo_cli as mh

def sh(*a): subprocess.run(a, check=True, capture_output=True)

class AutoCert(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); root = Path(self.tmp.name)
        self.search = root / "live" / "real.example.org"; self.search.mkdir(parents=True)
        ca = root / "ca"; ca.mkdir()
        sh("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","3650",
           "-subj","/CN=Test CA","-keyout",str(ca/"ca.key"),"-out",str(ca/"ca.crt"))
        sh("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN=real.example.org",
           "-keyout",str(self.search/"privkey.pem"),"-out",str(root/"leaf.csr"))
        (root/"ext.cnf").write_text("subjectAltName=DNS:real.example.org\n")
        sh("openssl","x509","-req","-in",str(root/"leaf.csr"),"-CA",str(ca/"ca.crt"),
           "-CAkey",str(ca/"ca.key"),"-CAcreateserial","-days","365",
           "-extfile",str(root/"ext.cnf"),"-out",str(self.search/"fullchain.pem"))
        os.environ["SRV_ROOT"] = str(root / "srv")
        os.environ["MIHOMO_CERT_SEARCH"] = str(root / "live")
        self.env = mh.Env(); mh.ensure_dirs(self.env)
    def tearDown(self):
        os.environ.pop("MIHOMO_CERT_SEARCH", None); self.tmp.cleanup()
    def test_no_domain_uses_real_cert(self):
        crt, key, sni, trusted = mh.ensure_cert(self.env, "", "1.2.3.4")
        self.assertTrue(trusted); self.assertEqual(sni, "real.example.org")
        self.assertIn("real-real.example.org", crt)
        self.assertEqual(mh.CERT_NOTICE["mode"], "real-cert")
    def test_no_real_cert_warns(self):
        os.environ["MIHOMO_CERT_SEARCH"] = str(Path(self.tmp.name) / "empty")
        crt, key, sni, trusted = mh.ensure_cert(self.env, "", "1.2.3.4")
        self.assertFalse(trusted)
        self.assertIn("警告", mh.CERT_NOTICE["warning"])

if __name__ == "__main__":
    unittest.main()
