#!/usr/bin/env python3
"""2026-12-31 合并补修回归: 显式证书 SAFE_PATHS 复制 / HOME 未绑 /
客户端 7890/9090 默认回环 / geo 缺失提示不误报。"""
import os, stat, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def sh(*a):
    subprocess.run(a, check=True, capture_output=True)


class ExplicitCert(unittest.TestCase):
    def setUp(self):
        import mihomo_cli as mh
        self.mh = mh
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.ext = root / "letsencrypt" / "site.example.org"
        self.ext.mkdir(parents=True)
        ca = root / "ca"; ca.mkdir()
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
           "-days", "3650", "-subj", "/CN=Test CA",
           "-keyout", str(ca / "ca.key"), "-out", str(ca / "ca.crt"))
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes",
           "-subj", "/CN=site.example.org",
           "-keyout", str(self.ext / "privkey.pem"),
           "-out", str(root / "leaf.csr"))
        (root / "ext.cnf").write_text("subjectAltName=DNS:site.example.org\n")
        sh("openssl", "x509", "-req", "-in", str(root / "leaf.csr"),
           "-CA", str(ca / "ca.crt"), "-CAkey", str(ca / "ca.key"),
           "-CAcreateserial", "-days", "365", "-extfile", str(root / "ext.cnf"),
           "-out", str(self.ext / "fullchain.pem"))
        os.environ["SRV_ROOT"] = str(root / "srv")
        self.env = mh.Env(); mh.ensure_dirs(self.env)

    def tearDown(self):
        self.tmp.cleanup()

    def test_external_cert_copied_into_conf_certs(self):
        crt, key, sni, trusted = self.mh.ensure_cert(
            self.env, "", "1.2.3.4",
            str(self.ext / "fullchain.pem"), str(self.ext / "privkey.pem"))
        self.assertTrue(trusted)
        self.assertEqual(sni, "site.example.org")
        self.assertTrue(crt.startswith(str(self.env.certs)), crt)
        self.assertTrue(Path(crt).is_file() and Path(key).is_file())
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
        src = list(self.env.certs.glob("explicit-*.src"))
        self.assertEqual(len(src), 1)
        self.assertIn(str(self.ext / "fullchain.pem"), src[0].read_text())

    def test_inside_conf_cert_used_directly(self):
        self.env.certs.mkdir(parents=True, exist_ok=True)
        crt = self.env.certs / "mine.crt"; key = self.env.certs / "mine.key"
        crt.write_bytes((self.ext / "fullchain.pem").read_bytes())
        key.write_bytes((self.ext / "privkey.pem").read_bytes())
        out_crt, out_key, _sni, _t = self.mh.ensure_cert(
            self.env, "site.example.org", "1.2.3.4", str(crt), str(key))
        self.assertEqual((out_crt, out_key), (str(crt), str(key)))
        self.assertEqual(list(self.env.certs.glob("explicit-*")), [])


class HomeGuard(unittest.TestCase):
    def test_install_and_core_install_survive_unset_home(self):
        for rel in ("install.sh", "src/core_install.sh"):
            text = (ROOT / rel).read_text()
            guard = text.split('if [[ -z "${HOME:-}" ]]; then', 1)[1]
            guard = 'if [[ -z "${HOME:-}" ]]; then' + guard.split("\nfi\n", 1)[0] + "\nfi\n"
            r = subprocess.run(
                ["bash", "-c", "set -u\n" + guard + 'printf %s "$HOME"'],
                env={k: v for k, v in os.environ.items() if k != "HOME"},
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, (rel, r.stderr))
            self.assertTrue(r.stdout.strip(), rel)


class BindDefaults(unittest.TestCase):
    def test_client_defaults_loopback_and_ctrl_independent(self):
        s = (ROOT / "src/client.sh").read_text()
        self.assertIn(': "${BIND_ADDR:=127.0.0.1}"', s)
        self.assertIn(': "${CTRL_BIND_ADDR:=127.0.0.1}"', s)
        self.assertIn('"external-controller": hp(ctrl_bind, p_ctrl)', s)
        self.assertNotIn('"external-controller": hp(bind, p_ctrl)', s)

    def test_geo_missing_is_info_not_warn(self):
        s = (ROOT / "src/client.sh").read_text()
        self.assertNotIn('print("[WARN] 缺少 geosite', s)
        self.assertNotIn('print("[WARN] 缺少 geoip', s)
        self.assertIn("不影响启动与出网", s)


if __name__ == "__main__":
    unittest.main()
