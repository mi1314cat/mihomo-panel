#!/usr/bin/env python3
"""mihomo_cli 契约测试（无内核时跳过生成类用例）。"""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "src" / "mihomo_cli.py"

def run(args, env):
    r = subprocess.run([sys.executable, str(CLI), *args],
                       capture_output=True, text=True, env=env)
    return r

class Contract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = dict(os.environ, SRV_ROOT=f"{self.tmp}/srv",
                        CLI_ROOT=f"{self.tmp}/cli", MIHOMO_CLI_NO_SERVICE="1",
                        MIHOMO_PUBLIC_HOST="127.0.0.1")
    def test_catalog_json(self):
        r = run(["--json", "catalog"], self.env)
        self.assertEqual(r.returncode, 0)
        d = json.loads(r.stdout)
        self.assertTrue(d["ok"]); ids = {x["id"] for x in d["data"]["catalog"]}
        for i in ("vless-enc", "naive", "sudoku-v2", "snell-v6", "mieru"):
            self.assertIn(i, ids)
        blocked = [x for x in d["data"]["catalog"] if x["risk"] == "blocked"]
        self.assertTrue(blocked and all(not x["default"] for x in blocked))
    def test_usage_exit2(self):
        r = run(["--json", "node", "add", "nope"], self.env)
        self.assertEqual(r.returncode, 2)
        self.assertFalse(json.loads(r.stdout)["ok"])
    def test_del_requires_yes(self):
        r = run(["--json", "node", "del", "x"], self.env)
        self.assertEqual(r.returncode, 2)
    def test_not_found_exit4(self):
        r = run(["--json", "--yes", "node", "del", "nope-99.yaml"], self.env)
        self.assertEqual(r.returncode, 4)
    def test_batch_dry_run(self):
        r = run(["--json", "batch", "--recommended", "--dry-run"], self.env)
        self.assertEqual(r.returncode, 0)
        self.assertGreaterEqual(len(json.loads(r.stdout)["data"]["plan"]), 15)
    def test_blocked_default_off(self):
        r = run(["--json", "node", "add", "cdn-v-grpc"], self.env)
        self.assertEqual(r.returncode, 2)
    def test_validate_dead_fields(self):
        sys.path.insert(0, str(ROOT / "src" / "lib"))
        import validate as v
        r = v.Report()
        v.validate_one({"proxies": [
            {"name": "a", "type": "trojan", "server": "1.1.1.1", "port": 443,
             "password": "x", "tls": True},
            {"name": "b", "type": "tuic", "server": "1.1.1.1", "port": 443,
             "uuid": "u", "password": "x", "disable-sni": True},
            {"name": "c", "type": "vless", "server": "1.1.1.1", "port": 443,
             "uuid": "u", "sni": "x.com", "network": "grpc", "alpn": ["http/1.1"]},
        ]}, r, "t")
        self.assertGreaterEqual(len(r.errors), 3, r.errors)

if __name__ == "__main__":
    unittest.main()
