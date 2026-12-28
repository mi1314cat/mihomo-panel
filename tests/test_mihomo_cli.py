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

    def _fixture_node(self, proxy):
        srv = Path(self.tmp) / "srv"
        (srv / "conf" / "config.d").mkdir(parents=True)
        (srv / "out").mkdir(parents=True)
        (srv / "conf" / "config.d" / "vless-01.yaml").write_text(
            "# mhcli-id: vless-ws\n# mhcli-risk: low\n"
            "listeners:\n- name: m-vless-ws-22021\n  type: vless\n"
            "  listen: 0.0.0.0\n  port: 22021\n")
        import yaml
        (srv / "out" / "vless_vless-ws_client-01.yaml").write_text(
            "# mhcli-id: vless-ws\n# mhcli-risk: low\n"
            + yaml.safe_dump({"proxies": [proxy]}, sort_keys=False))
        return srv

    def test_capabilities_and_set_endpoint_ws(self):
        r = run(["--json", "capabilities"], self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        cmds = json.loads(r.stdout)["data"]["commands"]
        self.assertTrue(cmds["server.node.set-endpoint"]["supported"])
        srv = self._fixture_node({
            "name": "m-vless-ws-22021", "type": "vless",
            "server": "198.51.100.10", "port": 22021, "udp": True,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "tls": True, "servername": "origin.example.com",
            "network": "ws",
            "ws-opts": {"path": "/ws",
                        "headers": {"Host": "origin.example.com"}}})
        frag_before = (srv / "conf" / "config.d" / "vless-01.yaml").read_text()
        r = run(["--json", "node", "set-endpoint", "--name", "vless-01",
                 "--server", "tunnel.example.com",
                 "--sni", "tunnel.example.com", "--port", "443"], self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)["data"]
        self.assertFalse(data["server_config_changed"])
        self.assertEqual(
            (srv / "conf" / "config.d" / "vless-01.yaml").read_text(),
            frag_before)
        import yaml
        text = (srv / "out" / "vless_vless-ws_client-01.yaml").read_text()
        self.assertIn("# mhcli-id: vless-ws", text)  # 文件头保留
        p = yaml.safe_load(text)["proxies"][0]
        self.assertEqual(p["server"], "tunnel.example.com")
        self.assertEqual(p["port"], 443)
        self.assertEqual(p["servername"], "tunnel.example.com")
        self.assertEqual(p["ws-opts"]["headers"]["Host"],
                         "tunnel.example.com")

    def test_set_endpoint_refuses_reality_and_missing(self):
        self._fixture_node({
            "name": "m-vless-ws-22021", "type": "vless",
            "server": "198.51.100.10", "port": 22021,
            "uuid": "00000000-0000-4000-8000-000000000001",
            "network": "tcp",
            "reality-opts": {"public-key": "x", "short-id": "ab"}})
        r = run(["--json", "node", "set-endpoint",
                 "--name", "m-vless-ws-22021",
                 "--server", "tunnel.example.com"], self.env)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertTrue(json.loads(r.stdout)["data"]["unsupported"])
        r = run(["--json", "node", "set-endpoint", "--name", "nope",
                 "--server", "tunnel.example.com"], self.env)
        self.assertEqual(r.returncode, 4)
        r = run(["--json", "node", "set-endpoint", "--name", "x",
                 "--server", "198.51.100.10"], self.env)
        self.assertEqual(r.returncode, 2)


    def test_client_import_panel_reg_and_config_preserved(self):
        # 面板写的 subscriptions.json 是 {"subscriptions":[...]} 格式,
        # CLI import 曾在此崩溃; 且 regen 曾把端口/密钥重置为 7890/空。
        cli = Path(self.tmp) / "cli"
        (cli / "conf" / "providers").mkdir(parents=True)
        (cli / "subscriptions.json").write_text(json.dumps(
            {"subscriptions": [{"prefix": "oldhash", "url": "https://x/s",
                                "kind": "http-oneshot", "name": "old"}]}))
        (cli / "conf" / "config.yaml").write_text(
            "mixed-port: 17890\nallow-lan: false\nbind-address: 127.0.0.1\n"
            "external-controller: 127.0.0.1:19091\nsecret: keepme\n")
        src = Path(self.tmp) / "sub.yaml"
        src.write_text("proxies:\n- name: n1\n  type: ss\n"
                       "  server: 198.51.100.10\n  port: 8388\n"
                       "  cipher: aes-128-gcm\n  password: pw\n")
        r = run(["--json", "client", "import", "--file", str(src),
                 "--name", "grp1"], self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(json.loads(r.stdout)["ok"])
        reg = json.loads((cli / "subscriptions.json").read_text())
        self.assertIn("subscriptions", reg)
        self.assertEqual({x["prefix"] for x in reg["subscriptions"]},
                         {"oldhash", "grp1"})
        cfg = (cli / "conf" / "config.yaml").read_text()
        self.assertIn("mixed-port: 17890", cfg)
        self.assertIn("127.0.0.1:19091", cfg)
        self.assertIn("secret: keepme", cfg)
        r = run(["--json", "--yes", "client", "del", "--name", "grp1"],
                self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        reg = json.loads((cli / "subscriptions.json").read_text())
        self.assertEqual([x["prefix"] for x in reg["subscriptions"]],
                         ["oldhash"])

if __name__ == "__main__":
    unittest.main()
