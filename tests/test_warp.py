import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
import yaml
ROOT = Path(__file__).parent.parent
CLI = ROOT / "src" / "mihomo_cli.py"
FAKE = '''#!/usr/bin/env python3
import json, os, sys
home = os.environ["WARP_CORE_HOME"]
args = sys.argv[1:]
def emit(data): print(json.dumps({"ok": True, "version": "0.3.2", "data": data}))
if args[0] == "capabilities": emit({})
elif args[0] == "status":
    emit({"registered": os.path.exists(os.path.join(home, "reg"))})
elif args[0] == "register":
    os.makedirs(home, exist_ok=True); open(os.path.join(home, "reg"), "w").write("1")
    emit({"registered": True})
elif args[0] == "gen" and args[1] == "outbound":
    emit({"fragment": "proxies:\\n  - name: warp\\n    type: wireguard\\n"
                      "    server: engage.cloudflareclient.com\\n    port: 2408\\n"
                      "    ip: 172.16.0.2/32\\n    private-key: \\"x\\"\\n"
                      "    public-key: \\"y\\"\\n    reserved: [1,2,3]\\n"
                      "    udp: true\\n    mtu: 1280\\n"
                      "    remote-dns-resolve: true\\n    ip-version: ipv4\\n"})
elif args[0] == "gen" and args[1] == "dns":
    emit({"fragment": "dns:\\n  enable: true\\n  ipv6: false\\n"
                      "  enhanced-mode: fake-ip\\n  fake-ip-range: 198.18.0.1/16\\n"
                      "  nameserver: [https://1.1.1.1/dns-query]\\n"
                      "  proxy-server-nameserver: [https://1.1.1.1/dns-query]\\n"})
elif args[0] == "gen" and args[1] == "route":
    a = args
    node = a[a.index("--inbound-tag") + 1]
    egress = a[a.index("--egress") + 1]
    fail = a[a.index("--fail-mode") + 1]
    landing = a[a.index("--landing-tag") + 1] if "--landing-tag" in a else "landing"
    domains = a[a.index("--domains") + 1].split(",") if "--domains" in a else []
    target = "warp-fallback" if fail == "open" else "warp"
    groups = ""
    if fail == "open":
        groups = ("proxy-groups:\\n  - name: warp-fallback\\n    type: fallback\\n"
                  "    proxies: [warp, DIRECT]\\n    url: http://1.1.1.1/cdn-cgi/trace\\n"
                  "    interval: 15\\n    lazy: false\\n")
    if "--landing-first" in a or egress == "landing":
        groups += (f"  - name: {landing}-fallback\\n    type: fallback\\n"
                   f"    proxies: [{landing}, {target}]\\n"
                   "    url: http://1.1.1.1/cdn-cgi/trace\\n    interval: 15\\n    lazy: false\\n")
        if "proxy-groups:" not in groups:
            groups = "proxy-groups:\\n" + groups
    lines = []
    if "--landing-first" in a:
        lines.append(f"  - AND,((IN-NAME,{node}),(IP-CIDR6,::/0,no-resolve)),REJECT")
        lines.append(f"  - IN-NAME,{node},{landing}-fallback")
    for d in domains:
        lines.append(f"  - AND,((DOMAIN-SUFFIX,{d}),(IP-CIDR6,::/0,no-resolve)),REJECT")
        lines.append(f"  - DOMAIN-SUFFIX,{d},{target}")
    if egress == "warp":
        lines.append(f"  - AND,((IN-NAME,{node}),(IP-CIDR6,::/0,no-resolve)),REJECT")
        lines.append(f"  - IN-NAME,{node},{target}")
    elif egress == "landing":
        lines.append(f"  - IN-NAME,{node},{landing}-fallback")
    else:
        lines.append(f"  - IN-NAME,{node},DIRECT")
    emit({"fragment": groups + "rules:\\n" + "\\n".join(lines) + "\\n"})
else:
    print(json.dumps({"ok": False, "message": "bad"})); sys.exit(2)
'''
class T(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); base = Path(self.t.name)
        self.srv = base / "srv"; (self.srv / "conf" / "config.d").mkdir(parents=True)
        (self.srv / "out").mkdir(); (self.srv / "conf" / "certs").mkdir()
        fakebin = base / "mihomo"
        fakebin.write_text("#!/bin/sh\nif [ \"$1\" = -v ]; then echo 'Mihomo Meta v1.19.36'; exit 0; fi\nexit 0\n")
        fakebin.chmod(0o755)
        self.warpbin = base / "warp-core"; self.warpbin.write_text(FAKE); self.warpbin.chmod(0o755)
        self.env = dict(os.environ, SRV_ROOT=str(self.srv), CLI_ROOT=str(base / "cli"),
                        SRV_BIN=str(fakebin), MIHOMO_CLI_NO_SERVICE="1",
                        MIHOMO_WARP_CORE_BIN=str(self.warpbin),
                        MIHOMO_PUBLIC_HOST="203.0.113.9")
        # 两个节点片段 + 一个落地 socks 出站 (proxies)
        for name, port in (("m-ss-34301", 34301), ("m-ss-34302", 34302)):
            (self.srv / "conf" / "config.d" / f"ss-{port}.yaml").write_text(
                f"# mhcli-id: ss\nlisteners:\n  - name: {name}\n    type: shadowsocks\n"
                f"    listen: '::'\n    port: {port}\n    cipher: aes-128-gcm\n"
                "    password: pw123456\n    udp: true\n")
        (self.srv / "conf" / "config.yaml").write_text(yaml.safe_dump({
            "mode": "rule", "ipv6": True,
            "dns": {"enable": True, "ipv6": True, "nameserver": ["223.5.5.5"]},
            "proxies": [{"name": "landing1", "type": "socks5",
                         "server": "127.0.0.1", "port": 34399}],
            "listeners": [], "rules": ["MATCH,DIRECT"]}, sort_keys=False))
    def tearDown(self): self.t.cleanup()
    def cli(self, *args, env=None):
        r = subprocess.run([sys.executable, str(CLI), "--json", *args],
                           capture_output=True, text=True, env=env or self.env)
        return r.returncode, json.loads(r.stdout) if r.stdout.strip() else {}
    def cfg(self):
        return yaml.safe_load((self.srv / "conf" / "config.yaml").read_text())
    def test_not_installed_status_and_mark_blocked_when_auto_off(self):
        env = dict(self.env, MIHOMO_WARP_CORE_BIN=str(Path(self.t.name) / "nope"),
                   MIHOMO_WARP_AUTO_INSTALL="0")
        rc, d = self.cli("warp", "status", env=env)
        self.assertEqual(rc, 0); self.assertFalse(d["data"]["installed"])
        self.assertIn("未安装", d["data"]["hint"])
        rc, d = self.cli("warp", "mark", "m-ss-34301", "on", env=env)
        self.assertNotEqual(rc, 0); self.assertIn("WARP_NOT_INSTALLED", d["error"])
    def test_mark_domain_landing_priority_and_cleanup(self):
        rc, d = self.cli("warp", "ensure"); self.assertEqual(rc, 0, d)
        rc, d = self.cli("warp", "mark", "m-ss-34301", "on"); self.assertEqual(rc, 0, d)
        rc, d = self.cli("warp", "domain", "add", "www.cloudflare.com")
        self.assertEqual(rc, 0, d)
        rc, d = self.cli("warp", "landing", "m-ss-34301", "landing1")
        self.assertEqual(rc, 0, d)
        cfg = self.cfg(); rules = cfg["rules"]
        i_land = next(i for i, r in enumerate(rules) if "landing1-fallback" in r)
        i_dom = next(i for i, r in enumerate(rules) if "DOMAIN-SUFFIX,www.cloudflare.com,warp" in r)
        i_mark = next(i for i, r in enumerate(rules) if r == "IN-NAME,m-ss-34301,warp-fallback")
        self.assertLess(i_land, i_dom); self.assertLess(i_dom, i_mark)
        self.assertEqual(rules[-1], "MATCH,DIRECT")
        self.assertIn("warp", [p["name"] for p in cfg["proxies"]])
        self.assertIn("warp-fallback", [g["name"] for g in cfg["proxy-groups"]])
        self.assertFalse(cfg["dns"]["ipv6"]); self.assertTrue(cfg["sniffer"]["enable"])
        self.assertTrue(cfg["ipv6"])  # 入站双栈不关
        rc, d = self.cli("warp", "uninstall-check")
        self.assertEqual(rc, 1); self.assertFalse(d["data"]["can_uninstall"])
        rc, d = self.cli("warp", "cleanup"); self.assertEqual(rc, 0, d)
        cfg = self.cfg()
        self.assertNotIn("warp", [p["name"] for p in cfg.get("proxies") or []])
        self.assertEqual(cfg["rules"], ["MATCH,DIRECT"])
        self.assertTrue(cfg["dns"]["ipv6"])  # 原 dns 恢复
        self.assertNotIn("sniffer", cfg)
        rc, d = self.cli("warp", "uninstall-check")
        self.assertEqual(rc, 0); self.assertTrue(d["data"]["can_uninstall"])
    def test_fail_closed_and_bad_args(self):
        self.cli("warp", "ensure")
        rc, d = self.cli("warp", "fail-open", "off"); self.assertEqual(rc, 0, d)
        rc, d = self.cli("warp", "mark", "m-ss-34302", "on"); self.assertEqual(rc, 0, d)
        rules = self.cfg()["rules"]
        self.assertIn("IN-NAME,m-ss-34302,warp", rules)
        self.assertNotIn("proxy-groups", self.cfg())
        rc, d = self.cli("warp", "mark", "m-ss-34302", "maybe")
        self.assertEqual(rc, 2)
        rc, d = self.cli("warp", "domain", "add", "not a domain")
        self.assertEqual(rc, 2)
        rc, d = self.cli("warp", "mark", "nope-node", "on")
        self.assertEqual(rc, 4)
    def test_state_600_and_capabilities(self):
        self.cli("warp", "ensure"); self.cli("warp", "mark", "m-ss-34301", "on")
        mode = oct((self.srv / "conf" / "warp.json").stat().st_mode)[-3:]
        self.assertEqual(mode, "600")
        rc, d = self.cli("capabilities"); self.assertEqual(rc, 0)
        self.assertIn("warp.mark", d["data"]["commands"])
if __name__ == "__main__": unittest.main()
