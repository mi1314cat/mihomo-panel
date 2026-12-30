#!/usr/bin/env python3
"""UDP 语义防复发 (2026-12-30 RN 实测钉死)。

Snell v3+ / Sudoku v1 的 udp:true 是 UDP over TCP 隧道, 服务端不开
UDP 套接字属正常; Sudoku v2 udp-mode:on 才是原生 UDP。真正丢 UDP 的
是客户端漏写 udp:true。本测试锁三件事:
1. mhcli 生成的 snell/sudoku 客户端显式 udp=True, snell listener udp=True,
   sudoku v1 listener 不写 udp/udp-mode (内核不读)。
2. all.sh / Sudoku.sh 独立路径的 sudoku 客户端产物带 udp:true。
3. validate 对漏写 udp:true 的 snell/sudoku 客户端告警, 写对不告警。
"""
import os, sys, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "src" / "lib"))


class UdpSemantics(unittest.TestCase):
    def _build(self, nid):
        import mihomo_cli as mh
        tmp = tempfile.mkdtemp()
        os.environ["SRV_ROOT"] = f"{tmp}/srv"
        mh.kernel_version = lambda env: "1.19.36"  # 无内核环境也可测生成
        env = mh.Env()
        opts = mh.opts_from(SimpleNamespace(host="127.0.0.1"), env)
        return mh.build(env, nid, 20023, opts)

    def test_mhcli_snell_udp(self):
        for nid in ("snell", "snell-v6", "snell-v6-unshaped"):
            L, P, _ = self._build(nid)
            self.assertIs(L.get("udp"), True, nid)   # UoT 开关, 无 UDP 监听属正常
            self.assertIs(P.get("udp"), True, nid)

    def test_mhcli_sudoku_v1_udp(self):
        L, P, _ = self._build("sudoku")
        self.assertIs(P.get("udp"), True)            # 漏写=真丢 UDP
        self.assertNotIn("udp", L)                   # v1 listener 无此字段
        self.assertNotIn("udp-mode", L)              # 那是 v2 判版字段

    def test_standalone_sudoku_client_has_udp(self):
        all_sh = (ROOT / "src/conf/all.sh").read_text()
        seg = all_sh.split("g_sudoku() {", 1)[1].split("g_sudoku_v2", 1)[0]
        client = seg.split("proxies:", 1)[1]
        self.assertIn("udp: true", client)
        sudoku_sh = (ROOT / "src/conf/Sudoku.sh").read_text()
        self.assertIn('"udp": True', sudoku_sh)

    def test_validate_warns_missing_client_udp(self):
        import validate as v
        r = v.Report()
        v.validate_one({"proxies": [
            {"name": "s1", "type": "snell", "server": "1.1.1.1", "port": 1,
             "psk": "x" * 16, "version": 4},
            {"name": "s2", "type": "sudoku", "server": "1.1.1.1", "port": 2,
             "key": "k"},
            {"name": "s3", "type": "snell", "server": "1.1.1.1", "port": 3,
             "psk": "x" * 16, "version": 4, "udp": True},
            {"name": "s4", "type": "sudoku", "server": "1.1.1.1", "port": 4,
             "key": "k", "udp": True},
        ]}, r, "t")
        udp_warns = [w for w in r.warns if "udp: true" in w]
        self.assertEqual(len(udp_warns), 2, r.warns)


if __name__ == "__main__":
    unittest.main()
