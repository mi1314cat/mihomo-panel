#!/usr/bin/env python3
"""build_sub 回归: tag 三式兼容 + 陈旧产物过滤两种 --conf-dir 传法。

2026-12-30 RN 验证修复回同步: --tag reality(协议前缀)/vless-ws(变体名)/
精确桶名都要认; --conf-dir 传 <conf> 与 <conf>/config.d 时
.managed.json 名单都要读得到, 陈旧产物必须被剔除。
"""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_SUB = ROOT / "src" / "share" / "build_sub.py"


class BuildSub(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.out = Path(self.tmp) / "out"
        self.conf = Path(self.tmp) / "conf"
        (self.conf / "config.d").mkdir(parents=True)
        self.out.mkdir(parents=True)
        for fn, name in [("reality_reality_client-01.yaml", "mReality01"),
                         ("reality_reality-grpc_client-02.yaml", "mRealityGrpc02"),
                         ("vless_vless-ws_client-03.yaml", "mVlessWs03"),
                         ("vless_vless-ws_client-99.yaml", "mStale99")]:
            (self.out / fn).write_text(
                "proxies:\n  - {name: %s, type: vless, server: 127.0.0.1,"
                " port: 20000, uuid: 00000000-0000-0000-0000-000000000000}\n" % name)
        (self.conf / "config.d" / ".managed.json").write_text(
            json.dumps(["mReality01", "mRealityGrpc02", "mVlessWs03"]))

    def run_tag(self, tag, conf_dir):
        r = subprocess.run([sys.executable, str(BUILD_SUB), "--out-dir", str(self.out),
                            "--conf-dir", str(conf_dir), "--tag", tag],
                           capture_output=True, text=True)
        names = [l.split("name:")[1].split(",")[0].strip()
                 for l in r.stdout.splitlines() if "name:" in l]
        return r.returncode, names

    def test_tag_three_forms_and_stale_filter_both_conf_forms(self):
        for conf_dir in (self.conf, self.conf / "config.d"):
            self.assertEqual(self.run_tag("all", conf_dir),
                             (0, ["mReality01", "mRealityGrpc02", "mVlessWs03"]))
            self.assertEqual(self.run_tag("reality", conf_dir),
                             (0, ["mReality01", "mRealityGrpc02"]))
            self.assertEqual(self.run_tag("vless-ws", conf_dir),
                             (0, ["mVlessWs03"]))
            self.assertEqual(self.run_tag("reality_reality-grpc", conf_dir),
                             (0, ["mRealityGrpc02"]))
            self.assertEqual(self.run_tag("nope", conf_dir)[0], 1)


if __name__ == "__main__":
    unittest.main()
