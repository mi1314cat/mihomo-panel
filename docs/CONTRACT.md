# 非交互契约（mihomo_cli.py）

菜单与 CLI 同核心：服务端「全协议一键生成 → 8 勾选清单 / 9 推荐批次」、
CDN 菜单 13 回源重探测 / 14 ECH 补刷均调用 `src/mihomo_cli.py`。

```bash
python3 src/mihomo_cli.py --json catalog
python3 src/mihomo_cli.py --json batch --recommended --port-base 20000
python3 src/mihomo_cli.py --json batch --select reality,naive,sudoku-v2 --host <IP>
python3 src/mihomo_cli.py --json node add snell-v6 --port 21000
python3 src/mihomo_cli.py --json --yes node del snell-01.yaml
python3 src/mihomo_cli.py --json share create --tag all --ttl 86400 --max-uses 1
python3 src/mihomo_cli.py --json share list|status|refresh
python3 src/mihomo_cli.py --json --yes share revoke --all
python3 src/mihomo_cli.py --json --yes ech regen --mode cdn|self|off
python3 src/mihomo_cli.py --json cdn reprobe --domain <域名>
python3 src/mihomo_cli.py --json core version|install|update --version v1.19.36
python3 src/mihomo_cli.py --json client import --url <分享链接> --name rn
python3 src/mihomo_cli.py --json --yes uninstall --purge [--keep-shares]
bash install.sh server --noninteractive --local <仓库目录>
```

- `--json` / `--yes` 可放任意位置；JSON 信封 `{ok, code, error, data}`。
- 退出码：0 成功 / 1 失败 / 2 用法 / 3 冲突 / 4 不存在 / 5 部分成功。
- 零假成功：合并→严格校验→`mihomo -t`→重启→绑端口核对任一步失败，
  新片段/产物回滚删除并返回非 0；批量部分成功返回 5 并逐项列明。
- 破坏性操作必须 `--yes`；BLOCKED 档（cdn-v-grpc/cdn-t-grpc/trojan-grpc-tls）
  默认关，生成需 `--allow-blocked`。
- 分享走公共 Share-Service，`provider=mihomo`，管理面回环
  （`127.0.0.1:9443` + admin token 文件），旧 share_client 子命令兼容；
  卸载默认吊销本 provider 全部分享，`--keep-shares` 跳过。
  分享服务不存在时不再无校验下载执行：需 `SHARE_SERVICE_INSTALLER`
  本地安装器或 `SHARE_SERVICE_INSTALL_SHA256` 校验值。
- 内核默认锁 `v1.19.36`（`MIHOMO_LOCKED_VERSION`/`--version` 可改，
  `MIHOMO_LATEST=1` 追最新），官方 release digest sha256 强制校验。
- 面板文件 `src/SHA256SUMS` 强制校验（`tools/update_hashes.sh` 更新）。
- ECH：CDN 客户端 `ech-opts.enable` 靠 DNS HTTPS(type65)，域名只进
  `query-server-name`；自建服务端 `generate ech-keypair`，客户端
  `config` 只放 base64，listener `ech-key` 必须与证书同时存在。
- 环境变量：`SRV_ROOT/CLI_ROOT/SRV_BIN/SRV_SERVICE/MIHOMO_PUBLIC_HOST/
  MIHOMO_CLI_NO_SERVICE=1(隔离测试)`，默认值均可改。
