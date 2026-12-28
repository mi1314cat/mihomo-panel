# AGENT.md — Mihomo-Core 接入指南（给 AI Agent / 其他项目）

Mihomo（Clash.Meta）管理项目：服务端建节点 + 客户端拉分享导入，9 协议、38 档节点目录（默认 18 档）。状态与已知问题见 [PROJECT_STATUS.md](PROJECT_STATUS.md)，契约见 `docs/CONTRACT.md`（如有）。

## 安装

一条一键命令，进去选服务端、客户端或两者：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/mi1314cat/mihomo-panel/main/install.sh || curl --noproxy '*' -fsSL https://raw.githubusercontent.com/mi1314cat/mihomo-panel/main/install.sh)  # 失效代理变量时自动直连兜底
```

布局：服务端 `/root/catmi/mihomo`、客户端 `/root/catmi/mihomo-client`；旧路径 `/opt/mihomo`、`/opt/mihomo-client` 安装/进面板时自动软链兼容，旧真实目录整目录迁移保配置（双边有内容不合并只告警），自定义根默认不碰真实旧路径。更新只覆盖 `src/`，`conf/` 配置不丢。

非交互（其他项目调用）：`install.sh server|client`，可加 `--noninteractive/--yes`、`--local <dir>` 本地源。

## 非交互调用约定

- 正式契约入口 `src/mihomo_cli.py`：命令后添参数即可跑，无 TTY 不阻塞；`--json/--yes`。
- 退出码：0 成功、1 运行失败、2 用法/缺参、3 校验/冲突、4 不存在、5 批量部分成功。零假成功。
- 节点参数按官方 mihomo 文档推荐值；新协议（Snell v6、Mieru、Sudoku v2、Naive、VLESS Encryption）默认档内，gRPC 已知不通组合默认关并标注。
- 一键全协议可勾选并标注暴露/风险，默认 18 档不全开；ECH 用正确形态生成，CDN 节点须重新生成产物才生效。
- 内核锁官方版本并校验 digest；脚本更新带备份、语法检查与自动回滚。

## 分享联合

调用公共 Share-Service（provider=`mihomo`）：内容本地生成后提交，管理 API 只走回环，公开链接自动用已绑定域名 HTTPS；卸载吊销本 provider 分享，不碰其他 provider。客户端拉分享链接导入转 `proxy-provider`。

## 安全边界

- 改网络/透明代理前武装回滚、保 SSH 直连旁路；不动无关服务。
- 仓库不含密钥、真实证书私钥、服务器信息；默认值可改不写死。
