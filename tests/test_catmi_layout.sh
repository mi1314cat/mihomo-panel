#!/usr/bin/env bash
# /root/catmi 统一布局: 旧路径迁移/软链兼容单测 (抽 install.sh 函数隔离跑)
set -u
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
say() { :; }; warn() { echo "WARN: $*"; }
# 只抽 catmi_compat 函数体, 不执行 install.sh 其余部分
eval "$(sed -n '/^catmi_compat()/,/^}/p' install.sh)"
pass=0; fail=0
ck() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; fi; }

# 1 旧真实目录 + 新根不存在 -> 迁移保配置 + 软链
mkdir -p "$T/old1/conf"; echo marker > "$T/old1/conf/config.yaml"
catmi_compat "$T/catmi/mihomo" /root/catmi/mihomo "$T/old1" "$T/old1"
ck migrate '[[ $(cat "$T/catmi/mihomo/conf/config.yaml") == marker ]]'
ck symlink '[[ -L "$T/old1" && $(readlink "$T/old1") == "$T/catmi/mihomo" ]]'
ck via-old '[[ $(cat "$T/old1/conf/config.yaml") == marker ]]'

# 2 双边都有内容 -> 不合并不覆盖
mkdir -p "$T/old2" "$T/catmi2"; echo old > "$T/old2/a"; echo new > "$T/catmi2/b"
catmi_compat "$T/catmi2" /root/catmi/mihomo "$T/old2" "$T/old2" >/dev/null
ck both-keep '[[ -f "$T/old2/a" && ! -L "$T/old2" && -f "$T/catmi2/b" && ! -e "$T/catmi2/a" ]]'

# 3 旧路径不存在 + 新根在 -> 建软链, 幂等
mkdir -p "$T/catmi3"
catmi_compat "$T/catmi3" /root/catmi/mihomo "$T/old3" "$T/old3"
catmi_compat "$T/catmi3" /root/catmi/mihomo "$T/old3" "$T/old3"
ck fresh-link '[[ -L "$T/old3" && $(readlink "$T/old3") == "$T/catmi3" ]]'

# 4 自定义根未显式指定旧路径 -> 不碰
mkdir -p "$T/catmi4"
catmi_compat "$T/catmi4" /root/catmi/mihomo "$T/old4" ""
ck custom-skip '[[ ! -e "$T/old4" ]]'

# 5 旧路径是文件 -> 不动
echo x > "$T/old5"; mkdir -p "$T/catmi5"
catmi_compat "$T/catmi5" /root/catmi/mihomo "$T/old5" "$T/old5" >/dev/null
ck file-keep '[[ -f "$T/old5" && ! -L "$T/old5" ]]'

echo "catmi-layout: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
