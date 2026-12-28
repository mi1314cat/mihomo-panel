#!/usr/bin/env bash
# 更新 src/SHA256SUMS 与 src/VERSION（改完 src/ 后跑，提交前必跑）
# VERSION 是 SHA256SUMS 的哈希, 不能进 SHA256SUMS 本身 (循环依赖, 校验必失败)
set -euo pipefail
cd "$(dirname "$0")/.."
grep -v '^#' src/manifest.txt | grep -v '^$' | grep -v 'src/SHA256SUMS' | grep -v 'src/VERSION' | sort -u > /tmp/.mh-manifest
xargs sha256sum < /tmp/.mh-manifest > src/SHA256SUMS
sha256sum src/SHA256SUMS | cut -c1-12 > src/VERSION
echo "VERSION=$(cat src/VERSION) files=$(wc -l < src/SHA256SUMS)"
