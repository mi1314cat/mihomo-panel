#!/usr/bin/env bash
# =============================================================
# harden.sh — 服务端加固防呆 (卡 M-RULES-001, 2027-01-02)
#
# 原则 (陈平定): 能用第一, 对用户无感, 小白直接能用。
#   * 权限自愈: conf/out 目录 700、文件 600, 生成默认 umask 077。
#   * 降权: 专用低权限用户 catmi-mihomo (nologin) + systemd 沙箱;
#     预检 (以运行用户 mihomo -t) 不过自动回退 root unit 并明说,
#     绝不留起不来的服务。
#   * controller secret: 空则自动生成 32 位落配置 (600), 不让用户填。
#   * 证书到期 30 天内提醒 (同步本身由 cert_sync.sh timer 负责)。
#
# 模拟/隔离: HARDEN_DRY_RUN=1 时不建用户、不写 /etc、不调 systemctl,
# 只生成 unit 文本与做断言; HARDEN_UNIT_FILE 可指定 unit 落点。
# 本文件只定义函数, 被 source 时不执行任何动作。
# =============================================================

HARDEN_USER="${HARDEN_USER:-catmi-mihomo}"
HARDEN_DRY_RUN="${HARDEN_DRY_RUN:-0}"

_harden_warn() { printf '\033[33m  ⚠ %s\033[0m\n' "$1" >&2; }
_harden_ok()   { printf '\033[32m  ✓ %s\033[0m\n' "$1" >&2; }

# ---------- 1) 权限自愈 ----------
# 目录 700 / 文件 600。证书公钥 .crt 也 600 (运行用户属主, 不影响读取)。
# 日志含连接元数据, 一并 600。失败不中断 (能用第一), 只提示。
harden_fix_perms() { # <root>
    local root="${1:-${SRV_ROOT:-/root/catmi/mihomo}}" d
    umask 077
    for d in "$root/conf" "$root/conf/config.d" "$root/conf/certs" "$root/out"; do
        [[ -d "$d" ]] || continue
        chmod 700 "$d" 2>/dev/null || true
        find "$d" -type d -exec chmod 700 {} + 2>/dev/null || true
        find "$d" -type f -exec chmod 600 {} + 2>/dev/null || true
    done
    local f
    for f in "$root/mihomo.log" "$root/error-mihomo.log" "$root/install_info.env"; do
        [[ -f "$f" ]] && chmod 600 "$f" 2>/dev/null || true
    done
    return 0
}

# 属主校正: 运行用户存在才 chown conf/out/日志; 不存在静默跳过。
harden_fix_owner() { # <root> [user]
    local root="${1:-${SRV_ROOT:-/root/catmi/mihomo}}" user="${2:-$HARDEN_USER}"
    id "$user" >/dev/null 2>&1 || return 0
    [[ "$HARDEN_DRY_RUN" == "1" ]] && return 0
    chown -R "$user" "$root/conf" "$root/out" 2>/dev/null || true
    chown "$user" "$root/mihomo.log" "$root/error-mihomo.log" 2>/dev/null || true
    return 0
}

# ---------- 2) controller secret ----------
harden_gen_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 16
    else
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-32
    fi
}

# 空 secret 自动补; 已有 secret 原样保留 (不轮换, 免得面板/客户端对不上)。
harden_ensure_secret() { # <config.yaml>
    local conf="${1:-}" cur=""
    [[ -f "$conf" ]] || return 0
    cur=$(sed -n 's/^secret:[[:space:]]*//p' "$conf" | head -1 | tr -d '"'"'"' ')
    if [[ -n "$cur" ]]; then
        chmod 600 "$conf" 2>/dev/null || true
        return 0
    fi
    local s; s=$(harden_gen_secret)
    [[ -n "$s" ]] || { _harden_warn "secret 生成失败, 保持原样 (controller 仅回环)"; return 0; }
    if grep -q '^secret:' "$conf"; then
        # 用 python 改写避免 sed 转义问题; secret 只进配置文件, 不打印
        HARDEN_S="$s" python3 - "$conf" <<'PY' 2>/dev/null || return 0
import os, re, sys
p = sys.argv[1]
t = open(p).read()
t = re.sub(r'^secret:.*$', 'secret: "%s"' % os.environ["HARDEN_S"], t, count=1, flags=re.M)
open(p, "w").write(t)
PY
    else
        printf 'secret: "%s"\n' "$s" >> "$conf"
    fi
    chmod 600 "$conf" 2>/dev/null || true
    _harden_ok "controller secret 已自动生成 (32 位, 存配置 600, 无需你填)"
    return 0
}

# ---------- 3) 降权用户 + unit ----------
harden_ensure_user() { # [user]
    local user="${1:-$HARDEN_USER}"
    [[ "${HARDEN_FORCE_USER_FAIL:-0}" == "1" ]] && return 1
    id "$user" >/dev/null 2>&1 && return 0
    if [[ "$HARDEN_DRY_RUN" == "1" ]]; then
        printf 'dry-run: useradd --system --no-create-home --shell /usr/sbin/nologin %s\n' "$user" >&2
        return 0
    fi
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin "$user" 2>/dev/null \
            || useradd --system --no-create-home --shell /bin/false "$user" 2>/dev/null \
            || { _harden_warn "建专用用户 $user 失败, 将回退 root 运行"; return 1; }
    else
        _harden_warn "无 useradd, 将回退 root 运行"; return 1
    fi
    id "$user" >/dev/null 2>&1
}

# 生成 unit 文本到 stdout。user=root 时为回退版 (仍带沙箱中不冲突的项)。
harden_render_unit() { # <install_dir> <user>
    local dir="$1" user="$2"
    cat <<EOF
[Unit]
Description=Mihomo Service
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=$user
ExecStart=$dir/mihomo -d $dir/conf
WorkingDirectory=$dir
Restart=always
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=$dir
ProtectHome=read-only
StandardOutput=append:$dir/mihomo.log
StandardError=append:$dir/error-mihomo.log

[Install]
WantedBy=multi-user.target
EOF
}

# 预检: 以运行用户身份 mihomo -t。无二进制/模拟强制失败 -> 非 0。
harden_precheck() { # <install_dir> <user>
    local dir="$1" user="$2"
    [[ "${HARDEN_FORCE_PRECHECK_FAIL:-0}" == "1" ]] && return 1
    [[ -x "$dir/mihomo" ]] || return 1
    if [[ "$user" == "root" || "$(id -un 2>/dev/null)" == "$user" ]]; then
        "$dir/mihomo" -t -d "$dir/conf" >/dev/null 2>&1
    elif command -v runuser >/dev/null 2>&1; then
        runuser -u "$user" -- "$dir/mihomo" -t -d "$dir/conf" >/dev/null 2>&1
    elif command -v su >/dev/null 2>&1; then
        su -s /bin/sh "$user" -c "'$dir/mihomo' -t -d '$dir/conf'" >/dev/null 2>&1
    else
        return 1
    fi
}

# 写 unit: 先试降权版, 预检不过回退 root 版并明说。返回 0=降权版 2=回退版。
harden_install_unit() { # <install_dir> <service_name>
    local dir="$1" svc="${2:-mihomo}"
    local unit_file="${HARDEN_UNIT_FILE:-/etc/systemd/system/${svc}.service}"
    local user="$HARDEN_USER" rc=0
    if ! harden_ensure_user "$user"; then
        user="root"; rc=2
    elif [[ "$HARDEN_DRY_RUN" != "1" ]] && ! harden_precheck "$dir" "$user"; then
        _harden_warn "降权预检未过 (以 $user 身份 mihomo -t 失败), 自动回退 root 运行, 服务照常能用"
        user="root"; rc=2
    fi
    harden_fix_owner "$dir" "$user"
    if [[ "$HARDEN_DRY_RUN" == "1" ]]; then
        harden_render_unit "$dir" "$user" > "$unit_file" || return 1
        printf 'dry-run: unit 已生成 %s (User=%s)\n' "$unit_file" "$user" >&2
        return $rc
    fi
    harden_render_unit "$dir" "$user" > "$unit_file" || return 1
    chmod 644 "$unit_file" 2>/dev/null || true
    systemctl daemon-reload >/dev/null 2>&1 || true
    [[ $rc -eq 0 ]] && _harden_ok "服务已降权运行 (用户 $user + 沙箱), 对你无感"
    return $rc
}

# ---------- 4) 证书到期提醒 (同步由 cert_sync.sh timer 负责) ----------
harden_cert_expiry_warn() { # <certs_dir>
    local dir="${1:-}" f end now left
    [[ -d "$dir" ]] || return 0
    command -v openssl >/dev/null 2>&1 || return 0
    now=$(date +%s)
    for f in "$dir"/*.crt; do
        [[ -f "$f" ]] || continue
        end=$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2) || continue
        [[ -n "$end" ]] || continue
        local end_s; end_s=$(date -d "$end" +%s 2>/dev/null) || continue
        left=$(( (end_s - now) / 86400 ))
        if (( left < 0 )); then
            _harden_warn "证书已过期: $(basename "$f") (续期同步应自动处理, 若未恢复请重跑面板选证书)"
        elif (( left <= 30 )); then
            _harden_warn "证书 ${left} 天后到期: $(basename "$f") (续期后自动同步, 无需手动)"
        fi
    done
    return 0
}

# ---------- 汇总自愈 (面板启动/生成后调用, 静默为主) ----------
harden_ensure_all() { # [root]
    local root="${1:-${SRV_ROOT:-/root/catmi/mihomo}}"
    umask 077
    harden_fix_perms "$root"
    harden_ensure_secret "$root/conf/config.yaml"
    harden_cert_expiry_warn "$root/conf/certs"
    return 0
}
