#!/usr/bin/env python3
"""mihomo_cli.py — mihomo-panel 正式非交互契约（菜单与 CLI 同核心）。

契约（与 SB sbcli 对齐）:
  全局 --json / --yes 可放在任意位置；--json 时 stdout 只输出一个 JSON 信封
  {"ok": bool, "code": int, "error": str|null, "data": {...}}
  退出码: 0 成功 / 1 失败 / 2 用法错误 / 3 冲突(已存在/端口占用) /
          4 不存在 / 5 部分成功。零假成功: 校验/重载/绑端口任一步失败
          都回滚新片段与产物并返回非 0。
  破坏性操作（del/uninstall/batch --all/ech regen --apply）必须 --yes。

环境变量（默认值可改，不写死）:
  SRV_ROOT=/root/catmi/mihomo  CLI_ROOT=/root/catmi/mihomo-client
  SRV_BIN=$SRV_ROOT/mihomo     SRV_SERVICE=mihomo
  MIHOMO_PUBLIC_HOST           客户端产物 server 字段（缺省探测本机地址）
  MIHOMO_CLI_NO_SERVICE=1      隔离测试: 只合并+校验，不重启服务
  SHARE_PROVIDER=mihomo        公共 Share-Service provider（管理面回环）
"""
from __future__ import annotations
import argparse, base64, glob, hashlib, json, os, re, secrets, shutil, socket
import subprocess, sys, time, urllib.request, uuid as uuidlib
from pathlib import Path

try:
    import yaml
except ImportError:
    print(json.dumps({"ok": False, "code": 1, "error": "需要 PyYAML", "data": {}}))
    sys.exit(1)

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_CONFLICT, EXIT_NOT_FOUND, EXIT_PARTIAL = 0, 1, 2, 3, 4, 5
SRC = Path(__file__).resolve().parent
LOCKED_KERNEL = os.environ.get("MIHOMO_LOCKED_VERSION", "v1.19.36")

class CliError(Exception):
    def __init__(self, code, msg, data=None):
        super().__init__(msg); self.code = code; self.msg = msg; self.data = data or {}

class Env:
    def __init__(self):
        self.srv = Path(os.environ.get("SRV_ROOT", "/root/catmi/mihomo"))
        self.cli = Path(os.environ.get("CLI_ROOT", "/root/catmi/mihomo-client"))
        self.bin = Path(os.environ.get("SRV_BIN", str(self.srv / "mihomo")))
        self.service = os.environ.get("SRV_SERVICE", "mihomo")
        self.no_service = os.environ.get("MIHOMO_CLI_NO_SERVICE") == "1"
        # WARP 接入: 每内核独立 warp-core home (独立账号, 禁多实例共享)
        self.warp_home = Path(os.environ.get(
            "MIHOMO_WARP_HOME", str(self.srv / "warp-core-home")))
    @property
    def conf(self): return self.srv / "conf"
    @property
    def configd(self): return self.conf / "config.d"
    @property
    def out(self): return self.srv / "out"
    @property
    def certs(self): return self.conf / "certs"

# ---------------------------------------------------------------- catalog
# risk: low 推荐 / medium 可选 / high 高风险(特征/明文/兼容) / blocked 已知不通
CATALOG = {
 # id: (label, mproto, risk, default, need, min_kernel, note)
 "reality":        ("VLESS+REALITY", "reality", "low", True, "reality", "", "直连首选"),
 "reality-grpc":   ("VLESS+gRPC+REALITY", "reality", "low", True, "reality", "", "ALPN h2"),
 "reality-xhttp":  ("VLESS+XHTTP+REALITY", "reality", "low", True, "reality", "", ""),
 "trojan":         ("Trojan+REALITY", "trojan", "low", True, "reality", "", ""),
 "trojan-grpc":    ("Trojan+gRPC+REALITY", "trojan", "medium", True, "reality", "", "ALPN h2"),
 "trojan-tls":     ("Trojan+TLS", "trojan", "low", True, "cert", "", "无 tls 死字段"),
 "trojan-grpc-tls":("Trojan+gRPC+TLS", "trojan", "blocked", False, "cert", "", "BLOCKED: 历史直连不通, 默认关"),
 "vless-ws":       ("VLESS+WS+TLS", "vless", "low", True, "cert", "", "可配 ECH"),
 "vless-grpc-tls": ("VLESS+gRPC+TLS", "vless", "medium", False, "cert", "", "ALPN 必须 h2"),
 "xhttp-tls":      ("VLESS+XHTTP+TLS", "vless", "low", True, "cert", "", ""),
 "xhttp-split":    ("VLESS+XHTTP 分离", "vless", "medium", False, "cert", "", "双端口"),
 "vless-enc":      ("VLESS Encryption(ML-KEM)", "vless", "low", True, "none", "", "1rtt 默认开, 分享链接长"),
 "vmess-reality":  ("VMess+REALITY", "vmess", "high", False, "reality", "", "特征明显"),
 "vmess-grpc":     ("VMess+gRPC+REALITY", "vmess", "high", False, "reality", "", "特征明显"),
 "vmess-mkcp":     ("VMess+mKCP", "vmess", "high", False, "cert", "", "UDP, 曾卡死客户端"),
 "vmess-mekya":    ("VMess+Mekya", "vmess", "high", False, "cert", "", "UDP, 曾卡死客户端"),
 "xhttp-cdn":      ("VLESS+XHTTP+CDN", "vless", "medium", False, "cdn", "", "需真域名+真证书"),
 "cdn-v-ws":       ("CDN VLESS+WS", "vless", "medium", False, "cdn", "", "ECH 靠 DNS type65"),
 "cdn-t-ws":       ("CDN Trojan+WS", "trojan", "medium", False, "cdn", "", "ECH 靠 DNS type65"),
 "cdn-m-ws":       ("CDN VMess+WS", "vmess", "high", False, "cdn", "", ""),
 "cdn-v-grpc":     ("CDN VLESS+gRPC", "vless", "blocked", False, "cdn", "", "BLOCKED: CDN 不通, 默认关"),
 "cdn-t-grpc":     ("CDN Trojan+gRPC", "trojan", "blocked", False, "cdn", "", "BLOCKED: 直连亦不通, 默认关"),
 "cdn-m-grpc":     ("CDN VMess+gRPC", "vmess", "high", False, "cdn", "", ""),
 "hysteria2":      ("Hysteria2", "hysteria2", "low", True, "cert", "", "up/down 纯数字 Mbps"),
 "hysteria2-ports":("Hysteria2 端口跳跃", "hysteria2", "medium", False, "cert", "", "原生 ports 替代 DNAT"),
 "tuicv5":         ("TUIC v5", "tuicv5", "low", True, "cert", "", "禁 disable-sni"),
 "anytls":         ("AnyTLS", "anytls", "low", True, "cert", "", "alpn 显式 h2,http/1.1"),
 "ss":             ("Shadowsocks", "ss", "high", False, "none", "", "无伪装"),
 "ss-2022-multi":  ("SS2022 多用户", "ss", "medium", False, "none", "1.19.34", "users map, 2022-blake3"),
 "snell":          ("Snell v4", "snell", "medium", True, "none", "", "老客户端兼容; UDP走TCP隧道(UoT),无UDP监听属正常"),
 "snell-v6":       ("Snell v6 default", "snell", "low", True, "none", "1.19.34", "加密+整形, PSK 12-255, 禁 obfs; UDP=UoT无UDP监听"),
 "snell-v6-unshaped": ("Snell v6 unshaped", "snell", "medium", False, "none", "1.19.34", "加密不整形; UDP=UoT无UDP监听"),
 "mieru":          ("Mieru TCP", "mieru", "low", True, "none", "", "LOW+STANDARD, 两端时钟需同步"),
 "mieru-udp":      ("Mieru UDP", "mieru", "medium", False, "none", "", "需放行 UDP"),
 "sudoku":         ("Sudoku v1", "sudoku", "medium", True, "none", "", "httpmask legacy, padding 2/7; UDP走TCP(UoT),无UDP监听属正常"),
 "sudoku-v2":      ("Sudoku v2", "sudoku", "low", True, "none", "1.19.36", "X25519, users 判版, httpmask 写了才启用; udp-mode on=原生UDP监听"),
 "naive":          ("Naive HTTPS", "naive", "low", True, "cert", "1.19.36", "证书有效期必须 <=365 天"),
 "naive-quic":     ("Naive QUIC", "naive", "medium", False, "cert", "1.19.36", "h3, bbr"),
}
ALIASES = {"tuic": "tuicv5", "hy2": "hysteria2", "snell-v4": "snell"}

def canon(i):
    i = ALIASES.get(i, i)
    if i not in CATALOG:
        raise CliError(EXIT_USAGE, f"未知节点档位: {i}（catalog 查看全部）")
    return i

# ---------------------------------------------------------------- helpers
def run(cmd, timeout=60, cwd=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)

def kernel_version(env):
    if not env.bin.exists(): return ""
    r = run([str(env.bin), "-v"], timeout=10)
    m = re.search(r"v(\d+\.\d+\.\d+)", r.stdout + r.stderr)
    return m.group(1) if m else ""

def ver_ge(a, b):
    if not b: return True
    if not a: return False
    pa = [int(x) for x in a.split(".")]; pb = [int(x) for x in b.split(".")]
    return pa >= pb

def public_host(env, explicit=""):
    h = explicit or os.environ.get("MIHOMO_PUBLIC_HOST", "")
    if h: return h
    envf = env.srv / "install_info.env"
    if envf.exists():
        for line in envf.read_text(errors="ignore").splitlines():
            m = re.match(r'PUBLIC_IP="?([^"\n]+)"?', line)
            if m: return m.group(1)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]; s.close(); return ip
    except OSError:
        return "127.0.0.1"

def ensure_dirs(env):
    for d in (env.configd, env.out, env.certs, env.conf):
        d.mkdir(parents=True, exist_ok=True)
    cfg = env.conf / "config.yaml"
    if not cfg.exists():
        cfg.write_text(yaml.safe_dump({
            "mode": "rule", "log-level": "info", "ipv6": True,
            "dns": {"enable": True, "ipv6": True,
                    "default-nameserver": ["223.5.5.5", "1.1.1.1"],
                    "nameserver": ["https://dns.alidns.com/dns-query",
                                   "https://cloudflare-dns.com/dns-query"]},
            "listeners": [], "rules": ["MATCH,DIRECT"]}, sort_keys=False))

def used_ports(env):
    ports = set()
    for f in glob.glob(str(env.configd / "*.yaml")):
        try: d = (lambda _d: _d if isinstance(_d, dict) else {})(yaml.safe_load(Path(f).read_text()))
        except Exception: continue
        for l in d.get("listeners") or []:
            p = str(l.get("port", ""))
            for part in p.split(","):
                if "-" in part:
                    a, b = part.split("-", 1)
                    if a.isdigit() and b.isdigit(): ports.update(range(int(a), int(b) + 1))
                elif part.isdigit(): ports.add(int(part))
    r = run(["ss", "-tuln"], timeout=10)
    for m in re.finditer(r"[:.](\d{2,5})\s", r.stdout):
        ports.add(int(m.group(1)))
    return ports

def alloc_port(env, base, explicit=0):
    used = used_ports(env)
    if explicit:
        if explicit in used:
            raise CliError(EXIT_CONFLICT, f"端口已被占用: {explicit}")
        return explicit
    p = base
    while p in used: p += 1
    if p > 65535: raise CliError(EXIT_FAIL, "无可用端口")
    return p

def next_index(env, mproto):
    used = set()
    for f in glob.glob(str(env.configd / f"{mproto}-[0-9][0-9].yaml")):
        m = re.search(r"-(\d\d)\.yaml$", f)
        if m: used.add(int(m.group(1)))
    for i in range(1, 100):
        if i not in used: return f"{i:02d}"
    raise CliError(EXIT_CONFLICT, f"{mproto} 编号已满(99)")

def gen(env, *args):
    r = run([str(env.bin), "generate", *args], timeout=15)
    if r.returncode != 0:
        raise CliError(EXIT_FAIL, f"mihomo generate {args[0]} 失败: {(r.stderr or r.stdout)[-300:]}")
    return r.stdout

def kv(out, key):
    m = re.search(rf"^{re.escape(key)}:\s*\"?([^\"\n]+)\"?\s*$", out, re.M)
    return m.group(1).strip() if m else ""


# ---- 真证书自动发现：无域名建 TLS 节点时优先用本机已有真证书，
# 禁止静默落到 self-signed.invalid 占位；无真证书才自签并显式警告。
CERT_NOTICE = {"mode": "", "domain": "", "warning": ""}

def _cert_info(path):
    r = run(["openssl", "x509", "-in", str(path), "-noout", "-subject",
             "-issuer", "-enddate", "-ext", "subjectAltName"], timeout=10)
    if r.returncode != 0:
        r = run(["openssl", "x509", "-in", str(path), "-noout", "-subject",
                 "-issuer", "-enddate"], timeout=10)
        if r.returncode != 0: return None
    subj = re.search(r"subject=(.*)", r.stdout); iss = re.search(r"issuer=(.*)", r.stdout)
    sans = [d.lower() for d in re.findall(r"DNS:([A-Za-z0-9.*-]+)", r.stdout)]
    exp = None
    m = re.search(r"notAfter=(.*)", r.stdout)
    if m:
        try:
            from datetime import datetime, timezone
            exp = datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except Exception: pass
    from datetime import datetime, timezone
    trusted = bool(subj and iss and subj.group(1).strip() != iss.group(1).strip()
                   and sans and (exp is None or exp > datetime.now(timezone.utc)))
    domains = [d for d in sans if not d.startswith("*.") and not d.endswith(".invalid")
               and d != "example.com"]
    return {"sans": sans, "domains": domains, "trusted": trusted and bool(domains),
            "expires": exp}

def _pair_key(cert):
    d, base = Path(cert).parent, Path(cert).name
    stem = re.sub(r"\.(crt|pem|cer)$", "", base)
    for cand in (d/"privkey.pem", d/(stem+".key"), d/"key.pem",
                 d/(stem.replace("fullchain","privkey")+".pem"),
                 d/(stem.replace("cert","key")+".pem"), d/(stem+"-key.pem")):
        if cand != Path(cert) and cand.is_file(): return cand
    return None

def find_real_cert(env, domain=""):
    """扫 letsencrypt/acme/catmi 已有真证书（issuer!=subject、未过期、
    SAN 非占位）。domain 给定时只认覆盖该域名的；否则取到期最晚者。
    返回 (cert, key, sni) 或 None。MIHOMO_CERT_SEARCH 可覆盖搜索根。"""
    roots = [x for x in os.environ.get("MIHOMO_CERT_SEARCH", "").split(":") if x] or \
        ["/etc/letsencrypt/live", str(Path.home()/".acme.sh"), "/root/.acme.sh",
         "/root/catmi"]
    pats = ("*/fullchain.pem", "*/cert.pem", "*/*.crt", "*/*.cer",
            "*/*/*.crt", "*/*/fullchain.pem", "*.crt", "*.pem")
    seen, cands = set(), []
    for root in roots:
        if not Path(root).is_dir(): continue
        for pat in pats:
            for f in sorted(glob.glob(str(Path(root)/pat)))[:300]:
                if re.search(r"(privkey|[-_.]key\b|key[-_.])", Path(f).name, re.I): continue
                rp = os.path.realpath(f)
                if rp in seen: continue
                seen.add(rp)
                info = _cert_info(f)
                if not info or not info["trusted"]: continue
                key = _pair_key(f)
                if not key: continue
                if domain:
                    ok = domain in info["sans"] or any(
                        d.startswith("*.") and domain.endswith(d[1:]) for d in info["sans"])
                    if not ok: continue
                    sni = domain
                else:
                    sni = info["domains"][0]
                catmi_score = 1 if "/catmi/" in f else 0
                cands.append((catmi_score, info["expires"] is not None, info["expires"], f, str(key), sni))
    if not cands: return None
    cands.sort(key=lambda x: (x[0], x[1]))
    _s, _h, _e, cert, key, sni = cands[-1]
    return cert, key, sni

def _install_real_cert(env, cert, key, sni):
    """复制真证书到内核可读路径 conf/certs/real-<sni>.crt/.key（续期后
    重新建节点或跑 cert 刷新会重拷；源路径记在 .src 供 hook 定位）。"""
    env.certs.mkdir(parents=True, exist_ok=True)
    crt = env.certs / f"real-{sni}.crt"; k = env.certs / f"real-{sni}.key"
    for src, dst, mode in ((cert, crt, 0o644), (key, k, 0o600)):
        tmp = dst.with_suffix(dst.suffix + ".tmp")
        shutil.copyfile(src, tmp); os.chmod(tmp, mode); os.replace(tmp, dst)
    (env.certs / f"real-{sni}.src").write_text(f"{cert}\n{key}\n")
    return str(crt), str(k)

def ensure_cert(env, domain, host, cert="", key=""):
    """返回 (cert_path, key_path, sni, trusted)。自签固定 365 天（Naive 硬限）。"""
    if cert and key:
        if not Path(cert).exists() or not Path(key).exists():
            raise CliError(EXIT_NOT_FOUND, "证书/私钥文件不存在")
        info = _cert_info(cert)
        sni = domain or (info["domains"][0] if info and info["domains"] else host)
        trusted = bool(info["trusted"]) if info else True
        # SAFE_PATHS: 内核只读 -d(conf/) 内证书。显式 --cert 在 conf/ 外
        # (如 /etc/letsencrypt) 必须复制进 conf/certs 再引用, 否则 listener
        # 起不来 (清装实测 13 档因此失败)。已在 conf/ 内直用不复制。
        conf_root = os.path.realpath(env.conf)
        def _inside(p):
            rp = os.path.realpath(p)
            return rp == conf_root or rp.startswith(conf_root + os.sep)
        if _inside(cert) and _inside(key):
            return cert, key, sni, trusted
        import hashlib
        tag = hashlib.sha256(os.path.realpath(cert).encode()).hexdigest()[:8]
        stem = re.sub(r"[^A-Za-z0-9._-]", "_", Path(cert).stem) or "cert"
        env.certs.mkdir(parents=True, exist_ok=True)
        crt = env.certs / f"explicit-{stem}-{tag}.crt"
        k = env.certs / f"explicit-{stem}-{tag}.key"
        for src, dst, mode in ((cert, crt, 0o644), (key, k, 0o600)):
            tmp = dst.with_suffix(dst.suffix + ".tmp")
            shutil.copyfile(src, tmp); os.chmod(tmp, mode); os.replace(tmp, dst)
        (env.certs / f"explicit-{stem}-{tag}.src").write_text(f"{cert}\n{key}\n")
        CERT_NOTICE.update(mode="explicit-cert", domain=sni, warning="")
        return str(crt), str(k), sni, trusted
    if bool(cert) != bool(key):
        raise CliError(EXIT_USAGE, "--cert 与 --key 必须同时提供")
    # 无显式证书：先找本机真证书（给了域名找覆盖该域名的，
    # 没给域名自动选真证书域名），找到就用真证书、客户端正常校验。
    found = find_real_cert(env, domain)
    if found:
        crt_r, key_r, sni_r = found
        crt_i, key_i = _install_real_cert(env, crt_r, key_r, sni_r)
        CERT_NOTICE.update(mode="real-cert", domain=sni_r, warning="")
        return crt_i, key_i, sni_r, True
    sni = domain or "self-signed.invalid"
    CERT_NOTICE.update(mode="self-signed", domain=sni, warning=(
        f"警告：本机未找到可用真证书，已自签证书（SNI={sni}），"
        "客户端将跳过证书校验（skip-cert-verify）；"
        "请申请真证书后重建节点，不要长期使用占位/自签。"))
    crt = env.certs / "cli-self.crt"; k = env.certs / "cli-self.key"
    if crt.exists() and k.exists():
        # 有效期 >365 天的旧自签会让 Naive 被 Chromium 拒绝，强制重签
        r = run(["openssl", "x509", "-in", str(crt), "-noout", "-enddate", "-startdate"])
        days = None
        try:
            from datetime import datetime
            ds = dict(re.findall(r"(notBefore|notAfter)=(.*)", r.stdout))
            fmt = "%b %d %H:%M:%S %Y %Z"
            days = (datetime.strptime(ds["notAfter"].strip(), fmt)
                    - datetime.strptime(ds["notBefore"].strip(), fmt)).days
        except Exception: pass
        san = run(["openssl", "x509", "-in", str(crt), "-noout", "-ext", "subjectAltName"]).stdout
        if days is not None and days <= 365 and sni in san:
            return str(crt), str(k), sni, False
    san = f"DNS:{sni}"
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", host or ""):
        san += f",IP:{host}"
    r = run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(k), "-out", str(crt), "-days", "365",
             "-subj", f"/CN={sni}", "-addext", f"subjectAltName={san}"], timeout=30)
    if r.returncode != 0:
        raise CliError(EXIT_FAIL, f"自签证书生成失败: {r.stderr[-300:]}")
    os.chmod(k, 0o600)
    return str(crt), str(k), sni, False

def cert_days(cert):
    r = run(["openssl", "x509", "-in", cert, "-noout", "-enddate", "-startdate"])
    try:
        from datetime import datetime
        ds = dict(re.findall(r"(notBefore|notAfter)=(.*)", r.stdout))
        fmt = "%b %d %H:%M:%S %Y %Z"
        return (datetime.strptime(ds["notAfter"].strip(), fmt)
                - datetime.strptime(ds["notBefore"].strip(), fmt)).days
    except Exception:
        return None

# ---------------------------------------------------------------- generators
def build(env, nid, port, opts):
    """返回 (listener, proxy, extra_ports)。每节点独立凭据。"""
    label, mproto, risk, _d, need, mink, _n = CATALOG[nid]
    kv_ = kernel_version(env)
    if mink and not ver_ge(kv_, mink):
        raise CliError(EXIT_FAIL, f"{nid} 需要内核 >= {mink}，当前 {kv_ or '未知'}")
    host = opts["host"]; name = f"m-{nid}-{port}"
    uid = str(uuidlib.uuid4()); pw = secrets.token_urlsafe(18)
    # 双栈监听: IPv6 入站绝不阻拦 (WARP 只影响出站); :: 同时收 v4/v6
    L = {"name": name, "listen": "::", "port": port}
    P = {"name": name, "server": host, "port": port, "udp": True}
    extra = []
    dest = opts["dest"]
    def reality(proto):
        out = gen(env, "reality-keypair")
        priv, pub = kv(out, "PrivateKey"), kv(out, "PublicKey")
        sid = secrets.token_hex(4)
        L.update(type=proto, **{"reality-config": {
            "dest": f"{dest}:443", "private-key": priv,
            "short-id": [sid], "server-names": [dest]}})
        P.update(type=proto, tls=True, **{"reality-opts": {"public-key": pub, "short-id": sid},
                 "client-fingerprint": opts["fp"]})
        if proto in ("vless", "vmess"): P["servername"] = dest
        else: P["sni"] = dest
    def tls(proto):
        crt, key, sni, trusted = ensure_cert(env, opts["domain"], host, opts["cert"], opts["key"])
        L.update(type=proto, certificate=crt, **{"private-key": key})
        P.update(type=proto, **{"skip-cert-verify": not trusted, "client-fingerprint": opts["fp"]})
        if proto in ("vless", "vmess"): P["servername"] = sni
        else: P["sni"] = sni
        return crt, key, sni, trusted
    def ech_apply(crt=None):
        mode = opts["ech"]
        if mode == "off": return
        if mode == "cdn":
            # CDN: 服务端不配 ech-key，客户端靠 DNS HTTPS(type65) 取 ECHConfig
            P["ech-opts"] = {"enable": True,
                             "query-server-name": opts["ech_query"] or "cloudflare-ech.com"}
        elif mode == "self":
            plain = opts["domain"] or CERT_NOTICE.get("domain") or "self-signed.invalid"
            out = gen(env, "ech-keypair", plain)
            cfg = kv(out, "Config")
            m = re.search(r"(-----BEGIN ECH KEYS-----.*?-----END ECH KEYS-----)", out, re.S)
            if not cfg or not m:
                raise CliError(EXIT_FAIL, "ECH 密钥生成解析失败")
            # ech-key 必须与 certificate+private-key 同时存在才加载
            L["ech-key"] = m.group(1)
            P["ech-opts"] = {"enable": True, "config": cfg}
        else:
            raise CliError(EXIT_USAGE, f"--ech 只能 off/cdn/self: {mode}")
    svc = "gs" + secrets.token_hex(3); path = "/" + secrets.token_hex(4)

    if nid in ("reality", "reality-grpc", "reality-xhttp", "trojan", "trojan-grpc",
               "vmess-reality", "vmess-grpc"):
        proto = {"reality": "vless", "reality-grpc": "vless", "reality-xhttp": "vless",
                 "trojan": "trojan", "trojan-grpc": "trojan",
                 "vmess-reality": "vmess", "vmess-grpc": "vmess"}[nid]
        reality(proto)
        if proto == "trojan":
            L["users"] = [{"username": name, "password": pw}]; P["password"] = pw
        elif proto == "vmess":
            L["users"] = [{"uuid": uid, "alterId": 0}]
            P.update(uuid=uid, alterId=0, cipher="auto", **{"global-padding": True,
                     "authenticated-length": True})
        else:
            L["users"] = [{"uuid": uid}]; P["uuid"] = uid
            if nid == "reality": P["flow"] = "xtls-rprx-vision"; L["users"][0]["flow"] = "xtls-rprx-vision"
        if "grpc" in nid:
            L["grpc-service-name"] = svc
            P.update(network="grpc", alpn=["h2"], **{"grpc-opts": {"grpc-service-name": svc}})
        elif "xhttp" in nid:
            L["xhttp-config"] = {"path": path, "mode": "auto", "x-padding-bytes": "100-1000"}
            P.update(network="xhttp", **{"xhttp-opts": {"path": path, "mode": "auto",
                     "x-padding-bytes": "100-1000"}})
        elif proto == "vmess":
            P["network"] = "tcp"
    elif nid == "vless-enc":
        out = gen(env, "vless-x25519")
        dec = re.search(r'\[Server\] decryption:\s*"([^"]+)"', out)
        enc = re.search(r'\[Client\] encryption:\s*"([^"]+)"', out)
        if not dec or not enc: raise CliError(EXIT_FAIL, "VLESS ENC 密钥解析失败")
        # 官方 generate 默认 0rtt 有重放面，改 1rtt
        enc_s = enc.group(1).replace(".native.0rtt.", ".native.1rtt.")
        L.update(type="vless", decryption=dec.group(1), users=[{"uuid": uid}])
        P.update(type="vless", uuid=uid, encryption=enc_s, **{"client-fingerprint": opts["fp"]})
    elif nid in ("trojan-tls", "trojan-grpc-tls", "vless-ws", "vless-grpc-tls",
                 "xhttp-tls", "xhttp-split", "vmess-mkcp", "vmess-mekya"):
        proto = "trojan" if nid.startswith("trojan") else ("vmess" if nid.startswith("vmess") else "vless")
        tls(proto); P["tls"] = True
        if proto == "trojan":
            L["users"] = [{"username": name, "password": pw}]; P["password"] = pw
            # trojan 无 tls 字段，写了静默忽略 —— 删掉
            P.pop("tls", None)
        elif proto == "vmess":
            L["users"] = [{"uuid": uid, "alterId": 0}]
            P.update(uuid=uid, alterId=0, cipher="auto")
        else:
            L["users"] = [{"uuid": uid}]; P["uuid"] = uid
        if "grpc" in nid:
            L["grpc-service-name"] = svc
            P.update(network="grpc", alpn=["h2"], **{"grpc-opts": {"grpc-service-name": svc}})
        elif nid == "vless-ws":
            L["ws-path"] = path
            P.update(network="ws", alpn=["http/1.1"],
                     **{"ws-opts": {"path": path, "headers": {"Host": P["servername"]}}})
        elif nid in ("xhttp-tls", "xhttp-split"):
            L["xhttp-config"] = {"path": path, "mode": "auto", "x-padding-bytes": "100-1000"}
            P.update(network="xhttp", **{"xhttp-opts": {"path": path, "mode": "auto",
                     "x-padding-bytes": "100-1000"}})
            if nid == "xhttp-split":
                # 必须单 listener 双端口 "p1,p2" 共用 sessions 表; 两个
                # listener 条目下行落另一张表, 永远 0 字节 (all.sh 实测 B/C)。
                # download-settings 扁平字段 server/port/tls/servername/path,
                # 没有 network/xhttp-opts 嵌套。
                p2 = alloc_port(env, port + 1)
                extra.append(p2)
                L["port"] = f"{port},{p2}"
                P["xhttp-opts"]["download-settings"] = {
                    "server": host, "port": p2, "tls": True,
                    "servername": P["servername"],
                    "skip-cert-verify": P["skip-cert-verify"], "path": path}
        elif nid == "vmess-mkcp":
            L["mkcp-config"] = {"enable": True, "mtu": 1350, "tti": 50,
                                "uplink-capacity": 50, "downlink-capacity": 200,
                                "congestion": False, "read-buffer": 2097152,
                                "write-buffer": 2097152}
            P.update(network="mkcp", **{"mkcp-opts": {"mtu": 1350, "tti": 50,
                     "uplink-capacity": 50, "downlink-capacity": 200, "congestion": False}})
        elif nid == "vmess-mekya":
            # 实测(v1.19.36 双机): 必须 mekya-opts.url 指向本 listener,
            # 两端 kcp 参数齐全; 且绝不能带 smux/mux brutal —— 内核报
            # "nested multiplexing is not supported ... *mkcp.Conn"。
            kcp = {"mtu": 1350, "tti": 15, "uplink-capacity": 40,
                   "downlink-capacity": 2000, "congestion": False,
                   "write-buffer": 67108864, "read-buffer": 67108864}
            L["mekya-config"] = {"enable": True, "max-write-size": 10485760,
                "max-write-duration-ms": 500,
                "max-simultaneous-write-connection": 128,
                "packet-writing-buffer": 65536,
                "kcp": dict(kcp, enable=True)}
            url_host = opts["domain"] or host
            P.update(network="mekya", **{"mekya-opts": {
                "url": f"https://{url_host}:{port}/mekya",
                "max-write-delay": 80, "max-request-size": 96000,
                "polling-interval-initial": 200, "h2-pool-size": 8,
                "kcp": kcp}})
        ech_apply()
    elif nid.startswith("cdn-") or nid == "xhttp-cdn":
        if not opts["cdn_domain"]:
            raise CliError(EXIT_USAGE, f"{nid} 需要 --cdn-domain（真域名）；无域名不生成假节点")
        proto = {"cdn-v-ws": "vless", "cdn-t-ws": "trojan", "cdn-m-ws": "vmess",
                 "cdn-v-grpc": "vless", "cdn-t-grpc": "trojan", "cdn-m-grpc": "vmess",
                 "xhttp-cdn": "vless"}[nid]
        # 源站 listener 用证书；客户端连 CDN 域名:443
        tls(proto); P["tls"] = True
        if proto == "trojan":
            L["users"] = [{"username": name, "password": pw}]; P["password"] = pw; P.pop("tls", None)
        elif proto == "vmess":
            L["users"] = [{"uuid": uid, "alterId": 0}]; P.update(uuid=uid, alterId=0, cipher="auto")
        else:
            L["users"] = [{"uuid": uid}]; P["uuid"] = uid
        P["server"] = opts["cdn_domain"]; P["port"] = opts["cdn_port"]
        if proto in ("vless", "vmess"): P["servername"] = opts["cdn_domain"]
        else: P["sni"] = opts["cdn_domain"]
        if "grpc" in nid:
            L["grpc-service-name"] = svc
            P.update(network="grpc", alpn=["h2"], **{"grpc-opts": {"grpc-service-name": svc}})
        elif nid == "xhttp-cdn":
            L["xhttp-config"] = {"path": path, "mode": "auto"}
            P.update(network="xhttp", **{"xhttp-opts": {"path": path, "mode": "auto",
                     "host": opts["cdn_domain"]}})
        else:
            L["ws-path"] = path
            P.update(network="ws", alpn=["http/1.1"],
                     **{"ws-opts": {"path": path, "headers": {"Host": opts["cdn_domain"]}}})
        if opts["ech"] == "off":
            opts = dict(opts, ech="cdn")  # CDN 默认 ECH（靠 type65）
        ech_apply()
    elif nid in ("hysteria2", "hysteria2-ports"):
        crt, key, sni, trusted = tls("hysteria2"); P.pop("tls", None)
        L["users"] = {"user1": pw}; L["masquerade"] = "https://www.bing.com"
        P.update(password=pw, up="50 Mbps", down="200 Mbps")
        if nid == "hysteria2-ports":
            p2 = alloc_port(env, port + 1); extra.append(p2)
            L["port"] = f"{port},{p2}"
            P["ports"] = f"{port},{p2}"; P["hop-interval"] = 30
    elif nid == "tuicv5":
        tls("tuic"); P.pop("tls", None)
        L.update(users={uid: pw}, **{"congestion-controller": "bbr",
                 "max-idle-time": 15000, "alpn": ["h3"]})
        P.update(uuid=uid, password=pw, alpn=["h3"], **{"congestion-controller": "bbr",
                 "udp-relay-mode": "native"})
        # 绝不写 disable-sni（会强制关证书校验）
    elif nid == "anytls":
        tls("anytls"); P.pop("tls", None)
        L["users"] = {name: pw}
        P.update(password=pw, alpn=["h2", "http/1.1"])
    elif nid == "ss":
        L.update(type="shadowsocks", cipher="aes-128-gcm", password=pw, udp=True)
        P.update(type="ss", cipher="aes-128-gcm", password=pw)
    elif nid == "ss-2022-multi":
        # 2022-blake3-aes-128-gcm: server key 16B b64, user key 16B b64
        sk = base64.b64encode(secrets.token_bytes(16)).decode()
        uk = base64.b64encode(secrets.token_bytes(16)).decode()
        L.update(type="shadowsocks", cipher="2022-blake3-aes-128-gcm",
                 password=sk, users={"user1": uk}, udp=True)
        P.update(type="ss", cipher="2022-blake3-aes-128-gcm", password=f"{sk}:{uk}")
    elif nid in ("snell", "snell-v6", "snell-v6-unshaped"):
        ver = 4 if nid == "snell" else 6
        psk = secrets.token_hex(16)  # 32 字节，满足 v6 12-255
        # udp:true = UDP over TCP 隧道 (官方 wiki 明示), 服务端不开 UDP
        # 套接字; ss 无 UDP 监听属正常, UDP 转发实测通。勿删此标记。
        L.update(type="snell", listen="::", psk=psk, version=ver, udp=True)
        P.update(type="snell", psk=psk, version=ver, udp=True, reuse=True)  # 客户端显式 version+udp
        if ver == 6:
            mode = "unshaped" if nid.endswith("unshaped") else "default"
            L["mode"] = mode; P["mode"] = mode  # 两侧一致；v6 禁 obfs http/tls
    elif nid in ("mieru", "mieru-udp"):
        tr = "UDP" if nid == "mieru-udp" else "TCP"
        user = "mieru_" + secrets.token_hex(3)
        L.update(type="mieru", listen="::", transport=tr, users={user: pw})
        P.update(type="mieru", transport=tr, username=user, password=pw,
                 multiplexing="MULTIPLEXING_LOW", **{"handshake-mode": "HANDSHAKE_STANDARD"})
        # 不写 traffic-pattern / user-hint-is-mandatory(deprecated)
    elif nid == "sudoku":
        key = str(uuidlib.uuid4())
        hm = {"disable": False, "mode": "legacy"}
        L.update(type="sudoku", listen="::", key=key, **{"aead-method": "chacha20-poly1305",
                 "padding-min": 2, "padding-max": 7, "table-type": "prefer_ascii",
                 "handshake-timeout": 5, "enable-pure-downlink": False, "httpmask": hm})
        # v1 无 udp-mode 字段: UDP 走 TCP 会话 (UoT), 服务端不开 UDP
        # 套接字属正常; 客户端必须显式 udp:true 才提供 UDP 转发。
        P.update(type="sudoku", key=key, udp=True, **{"aead-method": "chacha20-poly1305",
                 "padding-min": 2, "padding-max": 7, "table-type": "prefer_ascii",
                 "enable-pure-downlink": False, "httpmask": dict(hm)})
    elif nid == "sudoku-v2":
        kp = gen(env, "sudoku-v2-keypair"); usr = gen(env, "sudoku-v2-user")
        spriv, spub = kv(kp, "PrivateKey"), kv(kp, "PublicKey")
        upriv, cred = kv(usr, "PrivateKey"), kv(usr, "Credential")
        if not all([spriv, spub, upriv, cred]):
            raise CliError(EXIT_FAIL, "Sudoku v2 密钥解析失败")
        # v2: listener 有 users 判版；httpmask 写了对象才启用，只认 disable/tls/host
        L.update(type="sudoku", listen="::", key=spriv,
                 users=[{"key": cred, "alias": "user1"}],
                 **{"padding-rate": 0.1, "udp-mode": "on",
                    "httpmask": {"disable": False}})
        P.update(type="sudoku", key=upriv, udp=True, **{"server-key": spub, "padding-rate": 0.1,
                 "udp-mode": "on", "conns": 2, "table-type": "prefer_ascii",
                 "httpmask": {"disable": False}})
    elif nid in ("naive", "naive-quic"):
        crt, key, sni, trusted = ensure_cert(env, opts["domain"], host, opts["cert"], opts["key"])
        days = cert_days(crt)
        if days is not None and days > 365:
            raise CliError(EXIT_FAIL, f"Naive 证书有效期 {days} 天 >365，Chromium 客户端会拒绝；请换短有效期证书")
        user = "naive_" + secrets.token_hex(3)
        L.update(type="naive", users=[{"username": user, "password": pw}],
                 network=["tcp", "udp"], certificate=crt, **{"private-key": key,
                 "congestion-controller": "bbr"})
        P.update(type="naive", username=user, password=pw,
                 protocol="quic" if nid == "naive-quic" else "https",
                 sni=sni, **{"udp-over-tcp": True, "udp-over-tcp-version": 2})
        if not trusted:
            P["ca"] = Path(crt).read_text()  # 自签靠 ca PEM 钉扎，不跳校验
        if opts["ech"] == "self":
            ech_apply()
    else:
        raise CliError(EXIT_USAGE, f"未实现档位 {nid}")
    return L, P, extra

# ---------------------------------------------------------------- transaction
def sync(env, require_bound_ports=()):
    """merge -> validate -> mihomo -t -> (重启+绑端口核对)。失败抛 CliError。"""
    ensure_dirs(env)
    if not env.bin.exists():
        raise CliError(EXIT_FAIL, f"内核不存在: {env.bin}")
    r = run(["python3", str(SRC / "lib" / "merge.py"), "--conf", str(env.conf)])
    if r.returncode != 0:
        raise CliError(EXIT_FAIL, f"合并失败: {(r.stdout + r.stderr)[-500:]}")
    r = run(["python3", str(SRC / "lib" / "validate.py"), "--conf", str(env.conf),
             "--bin", str(env.bin)])
    if r.returncode != 0:
        raise CliError(EXIT_FAIL, f"严格校验失败: {(r.stdout + r.stderr)[-800:]}")
    r = run([str(env.bin), "-t", "-d", str(env.conf)], timeout=30)
    if r.returncode != 0:
        raise CliError(EXIT_FAIL, f"mihomo -t 失败: {(r.stdout + r.stderr)[-500:]}")
    restarted = False
    if not env.no_service:
        # 服务不在 active 也必须拉起并核对, 绝不静默跳过(假成功)。
        # 批量逐节点重启会撞 systemd StartLimit(默认 5/10s), 失败先
        # reset-failed 再重试一次。
        r = run(["systemctl", "restart", env.service], timeout=30)
        if r.returncode != 0:
            run(["systemctl", "reset-failed", env.service], timeout=15)
            time.sleep(1)
            r = run(["systemctl", "restart", env.service], timeout=30)
        if r.returncode != 0:
            raise CliError(EXIT_FAIL, f"服务重启失败: {(r.stderr or r.stdout)[-300:]}")
        restarted = True
        deadline = time.time() + 8
        while time.time() < deadline:
            if run(["systemctl", "is-active", "--quiet", env.service]).returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise CliError(EXIT_FAIL, f"服务重启后未 active: {env.service}")
        if require_bound_ports:
            deadline = time.time() + 8
            while time.time() < deadline:
                dump = run(["ss", "-tuln"]).stdout
                if all(re.search(rf"[:.]{p}\s", dump) for p in require_bound_ports):
                    break
                time.sleep(0.5)
            else:
                raise CliError(EXIT_FAIL, f"端口未绑上: {list(require_bound_ports)}")
    return {"restarted": restarted, "no_service": env.no_service}

def add_node(env, nid, opts, refresh=True):
    nid = canon(nid)
    ensure_dirs(env)
    label, mproto, risk, _d, need, _m, note = CATALOG[nid]
    if risk == "blocked" and not opts.get("allow_blocked"):
        raise CliError(EXIT_USAGE, f"{nid} 为 BLOCKED 档（{note}），默认关；确认要生成加 --allow-blocked")
    port = alloc_port(env, opts["port_base"], opts["port"])
    L, P, extra = build(env, nid, port, opts)
    listeners = [L]
    idx = next_index(env, mproto)
    frag = env.configd / f"{mproto}-{idx}.yaml"
    outf = env.out / f"{mproto}_{nid}_client-{idx}.yaml"
    if frag.exists() or outf.exists():
        raise CliError(EXIT_CONFLICT, f"目标已存在: {frag.name}")
    header = f"# mhcli-id: {nid}\n# mhcli-risk: {risk}\n"
    frag.write_text(header + yaml.safe_dump({"listeners": listeners}, sort_keys=False, allow_unicode=True))
    outf.write_text(header + yaml.safe_dump({"proxies": [P]}, sort_keys=False, allow_unicode=True))
    try:
        s = sync(env, require_bound_ports=[port] + extra)
    except CliError:
        frag.unlink(missing_ok=True); outf.unlink(missing_ok=True)
        try: sync(env)
        except CliError: pass
        raise
    return {"id": nid, "label": label, "risk": risk, "port": port,
            "share_refresh": refresh_shares(env) if refresh else {"ok": True, "deferred": True},
            "cert_mode": CERT_NOTICE.get("mode", ""),
            "cert_domain": CERT_NOTICE.get("domain", ""),
            "warnings": [CERT_NOTICE["warning"]] if CERT_NOTICE.get("warning") else [],
            "extra_ports": extra, "fragment": str(frag), "product": str(outf),
            "name": P["name"], **s}

def list_nodes(env):
    ensure_dirs(env); rows = []
    for f in sorted(glob.glob(str(env.configd / "*.yaml"))):
        text = Path(f).read_text(errors="ignore")
        m = re.search(r"# mhcli-id: (\S+)", text)
        try: d = (lambda _d: _d if isinstance(_d, dict) else {})(yaml.safe_load(text))
        except Exception: d = {}
        for l in d.get("listeners") or []:
            rows.append({"fragment": Path(f).name, "id": m.group(1) if m else "",
                         "name": l.get("name"), "type": l.get("type"),
                         "port": l.get("port")})
    return rows

def del_node(env, frag_name):
    ensure_dirs(env)
    frag = env.configd / frag_name
    if not frag.exists():
        # 允许按节点名删
        for row in list_nodes(env):
            if row["name"] == frag_name:
                frag = env.configd / row["fragment"]; break
    if not frag.exists():
        raise CliError(EXIT_NOT_FOUND, f"节点不存在: {frag_name}")
    bak = frag.read_bytes()
    try:
        _d = yaml.safe_load(bak) or {}
        _names = [l.get("name") for l in _d.get("listeners") or []
                  if isinstance(l, dict)]
    except Exception:
        _names = []
    frag.unlink()
    removed = []
    stem = frag.stem  # e.g. vless-03
    mproto, _, idx = stem.rpartition("-")
    for f in glob.glob(str(env.out / f"{mproto}_*_client-{idx}.yaml")):
        removed.append((f, Path(f).read_bytes())); Path(f).unlink()
    try:
        s = sync(env)
    except CliError:
        frag.write_bytes(bak)
        for f, b in removed: Path(f).write_bytes(b)
        try: sync(env)
        except CliError: pass
        raise
    # 删节点自动摘 WARP 标记/落地引用, 不留悬空规则
    try:
        st = warp_load_state(env)
        before = (list(st["marked"]), dict(st["landing"]))
        st["marked"] = [n for n in st["marked"] if n not in _names]
        for n in _names: st["landing"].pop(n, None)
        if (st["marked"], st["landing"]) != before:
            warp_apply(env, st)
    except Exception:
        pass
    return {"deleted": frag.name, "products_removed": [Path(f).name for f, _ in removed],
            "share_refresh": refresh_shares(env), **s}

# ---------------------------------------------------------------- WARP 接入
# 只调用 warp-core CLI/JSON 契约, 不在本项目重写 WARP 逻辑。
# 红线: 只影响出站; 入站 (含 IPv6 双栈监听) / 默认路由 / SSH 一律不碰。
# 优先级: 落地 > 域名 WARP > 节点标记 > 直连。fail-open 默认开 (原生
# fallback 健康优先组), 落地故障切 WARP 默认开, 出站强制 IPv4-only。
WARP_INSTALL_URL = os.environ.get(
    "MIHOMO_WARP_INSTALL_URL",
    "https://raw.githubusercontent.com/mi1314cat/warp-core/main/install.sh")
WARP_DEFAULT_STATE = {"marked": [], "domains": [], "landing": {},
                      "fail_open": True, "landing_failover": True,
                      "auto_install": True, "applied_rules": [],
                      "applied_groups": [], "prior_dns": None,
                      "prior_sniffer": None, "applied": False}

def warp_state_path(env): return env.conf / "warp.json"

def warp_load_state(env):
    ensure_dirs(env)
    st = dict(WARP_DEFAULT_STATE)
    p = warp_state_path(env)
    if p.exists():
        try:
            d = json.loads(p.read_text())
            if isinstance(d, dict): st.update(d)
        except Exception:
            raise CliError(EXIT_FAIL, f"WARP 状态文件损坏: {p}")
    return st

def warp_save_state(env, st):
    ensure_dirs(env)
    p = warp_state_path(env)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, ensure_ascii=False, indent=2))
    os.chmod(tmp, 0o600); os.replace(tmp, p)

def warp_bin(env):
    cand = os.environ.get("MIHOMO_WARP_CORE_BIN", "")
    local = env.warp_home / "bin" / "warp-core"
    if cand and Path(cand).exists(): return Path(cand)
    if local.exists(): return local
    if cand: return Path(cand)
    found = shutil.which("warp-core")
    return Path(found) if found else local

def warp_call(env, *args, timeout=60):
    b = warp_bin(env)
    if not b.exists():
        raise CliError(EXIT_FAIL, "WARP_NOT_INSTALLED: warp-core 未安装")
    e = dict(os.environ); e["WARP_CORE_HOME"] = str(env.warp_home)
    r = subprocess.run([str(b), *args], capture_output=True, text=True,
                       timeout=timeout, env=e)
    try: doc = json.loads(r.stdout) if r.stdout.strip() else {}
    except ValueError: doc = {}
    return r.returncode, doc, (r.stderr or "")

def warp_detect(env):
    """(installed, registered, version)。检测不到即未安装, 不假成功。"""
    b = warp_bin(env)
    if not b.exists(): return False, False, ""
    try:
        rc, doc, _ = warp_call(env, "capabilities", "--json", timeout=15)
        if rc != 0 or not doc.get("ok"): return False, False, ""
        ver = str(doc.get("version") or (doc.get("data") or {}).get("version") or "")
        rc, doc, _ = warp_call(env, "status", "--json", timeout=15)
        reg = bool(rc == 0 and (doc.get("data") or {}).get("registered"))
        return True, reg, ver
    except Exception:
        return False, False, ""

def warp_ensure(env, st):
    """启用标记/域名时 ensure: 缺失自动一键安装+注册 (开关可关)。"""
    installed, registered, ver = warp_detect(env)
    if installed and registered:
        return {"installed": True, "registered": True, "version": ver,
                "auto_installed": False}
    auto = st.get("auto_install", True) and \
        os.environ.get("MIHOMO_WARP_AUTO_INSTALL", "1") != "0"
    if not installed:
        if not auto:
            raise CliError(EXIT_FAIL,
                "WARP_NOT_INSTALLED: warp-core 未安装且自动安装已关; "
                "建节点不受影响走原出口, 启用标记需先装 warp-core")
        env.warp_home.mkdir(parents=True, exist_ok=True)
        e = dict(os.environ); e["WARP_CORE_HOME"] = str(env.warp_home)
        r = subprocess.run(
            f"curl -fsSL {WARP_INSTALL_URL} | bash",
            shell=True, capture_output=True, text=True, timeout=180, env=e)
        installed, registered, ver = warp_detect(env)
        if not installed:
            raise CliError(EXIT_FAIL,
                f"warp-core 自动安装失败: {(r.stdout + r.stderr)[-400:]}")
    if not registered:
        rc, doc, err = warp_call(env, "register", "--json", timeout=120)
        installed, registered, ver = warp_detect(env)
        if not registered:
            raise CliError(EXIT_FAIL,
                f"warp-core 注册失败: {doc.get('message') or err[-300:]}")
    return {"installed": True, "registered": True, "version": ver,
            "auto_installed": True}

def warp_gen(env, kind, *args):
    rc, doc, err = warp_call(env, "gen", kind, "--kernel", "mihomo",
                             "--json", *args, timeout=60)
    if rc != 0 or not doc.get("ok"):
        raise CliError(EXIT_FAIL,
            f"warp-core gen {kind} 失败: {doc.get('message') or err[-300:]}")
    return (doc.get("data") or {}).get("fragment")

def warp_resolve_node(env, target):
    rows = list_nodes(env)
    for r in rows:
        if target in (r["name"], r["fragment"], Path(r["fragment"]).stem):
            return r["name"]
    raise CliError(EXIT_NOT_FOUND, f"节点不存在: {target}")

def warp_active(st):
    return bool(st.get("marked") or st.get("domains") or st.get("landing"))

def _warp_strip_owned(cfg, st):
    """移除本接入层拥有的 proxies/groups/rules, 恢复 dns/sniffer 原值。"""
    cfg["proxies"] = [p for p in cfg.get("proxies") or []
                      if not (isinstance(p, dict) and p.get("name") == "warp")]
    if not cfg["proxies"]: cfg.pop("proxies", None)
    owned_g = set(st.get("applied_groups") or []) | {"warp-fallback"}
    cfg["proxy-groups"] = [g for g in cfg.get("proxy-groups") or []
                           if not (isinstance(g, dict)
                                   and g.get("name") in owned_g)]
    if not cfg["proxy-groups"]: cfg.pop("proxy-groups", None)
    owned_r = set(st.get("applied_rules") or [])
    cfg["rules"] = [r for r in cfg.get("rules") or [] if r not in owned_r]
    if st.get("applied"):
        if st.get("prior_dns") is None: cfg.pop("dns", None)
        else: cfg["dns"] = st["prior_dns"]
        if st.get("prior_sniffer") is None: cfg.pop("sniffer", None)
        else: cfg["sniffer"] = st["prior_sniffer"]

def warp_apply(env, st):
    """按 state 重建 WARP 拥有段并 sync; 失败回滚 config+state。
    无标记/域名/落地时只清理拥有段, 不调用 warp-core (没装也能建节点)。"""
    ensure_dirs(env)
    cfg_path = env.conf / "config.yaml"
    old_cfg = cfg_path.read_bytes() if cfg_path.exists() else None
    old_state = json.loads(json.dumps(st))
    try:
        # 先 merge 一次保证 config.yaml 与 config.d 一致 (no_service 亦可)
        r = run(["python3", str(SRC / "lib" / "merge.py"),
                 "--conf", str(env.conf)])
        if r.returncode != 0:
            raise CliError(EXIT_FAIL, f"合并失败: {(r.stdout + r.stderr)[-400:]}")
        cfg = yaml.safe_load(cfg_path.read_text()) or {}
        _warp_strip_owned(cfg, st)
        if not warp_active(st):
            st["applied"] = False; st["applied_rules"] = []
            st["applied_groups"] = []
            st["prior_dns"] = None; st["prior_sniffer"] = None
            if not cfg.get("rules"): cfg["rules"] = ["MATCH,DIRECT"]
            cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False,
                                               allow_unicode=True))
            s = sync(env); warp_save_state(env, st)
            return {"applied": False, **s}
        # 校验落地目标存在 (proxies/proxy-groups/DIRECT), 悬空拒绝生成
        targets = {p.get("name") for p in cfg.get("proxies") or []
                   if isinstance(p, dict)}
        targets |= {g.get("name") for g in cfg.get("proxy-groups") or []
                    if isinstance(g, dict)}
        for node, landing in (st.get("landing") or {}).items():
            if landing not in targets and landing != "DIRECT":
                raise CliError(EXIT_FAIL,
                    f"落地出站不存在: {landing} (节点 {node}); 先建落地出站再绑定")
        fail = "open" if st.get("fail_open", True) else "closed"
        lf = [] if st.get("landing_failover", True) else ["--no-landing-failover"]
        # 出站片段 (含私钥, 只进 config.yaml 不回显)
        frag = warp_gen(env, "outbound")
        proxies = (yaml.safe_load(frag) or {}).get("proxies") or []
        if not proxies or proxies[0].get("name") != "warp":
            raise CliError(EXIT_FAIL, "warp-core outbound 片段异常")
        cfg["proxies"] = (cfg.get("proxies") or []) + proxies
        groups, landing_lines, domain_lines, mark_lines = {}, [], [], []
        def collect(fragment, bucket):
            d = yaml.safe_load(fragment) or {}
            for g in d.get("proxy-groups") or []:
                if g.get("name") in groups and groups[g["name"]] != g:
                    raise CliError(EXIT_FAIL, f"proxy-group 冲突: {g['name']}")
                groups[g["name"]] = g
            for line in d.get("rules") or []:
                if line not in bucket: bucket.append(line)
        marked = list(st.get("marked") or [])
        landing_map = dict(st.get("landing") or {})
        for node, landing in landing_map.items():
            egress = "warp" if node in marked else "landing"
            args = ["--inbound-tag", node, "--egress", egress,
                    "--fail-mode", fail, "--landing-tag", landing] + lf
            if node in marked: args.append("--landing-first")
            d = yaml.safe_load(warp_gen(env, "route", *args)) or {}
            for g in d.get("proxy-groups") or []: groups[g["name"]] = g
            for line in d.get("rules") or []:
                # 落地行与标记行分桶, 全局顺序 落地>域名>标记
                if f",{landing}-fallback" in line or \
                        (landing_map and f"IN-NAME,{node}," in line
                         and "IP-CIDR6" in line and node in marked):
                    if line not in landing_lines: landing_lines.append(line)
                elif line not in mark_lines:
                    mark_lines.append(line)
        if st.get("domains"):
            frag = warp_gen(env, "route", "--inbound-tag", "__warp_domain__",
                            "--egress", "direct", "--fail-mode", fail,
                            "--domains", ",".join(st["domains"]), *lf)
            d = yaml.safe_load(frag) or {}
            for g in d.get("proxy-groups") or []: groups[g["name"]] = g
            domain_lines = [l for l in d.get("rules") or []
                            if "__warp_domain__" not in l]
        for node in marked:
            if node in landing_map: continue
            collect(warp_gen(env, "route", "--inbound-tag", node,
                             "--egress", "warp", "--fail-mode", fail, *lf),
                    mark_lines)
        # 同名用户组冲突检查 (非本层拥有)
        existing_g = {g.get("name") for g in cfg.get("proxy-groups") or []
                      if isinstance(g, dict)}
        clash = existing_g & set(groups)
        if clash:
            raise CliError(EXIT_CONFLICT,
                           f"proxy-group 名字冲突 (用户已有): {sorted(clash)}")
        if groups:
            cfg["proxy-groups"] = (cfg.get("proxy-groups") or []) + \
                [groups[k] for k in sorted(groups)]
        owned = landing_lines + domain_lines + mark_lines
        rest = [r for r in cfg.get("rules") or [] if r not in owned]
        cfg["rules"] = owned + rest
        if not any(str(r).startswith("MATCH,") for r in cfg["rules"]):
            cfg["rules"].append("MATCH,DIRECT")
        # DNS/sniffer: 保存原值供 cleanup 恢复; ipv6:false 防回退解析 AAAA
        if not st.get("applied"):
            st["prior_dns"] = cfg.get("dns")
            st["prior_sniffer"] = cfg.get("sniffer")
        dns_frag = yaml.safe_load(warp_gen(env, "dns",
                                           "--inbound-tag", "warp")) or {}
        dns = dict(cfg.get("dns") or {}); dns.update(dns_frag.get("dns") or {})
        cfg["dns"] = dns
        cfg["sniffer"] = {
            "enable": True, "parse-pure-ip": True,
            "sniff": {"HTTP": {"ports": [80, "8080-8880"],
                               "override-destination": True},
                      "TLS": {"ports": [443, 8443]},
                      "QUIC": {"ports": [443, 8443]}}}
        st["applied"] = True
        st["applied_rules"] = owned
        st["applied_groups"] = sorted(groups)
        cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False,
                                           allow_unicode=True))
        os.chmod(cfg_path, 0o600)
        s = sync(env); warp_save_state(env, st)
        return {"applied": True, "rules": len(owned),
                "groups": sorted(groups), **s}
    except Exception:
        if old_cfg is not None: cfg_path.write_bytes(old_cfg)
        warp_save_state(env, old_state)
        try: sync(env)
        except Exception: pass
        raise

def warp_status_data(env, st):
    installed, registered, ver = warp_detect(env)
    return {"installed": installed, "registered": registered,
            "version": ver, "warp_home": str(env.warp_home),
            "marked": st.get("marked") or [],
            "domains": st.get("domains") or [],
            "landing": st.get("landing") or {},
            "fail_open": bool(st.get("fail_open", True)),
            "landing_failover": bool(st.get("landing_failover", True)),
            "auto_install": bool(st.get("auto_install", True)),
            "applied": bool(st.get("applied")),
            "hint": "" if installed else
            "warp-core 未安装: 建节点正常走原出口; 启用标记/域名时自动安装"}

def cmd_warp(env, a, yes):
    st = warp_load_state(env)
    act = a.action
    if act == "status":
        d = warp_status_data(env, st)
        return EXIT_OK, d, json.dumps(d, ensure_ascii=False, indent=2)
    if act == "ensure":
        d = warp_ensure(env, st)
        return EXIT_OK, d, f"warp-core 已就绪 {d.get('version','')}"
    if act == "menu":
        return warp_menu(env)
    if act == "mark":
        node = warp_resolve_node(env, a.target)
        if a.value == "on":
            warp_ensure(env, st)
            if node not in st["marked"]: st["marked"].append(node)
        else:
            st["marked"] = [n for n in st["marked"] if n != node]
        d = warp_apply(env, st)
        return EXIT_OK, {"node": node, "marked": a.value == "on", **d}, \
            f"{node} WARP 标记 {'开' if a.value == 'on' else '关'}"
    if act == "landing":
        node = warp_resolve_node(env, a.target)
        if a.value == "off":
            st["landing"].pop(node, None)
        else:
            warp_ensure(env, st); st["landing"][node] = a.value
        d = warp_apply(env, st)
        return EXIT_OK, {"node": node, "landing": st["landing"].get(node), **d}, \
            f"{node} 落地 {st['landing'].get(node) or '无'}"
    if act == "domain":
        if a.value == "list":
            return EXIT_OK, {"domains": st["domains"]}, \
                "\n".join(st["domains"]) or "(无域名名单)"
        dom = a.target.strip().lower().lstrip("*.").rstrip(".")
        if not _DOMAIN_RE.match(dom):
            raise CliError(EXIT_USAGE, f"域名不合法: {a.target}")
        if a.value == "add":
            warp_ensure(env, st)
            if dom not in st["domains"]: st["domains"].append(dom)
        else:
            st["domains"] = [d for d in st["domains"] if d != dom]
        d = warp_apply(env, st)
        return EXIT_OK, {"domains": st["domains"], **d}, \
            f"域名名单: {', '.join(st['domains']) or '(空)'}"
    if act in ("fail-open", "landing-failover", "auto-install"):
        key = {"fail-open": "fail_open", "landing-failover": "landing_failover",
               "auto-install": "auto_install"}[act]
        st[key] = (a.value == "on")
        d = warp_apply(env, st) if warp_active(st) else \
            (warp_save_state(env, st), {"applied": False})[1]
        return EXIT_OK, {key: st[key], **d}, f"{act} {'开' if st[key] else '关'}"
    if act == "cleanup":
        st["marked"] = []; st["domains"] = []; st["landing"] = {}
        d = warp_apply(env, st)
        return EXIT_OK, d, "WARP 引用已清理, 回直连"
    if act == "uninstall-check":
        refs = {"marked": st["marked"], "domains": st["domains"],
                "landing": st["landing"]}
        if warp_active(st) or st.get("applied"):
            d = {"can_uninstall": False, "refs": refs,
                 "hint": "先 warp cleanup 清理引用回直连, 再卸载 warp-core"}
            return EXIT_FAIL, d, "不可卸载: 仍有 WARP 引用, 先 cleanup"
        return EXIT_OK, {"can_uninstall": True}, "可卸载 warp-core"
    raise CliError(EXIT_USAGE, f"未知 warp 动作 {act}")

def warp_menu(env):
    """终端 WARP 子菜单 (stdin 驱动, 与 CLI 同核心)。"""
    while True:
        st = warp_load_state(env); d = warp_status_data(env, st)
        print("\n== WARP 管理 ==")
        print(f"warp-core: {'已安装 ' + d['version'] if d['installed'] else '未安装 (建节点正常走原出口, 启用标记时自动安装)'}"
              f" 注册:{'是' if d['registered'] else '否'}")
        print(f"标记节点: {', '.join(d['marked']) or '(无)'}")
        print(f"域名名单: {', '.join(d['domains']) or '(无)'}")
        print(f"落地: {d['landing'] or '(无)'}  fail-open:{'开' if d['fail_open'] else '关'}"
              f" 落地故障切WARP:{'开' if d['landing_failover'] else '关'}"
              f" 自动安装:{'开' if d['auto_install'] else '关'}")
        print("1) 状态  2) 标记开/关  3) 域名名单  4) fail-open 开/关")
        print("5) 落地故障切WARP 开/关  6) 自动安装 开/关")
        print("7) 卸载检查  8) 清理引用回直连  0) 返回")
        try: c = input("请选择: ").strip()
        except EOFError: return EXIT_OK, {}, ""
        try:
            if c == "0": return EXIT_OK, {}, ""
            elif c == "1": print(json.dumps(d, ensure_ascii=False, indent=2))
            elif c == "2":
                node = input("节点名: ").strip()
                v = input("on/off: ").strip().lower()
                if v not in ("on", "off"): print("无效选择"); continue
                a = argparse.Namespace(action="mark", target=node, value=v)
                print(cmd_warp(env, a, True)[2])
            elif c == "3":
                v = input("add/remove/list: ").strip().lower()
                dom = "" if v == "list" else input("域名: ").strip()
                a = argparse.Namespace(action="domain", target=dom, value=v)
                print(cmd_warp(env, a, True)[2])
            elif c in ("4", "5", "6"):
                act = {"4": "fail-open", "5": "landing-failover",
                       "6": "auto-install"}[c]
                v = input("on/off: ").strip().lower()
                if v not in ("on", "off"): print("无效选择"); continue
                a = argparse.Namespace(action=act, target="", value=v)
                print(cmd_warp(env, a, True)[2])
            elif c == "7":
                a = argparse.Namespace(action="uninstall-check",
                                       target="", value="")
                print(cmd_warp(env, a, True)[2])
            elif c == "8":
                a = argparse.Namespace(action="cleanup", target="", value="")
                print(cmd_warp(env, a, True)[2])
            else:
                print(f"无效选择: {c}")
        except CliError as e:
            print(f"错误[{e.code}]: {e.msg}")

# ---------------------------------------------------------------- share
def share_client(env, *args):
    r = run(["python3", str(SRC / "share" / "share_client.py"), *args], timeout=30)
    if r.returncode != 0:
        raise CliError(EXIT_FAIL, f"分享服务调用失败: {(r.stderr or r.stdout)[-400:]}")
    try: return json.loads(r.stdout) if r.stdout.strip() else {}
    except ValueError: return {"raw": r.stdout.strip()}

def share_content(env, tag="all"):
    r = run(["python3", str(SRC / "share" / "build_sub.py"), "--out-dir", str(env.out),
             "--conf-dir", str(env.configd), "--tag", tag], timeout=30)
    if r.returncode != 0 or not r.stdout.strip():
        raise CliError(EXIT_FAIL, f"分享内容生成失败: {(r.stderr or r.stdout)[-400:]}")
    return r.stdout

def refresh_shares(env):
    """节点增删/改端点后刷新全部 active 分享内容 (token/TTL/次数不变)。

    此前 add/del/set-endpoint 不收口: 已发 all 分享继续发旧集合
    (新节点不在、已删节点还在、Argo 端点不更新), 2026-12-30 实测复现。
    分享服务不可用时不回滚节点操作, 但如实上报 ok=False, 零假成功。
    tag 对应节点已删光的分享直接吊销, 不留死链接。
    """
    try:
        rows = share_client(env, "list")
    except CliError as e:
        return {"ok": False, "refreshed": 0, "revoked": 0, "error": e.msg}
    refreshed = revoked = 0; errors = []
    for r in rows if isinstance(rows, list) else []:
        if not r.get("enabled", True) or r.get("state") in ("disabled", "destroyed", "expired"):
            continue
        tag = (r.get("meta") or {}).get("tag", "all")
        try:
            content = share_content(env, tag)
        except CliError:
            try:
                share_client(env, "delete", "--token", r["token"]); revoked += 1
            except CliError as e:
                errors.append(f"{tag}: {e.msg}")
            continue
        tmp = env.srv / ".share-content.tmp"; tmp.write_text(content)
        try:
            share_client(env, "update", "--token", r["token"], "--content-file", str(tmp))
            refreshed += 1
        except CliError as e:
            errors.append(f"{tag}: {e.msg}")
        finally:
            tmp.unlink(missing_ok=True)
    return {"ok": not errors, "refreshed": refreshed, "revoked": revoked,
            **({"errors": errors} if errors else {})}

# ---------------------------------------------------------------- commands
def opts_from(a, env):
    return {"host": public_host(env, getattr(a, "host", "") or ""),
            "dest": getattr(a, "dest", "") or "www.microsoft.com",
            "domain": getattr(a, "domain", "") or "",
            "cert": getattr(a, "cert", "") or "", "key": getattr(a, "key", "") or "",
            "fp": getattr(a, "fp", "") or "chrome",
            "ech": getattr(a, "ech", "") or "off",
            "ech_query": getattr(a, "ech_query", "") or "",
            "cdn_domain": getattr(a, "cdn_domain", "") or "",
            "cdn_port": getattr(a, "cdn_port", 443) or 443,
            "port": getattr(a, "port", 0) or 0,
            "port_base": getattr(a, "port_base", 20000) or 20000,
            "allow_blocked": getattr(a, "allow_blocked", False)}

def cmd_catalog(env, a):
    rows = [{"id": k, "label": v[0], "risk": v[2], "default": v[3], "need": v[4],
             "min_kernel": v[5], "note": v[6]} for k, v in CATALOG.items()]
    return EXIT_OK, {"catalog": rows}, "\n".join(
        f"{'[x]' if r['default'] else '[ ]'} {r['id']:<18} {r['risk']:<8} {r['label']} {r['note']}" for r in rows)

def cmd_status(env, a):
    nodes = list_nodes(env)
    share = {}
    try: share = share_client(env, "health")
    except CliError as e: share = {"error": e.msg}
    data = {"kernel": kernel_version(env), "locked_kernel": LOCKED_KERNEL,
            "bin": str(env.bin), "srv_root": str(env.srv), "nodes": len(nodes),
            "service": env.service,
            "service_active": run(["systemctl", "is-active", "--quiet", env.service]).returncode == 0,
            "share": share, "provider": os.environ.get("SHARE_PROVIDER", "mihomo")}
    return EXIT_OK, data, json.dumps(data, ensure_ascii=False, indent=2)

def cmd_node_add(env, a):
    d = add_node(env, a.id, opts_from(a, env))
    return EXIT_OK, d, f"已生成 {d['id']} 端口 {d['port']} -> {d['product']}"

def cmd_node_list(env, a):
    rows = list_nodes(env)
    return EXIT_OK, {"nodes": rows}, "\n".join(
        f"{r['fragment']} {r['id'] or r['type']} {r['name']} :{r['port']}" for r in rows) or "(无节点)"

def cmd_node_del(env, a, yes):
    if not yes: raise CliError(EXIT_USAGE, "node del 是破坏性操作，必须 --yes")
    d = del_node(env, a.target)
    return EXIT_OK, d, f"已删除 {d['deleted']}"

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

def cmd_capabilities(env, a):
    cmds = {
        "status": {"supported": True},
        "catalog": {"supported": True},
        "validate": {"supported": True, "note": "只合并+校验+mihomo -t，不重启服务"},
        "node.add": {"supported": True, "note": "成功后自动刷新 active 分享内容，data.share_refresh 如实上报"},
        "node.list": {"supported": True},
        "node.del": {"supported": True, "note": "必须 --yes；成功后自动刷新分享，tag 节点删光的分享自动吊销"},
        "batch": {"supported": True, "note": "--recommended/--all/--select 三选一，--dry-run 只出计划"},
        "share.create": {"supported": True, "note": "--tag all|协议前缀(reality/trojan/vless)|变体名(vless-ws)|精确桶名；--ttl 秒，默认 86400；--max-uses 默认 1"},
        "share.list": {"supported": True},
        "share.revoke": {"supported": True, "note": "必须 --yes，--token 或 --all"},
        "share.refresh": {"supported": True},
        "share.status": {"supported": True},
        "ech.regen": {"supported": True, "note": "--dry-run 先看；非 dry-run 必须 --yes"},
        "cdn.reprobe": {"supported": True},
        "core.version": {"supported": True},
        "core.install": {"supported": True},
        "core.update": {"supported": True},
        "client.import": {"supported": True},
        "client.list": {"supported": True},
        "client.rename": {"supported": True},
        "client.del": {"supported": True, "note": "必须 --yes"},
        "warp.status": {"supported": True, "note": "未安装明确提示, 建节点走原出口"},
        "warp.ensure": {"supported": True, "note": "缺失自动一键安装+注册独立账号, auto-install 可关"},
        "warp.mark": {"supported": True, "note": "warp mark <节点> on|off; 只影响出站, IPv6 入站不阻拦"},
        "warp.domain": {"supported": True, "note": "warp domain add|remove|list [域名]; 优先级 落地>域名>标记>直连"},
        "warp.landing": {"supported": True, "note": "warp landing <节点> <落地出站|off>; 落地故障切 WARP 默认开"},
        "warp.fail-open": {"supported": True, "note": "默认开, 原生 fallback 健康优先组; 关=closed"},
        "warp.cleanup": {"supported": True, "note": "清理引用回直连"},
        "warp.uninstall-check": {"supported": True, "note": "有引用退出 1 并提示 cleanup"},
        "warp.menu": {"supported": True},
        "server.node.set-endpoint": {
            "supported": True,
            "note": "只改客户端产物 proxies 的 server/port/sni/host（Argo 隧道域名），"
                    "不改 listener 监听；仅 vless/vmess/trojan + ws/xhttp/grpc，"
                    "Reality/UDP/裸 TCP 明确 unsupported"},
    }
    return EXIT_OK, {"project": "mihomo", "commands": cmds}, \
        json.dumps(cmds, ensure_ascii=False, indent=2)

def cmd_node_set_endpoint(env, a):
    """Argo attach 契约：把节点客户端可见端点改到隧道域名。

    按 proxy name / 片段名（如 vless-01）/ 片段文件名定位
    out/*_client-*.yaml，只改其中 proxies 的 server/port/
    servername|sni/ws Host/xhttp download-settings；listener
    片段与服务端监听不动，因此不重启服务。
    """
    name = getattr(a, "name", None) or getattr(a, "target", None)
    if not name:
        raise CliError(EXIT_USAGE, "set-endpoint 需要 --name <节点名|片段名>")
    server = (getattr(a, "server", None) or "").strip().lower()
    sni = (getattr(a, "sni", None) or server).strip().lower()
    port = int(getattr(a, "port", None) or 443)
    if not _DOMAIN_RE.match(server):
        raise CliError(EXIT_USAGE,
                       f"--server 必须是域名形态（无 scheme/路径/端口，非 IP）: {server}")
    if not _DOMAIN_RE.match(sni):
        raise CliError(EXIT_USAGE, f"--sni 必须是域名形态: {sni}")
    if not (1 <= port <= 65535):
        raise CliError(EXIT_USAGE, f"非法端口: {port}")
    ensure_dirs(env)
    frag_stems = {Path(r["fragment"]).stem: r for r in list_nodes(env)}
    frag_names = {r["name"] for r in frag_stems.values() if r.get("name")}
    target_file = None
    target_doc = None
    target_proxy = None
    for f in sorted(glob.glob(str(env.out / "*_client-*.yaml"))):
        text = Path(f).read_text(errors="ignore")
        try:
            doc = yaml.safe_load(text)
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        for p in doc.get("proxies") or []:
            if not isinstance(p, dict):
                continue
            m_idx = re.search(r"_client-(\d+)\.yaml$", Path(f).name)
            frag_stem = (f"{Path(f).name.split('_', 1)[0]}-{m_idx.group(1)}"
                         if m_idx else "")
            stem_match = frag_stem in frag_stems and \
                name in (frag_stem, frag_stem + ".yaml")
            if p.get("name") == name or stem_match:
                target_file, target_doc, target_proxy = Path(f), doc, p
                break
        if target_proxy is not None:
            break
    if target_proxy is None:
        if name in frag_names or name in frag_stems:
            raise CliError(EXIT_NOT_FOUND,
                           f"节点 {name} 存在但客户端产物缺失，无法改端点")
        raise CliError(EXIT_NOT_FOUND, f"节点不存在: {name}")
    proto = target_proxy.get("type")
    network = target_proxy.get("network") or "tcp"
    if (proto not in ("vless", "vmess", "trojan")
            or network not in ("ws", "xhttp", "grpc")
            or target_proxy.get("reality-opts")):
        raise CliError(
            EXIT_CONFLICT,
            f"节点 {name}（{proto}+{network}）不能进 Argo 隧道：隧道只转发 "
            "vless/vmess/trojan 的 ws/xhttp/grpc，Reality/UDP/裸 TCP 请走直连",
            {"unsupported": True, "name": name, "type": proto,
             "network": network})
    prev = {"server": target_proxy.get("server"),
            "port": target_proxy.get("port"),
            "sni": target_proxy.get("servername") or target_proxy.get("sni")}
    follow = {v for v in (prev["server"], prev["sni"]) if v}
    target_proxy["server"] = server
    target_proxy["port"] = port
    if proto in ("vless", "vmess"):
        target_proxy["servername"] = sni
        target_proxy.pop("sni", None)
    else:
        target_proxy["sni"] = sni
    ws = target_proxy.get("ws-opts")
    if isinstance(ws, dict) and isinstance(ws.get("headers"), dict) \
            and ws["headers"].get("Host") in follow:
        ws["headers"]["Host"] = sni
    xhttp = target_proxy.get("xhttp-opts")
    if isinstance(xhttp, dict):
        if xhttp.get("host") in follow:
            xhttp["host"] = sni
        dl = xhttp.get("download-settings")
        if isinstance(dl, dict):
            if dl.get("server") in follow:
                dl["server"] = server
            if dl.get("port") == prev["port"]:
                dl["port"] = port
            if dl.get("servername") in follow:
                dl["servername"] = sni
    # 保留文件头注释（# mhcli-id 等是 list/删除的定位依据）
    header = "".join(line for line in
                     target_file.read_text(errors="ignore").splitlines(True)
                     if line.startswith("#"))
    backup = target_file.read_bytes()
    try:
        target_file.write_text(
            header + yaml.safe_dump(target_doc, sort_keys=False,
                                    allow_unicode=True))
    except Exception as e:
        target_file.write_bytes(backup)
        raise CliError(EXIT_FAIL, f"写客户端产物失败，已回滚: {e}")
    sr = refresh_shares(env)
    data = {"name": target_proxy.get("name"), "type": proto,
            "network": network, "server": server, "sni": sni, "port": port,
            "previous": prev, "product": str(target_file),
            "server_config_changed": False, "restarted": False,
            "share_refresh": sr,
            "share_refresh_required": not sr.get("ok")}
    return EXIT_OK, data, (f"已把节点 {name} 客户端端点改为 {server}:{port}"
                           f"（sni={sni}）；服务端监听未改、未重启")

def cmd_batch(env, a, yes):
    if sum(bool(x) for x in (a.select, a.recommended, a.all)) != 1:
        raise CliError(EXIT_USAGE, "--select / --recommended / --all 只能选一个")
    if a.all and not yes and not a.dry_run:
        raise CliError(EXIT_USAGE, "batch --all 必须 --yes（或先 --dry-run）")
    if a.recommended:
        ids = [k for k, v in CATALOG.items() if v[3]]
    elif a.all:
        ids = list(CATALOG)
    else:
        ids = [canon(x) for x in re.split(r"[,\s]+", a.select.strip()) if x]
    opts = opts_from(a, env)
    if a.dry_run:
        rows = [{"id": i, "risk": CATALOG[i][2], "label": CATALOG[i][0],
                 "note": CATALOG[i][6]} for i in ids]
        return EXIT_OK, {"dry_run": True, "plan": rows}, "\n".join(
            f"[{'x' if CATALOG[i][3] else ' '}] {i} ({CATALOG[i][2]}) {CATALOG[i][6]}" for i in ids)
    results = []
    for i in ids:
        o = dict(opts); o["port"] = 0
        try:
            d = add_node(env, i, o, refresh=False); results.append({"id": i, "ok": True, **d})
        except CliError as e:
            results.append({"id": i, "ok": False, "code": e.code, "error": e.msg})
    ok = sum(1 for r in results if r["ok"])
    data = {"results": results, "ok": ok, "total": len(results),
            "share_refresh": refresh_shares(env) if ok else {"ok": True, "refreshed": 0}}
    text = "\n".join(f"{'OK ' if r['ok'] else 'FAIL'} {r['id']}" +
                     (f" :{r['port']}" if r["ok"] else f" {r['error']}") for r in results)
    if ok == len(results): return EXIT_OK, data, text
    if ok: raise CliError(EXIT_PARTIAL, f"批量部分成功 {ok}/{len(results)}", data)
    raise CliError(EXIT_FAIL, f"批量全部失败 0/{len(results)}", data)

def cmd_validate(env, a):
    # validate 只校验不重启 (此前走 sync 会重启现网服务, 名实不符;
    # PCC/巡检调用 validate 不应打断在连节点)。合并产物仍写盘,
    # 与 add/del 的 sync 共用同一合并+严格校验+mihomo -t 路径。
    ensure_dirs(env)
    if not env.bin.exists():
        raise CliError(EXIT_FAIL, f"内核不存在: {env.bin}")
    r = run(["python3", str(SRC / "lib" / "merge.py"), "--conf", str(env.conf)])
    if r.returncode != 0:
        raise CliError(EXIT_FAIL, f"合并失败: {(r.stdout + r.stderr)[-500:]}")
    r = run(["python3", str(SRC / "lib" / "validate.py"), "--conf", str(env.conf),
             "--bin", str(env.bin)])
    if r.returncode != 0:
        raise CliError(EXIT_FAIL, f"严格校验失败: {(r.stdout + r.stderr)[-800:]}")
    r = run([str(env.bin), "-t", "-d", str(env.conf)], timeout=30)
    if r.returncode != 0:
        raise CliError(EXIT_FAIL, f"mihomo -t 失败: {(r.stdout + r.stderr)[-500:]}")
    return EXIT_OK, {"valid": True, "restarted": False,
                     "no_service": env.no_service,
                     "nodes": len(list_nodes(env))}, "配置校验通过（未重启）"

def cmd_share(env, a, yes):
    if a.action == "status":
        d = share_client(env, "health"); return EXIT_OK, d, json.dumps(d, ensure_ascii=False)
    if a.action == "list":
        d = share_client(env, "list"); return EXIT_OK, {"shares": d}, json.dumps(d, ensure_ascii=False)
    if a.action == "create":
        ensure_dirs(env)
        if a.all: a.tag = "all"
        content = share_content(env, a.tag)
        tmp = env.srv / ".share-content.tmp"; tmp.write_text(content)
        try:
            d = share_client(env, "create", "--type", "config", "--content-file", str(tmp),
                             "--ttl", str(a.ttl), "--max-uses", str(a.max_uses),
                             "--meta", json.dumps({"tag": a.tag, "source": "mihomo_cli"}))
        finally: tmp.unlink(missing_ok=True)
        host = public_host(env, a.host or "")
        _p = share_client(env, "port")
        port = _p.get("raw", "9443") if isinstance(_p, dict) else _p
        token = d.get("token", "")
        url = d.get("url") or f"http://{host}:{port}/share/{token}"
        return EXIT_OK, {**d, "url": url}, url
    if a.action == "revoke":
        if not yes: raise CliError(EXIT_USAGE, "share revoke 必须 --yes")
        if a.all:
            rows = share_client(env, "list"); n = 0
            for r in rows if isinstance(rows, list) else []:
                share_client(env, "delete", "--token", r["token"]); n += 1
            return EXIT_OK, {"revoked": n}, f"已吊销 {n} 条"
        if not a.token: raise CliError(EXIT_USAGE, "需要 --token 或 --all")
        d = share_client(env, "delete", "--token", a.token)
        return EXIT_OK, d, "已吊销"
    if a.action == "refresh":
        d = refresh_shares(env)
        if not d.get("ok"):
            raise CliError(EXIT_FAIL, f"分享刷新部分失败: {d}", d)
        return EXIT_OK, d, f"已刷新 {d['refreshed']} 条"
    raise CliError(EXIT_USAGE, f"未知 share 动作 {a.action}")

def cmd_ech_regen(env, a, yes):
    """给已有 TLS 产物补/刷 ECH（生产产物重生成入口）。"""
    if not yes and not a.dry_run:
        raise CliError(EXIT_USAGE, "ech regen 会改写节点，必须 --yes（或 --dry-run）")
    ensure_dirs(env); changed = []
    for f in sorted(glob.glob(str(env.out / "*_client-*.yaml"))):
        d = (lambda _d: _d if isinstance(_d, dict) else {})(yaml.safe_load(Path(f).read_text()))
        for p in d.get("proxies") or []:
            if p.get("type") not in ("vless", "vmess", "trojan", "hysteria2", "tuic", "anytls"):
                continue
            if p.get("reality-opts"): continue  # ECH 与 REALITY 互斥
            if not (p.get("servername") or p.get("sni")): continue  # 无 TLS/SNI (如 vless-enc) 加 ECH 无意义且误导
            if (p.get("network") or "tcp") in ("mkcp", "mekya", "kcp"): continue  # UDP 传输无 TLS ClientHello
            old = p.get("ech-opts")
            if a.mode == "off": p.pop("ech-opts", None)
            elif a.mode == "cdn":
                p["ech-opts"] = {"enable": True, "query-server-name": a.query or "cloudflare-ech.com"}
            elif a.mode == "self":
                plain = a.domain or p.get("servername") or p.get("sni") or "self-signed.invalid"
                out = gen(env, "ech-keypair", plain)
                p["ech-opts"] = {"enable": True, "config": kv(out, "Config")}
                # 同步 listener ech-key（按端口匹配片段）
                m = re.search(r"(-----BEGIN ECH KEYS-----.*?-----END ECH KEYS-----)", out, re.S)
                for frag in glob.glob(str(env.configd / "*.yaml")):
                    fd = (lambda _d: _d if isinstance(_d, dict) else {})(yaml.safe_load(Path(frag).read_text()))
                    hit = False
                    for l in fd.get("listeners") or []:
                        if str(l.get("port")) == str(p.get("port")) and l.get("certificate"):
                            l["ech-key"] = m.group(1); hit = True
                    if hit and not a.dry_run:
                        Path(frag).write_text(yaml.safe_dump(fd, sort_keys=False))
            if p.get("ech-opts") != old:
                changed.append(Path(f).name)
        if not a.dry_run:
            header = "".join(line for line in Path(f).read_text(errors="ignore").splitlines(True)
                             if line.startswith("#"))
            Path(f).write_text(header + yaml.safe_dump(d, sort_keys=False, allow_unicode=True))
    if not a.dry_run and changed:
        sync(env)
    return EXIT_OK, {"mode": a.mode, "changed": changed, "dry_run": a.dry_run}, \
        f"ECH {a.mode}: 改动 {len(changed)} 个产物"

def cmd_cdn_reprobe(env, a):
    domain = a.domain
    if not domain: raise CliError(EXIT_USAGE, "需要 --domain")
    info = {"domain": domain}
    try: info["addrs"] = sorted({x[4][0] for x in socket.getaddrinfo(domain, 443)})
    except OSError as e: info["dns_error"] = str(e)
    r = run(["dig", "+short", "HTTPS", domain], timeout=15) if shutil.which("dig") else None
    info["https_rr"] = r.stdout.strip() if r else ""
    if not info["https_rr"]:
        # 无 dig 时走 DoH JSON 查 HTTPS(type65), 否则会误报"DNS 未见 ech="
        try:
            req = urllib.request.Request(
                "https://cloudflare-dns.com/dns-query?name=" + domain + "&type=HTTPS",
                headers={"Accept": "application/dns-json", "User-Agent": "mihomo-cli"})
            ans = json.loads(urllib.request.urlopen(req, timeout=15).read()).get("Answer", [])
            info["https_rr"] = " ".join(x.get("data", "") for x in ans)
        except Exception as e:
            info["https_rr_error"] = str(e)
    info["ech_in_dns"] = "ech=" in (info["https_rr"] or "")
    info["hint"] = ("DNS 有 ECH，客户端 ech-opts enable 即可" if info["ech_in_dns"]
                    else "DNS 未见 ech=，CDN ECH 不会生效；查 Cloudflare ECH 开关")
    return EXIT_OK, info, json.dumps(info, ensure_ascii=False, indent=2)

def cmd_core(env, a, yes):
    if a.action == "version":
        return EXIT_OK, {"kernel": kernel_version(env), "locked": LOCKED_KERNEL}, kernel_version(env)
    if a.action in ("install", "update"):
        ver = a.version or LOCKED_KERNEL
        if not ver.startswith("v"): ver = "v" + ver
        arch = run(["uname", "-m"]).stdout.strip()
        asset_arch = {"x86_64": "amd64-compatible", "aarch64": "arm64"}.get(arch)
        if not asset_arch: raise CliError(EXIT_FAIL, f"不支持架构 {arch}")
        asset = f"mihomo-linux-{asset_arch}-{ver}.gz"
        api = f"https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/{ver}"
        try:
            req = urllib.request.Request(api, headers={"User-Agent": "mihomo-cli"})
            rel = json.loads(urllib.request.urlopen(req, timeout=30).read())
        except Exception as e:
            raise CliError(EXIT_FAIL, f"查官方 release 失败: {e}")
        ent = next((x for x in rel.get("assets", []) if x["name"] == asset), None)
        if not ent: raise CliError(EXIT_NOT_FOUND, f"官方无资产 {asset}")
        digest = (ent.get("digest") or "").replace("sha256:", "")
        if not digest and os.environ.get("MIHOMO_ALLOW_UNVERIFIED") != "1":
            raise CliError(EXIT_FAIL, "官方资产无 sha256 digest，拒绝未校验安装（MIHOMO_ALLOW_UNVERIFIED=1 可放行）")
        tmp = Path("/tmp") / asset
        try: urllib.request.urlretrieve(ent["browser_download_url"], tmp)
        except Exception as e: raise CliError(EXIT_FAIL, f"下载失败: {e}")
        actual = hashlib.sha256(tmp.read_bytes()).hexdigest()
        if digest and actual != digest:
            tmp.unlink(missing_ok=True)
            raise CliError(EXIT_FAIL, "sha256 校验失败，已丢弃")
        env.srv.mkdir(parents=True, exist_ok=True)
        newbin = env.srv / ".mihomo.new"
        r = run(["bash", "-c", f"gzip -dc {tmp} > {newbin} && chmod +x {newbin}"])
        if r.returncode != 0: raise CliError(EXIT_FAIL, "解压失败")
        v = run([str(newbin), "-v"]).stdout
        if ver[1:] not in v:
            newbin.unlink(missing_ok=True)
            raise CliError(EXIT_FAIL, f"新内核版本不符: {v.strip()}")
        bak = env.srv / ".mihomo.bak"
        if env.bin.exists(): shutil.copy2(env.bin, bak)
        os.replace(newbin, env.bin)
        try:
            if env.conf.exists() and list(env.configd.glob("*.yaml")):
                sync(env)
        except CliError:
            if bak.exists(): shutil.copy2(bak, env.bin)
            raise
        return EXIT_OK, {"kernel": ver, "sha256": actual, "asset": asset}, f"内核已装 {ver} sha256 校验通过"
    raise CliError(EXIT_USAGE, f"未知 core 动作 {a.action}")

def cmd_uninstall(env, a, yes):
    if not yes: raise CliError(EXIT_USAGE, "uninstall 必须 --yes")
    root = env.srv.resolve()
    if str(root) in ("/", "/root", "/etc", "/usr", "/opt", "/home") or len(root.parts) < 3:
        raise CliError(EXIT_USAGE, f"拒绝卸载可疑路径: {root}")
    revoked = 0
    if not a.keep_shares:
        try:
            rows = share_client(env, "list")
            for r in rows if isinstance(rows, list) else []:
                share_client(env, "delete", "--token", r["token"]); revoked += 1
        except CliError as e:
            if not a.force:
                raise CliError(EXIT_FAIL, f"吊销分享失败，未卸载: {e.msg}（--force 可跳过）")
    # 只停 ExecStart 指向本目录的 unit，绝不碰公共分享服务
    unit = Path(f"/etc/systemd/system/{env.service}.service")
    stopped = False
    if unit.exists() and str(root) in unit.read_text(errors="ignore"):
        run(["systemctl", "disable", "--now", env.service], timeout=30)
        unit.unlink(missing_ok=True); run(["systemctl", "daemon-reload"]); stopped = True
    timer = Path("/etc/systemd/system/mihomo-cert-sync.timer")
    if timer.exists() and str(root) in timer.read_text(errors="ignore"):
        run(["systemctl", "disable", "--now", "mihomo-cert-sync.timer"], timeout=30)
        timer.unlink(missing_ok=True)
        Path("/etc/systemd/system/mihomo-cert-sync.service").unlink(missing_ok=True)
        run(["systemctl", "daemon-reload"])
    removed = False
    if a.purge and root.exists():
        shutil.rmtree(root); removed = True
    return EXIT_OK, {"revoked_shares": revoked, "unit_removed": stopped,
                     "purged": removed, "root": str(root)}, \
        f"卸载完成: 吊销分享 {revoked} 条, unit={'已删' if stopped else '未动'}, 目录={'已删' if removed else '保留'}"

def cmd_client(env, a, yes):
    croot = env.cli; prov = croot / "conf" / "providers"; prov.mkdir(parents=True, exist_ok=True)
    regf = croot / "subscriptions.json"
    # subscriptions.json 有两种既有格式: 面板写 {"subscriptions":[{prefix,url,
    # kind,name}]}, 本 CLI 旧版写 [{name,source}]。两种都要认, 且保存时保持
    # 原格式 —— 否则面板导入过的机器上 CLI import 直接 AttributeError 崩溃
    # (实测), 或把面板的登记表改写成它读不懂的形状。
    try:
        _raw_reg = json.loads(regf.read_text()) if regf.exists() else []
    except Exception:
        _raw_reg = []
    _panel_reg = isinstance(_raw_reg, dict)
    if _panel_reg:
        reg = [r for r in (_raw_reg.get("subscriptions") or [])
               if isinstance(r, dict)]
    elif isinstance(_raw_reg, list):
        reg = [r for r in _raw_reg if isinstance(r, dict)]
    else:
        reg = []
    def _reg_key(r):
        return r.get("prefix") or r.get("name") or ""
    def save_reg():
        data = {"subscriptions": reg} if _panel_reg else reg
        regf.write_text(json.dumps(data, ensure_ascii=False, indent=2))
    def regen():
        proxies = []
        for f in sorted(prov.glob("*.yaml")):
            d = (lambda _d: _d if isinstance(_d, dict) else {})(yaml.safe_load(f.read_text()))
            proxies += d.get("proxies") or []
        names = [p["name"] for p in proxies]
        # 已有配置 (面板生成的) 的端口/控制器/密钥/监听必须保留: 无条件写
        # 7890/9090/空密钥会把隔离实例撞回现网端口, 且控制器变无认证。
        # 环境变量显式给出时才覆盖。
        _old = {}
        _cfgf = croot / "conf" / "config.yaml"
        if _cfgf.exists():
            try:
                _d = yaml.safe_load(_cfgf.read_text())
                if isinstance(_d, dict):
                    _old = _d
            except Exception:
                _old = {}
        def _pick(env_name, key, default):
            v = os.environ.get(env_name)
            if v:
                return v
            return _old.get(key, default)
        cfg = {"mixed-port": int(_pick("MIHOMO_CLIENT_MIXED_PORT",
                                        "mixed-port", 7890)),
               "allow-lan": _old.get("allow-lan", False),
               "mode": _old.get("mode", "rule"),
               "log-level": _old.get("log-level", "info"),
               "ipv6": _old.get("ipv6", True),
               "external-controller": _pick("MIHOMO_CLIENT_CONTROLLER",
                                            "external-controller",
                                            "127.0.0.1:9090"),
               "secret": _pick("MIHOMO_CLIENT_SECRET", "secret", ""),
               # 无 fallback-filter/respect-rules: 否则 HTTPS(type65) 被丢, ECH 失效
               "dns": _old.get("dns") or {"enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
                       "fake-ip-range": "198.18.0.1/16",
                       "default-nameserver": ["223.5.5.5", "1.1.1.1"],
                       "nameserver": ["https://dns.alidns.com/dns-query",
                                      "https://doh.pub/dns-query"],
                       "proxy-server-nameserver": ["https://dns.alidns.com/dns-query",
                                                   "223.5.5.5"]},
               "proxies": proxies,
               "proxy-groups": [{"name": "PROXY", "type": "select", "proxies": names + ["DIRECT"]}],
               "rules": ["MATCH,PROXY"]}
        if _old.get("bind-address"):
            cfg["bind-address"] = _old["bind-address"]
        (croot / "conf").mkdir(parents=True, exist_ok=True)
        (croot / "conf" / "config.yaml").write_text(
            yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True))
        return names
    if a.action == "import":
        if a.url:
            # 默认 Python-urllib UA 会被分享域名前的 Cloudflare 403 (实测),
            # curl 同链接 200。必须带正常 UA。
            req = urllib.request.Request(a.url, headers={"User-Agent": "mihomo-cli"})
            try: text = urllib.request.urlopen(req, timeout=30).read().decode()
            except Exception as e: raise CliError(EXIT_FAIL, f"拉取订阅失败: {e}")
        elif a.file:
            if not Path(a.file).exists(): raise CliError(EXIT_NOT_FOUND, a.file)
            text = Path(a.file).read_text()
        else: raise CliError(EXIT_USAGE, "client import 需要 --url 或 --file")
        try: d = (lambda _d: _d if isinstance(_d, dict) else {})(yaml.safe_load(text))
        except Exception: d = {}
        proxies = d.get("proxies") if isinstance(d, dict) else None
        if not proxies:
            raise CliError(EXIT_FAIL, "订阅里没有 proxies（URI 列表请走客户端面板导入）")
        # 字段归一: vless/vmess 的 sni -> servername；删 trojan tls 死字段；tuic disable-sni 拒绝
        for p in proxies:
            if p.get("type") in ("vless", "vmess") and "sni" in p:
                p.setdefault("servername", p.pop("sni"))
            if p.get("type") == "trojan": p.pop("tls", None)
            if p.get("type") == "tuic" and p.get("disable-sni"):
                raise CliError(EXIT_FAIL, f"节点 {p.get('name')} 带 disable-sni（强制关证书校验），拒绝导入")
            p.pop("ws-headers", None)
        name = a.name or "imported"
        if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
            raise CliError(EXIT_USAGE, "组名只能字母数字 ._-")
        (prov / f"{name}.yaml").write_text(yaml.safe_dump({"proxies": proxies}, sort_keys=False, allow_unicode=True))
        reg = [r for r in reg if _reg_key(r) != name]
        if _panel_reg:
            reg.append({"prefix": name, "url": a.url or "",
                        "kind": "http-oneshot" if a.url else "local",
                        "name": name})
        else:
            reg.append({"name": name, "source": a.url or a.file})
        save_reg(); names = regen()
        return EXIT_OK, {"group": name, "proxies": len(proxies), "total": len(names)}, \
            f"已导入 {name}: {len(proxies)} 个节点"
    if a.action == "list":
        rows = []
        for f in sorted(prov.glob("*.yaml")):
            d = (lambda _d: _d if isinstance(_d, dict) else {})(yaml.safe_load(f.read_text()))
            rows.append({"group": f.stem, "proxies": len(d.get("proxies") or [])})
        return EXIT_OK, {"groups": rows}, "\n".join(f"{r['group']}: {r['proxies']}" for r in rows)
    if a.action == "rename":
        if not a.name or not a.new: raise CliError(EXIT_USAGE, "client rename --name 旧 --new 新")
        old = prov / f"{a.name}.yaml"; new = prov / f"{a.new}.yaml"
        if not old.exists(): raise CliError(EXIT_NOT_FOUND, a.name)
        if new.exists(): raise CliError(EXIT_CONFLICT, a.new)
        d = (lambda _d: _d if isinstance(_d, dict) else {})(yaml.safe_load(old.read_text()))
        for p in d.get("proxies") or []:  # 同步节点名前缀
            if p["name"].startswith(a.name + "-"):
                p["name"] = a.new + p["name"][len(a.name):]
        new.write_text(yaml.safe_dump(d, sort_keys=False, allow_unicode=True)); old.unlink()
        for r in reg:
            if _reg_key(r) == a.name:
                if "prefix" in r: r["prefix"] = a.new
                r["name"] = a.new
        save_reg(); regen()
        return EXIT_OK, {"renamed": [a.name, a.new]}, f"已改名 {a.name} -> {a.new}（前缀已同步）"
    if a.action == "del":
        if not yes: raise CliError(EXIT_USAGE, "client del 必须 --yes")
        f = prov / f"{a.name}.yaml"
        if not f.exists(): raise CliError(EXIT_NOT_FOUND, a.name)
        f.unlink(); reg = [r for r in reg if _reg_key(r) != a.name]; save_reg(); regen()
        return EXIT_OK, {"deleted": a.name}, f"已删除 {a.name}"
    raise CliError(EXIT_USAGE, f"未知 client 动作 {a.action}")

# ---------------------------------------------------------------- main
_AS_JSON = False
class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # --json 契约: stdout 只输出一个 JSON 信封, 用法错误也不例外
        # (此前 argparse 打纯文本 usage, PCC 的 JSON 解析直接崩)。
        if _AS_JSON:
            print(json.dumps({"ok": False, "code": EXIT_USAGE,
                              "error": message, "data": {}}, ensure_ascii=False))
            raise SystemExit(EXIT_USAGE)
        super().error(message)

def build_parser():
    ap = _Parser(prog="mihomo_cli", description="mihomo-panel 非交互契约")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("catalog"); sub.add_parser("status"); sub.add_parser("validate")
    sub.add_parser("capabilities")
    sub.add_parser("init")
    def node_opts(p):
        p.add_argument("--host", default=""); p.add_argument("--dest", default="")
        p.add_argument("--domain", default=""); p.add_argument("--cert", default="")
        p.add_argument("--key", default=""); p.add_argument("--fp", default="chrome")
        p.add_argument("--ech", default="off", choices=["off", "cdn", "self"])
        p.add_argument("--ech-query", default="")
        p.add_argument("--cdn-domain", default=""); p.add_argument("--cdn-port", type=int, default=443)
        p.add_argument("--port", type=int, default=0)
        p.add_argument("--port-base", type=int, default=20000)
        p.add_argument("--allow-blocked", action="store_true")
    p = sub.add_parser("node"); ns = p.add_subparsers(dest="action", required=True)
    q = ns.add_parser("add"); q.add_argument("id"); node_opts(q)
    ns.add_parser("list")
    q = ns.add_parser("del"); q.add_argument("target")
    q = ns.add_parser("set-endpoint")
    q.add_argument("target", nargs="?")
    q.add_argument("--name", default="")
    q.add_argument("--server", required=True)
    q.add_argument("--sni", default="")
    q.add_argument("--port", type=int, default=443)
    p = sub.add_parser("batch"); node_opts(p)
    p.add_argument("--select", default=""); p.add_argument("--recommended", action="store_true")
    p.add_argument("--all", action="store_true"); p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("share"); p.add_argument("action", choices=["create", "list", "revoke", "refresh", "status"])
    p.add_argument("--tag", default="all"); p.add_argument("--ttl", type=int, default=86400)
    p.add_argument("--max-uses", type=int, default=1); p.add_argument("--token", default="")
    p.add_argument("--all", action="store_true"); p.add_argument("--host", default="")
    p = sub.add_parser("ech"); p.add_argument("action", choices=["regen"])
    p.add_argument("--mode", default="cdn", choices=["off", "cdn", "self"])
    p.add_argument("--domain", default=""); p.add_argument("--query", default="")
    p.add_argument("--dry-run", action="store_true")
    p = sub.add_parser("cdn"); p.add_argument("action", choices=["reprobe"])
    p.add_argument("--domain", default="")
    p = sub.add_parser("core"); p.add_argument("action", choices=["version", "install", "update"])
    p.add_argument("--version", default="")
    p = sub.add_parser("uninstall"); p.add_argument("--purge", action="store_true")
    p.add_argument("--keep-shares", action="store_true"); p.add_argument("--force", action="store_true")
    p = sub.add_parser("warp")
    p.add_argument("action", choices=["status", "ensure", "mark", "landing",
                   "domain", "fail-open", "landing-failover", "auto-install",
                   "cleanup", "uninstall-check", "menu"])
    p.add_argument("target", nargs="?", default="")
    p.add_argument("value", nargs="?", default="")
    p = sub.add_parser("client"); p.add_argument("action", choices=["import", "list", "rename", "del"])
    p.add_argument("--url", default=""); p.add_argument("--file", default="")
    p.add_argument("--name", default=""); p.add_argument("--new", default="")
    return ap

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    global _AS_JSON
    as_json = "--json" in argv; yes = "--yes" in argv; _AS_JSON = as_json
    argv = [x for x in argv if x not in ("--json", "--yes")]
    env = Env()
    try:
        a = build_parser().parse_args(argv)
        if a.cmd == "capabilities": code, data, text = cmd_capabilities(env, a)
        elif a.cmd == "catalog": code, data, text = cmd_catalog(env, a)
        elif a.cmd == "status": code, data, text = cmd_status(env, a)
        elif a.cmd == "validate": code, data, text = cmd_validate(env, a)
        elif a.cmd == "init":
            ensure_dirs(env); code, data, text = EXIT_OK, {"srv_root": str(env.srv)}, "已初始化"
        elif a.cmd == "node":
            if a.action == "add": code, data, text = cmd_node_add(env, a)
            elif a.action == "list": code, data, text = cmd_node_list(env, a)
            elif a.action == "set-endpoint":
                code, data, text = cmd_node_set_endpoint(env, a)
            else: code, data, text = cmd_node_del(env, a, yes)
        elif a.cmd == "batch": code, data, text = cmd_batch(env, a, yes)
        elif a.cmd == "share": code, data, text = cmd_share(env, a, yes)
        elif a.cmd == "ech": code, data, text = cmd_ech_regen(env, a, yes)
        elif a.cmd == "cdn": code, data, text = cmd_cdn_reprobe(env, a)
        elif a.cmd == "warp":
            # 位置参数校验: 缺参/非法值退出 2, 零假成功
            need = {"mark": ("节点", ("on", "off")),
                    "landing": ("节点", None),
                    "domain": ("", ("add", "remove", "list")),
                    "fail-open": ("", ("on", "off")),
                    "landing-failover": ("", ("on", "off")),
                    "auto-install": ("", ("on", "off"))}
            if a.action in need:
                if a.action in ("mark", "landing") and not a.target:
                    raise CliError(EXIT_USAGE, f"warp {a.action} 需要节点名")
                if a.action == "domain":
                    # warp domain add|remove|list [域名] 兼容两种顺序
                    if a.target in ("add", "remove", "list"):
                        a.value, a.target = a.target, a.value
                    if a.value not in ("add", "remove", "list"):
                        raise CliError(EXIT_USAGE, "warp domain add|remove|list [域名]")
                    if a.value in ("add", "remove") and not a.target:
                        raise CliError(EXIT_USAGE, "warp domain 需要域名")
                elif a.action in ("fail-open", "landing-failover", "auto-install"):
                    if a.target in ("on", "off") and not a.value:
                        a.value, a.target = a.target, ""
                    if a.value not in ("on", "off"):
                        raise CliError(EXIT_USAGE, f"warp {a.action} on|off")
                elif a.action == "mark" and a.value not in ("on", "off"):
                    raise CliError(EXIT_USAGE, "warp mark <节点> on|off")
                elif a.action == "landing" and not a.value:
                    raise CliError(EXIT_USAGE, "warp landing <节点> <落地出站|off>")
            code, data, text = cmd_warp(env, a, yes)
            if a.action == "uninstall-check" and code != 0 and as_json:
                print(json.dumps({"ok": False, "code": code,
                                  "error": "仍有 WARP 引用", "data": data},
                                 ensure_ascii=False))
                return code
        elif a.cmd == "core": code, data, text = cmd_core(env, a, yes)
        elif a.cmd == "uninstall": code, data, text = cmd_uninstall(env, a, yes)
        elif a.cmd == "client": code, data, text = cmd_client(env, a, yes)
        else: raise CliError(EXIT_USAGE, f"未知命令 {a.cmd}")
    except CliError as e:
        if as_json:
            print(json.dumps({"ok": False, "code": e.code, "error": e.msg, "data": e.data},
                             ensure_ascii=False))
        else:
            print(f"错误[{e.code}]: {e.msg}", file=sys.stderr)
            if e.data.get("results"):
                for r in e.data["results"]:
                    print(("OK " if r["ok"] else "FAIL ") + r["id"], file=sys.stderr)
        return e.code
    except SystemExit as e:  # argparse 用法错误统一为 2
        return EXIT_OK if e.code == 0 else EXIT_USAGE
    if as_json:
        print(json.dumps({"ok": code == 0, "code": code, "error": None, "data": data},
                         ensure_ascii=False))
    else:
        print(text)
    return code

if __name__ == "__main__":
    sys.exit(main())
