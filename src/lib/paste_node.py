"""粘贴节点解析器。

解析用户粘贴的节点文本（单节点 YAML、YAML 列表、含 proxies 的整段配置），
校验必填字段与端口/类型，并提供分组分配与名称去重辅助函数。
"""

import yaml


class PasteError(ValueError):
    """粘贴文本无法解析或校验不通过时抛出，消息为可直接展示给用户的人话。"""


SUPPORTED_TYPES = {
    "hysteria2",
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "ss",
    "socks5",
    "http",
    "tuic",
    "wireguard",
    "anytls",
    "naive",
}

REQUIRED_FIELDS = ("name", "type", "server", "port")


def _strip_fences(text):
    """去掉前后空行和 ```yaml 围栏，返回 (正文, 正文前的原始行数)。"""
    lines = text.splitlines()
    offset = 0
    while offset < len(lines) and not lines[offset].strip():
        offset += 1
    end = len(lines)
    while end > offset and not lines[end - 1].strip():
        end -= 1
    body = lines[offset:end]

    if body and body[0].strip().startswith("```"):
        body = body[1:]
        offset += 1
        while body and not body[-1].strip():
            body = body[:-1]
        if body and body[-1].strip().startswith("```"):
            body = body[:-1]

    return "\n".join(body), offset


def _describe(node, index):
    name = node.get("name") if isinstance(node, dict) else None
    if isinstance(name, str) and name.strip():
        return f"节点「{name.strip()}」"
    return f"第 {index} 个节点"


def _validate_node(raw, index):
    if not isinstance(raw, dict):
        raise PasteError(f"第 {index} 个节点不是 YAML 映射（字典）")

    node = dict(raw)
    label = _describe(node, index)

    for field in REQUIRED_FIELDS:
        value = node.get(field)
        if field == "port":
            missing = field not in node or value is None
        else:
            missing = field not in node or value is None or (
                isinstance(value, str) and not value.strip()
            )
        if missing:
            raise PasteError(f"{label}缺少必填字段 {field}")

    type_value = node["type"]
    type_key = type_value.strip().lower() if isinstance(type_value, str) else type_value
    if not isinstance(type_key, str) or type_key not in SUPPORTED_TYPES:
        supported = ", ".join(sorted(SUPPORTED_TYPES))
        raise PasteError(f"{label}的 type「{type_value}」不受支持，可用类型：{supported}")

    server = node["server"]
    if not isinstance(server, str) or not server.strip():
        raise PasteError(f"{label}的 server 必须是非空字符串")
    node["server"] = server.strip()

    port = node["port"]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise PasteError(
            f"{label}的 port 必须是 1-65535 的整数，当前值：{port!r}"
        )

    return node


def parse_pasted_nodes(text):
    """把粘贴文本解析为节点字典列表，失败抛 PasteError。"""
    if not isinstance(text, str):
        raise PasteError("输入必须是文本")

    body, offset = _strip_fences(text)
    if not body.strip():
        raise PasteError("没有可解析的内容：文本为空")

    try:
        data = yaml.safe_load(body)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            line_no = offset + mark.line + 1
            problem = getattr(exc, "problem", None) or "格式错误"
            raise PasteError(f"YAML 解析失败（第 {line_no} 行附近）：{problem}") from exc
        raise PasteError(f"YAML 解析失败：{exc}") from exc

    if data is None:
        raise PasteError("没有可解析的内容：YAML 结果为空")

    if isinstance(data, dict) and "proxies" in data:
        proxies = data["proxies"]
        if proxies is None:
            raise PasteError("配置里的 proxies 为空，没有可用的节点")
        if not isinstance(proxies, list):
            raise PasteError("配置里的 proxies 必须是列表")
        raw_nodes = proxies
    elif isinstance(data, dict):
        raw_nodes = [data]
    elif isinstance(data, list):
        raw_nodes = data
    else:
        raise PasteError("顶层结构既不是节点对象、节点列表，也不是含 proxies 的配置")

    if not raw_nodes:
        raise PasteError("没有可解析的内容：节点列表为空")

    return [_validate_node(raw, index) for index, raw in enumerate(raw_nodes, start=1)]


def assign_server_group(node, existing_groups):
    """按 server 复用已有分组；新 server 用其地址作组名。返回 (组名, 是否新组)。"""
    server = node.get("server") if isinstance(node, dict) else None
    if not isinstance(server, str) or not server.strip():
        raise PasteError("节点缺少可用的 server，无法分配分组")
    server = server.strip()

    for group_name, servers in (existing_groups or {}).items():
        for existing in servers or []:
            if isinstance(existing, str) and existing.strip() == server:
                return group_name, False
    return server, True


def dedupe_name(name, existing_names):
    """返回不与 existing_names 冲突的名称，冲突时加 -2/-3 等后缀。"""
    existing = set(existing_names or [])
    if name not in existing:
        return name
    suffix = 2
    while f"{name}-{suffix}" in existing:
        suffix += 1
    return f"{name}-{suffix}"
