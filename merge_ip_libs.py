#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把多个 Cloudflare 优选 IP 库合并成一份固定格式的列表。

各家的格式并不统一：

    * 1.2.3.4:443#JP            zip.cm.edu.kg（CM 风格）
    * 1.2.3.4:443#SG 🇸🇬         LancelotRar/best-cf-ips
    * 1.2.3.4:443#HK [高速 13M]  HandsomeMJZ/cfip、svip-s、cf.junzhen
    * 1.2.3.4:443#US-6a98c7      joname1/BestCFip（地区码后挂哈希）
    * 1.2.3.4#CMCC-IPv4_1        DustinWin/BestCF（没有端口）
    * JSON                       HostMonit、VPS789

CFPick 的在线源认 `IP:PORT#CC` 和 `[IPv6]:PORT#CC`，这里把所有源归一化成
这两种格式，去重，再按需只保留 Cloudflare 官方网段内的地址。合并进
`ip_libs.txt` 的 V6 行统一标 `#V6`；单独的 `ip_libs_v6.txt` 保留真实国家码。

输出：
    ip_libs.txt      合并后的全部候选（IPv4 + IPv6，含非 Cloudflare 的中转 IP）
    ip_libs_cf.txt   只保留 Cloudflare 官方 IPv4 网段（给 CFPick 用）
    ip_libs_v6.txt   只保留 Cloudflare 官方 IPv6 网段，格式 `[v6]:PORT#CC`
    ip_libs_stats.json  本次运行统计

仅使用标准库，Actions 里不需要 pip install。
"""

import argparse
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

USER_AGENT = "cfip-libs/1.0 (+https://github.com/urbanescavenger/Cloudflare-IP)"
DEFAULT_TIMEOUT = 25
DEFAULT_RETRIES = 2
ASN_TABLE_NAME = "asn-prefixes.tsv"
ASN_DOH = "https://cloudflare-dns.com/dns-query"
ASN_WORKERS = 8

# 数据源：name 用于日志/统计，kind = text | hostmonit | vps789
SOURCES = [
    # ---- 纯文本库 ----
    {"name": "CM(zip.cm.edu.kg)", "kind": "text",
     "url": "https://zip.cm.edu.kg/all.txt"},
    {"name": "LancelotRar top200", "kind": "text",
     "url": "https://raw.githubusercontent.com/LancelotRar/best-cf-ips/main/best-cf-ip-scanned-top200.txt"},
    {"name": "HandsomeMJZ full", "kind": "text",
     "url": "https://raw.githubusercontent.com/HandsomeMJZ/cfip/main/full_ips.txt"},
    {"name": "HandsomeMJZ (mirror)", "kind": "text",
     "url": "https://cf.junzhen.qzz.io/full_ips.txt"},
    {"name": "joname1 BestCFip v4", "kind": "text",
     "url": "https://raw.githubusercontent.com/joname1/BestCFip/main/ipv4.txt"},
    {"name": "DustinWin bestcf", "kind": "text",
     "url": "https://raw.githubusercontent.com/DustinWin/BestCF/bestcf/bestcf-ip.txt"},
    {"name": "DustinWin 移动", "kind": "text",
     "url": "https://raw.githubusercontent.com/DustinWin/BestCF/bestcf/cmcc-ip.txt"},
    {"name": "DustinWin 联通", "kind": "text",
     "url": "https://raw.githubusercontent.com/DustinWin/BestCF/bestcf/cucc-ip.txt"},
    {"name": "DustinWin 电信", "kind": "text",
     "url": "https://raw.githubusercontent.com/DustinWin/BestCF/bestcf/ctcc-ip.txt"},
    {"name": "svip-s (陕西移动)", "kind": "text",
     "url": "https://ips.gaoji.uk/best_ips.txt"},
    {"name": "IPDB bestcf v4", "kind": "text",
     "url": "https://raw.githubusercontent.com/ymyuuu/IPDB/main/BestCF/bestcfv4.txt"},
    {"name": "ipdb.api bestcf", "kind": "text",
     "url": "https://ipdb.api.030101.xyz/?type=bestcf"},
    # ---- BestCF 导航站（半小时到 1 小时刷新） ----
    {"name": "WeTest v4", "kind": "text",
     "url": "https://bestcf.pages.dev/wetest/ipv4.txt"},
    {"name": "UOUIN 三网", "kind": "text",
     "url": "https://bestcf.pages.dev/uouin/all.txt"},
    {"name": "CFYes v4", "kind": "text",
     "url": "https://bestcf.pages.dev/cfyes/ipv4.txt"},
    {"name": "vvHan v4", "kind": "text",
     "url": "https://bestcf.pages.dev/vvhan/ipv4.txt"},
    {"name": "IRCF v4", "kind": "text",
     "url": "https://bestcf.pages.dev/ircf/ipv4.txt"},
    {"name": "NiREvil v4", "kind": "text",
     "url": "https://bestcf.pages.dev/nirevil/ipv4.txt"},
    {"name": "天诚 全量", "kind": "text",
     "url": "https://bestcf.pages.dev/tiancheng/all.txt"},
    {"name": "Mia v4", "kind": "text",
     "url": "https://bestcf.pages.dev/xinyitang3/ipv4.txt"},
    {"name": "ZhiXuan v4", "kind": "text",
     "url": "https://bestcf.pages.dev/zhixuanwang/ipv4-onlyip.txt"},
    {"name": "JieChaoCC", "kind": "text",
     "url": "https://raw.githubusercontent.com/JieChaoCC/cf-ip-auto/refs/heads/main/data/ipapi.txt"},
    # ---- 聚合 API ----
    {"name": "CleanIP", "kind": "text",
     "url": "https://cleanip.io/api/cf-best-ip?format=txt"},
    # ---- 独立测量 / 新聚合源 ----
    {"name": "gslege All", "kind": "text",
     "url": "https://raw.githubusercontent.com/gslege/CloudflareIP/main/All.txt"},
    {"name": "gslege US", "kind": "text",
     "url": "https://raw.githubusercontent.com/gslege/CloudflareIP/main/US.txt"},
    {"name": "gslege JP", "kind": "text",
     "url": "https://raw.githubusercontent.com/gslege/CloudflareIP/main/JP.txt"},
    {"name": "gslege SG", "kind": "text",
     "url": "https://raw.githubusercontent.com/gslege/CloudflareIP/main/SG.txt"},
    {"name": "gslege DE", "kind": "text",
     "url": "https://raw.githubusercontent.com/gslege/CloudflareIP/main/DE.txt"},
    {"name": "gslege NL", "kind": "text",
     "url": "https://raw.githubusercontent.com/gslege/CloudflareIP/main/NL.txt"},
    {"name": "yuanxiawan cfipv4db", "kind": "text",
     "url": "https://raw.githubusercontent.com/yuanxiawan/cfipv4db/main/cfip.txt"},
    {"name": "Senflare Pro", "kind": "text",
     "url": "https://raw.githubusercontent.com/onlyno999/Senflare-Senflare-IP/main/IPlist-Pro.txt"},
    {"name": "cf-pool all", "kind": "text",
     "url": "https://raw.githubusercontent.com/luckyops/cf-pool/main/all.txt"},
    {"name": "ym-cfip all", "kind": "text",
     "url": "https://raw.githubusercontent.com/YiMing918/ym-cfip/main/data/all.txt"},
    # ---- JSON 接口 ----
    {"name": "HostMonit", "kind": "hostmonit",
     "url": "https://api.hostmonit.com/get_optimization_ip",
     "body": {"key": "iDetkOys"}},
    {"name": "VPS789", "kind": "vps789",
     "url": "https://vps789.com/openApi/cfIpApi"},
]

# IPv6 优选源：单独一类。
#   ip_libs_v6.txt 保留真实国家码（ASN 表 / Team Cymru origin6 补查）；
#   合并进 ip_libs.txt 的 V6 行统一写成 `#V6`，方便 CFPick 国家码筛选
#   直接勾一个 V6 就选中全部 V6 候选。
V6_SOURCES = [
    {"name": "CFYes v6", "kind": "text_v6",
     "url": "https://bestcf.pages.dev/cfyes/ipv6.txt"},
    {"name": "vvHan v6", "kind": "text_v6",
     "url": "https://bestcf.pages.dev/vvhan/ipv6.txt"},
    {"name": "NiREvil v6", "kind": "text_v6",
     "url": "https://bestcf.pages.dev/nirevil/ipv6.txt"},
    {"name": "joname1 BestCFip v6", "kind": "text_v6",
     "url": "https://raw.githubusercontent.com/joname1/BestCFip/main/ipv6.txt"},
    {"name": "IPDB bestcf v6", "kind": "text_v6",
     "url": "https://raw.githubusercontent.com/ymyuuu/IPDB/main/BestCF/bestcfv6.txt"},
    {"name": "CMLiussss CMCC IPv6", "kind": "text_v6",
     "url": "https://addressesapi.090227.xyz/cmcc-ipv6"},
]

CF_RANGES_URL = "https://www.cloudflare.com/ips-v4"
CF_RANGES_V6_URL = "https://www.cloudflare.com/ips-v6"

_V4 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
_REGION = re.compile(r"^([A-Za-z]{2})(?![A-Za-z])")
# 新源把地区写在注释中间，格式各不相同，按源单独解析（见 SOURCE_PARSERS）。
# 下面两张表只给各源的解析函数做 colo/中文地区到国家码的换算。
_COUNTRY_CODES = frozenset({
    "AE", "AT", "AU", "BE", "BR", "CA", "CH", "CL", "CN", "CZ", "DE", "DK",
    "ES", "FI", "FR", "GB", "GR", "HK", "HU", "ID", "IE", "IL", "IN", "IT",
    "JP", "KR", "KZ", "MY", "NL", "NO", "NZ", "PH", "PL", "PT", "RO", "RU",
    "SA", "SE", "SG", "TH", "TR", "TW", "UA", "US", "VN", "ZA",
})
# Cloudflare colo / 机场码 -> 国家码
_COLO_REGIONS = {
    "HKG": "HK", "NRT": "JP", "HND": "JP", "KIX": "JP", "ITM": "JP",
    "FUK": "JP", "CTS": "JP", "OKA": "JP", "NGO": "JP",
    "ICN": "KR", "GMP": "KR", "SIN": "SG", "TPE": "TW", "KHH": "TW",
    "LAX": "US", "SJC": "US", "SFO": "US", "SEA": "US", "PDX": "US",
    "DEN": "US", "DFW": "US", "ORD": "US", "ATL": "US", "MIA": "US",
    "EWR": "US", "JFK": "US", "IAD": "US", "BOS": "US", "MSP": "US",
    "DTW": "US", "PHL": "US", "CLT": "US", "AUS": "US", "SAN": "US",
    "PHX": "US", "YVR": "CA", "YYZ": "CA", "LHR": "GB", "MAN": "GB",
    "FRA": "DE", "MUC": "DE", "BER": "DE", "DUS": "DE", "AMS": "NL",
    "CDG": "FR", "MAD": "ES", "BCN": "ES", "MXP": "IT", "FCO": "IT",
    "ZRH": "CH", "VIE": "AT", "ARN": "SE", "CPH": "DK", "OSL": "NO",
    "HEL": "FI", "BKK": "TH", "KUL": "MY", "CGK": "ID", "DPS": "ID",
    "MNL": "PH", "HAN": "VN", "SGN": "VN", "BOM": "IN", "DEL": "IN",
    "DXB": "AE", "TLV": "IL", "SYD": "AU", "MEL": "AU", "AKL": "NZ",
    "GRU": "BR", "EZE": "AR", "JNB": "ZA",
}
# 中文地区名 -> 国家码（天诚这类源会写「香港直连」）
_CN_REGIONS = {
    "香港": "HK", "台湾": "TW", "日本": "JP", "韩国": "KR", "新加坡": "SG",
    "美国": "US", "加拿大": "CA", "英国": "GB", "德国": "DE", "法国": "FR",
    "荷兰": "NL", "澳大利亚": "AU", "俄罗斯": "RU", "印度": "IN",
    "泰国": "TH", "越南": "VN", "马来西亚": "MY", "菲律宾": "PH",
    "印度尼西亚": "ID", "土耳其": "TR", "巴西": "BR", "南非": "ZA",
    "阿联酋": "AE", "瑞士": "CH", "瑞典": "SE", "芬兰": "FI",
    "波兰": "PL", "西班牙": "ES", "意大利": "IT", "新西兰": "NZ",
}


def _valid_ipv4(text):
    match = _V4.match(text)
    if not match:
        return False
    return all(0 <= int(octet) <= 255 for octet in match.groups())


def _region_code(rest):
    """把 `#` 后面的内容压成两位国家码，认不出就返回空串。

    只负责「开头就是国家码」的老格式；新源各自有专门的解析函数
    （见 ``SOURCE_PARSERS``）。

    `SG 🇸🇬`      -> SG
    `HK [高速 13M]` -> HK
    `US-6a98c7`    -> US
    `CMCC-IPv4_1`  -> ""（前两位后面还是字母，不是国家码）
    """
    rest = rest.strip()
    if not rest:
        return ""
    match = _REGION.match(rest)
    return match.group(1).upper() if match else ""


def parse_line(line):
    """把任意库的一行解析成 (ip, port, region)，认不出返回 None。"""
    raw = line.strip().lstrip("﻿")
    if not raw or raw.startswith("#"):
        return None

    head, _, rest = raw.partition("#")
    head = head.strip()

    address = head
    port = 443
    if ":" in head:
        address, _, port_text = head.partition(":")
        if not port_text.isdigit():
            return None
        port = int(port_text)
    # 方括号 IPv6 暂不支持：CFPick 的在线源只处理 IPv4
    if not _valid_ipv4(address):
        return None
    if not 1 <= port <= 65535:
        return None
    return address, port, _region_code(rest)


def parse_text(text):
    entries = []
    for line in text.splitlines():
        parsed = parse_line(line)
        if parsed:
            entries.append(parsed)
    return entries


def parse_line_v6(line):
    """把一行 IPv6 优选解析成 ``(address, port, region)``。

    支持的写法：
        * ``2606:4700::db:8717``            裸地址（IPDB）
        * ``[2606:4700::db:8717]``          方括号
        * ``[2606:4700::db:8717]:443#JP``   方括号 + 端口 + 国家码
    这些库的注释通常是运营商/来源名（``CMCC-IPV6``、``CFYes优选``），
    ``_region_code`` 认不出就留空，交给 ASN 表 / Cymru 补查。
    （合并进 ip_libs.txt 的那份会统一改写成 ``V6``，见 write_list_mixed。）
    """
    raw = line.strip().lstrip("﻿")
    if not raw or raw.startswith("#"):
        return None

    head, _, rest = raw.partition("#")
    head = head.strip()
    port = 443
    if head.startswith("["):
        end = head.find("]")
        if end < 0:
            return None
        address = head[1:end]
        tail = head[end + 1:]
        if tail:
            if not tail.startswith(":") or not tail[1:].isdigit():
                return None
            port = int(tail[1:])
    else:
        # 裸 v6 的冒号是地址的一部分，不是端口分隔符；纯 v4 行在这里被
        # IPv6Address 拒绝（bestcf 的 v6 文件首尾会混入 v4 广告行）。
        if ":" not in head:
            return None
        address = head

    try:
        address = str(ipaddress.IPv6Address(address))
    except ValueError:
        return None
    if not 1 <= port <= 65535:
        return None
    return address, port, _region_code(rest)


def parse_text_v6(text):
    entries = []
    for line in text.splitlines():
        parsed = parse_line_v6(line)
        if parsed:
            entries.append(parsed)
    return entries


# ── 按源解析：只有这些源会在注释里带地区，各自格式不同 ──────────────
def _tail_fields(line):
    return [field.strip() for field in line.split("#", 1)[-1].split("|")]


def _field(fields, index):
    return fields[index].upper() if len(fields) > index else ""


def _parse_with_tail_region(text, pick, keep_region=True):
    """先用通用规则解析地址，再让 *pick* 从注释里覆盖地区。

    ``keep_region=False`` 时以 *pick* 为准：认不出就是空，避免把老的
    开头两位（如 gslege 的 ``CF``、ym-cfip 的 ``SW``）误当国家码。
    """
    entries = []
    for line in text.splitlines():
        parsed = parse_line(line)
        if not parsed:
            continue
        ip, port, leading = parsed
        found = pick(_tail_fields(line), leading)
        entries.append((ip, port, found or (leading if keep_region else "")))
    return entries


def parse_cleanip(text):
    # CleanIP优选 | 电信 | HKG   /   CleanIP优选 | 全网 | US   /   ... | 45ms
    def pick(fields, region):
        raw = _field(fields, 2)
        if raw in _COLO_REGIONS:
            return _COLO_REGIONS[raw]
        return raw if raw in _COUNTRY_CODES else ""
    return _parse_with_tail_region(text, pick)


def parse_wetest(text):
    # 微测优选 | 移动 | LHR | 104.18.16.22
    def pick(fields, region):
        return _COLO_REGIONS.get(_field(fields, 2), "")
    return _parse_with_tail_region(text, pick)


def parse_nirevil(text):
    # NiREvil优选 | CF | 162.159.195.45 | MSP | 81ms | 0mbps
    def pick(fields, region):
        return _COLO_REGIONS.get(_field(fields, 3), "")
    return _parse_with_tail_region(text, pick)


def parse_tiancheng(text):
    # 天诚优选1 | 港岛茶记 | HK | 34.92.142.205:443
    def pick(fields, region):
        raw = _field(fields, 2)
        return raw if raw in _COUNTRY_CODES else ""
    return _parse_with_tail_region(text, pick)


def parse_jiechaocc(text):
    # 美国#-729
    def pick(fields, region):
        head = fields[0] if fields else ""
        for name, code in _CN_REGIONS.items():
            if head.startswith(name):
                return code
        return ""
    return _parse_with_tail_region(text, pick)


def _region_token(text):
    """First token of the annotation -> country code.

    Handles ``KR1`` / ``HKG1`` / ``us 【美国】``; ``CF 优选IP`` stays unknown.
    """
    text = str(text or "").strip()
    if not text:
        return ""
    token = re.sub(r"\d+$", "", text.split()[0]).upper()
    if token in _COUNTRY_CODES:
        return token
    return _COLO_REGIONS.get(token, "")


def parse_region_token(text):
    """gslege / yuanxiawan / ym-cfip：地区是注释里的第一个 token。"""
    def pick(fields, region):
        return _region_token(fields[0] if fields else "")
    return _parse_with_tail_region(text, pick, keep_region=False)


def parse_hostmonit(payload):
    data = json.loads(payload)
    entries = []
    for item in data.get("info") or []:
        ip = str(item.get("ip") or "").strip()
        if _valid_ipv4(ip):
            # JSON 里没有国家码，统一留空，避免被地区过滤误当成某个国家
            entries.append((ip, 443, ""))
    return entries


def parse_vps789(payload):
    data = json.loads(payload)
    groups = (data.get("data") or {})
    entries = []
    for key in ("CT", "CU", "CM", "AllAvg"):
        for item in groups.get(key) or []:
            ip = str(item.get("ip") or "").strip()
            if _valid_ipv4(ip):
                entries.append((ip, 443, ""))
    return entries


PARSERS = {"hostmonit": parse_hostmonit, "vps789": parse_vps789}

# 按源显式指定解析器；没有列出的源走通用 parse_text（只认开头的国家码）。
SOURCE_PARSERS = {
    "CleanIP": parse_cleanip,
    "WeTest v4": parse_wetest,
    "NiREvil v4": parse_nirevil,
    "天诚 全量": parse_tiancheng,
    "JieChaoCC": parse_jiechaocc,
    "gslege All": parse_region_token,
    "gslege US": parse_region_token,
    "gslege JP": parse_region_token,
    "gslege SG": parse_region_token,
    "gslege DE": parse_region_token,
    "gslege NL": parse_region_token,
    "yuanxiawan cfipv4db": parse_region_token,
    "ym-cfip all": parse_region_token,
}

_SSL_CONTEXT = None
_SSL_CHECKED = False


def _ssl_context():
    """系统没有 CA 包时（Windows/conda 常见）退回 certifi。

    Actions 的 Ubuntu runner 有系统 CA，这里返回 None，走默认校验。
    """
    global _SSL_CONTEXT, _SSL_CHECKED
    if _SSL_CHECKED:
        return _SSL_CONTEXT
    _SSL_CHECKED = True
    paths = ssl.get_default_verify_paths()
    if paths.cafile and os.path.exists(paths.cafile):
        return None
    try:
        import certifi
    except ImportError:
        return None
    _SSL_CONTEXT = ssl.create_default_context(cafile=certifi.where())
    return _SSL_CONTEXT


def fetch(url, timeout, retries, body=None):
    headers = {"User-Agent": USER_AGENT}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    context = _ssl_context()
    last_error = None
    for attempt in range(1, retries + 1):
        try:
            request = urllib.request.Request(url, data=data, headers=headers)
            with urllib.request.urlopen(request, timeout=timeout,
                                        context=context) as response:
                return response.read().decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = str(exc)
            if attempt < retries:
                time.sleep(2)
    raise RuntimeError(last_error or "unknown error")


def cloudflare_networks(url, timeout):
    text = fetch(url, timeout, DEFAULT_RETRIES)
    networks = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            networks.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            continue
    if not networks:
        raise RuntimeError("Cloudflare 网段解析失败")
    return networks


# ── ASN 库：CIDR <tab> ASN <tab> CC（参考 CFPick 的 asn-prefixes.tsv）──
def _load_asn_table(path):
    rows = []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return rows
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split("\t")
        if len(parts) < 3:
            continue
        try:
            network = ipaddress.ip_network(parts[0].strip(), strict=False)
        except ValueError:
            continue
        asn = parts[1].strip()
        cc = parts[2].strip().upper()
        if asn and len(cc) == 2 and cc.isalpha():
            rows.append((network, asn, cc))
    return rows


def _asn_lookup(rows, ip):
    """Return the longest-prefix match ``(network, asn, cc)`` or None."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    best = None
    for network, asn, cc in rows:
        if network.version == address.version and address in network:
            if best is None or network.prefixlen > best[0].prefixlen:
                best = (network, asn, cc)
    return best


def _cymru_lookup(ip, timeout):
    """Resolve one IP through Team Cymru's origin TXT over DoH.

    IPv4 用 ``origin.asn.cymru.com`` + 反序八位组；IPv6 用
    ``origin6.asn.cymru.com`` + 反序半字节（每个 hex 位单独一段）。
    """
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if address.version == 4:
        rev = ".".join(reversed(ip.split(".")))
        name = rev + ".origin.asn.cymru.com"
    else:
        nibbles = address.exploded.replace(":", "")
        name = ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"
    query = urllib.parse.urlencode({"name": name, "type": "TXT"})
    request = urllib.request.Request(
        ASN_DOH + "?" + query,
        headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout,
                                context=_ssl_context()) as response:
        payload = json.loads(response.read().decode("utf-8", "replace"))
    for answer in payload.get("Answer") or []:
        text = str(answer.get("data") or "").strip().strip('"')
        parts = [part.strip() for part in text.split("|")]
        if len(parts) < 3 or not parts[0].isdigit():
            continue
        try:
            network = ipaddress.ip_network(parts[1], strict=False)
        except ValueError:
            continue
        cc = parts[2].upper()
        if network.version == address.version and len(cc) == 2 and cc.isalpha():
            return network, parts[0], cc
    return None


def resolve_regions(entries, table_path, timeout, workers=ASN_WORKERS):
    """Fill missing regions from the ASN table, learning new prefixes.

    ``entries`` is a list of ``[ip, port, region]``.  A source-provided
    region wins; everything else is looked up in ``asn-prefixes.tsv`` and,
    when absent, resolved through Team Cymru.  Lookups are batched by /24
    (IPv4) or /48 (IPv6), and a learned BGP prefix immediately covers the
    rest of its range, so one query per upstream prefix is usually enough.
    """
    table = _load_asn_table(table_path)
    missing = []
    for entry in entries:
        if entry[2]:
            continue
        match = _asn_lookup(table, entry[0])
        if match and match[2]:
            continue
        missing.append(entry[0])

    samples, seen_batch = [], set()
    for ip in missing:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if address.version == 6:
            key = str(ipaddress.ip_network(str(address) + "/48", strict=False))
        else:
            key = ip.rsplit(".", 1)[0]
        if key not in seen_batch:
            seen_batch.add(key)
            samples.append(ip)

    known = set(table)
    added = queries = 0
    batch_size = max(workers * 4, 16)
    for start in range(0, len(samples), batch_size):
        # 前面的查询可能已经学到覆盖这批的 /13 之类大前缀，先剔除。
        batch = [ip for ip in samples[start:start + batch_size]
                 if _asn_lookup(table, ip) is None]
        if not batch:
            continue
        queries += len(batch)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_cymru_lookup, ip, timeout) for ip in batch]
            for future in as_completed(futures):
                try:
                    found = future.result()
                except Exception:
                    continue
                if found and found not in known:
                    known.add(found)
                    table.append(found)
                    added += 1

    filled = unknown = 0
    for entry in entries:
        if entry[2]:
            continue
        match = _asn_lookup(table, entry[0])
        if match and match[2]:
            entry[2] = match[2]
            filled += 1
        else:
            unknown += 1

    if added:
        _write_asn_table(table_path, table)
    return {"table": len(table), "queries": queries,
            "learned": added, "filled": filled, "unknown": unknown}


def _write_asn_table(path, rows):
    unique = {row for row in rows}
    ordered = sorted(unique, key=lambda row: (
        row[0].version, int(row[0].network_address), row[0].prefixlen,
        row[1], row[2]))
    lines = ["# CIDR\tASN\tCC — Team Cymru origin 补查，随合并任务一起提交"]
    lines.extend("%s\t%s\t%s" % (network, asn, cc)
                 for network, asn, cc in ordered)
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def sort_key(entry):
    address, port, region = entry
    return (int(ipaddress.IPv4Address(address)), port, region)


def sort_key_v6(entry):
    address, port, region = entry
    return (int(ipaddress.IPv6Address(address)), port, region)


def write_list(path, entries):
    # 认不出地区的条目写成 #XX：CFPick 的正则要求 # 后至少一个字母数字，
    # 留空会导致整行被丢掉；XX 也不会命中任何地区筛选。
    lines = ["%s:%d#%s" % (entry[0], entry[1], entry[2] or "XX")
             for entry in entries]
    Path(path).write_text("\n".join(lines) + ("\n" if lines else ""),
                          encoding="utf-8")


def write_list_v6(path, entries):
    # IPv6 必须用方括号包住，冒号才不会被当成 `地址:端口` 的分隔符。
    lines = ["[%s]:%d#%s" % (entry[0], entry[1], entry[2] or "XX")
             for entry in entries]
    Path(path).write_text("\n".join(lines) + ("\n" if lines else ""),
                          encoding="utf-8")


def write_list_mixed(path, entries, entries_v6):
    """ip_libs.txt：IPv4 行在前，IPv6 行在后（方括号）。

    V6 行统一标 ``#V6``：CFPick 的国家码筛选里勾 V6 就能选中全部 V6 候选。
    需要真实国家码时用单独的 ``ip_libs_v6.txt``。
    """
    lines = ["%s:%d#%s" % (entry[0], entry[1], entry[2] or "XX")
             for entry in entries]
    lines.extend("[%s]:%d#V6" % (entry[0], entry[1])
                 for entry in entries_v6)
    Path(path).write_text("\n".join(lines) + ("\n" if lines else ""),
                          encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", default=".", help="输出目录")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    parser.add_argument("--no-cloudflare-only", action="store_true",
                        help="不做 Cloudflare 网段过滤（同时输出全部候选）")
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    seen = set()
    seen_v6 = set()
    stats = {"updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "sources": [], "total": 0, "cloudflare_total": 0,
             "v6_sources": [], "v6_total": 0}

    networks = v6_networks = None
    if not args.no_cloudflare_only:
        try:
            networks = cloudflare_networks(CF_RANGES_URL, args.timeout)
        except RuntimeError as exc:
            print("[!] 无法获取 Cloudflare IPv4 网段，保留全部候选: %s" % exc)
        try:
            v6_networks = cloudflare_networks(CF_RANGES_V6_URL, args.timeout)
        except RuntimeError as exc:
            print("[!] 无法获取 Cloudflare IPv6 网段，保留全部 v6 候选: %s" % exc)

    def in_cloudflare(entry):
        if not networks:
            return True
        return any(ipaddress.IPv4Address(entry[0]) in network
                   for network in networks)

    def in_cloudflare_v6(entry):
        if not v6_networks:
            return True
        return any(ipaddress.IPv6Address(entry[0]) in network
                   for network in v6_networks)

    for source in SOURCES:
        name, kind, url = source["name"], source["kind"], source["url"]
        try:
            payload = fetch(url, args.timeout, args.retries, source.get("body"))
            parser = SOURCE_PARSERS.get(name)
            if parser:
                entries = parser(payload)
            elif kind in PARSERS:
                entries = PARSERS[kind](payload)
            else:
                entries = parse_text(payload)
        except (RuntimeError, ValueError, KeyError, TypeError) as exc:
            print("[-] %-24s 失败: %s" % (name, exc))
            stats["sources"].append({"name": name, "url": url, "count": 0,
                                     "error": str(exc)})
            continue
        added = 0
        for entry in entries:
            if entry not in seen:
                seen.add(entry)
                added += 1
        cf_count = sum(1 for entry in entries if in_cloudflare(entry))
        print("[+] %-24s %5d 条（新增 %d，Cloudflare 网段 %d）"
              % (name, len(entries), added, cf_count))
        stats["sources"].append({"name": name, "url": url,
                                 "count": len(entries), "added": added,
                                 "cloudflare_count": cf_count})

    # ── V6 分类 ────────────────────────────────────────────────────────
    for source in V6_SOURCES:
        name, url = source["name"], source["url"]
        try:
            payload = fetch(url, args.timeout, args.retries, source.get("body"))
            entries_v6 = parse_text_v6(payload)
        except (RuntimeError, ValueError, KeyError, TypeError) as exc:
            print("[-] %-24s 失败: %s" % (name, exc))
            stats["v6_sources"].append({"name": name, "url": url, "count": 0,
                                        "error": str(exc)})
            continue
        added = 0
        for entry in entries_v6:
            if entry not in seen_v6:
                seen_v6.add(entry)
                added += 1
        cf_count = sum(1 for entry in entries_v6 if in_cloudflare_v6(entry))
        print("[6+] %-24s %4d 条（新增 %d，Cloudflare v6 网段 %d）"
              % (name, len(entries_v6), added, cf_count))
        stats["v6_sources"].append({"name": name, "url": url,
                                    "count": len(entries_v6), "added": added,
                                    "cloudflare_count": cf_count})

    entries = [[entry[0], entry[1], entry[2]]
               for entry in sorted(seen, key=sort_key)]
    entries_v6 = [[entry[0], entry[1], entry[2]]
                  for entry in sorted(seen_v6, key=sort_key_v6)]
    # v4/v6 一起补国家码：ASN 表按地址版本匹配，学到的 v6 前缀也会写回。
    asn_stats = resolve_regions(entries + entries_v6,
                                out_dir / ASN_TABLE_NAME, args.timeout)
    entries.sort(key=sort_key)
    entries_v6.sort(key=sort_key_v6)
    print("[ASN] 表 %d 条，查询 %d 个 /24 或 /48，新增 %d 条，补地区 %d 条，仍未知 %d 条"
          % (asn_stats["table"], asn_stats["queries"], asn_stats["learned"],
             asn_stats["filled"], asn_stats["unknown"]))
    stats["asn"] = asn_stats
    # ip_libs.txt 现在是「全部候选」：IPv4 + IPv6 并存（v6 用方括号）。
    write_list_mixed(out_dir / "ip_libs.txt", entries, entries_v6)
    stats["v4_total"] = len(entries)
    stats["total"] = len(entries) + len(entries_v6)

    cf_entries = [entry for entry in entries if in_cloudflare(entry)]
    write_list(out_dir / "ip_libs_cf.txt", cf_entries)
    stats["cloudflare_total"] = len(cf_entries)

    by_port, by_region = {}, {}
    for _, port, region in cf_entries:
        by_port[str(port)] = by_port.get(str(port), 0) + 1
        key = region or "XX"
        by_region[key] = by_region.get(key, 0) + 1
    stats["by_port"] = dict(sorted(by_port.items(), key=lambda kv: -kv[1]))
    stats["by_region"] = dict(sorted(by_region.items(), key=lambda kv: -kv[1]))

    v6_cf_entries = [entry for entry in entries_v6 if in_cloudflare_v6(entry)]
    if v6_cf_entries:
        write_list_v6(out_dir / "ip_libs_v6.txt", v6_cf_entries)
        stats["v6_total"] = len(v6_cf_entries)
    else:
        # v6 源少且偶发失败；本轮全空时保留上一份，别把好列表清掉。
        print("[!] 本轮没有拿到 v6 候选，保留上一份 ip_libs_v6.txt")
        stats["v6_total"] = 0

    v6_by_port, v6_by_region = {}, {}
    for _, port, region in v6_cf_entries:
        v6_by_port[str(port)] = v6_by_port.get(str(port), 0) + 1
        key = region or "XX"
        v6_by_region[key] = v6_by_region.get(key, 0) + 1
    stats["v6_by_port"] = dict(sorted(v6_by_port.items(), key=lambda kv: -kv[1]))
    stats["v6_by_region"] = dict(sorted(v6_by_region.items(), key=lambda kv: -kv[1]))

    (out_dir / "ip_libs_stats.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("合并完成: ip_libs.txt %d 条（IPv4 %d + IPv6 %d），CF IPv4 %d 条，CF IPv6 %d 条"
          % (stats["total"], stats["v4_total"], len(entries_v6),
             stats["cloudflare_total"], stats["v6_total"]))
    if not entries and not entries_v6:
        print("没有拿到任何候选 IP", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
