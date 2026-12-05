#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用一条 CDN 节点（vmess/xhttp）对聚合 IP 列表做延迟预筛。

只测延迟、不下载：把候选 IP 作为 xray 出站地址，SNI/path 保持节点配置不变，
通过本地 SOCKS 请求一个 204 探测地址。通过的条目保留，失败的从
`ip_libs_cf.txt` 和 `ip_libs.txt` 里删掉。

节点链接从环境变量 ``RK_NODE_LINK`` 或 ``--link`` 传入，不写进仓库。
"""

import argparse
import base64
import ipaddress
import json
import os
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PROBE_URL = "https://www.google.com/generate_204"
ACCEPT_CODES = {"200", "204"}
PORT_BASE = 20000
# 通过率低于这个值视为预筛本身出错（runner 网络问题），不动列表。
MIN_PASS_RATE = 0.10


def parse_vmess(link):
    text = str(link or "").strip()
    if text.startswith("vmess://"):
        text = text[len("vmess://"):]
    text += "=" * (-len(text) % 4)
    data = json.loads(base64.b64decode(text).decode("utf-8", "replace"))
    if not data.get("add") or not data.get("id"):
        raise ValueError("vmess 链接缺少 add/id")
    return data


def _alpn(value):
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    return [item.strip() for item in str(value or "").split(",") if item.strip()]


def build_config(node, server, server_port, socks_port):
    """xray 配置：本地 SOCKS + 指向 *server*:*server_port* 的 vmess/xhttp 出站。"""
    network = str(node.get("net") or "tcp").lower()
    security = "tls" if str(node.get("tls") or "").lower() == "tls" else "none"
    stream = {"network": network, "security": security}
    if security == "tls":
        tls = {}
        sni = str(node.get("sni") or "").strip()
        if sni:
            tls["serverName"] = sni
        alpn = _alpn(node.get("alpn"))
        if alpn:
            tls["alpn"] = alpn
        stream["tlsSettings"] = tls
    if network == "xhttp":
        xhttp = {"path": str(node.get("path") or "/")}
        if node.get("mode"):
            xhttp["mode"] = str(node["mode"])
        if node.get("host"):
            xhttp["host"] = str(node["host"])
        stream["xhttpSettings"] = xhttp
    elif network == "ws":
        stream["wsSettings"] = {"path": str(node.get("path") or "/")}
    outbound = {
        "tag": "proxy",
        "protocol": "vmess",
        "settings": {"vnext": [{
            "address": server,
            "port": int(server_port or 443),
            "users": [{
                "id": str(node["id"]),
                "alterId": int(node.get("aid") or 0),
                "security": str(node.get("scy") or "auto"),
            }],
        }]},
        "streamSettings": stream,
    }
    return {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["1.1.1.1", "8.8.8.8"]},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": [outbound],
    }


def wait_port(port, process, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def probe_once(port, timeout, curl="curl"):
    proc = subprocess.run(
        [curl, "-x", "socks5h://127.0.0.1:%d" % port, "-sk",
         "-o", os.devnull, "--connect-timeout", "3",
         "--max-time", str(timeout),
         "-w", "%{http_code} %{time_starttransfer}", PROBE_URL],
        capture_output=True, text=True, timeout=timeout + 3)
    parts = proc.stdout.split()
    if len(parts) < 2:
        return None
    code, ttfb = parts[0], parts[1]
    if code not in ACCEPT_CODES:
        return None
    try:
        return float(ttfb)
    except ValueError:
        return None


def screen_one(entry, node, xray, socks_port, probes, timeout, curl="curl"):
    """Return (passed, latency_ms, detail)."""
    ip, server_port = entry
    config = build_config(node, ip, server_port, socks_port)
    config_path = None
    process = None
    latencies = []
    try:
        fd, config_path = tempfile.mkstemp(prefix="xray-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        process = subprocess.Popen(
            [xray, "run", "-c", config_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not wait_port(socks_port, process, 3.0):
            return False, 0.0, "xray-start-failed"
        for _ in range(probes):
            value = probe_once(socks_port, timeout, curl)
            if value is not None:
                latencies.append(value)
        if not latencies:
            return False, 0.0, "no-response"
        latencies.sort()
        median = latencies[len(latencies) // 2]
        return True, median * 1000.0, "%d/%d" % (len(latencies), probes)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, 0.0, str(exc)[:80]
    finally:
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
        if config_path:
            try:
                Path(config_path).unlink()
            except OSError:
                pass


def parse_entries(path, ports=(443,)):
    rows = []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return rows
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#") or ":" not in text:
            continue
        head = text.split("#", 1)[0]
        ip, _, port = head.partition(":")
        if not port.isdigit():
            continue
        if ports and int(port) not in ports:
            continue
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        rows.append((ip, int(port)))
    return rows


def write_filtered(path, keep, universe):
    """保留 *keep*；不在预筛范围（universe）里的行（如非 CF 反代）原样保留。"""
    source = Path(path)
    try:
        lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    out = []
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            out.append(line)
            continue
        head = text.split("#", 1)[0]
        ip, _, port = head.partition(":")
        if not port.isdigit():
            out.append(line)
            continue
        key = (ip, int(port))
        if key in keep or key not in universe:
            out.append(line)
        # else: 预筛失败的条目，丢掉
    source.write_text("\n".join(out) + ("\n" if out else ""), encoding="utf-8")
    return len(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", default=".")
    parser.add_argument("--link", default=os.environ.get("RK_NODE_LINK", ""))
    parser.add_argument("--xray", default="./bin/xray")
    parser.add_argument("--curl", default=os.environ.get("CURL", "curl"))
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--probes", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=6)
    parser.add_argument("--budget", type=int, default=900,
                        help="整体时间预算（秒），超时后剩余条目视为跳过并保留")
    args = parser.parse_args()

    if not args.link:
        print("[prefilter] 未提供节点链接（RK_NODE_LINK），跳过")
        return 0
    if not Path(args.xray).exists():
        print("[prefilter] 找不到 xray: %s，跳过" % args.xray)
        return 0
    # Windows 的 CreateProcess 不接受正斜杠相对路径；统一转绝对路径。
    xray = str(Path(args.xray).resolve())
    curl = args.curl
    if os.sep in curl or (os.altsep and os.altsep in curl):
        curl = str(Path(curl).resolve())

    node = parse_vmess(args.link)
    out_dir = Path(args.output_dir)
    cf_path = out_dir / "ip_libs_cf.txt"
    lib_path = out_dir / "ip_libs.txt"

    entries = []
    seen = set()
    for entry in parse_entries(cf_path, ports={443}):
        if entry not in seen:
            seen.add(entry)
            entries.append(entry)
    if not entries:
        print("[prefilter] ip_libs_cf.txt 没有 :443 条目，跳过")
        return 0

    print("[prefilter] %d 个候选，%d 线程，每 IP %d 次探测" % (
        len(entries), args.workers, args.probes))
    ports = queue.Queue()
    for index in range(args.workers):
        ports.put(PORT_BASE + index)
    started = time.time()
    lock = threading.Lock()
    results = {}

    def task(entry):
        if time.time() - started > args.budget:
            return entry, None
        port = ports.get()
        try:
            passed, latency, detail = screen_one(
                entry, node, xray, port, args.probes, args.timeout, curl)
            with lock:
                results[entry] = (passed, latency, detail)
            return entry, passed
        finally:
            ports.put(port)

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        list(pool.map(task, entries))

    passed = {entry for entry, info in results.items() if info[0]}
    skipped = len(entries) - len(results)
    rate = len(passed) / float(len(results)) if results else 0.0
    print("[prefilter] 测了 %d，通过 %d（%.1f%%），跳过 %d，用时 %.0fs" % (
        len(results), len(passed), rate * 100, skipped, time.time() - started))
    if results and rate < MIN_PASS_RATE:
        print("[prefilter] 通过率低于 %.0f%%，判定预筛自身异常，保留原列表" % (
            MIN_PASS_RATE * 100))
        return 0

    # 跳过（超时）的条目保留：只删除明确测试失败的。
    keep = set(passed)
    for entry, info in results.items():
        if info[0]:
            keep.add(entry)
    # 未测到的条目：保留（不加入 keep，但写回时也不能删）。用 keep_all 兜底：
    keep_all = keep | {entry for entry in entries if entry not in results}

    kept_cf = write_filtered(cf_path, keep_all, set(entries))
    kept_all = write_filtered(lib_path, keep_all, set(entries))
    print("[prefilter] 写回: ip_libs_cf.txt %d 行, ip_libs.txt %d 行" % (
        kept_cf, kept_all))

    stats_path = out_dir / "ip_libs_stats.json"
    try:
        stats = json.loads(stats_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        stats = {}
    stats["prefilter"] = {
        "candidates": len(entries),
        "tested": len(results),
        "passed": len(passed),
        "skipped": skipped,
        "pass_rate": round(rate, 4),
        "workers": args.workers,
        "probes": args.probes,
        "elapsed": round(time.time() - started, 1),
    }
    stats_path.write_text(json.dumps(stats, ensure_ascii=False, indent=2) + "\n",
                          encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
