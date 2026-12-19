#!/usr/bin/env python3
"""Convert a Clash/mihomo YAML subscription (proxy list) into a sing-box JSON
profile suitable for the sing-box Apple client (SFI).

Usage: python convert_sub.py <clash.yml> <out-profile.json>
"""
import json
import re
import sys

import yaml

SUPPORTED = ("ss", "vmess", "vless", "trojan", "hysteria2", "http")

VALID_FINGERPRINTS = {
    "chrome", "firefox", "safari", "ios", "android",
    "edge", "360", "qq", "random", "randomized",
}


def clean_name(n):
    return re.sub(r"\s+", " ", str(n)).strip()


def build_tls(p):
    tls = {}
    if p.get("tls") is True:
        tls["enabled"] = True
    sni = p.get("servername") or p.get("sni")
    if sni:
        tls["server_name"] = str(sni)
    if p.get("skip-cert-verify"):
        tls["insecure"] = True
    alpn = p.get("alpn")
    if alpn:
        tls["alpn"] = alpn if isinstance(alpn, list) else [str(alpn)]
    fp = str(p.get("client-fingerprint") or "").lower()
    if fp in VALID_FINGERPRINTS:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    return tls


def build_transport(p):
    net = p.get("network", "tcp")
    if net == "ws":
        opts = p.get("ws-opts") or {}
        headers = opts.get("headers") or {}
        tr = {"type": "ws", "path": str(opts.get("path") or "/")}
        if headers:
            tr["headers"] = {str(k): str(v) for k, v in headers.items()}
        if opts.get("max-early-data"):
            tr["max_early_data"] = int(opts["max-early-data"])
            if opts.get("early-data-header-name"):
                tr["early_data_header_name"] = str(opts["early-data-header-name"])
        return tr
    if net == "grpc":
        opts = p.get("grpc-opts") or {}
        return {"type": "grpc", "service_name": str(opts.get("grpc-service-name") or "")}
    if net == "http":
        opts = p.get("h2-opts") or p.get("http-opts") or {}
        tr = {"type": "http"}
        path = opts.get("path")
        if path:
            tr["path"] = path if isinstance(path, str) else str(path[0])
        host = opts.get("host")
        if host:
            tr["host"] = host if isinstance(host, list) else [str(host)]
        return tr
    return None


def convert_proxy(p):
    t = str(p.get("type") or "").lower()
    if t not in SUPPORTED:
        return None
    server = str(p.get("server") or "").strip()
    if not server or server.startswith("127."):
        return None
    try:
        port = int(p.get("port") or 0)
    except (TypeError, ValueError):
        return None
    if port <= 0 or port > 65535:
        return None

    if t == "ss":
        if p.get("plugin"):
            return None
        return {
            "type": "shadowsocks",
            "server": server,
            "server_port": port,
            "method": str(p.get("cipher") or "aes-128-gcm"),
            "password": str(p.get("password") or ""),
        }

    if t == "vmess":
        if not p.get("uuid"):
            return None
        b = {
            "type": "vmess",
            "server": server,
            "server_port": port,
            "uuid": str(p["uuid"]),
            "security": str(p.get("cipher") or "auto"),
            "alter_id": int(p.get("alterId") or 0),
        }
        tls = build_tls(p)
        if tls:
            b["tls"] = tls
        tr = build_transport(p)
        if tr:
            b["transport"] = tr
        return b

    if t == "vless":
        if not p.get("uuid"):
            return None
        b = {
            "type": "vless",
            "server": server,
            "server_port": port,
            "uuid": str(p["uuid"]),
        }
        if p.get("flow"):
            b["flow"] = str(p["flow"])
        tls = build_tls(p)
        ro = p.get("reality-opts")
        if ro:
            tls.setdefault("enabled", True)
            tls["reality"] = {
                "enabled": True,
                "public_key": str(ro.get("public-key") or ""),
                "short_id": str(ro.get("short-id") or ""),
            }
        if tls:
            b["tls"] = tls
        tr = build_transport(p)
        if tr:
            b["transport"] = tr
        return b

    if t == "trojan":
        if not p.get("password"):
            return None
        tls = build_tls(p)
        tls.setdefault("enabled", True)
        b = {
            "type": "trojan",
            "server": server,
            "server_port": port,
            "password": str(p["password"]),
            "tls": tls,
        }
        tr = build_transport(p)
        if tr:
            b["transport"] = tr
        return b

    if t == "hysteria2":
        b = {
            "type": "hysteria2",
            "server": server,
            "server_port": port,
            "password": str(p.get("password") or ""),
        }
        obfs = p.get("obfs")
        if obfs and p.get("obfs-password"):
            b["obfs"] = {"type": str(obfs), "password": str(p["obfs-password"])}
        tls = {"enabled": True}
        sni = p.get("sni") or p.get("servername")
        if sni:
            tls["server_name"] = str(sni)
        if p.get("skip-cert-verify"):
            tls["insecure"] = True
        alpn = p.get("alpn")
        if alpn:
            tls["alpn"] = alpn if isinstance(alpn, list) else [str(alpn)]
        b["tls"] = tls
        return b

    if t == "http":
        b = {"type": "http", "server": server, "server_port": port}
        if p.get("username"):
            b["username"] = str(p["username"])
        if p.get("password"):
            b["password"] = str(p["password"])
        if p.get("tls") is True:
            t2 = {"enabled": True}
            if p.get("sni"):
                t2["server_name"] = str(p["sni"])
            if p.get("skip-cert-verify"):
                t2["insecure"] = True
            b["tls"] = t2
        return b

    return None


def main():
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    proxies = data.get("proxies") if isinstance(data, dict) else None
    if not proxies:
        raise SystemExit("no proxies found in source")

    nodes = []
    used = set()
    for p in proxies:
        if not isinstance(p, dict):
            continue
        ob = convert_proxy(p)
        if not ob:
            continue
        tag = clean_name(p.get("name") or f"{ob['type']}-{ob['server']}:{ob['server_port']}")
        base, i = tag, 2
        while tag in used:
            tag = f"{base} {i}"
            i += 1
        used.add(tag)
        ob = {"tag": tag, **ob}
        nodes.append(ob)

    if not nodes:
        raise SystemExit("no supported proxies converted")

    tags = [n["tag"] for n in nodes]
    config = {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"type": "https", "tag": "dns-remote", "server": "8.8.8.8", "detour": "proxy"}
            ],
            "final": "dns-remote",
        },
        "outbounds": [
            {"type": "selector", "tag": "proxy", "outbounds": ["auto"] + tags, "default": "auto"},
            {
                "type": "urltest",
                "tag": "auto",
                "outbounds": tags,
                "url": "https://www.gstatic.com/generate_204",
                "interval": "5m",
                "tolerance": 80,
            },
            *nodes,
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
            ],
            "final": "proxy",
            "auto_detect_interface": True,
        },
    }

    with open(dst, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=1)
    print(f"converted {len(nodes)} nodes -> {dst}")


if __name__ == "__main__":
    main()
