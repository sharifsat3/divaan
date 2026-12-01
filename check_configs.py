"""Build config_checked.txt: handshake-verified working configs only.

Reads config.txt and, when an Xray core is available (XRAY_BIN env var),
runs a full handshake test per config: spawn a single-config Xray process
with a loopback SOCKS inbound, request gstatic's generate_204 through it
(latency), then pull a small Cloudflare test file (throughput). Configs
that complete the handshake AND move data are written to config_checked.txt,
sorted by measured speed (fastest first). Without XRAY_BIN the script falls
back to a plain TCP-connect filter.

Security: fetched/relayed content is never executed; test traffic is
anonymous (204 endpoint + public CDN download).

Usage: python check_configs.py [workers]
"""

import base64
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from pathlib import Path

import requests

INPUT = Path("config.txt")
OUTPUT = Path("config_checked.txt")
MAX_CHECKED = 100  # user preference: checked sub list stays lean (fastest 100)
WORKERS = int(sys.argv[1]) if len(sys.argv) > 1 else 20
PORT_BASE = 20000
LATENCY_URL = "http://www.gstatic.com/generate_204"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=2000000"
SPEED_WINDOW_S = 3.0
READY_TIMEOUT_S = 10.0  # how long to wait for the core's SOCKS port to open
LATENCY_TIMEOUT_S = 8
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
UNSUPPORTED_SCHEMES = ("hy2", "hysteria2", "hysteria", "tuic", "ssr")

HOSTPORT_RE = re.compile(r"@(\[[0-9A-Fa-f:.]+\]|[\w.\-]+):(\d+)")


# ------------------------------------------------------------------ parsing

def q(params, key, default=""):
    return params.get(key, [default])[0]


def stream_settings(params, default_security="tls"):
    net = str(q(params, "type", "tcp")).lower()
    security = str(q(params, "security")).lower() or default_security
    st = {"network": net, "security": security}
    sni = q(params, "sni") or q(params, "host") or q(params, "peer")
    fp = q(params, "fp")
    alpn = [a for a in q(params, "alpn").split(",") if a]
    if security == "tls":
        tls = {"allowInsecure": q(params, "allowInsecure") in ("1", "true")
               or q(params, "insecure") in ("1", "true")}
        if sni:
            tls["serverName"] = sni
        if fp:
            tls["fingerprint"] = fp
        if alpn:
            tls["alpn"] = alpn
        st["tlsSettings"] = tls
    elif security == "reality":
        st["realitySettings"] = {
            "show": False, "publicKey": q(params, "pbk"),
            "shortId": q(params, "sid"), "spiderX": q(params, "spx", "/"),
            "serverName": sni or "", "fingerprint": fp or "chrome",
        }
    if net == "ws":
        st["wsSettings"] = {"path": q(params, "path", "/") or "/",
                            "headers": {"Host": q(params, "host")} if q(params, "host") else {}}
    elif net == "httpupgrade":
        st["httpupgradeSettings"] = {"path": q(params, "path", "/") or "/",
                                     "host": q(params, "host")}
    elif net == "grpc":
        st["grpcSettings"] = {"serviceName": q(params, "serviceName") or q(params, "path")}
    elif net == "tcp" and q(params, "headerType") == "http":
        st["tcpSettings"] = {"header": {"type": "http", "request": {
            "headers": {"Host": [q(params, "host")] if q(params, "host") else []}}}}
    return st


def parse_outbound(uri):
    """Return (name, outbound dict) or the string 'unsupported', or raise."""
    scheme = uri.split("://", 1)[0].lower()
    if scheme in UNSUPPORTED_SCHEMES:
        return "unsupported"
    body = uri[len(scheme) + 3:]
    frag = body.split("#", 1)[0]
    main, _, query_s = frag.partition("?")
    params = urllib.parse.parse_qs(query_s, keep_blank_values=True)

    if scheme in ("vless", "trojan"):
        userinfo, _, hostport = main.rpartition("@")
        hostport = hostport.split("/", 1)[0]
        host, port = hostport.rsplit(":", 1)
        if scheme == "vless":
            out = {"protocol": "vless", "settings": {"vnext": [{
                "address": host, "port": int(port),
                "users": [{"id": urllib.parse.unquote(userinfo),
                           "encryption": q(params, "encryption", "none"),
                           "flow": q(params, "flow")}]}]}}
        else:
            out = {"protocol": "trojan", "settings": {"servers": [{
                "address": host, "port": int(port),
                "password": urllib.parse.unquote(userinfo)}]}}
        return f"{host}:{port}", {"streamSettings": stream_settings(params), **out}

    if scheme == "vmess":
        padded = main.strip() + "=" * (-len(main.strip()) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8", "ignore"))
        get = lambda key, default="": (data.get(key) or default)  # JSON nulls
        host, port = str(get("add")), int(get("port", 0) or 0)
        params = {
            "type": [str(get("net", "tcp")).lower()],
            "security": [str(get("tls")).lower()],
            "sni": [str(get("sni"))], "host": [str(get("host"))],
            "path": [str(get("path"))], "fp": [str(get("fp"))],
            "alpn": [str(get("alpn"))], "flow": [str(get("flow"))],
        }
        out = {"protocol": "vmess", "settings": {"vnext": [{
            "address": host, "port": port,
            "users": [{"id": str(get("id")), "alterId": int(get("aid") or 0),
                       "security": get("scy") or "auto"}]}]}}
        st = stream_settings(params, default_security="none" if not get("tls") else "tls")
        return f"{host}:{port}", {"streamSettings": st, **out}

    if scheme == "ss":
        if "@" in main:
            userinfo, _, hostport = main.rpartition("@")
            hostport = hostport.split("/", 1)[0]
            host, port = hostport.rsplit(":", 1)
            if ":" not in userinfo:
                userinfo = base64.urlsafe_b64decode(
                    userinfo + "=" * (-len(userinfo) % 4)).decode("utf-8", "ignore")
            method, _, password = userinfo.partition(":")
        else:
            decoded = base64.urlsafe_b64decode(
                main + "=" * (-len(main) % 4)).decode("utf-8", "ignore")
            userinfo, _, hostport = decoded.rpartition("@")
            method, _, password = userinfo.partition(":")
            host, port = hostport.rsplit(":", 1)
        out = {"protocol": "shadowsocks", "settings": {"servers": [{
            "address": host, "port": int(port), "method": method,
            "password": urllib.parse.unquote(password)}]}}
        return f"{host}:{port}", out

    return "unsupported"


# ------------------------------------------------------------------- tests

def tcp_ping_latency(host, port):
    """TCP connect time in ms, or None if unreachable."""
    try:
        t0 = time.perf_counter()
        with socket.create_connection((host, port), timeout=3.5):
            return round((time.perf_counter() - t0) * 1000)
    except OSError:
        return None


def wait_ready(proc, port_in):
    """Wait until the spawned core accepts connections on its SOCKS port.

    A fixed sleep is not enough: on loaded CI runners the core can take
    seconds to bind, and probing too early turns every config into a false
    'dead'. Returns False if the core died or never became ready.
    """
    end = time.time() + READY_TIMEOUT_S
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port_in), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.25)
    return False


def handshake_test(idx, line, xray):
    """Return (line, status, speed_mbps) for one config line."""
    uri = line.rsplit("#", 1)[0] if "#" in line else line
    try:
        parsed = parse_outbound(uri)
    except Exception:
        parsed = None
    if parsed == "unsupported":
        return line, "unsupported", 0.0
    if parsed is None:
        return line, "parse-error", 0.0
    name, out = parsed
    try:
        host, port = name.rsplit(":", 1)
        port = int(port)
    except ValueError:
        return line, "parse-error", 0.0

    port_in = PORT_BASE + idx * 2
    cfg = {"log": {"loglevel": "none"},
           "inbounds": [{"listen": "127.0.0.1", "port": port_in,
                         "protocol": "socks", "settings": {"udp": False}}],
           "outbounds": [out]}
    cfg_path = Path(f"_check_{idx}.json")
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    proxies = {"http": f"socks5h://127.0.0.1:{port_in}",
               "https": f"socks5h://127.0.0.1:{port_in}"}
    try:
        proc = subprocess.Popen([xray, "run", "-c", str(cfg_path)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=CREATE_NO_WINDOW)
    except OSError:
        return line, "xray-missing", 0.0
    try:
        if not wait_ready(proc, port_in):
            return line, ("boot-failed" if proc.poll() is not None else "dead"), 0.0
        try:
            requests.get(LATENCY_URL, proxies=proxies, timeout=LATENCY_TIMEOUT_S)
        except Exception:
            return line, "dead", 0.0
        bytes_read, t0 = 0, time.perf_counter()
        try:
            with requests.get(SPEED_URL, proxies=proxies, timeout=(5, 10), stream=True) as r:
                for chunk in r.iter_content(65536):
                    bytes_read += len(chunk)
                    if bytes_read >= 2_000_000 or time.perf_counter() - t0 > SPEED_WINDOW_S:
                        break
        except Exception:
            return line, "no-throughput", 0.0
        dt = time.perf_counter() - t0
        if bytes_read > 0 and dt > 0.2:
            return line, "ok", round(bytes_read * 8 / dt / 1e6, 2)
        return line, "no-throughput", 0.0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except Exception:
            proc.kill()
        cfg_path.unlink(missing_ok=True)


def host_port(uri):
    """Extract (host, port) from a config URI (vmess aware), or None."""
    scheme, _, body = uri.partition("://")
    body = body.split("#", 1)[0]
    if scheme == "vmess":
        try:
            data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
            return str(data.get("add") or "").strip("[]"), int(data.get("port") or 0)
        except Exception:
            return None
    m = HOSTPORT_RE.search(body.split("?", 1)[0].rstrip("/"))
    if m:
        return m.group(1).strip("[]"), int(m.group(2))
    if scheme == "ss":  # legacy: whole body is base64
        try:
            decoded = base64.urlsafe_b64decode(
                body + "=" * (-len(body) % 4)).decode("utf-8", "ignore")
            m = HOSTPORT_RE.search(decoded)
            if m:
                return m.group(1).strip("[]"), int(m.group(2))
        except Exception:
            pass
    return None


def relabel(line, rank, metric=None):
    """Rewrite a config line's label: rank in sorted order + measured metric."""
    uri = line.rsplit("#", 1)[0]
    stamp = (datetime.now() + timedelta(hours=4)).strftime("%b-%d-%H")
    metric_tag = f" ({metric})" if metric else ""
    return f"{uri}#\u2705 {stamp}:00-{rank}{metric_tag}"


def security_rank(uri):
    """Transport security class: 0=reality, 1=TLS, 2=protocol crypto, 3=plaintext."""
    scheme = uri.split("://", 1)[0].lower()
    if scheme == "vmess":
        try:
            body = uri.split("://", 1)[1].split("#", 1)[0]
            data = json.loads(base64.urlsafe_b64decode(
                body + "=" * (-len(body) % 4)))
            return 1 if str(data.get("tls") or "").lower() == "tls" else 2
        except Exception:
            return 2
    if scheme in ("trojan", "hy2", "hysteria2", "hysteria", "tuic"):
        return 1  # TLS by protocol design
    if scheme in ("ss", "ssr"):
        return 2  # protocol-level AEAD, no TLS
    query = uri.partition("?")[2].split("#", 1)[0]
    sec = (urllib.parse.parse_qs(query, keep_blank_values=True)
           .get("security", [""])[0] or "").lower()
    if sec == "reality":
        return 0
    if sec == "tls":
        return 1
    return 3  # vless without TLS: everything on the wire readable


SECURITY_TAG = {0: "reality", 1: "tls", 2: "proto", 3: "plain"}


def security_tag(line):
    uri = line.rsplit("#", 1)[0] if "#" in line else line
    return SECURITY_TAG[security_rank(uri)]


def tcp_pass(lines):
    targets = []
    dropped_plain = 0
    for line in lines:
        uri = line.rsplit("#", 1)[0] if "#" in line else line
        if security_rank(uri) == 3:  # never serve plaintext-transport configs
            dropped_plain += 1
            continue
        targets.append((line, host_port(uri)))
    with ThreadPoolExecutor(max_workers=max(WORKERS, 64)) as pool:
        latencies = list(pool.map(
            lambda t: tcp_ping_latency(*t[1]) if t[1] else None, targets))
    alive = [(line, ms) for (line, _), ms in zip(targets, latencies) if ms is not None]
    alive.sort(key=lambda x: (security_rank(x[0]), x[1]))
    kept = alive[:MAX_CHECKED]
    kept = [relabel(line, i + 1, f"{ms}ms, {security_tag(line)}")
            for i, (line, ms) in enumerate(kept)]
    print(f"[ok] tcp filter: kept {len(kept)}/{len(lines)} "
          f"(security-ranked, latency-sorted; dropped {dropped_plain} plaintext-transport)")
    return kept


def handshake_pass(lines, xray):
    kept_rows, done = [], 0
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = [pool.submit(handshake_test, i, line, xray)
                   for i, line in enumerate(lines)]
        for fut in as_completed(futures):
            kept_rows.append(fut.result())
            done += 1
            if done % 100 == 0 or done == len(lines):
                print(f"  {done}/{len(lines)} checked "
                      f"({done / (time.perf_counter() - t0):.1f}/s)")
    ok_rows = [r for r in kept_rows if r[1] == "ok"]
    ok_rows = [r for r in ok_rows if security_rank(r[0]) != 3]
    ok_rows.sort(key=lambda r: (security_rank(r[0]), -r[2]))
    ok_rows = ok_rows[:MAX_CHECKED]  # lean sub list: the fastest 100
    statuses = {}
    for _, status, _ in kept_rows:
        statuses[status] = statuses.get(status, 0) + 1
    print(f"[ok] handshake: kept {len(ok_rows)}/{len(lines)} "
          f"({', '.join(f'{k}:{v}' for k, v in sorted(statuses.items()))})")
    return [relabel(r[0], i + 1, f"{r[2]:.1f}Mbps, {security_tag(r[0])}")
            for i, r in enumerate(ok_rows)]


def main():
    if not INPUT.exists():
        sys.exit("config.txt not found - run config.py first")
    lines = [ln for ln in INPUT.read_text(encoding="utf-8").splitlines() if ln]

    xray = os.environ.get("XRAY_BIN", "")
    if xray and not Path(xray).exists() and not shutil.which(xray):
        xray = ""
    print(f"[info] mode: {'handshake' if xray else 'tcp-fallback'} ({xray or 'no XRAY_BIN'})")

    kept = handshake_pass(lines, xray) if xray else tcp_pass(lines)
    if not kept:
        print("[warn] handshake kept 0; falling back to TCP-alive list")
        kept = tcp_pass(lines)
    if not kept:
        print("[error] no config survived any check; config_checked.txt left untouched")
        sys.exit(1)

    OUTPUT.write_text("\n".join(kept) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
