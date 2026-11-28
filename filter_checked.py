"""Build config_checked.txt: TCP quick-ping filter over config.txt.

For every config in config.txt, TCP-connect to its host:port (parallel,
3.5s timeout). Configs whose server is unreachable are dropped; the rest are
written unchanged (labels included) to config_checked.txt, which is served
as the "divaan checked" subscription.

Note: reachability is measured from the CI runner's vantage and does not
verify the protocol handshake (uuid/password/reality). It reliably removes
the dead-host class of configs.
"""

import base64
import json
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

INPUT = Path("config.txt")
OUTPUT = Path("config_checked.txt")
TIMEOUT_S = 3.5
WORKERS = 64

HOSTPORT_RE = re.compile(r"@(\[[0-9A-Fa-f:.]+\]|[\w.\-]+):(\d+)")


def host_port(uri):
    """Extract (host, port) from a config URI, or None if unparseable."""
    scheme, _, body = uri.partition("://")
    body = body.split("#", 1)[0]
    if scheme == "vmess":
        try:
            data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
            return str(data["add"]).strip("[]"), int(data["port"])
        except Exception:
            return None
    main = body.split("?", 1)[0].rstrip("/")
    m = HOSTPORT_RE.search(main)
    if m:
        return m.group(1).strip("[]"), int(m.group(2))
    if scheme == "ss":  # legacy format: whole body is base64
        try:
            decoded = base64.urlsafe_b64decode(
                body + "=" * (-len(body) % 4)).decode("utf-8", "ignore")
            m = HOSTPORT_RE.search(decoded)
            if m:
                return m.group(1).strip("[]"), int(m.group(2))
        except Exception:
            pass
    return None


def ping(host, port):
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT_S):
            return True
    except OSError:
        return False


def main():
    if not INPUT.exists():
        sys.exit("config.txt not found - run config.py first")
    lines = INPUT.read_text(encoding="utf-8").splitlines()
    targets = []
    for line in lines:
        uri = line.rsplit("#", 1)[0] if "#" in line else line
        hp = host_port(uri)
        if hp:
            targets.append((line, hp))
        else:
            targets.append((line, None))  # unparseable: keep? no - drop

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        results = list(pool.map(lambda t: ping(*t[1]) if t[1] else False, targets))

    kept = [line for (line, _), alive in zip(targets, results) if alive]
    dropped = len(lines) - len(kept)
    OUTPUT.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    print(f"[ok] config_checked.txt: kept {len(kept)}/{len(lines)} "
          f"(dropped {dropped} unreachable/unparseable)")


if __name__ == "__main__":
    main()
