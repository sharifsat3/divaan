"""Aggregate V2RAY configs from public Telegram channels and GitHub aggregators.

Runs on GitHub Actions every 12 hours and rewrites config.txt, which is used
as the subscription URL. If nothing at all is reachable, config.txt is left
untouched so subscribers never get an empty list.

Security model: fetched content is treated as inert text. Downloads are
HTTPS-only, pinned to specific files, size-capped, and URIs are extracted by
regex - nothing is ever executed and no URL found inside the configs is
fetched. Base64 blobs are decoded only after strict-alphabet validation.
"""

import base64
import re
import sys
from datetime import datetime, timedelta

import requests
from bs4 import BeautifulSoup

# Provider channels, curated 2026-11-28 (audit: results/2026-11-28-channel-audit).
# Kept: posting within 30 days AND yielding >=1 config on the front page.
# Dropped: dead/private pages, channels stale 38-1014 days, and screenshot-only
# posters (no text configs to scrape). Added: verified fresh high-yield sources.
webpage_addresses = [
    "https://t.me/s/Outline_Vpn",
    "https://t.me/s/outlineOpenKey",
    "https://t.me/s/PrivateVPNs",
    "https://t.me/s/proxy_mtm",
    "https://t.me/s/FOX_VPN66",
    "https://t.me/s/Awlix_ir",
    "https://t.me/s/flyv2ray",
    "https://t.me/s/mehrosaboran",
    "https://t.me/s/Hope_Net",
    "https://t.me/s/oneclickvpnkeys",
    "https://t.me/s/Shh_Proxy",
    "https://t.me/s/v2raycollector",
    "https://t.me/s/v2rayNG_Matsuri",
    "https://t.me/s/DirectVPN",
    "https://t.me/s/v2rayngvpn",
    "https://t.me/s/VlessConfig",
    "https://t.me/s/nofiltering2",
    "https://t.me/s/V2ray313",
    # --- added by channel audit 2026-11-28 ---
    "https://t.me/s/Farah_VPN",
    "https://t.me/s/vpnfail_v2ray",
    "https://t.me/s/v2ray_free_conf",
    "https://t.me/s/vaddress"
]

# A config URI runs from its scheme to the next whitespace/HTML boundary.
# Extracting per-URI with a regex avoids the corruption caused by splitting
# multi-protocol code blocks on "vmess://" / "vless://" (which used to emit
# orphan fragments like "uuid@host:port" into config.txt).
URI_PATTERN = re.compile(
    r"(?:vless|vmess|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic)://[^\s<>\"']+",
    re.IGNORECASE,
)

REQUEST_TIMEOUT = 15  # seconds, per HTTP request
ATTEMPTS_PER_CHANNEL = 2

# Merged config files from public GitHub aggregators (audited 2026-11-28).
# Quality-subsets only: health-verified/ranked lists and curated extracts,
# not the multi-MB full dumps (see results/2026-11-28-channel-audit).
RAW_SOURCES = [
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/vless.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/vmess.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/trojan.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/ss.txt",
    "https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/main/sub.txt",
    "https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/Tested.txt",
    "https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/all_servers.txt",
]
MAX_SOURCE_BYTES = 25 * 1024 * 1024

# Subscription cap: thousands of configs mostly don't work, so config.txt is
# capped and every source class keeps a share (user preference: 500-600).
MAX_CONFIGS = 600

# Round-robin selection weights. Default weight per tier (0 verified/ranked
# raws, 1 telegram, 2 curated, 3 category dumps), overridden per source for
# sources that produced working configs in the 2026-11-28 handshake check
# (results/2026-11-28-health-check).
TIER_WEIGHTS = {0: 2, 1: 1, 2: 1, 3: 1}
SOURCE_WEIGHTS = {
    "https://t.me/s/outlineOpenKey": 6,
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/vless.txt": 6,
}

# Base64 subscription blobs inside raw files (strict alphabet, long enough
# that false positives on ordinary words are essentially impossible).
B64_BLOB_PATTERN = re.compile(r"[A-Za-z0-9+/\-_]{150,}")


def fetch_channel(session, url):
    """Return the parsed soup of a t.me/s/ page, or None on failure."""
    for attempt in range(1, ATTEMPTS_PER_CHANNEL + 1):
        try:
            response = session.get(url, timeout=REQUEST_TIMEOUT)
            if response.ok:
                return BeautifulSoup(response.text, "html.parser")
            message = f"HTTP {response.status_code}"
        except requests.RequestException as exc:
            message = str(exc)
        print(f"[warn] {url} attempt {attempt}/{ATTEMPTS_PER_CHANNEL} failed: {message}")
    return None


def fetch_raw_source(session, url):
    """Download a raw config file (streamed, size-capped). Return text or None."""
    try:
        with session.get(url, timeout=45, stream=True) as response:
            if not response.ok:
                print(f"[warn] {url} failed: HTTP {response.status_code}")
                return None
            chunks, total = [], 0
            for chunk in response.iter_content(65536):
                total += len(chunk)
                if total > MAX_SOURCE_BYTES:
                    print(f"[warn] {url} exceeds cap, truncated at {MAX_SOURCE_BYTES} bytes")
                    break
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", "ignore")
    except requests.RequestException as exc:
        print(f"[warn] {url} failed: {exc}")
        return None


def extract_uris_from_text(text):
    """Extract config URIs from raw text, incl. base64 subscription blobs."""
    uris = [match.split("#", 1)[0].strip() for match in URI_PATTERN.findall(text)]
    for blob in set(B64_BLOB_PATTERN.findall(text)):
        padded = blob + "=" * (-len(blob) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded, validate=True).decode("utf-8", "ignore")
            except Exception:
                continue
            if "://" in decoded:
                uris.extend(match.split("#", 1)[0] for match in URI_PATTERN.findall(decoded))
                break
    return uris


def source_tier(url):
    """Selection tier: 0 health-verified/ranked, 1 telegram, 2 curated, 3 dumps."""
    if "verified" in url or "top100" in url or "/fast/" in url or "Tested" in url:
        return 0
    if "super-sub" in url or "CFGDumper" in url:
        return 2
    return 3


def round_robin(groups, cap):
    """Interleave weighted source groups under the cap.

    `groups` is a list of (weight, uri_list) tuples; each cycle takes up to
    `weight` entries from every group in turn, preserving in-group order.
    Exhausted groups stop contributing.
    """
    pos = [0] * len(groups)
    out = []
    while len(out) < cap:
        progressed = False
        for gi, (weight, group) in enumerate(groups):
            for _ in range(weight):
                if pos[gi] < len(group) and len(out) < cap:
                    out.append(group[pos[gi]])
                    pos[gi] += 1
                    progressed = True
        if not progressed:
            break
    return out


def remove_duplicates(input_list):
    """Dedupe while preserving order (dict keys are ordered)."""
    return list(dict.fromkeys(input_list))


def extract_uris(soup):
    """Extract config URIs from every code block and message-text div.

    Elements are parsed individually and results unioned: whole-page text
    concatenation merges/splits URIs across markup boundaries (measured ~50
    lost configs on one channel) and drops plain-text configs entirely.
    """
    uris = []
    for element in soup.select("code, pre, .tgme_widget_message_text"):
        uris.extend(extract_uris_from_text(element.get_text()))
    return remove_duplicates(uris)


def main():
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)"
    })

    fetched_channels = {}
    failed_channels = []
    for url in webpage_addresses:
        soup = fetch_channel(session, url)
        if soup is None:
            failed_channels.append(url)
        else:
            fetched_channels[url] = soup

    if failed_channels:
        print(f"[warn] {len(failed_channels)} channel(s) unreachable: {', '.join(failed_channels)}")

    # Per-source groups in tier claim order (0 verified/ranked raws,
    # 1 telegram, 2 curated, 3 category dumps). Global dedupe: the earlier
    # group claims each URI.
    source_groups = []  # (weight, uris)
    raw_failures = 0
    for tier in (0, 1, 2, 3):
        if tier == 1:
            items = [(u, fetched_channels[u]) for u in webpage_addresses
                     if u in fetched_channels]
        else:
            items = [(u, None) for u in RAW_SOURCES if source_tier(u) == tier]
        for url, soup in items:
            if soup is not None:
                uris = extract_uris(soup)
            else:
                text = fetch_raw_source(session, url)
                if text is None:
                    raw_failures += 1
                    continue
                uris = extract_uris_from_text(text)
            if uris:
                weight = SOURCE_WEIGHTS.get(url, TIER_WEIGHTS.get(tier, 1))
                source_groups.append((weight, uris))
    if raw_failures:
        print(f"[warn] {raw_failures}/{len(RAW_SOURCES)} raw source(s) failed")

    seen = set()
    groups = []
    for weight, group_uris in source_groups:
        fresh = []
        for uri in group_uris:
            if uri not in seen:
                seen.add(uri)
                fresh.append(uri)
        if fresh:
            groups.append((weight, fresh))
    uris = round_robin(groups, MAX_CONFIGS)

    if not uris:
        print("[error] no configs collected; config.txt left untouched")
        sys.exit(1)

    # Header clock: UTC + 4h (approx. Tehran time), one consistent timestamp
    # so the date and hour can never disagree across the midnight boundary.
    local_now = datetime.now() + timedelta(hours=4)
    final_string = f"{local_now.strftime('%b')}-{local_now.strftime('%d')}-{local_now.strftime('%H')}"

    with open("config.txt", "w", encoding="utf-8") as file:
        for i, uri in enumerate(uris):
            if i == 0:
                config_string = "#🌐 Updated on " + final_string + ":00 | @config_kharaki"
            else:
                config_string = "#✅ " + final_string + ":00-" + str(i)
            file.write(uri + config_string + "\n")

    print(f"[ok] wrote {len(uris)} configs to config.txt")


if __name__ == "__main__":
    main()
