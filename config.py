"""Aggregate V2RAY configs (vless/vmess/ss/trojan/hy2/tuic) from public Telegram channels.

Runs on GitHub Actions every 12 hours and rewrites config.txt, which is used
as the subscription URL. If no channel is reachable, config.txt is left
untouched so subscribers never get an empty list.
"""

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
        for match in URI_PATTERN.findall(element.get_text()):
            # Drop the fragment (original node name); a fresh label is appended below.
            uris.append(match.split("#", 1)[0].strip())
    return remove_duplicates(uris)


def main():
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)"
    })

    soups = []
    failed_channels = []
    for url in webpage_addresses:
        result = fetch_channel(session, url)
        if result is None:
            failed_channels.append(url)
        else:
            soups.append(result)

    if failed_channels:
        print(f"[warn] {len(failed_channels)} channel(s) unreachable: {', '.join(failed_channels)}")

    uris = []
    for soup in soups:
        uris.extend(extract_uris(soup))
    uris = remove_duplicates(uris)

    if not uris:
        print("[error] no configs collected; config.txt left untouched")
        sys.exit(1)

    # Header clock: local date + 4h offset (approx. Tehran time), same format as before.
    current_date_time = datetime.now()
    updated_hour = (current_date_time + timedelta(hours=4)).strftime("%H")
    final_string = f"{current_date_time.strftime('%b')}-{current_date_time.strftime('%d')}-{updated_hour}"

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
