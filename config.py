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

webpage_addresses = [
    "https://t.me/s/filterkoshi",
    "https://t.me/s/MsV2ray",
    "https://t.me/s/msv2raynp",
    "https://t.me/s/Outline_Vpn",
    "https://t.me/s/outlineOpenKey",
    "https://t.me/s/ARv2ray",
    "https://t.me/s/v2rayng_org",
    "https://t.me/s/freeownvpn",
    "https://t.me/s/v2rayngvpn",
    "https://t.me/s/V_2rayngVpn",
    "https://t.me/s/VpnOrgSec",
    "https://t.me/s/v2ray_outlineir",
    "https://t.me/s/PrivateVPNs",
    "https://t.me/s/V2RAY_VMESS_free",
    "https://t.me/s/ShadowsocksM",
    "https://t.me/s/proxy_mtm",
    "https://t.me/s/ShadowSocks_s",
    "https://t.me/s/VmessProtocol",
    "https://t.me/s/FOX_VPN66",
    "https://t.me/s/Awlix_ir",
    "https://t.me/s/Configforvpn01",
    "https://t.me/s/vpn_ocean",
    "https://t.me/s/v2Line",
    "https://t.me/s/vpn_Nv1",
    "https://t.me/s/vmessiran",
    "https://t.me/s/vmessorg",
    "https://t.me/s/forwardv2ray",
    "https://t.me/s/polproxy",
    "https://t.me/s/IRN_VPN",
    "https://t.me/s/VPNCUSTOMIZE",
    "https://t.me/s/TVCminer",
    "https://t.me/s/ServerNett",
    "https://t.me/s/v2ray_swhil",
    "https://t.me/s/MrV2Ray",
    "https://t.me/s/Hope_Net",
    "https://t.me/s/MehradLearn",
    "https://t.me/s/lrnbymaa",
    "https://t.me/s/kingofilter",
    "https://t.me/s/Lockey_vpn",
    "https://t.me/s/oneclickvpnkeys",
    "https://t.me/s/eliya_chiter0",
    "https://t.me/s/Qv2rayDONATED",
    "https://t.me/s/Shh_Proxy",
    "https://t.me/s/v2raycollector",
    "https://t.me/s/nufilter",
    "https://t.me/s/DarkTeam_VPN",
    "https://t.me/s/kiavak",
    "https://t.me/s/proxxymeliii",
    "https://t.me/s/flyv2ray",
    "https://t.me/s/nofiltering2",
    "https://t.me/s/mehrosaboran",
    "https://t.me/s/Capital_NET",
    "https://t.me/s/ShadowProxy66",
    "https://t.me/s/v2rayNG_Matsuri",
    "https://t.me/s/DailyV2RY",
    "https://t.me/s/IBV2RAY",
    "https://t.me/s/DirectVPN",
    "https://t.me/s/lightning6",
    "https://t.me/s/SafeNet_Server",
    "https://t.me/s/EuServer",
    "https://t.me/s/V2rayCollectorDonate",
    "https://t.me/s/mftizi",
    "https://t.me/s/v2logy",
    "https://t.me/s/V2pedia",
    "https://t.me/s/v2rayng_vpnrog",
    "https://t.me/s/VlessConfig"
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
    """Return the text of all <code> blocks on a t.me/s/ page, or None on failure."""
    for attempt in range(1, ATTEMPTS_PER_CHANNEL + 1):
        try:
            response = session.get(url, timeout=REQUEST_TIMEOUT)
            if response.ok:
                soup = BeautifulSoup(response.text, "html.parser")
                return [tag.get_text() for tag in soup.find_all("code")]
            message = f"HTTP {response.status_code}"
        except requests.RequestException as exc:
            message = str(exc)
        print(f"[warn] {url} attempt {attempt}/{ATTEMPTS_PER_CHANNEL} failed: {message}")
    return None


def remove_duplicates(input_list):
    """Dedupe while preserving order (dict keys are ordered)."""
    return list(dict.fromkeys(input_list))


def extract_uris(code_blocks):
    uris = []
    for block in code_blocks:
        for match in URI_PATTERN.findall(block):
            # Drop the fragment (original node name); a fresh label is appended below.
            uris.append(match.split("#", 1)[0].strip())
    return remove_duplicates(uris)


def main():
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)"
    })

    code_blocks = []
    failed_channels = []
    for url in webpage_addresses:
        result = fetch_channel(session, url)
        if result is None:
            failed_channels.append(url)
        else:
            code_blocks.extend(result)

    if failed_channels:
        print(f"[warn] {len(failed_channels)} channel(s) unreachable: {', '.join(failed_channels)}")

    uris = extract_uris(code_blocks)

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
