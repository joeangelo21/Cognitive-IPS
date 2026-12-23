"""Shared configuration for sentinel.py, audit.py and firewall.py (single source of truth)."""
import ipaddress
import os
import subprocess

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "network_monitoring.log")
BAN_LOG = os.path.join(BASE_DIR, "bans.log")

# ==============================================================================
# PERIMETER
# ==============================================================================
WHITELIST_IPS = {"192.168.1.5", "192.168.1.86", "192.168.1.254"}
TRUSTED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("140.82.112.0/20"),
    ipaddress.ip_network("192.30.252.0/22"),
]


def _detect_local_ips():
    """Addresses of this very host (v4 + v6), so we never score/ban ourselves."""
    try:
        out = subprocess.check_output(["hostname", "-I"], text=True, timeout=2)
    except Exception:
        return set()
    found = set()
    for token in out.split():
        try:
            found.add(str(ipaddress.ip_address(token)))
        except ValueError:
            pass
    return found


LOCAL_IPS = _detect_local_ips()


def _parse_all(addrs):
    parsed = []
    for a in addrs:
        try:
            parsed.append(ipaddress.ip_address(a))
        except ValueError:
            pass
    return parsed


PROTECTED_ADDRS = _parse_all(WHITELIST_IPS | LOCAL_IPS)
IPV6_AGGREGATE_PREFIX = 64


def is_trusted(ip_str):
    if ip_str in WHITELIST_IPS or ip_str in LOCAL_IPS:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in TRUSTED_NETWORKS if ip.version == net.version)


def source_key(ip_str):
    """Key used for scoring AND as the ban target."""
    ip = ipaddress.ip_address(ip_str)
    if ip.version == 4:
        return str(ip)
    net = ipaddress.ip_network(f"{ip}/{IPV6_AGGREGATE_PREFIX}", strict=False)
    if any(p in net for p in PROTECTED_ADDRS if p.version == 6):
        return str(ip)
    if any(net.overlaps(t) for t in TRUSTED_NETWORKS if t.version == 6):
        return str(ip)
    return str(net)


# ==============================================================================
# DETECTION
# ==============================================================================
WINDOW_SECONDS = 1.0
PROBE_LIMIT = 30
PORT_LIMIT = 15
SLOW_WINDOW_SECONDS = 60
SLOW_PORT_LIMIT = 20
LONG_WINDOW_SECONDS = 900
LONG_PORT_LIMIT = 30

# Lateral movement (Worm / Ransomware) & periodic C2 beaconing (Trojan)
LATERAL_PORTS = {445, 139, 135, 3389, 22, 23}
LATERAL_HIT_LIMIT = 8
LATERAL_SLOW_LIMIT = 15

BEACON_MIN_HITS = 6
BEACON_MAX_JITTER = 0.20
BEACON_MAX_INTERVAL = 120.0
BEACON_POINTS = 3.0

SIGNAL_POINTS = 4.0
SLOW_SIGNAL_POINTS = 2.0
SCORE_THRESHOLD = 10.0
SCORE_DECAY_PER_SEC = 0.5
BAN_SECONDS = 3600

MAX_PORTS_TRACKED = 1024
MAX_TRACKED = 10000

# ==============================================================================
# FIREWALL (nftables)
# ==============================================================================
NFT_FAMILY = "inet"
NFT_TABLE = "cognitive_ips"

# ==============================================================================
# LLM (Ollama)
# ==============================================================================
MODEL = "qwen2.5-coder:3b"
OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
OLLAMA_TIMEOUT = 20
LLM_MAX_POINTS = 3.0
SUSPICIOUS_KEYWORDS = (
    "union select", "../", "/etc/passwd", "<script", "cmd.exe", "/bin/sh",
    "nc -e", "wget ", "curl ", "base64", "sqlmap", "nikto", "nmap", "x-forwarded",
)
