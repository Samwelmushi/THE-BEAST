#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BEAST-WiFi  —  professional single-file WiFi & network monitor for Termux.

A defensive observability tool. No deauthentication, no packet injection,
no handshake capture. Designed for monitoring YOUR OWN network.

Run with no arguments for the interactive menu, or use a subcommand:

    python beast_wifi.py                 interactive menu (default)
    python beast_wifi.py dashboard       full live TUI
    python beast_wifi.py info            connection details
    python beast_wifi.py scan            nearby APs (needs termux-api)
    python beast_wifi.py devices         LAN device discovery
    python beast_wifi.py ping [host]     rolling latency monitor
    python beast_wifi.py ports HOST      common-port scanner
    python beast_wifi.py dns NAME        DNS lookup
    python beast_wifi.py trace HOST      traceroute
    python beast_wifi.py http URL        HTTP/HTTPS probe
    python beast_wifi.py speed           speed test (download)
    python beast_wifi.py vendor MAC      MAC vendor lookup
    python beast_wifi.py report [FILE]   JSON snapshot of network state
    python beast_wifi.py monitor [SEC]   continuous logger -> file
    python beast_wifi.py doctor          dependency / capability report

Setup:
    pkg install -y python iproute2 nmap termux-api
    pip install rich
    # + Install the Termux:API Android app for AP scanning
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Iterable

try:
    from rich import box
    from rich.align import Align
    from rich.console import Console, Group
    from rich.layout import Layout
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
except ImportError:
    sys.stderr.write(
        "\n[!] Missing dependency: rich\n"
        "    Install with:  pip install rich\n\n"
    )
    sys.exit(1)


# =============================================================================
#  METADATA
# =============================================================================
__version__ = "0.2.0"
APP_NAME = "BEAST-WiFi"
console = Console()


# =============================================================================
#  THEME
# =============================================================================
class Theme:
    PRIMARY = "bold cyan"
    ACCENT = "bold magenta"
    OK = "bold green"
    WARN = "bold yellow"
    CRIT = "bold red"
    DIM = "dim"
    BORDER = "cyan"

    BANNER = r"""
 ____  _____    _    ____ _____   __        ___ _____ _
| __ )| ____|  / \  / ___|_   _|  \ \      / (_)  ___(_)
|  _ \|  _|   / _ \ \___ \ | |     \ \ /\ / /| | |_  | |
| |_) | |___ / ___ \ ___) || |      \ V  V / | |  _| | |
|____/|_____/_/   \_\____/ |_|       \_/\_/  |_|_|   |_|
"""


def signal_color(rssi: int | None) -> str:
    if rssi is None:
        return Theme.DIM
    if rssi >= -55:
        return Theme.OK
    if rssi >= -70:
        return Theme.WARN
    return Theme.CRIT


def signal_bars(rssi: int | None, width: int = 12) -> str:
    if rssi is None:
        return "─" * width
    pct = max(0.0, min(1.0, (rssi + 90) / 60.0))
    filled = int(round(pct * width))
    return "▮" * filled + "▯" * (width - filled)


def sparkline(values: Iterable[float | None], width: int = 30) -> str:
    chars = " ▁▂▃▄▅▆▇█"
    vals = [v for v in values if v is not None]
    vals = vals[-width:]
    if not vals:
        return ""
    lo, hi = min(vals), max(vals)
    if hi == lo:
        return chars[4] * len(vals)
    out = []
    for v in vals:
        idx = int((v - lo) / (hi - lo) * (len(chars) - 1))
        out.append(chars[idx])
    return "".join(out)


def humansize(n: float, suffix: str = "B/s") -> str:
    units = ("", "K", "M", "G", "T")
    for u in units:
        if n < 1024:
            return f"{n:6.1f} {u}{suffix}"
        n /= 1024
    return f"{n:6.1f} P{suffix}"


def fmt_duration(secs: float) -> str:
    if secs < 1:
        return f"{secs * 1000:.0f} ms"
    if secs < 60:
        return f"{secs:.1f} s"
    m, s = divmod(int(secs), 60)
    return f"{m}m {s}s"


# =============================================================================
#  SHELL HELPERS
# =============================================================================
def run(cmd: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:  # pragma: no cover - defensive
        return 1, "", str(e)


def has_cmd(name: str) -> bool:
    return shutil.which(name) is not None


def clear_screen() -> None:
    console.clear()


def pause() -> None:
    try:
        console.print("\n[dim]Press Enter to return to menu…[/]", end="")
        input()
    except (EOFError, KeyboardInterrupt):
        print()


# =============================================================================
#  PLATFORM DETECTION
# =============================================================================
@dataclass
class Platform:
    is_termux: bool
    is_root: bool
    has_termux_api: bool
    has_nmap: bool
    has_ip: bool
    has_speedtest: bool
    has_traceroute: bool
    has_dig: bool
    has_curl: bool


def detect_platform() -> Platform:
    return Platform(
        is_termux="com.termux" in os.environ.get("PREFIX", ""),
        is_root=(hasattr(os, "geteuid") and os.geteuid() == 0),
        has_termux_api=has_cmd("termux-wifi-connectioninfo"),
        has_nmap=has_cmd("nmap"),
        has_ip=has_cmd("ip"),
        has_speedtest=has_cmd("speedtest-cli") or has_cmd("speedtest"),
        has_traceroute=has_cmd("traceroute") or has_cmd("tracepath"),
        has_dig=has_cmd("dig"),
        has_curl=has_cmd("curl"),
    )


# =============================================================================
#  CONNECTION INFO
# =============================================================================
@dataclass
class ConnectionInfo:
    ssid: str | None = None
    bssid: str | None = None
    iface: str | None = None
    ip: str | None = None
    mac: str | None = None
    rssi: int | None = None
    link_speed: int | None = None
    frequency: int | None = None
    gateway: str | None = None
    dns: list[str] = field(default_factory=list)


def get_connection_info(plat: Platform) -> ConnectionInfo:
    info = ConnectionInfo()
    if plat.has_termux_api:
        rc, out, _ = run(["termux-wifi-connectioninfo"], timeout=3)
        if rc == 0:
            try:
                d = json.loads(out)
            except Exception:
                d = {}
            ssid = (d.get("ssid") or "").strip('"')
            if ssid and ssid != "<unknown ssid>":
                info.ssid = ssid
            info.bssid = d.get("bssid") or None
            info.ip = d.get("ip") or None
            info.mac = d.get("mac_address") or None
            info.rssi = d.get("rssi")
            info.link_speed = d.get("link_speed_mbps")
            info.frequency = d.get("frequency_mhz")
    if plat.has_ip:
        iface, ip, mac = _detect_iface_ip_mac()
        info.iface = info.iface or iface
        info.ip = info.ip or ip
        info.mac = info.mac or mac
    info.gateway = _detect_gateway()
    if info.rssi is None:
        info.rssi = _proc_wireless_rssi(info.iface)
    info.dns = _detect_dns()
    return info


def _detect_iface_ip_mac() -> tuple[str | None, str | None, str | None]:
    rc, out, _ = run(["ip", "-o", "addr", "show"], timeout=3)
    if rc != 0:
        return None, None, None
    for line in out.splitlines():
        m = re.match(r"\d+:\s+(\S+)\s+inet\s+([\d.]+)/", line)
        if not m:
            continue
        iface, ip = m.group(1), m.group(2)
        if iface == "lo":
            continue
        return iface, ip, _iface_mac(iface)
    return None, None, None


def _iface_mac(iface: str) -> str | None:
    try:
        with open(f"/sys/class/net/{iface}/address") as f:
            return f.read().strip() or None
    except OSError:
        return None


def _detect_gateway() -> str | None:
    rc, out, _ = run(["ip", "route", "show", "default"], timeout=3)
    if rc != 0:
        return None
    m = re.search(r"default via (\S+)", out)
    return m.group(1) if m else None


def _detect_dns() -> list[str]:
    candidates = [
        "/etc/resolv.conf",
        "/data/data/com.termux/files/usr/etc/resolv.conf",
    ]
    seen: set[str] = set()
    out: list[str] = []
    for p in candidates:
        try:
            with open(p) as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1] not in seen:
                            seen.add(parts[1])
                            out.append(parts[1])
        except OSError:
            continue
    return out


def _proc_wireless_rssi(iface: str | None) -> int | None:
    try:
        with open("/proc/net/wireless") as f:
            lines = f.readlines()[2:]
    except OSError:
        return None
    for line in lines:
        parts = line.split()
        if not parts:
            continue
        name = parts[0].rstrip(":")
        if iface and name != iface:
            continue
        try:
            return int(float(parts[3].rstrip(".")))
        except (ValueError, IndexError):
            return None
    return None


# =============================================================================
#  AP SCAN
# =============================================================================
@dataclass
class AccessPoint:
    ssid: str
    bssid: str
    rssi: int
    frequency: int
    channel: int
    security: str = ""


def get_scan(plat: Platform) -> list[AccessPoint]:
    if not plat.has_termux_api:
        return []
    rc, out, _ = run(["termux-wifi-scaninfo"], timeout=8)
    if rc != 0:
        return []
    try:
        items = json.loads(out)
    except Exception:
        return []
    aps: list[AccessPoint] = []
    for it in items:
        freq = int(it.get("frequency_mhz") or 0)
        aps.append(
            AccessPoint(
                ssid=(it.get("ssid") or "").strip('"') or "<hidden>",
                bssid=it.get("bssid") or "",
                rssi=int(it.get("rssi") or -100),
                frequency=freq,
                channel=freq_to_channel(freq),
                security=it.get("capabilities") or "",
            )
        )
    aps.sort(key=lambda a: a.rssi, reverse=True)
    return aps


def freq_to_channel(freq: int) -> int:
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 5180 <= freq <= 5825:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    return 0


def channel_band(freq: int) -> str:
    if 2400 <= freq <= 2500:
        return "2.4 GHz"
    if 5000 <= freq <= 5900:
        return "5 GHz"
    if 5900 < freq <= 7200:
        return "6 GHz"
    return "?"


def channel_congestion(aps: list[AccessPoint]) -> dict[int, dict]:
    """Aggregate APs by channel for congestion analysis."""
    out: dict[int, dict] = {}
    for a in aps:
        d = out.setdefault(
            a.channel,
            {"count": 0, "best_rssi": -127, "band": channel_band(a.frequency)},
        )
        d["count"] += 1
        d["best_rssi"] = max(d["best_rssi"], a.rssi)
    return out


# =============================================================================
#  PING / LATENCY
# =============================================================================
def ping_once(host: str, timeout: int = 1) -> float | None:
    rc, out, _ = run(
        ["ping", "-c", "1", "-W", str(timeout), host],
        timeout=timeout + 1.5,
    )
    if rc != 0:
        return None
    m = re.search(r"time[=<]([\d.]+)\s*ms", out)
    return float(m.group(1)) if m else None


# =============================================================================
#  LAN DISCOVERY
# =============================================================================
@dataclass
class LanDevice:
    ip: str
    mac: str = ""
    hostname: str = ""
    vendor: str = ""


def lan_devices_arp() -> list[LanDevice]:
    rc, out, _ = run(["ip", "neigh", "show"], timeout=3)
    devs: list[LanDevice] = []
    if rc != 0:
        return devs
    for line in out.splitlines():
        m = re.match(r"(\S+)\s+dev\s+\S+\s+lladdr\s+(\S+)\s+(\S+)", line)
        if not m:
            continue
        state = m.group(3).upper()
        if state in ("FAILED", "INCOMPLETE"):
            continue
        devs.append(LanDevice(ip=m.group(1), mac=m.group(2)))
    return devs


def lan_devices_nmap(subnet: str) -> list[LanDevice]:
    rc, out, _ = run(["nmap", "-sn", "-n", subnet], timeout=120)
    if rc != 0:
        return []
    devs: list[LanDevice] = []
    for line in out.splitlines():
        m = re.match(r"Nmap scan report for ([\d.]+)", line)
        if m:
            devs.append(LanDevice(ip=m.group(1)))
            continue
        m = re.match(r"MAC Address: (\S+)\s+\(([^)]*)\)", line)
        if m and devs:
            devs[-1].mac = m.group(1)
            devs[-1].vendor = m.group(2)
    return devs


def discover_lan(plat: Platform, subnet: str | None) -> list[LanDevice]:
    if plat.has_nmap and subnet:
        devs = lan_devices_nmap(subnet)
        if devs:
            for d in devs:
                if not d.vendor and d.mac:
                    d.vendor = mac_vendor(d.mac) or ""
            return devs
    devs = lan_devices_arp()
    for d in devs:
        if d.mac:
            d.vendor = mac_vendor(d.mac) or ""
    return devs


def resolve_hostnames(devs: list[LanDevice], timeout: float = 0.5) -> None:
    """Best-effort reverse DNS for LAN devices, in parallel."""
    socket.setdefaulttimeout(timeout)
    with ThreadPoolExecutor(max_workers=16) as pool:
        futs = {pool.submit(_revdns, d.ip): d for d in devs}
        for f in as_completed(futs):
            d = futs[f]
            try:
                d.hostname = f.result() or ""
            except Exception:
                pass


def _revdns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def subnet_from_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


# =============================================================================
#  GEOIP
# =============================================================================
@dataclass
class GeoInfo:
    ip: str = ""
    org: str = ""
    city: str = ""
    region: str = ""
    country: str = ""


def get_geoip(timeout: float = 4.0) -> GeoInfo | None:
    try:
        req = urllib.request.Request(
            "https://ipinfo.io/json",
            headers={"User-Agent": f"{APP_NAME}/{__version__}"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode())
        return GeoInfo(
            ip=data.get("ip", ""),
            org=data.get("org", ""),
            city=data.get("city", ""),
            region=data.get("region", ""),
            country=data.get("country", ""),
        )
    except Exception:
        return None


# =============================================================================
#  BANDWIDTH
# =============================================================================
def read_bandwidth(iface: str | None) -> tuple[int, int] | None:
    if not iface:
        return None
    try:
        with open("/proc/net/dev") as f:
            for line in f:
                if iface + ":" not in line:
                    continue
                parts = line.split()
                return int(parts[1]), int(parts[9])
    except OSError:
        return None
    return None


# =============================================================================
#  PORT SCANNER
# =============================================================================
COMMON_PORTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp",
    135: "msrpc", 139: "netbios", 143: "imap", 161: "snmp",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    514: "syslog", 587: "submission", 631: "ipp",
    993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 2222: "ssh-alt",
    3306: "mysql", 3389: "rdp", 5060: "sip", 5432: "postgres",
    5900: "vnc", 5985: "winrm", 6379: "redis", 6667: "irc",
    8000: "http-alt", 8008: "http-alt", 8080: "http-proxy",
    8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9090: "http-alt", 9200: "elastic",
    11211: "memcache", 27017: "mongo",
}


def scan_port(host: str, port: int, timeout: float = 0.6) -> tuple[bool, str]:
    """Return (open, banner)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            try:
                s.settimeout(0.4)
                banner = s.recv(64).decode("utf-8", "replace").strip()
            except Exception:
                banner = ""
            return True, banner
    except Exception:
        return False, ""


def scan_ports(
    host: str,
    ports: list[int] | None = None,
    timeout: float = 0.6,
    workers: int = 64,
) -> list[tuple[int, str, str]]:
    """Return list of (port, service, banner) for OPEN ports."""
    ports = ports or list(COMMON_PORTS.keys())
    open_results: list[tuple[int, str, str]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(scan_port, host, p, timeout): p for p in ports}
        for f in as_completed(futs):
            p = futs[f]
            try:
                ok, banner = f.result()
            except Exception:
                ok, banner = False, ""
            if ok:
                open_results.append((p, COMMON_PORTS.get(p, "?"), banner))
    open_results.sort()
    return open_results


# =============================================================================
#  DNS TOOLS
# =============================================================================
def dns_lookup(name: str) -> dict:
    """Resolve A records and aliases for a hostname."""
    out: dict = {"name": name, "addrs": [], "aliases": [], "error": None}
    try:
        canon, aliases, addrs = socket.gethostbyname_ex(name)
        out["canonical"] = canon
        out["aliases"] = aliases
        out["addrs"] = addrs
    except Exception as e:
        out["error"] = str(e)
    return out


def dns_reverse(ip: str) -> dict:
    out: dict = {"ip": ip, "name": None, "error": None}
    try:
        out["name"] = socket.gethostbyaddr(ip)[0]
    except Exception as e:
        out["error"] = str(e)
    return out


def dns_health(resolvers: list[str], host: str = "cloudflare.com") -> list[dict]:
    """Measure resolution time per resolver. Falls back to dig if available."""
    results: list[dict] = []
    use_dig = has_cmd("dig")
    for r in resolvers:
        t0 = time.time()
        ok = False
        if use_dig:
            rc, out, _ = run(["dig", f"@{r}", host, "+time=2", "+tries=1"], timeout=4)
            ok = (rc == 0 and "ANSWER SECTION" in out)
        else:
            # crude fallback: just measure socket connect to :53
            try:
                with socket.create_connection((r, 53), timeout=2):
                    ok = True
            except Exception:
                ok = False
        dt = (time.time() - t0) * 1000
        results.append({"resolver": r, "ok": ok, "ms": dt})
    return results


# =============================================================================
#  TRACEROUTE
# =============================================================================
@dataclass
class TraceHop:
    n: int
    host: str
    ip: str
    rtt_ms: float | None


def traceroute(host: str, max_hops: int = 20) -> list[TraceHop]:
    cmd = None
    if has_cmd("traceroute"):
        cmd = ["traceroute", "-n", "-q", "1", "-w", "2", "-m", str(max_hops), host]
    elif has_cmd("tracepath"):
        cmd = ["tracepath", "-n", "-m", str(max_hops), host]
    else:
        return []
    rc, out, _ = run(cmd, timeout=max_hops * 3 + 5)
    if rc not in (0, 1):
        return []
    hops: list[TraceHop] = []
    for line in out.splitlines():
        m = re.match(r"\s*(\d+)\s+(\S+)\s+([\d.]+)\s*ms", line)
        if m:
            hops.append(
                TraceHop(int(m.group(1)), m.group(2), m.group(2), float(m.group(3)))
            )
            continue
        m = re.match(r"\s*(\d+)\s+(\*|\?)", line)
        if m:
            hops.append(TraceHop(int(m.group(1)), "*", "*", None))
    return hops


# =============================================================================
#  HTTP PROBE
# =============================================================================
@dataclass
class HttpResult:
    url: str
    status: int | None = None
    elapsed_ms: float = 0.0
    server: str = ""
    content_type: str = ""
    content_length: int | None = None
    redirect: str = ""
    tls_subject: str = ""
    tls_issuer: str = ""
    tls_expires: str = ""
    error: str = ""


def http_probe(url: str, timeout: float = 6.0) -> HttpResult:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    res = HttpResult(url=url)
    try:
        t0 = time.time()
        req = urllib.request.Request(
            url, headers={"User-Agent": f"{APP_NAME}/{__version__}"}, method="GET"
        )
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            res.status = r.status
            res.elapsed_ms = (time.time() - t0) * 1000
            res.server = r.headers.get("Server", "")
            res.content_type = r.headers.get("Content-Type", "")
            cl = r.headers.get("Content-Length")
            res.content_length = int(cl) if cl and cl.isdigit() else None
            res.redirect = r.headers.get("Location", "")
        if url.startswith("https://"):
            host = re.sub(r"^https://([^/:]+).*", r"\1", url)
            try:
                with socket.create_connection((host, 443), timeout=timeout) as raw:
                    with ctx.wrap_socket(raw, server_hostname=host) as s:
                        cert = s.getpeercert()
                        subj = dict(x[0] for x in cert.get("subject", []))
                        iss = dict(x[0] for x in cert.get("issuer", []))
                        res.tls_subject = subj.get("commonName", "")
                        res.tls_issuer = iss.get("commonName", "")
                        res.tls_expires = cert.get("notAfter", "")
            except Exception as e:
                res.tls_issuer = f"(tls error: {e})"
    except Exception as e:
        res.error = str(e)
    return res


# =============================================================================
#  MAC VENDOR LOOKUP  (small built-in OUI table)
# =============================================================================
OUI_DB: dict[str, str] = {
    # Apple
    "002500": "Apple", "0023DF": "Apple", "04F13E": "Apple", "0CBC9F": "Apple",
    "F01898": "Apple", "F4F5D8": "Apple", "A88E24": "Apple", "9C04EB": "Apple",
    # Samsung
    "002119": "Samsung", "002399": "Samsung", "00265D": "Samsung",
    "5C0A5B": "Samsung", "88329B": "Samsung", "9C8C6E": "Samsung",
    "BC1485": "Samsung", "E8508B": "Samsung",
    # Xiaomi
    "28E31F": "Xiaomi", "508F4C": "Xiaomi", "64CC2E": "Xiaomi",
    "A086C6": "Xiaomi", "8C53C3": "Xiaomi", "F0B429": "Xiaomi",
    # Huawei
    "001882": "Huawei", "001F64": "Huawei", "00259E": "Huawei",
    "283152": "Huawei", "50A4C8": "Huawei", "F49FF3": "Huawei",
    "70723C": "Huawei", "A453E0": "Huawei",
    # Google / Nest
    "3C5AB4": "Google", "A47733": "Google", "F88FCA": "Google",
    "18B430": "Nest/Google", "641666": "Nest/Google",
    # Cisco
    "00000C": "Cisco", "000142": "Cisco", "0001C7": "Cisco",
    "000F35": "Cisco", "001B0D": "Cisco",
    # Intel
    "0002B3": "Intel", "000347": "Intel", "0013E8": "Intel",
    "001B21": "Intel", "0024D7": "Intel", "7CB0C2": "Intel",
    # Realtek
    "00E04C": "Realtek", "001333": "Realtek", "525400": "QEMU/KVM",
    # Broadcom / Raspberry Pi
    "001018": "Broadcom", "B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    # TP-Link
    "001478": "TP-Link", "001D0F": "TP-Link", "50C7BF": "TP-Link",
    "647002": "TP-Link", "A0F3C1": "TP-Link", "EC086B": "TP-Link",
    # Dell / HP / Lenovo
    "000874": "Dell", "001422": "Dell", "00219B": "Dell",
    "000802": "HP", "000E7F": "HP", "000F61": "HP",
    "0021CC": "Lenovo", "606720": "Lenovo", "F80F41": "Lenovo",
    # Sony / LG / Microsoft
    "00014A": "Sony", "0013A9": "Sony", "30F9ED": "Sony",
    "00015E": "LG", "001F6B": "LG", "88366C": "LG",
    "000D3A": "Microsoft", "00125A": "Microsoft", "7C1E52": "Microsoft",
    # Amazon / Roku
    "0071CC": "Amazon", "18742E": "Amazon", "44650D": "Amazon",
    "8871E5": "Amazon", "FC65DE": "Amazon",
    "0CBAAC": "Roku", "B0A737": "Roku",
    # ESP32 / IoT
    "240AC4": "Espressif (ESP32)", "84CCA8": "Espressif",
    "A842E3": "Espressif", "A0B765": "Espressif",
}


def mac_vendor(mac: str) -> str | None:
    if not mac:
        return None
    norm = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(norm) < 6:
        return None
    return OUI_DB.get(norm[:6])


# =============================================================================
#  SPEED TEST
# =============================================================================
def speedtest_run(plat: Platform, target_bytes: int = 25_000_000) -> dict:
    """Return {"download_mbps": float, "method": str, "ping_ms": float} or {error}.

    Uses speedtest-cli if installed; otherwise falls back to a Cloudflare HTTP
    download for a download-only estimate.
    """
    if plat.has_speedtest:
        cli = "speedtest-cli" if has_cmd("speedtest-cli") else "speedtest"
        rc, out, _ = run([cli, "--json"], timeout=120)
        if rc == 0:
            try:
                d = json.loads(out)
                return {
                    "method": cli,
                    "download_mbps": d.get("download", 0) / 1_000_000,
                    "upload_mbps": d.get("upload", 0) / 1_000_000,
                    "ping_ms": d.get("ping"),
                    "server": (d.get("server") or {}).get("sponsor", ""),
                }
            except Exception:
                pass

    # Fallback: HTTP download from Cloudflare
    url = f"https://speed.cloudflare.com/__down?bytes={target_bytes}"
    try:
        t0 = time.time()
        total = 0
        req = urllib.request.Request(
            url, headers={"User-Agent": f"{APP_NAME}/{__version__}"}
        )
        with urllib.request.urlopen(req, timeout=30) as r:
            while True:
                chunk = r.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
        elapsed = max(time.time() - t0, 0.001)
        mbps = (total * 8) / elapsed / 1_000_000
        ping = ping_once("1.1.1.1") or 0
        return {
            "method": "http-cloudflare",
            "download_mbps": mbps,
            "upload_mbps": None,
            "ping_ms": ping,
            "bytes": total,
            "elapsed_s": elapsed,
        }
    except Exception as e:
        return {"error": str(e)}


# =============================================================================
#  REPORT
# =============================================================================
def build_report(plat: Platform, deep: bool = True) -> dict:
    conn = get_connection_info(plat)
    rep: dict = {
        "tool": APP_NAME,
        "version": __version__,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "platform": asdict(plat),
        "connection": asdict(conn),
        "geoip": asdict(get_geoip()) if deep else None,
    }
    if plat.has_termux_api:
        rep["aps"] = [asdict(a) for a in get_scan(plat)]
        rep["channels"] = channel_congestion(get_scan(plat))
    devs = discover_lan(plat, subnet_from_ip(conn.ip))
    rep["lan_devices"] = [asdict(d) for d in devs]
    rep["dns_health"] = dns_health(conn.dns) if conn.dns else []
    rep["latency"] = {
        "gateway_ms": ping_once(conn.gateway) if conn.gateway else None,
        "internet_ms": ping_once("1.1.1.1"),
    }
    return rep


# =============================================================================
#  CONTINUOUS MONITOR
# =============================================================================
def monitor_loop(interval: float, log_path: str) -> None:
    plat = detect_platform()
    os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
    console.print(
        Panel(
            Text.from_markup(
                f"Logging every [cyan]{interval:.0f}s[/] to [white]{log_path}[/]\n"
                "Press [bold]Ctrl+C[/] to stop."
            ),
            title="[bold]Continuous Monitor[/]",
            border_style=Theme.BORDER,
            box=box.ROUNDED,
        )
    )
    last_macs: set[str] = set()
    samples = 0
    try:
        while True:
            conn = get_connection_info(plat)
            gw_ms = ping_once(conn.gateway) if conn.gateway else None
            net_ms = ping_once("1.1.1.1")
            devs = discover_lan(plat, subnet_from_ip(conn.ip))
            macs = {d.mac for d in devs if d.mac}
            joined = macs - last_macs if last_macs else set()
            left = last_macs - macs if last_macs else set()
            last_macs = macs
            row = {
                "ts": datetime.now().isoformat(timespec="seconds"),
                "ssid": conn.ssid, "rssi": conn.rssi, "ip": conn.ip,
                "gateway_ms": gw_ms, "internet_ms": net_ms,
                "devices": len(devs),
                "joined": sorted(joined), "left": sorted(left),
            }
            with open(log_path, "a") as f:
                f.write(json.dumps(row) + "\n")
            samples += 1
            console.print(
                f"[dim]{row['ts']}[/]  "
                f"rssi=[{signal_color(conn.rssi)}]{conn.rssi}[/]  "
                f"gw={gw_ms}ms  net={net_ms}ms  devs={len(devs)}  "
                + (f"[green]+{len(joined)}[/]" if joined else "")
                + (f" [red]-{len(left)}[/]" if left else "")
            )
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print(f"\n[cyan]Stopped after {samples} samples.[/]")


# =============================================================================
#  UI: PANELS
# =============================================================================
def panel_header(plat: Platform) -> Panel:
    now = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")
    tags = [
        "[green]termux-api[/]" if plat.has_termux_api else "[red]no termux-api[/]",
        "[green]nmap[/]" if plat.has_nmap else "[dim]no nmap[/]",
        "[green]root[/]" if plat.is_root else "[dim]non-root[/]",
        "[green]termux[/]" if plat.is_termux else "[dim]non-termux[/]",
    ]
    title = Text.from_markup(
        f"[bold cyan]{APP_NAME}[/] [dim]v{__version__}[/]    "
        f"[white]{now}[/]    " + "  ".join(tags)
    )
    return Panel(Align.center(title), border_style=Theme.BORDER, box=box.ROUNDED)


def panel_connection(c: ConnectionInfo) -> Panel:
    sig_col = signal_color(c.rssi)
    bars = signal_bars(c.rssi)
    rssi_str = f"{c.rssi} dBm" if c.rssi is not None else "—"
    rows = [
        ("SSID",    c.ssid or "[dim]<unknown>[/]"),
        ("BSSID",   c.bssid or "[dim]—[/]"),
        ("Iface",   c.iface or "[dim]—[/]"),
        ("IP",      c.ip or "[dim]—[/]"),
        ("MAC",     c.mac or "[dim]—[/]"),
        ("Gateway", c.gateway or "[dim]—[/]"),
    ]
    if c.link_speed:
        rows.append(("Speed", f"{c.link_speed} Mbps"))
    if c.frequency:
        rows.append(("Freq", f"{c.frequency} MHz  (ch {freq_to_channel(c.frequency)}, {channel_band(c.frequency)})"))
    rows.append(("Signal", f"[{sig_col}]{bars}  {rssi_str}[/]"))
    if c.dns:
        rows.append(("DNS", ", ".join(c.dns[:3])))
    body = "\n".join(f"[cyan]{k:<8}[/]  {v}" for k, v in rows)
    return Panel(
        Text.from_markup(body),
        title="[bold]Connection[/]",
        border_style=Theme.BORDER,
        box=box.ROUNDED,
    )


def panel_latency(history_gw: deque, history_net: deque) -> Panel:
    def stats(hist: deque) -> tuple[float | None, float]:
        vals = [v for v in hist if v is not None]
        avg = sum(vals) / len(vals) if vals else None
        loss = (1 - len(vals) / len(hist)) * 100 if hist else 0.0
        return avg, loss

    def fmt(avg: float | None, loss: float) -> str:
        if avg is None:
            return "[red]down[/]"
        col = "green" if avg < 30 else ("yellow" if avg < 100 else "red")
        return f"[{col}]{avg:6.1f} ms[/]   [dim]loss {loss:4.0f}%[/]"

    gw_avg, gw_loss = stats(history_gw)
    net_avg, net_loss = stats(history_net)
    body = (
        f"[cyan]Gateway [/]  {fmt(gw_avg, gw_loss)}\n"
        f"           [magenta]{sparkline(history_gw, 38)}[/]\n"
        f"[cyan]Internet[/]  {fmt(net_avg, net_loss)}\n"
        f"           [magenta]{sparkline(history_net, 38)}[/]"
    )
    return Panel(
        Text.from_markup(body),
        title="[bold]Latency[/]",
        border_style=Theme.BORDER,
        box=box.ROUNDED,
    )


def panel_bandwidth(rx_hist: deque, tx_hist: deque) -> Panel:
    def deltas(hist: deque) -> list[float]:
        return [hist[i + 1] - hist[i] for i in range(len(hist) - 1)]

    rx_d = deltas(rx_hist)
    tx_d = deltas(tx_hist)
    rx_now = rx_d[-1] if rx_d else 0
    tx_now = tx_d[-1] if tx_d else 0
    body = (
        f"[cyan]RX[/]  [green]{humansize(rx_now)}[/]\n"
        f"     [green]{sparkline(rx_d, 38)}[/]\n"
        f"[cyan]TX[/]  [magenta]{humansize(tx_now)}[/]\n"
        f"     [magenta]{sparkline(tx_d, 38)}[/]"
    )
    return Panel(
        Text.from_markup(body),
        title="[bold]Bandwidth[/]",
        border_style=Theme.BORDER,
        box=box.ROUNDED,
    )


def panel_geoip(g: GeoInfo | None) -> Panel:
    if g is None:
        body = "[dim]offline / not yet fetched[/]"
    else:
        loc = ", ".join(p for p in (g.city, g.region, g.country) if p)
        body = (
            f"[cyan]Public IP[/]  {g.ip or '[dim]—[/]'}\n"
            f"[cyan]ISP[/]        {g.org or '[dim]—[/]'}\n"
            f"[cyan]Location[/]   {loc or '[dim]—[/]'}"
        )
    return Panel(
        Text.from_markup(body),
        title="[bold]Internet[/]",
        border_style=Theme.BORDER,
        box=box.ROUNDED,
    )


def panel_devices(devs: list[LanDevice]) -> Panel:
    table = Table(box=box.SIMPLE_HEAVY, expand=True, header_style=Theme.PRIMARY)
    table.add_column("IP", style="white", no_wrap=True)
    table.add_column("MAC", style="dim")
    table.add_column("Vendor", style="magenta")
    table.add_column("Hostname", style="green")
    if not devs:
        table.add_row("[dim]scanning… or no devices yet[/]", "", "", "")
    for d in devs[:25]:
        table.add_row(d.ip, d.mac or "—", d.vendor or "—", d.hostname or "—")
    return Panel(
        table,
        title=f"[bold]LAN Devices ({len(devs)})[/]",
        border_style=Theme.BORDER,
        box=box.ROUNDED,
    )


def panel_aps(aps: list[AccessPoint], plat: Platform) -> Panel:
    table = Table(box=box.SIMPLE_HEAVY, expand=True, header_style=Theme.PRIMARY)
    table.add_column("SSID", style="white")
    table.add_column("BSSID", style="dim")
    table.add_column("Ch", justify="right")
    table.add_column("Band", style="cyan")
    table.add_column("Signal", justify="right")
    table.add_column("Security", style="magenta")
    if not aps:
        msg = (
            "[red]Termux:API not installed.[/]  Install with `pkg install termux-api`"
            " plus the Termux:API Android app."
            if not plat.has_termux_api
            else "[dim]no APs visible yet[/]"
        )
        table.add_row(msg, "", "", "", "", "")
    for a in aps[:25]:
        col = signal_color(a.rssi)
        table.add_row(
            a.ssid,
            a.bssid,
            str(a.channel),
            channel_band(a.frequency),
            f"[{col}]{a.rssi} dBm[/]",
            (a.security or "")[:28],
        )
    return Panel(
        table,
        title=f"[bold]Nearby APs ({len(aps)})[/]",
        border_style=Theme.BORDER,
        box=box.ROUNDED,
    )


def panel_channels(aps: list[AccessPoint]) -> Panel:
    if not aps:
        return Panel(
            Text.from_markup("[dim]no scan data[/]"),
            title="[bold]Channel Congestion[/]",
            border_style=Theme.BORDER,
            box=box.ROUNDED,
        )
    cong = channel_congestion(aps)
    table = Table(box=box.SIMPLE_HEAVY, expand=True, header_style=Theme.PRIMARY)
    table.add_column("Ch", justify="right")
    table.add_column("Band", style="cyan")
    table.add_column("APs", justify="right")
    table.add_column("Best RSSI", justify="right")
    table.add_column("Load", style="magenta")
    for ch in sorted(cong):
        d = cong[ch]
        bar = "█" * min(d["count"], 20)
        col = signal_color(d["best_rssi"])
        table.add_row(
            str(ch), d["band"], str(d["count"]),
            f"[{col}]{d['best_rssi']} dBm[/]", bar,
        )
    return Panel(
        table,
        title="[bold]Channel Congestion[/]",
        border_style=Theme.BORDER,
        box=box.ROUNDED,
    )


# =============================================================================
#  DASHBOARD
# =============================================================================
@dataclass
class DashState:
    plat: Platform
    conn: ConnectionInfo = field(default_factory=ConnectionInfo)
    aps: list[AccessPoint] = field(default_factory=list)
    devs: list[LanDevice] = field(default_factory=list)
    geo: GeoInfo | None = None
    gw_pings: deque = field(default_factory=lambda: deque(maxlen=40))
    net_pings: deque = field(default_factory=lambda: deque(maxlen=40))
    rx_hist: deque = field(default_factory=lambda: deque(maxlen=40))
    tx_hist: deque = field(default_factory=lambda: deque(maxlen=40))


def build_layout(state: DashState) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body"),
        Layout(name="footer", size=14),
    )
    layout["body"].split_row(Layout(name="left"), Layout(name="right"))
    layout["left"].split_column(
        Layout(name="conn"),
        Layout(name="geo", size=6),
    )
    layout["right"].split_column(
        Layout(name="lat", size=8),
        Layout(name="bw", size=8),
    )
    layout["header"].update(panel_header(state.plat))
    layout["conn"].update(panel_connection(state.conn))
    layout["geo"].update(panel_geoip(state.geo))
    layout["lat"].update(panel_latency(state.gw_pings, state.net_pings))
    layout["bw"].update(panel_bandwidth(state.rx_hist, state.tx_hist))
    layout["footer"].update(panel_devices(state.devs))
    return layout


def run_dashboard(refresh: float = 1.0) -> int:
    plat = detect_platform()
    state = DashState(plat=plat)
    state.conn = get_connection_info(plat)
    pool = ThreadPoolExecutor(max_workers=4)
    fut_geo = pool.submit(get_geoip)
    fut_lan = None
    last_lan = 0.0
    tick_count = 0
    try:
        with Live(
            build_layout(state),
            console=console,
            refresh_per_second=4,
            screen=True,
        ) as live:
            while True:
                tick_count += 1
                now = time.time()
                if tick_count % 5 == 0:
                    state.conn = get_connection_info(plat)
                gw_host = state.conn.gateway
                fut_gw = pool.submit(ping_once, gw_host) if gw_host else None
                fut_net = pool.submit(ping_once, "1.1.1.1")
                state.gw_pings.append(fut_gw.result() if fut_gw else None)
                state.net_pings.append(fut_net.result())
                bw = read_bandwidth(state.conn.iface)
                if bw:
                    state.rx_hist.append(bw[0])
                    state.tx_hist.append(bw[1])
                if fut_geo is not None and fut_geo.done():
                    state.geo = fut_geo.result()
                    fut_geo = None
                if fut_lan is not None and fut_lan.done():
                    result = fut_lan.result()
                    if result:
                        state.devs = result
                    fut_lan = None
                if fut_lan is None and now - last_lan > 30:
                    subnet = subnet_from_ip(state.conn.ip)
                    fut_lan = pool.submit(discover_lan, plat, subnet)
                    last_lan = now
                live.update(build_layout(state))
                time.sleep(refresh)
    except KeyboardInterrupt:
        pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return 0


# =============================================================================
#  ONE-SHOT COMMANDS
# =============================================================================
def print_banner() -> None:
    console.print(Text(Theme.BANNER, style=Theme.PRIMARY))
    console.print(
        Text(f"  v{__version__}  —  network observability for Termux\n",
             style=Theme.DIM)
    )


def cmd_doctor() -> int:
    print_banner()
    plat = detect_platform()
    table = Table(
        title="Capability Check", box=box.ROUNDED,
        border_style=Theme.BORDER, title_style=Theme.PRIMARY,
    )
    table.add_column("Check", style="cyan", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Why it matters", style="dim")

    def row(name: str, ok: bool, note: str) -> None:
        status = "[green]OK[/]" if ok else "[red]MISSING[/]"
        table.add_row(name, status, note)

    row("Termux environment", plat.is_termux, "PREFIX env detected")
    row("Root", plat.is_root, "optional; unlocks low-level WiFi tooling")
    row("Termux:API CLI", plat.has_termux_api,
        "REQUIRED for SSID/BSSID/AP scan  — `pkg install termux-api` + Termux:API app")
    row("nmap", plat.has_nmap, "richer LAN device discovery — `pkg install nmap`")
    row("ip (iproute2)", plat.has_ip, "core network info — `pkg install iproute2`")
    row("traceroute", plat.has_traceroute, "path diagnostics — `pkg install traceroute`")
    row("dig", plat.has_dig, "DNS health — `pkg install dnsutils`")
    row("curl", plat.has_curl, "diagnostics fallback — `pkg install curl`")
    row("speedtest", plat.has_speedtest, "richer speed test — `pip install speedtest-cli`")
    row("rich (TUI)", True, "installed")
    console.print(table)

    conn = get_connection_info(plat)
    info_t = Table(
        title="Detected interface", box=box.SIMPLE,
        border_style=Theme.BORDER, title_style=Theme.PRIMARY,
    )
    info_t.add_column("Field", style="cyan")
    info_t.add_column("Value")
    for k, v in (
        ("iface", conn.iface), ("ip", conn.ip), ("mac", conn.mac),
        ("gateway", conn.gateway), ("rssi", conn.rssi),
        ("dns", ", ".join(conn.dns) if conn.dns else None),
    ):
        info_t.add_row(k, str(v) if v is not None else "[dim]—[/]")
    console.print(info_t)
    return 0


def cmd_info() -> int:
    print_banner()
    plat = detect_platform()
    console.print(panel_connection(get_connection_info(plat)))
    return 0


def cmd_scan() -> int:
    print_banner()
    plat = detect_platform()
    if not plat.has_termux_api:
        console.print(Panel(
            Text.from_markup(
                "[red]Termux:API is not installed.[/]\n"
                "AP scanning requires it.\n\n"
                "[cyan]Install:[/]\n"
                "  pkg install termux-api\n"
                "  + install the [bold]Termux:API[/] Android app from F-Droid / Play Store"
            ),
            title="[bold]AP scan unavailable[/]",
            border_style="red", box=box.ROUNDED,
        ))
        return 1
    with console.status("[cyan]Scanning nearby APs…[/]"):
        aps = get_scan(plat)
    console.print(panel_aps(aps, plat))
    console.print(panel_channels(aps))
    return 0


def cmd_devices() -> int:
    print_banner()
    plat = detect_platform()
    c = get_connection_info(plat)
    subnet = subnet_from_ip(c.ip)
    label = subnet or "ARP cache"
    with console.status(f"[cyan]Discovering devices on {label}…[/]"):
        devs = discover_lan(plat, subnet)
    with console.status("[cyan]Resolving hostnames…[/]"):
        resolve_hostnames(devs)
    console.print(panel_devices(devs))
    if not plat.has_nmap:
        console.print(
            "[dim]Tip: install nmap for active discovery — `pkg install nmap`[/]"
        )
    return 0


def cmd_ping(host: str = "1.1.1.1", count: int = 30) -> int:
    print_banner()
    history: deque = deque(maxlen=max(count, 30))
    try:
        with Live(refresh_per_second=4, console=console) as live:
            for _ in range(count):
                t = ping_once(host)
                history.append(t)
                vals = [v for v in history if v is not None]
                avg = sum(vals) / len(vals) if vals else None
                lo = min(vals) if vals else None
                hi = max(vals) if vals else None
                loss = (1 - len(vals) / len(history)) * 100
                cur = "down" if t is None else f"{t:.1f} ms"
                col = ("red" if t is None
                       else "green" if t < 30
                       else "yellow" if t < 100
                       else "red")
                body = (
                    f"[cyan]Host[/]    {host}\n"
                    f"[cyan]Last[/]    [{col}]{cur}[/]\n"
                    f"[cyan]Avg[/]     {f'{avg:.1f} ms' if avg is not None else '—'}\n"
                    f"[cyan]Min/Max[/] {f'{lo:.1f} / {hi:.1f} ms' if vals else '—'}\n"
                    f"[cyan]Loss[/]    {loss:.0f}%\n\n"
                    f"[magenta]{sparkline(history, 50)}[/]"
                )
                live.update(Panel(
                    Text.from_markup(body),
                    title=f"[bold]Ping  →  {host}[/]",
                    border_style=Theme.BORDER, box=box.ROUNDED,
                ))
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_ports(host: str, ports_arg: str | None = None) -> int:
    print_banner()
    if ports_arg:
        try:
            ports = [int(p) for p in ports_arg.split(",") if p.strip()]
        except ValueError:
            console.print("[red]Invalid ports list (use e.g. 22,80,443).[/]")
            return 2
    else:
        ports = list(COMMON_PORTS.keys())
    console.print(f"[cyan]Scanning[/] {host}  ({len(ports)} ports)…")
    t0 = time.time()
    results = scan_ports(host, ports)
    elapsed = time.time() - t0
    table = Table(
        title=f"Open ports on {host}",
        box=box.ROUNDED, border_style=Theme.BORDER,
    )
    table.add_column("Port", justify="right")
    table.add_column("Service", style="cyan")
    table.add_column("Banner", style="dim")
    if not results:
        table.add_row("—", "[dim]no open ports detected[/]", "")
    for p, svc, banner in results:
        table.add_row(str(p), svc, banner[:60])
    console.print(table)
    console.print(
        f"[dim]{len(results)} open / {len(ports)} scanned in {fmt_duration(elapsed)}[/]"
    )
    return 0


def cmd_dns(name: str) -> int:
    print_banner()
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", name):
        d = dns_reverse(name)
        body = (
            f"[cyan]IP[/]    {d['ip']}\n"
            f"[cyan]Name[/]  {d['name'] or '[dim]—[/]'}\n"
        )
        if d.get("error"):
            body += f"[red]Error:[/] {d['error']}"
    else:
        d = dns_lookup(name)
        body = (
            f"[cyan]Name[/]       {d['name']}\n"
            f"[cyan]Canonical[/]  {d.get('canonical') or '[dim]—[/]'}\n"
            f"[cyan]Aliases[/]    {', '.join(d.get('aliases') or []) or '[dim]—[/]'}\n"
            f"[cyan]Addresses[/]  {', '.join(d.get('addrs') or []) or '[dim]—[/]'}\n"
        )
        if d.get("error"):
            body += f"[red]Error:[/] {d['error']}"
    console.print(Panel(
        Text.from_markup(body),
        title=f"[bold]DNS  →  {name}[/]",
        border_style=Theme.BORDER, box=box.ROUNDED,
    ))
    plat = detect_platform()
    conn = get_connection_info(plat)
    if conn.dns:
        console.print("\n[cyan]Resolver health:[/]")
        for r in dns_health(conn.dns, host="cloudflare.com"):
            col = "green" if r["ok"] else "red"
            console.print(
                f"  [{col}]{'OK' if r['ok'] else 'FAIL'}[/]  "
                f"{r['resolver']:<16}  {r['ms']:.1f} ms"
            )
    return 0


def cmd_trace(host: str) -> int:
    print_banner()
    if not (has_cmd("traceroute") or has_cmd("tracepath")):
        console.print(Panel(
            Text.from_markup(
                "[red]traceroute / tracepath not installed.[/]\n"
                "[cyan]Install:[/] `pkg install traceroute`"
            ),
            title="[bold]Traceroute unavailable[/]",
            border_style="red", box=box.ROUNDED,
        ))
        return 1
    with console.status(f"[cyan]Tracing route to {host}…[/]"):
        hops = traceroute(host)
    table = Table(
        title=f"Traceroute to {host}",
        box=box.ROUNDED, border_style=Theme.BORDER,
    )
    table.add_column("Hop", justify="right")
    table.add_column("Host")
    table.add_column("RTT", justify="right")
    if not hops:
        table.add_row("—", "[dim]no hops returned[/]", "")
    for h in hops:
        rtt = "[red]*[/]" if h.rtt_ms is None else f"{h.rtt_ms:.1f} ms"
        table.add_row(str(h.n), h.host, rtt)
    console.print(table)
    return 0


def cmd_http(url: str) -> int:
    print_banner()
    with console.status(f"[cyan]Probing {url}…[/]"):
        r = http_probe(url)
    if r.error:
        console.print(Panel(
            Text.from_markup(f"[red]Error:[/] {r.error}"),
            title=f"[bold]{r.url}[/]", border_style="red", box=box.ROUNDED,
        ))
        return 1
    status_col = ("green" if r.status and r.status < 400 else
                  "yellow" if r.status and r.status < 500 else "red")
    body = (
        f"[cyan]URL[/]            {r.url}\n"
        f"[cyan]Status[/]         [{status_col}]{r.status}[/]\n"
        f"[cyan]Time[/]           {r.elapsed_ms:.1f} ms\n"
        f"[cyan]Server[/]         {r.server or '[dim]—[/]'}\n"
        f"[cyan]Content-Type[/]   {r.content_type or '[dim]—[/]'}\n"
        f"[cyan]Length[/]         {r.content_length if r.content_length is not None else '[dim]—[/]'}\n"
    )
    if r.tls_subject or r.tls_issuer:
        body += (
            f"\n[cyan]TLS Subject[/]    {r.tls_subject or '[dim]—[/]'}\n"
            f"[cyan]TLS Issuer[/]     {r.tls_issuer or '[dim]—[/]'}\n"
            f"[cyan]TLS Expires[/]    {r.tls_expires or '[dim]—[/]'}\n"
        )
    console.print(Panel(
        Text.from_markup(body),
        title=f"[bold]HTTP Probe[/]",
        border_style=Theme.BORDER, box=box.ROUNDED,
    ))
    return 0


def cmd_speed() -> int:
    print_banner()
    plat = detect_platform()
    with console.status("[cyan]Running speed test (this can take ~30s)…[/]"):
        r = speedtest_run(plat)
    if "error" in r:
        console.print(f"[red]Speed test failed:[/] {r['error']}")
        return 1
    body = (
        f"[cyan]Method[/]     {r.get('method')}\n"
        f"[cyan]Download[/]   [green]{r.get('download_mbps', 0):.2f} Mbps[/]\n"
    )
    if r.get("upload_mbps") is not None:
        body += f"[cyan]Upload[/]     [magenta]{r['upload_mbps']:.2f} Mbps[/]\n"
    if r.get("ping_ms") is not None:
        body += f"[cyan]Ping[/]       {r['ping_ms']:.1f} ms\n"
    if r.get("server"):
        body += f"[cyan]Server[/]     {r['server']}\n"
    if r.get("bytes"):
        body += f"[dim]({r['bytes']:,} bytes in {r['elapsed_s']:.2f} s)[/]"
    console.print(Panel(
        Text.from_markup(body),
        title="[bold]Speed Test[/]",
        border_style=Theme.BORDER, box=box.ROUNDED,
    ))
    return 0


def cmd_vendor(mac: str) -> int:
    print_banner()
    v = mac_vendor(mac)
    body = (
        f"[cyan]MAC[/]     {mac}\n"
        f"[cyan]Vendor[/]  {v or '[dim]unknown (built-in OUI table is small)[/]'}"
    )
    console.print(Panel(
        Text.from_markup(body),
        title="[bold]MAC Vendor Lookup[/]",
        border_style=Theme.BORDER, box=box.ROUNDED,
    ))
    return 0


def cmd_report(path: str | None) -> int:
    print_banner()
    plat = detect_platform()
    with console.status("[cyan]Building network report…[/]"):
        r = build_report(plat)
    out = path or f"beast-report-{datetime.now():%Y%m%d-%H%M%S}.json"
    with open(out, "w") as f:
        json.dump(r, f, indent=2, default=str)
    console.print(f"[green]Report saved →[/] [white]{os.path.abspath(out)}[/]")
    return 0


def cmd_monitor(interval: float, log_path: str | None) -> int:
    print_banner()
    out = log_path or os.path.expanduser("~/.beast-wifi-monitor.log")
    monitor_loop(interval, out)
    return 0


# =============================================================================
#  INTERACTIVE MENU
# =============================================================================
MENU = [
    ("Connection",  None),
    ("1",  "Live Dashboard"),
    ("2",  "Connection Details"),
    ("3",  "Public IP / ISP / GeoIP"),
    ("Discovery",   None),
    ("4",  "Scan Nearby APs + Channel Congestion"),
    ("5",  "LAN Devices"),
    ("6",  "MAC Vendor Lookup"),
    ("Diagnostics", None),
    ("7",  "Latency Monitor (ping)"),
    ("8",  "Traceroute"),
    ("9",  "Port Scanner"),
    ("10", "DNS Tools"),
    ("11", "HTTP Probe"),
    ("12", "Speed Test"),
    ("Reporting",   None),
    ("13", "Export JSON Report"),
    ("14", "Continuous Monitor (log to file)"),
    ("System",      None),
    ("15", "Doctor (capability check)"),
    ("0",  "Quit"),
]


def render_menu(plat: Platform) -> Panel:
    rows: list[Text] = []
    for key, label in MENU:
        if label is None:
            rows.append(Text.from_markup(f"\n[bold magenta]{key}[/]"))
        else:
            rows.append(Text.from_markup(f"  [bold cyan]{key:>2}[/]   {label}"))
    body = Group(*rows)
    tags = [
        "[green]termux-api[/]" if plat.has_termux_api else "[red]no termux-api[/]",
        "[green]nmap[/]" if plat.has_nmap else "[dim]no nmap[/]",
        "[green]root[/]" if plat.is_root else "[dim]non-root[/]",
    ]
    subtitle = "  ".join(tags)
    return Panel(
        body,
        title=f"[bold]{APP_NAME}[/]  [dim]v{__version__}[/]",
        subtitle=Text.from_markup(subtitle),
        border_style=Theme.BORDER, box=box.ROUNDED,
        padding=(1, 2),
    )


def prompt(msg: str, default: str = "") -> str:
    """Markup-aware input prompt. Returns the trimmed input or default."""
    try:
        v = console.input(f"\n{msg} ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return default
    return v or default


def run_menu() -> int:
    plat = detect_platform()
    while True:
        clear_screen()
        console.print(Text(Theme.BANNER, style=Theme.PRIMARY))
        console.print(render_menu(plat))
        choice = prompt("[bold cyan]choose[/]>", "").strip()

        if choice in ("0", "q", "Q", "quit", "exit"):
            console.print(f"\n[{Theme.PRIMARY}]{APP_NAME}[/] — bye. 73.\n")
            return 0
        if not choice:
            continue

        try:
            if choice == "1":
                run_dashboard()
            elif choice == "2":
                clear_screen(); cmd_info(); pause()
            elif choice == "3":
                clear_screen(); print_banner()
                with console.status("[cyan]Fetching public IP / ISP info…[/]"):
                    g = get_geoip()
                console.print(panel_geoip(g)); pause()
            elif choice == "4":
                clear_screen(); cmd_scan(); pause()
            elif choice == "5":
                clear_screen(); cmd_devices(); pause()
            elif choice == "6":
                mac = prompt("MAC address (e.g. F0:18:98:11:22:33):")
                if mac:
                    clear_screen(); cmd_vendor(mac); pause()
            elif choice == "7":
                host = prompt("host to ping [default 1.1.1.1]:", "1.1.1.1")
                cnt = prompt("how many pings [default 30]:", "30")
                try:
                    n = max(5, int(cnt))
                except ValueError:
                    n = 30
                clear_screen(); cmd_ping(host, n); pause()
            elif choice == "8":
                host = prompt("host to traceroute [default 1.1.1.1]:", "1.1.1.1")
                clear_screen(); cmd_trace(host); pause()
            elif choice == "9":
                host = prompt("host or IP to scan:")
                if host:
                    ports = prompt("ports (blank = top common):", "")
                    clear_screen(); cmd_ports(host, ports or None); pause()
            elif choice == "10":
                name = prompt("hostname or IP:")
                if name:
                    clear_screen(); cmd_dns(name); pause()
            elif choice == "11":
                url = prompt("URL [example: https://example.com]:")
                if url:
                    clear_screen(); cmd_http(url); pause()
            elif choice == "12":
                clear_screen(); cmd_speed(); pause()
            elif choice == "13":
                path = prompt("output file [blank = auto]:", "")
                clear_screen(); cmd_report(path or None); pause()
            elif choice == "14":
                sec = prompt("interval seconds [default 30]:", "30")
                path = prompt("log file [blank = ~/.beast-wifi-monitor.log]:", "")
                try:
                    s = max(5.0, float(sec))
                except ValueError:
                    s = 30.0
                clear_screen()
                cmd_monitor(s, path or None)
                pause()
            elif choice == "15":
                clear_screen(); cmd_doctor(); pause()
            else:
                console.print(f"[red]unknown option:[/] {choice}")
                time.sleep(0.7)
        except KeyboardInterrupt:
            # Return to menu cleanly when the user Ctrl-C's a sub-screen.
            continue
        except Exception as e:
            console.print(f"\n[red]error:[/] {e}")
            pause()


# =============================================================================
#  CLI
# =============================================================================
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="beast-wifi",
        description=f"{APP_NAME} v{__version__} — professional WiFi monitor for Termux",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python beast_wifi.py                 # interactive menu\n"
            "  python beast_wifi.py dashboard       # full live TUI\n"
            "  python beast_wifi.py info\n"
            "  python beast_wifi.py scan\n"
            "  python beast_wifi.py devices\n"
            "  python beast_wifi.py ping 8.8.8.8\n"
            "  python beast_wifi.py ports 192.168.1.1\n"
            "  python beast_wifi.py dns example.com\n"
            "  python beast_wifi.py trace 1.1.1.1\n"
            "  python beast_wifi.py http https://example.com\n"
            "  python beast_wifi.py speed\n"
            "  python beast_wifi.py vendor F0:18:98:00:00:00\n"
            "  python beast_wifi.py report\n"
            "  python beast_wifi.py monitor 30\n"
            "  python beast_wifi.py doctor\n"
        ),
    )
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")

    sub.add_parser("menu", help="interactive menu (default)")
    sub.add_parser("dashboard", help="live TUI dashboard")
    sub.add_parser("info", help="connection details")
    sub.add_parser("scan", help="nearby APs + channel congestion")
    sub.add_parser("devices", help="LAN device discovery")
    sub.add_parser("doctor", help="capability / dependency report")
    sub.add_parser("speed", help="speed test")

    pp = sub.add_parser("ping", help="rolling latency monitor")
    pp.add_argument("host", nargs="?", default="1.1.1.1")
    pp.add_argument("-n", "--count", type=int, default=30)

    sp = sub.add_parser("ports", help="common-port scanner")
    sp.add_argument("host")
    sp.add_argument("--ports", help="comma-separated list, e.g. 22,80,443")

    dp = sub.add_parser("dns", help="DNS lookup (forward or reverse)")
    dp.add_argument("name")

    tp = sub.add_parser("trace", help="traceroute to a host")
    tp.add_argument("host")

    hp = sub.add_parser("http", help="HTTP/HTTPS probe")
    hp.add_argument("url")

    vp = sub.add_parser("vendor", help="MAC vendor lookup (built-in OUI table)")
    vp.add_argument("mac")

    rp = sub.add_parser("report", help="export JSON snapshot")
    rp.add_argument("path", nargs="?")

    mp = sub.add_parser("monitor", help="continuous logger -> file")
    mp.add_argument("interval", nargs="?", type=float, default=30)
    mp.add_argument("--log", help="log file path")

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cmd = args.cmd or "menu"
    try:
        if cmd == "menu":
            return run_menu()
        if cmd == "dashboard":
            return run_dashboard()
        if cmd == "info":
            return cmd_info()
        if cmd == "scan":
            return cmd_scan()
        if cmd == "devices":
            return cmd_devices()
        if cmd == "ping":
            return cmd_ping(args.host, args.count)
        if cmd == "ports":
            return cmd_ports(args.host, getattr(args, "ports", None))
        if cmd == "dns":
            return cmd_dns(args.name)
        if cmd == "trace":
            return cmd_trace(args.host)
        if cmd == "http":
            return cmd_http(args.url)
        if cmd == "speed":
            return cmd_speed()
        if cmd == "vendor":
            return cmd_vendor(args.mac)
        if cmd == "report":
            return cmd_report(getattr(args, "path", None))
        if cmd == "monitor":
            return cmd_monitor(args.interval, getattr(args, "log", None))
        if cmd == "doctor":
            return cmd_doctor()
    except KeyboardInterrupt:
        return 130
    build_parser().print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
