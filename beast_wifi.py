#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BEAST-WiFi
==========
A professional, single-file WiFi & network monitor for Termux.

Designed for non-rooted Termux. Works without the Termux:API app, and
gracefully unlocks more features when these are present:

    pkg install termux-api      # + install Termux:API Android app
    pkg install nmap iproute2
    pip install rich

Quick start
-----------
    pip install rich
    python beast_wifi.py             # live TUI dashboard (default)
    python beast_wifi.py info        # one-shot connection details
    python beast_wifi.py scan        # nearby APs (needs termux-api)
    python beast_wifi.py devices     # LAN device discovery
    python beast_wifi.py ping        # rolling latency monitor
    python beast_wifi.py doctor      # capability / dependency report

Press Ctrl+C any time to exit the dashboard cleanly.

This tool is for monitoring your OWN network. It does not perform
deauthentication, packet injection, handshake capture, or any active
attacks. It is a defensive observability tool.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable

try:
    from rich import box
    from rich.align import Align
    from rich.console import Console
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
__version__ = "0.1.0"
APP_NAME = "BEAST-WiFi"
console = Console()


# =============================================================================
#  THEME
# =============================================================================
class Theme:
    """Single source of truth for colors / glyphs across the app."""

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
    """Map RSSI dBm to a semantic color."""
    if rssi is None:
        return Theme.DIM
    if rssi >= -55:
        return Theme.OK
    if rssi >= -70:
        return Theme.WARN
    return Theme.CRIT


def signal_bars(rssi: int | None, width: int = 12) -> str:
    """Render an RSSI value as a textual signal bar."""
    if rssi is None:
        return "─" * width
    pct = max(0.0, min(1.0, (rssi + 90) / 60.0))  # -90 dBm..-30 dBm  ->  0..1
    filled = int(round(pct * width))
    return "▮" * filled + "▯" * (width - filled)


def sparkline(values: Iterable[float], width: int = 30) -> str:
    """Render a sequence of numbers as a unicode sparkline."""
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


def humansize(n: float) -> str:
    """Format a byte/sec value with sensible units."""
    for u in ("B/s", "KB/s", "MB/s", "GB/s"):
        if n < 1024:
            return f"{n:6.1f} {u}"
        n /= 1024
    return f"{n:6.1f} TB/s"


# =============================================================================
#  SHELL HELPERS
# =============================================================================
def run(cmd: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    """Run a subprocess, never raise. Returns (returncode, stdout, stderr)."""
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:  # pragma: no cover - defensive
        return 1, "", str(e)


def has_cmd(name: str) -> bool:
    return shutil.which(name) is not None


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


def detect_platform() -> Platform:
    return Platform(
        is_termux="com.termux" in os.environ.get("PREFIX", ""),
        is_root=(hasattr(os, "geteuid") and os.geteuid() == 0),
        has_termux_api=has_cmd("termux-wifi-connectioninfo"),
        has_nmap=has_cmd("nmap"),
        has_ip=has_cmd("ip"),
        has_speedtest=has_cmd("speedtest-cli") or has_cmd("speedtest"),
    )


# =============================================================================
#  NETWORK INFO
# =============================================================================
@dataclass
class ConnectionInfo:
    ssid: str | None = None
    bssid: str | None = None
    iface: str | None = None
    ip: str | None = None
    mac: str | None = None
    rssi: int | None = None        # dBm
    link_speed: int | None = None  # Mbps
    frequency: int | None = None   # MHz
    gateway: str | None = None
    dns: list[str] = field(default_factory=list)


def get_connection_info(plat: Platform) -> ConnectionInfo:
    """Best-effort current-connection snapshot.

    Strategy:
      1. Termux:API if available  -> richest (SSID, BSSID, RSSI, freq, link speed).
      2. `ip addr` / `ip route`   -> always-available basics (iface, IP, MAC, gw).
      3. /proc/net/wireless       -> RSSI fallback when readable.
      4. /etc/resolv.conf         -> DNS resolvers.
    """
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


# ----- AP scan ---------------------------------------------------------------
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
    if 5955 <= freq <= 7115:  # 6 GHz / Wi-Fi 6E
        return (freq - 5950) // 5
    return 0


# ----- Ping ------------------------------------------------------------------
def ping_once(host: str, timeout: int = 1) -> float | None:
    """Return one-shot RTT (ms) or None on loss/error."""
    rc, out, _ = run(
        ["ping", "-c", "1", "-W", str(timeout), host],
        timeout=timeout + 1.5,
    )
    if rc != 0:
        return None
    m = re.search(r"time[=<]([\d.]+)\s*ms", out)
    return float(m.group(1)) if m else None


# ----- LAN discovery ---------------------------------------------------------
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
    rc, out, _ = run(["nmap", "-sn", "-n", subnet], timeout=90)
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
            return devs
    return lan_devices_arp()


def subnet_from_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


# ----- Public IP / GeoIP -----------------------------------------------------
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


# ----- Bandwidth -------------------------------------------------------------
def read_bandwidth(iface: str | None) -> tuple[int, int] | None:
    """Return (rx_bytes, tx_bytes) for iface from /proc/net/dev."""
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
        rows.append(("Freq", f"{c.frequency} MHz  (ch {freq_to_channel(c.frequency)})"))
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
        body = (
            f"[cyan]Public IP[/]  {g.ip or '[dim]—[/]'}\n"
            f"[cyan]ISP[/]        {g.org or '[dim]—[/]'}\n"
            f"[cyan]Location[/]   {', '.join(p for p in (g.city, g.region, g.country) if p) or '[dim]—[/]'}"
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
    for d in devs[:20]:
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
    table.add_column("Signal", justify="right")
    table.add_column("Security", style="magenta")

    if not aps:
        msg = (
            "[red]Termux:API not installed.[/]  Install with `pkg install termux-api`"
            " plus the Termux:API Android app to enable AP scanning."
            if not plat.has_termux_api
            else "[dim]no APs visible yet[/]"
        )
        table.add_row(msg, "", "", "", "")
    for a in aps[:20]:
        col = signal_color(a.rssi)
        table.add_row(
            a.ssid,
            a.bssid,
            str(a.channel),
            f"[{col}]{a.rssi} dBm[/]",
            (a.security or "")[:28],
        )
    return Panel(
        table,
        title=f"[bold]Nearby APs ({len(aps)})[/]",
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
        Layout(name="footer", size=12),
    )
    layout["body"].split_row(
        Layout(name="left"),
        Layout(name="right"),
    )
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

                # Refresh static-ish info every ~5s
                if tick_count % 5 == 0:
                    state.conn = get_connection_info(plat)

                # Concurrent pings (so a missing host doesn't block the loop)
                gw_host = state.conn.gateway
                fut_gw = pool.submit(ping_once, gw_host) if gw_host else None
                fut_net = pool.submit(ping_once, "1.1.1.1")
                state.gw_pings.append(fut_gw.result() if fut_gw else None)
                state.net_pings.append(fut_net.result())

                # Bandwidth tick
                bw = read_bandwidth(state.conn.iface)
                if bw:
                    state.rx_hist.append(bw[0])
                    state.tx_hist.append(bw[1])

                # GeoIP (one-shot)
                if fut_geo is not None and fut_geo.done():
                    state.geo = fut_geo.result()
                    fut_geo = None

                # LAN scan every 30s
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

    console.print(f"\n[{Theme.PRIMARY}]{APP_NAME}[/] exited cleanly. 73.\n")
    return 0


# =============================================================================
#  ONE-SHOT SUBCOMMANDS
# =============================================================================
def print_banner() -> None:
    console.print(Text(Theme.BANNER, style=Theme.PRIMARY))
    console.print(
        Text(f"  v{__version__}  —  network observability for Termux\n", style=Theme.DIM)
    )


def cmd_doctor() -> int:
    print_banner()
    plat = detect_platform()

    table = Table(
        title="Capability Check",
        box=box.ROUNDED,
        border_style=Theme.BORDER,
        title_style=Theme.PRIMARY,
    )
    table.add_column("Check", style="cyan", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Why it matters", style="dim")

    def row(name: str, ok: bool, note: str) -> None:
        status = "[green]OK[/]" if ok else "[red]MISSING[/]"
        table.add_row(name, status, note)

    row("Termux environment", plat.is_termux, "PREFIX env detected")
    row("Root", plat.is_root, "optional; unlocks low-level WiFi tooling")
    row(
        "Termux:API CLI",
        plat.has_termux_api,
        "REQUIRED for SSID/BSSID/AP scan  — `pkg install termux-api` + Termux:API Android app",
    )
    row("nmap", plat.has_nmap, "richer LAN device discovery — `pkg install nmap`")
    row("ip (iproute2)", plat.has_ip, "core network info — `pkg install iproute2`")
    row("speedtest", plat.has_speedtest, "optional — `pip install speedtest-cli`")
    row("rich (TUI)", True, "installed")

    console.print(table)

    conn = get_connection_info(plat)
    info_t = Table(
        title="Detected interface",
        box=box.SIMPLE,
        border_style=Theme.BORDER,
        title_style=Theme.PRIMARY,
    )
    info_t.add_column("Field", style="cyan")
    info_t.add_column("Value")
    for k, v in (
        ("iface", conn.iface),
        ("ip", conn.ip),
        ("mac", conn.mac),
        ("gateway", conn.gateway),
        ("rssi", conn.rssi),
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
        console.print(
            Panel(
                Text.from_markup(
                    "[red]Termux:API is not installed.[/]\n"
                    "AP scanning requires it.\n\n"
                    "[cyan]Install:[/]\n"
                    "  pkg install termux-api\n"
                    "  + install the [bold]Termux:API[/] Android app from F-Droid / Play Store"
                ),
                title="[bold]AP scan unavailable[/]",
                border_style="red",
                box=box.ROUNDED,
            )
        )
        return 1
    with console.status("[cyan]Scanning nearby APs…[/]"):
        aps = get_scan(plat)
    console.print(panel_aps(aps, plat))
    return 0


def cmd_devices() -> int:
    print_banner()
    plat = detect_platform()
    c = get_connection_info(plat)
    subnet = subnet_from_ip(c.ip)
    label = subnet or "ARP cache"
    with console.status(f"[cyan]Discovering devices on {label}…[/]"):
        devs = discover_lan(plat, subnet)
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
                col = (
                    "red" if t is None
                    else "green" if t < 30
                    else "yellow" if t < 100
                    else "red"
                )
                body = (
                    f"[cyan]Host[/]    {host}\n"
                    f"[cyan]Last[/]    [{col}]{cur}[/]\n"
                    f"[cyan]Avg[/]     {f'{avg:.1f} ms' if avg is not None else '—'}\n"
                    f"[cyan]Min/Max[/] {f'{lo:.1f} / {hi:.1f} ms' if vals else '—'}\n"
                    f"[cyan]Loss[/]    {loss:.0f}%\n\n"
                    f"[magenta]{sparkline(history, 50)}[/]"
                )
                live.update(
                    Panel(
                        Text.from_markup(body),
                        title=f"[bold]Ping  →  {host}[/]",
                        border_style=Theme.BORDER,
                        box=box.ROUNDED,
                    )
                )
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    return 0


# =============================================================================
#  ENTRY POINT
# =============================================================================
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="beast-wifi",
        description=f"{APP_NAME} v{__version__} — professional WiFi monitor for Termux",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python beast_wifi.py                 # full live dashboard\n"
            "  python beast_wifi.py info            # one-shot connection info\n"
            "  python beast_wifi.py devices         # discover LAN devices\n"
            "  python beast_wifi.py ping 8.8.8.8    # rolling latency monitor\n"
            "  python beast_wifi.py doctor          # capability/dependency report\n"
        ),
    )
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")

    sub.add_parser("dashboard", help="live TUI dashboard (default)")
    sub.add_parser("info", help="show current connection details")
    sub.add_parser("scan", help="list nearby access points (needs termux-api)")
    sub.add_parser("devices", help="discover devices on your LAN")
    sub.add_parser("doctor", help="environment & dependency diagnostics")

    pp = sub.add_parser("ping", help="rolling latency monitor")
    pp.add_argument("host", nargs="?", default="1.1.1.1", help="host to ping (default: 1.1.1.1)")
    pp.add_argument("-n", "--count", type=int, default=30, help="number of pings (default: 30)")

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    cmd = args.cmd or "dashboard"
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
    if cmd == "doctor":
        return cmd_doctor()

    build_parser().print_help()
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
