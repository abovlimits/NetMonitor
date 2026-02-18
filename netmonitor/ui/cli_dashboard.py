from __future__ import annotations

import time
import threading
from datetime import datetime
from typing import TYPE_CHECKING

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.align import Align
from rich import box

if TYPE_CHECKING:
    from netmonitor.core.sniffer import PacketSniffer
    from netmonitor.core.classifier import ProtocolClassifier
    from netmonitor.core.anomaly import AnomalyDetector


_PROTO_COLORS = {
    "TCP": "cyan",
    "UDP": "green",
    "HTTP": "bright_yellow",
    "HTTPS": "yellow",
    "DNS": "magenta",
    "ICMP": "blue",
    "ARP": "red",
    "SSH": "bright_cyan",
    "TLS": "dark_orange",
    "FTP": "bright_green",
    "SMTP": "bright_magenta",
    "OTHER": "white",
}

_SEV_COLORS = {
    "LOW": "bright_blue",
    "MEDIUM": "yellow",
    "HIGH": "bright_red",
    "CRITICAL": "bold red on white",
}


def _proto_color(proto: str) -> str:
    return _PROTO_COLORS.get(proto.upper(), "white")


def _sev_color(sev: str) -> str:
    return _SEV_COLORS.get(sev.upper(), "white")


def _make_layout() -> Layout:
    layout = Layout(name="root")
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body", ratio=1),
        Layout(name="footer", size=3),
    )
    layout["body"].split_row(
        Layout(name="left", ratio=2),
        Layout(name="right", ratio=1),
    )
    layout["left"].split_column(
        Layout(name="packets", ratio=3),
        Layout(name="alerts", ratio=2),
    )
    layout["right"].split_column(
        Layout(name="stats", ratio=1),
        Layout(name="protocols", ratio=1),
    )
    return layout


def _header_panel(start_time: float) -> Panel:
    elapsed = time.time() - start_time
    h, m, s = int(elapsed // 3600), int(elapsed % 3600 // 60), int(elapsed % 60)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    title = Text("  NETMONITOR  ", style="bold white on blue")
    subtitle = Text(
        f"  {now}  |  uptime {h:02d}:{m:02d}:{s:02d}  ",
        style="bright_white",
    )
    return Panel(
        Align.center(title + Text("  ") + subtitle),
        style="blue",
        box=box.HEAVY,
    )


def _stats_panel(sniffer: "PacketSniffer") -> Panel:
    stats = sniffer.get_stats()
    tbl = Table(show_header=False, box=None, padding=(0, 1))
    tbl.add_column("Key", style="bold bright_white", min_width=14)
    tbl.add_column("Value", justify="right", style="bright_green")

    tbl.add_row("Total Packets", f"{stats['total_packets']:,}")
    tbl.add_row("Total Bytes", _human_bytes(stats["total_bytes"]))
    pps = _estimate_pps(sniffer)
    tbl.add_row("Packets/sec", f"~{pps:,.0f}")
    tbl.add_row("─" * 14, "─" * 10)
    tbl.add_row("TCP", f"{stats['tcp']:,}")
    tbl.add_row("UDP", f"{stats['udp']:,}")
    tbl.add_row("ICMP", f"{stats['icmp']:,}")
    tbl.add_row("DNS", f"{stats['dns']:,}")
    tbl.add_row("HTTP", f"{stats['http']:,}")
    tbl.add_row("HTTPS", f"{stats['https']:,}")
    tbl.add_row("ARP", f"{stats['arp']:,}")
    tbl.add_row("Other", f"{stats['other']:,}")

    return Panel(tbl, title="[bold]Statistics[/bold]", border_style="bright_blue")


def _protocol_panel(classifier: "ProtocolClassifier") -> Panel:
    dist = classifier.get_distribution()
    if not dist:
        return Panel("[dim]Waiting for traffic…[/dim]", title="[bold]Protocols[/bold]",
                     border_style="bright_magenta")
    total = sum(dist.values()) or 1
    top = sorted(dist.items(), key=lambda kv: kv[1], reverse=True)[:12]

    lines: list[Text] = []
    for proto, count in top:
        pct = count / total * 100
        bar_len = int(pct / 100 * 20)
        bar = "█" * bar_len + "░" * (20 - bar_len)
        color = _proto_color(proto)
        line = Text()
        line.append(f"{proto:<12}", style=f"bold {color}")
        line.append(f" {bar} ", style=color)
        line.append(f"{pct:5.1f}%  ({count:,})", style="bright_white")
        lines.append(line)

    content = Text("\n").join(lines)
    return Panel(content, title="[bold]Protocol Distribution[/bold]",
                 border_style="bright_magenta")


def _packets_panel(sniffer: "PacketSniffer") -> Panel:
    packets = sniffer.get_recent(25)

    tbl = Table(box=box.SIMPLE_HEAVY, show_lines=False, padding=(0, 1), expand=True)
    tbl.add_column("Time", style="dim", width=10)
    tbl.add_column("Source", min_width=16)
    tbl.add_column("Destination", min_width=16)
    tbl.add_column("Proto", width=8)
    tbl.add_column("Len", justify="right", width=7)
    tbl.add_column("Info", ratio=1)

    for pkt in reversed(packets):
        ts_str = datetime.fromtimestamp(pkt.timestamp).strftime("%H:%M:%S")
        src = f"{pkt.src_ip}:{pkt.src_port}" if pkt.src_port else pkt.src_ip
        dst = f"{pkt.dst_ip}:{pkt.dst_port}" if pkt.dst_port else pkt.dst_ip
        color = _proto_color(pkt.protocol)
        tbl.add_row(
            ts_str,
            Text(src, style="bright_white"),
            Text(dst, style="bright_white"),
            Text(pkt.protocol, style=f"bold {color}"),
            str(pkt.length),
            Text(pkt.info[:50], style="dim"),
        )

    return Panel(tbl, title="[bold]Live Packets[/bold]", border_style="bright_cyan")


def _alerts_panel(detector: "AnomalyDetector") -> Panel:
    alerts = detector.get_alerts(15)
    if not alerts:
        return Panel(
            Align.center(Text("No anomalies detected", style="dim green")),
            title="[bold]Anomaly Alerts[/bold]",
            border_style="bright_red",
        )

    tbl = Table(box=box.SIMPLE, expand=True, show_lines=False, padding=(0, 1))
    tbl.add_column("Time", width=10, style="dim")
    tbl.add_column("Sev", width=8)
    tbl.add_column("Category", width=14)
    tbl.add_column("Source", width=16)
    tbl.add_column("Message", ratio=1)

    for a in reversed(alerts):
        ts_str = datetime.fromtimestamp(a.timestamp).strftime("%H:%M:%S")
        sev_style = _sev_color(a.severity)
        tbl.add_row(
            ts_str,
            Text(a.severity, style=sev_style),
            a.category,
            a.source_ip,
            a.message,
        )

    sev_counts = detector.alert_count_by_severity()
    badge = Text(" ")
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        c = sev_counts.get(s, 0)
        if c:
            badge.append(f" {s}:{c} ", style=_sev_color(s))

    return Panel(tbl, title="[bold]Anomaly Alerts[/bold]" + str(badge),
                 border_style="bright_red")


def _footer_panel() -> Panel:
    return Panel(
        Align.center(
            Text("  Press Ctrl+C to stop  |  Running as administrator is recommended  ",
                 style="dim white")
        ),
        style="dim",
        box=box.ROUNDED,
    )


def _human_bytes(b: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024:
            return f"{b:,.1f} {unit}"
        b /= 1024
    return f"{b:,.1f} PB"


_pps_last: dict = {"ts": 0.0, "count": 0, "pps": 0.0}


def _estimate_pps(sniffer: "PacketSniffer") -> float:
    now = time.time()
    total = sniffer.get_stats()["total_packets"]
    elapsed = now - _pps_last["ts"]
    if elapsed >= 1.0:
        _pps_last["pps"] = (total - _pps_last["count"]) / elapsed
        _pps_last["ts"] = now
        _pps_last["count"] = total
    return _pps_last["pps"]


def run_cli_dashboard(
    sniffer: "PacketSniffer",
    classifier: "ProtocolClassifier",
    detector: "AnomalyDetector",
) -> None:
    console = Console()
    layout = _make_layout()
    start_time = time.time()

    console.clear()

    try:
        with Live(layout, console=console, refresh_per_second=4, screen=True):
            while True:
                layout["header"].update(_header_panel(start_time))
                layout["stats"].update(_stats_panel(sniffer))
                layout["protocols"].update(_protocol_panel(classifier))
                layout["packets"].update(_packets_panel(sniffer))
                layout["alerts"].update(_alerts_panel(detector))
                layout["footer"].update(_footer_panel())
                time.sleep(0.25)
    except KeyboardInterrupt:
        sniffer.stop()
        console.print("\n[bold yellow]Capture stopped.[/bold yellow]")
