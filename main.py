#!/usr/bin/env python3

from __future__ import annotations

import argparse
import sys
import os

from netmonitor.core.sniffer import PacketSniffer
from netmonitor.core.classifier import ProtocolClassifier
from netmonitor.core.anomaly import AnomalyDetector


BANNER = r"""
 ╔═══════════════════════════════════════════════════════════╗
 ║                                                           ║
 ║    ███╗   ██╗███████╗████████╗███╗   ███╗ ██████╗ ███╗   ║
 ║    ████╗  ██║██╔════╝╚══██╔══╝████╗ ████║██╔═══██╗████╗  ║
 ║    ██╔██╗ ██║█████╗     ██║   ██╔████╔██║██║   ██║██╔██╗ ║
 ║    ██║╚██╗██║██╔══╝     ██║   ██║╚██╔╝██║██║   ██║██║╚██╗║
 ║    ██║ ╚████║███████╗   ██║   ██║ ╚═╝ ██║╚██████╔╝██║ ╚█║
 ║    ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝     ╚═╝ ╚═════╝ ╚═╝  ║
 ║                                                           ║
 ║     Network Monitoring & Packet Analyzer                  ║
 ║     ─────────────────────────────────────                  ║
 ╚═══════════════════════════════════════════════════════════╝
"""


def _print_banner():
    print("\033[96m" + BANNER + "\033[0m")


def _choose_ui() -> str:
    print("  Choose your dashboard interface:\n")
    print("    [1]  🖥️  CLI  – Rich terminal dashboard (no browser needed)")
    print("    [2]  🌐  Web  – Browser-based dashboard (Flask + real-time charts)")
    print()
    while True:
        choice = input("  Enter 1 or 2 ▸ ").strip()
        if choice in ("1", "cli", "CLI"):
            return "cli"
        if choice in ("2", "web", "Web", "WEB"):
            return "web"
        print("  ⚠  Please enter 1 or 2.")


def _choose_interface(sniffer: PacketSniffer) -> str | None:
    ifaces = sniffer.list_interfaces()
    if not ifaces:
        print("  ⚠  Could not enumerate interfaces – using default.\n")
        return None

    print("\n  Available network interfaces:\n")
    for i, name in enumerate(ifaces, 1):
        print(f"    [{i}]  {name}")
    print(f"    [0]  All interfaces (default)\n")

    while True:
        raw = input("  Select interface ▸ ").strip()
        if raw in ("", "0"):
            return None
        try:
            idx = int(raw) - 1
            if 0 <= idx < len(ifaces):
                return ifaces[idx]
        except ValueError:
            if raw in ifaces:
                return raw
        print("  ⚠  Invalid selection, try again.")


def _build_pipeline(interface: str | None, bpf_filter: str):
    sniffer = PacketSniffer(interface=interface, bpf_filter=bpf_filter)
    classifier = ProtocolClassifier()
    detector = AnomalyDetector()

    def on_packet(rec):
        classifier.classify(rec)
        detector.feed(rec)

    sniffer.register_callback(on_packet)
    return sniffer, classifier, detector


def main():
    parser = argparse.ArgumentParser(description="NetMonitor – Network Packet Analyzer")
    parser.add_argument("--ui", choices=["cli", "web"], default=None,
                        help="Dashboard mode: cli or web")
    parser.add_argument("--iface", default=None, help="Network interface")
    parser.add_argument("--filter", default="", help="BPF filter expression")
    parser.add_argument("--port", type=int, default=5000, help="Web UI port")
    parser.add_argument("--list-ifaces", action="store_true",
                        help="List interfaces and exit")
    args = parser.parse_args()

    _print_banner()

    if args.list_ifaces:
        for name in PacketSniffer.list_interfaces():
            print(f"  • {name}")
        return

    ui_mode = args.ui or _choose_ui()

    temp_sniffer = PacketSniffer()
    interface = args.iface
    if interface is None and args.ui is None:
        interface = _choose_interface(temp_sniffer)

    sniffer, classifier, detector = _build_pipeline(interface, args.filter)

    if os.name == "nt":
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print("\n  ⚠  Warning: Not running as Administrator.")
            print("     Packet capture may fail. Re-run with elevated privileges.\n")
    elif os.geteuid() != 0:
        print("\n  ⚠  Warning: Not running as root. Packet capture may fail.\n")

    sniffer.start()
    print(f"\n  ✓ Sniffer started on {'all interfaces' if not interface else interface}")
    print(f"  ✓ BPF filter: {args.filter or '(none)'}")
    print(f"  ✓ Dashboard: {ui_mode.upper()}\n")

    if ui_mode == "cli":
        from netmonitor.ui.cli_dashboard import run_cli_dashboard
        run_cli_dashboard(sniffer, classifier, detector)
    else:
        from netmonitor.ui.web.app import run_web_dashboard
        run_web_dashboard(sniffer, classifier, detector, port=args.port)


if __name__ == "__main__":
    main()
