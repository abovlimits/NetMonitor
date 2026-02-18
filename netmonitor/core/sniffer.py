from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from queue import Queue
from typing import Callable, Deque, Dict, List, Optional

from scapy.all import IP, TCP, UDP, ICMP, DNS, ARP, Raw, sniff, conf, get_if_list  # type: ignore[attr-defined]


@dataclass
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    length: int = 0
    info: str = ""
    flags: str = ""
    raw_summary: str = ""


class PacketSniffer:

    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: str = "",
        max_history: int = 5_000,
    ):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.packet_queue: Queue[PacketRecord] = Queue()
        self.history: Deque[PacketRecord] = deque(maxlen=max_history)
        self.stats: Dict[str, int] = {
            "total_packets": 0,
            "total_bytes": 0,
            "tcp": 0,
            "udp": 0,
            "icmp": 0,
            "dns": 0,
            "arp": 0,
            "http": 0,
            "https": 0,
            "other": 0,
        }
        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._callbacks: List[Callable[[PacketRecord], None]] = []

    def register_callback(self, cb: Callable[[PacketRecord], None]) -> None:
        self._callbacks.append(cb)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread:
            self._thread.join(timeout=3)

    def get_stats(self) -> Dict[str, int]:
        with self._lock:
            return dict(self.stats)

    def get_recent(self, n: int = 50) -> List[PacketRecord]:
        with self._lock:
            items = list(self.history)
        return items[-n:]

    @staticmethod
    def list_interfaces() -> list[str]:
        try:
            return get_if_list()
        except Exception:
            return []

    def _sniff_loop(self) -> None:
        kwargs: dict = {
            "prn": self._process_packet,
            "store": False,
            "stop_filter": lambda _: not self._running,
        }
        if self.interface:
            kwargs["iface"] = self.interface
        if self.bpf_filter:
            kwargs["filter"] = self.bpf_filter
        try:
            sniff(**kwargs)
        except PermissionError:
            pass
        except Exception:
            pass

    def _process_packet(self, pkt) -> None:
        rec = self._parse(pkt)
        if rec is None:
            return

        with self._lock:
            self.history.append(rec)
            self.stats["total_packets"] += 1
            self.stats["total_bytes"] += rec.length
            key = rec.protocol.lower()
            if key in self.stats:
                self.stats[key] += 1
            else:
                self.stats["other"] += 1

        try:
            self.packet_queue.put_nowait(rec)
        except Exception:
            pass

        for cb in self._callbacks:
            try:
                cb(rec)
            except Exception:
                pass

    @staticmethod
    def _parse(pkt) -> Optional[PacketRecord]:
        ts = time.time()
        src_ip = dst_ip = "N/A"
        src_port = dst_port = None
        protocol = "OTHER"
        info = ""
        flags = ""

        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            return PacketRecord(
                timestamp=ts,
                src_ip=arp.psrc or "N/A",
                dst_ip=arp.pdst or "N/A",
                protocol="ARP",
                length=len(pkt),
                info=f"op={arp.op}",
                raw_summary=pkt.summary(),
            )

        if not pkt.haslayer(IP):
            return PacketRecord(
                timestamp=ts,
                src_ip="N/A",
                dst_ip="N/A",
                protocol="L2",
                length=len(pkt),
                raw_summary=pkt.summary(),
            )

        ip = pkt[IP]
        src_ip = ip.src
        dst_ip = ip.dst
        length = len(pkt)

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            src_port = tcp.sport
            dst_port = tcp.dport
            flags = str(tcp.flags)
            protocol = "TCP"
            if tcp.dport == 80 or tcp.sport == 80:
                protocol = "HTTP"
            elif tcp.dport == 443 or tcp.sport == 443:
                protocol = "HTTPS"
            info = f"flags={flags}"

        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            src_port = udp.sport
            dst_port = udp.dport
            protocol = "UDP"
            if pkt.haslayer(DNS):
                protocol = "DNS"
                dns = pkt[DNS]
                info = f"qr={dns.qr} qdcount={dns.qdcount}"

        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            protocol = "ICMP"
            info = f"type={icmp.type} code={icmp.code}"

        return PacketRecord(
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            length=length,
            info=info,
            flags=flags,
            raw_summary=pkt.summary(),
        )
