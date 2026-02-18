from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Set, Tuple

from netmonitor.core.sniffer import PacketRecord


SEVERITY_LOW = "LOW"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_HIGH = "HIGH"
SEVERITY_CRITICAL = "CRITICAL"


@dataclass
class Alert:
    timestamp: float
    severity: str
    category: str
    source_ip: str
    message: str
    details: str = ""


class AnomalyDetector:

    def __init__(
        self,
        port_scan_threshold: int = 15,
        port_scan_window: float = 10.0,
        spike_multiplier: float = 3.0,
        spike_window: float = 5.0,
        large_pkt_multiplier: float = 5.0,
        dns_name_max_len: int = 60,
        max_alerts: int = 500,
    ):
        self._lock = threading.Lock()
        self._ps_threshold = port_scan_threshold
        self._ps_window = port_scan_window
        self._spike_mult = spike_multiplier
        self._spike_window = spike_window
        self._large_mult = large_pkt_multiplier
        self._dns_max = dns_name_max_len
        self.alerts: Deque[Alert] = deque(maxlen=max_alerts)
        self._port_hits: Dict[str, Deque[Tuple[float, int]]] = defaultdict(
            lambda: deque(maxlen=2000)
        )
        self._port_scan_alerted: Dict[str, float] = {}
        self._rate_window: Deque[Tuple[float, int]] = deque(maxlen=50_000)
        self._rate_history: Deque[float] = deque(maxlen=60)
        self._last_rate_ts: float = 0.0
        self._size_sum: float = 0.0
        self._size_count: int = 0
        self._arp_table: Dict[str, Set[str]] = defaultdict(set)

    def feed(self, rec: PacketRecord) -> List[Alert]:
        new_alerts: List[Alert] = []
        ts = rec.timestamp

        with self._lock:
            a = self._check_port_scan(rec, ts)
            if a:
                new_alerts.append(a)

            a = self._check_spike(rec, ts)
            if a:
                new_alerts.append(a)

            a = self._check_large_packet(rec)
            if a:
                new_alerts.append(a)

            a = self._check_dns_tunneling(rec)
            if a:
                new_alerts.append(a)

            a = self._check_arp_spoof(rec)
            if a:
                new_alerts.append(a)

            for alert in new_alerts:
                self.alerts.append(alert)

        return new_alerts

    def get_alerts(self, n: int = 50) -> List[Alert]:
        with self._lock:
            return list(self.alerts)[-n:]

    def alert_count_by_severity(self) -> Dict[str, int]:
        with self._lock:
            counts: Dict[str, int] = {
                SEVERITY_LOW: 0,
                SEVERITY_MEDIUM: 0,
                SEVERITY_HIGH: 0,
                SEVERITY_CRITICAL: 0,
            }
            for a in self.alerts:
                counts[a.severity] = counts.get(a.severity, 0) + 1
            return counts

    def _check_port_scan(self, rec: PacketRecord, ts: float) -> Optional[Alert]:
        if rec.dst_port is None or rec.src_ip == "N/A":
            return None

        dq = self._port_hits[rec.src_ip]
        dq.append((ts, rec.dst_port))

        cutoff = ts - self._ps_window
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        distinct_ports = len({p for _, p in dq})
        if distinct_ports >= self._ps_threshold:
            last = self._port_scan_alerted.get(rec.src_ip, 0.0)
            if ts - last > self._ps_window:
                self._port_scan_alerted[rec.src_ip] = ts
                return Alert(
                    timestamp=ts,
                    severity=SEVERITY_HIGH,
                    category="PORT_SCAN",
                    source_ip=rec.src_ip,
                    message=f"Possible port scan from {rec.src_ip}",
                    details=f"{distinct_ports} distinct ports contacted in "
                            f"{self._ps_window}s window",
                )
        return None

    def _check_spike(self, rec: PacketRecord, ts: float) -> Optional[Alert]:
        self._rate_window.append((ts, rec.length))

        if ts - self._last_rate_ts < 1.0:
            return None
        self._last_rate_ts = ts

        cutoff = ts - self._spike_window
        recent = [(t, l) for t, l in self._rate_window if t >= cutoff]
        if not recent:
            return None

        pps = len(recent) / self._spike_window
        self._rate_history.append(pps)

        if len(self._rate_history) < 5:
            return None

        avg = sum(self._rate_history) / len(self._rate_history)
        if avg > 0 and pps > avg * self._spike_mult:
            return Alert(
                timestamp=ts,
                severity=SEVERITY_MEDIUM,
                category="TRAFFIC_SPIKE",
                source_ip="N/A",
                message="Traffic spike detected",
                details=f"Current {pps:.0f} pps vs rolling avg {avg:.0f} pps "
                        f"(×{pps/avg:.1f})",
            )
        return None

    def _check_large_packet(self, rec: PacketRecord) -> Optional[Alert]:
        self._size_count += 1
        self._size_sum += rec.length
        avg = self._size_sum / self._size_count

        if self._size_count < 100:
            return None

        if avg > 0 and rec.length > avg * self._large_mult and rec.length > 1500:
            return Alert(
                timestamp=rec.timestamp,
                severity=SEVERITY_LOW,
                category="LARGE_PACKET",
                source_ip=rec.src_ip,
                message=f"Unusually large packet ({rec.length} B) from {rec.src_ip}",
                details=f"Average is {avg:.0f} B  (×{rec.length/avg:.1f})",
            )
        return None

    def _check_dns_tunneling(self, rec: PacketRecord) -> Optional[Alert]:
        if rec.protocol != "DNS":
            return None
        summary = rec.raw_summary
        parts = summary.split()
        for part in parts:
            if "." in part and len(part) > self._dns_max:
                return Alert(
                    timestamp=rec.timestamp,
                    severity=SEVERITY_HIGH,
                    category="DNS_TUNNEL",
                    source_ip=rec.src_ip,
                    message=f"Possible DNS tunneling from {rec.src_ip}",
                    details=f"Long DNS name ({len(part)} chars): {part[:80]}…",
                )
        return None

    def _check_arp_spoof(self, rec: PacketRecord) -> Optional[Alert]:
        if rec.protocol != "ARP":
            return None

        ip = rec.src_ip
        mac_hint = rec.raw_summary
        self._arp_table[ip].add(mac_hint)

        if len(self._arp_table[ip]) > 1:
            return Alert(
                timestamp=rec.timestamp,
                severity=SEVERITY_CRITICAL,
                category="ARP_SPOOF",
                source_ip=ip,
                message=f"Possible ARP spoofing for {ip}",
                details=f"{len(self._arp_table[ip])} distinct ARP responses seen",
            )
        return None
