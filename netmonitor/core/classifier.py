from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from netmonitor.core.sniffer import PacketRecord


@dataclass(frozen=True)
class ProtocolSignature:
    name: str
    port: Optional[int] = None
    pattern: Optional[str] = None
    transport: Optional[str] = None


_SIGNATURES: List[ProtocolSignature] = [
    ProtocolSignature("SSH",      port=22,   transport="TCP"),
    ProtocolSignature("FTP",      port=21,   transport="TCP"),
    ProtocolSignature("FTP-DATA", port=20,   transport="TCP"),
    ProtocolSignature("SMTP",     port=25,   transport="TCP"),
    ProtocolSignature("SMTP-TLS", port=587,  transport="TCP"),
    ProtocolSignature("POP3",     port=110,  transport="TCP"),
    ProtocolSignature("IMAP",     port=143,  transport="TCP"),
    ProtocolSignature("DNS",      port=53),
    ProtocolSignature("DHCP",     port=67),
    ProtocolSignature("DHCP",     port=68),
    ProtocolSignature("NTP",      port=123,  transport="UDP"),
    ProtocolSignature("SNMP",     port=161,  transport="UDP"),
    ProtocolSignature("SNMP",     port=162,  transport="UDP"),
    ProtocolSignature("RDP",      port=3389, transport="TCP"),
    ProtocolSignature("MySQL",    port=3306, transport="TCP"),
    ProtocolSignature("PostgreSQL", port=5432, transport="TCP"),
    ProtocolSignature("Redis",    port=6379, transport="TCP"),
    ProtocolSignature("MongoDB",  port=27017, transport="TCP"),
    ProtocolSignature("HTTPS",    port=443,  transport="TCP"),
    ProtocolSignature("HTTP",     port=80,   transport="TCP"),
    ProtocolSignature("HTTP-ALT", port=8080, transport="TCP"),
    ProtocolSignature("HTTP-ALT", port=8443, transport="TCP"),
    ProtocolSignature("HTTP",     pattern=r"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) /"),
    ProtocolSignature("TLS",      pattern=r"TLS|SSL"),
    ProtocolSignature("SSH",      pattern=r"SSH-"),
]


class ProtocolClassifier:

    def __init__(self) -> None:
        self.protocol_counts: Dict[str, int] = {}
        self._connection_map: Dict[Tuple[str, str, int], str] = {}

    def classify(self, rec: PacketRecord) -> str:
        label = self._match(rec)
        rec.protocol = label
        self.protocol_counts[label] = self.protocol_counts.get(label, 0) + 1
        return label

    def get_distribution(self) -> Dict[str, int]:
        return dict(self.protocol_counts)

    def _match(self, rec: PacketRecord) -> str:
        base = rec.protocol.upper()

        if base in ("ARP", "ICMP", "DNS"):
            return base

        for sig in _SIGNATURES:
            if sig.port is not None:
                if rec.src_port == sig.port or rec.dst_port == sig.port:
                    if sig.transport and base not in (sig.transport, sig.name, "HTTP", "HTTPS"):
                        continue
                    if rec.dst_port == sig.port and rec.src_port is not None:
                        self._connection_map[
                            (rec.src_ip, rec.dst_ip, rec.src_port)
                        ] = sig.name
                    return sig.name

        key = (rec.dst_ip, rec.src_ip, rec.dst_port) if rec.dst_port else None
        if key and key in self._connection_map:
            return self._connection_map[key]

        for sig in _SIGNATURES:
            if sig.pattern is not None:
                if re.search(sig.pattern, rec.raw_summary, re.IGNORECASE):
                    return sig.name

        return base if base != "" else "OTHER"
