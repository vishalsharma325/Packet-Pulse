"""Deep Scapy packet parsing into structured, GUI-ready PacketRecord objects."""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from utils.helpers import (
    common_port_service,
    format_full_timestamp,
    format_hex_dump,
    format_timestamp,
    resolve_tcp_flags_description,
)

# Scapy imports guarded for clear error messaging if dependency is missing
try:
    from scapy.layers.dns import DNS
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
    from scapy.layers.l2 import ARP, Ether
    from scapy.packet import Packet, Raw
except ImportError as exc:  # pragma: no cover - runtime dependency check
    raise ImportError(
        "Scapy is required for packet analysis. Install it with: pip install scapy"
    ) from exc


@dataclass
class PacketRecord:
    """Immutable-friendly structured representation of a single captured packet."""

    packet_number: int
    timestamp: float
    timestamp_str: str
    full_timestamp: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    base_protocol: str  # Normalized: TCP, UDP, ICMP, OTHER
    length: int
    tcp_flags: str
    ttl: Optional[int]
    summary: str
    src_mac: str = "-"
    dst_mac: str = "-"
    ip_version: str = "-"
    service: str = "-"
    layers: list[dict[str, Any]] = field(default_factory=list)
    raw_bytes: bytes = b""
    hex_dump: str = ""
    payload_preview: str = ""

    def matches_filter(self, protocol_filter: str = "All", search_query: str = "") -> bool:
        """Return True if packet satisfies active protocol filter and text search."""
        proto_f = (protocol_filter or "All").upper()
        if proto_f != "ALL":
            if proto_f == "ICMP":
                if self.base_protocol != "ICMP":
                    return False
            elif proto_f == "OTHER":
                if self.base_protocol != "OTHER":
                    return False
            elif self.base_protocol != proto_f and self.protocol.upper() != proto_f:
                return False

        q = (search_query or "").strip().lower()
        if not q:
            return True

        haystack = " ".join(
            [
                str(self.packet_number),
                self.src_ip,
                self.dst_ip,
                str(self.src_port or ""),
                str(self.dst_port or ""),
                self.protocol,
                self.base_protocol,
                self.tcp_flags,
                self.service,
                self.summary,
            ]
        ).lower()
        return q in haystack

    def to_dict(self, include_hex: bool = True) -> dict[str, Any]:
        """Serialize packet record for JSON export."""
        data: dict[str, Any] = {
            "packet_number": self.packet_number,
            "timestamp": self.timestamp,
            "timestamp_str": self.full_timestamp,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "base_protocol": self.base_protocol,
            "length": self.length,
            "tcp_flags": self.tcp_flags,
            "tcp_flags_description": resolve_tcp_flags_description(self.tcp_flags),
            "ttl": self.ttl,
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "ip_version": self.ip_version,
            "service": self.service,
            "summary": self.summary,
            "layers": self.layers,
        }
        if include_hex:
            data["hex_dump"] = self.hex_dump
            data["raw_hex"] = self.raw_bytes[:1024].hex()
        return data


class PacketAnalyzer:
    """Converts raw Scapy Packet objects into structured PacketRecord entries."""

    def __init__(self, resolve_hostnames: bool = False) -> None:
        self.resolve_hostnames = resolve_hostnames
        self._dns_cache: dict[str, str] = {}

    def _safe_host(self, ip_addr: str) -> str:
        if not self.resolve_hostnames or not ip_addr or ip_addr in ("-", "N/A"):
            return ip_addr
        if ip_addr in self._dns_cache:
            return self._dns_cache[ip_addr]
        try:
            host = socket.gethostbyaddr(ip_addr)[0]
            self._dns_cache[ip_addr] = host
            return host
        except Exception:
            self._dns_cache[ip_addr] = ip_addr
            return ip_addr

    def analyze(self, packet: Packet, packet_number: int) -> PacketRecord:
        """Parse a Scapy Packet safely, handling malformed or exotic frames."""
        ts = float(getattr(packet, "time", None) or time.time())
        try:
            raw_bytes = bytes(packet)
        except Exception:
            raw_bytes = b""
        pkt_len = len(raw_bytes) or int(getattr(packet, "wirelen", 0) or 0)

        src_mac = "-"
        dst_mac = "-"
        src_ip = "-"
        dst_ip = "-"
        src_port: Optional[int] = None
        dst_port: Optional[int] = None
        protocol = "OTHER"
        base_protocol = "OTHER"
        tcp_flags = "-"
        ttl: Optional[int] = None
        ip_version = "-"
        service = "-"
        layers: list[dict[str, Any]] = []

        # Layer 2: Ethernet
        if packet.haslayer(Ether):
            eth = packet[Ether]
            src_mac = str(eth.src)
            dst_mac = str(eth.dst)
            eth_type = f"0x{int(eth.type):04x}" if eth.type is not None else "-"
            layers.append(
                {
                    "name": "Ethernet II",
                    "fields": {
                        "Source MAC": src_mac,
                        "Destination MAC": dst_mac,
                        "EtherType": eth_type,
                    },
                }
            )

        # Layer 2/3: ARP
        if packet.haslayer(ARP):
            arp = packet[ARP]
            src_ip = str(arp.psrc)
            dst_ip = str(arp.pdst)
            protocol = "ARP"
            base_protocol = "OTHER"
            op_map = {1: "who-has (Request)", 2: "is-at (Reply)"}
            op_desc = op_map.get(int(arp.op or 0), str(arp.op))
            layers.append(
                {
                    "name": "ARP",
                    "fields": {
                        "Operation": op_desc,
                        "Sender MAC": str(arp.hwsrc),
                        "Sender IP": src_ip,
                        "Target MAC": str(arp.hwdst),
                        "Target IP": dst_ip,
                    },
                }
            )

        # Layer 3: IPv4
        elif packet.haslayer(IP):
            ip_layer = packet[IP]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            ttl = int(ip_layer.ttl) if ip_layer.ttl is not None else None
            ip_version = "IPv4"
            layers.append(
                {
                    "name": "Internet Protocol Version 4 (IPv4)",
                    "fields": {
                        "Version": str(ip_layer.version),
                        "IHL": f"{ip_layer.ihl * 4} bytes" if ip_layer.ihl else "-",
                        "TOS / DSCP": f"0x{int(ip_layer.tos or 0):02x}",
                        "Total Length": f"{ip_layer.len} bytes" if ip_layer.len else f"{pkt_len} bytes (wire)",
                        "Identification": f"0x{int(ip_layer.id or 0):04x}",
                        "Flags": str(ip_layer.flags) or "None",
                        "Fragment Offset": str(ip_layer.frag),
                        "TTL": str(ttl) if ttl is not None else "-",
                        "Protocol Number": str(ip_layer.proto),
                        "Header Checksum": (
                            f"0x{int(ip_layer.chksum):04x}"
                            if ip_layer.chksum is not None
                            else "-"
                        ),
                        "Source IP": src_ip,
                        "Destination IP": dst_ip,
                    },
                }
            )

        # Layer 3: IPv6
        elif packet.haslayer(IPv6):
            ip6 = packet[IPv6]
            src_ip = str(ip6.src)
            dst_ip = str(ip6.dst)
            ttl = int(ip6.hlim) if ip6.hlim is not None else None
            ip_version = "IPv6"
            layers.append(
                {
                    "name": "Internet Protocol Version 6 (IPv6)",
                    "fields": {
                        "Version": str(ip6.version),
                        "Traffic Class": str(ip6.tc),
                        "Flow Label": str(ip6.fl),
                        "Payload Length": f"{ip6.plen} bytes" if ip6.plen is not None else "-",
                        "Next Header": str(ip6.nh),
                        "Hop Limit": str(ttl) if ttl is not None else "-",
                        "Source IP": src_ip,
                        "Destination IP": dst_ip,
                    },
                }
            )

        # Layer 4: TCP
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            protocol = "TCP"
            base_protocol = "TCP"
            tcp_flags = str(tcp.flags) or "-"
            service = common_port_service(dst_port)
            if service == "-":
                service = common_port_service(src_port)
            layers.append(
                {
                    "name": "Transmission Control Protocol (TCP)",
                    "fields": {
                        "Source Port": str(src_port),
                        "Destination Port": str(dst_port),
                        "Sequence Number": str(tcp.seq),
                        "Ack Number": str(tcp.ack),
                        "Data Offset": f"{tcp.dataofs * 4} bytes" if tcp.dataofs else "-",
                        "Flags": f"{tcp_flags} ({resolve_tcp_flags_description(tcp_flags)})",
                        "Window Size": str(tcp.window),
                        "Checksum": (
                            f"0x{int(tcp.chksum):04x}" if tcp.chksum is not None else "-"
                        ),
                        "Urgent Pointer": str(tcp.urgptr),
                        "Options": str(tcp.options) if tcp.options else "None",
                    },
                }
            )

        # Layer 4: UDP
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            protocol = "UDP"
            base_protocol = "UDP"
            service = common_port_service(dst_port)
            if service == "-":
                service = common_port_service(src_port)
            layers.append(
                {
                    "name": "User Datagram Protocol (UDP)",
                    "fields": {
                        "Source Port": str(src_port),
                        "Destination Port": str(dst_port),
                        "Length": f"{udp.len} bytes" if udp.len is not None else "-",
                        "Checksum": (
                            f"0x{int(udp.chksum):04x}" if udp.chksum is not None else "-"
                        ),
                    },
                }
            )

        # Layer 4: ICMP (IPv4)
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            protocol = "ICMP"
            base_protocol = "ICMP"
            icmp_types = {
                0: "Echo Reply",
                3: "Destination Unreachable",
                5: "Redirect",
                8: "Echo Request",
                11: "Time Exceeded",
            }
            t_val = int(icmp.type)
            layers.append(
                {
                    "name": "Internet Control Message Protocol (ICMP)",
                    "fields": {
                        "Type": f"{t_val} ({icmp_types.get(t_val, 'Other')})",
                        "Code": str(icmp.code),
                        "Checksum": (
                            f"0x{int(icmp.chksum):04x}" if icmp.chksum is not None else "-"
                        ),
                        "Identifier": str(getattr(icmp, "id", "-")),
                        "Sequence": str(getattr(icmp, "seq", "-")),
                    },
                }
            )

        # Layer 4: ICMPv6
        elif packet.haslayer(ICMPv6EchoRequest) or packet.haslayer(ICMPv6EchoReply):
            protocol = "ICMPv6"
            base_protocol = "ICMP"
            icmp6 = (
                packet[ICMPv6EchoRequest]
                if packet.haslayer(ICMPv6EchoRequest)
                else packet[ICMPv6EchoReply]
            )
            layers.append(
                {
                    "name": "ICMPv6",
                    "fields": {
                        "Type": str(getattr(icmp6, "type", "-")),
                        "Code": str(getattr(icmp6, "code", "-")),
                        "Identifier": str(getattr(icmp6, "id", "-")),
                        "Sequence": str(getattr(icmp6, "seq", "-")),
                    },
                }
            )
        elif base_protocol == "OTHER" and ip_version == "IPv6" and packet[IPv6].nh == 58:
            protocol = "ICMPv6"
            base_protocol = "ICMP"

        # Layer 7: DNS enrichment (keeps base_protocol as UDP/TCP)
        if packet.haslayer(DNS):
            dns = packet[DNS]
            qname = "-"
            try:
                qd_list = dns.qd
                first_q = qd_list[0] if isinstance(qd_list, (list, tuple)) and qd_list else qd_list
                if first_q and getattr(first_q, "qname", None):
                    qname = first_q.qname.decode("utf-8", errors="replace").rstrip(".")
            except Exception:
                qname = "-"
            service = "DNS"
            layers.append(
                {
                    "name": "Domain Name System (DNS)",
                    "fields": {
                        "Transaction ID": f"0x{int(dns.id or 0):04x}",
                        "Query/Response": "Response" if dns.qr else "Query",
                        "Question Count": str(dns.qdcount),
                        "Answer Count": str(dns.ancount),
                        "Query Name": qname,
                    },
                }
            )

        # Payload preview
        payload_preview = ""
        if packet.haslayer(Raw):
            raw_load = bytes(packet[Raw].load)
            payload_preview = "".join(
                chr(b) if 32 <= b <= 126 else "." for b in raw_load[:256]
            )
            layers.append(
                {
                    "name": f"Payload ({len(raw_load)} bytes)",
                    "fields": {
                        "Length": f"{len(raw_load)} bytes",
                        "Preview (ASCII)": payload_preview[:120] or "(binary)",
                    },
                }
            )

        try:
            summary = packet.summary()
        except Exception:
            summary = f"{protocol} {src_ip} -> {dst_ip} ({pkt_len} bytes)"

        # Clean fallback if packet had no recognized protocol layer
        if src_ip == "-" and src_mac != "-":
            src_ip = src_mac
        if dst_ip == "-" and dst_mac != "-":
            dst_ip = dst_mac

        # Optional reverse DNS display in summary only (keep IPs accurate)
        if self.resolve_hostnames and src_ip not in ("-", src_mac):
            host = self._safe_host(src_ip)
            if host != src_ip:
                summary = f"[{host}] {summary}"

        return PacketRecord(
            packet_number=packet_number,
            timestamp=ts,
            timestamp_str=format_timestamp(ts, include_ms=True),
            full_timestamp=format_full_timestamp(ts),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            base_protocol=base_protocol,
            length=pkt_len,
            tcp_flags=tcp_flags,
            ttl=ttl,
            summary=summary,
            src_mac=src_mac,
            dst_mac=dst_mac,
            ip_version=ip_version,
            service=service,
            layers=layers,
            raw_bytes=raw_bytes,
            hex_dump=format_hex_dump(raw_bytes),
            payload_preview=payload_preview,
        )
