"""Unit tests for Packet Pulse core parsing, analytics, helpers, and exporters."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from core.packet_analyzer import PacketAnalyzer
from core.packet_capture import check_capture_environment, list_network_interfaces
from core.statistics import TrafficStatistics
from utils.export import (
    export_analysis_report_html,
    export_analysis_report_txt,
    export_packets_csv,
    export_packets_json,
)
from utils.helpers import (
    format_bps,
    format_bytes,
    format_duration,
    format_hex_dump,
    is_valid_ip,
    resolve_tcp_flags_description,
)


class TestHelpers(unittest.TestCase):
    def test_format_helpers(self) -> None:
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(2048), "2.00 KB")
        self.assertEqual(format_bps(1024), "1.00 KB/s")
        self.assertEqual(format_duration(3661), "01:01:01")
        self.assertTrue(is_valid_ip("192.168.1.10"))
        self.assertTrue(is_valid_ip("2001:db8::1"))
        self.assertFalse(is_valid_ip("999.999.1.1"))
        self.assertIn("SYN", resolve_tcp_flags_description("SA"))
        self.assertIn("ACK", resolve_tcp_flags_description("SA"))

    def test_hex_dump(self) -> None:
        dump = format_hex_dump(b"Hello, Packet Pulse!\x00\x01")
        self.assertIn("0000", dump)
        self.assertIn("Hello", dump)
        self.assertIn("(No raw byte payload available)", format_hex_dump(b""))


class TestPacketAnalyzerAndStats(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = PacketAnalyzer()
        self.stats = TrafficStatistics(history_seconds=30)

        self.tcp_pkt = (
            Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02")
            / IP(src="192.168.1.10", dst="93.184.216.34", ttl=64)
            / TCP(sport=54321, dport=443, flags="SA")
            / Raw(load=b"GET / HTTP/1.1\r\n")
        )
        self.udp_dns_pkt = (
            Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:03")
            / IP(src="192.168.1.10", dst="8.8.8.8", ttl=64)
            / UDP(sport=53000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.com"))
        )
        self.icmp_pkt = (
            Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:03")
            / IP(src="192.168.1.10", dst="1.1.1.1", ttl=64)
            / ICMP(type=8, code=0)
        )
        self.arp_pkt = Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=1, psrc="192.168.1.10", pdst="192.168.1.1"
        )
        self.icmp6_pkt = (
            Ether() / IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest()
        )

    def test_analyze_protocols(self) -> None:
        r_tcp = self.analyzer.analyze(self.tcp_pkt, 1)
        self.assertEqual(r_tcp.protocol, "TCP")
        self.assertEqual(r_tcp.src_ip, "192.168.1.10")
        self.assertEqual(r_tcp.dst_port, 443)
        self.assertEqual(r_tcp.service, "HTTPS")
        self.assertIn("S", r_tcp.tcp_flags)
        self.assertTrue(r_tcp.matches_filter("TCP", "93.184"))
        self.assertFalse(r_tcp.matches_filter("UDP", ""))

        r_udp = self.analyzer.analyze(self.udp_dns_pkt, 2)
        self.assertEqual(r_udp.base_protocol, "UDP")
        self.assertEqual(r_udp.dst_port, 53)
        self.assertEqual(r_udp.service, "DNS")

        r_icmp = self.analyzer.analyze(self.icmp_pkt, 3)
        self.assertEqual(r_icmp.protocol, "ICMP")
        self.assertTrue(r_icmp.matches_filter("ICMP", "1.1.1.1"))

        r_arp = self.analyzer.analyze(self.arp_pkt, 4)
        self.assertEqual(r_arp.protocol, "ARP")
        self.assertEqual(r_arp.base_protocol, "OTHER")

        r_i6 = self.analyzer.analyze(self.icmp6_pkt, 5)
        self.assertEqual(r_i6.base_protocol, "ICMP")

    def test_statistics_and_exports(self) -> None:
        records = [
            self.analyzer.analyze(p, i)
            for i, p in enumerate([self.tcp_pkt, self.udp_dns_pkt, self.icmp_pkt, self.arp_pkt], start=1)
        ]
        for r in records:
            self.stats.record(r)

        snap = self.stats.snapshot()
        self.assertEqual(snap["total_packets"], 4)
        self.assertEqual(snap["protocol_counts"]["TCP"], 1)
        self.assertEqual(snap["protocol_counts"]["UDP"], 1)
        self.assertEqual(snap["protocol_counts"]["ICMP"], 1)
        self.assertEqual(snap["protocol_counts"]["OTHER"], 1)
        self.assertAlmostEqual(snap["protocol_percentages"]["TCP"], 25.0)
        self.assertEqual(len(snap["timeline_labels"]), 30)

        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "out.csv"
            json_path = Path(td) / "out.json"
            txt_path = Path(td) / "out.txt"
            html_path = Path(td) / "out.html"

            self.assertEqual(export_packets_csv(records, csv_path), 4)
            self.assertTrue(csv_path.exists())

            self.assertEqual(export_packets_json(records, json_path, stats_snapshot=snap), 4)
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["packet_count"], 4)
            self.assertEqual(len(parsed["packets"]), 4)

            export_analysis_report_txt(records, snap, txt_path, interface_name="TestIF")
            self.assertIn("PACKET PULSE", txt_path.read_text(encoding="utf-8"))

            export_analysis_report_html(records, snap, html_path, interface_name="TestIF")
            self.assertIn("PACKET PULSE", html_path.read_text(encoding="utf-8"))

        self.stats.reset()
        self.assertEqual(self.stats.snapshot()["total_packets"], 0)

    def test_capture_environment_and_interfaces(self) -> None:
        env = check_capture_environment()
        self.assertIn("pcap_available", env)
        ifaces = list_network_interfaces()
        self.assertIsInstance(ifaces, list)


if __name__ == "__main__":
    unittest.main()
