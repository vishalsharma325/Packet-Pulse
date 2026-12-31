"""Thread-safe packet statistics, traffic time-series, and top-talker analytics."""

from __future__ import annotations

import threading
import time
from collections import Counter, deque
from typing import Any

from core.packet_analyzer import PacketRecord


class TrafficStatistics:
    """Aggregates real-time metrics from captured PacketRecord instances."""

    def __init__(self, history_seconds: int = 60, max_recent_events: int = 12) -> None:
        self._lock = threading.Lock()
        self.history_seconds = max(10, int(history_seconds))
        self.max_recent_events = max_recent_events

        self.reset()

    def reset(self) -> None:
        """Clear all accumulated metrics."""
        with self._lock:
            self._start_time: float | None = None
            self._last_packet_time: float | None = None
            self._total_packets = 0
            self._total_bytes = 0
            self._min_size: int | None = None
            self._max_size: int = 0
            self._protocol_counts: Counter[str] = Counter(
                {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
            )
            self._detail_protocol_counts: Counter[str] = Counter()
            self._src_ip_counts: Counter[str] = Counter()
            self._dst_ip_counts: Counter[str] = Counter()
            self._dst_port_counts: Counter[int] = Counter()
            self._tcp_flag_counts: Counter[str] = Counter()
            self._size_buckets: Counter[str] = Counter(
                {
                    "0–64 B": 0,
                    "65–128 B": 0,
                    "129–256 B": 0,
                    "257–512 B": 0,
                    "513–1024 B": 0,
                    "1025+ B": 0,
                }
            )

            # Per-second time buckets: epoch_sec -> dict
            self._buckets: dict[int, dict[str, int]] = {}
            self._recent_activity: deque[dict[str, Any]] = deque(
                maxlen=self.max_recent_events
            )

    @staticmethod
    def _size_bucket(length: int) -> str:
        if length <= 64:
            return "0–64 B"
        if length <= 128:
            return "65–128 B"
        if length <= 256:
            return "129–256 B"
        if length <= 512:
            return "257–512 B"
        if length <= 1024:
            return "513–1024 B"
        return "1025+ B"

    def record(self, pkt: PacketRecord) -> None:
        """Update counters and time-series buckets with a newly captured packet."""
        with self._lock:
            now = pkt.timestamp or time.time()
            if self._start_time is None:
                self._start_time = now
            self._last_packet_time = now

            self._total_packets += 1
            self._total_bytes += pkt.length
            if self._min_size is None or pkt.length < self._min_size:
                self._min_size = pkt.length
            if pkt.length > self._max_size:
                self._max_size = pkt.length

            proto = pkt.base_protocol if pkt.base_protocol in ("TCP", "UDP", "ICMP") else "OTHER"
            self._protocol_counts[proto] += 1
            self._detail_protocol_counts[pkt.protocol] += 1

            if pkt.src_ip and pkt.src_ip != "-":
                self._src_ip_counts[pkt.src_ip] += 1
            if pkt.dst_ip and pkt.dst_ip != "-":
                self._dst_ip_counts[pkt.dst_ip] += 1
            if pkt.dst_port is not None:
                self._dst_port_counts[pkt.dst_port] += 1
            if pkt.tcp_flags and pkt.tcp_flags != "-":
                self._tcp_flag_counts[pkt.tcp_flags] += 1

            self._size_buckets[self._size_bucket(pkt.length)] += 1

            sec = int(now)
            bucket = self._buckets.get(sec)
            if bucket is None:
                bucket = {"total": 0, "bytes": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
                self._buckets[sec] = bucket
            bucket["total"] += 1
            bucket["bytes"] += pkt.length
            bucket[proto] += 1

            # Prune old buckets beyond 2x history window to keep memory bounded
            cutoff = sec - (self.history_seconds * 2)
            if len(self._buckets) > self.history_seconds * 3:
                stale = [k for k in self._buckets if k < cutoff]
                for k in stale:
                    del self._buckets[k]

            self._recent_activity.appendleft(
                {
                    "packet_number": pkt.packet_number,
                    "timestamp": pkt.timestamp_str,
                    "src_ip": pkt.src_ip,
                    "dst_ip": pkt.dst_ip,
                    "protocol": pkt.protocol,
                    "base_protocol": pkt.base_protocol,
                    "length": pkt.length,
                    "flags": pkt.tcp_flags,
                }
            )

    def snapshot(self) -> dict[str, Any]:
        """Return a thread-safe copy of all aggregated metrics and time-series."""
        now_sec = int(time.time())
        with self._lock:
            total = self._total_packets
            duration = (
                max(0.0, time.time() - self._start_time) if self._start_time is not None else 0.0
            )
            counts = {
                "TCP": int(self._protocol_counts.get("TCP", 0)),
                "UDP": int(self._protocol_counts.get("UDP", 0)),
                "ICMP": int(self._protocol_counts.get("ICMP", 0)),
                "OTHER": int(self._protocol_counts.get("OTHER", 0)),
            }
            percentages = {
                k: (v / total * 100.0) if total > 0 else 0.0 for k, v in counts.items()
            }

            # Build continuous time-series for the last `history_seconds`
            timeline_labels: list[int] = []
            pps_total: list[int] = []
            pps_tcp: list[int] = []
            pps_udp: list[int] = []
            pps_icmp: list[int] = []
            bps_series: list[float] = []

            start_sec = now_sec - self.history_seconds + 1
            for offset, sec in enumerate(range(start_sec, now_sec + 1)):
                b = self._buckets.get(sec)
                timeline_labels.append(offset - self.history_seconds + 1)
                if b:
                    pps_total.append(b["total"])
                    pps_tcp.append(b["TCP"])
                    pps_udp.append(b["UDP"])
                    pps_icmp.append(b["ICMP"])
                    bps_series.append(float(b["bytes"]) / 1024.0)  # KB/s
                else:
                    pps_total.append(0)
                    pps_tcp.append(0)
                    pps_udp.append(0)
                    pps_icmp.append(0)
                    bps_series.append(0.0)

            current_pps = pps_total[-1] if pps_total else 0
            current_kbps = bps_series[-1] if bps_series else 0.0
            avg_size = (self._total_bytes / total) if total > 0 else 0.0

            size_order = [
                "0–64 B",
                "65–128 B",
                "129–256 B",
                "257–512 B",
                "513–1024 B",
                "1025+ B",
            ]
            size_dist = [(label, int(self._size_buckets.get(label, 0))) for label in size_order]

            return {
                "total_packets": total,
                "total_bytes": self._total_bytes,
                "avg_packet_size": avg_size,
                "min_packet_size": self._min_size if self._min_size is not None else 0,
                "max_packet_size": self._max_size,
                "duration_sec": duration,
                "current_pps": current_pps,
                "current_kbps": current_kbps,
                "protocol_counts": counts,
                "protocol_percentages": percentages,
                "detail_protocol_counts": self._detail_protocol_counts.most_common(10),
                "top_src_ips": self._src_ip_counts.most_common(8),
                "top_dst_ips": self._dst_ip_counts.most_common(8),
                "top_dst_ports": self._dst_port_counts.most_common(8),
                "tcp_flag_counts": self._tcp_flag_counts.most_common(8),
                "size_distribution": size_dist,
                "timeline_labels": timeline_labels,
                "pps_total": pps_total,
                "pps_tcp": pps_tcp,
                "pps_udp": pps_udp,
                "pps_icmp": pps_icmp,
                "kbps_series": bps_series,
                "recent_activity": list(self._recent_activity),
                "last_packet_time": self._last_packet_time,
            }
