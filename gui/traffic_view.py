"""Traffic Visualization screen showing bandwidth, top talkers, ports, and packet sizes."""

from __future__ import annotations

from typing import Any

from PyQt6.QtWidgets import QGridLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from config import THEME
from gui.charts import HorizontalBarChart, TrafficLineChart, VerticalBarChart
from gui.theme import CardFrame, make_page_header
from utils.helpers import format_bps, format_bytes


class TrafficView(QWidget):
    """Deep visual analytics for network throughput and communication hotspots."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        content.setObjectName("ScrollContent")
        scroll.setWidget(content)
        outer.addWidget(scroll)

        root = QVBoxLayout(content)
        root.setContentsMargins(24, 20, 24, 24)
        root.setSpacing(18)

        root.addWidget(
            make_page_header(
                "Traffic Visualization",
                "Real-time bandwidth throughput, top communicating hosts, active ports, and frame sizes",
            )
        )

        # Throughput banner chart
        bw_card = CardFrame()
        bwl = QVBoxLayout(bw_card)
        bwl.setContentsMargins(16, 14, 16, 12)
        self.lbl_bw_title = QLabel("Bandwidth Throughput (KB/s)  —  0 B total")
        self.lbl_bw_title.setObjectName("CardTitle")
        bwl.addWidget(self.lbl_bw_title)
        self.bw_chart = TrafficLineChart(height=2.6)
        self.bw_chart.setMinimumHeight(240)
        bwl.addWidget(self.bw_chart)
        root.addWidget(bw_card)

        # 2x2 grid of horizontal/vertical analytics charts
        grid = QGridLayout()
        grid.setSpacing(16)

        src_card = CardFrame()
        sl = QVBoxLayout(src_card)
        sl.setContentsMargins(16, 14, 16, 12)
        s_title = QLabel("Top Source IP Addresses")
        s_title.setObjectName("CardTitle")
        sl.addWidget(s_title)
        self.src_chart = HorizontalBarChart(height=2.7, bar_color=THEME["accent_cyan"])
        self.src_chart.setMinimumHeight(250)
        sl.addWidget(self.src_chart)

        dst_card = CardFrame()
        dl = QVBoxLayout(dst_card)
        dl.setContentsMargins(16, 14, 16, 12)
        d_title = QLabel("Top Destination IP Addresses")
        d_title.setObjectName("CardTitle")
        dl.addWidget(d_title)
        self.dst_chart = HorizontalBarChart(height=2.7, bar_color=THEME["accent_blue"])
        self.dst_chart.setMinimumHeight(250)
        dl.addWidget(self.dst_chart)

        port_card = CardFrame()
        pl = QVBoxLayout(port_card)
        pl.setContentsMargins(16, 14, 16, 12)
        p_title = QLabel("Top Destination Ports")
        p_title.setObjectName("CardTitle")
        pl.addWidget(p_title)
        self.port_chart = HorizontalBarChart(height=2.7, bar_color=THEME["proto_udp"])
        self.port_chart.setMinimumHeight(250)
        pl.addWidget(self.port_chart)

        size_card = CardFrame()
        zl = QVBoxLayout(size_card)
        zl.setContentsMargins(16, 14, 16, 12)
        z_title = QLabel("Packet Size Distribution")
        z_title.setObjectName("CardTitle")
        zl.addWidget(z_title)
        self.size_chart = VerticalBarChart(
            height=2.7,
            colors=[
                "#38BDF8",
                "#22D3EE",
                "#2DD4BF",
                "#34D399",
                "#818CF8",
                "#A78BFA",
            ],
        )
        self.size_chart.setMinimumHeight(250)
        zl.addWidget(self.size_chart)

        grid.addWidget(src_card, 0, 0)
        grid.addWidget(dst_card, 0, 1)
        grid.addWidget(port_card, 1, 0)
        grid.addWidget(size_card, 1, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        root.addLayout(grid)

    def update_metrics(self, snap: dict[str, Any]) -> None:
        total_bytes = int(snap.get("total_bytes", 0))
        kbps = float(snap.get("current_kbps", 0.0))
        self.lbl_bw_title.setText(
            f"Bandwidth Throughput (KB/s)  —  {format_bps(kbps * 1024.0)}  •  {format_bytes(total_bytes)} captured"
        )
        self.bw_chart.update_data(
            snap.get("timeline_labels", []),
            snap.get("kbps_series", []),
            ylabel="KB / s",
            color=THEME["accent_blue"],
        )

        self.src_chart.update_items(snap.get("top_src_ips", []))
        self.dst_chart.update_items(snap.get("top_dst_ips", []))

        port_items = [(f"Port {p}", c) for p, c in snap.get("top_dst_ports", [])]
        self.port_chart.update_items(port_items)

        size_dist = snap.get("size_distribution", [])
        labels = [k for k, _ in size_dist]
        vals = [v for _, v in size_dist]
        self.size_chart.update_bars(labels, vals)
