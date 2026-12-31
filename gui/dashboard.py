"""Main overview dashboard displaying KPI cards, traffic charts, activity, and interface info."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from config import THEME
from gui.charts import ProtocolDonutChart, TrafficLineChart
from gui.theme import CardFrame, StatCard, make_page_header
from utils.helpers import format_bps, format_bytes, format_duration


class DashboardView(QWidget):
    """Primary executive cybersecurity dashboard view."""

    start_requested = pyqtSignal()
    stop_requested = pyqtSignal()
    open_live_requested = pyqtSignal()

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

        # Header + quick action buttons
        hdr_row = QHBoxLayout()
        hdr_row.addWidget(
            make_page_header(
                "Security Operations Dashboard",
                "Real-time overview of network traffic, protocol mix, and active capture interface",
            )
        )
        hdr_row.addStretch(1)

        self.btn_start = QPushButton("Start Capture")
        self.btn_start.setObjectName("PrimaryBtn")
        self.btn_start.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_start.clicked.connect(self.start_requested.emit)

        self.btn_stop = QPushButton("Stop Capture")
        self.btn_stop.setObjectName("DangerBtn")
        self.btn_stop.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.stop_requested.emit)

        self.btn_live = QPushButton("Live Table →")
        self.btn_live.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_live.clicked.connect(self.open_live_requested.emit)

        hdr_row.addWidget(self.btn_start)
        hdr_row.addWidget(self.btn_stop)
        hdr_row.addWidget(self.btn_live)
        root.addLayout(hdr_row)

        # 4 KPI Stat Cards
        cards_grid = QGridLayout()
        cards_grid.setSpacing(16)
        self.card_total = StatCard(
            "Total Packets Captured", THEME["accent_cyan"], "0", "0 B  •  0 pps"
        )
        self.card_tcp = StatCard(
            "TCP Packets", THEME["proto_tcp"], "0", "0.0% of total traffic"
        )
        self.card_udp = StatCard(
            "UDP Packets", THEME["proto_udp"], "0", "0.0% of total traffic"
        )
        self.card_icmp = StatCard(
            "ICMP Packets", THEME["proto_icmp"], "0", "0.0% of total traffic"
        )
        cards_grid.addWidget(self.card_total, 0, 0)
        cards_grid.addWidget(self.card_tcp, 0, 1)
        cards_grid.addWidget(self.card_udp, 0, 2)
        cards_grid.addWidget(self.card_icmp, 0, 3)
        for col in range(4):
            cards_grid.setColumnStretch(col, 1)
        root.addLayout(cards_grid)

        # Charts Row (Real-time traffic graph + Protocol distribution donut)
        charts_grid = QGridLayout()
        charts_grid.setSpacing(16)

        traffic_card = CardFrame()
        tc_layout = QVBoxLayout(traffic_card)
        tc_layout.setContentsMargins(16, 14, 16, 12)
        tc_hdr = QHBoxLayout()
        tc_title = QLabel("Real-Time Network Traffic")
        tc_title.setObjectName("CardTitle")
        self.lbl_rate_badge = QLabel("0 pps  •  0.00 B/s")
        self.lbl_rate_badge.setStyleSheet(
            f"color: {THEME['accent_cyan']}; font-size: 11.5px; font-weight: 600;"
        )
        tc_hdr.addWidget(tc_title)
        tc_hdr.addStretch(1)
        tc_hdr.addWidget(self.lbl_rate_badge)
        tc_layout.addLayout(tc_hdr)
        self.traffic_chart = TrafficLineChart(height=2.8)
        self.traffic_chart.setMinimumHeight(260)
        tc_layout.addWidget(self.traffic_chart)

        pie_card = CardFrame()
        pc_layout = QVBoxLayout(pie_card)
        pc_layout.setContentsMargins(16, 14, 16, 12)
        pc_hdr = QHBoxLayout()
        pc_title = QLabel("Protocol Distribution")
        pc_title.setObjectName("CardTitle")
        self.lbl_proto_hint = QLabel("TCP / UDP / ICMP / Other")
        self.lbl_proto_hint.setObjectName("CardHint")
        pc_hdr.addWidget(pc_title)
        pc_hdr.addStretch(1)
        pc_hdr.addWidget(self.lbl_proto_hint)
        pc_layout.addLayout(pc_hdr)
        self.donut_chart = ProtocolDonutChart(height=2.8)
        self.donut_chart.setMinimumHeight(260)
        pc_layout.addWidget(self.donut_chart)

        charts_grid.addWidget(traffic_card, 0, 0)
        charts_grid.addWidget(pie_card, 0, 1)
        charts_grid.setColumnStretch(0, 3)
        charts_grid.setColumnStretch(1, 2)
        root.addLayout(charts_grid)

        # Bottom Row: Recent Capture Activity + Network Interface Info
        bottom_grid = QGridLayout()
        bottom_grid.setSpacing(16)

        activity_card = CardFrame()
        ac_layout = QVBoxLayout(activity_card)
        ac_layout.setContentsMargins(16, 14, 16, 14)
        ac_layout.setSpacing(10)
        ac_hdr = QHBoxLayout()
        ac_title = QLabel("Packet Capture Activity")
        ac_title.setObjectName("CardTitle")
        self.lbl_activity_meta = QLabel("Latest captured frames")
        self.lbl_activity_meta.setObjectName("CardHint")
        ac_hdr.addWidget(ac_title)
        ac_hdr.addStretch(1)
        ac_hdr.addWidget(self.lbl_activity_meta)
        ac_layout.addLayout(ac_hdr)

        self.activity_table = QTableWidget(0, 6)
        self.activity_table.setHorizontalHeaderLabels(
            ["#", "Time", "Source IP", "Destination IP", "Protocol", "Size"]
        )
        self.activity_table.setAlternatingRowColors(True)
        self.activity_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.activity_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.activity_table.verticalHeader().setVisible(False)
        self.activity_table.setShowGrid(False)
        self.activity_table.setMinimumHeight(210)
        header = self.activity_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        ac_layout.addWidget(self.activity_table)

        iface_card = CardFrame()
        ic_layout = QVBoxLayout(iface_card)
        ic_layout.setContentsMargins(16, 14, 16, 14)
        ic_layout.setSpacing(10)
        ic_title = QLabel("Network Interface Information")
        ic_title.setObjectName("CardTitle")
        ic_layout.addWidget(ic_title)

        self._iface_labels: dict[str, QLabel] = {}
        fields = [
            ("interface", "Active Interface"),
            ("ip", "IPv4 Address"),
            ("mac", "MAC Address"),
            ("speed", "Link Speed / MTU"),
            ("driver", "Capture Driver"),
            ("privilege", "Privilege Mode"),
            ("duration", "Session Duration"),
            ("avg_size", "Avg Packet Size"),
        ]
        form_grid = QGridLayout()
        form_grid.setVerticalSpacing(8)
        form_grid.setHorizontalSpacing(14)
        for row_idx, (key, title_txt) in enumerate(fields):
            k_lbl = QLabel(title_txt)
            k_lbl.setStyleSheet(f"color: {THEME['text_muted']}; font-size: 11.5px;")
            v_lbl = QLabel("—")
            v_lbl.setStyleSheet(
                f"color: {THEME['text_primary']}; font-size: 12px; font-weight: 600;"
            )
            v_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            form_grid.addWidget(k_lbl, row_idx, 0)
            form_grid.addWidget(v_lbl, row_idx, 1)
            self._iface_labels[key] = v_lbl
        form_grid.setColumnStretch(1, 1)
        ic_layout.addLayout(form_grid)
        ic_layout.addStretch(1)

        bottom_grid.addWidget(activity_card, 0, 0)
        bottom_grid.addWidget(iface_card, 0, 1)
        bottom_grid.setColumnStretch(0, 3)
        bottom_grid.setColumnStretch(1, 2)
        root.addLayout(bottom_grid)

    def set_capture_state(self, capturing: bool) -> None:
        self.btn_start.setEnabled(not capturing)
        self.btn_stop.setEnabled(capturing)

    def update_interface_info(self, info: dict[str, str]) -> None:
        for key, lbl in self._iface_labels.items():
            if key in info:
                lbl.setText(info[key])

    def update_metrics(self, snap: dict[str, Any]) -> None:
        total = int(snap.get("total_packets", 0))
        counts = snap.get("protocol_counts", {})
        pcts = snap.get("protocol_percentages", {})
        total_bytes = int(snap.get("total_bytes", 0))
        pps = int(snap.get("current_pps", 0))
        kbps = float(snap.get("current_kbps", 0.0))
        duration = float(snap.get("duration_sec", 0.0))
        avg_size = float(snap.get("avg_packet_size", 0.0))

        self.card_total.set_value(
            f"{total:,}", f"{format_bytes(total_bytes)}  •  {pps} pps"
        )
        self.card_tcp.set_value(
            f"{counts.get('TCP', 0):,}", f"{pcts.get('TCP', 0.0):.1f}% of total traffic"
        )
        self.card_udp.set_value(
            f"{counts.get('UDP', 0):,}", f"{pcts.get('UDP', 0.0):.1f}% of total traffic"
        )
        self.card_icmp.set_value(
            f"{counts.get('ICMP', 0):,}", f"{pcts.get('ICMP', 0.0):.1f}% of total traffic"
        )

        self.lbl_rate_badge.setText(f"{pps} pps  •  {format_bps(kbps * 1024.0)}")
        self._iface_labels["duration"].setText(format_duration(duration))
        self._iface_labels["avg_size"].setText(f"{avg_size:.1f} bytes")

        self.traffic_chart.update_data(
            snap.get("timeline_labels", []),
            snap.get("pps_total", []),
        )
        self.donut_chart.update_counts(counts)

        # Populate recent activity table
        recent = snap.get("recent_activity", [])
        self.activity_table.setRowCount(len(recent))
        proto_color_map = {
            "TCP": THEME["proto_tcp"],
            "UDP": THEME["proto_udp"],
            "ICMP": THEME["proto_icmp"],
            "OTHER": THEME["proto_other"],
        }
        for row, ev in enumerate(recent):
            vals = [
                str(ev["packet_number"]),
                ev["timestamp"],
                ev["src_ip"],
                ev["dst_ip"],
                ev["protocol"],
                f"{ev['length']} B",
            ]
            for col, text in enumerate(vals):
                item = QTableWidgetItem(text)
                if col in (0, 5):
                    item.setTextAlignment(
                        Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
                    )
                elif col == 4:
                    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                    item.setForeground(
                        QColor(proto_color_map.get(ev["base_protocol"], THEME["proto_other"]))
                    )
                self.activity_table.setItem(row, col, item)
