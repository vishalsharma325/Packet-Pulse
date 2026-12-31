"""Protocol Statistics view showing protocol counts, percentages, and trend charts."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QGridLayout,
    QHeaderView,
    QLabel,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from config import THEME
from gui.charts import MultiProtocolTimeChart, ProtocolDonutChart, VerticalBarChart
from gui.theme import CardFrame, StatCard, make_page_header
from utils.helpers import resolve_tcp_flags_description


class StatisticsView(QWidget):
    """Comprehensive TCP/UDP/ICMP protocol distribution and activity analytics."""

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
                "Protocol Statistics",
                "Breakdown of TCP, UDP, ICMP, and other network protocols with time-series activity",
            )
        )

        # 4 KPI Cards
        kpi = QGridLayout()
        kpi.setSpacing(16)
        self.card_tcp = StatCard("Total TCP Packets", THEME["proto_tcp"], "0", "0.0% share")
        self.card_udp = StatCard("Total UDP Packets", THEME["proto_udp"], "0", "0.0% share")
        self.card_icmp = StatCard("Total ICMP Packets", THEME["proto_icmp"], "0", "0.0% share")
        self.card_other = StatCard("Other Protocols", THEME["proto_other"], "0", "0.0% share")
        kpi.addWidget(self.card_tcp, 0, 0)
        kpi.addWidget(self.card_udp, 0, 1)
        kpi.addWidget(self.card_icmp, 0, 2)
        kpi.addWidget(self.card_other, 0, 3)
        for col in range(4):
            kpi.setColumnStretch(col, 1)
        root.addLayout(kpi)

        # Charts row: Donut + Vertical comparison bars
        charts = QGridLayout()
        charts.setSpacing(16)

        donut_card = CardFrame()
        dl = QVBoxLayout(donut_card)
        dl.setContentsMargins(16, 14, 16, 12)
        t1 = QLabel("Protocol Share (Donut)")
        t1.setObjectName("CardTitle")
        dl.addWidget(t1)
        self.donut_chart = ProtocolDonutChart(height=2.8)
        self.donut_chart.setMinimumHeight(260)
        dl.addWidget(self.donut_chart)

        bar_card = CardFrame()
        bl = QVBoxLayout(bar_card)
        bl.setContentsMargins(16, 14, 16, 12)
        t2 = QLabel("Packet Volume by Protocol")
        t2.setObjectName("CardTitle")
        bl.addWidget(t2)
        self.bar_chart = VerticalBarChart(
            height=2.8,
            colors=[
                THEME["proto_tcp"],
                THEME["proto_udp"],
                THEME["proto_icmp"],
                THEME["proto_other"],
            ],
        )
        self.bar_chart.setMinimumHeight(260)
        bl.addWidget(self.bar_chart)

        charts.addWidget(donut_card, 0, 0)
        charts.addWidget(bar_card, 0, 1)
        charts.setColumnStretch(0, 1)
        charts.setColumnStretch(1, 1)
        root.addLayout(charts)

        # Activity over time chart
        time_card = CardFrame()
        tl = QVBoxLayout(time_card)
        tl.setContentsMargins(16, 14, 16, 12)
        t3 = QLabel("Protocol Activity Over Time (Packets / Second)")
        t3.setObjectName("CardTitle")
        tl.addWidget(t3)
        self.time_chart = MultiProtocolTimeChart(height=2.8)
        self.time_chart.setMinimumHeight(250)
        tl.addWidget(self.time_chart)
        root.addWidget(time_card)

        # Bottom detail tables: Detailed Protocols | TCP Flags
        tables = QGridLayout()
        tables.setSpacing(16)

        proto_card = CardFrame()
        pl = QVBoxLayout(proto_card)
        pl.setContentsMargins(16, 14, 16, 14)
        tp = QLabel("Protocol Percentage Breakdown")
        tp.setObjectName("CardTitle")
        pl.addWidget(tp)
        self.proto_table = QTableWidget(0, 3)
        self.proto_table.setHorizontalHeaderLabels(["Protocol", "Packets", "Percentage"])
        self.proto_table.setAlternatingRowColors(True)
        self.proto_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.proto_table.verticalHeader().setVisible(False)
        self.proto_table.setShowGrid(False)
        self.proto_table.setMinimumHeight(180)
        ph = self.proto_table.horizontalHeader()
        ph.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        ph.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        ph.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        pl.addWidget(self.proto_table)

        flag_card = CardFrame()
        fl = QVBoxLayout(flag_card)
        fl.setContentsMargins(16, 14, 16, 14)
        tf = QLabel("Observed TCP Flag Combinations")
        tf.setObjectName("CardTitle")
        fl.addWidget(tf)
        self.flags_table = QTableWidget(0, 3)
        self.flags_table.setHorizontalHeaderLabels(["Flags", "Meaning", "Count"])
        self.flags_table.setAlternatingRowColors(True)
        self.flags_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.flags_table.verticalHeader().setVisible(False)
        self.flags_table.setShowGrid(False)
        self.flags_table.setMinimumHeight(180)
        fh = self.flags_table.horizontalHeader()
        fh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        fh.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        fh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        fl.addWidget(self.flags_table)

        tables.addWidget(proto_card, 0, 0)
        tables.addWidget(flag_card, 0, 1)
        root.addLayout(tables)

    def update_metrics(self, snap: dict[str, Any]) -> None:
        counts = snap.get("protocol_counts", {})
        pcts = snap.get("protocol_percentages", {})
        total = int(snap.get("total_packets", 0))

        self.card_tcp.set_value(f"{counts.get('TCP', 0):,}", f"{pcts.get('TCP', 0.0):.1f}% share")
        self.card_udp.set_value(f"{counts.get('UDP', 0):,}", f"{pcts.get('UDP', 0.0):.1f}% share")
        self.card_icmp.set_value(
            f"{counts.get('ICMP', 0):,}", f"{pcts.get('ICMP', 0.0):.1f}% share"
        )
        self.card_other.set_value(
            f"{counts.get('OTHER', 0):,}", f"{pcts.get('OTHER', 0.0):.1f}% share"
        )

        self.donut_chart.update_counts(counts)
        labels = ["TCP", "UDP", "ICMP", "OTHER"]
        vals = [int(counts.get(k, 0)) for k in labels]
        self.bar_chart.update_bars(labels, vals)
        self.time_chart.update_data(
            snap.get("timeline_labels", []),
            snap.get("pps_tcp", []),
            snap.get("pps_udp", []),
            snap.get("pps_icmp", []),
        )

        details = snap.get("detail_protocol_counts", [])
        self.proto_table.setRowCount(len(details))
        for row, (proto, cnt) in enumerate(details):
            pct = (cnt / total * 100.0) if total > 0 else 0.0
            i0 = QTableWidgetItem(str(proto))
            i1 = QTableWidgetItem(f"{cnt:,}")
            i2 = QTableWidgetItem(f"{pct:.2f}%")
            i1.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            i2.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.proto_table.setItem(row, 0, i0)
            self.proto_table.setItem(row, 1, i1)
            self.proto_table.setItem(row, 2, i2)

        flags = snap.get("tcp_flag_counts", [])
        self.flags_table.setRowCount(len(flags))
        for row, (flag_code, cnt) in enumerate(flags):
            i0 = QTableWidgetItem(str(flag_code))
            i1 = QTableWidgetItem(resolve_tcp_flags_description(str(flag_code)))
            i2 = QTableWidgetItem(f"{cnt:,}")
            i2.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.flags_table.setItem(row, 0, i0)
            self.flags_table.setItem(row, 1, i1)
            self.flags_table.setItem(row, 2, i2)
