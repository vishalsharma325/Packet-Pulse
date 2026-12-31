"""Live packet capture screen with controls, filters, search, badge table, and quick inspector."""

from __future__ import annotations

from typing import Optional

from PyQt6.QtCore import QRect, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QPainter, QPen
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from config import DEFAULT_TABLE_MAX_ROWS, PROTOCOL_COLORS, THEME
from core.packet_analyzer import PacketRecord
from core.packet_capture import NetworkInterfaceInfo
from gui.theme import CardFrame, make_page_header


class ProtocolBadgeDelegate(QStyledItemDelegate):
    """Paints a sleek rounded colored badge for the Protocol column."""

    def paint(
        self,
        painter: QPainter,
        option: QStyleOptionViewItem,
        index: object,
    ) -> None:
        painter.save()
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(option.rect, QColor(THEME["bg_table_sel"]))
        elif index.row() % 2 == 1:  # type: ignore[attr-defined]
            painter.fillRect(option.rect, QColor(THEME["bg_table_alt"]))
        else:
            painter.fillRect(option.rect, QColor(THEME["bg_card"]))

        text = str(index.data() or "").strip()  # type: ignore[attr-defined]
        color_hex = PROTOCOL_COLORS.get(text.upper(), THEME["proto_other"])
        base = QColor(color_hex)
        bg = QColor(base.red(), base.green(), base.blue(), 38)
        border = QColor(base.red(), base.green(), base.blue(), 140)

        rect = option.rect
        badge_w = min(rect.width() - 12, max(54, len(text) * 8 + 20))
        badge_h = min(rect.height() - 6, 20)
        bx = rect.x() + (rect.width() - badge_w) // 2
        by = rect.y() + (rect.height() - badge_h) // 2
        badge_rect = QRect(bx, by, badge_w, badge_h)

        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setBrush(bg)
        painter.setPen(QPen(border, 1))
        painter.drawRoundedRect(badge_rect, 9, 9)

        font = QFont(option.font)
        font.setPointSize(8)
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(base)
        painter.drawText(badge_rect, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()


TABLE_HEADERS = [
    "Packet #",
    "Timestamp",
    "Source IP",
    "Destination IP",
    "Src Port",
    "Dst Port",
    "Protocol",
    "Packet Size",
    "TCP Flags",
]


class LiveCaptureView(QWidget):
    """Real-time packet monitoring table and capture control toolbar."""

    start_requested = pyqtSignal(str)  # scapy interface name
    stop_requested = pyqtSignal()
    clear_requested = pyqtSignal()
    refresh_interfaces_requested = pyqtSignal()
    packet_selected = pyqtSignal(int)  # packet_number
    inspect_full_requested = pyqtSignal(int)  # packet_number

    def __init__(self, max_rows: int = DEFAULT_TABLE_MAX_ROWS, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.max_rows = max_rows
        self._active_protocol = "All"
        self._auto_scroll = True
        self._packet_map: dict[int, PacketRecord] = {}
        self._all_records: list[PacketRecord] = []
        self._interfaces: list[NetworkInterfaceInfo] = []

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 14)
        root.setSpacing(12)

        # Page header
        hdr = QHBoxLayout()
        hdr.addWidget(
            make_page_header(
                "Live Packet Capture",
                "Real-time Scapy packet sniffing with protocol filters, search, and frame inspection",
            )
        )
        hdr.addStretch(1)
        self.lbl_counts = QLabel("Showing 0 / 0 packets")
        self.lbl_counts.setStyleSheet(
            f"color: {THEME['accent_cyan']}; font-size: 12px; font-weight: 600;"
        )
        hdr.addWidget(self.lbl_counts)
        root.addLayout(hdr)

        # Controls card
        ctrl_card = CardFrame()
        ctrl_layout = QVBoxLayout(ctrl_card)
        ctrl_layout.setContentsMargins(14, 12, 14, 12)
        ctrl_layout.setSpacing(10)

        # Row 1: Interface selector + capture action buttons
        row1 = QHBoxLayout()
        row1.setSpacing(10)

        iface_lbl = QLabel("Interface:")
        iface_lbl.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12px; font-weight: 600;")
        self.iface_combo = QComboBox()
        self.iface_combo.setMinimumWidth(260)

        self.btn_refresh_ifaces = QPushButton("↻")
        self.btn_refresh_ifaces.setFixedWidth(36)
        self.btn_refresh_ifaces.setToolTip("Refresh network interfaces")
        self.btn_refresh_ifaces.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_refresh_ifaces.clicked.connect(self.refresh_interfaces_requested.emit)

        self.btn_start = QPushButton("▶  Start Capture")
        self.btn_start.setObjectName("PrimaryBtn")
        self.btn_start.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_start.clicked.connect(self._emit_start)

        self.btn_stop = QPushButton("■  Stop Capture")
        self.btn_stop.setObjectName("DangerBtn")
        self.btn_stop.setEnabled(False)
        self.btn_stop.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_stop.clicked.connect(self.stop_requested.emit)

        self.btn_clear = QPushButton("Clear Packets")
        self.btn_clear.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_clear.clicked.connect(self.clear_requested.emit)

        row1.addWidget(iface_lbl)
        row1.addWidget(self.iface_combo, 1)
        row1.addWidget(self.btn_refresh_ifaces)
        row1.addSpacing(8)
        row1.addWidget(self.btn_start)
        row1.addWidget(self.btn_stop)
        row1.addWidget(self.btn_clear)
        ctrl_layout.addLayout(row1)

        # Row 2: Search bar + protocol filter chips
        row2 = QHBoxLayout()
        row2.setSpacing(8)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search by IP, port, protocol, TCP flag, or summary...")
        self.search_input.setClearButtonEnabled(True)
        self.search_input.textChanged.connect(self._rebuild_table)
        row2.addWidget(self.search_input, 1)

        filter_lbl = QLabel("Filter:")
        filter_lbl.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12px; font-weight: 600;")
        row2.addSpacing(6)
        row2.addWidget(filter_lbl)

        self._filter_buttons: dict[str, QPushButton] = {}
        for proto in ("All", "TCP", "UDP", "ICMP", "OTHER"):
            btn = QPushButton(proto if proto != "OTHER" else "Other")
            btn.setObjectName("FilterChip")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setProperty("active", proto == "All")
            btn.clicked.connect(lambda _c=False, p=proto: self.set_protocol_filter(p))
            row2.addWidget(btn)
            self._filter_buttons[proto] = btn

        ctrl_layout.addLayout(row2)
        root.addWidget(ctrl_card)

        # Vertical splitter: Live Packet Table + Inline Quick Inspector
        splitter = QSplitter(Qt.Orientation.Vertical)

        self.table = QTableWidget(0, len(TABLE_HEADERS))
        self.table.setHorizontalHeaderLabels(TABLE_HEADERS)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(28)
        self.table.setShowGrid(False)
        self.table.setItemDelegateForColumn(6, ProtocolBadgeDelegate(self.table))

        hdr_view = self.table.horizontalHeader()
        hdr_view.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hdr_view.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr_view.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hdr_view.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hdr_view.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        hdr_view.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        hdr_view.setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(6, 86)
        hdr_view.setSectionResizeMode(7, QHeaderView.ResizeMode.ResizeToContents)
        hdr_view.setSectionResizeMode(8, QHeaderView.ResizeMode.ResizeToContents)

        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.cellDoubleClicked.connect(self._on_double_click)

        # Quick Preview Card
        preview_card = CardFrame()
        pv_layout = QVBoxLayout(preview_card)
        pv_layout.setContentsMargins(14, 10, 14, 10)
        pv_layout.setSpacing(6)

        pv_hdr = QHBoxLayout()
        self.lbl_preview_title = QLabel("Selected Packet Preview")
        self.lbl_preview_title.setObjectName("CardTitle")
        self.btn_open_details = QPushButton("Open Full Packet Analysis →")
        self.btn_open_details.setEnabled(False)
        self.btn_open_details.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_open_details.clicked.connect(self._open_full_details)
        pv_hdr.addWidget(self.lbl_preview_title)
        pv_hdr.addStretch(1)
        pv_hdr.addWidget(self.btn_open_details)
        pv_layout.addLayout(pv_hdr)

        self.preview_text = QPlainTextEdit()
        self.preview_text.setReadOnly(True)
        self.preview_text.setPlainText(
            "Select any captured packet row above to inspect its summary and raw hex dump."
        )
        pv_layout.addWidget(self.preview_text)

        splitter.addWidget(self.table)
        splitter.addWidget(preview_card)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([460, 150])
        root.addWidget(splitter, 1)

        self._selected_pkt_num: Optional[int] = None

    def set_interfaces(
        self, interfaces: list[NetworkInterfaceInfo], preferred_name: str = ""
    ) -> None:
        self._interfaces = list(interfaces)
        current = preferred_name or self.selected_interface_name()
        self.iface_combo.clear()
        selected_idx = 0
        for idx, info in enumerate(self._interfaces):
            self.iface_combo.addItem(info.label, info.scapy_name)
            if current and (info.scapy_name == current or info.display_name == current):
                selected_idx = idx
        if self._interfaces:
            self.iface_combo.setCurrentIndex(selected_idx)
        else:
            self.iface_combo.addItem("No interfaces detected", "")

    def selected_interface_name(self) -> str:
        data = self.iface_combo.currentData()
        return str(data) if data else ""

    def selected_interface_info(self) -> Optional[NetworkInterfaceInfo]:
        scapy_name = self.selected_interface_name()
        for info in self._interfaces:
            if info.scapy_name == scapy_name:
                return info
        return None

    def set_auto_scroll(self, enabled: bool) -> None:
        self._auto_scroll = bool(enabled)

    def set_max_rows(self, max_rows: int) -> None:
        self.max_rows = max(100, int(max_rows))

    def set_capture_state(self, capturing: bool) -> None:
        self.btn_start.setEnabled(not capturing)
        self.btn_stop.setEnabled(capturing)
        self.iface_combo.setEnabled(not capturing)
        self.btn_refresh_ifaces.setEnabled(not capturing)

    def set_protocol_filter(self, proto: str) -> None:
        self._active_protocol = proto
        for key, btn in self._filter_buttons.items():
            active = key == proto
            btn.setProperty("active", active)
            btn.style().unpolish(btn)
            btn.style().polish(btn)
        self._rebuild_table()

    def _emit_start(self) -> None:
        self.start_requested.emit(self.selected_interface_name())

    def append_packets(self, records: list[PacketRecord]) -> None:
        if not records:
            return
        query = self.search_input.text()
        added_any = False

        self.table.setUpdatesEnabled(False)
        try:
            for pkt in records:
                self._all_records.append(pkt)
                self._packet_map[pkt.packet_number] = pkt
                if pkt.matches_filter(self._active_protocol, query):
                    self._insert_table_row(pkt)
                    added_any = True

            # Trim oldest rows to keep table super snappy
            overflow = self.table.rowCount() - self.max_rows
            if overflow > 0:
                for _ in range(overflow):
                    self.table.removeRow(0)
        finally:
            self.table.setUpdatesEnabled(True)

        if len(self._all_records) > self.max_rows * 2:
            keep = self._all_records[-self.max_rows :]
            self._all_records = keep
            self._packet_map = {p.packet_number: p for p in keep}

        if added_any and self._auto_scroll:
            self.table.scrollToBottom()
        self._update_count_label()

    def clear_all(self) -> None:
        self._all_records.clear()
        self._packet_map.clear()
        self._selected_pkt_num = None
        self.table.setRowCount(0)
        self.btn_open_details.setEnabled(False)
        self.lbl_preview_title.setText("Selected Packet Preview")
        self.preview_text.setPlainText(
            "Select any captured packet row above to inspect its summary and raw hex dump."
        )
        self._update_count_label()

    def sync_all_records(self, records: list[PacketRecord]) -> None:
        """Replace backing list when buffer is trimmed globally."""
        self._all_records = list(records)
        self._packet_map = {p.packet_number: p for p in records}
        self._rebuild_table()

    def _rebuild_table(self) -> None:
        query = self.search_input.text()
        matching = [p for p in self._all_records if p.matches_filter(self._active_protocol, query)]
        if len(matching) > self.max_rows:
            matching = matching[-self.max_rows :]

        self.table.setUpdatesEnabled(False)
        try:
            self.table.setRowCount(0)
            for pkt in matching:
                self._insert_table_row(pkt)
        finally:
            self.table.setUpdatesEnabled(True)

        self._update_count_label()

    def _insert_table_row(self, pkt: PacketRecord) -> None:
        row = self.table.rowCount()
        self.table.insertRow(row)

        src_p = str(pkt.src_port) if pkt.src_port is not None else "-"
        dst_p = str(pkt.dst_port) if pkt.dst_port is not None else "-"

        values = [
            str(pkt.packet_number),
            pkt.timestamp_str,
            pkt.src_ip,
            pkt.dst_ip,
            src_p,
            dst_p,
            pkt.protocol,
            f"{pkt.length} B",
            pkt.tcp_flags,
        ]
        for col, text in enumerate(values):
            item = QTableWidgetItem(text)
            if col == 0:
                item.setData(Qt.ItemDataRole.UserRole, pkt.packet_number)
                item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            elif col in (4, 5, 7):
                item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            elif col in (6, 8):
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            if col == 8 and text != "-":
                if "R" in text:
                    item.setForeground(QColor(THEME["status_red"]))
                elif "S" in text:
                    item.setForeground(QColor(THEME["accent_cyan"]))
                else:
                    item.setForeground(QColor(THEME["text_secondary"]))
            self.table.setItem(row, col, item)

    def _update_count_label(self) -> None:
        self.lbl_counts.setText(
            f"Showing {self.table.rowCount():,} / {len(self._all_records):,} packets"
        )

    def _on_selection_changed(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, 0)
        if not item:
            return
        pkt_num = int(item.data(Qt.ItemDataRole.UserRole))
        pkt = self._packet_map.get(pkt_num)
        if not pkt:
            return
        self._selected_pkt_num = pkt_num
        self.btn_open_details.setEnabled(True)
        self.lbl_preview_title.setText(
            f"Packet #{pkt.packet_number}  •  {pkt.protocol}  •  {pkt.length} bytes"
        )
        preview = (
            f"Summary : {pkt.summary}\n"
            f"Flow    : {pkt.src_ip}:{pkt.src_port or '-'}  →  "
            f"{pkt.dst_ip}:{pkt.dst_port or '-'}  |  Flags: {pkt.tcp_flags}  |  TTL: {pkt.ttl or '-'}\n\n"
            f"{pkt.hex_dump[:900]}"
        )
        self.preview_text.setPlainText(preview)
        self.packet_selected.emit(pkt_num)

    def _on_double_click(self, row: int, _col: int) -> None:
        item = self.table.item(row, 0)
        if item:
            pkt_num = int(item.data(Qt.ItemDataRole.UserRole))
            self.inspect_full_requested.emit(pkt_num)

    def _open_full_details(self) -> None:
        if self._selected_pkt_num is not None:
            self.inspect_full_requested.emit(self._selected_pkt_num)
