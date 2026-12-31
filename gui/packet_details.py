"""Dedicated Packet Analysis / Details screen with header tree and raw hex dump."""

from __future__ import annotations

from typing import Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from config import PROTOCOL_COLORS, THEME
from core.packet_analyzer import PacketRecord
from gui.theme import CardFrame, make_page_header
from utils.helpers import resolve_tcp_flags_description


class PacketDetailsView(QWidget):
    """Deep inspection panel for an individual captured packet."""

    back_to_capture_requested = pyqtSignal()
    navigate_packet_requested = pyqtSignal(int)  # delta: -1 or +1

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._current_packet: Optional[PacketRecord] = None

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        # Header row
        hdr = QHBoxLayout()
        hdr.addWidget(
            make_page_header(
                "Packet Analysis",
                "Layer-by-layer protocol headers, endpoints, TCP flags, and raw hexadecimal payload",
            )
        )
        hdr.addStretch(1)

        self.btn_prev = QPushButton("← Prev")
        self.btn_prev.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_prev.clicked.connect(lambda: self.navigate_packet_requested.emit(-1))
        self.btn_next = QPushButton("Next →")
        self.btn_next.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_next.clicked.connect(lambda: self.navigate_packet_requested.emit(1))
        self.btn_copy_hex = QPushButton("Copy Hex")
        self.btn_copy_hex.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_copy_hex.clicked.connect(self._copy_hex)
        self.btn_back = QPushButton("Back to Live Capture")
        self.btn_back.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_back.clicked.connect(self.back_to_capture_requested.emit)

        hdr.addWidget(self.btn_prev)
        hdr.addWidget(self.btn_next)
        hdr.addWidget(self.btn_copy_hex)
        hdr.addWidget(self.btn_back)
        root.addLayout(hdr)

        # Banner summary card
        self.banner_card = CardFrame()
        b_layout = QHBoxLayout(self.banner_card)
        b_layout.setContentsMargins(16, 12, 16, 12)
        self.lbl_packet_title = QLabel("No packet selected")
        self.lbl_packet_title.setStyleSheet(
            f"color: {THEME['text_primary']}; font-size: 14px; font-weight: 700;"
        )
        self.lbl_packet_sub = QLabel(
            "Select a packet in the Live Packet Capture table to analyze its headers and raw bytes."
        )
        self.lbl_packet_sub.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12px;")
        self.lbl_proto_tag = QLabel("NONE")
        self.lbl_proto_tag.setStyleSheet(
            f"background-color: {THEME['bg_input']}; color: {THEME['text_muted']}; "
            f"border: 1px solid {THEME['border']}; border-radius: 10px; "
            f"padding: 4px 12px; font-size: 11px; font-weight: 700;"
        )
        col_txt = QVBoxLayout()
        col_txt.setSpacing(2)
        col_txt.addWidget(self.lbl_packet_title)
        col_txt.addWidget(self.lbl_packet_sub)
        b_layout.addLayout(col_txt, 1)
        b_layout.addWidget(self.lbl_proto_tag)
        root.addWidget(self.banner_card)

        # 4 Detail Info Cards
        info_grid = QGridLayout()
        info_grid.setSpacing(12)
        self._info_values: dict[str, QLabel] = {}
        card_defs = [
            ("src", "SOURCE ENDPOINT", "—"),
            ("dst", "DESTINATION ENDPOINT", "—"),
            ("proto", "PROTOCOL & FLAGS", "—"),
            ("size", "LENGTH & METADATA", "—"),
        ]
        for idx, (key, title, default) in enumerate(card_defs):
            card = CardFrame()
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 10, 14, 10)
            cl.setSpacing(4)
            t_lbl = QLabel(title)
            t_lbl.setStyleSheet(
                f"color: {THEME['text_muted']}; font-size: 10px; font-weight: 700; letter-spacing: 0.9px;"
            )
            v_lbl = QLabel(default)
            v_lbl.setStyleSheet(
                f"color: {THEME['text_primary']}; font-size: 12.5px; font-weight: 600;"
            )
            v_lbl.setWordWrap(True)
            v_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            cl.addWidget(t_lbl)
            cl.addWidget(v_lbl)
            info_grid.addWidget(card, 0, idx)
            info_grid.setColumnStretch(idx, 1)
            self._info_values[key] = v_lbl
        root.addLayout(info_grid)

        # Splitter: Layer-by-layer header tree | Raw / ASCII tabs
        splitter = QSplitter(Qt.Orientation.Horizontal)

        tree_card = CardFrame()
        tl = QVBoxLayout(tree_card)
        tl.setContentsMargins(14, 12, 14, 12)
        tl.setSpacing(8)
        t_title = QLabel("Protocol Header Breakdown")
        t_title.setObjectName("CardTitle")
        tl.addWidget(t_title)

        self.header_tree = QTreeWidget()
        self.header_tree.setHeaderLabels(["Layer / Field", "Value"])
        self.header_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.header_tree.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        tl.addWidget(self.header_tree)

        raw_tabs = QTabWidget()
        self.hex_edit = QPlainTextEdit()
        self.hex_edit.setReadOnly(True)
        self.hex_edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.hex_edit.setStyleSheet("font-size: 11px;")
        self.ascii_edit = QPlainTextEdit()
        self.ascii_edit.setReadOnly(True)
        raw_tabs.addTab(self.hex_edit, "Raw Hex + ASCII Dump")
        raw_tabs.addTab(self.ascii_edit, "Decoded Payload Preview")

        splitter.addWidget(tree_card)
        splitter.addWidget(raw_tabs)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 5)
        splitter.setSizes([470, 590])
        root.addWidget(splitter, 1)

        self.btn_copy_hex.setEnabled(False)

    def display_packet(self, pkt: PacketRecord) -> None:
        self._current_packet = pkt
        self.btn_copy_hex.setEnabled(True)

        self.lbl_packet_title.setText(
            f"Packet #{pkt.packet_number}  —  {pkt.full_timestamp}"
        )
        self.lbl_packet_sub.setText(pkt.summary)

        color = PROTOCOL_COLORS.get(pkt.protocol.upper(), THEME["proto_other"])
        self.lbl_proto_tag.setText(pkt.protocol)
        self.lbl_proto_tag.setStyleSheet(
            f"background-color: {THEME['bg_input']}; color: {color}; "
            f"border: 1px solid {color}; border-radius: 10px; "
            f"padding: 4px 12px; font-size: 11px; font-weight: 700;"
        )

        src_port = f":{pkt.src_port}" if pkt.src_port is not None else ""
        dst_port = f":{pkt.dst_port}" if pkt.dst_port is not None else ""
        self._info_values["src"].setText(f"{pkt.src_ip}{src_port}\nMAC: {pkt.src_mac}")
        self._info_values["dst"].setText(f"{pkt.dst_ip}{dst_port}\nMAC: {pkt.dst_mac}")

        flag_desc = resolve_tcp_flags_description(pkt.tcp_flags)
        self._info_values["proto"].setText(
            f"{pkt.protocol} ({pkt.ip_version})  •  Service: {pkt.service}\nFlags: {pkt.tcp_flags} ({flag_desc})"
        )
        ttl_txt = str(pkt.ttl) if pkt.ttl is not None else "N/A"
        self._info_values["size"].setText(f"{pkt.length} bytes\nTTL / Hop Limit: {ttl_txt}")

        # Populate header tree
        self.header_tree.clear()
        for layer in pkt.layers:
            parent_item = QTreeWidgetItem([str(layer.get("name", "Layer")), ""])
            parent_item.setExpanded(True)
            font = parent_item.font(0)
            font.setBold(True)
            parent_item.setFont(0, font)
            self.header_tree.addTopLevelItem(parent_item)
            fields: dict[str, object] = layer.get("fields", {})
            for fk, fv in fields.items():
                child = QTreeWidgetItem([str(fk), str(fv)])
                parent_item.addChild(child)
        self.header_tree.expandAll()

        self.hex_edit.setPlainText(pkt.hex_dump)
        self.ascii_edit.setPlainText(
            pkt.payload_preview
            if pkt.payload_preview
            else "(No application-layer payload bytes in this packet)"
        )

    def clear_view(self) -> None:
        self._current_packet = None
        self.btn_copy_hex.setEnabled(False)
        self.lbl_packet_title.setText("No packet selected")
        self.lbl_packet_sub.setText(
            "Select a packet in the Live Packet Capture table to analyze its headers and raw bytes."
        )
        self.lbl_proto_tag.setText("NONE")
        for lbl in self._info_values.values():
            lbl.setText("—")
        self.header_tree.clear()
        self.hex_edit.clear()
        self.ascii_edit.clear()

    def _copy_hex(self) -> None:
        if not self._current_packet:
            return
        cb = QApplication.clipboard()
        if cb:
            cb.setText(self._current_packet.hex_dump)
