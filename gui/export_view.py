"""Export Reports view for CSV, JSON, HTML, and TXT packet analysis exports."""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from config import THEME
from gui.theme import CardFrame, make_page_header
from utils.helpers import format_bytes


class ExportView(QWidget):
    """Report generation hub for captured packet data."""

    export_csv_requested = pyqtSignal()
    export_json_requested = pyqtSignal(bool)  # include_hex
    export_html_requested = pyqtSignal()
    export_txt_requested = pyqtSignal()

    def __init__(self, reports_dir: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._reports_dir = Path(reports_dir)

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 24)
        root.setSpacing(18)

        hdr = QHBoxLayout()
        hdr.addWidget(
            make_page_header(
                "Export Reports",
                "Export captured packets and generate formatted network analysis reports",
            )
        )
        hdr.addStretch(1)
        self.lbl_available = QLabel("0 packets ready to export")
        self.lbl_available.setStyleSheet(
            f"color: {THEME['accent_cyan']}; font-size: 12px; font-weight: 600;"
        )
        hdr.addWidget(self.lbl_available)
        root.addLayout(hdr)

        # Export cards grid
        grid = QGridLayout()
        grid.setSpacing(16)

        # CSV Card
        csv_card = self._build_export_card(
            "CSV Packet Export",
            "Spreadsheet-ready table containing timestamps, IPs, ports, protocols, lengths, TCP flags, TTL, and summaries.",
            "Export to CSV",
            THEME["proto_tcp"],
            self.export_csv_requested.emit,
        )
        # JSON Card
        json_card = CardFrame()
        jl = QVBoxLayout(json_card)
        jl.setContentsMargins(18, 16, 18, 16)
        jl.setSpacing(10)
        jt = QLabel("JSON Structured Export")
        jt.setStyleSheet(f"color: {THEME['proto_udp']}; font-size: 14px; font-weight: 700;")
        jd = QLabel(
            "Machine-readable export including statistics snapshot, parsed protocol layer headers, and optional raw hex dumps."
        )
        jd.setWordWrap(True)
        jd.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12px;")
        self.chk_include_hex = QCheckBox("Include raw hex payload dump in JSON")
        self.chk_include_hex.setChecked(True)
        jbtn = QPushButton("Export to JSON")
        jbtn.setCursor(Qt.CursorShape.PointingHandCursor)
        jbtn.clicked.connect(
            lambda: self.export_json_requested.emit(self.chk_include_hex.isChecked())
        )
        jl.addWidget(jt)
        jl.addWidget(jd)
        jl.addWidget(self.chk_include_hex)
        jl.addStretch(1)
        jl.addWidget(jbtn)

        # HTML Report Card
        html_card = self._build_export_card(
            "HTML Analysis Report",
            "Executive dark-theme report with KPI summary, protocol breakdown, top talkers, top ports, and packet preview table.",
            "Save HTML Report",
            THEME["accent_cyan"],
            self.export_html_requested.emit,
        )
        # TXT Report Card
        txt_card = self._build_export_card(
            "Text Summary Report",
            "Lightweight plain-text report suitable for email, college lab submissions, documentation, and quick archiving.",
            "Save TXT Report",
            THEME["proto_icmp"],
            self.export_txt_requested.emit,
        )

        grid.addWidget(csv_card, 0, 0)
        grid.addWidget(json_card, 0, 1)
        grid.addWidget(html_card, 1, 0)
        grid.addWidget(txt_card, 1, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        root.addLayout(grid)

        # Recent Reports Card
        recent_card = CardFrame()
        rl = QVBoxLayout(recent_card)
        rl.setContentsMargins(16, 14, 16, 14)
        rl.setSpacing(10)

        rh = QHBoxLayout()
        r_title = QLabel("Saved Reports in Output Directory")
        r_title.setObjectName("CardTitle")
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_refresh.clicked.connect(self.refresh_reports_list)
        self.btn_open_folder = QPushButton("Open Reports Folder")
        self.btn_open_folder.setCursor(Qt.CursorShape.PointingHandCursor)
        self.btn_open_folder.clicked.connect(self._open_reports_folder)
        rh.addWidget(r_title)
        rh.addStretch(1)
        rh.addWidget(self.btn_refresh)
        rh.addWidget(self.btn_open_folder)
        rl.addLayout(rh)

        self.reports_table = QTableWidget(0, 4)
        self.reports_table.setHorizontalHeaderLabels(["File Name", "Format", "Size", "Modified"])
        self.reports_table.setAlternatingRowColors(True)
        self.reports_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.reports_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.reports_table.verticalHeader().setVisible(False)
        self.reports_table.setShowGrid(False)
        self.reports_table.setMinimumHeight(180)
        hdr_v = self.reports_table.horizontalHeader()
        hdr_v.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr_v.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr_v.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr_v.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        rl.addWidget(self.reports_table)
        root.addWidget(recent_card, 1)

        self.refresh_reports_list()

    def _build_export_card(
        self,
        title: str,
        description: str,
        btn_label: str,
        accent: str,
        callback: object,
    ) -> CardFrame:
        card = CardFrame()
        layout = QVBoxLayout(card)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)
        t_lbl = QLabel(title)
        t_lbl.setStyleSheet(f"color: {accent}; font-size: 14px; font-weight: 700;")
        d_lbl = QLabel(description)
        d_lbl.setWordWrap(True)
        d_lbl.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12px;")
        btn = QPushButton(btn_label)
        btn.setObjectName("PrimaryBtn" if accent == THEME["accent_cyan"] else "")
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.clicked.connect(callback)  # type: ignore[arg-type]
        layout.addWidget(t_lbl)
        layout.addWidget(d_lbl)
        layout.addStretch(1)
        layout.addWidget(btn)
        return card

    def set_reports_dir(self, path: str) -> None:
        self._reports_dir = Path(path)
        self.refresh_reports_list()

    def set_packet_count(self, count: int) -> None:
        self.lbl_available.setText(f"{count:,} packets ready to export")

    def refresh_reports_list(self) -> None:
        if not self._reports_dir.exists():
            self.reports_table.setRowCount(0)
            return
        files = [
            f
            for f in self._reports_dir.iterdir()
            if f.is_file() and f.suffix.lower() in (".csv", ".json", ".html", ".txt")
        ]
        files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        self.reports_table.setRowCount(len(files))
        for row, f in enumerate(files):
            st = f.stat()
            mod = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
            self.reports_table.setItem(row, 0, QTableWidgetItem(f.name))
            fmt_item = QTableWidgetItem(f.suffix.lstrip(".").upper())
            fmt_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.reports_table.setItem(row, 1, fmt_item)
            sz_item = QTableWidgetItem(format_bytes(st.st_size))
            sz_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            self.reports_table.setItem(row, 2, sz_item)
            self.reports_table.setItem(row, 3, QTableWidgetItem(mod))

    def _open_reports_folder(self) -> None:
        self._reports_dir.mkdir(parents=True, exist_ok=True)
        path_str = str(self._reports_dir)
        try:
            if sys.platform == "win32":
                os.startfile(path_str)  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", path_str])
            else:
                subprocess.Popen(["xdg-open", path_str])
        except Exception:
            pass
