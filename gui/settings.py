"""Application Settings view allowing persistent configuration of capture and UI behavior."""

from __future__ import annotations

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from config import AppSettings, THEME
from core.packet_capture import NetworkInterfaceInfo
from gui.theme import CardFrame, make_page_header


class SettingsView(QWidget):
    """Configures capture interface defaults, BPF filters, buffer limits, and reports path."""

    settings_saved = pyqtSignal(object)  # AppSettings
    reset_requested = pyqtSignal()

    def __init__(self, settings: AppSettings, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._current_settings = settings

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 24)
        root.setSpacing(18)

        root.addWidget(
            make_page_header(
                "Settings",
                "Configure Scapy capture preferences, display limits, and default report directory",
            )
        )

        # Capture Configuration Card
        cap_card = CardFrame()
        cl = QVBoxLayout(cap_card)
        cl.setContentsMargins(20, 18, 20, 18)
        cl.setSpacing(14)
        ct = QLabel("Capture Configuration")
        ct.setObjectName("CardTitle")
        cl.addWidget(ct)

        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(12)

        def _lbl(txt: str) -> QLabel:
            l = QLabel(txt)
            l.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12.5px; font-weight: 500;")
            return l

        self.default_iface_combo = QComboBox()
        grid.addWidget(_lbl("Default Network Interface"), 0, 0)
        grid.addWidget(self.default_iface_combo, 0, 1)

        self.bpf_input = QLineEdit()
        self.bpf_input.setPlaceholderText("e.g., tcp or udp or port 443 (leave empty for all traffic)")
        grid.addWidget(_lbl("Optional BPF Capture Filter"), 1, 0)
        grid.addWidget(self.bpf_input, 1, 1)

        self.max_packets_spin = QSpinBox()
        self.max_packets_spin.setRange(100, 50000)
        self.max_packets_spin.setSingleStep(500)
        self.max_packets_spin.setSuffix(" packets")
        grid.addWidget(_lbl("Max Stored Packet Buffer"), 2, 0)
        grid.addWidget(self.max_packets_spin, 2, 1)

        self.max_rows_spin = QSpinBox()
        self.max_rows_spin.setRange(100, 10000)
        self.max_rows_spin.setSingleStep(250)
        self.max_rows_spin.setSuffix(" rows")
        grid.addWidget(_lbl("Live Table Row Limit"), 3, 0)
        grid.addWidget(self.max_rows_spin, 3, 1)

        self.refresh_spin = QSpinBox()
        self.refresh_spin.setRange(250, 5000)
        self.refresh_spin.setSingleStep(250)
        self.refresh_spin.setSuffix(" ms")
        grid.addWidget(_lbl("Chart Refresh Interval"), 4, 0)
        grid.addWidget(self.refresh_spin, 4, 1)

        # Reports Directory
        rep_row = QHBoxLayout()
        self.reports_dir_input = QLineEdit()
        btn_browse = QPushButton("Browse...")
        btn_browse.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_browse.clicked.connect(self._browse_reports_dir)
        rep_row.addWidget(self.reports_dir_input, 1)
        rep_row.addWidget(btn_browse)
        grid.addWidget(_lbl("Reports Output Folder"), 5, 0)
        grid.addLayout(rep_row, 5, 1)

        grid.setColumnStretch(1, 1)
        cl.addLayout(grid)

        self.chk_promisc = QCheckBox("Enable promiscuous mode (capture all packets visible on interface)")
        self.chk_autoscroll = QCheckBox("Auto-scroll live packet table to newest frame")
        self.chk_rdns = QCheckBox("Resolve reverse DNS hostnames (may slow high-rate capture)")
        cl.addSpacing(4)
        cl.addWidget(self.chk_promisc)
        cl.addWidget(self.chk_autoscroll)
        cl.addWidget(self.chk_rdns)
        root.addWidget(cap_card)

        # Actions bar
        action_row = QHBoxLayout()
        self.lbl_feedback = QLabel("")
        self.lbl_feedback.setStyleSheet(f"color: {THEME['status_green']}; font-size: 12px; font-weight: 600;")
        action_row.addWidget(self.lbl_feedback)
        action_row.addStretch(1)

        btn_reset = QPushButton("Reset Defaults")
        btn_reset.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_reset.clicked.connect(self.reset_requested.emit)

        btn_save = QPushButton("Save Settings")
        btn_save.setObjectName("PrimaryBtn")
        btn_save.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_save.clicked.connect(self._save)

        action_row.addWidget(btn_reset)
        action_row.addWidget(btn_save)
        root.addLayout(action_row)
        root.addStretch(1)

        self.load_values(settings)

    def set_interfaces(self, interfaces: list[NetworkInterfaceInfo]) -> None:
        current = self._current_settings.default_interface
        self.default_iface_combo.clear()
        self.default_iface_combo.addItem("Auto-select best active interface", "")
        sel_idx = 0
        for idx, info in enumerate(interfaces, start=1):
            self.default_iface_combo.addItem(info.label, info.scapy_name)
            if current and info.scapy_name == current:
                sel_idx = idx
        self.default_iface_combo.setCurrentIndex(sel_idx)

    def load_values(self, settings: AppSettings) -> None:
        self._current_settings = settings
        self.bpf_input.setText(settings.bpf_filter)
        self.max_packets_spin.setValue(settings.max_packets)
        self.max_rows_spin.setValue(settings.max_table_rows)
        self.refresh_spin.setValue(settings.refresh_interval_ms)
        self.reports_dir_input.setText(settings.reports_dir)
        self.chk_promisc.setChecked(settings.promiscuous_mode)
        self.chk_autoscroll.setChecked(settings.auto_scroll)
        self.chk_rdns.setChecked(settings.resolve_hostnames)

        # Match interface dropdown if populated
        for i in range(self.default_iface_combo.count()):
            if str(self.default_iface_combo.itemData(i) or "") == settings.default_interface:
                self.default_iface_combo.setCurrentIndex(i)
                break

    def _browse_reports_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(
            self, "Select Reports Output Directory", self.reports_dir_input.text()
        )
        if chosen:
            self.reports_dir_input.setText(chosen)

    def _save(self) -> None:
        updated = AppSettings(
            default_interface=str(self.default_iface_combo.currentData() or ""),
            bpf_filter=self.bpf_input.text().strip(),
            max_packets=self.max_packets_spin.value(),
            refresh_interval_ms=self.refresh_spin.value(),
            promiscuous_mode=self.chk_promisc.isChecked(),
            auto_scroll=self.chk_autoscroll.isChecked(),
            resolve_hostnames=self.chk_rdns.isChecked(),
            reports_dir=self.reports_dir_input.text().strip(),
            max_table_rows=self.max_rows_spin.value(),
        ).sanitize()
        self._current_settings = updated
        self.lbl_feedback.setText("Settings saved successfully.")
        self.settings_saved.emit(updated)
