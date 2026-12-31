"""Top navigation bar showing brand logo, network connection status, and live indicator."""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from config import APP_NAME, APP_SUBTITLE, THEME
from gui.theme import load_svg_pixmap


class TopBar(QFrame):
    """Persistent top header bar for Packet Pulse."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("TopBar")
        self.setFixedHeight(64)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(18, 8, 20, 8)
        layout.setSpacing(14)

        # Logo
        logo_label = QLabel()
        logo_label.setPixmap(load_svg_pixmap("logo.svg", size=38))
        logo_label.setFixedSize(40, 40)
        logo_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        # Brand title + subtitle
        brand_col = QVBoxLayout()
        brand_col.setSpacing(0)
        title_lbl = QLabel(APP_NAME)
        title_lbl.setObjectName("BrandTitle")
        subtitle_lbl = QLabel(APP_SUBTITLE)
        subtitle_lbl.setObjectName("BrandSubtitle")
        brand_col.addWidget(title_lbl)
        brand_col.addWidget(subtitle_lbl)

        layout.addWidget(logo_label)
        layout.addLayout(brand_col)
        layout.addStretch(1)

        # Network connection status pill
        self.net_pill = QFrame()
        self.net_pill.setObjectName("StatusPill")
        net_layout = QHBoxLayout(self.net_pill)
        net_layout.setContentsMargins(12, 6, 12, 6)
        net_layout.setSpacing(8)
        self.net_dot = QFrame()
        self.net_dot.setFixedSize(8, 8)
        self.net_text = QLabel("Checking network...")
        self.net_text.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12px; font-weight: 500;")
        net_layout.addWidget(self.net_dot)
        net_layout.addWidget(self.net_text)

        # Live monitoring status pill
        self.live_pill = QFrame()
        self.live_pill.setObjectName("StatusPill")
        live_layout = QHBoxLayout(self.live_pill)
        live_layout.setContentsMargins(12, 6, 12, 6)
        live_layout.setSpacing(8)
        self.live_dot = QFrame()
        self.live_dot.setFixedSize(9, 9)
        self.live_text = QLabel("IDLE")
        self.live_text.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 11.5px; font-weight: 700; letter-spacing: 0.8px;")
        live_layout.addWidget(self.live_dot)
        live_layout.addWidget(self.live_text)

        layout.addWidget(self.net_pill)
        layout.addWidget(self.live_pill)

        self.set_network_status(False, "Checking network...")
        self.set_capture_state(False)
        self._pulse_on = True

    def set_network_status(self, connected: bool, label: str) -> None:
        color = THEME["status_green"] if connected else THEME["status_amber"]
        self.net_dot.setStyleSheet(
            f"background-color: {color}; border-radius: 4px; border: none;"
        )
        self.net_text.setText(label)

    def set_capture_state(self, capturing: bool, pps: int = 0) -> None:
        if capturing:
            self.live_dot.setStyleSheet(
                f"background-color: {THEME['status_green']}; border-radius: 4px; border: none;"
            )
            self.live_pill.setStyleSheet(
                f"QFrame#StatusPill {{ background-color: rgba(16, 185, 129, 0.12); "
                f"border: 1px solid rgba(16, 185, 129, 0.45); border-radius: 14px; }}"
            )
            self.live_text.setText(f"LIVE  •  {pps} pps")
            self.live_text.setStyleSheet(
                f"color: {THEME['status_green']}; font-size: 11.5px; font-weight: 700; letter-spacing: 0.8px;"
            )
        else:
            self.live_dot.setStyleSheet(
                f"background-color: {THEME['text_muted']}; border-radius: 4px; border: none;"
            )
            self.live_pill.setStyleSheet(
                f"QFrame#StatusPill {{ background-color: {THEME['bg_card']}; "
                f"border: 1px solid {THEME['border']}; border-radius: 14px; }}"
            )
            self.live_text.setText("STANDBY")
            self.live_text.setStyleSheet(
                f"color: {THEME['text_secondary']}; font-size: 11.5px; font-weight: 700; letter-spacing: 0.8px;"
            )

    def toggle_pulse(self, capturing: bool) -> None:
        if not capturing:
            return
        self._pulse_on = not self._pulse_on
        dot_color = THEME["status_green"] if self._pulse_on else "#065F46"
        self.live_dot.setStyleSheet(
            f"background-color: {dot_color}; border-radius: 4px; border: none;"
        )
