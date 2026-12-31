"""Left navigation sidebar with icons, active highlights, and system info footer."""

from __future__ import annotations

from PyQt6.QtCore import QSize, Qt, pyqtSignal
from PyQt6.QtWidgets import QFrame, QLabel, QPushButton, QVBoxLayout, QWidget

from config import APP_VERSION, THEME
from gui.theme import load_svg_icon

NAV_ITEMS: list[tuple[str, str, str, str]] = [
    ("dashboard", "Dashboard", "dashboard.svg", "MONITORING"),
    ("live_capture", "Live Packet Capture", "capture.svg", "MONITORING"),
    ("packet_details", "Packet Analysis", "analysis.svg", "MONITORING"),
    ("statistics", "Protocol Statistics", "stats.svg", "ANALYTICS"),
    ("traffic", "Traffic Visualization", "traffic.svg", "ANALYTICS"),
    ("export", "Export Reports", "export.svg", "SYSTEM"),
    ("settings", "Settings", "settings.svg", "SYSTEM"),
    ("about", "About Project", "about.svg", "SYSTEM"),
]


class Sidebar(QFrame):
    """Left navigation menu emitting route keys when clicked."""

    page_selected = pyqtSignal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self.setFixedWidth(212)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 14, 12, 14)
        layout.setSpacing(4)

        self._buttons: dict[str, tuple[QPushButton, str]] = {}
        last_section = ""

        for key, label, icon_file, section in NAV_ITEMS:
            if section != last_section:
                if last_section:
                    layout.addSpacing(8)
                sec_lbl = QLabel(section)
                sec_lbl.setObjectName("SidebarSectionLabel")
                layout.addWidget(sec_lbl)
                last_section = section

            btn = QPushButton(f"  {label}")
            btn.setObjectName("NavButton")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setIcon(load_svg_icon(icon_file, size=17, color=THEME["text_secondary"]))
            btn.setIconSize(QSize(17, 17))
            btn.setMinimumHeight(40)
            btn.setProperty("active", False)
            btn.clicked.connect(lambda _checked=False, k=key: self.select_page(k))
            layout.addWidget(btn)
            self._buttons[key] = (btn, icon_file)

        layout.addStretch(1)

        # Compact footer card
        footer = QFrame()
        footer.setObjectName("InnerPanel")
        f_layout = QVBoxLayout(footer)
        f_layout.setContentsMargins(12, 10, 12, 10)
        f_layout.setSpacing(3)

        engine_lbl = QLabel("Capture Engine: Scapy")
        engine_lbl.setStyleSheet(
            f"color: {THEME['text_primary']}; font-size: 11.5px; font-weight: 600;"
        )
        ver_lbl = QLabel(f"Packet Pulse v{APP_VERSION}")
        ver_lbl.setStyleSheet(f"color: {THEME['text_muted']}; font-size: 10.5px;")
        self.buffer_lbl = QLabel("Buffer: 0 packets")
        self.buffer_lbl.setStyleSheet(f"color: {THEME['accent_cyan']}; font-size: 10.5px;")

        f_layout.addWidget(engine_lbl)
        f_layout.addWidget(self.buffer_lbl)
        f_layout.addWidget(ver_lbl)
        layout.addWidget(footer)

        self.set_active("dashboard")

    def set_active(self, key: str) -> None:
        for k, (btn, icon_file) in self._buttons.items():
            is_active = k == key
            btn.setProperty("active", is_active)
            color = THEME["accent_cyan"] if is_active else THEME["text_secondary"]
            btn.setIcon(load_svg_icon(icon_file, size=17, color=color))
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def select_page(self, key: str) -> None:
        self.set_active(key)
        self.page_selected.emit(key)

    def set_buffer_count(self, count: int) -> None:
        self.buffer_lbl.setText(f"Buffer: {count:,} packets")
