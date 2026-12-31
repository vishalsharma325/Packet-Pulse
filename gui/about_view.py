"""About Project view presenting architecture, technology stack, and ethical use notice."""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from config import APP_NAME, APP_SUBTITLE, APP_VERSION, THEME
from gui.theme import CardFrame, load_svg_pixmap, make_page_header


class AboutView(QWidget):
    """Professional project overview suitable for demos and portfolio reviews."""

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
                "About Project",
                "Overview, modular architecture, and responsible-use statement for Packet Pulse",
            )
        )

        # Hero Card
        hero = CardFrame()
        hl = QHBoxLayout(hero)
        hl.setContentsMargins(22, 20, 22, 20)
        hl.setSpacing(18)
        logo = QLabel()
        logo.setPixmap(load_svg_pixmap("logo.svg", size=64))
        logo.setFixedSize(68, 68)
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)

        htxt = QVBoxLayout()
        htxt.setSpacing(4)
        title = QLabel(f"{APP_NAME}  v{APP_VERSION}")
        title.setStyleSheet(
            f"color: {THEME['accent_cyan']}; font-size: 20px; font-weight: 700; letter-spacing: 1.5px;"
        )
        sub = QLabel(APP_SUBTITLE)
        sub.setStyleSheet(f"color: {THEME['text_primary']}; font-size: 13px; font-weight: 600;")
        desc = QLabel(
            "Packet Pulse is a real-time desktop network packet analyzer engineered with Python, "
            "Scapy, PyQt6, and Matplotlib. It captures live frames on a non-blocking background thread, "
            "dissects Ethernet/IP/TCP/UDP/ICMP/ARP/DNS headers, visualizes traffic dynamics, and exports "
            "structured CSV, JSON, HTML, and TXT reports."
        )
        desc.setWordWrap(True)
        desc.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12.5px; line-height: 1.4;")
        htxt.addWidget(title)
        htxt.addWidget(sub)
        htxt.addSpacing(4)
        htxt.addWidget(desc)

        hl.addWidget(logo)
        hl.addLayout(htxt, 1)
        root.addWidget(hero)

        # Grid: Features | Tech Stack
        grid = QGridLayout()
        grid.setSpacing(16)

        feat_card = CardFrame()
        fl = QVBoxLayout(feat_card)
        fl.setContentsMargins(18, 16, 18, 16)
        fl.setSpacing(8)
        ft = QLabel("Core Capabilities")
        ft.setObjectName("CardTitle")
        fl.addWidget(ft)
        for item in [
            "Real-time Scapy capture on a dedicated background thread",
            "Live interface enumeration and Npcap/permission diagnostics",
            "Protocol badges, instant search, and TCP/UDP/ICMP/Other filtering",
            "Layer-by-layer header inspector with raw hex + ASCII payload dump",
            "Live KPI cards, traffic rate chart, donut chart, and top talkers",
            "One-click CSV, JSON, HTML, and plain-text analysis reports",
        ]:
            lbl = QLabel(f"  •  {item}")
            lbl.setWordWrap(True)
            lbl.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12.5px;")
            fl.addWidget(lbl)
        fl.addStretch(1)

        tech_card = CardFrame()
        tl = QVBoxLayout(tech_card)
        tl.setContentsMargins(18, 16, 18, 16)
        tl.setSpacing(8)
        tt = QLabel("Technology Stack & Architecture")
        tt.setObjectName("CardTitle")
        tl.addWidget(tt)
        for name, role in [
            ("Python 3.10+", "Application runtime & threading"),
            ("Scapy", "Packet capture, BPF filters & protocol dissection"),
            ("PyQt6", "Modern dark cybersecurity desktop interface"),
            ("Matplotlib", "Embedded real-time charts & analytics"),
            ("psutil", "Active network interface & link status"),
            ("core / gui / utils", "Clean separation of engine, UI, and exporters"),
        ]:
            row = QHBoxLayout()
            k = QLabel(name)
            k.setStyleSheet(f"color: {THEME['accent_cyan']}; font-size: 12.5px; font-weight: 600;")
            k.setFixedWidth(145)
            v = QLabel(role)
            v.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12px;")
            row.addWidget(k)
            row.addWidget(v, 1)
            tl.addLayout(row)
        tl.addStretch(1)

        grid.addWidget(feat_card, 0, 0)
        grid.addWidget(tech_card, 0, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        root.addLayout(grid)

        # Ethics notice card
        ethics = CardFrame()
        el = QVBoxLayout(ethics)
        el.setContentsMargins(18, 14, 18, 14)
        el.setSpacing(4)
        et = QLabel("Authorized & Educational Use Notice")
        et.setStyleSheet(f"color: {THEME['status_amber']}; font-size: 13px; font-weight: 700;")
        ed = QLabel(
            "Packet Pulse is built for network troubleshooting, cybersecurity education, and defensive "
            "monitoring. Capture and inspect traffic only on networks and devices you own or have explicit "
            "authorization to analyze."
        )
        ed.setWordWrap(True)
        ed.setStyleSheet(f"color: {THEME['text_secondary']}; font-size: 12px;")
        el.addWidget(et)
        el.addWidget(ed)
        root.addWidget(ethics)
        root.addStretch(1)
