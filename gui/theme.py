"""Central dark cybersecurity stylesheet, SVG icon loader, and reusable card widgets."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QByteArray, QSize, Qt
from PyQt6.QtGui import QColor, QIcon, QPainter, QPixmap
from PyQt6.QtSvg import QSvgRenderer
from PyQt6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from config import ICONS_DIR, THEME


def load_svg_pixmap(filename: str, size: int = 20, color: Optional[str] = None) -> QPixmap:
    """Render an SVG file from assets/icons into a crisp HiDPI QPixmap."""
    path: Path = ICONS_DIR / filename
    if not path.exists():
        pix = QPixmap(size, size)
        pix.fill(Qt.GlobalColor.transparent)
        return pix

    svg_text = path.read_text(encoding="utf-8")
    if color:
        svg_text = svg_text.replace('stroke="#94A3B8"', f'stroke="{color}"')

    renderer = QSvgRenderer(QByteArray(svg_text.encode("utf-8")))
    dpr = 2.0
    px_size = int(size * dpr)
    pixmap = QPixmap(px_size, px_size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    renderer.render(painter)
    painter.end()
    pixmap.setDevicePixelRatio(dpr)
    return pixmap


def load_svg_icon(filename: str, size: int = 18, color: Optional[str] = None) -> QIcon:
    """Load an SVG icon as a QIcon."""
    return QIcon(load_svg_pixmap(filename, size=size, color=color))


def build_stylesheet() -> str:
    """Return the unified dark navy/charcoal cybersecurity QSS stylesheet."""
    t = THEME
    return f"""
    * {{
        font-family: "Segoe UI", "Inter", Arial, sans-serif;
        outline: none;
    }}

    QMainWindow, QWidget#AppRoot {{
        background-color: {t["bg_app"]};
        color: {t["text_primary"]};
    }}

    /* Top Navigation Bar */
    QFrame#TopBar {{
        background-color: {t["bg_topbar"]};
        border-bottom: 1px solid {t["border"]};
    }}

    QLabel#BrandTitle {{
        color: {t["text_primary"]};
        font-size: 16px;
        font-weight: 700;
        letter-spacing: 1.8px;
    }}

    QLabel#BrandSubtitle {{
        color: {t["text_secondary"]};
        font-size: 11px;
        letter-spacing: 0.3px;
    }}

    QFrame#StatusPill {{
        background-color: {t["bg_card"]};
        border: 1px solid {t["border"]};
        border-radius: 14px;
    }}

    /* Left Sidebar */
    QFrame#Sidebar {{
        background-color: {t["bg_sidebar"]};
        border-right: 1px solid {t["border"]};
    }}

    QLabel#SidebarSectionLabel {{
        color: {t["text_muted"]};
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 1.2px;
        padding-left: 14px;
        padding-top: 10px;
        padding-bottom: 4px;
    }}

    QPushButton#NavButton {{
        background-color: transparent;
        color: {t["text_secondary"]};
        border: 1px solid transparent;
        border-radius: 9px;
        padding: 10px 14px;
        text-align: left;
        font-size: 13px;
        font-weight: 500;
    }}

    QPushButton#NavButton:hover {{
        background-color: {t["bg_card"]};
        color: {t["text_primary"]};
        border: 1px solid {t["border_subtle"]};
    }}

    QPushButton#NavButton[active="true"] {{
        background-color: rgba(34, 211, 238, 0.10);
        color: {t["accent_cyan"]};
        border: 1px solid rgba(34, 211, 238, 0.35);
        font-weight: 600;
    }}

    /* Cards */
    QFrame#Card {{
        background-color: {t["bg_card"]};
        border: 1px solid {t["border"]};
        border-radius: 12px;
    }}

    QFrame#StatCard {{
        background-color: {t["bg_card"]};
        border: 1px solid {t["border"]};
        border-radius: 12px;
    }}

    QFrame#StatCard:hover {{
        background-color: {t["bg_card_alt"]};
        border: 1px solid {t["border_strong"]};
    }}

    QFrame#InnerPanel {{
        background-color: {t["bg_input"]};
        border: 1px solid {t["border_subtle"]};
        border-radius: 8px;
    }}

    /* Typography */
    QLabel#PageTitle {{
        color: {t["text_primary"]};
        font-size: 20px;
        font-weight: 700;
    }}

    QLabel#PageSubtitle {{
        color: {t["text_secondary"]};
        font-size: 12.5px;
    }}

    QLabel#CardTitle {{
        color: {t["text_primary"]};
        font-size: 13.5px;
        font-weight: 600;
    }}

    QLabel#CardHint {{
        color: {t["text_muted"]};
        font-size: 11px;
    }}

    QLabel#StatLabel {{
        color: {t["text_secondary"]};
        font-size: 12px;
        font-weight: 500;
    }}

    QLabel#StatValue {{
        color: {t["text_primary"]};
        font-size: 26px;
        font-weight: 700;
    }}

    QLabel#StatMeta {{
        color: {t["text_muted"]};
        font-size: 11px;
    }}

    QLabel#MonoText {{
        font-family: "Cascadia Mono", "Consolas", "Courier New", monospace;
        color: {t["text_primary"]};
    }}

    /* Buttons */
    QPushButton {{
        background-color: {t["bg_card_alt"]};
        color: {t["text_primary"]};
        border: 1px solid {t["border_strong"]};
        border-radius: 8px;
        padding: 7px 14px;
        font-size: 12.5px;
        font-weight: 600;
    }}

    QPushButton:hover {{
        background-color: {t["bg_card_hover"]};
        border-color: {t["accent_cyan_dim"]};
    }}

    QPushButton:disabled {{
        color: {t["text_muted"]};
        background-color: {t["bg_input"]};
        border-color: {t["border_subtle"]};
    }}

    QPushButton#PrimaryBtn {{
        background-color: #0891B2;
        color: #FFFFFF;
        border: 1px solid {t["accent_cyan"]};
    }}

    QPushButton#PrimaryBtn:hover {{
        background-color: #06B6D4;
    }}

    QPushButton#PrimaryBtn:disabled {{
        background-color: #0C3544;
        color: #64748B;
        border-color: #164E63;
    }}

    QPushButton#DangerBtn {{
        background-color: #7F1D1D;
        color: #FECACA;
        border: 1px solid #DC2626;
    }}

    QPushButton#DangerBtn:hover {{
        background-color: #991B1B;
        color: #FFFFFF;
    }}

    QPushButton#DangerBtn:disabled {{
        background-color: #1F1215;
        color: #64748B;
        border-color: #3F1D24;
    }}

    QPushButton#FilterChip {{
        background-color: {t["bg_input"]};
        color: {t["text_secondary"]};
        border: 1px solid {t["border"]};
        border-radius: 7px;
        padding: 5px 12px;
        font-size: 12px;
        font-weight: 600;
    }}

    QPushButton#FilterChip:hover {{
        color: {t["text_primary"]};
        border-color: {t["border_strong"]};
    }}

    QPushButton#FilterChip[active="true"] {{
        background-color: rgba(34, 211, 238, 0.14);
        color: {t["accent_cyan"]};
        border-color: {t["accent_cyan"]};
    }}

    /* Inputs */
    QLineEdit, QComboBox, QSpinBox {{
        background-color: {t["bg_input"]};
        color: {t["text_primary"]};
        border: 1px solid {t["border"]};
        border-radius: 8px;
        padding: 6px 10px;
        font-size: 12.5px;
        selection-background-color: {t["accent_cyan_dim"]};
    }}

    QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{
        border-color: {t["accent_cyan"]};
    }}

    QComboBox::drop-down {{
        border: none;
        width: 24px;
    }}

    QComboBox QAbstractItemView {{
        background-color: {t["bg_card"]};
        color: {t["text_primary"]};
        border: 1px solid {t["border_strong"]};
        selection-background-color: {t["bg_table_sel"]};
        outline: none;
    }}

    QCheckBox {{
        color: {t["text_primary"]};
        font-size: 12.5px;
        spacing: 8px;
    }}

    QCheckBox::indicator {{
        width: 16px;
        height: 16px;
        border-radius: 4px;
        border: 1px solid {t["border_strong"]};
        background-color: {t["bg_input"]};
    }}

    QCheckBox::indicator:checked {{
        background-color: {t["accent_cyan"]};
        border-color: {t["accent_cyan"]};
    }}

    /* Tables */
    QTableWidget, QTableView {{
        background-color: {t["bg_card"]};
        alternate-background-color: {t["bg_table_alt"]};
        color: {t["text_primary"]};
        gridline-color: {t["border_subtle"]};
        border: 1px solid {t["border"]};
        border-radius: 10px;
        selection-background-color: {t["bg_table_sel"]};
        selection-color: #FFFFFF;
        font-size: 12px;
    }}

    QTableWidget::item {{
        padding: 5px 8px;
        border: none;
    }}

    QTableWidget::item:selected {{
        background-color: {t["bg_table_sel"]};
        color: #FFFFFF;
    }}

    QHeaderView::section {{
        background-color: {t["bg_input"]};
        color: {t["text_secondary"]};
        padding: 8px 8px;
        border: none;
        border-bottom: 1px solid {t["border"]};
        border-right: 1px solid {t["border_subtle"]};
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.6px;
    }}

    /* Tree & Text Edit */
    QTreeWidget {{
        background-color: {t["bg_input"]};
        color: {t["text_primary"]};
        border: 1px solid {t["border"]};
        border-radius: 8px;
        font-size: 12.5px;
    }}

    QTreeWidget::item {{
        padding: 4px 6px;
    }}

    QTreeWidget::item:selected {{
        background-color: {t["bg_table_sel"]};
    }}

    QPlainTextEdit, QTextEdit {{
        background-color: {t["bg_input"]};
        color: #CBD5E1;
        border: 1px solid {t["border"]};
        border-radius: 8px;
        font-family: "Cascadia Mono", "Consolas", "Courier New", monospace;
        font-size: 12px;
        padding: 8px;
    }}

    /* Tabs */
    QTabWidget::pane {{
        border: 1px solid {t["border"]};
        border-radius: 10px;
        background-color: {t["bg_card"]};
        top: -1px;
    }}

    QTabBar::tab {{
        background-color: {t["bg_input"]};
        color: {t["text_secondary"]};
        border: 1px solid {t["border"]};
        border-bottom: none;
        border-top-left-radius: 8px;
        border-top-right-radius: 8px;
        padding: 7px 16px;
        margin-right: 4px;
        font-size: 12px;
        font-weight: 600;
    }}

    QTabBar::tab:selected {{
        background-color: {t["bg_card"]};
        color: {t["accent_cyan"]};
        border-color: {t["border_strong"]};
    }}

    /* Scrollbars & Scroll Areas */
    QScrollArea {{
        border: none;
        background-color: {t["bg_app"]};
    }}

    QScrollArea > QWidget > QWidget,
    QWidget#ScrollContent {{
        background-color: {t["bg_app"]};
    }}

    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 2px;
    }}

    QScrollBar::handle:vertical {{
        background: {t["border_strong"]};
        min-height: 30px;
        border-radius: 4px;
    }}

    QScrollBar::handle:vertical:hover {{
        background: #475569;
    }}

    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}

    QScrollBar:horizontal {{
        background: transparent;
        height: 8px;
        margin: 2px;
    }}

    QScrollBar::handle:horizontal {{
        background: {t["border_strong"]};
        min-width: 30px;
        border-radius: 4px;
    }}

    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0px;
    }}

    /* Splitter */
    QSplitter::handle {{
        background-color: {t["border_subtle"]};
    }}

    QSplitter::handle:hover {{
        background-color: {t["accent_cyan_dim"]};
    }}

    /* Status bar */
    QStatusBar {{
        background-color: {t["bg_sidebar"]};
        color: {t["text_secondary"]};
        border-top: 1px solid {t["border"]};
        font-size: 11.5px;
    }}

    /* Message Box */
    QMessageBox {{
        background-color: {t["bg_card"]};
        color: {t["text_primary"]};
    }}
    """


class CardFrame(QFrame):
    """Rounded elevated card container with clean subtle border."""

    def __init__(self, parent: Optional[QWidget] = None, object_name: str = "Card") -> None:
        super().__init__(parent)
        self.setObjectName(object_name)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)


class StatCard(QFrame):
    """KPI statistic card with colored top accent strip, icon, value, and meta label."""

    def __init__(
        self,
        title: str,
        accent_color: str,
        initial_value: str = "0",
        meta_text: str = "Waiting for traffic",
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("StatCard")
        self.accent_color = accent_color
        self.setMinimumHeight(112)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 14, 16, 14)
        outer.setSpacing(6)

        header = QHBoxLayout()
        header.setSpacing(8)

        self.dot = QFrame()
        self.dot.setFixedSize(8, 8)
        self.dot.setStyleSheet(f"background-color: {accent_color}; border-radius: 4px; border: none;")

        self.title_label = QLabel(title)
        self.title_label.setObjectName("StatLabel")

        header.addWidget(self.dot)
        header.addWidget(self.title_label)
        header.addStretch(1)

        self.value_label = QLabel(initial_value)
        self.value_label.setObjectName("StatValue")
        self.value_label.setStyleSheet(f"color: {THEME['text_primary']};")

        self.meta_label = QLabel(meta_text)
        self.meta_label.setObjectName("StatMeta")

        # Subtle bottom accent line
        self.accent_bar = QFrame()
        self.accent_bar.setFixedHeight(2)
        self.accent_bar.setStyleSheet(
            f"background-color: {accent_color}; border-radius: 1px; border: none;"
        )

        outer.addLayout(header)
        outer.addWidget(self.value_label)
        outer.addWidget(self.meta_label)
        outer.addStretch(1)
        outer.addWidget(self.accent_bar)

    def set_value(self, value: str, meta: Optional[str] = None) -> None:
        self.value_label.setText(value)
        if meta is not None:
            self.meta_label.setText(meta)


def make_page_header(title: str, subtitle: str) -> QWidget:
    """Create a consistent page title and subtitle header block."""
    container = QWidget()
    layout = QVBoxLayout(container)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(2)

    lbl_title = QLabel(title)
    lbl_title.setObjectName("PageTitle")
    lbl_sub = QLabel(subtitle)
    lbl_sub.setObjectName("PageSubtitle")

    layout.addWidget(lbl_title)
    layout.addWidget(lbl_sub)
    return container


def make_status_dot(color: str, size: int = 8) -> QFrame:
    dot = QFrame()
    dot.setFixedSize(size, size)
    dot.setStyleSheet(f"background-color: {color}; border-radius: {size // 2}px; border: none;")
    return dot


def protocol_qcolor(protocol: str) -> QColor:
    """Map a protocol name to a QColor."""
    from config import PROTOCOL_COLORS

    hex_c = PROTOCOL_COLORS.get(protocol.upper(), THEME["proto_other"])
    return QColor(hex_c)
