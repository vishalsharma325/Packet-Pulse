"""Central configuration, design tokens, and persistent settings for Packet Pulse."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# Paths
BASE_DIR: Path = Path(__file__).resolve().parent
ASSETS_DIR: Path = BASE_DIR / "assets"
ICONS_DIR: Path = ASSETS_DIR / "icons"
REPORTS_DIR: Path = BASE_DIR / "reports"
SETTINGS_FILE: Path = BASE_DIR / "settings.json"

# Ensure key directories exist at import time
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
ICONS_DIR.mkdir(parents=True, exist_ok=True)

# Application metadata
APP_NAME: str = "PACKET PULSE"
APP_TITLE: str = "Packet Pulse — Real-Time Network Packet Analyzer"
APP_SUBTITLE: str = "Real-Time Network Packet Analyzer"
APP_VERSION: str = "1.0.0"
APP_ORGANIZATION: str = "Packet Pulse Security"

# Dark Cybersecurity Theme Palette
THEME: dict[str, str] = {
    "bg_app": "#070B14",
    "bg_sidebar": "#0A101E",
    "bg_topbar": "#0A101E",
    "bg_card": "#101828",
    "bg_card_alt": "#141F33",
    "bg_card_hover": "#17243A",
    "bg_input": "#080E1B",
    "bg_table_alt": "#0D1524",
    "bg_table_sel": "#16324F",
    "border": "#1E293B",
    "border_subtle": "#172235",
    "border_strong": "#334155",
    "text_primary": "#F8FAFC",
    "text_secondary": "#94A3B8",
    "text_muted": "#64748B",
    "accent_cyan": "#22D3EE",
    "accent_cyan_dim": "#0E7490",
    "accent_blue": "#3B82F6",
    "accent_indigo": "#818CF8",
    "status_green": "#10B981",
    "status_amber": "#F59E0B",
    "status_red": "#EF4444",
    "proto_tcp": "#38BDF8",
    "proto_udp": "#34D399",
    "proto_icmp": "#FBBF24",
    "proto_other": "#A78BFA",
}

PROTOCOL_COLORS: dict[str, str] = {
    "TCP": THEME["proto_tcp"],
    "UDP": THEME["proto_udp"],
    "ICMP": THEME["proto_icmp"],
    "ICMPv6": THEME["proto_icmp"],
    "ARP": THEME["proto_other"],
    "DNS": "#2DD4BF",
    "OTHER": THEME["proto_other"],
}

# Capture / UI Defaults
DEFAULT_MAX_PACKETS: int = 5000
DEFAULT_REFRESH_INTERVAL_MS: int = 1000
DEFAULT_HISTORY_SECONDS: int = 60
DEFAULT_TABLE_MAX_ROWS: int = 2000
UI_BATCH_INTERVAL_MS: int = 250


@dataclass
class AppSettings:
    """User-configurable settings persisted to settings.json."""

    default_interface: str = ""
    bpf_filter: str = ""
    max_packets: int = DEFAULT_MAX_PACKETS
    refresh_interval_ms: int = DEFAULT_REFRESH_INTERVAL_MS
    promiscuous_mode: bool = True
    auto_scroll: bool = True
    resolve_hostnames: bool = False
    reports_dir: str = str(REPORTS_DIR)
    max_table_rows: int = DEFAULT_TABLE_MAX_ROWS

    def sanitize(self) -> "AppSettings":
        self.max_packets = max(100, min(50000, int(self.max_packets)))
        self.refresh_interval_ms = max(250, min(5000, int(self.refresh_interval_ms)))
        self.max_table_rows = max(100, min(10000, int(self.max_table_rows)))
        self.bpf_filter = (self.bpf_filter or "").strip()
        if not self.reports_dir or not isinstance(self.reports_dir, str):
            self.reports_dir = str(REPORTS_DIR)
        return self


def load_settings(path: Path = SETTINGS_FILE) -> AppSettings:
    """Load persisted settings from disk, falling back cleanly to defaults."""
    if not path.exists():
        return AppSettings()
    try:
        raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        valid_fields = {k: v for k, v in raw.items() if k in AppSettings.__dataclass_fields__}
        return AppSettings(**valid_fields).sanitize()
    except Exception:
        return AppSettings()


def save_settings(settings: AppSettings, path: Path = SETTINGS_FILE) -> None:
    """Persist settings safely to JSON."""
    settings.sanitize()
    os.makedirs(path.parent, exist_ok=True)
    tmp_path = path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(asdict(settings), indent=2), encoding="utf-8")
    tmp_path.replace(path)
