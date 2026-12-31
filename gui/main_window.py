"""Main application window orchestrating Scapy capture, analytics, and all GUI views."""

from __future__ import annotations

import queue
from pathlib import Path
from typing import Optional

from PyQt6.QtCore import QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from config import (
    APP_TITLE,
    DEFAULT_HISTORY_SECONDS,
    UI_BATCH_INTERVAL_MS,
    AppSettings,
    load_settings,
    save_settings,
)
from core.packet_analyzer import PacketRecord
from core.packet_capture import (
    NetworkInterfaceInfo,
    PacketCaptureService,
    check_capture_environment,
    list_network_interfaces,
)
from core.statistics import TrafficStatistics
from gui.about_view import AboutView
from gui.dashboard import DashboardView
from gui.export_view import ExportView
from gui.live_capture import LiveCaptureView
from gui.packet_details import PacketDetailsView
from gui.settings import SettingsView
from gui.sidebar import Sidebar
from gui.statistics_view import StatisticsView
from gui.theme import build_stylesheet, load_svg_icon
from gui.topbar import TopBar
from gui.traffic_view import TrafficView
from utils.export import (
    export_analysis_report_html,
    export_analysis_report_txt,
    export_packets_csv,
    export_packets_json,
)
from utils.helpers import default_report_filename, get_primary_network_status


class PacketPulseWindow(QMainWindow):
    """Top-level controller window connecting capture engine, stats, and views."""

    # Thread-safe signals from background capture thread to UI thread
    _sig_status = pyqtSignal(str)
    _sig_error = pyqtSignal(str)
    _sig_stopped = pyqtSignal()

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(APP_TITLE)
        self.setWindowIcon(load_svg_icon("logo.svg", size=32))
        self.resize(1240, 780)
        self.setMinimumSize(960, 620)
        self.setStyleSheet(build_stylesheet())

        # Settings & core services
        self.settings: AppSettings = load_settings()
        self.packet_queue: "queue.Queue[PacketRecord]" = queue.Queue(maxsize=10000)
        self.packets: list[PacketRecord] = []
        self.stats = TrafficStatistics(history_seconds=DEFAULT_HISTORY_SECONDS)
        self.interfaces: list[NetworkInterfaceInfo] = []
        self._selected_packet_num: Optional[int] = None
        self._active_page: str = "dashboard"
        self._is_capturing: bool = False

        self.capture_service = PacketCaptureService(
            packet_queue=self.packet_queue,
            on_status=self._sig_status.emit,
            on_error=self._sig_error.emit,
            on_stopped=self._sig_stopped.emit,
            resolve_hostnames=self.settings.resolve_hostnames,
        )

        self._sig_status.connect(self._on_capture_status)
        self._sig_error.connect(self._on_capture_error)
        self._sig_stopped.connect(self._on_capture_stopped)

        self._build_ui()
        self._connect_signals()
        self._load_interfaces()
        self._update_network_status()

        # Timers (non-blocking UI updates)
        self._drain_timer = QTimer(self)
        self._drain_timer.setInterval(UI_BATCH_INTERVAL_MS)
        self._drain_timer.timeout.connect(self._drain_packet_queue)
        self._drain_timer.start()

        self._chart_timer = QTimer(self)
        self._chart_timer.setInterval(self.settings.refresh_interval_ms)
        self._chart_timer.timeout.connect(self._refresh_visuals)
        self._chart_timer.start()

        self._net_timer = QTimer(self)
        self._net_timer.setInterval(5000)
        self._net_timer.timeout.connect(self._update_network_status)
        self._net_timer.start()

        self._pulse_timer = QTimer(self)
        self._pulse_timer.setInterval(650)
        self._pulse_timer.timeout.connect(lambda: self.topbar.toggle_pulse(self._is_capturing))
        self._pulse_timer.start()

        self.statusBar().showMessage(
            "Ready — Select a network interface and click Start Capture to monitor live traffic."
        )

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("AppRoot")
        self.setCentralWidget(root)

        outer = QVBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        self.topbar = TopBar()
        outer.addWidget(self.topbar)

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)

        self.sidebar = Sidebar()
        body.addWidget(self.sidebar)

        self.stack = QStackedWidget()
        self.dashboard_view = DashboardView()
        self.live_view = LiveCaptureView(max_rows=self.settings.max_table_rows)
        self.live_view.set_auto_scroll(self.settings.auto_scroll)
        self.details_view = PacketDetailsView()
        self.stats_view = StatisticsView()
        self.traffic_view = TrafficView()
        self.export_view = ExportView(reports_dir=self.settings.reports_dir)
        self.settings_view = SettingsView(settings=self.settings)
        self.about_view = AboutView()

        self._pages: dict[str, QWidget] = {
            "dashboard": self.dashboard_view,
            "live_capture": self.live_view,
            "packet_details": self.details_view,
            "statistics": self.stats_view,
            "traffic": self.traffic_view,
            "export": self.export_view,
            "settings": self.settings_view,
            "about": self.about_view,
        }
        for widget in self._pages.values():
            self.stack.addWidget(widget)

        body.addWidget(self.stack, 1)
        outer.addLayout(body, 1)

    def _connect_signals(self) -> None:
        self.sidebar.page_selected.connect(self.navigate_to)

        # Dashboard quick actions
        self.dashboard_view.start_requested.connect(self._start_capture_default)
        self.dashboard_view.stop_requested.connect(self.stop_capture)
        self.dashboard_view.open_live_requested.connect(lambda: self.navigate_to("live_capture"))

        # Live capture view
        self.live_view.start_requested.connect(self.start_capture)
        self.live_view.stop_requested.connect(self.stop_capture)
        self.live_view.clear_requested.connect(self.clear_packets)
        self.live_view.refresh_interfaces_requested.connect(self._load_interfaces)
        self.live_view.packet_selected.connect(self._select_packet)
        self.live_view.inspect_full_requested.connect(self._inspect_packet_full)
        self.live_view.iface_combo.currentIndexChanged.connect(self._refresh_interface_card)

        # Packet details view
        self.details_view.back_to_capture_requested.connect(
            lambda: self.navigate_to("live_capture")
        )
        self.details_view.navigate_packet_requested.connect(self._navigate_packet_delta)

        # Export view
        self.export_view.export_csv_requested.connect(self._export_csv)
        self.export_view.export_json_requested.connect(self._export_json)
        self.export_view.export_html_requested.connect(self._export_html)
        self.export_view.export_txt_requested.connect(self._export_txt)

        # Settings view
        self.settings_view.settings_saved.connect(self._apply_settings)
        self.settings_view.reset_requested.connect(self._reset_settings)

    def navigate_to(self, page_key: str) -> None:
        widget = self._pages.get(page_key)
        if not widget:
            return
        self._active_page = page_key
        self.sidebar.set_active(page_key)
        self.stack.setCurrentWidget(widget)

        # Immediately refresh visible analytics view for zero stale UI
        if page_key == "export":
            self.export_view.set_packet_count(len(self.packets))
            self.export_view.refresh_reports_list()
        elif page_key in ("dashboard", "statistics", "traffic"):
            self._refresh_visuals(force_all=False)
        elif page_key == "packet_details" and self._selected_packet_num is not None:
            pkt = self._find_packet(self._selected_packet_num)
            if pkt:
                self.details_view.display_packet(pkt)

    def _load_interfaces(self) -> None:
        self.interfaces = list_network_interfaces()
        self.live_view.set_interfaces(self.interfaces, preferred_name=self.settings.default_interface)
        self.settings_view.set_interfaces(self.interfaces)
        self._refresh_interface_card()

    def _refresh_interface_card(self) -> None:
        info = self.live_view.selected_interface_info()
        env = check_capture_environment()
        net = get_primary_network_status()

        speed_txt = "N/A"
        if info and net.get("interfaces"):
            for item in net["interfaces"]:  # type: ignore[union-attr]
                if item.get("ip") == info.ip or str(item.get("name", "")).lower() == info.display_name.lower():
                    spd = item.get("speed_mbps") or 0
                    mtu = item.get("mtu") or "-"
                    speed_txt = f"{spd} Mbps / MTU {mtu}" if spd else f"MTU {mtu}"
                    break

        driver_txt = (
            "Npcap Ready"
            if env.get("npcap_installed")
            else ("libpcap Ready" if env.get("pcap_available") else "Driver Missing")
        )
        priv_txt = "Elevated (Admin/Root)" if env.get("is_privileged") else "Standard User"

        self.dashboard_view.update_interface_info(
            {
                "interface": info.display_name if info else "None selected",
                "ip": info.ip if info else "-",
                "mac": info.mac if info else "-",
                "speed": speed_txt,
                "driver": driver_txt,
                "privilege": priv_txt,
            }
        )

    def _update_network_status(self) -> None:
        net = get_primary_network_status()
        if net.get("connected") and net.get("primary"):
            primary = net["primary"]
            self.topbar.set_network_status(
                True, f"Connected  •  {primary['name']} ({primary['ip']})"  # type: ignore[index]
            )
        else:
            self.topbar.set_network_status(False, "No Active Network")

    def _start_capture_default(self) -> None:
        iface = self.live_view.selected_interface_name()
        self.start_capture(iface)

    def start_capture(self, interface_name: str) -> None:
        if self._is_capturing:
            return
        if not interface_name and self.interfaces:
            interface_name = self.interfaces[0].scapy_name

        # Warn if user explicitly tries to capture on an offline / APIPA adapter
        chosen = next((i for i in self.interfaces if i.scapy_name == interface_name), None)
        if chosen and (not chosen.is_up or chosen.ip.startswith("169.254.")):
            suggestion = next(
                (i.label for i in self.interfaces if i.is_up and not i.ip.startswith("169.254.") and not i.ip.startswith("127.")),
                None,
            )
            hint = f"\n\nTry selecting: {suggestion}" if suggestion else ""
            reply = QMessageBox.warning(
                self,
                "Interface Appears Offline",
                f"'{chosen.label}' appears disconnected or has no valid network IP, "
                f"so it will likely capture 0 packets.{hint}\n\nStart capture anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        ok, message = self.capture_service.start(
            interface=interface_name,
            bpf_filter=self.settings.bpf_filter,
            promiscuous=self.settings.promiscuous_mode,
        )
        if not ok:
            QMessageBox.warning(self, "Capture Cannot Start", message)
            self.statusBar().showMessage(message)
            return

        self._is_capturing = True
        self.dashboard_view.set_capture_state(True)
        self.live_view.set_capture_state(True)
        self.topbar.set_capture_state(True, pps=0)
        self._refresh_interface_card()
        self.statusBar().showMessage(
            f"Live capture active on {interface_name or 'default interface'}"
            + (f"  |  BPF: {self.settings.bpf_filter}" if self.settings.bpf_filter else "")
        )

    def stop_capture(self) -> None:
        if not self._is_capturing and not self.capture_service.is_running:
            return
        self.capture_service.stop(timeout=2.0)
        self._set_stopped_ui()
        self.statusBar().showMessage("Packet capture stopped.")

    def _set_stopped_ui(self) -> None:
        self._is_capturing = False
        self.dashboard_view.set_capture_state(False)
        self.live_view.set_capture_state(False)
        self.topbar.set_capture_state(False)

    def clear_packets(self) -> None:
        if self.packets:
            reply = QMessageBox.question(
                self,
                "Clear Captured Packets",
                f"Remove all {len(self.packets):,} captured packets and reset statistics?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        # Drain pending queue items cleanly
        while True:
            try:
                self.packet_queue.get_nowait()
            except queue.Empty:
                break

        self.packets.clear()
        self._selected_packet_num = None
        self.stats.reset()
        self.capture_service.reset_counter()
        self.live_view.clear_all()
        self.details_view.clear_view()
        self.sidebar.set_buffer_count(0)
        self.export_view.set_packet_count(0)
        self._refresh_visuals(force_all=True)
        self.statusBar().showMessage("All packets and statistics cleared.")

    def _drain_packet_queue(self) -> None:
        batch: list[PacketRecord] = []
        # Cap batch size per UI tick to preserve responsiveness on busy networks
        for _ in range(300):
            try:
                pkt = self.packet_queue.get_nowait()
            except queue.Empty:
                break
            batch.append(pkt)
            self.stats.record(pkt)

        if not batch:
            return

        self.packets.extend(batch)
        if len(self.packets) > self.settings.max_packets:
            excess = len(self.packets) - self.settings.max_packets
            del self.packets[:excess]

        self.live_view.append_packets(batch)
        self.sidebar.set_buffer_count(len(self.packets))
        self.export_view.set_packet_count(len(self.packets))

    def _refresh_visuals(self, force_all: bool = False) -> None:
        snap = self.stats.snapshot()
        if self._is_capturing:
            self.topbar.set_capture_state(True, pps=int(snap.get("current_pps", 0)))

        if force_all or self._active_page == "dashboard":
            self.dashboard_view.update_metrics(snap)
        if force_all or self._active_page == "statistics":
            self.stats_view.update_metrics(snap)
        if force_all or self._active_page == "traffic":
            self.traffic_view.update_metrics(snap)

    def _find_packet(self, packet_number: int) -> Optional[PacketRecord]:
        for pkt in reversed(self.packets):
            if pkt.packet_number == packet_number:
                return pkt
        return None

    def _select_packet(self, packet_number: int) -> None:
        self._selected_packet_num = packet_number
        pkt = self._find_packet(packet_number)
        if pkt:
            self.details_view.display_packet(pkt)

    def _inspect_packet_full(self, packet_number: int) -> None:
        self._select_packet(packet_number)
        self.navigate_to("packet_details")

    def _navigate_packet_delta(self, delta: int) -> None:
        if not self.packets:
            return
        if self._selected_packet_num is None:
            pkt = self.packets[0]
        else:
            idx = next(
                (i for i, p in enumerate(self.packets) if p.packet_number == self._selected_packet_num),
                0,
            )
            new_idx = max(0, min(len(self.packets) - 1, idx + delta))
            pkt = self.packets[new_idx]
        self._selected_packet_num = pkt.packet_number
        self.details_view.display_packet(pkt)

    # Background thread signal handlers (execute safely on UI thread)
    def _on_capture_status(self, message: str) -> None:
        self.statusBar().showMessage(message)

    def _on_capture_error(self, message: str) -> None:
        self._set_stopped_ui()
        self.statusBar().showMessage("Capture error occurred.")
        QMessageBox.critical(self, "Packet Capture Error", message)

    def _on_capture_stopped(self) -> None:
        if self._is_capturing:
            self._set_stopped_ui()

    # Export helpers
    def _check_packets_for_export(self) -> bool:
        if not self.packets:
            QMessageBox.information(
                self,
                "Nothing to Export",
                "No packets have been captured yet. Start a live capture first.",
            )
            return False
        return True

    def _choose_export_path(self, prefix: str, ext: str, filter_str: str) -> Optional[str]:
        reports_dir = Path(self.settings.reports_dir)
        reports_dir.mkdir(parents=True, exist_ok=True)
        suggested = str(reports_dir / default_report_filename(prefix, ext))
        path, _ = QFileDialog.getSaveFileName(self, f"Save {ext.upper()} Export", suggested, filter_str)
        return path or None

    def _export_csv(self) -> None:
        if not self._check_packets_for_export():
            return
        path = self._choose_export_path("packets", "csv", "CSV Files (*.csv)")
        if not path:
            return
        try:
            count = export_packets_csv(self.packets, path)
            self.export_view.refresh_reports_list()
            QMessageBox.information(
                self, "CSV Export Complete", f"Exported {count:,} packets to:\n{path}"
            )
            self.statusBar().showMessage(f"Exported {count:,} packets to {path}")
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed", f"Could not save CSV file:\n{exc}")

    def _export_json(self, include_hex: bool) -> None:
        if not self._check_packets_for_export():
            return
        path = self._choose_export_path("packets", "json", "JSON Files (*.json)")
        if not path:
            return
        try:
            snap = self.stats.snapshot()
            count = export_packets_json(self.packets, path, stats_snapshot=snap, include_hex=include_hex)
            self.export_view.refresh_reports_list()
            QMessageBox.information(
                self, "JSON Export Complete", f"Exported {count:,} packets to:\n{path}"
            )
            self.statusBar().showMessage(f"Exported {count:,} packets to {path}")
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed", f"Could not save JSON file:\n{exc}")

    def _export_html(self) -> None:
        if not self._check_packets_for_export():
            return
        path = self._choose_export_path("analysis_report", "html", "HTML Files (*.html)")
        if not path:
            return
        try:
            info = self.live_view.selected_interface_info()
            iface_label = info.label if info else "Unknown Interface"
            export_analysis_report_html(
                self.packets, self.stats.snapshot(), path, interface_name=iface_label
            )
            self.export_view.refresh_reports_list()
            QMessageBox.information(
                self, "HTML Report Saved", f"Analysis report saved to:\n{path}"
            )
            self.statusBar().showMessage(f"Saved HTML report to {path}")
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed", f"Could not save HTML report:\n{exc}")

    def _export_txt(self) -> None:
        if not self._check_packets_for_export():
            return
        path = self._choose_export_path("analysis_report", "txt", "Text Files (*.txt)")
        if not path:
            return
        try:
            info = self.live_view.selected_interface_info()
            iface_label = info.label if info else "Unknown Interface"
            export_analysis_report_txt(
                self.packets, self.stats.snapshot(), path, interface_name=iface_label
            )
            self.export_view.refresh_reports_list()
            QMessageBox.information(
                self, "TXT Report Saved", f"Summary report saved to:\n{path}"
            )
            self.statusBar().showMessage(f"Saved TXT report to {path}")
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed", f"Could not save TXT report:\n{exc}")

    # Settings handlers
    def _apply_settings(self, new_settings: AppSettings) -> None:
        self.settings = new_settings
        save_settings(new_settings)
        self._chart_timer.setInterval(new_settings.refresh_interval_ms)
        self.live_view.set_auto_scroll(new_settings.auto_scroll)
        self.live_view.set_max_rows(new_settings.max_table_rows)
        self.capture_service.set_resolve_hostnames(new_settings.resolve_hostnames)
        self.export_view.set_reports_dir(new_settings.reports_dir)
        self.live_view.set_interfaces(self.interfaces, preferred_name=new_settings.default_interface)
        self.statusBar().showMessage("Settings saved and applied.")

    def _reset_settings(self) -> None:
        reply = QMessageBox.question(
            self,
            "Reset Settings",
            "Restore all Packet Pulse settings to their default values?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        defaults = AppSettings()
        self.settings_view.load_values(defaults)
        self._apply_settings(defaults)
        self.settings_view.lbl_feedback.setText("Defaults restored and saved.")

    def closeEvent(self, event: object) -> None:
        """Gracefully stop background capture threads and timers before exit."""
        self._drain_timer.stop()
        self._chart_timer.stop()
        self._net_timer.stop()
        self._pulse_timer.stop()
        if self.capture_service.is_running:
            self.capture_service.stop(timeout=2.5)
        event.accept()  # type: ignore[attr-defined]
