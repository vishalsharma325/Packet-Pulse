"""Background real-time packet capture engine powered by Scapy."""

from __future__ import annotations

import os
import platform
import queue
import socket
import threading
from dataclasses import dataclass
from typing import Callable, Optional

import psutil

from core.packet_analyzer import PacketAnalyzer, PacketRecord
from utils.helpers import is_virtual_interface_name

try:
    from scapy.all import conf, get_if_list, sniff
    from scapy.error import Scapy_Exception
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "Scapy is required for live capture. Install it with: pip install scapy"
    ) from exc


@dataclass
class NetworkInterfaceInfo:
    """Metadata describing a capture-capable network interface."""

    scapy_name: str
    display_name: str
    ip: str
    mac: str
    description: str
    is_up: bool = True
    is_virtual: bool = False
    is_default: bool = False

    @property
    def label(self) -> str:
        ip_part = f" ({self.ip})" if self.ip and self.ip != "-" else ""
        if self.is_default:
            tag = " [Active]"
        elif not self.is_up or self.ip.startswith("169.254."):
            tag = " [Offline]"
        elif self.is_virtual:
            tag = " [Virtual]"
        else:
            tag = ""
        return f"{self.display_name}{ip_part}{tag}"


def check_capture_environment() -> dict[str, object]:
    """Check OS packet-capture prerequisites (Npcap on Windows, root/libpcap on Unix)."""
    system = platform.system()
    if system == "Windows":
        npcap_dll = os.path.exists(r"C:\Windows\System32\Npcap\wpcap.dll")
        npcap_dir = os.path.exists(r"C:\Windows\System32\Npcap")
        winpcap_dll = os.path.exists(r"C:\Windows\System32\wpcap.dll")
        has_pcap = npcap_dll or npcap_dir or winpcap_dll
        # On Windows Npcap can allow non-admin users if configured, so warn gently if not admin
        is_admin = False
        try:
            import ctypes

            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False
        return {
            "os": system,
            "pcap_available": has_pcap,
            "npcap_installed": npcap_dll or npcap_dir,
            "is_privileged": is_admin,
            "hint": (
                ""
                if has_pcap
                else "Npcap is not detected. Install Npcap from https://npcap.com/ "
                "with 'WinPcap API-compatible Mode' enabled."
            ),
        }

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    return {
        "os": system,
        "pcap_available": True,
        "npcap_installed": False,
        "is_privileged": is_root,
        "hint": (
            ""
            if is_root
            else "Run with sudo or grant CAP_NET_RAW/CAP_NET_ADMIN capabilities for live capture."
        ),
    }


def _detect_default_outbound() -> tuple[str, str]:
    """Return (scapy_iface_name, local_ip) for the OS default outbound route."""
    local_ip = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            local_ip = sock.getsockname()[0]
    except Exception:
        local_ip = ""

    scapy_iface = ""
    try:
        route_iface, route_ip, _gw = conf.route.route("8.8.8.8")
        if route_iface and "loopback" not in str(route_iface).lower():
            scapy_iface = str(route_iface)
        if not local_ip and route_ip and route_ip != "0.0.0.0":
            local_ip = str(route_ip)
    except Exception:
        pass
    return scapy_iface, local_ip


def list_network_interfaces() -> list[NetworkInterfaceInfo]:
    """Enumerate available capture interfaces using Scapy + psutil link metadata."""
    interfaces: list[NetworkInterfaceInfo] = []
    seen: set[str] = set()

    ps_stats = psutil.net_if_stats()
    default_iface_name, default_ip = _detect_default_outbound()

    def _is_up_for(name: str) -> bool:
        if name in ps_stats:
            return bool(ps_stats[name].isup)
        low = name.lower()
        for k, st in ps_stats.items():
            if k.lower() == low:
                return bool(st.isup)
        return True

    try:
        for iface in conf.ifaces.values():
            scapy_name = str(getattr(iface, "network_name", None) or getattr(iface, "name", ""))
            if not scapy_name or scapy_name in seen:
                continue
            seen.add(scapy_name)
            display_name = str(getattr(iface, "name", None) or scapy_name)
            desc = str(getattr(iface, "description", None) or display_name)
            ip = str(getattr(iface, "ip", None) or "-")
            ip = ip if ip not in ("None", "") else "-"
            mac = str(getattr(iface, "mac", None) or "-")
            mac = mac if mac not in ("None", "") else "-"
            is_up = _is_up_for(display_name)
            is_virt = (
                is_virtual_interface_name(display_name)
                or is_virtual_interface_name(desc)
                or ip.startswith("127.")
                or ip == "192.168.56.1"
            )
            is_default = bool(
                (default_ip and ip == default_ip)
                or (default_iface_name and scapy_name == default_iface_name)
            )
            interfaces.append(
                NetworkInterfaceInfo(
                    scapy_name=scapy_name,
                    display_name=display_name,
                    ip=ip,
                    mac=mac,
                    description=desc,
                    is_up=is_up,
                    is_virtual=is_virt,
                    is_default=is_default,
                )
            )
    except Exception:
        pass

    # Fallback to get_if_list() if conf.ifaces returned empty
    if not interfaces:
        try:
            for name in get_if_list():
                if name in seen:
                    continue
                seen.add(name)
                interfaces.append(
                    NetworkInterfaceInfo(
                        scapy_name=name,
                        display_name=name,
                        ip="-",
                        mac="-",
                        description=name,
                        is_up=_is_up_for(name),
                        is_virtual=is_virtual_interface_name(name),
                    )
                )
        except Exception:
            pass

    # Sort: Default outbound -> Active physical -> Active virtual -> Offline/APIPA -> Loopback
    def _sort_key(info: NetworkInterfaceInfo) -> tuple[int, int, int, int, str]:
        is_loop = 1 if (info.ip.startswith("127.") or "loopback" in info.display_name.lower()) else 0
        is_apipa = 1 if info.ip.startswith("169.254.") else 0
        has_valid_ip = 0 if (info.ip != "-" and not is_loop and not is_apipa) else 1
        return (
            0 if info.is_default else 1,
            0 if info.is_up else 1,
            has_valid_ip,
            1 if info.is_virtual else 0,
            info.display_name.lower(),
        )

    interfaces.sort(key=_sort_key)
    return interfaces


class PacketCaptureService:
    """Runs Scapy sniffing on a dedicated background thread and queues parsed packets."""

    def __init__(
        self,
        packet_queue: "queue.Queue[PacketRecord]",
        on_status: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
        on_stopped: Optional[Callable[[], None]] = None,
        resolve_hostnames: bool = False,
    ) -> None:
        self.packet_queue = packet_queue
        self.on_status = on_status
        self.on_error = on_error
        self.on_stopped = on_stopped
        self.analyzer = PacketAnalyzer(resolve_hostnames=resolve_hostnames)

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._counter_lock = threading.Lock()
        self._packet_counter = 0
        self._active_interface: str = ""

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def active_interface(self) -> str:
        return self._active_interface

    def reset_counter(self) -> None:
        with self._counter_lock:
            self._packet_counter = 0

    def set_resolve_hostnames(self, enabled: bool) -> None:
        self.analyzer.resolve_hostnames = bool(enabled)

    def start(
        self,
        interface: str,
        bpf_filter: str = "",
        promiscuous: bool = True,
    ) -> tuple[bool, str]:
        """Start background packet capture on the selected interface."""
        if self.is_running:
            return False, "Capture is already running."

        env = check_capture_environment()
        if not env["pcap_available"]:
            msg = str(env["hint"]) or "Packet capture driver (Npcap/libpcap) is not available."
            return False, msg

        self._stop_event.clear()
        self._active_interface = interface

        self._thread = threading.Thread(
            target=self._capture_loop,
            args=(interface, bpf_filter.strip(), bool(promiscuous)),
            name="PacketPulseCaptureThread",
            daemon=True,
        )
        self._thread.start()
        return True, "Live capture started."

    def stop(self, timeout: float = 2.0) -> None:
        """Signal the capture thread to stop and wait briefly for clean exit."""
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        self._thread = None

    def _emit_status(self, message: str) -> None:
        if self.on_status:
            try:
                self.on_status(message)
            except Exception:
                pass

    def _emit_error(self, message: str) -> None:
        if self.on_error:
            try:
                self.on_error(message)
            except Exception:
                pass

    def _emit_stopped(self) -> None:
        if self.on_stopped:
            try:
                self.on_stopped()
            except Exception:
                pass

    def _handle_packet(self, raw_packet: object) -> None:
        if self._stop_event.is_set():
            return
        try:
            with self._counter_lock:
                self._packet_counter += 1
                num = self._packet_counter
            record = self.analyzer.analyze(raw_packet, num)  # type: ignore[arg-type]
            try:
                self.packet_queue.put_nowait(record)
            except queue.Full:
                # Drop oldest-safe when UI lags temporarily to prevent memory explosion
                pass
        except Exception:
            # Skip malformed packets without killing the capture loop
            return

    def _capture_loop(self, interface: str, bpf_filter: str, promiscuous: bool) -> None:
        self._emit_status(f"Capturing on {interface or 'default interface'}...")
        try:
            sniff_kwargs: dict[str, object] = {
                "prn": self._handle_packet,
                "store": False,
                "promisc": promiscuous,
                "stop_filter": lambda _p: self._stop_event.is_set(),
                "timeout": 1,
            }
            if interface:
                sniff_kwargs["iface"] = interface
            if bpf_filter:
                sniff_kwargs["filter"] = bpf_filter

            # Loop with 1s timeout so stop_event exits promptly even on idle interfaces
            while not self._stop_event.is_set():
                sniff(**sniff_kwargs)

        except PermissionError:
            self._emit_error(
                "Permission denied while opening the network interface. "
                "Please run Packet Pulse as Administrator (Windows) or with sudo (Linux/macOS)."
            )
        except (Scapy_Exception, OSError, ValueError) as exc:
            err_text = str(exc)
            lower = err_text.lower()
            if "permission" in lower or "access" in lower or "denied" in lower:
                self._emit_error(
                    f"Access denied on interface '{interface}'. Try running as Administrator.\n\nDetails: {err_text}"
                )
            elif "filter" in lower or "syntax" in lower:
                self._emit_error(
                    f"Invalid BPF capture filter '{bpf_filter}'.\n\nDetails: {err_text}"
                )
            elif "npcap" in lower or "winpcap" in lower or "pcap" in lower:
                self._emit_error(
                    "Capture driver error. Ensure Npcap is installed properly with WinPcap compatibility.\n\n"
                    f"Details: {err_text}"
                )
            else:
                self._emit_error(
                    f"Capture error on interface '{interface}'.\n\nDetails: {err_text}"
                )
        except Exception as exc:
            self._emit_error(f"Unexpected capture error: {exc}")
        finally:
            self._emit_stopped()
