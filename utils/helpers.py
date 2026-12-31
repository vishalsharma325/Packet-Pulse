"""Formatting, validation, hex-dump, and network status helper functions."""

from __future__ import annotations

import ipaddress
import re
import socket
from datetime import datetime
from typing import Optional

import psutil


def format_bytes(num_bytes: float) -> str:
    """Format a byte count into human-readable units."""
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TB"


def format_bps(bytes_per_sec: float) -> str:
    """Format throughput in bytes/second."""
    return f"{format_bytes(bytes_per_sec)}/s"


def format_duration(seconds: float) -> str:
    """Format elapsed seconds as HH:MM:SS."""
    total = max(0, int(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def format_timestamp(epoch: float, include_ms: bool = True) -> str:
    """Format epoch timestamp into readable wall-clock time."""
    dt = datetime.fromtimestamp(epoch)
    if include_ms:
        return dt.strftime("%H:%M:%S.%f")[:-3]
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def format_full_timestamp(epoch: float) -> str:
    """Format epoch timestamp with date and milliseconds."""
    dt = datetime.fromtimestamp(epoch)
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def format_hex_dump(data: bytes, bytes_per_line: int = 16, max_bytes: int = 4096) -> str:
    """Produce a classic Wireshark-style hexadecimal + ASCII packet dump."""
    if not data:
        return "(No raw byte payload available)"

    truncated = False
    if len(data) > max_bytes:
        data = data[:max_bytes]
        truncated = True

    lines: list[str] = []
    for offset in range(0, len(data), bytes_per_line):
        chunk = data[offset : offset + bytes_per_line]
        hex_left = " ".join(f"{b:02x}" for b in chunk[:8])
        hex_right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{hex_left:<23}  {hex_right:<23}"
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part}  |{ascii_part}|")

    if truncated:
        lines.append(f"... (truncated at {max_bytes} bytes)")
    return "\n".join(lines)


def sanitize_filename(name: str) -> str:
    """Return a filesystem-safe filename component."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip())
    return cleaned.strip("._") or "packet_pulse_report"


def default_report_filename(prefix: str, extension: str) -> str:
    """Generate a timestamped report filename."""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    ext = extension.lstrip(".")
    return f"{sanitize_filename(prefix)}_{stamp}.{ext}"


def is_valid_ip(value: str) -> bool:
    """Check whether string is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_virtual_interface_name(name: str) -> bool:
    """Return True if an interface name looks like a virtual/hypervisor/loopback adapter."""
    low = (name or "").lower()
    tokens = (
        "loopback",
        "vethernet",
        "virtual",
        "vmware",
        "vbox",
        "host-only",
        "hyper-v",
        "wsl",
        "docker",
        "vgate",
        "npcap loopback",
        "local area connection*",
        "bluetooth",
        "teredo",
        "isatap",
    )
    return any(tok in low for tok in tokens)


def get_primary_network_status() -> dict[str, object]:
    """Inspect active network interfaces via psutil to report connection status."""
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()

    # Best-effort default outbound IP via UDP socket (no packets sent)
    outbound_ip: Optional[str] = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            outbound_ip = sock.getsockname()[0]
    except Exception:
        outbound_ip = None

    active_interfaces: list[dict[str, object]] = []
    for name, st in stats.items():
        if not st.isup:
            continue
        ipv4: Optional[str] = None
        mac: Optional[str] = None
        for addr in addrs.get(name, []):
            if addr.family == socket.AF_INET and not addr.address.startswith("127.") and not addr.address.startswith("169.254."):
                ipv4 = addr.address
            elif getattr(psutil, "AF_LINK", None) == addr.family:
                mac = addr.address
        if ipv4:
            active_interfaces.append(
                {
                    "name": name,
                    "ip": ipv4,
                    "mac": mac or "N/A",
                    "speed_mbps": st.speed,
                    "mtu": st.mtu,
                    "is_default": bool(outbound_ip and ipv4 == outbound_ip),
                    "is_virtual": is_virtual_interface_name(name) or ipv4 == "192.168.56.1",
                }
            )

    active_interfaces.sort(
        key=lambda item: (
            0 if item["is_default"] else 1,
            1 if item["is_virtual"] else 0,
            str(item["name"]).lower(),
        )
    )

    connected = len(active_interfaces) > 0
    primary = active_interfaces[0] if active_interfaces else None
    return {
        "connected": connected,
        "count": len(active_interfaces),
        "primary": primary,
        "interfaces": active_interfaces,
        "outbound_ip": outbound_ip,
    }


def resolve_tcp_flags_description(flags: str) -> str:
    """Translate compact TCP flag characters into descriptive labels."""
    if not flags or flags == "-":
        return "None"
    mapping = {
        "F": "FIN",
        "S": "SYN",
        "R": "RST",
        "P": "PSH",
        "A": "ACK",
        "U": "URG",
        "E": "ECE",
        "C": "CWR",
        "N": "NS",
    }
    parts = [mapping[ch] for ch in flags if ch in mapping]
    return ", ".join(parts) if parts else flags


def common_port_service(port: Optional[int], protocol: str = "") -> str:
    """Return a well-known service name for common TCP/UDP ports."""
    if port is None:
        return "-"
    services = {
        20: "FTP-Data",
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        67: "DHCP",
        68: "DHCP",
        80: "HTTP",
        110: "POP3",
        123: "NTP",
        143: "IMAP",
        161: "SNMP",
        162: "SNMP-Trap",
        389: "LDAP",
        443: "HTTPS",
        445: "SMB",
        465: "SMTPS",
        587: "SMTP-Sub",
        993: "IMAPS",
        995: "POP3S",
        1433: "MSSQL",
        1521: "Oracle",
        3306: "MySQL",
        3389: "RDP",
        5353: "mDNS",
        5432: "PostgreSQL",
        6379: "Redis",
        8000: "HTTP-Alt",
        8080: "HTTP-Proxy",
        8443: "HTTPS-Alt",
    }
    return services.get(port, protocol if protocol else "-")
