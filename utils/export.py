"""Export utilities for CSV, JSON, HTML, and TXT packet analysis reports."""

from __future__ import annotations

import csv
import html
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from utils.helpers import format_bytes, format_duration

CSV_COLUMNS = [
    "packet_number",
    "timestamp_str",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "base_protocol",
    "length",
    "tcp_flags",
    "ttl",
    "summary",
]


def _ensure_parent(filepath: Path) -> None:
    filepath.parent.mkdir(parents=True, exist_ok=True)


def export_packets_csv(packets: Iterable[Any], filepath: str | Path) -> int:
    """Export captured PacketRecord objects to a CSV file. Returns row count."""
    path = Path(filepath)
    _ensure_parent(path)
    count = 0
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for pkt in packets:
            row = {
                "packet_number": pkt.packet_number,
                "timestamp_str": pkt.full_timestamp,
                "src_ip": pkt.src_ip,
                "dst_ip": pkt.dst_ip,
                "src_port": pkt.src_port if pkt.src_port is not None else "",
                "dst_port": pkt.dst_port if pkt.dst_port is not None else "",
                "protocol": pkt.protocol,
                "base_protocol": pkt.base_protocol,
                "length": pkt.length,
                "tcp_flags": pkt.tcp_flags,
                "ttl": pkt.ttl if pkt.ttl is not None else "",
                "summary": pkt.summary,
            }
            writer.writerow(row)
            count += 1
    return count


def export_packets_json(
    packets: Iterable[Any],
    filepath: str | Path,
    stats_snapshot: dict[str, Any] | None = None,
    include_hex: bool = True,
) -> int:
    """Export captured packets and optional summary stats to structured JSON."""
    path = Path(filepath)
    _ensure_parent(path)
    serialized: list[dict[str, Any]] = []
    for pkt in packets:
        serialized.append(pkt.to_dict(include_hex=include_hex))

    payload: dict[str, Any] = {
        "application": "Packet Pulse",
        "exported_at": datetime.now().isoformat(timespec="seconds"),
        "packet_count": len(serialized),
        "statistics": stats_snapshot or {},
        "packets": serialized,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return len(serialized)


def export_analysis_report_txt(
    packets: list[Any],
    stats_snapshot: dict[str, Any],
    filepath: str | Path,
    interface_name: str = "N/A",
) -> Path:
    """Save a formatted plain-text analysis report."""
    path = Path(filepath)
    _ensure_parent(path)

    total = int(stats_snapshot.get("total_packets", 0))
    counts = stats_snapshot.get("protocol_counts", {})
    pcts = stats_snapshot.get("protocol_percentages", {})
    top_src = stats_snapshot.get("top_src_ips", [])
    top_dst = stats_snapshot.get("top_dst_ips", [])
    top_ports = stats_snapshot.get("top_dst_ports", [])
    duration = float(stats_snapshot.get("duration_sec", 0.0))
    total_bytes = int(stats_snapshot.get("total_bytes", 0))
    avg_size = float(stats_snapshot.get("avg_packet_size", 0.0))

    lines = [
        "=" * 76,
        "  PACKET PULSE — NETWORK PACKET ANALYSIS REPORT",
        "=" * 76,
        f"Generated At     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Interface        : {interface_name}",
        f"Capture Duration : {format_duration(duration)}",
        f"Total Packets    : {total:,}",
        f"Total Data       : {format_bytes(total_bytes)}",
        f"Average Size     : {avg_size:.1f} bytes",
        "",
        "-" * 76,
        "PROTOCOL DISTRIBUTION",
        "-" * 76,
    ]
    for proto in ("TCP", "UDP", "ICMP", "OTHER"):
        c = counts.get(proto, 0)
        p = pcts.get(proto, 0.0)
        lines.append(f"  {proto:<8} : {c:>8,} packets  ({p:5.1f}%)")

    lines += ["", "-" * 76, "TOP SOURCE IP ADDRESSES", "-" * 76]
    if top_src:
        for ip, cnt in top_src:
            lines.append(f"  {ip:<40} {cnt:>8,} packets")
    else:
        lines.append("  (No data captured)")

    lines += ["", "-" * 76, "TOP DESTINATION IP ADDRESSES", "-" * 76]
    if top_dst:
        for ip, cnt in top_dst:
            lines.append(f"  {ip:<40} {cnt:>8,} packets")
    else:
        lines.append("  (No data captured)")

    lines += ["", "-" * 76, "TOP DESTINATION PORTS", "-" * 76]
    if top_ports:
        for port, cnt in top_ports:
            lines.append(f"  Port {str(port):<10} {cnt:>8,} packets")
    else:
        lines.append("  (No port data)")

    lines += ["", "-" * 76, "SAMPLE CAPTURED PACKETS (FIRST 25)", "-" * 76]
    for pkt in packets[:25]:
        sp = pkt.src_port if pkt.src_port is not None else "-"
        dp = pkt.dst_port if pkt.dst_port is not None else "-"
        lines.append(
            f"  #{pkt.packet_number:<5} {pkt.timestamp_str}  "
            f"{pkt.src_ip}:{sp} -> {pkt.dst_ip}:{dp}  "
            f"[{pkt.protocol}] {pkt.length}B  flags={pkt.tcp_flags}"
        )

    lines.append("=" * 76)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def export_analysis_report_html(
    packets: list[Any],
    stats_snapshot: dict[str, Any],
    filepath: str | Path,
    interface_name: str = "N/A",
) -> Path:
    """Save a styled dark-theme HTML analysis report suitable for browser viewing/printing."""
    path = Path(filepath)
    _ensure_parent(path)

    total = int(stats_snapshot.get("total_packets", 0))
    counts = stats_snapshot.get("protocol_counts", {})
    pcts = stats_snapshot.get("protocol_percentages", {})
    top_src = stats_snapshot.get("top_src_ips", [])
    top_dst = stats_snapshot.get("top_dst_ips", [])
    top_ports = stats_snapshot.get("top_dst_ports", [])
    duration = float(stats_snapshot.get("duration_sec", 0.0))
    total_bytes = int(stats_snapshot.get("total_bytes", 0))
    avg_size = float(stats_snapshot.get("avg_packet_size", 0.0))

    def _rows(items: list[tuple[Any, int]], label_prefix: str = "") -> str:
        if not items:
            return '<tr><td colspan="2" class="muted">No data captured</td></tr>'
        return "\n".join(
            f"<tr><td>{html.escape(label_prefix + str(k))}</td><td class='num'>{v:,}</td></tr>"
            for k, v in items
        )

    proto_rows = "\n".join(
        f"<tr><td>{p}</td><td class='num'>{counts.get(p, 0):,}</td>"
        f"<td class='num'>{pcts.get(p, 0.0):.1f}%</td></tr>"
        for p in ("TCP", "UDP", "ICMP", "OTHER")
    )

    sample_rows = "\n".join(
        "<tr>"
        f"<td class='num'>{pkt.packet_number}</td>"
        f"<td class='mono'>{html.escape(pkt.timestamp_str)}</td>"
        f"<td class='mono'>{html.escape(pkt.src_ip)}</td>"
        f"<td class='mono'>{html.escape(pkt.dst_ip)}</td>"
        f"<td class='num'>{pkt.src_port if pkt.src_port is not None else '-'}</td>"
        f"<td class='num'>{pkt.dst_port if pkt.dst_port is not None else '-'}</td>"
        f"<td><span class='badge badge-{html.escape(pkt.base_protocol.lower())}'>"
        f"{html.escape(pkt.protocol)}</span></td>"
        f"<td class='num'>{pkt.length} B</td>"
        f"<td class='mono'>{html.escape(pkt.tcp_flags)}</td>"
        "</tr>"
        for pkt in packets[:200]
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Packet Pulse Analysis Report</title>
<style>
  body {{ background:#070B14; color:#F8FAFC; font-family:'Segoe UI',Arial,sans-serif; margin:0; padding:32px; }}
  .container {{ max-width:1180px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1E293B; padding-bottom:18px; margin-bottom:24px; }}
  h1 {{ margin:0; letter-spacing:1.5px; color:#22D3EE; font-size:24px; }}
  .subtitle {{ color:#94A3B8; font-size:13px; margin-top:4px; }}
  .meta {{ text-align:right; font-size:12px; color:#94A3B8; line-height:1.6; }}
  .cards {{ display:grid; grid-template-columns:repeat(4,1fr); gap:16px; margin-bottom:24px; }}
  .card {{ background:#101828; border:1px solid #1E293B; border-radius:12px; padding:18px; }}
  .card .label {{ color:#94A3B8; font-size:12px; text-transform:uppercase; letter-spacing:.8px; }}
  .card .val {{ font-size:26px; font-weight:700; margin-top:6px; }}
  .grid {{ display:grid; grid-template-columns:repeat(2,1fr); gap:16px; margin-bottom:24px; }}
  h2 {{ font-size:14px; text-transform:uppercase; letter-spacing:.8px; color:#CBD5E1; margin:0 0 12px 0; }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
  th, td {{ padding:8px 10px; border-bottom:1px solid #1E293B; text-align:left; }}
  th {{ color:#94A3B8; font-weight:600; background:#0D1524; }}
  tr:nth-child(even) td {{ background:#0B1220; }}
  .num {{ text-align:right; font-variant-numeric:tabular-nums; }}
  .mono {{ font-family:Consolas,'Cascadia Mono',monospace; }}
  .muted {{ color:#64748B; text-align:center; padding:14px; }}
  .badge {{ padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; }}
  .badge-tcp {{ background:#0C2D48; color:#38BDF8; border:1px solid #0284C7; }}
  .badge-udp {{ background:#063127; color:#34D399; border:1px solid #059669; }}
  .badge-icmp {{ background:#3B2806; color:#FBBF24; border:1px solid #D97706; }}
  .badge-other {{ background:#221B3D; color:#A78BFA; border:1px solid #7C3AED; }}
  footer {{ margin-top:24px; text-align:center; font-size:11px; color:#64748B; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>PACKET PULSE</h1>
      <div class="subtitle">Network Packet Analysis Report</div>
    </div>
    <div class="meta">
      <div>Generated: {html.escape(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}</div>
      <div>Interface: {html.escape(interface_name)}</div>
      <div>Duration: {format_duration(duration)} &bull; Avg Size: {avg_size:.1f} B</div>
    </div>
  </header>

  <section class="cards">
    <div class="card"><div class="label">Total Packets</div><div class="val" style="color:#22D3EE">{total:,}</div></div>
    <div class="card"><div class="label">TCP Packets</div><div class="val" style="color:#38BDF8">{counts.get('TCP', 0):,}</div></div>
    <div class="card"><div class="label">UDP Packets</div><div class="val" style="color:#34D399">{counts.get('UDP', 0):,}</div></div>
    <div class="card"><div class="label">ICMP / Data</div><div class="val" style="color:#FBBF24">{counts.get('ICMP', 0):,} <span style="font-size:13px;color:#94A3B8">({format_bytes(total_bytes)})</span></div></div>
  </section>

  <section class="grid">
    <div class="card">
      <h2>Protocol Distribution</h2>
      <table><thead><tr><th>Protocol</th><th class="num">Packets</th><th class="num">Share</th></tr></thead><tbody>{proto_rows}</tbody></table>
    </div>
    <div class="card">
      <h2>Top Destination Ports</h2>
      <table><thead><tr><th>Port</th><th class="num">Packets</th></tr></thead><tbody>{_rows(top_ports, "Port ")}</tbody></table>
    </div>
    <div class="card">
      <h2>Top Source IPs</h2>
      <table><thead><tr><th>IP Address</th><th class="num">Packets</th></tr></thead><tbody>{_rows(top_src)}</tbody></table>
    </div>
    <div class="card">
      <h2>Top Destination IPs</h2>
      <table><thead><tr><th>IP Address</th><th class="num">Packets</th></tr></thead><tbody>{_rows(top_dst)}</tbody></table>
    </div>
  </section>

  <section class="card">
    <h2>Captured Packets Preview (First {min(200, len(packets))} of {len(packets):,})</h2>
    <table>
      <thead>
        <tr><th>#</th><th>Timestamp</th><th>Source IP</th><th>Destination IP</th><th class="num">Src Port</th><th class="num">Dst Port</th><th>Protocol</th><th class="num">Size</th><th>Flags</th></tr>
      </thead>
      <tbody>{sample_rows or '<tr><td colspan="9" class="muted">No packets captured</td></tr>'}</tbody>
    </table>
  </section>

  <footer>Generated by Packet Pulse &mdash; Real-Time Network Packet Analyzer</footer>
</div>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")
    return path
