# PACKET PULSE — Real-Time Network Packet Analyzer

**Packet Pulse** is a modern, dark-themed cybersecurity desktop application for real-time network packet capturing, protocol dissection, traffic visualization, and report generation. Built with **Python**, **Scapy**, **PyQt6**, **Matplotlib**, and **psutil**, it separates packet-capture/analysis logic cleanly from the graphical user interface and runs all live sniffing on a non-blocking background thread.

---

## Visual Previews

> **Note:** Preview images in `assets/previews/` were generated offscreen using deterministic synthetic Scapy packets strictly for UI verification. At runtime, Packet Pulse displays **only real captured network traffic** from Scapy — never fabricated packet data.

| Security Operations Dashboard | Live Packet Capture |
| :---: | :---: |
| ![Dashboard Preview](assets/previews/dashboard.png) | ![Live Capture Preview](assets/previews/live_capture.png) |

| Packet Analysis & Hex Inspector | Protocol Statistics |
| :---: | :---: |
| ![Packet Details Preview](assets/previews/packet_details.png) | ![Protocol Statistics Preview](assets/previews/statistics.png) |

| Traffic Visualization | Export Reports |
| :---: | :---: |
| ![Traffic Visualization Preview](assets/previews/traffic.png) | ![Export Reports Preview](assets/previews/export.png) |

---

## Key Features

- **Modern Dark Cybersecurity UI** — Navy/charcoal palette with crisp typography, rounded elevated cards, custom SVG icons, subtle hover states, and cyan/blue accents.
- **Top Navigation Bar** — `PACKET PULSE` logo and branding, live network connection status (via `psutil`), and pulsing `LIVE / STANDBY` capture indicator with real-time `pps`.
- **8 Fully Functional Screens** (left sidebar navigation):
  1. **Dashboard** — 4 KPI cards (`Total Packets Captured`, `TCP Packets`, `UDP Packets`, `ICMP Packets`), real-time traffic line graph, protocol distribution donut chart, live capture activity table, and active network interface diagnostics card.
  2. **Live Packet Capture** — Select network interface, start/stop/clear capture, instant search bar, protocol filter chips (`All`, `TCP`, `UDP`, `ICMP`, `Other`), alternating-row table with custom painted protocol badge pills, and inline quick preview splitter.
  3. **Packet Analysis** — Dedicated deep-inspection panel with Previous/Next packet navigation, source/destination IP & port cards, service lookup, TCP flag descriptions, expandable layer-by-layer protocol header tree (Ethernet II, IPv4/IPv6, TCP/UDP/ICMP/ICMPv6, ARP, DNS, Payload), and readable raw hex + ASCII dump with Copy Hex support.
  4. **Protocol Statistics** — Total TCP/UDP/ICMP/Other counts, percentage shares, donut chart, bar chart, multi-protocol time-series chart, protocol percentage table, and TCP flag combination table.
  5. **Traffic Visualization** — Live bandwidth throughput (`KB/s`), Top Source IPs, Top Destination IPs, Top Destination Ports, and Packet Size Distribution histogram.
  6. **Export Reports** — Export captured packets to **CSV**, structured **JSON** (with optional raw hex dump & statistics snapshot), styled dark-theme **HTML** analysis report, and plain-text **TXT** summary report, plus a live saved-reports viewer.
  7. **Settings** — Persistent `settings.json` for default network interface, optional BPF filter, max stored packet buffer, table row limit, chart refresh interval, promiscuous mode, auto-scroll, reverse DNS lookup, and report output folder.
  8. **About Project** — Project overview, architecture summary, tech stack, and responsible-use notice.
- **Real Scapy Engine (Background Thread)** — Uses `scapy.all.sniff(store=False)` on a dedicated daemon thread communicating with the Qt UI thread via a bounded `queue.Queue` and thread-safe `pyqtSignal`s so the GUI never freezes.
- **Robust Error Handling** — Gracefully detects missing Npcap/libpcap drivers, insufficient privileges, invalid BPF filters, malformed frames, and ensures clean shutdown on window close.

---

## Project Folder Structure

```text
Packet-Pulse/
├── main.py                     # Application entry point
├── config.py                   # Theme palette, constants, persistent AppSettings
├── requirements.txt            # Python package dependencies
├── README.md                   # Documentation, setup, testing, troubleshooting
│
├── core/
│   ├── __init__.py
│   ├── packet_capture.py       # Scapy live capture thread, interface & driver checks
│   ├── packet_analyzer.py      # Deep Scapy packet dissection -> PacketRecord + hex dump
│   └── statistics.py           # Thread-safe metrics, time-series, top talkers & sizes
│
├── gui/
│   ├── __init__.py
│   ├── theme.py                # Unified dark QSS stylesheet, SVG loader, reusable cards
│   ├── charts.py               # Embedded dark-theme Matplotlib chart canvases
│   ├── topbar.py               # Top navigation bar (logo, network & live indicators)
│   ├── sidebar.py              # Left navigation sidebar with SVG icons & buffer count
│   ├── dashboard.py            # Main Security Operations Dashboard
│   ├── live_capture.py         # Live table, protocol badge delegate, filters & search
│   ├── packet_details.py       # Detailed packet header tree & hex/ASCII inspector
│   ├── statistics_view.py      # Protocol statistics, percentages & time-series
│   ├── traffic_view.py         # Bandwidth, top talkers, ports & packet sizes
│   ├── export_view.py          # CSV / JSON / HTML / TXT export hub
│   ├── settings.py             # Persistent configuration view
│   ├── about_view.py           # Project overview & authorized-use notice
│   └── main_window.py          # Controller wiring core engine to all GUI screens
│
├── utils/
│   ├── __init__.py
│   ├── export.py               # CSV, JSON, HTML & TXT report exporters
│   └── helpers.py              # Byte/bps/duration formatting, hex dump, network status
│
├── assets/
│   ├── icons/                  # Vector SVG brand logo & sidebar icons
│   └── previews/               # Rendered UI preview screenshots
│
├── reports/                    # Default output folder for saved reports
│
└── tests/
    └── test_core.py            # Unit tests for analyzer, stats, helpers & exporters
```

---

## Installation Instructions

### 1. Prerequisites

- **Python 3.10 or higher** (tested on Python 3.13)
- **Windows:** Install **[Npcap](https://npcap.com/)** and check **"Install Npcap in WinPcap API-compatible Mode"** during setup.
- **Linux (Ubuntu/Debian):** `sudo apt install python3-pyqt6 libpcap-dev` (or install via pip inside a venv).
- **macOS:** `libpcap` is pre-installed; capture requires elevated permissions (`sudo`) or BPF group access.

### 2. Clone or Navigate to the Project

```bash
cd "d:\Packet pulse"
```

### 3. (Recommended) Create a Virtual Environment

```bash
# Windows (PowerShell)
python -m venv .venv
.venv\Scripts\Activate.ps1

# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Install Python Dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

## Step-by-Step Execution Guide

1. **Launch Packet Pulse with capture privileges:**
   - **Windows:** Open PowerShell or Command Prompt **as Administrator** (recommended for full interface access), then run:
     ```bash
     python main.py
     ```
   - **Linux / macOS:** Run with `sudo` (or grant `CAP_NET_RAW`/`CAP_NET_ADMIN` to your Python binary):
     ```bash
     sudo python3 main.py
     ```
2. **Verify Network Status:** Confirm the top navigation bar shows **Connected** with your active IP address.
3. **Select Interface:** Open **Live Packet Capture** (or use the Dashboard quick-start button) and select your active adapter (e.g., `Wi-Fi` or `Ethernet`).
4. **Start Capture:** Click **Start Capture**. The top indicator switches to a pulsing green `LIVE` badge displaying packets per second (`pps`).
5. **Filter & Search:** Use the `All`, `TCP`, `UDP`, `ICMP`, or `Other` filter buttons, or type an IP address, port, protocol, or TCP flag into the search bar.
6. **Inspect a Packet:** Click any row for a quick preview below the table, or double-click / click **Open Full Packet Analysis →** to view the layer-by-layer header tree and raw hex + ASCII dump.
7. **Analyze Trends:** Navigate to **Protocol Statistics** and **Traffic Visualization** to inspect protocol percentages, time-series activity, bandwidth (`KB/s`), top talkers, destination ports, and packet size distribution.
8. **Export Reports:** Open **Export Reports** and click **Export to CSV**, **Export to JSON**, **Save HTML Report**, or **Save TXT Report**. Files are saved to `reports/` (or your custom folder in **Settings**).
9. **Stop & Exit:** Click **Stop Capture** before closing, or close the window directly — `closeEvent()` stops the capture thread and timers cleanly.

---

## Testing Instructions

Run the automated unit test suite verifying packet dissection, TCP/UDP/ICMP/ARP/IPv6 parsing, filtering, statistics aggregation, hex dumps, and all four report exporters:

```bash
python -m unittest discover -s tests -v
```

Expected result: all 5 test cases pass (`OK`) with zero warnings.

---

## Troubleshooting Guide

| Issue | Likely Cause | Fix |
| :--- | :--- | :--- |
| **"Npcap is not detected"** | Npcap driver missing on Windows | Download and install Npcap from https://npcap.com/ with *WinPcap API-compatible Mode* enabled, then restart Packet Pulse. |
| **"Permission denied" / Capture fails immediately** | Insufficient OS privileges | Run terminal **as Administrator** on Windows, or use `sudo` on Linux/macOS. |
| **No packets appear during capture** | Wrong interface or idle adapter | Open the **Interface** dropdown in **Live Packet Capture**, pick the adapter showing your active IPv4 address (matching the Dashboard card), and generate traffic (e.g., load a web page or ping `8.8.8.8`). |
| **"Invalid BPF capture filter"** | Syntax error in optional filter | Open **Settings**, clear or fix the **Optional BPF Capture Filter** (valid examples: `tcp`, `udp`, `icmp`, `port 443`, `tcp and port 80`). |
| **`ModuleNotFoundError: No module named 'PyQt6'` or `'scapy'`** | Dependencies not installed in active interpreter | Run `python -m pip install -r requirements.txt` using the same Python executable used to launch `main.py`. |
| **GUI feels sluggish on very busy links** | Reverse DNS enabled or high refresh rate | In **Settings**, disable **Resolve reverse DNS hostnames**, increase **Chart Refresh Interval** to `1000–2000 ms`, or apply a BPF filter. |

---

## Authorized & Educational Use Notice

Packet Pulse is intended solely for **network diagnostics, cybersecurity education, college project demonstrations, and defensive monitoring**. Only capture or inspect traffic on networks and systems you own or have explicit written permission to analyze.
