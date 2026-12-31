"""Dark-themed Matplotlib chart canvases embedded cleanly into PyQt6."""

from __future__ import annotations

from typing import Sequence

import matplotlib

matplotlib.use("QtAgg")

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure
from PyQt6.QtWidgets import QSizePolicy

from config import THEME


def _style_axis(ax: object, ylabel: str = "", xlabel: str = "") -> None:
    ax.set_facecolor(THEME["bg_card"])  # type: ignore[attr-defined]
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)  # type: ignore[attr-defined]
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color(THEME["border"])  # type: ignore[attr-defined]
        ax.spines[spine].set_linewidth(0.8)  # type: ignore[attr-defined]
    ax.tick_params(colors=THEME["text_muted"], labelsize=8.5)  # type: ignore[attr-defined]
    ax.grid(True, linestyle="--", linewidth=0.5, color=THEME["border"], alpha=0.65)  # type: ignore[attr-defined]
    if ylabel:
        ax.set_ylabel(ylabel, color=THEME["text_secondary"], fontsize=8.5)  # type: ignore[attr-defined]
    if xlabel:
        ax.set_xlabel(xlabel, color=THEME["text_secondary"], fontsize=8.5)  # type: ignore[attr-defined]


class _BaseChart(FigureCanvasQTAgg):
    def __init__(self, width: float = 5.0, height: float = 2.6, dpi: int = 100) -> None:
        self.figure = Figure(figsize=(width, height), dpi=dpi, facecolor=THEME["bg_card"])
        super().__init__(self.figure)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setStyleSheet(f"background-color: {THEME['bg_card']}; border: none;")


class TrafficLineChart(_BaseChart):
    """Real-time packets-per-second line chart with subtle cyan fill."""

    def __init__(self, height: float = 2.6) -> None:
        super().__init__(width=6.0, height=height)
        self.ax = self.figure.add_subplot(111)
        self.figure.subplots_adjust(left=0.09, right=0.97, top=0.90, bottom=0.19)
        self.update_data(list(range(-59, 1)), [0] * 60)

    def update_data(
        self,
        x_vals: Sequence[int],
        y_total: Sequence[float],
        ylabel: str = "Packets / s",
        color: str = THEME["accent_cyan"],
        xlabel: str = "Seconds ago",
    ) -> None:
        self.ax.clear()
        _style_axis(self.ax, ylabel=ylabel, xlabel=xlabel)
        self.ax.plot(x_vals, y_total, color=color, linewidth=2.0, antialiased=True)
        self.ax.fill_between(x_vals, y_total, color=color, alpha=0.16)
        max_y = max(y_total) if y_total else 0
        self.ax.set_ylim(0, max(5, max_y * 1.25))
        if x_vals:
            self.ax.set_xlim(min(x_vals), max(x_vals))
        self.draw_idle()


class MultiProtocolTimeChart(_BaseChart):
    """Multi-series timeline comparing TCP, UDP, and ICMP activity over time."""

    def __init__(self, height: float = 2.8) -> None:
        super().__init__(width=6.4, height=height)
        self.ax = self.figure.add_subplot(111)
        self.figure.subplots_adjust(left=0.08, right=0.97, top=0.86, bottom=0.19)
        self.update_data(list(range(-59, 1)), [0] * 60, [0] * 60, [0] * 60)

    def update_data(
        self,
        x_vals: Sequence[int],
        tcp_y: Sequence[int],
        udp_y: Sequence[int],
        icmp_y: Sequence[int],
    ) -> None:
        self.ax.clear()
        _style_axis(self.ax, ylabel="Packets / s", xlabel="Seconds ago")
        self.ax.plot(x_vals, tcp_y, label="TCP", color=THEME["proto_tcp"], linewidth=1.8)
        self.ax.plot(x_vals, udp_y, label="UDP", color=THEME["proto_udp"], linewidth=1.8)
        self.ax.plot(x_vals, icmp_y, label="ICMP", color=THEME["proto_icmp"], linewidth=1.8)
        max_y = max(max(tcp_y or [0]), max(udp_y or [0]), max(icmp_y or [0]))
        self.ax.set_ylim(0, max(5, max_y * 1.25))
        if x_vals:
            self.ax.set_xlim(min(x_vals), max(x_vals))
        leg = self.ax.legend(
            loc="upper left",
            ncol=3,
            frameon=False,
            fontsize=8.5,
            bbox_to_anchor=(0, 1.14),
        )
        for text in leg.get_texts():
            text.set_color(THEME["text_secondary"])
        self.draw_idle()


class ProtocolDonutChart(_BaseChart):
    """Clean dark-theme donut pie chart for TCP/UDP/ICMP/Other distribution."""

    def __init__(self, height: float = 2.6) -> None:
        super().__init__(width=4.0, height=height)
        self.ax = self.figure.add_subplot(111)
        self.figure.subplots_adjust(left=0.04, right=0.96, top=0.92, bottom=0.06)
        self.update_counts({"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0})

    def update_counts(self, counts: dict[str, int]) -> None:
        self.ax.clear()
        self.ax.set_facecolor(THEME["bg_card"])

        order = [
            ("TCP", THEME["proto_tcp"]),
            ("UDP", THEME["proto_udp"]),
            ("ICMP", THEME["proto_icmp"]),
            ("OTHER", THEME["proto_other"]),
        ]
        total = sum(counts.get(k, 0) for k, _ in order)
        if total == 0:
            self.ax.pie(
                [1],
                colors=[THEME["border"]],
                startangle=90,
                wedgeprops={"width": 0.34, "edgecolor": THEME["bg_card"], "linewidth": 2},
            )
            self.ax.text(
                0,
                0,
                "No Data",
                ha="center",
                va="center",
                color=THEME["text_muted"],
                fontsize=10,
                fontweight="bold",
            )
        else:
            labels = []
            values = []
            colors = []
            for key, col in order:
                v = counts.get(key, 0)
                if v > 0:
                    labels.append(f"{key} ({v / total * 100:.1f}%)")
                    values.append(v)
                    colors.append(col)

            wedges, _ = self.ax.pie(
                values,
                colors=colors,
                startangle=140,
                wedgeprops={"width": 0.35, "edgecolor": THEME["bg_card"], "linewidth": 2},
            )
            self.ax.text(
                0,
                0.06,
                f"{total:,}",
                ha="center",
                va="center",
                color=THEME["text_primary"],
                fontsize=13,
                fontweight="bold",
            )
            self.ax.text(
                0,
                -0.16,
                "packets",
                ha="center",
                va="center",
                color=THEME["text_muted"],
                fontsize=8,
            )
            leg = self.ax.legend(
                wedges,
                labels,
                loc="lower center",
                bbox_to_anchor=(0.5, -0.06),
                ncol=2,
                frameon=False,
                fontsize=8,
            )
            for text in leg.get_texts():
                text.set_color(THEME["text_secondary"])

        self.ax.set_aspect("equal")
        self.draw_idle()


class HorizontalBarChart(_BaseChart):
    """Dark horizontal bar chart for top talkers, destination ports, or TCP flags."""

    def __init__(self, height: float = 2.6, bar_color: str = THEME["accent_blue"]) -> None:
        super().__init__(width=4.8, height=height)
        self.bar_color = bar_color
        self.ax = self.figure.add_subplot(111)
        self.figure.subplots_adjust(left=0.30, right=0.94, top=0.92, bottom=0.17)
        self.update_items([])

    def update_items(
        self,
        items: Sequence[tuple[str, int]],
        xlabel: str = "Packets",
        bar_color: str | None = None,
    ) -> None:
        self.ax.clear()
        _style_axis(self.ax, xlabel=xlabel)
        self.ax.grid(True, axis="x", linestyle="--", linewidth=0.5, color=THEME["border"], alpha=0.65)
        self.ax.grid(False, axis="y")

        color = bar_color or self.bar_color
        if not items:
            self.ax.text(
                0.5,
                0.5,
                "Waiting for captured packets...",
                transform=self.ax.transAxes,
                ha="center",
                va="center",
                color=THEME["text_muted"],
                fontsize=9,
            )
            self.ax.set_xticks([])
            self.ax.set_yticks([])
        else:
            rev = list(reversed(items))
            labels = [str(k) for k, _ in rev]
            values = [int(v) for _, v in rev]
            bars = self.ax.barh(labels, values, color=color, height=0.55, alpha=0.92)
            max_v = max(values) if values else 1
            self.ax.set_xlim(0, max_v * 1.18)
            if len(labels) == 1:
                self.ax.set_ylim(-0.9, 0.9)
            elif len(labels) == 2:
                self.ax.set_ylim(-0.8, 1.8)
            for bar, val in zip(bars, values):
                self.ax.text(
                    bar.get_width() + max_v * 0.02,
                    bar.get_y() + bar.get_height() / 2,
                    f"{val:,}",
                    va="center",
                    color=THEME["text_secondary"],
                    fontsize=8,
                )
        self.draw_idle()


class VerticalBarChart(_BaseChart):
    """Dark vertical bar chart for packet size distribution or protocol totals."""

    def __init__(self, height: float = 2.6, colors: Sequence[str] | None = None) -> None:
        super().__init__(width=4.8, height=height)
        self.default_colors = list(colors) if colors else [THEME["accent_cyan"]]
        self.ax = self.figure.add_subplot(111)
        self.figure.subplots_adjust(left=0.11, right=0.96, top=0.92, bottom=0.22)
        self.update_bars([], [])

    def update_bars(
        self,
        labels: Sequence[str],
        values: Sequence[int],
        colors: Sequence[str] | None = None,
        ylabel: str = "Packets",
    ) -> None:
        self.ax.clear()
        _style_axis(self.ax, ylabel=ylabel)
        self.ax.grid(True, axis="y", linestyle="--", linewidth=0.5, color=THEME["border"], alpha=0.65)
        self.ax.grid(False, axis="x")

        if not labels or sum(values) == 0:
            self.ax.text(
                0.5,
                0.5,
                "No packet data yet",
                transform=self.ax.transAxes,
                ha="center",
                va="center",
                color=THEME["text_muted"],
                fontsize=9,
            )
            self.ax.set_xticks([])
            self.ax.set_yticks([])
        else:
            pal = list(colors) if colors else self.default_colors
            bar_colors = [pal[i % len(pal)] for i in range(len(labels))]
            bars = self.ax.bar(labels, values, color=bar_colors, width=0.58, alpha=0.92)
            max_v = max(values) if values else 1
            self.ax.set_ylim(0, max_v * 1.22)
            for bar, val in zip(bars, values):
                self.ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height() + max_v * 0.03,
                    f"{val:,}",
                    ha="center",
                    color=THEME["text_secondary"],
                    fontsize=8,
                )
            self.ax.tick_params(axis="x", labelsize=8)
        self.draw_idle()
