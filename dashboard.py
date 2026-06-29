"""
dashboard.py
------------
Live terminal dashboard rendered with `rich`. Shows a header with throughput,
protocol distribution bars, top talkers, top services, and a suspicious-activity
panel that updates in place.
"""

from __future__ import annotations

from rich.console import Group
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from netscope.analyzer import Analyzer


def _fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _bar(percent: float, width: int = 24) -> str:
    filled = int(round(percent / 100 * width))
    return "█" * filled + "░" * (width - filled)


def render(analyzer: Analyzer) -> Panel:
    # Header summary
    header = Text()
    header.append("  NetScope ", style="bold cyan")
    header.append("— Real-Time Network Traffic Analyzer\n", style="cyan")
    header.append(
        f"  Packets: {analyzer.total_packets}   "
        f"Data: {_fmt_bytes(analyzer.total_bytes)}   "
        f"Throughput: {_fmt_bytes(analyzer.throughput_bps())}/s   "
        f"Rate: {analyzer.packets_per_sec():.1f} pkt/s",
        style="white",
    )

    # Protocol distribution
    proto_table = Table(title="Protocol Distribution", expand=True,
                        title_style="bold yellow")
    proto_table.add_column("Proto", style="cyan", no_wrap=True)
    proto_table.add_column("Count", justify="right")
    proto_table.add_column("Share", justify="left")
    for proto, count, pct in analyzer.protocol_distribution():
        proto_table.add_row(proto, str(count), f"{_bar(pct)} {pct:4.1f}%")

    # Top talkers
    talkers = Table(title="Top Talkers (by bytes sent)", expand=True,
                    title_style="bold green")
    talkers.add_column("Source IP", style="cyan")
    talkers.add_column("Data", justify="right")
    talkers.add_column("Packets", justify="right")
    for ip, b, pkts in analyzer.top_talkers():
        talkers.add_row(ip, _fmt_bytes(b), str(pkts))

    # Top services
    services = Table(title="Top Services", expand=True, title_style="bold blue")
    services.add_column("Service", style="cyan")
    services.add_column("Packets", justify="right")
    for svc, count in analyzer.top_services():
        services.add_row(svc, str(count))

    # Suspicious activity
    if analyzer.suspicious:
        susp = Text()
        for s in analyzer.suspicious[-6:]:
            susp.append(f"  ⚠  {s}\n", style="bold red")
    else:
        susp = Text("  ✓ No suspicious activity detected.\n", style="green")
    susp_panel = Panel(susp, title="Suspicious Patterns", border_style="red")

    body = Group(proto_table, talkers, services, susp_panel)
    return Panel(Group(header, Text(), body), border_style="cyan",
                 title="[bold]NetScope[/bold]", subtitle="Ctrl-C to stop")
