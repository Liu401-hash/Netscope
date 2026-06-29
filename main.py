"""
main.py
-------
NetScope command-line entry point.

Examples
--------
    sudo python -m netscope.main --iface eth0
    sudo python -m netscope.main --iface eth0 --filter "tcp or udp"
    python -m netscope.main --demo        # synthetic traffic, no root needed
"""

from __future__ import annotations

import argparse
import random
import sys
import time

from rich.live import Live

from netscope.analyzer import Analyzer
from netscope.dashboard import render


def run_live(iface: str, bpf_filter: str, refresh: float) -> None:
    from netscope.parser import start_sniff

    analyzer = Analyzer()
    with Live(render(analyzer), refresh_per_second=4, screen=True) as live:
        last = [time.time()]

        def on_packet(pkt: dict) -> None:
            analyzer.update(pkt)
            if time.time() - last[0] >= refresh:
                live.update(render(analyzer))
                last[0] = time.time()

        try:
            start_sniff(on_packet, iface=iface or None, bpf_filter=bpf_filter)
        except PermissionError:
            print("[!] Live capture needs root. Try: sudo python -m netscope.main ...")
            sys.exit(1)
        except KeyboardInterrupt:
            pass

    print("\nFinal summary:")
    print(f"  Packets: {analyzer.total_packets}, "
          f"Bytes: {analyzer.total_bytes}, "
          f"Alerts: {len(analyzer.suspicious)}")


def run_demo(duration: float = 12.0) -> None:
    """Generate synthetic traffic so the dashboard runs without root."""
    analyzer = Analyzer()
    hosts = ["10.0.0.10", "10.0.0.11", "10.0.0.12", "192.168.1.5"]
    server = "10.0.0.1"
    ports = [80, 443, 22, 53, 3306, 8080]

    with Live(render(analyzer), refresh_per_second=8, screen=True) as live:
        start = time.time()
        scan_done = False
        try:
            while time.time() - start < duration:
                # Normal traffic
                src = random.choice(hosts)
                dport = random.choice(ports)
                proto = "UDP" if dport == 53 else "TCP"
                analyzer.update({
                    "proto": proto, "src": src, "dst": server,
                    "dst_port": dport, "service": _svc(dport),
                    "size": random.randint(60, 1400), "flags": "PA",
                    "ts": time.time(),
                })
                # Inject a port scan a few seconds in
                if not scan_done and time.time() - start > 4:
                    for p in range(1, 25):
                        analyzer.update({
                            "proto": "TCP", "src": "66.66.66.66", "dst": server,
                            "dst_port": p, "service": _svc(p), "size": 60,
                            "flags": "S", "ts": time.time(),
                        })
                    scan_done = True
                live.update(render(analyzer))
                time.sleep(0.03)
        except KeyboardInterrupt:
            pass

    print("\nDemo complete.")
    print(f"  Packets: {analyzer.total_packets}, "
          f"Suspicious: {len(analyzer.suspicious)}")


def _svc(port: int) -> str:
    from netscope.parser import service_name
    return service_name(port)


def main() -> None:
    p = argparse.ArgumentParser(description="NetScope - real-time traffic analyzer")
    p.add_argument("--iface", default="", help="interface to capture on")
    p.add_argument("--filter", default="", help="BPF filter, e.g. 'tcp or udp'")
    p.add_argument("--refresh", type=float, default=0.25,
                   help="dashboard refresh interval (seconds)")
    p.add_argument("--demo", action="store_true",
                   help="run with synthetic traffic (no root needed)")
    args = p.parse_args()

    if args.demo:
        run_demo()
    else:
        run_live(args.iface, args.filter, args.refresh)


if __name__ == "__main__":
    main()
