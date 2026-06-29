"""
parser.py
---------
Parses raw Scapy packets into normalized dictionaries. Isolating Scapy here
keeps the analyzer logic framework-independent and unit-testable without root
or live capture.
"""

from __future__ import annotations

import time
from typing import Optional

try:
    from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP, Ether, DNS
except ImportError:  # pragma: no cover
    sniff = None

# Well-known ports -> friendly service names for the dashboard.
PORT_SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 8080: "HTTP-ALT", 8443: "HTTPS-ALT",
}


def service_name(port: Optional[int]) -> str:
    if port is None:
        return "OTHER"
    return PORT_SERVICES.get(port, str(port))


def parse_packet(packet) -> Optional[dict]:
    """Normalize a Scapy packet into a flat summary dict, or None if unhandled."""
    info = {"ts": time.time(), "size": len(packet)}

    if packet.haslayer(ARP):
        arp = packet[ARP]
        info.update({
            "proto": "ARP",
            "src": arp.psrc,
            "dst": arp.pdst,
            "src_mac": arp.hwsrc,
            "arp_op": "reply" if arp.op == 2 else "request",
        })
        return info

    ip_layer = None
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        info["ip_version"] = 4
    elif packet.haslayer(IPv6):
        ip_layer = packet[IPv6]
        info["ip_version"] = 6

    if ip_layer is None:
        return None

    info["src"] = ip_layer.src
    info["dst"] = ip_layer.dst

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        info.update({
            "proto": "TCP",
            "src_port": int(tcp.sport),
            "dst_port": int(tcp.dport),
            "flags": str(tcp.flags),
            "service": service_name(int(tcp.dport)),
        })
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        info.update({
            "proto": "UDP",
            "src_port": int(udp.sport),
            "dst_port": int(udp.dport),
            "service": service_name(int(udp.dport)),
        })
    elif packet.haslayer(ICMP):
        info["proto"] = "ICMP"
    else:
        info["proto"] = "IP"

    return info


def start_sniff(on_packet, iface=None, bpf_filter="", count=0):
    """Begin live capture (requires root). Calls on_packet(dict) per packet."""
    if sniff is None:
        raise RuntimeError("scapy not installed; run: pip install scapy")

    def _handle(pkt):
        parsed = parse_packet(pkt)
        if parsed is not None:
            on_packet(parsed)

    sniff(iface=iface, filter=bpf_filter or None, prn=_handle,
          store=False, count=count)
