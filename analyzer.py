"""
analyzer.py
-----------
Aggregates parsed packets into running statistics and flags suspicious
patterns. Pure Python and fully testable without live capture.
"""

from __future__ import annotations

import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Set, Tuple


@dataclass
class Analyzer:
    """Maintains rolling traffic statistics and suspicious-pattern flags."""

    start_time: float = field(default_factory=time.time)
    total_packets: int = 0
    total_bytes: int = 0

    protocols: Counter = field(default_factory=Counter)
    services: Counter = field(default_factory=Counter)
    talkers_sent: Counter = field(default_factory=Counter)      # bytes by source
    talkers_pkts: Counter = field(default_factory=Counter)      # packets by source
    conversations: Counter = field(default_factory=Counter)     # (src,dst) pairs

    # Suspicious-pattern state
    _ports_per_src: Dict[str, Set[int]] = field(default_factory=lambda: defaultdict(set))
    _syn_times: Dict[str, Deque[float]] = field(default_factory=lambda: defaultdict(deque))
    suspicious: List[str] = field(default_factory=list)
    _flagged: Set[str] = field(default_factory=set)

    PORT_SCAN_THRESHOLD: int = 15
    SYN_FLOOD_THRESHOLD: int = 100
    SYN_WINDOW: float = 5.0

    def update(self, pkt: dict) -> None:
        self.total_packets += 1
        size = pkt.get("size", 0)
        self.total_bytes += size

        proto = pkt.get("proto", "OTHER")
        self.protocols[proto] += 1

        src = pkt.get("src")
        dst = pkt.get("dst")
        if src:
            self.talkers_sent[src] += size
            self.talkers_pkts[src] += 1
        if src and dst:
            self.conversations[(src, dst)] += 1
        if "service" in pkt:
            self.services[pkt["service"]] += 1

        self._check_suspicious(pkt)

    def _check_suspicious(self, pkt: dict) -> None:
        proto = pkt.get("proto")
        src = pkt.get("src")
        if proto in ("TCP", "UDP") and src and pkt.get("dst_port") is not None:
            ports = self._ports_per_src[src]
            ports.add(pkt["dst_port"])
            key = f"portscan:{src}"
            if len(ports) >= self.PORT_SCAN_THRESHOLD and key not in self._flagged:
                self._flagged.add(key)
                self.suspicious.append(
                    f"Possible port scan from {src} "
                    f"({len(ports)} distinct ports)"
                )

        if proto == "TCP":
            flags = pkt.get("flags", "")
            dst = pkt.get("dst")
            if "S" in flags and "A" not in flags and dst:
                now = pkt.get("ts", time.time())
                dq = self._syn_times[dst]
                dq.append(now)
                cutoff = now - self.SYN_WINDOW
                while dq and dq[0] < cutoff:
                    dq.popleft()
                key = f"synflood:{dst}"
                if len(dq) >= self.SYN_FLOOD_THRESHOLD and key not in self._flagged:
                    self._flagged.add(key)
                    self.suspicious.append(
                        f"Possible SYN flood targeting {dst} "
                        f"({len(dq)} SYNs in {self.SYN_WINDOW:.0f}s)"
                    )

    # ---- reporting helpers ----
    def elapsed(self) -> float:
        return max(time.time() - self.start_time, 1e-6)

    def throughput_bps(self) -> float:
        return self.total_bytes / self.elapsed()

    def packets_per_sec(self) -> float:
        return self.total_packets / self.elapsed()

    def top_talkers(self, n: int = 5) -> List[Tuple[str, int, int]]:
        """Returns [(ip, bytes, packets), ...] sorted by bytes."""
        out = []
        for ip, b in self.talkers_sent.most_common(n):
            out.append((ip, b, self.talkers_pkts[ip]))
        return out

    def top_services(self, n: int = 5) -> List[Tuple[str, int]]:
        return self.services.most_common(n)

    def top_conversations(self, n: int = 5) -> List[Tuple[Tuple[str, str], int]]:
        return self.conversations.most_common(n)

    def protocol_distribution(self) -> List[Tuple[str, int, float]]:
        """Returns [(proto, count, percent), ...]."""
        total = sum(self.protocols.values()) or 1
        return [
            (p, c, 100.0 * c / total)
            for p, c in self.protocols.most_common()
        ]
