"""Tests for the NetScope analyzer (no root / live capture needed)."""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from netscope.analyzer import Analyzer
from netscope.parser import service_name


def mk(proto="TCP", src="10.0.0.1", dst="10.0.0.2", dport=80, size=100,
       flags="PA", ts=1000.0):
    p = {"proto": proto, "src": src, "dst": dst, "size": size, "ts": ts}
    if proto in ("TCP", "UDP"):
        p["dst_port"] = dport
        p["service"] = service_name(dport)
    if proto == "TCP":
        p["flags"] = flags
    return p


def test_basic_counts():
    a = Analyzer()
    a.update(mk(size=100))
    a.update(mk(proto="UDP", dport=53, size=60))
    assert a.total_packets == 2
    assert a.total_bytes == 160
    assert a.protocols["TCP"] == 1 and a.protocols["UDP"] == 1
    print("PASS: basic packet/byte/protocol counts")


def test_top_talkers():
    a = Analyzer()
    for _ in range(3):
        a.update(mk(src="1.1.1.1", size=500))
    a.update(mk(src="2.2.2.2", size=100))
    top = a.top_talkers()
    assert top[0][0] == "1.1.1.1" and top[0][1] == 1500 and top[0][2] == 3
    print("PASS: top talkers ranked by bytes ->", top[0])


def test_service_distribution():
    a = Analyzer()
    a.update(mk(dport=443))
    a.update(mk(dport=443))
    a.update(mk(dport=22))
    svc = dict(a.top_services())
    assert svc["HTTPS"] == 2 and svc["SSH"] == 1
    print("PASS: service distribution (HTTPS x2, SSH x1)")


def test_protocol_distribution_percent():
    a = Analyzer()
    for _ in range(3):
        a.update(mk(proto="TCP"))
    a.update(mk(proto="UDP", dport=53))
    dist = dict((p, pct) for p, _, pct in a.protocol_distribution())
    assert abs(dist["TCP"] - 75.0) < 0.01
    assert abs(dist["UDP"] - 25.0) < 0.01
    print("PASS: protocol distribution percentages (TCP 75%, UDP 25%)")


def test_port_scan_flagged():
    a = Analyzer()
    for port in range(1, 20):
        a.update(mk(src="9.9.9.9", dport=port))
    assert any("port scan" in s for s in a.suspicious)
    print("PASS: suspicious port scan flagged ->", a.suspicious[0])


def test_syn_flood_flagged():
    a = Analyzer()
    for i in range(120):
        a.update(mk(src="8.8.8.8", dst="7.7.7.7", flags="S", ts=2000 + i * 0.01))
    assert any("SYN flood" in s for s in a.suspicious)
    print("PASS: suspicious SYN flood flagged")


def test_no_false_positive():
    a = Analyzer()
    for _ in range(50):
        a.update(mk(src="3.3.3.3", dport=443, flags="PA"))
    assert a.suspicious == []
    print("PASS: normal traffic produced no false positives")


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\nAll {len(tests)} tests passed.")
