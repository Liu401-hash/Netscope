# 📡 NetScope — Real-Time Network Traffic Analyzer

A live packet sniffer and network analyzer built in Python with Scapy. NetScope
captures traffic on any interface, parses protocol headers (Ethernet/IP/TCP/UDP/
ICMP/ARP), and renders a **live terminal dashboard** showing protocol
distribution, top talkers, top services, throughput, and suspicious patterns.

NetScope demonstrates an understanding of **network internals** (the TCP/IP
stack, protocol parsing, traffic accounting) and **real-time data visualization**
in the terminal.

---

## ✨ Features

- **Live packet capture** on any interface, with optional BPF filtering.
- **Protocol parsing** — Ethernet, IPv4/IPv6, TCP, UDP, ICMP, ARP, with
  well-known port → service name mapping (HTTP, HTTPS, SSH, DNS, …).
- **Live dashboard** (powered by `rich`):
  - Throughput, packet rate, and total data counters
  - Protocol distribution with percentage bars
  - Top talkers ranked by bytes sent
  - Top services by packet count
  - Suspicious-pattern panel
- **Suspicious-pattern detection** — port scans (many distinct ports from one
  source) and SYN floods (SYN bursts to one host).
- **Offline demo mode** — replays synthetic traffic (including an injected port
  scan) so the dashboard runs without root, ideal for screenshots/demos.

---

## 🏗️ Architecture

```
            +----------------+
 live NIC ->|  parser.py     |  Scapy sniff -> normalized dict
            +-------+--------+
                    |
                    v
            +----------------+
            |  analyzer.py   |  rolling stats + suspicious patterns
            +-------+--------+
                    |
                    v
            +----------------+
            |  dashboard.py  |  live rich terminal UI
            +----------------+
```

The parser isolates Scapy, so the analyzer is **framework-independent and fully
unit-testable** without root access or live capture.

---

## 🚀 Installation

```bash
git clone https://github.com/<you>/netscope.git
cd netscope
pip install -r requirements.txt
```

## ▶️ Usage

**Offline demo** (no root needed — great for showing the tool):

```bash
python -m netscope.main --demo
```

**Live capture** (requires root for promiscuous mode):

```bash
sudo python -m netscope.main --iface eth0
sudo python -m netscope.main --iface eth0 --filter "tcp or udp"
```

| Flag | Description |
|------|-------------|
| `--iface` | interface to capture on (default: Scapy's default) |
| `--filter` | BPF filter string, e.g. `"tcp or arp"` |
| `--refresh` | dashboard refresh interval in seconds (default 0.25) |
| `--demo` | run with synthetic traffic, no root required |

## 🧪 Testing

```bash
python tests/test_analyzer.py
```

The analyzer is covered by unit tests for packet/byte counting, top-talker
ranking, protocol percentages, service distribution, port-scan and SYN-flood
detection, plus a negative test to guard against false positives.

---

## 🔍 Detection methods

| Pattern | Technique | Signal |
|---------|-----------|--------|
| Port scan | unique destination ports per source | one source hitting many ports |
| SYN flood | sliding-window SYN rate per destination | SYN burst to one host |

---

## ⚠️ Threat model & limitations

NetScope is an **educational monitoring tool** for networks you own or are
authorized to monitor. Detection uses fixed thresholds; a production analyzer
would add adaptive baselines, deep-packet inspection, and persistent storage.
Never run packet capture on networks without authorization.

## 🧰 Tech stack

Python 3 · Scapy · rich · standard library (collections, dataclasses)

## 📄 License

MIT
