# NetMonitor – Network Monitoring & Packet Analyzer

A real-time network traffic sniffer, protocol classifier, and anomaly detector with **dual-mode** dashboards (pick at launch time).

---

## Features

| Module                  | Description                                                                    |
| ----------------------- | ------------------------------------------------------------------------------ |
| **Packet Sniffer**      | Captures live traffic via Scapy with configurable BPF filters                  |
| **Protocol Classifier** | Deep-classifies 20+ protocols (port + payload signature matching)              |
| **Anomaly Detector**    | Detects port scans, traffic spikes, DNS tunneling, ARP spoofing, large packets |
| **CLI Dashboard**       | Rich-powered terminal UI with live panels, charts, alerts                      |
| **Web Dashboard**       | Flask + SocketIO browser UI with Chart.js visualizations                       |

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run (Administrator / root required for raw sockets)
python main.py
```

You will be prompted to choose:

- **[1] CLI** – Rich terminal dashboard
- **[2] Web** – Browser dashboard on http://127.0.0.1:5000

## CLI Options

```
python main.py --ui cli               # Skip prompt, go straight to CLI
python main.py --ui web --port 8080   # Web UI on custom port
python main.py --iface "Ethernet"     # Capture on specific interface
python main.py --filter "tcp port 80" # Apply BPF filter
python main.py --list-ifaces          # List available interfaces
```

## Project Structure

```
ana/
├── main.py                          # Entry point + UI chooser
├── requirements.txt
├── README.md
└── netmonitor/
    ├── core/
    │   ├── sniffer.py               # Packet capture engine
    │   ├── classifier.py            # Protocol classification
    │   └── anomaly.py               # Anomaly detection engine
    └── ui/
        ├── cli_dashboard.py         # Rich terminal dashboard
        └── web/
            ├── app.py               # Flask + SocketIO server
            └── templates/
                └── dashboard.html   # Browser UI
```

## Anomaly Detection

| Rule          | Severity | Trigger                               |
| ------------- | -------- | ------------------------------------- |
| Port Scan     | HIGH     | 15+ distinct ports from one IP in 10s |
| Traffic Spike | MEDIUM   | Packet rate > 3× rolling average      |
| Large Packet  | LOW      | Packet > 5× average size and > 1500 B |
| DNS Tunneling | HIGH     | DNS query name > 60 characters        |
| ARP Spoofing  | CRITICAL | Conflicting IP-to-MAC mappings        |

## Requirements

- Python 3.10+
- **Administrator / root** privileges (raw socket access)
- Windows: [Npcap](https://npcap.com/) installed
- Linux/macOS: libpcap
