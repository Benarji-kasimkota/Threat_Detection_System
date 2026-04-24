# HomeGuard — Network Threat Detection System

A real-time home network security monitor that captures live packets, scores
threats with machine learning, queries external threat intelligence feeds, and
streams alerts to a sleek dark-themed web dashboard.

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     HomeGuard                           │
│                                                         │
│  ┌──────────────┐     ┌──────────────────────────────┐  │
│  │ Packet       │────▶│       Threat Engine          │  │
│  │ Capture      │     │  • Blocklist matching        │  │
│  │ Agent        │     │  • Isolation Forest (ML)     │  │
│  │ (scapy)      │     │  • Threat scoring 0-100      │  │
│  └──────────────┘     └──────────┬───────────────────┘  │
│                                  │                       │
│           ┌──────────────────────┼──────────────┐        │
│           ▼                      ▼              ▼        │
│   ┌──────────────┐   ┌──────────────┐  ┌─────────────┐  │
│   │  Threat Intel│   │  Notifier    │  │  SQLite DB  │  │
│   │  • VirusTotal│   │  • Desktop   │  │  logs.db    │  │
│   │  • URLhaus   │   │  • Email     │  └─────────────┘  │
│   └──────────────┘   └──────────────┘                   │
│                                                         │
│   ┌─────────────────────────────────────────────────┐   │
│   │  FastAPI Dashboard (port 8000)                  │   │
│   │  • REST: /alerts  /traffic  /threats            │   │
│   │  • WebSocket /ws — live streaming               │   │
│   │  • Dark-themed SPA with Chart.js                │   │
│   └─────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────┘
```

---

## Installation

### 1. Clone / download the project

```bash
git clone <repo-url>
cd threat-detection-system
```

### 2. Create a virtual environment (recommended)

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

> **Linux / macOS**: scapy requires root or `CAP_NET_RAW` for live capture.
> If you run without root the system automatically falls back to **simulate
> mode**, which generates synthetic traffic for testing.

### 4. Configure

Edit `config.yaml`:

```yaml
network:
  interface: "eth0"       # your NIC (ip link / ifconfig to find it)

virustotal:
  api_key: "YOUR_KEY"     # free key at virustotal.com
  enabled: true

email:
  enabled: true
  smtp_host: "smtp.gmail.com"
  smtp_port: 587
  sender: "you@gmail.com"
  password: "app-password" # Google → Account → App Passwords
  recipient: "admin@example.com"
```

---

## Running the Project

### Option A — Full stack (recommended)

```bash
# Run with root for live capture:
sudo python -m dashboard.server

# Without root (simulate mode — no real packet capture):
python -m dashboard.server
```

Open your browser at **http://localhost:8000**

### Option B — Individual modules

```bash
# Packet capture agent only (prints packets to stdout):
python agent/packet_capture.py --simulate

# Dashboard only (no capture — useful for reviewing stored data):
python -m uvicorn dashboard.server:app --port 8000
```

---

## Module Overview

| File | Purpose |
|------|---------|
| `agent/packet_capture.py` | Scapy-based packet sniffer; falls back to synthetic traffic |
| `engine/threat_engine.py` | Blocklist + Isolation Forest scoring; SQLite persistence |
| `engine/threat_intel.py` | VirusTotal + URLhaus API clients with TTL cache |
| `alerts/notifier.py` | Desktop (plyer) + email (smtplib) alert delivery |
| `dashboard/server.py` | FastAPI REST + WebSocket server |
| `dashboard/index.html` | Single-page dark-themed dashboard |
| `data/malicious_ips.txt` | Local blocklist (IPs + domains, one per line) |
| `config.yaml` | All configuration in one place |
| `logs.db` | Auto-created SQLite database (packets + alerts) |

---

## Threat Scoring Logic

Each packet receives a score from **0** to **100**:

| Score range | Classification | Action |
|------------|----------------|--------|
| 0 – 69 | Clean / Low | Logged only |
| 70 – 84 | **MEDIUM** threat | Desktop notification |
| 85 – 100 | **HIGH** threat | Desktop + email alert |

Scoring rules (highest wins):

1. **Blocklist IP match** → 95
2. **Blocklist domain (DNS query)** → 90
3. **Suspicious port** (4444, 1337, 31337 …) → 80
4. **Risky service port** (23, 135, 445 …) → 65
5. **Oversized packet** on non-web port → 55
6. **ML anomaly** (Isolation Forest) → up to 60

---

## Updating the Blocklist

Add IPs or domains to `data/malicious_ips.txt` — one per line, comments start with `#`. The engine reloads on restart.

Public blocklist sources:
- [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/)
- [Emerging Threats](https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt)
- [AbuseIPDB](https://www.abuseipdb.com/)

---

## Dashboard Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Dashboard UI |
| `GET` | `/alerts` | Last 50 alerts (JSON) |
| `GET` | `/traffic` | Live traffic stats (JSON) |
| `GET` | `/threats` | Top threat sources (JSON) |
| `WS` | `/ws` | Real-time alert + stats stream |

---

## Screenshots

> *(Add screenshots here after first run)*

- `docs/screenshot-dashboard.png` — Main dashboard view
- `docs/screenshot-alerts.png` — Alert feed with threat scores

---

## Security Notes

- **No data leaves your machine** unless VirusTotal / URLhaus queries are enabled.
- Email credentials are stored in plain-text `config.yaml` — use an app-specific
  password and restrict file permissions: `chmod 600 config.yaml`.
- Run with least privilege — use `setcap cap_net_raw+ep $(which python3)` instead
  of full root where possible.

---

## License

MIT — free to use, modify, and distribute.
