# HomeGuard SOC v3: home-network threat detection

HomeGuard watches the traffic on a home network the way a company's security operations centre (SOC) watches theirs. It records every flow and every device, keeps a searchable SIEM-style event log, scores each IP address, groups related alerts into incidents mapped to MITRE ATT&CK, and tells you in plain words what happened and what to do.

It ships with a built-in attack simulator, so you can watch a port scan, a botnet infection or a full multi-stage intrusion arrive in real time without touching a real network.

The full before/after audit of this repository, the team structure that built v3 and all test results are in [docs/REPO_REPORT.md](docs/REPO_REPORT.md).

## Quick start (simulated home network, nothing leaves your machine)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python run.py                                        # demo mode at http://127.0.0.1:8000
python run.py --scenario apt_kill_chain --speed 5    # demo plus a live attack after 5 s
python run.py --list-scenarios
```

Open http://127.0.0.1:8000. The console has nine views:

| View | What it shows |
|---|---|
| Overview | Risk gauge, live traffic chart, animated network map, newest alerts and incidents |
| Traffic | Packets per second, bytes, protocol mix, top talkers, live packet feed |
| IP table | Every IP seen: zone, device type, vendor, risk 0–100, status, flags; block or trust it from the side drawer |
| Alerts | Every alert with severity, MITRE technique, evidence and a recommended action |
| Incidents | Related alerts told as one story, with the attack's stages in kill-chain order |
| Logs (SIEM) | Searchable event log, for example `severity:high ip:192.168.1.20 -source:router` |
| Router | Router events from syslog, admin logins, DHCP leases |
| Simulation | Pick an attack, set its speed, run it and watch detection happen |
| Settings | Notifications, blocklists, data export, HTML incident report |

All demo traffic uses documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and a simulated 192.168.1.0/24 home network. The simulator never sends a packet.

### Attack scenarios

`port_scan`, `ssh_brute_force`, `c2_beacon`, `dns_tunnel`, `arp_spoof`, `ddos_flood`, `data_exfil`, `rogue_device`, `iot_botnet`, `apt_kill_chain` (recon → initial access → credential theft → lateral movement → command and control → exfiltration) and `router_takeover`.

## Monitoring a real network (live mode)

Live mode captures packets with scapy and needs root or the packet-capture capability.

```bash
sudo python run.py --live --iface wlan0
```

- Live mode uses `logs.db` and demo mode uses `logs-sim.db`, so demo data never leaks into live monitoring. `--db PATH` picks another file.
- For the first 5 minutes HomeGuard learns which devices belong on your network. After that, new devices, rogue DHCP clients, ARP spoofing and unexpected subnets raise alerts. After adding devices, start a new learning period with `POST /api/inventory/relearn`.
- Set `inventory.home_networks` in `config.yaml` to your LAN (for example `192.168.0.0/24` or `10.0.0.0/24`); IPv6 prefixes are accepted.
- A Wi-Fi extender that answers for several devices can be marked with `POST /api/ips/<ip>/flag {"flag": "bridge"}` so it is not mistaken for ARP spoofing.
- To read router logs, point your router's remote syslog at this machine, set `syslog.allowed_senders` to your router's IP and start with `--syslog`.

### Opening the console to other devices on your LAN

The server binds to 127.0.0.1 by default and refuses a LAN address while login is off. To expose it:

```bash
python -m dashboard.auth          # prints a password hash
# in config.yaml: auth.enabled: true, auth.password_hash: "<hash>"
python run.py --host 0.0.0.0
```

Failed logins are rate limited per client, sessions are signed, HttpOnly and SameSite=Strict, and cross-site writes and DNS-rebinding requests are refused.

## Offline demo (one HTML file, no server)

```bash
python tools/build_demo.py --out homeguard-demo.html
```

It plays a recorded replay of a rogue device and a full kill-chain attack in the real console, with no network requests.

## Tests

```bash
pip install pytest httpx
pytest -q          # about 390 tests, about 70 s
```

The suite covers every detector, all 11 scenarios, baseline quietness (no false alarms on normal traffic), throughput, the SIEM query language, database migration from v2, every REST endpoint, the WebSocket feed, authentication, the syslog parser, PCAP import and export, and the front-end (syntax, static security checks, and a jsdom replay harness when Node and jsdom are installed). GitHub Actions runs it on every push (`.github/workflows/tests.yml`).

## Project layout

```
run.py                 launcher (demo / live, scenarios, safety checks)
config.yaml            all settings; secrets are placeholders
engine/                detection core: features, rules, DPI, behaviour, ML, blocklists,
                       inventory (IP table), SIEM store, incidents, MITRE mapping
simulation/            synthetic home network, benign baseline, 11 attack scenarios
agent/                 live capture (scapy), PCAP import/export, syslog receiver
alerts/notifier.py     desktop, email and webhook notifications with rate limits
dashboard/             FastAPI server (REST + WebSocket), auth, HTML report, console UI
tools/                 replay recorder, offline demo builder, front-end harness
tests/                 pytest suite
docs/                  REPO_REPORT.md, CONTRACT.md (team interfaces), team hand-offs
```

## Responsible use

Only monitor networks you own or have permission to monitor.
