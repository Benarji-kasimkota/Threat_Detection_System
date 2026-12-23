"""
Threat knowledge base: for every threat type a human title, MITRE ATT&CK
mapping, a description template and a recommendation written for a home user.

Templates may use: {src} {dst} {src_label} {dst_label} {dst_port} {detail}
(labels are "your NAS (192.168.1.20)" for known LAN devices, otherwise the IP).
"""

from __future__ import annotations

from typing import Optional

TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]
_TACTIC_RANK = {t: i for i, t in enumerate(TACTIC_ORDER)}


def tactic_rank(tactic: str) -> int:
    return _TACTIC_RANK.get(tactic, len(TACTIC_ORDER))


def order_tactics(tactics) -> list[str]:
    return sorted(set(t for t in tactics if t), key=tactic_rank)


def _m(tactic: str, technique: str, tid: str) -> dict:
    return {"tactic": tactic, "technique": technique, "id": tid}


THREATS: dict[str, dict] = {
    "BLOCKLIST_IP_MATCH": {
        "title": "Contact with a known-malicious IP",
        "mitre": _m("Command and Control", "Application Layer Protocol", "T1071"),
        "mitre_inbound": _m("Reconnaissance", "Active Scanning", "T1595"),
        "description": "Traffic between {src_label} and {dst_label} involves a known-malicious address: {detail}.",
        "recommendation": "Block the address, then check the device involved for unwanted software (run an antivirus scan, review recently installed apps or browser extensions). If it keeps happening, reset the device.",
    },
    "BLOCKLIST_DOMAIN_MATCH": {
        "title": "Lookup of a known-malicious domain",
        "mitre": _m("Command and Control", "Application Layer Protocol: DNS", "T1071.004"),
        "description": "{src_label} looked up {detail}, a domain listed as malware, phishing or command-and-control infrastructure.",
        "recommendation": "Find out what on the device made the request (a link that was clicked, a new app, a browser extension). Scan the device and change passwords you may have typed on a suspicious site.",
    },
    "THREAT_INTEL_MATCH": {
        "title": "Threat-intel reputation hit",
        "mitre": _m("Command and Control", "Application Layer Protocol", "T1071"),
        "description": "An online reputation service flagged {dst_label} as malicious ({detail}). {src_label} was talking to it.",
        "recommendation": "Block the address and scan the device that contacted it.",
    },
    "SUSPICIOUS_PORT": {
        "title": "Traffic on a hacker-tool port",
        "mitre": _m("Command and Control", "Non-Standard Port", "T1571"),
        "description": "{src_label} connected to {dst_label} on port {dst_port}, a port commonly used by remote-access trojans, Metasploit or IRC botnets.",
        "recommendation": "Unless you run software that uses this port on purpose, block the remote address and scan the device for malware.",
    },
    "RISKY_SERVICE_PORT": {
        "title": "Internet access to a risky service",
        "mitre": _m("Initial Access", "External Remote Services", "T1133"),
        "description": "{src_label} on the internet reached {dst_label} on port {dst_port} ({detail}). Services like Telnet, SMB, RDP or VNC should never be reachable from the internet.",
        "recommendation": "Remove the port-forwarding / DMZ / UPnP rule on your router that exposes this device, disable the service if you don't use it, and update the device's firmware.",
    },
    "PORT_SCAN": {
        "title": "Port scan",
        "mitre": _m("Discovery", "Network Service Discovery", "T1046"),
        "mitre_inbound": _m("Reconnaissance", "Active Scanning", "T1595"),
        "description": "{src_label} probed {dst_label} on many ports ({detail}) — someone is mapping which services are open.",
        "recommendation": "If the scanner is on the internet, make sure no device is exposed through port forwarding or DMZ. If it is a device in your home, find out what it is — a scanning device inside your network is often compromised.",
    },
    "BRUTE_FORCE": {
        "title": "Password brute force",
        "mitre": _m("Credential Access", "Brute Force", "T1110"),
        "description": "{src_label} made repeated login attempts against {dst_label} port {dst_port} ({detail}).",
        "recommendation": "Block the source, make sure the targeted device uses a strong unique password (or SSH keys), and stop exposing the login service to the internet.",
    },
    "BRUTE_FORCE_SUCCESS": {
        "title": "Login succeeded after brute force",
        "mitre": _m("Initial Access", "Valid Accounts", "T1078"),
        "description": "After repeated failures, {src_label} successfully logged in to {dst_label} ({detail}). Treat this device as compromised.",
        "recommendation": "Disconnect the device from the network now, block the attacker, change the account password from a clean device, and check the device for new users, keys or scheduled tasks. Consider a factory reset.",
    },
    "DDOS_INDICATOR": {
        "title": "Traffic flood (DoS)",
        "mitre": _m("Impact", "Network Denial of Service", "T1498"),
        "description": "{dst_label} is being flooded ({detail}).",
        "recommendation": "Close the exposed port on your router if the target is reachable from the internet. If your connection is unusable, restart the router to get a new public IP and contact your ISP.",
    },
    "C2_BEACONING": {
        "title": "Command-and-control beaconing",
        "mitre": _m("Command and Control", "Application Layer Protocol", "T1071"),
        "description": "{src_label} is contacting {dst_label} at machine-like regular intervals ({detail}) — the typical heartbeat of malware checking in with its operator.",
        "recommendation": "Block the remote address and isolate the device. Scan it with an up-to-date antivirus; if it is an IoT device, factory-reset it and update the firmware.",
    },
    "DNS_TUNNELING": {
        "title": "DNS tunneling",
        "mitre": _m("Exfiltration", "Exfiltration Over Alternative Protocol", "T1048"),
        "description": "{src_label} is sending encoded-looking DNS queries ({detail}) — data may be smuggled out inside DNS.",
        "recommendation": "Isolate the device and scan it. Consider using a filtering DNS resolver on your router and blocking DNS to anything but it.",
    },
    "DATA_EXFILTRATION": {
        "title": "Possible data exfiltration",
        "mitre": _m("Exfiltration", "Exfiltration Over C2 Channel", "T1041"),
        "description": "{src_label} uploaded an unusually large amount of data to {dst_label} ({detail}).",
        "recommendation": "If you didn't start a large upload (backup, video upload), disconnect the device, block the destination and check what was sent. Change passwords for accounts used on that device.",
    },
    "ARP_SPOOFING": {
        "title": "ARP spoofing (man-in-the-middle)",
        "mitre": _m("Credential Access", "Adversary-in-the-Middle: ARP Cache Poisoning", "T1557.002"),
        "description": "{detail}. Another device is impersonating it so it can intercept traffic.",
        "recommendation": "Find and unplug the device with the impostor MAC address, change your Wi-Fi password, and avoid logging in to sites until it is gone. Enable client isolation / ARP protection on the router if available.",
    },
    "ROGUE_DEVICE": {
        "title": "Rogue device",
        "mitre": _m("Initial Access", "Hardware Additions", "T1200"),
        "description": "{src_label} looks like an impostor: {detail}.",
        "recommendation": "Locate the device (router client list, MAC address) and remove it. Change the Wi-Fi password and enable a guest network for visitors.",
    },
    "NEW_DEVICE": {
        "title": "Unknown device joined",
        "mitre": _m("Initial Access", "Hardware Additions", "T1200"),
        "description": "A device the network has never seen, {src_label}, appeared without a DHCP lease from your router ({detail}).",
        "recommendation": "If you recognise it (a new gadget, a guest), mark it as known in the IP table. Otherwise block it and change your Wi-Fi password.",
    },
    "UNEXPECTED_SUBNET": {
        "title": "Address from a foreign subnet",
        "mitre": _m("Defense Evasion", "Network Boundary Bridging", "T1599"),
        "description": "Traffic from {src_label}, a private address outside your home network, was seen on your LAN ({detail}). This can mean a rogue router, a misconfigured device or someone bridging networks.",
        "recommendation": "Look for a second router, a travel router or a device with a manual IP. Remove it or put it on its own network.",
    },
    "IOT_BOTNET": {
        "title": "IoT botnet behaviour (Mirai-style)",
        "mitre": _m("Lateral Movement", "Exploitation of Remote Services", "T1210"),
        "description": "{src_label} is scanning other hosts for Telnet ({detail}) — the signature of Mirai-style IoT malware spreading.",
        "recommendation": "Unplug the device, factory-reset it, change its default password and update its firmware. Close Telnet/UPnP port forwards on the router.",
    },
    "BLOCKED_IP_TRAFFIC": {
        "title": "Traffic involving a blocked IP",
        "mitre": _m("Command and Control", "Application Layer Protocol", "T1071"),
        "description": "{detail} — an address you contained is still trying to communicate.",
        "recommendation": "HomeGuard is flagging this traffic; to drop it for real, add the address to your router's firewall block list.",
    },
    "ROUTER_BRUTE_FORCE": {
        "title": "Router admin brute force",
        "mitre": _m("Credential Access", "Brute Force", "T1110"),
        "mitre_success": _m("Initial Access", "Valid Accounts", "T1078"),
        "description": "{src_label} tried to log in to the router's admin page repeatedly ({detail}).",
        "recommendation": "Change the router admin password to a long unique one, disable remote (WAN) administration, and update the router firmware.",
    },
    "UPNP_PORT_OPENED": {
        "title": "UPnP opened a port to the internet",
        "mitre": _m("Defense Evasion", "Impair Defenses: Disable or Modify System Firewall", "T1562.004"),
        "description": "{src_label} asked the router (via UPnP) to forward {detail} from the internet to itself.",
        "recommendation": "If you don't know why this device needs an open port, delete the mapping and disable UPnP on the router.",
    },
    "ML_ANOMALY": {
        "title": "Anomalous traffic pattern",
        "mitre": _m("Discovery", "Anomaly (behavioural model)", "ML"),
        "description": "The machine-learning baseline flagged traffic from {src_label} to {dst_label} as unusual ({detail}).",
        "recommendation": "Review the device's recent activity; on its own this is a weak signal.",
    },
    "DATA_EXFILTRATION_INDICATOR": {
        "title": "Large packet on a non-standard port",
        "mitre": _m("Exfiltration", "Exfiltration Over Alternative Protocol", "T1048"),
        "description": "{src_label} sent large packets to {dst_label} port {dst_port}.",
        "recommendation": "Check what application on the device uses this port.",
    },
}

_GENERIC = {
    "title": None,
    "mitre": _m("Execution", "Custom detection rule", "CUSTOM"),
    "description": "Custom rule '{detail}' matched traffic from {src_label} to {dst_label} port {dst_port}.",
    "recommendation": "Review the traffic and the rule in rules.yaml.",
}


def info(threat_type: str) -> dict:
    return THREATS.get(threat_type, _GENERIC)


def mitre_for(threat_type: str, direction: str = "", success: bool = False, override: Optional[dict] = None) -> dict:
    if override and override.get("tactic"):
        return {"tactic": override.get("tactic"), "technique": override.get("technique", ""),
                "id": override.get("id", "")}
    t = info(threat_type)
    if success and "mitre_success" in t:
        return dict(t["mitre_success"])
    if direction == "inbound" and "mitre_inbound" in t:
        return dict(t["mitre_inbound"])
    return dict(t["mitre"])


class _SafeDict(dict):
    def __missing__(self, key):
        return ""


def describe(threat_type: str, ctx: dict, extra: Optional[dict] = None) -> dict:
    """Build title/description/recommendation/mitre for an alert.

    ctx keys: src, dst, src_label, dst_label, dst_port, detail, direction, success.
    extra: optional overrides from a custom rule (title, description, recommendation, mitre).
    """
    extra = extra or {}
    t = info(threat_type)
    title = extra.get("title") or t.get("title") or threat_type.replace("_", " ").title()
    tmpl = extra.get("description") or t["description"]
    rec = extra.get("recommendation") or t["recommendation"]
    fmt = _SafeDict({k: ("" if v is None else v) for k, v in ctx.items()})
    try:
        desc = tmpl.format_map(fmt)
    except (ValueError, IndexError):
        desc = tmpl
    return {
        "title": title,
        "description": " ".join(desc.split()),
        "recommendation": rec,
        "mitre": mitre_for(threat_type, ctx.get("direction", ""), bool(ctx.get("success")), extra.get("mitre")),
    }


def coverage_catalog(extra_types: Optional[dict] = None) -> list[dict]:
    """Return [{tactic, techniques:[{id, name, threat_types}]}] in kill-chain order."""
    by_tactic: dict[str, dict[str, dict]] = {}

    def add(m: dict, ttype: str) -> None:
        tech = by_tactic.setdefault(m["tactic"], {}).setdefault(
            m["id"], {"id": m["id"], "name": m["technique"], "threat_types": []})
        if ttype not in tech["threat_types"]:
            tech["threat_types"].append(ttype)

    for ttype, t in THREATS.items():
        if ttype == "DATA_EXFILTRATION_INDICATOR":
            continue
        for key in ("mitre", "mitre_inbound", "mitre_success"):
            if key in t:
                add(t[key], ttype)
    for ttype, m in (extra_types or {}).items():
        if m and m.get("tactic"):
            add({"tactic": m["tactic"], "technique": m.get("technique", ""), "id": m.get("id", "")}, ttype)
    return [{"tactic": tac, "techniques": list(by_tactic[tac].values())}
            for tac in order_tactics(by_tactic.keys())]
