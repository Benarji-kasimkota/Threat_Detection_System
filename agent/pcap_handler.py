"""
PCAP Handler — export captured packets from SQLite to .pcap files,
and import existing .pcap files through the ThreatEngine for analysis.
"""

import logging
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from engine.threat_engine import ThreatEngine


def export_pcap(engine: "ThreatEngine", from_ts: float, to_ts: float, out_dir: str) -> str:
    """
    Reconstruct a .pcap from packets stored in SQLite between from_ts and to_ts.
    Returns the path to the written file.
    """
    try:
        import scapy.all as scapy
        from scapy.layers.inet import IP, TCP, UDP, ICMP
    except ImportError:
        raise RuntimeError("scapy is required for PCAP export")

    rows = engine.get_packets_in_range(from_ts, to_ts, limit=5000)
    if not rows:
        raise ValueError("No packets found in the requested time range")

    packets = []
    for row in rows:
        try:
            proto = row.get("protocol", "TCP")
            src = row.get("src_ip") or "0.0.0.0"
            dst = row.get("dst_ip") or "0.0.0.0"
            port = int(row.get("dst_port") or 0)
            size = int(row.get("pkt_size") or 60)
            ts = float(row.get("timestamp") or time.time())

            # Build a synthetic packet from stored metadata
            payload = b"\x00" * max(0, size - 40)
            if proto == "TCP":
                pkt = IP(src=src, dst=dst) / TCP(dport=port) / payload
            elif proto == "UDP":
                pkt = IP(src=src, dst=dst) / UDP(dport=port) / payload
            elif proto == "ICMP":
                pkt = IP(src=src, dst=dst) / ICMP() / payload
            else:
                pkt = IP(src=src, dst=dst) / payload

            pkt.time = ts
            packets.append(pkt)
        except Exception:
            continue

    Path(out_dir).mkdir(parents=True, exist_ok=True)
    filename = f"homeguard_{int(from_ts)}_{int(to_ts)}.pcap"
    out_path = os.path.join(out_dir, filename)
    scapy.wrpcap(out_path, packets)
    logger.info("PCAP exported: %s (%d packets)", out_path, len(packets))
    return out_path


def import_pcap(file_bytes: bytes, engine: "ThreatEngine") -> dict:
    """
    Parse an uploaded .pcap file and run every packet through the ThreatEngine.
    Returns a summary of what was found.
    """
    try:
        import scapy.all as scapy
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.dns import DNS, DNSQR
    except ImportError:
        raise RuntimeError("scapy is required for PCAP import")

    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        tmp.write(file_bytes)
        tmp_path = tmp.name

    try:
        pkts = scapy.rdpcap(tmp_path)
    finally:
        os.unlink(tmp_path)

    total = 0
    alerts = 0
    for raw_pkt in pkts:
        if not raw_pkt.haslayer(IP):
            continue
        ip = raw_pkt[IP]
        features: dict = {
            "timestamp": float(raw_pkt.time),
            "src_ip": ip.src,
            "dst_ip": ip.dst,
            "pkt_size": len(raw_pkt),
            "protocol": "OTHER",
            "dst_port": 0,
            "dns_query": None,
        }
        if raw_pkt.haslayer(TCP):
            features["protocol"] = "TCP"
            features["dst_port"] = raw_pkt[TCP].dport
        elif raw_pkt.haslayer(UDP):
            features["protocol"] = "UDP"
            features["dst_port"] = raw_pkt[UDP].dport
        elif raw_pkt.haslayer(ICMP):
            features["protocol"] = "ICMP"
        if raw_pkt.haslayer(DNS) and raw_pkt.haslayer(DNSQR):
            try:
                features["dns_query"] = raw_pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
            except Exception:
                pass

        result = engine.process_packet(features)
        total += 1
        if result.get("threat_score", 0) >= engine._alert_threshold:
            alerts += 1

    logger.info("PCAP import complete: %d packets, %d alerts", total, alerts)
    return {"packets_processed": total, "alerts_triggered": alerts}
