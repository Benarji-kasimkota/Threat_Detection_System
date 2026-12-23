"""
PCAP Handler — export stored packet rows to .pcap, and import .pcap/.pcapng
captures through the ThreatEngine.

Import uses the same extractor as live capture
(``agent.packet_capture.extract_packet_features``), so imported packets carry
every contract §1 field. Export rebuilds synthetic frames from the stored
metadata (addresses, ports, TCP flags, MACs, DNS query, size); payloads are
zero-filled because HomeGuard never stores payloads.
"""

from __future__ import annotations

import io
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Iterable, Optional

from agent.packet_capture import extract_packet_features

logger = logging.getLogger(__name__)

if TYPE_CHECKING:  # pragma: no cover
    from engine.threat_engine import ThreatEngine

PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_ZERO_MAC = "00:00:00:00:00:00"


def sniff_format(head: bytes) -> Optional[str]:
    """'pcap', 'pcapng' or None from the first 4 bytes."""
    if head[:4] in PCAP_MAGICS:
        return "pcap"
    if head[:4] == PCAPNG_MAGIC:
        return "pcapng"
    return None


def _build_frame(row: dict):
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import ARP, Ether

    proto = str(row.get("protocol") or "OTHER").upper()
    src = row.get("src_ip") or "0.0.0.0"
    dst = row.get("dst_ip") or "0.0.0.0"
    sport = int(row.get("src_port") or 0)
    dport = int(row.get("dst_port") or 0)
    size = int(row.get("pkt_size") or 60)
    src_mac = row.get("src_mac") or _ZERO_MAC
    dst_mac = row.get("dst_mac") or "ff:ff:ff:ff:ff:ff"

    if proto == "ARP":
        op = 1 if row.get("arp_op") == "who-has" else 2  # stored rows carry no op: replies hold the binding
        frame = Ether(src=src_mac, dst=dst_mac) / ARP(op=op, psrc=src, pdst=dst, hwsrc=src_mac)
        return frame
    if ":" in src or ":" in dst:
        from scapy.layers.inet6 import IPv6
        l3 = IPv6(src=src, dst=dst)
    else:
        l3 = IP(src=src, dst=dst)
    if proto == "TCP":
        flags = row.get("tcp_flags") or "S"
        try:
            l4 = TCP(sport=sport or 1024, dport=dport, flags=str(flags))
        except Exception:  # noqa: BLE001 - odd flag strings in old rows
            l4 = TCP(sport=sport or 1024, dport=dport)
    elif proto == "UDP":
        l4 = UDP(sport=sport or 1024, dport=dport)
        if row.get("dns_query") and 53 in (dport, sport):
            l4 = l4 / DNS(rd=1, qd=DNSQR(qname=str(row["dns_query"])))
    elif proto == "ICMP":
        l4 = ICMP()
    else:
        l4 = None
    frame = Ether(src=src_mac, dst=dst_mac) / (l3 / l4 if l4 is not None else l3)
    pad = size - len(frame)
    if pad > 0:
        frame = frame / (b"\x00" * min(pad, 65000))
    return frame


def build_pcap_bytes(rows: Iterable[dict]) -> tuple[bytes, int]:
    """Return (pcap bytes, packet count) for stored packet rows (any order)."""
    try:
        from scapy.utils import PcapWriter
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("scapy is required for PCAP export") from exc
    rows = sorted(rows, key=lambda r: float(r.get("timestamp") or 0))
    buf = io.BytesIO()
    n = 0
    writer = PcapWriter(buf, linktype=1, sync=True)
    try:
        for row in rows:
            try:
                frame = _build_frame(row)
                frame.time = float(row.get("timestamp") or time.time())
                writer.write(frame)
                n += 1
            except Exception:  # noqa: BLE001
                continue
        data = buf.getvalue()
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001
            pass
    if n == 0:  # still a valid (empty) capture with a global header
        data = data or b""
    return data, n


def export_pcap_bytes(engine: "ThreatEngine", from_ts: float, to_ts: float, limit: int = 5000) -> tuple[bytes, int]:
    rows = engine.get_packets_in_range(from_ts, to_ts, limit=limit)
    if not rows:
        raise ValueError("No packets found in the requested time range")
    return build_pcap_bytes(rows)


def export_pcap(engine: "ThreatEngine", from_ts: float, to_ts: float, out_dir: str, limit: int = 5000) -> str:
    """Write the export to ``out_dir`` (``pcap.export_dir``; used by ``GET /api/pcap/export?save=1``)
    and return the file path."""
    data, n = export_pcap_bytes(engine, from_ts, to_ts, limit)
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    out_path = os.path.join(out_dir, f"homeguard_{int(from_ts)}_{int(to_ts)}.pcap")
    with open(out_path, "wb") as fh:
        fh.write(data)
    logger.info("PCAP exported: %s (%d packets)", out_path, n)
    return out_path


def iter_capture(path: str):
    """Yield scapy packets from a .pcap or .pcapng file (format auto-detected)."""
    from scapy.utils import PcapNgReader, PcapReader

    with open(path, "rb") as fh:
        fmt = sniff_format(fh.read(4))
    if fmt is None:
        raise ValueError("not a pcap or pcapng file (unrecognised magic number)")
    reader_cls = PcapNgReader if fmt == "pcapng" else PcapReader
    with reader_cls(path) as reader:
        for pkt in reader:
            yield pkt


def import_pcap_file(path: str, engine: "ThreatEngine", max_packets: int = 200_000) -> dict:
    """Run every IP/ARP packet of a capture file through the engine."""
    t0 = time.time()
    alerts_before = int(engine.get_live_stats().get("alerts_total", 0))
    total = skipped = flagged = 0
    truncated = False
    first_ts = last_ts = None
    for raw in iter_capture(path):
        if total >= max_packets:
            truncated = True
            break
        try:
            feat = extract_packet_features(raw)
        except Exception:  # noqa: BLE001
            feat = None
        if not feat:
            skipped += 1
            continue
        # Imported traffic is historical and may come from another network: tag it so the engine skips
        # inventory learning / ARP rebinding for it (contract §1 packet field ``source``).
        feat["source"] = "pcap"
        res = engine.process_packet(feat)
        total += 1
        first_ts = feat["timestamp"] if first_ts is None else first_ts
        last_ts = feat["timestamp"]
        if float(res.get("threat_score") or 0) >= float(getattr(engine, "_alert_threshold", 70)):
            flagged += 1
    if hasattr(engine, "flush"):
        engine.flush(5.0)
    alerts = max(0, int(engine.get_live_stats().get("alerts_total", 0)) - alerts_before)
    logger.info("PCAP import: %d packets (%d skipped), %d alerts", total, skipped, alerts)
    return {"packets_processed": total, "alerts_triggered": alerts, "threat_packets": flagged,
            "skipped": skipped, "truncated": truncated, "first_ts": first_ts, "last_ts": last_ts,
            "duration_s": round(time.time() - t0, 3)}


def import_pcap(file_bytes: bytes, engine: "ThreatEngine", max_packets: int = 200_000) -> dict:
    """Legacy API: import a capture given as bytes."""
    fmt = sniff_format(file_bytes[:4])
    if fmt is None:
        raise ValueError("not a pcap or pcapng file (unrecognised magic number)")
    fd, tmp = tempfile.mkstemp(suffix="." + fmt)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(file_bytes)
        res = import_pcap_file(tmp, engine, max_packets)
        res["format"] = fmt
        return res
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
