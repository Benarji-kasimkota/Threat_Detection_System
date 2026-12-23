"""
Packet Capture Agent — live sniffing for HomeGuard (contract §1 packet dicts).

* ``extract_packet_features(pkt)`` turns one scapy packet into the contract §1
  dict (IP/TCP/UDP/ICMP/ARP, ports, TCP flags, MACs, DNS query, app hint). The
  same function is used by live capture and by PCAP import
  (``agent/pcap_handler.py``), so both paths produce identical rows.
* ``PacketCaptureAgent(config, engine)`` sniffs ``network.interface`` with
  scapy's AsyncSniffer and feeds a bounded queue drained by a consumer thread
  that calls ``engine.process_packet``. Needs root / CAP_NET_RAW.

There is no synthetic generator here any more: in simulate mode the dashboard
server runs ``simulation.SimulationController`` instead.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

try:  # scapy is optional at import time (needed only for live capture / pcap)
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import ARP, Ether
    try:
        from scapy.layers.inet6 import IPv6
    except Exception:  # pragma: no cover
        IPv6 = None  # type: ignore
    _SCAPY_AVAILABLE = True
except Exception:  # pragma: no cover - exercised only without scapy
    _SCAPY_AVAILABLE = False
    DNS = DNSQR = ICMP = IP = TCP = UDP = ARP = Ether = IPv6 = None  # type: ignore

SCAPY_AVAILABLE = _SCAPY_AVAILABLE

# Well-known port → L7 hint (contract §1 ``app``). The destination port is
# checked first, then the source port (replies).
APP_PORTS: dict[int, str] = {
    20: "ftp", 21: "ftp", 22: "ssh", 23: "telnet", 2323: "telnet", 25: "smtp", 465: "smtp", 587: "smtp",
    53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http", 8080: "http", 8000: "http", 8008: "http",
    110: "pop3", 995: "pop3", 123: "ntp", 135: "rpc", 137: "netbios", 138: "netbios", 139: "smb", 445: "smb",
    143: "imap", 993: "imap", 161: "snmp", 162: "snmp", 389: "ldap", 636: "ldap", 443: "tls", 8443: "tls",
    853: "tls", 1883: "mqtt", 8883: "mqtt", 1900: "ssdp", 3306: "mysql", 5432: "postgres", 6379: "redis",
    27017: "mongodb", 3389: "rdp", 5900: "vnc", 5353: "mdns", 5355: "llmnr", 6667: "irc", 554: "rtsp",
    5060: "sip", 51820: "wireguard", 1194: "openvpn", 500: "ipsec", 4500: "ipsec", 7547: "tr069",
}

ARP_OPS = {1: "who-has", 2: "is-at"}


def app_hint(protocol: str, src_port: int, dst_port: int) -> Optional[str]:
    if protocol not in ("TCP", "UDP"):
        return None
    if dst_port in APP_PORTS:
        return APP_PORTS[dst_port]
    if src_port in APP_PORTS:
        return APP_PORTS[src_port]
    return None


def _tcp_flags(tcp) -> Optional[str]:
    try:
        s = str(tcp.flags)
    except Exception:  # noqa: BLE001
        return None
    # scapy renders flags in "FSRPAUECN" order → "S", "SA", "PA", "FA", "R", "RA" …
    return s or None


def _mac(v) -> Optional[str]:
    if not v:
        return None
    v = str(v).lower()
    return None if v == "00:00:00:00:00:00" else v


def extract_packet_features(pkt) -> Optional[dict]:
    """Return the contract §1 packet dict for a scapy packet, or None if it carries
    neither IP (v4/v6) nor ARP."""
    if not _SCAPY_AVAILABLE:
        raise RuntimeError("scapy is required for packet feature extraction")
    try:
        ts = float(pkt.time)
    except Exception:  # noqa: BLE001
        ts = time.time()
    src_mac = dst_mac = None
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        src_mac, dst_mac = _mac(eth.src), _mac(eth.dst)

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        return {
            "timestamp": ts, "src_ip": str(arp.psrc), "dst_ip": str(arp.pdst), "src_port": 0, "dst_port": 0,
            "protocol": "ARP", "pkt_size": len(pkt), "dns_query": None, "tcp_flags": None,
            "src_mac": _mac(arp.hwsrc) or src_mac, "dst_mac": _mac(arp.hwdst) or dst_mac,
            "arp_op": ARP_OPS.get(int(arp.op)), "app": None,
        }

    if pkt.haslayer(IP):
        l3 = pkt[IP]
    elif IPv6 is not None and pkt.haslayer(IPv6):
        l3 = pkt[IPv6]
    else:
        return None

    feat: dict[str, Any] = {
        "timestamp": ts, "src_ip": str(l3.src), "dst_ip": str(l3.dst), "src_port": 0, "dst_port": 0,
        "protocol": "OTHER", "pkt_size": len(pkt), "dns_query": None, "tcp_flags": None,
        "src_mac": src_mac, "dst_mac": dst_mac, "arp_op": None, "app": None,
    }
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        feat.update(protocol="TCP", src_port=int(tcp.sport), dst_port=int(tcp.dport), tcp_flags=_tcp_flags(tcp))
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        feat.update(protocol="UDP", src_port=int(udp.sport), dst_port=int(udp.dport))
    elif pkt.haslayer(ICMP) or getattr(l3, "nh", None) == 58:
        feat["protocol"] = "ICMP"

    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        try:
            q = pkt[DNSQR].qname
            q = q.decode("utf-8", errors="replace") if isinstance(q, bytes) else str(q)
            feat["dns_query"] = q.rstrip(".") or None
        except Exception:  # noqa: BLE001 - malformed DNS is common in the wild
            pass
    feat["app"] = app_hint(feat["protocol"], feat["src_port"], feat["dst_port"])
    if feat["dns_query"] and not feat["app"]:
        feat["app"] = "dns"
    return feat


# ---------------------------------------------------------------------------
# Capture agent
# ---------------------------------------------------------------------------

class PacketCaptureAgent:
    """Live capture → bounded queue → consumer thread → engine.process_packet.

    ``start()`` returns False (and stores the reason in ``self.error``) when
    scapy is missing or the interface cannot be opened. It never falls back to
    fake traffic. ``on_error`` (optional) is called with the message so the
    server can record a SIEM system event.
    """

    def __init__(self, config: dict, engine=None, packet_queue: Optional[queue.Queue] = None,
                 on_error: Optional[Callable[[str], None]] = None, **_legacy):
        net = (config or {}).get("network", {}) or {}
        self._interface: Optional[str] = net.get("interface") or None
        self._bpf: str = net.get("capture_filter") or ""
        self._engine = engine
        size = int(net.get("packet_buffer_size", 1000) or 1000) * 10
        self._queue: queue.Queue = packet_queue or queue.Queue(maxsize=size)
        self._on_error = on_error
        self._sniffer = None
        self._consumer: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._running = False
        self.packets_captured = 0
        self.packets_dropped = 0
        self.packets_processed = 0
        self.error: Optional[str] = None

    @property
    def _packets_captured(self) -> int:  # legacy name
        return self.packets_captured

    @property
    def interface(self) -> Optional[str]:
        return self._interface

    def _fail(self, msg: str) -> bool:
        self.error = msg
        self._running = False
        logger.error("Live capture unavailable: %s", msg)
        if self._on_error:
            try:
                self._on_error(msg)
            except Exception:  # noqa: BLE001
                logger.debug("capture on_error callback failed", exc_info=True)
        return False

    def start(self) -> bool:
        if self._running:
            return True
        if not _SCAPY_AVAILABLE:
            return self._fail("scapy is not installed (pip install scapy)")
        from scapy.sendrecv import AsyncSniffer  # heavy import, only when capturing

        self._stop.clear()
        if self._engine is not None:
            self._consumer = threading.Thread(target=self._consume, name="HGPktConsumer", daemon=True)
            self._consumer.start()
        try:
            self._sniffer = AsyncSniffer(iface=self._interface, filter=self._bpf or None,
                                         prn=self._handle_packet, store=False)
            self._sniffer.start()
            time.sleep(0.3)  # let the socket open so permission errors surface here
            thread = getattr(self._sniffer, "thread", None)
            if thread is not None and not thread.is_alive():
                exc = getattr(self._sniffer, "exception", None)
                raise exc or RuntimeError("sniffer thread exited immediately")
        except PermissionError:
            self._stop.set()
            return self._fail(f"no raw-socket permission on '{self._interface}': run as root or grant "
                              f"CAP_NET_RAW to the Python interpreter")
        except Exception as exc:  # noqa: BLE001
            self._stop.set()
            return self._fail(f"could not open interface '{self._interface}': {exc}")
        self._running = True
        logger.info("Live capture started on %s%s", self._interface or "default interface",
                    f" (filter: {self._bpf})" if self._bpf else "")
        return True

    def stop(self) -> None:
        self._stop.set()
        sn, self._sniffer = self._sniffer, None
        if sn is not None:
            try:
                if getattr(sn, "running", False):
                    sn.stop(join=True)
            except Exception:  # noqa: BLE001
                logger.debug("sniffer stop failed", exc_info=True)
        if self._consumer is not None:
            self._consumer.join(timeout=5)
        self._running = False
        logger.info("Capture stopped (captured=%d processed=%d dropped=%d)", self.packets_captured,
                    self.packets_processed, self.packets_dropped)

    def is_alive(self) -> bool:
        return bool(self._running and self._sniffer is not None and getattr(self._sniffer, "running", False))

    def status(self) -> dict:
        return {"running": self.is_alive(), "interface": self._interface, "filter": self._bpf,
                "captured": self.packets_captured, "processed": self.packets_processed,
                "dropped": self.packets_dropped, "queue": self._queue.qsize(), "error": self.error}

    # -- internals ----------------------------------------------------------
    def _handle_packet(self, pkt) -> None:
        try:
            feat = extract_packet_features(pkt)
        except Exception:  # noqa: BLE001
            return
        if not feat:
            return
        self.packets_captured += 1
        try:
            self._queue.put_nowait(feat)
        except queue.Full:  # drop the oldest so the newest traffic is analysed
            self.packets_dropped += 1
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(feat)
            except (queue.Empty, queue.Full):
                pass

    def _consume(self) -> None:
        while not self._stop.is_set() or not self._queue.empty():
            try:
                pkt = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._engine.process_packet(pkt)
                self.packets_processed += 1
            except Exception as exc:  # noqa: BLE001
                logger.error("process_packet failed: %s", exc)


def run_capture_daemon(config: dict, engine, on_error: Optional[Callable[[str], None]] = None) -> PacketCaptureAgent:
    """Legacy helper: create and start a live capture agent feeding ``engine``."""
    agent = PacketCaptureAgent(config, engine, on_error=on_error)
    agent.start()
    return agent


if __name__ == "__main__":  # pragma: no cover - manual check, needs root
    import argparse

    logging.basicConfig(level=logging.INFO)
    ap = argparse.ArgumentParser(description="Print contract §1 packet dicts from a live interface")
    ap.add_argument("--iface", default=None)
    ap.add_argument("--count", type=int, default=20)
    args = ap.parse_args()
    from scapy.sendrecv import sniff

    sniff(iface=args.iface, count=args.count, store=False, prn=lambda p: print(extract_packet_features(p)))
