"""
Packet Capture Agent — sniffs all network packets on the configured interface,
extracts features, and forwards them to the ThreatEngine in real time.

Runs as a background daemon thread; can also be executed stand-alone.
"""

import sys
import time
import logging
import threading
import queue
from pathlib import Path
from typing import Optional, Callable

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Scapy import (requires root / CAP_NET_RAW on Linux)
# ---------------------------------------------------------------------------
try:
    import scapy.all as scapy
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.dns import DNS, DNSQR
    _SCAPY_AVAILABLE = True
except ImportError:
    _SCAPY_AVAILABLE = False
    logger.warning("scapy not installed — packet capture unavailable. "
                   "Install with: pip install scapy")


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

def extract_packet_features(pkt) -> Optional[dict]:
    """Extract relevant fields from a scapy packet. Returns None for non-IP packets."""
    if not pkt.haslayer(IP):
        return None

    ip = pkt[IP]
    features: dict = {
        "timestamp": float(pkt.time),
        "src_ip": ip.src,
        "dst_ip": ip.dst,
        "pkt_size": len(pkt),
        "protocol": "OTHER",
        "dst_port": 0,
        "dns_query": None,
    }

    if pkt.haslayer(TCP):
        features["protocol"] = "TCP"
        features["dst_port"] = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        features["protocol"] = "UDP"
        features["dst_port"] = pkt[UDP].dport
    elif pkt.haslayer(ICMP):
        features["protocol"] = "ICMP"

    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        try:
            features["dns_query"] = pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
        except Exception:
            pass

    return features


# ---------------------------------------------------------------------------
# Simulated capture (used when scapy unavailable or for testing)
# ---------------------------------------------------------------------------

import random
import ipaddress

_TEST_IPS = [
    "192.168.1.1", "192.168.1.100", "10.0.0.1",
    "8.8.8.8", "1.1.1.1",
    "185.220.101.1",   # blocklisted
    "45.142.212.100",  # blocklisted
]
_TEST_DOMAINS = [
    "google.com", "github.com", "cloudflare.com",
    "malware-test.example.com",  # blocklisted domain
]
_TEST_PORTS = [80, 443, 53, 22, 8080, 4444, 6667, 135]


def _generate_simulated_packet() -> dict:
    src = random.choice(_TEST_IPS[:5])
    dst = random.choice(_TEST_IPS)
    port = random.choice(_TEST_PORTS)
    proto = random.choice(["TCP", "UDP", "ICMP"])
    dns = random.choice(_TEST_DOMAINS) if port == 53 else None
    size = random.randint(60, 9000)
    return {
        "timestamp": time.time(),
        "src_ip": src,
        "dst_ip": dst,
        "dst_port": port,
        "protocol": proto,
        "dns_query": dns,
        "pkt_size": size,
    }


# ---------------------------------------------------------------------------
# Capture Agent
# ---------------------------------------------------------------------------

class PacketCaptureAgent:
    """
    Sniffs packets on the configured interface and pushes feature dicts
    into a queue consumed by the ThreatEngine.

    Falls back to a simulated packet stream when scapy is unavailable
    or when running in --simulate mode.
    """

    def __init__(
        self,
        config: dict,
        packet_queue: queue.Queue,
        simulate: bool = False,
    ):
        net_cfg = config.get("network", {})
        self._interface: str = net_cfg.get("interface", "eth0")
        self._bpf_filter: str = net_cfg.get("capture_filter", "")
        self._buffer_size: int = net_cfg.get("packet_buffer_size", 1000)
        self._queue = packet_queue
        self._simulate = simulate or not _SCAPY_AVAILABLE
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._packets_captured = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._run_loop,
            name="PacketCaptureAgent",
            daemon=True,
        )
        self._thread.start()
        mode = "SIMULATE" if self._simulate else f"LIVE ({self._interface})"
        logger.info("PacketCaptureAgent started [mode=%s]", mode)

    def stop(self) -> None:
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("PacketCaptureAgent stopped. Packets captured: %d", self._packets_captured)

    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ------------------------------------------------------------------
    # Internal loops
    # ------------------------------------------------------------------

    def _run_loop(self) -> None:
        if self._simulate:
            self._simulate_loop()
        else:
            self._scapy_loop()

    def _scapy_loop(self) -> None:
        logger.info("Starting live capture on interface '%s'", self._interface)
        try:
            scapy.sniff(
                iface=self._interface,
                filter=self._bpf_filter or None,
                prn=self._handle_packet,
                store=False,
                stop_filter=lambda _: not self._running,
            )
        except PermissionError:
            logger.warning(
                "No raw packet access — run as root or grant CAP_NET_RAW for live capture. "
                "Falling back to simulate mode."
            )
            self._simulate = True
            self._simulate_loop()
        except Exception as exc:
            logger.error("Capture error: %s — falling back to simulate mode.", exc)
            self._simulate = True
            self._simulate_loop()

    def _handle_packet(self, pkt) -> None:
        features = extract_packet_features(pkt)
        if features:
            self._enqueue(features)

    def _simulate_loop(self) -> None:
        logger.info("Running in SIMULATE mode — generating synthetic traffic")
        while self._running:
            pkt = _generate_simulated_packet()
            self._enqueue(pkt)
            time.sleep(0.1)  # ~10 packets/sec simulated

    def _enqueue(self, features: dict) -> None:
        self._packets_captured += 1
        try:
            self._queue.put_nowait(features)
        except queue.Full:
            logger.debug("Packet queue full — dropping oldest packet")
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(features)
            except queue.Empty:
                pass


# ---------------------------------------------------------------------------
# Stand-alone entry point
# ---------------------------------------------------------------------------

def run_capture_daemon(config: dict, engine) -> PacketCaptureAgent:
    """
    Creates a PacketCaptureAgent and a consumer thread that forwards
    packets to the given ThreatEngine instance.

    Returns the agent (caller can call .stop() to halt).
    """
    pkt_queue: queue.Queue = queue.Queue(maxsize=config.get("network", {}).get("packet_buffer_size", 1000))

    simulate = "--simulate" in sys.argv or config.get("network", {}).get("simulate", False)

    agent = PacketCaptureAgent(config, pkt_queue, simulate=simulate)

    def _consumer():
        while True:
            try:
                pkt = pkt_queue.get(timeout=1)
                engine.process_packet(pkt)
            except queue.Empty:
                continue
            except Exception as exc:
                logger.error("Consumer error: %s", exc)

    consumer_thread = threading.Thread(target=_consumer, name="PktConsumer", daemon=True)
    consumer_thread.start()

    agent.start()
    return agent


if __name__ == "__main__":
    import yaml, sys
    logging.basicConfig(level=logging.DEBUG)

    cfg_path = Path(__file__).parent.parent / "config.yaml"
    with open(cfg_path) as fh:
        config = yaml.safe_load(fh)

    # Lightweight stand-alone test: just print extracted packets
    pkt_q: queue.Queue = queue.Queue(maxsize=200)
    agent = PacketCaptureAgent(config, pkt_q, simulate=True)
    agent.start()

    print("Capturing packets (Ctrl+C to stop)…")
    try:
        while True:
            try:
                pkt = pkt_q.get(timeout=1)
                print(pkt)
            except queue.Empty:
                pass
    except KeyboardInterrupt:
        agent.stop()
        print("Done.")
