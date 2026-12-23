"""
Storage — the single SQLite layer for the engine.

* One connection (check_same_thread=False) guarded by a lock, WAL journal.
* Packets are queued and written by a background writer thread in batches
  (executemany) — the packet hot path never touches the disk.
* Alerts, events and incidents are inserted synchronously (callers need ids).
* Schema migration: tables are created if missing; columns missing from an
  older logs.db are added with ALTER TABLE ... ADD COLUMN.
* Retention: purge(max_age_days) deletes packets/events/alerts by wall-clock
  *insertion* time (created_at — never packet time, so an imported PCAP of old
  traffic is kept for the full retention period) and resolved incidents, in
  chunks of 5,000 rows so the writer and the API are never blocked for long.
  Rows are inserted in id order, so the cut-off is found by a binary search on
  the primary key instead of a full scan.
* Caps: enforce_caps({"packets": N, ...}) keeps at most N rows per table by
  dropping the oldest ids (storage.max_packets, default 2,000,000).
"""

from __future__ import annotations

import json
import logging
import queue
import sqlite3
import threading
import time
from typing import Any, Iterable, Optional

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# table -> ordered list of (column, type-with-default)
SCHEMA: dict[str, list[tuple[str, str]]] = {
    "packets": [
        ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
        ("timestamp", "REAL NOT NULL"),
        ("src_ip", "TEXT"), ("dst_ip", "TEXT"),
        ("src_port", "INTEGER"), ("dst_port", "INTEGER"),
        ("protocol", "TEXT"), ("dns_query", "TEXT"), ("pkt_size", "INTEGER"),
        ("threat_score", "REAL"), ("threat_type", "TEXT"),
        ("direction", "TEXT"), ("action", "TEXT"), ("alert_id", "INTEGER"),
        ("tcp_flags", "TEXT"), ("src_mac", "TEXT"), ("app", "TEXT"),
        ("sim", "INTEGER DEFAULT 0"),
        ("created_at", "REAL"),
    ],
    "alerts": [
        ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
        ("timestamp", "REAL NOT NULL"),
        ("threat_type", "TEXT NOT NULL"),
        ("src_ip", "TEXT"), ("dst_ip", "TEXT"),
        ("severity", "TEXT NOT NULL"),
        ("score", "REAL"),
        ("details", "TEXT"),
        ("geo_country", "TEXT"), ("geo_city", "TEXT"),
        ("notified", "INTEGER DEFAULT 0"),
        ("created_at", "REAL"),
        ("src_port", "INTEGER"), ("dst_port", "INTEGER"),
        ("protocol", "TEXT"), ("direction", "TEXT"),
        ("title", "TEXT"), ("description", "TEXT"), ("recommendation", "TEXT"),
        ("mitre", "TEXT"), ("signals", "TEXT"), ("incident_id", "INTEGER"),
    ],
    "events": [
        ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
        ("ts", "REAL NOT NULL"),
        ("source", "TEXT"), ("category", "TEXT"),
        ("severity", "TEXT"), ("sev_rank", "INTEGER DEFAULT 0"),
        ("action", "TEXT"),
        ("src_ip", "TEXT"), ("dst_ip", "TEXT"),
        ("src_port", "INTEGER"), ("dst_port", "INTEGER"),
        ("protocol", "TEXT"), ("message", "TEXT"),
        ("tags", "TEXT"), ("data", "TEXT"),
        ("created_at", "REAL"),
    ],
    "incidents": [
        ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
        ("created_at", "REAL"), ("updated_at", "REAL"),
        ("status", "TEXT"), ("severity", "TEXT"),
        ("primary_ip", "TEXT"), ("title", "TEXT"),
        ("data", "TEXT"),
    ],
    "assets": [
        ("ip", "TEXT PRIMARY KEY"),
        ("updated_at", "REAL"),
        ("data", "TEXT"),
    ],
    "state": [
        ("key", "TEXT PRIMARY KEY"),
        ("value", "TEXT"),
    ],
}

INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(src_ip)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_dst ON alerts(dst_ip)",
    "CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)",
    "CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip)",
    "CREATE INDEX IF NOT EXISTS idx_events_dst ON events(dst_ip)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)",
]

PACKET_COLS = [c for c, _ in SCHEMA["packets"] if c != "id"]
_PACKET_SQL = f"INSERT INTO packets ({', '.join(PACKET_COLS)}) VALUES ({', '.join('?' * len(PACKET_COLS))})"


class Storage:
    def __init__(self, db_path: str, batch_size: int = 500, flush_interval: float = 0.25):
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        try:
            self._conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.DatabaseError:
            logger.debug("WAL not available for %s", db_path)
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._migrate()
        self._q: "queue.Queue[Optional[tuple]]" = queue.Queue(maxsize=200_000)
        self._batch_size = batch_size
        self._flush_interval = flush_interval
        self._stop = threading.Event()
        self.dropped = 0
        self.written = 0
        self._writer = threading.Thread(target=self._writer_loop, daemon=True, name="HGStorageWriter")
        self._writer.start()

    # -------------------------------------------------------------- schema
    def _migrate(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            for table, cols in SCHEMA.items():
                cur.execute(f"CREATE TABLE IF NOT EXISTS {table} ("
                            + ", ".join(f"{c} {t}" for c, t in cols) + ")")
                existing = {r[1] for r in cur.execute(f"PRAGMA table_info({table})")}
                for c, t in cols:
                    if c not in existing:
                        # ALTER ADD COLUMN can't add PRIMARY KEY / NOT NULL without default
                        t_clean = t.replace("PRIMARY KEY", "").replace("AUTOINCREMENT", "").replace("NOT NULL", "")
                        cur.execute(f"ALTER TABLE {table} ADD COLUMN {c} {t_clean.strip()}")
                        logger.info("Migrated %s: added column %s", table, c)
            for sql in INDEXES:
                cur.execute(sql)
            self._conn.commit()

    # -------------------------------------------------------------- packets
    def enqueue_packet(self, pkt: dict) -> None:
        row = (
            float(pkt.get("timestamp") or time.time()),
            pkt.get("src_ip"), pkt.get("dst_ip"),
            pkt.get("src_port"), pkt.get("dst_port"),
            pkt.get("protocol"), pkt.get("dns_query"), pkt.get("pkt_size"),
            pkt.get("threat_score"), pkt.get("threat_type"),
            pkt.get("direction"), pkt.get("action"), pkt.get("alert_id"),
            pkt.get("tcp_flags"), pkt.get("src_mac"), pkt.get("app"),
            1 if pkt.get("sim") else 0,
            time.time(),
        )
        try:
            self._q.put_nowait(row)
        except queue.Full:
            self.dropped += 1

    def _writer_loop(self) -> None:
        while True:
            try:
                item = self._q.get(timeout=self._flush_interval)
            except queue.Empty:
                if self._stop.is_set():
                    return
                continue
            batch: list[tuple] = []
            n_items = 1
            done = item is None
            if item is not None:
                batch.append(item)
            while not done and len(batch) < self._batch_size:
                try:
                    nxt = self._q.get_nowait()
                except queue.Empty:
                    break
                n_items += 1
                if nxt is None:
                    done = True
                    break
                batch.append(nxt)
            if batch:
                self._write_batch(batch)
            for _ in range(n_items):
                self._q.task_done()
            if done:
                return

    def _write_batch(self, batch: list[tuple]) -> None:
        with self._lock:
            try:
                self._conn.executemany(_PACKET_SQL, batch)
                self._conn.commit()
                self.written += len(batch)
            except sqlite3.Error as exc:
                logger.error("Packet batch write failed (%d rows): %s", len(batch), exc)

    def flush(self, timeout: float = 5.0) -> bool:
        """Block until every queued packet has been written."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._q.unfinished_tasks == 0:
                return True
            time.sleep(0.005)
        return False

    @property
    def queue_depth(self) -> int:
        return self._q.qsize()

    # -------------------------------------------------------------- generic
    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return cur

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [dict(r) for r in rows]

    def scalar(self, sql: str, params: Iterable[Any] = (), default: Any = 0) -> Any:
        with self._lock:
            row = self._conn.execute(sql, tuple(params)).fetchone()
        return default if row is None or row[0] is None else row[0]

    def insert(self, table: str, row: dict) -> int:
        cols = list(row.keys())
        sql = f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})"
        with self._lock:
            cur = self._conn.execute(sql, tuple(row[c] for c in cols))
            self._conn.commit()
            return int(cur.lastrowid)

    # -------------------------------------------------------------- state kv
    def get_state(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row[0])
        except (TypeError, ValueError):
            return default

    def set_state(self, key: str, value: Any) -> None:
        self.execute("INSERT OR REPLACE INTO state (key, value) VALUES (?, ?)", (key, json.dumps(value)))

    def save_assets(self, assets: dict[str, dict]) -> None:
        if not assets:
            return
        now = time.time()
        rows = [(ip, now, json.dumps(a)) for ip, a in assets.items()]
        with self._lock:
            self._conn.executemany("INSERT OR REPLACE INTO assets (ip, updated_at, data) VALUES (?,?,?)", rows)
            self._conn.commit()

    def delete_assets(self, ips: Iterable[str]) -> int:
        ips = [ip for ip in ips if ip]
        if not ips:
            return 0
        n = 0
        with self._lock:
            for i in range(0, len(ips), 500):
                chunk = ips[i:i + 500]
                cur = self._conn.execute(f"DELETE FROM assets WHERE ip IN ({','.join('?' * len(chunk))})", chunk)
                n += max(0, cur.rowcount)
            self._conn.commit()
        return n

    def load_assets(self) -> list[dict]:
        out = []
        for r in self.query("SELECT data FROM assets"):
            try:
                out.append(json.loads(r["data"]))
            except (TypeError, ValueError):
                continue
        return out

    # -------------------------------------------------------------- maintenance
    _TIME_COL = {"packets": "COALESCE(created_at, timestamp)", "events": "COALESCE(created_at, ts)",
                 "alerts": "COALESCE(created_at, timestamp)"}
    CHUNK = 5000

    def _boundary_id(self, table: str, cutoff: float) -> int:
        """Largest id whose insertion time is < cutoff (ids grow with insertion time).
        Binary search on the primary key: O(log n) indexed lookups, no table scan."""
        texpr = self._TIME_COL[table]
        with self._lock:
            row = self._conn.execute(f"SELECT MIN(id), MAX(id) FROM {table}").fetchone()
        if not row or row[0] is None:
            return 0
        lo, hi = int(row[0]), int(row[1])
        best = lo - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            with self._lock:
                r = self._conn.execute(f"SELECT id, {texpr} FROM {table} WHERE id >= ? ORDER BY id LIMIT 1",
                                       (mid,)).fetchone()
            if r is None:
                hi = mid - 1
                continue
            rid, t = int(r[0]), float(r[1] or 0)
            if t < cutoff:
                best = rid
                lo = rid + 1
            else:
                hi = mid - 1
        return best

    def _delete_upto(self, table: str, max_id: int) -> int:
        """Delete rows with id <= max_id, CHUNK rows per transaction (lock released between)."""
        total = 0
        while True:
            with self._lock:
                cur = self._conn.execute(
                    f"DELETE FROM {table} WHERE id IN (SELECT id FROM {table} WHERE id <= ? ORDER BY id LIMIT ?)",
                    (max_id, self.CHUNK))
                self._conn.commit()
                n = max(0, cur.rowcount)
            total += n
            if n < self.CHUNK:
                return total
            time.sleep(0.001)   # let the packet writer / API in

    def purge(self, max_age_days: float) -> dict:
        if not max_age_days or max_age_days <= 0:
            return {}
        self.flush(2.0)
        cutoff = time.time() - float(max_age_days) * 86400
        res = {}
        for table in ("packets", "events", "alerts"):
            bid = self._boundary_id(table, cutoff)
            res[table] = self._delete_upto(table, bid) if bid > 0 else 0
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM incidents WHERE updated_at < ? AND status IN ('resolved','contained')", (cutoff,))
            res["incidents"] = cur.rowcount
            cur = self._conn.execute("DELETE FROM assets WHERE updated_at < ?", (cutoff,))
            res["assets"] = cur.rowcount
            self._conn.commit()
        return res

    def enforce_caps(self, caps: dict) -> dict:
        """Keep at most caps[table] rows (0/None = unlimited) by deleting the oldest ids."""
        res = {}
        for table, cap in caps.items():
            if not cap or cap <= 0 or table not in self._TIME_COL:
                continue
            with self._lock:
                row = self._conn.execute(f"SELECT MIN(id), MAX(id) FROM {table}").fetchone()
            if not row or row[0] is None:
                continue
            lo, hi = int(row[0]), int(row[1])
            if hi - lo + 1 <= cap:          # upper bound of the row count (ids only have gaps at the front)
                continue
            res[table] = self._delete_upto(table, hi - int(cap))
        return res

    def wipe(self) -> None:
        self.flush(timeout=5)
        with self._lock:
            for table in SCHEMA:
                self._conn.execute(f"DELETE FROM {table}")
            try:
                self._conn.execute("DELETE FROM sqlite_sequence")
            except sqlite3.Error:
                pass
            self._conn.commit()

    def close(self) -> None:
        self._stop.set()
        try:
            self._q.put_nowait(None)
        except queue.Full:
            pass
        self._writer.join(timeout=5)
        with self._lock:
            try:
                self._conn.commit()
                self._conn.close()
            except sqlite3.Error:
                pass
