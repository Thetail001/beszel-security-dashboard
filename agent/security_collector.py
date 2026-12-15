#!/usr/bin/env python3
"""
security-collector: fail2ban/nginx/auth.log security event collector.

Reads system logs, parses security events, writes to SQLite.
Designed to run as a systemd service alongside the beszel-security panel.

Phase 1: fail2ban events only (Ban/Unban).
Phase 2: nginx attack requests (4xx/5xx + suspicious UA).
Phase 3: auth.log sshd failed logins.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import signal
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

# ------------------------------------------------------------------ config
# Runtime paths default to the script's own directory (agent-side) — never the
# centre's workspace. Each is env-overridable.
_SCRIPT_DIR = Path(__file__).resolve().parent

# Local direct-write SQLite (legacy local mode; push mode never touches this).
DB_PATH = Path(os.environ.get("SEC_DB_PATH", str(_SCRIPT_DIR / "security-events.db")))
# Push buffer: where failed pushes are buffered across restarts.
BUFFER_FILE = Path(os.environ.get(
    "SEC_BUFFER_FILE", str(_SCRIPT_DIR / "security-push-buffer.jsonl")))
FAIL2BAN_LOG = Path(os.environ.get("SEC_F2B_LOG", "/var/log/fail2ban.log"))
NGINX_LOG = Path(os.environ.get("SEC_NGINX_LOG", "/var/log/nginx/access.log"))
AUTH_LOG = Path(os.environ.get("SEC_AUTH_LOG", "/var/log/auth.log"))
# GeoIP DB (legacy local mode; centre does GeoIP in push mode).
GEOIP_DB = Path(os.environ.get("SEC_GEOIP_DB", str(_SCRIPT_DIR / "dbip-city-lite.mmdb")))
# Machine identity: prefer env, then hostname. The beszel hub registers agents
# by hostname, so the hostname is usually the right machine id.
MACHINE_ID = os.environ.get("SEC_MACHINE_ID") or socket.gethostname()

# Traditional syslog timestamps carry no year, so the year is inferred as the
# current one — but only a *large* future gap means a year-crossing log line.
# Small future skew is just clock error; the centre already tolerates up to 15
# minutes of it (clock-skew guard in _validate_event). Rolling those lines back
# a whole year would make the centre drop them as "older than 90 days".
_SYSLOG_FUTURE_TOLERANCE = 15 * 60  # seconds; aligned with the centre's guard

# ------------------------------------------------------------------ ip filter
# Skip private/loopback/reserved ranges — they are never real attackers.
# Standard library ipaddress.is_global handles: 127/8, 10/8, 172.16/12,
# 192.168/16, 169.254/16, ::1, fc00::/7, etc.
# NOTE: 100.64.0.0/10 (CGNAT/Tailscale) is *not* marked private by the stdlib,
# and an operator's own VPN exit node may be publicly routable — so trusted
# sources must be excluded via an explicit list.

# Trusted source IPs/CIDRs that belong to the operator (VPN exits, home, office).
# Events from these are never attacks. Loaded from an external JSON file
# ({"trusted_sources": ["203.0.113.5", "203.0.113.0/24", ...]}); keep that file
# out of version control — it leaks where you connect from.
_TRUSTED_FILE = Path(os.environ.get(
    "SEC_TRUSTED_SOURCES_FILE",
    str(Path(__file__).resolve().parent.parent.parent / "security-trusted-sources.json")))


def _load_trusted_sources() -> tuple[str, ...]:
    try:
        data = json.loads(_TRUSTED_FILE.read_text())
        entries = data.get("trusted_sources", []) if isinstance(data, dict) else []
        return tuple(e for e in entries if isinstance(e, str))
    except (OSError, json.JSONDecodeError):
        return ()


_TRUSTED_NETWORKS = []
for _entry in _load_trusted_sources():
    try:
        _TRUSTED_NETWORKS.append(ipaddress.ip_network(_entry, strict=False))
    except ValueError:
        pass


def is_trusted_source(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in _TRUSTED_NETWORKS)


def is_public_ip(ip_str: str) -> bool:
    """True only for globally routable IPs that are NOT trusted operator sources."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if not addr.is_global:
        return False
    if addr in ipaddress.ip_network("100.64.0.0/10"):  # CGNAT (Tailscale etc.)
        return False
    return not is_trusted_source(ip_str)

# ------------------------------------------------------------------ schema
SCHEMA = """
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,               -- ISO8601 UTC
    machine_id TEXT NOT NULL,
    event_type TEXT NOT NULL,       -- ban | unban | attack | scan
    src_ip TEXT NOT NULL,
    jail TEXT,                      -- fail2ban jail name
    uri TEXT,                       -- nginx request URI
    ua TEXT,                        -- user agent
    username TEXT,                  -- sshd attempted username (auth.log)
    country TEXT,                   -- GeoIP country code
    asn TEXT,                       -- GeoIP ASN
    lat REAL,                       -- GeoIP latitude
    lon REAL,                       -- GeoIP longitude
    raw_excerpt TEXT,               -- first 500 chars of raw log
    count INTEGER DEFAULT 1,        -- sampled count
    burst INTEGER DEFAULT 0,        -- burst attack flag
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(ts);
CREATE INDEX IF NOT EXISTS idx_events_ip ON security_events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_type_ts ON security_events(event_type, ts);

CREATE TABLE IF NOT EXISTS security_bans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    jail TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    banned_at TEXT NOT NULL,
    unbanned_at TEXT,               -- NULL = still banned
    ban_count INTEGER DEFAULT 1,
    last_event_id INTEGER,
    UNIQUE(ip, jail, machine_id, banned_at)
);

CREATE INDEX IF NOT EXISTS idx_bans_active ON security_bans(unbanned_at IS NULL);
CREATE INDEX IF NOT EXISTS idx_bans_ip ON security_bans(ip);

CREATE TABLE IF NOT EXISTS geo_cache (
    ip TEXT PRIMARY KEY,
    country TEXT,
    asn TEXT,
    org TEXT,
    lat REAL,
    lon REAL,
    threat_tags TEXT,               -- JSON array
    first_seen TEXT,
    last_seen TEXT,
    query_count INTEGER DEFAULT 1
);
"""

# ------------------------------------------------------------------ db
def init_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


# ------------------------------------------------------------------ push mode
class Pusher:
    """Push events to the centre's /security/ingest instead of writing SQLite.

    Continuous events (auth_fail/scan/attack) merge into fixed 60s windows keyed
    by (type, ip, window_start); discrete events (ban/unban) queue as-is. A
    background thread flushes every flush_interval seconds; on send failure the
    batch is appended to a local jsonl disk buffer which the same thread retries.
    No GeoIP and no local DB here — the centre enriches and stores.

    Ownership rules — every event has exactly one owner at any moment, and every
    hand-off happens inside a lock:
    * `_windows` / `_discrete` (guarded by `_lock`): pending in memory.
    * `_inflight` (guarded by `_lock`): popped by the flush thread, network send
      in progress. Registered BEFORE the send starts, so a shutdown can wait
      for it or take it over — the batch never lives only on a thread's stack.
    * Buffer file (guarded by `_buffer_lock`, held only for file I/O, never over
      the network): persisted, replayed later. Replay atomically renames the
      file aside first, so a concurrent append never lands in a file a replay
      is about to delete.

    Shutdown (`flush_all`): stop memory intake, drain queues, wait (bounded) for
    the in-flight send, take it over to disk on timeout. A duplicated take-over
    is safe — window/discrete ids are stable across retries and the centre
    upserts idempotently.
    """

    CHUNK = 500  # centre's _MAX_BATCH — never exceed it in one POST
    MAX_BUFFER_BYTES = 100 * 1024 * 1024  # 断网缓存上限，防中心长期宕机时磁盘被撑满

    def __init__(self, center_url: str, token: str, machine_id: str,
                 buffer_path: Path, flush_interval: int = 30,
                 shutdown_wait: float = 20.0):
        self.center_url = center_url
        self.token = token
        self.machine_id = machine_id
        self.buffer_path = buffer_path
        self.flush_interval = flush_interval
        # Bounded wait for an in-flight send during shutdown. Covers the urlopen
        # timeout (15s) under normal slowness; on timeout the batch is taken
        # over to disk instead of dying with the daemon thread.
        self.shutdown_wait = shutdown_wait
        self._windows: dict = {}    # (type, ip, window_start) -> event dict
        self._discrete: list = []   # ban/unban
        self._inflight: "Optional[list]" = None  # batch popped by flush thread, send in progress
        # Lock-free stop flag, read by the signal handler. GIL makes a single
        # attribute read/write atomic — the handler MUST NOT take any lock the
        # main thread may be holding: a signal delivered while the main thread
        # sits inside `with self._lock` would re-enter the non-reentrant lock
        # on the same thread and deadlock (R5-01). `_stopping` below is the
        # authoritative flag for queue behaviour, set under the lock.
        self.stop_requested = False
        # Per-process identity baked into post-stop event ids so two runs in
        # the same minute cannot collide (R5-02).
        self._run_token = uuid.uuid4().hex[:8]
        self._stopping = False
        self._stop_seq = 0          # unique id suffix for window singles buffered after stopping
        self._lock = threading.Lock()
        self._buffer_lock = threading.Lock()

    @property
    def stopping(self) -> bool:
        with self._lock:
            return self._stopping

    @staticmethod
    def _discrete_id(machine_id: str, ev: dict) -> str:
        h = hashlib.sha1(
            f"{ev.get('ts')}|{ev['src_ip']}|{ev.get('raw_excerpt','')}".encode()
        ).hexdigest()[:8]
        return f"{machine_id}:{ev['event_type']}:{ev['src_ip']}:{int(time.time())}:{h}"

    def add(self, ev: dict):
        """Route one parsed event: discrete → queue, continuous → window merge.

        After stopping begins, events skip the in-memory queues and go straight
        to the disk buffer: flush_all has already drained the queues and the
        process is about to exit, so nobody would flush them otherwise.
        Buffered window singles get a unique `:x<seq>` id suffix — the plain
        window id would merge them into one centre row via MAX(old,new) and
        lose counts.
        """
        etype = ev["event_type"]
        ev = dict(ev)
        if etype in ("ban", "unban"):
            ev["event_id"] = self._discrete_id(self.machine_id, ev)
            ev["count"] = 1
            with self._lock:
                if not self._stopping:
                    self._discrete.append(ev)
                    return
            self._buffer([ev])  # stopping：直接落盘（discrete id 本就唯一）
            return
        wstart = int(time.time() // 60 * 60)
        key = (etype, ev["src_ip"], wstart)
        with self._lock:
            if not self._stopping:
                if key in self._windows:
                    self._windows[key]["count"] += 1
                else:
                    ev["event_id"] = f"{self.machine_id}:{etype}:{ev['src_ip']}:{wstart}"
                    ev["count"] = 1
                    self._windows[key] = ev
                return
            # stopping：直接落盘，唯一 id 后缀防中心 MAX 合并丢计数。
            # 带 _run_token：同分钟内两次运行各自停止后写同一 IP/类型时，
            # 纯序号会撞（两次运行都从 x1 开始），中心 MAX 合并丢计数（R5-02）。
            self._stop_seq += 1
            ev["event_id"] = (f"{self.machine_id}:{etype}:{ev['src_ip']}"
                              f":{wstart}:x{self._run_token}{self._stop_seq}")
            ev["count"] = 1
        self._buffer([ev])

    def flush(self):
        """Send *sealed* windows + the discrete queue.

        Windows are keyed to a fixed 60s boundary (`wstart = now // 60 * 60`) but
        flush runs every `flush_interval` (default 30s). Draining every window on
        every flush would emit the same minute twice: the first drain carries
        count=N, the second (same event_id) carries count=M, and the centre's
        `MAX(old, new)` drops M. To emit each minute's full count exactly once we
        only send windows whose minute is already over (sealed), and keep the
        current minute accumulating in place.

        The popped batch is registered as `_inflight` inside the same lock, so a
        concurrent shutdown sees it (waits, or takes it over to disk) instead of
        finding empty queues and exiting while the batch lives only on this
        thread's stack.
        """
        now_minute = int(time.time() // 60)
        with self._lock:
            if self._inflight is not None:
                # Previous send still in progress — leave everything queued for
                # the next round. (run_flush is single-threaded; defensive only.)
                return
            sealed_keys = [k for k in self._windows if k[2] // 60 < now_minute]
            sealed = [self._windows.pop(k) for k in sealed_keys]
            batch = sealed + self._discrete
            self._discrete = []
            if batch:
                self._inflight = batch
        if batch:
            try:
                self._send(batch)
            finally:
                with self._lock:
                    self._inflight = None

    def flush_all(self):
        """Shutdown drain: stop intake, send every pending window (including the
        unsealed current minute), then settle the in-flight batch.

        Order matters:
        1. `_stopping` flips first — add() now writes straight to disk instead
           of re-filling the queues being drained.
        2. The drain send runs outside the lock; its failure path is `_buffer`,
           so nothing is lost on centre downtime.
        3. The flush thread may hold an in-flight batch (popped, send in
           progress). Wait a bounded time for its own success/failure-to-disk
           path to settle it; on timeout take it over to disk here. A duplicated
           take-over is safe: ids are stable and the centre upserts idempotently.

        ID rules — wrong ids here lose counts to the centre's MAX(old,new)
        upsert:
        * Sealed windows (minute over) have never been sent (flush() pops them
          on send), so they keep their original minute-boundary id untouched.
        * The unsealed current-minute window is re-keyed to
          `...:<wstart>:s<shutdown epoch>`: the plain minute id would collide
          with the fresh window a same-minute restart creates, and a bare
          `:s<epoch>` would collapse *different* minutes into one id. Keeping
          wstart in the id makes both impossible.
        * Discrete ban/unban ids are already unique (ts+hash); leave them.

        The id is rewritten before buffering, so a failed send replays the same
        id (retries stay idempotent; never regenerate per retry).
        """
        now_epoch = int(time.time())
        now_minute_start = now_epoch // 60 * 60
        # Lock-free flag first so a signal arriving mid-drain is ignored even
        # when the drain was triggered without a signal (direct flush_all call).
        self.stop_requested = True
        with self._lock:
            self._stopping = True
            win_items = list(self._windows.items())
            self._windows.clear()
            discrete, self._discrete = self._discrete, []
        batch = []
        for (etype, ip, wstart), ev in win_items:
            if wstart >= now_minute_start:
                ev = dict(ev)
                ev["event_id"] = f"{self.machine_id}:{etype}:{ip}:{wstart}:s{now_epoch}"
            batch.append(ev)
        batch.extend(discrete)
        if batch:
            self._send(batch)
        # Settle the flush thread's in-flight batch: bounded wait, then take over.
        deadline = time.monotonic() + self.shutdown_wait
        while True:
            with self._lock:
                pending = self._inflight
            if pending is None:
                return
            if time.monotonic() >= deadline:
                print(f"[push] shutdown: taking over {len(pending)} in-flight events",
                      file=sys.stderr)
                self._buffer(pending)
                return
            time.sleep(0.1)

    def _send(self, batch: list):
        try:
            for i in range(0, len(batch), self.CHUNK):
                self._post(batch[i:i + self.CHUNK])
        except Exception as e:
            print(f"[push] send failed, buffering {len(batch)} events: {e}", file=sys.stderr)
            self._buffer(batch)

    def _post(self, batch: list):
        data = json.dumps({"machine_id": self.machine_id, "events": batch}).encode()
        req = urllib.request.Request(
            self.center_url, data=data,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.token}"},
            method="POST")
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read()
        # Transport success != all events accepted. Rejections must be visible,
        # not silently absorbed.
        try:
            result = json.loads(body)
        except (ValueError, TypeError):
            return
        rejected = result.get("rejected")
        if rejected:
            print(f"[push] centre rejected {rejected}/{len(batch)} events", file=sys.stderr)

    def _buffer(self, batch: list):
        """Append events to the disk buffer. Serialized with replay's
        rename/unlink via `_buffer_lock` (file I/O only, never over the
        network), so an append can never land inside a file a replay is about
        to delete."""
        try:
            with self._buffer_lock:
                # Hard cap on the disk buffer: if the centre is down for a very
                # long time, unbounded append would fill the disk. Drop new
                # events (keep the buffered ones) once the cap is hit.
                size = self.buffer_path.stat().st_size if self.buffer_path.exists() else 0
                if size >= self.MAX_BUFFER_BYTES:
                    print(f"[push] buffer full ({size} bytes), dropping {len(batch)} events",
                          file=sys.stderr)
                    return
                with open(self.buffer_path, "a") as f:
                    for e in batch:
                        f.write(json.dumps(e) + "\n")
        except OSError as e:
            print(f"[push] buffer write failed: {e}", file=sys.stderr)

    def _replay_path(self) -> Path:
        return self.buffer_path.with_name(self.buffer_path.name + ".replay")

    def retry_buffer(self):
        """Re-send buffered events; delete the replay file only after it fully
        sends.

        Ownership: the buffer file is atomically renamed aside (`.replay`)
        before anything is read or sent. Concurrent appends (e.g. a shutdown
        flush failing to disk) write to a fresh buffer file, which this replay
        never deletes. A failed replay leaves the `.replay` file in place — the
        next call (this process or after a restart) picks it up before renaming
        anew, so a crash mid-replay cannot orphan events.
        """
        replay_path = self._replay_path()
        with self._buffer_lock:
            if not replay_path.exists():
                if not self.buffer_path.exists():
                    return
                try:
                    os.replace(self.buffer_path, replay_path)
                except OSError:
                    return
        try:
            lines = [l for l in replay_path.read_text().splitlines() if l.strip()]
        except OSError:
            return
        batch = []
        for l in lines:
            try:
                batch.append(json.loads(l))
            except json.JSONDecodeError:
                pass
        if not batch:
            with self._buffer_lock:
                replay_path.unlink(missing_ok=True)
            return
        try:
            for i in range(0, len(batch), self.CHUNK):
                self._post(batch[i:i + self.CHUNK])
        except Exception as e:
            # Leave the replay file for the next retry — it remains the source
            # of truth for these events.
            print(f"[push] buffer retry failed ({len(batch)} pending): {e}", file=sys.stderr)
            return
        with self._buffer_lock:
            replay_path.unlink(missing_ok=True)
        print(f"[push] flushed {len(batch)} buffered events", file=sys.stderr)


# ------------------------------------------------------------------ parsers
# 毫秒必须捕获入库：同秒内的 Unban(…,100) 早于 Ban(…,900)，丢弃毫秒会让
# 中心端 julianday(unban) >= julianday(ban) 成立，把新封禁误判为
# "事后重放旧 ban" 而立刻关闭（审阅 P1-2）。
F2B_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(?P<ms>\d+) "
    r"fail2ban\.actions\s+\[\d+\]: NOTICE\s+\[(?P<jail>[\w\-]+)\] "
    r"(?P<action>Ban|Unban) (?P<ip>[0-9a-fA-F.:]+)"
)

# nginx access.log combined format
NGINX_RE = re.compile(
    r"^(?P<ip>[0-9a-fA-F.:]+) - - \[(?P<ts>[^\]]+)\] "
    r'"(?P<method>\w+) (?P<uri>[^ ]+) [^"]*" '
    r"(?P<status>\d{3}) (?P<bytes>\d+|-) "
    r'"(?P<referer>[^"]*)" "(?P<ua>[^"]*)"'
)

# paths that are always noise (skip even on 4xx)
NGINX_SKIP_PATHS = {
    "/favicon.ico", "/robots.txt", "/static/", "/assets/", "/sitemap.xml",
    "/login", "/api/status", "/api/health", "/api/plugins/",
}

# suspicious path fragments → classify as "scan"
NGINX_SCAN_PATHS = {
    "/admin", "/cgi-bin", "/.env", "/wp-admin", "/wp-login", "/phpmyadmin",
    "/solr", "/sdk", "/HNAP1", "/evox", "/odinhttpcall", "/query?q=",
    "/v2/_catalog", "/.git", "/.svn", "/config", "/backup", "/db",
    "/mysql", "/sql", "/webshell", "/cmd", "/shell", "/zoo", "/eval",
}

# suspicious UA fragments → classify as "attack"
NGINX_ATTACK_UAS = {
    "sqlmap", "nmap", "masscan", "nikto", "acunetix", "nessus",
    "openvas", "w3af", "burp", "metasploit", "havij", "zmeu",
    "morfeus", "dirbuster", "gobuster", "wfuzz", "hydra",
}


def parse_f2b_line(line: str) -> Optional[dict]:
    m = F2B_RE.match(line.strip())
    if not m:
        return None
    if not is_public_ip(m.group("ip")):
        return None
    # 毫秒补零到 6 位喂 %f（strptime 的微秒位）；isoformat 对整秒自动省略
    # 小数部分，老日志（,000）的时间格式与历史数据完全一致。
    frac = m.group("ms").ljust(6, "0")[:6]
    ts = datetime.strptime(f"{m.group('ts')}.{frac}", "%Y-%m-%d %H:%M:%S.%f")
    # fail2ban.log timestamps are naive local time; astimezone() first assumes
    # the system-local timezone, then converts to UTC (unlike replace(), which
    # would merely label local wall-clock time as UTC and skew events 8h on
    # non-UTC hosts).
    ts = ts.astimezone(timezone.utc).isoformat()
    return {
        "ts": ts,
        "event_type": m.group("action").lower(),
        "jail": m.group("jail"),
        "src_ip": m.group("ip"),
        "raw_excerpt": line.strip()[:500],
    }


def parse_nginx_line(line: str) -> Optional[dict]:
    m = NGINX_RE.match(line.strip())
    if not m:
        return None
    if not is_public_ip(m.group("ip")):
        return None

    status = int(m.group("status"))
    uri = m.group("uri")
    ua = m.group("ua").lower()

    # skip noise paths (always noise, even on 4xx)
    for skip in NGINX_SKIP_PATHS:
        if uri.startswith(skip):
            return None

    # Classify dangerous requests BEFORE the status filter, so a scanner probing
    # a sensitive path (/.env, /admin...) or using a scanner UA (sqlmap...) is
    # caught even when the server answers 200/3xx. Blind scanners that only ever
    # get redirects were previously invisible here.
    event_type = "scan"
    dangerous = False
    for frag in NGINX_ATTACK_UAS:
        if frag in ua:
            event_type = "attack"
            dangerous = True
            break
    else:
        for frag in NGINX_SCAN_PATHS:
            if frag in uri.lower():
                event_type = "scan"
                dangerous = True
                break

    # TLS garbage / empty URI → protocol anomaly
    if not uri or uri == "-" or "\\x" in uri:
        event_type = "attack"
        dangerous = True

    # Ordinary 2xx/3xx traffic is noise; record it only when the request itself
    # was dangerous. Everything else still requires 4xx/5xx.
    if status < 400 and not dangerous:
        return None

    ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
    return {
        "ts": ts.astimezone(timezone.utc).isoformat(),
        "event_type": event_type,
        "src_ip": m.group("ip"),
        "uri": uri[:500],
        "ua": m.group("ua")[:300],
        "raw_excerpt": line.strip()[:500],
    }


# ------------------------------------------------------------------ auth.log sshd
AUTH_RE = re.compile(
    r"^(?:(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z))"
    r"|(?P<syslog_ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"\S+\s+sshd\[\d+\]:\s+"
    r"(?P<msg>.*)$"
)

# Each pattern: (regex, event_type). Named groups: `user` (optional) and `ip`.
AUTH_PATTERNS = [
    # Failed password for root from 1.2.3.4 port 22 ssh2
    # Failed password for invalid user admin from 1.2.3.4 port 22
    (re.compile(r"Failed password for (?:(?:invalid user )?(?P<user>\S+)) from (?P<ip>\S+) port \d+"), "auth_fail"),
    # Invalid user git from 1.2.3.4 port 22
    (re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+) port \d+"), "auth_fail"),
    # Connection closed by 1.2.3.4 port 22 [preauth]
    # Connection closed by authenticating user root 1.2.3.4 port 22 [preauth]
    # Connection reset by authenticating user root 1.2.3.4 port 22 [preauth]
    (re.compile(r"Connection (?:closed|reset) by (?:authenticating user (?P<user>\S+) )?(?P<ip>\S+) port \d+ \[preauth\]"), "auth_fail"),
    # Accepted password for root from 1.2.3.4 port 22
    (re.compile(r"Accepted password for (?P<user>\S+) from (?P<ip>\S+) port \d+"), "auth_success"),
    # Accepted publickey for root from 1.2.3.4 port 22 ssh2: RSA SHA256:...
    (re.compile(r"Accepted publickey for (?P<user>\S+) from (?P<ip>\S+) port \d+"), "auth_success"),
]


def parse_auth_line(line: str) -> Optional[dict]:
    m = AUTH_RE.match(line.strip())
    if not m:
        return None
    if m.group("ts"):
        ts = datetime.fromisoformat(m.group("ts")).astimezone(timezone.utc).isoformat()
    else:
        # 传统 syslog 时间（如 "Sep  7 12:00:00"）：无年份、无时区。
        # 推断为当前年份；仅当日期明显在未来（跨年日志）才回退一年。
        # 小幅超前是时钟偏差，交给中心的 15 分钟 clock-skew 容差处理，
        # 不能直接回退成去年（会被中心按"超过 90 天"拒收）。
        now = datetime.now()
        ts = datetime.strptime(f"{now.year} {m.group('syslog_ts')}", "%Y %b %d %H:%M:%S")
        if ts > now + timedelta(seconds=_SYSLOG_FUTURE_TOLERANCE):
            ts = ts.replace(year=now.year - 1)
        ts = ts.astimezone(timezone.utc).isoformat()
    msg = m.group("msg")
    for pattern, event_type in AUTH_PATTERNS:
        pm = pattern.search(msg)
        if pm:
            ip = pm.group("ip")
            if not is_public_ip(ip):
                return None
            return {
                "ts": ts,
                "event_type": event_type,
                "src_ip": ip,
                "username": pm.groupdict().get("user"),
                "raw_excerpt": line.strip()[:500],
            }
    return None


# ------------------------------------------------------------------ shutdown signal
def make_shutdown_signal_handler(pusher: "Optional[Pusher]"):
    """SIGTERM/SIGINT → drain path. Lock-free by construction (R5-01).

    A signal handler runs ON TOP OF the interrupted thread — which may be the
    main thread sitting inside `Pusher._lock` within flush_all(). If the handler
    touched anything that acquires that lock (e.g. the `stopping` property),
    the same thread would re-enter a non-reentrant Lock: the interrupted code
    can't finish to release it, the handler can't return. Deadlock.

    So the handler only reads/writes plain attributes (`stop_requested`):
    single-attribute access is atomic under the GIL. The first signal raises
    KeyboardInterrupt (unwinds run() into the finally drain); every later
    signal is ignored so it cannot punch through the drain's
    `except Exception`. systemd's TimeoutStopSec (SIGKILL) is the last resort.
    """

    def handler(signum, frame):
        if pusher is None:
            raise KeyboardInterrupt(f"signal {signum}")
        if pusher.stop_requested:
            return
        pusher.stop_requested = True
        raise KeyboardInterrupt(f"signal {signum}")

    return handler


# ------------------------------------------------------------------ collector
class Collector:
    def __init__(self, db_path: Path, pusher: "Optional[Pusher]" = None):
        self.db_path = db_path
        self.pusher = pusher  # None → local direct-write mode; set → push mode
        self._local = threading.local()
        self.last_ips: dict[str, float] = {}  # ip -> last event epoch (sampling)
        self._geo = None  # lazy maxminddb reader
        self._geo_lock = threading.Lock()

    def _emit(self, ev: dict, kind: str):
        """Route a parsed event: push mode → Pusher; local mode → DB handler."""
        if ev is None:
            return
        if self.pusher is not None:
            self.pusher.add(ev)
            return
        if kind == "f2b":
            self.handle_f2b_event(ev)
        elif kind == "nginx":
            self.handle_nginx_event(ev)
        elif kind == "auth":
            self.handle_auth_event(ev)

    @property
    def conn(self) -> sqlite3.Connection:
        """Thread-local SQLite connection (SQLite objects are thread-bound)."""
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self._local.conn = init_db(self.db_path)
        return self._local.conn

    @property
    def geo(self):
        if self._geo is None and GEOIP_DB.exists():
            with self._geo_lock:
                if self._geo is None:  # double-checked locking
                    import maxminddb
                    self._geo = maxminddb.open_database(str(GEOIP_DB))
        return self._geo

    def reload_geo(self):
        """Close current reader and reopen (called after GeoIP DB file is replaced)."""
        with self._geo_lock:
            if self._geo is not None:
                try:
                    self._geo.close()
                except Exception:
                    pass
                self._geo = None
            if GEOIP_DB.exists():
                import maxminddb
                self._geo = maxminddb.open_database(str(GEOIP_DB))

    def geo_lookup(self, ip: str) -> tuple[Optional[str], Optional[str], Optional[float], Optional[float]]:
        """Return (country, city, lat, lon) for IP, caching in geo_cache table."""
        cached = self.conn.execute(
            "SELECT country, asn, lat, lon FROM geo_cache WHERE ip = ?", (ip,)
        ).fetchone()
        if cached:
            return cached[0], cached[1], cached[2], cached[3]

        if not self.geo:
            return None, None, None, None
        try:
            r = self.geo.get(ip)
        except Exception:
            return None, None, None, None
        if not r:
            return None, None, None, None

        country = r.get("country", {}).get("iso_code")
        city = r.get("city", {}).get("names", {}).get("en")
        asn = str(r.get("autonomous_system_number", ""))
        loc = r.get("location", {})
        lat = loc.get("latitude")
        lon = loc.get("longitude")
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "INSERT OR REPLACE INTO geo_cache (ip, country, asn, org, lat, lon, first_seen, last_seen, query_count) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, COALESCE((SELECT query_count + 1 FROM geo_cache WHERE ip = ?), 1))",
            (ip, country, asn, city, lat, lon, now, now, ip),
        )
        self.conn.commit()
        return country, city, lat, lon

    def should_sample(self, ip: str, window: int = 60) -> bool:
        """Rate-limit: same IP within window seconds → count++, skip insert."""
        now = time.time()
        last = self.last_ips.get(ip, 0)
        if now - last < window:
            # update count on latest event for this IP
            self.conn.execute(
                "UPDATE security_events SET count = count + 1 "
                "WHERE id = (SELECT MAX(id) FROM security_events WHERE src_ip = ?)",
                (ip,),
            )
            self.conn.commit()
            return False
        self.last_ips[ip] = now
        return True

    def handle_f2b_event(self, ev: dict):
        ip = ev["src_ip"]

        # Unban events must bypass sampling — they update bans table immediately.
        if ev["event_type"] == "unban":
            country, city, lat, lon = self.geo_lookup(ip)
            cur = self.conn.execute(
                "INSERT INTO security_events "
                "(ts, machine_id, event_type, src_ip, jail, raw_excerpt, country, asn, lat, lon) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (ev["ts"], MACHINE_ID, ev["event_type"], ip, ev["jail"], ev["raw_excerpt"],
                 country, city, lat, lon),
            )
            self.conn.execute(
                "UPDATE security_bans SET unbanned_at = ? "
                "WHERE ip = ? AND jail = ? AND machine_id = ? AND unbanned_at IS NULL",
                (ev["ts"], ip, ev["jail"], MACHINE_ID),
            )
            self.conn.commit()
            return

        if not self.should_sample(ip):
            return

        country, city, lat, lon = self.geo_lookup(ip)
        cur = self.conn.execute(
            "INSERT INTO security_events "
            "(ts, machine_id, event_type, src_ip, jail, raw_excerpt, country, asn, lat, lon) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ev["ts"], MACHINE_ID, ev["event_type"], ip, ev["jail"], ev["raw_excerpt"],
             country, city, lat, lon),
        )
        event_id = cur.lastrowid

        if ev["event_type"] == "ban":
            self.conn.execute(
                "INSERT OR IGNORE INTO security_bans "
                "(ip, jail, machine_id, banned_at, last_event_id) "
                "VALUES (?, ?, ?, ?, ?)",
                (ip, ev["jail"], MACHINE_ID, ev["ts"], event_id),
            )
        self.conn.commit()

    def handle_nginx_event(self, ev: dict):
        ip = ev["src_ip"]
        if not self.should_sample(ip):
            return

        country, city, lat, lon = self.geo_lookup(ip)
        self.conn.execute(
            "INSERT INTO security_events "
            "(ts, machine_id, event_type, src_ip, uri, ua, raw_excerpt, country, asn, lat, lon) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ev["ts"], MACHINE_ID, ev["event_type"], ip,
             ev.get("uri"), ev.get("ua"), ev["raw_excerpt"],
             country, city, lat, lon),
        )
        self.conn.commit()

    def handle_auth_event(self, ev: dict):
        ip = ev["src_ip"]
        if not self.should_sample(ip):
            return

        country, city, lat, lon = self.geo_lookup(ip)
        self.conn.execute(
            "INSERT INTO security_events "
            "(ts, machine_id, event_type, src_ip, username, raw_excerpt, country, asn, lat, lon) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ev["ts"], MACHINE_ID, ev["event_type"], ip,
             ev.get("username"), ev["raw_excerpt"], country, city, lat, lon),
        )
        self.conn.commit()

    def _tail_file(self, path: Path, parse_fn):
        """Robustly tail a log file across rotation / truncation / recreation.

        - First open: seek to EOF (normal startup skips history).
        - Rotation (inode change) / recreation: reopen and read from the START,
          so lines already written into the new file aren't skipped.
        - Truncation (size shrink): rewind within the same fd.
        - A parse error on one line skips just that line — never forcing a
          reopen that would re-scan the whole file.
        """
        first_open = True
        while True:
            try:
                with open(path, "r", errors="replace") as f:
                    st = os.fstat(f.fileno())
                    ino = (st.st_dev, st.st_ino)
                    if first_open:
                        f.seek(0, 2)  # 首次启动：跳过历史
                        first_open = False
                    # 轮转/重开：从文件头读，不漏新文件已写的内容
                    while True:
                        line = f.readline()
                        if not line:
                            try:
                                cur = os.stat(path)
                                if (cur.st_dev, cur.st_ino) != ino:
                                    break          # rotated → 重开（从文件头读）
                                if cur.st_size < f.tell():
                                    f.seek(0)      # truncated → rewind
                                    continue
                            except FileNotFoundError:
                                break              # gone → wait for recreation
                            time.sleep(0.5)
                            continue
                        try:
                            ev = parse_fn(line)
                        except Exception as e:
                            print(f"[tail] {path}: parse error: {e}", file=sys.stderr)
                            continue              # 跳过单行，不重开
                        if ev:
                            yield ev
            except FileNotFoundError:
                pass
            except Exception as e:
                print(f"[tail] {path}: {e}", file=sys.stderr)
            time.sleep(1)

    def tail_nginx(self, path: Path):
        """Tail nginx access.log, yield parsed attack/scan events."""
        yield from self._tail_file(path, parse_nginx_line)

    def tail_auth(self, path: Path):
        """Tail auth.log, yield parsed sshd auth events."""
        yield from self._tail_file(path, parse_auth_line)

    def tail_f2b(self, path: Path):
        """Tail fail2ban log, yield parsed events."""
        yield from self._tail_file(path, parse_f2b_line)

    def update_geoip_db(self) -> bool:
        """Download the current-month dbip-city-lite if the loaded DB is from an older month.

        db-ip.com publishes a fresh lite build each month. We compare the loaded DB's
        build_epoch month against the current month; if stale, download + validate +
        atomically replace, then hot-reload the reader (no service restart needed).
        Safe: on any failure the old DB is kept untouched.
        """
        import gzip
        import os
        import shutil
        import urllib.request

        # Determine currently-loaded build month (None if DB missing/unreadable).
        build_month = None
        try:
            if self.geo is not None:
                be = self.geo.metadata().build_epoch
                build_month = datetime.fromtimestamp(be, timezone.utc).strftime("%Y-%m")
        except Exception:
            build_month = None

        now = datetime.now(timezone.utc)
        cur_month = now.strftime("%Y-%m")
        if build_month is not None and build_month >= cur_month:
            return False  # already current

        url = f"https://download.db-ip.com/free/dbip-city-lite-{cur_month}.mmdb.gz"
        gz_path = GEOIP_DB.with_suffix(".mmdb.gz")
        tmp_path = GEOIP_DB.with_suffix(".mmdb.tmp")
        try:
            print(f"[geoip] current build={build_month}, downloading {url}", file=sys.stderr)
            req = urllib.request.Request(url, headers={"User-Agent": "hermes-beszel-geoip-updater"})
            with urllib.request.urlopen(req, timeout=180) as resp, open(gz_path, "wb") as f:
                shutil.copyfileobj(resp, f)
            with gzip.open(gz_path, "rb") as fi, open(tmp_path, "wb") as fo:
                shutil.copyfileobj(fi, fo)

            # Validate: must open and be for the current month (or newer).
            import maxminddb
            r = maxminddb.open_database(str(tmp_path))
            new_month = datetime.fromtimestamp(r.metadata().build_epoch, timezone.utc).strftime("%Y-%m")
            r.close()
            if new_month < cur_month:
                print(f"[geoip] downloaded build {new_month} still older than {cur_month}, skip", file=sys.stderr)
                tmp_path.unlink(missing_ok=True)
                return False

            # Backup old then atomic replace.
            if GEOIP_DB.exists():
                shutil.copy2(GEOIP_DB, GEOIP_DB.with_suffix(".mmdb.bak"))
            os.replace(tmp_path, GEOIP_DB)
            self.reload_geo()
            print(f"[geoip] updated to build {new_month}", file=sys.stderr)
            return True
        except Exception as e:
            print(f"[geoip] update failed: {e}", file=sys.stderr)
            tmp_path.unlink(missing_ok=True)
            return False
        finally:
            gz_path.unlink(missing_ok=True)

    def rotate_events(self, keep_days: int = 90) -> int:
        """Delete events older than keep_days. Returns number of rows deleted."""
        cutoff = datetime.now(timezone.utc).isoformat()[:10]  # YYYY-MM-DD
        # SQLite datetime comparison: use modified Julian day
        cur = self.conn.execute(
            "DELETE FROM security_events WHERE julianday(ts) < julianday('now', ?)",
            (f"-{keep_days} days",),
        )
        self.conn.commit()
        deleted = cur.rowcount
        print(f"[rotate] deleted {deleted} events older than {keep_days} days", file=sys.stderr)
        return deleted

    def run(self):
        mode = "push" if self.pusher is not None else "local"
        print(f"[collector] starting, mode={mode}, db={DB_PATH}, machine={MACHINE_ID}", file=sys.stderr)

        def run_f2b():
            for ev in self.tail_f2b(FAIL2BAN_LOG):
                print(f"[f2b] {ev['event_type']} {ev['src_ip']} jail={ev['jail']}", file=sys.stderr)
                self._emit(ev, "f2b")

        def run_nginx():
            for ev in self.tail_nginx(NGINX_LOG):
                print(f"[nginx] {ev['event_type']} {ev['src_ip']} {ev.get('uri', '')[:60]}", file=sys.stderr)
                self._emit(ev, "nginx")

        def run_auth():
            for ev in self.tail_auth(AUTH_LOG):
                print(f"[auth] {ev['event_type']} {ev['src_ip']}", file=sys.stderr)
                self._emit(ev, "auth")

        threads = [
            threading.Thread(target=run_f2b, daemon=True),
            threading.Thread(target=run_nginx, daemon=True),
            threading.Thread(target=run_auth, daemon=True),
        ]

        if self.pusher is not None:
            # push mode: periodic flush + disk-buffer retry. No local DB / GeoIP threads.
            pusher = self.pusher

            def run_flush():
                while not pusher.stopping:
                    time.sleep(pusher.flush_interval)
                    # Stopping: leave ALL draining to flush_all — no extra flush,
                    # no replay. One owner for shutdown-time data placement.
                    if pusher.stopping:
                        break
                    try:
                        pusher.flush()
                        if pusher.stopping:
                            break
                        pusher.retry_buffer()
                    except Exception as e:
                        print(f"[push] flush error: {e}", file=sys.stderr)

            threads.append(threading.Thread(target=run_flush, daemon=True))
        else:
            # local mode: daily rotation + GeoIP auto-update
            def run_rotate():
                while True:
                    now = datetime.now(timezone.utc)
                    # next 03:00 (timedelta so month-end day+1 doesn't overflow)
                    target = now.replace(hour=3, minute=0, second=0, microsecond=0)
                    if now >= target:
                        target = target + timedelta(days=1)
                    time.sleep(max((target - now).total_seconds(), 60))
                    self.rotate_events(keep_days=90)

            # GeoIP auto-update: check daily, download only when a newer month
            # build exists. First check 60s after boot so startup isn't blocked.
            def run_geoip_update():
                time.sleep(60)
                while True:
                    try:
                        self.update_geoip_db()
                    except Exception as e:
                        print(f"[geoip] update error: {e}", file=sys.stderr)
                    time.sleep(24 * 3600)

            threads.append(threading.Thread(target=run_rotate, daemon=True))
            threads.append(threading.Thread(target=run_geoip_update, daemon=True))

        for t in threads:
            t.start()
        for t in threads:
            t.join()


# ------------------------------------------------------------------ main
if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="security event collector")
    ap.add_argument("--push", action="store_true",
                    help="push events to the centre /security/ingest instead of writing local SQLite")
    ap.add_argument("--center-url", default="",
                    help="centre ingest URL, e.g. https://host/api/plugins/beszel/security/ingest")
    ap.add_argument("--token", default="", help="beszel universal token (from the hub's /settings/tokens)")
    ap.add_argument("--token-file", default="",
                    help="file containing the beszel universal token (preferred over --token; keep it 0600)")
    ap.add_argument("--flush-interval", type=int, default=30,
                    help="seconds between pushes (default 30)")
    args = ap.parse_args()

    pusher = None
    if args.push:
        token = args.token
        if args.token_file:
            try:
                token = Path(args.token_file).read_text().strip()
            except OSError as e:
                print(f"error: cannot read --token-file: {e}", file=sys.stderr)
                sys.exit(2)
        if not args.center_url or not token:
            print("error: --push requires --center-url and --token/--token-file", file=sys.stderr)
            sys.exit(2)
        buffer_path = BUFFER_FILE
        # Bounded in-flight wait on shutdown; env-overridable for tests (a real
        # 20s wait would make the shutdown-takeover test glacial).
        shutdown_wait = float(os.environ.get("SEC_SHUTDOWN_WAIT", "20"))
        pusher = Pusher(args.center_url, token, MACHINE_ID, buffer_path,
                        args.flush_interval, shutdown_wait=shutdown_wait)

    collector = Collector(DB_PATH, pusher=pusher)

    # systemd stops/restarts the service with SIGTERM, whose default action
    # kills the process outright — skipping the finally-drain below and losing
    # the current-minute window plus any queued discrete events. Convert TERM
    # (and INT) into KeyboardInterrupt so every shutdown path drains
    # identically. Signal handlers run on the main thread, which is blocked in
    # Thread.join() inside run(); join is interruptible, so the raise lands
    # there and unwinds normally. Handler is lock-free — see
    # make_shutdown_signal_handler for why that matters (R5-01).
    handler = make_shutdown_signal_handler(pusher)
    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)

    try:
        collector.run()
    except KeyboardInterrupt:
        print("[collector] stopping, final flush", file=sys.stderr)
    finally:
        if pusher is not None:
            try:
                pusher.flush_all()  # drain ALL windows (incl. current minute) on shutdown
            except Exception as e:
                # Never let a flush failure abort the drain-to-disk path.
                print(f"[collector] final flush error: {e}", file=sys.stderr)
        else:
            collector.conn.close()
