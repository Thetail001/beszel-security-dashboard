"""Standalone PocketBase proxy and security events API."""
import asyncio
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
import urllib.request
import urllib.error
from _thread import LockType
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TypedDict
from weakref import WeakValueDictionary

import httpx
from fastapi import APIRouter, Depends, Request, HTTPException
from fastapi.responses import JSONResponse, Response

router = APIRouter()

# ---------------------------------------------------------------- config
HUB = os.environ.get("BESZEL_HUB_URL", "http://127.0.0.1:8090").rstrip("/")
PLUGIN_DATA_DIR = Path(os.environ.get("BESZEL_PLUGIN_DATA_DIR", "/opt/beszel/security_data"))
CRED_FILE = Path(os.environ.get(
    "BESZEL_CRED_FILE", str(PLUGIN_DATA_DIR / "dashboard-credentials.txt")))
# PB superuser identity; override via env — never commit real credentials.
SUPERUSER_EMAIL = os.environ.get("BESZEL_SUPERUSER_EMAIL", "admin@example.com")

# Test hook: skip background workers (auto-rotate + GeoIP updater).
_DISABLE_BACKGROUND = os.environ.get("BESZEL_DISABLE_BACKGROUND", "").lower() in ("1", "true", "yes")

_token_cache = {"token": "", "exp": 0.0}


def _warn_bad_config() -> None:
    """Internal Hub credentials are needed to load agent tokens."""
    import logging

    log = logging.getLogger(__name__)
    if SUPERUSER_EMAIL == "admin@example.com":
        log.warning(
            "BESZEL_SUPERUSER_EMAIL is not set (default 'admin@example.com'); "
            "beszel auth will likely fail. Set it to the hub superuser identity."
        )
        return
    try:
        text = CRED_FILE.read_text()
    except OSError:
        log.warning(
            "beszel credentials file missing/unreadable: %s — set BESZEL_CRED_FILE.",
            CRED_FILE,
        )
        return
    if re.search(re.escape(SUPERUSER_EMAIL) + r" / \S+", text) is None:
        log.warning(
            "no password line for '%s' in %s — check BESZEL_SUPERUSER_EMAIL "
            "matches the hub's superuser identity.",
            SUPERUSER_EMAIL,
            CRED_FILE,
        )


def _read_password() -> str:
    try:
        text = CRED_FILE.read_text()
    except OSError as e:
        raise HTTPException(
            500,
            f"beszel credentials file unreadable: {CRED_FILE} ({e}). "
            f"Set BESZEL_CRED_FILE to the correct path.",
        )
    m = re.search(re.escape(SUPERUSER_EMAIL) + r" / (\S+)", text)
    if not m:
        raise HTTPException(
            500,
            f"beszel superuser password not found for '{SUPERUSER_EMAIL}' in "
            f"{CRED_FILE}. Set BESZEL_SUPERUSER_EMAIL to the hub's superuser "
            f"identity (the email shown in beszel hub admin).",
        )
    return m.group(1)


def _get_token() -> str:
    """PocketBase JWT ~1 day; refresh well before expiry."""
    if _token_cache["token"] and time.time() < _token_cache["exp"] - 300:
        return _token_cache["token"]
    body = json.dumps({
        "identity": SUPERUSER_EMAIL,
        "password": _read_password(),
    }).encode()
    req = urllib.request.Request(
        f"{HUB}/api/collections/_superusers/auth-with-password",
        data=body, headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            d = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raise HTTPException(502, f"beszel auth failed: {e.code}")
    tok = d.get("token", "")
    if not tok:
        raise HTTPException(502, "beszel auth returned no token")
    _token_cache["token"] = tok
    _token_cache["exp"] = time.time() + 3600  # conservative 1h cache
    return tok


# ---------------------------------------------------------------- proxy
@router.api_route("/pb/{path:path}", methods=["GET", "POST", "PATCH", "DELETE", "PUT"])
async def pb_proxy(path: str, request: Request):
    """Forward only the browser's own credentials, including anonymous login.

    GET /api/realtime (SSE) is streamed through httpx so PocketBase's
    EventSource keeps its live connection — beszel's realtime subscriptions
    depend on it.
    """
    url = f"{HUB}/{path}"
    if request.url.query:
        url += f"?{request.url.query}"

    headers = {key: request.headers[key] for key in ("content-type", "authorization")
               if key in request.headers}
    body = await request.body()

    client = httpx.AsyncClient(timeout=httpx.Timeout(600.0, connect=10.0), trust_env=False)
    try:
        # streaming request for SSE endpoints
        if path == "api/realtime" and request.method == "GET":
            req = client.build_request(request.method, url, headers=headers)
            upstream = await client.send(req, stream=True)
            if upstream.status_code != 200:
                payload = await upstream.aread()
                await upstream.aclose()
                await client.aclose()
                return Response(content=payload, status_code=upstream.status_code,
                                media_type="application/json")
            from fastapi.responses import StreamingResponse

            async def stream_sse():
                try:
                    async for chunk in upstream.aiter_bytes():
                        yield chunk
                finally:
                    await upstream.aclose()
                    await client.aclose()

            return StreamingResponse(stream_sse(), media_type="text/event-stream",
                                     headers={"Cache-Control": "no-cache",
                                              "X-Accel-Buffering": "no"})

        # normal JSON request/response
        req = client.build_request(request.method, url, headers=headers,
                                   content=body if body else None)
        resp = await client.send(req)
        await client.aclose()
        return Response(content=resp.content, status_code=resp.status_code,
                        media_type=resp.headers.get("content-type", "application/json"))
    except httpx.HTTPError:
        await client.aclose()
        raise HTTPException(502, "beszel hub unreachable")


@router.get("/ping")
async def ping():
    """Process liveness only; do not expose the internal Hub address."""
    return {"ok": True}


# ---------------------------------------------------------------- security
_USER_TTL = 15.0
_read_expiry: dict[bytes, float] = {}
_refresh_locks: WeakValueDictionary[bytes, asyncio.Lock] = WeakValueDictionary()


def _authorization(request: Request, *, bearer_only: bool = False) -> str:
    values = request.headers.getlist("authorization")
    value = values[0].strip() if len(values) == 1 else ""
    # PocketBase SDK sends the JWT directly; collectors must use Bearer.
    if value.lower().startswith("bearer "):
        value = value[7:].strip()
    elif bearer_only:
        raise HTTPException(401, "agent bearer token required")
    if not re.fullmatch(r"[!-~]{1,8192}", value) or value.lower() == "bearer":
        raise HTTPException(401, "unauthenticated")
    return value


async def _refresh_role(token: str) -> str:
    # Never accept a role from the request or locally decoded JWT. Only the Hub
    # can validate the original token; do not return or retain its replacement.
    try:
        async with httpx.AsyncClient(timeout=5, trust_env=False) as client:
            response = await client.post(f"{HUB}/api/collections/users/auth-refresh",
                                         headers={"Authorization": token})
        if response.status_code in (400, 401, 403):
            raise HTTPException(401, "invalid user token")
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError):
        raise HTTPException(502, "Hub authentication unavailable")
    if not isinstance(data, dict) or not isinstance(data.get("token"), str) or not data["token"]:
        raise HTTPException(401, "invalid auth response")
    record = data.get("record")
    if not isinstance(record, dict) or not record.get("id") or record.get("collectionName") != "users":
        raise HTTPException(401, "user account required")
    if record.get("role") not in ("admin", "user", "readonly"):
        raise HTTPException(403, "unauthorized role")
    return record["role"]


async def _require_user(request: Request) -> str:
    token = _authorization(request)
    key = hashlib.sha256(token.encode()).digest()
    read = request.method == "GET"
    # Collapse concurrent dashboard requests for one token. Cache successful
    # reads only; always revalidate writes, even immediately after a read.
    async with _refresh_locks.setdefault(key, asyncio.Lock()):
        if read and time.monotonic() < _read_expiry.get(key, 0):
            return token
        _read_expiry.pop(key, None)
        role = await _refresh_role(token)
        if not read and role != "admin":
            raise HTTPException(403, "admin required")
        if read:
            if len(_read_expiry) >= 512:
                _read_expiry.pop(next(iter(_read_expiry)))
            _read_expiry[key] = time.monotonic() + _USER_TTL
    return token


# Only ingest is registered outside the human-facing security router.
security = APIRouter(prefix="/security", dependencies=[Depends(_require_user)])

SEC_DB = Path(os.environ.get(
    "BESZEL_SEC_DB", str(PLUGIN_DATA_DIR / "security-events.db")))

# Hard cap on events-endpoint page size. This bounds ONLY the map's "show
# latest N" dropdown — the IP-timeline view uses a fixed small limit and
# never reaches it. Tune upward if attack volume grows; single configurable
# spot rather than scattered literals.
_MAX_EVENTS = 5000

# Authoritative schema — the centre owns this database (agents push over HTTP
# and never touch it). CREATE IF NOT EXISTS so every connect is idempotent and
# a fresh deployment self-initialises. NB: asn column carries the city name
# (legacy naming the UI reads), and event_id is the idempotency key.
_SEC_SCHEMA = """
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    jail TEXT,
    uri TEXT,
    ua TEXT,
    username TEXT,
    country TEXT,
    city TEXT,
    asn TEXT,
    org TEXT,
    lat REAL,
    lon REAL,
    raw_excerpt TEXT,
    count INTEGER DEFAULT 1,
    burst INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now')),
    event_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(ts);
CREATE INDEX IF NOT EXISTS idx_events_ip ON security_events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_type_ts ON security_events(event_type, ts);
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_event_id
    ON security_events(machine_id, event_id);
CREATE INDEX IF NOT EXISTS idx_events_machine ON security_events(machine_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts_jd ON security_events(julianday(ts));

CREATE TABLE IF NOT EXISTS security_bans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    jail TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    banned_at TEXT NOT NULL,
    unbanned_at TEXT,
    ban_count INTEGER DEFAULT 1,
    last_event_id INTEGER,
    UNIQUE(ip, jail, machine_id, banned_at)
);
CREATE INDEX IF NOT EXISTS idx_bans_active ON security_bans(unbanned_at IS NULL);
CREATE INDEX IF NOT EXISTS idx_bans_ip ON security_bans(ip);
CREATE INDEX IF NOT EXISTS idx_bans_banned_jd ON security_bans(julianday(banned_at));

CREATE TABLE IF NOT EXISTS geo_cache (
    ip TEXT PRIMARY KEY,
    country TEXT,
    city TEXT,
    asn TEXT,
    org TEXT,
    lat REAL,
    lon REAL,
    threat_tags TEXT,
    first_seen TEXT,
    last_seen TEXT,
    query_count INTEGER DEFAULT 1
);
"""


def _sec_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(SEC_DB))
    conn.row_factory = sqlite3.Row
    # WAL lets readers and the ingest writer run concurrently as the event
    # table grows; busy_timeout is per-connection, so set it explicitly.
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.executescript(_SEC_SCHEMA)
    # P1-6 migration: the event_id unique index used to be single-column, which
    # let two machines sharing an event_id overwrite each other's counts. Rebuild
    # it as (machine_id, event_id) so idempotency is scoped per machine.
    try:
        idx_cols = [r[2] for r in conn.execute("PRAGMA index_info(idx_events_event_id)").fetchall()]
        if idx_cols == ["event_id"]:
            conn.execute("DROP INDEX idx_events_event_id")
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_events_event_id "
                "ON security_events(machine_id, event_id)"
            )
            conn.commit()
    except Exception:
        pass
    try:
        cols_sec = [r[1] for r in conn.execute("PRAGMA table_info(security_events)").fetchall()]
        if "city" not in cols_sec:
            conn.execute("ALTER TABLE security_events ADD COLUMN city TEXT")
        if "org" not in cols_sec:
            conn.execute("ALTER TABLE security_events ADD COLUMN org TEXT")
        cols_geo = [r[1] for r in conn.execute("PRAGMA table_info(geo_cache)").fetchall()]
        if "city" not in cols_geo:
            conn.execute("ALTER TABLE geo_cache ADD COLUMN city TEXT")
        if "org" not in cols_geo:
            conn.execute("ALTER TABLE geo_cache ADD COLUMN org TEXT")
        conn.commit()
    except Exception:
        pass
    return conn


@security.get("/events")
async def security_events(
    limit: int = 1000,
    before: str = "",
    before_id: int = 0,
    jail: str = "",
    ip: str = "",
    type: str = "",
    machine_id: str = "",
    period: str = "all",
):
    """Cursor-paginated security events — map data source and IP timeline.

    Query params:
      limit:      page size (max _MAX_EVENTS)
      before:     ISO timestamp cursor (events older than this)
      before_id:  secondary cursor id, paired with `before` so events sharing the
                  same timestamp are not skipped (ties broken by id DESC)
      jail:       filter by fail2ban jail
      ip:         filter by source IP
      type:       filter by event_type
      machine_id: filter by machine (empty = all machines)
      period:     all (default) | 30m | 1h | 6h | 12h | 24h | 7d | 30d
    """
    limit = min(max(limit, 1), _MAX_EVENTS)
    sql = """
        SELECT
            e.*,
            COALESCE(e.city, g.city) as city,
            COALESCE(e.asn, g.asn) as asn,
            COALESCE(e.org, g.org) as org
        FROM security_events e
        LEFT JOIN geo_cache g ON e.src_ip = g.ip
        WHERE 1=1
    """
    params: list = []
    if before:
        if before_id:
            sql += " AND (e.ts < ? OR (e.ts = ? AND e.id < ?))"
            params.extend([before, before, before_id])
        else:
            sql += " AND e.ts < ?"
            params.append(before)
    if jail:
        sql += " AND e.jail = ?"
        params.append(jail)
    if ip:
        sql += " AND e.src_ip = ?"
        params.append(ip)
    if type:
        sql += " AND e.event_type = ?"
        params.append(type)
    if machine_id:
        sql += " AND e.machine_id = ?"
        params.append(machine_id)
    # Time window — ts carries a timezone offset, so compare via julianday
    # (naive string comparison mis-orders mixed +00:00/+08:00 timestamps).
    hours = {"30m": 0.5, "1h": 1, "6h": 6, "12h": 12, "24h": 24, "7d": 168, "30d": 720}.get(period)
    if hours:
        sql += " AND julianday(e.ts) > julianday('now') - ?"
        params.append(hours / 24.0)
    # Fetch limit+1 to compute has_more; tie-break by id so the cursor is stable.
    sql += " ORDER BY e.ts DESC, e.id DESC LIMIT ?"
    params.append(limit + 1)

    conn = _sec_db()
    try:
        rows = conn.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        items = [dict(r) for r in rows[:limit]]
        return {
            "items": items,
            "has_more": has_more,
        }
    finally:
        conn.close()


@security.get("/bans/current")
async def security_bans_current(
    machine_id: str = "",
    ip: str = "",
    jail: str = "",
    sort: str = "recent",
    limit: int = 30,
    offset: int = 0,
    period: str = "all",
    start: str = "",
    end: str = "",
):
    """Currently active bans (unbanned_at IS NULL), filterable and paginated.

    Query params:
      machine_id: filter by machine (empty = all machines)
      ip:         filter by banned IP (exact)
      jail:       filter by fail2ban jail (exact)
      sort:       recent (last banned) | oldest (first banned) | ip | jail
      limit:      page size (max 500)
      offset:     page offset (0-based)
      period:     all (default) | 24h | 7d | 30d | custom — filters on banned_at
      start/end:  ISO datetime (used when period=custom)
    """
    limit = min(max(limit, 1), 5000)
    offset = max(offset, 0)
    conn = _sec_db()
    try:
        conds = ["b.unbanned_at IS NULL"]
        params: list = []
        if machine_id:
            conds.append("b.machine_id = ?")
            params.append(machine_id)
        if ip:
            conds.append("b.ip = ?")
            params.append(ip)
        if jail:
            conds.append("b.jail = ?")
            params.append(jail)

        # Time filter on banned_at (period=custom uses start/end). julianday
        # comparison — banned_at carries a tz offset, so string compare skews.
        if period == "custom":
            if start:
                conds.append("julianday(b.banned_at) >= julianday(?)")
                params.append(start)
            if end:
                conds.append("julianday(b.banned_at) <= julianday(?)")
                params.append(end)
        else:
            days = {"24h": 1, "7d": 7, "30d": 30}.get(period)
            if days:
                conds.append("julianday(b.banned_at) > julianday('now') - ?")
                params.append(days)

        where = " AND ".join(conds)

        sort_map = {
            "recent": "b.banned_at DESC",
            "oldest": "b.banned_at ASC",
            "ip": "b.ip ASC",
            "jail": "b.jail ASC, b.banned_at DESC",
        }
        order = sort_map.get(sort, "b.banned_at DESC")

        total = conn.execute(
            f"SELECT COUNT(*) FROM security_bans b WHERE {where}", params
        ).fetchone()[0]

        rows = conn.execute(
            f"SELECT b.*, g.country, g.city, g.asn, g.org, g.lat, g.lon FROM security_bans b "
            f"LEFT JOIN geo_cache g ON b.ip = g.ip "
            f"WHERE {where} "
            f"ORDER BY {order} LIMIT ? OFFSET ?",
            params + [limit, offset],
        ).fetchall()
        return {"items": [dict(r) for r in rows], "count": len(rows), "total": total}
    finally:
        conn.close()


@security.get("/bans/export")
async def security_bans_export(
    machine_id: str = "",
    ip: str = "",
    jail: str = "",
    sort: str = "recent",
    period: str = "all",
    start: str = "",
    end: str = "",
):
    """Export the currently-active bans matching the Bans list filters as CSV.

    Same filter params as /security/bans/current (minus pagination) so the
    download mirrors the UI's current view. Consumed by the Active Bans card's
    CSV button.
    """
    conn = _sec_db()
    try:
        conds = ["b.unbanned_at IS NULL"]
        params: list = []
        if machine_id:
            conds.append("b.machine_id = ?")
            params.append(machine_id)
        if ip:
            conds.append("b.ip = ?")
            params.append(ip)
        if jail:
            conds.append("b.jail = ?")
            params.append(jail)

        # Time filter on banned_at — same julianday rule as bans/current.
        if period == "custom":
            if start:
                conds.append("julianday(b.banned_at) >= julianday(?)")
                params.append(start)
            if end:
                conds.append("julianday(b.banned_at) <= julianday(?)")
                params.append(end)
        else:
            days = {"24h": 1, "7d": 7, "30d": 30}.get(period)
            if days:
                conds.append("julianday(b.banned_at) > julianday('now') - ?")
                params.append(days)

        where = " AND ".join(conds)
        sort_map = {
            "recent": "b.banned_at DESC",
            "oldest": "b.banned_at ASC",
            "ip": "b.ip ASC",
            "jail": "b.jail ASC, b.banned_at DESC",
        }
        order = sort_map.get(sort, "b.banned_at DESC")

        total = conn.execute(
            f"SELECT COUNT(*) FROM security_bans b WHERE {where}", params
        ).fetchone()[0]

        rows = conn.execute(
            f"SELECT b.ip, b.jail, b.machine_id, b.banned_at, b.ban_count, "
            f"g.country, g.city, g.asn, g.org FROM security_bans b "
            f"LEFT JOIN geo_cache g ON b.ip = g.ip "
            f"WHERE {where} "
            f"ORDER BY {order} LIMIT 10000",
            params,
        ).fetchall()
        items = [dict(r) for r in rows]
        truncated = total > len(items)

        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        # X-Truncated / X-Total-Count let the UI warn before downloading a
        # partial stream (same contract as the events export).
        export_headers = {
            "Content-Disposition": f"attachment; filename=security-bans-{ts}.csv",
            "X-Total-Count": str(total),
            "X-Truncated": "true" if truncated else "false",
        }

        import csv
        import io
        output = io.StringIO()
        if items:
            # 防 CSV 公式注入：文本字段若以 =+-@ 开头，加 ' 前缀。
            def _csv_safe(v):
                if isinstance(v, str) and v and v[0] in "=+-@\t\r":
                    return "'" + v
                return v
            safe_items = [{k: _csv_safe(v) for k, v in row.items()} for row in items]
            writer = csv.DictWriter(output, fieldnames=safe_items[0].keys())
            writer.writeheader()
            writer.writerows(safe_items)
        return Response(content=output.getvalue(), media_type="text/csv", headers=export_headers)
    finally:
        conn.close()


@security.get("/stats/summary")
async def security_stats_summary(machine_id: str = ""):
    """All-time aggregate stats for the three snapshot cards.

    Returns active_bans / unique_ips / by_type plus the GeoIP DB status.
    All-time by design — time-window analysis lives in /security/stats/timeseries.

    machine_id: optional per-machine filter (empty = all machines).
    """
    mcond = " AND machine_id = ?" if machine_id else ""
    mparam = [machine_id] if machine_id else []
    conn = _sec_db()
    try:
        bans = conn.execute(
            "SELECT COUNT(*) FROM security_bans WHERE unbanned_at IS NULL" + mcond,
            mparam,
        ).fetchone()[0]
        ips = conn.execute(
            "SELECT COUNT(DISTINCT src_ip) FROM security_events WHERE 1=1" + mcond,
            mparam,
        ).fetchone()[0]
        by_type = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT event_type, SUM(count) FROM security_events WHERE 1=1 "
                + mcond + " GROUP BY event_type",
                mparam,
            )
        }
        return {
            "active_bans": bans,
            "unique_ips": ips,
            "by_type": by_type,
            "geoip": _get_geo_status(),
        }
    finally:
        conn.close()


# Time-bucket aggregation for the Events bar chart. Bucket keys are
# lexicographically ordered strings, so they map 1:1 onto a categorical axis.
_BUCKET_FMT = {"hour": "%Y-%m-%d %H", "day": "%Y-%m-%d", "month": "%Y-%m"}


def _iter_bucket_keys(bucket: str, offset: int, tz_offset_min: int) -> list[str]:
    """Enumerate the bucket keys (local-time, ordered) covering a window.

    bucket:        hour (one day) | day (one month) | month (one year)
    offset:        0 = current window, negative = earlier, positive = later
    tz_offset_min: timezone offset in minutes east of UTC (e.g. +480 for UTC+8)
    """
    import calendar

    now_local = datetime.now(timezone.utc) + timedelta(minutes=tz_offset_min)
    if bucket == "hour":
        base = now_local.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=offset)
        return [f"{(base + timedelta(hours=i)):%Y-%m-%d %H}" for i in range(24)]
    if bucket == "day":
        total = now_local.year * 12 + (now_local.month - 1) + offset
        year, month = divmod(total, 12)
        month += 1
        ndays = calendar.monthrange(year, month)[1]
        return [f"{year:04d}-{month:02d}-{d:02d}" for d in range(1, ndays + 1)]
    # month
    year = now_local.year + offset
    return [f"{year:04d}-{m:02d}" for m in range(1, 13)]


def _bucket_window(bucket: str, offset: int, tz_offset_min: int) -> tuple[str, str]:
    """Return the [start, end) UTC ISO window covered by a bucket page.

    Mirrors _iter_bucket_keys' local-calendar framing (hour=day, day=month,
    month=year, shifted by `offset`), so the WHERE range matches the bucket
    keys exactly. Lets the aggregation skip the whole retention window when
    the caller only wants one page of buckets.
    """
    tz = timezone(timedelta(minutes=tz_offset_min))
    now_local = datetime.now(tz)
    if bucket == "hour":
        start = now_local.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=offset)
        end = start + timedelta(days=1)
    elif bucket == "day":
        total = now_local.year * 12 + (now_local.month - 1) + offset
        year, month = divmod(total, 12)
        month += 1
        start = datetime(year, month, 1, tzinfo=tz)
        end = datetime(year + (month == 12), month % 12 + 1, 1, tzinfo=tz)
    else:  # month
        year = now_local.year + offset
        start = datetime(year, 1, 1, tzinfo=tz)
        end = datetime(year + 1, 1, 1, tzinfo=tz)
    return start.astimezone(timezone.utc).isoformat(), end.astimezone(timezone.utc).isoformat()


@security.get("/stats/timeseries")
async def security_stats_timeseries(
    bucket: str = "hour",
    offset: int = 0,
    tz_offset: int = 0,
    machine_id: str = "",
):
    """Time-bucketed event counts for the Events bar chart.

    bucket:      hour | day | month
    offset:      0 = current window, -1 = previous, +1 = next (caller clamps
                 navigation into the future on the front end)
    tz_offset:   timezone offset in minutes east of UTC (e.g. 480 for UTC+8),
                 supplied by the browser so buckets align with the viewer's
                 local calendar days
    machine_id:  optional per-machine filter (empty = all machines)

    Returns {bucket, offset, tz_offset, buckets:[{key, total, unique_ips,
    by_type:{...}, by_machine:{...}}]} with empty buckets zero-filled, ordered
    lexicographically. by_machine is only populated when no machine_id filter
    is applied (per-machine breakdown of a single machine is meaningless).
    """
    if bucket not in _BUCKET_FMT:
        raise HTTPException(400, f"invalid bucket: {bucket}")
    # Clamp to real-world UTC offsets (UTC-14 .. UTC+14) as a sanity guard.
    tz_offset = max(-840, min(840, int(tz_offset)))
    fmt = _BUCKET_FMT[bucket]
    keys = _iter_bucket_keys(bucket, int(offset), tz_offset)
    mod = f"{tz_offset:+d} minutes"
    start_utc, end_utc = _bucket_window(bucket, int(offset), tz_offset)
    # e.ts is an ISO string with an explicit offset; strftime normalises it to
    # UTC before applying the viewer's offset. `instr(ts,'T')>0` drops legacy
    # malformed rows that would otherwise bucket under a NULL key.
    mcond = " AND e.machine_id = ?" if machine_id else ""
    mparam = [machine_id] if machine_id else []
    # Constrain the aggregation to the requested window so we don't bucket the
    # whole retention range just to serve one chart page.
    wcond = " AND julianday(e.ts) >= julianday(?) AND julianday(e.ts) < julianday(?)"
    wparam = [start_utc, end_utc]

    conn = _sec_db()
    try:
        rows = conn.execute(
            f"SELECT strftime(?, e.ts, ?) AS b, SUM(e.count) AS total, "
            f"COUNT(DISTINCT e.src_ip) AS uniq "
            f"FROM security_events e "
            f"WHERE instr(e.ts, 'T') > 0 {wcond} {mcond} "
            f"GROUP BY b",
            (fmt, mod, *wparam, *mparam),
        ).fetchall()
        totals: dict[str, int] = {}
        uniq: dict[str, int] = {}
        for r in rows:
            if r["b"] is not None:
                totals[r["b"]] = r["total"]
                uniq[r["b"]] = r["uniq"]

        trows = conn.execute(
            f"SELECT strftime(?, e.ts, ?) AS b, e.event_type AS t, SUM(e.count) AS c "
            f"FROM security_events e "
            f"WHERE instr(e.ts, 'T') > 0 {wcond} {mcond} "
            f"GROUP BY b, t",
            (fmt, mod, *wparam, *mparam),
        ).fetchall()
        by_type: dict[str, dict[str, int]] = {}
        for r in trows:
            if r["b"] is not None:
                by_type.setdefault(r["b"], {})[r["t"]] = r["c"]

        # Per-machine breakdown — only meaningful (and only computed) when no
        # machine filter is applied; backs the chart's "Split by machine".
        by_machine: dict[str, dict[str, int]] = {}
        if not machine_id:
            mrows = conn.execute(
                f"SELECT strftime(?, e.ts, ?) AS b, e.machine_id AS m, SUM(e.count) AS c "
                f"FROM security_events e "
                f"WHERE instr(e.ts, 'T') > 0 {wcond} "
                f"GROUP BY b, m",
                (fmt, mod, *wparam),
            ).fetchall()
            for r in mrows:
                if r["b"] is not None:
                    by_machine.setdefault(r["b"], {})[r["m"]] = r["c"]

        buckets = [
            {
                "key": k,
                "total": totals.get(k, 0),
                "unique_ips": uniq.get(k, 0),
                "by_type": by_type.get(k, {}),
                "by_machine": by_machine.get(k, {}),
            }
            for k in keys
        ]
        return {
            "bucket": bucket,
            "offset": offset,
            "tz_offset": tz_offset,
            "buckets": buckets,
        }
    finally:
        conn.close()


@security.get("/attackers")
async def security_attackers(
    period: str = "7d",
    start: str = "",
    end: str = "",
    type: str = "",
    country: str = "",
    asn: str = "",
    org: str = "",
    ip: str = "",
    sort: str = "recent",
    limit: int = 30,
    offset: int = 0,
    machine_id: str = "",
):
    """Aggregated attacker cards for Level 1 view.

    Query params:
      period:    24h | 7d | 30d | custom (use start/end instead)
      start:     ISO datetime (overrides period)
      end:       ISO datetime (overrides period)
      type:      filter by event_type
      country:   filter by country code
      asn:       filter by ASN (e.g. 14061 or AS14061)
      org:       filter by Organization / ISP name
      ip:        filter by source IP
      sort:      recent (last activity) | count (most events) | newest (first seen)
      limit:     page size (max 500)
      offset:    page offset (0-based)
      machine_id: filter by machine (empty = all machines)
    """
    limit = min(max(limit, 1), 5000)
    offset = max(offset, 0)
    conn = _sec_db()
    try:
        # Build time filter (julianday — ts carries a tz offset, string compare skews)
        if start and end:
            time_cond = "julianday(e.ts) >= julianday(?) AND julianday(e.ts) <= julianday(?)"
            params = [start, end]
        else:
            days = {"24h": 1, "7d": 7, "30d": 30}.get(period, 7)
            time_cond = "julianday(e.ts) > julianday('now') - ?"
            params: list = [days]

        # Additional filters
        filters = ""
        if type:
            filters += " AND e.event_type = ?"
            params.append(type)
        if country:
            filters += " AND (e.country = ? OR g.country = ?)"
            params.extend([country, country])
        if asn:
            filters += " AND (e.asn LIKE ? OR g.asn LIKE ?)"
            params.extend([f"%{asn}%", f"%{asn}%"])
        if org:
            filters += " AND (e.org LIKE ? OR g.org LIKE ?)"
            params.extend([f"%{org}%", f"%{org}%"])
        if ip:
            filters += " AND e.src_ip = ?"
            params.append(ip)
        if machine_id:
            filters += " AND e.machine_id = ?"
            params.append(machine_id)

        # Sort mapping (labels on the front-end must mirror these semantics)
        sort_map = {
            "recent": "last_seen DESC",
            "count": "total_events DESC",
            "newest": "first_seen DESC",
        }
        order = sort_map.get(sort, "last_seen DESC")

        # Total matches (for pagination) — same WHERE, aggregated distinct IPs
        total = conn.execute(
            f"SELECT COUNT(DISTINCT e.src_ip) FROM security_events e "
            f"LEFT JOIN geo_cache g ON e.src_ip = g.ip "
            f"WHERE {time_cond} {filters}",
            params,
        ).fetchone()[0]

        sql = f"""
            SELECT
                e.src_ip,
                COALESCE(e.country, g.country) as country,
                COALESCE(e.city, g.city) as city,
                COALESCE(e.asn, g.asn) as asn,
                COALESCE(e.org, g.org) as org,
                COALESCE(e.lat, g.lat) as lat,
                COALESCE(e.lon, g.lon) as lon,
                SUM(e.count) as total_events,
                MAX(e.ts) as last_seen,
                MIN(e.ts) as first_seen,
                GROUP_CONCAT(DISTINCT e.event_type) as types,
                GROUP_CONCAT(DISTINCT e.machine_id) as targets
            FROM security_events e
            LEFT JOIN geo_cache g ON e.src_ip = g.ip
            WHERE {time_cond} {filters}
            GROUP BY e.src_ip
            ORDER BY {order}
            LIMIT ? OFFSET ?
        """
        rows = conn.execute(sql, params + [limit, offset]).fetchall()
        return {
            "items": [dict(r) for r in rows],
            "count": len(rows),
            "total": total,
        }
    finally:
        conn.close()


@security.get("/export")
async def security_export(
    period: str = "7d",
    start: str = "",
    end: str = "",
    type: str = "",
    country: str = "",
    asn: str = "",
    org: str = "",
    ip: str = "",
    sort: str = "recent",
    format: str = "json",
    machine_id: str = "",
):
    """Export the filtered raw event stream as a JSON/CSV download.

    Exports raw security_events rows (not aggregated) matching the same filter
    params as the Attackers list, so the download mirrors the UI's current
    view. Consumed by the Attackers card's JSON/CSV buttons.
    """
    conn = _sec_db()
    try:
        # julianday comparison — ts carries a tz offset, string compare skews.
        if start and end:
            time_cond = "julianday(e.ts) >= julianday(?) AND julianday(e.ts) <= julianday(?)"
            params = [start, end]
        else:
            days = {"24h": 1, "7d": 7, "30d": 30}.get(period, 7)
            time_cond = "julianday(e.ts) > julianday('now') - ?"
            params: list = [days]

        # Same filters as the Attackers list (which LEFT JOINs geo_cache), so the
        # export mirrors the UI — a source enriched only after ingest must still
        # be found by country/asn/org filters on both paths.
        filters = ""
        if type:
            filters += " AND e.event_type = ?"
            params.append(type)
        if country:
            filters += " AND (e.country = ? OR g.country = ?)"
            params.extend([country, country])
        if asn:
            filters += " AND (e.asn LIKE ? OR g.asn LIKE ?)"
            params.extend([f"%{asn}%", f"%{asn}%"])
        if org:
            filters += " AND (e.org LIKE ? OR g.org LIKE ?)"
            params.extend([f"%{org}%", f"%{org}%"])
        if ip:
            filters += " AND e.src_ip = ?"
            params.append(ip)
        if machine_id:
            filters += " AND e.machine_id = ?"
            params.append(machine_id)

        # Export is an event stream (not aggregated), so sort by event time.
        # Mirrors the attackers sort keys so the export follows the same
        # filtering/ordering intent as the UI.
        sort_map = {
            "recent": "e.ts DESC",
            "count": "e.count DESC",
            "newest": "e.ts DESC",
        }
        order = sort_map.get(sort, "e.ts DESC")

        total = conn.execute(
            f"SELECT COUNT(*) FROM security_events e "
            f"LEFT JOIN geo_cache g ON e.src_ip = g.ip "
            f"WHERE {time_cond} {filters}",
            params,
        ).fetchone()[0]

        sql = f"""
            SELECT e.* FROM security_events e
            LEFT JOIN geo_cache g ON e.src_ip = g.ip
            WHERE {time_cond} {filters}
            ORDER BY {order}
            LIMIT 10000
        """
        rows = conn.execute(sql, params).fetchall()
        items = [dict(r) for r in rows]
        truncated = total > len(items)

        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        # X-Truncated / X-Total-Count let the UI warn before silently exporting
        # a partial stream (the LIMIT 10000 hard cap).
        export_headers = {
            "Content-Disposition": f"attachment; filename=security-events-{ts}.{format}",
            "X-Total-Count": str(total),
            "X-Truncated": "true" if truncated else "false",
        }

        if format == "csv":
            import csv
            import io
            output = io.StringIO()
            if items:
                # 防 CSV 公式注入：日志来源的文本字段若以 =+-@ 开头，加 ' 前缀，
                # 否则在 Excel/表格软件里会被当作公式执行。
                def _csv_safe(v):
                    if isinstance(v, str) and v and v[0] in "=+-@\t\r":
                        return "'" + v
                    return v
                safe_items = [{k: _csv_safe(v) for k, v in row.items()} for row in items]
                writer = csv.DictWriter(output, fieldnames=safe_items[0].keys())
                writer.writeheader()
                writer.writerows(safe_items)
            content = output.getvalue()
            return Response(content=content, media_type="text/csv", headers=export_headers)

        from fastapi.responses import JSONResponse
        return JSONResponse(
            content={"items": items, "count": len(items), "total": total, "truncated": truncated,
                     "exported_at": datetime.now(timezone.utc).isoformat()},
            headers=export_headers,
        )
    finally:
        conn.close()


@security.post("/rotate")
async def security_rotate(keep_days: int = 90):
    """Manually trigger event retention pruning.

    Deletes events older than keep_days (default 90). The centre also runs this
    on a daily schedule (see _auto_rotate_loop) since push-mode agents don't
    rotate locally. Auth: admin only.
    """
    # keep_days must be a sane positive range — 0 would delete almost everything.
    if keep_days < 1 or keep_days > 3650:
        raise HTTPException(400, "keep_days must be between 1 and 3650")
    conn = _sec_db()
    try:
        cur = conn.execute(
            "DELETE FROM security_events WHERE julianday(ts) < julianday('now', ?)",
            (f"-{keep_days} days",),
        )
        conn.commit()
        deleted = cur.rowcount
        return {"ok": True, "deleted": deleted, "keep_days": keep_days}
    finally:
        conn.close()


@security.get("/ip/{ip}")
async def security_ip_profile(ip: str):
    """Per-IP drill-down: recent events + ban history + geo profile.

    Backs the Level-2 IP investigation drawer (IpTimeline). Lazily geo-enriches
    the IP on first cache miss.
    """
    conn = _sec_db()
    try:
        events = conn.execute(
            "SELECT * FROM security_events WHERE src_ip = ? "
            "ORDER BY ts DESC LIMIT 100",
            (ip,),
        ).fetchall()
        bans = conn.execute(
            "SELECT * FROM security_bans WHERE ip = ? "
            "ORDER BY banned_at DESC",
            (ip,),
        ).fetchall()
        geo = conn.execute(
            "SELECT * FROM geo_cache WHERE ip = ?",
            (ip,),
        ).fetchone()
        if not geo or not geo["country"] or not geo["asn"]:
            _geoip_lookup(conn, ip)
            geo = conn.execute("SELECT * FROM geo_cache WHERE ip = ?", (ip,)).fetchone()
            # 懒富化在请求事务里写 geo_cache，必须提交——否则 finally 里的
            # close() 会回滚它，同一 IP 每次点开都重复查 mmdb（审阅 P2-5）。
            conn.commit()
        return {
            "ip": ip,
            "events": [dict(r) for r in events],
            "bans": [dict(r) for r in bans],
            "geo": dict(geo) if geo else None,
        }
    finally:
        conn.close()


# ================================================================ security ingest (multi-machine push)
#
# All collectors use the same Bearer-authenticated push endpoint.

GEOIP_CITY_DB = Path(os.environ.get(
    "BESZEL_GEOIP_DB", str(PLUGIN_DATA_DIR / "dbip-city-lite.mmdb")))
GEOIP_ASN_DB = Path(os.environ.get(
    "BESZEL_GEOIP_ASN_DB", str(PLUGIN_DATA_DIR / "dbip-asn-lite.mmdb")))
GEOIP_DB = GEOIP_CITY_DB  # backward compatibility alias

# event types an agent may legitimately report
_VALID_EVENT_TYPES = {"ban", "unban", "attack", "scan", "auth_fail", "auth_success"}
# hard caps — a single ingest batch can never exhaust memory or the DB
_MAX_BATCH = 500
_MAX_COUNT = 100_000
# string field length caps (defence against unbounded payloads)
_LEN = {"jail": 100, "uri": 2048, "ua": 512, "username": 100, "raw_excerpt": 512, "event_id": 200}


# ---------------------------------------------------------------- token auth
# The ingest token is one of two things, both managed in the beszel web UI:
#   * a **per-system token** (UUID, created by "Add System") — lives in the
#     `fingerprints` table, uniquely bound to one system. We resolve the machine
#     name from it via `expand=system`, so the agent cannot spoof another machine.
#   * a **universal token** (created in /settings/tokens) — lives in the
#     `universal_tokens` table, user-scoped and shared by any number of machines.
#     It only proves "is one of us"; the machine_id must be self-reported and
#     checked against the systems table.
#
# Order matters: check universal_tokens FIRST. A universal token that has been
# used to auto-register machines also appears in `fingerprints` (one row per
# machine), so resolving it from fingerprints would be ambiguous. Per-system
# tokens never appear in universal_tokens, so the fallback is unambiguous.

class _AgentSnapshot(TypedDict):
    universal_tokens: set[str]
    per_system: dict[str, str]
    systems: set[str]
    ts: float
    lock: LockType


# Serialize the blocking refresh off the ASGI event loop.
_agent_refresh_lock = threading.Lock()
_beszel_auth_cache: _AgentSnapshot = {
    "universal_tokens": set(),        # universal token values
    "per_system": {},                 # {per-system-token: machine_name}
    "systems": set(),                 # system NAMES (for universal-token self-report)
    "ts": 0.0,
    "lock": threading.Lock(),
}
_AUTH_TTL = 60.0  # seconds — how often we *try* to refresh
_AUTH_MAX_STALE = 600.0  # seconds — cache older than this is rejected (fail-closed)


def _agent_records(token: str, collection: str):
    """Never classify fingerprints against just the first page of universal tokens."""
    page = 1
    while True:
        url = f"{HUB}/api/collections/{collection}/records?perPage=500&page={page}&sort=id"
        if collection == "fingerprints":
            url += "&expand=system"
        req = urllib.request.Request(url, headers={"Authorization": token})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
        yield from data["items"]
        if page >= data["totalPages"]:
            return
        page += 1


def _refresh_beszel_auth():
    """Refresh the cached token/identity snapshot from beszel PB.

    On any failure the previous cache is kept (fail-closed: an empty cache
    rejects everything, but we only ever replace it on a successful read)."""
    now = time.time()
    cache = _beszel_auth_cache
    if now - cache["ts"] < _AUTH_TTL:
        return
    try:
        tok = _get_token()
        universal = {r["token"] for r in _agent_records(tok, "universal_tokens") if r["token"]}
        systems = {r["name"] for r in _agent_records(tok, "systems") if r["name"]}
        bindings: dict[str, set[str]] = {}
        for r in _agent_records(tok, "fingerprints"):
            tk = r.get("token")
            name = (r.get("expand", {}).get("system") or {}).get("name")
            if tk and name and tk not in universal:
                bindings.setdefault(tk, set()).add(name)
        # A non-universal token must identify exactly one system, never the
        # last row returned by PB after a formerly shared token is disabled.
        per_system = {tk: next(iter(names)) for tk, names in bindings.items() if len(names) == 1}
    except Exception:
        return  # keep the previous cache on any error
    with cache["lock"]:
        cache["universal_tokens"] = universal
        cache["per_system"] = per_system
        cache["systems"] = systems
        cache["ts"] = now


def _auth_cache_fresh() -> bool:
    """True while the cached token snapshot is within its max-stale window.

    Refresh failures keep the old cache, but a revoked token must eventually
    stop working: once the cache is older than ``_AUTH_MAX_STALE`` without a
    successful refresh we treat it as invalid (fail closed) instead of trusting
    it forever. An empty cache (ts == 0) is also stale, so an unreachable PB
    rejects all ingests rather than letting any old token through.
    """
    return (time.time() - _beszel_auth_cache["ts"]) < _AUTH_MAX_STALE


def _resolve_token(token: str) -> str | None:
    """Return the bound name, or None for universal; reject unknown tokens."""
    with _agent_refresh_lock:
        _refresh_beszel_auth()
    with _beszel_auth_cache["lock"]:
        cache = _beszel_auth_cache
        if _auth_cache_fresh():
            if token in cache["universal_tokens"]:
                return None
            if name := cache["per_system"].get(token):
                return name
    raise HTTPException(401, "invalid agent token")


def _is_known_system(name: str) -> bool:
    with _beszel_auth_cache["lock"]:
        if not _auth_cache_fresh():
            return False
        return name in _beszel_auth_cache["systems"]


# ---------------------------------------------------------------- auto-rotate (centre-side)
# Push-mode agents don't run local retention pruning, so the centre owns a daily
# 03:00 UTC cleanup. Without this the events table grows unbounded in the
# recommended push deployment.
_AUTO_ROTATE_KEEP_DAYS = 90


def _auto_rotate_loop(stop: threading.Event):
    while True:
        now = datetime.now(timezone.utc)
        target = now.replace(hour=3, minute=0, second=0, microsecond=0)
        if now >= target:
            target = target + timedelta(days=1)
        if stop.wait(max((target - now).total_seconds(), 60)):
            return
        try:
            conn = _sec_db()
            try:
                cur = conn.execute(
                    "DELETE FROM security_events "
                    "WHERE julianday(ts) < julianday('now', ?)",
                    (f"-{_AUTO_ROTATE_KEEP_DAYS} days",),
                )
                conn.commit()
                if cur.rowcount:
                    print(f"[beszel] auto-rotate deleted {cur.rowcount} events", flush=True)
            finally:
                conn.close()
        except Exception as e:
            print(f"[beszel] auto-rotate failed: {e}", flush=True)


@contextmanager
def runtime():
    """Run migrations before accepting requests; no I/O on module import."""
    SEC_DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _sec_db().close()
    stop = threading.Event()
    try:
        if not _DISABLE_BACKGROUND:
            _warn_bad_config()
            for worker in (_auto_rotate_loop, _geoip_updater_loop):
                threading.Thread(target=worker, args=(stop,), daemon=True, name=worker.__name__).start()
        yield
    finally:
        stop.set()


# ---------------------------------------------------------------- geoip & asn (centre-side)
_geo_city_reader = None
_geo_asn_reader = None
_geo_lock = threading.Lock()
_geo_status = {
    "city": {"type": "DBIP-City-Lite", "build_month": None, "build_epoch": None, "status": "idle"},
    "asn": {"type": "DBIP-ASN-Lite", "build_month": None, "build_epoch": None, "status": "idle"},
    "last_checked": None,
    "last_updated": None,
    "status": "ok",
    "error": None,
}


def _get_geo_status() -> dict:
    """Return current GeoIP + ASN metadata and updater state."""
    global _geo_status
    city_reader = _geo_city_reader_get()
    if city_reader is not None and _geo_status["city"]["build_month"] is None:
        try:
            meta = city_reader.metadata()
            _geo_status["city"]["build_epoch"] = meta.build_epoch
            _geo_status["city"]["build_month"] = datetime.fromtimestamp(
                meta.build_epoch, timezone.utc
            ).strftime("%Y-%m")
        except Exception:
            pass
    asn_reader = _geo_asn_reader_get()
    if asn_reader is not None and _geo_status["asn"]["build_month"] is None:
        try:
            meta = asn_reader.metadata()
            _geo_status["asn"]["build_epoch"] = meta.build_epoch
            _geo_status["asn"]["build_month"] = datetime.fromtimestamp(
                meta.build_epoch, timezone.utc
            ).strftime("%Y-%m")
        except Exception:
            pass
    res = dict(_geo_status)
    res["database_type"] = "DBIP City + ASN"
    res["build_month"] = _geo_status["city"].get("build_month") or _geo_status["asn"].get("build_month")
    return res


def _geo_city_reader_get():
    global _geo_city_reader
    if _geo_city_reader is None and GEOIP_CITY_DB.exists():
        with _geo_lock:
            if _geo_city_reader is None:
                try:
                    import maxminddb
                    _geo_city_reader = maxminddb.open_database(str(GEOIP_CITY_DB))
                    meta = _geo_city_reader.metadata()
                    _geo_status["city"]["build_epoch"] = meta.build_epoch
                    _geo_status["city"]["build_month"] = datetime.fromtimestamp(
                        meta.build_epoch, timezone.utc
                    ).strftime("%Y-%m")
                    _geo_status["city"]["status"] = "ok"
                except Exception as e:
                    _geo_status["city"]["status"] = "error"
                    _geo_status["city"]["error"] = str(e)
    return _geo_city_reader


def _geo_asn_reader_get():
    global _geo_asn_reader
    if _geo_asn_reader is None and GEOIP_ASN_DB.exists():
        with _geo_lock:
            if _geo_asn_reader is None:
                try:
                    import maxminddb
                    _geo_asn_reader = maxminddb.open_database(str(GEOIP_ASN_DB))
                    meta = _geo_asn_reader.metadata()
                    _geo_status["asn"]["build_epoch"] = meta.build_epoch
                    _geo_status["asn"]["build_month"] = datetime.fromtimestamp(
                        meta.build_epoch, timezone.utc
                    ).strftime("%Y-%m")
                    _geo_status["asn"]["status"] = "ok"
                except Exception as e:
                    _geo_status["asn"]["status"] = "error"
                    _geo_status["asn"]["error"] = str(e)
    return _geo_asn_reader


def _reload_all_geo_readers():
    """Hot-reload in-memory readers after DB updates."""
    global _geo_city_reader, _geo_asn_reader
    with _geo_lock:
        if _geo_city_reader is not None:
            try:
                _geo_city_reader.close()
            except Exception:
                pass
            _geo_city_reader = None
        if _geo_asn_reader is not None:
            try:
                _geo_asn_reader.close()
            except Exception:
                pass
            _geo_asn_reader = None
    _geo_city_reader_get()
    _geo_asn_reader_get()


def _update_single_mmdb(db_key: str, db_file: Path, url_prefix: str, cur_month: str) -> bool:
    """Safely download, test-open, backup and atomically replace one MMDB file."""
    import gzip
    import shutil
    import urllib.request
    import logging

    logger = logging.getLogger(f"beszel.geoip.{db_key}")
    url = f"https://download.db-ip.com/free/dbip-{url_prefix}-lite-{cur_month}.mmdb.gz"
    gz_path = db_file.with_suffix(".mmdb.gz.tmp")
    tmp_path = db_file.with_suffix(".mmdb.tmp")

    try:
        db_file.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(url, headers={"User-Agent": "beszel-geoip-updater"})
        with urllib.request.urlopen(req, timeout=180) as resp, open(gz_path, "wb") as f:
            shutil.copyfileobj(resp, f)

        with gzip.open(gz_path, "rb") as fi, open(tmp_path, "wb") as fo:
            shutil.copyfileobj(fi, fo)

        # Validate with maxminddb
        import maxminddb
        test_reader = maxminddb.open_database(str(tmp_path))
        meta = test_reader.metadata()
        new_month = datetime.fromtimestamp(meta.build_epoch, timezone.utc).strftime("%Y-%m")
        test_reader.get("8.8.8.8")
        test_reader.close()

        if new_month < cur_month:
            logger.info("Downloaded %s build %s older than %s, skipping", db_key, new_month, cur_month)
            tmp_path.unlink(missing_ok=True)
            return False

        if db_file.exists():
            shutil.copy2(db_file, db_file.with_suffix(".mmdb.bak"))
        os.replace(tmp_path, db_file)
        logger.info("%s DB updated to %s", db_key, new_month)
        return True
    except Exception as e:
        logger.warning("%s DB update failed: %s", db_key, e)
        tmp_path.unlink(missing_ok=True)
        return False
    finally:
        gz_path.unlink(missing_ok=True)


def _update_all_geoip_dbs() -> bool:
    """Update both City and ASN databases if a newer monthly build exists."""
    now = datetime.now(timezone.utc)
    cur_month = now.strftime("%Y-%m")
    _geo_status["last_checked"] = now.isoformat()

    city_updated = False
    asn_updated = False

    city_month = _geo_status["city"].get("build_month")
    if not city_month or city_month < cur_month:
        city_updated = _update_single_mmdb("city", GEOIP_CITY_DB, "city", cur_month)

    asn_month = _geo_status["asn"].get("build_month")
    if not asn_month or asn_month < cur_month:
        asn_updated = _update_single_mmdb("asn", GEOIP_ASN_DB, "asn", cur_month)

    if city_updated or asn_updated:
        _reload_all_geo_readers()
        _geo_status["last_updated"] = datetime.now(timezone.utc).isoformat()
        return True
    return False


def _geoip_updater_loop(stop: threading.Event):
    """Background worker: runs 30s after startup, then every 24 hours."""
    delay = 30
    while not stop.wait(delay):
        try:
            _update_all_geoip_dbs()
        except Exception:
            pass
        delay = 24 * 3600


def _geoip_lookup(conn: sqlite3.Connection, ip: str):
    """Return (country, city, asn, org, lat, lon); cached in geo_cache.
    Enriched on the centre from both DB-IP City and ASN databases."""
    row = conn.execute(
        "SELECT country, city, asn, org, lat, lon FROM geo_cache WHERE ip = ?", (ip,)
    ).fetchone()
    if row and row["country"] and (row["asn"] and str(row["asn"]).startswith("AS")) and (row["city"] is not None or row["lat"] is not None):
        return row[0], row[1], row[2], row[3], row[4], row[5]

    country = row["country"] if row else None
    city = row["city"] if row else None
    asn = row["asn"] if row else None
    org = row["org"] if row else None
    lat = row["lat"] if row else None
    lon = row["lon"] if row else None

    # City reader
    if not country or not city or lat is None or lon is None:
        city_reader = _geo_city_reader_get()
        if city_reader:
            try:
                r = city_reader.get(ip)
                if r:
                    country = country or r.get("country", {}).get("iso_code")
                    city = city or r.get("city", {}).get("names", {}).get("en")
                    loc = r.get("location", {})
                    lat = lat if lat is not None else loc.get("latitude")
                    lon = lon if lon is not None else loc.get("longitude")
            except Exception:
                pass

    # ASN reader
    if not asn or not org:
        asn_reader = _geo_asn_reader_get()
        if asn_reader:
            try:
                r = asn_reader.get(ip)
                if r:
                    asn_num = r.get("autonomous_system_number")
                    asn = asn or (f"AS{asn_num}" if asn_num else None)
                    org = org or r.get("autonomous_system_organization")
            except Exception:
                pass

    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO geo_cache (ip, country, city, asn, org, lat, lon, first_seen, last_seen, query_count) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1) "
        "ON CONFLICT(ip) DO UPDATE SET "
        "country=COALESCE(excluded.country, geo_cache.country), "
        "city=COALESCE(excluded.city, geo_cache.city), "
        "asn=COALESCE(excluded.asn, geo_cache.asn), "
        "org=COALESCE(excluded.org, geo_cache.org), "
        "lat=COALESCE(excluded.lat, geo_cache.lat), "
        "lon=COALESCE(excluded.lon, geo_cache.lon), "
        "last_seen=excluded.last_seen, "
        "query_count=geo_cache.query_count + 1",
        (ip, country, city, asn, org, lat, lon, now, now),
    )
    return country, city, asn, org, lat, lon


# ---------------------------------------------------------------- validation
def _clip(value, field):
    if value is None:
        return None
    return str(value)[: _LEN[field]]


def _validate_event(ev):
    """Validate + normalise one pushed event. Returns a clean dict or None.

    Only structural/semantic checks; machine_id and geo are filled in by the
    centre (never trusted from the wire)."""
    if not isinstance(ev, dict):
        return None

    event_id = ev.get("event_id")
    if not isinstance(event_id, str) or not (1 <= len(event_id) <= _LEN["event_id"]):
        return None

    event_type = ev.get("event_type")
    # isinstance 前置：event_type 传列表/字典时 `not in set` 直接抛
    # TypeError（unhashable），整条批量回滚 + 500（审阅 P1-1）。
    if not isinstance(event_type, str) or event_type not in _VALID_EVENT_TYPES:
        return None

    src_ip = ev.get("src_ip")
    if not isinstance(src_ip, str):
        return None
    try:
        addr = ipaddress.ip_address(src_ip)
    except ValueError:
        return None
    if not addr.is_global:  # reject loopback/private/reserved — never real attackers
        return None

    ts = ev.get("ts")
    if not isinstance(ts, str):
        return None
    try:
        ts_dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if ts_dt.tzinfo is None:
            ts_dt = ts_dt.replace(tzinfo=timezone.utc)
        ts_dt = ts_dt.astimezone(timezone.utc)  # 归一化 UTC：中心入库契约
    except (ValueError, OverflowError):
        # 极端时间戳（如 year 1 + 东十四区）astimezone 会抛 OverflowError（审阅 P1-1）。
        return None
    now = datetime.now(timezone.utc)
    if ts_dt > now + timedelta(minutes=15):  # clock-skew guard
        return None
    # 用 timedelta 比较而非 .days 向下取整：90d12h 的事件之前会被接收，
    # 但 rotate 随即按 >90 天删除——先收后删毫无意义（审阅 P2-6）。
    if now - ts_dt > timedelta(days=90):  # older than the rotation window → drop
        return None

    try:
        count = int(ev.get("count", 1))
    except (TypeError, ValueError, OverflowError):
        # float("inf")/nan 经 int() 抛 OverflowError/ValueError，接住（审阅 P1-1）。
        return None
    if not (1 <= count <= _MAX_COUNT):
        return None

    clean = {
        "event_id": event_id,
        "ts": ts_dt.isoformat(),
        "event_type": event_type,
        "src_ip": src_ip,
        "jail": _clip(ev.get("jail"), "jail"),
        "uri": _clip(ev.get("uri"), "uri"),
        "ua": _clip(ev.get("ua"), "ua"),
        "username": _clip(ev.get("username"), "username"),
        "raw_excerpt": _clip(ev.get("raw_excerpt"), "raw_excerpt"),
        "count": count,
        "burst": 1 if ev.get("burst") else 0,
    }
    # R2-01：JSON 转义 "\ud800" 会被解析成含孤立 surrogate 的 str，穿过上面
    # 所有校验，在 SQLite UTF-8 绑定时才炸 UnicodeEncodeError——整批回滚。
    # 写库前对每条字符串做严格编码验证，孤立 surrogate 按坏事件拒收
    # （event_id 拒收而非替换，避免静默改变幂等键语义）。
    for v in clean.values():
        if isinstance(v, str):
            try:
                v.encode("utf-8", "strict")
            except UnicodeEncodeError:
                return None
    return clean


def _ingest_one(conn: sqlite3.Connection, machine_id: str, ev: dict) -> bool:
    """Geo-enrich + idempotent UPSERT one validated event. Returns True if stored."""
    clean = _validate_event(ev)
    if clean is None:
        return False

    country, city, asn, org, lat, lon = _geoip_lookup(conn, clean["src_ip"])

    # Idempotent upsert. On event_id conflict keep the larger count (agents push
    # cumulative window snapshots, and a retransmission must never double-count).
    conn.execute(
        "INSERT INTO security_events "
        "(ts, machine_id, event_type, src_ip, jail, uri, ua, username, raw_excerpt, "
        " country, city, asn, org, lat, lon, count, burst, event_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(machine_id, event_id) DO UPDATE SET count = MAX(security_events.count, excluded.count)",
        (
            clean["ts"], machine_id, clean["event_type"], clean["src_ip"],
            clean["jail"], clean["uri"], clean["ua"], clean["username"],
            clean["raw_excerpt"], country, city, asn, org, lat, lon, clean["count"],
            clean["burst"], clean["event_id"],
        ),
    )

    # fail2ban ban/unban also maintain the bans table. Both must be safe under
    # replay and out-of-order delivery: the agent pushes new data before retrying
    # its buffer, so an old unban can arrive after a newer ban (and vice versa).
    ip = clean["src_ip"]
    jail = clean["jail"] or ""
    if clean["event_type"] == "ban":
        row = conn.execute(
            "SELECT id FROM security_events WHERE machine_id = ? AND event_id = ?",
            (machine_id, clean["event_id"]),
        ).fetchone()
        conn.execute(
            "INSERT OR IGNORE INTO security_bans (ip, jail, machine_id, banned_at, last_event_id) "
            "VALUES (?, ?, ?, ?, ?)",
            (ip, jail, machine_id, clean["ts"], row[0] if row else None),
        )
        # A ban that arrives *after* a later unban (out-of-order) would otherwise
        # show up as a phantom "Active Ban". Close it immediately using the
        # earliest unban at-or-after this ban's time.
        later = conn.execute(
            "SELECT MIN(ts) FROM security_events "
            "WHERE event_type = 'unban' AND src_ip = ? AND jail = ? AND machine_id = ? "
            "AND julianday(ts) >= julianday(?)",
            (ip, jail, machine_id, clean["ts"]),
        ).fetchone()
        if later and later[0]:
            conn.execute(
                "UPDATE security_bans SET unbanned_at = ? "
                "WHERE ip = ? AND jail = ? AND machine_id = ? AND banned_at = ? "
                "AND unbanned_at IS NULL",
                (later[0], ip, jail, machine_id, clean["ts"]),
            )
    elif clean["event_type"] == "unban":
        # Only close bans that started at-or-before this unban; never let a
        # replayed old unban close a ban that started after it.
        conn.execute(
            "UPDATE security_bans SET unbanned_at = ? "
            "WHERE ip = ? AND jail = ? AND machine_id = ? AND unbanned_at IS NULL "
            "AND julianday(banned_at) <= julianday(?)",
            (clean["ts"], ip, jail, machine_id, clean["ts"]),
        )
    return True


@router.post("/security/ingest")
async def security_ingest(request: Request):
    """Receive a batch of security events from a remote/local agent.

    Only universal tokens may self-report a registered system name. Per-system
    tokens are bound to their fingerprint's system, regardless of the body.
    """
    token = _authorization(request, bearer_only=True)
    machine_id = await asyncio.to_thread(_resolve_token, token)

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "invalid json")
    events = body.get("events") if isinstance(body, dict) else None
    if not isinstance(events, list):
        raise HTTPException(400, "events must be a list")
    if len(events) > _MAX_BATCH:
        raise HTTPException(400, f"batch too large (max {_MAX_BATCH})")

    if machine_id is None:
        machine_id = body.get("machine_id")
        if not isinstance(machine_id, str) or not machine_id:
            raise HTTPException(400, "machine_id is required")
        if not _is_known_system(machine_id):
            raise HTTPException(401, "unknown machine_id")

    conn = _sec_db()
    accepted = rejected = 0
    try:
        for ev in events:
            if _ingest_one(conn, machine_id, ev):
                accepted += 1
            else:
                rejected += 1
        conn.commit()
    finally:
        conn.close()
    return {"ok": True, "machine_id": machine_id, "accepted": accepted, "rejected": rejected}


MACHINE_LOCATIONS_FILE = Path(os.environ.get(
    "BESZEL_MACHINE_LOCATIONS_FILE", str(PLUGIN_DATA_DIR / "machine_locations.json")))


def _load_machine_locations() -> dict:
    """Manual coordinate overrides: {name-or-id: {lat, lon, city, country}}.

    Takes priority over GeoIP — needed when an agent's host is a loopback/NAT
    address (no public IP to geo-locate) or when dbip mis-geolocates (the host
    IP may be registered to a provider whose IP range is announced from a
    different country than where the server actually sits).
    """
    try:
        data = json.loads(MACHINE_LOCATIONS_FILE.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


@security.get("/machines")
async def security_machines(token: str = Depends(_require_user)):
    """Machine list for the front-end selector, reusing beszel's PB systems table.

    Coordinates come from our centre-side GeoIP (systems.host → mmdb); beszel
    itself stores no location. Falls back to the local machine only if PB is down.
    """
    machines = []
    locations = _load_machine_locations()
    try:
        async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
            response = await client.get(f"{HUB}/api/collections/systems/records?perPage=200",
                                        headers={"Authorization": token})
        response.raise_for_status()
        data = response.json()
        for s in data.get("items", []):
            host = s.get("host", "")
            ip = host.split(":")[0].strip()
            lat = lon = country = city = None
            # Manual coordinate override (matched by system name or id) wins over
            # GeoIP — covers loopback/NAT hosts and dbip mis-geolocation.
            ov = locations.get(s.get("name")) or locations.get(s.get("id"))
            if isinstance(ov, dict):
                lat, lon = ov.get("lat"), ov.get("lon")
                country, city = ov.get("country"), ov.get("city")
            else:
                try:
                    if ipaddress.ip_address(ip).is_global:
                        conn = _sec_db()
                        try:
                            country, city, asn, org, lat, lon = _geoip_lookup(conn, ip)
                            conn.commit()
                        finally:
                            conn.close()
                except ValueError:
                    pass
            machines.append({
                "id": s.get("id"),
                "name": s.get("name"),
                "host": host,
                "status": s.get("status"),
                "country": country, "city": city, "lat": lat, "lon": lon,
            })
    except Exception:
        # PB unreachable → return a degraded marker, NOT a fake "up" machine.
        # status "degraded" + a top-level _error lets the UI show the failure
        # instead of silently presenting a healthy-looking local machine.
        machines = [{
            "id": "local", "name": "local", "host": "", "status": "degraded",
            "country": None, "city": None, "lat": None, "lon": None,
            "_error": "machine list unavailable",
        }]
        return {"items": machines, "_error": "machine list unavailable"}
    return {"items": machines}


router.include_router(security)
