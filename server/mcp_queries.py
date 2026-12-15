"""Bounded, parameterized reads on the centre's events database."""
import base64
import ipaddress
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import AfterValidator, BaseModel, Field

from . import plugin_api
from .mcp_memory import Args, Items, Limit, Note, Short
from .mcp_store import iso


def parse(value: str) -> datetime:
    try:
        dt = datetime.fromisoformat(value)
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    except (ValueError, OverflowError):
        raise ToolError('Expected an ISO 8601 timestamp') from None


def timestamp(value: str) -> str:
    return iso(parse(value))


def address(value: str) -> str:
    ipaddress.ip_address(value)
    return value  # match the original representation retained at ingest


IP = Annotated[Short, AfterValidator(address)]
Time = Annotated[str, AfterValidator(timestamp)]
Hours = Annotated[int, Field(gt=0, le=24*3650)]
Group = Literal['src_ip', 'event_type', 'machine_id', 'jail', 'country', 'asn', 'org', 'uri', 'username']
Metric = Literal['hits', 'rows', 'unique_ips']


class Window(Args):
    since: Short | None = None
    until: Short | None = None
    window_hours: Hours | None = None
    machine: Short | None = None

    def where(self, column='ts', default_hours=None):
        clauses, values = ['1'], []
        if self.since and self.window_hours:
            raise ToolError('Specify either since or window_hours')
        hours = self.window_hours or (None if self.since else default_hours)
        end = parse(self.until) if self.until else datetime.now(UTC)
        start = parse(self.since) if self.since else None
        try:
            if hours:
                start = end - timedelta(hours=hours)
        except OverflowError:
            raise ToolError('Invalid time window') from None
        if start:
            if start > end:
                raise ToolError('since is after until')
            clauses.append(f'julianday({column}) >= julianday(?)')
            values.append(iso(start))
        if self.until or hours or default_hours:
            clauses.append(f'julianday({column}) <= julianday(?)')
            values.append(iso(end))
        for field in ('machine', 'event_type', 'src_ip', 'jail', 'username', 'country', 'asn', 'org', 'ip'):
            if (value := getattr(self, field, None)) is not None:
                clauses.append(('machine_id' if field == 'machine' else field) + ' = ?')
                values.append(value)
        if q := getattr(self, 'q', None):
            clauses.append('(instr(lower(uri), lower(?)) OR instr(lower(ua), lower(?)))')
            values.extend([q, q])
        return ' AND '.join(clauses), values


class Filters(Window):
    event_type: Short | None = None
    src_ip: IP | None = None
    jail: Short | None = None
    username: Short | None = None
    country: Short | None = None
    asn: Short | None = None
    org: Short | None = None
    q: Short | None = None


class Geo(BaseModel):
    country: str | None = None
    city: str | None = None
    asn: str | None = None
    org: str | None = None
    lat: float | None = None
    lon: float | None = None


class Event(Geo):
    id: int
    ts: Time
    machine_id: str
    event_type: str
    src_ip: str
    jail: str | None
    username: str | None
    uri: str | None
    ua: str | None
    raw_excerpt: str | None
    hits: int
    rows: Literal[1] = 1
    burst: bool
    untrusted: Literal[True] = True


def events(db, where, args, limit):
    return [dict(row) for row in db.execute(f'''
        SELECT id,ts,machine_id,event_type,src_ip,jail,username,country,city,asn,org,lat,lon,
               substr(uri,1,200) uri,substr(ua,1,120) ua,substr(raw_excerpt,1,300) raw_excerpt,
               count hits,burst
        FROM security_events WHERE {where} ORDER BY julianday(ts) DESC,id DESC LIMIT ?''', (*args, limit))]


class Page(Items[Event]):
    next_cursor: str | None
    has_more: bool


class SearchEvents(Filters):
    """Newest events first. ISO UTC range inclusive; q matches literal URI/UA substrings. Reuse next_cursor with the same filters."""
    limit: Limit = 50
    cursor: Short | None = None

    def run(self, db):
        where, values = self.where()
        if self.cursor:
            try:
                raw = base64.b64decode(self.cursor, altchars=b'-_', validate=True)
                ts, key = json.loads(raw)
                if not isinstance(ts, str) or type(key) is not int or not 0 < key < 2**63:
                    raise ValueError
                parse(ts)
            except (ValueError, TypeError, ToolError):
                raise ToolError('Invalid cursor') from None
            where += ' AND (julianday(ts), id) < (julianday(?), ?)'
            values.extend([ts, key])
        result = events(db, where, values, self.limit + 1)
        cursor = None
        if len(result) > self.limit:
            result.pop()
            last = result[-1]
            key = json.dumps([last['ts'], last['id']]).encode()
            cursor = base64.urlsafe_b64encode(key).decode()
        return {'items': result, 'next_cursor': cursor, 'has_more': cursor is not None}


class Counts(BaseModel):
    hits: int
    rows: int


class Stats(Counts):
    first_seen: Time | None
    last_seen: Time | None


class GroupStats(Stats, Geo):
    value: str | None
    unique_ips: int
    untrusted: Literal[True] = True


# Ingest normalizes timestamps to UTC before storage. Only identifiers validated
# by Group/Metric literals or fixed internal fragments are interpolated below.
STATS = 'coalesce(sum(count),0) hits,count(*) rows,min(ts) first_seen,max(ts) last_seen'
GEO = 'country,city,asn,org,lat,lon'


def geo(db, ip):
    cached = db.execute(f'SELECT {GEO} FROM geo_cache WHERE ip=?', (ip,)).fetchone()
    if not cached or not any(cached):
        cached = db.execute(f'SELECT {GEO} FROM security_events WHERE src_ip=? ORDER BY julianday(ts) DESC,id DESC LIMIT 1',
                            (ip,)).fetchone()
    return dict(cached) if cached else {}


class Aggregate(Filters):
    """Rank groups by hits, rows or distinct IPs. Default last 24h. q searches URI/UA; times inclusive."""
    group_by: Group
    metric: Metric = 'hits'
    limit: Limit = 20

    def run(self, db):
        where, args = self.where(default_hours=24)
        rows = db.execute(f'''SELECT {self.group_by} value,{STATS},count(DISTINCT src_ip) unique_ips
            FROM security_events WHERE {where} GROUP BY {self.group_by}
            ORDER BY {self.metric} DESC,value LIMIT ?''', (*args, self.limit))
        items = [dict(row) for row in rows]
        if self.group_by == 'src_ip' and items:
            # Batch the cache lookup; ingested events normally have a cache row.
            ips = [item['value'] for item in items]
            placeholders = ','.join('?' for _ in ips)
            cached = db.execute(f'SELECT ip,{GEO} FROM geo_cache WHERE ip IN ({placeholders})', ips)
            by_ip = {r['ip']: dict(r) for r in cached if any(r[1:])}
            for item in items:
                item.update(by_ip.get(item['value']) or geo(db, item['value']))
        elif self.group_by == 'uri':
            for item in items:
                if item['value']:
                    item['value'] = item['value'][:200]
        return {'items': items}


class Bucket(Counts):
    bucket: Time
    total: int
    unique_ips: int
    by_type: dict[str, int]


class Series(BaseModel):
    buckets: list[Bucket]


class Timeseries(Window):
    """Nonempty local calendar buckets, labeled by UTC start. total and by_type use hits. Default last 24h."""
    bucket: Literal['hour', 'day', 'month'] = 'hour'
    event_type: Short | None = None
    tz_offset_min: int = Field(default=480, ge=-840, le=840)

    def run(self, db):
        where, args = self.where(default_hours=24)
        fmt = {'hour': '%Y-%m-%dT%H:00:00', 'day': '%Y-%m-%dT00:00:00', 'month': '%Y-%m-01T00:00:00'}[self.bucket]
        # DISTINCT is over the entire bucket, not the sum of per-type counts.
        rows = db.execute(f'''WITH events AS (
              SELECT strftime(?,ts,?) slot,src_ip,event_type,count FROM security_events WHERE {where}
            ), totals AS (
              SELECT slot,sum(count) hits,count(*) rows,count(DISTINCT src_ip) unique_ips FROM events GROUP BY slot
            ), types AS (SELECT slot,event_type,sum(count) n FROM events GROUP BY slot,event_type)
            SELECT totals.*,event_type,n FROM totals JOIN types USING(slot) ORDER BY slot''',
            (fmt, f'{self.tz_offset_min} minutes', *args))
        buckets = {}
        for row in rows:
            start = parse(row['slot']) - timedelta(minutes=self.tz_offset_min)
            item = buckets.setdefault(row['slot'], dict(bucket=iso(start), total=row['hits'], hits=row['hits'],
                                                        rows=row['rows'], unique_ips=row['unique_ips'], by_type={}))
            item['by_type'][row['event_type']] = row['n']
        return {'buckets': list(buckets.values())}


class Ban(BaseModel):
    ip: str
    jail: str
    machine_id: str
    banned_at: Time
    unbanned_at: Time | None
    ban_count: int
    untrusted: Literal[True] = True


class BanPage(Items[Ban]):
    total: int
    active_count: int


class ListBans(Window):
    """Ban records by banned_at, newest first. Totals reflect all filters before pagination."""
    jail: Short | None = None
    ip: IP | None = None
    active_only: bool = True
    limit: Limit = 50
    offset: int = Field(default=0, ge=0, lt=2**63)

    def run(self, db):
        where, args = self.where('banned_at')
        if self.active_only:
            where += ' AND unbanned_at IS NULL'
        counts = db.execute(f'''SELECT count(*) total,count(*)-count(unbanned_at) active_count
                              FROM security_bans WHERE {where}''', args).fetchone()
        rows = db.execute(f'''SELECT ip,jail,machine_id,banned_at,unbanned_at,ban_count
            FROM security_bans WHERE {where} ORDER BY julianday(banned_at) DESC,id DESC LIMIT ? OFFSET ?''',
            (*args, self.limit, self.offset))
        return dict(counts) | {'items': [dict(r) for r in rows]}


def matching_notes(db, ips):
    """Only exact IPs and containing networks imply a match, never a keyword guess."""
    addresses = {ip: ipaddress.ip_address(ip) for ip in ips}
    matches = {ip: [] for ip in ips}
    if not addresses:
        return matches
    for row in db.execute('SELECT * FROM notes WHERE active=1 ORDER BY id DESC'):
        try:
            network = ipaddress.ip_network(row['target'], strict=False)
        except ValueError:
            continue
        for ip, addr in addresses.items():
            if len(matches[ip]) < 200 and addr in network:
                matches[ip].append(dict(row))
    return matches


class Profile(Stats):
    ip: str
    geo: Geo
    by_type: dict[str, Counts]
    by_machine: dict[str, Counts]
    recent_events: list[Event]
    bans: list[Ban]
    notes: list[Note]
    untrusted: Literal[True] = True


class IPProfile(Args):
    """All-time event totals, cached geo, 20 recent events, latest 200 bans and active IP/CIDR notes."""
    ip: IP

    def run(self, db):
        def breakdown(column):
            rows = db.execute(f'''SELECT {column},sum(count) hits,count(*) rows FROM security_events
                                  WHERE src_ip=? GROUP BY {column}''', (self.ip,))
            return {r[0]: {'hits': r[1], 'rows': r[2]} for r in rows}

        stats = db.execute(f'SELECT {STATS} FROM security_events WHERE src_ip=?', (self.ip,)).fetchone()
        return dict(stats) | dict(ip=self.ip, geo=geo(db, self.ip), by_type=breakdown('event_type'),
            by_machine=breakdown('machine_id'), recent_events=events(db, 'src_ip=?', [self.ip], 20),
            bans=ListBans(ip=self.ip, active_only=False, limit=200).run(db)['items'],
            notes=matching_notes(db, [self.ip])[self.ip])


def stale(now, ts):
    return max(0, round((now - parse(ts)).total_seconds() / 60, 1)) if ts else None


class Machine(BaseModel):
    machine_id: str
    name: str
    host: str | None
    status: str | None
    last_event_ts: Time | None
    stale_minutes: float | None
    hits_24h: int
    rows_24h: int
    untrusted: Literal[True] = True


class Machines(Items[Machine]):
    hub_available: bool


class ListMachines(Args):
    """Fleet-wide Hub systems plus local event sources. Missing Hub metadata is reported, not inferred."""

    def run(self, db):
        # Admin-issued fleet token, not a browser JWT. Only read fixed systems
        # inventory, projecting name/host/status; never pass MCP auth to Hub.
        try:
            records = plugin_api._agent_records(plugin_api._get_token(), 'systems')
            systems = {s['name']: s for s in records}
            available = True
        except Exception:
            systems, available = {}, False
        now = datetime.now(UTC)
        rows = db.execute('''SELECT machine_id,max(ts) latest,
            sum(CASE WHEN julianday(ts) >= julianday(?) THEN count ELSE 0 END) hits,
            sum(julianday(ts) >= julianday(?)) rows FROM security_events GROUP BY machine_id''',
            (iso(now - timedelta(days=1)),)*2)
        stats = {r['machine_id']: r for r in rows}
        items = []
        for name in sorted(systems.keys() | stats.keys()):
            system, r = systems.get(name, {}), stats.get(name)
            ts = r['latest'] if r else None
            items.append(dict(machine_id=name, name=name, host=system.get('host'), status=system.get('status'),
                              last_event_ts=ts, stale_minutes=stale(now, ts), hits_24h=r['hits'] if r else 0,
                              rows_24h=r['rows'] if r else 0))
        return {'hub_available': available, 'items': items}
