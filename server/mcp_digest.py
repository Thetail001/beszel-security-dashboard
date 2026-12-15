"""One-window view for routine triage; gap means no historical ban on that machine."""
from datetime import UTC, datetime, timedelta
from typing import Literal

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, Field

from .mcp_memory import Args, Short
from .mcp_queries import Counts, Event, Hours, STATS, Stats, Time, events, matching_notes, parse, stale
from .mcp_store import iso


class Panel(BaseModel):
    freshness: Time | None
    stale_minutes: float | None
    stale_warning: bool


class Source(Counts):
    machine_id: str
    last_event: Time


class ByType(Counts):
    event_type: str
    ips: int


class IPStats(Stats):
    src_ip: str
    types: str
    country: str | None


class TopIP(IPStats):
    machines: str
    has_note: bool


class Gap(IPStats):
    machine_id: str
    ban_records: Literal[0]


class Bans(BaseModel):
    machine_id: str
    jail: str
    bans: int
    ips: int


class Digest(BaseModel):
    generated_at: Time
    window_start: Time
    window_end: Time
    panel: Panel
    machines: list[Source]
    events_by_type: list[ByType]
    top_ips: list[TopIP]
    bans: list[Bans]
    gap_candidates: list[Gap]
    notable_events: list[Event]
    untrusted: Literal[True] = True


class SecurityDigest(Args):
    """Start here. Default 24h, or since (ISO). Gaps are per machine, excluding any prior ban. Notes match IP/CIDR."""
    window_hours: Hours = 24
    since: Short | None = None
    gap_threshold: int = Field(default=5, ge=1, lt=2**63)

    def run(self, db):
        if self.since and 'window_hours' in self.model_fields_set:
            raise ToolError('Specify either since or window_hours')
        now = datetime.now(UTC)
        start = parse(self.since) if self.since else now - timedelta(hours=self.window_hours)
        if start > now:
            raise ToolError('since is in the future')
        window = iso(start), iso(now)
        where = 'julianday(ts) BETWEEN julianday(?) AND julianday(?)'
        latest = db.execute('SELECT ts FROM security_events ORDER BY julianday(ts) DESC LIMIT 1').fetchone()
        freshness = latest[0] if latest else None
        minutes = stale(now, freshness)

        def query(sql, *extra):
            return [dict(row) for row in db.execute(sql, window + extra)]

        machines = query(f'''SELECT machine_id,count(*) rows,sum(count) hits,max(ts) last_event
            FROM security_events WHERE {where} GROUP BY machine_id ORDER BY hits DESC,machine_id''')
        types = query(f'''SELECT event_type,sum(count) hits,count(*) rows,count(DISTINCT src_ip) ips
            FROM security_events WHERE {where} GROUP BY event_type ORDER BY hits DESC,event_type''')
        top = query(f'''SELECT src_ip,{STATS},group_concat(DISTINCT machine_id) machines,
            group_concat(DISTINCT event_type) types,max(country) country FROM security_events
            WHERE {where} GROUP BY src_ip ORDER BY hits DESC,src_ip LIMIT 25''')
        notes = matching_notes(db, [row['src_ip'] for row in top])
        for row in top:
            row['has_note'] = bool(notes[row['src_ip']])
        bans = query('''SELECT machine_id,jail,count(*) bans,count(DISTINCT ip) ips FROM security_bans
            WHERE julianday(banned_at) BETWEEN julianday(?) AND julianday(?)
            GROUP BY machine_id,jail ORDER BY machine_id,bans DESC''')
        gaps = query(f'''SELECT src_ip,machine_id,{STATS},group_concat(DISTINCT event_type) types,
            max(country) country,0 ban_records FROM security_events e WHERE {where}
            GROUP BY src_ip,machine_id HAVING hits>=? AND NOT EXISTS (
                SELECT 1 FROM security_bans b WHERE b.ip=e.src_ip AND b.machine_id=e.machine_id)
            ORDER BY hits DESC,src_ip,machine_id LIMIT 30''', self.gap_threshold)
        notable = events(db, where + " AND event_type IN ('attack','auth_success','exploit','webshell','cve')", window, 20)
        return dict(generated_at=window[1], window_start=window[0], window_end=window[1],
                    panel=dict(freshness=freshness, stale_minutes=minutes,
                               stale_warning=minutes is not None and minutes > 120),
                    machines=machines, events_by_type=types, top_ips=top, bans=bans,
                    gap_candidates=gaps, notable_events=notable)
