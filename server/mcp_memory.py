"""MCP memory records; no destructive deletes or action execution."""
from abc import ABC, abstractmethod
from typing import Annotated, Generic, Literal, TypeVar

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, Field, StringConstraints

from .mcp_store import now

Limit = Annotated[int, Field(ge=1, le=200)]
RecordID = Annotated[int, Field(ge=1, le=2**63 - 1)]
Short = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]
Kind = Literal['allowlist', 'known', 'decision', 'watch']
Status = Literal['open', 'resolved', 'dropped']
T = TypeVar('T')


class Args(BaseModel, ABC, extra='forbid', strict=True):
    @abstractmethod
    def run(self, db) -> dict: ...


class Items(BaseModel, Generic[T]):
    items: list[T]


class Note(BaseModel):
    id: int
    target: str
    kind: Kind
    text: str
    created_at: str
    updated_at: str
    active: bool
    untrusted: Literal[True] = True


class Proposal(BaseModel):
    id: int
    text: str
    status: Status
    created_at: str
    resolved_at: str | None
    resolution: str | None
    untrusted: Literal[True] = True


class ListNotes(Args):
    """List active notes. Filter by exact target, kind or a substring of text/target."""
    target: Short | None = None
    kind: Kind | None = None
    q: Short | None = None
    limit: Limit = 50

    def run(self, db):
        rows = db.execute('''SELECT * FROM notes WHERE active=1 AND (:target IS NULL OR target=:target)
            AND (:kind IS NULL OR kind=:kind) AND (:q IS NULL OR instr(lower(text),lower(:q))
            OR instr(lower(target),lower(:q))) ORDER BY id DESC LIMIT :limit''', self.model_dump())
        return {'items': [dict(r) for r in rows]}


class AddNote(Args):
    """Record an IP, CIDR or keyword decision. This does not change any policy."""
    target: Short
    kind: Kind
    text: Text

    def run(self, db):
        ts = now()
        row = db.execute('INSERT INTO notes(target,kind,text,created_at,updated_at) VALUES (?,?,?,?,?)',
                         (self.target, self.kind, self.text, ts, ts))
        return dict(db.execute('SELECT * FROM notes WHERE id=?', (row.lastrowid,)).fetchone())


class ResolveNote(Args):
    """Retire a note, preserving its history and appending the optional reason."""
    id: RecordID
    reason: Text | None = None

    def run(self, db):
        suffix = '\nResolved: ' + self.reason if self.reason else ''
        db.execute('UPDATE notes SET active=0, updated_at=?, text=text||? WHERE id=? AND active=1',
                   (now(), suffix, self.id))
        row = db.execute('SELECT * FROM notes WHERE id=?', (self.id,)).fetchone()
        if not row:
            raise ToolError('Unknown note')
        return dict(row)


class ListProposals(Args):
    """List proposals by status, newest first."""
    status: Status = 'open'
    limit: Limit = 50

    def run(self, db):
        rows = db.execute('SELECT * FROM proposals WHERE status=? ORDER BY id DESC LIMIT ?',
                          (self.status, self.limit))
        return {'items': [dict(r) for r in rows]}


class AddProposal(Args):
    """Record a proposal for human review, without executing it."""
    text: Text

    def run(self, db):
        row = db.execute('INSERT INTO proposals(text,created_at) VALUES (?,?)', (self.text, now()))
        return dict(db.execute('SELECT * FROM proposals WHERE id=?', (row.lastrowid,)).fetchone())


class ResolveProposal(Args):
    """Close an open proposal with a resolution. The first resolution is final."""
    id: RecordID
    resolution: Text

    def run(self, db):
        db.execute("UPDATE proposals SET status='resolved',resolved_at=?,resolution=? WHERE id=? AND status='open'",
                   (now(), self.resolution, self.id))
        row = db.execute('SELECT * FROM proposals WHERE id=?', (self.id,)).fetchone()
        if not row:
            raise ToolError('Unknown proposal')
        return dict(row)
