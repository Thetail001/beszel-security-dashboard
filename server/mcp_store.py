"""MCP control plane. Only freshly verified Hub admins can manage fleet tokens."""
import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from pydantic import BaseModel, Field, StrictBool, StringConstraints

from . import plugin_api


@contextmanager
def database():
    # The app lifespan has already migrated the events DB. Don't re-run DDL
    # or open a second connection inside an MCP tool transaction.
    with closing(sqlite3.connect(plugin_api.SEC_DB)) as db, db:
        db.row_factory = sqlite3.Row
        yield db


def migrate():
    with database() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT OR IGNORE INTO settings VALUES ('mcp_enabled','0');
        CREATE TABLE IF NOT EXISTS notes(
            id INTEGER PRIMARY KEY, target TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('allowlist','known','decision','watch')),
            text TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        );
        CREATE INDEX IF NOT EXISTS idx_notes_target ON notes(target,active);
        CREATE TABLE IF NOT EXISTS proposals(
            id INTEGER PRIMARY KEY, text TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','resolved','dropped')),
            created_at TEXT NOT NULL, resolved_at TEXT, resolution TEXT
        );
        CREATE TABLE IF NOT EXISTS mcp_tokens(
            id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, token_hash TEXT UNIQUE NOT NULL,
            scopes TEXT NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT, revoked_at TEXT
        );
        CREATE TABLE IF NOT EXISTS mcp_audit(
            id INTEGER PRIMARY KEY, ts TEXT NOT NULL, token_name TEXT NOT NULL, tool TEXT NOT NULL,
            args_digest TEXT NOT NULL, ok INTEGER NOT NULL, duration_ms INTEGER NOT NULL
        );
        """)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace('+00:00', 'Z')


def now():
    return iso(datetime.now(UTC))


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def veto():
    return os.getenv('BESZEL_MCP_ENABLED', '').strip().lower() in {'0', 'false', 'off', 'no'}


def enabled(db):
    row = db.execute("SELECT value FROM settings WHERE key='mcp_enabled'").fetchone()
    return not veto() and bool(row and row[0] == '1')


async def require_admin(request: Request, response: Response):
    response.headers['Cache-Control'] = 'no-store'
    if await plugin_api._refresh_role(plugin_api._authorization(request)) != 'admin':
        raise HTTPException(403, 'admin required')


admin = APIRouter(prefix='/security/mcp', dependencies=[Depends(require_admin)])


class Settings(BaseModel, extra='forbid'):
    enabled: StrictBool


class TokenSpec(BaseModel, extra='forbid'):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
    scopes: set[Literal['read', 'ops']] = Field(default={'read'}, min_length=1)


@admin.get('')
def settings():
    with database() as db:
        tokens = [dict(row) | {'scopes': json.loads(row['scopes'])} for row in db.execute(
            'SELECT id,name,scopes,created_at,last_used_at,revoked_at FROM mcp_tokens ORDER BY id DESC')]
        return {'enabled': enabled(db), 'locked': veto(), 'tokens': tokens}


@admin.post('')
def configure(spec: Settings):
    with database() as db:
        # Don't queue an unexpected enable for the next env change.
        db.execute("UPDATE settings SET value=? WHERE key='mcp_enabled'", ('1' if spec.enabled and not veto() else '0',))
        return {'enabled': enabled(db), 'locked': veto()}


@admin.post('/tokens')
def issue(spec: TokenSpec):
    token = secrets.token_urlsafe(32)
    with database() as db:
        try:
            row = db.execute('INSERT INTO mcp_tokens(name,token_hash,scopes,created_at) VALUES (?,?,?,?)',
                             (spec.name, digest(token), json.dumps(sorted(spec.scopes)), now()))
        except sqlite3.IntegrityError:
            raise HTTPException(409, 'Choose a unique token name') from None
        return {'id': row.lastrowid, 'token': token}


@admin.post('/tokens/{token_id}/revoke')
def revoke(token_id: Annotated[int, Path(ge=1, lt=2**63)]):
    with database() as db:
        row = db.execute('UPDATE mcp_tokens SET revoked_at=coalesce(revoked_at,?) WHERE id=?', (now(), token_id))
        if not row.rowcount:
            raise HTTPException(404, 'Unknown token')
        return {'ok': True}
