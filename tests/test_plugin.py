"""server/plugin_api.py 的回归测试。

覆盖审阅报告的核心正确性问题：幂等键跨机器隔离（P1-6）、封禁重放/乱序安全
（P1-4）、ban last_event_id 跨机器串引用（P2-9）。用临时 SQLite + mock GeoIP，
不碰生产库。
"""
import atexit
import asyncio
import io
import json
import math
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import httpx

# R5 一次性沙箱目录：所有测试用 mktemp 之后都把根目录记到这里，
# 进程退出时统一 shutil.rmtree，避免 CI/开发机 tmp 无限增长。
_CLEANUP_DIRS: list[Path] = []
atexit.register(lambda: [shutil.rmtree(d, ignore_errors=True) for d in _CLEANUP_DIRS])


def _tmpdir() -> Path:
    d = Path(tempfile.mkdtemp())
    _CLEANUP_DIRS.append(d)
    return d

# 隔离配置：迁移只用临时库，禁用后台 worker，禁止访问真实 Hub。
_TEST_TMP = Path(tempfile.mkdtemp())
atexit.register(lambda: shutil.rmtree(_TEST_TMP, ignore_errors=True))
os.environ["BESZEL_PLUGIN_DATA_DIR"] = str(_TEST_TMP)
os.environ["BESZEL_SEC_DB"] = str(_TEST_TMP / "security-events.db")
os.environ["BESZEL_DISABLE_BACKGROUND"] = "1"

os.environ["BESZEL_HUB_URL"] = "http://hub.invalid"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
from server import plugin_api  # noqa: E402
from server.app import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
import security_collector as sc  # noqa: E402


def make_conn():
    conn = sqlite3.connect(":memory:")
    unittest.addModuleCleanup(conn.close)
    conn.row_factory = sqlite3.Row
    conn.executescript(plugin_api._SEC_SCHEMA)
    return conn


def ago(minutes: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()


def make_event(event_type, src_ip, ts, event_id, jail=None, count=1):
    return {
        "ts": ts, "event_type": event_type, "src_ip": src_ip,
        "jail": jail, "event_id": event_id, "count": count,
        "uri": None, "ua": None, "username": None, "raw_excerpt": None,
    }


def no_geo():
    return patch.object(plugin_api, "_geoip_lookup", return_value=(None,) * 6)


API = "/api/plugins/beszel"


class TestStandalone(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(plugin_api._read_expiry, clear=True))
        self.client = self.enterContext(TestClient(app))
        self.requests = []
        self.reply = httpx.Response(401)
        transport = httpx.MockTransport(self.hub)
        real_client = httpx.AsyncClient
        self.enterContext(patch.object(httpx, "AsyncClient", lambda **kw: real_client(transport=transport, **kw)))
        self.internal_login = self.enterContext(patch.object(plugin_api, "_get_token", return_value="internal"))
        self.urlopen = self.enterContext(patch.object(plugin_api.urllib.request, "urlopen", side_effect=AssertionError))

    def hub(self, request):
        self.requests.append(request)
        return self.reply

    def test_app_pings(self):
        for path in ("/ping", API + "/ping"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.json()["ok"])

    def test_no_auto_auth(self):
        self.assertEqual(self.client.get(API + "/auto-auth").status_code, 404)

    def test_pb_passthrough(self):
        path = "/api/collections/users/auth-with-password"
        response = self.client.post(API + "/pb" + path, json={})
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("authorization", self.requests[0].headers)
        self.assertEqual(self.requests[0].url.path, path)
        self.reply = httpx.Response(200, json={})
        self.client.get(API + "/pb/api/beszel/info?a=b", headers={"Authorization": "browser"})
        self.assertEqual(self.requests[1].headers["Authorization"], "browser")
        self.assertEqual(self.requests[1].url.query, b"a=b")
        self.internal_login.assert_not_called()

    def test_security_requires_token(self):
        for path in ("events", "attackers", "bans/current", "bans/export", "stats/summary",
                     "stats/timeseries", "export", "ip/192.0.2.1", "machines", "rotate", "ingest"):
            with self.subTest(path=path):
                method = "POST" if path in ("rotate", "ingest") else "GET"
                response = self.client.request(method, API + "/security/" + path)
                self.assertEqual(response.status_code, 401)
        for method, suffix in (("GET", ""), ("POST", ""), ("POST", "/tokens"), ("POST", "/tokens/1/revoke")):
            with self.subTest(method=method, suffix=suffix):
                response = self.client.request(method, API + "/security/mcp" + suffix, json={})
                self.assertEqual(response.status_code, 401)
        self.assertFalse(self.requests)
        self.internal_login.assert_not_called()

    def user_reply(self, role, collection="users"):
        self.reply = httpx.Response(200, json={
            "record": {"id": "u1", "collectionName": collection, "role": role}, "token": "refreshed",
        })

    def test_refresh_cached_per_token_but_never_for_rotate(self):
        headers = {"Authorization": "reader"}
        path = API + "/security/events"
        self.user_reply("user")
        self.assertEqual(self.client.get(path, headers=headers).status_code, 200)
        self.assertEqual(self.client.get(path, headers=headers).status_code, 200)
        self.assertEqual(len(self.requests), 1)
        request = self.requests[0]
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.url.path, "/api/collections/users/auth-refresh")
        self.assertEqual(request.headers["Authorization"], "reader")
        self.reply = httpx.Response(401)
        self.assertEqual(self.client.get(path, headers={"Authorization": "other"}).status_code, 401)
        self.assertEqual(self.client.post(API + "/security/rotate", headers=headers).status_code, 401)
        self.assertEqual(self.client.get(path, headers=headers).status_code, 401)

    def test_rotate_requires_live_admin_role(self):
        for role, expected in (("readonly", 403), ("user", 403), ("admin", 200), ("user", 403)):
            with self.subTest(role=role):
                self.user_reply(role)
                r = self.client.post(API + "/security/rotate?role=admin", headers={"Authorization": "Bearer operator"})
                self.assertEqual(r.status_code, expected)
                self.assertEqual(self.requests[-1].headers["Authorization"], "operator")

    def test_refresh_fails_closed(self):
        path = API + "/security/export"
        headers = {"Authorization": "untrusted"}
        self.user_reply("admin", "_superusers")
        self.assertEqual(self.client.get(path, headers=headers).status_code, 401)
        self.user_reply("unknown")
        self.assertEqual(self.client.get(path, headers=headers).status_code, 403)
        self.reply = httpx.Response(503)
        self.assertEqual(self.client.get(path, headers=headers).status_code, 502)
        self.reply = httpx.Response(200, text="not json")
        self.assertEqual(self.client.get(path, headers=headers).status_code, 502)
        self.reply = httpx.Response(200, json={"record": {"id": "u1", "collectionName": "users", "role": "admin"}})
        self.assertEqual(self.client.get(path, headers=headers).status_code, 401)

    def test_machines_keeps_user_visibility(self):
        self.user_reply("readonly")
        r = self.client.get(API + "/security/machines", headers={"Authorization": "viewer"})
        self.assertEqual(r.status_code, 200)
        self.internal_login.assert_not_called()
        self.assertEqual(self.requests[-1].url.path, "/api/collections/systems/records")
        self.assertEqual(self.requests[-1].headers["Authorization"], "viewer")

    def test_expired_read_cache_does_not_authorize(self):
        self.user_reply("readonly")
        path = API + "/security/events"
        headers = {"Authorization": "expires"}
        with patch.object(plugin_api, "_USER_TTL", 0):
            self.assertEqual(self.client.get(path, headers=headers).status_code, 200)
        self.reply = httpx.Response(401)
        self.assertEqual(self.client.get(path, headers=headers).status_code, 401)

    def ingest(self, authorization, machine="B"):
        return self.client.post(API + "/security/ingest", headers={"Authorization": authorization},
                                json={"machine_id": machine, "events": []})

    def test_ingest_separate_bearer_auth(self):
        with patch.dict(plugin_api._beszel_auth_cache, ts=time.time(), systems={"A", "B"},
                        universal_tokens={"shared"}, per_system={"one": "A", "shared": "A"}):
            for value in ("one", "Basic one", "Bearer missing", "Bearer one extra"):
                self.assertEqual(self.ingest(value).status_code, 401)
            self.assertEqual(self.ingest("Bearer shared", "unknown").status_code, 401)
            self.assertEqual(self.ingest("Bearer shared", "").status_code, 400)
            self.assertEqual(self.ingest("Bearer shared").json()["machine_id"], "B")
            self.assertEqual(self.ingest("Bearer one").json()["machine_id"], "A")
            self.assertFalse(self.requests)

    def test_ingest_name_is_not_a_privilege_marker(self):
        with patch.dict(plugin_api._beszel_auth_cache, ts=time.time(), systems={"B", "authenticated-agent"},
                        per_system={"one": "authenticated-agent"}):
            r = self.ingest("Bearer one")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["machine_id"], "authenticated-agent")

    def test_ingest_stale_cache_fails_closed(self):
        with patch.dict(plugin_api._beszel_auth_cache, ts=0, systems={"B"}, universal_tokens={"shared"}):
            self.assertEqual(self.ingest("Bearer shared").status_code, 401)
            self.internal_login.assert_called_once()

    def test_ingest_refresh_excludes_shared_and_ambiguous_fingerprints(self):
        def page(*items, pages=1):
            return io.BytesIO(json.dumps({"items": items, "totalPages": pages}).encode())

        def fingerprint(value, name):
            return {"token": value, "expand": {"system": {"name": name}}}

        self.urlopen.side_effect = [
            page({"token": "another"}, pages=2), page({"token": "shared"}, pages=2),
            page({"name": "A"}, {"name": "B"}),
            page(fingerprint("one", "A"), fingerprint("shared", "A"), fingerprint("shared", "B"),
                 fingerprint("ambiguous", "A"), fingerprint("ambiguous", "B")),
        ]
        with patch.dict(plugin_api._beszel_auth_cache, ts=0):
            self.assertEqual(self.ingest("Bearer shared").json()["machine_id"], "B")
            self.assertEqual(self.ingest("Bearer one").json()["machine_id"], "A")
            self.assertEqual(self.ingest("Bearer ambiguous").status_code, 401)
            self.assertEqual(plugin_api._beszel_auth_cache["per_system"], {"one": "A"})


class TestIdempotency(unittest.TestCase):
    """P1-6: 幂等键按机器隔离——两台机器相同 event_id 不互相覆盖。"""

    def test_cross_machine_event_id_isolated(self):
        conn = make_conn()
        ev = make_event("scan", "1.2.3.4", ago(10), "shared-id", count=10)
        with no_geo():
            plugin_api._ingest_one(conn, "A", ev)
            plugin_api._ingest_one(conn, "B", ev)
        rows = conn.execute(
            "SELECT machine_id, count FROM security_events WHERE event_id='shared-id' ORDER BY machine_id"
        ).fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual([r["machine_id"] for r in rows], ["A", "B"])
        self.assertEqual([r["count"] for r in rows], [10, 10])


class TestBanOrdering(unittest.TestCase):
    """P1-4: 重放旧 unban 不闭合新 ban。"""

    def test_replayed_old_unban_does_not_close_new_ban(self):
        conn = make_conn()
        with no_geo():
            plugin_api._ingest_one(conn, "A", make_event("ban", "1.2.3.4", ago(12), "ban1", jail="sshd"))
            plugin_api._ingest_one(conn, "A", make_event("unban", "1.2.3.4", ago(11), "unban1", jail="sshd"))
            plugin_api._ingest_one(conn, "A", make_event("ban", "1.2.3.4", ago(10), "ban2", jail="sshd"))
            # 重放旧 unban（ago(11)）不该闭合新 ban（ago(10)）
            plugin_api._ingest_one(conn, "A", make_event("unban", "1.2.3.4", ago(11), "unban1", jail="sshd"))
        active = conn.execute("SELECT COUNT(*) FROM security_bans WHERE unbanned_at IS NULL").fetchone()[0]
        self.assertEqual(active, 1)


class TestBanForeignRef(unittest.TestCase):
    """P2-9: ban 的 last_event_id 指向自己机器的事件，不跨机器串引用。"""

    def test_ban_references_own_machine_event(self):
        conn = make_conn()
        with no_geo():
            plugin_api._ingest_one(conn, "A", make_event("ban", "1.2.3.4", ago(10), "shared", jail="sshd"))
            plugin_api._ingest_one(conn, "B", make_event("ban", "1.2.3.4", ago(10), "shared", jail="sshd"))
        for r in conn.execute(
            "SELECT b.machine_id AS ban_machine, e.machine_id AS ref_machine "
            "FROM security_bans b JOIN security_events e ON b.last_event_id = e.id"
        ):
            self.assertEqual(r["ban_machine"], r["ref_machine"])


class TestLateIntakeAcrossRuns(unittest.TestCase):
    """R5-02：停止后直写缓冲的 :x 序号带运行实例标识——同分钟两次运行
    各自迟到落盘后，经真实中心入库函数总计数不丢。"""

    def test_same_minute_two_runs_keep_counts(self):
        conn = make_conn()
        ev = {"ts": ago(1), "event_type": "scan", "src_ip": "1.2.3.4",
              "raw_excerpt": "x", "jail": None, "uri": None, "ua": None,
              "username": None}
        ids = []
        for _run in range(2):  # 同分钟内两次运行
            d = _tmpdir()
            p = sc.Pusher("http://x", "tok", "A", d / "buf.jsonl", 30)
            p.flush_all()  # 进入 stopping
            p.add(dict(ev))
            import json as _json
            line = (d / "buf.jsonl").read_text().strip()
            ids.append(_json.loads(line)["event_id"])
        self.assertNotEqual(ids[0], ids[1])  # 两次运行的 ID 不同
        with no_geo():
            for eid in ids:
                self.assertTrue(plugin_api._ingest_one(conn, "A", {
                    **ev, "event_id": eid, "count": 1}))
        total = conn.execute(
            "SELECT SUM(count) FROM security_events WHERE machine_id='A'"
        ).fetchone()[0]
        self.assertEqual(total, 2)  # 中心 MAX 合并不吞第二条


class TestSchemaMigration(unittest.TestCase):
    """P1-6/R3-07: 真跑迁移——旧单列 event_id 索引升级为 (machine_id, event_id)
    复合索引。走生产代码的同一迁移入口（_sec_db），迁移实现被删掉时此测试必须红。"""

    def test_migration_rebuilds_composite_index(self):
        db = _TEST_TMP / "migration-old.db"
        if db.exists():
            db.unlink()
        # 旧库：完整 schema，但 event_id 索引是升级前的单列唯一索引
        conn = sqlite3.connect(str(db))
        conn.executescript(plugin_api._SEC_SCHEMA)
        conn.execute("DROP INDEX idx_events_event_id")
        conn.execute("CREATE UNIQUE INDEX idx_events_event_id ON security_events(event_id)")
        # 升级前已有数据，迁移后必须保留
        conn.execute(
            "INSERT INTO security_events (ts, machine_id, event_type, src_ip, event_id, count) "
            "VALUES ('2026-09-01T00:00:00+00:00', 'A', 'scan', '1.2.3.4', 'pre-migration', 5)"
        )
        conn.commit()
        idx_before = [r[2] for r in conn.execute(
            "PRAGMA index_info(idx_events_event_id)").fetchall()]
        conn.close()
        self.assertEqual(idx_before, ["event_id"])  # 前置：确实是旧单列索引

        # 经生产代码使用的同一迁移入口升级
        with patch.object(plugin_api, "SEC_DB", db):
            mig = plugin_api._sec_db()
        try:
            idx_cols = [r[2] for r in mig.execute(
                "PRAGMA index_info(idx_events_event_id)").fetchall()]
            self.assertEqual(idx_cols, ["machine_id", "event_id"])  # 迁移成复合索引
            # 升级前的记录保留
            row = mig.execute(
                "SELECT machine_id, count FROM security_events WHERE event_id='pre-migration'"
            ).fetchone()
            self.assertEqual((row[0], row[1]), ("A", 5))
            # 迁移后两台机器相同 event_id 均可写入（跨机器隔离语义成立）
            for m in ("A", "B"):
                mig.execute(
                    "INSERT INTO security_events (ts, machine_id, event_type, src_ip, event_id, count) "
                    "VALUES ('2026-09-07T00:00:00+00:00', ?, 'scan', '5.6.7.8', 'shared', 1)", (m,))
            mig.commit()
            n = mig.execute(
                "SELECT COUNT(*) FROM security_events WHERE event_id='shared'").fetchone()[0]
            self.assertEqual(n, 2)
        finally:
            mig.close()


if __name__ == "__main__":
    unittest.main()


class TestValidateEventHardening(unittest.TestCase):
    """审阅 P1-1：畸形输入返回 None（拒单条），绝不抛异常（否则整批回滚）。"""

    def test_unhashable_event_type(self):
        ev = make_event(["ban"], "1.2.3.4", ago(10), "x")
        self.assertIsNone(plugin_api._validate_event(ev))

    def test_infinite_and_nan_count(self):
        ev = make_event("scan", "1.2.3.4", ago(10), "x")
        ev["count"] = math.inf  # type: ignore[dict-item] 畸形输入注入
        self.assertIsNone(plugin_api._validate_event(ev))
        ev["count"] = math.nan  # type: ignore[dict-item]
        self.assertIsNone(plugin_api._validate_event(ev))

    def test_ancient_timestamp_overflow(self):
        ev = make_event("scan", "1.2.3.4", "0001-01-01T00:00:00+14:00", "x")
        self.assertIsNone(plugin_api._validate_event(ev))

    def test_90d_boundary(self):
        # 审阅 P2-6：90 天以内可收（rotate 保留边界），超 90 天必须拒——
        # 与 rotate 的 DELETE ... < now-90d 对齐，先收后删毫无意义。
        ok = make_event("scan", "1.2.3.4", (datetime.now(timezone.utc) - timedelta(days=89, hours=23)).isoformat(), "x")
        self.assertIsNotNone(plugin_api._validate_event(ok))
        old = make_event("scan", "1.2.3.4", (datetime.now(timezone.utc) - timedelta(days=90, seconds=1)).isoformat(), "x")
        self.assertIsNone(plugin_api._validate_event(old))


class TestFail2banMillisecond(unittest.TestCase):
    """审阅 P1-2：fail2ban 毫秒必须入库，同秒 Unban(.100)→Ban(.900) 不冤杀。"""

    def test_collector_keeps_milliseconds(self):
        ev = sc.parse_f2b_line("2026-09-07 12:00:00,123 fail2ban.actions [1]: NOTICE [sshd] Ban 1.2.3.4")
        self.assertIsNotNone(ev)
        self.assertEqual(datetime.fromisoformat(ev["ts"]).microsecond, 123000)
        # 整秒日志输出格式与历史数据一致（小数省略）
        ev0 = sc.parse_f2b_line("2026-09-07 12:00:00,000 fail2ban.actions [1]: NOTICE [sshd] Ban 1.2.3.4")
        self.assertNotIn(".", ev0["ts"].replace("+00:00", ""))
        # 同秒内 .100 早于 .900（字符串序 = 时间序）
        u = sc.parse_f2b_line("2026-09-07 12:00:00,100 fail2ban.actions [1]: NOTICE [sshd] Unban 1.2.3.4")
        b = sc.parse_f2b_line("2026-09-07 12:00:00,900 fail2ban.actions [1]: NOTICE [sshd] Ban 1.2.3.4")
        self.assertLess(u["ts"], b["ts"])

    def test_center_does_not_phantom_close_same_second_ban(self):
        base = datetime.now(timezone.utc) - timedelta(minutes=5)
        conn = make_conn()
        with no_geo():
            plugin_api._ingest_one(conn, "A", make_event("unban", "1.2.3.4", base.replace(microsecond=100000).isoformat(), "u1", jail="sshd"))
            plugin_api._ingest_one(conn, "A", make_event("ban", "1.2.3.4", base.replace(microsecond=900000).isoformat(), "b1", jail="sshd"))
        active = conn.execute("SELECT COUNT(*) FROM security_bans WHERE unbanned_at IS NULL").fetchone()[0]
        self.assertEqual(active, 1)


class TestLazyGeoCommit(unittest.TestCase):
    """审阅 P2-5：ip 档案懒富化的 geo_cache 写入必须提交，否则每次重复查库。"""

    def test_enrichment_row_persists_and_counts_up(self):
        # 真实 _geoip_lookup：测试目录无 mmdb → 写 NULL 行，但行必须真正落库。
        r1 = asyncio.run(plugin_api.security_ip_profile("9.9.9.9"))
        self.assertIsNotNone(r1["geo"])
        conn = sqlite3.connect(os.environ["BESZEL_SEC_DB"])
        n1 = conn.execute("SELECT query_count FROM geo_cache WHERE ip='9.9.9.9'").fetchone()
        conn.close()
        self.assertIsNotNone(n1)  # close 时未被回滚
        asyncio.run(plugin_api.security_ip_profile("9.9.9.9"))
        conn = sqlite3.connect(os.environ["BESZEL_SEC_DB"])
        n2 = conn.execute("SELECT query_count FROM geo_cache WHERE ip='9.9.9.9'").fetchone()
        conn.close()
        self.assertEqual(n2[0], n1[0] + 1)  # 已提交才会递增；未提交永远停在 1


class TestSurrogateIsolation(unittest.TestCase):
    """审阅 R2-01：孤立 surrogate（JSON "\\ud800"）拒单条，同批有效事件不受影响。"""

    FIELDS = ["event_id", "jail", "uri", "ua", "username", "raw_excerpt"]

    def test_each_text_field_rejected_without_raising(self):
        for field in self.FIELDS:
            conn = make_conn()
            events = [
                make_event("scan", "8.8.8.8", ago(10), f"good-a-{field}"),
                make_event("scan", "8.8.8.8", ago(10), f"bad-{field}"),
                make_event("scan", "8.8.8.8", ago(10), f"good-b-{field}"),
            ]
            if field == "event_id":
                events[1]["event_id"] = "\ud800"
            else:
                events[1][field] = "\ud800"
            stored = []
            with no_geo():
                for ev in events:  # 任何字段抛异常都会让本用例 error（而非 fail）
                    if plugin_api._ingest_one(conn, "A", ev):
                        stored.append(ev["event_id"])
            self.assertEqual(sorted(stored), sorted([f"good-a-{field}", f"good-b-{field}"]), field)

    def test_utf8_text_accepted(self):
        # 合法中文/emoji 不得误伤
        conn = make_conn()
        ev = make_event("scan", "8.8.8.8", ago(10), "utf8-ok")
        ev["uri"] = "/搜索?q=🔥"
        ev["username"] = "管理员"
        ev["raw_excerpt"] = "Failed password for 管理员 from 8.8.8.8"
        with no_geo():
            self.assertTrue(plugin_api._ingest_one(conn, "A", ev))
        row = conn.execute("SELECT uri, username FROM security_events WHERE event_id='utf8-ok'").fetchone()
        self.assertEqual(row["username"], "管理员")
