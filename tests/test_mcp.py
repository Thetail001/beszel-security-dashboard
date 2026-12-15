"""Streamable HTTP against the actual ASGI app, isolated DB, no network."""
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient


ADMIN = '/api/plugins/beszel/security/mcp'
USER = {'Authorization': 'browser'}


class TestMCP(unittest.TestCase):
    def setUp(self):
        # Don't preempt test_plugin's module-level isolation during discovery.
        from server import plugin_api
        from server.app import app

        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(tmp) / 'security-events.db'
        self.enterContext(patch.object(plugin_api, 'SEC_DB', self.path))
        self.enterContext(patch.object(plugin_api, '_DISABLE_BACKGROUND', True))
        self.enterContext(patch.dict(os.environ, BESZEL_MCP_ENABLED='1'))
        self.role = self.enterContext(patch.object(plugin_api, '_refresh_role', return_value='admin'))
        self.enterContext(patch.object(plugin_api, '_get_token', side_effect=AssertionError))
        self.client = self.enterContext(TestClient(app, base_url='http://127.0.0.1:9101'))
        self.db = self.enterContext(closing(sqlite3.connect(self.path)))

    def issue(self, name='reader', scopes=('read',)):
        result = self.client.post(ADMIN + '/tokens', headers=USER, json={'name': name, 'scopes': scopes})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.headers['cache-control'], 'no-store')
        return result.json()['token']

    def enable(self, enabled=True):
        result = self.client.post(ADMIN, headers=USER, json={'enabled': enabled})
        self.assertEqual(result.status_code, 200)
        return result.json()['enabled']

    def rpc(self, token, name, **args):
        headers = {'Accept': 'application/json, text/event-stream'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        return self.client.post('/mcp', headers=headers, json={
            'jsonrpc': '2.0', 'id': 42, 'method': 'tools/call', 'params': {'name': name, 'arguments': args}})

    def call(self, token, name, **args):
        result = self.rpc(token, name, **args)
        self.assertEqual(result.status_code, 200, result.text)
        tool = result.json()['result']
        self.assertFalse(tool['isError'], tool)
        self.assertTrue(tool['content'][0]['text'])
        return tool['structuredContent']

    def test_disabled_404(self):
        self.assertEqual(self.rpc(None, 'list_notes').status_code, 404)
        self.assertTrue(self.enable())
        with patch.dict(os.environ, BESZEL_MCP_ENABLED='0'):
            self.assertEqual(self.rpc(None, 'list_notes').status_code, 404)
        self.enable(False)
        self.assertEqual(self.client.get('/mcp').status_code, 404)
        self.assertEqual(self.client.post('/mcp/').status_code, 404)

    def test_missing_invalid_or_revoked_401(self):
        self.enable()
        for token in (None, 'browser'):
            self.assertEqual(self.rpc(token, 'list_notes').status_code, 401)
        token = self.issue()
        self.assertEqual(self.client.get('/mcp', headers={'Authorization': token}).status_code, 401)
        self.client.post(ADMIN + '/tokens/1/revoke', headers=USER)
        self.assertEqual(self.rpc(token, 'list_notes').status_code, 401)

    def test_wrong_scope_403(self):
        self.enable()
        self.assertEqual(self.rpc(self.issue(), 'add_note', target='test', text='private', kind='known').status_code, 403)
        self.assertEqual(self.rpc(self.issue('writer', ['ops']), 'list_notes').status_code, 403)
        self.assertEqual(self.db.execute('SELECT count(*) FROM notes').fetchone()[0], 0)
        self.assertEqual(self.db.execute('SELECT ok FROM mcp_audit').fetchall(), [(0,), (0,)])

    def test_valid_200_empty_then_memory_round_trip(self):
        self.enable()
        token = self.issue('both', ['read', 'ops'])
        self.assertEqual(self.call(token, 'list_notes')['items'], [])
        note = self.call(token, 'add_note', target='test', text='private', kind='known')
        self.assertTrue(note['active'])
        self.assertTrue(note['created_at'].endswith('Z'))
        self.assertEqual(self.call(token, 'list_notes', kind='known', target='test', q='riv')['items'], [note])
        self.assertFalse(self.call(token, 'resolve_note', id=note['id'], reason='done')['active'])
        self.assertEqual(self.call(token, 'list_notes')['items'], [])
        self.assertEqual(self.db.execute('SELECT active FROM notes').fetchone()[0], 0)
        item = self.call(token, 'add_proposal', text='private')
        self.assertEqual(self.call(token, 'list_proposals')['items'], [item])
        self.call(token, 'resolve_proposal', id=item['id'], resolution='done')
        self.assertEqual(self.call(token, 'list_proposals', status='resolved')['items'][0]['resolution'], 'done')
        self.assertTrue(self.rpc(token, 'list_notes', limit=201).json()['result']['isError'])
        audits = self.db.execute('SELECT token_name, args_digest, ok, duration_ms FROM mcp_audit').fetchall()
        self.assertEqual([a[2] for a in audits], [1]*9 + [0])
        for name, args, _, duration in audits:
            self.assertEqual(name, 'both')
            self.assertRegex(args, '^[a-f0-9]{64}$')
            self.assertGreaterEqual(duration, 0)
        self.assertIsNotNone(self.db.execute('SELECT last_used_at FROM mcp_tokens').fetchone()[0])

    def test_rate_limit_per_token_429(self):
        self.enable()
        token = self.issue()
        for _ in range(60):
            self.call(token, 'list_notes')
        response = self.rpc(token, 'list_notes')
        self.assertEqual(response.status_code, 429)
        self.assertGreater(int(response.headers['Retry-After']), 0)
        self.assertEqual(self.db.execute('SELECT count(*),sum(ok) FROM mcp_audit').fetchone(), (61, 60))
        self.call(self.issue('another'), 'list_notes')

    def test_strict_scope_and_tool_contracts(self):
        self.enable()
        token = self.issue()
        for scopes in ([], ['unknown']):
            data = {'name': 'invalid', 'scopes': scopes}
            self.assertEqual(self.client.post(ADMIN + '/tokens', headers=USER, json=data).status_code, 422)
        headers = {'Authorization': 'Bearer ' + token, 'Accept': 'application/json, text/event-stream'}
        response = self.client.post('/mcp', headers=headers, json={'jsonrpc': '2.0', 'method': 'tools/list', 'id': 1})
        tools = response.json()['result']['tools']
        self.assertEqual(len(tools), 9)
        self.assertTrue(all(t['annotations']['readOnlyHint'] for t in tools))
        for name, args in [('security_aggregate', {'group_by': 'invalid'}), ('search_events', {'limit': 0}),
                           ('security_digest', {'since': '2026-01-01', 'window_hours': 1}), ('rotate_events', {})]:
            self.assertTrue(self.rpc(token, name, **args).json()['result']['isError'], name)
        self.assertEqual(self.client.get('/sse').status_code, 404)

    def test_sdk_discovery_schemas_and_call(self):
        import httpx2
        from mcp import ClientSession, types
        from mcp.client.streamable_http import streamable_http_client
        from server.app import app

        self.enable()
        token = self.issue('both', ['read', 'ops'])
        read = {'security_digest', 'search_events', 'security_aggregate', 'security_timeseries',
                'list_bans', 'ip_profile', 'list_machines', 'list_notes', 'list_proposals'}
        ops = {'add_note', 'resolve_note', 'add_proposal', 'resolve_proposal'}

        async def exercise():
            async with (
                httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app),
                                   headers={'Authorization': 'Bearer ' + token}) as http,
                streamable_http_client('http://127.0.0.1:9101/mcp', http_client=http) as streams,
                ClientSession(*streams, read_timeout_seconds=5) as session,
            ):
                info = await session.discover()
                self.assertIn(types.LATEST_PROTOCOL_VERSION, info.supported_versions)
                self.assertIn('security_digest', info.instructions or '')
                tools = (await session.list_tools()).tools
                self.assertEqual({t.name for t in tools}, read | ops)
                for t in tools:
                    self.assertTrue(t.title and t.description and t.output_schema)
                    assert t.annotations is not None
                    self.assertEqual(t.annotations.read_only_hint, t.name in read)
                    self.assertIsNotNone(t.annotations.idempotent_hint)
                    self.assertFalse(t.annotations.open_world_hint)
                result = await session.call_tool('security_digest', {})
                self.assertFalse(result.is_error)
                self.assertEqual(result.structured_content['top_ips'], [])
                self.assertTrue(isinstance(result.content[0], types.TextContent) and result.content[0].text)

        assert self.client.portal is not None
        self.client.portal.call(exercise)

    def seed(self):
        self.enable()
        self.db.executemany('''INSERT INTO security_events(ts, machine_id, event_type, src_ip, count, uri, ua,
            raw_excerpt, username, jail, country, city, asn, org, lat, lon)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'test', 'web', 'GB', 'London', 'AS1', 'Example', 51, 0)''', [
            (ts, machine, kind, ip, hits, '/%_' + 'x'*300, 'x'*130, 'x'*400)
            for ts, machine, kind, ip, hits in [
                ('2026-01-31T15:59:00Z', 'a', 'scan', '192.0.2.1', 4),
                ('2026-01-31T16:00:00+00:00', 'b', 'attack', '192.0.2.1', 7),
                ('2026-01-31T16:00:00+00:00', 'a', 'auth_success', '192.0.2.2', 2),
                ('2026-01-31T16:01:00Z', 'a', 'scan', '192.0.2.1', 3),
            ]])
        self.db.executemany('''INSERT INTO security_bans(ip,jail,machine_id,banned_at,unbanned_at)
            VALUES ('192.0.2.1','web','a',?,?)''', [('2026-01-30T00:00Z', '2026-01-31T00:00Z'),
                                                   ('2026-01-31T15:59Z', None)])
        self.db.commit()
        return self.issue('both', ['read', 'ops'])

    def test_search_filters_keyset_and_aggregate(self):
        token = self.seed()
        page = self.call(token, 'search_events', limit=2)
        self.assertTrue(page['has_more'])
        self.assertEqual([x['id'] for x in page['items']], [4, 3])
        event = page['items'][1]
        self.assertEqual(event['ts'], '2026-01-31T16:00:00Z')
        self.assertTrue(event['untrusted'])
        self.assertEqual([len(event[k]) for k in ('uri', 'ua', 'raw_excerpt')], [200, 120, 300])
        last = self.call(token, 'search_events', cursor=page['next_cursor'], limit=2)
        self.assertEqual([x['id'] for x in last['items']], [2, 1])
        self.assertIsNone(last['next_cursor'])
        filters = dict(machine='a', event_type='scan', q='%_', username='test', country='GB',
                       src_ip='192.0.2.1', asn='AS1', org='Example', jail='web', since='2026-02-01T00:00:00+08:00')
        self.assertEqual([x['id'] for x in self.call(token, 'search_events', **filters)['items']], [4])
        self.assertEqual(self.call(token, 'security_aggregate', group_by='uri', **filters)['items'][0]['hits'], 3)
        for args in [{'cursor': 'bad'}, {'limit': 201}, {'since': 'yesterday'}, {'until': '2000-01-01', **filters}]:
            self.assertTrue(self.rpc(token, 'search_events', **args).json()['result']['isError'])
        for group in ('src_ip', 'machine_id', 'country', 'event_type', 'jail', 'asn', 'org', 'uri', 'username'):
            agg = self.call(token, 'security_aggregate', group_by=group, metric='rows', since='2026-01-01')['items']
            self.assertEqual(sum(r['hits'] for r in agg), 16)
            self.assertEqual(sum(r['rows'] for r in agg), 4)
            if group == 'src_ip':
                self.assertEqual(agg[0]['city'], 'London')
                self.assertEqual(agg[0]['unique_ips'], 1)
            if group == 'uri':
                self.assertEqual(len(agg[0]['value']), 200)
                self.assertTrue(agg[0]['untrusted'])

    def test_timeseries_local_boundary(self):
        token = self.seed()
        for bucket in ['hour', 'day', 'month']:
            result = self.call(token, 'security_timeseries', bucket=bucket, since='2026-01-01')['buckets']
            self.assertEqual([b['total'] for b in result], [4, 12])
            self.assertEqual(result[1]['bucket'], '2026-01-31T16:00:00Z')
            self.assertEqual(result[1]['by_type'], {'scan': 3, 'attack': 7, 'auth_success': 2})
            self.assertEqual((result[1]['unique_ips'], result[1]['rows']), (2, 3))

    def test_bans_profile_digest(self):
        token = self.seed()
        self.assertEqual(self.call(token, 'list_bans')['total'], 1)
        bans = self.call(token, 'list_bans', ip='192.0.2.1', active_only=False, offset=1, machine='a', jail='web')
        self.assertEqual((bans['total'], bans['active_count']), (2, 1))
        self.assertEqual(bans['items'][0]['unbanned_at'], '2026-01-31T00:00:00Z')
        self.call(token, 'add_note', kind='watch', target='192.0.2.0/24', text='example')
        p = self.call(token, 'ip_profile', ip='192.0.2.1')
        self.assertEqual((p['hits'], p['rows'], p['geo']['org']), (14, 3, 'Example'))
        self.assertEqual((len(p['notes']), len(p['bans']), len(p['recent_events'])), (1, 2, 3))
        self.assertEqual(self.call(token, 'ip_profile', ip='192.0.2.100')['hits'], 0)
        self.assertTrue(self.rpc(token, 'ip_profile', ip='invalid').json()['result']['isError'])
        d = self.call(token, 'security_digest', since='2026-01-01')
        self.assertEqual(d['panel']['freshness'], '2026-01-31T16:01:00Z')
        self.assertTrue(d['top_ips'][0]['has_note'])
        self.assertEqual([(x['machine_id'], x['hits']) for x in d['gap_candidates']], [('b', 7)])
        self.assertEqual(len(d['notable_events']), 2)
        self.assertTrue(d['notable_events'][0]['untrusted'])
        self.assertEqual(d['bans'][0]['bans'], 2)
        self.assertEqual(len(d['machines']), 2)

    def test_machines_merge_and_hub_unavailable(self):
        token = self.seed()
        with patch('server.plugin_api._get_token', return_value='internal'), patch(
            'server.plugin_api._agent_records', return_value=[{'name': 'c', 'host': 'example.org', 'status': 'up', 'secret': 'x'}]
        ) as systems:
            items = self.call(token, 'list_machines')['items']
            systems.assert_called_once_with('internal', 'systems')
        self.assertEqual([m['machine_id'] for m in items], ['a', 'b', 'c'])
        self.assertIsNone(items[-1]['last_event_ts'])
        self.assertNotIn('secret', items[-1])
        with patch('server.plugin_api._get_token', side_effect=OSError):
            data = self.call(token, 'list_machines')
        self.assertFalse(data['hub_available'])
        self.assertEqual(len(data['items']), 2)

    def test_admin_only_and_one_time_token(self):
        self.assertEqual(self.client.get(ADMIN).status_code, 401)
        self.role.return_value = 'readonly'
        for path, data in [('', None), ('', {'enabled': True}), ('/tokens', {'name': 'n'}), ('/tokens/1/revoke', {})]:
            r = self.client.request('POST' if data is not None else 'GET', ADMIN + path, json=data, headers=USER)
            self.assertEqual(r.status_code, 403)
        self.role.return_value = 'admin'
        self.assertFalse(self.client.get(ADMIN, headers=USER).json()['enabled'])
        self.assertTrue(self.enable())
        token = self.issue()
        self.assertNotEqual(token, self.issue('writer', ['ops']))
        self.assertNotIn(token, '\n'.join(self.db.iterdump()))
        info = self.client.get(ADMIN, headers=USER)
        self.assertNotIn('token_hash', info.text)
        self.assertNotIn(token, info.text)
        self.assertEqual(len(info.json()['tokens']), 2)
        self.assertEqual(self.client.post(ADMIN + '/tokens/1/revoke', headers=USER).status_code, 200)
        self.assertIsNotNone(self.db.execute('SELECT revoked_at FROM mcp_tokens WHERE id=1').fetchone()[0])
        with patch.dict(os.environ, BESZEL_MCP_ENABLED='0'):
            self.assertFalse(self.enable())
