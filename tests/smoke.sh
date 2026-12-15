#!/usr/bin/env bash
# Standalone liveness and authentication. No credentials required; optionally
# supply SMOKE_EMAIL + SMOKE_PASSWORD and/or SMOKE_AGENT_TOKEN + SMOKE_MACHINE.
set -euo pipefail
[[ $# -le 1 ]] || { printf 'Usage: %s [origin]\n' "$0" >&2; exit 2; }
"${PYBIN:-python3}" - "${1:-http://127.0.0.1:9101}" <<'PY'
import json
import os
import sys
import urllib.error
import urllib.request

base = sys.argv[1].rstrip('/')
api = '/api/plugins/beszel'
sec = api + '/security'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect())


def check(path, expected, data=None, token=None):
    req = urllib.request.Request(base + path)
    if data is not None:
        req.data = json.dumps(data).encode()
        req.add_header('Content-Type', 'application/json')
    if token:
        req.add_header('Authorization', token)
    try:
        with opener.open(req, timeout=15) as response:
            status, body = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, b''
        error.close()
    print(req.get_method(), path, status)
    if status != expected:
        sys.exit(f'expected HTTP {expected}')
    return json.loads(body) if body else {}


if not check(api + '/ping', 200).get('ok'):
    sys.exit('invalid ping response')
for endpoint in ('events', 'attackers', 'bans/current', 'bans/export', 'stats/summary',
                 'stats/timeseries', 'export', 'ip/192.0.2.1', 'machines', 'mcp'):
    check(sec + '/' + endpoint, 401)
# Invalid mutation parameters keep even a misconfigured deployment read-only.
for endpoint in ('rotate?keep_days=0', 'ingest', 'mcp', 'mcp/tokens', 'mcp/tokens/0/revoke'):
    check(sec + '/' + endpoint, 401, {})

email, password = os.getenv('SMOKE_EMAIL'), os.getenv('SMOKE_PASSWORD')
if email or password:
    if not (email and password):
        sys.exit('set both SMOKE_EMAIL and SMOKE_PASSWORD')
    user = check(api + '/pb/api/collections/users/auth-with-password', 200,
                 {'identity': email, 'password': password})
    machines = check(sec + '/machines', 200, token=user['token'])
    if machines.get('_error') or not isinstance(machines.get('items'), list):
        sys.exit('Hub inventory unavailable')

agent, machine = os.getenv('SMOKE_AGENT_TOKEN'), os.getenv('SMOKE_MACHINE')
if agent or machine:
    if not (agent and machine):
        sys.exit('set both SMOKE_AGENT_TOKEN and SMOKE_MACHINE')
    result = check(sec + '/ingest', 200, {'machine_id': machine, 'events': []}, 'Bearer ' + agent)
    if not result.get('ok') or result['machine_id'] != machine or result['accepted'] or result['rejected']:
        sys.exit('unexpected machine or ingest result')
PY
