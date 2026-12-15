# Beszel Security Dashboard

A Beszel-based server monitoring panel with a multi-host security events view.

[中文](README.md) · [Frontend baseline and patches](frontend/VENDOR.md) · [Deployment templates](deploy/)

Two things in one site:

- **System monitoring** — the usual multi-host Beszel metrics: CPU, memory, disk, network, temperature, live.
- **Security monitoring** — sshd, fail2ban and nginx events from several hosts in one place: attack source map, IP timeline, ban records, filters and export.
- <img width="1235" height="980" alt="image" src="https://github.com/user-attachments/assets/7662a80c-1499-46b7-9e27-5fc829c6bdc3" />


## Layout

| Path | Contents |
| --- | --- |
| `frontend/` | Beszel v0.21.2 site source + the Security page (changes listed in [frontend/VENDOR.md](frontend/VENDOR.md)) |
| `server/` | FastAPI service: PocketBase proxy, security events API, MCP endpoint |
| `agent/` | Linux collector (`security_collector.py`) and installer |
| `deploy/` | systemd and nginx templates |
| `hub/` | Beszel Hub systemd example |
| `tests/` | Python unit tests and smoke script |

A separately running Beszel Hub (PocketBase) is required; it listens on `127.0.0.1:8090` only.

## Data flow

```
Monitored hosts:  beszel-agent (metrics) + security-collector (security events)
                    │ websocket              │ HTTPS POST /api/plugins/beszel/security/ingest
                    ▼                        ▼
Centre host:      Beszel Hub (127.0.0.1:8090)   FastAPI (127.0.0.1:9101)
                    └────────── nginx ──────────┘
                                   │
                         browser (Security page) / MCP clients
```

## Routes

| Path | Handled by |
| --- | --- |
| `/`, `/security` | nginx serves `frontend/dist/`; deep links fall back to `index.html` |
| `/api/plugins/beszel/pb/*` | FastAPI → Hub; forwards the browser's own `Authorization`; `api/realtime` streams SSE |
| `/api/plugins/beszel/security/*` | Security events API (Beszel user login, validated through Hub `auth-refresh`) |
| `/api/plugins/beszel/security/ingest` | Collector endpoint with its own agent Bearer token |
| `/api/beszel/agent-connect` | Metrics agent WebSocket, straight to the Hub for authentication |
| `/mcp` | Optional Streamable HTTP MCP endpoint with a separate Bearer token, off by default |

The `/api/plugins/beszel/` prefix is a legacy API path; the SPA itself is rooted at `/`.

**Permissions**: `admin`, `user` and `readonly` can all read the fleet-wide security events and exports (no per-machine tenancy); the machine list follows the user's Hub visibility. Read role checks are cached for up to 15 seconds; manual rotation and MCP administration re-validate admin every time. The Hub superuser is used server-side only, to read agent credentials and machine inventory — panel sign-in uses a regular Beszel user.

## Deploy the centre

Single-host Linux + systemd example. Domain, certificate, email and directories are template values. Needs Node.js 22, npm, Python 3.11+ (with venv), nginx, a TLS certificate, and a separately installed Beszel Hub.

1. **Bootstrap the Hub privately.** Use [hub/beszel-hub.service](hub/beszel-hub.service), listening on `127.0.0.1:8090` only. Complete first-run setup in a trusted environment, confirm `/api/beszel/first-run` reports `firstRun: false` and anonymous user creation is locked, and verify an admin can log in, before exposing the site. Never expose 8090 or 9101 publicly.
2. **Prepare the code.** Put the repository at `/opt/beszel-security` and run as a regular build user:

   ```bash
   cd /opt/beszel-security
   ./install.sh
   ```

   The script creates `.venv`, installs `server/requirements.txt`, runs `npm ci` and `build:ci`, and copies the two collector files into `frontend/dist/agent/`. It does not install the Hub, create accounts, or change services or databases. A plain Vite build clears `dist/`, so rerun the installer before deploying.
3. **Directories and user.** Create a system user and group `beszel-security` with read access to the code and venv, and no write access. nginx only needs to read `frontend/dist/`. Create `/opt/beszel/security_data`, owned by `beszel-security`, mode `0700`, outside the web root. To migrate an existing events database, stop writers first, take a consistent backup (including WAL data), verify on a copy, and never let two processes write the same database.
4. **Configure the service.** Create `dashboard-credentials.txt` in the data directory, mode `0600`, with one line `email / password` (a space on each side of the slash, no whitespace in the password) matching the Hub `_superusers` account. Set the matching `BESZEL_SUPERUSER_EMAIL` in `/etc/beszel-security.env`. Keep the password out of units, command lines and the repository.

   | Variable | Meaning |
   | --- | --- |
   | `BESZEL_HUB_URL` | `http://127.0.0.1:8090` (not the public site) |
   | `BESZEL_PORT` | `9101`, loopback only; update nginx if changed |
   | `BESZEL_PLUGIN_DATA_DIR` | `/opt/beszel/security_data` (keep `ReadWritePaths` and the credential path in sync) |
   | `BESZEL_CRED_FILE` | Absolute path to the credentials file above |
   | `BESZEL_SEC_DB` | Defaults to `security-events.db` in the data directory (holds MCP settings and audit) |
   | `BESZEL_MCP_ENABLED` | Optional; `0` forces it off, `1` does not turn it on |

   Use [deploy/beszel-security.service](deploy/beszel-security.service) with **one worker** only (rotation, GeoIP updates and the in-memory rate limiter depend on it). The service needs outbound access to download DB-IP City/ASN Lite. After reviewing the configuration:

   ```bash
   sudo install -m 644 deploy/beszel-security.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now beszel-security.service
   curl -fsS http://127.0.0.1:9101/ping
   ./tests/smoke.sh
   ```

5. **HTTPS.** Edit the domain, certificate paths and web root in [deploy/nginx-beszel.conf](deploy/nginx-beszel.conf) and include it under `http {}` where `mime.types` is loaded. Run `nginx -t` before reloading. The template assumes nginx is the public edge; if a local relay sits in front, remove the two `allow` lines under `/mcp`, keep `deny all`, and let clients connect to loopback port 9101 directly. Do not reverse-proxy the whole Hub or FastAPI root to the public.

## Connect Linux hosts

Get the public key and token from Add System in the panel (**click Add to save**; copying the command alone does not register the system). Download and inspect the script on the host using the panel's HTTPS origin (not `/pb`, not port 8090):

```bash
curl -fsS https://panel.example.com/agent/install-agent.sh -o install-agent.sh
# Review the script, then run it and enter the key and token at the prompts
sudo bash install-agent.sh -url https://panel.example.com
systemctl status beszel-agent security-collector
```

The script runs the upstream agent installer and fetches `security_collector.py` from the same panel. Keep token-bearing commands out of shared shell history. `-center` defaults to the same-origin `/api/plugins/beszel/security/ingest`; when migrating a host, update `--center-url` on the existing collector and restart it. Prefer a per-system token bound to one machine; with a shared universal token, the hostname or `SEC_MACHINE_ID` must match a system name in the Hub. Metrics being up does not mean collection works — check the latest events in the Security page and `journalctl -u security-collector`.

## Optional MCP

An admin enables MCP on the Security page and issues tokens (the plaintext is shown once; only its hash is stored). Clients connect to `http://127.0.0.1:9101/mcp` with `Authorization: Bearer <token>`. The `read` scope queries the fleet digest, event search, aggregates, trends, bans, IP profiles, machines, notes and proposals; `ops` only writes notes and proposals, does not imply `read`, and cannot ban hosts. Treat log fields as untrusted input.

When disabled the endpoint returns 404; missing auth is 401, insufficient scope is 403; each token gets at most 60 requests per 60 seconds (429 when exceeded, counters reset on restart). Every call is written to `mcp_audit`. `/api/plugins/beszel/security/mcp` is the admin API, not the MCP transport.

## Verify

```bash
.venv/bin/python -m unittest discover -s tests -v
npm --prefix frontend test
npm --prefix frontend run build:ci
./tests/smoke.sh https://panel.example.com
```

`/ping` only proves the process is alive. The smoke script checks the prefixed ping and anonymous 401s against loopback port 9101 by default; optionally set `SMOKE_EMAIL` + `SMOKE_PASSWORD` to verify login and the machine list, or `SMOKE_AGENT_TOKEN` + `SMOKE_MACHINE` to authenticate an empty batch without writing test events. The MCP gates are covered by `tests/test_mcp.py` on a temporary database.

[MIT](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
