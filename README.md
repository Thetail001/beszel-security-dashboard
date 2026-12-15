# Beszel Security Dashboard

基于 [Beszel](https://github.com/henrygd/beszel) v0.21.2 的服务器监控面板，外加一套多机安全事件视图。

[English](README.en.md) · [前端基线与补丁](frontend/VENDOR.md) · [部署模板](deploy/)

一个站点里有两块东西：

- **系统监控** —— Beszel 原有的多机指标：CPU、内存、磁盘、网络、温度，实时推送。
- **安全监控** —— 把多台机器的 sshd、fail2ban、nginx 日志里的攻击和封禁事件放在一起看：攻击来源地图、IP 时间线、封禁记录、筛选和导出。
- <img width="1235" height="980" alt="image" src="https://github.com/user-attachments/assets/d1d6419c-9b05-4353-a22a-cda79c532ae1" />


## 组成

| 目录 | 内容 |
| --- | --- |
| `frontend/` | Beszel v0.21.2 的站点源码 + Security 页面（改动清单见 [frontend/VENDOR.md](frontend/VENDOR.md)） |
| `server/` | FastAPI 服务：PocketBase 反代、安全事件 API、MCP 入口 |
| `agent/` | Linux 采集器（`security_collector.py`）和安装脚本 |
| `deploy/` | systemd、nginx 模板 |
| `hub/` | Beszel Hub 的 systemd 示例 |
| `tests/` | Python 单测和冒烟脚本 |

运行时需要一个单独跑着的 Beszel Hub（PocketBase），只监听 `127.0.0.1:8090`。

## 数据流

```
被监控主机:   beszel-agent（资源指标） + security-collector（安全事件）
                    │ websocket              │ HTTPS POST /api/plugins/beszel/security/ingest
                    ▼                        ▼
中心主机:     Beszel Hub (127.0.0.1:8090)   FastAPI (127.0.0.1:9101)
                    └────────── nginx ──────────┘
                                   │
                        浏览器（Security 页面） / MCP 客户端
```

## 路由

| 路径 | 处理方 |
| --- | --- |
| `/`、`/security` | nginx 托管 `frontend/dist/`，深链接回退 `index.html` |
| `/api/plugins/beszel/pb/*` | FastAPI → Hub；透传浏览器自己的 `Authorization`，`api/realtime` 走 SSE |
| `/api/plugins/beszel/security/*` | 安全事件 API（Beszel 用户登录，经 Hub `auth-refresh` 校验） |
| `/api/plugins/beszel/security/ingest` | 采集器入口，独立的 agent Bearer token |
| `/api/beszel/agent-connect` | 资源 agent 的 WebSocket，直达 Hub 认证 |
| `/mcp` | 可选的 Streamable HTTP MCP 入口，独立 Bearer token，默认关闭 |

`/api/plugins/beszel/` 是历史接口前缀，保留它不影响前端路由根（前端在 `/`）。

**权限模型**：`admin`、`user`、`readonly` 都可以读全局安全事件和导出数据（不按机器分租户）；机器列表按用户在 Hub 的可见性过滤。只读请求的角色校验最多缓存 15 秒；手动轮换和 MCP 管理每次都实时校验管理员身份。Hub 超级用户只在服务端用来读 agent 凭据和机器清单，面板登录用的是普通 Beszel 用户。

## 部署中心

单机 Linux + systemd 示例。域名、证书、邮箱、目录都是模板值。需要 Node.js 22、npm、Python 3.11+（含 venv）、nginx、TLS 证书，以及单独安装的 Beszel Hub。

1. **先私下初始化 Hub。** 参考 [hub/beszel-hub.service](hub/beszel-hub.service)，只监听 `127.0.0.1:8090`。在受信环境完成首次注册，确认 `/api/beszel/first-run` 返回 `firstRun: false`、`users` 不允许匿名创建，并验证管理员能登录，再开放站点。不要对外暴露 8090 或 9101。
2. **准备代码。** 把仓库放到 `/opt/beszel-security`，用普通用户跑：

   ```bash
   cd /opt/beszel-security
   ./install.sh
   ```

   脚本就地建 `.venv`、装 `server/requirements.txt`、跑 `npm ci` 和 `build:ci`，最后把两个采集脚本复制到 `frontend/dist/agent/`。它不装 Hub、不建账号、不改系统服务或数据库。单独跑 Vite 构建会清空 `dist/`，部署前要重新跑一遍安装脚本。
3. **目录和用户。** 建系统用户（和同名组）`beszel-security`，让它能读代码和 venv、不能改。nginx 只需要能读 `frontend/dist/`。数据目录 `/opt/beszel/security_data` 属主给 `beszel-security`、权限 `0700`，不要放在 Web 根下。迁移现有事件库时先停写、做一致性备份（含 WAL）、在副本上验过再迁；同一个库不要两个进程一起写。
4. **配置服务。** 在数据目录放 `dashboard-credentials.txt`，权限 `0600`，写一行 `邮箱 / 密码`（斜杠两边各一个空格，密码不能有空白），对应 Hub 的 `_superusers` 账号。用 `/etc/beszel-security.env` 覆盖 `BESZEL_SUPERUSER_EMAIL`。密码不要写进 unit、命令行或仓库。

   | 变量 | 说明 |
   | --- | --- |
   | `BESZEL_HUB_URL` | `http://127.0.0.1:8090`（不是面板网址） |
   | `BESZEL_PORT` | `9101`，只绑回环；改端口要同步 nginx |
   | `BESZEL_PLUGIN_DATA_DIR` | `/opt/beszel/security_data`（改目录要同步 unit 的 `ReadWritePaths` 和凭据路径） |
   | `BESZEL_CRED_FILE` | 上面凭据文件的绝对路径 |
   | `BESZEL_SEC_DB` | 默认是数据目录下的 `security-events.db`（含 MCP 设置和审计） |
   | `BESZEL_MCP_ENABLED` | 可选；`0` 强制禁用，`1` 不会自动开启 |

   用 [deploy/beszel-security.service](deploy/beszel-security.service)，只跑 **一个 worker**（轮换、GeoIP 更新和内存限流都靠它）。服务要出站下载 DB-IP City/ASN Lite。检查配置后：

   ```bash
   sudo install -m 644 deploy/beszel-security.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now beszel-security.service
   curl -fsS http://127.0.0.1:9101/ping
   ./tests/smoke.sh
   ```

5. **HTTPS。** 改 [deploy/nginx-beszel.conf](deploy/nginx-beszel.conf) 的域名、证书路径和静态根，在加载了 `mime.types` 的 `http {}` 里引入。`nginx -t` 后重载。模板假设 nginx 直接面对客户端；如果前面还有本机转发器，把 `/mcp` 下两条 `allow` 删掉、保留 `deny all`，让客户端只直连本机 9101。不要把整个 Hub 或 FastAPI 根路径反代到公网。

## 接入 Linux 主机

在面板「添加系统」里拿到公钥和 token（**记得点 Add 保存**，只复制命令不会注册系统）。用面板的 HTTPS 根地址（不是 `/pb`，也不是 8090）在主机上下载并检查脚本：

```bash
curl -fsS https://panel.example.com/agent/install-agent.sh -o install-agent.sh
# 看过脚本、确认来源可信之后再运行，按提示输入公钥和 token
sudo bash install-agent.sh -url https://panel.example.com
systemctl status beszel-agent security-collector
```

脚本会调上游的 agent 安装器，再从同一面板下载 `security_collector.py`。含 token 的命令别留在共享终端历史里。`-center` 默认是同源的 `/api/plugins/beszel/security/ingest`；迁移主机时记得改已有采集服务的 `--center-url` 并重启。优先用绑定单机的 per-system token；如果用共享 universal token，主机名或 `SEC_MACHINE_ID` 要匹配 Hub 里的系统名。指标上线不等于采集生效，去 Security 页看最新事件、看 `journalctl -u security-collector`。

## 可选 MCP

管理员在 Security 页开启 MCP 并签发 token（明文只显示一次，库里只存哈希）。客户端连 `http://127.0.0.1:9101/mcp`，带 `Authorization: Bearer <token>`。`read` scope 可查全局摘要、事件、聚合、趋势、封禁、IP 画像、主机、备注和提案；`ops` 只写备注和提案，不包含 `read`，也不会封禁主机。日志字段一律当不可信输入。

关闭时 404，未授权 401，scope 不足 403，每个 token 每 60 秒最多 60 个请求（超了 429，重启清零）。每次调用写入 `mcp_audit`。`/api/plugins/beszel/security/mcp` 是管理接口，不是 MCP 传输端。

## 验证

```bash
.venv/bin/python -m unittest discover -s tests -v
npm --prefix frontend test
npm --prefix frontend run build:ci
./tests/smoke.sh https://panel.example.com
```

`/ping` 只说明进程活着。冒烟脚本默认检查本机 9101 的带前缀 ping 和匿名 401；可选通过环境变量给 `SMOKE_EMAIL` + `SMOKE_PASSWORD` 验登录和机器列表，或 `SMOKE_AGENT_TOKEN` + `SMOKE_MACHINE` 验空批次认证（不写测试事件）。MCP 门槛由 `tests/test_mcp.py` 在临时库里验证。

[MIT](LICENSE) · [第三方声明](THIRD_PARTY_NOTICES.md)
