#!/usr/bin/env bash
# Prepare a trusted standalone checkout in place. No service changes, Hub
# bootstrap, credential handling or data migration. See README for activation.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
[[ -f server/requirements.txt && -f frontend/package-lock.json ]] || {
  printf '%s\n' 'Run ./install.sh from a complete standalone checkout.' >&2
  exit 1
}

"${PYTHON:-python3}" -m venv .venv
.venv/bin/python -m pip install -r server/requirements.txt
npm --prefix frontend ci --include=dev
npm --prefix frontend run build:ci

# Ship only the two public sources, never an agent token, logs or a local DB.
install -d -m 755 frontend/dist/agent
install -m 644 agent/install-agent.sh agent/security_collector.py frontend/dist/agent/

printf '%s\n' 'Standalone API venv and frontend/dist ready.' \
  'Initialize the loopback Hub, service account, private data and credentials first.' \
  'Review deploy/beszel-security.service and deploy/nginx-beszel.conf before activation.'
