#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export COMPOSE_PROJECT_NAME=cve-2026-132165

down() {
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
}
trap down EXIT

if lsof -nP -iTCP:18230 -sTCP:LISTEN >/dev/null 2>&1 || lsof -nP -iTCP:18231 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "port 18230 or 18231 is already in use" >&2
  exit 1
fi

docker compose up --build -d

python3 - << 'PY'
import socket
import time
import urllib.request

hosts = ("127.0.0.1", 18230), ("127.0.0.1", 18231)
deadline = time.time() + 900
pending = set(hosts)
while pending and time.time() < deadline:
    for host in list(pending):
        try:
            with urllib.request.urlopen(
                f"http://{host[0]}:{host[1]}/core/install.php",
                timeout=5,
            ) as response:
                response.read(64)
            pending.discard(host)
        except Exception:
            pass
    if pending:
        time.sleep(3)
if pending:
    raise SystemExit("timeout waiting for " + ",".join(str(p[1]) for p in pending))
PY

python3 ./poc.py
