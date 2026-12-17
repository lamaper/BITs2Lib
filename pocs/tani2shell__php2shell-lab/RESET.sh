#!/bin/sh
# php2shell-lab — one-command factory reset (re-arms the boot leak window).
set -eu
cd "$(dirname "$0")"
docker compose down -v >/dev/null 2>&1 || true
docker compose up -d --build 2>&1 | tail -1
sleep 5
curl -sf -m 5 -o /dev/null http://127.0.0.1:18901/ && echo RESET_OK
