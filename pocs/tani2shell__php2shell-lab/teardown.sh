#!/bin/sh
# php2shell-lab — retire the target (frees port 18901 + network).
set -eu
cd "$(dirname "$0")"
docker compose down -t 2 2>&1 | tail -1
echo TEARDOWN_OK
