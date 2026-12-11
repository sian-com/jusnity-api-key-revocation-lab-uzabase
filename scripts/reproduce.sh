#!/usr/bin/env bash
# main（脆弱性のある構成）で、4つの層の弱点がそろって成り立つことを確かめる。
# 検査の本体は scripts/checks_main.py（1件でも期待と違えば終了コード 1）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22520}"
export LAB_BASE_URL="http://127.0.0.1:${PORT}"
export LAB_PROJECT="${COMPOSE_PROJECT_NAME:-jusnity-lab-d75-main}"

echo "=== [0] Waiting for service readiness (${LAB_BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${LAB_BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-key-revocation-lab" and d.get("active_members")==319 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-key-revocation-lab did not become ready on ${LAB_BASE_URL} (another service on this port?)" >&2
  exit 1
fi

python3 scripts/checks_main.py
