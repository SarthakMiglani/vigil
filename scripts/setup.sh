#!/usr/bin/env bash
# One-command setup: Python env, local Postgres on port 5433, worlds, models. Meko itself: see README (local install or Cloud key).
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt
[ -f .env ] || cp .env.example .env
PG_BIN="$(dirname "$(command -v initdb || echo /Library/PostgreSQL/17/bin/initdb)")"
if [ ! -d .pgdata ]; then
  "$PG_BIN/initdb" -D .pgdata -U vigil --auth=trust -E UTF8 >/dev/null
fi
"$PG_BIN/pg_ctl" -D .pgdata -o "-p 5433 -k /tmp" -l .pgdata/server.log status >/dev/null 2>&1 || "$PG_BIN/pg_ctl" -D .pgdata -o "-p 5433 -k /tmp" -l .pgdata/server.log start >/dev/null
sleep 2
"$PG_BIN/createdb" -h localhost -p 5433 -U vigil vigil 2>/dev/null || true
.venv/bin/python -m vigil.sim          # deterministic: same seeds, same worlds, same event ids
[ -f models/vigil.joblib ] || .venv/bin/python -m vigil.train
echo "Ready. Next: .venv/bin/python -m vigil.selfcheck   then   .venv/bin/uvicorn vigil.dashboard.server:app --port 8765"
