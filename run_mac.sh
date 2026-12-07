#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
  echo "[SentinelAI] Creating Python virtual environment..."
  python3 -m venv .venv
fi

source .venv/bin/activate
echo "[SentinelAI] Installing dependencies..."
pip install -q -r requirements.txt

echo "[SentinelAI] Running automated tests..."
pytest -q

echo "[SentinelAI] Starting SentinelAI Gateway & Dashboard at http://127.0.0.1:8000"
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
