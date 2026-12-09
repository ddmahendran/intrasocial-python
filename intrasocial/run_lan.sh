#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
export PYTHONPATH="$(pwd):${PYTHONPATH:-}"

export INTRASOCIAL_DB_PATH="${INTRASOCIAL_DB_PATH:-intrasocial.db}"

# Auto-detect LAN IP if INTRASOCIAL_API_URL is not already set
if [[ -z "${INTRASOCIAL_API_URL:-}" ]]; then
    LAN_IP=""
    if command -v ip >/dev/null 2>&1; then
        LAN_IP=$(ip -4 -br addr show 2>/dev/null | awk '$2 == "UP" {print $3}' | cut -d/ -f1 | grep -v '^127\.' | grep -v '^169\.254\.' | head -n1) || true
    fi
    if [[ -z "${LAN_IP:-}" ]] && command -v hostname >/dev/null 2>&1; then
        LAN_IP=$(hostname -I 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i !~ /^127\./ && $i !~ /^169\.254\./) {print $i; exit}}') || true
    fi
    if [[ -n "${LAN_IP:-}" ]]; then
        export INTRASOCIAL_API_URL="http://${LAN_IP}:8000"
        echo "Detected LAN IP: ${LAN_IP}"
    else
        export INTRASOCIAL_API_URL="http://127.0.0.1:8000"
        echo "WARNING: Could not detect a non-loopback LAN IP address."
        echo "         Other devices on your LAN will not be able to connect."
        echo "         Set INTRASOCIAL_API_URL=http://<your-lan-ip>:8000 manually."
    fi
fi

echo "Starting IntraSocial FastAPI server on 0.0.0.0:8000..."
uvicorn intrasocial.api.main:app --host 0.0.0.0 --port 8000 &
API_PID=$!

cleanup() {
  echo "Stopping IntraSocial services..."
  kill "$API_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "Starting IntraSocial Streamlit UI on 0.0.0.0:8501..."
streamlit run intrasocial/ui/app.py --server.address 0.0.0.0 --server.port 8501
