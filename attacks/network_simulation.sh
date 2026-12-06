
#!/usr/bin/env bash
set -euo pipefail

# mayur.sus - Safe local network checks

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="127.0.0.1"
HTTP_PORT="8080"

echo "================================"
echo "       MAYUR.SUS SOC LAB"
echo "================================"

echo "[1] Checking local network connectivity..."

if ping -c 2 "$TARGET"; then
    echo "[OK] Localhost is reachable."
else
    echo "[INFO] Ping check did not succeed."
fi

echo
echo "[2] Checking local HTTP test service..."

if command -v curl >/dev/null 2>&1; then
    if curl --max-time 3 -sSI "http://${TARGET}:${HTTP_PORT}" >/dev/null; then
        echo "[OK] HTTP service responded on port ${HTTP_PORT}."
    else
        echo "[INFO] No HTTP service found on port ${HTTP_PORT}."
    fi
else
    echo "[INFO] curl is not installed."
fi

echo
echo "[3] Project rules location:"
echo "$PROJECT_ROOT/rules/suricata/local.rules"

echo
echo "Network checks completed."
