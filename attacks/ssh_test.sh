
#!/usr/bin/env bash
set -euo pipefail

# mayur.sus - Local SSH honeypot connectivity check

TARGET="127.0.0.1"
PORT="2222"

echo "================================"
echo "       MAYUR.SUS SSH TEST"
echo "================================"

if ! command -v nc >/dev/null 2>&1; then
    echo "[INFO] netcat (nc) is not installed."
    exit 0
fi

echo "[1] Checking localhost port ${PORT}..."

if nc -z -w 3 "$TARGET" "$PORT"; then
    echo "[OK] Local SSH lab port is reachable."
else
    echo "[INFO] No service is listening on ${TARGET}:${PORT}."
fi

echo
echo "SSH connectivity check completed."
