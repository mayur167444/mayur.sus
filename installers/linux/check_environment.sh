
#!/usr/bin/env bash

# mayur.sus - Linux Environment Checker
# Read-only diagnostic. Does not install or modify software.

set -euo pipefail

echo ""
echo "========================================"
echo "      MAYUR.SUS LINUX ENVIRONMENT"
echo "========================================"

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "[ERROR] This script is designed for Linux."
    exit 1
fi

echo ""
echo "[SYSTEM INFORMATION]"

if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    echo "Distribution : ${PRETTY_NAME:-Unknown}"
else
    echo "Distribution : Unknown"
fi

echo "Kernel       : $(uname -r)"
echo "Architecture : $(uname -m)"

if command -v free >/dev/null 2>&1; then
    RAM_TOTAL="$(free -h | awk '/^Mem:/ {print $2}')"
    echo "RAM          : ${RAM_TOTAL:-Unknown}"
else
    echo "[INFO] RAM information unavailable."
fi

echo ""
echo "[DEVELOPMENT TOOLS]"

TOOLS=(
    git
    python3
    pip3
    node
    npm
    docker
    curl
    jq
)

for TOOL in "${TOOLS[@]}"; do
    if command -v "$TOOL" >/dev/null 2>&1; then
        echo "[FOUND] $TOOL"
    else
        echo "[MISSING] $TOOL"
    fi
done

echo ""
echo "[SOC TOOLS]"

SOC_TOOLS=(
    suricata
    yara
    clamscan
    osqueryi
    snort
)

for TOOL in "${SOC_TOOLS[@]}"; do
    if command -v "$TOOL" >/dev/null 2>&1; then
        echo "[FOUND] $TOOL"
    else
        echo "[MISSING] $TOOL"
    fi
done

echo ""
echo "[DISK SPACE]"

df -h /

echo ""
echo "[INIT SYSTEM]"

if [[ -d /run/systemd/system ]]; then
    echo "[FOUND] systemd is running"
elif command -v systemctl >/dev/null 2>&1; then
    echo "[INFO] systemctl exists, but systemd is not running."
else
    echo "[INFO] systemd not detected."
fi

echo ""
echo "========================================"
echo "Environment check completed."
echo "No software was installed or modified."
echo "========================================"
