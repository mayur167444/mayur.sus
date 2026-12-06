
#!/usr/bin/env bash

# mayur.sus - macOS Environment Checker
# Read-only diagnostic. Does not install or modify software.

set -euo pipefail

echo ""
echo "========================================"
echo "      MAYUR.SUS MACOS ENVIRONMENT"
echo "========================================"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "[ERROR] This script is designed for macOS."
    exit 1
fi

echo ""
echo "[SYSTEM INFORMATION]"

if MACOS_VERSION="$(sw_vers -productVersion 2>/dev/null)"; then
    echo "macOS Version : $MACOS_VERSION"
else
    echo "macOS Version : Unknown"
fi

if MACOS_NAME="$(sw_vers -productName 2>/dev/null)"; then
    echo "macOS Name    : $MACOS_NAME"
else
    echo "macOS Name    : Unknown"
fi

echo "Architecture  : $(uname -m)"

if MEMORY_BYTES="$(sysctl -n hw.memsize 2>/dev/null)"; then
    MEMORY_GB="$(awk "BEGIN {printf \"%.2f\", $MEMORY_BYTES / 1073741824}")"
    echo "RAM           : ${MEMORY_GB} GB"
else
    echo "RAM           : Unknown"
fi

echo ""
echo "[DEVELOPMENT TOOLS]"

TOOLS=(
    git
    python3
    node
    npm
    docker
    brew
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
    snort
    suricata
    yara
    clamscan
    osqueryi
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
echo "========================================"
echo "Environment check completed."
echo "No software was installed or modified."
echo "========================================"
