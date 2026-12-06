
#!/usr/bin/env bash
set -euo pipefail

# mayur.sus - osquery installation

if [[ $EUID -eq 0 ]]; then
    echo "[ERROR] Run as a normal user, not root."
    exit 1
fi

if [[ ! -f /etc/os-release ]]; then
    echo "[ERROR] Cannot identify operating system."
    exit 1
fi

. /etc/os-release

case "${ID:-}" in
    ubuntu|debian)
        ;;
    *)
        echo "[ERROR] This installer supports Ubuntu/Debian only."
        echo "[INFO] Detected: ${PRETTY_NAME:-Unknown}"
        exit 1
        ;;
esac

for cmd in apt-get apt-cache sudo; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[ERROR] Required command missing: $cmd"
        exit 1
    fi
done

echo "================================"
echo "     MAYUR.SUS OSQUERY SETUP"
echo "================================"

sudo apt-get update

if ! apt-cache show osquery >/dev/null 2>&1; then
    echo "[ERROR] osquery package not found."
    echo "[INFO] The configured repositories do not provide osquery."
    echo "[INFO] Consult the official installation instructions:"
    echo "https://osquery.io/downloads/"
    exit 1
fi

sudo apt-get install -y osquery

if command -v osqueryi >/dev/null 2>&1; then
    echo "[OK] osquery installation verified."
    osqueryi --version
else
    echo "[WARNING] osqueryi command was not found after installation."
    exit 1
fi

echo "[INFO] Review osquery configuration before enabling scheduled queries."
