
#!/usr/bin/env bash
set -euo pipefail

# mayur.sus - YARA and ClamAV installation

if [[ $EUID -eq 0 ]]; then
    echo "[ERROR] Run as a normal user, not root."
    exit 1
fi

if [[ ! -f /etc/os-release ]]; then
    echo "[ERROR] Cannot identify the operating system."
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

for cmd in apt-get sudo; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[ERROR] Required command missing: $cmd"
        exit 1
    fi
done

echo "================================"
echo "  MAYUR.SUS YARA + CLAMAV SETUP"
echo "================================"

sudo apt-get update

sudo apt-get install -y \
    yara \
    clamav \
    clamav-daemon

echo

# Verify installed commands.
for cmd in yara clamscan; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[ERROR] Installation verification failed: $cmd"
        exit 1
    fi
done

echo "[OK] YARA installation verified."
yara --version

echo
echo "[OK] ClamAV installation verified."
clamscan --version

echo
echo "[INFO] YARA and ClamAV installation completed."
echo "[INFO] Project YARA rules: rules/yara/"
echo "[INFO] No malware samples were downloaded or executed."
echo "[NOTE] ClamAV database updates and daemon configuration"
echo "       must be reviewed separately."
