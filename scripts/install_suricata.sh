
#!/usr/bin/env bash
set -euo pipefail

# mayur.sus - Suricata installation

if [[ $EUID -eq 0 ]]; then
    echo "[ERROR] Run this script as a normal user, not root."
    exit 1
fi

if [[ ! -f /etc/os-release ]]; then
    echo "[ERROR] Cannot identify the operating system."
    exit 1
fi

. /etc/os-release

if [[ "${ID:-}" != "ubuntu" ]]; then
    echo "[ERROR] This installer supports Ubuntu only."
    echo "[INFO] Detected OS: ${PRETTY_NAME:-Unknown}"
    exit 1
fi

for cmd in apt-get sudo; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[ERROR] Required command missing: $cmd"
        exit 1
    fi
done

echo "================================"
echo "    MAYUR.SUS SURICATA SETUP"
echo "================================"

sudo apt-get update

sudo apt-get install -y \
    software-properties-common \
    ca-certificates

if ! command -v add-apt-repository >/dev/null 2>&1; then
    echo "[ERROR] add-apt-repository is unavailable."
    exit 1
fi

sudo add-apt-repository -y ppa:oisf/suricata-stable

sudo apt-get update

sudo apt-get install -y suricata jq

if ! command -v suricata >/dev/null 2>&1; then
    echo "[ERROR] Suricata installation could not be verified."
    exit 1
fi

echo
echo "[OK] Suricata installation verified."
suricata --version

echo "[INFO] Configuration: /etc/suricata/suricata.yaml"
echo "[INFO] Rules directory: /etc/suricata/rules/"
echo "[INFO] Project rules: rules/suricata/local.rules"
echo "[NOTE] Project rules must be configured separately."
echo "[NOTE] This script does not configure or validate network interfaces."
