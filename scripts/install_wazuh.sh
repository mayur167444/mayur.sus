
#!/usr/bin/env bash
set -euo pipefail

# mayur.sus - Wazuh all-in-one installation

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
    echo "[INFO] Detected: ${PRETTY_NAME:-Unknown}"
    exit 1
fi

ARCH="$(uname -m)"

case "$ARCH" in
    x86_64|aarch64)
        ;;
    *)
        echo "[ERROR] Unsupported architecture: $ARCH"
        echo "[INFO] Supported: x86_64 and aarch64 (ARM64)."
        exit 1
        ;;
esac

for cmd in apt-get sudo curl mktemp; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[ERROR] Required command missing: $cmd"
        exit 1
    fi
done

echo "================================"
echo "    MAYUR.SUS WAZUH SETUP"
echo "================================"
echo "[INFO] OS: ${PRETTY_NAME:-Ubuntu}"
echo "[INFO] Architecture: $ARCH"
echo
echo "[WARNING] Wazuh all-in-one installs:"
echo " - Wazuh server"
echo " - Wazuh indexer"
echo " - Wazuh dashboard"
echo
echo "[WARNING] Check RAM and storage requirements first."
echo "[INFO] Official requirements:"
echo "https://documentation.wazuh.com/current/quickstart.html"
echo

read -r -p "Continue with Wazuh installation? (yes/no): " answer

if [[ "$answer" != "yes" ]]; then
    echo "[INFO] Installation cancelled."
    exit 0
fi

sudo apt-get update
sudo apt-get install -y curl

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT

INSTALLER="$TEMP_DIR/wazuh-install.sh"

echo "[INFO] Downloading official Wazuh installer..."

curl --fail --location --silent --show-error \
    https://packages.wazuh.com/4.14/wazuh-install.sh \
    --output "$INSTALLER"

if [[ ! -s "$INSTALLER" ]]; then
    echo "[ERROR] Wazuh installer download is empty."
    exit 1
fi

echo "[INFO] Starting Wazuh all-in-one installation..."

sudo bash "$INSTALLER" -a

echo
echo "[OK] Wazuh installation assistant completed."
