
#!/usr/bin/env bash
set -euo pipefail

# mayur.sus - Cowrie installation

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
        echo "[ERROR] Ubuntu/Debian only."
        echo "[INFO] Detected: ${PRETTY_NAME:-Unknown}"
        exit 1
        ;;
esac

for cmd in apt-get sudo python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[ERROR] Required command missing: $cmd"
        exit 1
    fi
done

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_DIR="$HOME/mayur-sus-tools/cowrie"
CONFIG_FILE="$LAB_DIR/etc/cowrie.cfg"
PROJECT_CONFIG="$PROJECT_ROOT/configs/cowrie/cowrie.cfg"

echo "================================"
echo "     MAYUR.SUS COWRIE SETUP"
echo "================================"

sudo apt-get update

sudo apt-get install -y \
    python3 python3-pip python3-venv \
    python3-dev build-essential \
    libssl-dev libffi-dev libpython3-dev

mkdir -p "$LAB_DIR"
cd "$LAB_DIR"

if [[ ! -d cowrie-env ]]; then
    python3 -m venv cowrie-env
fi

source cowrie-env/bin/activate

python -m pip install --upgrade pip
python -m pip install "cowrie>=3.0.0"

if [[ ! -f "$CONFIG_FILE" ]]; then
    cowrie init
else
    echo "[INFO] Existing Cowrie configuration found."
    echo "[INFO] Initialization will not overwrite it."
fi

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "[ERROR] Cowrie configuration was not created."
    exit 1
fi

if [[ -f "$PROJECT_CONFIG" ]]; then
    if ! grep -q 'mayur-sus-lab' "$CONFIG_FILE"; then
        BACKUP_FILE="$CONFIG_FILE.initial"

        if [[ -e "$BACKUP_FILE" ]]; then
            BACKUP_FILE="$CONFIG_FILE.initial.$(date +%Y%m%d%H%M%S)"
        fi

        cp "$CONFIG_FILE" "$BACKUP_FILE"
        cp "$PROJECT_CONFIG" "$CONFIG_FILE"

        echo "[OK] Project override configuration applied."
        echo "[INFO] Previous config backup: $BACKUP_FILE"
    else
        echo "[INFO] Project configuration already applied."
    fi
fi

echo
echo "[OK] Cowrie setup completed."
echo "[INFO] Configuration: $CONFIG_FILE"
echo "[INFO] Cowrie has NOT been started."
echo "[SAFETY] Keep the honeypot bound to localhost."
