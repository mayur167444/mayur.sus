
#!/usr/bin/env bash
set -euo pipefail

# mayur.sus - MITRE CALDERA installation

if [[ $EUID -eq 0 ]]; then
    echo "[ERROR] Run this script as a normal user."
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
        echo "[INFO] Detected OS: ${PRETTY_NAME:-Unknown}"
        exit 1
        ;;
esac

if ! command -v apt-get >/dev/null 2>&1; then
    echo "[ERROR] apt-get is required."
    exit 1
fi

if ! command -v sudo >/dev/null 2>&1; then
    echo "[ERROR] sudo is required."
    exit 1
fi

LAB_DIR="$HOME/mayur-sus-tools/caldera"

echo "================================"
echo "    MAYUR.SUS CALDERA SETUP"
echo "================================"

sudo apt-get update

sudo apt-get install -y \
    git python3 python3-pip python3-venv \
    python3-dev build-essential

if [[ -d "$LAB_DIR" && ! -d "$LAB_DIR/.git" ]]; then
    echo "[ERROR] $LAB_DIR exists but is not a Git repository."
    echo "[INFO] Move or inspect it before continuing."
    exit 1
fi

if [[ -d "$LAB_DIR/.git" ]]; then
    echo "[INFO] CALDERA repository already exists."
else
    mkdir -p "$(dirname "$LAB_DIR")"
    git clone --recursive https://github.com/mitre/caldera.git "$LAB_DIR"
fi

cd "$LAB_DIR"

if [[ ! -f requirements.txt ]]; then
    echo "[ERROR] CALDERA requirements.txt not found."
    exit 1
fi

if [[ ! -d .calderavenv ]]; then
    python3 -m venv .calderavenv
fi

source .calderavenv/bin/activate

python -m pip install --upgrade pip
python -m pip install -r requirements.txt

echo "[OK] CALDERA dependencies installed."
echo "[INFO] CALDERA has NOT been started."
echo "[SAFETY] Do not expose the CALDERA server publicly."
echo "[INFO] Review official deployment and security guidance."
