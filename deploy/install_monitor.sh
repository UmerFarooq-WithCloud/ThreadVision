#!/usr/bin/env bash
#
# Install the ThreatVision resource monitor as a systemd service on an Ubuntu server.
# It alerts (via the dashboard) when CPU or connection load crosses a threshold.
#
# Run from the repo root, as root:
#     sudo bash deploy/install_monitor.sh                          # source=hostname, CPU 80%, 100 conns
#     sudo bash deploy/install_monitor.sh ubuntu-server1 80 100    # name, cpu%, conns/IP
#
# Needs a filled-in .env in the repo root (same as the forwarder).
#
set -euo pipefail

SOURCE_NAME="${1:-}"
CPU_THRESHOLD="${2:-80}"
CONN_THRESHOLD="${3:-100}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PY="$(command -v python3 || true)"
SERVICE_NAME="threat-monitor"
SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}.service"

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: run this with sudo (needs to see all connections and write the service)."
  exit 1
fi
if [[ -z "$PY" ]]; then
  echo "ERROR: python3 not found. Install it:  sudo apt install -y python3 python3-pip"
  exit 1
fi
if [[ ! -f "$REPO_DIR/.env" ]]; then
  echo "ERROR: $REPO_DIR/.env is missing. Create it (see .env.example) before installing."
  exit 1
fi

VENV="$REPO_DIR/.venv"
if [[ ! -x "$VENV/bin/python" ]]; then
  echo ">> Creating virtual environment..."
  if ! "$PY" -m venv "$VENV" 2>/dev/null; then
    echo ">> Installing python3-venv..."
    apt-get update -qq && apt-get install -y -qq python3-venv python3-full
    "$PY" -m venv "$VENV"
  fi
fi
echo ">> Installing Python dependencies into the virtual environment..."
"$VENV/bin/pip" install --quiet --upgrade pip
"$VENV/bin/pip" install --quiet appwrite python-dotenv psutil
PYBIN="$VENV/bin/python"

SOURCE_ARG=""
if [[ -n "$SOURCE_NAME" ]]; then
  SOURCE_ARG=" --source $SOURCE_NAME"
fi

echo ">> Writing $SERVICE_PATH ..."
cat > "$SERVICE_PATH" <<EOF
[Unit]
Description=ThreatVision AI resource monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$REPO_DIR
ExecStart=$PYBIN -u $REPO_DIR/scripts/resource_monitor.py --cpu $CPU_THRESHOLD --conns $CONN_THRESHOLD$SOURCE_ARG
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
# Secrets are read from $REPO_DIR/.env by the script itself.

[Install]
WantedBy=multi-user.target
EOF

echo ">> Enabling and (re)starting the service..."
systemctl daemon-reload
systemctl enable "${SERVICE_NAME}.service"
systemctl restart "${SERVICE_NAME}.service"
sleep 2
systemctl --no-pager --full status "${SERVICE_NAME}.service" || true

cat <<EOF

Done. The resource monitor now runs on boot and alerts when load is high.

Useful commands:
  sudo systemctl status ${SERVICE_NAME}
  sudo journalctl -u ${SERVICE_NAME} -f
  sudo systemctl restart ${SERVICE_NAME}
  sudo systemctl stop ${SERVICE_NAME}
EOF
