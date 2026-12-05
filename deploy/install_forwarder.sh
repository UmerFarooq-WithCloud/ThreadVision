#!/usr/bin/env bash
#
# Install the ThreatVision log forwarder as a systemd service on an Ubuntu server.
#
# Run it from the repo root, as root:
#     sudo bash deploy/install_forwarder.sh journal ubuntu-server1            # read the systemd journal (recommended)
#     sudo bash deploy/install_forwarder.sh /var/log/auth.log ubuntu-server1  # read a log file instead
#
# The second argument is the label shown in the dashboard's "Server" column.
# Default (no first argument) is journal mode, which works on all modern
# systemd servers whether or not /var/log/auth.log exists.
#
# Needs a filled-in .env in the repo root first (APPWRITE_ENDPOINT,
# APPWRITE_PROJECT_ID, APPWRITE_API_KEY, APPWRITE_BUCKET_ID).
#
set -euo pipefail

LOG_FILE="${1:-journal}"
SOURCE_NAME="${2:-}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PY="$(command -v python3 || true)"
SERVICE_NAME="threat-forwarder"
SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}.service"

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: run this with sudo (needs to read system logs and write the service)."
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
if [[ "$LOG_FILE" != "journal" && -f "$LOG_FILE" ]]; then
  INPUT_ARG="$LOG_FILE"
  echo ">> Forwarding log file: $LOG_FILE"
else
  INPUT_ARG="--journal"
  echo ">> Forwarding auth events from the systemd journal."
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
"$VENV/bin/pip" install --quiet appwrite python-dotenv
PYBIN="$VENV/bin/python"

SOURCE_ARG=""
if [[ -n "$SOURCE_NAME" ]]; then
  SOURCE_ARG=" --source $SOURCE_NAME"
fi

echo ">> Writing $SERVICE_PATH ..."
cat > "$SERVICE_PATH" <<EOF
[Unit]
Description=ThreatVision AI log forwarder
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$REPO_DIR
ExecStart=$PYBIN -u $REPO_DIR/scripts/log_forwarder.py $INPUT_ARG$SOURCE_ARG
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

Done. The forwarder now runs on boot and restarts if it crashes.

Useful commands:
  sudo systemctl status ${SERVICE_NAME}        # is it running?
  sudo journalctl -u ${SERVICE_NAME} -f        # watch what it uploads, live
  sudo systemctl restart ${SERVICE_NAME}       # apply .env or code changes
  sudo systemctl stop ${SERVICE_NAME}          # stop it
  sudo systemctl disable ${SERVICE_NAME}       # don't start on boot
EOF
