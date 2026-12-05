#!/usr/bin/env bash
#
# Install the ThreatVision metrics heartbeat as a systemd service on an Ubuntu server.
# It reports this server's CPU / RAM / disk / network + recent auth activity to the
# Appwrite `server_metrics` table so the dashboard's "EC2 Infrastructure Monitoring"
# cards show live data for this machine.
#
# Run from the repo root, as root. Pass a STABLE server id, a display name and the
# public IP (all three recommended so the dashboard matches this server):
#     sudo bash deploy/install_metrics.sh ec2-server-01 EC2-Server-01 100.58.202.103
#     sudo bash deploy/install_metrics.sh ec2-server-02 EC2-Server-02 13.218.58.202
#
# Needs a filled-in .env in the repo root (same as the forwarder/monitor).
#
set -euo pipefail

SERVER_ID="${1:-}"
SERVER_NAME="${2:-}"
PUBLIC_IP="${3:-}"
INTERVAL="${4:-30}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PY="$(command -v python3 || true)"
SERVICE_NAME="threat-metrics"
SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}.service"

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: run this with sudo (needs to read the auth journal and write the service)."
  exit 1
fi
if [[ -z "$SERVER_ID" ]]; then
  echo "ERROR: give a server id, e.g.  sudo bash deploy/install_metrics.sh ec2-server-01 EC2-Server-01 100.58.202.103"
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

NAME_ARG=""
[[ -n "$SERVER_NAME" ]] && NAME_ARG=" --name $SERVER_NAME"
IP_ARG=""
[[ -n "$PUBLIC_IP" ]] && IP_ARG=" --public-ip $PUBLIC_IP"

echo ">> Writing $SERVICE_PATH ..."
cat > "$SERVICE_PATH" <<EOF
[Unit]
Description=ThreatVision AI metrics heartbeat
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$REPO_DIR
ExecStart=$PYBIN -u $REPO_DIR/scripts/metrics_reporter.py --server-id $SERVER_ID$NAME_ARG$IP_ARG --interval $INTERVAL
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

Done. This server now reports live metrics every ${INTERVAL}s as "$SERVER_ID".

Useful commands:
  sudo systemctl status ${SERVICE_NAME}
  sudo journalctl -u ${SERVICE_NAME} -f
  sudo systemctl restart ${SERVICE_NAME}
  sudo systemctl stop ${SERVICE_NAME}
EOF
