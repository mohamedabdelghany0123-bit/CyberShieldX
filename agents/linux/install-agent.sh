#!/bin/bash
# Usage: sudo bash install-agent.sh <TARGET_IP>
set -e
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo"; exit 1; }
[[ "$1" =~ ^192\.168\.50\.[0-9]{1,3}$ ]] || { echo "Usage: sudo bash install-agent.sh 192.168.50.X"; exit 1; }
SRC="$(dirname "$(readlink -f "$0")")/agent.py"
[ -f "$SRC" ] || { echo "agent.py not found next to this script"; exit 1; }

read -rsp "API Key: " KEY; echo
[[ "$KEY" =~ ^[A-Za-z0-9_-]+$ ]] || { echo "Key: English letters, numbers, - or _ only"; exit 1; }

# root-owned copy, because the service runs as root
install -D -o root -g root -m 755 "$SRC" /opt/cybershield/agent.py

# the key is readable by root only
(umask 077; printf 'API_KEY=%s\nTARGET_IP=%s\n' "$KEY" "$1" > /etc/cybershield.env)
chmod 600 /etc/cybershield.env

cat > /etc/systemd/system/cybershield-agent.service <<'UNIT'
[Unit]
Description=CyberShield X agent
After=network-online.target ssh.service
Wants=network-online.target

[Service]
EnvironmentFile=/etc/cybershield.env
ExecStart=/usr/bin/python3 /opt/cybershield/agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable cybershield-agent
systemctl restart cybershield-agent
sleep 2
echo "Service state: $(systemctl is-active cybershield-agent)"
