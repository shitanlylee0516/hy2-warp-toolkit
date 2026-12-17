#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
test "$(id -u)" -eq 0
test -f /usr/local/sbin/google_route.py
if test -e /usr/local/sbin/warp_observer.py; then
  b=$(mktemp -d /var/backups/warp-observer.XXXXXXXX)
  cp -p /usr/local/sbin/warp_observer.py /etc/systemd/system/warp-observer.{timer,service} "$b/"
fi
install -m 700 warp_observer.py /usr/local/sbin/warp_observer.py
cat >/etc/systemd/system/warp-observer.service <<'EOF'
[Unit]
Description=Observe WARP addresses without changing routes
After=network-online.target
[Service]
Type=oneshot
UMask=0077
ExecStart=/usr/bin/python3 -B /usr/local/sbin/warp_observer.py sample
TimeoutStartSec=45
NoNewPrivileges=yes
PrivateTmp=yes
EOF
cat >/etc/systemd/system/warp-observer.timer <<'EOF'
[Unit]
Description=Every minute WARP observation
[Timer]
OnCalendar=*-*-* *:*:00
AccuracySec=1s
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable warp-observer.timer
systemctl restart warp-observer.timer
systemctl start warp-observer.service
systemctl is-active warp-observer.timer
