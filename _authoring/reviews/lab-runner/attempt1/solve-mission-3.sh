#!/usr/bin/env bash
# Mission 3 reference solution for the lab runner, written from the page's tasks 5 and 6.
# Uses the override way ("systemctl edit UNIT" without --full), written without an editor.
set -euo pipefail
A=northstar-report
useradd --system --no-create-home --shell /usr/sbin/nologin "$A"
id "$A"
chown root:root /opt/northstar /opt/northstar/report.sh
chmod 755 /opt/northstar /opt/northstar/report.sh
chown -R "$A:$A" /var/lib/northstar-report
chmod 750 /var/lib/northstar-report
chmod 640 /var/lib/northstar-report/report.log
mkdir -p /etc/systemd/system/northstar-report.service.d
printf '[Service]\nUser=%s\n' "$A" > /etc/systemd/system/northstar-report.service.d/override.conf
systemctl daemon-reload
