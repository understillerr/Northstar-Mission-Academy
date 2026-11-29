#!/usr/bin/env bash
# Lab runner step C1: Mission 3 end to end on a throwaway WSL distro. Run as root:
#   wsl -d northstar-lab -u root -- bash run-mission-3.sh <course folder as /mnt/c path>
# Order: environment, baseline lists, checker before setup (must fail), the page's setup,
# tasks 1 to 3 evidence, checker before fix (must fail), solution, a by-hand run and a
# timer run, checker after fix (must pass), the page's WSL2 cleanup, lists compared.
set -u
C="$1"; H="$(dirname "$0")"; M="$C/_authoring/lessons/03-linux-fundamentals/mission.md"
W=/root/m3; rm -rf "$W"; mkdir -p "$W"
sec() { echo; echo "=== $(date -u +%H:%M:%SZ) $*"; }
lists() { systemctl list-unit-files --no-pager --no-legend | sort; systemctl list-timers --all --no-pager --no-legend | awk '{print $NF, $(NF-1)}' | sort; cut -d: -f1 /etc/passwd | sort; cut -d: -f1 /etc/group | sort; }
sec "ENVIRONMENT"; date; grep PRETTY /etc/os-release; uname -r; systemctl --version | head -1; echo "is-system-running: $(systemctl is-system-running)"; id -un
sec "BASELINE LISTS"; lists > "$W/before.txt"; wc -l < "$W/before.txt"
sec "EXTRACT SETUP FROM THE PAGE"; awk '/^```/{n++; next} n==1' "$M" > "$W/setup-mission-3.sh"; wc -l < "$W/setup-mission-3.sh"; sha256sum "$W/setup-mission-3.sh" | cut -c1-16; head -1 "$W/setup-mission-3.sh"; tail -1 "$W/setup-mission-3.sh"
sec "CHECKER BEFORE SETUP (must fail)"; bash "$H/check-mission-3.sh"; echo "checker exit: $?"
sec "SETUP (page's script)"; bash "$W/setup-mission-3.sh"; echo "setup exit: $?"
sec "WAIT FOR THE FIRST RUN (the page: wait two minutes; up to 200 s for report.log)"; for i in $(seq 1 40); do [ -s /var/lib/northstar-report/report.log ] && break; sleep 5; done; echo "waited about $(( (i-1)*5 )) s; uptime: $(cut -d' ' -f1 /proc/uptime) s"
sec "TASK 1"; systemctl list-timers --no-pager | grep -i northstar; systemctl cat northstar-report.timer northstar-report.service --no-pager
sec "TASK 2"; systemctl show -p User northstar-report.service; tail -n 3 /var/lib/northstar-report/report.log; ls -l /var/lib/northstar-report/report.log; journalctl -u northstar-report.service --no-pager -n 10
sec "TASK 3"; ls -l /opt/northstar/report.sh; ls -ld /opt/northstar; echo "find /opt -perm -0002:"; find /opt -perm -0002
sec "CHECKER BEFORE FIX (must fail)"; bash "$H/check-mission-3.sh"; echo "checker exit: $?"
sec "SOLUTION"; bash "$H/solve-mission-3.sh"; echo "solve exit: $?"
sec "TASK 6"; systemctl cat northstar-report.service --no-pager; systemctl show -p User northstar-report.service
sec "TASK 7 by hand"; systemctl start northstar-report.service; echo "start exit: $?"; tail -n 3 /var/lib/northstar-report/report.log; systemctl status northstar-report.service --no-pager | grep -E 'Process:|Active:'
sec "TASK 7 timer run (wait up to 200 s for a line the timer writes)"; n0=$(wc -l < /var/lib/northstar-report/report.log); for i in $(seq 1 40); do sleep 5; [ "$(wc -l < /var/lib/northstar-report/report.log)" -gt "$n0" ] && break; done; echo "waited $((i*5)) s"; tail -n 3 /var/lib/northstar-report/report.log; journalctl -u northstar-report.service --no-pager -n 6
sec "TASK 8"; stat -c '%U %G %a %n' /opt/northstar /opt/northstar/report.sh /var/lib/northstar-report /var/lib/northstar-report/report.log; echo "find /opt/northstar -perm -0002:"; find /opt/northstar -perm -0002
sec "CHECKER AFTER FIX (must pass)"; bash "$H/check-mission-3.sh"; echo "checker exit: $?"
sec "CLEANUP (page's WSL2 block, ACCOUNT=northstar-report, plus the override folder)"
systemctl disable --now northstar-report.timer; rm /etc/systemd/system/northstar-report.service /etc/systemd/system/northstar-report.timer; [ -d /etc/systemd/system/northstar-report.service.d ] && [ -d /etc/systemd/system/northstar-report.service.d ] && rm -r /etc/systemd/system/northstar-report.service.d; systemctl daemon-reload; rm -r /opt/northstar /var/lib/northstar-report; userdel northstar-report; echo "cleanup done"
sec "LISTS AFTER CLEANUP vs BASELINE"; lists > "$W/after.txt"; if diff "$W/before.txt" "$W/after.txt"; then echo "LISTS IDENTICAL"; else echo "LISTS DIFFER"; fi
sec "END"
