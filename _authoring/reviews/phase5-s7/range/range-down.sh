#!/usr/bin/env bash
# Northstar range, build B1: range down. Run as root in the throwaway distro: bash range-down.sh
# Stops the containers and the namespace listeners, removes every network namespace, unmounts the
# overlays and removes the host trees (the read-only base tree stays until the distro is unregistered).
# Ends with the R8 proof inside the distro: machinectl list and ip netns list empty, no overlay left.
set -u
N=/var/lib/northstar; H=$N/hosts
sec() { echo; echo "=== $(date -u +%H:%M:%SZ) $*"; }
t0=$(date +%s)
[ -f /etc/northstar-throwaway ] || { echo "STOP: not the throwaway distro"; exit 1; }
sec "CONTAINERS"
for m in $(machinectl list --no-legend | awk '{print $1}'); do machinectl poweroff "$m"; echo "poweroff $m: $?"; done
for i in $(seq 1 60); do [ -z "$(machinectl list --no-legend)" ] && break; sleep 1; done
for m in $(machinectl list --no-legend | awk '{print $1}'); do echo "terminate $m (did not stop in 60 s)"; machinectl terminate "$m"; done
sleep 1; echo "containers stopped after $(( $(date +%s) - t0 )) s"
sec "NAMESPACE LISTENERS AND NAMESPACES"
for u in $(systemctl list-units 'nsl-*' --all --no-legend --plain | awk '{print $1}'); do systemctl stop "$u"; echo "stopped $u"; done
for ns in $(ip netns list | awk '{print $1}'); do
  for pid in $(ip netns pids "$ns" 2>/dev/null); do echo "kill $pid in $ns: $(tr '\0' ' ' < /proc/$pid/cmdline)"; kill "$pid" 2>/dev/null; done
  ip netns del "$ns"; done
rm -rf /etc/netns/ws
sec "OVERLAYS AND HOST TREES"
for d in "$H"/*/root; do [ -d "$d" ] && { umount "$d" && echo "umount $d"; }; done
rm -rf "$H"
sec "R8 PROOF INSIDE THE DISTRO"
m=$(machinectl list --no-legend | wc -l); n=$(ip netns list | wc -l); o=$(findmnt -t overlay -n | grep -c northstar); l=$(pgrep -fc 'listen.py|dnsd.py|udhcpd' || true)
echo "machinectl list: $m lines; ip netns list: $n lines; overlays: $o; lab processes: $l"
if [ "$m$n$o$l" = 0000 ]; then echo "TEARDOWN INSIDE: CLEAN"; else echo "TEARDOWN INSIDE: NOT CLEAN"; fi
sec "END: range down in $(( $(date +%s) - t0 )) s"
