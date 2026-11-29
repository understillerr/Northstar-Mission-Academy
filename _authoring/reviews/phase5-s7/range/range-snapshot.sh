#!/usr/bin/env bash
# Northstar range, build B2 (RANGE-DESIGN.txt R5): range-snapshot. Learner side. It judges nothing.
# Run as the learner (a normal user with sudo) in the range distro:   bash range-snapshot.sh [OUTDIR]
# Collects the listed state of every host into one archive, OUTDIR/range-snapshot-<UTC time>.tar.gz (default OUTDIR:
# your home folder), with SHA256SUMS inside it and the archive's own SHA-256 beside it. Hand the archive in with your
# report. What it collects, per host:
#   every container (rtr adm ns1 portal db logs): enabled units, the unit files under /etc/systemd/system, failed
#     units, modes and owners of the listed paths below, every authorized_keys file, listening sockets, the last
#     500 lines of syslog and auth.log
#   rtr: the live ruleset (nft -s: without counters), /etc/nftables.conf, the DHCP config and the leases
#   ns1: the lab zone          adm: the config repo's log, status, file list and CHANGES.jsonl
#   logs: the last 5000 lines of every file in /var/log/remote and the archive files of the last 14 days
#   ws guest instr inet (namespaces): addresses, routes, listening sockets
set -u
OUT=${1:-$HOME}; STAMP=$(date -u +%Y%m%dT%H%M%SZ); NAME=range-snapshot-$STAMP
mkdir -p "$OUT" || { echo "STOP: cannot make $OUT"; exit 1; }
H=/var/lib/northstar/hosts; LAB=/var/lib/northstar/lab
CONTAINERS="rtr adm ns1 portal db logs"; NSHOSTS="ws guest instr inet"
PATHS='/etc/nftables.conf /etc/sudoers /etc/sudoers.d /etc/sudoers.d/* /etc/systemd/system/*.service /etc/systemd/system/*.timer
/etc/systemd/system/*.d /etc/systemd/system/*.d/* /usr/local/bin /usr/local/bin/* /usr/local/sbin /usr/local/sbin/*
/usr/local/lib/northstar /usr/local/lib/northstar/* /opt /opt/* /opt/*/* /srv /srv/* /srv/www/* /root/.ssh /root/.ssh/*
/home/* /home/*/.ssh /home/*/.ssh/* /var/lib/northstar-report /var/lib/northstar-report/* /etc/ssl/northstar /etc/ssl/northstar/*'
P1=$(printf '%s' "$PATHS" | tr '\n' ' ')   # the globs stay text here; they expand inside each container
in_c() { sudo systemd-run -M "$1" --collect --wait -q -P "${@:2}"; }   # --collect: leave no failed transient unit behind
[ "$(id -u)" != 0 ] || { echo "STOP: run as the learner, not root (the script uses sudo where it must)"; exit 1; }
W=$(mktemp -d); S=$W/$NAME; mkdir -p "$S"
echo "collecting into $S"
{ echo "snapshot $NAME"; date -u +'taken %Y-%m-%dT%H:%M:%SZ'; echo "by $(id -un) on $(hostname)"
  echo "script sha256 $(sha256sum "$0" | cut -d' ' -f1)"; echo "ws address $(cat "$LAB/ws-address" 2>/dev/null)"
  sudo machinectl list --no-legend --no-pager | awk '{print "machine", $1}'; } > "$S/snapshot.txt"
for h in $CONTAINERS; do
  D=$S/$h; mkdir -p "$D/unit-files"
  in_c "$h" systemctl list-unit-files --state=enabled --no-legend --no-pager | awk '{print $1}' | sort > "$D/units-enabled.txt"
  in_c "$h" systemctl --failed --no-legend --no-pager --plain | awk '{print $1}' | grep -v '^run-u[0-9]*\.service$' | sort > "$D/units-failed.txt"   # run-uN: transient units of systemd-run (this script, range-accept), not the host's own
  for f in $(sudo find "$H/$h/root/etc/systemd/system" -type f | sort); do
    rel=${f#$H/$h/root/etc/systemd/system/}; mkdir -p "$D/unit-files/$(dirname "$rel")"; sudo cat "$f" > "$D/unit-files/$rel"; done
  in_c "$h" bash -c "shopt -s nullglob; for p in $P1; do [ -e \"\$p\" ] && stat -c '%a %U:%G %F %n' \"\$p\"; done | sort -k4 -u" > "$D/modes.txt"
  in_c "$h" bash -c 'shopt -s nullglob; for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do echo "== $f"; cat "$f"; done' > "$D/authorized_keys.txt"
  in_c "$h" ss -ltnuH | awk '{print $1, $5}' | sort -u > "$D/listening.txt"
  in_c "$h" bash -c 'tail -n 500 /var/log/syslog 2>/dev/null' > "$D/syslog-tail.txt"
  in_c "$h" bash -c 'tail -n 500 /var/log/auth.log 2>/dev/null' > "$D/auth-tail.txt"
done
in_c rtr nft -s list ruleset > "$S/rtr/nft-ruleset.txt"
sudo cat "$H/rtr/root/etc/nftables.conf" > "$S/rtr/etc-nftables.conf"
sudo cat "$H/rtr/root/etc/udhcpd.conf" > "$S/rtr/udhcpd.conf"
in_c rtr busybox dumpleases -f /var/lib/udhcpd/udhcpd.leases > "$S/rtr/leases.txt" 2>&1
sudo cat "$H/ns1/root/etc/northstar/lab-zone.json" > "$S/ns1/lab-zone.json"
R=/srv/northstar-config; mkdir -p "$S/adm/config-repo"
in_c adm git -c safe.directory='*' -C $R log --format='%H %ad %an %s' --date=iso > "$S/adm/config-repo/log.txt"
in_c adm git -c safe.directory='*' -C $R status --porcelain > "$S/adm/config-repo/status.txt"
in_c adm git -c safe.directory='*' -C $R ls-files -s > "$S/adm/config-repo/files.txt"
sudo cat "$H/adm/root$R/CHANGES.jsonl" > "$S/adm/config-repo/CHANGES.jsonl" 2>/dev/null
mkdir -p "$S/logs/remote/archive"
for f in $(sudo find "$H/logs/root/var/log/remote" -maxdepth 1 -type f -name '*.log' | sort); do sudo tail -n 5000 "$f" > "$S/logs/remote/$(basename "$f")"; done
for f in $(sudo find "$H/logs/root/var/log/remote/archive" -type f -name '*.log' -mtime -15 2>/dev/null | sort | tail -n 14); do sudo cat "$f" > "$S/logs/remote/archive/$(basename "$f")"; done
for h in $NSHOSTS; do
  D=$S/ns-$h; mkdir -p "$D"
  sudo ip -n "$h" -br addr > "$D/addr.txt"; sudo ip -n "$h" route > "$D/route.txt"
  sudo ip netns exec "$h" ss -ltnuH | awk '{print $1, $5}' | sort -u > "$D/listening.txt"
done
( cd "$S" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs -d '\n' sha256sum > SHA256SUMS )
tar -C "$W" --owner=0 --group=0 --numeric-owner --sort=name -czf "$OUT/$NAME.tar.gz" "$NAME"
( cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )
[ -s "$OUT/$NAME.tar.gz" ] || { echo "STOP: no archive written"; exit 1; }
echo "files: $(wc -l < "$S/SHA256SUMS"); archive $OUT/$NAME.tar.gz $(cut -c1-16 "$OUT/$NAME.tar.gz.sha256")"
rm -rf "$W"
