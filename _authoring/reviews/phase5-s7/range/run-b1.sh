#!/usr/bin/env bash
# Northstar range, build B1: one full run in the throwaway distro (root). The PowerShell side imports
# the distro, writes /etc/northstar-throwaway, runs this, then unregisters the distro and compares
# wsl -l -v with the list taken before the import (R8 outside the distro).
#   bash run-b1.sh COURSE_FOLDER OUTDIR [TREE.tar.gz]
# Order: memory sampler (R9), range-up as root, a learner account with sudo (R7), range-accept as that
# learner, range-down as root, wall times and peak memory.
set -u
C="$1"; OUT="$2"; TAR="${3:-}"; HERE="$(cd "$(dirname "$0")" && pwd)"
sec() { echo; echo "=== $(date -u +%H:%M:%SZ) $*"; }
mkdir -p "$OUT"
sec "RUN B1 START"; date -u; for f in range-up.sh range-accept.sh range-down.sh run-b1.sh; do printf '%-16s sha256 %s\n' "$f" "$(sha256sum "$HERE/$f" | cut -c1-16)"; done
( while :; do awk '/MemAvailable/{print $2}' /proc/meminfo; sleep 2; done ) > "$OUT/memavail.txt" &
SAMP=$!
base=$(awk '/MemAvailable/{print $2}' /proc/meminfo); tot=$(awk '/MemTotal/{print $2}' /proc/meminfo)
echo "WSL VM MemTotal $((tot/1024)) MB, MemAvailable before range-up $((base/1024)) MB"
t0=$(date +%s); bash "$HERE/range-up.sh" "$C" "$OUT" "$TAR" > "$OUT/range-up.txt" 2>&1; ru=$?; t1=$(date +%s)
echo "range-up exit $ru, $((t1-t0)) s"; tail -1 "$OUT/range-up.txt"
up=$(sort -n "$OUT/memavail.txt" | head -1)
sec "LEARNER ACCOUNT (R7: a normal user with sudo; NOPASSWD only so the run needs no typing)"
id learner > /dev/null 2>&1 || useradd -m -s /bin/bash -G sudo learner
echo 'learner ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/90-northstar-learner; chmod 440 /etc/sudoers.d/90-northstar-learner; id learner
cp "$HERE/range-accept.sh" /home/learner/; chown learner: /home/learner/range-accept.sh
t2=$(date +%s); su - learner -c 'bash ~/range-accept.sh' > "$OUT/range-accept.txt" 2>&1; ra=$?; t3=$(date +%s)
echo "range-accept exit $ra, $((t3-t2)) s"; tail -1 "$OUT/range-accept.txt"
sleep 4; low=$(sort -n "$OUT/memavail.txt" | head -1)
t4=$(date +%s); bash "$HERE/range-down.sh" > "$OUT/range-down.txt" 2>&1; rd=$?; t5=$(date +%s)
echo "range-down exit $rd, $((t5-t4)) s"; grep 'TEARDOWN INSIDE' "$OUT/range-down.txt"
kill "$SAMP"; aft=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
sec "R9 COST"
echo "wall: range-up $((t1-t0)) s, acceptance $((t3-t2)) s, range-down $((t5-t4)) s"
echo "memory (WSL VM, MemAvailable sampled every 2 s): before $((base/1024)) MB, lowest after range-up $((up/1024)) MB, lowest overall $((low/1024)) MB, after range-down $((aft/1024)) MB"
echo "peak used by the range: about $(( (base-low)/1024 )) MB above the idle distro"
du -sh /var/lib/northstar/noble-base | cut -f1 | sed 's/^/base tree on disk: /'
sec "RUN B1 END"; echo "exits: up $ru accept $ra down $rd"
