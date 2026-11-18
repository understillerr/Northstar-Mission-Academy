#!/usr/bin/env bash
# Mission 6 setup: builds Northstar's network as four zones plus an internet
# host using network namespaces, with NO filtering between zones yet.
# Nothing leaves the lab, and nothing here needs sudo.
# Run it only through the Mission's line, from ~/m6lab/mission:
#   unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash setup-mission-6.sh && exec bash'
# Type exit to leave the lab: it stops and disappears. Run the line again to rebuild it.
set -euo pipefail
HERE="$(pwd)"
LAB="${LAB:-$HERE/lab}"
HOSTS="ws adm portal db guest instr inet rtr"

# Refuse to run outside a private user namespace (with sudo, for example),
# so this script can never change your real network or your real firewall.
read -r _ _ map_count < /proc/self/uid_map
if [ "$map_count" = 4294967295 ]; then
  echo "Run this only through the unshare line in Mission 6, never with sudo." >&2
  exit 1
fi

if ! command -v nft > /dev/null; then
  echo "nft not found. In a normal terminal, install it once with: sudo apt install nftables" >&2
  exit 1
fi

if ip netns list | grep -qE '^(ws|adm|portal|db|guest|instr|inet|rtr)( |$)'; then
  echo "The Mission 6 lab already exists in this shell. Type exit, then run the unshare line again." >&2
  exit 1
fi

# Stops every process in the eight hosts and removes them.
teardown() {
  for ns in $HOSTS; do
    for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
    ip netns del "$ns" 2>/dev/null || true
  done
}

mkdir -p "$LAB"
for ns in $HOSTS; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
# Where br_netfilter is loaded, make the bridges plain switches (see the Mission text).
ip netns exec rtr sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 2>/dev/null || true

# plug HOST into the router: plug HOST IFACE-ON-ROUTER ADDRESS/PREFIX GATEWAY [BRIDGE]
plug() {
  ip link add eth0 netns "$1" type veth peer name "$2" netns rtr
  ip -n "$1" addr add "$3" dev eth0
  ip -n "$1" link set eth0 up
  ip -n "$1" route add default via "$4"
  if [ -n "${5:-}" ]; then ip -n rtr link set "$2" master "$5"; fi
  ip -n rtr link set "$2" up
}
for br in br30 br40; do ip -n rtr link add "$br" type bridge; ip -n rtr link set "$br" up; done
ip -n rtr addr add 10.20.30.1/24 dev br30
ip -n rtr addr add 10.20.40.1/24 dev br40
plug ws     p-ws     10.20.30.70/24   10.20.30.1   br30
plug adm    p-adm    10.20.30.5/24    10.20.30.1   br30
plug portal p-portal 10.20.40.10/24   10.20.40.1   br40
plug db     p-db     10.20.40.50/24   10.20.40.1   br40
plug guest  guest0   10.20.50.20/24   10.20.50.1
plug instr  instr0   10.20.60.15/24   10.20.60.1
plug inet   wan0     198.51.100.25/24 198.51.100.1
ip -n rtr addr add 10.20.50.1/24 dev guest0
ip -n rtr addr add 10.20.60.1/24 dev instr0
ip -n rtr addr add 198.51.100.1/24 dev wan0

# Services: a tiny TCP listener that sends a one-line banner.
cat > "$LAB/listen.py" <<'PY'
import socket, sys, threading
addr, port, banner = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((addr, port)); s.listen(16)
while True:
    c, _ = s.accept()
    try: c.sendall((banner + "\r\n").encode())
    finally: c.close()
PY
svc() { ip netns exec "$1" nohup python3 "$LAB/listen.py" "$2" "$3" "$4" > /dev/null 2>&1 & }
svc portal 10.20.40.10   80   "HTTP/1.0 200 OK (portal web)"
svc portal 10.20.40.10   22   "SSH-2.0-portal-admin"
svc portal 10.20.40.10   9100 "collector ready"
svc db     10.20.40.50   5432 "db: PostgreSQL-style listener"
svc instr  10.20.60.15   80   "HTTP/1.0 200 OK (instrument panel)"
svc inet   198.51.100.25 80   "HTTP/1.0 200 OK (internet site)"
svc inet   198.51.100.25 443  "internet site, TLS port (banner only)"
svc ws     10.20.30.70   22   "SSH-2.0-staff-workstation"

# Cleanup guard: when the lab shell (this script's parent) ends, stop every
# process left in the eight hosts, so nothing keeps running after exit.
LAB_SHELL=$PPID
( trap '' HUP INT
  while kill -0 "$LAB_SHELL" 2>/dev/null; do sleep 2; done
  teardown ) > /dev/null 2>&1 &

sleep 1
echo "Setup complete. Every zone can currently reach every other zone. Run: bash test-matrix.sh"
