#!/usr/bin/env bash
# Mission 4 setup: builds a small, broken copy of Northstar's network using
# network namespaces. Nothing leaves the lab, and nothing here needs sudo.
# Run it only through the Mission's line, from ~/m4lab/mission:
#   unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash setup-mission-4.sh && exec bash'
# Type exit to leave the lab: it stops and disappears. Run the line again to rebuild it.
set -euo pipefail
PORTAL_DIR="${PORTAL_DIR:-$HOME/m4lab/mission/portal}"

# Refuse to run outside a private user namespace (with sudo, for example),
# so this script can never change your real network.
read -r _ _ map_count < /proc/self/uid_map
if [ "$map_count" = 4294967295 ]; then
  echo "Run this only through the unshare line in Mission 4, never with sudo." >&2
  exit 1
fi

if ip netns list | grep -qE '^(ws|rtr|portal)( |$)'; then
  echo "The Mission 4 lab already exists in this shell. Type exit, then run the unshare line again." >&2
  exit 1
fi

# Stops every process in the three hosts and removes them.
teardown() {
  for ns in ws rtr portal; do
    for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
    ip netns del "$ns" 2>/dev/null || true
  done
}

# Three hosts: a staff workstation, the router, and the research portal server.
for ns in ws rtr portal; do ip netns add "$ns"; ip -n "$ns" link set lo up; done

# Cables: ws0 <-> r30 (staff network), r40 <-> p0 (server network).
ip link add ws0 netns ws type veth peer name r30 netns rtr
ip link add r40 netns rtr type veth peer name p0 netns portal

# Router: one address on each network, forwarding on.
ip -n rtr addr add 10.20.30.1/24 dev r30
ip -n rtr addr add 10.20.40.1/24 dev r40
ip -n rtr link set r30 down
ip -n rtr link set r40 up
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1

# Workstation.
ip -n ws addr add 10.20.30.70/24 dev ws0
ip -n ws link set ws0 up
ip -n ws route add default via 10.20.30.254

# Portal server.
ip -n portal addr add 10.20.40.10/24 dev p0
ip -n portal link set p0 up

# The portal web service (a one-page site on TCP port 8080).
mkdir -p "$PORTAL_DIR"
printf '<h1>Northstar Research portal</h1>\n<p>Connection restored.</p>\n' > "$PORTAL_DIR/index.html"
ip netns exec portal nohup python3 -m http.server 8080 --bind 127.0.0.1 \
  --directory "$PORTAL_DIR" > /dev/null 2>&1 &

# Cleanup guard: when the lab shell (this script's parent) ends, stop every
# process left in the three hosts, so nothing keeps running after exit.
LAB_SHELL=$PPID
( trap '' HUP INT
  while kill -0 "$LAB_SHELL" 2>/dev/null; do sleep 2; done
  teardown ) > /dev/null 2>&1 &

sleep 1
echo "Setup complete. Staff report: \"portal.lab.test (10.20.40.10) won't load from my workstation.\""
