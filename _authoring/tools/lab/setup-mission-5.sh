#!/usr/bin/env bash
# Mission 5 setup: builds a working copy of Northstar's staff and server
# networks using network namespaces. Nothing leaves the lab, and nothing
# here needs sudo. Needs dnsd.py from the DNS lesson in the current folder.
# Run it only through the Mission's line, from ~/m5lab/mission:
#   unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash setup-mission-5.sh && exec bash'
# Type exit to leave the lab: it stops and disappears. The logs stay in ./lab.
set -euo pipefail
HERE="$(pwd)"
LAB="${LAB:-$HERE/lab}"

# Refuse to run outside a private user namespace (with sudo, for example),
# so this script can never change your real network or your real resolver.
read -r _ _ map_count < /proc/self/uid_map
if [ "$map_count" = 4294967295 ]; then
  echo "Run this only through the unshare line in Mission 5, never with sudo." >&2
  exit 1
fi

if [ ! -f "$HERE/dnsd.py" ]; then
  echo "dnsd.py not found here. Copy it from the DNS lesson into this folder first." >&2; exit 1
fi
if ip netns list | grep -qE '^(ws|ns1|rtr|portal)( |$)'; then
  echo "The Mission 5 lab already exists in this shell. Type exit, then run the unshare line again." >&2
  exit 1
fi
if [ -e /etc/netns/ws ]; then
  echo "/etc/netns/ws is left over from an older lab and would hide the lab's resolver file." >&2
  echo "Remove it in a normal terminal with: sudo rm -rf /etc/netns/ws" >&2
  exit 1
fi
command -v busybox > /dev/null || { echo "Install busybox first: sudo apt install busybox" >&2; exit 1; }

# Stops every process in the four hosts and removes them.
teardown() {
  for ns in ws ns1 rtr portal; do
    for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
    ip netns del "$ns" 2>/dev/null || true
  done
}

mkdir -p "$LAB/www"
: > "$LAB/udhcpd.leases"

# The lab's own resolver file. Inside the lab (this private mount namespace
# only) it is mounted over the file /etc/resolv.conf points to, so the
# workstation's DHCP client can write it. Your real resolver file is untouched.
: > "$LAB/resolv.conf"
RESOLV="$(readlink -m /etc/resolv.conf)"
if [ ! -e "$RESOLV" ]; then
  mkdir -p "$(dirname "$RESOLV")" && : > "$RESOLV" || {
    echo "Can't prepare $RESOLV inside the lab; see the Mission's troubleshooting note." >&2; exit 1; }
fi
mount --bind "$LAB/resolv.conf" "$RESOLV"

for ns in ws ns1 rtr portal; do ip netns add "$ns"; ip -n "$ns" link set lo up; done

# Staff network: a switch (bridge) inside the router, with the workstation and DNS server plugged in.
ip -n rtr link add br30 type bridge
ip link add ws0 netns ws type veth peer name sw-ws netns rtr
ip link add eth0 netns ns1 type veth peer name sw-ns1 netns rtr
for p in sw-ws sw-ns1; do ip -n rtr link set "$p" master br30; ip -n rtr link set "$p" up; done
ip -n rtr addr add 10.20.30.1/24 dev br30
ip -n rtr link set br30 up
ip -n ws link set ws0 up

# Server network.
ip link add r40 netns rtr type veth peer name p0 netns portal
ip -n rtr addr add 10.20.40.1/24 dev r40
ip -n rtr link set r40 up
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1

# DNS server ns1.
ip -n ns1 addr add 10.20.30.65/24 dev eth0
ip -n ns1 link set eth0 up
ip -n ns1 route add default via 10.20.30.1
cat > "$LAB/mission-zone.json" <<'ZONE'
{"ttl": 300, "records": {
 "lab.test.": {"NS": ["ns1.lab.test."]},
 "ns1.lab.test.": {"A": ["10.20.30.65"]},
 "portal.lab.test.": {"A": ["10.20.40.10"]},
 "www.lab.test.": {"CNAME": ["portal.lab.test."]},
 "10.40.20.10.in-addr.arpa.": {"PTR": ["portal.lab.test."]}}}
ZONE
ip netns exec ns1 nohup python3 "$HERE/dnsd.py" 10.20.30.65 "$LAB/mission-zone.json" \
  --log "$LAB/dns-queries.log" > /dev/null 2>&1 &

# Portal web server, logging every request.
ip -n portal addr add 10.20.40.10/24 dev p0
ip -n portal link set p0 up
ip -n portal route add default via 10.20.40.1
printf '<h1>Northstar Research portal</h1>\n' > "$LAB/www/index.html"
ip netns exec portal nohup python3 -m http.server 80 --bind 10.20.40.10 \
  --directory "$LAB/www" > "$LAB/portal-access.log" 2>&1 &

# DHCP server on the router's staff side.
cat > "$LAB/udhcpd.conf" <<CONF
start 10.20.30.100
end 10.20.30.199
interface br30
lease_file $LAB/udhcpd.leases
pidfile $LAB/udhcpd.pid
option subnet 255.255.255.0
option router 10.20.30.1
option dns 10.20.30.65
option domain lab.test
option lease 3600
max_leases 100
auto_time 5
CONF
ip netns exec rtr busybox udhcpd -f "$LAB/udhcpd.conf" > "$LAB/udhcpd.log" 2>&1 &

# The workstation's DHCP client script: applies the lease and writes its resolver file.
cat > "$LAB/udhcpc.script" <<'SCRIPT'
#!/bin/sh
# Called by busybox udhcpc with the lease details in environment variables.
# Lab only: inside the lab, /etc/resolv.conf is the lab's own file.
case "$(cat /proc/self/uid_map)" in *4294967295*) echo "Lab only: run it inside the Mission 5 lab." >&2; exit 1;; esac
case "$1" in
  bound|renew)
    ip -4 addr flush dev "$interface"
    ip addr add "$ip/${mask:-24}" dev "$interface"
    for r in $router; do ip route replace default via "$r" dev "$interface"; break; done
    : > /etc/resolv.conf
    [ -n "$domain" ] && echo "search $domain" >> /etc/resolv.conf
    for d in $dns; do echo "nameserver $d" >> /etc/resolv.conf; done
    ;;
esac
SCRIPT
chmod 755 "$LAB/udhcpc.script"

# Cleanup guard: when the lab shell (this script's parent) ends, stop every
# process left in the four hosts, so nothing keeps running after exit.
LAB_SHELL=$PPID
( trap '' HUP INT
  while kill -0 "$LAB_SHELL" 2>/dev/null; do sleep 2; done
  teardown ) > /dev/null 2>&1 &

sleep 1
echo "Setup complete. The workstation ws has no address yet. Logs and scripts are in $LAB."
