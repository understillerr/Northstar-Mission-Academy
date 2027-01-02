#!/usr/bin/env python3
"""Mission 6 lab generator (Python 3 standard library only).

  python3 mission6.py make --seed 0

make writes three files into this folder (or into --out FOLDER):
  setup-mission-6.sh  builds Northstar's network with no firewall rules
  test-matrix.sh      tries every flow in the policy and prints PASS or FAIL
  zones.txt           your zone table, policy and task commands for this seed
Seed 0, the default, builds the network exactly as the Mission page shows it.
Any other seed (a whole number from 0 to 2147483647) gives every host its own
address inside the same five networks, and the collector and the database their
own ports, so your ruleset and your test results belong to your attempt. The
same seed gives the same three files, byte for byte, on any Python 3: the values
come from SHA-256 of the seed, not from the random module. Every address is lab
space (10.20.x.x) or a documentation range (198.51.100.0/24).
The two scripts are the templates at the end of this file: make copies them and
puts your seed's plug, svc and try lines where they say @PLUG@, @SVC@ and @TRY@.
"""
import argparse
import hashlib
import os

SEED0 = {'ws': 70, 'adm': 5, 'portal': 10, 'db': 50, 'guest': 20, 'instr': 15,
         'inet': 25, 'collector': 9100, 'dbport': 5432}
NETS = {'ws': '10.20.30.', 'adm': '10.20.30.', 'portal': '10.20.40.', 'db': '10.20.40.',
        'guest': '10.20.50.', 'instr': '10.20.60.', 'inet': '198.51.100.'}

# host, router interface, gateway, bridge ('' = none)
PLUGS = [('ws', 'p-ws', '10.20.30.1', 'br30'), ('adm', 'p-adm', '10.20.30.1', 'br30'),
         ('portal', 'p-portal', '10.20.40.1', 'br40'), ('db', 'p-db', '10.20.40.1', 'br40'),
         ('guest', 'guest0', '10.20.50.1', ''), ('instr', 'instr0', '10.20.60.1', ''),
         ('inet', 'wan0', '198.51.100.1', '')]
# host, port (a number, or the name of a seeded port), banner
SERVICES = [('portal', 80, 'HTTP/1.0 200 OK (portal web)'), ('portal', 22, 'SSH-2.0-portal-admin'),
            ('portal', 'collector', 'collector ready'), ('db', 'dbport', 'db: PostgreSQL-style listener'),
            ('instr', 80, 'HTTP/1.0 200 OK (instrument panel)'), ('inet', 80, 'HTTP/1.0 200 OK (internet site)'),
            ('inet', 443, 'internet site, TLS port (banner only)'), ('ws', 22, 'SSH-2.0-staff-workstation')]
# from, to, port, what the policy expects, description
TRIES = [('ws', 'portal', 80, 'allow', 'staff to portal web'),
         ('ws', 'portal', 22, 'deny', 'staff to portal admin'),
         ('adm', 'portal', 22, 'allow', 'admin workstation to portal admin'),
         ('ws', 'db', 'dbport', 'deny', 'staff to database'),
         ('ws', 'inet', 80, 'allow', 'staff to internet web'),
         ('ws', 'inet', 443, 'allow', 'staff to internet https'),
         ('adm', 'instr', 80, 'allow', 'admin workstation to instrument panel'),
         ('ws', 'instr', 80, 'deny', 'staff to instrument panel'),
         ('guest', 'inet', 80, 'allow', 'guest to internet web'),
         ('guest', 'inet', 443, 'allow', 'guest to internet https'),
         ('guest', 'portal', 80, 'deny', 'guest to portal web'),
         ('guest', 'ws', 22, 'deny', 'guest to staff workstation'),
         ('guest', 'portal', 22, 'deny', 'guest to portal admin'),
         ('guest', 'db', 'dbport', 'deny', 'guest to database'),
         ('instr', 'portal', 'collector', 'allow', 'instrument to collector'),
         ('instr', 'portal', 80, 'deny', 'instrument to portal web'),
         ('instr', 'db', 'dbport', 'deny', 'instrument to database'),
         ('instr', 'inet', 80, 'deny', 'instrument to internet'),
         ('instr', 'inet', 443, 'deny', 'instrument to internet https'),
         ('portal', 'ws', 22, 'deny', 'server zone to staff workstation'),
         ('inet', 'portal', 80, 'deny', 'internet to portal web'),
         ('inet', 'db', 'dbport', 'deny', 'internet to database'),
         ('inet', 'ws', 22, 'deny', 'internet to staff workstation')]
CHANGE_REQUEST = ('adm', 'db', 'dbport', 'allow', 'admin workstation to database (change request)')
MAX_SEED = 2147483647


def pick(seed, name, low, high, taken=()):
    """A whole number from low to high, fixed by the seed and the name (SHA-256, not random)."""
    n = 0
    while True:
        digest = hashlib.sha256(('mission6:%d:%s:%d' % (seed, name, n)).encode()).digest()
        value = low + int.from_bytes(digest[:8], 'big') % (high - low + 1)
        if value not in taken:
            return value
        n += 1


def lab_values(seed):
    """Every host's address and the two seeded ports for this seed."""
    if seed == 0:
        v = dict(SEED0)
    else:
        v = {'ws': pick(seed, 'ws', 2, 254), 'portal': pick(seed, 'portal', 2, 254)}
        v['adm'] = pick(seed, 'adm', 2, 254, {v['ws']})
        v['db'] = pick(seed, 'db', 2, 254, {v['portal']})
        for host in ('guest', 'instr', 'inet'):
            v[host] = pick(seed, host, 2, 254)
        v['collector'] = pick(seed, 'collector', 9000, 9999)
        v['dbport'] = pick(seed, 'dbport', 5400, 5499)
    addr = {host: NETS[host] + str(v[host]) for host in NETS}
    return addr, {'collector': v['collector'], 'dbport': v['dbport']}


def try_line(t, addr, ports):
    port = ports.get(t[2], t[2])
    return 'try %-6s %-13s %-4s %-5s "%s"' % (t[0], addr[t[1]], port, t[3], t[4])


def render(seed):
    """The three files for this seed, as {name: text}."""
    addr, ports = lab_values(seed)
    plugs = []
    for host, iface, gw, br in PLUGS:
        line = 'plug %-6s %-8s %-16s ' % (host, iface, addr[host] + '/24')
        plugs.append(line + ('%-12s %s' % (gw, br) if br else gw))
    svcs = ['svc %-6s %-13s %-4s "%s"' % (h, addr[h], ports.get(p, p), b) for h, p, b in SERVICES]
    tries = [try_line(t, addr, ports) for t in TRIES]
    setup = SETUP_TEMPLATE.replace('@PLUG@', '\n'.join(plugs)).replace('@SVC@', '\n'.join(svcs))
    matrix = MATRIX_TEMPLATE.replace('@TRY@', '\n'.join(tries))
    a = dict(addr, seed=seed, cr=try_line(CHANGE_REQUEST, addr, ports), **ports)
    return {'setup-mission-6.sh': setup, 'test-matrix.sh': matrix, 'zones.txt': ZONES_TEMPLATE.format(**a)}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Mission 6 lab generator')
    sub = parser.add_subparsers(dest='command', required=True)
    make = sub.add_parser('make', help='write setup-mission-6.sh, test-matrix.sh and zones.txt')
    make.add_argument('--seed', type=int, default=0,
                      help='your attempt seed (default 0: the network the Mission page shows)')
    make.add_argument('--out', default='.', help='folder to write the files into (default: this folder)')
    args = parser.parse_args(argv)
    if not 0 <= args.seed <= MAX_SEED:
        parser.error('--seed must be a whole number from 0 to %d' % MAX_SEED)
    files = render(args.seed)
    os.makedirs(args.out, exist_ok=True)
    for name, text in files.items():
        with open(os.path.join(args.out, name), 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
    print('Seed %d: wrote %s.' % (args.seed, ', '.join(files)))
    print('Read both scripts before you run them. Your addresses and ports are in zones.txt.')


SETUP_TEMPLATE = r'''#!/usr/bin/env bash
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
@PLUG@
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
@SVC@

# Cleanup guard: when the lab shell (this script's parent) ends, stop every
# process left in the eight hosts, so nothing keeps running after exit.
LAB_SHELL=$PPID
( trap '' HUP INT
  while kill -0 "$LAB_SHELL" 2>/dev/null; do sleep 2; done
  teardown ) > /dev/null 2>&1 &

sleep 1
echo "Setup complete. Every zone can currently reach every other zone. Run: bash test-matrix.sh"
'''

MATRIX_TEMPLATE = r'''#!/usr/bin/env bash
# Mission 6 test matrix: tries every flow in Northstar's policy and reports
# OPEN (connected), CLOSED (refused) or FILTERED (no answer in 2 seconds).
# Run it in the lab shell: bash test-matrix.sh
ip netns exec rtr true 2>/dev/null || { echo "Run this in the lab shell, not a normal terminal." >&2; exit 1; }
try() {  # try FROM ADDRESS PORT EXPECTED DESCRIPTION
  local out
  if ip netns exec "$1" timeout 2 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null; then out=OPEN
  elif [ $? -eq 124 ]; then out=FILTERED
  else out=CLOSED; fi
  local ok="PASS"; [ "$out" = "OPEN" ] && [ "$4" = "deny" ] && ok="FAIL"
  [ "$out" != "OPEN" ] && [ "$4" = "allow" ] && ok="FAIL"
  printf "%-4s %-6s -> %-19s %-8s want %-5s %s\n" "$ok" "$1" "$2:$3" "$out" "$4" "$5"
}
@TRY@
'''

ZONES_TEMPLATE = '''Mission 6 lab, seed {seed}. Wherever the Mission page shows a seed 0 address or
port, use the one here. Run python3 mission6.py make --seed {seed} again any time
to get the same three files back.

Zone             Network          Router interface  Hosts
Staff            10.20.30.0/24    br30 (a bridge)   ws {ws} (a researcher), adm {adm} (the IT admin workstation)
Servers          10.20.40.0/24    br40 (a bridge)   portal {portal} (web on 80, admin on 22, data collector on {collector}), db {db} (database on {dbport})
Guest Wi-Fi      10.20.50.0/24    guest0            guest {guest}
Lab instruments  10.20.60.0/24    instr0            instr {instr} (web control panel on 80)
Internet         198.51.100.0/24  wan0              inet {inet} (a website on 80)

Northstar's policy. Traffic between zones is denied unless a line below allows it. Replies to allowed connections are always allowed.
1. Staff may reach the portal's website (TCP 80).
2. Only the admin workstation ({adm}) may reach the portal's admin service (TCP 22) and the instrument's control panel (TCP 80).
3. Staff and guests may browse the internet (TCP 80 and 443).
4. The lab instrument may send data to the portal's collector (TCP {collector}), and nothing else.
5. Staff may ping hosts in other zones, for troubleshooting.
6. Nothing may connect into the staff zone, and nothing from the internet may connect in at all.

The task commands that name these values, with yours filled in:
Task 1: ip netns exec guest timeout 2 bash -c 'exec 3<>/dev/tcp/{ws}/23'; echo $?
Task 7: ip netns exec ws ping -c 2 {portal}
        ip netns exec guest ping -c 2 -W 1 {portal}
Task 8: echo '{cr}' >> test-matrix.sh
'''

if __name__ == '__main__':
    main()
