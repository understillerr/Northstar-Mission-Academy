# Mission 6: Segment the research network and prove the rules work

Module 6: Network defenses

## Briefing

Northstar's network grew one room at a time, and it shows. Staff laptops, the research servers, the guest Wi-Fi and the lab instruments all hang off one router that forwards everything everywhere. A visiting researcher on guest Wi-Fi can reach the research database. A lab instrument running firmware nobody has patched since 2019 can browse the internet. The IT lead has written down what *should* be allowed, and you're going to enforce it.

Your assignment: turn Northstar's written segmentation policy into a firewall ruleset on the router, then prove it. "Prove" means two things. Everything the policy forbids must be blocked, and everything it allows must still work. A ruleset that blocks the database but also breaks the portal for staff is a failed change.

You'll build the network yourself, in your Linux terminal, with a setup script, using network namespaces as in Missions 4 and 5. It has five networks:

| Zone | Network | Router interface | Hosts |
| --- | --- | --- | --- |
| Staff | 10.20.30.0/24 | `br30` (a bridge) | `ws` 10.20.30.70 (a researcher), `adm` 10.20.30.5 (the IT admin workstation) |
| Servers | 10.20.40.0/24 | `br40` (a bridge) | `portal` 10.20.40.10 (web on 80, admin on 22, data collector on 9100), `db` 10.20.40.50 (database on 5432) |
| Guest Wi-Fi | 10.20.50.0/24 | `guest0` | `guest` 10.20.50.20 |
| Lab instruments | 10.20.60.0/24 | `instr0` | `instr` 10.20.60.15 (web control panel on 80) |
| Internet | 198.51.100.0/24 | `wan0` | `inet` 198.51.100.25 (a website on 80) |

This table and the policy below show seed 0's addresses and ports. Your lab is generated from your attempt's seed (see Set up the scenario), which gives every host its own address inside the same five networks and the collector and the database their own ports. Your `zones.txt` has this table and the policy with your values, plus the commands for tasks 1, 7 and 8 with your values filled in. Wherever this page shows a seed 0 address or port, use yours.

**Northstar's policy.** Traffic between zones is denied unless a line below allows it. Replies to allowed connections are always allowed.

1. Staff may reach the portal's website (TCP 80).
2. Only the admin workstation (10.20.30.5) may reach the portal's admin service (TCP 22) and the instrument's control panel (TCP 80).
3. Staff and guests may browse the internet (TCP 80 and 443).
4. The lab instrument may send data to the portal's collector (TCP 9100), and nothing else.
5. Staff may ping hosts in other zones, for troubleshooting.
6. Nothing may connect *into* the staff zone, and nothing from the internet may connect in at all.

Two notes on reading the policy. "The internet" means anything the router reaches through `wan0`. The internet host's default route points back at the router, so replies come home without address translation; a real router would also need source NAT for the 10.20.x.x addresses ([Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5)), but this Mission doesn't use it. And line 6 doesn't block replies: a reply to an allowed connection or ping coming back into the staff zone isn't a new connection *into* it.

Plan for two to three hours.

## Before you start

This Mission uses these lessons, most from Modules 4 to 6. Reread them if anything below is unfamiliar:

- [Firewalls](06-01_firewalls.md) (Lesson 6.1): nftables tables, chains, policies, rule order, connection tracking and counters.
- [Segmentation and zero trust](06-05_zero-trust.md) (Lesson 6.5): zones, deny-by-default between them, and documented allow rules.
- [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3): bridges, which is how two hosts share one router interface here.
- [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5): forwarding, and why a router's rules apply to traffic passing *through* it.
- [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4): what a refused connection means compared with no answer at all.
- [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): evidence notes and the executive summary.
- Your terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. None of the lab steps needs `sudo`. On the guest, turn the user namespace restriction off for the session first, as [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1) shows; WSL2 doesn't need it.

You need `ip`, `nft`, `ping`, `python3`, `timeout` and `unshare`. The WSL2 image from Module 1 has all of them except `nft`. [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5) had you install nftables; if `nft --version` says the command isn't found, install it once, in a normal terminal. It's the only `sudo` this Mission ever needs:

**Linux**
```
# Install nftables
sudo apt install nftables
```

It adds three packages and enables nothing at boot, and this Mission loads rules only inside the lab's private router namespace, never on your real system. No snapshot needed: the Mission changes nothing outside `~/m6lab/mission`, and the lab disappears when you leave it.

This Mission runs no attack tools. Every packet stays inside the lab's own network namespaces: the eight hosts aren't connected to your real network at all. One warning: every `nft` command in this Mission runs inside the router, as `ip netns exec rtr nft ...` in the lab shell. In the lab shell, `nft` without that prefix changes the lab shell's own empty network namespace instead, so your rules filter nothing. And never run `sudo nft` in a normal terminal for this Mission: that's your real system's firewall.

**Set up the scenario.** This block makes the Mission folder, `~/m6lab/mission`, enters it, saves the lab generator there as `mission6.py` and runs it. The generator writes three files: `setup-mission-6.sh` builds the network, `test-matrix.sh` tries every flow in the policy and reports what happened, and `zones.txt` lists your addresses, your ports and the task commands that use them. Before you run the block, start an attempt on this Mission's page in the app and replace the `0` in `--seed 0` with the seed its "Your attempts" card shows. Write the seed down: anyone with `mission6.py` and your seed can rebuild your exact lab. Seed 0 builds exactly the network in the table above. Read `mission6.py` first (never run a script you haven't read), then both scripts it writes (`cat setup-mission-6.sh`, `cat test-matrix.sh`) before you run them.

**Linux**

```bash
# Make the Mission folder (-p: no error if it exists) and move into it
mkdir -p ~/m6lab/mission && cd ~/m6lab/mission
# Write mission6.py (up to M6): the lab generator; its two templates are the setup script and the test matrix, and it fills in the plug, svc and try lines from your seed
cat > mission6.py <<'M6'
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
M6
# Write setup-mission-6.sh, test-matrix.sh and zones.txt for your seed (replace 0 with your attempt's seed)
python3 mission6.py make --seed 0
```

Expected: `Seed 0: wrote setup-mission-6.sh, test-matrix.sh, zones.txt.` (with your seed), then a reminder to read the scripts. Running the last line again with the same seed writes the same three files, byte for byte; a different seed replaces all three with a different lab.

Now start the lab. Run this line from `~/m6lab/mission` (in a new terminal, `cd ~/m6lab/mission` first). It runs the setup script, then leaves you in a shell inside the lab:

**Linux**

```bash
# In a throwaway user, network and mount namespace with an empty /run, build the lab, then stay in a shell inside it (exec bash); type exit to leave
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash setup-mission-6.sh && exec bash'
```

Network namespaces normally need root, and this line gets around that safely. `unshare -r` starts a private user namespace where you're "root", but only inside it; outside, everything still runs as you, with no extra rights. `-n` and `-m` give it its own network and its own mounts (`--propagation private` makes sure no mount made inside leaks back out), and the empty tmpfs on `/run` gives `ip netns` somewhere to keep the eight host names without touching your real `/run`. `exec bash` then swaps the command for an interactive shell inside the lab, the lab shell. Your prompt will probably show `root` there; every command in the tasks below runs in it. If `nft` is missing, the script stops before building anything and prints the install line.

The lab lasts until you type `exit` in the lab shell. Then the hosts, their cables and every listener disappear within a few seconds, so there's nothing to tear down. The folder `~/m6lab/mission` (`mission6.py`, both scripts, `zones.txt`, `lab/listen.py` and your ruleset file) stays; delete it when you're done if you like. Running the unshare line again rebuilds the lab from scratch with no rules on the router, so after a reset, reload your ruleset with the command in task 4.

Here's what the block and the setup script do, in order.

- `cat > mission6.py <<'M6'` writes every line up to the line `M6` into `mission6.py`; the quotes around `M6` stop the shell from expanding `$` inside, so the file is saved exactly as shown.
- `mission6.py make` copies its two templates into `setup-mission-6.sh` and `test-matrix.sh` and puts your seed's `plug`, `svc` and `try` lines where they say `@PLUG@`, `@SVC@` and `@TRY@`; nothing else in them changes.
- The script refuses to run unless it's inside the private user namespace (it reads `/proc/self/uid_map`, which maps all 4294967295 user IDs only on your real system), and it stops if `nft` is missing or the lab already exists.
- It creates the eight hosts with `ip netns add`, turns on forwarding in `rtr`, and builds the two bridges inside the router.
- The `plug` function runs once per host: it makes a veth pair (a virtual cable with two ends), puts end `eth0` in the host and the other end in the router, gives the host its address and default gateway, and for staff and servers attaches the router end to `br30` or `br40`.
- `svc` starts `lab/listen.py`, a small Python listener that sends a one-line banner, in the background inside a host.
- Last, a background loop checks every two seconds whether the lab shell (`$PPID`, the script's parent process) still exists; once it's gone, the loop stops every listener and deletes the hosts.

The script also switches off one setting inside the router, `net.bridge.bridge-nf-call-iptables`. On Linux machines with the `br_netfilter` kernel module loaded (WSL2's kernel ships it as a loadable module, not built in, so it's loaded only if something on your machine has loaded it), traffic between two hosts on the same bridge also passes the router's forward chain, so a `policy drop` chain would cut `ws` off from `adm`. Switching it off makes `br30` and `br40` behave like plain switches, which is what the zone design assumes. Where the module isn't loaded, the setting doesn't exist and the script skips it.

The test script reports each flow as **OPEN** (the connection succeeded), **CLOSED** (the host answered with a refusal) or **FILTERED** (no answer within two seconds), and marks it PASS or FAIL against the policy. Every host the matrix tries has a listener on that port, so with no firewall every line says OPEN, and a deny line can only PASS when something stops the connection.

Here's how it decides. `exec 3<>/dev/tcp/ADDRESS/PORT` asks bash to open a TCP connection (bash treats that path specially; no such file exists), and `timeout 2` stops the attempt after two seconds. Exit status 0 means the connection opened: OPEN. Status 124 is what `timeout` returns when it had to stop the command: FILTERED. Any other status counts as CLOSED, so CLOSED really means "failed fast without connecting". That covers a refusal from the host, but also a refusal sent by the router (a `reject` rule) and an error such as a missing namespace.

So use the default policy or `drop` to deny flows in this Mission; then they show up as FILTERED. The first line of the script stops it with a message if you run it outside the lab shell.

## Your tasks

Record each command and its real output in your notes as you go, with the time and your time zone.

1. **Measure the starting point.** Run `bash test-matrix.sh` before changing anything. Count the FAIL lines. Then try a port nothing listens on, still with no firewall: `ip netns exec guest timeout 2 bash -c 'exec 3<>/dev/tcp/10.20.30.70/23'; echo $?` (with your `ws` address from `zones.txt`). Record the error and the exit status; the matrix would call this result CLOSED. Explain why a deny test against a port with no listener would PASS whatever the router does, and why CLOSED isn't evidence that a firewall is working. Expected: every `allow` line PASSes and all 15 `deny` lines FAIL, each saying OPEN; the single command prints `Connection refused` and exit status 1. If a line says CLOSED or FILTERED before you've loaded any rules, a listener hadn't started yet: wait a few seconds and run the matrix again, and if it persists, type `exit` and rebuild the lab.
2. **Map the router.** Run `ip netns exec rtr ip -br addr` and `ip netns exec rtr ip -br link`. Match every router interface to its zone, and note which interfaces are bridge ports (look for `master br30` or `master br40` in `ip netns exec rtr ip link`). Draw the five zones, the router, every interface name and every address. If you also see `gre0`, `gretap0` or `erspan0` in state DOWN, ignore them: the kernel adds those placeholders to every new namespace once its GRE module is loaded, which [VPNs and tunnels](06-03_vpns.md) (Lesson 6.3)'s lab does. They aren't part of Northstar's network.
3. **Translate the policy before you touch the router.** Make a table with one row per allow rule: source (zone, interface or address), destination address, protocol and port, and the policy line it implements. Every row must point to a numbered policy line. Then write down what your chain's default policy will be and why.
4. **Write the ruleset.** Create a file `northstar-zones.nft` containing one `table inet northstar` with a `forward` chain (`type filter hook forward priority filter; policy drop;`). It needs:
    - a rule that accepts replies to connections already allowed
    - one rule per row of your table, each with a `comment` naming its policy line
    - a final `counter` rule, so you can see how much the default policy drops

    The pieces you'll combine, shown with example values that aren't in this lab:

    - `priority filter` is the standard name for priority 0, the usual place for a filter chain.
    - `iifname "br99"` and `oifname "br99"` match the interface a packet came in on or goes out of. For traffic the router routes, it sees the bridge (`br30`, `br40`), never the port (`p-ws`), so a rule naming a port matches nothing here. Use `iifname` and `oifname` (names) rather than `iif` and `oif` (interface numbers looked up when the rule loads): a name works even if the interface doesn't exist yet.
    - `ip saddr 192.0.2.7` and `ip daddr 192.0.2.0/24` match the source and destination address.
    - `tcp dport { 25, 587 }` matches either destination port; the braces make a set.
    - `icmp type echo-request` matches a ping request, but not its reply.
    - `ct state established,related` matches packets that connection tracking has already linked to a connection it has seen.
    - `comment "policy line 9"` goes last in a rule, after the verdict (`accept`).
    - In the file, a line that starts with `#` is ignored. You'll use that in task 6.

    A rule reads left to right, and every condition in it must match: `iifname "br99" ip daddr 192.0.2.7 tcp dport { 25, 587 } accept comment "policy line 9"`.

    Start the file with `flush ruleset`, so reloading it always replaces the old rules. Load it, then list what the router actually has:

    **Linux**

    ```bash
    # Load your zone rules onto the router
    ip netns exec rtr nft -f northstar-zones.nft
    # List the router's whole ruleset, with counters, to check what loaded
    ip netns exec rtr nft list ruleset
    ```

5. **Prove it.** Run `bash test-matrix.sh` again. Fix your rules and reload until every line says PASS. For each FILTERED line, name the rule (or the default policy) that stopped it.
6. **Prove it's stateful.** Comment out your replies rule, reload, and run the test matrix. Record which allowed flows break and explain why in terms of connection tracking. Expect every `allow` line to turn FILTERED and FAIL while every `deny` line still PASSes: the first packet of each allowed connection gets through, but the answer coming back matches no accept rule. If an allowed flow still works, one of your accept rules also matches its reply direction: find it and tighten it. Then restore the rule, reload, and show every line passes again.
7. **Test what the matrix doesn't.** The matrix only tests TCP. Show that policy line 5 works (with your portal's address from `zones.txt`): `ip netns exec ws ping -c 2 10.20.40.10` succeeds and `ip netns exec guest ping -c 2 -W 1 10.20.40.10` doesn't. `-c 2` sends two pings and stops; `-W 1` limits the wait for a reply that never comes to one second, so the denied ping gives up quickly. Expected: the first ping's summary line shows 0% packet loss and the second's 100%, and `echo $?` right after the second prints 1, ping's exit status when no reply came back at all. If the guest gets replies, look for a rule that accepts ICMP from every zone instead of from staff only. The matrix also has no test from staff to the guest zone. Check your own rules: does any of them let that through?
8. **Handle a change request.** The IT lead asks: "The admin workstation needs to reach the database on 5432 for maintenance. Nobody else." Add one rule with a comment that names the request. This block adds a matching test to the end of `test-matrix.sh` (`>>` appends to a file; a single `>` would replace the whole script). The line below is seed 0's; with any other seed, run the Task 8 line from your `zones.txt` instead:

    **Linux**

    ```bash
    # Append (>>) one more test line to the matrix: the admin workstation to the database, expected allow
    echo 'try adm    10.20.40.50   5432 allow "admin workstation to database (change request)"' >> test-matrix.sh
    ```

    Rerun the matrix. Show the new line passes and that `ws` and `instr` still can't reach the database.
9. **Read the counters.** Run `ip netns exec rtr nft list ruleset` and record the default-drop counter. Run the test matrix once more and show the counter grew. In one sentence, explain what that counter would be good for on a real router, and what it can't tell you.

## What to hand in

Write these in the hand-in boxes that follow this list on the Mission page; the app saves them as you type, and **Save to course folder** writes them into your module folder in `My_Work` as `mission-06-hand-in.md`:

1. **Your final `northstar-zones.nft`**, with a comment on every rule naming the policy line or change request it implements. Name the seed your lab was generated with.
2. **Your policy-to-rule table** from task 3, updated with the change request.
3. **Before and after test matrices**: the output of task 1 and of the final run, plus your notes from tasks 5 to 9: which rule stopped each FILTERED line, the task 6 matrix, both pings with their exit statuses, the change-request run, and the two counter readings with your one-sentence explanation.
4. **Your diagram** from task 2.
5. **Answers**, two or three sentences each:
    1. Why is CLOSED not evidence of a working firewall, while FILTERED is better evidence but still not proof?
    2. What broke in task 6, and why?
    3. The guest network can't reach the portal. Name one way a guest *could* still reach the portal's data, given that staff can browse the internet. What would you check?
    4. Your rules filter traffic *between* zones. Can `ws` reach `adm` on the same bridge, and does your ruleset affect that? What would you add to control it?
6. **Two evidence notes** in the seven-field format: one proving the database is reachable only from the admin workstation, and one proving staff can still use the portal.
7. **A three-sentence executive summary** for Northstar's IT lead: what was exposed before, what the router now enforces, and how you proved it.

**Portfolio record.** Not ready for GitHub? Keep your files in this Mission's folder in `My_Work` and go on; you can export all write-ups later. Reading online, where there is no `My_Work`? Keep them in a folder of your own.

The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-06` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git, comes later.** You learn Git in *Git fundamentals* and commit Modules 1 to 8 together when you finish Module 8. Then copy your hand-in files to a folder named `module-06` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

- [ ] Every `nft` command ran inside the router namespace (`ip netns exec rtr nft ...` in the lab shell), and you never ran `nft` with `sudo`.
- [ ] Your chain's default policy is drop, and every accept rule has a comment naming a policy line or change request.
- [ ] Your final test matrix has no FAIL lines, including the change-request line.
- [ ] Every allowed flow is OPEN, not just "not FAILED".
- [ ] You showed what breaks without the replies rule, then restored it.
- [ ] Your ping evidence covers policy line 5 for both an allowed and a denied source.
- [ ] Your answer to question 4 is backed by a test, for example a ping from `ws` to `adm` with your ruleset loaded and the default-drop counter read before and after. In this lab, traffic within a bridge never reaches the router's forward chain, because the setup script switched off `bridge-nf-call-iptables` in the router. `ip netns exec rtr sysctl net.bridge.bridge-nf-call-iptables` shows the value, or an error if your kernel has no `br_netfilter` loaded; say which case your machine is in.
- [ ] Someone else could rebuild your lab with `python3 mission6.py make` and your seed, load your file, run the test script and get the same results.
- [ ] When you finished, you typed `exit` in the lab shell, and a few seconds later `pgrep -af listen.py` in your normal terminal printed nothing: no lab process was left running.

## If your computer can't run a VM

You don't need a VM for this Mission: the WSL2 Ubuntu 24.04 terminal from Module 1 runs it, once nftables is installed. If you can't use WSL2 or a VM, try a GitHub Codespace ([Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7) describes it; it needs a free GitHub account and no payment card). First check that the lab can work there: `unshare -rnm true && echo ok` should print `ok`, and `nft --version` should print a version. If `nft --version` prints a version, skip the install line from Before you start; if `unshare` fails, use the paper route below. Nobody has run this Mission in a Codespace. The lab is gone when its `unshare` shell ends. To build it again, run the block that creates `mission6.py` and the scripts (with the same seed) and the unshare line again, then recreate `northstar-zones.nft` (and any `try` line you added) from your notes and reload it. Keep your ruleset file, your table and every test output in your notes as you go, and record that the environment was temporary.

If you can't use any Linux environment, do tasks 2 to 4 on paper. From the zone table (seed 0's values on this page, or your `zones.txt`) and the setup template in `mission6.py`, draw the network, build the policy-to-rule table and write `northstar-zones.nft` in full. Then, for every flow in the test matrix (the `TRIES` list in `mission6.py`), predict OPEN, CLOSED or FILTERED with your ruleset loaded, and say which rule decides it. In each evidence note, state under "What I don't know" that your rules were never loaded or tested.

---

[Module 6 overview](00_Module_overview.md)
