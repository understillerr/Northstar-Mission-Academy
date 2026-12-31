#!/usr/bin/env bash
# Northstar range, build B1: the CLEAN range up (RANGE-DESIGN.txt section 1). No fault, no history.
# Build B2 added fixed MAC addresses only (see mac() below); history is range-history.py, run after this.
# Build B3 added what scenarios S1, S2 and S4 need in a CLEAN range (no fault): logs also listens on TCP 514; the
# portal's collector sends its documented heartbeat to logs every minute; the portal web answers www.lab.test with
# one extra canonical Link header; /srv/www-next on portal holds the next design's preview (not served); adm runs a
# documented nightly drift check with its own restricted SSH key on portal; the config repo holds all of it.
# Run as root inside the throwaway WSL distro only (it refuses without the marker the runner writes):
#   bash range-up.sh COURSE_FOLDER OUTDIR [TREE.tar.gz]
# Hosts: rtr, adm, ns1, portal, db and logs are systemd-nspawn containers (own files, accounts,
# systemd and logs) on overlays of one read-only Ubuntu noble tree; ws, guest, instr and inet are
# network namespaces, as in Missions 4 to 6. Every container runs inside the network namespace of the
# same name, cabled to the router exactly as Mission 6's setup script cables its hosts.
# Taken from the course pages at run time (never copied by hand): mission6.py (Mission 6), its
# listen.py and test-matrix.sh (seed 0), dnsd.py (Lesson 5.1), Mission 3's setup block, and the
# S7-0 runner's Mission 3 solve and check scripts.
set -u
C="$1"; OUT="$2"; TAR="${3:-}"
N=/var/lib/northstar; T=$N/noble-base; H=$N/hosts; LAB=$N/lab
CONTAINERS="rtr adm ns1 portal db logs"
NSHOSTS="ws guest instr inet"
L=$C/_authoring/lessons
sec() { echo; echo "=== $(date -u +%H:%M:%SZ) $*"; }
die() { echo "STOP: $*"; exit 1; }
t0=$(date +%s)

sec "GUARDS"
[ "$(id -u)" = 0 ] || die "run as root"
grep -qi microsoft /proc/version || die "WSL2 only"
[ -f /etc/northstar-throwaway ] || die "no /etc/northstar-throwaway: not the throwaway distro"
[ -z "$(ip netns list)" ] || die "network namespaces already exist (run range-down.sh first)"
[ -z "$(machinectl list --no-legend 2>/dev/null)" ] || die "containers already running (run range-down.sh first)"
echo "guards ok on $(hostname), $(grep PRETTY /etc/os-release)"

sec "PACKAGES IN THE DISTRO"
export DEBIAN_FRONTEND=noninteractive
# build B3: skip apt when every package is already there (a hung mirror once stalled a dry run for six minutes)
if dpkg-query -W systemd-container debootstrap busybox bind9-dnsutils openssl curl > /dev/null 2>&1; then echo "packages present, apt skipped"
else apt-get update -qq; apt-get install -y -qq systemd-container debootstrap busybox bind9-dnsutils openssl curl > "$OUT/apt-range.txt" 2>&1; echo "apt exit $?"; fi
dpkg-query -W systemd-container busybox bind9-dnsutils openssl curl

sec "OS TREE"
if [ -x "$T/usr/lib/systemd/systemd" ]; then echo "tree present"
elif [ -n "$TAR" ] && [ -f "$TAR" ]; then mkdir -p "$T"; s=$(date +%s); tar -C "$T" --numeric-owner -xzf "$TAR"; echo "unpacked $TAR: exit $?, $(( $(date +%s) - s )) s"
else mkdir -p "$N"; s=$(date +%s)
  debootstrap --variant=minbase --components=main,universe --include=systemd,systemd-sysv,dbus,iproute2,iputils-ping,rsyslog,python3,openssh-server,nftables,busybox,git,openssl,curl,bind9-dnsutils,tcpdump,sudo,ca-certificates,ulogd2,procps,less noble "$T" http://archive.ubuntu.com/ubuntu > "$OUT/debootstrap.txt" 2>&1
  echo "debootstrap exit $?, $(( $(date +%s) - s )) s"; fi
[ -x "$T/usr/lib/systemd/systemd" ] || die "no OS tree"
du -sh "$T" | cut -f1
UL=$(ls -d "$T"/usr/lib/*/ulogd 2>/dev/null | head -1); UL=${UL#$T}; echo "ulogd plugins: $UL"

sec "COURSE PIECES (extracted from the pages now)"
mkdir -p "$LAB/m6" "$LAB/m3"; chmod 755 "$N" "$LAB"
sed -n "/^cat > mission6.py <<'M6'\$/,/^M6\$/p" "$L/06-network-defenses/mission.md" | sed '1d;$d' > "$LAB/mission6.py"
python3 "$LAB/mission6.py" make --seed 0 --out "$LAB/m6" || die "mission6.py failed"
sed -n "/^cat > \"\$LAB\/listen.py\" <<'PY'\$/,/^PY\$/p" "$LAB/m6/setup-mission-6.sh" | sed '1d;$d' > "$LAB/listen.py"
sed -n "/^cat > dnsd.py <<'PY'\$/,/^PY\$/p" "$L/05-core-network-services/05-01-dns.md" | sed '1d;$d' > "$LAB/dnsd.py"
awk '/^```/{n++; next} n==1' "$L/03-linux-fundamentals/mission.md" > "$LAB/m3/setup-mission-3.sh"
cp "$C/_authoring/reviews/lab-runner/solve-mission-3.sh" "$C/_authoring/reviews/lab-runner/check-mission-3.sh" "$LAB/m3/"
for f in mission6.py listen.py dnsd.py m6/setup-mission-6.sh m6/test-matrix.sh m3/setup-mission-3.sh m3/solve-mission-3.sh m3/check-mission-3.sh; do
  [ -s "$LAB/$f" ] || die "$f empty"; printf '%-22s %4s lines  sha256 %s\n' "$f" "$(wc -l < "$LAB/$f")" "$(sha256sum "$LAB/$f" | cut -c1-16)"; done
chmod -R a+rX "$LAB"
echo "Mission 6 seed 0 plug lines (the range must use the same addresses):"; grep '^plug ' "$LAB/m6/setup-mission-6.sh"
for pair in adm:10.20.30.5 portal:10.20.40.10 db:10.20.40.50 guest:10.20.50.20 instr:10.20.60.15 inet:198.51.100.25; do
  h=${pair%%:*}; a=${pair#*:}; grep -qE "^plug $h +[a-z0-9-]+ +$a/24" "$LAB/m6/setup-mission-6.sh" || die "address of $h differs from Mission 6"; done
echo "addresses match Mission 6 (ws is DHCP here, as the design says)"

sec "NETWORK (Mission 6's plug layout, plus ns1 and logs)"
for h in $CONTAINERS $NSHOSTS; do ip netns add "$h"; ip -n "$h" link set lo up; done
ip netns exec rtr sysctl -qw net.ipv4.ip_forward=1
ip netns exec rtr sysctl -qw net.bridge.bridge-nf-call-iptables=0 net.bridge.bridge-nf-call-ip6tables=0 2>/dev/null || true
# Fixed MAC addresses (build B2): derived from the interface's name, locally administered (02:...), the same on
# every run, so the router's log lines (which carry MACs) and the synthetic history (range-history.py) agree.
mac() { printf '02:4e:53:%s\n' "$(printf '%s' "$1" | sha256sum | cut -c1-6 | sed 's/../&:/g; s/:$//')"; }
for br in br30 br40; do ip -n rtr link add "$br" address "$(mac "rtr-$br")" type bridge; ip -n rtr link set "$br" up; done
ip -n rtr addr add 10.20.30.1/24 dev br30; ip -n rtr addr add 10.20.40.1/24 dev br40
plug() {  # plug HOST IFACE-ON-ROUTER ADDRESS/PREFIX|dhcp GATEWAY [BRIDGE]
  ip link add eth0 netns "$1" address "$(mac "$1")" type veth peer name "$2" netns rtr address "$(mac "rtr-$2")"
  if [ "$3" != dhcp ]; then ip -n "$1" addr add "$3" dev eth0; fi
  ip -n "$1" link set eth0 up
  if [ "$3" != dhcp ]; then ip -n "$1" route add default via "$4"; fi
  if [ -n "${5:-}" ]; then ip -n rtr link set "$2" master "$5"; fi
  ip -n rtr link set "$2" up; }
plug ws     p-ws     dhcp             10.20.30.1   br30
plug adm    p-adm    10.20.30.5/24    10.20.30.1   br30
plug ns1    p-ns1    10.20.30.65/24   10.20.30.1   br30
plug portal p-portal 10.20.40.10/24   10.20.40.1   br40
plug db     p-db     10.20.40.50/24   10.20.40.1   br40
plug logs   p-logs   10.20.40.30/24   10.20.40.1   br40
plug guest  guest0   10.20.50.20/24   10.20.50.1
plug instr  instr0   10.20.60.15/24   10.20.60.1
plug inet   wan0     198.51.100.25/24 198.51.100.1
ip -n rtr addr add 10.20.50.1/24 dev guest0; ip -n rtr addr add 10.20.60.1/24 dev instr0; ip -n rtr addr add 198.51.100.1/24 dev wan0
ip -n rtr -br addr
ip -n rtr -br link | awk '{print $1, $3}'

sec "LAB CA AND PORTAL CERTIFICATE (openssl in the distro; key stays in $LAB/pki, root only)"
P=$LAB/pki; mkdir -p "$P"; chmod 755 "$P"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$P/ca.key" -out "$P/ca.crt" -days 30 -subj "/O=Northstar Research (lab)/CN=Northstar Lab CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout "$P/portal.key" -out "$P/portal.csr" -subj "/O=Northstar Research (lab)/CN=portal.lab.test" 2>/dev/null
printf 'subjectAltName=DNS:portal.lab.test,DNS:www.lab.test,IP:10.20.40.10\nextendedKeyUsage=serverAuth\n' > "$P/portal.ext"
openssl x509 -req -in "$P/portal.csr" -CA "$P/ca.crt" -CAkey "$P/ca.key" -CAcreateserial -out "$P/portal.crt" -days 30 -extfile "$P/portal.ext" 2>/dev/null
chmod 600 "$P/ca.key" "$P/portal.key"; chmod 644 "$P/ca.crt" "$P/portal.crt"
openssl verify -CAfile "$P/ca.crt" "$P/portal.crt"

sec "HOST TREES (overlays on the read-only base)"
unit() {  # unit HOST NAME TEXT: write a unit and enable it for multi-user.target
  printf '%s\n' "$3" > "$H/$1/root/etc/systemd/system/$2"
  ln -sf "/etc/systemd/system/$2" "$H/$1/root/etc/systemd/system/multi-user.target.wants/$2"; }
for h in $CONTAINERS; do
  mkdir -p "$H/$h/upper" "$H/$h/work" "$H/$h/root"
  mount -t overlay "ns-$h" -o "lowerdir=$T,upperdir=$H/$h/upper,workdir=$H/$h/work" "$H/$h/root" || die "overlay $h"
  R=$H/$h/root
  echo "$h" > "$R/etc/hostname"; printf '127.0.0.1 localhost\n127.0.1.1 %s.lab.test %s\n' "$h" "$h" > "$R/etc/hosts"
  : > "$R/etc/machine-id"
  rm -f "$R"/etc/ssh/ssh_host_*; chroot "$R" ssh-keygen -A > /dev/null
  rm -f "$R/etc/resolv.conf"
  case $h in adm|ns1) printf 'search lab.test\nnameserver 10.20.30.65\n' > "$R/etc/resolv.conf";;
    *) echo '# No resolver: policy line 6 keeps other zones out of the staff zone, where ns1 sits.' > "$R/etc/resolv.conf";; esac
  [ "$h" = logs ] || echo '*.* @10.20.40.30:514' > "$R/etc/rsyslog.d/90-northstar-forward.conf"
  [ "$h" = rtr ] || chroot "$R" systemctl disable ulogd2.service > /dev/null 2>&1
  mkdir -p "$R/usr/local/lib/northstar"; cp "$LAB/listen.py" "$R/usr/local/lib/northstar/"
  echo "$h: overlay mounted, own hostname, machine-id empty, new SSH host keys ($(cut -c1-16 < <(sha256sum "$R/etc/ssh/ssh_host_ed25519_key.pub")))"
done

# rtr: Mission 6's policy as nftables (one ruleset that passes Mission 6's matrix; the course never
# prints a reference answer, so this is the range's own), plus two range lines Mission 6 does not have
# (staff to the portal on 443, since the range's portal also serves HTTPS; staff syslog to logs), logging of
# new and dropped connections to NFLOG group 1, ulogd2 sending those to syslog, and DHCP for staff.
R=$H/rtr/root
cat > "$R/etc/nftables.conf" <<'NFT'
#!/usr/sbin/nft -f
# Northstar router: Mission 6's written policy. Range build B1 (clean). Every accept names its line.
flush ruleset
table inet northstar {
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept comment "replies to allowed connections"
    ct state new log group 1 prefix "northstar-new " comment "log every new connection attempt"
    iifname "br30" ip daddr 10.20.40.10 tcp dport 80 accept comment "policy line 1"
    iifname "br30" ip daddr 10.20.40.10 tcp dport 443 accept comment "range: policy line 1 over HTTPS (Mission 6 names TCP 80 only)"
    iifname "br30" ip saddr 10.20.30.5 ip daddr 10.20.40.10 tcp dport 22 accept comment "policy line 2"
    iifname "br30" ip saddr 10.20.30.5 ip daddr 10.20.60.15 tcp dport 80 accept comment "policy line 2"
    iifname { "br30", "guest0" } oifname "wan0" tcp dport { 80, 443 } accept comment "policy line 3"
    iifname "instr0" ip daddr 10.20.40.10 tcp dport 9100 accept comment "policy line 4"
    iifname "br30" icmp type echo-request accept comment "policy line 5"
    iifname "br30" ip daddr 10.20.40.30 udp dport 514 accept comment "range: staff hosts send syslog to logs"
    log group 1 prefix "northstar-drop " counter comment "default drop, logged"
  }
}
NFT
ln -sf /usr/lib/systemd/system/nftables.service "$R/etc/systemd/system/multi-user.target.wants/nftables.service"
cat > "$R/etc/ulogd.conf" <<ULOG
[global]
logfile="syslog"
loglevel=3
plugin="$UL/ulogd_inppkt_NFLOG.so"
plugin="$UL/ulogd_raw2packet_BASE.so"
plugin="$UL/ulogd_filter_IFINDEX.so"
plugin="$UL/ulogd_filter_IP2STR.so"
plugin="$UL/ulogd_filter_PRINTPKT.so"
plugin="$UL/ulogd_output_SYSLOG.so"
stack=log1:NFLOG,base1:BASE,ifi1:IFINDEX,ip2str1:IP2STR,print1:PRINTPKT,sys1:SYSLOG
[log1]
group=1
[sys1]
facility=LOG_LOCAL1
level=LOG_NOTICE
ULOG
mkdir -p "$R/var/lib/udhcpd"; : > "$R/var/lib/udhcpd/udhcpd.leases"
cat > "$R/etc/udhcpd.conf" <<'DHCP'
start 10.20.30.100
end 10.20.30.199
interface br30
lease_file /var/lib/udhcpd/udhcpd.leases
pidfile /run/udhcpd.pid
option subnet 255.255.255.0
option router 10.20.30.1
option dns 10.20.30.65
option domain lab.test
option lease 3600
max_leases 100
auto_time 5
DHCP
unit rtr northstar-dhcp.service "[Unit]
Description=Northstar staff DHCP (busybox udhcpd, as Mission 5)
[Service]
ExecStart=/usr/bin/busybox udhcpd -f -S /etc/udhcpd.conf
Restart=on-failure
[Install]
WantedBy=multi-user.target"

# logs: central syslog receiver, one file per sending address.
R=$H/logs/root
cat > "$R/etc/rsyslog.d/10-northstar-receiver.conf" <<'RCV'
# Northstar central log host: receive syslog over UDP 514, one file per sending address.
module(load="imudp")
input(type="imudp" address="10.20.40.30" port="514" ruleset="remote")
# TCP 514 too (build B3): the portal collector's heartbeat comes over TCP, one connection a minute.
module(load="imtcp")
input(type="imtcp" address="10.20.40.30" port="514" ruleset="remote")
template(name="perhost" type="string" string="/var/log/remote/%fromhost-ip%.log")
ruleset(name="remote") { action(type="omfile" dynaFile="perhost") }
RCV
mkdir -p "$R/var/log/remote"; chroot "$R" chown syslog:adm /var/log/remote; chmod 750 "$R/var/log/remote"

# ns1: Lesson 5.1's dnsd.py with Mission 5's zone plus the range's hosts; queries to syslog by imfile.
R=$H/ns1/root; mkdir -p "$R/etc/northstar" "$R/var/log/dnsd"; cp "$LAB/dnsd.py" "$R/usr/local/lib/northstar/"
cat > "$R/etc/northstar/lab-zone.json" <<'ZONE'
{"ttl": 300, "records": {
 "lab.test.": {"NS": ["ns1.lab.test."]},
 "ns1.lab.test.": {"A": ["10.20.30.65"]},
 "rtr.lab.test.": {"A": ["10.20.30.1"]},
 "adm.lab.test.": {"A": ["10.20.30.5"]},
 "portal.lab.test.": {"A": ["10.20.40.10"]},
 "www.lab.test.": {"CNAME": ["portal.lab.test."]},
 "db.lab.test.": {"A": ["10.20.40.50"]},
 "logs.lab.test.": {"A": ["10.20.40.30"]},
 "10.40.20.10.in-addr.arpa.": {"PTR": ["portal.lab.test."]}}}
ZONE
unit ns1 northstar-dns.service "[Unit]
Description=Northstar lab DNS (Lesson 5.1 dnsd.py)
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/northstar/dnsd.py 10.20.30.65 /etc/northstar/lab-zone.json --log /var/log/dnsd/queries.log
Restart=on-failure
[Install]
WantedBy=multi-user.target"
printf 'module(load="imfile")\ninput(type="imfile" File="/var/log/dnsd/queries.log" Tag="dnsd:" Severity="info" Facility="local2")\n' > "$R/etc/rsyslog.d/20-dnsd.conf"

# db: Mission 6's database listener.
unit db northstar-db.service "[Unit]
Description=Northstar database listener (stub, as Mission 6)
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/northstar/listen.py 10.20.40.50 5432 \"db: PostgreSQL-style listener\"
Restart=on-failure
[Install]
WantedBy=multi-user.target"

# portal: web on 80 and 443 (lab CA), SSH 22 (package default), collector 9100; Mission 3 added after boot.
R=$H/portal/root; mkdir -p "$R/srv/www" "$R/etc/ssl/northstar"
printf '<h1>Northstar Research portal</h1>\n' > "$R/srv/www/index.html"
cp "$P/portal.crt" "$P/portal.key" "$P/ca.crt" "$R/etc/ssl/northstar/"; chmod 600 "$R/etc/ssl/northstar/portal.key"
cat > "$R/usr/local/lib/northstar/web.py" <<'PY'
# Northstar portal web (range build B3): serves /srv/www on port 80, or on 443 with the lab CA's certificate.
# www.lab.test is a CNAME of portal.lab.test (Mission 5). Requests that name www.lab.test get one extra header,
# Link: <https://portal.lab.test/>; rel="canonical", so bookmarks and search settle on one name (config repo README).
# Access lines go to the journal (and so to syslog and logs) in http.server's own format.
import functools, http.server, ssl, sys
port = int(sys.argv[1])


class Handler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        if self.headers.get('Host', '').split(':')[0].lower().rstrip('.') == 'www.lab.test':
            self.send_header('Link', '<https://portal.lab.test/>; rel="canonical"')
        super().end_headers()


s = http.server.ThreadingHTTPServer(('10.20.40.10', port), functools.partial(Handler, directory='/srv/www'))
if port == 443:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain('/etc/ssl/northstar/portal.crt', '/etc/ssl/northstar/portal.key')
    s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
cat > "$R/usr/local/lib/northstar/collector.py" <<'PY'
# Northstar data collector on 9100 (as Mission 6), range build B3. The instrument connects to send its data.
# Documented heartbeat (config repo README, "Monitoring"): every 60 s the collector opens one TCP connection to the
# central log host logs (10.20.40.30, port 514) and sends one syslog line with its counters, so a stalled collector
# shows up on logs as missing lines. Regular minute traffic from portal to logs is this heartbeat.
import os, socket, threading, time
LISTEN, LOGHOST, EVERY = ('10.20.40.10', 9100), ('10.20.40.30', 514), 60
seen = {'connections': 0}


def serve():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(LISTEN); s.listen(16)
    while True:
        c, _a = s.accept()
        seen['connections'] += 1
        try:
            c.sendall(b'collector ready\n')
        finally:
            c.close()


threading.Thread(target=serve, daemon=True).start()
while True:
    now = time.time()
    stamp = time.strftime('%b %e %H:%M:%S', time.localtime(now))   # classic syslog (RFC 3164): logs files it as tag[pid]: message
    line = '<134>%s portal northstar-collector[%d]: heartbeat interval=%ds connections=%d\n' % (stamp, os.getpid(), EVERY, seen['connections'])
    try:
        with socket.create_connection(LOGHOST, timeout=5) as k:
            k.sendall(line.encode())
    except OSError as e:
        print('heartbeat to logs failed: %s' % e, flush=True)
    time.sleep(EVERY - (time.time() - now))
PY
unit portal portal-web.service "[Unit]
Description=Northstar portal web on 80 (access log to the journal and syslog)
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/northstar/web.py 80
Restart=on-failure
[Install]
WantedBy=multi-user.target"
unit portal portal-tls.service "[Unit]
Description=Northstar portal web on 443 (lab CA certificate)
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/northstar/web.py 443
Restart=on-failure
[Install]
WantedBy=multi-user.target"
unit portal northstar-collector.service "[Unit]
Description=Northstar data collector on 9100 (as Mission 6); heartbeat to logs every minute (README, Monitoring)
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/northstar/collector.py
Restart=on-failure
[Install]
WantedBy=multi-user.target"
mkdir -p "$R/root/m3"; cp "$LAB"/m3/*.sh "$R/root/m3/"
# The next portal design (build B3): a preview with a sign-in form, kept on portal, NOT served by anything.
mkdir -p "$R/srv/www-next"
cat > "$R/srv/www-next/index.html" <<'HTML'
<!doctype html>
<html><head><title>Northstar Research portal</title><style>body{font-family:sans-serif;max-width:28em;margin:3em auto}</style></head>
<body><h1>Northstar Research portal</h1>
<p>Your session has ended. Please sign in again.</p>
<form method="post" action="/signin"><p><label>User name <input name="user"></label></p>
<p><label>Password <input name="password" type="password"></label></p><p><button>Sign in</button></p></form>
</body></html>
HTML
printf 'Preview of the next portal design (sign-in page), from the design agency. Not served: the live site is /srv/www.\n' > "$R/srv/www-next/README.txt"

# adm: the IT admin's account and SSH key; portal trusts that key for the same account.
chroot "$H/adm/root" useradd -m -s /bin/bash -c "Northstar IT admin" itadmin
chroot "$H/adm/root" su - itadmin -c "ssh-keygen -q -t ed25519 -N '' -C itadmin@adm -f ~/.ssh/id_ed25519"
chroot "$H/portal/root" useradd -m -s /bin/bash -c "Northstar IT admin" itadmin
install -d -m 700 "$H/portal/root/home/itadmin/.ssh"
cp "$H/adm/root/home/itadmin/.ssh/id_ed25519.pub" "$H/portal/root/home/itadmin/.ssh/authorized_keys"
chmod 600 "$H/portal/root/home/itadmin/.ssh/authorized_keys"; chroot "$H/portal/root" chown -R itadmin:itadmin /home/itadmin/.ssh
echo "itadmin key: $(cut -d' ' -f1,3 "$H/adm/root/home/itadmin/.ssh/id_ed25519.pub") $(ssh-keygen -lf "$H/adm/root/home/itadmin/.ssh/id_ed25519.pub" | cut -d' ' -f2)"
# Build B3: the documented automation key. adm's nightly drift check logs in to portal as itadmin with its own key,
# which portal accepts only from adm's address and with no terminal or forwarding (restrict). README, "Automation".
chroot "$H/adm/root" su - itadmin -c "ssh-keygen -q -t ed25519 -N '' -C config-drift@adm -f ~/.ssh/config_drift"
printf 'from="10.20.30.5",restrict %s automation: nightly config drift check from adm (README)\n' "$(cut -d' ' -f1,2 "$H/adm/root/home/itadmin/.ssh/config_drift.pub")" >> "$H/portal/root/home/itadmin/.ssh/authorized_keys"
chroot "$H/portal/root" chown itadmin:itadmin /home/itadmin/.ssh/authorized_keys
cat > "$H/adm/root/usr/local/bin/config-drift" <<'SH'
#!/bin/sh
# Nightly config drift check (automation, config repo README): read the portal's unit files over SSH with the
# restricted automation key and compare them with the approved copies in the config repo. Result to syslog.
R=/srv/northstar-config/portal
U="portal-web.service portal-tls.service northstar-collector.service northstar-report.service northstar-report.timer"
got=$(ssh -i /home/itadmin/.ssh/config_drift -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 itadmin@10.20.40.10 "cd /etc/systemd/system && sha256sum $U") || { logger -t config-drift "portal: cannot connect"; exit 1; }
want=$(cd "$R" && sha256sum $U)
if [ "$got" = "$want" ]; then logger -t config-drift "portal: unit files match the config repo"; else logger -t config-drift "portal: DRIFT in unit files"; echo "$got" | logger -t config-drift; exit 2; fi
SH
chmod 755 "$H/adm/root/usr/local/bin/config-drift"
unit adm config-drift.service "[Unit]
Description=Nightly config drift check of portal (automation, config repo README)
[Service]
Type=oneshot
User=itadmin
ExecStart=/usr/local/bin/config-drift"
rm -f "$H/adm/root/etc/systemd/system/multi-user.target.wants/config-drift.service"
printf '[Unit]\nDescription=Nightly config drift check of portal\n[Timer]\nOnCalendar=*-*-* 02:30:00\n[Install]\nWantedBy=timers.target\n' > "$H/adm/root/etc/systemd/system/config-drift.timer"
mkdir -p "$H/adm/root/etc/systemd/system/timers.target.wants"; ln -sf /etc/systemd/system/config-drift.timer "$H/adm/root/etc/systemd/system/timers.target.wants/config-drift.timer"
echo "automation key: $(ssh-keygen -lf "$H/adm/root/home/itadmin/.ssh/config_drift.pub" | cut -d' ' -f2); portal itadmin authorized_keys: $(wc -l < "$H/portal/root/home/itadmin/.ssh/authorized_keys") keys"

sec "BOOT THE CONTAINERS (each inside its own network namespace)"
s=$(date +%s)
# With --network-namespace-path, nspawn does not add CAP_NET_ADMIN (it does only for its own private
# network), so nft and ulogd2 on the router fail with "Operation not permitted". Only rtr gets it.
for h in $CONTAINERS; do
  cap=""; [ "$h" = rtr ] && cap="--capability=CAP_NET_ADMIN"
  systemd-run --unit="ns-$h" --quiet systemd-nspawn --quiet --keep-unit --register=yes -D "$H/$h/root" -M "$h" \
    --network-namespace-path="/run/netns/$h" --resolv-conf=off --link-journal=no $cap --boot
done
for h in $CONTAINERS; do
  for i in $(seq 1 90); do st=$(systemctl -M "$h" is-system-running 2>/dev/null); case "$st" in running|degraded) break;; esac; sleep 1; done
  echo "$h: ${st:-no answer}, PID 1 $(systemd-run -M "$h" --wait -q -P cat /proc/1/comm 2>/dev/null)"
  systemctl -M "$h" --failed --no-legend --no-pager --plain
done
echo "all containers answered after $(( $(date +%s) - s )) s"; machinectl list --no-pager

sec "NAMESPACE HOSTS: listeners as Mission 6, ws by DHCP as Mission 5"
mkdir -p /etc/netns/ws; : > /etc/netns/ws/resolv.conf
cat > "$LAB/udhcpc.script" <<'SCRIPT'
#!/bin/sh
# ws's DHCP client script: Mission 5's script without its user-namespace guard (the range runs as real
# root, so ip netns exec gives ws its own /etc/resolv.conf from /etc/netns/ws).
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
ip netns exec ws busybox udhcpc -i eth0 -n -q -s "$LAB/udhcpc.script"; echo "udhcpc exit $?"
WS=$(ip -n ws -4 -br addr show eth0 | awk '{print $3}' | cut -d/ -f1); echo "$WS" > "$LAB/ws-address"; chmod 644 "$LAB/ws-address"
echo "ws leased $WS"; cat /etc/netns/ws/resolv.conf
nsl() { systemd-run --unit="nsl-$1-$3" --quiet ip netns exec "$1" python3 "$LAB/listen.py" "$2" "$3" "$4"; }
nsl ws 0.0.0.0 22 "SSH-2.0-staff-workstation"
nsl instr 10.20.60.15 80 "HTTP/1.0 200 OK (instrument panel)"
nsl inet 198.51.100.25 80 "HTTP/1.0 200 OK (internet site)"
nsl inet 198.51.100.25 443 "internet site, TLS port (banner only)"
sleep 1; systemctl list-units 'nsl-*' --no-legend --no-pager --plain | awk '{print $1, $3, $4}'

sec "PORTAL: MISSION 3 IN ITS FIXED STATE (page's setup, wait for the first run, S7-0's solve)"
systemd-run -M portal --wait -q -P bash /root/m3/setup-mission-3.sh; echo "setup exit $?"
for i in $(seq 1 40); do [ -s "$H/portal/root/var/lib/northstar-report/report.log" ] && break; sleep 5; done; echo "first report after about $(( (i-1)*5 )) s"
systemd-run -M portal --wait -q -P bash /root/m3/solve-mission-3.sh; echo "solve exit $?"
systemctl -M portal start northstar-report.service; echo "by-hand run (the page's task 7) exit $?"; tail -n 1 "$H/portal/root/var/lib/northstar-report/report.log"

sec "ADM: CONFIG REPO /srv/northstar-config (one commit: the clean baseline; history is build B2's)"
G=$H/adm/root/srv/northstar-config; mkdir -p "$G/rtr" "$G/ns1" "$G/portal"
cp "$H/rtr/root/etc/nftables.conf" "$H/rtr/root/etc/udhcpd.conf" "$H/rtr/root/etc/ulogd.conf" "$G/rtr/"
cp "$H/ns1/root/etc/northstar/lab-zone.json" "$G/ns1/"
cp "$H"/portal/root/etc/systemd/system/portal-*.service "$H/portal/root/etc/systemd/system/northstar-collector.service" "$G/portal/"
cp "$H"/portal/root/etc/systemd/system/northstar-report.* "$G/portal/" 2>/dev/null
cp -r "$H/portal/root/etc/systemd/system/northstar-report.service.d" "$G/portal/" 2>/dev/null
cp "$H/portal/root/home/itadmin/.ssh/authorized_keys" "$G/portal/authorized_keys.itadmin"
mkdir -p "$G/adm"; cp "$H/adm/root/usr/local/bin/config-drift" "$H"/adm/root/etc/systemd/system/config-drift.* "$G/adm/"
chroot "$H/adm/root" chown -R itadmin:itadmin /srv/northstar-config
chroot "$H/adm/root" su - itadmin -c "cd /srv/northstar-config && git init -q -b main && git add -A && git -c user.name='Northstar IT' -c user.email=it@lab.test commit -q -m 'Clean range baseline (build B1)' && git log --oneline && git ls-files | wc -l"

sec "END: range up in $(( $(date +%s) - t0 )) s"
