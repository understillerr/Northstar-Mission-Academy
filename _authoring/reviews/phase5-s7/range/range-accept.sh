#!/usr/bin/env bash
# Northstar range, build B1: acceptance of the CLEAN range, run as the learner (a normal user with sudo,
# design R7), never as root:  bash range-accept.sh
# 1 Mission 6's own test matrix (seed 0, generated from the page by range-up), ws's address replaced by
#   its DHCP lease; every line must PASS. 2 Policy line 5 by ping. 3 Services the range adds (DNS, DHCP,
#   HTTP, HTTPS with the lab CA, SSH with adm's key, Mission 3's checker on portal). 4 Syslog: every
#   managed host reaches logs (10.20.40.30); guest, instr and inet must not (policy lines 4 and 6); the
#   router's new and drop log lines, DHCP, DNS and the portal's access log arrive there. 5 What build B3 added
#   (still no fault): logs listens on TCP 514 and has the collector's heartbeat; www.lab.test (only) gets the
#   canonical Link header; /srv/www-next exists on portal and is not served; portal's itadmin keys equal the
#   config repo's copy, the automation key only from adm; adm's drift check runs and finds no drift.
# Prints PASS or FAIL per check and a summary; exit 0 only if every check passes.
set -u
LAB=/var/lib/northstar/lab; N=0; F=0
sec() { echo; echo "=== $(date -u +%H:%M:%SZ) $*"; }
chk() { N=$((N+1)); if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; F=$((F+1)); fi; }
in_c() { sudo systemd-run -M "$1" --wait -q -P "${@:2}"; }

sec "WHO (R7)"; id; echo "HOME=$HOME"
ip netns exec rtr true 2> "$HOME/denied.txt"; rc=$?; echo "without sudo, ip netns exec rtr: exit $rc: $(head -1 "$HOME/denied.txt")"
chk $([ "$rc" != 0 ] && echo 0 || echo 1) "a normal user cannot enter the router without sudo"
sudo -n true; chk $? "sudo works for the learner"
sudo machinectl list --no-pager; sudo ip netns list

sec "1 MISSION 6 TEST MATRIX (the page's own script, seed 0)"
WS=$(cat "$LAB/ws-address"); echo "ws lease: $WS"
sed "s/10\.20\.30\.70 /$(printf '%-13s' "$WS")/" "$LAB/m6/test-matrix.sh" > "$HOME/test-matrix.sh"
echo "lines changed from the page's matrix (ws's address only):"; diff "$LAB/m6/test-matrix.sh" "$HOME/test-matrix.sh" | grep -c '^>'
sudo bash "$HOME/test-matrix.sh" | tee "$HOME/matrix.txt"
p=$(grep -c '^PASS' "$HOME/matrix.txt"); f=$(grep -c '^FAIL' "$HOME/matrix.txt"); echo "matrix: $p PASS, $f FAIL"
chk $([ "$p" = 20 ] && [ "$f" = 0 ] && echo 0 || echo 1) "Mission 6 matrix all 20 PASS"
for z in ws adm guest instr portal inet; do c=$(grep -cE "^PASS $z " "$HOME/matrix.txt"); echo "  from $z: $c PASS"; done

sec "2 POLICY LINE 5 (ping)"
sudo ip netns exec ws ping -c 2 -W 2 10.20.40.10 > /dev/null; chk $? "ws pings portal (staff may ping other zones)"
sudo ip netns exec ws ping -c 1 -W 2 198.51.100.25 > /dev/null; chk $? "ws pings inet"
sudo ip netns exec guest ping -c 2 -W 1 10.20.40.10 > /dev/null; r=$?; chk $([ $r != 0 ] && echo 0 || echo 1) "guest cannot ping portal (exit $r)"
sudo ip netns exec instr ping -c 1 -W 1 10.20.30.5 > /dev/null; r=$?; chk $([ $r != 0 ] && echo 0 || echo 1) "instr cannot ping adm (exit $r)"

sec "3 SERVICES THE RANGE ADDS"
sudo ip netns exec ws cat /etc/resolv.conf
a=$(sudo ip netns exec ws dig +short +time=2 +tries=1 portal.lab.test); echo "dig portal.lab.test from ws: $a"; chk $([ "$a" = 10.20.40.10 ] && echo 0 || echo 1) "ws resolves portal.lab.test through ns1 from its DHCP lease"
a=$(sudo ip netns exec ws dig +short +time=2 +tries=1 www.lab.test | tr '\n' ' '); echo "dig www.lab.test: $a"; chk $([ "$a" = "portal.lab.test. 10.20.40.10 " ] && echo 0 || echo 1) "www.lab.test is a CNAME to portal"
a=$(in_c rtr busybox dumpleases -f /var/lib/udhcpd/udhcpd.leases); echo "$a"; echo "$a" | grep -q "$WS"; chk $? "rtr's lease file holds ws's lease $WS"
a=$(sudo ip netns exec ws curl -s -m 5 http://portal.lab.test/); echo "http: $a"; echo "$a" | grep -q 'Northstar Research portal'; chk $? "ws loads http://portal.lab.test/"
a=$(sudo ip netns exec ws curl -s -m 5 --cacert "$LAB/pki/ca.crt" https://www.lab.test/); r=$?; echo "https (curl exit $r): $a"; chk $r "ws loads https://www.lab.test/ and the chain reaches the lab CA"
sudo ip netns exec guest timeout 2 bash -c 'exec 3<>/dev/tcp/10.20.40.10/443' 2>/dev/null; r=$?; chk $([ $r = 124 ] && echo 0 || echo 1) "guest cannot reach portal 443 (exit $r, 124 = no answer: filtered)"
sudo ip netns exec ws curl -s -m 5 -o /dev/null https://www.lab.test/; r=$?; chk $([ $r = 60 ] && echo 0 || echo 1) "without the lab CA, curl refuses the certificate (exit $r, 60 = not trusted)"
a=$(in_c adm --uid=itadmin ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 itadmin@10.20.40.10 'hostname; id -un'); echo "ssh adm->portal: $a"
chk $([ "$a" = "$(printf 'portal\nitadmin')" ] && echo 0 || echo 1) "itadmin on adm reaches portal over SSH with its key"
a=$(in_c portal bash /root/m3/check-mission-3.sh); echo "$a" | tail -2; echo "$a" | grep -q 'CHECKER: ALL SIX PASS'; chk $? "Mission 3's fix holds on portal (S7-0 checker)"
a=$(in_c portal systemctl show -p User northstar-report.service); echo "$a"

sec "4 SYSLOG TO logs (10.20.40.30)"
TOK=b1-$(date -u +%H%M%S)
for h in rtr adm ns1 portal db logs; do in_c "$h" logger -t range-accept "syslog check $TOK from $h"; done
sudo ip netns exec ws logger --udp -n 10.20.40.30 -P 514 -t range-accept "syslog check $TOK from ws"
for h in guest instr inet; do sudo ip netns exec "$h" logger --udp -n 10.20.40.30 -P 514 -t range-accept "syslog check $TOK from $h"; done
sleep 4
in_c logs sh -c 'ls -l /var/log/remote/'
for h in rtr adm ns1 portal db; do c=$(in_c logs sh -c "grep -l '$TOK from $h' /var/log/remote/*.log" | xargs -r -n1 basename); chk $([ -n "$c" ] && echo 0 || echo 1) "$h's syslog reaches logs (${c:-nothing})"; done
c=$(in_c logs grep -c "$TOK from logs" /var/log/syslog); chk $([ "$c" -ge 1 ] && echo 0 || echo 1) "logs keeps its own syslog locally ($c line)"
c=$(in_c logs sh -c "grep -l '$TOK from ws' /var/log/remote/*.log" | xargs -r -n1 basename); chk $([ "$c" = "$WS.log" ] && echo 0 || echo 1) "ws (namespace, logger over UDP) reaches logs (${c:-nothing})"
for h in guest instr inet; do c=$(in_c logs sh -c "grep -l '$TOK from $h' /var/log/remote/*.log" | wc -l); chk $([ "$c" = 0 ] && echo 0 || echo 1) "$h cannot send syslog to logs (policy lines 4 and 6)"; done
c=$(in_c logs grep -c 'northstar-drop' /var/log/remote/10.20.40.1.log); echo "router drop lines on logs: $c"; chk $([ "$c" -ge 1 ] && echo 0 || echo 1) "rtr's dropped connections reach logs"
c=$(in_c logs grep -c 'northstar-new' /var/log/remote/10.20.40.1.log); echo "router new-connection lines on logs: $c"; chk $([ "$c" -ge 1 ] && echo 0 || echo 1) "rtr's new connections reach logs"
in_c logs grep -m 2 'northstar-drop' /var/log/remote/10.20.40.1.log
c=$(in_c logs grep -c 'udhcpd' /var/log/remote/10.20.40.1.log); chk $([ "$c" -ge 1 ] && echo 0 || echo 1) "rtr's DHCP log reaches logs ($c lines)"
c=$(in_c logs grep -c 'dnsd' /var/log/remote/10.20.30.65.log); chk $([ "$c" -ge 1 ] && echo 0 || echo 1) "ns1's DNS query log reaches logs ($c lines)"
c=$(in_c logs grep -c 'GET / HTTP' /var/log/remote/10.20.40.10.log); chk $([ "$c" -ge 1 ] && echo 0 || echo 1) "portal's web access log reaches logs ($c lines)"
c=$(in_c logs grep -c 'northstar-report' /var/log/remote/10.20.40.10.log); chk $([ "$c" -ge 1 ] && echo 0 || echo 1) "portal's report job log reaches logs ($c lines)"

sec "5 WHAT BUILD B3 ADDS (S1, S2 and S4 need it; none of it is a fault)"
a=$(in_c logs ss -ltnH 'sport = :514' | awk '{print $4}'); echo "logs TCP listeners on 514: $a"; chk $([ "$a" = 10.20.40.30:514 ] && echo 0 || echo 1) "logs listens on TCP 514"
c=$(in_c logs grep -c 'northstar-collector.*heartbeat' /var/log/remote/10.20.40.10.log); in_c logs grep -m 1 'heartbeat' /var/log/remote/10.20.40.10.log
chk $([ "$c" -ge 1 ] && echo 0 || echo 1) "the collector's heartbeat reaches logs over TCP ($c lines)"
a=$(sudo ip netns exec ws curl -s -m 5 -D - -o /dev/null http://www.lab.test/ | tr -d '\r' | grep -i '^Link:'); echo "www header: $a"
chk $([ "$a" = 'Link: <https://portal.lab.test/>; rel="canonical"' ] && echo 0 || echo 1) "www.lab.test gets the canonical Link header (S2's decoy)"
a=$(sudo ip netns exec ws curl -s -m 5 -D - -o /dev/null http://portal.lab.test/ | tr -d '\r' | grep -ic '^Link:'); chk $([ "$a" = 0 ] && echo 0 || echo 1) "portal.lab.test gets no Link header"
a=$(in_c portal sh -c 'test -f /srv/www-next/index.html && grep -c "sign in" /srv/www-next/index.html'); b=$(sudo ip netns exec ws curl -s -m 5 --cacert "$LAB/pki/ca.crt" https://portal.lab.test/ | grep -ci 'sign in')
chk $([ "${a:-0}" -ge 1 ] && [ "$b" = 0 ] && echo 0 || echo 1) "/srv/www-next exists on portal and is not what portal serves"
a=$(sudo sha256sum /var/lib/northstar/hosts/portal/root/home/itadmin/.ssh/authorized_keys /var/lib/northstar/hosts/adm/root/srv/northstar-config/portal/authorized_keys.itadmin | cut -c1-64 | uniq | wc -l)
k=$(sudo grep -c '^from="10.20.30.5",restrict ssh-ed25519 ' /var/lib/northstar/hosts/portal/root/home/itadmin/.ssh/authorized_keys)
chk $([ "$a" = 1 ] && [ "$k" = 1 ] && echo 0 || echo 1) "portal's itadmin keys equal the config repo's copy; the automation key is restricted to adm"
in_c adm systemctl is-enabled config-drift.timer; sudo systemctl -M adm start config-drift.service; r=$?; sleep 2
a=$(in_c logs grep -h ' adm config-drift: ' /var/log/remote/10.20.30.5.log | tail -1); echo "drift check: exit $r; $a"
chk $([ $r = 0 ] && echo "$a" | grep -q 'unit files match the config repo' && echo 0 || echo 1) "adm's nightly drift check runs by hand and finds no drift"

sec "SUMMARY"; echo "ACCEPTANCE: $((N-F)) of $N PASS, $F FAIL"; [ "$F" = 0 ]
