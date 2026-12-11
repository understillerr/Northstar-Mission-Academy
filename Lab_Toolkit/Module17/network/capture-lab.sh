#!/usr/bin/env bash
# Run only through the supplied nslab.sh wrapper. No external network route.
set -euo pipefail
cd "$(dirname "$0")"
test ! -e lab.pcap || { echo 'lab.pcap exists; preserve it and use a fresh lab directory.' >&2; exit 1; }
test ! -e lab.sha256 || { echo 'lab.sha256 exists; use a fresh lab directory.' >&2; exit 1; }
capture_pid=''
server_pid=''
cleanup() {
    test -z "$capture_pid" || kill "$capture_pid" 2>/dev/null || true
    test -z "$server_pid" || kill "$server_pid" 2>/dev/null || true
    ip netns del ns17client 2>/dev/null || true
    ip netns del ns17server 2>/dev/null || true
}
trap cleanup EXIT
ip netns add ns17client
ip netns add ns17server
ip link add v17c type veth peer name v17s
ip link set v17c netns ns17client
ip link set v17s netns ns17server
ip -n ns17client link set lo up
ip -n ns17server link set lo up
ip -n ns17client addr add 10.20.40.15/32 dev v17c
ip -n ns17server addr add 203.0.113.77/32 dev v17s
ip -n ns17client link set v17c up
ip -n ns17server link set v17s up
ip -n ns17client route add 203.0.113.77/32 dev v17c
ip -n ns17server route add 10.20.40.15/32 dev v17s
ip netns exec ns17server python3 - <<'PY' &
import socket
with socket.socket() as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('203.0.113.77', 443))
    listener.listen(1)
    listener.settimeout(12)
    with listener.accept()[0] as connection:
        connection.settimeout(5)
        while connection.recv(4096):
            pass
        connection.sendall(b'LAB-RECEIVED\n')
PY
server_pid=$!
ip netns exec ns17client python3 helpers/pcapture.py v17c lab.pcap 8 &
capture_pid=$!
sleep 1
kill -0 "$server_pid"
kill -0 "$capture_pid"
ip netns exec ns17client python3 - <<'PY'
import socket
with socket.socket() as connection:
    connection.settimeout(5)
    connection.bind(('10.20.40.15', 51544))
    connection.connect(('203.0.113.77', 443))
    connection.sendall(b'SYNTHETIC TRAINING CONTENT ONLY\n' * 128)
    connection.shutdown(socket.SHUT_WR)
    while connection.recv(4096):
        pass
PY
wait "$server_pid"
server_pid=''
wait "$capture_pid"
capture_pid=''
test -s lab.pcap
