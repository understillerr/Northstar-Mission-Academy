# minimal AF_PACKET capture -> pcap (stdlib only). usage: pcapture.py IFACE OUT SECONDS
import socket, struct, sys, time
iface, out, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3)); s.bind((iface, 0)); s.settimeout(0.2)
f = open(out, 'wb'); f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
end = time.time() + secs
while time.time() < end:
    try: d, a = s.recvfrom(65535)
    except socket.timeout: continue
    if a[2] == socket.PACKET_OUTGOING and False: pass
    t = time.time(); f.write(struct.pack('<IIII', int(t), int((t % 1) * 1e6), len(d), len(d)) + d); f.flush()
