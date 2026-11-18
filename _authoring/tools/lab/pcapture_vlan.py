# AF_PACKET capture that restores 802.1Q tags from PACKET_AUXDATA (as libpcap does)
import socket, struct, sys, time
iface, out, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
SOL_PACKET, PACKET_AUXDATA = 263, 8
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3)); s.bind((iface, 0)); s.settimeout(0.2)
s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
f = open(out, 'wb'); f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
end = time.time() + secs
while time.time() < end:
    try: d, anc, _fl, _a = s.recvmsg(65535, 256)
    except socket.timeout: continue
    for lvl, typ, data in anc:
        if lvl == SOL_PACKET and typ == PACKET_AUXDATA:
            st, ln, snap, mac, net, tci, tpid = struct.unpack('IIIHHHH', data[:20])
            if st & (1 << 4):  # TP_STATUS_VLAN_VALID
                d = d[:12] + struct.pack('!HH', tpid or 0x8100, tci) + d[12:]
    t = time.time(); f.write(struct.pack('<IIII', int(t), int((t % 1) * 1e6), len(d), len(d)) + d); f.flush()
