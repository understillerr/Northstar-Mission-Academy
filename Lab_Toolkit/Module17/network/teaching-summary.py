#!/usr/bin/env python3
"""Limited teaching reader for this lab's classic Ethernet/IPv4/TCP pcap.
Not Zeek. No TCP reassembly, retransmission removal, or connection-state inference.
One session per endpoint pair only. Rejects fragmentation and truncated packets.
"""
import ipaddress
import json
import struct
import sys
from pathlib import Path


def summarize(path):
    data = Path(path).read_bytes()
    if len(data) < 24 or data[:4] != b'\xd4\xc3\xb2\xa1':
        raise ValueError('Expected little-endian microsecond classic pcap.')
    _, major, minor, _, _, snaplen, link = struct.unpack('<IHHIIII', data[:24])
    if (major, minor, link) != (2, 4, 1):
        raise ValueError('Expected pcap 2.4 with Ethernet link type 1.')
    flows = {}
    offset = 24
    while offset < len(data):
        if len(data) - offset < 16:
            raise ValueError('Incomplete packet record header.')
        sec, micro, captured, original = struct.unpack_from('<IIII', data, offset)
        offset += 16
        if micro >= 1000000 or captured != original or captured > snaplen or offset + captured > len(data):
            raise ValueError('Invalid or truncated packet record.')
        frame = data[offset:offset + captured]
        offset += captured
        if len(frame) < 14:
            raise ValueError('Short Ethernet frame.')
        ethertype = frame[12:14]
        if ethertype == b'\x08\x06':
            continue  # ARP used to resolve the isolated peer.
        if ethertype == b'\x86\xdd':
            continue  # IPv6 control traffic is outside this teaching reader.
        if ethertype != b'\x08\x00':
            raise ValueError('Unsupported Ethernet type, including VLAN tags.')
        packet = frame[14:]
        if len(packet) < 20 or packet[0] >> 4 != 4:
            raise ValueError('Invalid IPv4 header.')
        ihl = (packet[0] & 15) * 4
        total = int.from_bytes(packet[2:4], 'big')
        if ihl < 20 or total < ihl or total > len(packet):
            raise ValueError('Invalid or truncated IPv4 packet.')
        if int.from_bytes(packet[6:8], 'big') & 0x3fff:
            raise ValueError('IPv4 fragmentation is unsupported.')
        if packet[9] != 6:
            continue
        tcp = packet[ihl:total]
        if len(tcp) < 20:
            raise ValueError('Short TCP header.')
        thl = (tcp[12] >> 4) * 4
        if thl < 20 or thl > len(tcp):
            raise ValueError('Invalid TCP header length.')
        src = (str(ipaddress.IPv4Address(packet[12:16])), int.from_bytes(tcp[:2], 'big'))
        dst = (str(ipaddress.IPv4Address(packet[16:20])), int.from_bytes(tcp[2:4], 'big'))
        if {src[0], dst[0]} != {'10.20.40.15', '203.0.113.77'}:
            continue
        key = tuple(sorted((src, dst)))
        when = sec + micro / 1000000
        if key not in flows:
            if tcp[13] & 0x12 != 0x02:
                raise ValueError('First TCP packet is not an initial SYN; originator is uncertain.')
            flows[key] = dict(source='teaching-summary, not Zeek', ts=when,
                              origin_basis='initial SYN', proto='tcp',
                              **{'id.orig_h': src[0], 'id.orig_p': src[1],
                                 'id.resp_h': dst[0], 'id.resp_p': dst[1]},
                              last=when, orig_captured_payload_bytes=0,
                              resp_captured_payload_bytes=0, orig_pkts=0, resp_pkts=0)
        row = flows[key]
        row['last'] = max(row['last'], when)
        row['ts'] = min(row['ts'], when)
        direction = 'orig' if src == (row['id.orig_h'], row['id.orig_p']) else 'resp'
        row[direction + '_pkts'] += 1
        row[direction + '_captured_payload_bytes'] += len(tcp) - thl
    if not flows:
        raise ValueError('No matching lab TCP traffic found.')
    rows = []
    for row in sorted(flows.values(), key=lambda row: row['ts']):
        row['observed_span_seconds'] = round(row.pop('last') - row['ts'], 6)
        rows.append(row)
    return rows


if __name__ == '__main__':
    for record in summarize(sys.argv[1]):
        print(json.dumps(record, sort_keys=True))
