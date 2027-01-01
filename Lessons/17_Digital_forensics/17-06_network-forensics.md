# Lesson 17.6: Network forensics

Module 17: Digital forensics · about 65 minutes · status: reviewed · facts checked 2026-11-08

## Why this matters

In a web-defacement investigation described by Eoghan Casey in *Error, Uncertainty, and Loss in Digital Evidence* (Summer 2002), a Unix login record seemed to implicate the only person logged into the server. Records of an FTP connection and the web requests that followed led investigators to a shared apartment instead. Interviews identified the vandal; the original suspect wasn't involved. The damaged page and the login record alone couldn't show who changed the page. The network-service records pointed the investigation the right way. They didn't prove anyone's identity on their own.

Northstar has the same kind of boundary. [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3) established that `stage-0311.tar` was created on files02 at 11:46:05 UTC on November 3 and deleted at 11:53:02. Those facts don't tell you whether the archive left files02. This lesson asks what preserved network records can add, and where the answer has to stay unknown.

## Before you start

This lesson builds on these:

- Packet captures and reading a saved file with `tcpdump -r`, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- TCP connection states, including `SYN_SENT`, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- portal01's `netstat` snapshot and the PortalUpdater service, from [Windows and application artifacts](17-04_windows-artifacts.md) (Lesson 17.4).
- The creation and deletion of `stage-0311.tar` on files02, from [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3).
- Hashes, baselines and working copies, from [Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and tcpdump; nothing in the lab blocks needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3 and tcpdump 4.99.4 (libpcap 1.10.4).

Check for tcpdump with `tcpdump --version`. If it's missing, install it. This changes the system, needs sudo and the network, and is for WSL2 or the lab guest only:

**Linux**
```
# Install tcpdump
sudo apt install tcpdump
```

If you can't install it, you can still do the lesson. The teaching summary needs only Python, and every `tcpdump` output you need is printed in this lesson and under "Try it answers". Read those instead of running the `tcpdump` lines.

Keep the preserved evidence and its trusted hashes apart from your working files. Record the sensor location, capture interval, timezone, clock accuracy, filter, packet-size limit and known losses. Every incident time and every displayed lab time in this lesson is UTC.

The exercises use the lab kit [17-06-network-forensics-lab.zip](../../Lab_Toolkit/Module17/17-06-network-forensics-lab.zip). Reading online? Download the kit and use the path of your download below. In the course folder it's in `Lab_Toolkit`, `Module17`. It holds a preserved `lab.pcap`, its baseline hash, the teaching reader and the scripts that generated the capture. Extract it straight into `~/m17lab/network` once, before the first block. `python3 -m zipfile -e ZIPFILE FOLDER` runs Python's built-in zip tool and extracts (`-e`) the archive into the folder, so you don't need `unzip`:

**Linux**
```
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lesson folder
mkdir -p ~/m17lab/network
# Find 17-06-network-forensics-lab.zip in File Explorer, right-click it (in Windows 10, hold Shift while you right-click) and choose
# Copy as path. Paste it between the single quotes; the double quotes around it may stay. Example:
# KIT_WIN='"C:\Users\you\Downloads\17-06-network-forensics-lab.zip"'
KIT_WIN='<full path of the zip>'
# Take the double quotes out of the path
KIT_WIN="${KIT_WIN//\"/}"
# Take away spaces and line ends before and after it
KIT_WIN="$(printf '%s' "$KIT_WIN" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
# Put the Linux path in KIT: wslpath turns a Windows path into one WSL can open; a path that starts with / stays as it is
case "$KIT_WIN" in /*) KIT="$KIT_WIN" ;; *) KIT="$(wslpath "$KIT_WIN")" ;; esac
# Unzip the lab files into it
python3 -m zipfile -e "$KIT" ~/m17lab/network
# List what arrived
ls ~/m17lab/network
)
```

`wslpath` turns the Windows path into the one WSL uses (Windows' `C:` drive is `/mnt/c`). Spaces in the path are fine. If it holds an apostrophe, copy the zip to `C:\Users\Public\Documents` first. In an Ubuntu VM, also on a Mac, copy the zip into the VM and use its full Linux path, such as `/home/you/Downloads/17-06-network-forensics-lab.zip`. The listing should include `lab.pcap`, `lab.sha256`, `teaching-summary.py` and `capture-lab.sh`. If Python stops with `FileNotFoundError`, the path is wrong: copy it again and rerun the block. If `wslpath` says `Invalid argument`, the block got no full path: put yours between the single quotes and run it again. Use the supplied capture for the worked examples and the first two Try it steps, so every analysis starts from the same bytes.

All Northstar incident records are made-up training evidence. The kit's PCAP is a real capture of isolated synthetic traffic, generated on November 6, 2026 UTC. It reuses two scenario addresses, but it isn't historical incident evidence. It sends plain training text on TCP port 443, not TLS. Don't merge its timestamps or its successful exchange into the Northstar timeline.

tcpdump's banner and formatting can differ by version. Generating a new capture also changes timestamps, sequence numbers, hashes and maybe packet counts. That's a new dataset, not a failed reproduction of the saved-file analysis.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Read a saved capture and identify the endpoints, direction and timing of observed packets.
- Explain a connection summary's duration and directional byte counts without mistaking them for file contents.
- Compare network records with Northstar host evidence using UTC and matching endpoint details.
- Write a supported finding that distinguishes observations, inferences and missing evidence.

## Reconstructing activity from PCAP and Zeek logs

### The problem

Jordan Lee (`jlee`) has records from different systems and dates. The first job is to keep them apart.

| UTC date and time | Supplied Northstar evidence | What it establishes |
| --- | --- | --- |
| November 3, 08:43:51 | Proxy GET from ws21, `10.20.30.41`, to `portal.lab.test.account-verify.example` | The proxy recorded this request to the lookalike host. |
| November 3, 08:44:19 | Proxy POST from ws21 to the same lookalike | The proxy recorded a POST, not necessarily its body or who was typing. |
| November 3, 09:19:02 | `arctic-seq` export under `mpatel`, from `203.0.113.77` | The portal recorded that export and account context. |
| November 3, 11:44:10 | `lims-samples` export under `tgray`, from `203.0.113.77` | A separate export event, before the files02 archive was created. |
| November 3, 11:46:05 to 11:53:02 | Creation and deletion of files02's `stage-0311.tar` | A staging interval to investigate, not proof of network transfer. |
| November 4, 13:20:41 | portal01 netstat: `10.20.40.15:51544` to `203.0.113.77:443`, `SYN_SENT` | An attempted TCP connection at that moment. |

[Windows and application artifacts](17-04_windows-artifacts.md) (Lesson 17.4) tied the PortalUpdater service to `updater.exe`, PID 4412. That link comes from host evidence: a packet header carries no Windows PID or service name.

### Read packets and summaries as different records

A packet capture, introduced in [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6), is a saved sequence of observed packets, with a capture timestamp and the retained bytes for each one. If the capture length was limited, the file may hold only part of a packet. Reading a saved PCAP can't recover traffic that was missed earlier.

A **flow** groups related network traffic, usually by source address, destination address, source port, destination port and transport protocol. A **connection log** summarizes that activity instead of keeping every packet. Zeek is an open-source network monitor that turns the traffic it sees into structured logs. Its `conn.log` records endpoints, timing and other attributes for each connection, and Zeek can produce it from a saved capture. Zeek isn't installed in this lab, so this lesson describes its logs rather than running it.

The **originator** is the endpoint Zeek identifies as starting a connection. The **responder** is the other endpoint. Zeek usually takes the sender of the first packet it sees as the originator. If that packet came from a likely server port, it swaps the roles and adds `^` to `history`. If the sensor missed the start, the roles and `ts` describe what was seen, not necessarily who connected first. These roles don't mean internal and external. When an external client requests a portal export, the portal may send most of the content as the responder.

Read these documented Zeek fields together:

| Field | Meaning |
| --- | --- |
| `ts`, `uid` | Time of the first packet Zeek saw, as Unix time (seconds since January 1, 1970 UTC); identifier for relating Zeek records. |
| `id.orig_h`, `id.orig_p` | Originator address and port. |
| `id.resp_h`, `id.resp_p` | Responder address and port. |
| `proto`, `service` | Transport protocol; detected application protocol, when available. |
| `duration` | Connection duration; some trailing TCP packets are excluded. |
| `orig_bytes`, `resp_bytes` | Directional payload counts; TCP values use sequence numbers and can be inaccurate. |
| `orig_pkts`, `resp_pkts` | Directional packet counts. |
| `orig_ip_bytes`, `resp_ip_bytes` | Directional IP-level byte totals, not application-file sizes. |
| `conn_state`, `history` | Observed connection state and compact packet-history information. |
| `missed_bytes` | Detected missing content bytes; zero doesn't prove complete sensor coverage. |

`S0` means an attempt was seen with no reply. `SF` means normal setup and teardown. Neither one names a transferred file. Unknown or unset values stay unknown; they don't become zero.

![Three records of the same traffic: a saved capture with each packet's time and retained bytes, a Zeek conn.log row summarizing one connection (originator, responder, bytes each way, conn_state such as S0 or SF), and host evidence tying a connection to a process ID. Neither network record names a transferred file, and a packet header has no Windows PID.](assets/17-06-three-records.svg)

### Worked example: read a saved capture between known endpoints

Start by checking the supplied capture against its baseline. The capture was made with the kit's `capture-lab.sh`, run through `helpers/nslab.sh`: it built two isolated endpoints, sent harmless text, waited for the capture to finish and removed the namespaces. The kit preserves the resulting PCAP. The baseline detects changes relative to that file. A hash shipped beside a file doesn't authenticate where the file came from.

The generation scripts are there if you want an optional fresh capture in a separate directory. They need Linux user and network namespaces, iproute2 and util-linux, and they refuse to overwrite `lab.pcap` or `lab.sha256`. The required exercises only read saved files, so they need no capture privileges.

This first block also checks that the setup step worked:

**Linux**

```bash
# If the lab folder from Before you start exists, move into it:
if cd "$HOME/m17lab/network"; then
    # Check the capture against its recorded hash
    sha256sum -c lab.sha256
else
    # Otherwise say the setup step is still to do
    echo 'No ~/m17lab/network yet: do the setup step in Before you start, then run this block again.'
fi
```

```text
lab.pcap: OK
```

Stop if verification fails. Investigate the mismatch; don't replace the baseline. Now read the verified file. It's a saved file, so it needs no namespace wrapper:

**Linux**

```bash
# Work in the lab folder
cd "$HOME/m17lab/network"
# Confirm the capture is unchanged
sha256sum -c lab.sha256
# Read the saved capture (-r), numeric addresses and ports (-nn), full date and time (-tttt) in UTC; the filter keeps TCP port 443 between the two hosts, both directions
TZ=UTC tcpdump -nn -tttt -r lab.pcap 'tcp and host 10.20.40.15 and host 203.0.113.77 and port 443'
```

```text
lab.pcap: OK
reading from file lab.pcap, link-type EN10MB (Ethernet), snapshot length 65535
2026-11-06 04:46:19.627526 IP 10.20.40.15.51544 > 203.0.113.77.443: Flags [S], seq 3714414427, win 64240, options [mss 1460,sackOK,TS val 490091344 ecr 0,nop,wscale 9], length 0
2026-11-06 04:46:19.627709 IP 203.0.113.77.443 > 10.20.40.15.51544: Flags [S.], seq 2102495852, ack 3714414428, win 65160, options [mss 1460,sackOK,TS val 1562152809 ecr 490091344,nop,wscale 9], length 0
2026-11-06 04:46:19.627851 IP 10.20.40.15.51544 > 203.0.113.77.443: Flags [.], ack 1, win 126, options [nop,nop,TS val 490091344 ecr 1562152809], length 0
2026-11-06 04:46:19.628296 IP 10.20.40.15.51544 > 203.0.113.77.443: Flags [P.], seq 1:4097, ack 1, win 126, options [nop,nop,TS val 490091345 ecr 1562152809], length 4096
2026-11-06 04:46:19.629194 IP 203.0.113.77.443 > 10.20.40.15.51544: Flags [.], ack 4097, win 144, options [nop,nop,TS val 1562152810 ecr 490091345], length 0
2026-11-06 04:46:19.629244 IP 10.20.40.15.51544 > 203.0.113.77.443: Flags [F.], seq 4097, ack 1, win 126, options [nop,nop,TS val 490091345 ecr 1562152810], length 0
2026-11-06 04:46:19.629720 IP 203.0.113.77.443 > 10.20.40.15.51544: Flags [P.], seq 1:14, ack 4098, win 144, options [nop,nop,TS val 1562152811 ecr 490091345], length 13
2026-11-06 04:46:19.630092 IP 10.20.40.15.51544 > 203.0.113.77.443: Flags [.], ack 14, win 126, options [nop,nop,TS val 490091346 ecr 1562152811], length 0
2026-11-06 04:46:19.630201 IP 203.0.113.77.443 > 10.20.40.15.51544: Flags [F.], seq 14, ack 4098, win 144, options [nop,nop,TS val 1562152811 ecr 490091346], length 0
2026-11-06 04:46:19.630710 IP 10.20.40.15.51544 > 203.0.113.77.443: Flags [.], ack 15, win 126, options [nop,nop,TS val 490091346 ecr 1562152811], length 0
```

Here, `-r` reads a saved file, `-nn` keeps addresses and ports numeric, and `-tttt` shows the date and time. `TZ=UTC` sets the display to UTC. The quoted filter matches both directions between the two addresses and keeps only TCP involving port 443. It doesn't tell you the application protocol.

The banner says the file's link type is Ethernet (`EN10MB`) and its snapshot length, the most bytes saved per packet, is 65535. Every packet here is shorter, so none was cut short. Each line then gives the time, `source.port > destination.port` and `Flags`. tcpdump writes `S` for SYN, `F` for FIN, `P` for push and `.` for ACK, so `[S.]` is a SYN-ACK and `[P.]` is data sent with an ACK. The first packet in each direction shows the full sequence number. After that tcpdump prints relative numbers counted from it, which is why the third packet shows `ack 1`. `seq 1:4097` means the data covers relative bytes 1 to 4096, and `length` is the TCP payload in that packet. You can ignore `win` and `options` here.

Read the run in order. The first three packets are a complete handshake: SYN from `10.20.40.15.51544`, SYN-ACK from `203.0.113.77.443`, then ACK, all within about 0.3 ms. The originator then pushes 4,096 bytes (`length 4096`), and the responder acknowledges them with `ack 4097`. That one packet is bigger than the 1460-byte MSS both SYNs offered. The kit's capture was taken on a virtual link (a veth pair) between two Linux network namespaces, where a large segment can pass without being split into MSS-sized pieces (segmentation offload), so a sensor on a physical link would likely see several smaller packets for the same data. The originator sends FIN, the responder still sends 13 bytes before its own FIN, and the final ACK at `.630710` closes the exchange about 3.2 ms after the SYN. Sending after the other side's FIN is normal TCP: each direction closes on its own. A SYN alone is an attempt. A completed handshake supports an established transport connection. It does not establish that any application operation succeeded.

For a Northstar acquisition, use the same reading method on a verified working copy that covers the right time. The lab's successful exchange says nothing about what happened to portal01 on November 4.

### Worked example: summarize traffic and compare it with host evidence

The kit's Python tool reads the lab capture and writes a teaching summary. It borrows some Zeek-style endpoint names so they look familiar, but it isn't Zeek and doesn't produce a real `conn.log`. It accepts only the lab's classic little-endian Ethernet PCAP (not pcapng, a newer capture-file format with a different layout) with unfragmented IPv4/TCP. It needs the initial SYN to set direction, and it assumes one session per endpoint pair. It rejects truncated records, unsupported Ethernet framing and IPv4 fragments. It skips ARP, IPv6 and non-TCP IPv4 traffic. It doesn't validate checksums, remove retransmissions or detect every kind of missing traffic. A clean summary isn't proof that the capture is complete.

**Linux**

```bash
# Work in the lab folder
cd "$HOME/m17lab/network"
# Summarize the capture into flow records, one JSON object per line
python3 teaching-summary.py lab.pcap > teaching-flows.jsonl
# Run the Python below: print each flow record laid out with sorted keys
python3 - <<'PY'
import json
from pathlib import Path
for line in Path('teaching-flows.jsonl').read_text().splitlines():
    print(json.dumps(json.loads(line), indent=4, sort_keys=True))
PY
# Confirm the capture is unchanged
sha256sum -c lab.sha256
```

```text
{
    "id.orig_h": "10.20.40.15",
    "id.orig_p": 51544,
    "id.resp_h": "203.0.113.77",
    "id.resp_p": 443,
    "observed_span_seconds": 0.003184,
    "orig_captured_payload_bytes": 4096,
    "orig_pkts": 6,
    "origin_basis": "initial SYN",
    "proto": "tcp",
    "resp_captured_payload_bytes": 13,
    "resp_pkts": 4,
    "source": "teaching-summary, not Zeek",
    "ts": 1793940379.627526
}
lab.pcap: OK
```

Read `ts`, both endpoint pairs, `observed_span_seconds` and the two `captured_payload_bytes` fields. The observed span runs from the first matching packet to the last, closing packets included. The payload totals add up captured TCP payload, retransmissions included. This run recorded six originator packets and four responder packets, with 4,096 and 13 payload bytes. Those counts describe this capture only. The field names differ from Zeek's on purpose, so nobody confuses them with Zeek's duration and stream-byte calculations. The teaching tool gives no `uid`, `service`, `conn_state`, `history` or `missed_bytes` verdict, and it doesn't rebuild application files.

The output file is JSON Lines: one JSON object per line, which is why the reader calls `json.loads` on each line. `ts` is Unix time: 1793940379.627526 is 2026-11-06 04:46:19.627526 UTC, the first packet in the tcpdump read. The payload totals are far smaller than `lab.pcap` itself, because the file also stores a 24-byte file header, a 16-byte record header per packet and every Ethernet, IP and TCP header.

For Northstar, make the comparison in this order:

- Normalize timestamps to UTC, keeping the originals and any known clock offset. Search a justified window around the host event instead of requiring an exact-second match.
- Match the protocol and both address/port pairs. For portal01, use local port 51544 as well as remote port 443. Check address assignment and sensor location.
- Compare the November 4, 13:20:41 snapshot with packets before and after it. A later response could explain a move on from `SYN_SENT`; silence in a partial capture can't prove the attempt finally failed.
- Use the host record to tie PID 4412 to `updater.exe` at that time. Don't assume the same PID means the same process on another date or after a restart.
- Record the observation separately from the inference, and give a reason for your confidence.

In TCP's state definitions, `SYN_SENT` means a connection request was sent and no matching reply had arrived when the snapshot was taken.

A defensible Northstar note: "At 13:20:41 UTC on November 4, the supplied host snapshot shows portal01 attempting a TCP connection from port 51544 to 203.0.113.77:443. Confidence is high that the snapshot records this; that rests on the snapshot's provenance and portal01's clock. The snapshot does not establish that the connection completed, that data moved, or that the attempt repeated."

Don't write that portal01 "beaconed" from one snapshot. Repeated connections with a pattern would support a different analysis, and even then the timing pattern would need context.

### What the available evidence cannot settle

A **capture gap** is an interval or part of the relevant traffic that's missing from the evidence. A sensor can miss an alternate route, an interface, one direction, packets dropped under load, or the time before recording started. A display filter can also hide packets that are there. So no matching rows means no matching observation in that dataset and query. It doesn't mean no activity.

Encryption limits interpretation too. TLS protects application data. Without authorized decryption material, a passive capture normally can't show a protected upload's filename or contents. Visible addresses, timing and packet sizes do not establish that `stage-0311.tar` was sent.

Network address translation changes the addresses or ports seen at different points. An outside sensor's public address may stand for several internal hosts. Use time-matched NAT mappings and asset records before you attribute it to files02. A proxy can split client-facing and server-facing connections the same way.

To investigate the archive, get files02's address at the time and records from the right sensor around November 3, 11:46:05 to 11:53:02. Widen the window for clock uncertainty and for a possible later transfer. The supplied facts don't give files02's address, so don't borrow portal01's. Compare any outbound volume with the archive's size, but allow for compression, framing, retries and unrelated traffic. Stronger support would come from application transfer logs, destination records, or reconstructed plaintext whose hash matches the archive.

The earlier portal exports don't prove the later files02 archive was transferred. Current conclusion: the supplied facts leave open whether `stage-0311.tar` left files02.

### Check your understanding

1. What can a PCAP preserve that a connection summary doesn't, and why is a directional byte count not proof that a particular archive left files02?
2. How would you compare portal01's November 4 `SYN_SENT` snapshot with network records? What claim would that snapshot alone still not support?
3. A query finds no files02 traffic in a capture. Which visibility and attribution checks do you need before you interpret that absence?

## Common mistakes

**Treating port 443 as proof of TLS or an upload.**
The lab deliberately uses plain TCP on that port. Establish the protocol and the application operation from evidence.

**Mixing dates, hosts or evidence sources.**
The archive interval is November 3; the portal01 snapshot is November 4. The lab captures belong to neither event.

**Calling a large flow an identified file transfer.**
Direction and volume can guide an investigation. They don't give you a filename, a file hash or proof that the destination received anything.

**Treating one attempt as repeated communication.**
Report the single snapshot as an attempt. Look for more observations before you describe a pattern.

**Reporting the teaching summary as Zeek output.**
Keep its label and field names. You'd need a real Zeek run and comparison before making claims about Zeek's results.

## Try it

This exercise takes about 20 minutes. Work in `~/m17lab/network` and do the worked examples first. Steps 1 and 2 use the supplied capture; step 3 builds a second, made-up one. Expected results are in "Try it answers" at the end of the lesson, so run each step before you look.

1. Read only the traffic the internal endpoint sent. Record the first observed timestamp, the source port, the destination port and whether the selected packets include data. Explain why this one-direction view can't show the full exchange.

**Linux**

```bash
# Work in the lab folder
cd "$HOME/m17lab/network"
# Read the capture again, keeping only packets from 10.20.40.15 to 203.0.113.77 port 443 (src and dst make it one direction)
TZ=UTC tcpdump -nn -tttt -r lab.pcap 'tcp and src host 10.20.40.15 and dst host 203.0.113.77 and dst port 443'
```

Expected: only packets from `10.20.40.15.51544`, none from the responder. If it differs: if the shell says tcpdump isn't found, pick the lines from `10.20.40.15.51544` out of the worked example's two-way output instead. A different packet count means you aren't reading the verified `lab.pcap`: rerun the first worked-example block.

2. Print the teaching summary in UTC. `datetime.fromtimestamp(..., timezone.utc)` turns Unix time into a UTC date and time. Record the observed span and both directional payload totals, then compare them with the capture file's size from `stat`. Explain how these metrics differ from a file size and from Zeek's documented metrics.

**Linux**

```bash
# Work in the lab folder
cd "$HOME/m17lab/network"
# Run the Python below: print each flow's start time in UTC, span, originator, responder and payload bytes, labeled
python3 - <<'PY'
import json
from datetime import datetime, timezone
from pathlib import Path
for line in Path('teaching-flows.jsonl').read_text().splitlines():
    row = json.loads(line)
    print('Start UTC:', datetime.fromtimestamp(row['ts'], timezone.utc).isoformat())
    print('Observed span (s):', row['observed_span_seconds'])
    print('Originator:', row['id.orig_h'], row['id.orig_p'])
    print('Responder:', row['id.resp_h'], row['id.resp_p'])
    print('Captured payload bytes, orig/resp:', row['orig_captured_payload_bytes'], row['resp_captured_payload_bytes'])
    print('Originator chosen from:', row['origin_basis'])
PY
# Show the capture file's size in bytes
stat -c '%n: %s bytes' lab.pcap
```

Expected: six labeled lines whose start time matches the first packet of the tcpdump read, then the file size. If it differs: a `FileNotFoundError` for `teaching-flows.jsonl` means the second worked example hasn't run in this folder; run its block, then this one again.

3. The kit's capture shows a finished exchange. portal01's November 4 snapshot shows something else: a `SYN_SENT` attempt. Build a small made-up capture of what a sensor might record for an attempt like that: a SYN from `10.20.40.15:51544` to `203.0.113.77:443`, sent again after 1, 2 and 4 more seconds, with no reply. The script writes every byte itself with Python's `struct` module, so it captures nothing and gives the same file on every run. It uses a made-up time on November 8, so it can't be confused with the incident or with the kit's capture.

**Linux**

```bash
# Work in the lab folder
cd "$HOME/m17lab/network"
# Run the Python below: builds syn-only.pcap byte by byte (one SYN, resent, never answered) and records its hash
python3 - <<'PY'
"""Build a made-up capture byte by byte: one SYN, sent again, never answered. Nothing is captured."""
import calendar, hashlib, struct
from pathlib import Path

def checksum(data):
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff

src, dst = bytes([10, 20, 40, 15]), bytes([203, 0, 113, 77])
# TCP header: ports 51544 -> 443, fixed sequence number, SYN flag, window, MSS option
tcp = struct.pack('!HHIIBBHHHBBH', 51544, 443, 1000000000, 0, 6 << 4, 0x02, 64240, 0, 0, 2, 4, 1460)
tcp = tcp[:16] + struct.pack('!H', checksum(src + dst + struct.pack('!BBH', 0, 6, len(tcp)) + tcp)) + tcp[18:]
# IPv4 header: no fragments (DF set), TTL 64, protocol 6 (TCP)
ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, src, dst)
ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
frame = bytes.fromhex('020000000002' '020000000001' '0800') + ip + tcp
start = calendar.timegm((2026, 11, 8, 12, 0, 0))  # a made-up time, not an incident time
pcap = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)  # classic pcap, Ethernet
for delay in (0, 1, 3, 7):  # first try, then resent after 1, 2 and 4 more seconds
    pcap += struct.pack('<IIII', start + delay, 0, len(frame), len(frame)) + frame
Path('syn-only.pcap').write_bytes(pcap)
Path('syn-only.sha256').write_text(hashlib.sha256(pcap).hexdigest() + '  syn-only.pcap\n')
print('wrote syn-only.pcap:', len(pcap), 'bytes, 4 packets, nothing captured')
PY
# Show the new file's recorded hash
cat syn-only.sha256
```

The gaps of 1, 2 and 4 seconds are a teaching choice. They follow RFC 6298's one-second starting retransmission timeout, doubled after each timeout. Real clients differ: current Linux kernels resend the first SYNs one second apart before they start doubling (the `tcp_syn_linear_timeouts` setting), and Windows uses its own counts and intervals. A real SYN usually also carries the timestamp, SACK and window-scale options you saw in the kit's capture; this one carries only MSS. Don't identify an operating system or tool from the spacing alone.

How the builder works: `struct.pack` turns numbers into bytes by a format string. `!` means network byte order (big-endian) and `<` little-endian; `B` is 1 byte, `H` 2 bytes, `I` 4 bytes, `i` a signed 4-byte number and `4s` 4 raw bytes. Packet headers are big-endian, while this file's own headers are little-endian; the magic number `0xa1b2c3d4` lets a reader tell which. The file starts with a 24-byte header (format version 2.4, snapshot length 65535, link type 1 for Ethernet). Each packet then gets a 16-byte record header: seconds, microseconds, saved length and original length. `calendar.timegm` turns a UTC date and time into Unix time. `bytes.fromhex` builds the Ethernet header: two locally administered MAC addresses and EtherType `0800` for IPv4. `checksum()` is the Internet checksum: add the 16-bit words, fold any carry back in and invert the bits. TCP's checksum also covers a pseudo-header holding both addresses. Each frame is 14 + 20 + 24 = 58 bytes, so the file is 24 + 4 x (16 + 58) = 320 bytes.

Read the new file with the same tools, then check both baselines:

**Linux**

```bash
# Work in the lab folder
cd "$HOME/m17lab/network"
# Read the built capture
TZ=UTC tcpdump -nn -tttt -r syn-only.pcap
# Summarize it and print the summary laid out with sorted keys (python3 -m json.tool)
python3 teaching-summary.py syn-only.pcap | python3 -m json.tool --sort-keys
# Check both captures against their hashes
sha256sum -c lab.sha256 syn-only.sha256
```

Expected: four SYNs and no reply, a summary with `"resp_pkts": 0`, and two `OK` lines. If it differs: the build writes the same bytes every time, so it's safe to run again; if `syn-only.pcap` fails its check, rerun the build block. Without tcpdump, skip that line's output; the build's printout and the summary still answer the questions. `python3 -m json.tool --sort-keys` only prints the summary's JSON indented, with its keys sorted.

Record how many packets there are, the gaps between them and whether any reply appears. Write one observation about this file. Then write a separate two-sentence Northstar conclusion about the November 4 attempt and the unresolved files02 archive question, and name the next evidence you need. Last, note what the build step itself shows about a PCAP and the hash beside it.

## Summary

- Read packet evidence and connection summaries as related but different records.
- Track endpoint roles before interpreting the direction of data transfer.
- Preserve UTC timestamps, clock uncertainty, sensor location and capture limitations.
- Correlate the full connection details with time-matched host records.
- Treat encryption, gaps, NAT and missing host mappings as limits on the conclusion.
- Keep lab observations separate from Northstar incident facts.
- Request the missing evidence before concluding that an archive was exfiltrated.

### Key terms

- **Flow:** Related traffic grouped by endpoint and protocol details within an observation period.
- **Connection log:** A summary of network activity, including endpoints, time and connection attributes.
- **Originator:** The endpoint identified as initiating a connection.
- **Responder:** The other endpoint in that connection.
- **Capture gap:** Relevant traffic or time coverage missing from the captured evidence.

## Check your answers

1. **A PCAP preserves individual packet observations.** It can keep headers and captured payload bytes. A connection log condenses activity into fields. Byte counts alone don't identify an archive: traffic can be encrypted, retransmitted, compressed or unrelated, and the wrong direction may be counted. Get corroborating file or application evidence.
2. **Match time and the complete connection details.** Normalize time, allow for clock uncertainty, then match TCP and `10.20.40.15:51544` with `203.0.113.77:443` around 13:20:41 UTC on November 4. Compare the packet progression with the host observation, and verify the process association separately. The single snapshot doesn't show completion, data transfer or beaconing.
3. **Check visibility before interpreting absence.** Check the capture interval, sensor path, both directions, packet loss, truncation, display filter, clock alignment, files02's address at the time and any NAT or proxy mapping. State the dataset's scope before you treat absence as meaningful. One empty query doesn't mean no transfer happened.

**Try it answers.**

1. The real run printed six packets, all from `10.20.40.15.51544` to `203.0.113.77.443`. The first is `2026-11-06 04:46:19.627526` with `Flags [S]`, and the third, `Flags [P.]`, has `length 4096`. **This view shows the originator's packets only.** It leaves out the responder's SYN-ACK, its acknowledgement of the data and its 13-byte reply. Relative sequence numbers can also differ between filtered views, because tcpdump learns its reference points from the packets it sees: here the first ACK reads `ack 2102495853` and the data packet `seq 0:4096`, not `ack 1` and `seq 1:4097` as in the two-way read.
2. The real run printed `Start UTC: 2026-11-06T04:46:19.627526+00:00`, `Observed span (s): 0.003184` and `Captured payload bytes, orig/resp: 4096 13`. The `stat` line printed `lab.pcap: 6177 bytes`, against 4,109 captured payload bytes: the file also holds a 24-byte file header, a 16-byte record header for each of its 24 packets, and every packet's Ethernet, IP and TCP headers, including packets this filter doesn't show. **These are observations from the preserved training capture.** The span includes closing packets; the byte sums would include retransmissions and aren't file identities or Zeek stream-byte metrics. The start time is a lab time, not an incident time.
3. The build printed `wrote syn-only.pcap: 320 bytes, 4 packets, nothing captured` and the hash `4692bfb43519ffa6f1c7175be1f41f6171997163c36194fb9283ff95c81c1af0`. The read printed four packets, all `Flags [S]` from `10.20.40.15.51544` to `203.0.113.77.443` with `seq 1000000000`, at `12:00:00`, `12:00:01`, `12:00:03` and `12:00:07` on 2026-11-08: the same SYN, resent after gaps of 1, 2 and 4 seconds. The teaching summary shows `"orig_pkts": 4`, `"resp_pkts": 0` and `"observed_span_seconds": 7.0`, and the checks printed `lab.pcap: OK` and `syn-only.pcap: OK`.

    **Observation: this file holds one repeated connection attempt and no reply.** It can't say why. An outbound block, a lost reply and a server that never answered all look the same here, and a sensor on another path might have seen a reply.

    Northstar, separately: the supplied November 4 host snapshot records portal01 attempting a TCP connection to 203.0.113.77:443, and completion is unconfirmed. Whether the files02 archive left the server remains unresolved; request time-matched sensor coverage for both hosts, address mappings, and application or destination evidence for files02.

    The build step makes the last point: a few lines of Python wrote a valid capture that tcpdump reads without complaint, and its hash only proves the file hasn't changed since you hashed it. Where a PCAP came from has to be shown by its custody record, not by the file.

## Sources and further reading

Sources and facts checked as of November 6, 2026.

- Eoghan Casey, [Error, Uncertainty, and Loss in Digital Evidence](https://www.utica.edu/academic/institutes/ecii/publications/articles/A0472DF7-ADC9-7FDE-C80B5E5B306A85C4.pdf) (Summer 2002): section 5, PDF page 34, the web-defacement case and attribution limits.
- The Tcpdump Group, [tcpdump manual source](https://raw.githubusercontent.com/the-tcpdump-group/tcpdump/master/tcpdump.1.in) (manual page dated July 31, 2026, accessed November 6, 2026): saved-file reading, filters, numeric endpoints and timestamp display.
- The Tcpdump Group, [libpcap savefile specification](https://raw.githubusercontent.com/the-tcpdump-group/libpcap/master/pcap-savefile.manfile.in) (January 21, 2025): classic PCAP headers, timestamps and capture lengths.
- Zeek Project, [conn.log guide](https://docs.zeek.org/en/current/reference/logs/conn.html) (version 9.0.1 documentation, accessed November 5, 2026): connection summaries and endpoint roles.
- Zeek Project, [connection field reference](https://docs.zeek.org/en/current/scripts/base/protocols/conn/main.zeek.html) (version 9.0.1 documentation, accessed November 5, 2026): directional metrics, state semantics and missing-data indicators.
- Microsoft, [netstat](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netstat) (accessed November 5, 2026): active connection and process-ID information.
- IETF, [RFC 9293: Transmission Control Protocol (TCP)](https://www.rfc-editor.org/rfc/rfc9293.html) (August 2022): connection states and establishment.
- IETF, [RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) (August 2018): protection of application data.
- IETF, [RFC 3022: Traditional IP Network Address Translator (Traditional NAT)](https://www.rfc-editor.org/rfc/rfc3022.html) (January 2001): address and port translation.
- Zeek Project, [Connection Handling](https://docs.zeek.org/en/master/advanced/devel/conn.html) (accessed November 13, 2026): how the first packet and likely server ports decide originator and responder, and the `^` flip marker.
- IETF, [RFC 6298: Computing TCP's Retransmission Timer](https://www.rfc-editor.org/rfc/rfc6298.html) (June 2011): one-second initial timeout and doubling backoff.
- The Linux Kernel documentation, [IP Sysctl](https://docs.kernel.org/networking/ip-sysctl.html) (accessed November 13, 2026): `tcp_syn_retries` and `tcp_syn_linear_timeouts`, the default SYN retry timing.
- The Linux Kernel documentation, [Segmentation Offloads](https://docs.kernel.org/networking/segmentation-offloads.html) (accessed November 13, 2026): large segments split to MSS size after the point where a host capture sees them.
- Python Software Foundation, [zipfile: Work with ZIP archives](https://docs.python.org/3/library/zipfile.html) (accessed November 13, 2026): the `python -m zipfile -e` command-line extraction.
- Zeek Project, [Quick Start Guide](https://docs.zeek.org/en/current/quickstart.html) (version 9.0.1 documentation, accessed November 5, 2026): documented saved-capture workflow. A real Zeek run isn't shown here.

---

Previous: [Memory forensics](17-05_memory-forensics.md) (Lesson 17.5)

[Module 17 overview](00_Module_overview.md)

Next: [Correlating evidence](17-07_evidence-correlation.md) (Lesson 17.7)
