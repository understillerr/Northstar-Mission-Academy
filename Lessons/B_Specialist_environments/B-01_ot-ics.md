# Lesson B.1: OT and industrial control systems

Elective B: Specialist environments · about 90 minutes · status: reviewed · facts checked 2026-11-08

## Why this matters

In June and August 2017, attackers went after the safety controllers of a petrochemical facility in the Middle East. The FBI's private industry notification of March 24, 2022 tells the story. The intruders gained initial access, moved through the plant's IT and OT networks to the safety system, and installed malware the industry now calls TRITON (also TRISIS and HatMan) on Schneider Electric Triconex safety controllers. Those controllers exist to shut the process down safely when something goes wrong. TRITON gave the attackers remote control of them, and the FBI notes that in an unsafe plant state that could have meant physical damage and loss of life.

What saved the plant was a bug. Several controllers detected an anomaly caused by flaws in the malware, and the facility shut itself down into a safe state. That unexpected shutdown is what led investigators to the intrusion. The FBI tied the activity to a Russian research institute and warned that the group was still targeting the energy sector.

The original CISA malware report (December 18, 2017) draws the defensive lessons: the controllers' engineering protocol needed no authentication, operator stations should raise an alarm whenever a controller's key switch is left in Program mode, and safety systems belong on isolated networks. That is network design and operations discipline applied to machines that move physical things. This lesson builds those skills on a simulator you run yourself.

## Before you start

- Recall [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9): the Unitronics controllers attacked in 2023 were reachable from the internet with a default password, and Secure by default is why that matters.
- Recall Segmentation from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3) and Security zone from [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5): split a network so that a compromise in one part cannot reach every other part.
- Recall Compensating controls from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), Change control from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6), and Asset inventory from [Asset inventory and exposure](../18_Vulnerability_management/18-01_asset-inventory.md) (Lesson 18.1).
- From [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6): a capture file records traffic, and a dissector turns bytes into named fields.
- Work as an ordinary user. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) on November 14, 2026, with Python 3.12.3, tshark 4.2.2 (Ubuntu package 4.2.2-1.1build3, which brings dumpcap) and python3-pymodbus 3.6.9 from Ubuntu's archive; the outputs shown were confirmed there. No root needed after the install, and nothing leaves your machine.

Every site, asset, address and person in the labs is FAKE; the case, reports and tools are real. The simulator runs only on a private loopback. Never point these tools at real industrial equipment.

## What you'll be able to do

- Place the parts of an industrial control system on reference levels and draw the zones and conduits between them.
- Run a controller simulator, capture its traffic without root and list function codes by source and zone.
- Explain why defenders listen to OT networks rather than scan them, and what a simulator cannot prove.
- Turn legacy and vendor constraints into compensating controls with an owner and a verification step.
- Build and test an allowlist conduit that lets reads through and refuses writes.

## OT and ICS

### The problem

In May 2027 Northstar takes over Northstar Cold Store (FAKE), a small sample-storage site run until now by Polar Facilities (FAKE). Freezers hold research samples at -80.0 C. A chiller controller keeps them there, an operator screen shows the temperatures, a separate safety controller trips the chillers to a safe state, and Polar's vendor still supports the equipment remotely. Pat Walsh (`pwalsh`) asks Ana Vega (`avega`) and Jordan Lee (`jlee`) to adapt Northstar's office security plan to the site. Kofi Okafor (`kokafor`), the Cold Store operations lead, answers their first question with a warning: "Nothing here reboots on a Tuesday because IT said so."

### What OT is, and why the priorities flip

**Operational technology (OT)** is hardware and software that monitors or controls physical processes: pumps, valves, motors, chillers, doors. NIST SP 800-82r3 describes it as a broad range of programmable systems and devices that interact with the physical environment, including building automation, transportation and physical access control. This lesson cites Revision 3 (September 2023), the current final version at the time of writing. NIST is working on Revision 4 and released an initial public draft on September 21, 2026, so check csrc.nist.gov for the current version.

The difference from office IT is consequence. A failed laptop loses work; a chiller controller told to do the wrong thing thaws samples, and in a chemical plant people get hurt. So NIST notes that OT security usually ranks integrity and availability ahead of confidentiality, and that safety and security goals can conflict. A setpoint is not secret; it must be correct, and the process must keep running.

### The parts of an industrial control system

An **industrial control system (ICS)** is the set of devices, networks and software that runs an industrial process. The Cold Store's has four kinds of part you will meet everywhere:

- A **programmable logic controller (PLC)** is a rugged computer that reads sensors and drives actuators on a fixed cycle, following logic an engineer loads into it. The Cold Store's `chiller-plc1` holds the four freezer setpoints and runs the compressors.
- A **human-machine interface (HMI)** is the screen and software operators use to watch the process and change setpoints. The screen `hmi-1` shows the freezer temperatures.
- **Supervisory control and data acquisition (SCADA)** is software that gathers data from many controllers, often spread over a wide area, and lets operators supervise them centrally. At the Cold Store the HMI and the historian (a database of process values over time) do that job for one site.
- A **safety instrumented system (SIS)** is an independent controller with its own sensors that takes the process to a safe state when limits are crossed, whatever the normal control system is doing. The controller `sis-1` cuts power to the chillers if a compressor overheats. TRITON targeted exactly this layer.

An engineering workstation completes the picture: the computer with the vendor's tools that loads logic into PLCs. Whoever controls it can change what the plant does.

### Levels, zones and conduits

The **Purdue model** is a reference model that sorts industrial systems into levels by function: level 0 the physical process, level 1 the controllers, level 2 supervisory screens and engineering, level 3 site operations such as the historian, levels 4 and 5 the business and enterprise networks. Between site and business sits a demilitarized zone (DMZ), often called level 3.5: a buffer network that holds the few systems both sides need, such as a copy of historian data, so neither side talks to the other directly. NIST SP 800-82r3 uses it, with DMZ segments, as its example for segmenting an OT network. It is a map, not a security control: two assets on the same level can still need separating.

Zones do the separating. The joint CISA guide on OT asset inventory (August 2025) describes a zone as a group of assets that share security requirements based on criticality and consequence. A **conduit** is the defined path between two zones (the guide calls it a grouping of assets used only for communications): the only communication allowed between them, with the protocols and operations it may carry. The 2017 CISA report on TRITON asks for safety systems on isolated networks using zones and conduits as IEC 62443 (a paywalled standard) defines them.

Sometimes the right conduit is one-way. A **data diode** is a device that lets data flow in only one direction, enforced in hardware, for example from a site historian out to the office, so that nothing can travel back in. Vendors sell them as unidirectional gateways. The FBI's TRITON notice recommends them for any application that needs data from a safety system.

### Worked example: the Cold Store on one page

`coldstore-FAKE.json` lists eight FAKE assets with a level, a zone and a lab address, and six conduits with the protocol and function codes each may carry. A function code is the number in a Modbus request that names the operation, such as 3 for a read or 6 for a write; the next section explains them. `map.py` prints the levels and then works out, hop by hop, who can reach the PLC and the safety controller.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the OT lab folder ~/mBlab/ot and move into it
mkdir -p ~/mBlab/ot && cd ~/mBlab/ot
# Write the FAKE site file: eight assets (level, zone, lab address) and six conduits with the function codes each may carry
cat > coldstore-FAKE.json <<'EOF'
{
 "note": "Northstar Cold Store (FAKE), run by Polar Facilities (FAKE). lab_ip values are loopback addresses inside a private network namespace.",
 "levels": {
  "0": "physical process: compressors, valves, temperature probes",
  "1": "basic control: PLCs and the safety controller",
  "2": "supervisory control: HMI and engineering workstation",
  "3": "site operations: historian",
  "3.5": "OT DMZ between the site and the office",
  "4": "business network: Northstar office"
 },
 "assets": [
  {"name": "chiller-plc1", "type": "PLC", "level": "1", "zone": "control", "lab_ip": "127.0.0.1", "port": 15020},
  {"name": "sis-1", "type": "safety controller", "level": "1", "zone": "safety", "lab_ip": null},
  {"name": "hmi-1", "type": "HMI", "level": "2", "zone": "supervisory", "lab_ip": "127.0.2.10"},
  {"name": "ews-1", "type": "engineering workstation", "level": "2", "zone": "engineering", "lab_ip": "127.0.2.20"},
  {"name": "hist-1", "type": "historian", "level": "3", "zone": "site-ops", "lab_ip": "127.0.3.30"},
  {"name": "relay-1", "type": "conduit proxy", "level": "3.5", "zone": "ot-dmz", "lab_ip": "127.0.35.40", "port": 15021},
  {"name": "office-ws", "type": "office workstation", "level": "4", "zone": "office", "lab_ip": "127.0.4.21"},
  {"name": "vendor-laptop", "type": "polar-vendor laptop", "level": "4", "zone": "office", "lab_ip": "127.0.4.66"}
 ],
 "conduits": [
  {"id": "C1", "from": "supervisory", "to": "control", "protocol": "modbus", "fc": [1, 3, 6], "note": "HMI reads status, sets setpoints"},
  {"id": "C2", "from": "engineering", "to": "control", "protocol": "modbus", "fc": [3, 6, 16], "note": "maintenance window only"},
  {"id": "C3", "from": "site-ops", "to": "control", "protocol": "modbus", "fc": [3], "note": "historian reads"},
  {"id": "C4", "from": "office", "to": "ot-dmz", "protocol": "modbus", "fc": [3], "note": "office reads through relay-1"},
  {"id": "C5", "from": "ot-dmz", "to": "control", "protocol": "modbus", "fc": [3], "note": "relay-1 forwards reads only"},
  {"id": "C6", "from": "engineering", "to": "safety", "protocol": "vendor", "fc": [], "note": "on site, key switch, change ticket"}
 ]
}
EOF
# Write map.py: prints the site by level and zone, then works out which zones can reach the PLC and the safety controller, and with which function codes
cat > map.py <<'EOF'
"""Print the Cold Store (FAKE) by reference level and zone, then work out which
zones can reach the PLC and the safety controller, and with which function codes."""
import json
site = json.load(open("coldstore-FAKE.json"))
assets, conduits = site["assets"], site["conduits"]
for level in sorted(site["levels"], key=float, reverse=True):
    print("Level %-4s %s" % (level, site["levels"][level]))
    for zone in sorted({a["zone"] for a in assets if a["level"] == level}):
        names = ", ".join(a["name"] for a in assets if a["zone"] == zone)
        print("     zone %-12s %s" % (zone, names))
print("\nConduits:")
for c in conduits:
    fc = ",".join(map(str, c["fc"])) or "-"
    print("  %s %-11s -> %-8s %-7s fc %-7s %s" % (c["id"], c["from"], c["to"], c["protocol"], fc, c["note"]))

def paths(src, dst):
    """Every conduit path from zone src to zone dst. A function code survives
    only if every hop on the path allows it."""
    found, todo = [], [(src, [], None)]
    while todo:
        zone, hops, fcs = todo.pop()
        for c in conduits:
            if c["from"] == zone and c["id"] not in hops:
                allowed = set(c["fc"]) if fcs is None else fcs & set(c["fc"])
                if c["to"] == dst:
                    found.append((hops + [c["id"]], allowed))
                else:
                    todo.append((c["to"], hops + [c["id"]], allowed))
    return sorted(found)

print("\nWho can reach the PLC (zone control) and the safety controller (zone safety)?")
for src in ["office", "site-ops", "supervisory", "engineering"]:
    for dst in ["control", "safety"]:
        how = "; ".join("via %s, Modbus fc %s" % ("+".join(h), ",".join(map(str, sorted(f))) or "none")
                        for h, f in paths(src, dst))
        print("  %-11s -> %-7s %s" % (src, dst, how or "NO PATH"))
EOF
# Run map.py on coldstore-FAKE.json
python3 map.py
)
```
```text
Level 4    business network: Northstar office
     zone office       office-ws, vendor-laptop
Level 3.5  OT DMZ between the site and the office
     zone ot-dmz       relay-1
Level 3    site operations: historian
     zone site-ops     hist-1
Level 2    supervisory control: HMI and engineering workstation
     zone engineering  ews-1
     zone supervisory  hmi-1
Level 1    basic control: PLCs and the safety controller
     zone control      chiller-plc1
     zone safety       sis-1
Level 0    physical process: compressors, valves, temperature probes

Conduits:
  C1 supervisory -> control  modbus  fc 1,3,6   HMI reads status, sets setpoints
  C2 engineering -> control  modbus  fc 3,6,16  maintenance window only
  C3 site-ops    -> control  modbus  fc 3       historian reads
  C4 office      -> ot-dmz   modbus  fc 3       office reads through relay-1
  C5 ot-dmz      -> control  modbus  fc 3       relay-1 forwards reads only
  C6 engineering -> safety   vendor  fc -       on site, key switch, change ticket

Who can reach the PLC (zone control) and the safety controller (zone safety)?
  office      -> control via C4+C5, Modbus fc 3
  office      -> safety  NO PATH
  site-ops    -> control via C3, Modbus fc 3
  site-ops    -> safety  NO PATH
  supervisory -> control via C1, Modbus fc 1,3,6
  supervisory -> safety  NO PATH
  engineering -> control via C2, Modbus fc 3,6,16
  engineering -> safety  via C6, Modbus fc none
```

Read the last block. The office reaches the PLC only through relay-1 in the OT DMZ (C4 then C5), and only with function code 3, a read, because a code survives a path only if every hop allows it. Nothing reaches the safety zone except engineering, and that conduit carries no Modbus at all: C6 is the vendor's own protocol, used on site with the key switch and a change ticket. That is the design. The next block checks whether the traffic agrees.

The picture below draws the output of `map.py` above: each zone on its level, and each conduit with the function codes it may carry.

![The Cold Store on the Purdue levels, from map.py's worked-example output. Level 4, zone office: office-ws and vendor-laptop. Level 3.5, zone ot-dmz: relay-1. Level 3, zone site-ops: hist-1. Level 2: zone engineering with ews-1 and zone supervisory with hmi-1. Level 1: zone control with chiller-plc1 and zone safety with sis-1. Level 0 is the physical process. Conduits: C1 supervisory to control, Modbus function codes 1, 3 and 6; C2 engineering to control, codes 3, 6 and 16, maintenance window only; C3 site-ops to control, code 3; C4 office to ot-dmz, code 3; C5 ot-dmz to control, code 3; C6 engineering to safety, the vendor's own protocol, on site with the key switch and a change ticket. A code survives a path only if every hop allows it, so the office reaches the PLC only through relay-1 with code 3, and nothing but engineering reaches the safety zone](assets/b-01-zones.svg)

### Modbus: a protocol that trusts the network

**Modbus** is a simple request and response protocol for reading and writing a controller's data, designed for serial lines and later carried over TCP as Modbus/TCP. A client sends a function code and an address: code 3 reads holding registers (numbers such as setpoints), 6 writes one register, 16 writes several, 1 reads coils (on and off values such as compressor run), 5 writes one coil. The device answers or returns an exception code. Classic Modbus has no login and no encryption. Any host that can reach the port can write.

A few details the labs rely on.

- A holding register is a 16-bit read-write value, a whole number from 0 to 65535; a coil is a single read-write bit, on or off.
- A negative number goes into a register as 16-bit two's complement: add 65536. So the simulator stores -80.0 C as -800 tenths of a degree, held as 64736, and client.py turns any value above 32767 back into a negative number by subtracting 65536.
- When a device refuses a request, it sends an exception response: the same function code with its top bit set (6 becomes 134, that is 6 plus 128, written `fc | 0x80` in Python) and an exception code that says why. Code 1, Illegal Function, means the function code is not an allowable action for that server.
- Over TCP, every request and response starts with a 7-byte MBAP header (Modbus Application Protocol header): a 2-byte transaction ID that pairs a response with its request, a 2-byte protocol ID that is 0 for Modbus, a 2-byte length that counts the bytes still to come (the unit ID included), and a 1-byte unit ID that names a device behind a gateway. The registered Modbus/TCP port is 502; the labs use 15020 and 15021.
- A later, separate Modbus Security specification wraps Modbus in TLS with X.509 certificates on port 802, but both ends must support it; the Cold Store's PLC, like the simulator, speaks only classic Modbus.

The labs need two packages from Ubuntu's archive.

The next commands change your system: they need internet access and your sudo password, and they are for your Ubuntu lab (WSL2 or a VM), not for a computer you don't own.

**Linux**
```
# Get the newest package lists
sudo apt-get update
# Install tshark and pymodbus, without the optional extras
sudo apt-get install --no-install-recommends tshark python3-pymodbus
```

The course machine installed these with `--no-install-recommends` alongside the other Appendix B tools, and disabled `mosquitto.service`, which a later lesson's package enables. When tshark asks whether non-superusers may capture, answer No: the labs capture inside `unshare -rn`, a new user and network namespace where an ordinary user owns a private loopback. Stay on the archive's pymodbus 3.6.9; newer PyPI releases changed the API. On a native Ubuntu 24.04 install, AppArmor restricts unprivileged user namespaces by default; if `ip link set lo up` fails there, use WSL2 or a VM rather than switching the restriction off.

### Worked example: a write from the wrong zone

The next block writes a PLC simulator (`server.py`, four FAKE setpoints at -80.0 C), a client that binds each asset to its own source address, and `ns-run.sh`, which brings up the private loopback, starts dumpcap and the simulator on port 15020, plays a scenario and stops everything on every path. The FAKE morning: the HMI and historian read, the engineering workstation adjusts freezer F2 in a maintenance window, and then office-ws does something.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the OT lab folder ~/mBlab/ot
cd ~/mBlab/ot
# Write server.py, the FAKE chiller PLC simulator: holding registers 0-3 are the freezer setpoints, coils 0-3 the compressors
cat > server.py <<'EOF'
"""Chiller PLC simulator (FAKE). Holding registers 0-3: freezer F1-F4 setpoints in
tenths of a degree C (-800 = -80.0 C, stored as 16-bit 64736). Coils 0-3: compressors on."""
import asyncio, logging, sys
logging.disable(logging.CRITICAL)
from pymodbus.server import StartAsyncTcpServer
from pymodbus.datastore import ModbusSequentialDataBlock, ModbusSlaveContext, ModbusServerContext
store = ModbusSlaveContext(hr=ModbusSequentialDataBlock(0, [64736] * 4),
                           co=ModbusSequentialDataBlock(0, [1] * 4), zero_mode=True)
ctx = ModbusServerContext(slaves=store, single=True)
asyncio.run(StartAsyncTcpServer(context=ctx, address=("127.0.0.1", int(sys.argv[1]))))
EOF
# Write client.py, the lab Modbus/TCP client: from a chosen source address it reads (fc 3), reads coils (fc 1) or writes (fc 5, 6, 16)
cat > client.py <<'EOF'
"""Modbus/TCP lab client (FAKE). Usage: client.py SOURCE-IP LABEL PORT ACTION ...
read:A:N (fc 3)  coils:A:N (fc 1)  write:A:TENTHS (fc 6)  writes:A:T1,T2 (fc 16)  coil:A:0|1 (fc 5)"""
import logging, sys
logging.disable(logging.CRITICAL)
from pymodbus.client import ModbusTcpClient

def show(v):
    """16-bit register to degrees: values above 32767 are negative."""
    return "%.1f" % ((v - 65536 if v > 32767 else v) / 10)

src, label, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
c = ModbusTcpClient("127.0.0.1", port=port, timeout=3, source_address=(src, 0))
if not c.connect():
    sys.exit("%s: cannot connect to port %d" % (label, port))
for action in sys.argv[4:]:
    kind, a, arg = action.split(":")
    a = int(a)
    if kind == "read":
        r = c.read_holding_registers(a, int(arg), slave=1)
        what, ok = "read hr%d-%d" % (a, a + int(arg) - 1), lambda: " ".join(show(v) for v in r.registers) + " C"
    elif kind == "coils":
        r = c.read_coils(a, int(arg), slave=1)
        what, ok = "read coil%d-%d" % (a, a + int(arg) - 1), lambda: " ".join("ON" if b else "OFF" for b in r.bits[:int(arg)])
    elif kind == "write":
        r = c.write_register(a, int(arg) & 0xFFFF, slave=1)
        what, ok = "write hr%d %s C" % (a, show(int(arg) & 0xFFFF)), lambda: "accepted"
    elif kind == "writes":
        vals = [int(x) & 0xFFFF for x in arg.split(",")]
        r = c.write_registers(a, vals, slave=1)
        what, ok = "write hr%d-%d %s C" % (a, a + len(vals) - 1, " ".join(map(show, vals))), lambda: "accepted"
    elif kind == "coil":
        r = c.write_coil(a, arg == "1", slave=1)
        what, ok = "write coil%d %s" % (a, "ON" if arg == "1" else "OFF"), lambda: "accepted"
    result = "refused, exception code %s" % getattr(r, "exception_code", "?") if r.isError() else ok()
    print("%-13s %-24s %s" % (label, what, result))
c.close()
EOF
# Write ns-run.sh: inside a private network namespace it starts a capture and the PLC simulator (and relay-1 if asked), then plays a scenario file through client.py
cat > ns-run.sh <<'EOF'
#!/bin/bash
# Run inside "unshare -rn": a private network namespace with its own loopback,
# where an ordinary user may capture. Usage: ns-run.sh CAPTURE SCENARIO [proxy]
# -u stops on an unset variable. No -e: each step that must work checks itself (|| exit 1),
# and the EXIT trap stops whatever was started.
set -u
cap=$1 scen=$2 mode=${3:-}
# Check the tools before starting anything.
for t in dumpcap tshark; do
  command -v "$t" >/dev/null || { echo "$t not found: install tshark first (see the install commands in this lesson)"; exit 1; }
done
v=$(python3 -c 'import pymodbus; print(pymodbus.__version__)' 2>/dev/null) || { echo "pymodbus not found: install python3-pymodbus first (see the install commands in this lesson)"; exit 1; }
case $v in 3.6.*) ;; *) echo "pymodbus $v found: these scripts need Ubuntu's python3-pymodbus 3.6.9"; exit 1;; esac
ip link set lo up || { echo "cannot bring up loopback"; exit 1; }
# No busy-port check: this namespace is brand new, so nothing else can listen on
# its loopback, even if a program on the host holds 15020 or 15021.
rm -f "$cap"
up() { for i in $(seq 1 40); do (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.25; done
       echo "port $1 never came up"; return 1; }
pids=()
trap 'kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null' EXIT
# 9>&- gives each background program no file descriptor 9, so a program that runs this
# script and reads a pipe on 9 is not kept waiting until the timeout (a terminal has nothing there).
timeout 60 dumpcap -q -i lo -f "tcp port 15020 or tcp port 15021" -w "$cap" > /dev/null 2>&1 9>&- &
dp=$!; pids+=($dp)
sleep 1.5
timeout 50 python3 server.py 15020 9>&- & pids+=($!)
up 15020 || exit 1
if [ "$mode" = proxy ]; then
  timeout 50 python3 proxy.py 15021 15020 127.0.35.40 > proxy.log 2>&1 9>&- & pids+=($!)
  up 15021 || exit 1
fi
grep -v '^#' "$scen" | while read -r line; do
  [ -n "$line" ] && timeout 10 python3 client.py $line
done
sleep 1
kill -INT $dp; wait $dp 2>/dev/null
EOF
# Make ns-run.sh executable
chmod +x ns-run.sh
# Write the FAKE morning's traffic: one line per request (source address, label, port, actions)
cat > normal-FAKE.txt <<'EOF'
# source    label      port  actions   (FAKE traffic, May 14, 2027)
127.0.2.10  hmi-1      15020 read:0:4
127.0.3.30  hist-1     15020 read:0:4
127.0.2.20  ews-1      15020 write:1:-790
127.0.4.21  office-ws  15020 read:0:4 write:0:-250
127.0.2.10  hmi-1      15020 read:0:4
EOF
# Play the scenario in a new user and network namespace (unshare -rn: you own a private loopback there) and save the capture as cap1.pcapng
unshare -rn ./ns-run.sh cap1.pcapng normal-FAKE.txt
# Say whether cap1.pcapng exists and is not empty (test -s)
echo "capture written: $(test -s cap1.pcapng && echo yes || echo no)"
# Count lab simulators or relays still running (pgrep -fc counts matching command lines; || true keeps a count of 0 from stopping the block)
echo "lab processes still running: $(pgrep -fc '^python3 (server|proxy)\.py 1502' || true)"
)
```
```text
hmi-1         read hr0-3               -80.0 -80.0 -80.0 -80.0 C
hist-1        read hr0-3               -80.0 -80.0 -80.0 -80.0 C
ews-1         write hr1 -79.0 C        accepted
office-ws     read hr0-3               -80.0 -79.0 -80.0 -80.0 C
office-ws     write hr0 -25.0 C        accepted
hmi-1         read hr0-3               -25.0 -79.0 -80.0 -80.0 C
capture written: yes
lab processes still running: 0
```

The PLC accepted a write from an office workstation and freezer F1's setpoint is now -25.0 C. It did exactly what Modbus is designed to do: the request was well formed, so it ran. Nothing on the device side could have refused it.

How `ns-run.sh` runs the lab, in order.

- It first checks that dumpcap, tshark and pymodbus 3.6 are installed and stops with one line naming what is missing.
- It brings up the namespace's own loopback (`ip link set lo up`) and deletes any old capture of the same name, so a failed run cannot leave a stale file behind.
- It starts dumpcap with a capture filter for the two lab ports, then the simulator, each in the background (`&`) under `timeout`, so neither can outlive the lab by more than a minute, and records each PID in the `pids` list.
- `up` waits until a port accepts a connection, trying bash's `/dev/tcp/127.0.0.1/PORT` up to 40 times a quarter second apart.
- Each scenario line becomes one client.py run; client.py sends from the asset's own address, which works because every 127.x.y.z address is loopback.
- At the end, `kill -INT` tells dumpcap to finish its file, and the EXIT trap stops whatever is left.
- `9>&-` closes file descriptor 9 in each background program. In a terminal nothing is open on 9, so it changes nothing there; but if a program that started the lab reads a pipe on descriptor 9, a background program holding it would keep that program waiting until its timeout ran out.
- There is no busy-port check: the namespace is brand new, so a program on your host that holds 15020 cannot collide with the lab.

### Listening instead of scanning

**Passive monitoring** means learning what is on a network and what it does by copying and reading traffic, without sending anything to the devices. In an office you would scan. In OT that is a risk: old controllers can have fragile network stacks, a scan is traffic they never expected, and a stalled controller is a stalled process. Build the asset inventory from traffic first; scan only with the owner, in a window, with the vendor's approval. NIST SP 800-82r3 has appendix sections on both (E.2.2, Passive Scanning, and E.2.3, Active Scanning).

`monitor.py` is a small passive monitor. It runs tshark over the capture with `-o mbtcp.tcp.port:15020`. The Modbus/TCP dissector expects the server on port 502, so this option sets its port preference to the lab's port, which is how tshark knows which side is the server. With only `-d tcp.port==15020,mbtcp`, tshark 4.2.2 cannot tell requests from responses and leaves the address fields empty: on the test machine it labeled every packet `unknown ... Unable to classify` and printed no register numbers. `monitor.py` then maps each source address to an asset and zone and checks every request against the conduit list.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the OT lab folder ~/mBlab/ot
cd ~/mBlab/ot
# Write monitor.py: reads a capture with tshark, lists Modbus requests to one port by source asset, zone and function code, and flags any no conduit allows
cat > monitor.py <<'EOF'
"""Passive monitoring (FAKE site): read a capture, list Modbus requests to PORT by
source asset, zone and function code, and flag any no conduit allows.
Usage: monitor.py CAPTURE PORT"""
import collections, json, os, shutil, subprocess, sys
cap, port = sys.argv[1], sys.argv[2]
if shutil.which("tshark") is None:
    sys.exit("tshark not found: install it first (see the install commands in this lesson)")
if not os.path.isfile(cap):
    sys.exit("%s not found: rerun the block that makes it" % cap)
try:
    site = json.load(open("coldstore-FAKE.json"))
except (OSError, ValueError) as e:
    sys.exit("cannot read coldstore-FAKE.json (%s): rerun the map block first" % e)
by_ip = {a["lab_ip"]: a for a in site["assets"] if a["lab_ip"]}
dst = next(a for a in site["assets"] if str(a.get("port")) == port)
NAMES = {1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers",
         4: "Read Input Registers", 5: "Write Single Coil", 6: "Write Single Register",
         15: "Write Multiple Coils", 16: "Write Multiple Registers"}

def tshark(view, *fields):
    cmd = ["tshark", "-r", cap, "-o", "mbtcp.tcp.port:" + port, "-Y", view, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return [line.split("\t") for line in out.splitlines()]

seen = collections.Counter()
for src, fc, ref in tshark("modbus && tcp.dstport == " + port, "ip.src", "modbus.func_code", "modbus.reference_num"):
    seen[(src, int(fc), ref)] += 1
if not seen:
    sys.exit("NO Modbus requests to port %s in %s: the run failed or captured nothing. "
             "This is a failed lab, not a clean network: rerun the block that made it." % (port, cap))
print("Modbus requests to %s (zone %s, port %s):" % (dst["name"], dst["zone"], port))
print("  %-13s %-11s %-3s %-25s %-4s %-5s %s" % ("source", "zone", "fc", "name", "ref", "count", "verdict"))
for (src, fc, ref), n in sorted(seen.items()):
    asset = by_ip.get(src, {"name": src, "zone": "UNKNOWN"})
    ok = [c["id"] for c in site["conduits"]
          if c["from"] == asset["zone"] and c["to"] == dst["zone"] and fc in c["fc"]]
    verdict = "ok (%s)" % ",".join(ok) if ok else "ALERT: no conduit allows this"
    print("  %-13s %-11s %-3d %-25s %-4s %-5d %s" % (asset["name"], asset["zone"], fc, NAMES.get(fc, "?"), ref, n, verdict))
ex = collections.Counter(int(fc) for fc, in tshark("modbus.exception_code && tcp.srcport == " + port, "modbus.func_code"))
print("  exception responses from port %s: %s" % (port, ", ".join("fc %d x%d" % (f & 0x7F, n) for f, n in sorted(ex.items())) or "none"))
EOF
# Report the Modbus requests in the first capture that went to the PLC's port 15020
python3 monitor.py cap1.pcapng 15020
)
```
```text
Modbus requests to chiller-plc1 (zone control, port 15020):
  source        zone        fc  name                      ref  count verdict
  hmi-1         supervisory 3   Read Holding Registers    0    2     ok (C1)
  ews-1         engineering 6   Write Single Register     1    1     ok (C2)
  hist-1        site-ops    3   Read Holding Registers    0    1     ok (C3)
  office-ws     office      3   Read Holding Registers    0    1     ALERT: no conduit allows this
  office-ws     office      6   Write Single Register     0    1     ALERT: no conduit allows this
  exception responses from port 15020: none
```

In each row, `fc` is the function code, `ref` the reference number (the first register or coil the request names, counted from 0), `count` how many identical requests the capture holds, and `verdict` whether a conduit from that zone allows that code. The last line counts exception responses, the device's refusals; `none` here means the PLC refused nothing, which is the problem. The script `monitor.py` masks the code with `& 0x7F` so it prints the original function code. If a capture holds no Modbus requests at all, monitor.py stops and says so, because an empty capture is a failed run, not a quiet network.

Three rows match a conduit. Two do not: office-ws read and then wrote register 0, and no conduit runs from office to control. The monitor did not stop the write; it showed it, without touching the PLC. It ignores time, so it cannot check that C2 was used in a maintenance window. A real monitor would check that.

### Check your understanding

1. A colleague expected `map.py` to show many function codes on the office's path to the PLC through C4 and C5. Explain why it reports only function code 3.
2. A colleague wants the Cold Store's control network scanned every week the way office machines are. Explain the risk to them and the approach you'd take instead.
3. The PLC accepted office-ws's write. Name two places where that write should have been stopped, and say which one this lesson's lab built so far.

## Legacy and vendor constraints

### The problem

Ana turns Northstar's office plan into a site checklist: monthly patches, EDR everywhere, weekly scans, named accounts with MFA. Kofi marks almost every line. The HMI, `hmi-1`, runs an operating system its vendor stopped patching, and the HMI software is certified only on that image. The PLC cannot reboot while samples are stored. The safety controller must never be scanned. Polar's support staff share one account. This is how many industrial sites look.

### Why the office plan breaks

A **legacy system** is one still in service after its vendor stopped supporting it, or that cannot run current software, but that the organization still depends on. NIST SP 800-82r3 explains why OT is full of them: equipment stays in service 10 to 15 years where IT lasts three to five; updates need vendor and owner testing, so they cannot always go in promptly; rebooting is usually not acceptable while the process runs; and support may come from a single vendor. A vendor-certified image adds a contract: install an untested agent and the vendor may refuse support. The risk stays; the work moves from the device to everything around it.

### Constraints become compensating controls

When the normal control cannot be applied, use compensating controls ([Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3)) that cover the same risk another way. The joint CISA guide frames the same trade: for systems that cannot be patched or are end of life, weigh replacement against compensating controls. Two rules keep the list honest: every constraint names the office control it breaks, so nothing is quietly dropped, and every row has an owner and a verification step, or it is a wish.

### Worked example: a constraint table

`constraints-FAKE.json` holds five FAKE constraints. For each it records the office control, a decision (keep, adapt or replace), the compensating control, an owner and a verification step. `check.py` prints the table and refuses rows that cannot be checked.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the OT lab folder ~/mBlab/ot
cd ~/mBlab/ot
# Write the FAKE constraint list that check.py reads (decision, compensating control, owner and verification per row)
cat > constraints-FAKE.json <<'EOF'
{"note": "Cold Store (FAKE) constraints against Northstar's office controls, May 2027",
 "rows": [
  {"id": "LC-01", "asset": "hmi-1", "constraint": "runs WinEmbedded 7 (FAKE), no vendor patches since 2020; HMI software certified only on this image",
   "office_control": "monthly OS patches and an EDR agent", "decision": "replace",
   "compensating": "no office path (C1 only); USB storage off; image hash recorded; passive monitoring of C1",
   "owner": "kokafor", "verify": "monitor.py shows hmi-1 only on C1"},
  {"id": "LC-02", "asset": "chiller-plc1", "constraint": "no reboot while samples are stored; firmware changes only in the quarterly window",
   "office_control": "weekly patch and reboot", "decision": "adapt",
   "compensating": "test firmware on the spare PLC; apply in the window under a change ticket",
   "owner": "kokafor", "verify": "change ticket plus setpoint read-back after the change"},
  {"id": "LC-03", "asset": "sis-1", "constraint": "safety controller: never scanned; no network path except engineering",
   "office_control": "weekly active vulnerability scan", "decision": "replace",
   "compensating": "passive monitoring; vendor advisory tracking; key switch kept in RUN, alarm in PROGRAM",
   "owner": "kokafor", "verify": "weekly key switch log signed by operations"},
  {"id": "LC-04", "asset": "polar-vendor", "constraint": "vendor support only through one shared account",
   "office_control": "named accounts with MFA", "decision": "adapt",
   "compensating": "account enabled per session by kokafor, time-boxed and recorded",
   "owner": "jdoe", "verify": ""},
  {"id": "LC-05", "asset": "chiller-plc1", "constraint": "Modbus/TCP has no authentication: any host that reaches port 15020 can write",
   "office_control": "rely on device logins", "decision": "replace",
   "compensating": "relay-1 passes fc 1-4 only on the office conduit; firewall blocks office to control",
   "owner": "jdoe", "verify": "new capture: no office-zone write reaches port 15020"}
 ]}
EOF
# Write check.py: prints the constraint list as a table and refuses any row missing a decision, compensating control, owner or verification step
cat > check.py <<'EOF'
"""Turn the constraint list into a table and refuse rows that cannot be checked:
every row needs a decision, a compensating control, an owner and a verification step."""
import collections, json
rows = json.load(open("constraints-FAKE.json"))["rows"]
for r in rows:
    print("%s %-12s %-7s office control: %s" % (r["id"], r["asset"], r["decision"], r["office_control"]))
    print("      constraint:   %s" % r["constraint"])
    print("      compensating: %s" % r["compensating"])
    print("      owner %s; verify: %s" % (r["owner"] or "MISSING", r["verify"] or "MISSING"))
missing = [r["id"] + " " + f for r in rows for f in ("decision", "compensating", "owner", "verify") if not r[f]]
print("decisions:", ", ".join("%s %d" % kv for kv in sorted(collections.Counter(r["decision"] for r in rows).items())))
print("rows that cannot be checked:", ", ".join(missing) or "none")
EOF
# Check every constraint row
python3 check.py
)
```
```text
LC-01 hmi-1        replace office control: monthly OS patches and an EDR agent
      constraint:   runs WinEmbedded 7 (FAKE), no vendor patches since 2020; HMI software certified only on this image
      compensating: no office path (C1 only); USB storage off; image hash recorded; passive monitoring of C1
      owner kokafor; verify: monitor.py shows hmi-1 only on C1
LC-02 chiller-plc1 adapt   office control: weekly patch and reboot
      constraint:   no reboot while samples are stored; firmware changes only in the quarterly window
      compensating: test firmware on the spare PLC; apply in the window under a change ticket
      owner kokafor; verify: change ticket plus setpoint read-back after the change
LC-03 sis-1        replace office control: weekly active vulnerability scan
      constraint:   safety controller: never scanned; no network path except engineering
      compensating: passive monitoring; vendor advisory tracking; key switch kept in RUN, alarm in PROGRAM
      owner kokafor; verify: weekly key switch log signed by operations
LC-04 polar-vendor adapt   office control: named accounts with MFA
      constraint:   vendor support only through one shared account
      compensating: account enabled per session by kokafor, time-boxed and recorded
      owner jdoe; verify: MISSING
LC-05 chiller-plc1 replace office control: rely on device logins
      constraint:   Modbus/TCP has no authentication: any host that reaches port 15020 can write
      compensating: relay-1 passes fc 1-4 only on the office conduit; firewall blocks office to control
      owner jdoe; verify: new capture: no office-zone write reaches port 15020
decisions: adapt 2, replace 3
rows that cannot be checked: LC-04 verify
```

Four rows are complete. LC-04 has an owner but no way to check it; you fix that in Try it Part 2. LC-05's constraint comes from the office write in the earlier worked example: the protocol cannot authenticate, so the control lives on the network path. Its verification step is the next block.

### Worked example: a conduit that only reads

The relay `relay-1` is the office conduit made real. `proxy.py` reads the 7-byte MBAP header and takes the length from bytes 4 and 5 (`int.from_bytes(..., "big")` reads them as one big-endian number; the length counts the unit ID, hence the `- 1`). It reads that many bytes, and the first of them is the function code. It uses asyncio, Python's library for serving many connections from one program: `async def` marks a function that can pause, and `await` marks each point where it waits for the network. Codes 1 to 4 (reads) go upstream to the PLC from relay-1's own address. Anything else gets exception code 1, illegal function, and is never forwarded: the reply keeps the transaction and protocol ID, sets the length to 3, keeps the unit ID, and sends `fc | 0x80` and 1. This is default deny, from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1), applied to one protocol field. The workstation `office-ws` now talks to port 15021 instead of the PLC, and a new capture checks both sides.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; sort also orders lines in C order
export LC_ALL=C TZ=UTC
# Work in the OT lab folder ~/mBlab/ot
cd ~/mBlab/ot
# Write proxy.py, relay-1: passes Modbus reads (function codes 1-4) to the PLC and answers anything else with exception code 1 without forwarding it
cat > proxy.py <<'EOF'
"""relay-1 (FAKE conduit proxy): pass Modbus read function codes 1-4 upstream; answer
anything else with exception code 1 (illegal function) and never forward it.
Usage: proxy.py LISTEN-PORT UPSTREAM-PORT UPSTREAM-SOURCE-IP"""
import asyncio, sys
LISTEN, UPSTREAM, SRC = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
ALLOWED = {1, 2, 3, 4}

async def handle(cr, cw):
    peer = cw.get_extra_info("peername")[0]
    ur, uw = await asyncio.open_connection("127.0.0.1", UPSTREAM, local_addr=(SRC, 0))
    try:
        while True:
            hdr = await cr.readexactly(7)              # MBAP: transaction, protocol, length, unit
            pdu = await cr.readexactly(int.from_bytes(hdr[4:6], "big") - 1)
            fc = pdu[0]
            if fc in ALLOWED:
                uw.write(hdr + pdu); await uw.drain()
                rh = await ur.readexactly(7)
                cw.write(rh + await ur.readexactly(int.from_bytes(rh[4:6], "big") - 1))
                print("ALLOW fc %d from %s" % (fc, peer), flush=True)
            else:
                cw.write(hdr[:4] + (3).to_bytes(2, "big") + hdr[6:7] + bytes([fc | 0x80, 1]))
                print("BLOCK fc %d from %s" % (fc, peer), flush=True)
            await cw.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        uw.close(); cw.close()

async def main():
    srv = await asyncio.start_server(handle, "127.0.0.1", LISTEN)
    async with srv:
        await srv.serve_forever()
asyncio.run(main())
EOF
# Write the second FAKE scenario: office-ws now goes through relay-1 on port 15021
cat > proxied-FAKE.txt <<'EOF'
# office-ws now goes through relay-1 (port 15021); the site keeps its direct conduits
127.0.2.10  hmi-1      15020 read:0:4
127.0.3.30  hist-1     15020 read:0:4
127.0.4.21  office-ws  15021 read:0:4 write:0:-250
127.0.2.10  hmi-1      15020 read:0:4
EOF
# Play it in a private namespace with relay-1 started too (proxy) and save the capture as cap2.pcapng
unshare -rn ./ns-run.sh cap2.pcapng proxied-FAKE.txt proxy
# Print a heading, then count relay-1's identical decisions in proxy.log (sort, uniq -c)
echo "relay-1 decisions:"; sort proxy.log | uniq -c
# Report the requests that reached relay-1's port 15021
python3 monitor.py cap2.pcapng 15021
# Report the requests that reached the PLC's port 15020
python3 monitor.py cap2.pcapng 15020
# Count lab simulators or relays still running (pgrep -fc; || true keeps a count of 0 from stopping the block)
echo "lab processes still running: $(pgrep -fc '^python3 (server|proxy)\.py 1502' || true)"
)
```
```text
hmi-1         read hr0-3               -80.0 -80.0 -80.0 -80.0 C
hist-1        read hr0-3               -80.0 -80.0 -80.0 -80.0 C
office-ws     read hr0-3               -80.0 -80.0 -80.0 -80.0 C
office-ws     write hr0 -25.0 C        refused, exception code 1
hmi-1         read hr0-3               -80.0 -80.0 -80.0 -80.0 C
relay-1 decisions:
      1 ALLOW fc 3 from 127.0.4.21
      1 BLOCK fc 6 from 127.0.4.21
Modbus requests to relay-1 (zone ot-dmz, port 15021):
  source        zone        fc  name                      ref  count verdict
  office-ws     office      3   Read Holding Registers    0    1     ok (C4)
  office-ws     office      6   Write Single Register     0    1     ALERT: no conduit allows this
  exception responses from port 15021: fc 6 x1
Modbus requests to chiller-plc1 (zone control, port 15020):
  source        zone        fc  name                      ref  count verdict
  hmi-1         supervisory 3   Read Holding Registers    0    2     ok (C1)
  hist-1        site-ops    3   Read Holding Registers    0    1     ok (C3)
  relay-1       ot-dmz      3   Read Holding Registers    0    1     ok (C5)
  exception responses from port 15020: none
lab processes still running: 0
```

On the relay's port the monitor still alerts on office-ws's write, because the attempt happened, and shows the matching exception response. On the PLC's port the office never appears: relay-1 sends one read, allowed by C5, and freezer F1 stays at -80.0 C. LC-05's verification passed on evidence from a capture made after the change, the habit from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6). One mismatch remains: relay-1 passes all four read codes, 1 to 4, while C4 and C5 list only code 3, so a coil read from the office would pass the relay and still raise an ALERT in the monitor. Try it Part 4 asks you to settle it.

### What this lab cannot show

A simulator is not a plant. The Python PLC has no scan cycle, no physics, no safety logic and no fragile network stack, so the lab proves nothing about whether an action is safe on real equipment. The proxy understands one protocol on a loopback, and it takes the header's length on trust and never checks the protocol ID or unit ID, a shortcut a real conduit cannot take; real conduits are firewalls, industrial DMZs and data diodes, tested by the vendor and the site. The monitor knows eight FAKE assets and ignores time. And a key switch in a locked cabinet cannot be simulated at all: it is a procedure someone has to follow.

### Check your understanding

4. A colleague wants to install the EDR agent on hmi-1 anyway, since detection would improve. Explain why that isn't an acceptable answer to LC-01.
5. The relay blocked the office write. Why does the relay worked example run monitor.py on port 15020 as well as on the relay's port?
6. LC-02 says the PLC may change firmware only in a quarterly window. What does that do to your response time for a serious PLC vulnerability, and what fills the gap?

## Common mistakes

**Scanning OT like an office network.** An active scan is traffic a fragile controller never expected. Build the inventory passively from captures and change records; scan only with the owner, in a window.

**Treating the Purdue model as the security design.** Levels describe function. Zones and conduits decide what may talk to what; draw those, with the protocols and operations each conduit carries.

**Trusting a protocol because the device has a password.** Classic Modbus carries no credentials at all. If the device cannot check who is asking, the path has to.

**Writing compensating controls nobody can check.** A row without an owner and a verification step will not be done, and nobody will notice. Make the check concrete enough to run.

**Believing the lab proves safety.** A simulator shows the protocol and the control. Only the site, the vendor and the safety engineers can say whether an action is safe on the real process.

## Try it

This exercise takes about 25 minutes. Every part runs in `~/mBlab/ot` and uses files the worked examples made there (cap1.pcapng, constraints-FAKE.json, ns-run.sh, client.py, proxy.py, monitor.py). If any are missing, for example after you deleted the folder, rerun the worked examples' blocks in order: the map, the write from the wrong zone, the monitor, the constraint table and the relay. Each part says why you do it (Purpose), what to run (Do), what to look for (Expected) and what to try if you see something else (If it differs).

**Part 1: List every Modbus write with tshark alone**

Purpose: read the raw capture without monitor.py, so you see what the tool gives you and what the asset list adds.

Do: list every Modbus write (function codes 5, 6, 15 and 16) sent to the PLC's port in the first capture, with source address, function code and register (`modbus.reference_num`). Then decide which of them a conduit allows.

**Linux**

```bash
# Work in the OT lab folder ~/mBlab/ot
cd ~/mBlab/ot
# Read cap1.pcapng (-r), treat port 15020 as the Modbus server (-o mbtcp.tcp.port), keep writes (fc 5, 6, 15, 16) to that port (-Y),
# and print source address, function code and register for each (-T fields, one -e per field)
tshark -r cap1.pcapng -o mbtcp.tcp.port:15020 \
  -Y "modbus.func_code in {5,6,15,16} && tcp.dstport == 15020" \
  -T fields -e ip.src -e modbus.func_code -e modbus.reference_num
```
```text
127.0.2.20	6	1
127.0.4.21	6	0
```

Expected: two tab-separated lines, both function code 6. Look up each source address in coldstore-FAKE.json to name the asset and its zone, then check the conduit list.

If it differs: no lines at all means cap1.pcapng is missing or holds no Modbus traffic; rerun the write-from-the-wrong-zone block and check that it printed `capture written: yes`. `tshark: command not found` means the install step was skipped.

**Part 2: Give LC-04 a verification step**

Purpose: practice the rule that a compensating control without a check someone can run is a wish.

Do: the Python step below sets LC-04's verify field in constraints-FAKE.json, then the block reruns `check.py` and shows its last four lines. Does every row pass now?

**Linux**

```bash
# Work in the OT lab folder ~/mBlab/ot
cd ~/mBlab/ot
# Run the Python below: set LC-04's verify field in constraints-FAKE.json
python3 - <<'EOF'
import json
d = json.load(open("constraints-FAKE.json"))
row = next(r for r in d["rows"] if r["id"] == "LC-04")
row["verify"] = "monthly review of the session record against change tickets"
json.dump(d, open("constraints-FAKE.json", "w"), indent=1)
EOF
# Rerun check.py and keep only its last four lines (tail -4)
python3 check.py | tail -4
```
```text
      compensating: relay-1 passes fc 1-4 only on the office conduit; firewall blocks office to control
      owner jdoe; verify: new capture: no office-zone write reaches port 15020
decisions: adapt 2, replace 3
rows that cannot be checked: none
```

Expected: the last line reads `rows that cannot be checked: none`.

If it differs: if the last line still names LC-04, the Python step failed before it saved; read its error. Running this part twice is safe, because it sets the same text again. To undo it, rerun the constraint-table block, which writes constraints-FAKE.json from scratch.

**Part 3: A new morning with two new write types**

Purpose: test the relay against write codes it has not seen, and see what happens to traffic that does not go through it.

Do: a new FAKE morning (May 15, 2027): office-ws tries two write types it has not used before, function code 16 on two registers and function code 5 to stop compressor F1, both through relay-1. Meanwhile a Polar vendor laptop (`vendor-laptop`) plugged into the office network sends function code 5 straight to the PLC. Run it, then read the relay's decisions and both monitor reports. What did each control do, and what is still wrong?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; sort also orders lines in C order
export LC_ALL=C TZ=UTC
# Work in the OT lab folder ~/mBlab/ot
cd ~/mBlab/ot
# Write the May 15 FAKE scenario: two new office-ws write types through relay-1 and a vendor laptop writing straight to the PLC
cat > try3-FAKE.txt <<'EOF'
# May 15, 2027 (FAKE): two new write types and a laptop plugged in where it should not be
127.0.4.21    office-ws      15021 writes:0:-250,-250 coil:0:0
127.0.4.66    vendor-laptop  15020 coil:0:0
127.0.2.10    hmi-1          15020 coils:0:4 read:0:4
EOF
# Play it in a private namespace with relay-1 started and save the capture as cap3.pcapng
unshare -rn ./ns-run.sh cap3.pcapng try3-FAKE.txt proxy
# Print a heading, then count relay-1's identical decisions in proxy.log (sort, uniq -c)
echo "relay-1 decisions:"; sort proxy.log | uniq -c
# Report the requests that reached relay-1's port 15021
python3 monitor.py cap3.pcapng 15021
# Report the requests that reached the PLC's port 15020
python3 monitor.py cap3.pcapng 15020
)
```
```text
office-ws     write hr0-1 -25.0 -25.0 C refused, exception code 1
office-ws     write coil0 OFF          refused, exception code 1
vendor-laptop write coil0 OFF          accepted
hmi-1         read coil0-3             OFF ON ON ON
hmi-1         read hr0-3               -80.0 -80.0 -80.0 -80.0 C
relay-1 decisions:
      1 BLOCK fc 16 from 127.0.4.21
      1 BLOCK fc 5 from 127.0.4.21
Modbus requests to relay-1 (zone ot-dmz, port 15021):
  source        zone        fc  name                      ref  count verdict
  office-ws     office      5   Write Single Coil         0    1     ALERT: no conduit allows this
  office-ws     office      16  Write Multiple Registers  0    1     ALERT: no conduit allows this
  exception responses from port 15021: fc 5 x1, fc 16 x1
Modbus requests to chiller-plc1 (zone control, port 15020):
  source        zone        fc  name                      ref  count verdict
  hmi-1         supervisory 1   Read Coils                0    1     ok (C1)
  hmi-1         supervisory 3   Read Holding Registers    0    1     ok (C1)
  vendor-laptop office      5   Write Single Coil         0    1     ALERT: no conduit allows this
  exception responses from port 15020: none
```

Expected: relay-1 blocks both office-ws writes, but vendor-laptop's write to port 15020 is accepted, and hmi-1's coil read then shows compressor F1 OFF. Each run starts a fresh simulator, so running this part twice prints the same thing.

If it differs: `port 15021 never came up` means relay-1 did not start; read proxy.log for the error, and rerun the relay block, which writes proxy.py. A line ending `not found: install ...` or starting `pymodbus ... found` names a missing or wrong package: run the install commands. `cannot bring up loopback` means your system blocks unprivileged user namespaces, as a native Ubuntu 24.04 install can; use WSL2 or a VM, as the install section says.

**Part 4: Write the conduit decision**

Purpose: practice the reviewer's decision, not the tool. Part 3 and the relay worked example left two gaps: relay-1 passes every read code 1 to 4 while C4 and C5 list only code 3, and the office can still reach the PLC directly.

Do: no command. Write five short lines for Joe Doe (`jdoe`), who owns LC-05: (1) which function codes C4 and C5 should carry, and why; (2) the change to relay-1 or to the conduit list that makes them agree; (3) the finding about the direct office-to-control path, with the evidence from Part 3 (capture file, source, function code, what hmi-1 read afterward); (4) who owns and who approves each change; (5) the verification step someone can run after the change.

Expected: a reviewer can act on every line without asking you a question. Compare yours with the model answer under Check your answers.

If it differs: a line with no owner, or no check someone can run, is a wish, like LC-04 before Part 2. Add the missing piece.

**Only if something went wrong**

Every program ns-run.sh starts runs under `timeout`, so a leftover simulator, relay or dumpcap stops by itself within a minute. To start the lab over, this block deletes `~/mBlab/ot`; then rerun the worked examples' blocks in order.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Start from your home folder
cd ~
# Delete the OT lab folder and everything in it (-r)
rm -r ~/mBlab/ot
# Say what was removed and what to do next
echo "removed ~/mBlab/ot: rerun the worked examples in order"
)
```
```text
removed ~/mBlab/ot: rerun the worked examples in order
```

## Summary

- Operational technology controls physical processes, so integrity and availability usually come before confidentiality, and safety outranks both.
- An industrial control system combines PLCs, HMIs, supervisory software such as SCADA and a separate safety instrumented system; TRITON shows the safety layer is a target.
- The Purdue model sorts systems into levels; zones and conduits decide what may talk to what, and a data diode makes a conduit one-way.
- Modbus has no authentication: any host that reaches the port can write. Controls must sit on the network path.
- Passive monitoring finds assets and unexpected traffic without touching fragile devices; active scanning needs the owner, a window and the vendor.
- Legacy systems and vendor-certified images block office controls such as patching, agents and reboots; compensating controls with owners and verification steps take their place.
- A conduit that passes reads and refuses writes is testable: prove it with a new capture on both sides. A simulator still proves nothing about plant safety.

### Key terms

- **Operational technology (OT):** hardware and software that monitors or controls physical processes such as pumps, valves, motors and chillers.
- **Industrial control system (ICS):** the devices, networks and software that run an industrial process, such as PLCs, HMIs and supervisory systems.
- **Programmable logic controller (PLC):** a rugged computer that reads sensors and drives actuators on a fixed cycle, following logic loaded by an engineer.
- **Human-machine interface (HMI):** the screen and software operators use to watch a process and change setpoints.
- **Supervisory control and data acquisition (SCADA):** software that gathers data from many controllers, often over a wide area, and lets operators supervise them centrally.
- **Safety instrumented system (SIS):** an independent controller with its own sensors that takes a process to a safe state when limits are crossed.
- **Purdue model:** a reference model that sorts industrial systems into levels by function, from the physical process up to the enterprise network.
- **Conduit:** the defined path between two security zones, carrying only the communication allowed between them.
- **Data diode:** a device that lets data flow in only one direction, enforced in hardware; also sold as a unidirectional gateway.
- **Modbus:** a simple request and response protocol for reading and writing a controller's data, with no authentication in its classic form.
- **Passive monitoring:** learning what is on a network and what it does by copying and reading its traffic, without sending anything to the devices.
- **Legacy system:** a system still in service after its vendor stopped supporting it, or that cannot run current software, but that the organization depends on.

## Check your answers

1. **A code survives only if every hop allows it.** C4 allows only code 3 from the office to the DMZ, and C5 allows only code 3 from the DMZ to the PLC. The intersection is {3}, so the office can read and nothing else.
2. **Decline the scan and listen instead.** An active scan sends traffic that old controllers may not handle, and a stalled controller stops the process; the safety controller must never be scanned at all. Build the inventory from passive captures, the asset records and the vendor's documentation, and schedule any active check with Kofi in a maintenance window.
3. **At the zone boundary and on the conduit.** A firewall between office and control should have dropped it, since no conduit runs between those zones, and a conduit proxy should refuse writes from the office. The relay worked example built the second; the first is network configuration. Passive monitoring is the third layer: it does not stop the write, but it shows it.
4. **It breaks the constraint the control depends on.** The vendor certifies the HMI software only on its image; an untested agent can change timing or crash the HMI, and the vendor may refuse support. Detection has to come from outside the host: passive monitoring of C1, the recorded image hash and the absence of any office path.
5. **Blocking at the relay is not the same as the PLC staying safe.** The relay's log says what it refused; the PLC's port shows what actually arrived. Only the second proves no office-zone write reached the controller, which is what LC-05's verification step asks for.
6. **It can leave you exposed for up to three months.** A serious vulnerability cannot simply be patched tomorrow, so the network has to carry the risk until the window: tighten the conduits, confirm the PLC is unreachable from the office, watch for the affected function codes, and, if the risk is high enough, ask Kofi and the vendor for an emergency change, which is a decision with owners, not a default.

**Try it answers.**

1. The `tshark` run printed two writes, both function code 6: one from 127.0.2.20 to register 1 and one from 127.0.4.21 to register 0. **Only the first is allowed.** 127.0.2.20 is ews-1, which may write over C2 in a maintenance window; 127.0.4.21 is office-ws, and no conduit runs from office to control. The raw tool gives you addresses; the asset list turns them into names and zones.
2. `check.py` printed `rows that cannot be checked: none`. **Every row now has a verification step.** The new one, a monthly review of the session record against change tickets, is concrete enough that someone can do it and someone else can see it was done.
3. The relay printed `BLOCK fc 16` and `BLOCK fc 5` for office-ws, and its port showed exceptions for both, so the office could not stop the compressor. But the PLC's report lists vendor-laptop, zone office, function code 5 (Write Single Coil) with `ALERT: no conduit allows this`, and hmi-1 then read `OFF ON ON ON`: compressor F1 was stopped. **The proxy protects only traffic that goes through it.** The laptop went around it because the office-to-control path is still open on the network; passive monitoring caught it, but the fix is the zone boundary itself (a firewall that drops office to control), plus a vendor-access process that does not involve plugging a laptop into the office network.
4. **C4 and C5 carry function code 3 only, and relay-1 must enforce exactly that.**

    A model answer:

    - (1) C4 and C5 carry Modbus function code 3, Read Holding Registers, because the office needs the setpoints and nothing else.
    - (2) Change relay-1's ALLOWED set from 1, 2, 3 and 4 to 3 alone, under a change ticket; if the office later needs compressor status, add code 1 to C4 and C5 first, then to the relay, so the list and the proxy always say the same thing.
    - (3) Finding: in cap3.pcapng, vendor-laptop (127.0.4.66, zone office) sent function code 5 straight to the PLC on port 15020, the PLC accepted it, and hmi-1 then read compressor F1 OFF; the office-to-control path is open, and the fix is a rule at the zone boundary that drops office traffic to control, plus a vendor-access process that does not need a laptop on the office network.
    - (4) Joe owns both changes, as owner of LC-05; Kofi approves them as operations lead, because they touch the site.
    - (5) Verify with a new capture after the change: monitor.py on port 15021 shows ok only for function code 3, and on port 15020 relay-1 appears only with function code 3 and no office-zone source appears at all.

## Sources and further reading

Sources fetched and checked November 8, 2026 (UTC); the FBI, CISA, NIST, Launchpad and Modbus sources rechecked November 14, 2026, and every source rechecked November 20, 2026 (Module B review; the two CISA PDFs and the Modbus page were read in the desktop app's browser). Northstar, the Cold Store, Polar Facilities and every asset, address and figure in the labs are made-up teaching data.

- FBI, [TRITON Malware Remains Threat to Global Critical Infrastructure Industrial Control Systems (ICS), PIN 20220324-001](https://www.ic3.gov/CSA/2022/220325.pdf) (March 24, 2022): the June and August 2017 attacks on a Middle East petrochemical facility's Triconex safety controllers, the IT-to-OT path, the safe-state shutdown caused by bugs in the malware, the attribution to TsNIIKhM, and the mitigations including unidirectional gateways, key switch change management and isolated safety networks.
- CISA (NCCIC), [MAR-17-352-01 HatMan: Safety System Targeted Malware](https://www.cisa.gov/sites/default/files/documents/MAR-17-352-01%20HatMan%E2%80%94Safety%20System%20Targeted%20Malware_S508C.pdf) (December 18, 2017, original version): the TriStation protocol without authentication or encryption, an operator alarm whenever the Tricon key switch is in Program mode, isolated safety networks using zones and conduits as defined in IEC 62443, and engineering workstations connected only to the safety network.
- NIST, [SP 800-82 Rev. 3, Guide to Operational Technology (OT) Security](https://csrc.nist.gov/pubs/sp/800/82/r3/final) (September 2023): the OT definition and scope, integrity and availability ahead of confidentiality, PLC, HMI, SCADA and SIS descriptions, the IT and OT differences (rebooting usually not acceptable, updates needing testing, 10 to 15 year lifetimes, single-vendor support), DMZ architecture and unidirectional gateways, and the Purdue model figure. The CSRC page lists Revision 3 as final and shows a planning note of September 21, 2026 pointing to the initial public draft of Revision 4 (checked November 22, 2026). Appendix E.2.2 and E.2.3 cover passive and active scanning.
- NIST, [SP 800-82 Rev. 4 (Initial Public Draft), Guide to Operational Technology (OT) Security](https://csrc.nist.gov/pubs/sp/800/82/r4/ipd) (September 21, 2026): the initial public draft of the next revision, checked November 22, 2026.
- Modbus Organization, [MODBUS Application Protocol Specification V1.1b3](https://www.modbus.org/file/secure/modbusprotocolspecification.pdf) (April 26, 2012): function codes 1, 3, 5, 6, 15 and 16, coils and holding registers, exception responses with the top bit of the function code set, and exception code 1, Illegal Function.
- Modbus Organization, [MODBUS Messaging on TCP/IP Implementation Guide V1.0b](https://www.modbus.org/file/secure/messagingimplementationguide.pdf) (October 24, 2006): the MBAP header fields (transaction, protocol, length, unit) and registered port 502.
- Modbus Organization, [Specifications and Implementation Guides](https://modbus.org/modbus-specifications): the Modbus Security Protocol, which combines TLS with Modbus, uses X.509v3 certificates and port 802.
- CISA, EPA, NSA, FBI and international partners, [Foundations for OT Cybersecurity: Asset Inventory Guidance for Owners and Operators](https://www.cisa.gov/sites/default/files/2025-08/joint-guide-foundations-for-OT-cybersecurity-asset-inventory-guidance_508c.pdf) (August 13, 2025): the definitions of zones and conduits, and replacing versus compensating controls for systems that cannot be patched or are end of life.
- Launchpad, [Bug 2046477: Enable unprivileged user namespace restrictions by default](https://bugs.launchpad.net/bugs/2046477) (apparmor changelog December 13, 2023): Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns` to 1, which can stop `unshare -rn` from working on a native install.

---

[Elective B overview](00_Module_overview.md)

Next: [IoT and embedded devices](B-02_iot.md) (Lesson B.2)
