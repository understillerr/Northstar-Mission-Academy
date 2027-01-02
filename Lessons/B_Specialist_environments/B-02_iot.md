# Lesson B.2: IoT and embedded devices

Elective B: Specialist environments · about 115 minutes · status: reviewed · facts checked 2026-11-08

## Why this matters

On September 20, 2016, the security journalist Brian Krebs's website was hit by a denial-of-service attack that exceeded 620 Gbps, one of the largest on record at the time. US-CERT's alert TA16-288A of October 14, 2016 explained where the traffic came from: a botnet of cameras, routers and other small devices running malware called Mirai. Mirai scanned the internet for such devices and logged in to them with "a short list of 62 common default usernames and passwords." Its purported author claimed more than 380,000 devices.

No clever exploit was needed. The devices shipped with the same login on every unit, often over Telnet, and nobody changed it. The alert's advice was plain: change default passwords, patch, watch TCP ports 23 and 2323 for Telnet attempts. Rebooting cleared Mirai from memory, but a device reconnected before its password changed "could be quickly reinfected."

A freezer sensor is the same kind of small computer. You will lock down a real message broker, take a FAKE firmware image apart with an attacker's tools, and build the fix: per-device credentials and updates the device verifies before installing.

## Before you start

- Recall firmware from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7): the low-level software a device runs before, or instead of, a full operating system.
- Recall secure by default from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9): a default is a decision made once for thousands of installations, as the Unitronics controllers in that lesson showed.
- Recall digital signatures from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3) and certificate authorities from [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4). You will use `openssl pkeyutl` with Ed25519 the same way.
- Work as an ordinary user. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3, Mosquitto and mosquitto-clients 2.0.18, python3-paho-mqtt 1.6.1, binwalk 2.3.3 (the version the tool prints; Ubuntu's package is 2.3.4+dfsg1-5), squashfs-tools 4.6.1, OpenSSL 3.0.13 and file 5.45; the outputs were confirmed there on November 14, 2026, except the `log_type` comparison, run on January 2, 2027 with Mosquitto 2.0.18 on Ubuntu 24.04 outside WSL2. Every broker listens only on 127.0.0.1 and stops at the end of its block.

Northstar, the Cold Store, Polar Facilities, every device, image, account and password here are made up and labeled FAKE. Never point these tools at devices you do not own or at anything on the internet.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain why IoT and embedded devices are harder to secure than a laptop, and name the capabilities a device needs.
- Lock down an MQTT broker with per-device accounts, topic rules and TLS, and test each control, including failures a client never sees.
- Take a firmware image apart with binwalk and unsquashfs and find default credentials, a remote shell and an unsigned update path.
- Build and test a signed update check that rejects tampered and foreign images.

## IoT and embedded systems

### The problem

In May 2027 Northstar takes over Northstar Cold Store (FAKE), a sample-storage site run by Polar Facilities (FAKE). Every freezer has a PF-T100 (FAKE) temperature sensor that publishes readings to a broker on the site's gateway; Kofi Okafor (`kokafor`), the operations lead, changes setpoints from a console on the same broker. On May 14 Jordan Lee (`jlee`) reads the broker settings that polar-vendor, the FAKE vendor support account, installed, and finds `allow_anonymous true`. Pat Walsh (`pwalsh`) asks Ana Vega (`avega`) to find out what that allows, then to look at the sensor's firmware.

### What makes these devices different

The **Internet of Things (IoT)** is the class of network-connected devices that sense or act on the physical world, usually without a person at a keyboard. Most of them are built around an **embedded system**: a computer built into a device to do one job, with a small processor, little memory, vendor firmware and often no screen.

You usually cannot install endpoint protection on them, the vendor controls the software, and they stay in service for ten years or more. Security has to come from how the device is built and from the services around it.

NIST's IoT Device Cybersecurity Capability Core Baseline (NISTIR 8259A, May 2020) lists six capabilities a device needs before a customer can secure it: device identification, device configuration, data protection, logical access to interfaces, software update, and cybersecurity state awareness. This lesson's labs are two of them: restricting access to interfaces "to authorized entities only," and "the ability to verify and authenticate any update before installing it."

### MQTT and the message broker

**MQTT** is a lightweight publish/subscribe messaging protocol; the OASIS standard calls it "light weight, open, simple, and designed so as to be easy to implement." A **message broker** is the server that accepts messages published to named topics and delivers them to every client subscribed to those topics. The Cold Store's sensors publish to `coldstore/freezer01/temp`; the console, the operator screen hmi-1, publishes setpoints to `coldstore/freezer01/setpoint`; the chiller's controller, `chiller-plc1`, subscribes to the setpoint topics and passes each one to the cooling. This is the same site as in [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1): on its map the broker is broker-1, and these three paths are C7, C8 and C9. The broker is the normal way to change a setpoint. It can also write one over Modbus (C1), as a backup for when the broker is down or not trusted. The site in Mission B has no such Modbus write.

So the broker is the control point. Whoever may publish to a setpoint topic can change a freezer's temperature; whoever may subscribe to `coldstore/#` (`#` matches everything below) reads every reading on site. The broker decides with three settings: anonymous access, a username and password per client, and an access list of who may read or write which topics. TLS protects all of it on the wire.

### Tools for this lesson

The next block changes your system: it needs internet access and your sudo password, and it is for WSL2 Ubuntu 24.04 only.

**Linux**
```
# Get the newest package lists
sudo apt-get update
# Install the Mosquitto broker, its clients, paho-mqtt, binwalk, the SquashFS tools and OpenSSL, without the optional extras
sudo apt-get install --no-install-recommends mosquitto mosquitto-clients python3-paho-mqtt binwalk squashfs-tools openssl
# Stop the system broker now and keep it from starting at boot
sudo systemctl disable --now mosquitto.service
```

The course machine used `--no-install-recommends` and disabled `mosquitto.service`, the system broker the package starts; the labs run their own on loopback. Version 2 of paho-mqtt from pip needs a `callback_api_version` argument in `Client()`; the labs use Ubuntu's 1.6.1. Version 3 of binwalk, a Rust rewrite, prints different output.

### Worked example: lock down the freezer broker

The first block starts two brokers: one with the vendor's shipped settings on port 18830, and one with the same listener but no `allow_anonymous` line on port 18831. An anonymous client subscribes to everything on the first, and another publishes a FAKE setpoint of -25.0 C.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop on an unset variable (-u); no -e, so a refused publish or a failed check does not end the block
set -u
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; sort also orders lines in C order
export LC_ALL=C TZ=UTC
# Stop with a message if mosquitto, mosquitto_pub or mosquitto_sub is not installed (command -v finds a program)
for t in mosquitto mosquitto_pub mosquitto_sub; do command -v $t >/dev/null || { echo "$t is missing: install it first (see Tools for this lesson)"; exit 1; }; done
# Make the IoT lab folder ~/mBlab/iot and move into it
mkdir -p ~/mBlab/iot && cd ~/mBlab/iot
# For each of the two lab ports:
for p in 18830 18831; do
  # Stop if something already listens on it (ss -ltnH lists listening TCP sockets, no header; grep -qx matches the whole address, quietly)
  ss -ltnH | awk '{print $4}' | grep -qx "127.0.0.1:$p" && { echo "port $p is busy: stop the old broker first"; exit 1; }
done
# Write shipped.conf: the FAKE broker as the vendor shipped it, port 18830, anonymous clients allowed
cat > shipped.conf <<'EOF'
# FAKE gateway broker settings as shipped by Polar Facilities (FAKE)
listener 18830 127.0.0.1
allow_anonymous true
persistence false
log_dest none
EOF
# Write defaults.conf: the same listener on port 18831 with no allow_anonymous line, so Mosquitto 2.x decides
cat > defaults.conf <<'EOF'
# The same listener with no allow_anonymous line: Mosquitto 2.x decides
listener 18831 127.0.0.1
persistence false
log_dest none
EOF
# Start the shipped broker in the background for at most 60 seconds (9>&- gives it no file descriptor 9, so a program that runs this block and reads a pipe on 9 does not wait for the broker to exit); keep its process ID in B1
timeout 60 mosquitto -c shipped.conf 9>&- & B1=$!
# Start the defaults broker the same way; keep its process ID in B2
timeout 60 mosquitto -c defaults.conf 9>&- & B2=$!
# Stop both brokers when the block ends, even if a command fails
trap 'kill $B1 $B2 2>/dev/null; wait $B1 $B2 2>/dev/null' EXIT
# For each port:
for p in 18830 18831; do
  # Wait up to 10 seconds (40 tries, 0.25 s apart) until the broker listens on it
  for i in $(seq 1 40); do ss -ltnH | awk '{print $4}' | grep -qx "127.0.0.1:$p" && break; sleep 0.25; done
done
# Define pub: run mosquitto_pub against 127.0.0.1 with the given options (at most 8 seconds) and print its exit code (rc) and any message on one line
pub() { out=$(timeout 8 mosquitto_pub -h 127.0.0.1 "$@" 2>&1); rc=$?; echo "rc $rc${out:+, ${out//$'\n'/ }}"; }
# In the background, subscribe anonymously to every coldstore topic (# wildcard; -v prints the topic too) on the shipped broker, stop after 3 seconds (-W 3), save to anon-sub.txt (9>&-, as for the broker)
timeout 8 mosquitto_sub -h 127.0.0.1 -p 18830 -t 'coldstore/#' -v -W 3 > anon-sub.txt 2>&1 9>&- & S=$!
# Give the subscriber a second to connect
sleep 1
# Publish a FAKE setpoint for freezer01 with no name or password on the shipped broker
echo "anonymous publish, FAKE setpoint, shipped broker: $(pub -p 18830 -t coldstore/freezer01/setpoint -m FAKE:-25.0)"
# Wait for the subscriber to finish
wait $S
# Print a heading
echo "an anonymous subscriber to coldstore/# received:"
# Show what the subscriber received: drop the "Timed out" line (grep -v), sort, indent
grep -v '^Timed out' anon-sub.txt | sort | sed 's/^/  /'
# Try the same anonymous publish on the broker with Mosquitto's defaults
echo "anonymous publish, broker with Mosquitto defaults: $(pub -p 18831 -t coldstore/freezer01/setpoint -m FAKE:-25.0)"
# Stop both brokers, wait for them to exit, and remove the trap (trap - EXIT)
kill $B1 $B2; wait $B1 $B2 2>/dev/null; trap - EXIT
# Count listeners still open on each port after the stop (grep -cx counts exact matches; 0 means nothing left running)
for p in 18830 18831; do echo "listener on $p after stop: $(ss -ltnH | awk '{print $4}' | grep -cx "127.0.0.1:$p")"; done
)
```
```text
anonymous publish, FAKE setpoint, shipped broker: rc 0
an anonymous subscriber to coldstore/# received:
  coldstore/freezer01/setpoint FAKE:-25.0
anonymous publish, broker with Mosquitto defaults: rc 5, Connection error: Connection Refused: not authorised. Error: The connection was refused.
listener on 18830 after stop: 0
listener on 18831 after stop: 0
```

With the shipped settings, a client with no name and no password changed freezer01's setpoint, and another anonymous client read it. On a freezer holding samples at -80 C, that publish is an outage. The second broker refused the same client with rc 5, "not authorised": since Mosquitto 2.0, `allow_anonymous` defaults to false once a listener is configured, to move away from "the previously very forgiving defaults." The `rc` number is mosquitto_pub's exit code, and its values are Mosquitto's own error numbers from its header file `mosquitto.h`: 0 means no error, and 5 is MOSQ_ERR_CONN_REFUSED, which mosquitto_pub prints as "The connection was refused." The product was secure by default. The vendor's file turned it off.

Two details of the block. `mosquitto_sub -W 3` stops and disconnects 3 seconds after it connects and prints a "Timed out" line, which `grep -v` drops. The last two lines count listeners still open on each port after the block stopped its brokers; 0 means nothing was left running.

The second block gives each device its own account and its own rule. The account `freezer01` may write only `coldstore/freezer01/temp`; a script writes such a pair of lines for each sensor of a large fleet. The controller `chiller-plc1` may read the setpoints and nothing else. The ops account, Kofi's console, reads everything and writes setpoints: `+` matches exactly one topic level, so `coldstore/+/setpoint` covers every freezer's setpoint topic and nothing deeper. Mosquitto also has a short form, `pattern write coldstore/%u/temp`, where `%u` is the connecting username. Don't use it for sensors: a pattern rule gives its right to every account, so the console and any later read-only account could publish a temperature too. `connack.py` reports what the broker actually answered a paho-mqtt client.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop on an unset variable (-u); no -e, so a refused publish or a failed check does not end the block
set -u
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; sort also orders lines in C order
export LC_ALL=C TZ=UTC
# Work in the IoT lab folder ~/mBlab/iot
cd ~/mBlab/iot
# Stop with a message if mosquitto, mosquitto_passwd, mosquitto_pub or mosquitto_sub is not installed
for t in mosquitto mosquitto_passwd mosquitto_pub mosquitto_sub; do command -v $t >/dev/null || { echo "$t is missing: install it first (see Tools for this lesson)"; exit 1; }; done
# Stop with a message if the paho-mqtt Python library is missing
python3 -c 'import paho.mqtt.client' 2>/dev/null || { echo "paho-mqtt is missing: install python3-paho-mqtt first (see Tools for this lesson)"; exit 1; }
# Stop if something already listens on port 18832 (ss -ltnH lists listening TCP sockets, no header)
ss -ltnH | awk '{print $4}' | grep -qx '127.0.0.1:18832' && { echo "port 18832 is busy: stop the old broker first"; exit 1; }
# Remove any old password file
rm -f passwd
# Create the password file (-c) with freezer01's FAKE password, given on the command line (-b)
mosquitto_passwd -c -b passwd freezer01 FAKE-f01-pass
# Add freezer02's FAKE password
mosquitto_passwd -b passwd freezer02 FAKE-f02-pass
# Add the FAKE password of the chiller's controller
mosquitto_passwd -b passwd chiller-plc1 FAKE-plc-pass
# Add the ops account's FAKE password
mosquitto_passwd -b passwd ops FAKE-ops-pass
# Write the access list: each sensor may write only its own temp topic, the controller may only read setpoints, ops reads everything and may write setpoints
cat > acl <<'EOF'
# FAKE Cold Store ACL. Every sensor may write only its own temperature topic.
user freezer01
topic write coldstore/freezer01/temp

user freezer02
topic write coldstore/freezer02/temp

# The chiller's controller reads the setpoints and nothing else
user chiller-plc1
topic read coldstore/+/setpoint

# kokafor's operations console (FAKE) reads everything and may change setpoints
user ops
topic read coldstore/#
topic write coldstore/+/setpoint
EOF
# Let only you read and write the password and access files
chmod 600 passwd acl
# Write auth.conf: listen on 127.0.0.1 port 18832, refuse anonymous clients, use the password and access files, keep nothing on disk, log nothing
printf 'listener 18832 127.0.0.1\nallow_anonymous false\npassword_file %s/passwd\nacl_file %s/acl\npersistence false\nlog_dest none\n' "$PWD" "$PWD" > auth.conf
# Write connack.py: connects with paho-mqtt and reports the broker's CONNACK, not just connect()'s return value
cat > connack.py <<'EOF'
"""Connect with paho-mqtt 1.6 and report the broker's CONNACK, not just connect()'s return value.
Usage: connack.py PORT [USER PASSWORD]"""
import sys, threading
import paho.mqtt.client as mqtt
done, result = threading.Event(), {}
def on_connect(client, userdata, flags, rc):
    result['rc'] = rc
    done.set()
c = mqtt.Client(client_id='ncs-connack-check')
c.on_connect = on_connect
if len(sys.argv) > 3:
    c.username_pw_set(sys.argv[2], sys.argv[3])
print('connect() returned', c.connect('127.0.0.1', int(sys.argv[1]), 10))
c.loop_start()
if done.wait(5):
    print('CONNACK rc %d: %s' % (result['rc'], mqtt.connack_string(result['rc'])))
else:
    print('no CONNACK within 5 s')
c.loop_stop()
c.disconnect()
EOF
# Start the broker with auth.conf in the background for at most 60 seconds (9>&- gives it no file descriptor 9, so a program that runs this block and reads a pipe on 9 does not wait for the broker to exit); keep its process ID in B
timeout 60 mosquitto -c auth.conf 9>&- & B=$!
# Stop the broker when the block ends, even if a command fails
trap 'kill $B 2>/dev/null; wait $B 2>/dev/null' EXIT
# Wait up to 10 seconds (40 tries, 0.25 s apart) until the broker listens on 18832
for i in $(seq 1 40); do ss -ltnH | awk '{print $4}' | grep -qx '127.0.0.1:18832' && break; sleep 0.25; done
# Define pub: run mosquitto_pub against port 18832 with the given options (at most 8 seconds) and print its exit code (rc) and any message on one line
pub() { out=$(timeout 8 mosquitto_pub -h 127.0.0.1 -p 18832 "$@" 2>&1); rc=$?; echo "rc $rc${out:+, ${out//$'\n'/ }}"; }
# Publish with no name or password
echo "anonymous: $(pub -t coldstore/freezer01/setpoint -m FAKE:-25.0)"
# Publish as freezer01 (-u) with a wrong password (-P)
echo "freezer01, wrong password: $(pub -u freezer01 -P wrong -t coldstore/freezer01/temp -m FAKE:-79.8)"
# In the background, subscribe as ops to every coldstore topic (-v prints the topic too), stop after 4 seconds (-W 4), save to ops-sub.txt (9>&-, as for the broker)
timeout 8 mosquitto_sub -h 127.0.0.1 -p 18832 -u ops -P FAKE-ops-pass -t 'coldstore/#' -v -W 4 > ops-sub.txt 2>&1 9>&- & S=$!
# The same as chiller-plc1, which also asks for every topic, saved to plc-sub.txt
timeout 8 mosquitto_sub -h 127.0.0.1 -p 18832 -u chiller-plc1 -P FAKE-plc-pass -t 'coldstore/#' -v -W 4 > plc-sub.txt 2>&1 9>&- & C=$!
# Give the subscriber a second to connect
sleep 1
# Publish a FAKE reading as freezer01 to its own temp topic
echo "freezer01 -> its own temp: $(pub -u freezer01 -P FAKE-f01-pass -t coldstore/freezer01/temp -m FAKE:-79.8)"
# Publish as freezer01 to its setpoint topic under MQTT 3.1.1 (the default)
echo "freezer01 -> setpoint, MQTT 3.1.1: $(pub -u freezer01 -P FAKE-f01-pass -t coldstore/freezer01/setpoint -m FAKE:-25.0)"
# The same publish under MQTT 5 (-V mqttv5) with QoS 1 (-q 1), so the broker's reply can carry a reason code
echo "freezer01 -> setpoint, MQTT v5 QoS 1: $(pub -V mqttv5 -q 1 -u freezer01 -P FAKE-f01-pass -t coldstore/freezer01/setpoint -m FAKE:-25.0)"
# Publish a FAKE setpoint as ops
echo "ops -> setpoint: $(pub -u ops -P FAKE-ops-pass -t coldstore/freezer01/setpoint -m FAKE:-80.0)"
# Wait for both subscribers to finish
wait $S $C
# Print a heading
echo "the ops subscriber received:"
# Show what ops received: drop the "Timed out" line (grep -v), sort, indent
grep -v '^Timed out' ops-sub.txt | sort | sed 's/^/  /'
# Print a heading, then what the controller received, the same way
echo "the controller chiller-plc1 (coldstore/#) received:"; grep -v '^Timed out' plc-sub.txt | sort | sed 's/^/  /'
# Print a heading, then run connack.py with no credentials (at most 10 seconds), indented
echo "paho, no credentials:"; timeout 10 python3 connack.py 18832 | sed 's/^/  /'
# Print a heading, then run connack.py as freezer01 (at most 10 seconds), indented
echo "paho, freezer01:"; timeout 10 python3 connack.py 18832 freezer01 FAKE-f01-pass | sed 's/^/  /'
# Stop the broker, wait for it to exit, and remove the trap (trap - EXIT)
kill $B; wait $B 2>/dev/null; trap - EXIT
# Count listeners still open on 18832 (0 means nothing left running)
echo "listener on 18832 after stop: $(ss -ltnH | awk '{print $4}' | grep -cx '127.0.0.1:18832')"
)
```
```text
anonymous: rc 5, Connection error: Connection Refused: not authorised. Error: The connection was refused.
freezer01, wrong password: rc 5, Connection error: Connection Refused: not authorised. Error: The connection was refused.
freezer01 -> its own temp: rc 0
freezer01 -> setpoint, MQTT 3.1.1: rc 0
freezer01 -> setpoint, MQTT v5 QoS 1: rc 0, Warning: Publish 1 failed: Not authorized.
ops -> setpoint: rc 0
the ops subscriber received:
  coldstore/freezer01/setpoint FAKE:-80.0
  coldstore/freezer01/temp FAKE:-79.8
the controller chiller-plc1 (coldstore/#) received:
  coldstore/freezer01/setpoint FAKE:-80.0
paho, no credentials:
  connect() returned 0
  CONNACK rc 5: Connection Refused: not authorised.
paho, freezer01:
  connect() returned 0
  CONNACK rc 0: Connection Accepted.
listener on 18832 after stop: 0
```

Anonymous and wrong-password clients got the same refusal, which reveals nothing about which part was wrong. The `freezer01` reading arrived. Now read freezer01's two setpoint lines. Under MQTT 3.1.1 the publish returned rc 0 and was never delivered. That is the standard as written: section 3.3.5 says a server that does not authorize a publish "has no way of informing that Client." MQTT 5 added reason codes, so the same publish with `-V mqttv5 -q 1` reported "Not authorized" (0x87).

The `-q 1` matters. QoS (quality of service) is the delivery promise a publish asks for: QoS 0 is "at most once" with no reply, and QoS 1 is "at least once," which the broker answers with a PUBACK packet. The reason code rides in that PUBACK, so a QoS 0 publish gets no answer to carry it.

And mosquitto_pub still exited with rc 0: only the warning text told you, so a script that checks the exit code alone misses the denial. The ops subscriber got freezer01's reading and Kofi's -80.0 setpoint, nothing at -25.0.

The controller's list proves the other half. `chiller-plc1` received the -80.0 setpoint and no temperature. Without its rule it would receive nothing at all, and `mosquitto_sub` would print no error: the freezers would silently stop following the console. So test two things after every change to an access list: what must be refused is refused, and what must work still works.

A broker can also keep the last message of a topic that was published with the retain flag (`-r`), and gives it to every new subscriber. In a test on this broker a retained -25.0 came back to `chiller-plc1` after a later, unretained -80.0. So after an incident, subscribe to the setpoint topics and check what the broker holds before the controller listens again. If it holds a wrong one, have operations publish the approved setpoint with `-r`, which replaces it. Don't clear the topic with an empty message: a connected controller would receive an empty setpoint.

The paho lines show the same trap in code. `connect()` returned 0 both times because it only opens the connection; the broker's answer, the CONNACK (its reply to a client's connect request), came later: rc 5 without credentials, rc 0 for freezer01. Here rc is the CONNACK return code from the MQTT 3.1.1 standard, where 5 means "not authorized"; mosquitto_pub's rc 5 earlier was Mosquitto's own error number, which happens to share the value. A monitor that checks only `connect()` reports a refused sensor as healthy.

So the evidence of denied writes lives on the broker, not the sensor. But does the broker write it down? The next block asks. It starts the same broker twice with a log file, once with the default log types and once with `log_type all`. Each time `freezer01` tries to change its own setpoint, and a client without a password tries to connect.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output
export LC_ALL=C
# Work in the lab folder ~/mBlab/iot
cd ~/mBlab/iot
# Two runs: "default" adds no line to the config, "all" adds log_type all
for kind in default all; do
  # Write log-KIND.conf: port 18836, the passwords and access list from the last block, and a log file
  printf 'listener 18836 127.0.0.1\nallow_anonymous false\npassword_file %s/passwd\nacl_file %s/acl\npersistence false\nlog_dest file %s/broker-%s.log\n' "$PWD" "$PWD" "$PWD" "$kind" > "log-$kind.conf"
  # Only in the second run: log every type of message
  if [ "$kind" = all ]; then echo 'log_type all' >> "log-$kind.conf"; fi
  # Start with an empty log
  rm -f "broker-$kind.log"
  # Start the broker in the background for at most 60 seconds, keep its process ID, and stop it if the block ends early
  timeout 60 mosquitto -c "log-$kind.conf" 9>&- & B=$!; trap 'kill $B 2>/dev/null' EXIT
  # Wait up to 10 seconds until the broker listens on 18836
  for i in $(seq 1 40); do ss -ltnH | awk '{print $4}' | grep -qx '127.0.0.1:18836' && break; sleep 0.25; done
  # freezer01 tries to write a setpoint, which its access list forbids
  mosquitto_pub -h 127.0.0.1 -p 18836 -u freezer01 -P FAKE-f01-pass -t coldstore/freezer01/setpoint -m FAKE:-25.0 || true
  # A client with no password tries to connect (its error message is thrown away)
  mosquitto_pub -h 127.0.0.1 -p 18836 -t coldstore/freezer01/temp -m FAKE:0 2>/dev/null || true
  # Stop the broker and wait for it to exit
  kill $B; wait $B 2>/dev/null || true; trap - EXIT
  # Count the lines about a refused connection and about a denied publish (|| true: grep -c ends with 1 when it counts 0)
  echo "$kind: refused connections $(grep -c 'not authorised' "broker-$kind.log" || true), denied publishes $(grep -c 'Denied PUBLISH' "broker-$kind.log" || true)"
done
# Show the denied line without its time and random client ID
grep 'Denied PUBLISH' broker-all.log | sed -E 's/^[0-9]+: //; s/from [^ ]+/from CLIENT-ID/'
)
```
```text
default: refused connections 1, denied publishes 0
all: refused connections 1, denied publishes 1
Denied PUBLISH from CLIENT-ID (d0, q0, r0, m0, 'coldstore/freezer01/setpoint', ... (10 bytes))
```

With the default log types, the broker recorded the refused connection and not one word about the denied setpoint. In production, ship the broker log to your log platform and alert on refused connections and denied publishes. Set `log_type all` first, and accept that it also logs the ordinary traffic. Then test the alarm with one denied publish: an alarm nobody has seen fire may be a broken one. The denied line names the client ID; the client's connection line shows which account used it. The other labs use `log_dest none` only because log lines carry random client IDs.

Passwords over plain TCP can be read by anyone on the path. The third block makes a FAKE certificate authority, issues the broker a certificate for localhost and 127.0.0.1, and starts a TLS listener on 18833. A second CA stands in for a wrong trust anchor or a broker an attacker swapped in. `-nodes` saves each private key without a passphrase, which is fine only for throwaway lab keys, and `san.ext` puts localhost and 127.0.0.1 into the broker certificate's subject alternative name (SAN), the names a client checks ([Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4)).

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop on an unset variable (-u); no -e, so a refused publish or a failed check does not end the block
set -u
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the IoT lab folder ~/mBlab/iot
cd ~/mBlab/iot
# Stop with a message if mosquitto, mosquitto_pub or openssl is not installed
for t in mosquitto mosquitto_pub openssl; do command -v $t >/dev/null || { echo "$t is missing: install it first (see Tools for this lesson)"; exit 1; }; done
# Stop if something already listens on port 18833
ss -ltnH | awk '{print $4}' | grep -qx '127.0.0.1:18833' && { echo "port 18833 is busy: stop the old broker first"; exit 1; }
# Remove serial-number files left by earlier runs (-CAcreateserial writes one)
rm -f *.srl
# Make the FAKE CA: a new 2048-bit RSA key (-nodes: not encrypted) and a self-signed certificate (-x509) valid 30 days
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca-FAKE.key -out ca-FAKE.crt -days 30 -subj "/CN=Northstar Cold Store FAKE CA" 2>/dev/null
# Make the broker's key and a certificate request (broker.csr) for CN=localhost
openssl req -newkey rsa:2048 -nodes -keyout broker.key -out broker.csr -subj "/CN=localhost" 2>/dev/null
# Write the names the broker certificate will cover: localhost and 127.0.0.1
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > san.ext
# Sign the broker's request with the FAKE CA (-CAcreateserial starts a serial file), valid 30 days, with the names from san.ext
openssl x509 -req -in broker.csr -CA ca-FAKE.crt -CAkey ca-FAKE.key -CAcreateserial -out broker.crt -days 30 -extfile san.ext 2>/dev/null
# Make a second, unrelated FAKE CA to test trust against
openssl req -x509 -newkey rsa:2048 -nodes -keyout other-ca.key -out other-ca.crt -days 30 -subj "/CN=Somebody Else FAKE CA" 2>/dev/null
# Let only you read the three private keys
chmod 600 ca-FAKE.key broker.key other-ca.key
# Check that the broker certificate chains to the FAKE CA (openssl verify) and print only the verdict
echo "broker certificate chains to the FAKE CA: $(openssl verify -CAfile ca-FAKE.crt broker.crt 2>&1 | sed 's/^.*: //')"
# Write tls.conf: port 18833, no anonymous clients, the same password and access files, plus the CA, broker certificate and key, so the listener speaks TLS
printf 'listener 18833 127.0.0.1\nallow_anonymous false\npassword_file %s/passwd\nacl_file %s/acl\ncafile %s/ca-FAKE.crt\ncertfile %s/broker.crt\nkeyfile %s/broker.key\npersistence false\nlog_dest none\n' "$PWD" "$PWD" "$PWD" "$PWD" "$PWD" > tls.conf
# Start the TLS broker in the background for at most 60 seconds (9>&- gives it no file descriptor 9, so a program that runs this block and reads a pipe on 9 does not wait for the broker to exit); keep its process ID in B
timeout 60 mosquitto -c tls.conf 9>&- & B=$!
# Stop the broker when the block ends, even if a command fails
trap 'kill $B 2>/dev/null; wait $B 2>/dev/null' EXIT
# Wait up to 10 seconds (40 tries, 0.25 s apart) until the broker listens on 18833
for i in $(seq 1 40); do ss -ltnH | awk '{print $4}' | grep -qx '127.0.0.1:18833' && break; sleep 0.25; done
# Define pub: publish freezer01's FAKE reading to port 18833 with its password plus the given options, and print rc and any message on one line
pub() { out=$(timeout 8 mosquitto_pub -p 18833 -u freezer01 -P FAKE-f01-pass -t coldstore/freezer01/temp -m FAKE:-79.8 "$@" 2>&1); rc=$?; echo "rc $rc${out:+, ${out//$'\n'/ }}"; }
# Connect over TLS to localhost, trusting the FAKE CA (--cafile)
echo "TLS, trusts the FAKE CA: $(pub -h localhost --cafile ca-FAKE.crt)"
# The same, trusting the other CA instead
echo "TLS, trusts a different CA: $(pub -h localhost --cafile other-ca.crt)"
# Connect without TLS to the TLS port
echo "plain TCP to the TLS port: $(pub -h 127.0.0.1)"
# Stop the broker, wait for it to exit, and remove the trap
kill $B; wait $B 2>/dev/null; trap - EXIT
# Count listeners still open on 18833 (0 means nothing left running)
echo "listener on 18833 after stop: $(ss -ltnH | awk '{print $4}' | grep -cx '127.0.0.1:18833')"
)
```
```text
broker certificate chains to the FAKE CA: OK
TLS, trusts the FAKE CA: rc 0
TLS, trusts a different CA: rc 14, Error: Protocol error
plain TCP to the TLS port: rc 7, Error: The connection was lost.
listener on 18833 after stop: 0
```

The client that trusted the FAKE CA published (rc 0). The client that trusted a different CA failed the handshake (rc 14) with an unhelpful "Protocol error." Return code 14 is MOSQ_ERR_ERRNO, which `mosquitto.h` describes as "a system call returned an error": nothing in it names the certificate. On a busy machine the same failure can print rc 1 or rc 8 with "A TLS error occurred" instead. Any code but 0 means that nothing was published. The plain TCP client spoke MQTT to a port that expected a TLS handshake, and the connection dropped: rc 7 is MOSQ_ERR_CONN_LOST, printed as "The connection was lost." Never fix such failures with `--insecure` or a disabled certificate check: that keeps the encryption and drops the proof of who is on the other end.

The picture lines up the three broker blocks above: what each control changed, and what each client was told.

![The freezer broker from the worked examples, in three steps. Step 1, the vendor's shipped file with allow_anonymous true on port 18830: an anonymous client published a FAKE setpoint of -25.0 (rc 0) and an anonymous subscriber read it. The same listener with no allow_anonymous line on port 18831 refused the client with rc 5, because Mosquitto 2.0 defaults allow_anonymous to false once a listener is configured. Step 2, a password per device and an access list on port 18832: freezer01 may write only coldstore/freezer01/temp, chiller-plc1 may only read coldstore/+/setpoint, and ops reads coldstore/# and writes coldstore/+/setpoint. The controller received the setpoint of -80.0 and no temperature. The freezer01 reading arrived; its setpoint publish returned rc 0 under MQTT 3.1.1 and was never delivered, and under MQTT 5 with QoS 1 it printed Not authorized (0x87). Step 3, TLS on port 18833: a client that trusts the FAKE CA published (rc 0); one that trusts a different CA failed with rc 14; a plain TCP client got rc 7, connection lost. The broker log with log_type all, not the client, is where denied writes show](assets/b-02-broker.svg)

### Taking a firmware image apart

A **default credential** is a username and password that a vendor sets the same on every unit of a product, or that the product ships with until someone changes it. Mirai's 62 pairs were default credentials. A shared fleet password that the customer cannot change is one too, whatever the vendor calls it. Since April 29, 2024, the UK's product security regime has required consumer connectable products sold there to have passwords that are unique per product or set by the user.

A **firmware image** is the single file a vendor ships to install or replace a device's software, usually a header, a compressed file system and padding. The defaults are inside it, the same for every unit, so attackers read images. Defenders should too, before the devices go on the network.

The fourth block builds a FAKE PF-T100 image as a small vendor might: a 64-byte text header, a root file system in squashfs (a compressed, read-only Linux file system format common in firmware) and padding, with fixed owners and times so the bytes match every run. Then it reads the image with `file` and `binwalk`, and extracts it with `binwalk -e`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop on an unset variable (-u); no -e, so a refused publish or a failed check does not end the block
set -u
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the firmware lab folder ~/mBlab/iot/fw and move into it
mkdir -p ~/mBlab/iot/fw && cd ~/mBlab/iot/fw
# Write mkfw.sh, the FAKE vendor build: a text header padded to SIZE bytes, a squashfs root, then 512 bytes of 0xff, with fixed owners and times
cat > mkfw.sh <<'MKFW'
#!/bin/bash
# FAKE vendor build: text header padded to SIZE bytes, then a squashfs root, then 512 bytes of 0xff.
# Fixed owners and times, so the same tree always gives the same image. Usage: mkfw.sh ROOT OUT HEADER SIZE [gzip|xz]
set -eu
root=$1 out=$2 hdr=$3 size=$4 comp=${5:-gzip}
rm -f "$out.sqfs"
mksquashfs "$root" "$out.sqfs" -comp "$comp" -all-root -mkfs-time 0 -all-time 0 -noappend -no-xattrs -quiet -no-progress > /dev/null
python3 - "$out" "$hdr" "$size" <<'PY'
import sys
out, hdr, size = sys.argv[1], sys.argv[2].encode(), int(sys.argv[3])
body = open(out + '.sqfs', 'rb').read()
open(out, 'wb').write(hdr.ljust(size, b'\0') + body + b'\xff' * 512)
PY
rm -f "$out.sqfs"
MKFW
# Make mkfw.sh executable
chmod 755 mkfw.sh
# Start a fresh v1.0 root file system with etc/init.d, usr/bin and www folders
rm -rf root10 && mkdir -p root10/etc/init.d root10/usr/bin root10/www
# Write v1.0's FAKE sensor settings: a default admin password and one fleet MQTT password
cat > root10/etc/sensor.conf <<'EOF'
# FAKE freezer sensor configuration (Polar Facilities FAKE, model PF-T100)
admin_user=admin
admin_pass=FAKE-default-1234
mqtt_host=broker.lab.test
mqtt_port=1883
mqtt_user=sensor
mqtt_pass=FAKE-fleet-pass
EOF
# Write v1.0's FAKE init script that starts Telnet for vendor support
cat > root10/etc/init.d/S50telnetd <<'EOF'
#!/bin/sh
# FAKE: remote shell left on for vendor support
telnetd -p 23 -l /bin/login
EOF
# Write v1.0's FAKE updater: downloads over plain HTTP and flashes what arrives
cat > root10/usr/bin/fw-update <<'EOF'
#!/bin/sh
# FAKE updater: downloads the newest image and flashes it
wget -q http://updates.lab.test/pf-t100/latest.bin -O /tmp/fw.bin && flash_install /tmp/fw.bin
EOF
# Write the FAKE status page
printf '<html><body>FAKE PF-T100 sensor status page</body></html>\n' > root10/www/index.html
# Make the settings file and page readable, writable only by the owner
chmod 644 root10/etc/sensor.conf root10/www/index.html
# Make the init script and updater executable
chmod 755 root10/etc/init.d/S50telnetd root10/usr/bin/fw-update
# Build fw-1.0.bin from root10 with a 64-byte header
./mkfw.sh root10 fw-1.0.bin "PFT100 FAKE sensor firmware v1.0" 64
# Print the image's size in bytes (stat -c %s) and the first 16 characters of its SHA-256
echo "fw-1.0.bin: $(stat -c %s fw-1.0.bin) bytes, sha256 $(sha256sum fw-1.0.bin | cut -c1-16)"
# Print what file thinks the image is (-b: leave out the file name)
echo "file says: $(file -b fw-1.0.bin)"
# Print a heading
echo "--- binwalk scan"
# Scan the image for known signatures at every offset
binwalk fw-1.0.bin
# Extract what binwalk finds (-e) into a fresh folder ex (-C), output hidden
rm -rf ex && binwalk -e -C ex fw-1.0.bin > /dev/null 2>&1
# Print a heading
echo "--- extracted by binwalk -e"
# List every extracted file, sorted (in a subshell so the cd does not stick)
(cd ex && find . -type f | sort)
)
```
```text
fw-1.0.bin: 4672 bytes, sha256 569b25ed743e2a7e
file says: data
--- binwalk scan

DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
64            0x40            Squashfs filesystem, little endian, version 4.0, compression:gzip, size: 761 bytes, 10 inodes, blocksize: 131072 bytes, created: 1970-01-01 00:00:00

--- extracted by binwalk -e
./_fw-1.0.bin.extracted/40.squashfs
./_fw-1.0.bin.extracted/squashfs-root/etc/init.d/S50telnetd
./_fw-1.0.bin.extracted/squashfs-root/etc/sensor.conf
./_fw-1.0.bin.extracted/squashfs-root/usr/bin/fw-update
./_fw-1.0.bin.extracted/squashfs-root/www/index.html
```

`file` saw only "data": it does not know the vendor's header. The binwalk scan looked for known signatures at every offset and found a gzip squashfs at offset 64 (0x40). The 1970 date is the build's fixed time: `-mkfs-time 0` in `mkfw.sh` sets the creation time to 0 in Unix time, which is midnight UTC on January 1, 1970. `binwalk -e` unpacked it. You now hold the sensor's whole file system without touching a sensor.

The fifth block runs `fwaudit.py`, which looks for what attackers grep for first: stored passwords, plain HTTP downloads, a Telnet daemon, and an updater with no signature check. It prints credential names, never values. If ROOTDIR does not exist or holds no files, for example because binwalk or squashfs-tools is missing and nothing was extracted, it stops with an error instead of printing a clean count.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop on an unset variable (-u); no -e, so a refused publish or a failed check does not end the block
set -u
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the firmware lab folder ~/mBlab/iot/fw
cd ~/mBlab/iot/fw
# Write fwaudit.py: flags what an attacker looks for first in an extracted root file system (a grep-level heuristic, not proof)
cat > fwaudit.py <<'EOF'
"""FAKE firmware audit: flag what an attacker looks for first in an extracted root filesystem.
A grep-level heuristic, not proof. Usage: fwaudit.py ROOTDIR
Stops with an error if ROOTDIR is missing or holds no files, so a failed extraction never looks clean."""
import os, re, sys
if len(sys.argv) != 2:
    sys.exit('usage: fwaudit.py ROOTDIR')
root, findings, seen = sys.argv[1], [], 0
if not os.path.isdir(root):
    sys.exit('fwaudit: no folder %s: the extraction failed or never ran, so nothing was audited' % root)
for d, _, files in sorted(os.walk(root)):
    for f in sorted(files):
        seen += 1
        path = os.path.join(d, f)
        rel = '/' + os.path.relpath(path, root)
        try:
            text = open(path, encoding='ascii').read()
        except (UnicodeDecodeError, OSError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            m = re.match(r'\s*([\w.-]*(pass|passwd|password|secret)[\w.-]*)\s*=\s*\S', line, re.I)
            if m:
                findings.append('%s:%d stored credential %s (value hidden)' % (rel, n, m.group(1)))
            if 'http://' in line:
                findings.append('%s:%d download over plain HTTP' % (rel, n))
            if re.search(r'\btelnetd\b', line):
                findings.append('%s:%d telnet remote shell started' % (rel, n))
        if re.search(r'\b(wget|curl)\b', text) and not re.search(r'\bfw-verify\b', text):
            findings.append('%s fetches an update with no signature check' % rel)
if seen == 0:
    sys.exit('fwaudit: %s holds no files, so nothing was audited' % root)
for x in findings:
    print('FINDING', x)
print('findings: %d' % len(findings))
EOF
# Audit the file system binwalk extracted
python3 fwaudit.py ex/_fw-1.0.bin.extracted/squashfs-root
# Print a heading
echo "--- the same image unpacked with unsquashfs at the offset binwalk reported"
# Unpack the image with unsquashfs from offset 64 (-o) into a fresh us10 (-d), audit it, keep only the last line (tail -1)
rm -rf us10 && unsquashfs -o 64 -d us10 -no-progress fw-1.0.bin > /dev/null && python3 fwaudit.py us10 | tail -1
)
```
```text
FINDING /etc/sensor.conf:3 stored credential admin_pass (value hidden)
FINDING /etc/sensor.conf:7 stored credential mqtt_pass (value hidden)
FINDING /etc/init.d/S50telnetd:3 telnet remote shell started
FINDING /usr/bin/fw-update:3 download over plain HTTP
FINDING /usr/bin/fw-update fetches an update with no signature check
findings: 5
--- the same image unpacked with unsquashfs at the offset binwalk reported
findings: 5
```

Five findings. `admin_pass` is a default credential, identical in every PF-T100 shipped. `mqtt_pass` is one fleet password, so anyone who reads one image can publish as any freezer. The init script starts a Telnet shell, Mirai's way in. And `fw-update` downloads over plain HTTP and flashes whatever arrives, so anyone who can change that traffic, or controls the update server, can reflash every sensor. `unsquashfs -o 64` gave the same five: once you know the offset, you do not need binwalk.

### Signed over-the-air updates

An **over-the-air (OTA) update** is a software update that a device downloads and installs over its network connection. OTA updates are how fleets get patched; software update is one of NISTIR 8259A's six capabilities. They are also a way to own every device at once, unless each device checks every update itself.

The sixth block builds v1.1 properly: no shared secrets, admin account set at setup, no Telnet, HTTPS, and the vendor's public key inside the image so the device can check future updates against a key it already holds. The vendor signs the image with Ed25519, a modern digital signature algorithm with short keys; `-rawin` tells `openssl pkeyutl` that its input is the whole file, not a digest computed beforehand. `device-update.sh` plays the device's install step: no valid signature from the trusted key, no install. It tries a genuine image, the same image with one bit flipped, the old image re-signed with an attacker's key, and the old unsigned image. Last, it provisions per-device MQTT passwords outside the image.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop on an unset variable (-u); no -e, so a refused publish or a failed check does not end the block
set -u
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the firmware lab folder ~/mBlab/iot/fw
cd ~/mBlab/iot/fw
# Remove keys from an earlier run
rm -f vendor-FAKE.key vendor-FAKE.pub attacker-FAKE.key
# Make the FAKE vendor's Ed25519 signing key
openssl genpkey -algorithm ed25519 -out vendor-FAKE.key
# Write the vendor's public key out of it (-pubout)
openssl pkey -in vendor-FAKE.key -pubout -out vendor-FAKE.pub
# Make a FAKE attacker's Ed25519 key
openssl genpkey -algorithm ed25519 -out attacker-FAKE.key
# Let only you read the two private keys
chmod 600 vendor-FAKE.key attacker-FAKE.key
# Start a fresh v1.1 root file system
rm -rf root11 && mkdir -p root11/etc root11/usr/bin root11/www
# Write v1.1's FAKE settings: no shared secrets, admin set at first setup, MQTT over TLS
cat > root11/etc/sensor.conf <<'EOF'
# FAKE freezer sensor configuration v1.1: no shared secrets in the image.
# The admin account is set at first setup; MQTT credentials are written per device at provisioning.
admin_user=admin
setup_required=yes
mqtt_host=broker.lab.test
mqtt_port=8883
mqtt_cafile=/etc/coldstore-ca.crt
EOF
# Write v1.1's FAKE updater: HTTPS download, then check the vendor signature before flashing
cat > root11/usr/bin/fw-update <<'EOF'
#!/bin/sh
# FAKE updater v1.1: HTTPS download, then fw-verify checks the vendor signature before anything is flashed
curl -fsS https://updates.lab.test/pf-t100/latest.bin -o /tmp/fw.bin &&
curl -fsS https://updates.lab.test/pf-t100/latest.bin.sig -o /tmp/fw.sig &&
fw-verify /etc/fw-vendor.pub /tmp/fw.bin /tmp/fw.sig && flash_install /tmp/fw.bin
EOF
# Put the vendor's public key inside the image, so the device can check future updates
cp vendor-FAKE.pub root11/etc/fw-vendor.pub
# Write the FAKE status page
printf '<html><body>FAKE PF-T100 sensor status page</body></html>\n' > root11/www/index.html
# Make the settings, key and page readable, writable only by the owner
chmod 644 root11/etc/sensor.conf root11/etc/fw-vendor.pub root11/www/index.html
# Make the updater executable
chmod 755 root11/usr/bin/fw-update
# Build fw-1.1.bin from root11 with a 64-byte header
./mkfw.sh root11 fw-1.1.bin "PFT100 FAKE sensor firmware v1.1" 64
# Sign the whole image with the vendor key (-rawin: the input is the file itself, not a digest) into fw-1.1.bin.sig
openssl pkeyutl -sign -inkey vendor-FAKE.key -rawin -in fw-1.1.bin -out fw-1.1.bin.sig
# Unpack v1.1 from offset 64 into a fresh us11
rm -rf us11 && unsquashfs -o 64 -d us11 -no-progress fw-1.1.bin > /dev/null
# Print a heading and audit v1.1
echo "--- audit of v1.1"; python3 fwaudit.py us11
# Write device-update.sh, the FAKE install step: verify the signature with the vendor key the device already trusts, then install or reject
cat > device-update.sh <<'EOF'
#!/bin/bash
# FAKE device-side install step: verify the vendor signature with the key the device already trusts, then install.
img=$1 sig=$2 trusted=$3
if [ ! -f "$sig" ]; then echo "REJECTED $img: no signature"; exit 1; fi
if openssl pkeyutl -verify -pubin -inkey "$trusted" -rawin -in "$img" -sigfile "$sig" > /dev/null 2>&1; then
  echo "VERIFIED $img: installing"
else
  echo "REJECTED $img: signature does not match the trusted vendor key"; exit 1
fi
EOF
# Make device-update.sh executable
chmod 755 device-update.sh
# Copy v1.1 to make a tampered version
cp fw-1.1.bin fw-1.1-tampered.bin
# Flip one bit of byte 200 in the copy (XOR with 0x01)
python3 -c "
d = bytearray(open('fw-1.1-tampered.bin', 'rb').read()); d[200] ^= 0x01
open('fw-1.1-tampered.bin', 'wb').write(d)"
# Give the tampered copy the real signature
cp fw-1.1.bin.sig fw-1.1-tampered.bin.sig
# Copy the old v1.0 image
cp fw-1.0.bin fw-1.0-resigned.bin
# Sign that copy with the attacker's key
openssl pkeyutl -sign -inkey attacker-FAKE.key -rawin -in fw-1.0-resigned.bin -out fw-1.0-resigned.bin.sig
# Print a heading
echo "--- device-side checks"
# For each image: the signed v1.1, the tampered copy, the attacker-signed v1.0 and the unsigned v1.0:
for img in fw-1.1.bin fw-1.1-tampered.bin fw-1.0-resigned.bin fw-1.0.bin; do
  # Run the device's install step with the image, its .sig file and the trusted vendor key
  ./device-update.sh "$img" "$img.sig" vendor-FAKE.pub
done
# Print a heading
echo "--- per-device MQTT credentials (FAKE), made at provisioning, never in the image"
# Remove the fleet files from an earlier run
rm -f fleet-passwd device-creds-FAKE.txt
# For each of the four FAKE freezers:
for d in freezer01 freezer02 freezer03 freezer04; do
  # Make a random password (secrets.token_urlsafe, 18 random bytes)
  pw=$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')
  # Record the device and its password in device-creds-FAKE.txt
  echo "$d $pw" >> device-creds-FAKE.txt
  # Add the device to the broker's password file, creating the file (-c) the first time
  if [ -f fleet-passwd ]; then mosquitto_passwd -b fleet-passwd "$d" "$pw"; else mosquitto_passwd -c -b fleet-passwd "$d" "$pw"; fi
done
# Let only you read the credential files
chmod 600 device-creds-FAKE.txt fleet-passwd
# Count devices in the password file and distinct passwords (second field, sort -u)
echo "devices: $(wc -l < fleet-passwd), distinct passwords: $(cut -d' ' -f2 device-creds-FAKE.txt | sort -u | wc -l)"
# Count files in the unpacked v1.1 image holding any device password (grep -rlFf - reads the passwords from the pipe as fixed strings)
echo "files in the v1.1 image holding any device password: $(cut -d' ' -f2 device-creds-FAKE.txt | grep -rlFf - us11 | wc -l)"
)
```
```text
--- audit of v1.1
findings: 0
--- device-side checks
VERIFIED fw-1.1.bin: installing
REJECTED fw-1.1-tampered.bin: signature does not match the trusted vendor key
REJECTED fw-1.0-resigned.bin: signature does not match the trusted vendor key
REJECTED fw-1.0.bin: no signature
--- per-device MQTT credentials (FAKE), made at provisioning, never in the image
devices: 4, distinct passwords: 4
files in the v1.1 image holding any device password: 0
```

Version 1.1 audits clean. The device installed the genuine image and rejected the rest: one flipped bit broke the signature, a valid signature from the wrong key proved nothing, and no signature meant no install. Four freezers got four distinct random passwords, none in the image. Leak one sensor and you lose one sensor, not the fleet.

What this did not prove: `fwaudit.py` is a grep, and a comment mentioning `fw-verify` would pass it, so a clean audit means "nothing obvious," not "safe." The check is only as strong as the vendor's private key: keep it in a hardware security module ([Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6)), not on a build server. A signature does not stop rollback to an older signed image with known holes; the IETF's firmware update architecture, RFC 9019, says a device shown an old but valid image "must not be tricked into installing" it, so a sound updater also checks a version number and refuses older ones. The first signed release must reach v1.0 devices through the old path or a service visit. And the device must verify in code an attacker cannot replace; [Hardware attacks and tamper evidence](B-05_hardware-attacks.md) (Lesson B.5) covers that side.

### What this lab cannot show

A broker and a file on your own machine are not a fleet. The labs do not show radio links, boot processes, debug ports, or how a vendor runs its update server and keys. Real images may be encrypted or use formats binwalk does not know.

If you have a spare single-board computer of your own, you can run a broker and a sensor client on it: keep it on an isolated network with no route to the internet, never forward its ports, and wipe it afterward. This is documentation only; the course does not test it.

The FCC's U.S. Cyber Trust Mark is a voluntary labeling program for consumer wireless IoT products. The FCC named ioXt Alliance its lead administrator on April 13, 2026. As of a Nextgov/FCW report of October 28, 2026, labeled products had not yet reached store shelves. On October 27, 2026 the FCC asked for public comments on the label's design, on renewing certifications and on checks after a product is on sale; comments were due by December 23, 2026 and replies by January 7, 2027. Check the FCC's own pages before relying on this.

### Check your understanding

1. Mirai logged in with 62 username and password pairs. Why did that list work on hundreds of thousands of different devices, and why is the PF-T100's `mqtt_pass` still a default credential although no customer ever typed it?
2. The `freezer01` setpoint publish under MQTT 3.1.1 returned rc 0. Did it work, how could you tell, and where should an operator look for such attempts?
3. A colleague proposes that the sensor download the image, its signature and the vendor's public key from the update server, then verify before installing. What is wrong with that design?

## Common mistakes

**Reading rc 0 as success.** Under MQTT 3.1.1 a denied publish looks like an accepted one, and paho's `connect()` returns 0 before the broker answers. Check delivery, the CONNACK and the broker log.

**Testing only what must be refused.** An access list that blocks everything passes that test. Publish a permitted setpoint and check that the controller receives it, or the freezers stop following the console and nothing says so.

**Shipping one password for the whole fleet.** A secret in a firmware image is in every image. Provision a credential per device, outside the image.

**Leaving the vendor's settings in place.** Mosquitto refuses anonymous clients by default; the shipped file turned that off. Read every setting a vendor supplies.

**Verifying an update with a key that came with it.** Whoever can replace the image can replace the key beside it. The trusted key must already be on the device.

## Try it

This exercise takes about 50 minutes. Parts 1 and 2 run in `~/mBlab/iot` and need `passwd`, `acl` and `auth.conf` from the second worked-example block. Part 3 runs in `~/mBlab/iot/fw` and needs `mkfw.sh`, `fwaudit.py`, `device-update.sh` and `vendor-FAKE.pub` from the fourth, fifth and sixth blocks. If a file is missing, rerun the worked examples' blocks in order. Each part rebuilds its own files and starts and stops its own broker, so you can run a part again. Part 4 is a written answer.

**Part 1: Can one sensor pose as another?**

Purpose: check that the rule for each account stops a sensor with a valid account from publishing another freezer's reading, and see how each MQTT version reports the denial.

Do: run this block. It copies `auth.conf` to `try1.conf` with port 18834, starts that broker, and publishes as freezer02 to its own topic and to freezer01's, under MQTT 3.1.1 and MQTT 5, while the ops account listens on `coldstore/#`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop on an unset variable (-u); no -e, so a refused publish or a failed check does not end the block
set -u
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; sort also orders lines in C order
export LC_ALL=C TZ=UTC
# Work in the IoT lab folder ~/mBlab/iot
cd ~/mBlab/iot
# Stop with a message if mosquitto, mosquitto_pub or mosquitto_sub is not installed
for t in mosquitto mosquitto_pub mosquitto_sub; do command -v $t >/dev/null || { echo "$t is missing: install it first (see Tools for this lesson)"; exit 1; }; done
# Stop if something already listens on port 18834
ss -ltnH | awk '{print $4}' | grep -qx '127.0.0.1:18834' && { echo "port 18834 is busy: stop the old broker first"; exit 1; }
# Copy auth.conf to try1.conf with the port changed to 18834
sed 's/18832/18834/' auth.conf > try1.conf
# Start that broker in the background for at most 60 seconds (9>&- gives it no file descriptor 9, so a program that runs this block and reads a pipe on 9 does not wait for the broker to exit); keep its process ID in B
timeout 60 mosquitto -c try1.conf 9>&- & B=$!
# Stop the broker when the block ends, even if a command fails
trap 'kill $B 2>/dev/null; wait $B 2>/dev/null' EXIT
# Wait up to 10 seconds (40 tries, 0.25 s apart) until the broker listens on 18834
for i in $(seq 1 40); do ss -ltnH | awk '{print $4}' | grep -qx '127.0.0.1:18834' && break; sleep 0.25; done
# Define pub: run mosquitto_pub against port 18834 with the given options (at most 8 seconds) and print rc and any message on one line
pub() { out=$(timeout 8 mosquitto_pub -h 127.0.0.1 -p 18834 "$@" 2>&1); rc=$?; echo "rc $rc${out:+, ${out//$'\n'/ }}"; }
# In the background, subscribe as ops to every coldstore topic (-v prints the topic too), stop after 4 seconds (-W 4), save to try1-sub.txt (9>&-, as for the broker)
timeout 8 mosquitto_sub -h 127.0.0.1 -p 18834 -u ops -P FAKE-ops-pass -t 'coldstore/#' -v -W 4 > try1-sub.txt 2>&1 9>&- & S=$!
# Give the subscriber a second to connect
sleep 1
# Publish a FAKE reading as freezer02 to its own temp topic
echo "freezer02 -> its own temp: $(pub -u freezer02 -P FAKE-f02-pass -t coldstore/freezer02/temp -m FAKE:-80.2)"
# Publish as freezer02 to freezer01's temp topic under MQTT 3.1.1
echo "freezer02 -> freezer01's temp, MQTT 3.1.1: $(pub -u freezer02 -P FAKE-f02-pass -t coldstore/freezer01/temp -m FAKE:-80.0)"
# The same publish under MQTT 5 (-V mqttv5) with QoS 1 (-q 1), so a refusal comes back as a reason code
echo "freezer02 -> freezer01's temp, MQTT v5 QoS 1: $(pub -V mqttv5 -q 1 -u freezer02 -P FAKE-f02-pass -t coldstore/freezer01/temp -m FAKE:-80.0)"
# Wait for the subscriber to finish
wait $S
# Print a heading
echo "the ops subscriber received:"
# Show what ops received: drop the "Timed out" line (grep -v), sort, indent
grep -v '^Timed out' try1-sub.txt | sort | sed 's/^/  /'
# Stop the broker, wait for it to exit, and remove the trap
kill $B; wait $B 2>/dev/null; trap - EXIT
# Count listeners still open on 18834 (0 means nothing left running)
echo "listener on 18834 after stop: $(ss -ltnH | awk '{print $4}' | grep -cx '127.0.0.1:18834')"
)
```
```text
freezer02 -> its own temp: rc 0
freezer02 -> freezer01's temp, MQTT 3.1.1: rc 0
freezer02 -> freezer01's temp, MQTT v5 QoS 1: rc 0, Warning: Publish 1 failed: Not authorized.
the ops subscriber received:
  coldstore/freezer02/temp FAKE:-80.2
listener on 18834 after stop: 0
```

Expected: freezer02's own reading returns rc 0 and reaches the ops subscriber. Its publish to freezer01's topic also returns rc 0; only the MQTT 5 line adds "Not authorized," and the subscriber's list has no freezer01 line. The last line reads 0: the broker is gone.

If it differs: "port 18834 is busy" means a broker from an earlier attempt is still running; see the last step of this section. "... is missing: install it first" means the tools are not installed; run the block in Tools for this lesson. A "No such file" error for `auth.conf`, or rc 5 on every publish, means the files from the second worked-example block are missing or were changed; rerun that block. Return code 127 means the shell could not find mosquitto_pub at all.

**Part 2: A read-only dashboard account**

Purpose: write a broker access rule for a new client and prove both halves of it: the client can read what it needs and can publish nothing, neither a setpoint nor a temperature.

Do: Kofi wants a wall dashboard that shows temperatures and can change nothing. Run this block. It copies `passwd` and `acl` to `passwd-dash` and `acl-dash`, adds a `dashboard` account that may only read `coldstore/+/temp`, subscribes the dashboard to `coldstore/#`, and has it try to change a setpoint and to publish a temperature under its own name.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop on an unset variable (-u); no -e, so a refused publish or a failed check does not end the block
set -u
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; sort also orders lines in C order
export LC_ALL=C TZ=UTC
# Work in the IoT lab folder ~/mBlab/iot
cd ~/mBlab/iot
# Stop with a message if mosquitto, mosquitto_passwd, mosquitto_pub or mosquitto_sub is not installed
for t in mosquitto mosquitto_passwd mosquitto_pub mosquitto_sub; do command -v $t >/dev/null || { echo "$t is missing: install it first (see Tools for this lesson)"; exit 1; }; done
# Stop if something already listens on port 18835
ss -ltnH | awk '{print $4}' | grep -qx '127.0.0.1:18835' && { echo "port 18835 is busy: stop the old broker first"; exit 1; }
# Copy the password file and add a FAKE dashboard account to the copy
cp passwd passwd-dash && mosquitto_passwd -b passwd-dash dashboard FAKE-dash-pass
# Copy the access list and add a rule: dashboard may only read coldstore/+/temp (+ matches one topic level)
cp acl acl-dash && printf '\n# FAKE wall dashboard: read temperatures only\nuser dashboard\ntopic read coldstore/+/temp\n' >> acl-dash
# Let only you read and write the two copies
chmod 600 passwd-dash acl-dash
# Write try2.conf: port 18835, no anonymous clients, the dashboard copies of the password and access files
printf 'listener 18835 127.0.0.1\nallow_anonymous false\npassword_file %s/passwd-dash\nacl_file %s/acl-dash\npersistence false\nlog_dest none\n' "$PWD" "$PWD" > try2.conf
# Start that broker in the background for at most 60 seconds (9>&- gives it no file descriptor 9, so a program that runs this block and reads a pipe on 9 does not wait for the broker to exit); keep its process ID in B
timeout 60 mosquitto -c try2.conf 9>&- & B=$!
# Stop the broker when the block ends, even if a command fails
trap 'kill $B 2>/dev/null; wait $B 2>/dev/null' EXIT
# Wait up to 10 seconds (40 tries, 0.25 s apart) until the broker listens on 18835
for i in $(seq 1 40); do ss -ltnH | awk '{print $4}' | grep -qx '127.0.0.1:18835' && break; sleep 0.25; done
# Define pub: run mosquitto_pub against port 18835 with the given options (at most 8 seconds) and print rc and any message on one line
pub() { out=$(timeout 8 mosquitto_pub -h 127.0.0.1 -p 18835 "$@" 2>&1); rc=$?; echo "rc $rc${out:+, ${out//$'\n'/ }}"; }
# In the background, subscribe as dashboard to every coldstore topic (-v prints the topic too), stop after 4 seconds (-W 4), save to try2-sub.txt (9>&-, as for the broker)
timeout 8 mosquitto_sub -h 127.0.0.1 -p 18835 -u dashboard -P FAKE-dash-pass -t 'coldstore/#' -v -W 4 > try2-sub.txt 2>&1 9>&- & S=$!
# Give the subscriber a second to connect
sleep 1
# Publish a FAKE reading as freezer01 to its own temp topic
echo "freezer01 -> its own temp: $(pub -u freezer01 -P FAKE-f01-pass -t coldstore/freezer01/temp -m FAKE:-79.9)"
# Publish a FAKE setpoint as ops
echo "ops -> setpoint: $(pub -u ops -P FAKE-ops-pass -t coldstore/freezer01/setpoint -m FAKE:-80.0)"
# Try a setpoint as dashboard under MQTT 5 with QoS 1, so a refusal comes back as a reason code
echo "dashboard -> setpoint, MQTT v5 QoS 1: $(pub -V mqttv5 -q 1 -u dashboard -P FAKE-dash-pass -t coldstore/freezer01/setpoint -m FAKE:-20.0)"
# Try a false temperature as dashboard, on a topic with its own name
echo "dashboard -> a temperature, MQTT v5 QoS 1: $(pub -V mqttv5 -q 1 -u dashboard -P FAKE-dash-pass -t coldstore/dashboard/temp -m FAKE:-10.0)"
# Wait for the subscriber to finish
wait $S
# Print a heading
echo "the dashboard subscriber (coldstore/#) received:"
# Show what dashboard received: drop the "Timed out" line (grep -v), sort, indent
grep -v '^Timed out' try2-sub.txt | sort | sed 's/^/  /'
# Stop the broker, wait for it to exit, and remove the trap
kill $B; wait $B 2>/dev/null; trap - EXIT
# Count listeners still open on 18835 (0 means nothing left running)
echo "listener on 18835 after stop: $(ss -ltnH | awk '{print $4}' | grep -cx '127.0.0.1:18835')"
)
```
```text
freezer01 -> its own temp: rc 0
ops -> setpoint: rc 0
dashboard -> setpoint, MQTT v5 QoS 1: rc 0, Warning: Publish 1 failed: Not authorized.
dashboard -> a temperature, MQTT v5 QoS 1: rc 0, Warning: Publish 1 failed: Not authorized.
the dashboard subscriber (coldstore/#) received:
  coldstore/freezer01/temp FAKE:-79.9
listener on 18835 after stop: 0
```

Expected: both of the dashboard's publishes print "Not authorized" under MQTT 5, and its `coldstore/#` subscription lists only `coldstore/freezer01/temp FAKE:-79.9`, not the ops setpoint of -80.0. The last line reads 0.

If it differs: the busy-port, missing-tool and missing-file cases are the same as in Part 1, for port 18835. The block copies fresh `passwd-dash` and `acl-dash` from the originals every time, so running it twice does not add the dashboard rule twice.

**Part 3: Audit a vendor image with a different layout**

Purpose: find a file system at an offset you do not know in advance, unpack it without binwalk's extractor, audit it, and run the device's install check on it.

Do: Polar Facilities (FAKE) sends an image for its PF-D20 door controller with a different layout. Run this block in `~/mBlab/iot/fw`. It builds the FAKE image, scans it with binwalk, tries the install step, unpacks it with `unsquashfs` at the offset binwalk reports, and audits the result.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop on an unset variable (-u); no -e, so a refused publish or a failed check does not end the block
set -u
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the firmware lab folder ~/mBlab/iot/fw
cd ~/mBlab/iot/fw
# Start a fresh root file system for the FAKE door controller image
rm -rf rootdc && mkdir -p rootdc/etc rootdc/usr/sbin rootdc/www/cgi-bin
# Write the FAKE door controller's settings
cat > rootdc/etc/door.conf <<'EOF'
# FAKE freezer-room door controller (Polar Facilities FAKE, model PF-D20)
door_id=coldroom-2
unlock_seconds=8
EOF
# Write the FAKE update source: a plain HTTP address
cat > rootdc/etc/updater.conf <<'EOF'
# FAKE update source
url=http://updates.lab.test/pf-d20/
check_hours=24
EOF
# Write the FAKE pull-update script: reads the source from updater.conf and flashes what it gets
cat > rootdc/usr/sbin/pull-update <<'EOF'
#!/bin/sh
# FAKE: reads the source from /etc/updater.conf and flashes what it gets
. /etc/updater.conf
curl -fsS "${url}latest.img" -o /tmp/u.img && flash_install /tmp/u.img
EOF
# Write the FAKE vendor support page script
cat > rootdc/www/cgi-bin/support.cgi <<'EOF'
#!/bin/sh
# FAKE vendor support page
support_user=polar
support_password=FAKE-polar-2019
EOF
# Make the two settings files readable, writable only by the owner
chmod 644 rootdc/etc/door.conf rootdc/etc/updater.conf
# Make the two scripts executable
chmod 755 rootdc/usr/sbin/pull-update rootdc/www/cgi-bin/support.cgi
# Build door-2.3.img with a 4096-byte header and xz compression
./mkfw.sh rootdc door-2.3.img "PFD20 FAKE door controller image v2.3 build 0412" 4096 xz
# Print the image's size in bytes and the first 16 characters of its SHA-256
echo "door-2.3.img: $(stat -c %s door-2.3.img) bytes, sha256 $(sha256sum door-2.3.img | cut -c1-16)"
# Scan the image for known signatures at every offset
binwalk door-2.3.img
# Try the device's install step with the image and the trusted vendor key
./device-update.sh door-2.3.img door-2.3.img.sig vendor-FAKE.pub
# Unpack the image from offset 4096 into a fresh usdc and count its files
rm -rf usdc && unsquashfs -o 4096 -d usdc -no-progress door-2.3.img > /dev/null && echo "unsquashfs -o 4096: $(find usdc -type f | wc -l) files"
# Audit the door controller's file system
python3 fwaudit.py usdc
)
```
```text
door-2.3.img: 8704 bytes, sha256 65593ed5590cb083

DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
4096          0x1000          Squashfs filesystem, little endian, version 4.0, compression:xz, size: 946 bytes, 10 inodes, blocksize: 131072 bytes, created: 1970-01-01 00:00:00

REJECTED door-2.3.img: no signature
unsquashfs -o 4096: 4 files
FINDING /etc/updater.conf:2 download over plain HTTP
FINDING /usr/sbin/pull-update fetches an update with no signature check
FINDING /www/cgi-bin/support.cgi:4 stored credential support_password (value hidden)
findings: 3
```

Expected: one squashfs line in the binwalk table (read its DECIMAL column for the offset), the install step's verdict, the number of files unpacked, and the audit's FINDING lines and count. Compare what you read with Try it answer 3.

If it differs: binwalk 3, the Rust rewrite, prints a different table; the offset is what matters, and `unsquashfs -o 4096` does not need binwalk. If binwalk is missing, its line fails and the rest still runs. If `fwaudit.py` stops with "nothing was audited," `unsquashfs` failed or is missing: install squashfs-tools and rerun. "No such file" for `mkfw.sh`, `device-update.sh` or `vendor-FAKE.pub` means rerun the fourth to sixth worked-example blocks in order.

**Part 4: Write the install decision**

Purpose: turn Part 3's evidence into a decision someone can act on.

Do: Pat asks whether `door-2.3.img` may be installed on the cold-room door controller this week. Write a reply of four to six sentences: your decision, each check you ran and what it showed, what Polar Facilities (FAKE) must deliver before you look again, and who must accept the risk if the site wants it installed anyway. No command is needed.

Expected: a reply that someone who never saw your terminal could act on, with every claim tied to a line of Part 3's output.

If it differs: if your reply says only "it failed the audit," add the evidence: which check, which file, which line. Compare it with Try it answer 4.

**Only if something went wrong**

Every broker in this lesson runs under `timeout 60`, so one left over from an interrupted attempt stops by itself within a minute. This block shows whether any lesson port is still held; a 0 on every line means you can rerun the part.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop on an unset variable (-u); no -e, so a refused publish or a failed check does not end the block
set -u
# For each lab port:
for p in 18830 18831 18832 18833 18834 18835; do
  # Count listeners still open on it (0 means no broker was left running)
  echo "listeners on $p: $(ss -ltnH | awk '{print $4}' | grep -cx "127.0.0.1:$p")"
done
)
```

```text
listeners on 18830: 0
listeners on 18831: 0
listeners on 18832: 0
listeners on 18833: 0
listeners on 18834: 0
listeners on 18835: 0
```

If a port still shows 1 after a minute, something outside this lesson holds it; do not stop it, use another port in a copy of the block. To start the whole lab over, delete the folder with `rm -rf ~/mBlab/iot` and rerun the worked examples in order.

## Summary

- IoT devices are embedded systems that sense or act on the physical world, run vendor firmware for years, and rarely take security software, so security comes from how they are built and what surrounds them.
- Mirai took over hundreds of thousands of devices with 62 default username and password pairs; change defaults and close Telnet.
- An MQTT message broker is the control point: whoever may publish to a setpoint topic controls the freezer. Use per-device accounts, one topic rule per account and TLS with a CA the client checks. Then test that the controller still receives its setpoints, and that a read-only account can publish nothing.
- MQTT 3.1.1 hides a denied publish from the client; MQTT 5 reports "Not authorized." Check CONNACKs and watch the broker log, with `log_type all` switched on.
- A firmware image holds the same defaults for every unit; binwalk and unsquashfs expose them in minutes.
- An over-the-air update must be signed, and the device must verify it against a key it already trusts before installing. Rollback, key protection and the first transition still need their own controls.

### Key terms

- **Internet of Things (IoT):** network-connected devices that sense or act on the physical world, usually without a person at a keyboard.
- **Embedded system:** a computer built into a device to do one job, typically with a small processor, little memory, vendor firmware and often no screen.
- **MQTT:** a lightweight publish/subscribe messaging protocol in which clients publish messages to named topics through a broker.
- **Message broker:** a server that accepts messages published to topics and delivers them to every client subscribed to those topics.
- **Default credential:** a username and password a vendor sets the same on every unit, or that a product ships with until someone changes it.
- **Firmware image:** the single file a vendor ships to install or replace a device's software, usually a header, a compressed file system and padding.
- **Over-the-air (OTA) update:** a software update a device downloads and installs over its network connection.

## Check your answers

1. **Because the passwords were the same on every unit.** A vendor that sets one login for a whole product line gives an attacker the same key to every device; 62 pairs covered many product lines. `mqtt_pass` is identical in every PF-T100 image and the customer cannot change it, so reading one image gives you the password for every sensor. That is a default credential whatever it is called.
2. **No, it was dropped silently.** The broker's access list denied it, and MQTT 3.1.1 gives the client no way to learn that, so the publish returned rc 0. You could tell only because the ops subscriber never received -25.0, or by repeating it under MQTT 5, which reported "Not authorized." An operator should watch the broker's log, with `log_type all`, since the client cannot report the failure.
3. **The key comes from the same place as the image.** Anyone who can replace the image on the server or in transit can also replace the key and sign with their own; the device check on the re-signed v1.0 image showed that a valid signature from the wrong key proves nothing. The trusted public key has to be on the device already, put there in an earlier trusted image or at the factory.

**Try it answers.**

1. The `freezer02` reading arrived (rc 0). Its publish to freezer01's topic returned rc 0 under MQTT 3.1.1 and printed `Warning: Publish 1 failed: Not authorized.` under MQTT 5, and the ops subscriber received only `coldstore/freezer02/temp FAKE:-80.2`. **The rule for each account stopped one valid sensor from posing as another.** Without it, one stolen device credential could fake every freezer's reading.
2. The dashboard's setpoint and its false temperature both printed `Not authorized`, and its `coldstore/#` subscription received only `coldstore/freezer01/temp FAKE:-79.9`, not Kofi's setpoint. **The broker filtered by the access list, not by the subscription.** Asking for everything got the dashboard only what its rule allows. The second test matters: with a `pattern write coldstore/%u/temp` line in the list, the dashboard could publish `coldstore/dashboard/temp`, and Kofi's console would show it as one more device.
3. The binwalk scan found the squashfs at `4096` (0x1000), xz-compressed, after a 4 KiB header; `unsquashfs -o 4096` unpacked 4 files. The install step printed `REJECTED door-2.3.img: no signature`. The audit found three things: `support_password` in a CGI script, the update source over plain HTTP in `/etc/updater.conf`, and `pull-update` fetching with no signature check. **The update URL sat in a settings file, not in the script that uses it.** Audit every file, not just the ones named "update."
4. **Do not install; hold the image and go back to the vendor.** A reply that works: "door-2.3.img must not be installed. It has no signature, so our install check rejected it and we cannot tell who built it or whether it was changed. Unpacked at offset 4096, it holds a support password in /www/cgi-bin/support.cgi, and its updater fetches new images over plain HTTP, from an address in /etc/updater.conf, with no signature check. Polar Facilities (FAKE) must send an image signed with a key our controllers already trust, with the password removed and an update path that verifies before it installs. If the site wants it installed sooner, the risk owner for the cold store must accept that in writing, with an end date." Every sentence points to a line of Part 3's output.

## Sources and further reading

Sources checked November 14, 2026 (UTC) and rechecked November 20, 2026 (Module B review; TA16-288A read in the desktop app's browser, at its current address). Northstar, the Cold Store, Polar Facilities, the PF-T100 and PF-D20 and every account, image and password in the labs are made-up teaching data.

- CISA (US-CERT), [Heightened DDoS Threat Posed by Mirai and Other Botnets, TA16-288A](https://www.cisa.gov/news-events/alerts/2016/10/14/heightened-ddos-threat-posed-mirai-and-other-botnets) (October 14, 2016, revised to October 17, 2017; archived): the 620 Gbps attack of September 20, 2016, the 62 default username and password pairs, the 380,000-device claim, the source release, rebooting and reinfection, and the mitigations including Telnet ports 23 and 2323.
- NIST, [NISTIR 8259A: IoT Device Cybersecurity Capability Core Baseline](https://csrc.nist.gov/pubs/ir/8259/a/final) (May 2020): the six device capabilities and the quoted wording on logical access and verifying updates before installing.
- OASIS, [MQTT Version 3.1.1](https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html) (OASIS Standard, October 29, 2014): the description quoted above, section 3.3.5 on unauthorized publishes, QoS 0 and 1 and the PUBACK, CONNACK return code 5, and the `+` and `#` wildcards (section 4.7.1).
- OASIS, [MQTT Version 5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html) (OASIS Standard, March 7, 2019): reason code 0x87 Not authorized, carried in PUBACK among others.
- Eclipse Mosquitto, [Migrating from 1.x to 2.0](https://mosquitto.org/documentation/migrating-to-2-0/): loopback-only and anonymous access without a configured listener, `allow_anonymous` false once a listener is set, and the quoted reasoning.
- Eclipse Mosquitto, [mosquitto.conf man page](https://mosquitto.org/man/mosquitto-conf-5.html): `listener` bind address, `password_file`, `allow_anonymous`, and `acl_file` with `user`, `topic` and `pattern` rules, the `%u` substitution, and the sentence that pattern rules apply to all users even after a `user` line (read January 1, 2027 in the man page of Ubuntu's mosquitto 2.0.18 package).
- Nextgov/FCW, [FCC commissioner hopes Cyber Trust Mark products reach shoppers within a year](https://www.nextgov.com/cybersecurity/2026/10/fcc-commissioner-hopes-cyber-trust-mark-products-reach-shoppers-within-year/416878/) (October 28, 2026): labeled products not yet on store shelves, ioXt Alliance as lead administrator since April 2026, the October 27, 2026 proceeding. A news report.
- FCC, [DA 26-1162](https://docs.fcc.gov/public/attachments/DA-26-1162A1.txt) (October 27, 2026) and [DA 26-1265](https://docs.fcc.gov/public/attachments/DA-26-1265A1.txt) (November 23, 2026), both read December 21, 2026, with the dates confirmed on December 23, 2026 in the [Federal Register notice](https://www.federalregister.gov/d/2026-23812): the request for comments on label design, certification renewal and post-market surveillance, and its due dates.
- FCC Public Safety and Homeland Security Bureau, [Public Safety and Homeland Security Bureau Selects ioXt Alliance to Serve as New Lead Administrator of the U.S. Cyber Trust Mark Program, DA 26-354](https://docs.fcc.gov/public/attachments/DA-26-354A1.txt) (Public Notice, April 13, 2026, PS Docket No. 23-239): ioXt Alliance as lead administrator of the voluntary labeling program for consumer wireless IoT products.
- GOV.UK, [The UK Product Security and Telecommunications Infrastructure (Product Security) regime](https://www.gov.uk/government/publications/the-uk-product-security-and-telecommunications-infrastructure-product-security-regime): in effect from April 29, 2024; passwords unique per product or defined by the user.
- Eclipse Mosquitto, [mosquitto.h at v2.0.18](https://raw.githubusercontent.com/eclipse-mosquitto/mosquitto/v2.0.18/include/mosquitto.h): the error numbers behind mosquitto_pub's exit codes, MOSQ_ERR_CONN_REFUSED (5), MOSQ_ERR_CONN_LOST (7) and MOSQ_ERR_ERRNO (14), and the quoted description of MOSQ_ERR_ERRNO.
- Eclipse Mosquitto, [mosquitto_sub man page](https://mosquitto.org/man/mosquitto_sub-1.html): the `-W` timeout.
- OpenSSL, [openssl-pkeyutl (OpenSSL 3.0)](https://docs.openssl.org/3.0/man1/openssl-pkeyutl/): `-rawin`, input that is not hashed first.
- IETF, [RFC 9019: A Firmware Update Architecture for Internet of Things](https://www.rfc-editor.org/rfc/rfc9019.html) (April 2021): the quoted rule that a device must not be tricked into installing old but valid firmware.

---

Previous: [OT and industrial control systems](B-01_ot-ics.md) (Lesson B.1)

[Elective B overview](00_Module_overview.md)

Next: [Mobile, macOS and sector contexts](B-03_mobile-and-macos.md) (Lesson B.3)
