# Lesson B.5: Hardware attacks and tamper evidence

Elective B: Specialist environments · about 85 minutes · status: reviewed · facts checked 2026-11-08

## Why this matters

On September 3, 2024, Yubico published security advisory YSA-2024-03, "Infineon ECDSA Private Key Recovery." It describes a side-channel vulnerability (a leak through physical behavior, explained below) in the Infineon cryptographic library's implementation of ECDSA (the Elliptic Curve Digital Signature Algorithm, a widely used digital signature scheme). The library ran inside YubiKey 5 Series keys with firmware before 5.7 and YubiHSM 2 devices before 2.4.0; the advisory also lists the related FIPS, CSPN, Security Key and Bio Series versions. Yubico rated it moderate (CVSS 4.9 out of 10, scored as in [CVE, CWE and CVSS](../18_Vulnerability_management/18-03_cve-and-cvss.md) (Lesson 18.3)): an attacker needs physical possession of the key, specialized equipment, knowledge of the accounts it protects and, in many cases, a PIN or password too.

The researcher, Thomas Roche of NinjaLab, called it EUCLEAK. His write-up traces it to a modular inversion, a step in every ECDSA signature that computes the inverse of a secret random number used once per signature. That step did not run in constant time: how long it took depended on the secret value being processed. That timing difference showed up in the chip's electromagnetic emissions. NinjaLab reports that a few minutes of measurements on an opened key, about 10,000 euros of equipment and about a day of offline analysis were enough to recover the private key. The flaw had survived 14 years and about 80 highest-level Common Criteria evaluations. (Common Criteria is the international scheme under which accredited labs evaluate and certify security products.)

YubiKey firmware cannot be updated, so the fix was a new key, not a patch, and Yubico still told customers to keep using their keys, keep physical control of them and deregister a lost one quickly. Hardware attacks are real, expensive and physical; the defenses are mostly custody, procurement and design. This lesson measures a timing leak you can see, then turns to the supply chain: proving what booted on a machine and whether a box from a vendor is what it claims to be.

## Before you start

- Recall cache timing from [CPU, memory and storage](../02_How_computers_work/02-02_hardware-basics.md) (Lesson 2.2): Meltdown and Spectre leaked data through how long memory reads took.
- Recall constant-time comparison and `hmac.compare_digest` from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1). This lesson measures the leak that lesson warned about.
- Recall Secure Boot, the TPM, Measured Boot and attestation from [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6), and digital signatures from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3).
- Recall supply-chain attacks from [Software and package trust](../03_Linux_fundamentals/03-03_linux-packages.md) (Lesson 3.3) and vendor tiering from [Vendors and contracts](../27_Governance_risk_and_compliance/27-03_vendor-risk.md) (Lesson 27.3).
- Work as an ordinary user. The outputs were confirmed on November 14, 2026 on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3, gpg 2.4.4, swtpm and swtpm-tools 0.7.3 and tpm2-tools 5.6, with no TPM resource manager (tpm2-abrmd) installed. Everything runs on 127.0.0.1 inside your own machine.

Storyline: in May 2027 Northstar is taking over Northstar Cold Store (FAKE), a sample-storage site run by Polar Facilities (FAKE). Every device, serial number, seal, purchase order, key and image here is made up and labeled FAKE. The advisory, the research and the tools are real.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain side-channel attacks, timing attacks, power analysis and fault injection, and say which defenses belong to designers, buyers and operators.
- Measure a timing leak in a FAKE token check and remove it with a constant-time comparison.
- Audit FAKE device records for open debug interfaces and unverified claims.
- Replay a FAKE measured-boot event log against a quote from a software TPM, and check a replacement device against a purchase record, a seal log and a signed manifest.

## Hardware and side channels

### The problem

The Cold Store's door controller (FAKE) accepts a 32-byte maintenance token from the vendor's service tool. Pat Walsh (`pwalsh`) asks Ana Vega (`avega`) a narrow question: if someone can send guesses and time the answers, does the controller give anything away besides "yes" or "no"? And what can someone with the device in hand get out of it?

### What leaks besides the answer

A **side-channel attack** recovers secrets from how a system behaves while it computes (time taken, power drawn, electromagnetic emissions, sound) instead of from its inputs and outputs. The algorithm can be mathematically sound and still leak, because the implementation does different physical work for different secrets.

A **timing attack** is a side-channel attack that measures how long operations take. The classic case is a comparison that stops at the first wrong byte: a guess with more correct leading bytes takes longer, so an attacker can recover a secret one byte at a time instead of guessing all of it at once. That is the leak behind the constant-time rule from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1), and EUCLEAK is the same idea inside a chip.

**Power analysis** recovers secrets by measuring a device's power consumption while it computes. Different instructions and different data draw slightly different current. Simple power analysis reads a single trace; differential power analysis compares many traces statistically. Measuring the electromagnetic field near the chip, as NinjaLab did, works the same way.

**Fault injection** deliberately disturbs a chip while it runs, for example with a brief voltage or clock glitch, an electromagnetic pulse or a laser, so that it skips an instruction or computes a wrong result. The usual target is a single decision, such as "is this firmware signature valid?" or "is debug access locked?"

This course explains these attacks and does not teach them. The defenses are what you can act on:

- Designers write constant-time code, mask secrets (split each secret into random shares that are processed separately, so the physical work does not track the secret itself), check critical decisions twice, and use chips with glitch and tamper sensors.
- Buyers prefer secure elements (chips built to store keys and use them while resisting physical attacks, like the Infineon chip in a YubiKey) evaluated against physical attacks and ask vendors how a flaw would be fixed.
- Operators keep custody of devices, revoke lost ones quickly and keep a spare, as Yubico advised.

### Worked example: timing a FAKE token check

`token_check.py` holds two versions of the door controller's check. `early_exit()` compares byte by byte and stops at the first difference; it also reports how many bytes it examined. `timing.py` makes a FAKE 32-byte token from a fixed seed and two wrong guesses: one wrong at byte 1, one with the first 24 bytes right and byte 25 wrong. It times 20,000 pairs of checks in each of 5 rounds and compares medians. It prints only verdicts, since raw nanoseconds differ on every run.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the hardware lab folder ~/mBlab/hw and move into it
mkdir -p ~/mBlab/hw && cd ~/mBlab/hw
# Write token_check.py: the FAKE door controller's token check, early_exit() (stops at the first wrong byte) and fixed() (hmac.compare_digest)
cat > token_check.py <<'EOF'
"""FAKE maintenance-token check for the Cold Store door controller (FAKE).
early_exit() is the flawed version; fixed() uses hmac.compare_digest."""
import hmac


def early_exit(secret, guess):
    """Return (accepted, bytes examined). Stops at the first wrong byte."""
    if len(secret) != len(guess):
        return False, 0
    examined = 0
    for a, b in zip(secret, guess):
        examined += 1
        if a != b:
            return False, examined
    return True, examined


def fixed(secret, guess):
    """Return (accepted, None). The time does not depend on where the guess is wrong."""
    return hmac.compare_digest(secret, guess), None
EOF
# Write timing.py: times the token check with a guess wrong at byte 1 and one wrong at byte 25, and prints verdicts, never raw timings
cat > timing.py <<'EOF'
"""Time a FAKE token check with two wrong guesses: wrong at byte 1, and wrong at byte 25
(the first 24 bytes right). Prints verdicts against thresholds, never raw timings.
Usage: timing.py early_exit|fixed"""
import random, statistics, sys, time
import token_check

name = sys.argv[1]
check = getattr(token_check, name)
rng = random.Random(2027)
secret = bytes(rng.randrange(256) for _ in range(32))      # FAKE 32-byte token


def wrong_at(n):
    return secret[:n] + bytes([secret[n] ^ 1]) + secret[n + 1:]


g0, g24 = wrong_at(0), wrong_at(24)
print('%s: right token accepted: %s' % (name, check(secret, secret)[0]))
print('%s: wrong guesses rejected: %s' % (name, not check(secret, g0)[0] and not check(secret, g24)[0]))
if name == 'early_exit':
    print('%s: bytes examined: wrong at byte 1 -> %d, wrong at byte 25 -> %d'
          % (name, check(secret, g0)[1], check(secret, g24)[1]))
ROUNDS, TRIALS, above, below = 5, 20000, 0, 0
for _ in range(ROUNDS):
    t_g0, t_g24 = [], []
    for _ in range(TRIALS):
        t0 = time.perf_counter_ns()
        check(secret, g0)
        t1 = time.perf_counter_ns()
        check(secret, g24)
        t2 = time.perf_counter_ns()
        t_g0.append(t1 - t0)
        t_g24.append(t2 - t1)
    ratio = statistics.median(t_g24) / statistics.median(t_g0)
    above += ratio > 1.5
    below += ratio < 1.2
print('%s: 24 right bytes take longer (median ratio above 1.5 in at least 4 of %d rounds): %s'
      % (name, ROUNDS, 'YES' if above >= 4 else 'NO'))
print('%s: no measurable difference (median ratio below 1.2 in at least 4 of %d rounds): %s'
      % (name, ROUNDS, 'YES' if below >= 4 else 'NO'))
EOF
# Time the flawed byte-by-byte check
python3 timing.py early_exit
)
```
```text
early_exit: right token accepted: True
early_exit: wrong guesses rejected: True
early_exit: bytes examined: wrong at byte 1 -> 1, wrong at byte 25 -> 25
early_exit: 24 right bytes take longer (median ratio above 1.5 in at least 4 of 5 rounds): YES
early_exit: no measurable difference (median ratio below 1.2 in at least 4 of 5 rounds): NO
```

Both guesses are rejected, so the answer itself gives nothing away. The work does: the check examined 1 byte for the first guess and 25 for the second, and in at least 4 of 5 rounds the second took more than 1.5 times as long. An attacker who sees that difference can try all 256 values of the next byte, keep the slowest, and move on. Now the fixed version:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the hardware lab folder ~/mBlab/hw
cd ~/mBlab/hw
# Time the fixed check
python3 timing.py fixed
)
```
```text
fixed: right token accepted: True
fixed: wrong guesses rejected: True
fixed: 24 right bytes take longer (median ratio above 1.5 in at least 4 of 5 rounds): NO
fixed: no measurable difference (median ratio below 1.2 in at least 4 of 5 rounds): YES
```

`hmac.compare_digest` gives the same answers, and the two guesses now take the same time within the noise. The fix is one line; finding it is the work. In a review, look for `==` on tokens, MACs, PINs and password hashes.

What this does not show: an attacker over a network sees far more noise than a timer inside the same process, and loopback timing is not a power trace. A power or EM probe sees individual operations inside a chip and catches leaks far smaller than anything this lab can time.

### Debug interfaces

A **debug interface** is a hardware port that manufacturers use to test and program a device, which often gives direct control of the processor and memory. The common ones are JTAG (the test access port standardized in IEEE 1149.1 for testing chips and circuit boards, which chip makers also use as their debug port), ARM's Serial Wire Debug (SWD, a two-pin alternative to JTAG on ARM chips), and a UART (universal asynchronous receiver-transmitter) serial console that prints boot messages and sometimes offers a shell. In production they should be disabled, locked with a fuse (a one-time setting burned into the chip that cannot be undone) or a password, or at least require a login. Flash readout protection is a related chip setting: it blocks reading the firmware stored in the chip's flash memory through a debug port. Left open, these debug ports let anyone with the device and a cheap adapter read the firmware, pull out keys and change settings without touching the network.

A defender manages this without opening every device: ask the vendor in writing how debug ports and flash readout protection are set in production, bench-inspect a sample when the device matters, and record which claims were checked and which were only stated. Joe Doe's (`jdoe`) FAKE inspection records for three Cold Store devices go through `audit_debug.py`:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the hardware lab folder ~/mBlab/hw
cd ~/mBlab/hw
# Write the FAKE device inspection records
cat > devices-FAKE.json <<'EOF'
{"note": "Cold Store device inspection records, May 2027 (FAKE)",
 "devices": [
  {"id": "cs-door-01", "kind": "door controller", "jtag": "open", "uart": "root shell, no password",
   "readout_protection": false, "source": "bench inspection by jdoe"},
  {"id": "cs-hmi-01", "kind": "chiller HMI panel", "jtag": "locked", "uart": "boot messages only",
   "readout_protection": true, "source": "bench inspection by jdoe"},
  {"id": "cs-sensor-hub-01", "kind": "freezer sensor hub", "jtag": "disabled", "uart": "login required",
   "readout_protection": true, "source": "vendor statement from polar-vendor"}
 ]}
EOF
# Write audit_debug.py: checks the inspection records against a production debug-interface policy
cat > audit_debug.py <<'EOF'
"""Check FAKE device inspection records against a production debug-interface policy.
Usage: audit_debug.py RECORDS.json"""
import json, sys
JTAG_OK = {'disabled', 'locked'}
UART_OK = {'disabled', 'login required'}
UART_WARN = {'boot messages only'}
for d in sorted(json.load(open(sys.argv[1]))['devices'], key=lambda x: x['id']):
    found = []
    if d['jtag'] not in JTAG_OK:
        found.append('FAIL jtag is %s (policy: disabled or locked)' % d['jtag'])
    if d['uart'] in UART_WARN:
        found.append('WARN uart: %s (leaks versions and memory layout)' % d['uart'])
    elif d['uart'] not in UART_OK:
        found.append('FAIL uart: %s' % d['uart'])
    if not d['readout_protection']:
        found.append('FAIL flash readout protection is off (firmware and keys can be copied)')
    if not d['source'].startswith('bench inspection'):
        found.append('NOTE not checked on the bench (source: %s)' % d['source'])
    status = 'FAIL' if any(f.startswith('FAIL') for f in found) else ('WARN' if found else 'OK')
    print('%-17s %-19s %s' % (d['id'], d['kind'], status))
    for f in found:
        print('    ' + f)
EOF
# Audit the inspection records
python3 audit_debug.py devices-FAKE.json
)
```
```text
cs-door-01        door controller     FAIL
    FAIL jtag is open (policy: disabled or locked)
    FAIL uart: root shell, no password
    FAIL flash readout protection is off (firmware and keys can be copied)
cs-hmi-01         chiller HMI panel   WARN
    WARN uart: boot messages only (leaks versions and memory layout)
cs-sensor-hub-01  freezer sensor hub  WARN
    NOTE not checked on the bench (source: vendor statement from polar-vendor)
```

The door controller fails three ways: JTAG open, a root shell on the serial console without a password, and flash readout protection off. Anyone who can unscrew its cover can copy its firmware and any token in it, so the timing fix protects only against attackers who never touch it. The HMI panel's boot messages give away versions. The sensor hub passes every rule but still gets a warning: its record is a vendor statement, not an inspection.

### Check your understanding

1. A developer says the early-exit check is fine because it rejected both wrong guesses in the worked example. Explain why it's still unsafe.
2. Name one defense against side channels that belongs to the chip designer, one that belongs to the buyer, and one that belongs to the person carrying the device.
3. A colleague asks why the sensor hub record passed every rule but came out WARN. Explain why that's the right result.

## Supply chain and tamper evidence

### The problem

On May 12, 2027 an access switch at the Cold Store failed. The vendor, Polar, shipped a replacement the same day and Kofi Okafor's (`kokafor`) team put it in the rack. On May 14 Joe holds the receiving inspection and Pat asks two questions: is this switch what the vendor says it is, and can we prove what booted on the engineering workstation that manages it?

### Counterfeits are a security problem

A **counterfeit component** is a part or device sold as a genuine product from a manufacturer that did not make or authorize it. Counterfeits are made for money, but they fail security twice: they may carry changed hardware or software, and they must defeat the real product's authenticity checks to work at all.

F-Secure Consulting's report "The Fake Cisco" (Dmitry Janushkevich, July 2020; F-Secure's consulting arm is now WithSecure) shows both. An IT company's Cisco Catalyst 2960-X switches failed after a software upgrade in fall 2019 and turned out to be suspected counterfeits. The investigators found missing holographic stickers, a different board layout in one unit and, in the other, an extra component wired to a memory chip. Both fakes defeated the switch's software authentication by patching the already-checked software in memory on every boot. In one, the extra component exploited a race condition in the boot code (a time-of-check to time-of-use flaw); the other unit's replacement chip could not be read, so its exact method was not determined. The researchers concluded, "with a reasonable level of confidence," that no backdoor had been added; the bypass existed to defeat licensing and authenticity checks. But a device built to defeat its own integrity checks will run anything else built the same way. F-Secure's advice: buy only through approved sellers, have clear procurement processes, keep vendor software current and look for physical differences.

### A root of trust you can question

A **hardware root of trust** is a component, built into the hardware, that the rest of a system's security checks depend on and that cannot be checked by anything below it, such as a boot ROM that verifies the first firmware stage or a TPM that records measurements. That is why EUCLEAK mattered: the secure element was the root of trust for the keys it held.

From [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6): with Measured Boot, each boot stage hashes the next and records it in the TPM before running it. The TPM keeps those records in Platform Configuration Registers (PCRs). Software cannot set a PCR to a chosen value, only extend it: new value = SHA-256(old value || measurement), where || means the two byte strings joined end to end. The final value depends on every measurement and its order, and later software cannot roll it back.

The boot PCRs (0 to 15 on a PC) return to their starting value only when the TPM is reset at the next restart, which is why every boot measures everything again; a few PCRs set aside for debugging and applications, such as 16 and 23, can be reset by software. A TPM keeps one set of PCRs per hash algorithm, called a PCR bank (for example SHA-1 and SHA-256); this lab uses the SHA-256 bank.

The boot also writes an event log listing each measurement. The log is just a file that anyone controlling the machine can edit, so a verifier trusts it only if replaying it gives the PCR values the TPM signed.

That signature is the quote. In attestation, the verifier sends a fresh random nonce. The TPM signs the PCR values and the nonce with an attestation key (AK) that never leaves the TPM. The AK is created under the TPM's endorsement key (EK), a key that identifies one particular TPM and that on real hardware usually comes with an EK certificate from the TPM's manufacturer. The verifier checks the signature, checks its nonce is in the quote (so an old quote cannot be replayed), replays the log, and compares each logged component against known-good values.

The lab uses swtpm, a software TPM 2.0, with tpm2-tools to talk to it. To install them on your own Ubuntu 24.04 machine (gpg and Python are already there), run the command below. It changes your system, needs internet and your sudo password, and is for your Ubuntu lab (WSL2 or a VM):

**Linux**
```
# Install the software TPM, its setup tools and the TPM 2.0 tools, without the optional extras
sudo apt-get install --no-install-recommends swtpm swtpm-tools tpm2-tools
```

The course machine used `--no-install-recommends`, in one install for the whole elective that also added mosquitto, whose service was then disabled so nothing listens between labs. Each lab run starts its own swtpm on 127.0.0.1 and stops it on every path. A software TPM is not a hardware root of trust: its "secrets" sit in a folder any process of yours can read. It runs the same commands and checks, which is what this lab needs.

### Worked example: attesting the engineering workstation

`attest.sh` plays the workstation.

It starts a fresh swtpm on 127.0.0.1:2321, measures three FAKE components (firmware into PCR 0, boot loader and kernel into PCR 4, a simplified layout: on a real PC, PCR 0 holds many firmware measurements, PCR 4 holds the boot loader, and where the kernel is measured depends on the boot loader, for example PCR 9 when GRUB loads it), extends each digest and writes the event log. Then it creates an endorsement key and an attestation key, flushing the TPM's temporary objects after each (with no resource manager, the quote fails without the flush), quotes PCRs 0 and 4 over the verifier's nonce and checks the quote. It prints only return codes, since keys and signatures change every run.

Before it starts anything, it stops with a line naming the missing package if swtpm or tpm2-tools is not installed, and with 'port N or N+1 is busy: stop the old swtpm first' if a port is already in use. The software TPM, `swtpm`, runs under `timeout 120`, so even an interrupted run cannot leave it listening for more than two minutes.

The nonce is fixed and FAKE so the output repeats; a real verifier picks a fresh random one. The block writes it as hex digits: Python's `.hex()` turns the bytes of a short FAKE text into two hex digits per byte, the form `tpm2_quote -q` accepts.

`verify_boot.py` is the verifier. It answers NOT TRUSTED if a report file is missing or unreadable, or if the report has no events or no quoted PCR values, so an empty report can never pass.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the hardware lab folder ~/mBlab/hw
cd ~/mBlab/hw
# Make the folder boot1 for the first set of FAKE boot components
mkdir -p boot1
# Write the FAKE firmware component
printf 'FAKE firmware nsb-fw 2.1 for the Cold Store engineering workstation\n' > boot1/nsb-fw-2.1.bin
# Write the FAKE boot loader component
printf 'FAKE boot loader nsb-boot 1.4, console disabled\n' > boot1/nsb-boot-1.4.efi
# Write the FAKE kernel component
printf 'FAKE kernel nsb-os 5.0\n' > boot1/nsb-os-5.0.img
# Write the boot order: each component with the PCR it is measured into (0 or 4)
printf '0 nsb-fw-2.1.bin\n4 nsb-boot-1.4.efi\n4 nsb-os-5.0.img\n' > boot1/boot-order.txt
# Run the Python below: record each component's known-good SHA-256 in reference-FAKE.json
python3 - <<'EOF'
import hashlib, json
names = ['nsb-fw-2.1.bin', 'nsb-boot-1.4.efi', 'nsb-os-5.0.img']
ref = {n: hashlib.sha256(open('boot1/' + n, 'rb').read()).hexdigest() for n in names}
json.dump({'note': 'Known-good component digests (FAKE)', 'components': ref}, open('reference-FAKE.json', 'w'), indent=1)
EOF
# Write attest.sh: measures the components into a fresh software TPM, writes the event log, then quotes PCRs 0 and 4 over the nonce; prints return codes only
cat > attest.sh <<'EOF'
#!/bin/bash
# attest.sh DIR PORT NONCE: measured boot of the FAKE components listed in DIR/boot-order.txt
# into a fresh software TPM on 127.0.0.1:PORT (control port PORT+1), then a quote over NONCE.
# Writes DIR/eventlog.json, DIR/quote-rc.txt and DIR/quoted-pcrs.txt. Prints return codes only.
set -u
command -v swtpm >/dev/null || { echo "attest.sh: swtpm is missing: install swtpm and swtpm-tools first (see the install command in this lesson)"; exit 1; }
command -v tpm2_pcrextend >/dev/null || { echo "attest.sh: tpm2_pcrextend is missing: install tpm2-tools first (see the install command in this lesson)"; exit 1; }
dir=$(cd "$1" && pwd); port=$2; nonce=$3; ctrl=$((port + 1))
old_nonce=4e5342206f6c64206e6f6e636520303531332d31     # yesterday's nonce (FAKE)
if ss -ltnH | awk '{print $4}' | grep -qE "^127\.0\.0\.1:($port|$ctrl)$"; then
  echo "port $port or $ctrl is busy: stop the old swtpm first"; exit 2
fi
work=$(mktemp -d); pid=
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null; rm -rf "$work"; }
trap cleanup EXIT
mkdir "$work/state"
timeout 120 swtpm socket --tpm2 --server type=tcp,port=$port,bindaddr=127.0.0.1 \
  --ctrl type=tcp,port=$ctrl,bindaddr=127.0.0.1 --tpmstate dir="$work/state" \
  --flags not-need-init,startup-clear > "$work/swtpm.log" 2>&1 9>&- &
pid=$!
for i in $(seq 1 40); do
  ss -ltnH | awk '{print $4}' | grep -qx "127.0.0.1:$port" && break; sleep 0.25
done
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$port"
# The "firmware": measure each component, extend its digest into the PCR, log the event.
: > "$dir/eventlog.json"; seq=0
while read -r pcr file; do
  seq=$((seq + 1)); digest=$(sha256sum "$dir/$file" | cut -d' ' -f1)
  tpm2_pcrextend "$pcr:sha256=$digest" || { echo "extend failed"; exit 1; }
  printf '{"seq": %d, "pcr": %d, "component": "%s", "sha256": "%s"}\n' \
    "$seq" "$pcr" "$file" "$digest" >> "$dir/eventlog.json"
done < "$dir/boot-order.txt"
pcrs=$(cut -d' ' -f1 "$dir/boot-order.txt" | sort -un | paste -sd,)
echo "measured boot: $seq components extended into PCRs $pcrs"
# The attestation: an attestation key in the TPM signs the PCR values and the verifier's nonce.
cd "$work"
tpm2_createek -c ek.ctx -G rsa -u ek.pub > /dev/null 2>&1; tpm2_flushcontext -t
tpm2_createak -C ek.ctx -c ak.ctx -G rsa -g sha256 -s rsassa -u ak.pem -f pem -n ak.name > /dev/null 2>&1
tpm2_flushcontext -t; tpm2_flushcontext -s
tpm2_quote -c ak.ctx -l sha256:$pcrs -q "$nonce" -m q.msg -s q.sig -o q.pcrs -g sha256 > /dev/null 2>&1
echo "quote: rc $?"
tpm2_checkquote -u ak.pem -m q.msg -s q.sig -f q.pcrs -g sha256 -q "$nonce" > cq.txt 2>&1
rc=$?; echo "$rc" > "$dir/quote-rc.txt"; echo "checkquote with the verifier's nonce: rc $rc"
tpm2_checkquote -u ak.pem -m q.msg -s q.sig -f q.pcrs -g sha256 -q "$old_nonce" > /dev/null 2>&1
echo "checkquote with yesterday's nonce: rc $?"
python3 -c 'import re, sys
for m in re.finditer(r"^\s*(\d+)\s*:\s*0x([0-9A-Fa-f]{64})\s*$", open(sys.argv[1]).read(), re.M):
    print(m.group(1), m.group(2).lower())' cq.txt > "$dir/quoted-pcrs.txt"
echo "quoted PCR values read: $(wc -l < "$dir/quoted-pcrs.txt")"
EOF
# Write verify_boot.py, the verifier: checks the quote, replays the event log and compares each component with the known-good digests
cat > verify_boot.py <<'EOF'
"""Verify a FAKE measured-boot report: the quote check, the event log replay, known-good components.
Usage: verify_boot.py DIR REFERENCE.json"""
import hashlib, json, sys
try:
    d, ref = sys.argv[1], json.load(open(sys.argv[2]))['components']
    events = [json.loads(line) for line in open(d + '/eventlog.json')]
    quote_rc = open(d + '/quote-rc.txt').read().strip()
    quoted = dict(line.split() for line in open(d + '/quoted-pcrs.txt'))
except (IndexError, OSError, ValueError, KeyError) as err:
    print('PROBLEM cannot read the report: %s' % err)
    print('VERDICT: NOT TRUSTED')
    sys.exit(1)
problems = [] if quote_rc == '0' else ['quote signature or nonce check failed']
if not events or not quoted:
    problems.append('the report has no events or no quoted PCR values')
pcrs = {}
for e in events:                       # replay: new = sha256(old || digest), starting from zeros
    old = pcrs.get(str(e['pcr']), bytes(32))
    pcrs[str(e['pcr'])] = hashlib.sha256(old + bytes.fromhex(e['sha256'])).digest()
for p in sorted(set(pcrs) | set(quoted), key=int):
    replay = pcrs.get(p, bytes(32)).hex()
    same = quoted.get(p) == replay
    print('PCR %s: quoted %s..., log replays to %s... %s'
          % (p, quoted.get(p, 'missing')[:16], replay[:16], 'MATCH' if same else 'MISMATCH'))
    if not same:
        problems.append('PCR %s: the event log does not replay to the quoted value' % p)
for e in events:
    good = ref.get(e['component'])
    if good is None:
        problems.append('event %d: %s is not in the reference' % (e['seq'], e['component']))
    elif good != e['sha256']:
        problems.append('event %d: %s digest differs from the reference' % (e['seq'], e['component']))
print('events: %d, quote check rc %s' % (len(events), quote_rc))
for p in problems:
    print('PROBLEM ' + p)
print('VERDICT: ' + ('TRUSTED' if not problems else 'NOT TRUSTED'))
EOF
# Make attest.sh executable
chmod +x attest.sh
# Turn a short FAKE text into hex digits (.hex(), two per byte), the form tpm2_quote -q accepts, and keep it in NONCE
NONCE=$(python3 -c 'print(b"NSB FAKE nonce 0514-1".hex())')
# Attest boot1 with a software TPM on port 2321 over the nonce
./attest.sh boot1 2321 "$NONCE"
# Verify boot1's report
python3 verify_boot.py boot1 reference-FAKE.json
# Count listeners still open on the two swtpm ports (0 means the TPM stopped; || true keeps a count of 0 from stopping the block)
echo "listeners left on 2321-2322: $(ss -ltnH | awk '{print $4}' | grep -cE ':232[12]$' || true)"
)
```
```text
measured boot: 3 components extended into PCRs 0,4
quote: rc 0
checkquote with the verifier's nonce: rc 0
checkquote with yesterday's nonce: rc 1
quoted PCR values read: 2
PCR 0: quoted 16c14d4c41bb8b39..., log replays to 16c14d4c41bb8b39... MATCH
PCR 4: quoted bb923b05fe816fa7..., log replays to bb923b05fe816fa7... MATCH
events: 3, quote check rc 0
VERDICT: TRUSTED
listeners left on 2321-2322: 0
```

The quote verified with the verifier's nonce (rc 0) and failed with yesterday's (rc 1), so an old quote cannot be replayed. The log replays to both quoted PCRs, and every component is in the reference. The trap in `attest.sh` stopped swtpm, so nothing is left listening.

Now the same workstation boots with a different boot loader: a FAKE debug build with the console enabled. Then someone edits the event log to hide it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the hardware lab folder ~/mBlab/hw
cd ~/mBlab/hw
# Copy boot1 to a fresh boot2
rm -rf boot2 && cp -r boot1 boot2
# Replace boot2's boot loader with a FAKE debug build that has the console enabled
printf 'FAKE boot loader nsb-boot 1.4, console enabled, debug build\n' > boot2/nsb-boot-1.4.efi
# Make a new FAKE nonce in hex
NONCE=$(python3 -c 'print(b"NSB FAKE nonce 0514-2".hex())')
# Attest boot2 with a software TPM on port 2323
./attest.sh boot2 2323 "$NONCE"
# Verify boot2's report
python3 verify_boot.py boot2 reference-FAKE.json
# Print a heading
echo "--- the same report with the event log edited to show the known-good digest"
# Run the Python below: edit boot2's event log so every entry shows the known-good digest
python3 - <<'EOF'
import json
ref = json.load(open('reference-FAKE.json'))['components']
events = [json.loads(line) for line in open('boot2/eventlog.json')]
for e in events:
    e['sha256'] = ref[e['component']]
open('boot2/eventlog.json', 'w').write(''.join(json.dumps(e) + '\n' for e in events))
EOF
# Verify the edited report
python3 verify_boot.py boot2 reference-FAKE.json
# Count listeners still open on the two swtpm ports (0 means the TPM stopped; || true keeps a count of 0 from stopping the block)
echo "listeners left on 2323-2324: $(ss -ltnH | awk '{print $4}' | grep -cE ':232[34]$' || true)"
)
```
```text
measured boot: 3 components extended into PCRs 0,4
quote: rc 0
checkquote with the verifier's nonce: rc 0
checkquote with yesterday's nonce: rc 1
quoted PCR values read: 2
PCR 0: quoted 16c14d4c41bb8b39..., log replays to 16c14d4c41bb8b39... MATCH
PCR 4: quoted dc1b7ff99e184fe7..., log replays to dc1b7ff99e184fe7... MATCH
events: 3, quote check rc 0
PROBLEM event 2: nsb-boot-1.4.efi digest differs from the reference
VERDICT: NOT TRUSTED
--- the same report with the event log edited to show the known-good digest
PCR 0: quoted 16c14d4c41bb8b39..., log replays to 16c14d4c41bb8b39... MATCH
PCR 4: quoted dc1b7ff99e184fe7..., log replays to bb923b05fe816fa7... MISMATCH
events: 3, quote check rc 0
PROBLEM PCR 4: the event log does not replay to the quoted value
VERDICT: NOT TRUSTED
listeners left on 2323-2324: 0
```

PCR 4 changed (dc1b7ff9... instead of bb923b05...), the honest log replays to it, and the verifier names the boot loader as the component that differs from the reference. In the second check the edited log claims the known-good digest, so it no longer replays to the value the TPM signed: MISMATCH, NOT TRUSTED. Editing the log cannot hide a change; only changing the PCR could, and software cannot do that. A person with the computer open on a bench can, if the TPM is a separate chip: on the wires between chip and board they can swap the measurements on their way in, or reset the chip and send it good ones. That is one more reason for the seals.

What this does not prove: that the attestation key belongs to a real TPM in this workstation. Real deployments check the endorsement key's manufacturer certificate and bind the attestation key to it. The lab skips that step. It takes one more shortcut: `attest.sh` runs `tpm2_checkquote` itself and hands its result to `verify_boot.py` in `quote-rc.txt` and `quoted-pcrs.txt`. A real verifier never takes the checked machine's word for that, because a compromised machine could simply write "0". It receives the quote, the signature and the event log, and runs the signature, nonce and PCR checks on its own system with an attestation key it already trusts.

The picture sums up the two attestation runs above: the three checks the verifier makes, and what each boot produced.

![How the verifier decides, from the two attestation worked examples. The verifier sends a fresh nonce. The TPM signs PCRs 0 and 4 and the nonce with an attestation key that never leaves it: the quote. The machine also sends its event log, a plain file. The verifier checks the quote with its own nonce (rc 0; yesterday's nonce gives rc 1), replays the log and compares the result with each quoted PCR, then compares each logged component with the known-good reference. First boot: PCR 0 16c14d4c... and PCR 4 bb923b05... both MATCH and every component is in the reference: TRUSTED. Second boot with a debug boot loader: PCR 4 is dc1b7ff9...; the honest log replays to it and names nsb-boot-1.4.efi as differing from the reference: NOT TRUSTED. The same log edited to show the known-good digest replays to bb923b05..., which no longer matches the quoted dc1b7ff9...: MISMATCH, NOT TRUSTED](assets/b-05-attestation.svg)

### Checking a replacement switch

Two more controls cover a box arriving from a vendor. A **tamper-evident seal** is a label or closure that cannot be removed without visible damage, such as a "VOID" pattern, so opening the device leaves evidence. It does not stop tampering; it shows it, and only if someone records the seal's ID when it is applied and checks it later. **Code signing** is signing software or firmware with the publisher's private key so that anyone can check, with the matching public key, that it came from the publisher and was not changed. Here the vendor signs a manifest listing the SHA-256 digests of its released images, and Northstar pins the vendor's key fingerprint when it first gets the key through a trusted channel.

`check_switch.py` checks a switch against the FAKE purchase record, the seal log, Joe's inspection and the signed manifest. The block first plays the vendor: it makes a FAKE signing key in a throwaway keyring, signs the manifest and writes the pinned fingerprint. It prints only verdicts.

The environment variable `GNUPGHOME` tells gpg which folder holds its keyring, so the FAKE key lives in `sw/gnupg-FAKE` and never touches your own `~/.gnupg`; the trap stops gpg's helper process for that folder when the block ends. `vendor-key.fpr` holds the vendor key's fingerprint, the hash that identifies a key, as in [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4). `check_switch.py` runs `gpg --status-fd 1 --verify`, which adds machine-readable status lines to the output. A line starting `[GNUPG:] VALIDSIG` appears only for a good signature, and its first field after VALIDSIG is the fingerprint of the key that signed; the script compares that with the pinned fingerprint. (This FAKE key has no subkeys; with a separate signing subkey you would pin the primary key's fingerprint, which is the last field of that line.)

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the hardware lab folder ~/mBlab/hw
cd ~/mBlab/hw
# Make the switch folder sw with an images folder in it, and move into sw
mkdir -p sw/images && cd sw
# Write the FAKE purchase record
cat > purchase-FAKE.csv <<'EOF'
po,asset,model,serial,seller,authorized_reseller
PO-NCS-2027-0311,cs-sw-01,FKS-48P (FAKE),FKS2027A0101,Example Distribution (FAKE),yes
PO-NCS-2027-0519,cs-sw-02,FKS-48P (FAKE),FKS2027A0177,QuickParts Broker (FAKE),no
EOF
# Write the FAKE seal log
cat > seal-log-FAKE.csv <<'EOF'
seal_id,asset,applied_by,applied_utc
S-4411,cs-sw-01,kokafor,2027-03-20T15:02Z
S-4427,cs-sw-02,polar-vendor,2027-05-12T09:40Z
EOF
# Write jdoe's FAKE inspection of each switch
cat > inspection-FAKE.json <<'EOF'
{"note": "Receiving inspection by jdoe, 2027-05-14 (FAKE)",
 "cs-sw-01": {"label_serial": "FKS2027A0101", "reported_serial": "FKS2027A0101",
              "seal_id": "S-4411", "seal_state": "intact", "image": "images/cs-sw-01.bin"},
 "cs-sw-02": {"label_serial": "FKS2027A0177", "reported_serial": "FKS2019X9921",
              "seal_id": "S-4427", "seal_state": "VOID pattern showing", "image": "images/cs-sw-02.bin"}}
EOF
# Write the FAKE vendor switch image
printf 'FAKE switch image fks 9.2.1 build 4410\n' > fks-9.2.1-FAKE.bin
# Give switch cs-sw-01 the vendor image
cp fks-9.2.1-FAKE.bin images/cs-sw-01.bin
# Give switch cs-sw-02 a FAKE patched image
printf 'FAKE switch image fks 9.2.1 build 4410, license check patched\n' > images/cs-sw-02.bin
# The vendor's side (FAKE): a signing key in a throwaway keyring, a manifest, a detached signature.
export GNUPGHOME=~/mBlab/hw/sw/gnupg-FAKE
# Start a fresh throwaway keyring folder that only you can open (mode 700)
rm -rf "$GNUPGHOME" && mkdir -m 700 "$GNUPGHOME"
# Stop gpg's background agent when the block ends
trap 'gpgconf --kill all 2>/dev/null || true' EXIT
# Make the FAKE vendor's Ed25519 signing key with no passphrase and no prompts (--batch, loopback pinentry), never expiring
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key \
  'FKS Release Signing (FAKE) <release@example.net>' ed25519 sign never > /dev/null 2>&1
# Save the key's fingerprint (the fpr line's tenth field, read with awk -F:) to vendor-key.fpr, the pinned fingerprint
gpg --batch --with-colons --list-keys release@example.net 2>/dev/null | awk -F: '/^fpr/{print $10; exit}' > vendor-key.fpr
# Write the manifest: the vendor image's SHA-256
sha256sum fks-9.2.1-FAKE.bin > manifest-FAKE.txt
# Sign the manifest with the vendor key (--detach-sign, --armor: a separate text .asc file)
gpg --batch --yes --local-user release@example.net --armor --detach-sign manifest-FAKE.txt > /dev/null 2>&1
# Write check_switch.py: checks a switch against the purchase record, serials, seal log, inspection and signed manifest
cat > check_switch.py <<'EOF'
"""Receiving check for a FAKE network switch: purchase record, serials, seal, signed manifest.
Usage: check_switch.py ASSET [MANIFEST]   (run in the folder with the FAKE records)"""
import csv, hashlib, json, subprocess, sys
asset = sys.argv[1]
manifest = sys.argv[2] if len(sys.argv) > 2 else 'manifest-FAKE.txt'
po = {r['asset']: r for r in csv.DictReader(open('purchase-FAKE.csv'))}[asset]
seals = {r['seal_id']: r for r in csv.DictReader(open('seal-log-FAKE.csv'))}
ins = json.load(open('inspection-FAKE.json'))[asset]
checks = []
checks.append(('bought from an authorized reseller', po['authorized_reseller'] == 'yes'))
checks.append(('label serial matches the purchase order', ins['label_serial'] == po['serial']))
checks.append(('serial the device reports matches the label', ins['reported_serial'] == ins['label_serial']))
seal = seals.get(ins['seal_id'])
checks.append(('seal %s is in the seal log for this asset' % ins['seal_id'], bool(seal) and seal['asset'] == asset))
checks.append(('seal is intact', ins['seal_state'] == 'intact'))
status = subprocess.run(['gpg', '--batch', '--status-fd', '1', '--verify', manifest + '.asc', manifest],
                        capture_output=True, text=True).stdout.split('\n')
signer = [line.split()[2] for line in status if line.startswith('[GNUPG:] VALIDSIG')]
pinned = open('vendor-key.fpr').read().strip()
checks.append(('manifest signature is good and made by the pinned vendor key', signer == [pinned]))
listed = {line.split()[0] for line in open(manifest) if line.strip()}
running = hashlib.sha256(open(ins['image'], 'rb').read()).hexdigest()
checks.append(('running image is listed in the signed manifest', running in listed))
for name, ok in checks:
    print('%-4s %s' % ('PASS' if ok else 'FAIL', name))
print('%s: %s' % (asset, 'ACCEPT' if all(ok for _, ok in checks) else 'QUARANTINE'))
EOF
# Check switch cs-sw-01
python3 check_switch.py cs-sw-01
# Check switch cs-sw-02
python3 check_switch.py cs-sw-02
)
```
```text
PASS bought from an authorized reseller
PASS label serial matches the purchase order
PASS serial the device reports matches the label
PASS seal S-4411 is in the seal log for this asset
PASS seal is intact
PASS manifest signature is good and made by the pinned vendor key
PASS running image is listed in the signed manifest
cs-sw-01: ACCEPT
FAIL bought from an authorized reseller
PASS label serial matches the purchase order
FAIL serial the device reports matches the label
PASS seal S-4427 is in the seal log for this asset
FAIL seal is intact
PASS manifest signature is good and made by the pinned vendor key
FAIL running image is listed in the signed manifest
cs-sw-02: QUARANTINE
```

The original switch passes all seven checks. The replacement fails four: a broker that is not an authorized reseller, a reported serial that does not match the label, a seal showing VOID, and a running image missing from the signed manifest. Any one could have an innocent explanation; four together mean quarantine. Pull it, use a spare from an authorized reseller, and ask polar-vendor, under the contract from [Vendors and contracts](../27_Governance_risk_and_compliance/27-03_vendor-risk.md) (Lesson 27.3), where it came from.

### Check your understanding

4. In the second boot check run, the edited event log showed only known-good digests. Explain to a colleague why the verifier still rejected it.
5. A developer wants the verifier to reuse one nonce to save effort. Explain why it must be fresh for every quote.
6. A colleague accepted the replacement switch because the serial on its sticker matches the order. Explain why that check proves little and what would prove more.

## Common mistakes

**Comparing secrets with `==`.** An early-exit comparison leaks how much of a guess is right. Use `hmac.compare_digest` or your platform's constant-time function for tokens, MACs and PINs.

**Trusting the event log.** The log is a plain file. Trust it only after it replays to PCR values in a quote you verified with your own fresh nonce.

**Treating a software TPM as a root of trust.** The software TPM, `swtpm`, runs the real commands but keeps its secrets in a folder. Use it to learn and test, never to protect anything.

**Accepting a vendor's statement as an inspection.** "Debug ports are disabled" is a claim until someone checks a sample. Record which is which.

## Try it

This exercise takes about 25 minutes. Parts 1 and 3 run in `~/mBlab/hw` and Part 2 in `~/mBlab/hw/sw`; Parts 4 and 5 are short written answers. The parts reuse the files the worked examples made. If one is missing (for example `No such file or directory: 'audit_debug.py'`), rerun the worked examples' **Linux** blocks in order, then come back. Every block in this exercise is safe to run again. Write your answers down before you read Check your answers.

**Part 1: Audit a replacement panel's record**

Purpose: read `audit_debug.py` verdicts on a record that says nothing about where it came from.

Do: Polar ships a replacement HMI panel, cs-hmi-02, with a record that documents nothing about where its details came from. Audit it, then decide whether it may be installed.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the hardware lab folder ~/mBlab/hw
cd ~/mBlab/hw
# Write the second set of FAKE inspection records
cat > devices2-FAKE.json <<'EOF'
{"note": "Replacement HMI panel shipped by polar-vendor, May 2027 (FAKE)",
 "devices": [
  {"id": "cs-hmi-02", "kind": "chiller HMI panel", "jtag": "open", "uart": "login required",
   "readout_protection": false, "source": "not documented"}
 ]}
EOF
# Audit the second set
python3 audit_debug.py devices2-FAKE.json
)
```
```text
cs-hmi-02         chiller HMI panel   FAIL
    FAIL jtag is open (policy: disabled or locked)
    FAIL flash readout protection is off (firmware and keys can be copied)
    NOTE not checked on the bench (source: not documented)
```

Expected: cs-hmi-02 comes out FAIL with two FAIL lines (JTAG open, flash readout protection off) and a NOTE that the record was not checked on the bench. Its console needs a login, so no uart line appears.

If it differs: `No such file or directory` means you are not in `~/mBlab/hw` or skipped the debug-interface worked example: rerun it. A traceback naming JSON means the heredoc was pasted only in part: paste the whole block again.

**Part 2: Check the switch against an emailed manifest**

Purpose: see why a signature must cover the exact file whose list you trust.

Do: Polar emails an "updated manifest" that adds a line for the replacement switch's image, together with the original signature file. The block copies the signed manifest to `manifest-vendor-email.txt`, appends the new line to the copy (the original stays untouched) and checks cs-sw-02 against the copy. Each run starts from a fresh copy, so running it twice is safe.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the switch lab folder ~/mBlab/hw/sw
cd ~/mBlab/hw/sw
# Use the throwaway FAKE keyring
export GNUPGHOME=~/mBlab/hw/sw/gnupg-FAKE
# Stop gpg's background agent when the block ends
trap 'gpgconf --kill all 2>/dev/null || true' EXIT
# Copy the signed manifest to the one in the vendor's email
cp manifest-FAKE.txt manifest-vendor-email.txt
# Copy its signature with it
cp manifest-FAKE.txt.asc manifest-vendor-email.txt.asc
# Add cs-sw-02's image digest to the emailed manifest under a new name (sed renames the file), after it was signed
sha256sum images/cs-sw-02.bin | sed 's#images/cs-sw-02.bin#fks-9.2.1-FAKE-r2.bin#' >> manifest-vendor-email.txt
# Check cs-sw-02 against the emailed manifest
python3 check_switch.py cs-sw-02 manifest-vendor-email.txt
)
```
```text
FAIL bought from an authorized reseller
PASS label serial matches the purchase order
FAIL serial the device reports matches the label
PASS seal S-4427 is in the seal log for this asset
FAIL seal is intact
FAIL manifest signature is good and made by the pinned vendor key
PASS running image is listed in the signed manifest
cs-sw-02: QUARANTINE
```

Expected: the signature check now FAILS, the listing check PASSES, and the verdict is still QUARANTINE.

If it differs: `No such file or directory` errors mean `sw/` or its keyring is missing: rerun the replacement-switch worked example, which recreates the records, the FAKE keyring and the signature.

**Part 3: Attest a workstation with a changed kernel**

Purpose: read a verifier report in which the log is honest but a component changed.

Do: The engineering workstation boots with a changed kernel. Run the attestation on ports 2325 and 2326 and the verifier on the new event log.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the hardware lab folder ~/mBlab/hw
cd ~/mBlab/hw
# Copy boot1 to a fresh boot3
rm -rf boot3 && cp -r boot1 boot3
# Replace boot3's kernel with a FAKE one that loads an extra driver
printf 'FAKE kernel nsb-os 5.0, loads an extra driver\n' > boot3/nsb-os-5.0.img
# Make a new FAKE nonce in hex
NONCE=$(python3 -c 'print(b"NSB FAKE nonce 0514-3".hex())')
# Attest boot3 with a software TPM on port 2325
./attest.sh boot3 2325 "$NONCE"
# Verify boot3's report
python3 verify_boot.py boot3 reference-FAKE.json
# Count listeners still open on the two swtpm ports (0 means the TPM stopped; || true keeps a count of 0 from stopping the block)
echo "listeners left on 2325-2326: $(ss -ltnH | awk '{print $4}' | grep -cE ':232[56]$' || true)"
)
```
```text
measured boot: 3 components extended into PCRs 0,4
quote: rc 0
checkquote with the verifier's nonce: rc 0
checkquote with yesterday's nonce: rc 1
quoted PCR values read: 2
PCR 0: quoted 16c14d4c41bb8b39..., log replays to 16c14d4c41bb8b39... MATCH
PCR 4: quoted f6232c51a1c08f0b..., log replays to f6232c51a1c08f0b... MATCH
events: 3, quote check rc 0
PROBLEM event 3: nsb-os-5.0.img digest differs from the reference
VERDICT: NOT TRUSTED
listeners left on 2325-2326: 0
```

Expected: both PCRs MATCH, one PROBLEM line names `nsb-os-5.0.img`, the verdict is NOT TRUSTED, and no listeners are left on 2325-2326.

If it differs: `attest.sh: swtpm is missing` or `attest.sh: tpm2_pcrextend is missing` means the tools are not installed: use the install command under A root of trust you can question (WSL2 only); if you cannot install, answer from the worked example's output instead. `port 2325 or 2326 is busy: stop the old swtpm first` means something already listens there: see Only if something went wrong below. A `quote: rc` other than 0 means the TPM step failed: run the block once more, and if it fails again, rerun the first attestation worked example to check your tools.

**Part 4: Write the receiving decision**

Purpose: turn check results into a decision someone can act on.

Do: In four or five sentences, write Joe's note to Pat on cs-sw-02, using the outputs of the replacement-switch worked example and Part 2. State the decision first (accept or quarantine), list each failed check with the value that failed, say what happens to the switch now and what you ask polar-vendor.

Expected: a decision in the first sentence, four failed checks with their evidence, and a next step with an owner.

If it differs: if your note names fewer than four failed checks, compare it with the FAIL lines of cs-sw-02 in the worked example.

**Part 5: Answer a question about the door controller**

Purpose: connect the timing fix to the debug-interface audit.

Do: Pat writes: "The vendor switched the token check to `hmac.compare_digest`. Is cs-door-01 safe to keep in service now?" Reply in three or four sentences, citing the audit output.

Expected: a direct answer, the three FAIL lines for cs-door-01 as evidence, and what must change before the answer is yes.

If it differs: if you answered yes, reread the paragraph after the debug-interface output.

**Only if something went wrong**

Every swtpm this lesson starts runs under `timeout 120`, so one left behind by an interrupted run stops by itself within two minutes. To see whether any of the lesson's ports 2321 to 2326 is still in use:

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# List listeners on ports 2321 to 2326 (grep -E), or say none is in use
ss -ltnH | awk '{print $4}' | grep -E ':232[1-6]$' || echo "none of ports 2321 to 2326 is in use"
)
```
```text
none of ports 2321 to 2326 is in use
```

If a port is still listed after two minutes, something other than this lesson holds it. Leave it alone and run Part 3 on another free pair instead, by changing `2325` to `2327` in its `./attest.sh` line.

## Summary

- A side-channel attack recovers secrets from how a system behaves while it computes (time, power, electromagnetic emissions) rather than from its outputs.
- An early-exit comparison leaks how many leading bytes are right; `hmac.compare_digest` removes the difference. EUCLEAK was a non-constant-time operation inside a secure element.
- Power analysis and fault injection need physical access and equipment; defenses are constant-time and masked designs, evaluated chips, custody of devices and fast revocation.
- Debug interfaces such as JTAG and UART should be disabled or locked in production, and a vendor's claim is not an inspection.
- Measured Boot extends each component's digest into a PCR; a quote signs the PCRs and the verifier's fresh nonce, and the event log is trusted only if it replays to the quoted values.
- Counterfeit devices defeat their own integrity checks. Buy through authorized channels and check serials, logged tamper-evident seals and code signing against a pinned vendor key.

### Key terms

- **Side-channel attack:** an attack that recovers secrets from how a system behaves while it computes, such as time taken, power drawn or electromagnetic emissions, instead of from its inputs and outputs.
- **Timing attack:** a side-channel attack that measures how long operations take, such as a comparison that stops at the first wrong byte.
- **Power analysis:** recovering secrets by measuring a device's power consumption while it computes, from a single trace or statistically across many.
- **Fault injection:** deliberately disturbing a running chip, for example with a voltage or clock glitch, an electromagnetic pulse or a laser, so that it skips an instruction or computes a wrong result.
- **Debug interface:** a hardware port used to test and program a device, such as JTAG or a UART console, that often gives direct control of the processor and memory.
- **Hardware root of trust:** a component built into the hardware that the rest of a system's security checks depend on and that nothing below it can check.
- **Counterfeit component:** a part or device sold as a genuine product from a manufacturer that did not make or authorize it.
- **Tamper-evident seal:** a label or closure that cannot be removed without visible damage, so that opening a device leaves evidence.
- **Code signing:** signing software or firmware with the publisher's private key so that anyone can check, with the public key, who published it and that it was not changed.

## Check your answers

1. **The time it takes depends on the secret.** A guess with 24 right bytes took more than 1.5 times as long as one wrong at byte 1. Timing many guesses lets an attacker find the token byte by byte, in at most 256 tries per byte instead of guessing all 32 bytes at once.
2. **Designer: constant-time code, masking or glitch sensors. Buyer: chips evaluated against physical attacks and a vendor who can explain how flaws get fixed. Carrier: keep custody, report and revoke a lost device fast, keep a spare.** Yubico's EUCLEAK advice was in the last group, because the keys could not be patched.
3. **Its record is a vendor statement, not an inspection.** The audit cannot tell a true claim from a false one, so it reports the gap instead of passing the device silently. Bench-check a sample if the device matters.
4. **The edited log no longer replayed to the quoted PCR 4.** The TPM extended the real boot loader's digest, and the quote signed that value. Changing the log changes the replay, not the PCR, so the mismatch exposed the edit.
5. **So an old quote cannot be replayed.** A quote recorded from a healthy boot would otherwise pass forever. In the lab, the quote checked with yesterday's nonce failed (rc 1).
6. **Labels are the easiest part to fake.** The serial the device itself reports was different, and the seal, the seller and the image also failed. Check what the device says about itself, not only what is printed on it.

**Try it answers.**

1. The run printed `cs-hmi-02 chiller HMI panel FAIL` with `FAIL jtag is open`, `FAIL flash readout protection is off` and `NOTE not checked on the bench (source: not documented)`. **Do not install it yet.** Its console needs a login, which is the only thing it gets right; ask polar-vendor for the production debug settings in writing and bench-check it.
2. The run printed `FAIL manifest signature is good and made by the pinned vendor key` and `PASS running image is listed in the signed manifest`, and `cs-sw-02: QUARANTINE`. **The added line broke the signature.** The image is "listed" only because someone added it after signing, so the listing check alone would have been fooled. Check the signature first, then trust what the file lists.
3. Look for `PROBLEM event 3: nsb-os-5.0.img digest differs from the reference` and `VERDICT: NOT TRUSTED`, with both PCRs matching the log. **The log is honest, and it shows the kernel changed.** That may be an approved update; if so, the reference is updated through change control, never by trusting the new digest because it showed up.
4. **Quarantine cs-sw-02.** A good note: "cs-sw-02, the replacement shipped on May 12, is quarantined. It failed four of seven receiving checks: it was bought from QuickParts Broker (FAKE), not an authorized reseller; the device reports serial FKS2019X9921 while its label and the purchase order say FKS2027A0177; seal S-4427 shows the VOID pattern; and its running image is not in the vendor's signed manifest (the emailed manifest that lists it fails the signature check). Kofi's team will pull it and install a spare bought from an authorized reseller, and I have asked polar-vendor, under our contract, where this unit came from." Decision first, evidence for each failed check, an owner for the next step.
5. **No.** The constant-time check stops only an attacker who times guesses. The audit failed cs-door-01 three ways: JTAG open, a root shell on the UART console with no password, and flash readout protection off, so anyone who opens the cover can copy the firmware and the token in it. Before the answer is yes, the vendor must disable or lock JTAG and the console and turn readout protection on, and Joe must confirm that on the bench.

## Sources and further reading

Sources checked November 8 and November 14, 2026 (UTC) and rechecked November 20, 2026 (Module B review; two moved links updated). Northstar, the Cold Store, Polar Facilities and every device, record and key in the labs are made-up teaching data.

- Yubico, [Security Advisory YSA-2024-03: Infineon ECDSA Private Key Recovery](https://www.yubico.com/support/security-advisories/ysa-2024-03/) (published September 3, 2024): affected YubiKey and YubiHSM versions, CVSS 4.9, the attacker requirements (physical possession, specialized equipment, account knowledge), the timeline (reported April 19, 2024; YubiKey 5.7 on May 21, 2024), no firmware updates for YubiKeys, and the advice to keep using the keys, keep custody and deregister lost ones.
- NinjaLab (Thomas Roche), [EUCLEAK](https://ninjalab.io/eucleak/) and the [full write-up, PDF](https://ninjalab.io/wp-content/uploads/2024/10/20241022_eucleak.pdf) (version 1.0 September 3, 2024; version 1.1 October 22, 2024): the non-constant-time modular inversion (Extended Euclidean Algorithm), electromagnetic acquisitions on an opened key in a few minutes, a setup of about 10,000 euros, about 24 hours of offline analysis, 14 years and about 80 highest-level Common Criteria evaluations, CVE-2024-45678.
- F-Secure Consulting (Dmitry Janushkevich), [The Fake Cisco: Hunting for backdoors in Counterfeit Cisco devices](https://www.erai.com/CustomUploads/ca/wp/2020-07-the-fake-cisco.pdf) (version 1.0, July 2020; read from the copy hosted by ERAI because WithSecure's [original page](https://labs.withsecure.com/publications/the-fake-cisco) now redirects to its research hub): the failed Catalyst 2960-X switches, the physical differences, the boot-time authentication bypasses and the "no backdoors" conclusion.
- Help Net Security, [Investigation highlights the dangers of using counterfeit Cisco switches](https://www.helpnetsecurity.com/2020/07/15/counterfeit-cisco-switches/) (July 15, 2020): F-Secure's recommendations (approved sellers, procurement processes, current vendor software, physical checks).
- Linux kernel documentation, [TPM Security](https://docs.kernel.org/security/tpm/tpm-security.html) (source text read January 2, 2027): an attacker on the bus of a discrete TPM can replace PCR extends, or reset the TPM and send their own measurements.
- tpm2-tools, [tpm2_checkquote](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_checkquote.1/): what the check verifies (signature, qualifying data used as a nonce against replay, PCR values).
- IEEE, [IEEE 1149.1-2013: IEEE Standard for Test Access Port and Boundary-Scan Architecture](https://standards.ieee.org/ieee/1149.1/4484/): the standard behind JTAG, a test access port and boundary scan for chips and boards.
- SEGGER Knowledge Base, [Target Interface SWD](https://kb.segger.com/SWD): Serial Wire Debug is ARM's two-pin debug interface (a clock and one data pin) that replaces the five-pin JTAG interface.
- tpm2-tools, [tpm2_pcrreset](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_pcrreset.1/): PCRs 0 to 15 are not resettable; at the operating system's locality PCR 23, and on some TPMs PCR 16, can be reset.
- tpm2-tools, [tpm2_createak](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_createak.1/): the attestation key is created under the endorsement hierarchy with the endorsement key as its parent.
- Trusted Computing Group, [TCG EK Credential Profile for TPM Family 2.0](https://www.trustedcomputinggroup.org/resources/documents/http-trustedcomputinggroup-org-wp-content-uploads-tcg-ek-credential-profile): the format of the endorsement key credential (certificate).
- Trusted Computing Group, [TCG PC Client Specific Platform Firmware Profile Specification](https://trustedcomputinggroup.org/resource/pc-client-specific-platform-firmware-profile-specification/) (version 1.06 revision 52), summarized in the UAPI Group's [Linux TPM PCR Registry](https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/): PCR 0 holds core firmware code, PCR 4 the boot loader, and GRUB measures the kernel it reads into PCR 9.
- GnuPG, [doc/DETAILS](https://github.com/gpg/gnupg/blob/master/doc/DETAILS): the VALIDSIG status line, whose first field is the signing key's fingerprint and whose optional last field is the primary key's.
- Python documentation, [hmac.compare_digest](https://docs.python.org/3/library/hmac.html): `compare_digest` avoids content-based short-circuiting to prevent timing analysis; different lengths can still reveal the lengths, not the values.

---

Previous: [Physical security and telecom dependencies](B-04_physical-security.md) (Lesson B.4)

[Elective B overview](00_Module_overview.md)

Next: [Fab and OT security: tools, vendors and Modbus detection](B-06_fab-security.md) (Lesson B.6)
