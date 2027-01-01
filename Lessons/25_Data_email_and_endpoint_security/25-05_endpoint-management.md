# Lesson 25.5: Endpoint management and remote work

Module 25: Data, email and endpoint security · about 85 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On Saturday, February 25, 2017, someone broke into a car parked in a public lot and took a MacBook that a Rhode Island Hospital employee used for work. It was never recovered. The employee's work email may have been cached on its disk, with patient names, medical record numbers, partial addresses and medication names. The laptop was not encrypted. The breach covered 20,431 people.

In 2020 Lifespan Health System Affiliated Covered Entity, the Rhode Island health system the hospital belongs to, agreed to pay the US Department of Health and Human Services $1,040,000. The resolution agreement says Lifespan had no policies to encrypt all devices used for work and no policies to track or inventory all devices that reach its network or hold patient data. The corrective action plan made Lifespan count every covered device and report which ones were encrypted within 90 days, and deploy a mobile device management solution within 120 days.

No exploit was needed. A device left the building, and the organization could not say whether it was encrypted or how many such devices it had. This lesson is about knowing that before the car window breaks.

On January 6, 2027, Pat Walsh (`pwalsh`) asks which of the team's laptops and phones may open Dana's (`dana`) research share, what the organization can and cannot see on Dana's personal phone, and what happens the next time someone loses a device.

## Before you start

- Recall Full-disk encryption (FDE) from [Encryption at rest and in transit](../09_Cryptography_and_PKI/09-07_data-encryption.md) (Lesson 9.7), Conditional access from [Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7), and Managed device and ZTNA from [Trust zones and management paths](../13_Security_architecture_and_resilience/13-02_trust-zones.md) (Lesson 13.2).
- VPN comes from [VPNs and tunnels](../06_Network_defenses/06-03_vpns.md) (Lesson 6.3) and EDR from [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3).
- Work in WSL2 Ubuntu 24.04 (or another Ubuntu 24.04 system) as an ordinary user. Nothing needs installing: Python 3, `hostnamectl`, `lsblk` and `aa-status` are already present on Ubuntu. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3; the outputs below were confirmed there on November 13, 2026. `posture.py` reads the version number from Ubuntu's name, so on another distribution the evaluator records the OS as unknown.

The devices, users' phones and requests are made up and labeled FAKE. The compliance evaluator, access rules and wipe model implement stated subsets of the documentation they cite. They are teaching models, not an MDM. One device in the lab is real: the machine you run it on.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain what an MDM can see and do on a corporate device, a personal device with a work profile, and a personal device with only managed apps.
- Evaluate devices against a stated compliance policy, including unknown and stale facts, and feed the result into an access decision.
- Choose between a selective wipe, a retire and a full wipe for a given device, and say what each leaves behind.
- Run a lost-device response with dated steps and explain why encryption matters more than the wipe.

## MDM and device compliance

### The problem

The team uses five devices that the organization knows about: three corporate laptops, a corporate iPhone and Dana's own Android phone. Pat wants research data opened only on devices that are encrypted, locked when idle, patched and watched. A login says nothing about the device.

### What an MDM is

**Mobile device management (MDM)** is software that enrolls devices with an organization's management service so it can push settings, apps and certificates, read the device's state, and send remote actions such as lock or wipe. Despite the name it covers laptops too: Microsoft Intune's compliance documentation has columns for Windows, macOS and Linux beside iOS and Android. NIST SP 800-124r2 uses the broader term enterprise mobility management (EMM) and notes that an EMM can deny a device access to enterprise data while it is in an insecure state.

How much an MDM sees depends on who owns the device and how it was enrolled. Microsoft's page for device users spells it out for Intune:

- Always visible: device owner, name, serial number, model, manufacturer, OS version and IMEI (the phone's hardware identity number).
- Corporate devices: all installed apps and the full phone number (on a corporate Android device with a work profile, only the apps in the work profile and the last four digits) and, for a lost device, its location. On corporate Windows devices, admins can also query processes, registry entries, event logs and file names.
- Personal devices: the managed (work) apps, the last four digits of the phone number and no location. Microsoft adds that some configurations let an organization see more than the managed app inventory on a personal device.
- Never visible on an enrolled device: call and browsing history, email and text messages, contacts, calendar, passwords, photos, and the content of documents the user created.

Phones add enrollment types built for personal ownership. Apple's User Enrollment applies only a limited set of payloads (packages of settings) and restrictions, never manages the user's personal account, and cryptographically separates managed data, which belongs to a Managed Apple Account. Intune's page for it adds that it stores work data on a separate volume and does not collect the UDID (Apple's unique device identifier), serial number, IMEI or phone number, nor apps outside the managed volume. The admin actions listed are retire, delete, remote lock and sync. Android Enterprise's work profile is a separate container on the phone: IT manages the work apps and data in it and can wipe it alone, and Google states that app use in the personal profile stays private.

Apple's Declarative Device Management changes how state reaches the server: the device works toward a declared state on its own and reports status changes without constant polling, with a full report every 24 hours. Either way, an MDM's picture is only as fresh as the last report.

### Device compliance

**Device compliance** is whether a device currently meets the organization's stated security rules, as reported through its management service. It is a fact that access decisions can use: a managed device, in the sense of [Trust zones and management paths](../13_Security_architecture_and_resilience/13-02_trust-zones.md) (Lesson 13.2), is one that is enrolled, meets policy and reports its health.

Intune's documentation shows the moving parts that matter for any product:

- Compliance policies are platform-specific rules, such as a minimum OS version, not being jailbroken or rooted (modified to remove the platform's built-in restrictions, which also removes some of its protections), or a threat level. Jailbreak and root detection apply to iOS and Android; for Windows, macOS and Linux the documentation marks it not applicable.
- A tenant-wide setting decides what a device with no policy is. The default is Compliant. Microsoft says to change it to Not compliant when you use conditional access, so only confirmed devices get in.
- A device must report within a validity period, 30 days by default (1 to 120), or it is treated as noncompliant. Each report is a check-in: the device contacts the management service, sends its current state and picks up any waiting commands. A device that stops checking in does not stay healthy forever.
- Noncompliance can trigger actions: mark noncompliant, email the user, remote lock or retire after some time.

Compliance then feeds conditional access, the live per-request decision from [Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7). In Intune's terms, a policy with "Require device to be marked as compliant" grants or blocks access to email and other resources on that status.

### Worked example: evaluate the fleet

`comply.py` checks a stated subset: OS at or above a minimum, encryption on, screen lock at most 15 minutes, firewall and EDR on (desktops only), last check-in within 30 days, and not jailbroken or rooted (phones only). A value nobody reported counts as a failure. The minimums are this lab's policy, not vendor advice.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m25lab/endpoint if it is not there yet and work in it
mkdir -p ~/m25lab/endpoint && cd ~/m25lab/endpoint
# Write policy.json: the lab's compliance policy (date, minimum OS versions, lock time; unknown values fail)
cat > policy.json <<'EOF'
{"as_of": "2027-01-06T12:00:00Z", "validity_days": 30, "max_lock_minutes": 15, "unknown": "fail",
 "min_os": {"windows": "10.0.26100", "macos": "15.0", "ios": "18.0", "android": "15", "ubuntu": "24.04"}}
EOF
# Write devices.json: the FAKE device inventory with each device's reported facts
cat > devices.json <<'EOF'
[
 {"id": "NS-LT-014", "owner": "dana", "ownership": "corporate", "enrollment": "full", "platform": "windows", "os": "10.0.26100",
  "encrypted": true, "lock_minutes": 5, "firewall": true, "edr": true, "last_checkin": "2027-01-06T07:55:00Z", "jailbroken": null},
 {"id": "NS-LT-022", "owner": "jlee", "ownership": "corporate", "enrollment": "full", "platform": "macos", "os": "15.6",
  "encrypted": false, "lock_minutes": 10, "firewall": true, "edr": true, "last_checkin": "2027-01-06T09:12:00Z", "jailbroken": null},
 {"id": "NS-LT-031", "owner": "jdoe", "ownership": "corporate", "enrollment": "full", "platform": "windows", "os": "10.0.22631",
  "encrypted": true, "lock_minutes": 5, "firewall": true, "edr": true, "last_checkin": "2026-12-02T16:40:00Z", "jailbroken": null},
 {"id": "NS-PH-019", "owner": "jlee", "ownership": "corporate", "enrollment": "full", "platform": "ios", "os": "18.2",
  "encrypted": true, "lock_minutes": 2, "firewall": null, "edr": null, "last_checkin": "2027-01-06T10:30:00Z", "jailbroken": false},
 {"id": "NS-BY-002", "owner": "dana", "ownership": "personal", "enrollment": "work profile", "platform": "android", "os": "15",
  "encrypted": true, "lock_minutes": 1, "firewall": null, "edr": null, "last_checkin": "2027-01-06T11:02:00Z", "jailbroken": false}
]
EOF
# Write comply.py: judges each device against the policy and saves the verdicts to compliance.json
cat > comply.py <<'EOF'
"""Teaching compliance evaluator. Stated subset: OS minimum, encryption, screen lock, firewall, EDR present,
last check-in age and the jailbreak/root flag. Not an MDM. FAKE inventory, labeled lab policy values."""
import datetime as dt, json, sys
pol = json.load(open(sys.argv[1]))
as_of = dt.datetime.fromisoformat(pol['as_of'].replace('Z', '+00:00'))
DESKTOP, MOBILE = {'windows', 'macos', 'ubuntu'}, {'ios', 'android'}
ver = lambda s: tuple(int(x) for x in s.split('.'))

def check(d):
    p, fails = d['platform'], []
    def rule(name, applies, value, ok):
        if not applies: return
        if value is None:
            if pol['unknown'] == 'fail': fails.append(name + '=unknown')
        elif not ok(value): fails.append('%s=%s' % (name, str(value).lower() if isinstance(value, bool) else value))
    rule('os', True, d['os'], lambda v: ver(v) >= ver(pol['min_os'][p]))
    rule('encrypted', True, d['encrypted'], lambda v: v is True)
    rule('lock_minutes', True, d['lock_minutes'], lambda v: v <= pol['max_lock_minutes'])
    rule('firewall', p in DESKTOP, d['firewall'], lambda v: v is True)
    rule('edr', p in DESKTOP, d['edr'], lambda v: v is True)
    age = None
    if d['last_checkin']:
        age = (as_of - dt.datetime.fromisoformat(d['last_checkin'].replace('Z', '+00:00'))).days
    rule('checkin_days', True, age, lambda v: v <= pol['validity_days'])
    rule('jailbroken', p in MOBILE, d['jailbroken'], lambda v: v is False)
    return fails

results = {}
for f in sys.argv[2:]:
    for d in json.load(open(f)):
        fails = check(d)
        results[d['id']] = 'compliant' if not fails else 'noncompliant'
        print(('%-10s %-6s %-9s %-8s %-11s %-12s %s' % (d['id'], d['owner'], d['ownership'], d['platform'], d['os'],
              results[d['id']].upper(), ' '.join(fails))).rstrip())
json.dump(results, open('compliance.json', 'w'), indent=1)
EOF
# Print the policy's as_of date (read from policy.json by a one-line Python) and how unknown values count
echo "policy as of $(python3 -c 'import json; print(json.load(open("policy.json"))["as_of"])'), unknown values: fail"
# Judge every device in the inventory
python3 comply.py policy.json devices.json
)
```
```text
policy as of 2027-01-06T12:00:00Z, unknown values: fail
NS-LT-014  dana   corporate windows  10.0.26100  COMPLIANT
NS-LT-022  jlee   corporate macos    15.6        NONCOMPLIANT encrypted=false
NS-LT-031  jdoe   corporate windows  10.0.22631  NONCOMPLIANT os=10.0.22631 checkin_days=34
NS-PH-019  jlee   corporate ios      18.2        COMPLIANT
NS-BY-002  dana   personal  android  15          COMPLIANT
```

- NS-LT-014, Dana's laptop, passes every rule.
- NS-LT-022, Jordan Lee's (`jlee`) Mac, meets the lab's OS minimum but is not encrypted. That is the Lifespan laptop.
- NS-LT-031, Joe Doe's (`jdoe`) corporate laptop, fails twice. It runs Windows 11 Enterprise 23H2 (build 22631), and Microsoft's Windows 11 Enterprise and Education lifecycle page lists the end of servicing for 23H2 as November 10, 2026, so it gets no more security updates. The date depends on the edition: Home and Pro 23H2 ended a year earlier, on November 11, 2025. The lab's minimum, build 26100, is version 24H2, which Microsoft services for Enterprise and Education until October 12, 2027. Its last check-in was 34 days before the evaluation: from December 2 at 16:40 to January 6 at 12:00 is 34 days, 19 hours and 20 minutes, and the script counts whole days only. That is past the 30-day validity period. Its report may be true, but it is old.
- The two phones pass, but only because the policy's minimum is a major version. NS-PH-019 runs iOS 18.2, and Apple released iOS 18.7.13 on December 21, 2026, so it is many security fixes behind and still counts as compliant. The next step catches it. The firewall and EDR rules do not apply to phones, and jailbreak does.

How `comply.py` works: `rule()` takes a rule name, whether the rule applies to this platform, the reported value and a test. A `lambda` is a one-line function without a name, so `lambda v: v is True` is a test that answers True or False for a value `v`. A value of `None` (JSON `null`) means nobody reported it, and with `"unknown": "fail"` it is recorded as `name=unknown`. One shortcut to know before you copy this code: it fails unknowns only when that setting is exactly `fail`, so any other text, even a typo such as `Fail`, quietly lets them pass. A real evaluator should fail unless passing was chosen on purpose, for example by testing `!= 'pass'`. The check-in age is the difference between two times, and `.days` keeps whole days only. Each run also writes every verdict to `compliance.json`, replacing the previous file; `access.py` in the next example reads it.

The OS rule compares each device with the lab's minimum versions, nothing more. A real policy also checks the patch level: by November 9, 2026 Apple had released macOS Sequoia 15.8.3, so Jordan's 15.6 would be many fixes behind.

### Raise the minimum to a patch level

Try the stricter minimum on a copy of the policy, so that the policy the later parts use stays as it is:

**Linux**

```bash
# Run the block in a subshell: its settings and cd end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m25lab/endpoint
# Copy the policy with iOS 18.7.13 as the lowest iOS version, in place of 18.0
sed 's/"ios": "18.0"/"ios": "18.7.13"/' policy.json > policy-patch.json
# Judge every device by the stricter copy
python3 comply.py policy-patch.json devices.json
# Judge them by the original policy again, so compliance.json holds the verdicts the next part reads
python3 comply.py policy.json devices.json > /dev/null
)
```
```text
NS-LT-014  dana   corporate windows  10.0.26100  COMPLIANT
NS-LT-022  jlee   corporate macos    15.6        NONCOMPLIANT encrypted=false
NS-LT-031  jdoe   corporate windows  10.0.22631  NONCOMPLIANT os=10.0.22631 checkin_days=34
NS-PH-019  jlee   corporate ios      18.2        NONCOMPLIANT os=18.2
NS-BY-002  dana   personal  android  15          COMPLIANT
```

One verdict changed: the phone on 18.2 now fails. One number is still not enough. A phone on the first release of iOS 26 or 27 would pass, because 26.0 is higher than 18.7.13, although Apple has fixed many flaws in those versions since. So a real policy sets a lowest patch for each major version it allows, or a date after which the last update must fall. Someone also has to raise the number after every Apple release, or it goes stale as this lab's 18.0 did.

### Worked example: this machine's real posture

`posture.py` reads facts from the machine you are on, without root: the OS and kernel from `hostnamectl --json=short` (it never prints the host name, machine ID or serial), encrypted block devices from `lsblk`, AppArmor from `aa-status --enabled` and whether the current apt log holds any package run. Then the same policy judges it, and `access.py` turns compliance into access decisions for the research share. In `posture.py`, `subprocess.run` runs each command and captures its printed text and its exit status (`returncode`); for AppArmor the script uses the exit status alone. `access.py` reads the verdicts that `comply.py` wrote to `compliance.json` and treats a device missing from that file as not enrolled.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/endpoint
# Write posture.py: reads this Linux machine's real posture facts without root and saves them to this-machine.json
cat > posture.py <<'EOF'
"""Read this Linux machine's real posture facts (no root). Prints only fields that do not identify the machine."""
import json, re, subprocess
run = lambda c: subprocess.run(c, shell=True, capture_output=True, text=True)
try:
    hc = json.loads(run('hostnamectl --json=short').stdout)      # Hostname, MachineID, BootID, serial: not printed
except ValueError:
    hc = {}                                                      # no systemd, so no JSON
crypt = run('lsblk -rno TYPE').stdout.split().count('crypt')
aa = run('aa-status --enabled').returncode
gs = run('gsettings get org.gnome.desktop.screensaver lock-enabled').stdout.strip()
try:
    hist = [l for l in open('/var/log/apt/history.log') if l.startswith('Start-Date:')]
except OSError:
    hist = []                                                    # not a Debian-family system
print('os_pretty      :', hc.get('OperatingSystemPrettyName', 'unknown'))
print('kernel         :', hc.get('KernelRelease', 'unknown'), '(chassis: %s)' % hc.get('Chassis', 'unknown'))
print('crypt devices  :', crypt)
print('apparmor       :', 'enabled' if aa == 0 else 'not enabled (aa-status --enabled exit %d)' % aa)
print('apt history    :', 'package runs in the current log' if hist else 'none in the current log (rotated, or no apt)')
print('gsettings lock :', gs, '(schema default; no desktop session, so ignored)')
me = {'id': 'THIS-WSL', 'owner': 'you', 'ownership': 'lab', 'enrollment': 'none', 'platform': 'ubuntu',
      'os': (re.findall(r'(\d+\.\d+)', hc.get('OperatingSystemPrettyName', '')) or [None])[0], 'encrypted': crypt > 0,
      'lock_minutes': None, 'firewall': None, 'edr': None, 'last_checkin': None, 'jailbroken': None}
json.dump([me], open('this-machine.json', 'w'), indent=1)
EOF
# Read and print this machine's posture
python3 posture.py
# Print a heading
echo "--- compliance, fake fleet plus this machine"
# Judge the FAKE fleet and this machine together
python3 comply.py policy.json devices.json this-machine.json
# Write access.py: turns the verdicts in compliance.json into GRANT or BLOCK for each access request
cat > access.py <<'EOF'
"""Conditional access decision from compliance results (stated subset). research-share: compliant device
required. mail: compliant device, or an approved app with an app protection policy. Anything else: block."""
import json, sys
comp = json.load(open('compliance.json'))
for r in json.load(open(sys.argv[1])):
    state = comp.get(r['device'], 'not enrolled')
    if state == 'compliant':
        verdict, why = 'GRANT', 'compliant device'
    elif r['app'] == 'mail' and r.get('client') == 'managed-app':
        verdict, why = 'GRANT', 'approved app with app protection (device %s)' % state
    else:
        verdict, why = 'BLOCK', 'device %s' % state
    print('%-5s %-5s %-12s -> %-14s %s' % (verdict, r['user'], r['device'], r['app'], why))
EOF
# Write requests1.json: four requests for the research share, one of them from this machine
cat > requests1.json <<'EOF'
[{"user": "dana", "device": "NS-LT-014", "app": "research-share"},
 {"user": "jlee", "device": "NS-LT-022", "app": "research-share"},
 {"user": "jdoe", "device": "NS-LT-031", "app": "research-share"},
 {"user": "you",  "device": "THIS-WSL",  "app": "research-share"}]
EOF
# Print a heading
echo "--- access decisions, January 6, 2027"
# Decide each request
python3 access.py requests1.json
)
```
```text
os_pretty      : Ubuntu 24.04.5 LTS
kernel         : 6.18.58.1-microsoft-standard-WSL2 (chassis: container)
crypt devices  : 0
apparmor       : not enabled (aa-status --enabled exit 1)
apt history    : package runs in the current log
gsettings lock : true (schema default; no desktop session, so ignored)
--- compliance, fake fleet plus this machine
NS-LT-014  dana   corporate windows  10.0.26100  COMPLIANT
NS-LT-022  jlee   corporate macos    15.6        NONCOMPLIANT encrypted=false
NS-LT-031  jdoe   corporate windows  10.0.22631  NONCOMPLIANT os=10.0.22631 checkin_days=34
NS-PH-019  jlee   corporate ios      18.2        COMPLIANT
NS-BY-002  dana   personal  android  15          COMPLIANT
THIS-WSL   you    lab       ubuntu   24.04       NONCOMPLIANT encrypted=false lock_minutes=unknown firewall=unknown edr=unknown checkin_days=unknown
--- access decisions, January 6, 2027
GRANT dana  NS-LT-014    -> research-share compliant device
BLOCK jlee  NS-LT-022    -> research-share device noncompliant
BLOCK jdoe  NS-LT-031    -> research-share device noncompliant
BLOCK you   THIS-WSL     -> research-share device noncompliant
```

These lines are real, and honest about their limits:

- The OS and kernel are what this distribution reports. The kernel comes from Microsoft for WSL2, not from an Ubuntu package, so `apt` would never patch it.
- `lsblk` sees no crypt device, so the evaluator records `encrypted=false`. That is true only at this layer. WSL2 keeps this Linux disk in a virtual disk file on the Windows drive; if Windows encrypts that drive with BitLocker, the file is protected underneath, and nothing here can see it.
- `gsettings` printed `true` for the screen lock, but there is no desktop session. That is the schema's default value, not a lock, so the script ignores it. The note in brackets on that line is fixed text in `posture.py`: in a desktop session `gsettings` would print your real setting, and the script would still ignore it, because a setting that no agent enforces or reports is not evidence.
- There is no MDM agent, so there is no check-in, firewall report or EDR report. Those are unknown, and unknown fails.
- `hostnamectl` reports the chassis as `container`, with no hardware vendor or model, because WSL2 runs this Ubuntu inside a lightweight virtual machine. The AppArmor line shows exit 1, which the `aa-status` manual page defines as AppArmor not enabled or not loaded: the WSL2 kernel ships with AppArmor switched off. The `--enabled` check answers only on or off; listing which profiles are loaded needs root.
- On a stock Ubuntu desktop or VM the same block reads differently. The chassis is one of the types `hostnamectl`'s manual lists, such as `laptop` or `desktop` on real hardware and `vm` inside a virtual machine. AppArmor is enabled there, so the line should read `enabled`; if it shows exit 4 instead, the `aa-status` manual page says your account could not read AppArmor's control files, and the machine's AppArmor state is unknown to this probe rather than off. If you chose disk encryption when installing Ubuntu, `lsblk` lists a `crypt` device and the encryption rule passes. The kernel comes from an Ubuntu package that `apt` updates. The THIS-WSL row still ends NONCOMPLIANT, because the lock, firewall, EDR and check-in facts stay unknown, so the access decision stays BLOCK.

The access decisions follow: only Dana's compliant laptop reaches the research share.

The picture traces the two worked examples from reported facts through the lab's compliance rules to the access decision.

![How reported facts became access decisions in the worked examples, evaluated on January 6, 2027 at 12:00 UTC with unknown values failing. NS-LT-014, dana's laptop, passed every rule and was granted the research share. NS-LT-022, jlee's Mac, was not encrypted and was blocked. NS-LT-031, jdoe's laptop, ran build 22631 and last checked in 34 days earlier, past the 30-day validity period, and was blocked. THIS-WSL, the machine running the lab, showed no crypt device and had no agent, so lock, firewall, EDR and check-in were unknown, and it was blocked. Rules: OS at or above the lab minimum, encrypted, screen lock at most 15 minutes, firewall and EDR on desktops, check-in within 30 days, not jailbroken on phones. Only a compliant device reaches the research share](assets/25-05-access.svg)

### Optional: check your own Windows PC

These boxes are optional and read-only. They are not part of the lab, and their output is not shown here: what to expect comes from Microsoft's documentation, and your values will differ.

**Windows PowerShell** (optional, read-only)

```powershell
# Show this Windows machine's version properties (read-only)
Get-ComputerInfo -Property "*version"
```

Microsoft's example for this command lists version properties such as `WindowsVersion` and `OsVersion` (its sample shows `OsVersion : 10.0.19043`). Compare your `OsVersion` with the lab's Windows minimum.

**Windows PowerShell** (optional, read-only)

```powershell
# Show Defender Antivirus status, keeping four properties: running mode, antivirus on, real-time protection on, last signature update
Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
```

Microsoft's page lists these among the Defender Antivirus status properties. Antivirus is not EDR, which adds recording and remote response.

**Windows PowerShell** (optional, read-only)

```powershell
# Show BitLocker status for drive C: (run PowerShell as administrator)
manage-bde -status C:
```

Microsoft documents that this reports, per drive, the conversion status, percentage encrypted, encryption method, protection status, lock status and key protectors. Its page does not state the rights it needs; run it from PowerShell opened with Run as administrator. Without a command line, Settings > Privacy & security > Device encryption shows the same answer for Device Encryption; Microsoft says that if the page is missing, the feature is unavailable or you are signed in with a standard account.

### Check your understanding

1. Joe says nothing on his laptop changed, yet it failed with `checkin_days=34`. Explain why a compliance policy treats an old report as a failure.
2. This machine reported `encrypted=false`, yet its files might be encrypted. Explain both halves, and say what that teaches about any agent's view of a device.

## Remote work and personal devices

### The problem

Dana reads research mail on her own Android phone. Joe checks mail from his home PC's browser and his personal iPhone. Jordan travels with their laptop. None of them works from a network the organization controls, and two of the devices belong to the people, not the organization.

### Personal devices: BYOD, work profiles and MAM

**Bring your own device (BYOD)** is a policy that lets people use devices they own for work, under conditions the organization sets. NIST SP 800-46r2 describes tiered remote access as an option an organization may choose, which limits the risk it takes on. In its example, organization-owned devices reach many resources, personal and third-party PCs a limited set, and personal phones and tablets only one or two lower-risk resources such as webmail. Giving Dana's personal phone the research share, as this lab's rules do, is a choice Pat has to make on purpose.

There are two common ways to protect work data on a personal phone:

- Enroll it with a personal enrollment type (Android work profile, Apple User Enrollment). The organization manages a separate work container and sees only what the earlier list allows.
- Do not enroll the device at all and protect the apps. **Mobile application management (MAM)** is managing and protecting an organization's data inside specific apps, without managing the whole device. Intune calls these app protection policies and says they work with or without any MDM. Typical controls are a PIN to open work email, blocking copy and paste from work apps into personal ones, keeping work data in approved apps, encrypting corporate data in the app and refusing to run on jailbroken or rooted devices. The policies do not apply when the same app is used in a personal context.

NIST SP 800-124r2 notes that MAM instead of MDM may address users' privacy concerns about their own devices. MAM has limits that Microsoft states: without enrollment, no apps, certificates, Wi-Fi or VPN settings are pushed to the device; a full wipe and MDM selective wipe need MDM enrollment; and conditional access is needed to make sure only protected apps get in.

### Wipes: what each one removes

**Remote wipe** is a command sent through device management that erases a device, normally back to factory settings, removing personal and organization data alike. **Selective wipe** is removing only the organization's data, apps and settings from a device and leaving personal data in place. Intune has three actions in this family:

- Wipe: a factory reset that removes all personal and organizational data.
- Retire: unenrolls the device and removes managed apps, settings and profiles while keeping personal data. On a personal Android work profile device it removes everything in the work profile.
- App selective wipe: removes company data from managed apps. It happens only when the user next opens the app, and Microsoft says it may take up to 30 minutes after the request.

Every one of them waits for the device. Intune runs Retire at the next check-in, and NIST SP 800-124r2 notes that native remote wipe on iOS and Android requires the device to be powered on and connected to the network, so organizations should not rely on remote wipe as the only protection for sensitive data.

### Worked example: personal devices and wipe choices

`access.py` from the previous section allows mail from a compliant device or through an approved app with app protection, and the research share only from a compliant device. `wipe.py` models Dana's phone and what each action leaves.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/endpoint
# Write requests2.json: four more requests, from a personal device, a home PC, an iPhone app and a laptop
cat > requests2.json <<'EOF'
[{"user": "dana", "device": "NS-BY-002", "app": "research-share"},
 {"user": "jdoe", "device": "JDOE-HOME-PC", "app": "mail", "client": "browser"},
 {"user": "jdoe", "device": "JDOE-IPHONE", "app": "mail", "client": "managed-app"},
 {"user": "jlee", "device": "NS-LT-022", "app": "mail", "client": "managed-app"}]
EOF
# Decide each request
python3 access.py requests2.json
# Write wipe.py: shows what Retire, Wipe and app selective wipe each remove from a FAKE device
cat > wipe.py <<'EOF'
"""What each documented action removes from a FAKE device model. Stated subset of Intune's Retire, Wipe and
app selective wipe pages; real results depend on platform and enrollment type."""
import sys
items = [('personal', 'photos/2026-12-holiday/ (FAKE)'), ('personal', 'messages app history'),
         ('personal', 'personal Gmail account'), ('work', 'work profile: Outlook mailbox cache'),
         ('work', 'work profile: Teams chats'), ('work', 'work profile: Wi-Fi and VPN settings, certificates')]
mam = {'work profile: Outlook mailbox cache', 'work profile: Teams chats'}
actions = {'selective wipe (app data, managed apps only)': lambda w, n: w == 'work' and n in mam,
           'retire (work profile removed)': lambda w, n: w == 'work',
           'wipe (factory reset)': lambda w, n: True}
print('device NS-BY-002 (dana, personal, work profile)')
for a, removes in actions.items():
    gone = [n for w, n in items if removes(w, n)]
    kept = [n for w, n in items if not removes(w, n)]
    print('  %s: removes %d, keeps %d' % (a, len(gone), len(kept)))
    for n in kept: print('      keeps', n)
EOF
# Print what each action removes and keeps
python3 wipe.py
)
```
```text
GRANT dana  NS-BY-002    -> research-share compliant device
BLOCK jdoe  JDOE-HOME-PC -> mail           device not enrolled
GRANT jdoe  JDOE-IPHONE  -> mail           approved app with app protection (device not enrolled)
GRANT jlee  NS-LT-022    -> mail           approved app with app protection (device noncompliant)
device NS-BY-002 (dana, personal, work profile)
  selective wipe (app data, managed apps only): removes 2, keeps 4
      keeps photos/2026-12-holiday/ (FAKE)
      keeps messages app history
      keeps personal Gmail account
      keeps work profile: Wi-Fi and VPN settings, certificates
  retire (work profile removed): removes 3, keeps 3
      keeps photos/2026-12-holiday/ (FAKE)
      keeps messages app history
      keeps personal Gmail account
  wipe (factory reset): removes 6, keeps 0
```

Dana's personal phone reaches the research share because it is enrolled with a work profile and compliant. Joe's home PC browser is blocked: an unmanaged browser has no protection on the data it downloads. His unenrolled iPhone gets mail through the managed app, which is the MAM design working.

The last line is a gap in this rule set: Jordan's Mac is known to be unencrypted, and the app path still lets mail through. A stricter policy would block known-noncompliant devices on every path.

(In real Intune a Mac has no app protection path; Microsoft names iOS/iPadOS, Android and Windows.) The rule shape is the point: any OR path that ignores a known-bad compliance state lets that device in.

On Dana's phone, a selective wipe still leaves the work profile's certificates and network settings, a retire removes everything in the work profile, and only a full wipe touches her photos, which is why it is the wrong tool for a personal device. Intune does not even offer it here: its Wipe page lists corporate-owned Android Enterprise types but not personally owned work profile devices, so the model's last row shows what a factory reset would take, not an action an admin could send.

### Home networks, VPN and ZTNA

NIST SP 800-46r2 tells organizations to assume the networks between a telework device and the organization cannot be trusted. A home network is shared with family devices and smart TVs nobody patches, which is one reason the checks above are about the device, not where it connects from.

The remote-access choice from [VPNs and tunnels](../06_Network_defenses/06-03_vpns.md) (Lesson 6.3) and [Trust zones and management paths](../13_Security_architecture_and_resilience/13-02_trust-zones.md) (Lesson 13.2) still applies. A remote-access VPN puts a device on the network, where it can try every flow its zone allows. ZTNA connects a user to one application at a time after checking identity, device and context. Device compliance is an input to either; it makes a VPN safer and is the core of ZTNA.

### Worked example: a lost laptop, step by step

On January 7, 2027 at 18:40 UTC, Jordan reports their corporate Mac lost on the way home. `lost.py` builds the response from the inventory: who did what, by when.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/endpoint
# Write lost.py: prints a dated lost-device runbook from a report and the device's last known facts
cat > lost.py <<'EOF'
"""Lost-device runbook: dated steps from a report, using the last compliance facts in the FAKE inventory."""
import datetime as dt, json, sys
dev_id, reported = sys.argv[1], dt.datetime.fromisoformat(sys.argv[2].replace('Z', '+00:00'))
d = next(x for x in json.load(open('devices.json')) if x['id'] == dev_id)
t = lambda m: (reported + dt.timedelta(minutes=m)).strftime('%Y-%m-%d %H:%MZ')
corp = d['ownership'] == 'corporate'
print('%s %s %s, reported lost %s; last check-in %s' % (d['id'], d['owner'], d['ownership'], t(0), d['last_checkin']))
print(' ', t(0), 'record the report: who, when, where last seen, what data the user had on it')
print(' ', t(15), 'remote lock' + ('' if corp else ' (personal device: only what the enrollment allows)'))
print(' ', t(30), "revoke the user's sessions and refresh tokens; reset the password if it was saved on the device")
enc = d['encrypted']
print(' ', t(60), 'encrypted at last check-in: %s -> %s' % ('yes' if enc else 'NO', 'stored data stays ciphertext while the device is locked'
      if enc else 'ASSUME DATA EXPOSED: open an incident with pwalsh now'))
print(' ', t(60), 'locate: ' + ('allowed on corporate devices if the platform supports it' if corp else 'not visible for personal devices'))
print(' ', t(120), 'wipe decision: ' + ('wipe (factory reset); corporate device' if corp else 'retire: remove the work profile, keep personal data'))
print(' ', t(120), 'note: lock and wipe run only when the device next checks in; until then they are pending')
print(' ', t(1440), 'not recovered: mark lost in the inventory, remove from compliant devices, keep the record')
EOF
# Run the runbook for jlee's laptop, reported lost at 18:40 UTC on January 7, 2027
python3 lost.py NS-LT-022 2027-01-07T18:40:00Z
)
```
```text
NS-LT-022 jlee corporate, reported lost 2027-01-07 18:40Z; last check-in 2027-01-06T09:12:00Z
  2027-01-07 18:40Z record the report: who, when, where last seen, what data the user had on it
  2027-01-07 18:55Z remote lock
  2027-01-07 19:10Z revoke the user's sessions and refresh tokens; reset the password if it was saved on the device
  2027-01-07 19:40Z encrypted at last check-in: NO -> ASSUME DATA EXPOSED: open an incident with pwalsh now
  2027-01-07 19:40Z locate: allowed on corporate devices if the platform supports it
  2027-01-07 20:40Z wipe decision: wipe (factory reset); corporate device
  2027-01-07 20:40Z note: lock and wipe run only when the device next checks in; until then they are pending
  2027-01-08 18:40Z not recovered: mark lost in the inventory, remove from compliant devices, keep the record
```

Lock first, then cut access that does not depend on the device: revoked sessions and a reset password stop stolen credentials from working elsewhere. Then read the last compliance report, the only evidence of the device's state. This one says unencrypted, so the data on the disk must be treated as exposed, whether or not the wipe ever runs. That is the Lifespan case in one line. The lock and wipe stay pending until the Mac checks in, which a thief may never allow. Encryption is the control that works offline. It is strongest when the device is off or has not been unlocked since it started: Android's file-based encryption, for example, keeps the user's main storage unavailable until the first unlock. The runbook's phrase "stored data stays ciphertext while the device is locked" is a shortcut; on a running laptop that was unlocked earlier, the disk's keys are already loaded, so the lock screen is all that stands between a thief and the data.

### Check your understanding

3. On Dana's personal phone, why is retire the right action and a full wipe the wrong one? What does a selective app wipe leave that retire removes?
4. A colleague asks why the runbook opens an incident at 19:40 when Jordan's Mac is already set to wipe at 20:40. Explain the reasoning.

## Common mistakes

**Treating unknown as compliant.** A device that reports nothing is not healthy. Set the no-policy default to not compliant and make missing facts fail.

**Trusting an old check-in.** A report from 34 days ago describes a device that may no longer exist in that state. Enforce a validity period.

**Assuming the MDM sees everything, or nothing.** On a personal device the organization sees the managed apps and device facts, not photos or messages. Tell users exactly what is visible; it is what makes BYOD acceptable.

**Counting on remote wipe.** A wipe waits for a powered-on device that checks in. Encrypt first; the wipe is a bonus.

**Full-wiping a personal phone.** It destroys the owner's data to remove yours. Use retire or a selective wipe on personal devices.

## Try it

This exercise takes about 20 minutes. Run every part in `~/m25lab/endpoint`, after the worked examples. Parts 1 to 3 need `policy.json`, `devices.json`, `comply.py`, `this-machine.json`, `access.py`, `requests1.json` and `lost.py` from those examples; if any is missing, rerun the worked examples' Linux blocks in order. Parts 1 and 2 run `comply.py`, which rewrites `compliance.json` each time; the last command of Part 2 puts the full fail-closed results back.

**Part 1: clear a failure with new facts**

Purpose: see a noncompliant device become compliant because its reported facts changed, with no exception approved.

Do: Joe updates his laptop to build 10.0.26100 and it checks in on January 6 at 10:05 UTC. The block writes those facts into a copy, `devices-updated.json`, leaves `devices.json` alone, and reruns compliance and his research-share request.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/endpoint
# Write devices-updated.json: a copy where NS-LT-031 has the new OS version and a fresh check-in
python3 - <<'EOF'
import json
d = json.load(open('devices.json'))
for x in d:
    if x['id'] == 'NS-LT-031':
        x['os'], x['last_checkin'] = '10.0.26100', '2027-01-06T10:05:00Z'
json.dump(d, open('devices-updated.json', 'w'), indent=1)
EOF
# Judge the updated copy and keep NS-LT-031's line
python3 comply.py policy.json devices-updated.json | grep NS-LT-031
# Decide the requests again with the new verdicts and keep jdoe's line
python3 access.py requests1.json | grep jdoe
)
```
```text
NS-LT-031  jdoe   corporate windows  10.0.26100  COMPLIANT
GRANT jdoe  NS-LT-031    -> research-share compliant device
```

Expected: NS-LT-031 reads `COMPLIANT` with no failures listed, and Joe's request reads `GRANT`. The new check-in is under two hours old at the 12:00 evaluation, so its age counts as 0 days.

If it differs: if nothing prints, `grep` found no matching line, usually because `devices.json` or `comply.py` is missing; rerun the worked examples. The block rebuilds the copy from `devices.json` every time, so running it twice is safe.

**Part 2: try a fail-open policy**

Purpose: see what a policy that treats unknown facts as passing lets through.

Do: someone suggests treating unknown values as passing so the lab machine stops failing. The block makes a fail-open copy of the policy with `sed`, judges this machine with it, checks the access decision, then reruns the real policy so `compliance.json` holds the fail-closed results again. `policy.json` itself is never changed.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/endpoint
# Make a fail-open copy of the policy (unknown values pass); policy.json is not changed
sed 's/"unknown": "fail"/"unknown": "pass"/' policy.json > policy-failopen.json
# Judge this machine with the fail-open copy
python3 comply.py policy-failopen.json this-machine.json
# Check this machine's access decision under those verdicts
python3 access.py requests1.json | grep THIS-WSL
# Rerun the real policy so compliance.json holds the fail-closed verdicts again
python3 comply.py policy.json devices.json this-machine.json > /dev/null
)
```
```text
THIS-WSL   you    lab       ubuntu   24.04       NONCOMPLIANT encrypted=false
BLOCK you   THIS-WSL     -> research-share device noncompliant
```

Expected: in WSL2, THIS-WSL still reads `NONCOMPLIANT encrypted=false`, now with no `unknown` failures, and access stays `BLOCK`. The last command prints nothing because its output goes to `/dev/null`.

If it differs: on a stock Ubuntu install with disk encryption, `lsblk` finds a `crypt` device, so by the code the fail-open run would print `COMPLIANT` with no failures and access would read `GRANT`: a machine with no agent, no check-in and no firewall or EDR report gets in. That is the danger this part shows. If you stopped before the last command, rerun the whole block; it ends by restoring the results.

**Part 3: run the runbook for a personal phone**

Purpose: see how the same lost-device timeline changes for a personal, encrypted phone with a work profile.

Do: on January 8, 2027 at 07:20 UTC, Dana reports her personal Android phone stolen. Run the runbook for that report and compare each line with Jordan's.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/endpoint
# Run the runbook for dana's personal Android device (NS-BY-002), reported lost at 07:20 UTC on January 8, 2027
python3 lost.py NS-BY-002 2027-01-08T07:20:00Z
)
```
```text
NS-BY-002 dana personal, reported lost 2027-01-08 07:20Z; last check-in 2027-01-06T11:02:00Z
  2027-01-08 07:20Z record the report: who, when, where last seen, what data the user had on it
  2027-01-08 07:35Z remote lock (personal device: only what the enrollment allows)
  2027-01-08 07:50Z revoke the user's sessions and refresh tokens; reset the password if it was saved on the device
  2027-01-08 08:20Z encrypted at last check-in: yes -> stored data stays ciphertext while the device is locked
  2027-01-08 08:20Z locate: not visible for personal devices
  2027-01-08 09:20Z wipe decision: retire: remove the work profile, keep personal data
  2027-01-08 09:20Z note: lock and wipe run only when the device next checks in; until then they are pending
  2027-01-09 07:20Z not recovered: mark lost in the inventory, remove from compliant devices, keep the record
```

Expected: the same steps at the same offsets from the report (lock after 15 minutes, sessions after 30, the encryption line after 60, the wipe decision after 120 and the inventory step a day later), but the lock line notes the enrollment limit, encryption reads `yes`, locate reads `not visible for personal devices` and the wipe decision is retire.

If it differs: a traceback ending in `StopIteration` means the device ID was not found in `devices.json`; check that you typed `NS-BY-002`. If the times differ, check the report time you typed.

**Part 4: write the wipe decision for Joe's iPhone**

Purpose: practice the reviewer's decision and the note that explains it, which no script makes for you.

Do: on January 9, 2027, Joe reports his personal iPhone lost. JDOE-IPHONE is not enrolled; it reaches mail only through the managed app, as in `requests2.json`. `lost.py` cannot help, because the device is not in `devices.json`. Write three to five sentences to Pat: which action you request and why, when it takes effect, what it cannot remove, and what this lesson's teaching models do and do not prove about a real Intune tenant. No command is needed.

Expected: your note requests an app selective wipe of the work data plus an immediate session revoke, rules out a retire and a full wipe with a reason, says the wipe stays pending until the app is opened, and says what the teaching models do not prove about a real tenant.

If it differs: if you chose retire or a full wipe, reread "Personal devices: BYOD, work profiles and MAM" and "Wipes: what each one removes" for what Microsoft says needs MDM enrollment.

## Summary

- An MDM enrolls devices, pushes settings, reads device state and sends remote actions; what it can see depends on ownership and enrollment type.
- Personal enrollment types (Android work profile, Apple User Enrollment) manage only a separate work container; personal apps, messages and photos stay private.
- Device compliance is a rule set evaluated from reported facts; unknown and stale facts should fail, and the result feeds conditional access.
- A probe on a device sees only its own layer: this lab saw no Linux encryption but cannot see BitLocker underneath.
- MAM protects work data inside apps without managing the device; it needs conditional access to be enforced and cannot full-wipe.
- Retire and selective wipe remove the organization's data; a full wipe removes everything and belongs on corporate devices.
- Every remote action waits for the device to check in, so encryption is the control that protects a lost device.

### Key terms

- **Mobile device management (MDM):** software that enrolls devices with an organization's management service so it can push settings, apps and certificates, read device state, and send remote actions such as lock or wipe.
- **Device compliance:** whether a device currently meets the organization's stated security rules, as reported through its management service.
- **Bring your own device (BYOD):** a policy that lets people use devices they own for work, under conditions the organization sets.
- **Mobile application management (MAM):** managing and protecting an organization's data inside specific apps, without managing the whole device.
- **Remote wipe:** a command sent through device management that erases a device, normally back to factory settings, removing personal and organization data alike.
- **Selective wipe:** removing only the organization's data, apps and settings from a device and leaving personal data in place.

## Check your answers

1. **A report is only as current as its date.** After 34 days the device could be unpatched, unencrypted or in someone else's hands, and nobody would know. Intune treats a device that misses its validity period (30 days by default) as noncompliant for that reason.
2. **Two layers.** No crypt device exists in this Linux system, so at this layer the disk is not encrypted. The Linux disk lives in a virtual disk file on the Windows drive, which BitLocker may encrypt where Linux cannot see it. An agent reports what its own layer can observe; a compliance rule must say which layer it means.
3. **It is her phone.** Retire removes the work profile and everything in it and leaves her photos, messages and personal accounts; a full wipe would erase them too. The selective app wipe removed only the managed apps' data and left the work profile's Wi-Fi and VPN settings and certificates.
4. **Because the wipe may never happen.** It runs only when the Mac checks in, and the last report says the disk is not encrypted. Anyone holding the disk can read it now, so the data is treated as exposed and Pat starts an incident without waiting.

**Try it answers.**

1. The run printed `NS-LT-031  jdoe   corporate windows  10.0.26100  COMPLIANT` and `GRANT jdoe  NS-LT-031    -> research-share compliant device`. **The update fixed the OS rule and the new check-in fixed the age rule.** Both failures were facts about the device, so new facts cleared them without anyone approving an exception.
2. The fail-open run printed `NONCOMPLIANT encrypted=false` for THIS-WSL, and the access check still said `BLOCK`. **Four unknowns silently became passes; only the one fact the probe actually read kept the machine out.** The last command restores the fail-closed results. On a stock Ubuntu install with disk encryption the same run would print `COMPLIANT` and `GRANT`, because the one fact the probe reads passes and every unknown is waved through.
3. The run printed `remote lock (personal device: only what the enrollment allows)`, `encrypted at last check-in: yes`, `locate: not visible for personal devices` and `wipe decision: retire: remove the work profile, keep personal data`. **Same timeline, different actions.** Her phone was encrypted at its last check-in, so no exposure is assumed, and the organization removes only its own data and cannot track her phone.
4. **App selective wipe, plus cutting access.** JDOE-IPHONE was never enrolled, so the device actions do not apply: Microsoft says a full wipe and MDM selective wipe need MDM enrollment, and retire removes an enrollment he never had. An app selective wipe removes company data from the managed mail app, but only when the app next opens, and Microsoft says it may take up to 30 minutes after the request; until then it is pending. So revoke his sessions and refresh tokens at once, which works whatever the phone does. The wipe leaves his photos and personal accounts alone, as it should. The models here show the decision logic on FAKE data; they do not prove what a real tenant's policies, enrollment types or timings are, which you confirm in the admin center and Microsoft's documentation.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 25 review; first checked November 13, 2026). The devices, requests and runbook are made-up teaching data and models; only the THIS-WSL facts are real.

- US Department of Health and Human Services, [Lifespan Pays $1,040,000 to OCR to Settle Unencrypted Stolen Laptop Breach](https://www.hhs.gov/about/news/2020/07/27/lifespan-pays-1040000-ocr-settle-unencrypted-stolen-laptop-breach.html) (July 27, 2020): the settlement amount, 20,431 people, unencrypted ePHI and the missing device controls.
- US Department of Health and Human Services, [Lifespan Resolution Agreement and Corrective Action Plan](https://www.hhs.gov/sites/default/files/lifespan-ra-cap-signed.pdf) (signed by HHS June 26, 2020): the February 25, 2017 theft from a car in a public lot, the cached work email, the findings on encryption and device inventory, and the 90-day encryption report and 120-day MDM deployment.
- NIST, [SP 800-124 Rev. 2, Guidelines for Managing the Security of Mobile Devices in the Enterprise](https://csrc.nist.gov/pubs/sp/800/124/r2/final) (May 2023): EMM and MDM, denying access to devices in an insecure state, MAM and privacy on personal devices, remote lock and wipe for lost devices, enterprise wipe, and not relying on remote wipe alone.
- NIST, [SP 800-46 Rev. 2, Guide to Enterprise Telework, Remote Access, and Bring Your Own Device (BYOD) Security](https://csrc.nist.gov/pubs/sp/800/46/r2/final) (July 2016): untrusted external networks, tiered access for BYOD devices as an option, and loss and theft of telework devices.
- Apple, [Apple security releases](https://support.apple.com/en-us/100100): macOS Sequoia 15.8.3, November 9, 2026, and iOS 18.7.13, December 21, 2026 (read December 31, 2026).
- Microsoft Learn, [Windows 11 Enterprise and Education lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-and-education): 23H2 end of servicing November 10, 2026 and 24H2 end of servicing October 12, 2027 (the page gives dates in Pacific time).
- Microsoft Learn, [Windows 11 Home and Pro](https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro) (Microsoft Lifecycle): 23H2 Home and Pro end of servicing November 11, 2025.
- Ubuntu manual pages, [aa-status](https://manpages.ubuntu.com/manpages/noble/en/man8/aa-status.8.html) (Ubuntu 24.04): the `--enabled` option and what each exit status means.
- systemd, [hostnamectl](https://www.freedesktop.org/software/systemd/man/latest/hostnamectl.html): the `--json` output and the chassis types, including `vm` and `container` for systems without a physical chassis.
- Android Open Source Project, [File-based encryption](https://source.android.com/docs/security/features/encryption/file-based): credential-encrypted storage is available only after the user unlocks the device.
- Microsoft Learn, [Device compliance policies in Microsoft Intune](https://learn.microsoft.com/en-us/intune/intune-service/protect/device-compliance-get-started) (updated July 2, 2026): compliance rules, jailbreak applicability by platform, the no-policy default, the 30-day validity period, noncompliance actions and "Require device to be marked as compliant".
- Microsoft Learn, [What information can your organization see when you enroll your device?](https://learn.microsoft.com/en-us/intune/user-help/enrollment/data-visibility) (updated October 30, 2026): what is always, sometimes and never visible on corporate and personal devices, including the limits for corporate Android devices with a work profile.
- Microsoft Learn, [Overview of Apple User Enrollment in Microsoft Intune](https://learn.microsoft.com/en-us/intune/device-enrollment/apple/user-enrollment-methods-ios) (updated April 9, 2026): the separate work volume, identifiers not collected, and the admin actions available.
- Apple, [User Enrollment and device management](https://support.apple.com/en-ae/guide/deployment/dep23db2037d/web) (Apple Platform Deployment, September 17, 2026) and [Device management security overview](https://support.apple.com/guide/security/sec013b5d35d/web) (Apple Platform Security): limited payloads, no management of the personal account, cryptographic separation and Managed Apple Accounts.
- Apple, [Intro to declarative device management and Apple devices](https://support.apple.com/guide/deployment/depb1bab77f8) (Apple Platform Deployment, September 17, 2026): autonomous application of declared state and status reports without constant polling.
- Google, [Android Enterprise work profile](https://www.android.com/intl/en_us/enterprise/work-profile/): management limited to the work profile, wiping only the work profile, and private personal app use.
- Microsoft Learn, [App protection policies overview](https://learn.microsoft.com/en-us/intune/intune-service/apps/app-protection-policy) (updated April 14, 2026): MAM with or without enrollment, example controls, no effect in personal context, and its stated limits.
- Microsoft Learn, [Retire a device](https://learn.microsoft.com/en-us/intune/device-management/actions/retire) (updated August 18, 2026), [Wipe a device](https://learn.microsoft.com/en-us/intune/intune-service/remote-actions/devices-wipe) (updated September 25, 2026) and [Wipe corporate data from Intune managed apps](https://learn.microsoft.com/en-us/intune/intune-service/apps/apps-selective-wipe) (updated April 14, 2026): what each action removes and keeps, and when it takes effect.
- Microsoft Learn, [Get-ComputerInfo](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-computerinfo), [Get-MpComputerStatus](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus) and [manage-bde status](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/manage-bde-status), and Microsoft Support, [Device encryption in Windows](https://support.microsoft.com/help/4028713): the optional Windows checks and the fields they report.

---

Previous: [Mailbox and collaboration risks](25-04_mailbox-risks.md) (Lesson 25.4)

[Module 25 overview](00_Module_overview.md)

Next: [Mission 25](99_Mission.md)
