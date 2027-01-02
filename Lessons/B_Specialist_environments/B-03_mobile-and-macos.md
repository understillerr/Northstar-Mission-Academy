# Lesson B.3: Mobile, macOS and sector contexts

Elective B: Specialist environments · about 145 minutes · status: reviewed · facts checked 2026-11-08

## Why this matters

On June 1, 2023, researchers at Kaspersky published "Operation Triangulation". iPhones belonging to their own staff had been compromised through iMessage. In their words, "without any user interaction, the message triggers a vulnerability that leads to code execution," and the message and its exploit attachment were then deleted. The oldest traces they found dated from 2019.

They did not find it on the phones. They noticed it "while monitoring the network traffic of our own corporate Wi-Fi network dedicated for mobile devices." Then they hit the wall every mobile defender hits: "it is impossible to inspect modern iOS devices from the inside." So they made offline backups of the phones and processed them with the open-source Mobile Verification Toolkit (MVT). The most reliable trace was a data-usage record for a process named BackupAgent, which should not appear in normal use. A day later they published triangle_check, a tool that scans an iOS backup and reports DETECTED, SUSPICION, or no traces of compromise.

In December 2023 they described the whole chain: four vulnerabilities. One, CVE-2023-38606, used undocumented hardware registers to get around the kernel's memory protection; Apple fixed it in iOS 16.6.

You will not stop an attack like that with a configuration file. But on phones you cannot run your usual tools inside the device, so you depend on what the platform enforces, on how the device is configured, and on evidence from outside it (network monitoring, backups, management reports). Set those up before an incident: a logged Wi-Fi network for phones, regular backups or MDM reports, and a tool such as MVT you have already tried. This lesson works on the part you control: the configuration, and what a released Android app actually contains.

## Before you start

- Recall MDM, Device compliance and Remote wipe from [Endpoint management and remote work](../25_Data_email_and_endpoint_security/25-05_endpoint-management.md) (Lesson 25.5): an MDM pushes settings to enrolled devices and reports their state; what it can see depends on ownership and enrollment.
- Recall Secure Boot and Chain of trust from [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6), Persistence from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4), Sandbox from [Handling samples safely](../26_Malware_analysis/26-01_sample-handling.md) (Lesson 26.1), and Change control from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6).
- Recall Breach notification and the HIPAA and PCI DSS sections of [Privacy and regulations](../27_Governance_risk_and_compliance/27-05_regulations.md) (Lesson 27.5), and Retention schedule from [The data lifecycle](../25_Data_email_and_endpoint_security/25-01_data-lifecycle.md) (Lesson 25.1).
- For the Android app packages section: recall Trust store from [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4) and certificate validation from [TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5); the proxy from [Using an intercepting proxy](../21_Web_and_API_security/21-02_intercepting-proxy.md) (Lesson 21.2); Decompiler from [Debuggers, decompilers and anti-analysis](../26_Malware_analysis/26-06_reverse-engineering-tools.md) (Lesson 26.6); Hooking from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6); why keys stay out of code from [Secrets in code and pipelines](../20_Secure_development_and_supply_chain/20-05_secrets-in-code.md) (Lesson 20.5); and written permission to test from [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1).
- Work as an ordinary user with Python 3 ([Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9)). Tested on November 14, 2026 on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3 and file 5.45. The whole lesson, with the Android app packages section, was run again on December 4, 2026 on the same system with OpenJDK 21.0.13.1, apktool 2.7.0, aapt, apksigner 0.9, zipalign, dalvik-exchange (dx 1.16), Android's API 23 platform from Ubuntu's packages, and jadx 1.5.7; the earlier outputs were unchanged. The first two sections use only the standard library (`plistlib` for Apple property lists, `xml.etree` for the Android manifest) and the `file` command, with no network and no root. On a fresh Ubuntu without them, the install is one line. Each install line changes the system, needs internet and your sudo password, and is for WSL2 or the lab guest only:

**Linux**
```
# Install Python and file, without the optional extras
sudo apt-get install --no-install-recommends python3 file
```

The Android app packages section needs seven more packages. On the course machine, which already had OpenJDK 21, the line added 75 packages, about 145 MB; yours adds the Java compiler too. None starts a service. That section also downloads jadx from GitHub into `~/mBlab/tools`, with no install:

**Linux**
```
# Install the Java compiler, apktool, aapt, apksigner, zipalign, the dx tool and the Android 6 platform files, without the optional extras
sudo apt-get install --no-install-recommends openjdk-21-jdk-headless apktool aapt apksigner zipalign dalvik-exchange android-sdk-platform-23
```

The lab has no phone, no Mac and no Android emulator. You read and fix the same file formats Apple and Android devices use, but a file is a statement of intent, not a device. Gatekeeper, SIP and TCC are enforced by macOS and cannot run in Linux; only an MDM report or the device itself tells you what is actually applied. Every profile, app, record and rule here is made up and labeled FAKE.

## What you'll be able to do

- Explain the app sandbox, sideloading and jailbreaking, and why phones are configured rather than inspected.
- Lint a configuration profile, a launchd job and an app's Info.plist with `plistlib`, including keys that are absent and fall back to a default.
- Check an Android manifest for debuggable builds, cleartext traffic, backups, exported components and unneeded permissions, and take a built APK apart with apktool and jadx to check its pins and embedded secrets.
- Describe what Gatekeeper, notarization, SIP and TCC each enforce on a Mac, and what they do not.
- Apply a sector matrix to records so the strictest rule wins, and spot when a fast deadline collides with a validated system.

## Mobile and macOS contexts

### The problem

In May 2027 Northstar takes over Northstar Cold Store (FAKE), run by Polar Facilities (FAKE). Kofi Okafor's (`kokafor`) staff use shared iPads with an inventory app, Android handheld scanners running ColdScan (FAKE), and one Mac in the office that runs the vendor's ColdView (FAKE) dashboard. Pat Walsh (`pwalsh`) asks Ana Vega (`avega`) to review all three before Northstar's MDM takes them over. Joe Doe (`jdoe`) exports the iPad profile from Polar's MDM, copies the Mac's launch agent files and ColdView's Info.plist, and gets the ColdScan source manifest from the vendor.

### How phones are defended

Both iOS and Android put every app in an **app sandbox**: a restriction, enforced by the operating system, that confines each app to its own data and to the resources it has been granted. Android does it with Linux user IDs: it "assigns a unique user ID (UID) to each Android app and runs it in its own process," and the kernel enforces it. This is the Sandbox idea from [Handling samples safely](../26_Malware_analysis/26-01_sample-handling.md) (Lesson 26.1), on by default.

Two things weaken it. **Sideloading** is installing an app from somewhere other than the platform's official store, bypassing the store's review. On Android a user allows it per source, and Google warns that apps from unknown sources put the phone and personal data at risk. Google is rolling out developer verification for apps on certified Android devices: its page gives September 30, 2026 as the start in four countries and 2027 for the global expansion. Check the page for the current state.

A **jailbreak** is an unauthorized modification of iOS (or rooting, on Android) that removes the platform's security restrictions so the user or an attacker can run code the system would not allow. Compliance policies check for it, as [Endpoint management and remote work](../25_Data_email_and_endpoint_security/25-05_endpoint-management.md) (Lesson 25.5) showed, but a jailbroken device can lie.

### Configuration profiles

A property list (plist) is Apple's file format for settings: named keys with typed values (text, numbers, true or false, lists and nested dictionaries), stored as XML or binary.

A **configuration profile** is a file, an Apple property list usually ending in .mobileconfig, that carries settings payloads (passcode, restrictions, Wi-Fi, certificates) for Apple devices; an MDM installs it, or a user can install some by hand.

Each payload is one dictionary of settings: `PayloadType` says what kind it is, and `PayloadUUID` is a universally unique identifier, an ID that tells one payload from another (the lab's are FAKE).

- The Passcode payload (`com.apple.mobiledevice.passwordpolicy`) "causes the device to present the user with a passcode entry mechanism"; without it, nothing requires one.
- The Restrictions payload (`com.apple.applicationaccess`) turns features off, and its allow keys default to true: a key that is missing means allowed. Several of them, including App Store installs, need a supervised device: Apple uses supervision for a device the organization owns, which gives it extra control over configuration and restrictions; a device becomes supervised through Automated Device Enrollment or Apple Configurator. On an iPad that is not supervised those keys do nothing, so a clean lint means little until the MDM report shows the device is supervised.

"Shared" iPads here simply means staff share them; Apple's Shared iPad, a multi-user mode, is different and does not accept the Passcode payload.

Apple marks the Passcode payload deprecated from iOS and macOS 27.0 in favor of a declarative configuration (`com.apple.configuration.passcode.settings`); profiles in use still carry the payload, so the linter reads it.

![Both iOS and Android confine each app in an app sandbox; sideloading, which skips store review, and jailbreaking or rooting, which removes the security restrictions and can hide itself, weaken it. MDM configuration profiles carry the Passcode and Restrictions payloads, and many restriction keys need a supervised device.](assets/b-03-sandbox-weakened.svg)

### Worked example: lint the Cold Store iPad profile

Northstar's FAKE policy for the shared iPads: a 6-digit or longer passcode, auto-lock within 5 minutes, and apps only through MDM, so all five install and open-in keys must be explicitly false. The policy also sets a lowest iPadOS version: Apple's newest fix for the major version that iPad runs, installed within the patch deadline. A profile doesn't hold the installed version, so the linter below can't check it: read each iPad's version in the device inventory or the MDM report, and compare it with [Apple's list of security releases](https://support.apple.com/en-us/100100).

Updating also closes flaws like those in the opening case. For the few people who may be targeted personally, Apple offers Lockdown Mode, which switches off or limits features that such attacks use. It isn't for these shared iPads: MDM can't turn it on.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the mobile lab folder ~/mBlab/mobile and move into it
mkdir -p ~/mBlab/mobile && cd ~/mBlab/mobile
# Write the FAKE configuration profile for the shared Cold Store iPads, as found
cat > ipad-FAKE.mobileconfig <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>allowEnterpriseAppTrust</key>
            <false/>
            <key>allowOpenFromManagedToUnmanaged</key>
            <true/>
            <key>PayloadIdentifier</key>
            <string>net.example.coldstore.ipad.restrictions</string>
            <key>PayloadType</key>
            <string>com.apple.applicationaccess</string>
            <key>PayloadUUID</key>
            <string>00000000-0000-4000-8000-0000000c5001</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
        </dict>
    </array>
    <key>PayloadDisplayName</key>
    <string>Cold Store iPads (FAKE)</string>
    <key>PayloadIdentifier</key>
    <string>net.example.coldstore.ipad</string>
    <key>PayloadOrganization</key>
    <string>Polar Facilities (FAKE)</string>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>00000000-0000-4000-8000-0000000c5000</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
EOF
# Write lint_profile.py: checks an Apple configuration profile (XML or binary plist) against the stated FAKE iPad policy
cat > lint_profile.py <<'EOF'
"""Lint Apple configuration profiles (.mobileconfig, XML or binary plist) against a stated FAKE policy
for shared, supervised Cold Store iPads. Teaching checker: a subset of keys from Apple's Passcode
(com.apple.mobiledevice.passwordpolicy) and Restrictions (com.apple.applicationaccess) payloads.
An absent allow* key takes Apple's documented default, true. Usage: lint_profile.py FILE..."""
import plistlib, sys
PASSCODE, RESTRICT = 'com.apple.mobiledevice.passwordpolicy', 'com.apple.applicationaccess'
WANT_FALSE = {  # FAKE Northstar policy: apps reach these iPads only through MDM
    'allowUIAppInstallation': 'users can install App Store apps',
    'allowMarketplaceAppInstallation': 'users can install from alternative marketplaces',
    'allowWebDistributionAppInstallation': 'users can install apps from web sites',
    'allowEnterpriseAppTrust': 'users can trust enterprise developer apps',
    'allowOpenFromManagedToUnmanaged': 'managed documents can open in unmanaged apps'}
show = lambda v: 'not set' if v is None else str(v).lower()

def lint(path):
    with open(path, 'rb') as f:
        p = plistlib.load(f)
    payloads = {x.get('PayloadType'): x for x in p.get('PayloadContent', [])}
    print('%s: "%s", payloads: %s' % (path, p.get('PayloadDisplayName'), ', '.join(sorted(payloads)) or 'none'))
    bad = []
    if p.get('PayloadType') != 'Configuration':
        bad.append('top level: PayloadType is %s, want Configuration' % show(p.get('PayloadType')))
    pc = payloads.get(PASSCODE)
    if pc is None:
        bad.append('passcode: no %s payload, so no passcode is required' % PASSCODE)
    else:
        if pc.get('forcePIN') is not True:
            bad.append('passcode: forcePIN is %s, want true' % show(pc.get('forcePIN')))
        if pc.get('allowSimple') is not False:
            bad.append('passcode: allowSimple is %s, want false' % show(pc.get('allowSimple')))
        if pc.get('minLength', 0) < 6:
            bad.append('passcode: minLength is %s, want 6 or more' % show(pc.get('minLength')))
        if pc.get('maxInactivity', 10**6) > 5:
            bad.append('passcode: maxInactivity is %s minutes, want 5 or less' % show(pc.get('maxInactivity')))
    rs = payloads.get(RESTRICT, {})
    for key, what in WANT_FALSE.items():
        if key not in rs:
            bad.append('restrictions: %s absent, Apple default true: %s' % (key, what))
        elif rs[key] is not False:
            bad.append('restrictions: %s is %s: %s' % (key, show(rs[key]), what))
    for b in bad:
        print('  FAIL', b)
    print('  result: %s (%d finding%s)' % ('PASS' if not bad else 'FAIL', len(bad), '' if len(bad) == 1 else 's'))

for path in sys.argv[1:]:
    lint(path)
EOF
# Lint the iPad profile
python3 lint_profile.py ipad-FAKE.mobileconfig
)
```
```text
ipad-FAKE.mobileconfig: "Cold Store iPads (FAKE)", payloads: com.apple.applicationaccess
  FAIL passcode: no com.apple.mobiledevice.passwordpolicy payload, so no passcode is required
  FAIL restrictions: allowUIAppInstallation absent, Apple default true: users can install App Store apps
  FAIL restrictions: allowMarketplaceAppInstallation absent, Apple default true: users can install from alternative marketplaces
  FAIL restrictions: allowWebDistributionAppInstallation absent, Apple default true: users can install apps from web sites
  FAIL restrictions: allowOpenFromManagedToUnmanaged is true: managed documents can open in unmanaged apps
  result: FAIL (5 findings)
```

Polar's profile turned off one thing, enterprise app trust. Everything else the policy cares about is absent or true. Three findings are absent keys: the file never says "allow App Store installs", yet the device allows them because the default is true. Read a profile for what it leaves out.

### macOS: Gatekeeper, notarization, SIP and TCC

A Mac runs software from anywhere, so Apple layers checks around that:

- **Gatekeeper** is the macOS check that, before downloaded software first opens, verifies it comes from an identified developer, is notarized and has not been altered, and asks the user for approval. Users and organizations can also allow only App Store software.
- **Notarization** is Apple's automated scan of Developer ID-signed software (signed with a Developer ID certificate, which Apple issues to developers who distribute outside the Mac App Store) for malicious content and code-signing problems; if it passes, Apple issues a ticket that Gatekeeper finds online or stapled to the software. Apple is explicit that it "is not App Review," and the Gatekeeper page describes it as a check for known malware.
- **System Integrity Protection (SIP)** is a macOS protection that keeps critical system locations read-only for every process, with or without administrator rights; only Apple-signed processes may change them. Apple lists /System, /usr, /bin, /sbin, /var and the apps that come with macOS. Third-party installers can still write to /Applications, /Library and /usr/local, and users' own folders are not covered.
- **Transparency, Consent, and Control (TCC)** is the macOS framework that makes apps get the user's consent, or an MDM policy, before they reach protected data and devices such as the Documents and Desktop folders, full disk access, the camera and the microphone. Apps declare why they want each one in their Info.plist (keys ending in UsageDescription). Apple's Privacy Preferences Policy Control payload lets a supervised, MDM-enrolled Mac pre-set some of these; for the camera, microphone and screen recording its wording only describes denying access.

None of these stops a signed, notarized program from setting up Persistence in a user's own Library, and none decides whether a vendor tool should be asking for the microphone. That is configuration review. The launchd service starts the jobs described by property lists in /Library/LaunchAgents and each user's Library/LaunchAgents; `ProgramArguments` names what runs. `RunAtLoad` starts the job when it is loaded; `KeepAlive` set to true keeps it running. A job with neither needs another trigger, such as a schedule or a watched path, or it never starts by itself.

### Linting the Mac files

`lint_mac.py` applies stated rules to the two launch agents and ColdView's Info.plist. Joe copied them into `mac/`; one was written as a binary plist, which real Macs use too.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; the shell also expands *.plist in C order
export LC_ALL=C TZ=UTC
# Work in the mobile lab folder ~/mBlab/mobile
cd ~/mBlab/mobile
# Make folders for the copied Mac files: the launch agents and ColdView's app bundle
mkdir -p mac/LaunchAgents mac/ColdView.app/Contents
# Write the first FAKE launch agent, ColdView's, as an XML plist
cat > mac/LaunchAgents/net.example.coldview.agent.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>net.example.coldview.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Applications/ColdView.app/Contents/MacOS/coldview-agent</string>
        <string>--poll</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
EOF
# Run the Python below: write the second FAKE launch agent, polar-sync, as a binary plist (plistlib FMT_BINARY)
python3 - <<'EOF'
import plistlib
job = {'Label': 'net.example.polar-sync', 'KeepAlive': True,
       'ProgramArguments': ['/Users/Shared/.polar/sync.sh', '--upload', 'http://vendor.example.net/drop']}
with open('mac/LaunchAgents/net.example.polar-sync.plist', 'wb') as f:
    plistlib.dump(job, f, fmt=plistlib.FMT_BINARY)
EOF
# Write ColdView's FAKE Info.plist
cat > mac/ColdView.app/Contents/Info.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>net.example.coldview</string>
    <key>CFBundleShortVersionString</key>
    <string>4.2 (FAKE)</string>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
    </dict>
    <key>NSLocalNetworkUsageDescription</key>
    <string>Find freezer sensors on the Cold Store network (FAKE).</string>
    <key>NSMicrophoneUsageDescription</key>
    <string>Record voice notes during freezer checks (FAKE).</string>
</dict>
</plist>
EOF
# Write lint_mac.py: checks launchd job plists and an app's Info.plist (XML or binary) against stated rules
cat > lint_mac.py <<'EOF'
"""Lint FAKE macOS launchd job plists and an app's Info.plist (XML or binary). Teaching checker, stated rules.
L1, L2 and L4 read everything the job names: program, every argument, working folder, environment variables.
L1 nothing in a user-writable or temporary folder; L2 no hidden file or folder; L4 no plain http:// or ftp:// address;
L3 the program should sit inside an app bundle in /Applications (then check its signature on a real Mac);
I1 the NSAllowsArbitraryLoads keys turn App Transport Security off, for all, web or media; I2 every ...UsageDescription key asks for
a privacy permission (a TCC prompt) and must be on the app's FAKE approved list; I3 no domain may get an
exception for plain HTTP. Usage: lint_mac.py FILE..."""
import plistlib, posixpath, re, sys
USER_WRITABLE = ('/Users/', '/tmp/', '/private/tmp/', '/var/tmp/', '/private/var/tmp/', '/~', '/$HOME/', '/$TMPDIR/',
                 '/Volumes/')   # the last one: USB drives and disk images
APPROVED_USAGE = {'net.example.coldview': {'NSLocalNetworkUsageDescription'}}
STARTERS = ('KeepAlive', 'RunAtLoad', 'StartInterval', 'StartCalendarInterval', 'WatchPaths', 'QueueDirectories',
            'StartOnMount', 'Sockets', 'MachServices')   # the keys that make launchd start a job

def job(path, p):
    args = [str(a) for a in p.get('ProgramArguments') or ['?']]
    prog = posixpath.normpath(p.get('Program') or args[0])
    print('%s: launchd job %s, started by %s' % (path, p.get('Label'),
          ', '.join(k for k in STARTERS if p.get(k)) or 'nothing'))
    print('  program %s' % ' '.join(([p['Program']] if 'Program' in p else []) + args))
    named = [prog] + args + [str(p.get('WorkingDirectory', ''))] + [str(v) for v in p.get('EnvironmentVariables', {}).values()]
    # Drop quotes, backslashes and braces, so "/Us""ers/x" reads like /Users/x. Case does not matter on most Macs
    text = re.sub(r'[\'"\\\\{}]', '', ' '.join(named)).lower()
    # Take web addresses out, then cut at every / and every separator: what is left are the names in the paths
    parts = [x for x in re.split(r'[/\s;|&()<>:=,`]+', re.sub(r'(?:https?|ftp)://[^\s;|&()<>`]+', ' ', text)) if x]
    joined = '/' + '/'.join(parts) + '/'
    bad = []
    if any(folder.lower() in joined for folder in USER_WRITABLE):
        bad.append('L1 names a user-writable folder: anything running as a user can replace what is in it')
    if any(x.startswith('.') and x.strip('.') for x in parts):
        bad.append('L2 names a hidden file or folder')
    if not (prog.startswith('/Applications/') and '.app/Contents/' in prog):
        bad.append('L3 program is not inside an app bundle in /Applications')
    plain = re.search(r'\b(?:http|ftp)://', text)
    if plain:
        bad.append('L4 names an %s address: whatever it sends or fetches can be read and changed on the way' % plain[0])
    return bad

def info(path, p):
    bid = p.get('CFBundleIdentifier')
    print('%s: app %s, version %s' % (path, bid, p.get('CFBundleShortVersionString')))
    bad = []
    ats = p.get('NSAppTransportSecurity', {})
    if ats.get('NSAllowsArbitraryLoads') is True:
        bad.append('I1 NSAllowsArbitraryLoads is true: ATS off, plain HTTP allowed')
    for k in sorted(x for x in p if x.endswith('UsageDescription')):
        if k not in APPROVED_USAGE.get(bid, set()):
            bad.append('I2 %s requested, not on the approved list' % k)
    for domain, rule in sorted(ats.get('NSExceptionDomains', {}).items()):
        if rule.get('NSExceptionAllowsInsecureHTTPLoads') is True:
            bad.append('I3 plain HTTP allowed for %s' % domain)
    for key, where in (('NSAllowsArbitraryLoadsInWebContent', 'web views'), ('NSAllowsArbitraryLoadsForMedia', 'media')):
        if ats.get(key) is True:
            bad.append('I1 %s is true: ATS off for %s' % (key, where))
    return bad

for path in sys.argv[1:]:
    raw = open(path, 'rb').read()
    p = plistlib.loads(raw)
    kind = 'binary' if raw.startswith(b'bplist00') else 'XML'
    bad = info(path, p) if 'CFBundleIdentifier' in p else job(path, p)
    for b in bad:
        print('  FAIL', b)
    print('  %s plist, result: %s (%d finding%s)' % (kind, 'PASS' if not bad else 'FAIL', len(bad),
                                                    '' if len(bad) == 1 else 's'))
EOF
# Show what format each launch agent is in, without the ", ASCII text" part (sed)
file mac/LaunchAgents/*.plist | sed 's/, ASCII text//'
# Lint both launch agents and ColdView's Info.plist
python3 lint_mac.py mac/LaunchAgents/*.plist mac/ColdView.app/Contents/Info.plist
)
```
```text
mac/LaunchAgents/net.example.coldview.agent.plist: XML 1.0 document
mac/LaunchAgents/net.example.polar-sync.plist:     Apple binary property list
mac/LaunchAgents/net.example.coldview.agent.plist: launchd job net.example.coldview.agent, started by RunAtLoad
  program /Applications/ColdView.app/Contents/MacOS/coldview-agent --poll
  XML plist, result: PASS (0 findings)
mac/LaunchAgents/net.example.polar-sync.plist: launchd job net.example.polar-sync, started by KeepAlive
  program /Users/Shared/.polar/sync.sh --upload http://vendor.example.net/drop
  FAIL L1 names a user-writable folder: anything running as a user can replace what is in it
  FAIL L2 names a hidden file or folder
  FAIL L3 program is not inside an app bundle in /Applications
  FAIL L4 names an http:// address: whatever it sends or fetches can be read and changed on the way
  binary plist, result: FAIL (4 findings)
mac/ColdView.app/Contents/Info.plist: app net.example.coldview, version 4.2 (FAKE)
  FAIL I1 NSAllowsArbitraryLoads is true: ATS off, plain HTTP allowed
  FAIL I2 NSMicrophoneUsageDescription requested, not on the approved list
  XML plist, result: FAIL (2 findings)
```

`file` shows the two formats; `plistlib` read both without being told which. ColdView's own agent passes. The Polar sync job fails all four job rules: it runs a script from a hidden folder under /Users/Shared, a folder any local user can write to, and sends to a plain HTTP address; `KeepAlive` restarts it if it stops. Whoever can edit that script runs code every time the job starts, and Gatekeeper's check is made when downloaded software first opens, not each time launchd runs a local script. The Info.plist turns App Transport Security (ATS), Apple's default requirement that an app's connections use HTTPS with current TLS, off for every connection (Apple says the key "significantly reduces the security of your app") and asks for the microphone, which a temperature dashboard does not need.

The linter reads every argument, because `/bin/bash` in front of the script would otherwise hide it. It doesn't open the script, and it can't follow a path that a command builds from pieces or decodes. A person must do that. It also misses an address written without `http://`. PASS means only that these rules found nothing.

### Stop: the sync job is a question, not a typo

These findings are easy to correct. Don't: a hidden script that restarts itself and uploads to an outside address is also what an intruder's job looks like, and editing it destroys the evidence. Joe copies the script from the Mac with its details. He also exports all 30 days of matching lines from the site's web proxy, because the proxy deletes the oldest every day; the block shows the last two. Read the script, don't run it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the mobile lab folder ~/mBlab/mobile
cd ~/mBlab/mobile
# Make a folder for the evidence
mkdir -p mac/evidence
# Write the FAKE script as Joe copied it from the Mac; nothing here runs it
cat > mac/evidence/sync.sh <<'EOF'
#!/bin/bash
# Polar support sync (FAKE). Usage: sync.sh --upload URL
for f in /Users/Shared/ColdView/exports/temps.csv /Users/Shared/ColdView/exports/samples.csv; do
  curl -s -T "$f" "$2/$(hostname -s)/"
done
sleep 3600
EOF
# Write Joe's FAKE notes from the Mac: owner, mode, times and the hashes he took there
cat > mac/evidence/joe-notes-FAKE.txt <<'EOF'
script  /Users/Shared/.polar/sync.sh, owner office, mode 777, changed 2026-08-14 16:02 UTC
job     /Library/LaunchAgents/net.example.polar-sync.plist, owner root, changed 2026-08-14 16:03 UTC
sha256  92c449c4f89ca947f424644ed28019af73db8a8b390c7b6d3ef5b5337c29f21d (script, taken on the Mac)
sha256  a8c3b4d11bbedfe8a9a4ed251dc9ebb6770bd28f6337bc0f5c31485d86d2f50e (job file, taken on the Mac)
proxy   keeps 30 days: 1440 uploads to vendor.example.net in them, two every hour
EOF
# Write the last two FAKE lines of the exported proxy log (the lab keeps only these two): time, source, request, status, bytes sent
cat > mac/evidence/proxy.log <<'EOF'
2027-05-12T08:00:04Z COLD-MAC-01 PUT http://vendor.example.net/drop/COLD-MAC-01/temps.csv 201 58211
2027-05-12T08:00:05Z COLD-MAC-01 PUT http://vendor.example.net/drop/COLD-MAC-01/samples.csv 201 40377
EOF
# Keep the job file too, unchanged, with its times (-p)
cp -p mac/LaunchAgents/net.example.polar-sync.plist mac/evidence/
# Show the notes, the script and the log lines
cat mac/evidence/joe-notes-FAKE.txt mac/evidence/sync.sh mac/evidence/proxy.log
# Record the hash of the script, the job file, the log lines and the notes, and show the list
sha256sum mac/evidence/sync.sh mac/evidence/net.example.polar-sync.plist mac/evidence/proxy.log mac/evidence/joe-notes-FAKE.txt | tee mac/evidence/SHA256SUMS
)
```
```text
script  /Users/Shared/.polar/sync.sh, owner office, mode 777, changed 2026-08-14 16:02 UTC
job     /Library/LaunchAgents/net.example.polar-sync.plist, owner root, changed 2026-08-14 16:03 UTC
sha256  92c449c4f89ca947f424644ed28019af73db8a8b390c7b6d3ef5b5337c29f21d (script, taken on the Mac)
sha256  a8c3b4d11bbedfe8a9a4ed251dc9ebb6770bd28f6337bc0f5c31485d86d2f50e (job file, taken on the Mac)
proxy   keeps 30 days: 1440 uploads to vendor.example.net in them, two every hour
#!/bin/bash
# Polar support sync (FAKE). Usage: sync.sh --upload URL
for f in /Users/Shared/ColdView/exports/temps.csv /Users/Shared/ColdView/exports/samples.csv; do
  curl -s -T "$f" "$2/$(hostname -s)/"
done
sleep 3600
2027-05-12T08:00:04Z COLD-MAC-01 PUT http://vendor.example.net/drop/COLD-MAC-01/temps.csv 201 58211
2027-05-12T08:00:05Z COLD-MAC-01 PUT http://vendor.example.net/drop/COLD-MAC-01/samples.csv 201 40377
92c449c4f89ca947f424644ed28019af73db8a8b390c7b6d3ef5b5337c29f21d  mac/evidence/sync.sh
a8c3b4d11bbedfe8a9a4ed251dc9ebb6770bd28f6337bc0f5c31485d86d2f50e  mac/evidence/net.example.polar-sync.plist
9a23532d9f420f32512a995a4dea6bec0a65eb8a247c5e42b75623727a7b8125  mac/evidence/proxy.log
4a29cf504b085333c7b454d484712d2e8443a0067327c7694b9f13344f5fc0c3  mac/evidence/joe-notes-FAKE.txt
```

Both hashes match the ones Joe took on the Mac. Four questions now have an answer or a gap:

- **What does it do?** It sends two ColdView exports to an outside address, then waits an hour and ends; `KeepAlive` starts it again. `samples.csv` is the sample custody list, with staff names.
- **Since when?** The files say August 14, 2026, but anyone who can write a file can set its date. The proxy proves only the last 30 days. Assume at least nine months until Polar's record confirms it.
- **Who put it there?** Somebody with administrator rights: root owns the job file. The name says Polar, and anyone can type a name. Every user of the Mac can change the script.
- **Is it still wanted?** Nobody at Northstar asked for it.

Polar forgot it, or an intruder borrowed Polar's name. Polar's own record with a matching hash would settle it. Until then, work in this order:

1. **Keep a copy.** Done above: script, job file, all 30 days of log lines, notes and hashes. Nobody edits the originals.
2. **Cut the upload.** Tell Kofi first. Then Joe blocks vendor.example.net at the web proxy and the firewall, and turns the job off with `launchctl disable` and `launchctl bootout`, leaving its files where they are. Killing it isn't enough: `KeepAlive` starts it again. Check every other Mac and server for the same address and script now, not after the answer.
3. **Ask Polar.** Pat writes to the contact in the contract, not to an address found in the script: is this yours, who set it up and when, what is its hash, where did the files go, who can read them?
4. **Then remove it.** After the answer, not before: delete the job file and the script on the Mac, and remove Polar's administrator accounts from it.

Polar answers on May 14: a support engineer set the job up on August 14, 2026 under ticket P-881, the address is Polar's, the hash is the same, and nobody switched it off at the handover. That settles who, not what happened to the data: the uploads went over plain HTTP, readable on the way, and Polar still holds nine months of custody lists. Pat asks Polar to delete them and confirm it in writing, and takes what was sent to Dana and Rosa. Had Polar not known the job, treat it as an intrusion: take the Mac off the network as it is and call incident response.

### Android: the manifest

Every Android app declares its components and permissions in AndroidManifest.xml. In the source tree it is plain XML, so `xml.etree` reads it.

An intent is a message one app component sends to ask another component to do something, and an intent filter, inside a component's entry, lists the intents that component will receive. Each Android release has an API level, a number (Android 12 is API level 31); `targetSdkVersion` says which level the app was built for, and Android applies that level's rules to it.

A permission an app defines has a `protectionLevel`: `normal` (the default) is granted to any app that asks, `signature` only to apps signed with the same certificate.

Android's documentation gives the defaults that matter: `debuggable` is false unless set; `usesCleartextTraffic` defaults to true for apps that target API level 27 or lower and false from 28; `allowBackup` defaults to true (for apps that target API level 31 or higher, Google warns that on some manufacturers' devices setting it false no longer stops device-to-device transfer, though it still turns off cloud backup); and an `exported="true"` activity "is accessible to any app" unless a permission guards it.

On Android 7 (API level 24) and later, a network security configuration file named by `networkSecurityConfig` takes over and `usesCleartextTraffic` is ignored; Google also says that attribute will be ignored for apps that target API level 38 and above.

The linter accepts any `networkSecurityConfig` without opening the file, which can itself allow cleartext, so a real review reads that file too.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the mobile lab folder ~/mBlab/mobile
cd ~/mBlab/mobile
# Write the FAKE ColdScan app's AndroidManifest.xml
cat > coldscan-FAKE.xml <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="net.example.coldscan">
    <uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.RECORD_AUDIO" />
    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />
    <application android:label="ColdScan (FAKE)" android:debuggable="true" android:usesCleartextTraffic="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <activity android:name=".ExportSamplesActivity" android:exported="true">
            <intent-filter>
                <action android:name="net.example.coldscan.EXPORT" />
                <category android:name="android.intent.category.DEFAULT" />
            </intent-filter>
        </activity>
        <receiver android:name=".LabelReceiver">
            <intent-filter>
                <action android:name="net.example.coldscan.SET_LABEL" />
            </intent-filter>
        </receiver>
        <service android:name=".UploadService" android:exported="false" />
    </application>
</manifest>
EOF
# Write lint_manifest.py: reads an AndroidManifest.xml with xml.etree and checks it against stated rules
cat > lint_manifest.py <<'EOF'
"""Lint a FAKE AndroidManifest.xml with xml.etree. Teaching checker, stated rules:
A1 debuggable must not be true; A2 cleartext traffic must be off (default: true at targetSdk 27 or lower,
false at 28 or higher; a networkSecurityConfig takes over on API 24+); A3 allowBackup must be set false
(default true); C1 an exported component other than the launcher needs a permission; C2 a component with
an intent filter must declare exported (targetSdk 31+: required, else no build or install); C3 a permission the app defines must be signature level;
P1 every requested permission must be on the app's FAKE approved list. Usage: lint_manifest.py FILE..."""
import sys, xml.etree.ElementTree as ET
A = '{http://schemas.android.com/apk/res/android}'
APPROVED = {'net.example.coldscan': {'android.permission.CAMERA', 'android.permission.INTERNET'},
            'net.example.labelprint': {'android.permission.BLUETOOTH_CONNECT'}}

def lint(path):
    m = ET.parse(path).getroot()
    pkg, app = m.get('package'), m.find('application')
    sdk = m.find('uses-sdk')
    target = int(sdk.get(A + 'targetSdkVersion')) if sdk is not None else 1
    print('%s: package %s, targetSdk %d' % (path, pkg, target))
    bad = []
    if app.get(A + 'debuggable') == 'true':
        bad.append('A1 application debuggable="true"')
    clear = app.get(A + 'usesCleartextTraffic', 'true' if target <= 27 else 'false')
    if clear == 'true' and app.get(A + 'networkSecurityConfig') is None:
        bad.append('A2 cleartext traffic allowed (usesCleartextTraffic %s)' % clear)
    if app.get(A + 'allowBackup') != 'false':
        bad.append('A3 allowBackup is %s (default true): app data can leave the device in backups'
                   % app.get(A + 'allowBackup', 'not set'))
    defined = {p.get(A + 'name'): p.get(A + 'protectionLevel', 'normal') for p in m.findall('permission')}
    for c in [x for x in app if x.tag in ('activity', 'service', 'receiver', 'provider')]:
        name, exp = c.get(A + 'name'), c.get(A + 'exported')
        actions = {a.get(A + 'name') for a in c.iter('action')}
        perm = c.get(A + 'permission') or app.get(A + 'permission')
        if exp is None and c.find('intent-filter') is not None:
            bad.append('C2 %s %s has an intent filter but does not declare exported' % (c.tag, name))
        if exp == 'true' and not perm and 'android.intent.action.MAIN' not in actions:
            bad.append('C1 %s %s is exported with no permission: any app can call it' % (c.tag, name))
        if perm in defined and defined[perm] != 'signature':
            bad.append('C3 %s guards %s but its protectionLevel is %s' % (perm, name, defined[perm]))
    for u in sorted(x.get(A + 'name') for x in m.findall('uses-permission')):
        if u not in APPROVED.get(pkg, set()):
            bad.append('P1 requests %s, not on the approved list' % u)
    for b in bad:
        print('  FAIL', b)
    print('  result: %s (%d finding%s)' % ('PASS' if not bad else 'FAIL', len(bad), '' if len(bad) == 1 else 's'))

for path in sys.argv[1:]:
    lint(path)
EOF
# Lint the ColdScan manifest
python3 lint_manifest.py coldscan-FAKE.xml
)
```
```text
coldscan-FAKE.xml: package net.example.coldscan, targetSdk 35
  FAIL A1 application debuggable="true"
  FAIL A2 cleartext traffic allowed (usesCleartextTraffic true)
  FAIL A3 allowBackup is not set (default true): app data can leave the device in backups
  FAIL C1 activity .ExportSamplesActivity is exported with no permission: any app can call it
  FAIL C2 receiver .LabelReceiver has an intent filter but does not declare exported
  FAIL P1 requests android.permission.RECORD_AUDIO, not on the approved list
  FAIL P1 requests android.permission.REQUEST_INSTALL_PACKAGES, not on the approved list
  result: FAIL (7 findings)
```

- A debuggable build and explicit cleartext are both left over from development.
- ExportSamplesActivity can be started by any app on the scanner, with no permission in the way.
- LabelReceiver has an intent filter but never says whether it is exported. Since Android 12, an app that targets API level 31 or higher must declare `exported` on every component with an intent filter, or the build fails. ColdScan targets 35, so this manifest could not have shipped as written; ask the vendor which one they build from.
- RECORD_AUDIO and REQUEST_INSTALL_PACKAGES are not needed: Google Play restricts the second to apps whose core function is sending or receiving app packages and letting users install them. In a scanner it is a built-in way to sideload.

Three limits of this linter: C1 skips any component whose filter has the MAIN action; C3 judges only permissions defined in the same manifest; and a manifest with no `uses-sdk` counts as level 1, while one without `targetSdkVersion` stops with a traceback.

The manifest names no patch level, so ask Polar for three more things: each scanner's Android version, its security patch date, and until when the maker supplies fixes. After that date nothing gets fixed, so plan the replacement before it.

### Worked fixes

`plistlib` writes the corrected profile and Info.plist, and the manifest is rewritten. The Polar sync job gets no fix: its case is settled, so it is removed.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC; the shell also expands *.plist in C order
export LC_ALL=C TZ=UTC
# Work in the mobile lab folder ~/mBlab/mobile
cd ~/mBlab/mobile
# Stop here if the evidence folder has no copy of the job file: run the evidence block first
[ -f mac/evidence/net.example.polar-sync.plist ] || { echo "no copy in mac/evidence: run the evidence block first"; exit 1; }
# Run the Python below: write the fixed iPad profile (install keys false, a passcode payload), and fix ColdView's Info.plist in place
python3 - <<'EOF'
import plistlib
p = plistlib.load(open('ipad-FAKE.mobileconfig', 'rb'))
r = p['PayloadContent'][0]
for k in ('allowUIAppInstallation', 'allowMarketplaceAppInstallation', 'allowWebDistributionAppInstallation',
          'allowEnterpriseAppTrust', 'allowOpenFromManagedToUnmanaged'):
    r[k] = False
p['PayloadContent'].append({'PayloadType': 'com.apple.mobiledevice.passwordpolicy', 'PayloadVersion': 1,
    'PayloadIdentifier': 'net.example.coldstore.ipad.passcode', 'PayloadUUID': '00000000-0000-4000-8000-0000000c5002',
    'forcePIN': True, 'allowSimple': False, 'minLength': 6, 'maxInactivity': 2, 'maxFailedAttempts': 10})
plistlib.dump(p, open('ipad-fixed.mobileconfig', 'wb'))
info = plistlib.load(open('mac/ColdView.app/Contents/Info.plist', 'rb'))
del info['NSAppTransportSecurity'], info['NSMicrophoneUsageDescription']
plistlib.dump(info, open('mac/ColdView.app/Contents/Info.plist', 'wb'))
EOF
# Remove the polar-sync job from our copy of the Mac's files; on the Mac itself Joe does step 4
rm -f mac/LaunchAgents/net.example.polar-sync.plist
# Write the fixed ColdScan manifest
cat > coldscan-fixed.xml <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="net.example.coldscan">
    <uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35" />
    <permission android:name="net.example.coldscan.permission.EXPORT" android:protectionLevel="signature" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:label="ColdScan (FAKE)" android:allowBackup="false" android:usesCleartextTraffic="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <activity android:name=".ExportSamplesActivity" android:exported="true"
                  android:permission="net.example.coldscan.permission.EXPORT">
            <intent-filter>
                <action android:name="net.example.coldscan.EXPORT" />
                <category android:name="android.intent.category.DEFAULT" />
            </intent-filter>
        </activity>
        <receiver android:name=".LabelReceiver" android:exported="false">
            <intent-filter>
                <action android:name="net.example.coldscan.SET_LABEL" />
            </intent-filter>
        </receiver>
        <service android:name=".UploadService" android:exported="false" />
    </application>
</manifest>
EOF
# Lint the fixed iPad profile
python3 lint_profile.py ipad-fixed.mobileconfig
# Lint the fixed Mac files
python3 lint_mac.py mac/LaunchAgents/*.plist mac/ColdView.app/Contents/Info.plist
# Lint the fixed manifest
python3 lint_manifest.py coldscan-fixed.xml
)
```
```text
ipad-fixed.mobileconfig: "Cold Store iPads (FAKE)", payloads: com.apple.applicationaccess, com.apple.mobiledevice.passwordpolicy
  result: PASS (0 findings)
mac/LaunchAgents/net.example.coldview.agent.plist: launchd job net.example.coldview.agent, started by RunAtLoad
  program /Applications/ColdView.app/Contents/MacOS/coldview-agent --poll
  XML plist, result: PASS (0 findings)
mac/ColdView.app/Contents/Info.plist: app net.example.coldview, version 4.2 (FAKE)
  XML plist, result: PASS (0 findings)
coldscan-fixed.xml: package net.example.coldscan, targetSdk 35
  result: PASS (0 findings)
```

Every file passes. The sync job is gone; it didn't pass. ExportSamplesActivity stays exported, but only apps holding a signature-level permission, meaning apps signed with the same key, can start it. On a real Mac you would also check that the job stays gone, and the MDM report, not this file, tells you the iPads received the profile.

This block deletes keys from Info.plist, so a second run stops with a `KeyError`. To run it again, first rerun the block under "Linting the Mac files", which writes the original files back.

### Optional: your own Mac or Android phone

These boxes are not part of the lab, and no output is shown. Check only software and devices you own.

**macOS Terminal** (optional, your own Mac)

```
spctl -vvv --assess --type exec /Applications/AppYouOwn.app
codesign -dvv /Applications/AppYouOwn.app
csrutil status
```

`spctl --assess` tells whether software "will run with the system policies currently in effect", and `codesign -dvv` displays the signature. `csrutil status` only reads the SIP setting. Leave SIP on.

**Android Settings** (optional, your own phone)

```
Settings > Apps > Special app access > Install unknown apps
```

Turn off "Allow from this source" for any app you do not use to install others.

### Check your understanding

1. The iPad profile never mentioned allowUIAppInstallation, yet the linter failed it. Why, and what does that teach about reviewing any configuration file?
2. ColdView is signed and notarized. Why does that say nothing about the Polar sync job, and which of Gatekeeper, SIP and TCC would have stopped the job's script from being replaced?
3. A colleague wants to move the Polar sync script into /Applications and change its address to https, because the linter then prints PASS. Say what you do instead, in order, and which question stays open after the job is gone.

## Sector-specific operations

### The problem

The Cold Store does not only hold freezers. Its records fall under different rules: temperature logs that a quality system depends on, research sample custody, a manifest linking samples to donors, and a card terminal that takes storage fees. Kofi asks: does every system now get the strictest rule Northstar has heard of?

### Same control, different parameters

Most security controls do not change between sectors. Their parameters do: how fast a patch must go in, how long evidence is kept, and who must be told about an incident, by when. Some sectors add controls that collide with ordinary IT practice. Two real examples:

- The FDA's rule for electronic records, 21 CFR 11.10, requires validated systems (a validated system has been tested and documented to show it performs accurately, reliably and consistently as intended) and secure, computer-generated, time-stamped audit trails, kept at least as long as the records they cover. A validated system is not patched like a laptop: a change means revalidation, which is Change control with evidence attached.
- HIPAA sets a 60-calendar-day outer limit for notifying individuals of a breach of unsecured PHI (protected health information), as [Privacy and regulations](../27_Governance_risk_and_compliance/27-05_regulations.md) (Lesson 27.5) showed.

So tag each record with every sector that applies, let the strictest rule win per record, then roll records up to the systems that hold them. A system inherits the strictest rule of anything stored on it: the cost of mixing data. One exception: for retention, the longest duty wins only up to a rule that says delete. GDPR Article 5(1)(e) lets you keep personal data no longer than its purpose needs. Where such a limit meets a duty to keep, write CONFLICT and ask Rosa.

### Worked example: the Cold Store's records

`matrix-FAKE.json` holds FAKE rules for four sectors. Only the 60-day limit, the audit trail and the validated systems echo the real rules above; real values come from Rosa Morales (`rmorales`), the regulators and the contracts. The systems are the freezer historian (the database that stores sensor readings over time), the iPad app, the LIMS (laboratory information management system, which tracks samples) and the card kiosk.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the sector lab folder ~/mBlab/sector and move into it
mkdir -p ~/mBlab/sector && cd ~/mBlab/sector
# Write the FAKE sector matrix: the rules for four sectors
cat > matrix-FAKE.json <<'EOF'
{"note": "Sector rules (FAKE teaching values). Real values come from counsel, regulators and contracts.",
 "sectors": {
  "cold-chain": {"patch_days": 90, "validated": true, "retain_years": 3, "audit_trail": true,
                 "notify": [["QA lead (FAKE)", 24]]},
  "research":   {"patch_days": 30, "validated": false, "retain_years": 10, "audit_trail": false,
                 "notify": [["study sponsor and dana (FAKE)", 72]]},
  "health":     {"patch_days": 30, "validated": false, "retain_years": 6, "audit_trail": true,
                 "notify": [["rmorales, legal (FAKE)", 24], ["affected individuals, outer limit", 1440]]},
  "payments":   {"patch_days": 14, "validated": false, "retain_years": 1, "audit_trail": true,
                 "notify": [["card acquirer under contract (FAKE)", 24]]}}}
EOF
# Write the FAKE records and the systems that hold them
cat > records-FAKE.json <<'EOF'
{"note": "Northstar Cold Store records (FAKE)",
 "records": {
  "R1": {"name": "freezer temperature log", "system": "historian", "sectors": ["cold-chain"]},
  "R2": {"name": "sample custody register", "system": "ipad-app", "sectors": ["cold-chain", "research"]},
  "R3": {"name": "donor-linked sample manifest", "system": "lims", "sectors": ["research", "health"]},
  "R4": {"name": "storage-fee card terminal log", "system": "kiosk", "sectors": ["payments"]},
  "R5": {"name": "iPad inventory app cache", "system": "ipad-app", "sectors": ["research"]}}}
EOF
# Write sector.py: applies the matrix to the records; the strictest rule wins per record, then per system
cat > sector.py <<'EOF'
"""Apply a FAKE sector matrix to FAKE records: the strictest rule wins per record, then per system.
Patch: the shortest deadline; retention: the longest; audit trail: if any sector needs one;
a validated system patches only through a validated change. Usage: sector.py MATRIX RECORDS"""
import json, sys
S = json.load(open(sys.argv[1]))['sectors']
R = json.load(open(sys.argv[2]))['records']

def strict(sectors):
    return {'patch_days': min(S[s]['patch_days'] for s in sectors),
            'retain_years': max(S[s]['retain_years'] for s in sectors),
            'audit_trail': any(S[s]['audit_trail'] for s in sectors),
            'validated': any(S[s]['validated'] for s in sectors)}

print('%-3s %-30s %-9s %-23s %5s %6s %5s' % ('id', 'record', 'system', 'sectors', 'patch', 'retain', 'audit'))
for rid, r in sorted(R.items()):
    k = strict(r['sectors'])
    print('%-3s %-30s %-9s %-23s %4dd %5dy %5s' % (rid, r['name'], r['system'], ','.join(r['sectors']),
          k['patch_days'], k['retain_years'], 'yes' if k['audit_trail'] else 'no'))
print('--- per system')
for system in sorted({r['system'] for r in R.values()}):
    secs = sorted({s for r in R.values() if r['system'] == system for s in r['sectors']})
    k = strict(secs)
    line = '%-9s patch within %d days' % (system, k['patch_days'])
    if k['validated'] and k['patch_days'] < max(S[s]['patch_days'] for s in secs if S[s]['validated']):
        line += '; CONFLICT: validated system, so plan a validated change inside that deadline'
    elif k['validated']:
        line += '; validated: change window and revalidation'
    print(line)
EOF
# Apply the matrix to the records
python3 sector.py matrix-FAKE.json records-FAKE.json
)
```
```text
id  record                         system    sectors                 patch retain audit
R1  freezer temperature log        historian cold-chain                90d     3y   yes
R2  sample custody register        ipad-app  cold-chain,research       30d    10y   yes
R3  donor-linked sample manifest   lims      research,health           30d    10y   yes
R4  storage-fee card terminal log  kiosk     payments                  14d     1y   yes
R5  iPad inventory app cache       ipad-app  research                  30d    10y    no
--- per system
historian patch within 90 days; validated: change window and revalidation
ipad-app  patch within 30 days; CONFLICT: validated system, so plan a validated change inside that deadline
kiosk     patch within 14 days
lims      patch within 30 days
```

R2, the custody register, is both cold-chain and research, so it gets research's 30-day patch deadline, research's 10-year retention and cold-chain's audit trail. The iPad app shows the collision: it holds a validated cold-chain record, so each update needs a validated change, but within 30 days. Don't skip the patch: have the validation plan ready before it arrives, or move R2 off the iPads. The kiosk carries only payments data, so its shortest deadline stays off everything else.

The 30 days also cover iPadOS on every iPad with the app. They're the longest wait: a flaw that attackers already use goes first. Kofi tests the app on one updated iPad, Joe sends the update through the MDM, and Ana reads the versions in the inventory on the last day. Kofi owns the scanners, and they get the same rule: 30 days after the maker's patch, with Ana reading the security patch dates.

### When something happens: who is told, by when

On May 14, 2027 at 09:30 UTC a Cold Store iPad, IPD-07, is reported lost. `notify.py` lists the notices its records require.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the sector lab folder ~/mBlab/sector
cd ~/mBlab/sector
# Write notify.py: who must be told, by when, for an event touching FAKE records (hours after discovery, sorted by deadline)
cat > notify.py <<'EOF'
"""Who must be told, by when, for an event touching FAKE records. Deadlines are hours after discovery,
from the FAKE matrix; sorted by deadline. Usage: notify.py MATRIX RECORDS EVENT"""
import datetime as dt, json, sys
S = json.load(open(sys.argv[1]))['sectors']
R = json.load(open(sys.argv[2]))['records']
ev = json.load(open(sys.argv[3]))
found = dt.datetime.fromisoformat(ev['discovered'].replace('Z', '+00:00'))
print('%s: %s, discovered %s' % (ev['id'], ev['what'], ev['discovered']))
print('records: ' + ', '.join('%s %s' % (i, R[i]['name']) for i in ev['records']))
due = {}
for i in ev['records']:
    for s in R[i]['sectors']:
        for who, hours in S[s]['notify']:
            due.setdefault((hours, who), set()).add(s)
for (hours, who), secs in sorted(due.items()):
    t = (found + dt.timedelta(hours=hours)).strftime('%Y-%m-%d %H:%MZ')
    print('  by %s  %-38s (%s)' % (t, who, ','.join(sorted(secs))))
print('  notices: %d' % len(due))
EOF
# Write the FAKE event: iPad IPD-07 lost, discovered May 14, 2027 09:30 UTC, holding records R2 and R5
cat > ev-ipad-FAKE.json <<'EOF'
{"id": "EV-0514", "what": "Cold Store iPad IPD-07 lost (FAKE)", "discovered": "2027-05-14T09:30:00Z",
 "records": ["R2", "R5"]}
EOF
# List the notices the event requires
python3 notify.py matrix-FAKE.json records-FAKE.json ev-ipad-FAKE.json
)
```
```text
EV-0514: Cold Store iPad IPD-07 lost (FAKE), discovered 2027-05-14T09:30:00Z
records: R2 sample custody register, R5 iPad inventory app cache
  by 2027-05-15 09:30Z  QA lead (FAKE)                         (cold-chain)
  by 2027-05-17 09:30Z  study sponsor and dana (FAKE)          (research)
  notices: 2
```

Two notices: the QA lead within 24 hours for the custody register, and the study sponsor and Dana (`dana`) within 72 hours. The device response from [Endpoint management and remote work](../25_Data_email_and_endpoint_security/25-05_endpoint-management.md) (Lesson 25.5) runs alongside: lock, revoke sessions, retire through MDM. The passcode payload makes "lost" a lesser event.

### Check your understanding

4. A colleague asks why R2 takes its patch deadline from research but its audit trail from cold-chain. Explain the reasoning.
5. The ipad-app line says CONFLICT. Give two ways to resolve it without skipping the patch. Then say who does what, by when, for the next iPadOS update.

## Android app packages

### The problem

Polar's reply about the ColdScan manifest arrives in May 2027: they don't share source anymore, only the release they ship to the scanners. This file is what actually runs, so Ana has to check it before Northstar's MDM pushes it to forty scanners. In this lab there is no vendor, so you build the FAKE release yourself and then take it apart. Practice only on an app you built or one whose owner has given you written permission to test.

### What is inside an APK

An **Android package (APK)** is the file Android installs an app from: a ZIP archive holding the compiled manifest, the app's code as Dalvik bytecode in `classes.dex`, its resources, and its signatures. Four parts matter to a reviewer:

- `AndroidManifest.xml`, compiled into Android's binary XML, so a text editor shows noise and a tool has to decode it first.
- `classes.dex`, the app's Java or Kotlin code compiled to Dalvik bytecode, the format Android runs. Ubuntu's `dalvik-exchange` package produces it.
- `resources.arsc` and the `res/` folder: strings, layouts and XML files such as the network security configuration.
- The signatures. The oldest scheme, v1, is JAR signing; since Android 7.0 the v2 scheme signs the whole file from an APK Signing Block, and Android's documentation says any change to the APK, even to its ZIP metadata, invalidates that signature. The v3 scheme, from Android 9, adds more information to the block.

A signature proves that one key signed every byte, not who owns the key. Android's documentation says apps use self-signed certificates and that Android "doesn't perform CA verification for app certificates." Anyone who rebuilds an APK, a tester or an attacker, signs it with their own key, so what the signature tells you is whether this release came from the same key as the ones before it. The `apksigner` documentation adds one rule for builders: run `zipalign` before signing, because any change after signing breaks the signature.

### Worked example: build the FAKE ColdScan release

The block writes the app's source, a network security configuration and a `build.sh` that turns them into a signed APK with the tools from the install line in Before you start: `javac` against Android's API 23 library, `dalvik-exchange` for the dex file, `aapt` to compile the manifest and resources, `zipalign`, and `apksigner` with a FAKE key made by `keytool`. The source carries planted problems. Then it checks the signature and lists what is inside.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the app folder ~/mBlab/mobile/apk with folders for the Java source and the XML resources, and move into it
mkdir -p ~/mBlab/mobile/apk/src/net/example/coldscan ~/mBlab/mobile/apk/res/xml && cd ~/mBlab/mobile/apk
# Write the FAKE release manifest: it names a network security configuration and sets no allowBackup
cat > AndroidManifest.xml <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="net.example.coldscan"
    android:versionCode="7" android:versionName="2.4-FAKE">
    <uses-sdk android:minSdkVersion="29" android:targetSdkVersion="35" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:label="ColdScan (FAKE)" android:networkSecurityConfig="@xml/network_security_config">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
EOF
# Write the FAKE network security configuration: one pin for the API host, expiring June 30, 2026, and a debug override
cat > res/xml/network_security_config.xml <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">api.coldscan.example.net</domain>
        <pin-set expiration="2026-06-30">
            <pin digest="SHA-256">FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE000=</pin>
        </pin-set>
    </domain-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>
EOF
# Write the FAKE app code: one screen, with an API key written into the code
cat > src/net/example/coldscan/MainActivity.java <<'EOF'
package net.example.coldscan;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class MainActivity extends Activity {
    static final String API_BASE = "https://api.coldscan.example.net/v2/";
    static final String API_KEY = "NSFAKE-cs-7Q2-TEACHING-ONLY";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView t = new TextView(this);
        t.setText("ColdScan (FAKE) " + API_BASE);
        setContentView(t);
    }
}
EOF
# Write build.sh: source to signed APK; the FAKE key and its password are lab-only (a real release key never sits next to the source)
cat > build.sh <<'EOF'
#!/bin/bash
set -eu
rm -rf classes out && mkdir -p classes out
# compile the Java source against Android's API 23 library, as Java 8 class files, which dalvik-exchange reads
javac -Xlint:-options -source 8 -target 8 -bootclasspath /usr/lib/android-sdk/platforms/android-23/android.jar -d classes src/net/example/coldscan/MainActivity.java
# turn the class files into Dalvik bytecode
dalvik-exchange --dex --output=out/classes.dex classes
# compile the manifest and res/ into an unsigned APK; framework-res.apk supplies the android: attributes
aapt package -f -M AndroidManifest.xml -S res -I /usr/share/android-framework-res/framework-res.apk -F out/unsigned.apk
# add the dex file at the top level of the APK
(cd out && aapt add unsigned.apk classes.dex > /dev/null)
# align first: signing must be the last change
zipalign -f 4 out/unsigned.apk out/aligned.apk
# make the FAKE release key once (keytool reports on stderr; 2>&1 shows it)
[ -f fake-release.jks ] || keytool -genkeypair -keystore fake-release.jks -storepass FAKE-lab-only -keypass FAKE-lab-only -alias coldscan -keyalg RSA -keysize 2048 -validity 365 -dname "CN=ColdScan FAKE, O=Polar Facilities FAKE" 2>&1
# sign the aligned APK with the FAKE key; apksigner picks the signature schemes
apksigner sign --ks fake-release.jks --ks-key-alias coldscan --ks-pass pass:FAKE-lab-only --out coldscan-FAKE.apk out/aligned.apk
EOF
# Build the release (a fresh run also makes the key)
rm -f fake-release.jks && bash build.sh
# Check the signature, without the line about a source stamp the lab never adds
apksigner verify -v coldscan-FAKE.apk | grep -v SourceStamp
# Name the file type
file coldscan-FAKE.apk
# List the entries by name only (-Z1), since sizes and times are not the point
unzip -Z1 coldscan-FAKE.apk
# Show that the packed manifest is binary: Python reads its first 8 bytes from the ZIP
python3 -c "import zipfile; print(zipfile.ZipFile('coldscan-FAKE.apk').read('AndroidManifest.xml')[:8].hex(' '))"
)
```
```text
Generating 2,048 bit RSA key pair and self-signed certificate (SHA384withRSA) with a validity of 365 days
	for: CN=ColdScan FAKE, O=Polar Facilities FAKE
Verifies
Verified using v1 scheme (JAR signing): false
Verified using v2 scheme (APK Signature Scheme v2): false
Verified using v3 scheme (APK Signature Scheme v3): true
Verified using v4 scheme (APK Signature Scheme v4): false
Number of signers: 1
coldscan-FAKE.apk: Android package (APK), with AndroidManifest.xml, with APK Signing Block
AndroidManifest.xml
res/xml/network_security_config.xml
resources.arsc
classes.dex
META-INF/COLDSCAN.SF
META-INF/COLDSCAN.RSA
META-INF/MANIFEST.MF
03 00 08 00 d0 08 00 00
```

The `apksigner` tool reports `Verifies` and one signer. It picks the signature schemes from the app's `minSdkVersion`, and `verify` checks that the signature will be accepted on every Android version the APK supports, here API level 29 and up; on this run that was the v3 signature. `file` sees an APK with an APK Signing Block, and `unzip` lists the parts above. The manifest inside is binary: its first bytes are not `<?xml`, which is why the next block needs a decoder. Your key and signature differ from anyone else's; nothing printed depends on them.

### Taking it apart: apktool and jadx

Two tools do most of the static work, and they answer different questions. The first, apktool, decodes the binary manifest and resources back to readable XML and disassembles `classes.dex` with baksmali into **Smali**: the text form of Dalvik bytecode, one `.smali` file per class, which apktool can also assemble back into an APK. The second, jadx, a "Dex to Java decompiler", turns the same bytecode into Java. Its documentation warns that it usually can't decompile 100% of the code; as with the Decompiler in [Debuggers, decompilers and anti-analysis](../26_Malware_analysis/26-06_reverse-engineering-tools.md) (Lesson 26.6), the result reads like source but isn't the source. Ubuntu packages apktool 2.7.0; jadx is not in Ubuntu's archive, so the block downloads its 1.5.7 release (November 18, 2026) from the project's GitHub page into `~/mBlab/tools` and checks it against the SHA-256 digest GitHub publishes for that file.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make a folder for downloaded tools and move into it
mkdir -p ~/mBlab/tools && cd ~/mBlab/tools
# Download the jadx 1.5.7 release once (about 75 MB, GitHub)
[ -f jadx-1.5.7.zip ] || curl -sSL -o jadx-1.5.7.zip https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip
# Check the download against the digest GitHub lists for it; a mismatch stops the block
echo "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3  jadx-1.5.7.zip" | sha256sum -c
# Unpack it once into jadx-1.5.7 (no install, nothing outside this folder)
[ -d jadx-1.5.7 ] || unzip -q -d jadx-1.5.7 jadx-1.5.7.zip
# Work in the app folder
cd ~/mBlab/mobile/apk
# Decode the APK into decoded/ with apktool, overwriting any earlier decode (-f); its progress lines go to apktool.log
apktool d -f -o decoded coldscan-FAKE.apk > apktool.log
# List what apktool wrote
find decoded -type f | sort
# apktool moves uses-sdk out of the manifest into apktool.yml: show the SDK levels it recorded
grep -E 'minSdkVersion|targetSdkVersion' decoded/apktool.yml
# Lint the decoded manifest with the linter from the first concept
python3 ../lint_manifest.py decoded/AndroidManifest.xml
# Decompile to Java with jadx into jadx-out/, quietly (-q)
~/mBlab/tools/jadx-1.5.7/bin/jadx -q -d jadx-out coldscan-FAKE.apk
# Show the decompiled class
cat jadx-out/sources/net/example/coldscan/MainActivity.java
# Search the Smali and the Java for names that suggest secrets, case-insensitively (-i), with line numbers (-n)
grep -rni -E 'api_?key|secret|passw|token' decoded/smali jadx-out/sources | sort
)
```
```text
jadx-1.5.7.zip: OK
decoded/AndroidManifest.xml
decoded/apktool.yml
decoded/original/AndroidManifest.xml
decoded/original/META-INF/COLDSCAN.RSA
decoded/original/META-INF/COLDSCAN.SF
decoded/original/META-INF/MANIFEST.MF
decoded/res/values/public.xml
decoded/res/xml/network_security_config.xml
decoded/smali/net/example/coldscan/MainActivity.smali
  minSdkVersion: '29'
  targetSdkVersion: '35'
decoded/AndroidManifest.xml: package net.example.coldscan, targetSdk 1
  FAIL A3 allowBackup is not set (default true): app data can leave the device in backups
  result: FAIL (1 finding)
package net.example.coldscan;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/* JADX INFO: loaded from: classes.dex */
public class MainActivity extends Activity {
    static final String API_BASE = "https://api.coldscan.example.net/v2/";
    static final String API_KEY = "NSFAKE-cs-7Q2-TEACHING-ONLY";

    @Override // android.app.Activity
    protected void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        TextView textView = new TextView(this);
        textView.setText("ColdScan (FAKE) https://api.coldscan.example.net/v2/");
        setContentView(textView);
    }
}
decoded/smali/net/example/coldscan/MainActivity.smali:9:.field static final API_KEY:Ljava/lang/String; = "NSFAKE-cs-7Q2-TEACHING-ONLY"
jadx-out/sources/net/example/coldscan/MainActivity.java:10:    static final String API_KEY = "NSFAKE-cs-7Q2-TEACHING-ONLY";
```

`sha256sum -c` printed OK, so the zip is the file GitHub published. The apktool run wrote the decoded manifest, `apktool.yml`, the XML resources, one Smali file and an `original/` copy of the signed files. The linter's `targetSdk 1` is wrong for this APK: apktool moved `uses-sdk` into `apktool.yml`, which shows 35, and the linter treats a manifest without `uses-sdk` as level 1, the shortcut the first concept named. It still found what matters, `allowBackup` not set. A2 stayed quiet because the manifest names a network security configuration, which the linter accepts without opening; the next block opens it.

The Java from jadx is close to Polar's but not the same: the parameter `state` came back as `bundle`, and the `API_BASE` that Polar's `setText` call used came back written out as its value. Treat decompiled code as a reading aid, not as evidence of what the developer typed. The key needed no decompiler: the Smali line has it in plain text. That is CWE-798, Use of Hard-coded Credentials.

### Certificate pinning

TLS normally trusts any certificate that chains to a CA in the device's Trust store. **Certificate pinning** narrows that: the app accepts a server only if the certificate chain contains a public key the app already expects. On Android the network security configuration does it declaratively. Each `pin` is the base64 SHA-256 hash of a certificate's SubjectPublicKeyInfo, inside a `pin-set` for a domain. Google's page gives two rules that matter here: always include a backup pin, or a key change cuts the app off until an update ships; and an `expiration` date turns pinning off on that date. A `debug-overrides` section applies only when the app is debuggable and is "completely ignored" otherwise. OWASP's MASVS-NETWORK-2 asks that an app pin "all remote endpoints under the developer's control", and its MASTG tests 0242 and 0243 fail an app whose first-party domains have no pins, or pins whose expiration date has passed.

This is also why testers care. The proxy from [Using an intercepting proxy](../21_Web_and_API_security/21-02_intercepting-proxy.md) (Lesson 21.2) works by presenting its own CA's certificate; a pinned app refuses it, and the request never appears in the proxy. The weakness behind a missing or broken check is CWE-295, Improper Certificate Validation.

`check_nsc.py` applies those rules to the decoded APK as of a stated review date, May 20, 2027, the day Ana reviews the release; a fixed date keeps the output the same every time you run it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the app folder
cd ~/mBlab/mobile/apk
# Write check_nsc.py: checks a decoded APK's network security configuration against stated rules on a review date
cat > check_nsc.py <<'EOF'
"""Check the network security configuration of an APK decoded by apktool. Teaching checker, stated rules:
N1 the app names a networkSecurityConfig; N2 every domain-config has a pin-set (MASTG-TEST-0242);
N3 no pin-set has expired by the review date (MASTG-TEST-0243); N4 every pin-set has two or more pins (a backup);
N5 no cleartextTrafficPermitted="true"; N6 no user-added CAs outside debug-overrides.
debug-overrides count only when the manifest sets debuggable="true". Usage: check_nsc.py DECODED_DIR YYYY-MM-DD"""
import datetime, sys, xml.etree.ElementTree as ET
A = '{http://schemas.android.com/apk/res/android}'
d, on = sys.argv[1], datetime.date.fromisoformat(sys.argv[2])
app = ET.parse(d + '/AndroidManifest.xml').getroot().find('application')
ref, debug = app.get(A + 'networkSecurityConfig'), app.get(A + 'debuggable') == 'true'
print('%s: networkSecurityConfig %s, debuggable %s, review date %s' % (d, ref, app.get(A + 'debuggable', 'not set'), on))
bad = []
if ref is None:
    bad.append('N1 no networkSecurityConfig: nothing is pinned')
else:
    for c in ET.parse('%s/res/%s.xml' % (d, ref.lstrip('@'))).getroot():
        if c.tag == 'debug-overrides':
            print('  note: debug-overrides %s' % ('APPLY (debuggable)' if debug else 'ignored: not debuggable'))
            if not debug:
                continue
        where = ', '.join(x.text for x in c.findall('domain')) or c.tag
        if c.get('cleartextTrafficPermitted') == 'true':
            bad.append('N5 %s allows cleartext' % where)
        if c.find('trust-anchors/certificates[@src="user"]') is not None:
            bad.append('N6 %s trusts user-added CAs' % where)
        if c.tag != 'domain-config':
            continue
        ps = c.find('pin-set')
        if ps is None:
            bad.append('N2 %s has no pin-set' % where)
            continue
        exp, pins = ps.get('expiration'), ps.findall('pin')
        print('  %s: %d pin%s, expiration %s' % (where, len(pins), '' if len(pins) == 1 else 's', exp or 'none'))
        if exp and datetime.date.fromisoformat(exp) < on:
            bad.append('N3 %s pins expired %s: pinning is off, any trusted CA is accepted' % (where, exp))
        if len(pins) < 2:
            bad.append('N4 %s has no backup pin' % where)
for b in bad:
    print('  FAIL', b)
print('  result: %s (%d finding%s)' % ('PASS' if not bad else 'FAIL', len(bad), '' if len(bad) == 1 else 's'))
EOF
# Check the decoded release as of the review date
python3 check_nsc.py decoded 2027-05-20
)
```
```text
decoded: networkSecurityConfig @xml/network_security_config, debuggable not set, review date 2027-05-20
  api.coldscan.example.net: 1 pin, expiration 2026-06-30
  note: debug-overrides ignored: not debuggable
  FAIL N3 api.coldscan.example.net pins expired 2026-06-30: pinning is off, any trusted CA is accepted
  FAIL N4 api.coldscan.example.net has no backup pin
  result: FAIL (2 findings)
```

Two findings. The pin set expired on June 30, 2026, almost eleven months before the review, so since then the app has checked the API host like any other: against the CAs it trusts by default, which for an app targeting API level 28 or later are the system CAs. The pin is still in the file, which is how a reader misses it. There is no backup pin either, so with an unexpired pin set a new server key would cut every scanner off until an update shipped. The debug override trusts user-added CAs, but Android ignores it because this release is not debuggable. Before reporting N3, MASTG-TEST-0243 asks you to confirm the app really connects to that domain; the jadx output shows `API_BASE` on it.

### Worked fix: a release that passes

The block plays Polar's part. The manifest gains `allowBackup="false"`, the configuration gets two pins with no expiration date and loses the debug override, and the API key leaves the app. The real fix moves that key to the server, as [Secrets in code and pipelines](../20_Secure_development_and_supply_chain/20-05_secrets-in-code.md) (Lesson 20.5) describes, and revokes the leaked one. Then the block rebuilds with the same key and runs every check again.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the app folder
cd ~/mBlab/mobile/apk
# Add allowBackup="false" to the application element (sed edits the manifest in place)
sed -i 's|<application android:label="ColdScan (FAKE)"|<application android:label="ColdScan (FAKE)" android:allowBackup="false"|' AndroidManifest.xml
# Write the fixed configuration: two FAKE pins (current key and backup key), no expiration, no debug override
cat > res/xml/network_security_config.xml <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">api.coldscan.example.net</domain>
        <pin-set>
            <pin digest="SHA-256">FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE000=</pin>
            <pin digest="SHA-256">FAKEBACKUPFAKEBACKUPFAKEBACKUPFAKEBACKUP00=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
EOF
# Remove the line holding the API key from the Java source (sed deletes the matching line)
sed -i '/API_KEY/d' src/net/example/coldscan/MainActivity.java
# Rebuild with the same FAKE key (keytool is skipped, so build.sh prints nothing)
bash build.sh
# Check the signature again
apksigner verify coldscan-FAKE.apk && echo "signature verifies"
# Decode the new release over the old decode, progress lines to apktool.log
apktool d -f -o decoded coldscan-FAKE.apk > apktool.log
# Decompile it again over the old output
~/mBlab/tools/jadx-1.5.7/bin/jadx -q -d jadx-out coldscan-FAKE.apk
# Lint the decoded manifest
python3 ../lint_manifest.py decoded/AndroidManifest.xml
# Check the pins as of the review date
python3 check_nsc.py decoded 2027-05-20
# Search for secrets again; grep finds nothing and exits 1, so say so instead of stopping the block
grep -rni -E 'api_?key|secret|passw|token' decoded/smali jadx-out/sources || echo "no secret-like names found"
)
```
```text
signature verifies
decoded/AndroidManifest.xml: package net.example.coldscan, targetSdk 1
  result: PASS (0 findings)
decoded: networkSecurityConfig @xml/network_security_config, debuggable not set, review date 2027-05-20
  api.coldscan.example.net: 2 pins, expiration none
  result: PASS (0 findings)
no secret-like names found
```

Every check passes on the rebuilt release, and no secret-like name is left. Two limits: the pins are FAKE, so this lab never shows they match a real server's keys (a reviewer hashes the server's actual public key and compares); and deleting the key from the code does nothing about copies of the old APK already on scanners, which is why the old key is revoked, not just removed.

### Dynamic testing, and why this lab stops here

Static work shows what a release contains; dynamic testing shows what it does while it runs: which hosts it calls, what it stores, whether the pin holds. That needs an Android device or emulator. Google's emulator documentation says a hardware-accelerated emulator can't run inside another virtual machine and must run directly on the host computer. WSL2 is a virtual machine, and installing the Android SDK on your own PC is outside this course's lab rules, so these tools are not run here:

- adb, the Android Debug Bridge, is "a versatile command-line tool that lets you communicate with a device": `adb devices`, `adb install`, `adb shell`, `adb push`. A phone needs USB debugging turned on under Developer options.
- Frida hooks functions in a running app, the Hooking idea from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6). Its Android guide needs a rooted device or an emulator, with frida-server started as root.
- MobSF, the Mobile Security Framework, automates static and dynamic analysis of an APK; its README runs it as a Docker container.
- OWASP's MASTG technique 0012 lists how testers get past pinning in their own setups: hooking the pin check with Frida, or replacing the pins with apktool and rebuilding. The rebuilt APK carries the tester's key, not the vendor's.

So pinning protects users from interception on networks they don't control. It doesn't keep the owner of a rooted device out of the app's traffic.

### Check your understanding

6. Polar's release passed `apksigner verify`. What does that prove about the APK, and what does it not prove?
7. On May 20, 2027 the first release still had a pin set for its API host. Why did `check_nsc.py` say pinning was off, and what would a reviewer confirm before reporting it?
8. The jadx output showed the API key, yet the Java code jadx printed was not the code Polar wrote. Name one difference the run showed, and say why the key was readable anyway.

## Common mistakes

**Reading only what a profile says.** Restrictions default to allowed. Lint for absent keys, and set every key your policy depends on explicitly.

**Trusting signatures to judge persistence.** Gatekeeper, notarization and SIP do not review what a launch agent runs from a user-writable folder. Review launchd jobs yourself.

**Shipping development settings.** The debuggable flag, cleartext traffic and broad permissions often start as conveniences. Lint every build that leaves the developer, and check the built APK, not only its source: the release is what runs.

**Taking the linter's PASS as the answer.** A file says what should be applied; the MDM report or the device says what is. And a linter checks paths and values, not purpose: when nobody can explain a startup job, keep a copy, cut it off and ask before you change or remove anything.

**Letting the fastest deadline break a validated system.** A 30-day patch rule on a validated system needs a validation plan, not an exception and not a skipped patch.

## Try it

This exercise takes about 50 minutes. Parts 1, 3 and 4 run in `~/mBlab/mobile`, Part 2 in `~/mBlab/sector`, and Part 5 is written, with no command. The parts use files the worked examples made: the three linters and `ipad-fixed.mobileconfig` in `~/mBlab/mobile`, and `matrix-FAKE.json`, `records-FAKE.json` and `notify.py` in `~/mBlab/sector`. If one is missing (a traceback ending in `No such file or directory`), rerun the worked examples' blocks in order from the first. Each part writes its own new file, so running a part twice gives the same result.

**Part 1: Lint a request to relax auto-lock**

Purpose: see how the linter treats a change request before you decide what to tell the requester.

Do: the lab team asks for a 15-minute auto-lock on their iPads because 2 minutes interrupts long sample counts. The block copies the fixed profile into `ipad-lab-request.mobileconfig` with `maxInactivity` set to 15 and lints the copy; `ipad-fixed.mobileconfig` is not changed.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the mobile lab folder ~/mBlab/mobile
cd ~/mBlab/mobile
# Run the Python below: copy the fixed profile to ipad-lab-request.mobileconfig with maxInactivity set to 15
python3 - <<'EOF'
import plistlib
p = plistlib.load(open('ipad-fixed.mobileconfig', 'rb'))
for x in p['PayloadContent']:
    if x['PayloadType'] == 'com.apple.mobiledevice.passwordpolicy':
        x['maxInactivity'] = 15
plistlib.dump(p, open('ipad-lab-request.mobileconfig', 'wb'))
EOF
# Lint the copy
python3 lint_profile.py ipad-lab-request.mobileconfig
)
```
```text
ipad-lab-request.mobileconfig: "Cold Store iPads (FAKE)", payloads: com.apple.applicationaccess, com.apple.mobiledevice.passwordpolicy
  FAIL passcode: maxInactivity is 15 minutes, want 5 or less
  result: FAIL (1 finding)
```

Expected: one finding, the `maxInactivity` line, and `result: FAIL (1 finding)`; everything else in the profile still passes. Apple allows 0 to 15 minutes for this key, so a device would accept 15: only Northstar's policy refuses it. What should Pat answer? Keep your answer for Part 5.

If it differs: five findings mean the copy was made from `ipad-FAKE.mobileconfig`, not the fixed profile; rerun the Worked fixes block, then this one. A missing `ipad-fixed.mobileconfig` means the Worked fixes block has not run in this folder.

**Part 2: Re-run the notices when the scope grows**

Purpose: practice updating who must be told, by when, when new evidence adds a record to an incident.

Do: Joe finds that IPD-07 had also cached the donor-linked manifest, R3. The block writes a second event file with R3 added and the same discovery time, and runs `notify.py` on it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the sector lab folder ~/mBlab/sector
cd ~/mBlab/sector
# Write the second FAKE event file: the same discovery time, with R3 added
cat > ev-ipad2-FAKE.json <<'EOF'
{"id": "EV-0514b", "what": "IPD-07 also cached a donor-linked manifest (FAKE)", "discovered": "2027-05-14T09:30:00Z",
 "records": ["R2", "R3", "R5"]}
EOF
# List the notices the second event requires
python3 notify.py matrix-FAKE.json records-FAKE.json ev-ipad2-FAKE.json
)
```
```text
EV-0514b: IPD-07 also cached a donor-linked manifest (FAKE), discovered 2027-05-14T09:30:00Z
records: R2 sample custody register, R3 donor-linked sample manifest, R5 iPad inventory app cache
  by 2027-05-15 09:30Z  QA lead (FAKE)                         (cold-chain)
  by 2027-05-15 09:30Z  rmorales, legal (FAKE)                 (health)
  by 2027-05-17 09:30Z  study sponsor and dana (FAKE)          (research)
  by 2027-07-13 09:30Z  affected individuals, outer limit      (health)
  notices: 4
```

Expected: `notices: 4`. Read the last column: two new lines are marked `(health)`. Every deadline counts from the same discovery time, 2027-05-14 09:30 UTC: 24 hours for legal and 1440 hours (60 days) for affected individuals, which lands on July 13. What changed?

If it differs: a traceback ending in `KeyError` means `records-FAKE.json` lacks R3; rerun the block under "Worked example: the Cold Store's records". Different times mean the `discovered` value was changed: the script reads only that value, never the clock, so your time zone does not matter.

**Part 3: Lint a second vendor app**

Purpose: practice reading a manifest for defaults and for a permission that does not limit callers.

Do: Polar sends a second app for the scanners, LabelPrint (FAKE). The block writes its manifest and lints it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the mobile lab folder ~/mBlab/mobile
cd ~/mBlab/mobile
# Write the FAKE LabelPrint app's manifest
cat > labelprint-FAKE.xml <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="net.example.labelprint">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="27" />
    <permission android:name="net.example.labelprint.permission.PRINT" android:protectionLevel="normal" />
    <uses-permission android:name="android.permission.BLUETOOTH_CONNECT" />
    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />
    <application android:label="LabelPrint (FAKE)" android:allowBackup="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service android:name=".PrintService" android:exported="true"
                 android:permission="net.example.labelprint.permission.PRINT" />
        <provider android:name=".LabelProvider" android:authorities="net.example.labelprint.labels"
                  android:exported="true" />
    </application>
</manifest>
EOF
# Lint the LabelPrint manifest
python3 lint_manifest.py labelprint-FAKE.xml
)
```
```text
labelprint-FAKE.xml: package net.example.labelprint, targetSdk 27
  FAIL A2 cleartext traffic allowed (usesCleartextTraffic true)
  FAIL C3 net.example.labelprint.permission.PRINT guards .PrintService but its protectionLevel is normal
  FAIL C1 provider .LabelProvider is exported with no permission: any app can call it
  FAIL P1 requests android.permission.REQUEST_INSTALL_PACKAGES, not on the approved list
  result: FAIL (4 findings)
```

Expected: four findings, A2, C3, C1 and P1, and `result: FAIL (4 findings)`. Which finding comes from a default rather than anything written in the file?

If it differs: a traceback naming `lint_manifest.py` means the block under "Android: the manifest" has not run in `~/mBlab/mobile`; rerun it, then this one. Any other count usually means the heredoc was pasted only in part; paste the whole block again, which rewrites `labelprint-FAKE.xml`.

**Part 4: Lint a launch agent outside a user folder**

Purpose: see which of the Mac rules catch a program in /usr/local, a folder SIP leaves writable to installers.

Do: the block writes a FAKE launch agent for a ColdView helper into a new folder, `mac-try`, so the worked example's files are not touched, and lints it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the mobile lab folder ~/mBlab/mobile
cd ~/mBlab/mobile
# Make a new folder mac-try, so the worked example's files are not touched
mkdir -p mac-try
# Run the Python below: write a FAKE launch agent for a ColdView helper into mac-try
python3 - <<'EOF'
import plistlib
job = {'Label': 'net.example.coldview.helper', 'RunAtLoad': True,
       'ProgramArguments': ['/usr/local/bin/coldview-helper', '--sync']}
with open('mac-try/net.example.coldview.helper.plist', 'wb') as f:
    plistlib.dump(job, f)
EOF
# Lint the helper's launch agent
python3 lint_mac.py mac-try/net.example.coldview.helper.plist
)
```
```text
mac-try/net.example.coldview.helper.plist: launchd job net.example.coldview.helper, started by RunAtLoad
  program /usr/local/bin/coldview-helper --sync
  FAIL L3 program is not inside an app bundle in /Applications
  XML plist, result: FAIL (1 finding)
```

Expected: one block of lint output for `net.example.coldview.helper`. Note which of L1 to L4 fired and which did not, and compare L1's folder list, `USER_WRITABLE` in `lint_mac.py`, with the folders Apple says installers can still write to.

If it differs: a traceback naming `lint_mac.py` means the block in Linting the Mac files has not run in `~/mBlab/mobile`; rerun it, then this one.

**Part 5: Write the reply on the auto-lock request**

Purpose: practice the reviewer's decision and writing, not only running a tool.

Do: write four to six sentences from Pat to the lab team that (a) say whether the 15-minute auto-lock from Part 1 is approved, (b) name the risk from the records the iPads hold (R2 and R5, and what Part 2 showed when R3 was cached too), (c) offer at least one alternative that keeps the counts moving, and (d) if you allow any exception, name its risk owner, its end date and the check someone can rerun to see it is still in place. No command is needed.

Expected: compare your reply with Try it answer 5. A good reply does not just say no, and any exception has an owner, an end date and a check.

If it differs: if your reply approves the change with no owner or end date, reread Policy exception in [Risk registers and treatment](../27_Governance_risk_and_compliance/27-01_risk-management.md) (Lesson 27.1) and try again.

## Summary

- Phones and Macs are defended mostly by what the platform enforces and how the device is configured; Operation Triangulation was found from network traffic and backups, not from inside the phones.
- The app sandbox confines each app; sideloading and jailbreaking are the two ways around it. Restrictions keys in a configuration profile default to allowed, so a review must catch what is absent.
- Gatekeeper and notarization judge where software came from and whether it carries known malware; SIP protects system locations; TCC gates private data. None reviews a launch agent in a user-writable folder.
- A startup job nobody can explain is a question before it is a fix: keep a copy, cut it off, ask its supposed owner, then remove it, and find out what it already sent.
- An Android manifest shows debuggable builds, cleartext traffic, backups, exported components and permissions; defaults change with the target API level.
- Sector rules change the parameters of the same controls: patch deadlines, evidence retention and who is told by when.
- Tag records with every sector, let the strictest rule win per record (a rule that says delete limits how long you keep), roll up to systems, and plan for validated systems before the patch arrives.
- An APK is a signed ZIP that apktool and jadx turn back into readable XML, Smali and Java, so any key it carries is readable; check its pins for an expiration date and a backup pin.

### Key terms

- **App sandbox:** a restriction, enforced by the operating system, that confines each app to its own data and to the resources it has been granted.
- **Sideloading:** installing an app from somewhere other than the platform's official store, bypassing the store's review.
- **Jailbreak:** an unauthorized modification of iOS (or rooting, on Android) that removes the platform's security restrictions so code the system would not allow can run.
- **Configuration profile:** an Apple property list file, usually ending in .mobileconfig, that carries settings payloads such as passcode, restrictions, Wi-Fi and certificates for Apple devices.
- **Gatekeeper:** the macOS check that, before downloaded software first opens, verifies an identified developer, notarization and integrity, and asks the user for approval.
- **Notarization:** Apple's automated scan of Developer ID-signed software for malicious content and code-signing problems, which issues a ticket Gatekeeper can find.
- **System Integrity Protection (SIP):** a macOS protection that keeps critical system locations read-only for every process, with or without administrator rights, except Apple-signed ones.
- **Transparency, Consent, and Control (TCC):** the macOS framework that makes apps get the user's consent, or an MDM policy, before they reach protected data and devices.
- **Android package (APK):** the signed ZIP archive Android installs an app from, holding the compiled manifest, Dalvik bytecode in classes.dex, resources and signatures.
- **Smali:** the text form of Dalvik bytecode that apktool's baksmali writes, one file per class, and that apktool can assemble back into an APK.
- **Certificate pinning:** an app accepting a server only if its certificate chain contains a public key the app already expects; on Android, SHA-256 pins in the network security configuration.

## Check your answers

1. **Absent means default, and the default is true.** Apple documents allowUIAppInstallation as true unless set, so a profile that never mentions it allows App Store installs. Review any configuration for the settings your policy depends on, including those not written down, and set them explicitly.
2. **ColdView's signature covers ColdView, not a script in /Users/Shared.** The job runs a shell script that no Gatekeeper prompt sees, and SIP does not protect /Users. TCC would not stop it either; it gates access to private data, not who edits a script. None of the three would have stopped the replacement, which is why the linter checks the path.
3. **Stop, and treat it as an unexplained upload first.** Keep the script, the job file and all the log lines with their hashes; tell Kofi, block the address, turn the job off and look for it on other machines; ask Polar in writing whether it is theirs; remove it after the answer. Changing the path and the address only makes the linter quiet, and it overwrites the evidence. What stays open is the data already sent: what was in it, who could read it on the way, and who still holds it.
4. **The strictest rule wins per parameter.** Research has the shorter patch deadline (30 days against 90) and the longer retention (10 years against 3); cold-chain is the one that requires an audit trail. Each parameter is taken from whichever sector is strictest for it. Retention has a ceiling: where a rule says delete, such as GDPR Article 5(1)(e) for personal data, mark a CONFLICT and ask legal.
5. **Prepare or separate.** Write and test the validation plan for iPad app updates in advance, so a validated change can happen within 30 days; or move the custody register off the iPads to a validated system with its own window, so the iPads carry only research data. For iPadOS: Kofi tests the app on one updated iPad, Joe sends the update to all of them within 30 days, or at once if attackers already use the flaw, and Ana checks the versions in the inventory. An iPad that missed it is named, with a reason.
6. **One key signed every byte, and nothing has changed since.** It doesn't prove the key is Polar's: Android does no CA verification of app certificates, and this lab's key was made by keytool a minute earlier. Compare the signer's certificate, which `apksigner verify --print-certs` shows, with the one on releases you already trust.
7. **The pin set's expiration date, June 30, 2026, had passed.** From that date Android stops enforcing the pins, and the host is checked against the trusted CAs like any other. MASTG-TEST-0243 asks you to confirm the app really connects to that domain before you report it; the decompiled `API_BASE` shows it does.
8. **`state` came back as `bundle`** (or: the `API_BASE` in `setText` came back as its value). The key was readable because it was stored as a string in `classes.dex`: the Smali line showed it with no decompiling at all. Anything in an APK can be read by whoever holds the file.

**Try it answers.**

1. The run printed `FAIL passcode: maxInactivity is 15 minutes, want 5 or less` and `result: FAIL (1 finding)`. **The linter refuses it, and Pat should not just approve it.** These iPads hold cold-chain and research records and get lost. If the 2-minute lock really blocks the work, the answer is a documented, time-limited policy exception with the risk owner's name on it, or a different setting for a dedicated, never-removed counting device, not a quiet edit.
2. The run printed `notices: 4` instead of 2, adding `rmorales, legal (FAKE)` by `2027-05-15 09:30Z` and `affected individuals, outer limit` by `2027-07-13 09:30Z`, both marked health. **One cached file brought in a new sector.** The 60-day line is an outer limit, not a target, and legal is involved within a day. Keeping R3 off the iPads would have kept those notices out. `notify.py` lists every clock that could apply; whether the loss is a notifiable breach at all is Rosa's call (HIPAA's rule covers unsecured PHI, so how the iPad's data was protected matters).
3. The run printed four findings: `A2 cleartext traffic allowed (usesCleartextTraffic true)`, `C3 ... protectionLevel is normal`, `C1 provider .LabelProvider is exported with no permission` and `P1 requests android.permission.REQUEST_INSTALL_PACKAGES`. **A2 comes from a default.** The manifest never sets usesCleartextTraffic, but it targets API level 27, where the default is true. C3 matters too: a permission guards the print service, but at normal level it does not limit callers to apps signed with the same key, as a signature-level permission would.
4. Compare your output with the code. L1's list, `USER_WRITABLE`, names /Users/, home folders and the temporary folders only, so a program in /usr/local does not trip it, although Apple's SIP page lists /usr/local as a place third-party installers can still write. **A rule list is only as good as its folders.** L3 is the rule meant to catch a program outside an app bundle in /Applications; on a real Mac you would also check who owns /usr/local/bin and whether the helper is signed.
5. **Decline the 15 minutes as asked, offer a way forward.** A reply that works: "We can't set a 15-minute auto-lock on the Cold Store iPads: they hold the custody register and the inventory cache, and a lost, unlocked iPad that has cached a donor manifest means a legal notice within a day and possibly notices to the people affected. Two options: we pilot one dedicated counting iPad that never leaves the counting room, or we raise the lock to 5 minutes, the policy maximum. If you still need 15 minutes, send a policy exception request; the lab lead who asks would sign as risk owner, it would end on a date we agree, and Joe would confirm monthly that lint_profile.py still shows only the agreed maxInactivity finding." Any reply with a decision, the risk in terms of the records, an alternative, and an owner, end date and check for any exception is right.

## Sources and further reading

Sources checked November 8, 2026 (UTC) and rechecked November 20, 2026 (Module B review; the support.apple.com pages read in the desktop app's browser, the Apple Developer pages through their JSON). The Android app packages sources were read on December 4, 2026 through a fetch that summarizes each page, and the tools' options were checked in their own help output in WSL. Northstar Cold Store, Polar Facilities, the apps, profiles, records and sector matrix are made-up teaching data.

- Kaspersky Securelist, [Operation Triangulation: iOS devices targeted with previously unknown malware](https://securelist.com/operation-triangulation/109842/) (June 1, 2023): the zero-click iMessage infection, deleted message and attachment, discovery through monitoring the corporate mobile Wi-Fi, offline backups and MVT, the BackupAgent indicator and traces back to 2019.
- Kaspersky Securelist, [In search of the Triangulation: triangle_check utility](https://securelist.com/find-the-triangulation-utility/109867/) (June 2, 2023): the backup-scanning tool and its DETECTED and SUSPICION results.
- Kaspersky Securelist, [Operation Triangulation: The last (hardware) mystery](https://securelist.com/operation-triangulation-the-last-hardware-mystery/111669/) (December 27, 2023): the four CVEs, the hardware-register bypass of kernel memory protection and the iOS 16.6 fix for CVE-2023-38606.
- Android Open Source Project, [Application sandbox](https://source.android.com/docs/security/app-sandbox) (last updated September 30, 2026): one UID per app, the kernel-level sandbox covering native code.
- Android Developers, [activity element](https://developer.android.com/guide/topics/manifest/activity-element) and [application element](https://developer.android.com/guide/topics/manifest/application-element): exported and permission; debuggable, usesCleartextTraffic and its API-level defaults, allowBackup.
- Android Developers, [Android developer verification](https://developer.android.com/developer-verification) (read November 20, 2026): the September 30, 2026 start for users who install from participating stores in four countries on Android 8 (API level 26) or later, global expansion in 2027 and the advanced flow.
- Google, [Download apps to your Pixel phone](https://support.google.com/pixelphone/answer/7391672?hl=en) and Google Play Console Help, [Use of the REQUEST_INSTALL_PACKAGES permission](https://support.google.com/googleplay/android-developer/answer/12085295?hl=en): the Install unknown apps setting and its warning; Play's restriction on the install-packages permission.
- Apple, [Gatekeeper and runtime protection in macOS](https://support.apple.com/guide/platform-support/gatekeeper-and-runtime-protection-supbb8762b42/web) (Apple Platform Support, October 21, 2026): identified developer, known-malware check, notarization, integrity, first-launch approval, App Store-only option, App Store apps sandboxed.
- Apple Developer, [Notarizing macOS software before distribution](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) and [Resolving common notarization issues](https://developer.apple.com/documentation/security/resolving-common-notarization-issues): the notary service, "not App Review", tickets, and the spctl and codesign commands.
- Apple, [About System Integrity Protection on your Mac](https://support.apple.com/102149) (March 20, 2025), [System Integrity Protection](https://support.apple.com/guide/security/secb7ea06b49) (Apple Platform Security, February 18, 2021) and Apple Developer, [Disabling and Enabling System Integrity Protection](https://developer.apple.com/documentation/security/disabling-and-enabling-system-integrity-protection): protected and writable locations, the read-only policy regardless of privileges, csrutil from Recovery mode.
- Apple, [Controlling app access to files in macOS](https://support.apple.com/guide/security/secddd1d86a6/web) (Apple Platform Security, February 18, 2021) and [Privacy Preferences Policy Control MDM payload settings](https://support.apple.com/guide/deployment/privacy-preferences-policy-control-payload-dep38df53c2a/web) (Apple Platform Deployment, July 29, 2024): consent for protected folders and full storage access; supervision requirement and deny wording for camera, microphone and screen recording.
- Apple Developer, [Passcode](https://developer.apple.com/documentation/devicemanagement/passcode) and [Restrictions](https://developer.apple.com/documentation/devicemanagement/restrictions), with the key definitions in Apple's [device-management repository](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.applicationaccess.yaml): payload types, user-enrollment behavior, allow-key defaults and supervision.
- Apple, [launchctl manual page](https://keith.github.io/xcode-man-pages/launchctl.1.html) (a copy of Apple's page, read January 1, 2027): a disabled service can't be loaded until it is enabled again, also after a restart; `bootout` removes it from the running system.
- Apple Developer, [NSAllowsArbitraryLoads](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nsallowsarbitraryloads), its narrower keys for [web views](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nsallowsarbitraryloadsinwebcontent) and [media](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nsallowsarbitraryloadsformedia) (read January 2, 2027) and [Creating Launch Daemons and Agents](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) (Documentation Archive, 2016): ATS off for all connections; launch agent locations, ProgramArguments and KeepAlive.
- Apple, launchd's manual page [launchd.plist(5)](https://github.com/apple-oss-distributions/launchd/blob/main/man/launchd.plist.5) (the copy in Apple's published source, read January 1, 2027): RunAtLoad is false by default, KeepAlive, and the keys that start a job; Apple Developer, [NSExceptionDomains](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nsexceptiondomains): plain HTTP exceptions for one domain.
- Apple, [About Lockdown Mode](https://support.apple.com/en-us/105120) (September 14, 2026) and [Apple security releases](https://support.apple.com/en-us/100100), both read December 31, 2026: what Lockdown Mode limits, no new profile or enrollment while it is on, not an MDM setting; the newest fix for each iPadOS version.
- Apple, [Unauthorized modification of iOS](https://support.apple.com/HT201954): jailbreaking bypasses security features.
- Apple, [Security of runtime process in iOS, iPadOS, and visionOS](https://support.apple.com/guide/security/security-of-runtime-process-sec15bfe098e/web) (Apple Platform Security, read November 20, 2026): all third-party apps are sandboxed.
- Android Developers, [Behavior changes: apps targeting Android 12](https://developer.android.com/about/versions/12/behavior-changes-12): safer component exporting, explicit android:exported for components with intent filters, build failure and no install on Android 12 or later.
- Android Developers, [Intents and intent filters](https://developer.android.com/guide/components/intents-filters), [permission element](https://developer.android.com/guide/topics/manifest/permission-element) and [uses-sdk element](https://developer.android.com/guide/topics/manifest/uses-sdk-element): intent and intent filter definitions; normal and signature protection levels; targetSdkVersion defaulting to minSdkVersion.
- OWASP, [Mobile Application Security Verification Standard (MASVS)](https://mas.owasp.org/MASVS/): the control groups behind the manifest checks: MASVS-STORAGE (backups), MASVS-NETWORK (cleartext) and MASVS-PLATFORM (exported components and permissions).
- Apple, [About Apple device supervision](https://support.apple.com/guide/deployment/about-device-supervision-dep1d89f0bff/web) (Apple Platform Deployment, September 17, 2026): supervision for organization-owned devices, Automated Device Enrollment and Apple Configurator.
- Apple, device-management repository, [Passcode payload definition](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.mobiledevice.passwordpolicy.yaml) (read November 14, 2026): payload description, maxInactivity range 0 to 15 minutes, maxFailedAttempts 2 to 11, Shared iPad not allowed, deprecated from iOS and macOS 27.0.
- Legal Information Institute, [45 CFR 164.404 Notification to individuals](https://www.law.cornell.edu/cfr/text/45/164.404): notice without unreasonable delay and no later than 60 calendar days after discovery of a breach of unsecured PHI.
- US eCFR, [21 CFR 11.10 Controls for closed systems](https://www.ecfr.gov/current/title-21/chapter-I/subchapter-A/part-11/subpart-B/section-11.10) (read November 20, 2026; title 21 up to date as of November 18, 2026): validation for accuracy, reliability and consistent intended performance, limited access, and audit trails retained at least as long as the subject records.
- Android Developers, [Network security configuration](https://developer.android.com/privacy-and-security/security-config) (last updated August 28, 2026): domain-config, pin-set and its expiration, SHA-256 pins of the SubjectPublicKeyInfo, the backup-pin advice, debug-overrides ignored unless debuggable, and default trust by target API level.
- Android Open Source Project, [App signing](https://source.android.com/docs/security/features/apksigning) (last updated December 1, 2026): v1, v2 from Android 7.0 and v3 from Android 9, any change invalidates the signature, self-signed certificates and no CA verification.
- Android Developers, [apksigner](https://developer.android.com/tools/apksigner) (last updated March 5, 2026): sign and verify options, schemes chosen from minSdkVersion, `--print-certs`, and zipalign before signing.
- Android Developers, [Android Debug Bridge (adb)](https://developer.android.com/tools/adb): what adb is, USB debugging, and the devices, install, shell and push commands.
- Android Developers, [Configure hardware acceleration for the Android Emulator](https://developer.android.com/studio/run/emulator-acceleration) (last updated November 13, 2026): KVM on Linux, and no VM-accelerated emulator inside another VM.
- Apktool, [Decoding](https://apktool.org/wiki/the-basics/decoding/) and [CLI parameters](https://apktool.org/docs/cli-parameters): `apktool d`, `-o`, `-f`, and baksmali for the dex files.
- jadx, [skylot/jadx](https://github.com/skylot/jadx) and its [1.5.7 release](https://github.com/skylot/jadx/releases/tag/v1.5.7) (November 18, 2026): Dex to Java decompiler, inputs, `-d`, the warning that it can't decompile all code, and the release file's SHA-256 digest.
- Frida, [Android](https://frida.re/docs/android/): a rooted device or an emulator, frida-server pushed with adb and run as root.
- MobSF, [Mobile Security Framework](https://github.com/MobSF/Mobile-Security-Framework-MobSF): static and dynamic analysis, APK input, and the Docker container on port 8000.
- OWASP MAS, [MASVS-NETWORK-2](https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-2/), [MASTG-TEST-0242](https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0242/), [MASTG-TEST-0243](https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0243/) and [MASTG-TECH-0012](https://mas.owasp.org/MASTG/techniques/android/MASTG-TECH-0012/): pinning for first-party endpoints, the missing-pin and expired-pin tests, and how testers bypass pinning.
- MITRE, [CWE-295](https://cwe.mitre.org/data/definitions/295.html) and [CWE-798](https://cwe.mitre.org/data/definitions/798.html) (CWE 5.0): Improper Certificate Validation; Use of Hard-coded Credentials.

---

Previous: [IoT and embedded devices](B-02_iot.md) (Lesson B.2)

[Elective B overview](00_Module_overview.md)

Next: [Physical security and telecom dependencies](B-04_physical-security.md) (Lesson B.4)
