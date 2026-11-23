# Lesson B.3: Mobile, macOS and sector contexts

Elective B: Specialist environments · about 85 minutes · status: published · facts checked 2026-11-08

## Why this matters

On June 1, 2023, researchers at Kaspersky published "Operation Triangulation". iPhones belonging to their own staff had been compromised through iMessage. In their words, "without any user interaction, the message triggers a vulnerability that leads to code execution," and the message and its exploit attachment were then deleted. The oldest traces they found dated from 2019.

They did not find it on the phones. They noticed it "while monitoring the network traffic of our own corporate Wi-Fi network dedicated for mobile devices." Then they hit the wall every mobile defender hits: "it is impossible to inspect modern iOS devices from the inside." So they made offline backups of the phones and processed them with the open-source Mobile Verification Toolkit (MVT). The most reliable trace was a data-usage record for a process named BackupAgent, which should not appear in normal use. A day later they published triangle_check, a tool that scans an iOS backup and reports DETECTED, SUSPICION, or no traces of compromise.

In December 2023 they described the whole chain: four vulnerabilities, starting with CVE-2023-41990 in a TrueType font instruction and including CVE-2023-38606, which used undocumented hardware registers to get around the kernel's hardware memory protection. Apple fixed that one in iOS 16.6.

You will not stop an attack like that with a configuration file. The lesson for defenders is different: on phones you cannot run your usual tools inside the device, so you depend on what the platform enforces, on how the device is configured, and on evidence from outside it (network monitoring, backups, management reports). This lesson works on the part you control: the configuration.

## Before you start

- Recall MDM, Device compliance and Remote wipe from [Endpoint management and remote work](../25_Data_email_and_endpoint_security/25-05_endpoint-management.md) (Lesson 25.5): an MDM pushes settings to enrolled devices and reports their state; what it can see depends on ownership and enrollment.
- Recall Secure Boot and Chain of trust from [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6), Persistence from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4), Sandbox from [Handling samples safely](../26_Malware_analysis/26-01_sample-handling.md) (Lesson 26.1), and Change control from [Change control and control validation](../13_Security_architecture_and_resilience/13-06_change-control.md) (Lesson 13.6).
- Recall Breach notification and the HIPAA and PCI DSS sections of [Privacy and regulations](../27_Governance_risk_and_compliance/27-05_regulations.md) (Lesson 27.5), and Retention schedule from [The data lifecycle](../25_Data_email_and_endpoint_security/25-01_data-lifecycle.md) (Lesson 25.1).
- Work as an ordinary user with Python 3. Tested on November 14, 2026 on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3 and file 5.45; every output shown was confirmed there. The labs use only the standard library (`plistlib` for Apple property lists, `xml.etree` for the Android manifest) and the `file` command. No network, no root. On a fresh Ubuntu without them, the install is one line (the course machine already had both). It changes the system, needs internet and your sudo password, and is for WSL2 or the lab guest only:

```
sudo apt-get install --no-install-recommends python3 file
```

The lab has no phone and no Mac. You read and fix the same file formats Apple and Android devices use, but a file is a statement of intent, not a device. Gatekeeper, SIP and TCC are enforced by macOS and cannot run in Linux; only an MDM report or the device itself tells you what is actually applied. Every profile, app, record and rule here is made up and labeled FAKE.

## What you'll be able to do

- Explain the app sandbox, sideloading and jailbreaking, and why phones are configured rather than inspected.
- Lint a configuration profile, a launchd job and an app's Info.plist with `plistlib`, including keys that are absent and fall back to a default.
- Check an Android manifest for debuggable builds, cleartext traffic, backups, exported components and unneeded permissions.
- Describe what Gatekeeper, notarization, SIP and TCC each enforce on a Mac, and what they do not.
- Apply a sector matrix to records so the strictest rule wins, and spot when a fast deadline collides with a validated system.

## Mobile and macOS contexts

### The problem

In May 2027 Northstar takes over Northstar Cold Store (FAKE), run by Polar Facilities (FAKE). kokafor's staff use shared iPads with an inventory app, Android handheld scanners running ColdScan (FAKE), and one Mac in the office that runs the vendor's ColdView (FAKE) dashboard. pwalsh asks avega to review all three before Northstar's MDM takes them over. jdoe exports the iPad profile from Polar's MDM, copies the Mac's launch agent files and ColdView's Info.plist, and gets the ColdScan source manifest from the vendor.

### How phones are defended

Both iOS and Android put every app in an **app sandbox**: a restriction, enforced by the operating system, that confines each app to its own data and to the resources it has been granted. Android does it with Linux user IDs: it "assigns a unique user ID (UID) to each Android app and runs it in its own process," and because the sandbox is in the kernel it covers native code too. Apple says all third-party apps on iPhone and iPad are sandboxed. This is the Sandbox idea from [Handling samples safely](../26_Malware_analysis/26-01_sample-handling.md) (Lesson 26.1), applied to every app by default.

Two things weaken it. **Sideloading** is installing an app from somewhere other than the platform's official store, bypassing the store's review. On Android a user allows it per source: Google's Pixel help puts the switch under Settings, Apps, Special app access, Install unknown apps ("Allow from this source"), with the warning that apps from unknown sources put the phone and personal data at risk. Google is rolling out developer verification for apps on certified Android devices: its page (read again November 20, 2026) says protections began September 30, 2026 for users who install apps from participating stores in Brazil, Indonesia, Singapore and Thailand on devices running Android 8 (API level 26) or later, with global expansion in 2027 and an "advanced flow" for power users who want to install apps from unverified developers. Check the page for the current state. On iOS, Apple's Restrictions payload has separate keys for App Store, alternative marketplace and web installs.

A **jailbreak** is an unauthorized modification of iOS (or rooting, on Android) that removes the platform's security restrictions so the user or an attacker can run code the system would not allow. Apple says it bypasses security features. Compliance policies check for it, as [Endpoint management and remote work](../25_Data_email_and_endpoint_security/25-05_endpoint-management.md) (Lesson 25.5) showed, but a jailbroken device can lie.

### Configuration profiles

A property list (plist) is Apple's file format for settings: named keys with typed values (text, numbers, true or false, lists and nested dictionaries), stored as XML or binary. A **configuration profile** is a file, an Apple property list usually ending in .mobileconfig, that carries settings payloads (passcode, restrictions, Wi-Fi, certificates) for Apple devices; an MDM installs it, or a user can install some by hand. It is XML or binary, and Python's `plistlib` reads both. Each payload is one dictionary of settings: `PayloadType` says what kind it is, and `PayloadUUID` is a universally unique identifier, a 128-bit ID written as 32 hex digits in groups, that tells one payload from another (the lab's UUIDs are obviously FAKE). Two payloads matter here. The Passcode payload (`com.apple.mobiledevice.passwordpolicy`) "causes the device to present the user with a passcode entry mechanism"; without it, nothing requires one. The Restrictions payload (`com.apple.applicationaccess`) turns features off, and its allow keys default to true: a key that is missing means allowed. Several of them, including App Store installs, need a supervised device: Apple uses supervision for a device the organization owns, which gives it extra control over configuration and restrictions; a device becomes supervised through Automated Device Enrollment or Apple Configurator. On an iPad that is not supervised those keys do nothing, so a clean lint means little until the MDM report shows the device is supervised. "Shared" iPads here simply means staff share them; Apple's Shared iPad, a multi-user mode, is different and does not accept the Passcode payload. Apple's device-management repository also marks the Passcode payload deprecated from iOS and macOS 27.0, and the same repository defines a declarative passcode configuration (`com.apple.configuration.passcode.settings`); profiles in use still carry the payload, which is why the linter reads it.

### Worked example: lint the Cold Store iPad profile

Northstar's FAKE policy for the shared iPads: a 6-digit or longer passcode, auto-lock within 5 minutes, and apps only through MDM, so all five install and open-in keys must be explicitly false.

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

Polar's profile turned off one thing, enterprise app trust. Everything else the policy cares about is absent or true. Three findings are absent keys: the file never says "allow App Store installs", yet the device allows them because the default is true. Reading a profile for what it says misses that; you have to read it for what it leaves out.

### macOS: Gatekeeper, notarization, SIP and TCC

A Mac runs software from anywhere, so Apple layers checks around that:

- **Gatekeeper** is the macOS check that, before downloaded software first opens, verifies it comes from an identified developer, is notarized and has not been altered, and asks the user for approval. Users and organizations can also allow only App Store software.
- **Notarization** is Apple's automated scan of Developer ID-signed software (signed with a Developer ID certificate, which Apple issues to developers who distribute outside the Mac App Store) for malicious content and code-signing problems; if it passes, Apple issues a ticket that Gatekeeper finds online or stapled to the software. Apple is explicit that it "is not App Review," and the Gatekeeper page describes it as a check for known malware.
- **System Integrity Protection (SIP)** is a macOS protection that keeps critical system locations read-only for every process, with or without administrator rights; only Apple-signed processes may change them. Apple lists /System, /usr, /bin, /sbin, /var and the apps that come with macOS. Third-party installers can still write to /Applications, /Library and /usr/local, and users' own folders are not covered.
- **Transparency, Consent, and Control (TCC)** is the macOS framework that makes apps get the user's consent, or an MDM policy, before they reach protected data and devices such as the Documents and Desktop folders, full disk access, the camera and the microphone. Apps declare why they want each one in their Info.plist (keys ending in UsageDescription). Apple's Privacy Preferences Policy Control payload lets a supervised, MDM-enrolled Mac pre-set some of these; for the camera, microphone and screen recording its wording only describes denying access.

None of these stops a signed, notarized program from setting up Persistence in a user's own Library, and none decides whether a vendor tool should be asking for the microphone. That is configuration review. launchd starts the jobs described by property lists in /Library/LaunchAgents and each user's Library/LaunchAgents; `ProgramArguments` names what runs and `KeepAlive` keeps it running.

### Linting the Mac files

`lint_mac.py` applies stated rules to the two launch agents and ColdView's Info.plist. jdoe copied them into `mac/`; one was written as a binary plist, which real Macs use too.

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
"""Lint FAKE macOS launchd job plists and an app's Info.plist (XML or binary). Teaching checker, stated rules:
L1 the program must not live in a user-writable or temporary folder; L2 no hidden path components;
L3 the program should sit inside an app bundle in /Applications (then check its signature on a real Mac);
I1 NSAllowsArbitraryLoads true turns App Transport Security off; I2 every ...UsageDescription key asks for
a privacy permission (a TCC prompt) and must be on the app's FAKE approved list. Usage: lint_mac.py FILE..."""
import plistlib, sys
USER_WRITABLE = ('/Users/', '/tmp/', '/private/tmp/', '/var/tmp/', '/private/var/tmp/')
APPROVED_USAGE = {'net.example.coldview': {'NSLocalNetworkUsageDescription'}}

def job(path, p):
    prog = p.get('Program') or (p.get('ProgramArguments') or ['?'])[0]
    print('%s: launchd job %s, KeepAlive %s' % (path, p.get('Label'), str(p.get('KeepAlive', False)).lower()))
    print('  program %s' % prog)
    bad = []
    if prog.startswith(USER_WRITABLE):
        bad.append('L1 program is in a user-writable folder: anything running as a user can replace it')
    if any(part.startswith('.') for part in prog.split('/') if part):
        bad.append('L2 hidden folder in the program path')
    if not (prog.startswith('/Applications/') and '.app/Contents/' in prog):
        bad.append('L3 program is not inside an app bundle in /Applications')
    return bad

def info(path, p):
    bid = p.get('CFBundleIdentifier')
    print('%s: app %s, version %s' % (path, bid, p.get('CFBundleShortVersionString')))
    bad = []
    if p.get('NSAppTransportSecurity', {}).get('NSAllowsArbitraryLoads') is True:
        bad.append('I1 NSAllowsArbitraryLoads is true: ATS off, plain HTTP allowed')
    for k in sorted(x for x in p if x.endswith('UsageDescription')):
        if k not in APPROVED_USAGE.get(bid, set()):
            bad.append('I2 %s requested, not on the approved list' % k)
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
mac/LaunchAgents/net.example.coldview.agent.plist: launchd job net.example.coldview.agent, KeepAlive false
  program /Applications/ColdView.app/Contents/MacOS/coldview-agent
  XML plist, result: PASS (0 findings)
mac/LaunchAgents/net.example.polar-sync.plist: launchd job net.example.polar-sync, KeepAlive true
  program /Users/Shared/.polar/sync.sh
  FAIL L1 program is in a user-writable folder: anything running as a user can replace it
  FAIL L2 hidden folder in the program path
  FAIL L3 program is not inside an app bundle in /Applications
  binary plist, result: FAIL (3 findings)
mac/ColdView.app/Contents/Info.plist: app net.example.coldview, version 4.2 (FAKE)
  FAIL I1 NSAllowsArbitraryLoads is true: ATS off, plain HTTP allowed
  FAIL I2 NSMicrophoneUsageDescription requested, not on the approved list
  XML plist, result: FAIL (2 findings)
```

`file` shows the two formats; `plistlib` read both without being told which. If `file` is not installed, the block prints an error ending in `file: command not found` and still runs the linter, because without pipefail a pipeline's exit status is that of its last command, `sed`; install it with the line in Before you start. ColdView's own agent passes. The Polar sync job fails all three rules: it runs a script from a hidden folder under /Users/Shared, a folder any local user can write to, and `KeepAlive` restarts it if it stops. Whoever can edit that script runs code every time the job starts, and Gatekeeper's check is made when downloaded software first opens, not each time launchd runs a local script. The Info.plist turns App Transport Security (ATS), Apple's default requirement that an app's connections use HTTPS with current TLS, off for every connection (Apple says the key "significantly reduces the security of your app") and asks for the microphone, which a temperature dashboard does not need.

### Android: the manifest

Every Android app declares its components and permissions in AndroidManifest.xml. In the source tree it is plain XML, so `xml.etree` reads it. An intent is a message one app component sends to ask another component to do something, and an intent filter, inside a component's entry, lists the intents that component will receive. Each Android release has an API level, a number (Android 12 is API level 31); `targetSdkVersion` says which level the app was built for, and Android applies that level's rules to it. A permission an app defines has a `protectionLevel`: `normal` (the default) is granted to any app that asks, `signature` only to apps signed with the same certificate. Android's documentation gives the defaults that matter: `debuggable` is false unless set; `usesCleartextTraffic` defaults to true for apps that target API level 27 or lower and false from 28; `allowBackup` defaults to true (for apps that target API level 31 or higher, Google warns that on some manufacturers' devices setting it false no longer stops device-to-device transfer, though it still turns off cloud backup); and an `exported="true"` activity "is accessible to any app" unless a permission guards it. On Android 7 (API level 24) and later, a network security configuration file named by `networkSecurityConfig` takes over and `usesCleartextTraffic` is ignored; Google also says that attribute will be ignored for apps that target API level 38 and above. The linter takes a shortcut: it accepts any `networkSecurityConfig` without opening the file, which can itself allow cleartext, so a real review reads that file too.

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

Seven findings. A debuggable build and explicit cleartext are both left over from development. ExportSamplesActivity can be started by any app on the scanner, with no permission in the way. LabelReceiver has an intent filter but never says whether it is exported. There is no default to rely on here: since Android 12, an app that targets API level 31 or higher must declare `exported` on every activity, service or receiver that has an intent filter, or the build fails and the app cannot be installed on Android 12 or later. ColdScan targets 35, so this manifest could not have shipped as written; ask the vendor which manifest they actually build from. RECORD_AUDIO and REQUEST_INSTALL_PACKAGES are not needed: Google Play restricts the second to apps whose core function is sending or receiving app packages and letting users install them. In a scanner it would be a built-in way to sideload. Three shortcuts to know before you reuse this linter: C1 skips any component whose filter has the MAIN action and does not check for the LAUNCHER category; C3 judges only permissions defined in the same manifest, so a permission another app defines is never checked; and a manifest with no `uses-sdk` is treated as targeting level 1, while one with `uses-sdk` but no `targetSdkVersion` stops with a traceback, where Android would use `minSdkVersion`. In OWASP's Mobile Application Security Verification Standard, these checks fall under MASVS-PLATFORM (exported components and permissions), MASVS-NETWORK (cleartext) and MASVS-STORAGE (backups).

### Worked fixes

The fixes go back into the same formats: `plistlib` writes the corrected profile and launch agent, and the manifest is rewritten.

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
# Run the Python below: write the fixed iPad profile (install keys false, a passcode payload), and fix the polar-sync agent and ColdView's Info.plist in place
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
job = plistlib.load(open('mac/LaunchAgents/net.example.polar-sync.plist', 'rb'))
job['ProgramArguments'] = ['/Applications/PolarSync.app/Contents/MacOS/polar-sync', '--upload',
                           'https://vendor.example.net/drop']
del job['KeepAlive']
plistlib.dump(job, open('mac/LaunchAgents/net.example.polar-sync.plist', 'wb'), fmt=plistlib.FMT_BINARY)
info = plistlib.load(open('mac/ColdView.app/Contents/Info.plist', 'rb'))
del info['NSAppTransportSecurity'], info['NSMicrophoneUsageDescription']
plistlib.dump(info, open('mac/ColdView.app/Contents/Info.plist', 'wb'))
EOF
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
mac/LaunchAgents/net.example.coldview.agent.plist: launchd job net.example.coldview.agent, KeepAlive false
  program /Applications/ColdView.app/Contents/MacOS/coldview-agent
  XML plist, result: PASS (0 findings)
mac/LaunchAgents/net.example.polar-sync.plist: launchd job net.example.polar-sync, KeepAlive false
  program /Applications/PolarSync.app/Contents/MacOS/polar-sync
  binary plist, result: PASS (0 findings)
mac/ColdView.app/Contents/Info.plist: app net.example.coldview, version 4.2 (FAKE)
  XML plist, result: PASS (0 findings)
coldscan-fixed.xml: package net.example.coldscan, targetSdk 35
  result: PASS (0 findings)
```

Every file passes. The profile now has a passcode payload and five explicit false values. The sync job runs from an app bundle in /Applications and no longer restarts itself, and its upload uses HTTPS. ExportSamplesActivity stays exported, but only apps holding a signature-level permission, meaning apps signed with the same key, can start it. Passing these checks is not the end: on a real Mac you would verify that PolarSync is signed and notarized, and the MDM report, not this file, tells you the iPads actually received the profile.

This block edits the launch agent and Info.plist in place and deletes keys from them, so a second run stops with a `KeyError` because those keys are already gone. To run it again, first rerun the block in Linting the Mac files, which writes the original files back.

### Optional: your own Mac or Android phone

These boxes are documentation only. They are not part of the lab, and no output is shown; check only software and devices you own.

**macOS Terminal** (optional, your own Mac)

```
spctl -vvv --assess --type exec /Applications/AppYouOwn.app
codesign -dvv /Applications/AppYouOwn.app
csrutil status
```

Apple's notarization guide uses `spctl --assess` to tell whether software "will run with the system policies currently in effect" and `codesign -dvv` to display the signature, including a Timestamp line for a secure timestamp. `csrutil status` only reads the SIP setting; Apple documents `csrutil disable` and `enable` from Recovery mode and warns to disable SIP only temporarily. Leave it on.

**Android Settings** (optional, your own phone)

```
Settings > Apps > Special app access > Install unknown apps
```

That is Google's Pixel path; other manufacturers' menus differ. Each listed app with "Allow from this source" turned on can install other apps. Turn off any you do not use for that.

### Check your understanding

1. The iPad profile never mentioned allowUIAppInstallation, yet the linter failed it. Why, and what does that teach about reviewing any configuration file?
2. ColdView is signed and notarized. Why does that say nothing about the Polar sync job, and which of Gatekeeper, SIP and TCC would have stopped the job's script from being replaced?
3. Kaspersky found Operation Triangulation through Wi-Fi monitoring and backups, not on the phones. What does that suggest a defender should set up before an incident?

## Sector-specific operations

### The problem

The Cold Store does not only hold freezers. Its records fall under different rules: temperature logs that a quality system depends on, research sample custody, a manifest linking samples to donors, and a card terminal that takes storage fees. kokafor asks a fair question: does every system now get the strictest rule Northstar has heard of?

### Same control, different parameters

Most security controls do not change between sectors. Their parameters do: how fast a patch must go in, how long evidence is kept, and who must be told about an incident, by when. Some sectors add controls that collide with ordinary IT practice. Two real examples you can check:

- The FDA's rule for electronic records, 21 CFR 11.10, requires validated systems (a validated system has been tested and documented to show it performs accurately, reliably and consistently as intended) and secure, computer-generated, time-stamped audit trails, kept at least as long as the records they cover. A validated system is not patched like a laptop: a change means revalidation, which is Change control with evidence attached.
- HIPAA sets a 60-calendar-day outer limit for notifying individuals of a breach of unsecured PHI (protected health information), as [Privacy and regulations](../27_Governance_risk_and_compliance/27-05_regulations.md) (Lesson 27.5) showed. GDPR, PCI DSS and the SEC rule each have their own clocks.

The approach that holds up: tag each record with every sector that applies, let the strictest rule win per record, then roll records up to the systems that hold them. A system inherits the strictest rule of anything stored on it, which is also the cost of mixing data.

### Worked example: the Cold Store's records

`matrix-FAKE.json` holds FAKE rules for four sectors. Two values echo real rules above: the health row's 60-day outer limit and the cold-chain row's audit trail and validated systems. The rest are invented teaching values; real ones come from rmorales, the regulators and the contracts. The systems are the freezer historian (the database that stores sensor readings over time), the iPad app, the LIMS (laboratory information management system, which tracks samples) and the card kiosk.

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

R2, the custody register, is both cold-chain and research, so it gets research's 30-day patch deadline, research's 10-year retention and cold-chain's audit trail. Per system, the iPad app shows the collision: it holds a validated cold-chain record, so changes need a validated change, but it also has to be patched within 30 days. That is not a reason to skip the patch. It is a reason to have the validation plan ready before the patch arrives, or to move R2 off the iPads. The kiosk carries only payments data and gets the shortest deadline; keeping card data on its own system keeps that deadline off everything else.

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

Two notices: the QA lead within 24 hours for the custody register, and the study sponsor and dana within 72 hours. The device response from [Endpoint management and remote work](../25_Data_email_and_endpoint_security/25-05_endpoint-management.md) (Lesson 25.5) runs alongside: lock, revoke sessions, retire through MDM. The passcode payload you just added is what makes "lost" a lesser event, which is why sector work and device configuration belong in the same review.

### Check your understanding

4. Why does R2 get its patch deadline from research but its audit trail from cold-chain?
5. The ipad-app line says CONFLICT. Give two ways to resolve it that do not involve skipping the patch.

## Common mistakes

**Reading only what a profile says.** Restrictions default to allowed. Lint for absent keys, and set every key your policy depends on explicitly.

**Trusting signatures to judge persistence.** Gatekeeper, notarization and SIP do not review what a launch agent runs from a user-writable folder. Review launchd jobs yourself.

**Shipping development settings.** debuggable, cleartext traffic and broad permissions often start as conveniences. Lint every build that leaves the developer.

**Calling a lint a device check.** A file says what should be applied. The MDM report or the device says what is.

**Letting the fastest deadline break a validated system.** A 30-day patch rule on a validated system needs a validation plan, not an exception and not a skipped patch.

## Try it

This exercise takes about 20 minutes. Parts 1, 3 and 4 run in `~/mBlab/mobile`, Part 2 in `~/mBlab/sector`, and Part 5 is written, with no command. The parts use files the worked examples made: the three linters and `ipad-fixed.mobileconfig` in `~/mBlab/mobile`, and `matrix-FAKE.json`, `records-FAKE.json` and `notify.py` in `~/mBlab/sector`. If one is missing (a traceback ending in `No such file or directory`), rerun the worked examples' blocks in order from the first. Each part writes its own new file, so running a part twice gives the same result.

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

Expected: one finding, the `maxInactivity` line, and `result: FAIL (1 finding)`; everything else in the profile still passes. Apple allows 0 to 15 minutes for this key, so a device would accept 15: only Northstar's policy refuses it. What should pwalsh answer? Keep your answer for Part 5.

If it differs: five findings mean the copy was made from `ipad-FAKE.mobileconfig`, not the fixed profile; rerun the Worked fixes block, then this one. A missing `ipad-fixed.mobileconfig` means the Worked fixes block has not run in this folder.

**Part 2: Re-run the notices when the scope grows**

Purpose: practise updating who must be told, by when, when new evidence adds a record to an incident.

Do: jdoe finds that IPD-07 had also cached the donor-linked manifest, R3. The block writes a second event file with R3 added and the same discovery time, and runs `notify.py` on it.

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

If it differs: a traceback ending in `KeyError` means `records-FAKE.json` lacks R3; rerun the block in Worked example: the Cold Store's records. Different times mean the `discovered` value was changed: the script reads only that value, never the clock, so your time zone does not matter.

**Part 3: Lint a second vendor app**

Purpose: practise reading a manifest for defaults and for a permission that does not limit callers.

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

If it differs: a traceback naming `lint_manifest.py` means the block in Android: the manifest has not run in `~/mBlab/mobile`; rerun it, then this one. Any other count usually means the heredoc was pasted only in part; paste the whole block again, which rewrites `labelprint-FAKE.xml`.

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
mac-try/net.example.coldview.helper.plist: launchd job net.example.coldview.helper, KeepAlive false
  program /usr/local/bin/coldview-helper
  FAIL L3 program is not inside an app bundle in /Applications
  XML plist, result: FAIL (1 finding)
```

Expected: one block of lint output for `net.example.coldview.helper`. Note which of L1, L2 and L3 fired and which did not, and compare L1's folder list, `USER_WRITABLE` in `lint_mac.py`, with the folders Apple says installers can still write to.

If it differs: a traceback naming `lint_mac.py` means the block in Linting the Mac files has not run in `~/mBlab/mobile`; rerun it, then this one.

**Part 5: Write the reply on the auto-lock request**

Purpose: practise the reviewer's decision and writing, not only running a tool.

Do: write four to six sentences from pwalsh to the lab team that (a) say whether the 15-minute auto-lock from Part 1 is approved, (b) name the risk from the records the iPads hold (R2 and R5, and what Part 2 showed when R3 was cached too), (c) offer at least one alternative that keeps the counts moving, and (d) if you allow any exception, name its risk owner, its end date and the check someone can rerun to see it is still in place. No command is needed.

Expected: compare your reply with Try it answer 5. A good reply does not just say no, and any exception has an owner, an end date and a check.

If it differs: if your reply approves the change with no owner or end date, reread Policy exception in [Risk registers and treatment](../27_Governance_risk_and_compliance/27-01_risk-management.md) (Lesson 27.1) and try again.

## Summary

- Phones and Macs are defended mostly by what the platform enforces and how the device is configured; Operation Triangulation was found from network traffic and backups, not from inside the phones.
- The app sandbox confines each app; sideloading and jailbreaking are the two ways around it, and both show up in configuration and compliance checks.
- Configuration profiles are property lists; Restrictions keys default to allowed, so a review must catch what is absent.
- Gatekeeper and notarization judge where software came from and whether it carries known malware; SIP protects system locations; TCC gates private data. None reviews a launch agent in a user-writable folder.
- An Android manifest shows debuggable builds, cleartext traffic, backups, exported components and permissions; defaults change with the target API level.
- Sector rules change the parameters of the same controls: patch deadlines, evidence retention and who is told by when.
- Tag records with every sector, let the strictest rule win per record, roll up to systems, and plan for validated systems before the patch arrives.

### Key terms

- **App sandbox:** a restriction, enforced by the operating system, that confines each app to its own data and to the resources it has been granted.
- **Sideloading:** installing an app from somewhere other than the platform's official store, bypassing the store's review.
- **Jailbreak:** an unauthorized modification of iOS (or rooting, on Android) that removes the platform's security restrictions so code the system would not allow can run.
- **Configuration profile:** an Apple property list file, usually ending in .mobileconfig, that carries settings payloads such as passcode, restrictions, Wi-Fi and certificates for Apple devices.
- **Gatekeeper:** the macOS check that, before downloaded software first opens, verifies an identified developer, notarization and integrity, and asks the user for approval.
- **Notarization:** Apple's automated scan of Developer ID-signed software for malicious content and code-signing problems, which issues a ticket Gatekeeper can find.
- **System Integrity Protection (SIP):** a macOS protection that keeps critical system locations read-only for every process, with or without administrator rights, except Apple-signed ones.
- **Transparency, Consent, and Control (TCC):** the macOS framework that makes apps get the user's consent, or an MDM policy, before they reach protected data and devices.

## Check your answers

1. **Absent means default, and the default is true.** Apple documents allowUIAppInstallation as true unless set, so a profile that never mentions it allows App Store installs. Review any configuration for the settings your policy depends on, including those not written down, and set them explicitly.
2. **ColdView's signature covers ColdView, not a script in /Users/Shared.** The job runs a shell script that no Gatekeeper prompt sees, and SIP does not protect /Users. TCC would not stop it either; it gates access to private data, not who edits a script. None of the three would have stopped the replacement, which is why the linter checks the path.
3. **Evidence from outside the device.** Monitor and log mobile network traffic (a separate Wi-Fi network for phones helps), keep the ability to take backups or MDM reports from managed devices, and know the tools (MVT, triangle_check) before you need them.
4. **The strictest rule wins per parameter.** Research has the shorter patch deadline (30 days against 90) and the longer retention (10 years against 3); cold-chain is the one that requires an audit trail. Each parameter is taken from whichever sector is strictest for it.
5. **Prepare or separate.** Write and test the validation plan for iPad app updates in advance, so a validated change can happen within 30 days; or move the custody register off the iPads to a validated system with its own window, so the iPads carry only research data.

**Try it answers.**

1. The run printed `FAIL passcode: maxInactivity is 15 minutes, want 5 or less` and `result: FAIL (1 finding)`. **The linter refuses it, and pwalsh should not just approve it.** These iPads hold cold-chain and research records and get lost. If the 2-minute lock really blocks the work, the answer is a documented, time-limited policy exception with the risk owner's name on it, or a different setting for a dedicated, never-removed counting device, not a quiet edit.
2. The run printed `notices: 4` instead of 2, adding `rmorales, legal (FAKE)` by `2027-05-15 09:30Z` and `affected individuals, outer limit` by `2027-07-13 09:30Z`, both marked health. **One cached file brought in a new sector.** The 60-day line is an outer limit, not a target, and legal is involved within a day. Keeping R3 off the iPads would have kept those notices out. `notify.py` lists every clock that could apply; whether the loss is a notifiable breach at all is rmorales's call (HIPAA's rule covers unsecured PHI, so how the iPad's data was protected matters).
3. The run printed four findings: `A2 cleartext traffic allowed (usesCleartextTraffic true)`, `C3 ... protectionLevel is normal`, `C1 provider .LabelProvider is exported with no permission` and `P1 requests android.permission.REQUEST_INSTALL_PACKAGES`. **A2 comes from a default.** The manifest never sets usesCleartextTraffic, but it targets API level 27, where the default is true. C3 matters too: a permission guards the print service, but at normal level it does not limit callers to apps signed with the same key, as a signature-level permission would.
4. Compare your output with the code. L1's list, `USER_WRITABLE`, names /Users/ and the temporary folders only, so a program in /usr/local does not trip it, although Apple's SIP page lists /usr/local as a place third-party installers can still write. **A rule list is only as good as its folders.** L3 is the rule meant to catch a program outside an app bundle in /Applications; on a real Mac you would also check who owns /usr/local/bin and whether the helper is signed.
5. **Decline the 15 minutes as asked, offer a way forward.** A reply that works: "We can't set a 15-minute auto-lock on the Cold Store iPads: they hold the custody register and the inventory cache, and a lost, unlocked iPad that has cached a donor manifest means a legal notice within a day and possibly notices to the people affected. Two options: we pilot one dedicated counting iPad that never leaves the counting room, or we raise the lock to 5 minutes, the policy maximum. If you still need 15 minutes, send a policy exception request; the lab lead who asks would sign as risk owner, it would end on a date we agree, and jdoe would confirm monthly that lint_profile.py still shows only the agreed maxInactivity finding." Any reply with a decision, the risk in terms of the records, an alternative, and an owner, end date and check for any exception is right.

## Sources and further reading

Sources checked November 8, 2026 (UTC) and rechecked November 20, 2026 (Module B review; the support.apple.com pages read in the desktop app's browser, the Apple Developer pages through their JSON). Northstar Cold Store, Polar Facilities, the apps, profiles, records and sector matrix are made-up teaching data.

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
- Apple Developer, [NSAllowsArbitraryLoads](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity/nsallowsarbitraryloads) and [Creating Launch Daemons and Agents](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) (Documentation Archive, 2016): ATS off for all connections; launch agent locations, ProgramArguments and KeepAlive.
- Apple, [Unauthorized modification of iOS](https://support.apple.com/HT201954): jailbreaking bypasses security features.
- Apple, [Security of runtime process in iOS, iPadOS, and visionOS](https://support.apple.com/guide/security/security-of-runtime-process-sec15bfe098e/web) (Apple Platform Security, read November 20, 2026): all third-party apps are sandboxed.
- Android Developers, [Behavior changes: apps targeting Android 12](https://developer.android.com/about/versions/12/behavior-changes-12): safer component exporting, explicit android:exported for components with intent filters, build failure and no install on Android 12 or later.
- Android Developers, [Intents and intent filters](https://developer.android.com/guide/components/intents-filters), [permission element](https://developer.android.com/guide/topics/manifest/permission-element) and [uses-sdk element](https://developer.android.com/guide/topics/manifest/uses-sdk-element): intent and intent filter definitions; normal and signature protection levels; targetSdkVersion defaulting to minSdkVersion.
- OWASP, [Mobile Application Security Verification Standard (MASVS)](https://mas.owasp.org/MASVS/): the MASVS-STORAGE, MASVS-NETWORK and MASVS-PLATFORM control groups.
- Apple, [About Apple device supervision](https://support.apple.com/guide/deployment/about-device-supervision-dep1d89f0bff/web) (Apple Platform Deployment, September 17, 2026): supervision for organization-owned devices, Automated Device Enrollment and Apple Configurator.
- Apple, device-management repository, [Passcode payload definition](https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.mobiledevice.passwordpolicy.yaml) (read November 14, 2026): payload description, maxInactivity range 0 to 15 minutes, maxFailedAttempts 2 to 11, Shared iPad not allowed, deprecated from iOS and macOS 27.0.
- Legal Information Institute, [45 CFR 164.404 Notification to individuals](https://www.law.cornell.edu/cfr/text/45/164.404): notice without unreasonable delay and no later than 60 calendar days after discovery of a breach of unsecured PHI.
- US eCFR, [21 CFR 11.10 Controls for closed systems](https://www.ecfr.gov/current/title-21/chapter-I/subchapter-A/part-11/subpart-B/section-11.10) (read November 20, 2026; title 21 up to date as of November 18, 2026): validation for accuracy, reliability and consistent intended performance, limited access, and audit trails retained at least as long as the subject records.

---

Previous: [IoT and embedded devices](B-02_iot.md) (Lesson B.2)

[Elective B overview](00_Module_overview.md)

Next: [Physical security and telecom dependencies](B-04_physical-security.md) (Lesson B.4)
