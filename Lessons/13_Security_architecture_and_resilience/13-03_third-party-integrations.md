# Lesson 13.3: Third-party integrations

Module 13: Security architecture and resilience · about 110 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In August 2025, Google's Threat Intelligence Group reported a data-theft campaign that never broke into its victims' systems directly. Between August 8 and at least August 18, 2025, an actor it tracks as UNC6395 used OAuth tokens stolen from Salesloft Drift, a sales chat product that many companies had connected to their Salesforce instances, to export large volumes of data from those instances. The attackers searched the stolen records for more secrets: AWS access keys, passwords and Snowflake tokens.

Google's August 28 update widened the picture: tokens for the Drift Email integration had been used on August 9 to read mail in a very small number of Google Workspace accounts. On August 20, Salesloft and Salesforce revoked all of Drift's tokens. Investigators later found that the attacker had been in Salesloft's GitHub account from March to June 2025 and had reached Drift's AWS environment, where it got the OAuth tokens for customers' integrations: the supplier was the way in. At least one target, Okta, said the attempt against its Salesforce instance failed because of IP allowlisting and other token protections.

Each victim had made a reasonable decision: connect a useful product. What they didn't all have was a design for that connection: what it could reach, what its credential was worth, where it could be used from, and how they'd notice and cut it off.

This lesson is about that design. The first half treats every integration as a trust relationship with its own credential, scope and owner, and shows how to verify what a partner sends you. The second half covers two pieces of architecture that every integration, and every incident, depends on: where the logs go, and where the keys live.

## Before you start

This lesson builds on these:

- Third-party access and shared vendor accounts, from [Insiders and third parties](../12_Threats_attacks_and_threat_modeling/12-04_insider-threats.md) (Lesson 12.4), and the "trusted relationship" technique, from [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7).
- API endpoints, bearer tokens and rate limits, from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4), and OAuth scopes and OAuth access tokens, from [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5).
- HMAC and constant-time comparison, from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1); AES-GCM and nonces, from [Symmetric and asymmetric encryption](../09_Cryptography_and_PKI/09-02_encryption.md) (Lesson 9.2); and HSMs, KMS and secret managers, from [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6).
- Logs, from [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5), and log retention, from [Windows logging and Sysmon](../07_Windows/07-05_windows-logging.md) (Lesson 7.5).
- Trust zones and the management zone, from [Trust zones and management paths](13-02_trust-zones.md) (Lesson 13.2), and business requirement B5 (auditors can show who exported what over the past year), from [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. Nothing in this lesson needs root once its tools are installed. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1, cryptography 41.0.7) in November 2026.
- `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3), and Python's `cryptography` package for the envelope encryption example. `jq --version` and `python3 -c 'import cryptography; print(cryptography.__version__)'` tell you whether they're there. If either is missing, install it. This changes the system: run it in WSL2 or the lab guest only (it needs `sudo`). If you can't install, read along and use the captured outputs in this lesson:

**Linux**
```
# Install jq and Python's cryptography package
sudo apt install jq python3-cryptography
```

**If you have not read one of these, this is enough to start:**

- [Symmetric and asymmetric encryption](../09_Cryptography_and_PKI/09-02_encryption.md) (Lesson 9.2): AES-GCM encrypts and decrypts with the same key. It adds an authentication tag, a short value that reveals any change to the data. A nonce is a value that isn't secret but must never repeat under the same key.
- [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5): OAuth lets a user give an app limited access to data without sharing a password. The app gets an access token to present with its requests. Scopes are the named permissions that limit what the token can do.

## What you'll be able to do

- Describe an integration as a trust relationship: direction, data, credential, scope, network reach and owner.
- Review an integration inventory and find over-broad scopes, stale credentials, unused integrations and missing owners.
- Verify a signed webhook, and explain how a timestamp window and processed-event IDs stop replay attacks.
- Explain why logs belong in a separate, tamper-evident store, and show how a hash chain detects changed or deleted records.
- Explain envelope encryption, and show why it lets you rotate a key-encryption key without re-encrypting data.

## Third-party integrations

### The problem

Modern systems are joined to dozens of outside services. Northstar's portal receives results from a lab-instrument SaaS, a payroll service reads the staff directory, the vendor's ticketing system is called by a script, and somebody once connected a survey tool to their mailbox. Each connection was set up by a different person, for a good reason, at a different time. Together they're a set of side doors, each with its own key, and most organizations can't list them.

### Integrations as trust relationships

A **third-party integration** is a standing, automated connection between your systems and an outside organization's service, through which data or commands flow without a person approving each one. It differs from the third-party access in [Insiders and third parties](../12_Threats_attacks_and_threat_modeling/12-04_insider-threats.md) (Lesson 12.4), where a vendor's *people* sign in; here it's the vendor's *software*, running all day.

For every integration, an architect writes down six things:

- **Direction.** Do they call you (inbound), do you call them (outbound), or do they act inside your tenant through an OAuth grant? An OAuth app with broad permissions in your tenant is the most dangerous kind. Its short-lived access token is renewed with a longer-lived *refresh token* (a second credential the app keeps so it can get new access tokens without a person signing in again), so the grant keeps working until someone revokes it, and unless you restrict where it can be used from, it works from anywhere on the internet. That's how the Drift tokens were used, and why Salesloft and Salesforce revoked all of Drift's access and refresh tokens on August 20.
- **Data.** What can cross, and how sensitive is it?
- **Credential.** A static API key, an OAuth client, a signing secret, a certificate? Who holds it, how long does it live, and when was it last rotated?
- **Scope.** The permissions granted, compared with the permissions needed. OAuth scopes from [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5) make this explicit; least privilege says the two lists should match.
- **Network reach.** Where the credential can be used from (Okta's IP allowlisting is this control), and which of your zones the integration can reach. Inbound connections should land in the narrowest zone that works, never the management zone.
- **Owner.** A named person who reviews it, rotates its credential and removes it when the contract ends.

The integration list is part of the architecture, not paperwork. When the next Drift-style incident is announced, the first question is "do we use that, what could it reach, and where are its tokens?", and an inventory answers it in minutes.

### Verifying what a partner sends: signed webhooks

Many services push events to you instead of waiting to be asked. A **webhook** is an HTTP request that a service sends to a URL you register, to notify you that something happened, such as "new instrument results for project arctic." Your webhook endpoint is a public URL that accepts data from the internet, so anyone who finds it can send it a request. You need to know a request really came from your partner and wasn't changed on the way.

The common design, used by GitHub, Stripe and many others, is an HMAC signature. You and the sender share a secret out of band. For each delivery, the sender computes an HMAC-SHA256 over the request body with that secret, and sends the result in a header. Some senders sign a timestamp too: Stripe does, GitHub doesn't (its `X-Hub-Signature-256` header is `sha256=` followed by the HMAC of the body alone). Your endpoint recomputes the HMAC over the *raw* bytes it received, before any JSON parsing, because a framework that parses and re-serializes the JSON can reorder keys or drop spaces, and then the HMAC never matches. It compares the two values in constant time, as you learned in [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1). GitHub's documentation is blunt about that comparison: never use a plain `==`.

The signing secret is a credential like any other, so it needs an owner and a rotation plan. Stripe, for example, lets you roll an endpoint's secret and keep the old one valid for up to 7 days, signing each delivery once per active secret, so you can update your verifier without dropping deliveries.

A valid signature proves who sent the message and that it wasn't changed. It doesn't prove the message is *new*. A **replay attack** is resending a valid, previously captured message so that the receiver acts on it again. A captured "48 samples received" message, replayed, could duplicate records; a captured "payment approved" could do worse. Two defenses work together:

- The sender includes a timestamp *inside* the signed data (Stripe's signature header, for example, carries `t=` with the timestamp), and the receiver rejects deliveries older than a short window, a few minutes. An attacker can't change the timestamp without breaking the signature.
- The receiver records the IDs of events it has processed and rejects repeats inside the window.

### Worked example: reviewing Northstar's integrations

Northstar's integration inventory is made up for this lesson. A single `jq` command checks each entry against four rules: scopes beyond what's needed (jq's array subtraction does this), a credential not rotated in a year, no use in 90 days, and no owner. The command uses two cutoff dates: November 5, 2025, one year before the lesson's date, and August 5, 2026, about 90 days before it. (Exactly 90 days would be August 7; no entry's date falls between the two, so the result is the same.)

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m13lab/third-party-integrations && cd ~/m13lab/third-party-integrations
# Write integrations.json: four third-party integrations with their scopes, needs, rotation date, last use and owner (sample data)
cat > integrations.json <<'EOF'
[
  {"name": "instrument-results", "vendor": "instruments.example", "direction": "inbound webhook",
   "credential": "signing secret", "scopes": ["post results"], "needs": ["post results"],
   "last_rotated": "2026-08-01", "last_used": "2026-11-05", "owner": "dana"},
  {"name": "payroll-directory-sync", "vendor": "payroll.example", "direction": "OAuth app in our tenant",
   "credential": "OAuth client", "scopes": ["User.Read.All", "Directory.ReadWrite.All"], "needs": ["User.Read.All"],
   "last_rotated": "2026-06-30", "last_used": "2026-11-05", "owner": "jdoe"},
  {"name": "kestrel-ticket-api", "vendor": "kestrel.example", "direction": "outbound API",
   "credential": "static API key", "scopes": ["tickets:write"], "needs": ["tickets:write"],
   "last_rotated": "2025-01-15", "last_used": "2026-11-03", "owner": ""},
  {"name": "survey-tool", "vendor": "survey.example", "direction": "OAuth app in our tenant",
   "credential": "OAuth client", "scopes": ["Mail.Read", "User.Read"], "needs": ["User.Read"],
   "last_rotated": "2025-03-02", "last_used": "2025-06-17", "owner": "pwalsh"}
]
EOF
# For each integration print its name plus any warning: scopes beyond its needs, credential older than a year, unused 90 days, no owner
jq -r '.[] | [.name,
    (if (.scopes - .needs) != [] then "extra scopes: \(.scopes - .needs | join(","))" else empty end),
    (if .last_rotated < "2025-11-05" then "credential not rotated in a year" else empty end),
    (if .last_used < "2026-08-05" then "unused for 90 days" else empty end),
    (if .owner == "" then "no owner" else empty end)] | join("  |  ")' integrations.json
```

```text
instrument-results
payroll-directory-sync  |  extra scopes: Directory.ReadWrite.All
kestrel-ticket-api  |  credential not rotated in a year  |  no owner
survey-tool  |  extra scopes: Mail.Read  |  credential not rotated in a year  |  unused for 90 days
```

- **instrument-results** passes every rule: it can only post results, its secret was rotated in August, and Dana owns it.
- **payroll-directory-sync** needs to *read* users but was granted `Directory.ReadWrite.All`. A stolen token for it could change the directory itself: add users, change group memberships. That's the Drift pattern, with more power.
- **kestrel-ticket-api** uses a static key that hasn't changed since January 2025 and has no owner. When Kestrel's contract changes, nobody will think to revoke it.
- **survey-tool** can read mail, hasn't been used since June 2025, and its credential is old. It's the easiest fix of all: remove it.

How the filter works, piece by piece:

- `.[]` takes each object out of the array in turn, and `-r` prints plain text without JSON quotes.
- `[ ... ]` builds a small array for each integration: its name, then one string for each rule it fails. `join("  |  ")` glues that array into one line.
- `if ... then ... else empty end` is jq's conditional. `empty` produces nothing at all, so a rule that passes adds no item to the array.
- `.scopes - .needs` removes every item of `needs` from `scopes`, leaving the extras; `!= []` asks whether anything is left.
- `"extra scopes: \(...)"` is string interpolation: jq runs the expression inside `\( )` and puts its result into the text.
- `.last_rotated < "2025-11-05"` compares two strings. That works for dates only because they're written year-month-day with fixed-width numbers, so text order is date order. A date written as `5/11/2026` would compare wrongly.

### Worked example: verifying a signed webhook

The lab-instrument service signs each delivery with HMAC-SHA256 over the timestamp, a dot and the body. This teaching verifier checks the signature, a 300-second window and processed event IDs. It uses a fixed "current time" so the output is the same every run, and its secret is obviously fake.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Write webhook.py: checks five webhook deliveries for an HMAC signature, a 300-second time window and a repeated event ID
cat > webhook.py <<'EOF'
#!/usr/bin/env python3
"""Verify signed webhook deliveries: HMAC over timestamp and body, a time window,
and a record of processed event IDs (teaching tool)."""
import hashlib, hmac, json
from datetime import datetime, timezone

SECRET = b'whsec-lab-demo-not-a-real-secret'   # shared with the sender out of band
TOLERANCE = 300                                 # seconds a delivery stays valid
NOW = 1793900000                                # fixed "current time" so the demo repeats
seen = set()

def sign(secret, ts, body):
    return hmac.new(secret, str(ts).encode() + b'.' + body, hashlib.sha256).hexdigest()

def verify(ts, sig, body):
    if not hmac.compare_digest(sig, sign(SECRET, ts, body)):
        return 'REJECT bad signature'
    if abs(NOW - ts) > TOLERANCE:
        return 'REJECT outside the time window (possible replay)'
    event = json.loads(body)['event_id']
    if event in seen:
        return 'REJECT event already processed (replay)'
    seen.add(event)
    return 'accept'

good = b'{"event_id": "ev-1042", "project": "arctic", "samples": 48}'
ts = NOW - 20
cases = [
    ('genuine delivery', ts, sign(SECRET, ts, good), good),
    ('body changed in transit', ts, sign(SECRET, ts, good), good.replace(b'48', b'4800')),
    ('signed with a guessed secret', ts, sign(b'password123', ts, good), good),
    ('same delivery sent again', ts, sign(SECRET, ts, good), good),
    ('old capture replayed 2 h later', NOW - 7200, sign(SECRET, NOW - 7200, good), good),
]
print('now', datetime.fromtimestamp(NOW, timezone.utc).isoformat())
for name, t, sig, body in cases:
    print('%-32s %s' % (name, verify(t, sig, body)))
EOF
# Run the five test deliveries and see which are accepted
python3 webhook.py
```

```text
now 2026-11-05T17:33:20+00:00
genuine delivery                 accept
body changed in transit          REJECT bad signature
signed with a guessed secret     REJECT bad signature
same delivery sent again         REJECT event already processed (replay)
old capture replayed 2 h later   REJECT outside the time window (possible replay)
```

Line by line:

- The **genuine delivery**, sent 20 seconds ago with the right secret, is accepted and its ID `ev-1042` is recorded.
- Changing `48` to `4800` without the secret breaks the signature. So does signing with a guessed secret: an attacker who found the URL still can't forge a delivery.
- Sending the **same delivery again** passes the signature and the time window (it's still only 20 seconds old), but the event ID was already processed.
- The **old capture** has a valid signature for its own timestamp, but that timestamp is two hours old, far outside the 300-second window. The attacker can't move the timestamp forward without the secret.

Notice the order of checks: signature first. Until the signature is valid, nothing in the message, including the timestamp and the event ID, can be trusted.

How the code works:

- `b'...'` is a *bytes* literal: raw bytes, not text. HMAC works on bytes, so `str(ts).encode()` turns the number into text and then into UTF-8 bytes, and `+` joins it with a dot and the body.
- `hmac.new(key, message, hashlib.sha256).hexdigest()` computes HMAC-SHA256 and returns it as 64 hexadecimal characters.
- `hmac.compare_digest(a, b)` answers `True` or `False` like `==`, but takes the same time however many characters match. Give it two `str` values or two `bytes` values, not one of each.
- `NOW` and `ts` are *Unix times*: whole seconds since midnight UTC on January 1, 1970. `datetime.fromtimestamp(NOW, timezone.utc).isoformat()` turns that number into the readable date on the first output line.
- `json.loads(body)` turns the JSON bytes into a dictionary. `seen` is a set, so `event in seen` tests whether the ID is already there and `seen.add(event)` records it.
- `'%-32s %s' % (name, result)` is printf-style formatting: `%-32s` pads the name to 32 characters, left-aligned, so the results line up.

Where this teaching model differs from a real endpoint: a real verifier reads the timestamp and signature from HTTP headers (GitHub's value is `sha256=` followed by the hex digest, so its own example adds that prefix before comparing), uses the real clock, kept accurate with NTP from [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2), and keeps processed IDs in storage that survives a restart and is shared by every server behind the endpoint, for at least as long as the window. An in-memory set like `seen` forgets everything when the process stops.

### Check your understanding

1. A manager thinks the vendor's inbound webhook is the riskier integration. Explain why its OAuth app with directory-write scope usually is.
2. A partner's webhook signs only the body, not a timestamp. What attack does that leave open, and what's the minimum the receiver can do about it on its own?
3. The Drift tokens worked from anywhere on the internet. Name two controls from this lesson that would have limited what a stolen integration token could do.

## Logging and key architecture

### The problem

Every integration in the inventory needs two things from the rest of the architecture. When it's abused, someone has to be able to see what it did, which means logs that the attacker can't quietly change. And its data and credentials are protected by keys, which means somebody has to decide where those keys live, who can use them and how they're replaced. Both decisions are made once, early, and are very hard to change after an incident.

### Where the logs go

Logs on the machine that produced them are the first thing an attacker with administrator rights deletes or edits. So logging architecture starts with a simple rule: copy events off the host, quickly, to a central store in its own trust zone, with its own administrators and credentials. The international guidance on event logging that the Australian Signals Directorate's Australian Cyber Security Centre (ASD's ACSC) published with CISA, NSA and others on August 22, 2024 lists four key factors: an enterprise-approved logging policy, centralized log collection and correlation, log integrity through secure storage, and a detection strategy for relevant threats.

For Northstar, those decisions look like this:

- **What to keep, and how long:** requirement B5 says auditors must show who exported what over the past year, so export events are kept for at least 365 days. Retention is set by requirements, not by disk space.
- **Where:** a log store in its own zone. Servers can *send* to it; nobody can delete from it except through a separate, logged, two-person process. The portal's administrators have no rights there, so a compromised admin account can't cover its own tracks.
- **Integrity:** storage that can't be overwritten (many object stores offer a write-once mode), and integrity checks that show whether anything was changed.

[The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2) builds the collection pipeline itself: agents, forwarding, normalization and health checks. Here the point is the architecture: separate place, separate people, requirement-driven retention, and evidence of integrity.

One integrity technique is worth seeing up close because it's simple and powerful. A **hash chain** is a sequence of records in which each record includes the hash of the record before it, so changing, removing or reordering any record breaks the chain from that point on. There's one gap: cutting records off the *end* leaves a shorter chain that still links up perfectly, and the newest records are exactly the ones an intruder wants gone. To catch that, and to detect someone rewriting the *whole* chain, you also store the latest hash somewhere the log's writer can't reach (an "anchor"): a separate system, a ticket, even a printed report. Take a new anchor on a schedule: records written since the last anchor are only as safe as the log itself.

### Where the keys live

Encryption moves the problem from protecting data to protecting keys, as you saw in [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6). At architecture scale the questions are: how many keys, where they're kept, and who may use them.

**Envelope encryption** is the standard answer. Each piece of data is encrypted with its own key, and that key is then encrypted ("wrapped") with a second key that never leaves a key management service. The two keys have names:

- A **data encryption key (DEK)** encrypts the data itself. There can be one per file, per database or per object. The wrapped (encrypted) DEK is stored right next to the ciphertext.
- A **key encryption key (KEK)** encrypts DEKs and nothing else. It stays inside the KMS or HSM; applications ask the KMS to unwrap a DEK and never see the KEK.

The picture shows both keys as they appear in the worked example later in this lesson, and what a rotation actually changes.

![Envelope encryption in the lesson's lab. The results file is encrypted with its own data key, the DEK, and the DEK is wrapped with a key encryption key, the KEK, that stays in the KMS. The envelope file holds the ciphertext, the wrapped DEK and the KEK's name. Rotating to kek-2027 unwraps and rewraps only the 60-byte wrapped DEK; the ciphertext hash is unchanged, and the old KEK then fails with InvalidTag.](assets/13-03-envelope-rewrap.svg)

AWS's KMS documentation describes the benefits plainly: the encrypted data key can be stored safely alongside the encrypted data, and instead of re-encrypting large data under a different key, you can re-encrypt only the small data keys that protect it. That's the architectural win. Moving data to a new KEK means rewrapping a few hundred bytes per object, not re-encrypting terabytes. Access is split too: the KMS's own policy and logs decide who may unwrap, so the storage administrators who can copy the ciphertext still can't read it.

Two limits matter. First, rewrapping protects you against a lost or exposed *KEK*, not an exposed *DEK*: the key inside the new wrapping is the same DEK. If an attacker already holds a DEK, or the old KEK plus copies of the wrapped DEKs, you must re-encrypt that data under a new DEK. AWS says it directly: key rotation "will not mitigate the effect of a compromised data key." Second, a real KMS rotates differently from this lesson's tool. AWS KMS automatic rotation changes only the key material used for new encryptions, keeps the old material so existing wrapped DEKs still decrypt, and re-encrypts nothing. The explicit rewrap you'll run below is what you do when you move objects to a different key, or before old key material is retired.

### Worked example: a tamper-evident export log

This teaching tool appends export events to a hash-chained log, verifies it, and prints the latest hash so you can store it elsewhere as an anchor. The four events are made up.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Write chainlog.py: a log where each record carries the hash of the one before it (append, verify, head)
cat > chainlog.py <<'EOF'
#!/usr/bin/env python3
"""A hash-chained, append-only log (teaching tool).
  chainlog.py append LOG TIME MESSAGE   add one record
  chainlog.py verify LOG                check every link
  chainlog.py head LOG                  print the latest hash, to store somewhere else"""
import hashlib, json, os, sys

def digest(rec):
    body = json.dumps({k: rec[k] for k in ('seq', 'time', 'msg', 'prev')}, sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()

def records(path):
    if not os.path.exists(path):
        return []
    return [json.loads(line) for line in open(path)]

cmd, path = sys.argv[1], sys.argv[2]
recs = records(path)
if cmd == 'append':
    prev = recs[-1]['hash'] if recs else '0' * 64
    rec = {'seq': len(recs) + 1, 'time': sys.argv[3], 'msg': sys.argv[4], 'prev': prev}
    rec['hash'] = digest(rec)
    with open(path, 'a') as f:
        f.write(json.dumps(rec) + '\n')
elif cmd == 'verify':
    prev = '0' * 64
    for i, rec in enumerate(recs, 1):
        if rec['seq'] != i or rec['prev'] != prev:
            sys.exit('BROKEN at line %d: chain link missing or out of order' % i)
        if rec['hash'] != digest(rec):
            sys.exit('BROKEN at line %d: record changed after it was written' % i)
        prev = rec['hash']
    print('ok: %d records, chain intact' % len(recs))
elif cmd == 'head':
    print(recs[-1]['hash'] if recs else '0' * 64)
EOF
# Delete any old log so the chain starts fresh (-f = no error if it's missing)
rm -f exports.log
# Append the first export record
python3 chainlog.py append exports.log 2026-11-04T09:12Z "jlee exported arctic/samples.csv"
# Append the second record, chained to the first
python3 chainlog.py append exports.log 2026-11-04T10:40Z "dana exported arctic/report.pdf"
# Append the third record
python3 chainlog.py append exports.log 2026-11-04T23:51Z "tkaur exported tundra/all.zip"
# Append the fourth record
python3 chainlog.py append exports.log 2026-11-05T08:03Z "jlee exported arctic/plots.png"
# Check every link in the chain
python3 chainlog.py verify exports.log
# Save the latest hash to anchor.txt (in real use it's kept somewhere else)
python3 chainlog.py head exports.log > anchor.txt
# Show the first 20 characters of the anchor
cut -c1-20 anchor.txt
```

```text
ok: 4 records, chain intact
3fab14b2d87080a1d37a
```

The chain is intact, and the first 20 characters of the latest hash are shown (the anchor file holds all 64). Because the records and times are fixed, you'll get the same hash. Now play the attacker twice: first edit the late-night export so it looks like Dana's routine work, then restore the log and delete that record instead.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Keep a copy of the good log
cp exports.log exports-before.log
# Play the attacker: rewrite record 3 in place so it names someone else
sed -i 's/tkaur exported tundra/dana exported arctic/' exports.log
# Verify the chain and print the exit status ($? = the last command's exit code)
python3 chainlog.py verify exports.log; echo "exit $?"
# Put the good log back
cp exports-before.log exports.log
# Play the attacker again: delete line 3 in place
sed -i '3d' exports.log
# Verify the chain and print the exit status
python3 chainlog.py verify exports.log; echo "exit $?"
# Put the good log back
cp exports-before.log exports.log
```

```text
BROKEN at line 3: record changed after it was written
exit 1
BROKEN at line 3: chain link missing or out of order
exit 1
```

The edited record no longer matches its own stored hash. The deleted record leaves a gap: the record that's now on line 3 points back to a hash that isn't there, and its sequence number is 4. Either way, the verifier names the line and exits with status 1, so a scheduled check can alert on it.

Be clear about what this does and doesn't give you. A hash chain is tamper-evident, not tamper-proof: it can't stop an attacker with write access from changing the file; it makes the change visible. An attacker who rewrites *every* record and recomputes every hash produces a valid-looking chain, which is why the anchor in `anchor.txt` must live somewhere they can't reach. Parts 3 and 4 of Try it show both cases: a complete rewrite, and records cut off the end.

How the code works:

- `sys.argv` is the list of words on the command line: `sys.argv[1]` is the command (`append`, `verify` or `head`), `sys.argv[2]` the log file and, for `append`, `sys.argv[3]` and `sys.argv[4]` the time and the message.
- Each record is one line of JSON. `digest()` picks four fields with a dictionary comprehension (`{k: rec[k] for k in (...)}` builds a new dictionary from just those keys), turns it into text with `json.dumps(..., sort_keys=True)` so the same record always gives the same text, and hashes that text with SHA-256. The record's own `hash` field isn't part of what's hashed.
- The first record points back to `'0' * 64`, a string of 64 zeros, because nothing came before it.
- `enumerate(recs, 1)` numbers the records from 1, so the verifier can check that each `seq` matches its line number.
- `sys.exit('message')` prints the message to standard error and ends the program with exit status 1. That's the 1 that `echo "exit $?"` printed.
- In the tamper block, `sed -i 's/old/new/' file` edits the file in place and `sed -i '3d' file` deletes line 3. Earlier, `cut -c1-20` printed only the first 20 characters of the line.

The chain uses no secret, so anyone who can write the file can recompute every hash; that's why the anchor matters. In production you'd also sign the anchors with a key the log writer doesn't hold, and keep the log itself on write-once storage.

### Worked example: envelope encryption and key rotation

This teaching tool uses AES-256-GCM, from [Symmetric and asymmetric encryption](../09_Cryptography_and_PKI/09-02_encryption.md) (Lesson 9.2), through Python's `cryptography` package (see Before you start if it's missing). A file on disk stands in for the KMS-held KEK; in a real system the KEK never leaves the KMS and the wrap and unwrap steps are KMS API calls. Encrypt one results file:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Write envelope.py: encrypts a file with its own data key (DEK) and wraps that key with a key-encryption key (KEK), AES-256-GCM
cat > envelope.py <<'EOF'
#!/usr/bin/env python3
"""Envelope encryption with AES-256-GCM (teaching tool; a KMS keeps the KEK in real systems).
  envelope.py newkek KEKFILE
  envelope.py encrypt KEKFILE PLAINTEXT OUT.json
  envelope.py decrypt KEKFILE IN.json
  envelope.py rewrap OLDKEK NEWKEK IN.json"""
import base64, json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

b64, unb64 = (lambda b: base64.b64encode(b).decode()), base64.b64decode

def load_kek(path):
    return os.path.basename(path), open(path, 'rb').read()

cmd = sys.argv[1]
if cmd == 'newkek':
    fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, AESGCM.generate_key(bit_length=256)); os.close(fd)
elif cmd == 'encrypt':
    kek_id, kek = load_kek(sys.argv[2])
    dek = AESGCM.generate_key(bit_length=256)           # new data key for this file
    n1, n2 = os.urandom(12), os.urandom(12)
    ct = AESGCM(dek).encrypt(n1, open(sys.argv[3], 'rb').read(), None)
    wrapped = AESGCM(kek).encrypt(n2, dek, kek_id.encode())
    json.dump({'kek_id': kek_id, 'wrapped_dek': b64(n2 + wrapped),
               'nonce': b64(n1), 'ciphertext': b64(ct)}, open(sys.argv[4], 'w'))
elif cmd == 'decrypt':
    kek_id, kek = load_kek(sys.argv[2])
    env = json.load(open(sys.argv[3]))
    w = unb64(env['wrapped_dek'])
    dek = AESGCM(kek).decrypt(w[:12], w[12:], env['kek_id'].encode())
    sys.stdout.write(AESGCM(dek).decrypt(unb64(env['nonce']), unb64(env['ciphertext']), None).decode())
elif cmd == 'rewrap':
    old_id, old = load_kek(sys.argv[2]); new_id, new = load_kek(sys.argv[3])
    env = json.load(open(sys.argv[4]))
    w = unb64(env['wrapped_dek'])
    dek = AESGCM(old).decrypt(w[:12], w[12:], old_id.encode())
    n2 = os.urandom(12)
    env['kek_id'], env['wrapped_dek'] = new_id, b64(n2 + AESGCM(new).encrypt(n2, dek, new_id.encode()))
    json.dump(env, open(sys.argv[4], 'w'))
EOF
# Delete any old KEK files so newkek can create them (-f = no error if missing)
rm -f kek-2026.key kek-2027.key
# Make the 2026 KEK (a random 256-bit key, file readable only by you)
python3 envelope.py newkek kek-2026.key
# Write a small CSV of results to encrypt (\n = new line)
printf 'sample,site,result\nA-17,ridge,0.42\nA-18,ridge,0.37\n' > arctic-results.csv
# Encrypt the CSV under a new DEK, wrap the DEK with the 2026 KEK, save the envelope as JSON
python3 envelope.py encrypt kek-2026.key arctic-results.csv arctic-results.enc.json
# Print each field of the envelope with its length
jq -r 'to_entries[] | "\(.key): \(.value | length) characters"' arctic-results.enc.json
# Unwrap the DEK with the KEK and decrypt the CSV
python3 envelope.py decrypt kek-2026.key arctic-results.enc.json
```

```text
kek_id: 12 characters
wrapped_dek: 80 characters
nonce: 16 characters
ciphertext: 92 characters
sample,site,result
A-17,ridge,0.42
A-18,ridge,0.37
```

The encrypted file holds four things: which KEK wrapped the data key, the wrapped DEK (a 12-byte nonce, the 32-byte key and a 16-byte authentication tag, 60 bytes, which is 80 characters of Base64), the data's nonce and the ciphertext. The keys themselves are random, so your Base64 text will differ, but the lengths won't. The KEK's name is also passed to GCM as associated data when wrapping, so a wrapped key can't be swapped into a file that claims a different KEK.

How the code works:

- `AESGCM.generate_key(bit_length=256)` returns 32 random bytes, a fresh AES-256 key. `newkek` writes it with `os.open(..., O_WRONLY | O_CREAT | O_EXCL, 0o600)`: create the file only if it doesn't exist yet, readable and writable by you alone (the permission bits from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2)). Running `newkek` on an existing file stops with a `FileExistsError` instead of overwriting a key.
- `encrypt` makes a new DEK for every file, then calls `AESGCM(key).encrypt(nonce, data, associated_data)`, which returns the ciphertext with the 16-byte authentication tag appended. Associated data is checked but not encrypted; `None` means there isn't any.
- `os.urandom(12)` returns 12 random bytes from the operating system's CSPRNG. A GCM nonce must never repeat under the same key: a repeat breaks the security of the messages that share it. Here each DEK encrypts exactly one file, and every wrap under the KEK gets a fresh random nonce.
- The wrap's nonce is stored in front of the wrapped key (`n2 + wrapped`), and `w[:12]` and `w[12:]` slice it apart again: the first 12 bytes, then the rest.
- JSON can't hold raw bytes, so every binary value is stored as Base64 text: `b64` encodes and `unb64` (`base64.b64decode`) decodes. `lambda b: ...` is a one-line function without a name.
- `decrypt` raises `InvalidTag` if the key, nonce, associated data or ciphertext is wrong. It never hands back a wrong plaintext.
- In the commands, jq's `to_entries[]` turns each field of the object into a key and value pair, and `length` of a string counts its characters.

Now rotate to a new KEK for 2027. Record a hash of the ciphertext first, so you can prove it didn't change. `sha256sum` prints a SHA-256 hash of its input; later, `cmp - ct-before.txt` compares a fresh hash (the `-` means standard input) with the saved one and succeeds silently when they match, so `&& echo` prints only then. Run this block once: a second run fails, because `kek-2027.key` already exists and the file is no longer wrapped by the 2026 key. To start over, run the previous block again first:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Save a SHA-256 hash of the ciphertext, to compare after rotation
jq -r .ciphertext arctic-results.enc.json | sha256sum > ct-before.txt
# Make the 2027 KEK
python3 envelope.py newkek kek-2027.key
# Rotate: unwrap the DEK with the 2026 KEK and wrap it again with the 2027 KEK (the data is not re-encrypted)
python3 envelope.py rewrap kek-2026.key kek-2027.key arctic-results.enc.json
# Show which KEK the envelope now names
jq -r .kek_id arctic-results.enc.json
# Hash the ciphertext again and compare it with the saved hash (cmp - = read from the pipe)
jq -r .ciphertext arctic-results.enc.json | sha256sum | cmp - ct-before.txt && echo "ciphertext unchanged"
# Decrypt with the 2027 KEK and show the first two lines
python3 envelope.py decrypt kek-2027.key arctic-results.enc.json | head -2
# Try the old 2026 KEK and show only the last line of the error (2>&1 = errors into the pipe)
python3 envelope.py decrypt kek-2026.key arctic-results.enc.json 2>&1 | tail -1
```

```text
kek-2027.key
ciphertext unchanged
sample,site,result
A-17,ridge,0.42
cryptography.exceptions.InvalidTag
```

The file now names `kek-2027.key`, the data's ciphertext is byte-for-byte the same, the new KEK decrypts it, and the old KEK fails with `InvalidTag`: GCM refuses to unwrap the DEK with the wrong key rather than returning garbage. Only the 32-byte DEK was re-encrypted (60 bytes on disk with its nonce and tag). For a data store with a million files, that's the difference between a key rotation that takes minutes and one that nobody ever schedules.

### Check your understanding

4. The portal's administrators want to keep their login to the central log store "for troubleshooting." Explain what that undoes and what the design should say instead.
5. Explain to a colleague why the hash chain's anchor has to live somewhere the log writer can't change.
6. In envelope encryption, an attacker copies the entire storage bucket, including every wrapped DEK. What else do they need to read the data, and why is that the point of the design?

## Common mistakes

**Approving integrations one at a time and never listing them.** Each connection looks small; together they're a large, invisible attack surface. Keep an inventory with direction, data, credential, scope, reach and owner, and review it on a schedule.

**Granting the scopes the vendor asks for.** Vendors ask for broad permissions because it's easier for them. Compare the requested scopes with what the integration actually does, and push back on any write or admin scope it doesn't need.

**Checking a webhook's signature but not its age.** A signature proves who sent a message, not when. Sign the timestamp, enforce a short window, and record processed event IDs.

**Keeping logs only where they're produced.** The first thing an intruder with admin rights does is clear or edit local logs. Send them to a separate store with separate administrators, and protect their integrity.

**Encrypting everything with one long-lived key.** One key for everything can't be rotated without re-encrypting everything, and its exposure exposes everything. Use envelope encryption: per-object DEKs, a KEK held in a KMS, and rotation by rewrapping.

## Try it

This exercise takes about 40 minutes. Work in `~/m13lab/third-party-integrations` for every part. The parts use files from the worked examples: `integrations.json` (reviewing Northstar's integrations), `webhook.py` (verifying a signed webhook), `chainlog.py`, `exports.log` and `anchor.txt` (the tamper-evident export log), and `envelope.py`, both KEK files and `arctic-results.enc.json` (envelope encryption, both blocks). If a file is missing, run that worked example's blocks again in order; they rebuild everything from scratch. Parts 1 and 6 need `jq`, and part 5 needs `python3-cryptography` (see Before you start). If you can't install them, read each part's Expected line and its answer under Check your answers.

**Part 1: Remove an extra scope.**

Purpose: apply least privilege to one integration and confirm the fix with the review rule.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Cut the payroll sync's scopes down to User.Read.All and save as integrations-v2.json
jq '(.[] | select(.name == "payroll-directory-sync") | .scopes) = ["User.Read.All"]' integrations.json > integrations-v2.json
# Print every integration that still has scopes beyond its needs
jq -r '.[] | select((.scopes - .needs) != []) | .name' integrations-v2.json
```

The first command is a jq assignment: the left side of `=` picks the `scopes` of the one entry whose name matches (`select` keeps only the items for which its test is true), and jq writes out the whole array with that one change. The second lists the names that still have extra scopes.

Expected: one integration name. Which remains, and what's the simplest fix for it?

If it differs: `jq: command not found` means jq isn't installed (see Before you start). An error that jq can't open `integrations.json` means you're in the wrong folder or skipped the first worked example. If `payroll-directory-sync` is still listed, check that its name inside the quotes is spelled exactly.

**Part 2: Widen the webhook window.**

Purpose: see which replay defense is left when the time window is far too wide.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Copy webhook.py to webhook-wide.py with the time window widened to 86400 seconds (one day)
sed 's/^TOLERANCE = 300 /TOLERANCE = 86400/' webhook.py > webhook-wide.py
# Show the changed line with its line number (-n)
grep -n '^TOLERANCE' webhook-wide.py
# Run the test deliveries and show only the last line, the replay from 2 hours ago
python3 webhook-wide.py | tail -1
```

Without `-i`, `sed` writes the changed copy to a new file and leaves `webhook.py` as it was. `grep -n` shows the changed line with its line number, and `tail -1` keeps only the last output line, the two-hour-old replay.

Expected: line 8 now sets 86400 seconds (one day), and the old capture is still rejected, but for a different reason. What now stops it, and why is that a weaker defense on its own?

If it differs: if `grep` still shows `300`, the `sed` pattern didn't match: copy it exactly, including the space after `300`, and run the block again.

**Part 3: Rewrite history completely.**

Purpose: see why a hash chain needs an anchor kept somewhere else.

Do: build a new log without the late-night export, then check it two ways:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Delete any earlier copy of the rewritten log
rm -f exports-rewritten.log
# Rebuild the log from scratch without tkaur's record: first record
python3 chainlog.py append exports-rewritten.log 2026-11-04T09:12Z "jlee exported arctic/samples.csv"
# Second record
python3 chainlog.py append exports-rewritten.log 2026-11-04T10:40Z "dana exported arctic/report.pdf"
# Third record (the old fourth)
python3 chainlog.py append exports-rewritten.log 2026-11-05T08:03Z "jlee exported arctic/plots.png"
# Verify the rebuilt chain
python3 chainlog.py verify exports-rewritten.log
# Compare its latest hash with the saved anchor (cmp -s = silent) and say so if they differ
python3 chainlog.py head exports-rewritten.log | cmp -s - anchor.txt || echo "head does not match the anchor"
```

`cmp -s` compares silently, and `||` runs the `echo` only when the comparison fails.

Expected: two lines: one from `verify`, one from the anchor check. What does each check say, and what does that tell you about where the anchor must be kept?

If it differs: if `cmp` reports that `anchor.txt` doesn't exist, run the first block of the tamper-evident log worked example again; it makes the anchor.

**Part 4: Cut the newest record off the end.**

Purpose: see the one change that `verify` on its own can't detect.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Keep a copy of the good log
cp exports.log exports-before.log
# Delete the last line of the log in place ($ = last line)
sed -i '$d' exports.log
# Verify the shortened chain and print the exit status
python3 chainlog.py verify exports.log; echo "exit $?"
# Compare the latest hash with the anchor and say so if they differ
python3 chainlog.py head exports.log | cmp -s - anchor.txt || echo "head does not match the anchor"
# Put the full log back
cp exports-before.log exports.log
```

In `sed`, `$d` deletes the last line. The final `cp` puts the full log back.

Expected:

```text
ok: 3 records, chain intact
exit 0
head does not match the anchor
```

Look at whether `verify` complains and at its exit status, then at the anchor check. What does this tell you about a scheduled check that only runs `verify`?

If it differs: if `verify` reports a broken chain, `exports.log` was left changed by an earlier step: run the first block of the tamper-evident log worked example again to rebuild both `exports.log` and `anchor.txt`, then repeat this part.

**Part 5: Lose a key.**

Purpose: see what happens to encrypted data when its KEK is gone.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Decrypt with the 2027 KEK, throw the text away and only report that it worked
python3 envelope.py decrypt kek-2027.key arctic-results.enc.json > /dev/null && echo "2027 key works"
# Move the 2027 KEK out of the way, as if it were lost
mv kek-2027.key kek-2027.key.gone
# Try to decrypt without it and show the last line of the error
python3 envelope.py decrypt kek-2027.key arctic-results.enc.json 2>&1 | tail -1
# Put the key back
mv kek-2027.key.gone kek-2027.key
```

`> /dev/null` throws the decrypted text away, so `&&` only tells you whether decryption worked. `2>&1` sends the error message into the pipe so `tail -1` can show its last line. The last `mv` puts the key back.

Expected: first a line saying the 2027 key works; then, with the key moved away, the last line of an error that names the missing file. What does this tell you about backing up keys?

If it differs: if the first command ends in `InvalidTag`, the file is still wrapped by the 2026 key: run the rotation block from the worked example (once). A `ModuleNotFoundError` that names `cryptography` means the package isn't installed (see Before you start). Whatever happens, run the last `mv` so the key is back.

**Part 6: Decide on a new integration.**

Purpose: practice the architect's decision: describe a proposed integration in all six fields, review it, decide what must change before approval and in what order, and name the risk that remains.

Do: Sales wants a chat assistant that reads CRM records, much like Drift. The vendor's request is supplied below as `proposal.json`. Save the review filter from the first worked example as a file so you can rerun it, add the proposal to the inventory from part 1, and review the result:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/third-party-integrations
# Write proposal.json: the proposed chat-assistant integration (sample data)
cat > proposal.json <<'EOF'
{"name": "chat-assistant", "vendor": "chat.example", "direction": "OAuth app in our tenant",
 "data": "CRM contacts, cases and opportunities", "credential": "OAuth client with refresh token",
 "scopes": ["crm.read", "crm.export", "api.full"], "needs": ["crm.read"],
 "network_reach": "any IP address", "last_rotated": "2026-11-05", "last_used": "2026-11-05", "owner": ""}
EOF
# Write review.jq: the same review filter as the first worked example, saved in a file
cat > review.jq <<'EOF'
.[] | [.name,
    (if (.scopes - .needs) != [] then "extra scopes: \(.scopes - .needs | join(","))" else empty end),
    (if .last_rotated < "2025-11-05" then "credential not rotated in a year" else empty end),
    (if .last_used < "2026-08-05" then "unused for 90 days" else empty end),
    (if .owner == "" then "no owner" else empty end)] | join("  |  ")
EOF
# Read both files into one array (-s = slurp) and add the proposal to the inventory, saved as integrations-v3.json
jq -s '.[0] + [.[1]]' integrations-v2.json proposal.json > integrations-v3.json
# Run the review filter from the file (-f) over the new inventory
jq -r -f review.jq integrations-v3.json
```

`review.jq` holds exactly the filter from the first worked example, and `jq -f` reads the filter from that file. `jq -s` (slurp) reads both input files into one array, so `.[0]` is the inventory and `.[1]` is the proposal, and `.[0] + [.[1]]` appends the proposal to the inventory.

Expected:

```text
instrument-results
payroll-directory-sync
kestrel-ticket-api  |  credential not rotated in a year  |  no owner
survey-tool  |  extra scopes: Mail.Read  |  credential not rotated in a year  |  unused for 90 days
chat-assistant  |  extra scopes: crm.export,api.full  |  no owner
```

Find the `chat-assistant` line. Then write three or four sentences you could put in an architecture decision record: (a) what must change before you approve it, in order, and why that order; (b) which of the six fields the jq rules don't check at all, and how you'd check them; (c) what risk remains after your changes.

If it differs: an error that jq can't open `integrations-v2.json` means you skipped part 1: run it first. A jq syntax error usually means a heredoc line was cut short; run the whole block again.

## Summary

- A third-party integration is a standing, automated trust relationship; document its direction, data, credential, scope, network reach and owner.
- OAuth apps inside your tenant are the riskiest kind: their refresh tokens keep the grant alive until it's revoked, and unless restricted they work from anywhere, as the 2025 Salesloft Drift campaign showed. Narrow scopes, IP restrictions and a fast revocation path limit the damage.
- Review the integration inventory for extra scopes, stale credentials, unused integrations and missing owners.
- Verify webhooks with an HMAC over the timestamp and body, compared in constant time; a short time window and processed-event IDs stop replay attacks.
- Send logs to a separate store with separate administrators and requirement-driven retention; [The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2) builds the pipeline.
- A hash chain makes changes, deletions and reordering inside the chain visible; an anchor stored elsewhere catches records cut off the end and a complete rewrite.
- Envelope encryption uses a DEK per object and a KEK in a KMS; moving to a new KEK rewraps small DEKs and leaves the data untouched, but a compromised DEK still means re-encrypting its data.

### Key terms

- **Third-party integration:** A standing, automated connection between your systems and an outside organization's service, through which data or commands flow without a person approving each one.
- **Webhook:** An HTTP request a service sends to a URL you registered, to notify you that an event happened.
- **Replay attack:** Resending a valid, previously captured message so the receiver acts on it again.
- **Hash chain:** A sequence of records in which each record includes the hash of the previous one, so any change, reordering or removal of an earlier record breaks the chain.
- **Envelope encryption:** Encrypting data with a data encryption key, then encrypting that key with a key encryption key held in a key management service.
- **Data encryption key (DEK):** A key that encrypts data directly and is stored only in wrapped (encrypted) form beside it.
- **Key encryption key (KEK):** A key used only to encrypt other keys, kept inside a KMS or HSM.

## Check your answers

1. **Because the OAuth app acts inside your tenant with its own power, from anywhere.** A stolen token can read or change directory data directly until someone revokes it. An inbound webhook can only send data to one endpoint you control and validate; the worst it can do is deliver bad data that your checks should catch.
2. **Replay.** A captured delivery can be resent forever, because its signature never expires. On its own, the receiver can record processed event IDs (or a hash of each body) and reject repeats, and keep that record for as long as it can. It should also ask the partner to add a signed timestamp.
3. Any two of: **least-privilege scopes** (read only what's needed), **network restrictions on where the token can be used** (Okta's IP allowlisting), **short-lived tokens with regular rotation**, **an inventory and owner so tokens can be found and revoked quickly**, and **monitoring of the integration's API use** for unusual export volumes.
4. **It undoes the separation of duties that makes logs trustworthy.** An attacker who takes over an admin account could then delete or edit the evidence of what that account did. The design should give the log store its own administrators and credentials, let the portal's servers only send, and make any deletion a separate, logged, two-person action.
5. **Because a writer who can change the log can also recompute every hash.** A complete rewrite produces a chain that verifies perfectly. Only a copy of an earlier head hash, kept where the writer can't reach, shows that the history changed.
6. **They need the KEK, or permission to make the KMS unwrap the DEKs.** The KEK never leaves the KMS, and its use is controlled and logged separately from storage. That's the point: stealing the data isn't enough to read it, and storage administrators can manage the bucket without being able to decrypt it.

**Try it answers.**

1. The real run printed only **`survey-tool`**. It still has `Mail.Read`, but it's also unused since June 2025, so the simplest fix is to remove the integration entirely (and revoke its grant) rather than adjust its scope.
2. The real run printed `8:TOLERANCE = 86400 ...` and then `old capture replayed 2 h later   REJECT event already processed (replay)`. With a day-long window, only the processed-event ID check stops it. That's weaker on its own because the ID record has to survive restarts and cover the whole window; if the receiver forgets IDs (a restart, a second server that doesn't share the record), the replay is accepted.
3. `verify` printed `ok: 3 records, chain intact`: the rewritten chain is internally perfect. The anchor check printed `head does not match the anchor`: only the stored head hash reveals the rewrite. The anchor must be kept somewhere the log's writer and its administrators can't change, such as a separate system or a regularly sent report.
4. **`verify` alone misses it.** It only checks the links between the records that are left, and the first three still link up perfectly. Your output shows it: `verify` doesn't complain, and only the anchor check shows that the head hash changed. The newest records are the ones an intruder most wants gone, so a scheduled check must compare the head with the last anchor, not just run `verify`, and anchors must be taken often.
5. The first command printed `2027 key works`; after the key was moved, the decrypt failed with `FileNotFoundError: [Errno 2] No such file or directory: 'kek-2027.key'`. Without the KEK, nobody can unwrap the DEK, so the data is gone even though every byte of ciphertext is intact. KEKs need their own protected, tested backup and recovery (in a real KMS, deletion protection and waiting periods), which *Backups, RTO and RPO* returns to.
6. **Approve it only after narrowing it, and record the risk you accept.** The review flags `crm.export` and `api.full` as extra scopes and no owner. A sound order: first cut the scopes to `crm.read`, because scope sets the most damage a stolen token can do; then name an owner, because without one nobody rotates or revokes it; then restrict where the token works, replacing `any IP address` with the vendor's published addresses (the control that stopped the attempt on Okta), and agree a refresh-token lifetime and a revocation path. The rules never look at `data` or `network_reach`: add a rule that flags `any IP address`, and review the data's sensitivity with its data owner. What remains: if the vendor itself is breached, as Salesloft was, a valid token can still read every CRM record `crm.read` allows, possibly from the vendor's own allowed addresses, so you also need monitoring of the integration's API use for unusual export volumes and a tested way to revoke it fast.

## Sources and further reading

Sources and facts checked as of November 5, 2026; the Google entry was checked on November 8, 2026, and the Salesloft and Okta entries on November 13, 2026.

- Google Threat Intelligence Group, [Widespread Data Theft Targets Salesforce Instances via Salesloft Drift](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift) (August 26, 2025, updated August 28, 2025): activity from August 8 to at least August 18, 2025, compromised OAuth tokens, searching for AWS keys, passwords and Snowflake tokens, Salesloft and Salesforce revoking tokens on August 20, and the August 28 update: Drift Email tokens used on August 9 to access email in a very small number of Google Workspace accounts. Checked directly on the page on November 8, 2026.
- Salesloft Trust Center, [Update on Mandiant Drift and Salesloft Application Investigations](https://trust.salesloft.com/?uid=Update+on+Mandiant+Drift+and+Salesloft+Application+Investigations) (update as of September 6, 2025): "In March through June 2025, the threat actor accessed the Salesloft GitHub account," then Drift's AWS environment, and obtained OAuth tokens for Drift customers' technology integrations.
- Okta, [The Salesloft incident: A wake-up call for SaaS security and IPSIE adoption](https://www.okta.com/blog/2025/09/the-salesloft-incident-a-wake-up-call-for-saas-security-and-ipsie-adoption/) (September 2, 2025): attempts to use a compromised Drift token against Okta's Salesforce instance failed because the connection came from an unauthorized IP address; Okta calls enforcing inbound IP restrictions the single most important control.
- GitHub Docs, [Validating webhook deliveries](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries): `X-Hub-Signature-256`, the `sha256=` prefix, HMAC-SHA256 over the payload (no timestamp), and "Never use a plain `==` operator."
- Stripe Docs, [Manage webhook endpoints](https://docs.stripe.com/events/manage-webhook-endpoints): the `Stripe-Signature` header format `t=xxx,v1=yyy`, verifying the raw request body before acting on an event, logging processed event IDs, and rolling an endpoint secret with the old one kept valid for up to 7 days.
- Australian Signals Directorate's ACSC with CISA, NSA and partners, [Best practices for event logging and threat detection](https://www.cyber.gov.au/about-us/view-all-content/news-and-media/best-practices-event-logging-and-threat-detection) (August 22, 2024): the four key factors.
- AWS Key Management Service Developer Guide, [AWS KMS cryptography essentials](https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html): envelope encryption, storing the encrypted data key alongside the data, and re-encrypting only the data keys instead of the raw data.
- AWS Key Management Service Developer Guide, [Rotate AWS KMS keys](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html): rotation keeps earlier key material for decryption, does not re-encrypt data or data keys, and "will not mitigate the effect of a compromised data key."
- cryptography 41.0.7 documentation, [Authenticated encryption](https://cryptography.io/en/41.0.7/hazmat/primitives/aead/): `AESGCM.generate_key`, `encrypt(nonce, data, associated_data)` returning the ciphertext with a 16-byte tag appended, never reusing a nonce with the same key, and `InvalidTag` on failure.

---

Previous: [Trust zones and management paths](13-02_trust-zones.md) (Lesson 13.2)

[Module 13 overview](00_Module_overview.md)

Next: [Availability and graceful degradation](13-04_availability.md) (Lesson 13.4)
