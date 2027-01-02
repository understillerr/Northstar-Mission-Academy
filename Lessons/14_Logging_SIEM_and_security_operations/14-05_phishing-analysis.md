# Lesson 14.5: Analyzing a phishing report

Module 14: Logging, SIEM and security operations · about 125 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

Verizon's 2024 Data Breach Investigations Report measured how fast people fall for phishing in simulated campaigns: the median time from opening a phishing email to clicking its link was 21 seconds, and people who entered data took a median of another 28 seconds. Under a minute, end to end. The same report had better news: in its partners' 2023 awareness exercises, 20% of users reported the phishing message, and 11% of the users who clicked also reported it. Verizon's 2026 report adds that in phishing simulations the median click rate through mobile channels such as voice and text messages was 40% higher than through email, and that phishing was the way in for 16% of breaches, the same share as the year before.

Put those numbers together and you get the SOC's job. By the time the first report arrives, someone may already have typed a password into the attacker's page. Every report is therefore two questions at once: is this message malicious, and who else got it and acted on it? Answering the first quickly and safely, from the message itself, is what this lesson teaches. Answering the second turns one person's report into protection for everyone.

## Before you start

This lesson builds on these:

- The envelope, the Header From and Received headers, from [Email protocols](../05_Core_network_services/05-06_email-protocols.md) (Lesson 5.6).
- Phishing, lookalike domains and punycode, from [Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1).
- Hash functions, from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1).
- Alert triage, priority and disposition, from [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4).
- The terminal is the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1; on Ubuntu 24.04 `jq --version` prints `jq-1.7` for that package) in November 2026.
- For Try it Part 7, CyberChef, a free, open-source tool that GCHQ publishes on GitHub (Apache 2.0 license) and that runs in your web browser. Download and check it as the PC & lab setup page "CyberChef" shows; it's about 80 MB and needs no account. Part 7 ran with CyberChef 11.7.0 in Google Chrome on Windows 11, served from WSL2, in December 2026. Without it, do Part 7 from the outputs in Check your answers.
- You need `python3` and `jq`. If `jq --version` fails, install it before the labs (about 64 kB); it's the same tool as in [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3). This command changes the system and is for WSL2 or the lab guest only:

**Linux**
```
# Install jq
sudo apt install jq
```

## What you'll be able to do

- Handle a reported message safely: as a file, without opening it in a mail client or following its links.
- Read the headers that matter: From, Reply-To, Return-Path, the Received path and the Authentication-Results verdicts.
- Compare what a link shows with where it goes, and share links in defanged form.
- Identify an attachment by its real type and hash without opening it, with a script and with CyberChef.
- Find who else received a message and who acted on it, from the mail gateway's message trace and the proxy log, and decide what happens next.

## Reading email headers, URLs and attachments safely

### The problem

A reported phish is evidence, and it's also live ammunition. Open it in a mail client and remote images load, telling the sender the message was read. Click its link "just to see" and you may hand your own session to the attacker's page or alert them that a defender is looking. Open the attachment and you've done the attacker's work for them. The analyst's first rule is that a reported message is a file to be read, not a message to be opened.

### Handling the message safely

Get the message as a raw `.eml` file (most mail platforms and phishing-report buttons can attach the original, headers and all), not as a forwarded copy, which replaces the headers you need with your own. Then read it as text on an analysis machine:

- **Don't render it.** Read the source, or parse it with a tool. Rendering HTML fetches remote content.
- **Don't follow links.** Read them. If a page must be visited, an isolated analysis service or sandbox does it, never your workstation (malware analysis in sandboxes is Module 26). Remember that submitting a URL to a public scanning service can make it public, including any personal data in it. It can also tip off the attacker: CISA's incident response playbooks list not submitting malware samples to a public analysis service among the ways to avoid tipping off an attacker.
- **Don't open attachments.** Identify them by their bytes and their hash.
- **Defang what you share.** **Defanging** is rewriting a URL, domain or email address so it can't be clicked or followed by accident, for example `hxxps://portal[.]lab[.]test`. Paste defanged forms into tickets and chat, because many tools turn plain URLs into live links.

### The headers that matter

You met the Header From and Received headers in [Email protocols](../05_Core_network_services/05-06_email-protocols.md) (Lesson 5.6). Four more fields carry most of the evidence:

- The **Reply-To header** is a header that tells mail programs where to send replies instead of the From address. Phishers use it so a message can appear to come from a trusted address while answers go to a mailbox they control.
- The **Return-Path** is the envelope sender (the `MAIL FROM` address), written into the message on delivery. It's where bounces go, and it's the address SPF checks.
- The **Message-ID** is a unique identifier the sending system gives each message, in the form `<something@domain>`. It's how you find every copy of the same message in the mail logs. The sender's system writes it, so an attacker chooses it, and a campaign can give every recipient a different one: when a Message-ID search finds few copies, search by sender, subject, link host and attachment hash too.
- The **Authentication-Results header** is a header the receiving mail server adds to record the results of its sender checks, such as SPF, DKIM and DMARC, as verdicts like `pass`, `fail` or `none`. How those checks work belongs to [Email authentication: SPF, DKIM and DMARC](../25_Data_email_and_endpoint_security/25-03_spf-dkim-dmarc.md) (Lesson 25.3) in Module 25.

    For triage, a sentence each is enough.

    - SPF (Sender Policy Framework) asks whether the envelope sender's domain lists the sending server's IP address as allowed; the result names that domain as `smtp.mailfrom=`.
    - DKIM (DomainKeys Identified Mail) checks a digital signature that a sending domain added to the message; the result names the signing domain as `header.d=`.
    - DMARC (Domain-Based Message Authentication, Reporting, and Conformance) asks whether SPF or DKIM passed for a domain that matches the visible From domain (the same domain, or one under the same registered domain), which is called alignment. It also reports the policy the From domain's owner published: `p=none` (just report), `p=quarantine` (treat as suspicious) or `p=reject`. The result names the From domain as `header.from=`.

    So `dmarc=fail` with `header.from=` your own domain means the message claims to be from you and nothing proved it. That's a strong sign of spoofing but not proof on its own: a real service your company forgot to set up for DMARC fails the same way.

Received headers are added at the top as the message travels, so read them from the bottom up for the order of hops. Find the header your own gateway (here `mx1.lab.test`) added: it's the one whose `by` part names your gateway. Its `from` part describes the outside server that handed the message over in two ways. The name right after `from` is what that server called itself when it said hello (the SMTP `EHLO` command), and it can claim anything. The address in square brackets is the one your gateway actually saw on the connection, and that address is the first fact you can vouch for. A word like `unknown` before it means your gateway found no host name when it looked that address up in DNS. Everything below that header was written before the message reached you, by servers you don't control, and an attacker can add fake ones there. Headers above it are your own internal hops.

### Links and attachments

A link has two parts: the text the reader sees and the address it really goes to (the `href`). Phishers make the text look like a trusted URL. Always compare the real host with the trusted one, reading host names from the right: `portal.lab.test.account-verify.example` is a host in `account-verify.example`, whatever it starts with. Lookalike domains and punycode, from [Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1), are the other half of this check.

An attachment has a name, a declared type in its MIME header and real bytes. All three can disagree, and the disagreement is a finding. The first bytes give the real type: `PK` starts a zip file (which is what modern Office documents are), and `%PDF-` starts a PDF. An Office file whose name ends in `m` (`.docm`, `.xlsm`) may carry macros (small programs, written in Visual Basic for Applications or VBA, that run inside Office once the user enables them; attackers use them to fetch malware), which in the zip appear as a `vbaProject.bin` part. Hash the bytes with SHA-256 and search for that hash in your EDR, mail gateway and threat-intelligence sources; a hash is an indicator other teams can block on, and *Indicators and OSINT* discusses how much such indicators are worth.

### How a raw message is laid out

You'll read raw messages in the next examples, so here is their shape. A message is a block of header lines, one blank line, then the body. A long header can be folded: it carries on over the next line, which starts with a space or a tab, as the second line of each Received header below does. Tools join the pieces back into one line before reading them.

A message with an attachment uses MIME (Multipurpose Internet Mail Extensions), the standard that lets one body carry several parts. The header `Content-Type: multipart/mixed; boundary="mix"` says the body is split into parts. Each part starts with a line of two hyphens plus the boundary (`--mix`), and `--mix--` ends the last one. Each part has its own small header block: `Content-Type` declares what the part is, `Content-Disposition: attachment; filename=...` marks a file, and `Content-Transfer-Encoding` says how its bytes were turned into plain text for the trip. `base64` is the Base64 from [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1), used for files. `quoted-printable` keeps text mostly readable and writes other bytes as `=` plus two hex digits, so `=3D` is an equals sign. You never hash the encoded text: decode the part back to its bytes first, which is what the tool below does.

### Worked example: building the lab samples

It's the morning of November 3, 2026, the day the portal break-in of Module 16 began. In the story of that case nobody looked at this mail until the next day. Here you practice what should happen: the reports are read the same morning. Jordan Lee's (`jlee`) queue has two. Dana reported an "MFA renewal" message, and Pat Walsh (`pwalsh`) reported an invoice from Kestrel Lab Services, Northstar's equipment vendor, because she wasn't expecting it. This script builds both messages as inert `.eml` files: the domains are reserved example names, and the "macro project" inside the attachment is a line of text.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m14lab/phishing && cd ~/m14lab/phishing
# Write make-samples.py: builds two inert reported emails for the lab (no real links, no real code)
cat > make-samples.py <<'EOF'
#!/usr/bin/env python3
"""Build two inert reported emails for the lab. No real links, no real code."""
import base64, io, zipfile

def b64(data):
    s = base64.b64encode(data).decode()
    return '\n'.join(s[i:i + 76] for i in range(0, len(s), 76))

buf = io.BytesIO()
with zipfile.ZipFile(buf, 'w') as z:
    for name, text in [('[Content_Types].xml', '<Types/>'),
                       ('word/document.xml', '<document>Please enable editing to view the form.</document>'),
                       ('word/vbaProject.bin', 'LAB PLACEHOLDER: stands in for a macro project. Contains no code.')]:
        z.writestr(zipfile.ZipInfo(name, (2026, 11, 3, 8, 0, 0)), text)
form = buf.getvalue()
pdf = b'%PDF-1.4\n% LAB PLACEHOLDER: invoice KLS-2291, no content\n%%EOF\n'

phish = """Received: from mx1.lab.test (mx1.lab.test [10.20.10.25])
\tby mail.lab.test; Tue, 3 Nov 2026 08:41:07 +0000
Received: from mail.account-verify.example (unknown [198.51.100.23])
\tby mx1.lab.test; Tue, 3 Nov 2026 08:41:05 +0000
Authentication-Results: mx1.lab.test; spf=pass smtp.mailfrom=account-verify.example;
 dkim=none; dmarc=fail (p=none) header.from=lab.test
Return-Path: <bounce@account-verify.example>
From: "Northstar IT Service Desk" <it-servicedesk@lab.test>
Reply-To: <servicedesk@mailbox.example>
To: <dana@lab.test>
Subject: Action required: renew your MFA today
Date: Tue, 3 Nov 2026 08:41:02 +0000
Message-ID: <7731.renew@account-verify.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="mix"

--mix
Content-Type: text/html; charset=utf-8

<p>Your MFA registration expires today. Renew it here:
<a href="https://portal.lab.test.account-verify.example/mfa?u=dana">https://portal.lab.test/mfa</a>
or complete the attached form.</p>
--mix
Content-Type: application/pdf; name="MFA_Renewal_Form.docm"
Content-Disposition: attachment; filename="MFA_Renewal_Form.docm"
Content-Transfer-Encoding: base64

%s
--mix--
""" % b64(form)

invoice = """Received: from mx1.lab.test (mx1.lab.test [10.20.10.25])
\tby mail.lab.test; Tue, 3 Nov 2026 09:02:44 +0000
Received: from out.kestrel-lab.example (out.kestrel-lab.example [203.0.113.80])
\tby mx1.lab.test; Tue, 3 Nov 2026 09:02:42 +0000
Authentication-Results: mx1.lab.test; spf=pass smtp.mailfrom=kestrel-lab.example;
 dkim=pass header.d=kestrel-lab.example; dmarc=pass (p=reject) header.from=kestrel-lab.example
Return-Path: <billing@kestrel-lab.example>
From: "Kestrel Lab Services" <billing@kestrel-lab.example>
To: <pwalsh@lab.test>
Subject: Invoice KLS-2291 for October calibration
Date: Tue, 3 Nov 2026 09:02:40 +0000
Message-ID: <kls-2291@kestrel-lab.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="mix"

--mix
Content-Type: text/html; charset=utf-8

<p>Invoice KLS-2291 is attached and available at
<a href="https://billing.kestrel-lab.example/invoice/KLS-2291">https://billing.kestrel-lab.example/invoice/KLS-2291</a>.</p>
--mix
Content-Type: application/pdf; name="KLS-2291.pdf"
Content-Disposition: attachment; filename="KLS-2291.pdf"
Content-Transfer-Encoding: base64

%s
--mix--
""" % b64(pdf)

open('report-1.eml', 'w').write(phish)
open('report-2.eml', 'w').write(invoice)
print('wrote report-1.eml and report-2.eml')
EOF
# Write report-1.eml and report-2.eml
python3 make-samples.py
# Print the first email's headers: lines 1 up to the first empty line (-n prints only what p selects)
sed -n '1,/^$/p' report-1.eml
```

```text
wrote report-1.eml and report-2.eml
Received: from mx1.lab.test (mx1.lab.test [10.20.10.25])
	by mail.lab.test; Tue, 3 Nov 2026 08:41:07 +0000
Received: from mail.account-verify.example (unknown [198.51.100.23])
	by mx1.lab.test; Tue, 3 Nov 2026 08:41:05 +0000
Authentication-Results: mx1.lab.test; spf=pass smtp.mailfrom=account-verify.example;
 dkim=none; dmarc=fail (p=none) header.from=lab.test
Return-Path: <bounce@account-verify.example>
From: "Northstar IT Service Desk" <it-servicedesk@lab.test>
Reply-To: <servicedesk@mailbox.example>
To: <dana@lab.test>
Subject: Action required: renew your MFA today
Date: Tue, 3 Nov 2026 08:41:02 +0000
Message-ID: <7731.renew@account-verify.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="mix"

```

The picture lays the same headers out as a path, read from the bottom Received header up, and a list of what each header claims.

![How the MFA renewal phish reached Dana, read from the bottom Received header up. A server calling itself mail.account-verify.example, seen at 198.51.100.23, handed it to Northstar's gateway mx1.lab.test, which passed it to mail.lab.test. The address the gateway saw is the first fact you can vouch for. The From header claims it-servicedesk at lab.test, Reply-To sends answers to mailbox.example and Return-Path sends bounces to account-verify.example. SPF passed only for account-verify.example, there was no DKIM signature, and DMARC failed for lab.test.](assets/14-05-header-path.svg)

The `sed` command prints only the header block, up to the first blank line, as plain text. Nothing is rendered and nothing is fetched. You can already see most of the story: the message claims to come from Northstar's own service desk at `lab.test`, but it entered Northstar's gateway `mx1.lab.test` from `mail.account-verify.example` at 198.51.100.23, replies go to `mailbox.example`, and bounces go to `account-verify.example`. SPF passed only for the attacker's own bounce domain, no DKIM signature was present, and DMARC failed because nothing aligned with the From domain `lab.test`.

### Worked example: analyzing the report

Reading headers by eye works for one message. This teaching tool uses Python's `email` package to pull out the same evidence for any message, defang the links and identify attachments by their bytes, then lists what looks wrong. It never fetches a link and never writes an attachment to disk.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/phishing
# Write analyze.py: summarizes a reported email (headers, authentication results, links, attachments with SHA-256) without following links or opening attachments
cat > analyze.py <<'EOF'
#!/usr/bin/env python3
"""Summarize a reported email without opening it in a mail client (teaching tool).
Usage: analyze.py message.eml   Never follows links or runs attachments."""
import email, hashlib, io, re, sys, zipfile
from email import policy
from html.parser import HTMLParser

def domain(addr):
    m = re.search(r'@([\w.-]+)', addr or '')
    return m.group(1).lower() if m else '-'

def host(url):
    m = re.match(r'[a-z]+://([^/:?#]+)', url.strip())
    return m.group(1).lower() if m else ''

def defang(url):
    return url.replace('http', 'hxxp', 1).replace('.', '[.]')

class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.href = [], None
    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.href, self.text = dict(attrs).get('href', ''), ''
    def handle_data(self, data):
        if self.href is not None:
            self.text += data
    def handle_endtag(self, tag):
        if tag == 'a' and self.href is not None:
            self.links.append((self.text.strip(), self.href))
            self.href = None

msg = email.message_from_binary_file(open(sys.argv[1], 'rb'), policy=policy.default)
flags = []
print('== Headers')
for h in ('From', 'Reply-To', 'Return-Path', 'Subject', 'Date', 'Message-ID'):
    print('  %-12s %s' % (h + ':', msg.get(h, '-')))
doms = {h: domain(str(msg.get(h, ''))) for h in ('From', 'Reply-To', 'Return-Path')}
for h in ('Reply-To', 'Return-Path'):
    if doms[h] != '-' and doms[h] != doms['From']:
        flags.append('%s domain %s differs from From domain %s' % (h, doms[h], doms['From']))

print('== Path (newest hop first)')
for r in msg.get_all('Received', []):
    m = re.search(r'from (\S+) \(.*?\[([\d.]+)\]\)\s+by (\S+?);', ' '.join(str(r).split()))
    if m:
        print('  %s [%s] -> %s' % m.groups())

print('== Authentication-Results (verdicts only)')
auth = [a for a in (' '.join(str(h).split()) for h in msg.get_all('Authentication-Results', [])) if a.startswith('mx1.lab.test;')]
if len(auth) != 1: flags.append('authentication: %d headers name mx1.lab.test, expected 1; verdicts not used' % len(auth))
for part in (auth[0] if len(auth) == 1 else '').split(';')[1:]:
    print('  ' + part.strip())
    if re.match(r'(spf|dkim|dmarc)=(fail|softfail|none)', part.strip()):
        flags.append('authentication: ' + part.strip().split(' ')[0])

print('== Links (defanged)')
for part in msg.walk():
    if part.get_content_type() == 'text/html':
        p = Links()
        p.feed(part.get_content())
        for text, href in p.links:
            print('  shown: %s' % defang(text))
            print('  goes:  %s' % defang(href))
            if host(text) and host(text) != host(href):
                flags.append('link text shows %s but goes to %s' % (defang(host(text)), defang(host(href))))

print('== Attachments (hashed, never opened)')
for part in msg.iter_attachments():
    data = part.get_payload(decode=True)
    name = part.get_filename()
    kind = 'zip/Office' if data[:2] == b'PK' else 'PDF' if data[:5] == b'%PDF-' else 'unknown'
    print('  %s  declared %s  real %s  %d bytes' % (name, part.get_content_type(), kind, len(data)))
    print('  sha256 %s' % hashlib.sha256(data).hexdigest())
    if part.get_content_type() == 'application/pdf' and kind != 'PDF':
        flags.append('%s is declared as PDF but is %s' % (name, kind))
    if kind == 'zip/Office':
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        print('  contains: ' + ', '.join(names))
        if any(n.endswith('vbaProject.bin') for n in names):
            flags.append('%s contains a macro project' % name)

print('== Flags (%d)' % len(flags))
for f in flags:
    print('  - ' + f)
EOF
# Analyze the first report
python3 analyze.py report-1.eml
```

```text
== Headers
  From:        Northstar IT Service Desk <it-servicedesk@lab.test>
  Reply-To:    servicedesk@mailbox.example
  Return-Path: <bounce@account-verify.example>
  Subject:     Action required: renew your MFA today
  Date:        Tue, 03 Nov 2026 08:41:02 +0000
  Message-ID:  <7731.renew@account-verify.example>
== Path (newest hop first)
  mx1.lab.test [10.20.10.25] -> mail.lab.test
  mail.account-verify.example [198.51.100.23] -> mx1.lab.test
== Authentication-Results (verdicts only)
  spf=pass smtp.mailfrom=account-verify.example
  dkim=none
  dmarc=fail (p=none) header.from=lab.test
== Links (defanged)
  shown: hxxps://portal[.]lab[.]test/mfa
  goes:  hxxps://portal[.]lab[.]test[.]account-verify[.]example/mfa?u=dana
== Attachments (hashed, never opened)
  MFA_Renewal_Form.docm  declared application/pdf  real zip/Office  493 bytes
  sha256 d3097912452f7794d2a0c828422c5d554572a87b5a4f1bb4fbf00c84b807b376
  contains: [Content_Types].xml, word/document.xml, word/vbaProject.bin
== Flags (7)
  - Reply-To domain mailbox.example differs from From domain lab.test
  - Return-Path domain account-verify.example differs from From domain lab.test
  - authentication: dkim=none
  - authentication: dmarc=fail
  - link text shows portal[.]lab[.]test but goes to portal[.]lab[.]test[.]account-verify[.]example
  - MFA_Renewal_Form.docm is declared as PDF but is zip/Office
  - MFA_Renewal_Form.docm contains a macro project
```

Seven flags, and they tell one consistent story. The message spoofs Northstar's own service desk; it came from outside; its link shows Northstar's portal but goes to a host in `account-verify.example`, and the `?u=dana` on the end tells the attacker's page who clicked; and its "form" is a macro-enabled Office file labeled as a PDF. That's a true positive. Note what one flag says about Northstar itself: `dmarc=fail (p=none)` means Northstar publishes a DMARC policy that only monitors, so mail failing it is still delivered. Moving that policy to quarantine or reject is a fix for the email team, and *Email authentication: SPF, DKIM and DMARC* explains why it's done gradually.

Note that SPF passed: it only proves account-verify.example authorized that server, which is why DMARC alignment, not SPF alone, is the verdict that matters.

A flag count isn't a verdict. Many legitimate messages trip one or two of these checks: mailing-list software rewrites senders, marketing services use their own bounce domains, and link-tracking services make every link "go" somewhere other than its text. The analyst judges the combination, the way Jordan just did.

### How the analyzer works, and where it stops

Read the script with its output beside it.

- `email.message_from_binary_file(..., policy=policy.default)` reads the raw bytes and returns a message object. `policy.default` selects Python's modern parser, which removes the line breaks from folded headers, decodes encoded text and adds helper methods. `msg.get('From', '-')` returns one header, or `-` if it's missing. `msg.get_all('Received', [])` returns every Received header as a list, top (newest) first, which is why the Path section says newest hop first. Each Path line reads: name the sender gave, `[address your server saw]`, `->` the server that received it.
- `domain()` and `host()` use regular expressions from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3): `@([\w.-]+)` captures what follows the `@`, and `host()` captures the part of a URL between `://` and the first `/`, `:`, `?` or `#`. `' '.join(str(r).split())` splits a header on any run of spaces and tabs and rejoins it with single spaces, so one pattern can match it.
- For Authentication-Results, the script takes the header that names `mx1.lab.test`, splits it at each `;`, drops the first piece (the name of the server that did the checks, `mx1.lab.test`) and prints the rest, flagging any `fail`, `softfail` or `none`.
- `msg.walk()` visits every MIME part. For HTML parts, `get_content()` returns the decoded text, and the `Links` class, a small subclass of Python's `HTMLParser`, collects the text and `href` of each `<a>` tag: `handle_starttag` starts a link, `handle_data` gathers its text and `handle_endtag` saves the pair.
- `msg.iter_attachments()` yields the attachment parts. `get_payload(decode=True)` undoes the Base64 and returns the real bytes, and `data[:2]` is their first two bytes. `hashlib.sha256(data).hexdigest()` is the SHA-256 digest from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1), and `zipfile.ZipFile(io.BytesIO(data)).namelist()` lists the files inside the zip in memory, without writing anything to disk.
- `'%-12s %s' % (...)` is printf-style formatting: `%s` inserts a value, `%-12s` pads it to 12 characters, left-aligned, and `%d` inserts a whole number.

It's a teaching tool, and it stops well short of a mail gateway. Know where:

- It uses an Authentication-Results header only if it names your own server (`mx1.lab.test` here) and only if exactly one does. Otherwise it prints no verdict and raises a flag. RFC 8601 says to trust only a header whose first field names your own server, and it expects your gateway to delete copies that falsely claim that name. If your gateway adds no header of its own, a single fake one with its name still gets through.
- It only reads `<a href>` links in HTML parts. Real phishing also puts links in plain-text parts, images, forms, QR codes (quishing, [Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1)) and attachments.
- It knows two file signatures, calls every zip "Office" (plain zips and Java archives start with `PK` too) and flags a mismatch only when the declared type is PDF. It never compares the file name's extension with the real type, and `iter_attachments()` looks only one level down, so a file inside a forwarded message is missed. Gateways and EDR tools recognize hundreds of types and unpack nested content.
- Its `host()` misreads a URL with a user name before an `@`, such as `https://portal.lab.test@login.lab-test.example/`: a browser goes to `login.lab-test.example`. Part 4 of Try it fixes that.

### Worked example: who else got it, and who acted

The Message-ID finds every copy of the message in the mail gateway's delivery log, and the link host finds anyone who visited it in the web proxy log. Both logs here are made up for this lesson.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/phishing
# Write maillog.jsonl: the mail server's delivery log (sample data)
cat > maillog.jsonl <<'EOF'
{"time": "2026-11-03T08:41:05Z", "msgid": "<7731.renew@account-verify.example>", "rcpt": "dana@lab.test", "action": "delivered"}
{"time": "2026-11-03T08:41:06Z", "msgid": "<7731.renew@account-verify.example>", "rcpt": "jdoe@lab.test", "action": "delivered"}
{"time": "2026-11-03T08:41:06Z", "msgid": "<7731.renew@account-verify.example>", "rcpt": "jlee@lab.test", "action": "delivered"}
{"time": "2026-11-03T08:41:07Z", "msgid": "<7731.renew@account-verify.example>", "rcpt": "mpatel@lab.test", "action": "delivered"}
{"time": "2026-11-03T08:41:07Z", "msgid": "<7731.renew@account-verify.example>", "rcpt": "lab-bench@lab.test", "action": "delivered"}
{"time": "2026-11-03T09:02:42Z", "msgid": "<kls-2291@kestrel-lab.example>", "rcpt": "pwalsh@lab.test", "action": "delivered"}
EOF
# Write proxy.jsonl: the web proxy's log (sample data)
cat > proxy.jsonl <<'EOF'
{"time": "2026-11-03T08:43:51Z", "src": "10.20.30.41", "user": "mpatel", "host": "portal.lab.test.account-verify.example", "method": "GET", "status": 200}
{"time": "2026-11-03T08:44:19Z", "src": "10.20.30.41", "user": "mpatel", "host": "portal.lab.test.account-verify.example", "method": "POST", "status": 302}
{"time": "2026-11-03T08:50:02Z", "src": "10.20.30.17", "user": "jlee", "host": "billing.kestrel-lab.example", "method": "GET", "status": 200}
EOF
# Print a heading
echo "Received by:"
# List every mailbox that received the phishing message, by its Message-ID
jq -r 'select(.msgid == "<7731.renew@account-verify.example>") | "  \(.rcpt)  \(.time)"' maillog.jsonl
# Print a heading
echo "Visited the link host:"
# List every user whose browser reached the phishing link's domain, with method, status and time
jq -r 'select(.host | endswith("account-verify.example")) | "  \(.user)  \(.method)  \(.status)  \(.time)"' proxy.jsonl
```

```text
Received by:
  dana@lab.test  2026-11-03T08:41:05Z
  jdoe@lab.test  2026-11-03T08:41:06Z
  jlee@lab.test  2026-11-03T08:41:06Z
  mpatel@lab.test  2026-11-03T08:41:07Z
  lab-bench@lab.test  2026-11-03T08:41:07Z
Visited the link host:
  mpatel  GET  200  2026-11-03T08:43:51Z
  mpatel  POST  302  2026-11-03T08:44:19Z
```

Five mailboxes received the message, including Jordan's own and the shared `lab-bench` mailbox. Dana reported it; Maya Patel (`mpatel`) opened the page 2 minutes and 44 seconds after delivery and, 28 seconds later, sent a POST: the typical sign of a submitted form, very likely her password. The proxy can't show when she opened the email, but 28 seconds from loading the page to submitting it is the same pace the DBIR describes. Comparing the two logs this way works only because both record UTC and their clocks agree; check both before you build a timeline from two sources, as in [The collection pipeline](14-02_log-pipeline.md) (Lesson 14.2).

The report has turned into a priority list:

- **Protect `mpatel`'s account now.** Reset her password, revoke her sessions and check her sign-ins since 08:44 for new devices or locations. Because the lure was about MFA, also check whether a new MFA method or a mail forwarding rule was added to her account since then, and remove any nobody expected, or the attacker keeps a way back in after the reset.

    Revoking isn't instant everywhere. In Microsoft Entra ID it stops the account from getting new tokens, but access tokens already issued stay valid until they expire. That is about an hour by default (Microsoft gives each token a random lifetime of 60 to 90 minutes), and longer for apps that support continuous access evaluation, which in return act on a revocation in near real time (Microsoft allows up to 15 minutes). An application that keeps its own session may not check back with Entra ID until that session ends. So keep watching her account after you act.

    This alert is a P1 and goes to escalation with the evidence above; containment decisions, including who approves them and in what order, are *Containment decisions*'s subject.
- **Preserve, then pull the message.** Before anything is deleted, keep the original `.eml` from Dana's report with its SHA-256 hash and a note of who collected it and when, in UTC. Purging changes the evidence, and RFC 3227, the classic guide to collecting evidence, asks that you can describe how evidence was found and handled. Then pull the message from the other four mailboxes using the Message-ID, and tell those people, including the shared mailbox's users. Tell Maya by phone or in person, not by email: the attacker may be reading her mailbox, and CISA's playbooks warn against telling users about possibly compromised machines by email.
- **Block** the sending domain, the link host and the attachment's hash at the mail gateway, the web proxy and the EDR.
- **Close the loop with Dana:** thank her, and tell her it was malicious. People who hear back keep reporting.

### The gateway's record: message trace

The delivery log in that example had four fields. A real one has more, and knowing what it records tells you which questions it can answer. Mail from outside reaches an organization through a **Secure email gateway (SEG)**: the mail server or cloud service at the edge that receives inbound mail, runs the sender checks, spam, phishing and malware filters on it, and decides whether each copy is delivered, held or refused. `mx1.lab.test` plays that part at Northstar. For every message and every recipient, the gateway records what it decided.

In Microsoft 365 that record is searched with **Message trace**: a search of the mail service's delivery records that shows, for each message and recipient, when it arrived, who sent it, and what the service did with it. Microsoft's documentation describes it as following a message through the organization and showing whether the service received, rejected, deferred or delivered it. The facts that matter in an investigation, from that page:

- **What you can search by:** sender, recipient, time range, delivery status, direction (inbound or outbound), the Message-ID (the full header value, angle brackets included) and, in the downloadable reports, the original client IP address.
- **What each row shows:** date, sender, recipient, subject (the first 256 characters) and status. Opening a row adds the Message-ID, the size and the From and To IP addresses.
- **The statuses:** Delivered; Failed; Pending (delivery is being tried or retried); Expanded (the recipient was a distribution group, and the message was sent on to its members); Quarantined (held as spam, bulk or phishing); Filtered as spam (rejected or blocked, not held); and Getting status (just arrived, nothing known yet).
- **How far back:** 90 days. Searches of 10 days or less answer on screen at once. Anything longer comes as a downloadable report prepared from archived data, which can take hours. Start that request early in an investigation.
- **How fresh:** a reported status can lag the real one by 5 to 10 minutes.
- **Who can run it:** mail administrators, not every analyst. Know before the incident who will run searches for you. From PowerShell the cmdlet is `Get-MessageTraceV2`, which returns the last 48 hours unless you give it dates and searches at most 10 days per query.

Two cautions come before any query. Delivered means the service handed the message to the mailbox. It doesn't say the person opened it, and it doesn't say the message is still there. And a trace shows what the gateway decided, not why a filter decided it; the reasons are in the gateway's own detail records and quarantine.

You have no Microsoft 365 organization in this course, so the next block writes a made-up trace export, one JSON object per row, with fields named after the columns above. It covers the morning of November 3 and holds more than the two delivery logs did. Its first row is the MFA message you know. The other rows, Maya's outbound messages included, are made up to practice reading a trace and aren't part of the portal break-in that Module 16 follows, which has its own evidence files.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/phishing
# Write trace.jsonl: a made-up message trace export for November 3 (sample data, fields named after Microsoft's columns)
cat > trace.jsonl <<'EOF'
{"date": "2026-11-03T08:41:05Z", "direction": "Inbound", "sender": "bounce@account-verify.example", "recipient": "dana@lab.test", "subject": "Action required: renew your MFA today", "status": "Delivered", "message_id": "<7731.renew@account-verify.example>", "from_ip": "198.51.100.23"}
{"date": "2026-11-03T09:02:42Z", "direction": "Inbound", "sender": "billing@kestrel-lab.example", "recipient": "pwalsh@lab.test", "subject": "Invoice KLS-2291 for October calibration", "status": "Delivered", "message_id": "<kls-2291@kestrel-lab.example>", "from_ip": "203.0.113.80"}
{"date": "2026-11-03T09:05:11Z", "direction": "Outbound", "sender": "mpatel@lab.test", "recipient": "accounts@kestrel-lab.example", "subject": "Shared document: updated bank details", "status": "Delivered", "message_id": "<a1@lab.test>", "from_ip": "192.0.2.199"}
{"date": "2026-11-03T09:05:12Z", "direction": "Outbound", "sender": "mpatel@lab.test", "recipient": "grants@funder.example", "subject": "Shared document: updated bank details", "status": "Delivered", "message_id": "<a2@lab.test>", "from_ip": "192.0.2.199"}
{"date": "2026-11-03T09:05:12Z", "direction": "Outbound", "sender": "mpatel@lab.test", "recipient": "old-contact@partner.example", "subject": "Shared document: updated bank details", "status": "Failed", "message_id": "<a3@lab.test>", "from_ip": "192.0.2.199"}
{"date": "2026-11-03T09:30:00Z", "direction": "Inbound", "sender": "news@conference.example", "recipient": "jlee@lab.test", "subject": "Early registration closes Friday", "status": "FilteredAsSpam", "message_id": "<n-551@conference.example>", "from_ip": "203.0.113.150"}
{"date": "2026-11-03T10:15:29Z", "direction": "Inbound", "sender": "payroll@lab-test.example", "recipient": "jdoe@lab.test", "subject": "Your November payslip is ready", "status": "Delivered", "message_id": "<ps-0412@lab-test.example>", "from_ip": "203.0.113.45"}
{"date": "2026-11-03T10:15:30Z", "direction": "Inbound", "sender": "payroll@lab-test.example", "recipient": "mpatel@lab.test", "subject": "Your November payslip is ready", "status": "Delivered", "message_id": "<ps-0413@lab-test.example>", "from_ip": "203.0.113.45"}
{"date": "2026-11-03T10:15:30Z", "direction": "Inbound", "sender": "payroll@lab-test.example", "recipient": "pwalsh@lab.test", "subject": "Your November payslip is ready", "status": "Delivered", "message_id": "<ps-0414@lab-test.example>", "from_ip": "203.0.113.45"}
{"date": "2026-11-03T10:15:31Z", "direction": "Inbound", "sender": "payroll@lab-test.example", "recipient": "lab-bench@lab.test", "subject": "Your November payslip is ready", "status": "Quarantined", "message_id": "<ps-0415@lab-test.example>", "from_ip": "203.0.113.45"}
{"date": "2026-11-03T10:15:31Z", "direction": "Inbound", "sender": "payroll@lab-test.example", "recipient": "field-team@lab.test", "subject": "Your November payslip is ready", "status": "Expanded", "message_id": "<ps-0416@lab-test.example>", "from_ip": "203.0.113.45"}
{"date": "2026-11-03T10:15:32Z", "direction": "Inbound", "sender": "payroll@lab-test.example", "recipient": "dana@lab.test", "subject": "Your November payslip is ready", "status": "Delivered", "message_id": "<ps-0416@lab-test.example>", "from_ip": "203.0.113.45"}
{"date": "2026-11-03T10:15:32Z", "direction": "Inbound", "sender": "payroll@lab-test.example", "recipient": "jlee@lab.test", "subject": "Your November payslip is ready", "status": "Quarantined", "message_id": "<ps-0416@lab-test.example>", "from_ip": "203.0.113.45"}
{"date": "2026-11-03T11:40:07Z", "direction": "Inbound", "sender": "benefits@northstar-hr.example", "recipient": "pwalsh@lab.test", "subject": "Confirm your benefits enrollment", "status": "Delivered", "message_id": "<be-77@northstar-hr.example>", "from_ip": "203.0.113.45"}
{"date": "2026-11-03T11:40:08Z", "direction": "Inbound", "sender": "benefits@northstar-hr.example", "recipient": "jdoe@lab.test", "subject": "Confirm your benefits enrollment", "status": "FilteredAsSpam", "message_id": "<be-78@northstar-hr.example>", "from_ip": "203.0.113.45"}
EOF
# Print a heading
echo "From the payslip sender's server, 203.0.113.45:"
# List every row whose sending server was that address: time, sender, recipient and status
jq -r 'select(.from_ip == "203.0.113.45") | "  \(.date[11:19])  \(.sender)  \(.recipient)  \(.status)"' trace.jsonl
# Print a heading
echo "Statuses for that server:"
# Count those rows by status
jq -r 'select(.from_ip == "203.0.113.45") | .status' trace.jsonl | sort | uniq -c
# Print a heading
echo "Outbound from mpatel after 08:44:"
# List what mpatel's account sent after her password was submitted: time, recipient, status and sending address
jq -r 'select(.direction == "Outbound" and .sender == "mpatel@lab.test" and .date > "2026-11-03T08:44:19Z") | "  \(.date[11:19])  \(.recipient)  \(.status)  \(.from_ip)"' trace.jsonl
```

```text
From the payslip sender's server, 203.0.113.45:
  10:15:29  payroll@lab-test.example  jdoe@lab.test  Delivered
  10:15:30  payroll@lab-test.example  mpatel@lab.test  Delivered
  10:15:30  payroll@lab-test.example  pwalsh@lab.test  Delivered
  10:15:31  payroll@lab-test.example  lab-bench@lab.test  Quarantined
  10:15:31  payroll@lab-test.example  field-team@lab.test  Expanded
  10:15:32  payroll@lab-test.example  dana@lab.test  Delivered
  10:15:32  payroll@lab-test.example  jlee@lab.test  Quarantined
  11:40:07  benefits@northstar-hr.example  pwalsh@lab.test  Delivered
  11:40:08  benefits@northstar-hr.example  jdoe@lab.test  FilteredAsSpam
Statuses for that server:
      5 Delivered
      1 Expanded
      1 FilteredAsSpam
      2 Quarantined
Outbound from mpatel after 08:44:
  09:05:11  accounts@kestrel-lab.example  Delivered  192.0.2.199
  09:05:12  grants@funder.example  Delivered  192.0.2.199
  09:05:12  old-contact@partner.example  Failed  192.0.2.199
```

In jq, `.date[11:19]` cuts the time of day out of the timestamp, and comparing two timestamps written this way as text puts them in time order.

Searching by the sending server's address did what the Message-ID and the sender's domain could not. It found the payslip wave, including a copy sent to the `field-team` group: the Expanded row is the group, and the two rows after it with the same Message-ID are its members, one delivered and one quarantined. It also found a second lure from a different domain, `northstar-hr.example`, sent from the same server 85 minutes later. Blocking `lab-test.example` would not have stopped that one. The status count is the work list: five Delivered copies to purge from four people's mailboxes, three copies the gateway already held or refused, and one group to remember when you tell people.

The last query answers a question the earlier example could only raise. After Maya submitted her password at 08:44:19, her account sent three messages about "updated bank details" to outside contacts, from an address that is not one of Northstar's. Two were delivered. In this practice trace that is an account takeover in use, and the incident has victims outside the company who need to hear from Northstar by another channel. Outbound trace is the first place to look once any account is suspected.

### Optional: ask olevba about macros

The analyzer flags `MFA_Renewal_Form.docm contains a macro project` only because a part inside the zip is named `vbaProject.bin`. A name is a hint, not proof. olevba, from the free oletools package, reads the macro storage itself. In a modern Office file it looks inside the zip for OLE files (OLE is the older Office container format, which also holds VBA projects such as `word/vbaProject.bin`) and decodes any VBA it finds. It can read bytes you already hold in memory, so the attachment still never touches the disk.

This step is optional and needs internet once. Ubuntu 24.04 refuses `pip install` into the system Python, so oletools goes into a virtual environment in the lab folder, as in [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6). If `python3 -m venv` says ensurepip is not available, install `python3-venv` first, as that lesson shows. No sudo is needed here:

**Linux**
```
# Go to the lesson folder
cd ~/m14lab/phishing
# Make a virtual environment in .venv
python3 -m venv .venv
# Install the pinned oletools version into it
.venv/bin/python -m pip install oletools==0.60.2
```

Then ask olevba about every attachment in both reports. `VBA_Parser(name, data=data)` hands olevba the decoded bytes from memory (the name is only a label), and `detect_vba_macros()` returns `True` if it found VBA.

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/phishing
# Write macrocheck.py: asks olevba whether each attachment holds VBA macros, reading them in memory only
cat > macrocheck.py <<'EOF'
#!/usr/bin/env python3
"""Ask olevba whether each attachment holds VBA macros (teaching tool).
Usage: .venv/bin/python macrocheck.py message.eml   Reads attachments in memory only."""
import email, sys
from email import policy
from oletools.olevba import VBA_Parser

msg = email.message_from_binary_file(open(sys.argv[1], 'rb'), policy=policy.default)
for part in msg.iter_attachments():
    name, data = part.get_filename(), part.get_payload(decode=True)
    vba = VBA_Parser(name, data=data)
    print('%s  olevba type %s  VBA macros: %s' % (name, vba.type, vba.detect_vba_macros()))
    vba.close()
EOF
# Check the first report's attachment with the Python from the virtual environment (where oletools is installed)
.venv/bin/python macrocheck.py report-1.eml
# Check the second report's attachment
.venv/bin/python macrocheck.py report-2.eml
```

```text
MFA_Renewal_Form.docm  olevba type OpenXML  VBA macros: False
KLS-2291.pdf  olevba type Text  VBA macros: True
```

Read it honestly. For the `.docm`, olevba recognized an Office Open XML file and found no VBA: the lab's `vbaProject.bin` is one line of text, not an OLE file, so there's no macro project to decode. A real macro-enabled document would give `True`, and olevba could then show the macro code, which is malware analysis (Module 26).

For the PDF, olevba says `True`, which is wrong in the other direction. It found no Office structure, so it treated the file as plain text holding VBA source code and counted the whole file as a "macro". It does that for any file it can't recognize, so `True` beside type `Text` is an assumption, not a finding: olevba looked for no macro there. Use olevba on Office files, and read its type before its verdict.

Neither answer is a safety verdict. `True` means a VBA project is present, not that it's malicious, and `False` means only that olevba found no VBA: a document can be harmful without any. In the alert note, write what each tool showed: a part named `vbaProject.bin`, in which olevba 0.60.2 found no VBA project. If `.venv/bin/python` doesn't exist because you skipped the install, read the output above; it came from a real run.

### Check your understanding

1. A colleague asks Dana to forward the suspicious message. Explain why the analyst needs the original `.eml` instead.
2. A link's text is `https://portal.lab.test/mfa`. Which host does each of these really go to: `https://portal.lab.test.account-verify.example/mfa`, `https://account-verify.example/portal.lab.test/mfa`, and `https://portal.lab.test/mfa?next=https://account-verify.example`?
3. Pat says the Kestrel invoice must be safe because it passes SPF, DKIM and DMARC. Explain what those results do and don't tell them.

## Common mistakes

**Opening the message to "have a look."** Previewing loads remote content and clicking can hand over a session. Read the raw source or parse it, and visit links only through an isolated service.

**Trusting the display name.** "Northstar IT Service Desk" is text the sender typed. Read the address, the Reply-To, the Return-Path and the path the message took.

**Reading a link from the left.** The host is decided by its rightmost labels. `portal.lab.test.account-verify.example` belongs to `account-verify.example`.

**Pasting live URLs into tickets and chat.** Tools turn them into clickable links, and someone will click. Defang everything you share.

**Stopping at "it's phishing."** The verdict is half the job. Find every recipient, everyone who clicked or submitted, and remove the message, or the next click happens while you write the ticket.

## Try it

This exercise takes about 70 minutes, in seven parts: 45 for Parts 1 to 6 and 25 for Part 7. Work in `~/m14lab/phishing` for all of them. Parts 1, 3 and 4 need `analyze.py`, Part 1 needs `report-2.eml`, Part 7 needs `report-1.eml`, and Part 6 needs `maillog.jsonl` and `proxy.jsonl`, all made by the worked examples. If any is missing (`No such file or directory`), run the three worked-example blocks again in order: they recreate every file, and running them twice is harmless. Running the `analyze.py` block again does undo the fix you make in Part 4. Without `jq`, do Parts 1 to 4 and 6, and read Part 5's answer.

**Part 1: Close or escalate the invoice report**

Purpose: run the analysis on a message that may be clean, and decide what still needs checking before you close it.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/phishing
# Analyze the second report
python3 analyze.py report-2.eml
```

Expected: the same six sections as the worked example. Read the Flags count, the Path, the three verdicts and the attachment line. Then write down what you'd still check before closing the report, and the disposition you'd record.

If it differs: a traceback ending in `FileNotFoundError` means `report-2.eml` is missing; run the first worked-example block again. A different SHA-256 from the one in the answer means `make-samples.py` was changed; recreate it from that block.

**Part 2: Defang an address by hand**

Purpose: be able to defang a link in a ticket without a tool.

Do: write the defanged form of `https://login.lab-test.example/reset` on paper, in the tool's style. Then check yourself:

**Linux**

```bash
# Defang the address: http becomes hxxp (first one only) and every dot becomes [.]
python3 -c "print('https://login.lab-test.example/reset'.replace('http', 'hxxp', 1).replace('.', '[.]'))"
```

Expected: one line, the defanged address. Compare it with yours character by character.

If it differs: check that every dot in the host became `[.]` and that only the first `http` changed. A `SyntaxError` means the quotes were retyped: the outer quotes are double, the inner ones single.

**Part 3: Analyze a lookalike that passes every check**

Purpose: read a new message's path and verdicts, and see that passing SPF, DKIM and DMARC proves only which domain sent it.

Do: build a third reported message from supplied text, print its headers, then analyze it:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/phishing
# Write report-3.eml: a third reported email (sample data)
cat > report-3.eml <<'EOF'
Received: from mx1.lab.test (mx1.lab.test [10.20.10.25])
    by mail.lab.test; Tue, 3 Nov 2026 10:15:31 +0000
Received: from smtp.lab-test.example (smtp.lab-test.example [203.0.113.45])
    by mx1.lab.test; Tue, 3 Nov 2026 10:15:29 +0000
Authentication-Results: mx1.lab.test; spf=pass smtp.mailfrom=lab-test.example;
 dkim=pass header.d=lab-test.example; dmarc=pass (p=reject) header.from=lab-test.example
Return-Path: <payroll@lab-test.example>
From: "Northstar Payroll" <payroll@lab-test.example>
To: <jdoe@lab.test>
Subject: Your November payslip is ready
Date: Tue, 3 Nov 2026 10:15:25 +0000
Message-ID: <ps-0412@lab-test.example>
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<p>Your payslip is ready. Sign in to view it:
<a href="https://portal.lab.test@login.lab-test.example/payslip">https://portal.lab.test/payslip</a></p>
EOF
# Print its headers, up to the first empty line
sed -n '1,/^$/p' report-3.eml
# Analyze it
python3 analyze.py report-3.eml
```

```text
Received: from mx1.lab.test (mx1.lab.test [10.20.10.25])
    by mail.lab.test; Tue, 3 Nov 2026 10:15:31 +0000
Received: from smtp.lab-test.example (smtp.lab-test.example [203.0.113.45])
    by mx1.lab.test; Tue, 3 Nov 2026 10:15:29 +0000
Authentication-Results: mx1.lab.test; spf=pass smtp.mailfrom=lab-test.example;
 dkim=pass header.d=lab-test.example; dmarc=pass (p=reject) header.from=lab-test.example
Return-Path: <payroll@lab-test.example>
From: "Northstar Payroll" <payroll@lab-test.example>
To: <jdoe@lab.test>
Subject: Your November payslip is ready
Date: Tue, 3 Nov 2026 10:15:25 +0000
Message-ID: <ps-0412@lab-test.example>
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

== Headers
  From:        Northstar Payroll <payroll@lab-test.example>
  Reply-To:    -
  Return-Path: <payroll@lab-test.example>
  Subject:     Your November payslip is ready
  Date:        Tue, 03 Nov 2026 10:15:25 +0000
  Message-ID:  <ps-0412@lab-test.example>
== Path (newest hop first)
  mx1.lab.test [10.20.10.25] -> mail.lab.test
  smtp.lab-test.example [203.0.113.45] -> mx1.lab.test
== Authentication-Results (verdicts only)
  spf=pass smtp.mailfrom=lab-test.example
  dkim=pass header.d=lab-test.example
  dmarc=pass (p=reject) header.from=lab-test.example
== Links (defanged)
  shown: hxxps://portal[.]lab[.]test/payslip
  goes:  hxxps://portal[.]lab[.]test@login[.]lab-test[.]example/payslip
== Attachments (hashed, never opened)
== Flags (1)
  - link text shows portal[.]lab[.]test but goes to portal[.]lab[.]test@login[.]lab-test[.]example
```

Expected: answer these from the output. Which server handed the message to `mx1.lab.test`, and which part of that line can you trust? Which domain did each check pass for, and is it Northstar's? Where does the link really go, and does the tool's flag name that host? Then write a disposition and say what decides the priority.

If it differs: an empty Path section, or a header printed on its own line starting with `by`, means the indented second lines lost their leading spaces when pasted. Those spaces are the folding; paste the block again.

**Part 4: Fix the analyzer's host reading**

Purpose: patch a teaching tool without hand-editing it, and prove the fix with the new input and an old one.

Do: keep a copy, change the one line in `host()` with `sed -i`, show the change with `diff` (it prints the old line after `<` and the new line after `>`), then rerun both reports:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/phishing
# Keep a copy of the analyzer before changing it
cp analyze.py analyze.py.orig
# Replace the analyzer's URL host pattern with one that accepts any scheme and skips a user@ part before the host, editing in place
sed -i "s|re.match(r'\[a-z\]+://(\[^/:?#\]+)', url.strip())|re.match(r'[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/@?#]*@)?([^/:?#@]+)', url.strip())|" analyze.py
# Show the changed line
diff analyze.py.orig analyze.py
# Analyze the third report with the fixed analyzer
python3 analyze.py report-3.eml
# Analyze the first report again and show only the Flags line
python3 analyze.py report-1.eml | grep '== Flags'
```

```text
13c13
<     m = re.match(r'[a-z]+://([^/:?#]+)', url.strip())
---
>     m = re.match(r'[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/@?#]*@)?([^/:?#@]+)', url.strip())
== Headers
  From:        Northstar Payroll <payroll@lab-test.example>
  Reply-To:    -
  Return-Path: <payroll@lab-test.example>
  Subject:     Your November payslip is ready
  Date:        Tue, 03 Nov 2026 10:15:25 +0000
  Message-ID:  <ps-0412@lab-test.example>
== Path (newest hop first)
  mx1.lab.test [10.20.10.25] -> mail.lab.test
  smtp.lab-test.example [203.0.113.45] -> mx1.lab.test
== Authentication-Results (verdicts only)
  spf=pass smtp.mailfrom=lab-test.example
  dkim=pass header.d=lab-test.example
  dmarc=pass (p=reject) header.from=lab-test.example
== Links (defanged)
  shown: hxxps://portal[.]lab[.]test/payslip
  goes:  hxxps://portal[.]lab[.]test@login[.]lab-test[.]example/payslip
== Attachments (hashed, never opened)
== Flags (1)
  - link text shows portal[.]lab[.]test but goes to login[.]lab-test[.]example
== Flags (7)
```

Expected: `diff` shows one old line and one new line. The new pattern also accepts capital letters in the scheme and skips an optional `user@` part, and the host now stops at `@`. The link flag for `report-3.eml` should name the real host, and `report-1.eml` should still raise the same number of flags as in the worked example.

If it differs: if `diff` prints nothing, the pattern didn't match, usually because the line was already changed or retyped. Restore the original with `cp analyze.py.orig analyze.py` and paste the `sed` line exactly as shown. If `report-1.eml` now raises a different number of flags, the fix broke something: restore the original and compare.

**Part 5: Scope a campaign whose Message-IDs differ**

Purpose: see why a Message-ID search can miss copies, and decide what happens to each recipient.

Do: write the supplied gateway and proxy lines for the payslip campaign, then search three ways:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/phishing
# Write maillog-wave2.jsonl: the delivery log for the second wave, with senders (sample data)
cat > maillog-wave2.jsonl <<'EOF'
{"time": "2026-11-03T10:15:29Z", "from": "payroll@lab-test.example", "msgid": "<ps-0412@lab-test.example>", "rcpt": "jdoe@lab.test", "action": "delivered"}
{"time": "2026-11-03T10:15:30Z", "from": "payroll@lab-test.example", "msgid": "<ps-0413@lab-test.example>", "rcpt": "mpatel@lab.test", "action": "delivered"}
{"time": "2026-11-03T10:15:30Z", "from": "payroll@lab-test.example", "msgid": "<ps-0414@lab-test.example>", "rcpt": "pwalsh@lab.test", "action": "delivered"}
{"time": "2026-11-03T10:15:31Z", "from": "payroll@lab-test.example", "msgid": "<ps-0415@lab-test.example>", "rcpt": "lab-bench@lab.test", "action": "quarantined"}
{"time": "2026-11-03T10:20:02Z", "from": "billing@kestrel-lab.example", "msgid": "<kls-2292@kestrel-lab.example>", "rcpt": "pwalsh@lab.test", "action": "delivered"}
EOF
# Write proxy-wave2.jsonl: the proxy log for the same period (sample data)
cat > proxy-wave2.jsonl <<'EOF'
{"time": "2026-11-03T10:17:12Z", "src": "10.20.30.52", "user": "pwalsh", "host": "login.lab-test.example", "method": "GET", "status": 200}
{"time": "2026-11-03T10:31:40Z", "src": "10.20.30.41", "user": "mpatel", "host": "intranet.lab.test", "method": "GET", "status": 200}
EOF
# Print a heading
echo "By Message-ID:"
# Find who received the reported message, by its Message-ID
jq -r 'select(.msgid == "<ps-0412@lab-test.example>") | "  \(.rcpt)  \(.action)"' maillog-wave2.jsonl
# Print a heading
echo "By sender domain:"
# Find every message from the sender's domain, with its Message-ID and what the server did with it
jq -r 'select(.from | endswith("@lab-test.example")) | "  \(.rcpt)  \(.msgid)  \(.action)"' maillog-wave2.jsonl
# Print a heading
echo "Visited the link host:"
# List every user whose browser reached the link's host
jq -r 'select(.host == "login.lab-test.example") | "  \(.user)  \(.method)  \(.status)  \(.time)"' proxy-wave2.jsonl
```

```text
By Message-ID:
  jdoe@lab.test  delivered
By sender domain:
  jdoe@lab.test  <ps-0412@lab-test.example>  delivered
  mpatel@lab.test  <ps-0413@lab-test.example>  delivered
  pwalsh@lab.test  <ps-0414@lab-test.example>  delivered
  lab-bench@lab.test  <ps-0415@lab-test.example>  quarantined
Visited the link host:
  pwalsh  GET  200  2026-11-03T10:17:12Z
```

Expected: the Message-ID search finds fewer recipients than the sender search. For each recipient, decide: purge, leave in quarantine, contact, check sign-ins or reset. Then name one thing you'd collect next.

If it differs: `jq: command not found` means jq isn't installed; see Before you start, or read the answer. A `jq: error` naming `null` means a line lost a field when pasted; write the file again.

**Part 6: Write the alert note and one tuning change**

Purpose: practice the analyst's decision and the handoff, not just the commands.

Do: using `maillog.jsonl`, `proxy.jsonl` and the worked examples' outputs, write the alert note for the MFA phish in the handoff style of [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4): disposition, priority, who received it, who acted, actions taken and next check. Then add one tuning change, to mail settings or detection, that would have stopped or marked this message before anyone saw it.

Expected: a note of six to eight lines that someone on the next shift could act on without asking you anything, plus one specific change with its owner.

If it differs: if you can't tell who received the message from who acted, run the third worked-example block again and compare its two lists.

**Part 7: Check the attachment and the link in CyberChef, offline**

Purpose: get the same answers from a second, independent tool. CyberChef is a free browser tool from GCHQ that decodes, hashes and unpacks data. It does all its work inside your browser, so with a downloaded copy the message never leaves your PC. You'll decode the attachment, hash it, list what's inside it, and pull the link out of the message in defanged form.

Do: first get CyberChef as the PC & lab setup page "CyberChef" shows: the release ZIP from GCHQ's GitHub page, its SHA-256 checked, unzipped to a folder named `CyberChef` in your Windows Downloads folder. Then:

1. Serve that folder to your own browser from WSL2. Open the page from this small local web server rather than by double-clicking the file: opened straight from disk in Chrome in the course's run, the basic operations worked but hashing, unzipping and URL extraction never finished (the **Bake** button stayed on **Cancel**). CyberChef loads those operations from its `modules` folder while it runs, and that load didn't complete from a page opened from disk. Change `<you>` to your Windows user name, the folder under `C:\Users`:

**Linux**

```bash
# Go to the unzipped CyberChef folder on the Windows drive (change <you> to your Windows user name)
cd "/mnt/c/Users/<you>/Downloads/CyberChef"
# Serve this folder on port 8714 to this PC only; leave it running, and use a second terminal for the next steps
python3 -m http.server 8714 --bind 127.0.0.1
```

2. In Chrome or Edge on Windows, open `http://localhost:8714/CyberChef_v11.7.0.html` (use the `.html` file name your ZIP holds if the version differs). CyberChef shows four panes: **Operations**, **Recipe**, **Input** and **Output**. A recipe is a list of operations; each one's output feeds the next, and with **Auto Bake** ticked the output updates as you change anything.
3. In a second WSL2 terminal, copy the attachment's base64 text to the Windows clipboard:

**Linux**

```bash
# Work in the lab folder
cd ~/m14lab/phishing
# Copy the attachment's base64 text to the Windows clipboard: the lines after its Content-Transfer-Encoding line and blank line, up to the closing boundary
awk '/^Content-Transfer-Encoding: base64/{getline; on=1; next} /^--mix--/{on=0} on' report-1.eml | clip.exe
```

4. Click in **Input** and paste (Ctrl+V). In the **Operations** search box, type `From Base64` and drag the result into **Recipe**. Then search `SHA2`, drag it under **From Base64**, and set its **Size** to **256**. Compare the output with the `sha256` line the analyzer printed for `MFA_Renewal_Form.docm` in the worked example.
5. On the **SHA2** step, click its disable button (the circle with a line through it), so the recipe skips it. Search `Unzip` and drag it to the bottom of the recipe. Read the file list, then click `word/vbaProject.bin` to show what it holds.
6. Clear the recipe (the bin icon on **Recipe**) and the input (the bin icon on **Input**). In the second terminal, copy the whole message:

**Linux**

```bash
# Copy the whole first report to the Windows clipboard
clip.exe < report-1.eml
```

7. Paste it into **Input**. Add **Extract URLs**, then **Defang URL** under it, leaving both at their default settings. Then click the save icon on **Recipe**, copy the **Chef format** text and keep it in your notes, so the next analyst can repeat your exact steps.
8. Stop the web server with Ctrl+C in its terminal.

Expected: step 4 prints one 64-character hex digest. Step 5 shows `3 file(s) found` with three names and sizes. Step 7 prints two defanged lines. Write down whether the digest matches the analyzer's, which file inside the attachment marks it as macro-enabled, and how CyberChef's defanging differs from the analyzer's.

If it differs: a 128-character digest means **Size** is still **512**, CyberChef's default; set it to 256. If **Bake** stays on **Cancel** and the output stays empty, the page was opened from disk (the address starts with `file://`); open it through `http://localhost:8714` instead. `OSError: [Errno 98] Address already in use` means something else holds port 8714: use another number above 1024 in both the command and the address. `clip.exe: command not found` means you're not in WSL2 (the Ubuntu lab guest has no Windows clipboard): print the lines with the same `awk` command without `| clip.exe`, then select and copy them from the terminal. If **Unzip** reports an error, the paste missed a line or picked up a boundary line: copy and paste again.

## Summary

- A reported message is evidence. Get the original `.eml`, read it as text, never render it, follow its links or open its attachments.
- The headers that matter are From, Reply-To, Return-Path, Message-ID, the Received path read from the bottom up, and the Authentication-Results verdicts.
- Compare each link's text with its real host, read host names from the right, and share links in defanged form.
- Identify attachments by their first bytes and SHA-256 hash; a name, declared type and real type that disagree are a finding. A second tool such as CyberChef, run on your own PC, should give the same hash.
- A flag count isn't a verdict: judge the combination, since legitimate mail trips individual checks.
- Then scope it: the Message-ID finds every recipient, proxy and sign-in logs find who acted, and the reporter hears back.
- The gateway's message trace records each copy's sender, recipient, status and sending server. Search it by the server's address as well as the sender, and search outbound mail from any account you suspect.

### Key terms

- **Defanging:** Rewriting a URL, domain or email address so it can't be clicked or followed by accident, such as `hxxps://portal[.]lab[.]test`.
- **Reply-To header:** A header that tells mail programs where to send replies instead of the From address.
- **Return-Path:** The envelope sender address, written into a message on delivery, where bounces go and the address SPF checks.
- **Message-ID:** A unique identifier the sending system gives each message, used to find every copy of it in mail logs.
- **Authentication-Results header:** A header the receiving mail server adds to record the verdicts of its sender checks, such as SPF, DKIM and DMARC.
- **Secure email gateway (SEG):** The mail server or cloud service at an organization's edge that receives inbound mail, filters it and decides whether each copy is delivered, held or refused.
- **Message trace:** A search of a mail service's delivery records that shows, for each message and recipient, when it arrived, who sent it and what the service did with it.

## Check your answers

1. **A forward replaces the evidence.** The forwarded copy has Dana's headers, Northstar's path and often a rewritten body; the original sender, Reply-To, Received path, Authentication-Results and Message-ID are lost or buried. The original `.eml` keeps them all.
2. Reading from the right: the first goes to `portal.lab.test.account-verify.example`, a host in **`account-verify.example`**. The second goes to **`account-verify.example`**; `portal.lab.test` there is just part of the path. The third goes to **`portal.lab.test`**, Northstar's real portal, but carries another URL in a `next=` parameter, so check whether the portal would redirect there (an open redirect) before calling it safe.
3. **No.** Passing means the message really came from systems authorized to send for `kestrel-lab.example`. It says nothing about whether those systems or Kestrel's mailbox were compromised, or whether the request is legitimate. [Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1)'s business email compromise used a real vendor relationship. Check that the invoice is expected through a known contact.

**Try it answers.**

1. The real run printed `== Flags (0)`: all three checks pass, the link text and real host match (`billing.kestrel-lab.example`), and the attachment is a real PDF, 63 bytes, with SHA-256 `9c751a1d1b8b0c4dc0057e195fc47bf924e18fee79227af8f482411e1536e692`. Before closing it, confirm with Kestrel through a contact already on file that invoice KLS-2291 is real, and check the bank details on it against the vendor record. If it's genuine, record the report as a legitimate message (no rule alerted, so it isn't a true or false positive) and thank Pat for checking.
2. `hxxps://login[.]lab-test[.]example/reset`. The command prints exactly that. Notice the domain is `lab-test.example`, a lookalike of `lab.test`.
3. `smtp.lab-test.example` handed the message to `mx1.lab.test`; the name is only what it claimed, but 203.0.113.45 is the address the gateway saw. The Authentication-Results header names `mx1.lab.test`, so it's your gateway's own. SPF, DKIM and DMARC all pass, for `lab-test.example`: a lookalike of `lab.test` that Northstar doesn't own. They prove only that the sender used its own domain properly. "Northstar Payroll" is text the sender typed. The link shows `portal.lab.test`, but everything before the `@` is a user name, so a browser goes to `login.lab-test.example`. The unpatched tool flags the link, but the host it names still starts with `portal.lab.test`. Disposition: malicious (true positive), credential phishing aimed at Northstar staff. Priority depends on whether anyone acted, which Part 5 answers.
4. The flag now names `login[.]lab-test[.]example`, and `report-1.eml` still shows `== Flags (7)`. Rerunning an old input after a change is the regression test from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6). A real mail gateway parses URLs with a full URL parser, not a short regex.
5. The Message-ID search finds only Joe Doe (`jdoe`), because each recipient got a different Message-ID; the sender search finds four copies: Joe, Maya and Pat delivered, lab-bench quarantined. Pat loaded the page at 10:17:12 with a GET and no POST follows, so there's no sign she submitted anything; Maya's proxy line is the intranet and unrelated. Decision: purge the three delivered copies and leave the quarantined one where it is; block `lab-test.example` and `login.lab-test.example`; ask Pat whether she typed anything and check her sign-ins since 10:17, resetting her password if she did or isn't sure. Collect next: everything `lab-test.example` sent in the last few days, and any visit to its hosts. Note the second Kestrel invoice to Pat (`kls-2292`) for whoever confirms KLS-2291 with Kestrel.
6. A good note: "Phish report from Dana (`dana`), November 3, 08:41. Malicious (true positive), P1. Spoofed Northstar IT, link to portal.lab.test[.]account-verify[.]example, macro attachment sha256 d3097912...7b376. Delivered to 5 mailboxes (`dana`, `jdoe`, `jlee`, `mpatel`, lab-bench). Maya visited at 08:43:51 and POSTed at 08:44:19: likely credential submission. Actions: escalated to Tier 2 (owner named), Maya's password reset and sessions revoked at [time], message purged, domain, host and hash blocked. Next check: Maya's sign-ins since 08:44, at [time]." One tuning change: the email team moves `lab.test`'s DMARC policy from `p=none` toward `p=quarantine` and then `p=reject`, gradually; until then, a gateway rule marks or quarantines outside mail whose From domain is `lab.test` and whose DMARC result is `fail`. Either would have stopped or marked the MFA phish before Dana saw it.
7. The course's run gave the same digest as the analyzer, `d3097912452f7794d2a0c828422c5d554572a87b5a4f1bb4fbf00c84b807b376`: two separate tools agree on the bytes, so the hash is safe to share and block. **Unzip** listed `[Content_Types].xml` (8 bytes), `word/document.xml` (60 bytes) and `word/vbaProject.bin` (65 bytes). `word/vbaProject.bin` is where Word keeps a document's macro project; here it holds only the text `LAB PLACEHOLDER: stands in for a macro project. Contains no code.` You saw inside the "PDF" without saving it as a file or opening it in Word. **Extract URLs** and **Defang URL** printed `hxxps[://]portal[.]lab[.]test[.]account-verify[.]example/mfa?u=dana` and `hxxps[://]portal[.]lab[.]test/mfa`: the real link first, then the shown text. CyberChef also brackets the `://` and changes every `http`, where the analyzer changes only the first `http` and keeps `://`. Both forms can't be clicked; pick one style for your team's tickets. The saved recipe in Chef format is `Extract_URLs(false,false,false)` and `Defang_URL(true,true,true,'Valid domains and full URLs')`, one per line.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- Verizon, [2024 Data Breach Investigations Report](https://www.verizon.com/business/resources/reports/2024-dbir-data-breach-investigations-report.pdf): median 21 seconds to click and 28 more to enter data in phishing simulations; 20% of users reported phishing in 2023 simulation engagements, and 11% of users who clicked also reported. The figures were checked in the report PDF on November 19, 2026.
- Verizon, [2026 Data Breach Investigations Report executive summary](https://www.verizon.com/business/resources/executivebriefs/2026-dbir-executive-summary.pdf): median click rate in mobile-centric simulations 40% higher than email; phishing at 16% of initial access vectors, as the year before.
- IETF, [RFC 8601: Message Header Field for Indicating Message Authentication Status](https://www.rfc-editor.org/rfc/rfc8601): the Authentication-Results header, its `smtp.mailfrom` and `header.d` properties, and the rule to trust only headers whose authentication service identifier is your own.
- IETF, [RFC 9989: Domain-Based Message Authentication, Reporting, and Conformance (DMARC)](https://www.rfc-editor.org/rfc/rfc9989.html): May 2026, obsoletes RFC 7489; identifier alignment and the `p=none`, `quarantine` and `reject` policies.
- IETF, [RFC 5321: Simple Mail Transfer Protocol](https://www.rfc-editor.org/rfc/rfc5321): section 4.4, the Received header's `from` clause (the EHLO name and the address seen on the connection) and Return-Path added at final delivery.
- IETF, [RFC 2045: Multipurpose Internet Mail Extensions (MIME) Part One: Format of Internet Message Bodies](https://www.rfc-editor.org/rfc/rfc2045): Content-Type and Content-Transfer-Encoding, including base64 and quoted-printable.
- IETF, [RFC 5322: Internet Message Format](https://www.rfc-editor.org/rfc/rfc5322): From, Reply-To, Message-ID and Return-Path fields.
- CISA, [Federal Government Cybersecurity Incident and Vulnerability Response Playbooks](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf) (November 2021; fetched November 14, 2026): avoiding tipping off an attacker, including not submitting malware samples to a public analysis service or notifying users of potentially compromised machines by email.
- Microsoft Learn, [Revoke user access in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access) (updated June 19, 2026; fetched November 14, 2026): revoking refresh tokens stops new tokens; "By default, access tokens issued by Microsoft Entra ID last for 1 hour"; an application's own session token may stay valid until it expires.
- Microsoft Learn, [Configurable token lifetimes in the Microsoft identity platform](https://learn.microsoft.com/en-us/entra/identity-platform/configurable-token-lifetimes) (updated April 8, 2026; fetched November 19, 2026): an access token's default lifetime is "a random value ranging between 60-90 minutes (75 minutes on average)", and clients that support continuous access evaluation may get tokens lasting up to 28 hours.
- Microsoft Learn, [Continuous access evaluation](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation) (updated April 8, 2026; fetched November 14, 2026): critical events such as a password reset or an administrator revoking all refresh tokens are acted on in "near real time", with "latency of up to 15 minutes".
- IETF, [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227) (February 2002; fetched November 14, 2026): section 4.1, chain of custody: "You should be able to clearly describe how the evidence was found, how it was handled and everything that happened to it."
- Microsoft Learn, [Message trace in the Exchange admin center](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-modern-eac) (updated September 16, 2026; fetched December 3, 2026): what message trace shows, the search filters, the summary columns and row details, the delivery statuses, the 90-day range with on-screen results for 10 days or less, the 5 to 10 minute status lag and the roles that can run it.
- Microsoft Learn, [Get-MessageTraceV2](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-messagetracev2) (fetched December 3, 2026): the last 48 hours by default, 90 days of data, 10 days per query, and the status values as the cmdlet spells them (`FilteredAsSpam`, `GettingStatus`).
- oletools, [olevba](https://github.com/decalage2/oletools/wiki/olevba) (fetched November 14, 2026): olevba looks for the OLE files stored in a zip-based Office file, also accepts a text file of VBA source (in olevba.py, `open_text` marks any such file as containing macros without examining it), and its Python API takes `VBA_Parser(myfile, data=filedata)` and `detect_vba_macros()`. Version 0.60.2 was the one installed and run for this lesson's output.
- Python documentation, [email: An email and MIME handling package](https://docs.python.org/3/library/email.html), and [email.message: Representing an email message](https://docs.python.org/3/library/email.message.html): `get_all`, `walk`, `get_content` and `iter_attachments`.
- GCHQ, [CyberChef](https://github.com/gchq/CyberChef) (README, release v11.7.0 of December 7, 2026 and the operation source files `FromBase64.mjs`, `SHA2.mjs`, `Unzip.mjs`, `ExtractURLs.mjs` and `DefangURL.mjs`, read December 13, 2026): all processing happens in the browser and nothing is sent to a server; the download can run locally or in a closed network; Defang URL's options (escape dots, http and `://`) and SHA2's sizes, with 512 the default. The release ZIP's SHA-256 was checked against the digest on the release page, and Try it Part 7 ran on December 13, 2026 in Google Chrome on Windows 11, served from WSL2 with Python's `http.server`. The sample's dates were corrected on January 1, 2027, which changed the attachment's hash; From Base64, SHA2, Unzip, Extract URLs and Defang URL from CyberChef 11.7.0's own code were then run on the new sample, outside the browser.

---

Previous: [Alert triage and the SOC workflow](14-04_alert-triage.md) (Lesson 14.4)

[Module 14 overview](00_Module_overview.md)

Next: [Automation and SOAR](14-06_soar.md) (Lesson 14.6)
