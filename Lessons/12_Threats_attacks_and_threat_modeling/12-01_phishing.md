# Lesson 12.1: Social engineering and phishing

Module 12: Threats, attacks and threat modeling · about 95 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In early 2024, a finance employee at the Hong Kong office of the engineering firm Arup joined a video call with people who looked and sounded like the company's chief financial officer and several colleagues. Every other person on the call was a deepfake. Following their instructions, the employee made 15 transfers totaling HK$200 million, about US$25.6 million. Arup later confirmed the fraud and said none of its systems had been compromised. Nothing was hacked. A person was persuaded.

That pattern, a person persuaded rather than a system broken, is behind a large share of attacks. The FBI's Internet Crime Complaint Center (IC3) received 1,008,597 complaints in 2025, with reported losses of about $20.9 billion. Phishing and spoofing was again the most-reported complaint type, with 191,561 complaints, and business email compromise, a fraud that usually involves no malware at all, caused about $3.05 billion of the losses.

Defenders can't patch people, but they can design work so that one convincing message isn't enough. This lesson explains how social engineering works, the forms it takes, how to spot it, and the controls that make it fail.

This lesson explains attack techniques so you can recognize and stop them. Its hands-on part uses only a supplied list of domain names and a script you write yourself. Whatever you practice later, use only your own lab or supplied data, never a system you don't own; you saw why written authorization matters in [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4).

## Before you start

No earlier lesson is required, but this one recaps three ideas and needs a terminal:

- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The checker needs only Python 3, which both have. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.

- The `From:` line a mail program shows is just text the sender typed, and the Received headers record the real path, from [Email protocols](../05_Core_network_services/05-06_email-protocols.md) (Lesson 5.6). That's why a displayed sender proves nothing.
- Multi-factor authentication and phishing resistance, from [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2): a fake site can capture a password and a one-time code, but not a passkey's signature. Many phishing kits sold as a service go further: they pass the login through to the real site and keep the session cookie it sends back, so the attacker is logged in without needing the code again. A later lesson in this module, on session theft, covers this adversary-in-the-middle phishing.
- Threat, vulnerability and risk, from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1). Here the vulnerability is a human decision.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2): Multi-factor authentication (MFA) asks for two different types of proof, such as a password and your phone. A passkey is a key pair used to log in. It signs only for the real site, so a look-alike site gets nothing.

## What you'll be able to do

- Explain why social engineering works, using the levers attackers pull: authority, urgency, familiarity, fear and helpfulness.
- Identify phishing, spear phishing, whaling, pretexting, vishing, smishing, quishing and business email compromise from a description.
- Spot lookalike and punycode domains, and decode one with a short script.
- Choose controls that stop a convincing message from becoming a loss: out-of-band verification, phishing-resistant MFA and easy reporting.
- Explain how deepfake video and cloned voices are used in fraud, why spotting them by eye or ear is unreliable, and which checks still work: call-backs, code words and payment-change rules.

## Phishing and social engineering

### The problem

Every security control in this course eventually depends on a person: someone approves a payment, resets a password, opens a file or types a password into a page. Attackers know that tricking that person is usually cheaper than breaking the technology around them. A firewall can't tell that the "CFO" on a call is fake, and a spam filter can't know that a perfectly normal-looking invoice has new bank details.

### What social engineering is

**Social engineering** is manipulating people into doing something that helps an attacker, such as revealing information, granting access or moving money. NIST's glossary describes it as an attempt to trick someone into revealing information that can be used to attack systems or networks. The technical part, if there is one, comes afterward.

It works because it exploits normal, useful human habits. Most attempts pull one or more of these levers:

- **Authority:** the message claims to come from a boss, the IT team, a bank or the police. People are trained to comply.
- **Urgency:** "today," "within the hour," "before the auditors arrive." Urgency cuts thinking time.
- **Familiarity:** the attacker uses names, projects or writing styles the target knows, often gathered from social media or a previously stolen mailbox.
- **Fear or reward:** an account will be locked, a fine is due, a refund is waiting.
- **Helpfulness:** a "new colleague" or "stranded executive" needs a small favor.

None of these levers relies on stupidity. The most effective attacks target exactly the people who are conscientious and quick to help.

### The forms it takes

**Phishing** is social engineering through a message, classically email, that tries to get the recipient to click a link, open an attachment, enter credentials or take an action. The name comes from "fishing": a wide net and bait. The variants differ by channel and by how targeted they are:

- **Spear phishing** is phishing aimed at a specific person or small group, written with details about them so it feels genuine. An email to Northstar's research lead that mentions her current grant and her collaborator by name is spear phishing.
- **Whaling** is phishing aimed at high-ranking people, such as a chief executive or a finance director. They can approve payments and see sensitive files, so attackers put more work into each message.
- **Pretexting** is building a believable invented situation (a pretext) to justify the request: "I'm from the auditors and need the vendor list before Friday's review." Most targeted attacks use a pretext.
- **Vishing** (voice phishing) uses phone calls or voicemail. Attackers often call the help desk while pretending to be an employee. Voice cloning makes this easier, as the section on deepfakes below shows.
- **Smishing** uses text messages: a delivery problem, a bank alert, a "your MFA is expiring" link.
- **Quishing** hides the link in a QR code, so the email contains no clickable link for a filter to check, and the victim scans it with a personal phone that has fewer protections.
- **Business email compromise (BEC)** is fraud in which an attacker impersonates or takes over an executive's, employee's or supplier's email to get a payment or sensitive data sent to them. A classic BEC message has no link or attachment at all: just a supplier "updating its bank details" before the next invoice.

Channels mix. A common attack sends an email with a phone number ("call to cancel your subscription"), and the call does the real work. This is sometimes called callback phishing.

### How a phishing link fools people

Many phishing messages lead to a page that copies a real login screen. The victim checks the address bar, so attackers register domains that look right at a glance. A **lookalike domain** is a domain registered to resemble a trusted one: `1ab.test` with the digit one in place of the letter l, `lab-test.example`, or `lab.test.evil.example`, where the real domain is `evil.example` and `lab.test` is just a label in front of it.

Domain names can contain letters from many alphabets. DNS itself can carry almost any bytes in a label, but the rules for host names, and the software that handles them, allow only ASCII letters, digits and hyphens. So a non-ASCII label is converted with an encoding called **punycode** (RFC 3492), and the IDNA standard for internationalized domain names puts `xn--` in front of the result. A **homograph attack** uses letters from another alphabet that look identical to Latin ones, such as Cyrillic a (U+0430) in place of Latin a (U+0061). Browsers defend against this by showing the `xn--` form for suspicious mixes of scripts, which is exactly why you should learn to read it.

Even a perfect copy of a login page fails against phishing-resistant MFA. As you saw in [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2), a passkey signs for the real site's origin, so a fake site gets nothing it can reuse. Codes typed by hand and push approvals don't have that property.

### Worked example: triaging three reported messages

On Monday morning, Northstar's help desk (helpdesk@lab.test) receives three reports. For each, ask: which channel, which levers, what is the attacker trying to get, and what would make it fail?

**Report 1.** Dana, the research lead, gets an email from "Kestrel Lab Services" (Northstar's real equipment vendor) from `accounts@kestrel-labservices.example`. It says Kestrel has changed banks and asks that this month's invoice be paid to a new account. The message has no link and no attachment, and it quotes last month's real invoice number.

- Channel and type: email; **business email compromise**. Quoting a real invoice number suggests the attacker may have read a real mailbox, either Kestrel's or someone's at Northstar.
- Levers: familiarity (real vendor, real invoice) and mild urgency.
- What fails it: a rule that any change of payment details is confirmed by phone, using the number already on file, never one from the email. That is **out-of-band verification**: confirming a request through a separate, already-trusted channel the attacker doesn't control. Email filtering would not have caught this message; the process does.

**Report 2.** Jordan Lee (`jlee`) receives a text: "Northstar IT: your MFA expires today. Scan the code in the email we sent to keep access." The email contains only a QR code.

- Channel and type: smishing plus **quishing**. The text adds urgency and points at the email, and the QR code moves the link to a phone.
- Levers: authority (IT), urgency (today), fear (losing access).
- What fails it: IT never asks users to renew MFA by link, and staff know that. A passkey-based login would make any captured password useless, and reporting the message lets IT block the destination for everyone.

**Report 3.** The help desk itself gets a call from someone who says he is Joe Doe (`jdoe`) from IT, traveling, with a broken phone, and needs his MFA reset right now for a production outage.

- Channel and type: **vishing** with a strong **pretext**.
- Levers: authority (a colleague in IT), urgency (outage), helpfulness.
- What fails it: an identity check that a caller can't pass with public information, such as a callback to the number in the directory or a video check against the ID photo, and a rule that resets for privileged accounts need a second approver. You'll study recovery abuse in detail in the next lesson.

Look at what the three fixes have in common. None depends on the person spotting the trick. Each is a process step that a convincing message can't skip.

The picture shows how to read names like the ones in the worked example below: from the right, where the registered domain sits.

![Reading a domain name from the right. In lab.test.evil.example the public suffix is example, the registered domain is evil.example, and lab.test is only a pair of labels its owner chose. In lab.test the registered domain is lab.test itself. xn--lb-7kc.test decodes to a name that looks like lab.test but hides Cyrillic a, U+0430.](assets/12-01-read-from-right.svg)

### Worked example: spotting lookalike domains

Northstar exports the sender domains from last week's reported messages. You'll write a small checker that compares each domain with the real one, `lab.test`. This is a teaching tool: real mail gateways and browsers use the full Unicode confusables table and much more context, but the logic is the same.

The script builds a "skeleton" of each name, a simplified version of the skeleton idea in Unicode's security standard, UTS #39. It lowercases the name, maps a letter from another alphabet to a Latin letter when that letter's Unicode name ends in a single Latin letter (CYRILLIC SMALL LETTER A becomes a), and swaps a few common look-alikes (0 for o, 1 for l, rn for m, vv for w). It builds the skeleton of the trusted domain the same way, and if the two skeletons match, the name is a lookalike. The name shortcut is crude: it maps by name, not by shape. Cyrillic e (CYRILLIC SMALL LETTER IE) and Cyrillic p (CYRILLIC SMALL LETTER ER) look exactly like Latin e and p but aren't mapped, while Cyrillic i (CYRILLIC SMALL LETTER I), which looks like a backward N, is mapped to i. A letter the shortcut misses still gets the weaker "non-ASCII letters" warning. Real tools use the confusables table that UTS #39 publishes, which maps characters by how they look.

This block makes the lesson folder, creates `lookalike.py` and writes the list of domains to check, one per line, to `domains.txt`:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m12lab/phishing && cd ~/m12lab/phishing
# Write lookalike.py: flags sender domains that imitate a trusted domain (character swaps, hidden Unicode letters, extra words)
cat > lookalike.py <<'PY'
#!/usr/bin/env python3
"""Flag sender domains that imitate a trusted domain (teaching tool).
Usage: python3 lookalike.py TRUSTED_DOMAIN < domains.txt"""
import sys, unicodedata
from difflib import SequenceMatcher

# A few common character swaps attackers use. Real tools use the full
# Unicode confusables table; this short list is enough to show the idea.
SWAPS = {'0': 'o', '1': 'l', 'rn': 'm', 'vv': 'w'}

def skeleton(name):
    name = name.lower()
    out = ''
    for ch in name:                       # map look-alike letters to Latin
        # Shortcut: only a letter whose Unicode name ends in one Latin letter
        # (CYRILLIC SMALL LETTER A -> a) is mapped. Cyrillic e (IE) is not.
        if ord(ch) > 127:
            base = unicodedata.name(ch, '').split(' LETTER ')[-1].split()[0]
            ch = base.lower() if len(base) == 1 else ch
        out += ch
    for bad, good in SWAPS.items():
        out = out.replace(bad, good)
    return out

trusted = sys.argv[1].lower()
for line in sys.stdin:
    raw = line.strip().lower()
    if not raw:
        continue
    try:                                  # punycode -> what a person sees
        shown = raw.encode('ascii').decode('idna') if 'xn--' in raw else raw
    except UnicodeError:                  # not valid punycode: don't crash
        print('%-22s %-22s %s' % (raw, '?', 'SUSPICIOUS (bad punycode)'))
        continue
    if raw == trusted:
        verdict = 'trusted'
    elif skeleton(shown) == skeleton(trusted):
        verdict = 'LOOKALIKE (same skeleton)'
    elif any(ord(c) > 127 for c in shown):
        verdict = 'SUSPICIOUS (non-ASCII letters)'
    elif trusted.split('.')[0] in raw:
        verdict = 'SUSPICIOUS (contains the brand)'
    else:
        score = SequenceMatcher(None, shown, trusted).ratio()
        verdict = 'SUSPICIOUS (%.2f similar)' % score if score >= 0.75 else 'unrelated'
    # Print non-ASCII letters as \uXXXX escapes so a hidden letter shows.
    print('%-22s %-22s %s' % (raw, shown.encode('ascii', 'backslashreplace').decode(), verdict))
PY
# Write seven sample sender domains, one per line, to domains.txt
printf 'lab.test\n1ab.test\nxn--lb-7kc.test\nlab-test.example\nlabs.test\nlab.test.evil.example\nmail.partner.example\n' > domains.txt
```

Here is what the less familiar pieces do:

- `printf` prints its text and turns each `\n` into a new line, so `domains.txt` gets one domain per line.
- `for line in sys.stdin:` reads standard input one line at a time; the `< domains.txt` in the next command feeds the file in. `.strip()` removes the newline and any spaces.
- `unicodedata.name(ch, '')` returns a character's official Unicode name, such as `CYRILLIC SMALL LETTER A`, or `''` if it has none. The script keeps the first word after ` LETTER ` (`A`) and uses it only if it's a single letter.
- `raw.encode('ascii').decode('idna')` turns the name into bytes and decodes any `xn--` label back to the Unicode letters a person would see. The `try` and `except UnicodeError` lines catch a label that isn't valid punycode, so one bad line prints a warning instead of stopping the script with a traceback.
- `any(ord(c) > 127 for c in shown)` is True if at least one character's code point is above 127, the end of ASCII.
- `SequenceMatcher(None, shown, trusted).ratio()` compares two strings and returns a number from 0 to 1: twice the number of matching characters divided by the total length of both strings. Two 8-character names that share 7 characters in order score 2 x 7 / 16 = 0.875, which `'%.2f'` prints as 0.88. The script calls 0.75 or more similar; that threshold is a teaching choice, not a standard.
- `'%-22s %-22s %s' % (...)` fills the three columns: `%-22s` pads a value to 22 characters, left-aligned, so a longer name pushes the rest of its line to the right. `backslashreplace` prints each non-ASCII character as a `\u` escape instead of the letter.

The verdict rules are checked in order, and the first one that matches wins: exact match, same skeleton, non-ASCII letters, contains the brand, then similarity. So `lab.test.evil.example` gets "contains the brand" and never reaches the similarity test.

Now run it, with `lab.test` as the trusted domain:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/phishing
# Check every domain in domains.txt (read from stdin) against the trusted lab.test
python3 lookalike.py lab.test < domains.txt
```

The domain list is made up for this lesson. The output:

```text
lab.test               lab.test               trusted
1ab.test               1ab.test               LOOKALIKE (same skeleton)
xn--lb-7kc.test        l\u0430b.test          LOOKALIKE (same skeleton)
lab-test.example       lab-test.example       SUSPICIOUS (contains the brand)
labs.test              labs.test              SUSPICIOUS (contains the brand)
lab.test.evil.example  lab.test.evil.example  SUSPICIOUS (contains the brand)
mail.partner.example   mail.partner.example   unrelated
```

Read it line by line:

- **Column 1** is the domain as DNS carries it; **column 2** is how a person would see it. The script prints any non-ASCII letter in column 2 as a `\u` escape with its code point, because on screen it would look exactly like a Latin letter.
- **`1ab.test`** becomes `lab.test` once the digit 1 is swapped for l, so it's a lookalike.
- **`xn--lb-7kc.test`** is punycode. Decoded, it shows as `l\u0430b.test`. A mail client or page that shows the Unicode form displays `lab.test`, visually identical to the real name, but the second character is Cyrillic a (U+0430). (Chrome's address bar shows the `xn--` form for a label that mixes Latin and Cyrillic.) The check below proves it.
- **`lab.test.evil.example`** contains the brand, but the registered domain is `evil.example`. Read domains from the right. The rightmost label or labels form the public suffix, the part under which anyone can register names, such as `com` or the two-label `co.uk`. The registered domain is the public suffix plus the one label to its left: the part someone actually bought, and the part that decides who controls the name. Real tools look the suffix up in the Public Suffix List rather than guessing, because a suffix can have more than one label.
- The script doesn't work out the registered domain at all. Its "contains the brand" rule only checks whether the first label of the trusted domain (`lab`) appears anywhere in the name, so it also flags harmless names that happen to contain `lab`, such as a vendor's `kestrel-labservices.example`. Treat that verdict as a prompt to look, not as proof.
- **`mail.partner.example`** is a real partner and shares nothing with the brand, so the checker leaves it alone.

To see every character's code point, decode the name and print each one in hex:

**Linux**

```bash
# Decode the punycode name (idna) and print each character's code point in hex
python3 -c "print([hex(ord(c)) for c in 'xn--lb-7kc.test'.encode().decode('idna')])"
```

```text
['0x6c', '0x430', '0x62', '0x2e', '0x74', '0x65', '0x73', '0x74']
```

Everything is plain ASCII except `0x430`, CYRILLIC SMALL LETTER A, where the real name has Latin `0x61`.

The one-liner is a list comprehension: `[... for c in ...]` builds a list by running the expression on the left once for every character `c`. `ord(c)` gives a character's code point as a number, and `hex()` writes that number in hexadecimal. `.encode()` turns the string into bytes, and `.decode('idna')` decodes any `xn--` label. Python's built-in `idna` codec follows the older IDNA 2003 rules (RFC 3490), while browsers and registries now use IDNA2008; the two differ only for a few special characters, not for the names in this lesson.

A checker like this belongs in a mail gateway, a browser policy or a domain-monitoring service, not in a person's head. Its job is to turn "look carefully at the address bar" into an automatic warning. You'll analyze full message headers, links and attachments in a later module.

### Deepfakes and cloned voices

The Arup call at the start of this lesson is the extreme case of a growing pattern. A **deepfake** is audio, video or an image made or changed with machine learning so that it shows a real person saying or doing something they never did. A 2023 information sheet from NSA, FBI and CISA counts both kinds: media a model created from scratch, and real media a model edited. **Voice cloning** is the audio form: a model trained on recordings of one person's voice that can then speak any text in that voice. Anyone with interviews, podcasts, videos or voicemail greetings online has given attackers training material.

Public warnings show how attackers use them:

- **A fake executive on a call.** The FBI's December 2024 warning on generative AI and fraud describes criminals making video for real-time chats in which they pose as company executives or police. FinCEN's November 2024 alert to banks reports criminals impersonating an executive or other trusted employee with generated media and telling staff to pay large sums into accounts the criminals control. The NSA, FBI and CISA sheet describes two attempts from May 2023. In one, a product line manager was invited over WhatsApp to an interactive call with a fake CEO whose voice sounded right. In the other, a staff member got a poor-quality WhatsApp call, then a Teams meeting in which the screen seemed to show the executive in an office; when the connection stayed poor, the caller moved to text and pressed for a wire transfer. That target grew suspicious and stopped answering.
- **A cloned relative in a crisis.** The same FBI warning describes short clips of a loved one's voice used in a staged emergency to demand urgent money, and cloned voices used to get into victims' bank accounts.
- **A cloned official.** In May 2025 the FBI warned of a campaign, under way since April, of text messages and AI-generated voice messages claiming to come from senior US officials, sent to build trust before the sender tries to get into the target's personal accounts.
- **A fake job candidate.** In 2022 the FBI reported complaints of voice spoofing, and possibly voice deepfakes, in online interviews for remote jobs, where the person's lip movements didn't fully match the audio.

**Why spotting it by eye or ear is unreliable.** Published advice still lists tells: hands or teeth that look wrong, lips out of step with the sound, lag, a tone or choice of words that doesn't fit. They help when they show, but they aren't a test you can rely on. In a 2023 study published in PLOS ONE, 529 people heard clips in English or Mandarin one at a time and judged each real or generated. They caught the generated clips 73% of the time, so roughly one fake in four got through, and hearing five example fakes beforehand raised accuracy only slightly. The authors concluded that trying to improve human detection is unrealistic. Real calls are harder still: a phone line or a compressed video call blurs the details people look for, and attackers blame glitches on a bad connection or switch channels, behavior FinCEN lists as a red flag during live identity checks. Detection software exists and banks use it, but it's one more signal, not a verdict, and it only improves as fast as the generators it chases.

So the defense changes the question from "does this look and sound like her?" to "what is being asked, and was it checked through a channel the caller doesn't control?"

- **Call back on a number you already have.** Hang up and call the person on the number in the directory, the vendor record or your own saved contacts, never one the caller gives. The FBI gives the same advice: end the call and contact the person or organization through a number you find yourself. This is out-of-band verification applied to voice and video.
- **Code words.** A **code word** is a word or phrase agreed in advance, in person or over a trusted channel, that a caller must say before a request is acted on. The FBI recommends one for families, so a "relative" in trouble can be checked in seconds. At work a code word suits low-risk checks, such as confirming who asked for a meeting, but it can be overheard, phished or shared with too many people, so it never replaces a call-back for money or access.
- **Payment-change rules.** Treat a new payee, a change of bank details or an unusual urgent payment as a process with fixed steps: a call-back on the number on file, a second approver and, for a new payee, often a short hold before the money moves. The steps apply whoever seems to be asking, the CFO on video included.
- **Help desk rules.** A password or MFA reset needs a check a voice can't pass: a call-back on the number in the directory, an in-person check of ID, or a manager's approval.

People also need permission to say "I'll call you back" to a senior executive without being blamed. A rule nobody dares apply to the CFO fails exactly when it's needed.

### Worked example: six requests that sound right

Northstar writes these rules into a short policy and tests it on six requests from last month. Each row records the channel, who the caller claimed to be, what they asked for, how the request was checked and whether a second person approved it. The last column records whether the caller looked or sounded real. The script never reads that column, and that's the point. The requests are made up for this lesson, and the outputs were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in December 2026. This block writes `callcheck.py` and `requests.csv` in the lesson folder:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m12lab/phishing && cd ~/m12lab/phishing
# Write callcheck.py: decides HOLD, REFUSE or PROCEED for each request from what is asked and how it was checked
cat > callcheck.py <<'PY'
#!/usr/bin/env python3
"""Decide what to do with a request that arrived by call, video or message (teaching tool).
Usage: python3 callcheck.py requests.csv"""
import csv, sys

# Northstar's policy (made up for this lesson): which checks each kind of request needs.
# The rules look at WHAT is asked and HOW it was checked, never at how real it seemed.
NEEDS = {
    'payment-change': {'callback-on-file'},
    'new-payment':    {'callback-on-file'},
    'mfa-reset':      {'callback-on-file', 'in-person-id'},
    'gift-cards':     set(),                      # no check makes this normal
    'meeting':        {'none', 'callback-on-file', 'code-word'},
}
SECOND = {'payment-change', 'new-payment'}        # these also need a second approver

for r in csv.DictReader(open(sys.argv[1])):
    ask, check = r['asks'], r['verified_by']
    if ask not in NEEDS:
        verdict = 'HOLD: unknown kind of request, ask the security team'
    elif not NEEDS[ask]:
        verdict = 'REFUSE: never allowed, report it'
    elif check not in NEEDS[ask]:
        verdict = 'HOLD: verify by ' + ' or '.join(sorted(NEEDS[ask] - {'none'}))
    elif ask in SECOND and r['second_approver'] != 'yes':
        verdict = 'HOLD: verified, now needs a second approver'
    else:
        verdict = 'PROCEED'
    print('%-3s %-13s %-9s %-14s %s' % (r['id'], r['channel'], r['claimed'], ask, verdict))
PY
# Write requests.csv: six requests that reached Northstar staff (made-up data)
cat > requests.csv <<'CSV'
id,channel,claimed,asks,verified_by,second_approver,looked_real
R1,video call,CFO,new-payment,none,no,yes
R2,voice message,CEO,gift-cards,none,no,yes
R3,phone,Kestrel,payment-change,callback-given,no,yes
R4,phone,jdoe (IT),mfa-reset,callback-on-file,no,no
R5,video call,CFO,new-payment,callback-on-file,yes,yes
R6,phone,Dana,meeting,none,no,yes
CSV
```

How the script works:

- `csv.DictReader` reads the file's first line as column names and returns each later row as a dictionary, so `r['asks']` is that row's kind of request.
- `NEEDS` maps each kind of request to the set of checks that count for it. An empty set, as for gift cards, means no check makes the request acceptable. `SECOND` lists the kinds that also need a second approver.
- `NEEDS[ask] - {'none'}` removes "no check" from the set before the script names what to do, and `sorted` and `' or '.join` turn what's left into readable text.
- The `if` and `elif` tests run in order and the first one that matches decides: an unknown kind of request, a never-allowed one, a missing or wrong check, a missing second approver, and only then `PROCEED`.

Now run it:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/phishing
# Decide each request in requests.csv
python3 callcheck.py requests.csv
```

```text
R1  video call    CFO       new-payment    HOLD: verify by callback-on-file
R2  voice message CEO       gift-cards     REFUSE: never allowed, report it
R3  phone         Kestrel   payment-change HOLD: verify by callback-on-file
R4  phone         jdoe (IT) mfa-reset      PROCEED
R5  video call    CFO       new-payment    PROCEED
R6  phone         Dana      meeting        PROCEED
```

Read it row by row:

- **R1** looked and sounded like the CFO on video, the Arup pattern, and nobody checked. It's held: a new payment needs a call-back on the number on file.
- **R2** asks for gift cards, which Northstar never buys on anyone's word. No check fixes that, so the verdict is refuse and report.
- **R3** was checked, but by calling the number the caller gave (`callback-given`). That number reaches the attacker, so the check doesn't count.
- **R4** sounded wrong (`looked_real` is `no`), yet it goes ahead: the help desk called Joe back on the number in the directory, and he really had asked for the reset.
- **R5** is R1 done properly: called back on the number on file and approved by a second person.
- **R6** asks for a meeting, a low-risk request that needs no check.

R1 and R4 are the lesson in two lines: the request that looked perfect is held, and the one that sounded wrong goes ahead. The check decides, never the face or the voice. A real organization keeps rules like these in its payment and help desk procedures rather than in a script, but writing them down this precisely shows where they have gaps.

### Controls that make social engineering fail

Put the pieces together and the defenses fall into four groups:

- **Process controls that a message can't skip:** out-of-band verification for payments and bank-detail changes, two-person approval for large transfers, and identity checks before any password or MFA reset. These are the controls that stopped Reports 1 and 3. Call-backs on numbers already on file and code words carry the same idea to calls and video, where a face or a voice can be generated.
- **Authentication that doesn't leak:** phishing-resistant MFA such as passkeys or security keys, so a copied login page captures nothing reusable.
- **Technical filtering:** email and web filtering, lookalike-domain alerts, and labels on external mail. They reduce volume; they don't reach zero. Email authentication belongs here too. DMARC is a standard that lets a domain's owner publish a policy telling receiving servers what to do with mail whose `From:` domain fails authentication checks; with the policy `p=reject`, servers that check it refuse mail that fakes that exact domain. DMARC doesn't stop a lookalike domain, which can pass the checks for its own name, or mail sent from a real but compromised mailbox, a common route for BEC. Module 25 covers SPF, DKIM and DMARC in depth.
- **People who report:** a one-click "report phishing" button and a team that responds quickly and without blame. One early report lets the team block a link for everyone. Training works best when it teaches people what to do, not just what to fear.

### Check your understanding

1. An email to every Northstar employee says "Your mailbox is full, log in here to keep receiving mail" and links to a copied login page. A second email, sent only to the finance manager, mentions her name and the auditors' visit on Thursday, and asks her to send the vendor list. Name the type of each, and the main lever each uses.
2. A colleague thinks an authenticator app code makes them as safe from lookalike domains as a passkey. Explain why the passkey holds and the code doesn't.
3. A supplier's real email account is taken over, and from it the attacker asks Northstar to pay a real invoice into a new account. Spam filtering passes the message. Which single control stops the loss, and why does it work when filtering didn't?

## Common mistakes

**Treating the displayed sender as proof.** The name and address in the `From:` line are typed by the sender. A real address can also be compromised, as in BEC. A familiar face or voice on a call proves no more: either can be generated. Verify the request, not the envelope.

**Relying on training alone.** Training lowers the click rate; it never reaches zero, and the people who click are often the busiest and most helpful. Pair awareness with process controls and phishing-resistant MFA, so one click isn't a breach.

**Punishing people who click.** Blame teaches staff to hide mistakes, and a hidden click is far worse than a reported one. Thank reporters, and measure how fast reports arrive, not just how many people clicked.

**Reading domains from the left.** `lab.test.evil.example` belongs to `evil.example`. The registered domain is at the right end of the name.

**Verifying through the channel the attacker controls.** Replying to the suspicious email or calling the number in it reaches the attacker. Use a number or address you already had on file.

## Try it

This exercise takes about 50 minutes. Every part runs as an ordinary user and needs only Python 3. Work in `~/m12lab/phishing`. Parts 1 to 6 use `lookalike.py` from the lookalike-domain worked example, and Part 8 uses `callcheck.py` from the deepfake worked example. If the folder or the script is missing (for example in a fresh terminal on the lab guest), re-run the worked example's first block: it recreates `lookalike.py` and `domains.txt`. If `python3 lookalike.py lab.test < domains.txt` doesn't print seven lines, fix that before you start.

**Part 1: Names the skeleton doesn't fix**

Purpose: see which rule handles a name that isn't a skeleton match.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/phishing
# Check three more lookalikes of lab.test
printf 'iab.test\nlab.tset\nl4b.test\n' | python3 lookalike.py lab.test
```

```text
iab.test               iab.test               SUSPICIOUS (0.88 similar)
lab.tset               lab.tset               SUSPICIOUS (contains the brand)
l4b.test               l4b.test               SUSPICIOUS (0.88 similar)
```

Expected: three lines, one per name, each with a verdict in column 3. For each, write down the verdict and which rule in the script produced it.

If it differs: `No such file or directory` means you're in the wrong folder or the script is missing; see the start of this section. If a verdict differs from answer 1, compare your `elif` rules with the worked example, including their order.

**Part 2: A different trusted domain**

Purpose: check that the swaps work for any trusted name, not just `lab.test`.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/phishing
# Check two lookalikes of mail.test
printf 'rnail.test\nmai1.test\n' | python3 lookalike.py mail.test
```

```text
rnail.test             rnail.test             LOOKALIKE (same skeleton)
mai1.test              mai1.test              LOOKALIKE (same skeleton)
```

Expected: two lines. Explain both verdicts.

If it differs: if either line says `unrelated` or `SUSPICIOUS`, check the `SWAPS` line in your script against the worked example.

**Part 3: Decode a new punycode name**

Purpose: find the hidden letter in a name you haven't seen, then confirm the checker catches it.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/phishing
# Decode this punycode name and print its code points
python3 -c "print([hex(ord(c)) for c in 'xn--prtal-jye.test'.encode().decode('idna')])"
# Check it against portal.test
printf 'xn--prtal-jye.test\n' | python3 lookalike.py portal.test
```

```text
['0x70', '0x43e', '0x72', '0x74', '0x61', '0x6c', '0x2e', '0x74', '0x65', '0x73', '0x74']
xn--prtal-jye.test     p\u043ertal.test       LOOKALIKE (same skeleton)
```

Expected: a list of code points, then one checker line. Say which character isn't Latin, its code point, which real-looking name it imitates, and which rule flags it.

If it differs: a `UnicodeError` from the first command means the name was mistyped; copy it again exactly.

**Part 4: Why both names need a skeleton, and a broken label**

Purpose: see why the script compares the skeleton of the name with the skeleton of the trusted domain, and what happens with a label that isn't valid punycode.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/phishing
# Check three names against corn.test
printf 'c0rn.test\ncom.test\nxn--zz.test\n' | python3 lookalike.py corn.test
```

```text
c0rn.test              c0rn.test              LOOKALIKE (same skeleton)
com.test               com.test               LOOKALIKE (same skeleton)
xn--zz.test            ?                      SUSPICIOUS (bad punycode)
```

Expected: three lines. Explain each verdict, and say what `c0rn.test` would get if the script compared its skeleton with the plain trusted name `corn.test` instead.

If it differs: a traceback that ends in `UnicodeDecodeError` means your script lacks the `try` and `except UnicodeError` lines; re-run the worked example's first block to recreate it.

**Part 5: Where the name shortcut fails**

Purpose: find a homograph the teaching skeleton misses, and see what still warns you.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/phishing
# Check this punycode name against help.test
printf 'xn--hlp-rdd.test\n' | python3 lookalike.py help.test
# Print the Unicode name of its second character
python3 -c "import unicodedata; print(unicodedata.name('xn--hlp-rdd'.encode().decode('idna')[1]))"
```

```text
xn--hlp-rdd.test       h\u0435lp.test         SUSPICIOUS (non-ASCII letters)
CYRILLIC SMALL LETTER IE
```

Expected: one checker line, then the Unicode name of the second character. Explain why the verdict isn't `LOOKALIKE`, and what a real tool does differently.

If it differs: if the second command prints a different name, check that you typed `xn--hlp-rdd` exactly.

**Part 6: The defender's decision**

Purpose: turn checker verdicts into actions, the way a mail or security team would.

Do: these are the sender domains of five messages that reached Northstar staff this week (made-up data). Kestrel Lab Services is Northstar's real vendor, and `kestrel-labservices.example` is the domain in its vendor record. Save and check them:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/phishing
# Write week2.txt: a second week of sender domains (sample data)
cat > week2.txt <<'EOF'
lab.test
xn--lb-7kc.test
kestrel-labservices.example
lab.test.billing.example
labtest.example
EOF
# Check them against lab.test
python3 lookalike.py lab.test < week2.txt
```

```text
lab.test               lab.test               trusted
xn--lb-7kc.test        l\u0430b.test          LOOKALIKE (same skeleton)
kestrel-labservices.example kestrel-labservices.example SUSPICIOUS (contains the brand)
lab.test.billing.example lab.test.billing.example SUSPICIOUS (contains the brand)
labtest.example        labtest.example        SUSPICIOUS (contains the brand)
```

Expected: five lines; the two long names push their columns out of line, which is normal. For each domain, decide: allow, block at the mail gateway, or investigate first. For each one you block, say what you'd do next. Then say which verdict is a false positive.

If it differs: if you get fewer than five lines, check that `week2.txt` has five lines with `cat week2.txt`.

**Part 7: Classify a call**

Purpose: practice naming the type, the levers and the control without any tool.

Do: a caller says he's from Kestrel Lab Services' support team and needs a staff member to read out the code just sent to her phone "to finish the remote maintenance." Name the type, the levers, and one control that would stop it.

Expected: a type, two or three levers and at least one process or authentication control.

If it differs: compare with answer 7, and check your control works even if the caller is convincing.

**Part 8: Two more requests**

Purpose: apply the policy to requests that look checked but aren't checked enough.

Do: this uses `callcheck.py` and `requests.csv` from the worked example in the deepfake section.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/phishing
# Copy the header line of requests.csv into more.csv
head -n 1 requests.csv > more.csv
# Add two new requests to more.csv (made-up data)
printf 'R7,phone,Kestrel,payment-change,code-word,yes,yes\nR8,text,CFO,new-payment,callback-on-file,no,no\n' >> more.csv
# Decide the two new requests
python3 callcheck.py more.csv
```

```text
R7  phone         Kestrel   payment-change HOLD: verify by callback-on-file
R8  text          CFO       new-payment    HOLD: verified, now needs a second approver
```

Expected: two lines. Explain why each request is held, even though R7's caller said the right code word and R8 was called back on the number on file.

If it differs: `No such file or directory` means `callcheck.py` or `requests.csv` is missing: re-run the first block of the deepfake worked example. A `KeyError` means a row is missing a column; compare `more.csv` with `requests.csv` using `cat`.

## Summary

- Social engineering manipulates people through authority, urgency, familiarity, fear or helpfulness, and it starts a large share of attacks.
- Phishing uses messages; spear phishing targets a person, pretexting invents a believable story, vishing uses calls, smishing uses texts and quishing hides the link in a QR code.
- Business email compromise needs no malware: a real-looking or really compromised mailbox asks for money or data.
- Lookalike domains swap characters or add the brand as a label; punycode (`xn--`) can hide letters from other alphabets. Read domains from the right.
- The strongest defenses are process steps a message can't skip, such as out-of-band verification and second approvals, plus phishing-resistant MFA.
- Filtering reduces volume and fast, blame-free reporting limits damage; neither reaches zero alone.
- Deepfake video and cloned voices make a request look and sound right, and people spot them unreliably; call-backs on numbers on file, code words and payment-change rules decide instead.

### Key terms

- **Social engineering:** Manipulating people into revealing information, granting access or taking actions that help an attacker.
- **Phishing:** Social engineering through a message that tries to get the recipient to click, open, enter credentials or act.
- **Spear phishing:** Phishing aimed at a specific person or small group and written with details about them.
- **Whaling:** Phishing aimed at high-ranking people in an organization.
- **Pretexting:** Inventing a believable situation to justify a request.
- **Vishing:** Voice phishing, through phone calls or voicemail.
- **Smishing:** Phishing through text messages.
- **Quishing:** Phishing that hides the link in a QR code.
- **Business email compromise (BEC):** Fraud in which an attacker impersonates or takes over a business email account to get money or data sent to them.
- **Lookalike domain:** A domain registered to resemble a trusted one.
- **Punycode:** The ASCII encoding used to store non-ASCII domain labels in DNS host names; encoded labels start with `xn--`.
- **Homograph attack:** Using letters from another alphabet that look identical to the expected ones.
- **Out-of-band verification:** Confirming a request through a separate, already-trusted channel the requester doesn't control.
- **Deepfake:** Audio, video or an image made or changed with machine learning so that it shows a real person saying or doing something they never did.
- **Voice cloning:** Training a model on recordings of one person's voice so that it can speak any text in that voice.
- **Code word:** A word or phrase agreed in advance over a trusted channel, which a caller must say before a request is acted on.

## Check your answers

1. **The first is phishing; the second is spear phishing with a pretext.** The mass email uses fear (losing mail) and urgency. The targeted email uses familiarity and authority (her name, the real audit) to make a request that seems routine.
2. **A passkey is bound to the real site, so the fake site gets nothing it can use.** The browser won't even offer the real site's passkey on a lookalike domain, and the signature it makes on the real site names that site's origin. A password and a typed code are just values: the person types them into the fake page, and the attacker relays them to the real site within the code's lifetime. Many phishing kits automate that relay and keep the session cookie the real site sends back, so the attacker stays logged in without the code. Against a passkey the relay fails: the browser won't use the real site's passkey on the fake origin, so there's nothing to relay.
3. **Out-of-band verification of any change of payment details, using contact details already on file.** The message really came from the supplier's account, so filtering and sender checks see nothing wrong. A phone call to the supplier's known number reaches the real supplier, who didn't make the request.

**Try it answers.**

1. `iab.test` gets `SUSPICIOUS (0.88 similar)`: `i` isn't in the swap list, so the similarity rule catches it (7 of 8 characters match: 2 x 7 / 16 = 0.875). `lab.tset` gets `SUSPICIOUS (contains the brand)` because it contains `lab`, and that rule comes before the similarity rule. `l4b.test` gets `SUSPICIOUS (0.88 similar)`: `4` isn't a swap, but the name is close. A real run printed exactly those three verdicts.
2. Both are `LOOKALIKE (same skeleton)`. In `rnail.test`, `rn` becomes `m`; in `mai1.test`, `1` becomes `l`. Both skeletons equal `mail.test`.
3. The second character, `0x43e`, is not Latin: it is CYRILLIC SMALL LETTER O (U+043E), standing in for the Latin o (`0x6f`) of `portal.test`. Every other code point is plain ASCII. `lookalike.py` with `portal.test` as the trusted domain shows `p\u043ertal.test` in column 2 and gives it `LOOKALIKE (same skeleton)`: the skeleton maps the Cyrillic o back to Latin o.
4. `c0rn.test` is `LOOKALIKE (same skeleton)`: the swaps turn `0` into `o` and then `rn` into `m`, giving `com.test`, and the skeleton of `corn.test` is also `com.test`. `com.test` gets the same verdict for the same reason: on screen `rn` and `m` are easy to confuse, so the two names are confusable in both directions. `xn--zz.test` shows `?` and `SUSPICIOUS (bad punycode)`: the label can't be decoded, so the `except UnicodeError` branch runs. Compared with the plain `corn.test`, the skeleton `com.test` wouldn't match, so `c0rn.test` would fall through to the weaker similarity rule and the lookalike would be missed. Comparing skeleton with skeleton is how UTS #39 defines confusable names.
5. The verdict is `SUSPICIOUS (non-ASCII letters)`, and the second command prints `CYRILLIC SMALL LETTER IE`. After ` LETTER `, the first word is `IE`, two letters, so the shortcut keeps the Cyrillic letter; the skeleton `h` + Cyrillic e + `lp.test` doesn't equal `help.test`, and the next rule, non-ASCII letters, fires instead. The name is still flagged, but not as an imitation of `help.test`. A real tool uses the UTS #39 confusables data, which maps Cyrillic e to Latin e by shape.
6. `lab.test` is `trusted`: allow it (DMARC on `lab.test` is what stops outsiders faking it exactly). `xn--lb-7kc.test` is `LOOKALIKE`: block it at the mail gateway, search the mail logs for every message from that domain and who received it, warn or pull those messages, and for anyone who clicked or entered a password, reset it and end their sessions. `lab.test.billing.example` is `SUSPICIOUS (contains the brand)`; its registered domain is `billing.example`, which Northstar doesn't own, so treat it the same way: block, then search and notify. `labtest.example` is also flagged for the brand; it's a different registered domain, so investigate first: if Northstar didn't register it, block it and add it to domain monitoring. `kestrel-labservices.example` is a false positive: the naive brand rule flagged `lab` inside the real vendor's domain. Don't block a vendor on file; record an exception for that domain, and keep the process control, because a real vendor mailbox can still be compromised (Report 1), so any change of bank details is still confirmed by phone.
7. **Vishing with a pretext**, using authority (a real vendor's name), helpfulness and urgency. The code may be an MFA code or a password-reset code, so reading it out hands over an account. Controls: a rule that nobody ever reads a code to anyone, vendor support that only happens through a ticket Northstar opened, and phishing-resistant MFA that has no code to read.
8. R7 is held with `HOLD: verify by callback-on-file`: for a change of payment details only a call-back on the number on file counts. A code word can be overheard, phished or known to too many people, so Northstar's policy doesn't accept it where money moves. R8 was verified the right way, but a new payment also needs a second approver, so it's held with `HOLD: verified, now needs a second approver`. Neither verdict depends on how real the request seemed: R7's `looked_real` is `yes`, R8's is `no`, and the script reads neither.

## Sources and further reading

Sources and facts checked as of November 5, 2026. The sources of the deepfake section were checked on December 8, 2026.

- FBI Internet Crime Complaint Center, [2025 Internet Crime Report](https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf) (released April 2026): 1,008,597 complaints, about $20.9 billion in losses, phishing/spoofing as the most-reported type, business email compromise losses of about $3.05 billion. Figures, including 191,561 phishing/spoofing complaints and BEC losses of $3,046,598,558, checked against the PDF on November 5, 2026.
- The Guardian, [report on the Arup deepfake scam](https://www.theguardian.com/technology/article/2024/may/17/uk-engineering-arup-deepfake-scam-hong-kong-ai-video) (May 17, 2024), a report on the video-call deepfake (the page couldn't be opened for checking on November 19, 2026). South China Morning Post, [report confirming Arup as the victim](https://www.scmp.com/news/hong-kong/law-and-crime/article/3263151/uk-multinational-arup-confirmed-victim-hk200-million-deepfake-scam-used-digital-version-cfo-dupe) (May 17, 2024): "HK$200 million (US$25.6 million)", 15 transfers to five bank accounts, a digitally recreated chief financial officer on the call, and Arup's statement that "none of our internal systems were compromised", checked November 19, 2026. CNN's May 16, 2024 report couldn't be loaded for checking.
- NIST Computer Security Resource Center Glossary, [social engineering](https://csrc.nist.gov/glossary/term/social_engineering), [phishing](https://csrc.nist.gov/glossary/term/phishing) and [whaling](https://csrc.nist.gov/glossary/term/whaling) (read January 1, 2027).
- CISA, NSA, FBI and MS-ISAC, [Phishing Guidance: Stopping the Attack Cycle at Phase One](https://www.cisa.gov/resources-tools/resources/phishing-guidance-stopping-attack-cycle-phase-one) (October 18, 2023, per NSA's [announcement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3560788/how-to-protect-against-evolving-phishing-attacks/), which lists recommended practices "including phishing-resistant multi-factor authentication (MFA)"): phishing for credentials and for malware, and the recommended mix of training, phishing-resistant MFA and reporting. The guide's PDF couldn't be loaded for checking.
- IETF, [RFC 2181, Clarifications to the DNS Specification](https://www.rfc-editor.org/rfc/rfc2181), section 11: DNS labels themselves can hold any octets; the ASCII limit on host names comes from naming rules and applications. Checked November 8, 2026.
- W3C, [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/#rp-id) (Recommendation, August 25, 2026): "The RP ID must be equal to the origin's effective domain, or a registrable domain suffix of the origin's effective domain", which is why a browser won't use a passkey on a lookalike domain. Checked November 8, 2026.
- IETF, [RFC 3492, Punycode](https://www.rfc-editor.org/rfc/rfc3492) and Unicode, [UTS #39 Unicode Security Mechanisms](https://www.unicode.org/reports/tr39/) (confusables and skeletons).
- Microsoft Threat Intelligence, [From cookie theft to BEC: Attackers use AiTM phishing sites as entry point to further financial fraud](https://www.microsoft.com/en-us/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/) (July 12, 2022): AiTM phishing steals "the target's password and the session cookie", so the attacker can skip MFA.
- IETF, [RFC 9989, Domain-Based Message Authentication, Reporting, and Conformance (DMARC)](https://www.rfc-editor.org/rfc/rfc9989) (May 2026, obsoletes RFC 7489): the `p=reject` policy, and that DMARC "does not address the use of visually similar domain names".
- [Public Suffix List](https://publicsuffix.org/): what a public suffix is (examples `com`, `co.uk`), used by real tools to find the registered domain.
- Python 3.12 documentation, [codecs: encodings.idna](https://docs.python.org/3.12/library/codecs.html#module-encodings.idna): the built-in codec implements RFC 3490 (IDNA 2003); the docs point to the third-party `idna` package for IDNA 2008.
- Chromium, [IDN in Google Chrome](https://chromium.googlesource.com/chromium/src/+/main/docs/idn.md): a label that fails the script-mixing check, such as Latin mixed with Cyrillic, is shown in punycode.
- FBI Internet Crime Complaint Center, [Criminals Use Generative Artificial Intelligence to Facilitate Financial Fraud (I-120324-PSA)](https://www.ic3.gov/PSA/2024/PSA241203) (December 3, 2024): AI-generated audio of a loved one in a crisis and of bank customers, video for real-time chats with fake executives or police, and the advice to agree a secret word or phrase with family and to hang up and call a number you look up yourself.
- FBI Internet Crime Complaint Center, [public service announcement I-051525-PSA](https://www.ic3.gov/PSA/2025/PSA250515) (May 15, 2025): text and AI-generated voice messages impersonating senior US officials since April 2025, sent to build rapport before getting into personal accounts; verify the caller independently and agree a secret word or phrase with family.
- FBI Internet Crime Complaint Center, [public service announcement I-062822-PSA](https://www.ic3.gov/PSA/2022/PSA220628) (June 28, 2022): voice spoofing, and possibly voice deepfakes, in online interviews for remote jobs, with lip movement that didn't fully match the audio.
- FinCEN, [Alert on Fraud Schemes Involving Deepfake Media Targeting Financial Institutions (FIN-2024-Alert004)](https://fincen.gov/system/files/shared/FinCEN-Alert-DeepFakes-Alert508FINAL.pdf) (November 13, 2024): generated media used to impersonate an executive or trusted employee and direct payments; red flags such as claimed glitches or a switch of communication method during a live check.
- NSA, FBI and CISA, [Contextualizing Deepfake Threats to Organizations](https://media.defense.gov/2023/Sep/12/2003298925/-1/-1/0/CSI-DEEPFAKE-THREATS.PDF) (September 2023): fully and partially synthetic media made with machine learning, the two May 2023 attempts to impersonate executives over WhatsApp and Teams, real-time verification for financial transactions, and planned and rehearsed responses.
- Kimberly T. Mai, Sergi Bray, Toby Davies and Lewis D. Griffin, [Warning: Humans cannot reliably detect speech deepfakes](https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0285333), PLOS ONE (August 2, 2023): 529 participants, English and Mandarin clips, generated speech identified 73% of the time when judging one clip at a time, a small gain after five examples, and the conclusion that improving human detection is unrealistic.
- Further reading: [FIDO Alliance, passkeys](https://fidoalliance.org/passkeys/), for why origin-bound credentials resist phishing.

---

[Module 12 overview](00_Module_overview.md)

Next: [Credential attacks](12-02_credential-attacks.md) (Lesson 12.2)
