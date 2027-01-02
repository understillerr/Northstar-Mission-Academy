# Lesson 19.2: Indicators and OSINT

Module 19: Threat intelligence and hunting · about 160 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On May 24, 2023, Microsoft described Volt Typhoon, an actor targeting U.S. critical infrastructure. It rarely used malware after getting in. It worked with built-in tools and valid accounts, and it routed its traffic through compromised small office and home office (SOHO) network equipment, such as routers, firewalls and VPN hardware, so that its connections blended in with normal traffic.

Think about what that does to a list of bad IP addresses. Each address belonged to somebody's home or small business router or firewall. Blocking it might stop the attacker for a day, until they moved to the next router, and it would also block the household that owned it. Microsoft noted that detecting activity through normal sign-in channels and system tools needs behavioral monitoring. This lesson is about indicators: what they're good for, how fast they go stale, when an address isn't really the attacker's, how to share them without breaking promises, and why the most useful thing in a report is often the behavior rather than the list.

## Before you start

- Work through [Intelligence that drives decisions](19-01_threat-intelligence.md) (Lesson 19.1) first. This lesson continues with report RSX-2026-114 and its technical items.
- Recall lookalike domains from [Social engineering and phishing](../12_Threats_attacks_and_threat_modeling/12-01_phishing.md) (Lesson 12.1), enrichment from [Automation and SOAR](../14_Logging_SIEM_and_security_operations/14-06_soar.md) (Lesson 14.6), and MITRE ATT&CK from [Attack frameworks: kill chain and ATT&CK](../12_Threats_attacks_and_threat_modeling/12-07_attack-frameworks.md) (Lesson 12.7).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 ([Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9)). Two download blocks need the network: the RDAP and TLP block, and the ATT&CK and TAXII block. The reputation lookups need it too, and two free API keys; that section says how to get them. The STIX blocks need the `stix2` and `stix2-patterns` libraries, which Ubuntu doesn't package, so install them once in their own virtual environment, as shown below the list. The blocks that use them run that environment's own Python, `~/stix2-venv/bin/python3`. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3, stix2 3.0.2 and stix2-patterns 2.1.2; the indicator and STIX bundle blocks were run again on January 1, 2027.
- For Try it Part 6 only: an internet connection once, about 8 GB of free disk space, about 3 GB of free memory, and Podman, a program that runs containers (`sudo apt-get update && sudo apt-get -y install podman`). Part 6 runs a MISP server and has one more sudo step. Its outputs were captured on January 2, 2027 on Ubuntu 24.04 with Podman 4.9.3, podman-compose 1.6.0 and MISP 3.0.2.

This command changes the system, so run it only in WSL2 or the lab guest. It asks for your sudo password and needs internet.

**Linux**
```
# Install the Python venv module
sudo apt install python3-venv
```

These two commands change only your home folder (they create `~/stix2-venv`), but pip needs internet to reach PyPI. The versions are the ones this lesson was tested with.

**Linux**
```
# Make a virtual environment for the two libraries
python3 -m venv ~/stix2-venv
# Install the two pinned libraries into it
~/stix2-venv/bin/pip install stix2==3.0.2 stix2-patterns==2.1.2
```

If you can't install, read the captured outputs of the STIX bundle block (`mkstix.py`), Try it Part 3 and Part 6; everything else still runs.

The case data is made up. Every address is from the documentation ranges and every domain ends in `.example`. The RDAP answers, the TLP taxonomy, MITRE's TAXII responses and ATT&CK v20.0 are real public data, downloaded on November 6, 2026. The course pins ATT&CK v20.0; v20.1 and v20.2 are newer. Without network access, the two download blocks fail, and so do the blocks that read what they save: read their captured outputs instead. The two indicator policy blocks, the passive DNS block and Try it Part 1 need nothing downloaded.

## What you'll be able to do

- Renew the indicators you hold from a new report, then decide whether to block, alert on, retire or stop and ask, given each one's age, owner and sharing.
- Look up registration data with RDAP, read what reputation and scan services say about an address or a site, and check a sharing plan against TLP labels.
- Pivot through passive DNS from an address to the names that used it, and from a name to its earlier addresses.
- Build and validate a STIX 2.1 bundle, read collections from a real TAXII 2.1 server, and store indicators in MISP with a TLP tag, a detection flag and a block tag, then publish and export them.
- Place indicators and behaviors on the Pyramid of Pain and explain which ones cost an attacker the most.

## IOCs, age and shared infrastructure

### The problem

RSX-2026-114 gave Northstar addresses and a domain, and Northstar's own incident added a file path and a script. Jordan Lee (`jlee`) could add every value to the firewall and the SIEM today. Some of them would block the attacker. Others would block nobody, or block the wrong people, and a month from now nobody would remember why they were there.

### What an indicator is, and how it ages

An **Indicator of compromise (IOC)** is an observable value, such as an IP address, domain, URL, file hash or file path, that points to malicious activity when it appears in your data. It's technical threat intelligence in the sense of the previous lesson: data you match automatically.

Indicators decay. An attacker can move to a new address in minutes, and the old address goes back into a pool, gets reassigned or gets cleaned. A domain takes more effort to replace than an address, and a file hash changes the moment one byte of the file does. An **Indicator lifetime** is the period after an indicator was last seen during which you still act on it automatically. After that, you retire it from blocking but keep it for searching older logs, because the past doesn't expire.

The other trap is **Shared infrastructure**: an address, domain or service used by many unrelated parties at once, such as a cloud host, content delivery network, shared web host or someone's compromised home router. An indicator on shared infrastructure can be true (the attacker really did use that address) and still be a terrible thing to block, because thousands of legitimate sites or users sit behind it.

### New reports first, then the decision

An age counts from the last sighting, not from the day a value entered your list. So first look in each new report and in your own logs for values you already hold. A new sighting renews the old entry. Without this step your tool can unblock an address days after the attacker used it.

Check for your own addresses too. If a report names one, or a partner's, the report may be wrong, or the partner may have been broken into. Blocking could stop the nightly backup, and dropping the value could hide a break-in. So the tool stops and a person asks.

### Worked example: decide what each indicator does

The first block writes two lists. `held.json` has the seven indicators Northstar holds on the morning of November 9: four from its own incident and three addresses from RSX-2026-087, a report from September 28 that Northstar received when it joined RSX after the incident. This is the list's first check. I5 is a hash, but of a small file this lesson creates, `updater-lab.txt`, standing in for a script from the incident. Never paste hashes of real malware from memory, and never invent ones that look real. `sightings.json` has the addresses from R2 and R4 of the new report, and two sightings from the portal's log: on November 7, 203.0.113.77 asked the rebuilt portal for the web shell and got a 404 ([Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5)). `renew.py` compares the lists and writes `indicators.json`. It compares dates with `>`, which works because dates written year, month, day sort correctly as text.

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m19lab/iocs && cd ~/m19lab/iocs
# Write updater-lab.txt, a small stand-in file for the incident's script (its hash becomes I5)
printf 'schtasks /create /tn "VendorUpdater" /sc minute /mo 30 /tr "powershell -File C:\\ProgramData\\PortalSync\\sync.ps1"\n' > updater-lab.txt
# Run the Python below: write held.json, the seven indicators Northstar already holds, with I5 as the SHA-256 of updater-lab.txt
python3 - <<'PY'
import hashlib, json
lab_hash = hashlib.sha256(open('updater-lab.txt', 'rb').read()).hexdigest()
held = [
 {"id": "I1", "type": "ipv4",   "value": "203.0.113.77", "last_seen": "2026-11-04", "from": "Northstar incident"},
 {"id": "I2", "type": "ipv4",   "value": "203.0.113.84", "last_seen": "2026-09-28", "from": "RSX-2026-087"},
 {"id": "I3", "type": "domain", "value": "portal.lab.test.account-verify.example", "last_seen": "2026-11-04", "from": "Northstar incident"},
 {"id": "I4", "type": "ipv4",   "value": "198.51.100.20", "last_seen": "2026-09-28", "from": "RSX-2026-087"},
 {"id": "I5", "type": "sha256", "value": lab_hash, "last_seen": "2026-11-04", "from": "hash of updater-lab.txt (lab stand-in)"},
 {"id": "I6", "type": "path",   "value": "/portal/img/thumb.aspx", "last_seen": "2026-11-04", "from": "Northstar incident"},
 {"id": "I7", "type": "ipv4",   "value": "203.0.113.131", "last_seen": "2026-09-28", "from": "RSX-2026-087"},
]
json.dump(held, open('held.json', 'w'), indent=1)
PY
# Write sightings.json: the values in the new report, and what Northstar's own portal log shows
cat > sightings.json <<'EOF'
[
 {"type": "ipv4", "value": "203.0.113.77",  "seen": "2026-11-06", "from": "RSX-2026-114 R2"},
 {"type": "ipv4", "value": "203.0.113.80",  "seen": "2026-11-06", "from": "RSX-2026-114 R2"},
 {"type": "ipv4", "value": "203.0.113.84",  "seen": "2026-11-06", "from": "RSX-2026-114 R2"},
 {"type": "ipv4", "value": "198.51.100.20", "seen": "2026-11-05", "from": "RSX-2026-114 R4"},
 {"type": "ipv4", "value": "203.0.113.77",  "seen": "2026-11-07", "from": "Northstar portal log"},
 {"type": "path", "value": "/portal/img/thumb.aspx", "seen": "2026-11-07", "from": "Northstar portal log"}
]
EOF
# Write renew.py: gives each held indicator its newest sighting and adds the values that are new
cat > renew.py <<'PY'
"""Compare new sightings with the indicators already held (teaching tool, made-up data)."""
import json
held = json.load(open('held.json'))
by_value = {i['value']: i for i in held}
for s in json.load(open('sightings.json')):
    i = by_value.get(s['value'])
    if i is None:
        i = {'id': 'I%d' % (len(held) + 1), 'type': s['type'], 'value': s['value'],
             'last_seen': s['seen'], 'from': s['from']}
        held.append(i)
        by_value[s['value']] = i
        print('%s NEW      %-22s last seen %s (%s)' % (i['id'], i['value'], s['seen'], s['from']))
    elif s['seen'] > i['last_seen']:
        print('%s RENEWED  %-22s %s -> %s (%s)' % (i['id'], i['value'], i['last_seen'], s['seen'], s['from']))
        i['last_seen'] = s['seen']
        i['from'] += ', ' + s['from']
json.dump(held, open('indicators.json', 'w'), indent=1)
print('indicators.json: %d indicators' % len(held))
PY
# Compare the new sightings with the held list
python3 renew.py
```
```text
I1 RENEWED  203.0.113.77           2026-11-04 -> 2026-11-06 (RSX-2026-114 R2)
I8 NEW      203.0.113.80           last seen 2026-11-06 (RSX-2026-114 R2)
I2 RENEWED  203.0.113.84           2026-09-28 -> 2026-11-06 (RSX-2026-114 R2)
I4 RENEWED  198.51.100.20          2026-09-28 -> 2026-11-05 (RSX-2026-114 R4)
I1 RENEWED  203.0.113.77           2026-11-06 -> 2026-11-07 (Northstar portal log)
I6 RENEWED  /portal/img/thumb.aspx 2026-11-04 -> 2026-11-07 (Northstar portal log)
indicators.json: 8 indicators
```

I2 is the reason for this step. The old report last saw it in September, and R2 saw it on November 6. I1 got two newer dates, the last from Northstar's own log. I7 is in no new report, so its date stays. I8 is new, and the next block shows what is wrong with it.

The second block decides. `own.json` lists addresses that belong to Northstar or a partner. `passive-dns.json` holds made-up counts of how many domains resolve to each address. Passive DNS is a record of DNS answers that sensors have observed over time, so you can ask which names have pointed at an address without contacting the address itself. Northstar's made-up policy gives addresses 30 days, domains 90, and hashes and paths 365, and treats more than 50 co-hosted domains as shared.

**Linux**

```bash
# Work in the indicators folder
cd ~/m19lab/iocs
# Write own.json: addresses that belong to Northstar or a partner, and what each one is
cat > own.json <<'EOF'
{"198.51.100.10": "Northstar's portal", "198.51.100.11": "Northstar's VPN gateway", "203.0.113.80": "offsite backup service"}
EOF
# Write passive-dns.json: made-up counts of how many domains resolve to each address
cat > passive-dns.json <<'EOF'
{"203.0.113.77": {"domains": 3}, "203.0.113.84": {"domains": 0}, "198.51.100.20": {"domains": 4211},
 "203.0.113.131": {"domains": 0}, "203.0.113.80": {"domains": 2}}
EOF
# Write iocage.py: decides what to do with each indicator from its owner, its age and whether its address is shared
cat > iocage.py <<'PY'
"""Decide what to do with each indicator from its owner, age and sharing (teaching tool, made-up policy)."""
import json, sys
from datetime import date
LIFETIME = {'ipv4': 30, 'domain': 90, 'sha256': 365, 'path': 365}   # days, Northstar policy
SHARED = 50                      # more co-hosted domains than this: shared infrastructure
as_of = date.fromisoformat(sys.argv[1] if len(sys.argv) > 1 else '2026-11-09')
own = json.load(open('own.json'))
pdns = json.load(open('passive-dns.json'))
print('As of %s' % as_of)
for i in json.load(open('indicators.json')):
    age = (as_of - date.fromisoformat(i['last_seen'])).days
    value = i['value'] if len(i['value']) <= 38 else i['value'][:16] + '...'
    if i['value'] in own:
        action = 'STOP: own or partner address (%s), a person decides' % own[i['value']]
    elif age < 0:
        action = 'CHECK: last seen after the date you asked about, a person decides'
    elif age > LIFETIME[i['type']]:
        action = 'RETIRE from blocking (%d days > %d); keep for searches of older logs' % (age, LIFETIME[i['type']])
    elif i['type'] == 'ipv4' and i['value'] not in pdns:
        action = 'ALERT ONLY: no passive DNS record, sharing unknown, a person decides'
    elif pdns.get(i['value'], {}).get('domains', 0) > SHARED:
        action = 'ALERT ONLY: shared, %d domains on this address' % pdns[i['value']]['domains']
    elif i['type'] in ('ipv4', 'domain'):
        action = 'BLOCK and alert'
    else:
        action = 'ALERT on match'
    print('%s %-6s %-38s %3d days  %s' % (i['id'], i['type'], value, age, action))
PY
# Check every indicator as of the report date
python3 iocage.py
```
```text
As of 2026-11-09
I1 ipv4   203.0.113.77                             2 days  BLOCK and alert
I2 ipv4   203.0.113.84                             3 days  BLOCK and alert
I3 domain portal.lab.test.account-verify.example   5 days  BLOCK and alert
I4 ipv4   198.51.100.20                            4 days  ALERT ONLY: shared, 4211 domains on this address
I5 sha256 753815418e0ae8a1...                      5 days  ALERT on match
I6 path   /portal/img/thumb.aspx                   2 days  ALERT on match
I7 ipv4   203.0.113.131                           42 days  RETIRE from blocking (42 days > 30); keep for searches of older logs
I8 ipv4   203.0.113.80                             3 days  STOP: own or partner address (offsite backup service), a person decides
```

Reading the script: the `as_of` date comes from the command line (`sys.argv[1]`) or defaults to November 9, 2026, so the output never depends on today's clock, and the age is the number of days from the last sighting to that date. The rules run in order and the first match wins: your own or a partner's address stops the decision, a date in the future asks for a check, past its lifetime means retire, an address with no passive DNS record or more than 50 domains means alert only, and otherwise addresses and domains are blocked and hashes and paths are alerted on. No record means no data, so it never counts as proof that an address isn't shared. A count of 0 is no proof either: the sensors saw no name, and a home router has none. An indicator is still blocked on the day its age equals its lifetime.

Three of the eight indicators are safe to block: I1, I2 and I3 are recent, and nothing says that others use them. Without `renew.py`, I2 would have shown 42 days and not been blocked. I7 really is stale, so it isn't. I4 is recent and probably true, but 4,211 domains share that address, so blocking it would break unrelated sites for Northstar's users. It becomes an alert with context, and an analyst decides each hit. I5 and I6 can't be blocked at a firewall at all. They're matched by endpoint tools and web server logs.

I8 is the offsite backup service, which takes a copy of Northstar's backups every night. Jordan asks RSX what the member saw, and for permission to warn the service, because R2 is TLP:AMBER (the next section explains the label). Until they answer, the outgoing backup runs and the portal refuses sign-ins from that address, which a backup service never needs.

A block only looks forward, so Jordan also searches each log as far back as it goes: the portal's sign-ins for I1, I2, I7 and I8, the proxy log for I3 (and for the addresses, if it records them), and the firewall log for I1, I2, I4, I7 and I8. The proxy log comes first, because it keeps only seven days, so finding nothing there proves nothing about September. Try it Part 7 runs such a search.

Treat a successful sign-in nobody can explain as a stolen account. Tell the incident lead and follow [Containment](../16_Incident_response/16-03_containment.md) (Lesson 16.3): save the evidence, reset the password, end the sessions, remove unknown sign-in factors, and search for what the account did since the theft. Check any computer that connected out to one of the addresses too, though for the shared I4 that alone proves little.

The lifetimes are a judgment call, not a standard: how fast can the attacker replace each kind of value, and how much harm does a stale block cause?

### Check your understanding

1. A colleague wants to delete I7 now that it's retired from blocking. Explain why it's kept, and why I2, from the same old report, is blocked.
2. A colleague asks why I4 isn't blocked when it's only four days old. Explain the reason.

## OSINT and sharing

### The problem

Jordan wants to know who 203.0.113.77 belongs to. And Northstar now holds a TLP:AMBER report plus its own sighting of the address. Some people should get them, and some must not.

### Open sources, used carefully

**Open-source intelligence (OSINT)** is intelligence produced from publicly available information, such as registration records, certificate logs, public DNS, search engines, code repositories and published reports. Public doesn't mean free of rules. The service you ask can log your lookups, querying an attacker's own server can warn them, and many sources are slightly wrong.

The **Registration Data Access Protocol (RDAP)** is the structured, JSON-based replacement for WHOIS, the older plain-text lookup protocol. You use it to look up who registered an IP address range, a domain or an autonomous system number (the number that identifies a network in BGP routing). The query format and responses are defined in RFC 9082 and RFC 9083. ICANN made RDAP the definitive source for generic top-level domains such as `.com` on January 28, 2025, and sunset WHOIS.

Records live with different registries: IP ranges with the five regional internet registries (RIRs), such as ARIN for North America and APNIC for the Asia-Pacific region, and domains with each top-level domain's registry, such as Verisign for `.com`. IANA publishes files that say which RDAP server is authoritative for which range or domain (RFC 9224). rdap.org, a free redirect service run by Gavin Brown, uses them to send a query on to the right registry, or returns 404 when it knows of none.

### Rules for sharing

The **Traffic Light Protocol (TLP)** is FIRST's set of labels that tell recipients how far they may share information. TLP 2.0 has been authoritative since August 2022. Its labels are RED (named recipients only), AMBER (the recipient's organization and its clients, on a need-to-know basis), AMBER+STRICT (the recipient's organization only), GREEN (the recipient's community, but not public channels) and CLEAR (no limit). TLP isn't a classification scheme and doesn't set handling or encryption rules. MISP's TLP taxonomy, which the worked example downloads, also carries the older WHITE label and a few labels of its own.

### Worked example: look up the addresses, then check the sharing plan

The download block asks rdap.org about the two documentation addresses, the lookalike domain and `example.com`, saves each answer and a status line, and fetches MISP's TLP taxonomy. It prints nothing. 198.51.100.20 is known only from RSX's reports: for a real address you would need RSX's yes before asking a public service. In the loop, `curl -sSL` runs quietly (`-s`) but still shows errors (`-S`) and follows redirects (`-L`), which is how rdap.org hands each query on to the right registry. `-o` names the file to save, and `tr / _` turns `ip/203.0.113.77` into the file name `ip_203.0.113.77.json`. `-w` prints the query, the HTTP status code and the final URL, and `>>` appends that line to `rdap-log.txt`. The lookups have no `-f` on purpose: a 404 answer is saved too, because it's part of what you read.

**Linux**

```bash
# Make the OSINT folder and move into it
mkdir -p ~/m19lab/iocs/osint && cd ~/m19lab/iocs/osint
# Delete the old log first, because the loop appends to it (-f: no error if it isn't there)
rm -f rdap-log.txt
# For each query (two addresses, the lookalike domain and example.com):
for q in ip/203.0.113.77 ip/198.51.100.20 domain/portal.lab.test.account-verify.example domain/example.com; do
  # Ask rdap.org, following its redirect to the right registry (-L), save the answer as ip_..json or domain_..json (tr / _), and append query, HTTP code and final URL to the log (-w, >>)
  curl -sSL -o "$(echo $q | tr / _).json" -w "$q %{http_code} %{url_effective}\n" "https://rdap.org/$q" >> rdap-log.txt
done
# Download MISP's TLP taxonomy as tlp.json (-f fail on HTTP error)
curl -fsSL -o tlp.json https://raw.githubusercontent.com/MISP/misp-taxonomies/main/tlp/machinetag.json
```

The next block prints hashes of the saved answers, summarizes them, and then checks Northstar's sharing plan. `sha256sum` prints each file's SHA-256 hash and name, and `awk` keeps the first 16 characters of the hash (`substr($1, 1, 16)`) and the name. `rdap-read.py` reads the log line by line, opens each saved answer and prints the host that answered (`urlparse` pulls the host name out of the URL). For an address it prints the registry's handle, range, name and first remark. For a domain it takes the registrar's name from the `fn` (full name) field of the registrar entity's contact card, and the registration date from the `events` list. `share.py` reads the label names from the taxonomy, refuses a label that isn't in it (`assert`), and looks up each share's audience in `ALLOWED`.

**Linux**

```bash
# Work in the OSINT folder
cd ~/m19lab/iocs/osint
# Hash the saved answers and print the first 16 hex characters of each hash with the file name
sha256sum *.json | awk '{print substr($1, 1, 16), $2}'
# Write rdap-read.py: summarizes each saved RDAP answer from the log
cat > rdap-read.py <<'PY'
"""Summarize saved RDAP responses (teaching tool)."""
import json
from urllib.parse import urlparse
for line in open('rdap-log.txt'):
    query, status, url = line.split()
    r = json.load(open(query.replace('/', '_') + '.json'))
    print('%s -> HTTP %s from %s' % (query, status, urlparse(url).hostname))
    if status != '200':
        print('    %s' % r.get('title'))
        continue
    if 'startAddress' in r:
        print('    %s %s to %s, name %s' % (r['handle'], r['startAddress'], r['endAddress'], r['name']))
        print('    remark: %s' % r['remarks'][0]['description'][0].strip()[:96])
    else:
        fn = [x[3] for e in r['entities'] if 'registrar' in e['roles'] for x in e['vcardArray'][1] if x[0] == 'fn']
        reg = [e['eventDate'] for e in r['events'] if e['eventAction'] == 'registration']
        print('    %s, registrar %s, registered %s' % (r['ldhName'], fn[0], reg[0][:10]))
PY
# Summarize the RDAP answers
python3 rdap-read.py
# Write shares.json: Northstar's sharing plan (what, which TLP label, to whom, which audience)
cat > shares.json <<'EOF'
[
 {"what": "RSX-2026-114 items",         "label": "amber", "to": "Northstar SOC and IT",          "audience": "org"},
 {"what": "RSX-2026-114 items",         "label": "amber", "to": "Northstar's managed SOC vendor", "audience": "provider"},
 {"what": "RSX-2026-114 item R7",       "label": "amber", "to": "university peers mailing list",  "audience": "community"},
 {"what": "Northstar's own I1 sighting", "label": "green", "to": "RSX members",                    "audience": "community"},
 {"what": "Northstar's own I1 sighting", "label": "green", "to": "Northstar blog",                 "audience": "public"},
 {"what": "STIX bundle northstar-114",   "label": "amber", "to": "RSX members",                    "audience": "community"}
]
EOF
# Write share.py: checks each planned share against the audiences its TLP 2.0 label allows
cat > share.py <<'PY'
"""Check a sharing plan against TLP 2.0 labels (teaching tool; audience rules from FIRST's TLP page)."""
import json, sys
labels = [p['value'] for p in json.load(open('tlp.json'))['predicates']]
print('TLP labels in the taxonomy:', ' '.join(labels))
ALLOWED = {'red': set(), 'amber+strict': {'org'}, 'amber': {'org', 'client'},
           'green': {'org', 'client', 'community'}, 'clear': {'org', 'client', 'community', 'provider', 'public'}}
for s in json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'shares.json')):
    assert s['label'] in labels
    ok = s['audience'] in ALLOWED[s['label']]
    print('%-4s TLP:%-12s %-28s -> %-31s %s' % ('OK' if ok else 'STOP', s['label'].upper(), s['what'], s['to'],
          '' if ok else '(ask the source first)'))
PY
# Check the sharing plan
python3 share.py
```
```text
f603261829b2c6d4 domain_example.com.json
d0c3b1e47dc26d89 domain_portal.lab.test.account-verify.example.json
08673d47eb32d9b0 ip_198.51.100.20.json
e5644f8a23381fc6 ip_203.0.113.77.json
849121000693731e tlp.json
ip/203.0.113.77 -> HTTP 404 from rdap.apnic.net
    Not Found
ip/198.51.100.20 -> HTTP 200 from rdap.arin.net
    NET-198-51-100-0-1 198.51.100.0 to 198.51.100.255, name TEST-NET-1
    remark: Addresses starting with "192.0.2.", "198.51.100.", or "203.0.113." are reserved for use in docum
domain/portal.lab.test.account-verify.example -> HTTP 404 from rdap.org
    No RDAP service is available for this resource
domain/example.com -> HTTP 200 from rdap.verisign.com
    EXAMPLE.COM, registrar RESERVED-Internet Assigned Numbers Authority, registered 1995-08-14
TLP labels in the taxonomy: red amber amber+strict green white clear ex:chr unclear
OK   TLP:AMBER        RSX-2026-114 items           -> Northstar SOC and IT            
STOP TLP:AMBER        RSX-2026-114 items           -> Northstar's managed SOC vendor  (ask the source first)
STOP TLP:AMBER        RSX-2026-114 item R7         -> university peers mailing list   (ask the source first)
OK   TLP:GREEN        Northstar's own I1 sighting  -> RSX members                     
STOP TLP:GREEN        Northstar's own I1 sighting  -> Northstar blog                  (ask the source first)
STOP TLP:AMBER        STIX bundle northstar-114    -> RSX members                     (ask the source first)
```

Your hashes will differ: these are live answers.

Read every line before trusting it. 203.0.113.77 returns 404 from APNIC: no registration found. That's not evidence of anything about the attacker. RFC 5737 reserves 203.0.113.0/24 (with 192.0.2.0/24 and 198.51.100.0/24) for documentation, and these addresses shouldn't appear on the public internet at all, which is why this course uses them. ARIN does hold a record for 198.51.100.0/24, with a remark saying exactly that. But the saved record names the block TEST-NET-1, while RFC 5737 calls it TEST-NET-2. A real registry record can disagree with the RFC it cites, so check the primary source when a detail matters. The lookalike domain gets "No RDAP service is available", because `.example` is a reserved name with no registry. For a real lookalike you'd see the registrar and the registration date, and a domain registered the week before a phishing wave is a strong signal.

The sharing check found four problems. RSX's report can go to Northstar's SOC and IT, because they're Northstar. It can't go to the managed SOC vendor: a provider isn't Northstar's own organization or its client. It can't go to a university peers list either. Northstar's own sighting, labeled GREEN, can go to RSX members but not to Northstar's blog. For RSX's report, every STOP has the same fix: ask the source, who can relabel it or allow a specific share. The blog STOP is different, because Northstar is the source of its own sighting. Northstar can relabel it TLP:CLEAR after its own approval, as long as the post doesn't reveal what RSX's AMBER report said, such as the fact that RSX had already reported the address. The script can't tell who the source is, so it prints the same advice for both. The last line is the STIX bundle you build in the next section. Beside Northstar's GREEN sighting it carries RSX's campaign label and the technique from R3, so the whole bundle is AMBER and waits for RSX's yes. A receiver follows the label on the object it gets, not the one in your plan.

Information sharing communities, including the industry groups known as Information Sharing and Analysis Centers (ISACs), run on that trust, and one leak can end a member's access.

`share.py` is a teaching model. TLP 2.0 defines only three groups: an organization (members bound by its common policies), its clients (people or entities that receive cybersecurity services from it) and a community (peers with common goals and informal trust). `provider` is this course's own category for a company that serves Northstar, and the script treats it as outside all three, which is the cautious reading; your sharing community may have its own rule for contractors.

### Reputation and scan services

RDAP says who registered an address. It doesn't say what anyone has seen that address do. For that, analysts ask a **Reputation service**: a service that collects reports, scan results and verdicts about addresses, domains, URLs and file hashes from many contributors, and answers lookups about them. Four names come up in almost every SOC:

- **VirusTotal** runs a file, URL, domain or address past dozens of security vendors' engines and blocklists and shows each verdict, with community votes beside them. [Wazuh in depth: response and integrations](../14_Logging_SIEM_and_security_operations/14-08_wazuh-response.md) (Lesson 14.8) used it from Wazuh for a file hash. Here you ask it about an address yourself.
- **AbuseIPDB** is a database of abuse reports about IP addresses, sent in by its users. It turns the reports into an abuse confidence score from 0 to 100.
- **urlscan.io** loads a web page in its own browser and keeps what happened: the address it ended up at, the requests it made, a screenshot. You can search past scans without scanning anything.
- **IBM X-Force Exchange** is IBM's portal for the same kinds of lookup. Free accounts no longer get access to its API, so this course doesn't call it.

Three rules apply to all of them. First, a lookup tells the service what you're looking at. VirusTotal's documentation says anything queried through its API is added to its dataset, and warns against querying sensitive, confidential or personal data. So check the sharing label before the value: what you know only from a report goes to a public service only if the report is TLP:CLEAR or its source agrees. Your own sightings are your own decision. Never send a URL with a user's name or a session token in it, and remember that submitting a page for a new scan can make it public, as [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5) warned. Second, free keys have quotas and terms: VirusTotal's public API allows 4 lookups a minute and 500 a day and no commercial use, and AbuseIPDB's standard plan allows 1,000 address checks a day. Third, a key is a secret. Keep it in a file only you can read, and never in a script, a ticket or a screenshot.

To run the example you need a free account at virustotal.com and one at abuseipdb.com. Each gives you an API key on its account page. Save each key as the only line of its own file, `~/m19lab/keys/vt.key` and `~/m19lab/keys/abuseipdb.key`, with a text editor, then run `chmod 600 ~/m19lab/keys/*.key` so only your account can read them. Without keys, read the captured output. The urlscan.io search needs no key; without one it is limited to a small quota per IP address.

### Worked example: two addresses, three services

The block looks up two addresses that are safe to send anywhere: 1.1.1.1, a public DNS resolver that millions of machines use, and 203.0.113.77, I1's documentation address, which can't exist on the internet. Then it searches urlscan.io for pages that ended up on `example.com`. In the AbuseIPDB call, `-G` makes curl put the `--data-urlencode` and `-d` values in the URL of a GET request, and `maxAgeInDays=90` asks for 90 days of reports instead of the default 30. Each key is read from its file by `$(cat ...)` and sent in a request header, which is where both services expect it.

**Linux**

```bash
# Make the reputation folder and move into it
mkdir -p ~/m19lab/iocs/rep && cd ~/m19lab/iocs/rep
# For a public resolver's address and the documentation address:
for ip in 1.1.1.1 203.0.113.77; do
  # Ask AbuseIPDB for 90 days of reports about it, save the answer, and print the service, the address and the HTTP status code
  curl -sS -m 30 -G https://api.abuseipdb.com/api/v2/check --data-urlencode "ipAddress=$ip" -d maxAgeInDays=90 -H "Key: $(cat ~/m19lab/keys/abuseipdb.key)" -H 'Accept: application/json' -o "abuse-$ip.json" -w "abuseipdb $ip %{http_code}\n"
  # Ask VirusTotal for its report on the same address
  curl -sS -m 30 "https://www.virustotal.com/api/v3/ip_addresses/$ip" -H "x-apikey: $(cat ~/m19lab/keys/vt.key)" -o "vt-$ip.json" -w "virustotal $ip %{http_code}\n"
done
# Search urlscan.io's public scans for pages that ended up on example.com, three results (no key)
curl -sS -m 30 -G https://urlscan.io/api/v1/search/ --data-urlencode 'q=page.domain:example.com' -d size=3 -o urlscan.json -w "urlscan %{http_code}\n"
```

```text
abuseipdb 1.1.1.1 200
virustotal 1.1.1.1 200
abuseipdb 203.0.113.77 200
virustotal 203.0.113.77 200
urlscan 200
```

Five answers saved, each with status 200. `rep-read.py` pulls out the fields an analyst reads first. For urlscan it prints, for each scan, whether the address that was submitted is on the same domain as the page the browser ended on, without printing the submitted address: those are other people's submissions, and some are live phishing links.

**Linux**

```bash
# Work in the reputation folder
cd ~/m19lab/iocs/rep
# Write rep-read.py: summarizes the saved AbuseIPDB, VirusTotal and urlscan.io answers
cat > rep-read.py <<'PY'
"""Summarize saved reputation lookups (teaching tool)."""
import json
for ip in ('1.1.1.1', '203.0.113.77'):
    a = json.load(open('abuse-%s.json' % ip))['data']
    v = json.load(open('vt-%s.json' % ip))['data']['attributes']
    s, votes = v['last_analysis_stats'], v['total_votes']
    print(ip)
    print('  AbuseIPDB  score %d, %d reports from %d users, whitelisted %s, public %s, usage: %s'
          % (a['abuseConfidenceScore'], a['totalReports'], a['numDistinctUsers'], a['isWhitelisted'], a['isPublic'], a['usageType']))
    print('  VirusTotal %d malicious, %d suspicious, %d harmless, %d undetected; votes %d harmless, %d malicious; owner %s; tags %s'
          % (s['malicious'], s['suspicious'], s['harmless'], s['undetected'], votes['harmless'], votes['malicious'],
             v.get('as_owner', '-'), ', '.join(v.get('tags', [])) or '-'))
u = json.load(open('urlscan.json'))
print('urlscan.io: %d scans matched; showing %d' % (u['total'], len(u['results'])))
for r in u['results']:
    same = r['task']['domain'] == r['page']['domain']
    print('  %s  ended at %s (status %s)  submitted on the same domain: %s'
          % (r['task']['time'][:19], r['page']['url'], r['page'].get('status', '-'), 'yes' if same else 'NO'))
PY
# Summarize the answers
python3 rep-read.py
```

```text
1.1.1.1
  AbuseIPDB  score 0, 349 reports from 78 users, whitelisted True, public True, usage: Content Delivery Network
  VirusTotal 1 malicious, 0 suspicious, 57 harmless, 34 undetected; votes 159 harmless, 39 malicious; owner Cloudflare, Inc.; tags suspicious-udp
203.0.113.77
  AbuseIPDB  score 0, 20 reports from 14 users, whitelisted True, public False, usage: Reserved
  VirusTotal 0 malicious, 0 suspicious, 54 harmless, 38 undetected; votes 0 harmless, 1 malicious; owner -; tags private
urlscan.io: 1938 scans matched; showing 3
  2026-12-04T01:39:58  ended at https://example.com/ (status 200)  submitted on the same domain: NO
  2026-12-04T01:35:54  ended at https://example.com/web (status 404)  submitted on the same domain: NO
  2026-12-04T01:27:39  ended at https://example.com/ (status 200)  submitted on the same domain: yes
```

These are live answers from December 3, 2026, and yours will differ.

**Reports are claims.** In the course's run, 1.1.1.1 had hundreds of abuse reports from dozens of users in 90 days, one vendor on VirusTotal called it malicious, and dozens of community votes agreed. It is a DNS resolver. Machines everywhere talk to it constantly, so it turns up in every log an inexperienced reporter searches. AbuseIPDB's own score stayed at 0 and its whitelist flag was set; its documentation says to act on the score, not on the whitelist flag or the raw report count. One engine out of ninety is not a verdict either. Read who said it and how many didn't.

**Even an impossible address has a reputation.** 203.0.113.77 is reserved and can't be routed. AbuseIPDB correctly said it isn't public and called its usage "Reserved". It still held reports from several users, and VirusTotal held a malicious vote. People report what their logs show, and logs hold forged, mistyped and example addresses. A reputation service repeats what it was told.

**A scan shows where a page ended up.** Every urlscan.io result ended on `example.com`, but where the last column says NO, the address someone submitted was on a different domain and the browser was sent on. That gap between the submitted address and the final page is the redirect chain of a phishing link, seen without your visiting anything.

So a lookup is enrichment, in the sense of [Automation and SOAR](../14_Logging_SIEM_and_security_operations/14-06_soar.md) (Lesson 14.6): context to weigh, with a date on it. It can't prove an address is safe, and a bad score can't say what the address did to you. Record which service said what and when, and let your own logs decide what happened on your network.

### Passive DNS

The first worked example's made-up counts stand for passive DNS. **Passive DNS** is a database of DNS answers that sensors have recorded over time. Florian Weimer described the technique in 2005: a sensor near a recursive resolver records the answers it receives from authoritative servers when it fills its cache, so the database keeps what names resolved to and when, not which client asked. You query a passive DNS service, never the attacker's server, so the lookup doesn't warn the attacker. The service still sees your question, so the sharing label counts here too.

An IETF draft for a common output format (draft-dulaunoy-dnsop-passive-dns-cof) puts each record on one line of JSON, with fields such as `rrname` (the name), `rrtype`, `rdata` (the answer), `time_first` and `time_last` (seconds since 1970, in UTC) and `count`, how many times it was seen. Two pivots follow:

- From an address: which names have pointed here, and when? A few new names around the incident date suggest attacker infrastructure; thousands of names suggest shared hosting.
- From a name: where has it pointed over time? Its older addresses are worth a search of older logs.

`time_first` and `time_last` are when sensors saw the answer, not when a record was created or removed, and each service's sensors see only part of the internet's DNS traffic. No record means no sensor saw an answer, not that the name never existed.

### Worked example: pivot on the incident's address

The block writes five made-up records in the common format and a script that pivots on 203.0.113.77, then on `update.northstar-cdn.example`, a made-up name. It needs no network.

**Linux**

```bash
# Make a folder for the passive DNS example and move into it
mkdir -p ~/m19lab/iocs/pdns && cd ~/m19lab/iocs/pdns
# Write pdns.ndjson: made-up passive DNS answers in the common output format, one JSON object per line
cat > pdns.ndjson <<'EOF2'
{"rrname":"update.northstar-cdn.example","rrtype":"A","rdata":"203.0.113.77","time_first":1793491200,"time_last":1794009600,"count":412}
{"rrname":"update.northstar-cdn.example","rrtype":"A","rdata":"198.51.100.61","time_first":1790812800,"time_last":1793404800,"count":95}
{"rrname":"login-northstar.example","rrtype":"A","rdata":"203.0.113.77","time_first":1793577600,"time_last":1793923200,"count":38}
{"rrname":"portal.lab.test.account-verify.example","rrtype":"A","rdata":"203.0.113.77","time_first":1793750400,"time_last":1794009600,"count":57}
{"rrname":"mail.northstar.example","rrtype":"A","rdata":"192.0.2.25","time_first":1735603200,"time_last":1794009600,"count":15000}
EOF2
# Write pivot.py: what an address resolved for, and when, with the first and last time seen as UTC dates
cat > pivot.py <<'PY'
import json, sys
from datetime import datetime, timezone
day = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d")
rows = [json.loads(line) for line in open(sys.argv[1])]
want = sys.argv[2]
print("names seen resolving to", want)
for r in sorted((r for r in rows if r["rdata"] == want), key=lambda r: r["time_first"]):
    print("  %-40s %s to %s  count %d" % (r["rrname"], day(r["time_first"]), day(r["time_last"]), r["count"]))
name = sys.argv[3]
print("history of", name)
for r in sorted((r for r in rows if r["rrname"] == name), key=lambda r: r["time_first"]):
    print("  %-15s %s to %s" % (r["rdata"], day(r["time_first"]), day(r["time_last"])))
PY
# Pivot on the incident's address, then on the update name
python3 pivot.py pdns.ndjson 203.0.113.77 update.northstar-cdn.example
```

```text
names seen resolving to 203.0.113.77
  update.northstar-cdn.example             2026-11-01 to 2026-11-07  count 412
  login-northstar.example                  2026-11-02 to 2026-11-06  count 38
  portal.lab.test.account-verify.example   2026-11-04 to 2026-11-07  count 57
history of update.northstar-cdn.example
  198.51.100.61   2026-10-01 to 2026-10-31
  203.0.113.77    2026-11-01 to 2026-11-07
```

Three names appeared on 203.0.113.77 within four days, one of them I3's lookalike domain: the address and the domain belong to the same operation, which supports blocking both. That name still resolved on November 7, while I3's `last_seen` is November 4: DNS shows that a name resolves, `last_seen` records when the attacker used it, and the lifetime starts there. The other two names, and 198.51.100.61 from October, are in no report yet. Try it Part 7 decides about each.

### Check your understanding

3. A colleague reads the 404 from the RDAP lookup for 203.0.113.77 as a clue about the attacker. Explain what you can and can't conclude.
4. Northstar pays a managed SOC vendor to watch its alerts. Why does the check stop the AMBER report from going to them, and what should Jordan do?
5. Passive DNS shows a domain from a report resolving to an address since January, together with thousands of other names. What does that suggest, and what does an empty passive DNS answer for a name prove?

## STIX and TAXII

### The problem

RSX sent its report as a document. Northstar wants to send its own sighting back in a form that RSX members' tools can load without anyone retyping it, with the TLP label and the dates attached so they travel with the data.

### A language and a transport

**Structured Threat Information Expression (STIX)** is a standard language and JSON serialization from OASIS (Organization for the Advancement of Structured Information Standards, a standards body) for threat intelligence, made of typed objects (such as indicator, campaign, attack pattern, identity and malware) linked by relationship objects. STIX 2.1 became an OASIS Standard on June 10, 2021. An indicator object carries a detection pattern in STIX's patterning language, the time it becomes valid, an optional `valid_until`, and an optional `confidence` from 0 to 100. Markings such as TLP attach to each object through `object_marking_refs`, a list of IDs of marking definitions, which are themselves STIX objects. A pattern sits in square brackets and names an object type, a property, a comparison and a value: `[ipv4-addr:value = '203.0.113.77']` matches any IPv4 address whose value is that string, and string values go in single quotes.

**Trusted Automated Exchange of Intelligence Information (TAXII)** is the companion OASIS protocol for exchanging threat intelligence over HTTPS. A client starts at a server's discovery endpoint, `/taxii2/`, which lists API roots. Each API root holds collections, which clients read from or write to in request-response fashion. An API root is a base URL that groups collections, so one server can host several independent sets, and a collection is a named set of STIX objects with its own read and write permissions. Every TAXII 2.1 request names the format it wants in an HTTP `Accept` header carrying the media type `application/taxii+json;version=2.1`; a media type is the label HTTP uses for a body's format.

One limit to know: the STIX 2.1 specification predefines TLP markings for four colors, with TLP 1.0 names (WHITE, GREEN, AMBER, RED), and the `stix2` library's built-in `TLP_AMBER` is that predefined object, so it carries TLP 1.0's AMBER. TLP 2.0's AMBER+STRICT and CLEAR are published by OASIS as separate marking definitions that use a STIX extension, and a 2023 issue on the `stix2` project shows the library rejecting one of them. This lesson uses the built-in AMBER marking, and you should check what your sharing partners' tools accept.

### Worked example: build a bundle, then read a real TAXII server

This download block fetches ATT&CK v20.0 into `~/m19lab/data`, asks MITRE's public ATT&CK TAXII 2.1 server for its discovery document and collections, and then fetches one object, T1053.005, from the Enterprise collection. It prints nothing. `H` holds the Accept header and `curl -H` sends it. The `python3 -c` line opens `collections.json`, picks the `id` of the collection titled `Enterprise ATT&CK`, and its output becomes the shell variable `ENT` for the last request.

**Linux**

```bash
# Make the shared data folder and the TAXII folder, and move into the TAXII folder
mkdir -p ~/m19lab/data ~/m19lab/iocs/taxii && cd ~/m19lab/iocs/taxii
# Download ATT&CK v20.0 (Enterprise, STIX format) into the data folder
curl -sSL -o ~/m19lab/data/enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.0.json
# Keep the TAXII 2.1 Accept header in the shell variable H
H='Accept: application/taxii+json;version=2.1'
# Ask MITRE's ATT&CK TAXII server for its discovery document (-H sends the header)
curl -sS -H "$H" -o discovery.json https://attack-taxii.mitre.org/taxii2/
# Ask for the list of collections
curl -sS -H "$H" -o collections.json https://attack-taxii.mitre.org/api/v21/collections/
# Pick the id of the collection titled Enterprise ATT&CK and keep it in ENT
ENT=$(python3 -c "import json; print([c['id'] for c in json.load(open('collections.json'))['collections'] if c['title'] == 'Enterprise ATT&CK'][0])")
# Fetch one object, T1053.005, from the Enterprise collection
curl -sS -H "$H" -o t1053-005.json "https://attack-taxii.mitre.org/api/v21/collections/$ENT/objects/attack-pattern--005a06c6-14bf-4118-afa0-ebcd8aebb0c9/"
```

The next block builds Northstar's bundle with the `stix2` library, run by the virtual environment's Python (`~/stix2-venv/bin/python3`): an identity, the campaign label, two indicators with lifetimes taken from the policy above, `indicates` relationships, and a `uses` relationship from the campaign to the real ATT&CK ID for T1053.005, all marked TLP:AMBER. IDs and times are fixed so the output repeats. Then it prints one indicator. STIX recommends random version 4 UUIDs for objects like these; `sid()` uses `uuid.uuid5` instead, which makes the same ID from the same name every time, so your IDs match the ones below. `common` holds the properties every object shares, and `**common` passes them as named arguments. `run_validator` returns a list of error messages, empty when the pattern is valid. `Bundle` wraps the objects for transport, and `serialize` turns it into JSON text. The last line prints the object at index 3 of the saved file, the I1 indicator.

**Linux**

```bash
# Make the STIX folder and move into it
mkdir -p ~/m19lab/iocs/stix && cd ~/m19lab/iocs/stix
# Write mkstix.py: builds Northstar's small STIX 2.1 bundle with the stix2 library (fixed IDs and times)
cat > mkstix.py <<'PY'
"""Build a small STIX 2.1 bundle with the stix2 library. Fixed IDs and times so the output repeats."""
import hashlib, json, uuid
import stix2
from stix2patterns.validator import run_validator
NS = uuid.UUID('6ba7b811-9dad-11d1-80b4-00c04fd430c8')
def sid(kind, name):
    return '%s--%s' % (kind, uuid.uuid5(NS, 'northstar-lab/' + name))
attack = json.load(open('../../data/enterprise-attack.json'))
t1053 = [o for o in attack['objects'] if o['type'] == 'attack-pattern' and
         any(r.get('external_id') == 'T1053.005' for r in o.get('external_references', []))][0]
T = '2026-11-09T15:00:00.000Z'
me = stix2.Identity(id=sid('identity', 'northstar'), name='Northstar (lab)', identity_class='organization',
                    created=T, modified=T)
common = dict(created_by_ref=me.id, created=T, modified=T, object_marking_refs=[stix2.TLP_AMBER])
camp = stix2.Campaign(id=sid('campaign', 'account-verify'), name='account-verify campaign (RSX label)', **common)
ind = [
    stix2.Indicator(id=sid('indicator', 'I1'), name='I1 credential replay address',
                    pattern="[ipv4-addr:value = '203.0.113.77']", pattern_type='stix',
                    valid_from='2026-11-03T00:00:00Z', valid_until='2026-12-07T00:00:00Z', confidence=75, **common),
    stix2.Indicator(id=sid('indicator', 'I3'), name='I3 lookalike portal domain',
                    pattern="[domain-name:value = 'portal.lab.test.account-verify.example']", pattern_type='stix',
                    valid_from='2026-11-03T00:00:00Z', valid_until='2027-02-02T00:00:00Z', confidence=85, **common),
]
rels = [stix2.Relationship(id=sid('relationship', i.name), source_ref=i.id, relationship_type='indicates',
                           target_ref=camp.id, **common) for i in ind]
rels.append(stix2.Relationship(id=sid('relationship', 'camp-uses-t1053'), source_ref=camp.id,
                               relationship_type='uses', target_ref=t1053['id'], **common))
bundle = stix2.Bundle(stix2.TLP_AMBER, me, camp, *ind, *rels, id=sid('bundle', 'rsx-114-northstar'))
text = bundle.serialize(pretty=True)
open('northstar-114.json', 'w').write(text)
for o in bundle.objects:
    print('%-18s %s' % (o.type, o.id))
for i in ind:
    print('pattern check %s: %s' % (i.name.split()[0], 'valid' if run_validator(i.pattern) == [] else run_validator(i.pattern)))
print('bundle sha256 %s' % hashlib.sha256(text.encode()).hexdigest()[:16])
PY
# Build the bundle with the virtual environment's Python, where stix2 is installed
~/stix2-venv/bin/python3 mkstix.py
# Print the bundle's fourth object (index 3) as indented JSON
python3 -c "import json; o = json.load(open('northstar-114.json'))['objects'][3]; print(json.dumps(o, indent=1))"
```
```text
marking-definition marking-definition--f88d31f6-486f-44da-b317-01333bde0b82
identity           identity--8140632a-008d-5b79-9c81-bd95c0862ff5
campaign           campaign--8b16c3c3-ca79-5eaa-927d-703f797dfbb7
indicator          indicator--e5f27abc-9f48-57c8-a088-856f395bc6a4
indicator          indicator--75ba1976-6345-52ad-bf4a-a1f21e85da48
relationship       relationship--abfd9e5d-feb1-5abb-89c1-b399dfb53889
relationship       relationship--2b79238b-768f-5db7-8cec-20e458ca4893
relationship       relationship--760431d3-f393-5d2d-a016-d5659bfbf1c3
pattern check I1: valid
pattern check I3: valid
bundle sha256 63e665f0507b51b1
{
 "type": "indicator",
 "spec_version": "2.1",
 "id": "indicator--e5f27abc-9f48-57c8-a088-856f395bc6a4",
 "created_by_ref": "identity--8140632a-008d-5b79-9c81-bd95c0862ff5",
 "created": "2026-11-09T15:00:00.000Z",
 "modified": "2026-11-09T15:00:00.000Z",
 "name": "I1 credential replay address",
 "pattern": "[ipv4-addr:value = '203.0.113.77']",
 "pattern_type": "stix",
 "object_marking_refs": [
  "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
 ],
 "pattern_version": "2.1",
 "valid_from": "2026-11-03T00:00:00Z",
 "valid_until": "2026-12-07T00:00:00Z",
 "confidence": 75
}
```

The library checked the objects as it built them, and the separate pattern validator accepted both patterns. The bundle includes the TLP marking object itself, so a receiver can resolve the reference.

I1's `valid_until` is December 7, 30 days after Northstar last saw it in its own log, and its `confidence` of 75 is Northstar's own rating. STIX treats the indicator as no longer valid from that moment, while `iocage.py` still blocks I1 on December 7 itself (age 30 isn't more than 30), so the two differ by a day: pick one rule and write it down.

STIX 2.1 does define how to translate other scales into this number: for the Admiralty Code's information-credibility digit it gives 1 = 90, 2 = 70, 3 = 50, 4 = 30 and 5 = 10, and 6 (truth cannot be judged) gets no number, so `confidence` is left out. The stix2 library provides `admiralty_credibility_to_value()` for it. R2, which also names I1, is graded B2, so the mapped value would be 70; Northstar set 75 without using the mapping, and a receiver that expects the mapping would read the two differently. The source-reliability letter has no mapping: STIX's confidence describes the information, not the source.

The `uses` relationship points at ATT&CK's ID, so a receiver's tools can link the campaign to everything ATT&CK already knows about scheduled tasks.

The next block reads the saved TAXII responses and compares the served object with the pinned file.

**Linux**

```bash
# Work in the TAXII folder
cd ~/m19lab/iocs/taxii
# Hash the saved TAXII answers and the pinned ATT&CK file (first 16 hex characters each)
sha256sum *.json ../../data/enterprise-attack.json | awk '{print substr($1, 1, 16), $2}'
# Write taxii-read.py: reads the saved TAXII answers and compares them with the pinned file
cat > taxii-read.py <<'PY'
"""Read saved TAXII 2.1 responses from MITRE's ATT&CK server and compare with the pinned file."""
import json
d = json.load(open('discovery.json'))
print('%s | default API root %s | %d API roots' % (d['title'], d['default'], len(d['api_roots'])))
for c in json.load(open('collections.json'))['collections']:
    print('  %-17s %s  read=%s write=%s' % (c['title'], c['id'][:30] + '...', c['can_read'], c['can_write']))
got = json.load(open('t1053-005.json'))
served = got.get('objects', [got])[0]
pinned = [o for o in json.load(open('../../data/enterprise-attack.json'))['objects'] if o['id'] == served['id']][0]
for label, o in (('TAXII object', served), ('pinned v20.0', pinned)):
    print('%-13s %s %s modified %s version %s' % (label, o['external_references'][0]['external_id'], o['name'],
          o['modified'], o.get('x_mitre_version')))
PY
# Read the TAXII answers
python3 taxii-read.py
```
```text
a7a4fa528b8f1b7d collections.json
479cfdbf3b32adb8 discovery.json
7e7d52623be388c7 t1053-005.json
2339a3c36353d5ee ../../data/enterprise-attack.json
MITRE ATT&CK TAXII 2.1 | default API root /api/v21 | 47 API roots
  ICS ATT&CK        x-mitre-collection--90c00720-6...  read=True write=False
  Enterprise ATT&CK x-mitre-collection--1f5f1533-f...  read=True write=False
  Mobile ATT&CK     x-mitre-collection--dac0d2d7-8...  read=True write=False
TAXII object  T1053.005 Scheduled Task modified 2026-05-12T15:12:00.618Z version 1.8
pinned v20.0  T1053.005 Scheduled Task modified 2026-05-12T15:12:00.618Z version 1.8
```

MITRE's server exposes 47 API roots, the default plus one per ATT&CK release (some of them betas), and three collections. All three are `read=True write=False`: anyone can pull, nobody can push. The object served over TAXII matches the pinned v20.0 file's modification date and version, so for this technique the pinned file matched what MITRE served that day.

Your hashes may differ: the server answers live, and MITRE re-publishes the file. A hash reveals a change, and comparing the objects you use shows whether it matters.

### Check your understanding

6. Explain to a colleague why the bundle carries the whole TLP marking definition object, not just its ID.
7. An RSX member sees `can_write` false on MITRE's collections. Explain what they need from RSX's own TAXII server instead.

## The Pyramid of Pain

### The problem

Which item in RSX-2026-114 matters most? The addresses are the easiest to use and the easiest for the attacker to replace.

### Ranking by the cost to the attacker

The **Pyramid of Pain** is David Bianco's model, published in March 2013 and updated in January 2014, that ranks indicator types by how much it costs an adversary when defenders detect and respond to them: hash values, IP addresses, domain names, network and host artifacts, tools, and tactics, techniques and procedures at the top. Hashes are precise but change with any edit. Addresses are basic to every connection but trivially replaced. At the top, defending against a TTP forces the attacker to learn new behavior or give up.

### Worked example: place the report on the pyramid

The script places each indicator by type, adds the report's behavior item R3 at the top using ATT&CK v20.0, and counts how many groups, software and campaigns ATT&CK records using that technique. It finds the technique by its ATT&CK ID in `external_references`, then counts the `uses` relationships that point at it, skipping any marked revoked or deprecated.

**Linux**

```bash
# Work in the indicators folder
cd ~/m19lab/iocs
# Write pyramid.py: places each indicator and behavior on the Pyramid of Pain
cat > pyramid.py <<'PY'
"""Place indicators and behaviors on Bianco's Pyramid of Pain (teaching tool)."""
import json
LEVELS = ['Hash values', 'IP addresses', 'Domain names', 'Network/host artifacts', 'Tools', 'TTPs']
BY_TYPE = {'sha256': 0, 'ipv4': 1, 'domain': 2, 'path': 3}
items = {lvl: [] for lvl in LEVELS}
for i in json.load(open('indicators.json')):
    items[LEVELS[BY_TYPE[i['type']]]].append(i['id'])
attack = json.load(open('../data/enterprise-attack.json'))['objects']
t = [o for o in attack if o['type'] == 'attack-pattern' and
     any(r.get('external_id') == 'T1053.005' for r in o.get('external_references', []))][0]
users = [r for r in attack if r['type'] == 'relationship' and r['relationship_type'] == 'uses'
         and r['target_ref'] == t['id'] and not r.get('revoked') and not r.get('x_mitre_deprecated')]
items['TTPs'].append('R3 = T1053.005 %s (%s)' % (t['name'], ', '.join(p['phase_name'] for p in t['kill_chain_phases'])))
for n, lvl in reversed(list(enumerate(LEVELS, 1))):
    print('%d %-23s %s' % (n, lvl, ', '.join(items[lvl]) or '(none)'))
print('ATT&CK v20.0: %d groups, software and campaigns are recorded using T1053.005' % len(users))
PY
# Show the pyramid
python3 pyramid.py
```
```text
6 TTPs                    R3 = T1053.005 Scheduled Task (execution, persistence, privilege-escalation)
5 Tools                   (none)
4 Network/host artifacts  I6
3 Domain names            I3
2 IP addresses            I1, I2, I4, I7, I8
1 Hash values             I5
ATT&CK v20.0: 193 groups, software and campaigns are recorded using T1053.005
```

![David Bianco's Pyramid of Pain, from the bottom: hash values, I5; IP addresses, I1, I2, I4, I7 and I8; domain names, I3; network and host artifacts, I6; tools, none; and at the top, TTPs, R3, T1053.005 Scheduled Task, used by 193 groups, software and campaigns in ATT&CK v20.0. The higher the level, the more it costs the attacker to change](assets/19-02-pyramid.svg)

Every indicator sits in the bottom four levels. So does R1, which the script leaves out: its weekly new names all sit below `account-verify.example`, so blocking that domain catches them. R3, a scheduled task that runs PowerShell every 30 minutes, is T1053.005, and ATT&CK records 193 groups, software and campaigns using it. The technique is common, so a detection for it will also see legitimate tasks. But a good detection protects against far more than one campaign. Jordan's best use of the report is to hunt for the behavior in Northstar's own data, which is [Hypothesis-driven hunting](19-03_threat-hunting.md) (Lesson 19.3).

Nothing sits at the Tools level. That's a gap, not evidence that no tools were used.

### Check your understanding

8. Explain to a manager which item in RSX-2026-114 would cost the attacker most to change if Northstar detected it reliably, and why.
9. A colleague says hash matches belong at the top of the pyramid because they're almost never false positives. Explain why they sit near the bottom.

## Common mistakes

**Blocking every indicator forever, or retiring it by its old date.** Addresses and hashes go stale quickly, so give each type a lifetime. But look for the value in every new report and in your own logs first: a new sighting starts the lifetime again.

**Blocking shared infrastructure, or your own.** An attacker's address on a cloud host or a hijacked home router is also someone else's. Alert with context instead. Check every list against your own and your partners' addresses before it reaches the firewall.

**Reading an empty lookup as evidence.** A 404 or a missing record tells you about the source, not the attacker. Check the primary source when a detail matters.

**Forwarding TLP-labeled reports by habit.** AMBER doesn't cover your vendors or your peers. Ask the source before sharing beyond the label.

**Stopping at the bottom of the pyramid.** Address lists are easy to load and easy for the attacker to change. Turn the behavior in a report into a hunt and a detection.

## Try it

This exercise takes about 40 minutes. Work in the folder each part names. The parts reuse files from the worked examples: `indicators.json`, `own.json`, `passive-dns.json` and `iocage.py` in `~/m19lab/iocs`; `tlp.json`, `share.py` and `rdap-log.txt` in `~/m19lab/iocs/osint`; and the virtual environment from "Before you start". If a file is missing, rerun that worked example's blocks in order. Parts 1 to 5 and Part 7 need no sudo or network. Part 6 runs a MISP server in Podman, needs the internet once and takes about 35 minutes more. Part 7 doesn't need Part 6.

**Part 1: Let the lifetimes run out**

Purpose: see the policy retire blocks as indicators age, without editing any data.

Do: run the indicator policy as of December 10, 2026, and note which indicators are still blocked.

**Linux**

```bash
# Work in the indicators folder
cd ~/m19lab/iocs
# Check every indicator again as of December 10
python3 iocage.py 2026-12-10
```
```text
As of 2026-12-10
I1 ipv4   203.0.113.77                            33 days  RETIRE from blocking (33 days > 30); keep for searches of older logs
I2 ipv4   203.0.113.84                            34 days  RETIRE from blocking (34 days > 30); keep for searches of older logs
I3 domain portal.lab.test.account-verify.example  36 days  BLOCK and alert
I4 ipv4   198.51.100.20                           35 days  RETIRE from blocking (35 days > 30); keep for searches of older logs
I5 sha256 753815418e0ae8a1...                     36 days  ALERT on match
I6 path   /portal/img/thumb.aspx                  33 days  ALERT on match
I7 ipv4   203.0.113.131                           73 days  RETIRE from blocking (73 days > 30); keep for searches of older logs
I8 ipv4   203.0.113.80                            34 days  STOP: own or partner address (offsite backup service), a person decides
```

Expected: the date line, then one line per indicator. Only I3 says BLOCK and alert; I1, I2, I4 and I7 retire, I5 and I6 stay on alert, and I8 still says STOP. This list knows nothing after November 9. On a real December 10 you would renew it first: the portal's log has a refused sign-in from I1 on November 12, which keeps I1 blocked until December 12. (The firewall should have stopped that request. Finding out why it didn't is a task of its own.)

If it differs: "No such file or directory" means you're not in `~/m19lab/iocs` or skipped the first worked example: rerun its two blocks. Different day counts mean you typed a different date; the script uses only the date you pass, never today's clock.

**Part 2: Relabel to AMBER+STRICT**

Purpose: see how one label change moves who may receive a report.

Do: RSX relabels its report AMBER+STRICT. Check two shares: to Northstar's SOC and IT, and to Northstar's research clients. The block writes a new plan, `shares-v2.json`, and leaves `shares.json` alone; rerunning it simply rewrites the same file.

**Linux**

```bash
# Work in the OSINT folder
cd ~/m19lab/iocs/osint
# Write shares-v2.json: the revised plan with the amber+strict label
cat > shares-v2.json <<'EOF'
[
 {"what": "RSX-2026-114 items", "label": "amber+strict", "to": "Northstar SOC and IT",          "audience": "org"},
 {"what": "RSX-2026-114 items", "label": "amber+strict", "to": "Northstar's research clients",  "audience": "client"}
]
EOF
# Check the revised plan
python3 share.py shares-v2.json
```
```text
TLP labels in the taxonomy: red amber amber+strict green white clear ex:chr unclear
OK   TLP:AMBER+STRICT RSX-2026-114 items           -> Northstar SOC and IT            
STOP TLP:AMBER+STRICT RSX-2026-114 items           -> Northstar's research clients    (ask the source first)
```

Expected: OK for Northstar SOC and IT, STOP for the research clients.

If it differs: `FileNotFoundError` for `tlp.json` means the download block didn't run here; it needs the network, so without it read the output above. An `AssertionError` means a label in your plan isn't in the taxonomy, usually a typo.

**Part 3: Catch a broken pattern**

Purpose: practice validating a STIX pattern before you publish it.

Do: a colleague wrote I1's STIX pattern without quotes. Validate the broken version and the fixed one.

**Linux**

```bash
# Work in the STIX folder
cd ~/m19lab/iocs/stix
# Validate the broken pattern, the address without quotes
~/stix2-venv/bin/python3 -c "from stix2patterns.validator import run_validator as v; print(v(\"[ipv4-addr:value = 203.0.113.77]\"))"
# Validate the fixed pattern, the address in quotes
~/stix2-venv/bin/python3 -c "from stix2patterns.validator import run_validator as v; print(v(\"[ipv4-addr:value = '203.0.113.77']\"))"
```
```text
["FAIL: Error found at line 1:24. mismatched input '.113' expecting ']'"]
[]
```

Expected: a list holding one FAIL message, then an empty list.

If it differs: "No such file or directory" for `~/stix2-venv/bin/python3` means the virtual environment isn't there: create it as in "Before you start", or read the output above. A newer stix2-patterns may word the error differently; what matters is a non-empty list for the broken pattern and an empty one for the fixed pattern.

**Part 4: Read the RDAP log**

Purpose: practice reading which registry answered each lookup, without querying anything again.

Do: print the log the download block saved, and for each line name the registry that answered and say whether the answer tells you anything about an attacker.

**Linux**

```bash
# Work in the OSINT folder
cd ~/m19lab/iocs/osint
# Show the log: each query, its HTTP status code and the final URL after redirects
cat rdap-log.txt
```
```text
ip/203.0.113.77 404 https://rdap.apnic.net/ip/203.0.113.77
ip/198.51.100.20 200 https://rdap.arin.net/registry/ip/198.51.100.20
domain/portal.lab.test.account-verify.example 404 https://rdap.org/domain/portal.lab.test.account-verify.example
domain/example.com 200 https://rdap.verisign.com/com/v1/domain/example.com
```

Expected: four lines, one per query, each with the query, the HTTP status code and the final URL after rdap.org's redirect.

If it differs: eight lines mean an older copy of the download block ran twice; rerun the current block, which starts a fresh log. If the file is missing, the download block didn't run (it needs the network); read the worked example's output, whose "from" host names come from this log. Newer answers may show different URLs or status codes.

**Part 5: Write the sharing decision**

Purpose: practice the analyst's decision, not just the check. Northstar's managed SOC vendor needs to watch for this campaign, but RSX's report is TLP:AMBER.

Do: write a note of five to eight lines to the vendor in `~/m19lab/iocs/osint/vendor-note.txt`, using any text editor. Give the note its own TLP label, say what the vendor receives now, what it doesn't receive and why, what Northstar has asked RSX, and a date when Northstar will follow up.

Expected: a note that sends only Northstar's own detections, names the AMBER rule as the reason for holding back RSX's items, and asks RSX for a specific, need-to-know permission. Compare it with the model answer below.

If it differs: if your note quotes or paraphrases any RSX item, take it out; that's the share the check stopped. If it has no date or no named request to RSX, add them, because a decision with no follow-up gets forgotten.

**Part 6: Share the indicators through a MISP server**

Purpose: everything so far kept indicators in your own files. Sharing communities such as RSX run a platform instead: **MISP**, the open-source threat intelligence sharing platform, which collects, stores and shares indicators, and feeds them to detection tools such as network IDS sensors and SIEMs. Here you run a real MISP 3.0.2 server on your own machine and put the eight indicators into it, so you can see four things: an **event** that holds the indicators with its TLP tag, MISP matching three values with an older report, the difference between a draft and a published event, and the **warning lists** that keep values like documentation addresses out of a blocklist. Nothing is shared with anyone: a real exchange adds a second organization's server and a distribution level that lets the event leave yours.

Do: this part needs the internet once, about 8 GB of free disk space (4.8 GB of container images and 2.5 GB of database), about 3 GB of free memory while it runs, and Podman, which [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5) Part 7 installs. Everything runs as your ordinary user and listens only on `127.0.0.1`. You use MISP's official container setup, the `misp-docker` project, at the commit tested here, and start its seven services (the MISP core, its modules, the web server, a MariaDB database, a Valkey cache, a mail relay, and a one-time setup step) with `podman-compose`, a free tool that reads the project's compose file and runs it with Podman. Then `share19.py`, a short Python script, talks to MISP's REST API with an API key, the way a sharing partner's tools would.

MISP's containers find each other by name on their own Podman network. The first block prints Podman's network backend. `netavark` can do that by itself. The older `cni` needs a small plugin, and only then does the block install it: that changes the system, so run it only in WSL2 or the lab guest; it asks for your sudo password and needs internet.

**Linux**

```bash
# Show Podman's network backend
podman info --format '{{.Host.NetworkBackend}}'
# Only if it is cni: install the plugin that lets containers on one Podman network find each other by name (the one sudo step)
if [ "$(podman info --format '{{.Host.NetworkBackend}}')" = cni ]; then sudo apt-get install -y golang-github-containernetworking-plugin-dnsname; fi
```
```text
netavark
```

If yours prints `cni`, apt's own messages follow.

The second block downloads and starts MISP. The first start takes several minutes while MISP builds its database and loads its taxonomies and warning lists; with the images already downloaded, the block took two to four minutes in the course's runs. `openssl rand -hex 20` makes a random 40-character API key, which the template file's `ADMIN_KEY` setting gives to the admin user. Treat it like a password: anyone with it can use the API as admin. The port settings publish the web server on `127.0.0.1` only, on ports above 1024, because WSL2 Ubuntu lets an ordinary user's containers publish only ports from 1024 up (`cat /proc/sys/net/ipv4/ip_unprivileged_port_start` prints `1024`). One line is a lab fix: the compose file mounts two temporary folders with `uid=` and `gid=` options that Podman 4.9.3 refuses (`unknown mount option "uid=101"`), so `sed` writes a copy, `lab-compose.yml`, that uses Podman's `U` option instead, which gives the folders to the container's user. Every later `podman-compose` command names that copy with `-f`.

**Linux**

```bash
# Make a virtual environment for podman-compose, which reads MISP's compose file and starts its containers with Podman
python3 -m venv ~/misp-venv
# Install the version this lesson was tested with
~/misp-venv/bin/pip install -q podman-compose==1.6.0
# Make the lab folder, get MISP's official container setup and move into it
mkdir -p ~/misplab && cd ~/misplab && git clone -q https://github.com/MISP/misp-docker.git && cd misp-docker
# Use the commit this lesson was tested with (December 25, 2026)
git checkout -q 666eac10a727027e204b8ea6de7f27ce1cb34f30
# Start from the project's template settings
cp template.env .env
# Make a random 40-character API key for the admin user, readable only by you
openssl rand -hex 20 > ~/misplab/admin.key && chmod 600 ~/misplab/admin.key
# Set the address MISP is reached at and the admin's API key (sed -i edits the file in place)
sed -i "s|^BASE_URL=.*|BASE_URL=http://localhost:8088|; s|^ADMIN_KEY=.*|ADMIN_KEY=$(cat ~/misplab/admin.key)|" .env
# Publish the web ports on 127.0.0.1 only, above 1024, and pin the image versions
cat >> .env <<'ENV'
NGINX_HTTP_PORT=127.0.0.1:8088
NGINX_HTTPS_PORT=127.0.0.1:8443
CORE_RUNNING_TAG=v3.0.2
MODULES_RUNNING_TAG=v3.1.10
ENV
# Copy the compose file for Podman 4.9, which refuses uid= and gid= on tmpfs mounts; U hands them to the container's user
sed 's/,uid=101,gid=101/,U/' docker-compose.yml > lab-compose.yml
# Download the images (about 4.8 GB the first time); the details go to pull.log
~/misp-venv/bin/podman-compose -f lab-compose.yml pull > ~/misplab/pull.log 2>&1
# Start the seven services in the background; it returns when MISP's core is healthy, a few minutes the first time
~/misp-venv/bin/podman-compose -f lab-compose.yml up -d > ~/misplab/up.log 2>&1
# Wait until MISP's API answers (at most 5 minutes more)
for i in $(seq 30); do curl -sf -o /dev/null -H "Authorization: $(cat ~/misplab/admin.key)" -H 'Accept: application/json' http://127.0.0.1:8088/servers/getVersion && break; sleep 10; done
# Ask MISP for its version with the API key and print it
curl -s -H "Authorization: $(cat ~/misplab/admin.key)" -H 'Accept: application/json' http://127.0.0.1:8088/servers/getVersion | python3 -c "import json, sys; print('MISP', json.load(sys.stdin)['version'])"
# List the running containers
podman ps --format '{{.Names}}' | grep misp
# Show that the web ports listen on 127.0.0.1 only
ss -ltn | grep -E ':(8088|8443) ' | awk '{print $4}'
```
```text
MISP 3.0.2
misp-docker_mail_1
misp-docker_redis_1
misp-docker_db_1
misp-docker_misp-modules_1
misp-docker_misp-core_1
misp-docker_misp-nginx_1
127.0.0.1:8088
127.0.0.1:8443
```

The third block writes `share19.py` and loads two events. The first stands for the older report RSX-2026-087, tagged `tlp:green`, with the three addresses it listed. The second is Northstar's incident, tagged `tlp:amber`, with all eight indicators from `~/m19lab/iocs/indicators.json`, so run the first worked example first if that file is missing. Both events have distribution 0, which MISP calls "Your organization only", so nothing would leave this server even if it were connected to others. Each value becomes an **attribute** with a MISP type (`ip-dst`, `domain`, `sha256`, and `uri` for the path) and an IDS flag, `to_ids`: whether the value should go into the exports that detection tools load.

One flag can't carry two decisions, because a firewall that blocks everything flagged would also block the shared I4. So the script runs `iocage.py` and splits its answer: `to_ids` means alert, and a tag of our own, `action:block`, goes only on values that said BLOCK. I4 is flagged without the tag. I7 (retired) and I8 (a partner's address) get neither and stay in MISP for searching. The older event's addresses get neither either: an old value reaches a tool only after today's check, through the incident event.

**Linux**

```bash
# Make the MISP folder and move into it
mkdir -p ~/m19lab/misp && cd ~/m19lab/misp
# Write share19.py: loads the indicators into MISP through its REST API and reads them back
cat > share19.py <<'PY'
"""Share the eight indicators through a local MISP server and read them back (teaching tool, made-up data)."""
import json, os, subprocess, sys, time, urllib.request
URL = 'http://127.0.0.1:8088'                                  # the lab server, on this machine only
KEY = open(os.path.expanduser('~/misplab/admin.key')).read().strip()
IOCS = os.path.expanduser('~/m19lab/iocs')
MISP_TYPE = {'ipv4': 'ip-dst', 'domain': 'domain', 'sha256': 'sha256', 'path': 'uri'}
OLD = ('203.0.113.84', '198.51.100.20', '203.0.113.131')       # the addresses in RSX-2026-087
INCIDENT = 'Northstar portal incident (made up)'
OLDER = 'RSX-2026-087 (made up)'

def call(path, body=None, fmt='application/json'):
    """POST body as JSON (GET if there is none) with the API key; return parsed JSON or text."""
    req = urllib.request.Request(URL + path, data=None if body is None else json.dumps(body).encode(),
                                 headers={'Authorization': KEY, 'Accept': fmt, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req) as r:
        text = r.read().decode()
    return json.loads(text) if fmt == 'application/json' else text

def decisions():
    """What iocage.py says on November 9: {'I1': 'BLOCK and alert', ...}."""
    out = subprocess.run([sys.executable, 'iocage.py', '2026-11-09'], cwd=IOCS, capture_output=True, text=True, check=True)
    return {line.split()[0]: line.split(' days  ')[1] for line in out.stdout.splitlines()[1:]}

def event_id(info):
    """The id MISP gave the event with this title."""
    return [e['id'] for e in call('/events/index') if e['info'] == info][0]

def feed(**filters):
    """The plain-text export a firewall or SIEM would pull, one value per line."""
    return sorted(call('/attributes/restSearch', dict(returnFormat='text', **filters), fmt='text/plain').split())

def feeds(**extra):
    """Two lists for two tools: values to alert on (to_ids) and values to block (the action tag)."""
    print('  alert feed:', feed(to_ids=1, **extra))
    print('  block feed:', feed(tags=['action:block'], **extra))

def publish(info):
    """Publish an event and wait (at most 60 seconds) until MISP's background worker has done it."""
    number = event_id(info)
    print(call('/events/publish/%s' % number, {})['message'])
    for _ in range(60):
        if call('/events/view/%s' % number)['Event']['published']:
            return
        time.sleep(1)
    sys.exit('still not published after 60 seconds')

step = sys.argv[1] if len(sys.argv) > 1 else ''
if step == 'load':
    old = call('/events/add', {'info': OLDER, 'date': '2026-09-28', 'distribution': 0,
                               'threat_level_id': 2, 'analysis': 2, 'Tag': [{'name': 'tlp:green'}]})['Event']
    for v in OLD:
        call('/attributes/add/%s' % old['id'], {'type': 'ip-dst', 'value': v, 'to_ids': False})
    ev = call('/events/add', {'info': INCIDENT, 'date': '2026-11-09', 'distribution': 0,
                              'threat_level_id': 1, 'analysis': 1, 'Tag': [{'name': 'tlp:amber'}]})['Event']
    decided = decisions()
    for i in json.load(open(IOCS + '/indicators.json')):
        d = decided[i['id']]
        body = {'type': MISP_TYPE[i['type']], 'value': i['value'], 'comment': '%s %s' % (i['id'], d.split(':')[0].split(';')[0]),
                'to_ids': d.startswith(('BLOCK', 'ALERT'))}   # every value that should raise an alert
        if d.startswith('BLOCK'):
            body['Tag'] = [{'name': 'action:block'}]          # only these may reach a blocklist
        call('/attributes/add/%s' % ev['id'], body)
    print('loaded 2 events')
elif step == 'show':
    e = call('/events/view/%s' % event_id(INCIDENT))['Event']
    print('%s | %s | published %s | distribution %s' % (e['info'], ','.join(t['name'] for t in e['Tag']),
                                                      e['published'], e['distribution']))
    for a in e['Attribute']:
        value = a['value'] if len(a['value']) <= 38 else a['value'][:16] + '...'
        print('  %-6s %-38s to_ids=%-5s %-12s %s' % (a['type'], value, a['to_ids'],
              ','.join(t['name'] for t in a.get('Tag', [])) or '-', a['comment']))
    for r in e['RelatedEvent']:
        print('correlates with: %s (%s)' % (r['Event']['info'], r['Event']['date']))
    for v in OLD:
        hits = call('/attributes/restSearch', {'value': v})['response']['Attribute']
        print('%s is in: %s' % (v, '; '.join(sorted(h['Event']['info'] for h in hits))))
elif step == 'feed':
    print('before publishing:')
    feeds()
    print('counting drafts too:')
    feeds(published=[0, 1])
elif step == 'publish':
    publish(INCIDENT)
    print('after publishing:')
    feeds()
elif step == 'careless':
    for a in call('/events/view/%s' % event_id(OLDER))['Event']['Attribute']:
        call('/attributes/edit/%s' % a['id'], {'to_ids': True})
    publish(OLDER)
    print('older event published with every flag on:')
    feeds()
elif step == 'stix':
    b = call('/events/restSearch', {'returnFormat': 'stix2', 'eventid': event_id(INCIDENT)})
    kinds = {}
    for o in b['objects']:
        kinds[o['type']] = kinds.get(o['type'], 0) + 1
    print(b['type'], ', '.join('%s %d' % k for k in sorted(kinds.items())))
    for o in b['objects']:
        if o['type'] == 'indicator':
            print('  ' + o['pattern'])
elif step == 'warn':
    for name in ('List of RFC 5735 CIDR blocks', 'List of RFC 6761 Special-Use Domain Names'):
        print(call('/warninglists/toggleEnable', {'name': name, 'enabled': True})['success'])   # MISP's message
    values = [i['value'] for i in json.load(open(IOCS + '/indicators.json'))]
    hits = call('/warninglists/checkValue', values)
    for v in values:
        names = [w['name'] for w in hits.get(v, [])]          # the lists this value is on
        print('%-38s %s' % (v[:38], '; '.join(names) or 'no warning list'))
    print('with warning lists enforced:')
    feeds(enforceWarninglist=True)
else:
    sys.exit('usage: share19.py load | show | feed | publish | stix | careless | warn')
PY
# Load two events: the older RSX report and the incident with all eight indicators
python3 share19.py load
# Show the incident event as MISP stored it, and what MISP correlated it with
python3 share19.py show
```
```text
loaded 2 events
Northstar portal incident (made up) | tlp:amber | published False | distribution 0
  ip-dst 203.0.113.77                           to_ids=True  action:block I1 BLOCK and alert
  ip-dst 203.0.113.84                           to_ids=True  action:block I2 BLOCK and alert
  domain portal.lab.test.account-verify.example to_ids=True  action:block I3 BLOCK and alert
  ip-dst 198.51.100.20                          to_ids=True  -            I4 ALERT ONLY
  sha256 753815418e0ae8a1...                    to_ids=True  -            I5 ALERT on match
  uri    /portal/img/thumb.aspx                 to_ids=True  -            I6 ALERT on match
  ip-dst 203.0.113.131                          to_ids=False -            I7 RETIRE from blocking (42 days > 30)
  ip-dst 203.0.113.80                           to_ids=False -            I8 STOP
correlates with: RSX-2026-087 (made up) (2026-09-28)
203.0.113.84 is in: Northstar portal incident (made up); RSX-2026-087 (made up)
198.51.100.20 is in: Northstar portal incident (made up); RSX-2026-087 (made up)
203.0.113.131 is in: Northstar portal incident (made up); RSX-2026-087 (made up)
```

How `share19.py` works: `call()` sends each request to `http://127.0.0.1:8088` with the key in the `Authorization` header, as JSON (a POST when there's a body, a GET when there isn't), and reads the answer as JSON, or as plain text for the text export. `load` uses `/events/add` and `/attributes/add/<event id>`; `show` reads the event back with `/events/view/<id>`, whose `RelatedEvent` list is MISP's **correlation**: other events that share a value with this one. It matches equal values and can't see that Northstar copied I7 from that report: like the circular reporting in [Intelligence that drives decisions](19-01_threat-intelligence.md) (Lesson 19.1), that match is no second source. For I2 and I4 the newer report has a sighting of its own, so there the link is real. `decisions()` runs `iocage.py` and reads its lines. `feed()` asks `/attributes/restSearch` for the text export, one value per line, the kind of list a tool pulls on a schedule. The SIEM's alert feed asks for `to_ids`, the firewall's block feed for the tag `action:block`.

The fourth block asks for both feeds before and after publishing, then exports the event as STIX 2.1, the format from the worked example above. Its last step shows a common mistake: someone publishes the older report with every flag on.

**Linux**

```bash
# Work in the MISP folder
cd ~/m19lab/misp
# Ask for both feeds while the event is still a draft, and again counting drafts
python3 share19.py feed
# Publish the incident event, then ask for both feeds again
python3 share19.py publish
# Export the published event as a STIX 2.1 bundle and count its objects by type
python3 share19.py stix
# Publish the older report with the flag on for every address, and ask for both feeds once more
python3 share19.py careless
```
```text
before publishing:
  alert feed: []
  block feed: []
counting drafts too:
  alert feed: ['/portal/img/thumb.aspx', '198.51.100.20', '203.0.113.77', '203.0.113.84', '753815418e0ae8a1757235581eec20d67f33a034a568da22eead47ebc7169086', 'portal.lab.test.account-verify.example']
  block feed: ['203.0.113.77', '203.0.113.84', 'portal.lab.test.account-verify.example']
Job queued
after publishing:
  alert feed: ['/portal/img/thumb.aspx', '198.51.100.20', '203.0.113.77', '203.0.113.84', '753815418e0ae8a1757235581eec20d67f33a034a568da22eead47ebc7169086', 'portal.lab.test.account-verify.example']
  block feed: ['203.0.113.77', '203.0.113.84', 'portal.lab.test.account-verify.example']
bundle domain-name 1, file 1, identity 1, indicator 6, ipv4-addr 5, marking-definition 1, network-traffic 5, observed-data 8, relationship 6, report 1, url 1
  [network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '203.0.113.77']
  [network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '203.0.113.84']
  [domain-name:value = 'portal.lab.test.account-verify.example']
  [network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '198.51.100.20']
  [file:hashes.'SHA-256' = '753815418e0ae8a1757235581eec20d67f33a034a568da22eead47ebc7169086']
  [url:value = '/portal/img/thumb.aspx']
Job queued
older event published with every flag on:
  alert feed: ['/portal/img/thumb.aspx', '198.51.100.20', '203.0.113.131', '203.0.113.77', '203.0.113.84', '753815418e0ae8a1757235581eec20d67f33a034a568da22eead47ebc7169086', 'portal.lab.test.account-verify.example']
  block feed: ['203.0.113.77', '203.0.113.84', 'portal.lab.test.account-verify.example']
```

The fifth block turns on two of MISP's warning lists. A warning list is a list of values that are known not to be attacker infrastructure, or not real at all, such as public DNS resolvers, cloud ranges and reserved addresses. MISP 3.0.2 listed 234 of them in this run, and only the two that the block turns on were on. "List of RFC 5735 CIDR blocks" holds special-use IPv4 ranges, which include the three documentation ranges from RFC 5737, and "List of RFC 6761 Special-Use Domain Names" holds names such as `.example`. `/warninglists/checkValue` says which list each value is on, and `enforceWarninglist` drops listed values from an export.

**Linux**

```bash
# Work in the MISP folder
cd ~/m19lab/misp
# Turn on two of MISP's warning lists, check the eight values against them, and ask for the feeds with them enforced
python3 share19.py warn
```
```text
1 warninglist(s) enabled
1 warninglist(s) enabled
203.0.113.77                           List of RFC 5735 CIDR blocks
203.0.113.84                           List of RFC 5735 CIDR blocks
portal.lab.test.account-verify.example List of RFC 6761 Special-Use Domain Names
198.51.100.20                          List of RFC 5735 CIDR blocks
753815418e0ae8a1757235581eec20d67f33a0 no warning list
/portal/img/thumb.aspx                 no warning list
203.0.113.131                          List of RFC 5735 CIDR blocks
203.0.113.80                           List of RFC 5735 CIDR blocks
with warning lists enforced:
  alert feed: ['/portal/img/thumb.aspx', '753815418e0ae8a1757235581eec20d67f33a034a568da22eead47ebc7169086']
  block feed: []
```

Expected:

- MISP 3.0.2 answers on `127.0.0.1:8088` and `127.0.0.1:8443` only.
- The incident event has eight attributes: I1, I2 and I3 with `action:block`, I4, I5 and I6 with the flag alone, I7 and I8 with neither. It correlates with RSX-2026-087 through I2, I4 and I7.
- Both feeds are empty while the event is a draft. Once it's published, the alert feed holds six values and the block feed three. The shared I4 is in the first and never in the second.
- The STIX bundle has 6 indicators and 8 observed-data objects.
- After the careless step the retired I7 (203.0.113.131) is back in the alert feed. The block feed hasn't changed, because nobody decided to block I7.
- With the warning lists on, every lab address and the `.example` domain is flagged, which leaves the hash and the path in the alert feed and nothing in the block feed.

To see the same event in MISP's web interface, open `http://localhost:8088` in your Windows browser and sign in with the `misp-docker` README's default account, `admin@admin.test` with the password `admin`; if MISP asks you to choose a new password, do.

If you set MISP up from an earlier copy of this lesson, you run 3.0.0. 3.0.2 fixes a flaw that let a crafted link run a script in your signed-in browser. To keep your events, update with the block on the setup page [MISP](../../Reference_Library/Lab_Setup/34_misp.md). To do this part, start with an empty database instead, because the events of the older `share19.py` have no block tag and the block feed would stay empty: run `down -v` as below, delete the folder with `podman unshare rm -rf ~/misplab` (some files belong to the containers' users, so plain `rm` refuses), then run the second block again.

Leave MISP running if you'll come back to it the same day. To stop it, run `cd ~/misplab/misp-docker && ~/misp-venv/bin/podman-compose -f lab-compose.yml down`, which keeps the database; to start it again later, run the same command with `up -d` in place of `down`. To remove the lab and free the disk space, add `-v` to `down` (it deletes the database), then remove the images with `podman rmi` and the folder with `podman unshare rm -rf ~/misplab`, because plain `rm` refuses the files that belong to the containers' users.

If it differs: `Unknown server host 'db'` in `podman logs misp-docker_misp-core_1` means the containers can't find each other by name. If the first block prints `cni`, the plugin is missing: run that block again, then `down` and the second block's last five commands again. `unknown mount option "uid=101"` in `~/misplab/up.log` means a command used `docker-compose.yml` instead of `lab-compose.yml`. If the version line is missing and `curl` printed nothing, MISP isn't up yet: `podman logs --tail 5 misp-docker_misp-core_1` ends with "MISP is now live" when it is; wait and run the version line again. `address already in use` means another program has port 8088 or 8443 (`ss -ltnp | grep -E ':(8088|8443) '` names it). `HTTP Error 403` from `share19.py` means MISP refused the key: compare `cat ~/misplab/admin.key` with the `ADMIN_KEY=` line in `~/misplab/misp-docker/.env`. Running `load` twice adds two more events, and `show` then lists more correlations; the feeds are the same. `still not published` means MISP's background worker is busy: wait a minute and run the step again. A `git clone` error that `misp-docker` already exists means you ran the second block before: `cd ~/misplab/misp-docker` and run only its last five commands.

**Part 7: Check the new names and search the logs**

Purpose: an indicator is a value that points to malicious activity when it appears in your data, so look in the data. And a pivot isn't finished until every new name has a decision.

Do: first decide about four candidates that are on no list yet, and write down for each what shows it and whether you block, alert or only search: `account-verify.example`, `login-northstar.example`, `update.northstar-cdn.example` and `198.51.100.61`. Then run the block. It writes copies of the two logs from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2), keeps the candidates in a file of their own, and searches both logs for the eight indicators and the four candidates. For each hit, note the time, the account or computer, and your next step. For the values without a hit, write down which days you can speak about.

**Linux**

```bash
# Make the search folder and move into it
mkdir -p ~/m19lab/iocs/search && cd ~/m19lab/iocs/search
# Write proxy.csv: a copy of the proxy log from Lesson 16.2
cat > proxy.csv <<'EOF'
time,src_ip,dest_host,method,bytes
2026-11-03T08:43:51Z,10.20.30.41,portal.lab.test.account-verify.example,GET,5120
2026-11-03T08:44:19Z,10.20.30.41,portal.lab.test.account-verify.example,POST,880
2026-11-03T08:47:02Z,10.20.30.43,intranet.lab.test,GET,20480
2026-11-03T11:20:33Z,10.20.30.41,portal.lab.test.account-verify.example,GET,5120
2026-11-03T11:20:58Z,10.20.30.41,portal.lab.test.account-verify.example,POST,912
EOF
# Write signins.csv: a copy of the sign-in log from Lesson 16.2
cat > signins.csv <<'EOF'
time,user,src_ip,result,app
2026-11-03T08:02:10Z,mpatel,10.20.30.41,success,portal
2026-11-03T08:05:44Z,tgray,10.20.30.43,success,portal
2026-11-03T09:12:05Z,mpatel,203.0.113.77,success,portal
2026-11-03T11:41:30Z,tgray,203.0.113.77,success,portal
EOF
# Write candidates.json: the new names and the older address, kept apart from the eight indicators
cat > candidates.json <<'EOF'
["account-verify.example", "login-northstar.example", "update.northstar-cdn.example", "198.51.100.61"]
EOF
# Write search.py: looks for every indicator and candidate in both logs and says which days each log covers
cat > search.py <<'PY'
"""Search two logs for indicators and candidates (teaching tool, made-up data)."""
import csv, json
names = {i['value']: i['id'] for i in json.load(open('../indicators.json'))}
names.update({c: 'new' for c in json.load(open('candidates.json'))})
LOGS = {'proxy.csv': ('dest_host', 'src_ip', 'method'), 'signins.csv': ('src_ip', 'user', 'result')}
for log, (field, who, what) in LOGS.items():
    rows = list(csv.DictReader(open(log)))
    print('%s: %d lines, %s to %s' % (log, len(rows), rows[0]['time'], rows[-1]['time']))
    for value, label in names.items():
        for r in rows:
            if r[field] == value or r[field].endswith('.' + value):   # the name itself or any name below it
                print('  HIT %-3s %-38s %s %s %s' % (label, value, r['time'], r[who], r[what]))
PY
# Search both logs
python3 search.py
# Ask passive DNS which names used the older address
python3 ../pdns/pivot.py ../pdns/pdns.ndjson 198.51.100.61 update.northstar-cdn.example
```
```text
proxy.csv: 5 lines, 2026-11-03T08:43:51Z to 2026-11-03T11:20:58Z
  HIT I3  portal.lab.test.account-verify.example 2026-11-03T08:43:51Z 10.20.30.41 GET
  HIT I3  portal.lab.test.account-verify.example 2026-11-03T08:44:19Z 10.20.30.41 POST
  HIT I3  portal.lab.test.account-verify.example 2026-11-03T11:20:33Z 10.20.30.41 GET
  HIT I3  portal.lab.test.account-verify.example 2026-11-03T11:20:58Z 10.20.30.41 POST
  HIT new account-verify.example                 2026-11-03T08:43:51Z 10.20.30.41 GET
  HIT new account-verify.example                 2026-11-03T08:44:19Z 10.20.30.41 POST
  HIT new account-verify.example                 2026-11-03T11:20:33Z 10.20.30.41 GET
  HIT new account-verify.example                 2026-11-03T11:20:58Z 10.20.30.41 POST
signins.csv: 4 lines, 2026-11-03T08:02:10Z to 2026-11-03T11:41:30Z
  HIT I1  203.0.113.77                           2026-11-03T09:12:05Z mpatel success
  HIT I1  203.0.113.77                           2026-11-03T11:41:30Z tgray success
names seen resolving to 198.51.100.61
  update.northstar-cdn.example             2026-10-01 to 2026-10-31  count 95
history of update.northstar-cdn.example
  198.51.100.61   2026-10-01 to 2026-10-31
  203.0.113.77    2026-11-01 to 2026-11-07
```

Expected: four hits for I3 in the proxy log, the same four lines again for its parent domain, two sign-ins from I1, and one name that used 198.51.100.61 in October. No line for I2, I4 to I8 or the three other candidates.

If it differs: `No such file or directory` for `../indicators.json` or `../pdns/pivot.py` means a worked example hasn't run yet: run the first one and the passive DNS one, then this block again.

## Summary

- An IOC is an observable value that points to malicious activity. Renew what you hold from every new report and your own logs, give each type a lifetime, then retire it from blocking but keep it for searching older logs.
- Indicators on shared infrastructure can be true and still unsafe to block. Alert with context instead. If an address is your own or a partner's, stop and let a person ask.
- Passive DNS shows which names an address served and where a name pointed, from what sensors saw. Pivot both ways, and read an empty answer as no data.
- OSINT sources such as RDAP are useful and imperfect. An empty answer isn't evidence, and records can disagree with their own primary sources.
- Reputation services repeat what contributors reported. Read the score, who reported and how many didn't, never send them sensitive data or a value whose sharing label forbids it, and let your own logs decide.
- TLP 2.0 labels limit who may receive information. AMBER covers your organization and its clients, not vendors or peers.
- STIX describes intelligence as typed, linked, marked objects. TAXII moves it over HTTPS through discovery, API roots and collections. A sharing platform such as MISP stores indicators in TLP-tagged events with an IDS flag, correlates values across reports, feeds detection tools only from published events, and uses warning lists to keep known non-attacker values out.
- The Pyramid of Pain ranks indicators by the cost to the attacker. Behavior at the top is worth the most and needs the most care.

### Key terms

- **Indicator of compromise (IOC):** An observable value, such as an IP address, domain, URL, file hash or path, that points to malicious activity when it appears in your data.
- **Indicator lifetime:** The period after an indicator was last seen during which it's still used for automatic blocking or alerting.
- **Shared infrastructure:** An address, domain or service used by many unrelated parties at once, so an indicator on it may also match legitimate activity.
- **Open-source intelligence (OSINT):** Intelligence produced from publicly available information, such as registration records, certificate logs, DNS and published reports.
- **Registration Data Access Protocol (RDAP):** The structured, JSON-based replacement for WHOIS, used to look up who registered an IP range, domain or autonomous system number.
- **Passive DNS:** A database of DNS answers recorded by sensors over time, showing which names resolved to which answers and when, without recording who asked.
- **Reputation service:** A service that collects reports, scan results and verdicts about addresses, domains, URLs and file hashes from many contributors, and answers lookups about them.
- **Traffic Light Protocol (TLP):** FIRST's labels (RED, AMBER, AMBER+STRICT, GREEN, CLEAR) that tell recipients how far they may share information.
- **Structured Threat Information Expression (STIX):** An OASIS standard language and JSON format for threat intelligence, built from typed objects linked by relationships.
- **Trusted Automated Exchange of Intelligence Information (TAXII):** An OASIS protocol for exchanging threat intelligence over HTTPS through API roots and collections.
- **Pyramid of Pain:** David Bianco's ranking of indicator types by how much it costs an adversary when defenders detect and respond to them, from hash values up to TTPs.

## Check your answers

1. **The past doesn't expire.** I7 is too old to block, but if Northstar's September logs contain it, that's evidence of earlier activity. Keeping it for searches is free; blocking it isn't. I2 came from the same old report, but the new report saw it on November 6, so its age counts from that day.
2. **The address is shared.** 4,211 domains resolve to it, so a block would break unrelated sites for Northstar's users. It stays an alert, and an analyst reviews each hit with that context.
3. **Nothing.** The 404 says APNIC has no record, which here is because the address is reserved for documentation. For a real address, a missing record could mean a lookup error, a registry gap or a privacy policy, and none of those is evidence about the attacker.
4. **A provider isn't the organization or its client.** TLP:AMBER allows Northstar and Northstar's clients; the vendor is neither. Jordan should ask RSX for permission to share with the vendor, or give the vendor only Northstar's own detections without the report's content.
5. **A shared host, so alert rather than block the address.** Thousands of names on one address over months look like shared hosting, as with I4. An empty answer proves only that the service's sensors saw no answer for the name; it may still exist.
6. **So receivers can resolve it.** A reference to a marking the receiver doesn't have tells them nothing. Including the object makes the TLP rule part of the data rather than something they must look up.
7. **A collection they're allowed to write to.** Sharing needs a server that accepts posts from members, with its own access control. MITRE's server is read-only because it only publishes ATT&CK.
8. **R3, the scheduled-task behavior.** It's at the TTP level. If Northstar can detect that behavior, the attacker has to change how they persist, not just change an address or recompile a script.
9. **It's trivial to change.** Any edit to the file changes the hash completely, so a hash catches only that exact file. Precision is high, but the cost to the attacker of evading it is almost nothing.

**Try it answers.**

1. The real run printed `I3 domain portal.lab.test.account-verify.example  36 days  BLOCK and alert`, and retire lines for I1, I2, I4 and I7. **Only the domain is still blocked.** Every address in this list is past its 30-day lifetime, I8 included, but the owner check comes before the age check, so I8 still waits for a person. Each block needs an expiry, because addresses are the first thing an attacker changes. But renew before you retire: with the portal log's refused sign-in of November 12 added, I1 would be 28 days old and still blocked.
2. The real run printed `OK   TLP:AMBER+STRICT RSX-2026-114 items           -> Northstar SOC and IT` and `STOP TLP:AMBER+STRICT RSX-2026-114 items           -> Northstar's research clients    (ask the source first)`. **STRICT removes clients.** Plain AMBER would have allowed the second share.
3. The real run printed `["FAIL: Error found at line 1:24. mismatched input '.113' expecting ']'"]` and then `[]`. **String values need quotes.** An empty list means no errors. A broken pattern in a shared bundle fails on every receiver's side, so validate before you publish.
4. In the captured run, the answers came from rdap.apnic.net (203.0.113.77, 404), rdap.arin.net (198.51.100.20, 200), rdap.org itself (the `.example` domain, 404) and rdap.verisign.com (example.com, 200). **None of them says anything about an attacker.** Two are documentation addresses and two are reserved domains; the 404s describe the registries, not the attacker.
5. A model note: "TLP:AMBER (Northstar's label). To: managed SOC vendor. From: Jordan, Northstar SOC. You'll receive Northstar's own alerts for I1 (203.0.113.77, block expires December 7, 2026) and I3 (the lookalike domain, block expires February 2, 2027), from Northstar's own incident. You won't receive RSX-2026-114 or its items: RSX labeled them TLP:AMBER, which covers Northstar and its clients, not providers. We've asked RSX for permission to share items R2 and R4 with you, need-to-know, for monitoring Northstar only, and we'll forward nothing unless RSX agrees in writing. Jordan will follow up with RSX on November 16, 2026." **Own data out, RSX data held, a request with a date.** AMBER on Northstar's own note lets the vendor share it inside its company and with its clients, only with people who need to know, so that they can protect themselves. If Northstar wants the note to stay inside the vendor, the right label is AMBER+STRICT.

6. The real run printed `correlates with: RSX-2026-087 (made up) (2026-09-28)`, two empty feeds before publishing, then six values to alert on and three to block. With the warning lists on, only the path and the hash were left to alert on, and nothing to block.

    **MISP did jobs the earlier parts did by hand.**

    - It matched I2, I4 and I7 with RSX-2026-087. MISP compares values and can't see that Northstar copied them from that report, so the match is no second source. When a value from your own incident matches an old report nobody had compared, the same feature gives you a new lead.
    - Each decision reached the tool that acts on it. The alert feed holds I4, so someone watches the shared address, and the block feed leaves it out. I7 and I8 stayed in MISP for searches of older logs and reached no feed and no STIX indicator (they became observed-data only, so the bundle has 8 observed-data objects and 6 indicators).
    - The careless step shows what keeps a blocklist clean. An old report published with every flag on put the retired I7 back in the alert feed. It stayed out of the block feed because that feed asks for the tag, and here only Northstar sets tags. On a server connected to others, a partner's event can bring the same tag along. There, make the tag local, and let the block feed read only your own organization's events.
    - And nothing left at all while the event was a draft: publishing is the step that releases an event to the tools that consume it, so a half-finished event can't leak into a blocklist.
    - The warning lists flagged every lab address and the `.example` domain, which is right, because they're documentation values that should never be blocked; on a real server the same lists catch the common mistake of sharing a public DNS resolver or a cloud provider's range as an indicator.

    Two mapping details are worth knowing before you rely on an export: the path I6, stored as a MISP `uri`, became a STIX `url` object with just the path in it, and the published event became a STIX `report` (in a trial run before publishing, the same export used a `grouping` object instead).

7. The real run printed four proxy hits for I3 and two sign-ins from I1, `mpatel` at 09:12:05 and `tgray` at 11:41:30.

    **Hits name people and computers.** Two accounts were used from the attacker's address: treat both as stolen and follow [Containment](../16_Incident_response/16-03_containment.md) (Lesson 16.3), which Northstar did on November 4, except that `tgray`'s sessions were missed until the next day. The proxy lines all show 10.20.30.41, but that address belonged to ws21 at 08:43 and to ws09 at 11:20, so ask the DHCP leases before you name a computer. Both machines sent something to the lookalike page.

    **A miss speaks only for the days and the fields the log has.** These two files hold a few hours of November 3. And a miss speaks only for the fields a log has. This proxy log holds host names, so an address can't show up in it, and neither log has a field for a hash or a path. Search the firewall log for addresses and the endpoint and web server logs for I5 and I6. The two files don't show the sign-in as `bcole` on November 4, and no hit for I2 or I7 says nothing about September. 198.51.100.61 was in use in October, and no October log exists in this course: the proxy keeps seven days. Write that down as a gap, and ask how long the firewall and DNS logs reach back.

    | Candidate | What shows it | Decision |
    | --- | --- | --- |
    | `account-verify.example` | Item R1, the sender of the mail in [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5), and I3 is a name in it | Block the domain with every name below it, alert, search |
    | `login-northstar.example` | On the attacker's address November 2 to 6, and it imitates a Northstar sign-in | Block, alert, search |
    | `update.northstar-cdn.example` | On the attacker's address November 1 to 7 | Block, alert, search |
    | `198.51.100.61` | Held that update name in October; nothing else is known | Alert and search, no block: you don't know who else uses it |

    Before the three blocks, check each name against your own and your partners' names, as you did with the addresses: ask Joe, who runs the systems, whether Northstar or a supplier ever registered it. Keep the candidates apart from the eight indicators until that is done.

## Sources and further reading

Sources and facts checked as of November 6, 2026.

- Microsoft Threat Intelligence, [Volt Typhoon targets US critical infrastructure with living-off-the-land techniques](https://www.microsoft.com/en-us/security/blog/2023/05/24/volt-typhoon-targets-us-critical-infrastructure-with-living-off-the-land-techniques/) (May 24, 2023): rare malware use, built-in tools and valid accounts, traffic through compromised SOHO network equipment, and the need for behavioral monitoring.
- David Bianco, [The Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html) (March 1, 2013, updated January 17, 2014): the six levels and the argument for responding at the TTP level.
- IETF, [RFC 5737, IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737) (January 2010): TEST-NET-1, -2 and -3, and that they shouldn't appear on the public internet.
- RDAP.org, [About](https://about.rdap.org/) (accessed November 6, 2026): the bootstrap redirect service, its 404 behavior, its operator, and the RDAP RFCs 7480, 7481, 9082, 9083 and 9224.
- ICANN, [ICANN Update: Launching RDAP; Sunsetting WHOIS](https://www.icann.org/en/announcements/details/icann-update-launching-rdap-sunsetting-whois-27-01-2025-en) (January 27, 2025): RDAP the definitive source for gTLD registration data from January 28, 2025.
- AbuseIPDB, [API documentation](https://docs.abuseipdb.com/) (accessed December 3, 2026): the `check` endpoint, the `Key` header, `maxAgeInDays` (default 30, at most 365), the response fields, acting on `abuseConfidenceScore` rather than `isWhitelisted`, and 1,000 checks a day on the standard plan.
- VirusTotal, [Get an IP address report](https://docs.virustotal.com/reference/ip-info) (accessed December 3, 2026): the endpoint, the `x-apikey` header, and the caution that queried indicators are added to VirusTotal's dataset and that sensitive, confidential or personal ones don't belong there (read again January 1, 2027); [Public vs Premium API](https://docs.virustotal.com/reference/public-vs-premium-api) (accessed December 3, 2026): 4 requests a minute, 500 a day, no commercial use.
- urlscan.io, [API introduction](https://docs.urlscan.io/pages/api-intro) (accessed December 3, 2026): searching existing scans, and minor quotas for unauthenticated users. The search endpoint, its `page.domain:` query and its per-address quota headers were read from the service's own answers on December 3, 2026.
- IBM Support, [QRadar: X-Force API subscription changes](https://www.ibm.com/support/pages/node/7233123) (modified October 22, 2026; accessed December 3, 2026): free X-Force Exchange API keys no longer have API access.
- FIRST, [Traffic Light Protocol (TLP)](https://www.first.org/tlp/) (TLP 2.0, authoritative from August 2022): label definitions, labeling rules, and what TLP is not.
- MISP Project, [misp-taxonomies](https://github.com/MISP/misp-taxonomies): the `tlp` machine tags (downloaded November 6, 2026).
- OASIS, [STIX Version 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html) and [TAXII Version 2.1](https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html) (OASIS Standards, June 10, 2021): confidence range, indicator relationships, discovery, API roots, collections and the TAXII media type. OASIS CTI TC, [Introduction to STIX](https://oasis-open.github.io/cti-documentation/stix/intro): the object types.
- OASIS, [cti-python-stix2 issue 569](https://github.com/oasis-open/cti-python-stix2/issues/569) (June 29, 2023): `stix2` rejecting a TLP 2.0 marking definition, and where the TLP 2.0 definitions are published. OASIS, [cti-python-stix2 confidence scales](https://github.com/oasis-open/cti-python-stix2/blob/master/stix2/confidence/scales.py): `admiralty_credibility_to_value()` and the Admiralty credibility mapping.
- MITRE, [attack-stix-data](https://github.com/mitre-attack/attack-stix-data) (ATT&CK v20.0 bundle, downloaded November 6, 2026) and the ATT&CK TAXII 2.1 server at `https://attack-taxii.mitre.org/taxii2/` (responses saved November 6, 2026).
- MITRE ATT&CK, [Versions of ATT&CK](https://attack.mitre.org/resources/versions/) (checked November 8, 2026), and the [index of attack-stix-data](https://github.com/mitre-attack/attack-stix-data/blob/master/index.json) (read January 1, 2027): v20.0 is dated October 13, v20.1 November 5 and v20.2 December 23, 2026.
- MWR InfoSecurity with CPNI and CERT-UK, [Threat Intelligence: Collecting, Analysing, Evaluating](https://nsarchive.gwu.edu/media/17212/ocr) (2015, text copy of the National Security Archive): technical intelligence's short lifetime.
- IETF, [Passive DNS: Common Output Format](https://datatracker.ietf.org/doc/html/draft-dulaunoy-dnsop-passive-dns-cof) (draft-dulaunoy-dnsop-passive-dns-cof, an Internet-Draft, not a standard; read December 10, 2026): Florian Weimer's 2005 description, sensors recording cache-fill answers without client addresses, the fields `rrname`, `rrtype`, `rdata`, `time_first`, `time_last` and `count`, one JSON object per line, and the limits of what sensors see.
- MISP Project, [MISP README](https://github.com/MISP/MISP/blob/v3.0.0/README.md) (tag v3.0.0, read December 13, 2026): what MISP is and that it feeds NIDS, log analysis tools and SIEMs; AGPL-3.0 license. [MISP OpenAPI specification](https://github.com/MISP/MISP/blob/v3.0.0/app/webroot/doc/openapi.yaml) (same tag): `/events/add`, `/attributes/add`, `/events/view`, `/events/publish`, `/attributes/restSearch` and `/events/restSearch` with their return formats, the `Authorization` key header, `/warninglists/toggleEnable` and `/warninglists/checkValue`, `enforceWarninglist`, and the distribution levels (0, your organization only). PyMISP, [describeTypes.json](https://github.com/MISP/PyMISP/blob/main/pymisp/data/describeTypes.json): the default category and IDS flag of the `ip-dst`, `domain`, `sha256` and `uri` types.
- MISP Project, [misp-docker](https://github.com/MISP/misp-docker) (commit 666eac1, December 25, 2026; GPL-3.0): the README's prerequisites (Podman 4.9 or later with Podman Compose), copying `template.env` to `.env`, `pull` and `up`, the default account `admin@admin.test` with password `admin`, `ADMIN_KEY`, `BASE_URL`, the port and image tag settings, the versions MISP 3.0.2 and misp-modules 3.1.10 in `template.env`, and the `docker-compose.yml` with the `misp-nginx` tmpfs options. podman-compose, [PyPI](https://pypi.org/project/podman-compose/) (version 1.6.0). Ubuntu, packages `golang-github-containers-common` (recommends `netavark`) and `golang-github-containernetworking-plugin-dnsname` (read with `apt-cache`, January 1, 2027).
- MISP Project, release notes of [3.0.1](https://github.com/MISP/MISP/releases/tag/v3.0.1) (December 18, 2026: security fixes to sign-in, permissions and exports) and [3.0.2](https://github.com/MISP/MISP/releases/tag/v3.0.2) (December 24, 2026: a reflected cross-site scripting flaw in the page layout of 3.0.0 and 3.0.1), read January 1, 2027.
- Part 6 was run as root on January 2, 2027 on Ubuntu 24.04 (Podman 4.9.3 with netavark, podman-compose 1.6.0, MISP 3.0.2, misp-modules 3.1.10) in a cloud machine: all printed outputs, the two to four minutes, the 234 warning lists and the STIX mapping come from that run. The missing name resolution with the `cni` backend comes from a run with MISP 3.0.0 on the course's test PC (WSL2 Ubuntu 24.04.5, December 13, 2026), and so do the memory and disk figures, which the new run confirmed.

---

Previous: [Intelligence that drives decisions](19-01_threat-intelligence.md) (Lesson 19.1)

[Module 19 overview](00_Module_overview.md)

Next: [Hypothesis-driven hunting](19-03_threat-hunting.md) (Lesson 19.3)
