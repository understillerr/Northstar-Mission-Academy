# Lesson 12.10: Threat actors and vectors

Module 12: Threats, attacks and threat modeling · about 95 minutes · status: reviewed · facts checked 2026-11-28

## Why this matters

Two groups in MITRE ATT&CK show why "who is attacking, and why" changes a defender's job. Scattered Spider is described there as a native English-speaking cybercriminal group, active since at least 2022, that relies heavily on social engineering: it impersonates IT and help-desk staff to get in, bypasses multi-factor authentication and has used ransomware for financial gain. Volt Typhoon is described as a People's Republic of China state-sponsored actor, active since at least 2021, that targets critical infrastructure in the US and its territories. Its pattern of behavior has been assessed as pre-positioning for possible destructive or disruptive attacks on operational technology, and it emphasizes stealth: living-off-the-land binaries, stolen credentials and compromised small-office routers.

Both groups use ordinary entry techniques that earlier lessons in this module taught. What differs is the goal. Scattered Spider's goal is payment, and ransomware announces itself; Volt Typhoon's is to stay hidden until it's needed. The first calls for fast detection of ransomware precursors; the second calls for hunting for valid accounts doing odd things on systems nobody watches.

This lesson fills in the parts of the threat picture the earlier lessons in Module 12 didn't name: the kinds of threat actors and what drives them, advanced persistent threats, the paths attacks take in (threat vectors), shadow IT, and four kinds of malware [Malware types](12-05_malware-types.md) (Lesson 12.5) left out. Every hands-on part uses published ATT&CK data or supplied, made-up files.

## Before you start

No earlier lesson is required, but this one builds on these:

- [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4): malicious, negligent and compromised insiders and third-party access. This lesson places insiders among the other actor types and doesn't re-teach them.
- [Malware types](12-05_malware-types.md) (Lesson 12.5): what malware is, the two questions (how does it get in, what does it do), and viruses, worms, trojans, RATs, rootkits, infostealers and loaders.
- [Social engineering and phishing](12-01_phishing.md) (Lesson 12.1): phishing, smishing, QR codes and the controls that make social engineering fail. The message-based and image-based vectors here extend it.
- [Attack frameworks: kill chain and ATT&CK](12-07_attack-frameworks.md) (Lesson 12.7): ATT&CK's tactics, techniques and groups, and how to query its STIX data with `jq`.
- A Linux terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. You need `curl`, `jq` and `python3`; nothing here needs `sudo`. The ATT&CK download needs internet access; every other part works offline, and every output is shown, so you can read along without it. The outputs shown here were captured on Ubuntu 22.04 (jq 1.6, Python 3.10.12) in November 2026; the filters avoid anything that differs in WSL2's jq 1.7.1 and Python 3.12.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Name the common threat actor types, their usual motivations and the three attributes that separate them, and classify a group from its description.
- Explain what makes a threat an advanced persistent threat and why attribution is hard.
- Place an attack path in the right threat-vector category, including message, image, browser, network, remote access, endpoint, supply chain, removable media, human and signal-based vectors.
- Find shadow IT in a proxy log and explain why it's a risk even when nobody meant harm.
- Explain spyware, keyloggers, logic bombs and fileless malware, and review a script for a logic bomb.

## Threat actors, motivations and attributes

### The problem

An alert says a login came from a new country and an admin account then created a scheduled task. A bored teenager, a ransomware crew and a foreign intelligence service could all produce that alert. They'd do very different things next. Knowing the kinds of actors, what they want and what they can afford doesn't tell you who's behind one alert, but it tells you which outcomes to plan for and how much patience and skill to expect.

### Who attacks

A threat actor, as [Attack frameworks: kill chain and ATT&CK](12-07_attack-frameworks.md) (Lesson 12.7) defined it, is a person or group behind an attack. The Canadian Centre for Cyber Security describes cyber threat actors as groups or individuals who, with malicious intent, aim to exploit weaknesses in an information system or its operators. It sorts them by motivation and, to a degree, by sophistication, and notes that each category has a primary motivation. CompTIA's Security+ SY0-801 objectives use a similar list. Together they give these types:

- **Organized crime** (CompTIA also says crime syndicate): groups that attack for money. The Cyber Centre says cybercriminals are primarily financially motivated and vary widely in sophistication, and that organized groups often have planning and support functions as well as specialized technical skills. Ransomware crews and the loader sellers from [Malware types](12-05_malware-types.md) (Lesson 12.5) sit here.
- **State-sponsored** actors (nation-state actors): groups working on behalf of a government. The ATT&CK groups in the worked example below are attributed to intelligence and military services. The Cyber Centre lists espionage, pre-positioning on or disrupting critical systems, influencing public discourse and building networks of compromised devices among their goals, and adds that some also pursue financially motivated activity.
- **Hacktivists**: people who attack for an ideological cause. The Cyber Centre rates them generally lower in sophistication than state actors or organized crime, relying on widely available tools.
- **Terrorist groups**: motivated, in the Cyber Centre's words, by ideological violence. Like hacktivists, they mostly use widely available tools.
- **Unskilled attackers**: individuals using widely available tools that need little skill. The Cyber Centre calls them thrill-seekers, motivated by satisfaction, and groups them with hacktivists and terrorist groups as relying on such tools.
- **Insiders**, malicious or accidental (unintentional): taught in [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4). The Cyber Centre notes that insider threats may be associated with any of the other types, for example an employee recruited by a criminal group.
- **Competitors**: rival organizations after intellectual property or business plans, sometimes through an insider, as [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4)'s departing-engineer case showed.

### What drives them

A **motivation** is the reason an actor attacks. CompTIA lists twelve: financial gain, influence, intellectual property, notoriety, espionage, fear or chaos, extortion, general curiosity, revenge, ideological, political and ethical. Most are plain English. A few that are easy to confuse:

- **Financial** gain covers any profit: selling stolen data, fraud, cryptomining, ransom. **Extortion** is one way of getting money: "pay or we leak, encrypt or attack."
- **Espionage** is stealing secrets for a government or company; **intellectual property** theft is stealing designs, code or research, often for a competitor or a state.
- **Influence** and **political** motives aim to change what people believe or what a government does, for example leaking documents before an election.
- **Notoriety** is fame in a community; **general curiosity** is "can I get in?"; **revenge** is personal, often a former employee; **fear or chaos** is disruption for its own sake.
- **Ethical** motivation is an attacker who believes they're doing good, such as leaking evidence of wrongdoing. It's still unauthorized.

An actor can have more than one motive, and the type doesn't fix the motive: the Cyber Centre's own point is that each type has a primary motivation, not the only one.

### Attributes that separate them

CompTIA names three **attributes of actors**: internal or external, resources or funding, and level of sophistication or capability.

- **Internal or external:** does the actor already have legitimate access? An internal actor starts past most of your controls.
- **Resources and funding:** money, people and time. A state service can fund custom tools and keep a team on one target for years; an unskilled attacker has a laptop and a free afternoon.
- **Sophistication and capability:** skill at building or adapting tools and staying hidden. The Cyber Centre warns that sophisticated actors sometimes use readily available tools anyway, because they still work and because they make the activity harder to attribute. **Attribution**, deciding who carried out an attack, is slow and uncertain for that reason; public attributions usually come from governments or vendors with far more data than one victim.

![Threat actor types arranged by sophistication: unskilled attackers, hacktivists and terrorist groups rely on widely available tools; organized crime is financially driven and varies widely; state-sponsored actors pursue espionage, pre-positioning and influence, and the APT label is usually theirs. Insiders can be tied to any type, and competitors seek intellectual property.](assets/12-10-actor-types.svg)

### Worked example: classifying groups from ATT&CK

ATT&CK v20.0 describes 178 groups (intrusion sets, as you counted in [Attack frameworks: kill chain and ATT&CK](12-07_attack-frameworks.md) (Lesson 12.7)). Each description opens with a sentence that usually says who the group is. Pull those first sentences for five groups, then classify each one.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m12lab/threat-actors && cd ~/m12lab/threat-actors
# Download ATT&CK Enterprise v20.0 as STIX JSON (the same pinned file as Lessons 12.5 and 12.7)
curl -sSL -o enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.0.json
# Print the file's size in bytes: 55271014 means the whole file arrived
wc -c < enterprise-attack.json
```

```text
55271014
```

If the number is much smaller, the download failed and the file holds an error page; run the `curl` line again. If you already have the file from [Malware types](12-05_malware-types.md) (Lesson 12.5) or 12.7, you can copy it here instead.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-actors
# Write first.jq: the first sentence of each chosen group's description, with citations and link markup removed
cat > first.jq <<'EOF'
.objects[]
| select(.type=="intrusion-set" and (.revoked|not) and (.x_mitre_deprecated|not))
| (.external_references[] | select(.source_name=="mitre-attack") | .external_id) as $id
| select($id|IN($ids[]))
| .description
  | gsub("\\(Citation: [^)]*\\)"; "")
  | gsub("\\[(?<t>[^\\]]*)\\]\\([^)]*\\)"; "\(.t)")
  | split(". ")[0] as $s
| "\($id)  \($s)."
EOF
# Print the first sentence for five groups (passed in as a JSON list with --argjson)
jq -r --argjson ids '["G0016","G0032","G0102","G1015","G1017"]' -f first.jq enterprise-attack.json
```

```text
G1017  Volt Typhoon is a People's Republic of China (PRC) state-sponsored actor that has been active since at least 2021, primarily targeting critical infrastructure organizations in the US and its territories including Guam.
G1015  Scattered Spider is a native English-speaking cybercriminal group active since at least 2022.
G0016  APT29 is threat group that has been attributed to Russia's Foreign Intelligence Service (SVR).
G0032  Lazarus Group is a North Korean state-sponsored cyber threat group attributed to the Reconnaissance General Bureau (RGB).
G0102  Wizard Spider is a Russia-based financially motivated threat group originally known for the creation and deployment of TrickBot since at least 2016.
```

How the filter works: `select($id|IN($ids[]))` keeps only the five group IDs you passed in; the two `gsub` calls remove `(Citation: ...)` markers and turn markdown links into plain names; `split(". ")[0]` keeps the text before the first full stop and space. The groups print in the order they appear in the file, not the order you listed them.

Now classify each, using only the sentence and what this lesson taught:

| Group | Type | Likely primary motivation | Attributes |
|---|---|---|---|
| G1017 Volt Typhoon | State-sponsored (PRC) | Political and military: pre-positioning to disrupt critical infrastructure | External, state funding, high sophistication with stealth |
| G1015 Scattered Spider | Organized crime (cybercriminal group) | Financial, through extortion and ransomware | External; resources not stated; high skill at social engineering |
| G0016 APT29 | State-sponsored (Russia's foreign intelligence service) | Espionage | External, state funding, high sophistication |
| G0032 Lazarus Group | State-sponsored (North Korea's Reconnaissance General Bureau) | Espionage, plus destructive attacks and financially motivated campaigns, which its full description attributes to North Korean operators under that name | External, state funding, high sophistication |
| G0102 Wizard Spider | Organized crime | Financial | External; resources not stated; skilled enough to build TrickBot |

Three lessons hide in the table. Where the first sentence doesn't say something (resources, usually), write "not stated" rather than guessing. And the type comes from someone's attribution, which ATT&CK cites; you're relying on that work, not proving it. Lazarus Group shows a state actor with a financial motive, which is exactly the overlap the Cyber Centre warns about.

### Check your understanding

1. A group leaks a city council's emails to protest a new law and its members boast about it online. Explain to a colleague which actor type and motivation fit, and what points to them.
2. A colleague assumes a free, widely available tool rules out a sophisticated state group. Explain why such a group might use one anyway.
3. Name CompTIA's three attributes of actors and give, for an unskilled attacker, the value of each.

## Threat vectors and sources

### The problem

A **threat vector** (attack vector) is the path or means by which an attacker reaches a target: an email, a USB stick, a vendor's remote session, a compromised website. Defenses are built per vector, so a vector nobody listed is a vector nobody defends. Earlier lessons taught the big ones; this section names the rest and adds the persistent actors who use many vectors at once.

### Advanced persistent threats

NIST SP 800-39 (quoted in NIST's online glossary) defines an **advanced persistent threat (APT)** as an adversary with sophisticated levels of expertise and significant resources that uses multiple attack vectors (cyber, physical and deception). It uses them to establish and extend its presence in an organization's IT infrastructure, to keep taking information or to undermine a mission. It pursues its objectives repeatedly over an extended period, adapting to the defender's efforts to resist it. The Canadian Cyber Centre puts it more briefly: APTs are threat actors in the top tier of sophistication and skill, and the label is usually reserved for nation-states or very proficient organized crime groups.

Three words carry the meaning. *Advanced*: resources and skill to build or adapt tools. *Persistent*: the actor keeps coming back and keeps access for months or years, rather than smashing and grabbing. *Threat*: there's a person or organization with intent behind it, not just malware. The names you see, such as APT28 and APT29, are vendor tracking labels for groups that behave like this. NIST SP 800-53 even has a control enhancement, AT-2(5), for training staff about the advanced persistent threat.

### The vector catalog

CompTIA's SY0-801 objective 2.3 lists vector categories and examples. Most were taught earlier; this list says where, and explains the examples that are new here. Where ATT&CK has a matching technique, its ID is given, and the worked example looks them up.

- **Message-based:** email and SMS are in [Social engineering and phishing](12-01_phishing.md) (Lesson 12.1). CompTIA adds Rich Communication Services (RCS), instant messaging and collaboration tools such as chat apps. ATT&CK's Spearphishing via Service (T1566.003) covers third-party services, and Internal Spearphishing (T1534) notes that attackers already inside may use internal chat apps such as Microsoft Teams, where a message from a colleague's real account is trusted.
- **Image-based:** QR codes are in [Social engineering and phishing](12-01_phishing.md) (Lesson 12.1). *Embedded content* means an image file that carries more than a picture; an SVG image is text and can hold script, which ATT&CK tracks as SVG Smuggling (T1027.017). Fake *CAPTCHA* pages are a newer lure: ATT&CK's Malicious Copy and Paste (T1204.004) describes "ClickFix", where a page offering to fix an error or complete a CAPTCHA tells the user to paste a command into a terminal.
- **Attachment-based:** macros and PDFs are in [Analyzing a phishing report](../14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md) (Lesson 14.5)'s phishing analysis. Rich Text Format (RTF) documents are a third carrier: Microsoft's guidance for CVE-2023-21716, a Word flaw, said an unauthenticated attacker could send an email containing an RTF payload, and its workaround was to block Office from opening RTF files from unknown sources.
- **Browser-based:** JavaScript, cookies, session tokens and password managers are in [Session theft and network interception](12-03_session-theft.md) (Lesson 12.3) and [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2). *Extensions* are the gap: ATT&CK's Browser Extensions (T1176.001) says an extension generally inherits the permissions already granted to the browser, can arrive through a malicious app-store download or social engineering, and can give an attacker persistent access.
- **Network-based:** on-path attacks are in [Session theft and network interception](12-03_session-theft.md) (Lesson 12.3). *Infrastructure devices* (routers, firewalls, VPN appliances) are targets in their own right: ATT&CK v20.0 lists 100 techniques for its Network Devices platform, and Volt Typhoon's description above includes compromised small-office routers. *Virtualized devices* such as hypervisors are another: ATT&CK lists 117 techniques for VMware ESXi. *Session keys* encrypt one connection's traffic ([TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5)); [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6) showed that a capture of HTTPS can't be read without them, so an attacker who takes them from a device can read the traffic they protected.
- **Remote access:** remote desktop and VPNs are in [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4) and [VPNs and tunnels](../06_Network_defenses/06-03_vpns.md) (Lesson 6.3). *Virtual Network Computing (VNC)* is a third: a platform-independent screen-sharing system, which ATT&CK lists as T1021.005 when used with valid accounts.
- **Endpoint-based:** mobile devices are in *Endpoint management and remote work*, and living off the land (attacking with tools already on the machine) is in *Hypothesis-driven hunting*. A *trusted device* is one the organization lets skip checks. Microsoft Entra ID's "remember multifactor authentication" setting, for example, lets users skip MFA on a device for a set number of days after one successful MFA sign-in, and Microsoft's guidance says to revoke sessions if a trusted device is lost or stolen: until then, the device's trust is the attacker's.
- **Supply chain-based:** software suppliers, SaaS and managed service providers are in [Attack frameworks: kill chain and ATT&CK](12-07_attack-frameworks.md) (Lesson 12.7) and *Vendors and contracts*. ATT&CK's Trusted Relationship (T1199) is the technique for coming in through a provider's access. *Logistics providers* matter because ATT&CK's Supply Chain Compromise (T1195) covers manipulating products or product delivery before the customer receives them, including hardware (T1195.003).
- **External media-based:** a *malicious USB* device. ATT&CK has two techniques: Replication Through Removable Media (T1091), malware copied onto drives, and Hardware Additions (T1200), devices that act as something else entirely, including keystroke injection.
- **Human-based:** impersonation, contractors and visitors are in [Social engineering and phishing](12-01_phishing.md) (Lesson 12.1) and [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4). A *watering hole* compromises a website the targets already visit; ATT&CK's Drive-by Compromise (T1189) says this targeted form is often called a strategic web compromise or watering hole attack. *Biometric* means fooling a biometric check, which is one reason NIST, as [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2) explained, accepts a biometric only together with a physical authenticator.
- **Signal-based:** radio and Wi-Fi are in [Wireless security](../06_Network_defenses/06-04_wireless-security.md) (Lesson 6.4). *Bluetooth* is short-range radio for personal area networks (NIST SP 800-121 Rev. 2 covers its security), and *near-field communication (NFC)* is, in NIST's glossary, contactless, close-proximity radio communication based on RFID technology.

IoT, OT and physical vectors (cameras, sensors, printers, locks, access vestibules and passes) are taught in Elective B, *OT and industrial control systems*, *IoT and embedded devices* and *Physical security and telecom dependencies*.

### Shadow IT

The UK's National Cyber Security Centre (NCSC) defines **shadow IT** (also called grey IT) as unknown assets used in an organization for business purposes, not accounted for by asset management or aligned with corporate IT processes or policy. Its examples include personal devices on the enterprise network, smart devices and Wi-Fi access points staff plugged in, servers or VMs brought in without approval, and unapproved cloud services such as messaging, file sharing and AI tools (which the NCSC calls shadow AI). It's a vulnerability and attack surface, not an attack: you can't patch, monitor or back up what you don't know exists, and data stored in a personal cloud account sits outside every control you have.

The NCSC stresses that shadow IT is rarely malicious. It's usually staff who can't do their job with the sanctioned tools: not enough storage, no approved way to share with a third party, no approved video tool, or a request process that's too slow. So the fix is partly technical (find it, as you'll do below, and with the asset inventory in [Asset inventory and exposure](../18_Vulnerability_management/18-01_asset-inventory.md) (Lesson 18.1)) and partly listening: make the sanctioned route easier than the unsanctioned one.

### Worked example: looking up vectors in ATT&CK

List the ATT&CK techniques named in the catalog, with the tactics each belongs to. `techs.jq` works like `first.jq` but for techniques (`attack-pattern` objects), and joins each technique's tactic names with commas.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-actors
# Write techs.jq: ID, name and tactics of each chosen technique, tab-separated
cat > techs.jq <<'EOF'
.objects[]
| select(.type=="attack-pattern" and (.revoked|not) and (.x_mitre_deprecated|not))
| (.external_references[] | select(.source_name=="mitre-attack") | .external_id) as $id
| select($id|IN($ids[]))
| "\($id)\t\(.name)\t\([.kill_chain_phases[].phase_name]|join(","))"
EOF
# Look up twelve vector techniques, sort by ID and line the columns up
jq -r --argjson ids '["T1566.003","T1534","T1204.004","T1027.017","T1566.001","T1176.001","T1189","T1021.005","T1200","T1091","T1199","T1195.003"]' -f techs.jq enterprise-attack.json | sort | column -t -s $'\t'
```

```text
T1021.005  VNC                                  lateral-movement
T1027.017  SVG Smuggling                        stealth
T1091      Replication Through Removable Media  lateral-movement,initial-access
T1176.001  Browser Extensions                   persistence
T1189      Drive-by Compromise                  initial-access
T1195.003  Compromise Hardware Supply Chain     initial-access
T1199      Trusted Relationship                 initial-access
T1200      Hardware Additions                   initial-access
T1204.004  Malicious Copy and Paste             execution
T1534      Internal Spearphishing               lateral-movement
T1566.001  Spearphishing Attachment             initial-access
T1566.003  Spearphishing via Service            initial-access
```

The tactic column shows that a "vector" isn't always initial access. Internal Spearphishing and VNC are lateral movement: the attacker is already inside and uses the vector to reach the next person or machine. Browser Extensions sits under persistence, because an extension stays installed. Replication Through Removable Media is both: a USB stick can carry malware in and between machines.

### Worked example: finding shadow IT in a proxy log

Northstar's web proxy logs each request with the user, the destination and how much data went out. `approved.txt` lists the sanctioned services. The log is made up.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-actors
# Write approved.txt: the services Northstar has sanctioned
printf '%s\n' mail.northstar.example files.northstar.example chat.northstar.example portal.northstar.example > approved.txt
# Write proxy-FAKE.csv: made-up proxy log lines (time, user, destination, megabytes sent out)
cat > proxy-FAKE.csv <<'EOF'
time,user,domain,mb_out
2026-11-02T08:14Z,dana,mail.northstar.example,0.4
2026-11-02T08:20Z,jlee,files.northstar.example,12.0
2026-11-02T09:02Z,rortiz,drop.cloudbox.test,240.5
2026-11-02T09:40Z,mpatel,pdfconvert.test,3.2
2026-11-02T10:05Z,jlee,chat.northstar.example,0.1
2026-11-02T10:31Z,mpatel,askbot.ai.test,0.8
2026-11-02T11:10Z,dana,askbot.ai.test,1.6
2026-11-02T13:45Z,tgray,askbot.ai.test,0.5
2026-11-02T14:02Z,mpatel,pdfconvert.test,4.1
2026-11-02T15:30Z,rortiz,drop.cloudbox.test,310.0
2026-11-02T16:00Z,ops-backup,files.northstar.example,900.0
2026-11-02T16:20Z,jlee,meetnow.test,25.0
EOF
# Write shadow.py: totals requests, data sent and users for every destination not in approved.txt
cat > shadow.py <<'EOF'
import collections, csv
approved = {line.strip() for line in open('approved.txt') if line.strip()}
users = collections.defaultdict(set)
reqs, mb = collections.Counter(), collections.Counter()
for row in csv.DictReader(open('proxy-FAKE.csv')):
    d = row['domain']
    if d in approved:
        continue
    users[d].add(row['user'])
    reqs[d] += 1
    mb[d] += float(row['mb_out'])
print('%-20s %4s %7s  %s' % ('unapproved service', 'reqs', 'MB out', 'users'))
for d in sorted(mb, key=lambda d: (-mb[d], d)):
    print('%-20s %4d %7.1f  %s' % (d, reqs[d], mb[d], ','.join(sorted(users[d]))))
EOF
# Run it
python3 shadow.py
```

```text
unapproved service   reqs  MB out  users
drop.cloudbox.test      2   550.5  rortiz
meetnow.test            1    25.0  jlee
pdfconvert.test         2     7.3  mpatel
askbot.ai.test          3     2.9  dana,mpatel,tgray
```

Read it as a list of conversations, not accusations. The user `rortiz` sent 550 MB to a personal file-sharing service: ask why. Maybe a partner can't reach the approved file share; then the fix is a sanctioned way to share. Three people paste text into an AI chatbot nobody approved, which is a data-handling question for the AI policy. Maya Patel (`mpatel`) converts PDFs on a free website, so the documents go to a stranger's server. Jordan Lee (`jlee`) joins a meeting on an unapproved video service, probably because a customer sent the link. The 900 MB from `ops-backup` doesn't appear, because it went to an approved service; volume alone isn't the point here, the destination is.

### Check your understanding

4. What does each word in "advanced persistent threat" add, and which actor types usually earn the label?
5. A finance clerk receives a Teams message from a colleague's real account asking her to open a shared invoice; the colleague's account had been phished the day before. Which vector category is this, and which ATT&CK technique matches it?
6. Why does the NCSC say shadow IT is rarely malicious, and what does that change about how you respond to it?

## Spyware, keyloggers, logic bombs and fileless malware

### The problem

[Malware types](12-05_malware-types.md) (Lesson 12.5) sorted malware by how it spreads and what it does. Four more names come up often enough that you need them: two describe what the malware does (spyware, keyloggers), one describes when it acts (logic bombs) and one describes where it lives (fileless malware). The last two are hard to find with tools that scan files, which is why defenders need to know them.

### What each one is

- **Spyware**, in the definition NIST's glossary takes from CNSSI 4009, is software secretly installed into a system to gather information on individuals or organizations without their knowledge. An infostealer from [Malware types](12-05_malware-types.md) (Lesson 12.5) fits that definition. So does commercial spyware: the Cyber Centre notes that commercial providers sell tools that deliver malware, intercept communications and steal information from target devices, often advertised for law enforcement, and that not every provider is careful about who buys.
- A **keylogger** records keystrokes. ATT&CK's Keylogging (T1056.001) says attackers use it to catch credentials as the user types them, often when dumping stored credentials hasn't worked, and lists ways it's done: hooking the operating system's keystroke functions, reading raw keystroke data from the hardware buffer, registry changes and custom drivers.
- A **logic bomb**, in NIST's glossary (also from CNSSI 4009), is a piece of code intentionally inserted into a software system that will set off a malicious function when specified conditions are met. The condition can be a date or the absence of a person, such as "if my account is ever disabled." Someone with access to the code or the scheduler has to plant it, which is why it belongs next to [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4).
- **Fileless malware** keeps its code out of ordinary files. Microsoft's guidance says there's no single definition and sorts fileless threats into three types by how much trace they leave: Type I with no file activity at all (code only in memory, or hidden in firmware); Type II with indirect file use, such as a command stored in the WMI repository and run on a schedule; and Type III, which needs files to operate but keeps its payload in places like the registry. ATT&CK's Fileless Storage (T1027.011) adds that on Linux, shared memory directories such as `/dev/shm` count, because files there live in RAM rather than on disk.

Fileless techniques lean on tools that are already on the machine (PowerShell, WMI, `mshta.exe`), which is called living off the land. Defenders find them through behavior rather than files: Microsoft says the Antimalware Scan Interface (AMSI, which lets security software scan scripts as they run), behavior monitoring and memory scanning let its endpoint product inspect fileless threats. You'll read encoded command lines in an EDR timeline in [SIEM, EDR, NDR and XDR](../14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3).

Look up two of these techniques and their tactics with the `techs.jq` file from the last section:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-actors
# Look up Keylogging and Fileless Storage, with their tactics
jq -r --argjson ids '["T1056.001","T1027.011"]' -f techs.jq enterprise-attack.json | sort | column -t -s $'\t'
```

```text
T1027.011  Fileless Storage  stealth
T1056.001  Keylogging        collection,credential-access
```

Keylogging serves two tactics at once: it collects data and it steals credentials. Fileless Storage sits under the tactic ATT&CK v20.0 calls stealth: its purpose is to hide.

### Worked example: reviewing a script for a logic bomb

A Northstar developer left after a dispute, and his manager asks for a review of the nightly scripts he maintained. One is `payroll_sync.py`. You don't run a script you suspect; you read it. A short reviewer program helps by finding every `if` whose condition depends on the date, the time or a named user, and listing what each one calls. This made-up copy only prints where a real logic bomb would delete.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-actors
# Write payroll_sync.py: a made-up nightly script to review (do not run it; the review reads it)
cat > payroll_sync.py <<'EOF'
"""Nightly payroll sync (made-up teaching copy)."""
from datetime import date


def active_staff():
    # Made up: the real script reads the HR system
    return ['dana', 'jlee', 'mpatel', 'rjones', 'tgray']


def push(name):
    print('synced', name)


def tidy(path):
    # Made up: a real logic bomb would delete here; this copy only prints
    print('WOULD DELETE', path)


def main():
    for name in active_staff():
        push(name)
    if date.today().day == 1:
        print('monthly summary sent')
    if 'rjones' not in active_staff() or date.today() >= date(2027, 3, 1):
        tidy('/srv/payroll/archive')


main()
EOF
# Write review.py: lists each if-statement whose condition uses the date, the time or a user name, and what it calls
cat > review.py <<'EOF'
import ast, sys
src = open(sys.argv[1]).read()
WATCH = {'today', 'now', 'date', 'datetime', 'time', 'getuser', 'getlogin', 'environ'}
for node in ast.walk(ast.parse(src)):
    if not isinstance(node, ast.If):
        continue
    parts = list(ast.walk(node.test))
    names = {n.id for n in parts if isinstance(n, ast.Name)}
    names |= {n.attr for n in parts if isinstance(n, ast.Attribute)}
    users = [n.value for n in parts if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    hits = sorted(names & WATCH) + ['user %r' % u for u in users]
    if not hits:
        continue
    calls = sorted({ast.get_source_segment(src, c.func) for b in node.body for c in ast.walk(b) if isinstance(c, ast.Call)})
    print('line %d: if %s' % (node.lineno, ast.get_source_segment(src, node.test)))
    print('    depends on: %s' % ', '.join(hits))
    print('    then calls: %s' % ', '.join(calls))
EOF
# Review payroll_sync.py without running it
python3 review.py payroll_sync.py
```

```text
line 22: if date.today().day == 1
    depends on: date, today
    then calls: print
line 24: if 'rjones' not in active_staff() or date.today() >= date(2027, 3, 1)
    depends on: date, today, user 'rjones'
    then calls: tidy
```

`ast.parse` turns the source into a syntax tree without running it, and `ast.walk` visits every node. The reviewer found two candidates, and you judge each one:

- **Line 22** sends a summary on the first of the month. It only prints, and a monthly report is a normal reason to check the date. Benign.
- **Line 24** calls `tidy` on the payroll archive if `rjones` is ever missing from the staff list, or on March 1, 2027, whichever comes first. `tidy` is the function that would delete. Nothing in a payroll sync needs to know whether one particular person still works there. That's the shape of a logic bomb: a destructive function behind a condition about a date or a person. It goes to the incident process (Module 16), with the file preserved as evidence, not quietly edited.

A tool like this only finds candidates. A logic bomb can hide its condition in a configuration file, a database value or obfuscated code, which is why code review before deployment, separation of duties for who can change production scripts, and change control (*Change control and control validation*) matter more than any scanner.

### Check your understanding

7. Which of the four names in this section describe what malware does, which describes when it acts and which describes where it lives?
8. Why does a file-scanning antivirus struggle with fileless malware, and name two places a defender looks instead.

## Common mistakes

**Treating the actor type as fixed to one motive.** State groups also steal money, criminals also sell to states, and insiders can be recruited by anyone. Plan for the primary motive, but don't rule the others out.

**Attributing an attack from one clue.** A tool, a language setting or a time zone in an artifact is easy to fake or borrow. Leave attribution to people with far more data, and defend against the behavior you can see.

**Listing only initial-access vectors.** The same vector can move an attacker between machines (internal chat, VNC, USB). Threat models and monitoring need the inside paths too.

**Punishing shadow IT instead of learning from it.** Blocking a service without offering a sanctioned way to do the job drives the work somewhere you can see even less. Find out what people needed.

**Running a suspicious script to see what it does.** That's how a logic bomb fires. Read it, preserve it, and test anything you must test in an isolated lab.

## Try it

This exercise takes about 35 minutes. Work in `~/m12lab/threat-actors`. Parts 1 and 2 need the files from the worked examples; if `ls` doesn't show `first.jq`, `enterprise-attack.json`, `shadow.py` and `review.py`, rerun the worked-example blocks. Without internet access, read Part 1's output below and answer from it.

**Part 1: Classify three more groups**

Purpose: practice reading an ATT&CK group description for type, motivation and attributes.

Do: print the first sentences of three more groups:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-actors
# Print the first sentence for three more groups
jq -r --argjson ids '["G0096","G0046","G0034"]' -f first.jq enterprise-attack.json
```

```text
G0096  APT41 is a threat group that researchers have assessed as Chinese state-sponsored espionage group that also conducts financially-motivated operations.
G0046  FIN7 is a financially-motivated threat group that has been active since 2013.
G0034  Sandworm Team is a destructive threat group that has been attributed to Russia's General Staff Main Intelligence Directorate (GRU) Main Center for Special Technologies (GTsST) military unit 74455.
```

Expected: three lines, starting with G0096, G0046 and G0034. For each group, write its actor type and primary motivation. Which one has two motivations, and which is described as destructive?

If it differs: if nothing prints, check that `first.jq` exists (`ls first.jq`) and that the IDs are inside one pair of single quotes, each in double quotes.

**Part 2: Approve a service and rerun the review**

Purpose: see how approving a sanctioned route changes the shadow IT picture.

Do: Northstar's IT team approves `meetnow.test` for customer calls. Add it to the approved list, then add one new made-up log line and rerun the report:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-actors
# Add meetnow.test to the approved services
echo meetnow.test >> approved.txt
# Add a made-up log line: tgray sends 75 MB to the personal file-sharing service
echo '2026-11-02T17:05Z,tgray,drop.cloudbox.test,75.0' >> proxy-FAKE.csv
# Rerun the report
python3 shadow.py
```

```text
unapproved service   reqs  MB out  users
drop.cloudbox.test      3   625.5  rortiz,tgray
pdfconvert.test         2     7.3  mpatel
askbot.ai.test          3     2.9  dana,mpatel,tgray
```

Expected: three unapproved services. How many megabytes went to `drop.cloudbox.test` now, and from how many users? What should the IT team ask before deciding whether to block it?

If it differs: if `meetnow.test` still appears, run `tail -n 2 approved.txt` and check the spelling. If the totals are higher than expected, you ran the block twice; each run appends the lines again.

**Part 3: Review a second script**

Purpose: practice separating a normal date check from a logic bomb.

Do: write a made-up month-end script and review it, without running it:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-actors
# Write month_end.py: a made-up month-end script to review
cat > month_end.py <<'EOF'
"""Month-end archiving (made-up teaching copy)."""
import getpass
from datetime import date


def archive(path):
    print('archived', path)


def drop_table(name):
    # Made up: a real one would destroy data; this copy only prints
    print('WOULD DROP', name)


if date.today().month == 12 and date.today().day == 31:
    archive('/srv/ledger/2026')
if getpass.getuser() != 'svc-finance':
    drop_table('ledger')
EOF
# Review month_end.py without running it
python3 review.py month_end.py
```

```text
line 15: if date.today().month == 12 and date.today().day == 31
    depends on: date, today
    then calls: archive
line 17: if getpass.getuser() != 'svc-finance'
    depends on: getuser, user 'svc-finance'
    then calls: drop_table
```

Expected: two candidates. Which line is the logic bomb, what condition sets it off, and why is the other one benign?

If it differs: if Python prints a `SyntaxError`, compare the indentation of `month_end.py` with the block above; the two `if` lines start at the left margin.

**Part 4: Name the vector**

Purpose: practice placing attacks in CompTIA's vector categories.

Do: for each, name the vector category and the specific example: (a) a USB cable left in a meeting room types commands when plugged in; (b) a site that a group of engineers visits daily is altered to serve them malware; (c) a pop-up asks the user to prove they're human by pasting a line into the Run box; (d) an attacker joins an employee's encrypted session using keys stolen from the employee's laptop.

Expected: one category and one example for each.

If it differs: check the vector catalog: the category is the path the attack takes, not what happens afterward.

## Summary

- Threat actor types include organized crime, state-sponsored actors, hacktivists, terrorist groups, unskilled attackers, insiders (malicious or accidental) and competitors; each type has a primary motivation, not the only one.
- CompTIA lists twelve motivations and three actor attributes: internal or external, resources and funding, and sophistication; sophisticated actors may use common tools to make attribution harder.
- An advanced persistent threat has the skill and resources to use many vectors and the persistence to keep access for a long time, adapting to defenders; the label usually means a nation-state or a very capable criminal group.
- Threat vectors are the paths attacks take in or across a network; the gaps earlier lessons left include collaboration tools, SVG and fake-CAPTCHA lures, RTF attachments, browser extensions, infrastructure and virtualization devices, VNC, trusted devices, logistics providers, malicious USB devices, watering holes, biometrics, Bluetooth and NFC.
- Shadow IT is assets used for business that IT doesn't know about; it's rarely malicious, so find it and offer a sanctioned route.
- Spyware gathers information secretly, keyloggers record keystrokes, logic bombs fire when a condition is met and fileless malware keeps its code out of ordinary files; find the last two by behavior and code review rather than file scanning.

### Key terms

- **Motivation:** The reason an actor attacks, such as financial gain, espionage or ideology.
- **Attributes of actors:** Internal or external, resources and funding, and level of sophistication or capability.
- **Attribution:** Deciding who carried out an attack.
- **Advanced persistent threat (APT):** A skilled, well-resourced adversary that uses multiple vectors to establish and keep a presence over a long period, adapting to defenders.
- **Threat vector:** The path or means by which an attacker reaches a target.
- **Shadow IT:** Assets used for business purposes that asset management and IT policy don't cover.
- **Spyware:** Software secretly installed to gather information about people or organizations without their knowledge.
- **Keylogger:** Software or hardware that records keystrokes.
- **Logic bomb:** Code deliberately inserted into a system that runs a malicious function when specified conditions are met.
- **Fileless malware:** Malware that keeps its code out of ordinary files, in memory, firmware, the registry or similar places.

## Check your answers

1. **A hacktivist group, with an ideological or political motivation.** They act for a cause and publicize it; nothing suggests money or a government sponsor.
2. **Because it still works and it makes attribution harder.** The Cyber Centre notes that sophisticated actors sometimes use readily available tools for both reasons; a custom tool is a fingerprint.
3. **Internal or external** (external), **resources and funding** (low: their own time and free tools) and **sophistication or capability** (low: they run tools other people wrote).
4. **Advanced:** the skill and resources to build or adapt tools and use many vectors. **Persistent:** it keeps coming back and keeps access over a long period, adapting to defenses. **Threat:** a person or organization with intent behind it. The label usually goes to **nation-states or very proficient organized crime groups**.
5. **Message-based (a collaboration tool), and ATT&CK's Internal Spearphishing (T1534)**: the attacker already controls a legitimate account inside the organization and uses an internal chat app. It's also a compromised insider in [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4)'s terms.
6. **Because it's usually staff who can't do their job with the sanctioned tools.** So respond by finding out what they needed and offering a sanctioned way to do it, alongside finding and managing the assets, rather than only blocking and punishing.
7. **Spyware and keyloggers** describe what it does, a **logic bomb** describes when it acts (when a condition is met), and **fileless malware** describes where it lives (outside ordinary files).
8. **There's no ordinary file to scan**: the code sits in memory, the registry, the WMI repository or firmware. Look at behavior instead: any two of **script scanning as scripts run (AMSI)**, **behavior monitoring** and **memory scanning**, plus the command lines an EDR timeline records (*SIEM, EDR, NDR and XDR*).

**Try it answers.**

1. **G0096 APT41: state-sponsored (China), espionage and financial gain**, the one with two motivations: its first sentence says it's assessed as a state-sponsored espionage group that also conducts financially motivated operations. **G0046 FIN7: organized crime, financial.** **G0034 Sandworm Team: state-sponsored (Russia's GRU), described as destructive**: its motive is political and military, through disruption rather than theft.
2. **625.5 MB from 2 users** (`rortiz` and `tgray`; the real run printed `drop.cloudbox.test      3   625.5  rortiz,tgray`), and `meetnow.test` is gone from the report. Before blocking, ask what the two people are sharing and with whom, whether any of it is sensitive, and why the approved file service doesn't do the job (size limits, no external sharing?). Then offer a sanctioned way to share before or alongside the block.
3. **Line 17 is the logic bomb**: `drop_table('ledger')` runs whenever the script runs under any account other than `svc-finance`, so it fires if the service account is renamed, the job is moved, or someone else runs it. **Line 15 is benign**: archiving the year's ledger on December 31 is a normal reason to check the date, and `archive` copies rather than destroys.
4. (a) **External media-based, a malicious USB device** (ATT&CK's Hardware Additions, T1200, includes keystroke injection). (b) **Human-based, a watering hole** (Drive-by Compromise, T1189). (c) **Image-based, a fake CAPTCHA** (Malicious Copy and Paste, T1204.004, the ClickFix lure). (d) **Network-based, session keys**.

## Sources and further reading

Sources and facts checked as of November 28, 2026.

- CompTIA, [Security+ SY0-801 V8 exam objectives](https://www.comptia.org/en-us/certifications/security/v8/), Exam Objectives Document Version 2.0: objectives 2.2 (threat actors, motivations, attributes), 2.3 (threat vectors and sources), 2.4 (shadow IT) and 2.5 (malware attacks). The course's map of them is on the app's Security+ page.
- Canadian Centre for Cyber Security, [An introduction to the cyber threat environment](https://www.cyber.gc.ca/en/guidance/introduction-cyber-threat-environment) (modified October 28, 2022): the definition of cyber threat actors, the actor types and their primary motivations, sophistication, APTs as the top tier, sophisticated actors using common tools to hinder attribution, and commercial cyber tools.
- NIST CSRC glossary: [advanced persistent threat](https://csrc.nist.gov/glossary/term/advanced_persistent_threat) (from NIST SP 800-39), [spyware](https://csrc.nist.gov/glossary/term/spyware) and [logic bomb](https://csrc.nist.gov/glossary/term/logic_bomb) (from CNSSI 4009).
- NIST, [SP 800-53 Rev. 5.2.0 control catalog](https://github.com/usnistgov/oscal-content) (OSCAL JSON, last modified October 22, 2026): AT-2(5), literacy training on the advanced persistent threat.
- MITRE ATT&CK, Enterprise ATT&CK v20.0 data from [attack-stix-data](https://github.com/mitre-attack/attack-stix-data) (`enterprise-attack-20.0.json`, 55,271,014 bytes): 178 groups; [G1015 Scattered Spider](https://attack.mitre.org/groups/G1015/), [G1017 Volt Typhoon](https://attack.mitre.org/groups/G1017/), [G0016 APT29](https://attack.mitre.org/groups/G0016/), [G0032 Lazarus Group](https://attack.mitre.org/groups/G0032/) and the other groups in the lab; [T1566.003](https://attack.mitre.org/techniques/T1566/003/), [T1534](https://attack.mitre.org/techniques/T1534/), [T1204.004](https://attack.mitre.org/techniques/T1204/004/), [T1027.017](https://attack.mitre.org/techniques/T1027/017/), [T1176.001](https://attack.mitre.org/techniques/T1176/001/), [T1189](https://attack.mitre.org/techniques/T1189/), [T1021.005](https://attack.mitre.org/techniques/T1021/005/), [T1200](https://attack.mitre.org/techniques/T1200/), [T1091](https://attack.mitre.org/techniques/T1091/), [T1199](https://attack.mitre.org/techniques/T1199/), [T1195](https://attack.mitre.org/techniques/T1195/), [T1056.001](https://attack.mitre.org/techniques/T1056/001/) and [T1027.011](https://attack.mitre.org/techniques/T1027/011/); technique counts per platform (Network Devices 100, ESXi 117) computed from the same file.
- Microsoft Security Response Center, [CVE-2023-21716](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21716): the RTF payload in email as the attack vector and the File Block workaround for RTF.
- National Cyber Security Centre (UK), [Shadow IT](https://www.ncsc.gov.uk/guidance/shadow-it) (published July 27, 2023, reviewed August 14, 2026): the definition, the device and service examples, shadow AI, and why it's rarely malicious.
- Microsoft Learn, [Fileless threats](https://learn.microsoft.com/en-us/defender-endpoint/malware/fileless-threats): no single definition, Types I, II and III with their examples, and AMSI, behavior monitoring and memory scanning for detection.
- Microsoft Learn, [Configure Microsoft Entra multifactor authentication settings](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-mfasettings) (updated February 27, 2026): remember multifactor authentication on trusted devices, and revoking sessions when a trusted device is lost or stolen.
- NIST CSRC glossary, [near field communication](https://csrc.nist.gov/glossary/term/near_field_communication) (from NIST SP 800-101 Rev. 1).
- NIST, [SP 800-121 Rev. 2, Guide to Bluetooth Security](https://csrc.nist.gov/pubs/sp/800/121/r2/upd1/final) (May 2017, updated January 19, 2022): Bluetooth as short-range radio for wireless personal area networks.

---

Previous: [Designing controls that work](12-09_control-design.md) (Lesson 12.9)

[Module 12 overview](00_Module_overview.md)

Next: [Mission 12](99_Mission.md)
