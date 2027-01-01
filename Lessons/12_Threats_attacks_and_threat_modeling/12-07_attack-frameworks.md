# Lesson 12.7: Attack frameworks: kill chain and ATT&CK

Module 12: Threats, attacks and threat modeling · about 105 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In March 2023, security companies noticed that the desktop phone app from 3CX, used by hundreds of thousands of businesses, was contacting attacker infrastructure. The app was signed and distributed by 3CX itself: attackers had compromised 3CX's build environment. When Mandiant investigated how they got in, it found that the way in was a trojanized installer for a different company's trading software, X_TRADER, downloaded from that company's own website. MITRE's ATT&CK knowledge base now records it as campaign C0057 and calls it the first publicly reported case of one supply-chain compromise triggering another.

An incident like that involves dozens of steps across two companies and months of time. Responders, threat-intelligence teams and detection engineers all need to describe those steps in the same words, compare them with other incidents, and ask "where could we have seen this?" That's what attack frameworks are for. This lesson covers the two you'll use most: the Cyber Kill Chain, which describes an attack as a sequence of stages, and MITRE ATT&CK, the detailed, shared catalog of attacker behavior that much of the industry uses to label alerts, reports and detections. You'll query the real ATT&CK data yourself.

This lesson discusses attack techniques only to classify and detect them. Its hands-on parts use MITRE's public data and the supplied Northstar timeline from earlier lessons. Whatever you practice later, use only your own lab or supplied data, never a system you don't own; authorization is taught in [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1).

## Before you start

No earlier lesson is required, but this one recaps these:

- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The first worked example downloads about 55 MB from GitHub, so you need internet access once. The outputs shown here were captured in WSL2 Ubuntu 24.04 (jq 1.7.1, ATT&CK data release 20.0) in November 2026.
- Injection, where data is treated as code (SQL injection, command injection), from [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5).
- Supply-chain attacks, which compromise software or updates before they reach you, from [Software and package trust](../03_Linux_fundamentals/03-03_linux-packages.md) (Lesson 3.3).
- Authorization, deciding what an authenticated identity may do, from [Authorization models](../10_Identity_and_access/10-04_authorization.md) (Lesson 10.4).
- Querying JSON with `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) (install it with `sudo apt install jq` if you skipped that lesson).
- The Northstar intrusion events from this module's earlier lessons: [Credential attacks](12-02_credential-attacks.md) (Lesson 12.2), [Malware types](12-05_malware-types.md) (Lesson 12.5) and [From foothold to impact](12-06_attack-progression.md) (Lesson 12.6).

**If you have not read one of these, this is enough to start:**

- [Credential attacks](12-02_credential-attacks.md) (Lesson 12.2): Credential stuffing tries username and password pairs leaked from other sites. Password spraying tries one or a few common passwords against many accounts. Push bombing sends MFA approval prompts again and again until the user accepts one.
- [From foothold to impact](12-06_attack-progression.md) (Lesson 12.6): Lateral movement is going from one compromised system to others inside a network. Fan-out is one machine reaching many others in a short time. A beacon is malware checking in with its operator at regular intervals.


## What you'll be able to do

- Name the seven Cyber Kill Chain phases and explain why earlier detection is cheaper.
- Explain tactics, techniques, sub-techniques and procedures, and look up any of them in MITRE ATT&CK's data with `jq`.
- Map an incident timeline to ATT&CK techniques and tactics.
- Summarize an ATT&CK campaign: what it was, who it's attributed to and which tactics it used.
- Place injection, authorization flaws and supply-chain compromises in both frameworks.

## Attack sequences and the Cyber Kill Chain

### The problem

Looked at one alert at a time, an intrusion is a pile of unrelated events: a login here, a strange process there, an outbound connection later. Defenders need a way to see the sequence, so they can ask what probably happened before this alert, what comes next, and where the cheapest place to stop it would have been.

### The Cyber Kill Chain

The **Cyber Kill Chain** is a model, published by Lockheed Martin researchers in 2011, that describes an intrusion as seven phases an attacker must complete in order:

1. **Reconnaissance:** research the target: staff names, email formats, exposed services.
2. **Weaponization:** pair an exploit or lure with a payload, such as a malicious document.
3. **Delivery:** get it to the target, by email, web or USB.
4. **Exploitation:** trigger the code or trick, such as a user opening the document.
5. **Installation:** put malware or another foothold on the system.
6. **Command and control (C2):** open a channel back to the attacker.
7. **Actions on objectives:** do what they came for: steal, encrypt, destroy.

The paper's key insight is the defender's advantage: the attacker must succeed at *every* phase, while the defender only needs to break *one*. The paper calls it a chain for that reason. And the earlier the break, the less damage. Stopping a phishing email at delivery costs a filter rule; stopping the same attack at actions on objectives costs an incident response.

The paper also urged defenders to plan, for each phase, how they would detect, deny, disrupt, degrade, deceive or destroy the attacker's effort. In practice that becomes a question for each phase: where would we *see* this? A **detection opportunity** is a point in an attack where the defender has the data and the means to notice it. An attack sequence is only as dangerous as the stretch of it you can't see.

### Where the kill chain fits poorly

The model was built around malware delivered from outside, and it shows. Credential attacks skip weaponization and installation entirely: a stolen password needs no exploit. Insider misuse starts at "actions on objectives." Cloud attacks may never install anything. Activity after the first foothold (escalation, lateral movement, repeated C2) collapses into two phases. Later models such as the Unified Kill Chain extend it, and ATT&CK, in the next section, describes the post-foothold steps in far more detail. The kill chain is still the best quick sketch of an attack's shape and of "earlier is cheaper."

### Worked example: Northstar's intrusion on the kill chain

Lay out the Northstar intrusion from this module's earlier lessons against the seven phases, with where each phase was visible and what would have broken the chain there:

| Phase | What happened at Northstar | Visible in | What would break it |
| --- | --- | --- | --- |
| Reconnaissance | Usernames gathered; `k.ito` and `r.diaz` came from someone else's breach list | Not visible to Northstar | Nothing directly; reduce what's public |
| Weaponization | A leaked username and password list | Not visible | Breached-password checks make the list useless |
| Delivery | Stuffing attempts against portal SSH | `auth.log` ([Credential attacks](12-02_credential-attacks.md) (Lesson 12.2)) | Key-only SSH; no password logins |
| Exploitation | `jlee`'s reused password works; push bombing gets MFA | `auth.log`, IdP sign-in log | Phishing-resistant MFA; number matching |
| Installation | Foothold on workstation `10.20.30.17` | EDR, process logs | Application control |
| Command and control | `fs01` beacons to `203.0.113.15` | Firewall connection log (12.6) | Egress filtering |
| Actions on objectives | Fan-out, 1.87 GB upload, shadow copies deleted, encryption | Connection log, process logs (12.5, 12.6) | Segmentation, offline backups, isolation |

In the table, EDR is endpoint detection and response: software on each computer that records process, file and network activity and raises alerts; later modules cover it. Three things stand out. Two phases happened entirely outside Northstar's view, which is normal: you rarely see recon or weaponization. The first detection opportunity was at delivery, in an `auth.log` that already showed brute force and a spray 17 to 37 minutes before Jordan Lee's (`jlee`) password worked, and more than 13 hours before the push-bombing approval. And the most effective break was cheap and early: turning off SSH password logins would have ended the whole chain at delivery. Notice also how badly "installation" fits a credential attack; ATT&CK will describe it better.

### Check your understanding

1. Explain to a manager what the kill chain means by saying the defender only has to break one link.
2. A phishing email is blocked by the mail filter. Which phase was the chain broken at, and why is that cheaper than detecting the attacker at actions on objectives?
3. Give one kind of attack the kill chain describes poorly, and explain why.

## TTPs, campaigns and ATT&CK

### The problem

"The attacker moved laterally" is true of almost every intrusion and tells you almost nothing about what to look for. Defenders need a shared, detailed vocabulary: *how* exactly did they move, with which protocol, and which data source would show it? And they need it to be the same vocabulary in a vendor's alert, a government advisory and their own detection rules.

### Tactics, techniques and procedures

Security teams describe attacker behavior in three levels, together called **tactics, techniques and procedures (TTPs)**:

- A **tactic** is the attacker's goal at a step: the *why*, such as Credential Access or Lateral Movement.
- A **technique** is how they achieve that goal: the *how*, such as Brute Force or Remote Services. A **sub-technique** is a more specific variant, such as Credential Stuffing under Brute Force.
- A **procedure** is the specific way a particular attacker carried out a technique: the exact tool, command or sequence, such as "used `vssadmin.exe Delete Shadows /All /Quiet` on the file server."

TTPs matter because they're hard for attackers to change. An attacker can change an IP address or a file hash in minutes, but changing *how* they work takes real effort. Detections built on techniques last longer than detections built on addresses.

### MITRE ATT&CK

**MITRE ATT&CK** (Adversarial Tactics, Techniques and Common Knowledge) is a free, publicly available knowledge base of attacker tactics and techniques based on real-world observations, maintained by the nonprofit MITRE Corporation. The Enterprise matrix covers Windows, Linux, macOS, cloud, network devices and containers; separate matrices cover mobile and industrial control systems. Every tactic, technique, group and software entry has a stable ID: tactics are `TA` numbers, techniques `T` numbers, sub-techniques add a suffix such as `T1110.004`, groups are `G` numbers, software `S` numbers and campaigns `C` numbers.

Beyond techniques, ATT&CK records **threat actor**s, the people or groups behind attacks, as "groups," along with the techniques each has been reported using, and **campaign**s, sets of intrusion activity over a specific period with common targets and objectives, which may or may not be attributed to a known group. It also records detection strategies and mitigations for each technique.

ATT&CK changes over time. Version 20, first released on October 13, 2026, has 15 Enterprise tactics. This lesson pins data release 20.0; release 20.1 followed on November 5, 2026, with the same numbers of techniques, groups, software and campaigns and three more detection strategies. Release 20.2 came on December 23, 2026. Two of the tactics may surprise you if you've read older material. Version 19, in April 2026, split the old Defense Evasion tactic in two: Stealth, which kept the ID TA0005, is about hiding and looking like normal activity, and the new Defense Impairment (TA0112) is about breaking defenders' security tools so they can't see or trust what's happening. Always note which version of ATT&CK you're quoting.

### Worked example: querying ATT&CK's data

MITRE publishes ATT&CK as STIX 2.1 JSON in its `attack-stix-data` GitHub repository, free and without an account. If you did the [Malware types](12-05_malware-types.md) (Lesson 12.5) worked example, you downloaded the same file there; this block downloads it again into this lesson's folder (about 55 MB) so the lesson stands on its own:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m12lab/attack-frameworks && cd ~/m12lab/attack-frameworks
# Download ATT&CK Enterprise v20.0 (STIX JSON)
curl -sSL -o enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.0.json
# Count current objects by type
jq -r '[.objects[]|select((.revoked|not) and (.x_mitre_deprecated|not))|.type]|group_by(.)|map("\(.[0]) \(length)")[]' enterprise-attack.json
```

```text
attack-pattern 706
campaign 57
course-of-action 44
identity 1
intrusion-set 178
malware 747
marking-definition 1
relationship 21819
tool 95
x-mitre-analytic 1770
x-mitre-collection 1
x-mitre-data-component 106
x-mitre-detection-strategy 703
x-mitre-matrix 1
x-mitre-tactic 15
```

If no counts appear and `jq` prints a `parse error` instead, the download failed (no internet, a proxy, or a typo in the URL) and the file holds an error message, not JSON; `head -c 200 enterprise-attack.json` shows what arrived. If you did the [Malware types](12-05_malware-types.md) (Lesson 12.5) lab and have no internet now, copy that lesson's file into this folder instead: `cd ~/m12lab && find . -name 'enterprise-attack*.json'` lists where it is, relative to `~/m12lab`. If you can't get the file at all, read on: every output in this lesson is shown, and every question can be answered from the text. To confirm you have exactly the pinned file, compute its SHA-256 checksum, as in [Documentation and reproducibility](../08_Scripting_automation_and_version_control/08-08_documentation.md) (Lesson 8.8), and compare it with the value below:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-frameworks
# Record the file's SHA-256
sha256sum enterprise-attack.json
```

```text
2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278  enterprise-attack.json
```

These are the active objects: 706 techniques and sub-techniques (`attack-pattern`), 178 groups (`intrusion-set`), 57 campaigns, 44 mitigations (`course-of-action`), 703 detection strategies and 15 tactics, tied together by 21,819 relationships. The Enterprise pages of the ATT&CK website are built from this same data, though the site shows a later release and also covers the Mobile and ICS matrices.

The file is written in STIX 2.1 (Structured Threat Information Expression), a standard JSON format for sharing threat intelligence; Module 19 covers it properly. Three ideas are enough for this lesson. First, the whole file is one JSON object, and its `objects` array holds every item: each tactic, technique, group and campaign is one object. Second, each object has a `type` (the left column above) and an internal `id` made of the type, two hyphens and a long unique string, such as `attack-pattern--` followed by 36 characters. The ATT&CK ID you see on the website, such as `T1110.004`, is stored separately, as `external_id` in the object's `external_references` list. Third, links between objects are objects too. A `relationship` object has a `source_ref`, a `relationship_type` and a `target_ref`: for example, campaign C0057 `uses` a technique, or is `attributed-to` a group. That's why there are far more relationships than anything else.

Here's how the first `jq` command reads, piece by piece. `.objects[]` walks through every object. `select(test)` keeps only the objects for which the test is true. `.revoked|not` is true when an object has no `revoked` field or it's `false`; ATT&CK keeps revoked and deprecated (retired) objects in the file so old IDs still resolve, and the filter drops them. The square brackets around the whole thing collect the surviving types into one array, `group_by(.)` puts equal types next to each other, and `map("\(.[0]) \(length)")` turns each group into one string: its first element and its size. Inside a jq string, `\(...)` inserts a value (string interpolation), and the final `[]` prints each string on its own line.

Now list the tactics in matrix order with how many techniques each has. A filter this long is easier to keep in a file:

**Linux**

```bash
# Write tactics.jq: lists ATT&CK tactics in matrix order with how many techniques each has
cat > tactics.jq <<'EOF'
# Tactics in matrix order, with how many techniques and sub-techniques each has
(.objects | map(select(.type=="x-mitre-tactic")) | map({key: .id, value: .}) | from_entries) as $t
| [.objects[] | select(.type=="attack-pattern" and (.revoked|not) and (.x_mitre_deprecated|not))] as $ap
| .objects[] | select(.type=="x-mitre-matrix") | .tactic_refs[] | $t[.]
| .x_mitre_shortname as $s
| ($ap | map(select(any(.kill_chain_phases[]; .phase_name==$s)))) as $in
| "\(.external_references[0].external_id)  \(.name|.+" "*(22-length))  techniques=\($in|map(select(.x_mitre_is_subtechnique|not))|length)  sub=\($in|map(select(.x_mitre_is_subtechnique))|length)"
EOF
# Run tactics.jq: tactics in matrix order with their technique counts
jq -r -f tactics.jq enterprise-attack.json
```

```text
TA0043  Reconnaissance          techniques=12  sub=34
TA0042  Resource Development    techniques=9  sub=42
TA0001  Initial Access          techniques=11  sub=11
TA0002  Execution               techniques=22  sub=44
TA0003  Persistence             techniques=22  sub=91
TA0004  Privilege Escalation    techniques=13  sub=83
TA0005  Stealth                 techniques=31  sub=120
TA0112  Defense Impairment      techniques=18  sub=39
TA0006  Credential Access       techniques=18  sub=50
TA0007  Discovery               techniques=34  sub=15
TA0008  Lateral Movement        techniques=9  sub=14
TA0009  Collection              techniques=17  sub=24
TA0011  Command and Control     techniques=18  sub=27
TA0010  Exfiltration            techniques=10  sub=10
TA0040  Impact                  techniques=15  sub=18
```

The filter builds a lookup of tactics by their internal STIX `id`, then walks the matrix's `tactic_refs` list (which holds the official order) and counts techniques whose `kill_chain_phases` include each tactic. Some jq pieces are new.

- `-f tactics.jq` reads the program from a file, and lines starting with `#` in it are comments.
- `EXPRESSION as $name | ...` saves a value under a name for the rest of the program.
- `map({key: .id, value: .}) | from_entries` turns a list of objects into one lookup object keyed by `id`, so `$t[.]` finds the tactic whose `id` is the current reference.
- Each technique lists its tactics in `kill_chain_phases` by short name (`phase_name`, such as `credential-access`), and each tactic carries the same short name as `x_mitre_shortname`; `any(list; test)` is true if at least one item passes the test, which is how the two are matched.
- Finally, `.name|.+" "*(22-length)` pads the name with spaces to 22 characters so the columns line up.

A technique can serve more than one tactic, so the counts add up to more than 706.

Read down the first column and you have ATT&CK's version of the kill chain, from Reconnaissance to Impact. The eleven tactics from Persistence onward cover what the kill chain calls installation, C2 and actions on objectives. Stealth has the most techniques and sub-techniques by far: attackers spend a great deal of effort not being seen.

The picture sets the tactic list above beside the kill chain's seven phases. The match is rough, but it shows where ATT&CK adds detail.

![The seven Cyber Kill Chain phases beside the 15 ATT&CK Enterprise tactics of version 20, as a rough guide. Reconnaissance and weaponization sit with ATT&CK's Reconnaissance and Resource Development, delivery and exploitation with Initial Access and Execution, and the kill chain's last three phases with the eleven tactics from Persistence to Impact, which describe the post-foothold steps in far more detail.](assets/12-07-killchain-attack.svg)

### Worked example: mapping Northstar's timeline

Mapping an incident to ATT&CK means labeling each observed event with the most specific technique it represents. The 1.87 GB upload, for example, went over HTTPS to a host that isn't the C2 server, so it gets the sub-technique T1048.002 rather than the parent T1048. Here are the key events from this module's Northstar intrusion, each already labeled with a technique ID. The filter looks up each ID in ATT&CK and prints its name and tactics:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-frameworks
# Write timeline.json: an incident timeline with an ATT&CK technique ID per event (sample data)
cat > timeline.json <<'EOF'
[
{"time":"2026-11-03T09:37:45Z","what":"jlee's leaked password works on portal SSH from 192.0.2.77","technique":"T1110.004"},
{"time":"2026-11-03T22:53:44Z","what":"jlee approves the seventh push prompt","technique":"T1621"},
{"time":"2026-11-04T02:41:02Z","what":"workstation 10.20.30.17 tries SMB admin shares on six internal hosts","technique":"T1021.002"},
{"time":"2026-11-04T02:44:51Z","what":"fs01 opens WinRM to another server","technique":"T1021.006"},
{"time":"2026-11-04T02:55:30Z","what":"fs01 checks in to 203.0.113.15 over HTTPS every 5 minutes","technique":"T1071.001"},
{"time":"2026-11-04T02:58:00Z","what":"fs01 uploads 1.87 GB over HTTPS to 198.51.100.200, not its C2 server","technique":"T1048.002"},
{"time":"2026-11-04T03:02:47Z","what":"shadow copies and backup catalog deleted on fs01","technique":"T1490"},
{"time":"2026-11-04T03:03:10Z","what":"fake svchost.exe starts encrypting D:\\Research","technique":"T1486"}
]
EOF
# Write map.jq: looks up each timeline technique's name and tactic in ATT&CK
cat > map.jq <<'EOF'
# Join each timeline event to its ATT&CK technique name and tactic(s)
(input.objects | map(select(.type=="attack-pattern" and (.revoked|not)))
  | map({key: .external_references[0].external_id, value: .}) | from_entries) as $tech
| .[] | $tech[.technique] as $t
| "\(.time[5:16])  \(.technique|.+" "*(10-length)) \($t.name // "NOT FOUND")  [\($t.kill_chain_phases // [] | map(.phase_name) | join(", "))]"
EOF
# Map the timeline onto ATT&CK
jq -r -f map.jq timeline.json enterprise-attack.json
```

```text
11-03T09:37  T1110.004  Credential Stuffing  [credential-access]
11-03T22:53  T1621      Multi-Factor Authentication Request Generation  [credential-access]
11-04T02:41  T1021.002  SMB/Windows Admin Shares  [lateral-movement]
11-04T02:44  T1021.006  Windows Remote Management  [lateral-movement]
11-04T02:55  T1071.001  Web Protocols  [command-and-control]
11-04T02:58  T1048.002  Exfiltration Over Asymmetric Encrypted Non-C2 Protocol  [exfiltration]
11-04T03:02  T1490      Inhibit System Recovery  [impact]
11-04T03:03  T1486      Data Encrypted for Impact  [impact]
```

`jq` reads `timeline.json` as its main input and the ATT&CK file through `input`. In `map.jq`, `.time[5:16]` keeps characters 5 to 15 of the timestamp (month, day, hour and minute), and `A // B` means "A, or B if A is missing," which is how an unknown ID prints `NOT FOUND` instead of `null`. The lookup skips revoked techniques but not deprecated ones, so a retired ID would still print a name; in real work, check `x_mitre_deprecated` too. Every ID resolved (none printed `NOT FOUND`), and the tactics column reads like a story: credential access, lateral movement, command and control, exfiltration, impact. The gaps are just as useful. Nothing here is labeled Discovery, Privilege Escalation or Persistence, yet the attacker must have found the file server and gained admin rights somehow. A mapped timeline shows you which parts of the attack you haven't explained yet, and so which logs to pull next.

ATT&CK also links each technique to detection guidance. For example, technique T1621 has detection strategy DET0160, "Detection Strategy for Multi-Factor Authentication Request Generation (T1621)," with six analytics in version 20.0. Teams use these links, and tools like the free ATT&CK Navigator, to see which techniques their detections cover. You'll do that coverage mapping in a later module.

### Worked example: summarizing a campaign

A campaign object ties techniques to a time window and, sometimes, a group. This filter summarizes one campaign by its ID:

**Linux**

```bash
# Write campaign.jq: lists the techniques ATT&CK records for one campaign ID
cat > campaign.jq <<'EOF'
# Summarize one ATT&CK campaign: description, dates, attributed group, techniques by tactic
(.objects | map({key: .id, value: .}) | from_entries) as $o
| (.objects[] | select(.type=="campaign" and .external_references[0].external_id==$id)) as $c
| [.objects[] | select(.type=="relationship" and .source_ref==$c.id and (.revoked|not))] as $r
| "\($id) \($c.name): \($c.description|gsub("\\(Citation[^)]*\\)";"")|split(". ")[0])."
, "first seen \($c.first_seen[0:7]), last seen \($c.last_seen[0:7])"
, "attributed to: \([$r[] | select(.relationship_type=="attributed-to") | $o[.target_ref].name] | join(", ") | if .=="" then "none recorded" else . end)"
, ([$r[] | select(.relationship_type=="uses" and (.target_ref|startswith("attack-pattern--"))) | $o[.target_ref]]
   | "techniques used: \(length)", (map(.kill_chain_phases[].phase_name) | group_by(.) | map("  \(.[0]): \(length)")[]))
EOF
# List campaign C0057's techniques
jq -r --arg id C0057 -f campaign.jq enterprise-attack.json
```

```text
C0057 3CX Supply Chain Attack: The [3CX Supply Chain Attack](https://attack.mitre.org/campaigns/C0057) was the first publicly reported case of one supply chain compromise triggering another, leading to a cascading, two-stage intrusion.
first seen 2022-11, last seen 2023-03
attributed to: AppleJeus
techniques used: 22
  command-and-control: 3
  defense-impairment: 1
  discovery: 1
  execution: 3
  initial-access: 3
  persistence: 3
  privilege-escalation: 5
  stealth: 11
```

This is the campaign from the start of the lesson: active from November 2022 to March 2023, attributed in ATT&CK to the AppleJeus entry, using 22 techniques. More than a third of its technique-tactic pairs (11 of 30) are Stealth, the largest share, which fits an attack built on trusted, signed software. The per-tactic counts add up to more than 22 because some techniques serve more than one tactic (Valid Accounts, which this campaign used, serves four).

Three pieces of `campaign.jq` are new. `--arg id C0057` sets the jq variable `$id` to the text `C0057`, so the same file works for any campaign. `gsub("\\(Citation[^)]*\\)";"")` uses a regular expression to delete ATT&CK's `(Citation: ...)` markers from the description, and `split(". ")[0]` keeps the text before the first full stop and space, a rough first sentence. The square-bracket link in the first line of the output isn't an error: ATT&CK writes its descriptions in Markdown, and the filter prints them as they are. If you mistype the ID, the filter prints nothing at all, because no campaign matches.

### Check your understanding

4. Classify each as tactic, technique, sub-technique or procedure: (a) Lateral Movement; (b) `T1021.006` Windows Remote Management; (c) "connected from 10.20.30.17 to 10.20.40.31 with WinRM using `jlee`'s account at 02:41"; (d) Remote Services.
5. Why are detections built on techniques more durable than detections built on attacker IP addresses?
6. A colleague reads the mapped timeline's empty Discovery and Privilege Escalation rows as "those never happened." Explain what the analyst should conclude instead.

## Injection, authorization and supply-chain attacks

### The problem

The intrusions so far began with people and passwords. Three other classes of attack begin with software: flaws in how an application handles input, flaws in how it checks permissions, and flaws in where the software itself came from. Each one lets an attacker skip the front door entirely, and each fits the frameworks in a particular place.

### Three ways in through software

**Injection,** from [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5), happens when input is treated as code: a SQL query, a shell command, a template. In a public-facing application it gives an attacker code execution or database access directly, which is how MOVEit was breached in the previous lesson. In ATT&CK, exploiting it is Exploit Public-Facing Application (T1190), a technique of Initial Access. In the kill chain it's delivery and exploitation in one request.

An **authorization bypass** is acting beyond your permissions because the application doesn't properly check what an authenticated user may do: changing `/projects/arctic/export` to `/projects/tundra/export`, calling an admin API from a normal account, or reading another tenant's data. You learned how authorization *should* work in [Authorization models](../10_Identity_and_access/10-04_authorization.md) (Lesson 10.4). These flaws are dangerous because every request is properly logged in; nothing looks like an attack to an authentication system. Broken access control has been first in the OWASP Top 10, the Open Worldwide Application Security Project's list of the most serious web application risks, since its 2021 edition, and it stayed first in the 2025 edition. That edition also put Software Supply Chain Failures third and moved Injection down to fifth. You'll test for these flaws in the web security module.

A supply-chain attack, from [Software and package trust](../03_Linux_fundamentals/03-03_linux-packages.md) (Lesson 3.3), compromises something you trust before it reaches you: a library, a build system, an update server, hardware. ATT&CK files it under Initial Access as Supply Chain Compromise (T1195). A related technique, **trusted relationship** (T1199), is gaining access through a third party that already has legitimate access to the victim, such as an IT provider or vendor, which links back to [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4).

What these three share: the attacker's first step looks like normal use of a trusted thing: a web request, a logged-in API call, a signed update. That moves detection later in the chain, to what happens *after*: a web server spawning a shell, an account reading far more records than usual, signed software beaconing somewhere new. And it moves prevention earlier, into development and procurement: parameterized queries and input handling, authorization checks on every object, dependency pinning, build-system security and vendor access review. You'll study the development side in the secure development module.

### Worked example: where they sit in ATT&CK

Look up the three Initial Access techniques and the supply-chain sub-techniques in your ATT&CK file:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-frameworks
# For each of three initial-access techniques:
for t in T1190 T1195 T1199; do
  # Print its ID, name and tactics
  jq -r --arg t $t '.objects[]|select(.type=="attack-pattern" and .external_references[0].external_id==$t and (.revoked|not))|"\($t) \(.name) [\(.kill_chain_phases|map(.phase_name)|join(", "))]"' enterprise-attack.json
done
# List T1195's sub-techniques, sorted
jq -r '.objects[]|select(.type=="attack-pattern" and (.revoked|not) and (.external_references[0].external_id|startswith("T1195.")))|"  \(.external_references[0].external_id) \(.name)"' enterprise-attack.json | sort
```

```text
T1190 Exploit Public-Facing Application [initial-access]
T1195 Supply Chain Compromise [initial-access]
T1199 Trusted Relationship [initial-access]
  T1195.001 Compromise Software Dependencies and Development Tools
  T1195.002 Compromise Software Supply Chain
  T1195.003 Compromise Hardware Supply Chain
```

All three are Initial Access: they're ways in, not things done once inside. Supply Chain Compromise has three sub-techniques. The 3CX campaign used the second, twice: first the trading software's supply chain, then 3CX's.

Now reason through a Northstar case. The portal's export page checks that a user is logged in, but not that they're a member of the project in the URL. Dana notices that `jlee`'s account exported `tundra`, a project Jordan isn't on.

- **What it is:** an authorization bypass. Authentication worked perfectly; the missing check was authorization.
- **Where it sits:** if the attacker was using Jordan's stolen password, as earlier in this module, the login itself is Valid Accounts (T1078). The flaw is a weakness in an internet-facing application, so an outsider who used it to get in would be doing Exploit Public-Facing Application (T1190). The export is Collection, most specifically Data from Information Repositories (T1213). In the kill chain, it's exploitation followed directly by actions on objectives, with no installation or C2 needed.
- **How it was seen:** in the portal's own application log, comparing who exported what with project membership, just like the insider review in [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4). No network or endpoint tool would have noticed.
- **What fixes it:** an authorization check on every object request, written once in shared code and tested with a "wrong user" test case.

### Check your understanding

7. A manager expects any authorization bypass to show up in authentication logs or EDR alerts. Explain why it might not.
8. A legitimate, signed software update installs a backdoor on 400 Northstar machines. Which ATT&CK technique and sub-technique fit, and why does detection usually come from what the software does afterward?

## Common mistakes

**Treating a framework as a checklist to complete.** Neither model says every attack uses every phase or tactic. Use them to ask what happened before and after an event, not to force-fit events into every box.

**Mapping too vaguely.** "Lateral Movement" alone doesn't tell anyone what to search for. Map to the technique or sub-technique, and record the procedure you actually saw.

**Quoting ATT&CK without a version.** Techniques get added, renamed, split and revoked, and in version 19 a whole tactic, Defense Evasion, was split in two. Record the version, and check IDs against current data.

**Building detections only on indicators.** IP addresses and hashes change in minutes. Use them for quick blocks, and build lasting detections on techniques.

**Forgetting attacks that need no malware.** Credential stuffing, authorization bypasses and insider misuse skip the kill chain's middle phases. Make sure your detection plan covers misuse of valid accounts, not only malware.

## Try it

This exercise takes about 35 minutes and has five parts. Work in `~/m12lab/attack-frameworks` for all of them. You need `enterprise-attack.json` from the first worked example, `timeline.json` and `map.jq` from the second, and `campaign.jq` from the third. If one is missing, re-run that worked example's block; only the ATT&CK download needs the internet. If you have no internet and no ATT&CK file, do Parts 4 and 5 in full and answer Parts 1 to 3 from the worked examples and the answers below.

**Part 1: Summarize a second campaign.**

Purpose: read a campaign summary you haven't seen before: what it was, when, who, and which tactics.

Do: run `campaign.jq` for campaign C0024.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-frameworks
# List campaign C0024's techniques
jq -r --arg id C0024 -f campaign.jq enterprise-attack.json
```

Expected: the same kinds of line as for C0057: a one-sentence description, first and last seen months, the attributed group, a technique count and one line per tactic. What is it, when was it active, who is it attributed to, and which two tactics have the most techniques? The tactic lines are sorted by name, so read the numbers, not the order.

If it differs: no output means no campaign matched: check you typed `C0024` with a capital C and zeros. `Could not open campaign.jq` means you're in the wrong folder or skipped the third worked example. A data release newer than 20.0 may give slightly different counts.

**Part 2: Map a new event.**

Purpose: add an event to the timeline and let ATT&CK name it, the way you'd extend a real incident timeline.

Do: the first command adds one event from [Credential attacks](12-02_credential-attacks.md) (Lesson 12.2), Mei Chen's (`mchen`) help-desk reset, to the end of the array (in jq, `+` joins two arrays) and saves the result as a new file. The second maps it and keeps the last two lines.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-frameworks
# Make timeline2.json: the timeline plus one more event
jq '. + [{"time":"2026-11-04T14:09:27Z","what":"new authenticator added to mchen after a help-desk reset","technique":"T1098.005"}]' timeline.json > timeline2.json
# Map it and show the last two lines
jq -r -f map.jq timeline2.json enterprise-attack.json | tail -2
```

Expected: two lines: the encryption event, then the new event with its technique name and tactics. What is the technique's name, and which tactics does it serve?

If it differs: `NOT FOUND` means the ID is mistyped (a dot, then three digits). If `jq` reports an error about `timeline.json`, re-run the timeline block from the second worked example.

**Part 3: Look up Valid Accounts.**

Purpose: see one technique that serves several tactics, which changes where in an attack you look for it.

Do: this is the lookup from the third worked example, run for the single ID T1078.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-frameworks
# Print T1078's name and tactics
jq -r --arg t T1078 '.objects[]|select(.type=="attack-pattern" and .external_references[0].external_id==$t and (.revoked|not))|"\($t) \(.name) [\(.kill_chain_phases|map(.phase_name)|join(", "))]"' enterprise-attack.json
```

Expected: one line starting `T1078 Valid Accounts`, with its tactics' short names in brackets. Which tactics does Valid Accounts serve, and why can one technique serve several?

If it differs: no line means no technique matched: check the ID. A different set of tactics means a different data release; compare with the T1078 page listed under Sources.

**Part 4: An insider on the kill chain.**

Purpose: test where the kill chain fits poorly.

Do: without running anything, place each Northstar event from [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4) on the kill chain: tkaur's mass downloads and her upload to personal storage. Which phases does an insider skip, and why?

Expected: a phase for each event and one sentence of reasoning.

If it differs: if you put an event under installation or command and control, ask what was installed and what outside channel an attacker controlled. For tkaur, nothing was.

**Part 5: Decide which detection to build first.**

Purpose: make the defender's decision: given what you already detect, which gap do you close first, from which log, and what do you do when it fires?

Do: the file below records the three detections Northstar had, as made-up notes keyed by technique ID. The command prints each timeline event with its detection, or `NO DETECTION`; as in `map.jq`, `input` reads the second file and `//` supplies the text when there's no match.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/attack-frameworks
# Write coverage.json: which detection covers which technique (sample data)
cat > coverage.json <<'EOF'
{
"T1110.004": "auth.log: many failed SSH passwords from one address",
"T1071.001": "firewall log: same internal host to same outside address every few minutes",
"T1486": "EDR: one process rewriting many files in a short time"
}
EOF
# For each timeline event: time, technique and the detection that covers it, or NO DETECTION (input reads coverage.json)
jq -r '(input) as $cov | .[] | "\(.time[5:16])  \(.technique|.+" "*(10-length)) \($cov[.technique] // "NO DETECTION")"' timeline.json coverage.json
```

Expected: eight lines in timeline order: three with a detection note and five with `NO DETECTION`. Pick the one uncovered event you'd build a detection for first. Say which log would show it, what the rule would look for, and the first response step when it fires.

If it differs: keep `timeline.json` first on the command line; if the two files are swapped, `jq` stops with an error. If `timeline.json` is missing, re-run the second worked example's timeline block (it needs no internet).

## Summary

- The Cyber Kill Chain describes an intrusion in seven phases from reconnaissance to actions on objectives; breaking any link stops the attack, and earlier breaks cost less.
- It fits malware-led intrusions best and describes credential misuse, insiders and post-foothold activity poorly.
- TTPs describe behavior at three levels: tactics are goals, techniques (and sub-techniques) are methods, procedures are an actor's specific implementation.
- MITRE ATT&CK is the shared, free catalog of tactics, techniques, groups, software and campaigns; version 20 (data release 20.0 here) has 15 Enterprise tactics and 706 techniques and sub-techniques, and, since version 19, splits the old Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112).
- Mapping a timeline to ATT&CK shows the attack's shape and the gaps you haven't explained yet.
- Injection, authorization bypasses and supply-chain compromises enter through trusted software; ATT&CK files them under Initial Access (T1190, T1195, with T1199 for trusted relationships), and detection usually comes from what happens next.

### Key terms

- **Cyber Kill Chain:** A seven-phase model of an intrusion, from reconnaissance to actions on objectives, published by Lockheed Martin researchers in 2011.
- **Detection opportunity:** A point in an attack where the defender has the data and means to notice it.
- **Tactics, techniques and procedures (TTPs):** The three levels used to describe attacker behavior: goals, methods and specific implementations.
- **Tactic:** The attacker's goal at a step of an attack.
- **Technique:** A method an attacker uses to achieve a tactic.
- **Sub-technique:** A more specific variant of a technique.
- **Procedure:** The specific way a particular attacker carried out a technique.
- **MITRE ATT&CK:** A free, public knowledge base of attacker tactics and techniques based on real-world observations.
- **Threat actor:** A person or group behind an attack; ATT&CK records them as groups.
- **Campaign:** A set of intrusion activity over a specific period with common targets and objectives.
- **Authorization bypass:** Acting beyond one's permissions because an application doesn't properly check them.
- **Trusted relationship:** Gaining access through a third party that already has legitimate access to the victim.

## Check your answers

1. **Because the attacker must complete every phase in order.** If any phase fails (the email is blocked, the exploit doesn't run, the C2 channel is cut), the attack doesn't reach its objective.
2. **At delivery.** It's cheaper because nothing has happened yet: no machine to rebuild, no data to assess, no credentials to reset. At actions on objectives, the damage is done and the response is an incident.
3. Any one of: **credential attacks**, which need no weaponization or installation; **insider misuse**, which starts at actions on objectives with legitimate access; **cloud attacks** with stolen tokens that install nothing. Each skips the malware-centered middle of the chain.
4. (a) **Tactic.** (b) **Sub-technique.** (c) **Procedure.** (d) **Technique.**
5. **Because changing how you work is harder than changing where you work from.** Attackers swap IP addresses and file hashes in minutes; changing a technique means new tools, new skills and new mistakes.
6. **That those steps happened but weren't seen yet.** The attacker reached the file server with admin rights, so discovery and privilege escalation (or valid admin credentials) must have occurred. The gaps tell the analyst which logs to look at next, not that the steps didn't happen.
7. **Because every request is properly authenticated.** The user logs in normally and asks for something the application wrongly allows. Authentication logs show a successful login, and EDR sees a browser making ordinary web requests. Only the application's own logs, compared with what the user should be allowed, reveal it.
8. **Supply Chain Compromise (T1195), sub-technique Compromise Software Supply Chain (T1195.002).** The update is signed and legitimate, so delivery looks normal. Detection comes from behavior afterward: the software contacting new destinations, spawning unusual processes or touching credentials.

**Try it answers.**

1. The real run printed: C0024 SolarWinds Compromise, "a sophisticated supply chain cyber operation conducted by APT29 that was discovered in mid-December 2020"; first seen 2019-08, last seen 2021-01; attributed to APT29; 71 techniques. The largest tactic counts are **stealth (12)**, then **persistence and privilege escalation (11 each)**.
2. The last line printed `11-04T14:09  T1098.005  Device Registration  [persistence, privilege-escalation]`. Registering an attacker's authenticator keeps access (persistence) and can raise what the account can do.
3. **Four tactics: Initial Access, Persistence, Privilege Escalation and Stealth.** The run prints one line for `T1078 Valid Accounts` with those four tactics' short names in brackets. One technique serves several tactics because the same action achieves different goals depending on when it's used: logging in with a stolen password is a way in (Initial Access), a way back in later (Persistence), a way to gain more rights if the account is an admin's (Privilege Escalation), and a way to blend in, because a valid login looks like normal use (Stealth).
4. Her downloads and upload are both **actions on objectives** (collection and exfiltration). An insider skips reconnaissance through command and control, because she already has legitimate access and needs no exploit, malware or external channel. That's why insider detection watches behavior, not intrusion steps.
5. The run prints:

    ```text
    11-03T09:37  T1110.004  auth.log: many failed SSH passwords from one address
    11-03T22:53  T1621      NO DETECTION
    11-04T02:41  T1021.002  NO DETECTION
    11-04T02:44  T1021.006  NO DETECTION
    11-04T02:55  T1071.001  firewall log: same internal host to same outside address every few minutes
    11-04T02:58  T1048.002  NO DETECTION
    11-04T03:02  T1490      NO DETECTION
    11-04T03:03  T1486      EDR: one process rewriting many files in a short time
    ```

    Several choices are defensible; the strongest is **T1621, the push approval at 22:53**. It's the earliest uncovered event and the last point before the attacker had an MFA-approved session on Jordan's account. The IdP sign-in log shows it: a run of push prompts for one account, denied or ignored, then an approval (here, the seventh). A rule could fire when one user gets, say, five or more push prompts within an hour, especially when one is then approved; ATT&CK's detection strategy DET0160 collects analytics for this technique. First response: revoke Jordan's sessions, reset the password and confirm with Jordan out of band; longer term, number matching or phishing-resistant MFA. A reasonable second choice is T1048.002, one large upload to a new outside address in the firewall connection log, but by then the data has already left.

## Sources and further reading

Sources and facts checked as of November 5, 2026, except where a line gives a later date.

- Hutchins, Cloppert and Amin, Lockheed Martin, [Intelligence-Driven Computer Network Defense Informed by Analysis of Adversary Campaigns and Intrusion Kill Chains](https://www.lockheedmartin.com/content/dam/lockheed-martin/rms/documents/cyber/LM-White-Paper-Intel-Driven-Defense.pdf) (2011): the seven phases, breaking the chain, and the detect, deny, disrupt, degrade, deceive, destroy course-of-action matrix, all checked against the PDF on November 5, 2026. The PDF doesn't print its year; 2011 is when it was presented and is how it's widely cited.
- MITRE ATT&CK, [Enterprise ATT&CK v20.0](https://attack.mitre.org/) data from [attack-stix-data](https://github.com/mitre-attack/attack-stix-data) (`enterprise-attack-20.0.json`, modified October 13, 2026). All counts, names, tactic orders, campaign details (C0057, C0024) and detection strategy DET0160 come from that file.
- MITRE ATT&CK, [Versions](https://attack.mitre.org/resources/versions/) and [Updates](https://attack.mitre.org/resources/updates/) pages, checked November 8, 2026: v20 began October 13, 2026. The [index of attack-stix-data](https://github.com/mitre-attack/attack-stix-data/blob/master/index.json), read January 1, 2027, dates data release 20.1 to November 5 and 20.2 to December 23, 2026.
- MITRE ATT&CK, [Updates - April 2026](https://attack.mitre.org/resources/updates/updates-april-2026/), checked November 13, 2026: version 19 (April 28, 2026) brought "the split of the Defense Evasion Tactic in Enterprise ATT&CK into the Stealth and Defense Impairment Tactics." The tactic pages [TA0005 Stealth](https://attack.mitre.org/tactics/TA0005/) and [TA0112 Defense Impairment](https://attack.mitre.org/tactics/TA0112/) give the one-line descriptions used here.
- MITRE ATT&CK, [T1048.002 Exfiltration Over Asymmetric Encrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/002/) and [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/), checked November 8, 2026: T1048.002 covers exfiltration over an asymmetrically encrypted protocol other than the C2 channel, possibly to a location other than the main C2 server; T1078 lists Stealth, Persistence, Privilege Escalation and Initial Access.
- MITRE ATT&CK, [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) and [T1213 Data from Information Repositories](https://attack.mitre.org/techniques/T1213/), checked November 13, 2026: T1190 is exploiting "a weakness in an Internet-facing host or system to initially access a network" (Initial Access); T1213 is a Collection technique.
- MITRE ATT&CK, [Getting Started](https://attack.mitre.org/resources/) and the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/): definitions of tactics, techniques, procedures, groups and campaigns.
- Mandiant (Google Cloud), [3CX Software Supply Chain Compromise Initiated by a Prior Software Supply Chain Compromise](https://cloud.google.com/blog/topics/threat-intelligence/3cx-software-supply-chain-compromise) (April 20, 2023): the trojanized X_TRADER installer from Trading Technologies' website, the VEILEDSIGNAL backdoor, the compromised 3CX build environments, and "the first time Mandiant has seen a software supply chain attack lead to another software supply chain attack."
- 3CX, [home page](https://www.3cx.com/), checked November 19, 2026: "trusted by over 350,000 companies worldwide", the basis for "hundreds of thousands of businesses."
- OWASP, [Top 10:2021, A01 Broken Access Control](https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/) and the [Top 10:2025 introduction](https://top10.owasp.org/2025/0x00_2025-Introduction/) ("maintains its position at #1"; A03 Software Supply Chain Failures, A05 Injection), checked November 5, 2026, and the list re-checked November 13, 2026.
- Further reading: [The Unified Kill Chain](https://www.unifiedkillchain.com/), which combines the kill chain with ATT&CK tactics.

---

Previous: [From foothold to impact](12-06_attack-progression.md) (Lesson 12.6)

[Module 12 overview](00_Module_overview.md)

Next: [Threat modeling](12-08_threat-modeling.md) (Lesson 12.8)
