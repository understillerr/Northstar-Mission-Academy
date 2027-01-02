# Lesson 13.5: Backups, RTO and RPO

Module 13: Security architecture and resilience · about 175 minutes · status: reviewed · facts checked 2026-12-13

## Why this matters

On June 27, 2017, the NotPetya malware spread through the global network of A.P. Moller-Maersk, the Danish shipping group, and destroyed its computers. Two accounts describe the recovery: Andy Greenberg's article in *Wired* (August 2018), and a 2019 talk by Maersk's chief technology and information officer, Adam Banks. Treat both as reconstructions. Maersk ran about 150 domain controllers, configured to copy their data to one another so that each could stand in for the others. That design assumed some would survive. It hadn't planned for every one being wiped at once, and without Active Directory nothing else could be rebuilt.

One survived, because a local power cut had taken it offline before the malware arrived. (*Wired* places it in Ghana, Banks in Nigeria.) A local IT worker carried its hard drive to the recovery team, and that one untouched copy became the starting point for rebuilding the whole network.

Maersk recovered because of luck, not design. Its replicas were all online and connected to the same network, so from the attacker's point of view they were all in one failure domain. This lesson replaces that luck with design: backups an attacker can't reach, recovery targets with numbers, and an order of restoration.

## Before you start

This lesson builds on these:

- Snapshots, and why a snapshot on the same disk isn't a backup, from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7).
- Ransomware, recovery interference and volume shadow copies, from [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5).
- Dependencies, from [Software and package trust](../03_Linux_fundamentals/03-03_linux-packages.md) (Lesson 3.3), and checksums, from [Documentation and reproducibility](../08_Scripting_automation_and_version_control/08-08_documentation.md) (Lesson 8.8).
- Symmetric encryption, from [Symmetric and asymmetric encryption](../09_Cryptography_and_PKI/09-02_encryption.md) (Lesson 9.2), and the KEK backup problem, from [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3).
- Domain controllers, from [Active Directory structure](../11_Enterprise_directories/11-01_active-directory.md) (Lesson 11.1).
- Single points of failure and failure domains, from [Availability and graceful degradation](13-04_availability.md) (Lesson 13.4), and requirement B4 (back within 4 business hours, at most 1 hour of uploads lost), from [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1).

You'll also need:

- A terminal: your WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). Run the blocks in order in one terminal, as your ordinary user; every block that needs a folder starts with `cd ~/m13lab/backups`. The outputs shown here were captured in WSL2 Ubuntu 24.04 (GnuPG 2.4.4, tar, jq 1.7.1) in November 2026; the RAID block was run there with Python 3.12.3 in December 2026.
- `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3). A fresh WSL2 Ubuntu may not have it; check with `jq --version` and, if it's missing, install it. This command changes the system, so run it only in WSL2 or the lab guest; it's the only command in this lesson that needs `sudo`:

**Linux**
```
# Install jq
sudo apt install jq
```

- For Try it Part 8, Proxmox VE, a free, open-source virtualization platform (GNU AGPL v3), installed in a VirtualBox VM as the PC & lab setup page "Proxmox VE" shows. The installer is about 1.8 GB and the VM needs 4 GB of RAM, 2 CPUs and a 32 GB disk; no account or subscription is needed. Part 8 ran with Proxmox VE 9.3 in VirtualBox 7.2 on Windows 11 in December 2026. Without it, do Part 8 from the outputs in Check your answers.

**If you have not read one of these, this is enough to start:**

- [Active Directory structure](../11_Enterprise_directories/11-01_active-directory.md) (Lesson 11.1): A domain controller is a server that holds a copy of Active Directory, the database of an organization's accounts and computers, and handles logons. A domain admin controls the whole domain.
- [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3): A key encryption key (KEK) encrypts only other keys, the ones that encrypt the data. It stays inside a key management service (KMS), which unwraps those keys for applications.
- [Availability and graceful degradation](13-04_availability.md) (Lesson 13.4): A failure domain is a set of components that a single fault can take down together, such as a rack or a building. Spare copies help only in different failure domains.

## What you'll be able to do

- Design a protected backup: the 3-2-1 rule, an offline or immutable copy, separate credentials, encryption and an integrity check.
- Define RPO and RTO, and calculate the data loss and recovery time actually achieved from a backup catalog and a timed restore test.
- Explain how full and incremental backups, snapshots, RAID and replication differ, restore a full plus incremental backup correctly, and show on a Proxmox VE host why a snapshot or a protected backup on the same host isn't enough.
- Work out a safe restore order from a dependency list with `tsort`, and recognize a circular dependency that needs a bootstrap plan.
- Explain how disaster recovery and business continuity fit together, choose a cold, warm or hot recovery site from an RTO, and tell tabletop, failover, parallel and full-interruption tests apart.

## Protected backups

### The problem

Almost every organization hit by ransomware had backups. The question that decided their fate was whether the attacker could reach them. Modern ransomware operators look for backup servers, backup consoles and cloud storage keys before they encrypt anything, as the recovery-interference techniques in [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5) showed.

### What makes a backup

A **backup** is a separate copy of data, taken at a known point in time and stored so that it survives the loss of the original, from which the data can be restored. Each word matters: *separate* (not the same disk or the same account), *known point in time* (you know exactly what you'll get back), *survives* (it's not in the same failure domain), and *can be restored* (tested).

The classic design rule is the **3-2-1 rule**: keep at least three copies of important data (the original plus two backups), on at least two different kinds of storage, with at least one copy off-site. Two copies on the same storage system fail together; two copies in one building burn together.

Ransomware added a fourth requirement: at least one copy the attacker can't change. Two designs provide it:

- An **offline backup** is a copy with no live network or account connection to the systems it protects: a disconnected drive or tape in a safe, or, by accident, Maersk's one surviving domain controller. Nothing online can reach it, so nothing online can destroy it. The cost is effort and freshness: someone must connect, copy and disconnect it, so it's usually older than the online copies.
- An **immutable backup** is a copy that the storage itself refuses to change or delete until a set retention period has passed, even for an administrator. Many backup appliances and cloud object stores offer this (often called object lock or write-once storage). It stays online, so it can be fresh, but its protection is only as strong as the storage's own administration: whoever can shorten the retention period or close the account can still destroy it. Ask which mode is on. In Amazon S3 Object Lock, **governance mode** can be bypassed with one permission; in **compliance mode** nobody can shorten the period, and only closing the account removes the copies.

CISA's #StopRansomware Guide sums it up: "Maintain offline, encrypted backups" of critical data, and test them regularly.

Three more design points make a backup trustworthy:

- **Separate credentials.** The backup system has its own administrators and accounts, not domain admin, and its console sits in the management zone from [Trust zones and management paths](13-02_trust-zones.md) (Lesson 13.2). [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3) found the backup software's service account was a domain admin.
- **Encryption.** A backup holds everything, so a stolen backup is a breach. Encrypt it, and keep the key (or the KEK from [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3)) backed up separately, or the backup is unreadable when you need it.
- **Integrity.** Record a checksum when the backup is made and check it before restoring, so corruption or tampering is caught before you rebuild from bad data.

### Worked example: building and checking a protected backup

Northstar's portal data is tiny in this lab: two uploaded files and a database dump, all made up. Make a complete backup with `tar` (a full backup, defined later in this lesson), record its SHA-256, encrypt it with `gpg` using a passphrase file, and copy only the encrypted file and the checksum to an `offsite` folder that stands in for the offline copy.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m13lab/backups && cd ~/m13lab/backups
# Remove anything left from an earlier run so the lab starts clean (-r = folders too, -f = no errors)
rm -rf portal-data restore backup-* *.tar *.gpg *.snar offsite
# Make the stand-in portal data folders: uploads and the database dump
mkdir -p portal-data/uploads/arctic portal-data/db
# Write a small sample-results file into the uploads
printf 'sample,site,result\nA-17,ridge,0.42\n' > portal-data/uploads/arctic/samples.csv
# Write a short report file into the uploads
printf 'Arctic field report, week 44\n' > portal-data/uploads/arctic/report.txt
# Write a stand-in database dump of project members
printf 'project|member\narctic|dana\narctic|jlee\n' > portal-data/db/members.dump
# Make a full backup archive of portal-data (-c = create, -f = archive file; --sort=name makes it repeatable)
tar --sort=name -cf full-1105.tar portal-data
# Record the archive's SHA-256 checksum in a file next to it
sha256sum full-1105.tar > full-1105.tar.sha256
# Make sure gpg's home folder exists, readable only by you (-m 700)
mkdir -p -m 700 ~/.gnupg
# Write the lab passphrase to a file and make it readable only by you (600)
printf 'lab-backup-passphrase-not-real\n' > backup.pass && chmod 600 backup.pass
# Encrypt the archive with the passphrase from the file (--symmetric, AES256), no prompt (--batch, loopback), output to full-1105.tar.gpg
gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file backup.pass \
    --symmetric --cipher-algo AES256 -o full-1105.tar.gpg full-1105.tar
# Make the stand-in off-site folder and copy only the encrypted archive and its checksum there
mkdir -p offsite && cp full-1105.tar.gpg full-1105.tar.sha256 offsite/
# List the files inside the archive (-t = list)
tar -tf full-1105.tar
# Show what went off-site
ls offsite
```

```text
portal-data/
portal-data/db/
portal-data/db/members.dump
portal-data/uploads/
portal-data/uploads/arctic/
portal-data/uploads/arctic/report.txt
portal-data/uploads/arctic/samples.csv
full-1105.tar.gpg
full-1105.tar.sha256
```

In `tar`, `-c` creates an archive, `-t` lists one, `-x` extracts one, and `-f` names the archive file. In `gpg`, `--symmetric` encrypts with a passphrase instead of a key pair, `--passphrase-file` reads that passphrase from a file, `--batch` and `--pinentry-mode loopback` stop it from opening a password prompt, and `-o` names the output file. The archive holds every file, in name order (`--sort=name` makes the archive repeatable). Only the encrypted archive and its checksum go off-site; the plaintext `.tar` and the passphrase file stay behind. In a real design the passphrase would live in a secret manager, with its own separate backup.

Now play the restorer. Decrypt the off-site copy (`-d` means decrypt), check it, then corrupt one byte of the decrypted archive and check again. The `dd` line overwrites the single byte at offset 600 with an `X` (`seek=600`) and leaves the rest of the file alone (`conv=notrunc`):

**Linux**

```bash
# Work in the off-site folder, as the restorer
cd ~/m13lab/backups/offsite
# Decrypt the off-site copy (-d) with the passphrase file, writing full-1105.tar
gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file ../backup.pass \
    -o full-1105.tar -d full-1105.tar.gpg
# Check the decrypted archive against the recorded checksum (-c = check)
sha256sum -c full-1105.tar.sha256
# Corrupt one byte: write an X at offset 600 (seek=600) without cutting the rest of the file (conv=notrunc)
printf 'X' | dd of=full-1105.tar bs=1 seek=600 conv=notrunc status=none
# Check again and print the exit status
sha256sum -c full-1105.tar.sha256; echo "exit $?"
# Delete the decrypted copy
rm full-1105.tar
```

```text
full-1105.tar: OK
full-1105.tar: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
exit 1
```

The decrypted archive matches the checksum taken when the backup was made, so you know you have exactly what was saved. After one byte changes, `sha256sum` reports `FAILED` and exits with status 1, so a restore script can stop before it rebuilds the portal from damaged data. (AES on its own doesn't detect changes, but the encrypted packet format `gpg` writes includes its own integrity check, so tampering with the `.gpg` file itself would make decryption fail; the separate checksum covers corruption at any stage, and works for backups that aren't encrypted.)

### Check your understanding

1. Northstar keeps nightly backups on a NAS in the server room, joined to the domain, and copies them weekly to a second NAS in the same room. Which parts of the 3-2-1 rule does that meet and miss, and what would an attacker with domain admin do?
2. A manager asks whether to buy offline or immutable backups. Explain the trade-off between them.
3. A colleague wants the backup system to use the domain's admin accounts for convenience. Explain why its administrators and credentials should be separate.

## RTO and RPO

### The problem

"We have backups" doesn't answer the two questions the business actually asks after an incident: how much work did we lose, and when can we work again? Both answers are set long before the incident, by how often backups run, which copies survive, and how fast restoration really is.

### Two objectives

The **recovery point objective (RPO)** is the maximum amount of data, measured in time, that the business can afford to lose: the point in time to which data must be recovered after an outage. If Northstar's RPO is one hour, a failure at 14:37 must be recoverable to 13:37 or later. RPO drives backup *frequency*: you can't meet a one-hour RPO with nightly backups.

The **recovery time objective (RTO)** is the maximum time a system's recovery may take before the outage harms the organization's mission: in NIST's words, how long a system's components "can be in the recovery phase" before the mission is hurt. NIST also defines the maximum tolerable downtime (MTD): how long the business process itself can be disrupted "without causing significant harm to the organization's mission." The RTO has to be shorter than the MTD. RTO drives recovery *speed*: restore throughput, spare hardware, rehearsed procedures. Requirement B4 from [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1) is exactly these two numbers: an RTO of 4 business hours and an RPO of 1 hour for the portal. Both terms are defined in NIST SP 800-34 Rev. 1, the U.S. government's contingency planning guide. Deciding the numbers is a business decision. The business impact analysis in [Risk registers and treatment](../27_Governance_risk_and_compliance/27-01_risk-management.md) (Lesson 27.1), which estimates how long each process can be down, is where they get their basis.

The design lesson is that the objectives are only targets. What you'll *achieve* depends on two facts you can measure:

- **Achieved RPO** is the time between the incident and the newest backup that survived it and can be restored. Backups that the attacker encrypted, or that failed, don't count. After an attack there's one more condition: the copy must also be older than the first known activity of the intruder, and be checked before anyone relies on it. Intruders are often inside for days before they encrypt anything, and a backup made in those days holds their accounts, tasks and tools along with your data.
- **Achieved RTO** is how long a real restore takes, plus everything around it: noticing, deciding, rebuilding infrastructure, checking, reopening.

A **restore test** is restoring a backup into a clean environment, on purpose, to prove it can be restored, that the result is complete and correct, and how long it takes. It's the control test from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9), applied to backups. An untested backup has an unknown RTO, and quite possibly an infinite one.

### Worked example: a timed restore test

This script restores the off-site backup into an empty folder, checks it, compares it with the live data and times each step:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/backups
# Write restore-test.sh: restores the off-site backup into a clean folder (decrypt, check, extract, compare) and times each step
cat > restore-test.sh <<'EOF'
#!/bin/bash
# Restore the off-site backup into a clean folder, verify it, and time each step.
set -e
step() { now=$(date +%s.%N); printf '%-28s %6.3f s\n' "$1" "$(echo "$now - $last" | bc)"; last=$now; }
rm -rf restore && mkdir restore && cd restore
start=$(date +%s.%N); last=$start
gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file ../backup.pass \
    -o full-1105.tar -d ../offsite/full-1105.tar.gpg;     step "decrypt"
sha256sum --quiet -c ../offsite/full-1105.tar.sha256;     step "check integrity"
tar -xf full-1105.tar;                                    step "extract"
diff -r portal-data ../portal-data;                       step "compare with live data"
printf '%-28s %6.3f s\n' "total" "$(echo "$(date +%s.%N) - $start" | bc)"
EOF
# Make it executable
chmod +x restore-test.sh
# Run the restore test
./restore-test.sh
```

```text
decrypt                       0.117 s
check integrity               0.004 s
extract                       0.004 s
compare with live data        0.003 s
total                         0.130 s
```

In the script, `date +%s.%N` prints the current time as seconds (with nanoseconds) since 1970, `bc` is a calculator that subtracts one reading from the next, and `printf '%-28s %6.3f s\n'` prints the step name padded to 28 characters and the seconds with three decimals. Your times will differ from run to run and machine to machine; these are from one real run. `set -e` makes the script stop at the first failed step, so a bad checksum or a difference from the live data ends the test with an error instead of a misleading "total." At this size the whole restore takes a fraction of a second, and most of that is the decrypt step, which is mostly `gpg` starting up. That's the point to notice: a test on a toy dataset tells you the *procedure* works, not how long the real one takes. RTO evidence must come from restoring the real data, at real size, on the hardware you'd really use.

### Worked example: achieved RPO and RTO from a backup catalog

Northstar's backup catalog records each backup job, and the record of last quarter's full-size restore test. The entries are made up for this lesson. The scenario: ransomware hit the portal at 14:37 on November 5, and the attacker encrypted every backup on the portal's own host. (This is an example of its own, made up to practice the numbers. It isn't the break-in on portal01 that Module 16 works through.)

Two kinds of backup appear in the catalog, and the next section explains them fully. A *full* backup holds everything. An *incremental* backup holds only what changed since the backup named in its `base`, so a full restore needs that base, and the base's own base, too. Each night at 01:00 the portal's host and the second site each get a full copy, at 02:00 a full copy goes offline, and every hour from 02:00 the first two get an incremental. Writing 26 hourly entries by hand would be slow, so `jq` builds them.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/backups
# Write make-catalog.jq: the three full copies, then the hourly incrementals from 02:00 to 14:00, each based on the copy of the hour before (sample data)
cat > make-catalog.jq <<'EOF'
def hh: tostring | if length < 2 then "0" + . else . end;
def hourly($copy; $status): range(2; 15)
  | {id: "\($copy)-\(hh)", time: "2026-11-05T\(hh):00:00Z", type: "incremental",
     base: "\($copy)-\(. - 1 | hh)", copy: $copy, status: $status};
{incident: "2026-11-05T14:37:00Z", target_rpo_minutes: 60, target_rto_hours: 4,
 backups: [
  {id: "same-host-01",   time: "2026-11-05T01:00:00Z", type: "full", copy: "same-host",   status: "ok"},
  {id: "second-site-01", time: "2026-11-05T01:00:00Z", type: "full", copy: "second-site", status: "ok"},
  {id: "offline-02",     time: "2026-11-05T02:00:00Z", type: "full", copy: "offline",     status: "ok"},
  hourly("same-host"; "ok"),
  hourly("second-site"; "failed")],
 encrypted_by_attacker: ["same-host"],
 last_restore_test: {started: "2026-08-14T09:05:00Z", finished: "2026-08-14T12:20:00Z", size_gb: 180}}
EOF
# Build catalog.json from it (-n = no input file)
jq -n -f make-catalog.jq > catalog.json
# List the full copies and the last two hourly ones of each kind, one line each (-c = compact)
jq -c '.backups[] | select(.type == "full" or .time >= "2026-11-05T13")' catalog.json
# Write rpo.jq: find the newest copy that can be restored (it and every copy it's based on succeeded and survived) and work out the minutes of data lost
cat > rpo.jq <<'EOF'
.incident as $i | .encrypted_by_attacker as $lost | .target_rpo_minutes as $t
  | INDEX(.backups[]; .id) as $by
  | def restorable: .status == "ok" and (.copy | IN($lost[]) | not)
      and (.type == "full" or ($by[.base // ""] | restorable));
  [.backups[] | select(.time <= $i and restorable)]
  | if length == 0 then "no surviving copy" else max_by(.time) as $b
  | ((($i | fromdateiso8601) - ($b.time | fromdateiso8601)) / 60) as $m
  | "newest surviving copy: \($b.time) (\($b.copy)), not yet shown clean\ndata lost: \($m) minutes (target \($t))" end
EOF
# Run it on the catalog (-f = read the filter from the file)
jq -r -f rpo.jq catalog.json
# Work out how long the last restore test took and how much of the 4-hour RTO that leaves
jq -r '.last_restore_test as $r | .target_rto_hours as $t
  | ((($r.finished | fromdateiso8601) - ($r.started | fromdateiso8601)) / 3600) as $h
  | "restore of \($r.size_gb) GB took \($h) hours; \($t - $h) hours of the \($t)-hour target left for everything else"' catalog.json
```

```text
{"id":"same-host-01","time":"2026-11-05T01:00:00Z","type":"full","copy":"same-host","status":"ok"}
{"id":"second-site-01","time":"2026-11-05T01:00:00Z","type":"full","copy":"second-site","status":"ok"}
{"id":"offline-02","time":"2026-11-05T02:00:00Z","type":"full","copy":"offline","status":"ok"}
{"id":"same-host-13","time":"2026-11-05T13:00:00Z","type":"incremental","base":"same-host-12","copy":"same-host","status":"ok"}
{"id":"same-host-14","time":"2026-11-05T14:00:00Z","type":"incremental","base":"same-host-13","copy":"same-host","status":"ok"}
{"id":"second-site-13","time":"2026-11-05T13:00:00Z","type":"incremental","base":"second-site-12","copy":"second-site","status":"failed"}
{"id":"second-site-14","time":"2026-11-05T14:00:00Z","type":"incremental","base":"second-site-13","copy":"second-site","status":"failed"}
newest surviving copy: 2026-11-05T02:00:00Z (offline), not yet shown clean
data lost: 757 minutes (target 60)
restore of 180 GB took 3.25 hours; 0.75 hours of the 4-hour target left for everything else
```

The picture puts the catalog on a timeline.

![The backup catalog example on a timeline for November 5. The 02:00 offline full backup survives. The same-host copies, a full one at 01:00 and then one every hour, are encrypted with the host. The second site has a full copy from 01:00, but every hourly copy there from 02:00 to 14:00 had failed. Ransomware hits at 14:37, so the newest surviving copy is 02:00, not yet shown clean: 757 minutes of data lost against a 60-minute RPO. The last full-size restore test took 3.25 hours of the 4-hour RTO, leaving 0.75 hours for everything else.](assets/13-05-catalog-timeline.svg)

The filter in `rpo.jq` keeps only backups that succeeded, were taken before the incident and aren't on a copy the attacker destroyed. For an incremental it asks the same of its base, then of the base's base, all the way back to a full copy; a base that isn't in the catalog counts as missing. From what's left it picks the newest.

The new pieces: `range(2; 15)` counts from 2 to 14, and `def` gives a piece of filter a name, here `hourly` to build entries and `restorable` to test one. `INDEX(.backups[]; .id)` builds a lookup table, so `$by[.base // ""]` finds the copy an incremental is based on (`// ""` stands in an empty name when there's no `base`), and the `if` prints `no surviving copy` when nothing is left. `.incident as $i` saves a value under a name for later, `IN($lost[])` is true when the copy's name is in the destroyed list (and `not` flips it), `max_by(.time)` picks the entry with the largest time, `fromdateiso8601` turns a time like `2026-11-05T14:37:00Z` into seconds since 1970, and `\(...)` inside a string inserts a value.

Every time in the catalog ends in `Z`, meaning UTC, so the incident was at 14:37 UTC. That's also why `.time <= $i` works: it compares the times as text, which gives the right answer only when every time has the same format and the same zone. A real catalog with mixed time zones must be converted to one zone first.

On paper Northstar meets its RPO: there was a successful hourly backup at 14:00, 37 minutes before the incident. In reality that copy was on the same host and was encrypted with everything else, and at the second site every hourly job since 02:00 had *failed*, thirteen in a row, without anyone noticing. One failed job alone wouldn't have cost this much: with the 13:00 copy intact the loss would have been 97 minutes. The newest surviving copy is the 02:00 offline one: 757 minutes, more than 12 hours of research uploads lost, against a target of 60.

The result also says *not yet shown clean*, because the filter can't know. The catalog records when each copy was made and whether the job succeeded, and nothing about when the attacker got in. If the investigation finds the first sign of the intruder at 23:00 the evening before, the 02:00 copy holds whatever they left behind, the restore point moves back to an older copy, and the loss grows. So 757 minutes is the best case.

The last line is RTO. Last quarter's restore of the full 180 GB database took 3 hours 15 minutes. That leaves 45 minutes of the 4-hour target for noticing the attack, deciding to restore, rebuilding the server, checking the data and reopening the portal, which is not realistic. Northstar knows this only because it ran a full-size restore test, and it now has two concrete fixes to fund: alerting on every failed or missed backup job, and a faster restore path.

### Check your understanding

4. A backup runs every 4 hours, and an incident happens 3 hours 50 minutes after the last one. What's the achieved RPO if that last backup survives? What if it was destroyed and the one before it survives?
5. Why doesn't a successful restore test on a 1 MB sample tell you whether you'll meet a 4-hour RTO?
6. Which of Northstar's two problems in the catalog example is a detective control failure, and which control would fix it?

## Snapshots and backups

### The problem

Storage systems, hypervisors and cloud providers all offer snapshots, and they're fast and cheap, so it's tempting to count them as backups. Backup software offers full and incremental backups, and it's tempting to keep only the cheap incrementals. Both shortcuts work right up to the restore that matters.

### Full, incremental and snapshot

A **full backup** copies all the selected data every time. It's the simplest to restore (one archive) and the slowest and largest to make.

An **incremental backup** copies only what changed since the previous backup of any kind. It's small and fast, but a restore needs the last full backup *plus every incremental since*, applied in order; lose one link and everything after it is suspect. (A *differential* backup, a third kind, copies everything changed since the last *full* backup, so a restore needs only the full and the newest differential, at the cost of differentials growing each day.)

A snapshot, as you saw in [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), is a point-in-time copy kept by the storage system or hypervisor itself, usually by recording only the blocks that change afterward. Snapshots are excellent for fast rollback after a bad update. But they share the original's storage, its administrators and usually its failure domain: if the disk array fails, or an attacker gets the hypervisor or storage console, the snapshots go with the data. Windows volume shadow copies, deleted by ransomware in [Malware types](../12_Threats_attacks_and_threat_modeling/12-05_malware-types.md) (Lesson 12.5), are snapshots. Use them beside real backups, never instead. A snapshot can be the *source* of a backup (copying from a frozen point in time gives a consistent copy), and that's one of its best uses.

### RAID and replication

Two more storage features get counted as backups, and neither is one.

**RAID** (redundant array of independent disks) combines several disks so the data survives the failure of a disk. The Linux kernel's `md` driver documentation describes the common levels. RAID 0 stripes data across the disks (a striped array) and has zero redundancy. RAID 1 is a mirror: every disk holds the same data, and every change is written to all of them. RAID 5 stripes data across the disks and adds a parity block to each stripe, spread over all the disks; the parity is the exclusive-or (XOR) of the stripe's data blocks, so the array keeps working if any one disk fails and can recalculate its data from the rest. RAID 6 adds a second parity and survives the loss of any two disks. RAID 10 combines mirroring and striping.

**Replication** is writing the same data to at least two separate locations, as NIST's storage guide SP 800-209 puts it, usually from production to a disaster recovery site. *Synchronous* replication copies each change in real time; *asynchronous* replication copies after a delay, continuously or on a schedule, and the RTO and RPO goals set how long that delay may be.

Both protect against losing hardware. Neither protects against a mistake or an attacker, because both copy the bad change faithfully: a deleted file is deleted on every mirror, and a volume that ransomware encrypts is encrypted on the replica moments later. SP 800-209 marks the difference: unlike replication, continuous data protection journals the changes and can play the data back to earlier points in time. This toy stripe shows both halves, a disk rebuilt from parity and then a bad write that the parity faithfully protects:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/backups
# Write raid.py: a toy RAID 5 stripe of three data blocks and one XOR parity block
cat > raid.py <<'EOF'
#!/usr/bin/env python3
"""A toy RAID 5 stripe: three 8-byte data blocks on three disks, plus one XOR parity block."""

def xor(*blocks):
    out = bytearray(len(blocks[0]))
    for block in blocks:
        for i, byte in enumerate(block):
            out[i] ^= byte
    return bytes(out)

disks = [b'SAMPLES1', b'REPORTS2', b'MEMBERS3']
parity = xor(*disks)
print('parity          ', parity.hex())
# Disk 1 fails: rebuild its block from the other two and the parity
rebuilt = xor(disks[0], disks[2], parity)
print('rebuilt disk 1  ', rebuilt, rebuilt == disks[1])
# Ransomware writes over disk 0's block through the file system; the array updates the parity to match
disks[0] = b'XXXXXXXX'
parity = xor(*disks)
# Disk 0 now fails: the rebuild faithfully returns what was last written
print('rebuilt disk 0  ', xor(disks[1], disks[2], parity))
EOF
# Run it
python3 raid.py
```

```text
parity           4c41505d5b435330
rebuilt disk 1   b'REPORTS2' True
rebuilt disk 0   b'XXXXXXXX'
```

`xor` combines blocks byte by byte with `^=`, Python's exclusive-or. XOR has the property RAID relies on: XOR the parity with every surviving block and what's left is the missing block. That's how disk 1 came back. But the array has no idea which writes are wanted; when ransomware wrote `XXXXXXXX`, the parity was updated to match, and the rebuild returned the encrypted data perfectly. RAID and replication keep a service running through a dead disk or a lost site. Recovering from a bad change takes a backup from before it.

### Worked example: full and incremental backups with GNU tar

GNU `tar` can make incremental backups with `--listed-incremental`: it keeps a snapshot file (`portal.snar` here; it's tar's record of what it has seen, not a storage snapshot) and backs up only what changed since that record. Make a level 0 (full) backup, change the data (one file edited, one added, one deleted), then make a level 1 backup:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/backups
# Make a fresh folder inc with a copy of the portal data and move into it
rm -rf inc && mkdir inc && cp -r portal-data inc/ && cd inc
# Make the level 0 (full) backup, recording what tar saw in the snapshot file portal.snar
tar --sort=name --listed-incremental=portal.snar -cf level0.tar portal-data
# Keep a copy of the snapshot file as it was after level 0
cp portal.snar portal.snar.level0
# Change the data: add a line to samples.csv (>> appends)
printf 'A-18,ridge,0.37\n' >> portal-data/uploads/arctic/samples.csv
# Add a new file
printf 'notes\n' > portal-data/uploads/arctic/notes.txt
# Delete a file
rm portal-data/uploads/arctic/report.txt
# Make the level 1 (incremental) backup: only what changed since the snapshot file's record
tar --sort=name --listed-incremental=portal.snar -cf level1.tar portal-data
# For each archive, list its files with size and path (-v = sizes and dates; awk skips folders)
for t in level0.tar level1.tar; do echo "== $t"; tar -tvf $t | awk '$1 !~ /^d/ {print $3, $6}'; done
```

```text
== level0.tar
39 portal-data/db/members.dump
29 portal-data/uploads/arctic/report.txt
35 portal-data/uploads/arctic/samples.csv
== level1.tar
6 portal-data/uploads/arctic/notes.txt
51 portal-data/uploads/arctic/samples.csv
```

The listing shows each file's size in bytes and its path (the `awk` filter hides directory entries). The full backup holds all three files. The incremental holds only the new `notes.txt` and the changed `samples.csv`, now 51 bytes. `members.dump` didn't change, so it isn't there. The deletion of `report.txt` isn't a file at all. For every directory, the incremental stores the list of names that existed when it was made; `report.txt` is missing from that list, so a restore that uses the list removes it. The `cp portal.snar portal.snar.level0` line keeps a copy of the snapshot file as it was after level 0, because tar updates `portal.snar` in place on every run: copying it back before a later run gives you another level 1 against the full backup instead of a level 2 against this one. (`--listed-incremental` can be shortened to `-g`.)

Restore correctly, into an empty folder: the full backup first, then the incremental, both with `--listed-incremental=/dev/null` so tar applies the recorded deletions. Never restore this way over live data that has newer files: tar deletes whatever isn't on the archive's lists.

**Linux**

```bash
# Work in the incremental folder
cd ~/m13lab/backups/inc
# Make an empty restore folder r and move into it
rm -rf r && mkdir r && cd r
# Restore the full backup first (-x = extract; this option makes tar apply recorded deletions)
tar --listed-incremental=/dev/null -xf ../level0.tar
# Then restore the incremental on top of it
tar --listed-incremental=/dev/null -xf ../level1.tar
# Compare the restored tree with the live data and say so if they match (-r = whole folders)
diff -r portal-data ../portal-data && echo "restore matches the live data"
# List the restored uploads
ls portal-data/uploads/arctic
```

```text
restore matches the live data
notes.txt
samples.csv
```

The restored tree is identical to the live one: `samples.csv` has its new line, `notes.txt` is there, and `report.txt` is gone, exactly as it was when level 1 was taken. Try it part 4 shows what happens if you restore the incremental on its own, and part 5 what happens if you apply the archives in the wrong order.

### Check your understanding

7. Northstar takes a full backup every Sunday and incrementals Monday to Saturday. The portal fails on Thursday afternoon. Which archives does the restore need, in what order?
8. The hypervisor team says, "We snapshot every VM hourly, so we already meet the one-hour RPO." What two questions should you ask before agreeing?
9. Why did the incremental archive contain nothing for `members.dump`, and why doesn't that make it unsafe to restore?

## Dependency order and continuity

### The problem

Restoring one server is a technical task. Restoring an organization is a sequencing problem. The portal app can't start without its database; the database's files are encrypted with keys from the KMS; signing in needs the identity provider, which needs the domain controllers, which need DNS.

### Restore order

A **restore order** is the documented sequence in which systems are recovered, so that every system's dependencies are already working when it starts. It comes straight from a dependency list: for each system, what must be running first. That list is a graph, and putting a graph's items in an order where everything comes after what it depends on is called a topological sort. The coreutils tool `tsort` does exactly that.

Two practical rules:

- Foundations come first: power, network, storage, DNS, directory and identity, key management. They're also the systems most likely to be forgotten in backup plans, because they "never go down." Back them up as carefully as the data, and the KEK problem from [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3) lands here: if the KMS can't be restored, nothing encrypted can be.
- Watch for cycles. If A needs B to start and B needs A, no order works, and you need a documented bootstrap step that breaks the loop. Active Directory with DNS hosted on the domain controllers themselves is the classic case.

### Disaster recovery and business continuity

**Disaster recovery** is the set of plans and technical procedures for restoring IT systems and data after a major disruption: the backups, restore order, rebuild steps and tested runbooks. **Business continuity** is broader: keeping the organization's essential functions running during and after the disruption, including manual workarounds while IT is down. For Northstar, disaster recovery is restoring the portal; business continuity is how field researchers keep collecting and labeling samples on paper or a standalone laptop for the hours it takes. [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5) covers trusted restoration after an intrusion, where you must also be sure the restored systems are clean.

### Recovery sites and how to test them

If the primary site is gone, the restore order needs somewhere to run. NIST's SP 800-34 describes three common kinds of alternate site, set apart by how ready they are:

- A **cold site** has the basic infrastructure and environmental controls, such as electricity and cooling, but no equipment or telecommunications in place. It's the cheapest and the slowest: everything has to be acquired, installed, tested and loaded with backups, which can take days to weeks.
- A **warm site** has the cold site's infrastructure plus enough computer and telecommunications equipment to run the system, but the equipment isn't loaded with the software or data. Recovery there takes several hours to several days. A geographically separate test environment is one example.
- A **hot site** has fully working equipment, the current production software and storage for the data, which is kept nearly current, so it can take over quickly. SP 800-34's example is two identical systems in production at separate locations, each built to carry the full workload with data continuously synchronized. It's the most expensive option.

SP 800-34 also describes mirrored sites, fully redundant with automated real-time mirroring, and mobile sites, transportable shells fitted with the equipment a system needs. NIST's SP 800-53 adds two conditions in control CP-7: the alternate site is geographically distinct from the primary (and failing over to a cloud provider can count as one), and it has security controls equivalent to the primary's. A recovery site with weaker controls is where an attacker would choose to meet you.

The RTO picks the site. Northstar's B4 says back within 4 business hours: a cold site can't meet that, and a warm site that needs hours to load data is at best borderline. That points to a hot site, or a cloud region kept ready to receive the restore order above. A hot site's synchronized data is replication, so the offline copies from earlier in this lesson are still needed behind it.

A plan nobody has tried is a guess. SP 800-53's CP-4 lists the ways to test one: checklists, walk-throughs and tabletop exercises, simulations (parallel or full interrupt), and comprehensive exercises. A tabletop is discussion only, as you'll run in [Learning from incidents](../16_Incident_response/16-06_post-incident.md) (Lesson 16.6). A failover test switches a service to its standby on purpose, to prove that the health checks and switch-over from [Availability and graceful degradation](13-04_availability.md) (Lesson 13.4) really work. A **parallel test** (the Security+ objectives call it parallel processing) goes further: staff bring the critical systems up at the alternate site and run real processing there, to prove the systems can be recovered and the procedures work, while production stays where it is. A **full-interruption test** actually moves the work: it imitates a real emergency as closely as possible, with the recovery site processing the real data and transactions, so it needs careful planning to avoid hurting the business. For high-impact systems, SP 800-34 asks for a full-scale functional exercise that includes failing the system over to the alternate location.

### Restoring after an attack

A failed disk or a flood is over when it's over. An intruder may still be inside, watching the restore. After an attack, four rules apply to every system in the restore order:

1. **Isolate.** Cut the affected systems off from the network and from the surviving backups. Leave them running where you can, and save the evidence before anything is wiped.
2. **Close the way in.** Fix the hole they used, disable or reset the accounts they used, and end those accounts' sessions. Remove any account they created, and replace every password and key that was stored on the affected systems, administrators first. Otherwise the restored system falls the same way.
3. **Restore data onto fresh systems.** Build the servers new from trusted media and bring back data, not whole machines. Take the newest copy from before the first known activity of the intruder.
4. **Check before you reconnect.** Look in the restored copy for what the investigation found: unknown accounts, scheduled tasks, services and program files. Only then does the system rejoin the network.

*Eradication and recovery*, linked above, does all four for Northstar's portal.

### Worked example: Northstar's restore order

Each line of the dependency list says "this must work first, then that." The list is made up for this lesson, but it's in the format `tsort` reads: two names per line. `grep` removes the comment line first.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/backups
# Write deps.txt: the dependency list, one "needed first, then" pair per line
cat > deps.txt <<'EOF'
# needed-first  then
power           storage
power           network
network         dns
storage         ad-dc
dns             ad-dc
ad-dc           idp-sync
storage         kms
kms             portal-db
storage         portal-db
idp-sync        portal-app
portal-db       portal-app
dns             portal-app
portal-app      portal-proxy
EOF
# Drop the comment line (-v = lines that don't match) and let tsort print an order that respects every pair
grep -v '^#' deps.txt | tsort
```

```text
power
network
storage
dns
kms
ad-dc
portal-db
idp-sync
portal-app
portal-proxy
```

`tsort` printed an order in which every system comes after everything it needs. The KMS comes before the portal database, because the database's encrypted files are useless without it. Several valid orders often exist (DNS and the KMS could swap, since neither needs the other); `tsort` prints one of them, and a team can restore systems that don't depend on each other at the same time.

Now add the dependency that real AD-integrated DNS has: the DNS service runs on the domain controller, so `dns` needs `ad-dc` too.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/backups
# Copy the dependency list
cp deps.txt deps-cycle.txt
# Add a pair that makes a loop: DNS needs the domain controller (>> appends)
echo "ad-dc           dns" >> deps-cycle.txt
# Sort it, show only tsort's errors, and print tsort's exit status (PIPESTATUS[1] = the second command's status)
grep -v '^#' deps-cycle.txt | tsort 2>&1 >/dev/null; echo "exit ${PIPESTATUS[1]}"
```

```text
tsort: -: input contains a loop:
tsort: ad-dc
tsort: dns
exit 1
```

`tsort` finds the loop, names the two systems in it and exits with status 1. No order satisfies "DNS before the domain controller" and "the domain controller before DNS," so the restore plan needs a bootstrap step that's decided in advance: restore the first domain controller from its own backup with its DNS role together, pointing at itself for name resolution, then bring up everything else. Microsoft's Active Directory forest recovery guide describes exactly this: restore one writable domain controller from backup in each domain, starting with the forest root domain, and configure the forest root's restored domain controller with its own IP address as its preferred DNS server.

**If the intruder may have reached a domain controller, restoring the directory brings stolen passwords back.** The backup holds the password hash of every account, and the intruder may have a copy. Follow the four rules above, but before rule 4 reconnects the controller:

1. Disable again the accounts rule 2 disabled. Give every administrator account, and any account that may replicate the directory, a new password. Reset the controller's own computer account twice.
2. Reset `krbtgt`, the account whose key seals every ticket-granting ticket, twice. After one reset the old key still works. After a suspected theft the incident lead decides how long to wait in between ([Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7)).

Then replace the rest: service accounts, trusts, other computer accounts and users. The `krbtgt` resets don't change those.

### Check your understanding

10. Why does the KMS need to come before the portal database in the restore order?
11. `tsort` reports a loop between the backup server and the domain controller: the backup server needs AD to authenticate operators, and AD's backup is stored on the backup server. How would you break it?
12. Give one disaster recovery action and one business continuity action Northstar could plan for a two-day portal outage.

## Common mistakes

**Keeping every backup where the attacker can reach it.** Backups on domain-joined servers, deletable with the same admin accounts, are the second thing ransomware destroys. Keep at least one offline or immutable copy with separate credentials.

**Never restoring.** Backup jobs that report "success" can still produce copies that are incomplete, corrupt or impossible to decrypt. Run restore tests at real size, on a schedule, and record the time.

**Counting snapshots as backups.** A snapshot shares the original's storage, administrators and failure domain. Use snapshots for quick rollback and as a consistent source for real backups.

**Forgetting the foundations until the disaster.** Without the domain controllers, DNS, the KMS keys and the backup system's own configuration, the data backups can't be used. Back them up and test them, and write down and rehearse the restore order with its bootstrap steps, because cycles are easy to find in a list and hard to discover with everything down.

**Restoring the newest copy without asking whether it's clean.** After an attack, the newest surviving copy may hold the intruder's account or task. Find the first known sign of them, choose a copy from before it, and check the copy before you reconnect anything.

## Try it

This exercise takes about 85 minutes, in eight parts: 45 for Parts 1 to 7 and 40 for Part 8, plus Proxmox VE's download and install. Work in `~/m13lab/backups` for every part unless a part says otherwise; Part 8 works in a Proxmox VE VM and Windows PowerShell instead, and needs none of the earlier files. You need the files the worked examples made: `catalog.json` and `rpo.jq` (parts 1, 2 and 7), `offsite/full-1105.tar.gpg` and `backup.pass` (part 3), `inc/level0.tar` and `inc/level1.tar` (parts 4 and 5), and `deps.txt` (part 6). If `ls catalog.json rpo.jq backup.pass deps.txt inc/level1.tar` reports a missing file, rerun every worked-example block in this lesson in order, starting with the first one; together they take a few seconds and rebuild everything.

**Part 1: Achieved RPO if the same-host copies had survived**

Purpose: See how much of the RPO result depends on the attacker not reaching a copy.

Do: Run the catalog example's filter on the original catalog again, then make a version of the catalog where nothing was encrypted and run the filter on that:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/backups
# Run the filter on the original catalog
jq -r -f rpo.jq catalog.json
# Copy the catalog with nothing destroyed by the attacker
jq '.encrypted_by_attacker = []' catalog.json > catalog-v2.json
# Run the filter on that copy
jq -r -f rpo.jq catalog-v2.json
```

```text
newest surviving copy: 2026-11-05T02:00:00Z (offline), not yet shown clean
data lost: 757 minutes (target 60)
newest surviving copy: 2026-11-05T14:00:00Z (same-host), not yet shown clean
data lost: 37 minutes (target 60)
```

Expected: Four lines. The first two must match the catalog example exactly (the 02:00 offline copy, 757 minutes), which proves you start from the same catalog. The last two are the result for `catalog-v2.json`: note the copy and the minutes lost.

If it differs: A `jq: error` with `compile error` means a typing slip in `rpo.jq`: run the catalog example's block again, which rewrites the file and the catalog. `jq: command not found` means jq isn't installed; see "Before you start." If `catalog.json` or `rpo.jq` is missing, rerun the catalog example.

**Part 2: Achieved RPO if the second-site copy had worked**

Purpose: Measure what the unnoticed failures of the hourly second-site jobs cost, and see why repairing only the last one wouldn't help.

Do: Go back to the real scenario, but mark all of those jobs as successful. The left side of `=` picks the `status` field of every backup whose copy is `second-site`, and `=` sets it to `"ok"`; the rest of the file is copied unchanged. Then try it with only the 14:00 job marked:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/backups
# Copy the catalog with every second-site backup marked ok
jq '(.backups[] | select(.copy == "second-site") | .status) = "ok"' catalog.json > catalog-v3.json
# Run the filter on that copy
jq -r -f rpo.jq catalog-v3.json
# Copy the catalog with only the 14:00 second-site backup marked ok
jq '(.backups[] | select(.id == "second-site-14") | .status) = "ok"' catalog.json > catalog-v4.json
# Run the filter on that copy
jq -r -f rpo.jq catalog-v4.json
```

```text
newest surviving copy: 2026-11-05T14:00:00Z (second-site), not yet shown clean
data lost: 37 minutes (target 60)
newest surviving copy: 2026-11-05T02:00:00Z (offline), not yet shown clean
data lost: 757 minutes (target 60)
```

Expected: Four lines, two for each version of the catalog. Write down which copy was used each time, the minutes lost, why the second version is no better than the real one, and which control would have made the first version the real outcome.

If it differs: `Could not open rpo.jq` means the catalog example hasn't been run in this folder: run its block first.

**Part 3: A damaged backup is refused before you restore it**

Purpose: See the integrity check in `gpg`'s encrypted format stop a restore from a tampered copy.

Do: Work on a copy, so the real off-site file stays good. Change one byte, try to decrypt, and look at the exit status:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/backups
# Copy the encrypted backup
cp offsite/full-1105.tar.gpg tampered.gpg
# Change one byte of the copy at offset 60 in place
printf 'X' | dd of=tampered.gpg bs=1 seek=60 conv=notrunc status=none
# Try to decrypt the changed copy and print the exit status
gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file backup.pass \
    -o tampered.tar -d tampered.gpg; echo "exit $?"
# Delete both test files
rm -f tampered.gpg tampered.tar
```

```text
gpg: Fatal: zlib inflate problem: invalid code -- missing end-of-block
exit 2
```

Expected: A line starting `gpg: Fatal:` and an exit status other than 0. The real run printed `gpg: Fatal: zlib inflate problem: invalid code -- missing end-of-block` and `exit 2`: the changed byte garbled the compressed data inside the encrypted file, so `gpg` stopped while unpacking it. Each encryption uses a fresh random key, so the damaged byte turns into different garbage each time, and your line may name a different zlib problem, such as `invalid bit length repeat`. What matters is that it fails and the status isn't 0.

If it differs: If you see `exit 0`, the `dd` line didn't change the file: check you typed `conv=notrunc` and run the block again. If a password window opens, `--batch` or `--pinentry-mode loopback` is missing. `backup.pass: No such file` means the first worked example wasn't run in this folder: rerun it.

**Part 4: Restore the incremental on its own**

Purpose: See what an incremental backup holds without its full backup, and what it doesn't.

Do: Restore only `level1.tar` into an empty folder and list the files that came back:

**Linux**

```bash
# Work in the incremental folder
cd ~/m13lab/backups/inc
# Make an empty restore folder r2 and move into it
rm -rf r2 && mkdir r2 && cd r2
# Restore only the incremental, without the full backup
tar --listed-incremental=/dev/null -xf ../level1.tar
# List every file that came back, sorted
find portal-data -type f | sort
```

Expected: A short list of files. Compare it with the three files in the full backup's listing in the worked example: what's missing?

If it differs: `../level1.tar: Cannot open` means the incremental example wasn't run, or you're not in `inc/r2`: rerun both blocks of "Worked example: full and incremental backups with GNU tar."

**Part 5: Restore in the wrong order**

Purpose: See what happens when a tired engineer applies the archives newest first.

Do: Restore the incremental, then the full backup, into a new empty folder, then look at what you got and compare it with the live data (`wc -c` prints a file's size in bytes; `diff` exits with 0 when the folders match and 1 when they don't):

**Linux**

```bash
# Work in the incremental folder
cd ~/m13lab/backups/inc
# Make an empty restore folder r3 and move into it
rm -rf r3 && mkdir r3 && cd r3
# Restore the incremental first (the wrong order)
tar --listed-incremental=/dev/null -xf ../level1.tar
# Then the full backup
tar --listed-incremental=/dev/null -xf ../level0.tar
# List every file that came back, sorted
find portal-data -type f | sort
# Count the bytes in samples.csv (-c = bytes)
wc -c portal-data/uploads/arctic/samples.csv
# Compare with the live data quietly and print diff's exit status (0 = same, 1 = different)
diff -r portal-data ../portal-data > /dev/null; echo "diff exit $?"
```

```text
portal-data/db/members.dump
portal-data/uploads/arctic/report.txt
portal-data/uploads/arctic/samples.csv
35 portal-data/uploads/arctic/samples.csv
diff exit 1
```

Expected: A file list, the size of `samples.csv`, and a `diff exit` line. Compare the list and the size with the two listings in the incremental example to decide which day's state you restored, and notice whether `tar` printed any warning.

If it differs: Missing archives: do the same as in part 4.

**Part 6: Where the KMS and the database fall in the restore order**

Purpose: Read a dependency rule off the `tsort` output.

Do: Number the lines of the restore order and keep only the two systems you care about (`grep -n` adds line numbers; `-E '^(kms|portal-db)$'` matches lines that are exactly one of the two names):

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/backups
# Sort the dependencies and show where kms and portal-db land, with line numbers (-n)
grep -v '^#' deps.txt | tsort | grep -n -E '^(kms|portal-db)$'
```

Expected: Two lines in the form `number:name`. Which line numbers do they get, and what would happen if a tired engineer restored the database first?

If it differs: If nothing prints, `deps.txt` is missing: rerun the first block of "Worked example: Northstar's restore order."

**Part 7: Decide what to fix first**

Purpose: Make the architect's decision the catalog example sets up, not just measure it.

Do: No commands. Northstar's budget covers two of these four changes this quarter:

- (a) Alert the on-call engineer on every failed or missed backup job, and review the alerts every day.
- (b) Send the hourly backups to immutable storage at the second site, administered with accounts that aren't in the domain.
- (c) Keep a warm standby database server, which (in this made-up scenario) cuts the 180 GB restore from 3.25 hours to about 1 hour.
- (d) Run the same-host backups every 15 minutes instead of every hour.

Write a four-line decision note in your notes file: the two changes you'd fund, why (use your numbers from parts 1 and 2 and the catalog example), what you'd do about the other two meanwhile, and what risk remains.

Expected: A note you can defend from the numbers. Compare it with the answer in "Check your answers."

If it differs: If you picked (d), look at the catalog again: where are those copies kept, and what did the attacker do to them?

**Part 8: Snapshot, backup and restore in Proxmox VE**

Purpose: Try the lesson's snapshot and backup points on a real hypervisor: see a snapshot undo damage, see it vanish with the guest, see a "protected" backup removed by anyone with root on the host, and restore from the one copy that wasn't on the host. Proxmox VE is a free, open-source virtualization platform (GNU AGPL v3) from Proxmox Server Solutions; it runs virtual machines and Linux containers and has its own backup tool, `vzdump`.

Do: First install Proxmox VE in a VirtualBox VM as the PC & lab setup page "Proxmox VE" shows. Its check ends with Proxmox reachable from Windows PowerShell as `ssh -p 2222 root@127.0.0.1`. Part 8 uses a small Linux container, not a virtual machine: a container needs no hardware virtualization inside the VM, so it works in VirtualBox on any PC that runs the setup page's VM. Then:

1. Open a shell on Proxmox from Windows PowerShell, and type the root password you chose at install when it asks. Every **Linux** block in steps 2 to 5 and 7 runs in that shell, as root on the Proxmox host:

**Windows PowerShell**

```powershell
# Open a shell on the Proxmox VM through VirtualBox's port forward (2222 on your PC goes to the VM's SSH port 22)
ssh -p 2222 root@127.0.0.1
```

2. Download a container template, make container 113 from it and give it some stand-in portal data. The template list changes; if `pveam download` says the file doesn't exist, run `pveam available --section system`, pick the newest `alpine-...amd64` file and use that name in both commands:

**Linux**

```bash
# Refresh the list of container templates Proxmox offers
pveam update
# Download the Alpine Linux 3.24 template to the storage named local
pveam download local alpine-3.24-default_20261105_amd64.tar.xz
# Create container 113: unprivileged, 256 MB of RAM, a 1 GB root disk on local-lvm, no network
pct create 113 local:vztmpl/alpine-3.24-default_20261105_amd64.tar.xz --hostname portal --memory 256 --cores 1 --rootfs local-lvm:1 --unprivileged 1
# Start it
pct start 113
# Inside the container: make the stand-in portal data and print its checksum
pct exec 113 -- sh -c 'mkdir -p /srv/portal && printf "sample,site,result\nS-101,arctic,ok\nS-102,arctic,ok\n" > /srv/portal/samples.csv && sha256sum /srv/portal/samples.csv'
```

3. Take a snapshot, then a backup. Proxmox's backups are always full backups of the guest's configuration and data; snapshot mode copies from a temporary snapshot, so the container keeps running:

**Linux**

```bash
# Take a snapshot of container 113 named known-good
pct snapshot 113 known-good --description "before the incident"
# List its snapshots
pct listsnapshot 113
# Back up container 113 to the storage named local: snapshot mode (no shutdown), zstd compression
vzdump 113 --storage local --mode snapshot --compress zstd
# List the backups on local
pvesm list local --content backup
# Print the backup file's checksum
sha256sum /var/lib/vz/dump/vzdump-lxc-113-*.tar.zst
```

4. The incident, and the fast fix: overwrite the data, then roll back to the snapshot:

**Linux**

```bash
# The "incident": overwrite the portal data inside the container, then print its checksum
pct exec 113 -- sh -c 'echo "ENCRYPTED BY LAB-RANSOM" > /srv/portal/samples.csv && sha256sum /srv/portal/samples.csv'
# Roll container 113 back to the known-good snapshot and start it again (--start 1)
pct rollback 113 known-good --start 1
# Print the data's checksum again
pct exec 113 -- sha256sum /srv/portal/samples.csv
```

5. Copy the backup off the host. Open a second Windows PowerShell window (leave the Proxmox shell open) and copy the backup file to a folder on your PC, then hash the copy. `scp` asks for the root password again:

**Windows PowerShell**

```powershell
# Make a folder on your PC for the off-host copy
New-Item -ItemType Directory -Force "$HOME\northstar-lab\m13-proxmox" | Out-Null
# Copy the backup file from the Proxmox VM to that folder (-P 2222 = the port forward)
scp -P 2222 "root@127.0.0.1:/var/lib/vz/dump/vzdump-lxc-113-*.tar.zst" "$HOME\northstar-lab\m13-proxmox\"
# Hash the copy: it must match step 3's checksum
Get-FileHash "$HOME\northstar-lab\m13-proxmox\vzdump-lxc-113-*.tar.zst" | Format-List
```

6. Now play the attacker who has root on the Proxmox host. Back in the Proxmox shell, protect the backup first, then destroy the container and go after the backup:

**Linux**

```bash
# Put the backup's volume ID in B (the name pvesm list printed)
B=$(pvesm list local --content backup | awk '/vzdump-lxc-113/ {print $1}')
# Show it
echo "$B"
# Mark the backup as protected
pvesh set /nodes/$(hostname)/storage/local/content/"$B" --protected 1
# The attacker, as root on the host: destroy container 113, its disk and its snapshots (--purge drops it from jobs too)
pct destroy 113 --force 1 --purge 1
# Ask for the snapshots of the container that's gone
pct listsnapshot 113
# Try to delete the protected backup through Proxmox
pvesm free "$B"
# Delete the backup file directly, as any root user on the host can
rm -v /var/lib/vz/dump/vzdump-lxc-113-*
# List the backups on local again
pvesm list local --content backup
```

7. Restore from the only copy left, the one on your PC. In the second PowerShell window, send it back to the VM; then, in the Proxmox shell, check it and restore it:

**Windows PowerShell**

```powershell
# Copy the off-host backup back into the Proxmox VM's /var/tmp
scp -P 2222 "$HOME\northstar-lab\m13-proxmox\vzdump-lxc-113-*.tar.zst" root@127.0.0.1:/var/tmp/
```

**Linux**

```bash
# Check the copy that came back from the PC
sha256sum /var/tmp/vzdump-lxc-113-*.tar.zst
# Restore it as container 113, with its root disk on local-lvm
pct restore 113 /var/tmp/vzdump-lxc-113-*.tar.zst --storage local-lvm
# Start the restored container
pct start 113
# Print the data's checksum
pct exec 113 -- sha256sum /srv/portal/samples.csv
# List the restored container's snapshots
pct listsnapshot 113
```

8. Leave the Proxmox shell with `exit`, and shut the VM down as the setup page's Save and stop section shows.

Expected:

- In step 2, `pveam download` ends with `checksum verified` and `finished`, `pct create` prints `Detected container architecture: amd64`, and the data's checksum is `8d44a3e7e6356ab403c2de75e3eab377b8540e9f8d1dbfb01ad1a18ae4183d58`.
- In step 3, `pct listsnapshot` shows `known-good` above `current  You are here!`, and `vzdump` ends with `INFO: Backup job finished successfully` after creating `/var/lib/vz/dump/vzdump-lxc-113-<date>_<time>.tar.zst` (about 4 MB). Its checksum is yours alone, because the archive records when it was made; write it down.
- In step 4, the overwritten file's checksum is `1e37fc0a21b5ebf6839611e7868bca068c13800405e9ba74febae938a5c6b31f`, and after the rollback it's `8d44a3e7...3d58` again.
- In step 5, `Get-FileHash` prints step 3's checksum in capitals.
- In step 6, `pct destroy` prints `Logical volume "snap_vm-113-disk-0_known-good" successfully removed`, `pct listsnapshot 113` says `Configuration file 'nodes/pve13/lxc/113.conf' does not exist` (with your own node's name in place of `pve13`), `pvesm free` says `cannot remove protected volume`, `rm` removes three files (the archive, its `.log` and its `.protected` marker) and the last list has only its header line.
- In step 7, `sha256sum` prints step 3's checksum again, `pct restore` prints `restoring ... now..` and the data's checksum is `8d44a3e7...3d58`, but `pct listsnapshot 113` shows only `current`.

Write down which copy saved you, and what the snapshot and the protection were each good for.

If it differs: If `pveam download` fails with a name error, the template has been replaced by a newer build: use the name `pveam available --section system` shows, in both commands of step 2. If `pct create` says `unable to create CT 113 - CT 113 already exists`, you're running the part a second time: run `pct destroy 113 --force 1 --purge 1` first. If `ssh` or `scp` times out, the VM isn't running or its port forward is missing: check the setup page. If `ssh` asks whether to continue connecting, type `yes`: that's SSH meeting this VM's key for the first time. If the checksums in steps 5 or 7 don't match step 3's, the copy is damaged: copy it again before you destroy anything.

## Summary

- A backup is a separate, point-in-time copy that survives the loss of the original and can be restored; the 3-2-1 rule spreads copies across failure domains.
- Against ransomware, keep at least one offline or immutable copy, with backup administration separate from the domain, encryption, and a checksum checked before every restore.
- RPO is how much data, in time, the business can lose; RTO is how long recovery may take. Both are business targets; achieved values depend on which copies survive, whether they're from before the intruder, and how fast real restores are.
- A restore test proves a backup can be restored, completely and correctly, and measures how long it takes; only full-size tests give RTO evidence.
- Full backups copy everything; incrementals copy changes since the last backup and must be restored in order on top of the full; snapshots are fast rollback, not backups, and RAID and replication copy every change, the bad ones included.
- A restore order puts foundations first (power, network, storage, DNS, directory, keys); `tsort` finds an order or reports a loop that needs a bootstrap plan. After a domain break-in, a restored directory also needs new passwords: administrators first, `krbtgt` twice, then the rest.
- Disaster recovery restores IT; business continuity keeps essential work going meanwhile.
- Cold, warm and hot sites trade cost against recovery time, so the RTO picks the site, and it needs the primary's controls; tabletop, failover, parallel and full-interruption tests prove the plan.

### Key terms

- **Backup:** A separate copy of data, taken at a known point in time and stored so that it survives the loss of the original, from which the data can be restored.
- **3-2-1 rule:** Keep at least three copies of important data, on at least two kinds of storage, with at least one copy off-site.
- **Offline backup:** A backup copy with no live network or account connection to the systems it protects.
- **Immutable backup:** A backup copy that the storage refuses to change or delete until its retention period ends, even for administrators.
- **Recovery point objective (RPO):** The maximum amount of data, measured in time, the business can afford to lose in an outage.
- **Recovery time objective (RTO):** The maximum time a system's recovery may take before the outage harms the organization's mission.
- **Restore test:** Restoring a backup on purpose into a clean environment to prove it works, check it's complete and measure how long it takes.
- **Full backup:** A backup that copies all the selected data.
- **Incremental backup:** A backup that copies only what changed since the previous backup.
- **Restore order:** The documented sequence for recovering systems so that each system's dependencies are already working when it starts.
- **Disaster recovery:** The plans and procedures for restoring IT systems and data after a major disruption.
- **Business continuity:** Keeping an organization's essential functions running during and after a disruption, including manual workarounds.
- **RAID:** A redundant array of independent disks: combining several disks so the data survives the failure of one (or, at some levels, two), by mirroring or by parity.
- **Replication:** Writing the same data to at least two separate locations, synchronously (in real time) or asynchronously (after a delay).
- **Cold site:** An alternate site with space, power and cooling but no equipment or telecommunications in place; cheapest and slowest to recover to.
- **Warm site:** An alternate site with equipment and telecommunications installed but not loaded with the software or data; recovery takes hours to days.
- **Hot site:** An alternate site with working equipment, current software and nearly current data, able to take over quickly; the most expensive kind.
- **Parallel test:** A recovery test in which the critical systems are brought up and run real processing at the alternate site while production stays where it is.
- **Full-interruption test:** A recovery test that moves the real work to the recovery site, imitating a real emergency as closely as possible.

## Check your answers

1. It has **three copies on paper but misses "two kinds of storage" and "one off-site"**, and has no offline or immutable copy: both NASes are the same kind, in one room, joined to the domain. An attacker with domain admin would sign in to both NASes (or the backup console) and delete or encrypt every copy before running the ransomware.
2. **An offline copy can't be reached by anything online, but it's slower and more effort to keep fresh. An immutable copy stays online and current, but it's only as safe as the storage's administration**: someone who controls the account, or the retention settings where the mode lets them be shortened, can still destroy it.
3. **Because attackers who take over the domain usually get domain admin.** If the same accounts run the backups, the attacker can delete them. Separate administrators, accounts and MFA, with the console in the management zone, mean taking the domain doesn't also take the backups.
4. **3 hours 50 minutes** if the last backup survives. If it was destroyed, the newest usable backup is the one 4 hours earlier, so **7 hours 50 minutes**. After an attack, that copy must also be shown to be clean.
5. **Because restore time grows with data size, hardware and network speed, and the toy test measures mostly fixed overheads.** At a fraction of a second, the lab restore was dominated by `gpg` starting up. Only restoring the real data at real size shows whether 180 GB comes back in time.
6. **The hourly copies to the second site, all failed since 02:00 without anyone noticing, are a detective control failure.** Alerting on every failed or missed backup job (and checking those alerts) would fix it: the first failure would have been known within about an hour, more than 11 hours before the attack. The slow restore is a capacity problem, fixed by a faster restore path or a warm standby.
7. **Sunday's full backup, then Monday's, Tuesday's and Wednesday's incrementals, in that order**, plus Thursday's if a Thursday incremental ran before the failure. Skipping any one leaves the later ones incomplete.
8. Any two of: **Are the snapshots stored on separate storage from the VMs, in a different failure domain? Can an attacker with hypervisor or storage admin rights delete them? Are they consistent for the database (application-consistent, not just crash-consistent)? Have they ever been restored and timed?**
9. **Because it hadn't changed since level 0.** An incremental backup only needs what changed; `members.dump` comes from the full backup, which is always restored first. It's safe as long as the full backup is kept and restored before the incrementals.
10. **Because the database's data is encrypted with keys the KMS holds.** Until the KMS is back and can unwrap the data keys, the restored database files can't be read, as [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3)'s envelope encryption showed.
11. **Give the backup server a local break-glass operator account** (stored securely offline, with MFA if possible) so it can be used without AD, **or keep the domain controller's backup somewhere AD doesn't control**, such as an offline copy. Either way, write the bootstrap step into the plan and test it.
12. **Disaster recovery:** restore the portal database from the offline copy onto standby hardware, following the restore order. **Business continuity:** field teams record samples on paper forms or a standalone laptop and upload them once the portal is back.

**Try it answers.**

1. The first two lines match the catalog example. For `catalog-v2.json`, the real run of the same filter printed `newest surviving copy: 2026-11-05T14:00:00Z (same-host), not yet shown clean` and `data lost: 37 minutes (target 60)`. If the same-host copies had survived, Northstar would have met its RPO. The design only works if the attacker can't reach those copies, and here they could.
2. With every second-site job marked ok, the real run printed `newest surviving copy: 2026-11-05T14:00:00Z (second-site), not yet shown clean` and `data lost: 37 minutes (target 60)`: the RPO is met. With only the 14:00 job marked ok it's back to the 02:00 offline copy and 757 minutes, because the 14:00 incremental needs the 13:00 one, which failed, and so on back to 02:00. **One good link doesn't repair a broken chain.** The control that would have made the difference is a working second-site copy the attacker couldn't reach, which in turn depends on monitoring that notices the first job that fails.
3. **`gpg` refuses to decrypt the tampered copy and exits with a nonzero status**, and a script with `set -e` such as `restore-test.sh` stops at the decrypt step. **The exit status is your protection, not an empty folder.** `gpg` writes as it decrypts, so a failed run can leave a file behind. In a test on January 1, 2027 (gpg 2.4.4, an 8 MB archive of random data, one byte changed 5,000 bytes before the end), `gpg` printed `WARNING: encrypted message has been manipulated!`, exited with 2 and still left all 8,007,680 bytes on disk. Delete whatever a failed decrypt leaves, and never restore from it. The real run printed `gpg: Fatal: zlib inflate problem: invalid code -- missing end-of-block` and `exit 2`; the words after `gpg: Fatal:` can differ with the byte you changed. That's the outcome you want: a damaged backup fails loudly before you rebuild from it. In a real restore you'd move to the next good copy and find out how this one was changed.
4. Only `portal-data/uploads/arctic/notes.txt` and `portal-data/uploads/arctic/samples.csv` were restored. `members.dump`, the whole database dump, is missing, because it lives only in the full backup. **An incremental on its own is incomplete, not worthless.** It can't rebuild the portal. But both files came back whole, and the full backup doesn't have `notes.txt` or the newer `samples.csv`. If the full backup is ever lost, keep the incremental and save what it holds.
5. **You get the old data, with no error.** The second command puts back the level 0 state: tar removes `notes.txt` (it isn't on level 0's directory lists), brings back `report.txt`, and replaces `samples.csv` with its older 35-byte version, so `diff` reports a difference (`diff exit 1`). A wrong restore order fails silently, which is why the order belongs in the written procedure and why a restore test compares the result with known-good data.
6. The real run printed `5:kms` and `7:portal-db`. If the database were restored first, its files would be there but the service couldn't decrypt them (or couldn't start) until the KMS came back, and the engineer might wrongly conclude the backup was bad.
7. **A defensible note funds (a) and (b).** Part 2 showed that a complete chain of hourly copies the attacker can't reach brings the achieved RPO down to 37 minutes against a 60-minute target; (b) provides that chain, and (a) makes sure a failing job is noticed the same day instead of at the incident. (d) is wasted money: more frequent copies on the same host are destroyed with the host. (c) addresses RTO, where only 0.75 hours of the 4-hour target is left: fund it next, and meanwhile plan the business continuity workaround (paper forms or a standalone laptop) and ask the system owner to accept the RTO risk in writing. Risk that remains: whoever administers the immutable storage can still close the account, or shorten retention unless the lock is in compliance mode, so those accounts need MFA and separate administrators, and the restore order and bootstrap steps still have to be rehearsed. Another pair can be right if the note argues from the numbers; (d) can't.
8. The course's run (Proxmox VE 9.3.1 in VirtualBox, December 13, 2026) printed the data checksum `8d44a3e7e6356ab403c2de75e3eab377b8540e9f8d1dbfb01ad1a18ae4183d58`, the overwritten one `1e37fc0a...b31f`, and `8d44a3e7...3d58` again after `pct rollback`: **the snapshot undid the damage in seconds, which is what snapshots are for.** `vzdump` made `vzdump-lxc-113-2026_12_13-17_51_23.tar.zst`, 4,400,483 bytes, and the copy on the PC had the same SHA-256 (`4add2719...532e`).

    Then one root account on the host undid everything on the host: `pct destroy` removed the container's disk and the `known-good` snapshot with it, `pvesm free` refused the protected backup, and plain `rm` deleted it anyway. **Proxmox's protection stops Proxmox's own tools and pruning, not someone with write access to the storage**, as Proxmox's documentation says.

    The restore from the PC's copy brought the data back with the original checksum but no snapshots, because a backup holds the guest's configuration and data, not its snapshots. **The copy that saved you was the one in a different failure domain, reached with a different path**: the 3-2-1 rule in miniature. In a real design that copy would be offline or immutable, held by an account the hypervisor's root can't use, such as a Proxmox Backup Server or an off-site target with its own administrators.

## Sources and further reading

Sources and facts checked as of November 5, 2026; the NotPetya entries were checked again on November 19, 2026. The RAID, replication, recovery site and test-type sources were added and checked on November 28, 2026.

- Andy Greenberg, [The Untold Story of NotPetya, the Most Devastating Cyberattack in History](https://www.wired.com/story/notpetya-cyberattack-ukraine-russia-code-crashed-the-world/) (*Wired*, August 2018). The details used here (about 150 domain controllers that synced with one another, and one in Ghana that survived because a blackout had taken it offline) come from Scott Bekker's summary quoting the article, [Inside a Domain Controller Nightmare](https://redmondmag.com/blogs/scott-bekker/2018/08/domain-controller-nightmare.aspx) (Redmond, August 27, 2018).
- CSO Online, [Rebuilding after NotPetya: How Maersk moved forward](https://www.csoonline.com/article/3444620/rebuilding-after-notpetya-how-maersk-moved-forward.html) (October 9, 2019): Adam Banks, Maersk's chief technology and information officer, at the 2019 Gartner Risk Summit in London: a power cut in Lagos, Nigeria, left the local office offline, so a full, unencrypted copy of Active Directory survived, and a local IT support worker carried the hard drive on a company jet.
- A.P. Moller-Maersk, [Cyber attack update](https://investor.maersk.com/da/node/19831) (company announcement, June 28, 2017): Maersk was hit by the global cyber attack named Petya on 27 June 2017.
- NIST, [SP 800-34 Rev. 1, Contingency Planning Guide for Federal Information Systems](https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final) (May 2010, updated November 11, 2010), and the NIST glossary entries for [recovery point objective](https://csrc.nist.gov/glossary/term/recovery_point_objective) ("The point in time to which data must be recovered after an outage") [recovery time objective](https://csrc.nist.gov/glossary/term/recovery_time_objective) ("The overall length of time an information system's components can be in the recovery phase before negatively impacting the organization's mission or mission/business processes") and [maximum tolerable downtime](https://csrc.nist.gov/glossary/term/maximum_tolerable_downtime). Added November 28, 2026: sections 3.4.3 and 5.1.5 on cold, warm, hot, mirrored and mobile sites (equipment, readiness, cost and recovery times), section 3.4.1 naming RAID among recovery technologies, and section 3.5 on tabletop, functional and full-scale functional exercises (failover to the alternate location for high-impact systems).
- CISA and partners, [#StopRansomware Guide](https://www.ic3.gov/CSA/2023/231019.pdf) (version 3.0, October 2023; IC3 copy): "Maintain offline, encrypted backups." CISA's own [#StopRansomware Guide page](https://www.cisa.gov/stopransomware/ransomware-guide) adds: "regularly test the availability and integrity of backups in a disaster recovery scenario."
- Microsoft Learn, [Active Directory Forest Recovery - Perform the initial recovery](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-perform-initial-recovery): "For each domain that you recover, restore one writeable DC from backup," beginning in the forest root domain, and "In the forest root domain, configure the restored DC with its own IP address as its preferred DNS server." It resets the restored controller's computer account twice and krbtgt twice; after an attack, administrative passwords too, before more controllers are installed, and possibly trusts (read January 1, 2027 in Microsoft's public documentation repository).
- Microsoft Learn, [AD Forest Recovery - Reset the krbtgt password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password) (read January 1, 2027, same place): twice, 10 hours apart by default, and a password history of two.
- AWS, [Locking objects with Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html): governance mode, compliance mode and the permission that bypasses the first (read January 1, 2027).
- IETF, [RFC 9580: OpenPGP](https://www.rfc-editor.org/rfc/rfc9580) (July 2024): the "Symmetrically Encrypted and Integrity Protected Data" packet that gives `gpg` output its integrity check.
- GNU, [GNU tar manual: Using tar to Perform Incremental Dumps](https://www.gnu.org/software/tar/manual/html_node/Incremental-Dumps.html): `--listed-incremental`, snapshot files and restoring with `/dev/null`. The behavior shown in the lesson comes from real runs of GNU tar 1.35, the version in Ubuntu 24.04.
- GNU coreutils, [tsort invocation](https://www.gnu.org/software/coreutils/manual/html_node/tsort-invocation.html): a total ordering from pairs, with the first cycle written to standard error.
- Linux kernel, [md(4) manual page](https://man7.org/linux/man-pages/man4/md.4.html): RAID 0 (striped, zero redundancy), RAID 1 (mirrored set, changes written to all devices), RAID 4 and 5 (parity as the XOR of the stripe's data blocks; RAID 5 spreads it over all devices; survives one failed device), RAID 6 (survives any two) and RAID 10.
- NIST, [SP 800-209, Security Guidelines for Storage Infrastructure](https://csrc.nist.gov/pubs/sp/800/209/final) (October 2020): replication as writing the same data to at least two separate locations, synchronous and asynchronous replication tied to RTO and RPO, and continuous data protection allowing playback to earlier points in time, unlike replication.
- NIST, [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) (OSCAL catalog from github.com/usnistgov/oscal-content): CP-4 test methods, including "simulations (parallel or full interrupt)", and CP-7 alternate processing sites (geographically distinct, cloud failover allowed, equivalent controls).
- University of Michigan Safe Computing, [Maintain Your Disaster Recovery Plan](https://safecomputing.umich.edu/protect-the-u/protect-your-unit/disaster-recovery-management/maintain) (it points to the FFIEC IT Examination Handbook): functional drill or parallel tests mobilize staff to recover critical systems at the alternate processing site; full-interruption tests process data and transactions at the recovery site and need comprehensive planning.
- CompTIA, [Security+ SY0-801 V8 exam objectives](https://www.comptia.org/en-us/certifications/security/v8/) (Exam Objectives Document Version 2.0): objective 3.4 names hot, warm and cold sites, storage, and failover, simulation and parallel processing tests.
- Proxmox Server Solutions, [Proxmox VE ISO downloads](https://www.proxmox.com/en/downloads/proxmox-virtual-environment/iso) (Proxmox VE 9.3 ISO Installer, version 9.3-1, November 25, 2026, 1.80 GB, SHA-256 `cc4fc97b9ac3a5712ad5b665195753571923a18e11f5c2ebb113fdc29a50bd36`), [System Requirements](https://pve.proxmox.com/wiki/System_Requirements), and the Proxmox VE 9.3.1 documentation (November 25, 2026): [Installing Proxmox VE](https://pve.proxmox.com/pve-docs/chapter-pve-installation.html), [Backup and Restore](https://pve.proxmox.com/pve-docs/chapter-vzdump.html), [Proxmox Container Toolkit](https://pve.proxmox.com/pve-docs/chapter-pct.html), [pct(1)](https://pve.proxmox.com/pve-docs/pct.1.html) and [Proxmox VE Storage](https://pve.proxmox.com/pve-docs/chapter-pvesm.html), read December 13, 2026: backups are always full backups of the guest's configuration and data; container snapshot mode suspends the container, snapshots its volumes and archives the snapshot; a protected backup can't be removed through Proxmox's UI, CLI or API, but the protection is enforced by Proxmox, not by the file system, so anyone with write access to the backup storage can still delete the file; `pct destroy` deletes all the container's files and `--purge` removes it from backup jobs, replication and HA; the default storages are `local` (directory, `/var/lib/vz`, for ISOs, templates and backups) and `local-lvm` (LVM-thin, for guest disks). Try it Part 8 ran on December 13, 2026 with Proxmox VE 9.3.1 (kernel 7.0.14-30-pve) in VirtualBox 7.2.10 on Windows 11.

---

Previous: [Availability and graceful degradation](13-04_availability.md) (Lesson 13.4)

[Module 13 overview](00_Module_overview.md)

Next: [Change control and control validation](13-06_change-control.md) (Lesson 13.6)
