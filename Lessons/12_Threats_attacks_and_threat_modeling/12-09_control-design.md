# Lesson 12.9: Designing controls that work

Module 12: Threats, attacks and threat modeling · about 100 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In November 2023, attackers took over industrial controllers at water utilities in the United States, including one at the Municipal Water Authority of Aliquippa, Pennsylvania. CISA's advisory explained how: the Unitronics controllers were reachable from the internet, and many still used the default password. No exploit was needed. The control (a password) existed; its default made it worthless.

Ten years earlier, Target had bought and installed an advanced malware-detection system. The U.S. Senate's review of the 2013 Target breach, citing press reports, says the system raised alerts as attackers installed their malware, and that Target didn't act on them. The control existed and even worked; the process around it didn't.

Both cases are about the gap between having a control and having a control that works. The previous lesson found what can go wrong with Northstar's portal. This lesson is about choosing and building controls that actually reduce that risk: controls that are safe by default, that fail in a safe direction, that are tested rather than assumed, and whose leftover risk is measured and owned.

## Before you start

This lesson builds on these:

- A Linux terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1) in November 2026.
- `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) (install with `sudo apt install jq` if you skipped it). The detection-rule test uses it.
- Control categories (technical, managerial, operational, physical), control types (preventive, deterrent, detective, corrective, compensating, directive) and defense in depth, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3). This lesson asks how to make those controls effective.
- Risk as likelihood times impact, scored 1 to 25, from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1).
- Fail-open and fail-closed devices, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6), and default-deny firewall policy, from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1).
- True positives, false positives and false negatives, also from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6).
- The portal's threat model and attack tree, from [Threat modeling](12-08_threat-modeling.md) (Lesson 12.8), and the recovery-interference rule, from [Malware types](12-05_malware-types.md) (Lesson 12.5).

**If you have not read one of these, this is enough to start:**

- [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6): A true positive is an alert on a real attack. A false positive is an alert on harmless activity. A false negative is an attack that raised no alert. A true negative is harmless activity left alone.

## What you'll be able to do

- Explain secure-by-default design and find a risky default in configuration code.
- Explain fail-safe defaults, and show the difference between an authorization check that fails open and one that fails safe.
- Test a detection control against labeled positive and negative cases, and report its detection and false-alarm rates.
- Calculate inherent and residual risk for a set of controls, and compare residual risk with a risk appetite.
- Choose controls under a budget, and say plainly what risk remains.

## Secure defaults and fail-safe behavior

### The problem

Most systems run with most settings left as they were shipped, and most errors are handled by whatever the code does when nobody planned for them. So the two most important security decisions about any control are often made by accident: what it does when nobody configured it, and what it does when something breaks.

### Secure by default

**Secure by default** means a product is secure as it ships, without the customer having to find and change settings: no default passwords, MFA available and on, logging on, unneeded services off, encryption on, and the secure option as the easy option. CISA's Secure by Design initiative, which began with joint guidance published with partner agencies on April 13, 2023, asks manufacturers to take ownership of customer security outcomes this way, rather than shipping insecure defaults and a hardening guide.

The reasoning is practical. A default is a decision made once for thousands of installations. If it's insecure, thousands of administrators have to notice and fix it, and many won't, as the Unitronics controllers showed. If it's secure, the occasional customer who needs something different can change it deliberately.

The same applies to code you write: when a setting is missing from a configuration file, the value your code falls back to is a default. "Debug on, certificate checks off, admin panel on every address" are convenient fallbacks during development and dangerous ones in production.

### Fail-safe defaults

Saltzer and Schroeder's 1975 paper on protecting information in computer systems laid out design principles that are still quoted today. One is **fail-safe defaults**: base access decisions on explicit permission rather than exclusion, so that the default situation, including any failure or missing information, is no access. A firewall's default-deny policy from [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1) is this principle applied to traffic. An authorization check that answers "no" when it can't get an answer is the same principle applied to code.

One warning about the word. In safety engineering and physical security, *fail-safe* points the other way. NIST's glossary defines fail safe as stopping in a way that prevents damage to data, property and life, even though the failure "still might cause a security compromise", and *fail secure* as stopping in a way that "prevents loss of secure state". That's why a fail-safe door lock opens when the power fails, so people can get out, and a fail-secure lock stays locked. In this lesson, fail-safe defaults always means the security sense: no answer, no access.

Fail-safe isn't free. In [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6) you saw that an inline device that fails closed stops all traffic when it crashes: safe for confidentiality and integrity, bad for availability. The design question is which failure is worse for *this* control, and then how to make the safe failure rare and survivable: redundancy for the policy service, short-lived cached decisions, alerts when the fallback triggers, and a tested break-glass path for emergencies, as in [Authorization models](../10_Identity_and_access/10-04_authorization.md) (Lesson 10.4).

For security decisions (authentication, authorization, signature and certificate checks), failing open is almost never the right answer, because an attacker can often *cause* the failure: slow the policy service, send a malformed token, trigger an exception.

### Worked example: a risky default and a fail-open check

First, defaults. This short script reads Northstar's portal configuration and shows what each setting becomes when the file doesn't mention it, under two styles of code: defaults chosen for convenience and defaults chosen for safety. Northstar's real file only sets `debug`.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m12lab/control-design && cd ~/m12lab/control-design
# Write settings.py: shows each setting's value from a config file under risky and under secure defaults
cat > settings.py <<'EOF'
#!/usr/bin/env python3
"""What happens when a setting is missing from the config file (teaching tool)."""
import json, sys

config = json.load(open(sys.argv[1]))
risky = {'debug': config.get('debug', True),            # defaults chosen for convenience
         'verify_tls': config.get('verify_tls', False),
         'admin_bind': config.get('admin_bind', '0.0.0.0')}
safe = {'debug': config.get('debug', False),             # defaults chosen for safety
        'verify_tls': config.get('verify_tls', True),
        'admin_bind': config.get('admin_bind', '127.0.0.1')}
for key in risky:
    print('%-11s file=%-9s risky-default=%-9s secure-default=%s' % (
          key, config.get(key, '(missing)'), risky[key], safe[key]))
EOF
# Write a config file that sets only debug
echo '{"debug": false}' > portal-config.json
# Compare each setting under risky and secure defaults
python3 settings.py portal-config.json
```

```text
debug       file=False     risky-default=False     secure-default=False
verify_tls  file=(missing) risky-default=False     secure-default=True
admin_bind  file=(missing) risky-default=0.0.0.0   secure-default=127.0.0.1
```

The `debug` line is the same both ways, because the file sets it. The other two show what a missing line costs. With convenience defaults, a config file that simply forgot two lines turns off certificate checking (so a machine-in-the-middle goes unnoticed) and exposes the admin panel on every address, the exact problem from [From foothold to impact](12-06_attack-progression.md) (Lesson 12.6). With secure defaults, forgetting a line is harmless.

The whole difference sits in one Python method. `config.get('verify_tls', False)` returns the file's value if the key `verify_tls` is there, and the second argument if it isn't. That second argument is the default you're choosing. (The `%-11s` and `%-9s` pieces in the `print` line only pad each column to a fixed width.)

Now failure behavior. Here are two versions of the portal's "may this user export this project?" check. Both ask a policy service for the project's members. The only difference is what happens when the service doesn't answer.

**Linux**

```bash
# Write authz.py: an authorization check, to compare fail-open with fail-closed
cat > authz.py <<'EOF'
#!/usr/bin/env python3
"""Two versions of the same export permission check (teaching tool)."""
MEMBERS = {'arctic': {'dana'}, 'tundra': {'tkaur'}}

def policy_lookup(project, outage):
    if outage:
        raise TimeoutError('policy service did not answer')
    return MEMBERS.get(project, set())

def can_export_fail_open(user, project, outage=False):
    try:
        return user in policy_lookup(project, outage)
    except Exception:
        return True          # "don't block researchers when the service is slow"

def can_export_fail_safe(user, project, outage=False):
    try:
        return user in policy_lookup(project, outage)
    except Exception:
        return False         # no answer means no access

print('%-8s %-7s %-7s %-10s %s' % ('outage', 'user', 'project', 'fail-open', 'fail-safe'))
for outage in (False, True):
    for user, project in (('dana', 'arctic'), ('jlee', 'arctic'), ('jlee', 'tundra')):
        print('%-8s %-7s %-7s %-10s %s' % (outage, user, project,
              can_export_fail_open(user, project, outage),
              can_export_fail_safe(user, project, outage)))
EOF
# Run it
python3 authz.py
```

```text
outage   user    project fail-open  fail-safe
False    dana    arctic  True       True
False    jlee    arctic  False      False
False    jlee    tundra  False      False
True     dana    arctic  True       False
True     jlee    arctic  True       False
True     jlee    tundra  True       False
```

The picture shows the one place the two versions differ.

![The export check asks the policy service whether the user is a member of the project. If the service answers, a member gets access and anyone else is denied, in both versions. If the service doesn't answer, the fail-open version allows everyone, which an attacker can trigger by slowing the service, and the fail-safe version denies everyone, so the outage costs availability instead of security.](assets/12-09-fail-open-safe.svg)

When the service works, the two versions agree: Dana (`dana`) can export `arctic`, Jordan Lee (`jlee`) can't export projects they aren't on. During an outage they split. The fail-open version lets *everyone* export *everything*; anyone who can slow the policy service down has bypassed authorization entirely. The fail-safe version denies everyone, including Dana, who should be allowed.

Two pieces of Python do the work.

- `raise TimeoutError(...)` is how the fake policy service simulates an outage: it stops `policy_lookup` with an exception (an error, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)) instead of returning members.
- `try:` runs the lookup, and `except Exception:` catches almost any error raised inside it, such as a timeout or a `None` where a set should be, and runs the line under it instead.

So the only difference between the two functions is the value on that one `return` line.

Notice what the fail-safe version does *not* cover: an answer that's wrong but raises no error. If a broken service returned the text `'members: dana, jlee-admin'` instead of a set, `'jlee' in` that text is `True`, because `in` on a string searches for a substring, and no `except` ever runs. A real fail-safe check also refuses any answer that isn't in the exact shape it expects. Part 2 of Try it tests this.

A project that isn't in `MEMBERS` raises nothing: `.get(project, set())` returns an empty set, so nobody is a member and both versions say no.

Planning for the outage is the real design work. Fail-safe is the right choice for an export permission, but Northstar should also make the outage rare (run two policy servers), short (alert on every timeout), and survivable (a documented break-glass process for urgent exports). A good control fails safe *and* has a plan for when it does.

### Check your understanding

1. A camera system ships with remote access on and the password `admin`, and its manual says to change it during setup. Explain to the buyer which principle that breaks and why the manual isn't enough.
2. A token-validation function returns "valid" if it can't download the identity provider's signing keys. What's wrong, and how could an attacker take advantage of it?
3. The fail-safe export check denied Dana during the outage. Name two things Northstar can do so that choosing fail-safe doesn't cost too much availability.

## Effectiveness and residual risk

### The problem

Organizations report controls as present or absent: "MFA: yes. EDR: yes. Training: yes." (EDR, endpoint detection and response, is security software on each computer that records what programs do and raises alerts.) Attackers don't care whether a control is present; they care whether it stops them. Target's malware detection was present. A control's real value is how much it reduces risk in practice, and the only way to know that is to test it and measure what's left.

### Control effectiveness

**Control effectiveness** is how well a control actually reduces the risk it's meant to address, in practice: the share of relevant attacks it prevents or detects, and how reliably the people and processes around it act. A control can be ineffective in three ways:

- **Design:** it doesn't address the real threat. Awareness training can't reliably stop AitM phishing, because the fake page relays a real login and real MFA; passkeys do, because they only sign in to the real site.
- **Implementation:** it's configured wrongly or covers only part of the scope. MFA on the portal but not on the vendor account. A detection rule that misses half the variants.
- **Operation:** it works, but nobody acts on it, or it has quietly stopped working. Target's alerts. A backup job that has failed every night for a month.

**Control testing** is checking, with evidence, that a control works as intended: running known-bad and known-good cases through a detection rule, attempting a blocked action in a test environment, restoring a backup, reviewing whether alerts were acted on. NIST SP 800-53A describes assessing controls with three methods: examine (documents and settings), interview (people) and test (exercise the control). The strongest evidence is a test.

### Inherent and residual risk

**Inherent risk** is the level of risk before any controls are considered: the raw likelihood and impact of a threat. **Residual risk** is the risk that remains after controls are applied. Residual risk is never zero; the goal is to bring it down to a level the organization has decided it can accept. NIST's glossary uses two words here: risk appetite is the broad types and amount of risk an organization is willing to accept in pursuit of its goals, and risk tolerance is the level of risk it finds acceptable. The worked example below turns both into one line on the 1 to 25 scale and calls it the appetite, a simplification the governance module unpacks.

A simple model makes this concrete. Score each risk as likelihood times impact, as in [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1). A control that's 80 percent effective against a threat multiplies that threat's likelihood by 0.2; two independent controls multiply by both factors. Impact usually stays the same unless a control limits damage, such as backups. The model is a teaching simplification: real effectiveness numbers are estimates, and controls aren't perfectly independent. But it forces the right questions: what does this control actually do to this risk, how sure are we, and what's left?

When residual risk is still above appetite and the budget is spent, someone with authority must decide: spend more, change the system, or formally accept the risk. Hiding it is not an option. You'll study risk treatment and risk registers in the governance module.

### Worked example: testing a detection rule

In [Malware types](12-05_malware-types.md) (Lesson 12.5) you wrote a rule that flags recovery-interference commands. It caught everything in that lesson's six events, but six events aren't a test. Build a labeled test set: eight ways attackers really interfere with recovery, and six normal admin commands that look similar. These cases are written for this lesson.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/control-design
# Write testset.jsonl: labeled command lines, malicious and harmless (sample data)
cat > testset.jsonl <<'EOF'
{"label":"attack","cmd":"vssadmin.exe Delete Shadows /All /Quiet"}
{"label":"attack","cmd":"VSSADMIN delete shadows /for=C: /oldest"}
{"label":"attack","cmd":"wmic shadowcopy delete /nointeractive"}
{"label":"attack","cmd":"wbadmin delete catalog -quiet"}
{"label":"attack","cmd":"wbadmin DELETE SYSTEMSTATEBACKUP -keepVersions:0"}
{"label":"attack","cmd":"bcdedit /set {default} recoveryenabled No"}
{"label":"attack","cmd":"powershell -c \"Get-CimInstance Win32_ShadowCopy | Remove-CimInstance\""}
{"label":"attack","cmd":"vssadmin resize shadowstorage /for=C: /on=C: /maxsize=401MB"}
{"label":"normal","cmd":"vssadmin list shadows"}
{"label":"normal","cmd":"wbadmin start backup -backupTarget:\\\\nas01\\backups -include:D: -quiet"}
{"label":"normal","cmd":"wbadmin get versions"}
{"label":"normal","cmd":"bcdedit /enum"}
{"label":"normal","cmd":"vssadmin list shadowstorage"}
{"label":"normal","cmd":"powershell -c \"Get-CimInstance Win32_ShadowCopy | Measure-Object\""}
EOF
# Write testrule.sh: runs a detection regex over the test set and counts hits and misses
cat > testrule.sh <<'EOF'
#!/bin/bash
# Score a regex detection rule against a labeled test set.
# Usage: ./testrule.sh 'REGEX' testset.jsonl
jq -r --arg re "$1" '[.label, (if (.cmd|test($re; "i")) then "hit" else "miss" end), .cmd] | @tsv' "$2" |
awk -F'\t' '
  $1=="attack" && $2=="hit"  {tp++}
  $1=="attack" && $2=="miss" {fn++; missed=missed "  missed: " $3 "\n"}
  $1=="normal" && $2=="hit"  {fp++; noisy=noisy "  false alarm: " $3 "\n"}
  $1=="normal" && $2=="miss" {tn++}
  END {printf "true positives %d, false negatives %d, false positives %d, true negatives %d\n", tp, fn, fp, tn
       printf "detection rate %.0f%%, false alarm rate %.0f%%\n", 100*tp/(tp+fn), 100*fp/(fp+tn)
       printf "%s%s", missed, noisy}'
EOF
# Make it executable
chmod +x testrule.sh
# Keep the detection rule (a regex) in RULE
RULE='vssadmin.*delete\s+shadows|shadowcopy.*delete|wbadmin.*delete\s+(catalog|systemstatebackup|backup)|bcdedit.*recoveryenabled\s+no'
# Test it on the test set
./testrule.sh "$RULE" testset.jsonl
```

```text
true positives 6, false negatives 2, false positives 0, true negatives 6
detection rate 75%, false alarm rate 0%
  missed: powershell -c "Get-CimInstance Win32_ShadowCopy | Remove-CimInstance"
  missed: vssadmin resize shadowstorage /for=C: /on=C: /maxsize=401MB
```

Here's what `testrule.sh` does. The `jq` line reads one JSON object per line. `--arg re "$1"` passes your rule into jq as the variable `$re`, and `test($re; "i")` asks whether the command matches it, with `"i"` meaning ignore case. That flag matters: Windows doesn't care whether someone types `vssadmin` or `VSSADMIN`, so a case-sensitive version of this rule would miss several attack cases, such as `VSSADMIN delete shadows`. Check how your real detection tool matches before you trust a rule. `@tsv` prints the label, `hit` or `miss`, and the command, separated by tabs. `awk -F'\t'` splits each line at the tabs into `$1`, `$2` and `$3`, adds one to a counter (`tp++` and so on) for each of the four outcomes, and at the end prints the counts and two rates: the detection rate is true positives divided by all attacks, and the false alarm rate is false positives divided by all normal commands. In the rule itself, `|` separates alternatives (any one matching is a hit), `.*` means any characters, and `\s+` means one or more spaces.

The rule from [Malware types](12-05_malware-types.md) (Lesson 12.5) is **75 percent effective** on this test set, with no false alarms. It misses two real techniques: deleting shadow copies through PowerShell's CIM cmdlets (the newer PowerShell commands for reading and changing WMI objects, from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4)), and shrinking the shadow storage area, which Microsoft warns "may cause shadow copies to disappear". An attacker who used either would sail past. Add both patterns and test again:

**Linux**

```bash
# Keep the extended rule in RULE2
RULE2='vssadmin.*delete\s+shadows|shadowcopy.*delete|win32_shadowcopy.*remove|vssadmin.*resize\s+shadowstorage|wbadmin.*delete\s+(catalog|systemstatebackup|backup)|bcdedit.*recoveryenabled\s+no'
# Test it
./testrule.sh "$RULE2" testset.jsonl
```

```text
true positives 8, false negatives 0, false positives 0, true negatives 6
detection rate 100%, false alarm rate 0%
```

All eight attacks caught, still no false alarms. Two honest caveats. First, 100 percent on 14 hand-written cases is not 100 percent in the world. MITRE ATT&CK's page for this technique (Inhibit System Recovery, T1490) also lists `bcdedit /set {default} bootstatuspolicy ignoreallfailures` and `diskshadow delete shadows all`, and RULE2 matches neither; a PowerShell alias such as `rcim` for `Remove-CimInstance`, or a renamed copy of `vssadmin.exe`, would slip past too. That's exactly why rules are tested, and Try it adds some of these. Second, resizing shadow storage is occasionally legitimate, so that alert needs a human look at the size. But the rule's effectiveness is now a measured number with a known test set, and the test set grows every time a new variant appears.

### Worked example: residual risk under a budget

Northstar's threat model produced four top risks. The team scored each one, chose an appetite of 6 (on the 1 to 25 scale, anything above 6 needs action), and priced five candidate controls in effort units, with effectiveness estimates based on tests like the one above, vendor evidence and experience.

**Linux**

```bash
# Write portal-risks.json: risks with likelihood and impact, and controls with cost and effect (sample data)
cat > portal-risks.json <<'EOF'
{
  "appetite": 6,
  "risks": [
    {"id": "R1", "threat": "Vendor account spoofed on F6 (shared password, no MFA)", "likelihood": 4, "impact": 5},
    {"id": "R2", "threat": "Researcher login phished through an AitM proxy (F1)",   "likelihood": 4, "impact": 4},
    {"id": "R3", "threat": "Stolen session cookie replayed (F2)",                     "likelihood": 3, "impact": 4},
    {"id": "R4", "threat": "Backups deleted by ransomware (F8)",                       "likelihood": 2, "impact": 5}
  ],
  "controls": [
    {"id": "C1", "name": "Named vendor accounts with MFA and JIT approval", "cost": 2, "effectiveness": 0.8, "reduces": ["R1"]},
    {"id": "C2", "name": "Passkeys for all researchers",                     "cost": 3, "effectiveness": 0.9, "reduces": ["R2"]},
    {"id": "C3", "name": "Security awareness training",                      "cost": 1, "effectiveness": 0.3, "reduces": ["R2", "R3"]},
    {"id": "C4", "name": "Short sessions and step-up for export",            "cost": 2, "effectiveness": 0.6, "reduces": ["R3"]},
    {"id": "C5", "name": "Immutable backup copy with separate credentials",  "cost": 2, "effectiveness": 0.9, "reduces": ["R4"]}
  ]
}
EOF
# Write residual.py: computes each risk's residual score with the chosen controls applied
cat > residual.py <<'EOF'
#!/usr/bin/env python3
"""Inherent and residual risk for a chosen set of controls (teaching model).
Usage: residual.py RISKS.json [C1,C2,...]
Risk score = likelihood x impact (1 to 25), as in Lesson 1.1. Each chosen
control that addresses a risk multiplies its likelihood by (1 - effectiveness)."""
import json, sys

data = json.load(open(sys.argv[1]))
chosen = set(sys.argv[2].split(',')) if len(sys.argv) > 2 and sys.argv[2] else set()
controls = {c['id']: c for c in data['controls']}
print('chosen: %s  (cost %d)' % (', '.join(sorted(chosen)) or 'none',
      sum(controls[c]['cost'] for c in chosen)))
over = 0
for r in data['risks']:
    lik = r['likelihood']
    for cid in sorted(chosen):
        if r['id'] in controls[cid]['reduces']:
            lik *= 1 - controls[cid]['effectiveness']
    inherent, residual = r['likelihood'] * r['impact'], lik * r['impact']
    flag = 'ABOVE appetite' if residual > data['appetite'] else 'ok'
    over += residual > data['appetite']
    print('%s inherent=%-3d residual=%-5.1f %-14s %s' % (r['id'], inherent, residual, flag, r['threat']))
print('risks above appetite (%s): %d' % (data['appetite'], over))
EOF
# Residual risk with no controls
python3 residual.py portal-risks.json
# With control C3
python3 residual.py portal-risks.json C3
# With controls C1, C2, C4 and C5
python3 residual.py portal-risks.json C1,C2,C4,C5
```

```text
chosen: none  (cost 0)
R1 inherent=20  residual=20.0  ABOVE appetite Vendor account spoofed on F6 (shared password, no MFA)
R2 inherent=16  residual=16.0  ABOVE appetite Researcher login phished through an AitM proxy (F1)
R3 inherent=12  residual=12.0  ABOVE appetite Stolen session cookie replayed (F2)
R4 inherent=10  residual=10.0  ABOVE appetite Backups deleted by ransomware (F8)
risks above appetite (6): 4
chosen: C3  (cost 1)
R1 inherent=20  residual=20.0  ABOVE appetite Vendor account spoofed on F6 (shared password, no MFA)
R2 inherent=16  residual=11.2  ABOVE appetite Researcher login phished through an AitM proxy (F1)
R3 inherent=12  residual=8.4   ABOVE appetite Stolen session cookie replayed (F2)
R4 inherent=10  residual=10.0  ABOVE appetite Backups deleted by ransomware (F8)
risks above appetite (6): 4
chosen: C1, C2, C4, C5  (cost 9)
R1 inherent=20  residual=4.0   ok             Vendor account spoofed on F6 (shared password, no MFA)
R2 inherent=16  residual=1.6   ok             Researcher login phished through an AitM proxy (F1)
R3 inherent=12  residual=4.8   ok             Stolen session cookie replayed (F2)
R4 inherent=10  residual=1.0   ok             Backups deleted by ransomware (F8)
risks above appetite (6): 0
```

Reading `residual.py`: `sys.argv[2].split(',')` turns `C1,C2,C4,C5` into a list of IDs, and `set(...)` makes it a set. For each risk, the inner loop multiplies the likelihood by `1 - effectiveness` once for every chosen control whose `reduces` list names that risk (`lik *= x` is short for `lik = lik * x`). The line `over += residual > data['appetite']` adds a Boolean to a number: Python counts `True` as 1 and `False` as 0, so `over` ends up as the number of risks above the line. `%-5.1f` prints the residual with one decimal place.

- **No controls:** all four risks are above appetite; R1, the vendor account, is the worst at 20.
- **Training alone (C3):** cheap, and it lowers R2 and R3 a little (16 to 11.2, 12 to 8.4), but nothing drops below the line. It's a real control with a real but small effect, which is why "we did training" isn't a security strategy.
- **C1, C2, C4 and C5:** every risk below appetite, for a cost of 9. Notice that this set leaves out training entirely: the stronger, targeted controls already brought R2 and R3 down far enough.

Now the uncomfortable part. If the budget is only 5, a quick check of every combination (32 of them; part 6 of Try it builds that search with the same model) shows that the best any affordable set can do is leave **two** risks above appetite: for example, C1 and C5 (cost 4) fix the vendor account and backups but leave phishing (16.0) and cookie replay (12.0) where they were. That's the honest result of control design: name the residual risk, put it in front of the person who owns the portal, and let them decide whether to find more budget or accept it in writing.

### Check your understanding

4. Northstar's EDR is installed on every machine, but its alerts go to a mailbox nobody reads. Which kind of ineffectiveness is that, and what would a control test reveal?
5. A risk has likelihood 4 and impact 5. Two independent controls address it, one 50 percent effective and one 80 percent. What are the inherent and residual scores in this lesson's model?
6. A colleague is proud the detection rule from [Malware types](12-05_malware-types.md) (Lesson 12.5) "caught everything." Explain why its measured effectiveness matters more.

## Common mistakes

**Counting controls instead of measuring them.** "We have MFA" says nothing about the vendor account that doesn't. Measure coverage and effectiveness, and test.

**Letting convenience pick the defaults.** Every fallback value in a config loader is a security decision. Make the missing case the safe case, and fail loudly when a required setting is absent.

**Catching every exception and returning yes.** A broad `except` that grants access turns any outage, timeout or malformed input into a bypass. Security checks fail safe; plan the availability side separately.

**Testing only the cases you already know.** A rule tested against the examples it was written from always scores 100 percent. Collect new variants and normal look-alikes, and keep the test set growing.

**Hiding residual risk.** Every set of controls leaves some risk, and a budget sometimes leaves a lot. Write it down, score it, and get the owner to accept or fund it.

## Try it

This exercise takes about 45 minutes. Work in `~/m12lab/control-design`. The parts use files the worked examples made there: `settings.py`, `authz.py`, `testset.jsonl`, `testrule.sh`, `portal-risks.json` and `residual.py`. If you open a new terminal, run `cd ~/m12lab/control-design` first. If a file is missing, re-run the worked-example block that creates it; every block is safe to run again. Parts 3 to 5 need `jq`. If it's missing, install it (the next command changes the system; use it in WSL2 or the lab guest only), or answer those parts from the captured outputs in the lesson and under Check your answers:

**Linux**
```
# Install jq
sudo apt install jq
```

**Part 1: A config file with nothing in it**

Purpose: see every fallback value at once, and decide which one matters most.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/control-design
# Write an empty config
echo '{}' > empty-config.json
# See which defaults apply when nothing is set
python3 settings.py empty-config.json
```

Expected: three lines, each with `file=(missing)`. `verify_tls` and `admin_bind` look as they did in the worked example, and `debug` now differs between the two styles. Which risky default appears that didn't before, and what could it expose?

If it differs: `No such file or directory` for `settings.py` means you're in the wrong folder or skipped the first worked example: re-run its block. A `JSONDecodeError` means the file isn't exactly `{}`: re-run the `echo` line.

**Part 2: A policy answer that's wrong but raises no error**

Purpose: check whether a fail-safe check really denies on *every* bad answer, not only on exceptions.

Do: this script copies the fail-safe check from `authz.py`, adds a stricter version that refuses any answer that isn't a set, and feeds both four kinds of answer from a pretend policy service: a good one, a timeout, a missing project (an empty set), and a broken reply that came back as text. `isinstance(members, set)` is `True` only when `members` is a set.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/control-design
# Write authz-strict.py: the fail-closed version of the check
cat > authz-strict.py <<'EOF'
#!/usr/bin/env python3
"""Fail-safe on exceptions only, versus fail-safe on any bad answer (teaching tool)."""
def lookup(case):
    if case == 'good':
        return {'dana'}
    if case == 'timeout':
        raise TimeoutError('policy service did not answer')
    if case == 'missing-project':
        return set()
    if case == 'text-reply':
        return 'members: dana, jlee-admin'

def can_export_fail_safe(user, case):
    try:
        return user in lookup(case)
    except Exception:
        return False

def can_export_strict(user, case):
    try:
        members = lookup(case)
    except Exception:
        return False
    if not isinstance(members, set):
        return False         # anything but the expected shape means no
    return user in members

print('%-16s %-5s %-10s %s' % ('answer', 'user', 'fail-safe', 'strict'))
for case in ('good', 'timeout', 'missing-project', 'text-reply'):
    for user in ('dana', 'jlee'):
        print('%-16s %-5s %-10s %s' % (case, user,
              can_export_fail_safe(user, case), can_export_strict(user, case)))
EOF
# Run it
python3 authz-strict.py
```

```text
answer           user  fail-safe  strict
good             dana  True       True
good             jlee  False      False
timeout          dana  False      False
timeout          jlee  False      False
missing-project  dana  False      False
missing-project  jlee  False      False
text-reply       dana  True       False
text-reply       jlee  True       False
```

Expected: a header and eight rows, two for each kind of answer. Find the rows where the `fail-safe` and `strict` columns disagree, and decide which column is right.

If it differs: an `IndentationError` means the heredoc lost its spaces when you pasted it: paste the whole block again. A `NameError` means a line was cut off: same fix.

**Part 3: An over-broad rule**

Purpose: see what a rule that flags everything costs the people who read its alerts.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/control-design
# Test a very broad rule (any shadow, wbadmin or bcdedit) to see its false alarms
./testrule.sh 'shadow|wbadmin|bcdedit' testset.jsonl
```

Expected: the counts line, the rates line, then a `false alarm:` line for each normal command the rule flagged. (In the output, `jq`'s `@tsv` shows each backslash in the backup path doubled.) What are its detection and false-alarm rates, and why would analysts stop trusting it within a week?

If it differs: `Permission denied` means `testrule.sh` lost its execute bit: run `chmod +x testrule.sh`. `jq: command not found` means jq isn't installed: see the start of Try it.

**Part 4: New variants against the improved rule**

Purpose: test RULE2 on cases it wasn't written from, including one legitimate admin command that looks like an attack.

Do: add three attack variants (a `bcdedit` command listed on MITRE's T1490 page, and two ways of deleting shadow copies from PowerShell) and one planned resize of shadow storage to a large size, join them to the old test set, and score RULE2 again. Set `RULE2` again in this block, because a new terminal doesn't remember it.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/control-design
# Write variants.jsonl: more variants of the malicious commands
cat > variants.jsonl <<'EOF'
{"label":"attack","cmd":"bcdedit /set {default} bootstatuspolicy ignoreallfailures"}
{"label":"attack","cmd":"powershell -c \"Get-WmiObject Win32_ShadowCopy | Remove-WmiObject\""}
{"label":"attack","cmd":"powershell -c \"gcim Win32_ShadowCopy | rcim\""}
{"label":"normal","cmd":"vssadmin resize shadowstorage /for=D: /on=D: /maxsize=20%"}
EOF
# Join both sets into testset2.jsonl
cat testset.jsonl variants.jsonl > testset2.jsonl
# Keep the extended rule in RULE2
RULE2='vssadmin.*delete\s+shadows|shadowcopy.*delete|win32_shadowcopy.*remove|vssadmin.*resize\s+shadowstorage|wbadmin.*delete\s+(catalog|systemstatebackup|backup)|bcdedit.*recoveryenabled\s+no'
# Test it on the bigger set
./testrule.sh "$RULE2" testset2.jsonl
```

```text
true positives 9, false negatives 2, false positives 1, true negatives 6
detection rate 82%, false alarm rate 14%
  missed: bcdedit /set {default} bootstatuspolicy ignoreallfailures
  missed: powershell -c "gcim Win32_ShadowCopy | rcim"
  false alarm: vssadmin resize shadowstorage /for=D: /on=D: /maxsize=20%
```

Expected: counts that add up to 18 cases (11 attacks, 7 normal), then `missed:` and `false alarm:` lines. Which variants does RULE2 miss, why does each one miss, and which normal command does it flag?

If it differs: if the counts add up to 14, `testset2.jsonl` wasn't built: re-run the `cat ... > testset2.jsonl` line. If every case is a hit, `RULE2` was empty: run the whole block again, including the `RULE2=` line.

**Part 5: The defender's decision**

Purpose: decide what to change in the rule, and what to do with the alert that a rule can't settle on its own.

Do: this RULE3 adds the two missed forms: `rcim` next to `remove`, and `bootstatuspolicy ignoreallfailures` next to `recoveryenabled no`. The brackets `( ... | ... )` group alternatives inside one pattern.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/control-design
# Keep a further extended rule in RULE3
RULE3='vssadmin.*delete\s+shadows|shadowcopy.*delete|win32_shadowcopy.*(remove|rcim)|vssadmin.*resize\s+shadowstorage|wbadmin.*delete\s+(catalog|systemstatebackup|backup)|bcdedit.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)'
# Test it
./testrule.sh "$RULE3" testset2.jsonl
```

```text
true positives 11, false negatives 0, false positives 1, true negatives 6
detection rate 100%, false alarm rate 14%
  false alarm: vssadmin resize shadowstorage /for=D: /on=D: /maxsize=20%
```

Expected: compare with Part 4: the false negatives should be gone, and the planned resize is still a false alarm. Now decide, as the analyst who owns this rule: (a) Would you delete the `vssadmin.*resize\s+shadowstorage` pattern to get rid of the false alarm? (b) The resize alert fires on a file server at 02:10 with `/maxsize=401MB`. Which events do you look at next, and what do you do if nothing explains it?

If it differs: if a variant is still missed, compare your `RULE3=` line with the block character by character; a missing `|` or bracket changes the rule.

**Part 6: Search every set of controls under a budget**

Purpose: do the "check every combination" from the worked example yourself, and turn the result into a sentence for the portal owner.

Do: first try a few sets by hand. Each costs 5 or less; `tail -1` keeps only the last line of the output.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/control-design
# Residual risk with C1, C5 and C3; show only the last line
python3 residual.py portal-risks.json C1,C5,C3 | tail -1
# Residual risk with C1 and C2; show only the last line
python3 residual.py portal-risks.json C1,C2 | tail -1
# Residual risk with C2 and C4; show only the last line
python3 residual.py portal-risks.json C2,C4 | tail -1
```

```text
risks above appetite (6): 2
risks above appetite (6): 2
risks above appetite (6): 2
```

Then let a script try all 32 sets. `combinations(controls, size)` from Python's `itertools` module gives every way to pick `size` controls, with no repeats and order ignored; looping `size` from 0 to 5 covers every set. `round(x, 2)` rounds to two decimal places, so tiny floating-point leftovers such as 3.9999999999999996 don't show. Each row is a tuple, and `rows.sort()` sorts tuples by their first item (risks above appetite), breaking ties with the second (total residual), then cost, then names. That tie-break is a teaching choice, not a rule. `rows[:5]` keeps the first five rows, and `for above, total, cost, names in ...` unpacks each tuple into four names.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/control-design
# Write budget.py: tries every set of controls within a budget using residual.py's model
cat > budget.py <<'EOF'
#!/usr/bin/env python3
"""Try every set of controls within a budget, using residual.py's model (teaching tool).
Usage: budget.py RISKS.json BUDGET"""
import json, sys
from itertools import combinations

data = json.load(open(sys.argv[1]))
budget = int(sys.argv[2])
controls = data['controls']

def residuals(chosen):
    out = []
    for r in data['risks']:
        lik = r['likelihood']
        for c in chosen:
            if r['id'] in c['reduces']:
                lik *= 1 - c['effectiveness']
        out.append(round(lik * r['impact'], 2))
    return out

tried, rows = 0, []
for size in range(len(controls) + 1):
    for chosen in combinations(controls, size):
        tried += 1
        cost = sum(c['cost'] for c in chosen)
        if cost > budget:
            continue
        res = residuals(chosen)
        above = sum(1 for x in res if x > data['appetite'])
        names = ','.join(c['id'] for c in chosen) or 'none'
        rows.append((above, round(sum(res), 2), cost, names))
rows.sort()
print('sets tried: %d, within budget %d: %d' % (tried, budget, len(rows)))
for above, total, cost, names in rows[:5]:
    print('above=%d  total-residual=%-6.2f cost=%d  %s' % (above, total, cost, names))
EOF
# Find the best set of controls with a budget of 5
python3 budget.py portal-risks.json 5
```

```text
sets tried: 32, within budget 5: 19
above=2  total-residual=24.60  cost=5  C1,C3,C5
above=2  total-residual=27.60  cost=5  C1,C2
above=2  total-residual=28.56  cost=5  C1,C3,C4
above=2  total-residual=33.00  cost=4  C1,C5
above=2  total-residual=34.60  cost=5  C2,C5
```

Expected: a count of sets tried and sets within budget, then the five best sets. Can any set within 5 get every risk below appetite? Write one sentence for the portal owner about what remains. Then run `python3 budget.py portal-risks.json 9` and compare the top line with the worked example's C1, C2, C4 and C5.

If it differs: `KeyError: 'controls'` means `portal-risks.json` isn't the worked example's file: re-run that block. `ValueError: invalid literal for int()` means the budget wasn't a whole number.

**Part 7: Controls on the attack tree**

Purpose: connect the choice of controls to what it costs the attacker.

Do: look back at the attack tree from [Threat modeling](12-08_threat-modeling.md) (Lesson 12.8). Which leaf does control C1 block, and which does C2 block? Using the tree, explain why buying C1 alone didn't raise the attacker's cost.

Expected: two leaf names and a short explanation that uses the costs on the tree.

If it differs: if you no longer have your tree, re-read that lesson's attack-tree worked example; you need only its leaves and their costs.

## Summary

- Secure by default means a system is safe as shipped: no default passwords, secure options on, and the safe choice as the easy one; a missing config value is a default too.
- Fail-safe defaults base access on explicit permission, so errors and missing answers mean no access; for authentication and authorization, failing open lets attackers cause the failure.
- Fail-safe can cost availability, so pair it with redundancy, alerts and a tested break-glass path.
- Control effectiveness is what a control does in practice; controls fail through design, implementation or operation, and only testing shows which.
- Testing a detection rule against labeled attacks and look-alikes gives a measured detection rate and false-alarm rate; the recovery-interference rule went from 75 to 100 percent on its test set.
- Inherent risk is before controls; residual risk is after. Each control lowers likelihood by its effectiveness, and residual risk is compared with the organization's appetite.
- Under a budget, choose the controls that bring the most risk below appetite, and state the remaining risk for its owner to fund or accept.

### Key terms

- **Secure by default:** Designing a product to be secure as it ships, without the customer changing settings.
- **Fail-safe defaults:** The principle that access is based on explicit permission, so the default, including any failure, is no access.
- **Control effectiveness:** How well a control actually reduces the risk it addresses, in practice.
- **Control testing:** Checking with evidence that a control works as intended.
- **Inherent risk:** The level of risk before any controls are considered.
- **Residual risk:** The risk that remains after controls are applied.

## Check your answers

1. **Secure by default.** Many buyers never read the manual or never get to that step, so the default *is* the configuration in thousands of installations, as with the Unitronics controllers. The secure fix is to ship without a default password and require one at setup.
2. **It fails open.** If the keys can't be fetched, every token is accepted, including forged ones. An attacker could block or slow the key download (or wait for an outage) and then present any token they like.
3. Any two of: **run the policy service redundantly**, **alert on every timeout so outages are short**, **cache recent decisions briefly**, and **keep a documented break-glass process** for urgent exports.
4. **Operational ineffectiveness.** The control is designed and installed correctly but nobody acts on it. A control test that triggers a harmless test alert and checks whether anyone responded, and how fast, would reveal it, as in the Target case.
5. **Inherent 4 x 5 = 20. Residual 4 x 0.5 x 0.2 x 5 = 2.0.** Each control multiplies the likelihood by (1 minus its effectiveness).
6. **Because the earlier "everything" was only six events written alongside the rule.** A labeled test set with new variants and normal look-alikes showed it actually missed 2 of 8 real techniques, a 75 percent detection rate. The measured number told Northstar exactly what to fix.

**Try it answers.**

1. `debug` now prints `file=(missing) risky-default=True secure-default=False`. Debug mode often shows stack traces, configuration values and sometimes secrets in error pages, which helps an attacker map and exploit the portal.
2. **The `text-reply` rows disagree.** The fail-safe check says `True` for both Dana and Jordan; the strict check says `False`. The text contains `jlee` inside `jlee-admin`, and `in` on a string finds substrings, so no exception happened and the fail-safe `except` never ran. The strict check is right to deny even Dana: a reply in the wrong shape can't be trusted for anyone. Real code checks a response's type, status and fields before it reads them, and logs and alerts when it refuses. The timeout and missing-project rows agree: both versions deny.
3. The real run printed `true positives 8, false negatives 0, false positives 6, true negatives 0` and `detection rate 100%, false alarm rate 100%`: it flags every normal command too, including the nightly backup. Analysts would get an alert every night for routine work, learn to ignore it, and then ignore the real one.
4. **RULE2 misses two variants and raises one false alarm.** It misses `bcdedit ... bootstatuspolicy ignoreallfailures` (no pattern mentions `bootstatuspolicy`) and `gcim Win32_ShadowCopy | rcim` (the alias `rcim` doesn't contain `remove`). It catches `Get-WmiObject ... | Remove-WmiObject`, because `win32_shadowcopy.*remove` matches it. It flags the planned `/maxsize=20%` resize, because the rule looks only at the command's name, not at the size. So expect 9 of 11 attacks caught and 1 of 7 normal commands flagged; compare with your captured counts.
5. **(a) Keep the pattern.** Deleting it would bring back a real technique (MITRE lists Ryuk resizing shadow storage), and the measured cost is one false alarm. Handle it in triage instead: a tiny `/maxsize` on a server is suspicious, a large one during a planned change isn't. **(b)** Look at the same host's other process events in the minutes around 02:10 for more recovery-interference commands, at the parent process and the account that ran it, and at whether a change ticket covers it. If nothing explains it, treat it as a possible ransomware precursor: escalate under your incident process and check that the immutable backup copy (C5) is intact. Module 16 covers the response steps.
6. **No.** The real run of `C1,C5,C3` printed `risks above appetite (6): 2`, and no set costing 5 or less does better than two. A good sentence: "With a budget of 5, we can bring the vendor account and backup risks below our line, but phishing (11.2 with training, 16.0 without) and session replay (8.4 with training, 12.0 without) remain above it; fixing them needs about 4 more units, or your written acceptance." `budget.py` confirms it: no set within 5 reaches zero risks above appetite, because each of the four risks needs its own targeted control (C1, C2, C4, C5) and the cheapest three of those already cost 6. With the teaching tie-break, a set that includes training can rise to the top, because training trims R2 and R3 even though it can't bring them under the line; that's a property of the sort order, not proof that training is the best buy. With a budget of 9, sets with zero risks above appetite appear, and C1, C2, C4 and C5 is among them.
7. **C1 blocks D2** (the admin login with no MFA) **and C2 blocks A** (AitM phishing). In the tree, A and D were tied as the cheapest routes at cost 2. Blocking D2 left A at cost 2, so the root's cost didn't change; only blocking both raised it.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- CISA, FBI, NSA, EPA and Israel's INCD, [IRGC-Affiliated Cyber Actors Exploit PLCs in Multiple Sectors, Including U.S. Water and Wastewater Systems Facilities, AA23-335A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-335a) (December 1, 2023, updated since; the current page is dated December 18, 2024): internet-exposed Unitronics Vision Series PLCs and HMIs with default or no passwords. The advisory names Aliquippa only in its references, through a CBS News article; it doesn't discuss that incident.
- U.S. Senate Committee on Commerce, Science and Transportation, [A "Kill Chain" Analysis of the 2013 Target Data Breach](https://www.commerce.senate.gov/services/files/24d3c229-4f2f-405d-b8db-a3a67f183883) (March 26, 2014): urgent alerts from Target's FireEye malware-detection system that the security team didn't act on, checked against the report on November 5, 2026.
- CISA and partners, [Secure by Design](https://www.cisa.gov/securebydesign); the original joint guidance, *Shifting the Balance of Cybersecurity Risk: Principles and Approaches for Security-by-Design and -Default*, was announced on [April 13, 2023](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/354a744).
- Saltzer and Schroeder, [The Protection of Information in Computer Systems](https://web.mit.edu/saltzer/www/publications/protection/Basic.html) (Proceedings of the IEEE, 1975; MIT copy): "Fail-safe defaults: Base access decisions on permission rather than exclusion."
- NIST, [SP 800-53A Rev. 5, Assessing Security and Privacy Controls](https://csrc.nist.gov/pubs/sp/800/53/a/r5/final) (final January 25, 2022; minor release 5.2.0 on August 27, 2025 added three assessment procedures): "Assessment methods define the nature of the assessor actions and include examine, interview, and test."
- NIST Computer Security Resource Center Glossary: [residual risk](https://csrc.nist.gov/glossary/term/residual_risk) and [risk appetite](https://csrc.nist.gov/glossary/term/risk_appetite) and [risk tolerance](https://csrc.nist.gov/glossary/term/risk_tolerance).
- Microsoft Learn, [vssadmin resize shadowstorage](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-resize-shadowstorage) (checked November 19, 2026): "Resizing the storage association may cause shadow copies to disappear."
- MITRE ATT&CK, [Inhibit System Recovery, T1490](https://attack.mitre.org/techniques/T1490/): the recovery-interference commands attackers use, including `bcdedit /set {default} bootstatuspolicy ignoreallfailures` and `diskshadow delete shadows all`, and Ryuk's use of `vssadmin resize shadowstorage` among the procedure examples.
- NIST Computer Security Resource Center Glossary: [fail safe](https://csrc.nist.gov/glossary/term/fail_safe) and [fail secure](https://csrc.nist.gov/glossary/term/fail_secure) (both from CNSSI 4009-2022, after RFC 4949).

---

Previous: [Threat modeling](12-08_threat-modeling.md) (Lesson 12.8)

[Module 12 overview](00_Module_overview.md)

Next: [Threat actors and vectors](12-10_threat-actors-and-vectors.md) (Lesson 12.10)
