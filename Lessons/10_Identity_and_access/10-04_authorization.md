# Lesson 10.4: Authorization models

Module 10: Identity and access · about 115 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

Authentication proves who someone is. Authorization decides what they may do, and it's where a quiet, slow-building risk accumulates: people collect access. Someone joins the help desk, moves to finance, covers for a colleague, runs a project, and each step adds permissions that nobody ever takes away. Years later they can touch almost everything, and the day their account is phished, so can the attacker. Auditors call this privilege creep, and it turns one compromised account into a breach of the whole system.

The 2013 Target breach is the classic lesson. According to the US Senate Commerce Committee's 2014 report, attackers used phishing emails carrying malware to steal the credentials of Fazio Mechanical, an HVAC and refrigeration contractor with remote access to Target for billing and project work. The report quotes a former Target security employee saying the stolen login would more than likely have opened Target's Ariba external billing system, and it quotes a former Target vendor manager saying Target rarely required two-factor authentication from its low-level contractors. From that foothold the attackers reached the store checkout terminals and stole data from about 40 million credit and debit cards, plus personal details of up to 70 million customers. The report says it's unclear exactly how they got from the billing system to the checkout terminals, but it concludes that Target appears to have failed to isolate its most sensitive network assets. Weak authentication let them in; network access that reached far beyond what a billing contractor needed let them spread. This lesson is about that second failure.

This lesson covers how access decisions are actually structured. Role-based and attribute-based models are the two dominant approaches, and you'll build a small evaluator of each. Then it covers the principle that should shape every authorization decision, least privilege, and the deliberate, logged exception to it that real operations need: emergency "break-glass" access. Getting authorization right is what keeps one stolen account from becoming a stolen company.

## Before you start

This lesson builds on these:

- Least privilege (giving users and their programs only the access their tasks need) and separation of duties, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3). This lesson applies least privilege to authorization models; it recaps the definition but doesn't re-teach it.
- Authentication versus authorization as separate steps, from [Authentication, authorization and accounting](10-01_aaa.md) (Lesson 10.1). Authorization is the "what may you do" step.
- Accounting (recording decisions), same lesson. Emergency access depends on it.
- A Linux terminal: your WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026; the block in "Access control lists and capabilities" was run the same way on December 10, 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain role-based access control and build a simple RBAC check.
- Explain attribute-based access control and show how context changes a decision.
- Compare RBAC and ABAC and say when each fits, then compare ACLs with capability lists and apply the Bell-LaPadula and Biba rules.
- Explain least privilege applied to authorization, and how privilege creep violates it.
- Explain break-glass emergency access and why it must be rare, logged and alerted.

## RBAC and ABAC

### The problem

Northstar has analysts, admins, contractors and service accounts, and a growing list of things they might do: read reports, manage users, approve payments. Writing a rule for each person against each action doesn't scale and drifts out of date instantly. The system needs a structured way to express "who may do what" that stays manageable as people and actions multiply, and that can also account for context: the same person doing the same action may be fine from the office at noon and alarming from an unknown network at 3 a.m.

### Role-based access control

**Role-based access control (RBAC)** grants permissions to roles, and assigns roles to users, instead of granting permissions to users directly. A **permission** is the right to perform a specific action on a specific kind of resource (such as `report:read`). A **role** is a named bundle of permissions that matches a job function (such as `analyst`). A user gets permissions only by holding a role.

The indirection is the whole value. When a new analyst joins, you give them the `analyst` role, not a hand-picked list of permissions. When the analyst job needs a new permission, you add it to the role once and every analyst has it. When someone leaves a function, you remove the role. RBAC is the model most organizations use because it maps cleanly to how companies are already organized, into job functions.

The NIST RBAC model, published as the US standard ANSI/INCITS 359-2004 and revised in 2012, adds three ideas on top of this core. Users activate a subset of their assigned roles in a session, so they need not use every role at once. Role hierarchies let a senior role inherit a junior role's permissions, so an admin role can include everything the analyst role has. And separation of duties, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), becomes a rule about roles in two forms: static separation of duty forbids assigning one user two conflicting roles at all, while dynamic separation of duty lets a user hold both but not activate both in the same session.

Roles hold permissions, users hold roles, and a request is allowed if any of the user's roles grants the permission. The worked example below builds exactly that in a dozen lines.

### Attribute-based access control

RBAC decides on identity and role alone. But often the decision should also depend on the situation. **Attribute-based access control (ABAC)** makes the decision from attributes of the user, the resource, the action and the context (time, network, device, data sensitivity), evaluated by a rule. ABAC can express things RBAC can't: "an admin may manage users, but only from the internal network and only during business hours."

A third model is common inside large applications. Relationship-based access control (ReBAC) decides from the relationship between a user and one specific object, such as "`jlee` is an editor of this folder, and this report is in that folder." Google's Zanzibar system, described in a 2019 USENIX paper, is the best-known example: it stores access control lists for hundreds of Google services and answers millions of authorization requests per second.

The picture shows both models with the users, roles and contexts of the worked example that follows.

![RBAC and ABAC side by side, as in the lesson's authz.py and abac.py. In RBAC, users hold roles and roles hold permissions: jlee holds analyst, which has report:read; jdoe holds admin, which has report:read and user:manage; mchen holds contractor, which has report:read. A request is allowed if any of the user's roles grants the permission. ABAC then adds context to the sensitive action: jdoe's user:manage is allowed on the internal network at 10:00, denied from home at 10:00, and denied on the internal network at 23:00, outside business hours. The context rules can only take access away that the role granted.](assets/10-04-rbac-abac.svg)

### Worked example: RBAC alone, then ABAC context

Save the RBAC model as `authz.py` and run it on four requests:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m10lab/authorization && cd ~/m10lab/authorization
# Write authz.py: role-based access control, roles hold permissions and users hold roles; prints four checks
cat > authz.py <<'EOF'
"""RBAC for Lesson 10.4: roles hold permissions, users hold roles."""
ROLE_PERMS = {
    "analyst":    {"report:read"},
    "admin":      {"report:read", "user:manage"},
    "contractor": {"report:read"},
}
USER_ROLES = {"jlee": ["analyst"], "jdoe": ["admin"], "mchen": ["contractor"]}

def rbac_allows(user, perm):
    return any(perm in ROLE_PERMS.get(r, set()) for r in USER_ROLES.get(user, []))

if __name__ == "__main__":
    for u, p in [("jlee", "report:read"), ("jlee", "user:manage"),
                 ("jdoe", "user:manage"), ("mchen", "user:manage")]:
        print(f"{u:7} {p:13} -> {rbac_allows(u, p)}")
EOF
# Run authz.py
python3 authz.py
```

```text
jlee    report:read   -> True
jlee    user:manage   -> False
jdoe    user:manage   -> True
mchen   user:manage   -> False
```

How the code works: `ROLE_PERMS` is a dictionary whose values are sets of permission strings, and `USER_ROLES` is a dictionary whose values are lists of role names. `rbac_allows` walks the user's roles and asks of each one whether its set contains the permission; `any(...)` returns True as soon as one role says yes, and False if none does. The `.get(key, default)` calls return an empty list or an empty set when a user or role isn't in the table, so an unknown user or a misspelled role gets False instead of a crash. That's deny by default: access is refused unless a rule explicitly grants it. The OWASP Authorization Cheat Sheet lists it as a core rule, alongside checking permissions on every request. In the print line, `{u:7}` and `{p:13}` pad the user name to 7 characters and the permission to 13, so the arrows line up.

Pure role logic: Joe Doe (`jdoe`) (admin) may manage users, the others may not. Now layer ABAC on top in `abac.py`, so the sensitive `user:manage` action also checks context. It reuses `rbac_allows` from `authz.py` and asks the same question for Joe from three contexts:

**Linux**

```bash
# Work in the lab folder (~/m10lab/authorization)
cd ~/m10lab/authorization
# Write abac.py: adds attribute checks (internal network, business hours) on top of the RBAC decision for user:manage
cat > abac.py <<'EOF'
"""ABAC guards layered on the RBAC decision from authz.py."""
import json
from authz import rbac_allows

def abac_allows(user, perm, ctx):
    if not rbac_allows(user, perm):
        return False, "role lacks permission"
    if perm == "user:manage":
        if not ctx.get("on_internal_net"):
            return False, "user:manage denied off the internal network"
        if not (8 <= ctx.get("hour", 0) < 18):
            return False, "user:manage denied outside business hours"
    return True, "allowed"

if __name__ == "__main__":
    for ctx in [{"on_internal_net": True, "hour": 10},
                {"on_internal_net": False, "hour": 10},
                {"on_internal_net": True, "hour": 23}]:
        ok, why = abac_allows("jdoe", "user:manage", ctx)
        print(f"ctx={json.dumps(ctx):39}-> {ok} ({why})")
EOF
# Run abac.py
python3 abac.py
```

```text
ctx={"on_internal_net": true, "hour": 10}  -> True (allowed)
ctx={"on_internal_net": false, "hour": 10} -> False (user:manage denied off the internal network)
ctx={"on_internal_net": true, "hour": 23}  -> False (user:manage denied outside business hours)
```

Read the code with the output. `abac_allows` returns a pair (a tuple) of the decision and a reason, which the loop unpacks into `ok` and `why`. It asks RBAC first, so the context rules can only take access away, never add it. `8 <= ctx.get("hour", 0) < 18` is a chained comparison meaning "the hour is at least 8 and less than 18", so 18:00 itself is already outside business hours. A missing attribute fails closed: no `hour` counts as hour 0 and is denied, and no `on_internal_net` counts as not internal. `json.dumps(ctx)` turns the dictionary into JSON text (which is why Python's `True` prints as `true`), and `:39` pads that text to 39 characters so the arrows line up. In a real system the caller doesn't get to type in its own context: the network and the time come from the infrastructure, because a rule that trusts a client-supplied `on_internal_net` can be bypassed by simply lying.

Same user, same role, same permission, three different answers, because the attributes of the request differ. That contextual power is ABAC's strength and its cost: the rules are more expressive but harder to reason about and audit, because a decision now depends on many inputs instead of just a role.

In practice the two combine. RBAC handles the broad "which job function" decision because it's simple and auditable, and ABAC adds contextual guards on the sensitive actions. That split is a common enterprise pattern, not a universal rule: the OWASP Authorization Cheat Sheet recommends ABAC or ReBAC over plain RBAC inside applications, because per-object rules such as "only the owner of this record" would otherwise need a new role for every case, a problem called role explosion. You'll see the context idea again, driven by device and risk, in [Privileged and conditional access](10-07_privileged-access.md) (Lesson 10.7).

### Access control lists and capabilities

Under every model in this section sits the same table. RFC 4949 calls it the access control matrix: one row per subject (a user or a program), one column per object (a file, a report), and in each cell the access that subject has to that object. Real systems never store the whole matrix, because almost every cell is empty. They store it in one of two slices.

- An **access control list (ACL)** is a column: stored with the object, it lists the subjects that may use it and what each may do. Linux owner, group and other permissions ([Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2)) and the NTFS DACL on a Windows file ([Windows permissions](../07_Windows/07-03_windows-permissions.md) (Lesson 7.3)) are ACLs.
- A **capability list** is a row: stored with the subject, it lists the objects that subject may use. Each entry works like a capability token, which RFC 4949 describes as an unforgeable object that "gives the bearer or holder the right to access a system resource." A bearer token, which a later lesson on tokens and JWTs covers, behaves this way: whoever presents it gets access, and the service checks the token, not a list of who may use the object.

`models.py` stores one small matrix both ways, then runs the two multilevel models described next. It works in this lesson's folder:

**Linux**

```bash
# Work in the lesson's folder
mkdir -p ~/m10lab/authorization && cd ~/m10lab/authorization
# Write models.py: one access matrix stored as ACLs and as capability lists, then Bell-LaPadula and Biba decisions
cat > models.py <<'PY'
MATRIX = {("jlee", "q4-report"): "read", ("jlee", "notes"): "read write",
          ("mchen", "notes"): "read", ("jdoe", "q4-report"): "read write"}
print("As ACLs (stored with each object):")
for obj in ("q4-report", "notes"):
    print(" ", obj, "->", {s: r for (s, o), r in MATRIX.items() if o == obj})
print("As capability lists (stored with each subject):")
for subj in ("jlee", "mchen", "jdoe"):
    print(" ", subj, "->", {o: r for (s, o), r in MATRIX.items() if s == subj})

LEVEL = {"low": 0, "medium": 1, "high": 2}
def blp(subj, obj, mode):          # confidentiality: no read up, no write down
    return LEVEL[subj] >= LEVEL[obj] if mode == "read" else LEVEL[obj] >= LEVEL[subj]
def biba(subj, obj, mode):         # integrity: no read down, no write up
    return LEVEL[obj] >= LEVEL[subj] if mode == "read" else LEVEL[subj] >= LEVEL[obj]
print("subject  object  mode   Bell-LaPadula  Biba")
for s, o, m in [("medium", "high", "read"), ("medium", "low", "read"),
                ("medium", "low", "write"), ("medium", "high", "write")]:
    yes = lambda ok: "allow" if ok else "deny"
    print("%-8s %-7s %-6s %-14s %s" % (s, o, m, yes(blp(s, o, m)), yes(biba(s, o, m))))
PY
# Run it
python3 models.py
```

```text
As ACLs (stored with each object):
  q4-report -> {'jlee': 'read', 'jdoe': 'read write'}
  notes -> {'jlee': 'read write', 'mchen': 'read'}
As capability lists (stored with each subject):
  jlee -> {'q4-report': 'read', 'notes': 'read write'}
  mchen -> {'notes': 'read'}
  jdoe -> {'q4-report': 'read write'}
subject  object  mode   Bell-LaPadula  Biba
medium   high    read   deny           allow
medium   low     read   allow          deny
medium   low     write  deny           allow
medium   high    write  allow          deny
```

The first two groups print the same four grants, sliced differently, and each slice answers a different question easily. "Who can read q4-report?" is one lookup in its ACL; with capability lists you'd have to search every subject. "What can Jordan Lee (`jlee`) reach?" is one lookup in Jordan's capability list; with ACLs you'd have to search every object. That's why the choice matters for security work: an access review of a sensitive file wants ACLs, while revoking everything a departing user holds wants capabilities. Capabilities have one more catch. Because holding one is enough, a capability that's copied or stolen works for the thief, and taking one back means finding every copy, which is one reason access tokens are kept short-lived.

### Multilevel models: Bell-LaPadula and Biba

RBAC and ABAC let administrators grant whatever they like. Multilevel systems, built to hold information at several classification levels on one machine, need something stricter: rules that hold whatever any user or program wants, the mandatory access control you met in [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6). Every subject gets a level (a clearance) and every object gets a level (a classification), and two classic models decide what may flow between levels.

The **Bell-LaPadula model**, devised by David Bell and Leonard LaPadula at MITRE in 1973, protects confidentiality. RFC 4949 states its two main rules:

- **Simple security property, "no read up":** a subject may read an object only if the subject's clearance is at or above the object's classification.
- **Star property, "no write down":** a subject may write to an object only if the object's classification is at or above the subject's clearance. This stops a secret-cleared user, or malware running as that user, from copying secret data into a public file.

The **Biba model** protects integrity instead, and RFC 4949 calls its rules the duals of Bell-LaPadula's. Levels now mean trustworthiness, and both directions flip:

- **No read down:** a subject doesn't read objects of lower integrity, so untrusted data can't contaminate trusted work.
- **No write up:** a subject can't change objects of higher integrity, so a low-trust process can't alter trusted data.

The last four lines of the output put a medium-level subject against a high and a low object. Every decision Bell-LaPadula allows, Biba denies, and the other way round. That's the price of the models: a system that enforced both strictly on one set of levels would allow only same-level access. Real systems pick the property they care about most, or keep separate labels for secrecy and for integrity. You've used one without knowing it: Windows' Mandatory Integrity Control gives every process and object an integrity level (low, medium, high or system), and by default creates every object with a no-write-up rule, so a low-integrity process can't write to a medium-integrity file even when the file's DACL would allow it. That's Biba's no-write-up rule, checked before the ACL.

### Check your understanding

1. A team grants permissions to each user directly. Explain to them why granting to roles makes a growing system easier to manage and audit.
2. In the worked example, Joe is denied `user:manage` at 23:00 from the internal network. RBAC said yes; what overrode it, and what kind of model is that?
3. Give one access rule that RBAC alone cannot express but ABAC can, and name the attribute it depends on.

## Least privilege and emergency access

### The problem

Every authorization model can be configured generously or tightly. The Target breach showed what generous costs: a contractor's billing login that could reach far more of the network than its job required. But tighten access too far and you hit the opposite failure, the 3 a.m. incident where the one admin who can fix the outage is unreachable and nobody else has the access. Authorization has to be tight by default and still have a controlled way to grant more in a genuine emergency.

### Least privilege, applied

**Least privilege** (from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3)) is giving each user and program only the access its task needs, and no more. Applied to authorization, it shapes how you design roles: each role carries the minimum permissions for its function, people hold the fewest roles that let them work, and access is removed when the need ends. NIST SP 800-53 Rev. 5 states the same principle as control AC-6, with enhancements that restrict privileged accounts and require organizations to review user privileges periodically; separation of duties is the neighboring control, AC-5.

Its enemy is **privilege creep**: the slow accumulation of access as people change jobs and cover for others, with nothing ever removed. Privilege creep is a direct violation of least privilege, and it's why access should be reviewed periodically and tied to current need, a process you'll study in [Identity lifecycle and workload identities](10-08_identity-lifecycle.md) (Lesson 10.8). The security payoff is concrete: when a least-privilege account is compromised, the attacker inherits only that account's small slice of access, not the keys to everything.

### Break-glass emergency access

Least privilege means most people can't do most things most of the time, which is correct, and occasionally a problem.

**Break-glass access** (emergency access) is a deliberate emergency path around normal access controls, named for the glass you break to reach a fire alarm. It takes two forms.

- One is a few sealed emergency accounts that exist permanently but are never used day to day: their credentials are locked away, and every sign-in alerts security. Microsoft, for example, recommends two or more such accounts for an organization's Entra ID tenant (Microsoft's cloud identity service). Its guidance says they should be cloud-only accounts, not synchronized from an on-premises directory, with the Global Administrator role assigned permanently. They're excluded from the conditional access policies that could block or restrict their sign-in (rules that judge each sign-in by its context; *Privileged and conditional access* covers them), and they use phishing-resistant sign-in, a FIDO2 passkey or certificate-based authentication, kept off any employee's personal phone. Every use raises an alert, and the accounts are tested at least every 90 days, so they work when everything else fails.
- The other form is time-boxed emergency elevation of a normal account, like the example below (*Privileged and conditional access* calls the general idea just-in-time access).

Both must be rare, justified and loudly logged, so each use is visible and reviewable afterward.

### Worked example: a logged, time-boxed break-glass grant

Here Jordan is an analyst with no `user:manage` permission. During an incident, with the admin unreachable, Jordan is granted emergency access tied to an incident ticket, for one hour, with a loud accounting record. `may` combines the normal role check with the emergency grant:

**Linux**

```bash
# Work in the lab folder (~/m10lab/authorization)
cd ~/m10lab/authorization
# Write breakglass.py: a logged, time-boxed (1 hour) emergency grant of one permission
cat > breakglass.py <<'EOF'
"""Time-boxed, logged emergency elevation for Lesson 10.4 (lab clock, no real time)."""
import json
from authz import rbac_allows

GRANTS = {}                 # user -> active emergency grant

def break_glass(user, perm, ticket, now, ttl=3600):
    GRANTS[user] = {"perm": perm, "expires": now + ttl, "ticket": ticket}
    print(json.dumps({"event": "break_glass_granted", "user": user, "perm": perm,
                      "ticket": ticket, "ts": now, "expires": now + ttl, "alert": "ONCALL+SECURITY"}))

def emergency_allows(user, perm, now):
    g = GRANTS.get(user)
    return bool(g and g["perm"] == perm and now < g["expires"])

def may(user, perm, now):
    return rbac_allows(user, perm) or emergency_allows(user, perm, now)

if __name__ == "__main__":
    now = 1793360000
    print("before: jlee may user:manage?", may("jlee", "user:manage", now))
    break_glass("jlee", "user:manage", "INC-4471", now)
    print("during: jlee may user:manage?", may("jlee", "user:manage", now + 600))
    print("after TTL (1h+): jlee may user:manage?", may("jlee", "user:manage", now + 3700))
EOF
# Run breakglass.py
python3 breakglass.py
```

```text
before: jlee may user:manage? False
{"event": "break_glass_granted", "user": "jlee", "perm": "user:manage", "ticket": "INC-4471", "ts": 1793360000, "expires": 1793363600, "alert": "ONCALL+SECURITY"}
during: jlee may user:manage? True
after TTL (1h+): jlee may user:manage? False
```

How the code works: the times are plain integers on a lab clock, counted in seconds like Unix time (1793360000 is a moment on October 30, 2026), and they're passed in rather than read from the real clock, so every run prints the same thing. `ttl=3600` is a default argument: if the caller doesn't pass `ttl`, the grant lasts 3,600 seconds, one hour, so `expires` is 1793360000 + 3600 = 1793363600. `GRANTS` is a dictionary at module level that holds at most one grant per user; a second grant for the same user replaces the first. `emergency_allows` is True only if there's a grant, it's for this permission, and `now < g["expires"]`. The `g and ...` part stops at `g` when there's no grant (`None`), and `bool(...)` turns that into False. Because the check uses `<`, access is already gone at exactly the expiry second. `may` joins the two checks with `or`: the normal role check, or else the emergency grant. The three test times are the grant moment, 600 seconds (10 minutes) later and 3,700 seconds (1 hour 1 minute 40 seconds) later.

Read the three results. Before the grant, least privilege holds: Jordan can't manage users. The grant produces an immediate, detailed accounting record naming the user, the permission, the incident ticket and an alert to on-call and security, so nobody grants themselves quiet emergency power. During the window Jordan can act. After the one-hour time-box, access lapses automatically with no cleanup step to forget. Notice what this script doesn't log: `may` prints nothing when Jordan actually uses the grant, and nothing records the expiry. That's a teaching shortcut. A real system also logs every action taken under an emergency grant and alerts on each use of an emergency account, as Microsoft's guidance asks, so the grant and everything done with it can be reviewed afterward. That visibility plus the time limit is what keeps the emergency path from becoming a backdoor around least privilege.

### Check your understanding

4. How does least privilege limit the damage when an account is phished, compared with an account that accumulated access over years?
5. What is privilege creep, and why is a periodic access review the main defense against it?
6. A company gives its on-call engineers standing admin access "in case of emergencies." Which two properties of proper break-glass access does this miss, and why do they matter?

## Common mistakes

**Granting permissions directly to users.** Per-user grants don't scale and drift out of date, and nobody can audit who can do what. Grant permissions to roles and assign roles to users.

**Never removing access.** Access added for a past job, or to cover for a colleague for a while, and never revoked is privilege creep, a standing violation of least privilege. Tie access to current need and review it.

**Using ABAC everywhere because it's powerful.** Rich contextual rules are hard to audit and reason about. Use RBAC for the broad role decision and reserve ABAC guards for sensitive actions.

**Using emergency access for routine work.** Admin rights handed out "just in case" and used every day are not break-glass; they're privilege creep with a justification. Sealed emergency accounts stay unused, and every use of emergency access is justified, alerted and reviewed.

**Treating a denied request as noise.** Authorization denials, especially bursts of them, are signal: an account probing for what it can reach. Log denials and feed them to monitoring.

## Try it

This takes about 45 minutes. Work in your Ubuntu 24.04 terminal (WSL2 or the lab guest) as your ordinary user; nothing here needs sudo or an install. Work in `~/m10lab/authorization` for every part. You need the three files from the worked examples: `authz.py`, `abac.py` and `breakglass.py`. Check with `ls`; if any is missing, rerun that worked example's block, which recreates the file. Each part has a purpose, what to do, what to expect and what to do if your result differs. Try each part yourself first; one way to do it follows, and the answers are under "Check your answers".

**Part 1: add a finance role.**

Purpose: see how one role change grants a permission, with no per-user grant.

Do: add a permission `payment:approve` in a new role `finance`, and give Joe that role too. Who can approve payments now? One way to do it:

**Linux**

```bash
# Work in the lab folder (~/m10lab/authorization)
cd ~/m10lab/authorization
# Write finance.py: adds a finance role with payment:approve and gives it to jdoe
cat > finance.py <<'EOF'
from authz import ROLE_PERMS, USER_ROLES, rbac_allows

ROLE_PERMS["finance"] = {"payment:approve"}     # new role with one permission
USER_ROLES["jdoe"].append("finance")            # jdoe now holds admin and finance
for u in ["jlee", "jdoe", "mchen"]:
    print(f"{u:7} payment:approve -> {rbac_allows(u, 'payment:approve')}")
EOF
# Run finance.py
python3 finance.py
```

```text
jlee    payment:approve -> False
jdoe    payment:approve -> True
mchen   payment:approve -> False
```

Expected: Joe is `True`, Jordan and Mei Chen (`mchen`) are `False`. The two assignment lines change the dictionaries imported from `authz.py` in memory: `ROLE_PERMS["finance"] = ...` adds a key, and `.append("finance")` adds to Joe's existing list in place. Because `rbac_allows` reads those same dictionaries, it sees the change for the rest of this run. Nothing is written back to `authz.py`, so the next script starts from the original tables, which is why the later parts repeat the change.

If it differs: `ModuleNotFoundError: No module named 'authz'` means you're not in `~/m10lab/authorization` or `authz.py` is missing. If Joe shows `False`, check that both assignment lines are in the file.

**Part 2: list effective permissions and catch a separation-of-duties conflict.**

Purpose: practice least privilege and spot privilege creep. Joe now holds admin and finance, so one person can both manage user accounts and approve payments. That's exactly what separation of duties forbids: whoever can create accounts could create one and then approve a payment to it.

Do: save and run `perms.py`, which prints each user's effective permissions (the union of all their roles' permissions) and flags anyone who holds both halves of the conflicting pair.

**Linux**

```bash
# Work in the lab folder (~/m10lab/authorization)
cd ~/m10lab/authorization
# Write perms.py: lists each user's effective permissions and flags a separation-of-duties conflict
cat > perms.py <<'EOF'
"""Effective permissions and a static separation-of-duties check for Lesson 10.4."""
from authz import ROLE_PERMS, USER_ROLES

ROLE_PERMS["finance"] = {"payment:approve"}     # same change as finance.py
USER_ROLES["jdoe"].append("finance")

CONFLICT = {"user:manage", "payment:approve"}   # one person must not hold both

def effective_perms(user):
    perms = set()
    for r in USER_ROLES.get(user, []):
        perms.update(ROLE_PERMS.get(r, set()))   # add this role's permissions
    return perms

for u in sorted(USER_ROLES):
    perms = effective_perms(u)
    flag = "SOD CONFLICT" if CONFLICT.issubset(perms) else "ok"
    print(f"{u:7} {sorted(perms)} {flag}")
EOF
# Run perms.py
python3 perms.py
```

```text
jdoe    ['payment:approve', 'report:read', 'user:manage'] SOD CONFLICT
jlee    ['report:read'] ok
mchen   ['report:read'] ok
```

`perms.update(...)` adds every item of one set to another, `CONFLICT.issubset(perms)` is True when every item of `CONFLICT` is in `perms`, and `sorted(...)` puts users and permissions in a fixed order so the output is the same on every run.

Expected: one line per user, in alphabetical order. Joe's line lists `payment:approve`, `report:read` and `user:manage` and ends in `SOD CONFLICT`; the other two end in `ok`. Then decide how you'd fix it: move one of the two duties to a different person, or give Joe the finance role only while he no longer holds admin.

If it differs: if nobody is flagged, check the two assignment lines at the top. If `jdoe`'s line lacks `payment:approve`, the finance lines didn't run; if it lacks `user:manage`, your `authz.py` differs from the worked example, so rerun that block to restore it.

**Part 3: guard payments by network.**

Purpose: add an ABAC rule for one sensitive action without touching the others.

Do: allow `payment:approve` only on the internal network, at any hour. Test it from on and off the internal network. One way to do it:

**Linux**

```bash
# Work in the lab folder (~/m10lab/authorization)
cd ~/m10lab/authorization
# Write abac2.py: denies payment:approve off the internal network, then applies the abac.py rules
cat > abac2.py <<'EOF'
import json
from authz import ROLE_PERMS, USER_ROLES
from abac import abac_allows

ROLE_PERMS["finance"] = {"payment:approve"}     # same change as finance.py
USER_ROLES["jdoe"].append("finance")

def abac2_allows(user, perm, ctx):
    if perm == "payment:approve" and not ctx.get("on_internal_net"):
        return False, "payment:approve denied off the internal network"
    return abac_allows(user, perm, ctx)

for ctx in [{"on_internal_net": True, "hour": 23}, {"on_internal_net": False, "hour": 10}]:
    ok, why = abac2_allows("jdoe", "payment:approve", ctx)
    print(f"ctx={json.dumps(ctx):39}-> {ok} ({why})")
EOF
# Run abac2.py
python3 abac2.py
```

```text
ctx={"on_internal_net": true, "hour": 23}  -> True (allowed)
ctx={"on_internal_net": false, "hour": 10} -> False (payment:approve denied off the internal network)
```

Expected: `True (allowed)` at hour 23 on the internal network and `False (payment:approve denied off the internal network)` off it. Note the order in `abac2_allows`: the network rule runs before the role check inside `abac_allows`, so a user without the finance role who asks from off the network gets the network reason, not "role lacks permission". Either way the answer is deny.

If it differs: `ModuleNotFoundError: No module named 'abac'` means `abac.py` is missing from this folder. If the hour-23 line says `False (role lacks permission)`, the two lines that add the finance role are missing.

**Part 4: find the exact edge of the time box.**

Purpose: know which second an emergency grant ends on, because an off-by-one in an expiry check either cuts access early or leaves it open a second too long.

Do: grant Jordan the usual one-hour emergency access, then ask one second before the expiry and at the expiry second itself.

**Linux**

```bash
# Work in the lab folder (~/m10lab/authorization)
cd ~/m10lab/authorization
# Write edge.py: tests the break-glass grant 1 second before and exactly at expiry
cat > edge.py <<'EOF'
"""Test the expiry boundary of breakglass.py on the lab clock."""
from breakglass import break_glass, may

now = 1793360000
break_glass("jlee", "user:manage", "INC-4471", now)
for offset in [3599, 3600]:
    print(f"now+{offset}: jlee may user:manage?", may("jlee", "user:manage", now + offset))
EOF
# Run edge.py
python3 edge.py
```

```text
{"event": "break_glass_granted", "user": "jlee", "perm": "user:manage", "ticket": "INC-4471", "ts": 1793360000, "expires": 1793363600, "alert": "ONCALL+SECURITY"}
now+3599: jlee may user:manage? True
now+3600: jlee may user:manage? False
```

Expected: the `break_glass_granted` record with `"expires": 1793363600`, then `True` at `now+3599` and `False` at `now+3600`, because the check is `now < g["expires"]`. Changing `<` to `<=` would leave access open for the expiry second too.

If it differs: if both lines say `True`, the comparison in your `breakglass.py` is `<=`; if both say `False`, check that the grant line ran and printed its record.

**Part 5: require a second person and end the grant early.**

Purpose: make the emergency path harder to abuse.

Do: require a second person to approve each grant (no self-approval), and end the grant early once the incident is fixed. One way to do it:

**Linux**

```bash
# Work in the lab folder (~/m10lab/authorization)
cd ~/m10lab/authorization
# Write breakglass2.py: break-glass needs a second person to approve and can be ended early
cat > breakglass2.py <<'EOF'
"""Break-glass with a second-person approval rule and an early revoke."""
import json
from breakglass import GRANTS, break_glass, may

def approved_break_glass(user, perm, ticket, now, approver, ttl=3600):
    if approver is None or approver == user:
        print(json.dumps({"event": "break_glass_refused", "user": user, "perm": perm,
                          "ticket": ticket, "ts": now, "reason": "needs a second person"}))
        return False
    print(json.dumps({"event": "break_glass_approved", "user": user, "approver": approver,
                      "ticket": ticket, "ts": now}))
    break_glass(user, perm, ticket, now, ttl)
    return True

def end_break_glass(user, now):
    g = GRANTS.pop(user, None)
    print(json.dumps({"event": "break_glass_ended", "user": user,
                      "ticket": g and g["ticket"], "ts": now}))

now = 1793360000
approved_break_glass("jlee", "user:manage", "INC-4471", now, approver="jlee")
print("self-approved: jlee may user:manage?", may("jlee", "user:manage", now))
approved_break_glass("jlee", "user:manage", "INC-4471", now, approver="jdoe")
print("during: jlee may user:manage?", may("jlee", "user:manage", now + 600))
end_break_glass("jlee", now + 900)             # incident fixed after 15 minutes
print("after early revoke: jlee may user:manage?", may("jlee", "user:manage", now + 901))
EOF
# Run breakglass2.py
python3 breakglass2.py
```

```text
{"event": "break_glass_refused", "user": "jlee", "perm": "user:manage", "ticket": "INC-4471", "ts": 1793360000, "reason": "needs a second person"}
self-approved: jlee may user:manage? False
{"event": "break_glass_approved", "user": "jlee", "approver": "jdoe", "ticket": "INC-4471", "ts": 1793360000}
{"event": "break_glass_granted", "user": "jlee", "perm": "user:manage", "ticket": "INC-4471", "ts": 1793360000, "expires": 1793363600, "alert": "ONCALL+SECURITY"}
during: jlee may user:manage? True
{"event": "break_glass_ended", "user": "jlee", "ticket": "INC-4471", "ts": 1793360900}
after early revoke: jlee may user:manage? False
```

Expected: a `break_glass_refused` record and `False` for the self-approval, then `break_glass_approved` and `break_glass_granted` records, `True` during the window, a `break_glass_ended` record at `1793360900` and `False` after the early revoke. `GRANTS.pop(user, None)` removes Jordan's grant and returns it, or `None` if there wasn't one. This script has no `if __name__ == "__main__":` guard, so importing it from another file would run all of it; Part 6 doesn't import it for that reason.

If it differs: `ImportError` naming `GRANTS`, `break_glass` or `may` means your `breakglass.py` differs from the worked example; rerun that block.

**Part 6: close the gap in the approval rule.**

Purpose: test a control instead of trusting its name. The rule in Part 5 only checks that the approver isn't `None` and isn't the requester. It never checks who the approver is, so `approver="mchen"` (a contractor) or `approver="nobody"` (no such user) would pass. A real system would also authenticate the approver; here you add the authority check.

Do: save and run `approver.py`, which accepts an approver only if it's another user who already holds the permission being granted.

**Linux**

```bash
# Work in the lab folder (~/m10lab/authorization)
cd ~/m10lab/authorization
# Write approver.py: only another user who already holds the permission may approve a grant
cat > approver.py <<'EOF'
"""Only another user who already holds the permission may approve a grant."""
import json
from authz import rbac_allows
from breakglass import break_glass, may

def checked_break_glass(user, perm, ticket, now, approver, ttl=3600):
    if approver == user or not rbac_allows(approver, perm):
        print(json.dumps({"event": "break_glass_refused", "user": user, "perm": perm,
                          "approver": approver, "ticket": ticket, "ts": now,
                          "reason": "approver must be another user who holds the permission"}))
        return False
    print(json.dumps({"event": "break_glass_approved", "user": user, "approver": approver,
                      "ticket": ticket, "ts": now}))
    break_glass(user, perm, ticket, now, ttl)
    return True

now = 1793360000
for approver in ["jlee", "mchen", "nobody", "jdoe"]:
    checked_break_glass("jlee", "user:manage", "INC-4471", now, approver)
    print(f"approver={approver}: jlee may user:manage?", may("jlee", "user:manage", now + 60))
EOF
# Run approver.py
python3 approver.py
```

```text
{"event": "break_glass_refused", "user": "jlee", "perm": "user:manage", "approver": "jlee", "ticket": "INC-4471", "ts": 1793360000, "reason": "approver must be another user who holds the permission"}
approver=jlee: jlee may user:manage? False
{"event": "break_glass_refused", "user": "jlee", "perm": "user:manage", "approver": "mchen", "ticket": "INC-4471", "ts": 1793360000, "reason": "approver must be another user who holds the permission"}
approver=mchen: jlee may user:manage? False
{"event": "break_glass_refused", "user": "jlee", "perm": "user:manage", "approver": "nobody", "ticket": "INC-4471", "ts": 1793360000, "reason": "approver must be another user who holds the permission"}
approver=nobody: jlee may user:manage? False
{"event": "break_glass_approved", "user": "jlee", "approver": "jdoe", "ticket": "INC-4471", "ts": 1793360000}
{"event": "break_glass_granted", "user": "jlee", "perm": "user:manage", "ticket": "INC-4471", "ts": 1793360000, "expires": 1793363600, "alert": "ONCALL+SECURITY"}
approver=jdoe: jlee may user:manage? True
```

Expected: refused records and `False` for Jordan (self-approval), Mei (a contractor without `user:manage`) and nobody (an unknown user, denied by default), then approved and granted records and `True` for Joe, the admin.

If it differs: if Mei or nobody is approved, check the `not rbac_allows(approver, perm)` condition. If Joe is refused, check that `authz.py` still gives Joe the admin role.

**Part 7: think about the alert.**

Purpose: connect the accounting record to what defenders actually see.

Do: write three or four sentences: suppose the `alert` field in the break-glass record were only written to a log file nobody watches. Why is that still a problem, and what would you add?

Expected: a short paragraph you can compare with the answer under "Check your answers".

If it differs: if you can't say what's wrong, reread the paragraph after the break-glass worked example on what the script does and doesn't log.

## Summary

- Authorization decides what an authenticated identity may do; its slow failure mode is privilege creep, where access accumulates and is never removed.
- RBAC grants permissions to roles and roles to users, so access maps to job functions and stays manageable and auditable.
- ABAC decides from attributes of the user, resource, action and context, so the same role can be allowed or denied depending on the situation.
- RBAC and ABAC combine in practice: RBAC for the broad decision, ABAC guards on sensitive actions.
- Least privilege gives each account only the access its task needs, so a compromised account exposes only its small slice.
- Break-glass access is a deliberate, rare, loudly logged exception to least privilege for genuine emergencies: sealed emergency accounts, or time-boxed elevation.
- Routine "just in case" elevated access is privilege creep, not break-glass; every use of emergency access must be visible and reviewed.
- ACLs store access with the object, capability lists with the subject; Bell-LaPadula keeps secrets from flowing down (no read up, no write down) and Biba keeps untrusted data from flowing up (no read down, no write up).

### Key terms

- **Role-based access control (RBAC):** Granting permissions to roles and assigning roles to users, so access follows job function.
- **Permission:** The right to perform a specific action on a specific kind of resource.
- **Role:** A named bundle of permissions matching a job function.
- **Attribute-based access control (ABAC):** Deciding access from attributes of the user, resource, action and context, evaluated by a rule.
- **Privilege creep:** The gradual accumulation of access as people change roles, with nothing removed.
- **Break-glass access:** A deliberate, rare and logged emergency path around normal access controls, through sealed emergency accounts or time-boxed elevation.
- **Access control list (ACL):** A list stored with an object naming the subjects that may access it and the access each has.
- **Capability list:** A list stored with a subject naming the objects it may access and how; each entry works like a token that grants access to whoever holds it.
- **Bell-LaPadula model:** A multilevel confidentiality model: no read up (simple security property) and no write down (star property).
- **Biba model:** A multilevel integrity model, the dual of Bell-LaPadula: no read down and no write up.

## Check your answers

1. **Because access is managed per job function, not per person.** A new hire gets a role; a change to a function updates one role for everyone who holds it; a departure removes the role. You can audit "what can an analyst do" by reading one role instead of reconstructing per-user grants across the whole system.
2. **The ABAC context check overrode RBAC.** RBAC granted the permission by role, but the attribute-based rule denied it because the hour was outside business hours. That layering, a role decision plus contextual rules, is attribute-based access control on top of RBAC.
3. **Any rule that depends on context, for example "allow `user:manage` only from the internal network" (attribute: source network) or "only during business hours" (attribute: time).** RBAC decides on role alone and can't see those attributes; ABAC can.
4. **A least-privilege account gives the attacker only that account's small slice of access, so the blast radius is small.** An account that accumulated broad access over years hands the attacker everything that account can reach, turning one phished login into a system-wide breach. Target shows the same pattern at network level: one contractor's stolen billing login reached far more than the contractor's job needed.
5. **Privilege creep is the gradual accumulation of access as someone changes jobs and covers for others, with nothing removed.** A periodic access review re-checks each person's access against their current need and removes what's no longer justified, which is the only thing that reverses the accumulation.
6. **It misses the per-use alerting and review, and it is used routinely.** Real emergency accounts may exist permanently, but they are sealed and every sign-in raises an alert. Admin rights that on-call engineers use every day are a permanent high-value target with no per-incident record or alert showing when emergency power was actually used, so misuse is invisible.

**Try it answers.**

- Part 1: the run printed `jdoe    payment:approve -> True` and `False` for Jordan and Mei. Adding the permission to a role, and the role to Joe, was enough; no per-user grant was needed. The change lived only in memory for that run.
- Part 2: Joe is the only user flagged `SOD CONFLICT`, because admin plus finance gives one person both `user:manage` and `payment:approve`. That's privilege creep producing a separation-of-duties violation. Fix it by splitting the duties between two people, or by removing admin when Joe takes on finance; a periodic review of effective permissions is how you'd catch it in a real organization.
- Part 3: the run printed `True (allowed)` at hour 23 on the internal network and `False (payment:approve denied off the internal network)` off it. The new rule looks only at the network, so the hour no longer matters for payments.
- Part 4: `now+3599` is `True` and `now+3600` is `False`. The check `now < expires` ends access at the expiry second; with `<=` it would last one second longer. Decide the boundary on purpose and test it.
- Part 5: the run printed a `break_glass_refused` record and `self-approved: jlee may user:manage? False`, then a `break_glass_approved` record naming Joe, `during: jlee may user:manage? True`, a `break_glass_ended` record at `1793360900` and `after early revoke: jlee may user:manage? False`. A second person and an early end shrink who can open the emergency path and how long it stays open, and each step leaves its own record.
- Part 6: Jordan, Mei and nobody are refused and only Joe's approval opens the grant. The Part 5 rule checked only that the approver was a different name; requiring the approver to hold the permission (and, in a real system, to sign in and be logged as the approver) is what makes two-person approval mean something.
- Part 7: an alert that only lands in a file nobody watches is no alert, so emergency access could be misused for the whole hour before anyone notices. Send it where people act on it in real time (a page to on-call, a ticket for security), review every grant afterward, and keep the second-person approval from Parts 5 and 6, so the exception is seen as it happens, not just after the fact.

## Sources and further reading

Sources and facts checked as of November 13, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- NIST, [SP 800-162: Guide to Attribute Based Access Control (ABAC) Definition and Considerations](https://csrc.nist.gov/pubs/sp/800/162/upd2/final) (January 2014, includes updates as of August 2, 2019): ABAC definitions, attributes and policy.
- NIST, [Role Based Access Control (RBAC) project and INCITS 359](https://csrc.nist.gov/projects/role-based-access-control): roles, permissions and the RBAC model, ANSI/INCITS 359-2004 and its 2012 revision.
- NIST, [Role Based Access Control FAQs](https://csrc.nist.gov/projects/role-based-access-control/faqs): sessions, role hierarchies, and static and dynamic separation of duty in the NIST RBAC model.
- NIST, [SP 800-53 Rev. 5: Security and Privacy Controls for Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final): AC-6 Least Privilege and its enhancements on privileged accounts and review of user privileges; AC-5 Separation of Duties.
- OWASP, [Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html): enforce least privilege, deny by default, validate permissions on every request, and prefer ABAC or ReBAC over RBAC in applications.
- Pang et al., [Zanzibar: Google's Consistent, Global Authorization System](https://www.usenix.org/conference/atc19/presentation/pang) (USENIX ATC 2019): the best-known relationship-based authorization system.
- US Senate Commerce Committee, [A "Kill Chain" Analysis of the 2013 Target Data Breach](https://www.commerce.senate.gov/services/files/24d3c229-4f2f-405d-b8db-a3a67f183883) (March 26, 2014): Fazio Mechanical's credentials stolen through phishing emails with malware, likely access to the Ariba external billing system, a former vendor manager's statement that Target rarely required two-factor authentication from low-level contractors, about 40 million cards and 70 million records, and the finding that Target appears to have failed to isolate its most sensitive network assets.
- Microsoft, [Manage emergency access admin accounts in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access): two or more cloud-only accounts, permanent Global Administrator assignment, exclusion from conditional access policies that block sign-in, phishing-resistant authentication, alerts on every use and testing at least every 90 days.
- IETF, [RFC 4949: Internet Security Glossary, Version 2](https://www.rfc-editor.org/rfc/rfc4949.html) (August 2007, read December 10, 2026): "access control matrix", "access control list", "capability list", "capability token", "Bell-LaPadula model", "simple security property", "confinement property" (*-property), "Biba model" and "source integrity".
- NIST Computer Security Resource Center Glossary, [access control list](https://csrc.nist.gov/glossary/term/access_control_list) and [capability list](https://csrc.nist.gov/glossary/term/capability_list) (read December 10, 2026).
- Microsoft Learn, [Mandatory Integrity Control](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control) (read December 10, 2026): integrity levels low, medium, high and system, checked before the DACL, and the default SYSTEM_MANDATORY_LABEL_NO_WRITE_UP.

---

Previous: [Sessions and logout](10-03_sessions.md) (Lesson 10.3)

[Module 10 overview](00_Module_overview.md)

Next: [Single sign-on and federation](10-05_sso.md) (Lesson 10.5)
