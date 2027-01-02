# Lesson 10.8: Identity lifecycle and workload identities

Module 10: Identity and access · about 110 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

An account doesn't stop being a risk when the person stops using it. A contractor finishes a project, nobody disables their account, and six months later it's still valid, still has its old access, and is now an unwatched door with a password that may have leaked in the meantime. Orphaned and over-privileged accounts are a leading way attackers get in and stay in, precisely because nobody is looking at them. The whole point of identity, strong authentication, careful authorization, fails if accounts outlive their purpose.

And it's no longer only people. Modern systems are full of non-human identities: service accounts, scripts, cloud workloads, CI pipelines, each needing to authenticate to something else. In most environments there are now more of them than people, they often hold powerful access, and they're frequently set up once and forgotten, with static credentials that never expire. Attackers have noticed; compromising a forgotten service account's static key is a common path to serious access.

This lesson is about the full life of an identity, human and machine: creating it, changing it as roles change, and ending it cleanly, plus the periodic reviews that catch what the lifecycle missed. It's where Mission 10 lives, stopping a departed contractor from keeping access, and it ties together everything in the module: the sessions, tokens and keys that all have to be revoked when an identity's time is up.

## Before you start

This lesson builds on these:

- Key and secret management, short-lived credentials over static secrets, and rotation, from [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6). Workload identities depend on these.
- Least privilege and privilege creep, from [Authorization models](10-04_authorization.md) (Lesson 10.4). Access reviews reverse creep.
- Revoking sessions and tokens, from [Sessions and logout](10-03_sessions.md) (Lesson 10.3) and [Tokens and JWTs](10-06_tokens.md) (Lesson 10.6). Deprovisioning has to reach all of them.
- Enrollment binding an account to a person, from [Authentication, authorization and accounting](10-01_aaa.md) (Lesson 10.1). Enrollment is the start of the lifecycle.
- A Linux terminal: your WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Sessions and logout](10-03_sessions.md) (Lesson 10.3): A session is the server's record of one login, so a user stays signed in without giving the password again. The browser presents the session's ID with each request. Delete the record, and that ID stops working.
- [Tokens and JWTs](10-06_tokens.md) (Lesson 10.6): An access token is a short-lived credential an app presents to reach data. A refresh token lasts longer, and the app sends it to the issuer to get a new access token. Revoke it, and no new ones come.

## What you'll be able to do

- Describe the joiner-mover-leaver lifecycle and what clean deprovisioning must revoke.
- Explain why external and guest grants need expiry.
- Explain workload identities and why short-lived credentials beat static secrets for them.
- Explain how human and non-human identities differ and why non-human identities are a growing risk.
- Explain access reviews and how they catch stale and over-privileged access.

## Lifecycle and external grants

### The problem

Northstar's people join, change roles, and leave, and each event has to reach their access or the access drifts out of sync with reality. A leaver is the sharp case: the moment someone departs, every way they could get back in, account, sessions, tokens, and the shared secrets they knew, has to be closed, or the account becomes exactly the orphaned door described above. The departed contractor in Mission 10 is this problem.

### Joiner, mover, leaver

The **identity lifecycle** is usually framed as **joiner-mover-leaver (JML)**:

- **Joiner:** the account is created and given the access its role needs (enrollment, [Authentication, authorization and accounting](10-01_aaa.md) (Lesson 10.1)).
- **Mover:** the person changes role, and access should change with them, adding what the new role needs and, crucially, removing what the old one did. Skipping the removal is how privilege creep ([Authorization models](10-04_authorization.md) (Lesson 10.4)) happens.
- **Leaver:** the person departs and the account is fully **deprovisioned**: disabled, stripped of access, with every live credential revoked.

**Deprovisioning** is the leaver step, and doing it cleanly is harder than "delete the account," because an identity sprawls into sessions, tokens, keys and shared secrets across many systems. Disabling the login alone leaves active sessions and valid tokens working, which is why this module built revocation into sessions and tokens.

In practice, organizations drive these events from one authoritative source, usually the HR system, and push each change to the connected apps automatically. The common standard for that push is SCIM 2.0 (System for Cross-domain Identity Management): RFC 7643 defines the user record and RFC 7644 the protocol. A provisioning tool creates the user in each app for a joiner and updates it for a mover. For a leaver it either sets the user's `active` attribute to false, which usually blocks sign-in but keeps the record and its audit trail, or sends a DELETE request that removes the user. For movers, NIST SP 800-53 Rev. 5 control PS-5 (Personnel Transfer) asks the organization to review and confirm the ongoing need for existing access whenever someone is reassigned, which is the removal step above.

The picture shows what each lifecycle step must change, and everything a leaver run has to reach beyond disabling the account.

![The identity lifecycle: joiner, mover, leaver. Joiner: the account is created after proofing and gets the access its role needs. Mover: the new role's access is added and the old role's access is removed; skipping the removal is privilege creep. Leaver: disabling the account only stops new logins, so deprovisioning also revokes sessions in every app, revokes refresh tokens (access tokens already issued last until they expire), rotates the shared secrets the person knew, removes service-account memberships, ends guest and delegated access, and gives anything the person owned a new owner. A periodic access review catches what the lifecycle missed, such as a grant unused for 95 days.](assets/10-08-joiner-mover-leaver.svg)

### Worked example: deprovisioning a departed contractor

Here is a leaver run for the contractor Mei Chen (`mchen`). It disables the account and removes roles, revokes active sessions, revokes refresh tokens, and flags the shared secrets Mei knew for rotation. The directory, sessions, refresh tokens and shared secrets are a small lab data set:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m10lab/identity-lifecycle && cd ~/m10lab/identity-lifecycle
# Write deprovision.py: a leaver run that disables the account, removes roles, revokes sessions and refresh tokens, and lists secrets to rotate
cat > deprovision.py <<'EOF'
"""Leaver (deprovisioning) run for Lesson 10.8. Lab data, lab clock; ids are fixed labels."""
import json

NOW = 1794500000
DIRECTORY = {"jlee":  {"enabled": True, "roles": ["analyst"]},
             "jdoe":  {"enabled": True, "roles": ["admin"]},
             "mchen": {"enabled": True, "roles": ["contractor"]}}
SESSIONS = {"sess-01": "jlee", "sess-02": "mchen", "sess-03": "jdoe", "sess-04": "mchen"}
TOKENS = {"rt-01": "mchen", "rt-02": "jlee"}                     # refresh tokens
SHARED_SECRETS = {"lab-wifi-psk": ["jlee", "jdoe", "mchen"],      # secret -> who knew it
                  "deploy-key":   ["jdoe", "mchen"],
                  "backup-api-key": ["jdoe"]}

def log(user, step):
    print(json.dumps({"event": "offboard", "user": user, "step": step, "ts": NOW}))

def offboard(user):
    DIRECTORY[user]["enabled"] = False; DIRECTORY[user]["roles"] = []    # disable + strip roles
    log(user, "disabled account and removed roles")
    killed  = [s for s, u in SESSIONS.items() if u == user]              # revoke sessions
    for s in killed:
        del SESSIONS[s]
    log(user, "revoked %d active session(s)" % len(killed))
    revoked = [t for t, u in TOKENS.items() if u == user]                # revoke refresh tokens
    for t in revoked:
        del TOKENS[t]
    log(user, "revoked %d refresh token(s)" % len(revoked))
    rotate  = [k for k, who in SHARED_SECRETS.items() if user in who]    # rotate secrets they knew
    log(user, "rotate %d shared secret(s) the user knew: %s" % (len(rotate), rotate))
    return rotate

if __name__ == "__main__":
    offboard("mchen")
    print("mchen enabled? %s | mchen sessions left: %d | mchen tokens left: %d" % (
        DIRECTORY["mchen"]["enabled"],
        sum(1 for u in SESSIONS.values() if u == "mchen"),
        sum(1 for u in TOKENS.values() if u == "mchen")))
EOF
# Run deprovision.py
python3 deprovision.py
```

```text
{"event": "offboard", "user": "mchen", "step": "disabled account and removed roles", "ts": 1794500000}
{"event": "offboard", "user": "mchen", "step": "revoked 2 active session(s)", "ts": 1794500000}
{"event": "offboard", "user": "mchen", "step": "revoked 1 refresh token(s)", "ts": 1794500000}
{"event": "offboard", "user": "mchen", "step": "rotate 2 shared secret(s) the user knew: ['lab-wifi-psk', 'deploy-key']", "ts": 1794500000}
mchen enabled? False | mchen sessions left: 0 | mchen tokens left: 0
```

How the script works, in case some of the Python is new.

- `DIRECTORY`, `SESSIONS`, `TOKENS` and `SHARED_SECRETS` are dictionaries standing in for the real stores, and `NOW` is a fixed lab clock: a Unix timestamp (seconds since 1 January 1970 UTC) that falls on November 12, 2026.
- `SESSIONS.items()` gives each key together with its value, so `[s for s, u in SESSIONS.items() if u == user]` is a list comprehension: a one-line loop that builds a list of every session id owned by `user`. The script collects that list first and only then deletes each entry with `del SESSIONS[s]`, because deleting from a dictionary while you loop over that same dictionary stops Python with `RuntimeError: dictionary changed size during iteration`.
- The `log()` helper turns a small dictionary into one line of JSON ([Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)) with `json.dumps`, and in `"revoked %d active session(s)" % len(killed)` the `%` operator puts the number where `%d` stands (`%s` takes any value as text).
- At the bottom, `sum(1 for u in SESSIONS.values() if u == "mchen")` counts Mei's remaining sessions by adding 1 for each match.
- The `if __name__ == "__main__":` line runs the leaver only when you run the file directly, not when another script imports it; the Try it relies on that.

Read what this leaver run touches.

- Disabling the account stops new logins.
- Revoking sessions evicts any browser Mei (or an attacker) is currently logged in on, in this app.
- With single sign-on ([Single sign-on and federation](10-05_sso.md) (Lesson 10.5)) each connected app usually keeps its own sessions, and an identity provider such as Microsoft Entra ID can't end a session an app created itself, so each app has to end its own.
- Revoking refresh tokens stops new access tokens from being minted after the password is gone. It doesn't recall access tokens already issued: a stateless access token ([Tokens and JWTs](10-06_tokens.md) (Lesson 10.6)) keeps working until it expires, which is one reason access tokens are kept short. Microsoft Entra ID, for example, issues access tokens that last one hour by default.
- And rotating the shared secrets matters because a secret Mei knew, a Wi-Fi passphrase, a deploy key, stays valid for everyone else until it's changed, so Mei (or anyone they shared it with) keeps that access until rotation.

A leaver process that disables the account but forgets the sessions, tokens or shared secrets leaves doors open, which is the exact failure Mission 10 asks you to prevent.

This lab run is still a teaching subset. A real leaver also has to reach API keys, personal access tokens and SSH keys the person created ([Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6) and [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4)); group memberships in every connected app, not only roles in the directory; MFA methods and registered devices; guest access the person holds in partner systems; delegated access, such as rights to someone else's mailbox or calendar; and anything the person owns, such as files, shared mailboxes and service accounts, which needs a new owner before the account goes. NIST SP 800-53 Rev. 5 control PS-4 (Personnel Termination) asks for this: disable system access within a time the organization sets, terminate or revoke every authenticator and credential tied to the person, and keep the organization's access to information and systems the person controlled. Control AC-2(13) adds that the accounts of people judged high risk are disabled within a set time of that risk being found, which for a hostile departure means at once, not at the next scheduled run.

### External and guest grants

Not everyone with access is an employee. Partners, auditors and contractors get access through an **external grant** (guest access), and these are the easiest to forget, because no HR leaver process covers an outside person. The defense is to make external grants expire by default: a guest account or a shared-with-partner resource gets an end date when it's created, so it lapses on its own if no one renews it. An external grant with no expiry is an orphaned account waiting to happen.

### Check your understanding

1. Deprovisioning disables `mchen`'s account but the team forgets to revoke sessions and rotate shared secrets. Name one way Mei (or an attacker) could still have access.
2. Explain to a manager which step of joiner-mover-leaver most often causes privilege creep, and how it happens.
3. Why should external and guest grants expire by default, when employee accounts usually don't?

## Workload identities and secrets

### The problem

It isn't only people who log in. Northstar's backup service authenticates to storage, a deploy pipeline authenticates to the server, a monitoring script calls an API. Each needs an identity and a credential, and in most environments there are more of these than human accounts. If each one holds a static secret that never changes and never expires, the environment fills up with long-lived keys that are rarely rotated and often committed to code or config, exactly the leak from the Uber breach in Module 8.

### Workload identities over static secrets

A **workload identity** is an identity for a non-human actor: a service, script, container or cloud workload. You'll also see it called a non-human identity. Historically a workload authenticated with a service account (an account used by a program rather than a person, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3)) and a static secret (an API key or password) stored in its config. That static secret is the weak point: it doesn't expire, it's copied into deployments, and a leaked copy works until someone notices and rotates it, which for a forgotten service account may be never.

The modern approach applies the key-management lessons ([Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6)) to workloads: issue short-lived credentials instead of static secrets. The platform gives the workload a credential valid for an hour, tied to its identity, and renews it automatically, so there's no permanent secret to steal and a leaked credential expires on its own. This is the dynamic-secret idea from key management, applied to every service.

Real platforms do this in a few ways. A cloud platform can give a workload it runs a managed identity: the platform holds and renews the credential, so no secret sits in your code or config. For a workload that runs somewhere else, workload identity federation lets it trade a short-lived OIDC token from its own platform (a GitHub Actions job, for example) for a short-lived access token, with no stored secret; Microsoft Entra accepts tokens this way from GitHub Actions, Kubernetes, Google Cloud and AWS, and Module 23 covers the cloud side in depth. Inside your own infrastructure, the open standard SPIFFE (Secure Production Identity Framework for Everyone) names each workload with an ID written as a URI, such as `spiffe://lab.test/backup`, and gives it short-lived identity documents called SVIDs, either an X.509 certificate or a JWT; SPIRE is open-source software that issues and rotates them. An hour is a typical lifetime, not a rule: the shorter the lifetime, the smaller the window a leaked copy is good for.

### Worked example: static secret versus short-lived credential

Compare a static API key with a short-lived workload token under the same leak:

**Linux**

```bash
# Work in the lab folder (~/m10lab/identity-lifecycle)
cd ~/m10lab/identity-lifecycle
# Write workload.py: compares a leaked static API key with a leaked short-lived workload token
cat > workload.py <<'EOF'
"""Static API key versus short-lived workload token, same leak (lab clock)."""
now = 1794500000
static     = {"kind": "static api key",  "created": now - 400*86400, "expires": None}
shortlived = {"kind": "workload token",  "created": now,             "expires": now + 3600}

def usable(cred, at):
    return cred["expires"] is None or at < cred["expires"]

print(f"{'static key usable now?':31}{usable(static, now)} | age (days): {(now - static['created']) // 86400}")
ok = usable(static, now + 2*365*86400)
print(f"{'static key usable in 2 years?':31}{ok}" + (" (never expires: a leaked copy works forever)" if ok else ""))
print(f"{'workload token usable now?':31}{usable(shortlived, now)}")
ok = usable(shortlived, now + 2*3600)
print(f"{'workload token usable in 2h?':31}{ok}" + ("" if ok else " (expired: a leaked copy is useless within the hour)"))
EOF
# Run workload.py
python3 workload.py
```

```text
static key usable now?         True | age (days): 400
static key usable in 2 years?  True (never expires: a leaked copy works forever)
workload token usable now?     True
workload token usable in 2h?   False (expired: a leaked copy is useless within the hour)
```

Times here are Unix timestamps in seconds, so 86400 is one day (24 x 60 x 60) and 3600 is one hour, and `//` divides and drops the remainder, which turns seconds into whole days. `usable()` treats a credential with no expiry (`None`) as always usable, and otherwise as usable only while the time is before the expiry, so at the exact expiry second it's already rejected. In `f"{'static key usable now?':31}"` the `:31` pads the text to 31 characters so the answers line up in a column.

The static key is 400 days old and still valid, and will be valid in two years: a copy leaked at any point works indefinitely. The short-lived token is useless within the hour, so a leaked copy has almost no value and there's no permanent secret sitting in config to find. Same leak, completely different blast radius. Preferring short-lived workload credentials is one of the highest-value changes in a real environment, because workload secrets are both numerous and chronically unrotated.

### Check your understanding

4. Why is a static service-account key that never expires a worse risk than a user's password, even though both are secrets?
5. How does a short-lived workload credential limit the damage of a leaked secret, compared with a static key?
6. Which earlier lesson's "dynamic secret" idea do short-lived workload credentials apply, and what does it remove from the environment?

## Human and workload identity

### The problem

It's tempting to treat all identities the same, but human and non-human identities behave so differently that managing them identically leaves big gaps. The controls this module built for humans, MFA, interactive login prompts, a leaver process, mostly don't apply to a script, and the sheer number of workload identities means they slip out of sight.

### How they differ

A workload identity (a non-human identity) differs from a human one in four ways that matter for security:

- **No interactive authentication.** A script can't be shown an MFA prompt or a passkey challenge, so the phishing-resistant factors from [Passwords, MFA and passkeys](10-02_authentication.md) (Lesson 10.2) don't apply; workloads authenticate with keys or platform-issued credentials instead.
- **More numerous.** Most environments have more workload identities than people, so they can't all be watched by hand.
- **Often over-privileged and forgotten.** A service account is frequently given broad access "to make it work" and then never revisited, so it accumulates exactly the standing privilege ([Privileged and conditional access](10-07_privileged-access.md) (Lesson 10.7)) that humans are now steered away from.
- **No lifecycle events.** Nobody onboards or offboards a script through HR, so the JML process that catches human changes doesn't catch workloads; they persist until someone deliberately reviews them. The fix is to record a named human owner for every workload identity, so the owner's own mover and leaver steps trigger a review of what they own. OWASP puts the failure to retire non-human identities, NHI1 Improper Offboarding, first in its Non-Human Identities Top 10 for 2025.

The security consequence is that non-human identities are a large, powerful, under-watched attack surface. Attackers target them because a service account's key is often static, broadly privileged, and unmonitored, and compromising it draws no "impossible travel" alert because the script legitimately runs at 3 a.m. from a server.

### Worked example: contrasting a human and a workload identity

No code here, just the contrast a defender draws. Take Jordan Lee (`jlee`) (human) and svc-backup (workload):

- Jordan logs in interactively, so Jordan can have MFA and a passkey; svc-backup runs unattended, so it authenticates with a credential and can't be prompted.
- Jordan's access changes through joiner-mover-leaver as their job changes; svc-backup has no HR events, so its access only changes if someone reviews it.
- Jordan's odd login (new country, new device) can raise a risk signal; svc-backup running from the same server every night looks identical whether it's legitimate or compromised, so behavioural signals are weaker.
- There is one Jordan; there may be hundreds of svc-backup-like accounts, so they must be governed by policy and automation, not by hand.

The reasoning shows why workload identities need their own controls: short-lived credentials (since MFA doesn't apply), tight least privilege (since nobody's watching them closely), and deliberate inventory and review (since no lifecycle event will surface them). Treat them like humans and you get none of these controls.

### Check your understanding

7. Give two reasons the phishing-resistant MFA from [Passwords, MFA and passkeys](10-02_authentication.md) (Lesson 10.2) can't protect a service account, and what protects it instead.
8. Why does a compromised service account often evade the behavioural risk signals that would flag a compromised human account?

## Access reviews and recovery

### The problem

Even a good lifecycle leaks. Movers keep old access, scripts outlive their purpose, a one-off grant is never removed. Over time, what people and workloads *can* do drifts away from what they *should* do, and no single event will catch it. The backstop is to look, on a schedule, at who has what and ask whether it's still justified.

### Access reviews

An **access review** (access certification or recertification) is a periodic check in which someone responsible confirms that each person's and workload's access is still needed, and removes what isn't. It's the main defense against privilege creep ([Authorization models](10-04_authorization.md) (Lesson 10.4)) and against orphaned accounts, because it re-checks access against current need rather than trusting that the lifecycle caught every change. Reviews focus on the highest-risk access first: privileged roles, access to sensitive data, external grants, and anything unused for a long time.

### Worked example: a review pass flagging stale access

Here a simple review flags grants unused for over 90 days, and temporary grants that have outlived 90 days:

**Linux**

```bash
# Work in the lab folder (~/m10lab/identity-lifecycle)
cd ~/m10lab/identity-lifecycle
# Write review.py: an access review that flags grants unused for 90 days and temporary grants older than 90 days
cat > review.py <<'EOF'
"""Access review pass for Lesson 10.8: flag stale and overdue temporary grants (lab data)."""
DAY = 86400
now = 1794500000
GRANTS = [
    {"user": "jlee",       "role": "analyst",       "granted": now - 700*DAY, "last_used": now - 2*DAY},
    {"user": "jdoe",       "role": "admin",         "granted": now - 900*DAY, "last_used": now - 1*DAY},
    {"user": "jlee",       "role": "finance-temp",  "granted": now - 120*DAY, "last_used": now - 119*DAY},
    {"user": "svc-backup", "role": "backup-writer", "granted": now - 500*DAY, "last_used": now - 1*DAY},
    {"user": "mchen",      "role": "contractor",    "granted": now - 300*DAY, "last_used": now - 95*DAY},
]

def flag(g):
    reasons = []
    if now - g["last_used"] > 90*DAY: reasons.append("unused >90d")
    if "temp" in g["role"] and now - g["granted"] > 90*DAY: reasons.append("temp grant past 90d")
    return reasons

def review(grants):
    for g in grants:
        r = flag(g)
        print("%-10s %-14s granted=%3dd ago last_used=%3dd ago -> %s" % (
            g["user"], g["role"], (now - g["granted"]) // DAY, (now - g["last_used"]) // DAY,
            "REVIEW: " + ", ".join(r) if r else "ok"))

if __name__ == "__main__":
    review(GRANTS)
EOF
# Run review.py
python3 review.py
```

```text
jlee       analyst        granted=700d ago last_used=  2d ago -> ok
jdoe       admin          granted=900d ago last_used=  1d ago -> ok
jlee       finance-temp   granted=120d ago last_used=119d ago -> REVIEW: unused >90d, temp grant past 90d
svc-backup backup-writer  granted=500d ago last_used=  1d ago -> ok
mchen      contractor     granted=300d ago last_used= 95d ago -> REVIEW: unused >90d
```

The review flags two grants. Jordan's `finance-temp` role was a temporary grant to cover for a colleague that nobody removed, now 120 days old and unused for 119, a textbook privilege-creep leftover. And Mei's contractor access shows unused for 95 days, which is exactly the signal that would have caught the departed contractor before Mission 10 even started: a leaver the lifecycle missed surfaces here as stale access. The "last used" signal is powerful because access nobody exercises is access nobody needs, whether because a role changed or a person left. Disabling accounts after a set time without use is also a NIST control, SP 800-53 AC-2(3).

In `review()`, `%-10s` and `%-14s` pad the user and role to 10 and 14 characters, left-aligned, and `%3d` right-aligns a number in 3 characters, which is why 2 days shows as `  2d`. `"REVIEW: " + ", ".join(r) if r else "ok"` picks the first text when the list of reasons isn't empty and `ok` when it is. Two teaching shortcuts to know. `"temp" in g["role"]` only checks whether the role name contains the letters temp, so a role called template-editor would be flagged too; a real system stores an end date on each temporary grant instead. And a usage check can't see over-privilege: svc-backup uses its role every day, so it shows ok even if the role allows far more than backups need. A real review asks the access owner whether each grant is still justified, not only whether it was used.

### Recovery

Recovery here means two things. First, restoring access that a review or a leaver run removed by mistake: the legitimate user needs a clear, logged request path, approved by the access owner, or people route around reviews entirely. Second, recovering an identity after it was compromised. The account-recovery rule from [Authentication, authorization and accounting](10-01_aaa.md) (Lesson 10.1) still applies: verify the person through a trusted channel before you restore anything. Then the steps look like a leaver run aimed at the attacker: revoke sessions and refresh tokens, reset the credentials, and check for anything the attacker added to keep access, such as a new MFA method, a new API key or app credential, or a new role, before you hand the account back. Incident response, a later module, covers this in depth.

### Check your understanding

9. A manager says the joiner-mover-leaver process is solid, so periodic access reviews are a waste. Explain why the reviews are still needed.
10. In the review output, why is "unused for 95 days" a useful signal for catching a leaver the lifecycle missed?

## Common mistakes

**Disabling the account but nothing else.** A leaver with active sessions, valid tokens, or known shared secrets still has ways in. Deprovisioning must revoke sessions and tokens and rotate secrets the person knew, not just disable the login.

**Adding access on a role change without removing the old.** The mover step that only adds is how privilege creep builds. Remove what the old role needed as you add what the new one does.

**Static, never-expiring secrets for workloads.** Long-lived service-account keys are numerous, rarely rotated, and often leaked into code. Prefer short-lived, platform-issued workload credentials.

**Treating workload identities like users (or ignoring them).** They can't do MFA, outnumber people, and have no HR lifecycle, so they need their own controls: short-lived credentials, tight least privilege, and inventory. Managing them by hand or forgetting them leaves a large attack surface.

**No access reviews.** Without a periodic look, movers' leftover access and orphaned accounts accumulate forever. Review the highest-risk access on a schedule and remove what's no longer justified.

## Try it

This takes about 40 minutes. Work in your Ubuntu 24.04 terminal (WSL2 or the lab guest) as your ordinary user; nothing here needs sudo or an install. Parts 1 to 3 work in `~/m10lab/identity-lifecycle` and reuse `deprovision.py` and `review.py` from the worked examples: run `ls ~/m10lab/identity-lifecycle` first, and if either file is missing, run that worked example's block again. Try each part yourself first; one way to do it follows each part, and the answers are under Check your answers.

**Part 1: disable only, then reuse a session.**

Purpose: see why disabling the account alone leaves a way in.

Do: save and run `disable_only.py` below. It imports the lab data from `deprovision.py`, sets Mei to disabled and changes nothing else, then asks the app whose session `sess-02` is.

**Linux**

```bash
# Work in the lab folder (~/m10lab/identity-lifecycle)
cd ~/m10lab/identity-lifecycle
# Write disable_only.py: disables mchen but leaves the session, which the app still trusts
cat > disable_only.py <<'EOF'
from deprovision import DIRECTORY, SESSIONS

def session_user(sid):
    return SESSIONS.get(sid)            # the app trusts the session record; it never re-reads DIRECTORY

DIRECTORY["mchen"]["enabled"] = False   # the incomplete leaver step: disable, nothing else
print("mchen enabled?", DIRECTORY["mchen"]["enabled"])
print("request with mchen's old session sess-02 is served as:", session_user("sess-02"))
EOF
# Run disable_only.py
python3 disable_only.py
```

```text
mchen enabled? False
request with mchen's old session sess-02 is served as: mchen
```

Expected: two lines: `mchen enabled? False`, then the request on `sess-02` still served as `mchen`.

If it differs: `ModuleNotFoundError: No module named 'deprovision'` means you're in the wrong folder or `deprovision.py` is missing; `cd ~/m10lab/identity-lifecycle` or rerun the first worked example. `None` on the second line means `sess-02` isn't in `SESSIONS`; check you didn't edit the data in `deprovision.py`.

**Part 2: a secret the leaver never knew.**

Purpose: confirm the leaver run flags only the secrets the departing person knew, so you rotate what you must and nothing more.

Do: save and run `secrets2.py`. It adds `db-admin-pass`, known only to Joe Doe (`jdoe`), then runs `offboard("mchen")`. The data is fresh because each `python3` run imports `deprovision.py` from scratch, so Part 1's change is gone, and the `if __name__ == "__main__":` line stops the worked example's own leaver run from happening on import.

**Linux**

```bash
# Work in the lab folder (~/m10lab/identity-lifecycle)
cd ~/m10lab/identity-lifecycle
# Write secrets2.py: adds a secret only jdoe knew and checks whether mchen's offboarding flags it
cat > secrets2.py <<'EOF'
from deprovision import SHARED_SECRETS, offboard

SHARED_SECRETS["db-admin-pass"] = ["jdoe"]          # a second secret only jdoe knows
rotate = offboard("mchen")
print("db-admin-pass flagged?", "db-admin-pass" in rotate)
EOF
# Run secrets2.py
python3 secrets2.py
```

```text
{"event": "offboard", "user": "mchen", "step": "disabled account and removed roles", "ts": 1794500000}
{"event": "offboard", "user": "mchen", "step": "revoked 2 active session(s)", "ts": 1794500000}
{"event": "offboard", "user": "mchen", "step": "revoked 1 refresh token(s)", "ts": 1794500000}
{"event": "offboard", "user": "mchen", "step": "rotate 2 shared secret(s) the user knew: ['lab-wifi-psk', 'deploy-key']", "ts": 1794500000}
db-admin-pass flagged? False
```

Expected: the same four offboard lines as the worked example, still `rotate 2 shared secret(s)`, then `db-admin-pass flagged? False`.

If it differs: `True`, or a count of 3, means the new secret's list includes Mei; check the list. A missing-module error has the same fix as Part 1.

**Part 3: a stale workload grant.**

Purpose: see a workload identity surface in an access review the same way a person does.

Do: save and run `review2.py`. It adds a grant for `svc-report`, given 400 days ago and last used 200 days ago, and reviews only that new grant (`GRANTS[-1:]` is a slice holding just the last item of the list). Then write one or two sentences on why "unused" is a strong signal, and one thing a usage check can't tell you.

**Linux**

```bash
# Work in the lab folder (~/m10lab/identity-lifecycle)
cd ~/m10lab/identity-lifecycle
# Write review2.py: reviews one service account grant last used 200 days ago
cat > review2.py <<'EOF'
from review import DAY, GRANTS, now, review

GRANTS.append({"user": "svc-report", "role": "report-reader",
               "granted": now - 400*DAY, "last_used": now - 200*DAY})
review(GRANTS[-1:])
EOF
# Run review2.py
python3 review2.py
```

```text
svc-report report-reader  granted=400d ago last_used=200d ago -> REVIEW: unused >90d
```

Expected: one line ending `REVIEW: unused >90d`.

If it differs: a line ending `ok` means `last_used` isn't more than 90 days back; check `now - 200*DAY`. An `ImportError` that names `review` means `review.py` is missing or was edited; rerun its worked example.

**Part 4: the Mission 10 leaver checklist.**

Purpose: turn the lesson into the checklist Mission 10 asks for.

Do: no commands. Write five to eight short lines: the leaver checklist for the departed contractor, each action with the lesson it comes from. Cover the account and its roles, sessions in every app, refresh tokens, keys and tokens the contractor created, shared secrets, guest or delegated access, anything the contractor owned that needs a new owner, and a review to confirm nothing was missed.

Expected: every action in the lab's leaver run plus the ones the lab data leaves out (the paragraph after the first worked example lists them).

If it differs: compare your list with the answer; each item you missed is a door the contractor keeps.

**Part 5: review the accounts on your own system.**

Purpose: practice an access review on real data, and see why one signal isn't enough.

Do: run `lslogins -u` in any folder. It only reads. `-u` limits the list to user accounts rather than system accounts, and the columns include PROC, how many processes each account is running, and LAST-LOGIN, when it last logged in. For each account, write whether it's still needed and what evidence you'd want before removing it.

Expected: a short table; the course's run listed `root` and the learner account. Your counts and dates are your own.

If it differs: an empty LAST-LOGIN column, as in the course's run, isn't an error; it's what this part is about. If `lslogins` isn't found, read the answer and reason from it instead.

**Part 6: a short-lived credential for a workload.**

Purpose: issue a workload credential that expires on its own, the short-lived pattern from the second concept section, with the SSH certificates from [Privileged and conditional access](10-07_privileged-access.md) (Lesson 10.7).

Do: run the block. It makes its own folder, `sshca`, inside the lab folder, so it needs no earlier files. It creates a lab certificate authority key `ca` and a key for the backup job, both with no passphrase because they're throwaway lab keys, signs the job's public key into a certificate for the principal `backup` valid for ten minutes (`-V +10m`), and prints only the validity line. Then answer: how long is it valid, and what has to happen for the job to work again tomorrow?

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m10lab/identity-lifecycle/sshca && cd ~/m10lab/identity-lifecycle/sshca
# Remove keys and the certificate from an earlier run (-f: no error if missing)
rm -f ca ca.pub backup backup.pub backup-cert.pub
# Make the SSH CA's key pair (no passphrase, lab only)
ssh-keygen -q -t ed25519 -N '' -C 'lab-ca' -f ca
# Make the backup job's key pair
ssh-keygen -q -t ed25519 -N '' -C 'backup-job' -f backup
# CA signs the job's key for principal backup, valid from now for 10 minutes (-V +10m)
ssh-keygen -q -s ca -I backup-job-run -n backup -V +10m backup.pub
# Show the certificate's Valid line
ssh-keygen -L -f backup-cert.pub | grep Valid
```

```text
        Valid: from 2026-11-13T07:40:00 to 2026-11-13T07:51:39
```

Expected: one line starting `Valid: from`, with a start one to two minutes before you ran it (`ssh-keygen` backdates the start a little, to allow for clocks that differ) and an end ten minutes after you ran it, in your own time zone. The sample above was made with the clock in UTC.

If it differs: if `ssh-keygen` asks whether to overwrite a file, the `rm` line at the top of the block didn't run: answer `n`, then run the whole block again. An error about the validity interval means a typo in `+10m`.

## Summary

- An identity's risk doesn't end when its use does: orphaned, over-privileged accounts are a leading way attackers get in and persist.
- The joiner-mover-leaver lifecycle creates, updates and ends access; the mover step must remove old access, and the leaver step must fully deprovision.
- Clean deprovisioning revokes sessions and tokens and rotates shared secrets the person knew, not just disables the account.
- External and guest grants should expire by default, since no leaver process covers outsiders.
- Workload identities (services, scripts, workloads) outnumber humans and should use short-lived credentials, not static secrets, so a leak expires on its own.
- Non-human identities differ from human ones (no MFA, no lifecycle events, numerous, often over-privileged), so they need their own controls.
- Access reviews periodically re-check who has what against current need, catching privilege creep and orphaned accounts the lifecycle missed.

### Key terms

- **Identity lifecycle:** The stages of an identity from creation through changes to removal.
- **Joiner-mover-leaver (JML):** The lifecycle framing: account creation (joiner), role change (mover), and departure (leaver).
- **Deprovisioning:** The leaver step: disabling an account and revoking all its access and live credentials.
- **External grant:** Access given to someone outside the organization (a partner, auditor or contractor), best made to expire by default.
- **Workload identity:** An identity for a non-human actor such as a service, script, container or cloud workload; also called a non-human identity.
- **Access review:** A periodic check (certification) that confirms each identity's access is still needed and removes what isn't.

## Check your answers

1. **Any of: an active session Mei's browser still holds works until it expires; a valid refresh token keeps minting access tokens; or a shared secret Mei knew (a Wi-Fi passphrase, a deploy key) still works for them until it's rotated.** Disabling the account only stops new logins with that account's password.
2. **The mover step.** When someone changes role, new access is added but the old access is often not removed, so access accumulates across roles over time, which is privilege creep.
3. **Because no leaver process reliably covers outsiders, so an external grant with no end date becomes an orphaned account nobody disables.** A default expiry makes the grant lapse on its own if nobody renews it, closing the door automatically.
4. **Because it's long-lived, numerous and unwatched.** A static key never expires, so a copy leaked at any time works indefinitely; service-account keys are often committed to code or config and rarely rotated, and while a person's password is usually backed by MFA and is disabled by the leaver process, a static key works on its own, with no second factor and no HR event to retire it. (Changing passwords on a schedule isn't the difference: NIST SP 800-63B-4 says verifiers shall not require periodic password changes.)
5. **A short-lived credential expires on its own within a short window (say an hour), so a leaked copy is useless almost immediately and there's no permanent secret stored to steal.** A static key keeps working until someone notices and rotates it, which may be never.
6. **The dynamic-secret idea from [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6).** Applied to workloads, it removes the permanent, stored static secret from the environment, replacing it with credentials issued on demand that expire automatically.
7. **A service account runs unattended, so it can't be shown an MFA prompt or complete a passkey challenge (no interactive login), and there's no human to present a factor.** It's protected instead by short-lived, platform-issued credentials, tight least privilege, and monitoring, not by MFA.
8. **Because the service account legitimately runs the same way every time, from the same server at the same hours, so a compromise looks identical to normal use.** Signals like impossible travel or a new device, which flag a compromised human, don't fire for a workload that always runs in one place.
9. **Because the lifecycle misses things: movers keep old access, one-off grants are never removed, and scripts outlive their purpose, with no single event catching it.** A periodic review re-checks access against current need and removes what's no longer justified, which is the only thing that reverses the drift.
10. **Because access nobody has used in that long is almost certainly access nobody needs, including a departed person's account that no one disabled.** The contractor's unused-for-95-days grant surfaces in the review as stale, catching the leaver the joiner-mover-leaver process failed to deprovision.

**Try it answers.**

- Part 1: the run printed `mchen enabled? False` and then `request with mchen's old session sess-02 is served as: mchen`. The app trusts its session store, not the directory, so a disabled account keeps working through any live session until the session is revoked. That is the first common mistake.
- Part 2: the run printed the same four offboard records and `db-admin-pass flagged? False`. Only secrets whose known-by list includes Mei are flagged.
- Part 3: the run printed `svc-report report-reader  granted=400d ago last_used=200d ago -> REVIEW: unused >90d`; "unused" is strong because access that's never exercised is access that isn't needed, whether from a role change, a finished project, or a departure. What it can't tell you is whether access that is used is too broad: svc-backup shows ok every day.
- Part 4: a complete checklist: disable the account and remove roles and group memberships in every connected app, ideally pushed automatically by SCIM (joiner-mover-leaver, this lesson); revoke all active sessions, including each app's own sessions ([Sessions and logout](10-03_sessions.md) (Lesson 10.3)); revoke refresh tokens and keep access-token lifetimes short, since access tokens already issued work until they expire ([Tokens and JWTs](10-06_tokens.md) (Lesson 10.6)); revoke API keys, personal access tokens and SSH keys the contractor created ([Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6)); rotate every shared secret the contractor knew ([Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6)); end guest and delegated access (this lesson); give the contractor's files and any service accounts they owned a named new owner (this lesson); and run an access review to confirm no stale grant or external access was missed (this lesson).
- Part 5: in the course's WSL2 Ubuntu 24.04 terminal (November 2026) the list had two accounts, `root` and the learner account. LAST-LOGIN was empty for both, yet the learner account was plainly in use, with running processes (PROC showed 6 or 7 across two runs). **An empty last-login field isn't proof an account is unused.** Like Part 3, a review checks a second source before it removes anything.
- Part 6: the real run signed the certificate at 07:41:39, and `grep` printed `Valid: from 2026-11-13T07:40:00 to 2026-11-13T07:51:39`: ten minutes ahead, with the start set a little in the past so a server whose clock runs slightly behind still accepts it. Your times will be your own, in your time zone. **The job needs a fresh certificate every run.** That's the point of a short-lived credential: nothing long-lived sits in the job's files to be stolen, and the authority's private key is the one secret left to protect.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- NIST, [SP 800-63A-4: Identity Proofing and Enrollment](https://pages.nist.gov/800-63-4/sp800-63a.html): enrollment and subscriber accounts, the start of the lifecycle.
- NIST, [SP 800-53 Rev. 5: Security and Privacy Controls for Information Systems and Organizations](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), current release 5.2.0 (August 27, 2025), with the controls browsable in the [SP 800-53 Release 5.2.0 catalog](https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_2_0/home): AC-2 account management, including AC-2(3) disable accounts and AC-2(13) disable accounts for high-risk individuals; PS-4 personnel termination; PS-5 personnel transfer.
- NIST, [SP 800-63B-4: Authentication and Authenticator Management](https://pages.nist.gov/800-63-4/sp800-63b.html): no periodic password changes.
- IETF, [RFC 7643: SCIM Core Schema](https://www.rfc-editor.org/rfc/rfc7643.html) and [RFC 7644: SCIM Protocol](https://www.rfc-editor.org/rfc/rfc7644.html): automated provisioning, the `active` attribute and DELETE.
- NSA and CISA (Enduring Security Framework), [Identity and Access Management: Recommended Best Practices for Administrators](https://www.cisa.gov/sites/default/files/2023-12/ESF%20IDENTITY%20AND%20ACCESS%20MANAGEMENT%20RECOMMENDED%20BEST%20PRACTICES%20FOR%20ADMINISTRATORS%20PP-23-0248_508C.pdf): join, move and leave events, prompt deprovisioning, and accounts of former employees and vendors.
- OWASP, [Non-Human Identities Top 10 (2025)](https://owasp.org/www-project-non-human-identities-top-10/2025/top-10-2025/): the main workload-identity risks, including improper offboarding, secret leakage, overprivileged identities and long-lived secrets (see also major cloud providers' workload-identity docs).
- Microsoft, [Workload identities](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-overview), [Workload identity federation](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation) and [Access reviews](https://learn.microsoft.com/en-us/entra/id-governance/access-reviews-overview): managed identities, short-lived workload credentials and recertification.
- Microsoft, [Revoke user access in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access): one-hour access tokens, app sessions the identity provider can't end, and devices.
- SPIFFE, [SPIFFE Overview](https://spiffe.io/docs/latest/spiffe-about/overview/): workload identities and short-lived SVIDs.
- OWASP, [Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html): static versus dynamic workload secrets.

---

Previous: [Privileged and conditional access](10-07_privileged-access.md) (Lesson 10.7)

[Module 10 overview](00_Module_overview.md)

Next: [Mission 10](99_Mission.md)
