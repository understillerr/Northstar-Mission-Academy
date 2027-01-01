# Lesson 10.7: Privileged and conditional access

Module 10: Identity and access · about 135 minutes · status: reviewed · facts checked 2026-12-12

## Why this matters

Not all accounts are equal. A domain administrator, a cloud root account, a database superuser: these can read anything, change anything, and erase the evidence afterward. Attackers know this, so after the first foothold almost every intrusion becomes a hunt for privileged credentials. The Target and SolarWinds cases from earlier lessons both turned on reaching high-privilege access. If ordinary accounts are houses, privileged accounts are the master keys to the whole street, and they need to be handled completely differently.

The old approach was to hand admins standing privileged access: a permanent admin account they logged into whenever needed. That means the master key sits in a pocket all day, every day, a permanent high-value target. The modern approach flips it: no standing privilege, access granted just in time for a specific task and expiring on its own, and every access decision conditioned on live signals about the device, location and risk rather than on identity alone.

This lesson covers the three tools that implement that approach: privileged access management for the master keys, just-in-time elevation so privilege exists only while it's being used, and conditional access so even a valid login is re-judged against context. It's zero trust ([Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5)) applied to identity: never trust a credential just because it authenticated; decide each access on the evidence at hand.

## Before you start

This lesson builds on these:

- Zero trust: deciding each request with least privilege and assuming the network is already compromised, with policy decision and enforcement points, from [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5). This lesson applies zero trust to privileged identity.
- Least privilege and break-glass emergency access, from [Authorization models](10-04_authorization.md) (Lesson 10.4). JIT is least privilege applied to time.
- MFA and step-up factors, from [Passwords, MFA and passkeys](10-02_authentication.md) (Lesson 10.2). Conditional access uses them.
- Short-lived tokens and revocation, from [Tokens and JWTs](10-06_tokens.md) (Lesson 10.6). JIT grants are short-lived by design.
- A Linux terminal: your WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026, and those of the PIM section on December 12, 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain what privileged access management protects and why privileged accounts need separate handling.
- Explain just-in-time access and how it differs from standing privilege, and how Entra PIM implements it with eligible roles, activation settings and an audit trail you can review.
- Explain conditional access and the signals it decides on.
- Trace a conditional-access decision to allow, step up to MFA, or block.
- Explain how these three together apply zero trust to identity.

## PAM, JIT and conditional access

### The problem

Northstar has a handful of accounts that can do enormous damage: the domain admin, the cloud root, the backup service account. If any one is phished or its session stolen, the attacker owns everything. Three questions follow. How do you control and watch the master-key accounts themselves? How do you avoid having privilege sitting around unused, waiting to be stolen? And how do you stop trusting a login the moment the context looks wrong, even if the password and MFA were correct? Identity alone can't answer these; the context and the timing have to be part of the decision.

### Privileged access management

**Privileged access management (PAM)** is the discipline and tooling for controlling, securing and monitoring privileged accounts. Don't confuse it with Linux PAM (pluggable authentication modules), the `pam_unix` you saw in auth logs. A PAM system typically holds privileged credentials in a vault ([Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6)) so admins never know the actual password, brokers access through it, records privileged sessions, and rotates the credentials after use. It starts with discovery: scanning systems for privileged accounts, including forgotten local admin and service accounts, because you can't vault an account you don't know exists. Most PAM tools also add an approval workflow, so checking out a privileged credential or opening a privileged session needs a second person's yes. The point is that the master keys are never just lying in an admin's hands: every use is mediated, logged, and short-lived. PAM also enforces **administrative separation**, keeping a person's everyday account distinct from their privileged account, so routine phishing of the daily account doesn't hand over admin rights.

Three PAM habits are worth naming because they each close a specific gap. Credential rotation after every use means a privileged password captured during one session is useless by the next, so a leaked secret has a lifetime measured in one task rather than months. Session recording means every privileged action is replayable afterward, which both deters misuse and gives investigators a record when a privileged account is suspected. And brokering access so the admin never learns the real password means the credential can't be written down, reused on another system, or phished out of the person, because they never hold it in the first place. Each habit assumes the privileged credential will eventually be exposed and limits what that exposure is worth.

### Just-in-time access

**Standing privilege** is the old model: an account holds admin rights all the time, whether or not it's doing admin work. The problem is exposure: the rights can be stolen 24 hours a day.

**Just-in-time (JIT) access** grants privilege only when it's needed, for a specific task, and expires it automatically. An admin requests elevation (often with approval and a reason), gets the role for, say, 30 minutes, does the work, and the privilege lapses on its own. It's least privilege ([Authorization models](10-04_authorization.md) (Lesson 10.4)) applied to time: the window in which the master key exists is cut from always to minutes.

Its partner is just-enough administration (JEA): limiting how much power an elevation gives, so a task that needs to restart one service gets that right and not full domain admin. In Windows, JEA is also the name of a PowerShell feature that lets an admin connect to a server and run only an approved list of commands.

Taken all the way, JIT plus JEA gives zero standing privilege: no account holds admin rights until a specific, approved request creates them, and the rights disappear when the task ends.

The picture compares the two models over one day, with the 30-minute window the worked examples below create.

![Standing privilege against just-in-time access over one day. A standing admin account holds domain-admin every hour of the day, so phishing it at any time yields full admin. With just-in-time access, jdoe holds no privileged role; jdoe requests domain-admin, security-oncall approves, and the role is held for 30 minutes and then lapses on its own, so outside that window there is nothing privileged to steal. The SSH certificate in the lesson works the same way: the lab CA signs jdoe's key with Key ID jdoe-jit-4821, valid from 09:00 to 09:30 UTC on October 30, 2026; an OpenSSH server writes the Key ID to its log and refuses the certificate outside the window.](assets/10-07-jit-window.svg)

### Worked example: a JIT elevation

Here Joe Doe (`jdoe`) is not a standing domain admin. They request elevation, it's approved, they hold the role briefly, and it expires. `STANDING` lists `jdoe`'s permanent privileged roles, which is none:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m10lab/privileged-access && cd ~/m10lab/privileged-access
# Write jit.py: just-in-time elevation, an approved 30-minute grant instead of a standing admin role
cat > jit.py <<'EOF'
"""Just-in-time elevation for Lesson 10.7 (lab clock, no real time)."""
STANDING = {"jdoe": [], "jlee": []}    # standing privileged roles: none
GRANTS = {}                            # user -> active time-boxed grant

def request_elevation(user, role, approver, now, ttl=1800):
    if approver is None:
        return None, "needs approval"
    GRANTS[user] = {"role": role, "expires": now + ttl, "approver": approver}
    return GRANTS[user], f"granted {role} for {ttl//60} min (approved by {approver})"

def has_role(user, role, now):
    if role in STANDING.get(user, []):
        return True
    g = GRANTS.get(user)
    return bool(g and g["role"] == role and now < g["expires"])

if __name__ == "__main__":
    now = 1793360000
    print(f"{'jdoe is a standing admin?':38}{'domain-admin' in STANDING['jdoe']}")
    grant, msg = request_elevation("jdoe", "domain-admin", "security-oncall", now)
    print(msg)
    print(f"{'during window (10 min later)':38}{has_role('jdoe', 'domain-admin', now + 600)}")
    print(f"{'after window (31 min later)':38}{has_role('jdoe', 'domain-admin', now + 1860)}")
EOF
# Run jit.py
python3 jit.py
```

```text
jdoe is a standing admin?             False
granted domain-admin for 30 min (approved by security-oncall)
during window (10 min later)          True
after window (31 min later)           False
```

How the script works.

- `STANDING` and `GRANTS` are dictionaries defined at the top of the file, outside any function, so every function in the file shares them; `GRANTS` maps a user name to another dictionary holding that grant's role, expiry and approver (a dictionary of dictionaries).
- `ttl=1800` in the `def` line is a default argument: if the caller doesn't pass a `ttl`, it is 1800 seconds, 30 minutes.
- Each function returns two values separated by a comma, which Python packs into a tuple, and `grant, msg = request_elevation(...)` unpacks them into two variables. `ttl//60` is whole-number division, so 1800 becomes 30.
- `STANDING.get(user, [])` looks the user up and gives an empty list if they're missing instead of raising an error; `GRANTS.get(user)` gives `None` for a user with no grant, and `bool(g and ...)` turns "no grant" into False.
- Time is a plain number of seconds: `now = 1793360000` is a fixed Unix timestamp (seconds since 1 January 1970 UTC; this one is 30 October 2026, 11:33:20 UTC), so the script never reads the real clock and prints the same lines every run, and "10 minutes later" is simply `now + 600`.
- In the f-strings, `{'jdoe is a standing admin?':38}` pads the text to 38 characters so the answers line up in a column.
- The `if __name__ == "__main__":` block runs only when you start the file with `python3 jit.py`, not when another script imports it, which is how Try it part 5 reuses these functions without rerunning the demo.

Joe has no standing admin rights, so a phish of `jdoe`'s account on an ordinary day yields nothing privileged. The elevation needs an approver and lapses after 30 minutes with no cleanup step to forget: `has_role` answers True only while `now < g["expires"]`, so at exactly 1800 seconds the grant is already gone. Be clear about what this model does not do, because a real JIT system must. It only checks that some approver was named: `request_elevation("jdoe", "domain-admin", "jdoe", now)` would grant Joe admin on Joe's own say-so (Try it part 5 closes that hole). It has no field for the reason or ticket, it keeps grants only in memory with no audit log, and a second request for the same user silently replaces the first grant. A real JIT service refuses self-approval, requires a justification, writes every request, approval and expiry to a log someone reviews, and caps how long a grant may last.

This is not the same thing as break-glass access from [Authorization models](10-04_authorization.md) (Lesson 10.4). Break-glass accounts are emergency accounts that exist all the time, are almost never used, and are watched closely when they are; JIT is the everyday route for planned admin work. The two fit together: routine elevation goes through JIT, and the break-glass account is the fallback for when the JIT system or the identity provider itself is unavailable.

Real systems issue time-boxed credentials too. OpenSSH, already installed on Ubuntu, can sign a user's public key with a certificate authority's key. The result is a certificate that names the account it's for and the window in which it's valid, and an SSH server that trusts that authority (its `TrustedUserCAKeys` setting) refuses it outside the window. This block makes a lab authority and a key for Joe, signs Joe a 30-minute certificate labeled with a ticket number, and prints the certificate's main fields. It all happens in files; no server or network is involved:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m10lab/privileged-access/sshca && cd ~/m10lab/privileged-access/sshca
# Remove keys and certificate from an earlier run (-f: no error if missing)
rm -f ca ca.pub jdoe jdoe.pub jdoe-cert.pub
# Make the SSH CA's Ed25519 key pair (-q quiet, -N '' no passphrase, -C comment, -f file name)
ssh-keygen -q -t ed25519 -N '' -C 'lab-ca' -f ca
# Make jdoe's key pair
ssh-keygen -q -t ed25519 -N '' -C 'jdoe' -f jdoe
# CA signs jdoe.pub into a certificate (-s CA key, -I key ID, -n allowed principal jdoe, -V valid 09:00 to 09:30 UTC)
ssh-keygen -q -s ca -I jdoe-jit-4821 -n jdoe -V 20261030090000Z:20261030093000Z jdoe.pub
# List the certificate (-L) in UTC and keep the type, key ID, validity and principal lines (sed trims trailing spaces)
TZ=UTC ssh-keygen -L -f jdoe-cert.pub | awk '/Type:|Key ID:|Valid:/ {print} /Principals:/ {print; getline; print}' | sed 's/[[:space:]]*$//'
# Work in the lab folder (~/m10lab/privileged-access)
cd ~/m10lab/privileged-access
```

```text
        Type: ssh-ed25519-cert-v01@openssh.com user certificate
        Key ID: "jdoe-jit-4821"
        Valid: from 2026-10-30T09:00:00 to 2026-10-30T09:30:00
        Principals:
                jdoe
```

Take the block a line at a time. `rm -f` deletes any files from an earlier run (`-f` stops it complaining if they don't exist), because `ssh-keygen` would otherwise stop and ask before overwriting a key. In the two key-making lines, `-t ed25519` picks the key type, `-N ''` sets an empty passphrase (acceptable only for throwaway lab keys; a real private key gets a passphrase, as [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4) explained), `-C` sets the comment stored with the key, `-f` names the output file (the private key goes in `ca`, the public key in `ca.pub`), and `-q` keeps `ssh-keygen` quiet. The signing line reads `jdoe.pub` and writes the certificate next to it as `jdoe-cert.pub`; you don't name that file, `ssh-keygen` adds `-cert` itself.

An SSH certificate authority is the X.509 CA idea from [Certificates and PKI](../09_Cryptography_and_PKI/09-04_pki.md) (Lesson 9.4), cut down. The CA is just an ordinary key pair whose private half signs other keys; there is no chain of intermediates and no X.509 format, and a server trusts the CA because an admin lists the CA's public key in `TrustedUserCAKeys`, much as a browser trusts a root in its trust store. That changes what you must protect: whoever holds `ca`, the private key, can sign a certificate for any account, so in a real deployment it lives in a vault or HSM ([Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6)) and is itself a privileged credential under PAM.

The last command is a pipeline. `ssh-keygen -L` prints every field of the certificate; `awk` reads that text line by line and runs each `/pattern/ {action}` pair on the lines that match its pattern. Lines containing `Type:`, `Key ID:` or `Valid:` are printed as they are; on the `Principals:` line, `print` prints it, `getline` reads the next line (the indented principal name) and the second `print` prints that too. `sed 's/[[:space:]]*$//'` then strips trailing spaces from each line (`[[:space:]]*` is any run of spaces or tabs, `$` is the end of the line), so the output is clean to compare.

`-s ca` signs with the authority's private key, `-n jdoe` sets the principal (the account the certificate may log in as) and `-V` sets the window; the trailing `Z` means UTC. `-L` prints times in your own time zone, which is why the block sets `TZ=UTC` for that one command. `-I` sets the Key ID, which an OpenSSH server writes to its log when the certificate is used, so the ticket number lands in the audit trail.

After 09:30 the certificate is useless, and there's nothing to clean up afterward: the same lapse the Python model showed. Inside the window it's a different story: a stolen certificate and its private key work until 09:30, so a short lifetime is the main defense, and the server's `RevokedKeys` setting (a list of keys or an OpenSSH key revocation list, KRL) can refuse a certificate early if you learn it leaked.

For a login to work at all, the server needs two things this lab doesn't set up, because it starts no SSH server: `TrustedUserCAKeys` listing `ca.pub`, and, by default, the account name being logged into must appear in the certificate's principals (an `AuthorizedPrincipalsFile` can map them differently). In daily use you'd write `-V +30m`, a window starting now.

The approval step matters as much as the expiry. Requiring a second person to approve an elevation, against a stated reason or ticket, means a single compromised account can't quietly grant itself admin, and it creates a reviewable trail of who elevated, when and why. Mature JIT systems tie the grant to a change ticket and alert the security team on every elevation, so privileged access becomes an event someone can see rather than a silent, standing capability. The trade-off is a few seconds of friction before admin work, which is a small price for removing the permanent target that standing privilege represents.

In Microsoft's cloud this is Microsoft Entra Privileged Identity Management (PIM), part of Microsoft Entra ID, the service called Azure Active Directory until Microsoft renamed it in 2023. It is the `jit.py` model with the missing pieces filled in, and the last section of this lesson works through it.

### Conditional access

Even a correct login shouldn't always be trusted the same way. **Conditional access** evaluates each request against live signals, the device's compliance, the network, the location, a risk score, the sensitivity of the action, and returns not just allow or deny but often a third option: **step-up authentication**, demanding a fresh strong factor before proceeding. It's the policy decision point from zero trust ([Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5)), fed with context.

### Worked example: a conditional-access decision

Here a decision engine, `condaccess.py`, takes request signals and returns allow, require MFA, or block, and runs five requests. Its checks run top to bottom and the first one that matches decides, like the first-match firewall rules in [Firewalls](../06_Network_defenses/06-01_firewalls.md) (Lesson 6.1):

**Linux**

```bash
# Work in the lab folder (~/m10lab/privileged-access)
cd ~/m10lab/privileged-access
# Write condaccess.py: a conditional-access engine that answers allow, step-up MFA, or block from device, network, risk and action
cat > condaccess.py <<'EOF'
"""Conditional-access decision engine for Lesson 10.7: allow, step-up MFA, or block."""
def evaluate(req):
    if req.get("risk") == "high":
        return "block", "high risk signal"
    if not req.get("device_compliant"):
        return "block", "device not compliant (unmanaged)"
    if req.get("network") != "corp":
        return "mfa", "off corporate network: step up to MFA"
    if req.get("action") == "admin" and not req.get("recent_mfa"):
        return "mfa", "admin action requires fresh MFA"
    return "allow", "trusted device on corp network"

def show(req):
    decision, why = evaluate(req)
    print(f"{req.get('user', '?'):5} {req.get('action', '?'):5} dev={str(req.get('device_compliant')):5} "
          f"net={req.get('network')} risk={req.get('risk'):4} -> {decision.upper():5} ({why})")

if __name__ == "__main__":
    for req in [
        {"user": "jlee", "action": "read",  "device_compliant": True,  "network": "corp", "risk": "low"},
        {"user": "jlee", "action": "read",  "device_compliant": True,  "network": "home", "risk": "low"},
        {"user": "jdoe", "action": "admin", "device_compliant": True,  "network": "corp", "risk": "low",
         "recent_mfa": False},
        {"user": "jlee", "action": "read",  "device_compliant": False, "network": "corp", "risk": "low"},
        {"user": "jdoe", "action": "admin", "device_compliant": True,  "network": "corp", "risk": "high"},
    ]:
        show(req)
EOF
# Run condaccess.py
python3 condaccess.py
```

```text
jlee  read  dev=True  net=corp risk=low  -> ALLOW (trusted device on corp network)
jlee  read  dev=True  net=home risk=low  -> MFA   (off corporate network: step up to MFA)
jdoe  admin dev=True  net=corp risk=low  -> MFA   (admin action requires fresh MFA)
jlee  read  dev=False net=corp risk=low  -> BLOCK (device not compliant (unmanaged))
jdoe  admin dev=True  net=corp risk=high -> BLOCK (high risk signal)
```

How `condaccess.py` reads a request: each request is a dictionary of signals, and `req.get("risk")` returns that signal's value, or `None` if the key is missing, without raising an error. `evaluate` returns two values, the decision and the reason. In `show`, `req.get('user', '?')` supplies `'?'` when there's no user, `str(...)` turns True, False or None into text, `:5` and `:4` pad each value to that many characters so the columns line up, and `.upper()` turns `mfa` into `MFA` for display. `show` expects every signal to be present: with no `risk` key, the `:4` format is applied to `None` and Python stops with a TypeError, which is why Try it part 2 calls `evaluate` directly for incomplete requests.

Read the five decisions. The same authenticated user gets different answers depending on context: allowed from a compliant device on the corporate network, told to step up to MFA from home, blocked entirely from an unmanaged device or under a high-risk signal. An admin action demands fresh MFA even on the corporate network. None of this is about who the user is; they all authenticated. It's about whether *this request, right now* is trustworthy, which is zero trust applied to the login itself.

One shortcut in this engine runs against zero trust, and you should notice it: it treats `network == "corp"` as a reason to allow without MFA, and its allow message says so. NIST SP 800-207 says no implicit trust is granted to assets or user accounts based solely on their network location. A real policy uses the network as one signal among several, not as a pass; an attacker already inside the corporate network would get this engine's friendliest answer.

Be careful with the phrase default deny here. The device rule is written positively: it blocks unless `device_compliant` is True, so a request with no device signal at all is blocked, which is the safe direction. The other rules are not: a missing or unexpected `risk` value counts as not high, a missing `action` counts as not admin, and the last line of `evaluate` returns allow. So the engine's final default is allow, and a request carrying only `{"device_compliant": True, "network": "corp"}` is allowed with no risk signal at all. A real policy engine should treat a missing or unknown signal as a reason to block or step up, never as good news. Try it part 3 shows the gap and closes it.

The signals themselves are the heart of it, and they are only as good as the data behind them. "Device compliant" usually means a managed device (one enrolled in the organization's device-management service, which can check and enforce its settings) reporting that it's encrypted, patched and running endpoint protection; "risk" is often a score an identity platform computes from things like impossible travel (two logins too far apart in time to be the same person), a login from an address tied to past attacks, or a sudden change in behavior. Because those signals can change mid-session, strong systems re-evaluate continuously rather than only at login, so a session that becomes risky (the device falls out of compliance, the risk score spikes) can be challenged or cut off partway through. That continuous evaluation is what separates conditional access from a one-time check at the door.

In Microsoft Entra ID, Conditional Access is the name of exactly this kind of engine, and it differs from `condaccess.py` in ways that matter. It runs after first-factor authentication, so it decides what a signed-in user must do next, not whether the password was right.

Policies aren't a numbered list: every policy that applies to a sign-in must be satisfied, and a policy whose control is block stops the sign-in, so you can't lean on rule order the way this script does. Grant decisions are richer than allow or MFA: the controls include require MFA, require an authentication strength (a set of allowed method combinations, such as phishing-resistant MFA only), require the device to be marked as compliant, and others.

A new policy can run in report-only mode, where it's evaluated and logged but not enforced, so you can see whom it would have blocked before switching it on. Conditional Access needs a Microsoft Entra ID P1 license, and policies on sign-in risk or user risk need Microsoft Entra ID Protection, a P2 feature. And the break-glass accounts from [Authorization models](10-04_authorization.md) (Lesson 10.4) are excluded from any policy that blocks or restricts sign-in, so a broken policy can't lock every admin out during the emergency those accounts exist for.

Together these three implement zero trust for identity: PAM controls the master keys, JIT means privilege exists only while used, and conditional access re-judges every request on context. You'll see these ideas again in the cloud modules, where conditional access and workload identities are built into the platform.

### Check your understanding

1. A manager sees no difference between standing admin access and just-in-time access because both can do the same tasks. Explain the difference in risk.
2. In the conditional-access example, Jordan Lee (`jlee`) authenticates correctly but is blocked from an unmanaged device. Why does a correct login not guarantee access here, and what principle is that?
3. An administrator asks why they need a separate admin account when their daily one could just hold the rights. Explain what the separation protects against.

## Privileged Identity Management in Entra ID

### The problem

Northstar moved its Microsoft cloud admins to just-in-time access last quarter: nobody holds Global Administrator any more, they activate it when a ticket needs it. The auditor's question is the one this lesson started with, asked of the cloud: does anyone still hold the role all the time, and could someone switch the controls off and use the role without anyone noticing? The answers are in two places: the role settings, which say what an activation needs, and the audit log, which says what actually happened.

### Eligible, active and activated

**Privileged Identity Management (PIM)** is the service in Microsoft Entra ID that manages, controls and monitors access to privileged roles in Entra ID, Azure and Microsoft 365. Microsoft's overview lists what it adds to a role: just-in-time access, assignments with start and end dates, approval to activate, MFA to activate, a justification, notifications on activation, access reviews and an audit history. The overview also says using PIM requires licenses, which is why this lesson works it as a model on made-up records, not in a tenant.

PIM's terms are worth getting exactly right, because the audit log uses them.

- An **eligible assignment** means the user can use the role only after they activate it. Microsoft's page is careful to say an eligible assignment gives no less access than an active one once it's activated; the difference is the step in between.
- An **active assignment** needs no action: the user holds the role from the moment it is assigned. Either kind can be permanent or time-bound, with an end date.
- **Role activation** is the step an eligible user takes to use the role: they pick a duration within the role's maximum and give a reason, and depending on the role's settings PIM checks MFA, asks for a justification or ticket, and waits for an approver. The role then stays active for that duration and ends on its own.

Each role has **role settings**, which Microsoft also calls PIM policies. The role settings page lists them:

- **Activation maximum duration**, from one to 24 hours.
- **Require MFA on activation.** The page warns that a user who already did MFA in the same session may not be asked again, and points to Conditional Access authentication context to force a fresh check.
- **Require justification** and **require ticket information**. The ticket field is information only: PIM doesn't check that the ticket exists.
- **Require approval to activate**, with at least one approver chosen, two recommended. Approvers don't need a role themselves.
- **Assignment duration**: whether eligible and active assignments may be permanent or must expire.

Two warnings from the same pages matter to a defender. PIM can't enforce MFA when a user uses an active assignment, because there is no activation to check. And activating a role doesn't stop the user from using it from another session, device or location, so the page suggests a second Conditional Access policy for directory roles.

**What PIM writes to the audit log.** Microsoft's audit activity reference lists the PIM activities by name, and the names say which path a role took:

- An activation: "Add member to role requested (PIM activation)", then "Add member to role approval requested (PIM activation)" and "Add member to role request approved (PIM activation)" if approval is needed, then "Add member to role completed (PIM activation)".
- Its end: "Remove member from role (PIM activation expired)" when the duration runs out, or "Remove member from role completed (PIM deactivate)" when the user ends it early.
- Standing assignments: "Add member to role outside of PIM (permanent)" for a role given directly, not through PIM, and "Add member to role in PIM completed (permanent)" or "Add eligible member to role in PIM completed (permanent)" for assignments with no end date.
- "Update role setting in PIM" when someone changes a role's settings.

### Worked example: activating a role

`pim.py` is a model of the activation step, with two roles' settings and three eligible assignments, and six requests against them. It isn't PIM's code; it checks the same things in the same order a defender would expect.

**Linux**

```bash
# Work in the lab folder (~/m10lab/privileged-access)
mkdir -p ~/m10lab/privileged-access && cd ~/m10lab/privileged-access
# Write pim.py: a teaching model of PIM role activation (role settings, eligible assignments, requests), not Microsoft's code
cat > pim.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of activating an eligible role, with role settings like PIM's. Not Microsoft's code."""
# Role settings, one per role: activation maximum in hours, MFA, justification, and who must approve
ROLE_SETTINGS = {
    "Global Administrator":   {"max_hours": 2, "mfa": True, "justification": True, "approvers": ["security-oncall"]},
    "Exchange Administrator": {"max_hours": 8, "mfa": True, "justification": True, "approvers": []},
}
# Eligible assignments: who may activate which role (nobody holds either role until they activate it)
ELIGIBLE = {("jdoe", "Global Administrator"), ("jdoe", "Exchange Administrator"), ("tkhan", "Exchange Administrator")}

def activate(user, role, hours, justification, mfa_done, approved_by=None):
    s = ROLE_SETTINGS[role]
    if (user, role) not in ELIGIBLE:
        return f"refused: {user} is not eligible for {role}"
    if s["mfa"] and not mfa_done:
        return "refused: MFA is required to activate"
    if s["justification"] and not justification:
        return "refused: a justification is required"
    if hours > s["max_hours"]:
        return f"refused: {hours} h is over the {s['max_hours']} h maximum for {role}"
    if s["approvers"] and approved_by is None:
        return f"pending: waiting for approval by {', '.join(s['approvers'])}"
    if s["approvers"] and approved_by not in s["approvers"]:
        return f"refused: {approved_by} is not an approver for {role}"
    by = f", approved by {approved_by}" if approved_by else ""
    return f"active: {user} holds {role} for {hours} h, then it ends on its own{by}"

# Six requests: (user, role, hours, justification, MFA done, approver)
REQUESTS = [
    ("tkhan", "Exchange Administrator", 4, "INC-5120 restore a deleted mailbox", True, None),
    ("jdoe", "Global Administrator", 8, "INC-5133 tenant setting change", True, None),
    ("jdoe", "Global Administrator", 2, "INC-5133 tenant setting change", False, None),
    ("rsingh", "Exchange Administrator", 1, "check a mail flow rule", True, None),
    ("jdoe", "Global Administrator", 2, "INC-5133 tenant setting change", True, None),
    ("jdoe", "Global Administrator", 2, "INC-5133 tenant setting change", True, "security-oncall"),
]
for user, role, hours, why, mfa, approver in REQUESTS:
    print(f"{user:6} {role:22} {hours} h  -> {activate(user, role, hours, why, mfa, approver)}")
PY
# Run it
python3 pim.py
```

Expected result:

```text
tkhan  Exchange Administrator 4 h  -> active: tkhan holds Exchange Administrator for 4 h, then it ends on its own
jdoe   Global Administrator   8 h  -> refused: 8 h is over the 2 h maximum for Global Administrator
jdoe   Global Administrator   2 h  -> refused: MFA is required to activate
rsingh Exchange Administrator 1 h  -> refused: rsingh is not eligible for Exchange Administrator
jdoe   Global Administrator   2 h  -> pending: waiting for approval by security-oncall
jdoe   Global Administrator   2 h  -> active: jdoe holds Global Administrator for 2 h, then it ends on its own, approved by security-oncall
```

tkhan's Exchange Administrator request needs no approver, so it is active at once, for four hours. Joe's Global Administrator requests show each setting in turn: eight hours is over the role's two-hour maximum, a request without MFA is refused, and a correct request waits for security-oncall. The user `rsingh` holds no eligible assignment for the role, so there is nothing to activate. Only the last request, approved, gives Joe the role, for two hours. Like `jit.py` earlier in this lesson, nobody holds either role between requests.

### Worked example: reviewing PIM's audit trail

The model shows what PIM checks. The audit log shows whether it was used. `pim-audit.jsonl` holds a week of made-up records named like the activity reference's, and `pimreview.py` lists each activation with its length and approver, then flags the records that undo PIM: a role given outside it, a change to a role's settings, an activation of a role that needs approval with no approval record, and an assignment with no end date.

**Linux**

```bash
# Work in the lab folder (~/m10lab/privileged-access)
cd ~/m10lab/privileged-access
# Write pim-audit.jsonl: made-up PIM records named like the Entra audit log's activities (one JSON object per line)
cat > pim-audit.jsonl <<'JSON'
{"ActivityDateTime": "2026-12-01T09:00:02Z", "ActivityDisplayName": "Add member to role requested (PIM activation)", "InitiatedBy": "tkhan", "Target": "tkhan", "Role": "Exchange Administrator", "Details": "justification: INC-5120 restore a deleted mailbox; duration: 4 h"}
{"ActivityDateTime": "2026-12-01T09:00:06Z", "ActivityDisplayName": "Add member to role completed (PIM activation)", "InitiatedBy": "tkhan", "Target": "tkhan", "Role": "Exchange Administrator", "Details": ""}
{"ActivityDateTime": "2026-12-01T13:00:06Z", "ActivityDisplayName": "Remove member from role (PIM activation expired)", "InitiatedBy": "system", "Target": "tkhan", "Role": "Exchange Administrator", "Details": ""}
{"ActivityDateTime": "2026-12-02T10:00:15Z", "ActivityDisplayName": "Add member to role requested (PIM activation)", "InitiatedBy": "jdoe", "Target": "jdoe", "Role": "Global Administrator", "Details": "justification: INC-5133 tenant setting change; duration: 2 h"}
{"ActivityDateTime": "2026-12-02T10:00:16Z", "ActivityDisplayName": "Add member to role approval requested (PIM activation)", "InitiatedBy": "jdoe", "Target": "jdoe", "Role": "Global Administrator", "Details": ""}
{"ActivityDateTime": "2026-12-02T10:06:40Z", "ActivityDisplayName": "Add member to role request approved (PIM activation)", "InitiatedBy": "security-oncall", "Target": "jdoe", "Role": "Global Administrator", "Details": ""}
{"ActivityDateTime": "2026-12-02T10:06:44Z", "ActivityDisplayName": "Add member to role completed (PIM activation)", "InitiatedBy": "jdoe", "Target": "jdoe", "Role": "Global Administrator", "Details": ""}
{"ActivityDateTime": "2026-12-02T11:10:21Z", "ActivityDisplayName": "Remove member from role completed (PIM deactivate)", "InitiatedBy": "jdoe", "Target": "jdoe", "Role": "Global Administrator", "Details": ""}
{"ActivityDateTime": "2026-12-05T22:41:09Z", "ActivityDisplayName": "Add member to role outside of PIM (permanent)", "InitiatedBy": "it-ops2", "Target": "svc-backup", "Role": "Global Administrator", "Details": ""}
{"ActivityDateTime": "2026-12-06T02:13:30Z", "ActivityDisplayName": "Update role setting in PIM", "InitiatedBy": "it-ops2", "Target": "Global Administrator", "Role": "Global Administrator", "Details": "require approval: true -> false; activation maximum: 2 h -> 24 h"}
{"ActivityDateTime": "2026-12-06T02:15:02Z", "ActivityDisplayName": "Add member to role requested (PIM activation)", "InitiatedBy": "it-ops2", "Target": "it-ops2", "Role": "Global Administrator", "Details": "justification: maintenance; duration: 24 h"}
{"ActivityDateTime": "2026-12-06T02:15:05Z", "ActivityDisplayName": "Add member to role completed (PIM activation)", "InitiatedBy": "it-ops2", "Target": "it-ops2", "Role": "Global Administrator", "Details": ""}
{"ActivityDateTime": "2026-12-06T02:20:47Z", "ActivityDisplayName": "Add eligible member to role in PIM completed (permanent)", "InitiatedBy": "it-ops2", "Target": "rsingh", "Role": "Global Administrator", "Details": ""}
JSON
# Write pimreview.py: list each activation with its length and approver, then flag the changes that undo PIM
cat > pimreview.py <<'PY'
#!/usr/bin/env python3
"""Review pim-audit.jsonl: activations, standing assignments, role setting changes, missing approvals."""
import json
from datetime import datetime

NEEDS_APPROVAL = {"Global Administrator"}    # the role settings the reviewer expects, from the change record

def load(name):
    return [json.loads(line) for line in open(name) if line.strip()]

def hours(a, b):
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return (datetime.strptime(b, fmt) - datetime.strptime(a, fmt)).total_seconds() / 3600

records = sorted(load("pim-audit.jsonl"), key=lambda r: r["ActivityDateTime"])
print("Activations:")
findings = []
for i, r in enumerate(records):
    act, t = r["ActivityDisplayName"], r["ActivityDateTime"]
    if act == "Add member to role completed (PIM activation)":
        user, role = r["Target"], r["Role"]
        # The approval and the end of this activation, if the log has them
        earlier = [x for x in records[:i] if x["Target"] == user and x["Role"] == role]
        req = [x for x in earlier if x["ActivityDisplayName"] == "Add member to role requested (PIM activation)"][-1]
        approved = [x["InitiatedBy"] for x in earlier if x["ActivityDisplayName"] == "Add member to role request approved (PIM activation)"
                    and x["ActivityDateTime"] >= req["ActivityDateTime"]]
        ends = [x for x in records[i + 1:] if x["Target"] == user and x["Role"] == role
                and x["ActivityDisplayName"].startswith("Remove member from role")]
        length = f"{hours(t, ends[0]['ActivityDateTime']):.1f} h, " + ("expired" if "expired" in ends[0]["ActivityDisplayName"]
                 else "deactivated") if ends else "still active at the end of the log"
        print(f"  {t[:16]} {user:8} {role:22} {length:36} approved by: {approved[0] if approved else '-'}")
        if role in NEEDS_APPROVAL and not approved:
            findings.append(f"ALERT {t[:16]} {user} activated {role} with no approval record")
    elif act == "Add member to role outside of PIM (permanent)":
        findings.append(f"ALERT {t[:16]} {r['InitiatedBy']} gave {r['Target']} {r['Role']} outside PIM: standing privilege, no activation")
    elif act == "Update role setting in PIM":
        findings.append(f"ALERT {t[:16]} {r['InitiatedBy']} changed the {r['Role']} role settings: {r['Details']}")
    elif act.startswith("Add eligible member to role in PIM completed (permanent"):
        findings.append(f"WARN  {t[:16]} {r['InitiatedBy']} made {r['Target']} eligible for {r['Role']} with no end date")
print("Findings:")
for f in findings:
    print("  " + f)
PY
# Run it
python3 pimreview.py
```

Expected result:

```text
Activations:
  2026-12-01T09:00 tkhan    Exchange Administrator 4.0 h, expired                       approved by: -
  2026-12-02T10:06 jdoe     Global Administrator   1.1 h, deactivated                   approved by: security-oncall
  2026-12-06T02:15 it-ops2  Global Administrator   still active at the end of the log   approved by: -
Findings:
  ALERT 2026-12-05T22:41 it-ops2 gave svc-backup Global Administrator outside PIM: standing privilege, no activation
  ALERT 2026-12-06T02:13 it-ops2 changed the Global Administrator role settings: require approval: true -> false; activation maximum: 2 h -> 24 h
  ALERT 2026-12-06T02:15 it-ops2 activated Global Administrator with no approval record
  WARN  2026-12-06T02:20 it-ops2 made rsingh eligible for Global Administrator with no end date
```

The first two activations are PIM working: tkhan's ended on its own after four hours, and Joe's was approved and ended early when the work was done. Then it-ops2's week. Read it in time order. On December 5 at 22:41 the account gave `svc-backup` Global Administrator outside PIM, permanently: standing privilege on a service account, with no activation to check. At 02:13 the next morning it changed Global Administrator's settings, turning off approval and raising the maximum to 24 hours; two minutes later it activated the role itself for 24 hours, with "maintenance" as the reason and no approval record, which the new settings allowed. Five minutes after that it made rsingh permanently eligible. Each record on its own could be an administrator's chore. Together, at that hour, in that order, they are someone making Global Administrator easy to get and hard to lose.

`NEEDS_APPROVAL` is the reviewer's own list of the settings the change record says each role should have. That matters: a reviewer who trusted the role's current settings would see an activation that needed no approval, because the settings had just been changed to say so.

### Check your understanding

4. What is the difference between an eligible and an active assignment, and which one can PIM not enforce MFA on?
5. it-ops2's activation had no approval record. Why didn't PIM refuse it?
6. Why does `pimreview.py` keep its own list of roles that need approval instead of reading the current role settings?

## Common mistakes

**Standing admin rights "for convenience."** Permanent privilege is stealable every hour of every day. Use just-in-time elevation so the rights exist only during approved, time-boxed work.

**Using the same account for daily work and admin.** Phishing the everyday account then hands over admin rights. Keep a separate privileged account, brokered through PAM.

**Deciding access on identity alone.** A valid login from a compromised device or an impossible location is still dangerous. Condition access on device, network, risk and action, and step up or block when signals are bad.

**Privileged credentials sitting in admins' hands.** If admins know the actual privileged passwords, those passwords leak and persist. Vault them, broker access, and rotate after use.

**No fresh factor for sensitive actions.** A session that authenticated hours ago shouldn't silently perform the most dangerous operations. Require step-up MFA for privileged or high-risk actions.

## Try it

This takes about 35 minutes. Work in your Ubuntu 24.04 terminal (WSL2 or the lab guest) as your ordinary user, standing in `~/m10lab/privileged-access`, after you've run the worked-example blocks above. Every part uses only files in that folder, and nothing touches a network. Try each part yourself first; the commands shown are one way to do it. Answers are under "Check your answers".

**Part 1: Check your starting files.**

Purpose: make sure the scripts and keys from the worked examples are where the later parts expect them.

Do:

**Linux**

```bash
# Work in the lab folder (~/m10lab/privileged-access)
cd ~/m10lab/privileged-access
# Confirm the lesson's scripts, the sample audit log and the SSH CA files exist
ls jit.py condaccess.py pim-audit.jsonl pimreview.py sshca/ca.pub sshca/jdoe-cert.pub
```

```text
condaccess.py
jit.py
pim-audit.jsonl
pimreview.py
sshca/ca.pub
sshca/jdoe-cert.pub
```

Expected: the six file names, with no error.

If it differs: if `cd` or `ls` reports that a file or folder doesn't exist, run the worked-example blocks again, in order, and repeat this part. They recreate everything from scratch.

**Part 2: Send requests with missing signals.**

Purpose: see what the engine decides when a request carries no signals at all, or no device signal.

Do: this script imports `evaluate` from `condaccess.py` in the same folder and calls it directly, because `show` needs every signal present.

**Linux**

```bash
# Work in the lab folder (~/m10lab/privileged-access)
cd ~/m10lab/privileged-access
# Write nosignals.py: sends requests with no signals or a missing device signal
cat > nosignals.py <<'EOF'
from condaccess import evaluate

print("request with no signals at all:", evaluate({}))
print("request missing only the device signal:",
      evaluate({"network": "corp", "risk": "low", "action": "read"}))
EOF
# Run nosignals.py
python3 nosignals.py
```

```text
request with no signals at all: ('block', 'device not compliant (unmanaged)')
request missing only the device signal: ('block', 'device not compliant (unmanaged)')
```

Expected: both requests are blocked, with the device reason.

If it differs: `ModuleNotFoundError: No module named 'condaccess'` means you aren't standing in `~/m10lab/privileged-access` or `condaccess.py` is missing (go back to part 1). Then answer: which rule blocked them, and why is that rule safe when the signal is missing?

**Part 3: Find and close a fail-open gap.**

Purpose: show that a missing or unknown risk signal is treated as good news, then wrap the engine so a missing or unknown signal blocks instead.

Do: run this script. `REQUIRED` lists the signals every request must carry, `KNOWN_RISK` lists the risk values the engine understands, and `evaluate_strict` blocks before `evaluate` ever sees an incomplete request. `signal not in req` is True when the dictionary has no key of that name.

**Linux**

```bash
# Work in the lab folder (~/m10lab/privileged-access)
cd ~/m10lab/privileged-access
# Write strict.py: blocks any request with a missing signal or an unknown risk value
cat > strict.py <<'EOF'
"""Treat missing or unknown signals as a block (Lesson 10.7, Try it part 3)."""
from condaccess import evaluate

REQUIRED = ("device_compliant", "network", "risk", "action")
KNOWN_RISK = ("low", "high")

def evaluate_strict(req):
    for signal in REQUIRED:
        if signal not in req:
            return "block", f"missing signal: {signal}"
    if req["risk"] not in KNOWN_RISK:
        return "block", f"unknown risk value: {req['risk']}"
    return evaluate(req)

tests = [
    {"device_compliant": True, "network": "corp"},
    {"device_compliant": True, "network": "corp", "risk": "unknown", "action": "read"},
    {"device_compliant": True, "network": "corp", "risk": "low", "action": "read"},
]
for req in tests:
    print("original:", evaluate(req), " strict:", evaluate_strict(req))
EOF
# Run strict.py
python3 strict.py
```

```text
original: ('allow', 'trusted device on corp network')  strict: ('block', 'missing signal: risk')
original: ('allow', 'trusted device on corp network')  strict: ('block', 'unknown risk value: unknown')
original: ('allow', 'trusted device on corp network')  strict: ('allow', 'trusted device on corp network')
```

Expected: three lines. On the first two, the original engine allows and the strict version blocks with a reason naming the missing or unknown signal. On the third, a complete low-risk request, both allow.

If it differs: if the original column blocks the first request, your `condaccess.py` isn't the one from the worked example; recreate it. A `SyntaxError` usually means a quote or bracket was lost when copying; run the whole block again. Then answer: why is allowing a request with no risk signal dangerous?

**Part 4: See rule order decide the reason.**

Purpose: trace one decision through the rules and see which one fires first.

Do: predict the outcome for Joe doing an `admin` action off the corporate network, with a compliant device and no recent MFA, before you run this.

**Linux**

```bash
# Work in the lab folder (~/m10lab/privileged-access)
cd ~/m10lab/privileged-access
# Write offcorp.py: an admin request from a compliant device on the home network without fresh MFA
cat > offcorp.py <<'EOF'
from condaccess import show

show({"user": "jdoe", "action": "admin", "device_compliant": True, "network": "home", "risk": "low",
      "recent_mfa": False})
EOF
# Run offcorp.py
python3 offcorp.py
```

```text
jdoe  admin dev=True  net=home risk=low  -> MFA   (off corporate network: step up to MFA)
```

Expected: MFA, with the off-network reason.

If it differs: a `TypeError` means a signal is missing from the request you typed; `show` needs all of them. Then answer: which rule decided it, and what would change if the admin rule were moved above the network rule?

**Part 5: Harden the JIT request.**

Purpose: close the self-approval hole in `jit.py` and cap how long a grant may last, keeping the `approver=None` refusal.

Do: `jit2.py` imports `request_elevation` and `has_role` from `jit.py` and checks the new rules first. It tries four requests: no approver, Joe approving Joe, eight hours, and a proper 30-minute request.

**Linux**

```bash
# Work in the lab folder (~/m10lab/privileged-access)
cd ~/m10lab/privileged-access
# Write jit2.py: JIT with a one-hour maximum and no self-approval
cat > jit2.py <<'EOF'
"""JIT with a maximum TTL and no self-approval."""
from jit import request_elevation, has_role

MAX_TTL = 3600

def request_elevation2(user, role, approver, now, ttl=1800):
    if ttl > MAX_TTL:
        return None, f"refused: ttl {ttl} s is over the {MAX_TTL} s maximum"
    if approver == user:
        return None, "refused: self-approval"
    return request_elevation(user, role, approver, now, ttl)

now = 1793360000
for approver, ttl in [(None, 1800), ("jdoe", 1800), ("security-oncall", 8 * 3600),
                      ("security-oncall", 1800)]:
    grant, msg = request_elevation2("jdoe", "domain-admin", approver, now, ttl)
    print(f"approver={str(approver):16} ttl={ttl:5} -> {msg}")
print("jdoe holds domain-admin 10 min later?", has_role("jdoe", "domain-admin", now + 600))
EOF
# Run jit2.py
python3 jit2.py
```

```text
approver=None             ttl= 1800 -> needs approval
approver=jdoe             ttl= 1800 -> refused: self-approval
approver=security-oncall  ttl=28800 -> refused: ttl 28800 s is over the 3600 s maximum
approver=security-oncall  ttl= 1800 -> granted domain-admin for 30 min (approved by security-oncall)
jdoe holds domain-admin 10 min later? True
```

Expected: three refusals, then one 30-minute grant that is still active 10 minutes later.

If it differs: `ModuleNotFoundError: No module named 'jit'` means you aren't in `~/m10lab/privileged-access` or `jit.py` is missing (part 1). Importing `jit` doesn't rerun its demo, because of the `if __name__ == "__main__":` guard. Then answer: which of the four requests would the original `request_elevation` have granted?

**Part 6: Issue and read a time-boxed SSH certificate.**

Purpose: practice JIT for SSH: sign Joe a one-hour certificate for a new ticket and read off who it's for, which ticket, and when it works.

Do: this reuses `ca` and `jdoe.pub` from the second worked example, removes the old certificate, signs a new one for 14:00 to 15:00 UTC on 30 October 2026, and prints its main fields.

**Linux**

```bash
# Work in the lab folder (~/m10lab/privileged-access/sshca)
cd ~/m10lab/privileged-access/sshca
# Remove the old certificate
rm -f jdoe-cert.pub
# Sign a new jdoe certificate valid 14:00 to 15:00 UTC (-V) with a new key ID
ssh-keygen -q -s ca -I jdoe-jit-4822 -n jdoe -V 20261030140000Z:20261030150000Z jdoe.pub
# List its type, key ID, validity and principal in UTC
TZ=UTC ssh-keygen -L -f jdoe-cert.pub | awk '/Type:|Key ID:|Valid:/ {print} /Principals:/ {print; getline; print}' | sed 's/[[:space:]]*$//'
# Work in the lab folder (~/m10lab/privileged-access)
cd ~/m10lab/privileged-access
```

```text
        Type: ssh-ed25519-cert-v01@openssh.com user certificate
        Key ID: "jdoe-jit-4822"
        Valid: from 2026-10-30T14:00:00 to 2026-10-30T15:00:00
        Principals:
                jdoe
```

Expected: the same four fields as in the worked example, now with Key ID `jdoe-jit-4822` and a one-hour window from 14:00 to 15:00.

If it differs: if the times are shifted by some hours, you left off `TZ=UTC`. If `ssh-keygen` reports it can't load `ca`, rerun the second worked-example block first. If the shell says `ssh-keygen: command not found`, the OpenSSH client is missing. The next command changes the system: run it only in WSL2 or the lab guest.

**Linux**
```
# Get the newest package lists, then install the OpenSSH client
sudo apt update && sudo apt install -y openssh-client
```

If you can't install software, answer this part from the worked example's captured output instead. Then answer: which field would an SSH server write to its log, how long is this certificate valid, and what two things would a server need before it accepted it?

**Part 7: Explain how the pieces fit.**

Purpose: practice explaining PAM, JIT and conditional access, and how they apply the zero-trust idea from [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5) to identity.

Do: write five or six sentences. Say what PAM protects and name two of its habits, how JIT differs from standing privilege (use your part 5 output), which signals conditional access decides on and what part 3 showed about missing signals, and how the three together apply zero trust.

Expected: every sentence makes a claim you could point to in this lesson or in one of your outputs.

If it differs: if you can't name a habit or a signal, reread "Privileged access management" and "Conditional access" above, then compare with the answer.

**Part 8: Put it back and see what stays.**

Purpose: see what the audit trail keeps when an attacker undoes their own changes.

Do: add the two records it-ops2 wrote next, restoring Global Administrator's settings and ending its own activation, then rerun `pimreview.py` and keep it-ops2's lines.

**Linux**

```bash
# Work in the lab folder (~/m10lab/privileged-access)
cd ~/m10lab/privileged-access
# Add what it-ops2 did next: put the role settings back, then deactivate the role
cat >> pim-audit.jsonl <<'JSON'
{"ActivityDateTime": "2026-12-06T03:02:11Z", "ActivityDisplayName": "Update role setting in PIM", "InitiatedBy": "it-ops2", "Target": "Global Administrator", "Role": "Global Administrator", "Details": "require approval: false -> true; activation maximum: 24 h -> 2 h"}
{"ActivityDateTime": "2026-12-06T03:02:40Z", "ActivityDisplayName": "Remove member from role completed (PIM deactivate)", "InitiatedBy": "it-ops2", "Target": "it-ops2", "Role": "Global Administrator", "Details": ""}
JSON
# Rerun and keep it-ops2's lines
python3 pimreview.py | grep it-ops2
```

```text
  2026-12-06T02:15 it-ops2  Global Administrator   0.8 h, deactivated                   approved by: -
  ALERT 2026-12-05T22:41 it-ops2 gave svc-backup Global Administrator outside PIM: standing privilege, no activation
  ALERT 2026-12-06T02:13 it-ops2 changed the Global Administrator role settings: require approval: true -> false; activation maximum: 2 h -> 24 h
  ALERT 2026-12-06T02:15 it-ops2 activated Global Administrator with no approval record
  WARN  2026-12-06T02:20 it-ops2 made rsingh eligible for Global Administrator with no end date
  ALERT 2026-12-06T03:02 it-ops2 changed the Global Administrator role settings: require approval: false -> true; activation maximum: 24 h -> 2 h
```

Expected: the activation now shows 0.8 hours, deactivated, with no approver, and a fifth finding shows the second settings change. The four earlier findings are unchanged.

If it differs: if the activation still says "still active", check that both new lines went into `pim-audit.jsonl` with `tail -2 pim-audit.jsonl`. Then answer: after the restore, is anything it-ops2 did still in effect?

**Part 9: Plan the cleanup for it-ops2's week.**

Purpose: turn the findings into actions, in order.

Do: write the steps you would take after reading Part 8's output, with what each one removes, and say which audit record would confirm each step. Then name one setting from "Eligible, active and activated" that would have made the 02:15 activation harder even after the settings change.

Expected: an ordered list of four or five steps and one setting.

If it differs: reread the findings and the paragraph after the review's output.

## Summary

- Privileged accounts (domain admin, cloud root) can do enormous damage, so attackers hunt them and they need separate handling.
- Privileged access management controls, vaults, brokers, records and rotates privileged credentials, and enforces a separate admin account.
- Standing privilege is stealable at all times; just-in-time access grants privilege only for an approved, time-boxed task and expires it automatically.
- Conditional access decides each request on live signals (device, network, risk, action), returning allow, step-up MFA, or block.
- A correct login does not guarantee access under conditional access: context can require a fresh factor or block the request.
- Step-up authentication demands a fresh strong factor for sensitive or high-risk actions.
- Together, PAM, JIT and conditional access apply zero trust to identity: never trust a credential on authentication alone.
- Entra PIM makes cloud roles eligible instead of active, checks each activation against the role's settings, and names every path in the audit log; a role given outside PIM, a settings change and an activation with no approval record are the signs someone is undoing it.

### Key terms

- **Privileged access management (PAM):** The discipline and tooling to control, vault, broker, record and rotate privileged accounts.
- **Administrative separation:** Keeping a person's privileged account distinct from their everyday account.
- **Standing privilege:** Privileged rights held permanently, whether or not they're in use.
- **Just-in-time (JIT) access:** Granting privilege only for an approved, time-boxed task, after which it expires automatically.
- **Conditional access:** Evaluating each request against live signals and returning allow, step-up MFA, or block.
- **Step-up authentication:** Requiring a fresh strong factor before a sensitive or higher-risk action proceeds.
- **Privileged Identity Management (PIM):** The Microsoft Entra ID service that makes privileged roles eligible, activated on request against role settings, and recorded in the audit log.
- **Eligible assignment:** A role assignment the user can use only after activating it, unlike an active assignment, which they hold from the moment it is given.
- **Role activation:** The step an eligible user takes to use a role for a chosen time within its maximum, with whatever MFA, justification and approval its settings require.

## Check your answers

1. **Because standing privilege is stealable at all times, while JIT privilege exists only during a short, approved window.** Both can do the same tasks, but a standing admin account is a 24-hour target, so phishing or session theft on any ordinary day yields full admin; with JIT there is usually nothing privileged to steal.
2. **Because conditional access decides on context, not identity alone.** Jordan's login is valid, but the unmanaged device is an untrusted condition, so the request is blocked. That is zero trust applied to the login: the request is judged on current evidence, not trusted just because it authenticated.
3. **It protects against phishing or compromise of the everyday account handing over admin rights.** If the daily account and the admin account are separate, compromising the routine one (which is used for email, browsing and so on) doesn't grant privileged access, because privilege lives only on the separate, more tightly controlled admin account.
4. **An eligible assignment has to be activated before it can be used; an active one is held all the time.** PIM can't enforce MFA on an active assignment, because there is no activation step to check.
5. **Because it-ops2 had changed the role's settings two minutes earlier to stop requiring approval.** PIM checked the activation against the settings as they were then; the "Update role setting in PIM" record is what gives it away.
6. **Because the current settings can be changed by the same person the review is looking for.** After 02:13 the settings said no approval was needed, so a review that read them would have passed the 02:15 activation. The expected settings have to come from somewhere the attacker can't edit, such as the change record.

**Try it answers.**

- Part 1: `ls` lists the four names and prints no error. Any error means a worked example wasn't run, or was run in another folder; rerun the worked-example blocks in order.
- Part 2: the run printed `('block', 'device not compliant (unmanaged)')` for both. The device rule decided both, because it requires `device_compliant` to be True instead of looking for False, so a missing device signal fails safe. That's the only rule written that way; part 3 shows the others aren't.
- Part 3: the original engine allows the first two requests: a missing `risk` isn't `"high"`, a missing `action` isn't `"admin"`, and the last line of `evaluate` returns allow. The strict version blocks them with `missing signal: risk` and `unknown risk value: unknown`, and passes the complete low-risk request through to `evaluate`, which allows it. Allowing a request with no risk signal is dangerous because the risk feed is exactly what notices a stolen session: if that feed breaks or an attacker can strip the field, every request looks safe. List the signals you need, and block or step up when any is missing or has a value you don't recognize.
- Part 4: the run printed `jdoe  admin dev=True  net=home risk=low  -> MFA   (off corporate network: step up to MFA)`. The network rule decided it, because it is checked before the admin and recent-MFA rule. If you moved the admin rule above it, the decision would still be MFA but the reason would be `admin action requires fresh MFA`: the order of the rules decides which reason is logged, which matters to whoever reads the log later.
- Part 5: the run printed `needs approval`, `refused: self-approval`, `refused: ttl 28800 s is over the 3600 s maximum`, then `granted domain-admin for 30 min (approved by security-oncall)` and `jdoe holds domain-admin 10 min later? True`. Only a time-limited request approved by someone else gets through. The original `request_elevation` would have granted the self-approved request, the eight-hour one and the 30-minute one; only the `None` approver was refused.
- Part 6: the Key ID line names `jdoe-jit-4822`, the Valid line runs from 14:00 to 15:00 on 30 October 2026 (UTC, because of `TZ=UTC`), and the principal is `jdoe`. The certificate is valid for one hour. An OpenSSH server logs the Key ID when the certificate is used, so the ticket number lands in the audit trail. Before accepting it, the server needs `ca.pub` listed in `TrustedUserCAKeys`, and the account being logged into must be one of the certificate's principals (here `jdoe`).
- Part 7: PAM keeps the master-key accounts vaulted and brokered rather than in hand, records their sessions and rotates their passwords after use. JIT means privilege is granted only for an approved, time-boxed task and then expires, so on an ordinary day there's nothing privileged to steal. Conditional access re-judges each request on device, network, risk and action, and must treat a missing signal as a reason to block or step up. Together they stop trusting a credential just because it authenticated, which is exactly zero trust for identity.
- Part 8: it-ops2's activation shows `0.8 h, deactivated` and `approved by: -`, and there are now two settings-change alerts. Restoring the settings and ending the activation didn't undo the rest: `svc-backup` still holds Global Administrator permanently, outside PIM, and rsingh is still permanently eligible. The audit log keeps every change, so the restore hides nothing; it only makes the current settings look normal.
- Part 9: (1) remove `svc-backup`'s Global Administrator assignment (a "Remove member from role" record), and find out what the account did while it held it; (2) remove rsingh's eligible assignment, or give it an end date if it was meant; (3) check that Global Administrator's settings match the change record (approval on, two-hour maximum), since the restore may not be the whole story; (4) suspend it-ops2 and ask whether the account or its owner made these changes; (5) alert on every "Update role setting in PIM" and "outside of PIM" record from now on. A setting that would have helped: MFA on activation enforced through a Conditional Access authentication context, so the activation needed a fresh MFA check instead of passing on one already done in the session; the settings change removed approval, not that.

## Sources and further reading

Sources and facts checked as of October 30, 2026, and for the PIM section as of December 12, 2026 (read in a browser on the course's test PC; its blocks ran in WSL2 Ubuntu 24.04 as an ordinary user, and their outputs are copied from that run). Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- NIST, [SP 800-207: Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final): policy decision and enforcement, deciding each request on context.
- NIST, [SP 1800-35: Implementing a Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/1800/35/final) (final, June 2025): example builds of SP 800-207 with commercial products.
- Microsoft, [New name for Azure Active Directory](https://learn.microsoft.com/en-us/entra/fundamentals/new-name): Azure AD renamed Microsoft Entra ID, announced July 11, 2023.
- Microsoft, [Build a Conditional Access policy](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policies), [Analyze Conditional Access policy impact](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only), [Overview of Conditional Access authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths) and [Manage emergency access accounts](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access): how policies combine, report-only mode, authentication strengths, and excluding break-glass accounts.
- Microsoft, [Overview of Just Enough Administration (JEA)](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/overview): the PowerShell JEA feature.
- OpenBSD manual pages, [ssh-keygen(1)](https://man.openbsd.org/ssh-keygen) and [sshd_config(5)](https://man.openbsd.org/sshd_config): certificate signing options and validity formats, `TrustedUserCAKeys`, `AuthorizedPrincipalsFile` and `RevokedKeys` (current OpenSSH; Ubuntu 24.04 ships 9.6, whose `man ssh-keygen` is the exact reference).
- CISA, [Zero Trust Maturity Model](https://www.cisa.gov/zero-trust-maturity-model): the identity and device pillars, which conditional access draws its signals from.
- Microsoft, [Privileged Identity Management (PIM)](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure) and [Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/overview): a real JIT and conditional-access implementation.
- Microsoft Learn, [What is Microsoft Entra Privileged Identity Management?](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure) (last updated November 24, 2026; read December 12, 2026): what PIM adds, that it requires licenses, and eligible, active, activated, permanent and time-bound.
- Microsoft Learn, [Configure Microsoft Entra role settings in PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings) (last updated April 23, 2026): activation maximum of one to 24 hours, MFA and its caveat, justification and ticket information, approvers, assignment duration, and no MFA on active assignments.
- Microsoft Learn, [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) (last updated November 16, 2026): the PIM activity names.
- CISA, [Implementing Phishing-Resistant MFA](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf) (fact sheet, October 2022): which MFA methods resist phishing, and moving high-value accounts such as help desk and IT administrators first.
- NIST, [SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html): step-up authentication to raise a session's assurance level, and reauthentication timeouts at each level.

---

Previous: [Tokens and JWTs](10-06_tokens.md) (Lesson 10.6)

[Module 10 overview](00_Module_overview.md)

Next: [Identity lifecycle and workload identities](10-08_identity-lifecycle.md) (Lesson 10.8)
