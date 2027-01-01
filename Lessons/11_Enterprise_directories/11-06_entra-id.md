# Lesson 11.6: Entra ID and hybrid identity

Module 11: Enterprise directories · about 125 minutes · status: reviewed · facts checked 2026-12-12

## Why this matters

In the SolarWinds intrusion disclosed in December 2020, CISA's advisory AA21-008A described attackers who, after getting into victims' on-premises networks, stole the key that their Active Directory Federation Services server used to sign SAML assertions. With it they forged tokens that the victims' cloud services accepted, and moved from the on-premises network into their Microsoft cloud environments, where they used Microsoft Graph to reach mailboxes, without ever needing a cloud password. You met that forgery in [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5). The lesson for this module is where the bridge was: the systems that connect an on-premises directory to the cloud.

Most organizations that run Active Directory also run Microsoft Entra ID, Microsoft's cloud identity service, for email, Teams, and thousands of SaaS apps. The two are connected so that people have one identity in both places. That connection is convenient and it's a security boundary in its own right: whatever can change the on-premises directory can often change the cloud too, and an account disabled in one place may keep working in the other for a while. This lesson explains how Entra ID differs from AD DS, how hybrid synchronization and sign-in work, and what a defender must do differently because of them.

## Before you start

This lesson builds on these:

- AD DS, domains, OUs, Group Policy and Kerberos, from [Active Directory structure](11-01_active-directory.md) (Lesson 11.1), [Group Policy](11-02_group-policy.md) (Lesson 11.2) and [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3).
- Single sign-on, identity providers, federation, SAML, OAuth 2.0 and OpenID Connect, from [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5). Entra ID speaks these protocols; this lesson doesn't re-teach them.
- OAuth access tokens and refresh tokens and why stateless tokens are hard to revoke, from [Tokens and JWTs](../10_Identity_and_access/10-06_tokens.md) (Lesson 10.6) and [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3).
- The leaver process from [Identity lifecycle and workload identities](../10_Identity_and_access/10-08_identity-lifecycle.md) (Lesson 10.8), and conditional access from [Privileged and conditional access](../10_Identity_and_access/10-07_privileged-access.md) (Lesson 10.7).
- The tier model from [Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4).
- A terminal: your WSL2 Ubuntu 24.04 shell from Module 1, or the Ubuntu lab guest. You need `python3` only. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5): An identity provider checks the login and sends each app a signed statement saying who the user is. SAML and OpenID Connect carry that statement, OAuth gives an app limited access to data without the password, and federation means an app trusts another organization's identity provider.
- [Tokens and JWTs](../10_Identity_and_access/10-06_tokens.md) (Lesson 10.6): An access token is a short-lived credential that an app accepts until it expires, often without asking the issuer. A refresh token lasts longer and goes back to the issuer to get new access tokens, which can refuse.

**You already sync AD with Entra ID at work?** Answer the Check your understanding questions in "Entra ID versus AD DS" and "Hybrid synchronization" first. If they're easy, start at "Reading Entra sign-in and audit logs". Try it Parts 1 to 5 use `hybridsync.py` from the skipped part, so still create that file.

## What you'll be able to do

- Explain how Entra ID differs from AD DS in structure, protocols and device management.
- Decide which system handles a given sign-in or management task in a hybrid organization, and read what it recorded in the Entra sign-in and audit logs: a password spray, the success that matters, and the change that allowed it.
- Explain what directory synchronization does, including scope and source of authority.
- Compare password hash sync, pass-through authentication and federation and their security trade-offs.
- Plan a leaver in a hybrid environment so cloud access stops promptly, not at the next sync.

## Entra ID versus AD DS

### The problem

Active Directory was designed for computers on an office network that can reach a domain controller. Today's users sign in from home, on phones, to services that live on the internet and have never heard of Kerberos. An identity system for that world can't depend on LDAP and Kerberos over a private network, and it can't configure devices with Group Policy over SMB. That's the gap Entra ID was built to fill, and the reason it isn't simply "AD in the cloud."

### What Entra ID is

**Microsoft Entra ID** is Microsoft's cloud identity and access management service, formerly called Azure Active Directory; Microsoft announced the rename on July 11, 2023. It stores users, groups, devices and application registrations, and it's the identity provider for Microsoft 365 and for any app that federates with it. Each organization gets a **Microsoft Entra tenant**: its own dedicated instance of Entra ID, identified by a tenant ID and one or more verified domain names.

Microsoft's own comparison training lists the differences that matter most:

- **Protocols.** Entra ID is based on HTTP and HTTPS. It authenticates with OpenID Connect, OAuth 2.0, SAML and WS-Federation (an older Microsoft federation protocol), and it can't be queried with LDAP. It isn't the Kerberos KDC for your domain either. One narrow exception exists: Microsoft Entra Kerberos lets Entra ID issue Kerberos tickets in a few hybrid cases, such as Windows Hello for Business cloud Kerberos trust, FIDO2 security-key sign-in to on-premises resources and Azure Files shares. For LDAP and full domain Kerberos you still need AD DS or Microsoft Entra Domain Services. Programs read and change it through **Microsoft Graph**, Microsoft's REST API for Entra ID and Microsoft 365 data.
- **Structure.** Users and groups live in a flat structure: there are no OUs and no GPOs. Delegation uses built-in and custom roles (and administrative units, containers that limit a role to a chosen set of users or devices) instead of OU permissions.
- **Devices.** Instead of Group Policy, devices are managed by Microsoft Intune, Microsoft's cloud device-management service, and evaluated by conditional access.

Devices can join either world, or both. **Microsoft Entra join** registers a Windows device directly with Entra ID, so users sign in with their cloud identity and the device is managed from the cloud. **Microsoft Entra hybrid join** keeps a device joined to on-premises AD (so it still gets Kerberos and Group Policy) while also registering it in Entra ID (so it can satisfy conditional access and reach cloud apps with single sign-on).

When an organization needs AD features (LDAP, Kerberos, Group Policy) for older apps in Azure, Microsoft offers Microsoft Entra Domain Services, a managed domain. It's a bridge for legacy apps, not a replacement for running your own domain.

### Worked example: which system answers this?

No tool is needed here; the skill is reasoning about where an action happens. Northstar is hybrid: AD DS on-premises, Entra ID in the cloud, staff laptops hybrid joined. Walk through five things that happen on a normal morning and decide which system handles each, and with which protocol.

| What happens | Who answers | How |
| --- | --- | --- |
| `jlee` signs in to their hybrid-joined laptop at the office | AD DS (a domain controller) | Kerberos AS exchange, as in [Kerberos and NTLM](11-03_kerberos.md) (Lesson 11.3); the laptop also gets a cloud token from Entra ID for single sign-on |
| `jlee` opens `\\fs01.ad.lab.test\research` | AD DS | Kerberos service ticket for `cifs/fs01.ad.lab.test` |
| `jlee` opens Outlook on the web | Entra ID | OpenID Connect sign-in and OAuth access tokens, with conditional access evaluated |
| A new screen-lock setting must reach every laptop | Both, depending on the setting's home | Group Policy for domain-joined settings; Intune for cloud-managed devices |
| A reporting script lists every user who hasn't signed in for 90 days | Both, separately | `Get-ADUser` over LDAP for the domain; Microsoft Graph for cloud sign-in activity |

Two conclusions follow. First, in a hybrid company you can't answer "is Jordan Lee's (`jlee`) access revoked?" by checking one system; a session in either can stay alive. Second, the protocols are different enough that their weaknesses differ too: Kerberoasting and pass-the-hash target the domain ([Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7) covers both), while token theft (stealing a valid token and replaying it) and consent phishing (tricking a user into granting a malicious app access to their data through OAuth) target the cloud. A defender needs both pictures.

On a Windows device you can see which world it belongs to with `dsregcmd /status`, whose `AzureAdJoined` and `DomainJoined` lines show Entra join and domain join (the older "AzureAd" name is still in the output). On a standalone Windows 11 PC that isn't joined to anything, the top of the output looks like this (`NSLAB-PC` stands in for the device name):

**Windows PowerShell**

```powershell
# On Windows: show whether this device is joined to Entra ID, AD, or both
dsregcmd /status
```

```
+----------------------------------------------------------------------+
| Device State                                                         |
+----------------------------------------------------------------------+

             AzureAdJoined : NO
          EnterpriseJoined : NO
              DomainJoined : NO
           Virtual Desktop : NOT SET
               Device Name : NSLAB-PC
```

All three joins are `NO`: this device belongs to neither an AD domain nor an Entra tenant. `EnterpriseJoined` is an older on-premises device registration through AD FS (Microsoft's table calls it On-premises DRS Joined), so you'll rarely see `YES` there, and `Virtual Desktop : NOT SET` only means the device carries no virtual-desktop metadata. There's also a third, lighter relationship, Microsoft Entra registration: someone adds a work or school account to a personal device, so the organization knows the device exists without managing it. That state appears further down, in the output's User State section, as `WorkplaceJoined : YES`. The same section's `AzureAdPrt : YES` means the signed-in user holds a Primary Refresh Token, a long-lived Entra token the device uses to get tokens for cloud apps without asking for the password again. A hybrid-joined Northstar laptop would instead show `AzureAdJoined : YES` and `DomainJoined : YES` together.

### Check your understanding

1. A vendor's app needs to bind to a directory with LDAP and the vendor wants to point it at Entra ID. Explain the problem and two ways forward.
2. A colleague tries to push a firewall setting to an Entra-joined laptop with Group Policy. Explain why it won't work and what Northstar uses instead.
3. Explain to a colleague what a hybrid-joined device gets from on-premises AD DS and what it gets from Entra ID.

## Hybrid synchronization

### The problem

Northstar has 300 people in AD DS already. Creating them all again in Entra ID, and keeping names, groups, departures and passwords consistent by hand, would fail within a week. Organizations connect the two directories with a sync engine. That engine then decides who exists in the cloud, which side owns each fact, and how passwords are checked, and every one of those decisions has security consequences.

### What synchronization does

**Hybrid identity** means one identity per person that works both on-premises and in the cloud, kept consistent by synchronization. Microsoft offers two sync tools. **Microsoft Entra Connect Sync** is a sync engine installed on an on-premises server that reads AD DS and writes to Entra ID; by Microsoft's documentation, it runs a delta sync cycle (one that sends only the changes made since the last cycle) every 30 minutes by default. Microsoft Entra Cloud Sync does the same job with lightweight on-premises agents and the configuration held in the cloud. Microsoft calls Cloud Sync its strategic direction and the recommended path forward for most organizations, but it doesn't yet cover every Connect Sync scenario, so check Microsoft's decision guide before choosing.

Three settings shape what the engine does:

- **Sync scope** decides which objects are synchronized, usually by choosing OUs or groups. Accounts outside scope don't exist in the cloud.
- **Source of authority** is the system where an object is created and changed. For a synced user it's AD DS: most attributes can't be edited in Entra ID, and a cloud edit would be overwritten at the next cycle. Cloud-only accounts have Entra ID as their source of authority.
- The **source anchor** is an attribute that never changes for an object's life (for users, current Entra Connect setups normally use the ms-DS-ConsistencyGuid attribute, which Entra Connect fills with a copy of the object's objectGUID before the first export; older setups use objectGUID directly), used to match the on-premises object to its cloud copy even after a rename or OU move.

### How hybrid users sign in

Sync puts accounts in the cloud; a separate choice decides how a cloud sign-in checks the password:

- **Password hash synchronization (PHS)** copies a hash derived from each user's AD password hash to Entra ID, so Entra ID checks passwords itself. Microsoft's documentation says the hash sync runs every 2 minutes, that the cloud copy is a further-hashed version of the AD hash rather than the AD hash itself (the NT hash gets a 10-byte per-user salt and goes through PBKDF2 with 1,000 iterations of HMAC-SHA256 before it leaves the server, so the NT hash itself is never sent), and that the sync account needs the *Replicate Directory Changes* and *Replicate Directory Changes All* permissions to read hashes. Cloud sign-in keeps working if on-premises is down.
- **Pass-through authentication (PTA)** keeps passwords on-premises: Entra ID hands each sign-in to agents installed on-premises, which validate it against AD DS. Cloud sign-in depends on those agents being reachable.
- **Federation** sends cloud sign-ins to an on-premises identity provider such as AD FS, which issues SAML or WS-Federation tokens that Entra ID trusts, as in [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5). It's the most complex option and the one the SolarWinds attackers abused.

Active Directory's own permission list shows these two as *Replicating Directory Changes* and *Replicating Directory Changes All*. They are the same rights that let one domain controller copy password hashes from another during replication ([Trusts and certificate services](11-05_ad-trusts-and-adcs.md) (Lesson 11.5)), and an attacker who gets them can pull every hash in the domain the same way ([Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7) covers that attack). That's why Microsoft's tier model places the Entra Connect server in Tier 0: whoever controls it can read every hash in the domain, and can change what appears in the cloud. The server also has to be kept current. Microsoft retires each Entra Connect Sync version 12 months after a newer one ships and warns that a retired version might unexpectedly stop working. It has also set April 7, 2027 as the date by which servers must run version 2.6.84.0 or later with application-based authentication configured; servers that don't meet both requirements stop synchronizing after that date.

Microsoft's guidance on protecting Microsoft 365 from on-premises attacks adds a rule that follows directly: accounts that hold privileged roles in Entra ID should be cloud-only, not synchronized, so a compromised domain can't take over the cloud tenant through them, and they should sign in with phishing-resistant methods such as passkeys (FIDO2) or Windows Hello for Business. Every tenant should also have cloud-only emergency (break-glass) accounts, as in [Authorization models](../10_Identity_and_access/10-04_authorization.md) (Lesson 10.4). Since July 1, 2026 Microsoft enforces part of this itself. When a sync engine sends a new on-premises account, Entra ID first looks for an existing cloud user to link it to. A hard match compares the source anchor; a soft match compares the userPrincipalName or the primary email address in proxyAddresses. A successful match makes AD the source of authority for that cloud user, which is how an attacker who controls the domain could take over a cloud admin. Entra ID now blocks a hard match when the target cloud user is assigned, or eligible for, a privileged Entra role.

The picture shows the sync server between the two directories, with the timings the worked example below uses.

![Hybrid identity with Entra Connect Sync: the sync server reads AD DS and writes Entra ID, sending object changes every 30 minutes and password hash data every 2 minutes. Because it holds the replication rights and controls what reaches the tenant, Microsoft places it in Tier 0. AD stays the source of authority for synced users.](assets/11-06-hybrid-sync.svg)

### Worked example: scope, authority and a hybrid leaver

`hybridsync.py` is a **teaching model** of one-way sync. It uses a 30-minute object sync cycle and 1-hour access tokens. Its comments also mention the 2-minute password hash sync, but the code never uses that number: the model leaves passwords out. This block makes the lesson folder and creates the script in it:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m11lab/entra-id && cd ~/m11lab/entra-id
# Write hybridsync.py: a teaching model of one-way sync from AD to Entra ID and a leaver's tokens over time
cat > hybridsync.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of one-way directory sync from AD DS to Microsoft Entra ID
(not Entra Connect itself). Defaults follow Microsoft's documentation: a delta
sync cycle every 30 minutes for objects and attributes, password hash sync every
2 minutes, Entra access tokens valid for 1 hour by default. Times are minutes
after 09:00."""
AD = {  # on-prem objects: OU and a stable source anchor
  "jlee":    {"ou": "OU=Staff",   "anchor": "b0e1-jlee"},
  "pwalsh":  {"ou": "OU=Staff",   "anchor": "b0e1-pwalsh"},
  "jdoe-t0": {"ou": "OU=Tier0",   "anchor": "b0e1-jdoe-t0"},
  "svc-sql": {"ou": "OU=Service", "anchor": "b0e1-svc-sql"},
}
SCOPE = {"OU=Staff"}            # only these OUs sync: admins and service accounts stay on-prem
cloud = {"breakglass1": "cloud"}
for name, o in AD.items():
    if o["ou"] in SCOPE: cloud[name] = "AD"
out = sorted(n for n in AD if n not in cloud)
print("in Entra ID:", sorted(cloud), "(out of scope: " + (", ".join(out) or "none") + ")")

def cloud_edit(name, attr):
    if cloud[name] == "AD" and attr not in ("block sign-in", "revoke sessions"):
        return f"refused: {name} is synced, AD is the source of authority for '{attr}'"
    return "ok"
print("set jlee's department in the cloud ->", cloud_edit("jlee", "department"))
print("block sign-in for jlee in the cloud ->", cloud_edit("jlee", "block sign-in"))
print("set breakglass1's department       ->", cloud_edit("breakglass1", "department"))

def leaver(also_act_in_cloud):
    """pwalsh leaves at 09:05. Her laptop refreshes its 1-hour access token every 15 minutes."""
    ad_disabled_at, next_sync = 5, 30
    blocked_at = 6 if also_act_in_cloud else next_sync      # cloud stops issuing tokens from here
    last_token_issued = max(t for t in range(0, blocked_at, 15))
    return blocked_at, last_token_issued, last_token_issued + 60

print("\n09:05 pwalsh leaves: IT disables her in AD and resets her password twice")
for label, act in (("AD only, wait for sync", False), ("AD + block sign-in and revoke sessions in Entra", True)):
    b, issued, expires = leaver(act)
    print(f"{label:48}: new tokens stop 09:{b:02d}; last token issued 09:{issued:02d} works until {9 + expires // 60:02d}:{expires % 60:02d}")
PY
```

How the script works, piece by piece:

- `AD` is a dictionary of dictionaries: each user name maps to a small dictionary holding its OU and a made-up source anchor. The model stores the anchor but never uses it.
- `SCOPE` is a set of the OUs to sync. The `for` loop over `AD.items()` gets each name together with its inner dictionary and adds the name to `cloud` only if its OU is in `SCOPE`. The value stored in `cloud` records the source of authority: `"AD"` for synced users, `"cloud"` for the cloud-only `breakglass1`.
- `out` is a sorted list of the names that didn't make it to the cloud. `", ".join(out)` glues them into one string; if the list is empty that string is empty, and `or "none"` puts the word none in its place.
- `cloud_edit` returns a refusal when the user is synced and the change isn't one of the two emergency actions listed in the tuple.
- In `leaver`, `ad_disabled_at, next_sync = 5, 30` sets two variables at once. `ad_disabled_at` is only a label: no line uses it, and the 09:05 in the printed heading is fixed text. `blocked_at = 6 if also_act_in_cloud else next_sync` picks 6 when IT also acts in the cloud and the next sync time otherwise. `range(0, blocked_at, 15)` counts 0, 15, 30 and so on, stopping before `blocked_at`: these are the laptop's refresh times before the cloud stops issuing tokens, and `max` picks the last of them. The function returns three numbers, which the loop unpacks into `b`, `issued` and `expires`.
- In the f-string, `{label:48}` pads the label to 48 characters so the colons line up, and `{b:02d}` prints a whole number with at least two digits, adding a leading zero. `expires // 60` is whole-number division and `expires % 60` is the remainder: 75 minutes after 09:00 is 75 // 60 = 1 hour and 75 % 60 = 15 minutes, printed as 10:15.
- `head -4` below keeps only the first four lines of output, and `tail -3` only the last three.

The script prints two parts: who is in the cloud and what a cloud edit may change, then the leaver timeline. This run shows the first part, its first four lines:

**Linux**

```bash
# Run it and keep the first four lines
python3 hybridsync.py | head -4
```

```text
in Entra ID: ['breakglass1', 'jlee', 'pwalsh'] (out of scope: jdoe-t0, svc-sql)
set jlee's department in the cloud -> refused: jlee is synced, AD is the source of authority for 'department'
block sign-in for jlee in the cloud -> ok
set breakglass1's department       -> ok
```

Northstar's sync scope is `OU=Staff` only. Jordan and Pat Walsh (`pwalsh`) are synced; the Tier 0 admin `jdoe-t0` and the service account `svc-sql` stay on-premises, which keeps the domain's most powerful accounts out of the cloud. The script works out the out-of-scope list from `SCOPE`, so it stays right when you change the scope. `breakglass1` is a cloud-only emergency admin. Editing a synced user's department in the cloud is refused because AD is its source of authority. Two cloud-side actions are still allowed on synced users because they're needed in an emergency: blocking sign-in and revoking sessions.

Now the leaver. Pat leaves at 09:05. Her laptop requests a fresh access token every 15 minutes in this model. IT disables her in AD and resets her password twice, as Microsoft's revocation guidance recommends. The last three lines of the same script compare doing only that with also acting directly in the cloud:

**Linux**

```bash
# Run it and keep the last three lines
python3 hybridsync.py | tail -3
```

```text
09:05 pwalsh leaves: IT disables her in AD and resets her password twice
AD only, wait for sync                          : new tokens stop 09:30; last token issued 09:15 works until 10:15
AD + block sign-in and revoke sessions in Entra : new tokens stop 09:06; last token issued 09:00 works until 10:00
```

Read the first line carefully. The AD disable doesn't reach the cloud until the next object sync at 09:30. Until then Entra ID still thinks Pat is enabled, so her laptop's refresh token keeps minting access tokens; the last one, at 09:15, stays valid for its full hour, until 10:15. Disabling in AD alone left cloud access open for over an hour.

The second line follows Microsoft's procedure: also block sign-in and revoke sessions in Entra ID right away. New tokens stop at 09:06. The token she already holds, issued at 09:00, still works until 10:00, because access tokens aren't checked against the directory until they expire.

That residual window is why Microsoft points to continuous access evaluation (CAE). Services that support it, at first Exchange Online, SharePoint Online and Teams, subscribe to critical events such as an account being disabled or its password being reset, and reject the token in near real time, though Microsoft says delays of up to 15 minutes can occur. CAE also changes the arithmetic: in CAE sessions access tokens can live up to 28 hours, because revocation relies on those events instead of on expiry.

Real lifetimes differ from the model in a second way: by default Entra ID gives each access token a random lifetime between 60 and 90 minutes, not exactly 60, so a real window can run longer than the model shows. The 15-minute refresh timer is the model's own simplification.

The point is the same one Mission 10 made: disabling an account isn't the same as ending its access, and in a hybrid organization you have to act in both directories.

On a real system those steps are `Disable-ADAccount` and `Set-ADAccountPassword` in AD, then `Update-MgUser -UserId <id> -AccountEnabled:$false` and `Revoke-MgUserSignInSession -UserId <id>` with the Microsoft Graph PowerShell module, after `Connect-MgGraph` signs the admin in. An admin reset with `Set-ADAccountPassword` uses its `-Reset` and `-NewPassword` parameters. A sync cycle can be started immediately with `Start-ADSyncSyncCycle -PolicyType Delta` on the Entra Connect server. None can run in the course lab.

### Check your understanding

4. Why does Microsoft treat the Entra Connect server as Tier 0, even though it isn't a domain controller?
5. Northstar wants cloud sign-in to keep working if its on-premises network is down. Which sign-in method does that, and what does it require the sync account to be able to read?
6. A manager is surprised Pat kept access until 10:00 though sign-in was blocked and sessions were revoked at 09:06. Explain why.

## Reading Entra sign-in and audit logs

### The problem

On Tuesday, December 8, 2026, the service desk sees a run of lockouts across Northstar's accounts from overnight, and one complaint: Mei Chen (`mchen`), who came back last week on a new contract, says she got an email at 03:30 saying a new contact address was added to her account, and she didn't add one. The security lead asks two questions. Did anyone get in? And if they did, how, when the tenant has a Conditional Access policy called "Require MFA for all users"? Both answers are in two logs every Entra tenant keeps: the sign-in log and the audit log.

### The sign-in log and the audit log

The **Microsoft Entra sign-in log** records every attempt to sign in to the tenant, successful or not. In Azure Monitor it is the `SigninLogs` table, and Microsoft's table reference documents its columns. The ones this lesson reads:

- `UserPrincipalName`, `IPAddress` and `Location` (a two-letter country code): who, and from where.
- `ResultType`: 0 for a success, and an error code for anything else. Microsoft's error code reference lists the ones that matter here. 50126 is a wrong user name or password, and the page says to expect some of these from users making mistakes. 50053 means the account is locked after too many wrong attempts, or the sign-in came from an address with malicious activity. 50074 and 50076 mean the password was accepted and MFA was then required and not passed. The page also warns that the codes and messages can change, so a query should be checked against it from time to time.
- `IsInteractive`: true when the user provided a factor, such as a password or an MFA answer; false when a client signed in for the user with a token it already held.
- `ConditionalAccessStatus`: success, failure, or notApplied when no Conditional Access policy applied to the sign-in.
- `AuthenticationRequirement`: the strongest level of authentication the sign-in needed, singleFactorAuthentication or multiFactorAuthentication.

The **Microsoft Entra audit log** records changes to the directory: users, groups, roles, applications and policies. It is the `AuditLogs` table. `ActivityDisplayName` names the change (Microsoft's activity reference lists them, such as "Update user", "Reset password" and "Update Conditional Access policy"), `LoggedByService` names the part of Entra that made it, `InitiatedBy` says who, and `TargetResources` says what was changed. In the real table `InitiatedBy` and `TargetResources` are nested objects; the lab flattens them to text.

Neither log is enough on its own. The sign-in log says someone got in; the audit log says what made it possible and what they did once inside. Joining them on the account and the time is the investigation.

**A spray in the sign-in log.** Password spraying, which [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2) covers as an attack, tries one or two common passwords against many accounts, so each account sees few failures and no single account trips a lockout. Microsoft's password spray playbook says what that looks like in the sign-in log: many failures from one address or a small set of addresses, across many accounts. It separates two outcomes. A password compromise is a guessed password that MFA then stopped, which the log shows as 50074 or 50076. An account compromise is a guessed password that got in. The playbook says to sort the attacker address's sign-ins in that order of priority: successes first, then sign-ins interrupted at MFA, then failures. It also says to record every success with the password but not MFA, because the attacker has that password.

**Why MFA didn't stop it.** Conditional Access decides after the first factor: Microsoft's page on blocking legacy authentication says the policies are enforced after first-factor authentication is completed. So a policy that requires MFA still lets a correct password through to the MFA step, and a user the policy doesn't apply to gets in on the password alone. When the sign-in log shows `ConditionalAccessStatus` notApplied for an account that should be covered, the next place to look is the audit log for a change to the policy.

### Worked example: a spray, one success and the change that allowed it

The block writes twelve made-up sign-in records and four audit records for December 3 to 8, 2026, with the column names above. It also writes `signlog.py`, which does what the playbook says. It finds addresses that failed on many accounts with only a few tries each, and sorts everything those addresses did by outcome. Then, for each account they got into, it reads the audit log for the week before and for what the account did afterward. The addresses are from ranges reserved for documentation.

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m11lab/entra-logs && cd ~/m11lab/entra-logs
# Write signins.jsonl: made-up Entra sign-in records, one JSON object per line, with columns of the SigninLogs table
cat > signins.jsonl <<'JSON'
{"TimeGenerated": "2026-12-08T02:51:10Z", "UserPrincipalName": "rsingh@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "203.0.113.50", "Location": "NL", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "50126", "ResultDescription": "Invalid username or password", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
{"TimeGenerated": "2026-12-08T03:10:00Z", "UserPrincipalName": "aokafor@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "203.0.113.50", "Location": "NL", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "50126", "ResultDescription": "Invalid username or password", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
{"TimeGenerated": "2026-12-08T03:10:40Z", "UserPrincipalName": "hd-ana@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "203.0.113.50", "Location": "NL", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "50126", "ResultDescription": "Invalid username or password", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
{"TimeGenerated": "2026-12-08T03:11:20Z", "UserPrincipalName": "jlee@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "203.0.113.50", "Location": "NL", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "50074", "ResultDescription": "Strong authentication is required", "ConditionalAccessStatus": "failure", "AuthenticationRequirement": "multiFactorAuthentication"}
{"TimeGenerated": "2026-12-08T03:12:00Z", "UserPrincipalName": "mchen@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "203.0.113.50", "Location": "NL", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "0", "ResultDescription": "", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
{"TimeGenerated": "2026-12-08T03:12:40Z", "UserPrincipalName": "pwalsh@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "203.0.113.50", "Location": "NL", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "50126", "ResultDescription": "Invalid username or password", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
{"TimeGenerated": "2026-12-08T03:13:20Z", "UserPrincipalName": "rsingh@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "203.0.113.50", "Location": "NL", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "50053", "ResultDescription": "Account is locked", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
{"TimeGenerated": "2026-12-08T03:14:00Z", "UserPrincipalName": "tkhan@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "203.0.113.50", "Location": "NL", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "50126", "ResultDescription": "Invalid username or password", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
{"TimeGenerated": "2026-12-08T03:20:15Z", "UserPrincipalName": "mchen@northstar.test", "AppDisplayName": "Northstar HR", "IPAddress": "203.0.113.50", "Location": "NL", "ClientAppUsed": "Browser", "IsInteractive": false, "ResultType": "0", "ResultDescription": "", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
{"TimeGenerated": "2026-12-08T08:02:31Z", "UserPrincipalName": "jlee@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "192.0.2.10", "Location": "US", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "0", "ResultDescription": "", "ConditionalAccessStatus": "success", "AuthenticationRequirement": "multiFactorAuthentication"}
{"TimeGenerated": "2026-12-08T08:40:05Z", "UserPrincipalName": "pwalsh@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "192.0.2.10", "Location": "US", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "0", "ResultDescription": "", "ConditionalAccessStatus": "success", "AuthenticationRequirement": "multiFactorAuthentication"}
{"TimeGenerated": "2026-12-08T09:05:44Z", "UserPrincipalName": "mchen@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "192.0.2.10", "Location": "US", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "0", "ResultDescription": "", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
JSON
# Write audit.jsonl: made-up Entra audit records with columns of the AuditLogs table (InitiatedBy and TargetResources flattened to text)
cat > audit.jsonl <<'JSON'
{"ActivityDateTime": "2026-12-03T16:30:02Z", "ActivityDisplayName": "Add member to group", "LoggedByService": "Core Directory", "InitiatedBy": "it-ops@northstar.test", "TargetResources": "Sales: tkhan@northstar.test", "Result": "success", "AdditionalDetails": ""}
{"ActivityDateTime": "2026-12-04T14:22:09Z", "ActivityDisplayName": "Update Conditional Access policy", "LoggedByService": "Conditional Access", "InitiatedBy": "it-ops@northstar.test", "TargetResources": "Require MFA for all users", "Result": "success", "AdditionalDetails": "excluded users: added mchen@northstar.test (ticket INC-4471: new phone, authenticator app not set up yet)"}
{"ActivityDateTime": "2026-12-08T03:24:51Z", "ActivityDisplayName": "Update user", "LoggedByService": "Core Directory", "InitiatedBy": "mchen@northstar.test", "TargetResources": "mchen@northstar.test", "Result": "success", "AdditionalDetails": "otherMails: added mchen.files@mailbox-sync.example"}
{"ActivityDateTime": "2026-12-08T10:15:37Z", "ActivityDisplayName": "Reset password", "LoggedByService": "Core Directory", "InitiatedBy": "it-ops@northstar.test", "TargetResources": "rsingh@northstar.test", "Result": "success", "AdditionalDetails": ""}
JSON
# Write signlog.py: find addresses that failed on many accounts, rank what they got, then read the audit log around it
cat > signlog.py <<'PY'
#!/usr/bin/env python3
"""Read signins.jsonl and audit.jsonl (made-up records shaped like the SigninLogs and AuditLogs tables)."""
import json
from datetime import datetime, timedelta

MIN_ACCOUNTS = 5   # an address that failed on at least this many accounts...
MAX_TRIES = 2      # ...with at most this many failures on each is reported
FAILED_FIRST_FACTOR = {"50126", "50053"}   # wrong user name or password, account locked
NEEDED_MFA = {"50074", "50076"}            # password accepted, then MFA required and not passed

def load(name):
    return [json.loads(line) for line in open(name) if line.strip()]

def when(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")

signins, audit = load("signins.jsonl"), load("audit.jsonl")
failures = {}                              # address -> {user: number of failures}
for r in signins:
    if r["ResultType"] in FAILED_FIRST_FACTOR:
        per_user = failures.setdefault(r["IPAddress"], {})
        per_user[r["UserPrincipalName"]] = per_user.get(r["UserPrincipalName"], 0) + 1
print(f"Addresses that failed on {MIN_ACCOUNTS} or more accounts, at most {MAX_TRIES} times each:")
suspects = [ip for ip, users in failures.items() if len(users) >= MIN_ACCOUNTS and max(users.values()) <= MAX_TRIES]
for ip in suspects:
    print(f"  {ip}: {len(failures[ip])} accounts, {sum(failures[ip].values())} failures")

RANK = {"SUCCESS": 0, "MFA NOT DONE": 1, "FAILED": 2}
for ip in suspects:
    print(f"Everything {ip} did, most serious first:")
    rows = []
    for r in (r for r in signins if r["IPAddress"] == ip):
        outcome = "SUCCESS" if r["ResultType"] == "0" else "MFA NOT DONE" if r["ResultType"] in NEEDED_MFA else "FAILED"
        rows.append((RANK[outcome], r["TimeGenerated"], outcome, r))
    for _rank, t, outcome, r in sorted(rows, key=lambda x: (x[0], x[1])):
        kind = "interactive" if r["IsInteractive"] else "non-interactive"
        print(f"  {outcome:12} {t[11:19]} {r['UserPrincipalName']:23} {r['ResultType']:>5}  {kind:15} "
              f"{r['AuthenticationRequirement']}, CA {r['ConditionalAccessStatus']}")
    # For each account the address got into: the audit log a week before, and what the account did after
    for r in sorted(signins, key=lambda r: r["TimeGenerated"]):
        if r["IPAddress"] != ip or r["ResultType"] != "0" or not r["IsInteractive"]:
            continue
        t, user = when(r["TimeGenerated"]), r["UserPrincipalName"]
        print(f"Audit records in the 7 days before {user}'s sign-in that name the account or a Conditional Access policy:")
        for a in audit:
            at = when(a["ActivityDateTime"])
            if t - timedelta(days=7) <= at < t and (user in a["AdditionalDetails"] + a["TargetResources"]
                                                     or a["LoggedByService"] == "Conditional Access"):
                print(f"  {a['ActivityDateTime']} {a['ActivityDisplayName']} by {a['InitiatedBy']}: "
                      f"{a['TargetResources']} ({a['AdditionalDetails']})")
        print(f"Audit records initiated by {user} after the sign-in:")
        for a in audit:
            if a["InitiatedBy"] == user and when(a["ActivityDateTime"]) >= t:
                print(f"  {a['ActivityDateTime']} {a['ActivityDisplayName']}: {a['TargetResources']} ({a['AdditionalDetails']})")
PY
# Run it
python3 signlog.py
```

Expected result:

```text
Addresses that failed on 5 or more accounts, at most 2 times each:
  203.0.113.50: 5 accounts, 6 failures
Everything 203.0.113.50 did, most serious first:
  SUCCESS      03:12:00 mchen@northstar.test        0  interactive     singleFactorAuthentication, CA notApplied
  SUCCESS      03:20:15 mchen@northstar.test        0  non-interactive singleFactorAuthentication, CA notApplied
  MFA NOT DONE 03:11:20 jlee@northstar.test     50074  interactive     multiFactorAuthentication, CA failure
  FAILED       02:51:10 rsingh@northstar.test   50126  interactive     singleFactorAuthentication, CA notApplied
  FAILED       03:10:00 aokafor@northstar.test  50126  interactive     singleFactorAuthentication, CA notApplied
  FAILED       03:10:40 hd-ana@northstar.test   50126  interactive     singleFactorAuthentication, CA notApplied
  FAILED       03:12:40 pwalsh@northstar.test   50126  interactive     singleFactorAuthentication, CA notApplied
  FAILED       03:13:20 rsingh@northstar.test   50053  interactive     singleFactorAuthentication, CA notApplied
  FAILED       03:14:00 tkhan@northstar.test    50126  interactive     singleFactorAuthentication, CA notApplied
Audit records in the 7 days before mchen@northstar.test's sign-in that name the account or a Conditional Access policy:
  2026-12-04T14:22:09Z Update Conditional Access policy by it-ops@northstar.test: Require MFA for all users (excluded users: added mchen@northstar.test (ticket INC-4471: new phone, authenticator app not set up yet))
Audit records initiated by mchen@northstar.test after the sign-in:
  2026-12-08T03:24:51Z Update user: mchen@northstar.test (otherMails: added mchen.files@mailbox-sync.example)
```

Read it as the playbook does, most serious first.

- **One address, many accounts.** `203.0.113.50` failed on five accounts between 02:51 and 03:14, never more than twice each. The account `rsingh` was locked (50053) on the second try. That is a spray, not one user mistyping a password.
- **One account compromise.** Mei signed in with the right password at 03:12, interactively, with `singleFactorAuthentication` and Conditional Access `notApplied`. Eight minutes later the same address signed in to another app as `mchen` non-interactively, with no factor typed: the session from the first sign-in, at work.
- **One password compromise.** Jordan's password was also right, but the policy applied (`failure`, `multiFactorAuthentication`) and the attempt stopped at 50074. Jordan's password is known to the attacker and must be reset, even though nobody got in.
- **The cause.** On December 4, it-ops excluded Mei from "Require MFA for all users", with a ticket: a new phone, and no authenticator app yet. Four days later nobody had removed the exclusion, so the policy didn't apply to her, and her password was the only factor.
- **What the attacker did.** At 03:24 `mchen`'s account added an outside address, `mchen.files@mailbox-sync.example`, to her own contact addresses. That is the change she was notified about, and the response has to undo it along with resetting her password and ending her sessions.

The office sign-ins from `192.0.2.10` are not in the report, because that address failed on no account. Mei's own sign-in at 09:05 from the office is there in the file; the attacker's was six hours earlier, from another country.

### Check your understanding

7. Why does Jordan need a password reset even though the attacker's attempt on that account failed?
8. Mei's 03:12 sign-in shows Conditional Access `notApplied`. Which record explains why, and what should have happened to it?

## Common mistakes

**Calling Entra ID "AD in the cloud."** It has no OUs, GPOs or LDAP, isn't the Kerberos KDC for your domain (Entra Kerberos covers only a few hybrid cases) and speaks web protocols. Plans that assume otherwise break legacy apps or leave devices unmanaged.

**Syncing privileged on-premises accounts to cloud admin roles.** A compromised domain then becomes a compromised tenant. Use cloud-only accounts for Entra admin roles, and keep cloud-only break-glass accounts.

**Treating the sync server as an ordinary server.** It can read every password hash in the domain and controls what appears in the cloud. Protect it as Tier 0.

**Disabling a leaver only in AD.** The cloud account stays enabled until the next sync, and issued tokens live until they expire. Block sign-in and revoke sessions in Entra ID too, and use continuous access evaluation where possible.

**Editing synced users in the cloud.** AD is their source of authority; changes made in Entra ID are refused or overwritten. Change them on-premises.

## Try it

This takes about 30 minutes in the WSL2 Ubuntu 24.04 terminal from Module 1 or the Ubuntu lab guest; both behave the same here. You need `python3` only: no extra packages, and the script uses only Python's standard library. Parts 1 to 5 run in `~/m11lab/entra-id` and change `hybridsync.py` with `sed -i`, which edits a file in place: `s/old/new/` replaces the text `old` with `new`. Part 5 puts the script back as the worked example made it. Parts 6 and 7 practice the real Windows and Entra side by reasoning; the course lab has no domain or tenant, so they have no commands. Part 8 runs in `~/m11lab/entra-logs` on the made-up log records from the last worked example, and Part 9 is reasoning again.

**Part 1: Get the model running**

Purpose: make sure you have the script and that it prints what the worked example showed.

Do: work in the lesson folder and run the whole script. If `cd` fails or `hybridsync.py` is missing, run the worked example's first **Linux** block again; it creates the folder and the file.

**Linux**

```bash
# Move into the lab folder and run the model
cd ~/m11lab/entra-id && python3 hybridsync.py
```

Expected: eight lines: the four lines of the first output in the worked example, a blank line, then the three lines of the second output.

If it differs: a `SyntaxError` or `IndentationError` usually means the heredoc was only partly pasted, and different times mean a change from an earlier attempt is still in the file. In both cases run the worked example's first **Linux** block again; it overwrites `hybridsync.py` with a fresh copy.

**Part 2: Force a sync right after the AD disable**

Purpose: see how much a forced sync helps, and what it still depends on.

Do: Northstar's admin runs a sync right after disabling Pat in AD. Model it by moving the next sync from 09:30 to 09:07, check the change with `grep -n` (which prints the matching line with its line number), and rerun the leaver lines.

**Linux**

```bash
# Change the next sync time from 30 to 7
sed -i 's/next_sync = 5, 30/next_sync = 5, 7/' hybridsync.py
# Show the changed line
grep -n "next_sync = " hybridsync.py
# Rerun and keep the last three lines
python3 hybridsync.py | tail -3
```

```text
30:    ad_disabled_at, next_sync = 5, 7
09:05 pwalsh leaves: IT disables her in AD and resets her password twice
AD only, wait for sync                          : new tokens stop 09:07; last token issued 09:00 works until 10:00
AD + block sign-in and revoke sessions in Entra : new tokens stop 09:06; last token issued 09:00 works until 10:00
```

Expected: the `grep` line now ends `5, 7`. Read the "AD only" line: when do new tokens stop, which token is the last one issued, and when does it stop working? Is that as good as acting in the cloud directly?

If it differs: if `grep` still shows `5, 30`, the `sed` pattern didn't match, usually because of a typo. Recreate the script as in Part 1 and run this part's commands again exactly as shown.

**Part 3: Put Tier 0 in scope**

Purpose: see what a too-wide sync scope puts in the cloud.

Do: put `next_sync` back to 30, add `"OU=Tier0"` to `SCOPE`, and print the first line.

**Linux**

```bash
# Put the sync time back to 30
sed -i 's/next_sync = 5, 7/next_sync = 5, 30/' hybridsync.py
# Add the Tier0 OU to the sync scope
sed -i 's/SCOPE = {"OU=Staff"}/SCOPE = {"OU=Staff", "OU=Tier0"}/' hybridsync.py
# Rerun and keep the first line
python3 hybridsync.py | head -1
```

```text
in Entra ID: ['breakglass1', 'jdoe-t0', 'jlee', 'pwalsh'] (out of scope: svc-sql)
```

Expected: one line starting `in Entra ID:`. Which name has joined the cloud list that shouldn't be there, what does the out-of-scope label say now, and why does Microsoft advise against this?

If it differs: run `grep -n "SCOPE = " hybridsync.py`; if the line still shows only `"OU=Staff"`, recreate the script as in Part 1 and run this part again.

**Part 4: Test what the model ignores**

Purpose: practice checking a model's code instead of trusting its variable names.

Do: restore the scope, then make IT disable Pat at 09:20 instead of 09:05 by setting `ad_disabled_at` to 20, and rerun the leaver lines.

**Linux**

```bash
# Take Tier0 back out of the scope
sed -i 's/SCOPE = {"OU=Staff", "OU=Tier0"}/SCOPE = {"OU=Staff"}/' hybridsync.py
# Change the first number of next_sync from 5 to 20
sed -i 's/next_sync = 5, 30/next_sync = 20, 30/' hybridsync.py
# Rerun and keep the last three lines
python3 hybridsync.py | tail -3
```

```text
09:05 pwalsh leaves: IT disables her in AD and resets her password twice
AD only, wait for sync                          : new tokens stop 09:30; last token issued 09:15 works until 10:15
AD + block sign-in and revoke sessions in Entra : new tokens stop 09:06; last token issued 09:00 works until 10:00
```

Expected: compare the three lines with the worked example's second output. What changed, and why? Use the "How the script works" notes to explain it.

If it differs: if the times did change, your `hybridsync.py` isn't the lesson's version; recreate it as in Part 1 and rerun Parts 3 and 4.

**Part 5: Ask the model about single edits, then reset**

Purpose: call one function from the script directly, and leave the file as the worked example made it.

Do: put `ad_disabled_at` back to 5, then use `python3 -c`, which runs the quoted Python code. `import hybridsync as h` loads your file as a module under the short name `h`. Importing runs the script's top-level lines too, so its normal output comes first and `tail -2` keeps only the two new lines. Last, run the whole script once more.

**Linux**

```bash
# Put next_sync back to 5, 30
sed -i 's/next_sync = 20, 30/next_sync = 5, 30/' hybridsync.py
# Try two cloud-side edits on pwalsh (revoke sessions, department) and keep the last two lines
python3 -c 'import hybridsync as h; print(h.cloud_edit("pwalsh", "revoke sessions")); print(h.cloud_edit("pwalsh", "department"))' | tail -2
# Rerun the full model
python3 hybridsync.py
```

```text
ok
refused: pwalsh is synced, AD is the source of authority for 'department'
in Entra ID: ['breakglass1', 'jlee', 'pwalsh'] (out of scope: jdoe-t0, svc-sql)
set jlee's department in the cloud -> refused: jlee is synced, AD is the source of authority for 'department'
block sign-in for jlee in the cloud -> ok
set breakglass1's department       -> ok

09:05 pwalsh leaves: IT disables her in AD and resets her password twice
AD only, wait for sync                          : new tokens stop 09:30; last token issued 09:15 works until 10:15
AD + block sign-in and revoke sessions in Entra : new tokens stop 09:06; last token issued 09:00 works until 10:00
```

Expected: two answers from `cloud_edit`, one for each change, followed by the same eight lines as Part 1. A `__pycache__` folder appears in the lesson folder; it's Python's cache of the imported module and safe to delete.

If it differs: `ModuleNotFoundError: No module named 'hybridsync'` means you aren't in `~/m11lab/entra-id`; `cd` there and rerun. If the final run doesn't match Part 1, recreate the script as in Part 1.

**Part 6: Read the Windows side**

Purpose: practice reading `dsregcmd /status` as you would on a real Northstar device. These are descriptions of what three devices report, not captured output.

Do: for each device, name its state and say what manages its settings.

- Device A: Device State shows `AzureAdJoined : YES`, `EnterpriseJoined : NO`, `DomainJoined : YES`.
- Device B: Device State shows `AzureAdJoined : YES`, `EnterpriseJoined : NO`, `DomainJoined : NO`.
- Device C: all three joins are `NO`, but the User State section shows `WorkplaceJoined : YES`.

Expected: three short answers, one state name each.

- If it differs from the answers below: reread the paragraphs around the `dsregcmd /status` output in "Entra ID versus AD DS".

**Part 7: Write the real hybrid leaver steps**

Purpose: turn the model's result into the steps IT runs on real systems, and connect the sign-in method to an outage.

Do: list, in order, the real commands IT would run for Pat, using only the cmdlets named after the leaver output, and say which system each one acts on. Then answer: Northstar's on-premises network goes down at 09:10, and at 09:15 a colleague signs in to Outlook on the web with her password. Does that work under password hash sync? Under pass-through authentication? Under federation?

Expected: a four-step list and three answers.

- If it differs from the answers below: reread "How hybrid users sign in" and the paragraph after the leaver output.

**Part 8: Catch a slower spray**

Purpose: see how a spray built to stay under `signlog.py`'s thresholds gets past it, and what lowering a threshold costs.

Do: in `~/m11lab/entra-logs`, add three failures from a second address, one per account, hours apart, then rerun before and after lowering `MIN_ACCOUNTS` from 5 to 3. If the folder is missing, run the worked example's block in "Reading Entra sign-in and audit logs" first.

**Linux**

```bash
# Move into the lab folder
cd ~/m11lab/entra-logs
# Add a slower spray: one new address, three accounts, one wrong password each, hours apart
cat >> signins.jsonl <<'JSON'
{"TimeGenerated": "2026-12-08T04:05:12Z", "UserPrincipalName": "aokafor@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "198.51.100.7", "Location": "DE", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "50126", "ResultDescription": "Invalid username or password", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
{"TimeGenerated": "2026-12-08T06:41:03Z", "UserPrincipalName": "pwalsh@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "198.51.100.7", "Location": "DE", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "50126", "ResultDescription": "Invalid username or password", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
{"TimeGenerated": "2026-12-08T09:17:48Z", "UserPrincipalName": "tkhan@northstar.test", "AppDisplayName": "Northstar Portal", "IPAddress": "198.51.100.7", "Location": "DE", "ClientAppUsed": "Browser", "IsInteractive": true, "ResultType": "50126", "ResultDescription": "Invalid username or password", "ConditionalAccessStatus": "notApplied", "AuthenticationRequirement": "singleFactorAuthentication"}
JSON
# Rerun, save the report and show its first two lines: only the first address is reported
python3 signlog.py > report.txt && head -2 report.txt
# Lower the account threshold from 5 to 3
sed -i 's/^MIN_ACCOUNTS = 5 /MIN_ACCOUNTS = 3 /' signlog.py
# Rerun and show the first three lines of the new report
python3 signlog.py > report.txt && head -3 report.txt
```

```text
Addresses that failed on 5 or more accounts, at most 2 times each:
  203.0.113.50: 5 accounts, 6 failures
Addresses that failed on 3 or more accounts, at most 2 times each:
  203.0.113.50: 5 accounts, 6 failures
  198.51.100.7: 3 accounts, 3 failures
```

Expected: the first report names only `203.0.113.50`. After the change it names `198.51.100.7` too, with 3 accounts and 3 failures. Is 3 a safe threshold for a company of Northstar's size?

If it differs: if `198.51.100.7` never appears, check that the three new lines went into `signins.jsonl` with `tail -3 signins.jsonl`, and that `grep -n MIN_ACCOUNTS signlog.py` shows 3.

**Part 9: Plan the response for Mei and Jordan**

Purpose: turn the two logs into the steps that close what the attacker opened.

Do: list, in order, what Northstar should do for Mei and for Jordan, and which log record would confirm each step worked. Then say what would have caught the exclusion before December 8.

Expected: a short ordered list for each user and one sentence on the exclusion.

- If it differs from the answers below: reread the bullets after the worked example's output.

## Summary

- Microsoft Entra ID (formerly Azure AD; rename announced July 2023) is a cloud identity service; each organization has a tenant.
- Entra ID uses OIDC, OAuth 2.0 and SAML over HTTPS, is managed through Microsoft Graph, and has no OUs, GPOs or LDAP; outside a few Entra Kerberos cases it doesn't issue Kerberos tickets.
- Devices can be Entra joined, domain joined, or hybrid joined (both); Intune and conditional access replace Group Policy in the cloud.
- Entra Connect Sync copies AD objects to Entra ID within a sync scope, every 30 minutes by default; AD is the source of authority for synced users.
- Password hash sync, pass-through authentication and federation are the three ways hybrid users sign in; PHS needs directory replication rights.
- The sync server can read every hash and change the cloud, so it's Tier 0; privileged cloud roles should use cloud-only accounts.
- A hybrid leaver needs action in both directories: disable and reset in AD, then block sign-in and revoke sessions in Entra ID.
- The Entra sign-in log shows who signed in, from where, with which result code; the audit log shows what changed. A spray's success, a policy exclusion four days earlier, and the account's own change afterward told one story only when read together.

### Key terms

- **Microsoft Entra ID:** Microsoft's cloud identity and access management service, formerly Azure Active Directory.
- **Microsoft Entra tenant:** An organization's dedicated instance of Entra ID.
- **Microsoft Graph:** Microsoft's REST API for reading and changing Entra ID and Microsoft 365 data.
- **Microsoft Entra join:** Registering a device directly with Entra ID so cloud identities sign in to it and it's managed from the cloud.
- **Microsoft Entra hybrid join:** A device joined to on-premises AD and also registered in Entra ID.
- **Hybrid identity:** One identity per person that works on-premises and in the cloud, kept consistent by synchronization.
- **Microsoft Entra Connect Sync:** Microsoft's on-premises sync engine that copies AD DS objects to Entra ID.
- **Sync scope:** The set of objects, chosen by OU or group, that a sync engine copies to the cloud.
- **Source of authority:** The system where an object is created and changed; for synced users, AD DS.
- **Source anchor:** An unchanging attribute used to match an on-premises object to its cloud copy.
- **Password hash synchronization (PHS):** Copying a hash derived from each user's AD password hash to Entra ID so the cloud checks passwords itself.
- **Pass-through authentication (PTA):** Having on-premises agents validate cloud sign-ins against AD DS, so passwords stay on-premises.
- **Microsoft Entra sign-in log:** Entra ID's record of every sign-in attempt, with the account, address, app, result code and whether Conditional Access and MFA applied (the `SigninLogs` table).
- **Microsoft Entra audit log:** Entra ID's record of changes to users, groups, roles, applications and policies, with who made each change (the `AuditLogs` table).

## Check your answers

1. **Entra ID can't be queried with LDAP; it's read through Microsoft Graph over HTTPS.** Options: change the app to use Graph and OIDC/SAML for sign-in, keep the app pointed at on-premises AD DS, or use Microsoft Entra Domain Services, Microsoft's managed domain that offers LDAP for legacy apps.
2. **Entra ID has no Group Policy, and an Entra-joined laptop isn't in the domain.** It's managed with Microsoft Intune (and evaluated by conditional access) instead.
3. **From AD DS it gets domain membership, Kerberos and Group Policy; from Entra ID it gets a device identity that conditional access can check and single sign-on to cloud apps.**
4. **Because it holds directory replication rights that let it read every password hash, and it controls what's written to the cloud tenant.** Either power alone is enough to take over identities, which is what Tier 0 means.
5. **Password hash synchronization**, because Entra ID checks passwords itself. It requires the sync account to have the *Replicate Directory Changes* and *Replicate Directory Changes All* permissions so it can read password hashes from AD.
6. **Because the access token issued at 09:00 is valid for its full hour and isn't checked against the directory until it expires.** Blocking sign-in and revoking sessions stops new tokens, not tokens already issued. Continuous access evaluation, in apps that support it, narrows that gap to near real time (Microsoft allows for delays of up to 15 minutes).
7. **Because the 50074 means Jordan's password was right and only MFA stopped the attacker.** Microsoft's playbook calls that a password compromise: the attacker has the password and can try it elsewhere, or wait for MFA to lapse.
8. **The December 4 "Update Conditional Access policy" record that excluded Mei from "Require MFA for all users".** The exclusion was for a phone that wasn't set up yet; it should have had an end date and been removed as soon as she had the app, instead of being left open with nothing checking it.

**Try it answers.**

- Part 1: eight lines: the four lines from the worked example's first output, a blank line, and the three leaver lines from its second output.
- Part 2: `grep` shows the line ending `5, 7`. The "AD only" line now says new tokens stop at 09:07, and the last token, issued at 09:00, works until 10:00, the same end time as acting in the cloud. Forcing a sync narrows the gap to almost the same as acting in the cloud, but it depends on someone remembering to run it and on the sync succeeding; blocking sign-in in Entra ID directly doesn't.
- Part 3: `jdoe-t0` now appears in the cloud list, and the out-of-scope label names only `svc-sql`. A Tier 0 on-premises account now exists in the cloud, so its credentials can be phished or sprayed against internet-facing sign-in, and if it held a cloud admin role, compromising the domain would hand over the tenant. Microsoft advises keeping privileged cloud roles on cloud-only accounts and leaving on-premises admins out of sync.
- Part 4: nothing changes: the two leaver lines are the same as in the worked example and the heading still says 09:05. `ad_disabled_at` is never used, the heading is fixed text and the cloud block time 6 is fixed too, so the model now claims the cloud was blocked at 09:06, before IT acted at 09:20. That's impossible, which is the point: check what a model's code actually uses before you trust its output.
- Part 5: `revoke sessions` returns `ok`, because it's one of the two emergency actions allowed on synced users, and `department` returns a refusal saying Pat is synced and AD is the source of authority. The final run matches Part 1, so the script is back to the worked example's version.
- Part 6: Device A is Microsoft Entra hybrid joined: Group Policy from the domain, plus a device identity in Entra ID that conditional access can check. Device B is Microsoft Entra joined: managed from the cloud with Intune and evaluated by conditional access. Device C is a personal device with Microsoft Entra registration: the organization knows it exists but doesn't manage it.
- Part 7: (1) `Disable-ADAccount` on AD DS; (2) `Set-ADAccountPassword` with `-Reset`, twice, on AD DS; (3) `Update-MgUser -AccountEnabled:$false` on Entra ID through Microsoft Graph; (4) `Revoke-MgUserSignInSession` on Entra ID. `Start-ADSyncSyncCycle -PolicyType Delta` on the Entra Connect server is an optional extra, not a replacement for steps 3 and 4. In the outage, password hash sync still works because Entra ID checks the password itself. Pass-through authentication fails because Entra ID can't reach the on-premises agents, and federation fails because the on-premises identity provider (AD FS) is down.
- Part 8: one address before the change, two after. A threshold of 3 accounts catches this spray but will also fire on ordinary days, for example when a few users at one office mistype after a password change; the playbook's other signs (the same app, user agent or address block, failures at regular intervals) help tell a slow spray from that.
- Part 9: for Mei, reset the password (an audit "Reset password" record), revoke her sessions, remove the outside contact address (an audit "Update user" record), get her an authenticator method and remove the exclusion (an audit "Update Conditional Access policy" record), then check that her later sign-ins show `multiFactorAuthentication` and `success`. For Jordan, reset the password. An alert on any Conditional Access policy change, and an end date or review on every exclusion, would have caught it before December 8.

## Sources and further reading

Sources and facts checked as of October 30, 2026, and for the sign-in and audit log section as of December 12, 2026 (read in a browser on the course's test PC; its block ran in WSL2 Ubuntu 24.04 as an ordinary user, and its outputs are copied from that run). Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- CISA, [AA21-008A: Detecting post-compromise threat activity in Microsoft cloud environments](https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-008a): forged SAML tokens after theft of on-premises federation signing material.
- Microsoft Learn, [New name for Azure Active Directory](https://learn.microsoft.com/en-us/entra/fundamentals/new-name): the rename, announced July 11, 2023 and rolled out from August 15, 2023.
- Microsoft Learn, [Compare Active Directory Domain Services to Microsoft Entra ID](https://learn.microsoft.com/en-us/training/modules/configure-azure-active-directory/4-compare-active-directory-domain-services): HTTP/HTTPS, no Kerberos, no LDAP, flat structure without OUs or GPOs; [Compare Active Directory to Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/fundamentals/compare): devices, Intune and Entra Domain Services.
- Microsoft Learn, [Microsoft Entra Connect: Version release history](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-version-history) (page last updated September 23, 2026; read November 13, 2026): versions retire 12 months after a newer release, retired versions might stop working, and the mandatory upgrade to 2.6.84.0 or later with application-based authentication by April 7, 2027. [Understanding errors during Microsoft Entra synchronization](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/tshoot-connect-sync-errors) (read November 13, 2026): hard match blocked when the target cloud user is assigned or eligible for a privileged role, from July 1, 2026.
- Microsoft Learn, [Microsoft Entra Connect: Design concepts](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/plan-connect-design-concepts): ms-DS-ConsistencyGuid as the source anchor from version 1.1.524.0, filled from objectGUID.
- Microsoft Learn, [Microsoft Entra Connect Sync: Scheduler](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-sync-feature-scheduler): the 30-minute default sync cycle and `Start-ADSyncSyncCycle`.
- Microsoft Learn, [Migrate from Microsoft Entra Connect Sync to Cloud Sync: decision guide](https://learn.microsoft.com/en-us/entra/identity/hybrid/cloud-sync/connect-to-cloud-sync-decision-guide): Cloud Sync as the recommended path forward for most organizations, and when to stay on Connect Sync.
- Microsoft Learn, [Implement password hash synchronization](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-password-hash-synchronization): the 2-minute cycle, the further hashing of the AD hash, and the replication permissions needed.
- Microsoft Learn, [Troubleshoot devices by using the dsregcmd command](https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd): the meaning of AzureAdJoined, EnterpriseJoined, DomainJoined, Virtual Desktop, WorkplaceJoined and AzureAdPrt, and the join-state table.
- Microsoft Learn, [Revoke user access in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access): hybrid leaver steps (disable in AD, reset password twice, disable and revoke sessions in Entra ID), 1-hour access tokens, and continuous access evaluation.
- Microsoft Learn, [Continuous access evaluation](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation): critical events, near real time with up to 15 minutes of delay, Exchange, SharePoint and Teams, tokens up to 28 hours in CAE sessions.
- Microsoft Learn, [Configurable token lifetimes in the Microsoft identity platform](https://learn.microsoft.com/en-us/entra/identity-platform/configurable-token-lifetimes): default access token lifetime of a random 60 to 90 minutes.
- Microsoft Learn, [Protecting Microsoft 365 from on-premises attacks](https://learn.microsoft.com/en-us/entra/architecture/protect-m365-from-on-premises-attacks): cloud-only privileged accounts and emergency access accounts.
- Microsoft Learn, [Configure Microsoft Entra Connect for an existing tenant](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-install-existing-tenant) (page last updated July 2, 2026; read November 8, 2026): from July 1, 2026, a hard match (a match on the source anchor) is blocked when the target cloud account is assigned or eligible for a privileged Microsoft Entra role.
- Microsoft Learn, [What's new in Microsoft Entra](https://learn.microsoft.com/en-gb/entra/fundamentals/whats-new) (February 2026 entry, read November 8, 2026): the announcement of blocking hard matches onto cloud users that hold Microsoft Entra roles. It gave June 1, 2026; the current Entra Connect pages above give July 1, 2026, the date this lesson uses.
- Microsoft Learn, [Introduction to Microsoft Entra Kerberos](https://learn.microsoft.com/en-us/entra/identity/authentication/kerberos): Entra ID as a cloud KDC for Windows Hello for Business cloud Kerberos trust, FIDO2 sign-in to on-premises resources and Azure Files.
- Microsoft Learn, [AD DS tier model](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/tier-model): Microsoft Entra Connect in Tier 0.
- Microsoft Learn, [SigninLogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) (last updated August 27, 2026; read December 12, 2026): `ResultType`, `IsInteractive`, `ConditionalAccessStatus`, `AuthenticationRequirement`, `Location`. [AuditLogs table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs) (last updated August 28, 2026): `ActivityDisplayName`, `LoggedByService`, `InitiatedBy`, `TargetResources`.
- Microsoft Learn, [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) (last updated November 16, 2026): "Update Conditional Access policy", "Update user", "Reset password".
- Microsoft Learn, [Microsoft Entra authentication and authorization error codes](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes) (last updated February 3, 2025): 50126, 50053, 50074 and 50076, and the warning that codes and messages change.
- Microsoft Learn, [Password spray investigation](https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-password-spray): password versus account compromise, the order to sort an attacker address's sign-ins, recording successful passwords with failed MFA, and low and slow sprays.
- Microsoft Learn, [Block legacy authentication with Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication) (last updated March 24, 2026): Conditional Access policies are enforced after first-factor authentication.
- IETF, [RFC 5737: IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737): the address ranges the made-up records use.

---

Previous: [Trusts and certificate services](11-05_ad-trusts-and-adcs.md) (Lesson 11.5)

[Module 11 overview](00_Module_overview.md)

Next: [Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7)
