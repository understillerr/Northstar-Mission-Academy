# Lesson 5.5: File sharing and directory protocols

Module 5: Core network services · about 75 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

On Friday, May 12, 2017, ransomware called WannaCry (malicious software that encrypts a victim's files and demands payment to unlock them) spread through hospitals, factories and offices around the world. In England alone, the National Audit Office found that at least 81 of 236 NHS hospital trusts were affected, along with 603 primary care and other NHS organizations, and thousands of patient appointments were canceled. WannaCry didn't need anyone to click a link. It was a worm, a program that copies itself from computer to computer on its own. It spread through the file-sharing protocol Windows uses every day, exploiting a flaw Microsoft had fixed two months earlier.

File sharing and directories are the plumbing of almost every organization. Staff open documents from shared folders, and applications ask a central directory "who is this user, and what groups are they in?" Because these services hold the files and the identities, attackers go after them early, and defenders spend a lot of time making sure they are patched, encrypted and never exposed where they shouldn't be.

This lesson teaches the two protocols behind that plumbing: **Server Message Block (SMB)** for file sharing and **Lightweight Directory Access Protocol (LDAP)** for directories. You'll learn what each one does, how to read its paths and queries, and the configuration mistakes that turn them into an attacker's map of the network.

## Before you start

This lesson builds on earlier lessons:

- A port identifies which program on a host a connection is for, and a listener bound to a reachable address is attack surface, from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4).
- Anything sent without encryption can be read by anyone who captures it on the path, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- Files have owners and permissions that decide who can read and change them, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2).
- Least privilege means giving each account only the access it needs, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- A terminal only for the optional commands: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. Everything else in this lesson is reading and reasoning.

A note on this lesson's commands: they need an SMB server and a directory server that you set up yourself, so the commands here are **described, not demonstrated**. You'll see exactly what to type and what to look for, but this lesson shows no output for them, because this course never prints output it didn't capture from a real run. If you build those servers in your lab guest, run the commands there and record what you see. Every worked example is a scenario you can reason through on paper.

## What you'll be able to do

- Explain what SMB does, which ports it uses and how to read a share path like `\\files.lab.test\research`.
- Explain why SMBv1 must be disabled and what SMB signing and SMB 3 encryption protect against.
- Describe how an LDAP directory is organized, and build a distinguished name and a search filter for an entry.
- Explain the difference between anonymous, simple and SASL binds, and why a simple bind without TLS exposes the password.
- Identify risky SMB and LDAP configurations from a short description and name the fix.

## SMB file sharing

### The problem

Northstar's researchers need the same files: study protocols, datasets, grant drafts. Emailing copies around creates a dozen versions and no idea which is current. What they need is one copy on one server, which anyone with permission can open from their own computer as if it were a local folder. That requires a protocol that can list folders, open and lock files, read and write them, and check who is allowed to do each of those things, all across the network.

### What SMB is

**Server Message Block (SMB)** is the protocol Windows uses to share files, folders and printers across a network. A computer that offers files is the SMB server; a computer that opens them is the SMB client. Linux and macOS speak SMB too. On Linux, the free software suite **Samba** provides an SMB server and the `smbclient` tool, which is how Linux file servers often serve Windows users.

Modern SMB runs directly over TCP port 445, which IANA registers under the name `microsoft-ds`. Older Windows networks also ran SMB over NetBIOS, a 1980s naming and session layer that uses ports 137 (name service), 138 (datagrams) and 139 (sessions). If you see 137 to 139 open on a host today, it usually means legacy settings that nobody turned off.

### Shares and paths

A **share** is a folder that an SMB server makes available over the network under a name. The server decides who can reach each share, and the files inside still have their own file-system permissions. Windows writes a path to a share as a **Universal Naming Convention (UNC) path**: two backslashes, the server, a backslash, the share name, then any folders and file.

```text
\\files.lab.test\research\2026\trial-results.xlsx
```

Reading it left to right: the server is `files.lab.test`, the share is `research`, and inside the share is the folder `2026` and the file `trial-results.xlsx`. Linux tools write the same location with forward slashes, as in `//files.lab.test/research`.

Access is checked twice. The **share permissions** decide who may connect to the share at all, and the file-system permissions on the server decide what each user can do to each file. A user needs both. This is the same layered idea you met with Linux permissions: being let through the front door doesn't mean every room is unlocked.

Before a client can use a share, it authenticates to the server. In a Windows domain that normally uses Kerberos, with an older protocol called NTLM as a fallback. Modules 10 and 11 teach them; for now, know that SMB authentication relies on them.

### SMB versions, signing and encryption

SMB has changed a lot. The original protocol, now called **SMBv1**, dates from the 1980s and 1990s. Microsoft documents SMB versions 2 and 3 in its MS-SMB2 specification, and the newest dialect is SMB 3.1.1. A dialect is one exact version of the protocol; client and server agree on the newest dialect they both speak when they connect. The versions matter for security because the protections came late.

**SMB signing** attaches a cryptographic check to each message, so the receiver can tell whether anyone changed it in transit. Microsoft's documentation lists HMAC-SHA256 for SMB 2.0, AES-CMAC from SMB 3.0, and AES-GMAC as an option for SMB 3.1.1 on Windows Server 2022 and Windows 11. These are names of cryptographic algorithms; you don't need to know how they work yet, and Module 9 covers cryptography. Signing protects integrity. It doesn't hide the contents.

**SMB encryption**, available from SMB 3.0, encrypts SMB traffic end to end with AES-GCM or AES-CCM. Microsoft describes it as protecting data "from eavesdropping occurrences on untrusted networks." It protects data in transit only: files sitting on the server's disk need disk encryption, which is a separate control. Encrypted SMB also includes signing, so you get integrity as well.

Signing defaults changed recently, so always check the version in front of you. Starting with Windows 11 version 24H2, the Enterprise, Pro and Education editions require signing on outbound connections (when they act as a client) and on inbound ones (when they act as a server); Windows 11 24H2 Home requires neither. Windows Server 2025 requires outbound signing only. Before these versions, Windows required signing by default only for connections to shares named SYSVOL and NETLOGON, and for clients of domain controllers, the servers that run a Windows domain (Module 11 covers them).

Without either one, SMB traffic on the wire is readable and changeable by anyone who can capture or intercept it, exactly like the unencrypted HTTP in [HTTP and the web](05-03_http.md) (Lesson 5.3).

### Why SMBv1 must go

SMBv1 has no modern protections and a long history of serious flaws. Microsoft says SMBv1 "has significant security vulnerabilities" and strongly encourages not using it. As of October 2026, Microsoft's documentation says SMBv1 isn't installed by default in any edition of Windows 11 or in Windows Server 2019 and later. Older systems, and some old printers and storage devices, may still have it turned on.

The clearest example of why it matters is the WannaCry outbreak:

1. **The flaw.** On March 14, 2017, Microsoft published security bulletin MS17-010, rated Critical, fixing flaws in the Windows SMBv1 server. The most serious allowed **remote code execution**: an unauthenticated attacker who sent specially crafted packets to an SMBv1 server could run their own code on it. The exploit for this flaw became widely known as EternalBlue.
2. **The gap.** Many organizations hadn't applied the fix, or were running Windows versions too old to receive it.
3. **The outbreak.** On May 12, 2017, WannaCry used the flaw to spread from machine to machine with no user action, encrypting files on each one.
4. **The verdict.** The UK National Audit Office reported NHS Digital's finding that the infected organizations had unpatched or unsupported Windows, and that managing internet-facing firewalls would have guarded them. The NAO's head said the attack "could have been prevented by the NHS following basic IT security best practice."

Look at that list with the vocabulary from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1). The vulnerability was in SMBv1. The fix existed two months before the attack. And SMB being reachable from places it didn't need to be turned one infected machine into hundreds. Three defenses would each have helped: patching, disabling SMBv1, and never letting port 445 be reached from the internet or from networks that have no reason to reach it.

### Guest access and null sessions

Two more settings come up in almost every SMB review:

- **Guest access** lets someone connect to a share without an account. It's convenient for a lobby printer and dangerous anywhere else, because anyone on the network can read or write what the guest can. Windows clients now push back: Windows 10 and 11 Enterprise, Education and Pro for Workstations refuse guest connections by default, Microsoft's SMB hardening guide says Windows 11 Pro no longer permits them by default either, and a Windows computer that requires SMB signing can't use guest access at all.
- A **null session** is an SMB connection made with an empty user name and password. On old Windows systems, null sessions could list users, groups and shares, handing an attacker a map of the network without a single valid password. Modern Windows restricts them heavily, but legacy devices and misconfigured Samba servers can still allow them.

Both are the same mistake: letting someone who hasn't proven who they are learn or touch something.

### Worked example: reviewing Northstar's file server

Northstar's IT lead hands you this description of the file server and asks, "Anything to worry about?"

> `files.lab.test` (10.20.40.30) runs Windows Server. It shares `\\files.lab.test\research` (all staff, read and write) and `\\files.lab.test\public` (guest access allowed, read and write). SMBv1 is enabled "for the old lab scanner." The router forwards TCP 445 from the internet to this server so researchers can reach files from home. Signing and encryption are left at their defaults.

Work through it one item at a time.

**Step 1: the port forward.** TCP 445 is reachable from the entire internet. This is the worst item on the list: it exposes the file server's authentication and every SMB flaw to anyone, and it's exactly the exposure WannaCry-style worms look for. Fix: remove the port forward and give remote staff a VPN (Module 6) instead.

**Step 2: SMBv1.** Enabled for one old scanner, it leaves the whole server open to SMBv1's flaws. Fix: replace or update the scanner so it uses SMB 2 or later, then disable SMBv1. If that takes time, put the scanner and its access on a separate, restricted network until it's done.

**Step 3: guest write access to `public`.** Anyone who reaches the server can add files, including malware with a tempting name. Fix: remove guest access, or at least make the share read-only.

**Step 4: `research` for all staff.** Read and write for everyone may be broader than needed. Ask who really needs to change research files. This is a least-privilege question, not an emergency.

**Step 5: signing and encryption at defaults.** Check what the defaults actually are on this server version rather than assuming. Even on Windows Server 2025, the default requires signing only on the server's outbound connections, so clients connecting in to these shares aren't forced to sign, and older versions don't require it either. On Windows, PowerShell (Windows' command shell, covered in Module 7) has a command, called a cmdlet, named `Get-SmbServerConfiguration`; its `RequireSecuritySignature` line shows whether the server requires signing. Require signing on the server, which also ends guest access to `public`, because requiring signing disables guest access. Then require SMB encryption for the `research` share, because it carries unpublished results across the network.

**Ranked:** the internet port forward first, SMBv1 second, guest write third, then encryption and least privilege. The order follows the risk thinking from Module 1: how likely each problem is to be used, and how much damage it would do.

### Try this in your own lab later

If you want to see SMB from a Linux client, these commands work in your lab guest against a Samba server you set up there yourself (never against a server you don't own). They aren't demonstrated here, so you'll be reading your own output.

The first command installs a package, so it is in a plain block: type it yourself in your lab guest, never on a machine you rely on.

**Linux**

```
# Install the SMB client
sudo apt install smbclient
# List the shares on this machine without a password (-N)
smbclient -L //127.0.0.1 -N
```

The first command installs the client. The second asks the Samba server on your guest itself (127.0.0.1 is the loopback address, so the guest talks to itself) to list its shares, and `-N` means "send no password," which is a null or guest attempt. Look for two things: whether the server answers at all without credentials (it shouldn't list much), and which share names it reveals. On Windows, the PowerShell cmdlet `Get-SmbServerConfiguration` shows whether `EnableSMB1Protocol` is on.

### Check your understanding

1. In the path `\\files.lab.test\finance\2026\budget.xlsx`, which part is the share, and what are the two separate permission checks a user must pass to open the file?
2. What does SMB signing protect, what does SMB encryption add, and what does neither of them protect?
3. Name three separate defenses, any one of which would have reduced the harm WannaCry caused.

## LDAP directories

### The problem

Northstar has 40 researchers, a file server, a portal, a mail server and a VPN. Each one needs to know who its users are, their passwords, their email addresses and which group they belong to. If every system kept its own list, a new hire would need five accounts, and a departing employee might keep access to the one system somebody forgot. Organizations solve this with one central list that every system asks. That list is a directory, and LDAP is how systems ask it questions.

### What a directory is

A **directory** is a database built for looking things up: people, groups, computers and their properties. It's read far more often than it's changed. **Lightweight Directory Access Protocol (LDAP)** is the standard protocol, defined in RFC 4511, that clients use to search and update a directory. Many directory products speak it, including Microsoft Active Directory and the free OpenLDAP.

A directory stores **entries**. Each entry is one thing, such as one person or one group, and holds **attributes**: named values like `cn` (common name), `mail`, `uid` (user ID) or `memberOf`. Every entry also has an `objectClass` attribute that says what kind of thing it is and which attributes it may have.

### The tree and distinguished names

Entries are arranged in a tree called the **directory information tree**. The top usually mirrors the organization's domain name, and branches below group entries into **organizational units** (OUs), such as `People` or `Groups`.

Every entry has a **distinguished name (DN)**: its full, unique path from the entry up to the top of the tree, written most specific part first, separated by commas. Northstar's directory for the domain `lab.test` might look like this:

```text
dc=lab,dc=test
+-- ou=People
|   +-- uid=jdoe     (Joe Doe, IT administrator)
|   +-- uid=akim     (Alex Kim, IT lead)
+-- ou=Groups
    +-- cn=researchers
```

Joe's DN is:

```text
uid=jdoe,ou=People,dc=lab,dc=test
```

Read it right to left to walk down the tree: the domain `lab.test` (each part a `dc`, domain component), then the `People` unit, then the entry whose `uid` is `jdoe`. The leftmost part, `uid=jdoe`, is the entry's own name within its branch. Two entries can't share a DN, which is what makes it a reliable identifier.

### Binding: who is asking

Before a client asks questions, it says who it is with an **LDAP bind** operation. RFC 4511 and RFC 4513 describe three kinds you need to know:

- An **anonymous bind** uses an empty name and an empty password. The client is treated as "nobody," and gets whatever the directory allows anonymous users to see.
- A **simple bind** sends a DN and a password. The server checks the password and, if it matches, treats the client as that entry.
- A **SASL bind** (Simple Authentication and Security Layer) uses a named mechanism instead of a raw password, such as Kerberos. In Active Directory networks, this is how most domain-joined computers authenticate.

Strictly, RFC 4513 treats anonymous, unauthenticated (below) and name/password as three mechanisms of the one simple bind method, which is why a client asking for a "simple bind" with no name ends up anonymous. In everyday speech, "simple bind" means the name and password one.

The simple bind has a serious catch. The password travels inside the LDAP message, and plain LDAP isn't encrypted. RFC 4513 says this name and password mechanism "is not suitable for authentication in environments without confidentiality protection." Anyone capturing traffic on the path sees the password in readable form.

There's a second catch. RFC 4513 also describes an **unauthenticated bind**: a DN with an empty password. It looks like a login but produces an anonymous session, and the RFC warns that some servers return "success," which can fool an application into thinking the user proved who they were. RFC 4513 says servers should refuse unauthenticated binds by default, but you can't count on every server doing so. Applications must reject empty passwords before they ever reach the directory.

### LDAP, LDAPS and StartTLS

LDAP listens on TCP port 389. There are two ways to protect it with Transport Layer Security (TLS), the encryption behind HTTPS:

- **StartTLS** begins as plain LDAP on port 389, then the client asks the server to switch to TLS before anything sensitive is sent. RFC 4513 says a client that will bind and use StartTLS should do the StartTLS operation *first*, so the bind is protected.
- **LDAPS** is LDAP inside TLS from the first byte, on TCP port 636, which IANA registers as "ldap protocol over TLS/SSL."

The picture shows why the order matters on port 389.

![Two LDAP connections on port 389. Wrong order: the client sends its simple bind with the DN and password first, in readable form, and only then asks for StartTLS, so the password has already crossed the network. Right order: the client sends StartTLS first, the TLS handshake completes, and the bind and the search then travel encrypted. LDAPS on port 636 is TLS from the first byte.](assets/05-05-ldap-bind-order.svg)

Either way, the rule is the same: a password must never cross the network in a plain LDAP connection. Microsoft's directory is moving the same way: Windows Server 2025 requires LDAP signing (an integrity check, like SMB signing) by default for new Active Directory deployments, and a domain controller that enforces it rejects simple binds over unencrypted connections.

### Searching

A **search** is the question a client asks. RFC 4511 defines its main parts:

- The **search base**: the DN where the search starts, such as `ou=People,dc=lab,dc=test`.
- The **search scope**: how far down to look. `base` checks only the base entry, `one` (single level) checks its direct children, and `sub` (whole subtree) checks the base and everything below it.
- The **filter**: the condition an entry must match, written in parentheses, as RFC 4515 defines. `(uid=jdoe)` matches the entry whose uid is `jdoe`. `(&(objectClass=person)(mail=*))` matches people who have any email address: `&` means AND, `|` means OR, `!` means NOT, and `*` is a wildcard. The operator comes first, right after an opening parenthesis, and every condition it joins sits in its own parentheses after it; the outer closing parenthesis ends the group. So `(|(uid=jdoe)(uid=akim))` matches either user, and `(!(mail=*))` matches entries with no email address. Strictly, a star on its own, as in `(mail=*)`, is a presence test (does the attribute exist at all?), while a star mixed with text, as in `(mail=*@lab.test)`, stands for any characters in that position.
- The **attributes** to return, such as just `cn` and `mail`, instead of everything.

When an application builds a filter from user input, the characters `*`, `(`, `)` and the backslash `\` have special meaning. RFC 4515 requires each of them, plus the NUL character (byte value 0), to be escaped: written as a backslash followed by the character's two-digit hexadecimal ASCII code. `*` is ASCII 0x2a, so it becomes `\2a`; `(` becomes `\28`, `)` becomes `\29` and `\` becomes `\5c`. An application that pastes raw input into a filter can be tricked into matching entries it shouldn't, a flaw called LDAP injection. *Injection* covers that family of flaws in depth.

### Worked example: reading what an application asks the directory

Northstar's research portal checks logins against the directory. Its configuration file contains:

```text
server:      ldap://10.20.40.35:389
bind:        simple, uid=portal-svc,ou=Services,dc=lab,dc=test
search base: ou=People,dc=lab,dc=test
scope:       sub
filter:      (uid=USERNAME)
attributes:  cn, mail, memberOf
```

Reason through what happens when Joe logs in as `jdoe`, and what's wrong.

**Step 1: the bind.** The portal connects to the directory at 10.20.40.35 on port 389, using the URL scheme `ldap://` rather than `ldaps://`, and there's no mention of StartTLS. It then performs a simple bind as its service account, `uid=portal-svc,ou=Services,dc=lab,dc=test`. Its password crosses the network unencrypted.

**Step 2: the search.** Starting at `ou=People,dc=lab,dc=test` and looking through the whole subtree, it searches for `(uid=jdoe)` and asks for three attributes. If one entry matches, the portal has Jordan's DN, name, email and groups.

**Step 3: checking the password.** A common design is for the portal to then do a second simple bind as `uid=jdoe,ou=People,dc=lab,dc=test` with the password Jordan typed. If the bind succeeds, the password was right. That means Jordan's password also crosses the network in clear text, every time anyone logs in.

**Step 4: the findings.**

1. Two passwords are exposed on every login: the service account's and the user's. Fix: switch to `ldaps://` on port 636, or require StartTLS before any bind.
2. If Joe submits an empty password, the second bind is an unauthenticated bind, which some servers report as success. Fix: the portal must reject empty passwords before binding.
3. If `USERNAME` is pasted in unescaped, someone could enter `*` and match every user. Fix: escape the input as RFC 4515 requires.
4. The service account should be able to read only the attributes the portal needs, under `ou=People`. That's least privilege applied to a directory.

### Try this in your own lab later

With OpenLDAP or another directory set up in your own lab guest, the standard client is `ldapsearch`. These commands aren't demonstrated here.

The first command installs a package, so this is a plain block for your lab guest too.

**Linux**

```
# Install the LDAP tools
sudo apt install ldap-utils
# Search this machine's directory for the user jdoe, with a simple anonymous bind (-x)
ldapsearch -x -H ldap://127.0.0.1 -b dc=lab,dc=test '(uid=jdoe)'
```

The command assumes your directory runs on the guest itself, with the base `dc=lab,dc=test` and an entry for `jdoe`; change those to match what you built. `-x` asks for a simple bind, and with no `-D` (bind DN) given, it binds anonymously. `-H` gives the server, `-b` the search base, and the last argument is the filter. Look at what comes back: if an anonymous search returns user entries and attributes, the directory is telling anyone on the network who works at Northstar and what groups they're in. Add `-ZZ` to require StartTLS, and compare what a capture of each connection shows.

### Check your understanding

4. Explain to a classmate how you'd build the DN for a group `admins` (using `cn`) in OU `Groups` under `dc=lab,dc=test`, and why the parts go in that order.
5. A colleague says, "Our app uses a simple bind, but it's on the internal network, so it's fine." What's wrong with that reasoning, and what's the fix?
6. Write a filter that matches entries whose `objectClass` is `person` and whose `uid` is `akim`, and say what scope you'd use to search all of `ou=People`.

You'll see how Microsoft's directory builds on LDAP in [Active Directory structure](../11_Enterprise_directories/11-01_active-directory.md) (Lesson 11.1).

## Common mistakes

**Exposing port 445 "just for remote access."** Forwarding SMB from the internet seems like an easy way to reach files from home. It exposes every SMB flaw and every account's password to automated attack. Remote access belongs behind a VPN or a purpose-built file-sharing service, never a port forward to 445.

**Leaving SMBv1 on for one old device.** One legacy scanner or storage box becomes the reason a whole server keeps a protocol with no modern protections. Replace or update the device, isolate it until you can, and turn SMBv1 off.

**Trusting LDAP because it's internal.** Plain LDAP sends simple-bind passwords in readable form, and internal networks have attackers too: a compromised laptop can capture traffic. Use LDAPS or StartTLS for every bind, internal or not.

**Accepting an empty password as a login.** An unauthenticated bind can come back as "success," and an application that trusts it lets anyone in with any user name and no password. Reject empty passwords before calling the directory.

**Confusing share access with file access.** Locking down share permissions while the file-system permissions underneath say "Everyone: Full control" (or the reverse) leaves a gap. Check both layers, and give each group the least access it needs.

## Try it

This exercise takes about 40 minutes. Parts 1 and 2 run short python3 commands in your WSL2 Ubuntu terminal: python3 is already installed there, and nothing in them needs sudo, an install or a server. Parts 3 to 5 are on paper and use only what this lesson taught. Write your answers in your notes, then compare them with "Check your answers."

**Part 1: Walk down a DN.**

Purpose: practice reading a distinguished name from the top of the tree down, the way the DN section did for Joe.

Do: run this one line. It hands Python Alex's DN as text, splits it at each comma, and prints the pieces in reverse order, one per line. You read Python like this in [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9). The single quotes stop the shell from changing anything inside them, as in [The shell and the filesystem](../03_Linux_fundamentals/03-01_linux-shell.md) (Lesson 3.1).

**Linux**

```bash
# Split a distinguished name at its commas and print the parts in reverse, from the top of the tree down
python3 -c 'dn = "uid=akim,ou=People,dc=lab,dc=test"; print("\n".join(reversed(dn.split(","))))'
```

```text
dc=test
dc=lab
ou=People
uid=akim
```

Expected: four lines, starting with `dc=test` and ending with `uid=akim`. Read them top to bottom as a walk down the tree: the domain components, then the `People` branch, then Alex's own entry. Say in your notes which line is the entry's own name.

If it differs: `command not found` means you typed `python` instead of `python3`. A `SyntaxError` usually means a quote or bracket was lost; copy the line again. If `uid=akim` comes first, `reversed(` is missing.

**Part 2: See why filter input must be escaped.**

Purpose: watch the LDAP injection from finding 3 of the worked example happen in plain text, and see the RFC 4515 escape stop it.

Do: the first line builds the portal's filter the careless way, by pasting the typed user name between `(uid=` and `)`. Inside the Python text, `sys.argv[1]` means the first argument after the program, here `'*'`, the "user name" an attacker types.

**Linux**

```bash
# Build an LDAP filter by pasting the input * in as is: it becomes a wildcard
python3 -c 'import sys; print("(uid=" + sys.argv[1] + ")")' '*'
```

```text
(uid=*)
```

The second line builds the same filter, but first replaces each of the five special characters (`\`, `*`, `(`, `)` and NUL) with a backslash and its two-digit hexadecimal code, as RFC 4515 requires.

**Linux**

```bash
# Same, but escape the special characters \ * ( ) and NUL as \ plus two hex digits first
python3 -c 'import sys; print("(uid=" + "".join("\\%02x" % ord(c) if c in "\\*()\0" else c for c in sys.argv[1]) + ")")' '*'
```

```text
(uid=\2a)
```

Expected: the first line prints `(uid=*)`, a presence filter that matches every entry that has a uid, which means every user. The second prints `(uid=\2a)`, which matches only a user whose uid is literally a star. Then, on paper, write what each line would build if the attacker typed `jdoe)(uid=*` instead.

If it differs: if the first line prints a file name from your current folder in place of the star, the `*` lost its single quotes and the shell expanded it as a pattern; put `'*'` back. A `SyntaxError` means a character was lost in copying, most often a backslash in the second line.

**Part 3: Build a DN and filters (paper).**

Purpose: practice writing DNs and filters from a description, including AND, OR and a wildcard.

Do: for Alex Kim (`uid=akim`) in `ou=People` under `dc=lab,dc=test`: (a) write Alex's DN; (b) write a filter that finds all `person` entries whose `mail` attribute ends in `@lab.test`; (c) write a filter that matches the entry for `akim` or the entry for `jdoe`.

Expected: a DN with four comma-separated parts, most specific first; filters where each operator comes right after an opening parenthesis and each condition has its own parentheses.

If it differs: count your parentheses: every `(` needs a matching `)`. Re-read "Searching" for the operator order.

**Part 4: Review an SMB server (paper).**

Purpose: practice spotting risky SMB settings, ranking them and naming fixes, as in the worked example.

Do: Northstar's second office has this server. Name the server and the share in its UNC path. Then list every problem, rank them, and give one fix each. Finally, say whether you'd require signing, encryption or both for this share, and why.

> `nas.lab.test` is a storage box at 10.20.40.31. It allows SMBv1 and SMB 2. Ports 139 and 445 are open. The share `\\nas.lab.test\backups` holds nightly copies of the research share and allows guest read access. Port 445 is reachable only from the staff network, 10.20.30.0/24.

Expected: at least three ranked problems with a fix each, a signing and encryption choice with a reason, and one thing the setup does right.

If it differs: walk through the worked example's five steps again (port exposure, SMBv1, guest access, least privilege, signing and encryption) and check each against this box.

**Part 5: Spot the bind-order mistake (paper).**

Purpose: practice judging whether a bind protects the password.

Do: a helpdesk tool connects to `ldap://10.20.40.35:389`, sends its simple bind, and then issues StartTLS. Name the risk in one sentence and the fix in one sentence. Then say in one sentence what a domain controller in a new Windows Server 2025 Active Directory deployment would do with that bind.

Expected: a risk that names what crosses the network unencrypted and when, a fix that changes the order or the port, and a prediction about the domain controller.

If it differs: re-read "LDAP, LDAPS and StartTLS," especially what RFC 4513 says about the order of StartTLS and the bind.

**Part 6: Try your own Samba and OpenLDAP (optional, lab guest only).** If you've set up a Samba server and OpenLDAP yourself in your lab guest, run the two "Try this in your own lab later" commands against them. Record the commands and real output in your notes, and say whether anything was revealed without a password. If you only have WSL2, skip this part: Parts 1 to 5 practice every outcome of this lesson.

## Summary

- SMB shares files, folders and printers over TCP 445; ports 137 to 139 point to legacy NetBIOS settings.
- A UNC path names the server, the share and the file, and access needs both share permissions and file permissions.
- SMB signing detects tampering; SMB 3 encryption also hides contents in transit; neither protects files at rest.
- SMBv1 must be disabled. WannaCry spread in May 2017 through an SMBv1 flaw fixed two months earlier by MS17-010.
- Never expose port 445 to the internet, and remove guest access and null sessions.
- An LDAP directory stores entries with attributes in a tree, and each entry has a unique distinguished name.
- Binds can be anonymous, simple or SASL; a simple bind without TLS exposes the password, and an empty password must be rejected.
- Searches combine a base, a scope and a filter; use LDAPS on 636 or StartTLS on 389, and escape user input in filters.

### Key terms

- **Server Message Block (SMB):** The protocol Windows uses to share files, folders and printers across a network.
- **Samba:** Free software that provides an SMB server and client tools on Linux.
- **Share:** A folder an SMB server makes available over the network under a name.
- **Universal Naming Convention (UNC) path:** A path to a shared resource in the form `\\server\share\folder\file`.
- **Share permissions:** The SMB server's rules for who may connect to a share, checked in addition to file-system permissions.
- **SMBv1:** The original version of SMB, which lacks modern protections and should be disabled.
- **SMB signing:** A cryptographic check on each SMB message that shows whether it was changed in transit.
- **SMB encryption:** End-to-end encryption of SMB traffic, available from SMB 3.0, protecting data in transit.
- **Remote code execution:** A flaw that lets an attacker run their own code on another computer over the network.
- **Guest access:** Letting someone use an SMB share without an account.
- **Null session:** An SMB connection made with an empty user name and password.
- **Lightweight Directory Access Protocol (LDAP):** The standard protocol for searching and updating a directory.
- **Directory:** A database built for looking up people, groups, computers and their properties.
- **Entries:** The individual objects in a directory, such as one person or one group.
- **Attributes:** Named values stored in a directory entry, such as `cn`, `mail` or `uid`.
- **Directory information tree:** The tree in which a directory arranges its entries.
- **Organizational units:** Branches of a directory tree used to group entries, written `ou=`.
- **Distinguished name (DN):** An entry's full, unique path in the directory tree, most specific part first.
- **LDAP bind:** The LDAP operation in which a client says who it is.
- **Anonymous bind:** A bind with an empty name and password, treated as "nobody."
- **Simple bind:** A bind that sends a DN and a password.
- **SASL bind:** A bind that uses a named authentication mechanism, such as Kerberos, instead of a raw password.
- **Unauthenticated bind:** A bind with a DN and an empty password, which produces an anonymous session.
- **StartTLS:** Switching an LDAP connection on port 389 to TLS before sensitive data is sent.
- **LDAPS:** LDAP inside TLS from the start, on TCP port 636.
- **Search:** An LDAP request for entries, made of a base, a scope, a filter and the attributes to return.
- **Search base:** The DN where an LDAP search starts.
- **Search scope:** How far below the search base an LDAP search looks: base, one level or the whole subtree.
- **Filter:** The condition, written in parentheses, that an entry must match in an LDAP search.

## Check your answers

1. **The share is `finance`.** The user must pass the share permissions (may they connect to `finance` at all?) and the file-system permissions on the server (may they open `budget.xlsx`?). Both must allow it.
2. **Signing protects integrity:** the receiver can tell if a message was changed. Encryption adds **confidentiality** in transit: nobody on the path can read the contents (and it includes signing). **Neither protects files at rest** on the server's disk; that needs disk encryption.
3. **Any three of these:** apply the MS17-010 patch, disable SMBv1, block port 445 from the internet and from networks with no reason to reach it, and replace unsupported Windows versions. Each would have closed or narrowed the path WannaCry used.
4. **`cn=admins,ou=Groups,dc=lab,dc=test`.** The entry's own name comes first, then its organizational unit, then the domain components.
5. **"Internal" isn't the same as "safe."** A simple bind sends the password unencrypted, so anyone who can capture traffic on that network, such as an attacker on a compromised laptop, can read it. RFC 4513 says this mechanism isn't suitable without confidentiality protection. Fix: use LDAPS on port 636 or StartTLS before the bind.
6. **`(&(objectClass=person)(uid=akim))`** with **scope `sub`** (whole subtree) and base `ou=People,dc=lab,dc=test`. (Scope `one` also works if every person sits directly under `ou=People`, as in Northstar's tree.)

**Try it answers.**

Part 1: the four lines walk down the tree as `dc=test`, `dc=lab`, `ou=People`, `uid=akim`, and `uid=akim` is the entry's own name. Splitting at commas works for these simple DNs, but a real value can contain an escaped comma, so real tools use a proper DN parser.

Part 2: the careless line gives `(uid=*)`, which matches every user. The escaped line gives `(uid=\2a)`, which matches only a uid that really is a star. For `jdoe)(uid=*`, the careless line would build `(uid=jdoe)(uid=*)`, the attacker's own filter pieces, while the escaped line would build `(uid=jdoe\29\28uid=\2a)`, one harmless value.

Part 3:

1. **`uid=akim,ou=People,dc=lab,dc=test`.**
2. **`(&(objectClass=person)(mail=*@lab.test))`.** The `*` wildcard matches anything before `@lab.test`.
3. **`(|(uid=akim)(uid=jdoe))`.** `|` comes first, then each condition in its own parentheses.

Part 4: the server is `nas.lab.test` and the share is `backups`. Ranked:

1. **SMBv1 enabled.** It leaves the box open to SMBv1's flaws, including the class WannaCry used. Fix: disable SMBv1; anything that still needs it gets updated or replaced.
2. **Guest read access to `backups`.** Backups of the research share mean anyone on the staff network can read every research file without logging in. Fix: remove guest access and allow only the backup account and named administrators.
3. **Port 139 open.** It means legacy NetBIOS session support is still on. Fix: disable NetBIOS over TCP/IP if nothing needs it.

Require both signing and encryption for `backups`: it carries copies of unpublished research, so it needs integrity and confidentiality in transit, and requiring signing also ends guest access.

A strong answer also notes what's done *right*: port 445 is reachable only from the staff network, not the internet. Even so, ask whether all staff workstations need to reach the backup box at all; least privilege suggests only the backup server should.

Part 5: **Risk:** the order is wrong. The simple bind happens before StartTLS, so the account's password crosses the network in readable form on every connection, and encrypting what comes after doesn't help; RFC 4513 says a client that binds and uses StartTLS should do StartTLS first. **Fix:** issue StartTLS before the bind (and refuse to bind if it fails), or connect with `ldaps://` on port 636. **Windows Server 2025:** a new deployment enforces LDAP signing by default, and a domain controller enforcing it rejects simple binds over unencrypted connections, so the bind would fail.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.

- Microsoft, [Security Bulletin MS17-010: Security Update for Microsoft Windows SMB Server (4013389)](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010) (March 14, 2017): Critical rating, SMBv1, remote code execution.
- UK National Audit Office, [Investigation: WannaCry cyber attack and the NHS](https://www.nao.org.uk/reports/investigation-wannacry-cyber-attack-and-the-nhs/) (October 2017): date, affected organizations, canceled appointments, cause and prevention.
- Microsoft Learn, [How to detect, enable and disable SMBv1, SMBv2, and SMBv3 in Windows](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3): SMBv1 risks and default installation status, accessed October 30, 2026.
- Microsoft Learn, [SMB security enhancements](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security): SMB encryption, signing algorithms and SMB 3.1.1, accessed October 30, 2026.
- Microsoft Learn, [Control SMB signing behavior](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing): default signing requirements in Windows 11 24H2 and Windows Server 2025, and why required signing disables guest access, accessed November 12, 2026.
- Microsoft Learn, [SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening): earlier signing defaults for SYSVOL and NETLOGON, and guest connections refused by default in Windows 11 Pro, accessed November 12, 2026.
- Microsoft Learn, [LDAP signing overview for Active Directory Domain Services](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing): Windows Server 2025 requires LDAP signing by default for new deployments and rejects simple binds over unencrypted connections when enforced, accessed November 12, 2026.
- Microsoft Open Specifications, [MS-SMB2: Server Message Block (SMB) Protocol Versions 2 and 3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5606ad47-5ee0-437a-817e-70c366052962).
- IETF, [RFC 4511: LDAP: The Protocol](https://www.rfc-editor.org/rfc/rfc4511.html) (June 2006): bind and search operations, scopes.
- IETF, [RFC 4513: LDAP: Authentication Methods and Security Mechanisms](https://www.rfc-editor.org/rfc/rfc4513.html) (June 2006): anonymous, unauthenticated and name/password mechanisms of the simple bind, servers refusing unauthenticated binds by default, StartTLS before bind.
- IETF, [RFC 4515: LDAP: String Representation of Search Filters](https://www.rfc-editor.org/rfc/rfc4515.html) (June 2006): filter syntax, presence filters and the five characters that must be escaped.
- IANA, [Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml): microsoft-ds 445, netbios-ns/dgm/ssn 137 to 139, ldap 389, ldaps 636.
- Further reading: [Samba documentation](https://www.samba.org/samba/docs/) and the [OpenLDAP Administrator's Guide](https://www.openldap.org/doc/admin26/), for building both services in your own lab.

---

Previous: [Remote access: SSH and RDP](05-04_ssh-and-rdp.md) (Lesson 5.4)

[Module 5 overview](00_Module_overview.md)

Next: [Email protocols](05-06_email-protocols.md) (Lesson 5.6)
