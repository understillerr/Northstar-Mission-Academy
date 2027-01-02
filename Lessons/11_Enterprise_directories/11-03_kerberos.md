# Lesson 11.3: Kerberos and NTLM

Module 11: Enterprise directories · about 120 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

Every time someone at Northstar opens a file share, a database or an intranet page, Windows proves who they are without asking for their password again. Two protocols do that: Kerberos, the modern default, and NTLM, the older fallback. In June 2024 Microsoft formally deprecated every version of NTLM and told administrators to move to Negotiate, which tries Kerberos first. In 2026 it moved domain controllers' default away from the old RC4 cipher. Both changes answer attacks built into how these protocols work: hashes that work as passwords, tickets cracked offline, and authentication relayed to another server.

You can't detect or prevent those attacks, which [Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7) covers, without knowing the normal flow they abuse. This lesson builds that picture: Kerberos tickets and what they depend on, NTLM's challenge-response and why its stored hash is as good as a password, and how a bad name quietly pushes a network back onto NTLM.

## Before you start

This lesson builds on these:

- DNS names, zones and resolvers, from [DNS](../05_Core_network_services/05-01_dns.md) (Lesson 5.1). Kerberos finds domain controllers through DNS and names every service with a DNS host name.
- NTP, clock offset and why computers need a shared time, from [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2). Kerberos rejects messages whose timestamps are too far off.
- Domains, domain controllers, groups and SIDs, from [Active Directory structure](11-01_active-directory.md) (Lesson 11.1). Tickets carry the user's group SIDs.
- Hash functions and HMAC from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1), symmetric encryption from [Symmetric and asymmetric encryption](../09_Cryptography_and_PKI/09-02_encryption.md) (Lesson 9.2), and slow salted password hashing from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3).
- SMB signing, from [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5), which comes back as a defense against relay.
- A terminal: your WSL2 Ubuntu 24.04 terminal from Module 1 ([Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7)), or the Ubuntu lab guest. Run the blocks in order in one terminal; the first creates and enters `~/m11lab/kerberos`, and later ones create every script they run. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, cryptography 41.0.7, OpenSSL 3.0.13) in November 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5): SMB is the protocol Windows uses to share files over a network. SMB signing attaches a cryptographic check to each message, so the receiver can tell whether anyone changed it on the way.
- [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1): A hash function turns any input into a fixed-length value that can't be turned back; the same input always gives the same value. An HMAC is a hash made with a secret key, so only key holders can compute it.
- [Symmetric and asymmetric encryption](../09_Cryptography_and_PKI/09-02_encryption.md) (Lesson 9.2): In symmetric encryption, the same key encrypts and decrypts. So only someone who holds the key that sealed a ticket can open that ticket.
- [Active Directory structure](11-01_active-directory.md) (Lesson 11.1): An Active Directory domain is a set of users, computers and groups that share one directory database. A domain controller is a server that holds that database and handles logons. Every user and group has a SID, its unique ID.

## What you'll be able to do

- Trace a Kerberos logon through the AS, TGS and AP exchanges and say what each party can and can't decrypt.
- Explain why Kerberos needs working DNS and synchronized clocks, and predict the error when either fails.
- Explain how NTLM challenge-response works, why the NT hash is password-equivalent, and what NTLM relay is.
- Predict when Negotiate falls back from Kerberos to NTLM, from SPNs, names and policy.
- Name the commands that show tickets, SPNs and time on a real domain member.

## DNS, time and Kerberos

### The problem

A user logs on once in the morning and then reaches a dozen services all day. Sending the password to each of them would spread it to every server, where any compromised one could steal it. The network needs one trusted server to vouch for the user to every other service, without the password crossing the network and without each service calling home on every request.

### Kerberos in one picture

**Kerberos** is a ticket-based authentication protocol, defined in RFC 4120, that Active Directory has used as its default since Windows 2000. Its trusted third party is the **Key Distribution Center (KDC)**, a service that runs on every domain controller. A Kerberos domain is called a **Kerberos realm**; Northstar's realm is `AD.LAB.TEST`, the domain's DNS name in capitals.

The KDC knows a long-term key for every account, derived from that account's password. For modern AES encryption, RFC 3962 derives the key with PBKDF2, a standard slow salted password hash of the kind in [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3), run over the password 4096 times by default with a salt made from the realm and the account name. With that, Kerberos works in three exchanges:

1. **AS exchange (Authentication Service).** At logon the client sends the KDC a timestamp encrypted with the user's key. This is **Kerberos pre-authentication**: decrypting it proves the client knows the password, and the password never travels. The KDC replies with a **ticket-granting ticket (TGT)**, a ticket encrypted with the key of a special account named **krbtgt**, plus a fresh session key encrypted with the user's key.
2. **TGS exchange (Ticket-Granting Service).** To reach a service, the client sends the TGT back to the KDC with a request naming the service. The KDC opens the TGT with the krbtgt key, trusts what's inside, and issues a **service ticket** for that service, encrypted with the service account's key.
3. **AP exchange (Application).** The client presents the service ticket to the service. The service decrypts it with its own key, reads who the user is and what groups they're in, and decides. It never contacts the KDC.

Services are named by a **service principal name (SPN)**, such as `MSSQLSvc/sql01.ad.lab.test:1433` or `cifs/fs01.ad.lab.test`: a service class, a host name and optionally a port, registered on the account that runs the service. The KDC uses the SPN to find which account's key to encrypt the service ticket with.

Every TGS and AP request also carries a **Kerberos authenticator**: the client's name and the current time, encrypted with the ticket's session key. (The AS request has no ticket yet, so the encrypted pre-authentication timestamp plays that part.) The authenticator proves the client holds the session key, not just a copied ticket. Its timestamp lets the receiver reject old messages, and a service keeps a replay cache, a list of the authenticators it has recently accepted, to reject an exact repeat.

The **krbtgt account**'s key seals every TGT in the domain. Anyone who learns it can make TGTs the KDC will believe, for any user and any group: a crown jewel you'll meet again in [Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7).

### Why time and DNS matter

Kerberos relies on timestamps to stop replays: if a message's time is too far from the receiver's clock, it's rejected. Microsoft's default for the "Maximum tolerance for computer clock synchronization" policy is 5 minutes. Beyond that, the domain controller refuses the request with a skew error, the same "clocks must agree" lesson as NTP in [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2). The error carries the controller's own time. Windows clients normally use that time and ask again, so a sign-in or a share often still works. Don't count on it: replication between domain controllers can fail, and so can some other vendors' software, appliances, and a computer whose clock is ahead by more than a ticket's 10 hours. The **clock skew** is the difference between two computers' clocks as Kerberos sees it. Domain members keep it small by syncing time from domain controllers. Those sync up the domain hierarchy to one domain controller in the forest root domain, the one holding the PDC emulator role. It's the forest's best time source, and it should take its own time from a reliable external source.

DNS matters twice. Clients find domain controllers by looking up DNS **SRV record**s, which list the host and port that offers a named service: for example `_ldap._tcp.dc._msdcs.ad.lab.test` for "domain controllers of ad.lab.test" and `_kerberos._tcp.ad.lab.test` for KDCs. And SPNs contain host names, so the name a user types has to match a registered SPN. A broken DNS zone means nobody can get tickets.

The picture shows the three exchanges the teaching KDC below runs, and which key seals each ticket.

![The three Kerberos exchanges. Jordan proves the password to the KDC and gets a TGT sealed with the krbtgt key. Jordan shows the TGT to the KDC and gets a service ticket sealed with svc-sql's key. Jordan presents the service ticket to the SQL service, which opens it with its own key. Jordan can't open either ticket.](assets/11-03-kerberos-exchange.svg)

### Worked example: a teaching KDC

There's no domain controller in the course lab, so this example uses `kdc.py`, a **teaching model** of the three exchanges. It derives keys with PBKDF2 like the first step of RFC 3962 and seals tickets with AES-256-GCM instead of Kerberos' real cipher. The shape is right; the bytes wouldn't interoperate with a real KDC.

First, make the lesson folder and check that the key derivation is the standard one. RFC 3962's appendix gives test vectors for the password `password` and salt `ATHENA.MIT.EDUraeburn`:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m11lab/kerberos && cd ~/m11lab/kerberos
# PBKDF2-HMAC-SHA1 of the RFC 3962 test password and salt, 1 iteration, 16 bytes, as hex
python3 -c "import hashlib; print(hashlib.pbkdf2_hmac('sha1', b'password', b'ATHENA.MIT.EDUraeburn', 1, 16).hex())"
# The same with 1200 iterations (compare with the RFC's test vectors)
python3 -c "import hashlib; print(hashlib.pbkdf2_hmac('sha1', b'password', b'ATHENA.MIT.EDUraeburn', 1200, 16).hex())"
```

```text
cdedb5281bb2f801565a1122b2563515
5c08eb61fdf71e4e4ec3cf6ba1f5512b
```

Both match the "128-bit PBKDF2 output" lines of RFC 3962 Appendix B for 1 and 1200 iterations. The appendix also lists the final AES keys, made by Kerberos' extra derivation step; those differ, so compare with the PBKDF2 lines. The salt is the realm plus the principal name, so two accounts with the same password still get different keys.

The model seals tickets with AES-GCM from Python's `cryptography` package. Check that it's installed:

**Linux**

```bash
# Check the Python cryptography library is installed and print its version
python3 -c "import cryptography; print(cryptography.__version__)"
```

```text
41.0.7
```

A version number means you're set; any recent version has AES-GCM. If you see `ModuleNotFoundError` instead, install the package. This command changes the system and is for WSL2 or the lab guest only:

**Linux**
```
# Install Python's cryptography package
sudo apt install python3-cryptography
```

If you can't install it, still create the scripts, but `kdc.py` won't run: read its captured output below instead. This block creates `kdc.py`:

**Linux**

```bash
# Write kdc.py: a teaching model of the three Kerberos exchanges (AS, TGS, AP) with PBKDF2 keys and AES-GCM sealed tickets
cat > kdc.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of the Kerberos exchanges (RFC 4120), not a real KDC.
Long-term keys come from PBKDF2-HMAC-SHA1(password, REALM+name, 4096), the
first step of RFC 3962's AES string-to-key (real Kerberos adds one more
derivation step). Tickets are sealed with AES-256-GCM instead of Kerberos'
AES-CTS-HMAC-SHA1, so the shape is right but the bytes are not interoperable.
All passwords are lab values."""
import hashlib, json, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

REALM, SKEW = "AD.LAB.TEST", 300                     # 5-minute tolerance, the Windows default
def key(name, pw): return hashlib.pbkdf2_hmac("sha1", pw.encode(), (REALM + name).encode(), 4096, 32)
def seal(k, obj):
    n = os.urandom(12); return n + AESGCM(k).encrypt(n, json.dumps(obj).encode(), None)
def unseal(k, blob): return json.loads(AESGCM(k).decrypt(blob[:12], blob[12:], None))

ACCOUNTS = {"jlee": key("jlee", "Lab-Passw0rd-jlee"), "svc-sql": key("svc-sql", "Lab-Svc-Sql-2019"),
            "krbtgt": os.urandom(32)}                                # krbtgt: random, only the KDC knows it
SPNS = {"MSSQLSvc/sql01.ad.lab.test:1433": "svc-sql"}
GROUPS = {"jlee": ["Domain Users", "GG-Analysts"]}

class KDC:
    def __init__(self, now): self.now = now
    def as_req(self, user, preauth):                  # AS exchange: prove the password, get a TGT
        try: ts = unseal(ACCOUNTS[user], preauth)["ts"]
        except InvalidTag: return "KDC_ERR_PREAUTH_FAILED"
        if abs(ts - self.now) > SKEW: return "KRB_AP_ERR_SKEW"
        sk = os.urandom(32).hex()
        tgt = seal(ACCOUNTS["krbtgt"], {"user": user, "groups": GROUPS[user], "sk": sk, "end": self.now + 36000})
        return tgt, seal(ACCOUNTS[user], {"sk": sk})
    def tgs_req(self, tgt, auth, spn):                # TGS exchange: trade the TGT for a service ticket
        t = unseal(ACCOUNTS["krbtgt"], tgt); a = unseal(bytes.fromhex(t["sk"]), auth)
        if abs(a["ts"] - self.now) > SKEW: return "KRB_AP_ERR_SKEW"
        if spn not in SPNS: return "KDC_ERR_S_PRINCIPAL_UNKNOWN"
        sk2 = os.urandom(32).hex()
        st = seal(ACCOUNTS[SPNS[spn]], {"user": t["user"], "groups": t["groups"], "sk": sk2, "end": t["end"]})
        return st, seal(bytes.fromhex(t["sk"]), {"sk": sk2})

class Service:                                        # AP exchange: the service checks the ticket itself
    def __init__(self, name, now): self.key, self.now, self.seen = ACCOUNTS[name], now, set()
    def ap_req(self, st, auth):
        t = unseal(self.key, st); a = unseal(bytes.fromhex(t["sk"]), auth)
        if abs(a["ts"] - self.now) > SKEW: return "KRB_AP_ERR_SKEW"
        if auth in self.seen: return "KRB_AP_ERR_REPEAT"
        self.seen.add(auth); return f"accepted {t['user']} groups={t['groups']}"

if __name__ == "__main__":
    now = 1793400000; kdc = KDC(now); sql = Service("svc-sql", now)
    kj = key("jlee", "Lab-Passw0rd-jlee")
    tgt, rep = kdc.as_req("jlee", seal(kj, {"ts": now}))
    sk = bytes.fromhex(unseal(kj, rep)["sk"])
    print("1 AS : jlee got a TGT of", len(tgt), "bytes and a session key they can read")
    try: unseal(kj, tgt)
    except InvalidTag: print("       jlee cannot open their own TGT (sealed with the krbtgt key)")
    spn = "MSSQLSvc/sql01.ad.lab.test:1433"
    st, rep2 = kdc.tgs_req(tgt, seal(sk, {"user": "jlee", "ts": now}), spn)
    sk2 = bytes.fromhex(unseal(sk, rep2)["sk"])
    print("2 TGS: service ticket for", spn, "sealed with svc-sql's key")
    auth = seal(sk2, {"user": "jlee", "ts": now})
    print("3 AP :", sql.ap_req(st, auth))
    print("--- failure cases ---")
    print("replayed authenticator   ->", sql.ap_req(st, auth))
    print("client clock 7 min fast  ->", kdc.as_req("jlee", seal(kj, {"ts": now + 420})))
    print("wrong password           ->", kdc.as_req("jlee", seal(key("jlee", "guess"), {"ts": now})))
    print("SPN not registered       ->", kdc.tgs_req(tgt, seal(sk, {"user": "jlee", "ts": now}), "MSSQLSvc/10.20.40.21:1433"))
PY
```

A few Python pieces in it are new. `class KDC:` defines a class ([Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1)); `__init__` is the method Python runs when you create an instance such as `KDC(now)`, and `self` is that instance, so `self.now` is the time this KDC believes it is. `os.urandom(32)` returns 32 random bytes from the operating system's CSPRNG. `seal` turns a dictionary into JSON text with `json.dumps`, encrypts it with AES-GCM under a random 12-byte nonce (`None` means no associated data) and puts the nonce in front; `unseal` reverses that, and AES-GCM raises the `InvalidTag` exception if the key is wrong or a byte was changed. `try:` runs a line and `except InvalidTag:` catches that exception instead of crashing. `.hex()` turns bytes into hex text and `bytes.fromhex()` turns it back, and `abs()` gives the size of a difference whether the clock is fast or slow. The block under `if __name__ == "__main__":` runs only when you start the file with `python3 kdc.py`, not when another script imports it.

Now run the model:

**Linux**

```bash
# Run the Kerberos model
python3 kdc.py
```

```text
1 AS : jlee got a TGT of 180 bytes and a session key they can read
       jlee cannot open their own TGT (sealed with the krbtgt key)
2 TGS: service ticket for MSSQLSvc/sql01.ad.lab.test:1433 sealed with svc-sql's key
3 AP : accepted jlee groups=['Domain Users', 'GG-Analysts']
--- failure cases ---
replayed authenticator   -> KRB_AP_ERR_REPEAT
client clock 7 min fast  -> KRB_AP_ERR_SKEW
wrong password           -> KDC_ERR_PREAUTH_FAILED
SPN not registered       -> KDC_ERR_S_PRINCIPAL_UNKNOWN
```

Line by line:

- **Step 1.** Jordan Lee's (`jlee`) pre-authentication timestamp decrypted correctly, so the KDC issued a TGT. Jordan can read the session key (sealed with their key) but not the TGT: only the KDC holds the krbtgt key.
- **Step 2.** The TGS used the SPN to find `svc-sql` and sealed the service ticket with svc-sql's password-derived key. The KDC didn't ask whether Jordan may use SQL: any user with a TGT gets a service ticket for any SPN, and the service decides access.
- **Step 3.** The SQL service opened the ticket with its own key and read Jordan's groups straight from it, without talking to the KDC. In real AD the groups travel as SIDs in a signed structure inside the ticket called the Privilege Attribute Certificate (PAC, specified in MS-PAC); the model uses a plain list of names.
- **Failures.** The service's replay cache caught the repeated authenticator. A clock 7 minutes fast exceeded the 5-minute tolerance. A wrong password failed pre-authentication. An SPN written with an IP address didn't exist, so no account's key could seal a ticket. A real KDC uses the same error names (RFC 4120 section 7.5.9). The model also skips checks a real KDC and service make, so don't copy its rules: it never compares a ticket's `end` time with the clock, so its tickets never expire, and it doesn't check that the name in an authenticator matches the name in the ticket.

On a real domain member you'd see the cached tickets with:

**Windows PowerShell**

```powershell
# On a domain-joined Windows machine: list your cached Kerberos tickets
klist
# Show your ticket-granting ticket
klist tgt
```

`klist` lists each ticket with its SPN, encryption type and start, end and renew times. Microsoft's default Kerberos policy gives a user ticket a 10-hour lifetime, renewable for 7 days. On a Windows 11 PC that isn't joined to a domain, it shows this:

```
Current LogonId is 0:0x186532

Cached Tickets: (0)
```

With no domain there's no KDC, so no tickets. A domain member shows a `krbtgt/AD.LAB.TEST` TGT and one service ticket per service used.

### Check your understanding

1. A classmate asks why Jordan can't just edit their own TGT to add Domain Admins to the group list. Explain what stops it.
2. A laptop has been off the network for weeks and its clock is now 9 minutes slow. Jordan can log on to it with cached credentials (Windows keeps a verifier of their last successful domain logon so they can sign in offline). It opens shares with another vendor's software, which doesn't correct for a wrong clock, and no share opens. Explain using what you learned.
3. In the model, the KDC issued Jordan a service ticket for SQL without checking whether they're allowed to use it. Where does the "is Jordan allowed?" decision actually happen?

## NTLM and legacy dependence

### The problem

Kerberos needs a KDC, DNS names and SPNs. Plenty of real connections lack one: a share opened by IP address, a workgroup machine, a 1990s application, a device that doesn't speak Kerberos. Windows kept an older protocol for those cases, and as an ever-present fallback it never quite goes away.

### How NTLM works

**NTLM** (NT LAN Manager) is Microsoft's older challenge-response authentication protocol, documented as MS-NLMP. It has no tickets. Each time a client authenticates, the server sends a random challenge, the client computes a response from the user's password-derived key, and the server checks it, usually through a domain controller.

The password-derived key is the **NT hash**: the MD4 hash of the password encoded as UTF-16LE (UTF-16, little-endian). It has no salt and no iterations, so equal passwords always give equal hashes, and it's very fast to compute. The domain controller stores it for every account.

In **NTLM challenge-response** (the NTLMv2 version, which modern Windows uses), the client first computes a per-user key, an HMAC-MD5 of the user and domain names keyed with the NT hash, then an HMAC-MD5 of the server's challenge and a client nonce keyed with that. The server or domain controller does the same calculation with its stored NT hash and compares.

### Worked example: the hash is the password

OpenSSL 3 moved MD4 into its legacy provider, which isn't loaded by default, so Python's `hashlib.new("md4")` fails. To see how the NT hash is made, `md4.py` implements MD4 in plain Python and checks itself against three of the seven test vectors published in RFC 1320 (Try it adds a longer one). This block creates it:

**Linux**

```bash
# Write md4.py: MD4 in pure Python and nt_hash(), the NT hash (MD4 of the UTF-16LE password)
cat > md4.py <<'PY'
"""Teaching MD4 (RFC 1320) in pure Python. OpenSSL 3 moved MD4 into its legacy
provider, which isn't loaded by default, so Python's hashlib.new("md4") fails.
NTLM's NT hash is still MD4, so we build it to see how the hash is made.
Never use MD4 for anything new: it is completely broken."""
import struct

def md4(msg: bytes) -> bytes:
    F = lambda x, y, z: (x & y) | (~x & z)
    G = lambda x, y, z: (x & y) | (x & z) | (y & z)
    H = lambda x, y, z: x ^ y ^ z
    rol = lambda v, s: ((v << s) | (v >> (32 - s))) & 0xFFFFFFFF
    ml = len(msg) * 8
    msg += b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack("<Q", ml)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for i in range(0, len(msg), 64):
        X = struct.unpack("<16I", msg[i:i + 64]); aa, bb, cc, dd = a, b, c, d
        for k in range(16):
            s = (3, 7, 11, 19)[k % 4]
            a = rol((a + F(b, c, d) + X[k]) & 0xFFFFFFFF, s); a, b, c, d = d, a, b, c
        for k in range(16):
            s = (3, 5, 9, 13)[k % 4]; j = (k % 4) * 4 + k // 4
            a = rol((a + G(b, c, d) + X[j] + 0x5A827999) & 0xFFFFFFFF, s); a, b, c, d = d, a, b, c
        for k in range(16):
            s = (3, 9, 11, 15)[k % 4]; j = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[k]
            a = rol((a + H(b, c, d) + X[j] + 0x6ED9EBA1) & 0xFFFFFFFF, s); a, b, c, d = d, a, b, c
        a, b, c, d = [(x + y) & 0xFFFFFFFF for x, y in zip((a, b, c, d), (aa, bb, cc, dd))]
    return struct.pack("<4I", a, b, c, d)

def nt_hash(password: str) -> bytes:
    return md4(password.encode("utf-16-le"))

if __name__ == "__main__":
    for m, want in ((b"", "31d6cfe0d16ae931b73c59d7e0c089c0"), (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
                    (b"message digest", "d9130a8164549fe818874806e1c7014b")):
        print(f"RFC 1320 MD4({m.decode()!r:18}) = {md4(m).hex()} {'ok' if md4(m).hex() == want else 'MISMATCH'}")
PY
```

You don't need to follow every MD4 step, but a few pieces recur in hashing code. `lambda x, y, z: ...` is a one-line function without a name. MD4 works on 32-bit words, so each sum is masked with `& 0xFFFFFFFF` to keep only the low 32 bits, and `rol` rotates a word left by `s` bits: bits pushed off the top come back in at the bottom. `struct.pack("<Q", ml)` writes the message length in bits as 8 bytes, and `struct.unpack("<16I", ...)` reads a 64-byte block as sixteen 4-byte integers; `<` means little-endian ([How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1)). `nt_hash` encodes the password with `.encode("utf-16-le")`, two bytes per character, low byte first, before hashing. In the self-test, `{m.decode()!r:18}` prints the message in quotes (`!r`) padded to 18 characters. The self-test sits under `if __name__ == "__main__":`, so `from md4 import nt_hash` below imports the function without running it.

Run the self-test, then compute the NT hash of `Password`:

**Linux**

```bash
# Run its self-test
python3 md4.py
# Print the NT hash of the password Password
python3 -c "from md4 import nt_hash; print(nt_hash('Password').hex())"
```

```text
RFC 1320 MD4(''                ) = 31d6cfe0d16ae931b73c59d7e0c089c0 ok
RFC 1320 MD4('abc'             ) = a448017aaf21d8525fc10ae87aa6729d ok
RFC 1320 MD4('message digest'  ) = d9130a8164549fe818874806e1c7014b ok
a4f49c406510bdcab6824ee7c30fd852
```

All three vectors match, and the NT hash of `Password` matches the value in Microsoft's MS-NLMP test data. A real tool can check it too. OpenSSL still ships MD4 in its legacy provider, so you can load that provider for one command and hash the same password as UTF-16LE:

**Linux**

```bash
# Cross-check with OpenSSL: convert Password to UTF-16LE (iconv) and hash it with MD4 from the legacy provider
printf 'Password' | iconv -f ASCII -t UTF-16LE | openssl dgst -md4 -provider legacy -provider default
```

```text
MD4(stdin)= a4f49c406510bdcab6824ee7c30fd852
```

`printf 'Password'` prints the text with no newline (`echo` would add one, which would change the hash), `iconv -f ASCII -t UTF-16LE` converts it from ASCII to UTF-16LE, and `openssl dgst -md4` hashes what arrives on standard input. `-provider legacy` loads the provider that holds MD4, and `-provider default` keeps the normal one loaded too, because naming any provider replaces the default list. The hex after `MD4(stdin)=` is the same as `md4.py`'s last line, so the teaching code and OpenSSL agree.

Now the important part. This block creates `ntlm.py`, a simplified NTLMv2 exchange for Jordan with a fixed challenge (real NTLMv2 also packs a timestamp and target information into the client blob, and sends that blob after the 16-byte HMAC, which is all the model returns). In the code, `hmac.new(key, message, hashlib.md5).digest()` computes HMAC-MD5 and returns the raw bytes. `ntowf_v2` keys it with the NT hash over the upper-cased user name plus the domain, and `response` keys a second HMAC with that result over the challenge plus the client blob. `hmac.compare_digest` is the constant-time comparison from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1), and `{who:9}` pads the label to 9 characters:

**Linux**

```bash
# Write ntlm.py: a simplified NTLMv2 challenge and response built on the NT hash
cat > ntlm.py <<'PY'
#!/usr/bin/env python3
"""A simplified NTLMv2 challenge-response (MS-NLMP), for teaching.
Real NTLMv2 blobs also carry target info; the key derivation is the real one."""
import hmac, hashlib, os
from md4 import nt_hash

def ntowf_v2(nthash, user, domain):
    return hmac.new(nthash, (user.upper() + domain).encode("utf-16-le"), hashlib.md5).digest()
def response(nthash, user, domain, server_challenge, client_blob):
    return hmac.new(ntowf_v2(nthash, user, domain), server_challenge + client_blob, hashlib.md5).digest()

stored = nt_hash("Lab-Passw0rd-jlee")                     # what the DC keeps for jlee
print("DC stores jlee's NT hash:", stored.hex(), "(unsalted MD4 of the password)")
challenge = bytes.fromhex("0123456789abcdef")              # fixed for a repeatable demo
blob = bytes.fromhex("aabbccddeeff0011")                   # client nonce (+ timestamp in real NTLMv2)
from_password = response(nt_hash("Lab-Passw0rd-jlee"), "jlee", "NORTHSTAR", challenge, blob)
print("client answer (typed password):", from_password.hex())
from_hash_only = response(stored, "jlee", "NORTHSTAR", challenge, blob)
print("answer from the hash alone    :", from_hash_only.hex())
expected = response(stored, "jlee", "NORTHSTAR", challenge, blob)
for who, ans in (("password", from_password), ("hash only", from_hash_only)):
    print(f"DC verdict ({who:9}):", "valid" if hmac.compare_digest(ans, expected) else "invalid")
PY
```

Run it:

**Linux**

```bash
# Run it
python3 ntlm.py
```

```text
DC stores jlee's NT hash: ea81730375a4498000b46f667afdaa31 (unsalted MD4 of the password)
client answer (typed password): 80fdf2556ce1f8ee7ad617e9a5a0926a
answer from the hash alone    : 80fdf2556ce1f8ee7ad617e9a5a0926a
DC verdict (password ): valid
DC verdict (hash only): valid
```

The response from the typed password and the response from the stored hash alone are byte-for-byte identical, and the domain controller accepts both. NTLM never needs the password, only the NT hash. Anyone who steals an NT hash, from memory or from the directory, can authenticate as that user without cracking it. That is the root of pass-the-hash, covered in [Attacking and defending Active Directory](11-07_ad-attacks.md) (Lesson 11.7).

### Relay and why Microsoft is retiring NTLM

NTLM has a second weakness: nothing ties the response to the server the client meant to reach. In **NTLM relay**, an attacker who can get a client to authenticate to them passes the server's challenge to the client and the client's response to a different server, and logs on there as the victim. Defenses bind authentication to the connection: SMB signing (from [File sharing and directory protocols](../05_Core_network_services/05-05_smb-and-ldap.md) (Lesson 5.5)), LDAP signing, channel binding (which ties the authentication to the TLS connection it arrived in, so it can't be reused inside another one), and Extended Protection for Authentication, Microsoft's name for channel binding on web servers. The cleanest defense is not using NTLM.

That's Microsoft's direction. Its deprecated-features list says all versions of NTLM, including LANMAN (LAN Manager, NTLM's even older predecessor), NTLMv1 and NTLMv2, are deprecated and no longer under active development, and that applications should call Negotiate instead.

NTLMv1 was removed in Windows 11 version 24H2 and Windows Server 2025, though single sign-on to Wi-Fi, wired and VPN networks that use MS-CHAPv2 kept reusing NTLMv1-derived credentials until the October 13, 2026 update blocked that by default on devices without Credential Guard (users who type their credentials can still sign in). NTLMv2 still works, so the practical first step for a defender is the Group Policy setting *Network security: Restrict NTLM: Audit NTLM authentication in this domain*, which logs who still uses it before anything is blocked.

Microsoft's published plan to turn NTLM off has three phases: enhanced NTLM auditing, available now; new Kerberos features for cases that fall back to NTLM today (named IAKerb and Local KDC) for Windows Server 2025 and Windows 11 version 24H2 and later, in the second half of 2026; and NTLM disabled by default in the next Windows Server release and its matching Windows client.

### Check your understanding

4. Two Northstar users happen to choose the same password. What do their stored NT hashes look like, and why does that matter?
5. A manager thinks stealing Jordan's NT hash is less serious than stealing the password. Explain why it gives the same NTLM access.
6. Explain to a colleague how SMB signing defeats an NTLM relay to a file server.

## Kerberos and dependencies

### The problem

Windows rarely tells a user "Kerberos failed." It uses **Negotiate**, a security package that tries Kerberos and silently falls back to NTLM when Kerberos can't be used. That keeps things working and hides problems: a domain can believe it runs on Kerberos while many logons are quietly NTLM. To fix that, you need to know exactly what Kerberos depends on.

### What Kerberos needs to work

- **A reachable KDC, found through DNS.** The **DC locator** is the Windows process that finds a domain controller by querying DNS SRV records for the domain and site, then pinging the candidates. Missing SRV records or the wrong DNS server mean no KDC to ask.
- **A name with exactly one SPN.** The client builds the SPN from the name it was given. If the user typed an IP address, by default there's no SPN to request: Windows tries Kerberos for an IP address only if each client has the `TryIPSPN` registry value set and someone registered an IP-address SPN by hand, which Microsoft suggests only when a DNS name is impossible. If no account has the SPN, the KDC can't seal a ticket. If two accounts have the same SPN, the KDC can't know which key to use and refuses.
- **Clocks within tolerance.** Over 5 minutes of skew by default, the KDC answers with an error. Windows clients usually correct for it; other software may fail.
- **A shared encryption type.** Each ticket is encrypted with a **Kerberos encryption type** that the client, the KDC and the service account all support: AES256 and AES128 with HMAC-SHA1 today, and the legacy RC4-HMAC, whose key is simply the NT hash.

    Microsoft has moved domain controllers off RC4 in phases (KB5073381, CVE-2026-20833).

    - Updates from January 13, 2026 added audit events (KDCSVC 201 to 209 in the System log) that warn about RC4 dependencies.
    - Updates from April 14, 2026 made AES the only default a domain controller assumes for accounts with no explicit setting (`DefaultDomainSupportedEncTypes` 0x18), with a registry value to roll back.
    - Updates from July 2026 removed that rollback and turned enforcement on for all domain controllers, so as of November 2026 any domain controller with July 2026 or later updates is in the enforcement phase.

    Windows Server 2025 domain controllers don't issue RC4 TGTs at all. An account or device that still needs RC4 must be fixed, or, as a recorded exception, have RC4 allowed for that one account in its `msDS-SupportedEncryptionTypes` attribute (Microsoft recommends `0x24`, RC4 tickets with AES session keys). Microsoft's last resort is the opposite scope: putting RC4 back in `DefaultDomainSupportedEncTypes` on every domain controller, which leaves every account in the domain exposed to the vulnerability.

### Worked example: when does Negotiate fall back?

`negotiate.py` is a teaching model of Negotiate's choice for four connections Northstar staff make. It has a small table of registered SPNs: the file server's computer account `fs01$` holds `cifs/fs01.ad.lab.test`, and someone has registered `http/intranet.ad.lab.test` on two accounts. In the code, a string written `r"..."` is a raw string, so each backslash is a real backslash: `r"\\fs01.ad.lab.test\research"` is the UNC path exactly as you'd type it. `target.split("\\")[2]` splits the path at each backslash and takes the third piece, the host name (the first two pieces are empty), and a URL is split at `/` the same way. `isdigit()` is true only if every character is a digit, so removing the dots first tests for an IPv4 address (the model ignores IPv6). `ntlm_allowed=True` gives that parameter a default value, and `{target:34}` pads the target to 34 characters. This block creates it:

**Linux**

```bash
# Write negotiate.py: a teaching model of whether Windows Negotiate picks Kerberos or falls back to NTLM, and why
cat > negotiate.py <<'PY'
#!/usr/bin/env python3
"""A teaching model of what Windows Negotiate picks for a connection, and why.
Negotiate tries Kerberos and falls back to NTLM when Kerberos can't be used."""
SPNS = {"cifs/fs01.ad.lab.test": ["fs01$"], "http/intranet.ad.lab.test": ["svc-web", "svc-web-old"]}
def negotiate(target, ntlm_allowed=True):
    host = target.split("\\")[2] if target.startswith("\\\\") else target.split("/")[2]
    svc = "cifs" if target.startswith("\\\\") else "http"
    if host.replace(".", "").isdigit():
        why = "target is an IP address, so there is no SPN to ask the KDC for"
    else:
        owners = SPNS.get(f"{svc}/{host}", [])
        if len(owners) == 1: return f"{target:34} -> Kerberos (SPN {svc}/{host} -> {owners[0]})"
        why = "no account holds that SPN" if not owners else f"duplicate SPN on {', '.join(owners)}; KDC refuses"
    return f"{target:34} -> " + ("NTLM fallback" if ntlm_allowed else "FAILS (NTLM blocked)") + f": {why}"

for t in (r"\\fs01.ad.lab.test\research", r"\\10.20.40.11\research", "http://intranet.ad.lab.test/", r"\\fs02.ad.lab.test\old"):
    print(negotiate(t))
print("with NTLM restricted:")
print(negotiate(r"\\10.20.40.11\research", ntlm_allowed=False))
PY
```

Run it:

**Linux**

```bash
# Run it
python3 negotiate.py
```

```text
\\fs01.ad.lab.test\research        -> Kerberos (SPN cifs/fs01.ad.lab.test -> fs01$)
\\10.20.40.11\research             -> NTLM fallback: target is an IP address, so there is no SPN to ask the KDC for
http://intranet.ad.lab.test/       -> NTLM fallback: duplicate SPN on svc-web, svc-web-old; KDC refuses
\\fs02.ad.lab.test\old             -> NTLM fallback: no account holds that SPN
with NTLM restricted:
\\10.20.40.11\research             -> FAILS (NTLM blocked): target is an IP address, so there is no SPN to ask the KDC for
```

The same research share uses Kerberos by name and NTLM by IP address. The intranet site uses NTLM because an old service account still holds a copy of its SPN, and `fs02` has no SPN at all. The user saw nothing wrong; only the protocol changed. The model checks only three causes. Microsoft's Negotiate documentation states the real rule more broadly: Negotiate picks Kerberos unless one of the systems involved can't use it or the application didn't give a target name Kerberos can use (an SPN, or a user or account name); otherwise it picks NTLM. That also covers, for example, a client that can't reach any domain controller and a connection that uses a local account no KDC knows. The last line is what happens once policy restricts NTLM: the hidden dependency becomes a visible failure. That's why Microsoft's NTLM plan says to deploy auditing first, map and fix what depends on NTLM, and test with NTLM turned off before restricting it.

On a real domain you'd investigate with commands like these, which can't run in the course lab:

**Windows PowerShell**

```powershell
# On a domain: find which account holds this SPN (-Q query)
setspn -Q http/intranet.ad.lab.test
# Search the domain for duplicate SPNs (-X)
setspn -X
# Show the Windows Time service status (Kerberos needs clocks within 5 minutes)
w32tm /query /status
```

`setspn -Q` shows which accounts hold an SPN, and `setspn -X` lists duplicate SPNs. To register an SPN, use `setspn -S`, which checks the forest for a duplicate first, rather than the older `-A`. Domain controllers running Windows Server 2012 R2 or later also refuse to write a duplicate SPN, so duplicates you find usually predate that check or were written through an older domain controller. On a domain member, `w32tm /query /status` should show a domain controller as the time source, which keeps clocks inside Kerberos' tolerance. On a standalone PC it usually shows `time.windows.com`, Windows' default NTP server. Unlike the other two, `w32tm` needs an elevated prompt: Microsoft documents it as requiring membership in the local Administrators group.

### Check your understanding

7. An application connects to SQL Server as `MSSQLSvc/sql01.ad.lab.test:1433`, but the SPN was registered as `MSSQLSvc/sql01:1433` only. What will happen, and how would you notice?
8. A help-desk script maps drives with `\\10.20.40.11\share` and works fine. Explain to its author why it's still a security problem.
9. A manager wants NTLM blocked across the domain tomorrow. Explain why defenders audit it first.

## Common mistakes

**Thinking the KDC authorizes access.** The KDC issues a service ticket for any registered SPN to anyone with a TGT. The service reads the groups in the ticket and decides.

**Treating the NT hash like a protected password store.** It's unsalted, fast, and usable directly for NTLM and RC4 Kerberos. Anyone who has the hash can act as the user; protect hashes as if they were passwords.

**Ignoring clocks until logons break.** More than 5 minutes of skew can stop replication between domain controllers and every client that doesn't correct for it. Windows clients often hide the problem. Domain members should sync from domain controllers, and the PDC emulator of the forest root domain from a reliable external source.

**Using IP addresses and duplicated SPNs.** Both quietly push connections to NTLM. Use DNS names, keep each SPN on exactly one account, and check with `setspn -X`.

**Blocking NTLM before auditing it.** Restricting NTLM before finding what depends on it breaks applications and gets the restriction rolled back. Audit, fix, then restrict.

## Try it

This takes about 35 minutes. Work in the lesson folder, `~/m11lab/kerberos`, in your WSL2 Ubuntu 24.04 terminal or the Ubuntu lab guest, as your ordinary user. You need the four scripts from the worked examples: `kdc.py`, `md4.py`, `ntlm.py` and `negotiate.py`. No part edits them: new scripts import them or work on copies, so the worked examples keep matching their outputs. Parts 2 and 3 need `python3-cryptography`; if you couldn't install it, read those parts and their answers instead of running them.

**Part 1: Check your folder and files.**

Purpose: make sure every later part has what it needs.

Do: work in the lesson folder and list the four scripts.

**Linux**

```bash
# Move into the lab folder and confirm the four scripts are there
cd ~/m11lab/kerberos && ls kdc.py md4.py ntlm.py negotiate.py
```

```text
kdc.py
md4.py
negotiate.py
ntlm.py
```

Expected: the four file names and no error.

If it differs: `cd` failing means you haven't run the lesson's first block; run it. `ls: cannot access` names a missing script: go back to its worked example and rerun the `cat > ... <<'PY'` block that creates it (`kdc.py` in "Worked example: a teaching KDC", `md4.py` and `ntlm.py` in "Worked example: the hash is the password", `negotiate.py` in "Worked example: when does Negotiate fall back?").

**Part 2: Who can open which ticket.**

Purpose: trace the AS and TGS exchanges and prove what each party can and can't decrypt.

Do: this script imports the model, runs the AS and TGS exchanges for Jordan, then tries to open the TGT and the service ticket with four keys. Because `kdc.py` keeps its demo under `if __name__ == "__main__":`, importing it runs nothing.

**Linux**

```bash
# Write trace.py: runs the AS and TGS exchanges for jlee, then tries to open both tickets with four keys
cat > trace.py <<'PY'
from kdc import KDC, ACCOUNTS, key, seal, unseal, InvalidTag
now = 1793400000
kj = key("jlee", "Lab-Passw0rd-jlee")
tgt, rep = KDC(now).as_req("jlee", seal(kj, {"ts": now}))
sk = bytes.fromhex(unseal(kj, rep)["sk"])
st, rep2 = KDC(now).tgs_req(tgt, seal(sk, {"user": "jlee", "ts": now}), "MSSQLSvc/sql01.ad.lab.test:1433")
keys = (("jlee's key", kj), ("TGT session key", sk), ("svc-sql's key", ACCOUNTS["svc-sql"]), ("krbtgt key", ACCOUNTS["krbtgt"]))
for ticket_name, blob in (("TGT", tgt), ("service ticket", st)):
    for key_name, k in keys:
        try:
            t = unseal(k, blob)
            print(f"{ticket_name:14} + {key_name:15} -> opens, user={t['user']}")
        except InvalidTag:
            print(f"{ticket_name:14} + {key_name:15} -> cannot open")
PY
# Run it
python3 trace.py
```

```text
TGT            + jlee's key      -> cannot open
TGT            + TGT session key -> cannot open
TGT            + svc-sql's key   -> cannot open
TGT            + krbtgt key      -> opens, user=jlee
service ticket + jlee's key      -> cannot open
service ticket + TGT session key -> cannot open
service ticket + svc-sql's key   -> opens, user=jlee
service ticket + krbtgt key      -> cannot open
```

Expected: eight lines. The TGT opens only with the krbtgt key, and the service ticket opens only with svc-sql's key.

If it differs: `ModuleNotFoundError: No module named 'cryptography'` means the package is missing (see the worked example); `No module named 'kdc'` means you aren't in `~/m11lab/kerberos`. Any other line that says `opens` means `kdc.py` was changed: recreate it from its worked example.

**Part 3: Clock skew from both directions.**

Purpose: predict the skew error and see what raising the tolerance really does.

Do: this script sets the model's `SKEW` value for this run only (`kdc.SKEW = tolerance` changes the module's setting in memory; `kdc.py` on disk stays the same) and sends pre-authentication from clocks 4, 7 and 11 minutes fast and 7 minutes slow. `isinstance(r, tuple)` is true when the KDC returned a ticket pair rather than an error name, and `{minutes:+d}` prints the number with a plus or minus sign.

**Linux**

```bash
# Write skew.py: sends pre-authentication with the client clock off by different amounts
cat > skew.py <<'PY'
import kdc
now = 1793400000
kj = kdc.key("jlee", "Lab-Passw0rd-jlee")
for tolerance in (300, 600):
    kdc.SKEW = tolerance
    for minutes in (4, 7, 11, -7):
        r = kdc.KDC(now).as_req("jlee", kdc.seal(kj, {"ts": now + minutes * 60}))
        print(f"tolerance {tolerance}s, client clock {minutes:+d} min ->", "TGT issued" if isinstance(r, tuple) else r)
PY
# Run it
python3 skew.py
```

```text
tolerance 300s, client clock +4 min -> TGT issued
tolerance 300s, client clock +7 min -> KRB_AP_ERR_SKEW
tolerance 300s, client clock +11 min -> KRB_AP_ERR_SKEW
tolerance 300s, client clock -7 min -> KRB_AP_ERR_SKEW
tolerance 600s, client clock +4 min -> TGT issued
tolerance 600s, client clock +7 min -> TGT issued
tolerance 600s, client clock +11 min -> KRB_AP_ERR_SKEW
tolerance 600s, client clock -7 min -> TGT issued
```

Expected: eight lines. Before you look, write down which ones you think say `TGT issued` and which say `KRB_AP_ERR_SKEW`, then compare.

If it differs: the import errors are the same as in Part 2. If every line says `TGT issued`, check that you typed `now + minutes * 60` (seconds, not minutes).

**Part 4: The hash, not the password.**

Purpose: show what NTLM actually checks.

Do: make a copy of `ntlm.py` in which only the client's typed password is wrong, confirm the copy changed exactly one line, and run it. `sed 's/old/new/'` replaces the first match on each line and `>` writes the result to a new file, so `ntlm.py` stays as it is.

**Linux**

```bash
# Make ntlm_wrong.py, where jlee answers with the hash of a wrong password (jlee2)
sed 's/response(nt_hash("Lab-Passw0rd-jlee"), "jlee"/response(nt_hash("Lab-Passw0rd-jlee2"), "jlee"/' ntlm.py > ntlm_wrong.py
# Confirm the edit (count matching lines)
grep -c 'jlee2' ntlm_wrong.py
# Run it
python3 ntlm_wrong.py
```

```text
1
DC stores jlee's NT hash: ea81730375a4498000b46f667afdaa31 (unsalted MD4 of the password)
client answer (typed password): d5588ff7ebd4aaba4946ffc1a30d1e37
answer from the hash alone    : 80fdf2556ce1f8ee7ad617e9a5a0926a
DC verdict (password ): invalid
DC verdict (hash only): valid
```

Expected: `grep -c` prints `1`. The stored hash line and the hash-only answer are the same as in the worked example; the typed-password answer is different.

If it differs: `grep -c` printing `0` means the `sed` pattern didn't match, usually a typing slip: copy the line again. `No module named 'md4'` means `md4.py` is missing from this folder.

**Part 5: A two-block MD4 message.**

Purpose: test `md4.py` on a message long enough to need two 64-byte blocks, as any password longer than 27 characters does once it's UTF-16LE.

Do: hash RFC 1320's 80-digit test message, `1234567890` repeated 8 times.

**Linux**

```bash
# MD4 of the 80-character RFC 1320 test string, to check md4.py against the RFC
python3 -c "from md4 import md4; print(md4(b'1234567890' * 8).hex())"
```

```text
e33b4ddc9c38f2199c3e7b164fcc0536
```

Expected: `e33b4ddc9c38f2199c3e7b164fcc0536`, the value RFC 1320 publishes for that message.

If it differs: a different hash means `md4.py` doesn't match the lesson's copy; recreate it and rerun `python3 md4.py` first.

**Part 6: Fix the SPNs.**

Purpose: predict when Negotiate falls back, then fix the causes that SPNs can fix.

Do: make a copy of `negotiate.py` with `svc-web-old` removed from the intranet SPN and `cifs/fs02.ad.lab.test` registered on `fs02$`, show the difference, and run it. `diff` prints the old line after `<` and the new one after `>`.

**Linux**

```bash
# Make negotiate_fixed.py: remove the duplicate SPN holder and register cifs/fs02 to the fs02$ computer account
sed 's/, "svc-web-old"]}/], "cifs\/fs02.ad.lab.test": ["fs02$"]}/' negotiate.py > negotiate_fixed.py
# Show exactly what changed
diff negotiate.py negotiate_fixed.py
# Run the fixed model
python3 negotiate_fixed.py
```

```text
4c4
< SPNS = {"cifs/fs01.ad.lab.test": ["fs01$"], "http/intranet.ad.lab.test": ["svc-web", "svc-web-old"]}
---
> SPNS = {"cifs/fs01.ad.lab.test": ["fs01$"], "http/intranet.ad.lab.test": ["svc-web"], "cifs/fs02.ad.lab.test": ["fs02$"]}
\\fs01.ad.lab.test\research        -> Kerberos (SPN cifs/fs01.ad.lab.test -> fs01$)
\\10.20.40.11\research             -> NTLM fallback: target is an IP address, so there is no SPN to ask the KDC for
http://intranet.ad.lab.test/       -> Kerberos (SPN http/intranet.ad.lab.test -> svc-web)
\\fs02.ad.lab.test\old             -> Kerberos (SPN cifs/fs02.ad.lab.test -> fs02$)
with NTLM restricted:
\\10.20.40.11\research             -> FAILS (NTLM blocked): target is an IP address, so there is no SPN to ask the KDC for
```

Expected: `diff` shows one changed line, the `SPNS = ...` line. Write down your prediction for each of the five result lines before you read them.

If it differs: if `diff` prints nothing, the pattern didn't match; check that `negotiate.py` is the lesson's copy.

**Part 7: Read the real Windows side.**

Purpose: practice what you'd run and look for on a real domain member, which the lab can't provide.

Do: no commands. Using only this lesson, answer in a few lines each:

1. Which DNS SRV names does a member of `ad.lab.test` look up to find a domain controller and a KDC?
2. Jordan opens `\\fs01.ad.lab.test\research` and then `\\10.20.40.11\research`. Which tickets would `klist` then show, and why is there nothing for the second?
3. Before Part 6's fix, what would `setspn -Q http/intranet.ad.lab.test` and `setspn -X` report, and which `setspn` option should the next administrator use to register an SPN?
4. Which Group Policy setting do you turn on before restricting NTLM, and why first?
5. Which command shows a member's time source, and what must you do before running it?

Expected: answers you can check against "Check your answers" below.

If it differs: reread "Why time and DNS matter", the `klist` paragraph after the teaching KDC, and the paragraph after the `setspn` commands.

## Summary

- Kerberos authenticates with tickets: the AS exchange gives a TGT, the TGS exchange trades it for a service ticket, and the AP exchange presents that ticket to the service.
- The KDC seals TGTs with the krbtgt key and service tickets with the service account's key; clients can't read or edit either.
- Kerberos depends on DNS (SRV records and SPN host names) and on clocks within 5 minutes by default.
- NTLM is challenge-response with the NT hash, an unsalted MD4 of the password; the hash alone is enough to authenticate.
- NTLM relay forwards a victim's authentication to another server; signing and channel binding stop it.
- Negotiate falls back to NTLM silently whenever Kerberos can't be used: IP addresses, missing or duplicate SPNs, no reachable domain controller, local accounts.
- Microsoft has deprecated NTLM, and its 2026 updates moved domain controllers' default off RC4; audit NTLM use, fix the causes, then restrict it.

### Key terms

- **Kerberos:** A ticket-based authentication protocol (RFC 4120) and Active Directory's default.
- **Key Distribution Center (KDC):** The Kerberos service on each domain controller that issues tickets.
- **Kerberos realm:** A Kerberos administrative domain; in AD, the domain's DNS name in capitals.
- **Kerberos pre-authentication:** Proving knowledge of the password in the AS exchange by sending a timestamp encrypted with the user's key.
- **Ticket-granting ticket (TGT):** A ticket from the AS exchange, sealed with the krbtgt key, used to request service tickets.
- **krbtgt account:** The account whose key seals every TGT in a domain.
- **Service ticket:** A ticket for one service, sealed with that service account's key, carrying the user's identity and groups.
- **Service principal name (SPN):** The name of a service instance, such as `cifs/fs01.ad.lab.test`, registered on the account that runs it.
- **Kerberos authenticator:** The client name and time encrypted with a session key, proving the sender holds the ticket's key.
- **Clock skew:** The time difference between two computers as Kerberos sees it; over 5 minutes by default, the KDC answers with an error.
- **SRV record:** A DNS record giving the host and port that offer a named service, used to find domain controllers.
- **NTLM:** Microsoft's older challenge-response authentication protocol, now deprecated.
- **NT hash:** The unsalted MD4 hash of a password in UTF-16, stored by the domain controller and used by NTLM.
- **NTLM challenge-response:** The server sends a random challenge and the client answers with an HMAC keyed from the NT hash.
- **NTLM relay:** Forwarding a victim's NTLM authentication to a different server to log on there as the victim.
- **Negotiate:** The Windows security package that tries Kerberos and falls back to NTLM when Kerberos can't be used.
- **DC locator:** The Windows process that finds a domain controller using DNS SRV records.
- **Kerberos encryption type:** The cipher suite used for a ticket or key, such as AES256 with HMAC-SHA1 or the legacy RC4-HMAC.

## Check your answers

1. **Because the TGT is sealed with the krbtgt key, which only the KDC has.** Jordan can't decrypt it to edit it, and any change to the ciphertext fails the integrity check when the KDC opens it. Only someone who knows the krbtgt key could make a TGT with a different group list.
2. **The clock skew is over the 5-minute default, so the KDC rejects its requests, and this software doesn't try again with the KDC's time.** Cached credentials let Jordan unlock the laptop locally, but getting tickets for shares needs Kerberos, which fails with a skew error until the clock is synced from a domain controller. Windows' own client would normally correct for the difference and ask again.
3. **On the SQL service.** The ticket only says who Jordan is and which groups they're in; SQL Server compares those against its own logins and permissions. The KDC hands out service tickets to any authenticated user.
4. **Identical.** The NT hash has no salt, so the same password always gives the same hash. Anyone who sees two equal hashes knows the passwords are equal, and cracking one cracks both.
5. **Because NTLM's response is computed from the NT hash, not the password.** As the demo showed, an answer made from the hash alone is byte-for-byte the same as one made from the typed password, so the domain controller can't tell them apart.
6. **Signing ties every message in the session to a key derived from the real authentication.** A relaying attacker can pass the authentication through, but can't sign the following SMB messages correctly, so a server that requires signing rejects the attacker's session.
7. **The KDC can't find an account with the exact SPN `MSSQLSvc/sql01.ad.lab.test:1433`, so Kerberos fails and Negotiate falls back to NTLM** (or the connection fails if NTLM is restricted). You'd notice in NTLM audit logs or `klist` showing no SQL ticket; `setspn -Q` shows the SPN registered under the short name only.
8. **There's no SPN for an IP address by default, so every mapping uses NTLM, with its pass-the-hash and relay exposure, instead of Kerberos.** It also blocks any plan to restrict NTLM. Use the server's DNS name.
9. **Because Negotiate's silent fallback hides what depends on NTLM.** Blocking first breaks those applications all at once; auditing first shows which ones to fix (SPNs, names, old software) so the restriction can stick.

**Try it answers.**

- Part 1: the four names print with no error. A missing file means its creating block was skipped; rerun that block.
- Part 2: the TGT opens only with the krbtgt key and the service ticket only with svc-sql's key; Jordan's own key and the TGT session key open neither. Jordan gets each session key from a reply sealed with a key Jordan already has, while the tickets themselves are sealed for the KDC and for the service. That's why Jordan can use tickets but can't read or edit them.
- Part 3: with a 300-second tolerance, only the 4-minute clock gets a TGT; 7 minutes fast, 7 minutes slow and 11 minutes fast all give `KRB_AP_ERR_SKEW`, because the model compares the size of the difference (`abs`) with the tolerance. With 600 seconds, 4, 7 and -7 minutes get TGTs and 11 minutes (660 seconds) still fails. Raising the tolerance hides a broken time source and widens the window in which a captured message is still accepted; the right fix is to sync the clock from the domain hierarchy.
- Part 4: `grep -c` prints `1`, and the verdicts become `DC verdict (password ): invalid` and `DC verdict (hash only): valid`. NTLM checks only that the answer was computed from the stored NT hash: a different password gives a different hash and fails, while the stolen hash still works.
- Part 5: `e33b4ddc9c38f2199c3e7b164fcc0536`. The 80-byte message plus padding and the 8-byte length fill two blocks, so this checks the loop over blocks that the three short vectors never reach.
- Part 6: fs01, the intranet site (now only `svc-web`) and fs02 (`fs02$`) all use Kerberos; `\\10.20.40.11\research` still falls back to NTLM, and with NTLM restricted it still fails. No SPN change fixes the IP-address case: change the path to the DNS name.
- Part 7: (1) `_ldap._tcp.dc._msdcs.ad.lab.test` for domain controllers and `_kerberos._tcp.ad.lab.test` for KDCs. (2) The `krbtgt/AD.LAB.TEST` TGT and a service ticket for `cifs/fs01.ad.lab.test`; the IP-address connection used NTLM, which leaves no ticket, so it shows up only in NTLM auditing. (3) `setspn -Q` lists both `svc-web` and `svc-web-old` for that SPN and `setspn -X` reports it as a duplicate; register SPNs with `setspn -S`, which checks for duplicates first. (4) *Network security: Restrict NTLM: Audit NTLM authentication in this domain*, because Negotiate's silent fallback hides what depends on NTLM, and you have to fix those first. (5) `w32tm /query /status`, from an elevated prompt; on a domain member the source should be a domain controller.

## Sources and further reading

- IETF, [RFC 4120: The Kerberos Network Authentication Service (V5)](https://www.rfc-editor.org/rfc/rfc4120.html): AS, TGS and AP exchanges, authenticators, replay protection and error codes (section 7.5.9).
- IETF, [RFC 3962: AES Encryption for Kerberos 5](https://www.rfc-editor.org/rfc/rfc3962.html): PBKDF2 string-to-key with realm-and-name salt and the Appendix B test vectors.
- IETF, [RFC 1320: The MD4 Message-Digest Algorithm](https://www.rfc-editor.org/rfc/rfc1320.html): the algorithm and test suite used to check `md4.py`.
- Microsoft, [MS-NLMP: NT LAN Manager Authentication Protocol](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/b38c36ed-2804-4868-a9ff-8dd3182128e4): NTOWFv1 (MD4 of the UTF-16 password), NTOWFv2 and the NTLMv2 response.
- Microsoft Learn, [Maximum tolerance for computer clock synchronization](https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/maximum-tolerance-for-computer-clock-synchronization): the 5-minute default and its replay-protection purpose; [Maximum lifetime for user ticket](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket): the 10-hour default; [Maximum lifetime for user ticket renewal](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket-renewal): the 7-day default.
- Microsoft, Ask the Directory Services Team, [Monthly Mail Sack: Yes, I Finally Admit It Edition](https://techcommunity.microsoft.com/blog/askds/monthly-mail-sack-yes-i-finally-admit-it-edition/400095) (August 24, 2012, read January 2, 2027): the skew error carries the KDC's time and Windows clients retry with it; what still fails.
- Microsoft Learn, [Deprecated features for Windows client](https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features): NTLM (all versions) deprecated, Negotiate recommended; [Removed features](https://learn.microsoft.com/en-us/windows/whats-new/removed-features): NTLMv1 removed in Windows 11 24H2 and Windows Server 2025.
- Microsoft Support, [KB5073381: How to manage Kerberos KDC usage of RC4 for service account ticket issuance changes related to CVE-2026-20833](https://support.microsoft.com/help/5073381) (read November 13, 2026): the January 13, 2026 audit phase (KDCSVC events 201 to 209), the April 14, 2026 change of `DefaultDomainSupportedEncTypes` to AES-SHA1 only (0x18), the July 2026 removal of `RC4DefaultDisablementPhase` with enforcement on all domain controllers, per-account RC4 exceptions through `msDS-SupportedEncryptionTypes` (0x24) as the recommended option, and the domain-wide `DefaultDomainSupportedEncTypes` registry value on all domain controllers as the last resort that leaves all accounts vulnerable.
- Microsoft Learn, [Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos) (last updated February 6, 2026; read November 8, 2026): Windows Server 2025 domain controllers don't issue RC4 TGTs; written before the change shipped, it still describes disabling RC4 as the default by the end of the second quarter of 2026 as a plan.
- Microsoft, Windows IT Pro Blog, [Advancing Windows security: Disabling NTLM by default](https://techcommunity.microsoft.com/blog/windows-itpro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526): the three-phase plan (enhanced auditing, IAKerb and Local KDC, NTLM disabled by default) and the audit-first preparation steps.
- Microsoft Support, [Manage NTLMv1 changes and prevent network authentication issues in Windows](https://support.microsoft.com/help/5066470): NTLMv1 removed in Windows 11 24H2 and Windows Server 2025, and the October 13, 2026 Enforce default that blocks single sign-on with NTLMv1-derived credentials (MS-CHAPv2 Wi-Fi, Ethernet and VPN) on devices without Credential Guard, while typed credentials still work.
- Microsoft Learn, [Microsoft Negotiate](https://learn.microsoft.com/en-us/windows/win32/secauthn/microsoft-negotiate): when Negotiate selects Kerberos and when it selects NTLM.
- Microsoft Learn, [Configuring Kerberos for IP Address](https://learn.microsoft.com/en-us/windows-server/security/kerberos/configuring-kerberos-over-ip): no Kerberos for IP-address host names by default, and the `TryIPSPN` value.
- Microsoft Learn, [SPN and UPN uniqueness](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/spn-and-upn-uniqueness): Windows Server 2012 R2 and later domain controllers block duplicate SPNs, and `setspn -S` checks for duplicates.
- Microsoft Learn, [How the Windows Time Service works](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/how-the-windows-time-service-works): the PDC emulator of the forest root domain as the forest's time source; [Windows Time service tools and settings](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings): `w32tm` needs local Administrators membership, and `time.windows.com` is the default NTP server.
- Microsoft, [MS-PAC: Privilege Attribute Certificate Data Structure](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/166d8064-c863-41e1-9c23-edaaa5f36962): the authorization data, including group memberships, that AD puts in every ticket.
- Microsoft Learn, [Locating domain controllers (DC locator)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/dc-locator): SRV-record lookups used to find domain controllers.

---

Previous: [Group Policy](11-02_group-policy.md) (Lesson 11.2)

[Module 11 overview](00_Module_overview.md)

Next: [Service accounts and administrative tiers](11-04_service-accounts.md) (Lesson 11.4)
