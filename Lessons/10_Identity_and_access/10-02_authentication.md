# Lesson 10.2: Passwords, MFA and passkeys

Module 10: Identity and access · about 115 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

In 2023 attackers logged into accounts at the genetic-testing company 23andMe with usernames and passwords that customers had reused from other sites' earlier breaches. The company's SEC filing says they reached about 0.1% of its user accounts that way, and through those accounts a significant number of other customers' shared ancestry profiles. Taking leaked username-and-password pairs from one breach and trying them everywhere else is called **credential stuffing**, and it works because people reuse passwords. Stolen and reused credentials remain one of the leading ways attackers get in: in Verizon's 2025 Data Breach Investigations Report (DBIR) credential abuse was the top initial access vector (22%), and in the 2026 report exploitation of vulnerabilities overtook it, 31% against 13% (phishing, at 16%, also came ahead of it).

The whole point of authentication ([Authentication, authorization and accounting](10-01_aaa.md) (Lesson 10.1)) is to make impersonating someone hard. A password alone fails at that, not because the idea is stupid but because a password is a shared secret that can be guessed, phished, reused and leaked, and the user has to keep it secret forever across every service. The industry's answer has been to add factors, and then to replace the shared secret entirely with a key that can't be phished.

This lesson walks that progression: why passwords fail and how to make them fail less, what multi-factor authentication adds and which forms resist phishing, and how passkeys use the public-key cryptography you already know to remove the shared secret from authentication altogether. For a defender this is the single highest-leverage change in identity: most account takeovers die the moment a phishing-resistant second factor is in the way.

## Before you start

This lesson builds on these:

- Slow, salted password hashing (scrypt, Argon2id) for storing passwords, and why fast hashes fall to offline guessing, from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3). This lesson is about authenticating, not storing: it recaps storage but doesn't re-teach it.
- Public and private keys, signing with the private key and verifying with the public key, also from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3), and HMAC, from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1). Passkeys and TOTP use exactly these.
- Secure random values from a CSPRNG, same lesson. Challenges and secrets depend on it.
- A terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). Every block runs as an ordinary user. The one exception is an optional install of `oathtool` with sudo, for WSL2 or the lab guest only; if you can't install it, compare against the captured output shown instead. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, OpenSSL 3.0.13) in November 2026; the block in "Biometrics" was run the same way on December 10, 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

**If you have not read one of these, this is enough to start:**

- [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1): A hash function turns any input into a fixed-length value that can't be turned back. An HMAC is a hash computed over a message with a secret key, so nobody without the key can produce a valid one.

## What you'll be able to do

- Explain the three authentication factor types and why combining types resists more attacks, and how a biometric threshold trades false matches against false non-matches.
- Explain how a password is best stored and checked, and name the attacks passwords remain exposed to.
- Compute a TOTP code and explain why it's a weak but useful second factor.
- Explain how a passkey authenticates with public-key cryptography, and why it resists phishing.
- Rank common authentication methods by phishing resistance and justify the order.

## Passwords, MFA and passkeys

### The problem

Northstar needs its staff and partners to prove who they are at login. The portal could ask for a password and stop there, which is where most systems started and too many remain. The attacker's job, then, is to obtain that one secret, and they have many ways: guess it, steal the database and crack it, phish it with a fake login page, buy it from an earlier breach, or just try passwords reused from somewhere else. Authentication has to hold up against all of those, and a single shared secret can't.

### Something you know, have or are

An **authentication factor** is a piece of evidence of identity. Factors come in three types, and the type matters more than the specific method:

- **Something you know:** a password, a PIN, an answer. It can be guessed, phished or leaked, and once it's out, it's out.
- **Something you have:** a phone running an authenticator app, a hardware security key, a smart card. An attacker has to physically possess or compromise the device.
- **Something you are:** a fingerprint, a face, a biometric. It's hard to steal remotely, but impossible to change if it's ever stolen, and it usually unlocks a local device rather than authenticating to a remote server directly. NIST SP 800-63B-4 doesn't accept a biometric as a factor on its own: it may only be used together with a physical authenticator, such as the fingerprint that unlocks the key on your phone or security key.

**Multi-factor authentication (MFA)** means requiring evidence from two or more *different types*. The "different types" is the whole point. Two passwords are not MFA; they're one type, both phishable in the same way. A password (know) plus a code from your phone (have) is MFA, because stealing the password doesn't give the attacker your phone. MFA raises the bar from "steal one secret" to "steal a secret and compromise a physical device at the same time," which defeats the large majority of remote attacks.

### Biometrics: thresholds, error rates and fake fingers

A password check is exact: the typed string matches or it doesn't. A biometric check never is. The sensor measures your finger or face slightly differently every time, so the system compares the new sample with the stored reference, gets a similarity score, and calls it a match if the score clears a threshold. NIST SP 800-63B-4 names the two ways that can go wrong:

- The **false match rate (FMR)** is how often someone else's sample is wrongly accepted as yours. That's the security error.
- The **false non-match rate (FNMR)** is how often your own sample is wrongly rejected. That's the usability error.

The threshold trades one for the other. `bio.py` holds 20 genuine scores (the same finger again) and 20 impostor scores (other people's fingers), made up for this example, and measures both rates at four thresholds. It works in this lesson's lab folder, which the block creates:

**Linux**

```bash
# Make the lab folder and move into it (the worked examples below use it too)
mkdir -p ~/m10lab/authentication && cd ~/m10lab/authentication
# Write bio.py: false match and false non-match rates at four thresholds
cat > bio.py <<'PY'
# similarity scores from 0 to 1: genuine = the same finger again, impostor = someone else's finger
genuine  = [0.91, 0.88, 0.95, 0.72, 0.84, 0.93, 0.67, 0.89, 0.81, 0.97,
            0.78, 0.86, 0.58, 0.92, 0.83, 0.90, 0.75, 0.94, 0.87, 0.80]
impostor = [0.12, 0.31, 0.22, 0.45, 0.08, 0.37, 0.61, 0.19, 0.27, 0.52,
            0.15, 0.33, 0.41, 0.05, 0.29, 0.73, 0.24, 0.18, 0.36, 0.11]
for t in (0.5, 0.6, 0.7, 0.8):     # a score at or above the threshold counts as a match
    fmr  = sum(s >= t for s in impostor) / len(impostor)
    fnmr = sum(s < t for s in genuine) / len(genuine)
    print("threshold %.1f   FMR %4.0f%%   FNMR %4.0f%%" % (t, fmr * 100, fnmr * 100))
PY
# Run it
python3 bio.py
```

```text
threshold 0.5   FMR   15%   FNMR    0%
threshold 0.6   FMR   10%   FNMR    5%
threshold 0.7   FMR    5%   FNMR   10%
threshold 0.8   FMR    0%   FNMR   25%
```

Raising the threshold from 0.5 to 0.8 drove the false match rate from 15% to 0, and pushed the false non-match rate from 0 to 25%: one genuine attempt in four now fails. No threshold makes both zero, because some impostor scores sit above some genuine ones. NIST says a system usually sets the threshold for a low FMR, because a false non-match can be fixed by trying again, and SP 800-63B-4 requires an FMR of one in 10,000 or better for every demographic group, with an FNMR below 5% recommended. Twenty samples can't measure rates like that, and SP 800-63B-4 requires performance testing to ISO/IEC 19795-1.

FMR only measures zero-effort impostors, people who present their own finger. A deliberate attacker presents a copy of yours: a photo of your face, a fingerprint lifted from a glass. SP 800-63B-4 is blunt that biometric characteristics "do not constitute secrets": faces can be photographed, latent fingerprints collected from objects you touch. **Presentation attack detection (PAD)** is the defense. One kind of PAD, liveness detection, measures anatomical characteristics or the person's reactions to judge whether the sample comes from a living person at the sensor. SP 800-63B-4 requires PAD for facial recognition, recommends it for fingerprint and iris, and doesn't allow voice for biometric comparison at all.

Those limits explain the rule you met above. Because a match is probabilistic, because a biometric can be copied and is hard to revoke once it leaks, and because stored biometric data is sensitive personal information, SP 800-63B-4 allows biometrics only as part of multi-factor authentication with a physical authenticator, and requires a non-biometric alternative. It also limits guessing: at most five failed attempts in a row, or ten with PAD, before a delay, and it prefers matching on the user's own device, because attacks on a central verifier can work at a much larger scale.

### Passwords, done as well as passwords can be

A password is a *something you know* factor, and despite everything it's still the default first factor almost everywhere. Three things make passwords as safe as they can be:

- **Store them with a slow, salted password hash.** Never store the password itself; store the output of scrypt, Argon2id or bcrypt, as you saw in [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3). Then a stolen database doesn't hand the attacker the passwords, only an expensive guessing problem.
- **Check the hash safely and allow long passphrases.** At login the server hashes what was typed with the stored salt and compares the result with the stored hash. Use the password-hashing library's own verify function for that: it does the comparison in constant time, as you saw for MACs in [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1). Length beats complexity: current NIST guidance (SP 800-63B Revision 4, final July 2025) requires at least 15 characters for a password used on its own (8 when it's one factor of MFA), says verifiers should allow at least 64, requires screening every new password against a blocklist of breached, common and expected passwords, and forbids forced periodic resets and composition rules ("one uppercase, one symbol") that just push users toward predictable patterns. It also forbids password hints and security questions, says to allow paste and password managers, and requires a forced change when there's evidence a password was compromised. Against online guessing it requires rate limiting: no more than 100 failed attempts in a row on one account.
- **Accept that none of this stops phishing or reuse.** A perfectly stored password is still typed into whatever page asks for it, including a fake one, and still reused on other sites. Storage protects the database; it does nothing for the login itself. That gap is exactly what the next two sections close.

### Worked example: a TOTP second factor

The most common "something you have" factor is a **time-based one-time password (TOTP)**: the six-digit code an authenticator app shows, changing every 30 seconds, defined in RFC 6238. It builds directly on HMAC from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1). At enrollment the server and the app share a secret. To produce a code, both compute an HMAC of the current 30-second time counter under that secret, then truncate it to six digits. Because both sides hold the secret and the same clock, they compute the same code without sending it.

Here it is, built from the standard library, checked against the test vector published in RFC 6238. This block moves into the lesson folder (creating it if needed) and creates the script as `totp.py`:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m10lab/authentication && cd ~/m10lab/authentication
# Write totp.py: computes HOTP and TOTP codes (RFC 4226 and RFC 6238), checks the RFC test value, then prints jlee's code now and 30 seconds earlier
cat > totp.py <<'PY'
import hashlib, hmac, struct, base64

def hotp(secret, counter, digits=6):
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F                                   # dynamic truncation (RFC 4226)
    code = (int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)

def totp(secret, now, step=30, digits=6):
    return hotp(secret, int(now // step), digits)

print("RFC 6238 check (T=59, 8 digits):", totp(b"12345678901234567890", 59, digits=8), "expected 94287082")
jlee_secret = base64.b32decode("JBSWY3DPEHPK3PXP")           # lab shared secret
now = 1793360000
print("jlee's current code:", totp(jlee_secret, now))
print("code 30s earlier   :", totp(jlee_secret, now - 30))
PY
```

Run it:

**Linux**

```bash
# Run it
python3 totp.py
```

```text
RFC 6238 check (T=59, 8 digits): 94287082 expected 94287082
jlee's current code: 545464
code 30s earlier   : 248066
```

Here is what each part of `totp.py` does:

- `hotp(secret, counter, digits=6)` is HOTP from RFC 4226, the counter-based algorithm TOTP is built on. `digits=6` is a default argument: a caller that leaves `digits` out gets 6.
- `struct.pack(">Q", counter)` turns the counter into exactly 8 bytes: `Q` means an unsigned 64-bit integer and `>` means big-endian (network byte order), the layout the RFC requires.
- `hmac.new(secret, ..., hashlib.sha1).digest()` computes HMAC-SHA-1 of those 8 bytes under the shared secret and returns the raw 20-byte result.
- `mac[-1] & 0x0F` is dynamic truncation: it keeps the low 4 bits of the last byte (`& 0x0F` masks off the rest), giving an offset from 0 to 15. The slice `mac[offset:offset + 4]` then picks the four bytes starting there.
- `int.from_bytes(..., "big")` reads those four bytes as one big-endian number, and `& 0x7FFFFFFF` clears its top bit so every implementation, in any language, treats it as the same positive number.
- `% (10 ** digits)` keeps the last six (or eight) decimal digits, and `str(code).zfill(digits)` adds leading zeros, so a code of 42 becomes `000042`.
- `totp(secret, now, step=30)` turns a time into a counter with `now // step` (`//` is integer division): the number of whole 30-second steps since the Unix epoch, 00:00:00 UTC on January 1, 1970, which is how computers count time. A real app passes `time.time()`, the current epoch time in seconds; the script passes fixed times so its output never changes.
- `base64.b32decode("JBSWY3DPEHPK3PXP")` turns Jordan Lee's (`jlee`) secret from Base32 into bytes. Base32 is like Base64 from [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1) but uses only the letters A to Z and the digits 2 to 7, so a person can type it; authenticator apps take the secret in this form, usually inside a QR code you scan at enrollment. Base32 text must be a multiple of 8 characters, padded with `=` if needed, or `b32decode` raises an error; this one is 16.

The test-vector line proves the implementation matches the standard: RFC 6238 Appendix B uses the ASCII secret `12345678901234567890`, time 59 seconds (counter 1, because 59 // 30 is 1) and 8 digits, and lists `94287082`. Then Jordan's app and Northstar's server both compute `545464` for the current window, and a different code for the previous one. Windows start at whole multiples of 30 seconds since the epoch, not when you look: `1793360000` is 20 seconds into its window (1793360000 divided by 30 leaves 20), so `545464` stays valid for only 10 more seconds. Jordan's lab secret is only 10 bytes (80 bits) to keep it short; RFC 4226 requires real shared secrets to be at least 128 bits and recommends 160.

Your script agreeing with itself proves little, so check it against an independent implementation. `oathtool`, from the OATH Toolkit, computes the same codes from the command line. It is an ordinary Ubuntu package, but it isn't installed by default.

The next command changes the system: run it only in WSL2 or the lab guest.

**Linux**
```
# Install oathtool
sudo apt install oathtool
```

If you can't use sudo, skip the install and the next block, and compare your `totp.py` output with the captured oathtool output below instead.

Then ask it for the same three codes. `-N @59` fixes the time (seconds since 1970, UTC), so the output is the same on every run; leave `-N` out to get the code for this moment. `--totp` asks for a time-based code and `-d 8` for 8 digits instead of the usual 6. The RFC secret goes in as hex (the ASCII string `12345678901234567890`: `31` is the hex code of the character `1`, and `30` of `0`), Jordan's as Base32 with `-b`. Each `$( )` is command substitution from [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2): the shell runs the command inside and pastes its output into the `echo` line:

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/authentication
# oathtool computes the same RFC test code: --totp, 8 digits (-d 8), at time 59 (-N @59), from the hex secret
echo "RFC 6238 check: $(oathtool --totp -d 8 -N @59 3132333435363738393031323334353637383930)"
# jlee's code at the lab time (-b: the secret is Base32)
echo "jlee now       : $(oathtool --totp -b -N @1793360000 JBSWY3DPEHPK3PXP)"
# jlee's code 30 seconds earlier
echo "30s earlier    : $(oathtool --totp -b -N @1793359970 JBSWY3DPEHPK3PXP)"
```

```text
RFC 6238 check: 94287082
jlee now       : 545464
30s earlier    : 248066
```

All three match `totp.py` (oathtool 2.6.11 on Ubuntu 24.04). The time `1793360000` is October 30, 2026, 11:33:20 UTC.

TOTP is a real improvement: an attacker with only the password can't produce the code.

But notice its weakness. The code comes from something you have, but the user reads it and types it, so in transit it behaves like a password: a fake login page can ask for the password *and* the current code, forward both to the real site within 30 seconds, and get in. TOTP resists credential stuffing and database theft, but not real-time phishing, and NIST says so directly: SP 800-63B Revision 4 states that OTP authentication is not phishing-resistant, and it treats codes sent by SMS or phone call as a restricted option: a service that uses them must offer users at least one alternative that isn't restricted and tell them plainly about the risks (a SIM swap, where an attacker gets the victim's phone number moved to the attacker's own SIM card, is the classic one).

Push approvals in an authenticator app ("Is this you? Approve") have their own weakness: an attacker who has the password can send prompt after prompt until a tired user taps Approve, which is called push bombing or MFA fatigue, and the usual fix is number matching, where the user must type a number shown on the login screen into the app.

The phishing gap is what passkeys fix, which is why Revision 4 also requires services at its middle authentication assurance level (AAL2; there are three, and AAL3 is the highest) to offer at least one phishing-resistant option.

### How a server checks a TOTP code

`totp.py` only generates codes. The server's side, the verifier, needs a few more rules, and code that skips them is unsafe to copy:

- **Allow a little clock drift, not a lot.** The phone's clock and the server's are never exactly equal, and the user takes a few seconds to type. RFC 6238 recommends allowing at most one time step back for network delay, so a server checks the current window and the previous one. A wider window gives an attacker longer to use a stolen code.
- **Accept each code only once.** RFC 6238 says the verifier must not accept a second attempt with the same code, and SP 800-63B-4 requires accepting an OTP only once while it is valid. The server remembers the last time step it accepted for each user and rejects any code from that step or an earlier one. Without this, someone who sees or relays a code can reuse it inside its window.
- **Compare in constant time and limit attempts.** Compare the expected and submitted codes with `hmac.compare_digest`, as for MACs, and lock or slow the account after repeated failures: a six-digit code has only a million possible values, so unlimited guessing would eventually hit one.

The Try it builds a small verifier with these rules.

### Passkeys: authentication without a shared secret

Every method so far shares a secret between the user and the server: a password, a TOTP seed. Shared secrets can be phished and stolen because the user can be tricked into revealing them. **Passkeys** remove the shared secret. A **passkey** is a key pair, the public-key cryptography from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3), used for login. The standard behind it is **WebAuthn**, the browser half of the FIDO2 standards (the other half is CTAP, the FIDO Alliance's Client to Authenticator Protocol, which connects external authenticators such as security keys or a phone to the browser), supported by browsers and operating systems.

It works like the key pairs you already know. At enrollment, the user's device (an authenticator: a phone, a laptop's secure chip, a hardware key) generates a key pair for that site. The private key is never sent to the server and never typed by the user; the server stores only the public key. To log in, the server sends a random **challenge**, the device signs it with the private key, and the server verifies the signature against the stored public key. Possession of the private key proves identity, and the private key is never transmitted, so there's nothing for a phishing site to capture.

Where the private key lives depends on the passkey. Most consumer passkeys are synced: the passkey provider (iCloud Keychain, Google Password Manager or a third-party password manager) copies the key, end-to-end encrypted, to the user's other devices, so losing a phone doesn't lock the user out. A device-bound passkey, such as one on a hardware security key, never leaves that hardware. NIST SP 800-63B-4 accepts syncable passkeys, but not at its highest assurance level (AAL3), which needs a key that can't be exported.

Two properties give both kinds **phishing resistance** in a way TOTP lacks:

- **Nothing to type or forward.** The user never sees or enters the secret. There's no code for a fake page to ask for, and the private key never goes to the server.
- **The signature is bound to the real site.** WebAuthn ties each passkey and each login to the site's actual origin (its domain). At enrollment the site sets the domain the passkey belongs to, its relying party ID: its own name, `portal.lab.test`, or a parent domain such as `lab.test` so the passkey also works on other `lab.test` sites. The browser only uses a passkey on pages under that domain. A passkey for `portal.lab.test` won't sign for `portal.lab.test.evil.example`, because that name sits under `evil.example`, however familiar its start looks, so even a convincing look-alike site gets nothing. The browser enforces this; the user can't be talked out of it.

### Worked example: a passkey challenge-response

The WebAuthn protocol is more involved than this (it also binds the origin and uses a structured message), but the core is exactly an Ed25519 challenge-response. At enrollment the authenticator makes a key pair and the server keeps only the public key:

**Linux**

```bash
# Make jlee's passkey: an Ed25519 private key that never leaves the device
openssl genpkey -algorithm ed25519 -out jlee-passkey.key      # stays on the device
# Extract the public key the server stores
openssl pkey -in jlee-passkey.key -pubout -out jlee-passkey.pub  # server stores this
# Show only the private key's permission field (awk prints column 1)
ls -l jlee-passkey.key | awk '{print $1}'
```

```text
-rw-------
```

`openssl genpkey -algorithm ed25519` makes a new Ed25519 private key (the lower-case name works in OpenSSL 3.0), and `openssl pkey -pubout` writes out only its public half. The last line lists the key file and uses `awk '{print $1}'` to print just the first column, the permission bits from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2): `-rw-------` means only you can read or write it. `genpkey` writes private key files that way itself, even with the common umask 022. A real authenticator keeps the private key in protected hardware or the passkey provider's encrypted store, not in a file.

To log in, the server issues a fresh random challenge, the device signs it, and the server verifies against Jordan's stored public key:

**Linux**

```bash
# Server: make a random challenge (24 random bytes as Base64)
openssl rand -base64 24 > challenge1.txt
# Device: sign the challenge with the private key
openssl pkeyutl -sign -inkey jlee-passkey.key -rawin -in challenge1.txt -out sig1.bin
# Server: verify the signature with the stored public key
openssl pkeyutl -verify -pubin -inkey jlee-passkey.pub -rawin -in challenge1.txt -sigfile sig1.bin
# Show the exit status (0 = verified)
echo "exit $?"
```

```text
Signature Verified Successfully
exit 0
```

`openssl rand -base64 24` takes 24 random bytes from the CSPRNG and writes them as 32 Base64 characters. `pkeyutl -sign` signs a file with the private key; `-rawin` is needed for Ed25519, which signs the whole message itself rather than a hash prepared beforehand (without it, OpenSSL 3.0 refuses with an error). `pkeyutl -verify -pubin` checks a signature with a public key, and `-sigfile` names the signature to check. `echo "exit $?"` prints the exit status: 0 for a valid signature, 1 for a failure.

Now the reason a captured signature is worthless: the challenge is fresh every time, so replaying an old signature against a new challenge fails. An attacker who records one login can't reuse it:

**Linux**

```bash
# Server: make a new challenge for the next login
openssl rand -base64 24 > challenge2.txt
# Replay the OLD signature against the new challenge
openssl pkeyutl -verify -pubin -inkey jlee-passkey.pub -rawin -in challenge2.txt -sigfile sig1.bin
# Show the exit status (fails: a replayed signature is useless)
echo "exit $?"
```

```text
Signature Verification Failure
exit 1
```

In this demo a fresh challenge is enough because you made each one by hand. A real WebAuthn server has to do the bookkeeping: remember which challenge it issued for which login attempt, accept a signature over it only once, and expire it after a short time. And the authenticator doesn't sign the bare challenge: it signs a structure that also holds the origin the browser saw and a hash of the site's domain, which is how the origin binding above is enforced. You don't write that yourself; a maintained WebAuthn library does it.

The server stored only a public key, so a database breach leaks no login secret at all: the public key is useless to an attacker, because only the private key on Jordan's device can sign. There's no password to crack, no seed to steal, no code to phish. This is why major providers now push passkeys as the strongest common factor, and why "phishing-resistant MFA" in guidance from CISA and others means FIDO/WebAuthn (passkeys, security keys) or PKI-based smart cards, not TOTP.

You'll go deeper into what a logged-in session is, and how to end one, in [Sessions and logout](10-03_sessions.md) (Lesson 10.3).

The picture sums up this section: the three factor types, and how the methods you've met compare.

![Authentication factors come in three types. Something you know: a password or PIN, which can be guessed, phished or reused. Something you have: a phone with an authenticator app, a security key or a smart card. Something you are: a fingerprint or face, which NIST accepts only together with a physical authenticator. A password plus a backup password is one type twice, not MFA. A password plus a TOTP code is MFA, but the user types the code, so a real-time fake page can relay it. A passkey signs a fresh challenge with a key the user's device holds; nothing is typed and it only works for the real site, so it is phishing-resistant.](assets/10-02-mfa-factors.svg)

### Check your understanding

1. A site asks for a password and a "backup password" and calls it MFA. Explain to a friend whether it really is.
2. In the TOTP example the code changes every 30 seconds and can be used only once. Why is it still vulnerable to a real-time phishing site, when a passkey is not?
3. Why can't a convincing fake login page at `portal.lab.test.evil.example` capture anything useful from a passkey login, even if the user is fully fooled?

## Common mistakes

**Calling two secrets of the same type MFA.** A password plus a security question (or a backup password) is one factor type twice, phishable the same way. MFA requires two different types: know, have or are.

**Treating TOTP as phishing-proof.** TOTP stops credential stuffing and database theft, but a real-time fake page can relay the code within its 30-second window. For phishing resistance, use passkeys or hardware security keys.

**Storing passwords reversibly or with a fast hash.** Plaintext, encryption you can reverse, or a fast hash like SHA-256 all hand the attacker the passwords after a database breach. Use scrypt, Argon2id or bcrypt.

**Forcing frequent resets and complex composition.** Periodic forced changes and rigid rules push users to predictable patterns and reuse. Current NIST guidance favors long passphrases screened against breach lists, changed only on evidence of compromise.

**Assuming every passkey is locked to one device.** Synced passkeys follow your passkey provider account to your other devices, so protecting that account matters. Use device-bound keys where policy requires that the key never leave hardware.

## Try it

This takes about 40 minutes. Work in your Ubuntu 24.04 terminal (WSL2 or the lab guest) as an ordinary user. Every part runs in `~/m10lab/authentication`, the folder the worked examples made. Parts 1 to 3 need `totp.py`, and Part 5 needs `jlee-passkey.pub`. If either is missing, run the worked example blocks again first: they recreate the folder and the files. Only Part 4 needs `oathtool`, which needs sudo to install.

**Part 1: Check the TOTP implementation**

Purpose: confirm your `totp.py` matches the standard before you build on it.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/authentication
# Run the TOTP script
python3 totp.py
```

Expected: the same three lines as in the worked example. The first reads `RFC 6238 check (T=59, 8 digits): 94287082 expected 94287082`.

If it differs: `No such file or directory` means you aren't in the folder or `totp.py` is missing, so rerun the worked example block. A different number on the first line means a typing mistake in `hotp`: compare each line with the worked example, especially `>Q`, `0x0F` and `0x7FFFFFFF`.

**Part 2: Find the window edges**

Purpose: see that codes change at fixed 30-second boundaries counted from the epoch, not 30 seconds after you look.

Do: this script imports `totp`, `jlee_secret` and `now` from `totp.py` (importing a file also runs its print lines, so you see those three lines first), then prints the counter and code for several times around `now`:

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/authentication
# Write windows.py: prints the time-step counter and code at several offsets around now
cat > windows.py <<'PY'
from totp import totp, jlee_secret, now    # also runs totp.py's three print lines

for offset in (-30, 0, 9, 10, 15, 30):
    t = now + offset
    print("offset", offset, "counter", t // 30, "code", totp(jlee_secret, t))
PY
# Run it
python3 windows.py
```

Expected:

```text
RFC 6238 check (T=59, 8 digits): 94287082 expected 94287082
jlee's current code: 545464
code 30s earlier   : 248066
offset -30 counter 59778665 code 248066
offset 0 counter 59778666 code 545464
offset 9 counter 59778666 code 545464
offset 10 counter 59778667 code 832161
offset 15 counter 59778667 code 832161
offset 30 counter 59778667 code 832161
```

Look at the counter column: it should be the same for offsets 0 and 9 and go up by one at offset 10, because `now` is 20 seconds into its window. Offsets 10, 15 and 30 share the next counter and code.

If it differs: `ModuleNotFoundError: No module named 'totp'` means you're not in the folder that holds `totp.py`. If you don't see the three lines from `totp.py` first, you ran a different file.

**Part 3: Build a verifier with drift and replay rules**

Purpose: practice the server's side from "How a server checks a TOTP code": one step of drift, each code only once, constant-time comparison.

Do: the dictionary `last_used` remembers, per user, the last time step accepted; `last_used.get(user, -1)` returns -1 for a user with no accepted code yet. The test list tries, at fixed times, the previous window's code, the current code, the current code again, the current code a minute later, and a wrong code:

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/authentication
# Write verify_totp.py: a server-side check that accepts this step or one step back and rejects a reused code
cat > verify_totp.py <<'PY'
import hmac
from totp import totp, jlee_secret, now    # also runs totp.py's three print lines

STEP = 30
last_used = {}    # user -> last accepted time-step counter (a real server stores this durably)

def verify(user, secret, code, t):
    current = int(t // STEP)
    for counter in (current, current - 1):    # this window, or one step back for drift
        expected = totp(secret, counter * STEP)
        if hmac.compare_digest(expected, code):
            if counter <= last_used.get(user, -1):
                return "rejected: code already used"
            last_used[user] = counter
            return "accepted (step " + str(counter - current) + ")"
    return "rejected: wrong or expired code"

tests = [(now, "248066"), (now, "545464"), (now, "545464"), (now + 60, "545464"), (now, "000000")]
for t, code in tests:
    print(t, code, verify("jlee", jlee_secret, code, t))
PY
# Run the five test logins
python3 verify_totp.py
```

Expected:

```text
RFC 6238 check (T=59, 8 digits): 94287082 expected 94287082
jlee's current code: 545464
code 30s earlier   : 248066
1793360000 248066 accepted (step -1)
1793360000 545464 accepted (step 0)
1793360000 545464 rejected: code already used
1793360060 545464 rejected: wrong or expired code
1793360000 000000 rejected: wrong or expired code
```

After `totp.py`'s three lines, look for five verdicts in this order: `248066` accepted one step back, `545464` accepted in the current step, the same `545464` rejected as already used, `545464` a minute later rejected as wrong or expired, and `000000` rejected.

If it differs: if the repeated `545464` is accepted, check that `last_used[user] = counter` is inside the `if` and that the comparison is `<=`. If the late `545464` is accepted, check that the loop only tries `current` and `current - 1`.

**Part 4: Cross-check the window edge with oathtool (needs the install)**

Purpose: confirm with an independent implementation that the window edge is where Part 2 put it.

Do: this needs `oathtool`, installed with sudo as in the worked example, in WSL2 or the lab guest only. If you can't install it, skip this part; Part 2 already shows the edge.

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/authentication
# oathtool's code 9 seconds after the lab time
echo "now+9 : $(oathtool --totp -b -N @1793360009 JBSWY3DPEHPK3PXP)"
# oathtool's code 10 seconds after the lab time
echo "now+10: $(oathtool --totp -b -N @1793360010 JBSWY3DPEHPK3PXP)"
```

Expected:

```text
now+9 : 545464
now+10: 832161
```

The two codes should match the Part 2 lines for offsets 9 and 10.

If it differs: `oathtool: command not found` means it isn't installed. Codes that don't match Part 2 usually mean a typing mistake in the time or the secret.

**Part 5: A second passkey, and a signature from the wrong key**

Purpose: run enrollment and login yourself, and see that a signature verifies only with the matching public key. The `try-` file names keep Jordan's files from the worked example untouched.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/authentication
# Make a Try-it passkey (private key)
openssl genpkey -algorithm ed25519 -out try-passkey.key
# Extract its public key
openssl pkey -in try-passkey.key -pubout -out try-passkey.pub
# Make the first challenge
openssl rand -base64 24 > try-challenge1.txt
# Sign it with the Try-it private key
openssl pkeyutl -sign -inkey try-passkey.key -rawin -in try-challenge1.txt -out try-sig1.bin
# Verify with the matching public key and the same challenge
openssl pkeyutl -verify -pubin -inkey try-passkey.pub -rawin -in try-challenge1.txt -sigfile try-sig1.bin
# Show that exit status
echo "right key, same challenge: exit $?"
# Make a new challenge
openssl rand -base64 24 > try-challenge2.txt
# Verify the old signature against the new challenge
openssl pkeyutl -verify -pubin -inkey try-passkey.pub -rawin -in try-challenge2.txt -sigfile try-sig1.bin
# Show that exit status
echo "right key, new challenge: exit $?"
# Verify the signature with jlee's public key instead
openssl pkeyutl -verify -pubin -inkey jlee-passkey.pub -rawin -in try-challenge1.txt -sigfile try-sig1.bin
# Show that exit status
echo "jlee's key, same challenge: exit $?"
```

Expected:

```text
Signature Verified Successfully
right key, same challenge: exit 0
Signature Verification Failure
right key, new challenge: exit 1
Signature Verification Failure
jlee's key, same challenge: exit 1
```

One success with exit 0, then two failures with exit 1.

If it differs: an error about opening `jlee-passkey.pub` means the worked example's files are missing, so rerun its first block. An error saying the operation is not supported for this key type means `-rawin` is missing from a `pkeyutl` line.

**Part 6: Rank the methods**

Purpose: practice naming factor types, the attacks each method still falls to, and the ranking by phishing resistance.

Do: write a short note for Northstar, five to eight sentences or a small table, ranking these from least to most phishing-resistant: password only; password plus SMS code; password plus TOTP; password plus push approval with number matching; synced passkey; passkey on a hardware security key. For each, give the factor types, what a real-time fake login page gets, and one attack it still falls to.

Expected: an order that puts password only at the bottom, the code and push methods in the middle, and both kinds of passkey at the top, with the reason for each.

If it differs: compare your note with the answer under "Check your answers" and reread "Passwords, done as well as passwords can be" and the passkey sections.

## Summary

- Passwords are a shared *something you know* secret: guessable, phishable, reusable and leakable, and still one of the most common causes of account takeover.
- Store passwords with a slow, salted hash and screen against breach lists, but accept that storage protects the database, not the login.
- Authentication factors are something you know, have or are; MFA requires two different types, so stealing one secret isn't enough.
- TOTP is a *something you have* code built from HMAC; it resists credential stuffing and database theft but not real-time phishing, because the user types it.
- Passkeys (WebAuthn/FIDO2) replace the shared secret with a key pair: the private key stays with the user's authenticator or passkey provider, the server stores only the public key.
- A passkey login signs a fresh random challenge, so there's nothing to phish, captured signatures can't be replayed, and a breached server leaks no login secret.
- Passkeys and hardware keys are phishing-resistant because the secret is never typed and is bound to the real site's origin.
- A biometric match is a score against a threshold: raising it lowers false matches and raises false non-matches, and copies need presentation attack detection.

### Key terms

- **Multi-factor authentication (MFA):** Requiring evidence from two or more different factor types.
- **Authentication factor:** Evidence of identity, of type something you know, something you have, or something you are.
- **Credential stuffing:** Trying username-and-password pairs leaked from one breach against many other services.
- **Time-based one-time password (TOTP):** A short code derived from a shared secret and the current time, changing every interval, defined in RFC 6238.
- **Passkey:** A key pair used for login, where the private key stays with the user's authenticator or passkey provider and the server holds only the public key.
- **WebAuthn:** The W3C web standard for passkey authentication, part of FIDO2.
- **Challenge:** A fresh random value the server sends to be signed, so each login is unique and replays fail.
- **Phishing resistance:** The property of an authentication method that a fake login site cannot capture anything usable from it.
- **False match rate (FMR):** The share of impostor comparisons a biometric system wrongly accepts as a match.
- **False non-match rate (FNMR):** The share of genuine comparisons a biometric system wrongly rejects.
- **Presentation attack detection (PAD):** Automatically detecting a fake or copied biometric presented to the sensor, for example by liveness detection.

## Check your answers

1. **No.** Both are *something you know*, so they're one factor type used twice. An attacker who phishes or guesses one can do the same to the other; MFA needs a second, different type, such as something you have.
2. **Because the user reads the code and types it, so a fake page can ask for it and relay it to the real site within the 30-second window.** The code is short-lived, but it is still typed and transmitted at login, which is where a real-time phishing proxy catches it and uses it first. A passkey has nothing to type: it signs a challenge bound to the real origin, so the fake page gets nothing.
3. **Because WebAuthn binds the passkey to the real site's origin, and the private key is never sent to any site.** The look-alike domain isn't `portal.lab.test`, so the authenticator won't sign for it, and there's no secret typed in for the page to steal anyway.

**Try it answers.**

- Part 1: the first line reads `RFC 6238 check (T=59, 8 digits): 94287082 expected 94287082`, followed by `545464` and `248066` for Jordan.
- Part 2: the counter changes between offsets 9 and 10. 1793360000 // 30 is 59778666, and that window runs from 1793359980 to 1793360009, so `now` is 20 seconds in. Offsets 0 and 9 give `545464`, offset -30 gives `248066`, and offsets 10, 15 and 30 all fall in the next window and share one code. So `now + 15` is not in the same window as `now`: windows are fixed by the epoch, not by when you look. A server also accepts the immediately previous code, to tolerate clock drift and a user who types slowly, but RFC 6238 recommends no more than one step back.
- Part 3: `248066` is accepted one step back because it matches `current - 1`; `545464` is accepted because its step is newer than the last one used; the repeat is rejected because its step is not newer than the last accepted step; a minute later `545464` is two steps old, outside the window; `000000` matches nothing. What the teaching verifier still lacks: an attempt limit, `last_used` kept somewhere that survives a restart, and secrets stored protected rather than in the script.
- Part 4: the two codes are the same as Part 2's offsets 9 and 10, so an independent tool puts the window edge in the same place.
- Part 5: the first verify prints `Signature Verified Successfully` (exit 0). The new challenge fails (`Signature Verification Failure`, exit 1) because the signature was over a different message, and Jordan's public key fails (exit 1) because it can only verify signatures made by Jordan's private key. That's why the server must look up the public key stored for the account that's logging in.
- Part 6: password only (know) gives a fake page the whole reusable secret and still falls to stuffing and guessing. Password plus SMS code (know plus have) gives it the password and a relayable code, and SMS also falls to SIM swap, which is why NIST restricts it. Password plus TOTP (know plus have) gives it the password and a code usable for its window. Push with number matching (know plus have) stops blind approvals, but a real-time page can still show the user the number and relay the login. A synced passkey (have, usually unlocked by something you are or know) gives a fake page nothing, because the browser won't use it on the wrong domain; its risk moves to the passkey provider account. A passkey on a hardware security key also gives nothing, and the key can't be copied off the device, which is why only device-bound keys reach AAL3.

## Sources and further reading

- NIST, [SP 800-63B-4: Authentication and Authenticator Management](https://pages.nist.gov/800-63-4/sp800-63b.html) (Revision 4, final July 2025): factors, password rules in section 3.1.1.2 (15-character minimum for a password used alone, 8 with MFA, at least 64 should be allowed, no composition rules, hints or forced periodic changes, blocklist screening, paste and password managers allowed), rate limiting to 100 consecutive failures (3.2.2), biometrics only with a physical authenticator (3.2.3), OTP not phishing-resistant and accepted only once (3.1.4), restricted PSTN/SMS (3.1.3.3 and 3.2.9), syncable authenticators up to AAL2 but not AAL3, and the AAL2 requirement to offer a phishing-resistant option.
- IETF, [RFC 6238: TOTP: Time-Based One-Time Password Algorithm](https://www.rfc-editor.org/rfc/rfc6238.html) and [RFC 4226: HOTP](https://www.rfc-editor.org/rfc/rfc4226.html): the algorithm, its test vectors, the 128-bit minimum secret length (RFC 4226), and the one-step drift allowance and one-time use rule (RFC 6238 section 5.2).
- 23andMe Holding Co., [Form 8-K/A](https://www.sec.gov/Archives/edgar/data/1804591/000119312523287449/d242666d8ka.htm) (filed December 1, 2023): the credential-stuffed accounts (0.1% of user accounts) and the DNA Relatives profiles reached through them.
- W3C, [Web Authentication (WebAuthn) Level 3](https://www.w3.org/TR/webauthn-3/) (Recommendation, August 25, 2026) and FIDO Alliance, [How passkeys work](https://fidoalliance.org/passkeys/): challenge-response, origin binding and key storage.
- CISA, [Implementing Phishing-Resistant MFA](https://www.cisa.gov/sites/default/files/publications/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf): why FIDO/WebAuthn and PKI-based smart cards, not TOTP, count as phishing-resistant; push bombing and number matching; SMS as a last resort.
- Verizon, [2025 Data Breach Investigations Report news release](https://www.verizon.com/about/news/2025%2Ddata%2Dbreach%2Dinvestigations%2Dreport) (April 23, 2025): credential abuse as the top initial access vector (22%, against 20% for vulnerability exploitation).
- Verizon, [Vulnerability exploitation top breach entry point, 2026 industry-wide DBIR finds](https://www.verizon.com/about/news/breach-industry-wide-dbir-finds) (May 19, 2026) and the [2026 DBIR executive summary](https://www.verizon.com/business/resources/executivebriefs/dbir-2026-executive-summary.pdf): vulnerability exploitation rose to 31% as the initial access vector and overtook credential abuse, down to 13%.
- NIST SP 800-63B-4, section 3.2.3, Use of Biometrics (read December 10, 2026): FMR and FNMR, the threshold choice, the reasons for limited use, FMR of one in 10,000 for all demographic groups, FNMR below 5%, ISO/IEC 19795-1 testing, PAD (required for face, recommended for iris and fingerprint, no voice), the five or ten attempt limits and local comparison.
- NIST Computer Security Resource Center Glossary, [false match rate](https://csrc.nist.gov/glossary/term/false_match_rate) and [presentation attack detection](https://csrc.nist.gov/glossary/term/presentation_attack_detection) (read December 10, 2026).

---

Previous: [Authentication, authorization and accounting](10-01_aaa.md) (Lesson 10.1)

[Module 10 overview](00_Module_overview.md)

Next: [Sessions and logout](10-03_sessions.md) (Lesson 10.3)
