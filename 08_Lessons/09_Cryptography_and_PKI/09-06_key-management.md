# Lesson 9.6: Managing keys and secrets

Module 9: Cryptography and PKI · about 95 minutes · status: published · facts checked 2026-10-30

## Why this matters

Every lesson in this module has rested on one assumption: that the private keys and passphrases stay secret. AES is unbreakable in practice, a signature is unforgeable, TLS is safe, all of it only as long as the key is. Cryptography moves the problem from "protect the data" to "protect the key", and that last problem is where most real failures happen.

They happen in dull ways. A private key committed to a Git repository. An API token pasted into a config file that ships to a hundred machines. A signing key that one engineer generated on their laptop three years ago and nobody can rotate because nobody knows where the only copy is. The 2016 Uber breach you saw in Module 8 was exactly this: a cloud access key stored in a private code repository, which intruders reached by logging in with passwords leaked in other breaches. No algorithm was broken; a key was mismanaged.

This lesson is about the life of a key or secret: making it, storing it, limiting who can reach it, rotating it, and destroying it. It covers how to store secrets on a single machine, and the systems organizations use to manage secrets at scale. Keys are the crown jewels of a cryptographic system, and managing them is a security discipline in its own right.

## Before you start

This lesson builds on these:

- A Linux terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest. Every block here runs as an ordinary user, with no root and no network. The outputs shown here were captured in WSL2 Ubuntu 24.04 (OpenSSL 3.0.13, GnuPG 2.4.4) in November 2026.
- A secret is any value that grants access (a password, API token or private key), from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6), and rotating a secret means revoking the exposed one and issuing a new one, from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7).
- Private keys stay on their owner's machine and a passphrase encrypts a private key file, from [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4).
- Secrets belong in environment variables or files, never in code or on the command line where the process list exposes them, from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6).
- Linux file permissions, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2).

## What you'll be able to do

- Describe the stages of a key or secret's lifecycle and what can go wrong at each.
- Store a private key on a single machine with correct permissions and an encrypting passphrase.
- Explain the trade-offs of where a secret lives: environment variable, file, keyring, HSM or cloud KMS.
- Explain what a secret manager adds over a file, including rotation, access control and audit.

## Key and secret lifecycle

### The problem

A key isn't a thing you set once. Northstar's release-signing key from Lesson 9.3, the portal's TLS private key, the API tokens its scripts use: each is born, used, and should eventually die, and each stage is a chance to leak it or lose control of it. Treating a key as permanent is itself the mistake.

### The stages

Think of a key or secret as moving through stages, each with its own risk:

- **Generation.** The key is created. It must come from a good random source (Lesson 9.3): a key from a weak generator is guessable no matter how strong the algorithm. Generate it where it will live, so it never has to travel.
- **Storage.** The key sits somewhere between uses. This is where most leaks happen: a key in a repository, a world-readable file, a backup nobody secured. The next concept is all about this.
- **Distribution.** The key, or access to it, reaches the systems that need it. A private key ideally never moves; what moves is a public key, or a short-lived credential derived from the secret.
- **Use.** The key does its job. The risk here is exposure in memory, in logs, in the process list, or through a service that can be tricked into using it for the wrong thing.
- **Rotation.** The key is replaced on a schedule, and immediately if it may be exposed. Rotation limits how long any one key is worth stealing, and it only works if you knew where all the copies were.
- **Revocation and destruction.** The old key is invalidated (a certificate revoked, a token disabled) and its copies are securely deleted. A key that's "no longer used" but still valid and still lying around is still a liability.

The picture lines up the six stages with the risk this lesson names for each.

![The six stages of a key or secret's life, each with what typically goes wrong. Generation: a weak random source makes the key guessable. Storage: a key in a repository, a world-readable file or an unsecured backup. Distribution: copying a private key around instead of sending a public key. Use: exposure in memory, logs or the process list. Rotation: impossible if nobody knows where every copy is. Revocation and destruction: an old key still valid and still lying around. The cycle repeats when a rotated key is replaced by a new one.](assets/09-06-key-lifecycle.svg)

These six stages are a working simplification. The standard reference, NIST SP 800-57 Part 1 (Revision 5 from 2020 is final; a Revision 6 draft appeared in December 2025), tracks a key through states such as pre-activation, active, suspended, deactivated, compromised and destroyed, and calls the period a key may be used its cryptoperiod: that's what sets a rotation schedule.

Two principles run through all of it. Least privilege (from Lesson 1.3) applies to keys: each key should do one job, and each person or service should reach only the keys it needs. And separation: the key that protects data should not sit next to that data, or the thief who takes one takes both.

### Worked example: a key's permissions and passphrase

Two basic protections for a private key on a machine. This lesson's blocks work in their own folder, `~/m09lab/keys`, and the first block creates it. First, permissions. When OpenSSL writes a new private key file, it makes it readable only by its owner:

**Linux**

```bash
# Make the key-management lab folder and move into it
mkdir -p ~/m09lab/keys && cd ~/m09lab/keys
# Generate an Ed25519 signing key
openssl genpkey -algorithm ed25519 -out signing.key
# Show the key file's permissions and name (%A: rwx form, %n: name)
stat -c '%A %n' signing.key
```

```text
-rw------- signing.key
```

What the commands do: `openssl genpkey` generates a private key, `-algorithm ed25519` picks Ed25519 (a modern signature algorithm), and `-out` names the file to write. `stat -c '%A %n'` prints only the permission string (`%A`) and the file name (`%n`); it's the same mode string `ls -l` shows in its first column.

`-rw-------` means owner read and write, nothing for group or others. Compare the danger: `chmod 644 signing.key` would make it `-rw-r--r--`, readable by every account on the system. For a private key, that's a leak waiting to happen. SSH refuses to use a key with loose permissions for exactly this reason.

Where does that mode come from? When OpenSSL creates a new private key file, it asks the system for mode 0600 (owner read and write only), and your umask (Lesson 3.2) can only take permission bits away, never add them. The catch: this only happens when the file is new. If `signing.key` already exists, OpenSSL replaces its contents but keeps its old permissions, so a key written over a `-rw-r--r--` file stays readable by everyone. Run `stat` after writing any key, and `chmod 600` it when in doubt.

Second, a passphrase. A key file can itself be encrypted, so a stolen copy is useless without the passphrase (which is turned into a key, as in Lesson 9.1):

**Linux**

```bash
# Generate a 2048-bit RSA key and store it encrypted with AES-256-CBC under a passphrase (-pass pass: gives it on the command line, lab only)
openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -aes-256-cbc -pass pass:LAB-passphrase-demo -out enc.key
# Show the first two lines: the PEM header says ENCRYPTED PRIVATE KEY
head -2 enc.key
```

```text
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFLTBXBgkqhkiG9w0BBQ0wSjApBgkqhkiG9w0BBQwwHAQItpH+APZKd9UCAggA
```

Reading the command: `-quiet` hides the progress dots OpenSSL otherwise prints while it generates an RSA key, `-algorithm RSA` with `-pkeyopt rsa_keygen_bits:2048` asks for a 2048-bit RSA key (`-pkeyopt` passes a setting to the chosen algorithm), `-aes-256-cbc` says to encrypt the key file with AES-256 in CBC, one of the modes of operation from Lesson 9.2, and `-pass pass:LAB-passphrase-demo` supplies the passphrase; the `pass:` prefix means "the text after the colon is the passphrase itself". `head -2` prints the first two lines of the file.

The header says `ENCRYPTED PRIVATE KEY`. The second line is base64 (Lesson 2.1) that starts with the key's encryption parameters. Decoded, those bytes name the scheme OpenSSL used, called PBES2: a slow password-based function, PBKDF2 with HMAC-SHA256, turns the passphrase plus a random 8-byte salt into the AES key, repeating its work 2048 times. The random salt is why yours won't match anyone else's. 2048 rounds is light next to the 600,000 that OWASP recommends for PBKDF2-HMAC-SHA256 when storing passwords, so an attacker with a stolen copy can guess fast: the passphrase itself has to be long and random. Using it needs the passphrase; the wrong one fails:

**Linux**

```bash
# Try to open the encrypted key with the wrong passphrase (-noout: print nothing if it opens)
openssl pkey -in enc.key -passin pass:wrong -noout
# Show the exit status
echo "exit $?"
```

```text
Could not read key from enc.key
4087F5DD057D0000:error:1608010C:STORE routines:ossl_store_handle_load_result:unsupported:../crypto/store/store_result.c:151:
4087F5DD057D0000:error:1C800064:Provider routines:ossl_cipher_unpadblock:bad decrypt:../providers/implementations/ciphers/ciphercommon_block.c:124:
4087F5DD057D0000:error:11800074:PKCS12 routines:PKCS12_pbe_crypt_ex:pkcs12 cipherfinal error:../crypto/pkcs12/p12_decr.c:86:maybe wrong password
exit 1
```

`openssl pkey` reads and processes a key: `-in enc.key` names the file, `-passin pass:wrong` gives the passphrase to try (the same `pass:` form as before), and `-noout` says to load the key without printing it. `echo "exit $?"` then prints the exit status of the `openssl` command, which the shell keeps in `$?` (Lesson 3.1).

OpenSSL's first line says it could not read the key from `enc.key`. The lines after it are library error messages, one of them naming the failed decrypt; each starts with a number that changes from run to run, so don't match on them. The exit status 1 is what a script should check.

(The passphrase is on the command line only because this is a throwaway lab key; a real one would be typed at a prompt or read from a protected file, never left in shell history.) Permissions and a passphrase are defense in depth: permissions keep other users out, and the passphrase protects the key if a copy escapes anyway, in a backup or a snapshot.

### Check your understanding

1. At which lifecycle stage do most key leaks happen, and give two concrete examples.
2. Why generate a key on the machine where it will be used, rather than creating it centrally and copying it out?
3. An analyst has protected a signing key with strict file permissions. Why is an encrypting passphrase still worth adding?

## Keys and secret stores

### The problem

Northstar's scripts need an API token, its portal needs a TLS private key, and an analyst needs a signing key. Each has to live somewhere the right program can read it and nothing else can. "Somewhere" has a spectrum of options, from a plain file to dedicated hardware, and the right choice depends on how valuable the secret is and how it's used.

### Where a secret can live

From least to most protection:

- **In code.** Never. A secret written into a script or committed to a repository is exposed to everyone with the code and everyone with the repository's history, as Lesson 8.7 showed: deleting it in a later commit leaves it in the history. This is how the Uber key leaked: a private repository is still only as safe as every account that can read it.
- **In an environment variable.** Better: the secret is out of the code and set at run time. Its weaknesses are that child processes inherit it, that some tools log the whole environment on a crash, and that other processes running as the same user, and root, can read a process's starting environment from `/proc/PID/environ` (Lesson 8.6). Fine for a token passed to one process; not a vault.
- **In a file with strict permissions.** A `-rw-------` file the service reads at startup, outside the repository. This is the common baseline for a TLS key or an SSH key, and it's only as strong as the permissions and the machine.
- **In the OS keyring or secret store.** Desktop Linux has the GNOME Keyring; macOS has the Keychain; Windows has DPAPI and the Credential Manager. These encrypt secrets at rest and unlock them with the user's login. How well they keep one application out of another's secrets varies: on Apple systems a system service decides which keychain items each app may read, but on a Linux desktop any program running in your session can ask GNOME Keyring for your secrets, and Windows DPAPI lets any program running as you decrypt what it protected for you. They protect against other users and a stolen disk far more than against malware running as you.
- **In a hardware security module (HSM) or a TPM.** A **hardware security module (HSM)** is a dedicated device that generates and stores keys and performs crypto operations without releasing the private key in readable form. A key created as non-exportable can be used but never extracted, so even a full compromise of the server can't steal it, only use it while the attacker has access. (Exportability is a setting: an HSM can usually export a key that allows it, normally wrapped, meaning encrypted under another key, for backup.) A TPM (Lesson 2.6) does this at a smaller scale for one machine. HSMs are tested against FIPS 140-3, the US government standard for cryptographic modules; older FIPS 140-2 certificates moved to NIST's historical list on September 21, 2026.
- **In a cloud key management service (KMS).** A cloud **key management service (KMS)**, such as those from the major cloud providers, holds keys, usually in managed HSMs (some services also offer cheaper software-protected keys), and gives applications an API to encrypt, decrypt or sign without seeing the key, with access control and logging built in. For bulk data the usual pattern is envelope encryption, the same shape as hybrid encryption in Lesson 9.2: the application encrypts the data locally with a fresh data key, asks the KMS to encrypt that data key under a KMS key that stays inside the service, and stores the encrypted data key next to the data. AWS, for example, states that its KMS keys never leave its FIPS 140-3 Security Level 3 validated HSMs unencrypted. The cloud module covers KMS services in depth.

The pattern across all of these: the fewer places a secret exists in readable form, and the shorter its life there, the smaller the attack surface. The best options never expose the key at all; the application asks the store to do the operation.

### Worked example: a key file and an encrypted secret store on one machine

On a single machine without an HSM, two tools do a lot. First, a key file with correct permissions, generated earlier in this lesson, used as-is. Second, an encrypted container for a group of secrets, so they aren't sitting in plaintext. Here `gpg` encrypts a secrets file symmetrically (a passphrase, as in Lesson 9.1), with lab values:

**Linux**

```bash
# Write a lab secrets file with two fake values
printf 'DB_PASSWORD=lab-only-not-real\nAPI_TOKEN=ns-demo-token-not-a-secret\n' > secrets.env
# Encrypt it with a passphrase (--symmetric, AES256) into secrets.env.gpg;
# --batch and --pinentry-mode loopback take the passphrase from the command line instead of a prompt (lab only)
gpg --batch --pinentry-mode loopback --symmetric --cipher-algo AES256 \
  --passphrase LAB-demo -o secrets.env.gpg secrets.env
# Ask file what kind of data the encrypted file holds
file secrets.env.gpg
```

```text
gpg: directory '/home/analyst/.gnupg' created
gpg: keybox '/home/analyst/.gnupg/pubring.kbx' created
secrets.env.gpg: PGP symmetric key encrypted data - AES with 256-bit key salted & iterated - SHA512 .
```

The options one by one: `--symmetric` encrypts with a passphrase rather than someone's public key, and `--cipher-algo AES256` picks AES with a 256-bit key (spelling it out means the result doesn't depend on the installed version's default). `--passphrase LAB-demo` supplies the passphrase, but `gpg` only accepts it with two other options: `--batch`, which means never ask questions, and `--pinentry-mode loopback`. Normally a small helper program called pinentry asks you for the passphrase; loopback sends that question back to `gpg`, which answers it with `--passphrase`. `-o secrets.env.gpg` (short for `--output`) names the encrypted file; `.gpg` is just the usual ending for GnuPG output. `file` guesses a file's type from its contents. The first time `gpg` runs in a fresh home folder it also prints a line or two saying it created its `~/.gnupg` directory and keybox; that's one-time setup, not an error. `file` recognizes the result as PGP symmetric-key encrypted data and names AES with a 256-bit key. "salted & iterated - SHA512" says how the passphrase became that key: a random salt and many rounds of SHA-512, the same idea as PBKDF2 in the key file above. Without the passphrase it's unreadable.

If you run the block above a second time, delete `secrets.env.gpg` first or add `--yes`: in batch mode `gpg` won't overwrite an existing output file without it, and stops with `File exists`.

Now delete the plaintext, so only the encrypted file is left at rest, and decrypt it when a program (or a person) needs it:

**Linux**

```bash
# Delete the plaintext secrets file
rm secrets.env
# List the folder: only the encrypted copy is left
ls
# Decrypt it to the screen with the passphrase (--quiet: fewer messages)
gpg --batch --quiet --pinentry-mode loopback --decrypt --passphrase LAB-demo secrets.env.gpg
```

```text
enc.key
secrets.env.gpg
signing.key
DB_PASSWORD=lab-only-not-real
API_TOKEN=ns-demo-token-not-a-secret
```

`--decrypt` writes the recovered plaintext to standard output, your screen, unless you add `-o`; `--quiet` hides `gpg`'s informational lines. `ls` shows the two key files and `secrets.env.gpg`, with no plaintext beside them. One honest limit: `rm` removes the file's name, not its contents. On any disk the old blocks linger until something reuses them, and an overwriting tool such as `shred` can't promise to fix that: its manual warns that it assumes the file system overwrites data in place, which journaling file systems in some modes and SSDs don't guarantee, and that backups may still hold copies. The plaintext also reached the disk the moment `printf` wrote it. That's one more reason to keep plaintext secrets off disk in the first place.

(The passphrase is on the command line only for this lab; normally `gpg` prompts for it, keeping it out of the process list and shell history, the leak you saw in Lesson 8.6. When you type the passphrase at that prompt, `gpg-agent`, the background helper that handles passphrases for `gpg`, caches it, by default for 10 minutes (600 seconds) after its last use, so decrypting soon after may not ask again. That's convenience, not a sign the file is unprotected; `--no-symkey-cache` turns this cache off.) This is defense in depth on one host: the secrets live encrypted, and the passphrase that unlocks them is never written beside them. It doesn't scale to many machines and many secrets, though. That's what the next concept is for.

### Check your understanding

4. Rank these for a TLS private key, safest first, and say why: an environment variable, a line in the application's source, a `-rw-------` file, an HSM.
5. What does an HSM protect against that a strict-permission key file does not?
6. Why delete the plaintext `secrets.env` after encrypting it, rather than keeping both?

## Secret managers and vaults

### The problem

Northstar is small today, but imagine it with fifty services, each needing database passwords, API tokens and certificates, across many machines, with people joining and leaving. Files and environment variables don't answer the questions that now matter: who can read which secret, when was it last read, how do we change a leaked secret everywhere at once, and how do we avoid a long-lived secret sitting in a file for years.

### What a secret manager adds

A **secret manager** (or vault) is a service that stores secrets centrally and hands them out under access control, with an audit trail. Examples include HashiCorp Vault and OpenBao, and the cloud providers' secret managers. Over a file, a secret manager adds:

- **Access control.** Each service or person authenticates and gets only the secrets its policy allows, enforcing least privilege across the whole organization rather than per file.
- **Audit.** Every read is logged: who fetched which secret, when. After an incident, that log tells you what was exposed. A file gives you nothing.
- **Rotation.** The manager can change a secret and update the systems that use it, so rotation becomes routine instead of a feared manual operation.
- **Dynamic secrets.** The most powerful idea: instead of storing a long-lived database password, the vault creates a short-lived credential on demand when a service asks, valid for minutes or hours, and expires it automatically. A **dynamic secret** is one generated on request with a built-in expiry, so a leaked credential is worthless almost immediately and no permanent secret sits in a file at all. This is the vault version of the short-lived certificate idea from Lesson 9.4.
- **A lease.** Each issued secret carries a **secret lease**: a time-to-live after which it's revoked unless renewed. Leases make expiry the default and turn "rotate everything now" into revoking leases.

A secret manager is not magic. It becomes the single most valuable target in the environment, so it has to be hardened, highly available, and carefully access-controlled, and the credential a service uses to authenticate to the vault is itself a secret that has to start somewhere (the "secret zero" problem, usually solved by a short-lived identity the platform provides). But it replaces dozens of unmanaged secrets in files with one managed, audited, rotatable system.

This lesson doesn't run a vault (the tools aren't in the lab, and a real deployment is a project in itself), so this concept is described rather than demonstrated. The ideas, least privilege, audit, rotation, short-lived credentials, are what to carry forward; you'll meet concrete cloud versions in the cloud module.

### Worked example: a database password before and after a vault

No vault runs in this lab, so reason through one change. Today Northstar's reporting service reads its database password from a file, `db.conf`, deployed to five servers. The password is the same on all five, it was set eighteen months ago, and nobody is sure which other scripts also have a copy. If it leaks, someone must find every copy, pick a new password, and update all of them at once without breaking the service, and there's no record of who ever read the file.

Now trace the same service with a vault issuing dynamic secrets. At startup the service authenticates to the vault with a short-lived platform identity, and asks for a database credential. The vault creates a brand-new database user valid for one hour, hands back that username and password, and writes a log line: this service, this credential, this time. The service uses it, and in an hour the vault deletes that database user whether or not anyone remembers to.

Walk through a leak in each case. With `db.conf`, a copied file gives an attacker the real password until a human notices and rotates it everywhere, and the audit question "what did they access" has no answer. With the vault, a captured credential stops working within the hour on its own, the permanent password never existed to steal, and the log shows exactly which credential was issued and when. The reasoning shows why the vault's value isn't encryption (the file could be encrypted too) but lifecycle: access control, a short life, and a record.


### Check your understanding

7. Name two things a secret manager gives you that a strict-permission secrets file does not.
8. What is a dynamic secret, and why does it reduce the damage of a leak compared with a stored password?
9. A vault centralizes every secret in the organization. Why is that both its main benefit and its main risk?

## Common mistakes

**Committing a secret to a repository.** Code and its history travel widely, and a secret in either is exposed and stays in the history after deletion. Keep secrets out of code entirely, and if one is committed, rotate it, don't just delete it.

**Leaving a key world-readable.** A private key at `-rw-r--r--` can be read by any account on the system. Keep keys at `-rw-------`, and prefer a store that never exposes the key at all.

**Treating an environment variable as secure storage.** It's better than hard-coding, but it's inherited by child processes and can appear in crash dumps and logs. Use it for handoff to one process, not as the vault.

**Never rotating.** A key that's never changed is a key that's been exposed for its whole life if it ever leaked. Rotate on a schedule and immediately on suspected exposure, which means knowing where every copy is.

**Standing credentials where short-lived ones would do.** A permanent database password in a file is a standing liability. Prefer dynamic, short-lived credentials from a secret manager so a leak expires on its own.

## Try it

This takes about 35 minutes, in your WSL2 Ubuntu terminal or the lab guest, as your ordinary user. Use only lab values. Everything happens in a new folder, `~/m09lab/keys/tryit`, so the worked examples' files stay untouched; no part needs a file from earlier in the lesson, so you can do every part even if you skipped the worked examples. On macOS the `openssl` command is LibreSSL, whose options and messages differ: use WSL2 or the lab guest. On a newer distribution with OpenSSL 3.2 or later, error lines may be worded differently, so judge by the exit status.

**Part 1: Permissions on a new key**

Purpose: see the mode OpenSSL gives a new private key, what a loose mode looks like, and the trap of writing a key over an existing file.

Do: run this block. `umask` prints your current umask (Lesson 3.2); `rm -f` removes an old `try.key` if you're repeating the part and stays quiet if there isn't one.

**Linux**

```bash
# Make the Try-it folder and move into it
mkdir -p ~/m09lab/keys/tryit && cd ~/m09lab/keys/tryit
# Remove any earlier try.key (-f: no error if it doesn't exist)
rm -f try.key
# Show this shell's umask (the permissions new files will NOT get)
umask
# Generate a key into try.key
openssl genpkey -algorithm ed25519 -out try.key
# Show its permissions
stat -c '%A %n' try.key
# Make it readable by everyone (644)
chmod 644 try.key
# Show its permissions again
stat -c '%A %n' try.key
# Generate a new key into the same, already existing file
openssl genpkey -algorithm ed25519 -out try.key
# Show its permissions now
stat -c '%A %n' try.key
# Make it readable and writable by you only (600)
chmod 600 try.key
# Show the final permissions
stat -c '%A %n' try.key
```

```text
0022
-rw------- try.key
-rw-r--r-- try.key
-rw-r--r-- try.key
-rw------- try.key
```

Then write one sentence on why the loose mode is dangerous.

Expected: a four-digit umask such as `0022` or `0002`, then four mode lines: `-rw-------` for the new key, `-rw-r--r--` after `chmod 644`, still `-rw-r--r--` after the second `genpkey` (a new key, but the old loose permissions), and `-rw-------` after `chmod 600`.

If it differs: if the first mode line isn't `-rw-------`, run `openssl version` and check you're on OpenSSL 3.x. If the third mode line shows `-rw-------`, your OpenSSL resets the mode of an existing file; the habit is the same either way: check with `stat` after writing any key.

**Part 2: A passphrase-protected key, wrong and right**

Purpose: confirm an encrypted key file and see that only the right passphrase opens it, using the exit status a script would check.

Do: run this block and record both exit statuses. `2>/dev/null` throws away standard error, the error lines you already met in the worked example, so only the exit status shows.

**Linux**

```bash
# Work in the Try-it folder
cd ~/m09lab/keys/tryit
# Generate a 2048-bit RSA key stored encrypted under the passphrase LAB-demo
openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -aes-256-cbc -pass pass:LAB-demo -out try-enc.key
# Show the PEM header line
head -1 try-enc.key
# Try to open it with the wrong passphrase (errors discarded)
openssl pkey -in try-enc.key -passin pass:wrong -noout 2>/dev/null
# Show that exit status
echo "wrong passphrase: exit $?"
# Open it with the right passphrase
openssl pkey -in try-enc.key -passin pass:LAB-demo -noout
# Show that exit status
echo "right passphrase: exit $?"
```

```text
-----BEGIN ENCRYPTED PRIVATE KEY-----
wrong passphrase: exit 1
right passphrase: exit 0
```

Expected: `-----BEGIN ENCRYPTED PRIVATE KEY-----`, then `wrong passphrase: exit 1`, then `right passphrase: exit 0`.

If it differs: if the header reads `BEGIN PRIVATE KEY` without `ENCRYPTED`, the `-aes-256-cbc` option was lost; check that the backslash is the last character of the first `openssl` line. If both statuses are 0, check that the first attempt really says `pass:wrong`. To see the hidden error lines, run the wrong attempt again without `2>/dev/null`.

**Part 3: An encrypted secrets file, round trip**

Purpose: encrypt a file of fake secrets, remove the plaintext, show that a wrong passphrase fails, and prove the decrypted text matches the original byte for byte.

Do: run this block. `sha256sum` prints a checksum (Lesson 8.8) of the file before encryption; the last command pipes the decrypted text straight into `sha256sum`, so the plaintext never lands on disk again. `--yes` lets `gpg` overwrite `try-secrets.env.gpg` if you repeat the part.

**Linux**

```bash
# Work in the Try-it folder
cd ~/m09lab/keys/tryit
# Write the lab secrets file
printf 'DB_PASSWORD=lab-only-not-real\nAPI_TOKEN=ns-demo-token-not-a-secret\n' > try-secrets.env
# Record its SHA-256 digest so you can compare after decrypting
sha256sum try-secrets.env
# Encrypt it with the passphrase into try-secrets.env.gpg (--yes: overwrite an old copy without asking)
gpg --batch --yes --pinentry-mode loopback --symmetric --cipher-algo AES256 \
  --passphrase LAB-demo -o try-secrets.env.gpg try-secrets.env
# Delete the plaintext
rm try-secrets.env
# List what is left
ls
# Try to decrypt with the wrong passphrase
gpg --batch --quiet --pinentry-mode loopback --decrypt --passphrase wrong \
  try-secrets.env.gpg
# Show that exit status
echo "wrong passphrase: exit $?"
# Decrypt with the right passphrase and hash the output: it should match the digest above
gpg --batch --quiet --pinentry-mode loopback --decrypt --passphrase LAB-demo \
  try-secrets.env.gpg | sha256sum
```

```text
de0066bcc8aeb1600f5bd47ea3eba9b2ff3f4aedef3f4be541e33ecaa67e32f5  try-secrets.env
try-enc.key
try-secrets.env.gpg
try.key
gpg: decryption failed: Bad session key
wrong passphrase: exit 2
de0066bcc8aeb1600f5bd47ea3eba9b2ff3f4aedef3f4be541e33ecaa67e32f5  -
```

Expected: a 64-character checksum followed by `try-secrets.env`; then `ls` lists `try-enc.key`, `try-secrets.env.gpg` and `try.key`, with no `try-secrets.env`; then an error line from `gpg` and a non-zero exit status for the wrong passphrase, with no secret lines printed; then the same 64-character checksum followed by `-`, which stands for standard input. Because the input is fixed, your checksums match everyone's. If this is your first `gpg` run, you may also see the one-time directory and keybox lines from the worked example.

If it differs: if the wrong passphrase prints the two secret lines, `gpg` didn't use your `--passphrase`; check that `--batch` and `--pinentry-mode loopback` are both present. If you left those options out and typed the passphrase at a prompt instead, `gpg-agent` may have cached it, so a later decrypt doesn't ask at all; run `gpgconf --kill gpg-agent` to stop the agent and clear its cache, or add `--no-symkey-cache`. If the two checksums differ, compare your `printf` line character by character with the one above.

**Part 4: Trace a key's lifecycle, then destroy it**

Purpose: apply the lifecycle stages to a real lab key, including the last stage.

Do: for `try-enc.key`, write one line per stage (generation, storage, distribution, use, rotation, revocation and destruction) saying what happened or would happen to it in this lab, and what could go wrong at that stage. Then destroy this Try it's keys and secrets and confirm they're gone. `ls -A` lists everything in the folder, hidden files included.

**Linux**

```bash
# Work in the Try-it folder
cd ~/m09lab/keys/tryit
# Delete the Try-it key files and the encrypted secrets
rm -f try.key try-enc.key try-secrets.env.gpg
# List everything left, hidden files included (-A); should print nothing
ls -A
```

Expected: `ls -A` prints nothing. Your note names a concrete action or risk for each stage.

If it differs: if `ls -A` still lists a file, check its name and remove it. In your note, also say what `rm` did not destroy (old blocks on the disk, any backup or snapshot of the folder) and why that worries you less here, given the key file was encrypted.

**Part 5: Choose where secrets live**

Purpose: practise the storage trade-offs and what a secret manager adds.

Do: write a short note: for each of (a) an API token used by one script, (b) the portal's TLS key, (c) database passwords for fifty services, say where you'd store the secret and why, using this lesson's options. For (c), name two things the secret manager gives you that a file can't.

Expected: each answer names one place from "Where a secret can live" and one reason tied to who can read the secret, how long it lives, or how it's rotated.

If it differs: if you picked the same place for all three, reread "The pattern across all of these" and the vault worked example: the secret's value, the number of machines and the need for audit change the answer.

## Summary

- Cryptography converts "protect the data" into "protect the key"; key management is where most real failures happen.
- A key or secret has a lifecycle: generation, storage, distribution, use, rotation, revocation and destruction, each with its own risk.
- On one machine, protect a key with strict `-rw-------` permissions and an encrypting passphrase, and keep secrets in an encrypted container rather than plaintext.
- Where a secret lives ranges from (never) in code, through environment variables and permissioned files, to OS keyrings, HSMs and cloud KMS; the best options never expose the key.
- A secret manager adds access control, audit, rotation, and dynamic short-lived secrets with leases across an organization.
- A vault centralizes secrets, which is both its value and its risk: it must be hardened and tightly controlled.
- Rotate on a schedule and on suspected exposure, and prefer short-lived credentials so a leak expires on its own.

### Key terms

- **Hardware security module (HSM):** A dedicated device that generates, stores and uses keys without releasing them in readable form.
- **Key management service (KMS):** A cloud service that holds keys, usually in managed HSMs, and exposes an API to use them without seeing the key.
- **Secret manager:** A service that stores secrets centrally and issues them under access control with an audit trail; also called a vault.
- **Dynamic secret:** A credential generated on request with a built-in expiry, so no long-lived secret is stored and a leak is short-lived.
- **Secret lease:** The time-to-live attached to an issued secret, after which it is revoked unless renewed.

## Check your answers

1. **Storage.** Examples: a private key committed to a Git repository, a key in a world-readable file, a secret in an unsecured backup or snapshot. These sit at rest where an attacker can find them long after they were created.
2. **So the key never has to travel.** A key generated centrally and copied to the machine exists in at least two places and crossed a channel; one generated where it's used can stay in a single protected location its whole life.
3. **Permissions protect the key only while it stays on that machine with those permissions intact.** A passphrase protects a copy that escapes, in a backup, a snapshot or a mistaken `chmod`, so the two together are defense in depth.
4. **Safest first: HSM, then `-rw-------` file, then environment variable, then source code (never).** The HSM never exposes the key; the permissioned file limits readers to the owner; the environment variable leaks to child processes and logs; source code exposes it to everyone with the code or its history.
5. **A full compromise of the host.** With a key file, an attacker who gains root or the owner's account reads the key. With an HSM, the key can't be extracted at all; the attacker can only use it while they have access, and the use is logged.
6. **Because keeping both leaves the secret in plaintext, defeating the encryption.** The point of encrypting is that only the `.gpg` file remains at rest; the plaintext must go, or there was no protection.
7. **Any two of: access control per service or person, an audit log of every read, automated rotation, dynamic short-lived secrets, and lease-based expiry.** A flat secrets file offers none of these.
8. **A credential generated on request with a built-in expiry.** Because it's valid only for minutes or hours and no permanent copy is stored, a leaked dynamic secret stops working almost immediately, unlike a stored password that's valid until someone notices and rotates it.
9. **Centralizing gives one place to enforce access control, audit and rotation for every secret, but it also concentrates all of them in one target.** The convenience and the risk are the same fact, which is why a vault must be hardened and tightly access-controlled.

**Try it answers.**

- Part 1: a fresh key is `-rw-------`; `chmod 644` makes it `-rw-r--r--`, readable by every account on the system, so any user could copy the private key. The second `genpkey` writes a new key but keeps `-rw-r--r--`, because OpenSSL sets mode 0600 only when it creates the file; `chmod 600` fixes it. The umask doesn't change this, since it can only remove bits from the 0600 OpenSSL asks for.
- Part 2: the header reads `-----BEGIN ENCRYPTED PRIVATE KEY-----`; the wrong passphrase fails with exit status 1 (as in the worked example's `exit 1`), and the right one succeeds with exit status 0.
- Part 3: `ls` shows no plaintext file; the wrong passphrase fails with a non-zero exit status and prints no secrets; the two checksums are identical, which proves the decrypted output matches the original byte for byte. Only the `.gpg` file stayed at rest.
- Part 4: a good note, for example: generation, `openssl genpkey` on this machine from the system's random source (risk: a weak generator); storage, a mode-600 file encrypted under a passphrase (risk: a loose mode, or a weak passphrase against only 2048 PBKDF2 rounds); distribution, none, it never left the folder (risk: copying it to other machines); use, `openssl pkey` loaded it (risk: the passphrase typed on the command line sits in shell history); rotation, generate a new key and replace the old one everywhere (risk: not knowing every copy); revocation and destruction, `rm` (risk: it removes the name, not necessarily the old blocks or any backup). `ls -A` printing nothing confirms the files are gone from the folder.
- Part 5: reasonable answers: (a) an environment variable or a permissioned file for one script; (b) a `-rw-------` file, or an HSM/KMS if available, for the TLS key; (c) a secret manager with dynamic, short-lived credentials for fifty services, giving any two of access control per service, an audit log of every read, automated rotation, and dynamic secrets with leases.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- NIST, [SP 800-57 Part 1 Rev. 5: Recommendation for Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final): the key lifecycle and management principles.
- NIST, [SP 800-130: A Framework for Designing Cryptographic Key Management Systems](https://csrc.nist.gov/pubs/sp/800/130/final).
- OWASP, [Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html): where secrets should live, rotation and dynamic secrets.
- OpenSSL documentation, [openssl-genpkey](https://docs.openssl.org/3.0/man1/openssl-genpkey/) (key encryption with `-aes-256-cbc`).
- Ubuntu manpage for GnuPG 2.4.4, [gpg - OpenPGP encryption and signing tool](https://manpages.ubuntu.com/manpages/noble/man1/gpg.1.html): `--symmetric`, `--cipher-algo`, `--batch`, `--passphrase`, `--pinentry-mode` and `--no-symkey-cache`.
- GnuPG manual, [Agent Options](https://gnupg.org/documentation/manuals/gnupg/Agent-Options.html): the passphrase cache's default lifetime.
- HashiCorp, [Secrets engines](https://developer.hashicorp.com/vault/docs/secrets) and [Lease, renew, and revoke](https://developer.hashicorp.com/vault/docs/concepts/lease), and [OpenBao](https://openbao.org/), the open-source fork of Vault under the Linux Foundation's OpenSSF, for the vault model, leases and dynamic secrets.
- NIST, [SP 800-57 Part 1 Rev. 6 (Initial Public Draft)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r6/ipd): the December 2025 draft revision.
- NIST, [Cryptographic Module Validation Program](https://csrc.nist.gov/projects/cryptographic-module-validation-program): FIPS 140-3 validation and the move of FIPS 140-2 certificates to the historical list.
- AWS, [AWS KMS cryptography essentials](https://docs.aws.amazon.com/kms/latest/developerguide/kms-cryptography.html): envelope encryption and KMS keys that never leave the HSMs unencrypted.
- Google Cloud, [Protection levels](https://docs.cloud.google.com/kms/docs/protection-levels): software and HSM protection for KMS keys.
- AWS, [Export keys with the AWS CloudHSM KMU](https://docs.aws.amazon.com/cloudhsm/latest/userguide/export-keys.html): exporting HSM keys wrapped under another key.
- Microsoft Learn, [CryptProtectData function](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata): who can decrypt DPAPI-protected data.
- Red Hat, [CVE-2018-19358](https://access.redhat.com/security/cve/CVE-2018-19358): applications in one user session can reach each other's GNOME Keyring secrets.
- Apple, [Keychain data protection](https://support.apple.com/guide/security/secb0694df1a): how the system decides which keychain items an app can access.
- OWASP, [Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html): PBKDF2 iteration recommendations.
- OpenSSL source, [apps/lib/apps.c in the 3.0 branch](https://github.com/openssl/openssl/blob/openssl-3.0/apps/lib/apps.c): `bio_open_owner` creates private key files with mode 0600 and leaves an existing file's mode alone.
- GNU coreutils manual, [shred invocation](https://www.gnu.org/software/coreutils/manual/html_node/shred-invocation.html): why overwriting a file may not erase it.
- man7.org, [proc_pid_environ(5)](https://man7.org/linux/man-pages/man5/proc_pid_environ.5.html): who can read a process's environment.

---

Previous: [TLS](09-05_tls.md) (Lesson 9.5)

[Module 9 overview](00_Module_overview.md)

Next: [Encryption at rest and in transit](09-07_data-encryption.md) (Lesson 9.7)
