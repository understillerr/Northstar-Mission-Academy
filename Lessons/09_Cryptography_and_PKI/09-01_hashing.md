# Lesson 9.1: Encoding, hashing and encryption

Module 9: Cryptography and PKI · about 90 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

On February 20, 2016, attackers broke into the Linux Mint website and changed its download links to point at a modified Linux Mint 17.3 Cinnamon ISO (the disk image file you install the system from) containing a backdoor. Anyone who downloaded that edition through the website's link that day and installed it was running a system with the attackers' backdoor in it. The project's blog post told users to compare the ISO's MD5 checksum with the values listed in the post (MD5 is a hash you'll see below is no longer trusted for security). In the comments, the project lead also pointed users to a separate mirror that carried the checksums, including signed SHA-256 sums.

Northstar is about to do the same kind of thing on a smaller scale. The team is sharing the Module 8 tool, `logtriage`, with partner labs as `logtriage-1.0.tar.gz`, from a download page on the portal. A partner who downloads it needs to answer one question: is this exactly the file Northstar released?

Three tools get mixed up whenever that question comes up: encoding, hashing and encryption. They look alike, because each turns readable data into a jumble of characters, but they do completely different jobs. Mistaking one for another is a classic security failure: credentials "protected" with Base64, passwords "encrypted" with a hash that can be reversed by guessing, downloads "verified" against a checksum the attacker also controls. This lesson separates the three, then shows what a hash can prove, what it can't, and how a keyed hash (HMAC) closes part of the gap.

## Before you start

This lesson builds on these:

- Character encoding, hexadecimal and Base64, from [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1). You'll see all three in this lesson's output.
- Integrity, making sure information isn't changed improperly, from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1). Hashes are an integrity tool.
- Checksums and `sha256sum -c`, from [Documentation and reproducibility](../08_Scripting_automation_and_version_control/08-08_documentation.md) (Lesson 8.8). A SHA-256 checksum is a hash; this lesson explains what's inside it.
- A terminal: WSL2 Ubuntu 24.04 from Module 1 ([Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7)), or the Ubuntu lab guest. Every block runs as an ordinary user; nothing needs root, an install or a network. Run the blocks in order in one terminal: the first one creates and enters the lesson folder, `~/m09lab/hashing`, and later blocks use the files earlier ones made. The outputs shown here were captured in WSL2 Ubuntu 24.04 (OpenSSL 3.0.13, Python 3.12.3) in November 2026.

## What you'll be able to do

- Explain the difference between encoding, hashing and encryption, and classify an example of each.
- Compute and verify SHA-256 hashes, and explain why MD5 and SHA-1 must not be used for security.
- Explain what a matching hash proves and what it can't prove, including when the attacker controls the published hash.
- Create and check an HMAC with `openssl` and Python, and explain why its comparison must be constant-time.

## Encoding, hashing and encryption

### The problem

A Northstar contractor's script talks to an internal service. In its config file you find `auth: amxlZTpTdW1tZXIyMDI2`. The contractor says the password is "encrypted". Is it?

You can't judge that claim until you know which of three transformations you're looking at, because they make different promises.

### Three jobs, three promises

**Encoding** changes how data is written so that it can travel through something that expects a particular format. Base64, hexadecimal and UTF-8 are encodings. The rules are public and there is no secret: anyone can reverse an encoding. Encoding promises compatibility, never secrecy.

A **hash function** takes input of any length and produces a fixed-length value called a **digest** (or hash), such as the 256-bit digest from SHA-256. The same input always gives the same digest, and there's no way to turn the digest back into the input except by guessing inputs until one matches. A hash has no key. It promises a fingerprint of the exact bytes: change one bit of the input and the digest changes completely.

**Encryption** turns readable data, the **plaintext**, into unreadable **ciphertext** using a **key**: a secret value that the algorithm needs. Anyone with the right key can reverse it, by decrypting; without the key, the ciphertext reveals nothing useful about the plaintext. Encryption promises confidentiality, for as long as the key stays secret.

| | Reversible? | Needs a secret? | Output length | Promise |
| --- | --- | --- | --- | --- |
| Encoding | Yes, by anyone | No | Grows with input | Compatibility |
| Hashing | No (only by guessing) | No | Fixed | Integrity of the exact bytes |
| Encryption | Yes, with the key | Yes, the key | Grows with input | Confidentiality |

An analogy: encoding is translating a note into Morse code, which anyone with a Morse chart can read. Hashing is weighing the note to a millionth of a gram: the weight tells you whether it's the same note, but you can't rebuild the note from its weight. Encryption is locking the note in a box: only someone with the key reads it.

### Worked example: classifying the contractor's "encryption"

Run each transformation yourself. The first line makes and enters the lesson folder; every later block runs there.

**Linux**

```bash
# Make the lab folder (-p: create parents, no error if it exists) and move into it
mkdir -p ~/m09lab/hashing && cd ~/m09lab/hashing
# Encode the text as Base64 (printf adds no newline, so only these characters are encoded)
printf "jlee:Summer2026" | base64
# Decode the Base64 back (-d), then echo a newline so the prompt starts on its own line
printf "amxlZTpTdW1tZXIyMDI2" | base64 -d; echo
```

```text
amxlZTpTdW1tZXIyMDI2
jlee:Summer2026
```

`printf` prints its text exactly, with no newline at the end (unlike `echo`), so `base64` encodes just the 15 bytes `jlee:Summer2026`. `base64 -d` decodes. The decoded text has no newline either, so the trailing `; echo` only ends the line.

The config value decodes, with no key, to a user name and password. It's Base64, an encoding. HTTP Basic authentication sends credentials exactly like this: the user name and password joined with a colon and Base64-encoded, in a request header such as `Authorization: Basic amxlZTpTdW1tZXIyMDI2`. Anyone who reads the config file or captures the header has the password. The fix isn't "better encoding": it's keeping the credential out of the file (Module 8's secrets rules) and sending it only over an encrypted connection.

Now hash a file:

**Linux**

```bash
# Write one line of release notes to notes.txt
printf 'logtriage 1.0 release notes\n' > notes.txt
# Print the file's SHA-256 digest (64 hex digits) and its name
sha256sum notes.txt
```

```text
cf141903e9fc4634d85cf9cdf26426cdaee228e8e3cdafff272000e570fff6fb  notes.txt
```

The digest is 64 hex digits, which is 256 bits, whatever the size of `notes.txt`. Nothing in it can be decoded back to the notes.

Finally, encrypt and decrypt the same file with a lab passphrase stored in a file. `openssl enc` turns the passphrase into a key, then encrypts with AES-256 (the Advanced Encryption Standard with a 256-bit key; [Symmetric and asymmetric encryption](09-02_encryption.md) (Lesson 9.2) covers it). Turning a passphrase into a key is called key derivation. The `-pbkdf2` option picks PBKDF2 for that step: a function that deliberately repeats its work many times (10,000 rounds by default in OpenSSL 3.0), so every guess at the passphrase costs an attacker time. *Signatures, key exchange and randomness* explains why slow, salted processing of passwords matters.

**Linux**

```bash
# Save a lab passphrase in a file so it never appears on the command line
printf 'lab passphrase 4127' > pass.txt
# Encrypt notes.txt with AES-256-CBC into notes.enc: -pbkdf2 derives the key from the passphrase file, -salt adds a random salt
openssl enc -aes-256-cbc -pbkdf2 -salt -in notes.txt -out notes.enc -pass file:pass.txt
# Hex dump of the encrypted file, cut to the offset and hex columns (the header starts with Salted__)
xxd notes.enc | cut -c1-49
# Decrypt (-d) with the same cipher, key derivation and passphrase; prints the original notes
openssl enc -d -aes-256-cbc -pbkdf2 -in notes.enc -pass file:pass.txt
```

```text
00000000: 5361 6c74 6564 5f5f 1dee 1560 54c5 1985
00000010: df4c 7cf7 7127 b133 f0dd d135 3f7c f759
00000020: d88e 7c54 964a f641 2063 a78a 77aa 62f8
logtriage 1.0 release notes
```

What each piece does: `-aes-256-cbc` names the algorithm and its mode (CBC is one way of applying AES to data longer than one 16-byte block; *Symmetric and asymmetric encryption* covers modes). `-salt` mixes a random value into the key derivation; it's already the default, and the command spells it out so you can see it. `-in` and `-out` name the input and output files. `-pass file:pass.txt` reads the passphrase from the first line of `pass.txt`, which keeps it off the command line. `-d` means decrypt, and with no `-out` the result prints on the screen. Decryption needs the same options, including `-pbkdf2`, or it derives a different key and fails. Leave out `-pbkdf2` and OpenSSL 3.0 falls back to an older, fast derivation and prints `*** WARNING : deprecated key derivation used.` `xxd` prints a hex dump like the ones in [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1): the offset, then the file's bytes in hex (two bytes per group, 16 bytes per line), then the same bytes as text. `cut -c1-49` keeps the first 49 characters of each line, which is the offset and the hex.

Read the hex dump: the file starts with the bytes `5361 6c74 6564 5f5f`, which is the ASCII text `Salted__` (`cut` keeps only the hex columns, because random bytes in xxd's text column can print as stray symbols), then 8 random bytes (the salt, which makes the derived key different every time you encrypt), then the ciphertext. Your bytes after `Salted__` will differ from the ones shown, because the salt is random; the pattern is what to look for. The 28-byte plaintext became 32 bytes of ciphertext, because this mode works in 16-byte blocks: OpenSSL fills the last block with 1 to 16 bytes of padding, each holding the number of padding bytes (here, four bytes of value 4). With the 16-byte header (`Salted__` plus salt), that's 48 bytes, the three 16-byte lines of the dump. Decryption with the right passphrase gives back the exact text. With the wrong one:

**Linux**

```bash
# Save a wrong passphrase
printf 'wrong' > bad.txt
# Try to decrypt with the wrong passphrase (fails with bad decrypt)
openssl enc -d -aes-256-cbc -pbkdf2 -in notes.enc -pass file:bad.txt -out out.txt
# Show the exit status of the last command ($?): not 0 means it failed
echo "exit status: $?"
```

```text
bad decrypt
405743EE207D0000:error:1C800064:Provider routines:ossl_cipher_unpadblock:bad decrypt:../providers/implementations/ciphers/ciphercommon_block.c:124:
exit status: 1
```

The wrong key produced garbage that failed a padding check, so OpenSSL reported `bad decrypt` and exited 1. The long error line's first field and file details vary by run and OpenSSL version; `bad decrypt` and the exit status are what matter. `openssl` still created `out.txt` (here it's empty), so a file being there doesn't mean decryption worked: check the exit status before you use any output file. Don't rely on that check to detect tampering: it's a side effect of this mode, not a security feature. Roughly one time in 256, the garbage happens to end in valid-looking padding, and OpenSSL "succeeds" and writes nonsense. *Symmetric and asymmetric encryption* covers encryption properly, including modes that do detect tampering.

So: the contractor's value is encoded, not encrypted. The difference matters in an incident report, because "the password was encrypted" tells a reader it was safe, and it wasn't.

You'll go deeper into symmetric and asymmetric encryption in [Symmetric and asymmetric encryption](09-02_encryption.md) (Lesson 9.2).

### Check your understanding

1. A manager says the web app's Base64-stored passwords are fine because they aren't plain text. Explain why they're wrong and what the app should do.
2. A classmate expects the SHA-256 digest of a 4 GB disk image to be longer than one of a 10-byte file. Explain why it isn't.
3. Which of the three would you use to (a) put binary data into a JSON field, (b) keep a report secret from people without a key, (c) detect whether a downloaded file is exactly the published one?

## Hashes and HMAC

### The problem

A partner lab downloads `logtriage-1.0.tar.gz` from Northstar's portal. The download page lists its SHA-256 digest. The partner computes the digest, it matches, and they install the tool. What exactly did that match prove? And when Northstar's own scripts pass files to each other, how can the receiver tell that a file came from a Northstar script and not from someone who can write to the same folder?

### What a cryptographic hash promises

A hash used for security must have three properties, each defined by what an attacker can't do:

- **Preimage resistance**: given a digest, the attacker can't find any input that produces it. This is why a digest doesn't leak the input (unless the input is guessable, which *Signatures, key exchange and randomness* covers).
- **Second-preimage resistance**: given one input, the attacker can't find a different input with the same digest. This is what stops them swapping a release file for a backdoored one with the same hash.
- **Collision resistance**: the attacker can't find *any* two different inputs with the same digest. Two inputs with the same digest are called a **collision**. Collisions must exist, since there are far more possible inputs than the 2^256 (2 to the power 256) possible SHA-256 digests, but for a good hash nobody can find one.

A related property makes hashes useful in practice: the **avalanche effect**, where a tiny change to the input changes about half the bits of the digest, with no visible pattern. You can measure it. This block creates `bits.py`, a short script that counts how many of the 256 bits differ between two inputs' SHA-256 digests:

**Linux**

```bash
# Write bits.py: hashes two words with SHA-256 and counts how many of the 256 bits differ
cat > bits.py <<'PY'
import hashlib, sys
a = hashlib.sha256(sys.argv[1].encode()).digest()
b = hashlib.sha256(sys.argv[2].encode()).digest()
diff = sum(bin(x ^ y).count("1") for x, y in zip(a, b))
print(f"{diff} of {len(a) * 8} bits differ")
PY
```

How the script works: `sys.argv` is the list of command-line arguments, so `sys.argv[1]` and `sys.argv[2]` are the two words you type after the script name. `.encode()` turns each string into bytes (UTF-8), because hash functions work on bytes. `.digest()` returns the 32 raw bytes of the digest, not the 64-character hex text that `sha256sum` prints (`.hexdigest()` gives that). `zip(a, b)` pairs the first byte of each digest, then the second, and so on. `x ^ y` is XOR: it gives a number whose bits are 1 exactly where the two bytes differ. `bin()` writes that number in binary, `.count("1")` counts its 1 bits, and `sum` adds the counts over all 32 byte pairs. `len(a) * 8` is 32 bytes times 8, which is 256 bits.

Compare names that differ by one character:

**Linux**

```bash
# Compare two names that differ in the last character
python3 bits.py logtriage-1.0 logtriage-1.1
# Compare two names that differ only in the case of the first letter
python3 bits.py logtriage-1.0 Logtriage-1.0
```

```text
128 of 256 bits differ
138 of 256 bits differ
```

A one-character change flipped about half the bits, exactly what an unpredictable function should do. The same is true for a single byte in a large file. This block hashes a 50 MB file of zeros, changes one byte in the middle to `0x01`, hashes it again, then deletes the file:

**Linux**

```bash
# Make a 50 MB file of zero bytes (-c: this many bytes)
head -c 50000000 /dev/zero > big.bin
# Hash the big file
sha256sum big.bin
# Overwrite one byte in the middle: dd writes at offset 25,000,000 (bs=1 seek=), conv=notrunc keeps the rest of the file
printf '\x01' | dd of=big.bin bs=1 seek=25000000 conv=notrunc 2>/dev/null
# Hash it again: one changed byte gives a completely different digest
sha256sum big.bin
# Delete the big file
rm big.bin
```

```text
ab46920a3bcd0891d34367719808bc3f832e4968ddfbfb464d093e306d2275ad  big.bin
ae6a3b27e03f72e1bbddf275cae1b910895878110c51ed26b4574a546f7e32b2  big.bin
```

How the block works: `/dev/zero` is a special file that gives an endless stream of zero bytes, and `head -c 50000000` keeps the first 50,000,000 of them. `printf '\x01'` prints one byte with the value 1. `dd` writes that byte into `big.bin`: `of=` names the output file, `bs=1` works one byte at a time, `seek=25000000` skips to offset 25,000,000 (the middle), and `conv=notrunc` stops `dd` from cutting the file off after the byte it writes. `2>/dev/null` hides `dd`'s summary message. Now compare the two digests: one byte in 50 million changed, and nothing in the two digests tells you where, or how little, the file changed.

The picture puts this section's measurements side by side: every input gives a 64-hex-digit digest, and a one-character or one-byte change gives an unrelated one.

![SHA-256 always gives a 256-bit digest, 64 hex digits, whatever the input size. The 13-byte name logtriage-1.0 and a 50 MB file of zeros each give 64 hex digits. Changing one character, logtriage-1.0 to logtriage-1.1, gives an unrelated digest: 128 of the 256 bits differ. Changing one byte in the middle of the 50 MB file also gives an unrelated digest. The digest can't be turned back into the input.](assets/09-01-hash-avalanche.svg)

### Which hash functions to use

Not every hash function still has these properties. Here are the same 13 bytes hashed four ways:

**Linux**

```bash
# MD5 digest of the text (32 hex digits; broken, shown for comparison)
printf 'logtriage-1.0' | md5sum
# SHA-1 digest (40 hex digits; also broken for collisions)
printf 'logtriage-1.0' | sha1sum
# SHA-512 digest (128 hex digits)
printf 'logtriage-1.0' | sha512sum
# SHA3-256 digest through OpenSSL's dgst command
printf 'logtriage-1.0' | openssl dgst -sha3-256
```

```text
1693194c77ea1464408f76e31baf23d6  -
4bf59ef1935a1253eafa9439930217fce1f33d6b  -
122ab96860d2ffae732c551b7f0c3d76aa282f4b6bf3f5d2a17dc8f5c2b6e5d7fb288da6896eda5c9ab63d7d92ea17c357888a77f6da4eff083ec1d35236a15e  -
SHA3-256(stdin)= b34e5a19e6a6429aa67f9512af35e388be56f4dcc3fd9a301762ecb487af99ae
```

Count the hex digits: 32 for MD5, 40 for SHA-1, 128 for SHA-512 and 64 for SHA3-256. Each hex digit is 4 bits, so that's 128, 160, 512 and 256 bits. The `-` means the input came from the pipe, not a file, and `openssl dgst -sha3-256`, which computes SHA3-256 with OpenSSL, labels the same thing `stdin`.

- **MD5** (128 bits) is broken for security. RFC 6151 says MD5 is no longer acceptable where collision resistance is required, and cites attacks that find a collision in about a minute, or seconds, on an ordinary PC of that time. You'll still see MD5 sums on old download pages and in malware databases, where they serve only as labels.
- **SHA-1** (160 bits; SHA stands for Secure Hash Algorithm) is broken too. In 2017, researchers from CWI Amsterdam and Google published the first practical SHA-1 collision: two different PDF files with the same SHA-1 digest. In 2020, a second team made the attack far more flexible: each of the two colliding files can start with whatever content the attacker chooses ("SHA-1 is a Shambles"). NIST (the US National Institute of Standards and Technology, which publishes many of the standards security teams follow) announced on December 15, 2022 that SHA-1 should be phased out by December 31, 2030, and that anyone relying on it for security should move to SHA-2 or SHA-3.
- **SHA-2** is a family defined in NIST's FIPS 180-4 (a Federal Information Processing Standard, one of NIST's formal standards): SHA-224, SHA-256, SHA-384 and SHA-512. SHA-256 is the everyday default for checksums: `sha256sum`, package managers and most download pages use it. Git is the exception: it still uses SHA-1 by default (in a hardened form, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) showed) and offers SHA-256 only as an option when you create a new repository. The Git project plans to make SHA-256 the default for new repositories in Git 3.0, which has no release date yet.
- **SHA-3**, defined in FIPS 202, is a newer design built differently from SHA-2, so a future weakness in one is unlikely to affect the other.

The rule: SHA-256 or stronger for anything security-related. When you meet MD5 or SHA-1 in a security role, flag it.

### Worked example: what the match proves, and what it doesn't

Northstar publishes the release with a `SHA256SUMS` file. This block makes a small stand-in for the tarball (a real one would be much bigger, but the check works the same way), writes `SHA256SUMS` the way the publisher would, and then checks it the way a partner would:

**Linux**

```bash
# Make a stand-in release file
printf 'stand-in release\n' > logtriage-1.0.tar.gz
# Save its digest to a SHA256SUMS file, the way a download page publishes one
sha256sum logtriage-1.0.tar.gz > SHA256SUMS
# Show the checksum file: digest, two spaces, file name
cat SHA256SUMS
# Check (-c): rehash every file listed in SHA256SUMS and compare
sha256sum -c SHA256SUMS
```

```text
881360a634e6d61df8f3ce3e3cd2a516dad306fe12fe350ed8cefb3255926478  logtriage-1.0.tar.gz
logtriage-1.0.tar.gz: OK
```

Now play an attacker with write access to the download folder: append a "backdoor" to the tarball, then check again as the partner:

**Linux**

```bash
# Tamper with the release: append (>>) a line to it
printf 'backdoor\n' >> logtriage-1.0.tar.gz
# Check again: the digest no longer matches
sha256sum -c SHA256SUMS
# Show the check's exit status (1 = a mismatch)
echo "exit status: $?"
```

```text
logtriage-1.0.tar.gz: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
exit status: 1
```

The hash did its job: the bytes aren't the bytes Northstar published. But a careful attacker doesn't stop there. They also regenerate `SHA256SUMS` from their modified file, in the same folder:

**Linux**

```bash
# Play the attacker: recompute the checksum file from the tampered release
sha256sum logtriage-1.0.tar.gz > SHA256SUMS
# The check now passes, because the reference came from the same place as the file
sha256sum -c SHA256SUMS
```

```text
logtriage-1.0.tar.gz: OK
```

Everything matches again. A hash proves that a file is identical to whatever the reference digest was computed from. It says nothing about *who* computed the reference. If the attacker can change the file and the digest in the same place, as on a compromised website, the check passes. This is why, in the Linux Mint case, *signed* checksums on a separate mirror were the stronger check: an attacker who can change a website's download links can usually change the checksums printed beside them too. It's also why Mission 9 asks you to explain exactly this limit.

Two things restore trust: get the reference digest through a channel the attacker doesn't control, or have it signed with a key only the publisher holds. The first is how you verified SSH fingerprints out of band in Module 5. The second is a digital signature, taught in *Signatures, key exchange and randomness*.

### HMAC: a hash with a key

Sometimes both sides share a secret and only need to know a message came from someone holding it, unchanged. Northstar's nightly script writes a report, and a second script picks it up and acts on it. Anyone who can write to the shared folder could drop in a fake report and recompute its plain SHA-256 digest, since a hash needs no secret.

A **message authentication code (MAC)** is a short value computed from a message and a secret key, which the receiver recomputes with the same key to confirm the message is authentic and unchanged. **HMAC**, defined in RFC 2104, is the standard way to build a MAC from a hash function such as SHA-256. Without the key, an attacker can't produce a valid HMAC for their fake report.

Don't confuse this MAC with mandatory access control from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6) or a network card's MAC address from Module 4: same letters, unrelated ideas. In cryptography, MAC always means a message authentication code.

Create one with OpenSSL, using a lab key:

**Linux**

```bash
# Save a lab HMAC key (not a real secret)
printf 'ns-lab-hmac-key-not-a-secret' > hmac.key
# Compute HMAC-SHA256 of notes.txt with that key ($(cat hmac.key) puts the file's contents here)
openssl dgst -sha256 -hmac "$(cat hmac.key)" notes.txt
```

```text
HMAC-SHA2-256(notes.txt)= 7999563c1f6368da1772225ed46e0ce74c0dfa63d2d9bf4ae48dab53fa20d6c5
```

`openssl dgst -sha256` computes a SHA-256 digest; adding `-hmac` followed by a key turns it into HMAC-SHA256 with that key. `$(cat hmac.key)` is command substitution from [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2): the shell replaces it with the file's contents. OpenSSL 3.0 labels the result `HMAC-SHA2-256`, its name for HMAC with SHA-256.

(Putting a key on the command line exposes it to other users through the process list, as [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) showed. It's acceptable here only because this is a throwaway lab key.) Scripts should use Python's `hmac` module and read the key from a file, as `tag.py` does. This block creates it:

**Linux**

```bash
# Write tag.py: prints a file's HMAC-SHA256 tag, or with a tag given checks it and prints valid or INVALID
cat > tag.py <<'PY'
import hashlib, hmac, sys

KEY = open("hmac.key", "rb").read()          # a lab key, never a real one

def tag(message: bytes) -> str:
    return hmac.new(KEY, message, hashlib.sha256).hexdigest()

def check(message: bytes, received: str) -> bool:
    return hmac.compare_digest(tag(message), received)

if __name__ == "__main__":
    msg = open(sys.argv[1], "rb").read()
    if len(sys.argv) == 2:
        print(tag(msg))
    else:
        print("valid" if check(msg, sys.argv[2]) else "INVALID")
PY
```

How `tag.py` works: `hmac.new(KEY, message, hashlib.sha256)` takes the key, the message bytes and the hash function to use (since Python 3.8 the hash function is required), and `.hexdigest()` returns the tag as hex text. Run with one argument, a file name, the script prints that file's tag. Run with a file name and a tag, it recomputes the tag and compares the two. In the next block, `T=$(python3 tag.py notes.txt)` stores the printed tag in the shell variable `T`, so the later lines can pass it back as `"$T"`.

Tag the notes, check the tag, then check the same tag against a modified file:

**Linux**

```bash
# Store the notes' tag in variable T and print it
T=$(python3 tag.py notes.txt); echo "$T"
# Check the tag against the unchanged file (valid)
python3 tag.py notes.txt "$T"
# Make a modified copy of the notes
printf 'logtriage 1.0 release notes (patched)\n' > notes2.txt
# Check the same tag against the modified file (INVALID)
python3 tag.py notes2.txt "$T"
```

```text
7999563c1f6368da1772225ed46e0ce74c0dfa63d2d9bf4ae48dab53fa20d6c5
valid
INVALID
```

Python and OpenSSL produced the same tag, because HMAC-SHA256 is a standard. The modified file fails. An attacker who changes the report can compute its new SHA-256 digest, but not its new HMAC, without the key.

Notice `hmac.compare_digest` instead of `==`. A normal string comparison stops at the first differing character, so it takes slightly longer when more leading characters match. An attacker who can submit many guesses and time the answers can use that difference to recover a valid tag one character at a time. A **constant-time comparison** takes the same time however many characters match; Python's documentation says `compare_digest` is designed to prevent exactly this kind of timing analysis. It doesn't hide everything: the documentation notes that if the two values have different lengths, timing could reveal the lengths, though not the values. Valid tags here are always 64 hex characters, so that gives nothing away.

HMAC has one limit that sets up *Signatures, key exchange and randomness*: everyone who can verify a tag holds the key, so everyone who can verify can also forge. HMAC can't prove to an outsider *which* key holder made a message. That needs a signature, made with a private key that only one party holds.

### Check your understanding

4. A vendor publishes MD5 sums for its downloads and says that's safe because its site has never been hacked. Explain why that's still weak.
5. A colleague downloads a file and its `SHA256SUMS` from the same server and trusts `sha256sum -c`. Explain why that fails if the attacker controls the server, and what would work.
6. Your colleague checks HMAC tags with `if tag == received:`. Explain to them the risk and the fix.

## Common mistakes

**Calling encoding "encryption".** Base64 and hex look scrambled, so people describe them as protection. Anyone can decode them with no key. When you find an encoded credential, treat it as a plain-text credential in your report.

**Verifying a download against a digest from the same place.** If the file and its digest come from the same server, an attacker who controls the server controls both. Get the digest from a separate trusted channel, or verify a signature.

**Using MD5 or SHA-1 for anything security-related.** They're fast and familiar, so they linger in old scripts. Use SHA-256 or stronger, and flag MD5 or SHA-1 when you see it protecting anything.

**Building a MAC by hashing the key and the message together yourself.** `sha256(key + message)` looks like a keyed hash, but SHA-256's internal structure lets an attacker extend such a message and compute a valid value without the key. HMAC was designed to avoid this. Use the standard `hmac` module, not a home-made construction.

**Comparing tags with `==`.** It can leak timing information. Use `hmac.compare_digest`.

## Try it

This takes about 35 minutes, in your WSL2 Ubuntu terminal or your lab guest, as an ordinary user. Nothing needs root, an install or a network. Run the parts in order in one terminal: each part uses files the earlier parts made, and the folder is `~/m09lab/hash-lab`. Parts 5 and 6 reuse `bits.py` and `tag.py`, which the lesson created in `~/m09lab/hashing`. Every key and passphrase here is a throwaway lab value. Answers are under "Check your answers".

**Part 1: Set up the lab folder.**

Purpose: work in a fresh folder, with the lesson's two scripts and a fixed test file, so your results can be compared with the answers.

Do:

**Linux**

```bash
# Make the Try-it folder and move into it
mkdir -p ~/m09lab/hash-lab && cd ~/m09lab/hash-lab
# Confirm the lesson's two scripts exist
ls ~/m09lab/hashing/bits.py ~/m09lab/hashing/tag.py
# Copy both scripts into this folder (. = here)
cp ~/m09lab/hashing/bits.py ~/m09lab/hashing/tag.py .
# Write the report file
printf 'Northstar weekly report\n' > report.txt
# Show it
cat report.txt
```

Expected: `ls` prints the two script paths, and `cat` prints `Northstar weekly report`.

If it differs: if `ls` or `cp` reports that a file doesn't exist, you skipped or deleted the lesson's files. Go back to the lesson, run its first block (it creates `~/m09lab/hashing`) and the two blocks that start with `cat > bits.py` and `cat > tag.py`, then repeat this part.

**Part 2: Encode and decode.**

Purpose: see that an encoding comes straight back without any secret.

Do:

**Linux**

```bash
# Encode the report as Base64
base64 report.txt
# Encode it and pipe it straight into the decoder (-d): you get the original back, no key needed
base64 report.txt | base64 -d
```

Expected: one line of Base64 text, then the original line, unchanged. Write one sentence saying why this protects nothing.

If it differs: if the second command prints an error or garbage, check that the pipe `|` is there and that you typed `-d` (decode).

**Part 3: Encrypt, decrypt, and try the wrong passphrase.**

Purpose: contrast encoding with encryption: the file comes back only with the right passphrase.

Do:

**Linux**

```bash
# Save the right passphrase
printf 'lab passphrase 9083' > pass.txt
# Save a wrong passphrase
printf 'wrong' > bad.txt
# Encrypt report.txt into report.enc (AES-256-CBC, key derived with PBKDF2 from pass.txt)
openssl enc -aes-256-cbc -pbkdf2 -in report.txt -out report.enc -pass file:pass.txt
# Print the first 8 bytes of the encrypted file, then a newline
head -c 8 report.enc; echo
# Count the bytes (-c) of the plaintext and the encrypted file
wc -c report.txt report.enc
# Decrypt with the right passphrase
openssl enc -d -aes-256-cbc -pbkdf2 -in report.enc -pass file:pass.txt
# Decrypt with the wrong passphrase
openssl enc -d -aes-256-cbc -pbkdf2 -in report.enc -pass file:bad.txt -out out.txt
# Show the exit status of the failed decryption
echo "exit status: $?"
```

`head -c 8` prints only the first 8 bytes of a file, and `wc -c` counts each file's bytes.

Expected: the first 8 bytes print as `Salted__`. `wc -c` shows the sizes of the plaintext and of the encrypted file; work out how many of the encrypted file's bytes are header, salt and ciphertext, using the worked example's rules. The right passphrase prints the original line; the wrong one prints `bad decrypt` and an error line, then `exit status: 1`.

If it differs: about one time in 256, the wrong passphrase "succeeds" with exit status 0 and `out.txt` holds garbage (the padding accident from the lesson); run the whole block again, which picks a new salt. If `openssl` rejects `-pbkdf2` or prints errors that look different, run `openssl version`: you're not on Ubuntu 24.04's OpenSSL 3.0, so compare your result with the lesson's captured outputs instead.

**Part 4: Hash, verify, and change one character.**

Purpose: verify a file against a checksum file, watch one added space break the match, and compare MD5 with SHA-256.

Do:

**Linux**

```bash
# Save the report's digest to SHA256SUMS
sha256sum report.txt > SHA256SUMS
# Check it and show the exit status
sha256sum -c SHA256SUMS; echo "exit status: $?"
# Rewrite the report with one space added at the end of the line
printf 'Northstar weekly report \n' > report.txt
# Check again and show the exit status
sha256sum -c SHA256SUMS; echo "exit status: $?"
# MD5 digest of the report (32 hex digits)
md5sum report.txt
# SHA-256 digest of the report (64 hex digits)
sha256sum report.txt
```

The second `printf` rewrites `report.txt` with one space added at the end of the line.

Expected: the first check prints `report.txt: OK` and `exit status: 0`. The second prints `report.txt: FAILED`, a warning, and `exit status: 1`. The MD5 digest is 32 hex digits and the SHA-256 digest 64. Write one sentence saying why you'd flag the MD5 one if it were protecting a download.

If it differs: if the second check still says `OK`, the file didn't change; check that the second `printf` has the space before `\n`. If the first check fails, `report.txt` changed between the two commands; run the block again from the top.

**Part 5: Measure the avalanche effect.**

Purpose: count how many digest bits one changed letter flips, with a control that changes nothing.

Do:

**Linux**

```bash
# Count differing bits between two words that differ in one letter's case
python3 bits.py report Report
# Compare a word with itself
python3 bits.py report report
```

Expected: the first line reports roughly half of the 256 bits; the second, comparing an input with itself, reports 0.

If it differs: `No such file or directory` means `bits.py` isn't in this folder; repeat Part 1. An `IndexError` means you gave the script fewer than two words.

**Part 6: Create and check an HMAC.**

Purpose: make an HMAC tag with both `openssl` and Python, confirm they agree, and see that a changed file fails the check.

Do:

**Linux**

```bash
# Save the Try-it HMAC key (printf, so no trailing newline)
printf 'ns-lab-trial-key-not-a-secret' > hmac.key
# HMAC-SHA256 of the report with OpenSSL
openssl dgst -sha256 -hmac "$(cat hmac.key)" report.txt
# The same tag from Python, stored in T and printed
T=$(python3 tag.py report.txt); echo "$T"
# Check the tag against the unchanged report
python3 tag.py report.txt "$T"
# Edit the report
printf 'Northstar weekly report (edited)\n' > report.txt
# Check the old tag against the edited report
python3 tag.py report.txt "$T"
```

Expected: the hex value after `HMAC-SHA2-256(report.txt)=` is identical to the value Python prints. The check of the unchanged file prints `valid`; after the edit it prints `INVALID`. Write one sentence saying why `tag.py` uses `hmac.compare_digest` and not `==`.

If it differs: a `FileNotFoundError` naming `hmac.key` means the key file isn't in this folder; `tag.py` looks for it in the current folder. If OpenSSL and Python print different tags, your key file probably ends with a newline (for example, you made it with `echo`): `$(cat hmac.key)` drops a trailing newline but Python reads it as part of the key. Recreate the file with the `printf` line above.

**Part 7: Play the attacker who controls the checksum file.**

Purpose: show what a matching hash does and doesn't prove when the attacker can also rewrite the reference.

Do:

**Linux**

```bash
# Check the report against the Part 4 checksum file
sha256sum -c SHA256SUMS; echo "exit status: $?"
# Regenerate the checksum file from the changed report
sha256sum report.txt > SHA256SUMS
# Check again and show the exit status
sha256sum -c SHA256SUMS; echo "exit status: $?"
```

Expected: the first check fails with exit status 1, because `report.txt` has changed since Part 4. After you regenerate `SHA256SUMS` from the changed file, the check prints `report.txt: OK` and exit status 0. Explain in two sentences why the check passes and what that means for a download page.

If it differs: if the first check says `OK`, Part 6's edit didn't happen; run Part 6's last two lines again.

## Summary

- Encoding (Base64, hex) is reversible by anyone and promises only compatibility; never treat it as protection.
- A hash function turns any input into a fixed-length digest that can't be reversed except by guessing, and it uses no key.
- Encryption is reversible only with the key, and promises confidentiality while the key stays secret.
- Security hashes must resist preimages, second preimages and collisions; a one-bit change flips about half the digest's bits.
- MD5 and SHA-1 are broken; use SHA-256 or stronger. NIST says to phase out SHA-1 by December 31, 2030.
- A matching hash proves the bytes equal the reference, not who made the reference. An attacker who controls both file and digest defeats the check.
- HMAC adds a shared key, so only key holders can create a valid tag. Compare tags in constant time. Anyone who can verify can also forge, which signatures fix.

### Key terms

- **Encoding:** Rewriting data in another format for compatibility, reversible by anyone with no key.
- **Hash function:** A function that turns input of any length into a fixed-length digest that can't be reversed except by guessing.
- **Digest:** The fixed-length output of a hash function, also called a hash.
- **Encryption:** Turning plaintext into ciphertext with a key, so only someone with the right key can reverse it.
- **Plaintext:** The readable data that goes into encryption.
- **Ciphertext:** The unreadable output of encryption.
- **Key:** A secret value an encryption or MAC algorithm needs; whoever holds it can decrypt or create valid tags.
- **Preimage resistance:** The property that nobody can find an input that produces a given digest.
- **Second-preimage resistance:** The property that nobody can find a different input with the same digest as a given input.
- **Collision resistance:** The property that nobody can find any two different inputs with the same digest.
- **Collision:** Two different inputs that produce the same digest.
- **Avalanche effect:** A tiny change to the input changing about half the digest's bits, with no visible pattern.
- **Message authentication code (MAC):** A short value computed from a message and a secret key, which proves the message is authentic and unchanged to anyone holding the key.
- **HMAC:** The standard construction of a MAC from a hash function and a key, defined in RFC 2104.
- **Constant-time comparison:** A comparison that takes the same time however many characters match, so its timing doesn't reveal how much of a guess was right.

## Check your answers

1. **They're wrong: Base64 is an encoding, not protection.** Anyone can decode it with `base64 -d` and no key, so the passwords are effectively stored in plain text. Passwords should be stored with a slow, salted password hash, which *Signatures, key exchange and randomness* teaches.
2. **Both digests are 256 bits (64 hex digits).** A hash's output length is fixed by the algorithm, whatever the input size.
3. **(a) Encoding, (b) encryption, (c) hashing.** Base64 makes binary data safe for a text format; encryption with a key provides secrecy; a hash compared with a trusted reference shows whether the bytes are identical.
4. **MD5's collision resistance is broken.** Someone who prepares two files in advance (one harmless, one malicious) can give them the same MD5, get the harmless one listed, and swap in the other later. Ask for SHA-256 or a signature.
5. **No.** The attacker can change the file and regenerate `SHA256SUMS`, so the check passes. Get the digest from a channel the attacker doesn't control (a separate site, a phone call, a printed release note) or verify a signature made with a key the attacker doesn't hold.
6. **`==` can stop at the first differing character, leaking timing information an attacker can use to recover a valid tag.** Use `hmac.compare_digest(tag, received)`, which is designed so that its timing doesn't reveal how many characters matched.

**Try it answers.**

- Part 1: `ls` prints both script paths and `cat` prints `Northstar weekly report`.
- Part 2: the output:

```text
Tm9ydGhzdGFyIHdlZWtseSByZXBvcnQK
Northstar weekly report
```

The decoded line is identical to the original, recovered with no key, so Base64 hides nothing: anyone who sees the encoded text can read it.
- Part 3: the output:

```text
Salted__
24 report.txt
48 report.enc
72 total
Northstar weekly report
bad decrypt
407762DE46770000:error:1C800064:Provider routines:ossl_cipher_unpadblock:bad decrypt:../providers/implementations/ciphers/ciphercommon_block.c:124:
exit status: 1
```

The file starts with `Salted__`. `report.txt` holds 24 bytes, so `report.enc` should hold 48: 8 bytes of `Salted__`, 8 of salt, and 32 of ciphertext (24 bytes plus 8 bytes of padding, filling two 16-byte blocks). The right passphrase gives the line back; the wrong one gives `bad decrypt` and exit status 1. Unlike Part 2, nobody gets the line back without the passphrase.
- Part 4: the output:

```text
report.txt: OK
exit status: 0
report.txt: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
exit status: 1
ca89595f1fa5af45be851fdeabef7f02  report.txt
966c66773002485ed6fc46ec76fac9ea737af6bea5cc9cef992337a352c21632  report.txt
```

The first check prints `report.txt: OK` with exit status 0. After the added space it prints `report.txt: FAILED` and a warning, with exit status 1. The MD5 digest is 32 hex digits (128 bits) and the SHA-256 digest 64 (256 bits). Flag MD5 because its collision resistance is broken: someone can prepare two different files with the same MD5, get one listed, and swap in the other.
- Part 5: the output:

```text
131 of 256 bits differ
0 of 256 bits differ
```

The first line is about half of 256 bits. The second is 0, because the same input always gives the same digest.
- Part 6: the output:

```text
HMAC-SHA2-256(report.txt)= 8e6d43c686ad6708777b9a1109960c2229bdd61168af14c3b3e920333a06e14e
8e6d43c686ad6708777b9a1109960c2229bdd61168af14c3b3e920333a06e14e
valid
INVALID
```

OpenSSL and Python print the same tag, because HMAC-SHA256 is a standard. The unchanged file prints `valid`; the edited file prints `INVALID` with the old tag. `==` can stop at the first differing character, so its timing leaks how much of a guessed tag was right; `hmac.compare_digest` is designed not to leak that.
- Part 7: the output:

```text
report.txt: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
exit status: 1
report.txt: OK
exit status: 0
```

The check passes because the reference now describes the changed file. A digest on the same server as the file proves nothing if the server is compromised; the digest must come from somewhere the attacker can't write, or be signed.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Linux Mint blog, [Beware of hacked ISOs if you downloaded Linux Mint on February 20th!](https://blog.linuxmint.com/?p=2994) (February 21, 2016): the changed download links, the affected edition and date, the MD5 check the post gave, and, in the comments, the pointer to a separate mirror with signed SHA-256 sums.
- IETF, [RFC 4648: The Base16, Base32, and Base64 Data Encodings](https://www.rfc-editor.org/rfc/rfc4648.html): Base64 as an encoding with a public alphabet.
- IETF, [RFC 7617: The 'Basic' HTTP Authentication Scheme](https://www.rfc-editor.org/rfc/rfc7617.html): user name and password joined with a colon and Base64-encoded.
- NIST, [FIPS 180-4: Secure Hash Standard](https://csrc.nist.gov/pubs/fips/180-4/upd1/final): SHA-1 and the SHA-2 family.
- NIST, [FIPS 202: SHA-3 Standard](https://csrc.nist.gov/pubs/fips/202/final).
- NIST, [NIST Retires SHA-1 Cryptographic Algorithm](https://www.nist.gov/news-events/news/2022/12/nist-retires-sha-1-cryptographic-algorithm) (December 15, 2022): phase-out by December 31, 2030, and migration to SHA-2 or SHA-3.
- Stevens, Bursztein, Karpman, Albertini and Markov, [SHAttered: the first collision for full SHA-1](https://shattered.io/) (2017).
- Leurent and Peyrin, [SHA-1 is a Shambles](https://sha-mbles.github.io/) (2020): the first practical chosen-prefix collision for SHA-1.
- IETF, [RFC 6151: Updated Security Considerations for the MD5 Message-Digest and the HMAC-MD5 Algorithms](https://www.rfc-editor.org/rfc/rfc6151.html).
- IETF, [RFC 2104: HMAC: Keyed-Hashing for Message Authentication](https://www.rfc-editor.org/rfc/rfc2104.html).
- Python documentation, [hmac: Keyed-Hashing for Message Authentication](https://docs.python.org/3/library/hmac.html) (`compare_digest`) and [hashlib](https://docs.python.org/3/library/hashlib.html).
- OpenSSL documentation, [openssl-enc](https://docs.openssl.org/3.0/man1/openssl-enc/) and [openssl-dgst](https://docs.openssl.org/3.0/man1/openssl-dgst/).
- Git documentation, [git-init](https://git-scm.com/docs/git-init) (`--object-format`: `sha1` is the default) and [BreakingChanges](https://git-scm.com/docs/BreakingChanges) (SHA-256 planned as the default for new repositories in Git 3.0, with no release date yet).

---

[Module 9 overview](00_Module_overview.md)

Next: [Symmetric and asymmetric encryption](09-02_encryption.md) (Lesson 9.2)
