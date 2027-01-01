# Lesson 9.2: Symmetric and asymmetric encryption

Module 9: Cryptography and PKI · about 150 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

In 2017, researcher Mathy Vanhoef published KRACK, the attack on WPA2 you met in [Wireless security](../06_Network_defenses/06-04_wireless-security.md) (Lesson 6.4). It didn't break AES, the cipher protecting Wi-Fi traffic, and it didn't reveal anyone's passphrase. It tricked devices into reinstalling a key that was already in use, which reset the counter that makes every packet's encryption unique. Encrypt two packets with the same key and the same counter value, and an attacker can start reading them without ever learning the key.

That's the shape of most real encryption failures. The algorithms are rarely broken. What breaks is how they're used: the wrong mode, a reused value that had to be unique, data that was hidden but not protected against changes, or a key sent the wrong way. Northstar is about to send its Q4 findings to a partner lab, and an analyst who only knows "encrypt it with AES" can get every one of those wrong.

This lesson teaches the two families of encryption, why real systems combine them, and why modern encryption must also detect tampering. Encryption is how attackers' stolen data stays useless to them, and how defenders' evidence stays private in transit. It only works if it's used correctly.

## Before you start

This lesson builds on these:

- Plaintext, ciphertext, keys and the difference between encryption, hashing and encoding, from [Encoding, hashing and encryption](09-01_hashing.md) (Lesson 9.1).
- Private and public keys as the two halves of an SSH key pair, from [Remote access: SSH and RDP](../05_Core_network_services/05-04_ssh-and-rdp.md) (Lesson 5.4). This lesson explains what those keys do mathematically.
- Hex dumps with `xxd`, from [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1).
- KRACK, from [Wireless security](../06_Network_defenses/06-04_wireless-security.md) (Lesson 6.4).
- A terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest. Every block runs as an ordinary user in one folder, `~/m09lab/encryption`, which the first block creates. Run the blocks in order in the same terminal: later blocks use keys and files that earlier ones made. You need `openssl`, `xxd` and Python's `cryptography` package, which the AES-GCM example checks for. The outputs shown here were captured in WSL2 Ubuntu 24.04 (OpenSSL 3.0.13, Python 3.12.3) in November 2026; the blocks in "Before computers" and "The math behind RSA" were run the same way on December 10, 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain why classical ciphers fall and what Kerckhoffs's principle demands, then the difference between symmetric and asymmetric encryption and when each is used.
- Show with a hex dump why ECB mode leaks patterns, and choose a safe mode instead.
- Compute RSA with small numbers and say why it needs OAEP, then encrypt a file for another person with hybrid encryption using `openssl`.
- Explain what authenticated encryption adds, and show a tampered message being rejected.
- Explain why a nonce or a one-time pad key must never repeat, and demonstrate what an attacker gains when a nonce does.

## Symmetric and asymmetric systems

### The problem

Northstar wants to send `q4-report.pdf` to an analyst at a partner lab. If both sides already shared a secret key, encryption would be easy. But they've never met, and anything Northstar sends over email or the network could be read on the way. How do you agree on a secret with someone when every channel between you might be watched?

### Before computers: substitution, Kerckhoffs and the one-time pad

People were hiding messages long before there were keys made of bits, and the old ciphers show the two ideas every modern one still rests on.

The Roman historian Suetonius records that when Julius Caesar wrote anything confidential to his friends, he wrote in cipher, so that a reader had to "substitute the fourth letter of the alphabet, namely D, for A, and so with the others." That's a **Caesar cipher**: every letter moves the same number of places along the alphabet. Its weakness is the size of its key space. There are only 25 useful shifts, so anyone who knows the method can simply try them all.

A keyword cipher looks far stronger. You write a keyword with its repeated letters removed, then the rest of the alphabet in order, and use the result as the cipher alphabet. Now the key is a whole rearranged alphabet, and there are far too many of those to try one by one. But every A still becomes the same cipher letter, every T the same other letter, so the pattern of the language survives. Counting which letters appear most often in the ciphertext and matching them to the most common letters of the language, a method called **frequency analysis**, breaks it without trying keys at all.

The block below runs all three ideas in this lesson's working folder. `classic.py` shifts a message by 3 and tries the first five shifts, as an attacker would. It builds the keyword alphabet for NORTHSTAR, encrypts two sentences and compares the four most common letters before and after. Finally it encrypts a message with a one-time pad, explained after the output. In the script, `str.maketrans` and `translate` swap letters by a table, `Counter(...).most_common(4)` counts letters and keeps the four most frequent, `secrets.token_bytes` asks the operating system for random bytes ([Signatures, key exchange and randomness](09-03_signatures.md) (Lesson 9.3) covers random generators), and `^` is XOR:

**Linux**

```bash
# Make the lab folder and move into it (the next sections use it too)
mkdir -p ~/m09lab/encryption && cd ~/m09lab/encryption
# Write classic.py: a Caesar shift, a keyword alphabet with letter counts, and a one-time pad
cat > classic.py <<'PY'
import secrets, string
from collections import Counter

A = string.ascii_uppercase

def caesar(text, k):
    # move each letter k places along the alphabet, wrapping Z round to A
    return "".join(A[(A.index(c) + k) % 26] if c in A else c for c in text)

ct = caesar("ATTACK AT DAWN", 3)
print("Caesar, shift 3:", ct)
for k in range(1, 6):                          # the attacker knows the method and tries keys
    print("  try shift", k, "->", caesar(ct, -k))

key = "".join(dict.fromkeys("NORTHSTAR" + A))   # keyword letters first, then the rest, no repeats
print("plain  alphabet:", A)
print("cipher alphabet:", key)
text = ("THE RESULTS OF THE STUDY ARE READY AND THE TEAM WILL SEND THE REPORT TO THE "
        "PARTNER LAB ON FRIDAY AFTER THE REVIEW MEETING THAT STARTS AT TEN IN THE MORNING")
ct2 = text.translate(str.maketrans(A, key))
print("ciphertext starts:", ct2[:36])
top = lambda s: " ".join(c for c, n in Counter(x for x in s if x in A).most_common(4))
print("most common, plaintext :", top(text))
print("most common, ciphertext:", top(ct2))

m = b"ATTACK AT DAWN"
pad = secrets.token_bytes(len(m))              # truly random, as long as the message, used once
c = bytes(x ^ p for x, p in zip(m, pad))
print("one-time pad ciphertext:", c.hex())
print("with the real pad :", bytes(x ^ p for x, p in zip(c, pad)).decode())
other = b"RETREAT AT TEN"
fake = bytes(x ^ o for x, o in zip(c, other))  # the pad that turns this ciphertext into `other`
print("with another pad  :", bytes(x ^ p for x, p in zip(c, fake)).decode())
PY
# Run it
python3 classic.py
```

```text
Caesar, shift 3: DWWDFN DW GDZQ
  try shift 1 -> CVVCEM CV FCYP
  try shift 2 -> BUUBDL BU EBXO
  try shift 3 -> ATTACK AT DAWN
  try shift 4 -> ZSSZBJ ZS CZVM
  try shift 5 -> YRRYAI YR BYUL
plain  alphabet: ABCDEFGHIJKLMNOPQRSTUVWXYZ
cipher alphabet: NORTHSABCDEFGIJKLMPQUVWXYZ
ciphertext starts: QBH MHPUFQP JS QBH PQUTY NMH MHNTY N
most common, plaintext : T E R A
most common, ciphertext: Q H M N
one-time pad ciphertext: bc3087b7cdbb62c700b75216a332
with the real pad : ATTACK AT DAWN
with another pad  : RETREAT AT TEN
```

The one-time pad line holds random bytes, so yours will differ; every other line will match. Shift 3 gave the message back among five tries. The keyword cipher hid every letter, but the counts line up exactly: the plaintext's commonest letters T, E, R and A became Q, H, M and N, the same letters in the same order of frequency. With a long enough message, those counts give the whole alphabet away.

Two lessons come from this. The first is **Kerckhoffs's principle**. In 1883 Auguste Kerckhoffs set out rules for military ciphers in the *Journal des sciences militaires*, and the second is the one that lasted: the system must not need to be secret, and it can fall into the enemy's hands without harm. All the security must sit in the key. The Caesar cipher fails that test, because once the method is known there's almost no key left to guess. AES passes it: its design is a public standard, and the key is the only secret. Machines raised the stakes without changing the principle. Germany's Second World War Enigma machine passed each letter through a set of rotors and a plugboard whose settings changed daily. Polish codebreakers read some Enigma traffic in the 1930s, and the Allies, working at Bletchley Park, went on to break its ciphers and read German communications.

The second is that a cipher can only be unbreakable if the key leaves no pattern at all. That's the **one-time pad**. In 1918 Gilbert Vernam of AT&T applied for a patent (granted in 1919) on combining each character of a teleprinter message with a character from a key tape, and the idea was later tightened into four rules: the key is truly random, at least as long as the message, kept secret, and never reused, in whole or in part. Claude Shannon proved in work published in 1949 that, used this way, the ciphertext tells an attacker nothing at all. The last two lines of the output show why. For a given ciphertext, some pad turns it into "ATTACK AT DAWN" and another turns it into "RETREAT AT TEN", and every other 14-character message has a pad too. Without the real pad, the attacker can't tell which message was sent.

The catch is the rules themselves. A pad as long as all your traffic, shared in advance and never reused, is a key-distribution problem far worse than the one this section started with, so the one-time pad is rare outside special cases. Breaking the reuse rule is fatal. During the Second World War, the Soviet supplier of one-time pads produced duplicate pages under wartime pressure, and US codebreakers in the Venona project found the reuse and read parts of Soviet intelligence messages, exposing spies including Klaus Fuchs and Julius Rosenberg. Modern stream ciphers and counter modes copy the pad's XOR with a keystream made from a short key and a nonce. Reusing that keystream repeats the Venona mistake, as the nonce example later in this lesson shows.

### Symmetric encryption

In **symmetric encryption**, the same key encrypts and decrypts. It's fast, and it handles data of any size. The standard algorithm is the **Advanced Encryption Standard (AES)**, defined by NIST in FIPS 197, with 128-, 192- or 256-bit keys.

AES is a **block cipher**: it encrypts exactly one 16-byte block at a time. Real messages are longer, so a **mode of operation** defines how to chain the blocks together. The mode matters as much as the cipher.

The simplest mode, **electronic codebook (ECB)**, encrypts every block independently with the same key. That means identical plaintext blocks become identical ciphertext blocks, and patterns in the data survive encryption. You can see it. First, set your umask (from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2)) to 077, so every key file you create in this terminal is readable only by you. The command prints nothing, and the setting lasts until you close the terminal; if you open a new one later, run it again:

**Linux**

```bash
# Make every new file in this shell private to you (umask 077 removes all group and other permissions)
umask 077
```

This block moves into the lesson folder (creating it if needed), makes a lab key and IV, and writes a file holding four 16-byte orders for Northstar's firewall, three of them identical:

**Linux**

```bash
# Move into the lesson folder (this makes it if it's missing)
mkdir -p ~/m09lab/encryption && cd ~/m09lab/encryption
# Make a random 256-bit lab key: 32 random bytes written as 64 hex digits
openssl rand -hex 32 > aes.key
# Make a random 128-bit IV (16 bytes as hex)
openssl rand -hex 16 > iv.hex
# Write four 16-byte orders, three of them identical, with no newline
printf 'ALERT:block_ip  ALERT:block_ip  ALERT:block_ip  ALERT:allow_ip  ' > orders.txt
# Hex dump the orders: each 16-byte line is one AES block
xxd orders.txt
```

```text
00000000: 414c 4552 543a 626c 6f63 6b5f 6970 2020  ALERT:block_ip  
00000010: 414c 4552 543a 626c 6f63 6b5f 6970 2020  ALERT:block_ip  
00000020: 414c 4552 543a 626c 6f63 6b5f 6970 2020  ALERT:block_ip  
00000030: 414c 4552 543a 616c 6c6f 775f 6970 2020  ALERT:allow_ip  
```

`openssl rand -hex 32` wrote 32 random bytes as 64 hex digits: a 256-bit lab key. `openssl rand -hex 16` made a 16-byte IV the same way (IVs are explained below). Now encrypt the orders with AES-256 in ECB mode. In `openssl enc`, `-K` takes the key itself as hex digits, and `"$(cat aes.key)"` pastes the file's contents in by command substitution. Normally `openssl enc` adds padding: it fills the last block up to 16 bytes, and if the data already ends on a block boundary it adds one whole extra block, so the receiver can always tell where the data ends (the OpenSSL manual calls this PKCS#5 padding). `-nopad` turns padding off, which works here only because the file is exactly four blocks. `xxd` shows the result as hex, and `cut -c1-49` keeps the first 49 characters of each line, the offset and the hex, and drops the text column, which would only be gibberish:

**Linux**

```bash
# Encrypt in ECB mode with the raw key (-K hex, -nopad: no padding, the input is whole blocks) and hex dump the result
openssl enc -aes-256-ecb -nopad -K "$(cat aes.key)" -in orders.txt | xxd | cut -c1-49
```

```text
00000000: 2902 9890 7f4a 1906 8bdf eba0 5840 8e4c
00000010: 2902 9890 7f4a 1906 8bdf eba0 5840 8e4c
00000020: 2902 9890 7f4a 1906 8bdf eba0 5840 8e4c
00000030: 86c7 1dda 38e4 35e7 6a8b f638 395a a0b3
```

Your bytes will differ, because the key is random; the pattern is what to look for. The attacker can't read the orders, but they can see that the first three are the same and the fourth is different. Over thousands of messages, that's a lot of information: which records repeat, which changed, how often.

Better modes mix in an **initialization vector (IV)**: a fresh value for each message that makes the encryption of identical data come out differently every time. What "fresh" means depends on the mode: CBC needs an IV an attacker can't predict, so use a random one, while counter-based modes such as CTR (below) need values that never repeat under the same key. In cipher block chaining (CBC), each block is also mixed with the previous block's ciphertext:

**Linux**

```bash
# Same orders in CBC mode with the IV (-iv): identical blocks no longer give identical ciphertext
openssl enc -aes-256-cbc -nopad -K "$(cat aes.key)" -iv "$(cat iv.hex)" -in orders.txt | xxd | cut -c1-49
```

```text
00000000: 908f 0820 141c 11dc 082d 22ee 79f5 55f8
00000010: ee29 b799 b4ef 3e95 2ee9 facf 8d49 43cb
00000020: 622f 3e8c 6346 a4e5 3499 8b8e b28e 7860
00000030: 96bc 9841 3b6e a5fd e6ac 52b5 7fc0 51ce
```

Same key, same plaintext, no visible pattern: four different lines. The IV isn't secret; it travels with the ciphertext. It only has to be unpredictable and never repeated. (You'll see shortly that CBC still has a gap: it doesn't detect tampering.)

Symmetric encryption's weakness is the problem you started with: both sides need the same key, and getting it to the other side safely is the hard part.

### Asymmetric encryption

**Asymmetric encryption**, also called public-key encryption, uses a **key pair**: two mathematically linked keys. What the public key encrypts, only the matching private key can decrypt. You met the two halves in SSH: the public key can be shared with anyone, while the private key never leaves its owner. The most widely used algorithm is **RSA**, named for its inventors Rivest, Shamir and Adleman, and specified in RFC 8017.

The partner lab generates a key pair and sends Northstar only the public half. Here it's a 3072-bit RSA lab key. `openssl genpkey -algorithm RSA` makes a new private key (the file also holds everything needed for the public half), `-pkeyopt rsa_keygen_bits:3072` sets its size, and `openssl pkey -pubout` copies out just the public half. `head -3` shows the first three lines of the public key file. `genpkey` may print a line of progress dots while it searches for primes; that's normal:

**Linux**

```bash
# Generate a 3072-bit RSA private key for the partner
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out partner.key
# Extract the public half (-pubout) into partner.pub
openssl pkey -in partner.key -pubout -out partner.pub
# Show the first three lines of the public key (PEM text)
head -3 partner.pub
```

```text
..+.......+...+..+.+........+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*..+.+..+...+.........+...+.+..+...+....+.....+.+..+...+.+..............+.+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*..........+.........+......+.+..................+..+.............+.................+............+.+..+.......+..+.........+.+...............+...+.....+......+.+...+..+.+............+...+.....+.........+...+......+................+...+.....+......+.......+............+............+.....................+.....+....+.....+...+......+....+...........+.......+.......................+.+...+..+...+...+....+..............+.......+............+......+......+...+........+....+.........+............+........+......................+..............+..................+......+....+...+...+.........+..+.+.............................................+...+...........+...+.......+...+......+.........+......+.....+....+...+........+......+................+.....+.......+..+.+...............+.........+..............+....+...........+....+.....+.+......+......+..+...+..........+..+................+..+.......+..+...+............+..........+......+...+......+........................+..+.........+.+............+...........+......+..........+...........+....+...+............+.........+...........+.+...+.....+....+...............+...+........+.........+..........+......+.....+....+.....+...+...+.........+...............+...............+.........................+.....+................+..+...+.+..............+.........+.+......+........+..........+...+.....+...+......+.+...+...........+..........+...+......+.....+.+...........+.........+.+..+...............+............+.+..............+.+.....+...+..........+..+.............+.....+.+.........+..+....+.........+........................+..+.........+.+......+..................+......+...+...............+...+..+.+...........+...+.......+........+.+......+...+..+.+.....+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
.......+...+........+...+......+...+.+..+.......+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*.......+...+.....+.+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++*.......+..+..........+....................+.+........................+..+.+.....+.........+....+......+...+..+....+..............+......+..........+.....+......+....+.........+...........+...............+..........+.................+...+................+...+..+.+...........................+........+...+....+..+.........+....+.......................+...+....+......+......+........+......+...............+......+.+..+...+........................+.+.........+...........+....+......+..+......+.+......+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
-----BEGIN PUBLIC KEY-----
MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAjY5l5JQqEt8Deisx77Iw
5NCdUXkzLZyljuqKqS7Yd0HFmlK9cDnpEcxNnt0xgs0QrI5454eiIedBzBdmSkHF
```

Why 3072 bits? NIST SP 800-57 Part 1 rates a 2048-bit RSA key at 112 bits of security strength and a 3072-bit key at 128 bits, the same level as AES-128. RSA also has an end date. A large enough quantum computer could break it, so NIST IR 8547, final since October 2026, deprecates RSA and the other quantum-vulnerable public-key methods after 2030, at every key size, and disallows them after 2035. NIST's replacement for key establishment is ML-KEM, published in August 2024 as FIPS 203. OpenSSL added ML-KEM in version 3.5 (April 2025), so the OpenSSL 3.0.13 in Ubuntu 24.04 doesn't have it.

The public key is Base64 between two marker lines, a format called PEM. The Base64 lines are your own random key, so they won't match anyone else's. `genpkey` saved the private key with permissions `-rw-------`, readable only by its owner.

Northstar encrypts a short message with the public key, using OAEP (Optimal Asymmetric Encryption Padding), the padding scheme RFC 8017 recommends for new RSA encryption. OAEP mixes random bytes into the message before encrypting, so the same message encrypts differently every time. In the command, `-pubin` says the key given with `-inkey` is a public key (by default `-inkey` expects a private key), `-pkeyopt rsa_padding_mode:oaep` picks OAEP instead of OpenSSL's default, the older PKCS #1 v1.5 padding, and `wc -c` counts the bytes in the result. `-decrypt` with the private key reverses it. Only the partner's private key can read it:

**Linux**

```bash
# Write a short message
printf 'Share key for Q4 report: lab-only\n' > short.txt
# Encrypt it with the partner's public key (-pubin) using OAEP padding
openssl pkeyutl -encrypt -pubin -inkey partner.pub -pkeyopt rsa_padding_mode:oaep -in short.txt -out short.enc
# Count the ciphertext bytes (one RSA block: 384 bytes for a 3072-bit key)
wc -c short.enc
# Decrypt with the partner's private key and OAEP padding
openssl pkeyutl -decrypt -inkey partner.key -pkeyopt rsa_padding_mode:oaep -in short.enc
```

```text
384 short.enc
Share key for Q4 report: lab-only
```

A 34-byte message became 384 bytes, the size of a 3072-bit key. Now try the same with a 1,000-byte file. `head -c 1000 /dev/urandom` copies the first 1,000 bytes from `/dev/urandom`, the kernel's endless supply of random bytes:

**Linux**

```bash
# Make 1,000 random bytes, standing in for a report
head -c 1000 /dev/urandom > report.bin
# Try to encrypt all of it directly with RSA (too long for one RSA block)
openssl pkeyutl -encrypt -pubin -inkey partner.pub -pkeyopt rsa_padding_mode:oaep -in report.bin -out report.enc
# Show the exit status of the failed RSA encryption
echo "exit status: $?"
```

```text
Public Key operation error
40F7209C8C700000:error:0200006E:rsa routines:ossl_rsa_padding_add_PKCS1_OAEP_mgf1_ex:data too large for key size:../crypto/rsa/rsa_oaep.c:87:
exit status: 1
```

OpenSSL refused with "data too large for key size" and a non-zero exit status. (The long number at the start of the error line changes every run.) RSA can only encrypt a message smaller than its key, minus room for the padding. With OAEP the limit is the key size in bytes, minus twice the length of the hash OAEP uses, minus 2 (RFC 8017). OpenSSL 3.0 uses SHA-1, a 20-byte hash, unless you pick another, so this 384-byte key takes at most 384 - 40 - 2 = 342 bytes. RSA is also far slower than AES. Asymmetric encryption solves the key-distribution problem but can't carry bulk data.

### The math behind RSA, with small numbers

OpenSSL hid the arithmetic, but RSA is short enough to do by hand with small numbers. RFC 8017 defines it in a few lines:

- Pick two secret primes, p and q. Their product, n, is the modulus, and it's public.
- Compute λ(n), the least common multiple of p - 1 and q - 1.
- The public exponent e must share no factor with λ(n). The private exponent d is the number that makes e × d leave a remainder of 1 when divided by λ(n).
- To encrypt a message m, written as a number smaller than n, compute c = m^e mod n (RFC 8017 calls this step RSAEP). To decrypt, compute m = c^d mod n (RSADP). "mod n" means "the remainder after dividing by n".

The public key is (n, e) and the private key is (n, d). Anyone can encrypt with e, but working out d needs λ(n), and working out λ(n) needs p and q. Only someone who can split n back into its two primes can do that. That's the whole security bet: multiplying two primes is easy, and factoring a large product is believed to be infeasible without a large quantum computer.

`rsa_toy.py` follows those steps with p = 61 and q = 53. `lcm` and `gcd` are Python's least common multiple and greatest common divisor, `pow(m, e, n)` computes m^e mod n, and `pow(e, -1, lam)` finds d. After encrypting and decrypting, the script encrypts the same message again, multiplies two ciphertexts together, and finally plays an attacker who factors n by trying every divisor. The last command asks OpenSSL for the size and public exponent of the real partner key from earlier:

**Linux**

```bash
# Work in the lesson's folder
cd ~/m09lab/encryption
# Write rsa_toy.py: RSA with tiny primes, following RFC 8017's definitions
cat > rsa_toy.py <<'PY'
from math import gcd, lcm

p, q = 61, 53                    # two secret primes (real keys use primes of 1,536 bits each)
n = p * q                        # the modulus, public
lam = lcm(p - 1, q - 1)          # lambda(n), RFC 8017 section 3.1
e = 17                           # public exponent: must share no factor with lambda(n)
assert gcd(e, lam) == 1
d = pow(e, -1, lam)              # private exponent: e * d = 1 (mod lambda(n))
print("public key  (n, e):", (n, e))
print("private key (n, d):", (n, d), " lambda(n) =", lam)

m = 65                           # the message, as a number smaller than n
c = pow(m, e, n)                 # RSAEP: c = m^e mod n
print("encrypt", m, "->", c)
print("decrypt", c, "->", pow(c, d, n))       # RSADP: m = c^d mod n
print("encrypt", m, "again ->", pow(m, e, n), "(same every time)")
c2, c3 = pow(2, e, n), pow(3, e, n)
print("c(2) * c(3) mod n =", c2 * c3 % n, " c(6) =", pow(6, e, n))

f = next(k for k in range(2, n) if n % k == 0)   # an attacker factors n by trial division
d2 = pow(e, -1, lcm(f - 1, n // f - 1))
print("factored n =", f, "x", n // f, "-> recovered d =", d2)
PY
# Run it
python3 rsa_toy.py
# Show the size and the public exponent of the 3072-bit lab key from earlier
openssl pkey -pubin -in partner.pub -noout -text | grep -E 'Public-Key|Exponent'
```

```text
public key  (n, e): (3233, 17)
private key (n, d): (3233, 413)  lambda(n) = 780
encrypt 65 -> 2790
decrypt 2790 -> 65
encrypt 65 again -> 2790 (same every time)
c(2) * c(3) mod n = 824  c(6) = 824
factored n = 53 x 61 -> recovered d = 413
Public-Key: (3072 bit)
Exponent: 65537 (0x10001)
```

Every line follows from the formulas. 65 encrypted to 2790 and decrypted back to 65. Using these formulas raw is called **textbook RSA**, and three lines of the output show why nobody does:

- **It's deterministic.** The same message under the same key gave 2790 both times, so an attacker who guesses a likely message can encrypt it with the public key and compare. OAEP mixes in random bytes first, so the same message encrypts differently every time.
- **It's malleable.** Multiplying the ciphertexts of 2 and 3 gave 824, exactly the ciphertext of 6, without the private key. An attacker can change what a ciphertext decrypts to in a predictable way. RFC 8017's RSAES-OAEP wraps the primitive in an encoding, and the RFC states it is secure against attackers who submit altered ciphertexts, as long as computing e-th roots modulo n stays infeasible.
- **It falls the moment n is factored.** A four-digit n split at once and gave back d = 413. The real key's modulus is 3072 bits, a number over 900 digits long, which is why the factoring step that took no time here is out of reach for it.

The real key's public exponent is 65537, which `genpkey` used because the command didn't ask for another. It's public by design and many keys share it; all the secrecy is in the primes behind the 3072-bit modulus.

### Worked example: hybrid encryption

Real systems use both, in a pattern called **hybrid encryption**: encrypt the data with a fresh random symmetric key, then encrypt only that small key with the recipient's public key. Encrypted email and file-encryption tools work this way. TLS uses the same idea, a slow public-key step that sets up a fast symmetric key, but in TLS 1.3 that key comes from an ephemeral key exchange ([TLS](09-05_tls.md) (Lesson 9.5)) rather than from encrypting it with the server's public key.

The picture shows the whole exchange the next two blocks run, with the file sizes they print.

![Hybrid encryption in this lesson. Northstar makes a random session key, encrypts the 1,000-byte report with AES using that key (report.enc, 1,024 bytes), and encrypts only the 65-byte session key with the partner's RSA public key using OAEP (session.key.enc, 384 bytes). Both encrypted files cross the network. The partner decrypts the session key with the RSA private key, then decrypts the report with AES. RSA alone can't carry the report: a 3072-bit key with OAEP and SHA-1 takes at most 342 bytes.](assets/09-02-hybrid-encryption.svg)

Northstar's side: make a random session secret, encrypt the report with it, then encrypt the secret for the partner. `-pass file:session.key` tells `openssl enc` to read a password from the first line of that file; that's why the secret is written as hex, because random binary could contain a newline byte and be cut short. `-pbkdf2` makes `openssl enc` turn that password into the actual AES key and IV with PBKDF2, a deliberately slow key-derivation function (OpenSSL 3.0 runs 10,000 iterations by default). PBKDF2 mixes in a fresh random value called a salt, so the same password gives a different key every time. *Signatures, key exchange and randomness* covers salts and slow derivation. The last line shows each file's size in bytes:

**Linux**

```bash
# Make a random session key
openssl rand -hex 32 > session.key
# Encrypt the report with AES using the session key file as the passphrase
openssl enc -aes-256-cbc -pbkdf2 -in report.bin -out report.enc -pass file:session.key
# Encrypt only the small session key with the partner's RSA public key
openssl pkeyutl -encrypt -pubin -inkey partner.pub -pkeyopt rsa_padding_mode:oaep -in session.key -out session.key.enc
# Compare the sizes of the key, the report and both encrypted files
wc -c session.key report.bin report.enc session.key.enc
```

```text
  65 session.key
1000 report.bin
1024 report.enc
 384 session.key.enc
2473 total
```

The 1,000-byte report became 1,024 bytes: a 16-byte header (the text `Salted__` and the 8-byte random salt that PBKDF2 used), then the ciphertext padded up to a whole number of 16-byte blocks. The wrapped session secret is 384 bytes, like `short.enc`. Northstar sends `report.enc` and `session.key.enc`, and deletes `session.key`. Anyone watching sees two blobs. The partner's side:

**Linux**

```bash
# Partner side: recover the session key with the RSA private key
openssl pkeyutl -decrypt -inkey partner.key -pkeyopt rsa_padding_mode:oaep -in session.key.enc -out got.key
# Decrypt the report with the recovered session key
openssl enc -d -aes-256-cbc -pbkdf2 -in report.enc -out report.out -pass file:got.key
# Compare the original and the decrypted report byte by byte; print identical if they match
cmp report.bin report.out && echo identical
```

```text
identical
```

On the partner's side, `-d` tells `openssl enc` to decrypt, and `cmp` compares two files byte by byte: it prints nothing and exits 0 when they're identical, so `&& echo identical` runs only then. Step by step: the private key unlocked the session secret (32 random bytes written as 64 hex characters, 65 bytes with the newline), and `openssl enc` turned that text into the AES key with PBKDF2. The slow asymmetric operation ran once, on 65 bytes; the fast symmetric cipher handled the bulk. Two questions remain that this lesson can't answer yet: how does Northstar know `partner.pub` really belongs to the partner (*Certificates and PKI*), and how does the partner know the file really came from Northstar (*Signatures, key exchange and randomness*)?

### Check your understanding

1. Why do identical plaintext blocks produce identical ciphertext blocks in ECB mode, and what does an attacker learn from it?
2. A colleague wants to encrypt a 2 GB disk image with RSA because asymmetric encryption sounds stronger. Explain what will happen and what to do instead.
3. In hybrid encryption, which key does the sender use to encrypt the data, and which key protects that key?

## Authenticated encryption and nonces

### The problem

Encryption hides data. It doesn't, by itself, stop someone from changing it. An attacker who can't read Northstar's firewall orders might still be able to edit them in transit, and a system that decrypts and obeys whatever comes out is in trouble.

### Changing ciphertext without the key

In CBC mode, each ciphertext block is mixed into the next block's plaintext during decryption with XOR (exclusive or). XOR compares two values bit by bit: each result bit is 1 where the inputs differ and 0 where they match. Two facts follow. XORing with the same value twice gets you back where you started, and XORing a byte with `old ^ new` (in Python `^` is XOR) turns `old` into `new`. So flipping a bit in one ciphertext block flips the same bit in the next plaintext block. The attacker doesn't need the key, only a guess at what the plaintext says. Here, the attacker knows the third order reads `block` at bytes 6 to 10 and wants it to read `allow`. This block creates the attacker's script, `flip.py`, which edits the ciphertext file in place:

**Linux**

```bash
# Write flip.py: edits the second CBC ciphertext block so the third order decrypts as allow instead of block
cat > flip.py <<'PY'
data = bytearray(open("orders.cbc", "rb").read())
# Change the 3rd order from "block" to "allow" by editing the 2nd ciphertext block:
# in CBC, each ciphertext byte is XORed into the same position of the next plaintext block.
for i, (old, new) in enumerate(zip(b"block", b"allow")):
    data[16 + 6 + i] ^= old ^ new
open("orders.cbc", "wb").write(bytes(data))
PY
```

How the script works: `bytearray` is an editable copy of the file's bytes (a plain `bytes` value can't be changed). `b"block"` is a bytes literal, the five bytes of that text. `zip` pairs the bytes of the two words position by position, `enumerate` numbers the pairs from 0, and each byte is a small integer, so `^` works on it. `data[16 + 6 + i] ^= old ^ new` changes byte 6 + i of the second ciphertext block (bytes 16 to 31), which lands on byte 6 + i of the third plaintext block.

Now encrypt the orders with CBC into `orders.cbc`, run the script on the ciphertext, and decrypt what's left:

**Linux**

```bash
# Encrypt the orders in CBC mode into orders.cbc
openssl enc -aes-256-cbc -nopad -K "$(cat aes.key)" -iv "$(cat iv.hex)" -in orders.txt -out orders.cbc
# Tamper with the ciphertext without the key
python3 flip.py
# Decrypt the tampered file into flipped.txt
openssl enc -d -aes-256-cbc -nopad -K "$(cat aes.key)" -iv "$(cat iv.hex)" -in orders.cbc > flipped.txt
# Show the exit status: 0, CBC alone notices nothing
echo "exit status: $?"
# Show the result 16 bytes per line (fold -w 16), with every unprintable byte replaced by a dot (tr -c)
LC_ALL=C tr -c 'A-Za-z0-9_:' '.' < flipped.txt | fold -w 16; echo
```

```text
exit status: 0
ALERT:block_ip..
.....xs.a....4.t
ALERT:allow_ip..
ALERT:allow_ip..
```

(`LC_ALL=C` makes `tr` treat the file as plain bytes rather than as UTF-8 text, `tr -c` turns every byte that isn't a letter, digit, `_` or `:` into a dot, and `fold` prints the four 16-byte blocks on separate lines, so the garbage can't print as stray symbols.) Decryption succeeded with exit status 0, and the third order now says `allow_ip`. The second block turned to garbage, the only trace of the edit, and a program that doesn't check would never notice. (The garbage bytes depend on your random key, so yours will differ; the other three lines won't.) Encryption that can be changed this way is called malleable.

### Authenticated encryption

**Authenticated encryption** combines encryption with a built-in integrity check, so the receiver either gets the exact plaintext that was sent or an error. It's often called AEAD, for authenticated encryption with associated data, the interface defined in RFC 5116. The sender produces ciphertext plus a short **authentication tag**. It does the job of a MAC from [Encoding, hashing and encryption](09-01_hashing.md) (Lesson 9.1), but it's built into the cipher and derived from the same key, so there's no second key to manage. The receiver checks the tag before releasing any plaintext.

AEAD also accepts **associated data**: information that must not be altered but doesn't need to be secret, such as a message header saying who it's for. It's covered by the tag but sent in the clear.

The two AEAD algorithms you'll see most are **AES-GCM** (AES in Galois/Counter Mode, NIST SP 800-38D) and ChaCha20-Poly1305 (RFC 8439). TLS 1.3 accepts only AEAD ciphers. Its standard, RFC 8446, lists AES-GCM (128- and 256-bit), ChaCha20-Poly1305 and two AES-CCM variants, and the first three are the ones you'll meet most; *TLS* covers TLS.

### Worked example: AES-GCM rejecting tampering

The `openssl enc` command doesn't support AEAD ciphers (it answers `AEAD ciphers not supported`), so this example uses Python's `cryptography` package. Ubuntu packages it as `python3-cryptography`. Check that Python can load it; the line prints the installed version:

**Linux**

```bash
# Check that the Python cryptography library is installed and print its version
python3 -c 'import cryptography; print("cryptography", cryptography.__version__)'
```

```text
cryptography 41.0.7
```

If that line ends in `ModuleNotFoundError` instead, install the package. It needs `sudo`, so it isn't one of the lesson's blocks:

**Linux**
```
# Install Python's cryptography package
sudo apt install python3-cryptography
```

What the script does: `AESGCM.generate_key(bit_length=256)` makes a random 256-bit key, and `os.urandom(12)` asks the operating system's secure random generator for 12 bytes (*Signatures, key exchange and randomness* covers random generators). `aes.encrypt(nonce, plaintext, header)` returns the ciphertext with the tag on the end. `aes.decrypt` checks the tag first; if it doesn't match, it raises the exception `InvalidTag` instead of returning anything, and the `try`/`except InvalidTag` lines catch that exception and print a message instead of crashing. The `for` loop runs the same test twice, once with one flipped ciphertext bit and once with a changed header. This block creates `gcm.py`:

**Linux**

```bash
# Write gcm.py: encrypts with AES-GCM, then shows that a flipped bit or a changed header is rejected
cat > gcm.py <<'PY'
import os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

key = AESGCM.generate_key(bit_length=256)      # a fresh lab key each run
aes = AESGCM(key)
nonce = os.urandom(12)                         # 96 bits, never reused with this key
header = b"to=partner-lab;file=q4-report"      # associated data: authenticated, not secret
ct = aes.encrypt(nonce, b"Q4 findings: 3 hosts flagged", header)
print("ciphertext + tag:", len(ct), "bytes")
print("decrypt:", aes.decrypt(nonce, ct, header))

tampered = bytearray(ct)
tampered[0] ^= 0x01                            # flip one bit of the ciphertext
for label, data, aad in [("flipped bit", bytes(tampered), header),
                         ("changed header", ct, b"to=attacker;file=q4-report")]:
    try:
        aes.decrypt(nonce, data, aad)
        print(label, "-> accepted")
    except InvalidTag:
        print(label, "-> InvalidTag, rejected")
PY
```

**Linux**

```bash
# Run the AES-GCM demo
python3 gcm.py
```

```text
ciphertext + tag: 44 bytes
decrypt: b'Q4 findings: 3 hosts flagged'
flipped bit -> InvalidTag, rejected
changed header -> InvalidTag, rejected
```

Line by line:

- The 28-byte message became 44 bytes: 28 bytes of ciphertext plus a 16-byte tag.
- Unchanged data decrypted correctly.
- One flipped bit, the same kind of edit that worked against CBC, raised `InvalidTag`, and no plaintext came out at all.
- Changing the associated data (the header) also failed, even though it was never encrypted. An attacker can't redirect the message without breaking the tag.

Use AEAD whenever you choose a cipher yourself. The CBC examples in this lesson exist to show the danger.

### Nonces

Look at `nonce = os.urandom(12)` in the script. A **nonce** ("number used once") is a value that must be different for every message encrypted under the same key. It isn't secret. The documentation for the `cryptography` library's AESGCM class and NIST SP 800-38D are blunt about the rule: never reuse a nonce with the same key.

Why it matters: GCM and the related counter (CTR) mode work by turning the key and nonce into a stream of pseudo-random bytes, a **keystream**, and XORing it with the plaintext. The same key and nonce always give the same keystream. If two messages share it, XORing their ciphertexts cancels the keystream out and leaves the XOR of the two plaintexts. An attacker who knows or guesses one message can then read the other, with no key at all.

### Worked example: what a reused nonce gives away

Northstar's alerting script encrypts two messages of the same length with AES-CTR, and a bug passes the same IV (CTR's nonce) both times:

**Linux**

```bash
# Write the first message (a routine alert)
printf 'BLOCK 203.0.113.45 at 02:31 now' > m1.txt
# Write the second message (a secret)
printf 'jlee password reset code 739104' > m2.txt
# Encrypt message 1 in CTR mode with the key and IV
openssl enc -aes-256-ctr -K "$(cat aes.key)" -iv "$(cat iv.hex)" -in m1.txt -out c1.bin
# Encrypt message 2 with the SAME key and IV (the mistake)
openssl enc -aes-256-ctr -K "$(cat aes.key)" -iv "$(cat iv.hex)" -in m2.txt -out c2.bin
```

The attacker captures `c1.bin` and `c2.bin`. They don't have the key, but the first message is a routine alert whose wording they can guess. This block creates `reuse.py`, which plays the attacker, using only the two ciphertexts and the guessed first message:

**Linux**

```bash
# Write reuse.py: the attacker XORs the two ciphertexts and the guessed message 1 to recover message 2
cat > reuse.py <<'PY'
c1 = open("c1.bin", "rb").read()
c2 = open("c2.bin", "rb").read()
known = open("m1.txt", "rb").read()        # the attacker knows (or guesses) message 1
xor = bytes(a ^ b for a, b in zip(c1, c2))  # c1 XOR c2 = m1 XOR m2: the key cancels out
print(bytes(x ^ k for x, k in zip(xor, known)).decode())
PY
```

**Linux**

```bash
# Run the attack
python3 reuse.py
```

```text
jlee password reset code 739104
```

(In the script, `zip` pairs the two ciphertexts byte by byte, `a ^ b` XORs each pair, and `.decode()` turns the resulting bytes back into text.) The second message, a password reset code, came out in full. AES wasn't broken; the nonce rule was. This is the same mistake KRACK forced on WPA2 devices: reinstalling a key reset the packet counter, so nonces repeated and traffic became readable. With GCM, nonce reuse is worse still. GCM computes its tag with a secret value derived from the key, and two messages tagged under the same key and nonce give an attacker enough information to work that value out. With it, they can make valid tags for altered messages, so tampering goes undetected. NIST SP 800-38D warns that even one repeated IV may leave an implementation open to these forgery attacks.

How to get nonces right:

- Let a well-reviewed library or protocol choose them (TLS does this for you).
- If you must choose them, use 12 random bytes from the operating system's secure generator for each message, or a counter that is never reset for the life of the key.
- Change keys long before a counter could wrap or random nonces become likely to collide. For AES-GCM with random 12-byte nonces, SP 800-38D caps one key at 2^32 (about 4.3 billion) encryptions.

### Check your understanding

4. An attacker changed an encrypted order from `block` to `allow` without knowing the key. Which property was missing, and which kind of cipher would have stopped it?
5. A classmate is surprised that changing the unencrypted header in the GCM example broke decryption. Explain why.
6. Two messages were encrypted with AES-GCM under the same key and the same nonce. The attacker knows neither message. Are they safe? Explain.

## Common mistakes

**Using ECB because it's the default or the simplest.** Some libraries pick ECB when no mode is given. It leaks every repeated block. Name an AEAD mode such as AES-GCM explicitly. NIST decided in 2023 to revise SP 800-38A so that ECB is approved only where another NIST standard specifically allows it; on December 9, 2026 it published a draft of that revision, open for comments until January 29, 2027.

**Encrypting without authenticating.** CBC or CTR alone hide data but let an attacker change it undetected, as the bit-flipping example showed. Use AEAD, or at minimum add an HMAC over the ciphertext with a separate key.

**Reusing a nonce or IV.** It happens with hard-coded values, counters reset on restart, or copied example code. Generate a fresh nonce for every message and never reset a counter while the key is in use.

**Encrypting bulk data with RSA.** RSA can't encrypt more than its key size and is slow. Encrypt data with a symmetric key and wrap that key with RSA: hybrid encryption.

**Treating the key as safe because it's random.** A random key in a world-readable file, in a script, or on the command line is a leaked key. Keep keys in files only their owner can read (*Managing keys and secrets* covers key management). This lesson's `-K "$(cat aes.key)"` puts a key on the command line, where other users of the machine can see it in the process list; that's acceptable only for throwaway lab keys.

## Try it

This takes about 40 minutes, in your WSL2 Ubuntu terminal or your lab guest, as an ordinary user. Use only lab keys you generate for the exercise. It uses a new folder, `~/m09lab/crypto-lab`, so your lesson files stay as they are; it copies only `gcm.py` from the lesson folder. Run the parts in order in one terminal. Every part except Part 4 needs only `openssl`, `xxd` and Python 3; Part 4 also needs Python's `cryptography` package. If `openssl version` doesn't start with `OpenSSL 3`, for example on macOS, whose `openssl` is usually LibreSSL, do the lab in WSL2 or the lab guest instead. On a newer OpenSSL 3.x (3.2 or later) the commands are the same, but error lines may be worded or numbered differently.

**Part 1: Set up the lab folder and a key**

Purpose: get a private working folder, a lab key and an IV.

Do:

**Linux**

```bash
# Make new files in this shell private to you
umask 077
# Make the Try-it folder and move into it
mkdir -p ~/m09lab/crypto-lab && cd ~/m09lab/crypto-lab
# Make a random 256-bit key (hex)
openssl rand -hex 32 > lab.key
# Make a random 128-bit IV (hex)
openssl rand -hex 16 > lab.iv
# Count the bytes in each file (hex digits plus a newline)
wc -c lab.key lab.iv
```

Expected:

```text
65 lab.key
33 lab.iv
98 total
```

`lab.key` should be 65 bytes (64 hex digits and a newline) and `lab.iv` 33 bytes (32 hex digits and a newline).

If it differs: if `openssl` isn't found, you're not in the Ubuntu terminal. If you close the terminal during the lab, open a new one, run `umask 077` and `cd ~/m09lab/crypto-lab`, and carry on; the files are still there.

**Part 2: See ECB leak a pattern**

Purpose: show with a hex dump why ECB mode leaks patterns, and that CBC doesn't.

Do: create four 16-byte orders, the first and third identical, and encrypt them both ways.

**Linux**

```bash
# Write four 16-byte orders with no newline
printf 'HOST:ws-07 scan HOST:ws-12 wipe HOST:ws-07 scan HOST:ws-07 keep ' > orders.txt
# Confirm the size is a whole number of 16-byte blocks
wc -c orders.txt
# ECB-encrypt the orders and hex dump them
openssl enc -aes-256-ecb -nopad -K "$(cat lab.key)" -in orders.txt | xxd | cut -c1-49
# CBC-encrypt the same orders and hex dump them
openssl enc -aes-256-cbc -nopad -K "$(cat lab.key)" -iv "$(cat lab.iv)" -in orders.txt | xxd | cut -c1-49
```

Expected:

```text
64 orders.txt
00000000: d235 67f2 2796 b078 957d 0525 f4ca d5fe
00000010: 2083 b228 2857 5c04 e939 ef30 fc8b 39ca
00000020: d235 67f2 2796 b078 957d 0525 f4ca d5fe
00000030: a181 f1dd 6f5d dd53 c9b1 3623 6786 2075
00000000: afff 103d 7715 6481 3d54 b4e6 c654 6e3b
00000010: 6b59 76e6 244d 49ec fd7d ce22 42a5 9dd1
00000020: f65d fc80 b402 4728 29df ab71 b3ef a083
00000030: a978 1504 c69f cfd9 f99a 90a5 fbc6 3eed
```

The file is 64 bytes. Your hex will differ from the lines above, because `lab.key` and `lab.iv` are random; which lines match is what to look for. Compare the ECB lines at offsets `00000000` and `00000020`, then the CBC lines at the same offsets. Write down which lines match in each.

If it differs: if `openssl` prints an error instead of hex lines, the file probably isn't a whole number of 16-byte blocks: retype the `printf` line so each order is exactly 16 characters, including the trailing space. If `-K` complains about a non-hex key, check `lab.key` holds only hex digits.

**Part 3: Hybrid encryption for an imaginary partner**

Purpose: encrypt a file for another person with hybrid encryption, decrypt it as that person and prove nothing changed.

Do: make a 3072-bit key pair for the partner, a test file of over 1 KB (`seq 1 1000` prints the numbers 1 to 1000, one per line), then follow the lesson's hybrid steps.

**Linux**

```bash
# Generate the partner's 3072-bit RSA private key
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out partner.key
# Extract its public key
openssl pkey -in partner.key -pubout -out partner.pub
# Make an evidence file: the numbers 1 to 1000, one per line
seq 1 1000 > evidence.txt
# Make a random session key
openssl rand -hex 32 > sess.key
# Encrypt the evidence with AES using the session key
openssl enc -aes-256-cbc -pbkdf2 -in evidence.txt -out evidence.enc -pass file:sess.key
# Encrypt the session key with the partner's public key (OAEP)
openssl pkeyutl -encrypt -pubin -inkey partner.pub -pkeyopt rsa_padding_mode:oaep -in sess.key -out sess.key.enc
# Compare the sizes of all four files
wc -c evidence.txt evidence.enc sess.key sess.key.enc
# Partner side: recover the session key with the private key
openssl pkeyutl -decrypt -inkey partner.key -pkeyopt rsa_padding_mode:oaep -in sess.key.enc -out partner-got.key
# Decrypt the evidence with the recovered key
openssl enc -d -aes-256-cbc -pbkdf2 -in evidence.enc -out evidence.out -pass file:partner-got.key
# Compare the original and decrypted evidence; print identical if they match
cmp evidence.txt evidence.out && echo identical
```

Expected:

```text
3893 evidence.txt
3920 evidence.enc
  65 sess.key
 384 sess.key.enc
8262 total
identical
```

`genpkey` first prints progress dots, left out of the output shown here. Use the `wc -c` line to check the sizes against the rule from the lesson: `evidence.enc` should be 16 bytes of header plus `evidence.txt` padded up to the next multiple of 16, and `sess.key.enc` should be 384 bytes. The last line should say `identical`.

If it differs: `data too large for key size` means you passed the big file, not `sess.key`, to `pkeyutl`. `bad decrypt` from `openssl enc -d` means the session secret didn't come back exactly: check you used `partner.key` and `sess.key.enc`, and that both `enc` commands have `-pbkdf2`. If `cmp` prints `differ`, delete `evidence.out` and run the last two commands again.

**Part 4: Watch AES-GCM reject a wrong nonce and a tampered message**

Purpose: show authenticated encryption rejecting changes, and that the receiver needs the exact nonce the sender used.

Do: copy and run the lesson's `gcm.py`, then create and run `nonce.py`, which decrypts once with the right nonce and once with a different random one.

**Linux**

```bash
# Copy the lesson's gcm.py here
cp ~/m09lab/encryption/gcm.py .
# Run it
python3 gcm.py
# Write nonce.py: decrypts one GCM ciphertext with the right nonce and with a different one
cat > nonce.py <<'PY'
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

aes = AESGCM(AESGCM.generate_key(bit_length=256))
nonce = os.urandom(12)
ct = aes.encrypt(nonce, b"Q4 findings: 3 hosts flagged", None)   # None: no associated data
for label, n in [("same nonce", nonce), ("different nonce", os.urandom(12))]:
    try:
        print(label, "->", aes.decrypt(n, ct, None))
    except InvalidTag:
        print(label, "-> InvalidTag, rejected")
PY
# Run it
python3 nonce.py
```

Expected:

```text
ciphertext + tag: 44 bytes
decrypt: b'Q4 findings: 3 hosts flagged'
flipped bit -> InvalidTag, rejected
changed header -> InvalidTag, rejected
same nonce -> b'Q4 findings: 3 hosts flagged'
different nonce -> InvalidTag, rejected
```

`gcm.py` should print the same four lines as in the lesson. `nonce.py` should print the plaintext for the same nonce and a rejection for the different one.

If it differs: `cp: cannot stat` means the lesson's `gcm.py` is missing: go back to "Worked example: AES-GCM rejecting tampering" and run the block that creates it, in `~/m09lab/encryption`. `ModuleNotFoundError: No module named 'cryptography'` means the package isn't installed. Installing it changes the system, so do it only in WSL2 or the lab guest, and only if you're allowed to use `sudo`:

**Linux**
```
# Install Python's cryptography package
sudo apt install python3-cryptography
```

If you can't install it, read the lesson's captured `gcm.py` output and answer the Part 4 question in "Check your answers" from it.

**Part 5: Recover a message from a reused nonce, then fix it**

Purpose: demonstrate what an attacker gains when a nonce repeats, and that a fresh nonce stops it.

Do: write two messages of the same length, encrypt both under one key and one IV with AES-CTR, then encrypt the second again with a fresh IV. `xorpair.py` takes three file names as arguments (Python reads them from the list `sys.argv`): two ciphertexts and the plaintext of the first.

**Linux**

```bash
# Write the first message (guessable)
printf 'SCAN ws-07 finished, 0 alerts.' > n1.txt
# Write the second message (secret)
printf 'vault code for jlee is 4417-22' > n2.txt
# Confirm both messages are the same length
wc -c n1.txt n2.txt
# Make a fresh IV
openssl rand -hex 16 > fresh.iv
# CTR-encrypt message 1 with the lab key and IV
openssl enc -aes-256-ctr -K "$(cat lab.key)" -iv "$(cat lab.iv)" -in n1.txt -out n1.bin
# CTR-encrypt message 2 with the SAME key and IV
openssl enc -aes-256-ctr -K "$(cat lab.key)" -iv "$(cat lab.iv)" -in n2.txt -out n2.bin
# CTR-encrypt message 2 again with the fresh IV
openssl enc -aes-256-ctr -K "$(cat lab.key)" -iv "$(cat fresh.iv)" -in n2.txt -out n2-fresh.bin
# Write xorpair.py: XORs two ciphertexts and a known message 1 to try to recover message 2
cat > xorpair.py <<'PY'
import sys
c1 = open(sys.argv[1], "rb").read()
c2 = open(sys.argv[2], "rb").read()
known = open(sys.argv[3], "rb").read()      # the attacker knows (or guesses) message 1
xor = bytes(a ^ b for a, b in zip(c1, c2))
print(bytes(x ^ k for x, k in zip(xor, known)))
PY
# Attack the pair that reused the IV
python3 xorpair.py n1.bin n2.bin n1.txt
# Attack the pair with different IVs
python3 xorpair.py n1.bin n2-fresh.bin n1.txt
```

Expected:

```text
30 n1.txt
30 n2.txt
60 total
b'vault code for jlee is 4417-22'
b')\xb5\x84\r\xb7\xcfT\x7f\x8b\xfc\x95\x81\x7fgq\xb22D\xbe\xe4\xddH\x8f\x16\x9f\x94\xe4J\x0f\x0c'
```

Both messages should be 30 bytes. The first `xorpair.py` run should print the second message as a bytes value, `b'...'`; the second run, where the nonce didn't repeat, should print meaningless bytes.

If it differs: if the first run prints only part of the message, the two messages aren't the same length or `n1.txt` doesn't match what was encrypted; check the `wc -c` line. You can use your own messages, as long as both are the same length and contain no real secrets.

**Part 6: Explain the two families**

Purpose: explain the difference between symmetric and asymmetric encryption, and when each is used.

Do: using only the sizes from Part 3, write three or four sentences for a colleague: which key encrypted `evidence.txt`, which key protected that key, which step was slow and ran once, and why Northstar didn't just encrypt `evidence.txt` with RSA.

Expected: compare your note with the Part 6 answer.

If it differs: reread "Worked example: hybrid encryption" and the paragraph after the `data too large for key size` error.

**Part 7: CryptoHack's XOR challenges (optional, online)**

Purpose: Part 5 recovered a message because one keystream was used twice, which comes down to XOR. CryptoHack's free Introduction course has three short XOR challenges that drill the same rules: XOR with the same value twice cancels out, and the order doesn't matter.

**Before you do it:** CryptoHack says it is "free to play and browse"; submitting a flag needs a free account. Use `python3` in WSL2 Ubuntu. Each flag has the form `crypto{...}`. Don't post the flags anywhere: that spoils the challenges for others.

Do:

1. Open `https://cryptohack.org/courses/intro/` and register or log in.
2. **XOR Starter:** XOR each character of the string `label` with the integer 13 and submit the result as `crypto{...}`. In Python, `chr(ord(c) ^ 13)` does one character.
3. **XOR Properties:** the page gives four hex strings built from `KEY1`, `KEY2`, `KEY3` and the flag. Decode them with `bytes.fromhex()` and use the rules (A ^ A = 0, order doesn't matter) to peel the keys off.
4. **Favourite byte:** the flag was XORed with one unknown byte. Try all 256 values and keep the one whose result starts with `crypto{`.
5. Write two sentences linking XOR Properties to Part 5: what played the part of the keys there?

Expected: CryptoHack marks all three solved.

If it differs: if your result looks like random bytes, check that you decoded the hex first, as the challenges say: XORing the hex text itself gives nonsense.

## Summary

- Symmetric encryption (AES) uses one shared key; it's fast and handles any amount of data, but the key must reach the other side safely.
- A block cipher needs a mode. ECB leaks repeated blocks; modes with an IV or nonce don't.
- Asymmetric encryption (RSA) uses a key pair: anyone can encrypt with the public key, only the private key decrypts. It's slow and size-limited.
- Hybrid encryption encrypts data with a random symmetric key and wraps that key with the recipient's public key.
- Encryption alone is malleable: CBC ciphertext can be edited into a chosen plaintext without the key.
- Authenticated encryption (AES-GCM, ChaCha20-Poly1305) adds a tag that rejects any change to the ciphertext or associated data.
- A nonce must never repeat under one key; reuse lets an attacker read messages, and with GCM forge them.
- Security must rest on the key alone (Kerckhoffs); a one-time pad is perfect only if its key is random, as long as the message and never reused, and textbook RSA (c = m^e mod n) is deterministic and malleable until OAEP wraps it.

### Key terms

- **Symmetric encryption:** Encryption in which the same key encrypts and decrypts.
- **Advanced Encryption Standard (AES):** NIST's standard block cipher, with 128-, 192- or 256-bit keys.
- **Block cipher:** A cipher that encrypts a fixed-size block of data, 16 bytes for AES.
- **Mode of operation:** The rules for applying a block cipher to messages longer than one block.
- **Electronic codebook (ECB):** A mode that encrypts each block independently, so identical blocks give identical ciphertext.
- **Initialization vector (IV):** A non-secret per-message value that makes each encryption of the same data different; CBC needs it unpredictable, counter-based modes need it never to repeat under one key.
- **Asymmetric encryption:** Encryption with a key pair, where the public key encrypts and only the private key decrypts.
- **Key pair:** A public key and a private key that are mathematically linked.
- **RSA:** The widely used asymmetric algorithm specified in RFC 8017.
- **Hybrid encryption:** Encrypting data with a random symmetric key and encrypting that key with the recipient's public key.
- **Authenticated encryption:** Encryption that also detects any change to the ciphertext, often called AEAD.
- **Authentication tag:** The short value authenticated encryption adds so the receiver can detect changes.
- **Associated data:** Data covered by the authentication tag but not encrypted, such as a header.
- **AES-GCM:** AES in Galois/Counter Mode, a widely used authenticated encryption mode.
- **Nonce:** A non-secret value that must never repeat for messages under the same key.
- **Keystream:** The pseudo-random bytes a counter-based mode XORs with plaintext; the same key and nonce give the same keystream.
- **Caesar cipher:** A cipher that moves every letter the same number of places along the alphabet; with only 25 useful shifts, it falls to trying them all.
- **Frequency analysis:** Breaking a substitution cipher by matching the most common ciphertext letters to the most common letters of the language.
- **Kerckhoffs's principle:** A cipher must stay secure even when everything about it except the key is known to the enemy.
- **One-time pad:** A cipher that combines the message with a truly random key as long as the message, used once and kept secret; used that way, the ciphertext reveals nothing.
- **Textbook RSA:** The bare RSA formulas, c = m^e mod n and m = c^d mod n, used without padding; deterministic and malleable, so never used alone.

## Check your answers

1. **ECB encrypts every block separately with the same key, so equal inputs give equal outputs.** The attacker learns which blocks repeat and where data changed, which can reveal structure, repeated records or images' outlines, without decrypting anything.
2. **RSA refuses: the data is too large for the key size.** Even in chunks it would be extremely slow. Use hybrid encryption: encrypt the image with a random AES key and wrap that key with the recipient's RSA public key.
3. **The data is encrypted with a fresh random symmetric (session) key.** That session key is encrypted with the recipient's public key, so only their private key can unwrap it.
4. **Integrity was missing: the encryption wasn't authenticated.** Authenticated encryption such as AES-GCM would have produced a tag that no longer matched, and decryption would have failed instead of returning the edited order.
5. **The header was associated data, so the authentication tag covered it.** Changing any authenticated byte, encrypted or not, makes the tag check fail.
6. **No.** The same key and nonce produce the same keystream, so XORing the two ciphertexts gives the XOR of the two plaintexts. Messages with predictable parts (headers, common words) can then be recovered piece by piece, and GCM nonce reuse can also let the attacker forge tags.

**Try it answers.**

- Part 1: `wc -c` shows 65 bytes for `lab.key` and 33 for `lab.iv`: hex uses two characters per byte, plus a newline. `umask 077` made both files readable only by you.
- Part 2: with ECB, the lines at offsets `00000000` and `00000020` are identical, because the first and third orders are identical; with CBC, all four lines differ. The ECB output shows an observer which orders repeat without decrypting anything.
- Part 3: `evidence.txt` is 3,893 bytes, so `evidence.enc` is 3,920: 16 bytes of `Salted__` and salt, then 3,893 bytes padded up to 3,904. `sess.key` is 65 bytes and `sess.key.enc` 384, the size of a 3072-bit key. `cmp` printed nothing and exited 0, so `identical` appeared: the decrypted file is byte for byte the original.
- Part 4: `gcm.py` rejects the flipped bit and the changed header with `InvalidTag`. In `nonce.py`, the same nonce returns `b'Q4 findings: 3 hosts flagged'` and a different nonce raises `InvalidTag`. The nonce is part of what the tag checks, so the receiver must use the exact nonce the sender used; it travels with the ciphertext.
- Part 5: the first run prints `b'vault code for jlee is 4417-22'` in full: with the same key and IV, XORing the two ciphertexts cancels the keystream. The second run prints garbage, because a fresh IV gave a different keystream.
- Part 6: a good note says the file was encrypted with a fresh random symmetric key (the 65-byte `sess.key` turned into an AES key), and only that small secret was encrypted with the partner's RSA public key, giving 384 bytes. The RSA step is slow and ran once; AES handled the 3,893 bytes. RSA alone can't carry the file: with OAEP and SHA-1 a 3072-bit key takes at most 342 bytes, and `pkeyutl` refuses anything larger.

**Part 7.** The flags are CryptoHack's to check. The link to Part 5: there, the reused keystream played the part of a key that appears twice. XORing the two ciphertexts canceled it, leaving the two messages XORed together, just as `KEY2 ^ KEY1` combined with `KEY1` gives back `KEY2`. That's why a stream cipher's keystream, or GCM's nonce, must never be reused.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Mathy Vanhoef, [Key Reinstallation Attacks (KRACK)](https://www.krackattacks.com/) (2017): key reinstallation resetting nonces and replay counters in WPA2.
- NIST, [FIPS 197: Advanced Encryption Standard (AES)](https://csrc.nist.gov/pubs/fips/197/final) (2001, updated May 9, 2023 with no technical changes to the algorithm).
- NIST, [SP 800-38A: Recommendation for Block Cipher Modes of Operation](https://csrc.nist.gov/pubs/sp/800/38/a/final): ECB, CBC and CTR, including IV requirements.
- NIST, [SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final): GCM and the uniqueness requirement for IVs.
- IETF, [RFC 8017: PKCS #1: RSA Cryptography Specifications Version 2.2](https://www.rfc-editor.org/rfc/rfc8017.html): RSA and OAEP.
- IETF, [RFC 5116: An Interface and Algorithms for Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5116.html): AEAD, nonces and associated data.
- IETF, [RFC 8439: ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439.html).
- pyca/cryptography documentation, [Authenticated encryption (AESGCM)](https://cryptography.io/en/latest/hazmat/primitives/aead/): describes the newest release; Ubuntu 24.04 ships 41.0.7, whose `AESGCM` interface used here is the same.
- NIST, [Decision to Revise NIST SP 800-38A](https://csrc.nist.gov/News/2023/decision-to-revise-nist-sp-800-38a) (April 2023): the plan to limit ECB approval.
- NIST, [SP 800-38A Rev. 1 (Initial Public Draft)](https://csrc.nist.gov/pubs/sp/800/38/a/r1/ipd) (December 9, 2026): ECB no longer approved as a confidentiality mode, only where another NIST standard specifically allows it; comments due January 29, 2027. Read December 21, 2026.
- NIST, [SP 800-57 Part 1 Rev. 5: Recommendation for Key Management: Part 1 - General](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final): security strength of RSA key sizes.
- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final) (final, October 27, 2026): quantum-vulnerable public-key algorithms deprecated after 2030 at every key size and disallowed after 2035.
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final) (August 13, 2024): ML-KEM.
- OpenSSL, [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes/): ML-KEM support added in 3.5.0 (April 8, 2025).
- IETF, [RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446.html): the TLS 1.3 cipher suites (Appendix B.4).
- OpenSSL documentation, [openssl-enc](https://docs.openssl.org/3.0/man1/openssl-enc/), [openssl-genpkey](https://docs.openssl.org/3.0/man1/openssl-genpkey/), [openssl-pkeyutl](https://docs.openssl.org/3.0/man1/openssl-pkeyutl/) (OAEP uses SHA-1 unless set) and [openssl-passphrase-options](https://docs.openssl.org/3.0/man1/openssl-passphrase-options/) (`-pass file:` reads the first line).
- Suetonius, *Life of Julius Caesar*, chapter 56, in J. C. Rolfe's Loeb translation ([LacusCurtius](https://penelope.uchicago.edu/Thayer/E/Roman/Texts/Suetonius/12Caesars/Julius*.html), read December 10, 2026): Caesar's letters in cipher, D for A.
- Fabien Petitcolas, [Kerckhoffs' principles from « La cryptographie militaire »](https://www.petitcolas.net/kerckhoffs/) (read December 10, 2026): Kerckhoffs's article in the *Journal des sciences militaires*, January and February 1883, and an English version of his six rules.
- Australian Signals Directorate, [Enigma cipher machine](https://www.asd.gov.au/about/history/asd-stories/2022-04-01-enigma-cipher-machine) (read December 10, 2026): rotors and plugboard, daily settings, Polish work in the 1930s, Bletchley Park.
- Google Patents, [US1310719A, Secret signaling system](https://patents.google.com/patent/US1310719A/en) (read December 10, 2026): Gilbert S. Vernam, assignor to AT&T, filed September 13, 1918, patented July 22, 1919.
- Wikipedia, [One-time pad](https://en.wikipedia.org/wiki/One-time_pad) (read December 10, 2026): the four conditions, Mauborgne's random key tape, and Shannon's proof (classified 1945 report, published 1949). Shannon's paper, [Communication Theory of Secrecy Systems](https://doi.org/10.1002/j.1538-7305.1949.tb00928.x) (*Bell System Technical Journal*, October 1949), checked for its date and venue only.
- U.S. Department of Energy OSTI, [The VENONA Intercepts](https://www.osti.gov/opennet/manhattan-project-history/Events/1945-present/venona.htm), and Wikipedia, [Venona project](https://en.wikipedia.org/wiki/Venona_project) (both read December 10, 2026): one-time pads, the Soviet duplicate pages, and the spies exposed.
- IETF, RFC 8017 sections 3.1, 3.2, 5.1.1, 5.1.2 and 7.1 (read December 10, 2026): λ(n), e × d = 1 (mod λ(n)), RSAEP, RSADP and RSAES-OAEP's security statement.
- CryptoHack, [Introduction to CryptoHack](https://cryptohack.org/courses/intro/) ("CryptoHack is free to play and browse"; flags need a login), challenges [XOR Starter](https://cryptohack.org/courses/intro/xor0/), [XOR Properties](https://cryptohack.org/courses/intro/xor1/) and [Favourite byte](https://cryptohack.org/courses/intro/xorkey0/), read December 14, 2026. Used by Try it Part 7 (optional).

---

Previous: [Encoding, hashing and encryption](09-01_hashing.md) (Lesson 9.1)

[Module 9 overview](00_Module_overview.md)

Next: [Signatures, key exchange and randomness](09-03_signatures.md) (Lesson 9.3)
