# Lesson 22.13: Password strength on your own hashes

Module 22: Authorized security testing · about 100 minutes · status: reviewed · facts checked 2026-12-06

## Why this matters

When a password database leaks, the question that matters isn't whether the passwords were hashed. It's which ones an attacker can recover, and how long that takes. [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3) measured why a fast hash is the wrong way to store passwords, and stopped there on purpose: no candidate list, no recovered password. A defender needs the next step too. A password audit, a breach response and a password policy all rest on knowing what John the Ripper and hashcat actually do with a copied hash file, because that's what an attacker will do with yours.

In this lesson you make five passwords of your own, hash each one five ways, and run John and hashcat against your own files in WSL2. You see which passwords fall, to which kind of attack, and how long the same attack would take against each way of storing them. Then you fix both halves: a screen that rejects every password these attacks would have tried, and a storage cost you can measure. You prove the fix by running every attack again against passwords the screen accepted. No hash in this lesson belongs to anyone; you make them all, and nothing leaves your machine.

## Before you start

- Recall slow, salted password hashing, offline guessing and why an account lockout can't slow it, from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3).
- Recall the online side of guessing and a breached-password check, from [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2).
- Recall what a login should require of a password and how it should store it, from [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2).
- Recall that `/etc/shadow` holds your system's password hashes and only root can read it, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2). This lesson never reads it.
- Recall why a test needs written permission before it starts, from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1), and how an authorized test keeps its evidence, from [Running an authorized test end to end](22-11_running-an-authorized-test-end-to-end.md) (Lesson 22.11).

Everything in this lesson runs in your WSL2 Ubuntu 24.04 terminal as an ordinary user. One line needs sudo: installing the tools. After that nothing needs sudo, the lab VMs or the network. Install them now:

**Linux**

```bash
# Install John the Ripper, hashcat with a CPU OpenCL runtime (pocl), the password-quality tools and mkpasswd (in the whois package)
sudo apt install -y john hashcat pocl-opencl-icd libpwquality-tools whois
```

hashcat runs its attacks through OpenCL, and Ubuntu's `hashcat` package depends on an OpenCL runtime; `pocl-opencl-icd` is the one in that list that runs on your CPU. `whois` is there only because Ubuntu ships `mkpasswd` in it.

**The rule for this lesson and every one like it.** Run these tools only against hashes you made yourself, or that someone with the authority to say so has given you in writing for this purpose. A hash file copied from a system you don't own is somebody's passwords, whatever lab you run it in.

The course ran every block on December 6, 2026, in WSL2 Ubuntu 24.04 from a fresh home folder, with John the Ripper 1.9.0 (Ubuntu's `john` 1.9.0-2build1), hashcat 6.2.6, PoCL 5.0, libpwquality 1.4.5 and `mkpasswd` from whois 5.5.22, on a desktop CPU with 16 threads. Speeds and times belong to that machine and will differ on yours; the lesson says which lines should match exactly.

## What you'll be able to do

- Make test hashes in five formats and tell them apart by their first characters.
- Run John the Ripper and hashcat against hashes you made, and read what they recovered and how fast.
- Explain what the hash format decides and what the wordlist and rules decide, and turn a measured speed into a time.
- Screen passwords against the candidates an attack would try, measure a storage cost, and prove the fix by attacking again.

## What a hash format decides

### The problem

"Our passwords are hashed" covers everything from one MD5 call to a hash that takes a fifth of a second. An attacker with a copied file checks a guess the way the login does: hash the guess with the stored salt and settings, then compare. So the method in the file sets the price of every guess. You can't judge a leak, or your own system, until you can read which method a file uses.

### Five formats

A **hash format** is the layout of a stored password hash: which method made it, its settings, its salt and the hash itself, written so that a login, or a cracking tool, can read them back. The `crypt(5)` manual describes the family Linux uses. Each hash starts with a prefix between dollar signs that names the method, then any options, then the salt, then the hash:

- `$1$` md5crypt: built on MD5; its cost can't be changed, and the manual says it shouldn't be used for new hashes.
- `$6$` sha512crypt: built on SHA-512; the manual calls its default of 5,000 rounds too low for modern hardware.
- `$2b$` bcrypt: built on the Blowfish cipher; the number after the prefix is the cost, the logarithm of its rounds, and it reads at most 72 characters of the password.
- `$y$` yescrypt: first in the manual's list and recommended there for new hashes; its cost is a logarithmic setting from 1 to 11.

A raw MD5 hash has no prefix and no salt: 32 hexadecimal characters, the same for everyone with the same password. It isn't a `crypt` method at all. It's what a badly written application stores, and it's here to show the floor.

In the lab, `mkpasswd` makes the `crypt` hashes: its manual says it hands the password to the `crypt(3)` function, with the method you name. `md5sum` makes the raw MD5.

![Five password hash formats from the floor up: raw MD5 with no prefix or salt, $1$ md5crypt, $6$ sha512crypt with its low default rounds, $2b$ bcrypt with a settable cost and a 72-character limit, and $y$ yescrypt, recommended for new hashes.](assets/22-13-five-formats.svg)

### Worked example: five passwords, five formats

The five passwords are made up for this lesson: two built on common words, one word with a year and a symbol, the organization's own name, and four unrelated words joined by hyphens. The block writes a small script, `mkhashes.sh`, that hashes every line of a password file five ways under the account names `u1`, `u2` and so on, so you can use it again at the end.

**Linux**

```bash
# Make this lesson's folder in your lab guest and stand in it
mkdir -p ~/m22lab/pw && cd ~/m22lab/pw
# John keeps every password it recovers in ~/.john/john.pot: move an older one aside so this lesson starts clean
if [ -f ~/.john/john.pot ]; then mv ~/.john/john.pot ~/.john/john.pot.before-22-13; fi
# Write the five made-up lab passwords, one per line
printf '%s\n' sunshine Monkey123 'Summer2026!' northstar plum-kettle-orbit-lantern > lab-passwords.txt
# Write mkhashes.sh: it hashes every password in a file five ways, as accounts u1, u2 and so on
cat > mkhashes.sh <<'EOF'
# usage: bash mkhashes.sh PASSWORD-FILE PREFIX   (writes PREFIX-raw-md5.txt and four more files)
n=0
while IFS= read -r p; do
  n=$((n + 1))
  # raw MD5: one fast hash of the password, no salt
  printf 'u%s:%s\n' "$n" "$(printf '%s' "$p" | md5sum | cut -d' ' -f1)" >> "$2-raw-md5.txt"
  # three crypt(3) methods at their default cost, each with a new random salt
  for m in md5crypt sha512crypt yescrypt; do
    printf 'u%s:%s\n' "$n" "$(printf '%s' "$p" | mkpasswd -s -m "$m")" >> "$2-$m.txt"
  done
  # bcrypt with cost 10, the logarithm of its number of rounds
  printf 'u%s:%s\n' "$n" "$(printf '%s' "$p" | mkpasswd -s -m bcrypt -R 10)" >> "$2-bcrypt.txt"
done < "$1"
EOF
# Hash the five passwords into five files whose names start with lab-
bash mkhashes.sh lab-passwords.txt lab
# Count the lines in each file: one per account
wc -l lab-*.txt
# Show the u1 line of each file, cut at 30 characters: the start of each hash names the method that made it
for f in raw-md5 md5crypt sha512crypt bcrypt yescrypt; do printf '%-12s %s\n' $f "$(head -n 1 lab-$f.txt | cut -c1-30)"; done
# Show the line of your system's password settings that names the method your own password is hashed with
grep '^password.*pam_unix' /etc/pam.d/common-password
```

```text
   5 lab-bcrypt.txt
   5 lab-md5crypt.txt
   5 lab-passwords.txt
   5 lab-raw-md5.txt
   5 lab-sha512crypt.txt
   5 lab-yescrypt.txt
  30 total
raw-md5      u1:0571749e2ac330a7455809c6b0e
md5crypt     u1:$1$D5kSXc1s$UjsGbkcVPYV5ING
sha512crypt  u1:$6$XkhNrKC0oBHLYpdk$BzeDagS
bcrypt       u1:$2b$10$MuTMptZ.4qZO5rBh/JIS
yescrypt     u1:$y$j9T$b65u/daIxn0TpTHBKVI8
password	[success=1 default=ignore]	pam_unix.so obscure yescrypt
```

Each file has five lines. Read the starts: the raw MD5 line is bare hexadecimal; the others begin `$1$`, `$6$`, `$2b$10$` and `$y$j9T$`. Your salts and hashes differ from these, and change on every run, because `mkpasswd` picks a new random salt each time: that's the salt doing its job. The prefixes stay the same. The last line is the password setting on your own system: `pam_unix.so` with `yescrypt`, so your WSL2 login is stored in the strongest of the five formats.

### Worked example: one list, five formats

Now the same attack against every file. John's package installs a list of 3,559 lines of common passwords; its comment lines say its author compiled it from 1996 to 2011 and that it's assumed to be in the public domain. The attack tries each line exactly as written. John reads md5crypt and bcrypt with its own code; for sha512crypt and yescrypt this version hands each guess to the system's `crypt` function, which its documentation calls `--format=crypt`. hashcat takes the raw MD5 file. For each John run the block prints John's own report: `1g` for one password recovered, the time the run took as days:hours:minutes:seconds, and its speed in combinations per second, `c/s`: one guess hashed with one account's salt.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/pw
# Count the lines of John's own list of common passwords (its first lines are comments starting #!comment)
wc -l < /usr/share/john/password.lst
# Try that list as it is against four of the files, one John run each (sha512crypt and yescrypt go through the system's crypt, --format=crypt), and print John's own report: passwords recovered, time taken (days:hours:minutes:seconds) and speed
for x in md5crypt:md5crypt sha512crypt:crypt yescrypt:crypt bcrypt:bcrypt; do f=${x%%:*}; john --format=${x#*:} --wordlist=/usr/share/john/password.lst lab-$f.txt > run-$f.log 2>&1; printf '%-12s %s  %s\n' $f "$(grep -o '^[0-9]*g [0-9:]*' run-$f.log)" "$(grep -o '[0-9.]*c/s' run-$f.log)"; done
# Keep only the hash column of the raw MD5 file: hashcat reads one hash per line
cut -d: -f2 lab-raw-md5.txt > lab-raw-md5.hash
# Try the same list against raw MD5 with hashcat (-m 0 raw MD5, -a 0 the list as it is), keeping what it finds in this folder
hashcat -m 0 -a 0 --potfile-path=hashcat.pot --quiet lab-raw-md5.hash /usr/share/john/password.lst
# Measure hashcat's raw MD5 speed on this computer's CPU (-b benchmark), keeping only the speed line
hashcat -b -m 0 --quiet 2>&1 | grep -o 'Speed.*H/s' | tee md5-speed.txt
# Show what John recovered from the md5crypt file: the password follows the account name
john --show lab-md5crypt.txt
```

```text
3559
md5crypt     1g 0:00:00:00  147750c/s
sha512crypt  1g 0:00:00:03  4215c/s
yescrypt     1g 0:00:00:27  529.3c/s
bcrypt       1g 0:00:00:35  407.2c/s
0571749e2ac330a7455809c6b0e7af90:sunshine
Speed.#1.........:  1199.2 MH/s
u1:sunshine

1 password hash cracked, 4 left
```

Every format gave up the same password, `sunshine`, and only that one: it's on the list, and nothing else is. The format didn't decide what fell. It decided the time. md5crypt finished in under a second at about 150,000 guesses a second; yescrypt and bcrypt took about half a minute each at a few hundred a second. hashcat's benchmark puts raw MD5 above a billion a second on the same CPU. These speeds belong to this machine and these two tools; the gaps between the formats are what the methods set.

Look at what `john --show` printed: `u1:sunshine`, then a count. John keeps every recovered password in `~/.john/john.pot`; `--show` reads that file, and John won't spend time on a hash it has already recovered. hashcat keeps its own, here `hashcat.pot` in the lesson folder.

### Check your understanding

1. The yescrypt line starts `$y$j9T$`. Which part tells the login which method to use, and why does every run of the block print a different hash for the same password?
2. All four John runs recovered `sunshine` and nothing else. What decided which password fell, and what did the format decide?
3. Why shouldn't you compare raw MD5 and yescrypt by the seconds each run took in this block?

## What a wordlist and rules decide

### The problem

Four of the five passwords survived the plain list. That says nothing about them yet, only that they aren't among 3,559 lines. Real attacks don't stop at the list as written: they change each word the way people do, and they add words chosen for the target. Which of the four survive depends entirely on what the attack generates, so you need to see what it generates.

### Rules, masks and context

A **mangling rule** is an instruction that turns one list word into another candidate: make the first letter a capital, add a digit, reverse it, make it plural. John's default set for list attacks lives in its configuration file under `[List.Rules:Wordlist]`. Its `--stdout` option prints the candidates instead of trying them, so you can see exactly what an attack will try.

A **hybrid attack** joins a list to a mask: every word, followed by every string the mask stands for. In hashcat, `-a 6` puts the mask after each word, `?d` stands for a digit and `?s` for a symbol, and `-j c` applies one rule to each word first, here `c`, a capital first letter.

Then there are the words a list doesn't have because they're about you: the organization's name, its town, its products. An attacker who knows where a file came from adds them. NIST's guidance for logins says the same thing from the other side: a blocklist should include context-specific words such as the name of the service and the username, and derivatives of them.

### Worked example: rules, a hybrid and the organization's words

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/pw
# Count the candidates John's default wordlist rules make from its list
john --wordlist=/usr/share/john/password.lst --rules --stdout 2>/dev/null | wc -l
# Show the first 12 candidates the rules make from one word, northstar
echo northstar > one-word.txt; john --wordlist=one-word.txt --rules --stdout 2>/dev/null | head -n 12 | tr '\n' ' '; echo
# Try the list with those rules against the md5crypt file, then show what John has recovered from it
john --wordlist=/usr/share/john/password.lst --rules lab-md5crypt.txt > rules.log 2>&1; john --show lab-md5crypt.txt
# Hybrid attack on raw MD5 (-a 6): every list word with its first letter made a capital (-j c), then three digits (mask ?d?d?d)
hashcat -m 0 -a 6 -j c --potfile-path=hashcat.pot --quiet lab-raw-md5.hash /usr/share/john/password.lst '?d?d?d'
# The same with four digits and one symbol after each word (mask ?d?d?d?d?s), timed
s=$(date +%s); hashcat -m 0 -a 6 -j c --potfile-path=hashcat.pot --quiet lab-raw-md5.hash /usr/share/john/password.lst '?d?d?d?d?s'; echo "$(( $(date +%s) - s )) s"
# Write the words an attacker would add for this organization, one per line
printf '%s\n' northstar academy mission > context.txt
# Try them with John's rules against the md5crypt file
john --wordlist=context.txt --rules lab-md5crypt.txt > context.log 2>&1
# Show what each tool has recovered: John from md5crypt, hashcat from raw MD5
john --show lab-md5crypt.txt; hashcat -m 0 --potfile-path=hashcat.pot --show lab-raw-md5.hash
```

```text
156846
northstar Northstar northstars northstar1 Northstar1 ratshtron 1northstar NORTHSTAR northstar2 northstar! northstar3 northstar7
u1:sunshine

1 password hash cracked, 4 left
fdf50f40b095188140033f5533d9ca58:Monkey123
e56f3bb5392369b6468e744ab1da078b:Summer2026!
16 s
u1:sunshine
u4:northstar

2 password hashes cracked, 3 left
0571749e2ac330a7455809c6b0e7af90:sunshine
fdf50f40b095188140033f5533d9ca58:Monkey123
e56f3bb5392369b6468e744ab1da078b:Summer2026!
```

The rules turn 3,559 lines into 156,846 candidates; the second line shows the first twelve they make from `northstar`. Yet the rules recovered nothing new from md5crypt: `Monkey123` and `Summer2026!` aren't a word with one digit or symbol added, and `northstar` isn't on the list to change. The hybrid runs found both word-plus-ending passwords in raw MD5, the longer run in under a minute here, most of it hashcat starting up on the CPU. Three words of context and the same rules found `northstar`. Only the four unrelated words survived everything. The candidates decided what fell; the tool and the format only decided how long it took.

### Worked example: the same attack, priced per format

The hybrid run that found `Summer2026!` took seconds because raw MD5 is fast. The block works out what the same candidates would cost against one account in each format, from the speeds this lesson measured. It counts what each mask symbol stands for with hashcat's own `--stdout`, so no number in the sum is typed in by hand.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/pw
# Count the characters each mask symbol stands for: hashcat prints every candidate of a one-symbol mask (-a 3) with --stdout
for m in '?d' '?s'; do printf '%s %s\n' "$m" "$(hashcat --stdout -a 3 "$m" | wc -l)"; done
# Work out the size of the second hybrid run, then how long it takes against ONE account at each speed this lesson measured
awk -v w="$(wc -l < /usr/share/john/password.lst)" -v d="$(hashcat --stdout -a 3 '?d' | wc -l)" -v s="$(hashcat --stdout -a 3 '?s' | wc -l)" -v md5="$(grep -o '[0-9.]* [kMG]H' md5-speed.txt)" -v r1="$(grep -o '[0-9.]*c/s' run-md5crypt.log)" -v r2="$(grep -o '[0-9.]*c/s' run-sha512crypt.log)" -v r3="$(grep -o '[0-9.]*c/s' run-yescrypt.log)" -v r4="$(grep -o '[0-9.]*c/s' run-bcrypt.log)" -f - <<'EOF'
# seconds to seconds, minutes, hours, days or years, whichever reads best
function span(sec) { if (sec < 120) return sprintf("%.1f seconds", sec); if (sec < 3600) return sprintf("%.0f minutes", sec / 60); if (sec < 172800) return sprintf("%.1f hours", sec / 3600); if (sec < 63072000) return sprintf("%.0f days", sec / 86400); return sprintf("%.1f years", sec / 31557600) }
BEGIN {
  n = w * d * d * d * d * s
  printf "candidates: %d words x %d^4 x %d = %d\n", w, d, s, n
  split(md5, a, " "); m = a[1] * (a[2] == "GH" ? 1e9 : (a[2] == "MH" ? 1e6 : 1e3))
  printf "%-12s %14.0f per second  %s\n", "raw MD5", m, span(n / m)
  printf "%-12s %14.0f per second  %s\n", "md5crypt", r1 + 0, span(n / r1)
  printf "%-12s %14.0f per second  %s\n", "sha512crypt", r2 + 0, span(n / r2)
  printf "%-12s %14.0f per second  %s\n", "yescrypt", r3 + 0, span(n / r3)
  printf "%-12s %14.0f per second  %s\n", "bcrypt", r4 + 0, span(n / r4)
}
EOF
```

```text
?d 10
?s 33
candidates: 3559 words x 10^4 x 33 = 1174470000
raw MD5          1199200000 per second  1.0 seconds
md5crypt             147750 per second  2.2 hours
sha512crypt            4215 per second  3 days
yescrypt                529 per second  26 days
bcrypt                  407 per second  33 days
```

The same 1,174,470,000 candidates take about a second against raw MD5, a couple of hours against md5crypt, days against sha512crypt and weeks against yescrypt and bcrypt, for one account. That's the whole value of the format: it doesn't make `Summer2026!` a good password, it makes each guess cost more. Against a thousand accounts with different salts, multiply by a thousand. Against a password near the top of the list, the format buys almost nothing: `sunshine` fell to yescrypt in the plain list run.

Read the limits. These are CPU speeds from one machine, John's `crypt` path isn't the fastest code there is for those formats, and the bcrypt speed is for cost 10. Take away the order of the rows, not the numbers.

### Check your understanding

4. The rules made 156,846 candidates and recovered nothing new. Why didn't they find `Monkey123`, and what did?
5. Why did three words in `context.txt` do what 3,559 list words couldn't?
6. A colleague says, "Our hashes are bcrypt, so password strength doesn't matter." Answer with this lesson's results.

## The fix and the proof

### The problem

There are two fixes, and they protect different things. Which passwords people may choose decides whether a guess ever matches. How they're stored decides what each guess costs. And a fix you haven't tested is a hope, so the proof is to run the same attacks again and show that they fail.

### Screening against the attack

The libpwquality tools you installed include `pwscore`, which checks a password against the system's quality settings, including a dictionary check. Its manual says a password that passes its checks should withstand dictionary attacks. Test that against what you just saw.

A blocklist is a list of passwords a system refuses to accept; NIST's guidance compares the whole password against it, not parts of it. A **password screen** is the check a system runs on a new password before storing it: against a blocklist and any other rules, refusing what fails. The screen in the next block builds its blocklist from exactly the candidates this lesson's John attacks make, adds a check for a list word or organization word with only digits and symbols added at the end (the derivatives NIST names), and refuses anything shorter than 15 characters, NIST's minimum for a password that is the only factor.

### Worked example: pwscore, then a screen built from the attack

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/pw
# Score each lab password with pwscore, which applies your system's password-quality settings (it reads the password on standard input)
while IFS= read -r p; do printf '%-26s %s\n' "$p" "$(printf '%s\n' "$p" | pwscore 2>&1 | tr '\n' ' ')"; done < lab-passwords.txt
# Write screen.sh: it rejects a password that this lesson's attacks would try, and says why
cat > screen.sh <<'EOF'
# usage: bash screen.sh PASSWORD-FILE   (one password per line; prints OK or REJECT and the reason)
# 1. every candidate John's list and rules make, plus this organization's words through the same rules
john --wordlist=/usr/share/john/password.lst --rules --stdout 2>/dev/null > blocklist.txt
john --wordlist=context.txt --rules --stdout 2>/dev/null >> blocklist.txt
# 2. the list's words and the organization's words in lower case, for the check on added endings
grep -v '^#!comment' /usr/share/john/password.lst | cat - context.txt | tr 'A-Z' 'a-z' | sort -u > basewords.txt
while IFS= read -r p; do
  low=$(printf '%s' "$p" | tr 'A-Z' 'a-z')
  # the password with any digits and symbols at its end taken off
  base=$(printf '%s' "$low" | sed -E 's/[0-9[:punct:]]+$//')
  if grep -qxF -- "$p" blocklist.txt; then echo "REJECT $p (a list-and-rules candidate)"
  elif [ -n "$base" ] && [ "$base" != "$low" ] && grep -qxF -- "$base" basewords.txt; then echo "REJECT $p (the word $base with digits or symbols added)"
  elif [ ${#p} -lt 15 ]; then echo "REJECT $p (shorter than 15 characters)"
  else echo "OK     $p"; fi
done < "$1"
EOF
# Screen the five lab passwords
bash screen.sh lab-passwords.txt
# Count the lines of the blocklist screen.sh built
wc -l < blocklist.txt
# Compare the passwords the attacks recovered with the ones screen.sh rejects: diff prints nothing when the lists are the same
{ john --show lab-md5crypt.txt | grep -F ':' | cut -d: -f2; hashcat -m 0 --potfile-path=hashcat.pot --show lab-raw-md5.hash | cut -d: -f2; } | sort -u > recovered.txt
# Write the rejected passwords to their own list, sorted the same way
bash screen.sh lab-passwords.txt | awk '$1 == "REJECT" { print $2 }' | sort > rejected.txt
# Compare the two lists and count them
diff recovered.txt rejected.txt && echo "same: $(wc -l < recovered.txt) recovered, $(wc -l < rejected.txt) rejected"
```

```text
sunshine                   Password quality check failed:  The password fails the dictionary check - it is based on a dictionary word
Monkey123                  Password quality check failed:  The password fails the dictionary check - it is based on a dictionary word
Summer2026!                71
northstar                  Password quality check failed:  The password fails the dictionary check - it is based on a dictionary word
plum-kettle-orbit-lantern  100
REJECT sunshine (a list-and-rules candidate)
REJECT Monkey123 (the word monkey with digits or symbols added)
REJECT Summer2026! (the word summer with digits or symbols added)
REJECT northstar (a list-and-rules candidate)
OK     plum-kettle-orbit-lantern
156993
same: 4 recovered, 4 rejected
```

`pwscore` rejected three, and accepted `Summer2026!` with a score of 71: the password the hybrid attack found in seconds. Its dictionary check didn't treat a common word with a year and a symbol added as a dictionary word. The screen rejected the four that fell, each for a reason you can read, and accepted the passphrase. Its blocklist has 156,993 lines, and the last line is the point: the passwords the attacks recovered and the passwords the screen rejects are the same four.

### Storage cost you can measure

The **cost parameter** is the setting that makes a slow hash slower: rounds for sha512crypt, a logarithm for bcrypt and yescrypt. It's stored in the hash itself, which is how a login knows how to check it, and why an old hash keeps its old cost until its password is next changed. NIST's guidance says the cost should be as high as practical without hurting the login's performance. "Practical" is something you measure.

### Worked example: three costs for yescrypt

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/pw
# Make five yescrypt hashes at cost 5, 7 and 9, and print the CPU time per hash (bash's time, %3U: user CPU seconds) and the start of one hash at that cost
for r in 5 7 9; do t=$( { TIMEFORMAT=%3U; time (for i in 1 2 3 4 5; do printf 'x' | mkpasswd -s -m yescrypt -R $r > /dev/null; done); } 2>&1 ); printf 'cost %s  %4s ms per hash  %s\n' $r $(awk -v t=$t 'BEGIN { printf "%.0f", t * 1000 / 5 }') "$(printf 'x' | mkpasswd -s -m yescrypt -R $r | cut -c1-7)"; done
# Show the start of the u1 line of the lab's yescrypt file: the cost mkpasswd used when none was given
head -n 1 lab-yescrypt.txt | cut -c1-10
# Show what the pam_unix manual says about setting the cost on the line the first block printed
MANWIDTH=100 man -P cat pam_unix 2>/dev/null | grep -A 3 '^ *rounds=n'
```

```text
cost 5     8 ms per hash  $y$j9T$
cost 7    33 ms per hash  $y$jBT$
cost 9   131 ms per hash  $y$jDT$
u1:$y$j9T$
       rounds=n
           Set the optional number of rounds of the SHA256, SHA512, blowfish, gost-yescrypt, and
           yescrypt password hashing algorithms to n.
```

On this machine one yescrypt hash took about 8 ms of CPU time at cost 5, 33 ms at cost 7 and 131 ms at cost 9: each step of 2 multiplied the time by about four. The block measures CPU time, not the clock, so a busy machine doesn't skew it. The prefix changes with the cost, `j9T`, `jBT`, `jDT`, and the lab file's `j9T` shows that `mkpasswd` used cost 5 when none was given. A login hashes once per attempt; an attacker hashes once per guess. Raising the cost from 5 to 9 makes the yescrypt row of the earlier table about 16 times longer. On a real system the place to set it is the `pam_unix` line the first block printed, with the `rounds=` option the manual describes. That's a change for the system's owner, made on a test machine first, and this lesson doesn't make it.

### Worked example: attack the accepted passwords

Now the proof. The block screens four new candidates, hashes the two the screen accepts five ways with the same `mkhashes.sh`, and runs every attack of this lesson again: John's list, the list with rules and the organization's words on the md5crypt copies, and hashcat's list and both hybrid runs on raw MD5. It uses the fast formats on purpose. Whether a password is among an attack's candidates doesn't depend on the format, only the time does, so the fastest format gives the answer soonest. Those fast copies are test files; the accepted passwords would be stored as yescrypt.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/pw
# Write four new candidate passwords and screen them
printf '%s\n' 'Northstar2027#' violet-anchor-ferry-quartz 'k7#Rq2' ember-walnut-signal-cobalt > new-passwords.txt; bash screen.sh new-passwords.txt
# Keep the ones screen.sh accepted, and hash them five ways into files whose names start with new-
bash screen.sh new-passwords.txt | awk '$1 == "OK" { print $2 }' > accepted.txt; bash mkhashes.sh accepted.txt new
# Run this lesson's John attacks again on the new md5crypt file: the list, the list with rules, the organization's words with rules
john --wordlist=/usr/share/john/password.lst new-md5crypt.txt > proof-1.log 2>&1; john --wordlist=/usr/share/john/password.lst --rules new-md5crypt.txt > proof-2.log 2>&1; john --wordlist=context.txt --rules new-md5crypt.txt > proof-3.log 2>&1
# Keep only the hash column of the new raw MD5 file
cut -d: -f2 new-raw-md5.txt > new-raw-md5.hash
# Run this lesson's three hashcat attacks again on it: the list, then the two hybrid runs
for m in '' '?d?d?d' '?d?d?d?d?s'; do if [ -z "$m" ]; then hashcat -m 0 -a 0 --potfile-path=hashcat.pot --quiet new-raw-md5.hash /usr/share/john/password.lst; else hashcat -m 0 -a 6 -j c --potfile-path=hashcat.pot --quiet new-raw-md5.hash /usr/share/john/password.lst "$m"; fi; done
# Count what the attacks recovered from the new hashes: John's last line, then hashcat's recovered lines
john --show new-md5crypt.txt | tail -n 1; echo "hashcat recovered: $(hashcat -m 0 --potfile-path=hashcat.pot --show new-raw-md5.hash | wc -l)"
# Count the lines of hashcat's help that name yescrypt: 0 means this hashcat can't attack the hashes your system makes
hashcat --help | grep -c -i yescrypt || true
```

```text
REJECT Northstar2027# (the word northstar with digits or symbols added)
OK     violet-anchor-ferry-quartz
REJECT k7#Rq2 (shorter than 15 characters)
OK     ember-walnut-signal-cobalt
0 password hashes cracked, 2 left
hashcat recovered: 0
0
```

Two candidates were rejected, one for adding a year and a symbol to the organization's name and one for being six characters long. Against the two accepted, every attack recovered nothing. The last line is the other half: this version of hashcat has no yescrypt mode at all, so of the two tools only John's slower `crypt` path can try guesses against the format your own system uses.

Read what the proof proves, and no more. It shows that these attacks, with this list, these rules and these three words, don't recover the accepted passwords. It doesn't show they can't be guessed: a bigger list, other rules or a longer mask will reach more passwords, and four words an attacker could guess aren't four unrelated words. A screen is only as good as the candidate lists it's built from. Build it from a breached-password list as well, as [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2) did, and keep the organization's words up to date.

### Check your understanding

7. `pwscore` scored `Summer2026!` at 71. What did this lesson's attacks show about that score, and what did the screen add?
8. Why does the proof attack md5crypt and raw MD5 copies when the passwords would be stored as yescrypt?
9. Raising yescrypt's cost from 5 to 9 made each hash many times slower. Whose cost goes up, and what doesn't change at all?

## Common mistakes

**Running these tools on hashes that aren't yours.** A copied `/etc/shadow` or database dump is people's passwords. Without written authority for that purpose, cracking it is the offense, wherever it runs. In an authorized test, the rules of engagement say which files, which accounts and what happens to anything recovered.

**Trusting a quality score as a screen.** `pwscore` passed a password a hybrid attack found in seconds. Test your checker against the attacks you care about, and screen against a list built from them.

**Taking the timing table as a promise.** It's one machine, one list and CPU speeds. Another attacker has other hardware and other candidates. Use it for the ratios.

**Raising the cost without measuring.** Every login pays it too. Measure the time per hash on the real login system under load, then pick the highest it can carry.

**Forgetting the pot files.** John won't try a hash it has already recovered, so a second run that finds nothing may only mean `~/.john/john.pot` already has it: check with `--show`. Both pot files hold every recovered password in plain text. In a real test they're sensitive evidence, to be protected and destroyed as the rules of engagement say; here they hold your lab's made-up passwords.

## Try it

**Part 1: Your own context**

Purpose: see how a screen changes when you add a word an attacker would use about you.

Do: pick one word about you or your organization that you'd never want in a password, such as a team, a street or a city. The block uses `mesa`. Before you run it, write down which of the three candidates you expect the screen to reject, and why. Then run it with your word in place of `mesa`.

**Linux**

```bash
# Stand in the lesson folder
cd ~/m22lab/pw
# Add a word of your own context to the organization's list (the course used mesa, a city name)
echo mesa >> context.txt
# Screen three candidates built on it (screen.sh rebuilds its blocklist from context.txt every time it runs)
printf '%s\n' mesa1 'Mesa2026!' mesa-tumbleweed-copper-lantern > mine.txt; bash screen.sh mine.txt
```

```text
REJECT mesa1 (a list-and-rules candidate)
REJECT Mesa2026! (the word mesa with digits or symbols added)
OK     mesa-tumbleweed-copper-lantern
```

Expected: the word with `1` added is rejected as a list-and-rules candidate, the word with a year and a symbol as a word with digits or symbols added, and the four-word passphrase is accepted even though it starts with your word. Why does the screen accept it, and is that right?

**Part 2: Price a change before you make it**

Purpose: use measured numbers to predict, without a block.

Do: from the table in the second section and the three yescrypt costs you measured, work out how long the hybrid run would take against one account stored as yescrypt at cost 9. Then work out how much CPU time 1,000 logins a minute would spend hashing at cost 9.

Expected: two numbers with their working, each from your own measurements. Compare your method with the course's under Check your answers.

**Part 3: Write the finding**

Purpose: turn the lesson into what a test report says.

Do: write one finding in the fields of [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5)'s report for a system that stores raw MD5 and accepts `Summer2026!`: a title, the evidence, the impact, and the two fixes, each with how you'd prove it.

Expected: one finding whose evidence comes from this lesson's blocks, and two fixes, each proved by an attack that fails.

## Summary

- A hash format is method, settings, salt and hash; its prefix (`$1$`, `$6$`, `$2b$`, `$y$`) tells you which.
- The same list recovered the same password from all five formats: the candidates decide what falls; the format and its cost decide how long it takes.
- Mangling rules, hybrid masks and three words about the target recovered four of five made-up passwords; only four unrelated words survived.
- `pwscore` passed a word-plus-year password that a hybrid attack found in seconds; a screen built from the attacks' own candidates rejected exactly the four that fell.
- yescrypt's cost is measurable: each step of 2 cost about four times the time here. Set it as high as the login system can carry.
- Prove a fix by attacking again, and say what the proof covers: these candidates, not every guess.

### Key terms

- **Hash format:** The layout of a stored password hash, with its method, settings, salt and hash, readable by a login or a cracking tool.
- **Mangling rule:** An instruction that turns one list word into another candidate, such as a capital first letter or an added digit.
- **Hybrid attack:** An attack that joins every list word to every string a mask stands for.
- **Password screen:** The check run on a new password before it's stored, against a blocklist and other rules, refusing what fails.
- **Cost parameter:** The setting stored in a slow hash that sets how much work each check takes.

## Check your answers

1. **The prefix `$y$` names the method, and `j9T` holds its settings.** Each run gets a new random salt, so the same password gives a different hash; that's the salt working.
2. **The list decided: `sunshine` is on it, and none of the others are.** The format decided only how long each run took.
3. **The seconds include each tool's start-up and different code.** Compare speeds instead: hashcat's raw MD5 benchmark against John's `c/s` for each format.
4. **No default rule makes the first letter a capital and adds three digits.** The hybrid run with `-j c` and `?d?d?d` did, on raw MD5.
5. **`northstar` isn't on the list, so no rule could turn a list word into it.** The context words put it among the candidates, and the rules then made its variants.
6. **bcrypt only raises the price of each guess.** `sunshine` fell to the plain list from the bcrypt file in about half a minute; the hybrid run would take weeks per account, but a password on the list falls at once.
7. **It passed, yet a hybrid attack found it in seconds on raw MD5.** The screen rejects a list word with digits or symbols added at the end, so it refused it.
8. **Whether a password is among the candidates doesn't depend on the format.** The fast copies give the same answer in seconds; the time is the only thing the format changes.
9. **The attacker's, per guess, and the login's, once per attempt.** It changes nothing about which guesses match: a listed password still falls on the first try.

**Try it answers.**

1. The course's run printed `REJECT mesa1 (a list-and-rules candidate)`, `REJECT Mesa2026! (the word mesa with digits or symbols added)` and `OK     mesa-tumbleweed-copper-lantern`. **The passphrase is accepted because the blocklist compares the whole password and the ending check looks only at the end; a word at the start of four isn't on either list. That's right for this screen, since the phrase isn't among these attacks' candidates. Whether it's a good password depends on how the other three words were chosen.**
2. **Hybrid at cost 9: the yescrypt time from the table times the ratio of your cost-9 and cost-5 times (about 16 on the course's machine). Logins: 1,000 times your cost-9 time per hash; at about 131 ms that is about 131 seconds of CPU every minute, more than a whole core doing nothing but hashing.** Your numbers will differ; check the working.
3. **For example: title "Passwords stored as unsalted MD5 and accepted without screening"; evidence: the file's format, the estimate of about a second for the hybrid run and the hybrid recovery of `Summer2026!`; impact: anyone with a copy recovers common-pattern passwords in seconds and can log in with them; fixes: rehash to yescrypt at a measured cost at each user's next login, proved by the prefix in the stored hashes and the time per hash, and screen new passwords against a blocklist built from the list, the rules and the organization's words, proved by running the same attacks against accepted passwords and recovering none.**

## Sources and further reading

Sources and facts checked as of December 6, 2026.

- Openwall, John the Ripper 1.9.0 documentation as installed by Ubuntu's `john` package in `/usr/share/doc/john`: `OPTIONS` (`--wordlist`, `--rules`, `--stdout`, `--show`, `--format`, and `--format=crypt` for hashes the system's `crypt` supports), `RULES` and `README.Debian`; the rule set `[List.Rules:Wordlist]` in `/etc/john/john.conf`; the list `/usr/share/john/password.lst` and its comment lines.
- hashcat 6.2.6, `hashcat --help`: hash modes 0, 500, 1800 and 3200, attack modes 0, 3 and 6, `-j`, `-b`, `--potfile-path`, `--show` and `--stdout`. Ubuntu's package data (`apt-cache depends hashcat`) for the OpenCL runtime it needs.
- NIST SP 800-63B-4, [Digital Identity Guidelines: Authentication and Authenticator Management](https://pages.nist.gov/800-63-4/sp800-63b.html), section 3.1.1.2: the 15-character minimum for a password that is the only factor, the blocklist with context-specific words and their derivatives, whole-password comparison, salts and the cost factor (read December 21, 2026).
- [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3) and [Credential attacks](../12_Threats_attacks_and_threat_modeling/12-02_credential-attacks.md) (Lesson 12.2) of this course.
- WSL2 Ubuntu 24.04, read on December 6, 2026: the manual pages of `mkpasswd` (`-s`, `-m`, `-R`), `crypt(5)`, `pwscore`, `pwquality.conf(5)`, `pam_unix(8)` (`yescrypt`, `rounds=n`), `md5sum`, `cut` (`-d`, `-f`, `-c`), `wc` (`-l`), `sort` (`-u`), `tr`, `diff`, `date` (`%s`, `%N`), `head` (`-n`), `tee`, `grep` (`-q`, `-x`, `-F`, `-o`, `-c`, `-A`, `-v`), `sed` (`-E`), `awk` (`-v`, `-f`) and `hashcat` (`-m`, `-a`).

---

Previous: [Reading a module's source](22-12_reading-a-modules-source.md) (Lesson 22.12)

[Module 22 overview](00_Module_overview.md)

Next: [Auditing Linux for escalation paths](22-14_auditing-linux-for-escalation-paths.md) (Lesson 22.14)
