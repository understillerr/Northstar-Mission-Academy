# Lesson 12.2: Credential attacks

Module 12: Threats, attacks and threat modeling · about 100 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In late November 2023, a Russian state group that Microsoft calls Midnight Blizzard ran a password spray against Microsoft itself. Microsoft says the group aimed the spray at a limited number of accounts, made only a few attempts to avoid detection, and sent them through residential proxies (home internet connections that relay an attacker's traffic so it looks like ordinary users). It got into one account: a legacy, non-production test tenant account that didn't have multi-factor authentication. From there the group found an old test OAuth application, the kind of OAuth client you met in [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5), that had elevated access to Microsoft's corporate environment, and used it to reach a very small percentage of corporate mailboxes, including senior leadership's. Microsoft detected the attack on January 12, 2024 and disclosed it on January 19.

A year earlier, in September 2022, an attacker who had most likely bought an Uber contractor's password on the dark web (Uber said malware on the contractor's personal device had exposed it) sent the contractor push approval request after push approval request. The contractor eventually accepted one, and the attacker was inside Uber's network.

Neither attack broke any cryptography. The first guessed; the second wore a person down. Stolen and guessed credentials are one of the most common ways in, although Verizon's 2026 Data Breach Investigations Report says exploited software vulnerabilities have now overtaken them as the top entry point. This lesson shows the main ways attackers get past a login, what each looks like in your logs, and what stops it.

This lesson explains attack techniques so you can recognize and stop them. Its hands-on parts use only supplied logs, written for this lesson, and scripts you run yourself. Whatever you practice later, use only your own lab or supplied data, never a system you don't own; authorization is taught in [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1).

## Before you start

This lesson builds on these:

- Authentication factors, MFA, TOTP, passkeys, phishing resistance and credential stuffing (trying pairs leaked from one breach against other services), from [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2).
- Account recovery, the process for restoring access when a user loses a credential, from [Authentication, authorization and accounting](../10_Identity_and_access/10-01_aaa.md) (Lesson 10.1).
- Offline attacks and dictionary attacks against stolen hashes, from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3). This lesson is about the online side: guessing against a live login.
- Reading `auth.log` with `grep` and `awk`, from [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5).
- `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) (install it with `sudo apt install jq` if you skipped that lesson; `jq --version` tells you whether it's there).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1) in November 2026.

## What you'll be able to do

- Distinguish brute force, password spraying and credential stuffing by their pattern in authentication logs.
- Find each pattern in an `auth.log` with `grep`, `awk`, `sort` and `uniq`.
- Explain how a breached-password check works without sending the password anywhere.
- Explain MFA fatigue and recovery abuse, and detect both in sign-in records with `jq`.
- Choose the controls that stop each attack: rate limiting, breached-password checks, number matching, phishing-resistant MFA and hardened recovery.

## Guessing, spraying and credential stuffing

### The problem

A login page answers one question for anyone who asks: is this the right password? Attackers ask it many times. If they ask too fast about one account, a lockout stops them. So they change the shape of their guessing: spread across many accounts, slow down, use passwords that real people already chose elsewhere, and come from many addresses. Each shape needs a different detection.

### Three shapes of online guessing

A **brute-force attack** tries many passwords against one account. It's the oldest shape and the easiest to see: one username, a burst of failures, often from one source. Account lockout was built for it.

**Password spraying** tries one or a few common passwords against many accounts. If an organization has 2,000 users, the attacker tries `Winter2026!` once against each. No single account sees more than one failure, so lockout never triggers, and in a large organization a few people will have chosen exactly that password. Midnight Blizzard's attack on Microsoft was a spray.

Credential stuffing, which you met in [Passwords, MFA and passkeys](../10_Identity_and_access/10-02_authentication.md) (Lesson 10.2), uses real username and password pairs leaked from other breaches. Its hit rate is far higher than guessing because it relies on password reuse. Attackers usually spread the attempts across many IP addresses, often residential proxies, so each source makes only one or two attempts.

**Account lockout** blocks further login attempts on an account after a set number of failures, for a time or until an administrator unlocks it. It stops brute force but has two weaknesses: it does nothing against spraying, and an attacker can deliberately lock out real users, which is a denial of service. NIST SP 800-63B Revision 4 (final, July 2025) requires rate limiting: the verifier SHALL limit consecutive failed attempts with one authenticator on one account to no more than 100, and then disables that authenticator. Below that cap, NIST lists extra techniques that MAY be used so attackers can't easily lock real users out, such as a bot-detection challenge (for example a CAPTCHA, a puzzle that's easy for people and hard for scripts) or a wait after each failure that grows as the account nears its limit.

### What stops guessing

- **Phishing-resistant MFA,** such as passkeys, makes a correct password insufficient. In the Microsoft incident, the account that fell had no MFA.
- **Breached-password checks** reject passwords that already appear in breach data, which removes the passwords both spraying and stuffing depend on. NIST's Revision 4 requires checking new passwords against a blocklist of commonly used, expected or compromised values.
- **Rate limiting and smarter lockout** slow brute force without handing attackers a way to lock out staff.
- **Detection by pattern**: one user and many failures, one source and many users, or many sources with one attempt each and an occasional success.
- **Retiring legacy logins** such as old mail protocols that can't do MFA, and test accounts nobody owns.

The picture shows the three shapes as they appear in the log the worked example below analyzes.

![Three shapes of online guessing from the lesson's auth log. Brute force: one source, 203.0.113.50, tries one account, dana, 8 times. Spraying: one source, 198.51.100.23, tries 7 accounts once each. Credential stuffing: 6 sources in 192.0.2.0/24 try 6 accounts once each with real leaked pairs, and one succeeds for jlee.](assets/12-02-guessing-shapes.svg)

### Worked example: three patterns in one auth log

Northstar's portal server allows SSH with passwords for a few research accounts (a choice its IT lead now regrets). Here is part of its `auth.log` from Monday morning. Module 12's samples follow one made-up attack: a guessed or reused password, push prompts, and in the end ransomware on a file server. It's a practice case of its own, not the portal break-in of Module 16, although some dates and names are the same. The log is made up for this lesson, in the real `sshd` format you met in [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5).

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m12lab/credential-attacks && cd ~/m12lab/credential-attacks
# Write auth.log: made-up SSH log lines (sample data)
cat > auth.log <<'EOF'
Nov  3 08:58:12 portal sshd[2101]: Accepted publickey for jdoe from 10.20.30.15 port 50412 ssh2: ED25519 SHA256:lab-key-1
Nov  3 09:01:03 portal sshd[2117]: Failed password for dana from 203.0.113.50 port 41022 ssh2
Nov  3 09:01:05 portal sshd[2117]: Failed password for dana from 203.0.113.50 port 41022 ssh2
Nov  3 09:01:08 portal sshd[2117]: Failed password for dana from 203.0.113.50 port 41022 ssh2
Nov  3 09:01:11 portal sshd[2121]: Failed password for dana from 203.0.113.50 port 41030 ssh2
Nov  3 09:01:13 portal sshd[2121]: Failed password for dana from 203.0.113.50 port 41030 ssh2
Nov  3 09:01:16 portal sshd[2121]: Failed password for dana from 203.0.113.50 port 41030 ssh2
Nov  3 09:01:19 portal sshd[2125]: Failed password for dana from 203.0.113.50 port 41038 ssh2
Nov  3 09:01:21 portal sshd[2125]: Failed password for dana from 203.0.113.50 port 41038 ssh2
Nov  3 09:20:02 portal sshd[2140]: Failed password for jlee from 198.51.100.23 port 52001 ssh2
Nov  3 09:20:04 portal sshd[2141]: Failed password for pwalsh from 198.51.100.23 port 52003 ssh2
Nov  3 09:20:06 portal sshd[2142]: Failed password for mchen from 198.51.100.23 port 52005 ssh2
Nov  3 09:20:08 portal sshd[2143]: Failed password for invalid user admin from 198.51.100.23 port 52007 ssh2
Nov  3 09:20:10 portal sshd[2144]: Failed password for jdoe from 198.51.100.23 port 52009 ssh2
Nov  3 09:20:12 portal sshd[2145]: Failed password for dana from 198.51.100.23 port 52011 ssh2
Nov  3 09:20:14 portal sshd[2146]: Failed password for invalid user backup from 198.51.100.23 port 52013 ssh2
Nov  3 09:31:40 portal sshd[2160]: Failed password for pwalsh from 192.0.2.14 port 60110 ssh2
Nov  3 09:33:02 portal sshd[2163]: Failed password for invalid user k.ito from 192.0.2.31 port 61204 ssh2
Nov  3 09:34:51 portal sshd[2167]: Failed password for mchen from 192.0.2.58 port 59133 ssh2
Nov  3 09:36:17 portal sshd[2170]: Failed password for invalid user r.diaz from 192.0.2.66 port 50877 ssh2
Nov  3 09:37:45 portal sshd[2174]: Accepted password for jlee from 192.0.2.77 port 49320 ssh2
Nov  3 09:39:20 portal sshd[2178]: Failed password for dana from 192.0.2.90 port 57711 ssh2
Nov  3 10:02:33 portal sshd[2201]: Accepted publickey for dana from 10.20.30.22 port 50990 ssh2: ED25519 SHA256:lab-key-2
EOF
```

**Step 1: failures per source.** The IP address is the fourth field from the end of each line, so `awk` prints `$(NF-3)`:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Count failed logins per source IP: keep failures, print the IP field (4th from the end), count with uniq -c, biggest first
grep 'Failed password' auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
```

```text
      8 203.0.113.50
      7 198.51.100.23
      1 192.0.2.90
      1 192.0.2.66
      1 192.0.2.58
      1 192.0.2.31
      1 192.0.2.14
```

How the pipeline works: `awk` splits each line into fields at spaces, and `NF` is the number of fields in the line, so `$NF` is the last field (`ssh2`), `$(NF-1)` the port number, `$(NF-2)` the word `port`, and `$(NF-3)` the IP address. Counting from the end matters because the start of the line varies: an unknown user adds the words `invalid user`, which shifts every field counted from the front. `uniq -c` collapses identical neighboring lines into one and puts a count in front, which is why `sort` must come first to bring identical addresses together. The final `sort -rn` sorts by that count as a number (`-n`), largest first (`-r`).

Two sources stand out by volume. But volume alone can't tell brute force from spraying.

**Step 2: how many different users each source tried.** The username is the sixth field from the end, `$(NF-5)`, which works for both "for Dana (`dana`)" and "for invalid user admin":

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# For each IP: number of failures and number of distinct users tried (awk arrays), most failures first
grep 'Failed password' auth.log | awk '{ip=$(NF-3); user=$(NF-5); n[ip]++; if (!seen[ip" "user]++) u[ip]++} END {for (ip in n) printf "%-15s failures=%-2d distinct_users=%d\n", ip, n[ip], u[ip]}' | sort -k2 -t= -rn
```

```text
203.0.113.50    failures=8  distinct_users=1
198.51.100.23   failures=7  distinct_users=7
192.0.2.90      failures=1  distinct_users=1
192.0.2.66      failures=1  distinct_users=1
192.0.2.58      failures=1  distinct_users=1
192.0.2.31      failures=1  distinct_users=1
192.0.2.14      failures=1  distinct_users=1
```

How the `awk` program works: `ip=$(NF-3); user=$(NF-5)` saves two fields in variables. `n[ip]++` uses an associative array, a table indexed by any string (here the IP address), and adds 1 to that address's count; a new entry starts at 0. `seen[ip" "user]` is indexed by the address and the username joined with a space, and `!seen[...]++` is true only the first time a pair appears, because the value is still 0 (false) when it's tested and is increased afterward. So `u[ip]++` counts each different user once per address. The `END {...}` block runs after the last line: `for (ip in n)` visits every address in the array, in no fixed order, and `printf` prints in columns, where `%-15s` is a string left-aligned and padded to 15 characters and `%d` a whole number. Because the loop has no order, the final `sort -k2 -t= -rn` splits each output line at its `=` signs (`-t=`) and sorts on the second piece, which starts with the failure count, as a number, largest first.

- `203.0.113.50`: 8 failures, 1 user, all within 18 seconds. **Brute force** against Dana.
- `198.51.100.23`: 7 failures, 7 users, one each, two seconds apart. **Password spraying.** It even tried `admin` and `backup`, which don't exist: sprayers work from guessed username lists.
- The five `192.0.2.x` sources each made one attempt. Per source, they look harmless.

**Step 3: group by network and count successes.** Stuffing hides by spreading across addresses, so zoom out to the /24 network and include the accepted logins:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# For each /24 network: attempts, distinct IPs, distinct users and successful logins
grep -E 'Failed password|Accepted password' auth.log | awk '{split($(NF-3),o,"."); net=o[1]"."o[2]"."o[3]".0/24"; ip=$(NF-3); user=$(NF-5); t[net]++; if(!si[net" "ip]++) ips[net]++; if(!su[net" "user]++) us[net]++; if($0 ~ /Accepted/) ok[net]++} END {for (n in t) printf "%-16s attempts=%d ips=%d users=%d successes=%d\n", n, t[n], ips[n], us[n], ok[n]+0}' | sort
```

```text
192.0.2.0/24     attempts=6 ips=6 users=6 successes=1
198.51.100.0/24  attempts=7 ips=1 users=7 successes=0
203.0.113.0/24   attempts=8 ips=1 users=1 successes=0
```

New pieces in this program: `split($(NF-3),o,".")` cuts the IP address at each dot and stores the four octets in the array `o`, as `o[1]` to `o[4]`; joining the first three with `.0/24` gives the address's /24 network. `$0` is the whole line, and `$0 ~ /Accepted/` is true when the line contains `Accepted`. `ok[n]+0` prints 0 for a network with no successes instead of an empty value.

The `192.0.2.0/24` line is the dangerous one: six addresses, six different usernames, one attempt each over eight minutes, and **one success**, for Jordan Lee (`jlee`) at 09:37:45. That's the shape of credential stuffing: real pairs, so few attempts are needed, and one hit. Two of the usernames (`k.ito`, `r.diaz`) aren't Northstar accounts at all, which fits a list leaked from somewhere else.

What to do: treat Jordan's password as compromised, reset it, end Jordan's sessions, check what that SSH session did, and turn off password logins for SSH so keys are required. The brute force and the spray failed, but they tell you Dana's and everyone's accounts are being targeted.

Be careful with one shortcut in this sample. Grouping by /24 worked here only because the made-up stuffing addresses were all written in one documentation range. Real stuffing usually comes through residential proxies (home internet connections, often on infected or rented devices, that relay the attacker's traffic), so its sources are spread across many unrelated networks and providers, and a /24 grouping would show nothing. Don't learn "stuffing comes from one /24" as a rule. The signals that hold at scale are organization-wide: many different usernames failing at a low, steady rate; a high share of usernames that don't exist; and a success from a source that never tried before, on its first attempt.

Part 2 of Try it gives you a log where the /24 view fails. Real attackers also use far more sources than this sample, and a SIEM (security information and event management system: the central tool that collects logs from many systems and runs searches and alerts over them; Module 14 covers it) runs these groupings for you.

### Worked example: a breached-password check that keeps the password private

To stop stuffing and spraying, Northstar wants to reject any new password that appears in breach data. But sending users' passwords to an outside service would be a disaster of its own. The free Have I Been Pwned "Pwned Passwords" range service solves this with **k-anonymity**: the client hashes the password with SHA-1 and sends only the first five hexadecimal characters. The service returns every breached hash suffix that starts with those five characters, hundreds or, as the live check below shows, nearly two thousand, and the client looks for its own suffix locally. The service never learns which password, or even which full hash, was checked.

The range responses below are short files written for this lesson in the service's real `SUFFIX:COUNT` format, so the example works offline and its output doesn't change. The hashing and matching are real. The step after the example asks the real service.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Write a sample breach range file: hash suffixes and counts for SHA-1 prefix F1DF7
cat > range-F1DF7.txt <<'EOF'
1A2B0C99E1F4D3A7B6C5D4E3F2A1B0C9D8E:3
1A9D60CD46A2E09691E504C4E09A4DA9A7A:1873
1B04F7E2C3D9A8B7C6D5E4F3A2B1C0D9E8F:12
EOF
# Write a second sample range file for prefix A8728
printf '0018A45C4D1DEF81644B54AB7F969B88D65:4\nFF09B1C2D3E4F5A6B7C8D9E0F1A2B3C4D5E:2\n' > range-A8728.txt
# Write checkpw.sh: hashes a password with SHA-1 and looks its suffix up in the matching range file (k-anonymity)
cat > checkpw.sh <<'EOF'
#!/bin/bash
# Breached-password check using the k-anonymity range format (teaching copy).
# Usage: ./checkpw.sh 'candidate password'   (reads range-<PREFIX>.txt)
hash=$(printf '%s' "$1" | sha1sum | awk '{print toupper($1)}')
prefix=${hash:0:5}; suffix=${hash:5}
echo "prefix sent to the service: $prefix"
if [ ! -f "range-$prefix.txt" ]; then echo "no range file for $prefix (the service would return one)"; exit 2; fi
if line=$(grep "^$suffix:" "range-$prefix.txt"); then
  echo "FOUND in breach data, seen ${line#*:} times: reject this password"; exit 1
fi
echo "not found in this range: allowed by this check"
EOF
# Make the script executable
chmod +x checkpw.sh
# Check a common password and show the exit status
./checkpw.sh 'Summer2026!'; echo "exit=$?"
# Check a long random one and show the exit status
./checkpw.sh 'k8#Tq-violet-Rivet-31'; echo "exit=$?"
```

```text
prefix sent to the service: F1DF7
FOUND in breach data, seen 1873 times: reject this password
exit=1
prefix sent to the service: A8728
not found in this range: allowed by this check
exit=0
```

- `Summer2026!` hashes to `F1DF71A9D60CD46A...`. Only `F1DF7` would leave the machine. The suffix is in the range, so the password is rejected. The count of 1,873 is made up, but seasonal passwords like this really are common in breach data, which is exactly why sprayers try them.
- The long passphrase's prefix `A8728` comes back with a range that doesn't contain its suffix, so it passes this check. Passing one check doesn't make a password strong; it only removes known-bad ones.
- The script uses exit codes 1 (found) and 0 (allowed), so a password-change system could call it and act on the result.

How the script works: `printf '%s' "$1"` prints the first argument exactly, with no newline after it (`echo` would add one, and the newline would change the hash). `sha1sum` prints the SHA-1 digest in lowercase hexadecimal followed by a `-`, so `awk '{print toupper($1)}'` keeps the first field and turns it into uppercase, the form the service uses. `${hash:0:5}` is Bash substring expansion, 5 characters starting at position 0; `${hash:5}` is everything from position 5 on, the 35-character suffix. `[ ! -f file ]` is true when the file doesn't exist. `if line=$(grep ...)` saves grep's output in `line` and takes the branch when grep found a match (exit status 0). `${line#*:}` removes everything up to and including the first `:`, leaving the count. The script prints "prefix sent to the service" but sends nothing; it only reads local files. In a real system this check runs inside the password-change service, before a new password is accepted.

**Ask the real service.** If you have internet access, send the same five characters to the real range endpoint. It needs no account or API key, and it sends only the prefix, never the password or its full hash. The service ends its lines Windows-style, so `tr -d '\r'` strips the extra character before the file is saved:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Fetch the real range for prefix F1DF7 (-s silent, give up after 20 s), strip carriage returns, save it
curl -s --max-time 20 https://api.pwnedpasswords.com/range/F1DF7 | tr -d '\r' > range-F1DF7-live.txt
# If the file is not empty (-s), the download worked:
if [ -s range-F1DF7-live.txt ]; then
  # Report how many suffixes came back
  awk 'END { print (NR > 1000 ? "more than 1,000 suffixes" : NR " suffixes") }' range-F1DF7-live.txt
  # Count lines that are not 35 hex digits, a colon and a number (grep -c -v)
  echo "lines not in SUFFIX:COUNT form: $(grep -cvE '^[0-9A-F]{35}:[0-9]+$' range-F1DF7-live.txt)"
  # Say whether Summer2026!'s suffix is in the real data (grep -q: just the exit status)
  if grep -q '^1A9D60CD46A2E09691E504C4E09A4DA9A7A:' range-F1DF7-live.txt; then echo "Summer2026! is in the real breach data"; else echo "Summer2026! is not in this range"; fi
else
  # Otherwise say there was no response
  echo "no response: check your internet connection, or keep using the files above"
fi
```

```text
more than 1,000 suffixes
lines not in SUFFIX:COUNT form: 0
Summer2026! is in the real breach data
```

In the block, `curl -s` hides the progress meter and `--max-time 20` gives up after 20 seconds. `tr -d '\r'` deletes the carriage-return characters. `[ -s file ]` is true when the file exists and isn't empty. The `awk` program does nothing per line; in `END` it uses `NR`, the number of lines read, in a condition of the form `test ? a : b`, which gives `a` when the test is true and `b` otherwise. `grep -cvE` counts (`-c`) the lines that do NOT match (`-v`) the extended regular expression (`-E`): 35 hexadecimal characters, a colon and a number. Production clients can also send the request header `Add-Padding: true`; the service then adds dummy lines with a count of 0 so responses are similar sizes, and the client ignores those lines. This block doesn't send it.

The real range uses the same `SUFFIX:COUNT` format as the lesson's files, with no line in any other form. On November 19, 2026 it held 1,976 suffixes. The number grows as breaches are added, which is why the block prints only whether it's above 1,000. And `Summer2026!` really is there: its line read `1A9D60CD46A2E09691E504C4E09A4DA9A7A:150`, so it had been seen 150 times in breach data, not the made-up 1,873. Counts, and even whether a password is found, change as breaches are added, which is why the worked example uses fixed files. The whole range stays in `range-F1DF7-live.txt` if you want to read it. If the block prints `no response`, you're offline, and the fixed files above are your route.

### Check your understanding

1. A log shows 400 failed logins in one hour, each for a different username, all from one IP address, about two per account across the day. Which attack is this, and why won't a five-failure lockout stop it?
2. Explain to a colleague why each credential stuffing attempt is far more likely to work than each password spraying attempt.
3. In the breached-password check, what exactly does the outside service learn, and why can't it tell which password was checked?

## MFA fatigue and recovery abuse

### The problem

Once a password is stolen, MFA is the next wall. Attackers have found two ways around it that need no technical exploit at all: annoy the user into approving, or convince the help desk to replace the user's MFA with the attacker's. Both turn the people who run MFA into the bypass.

### MFA fatigue

A push prompt is a notification that an authenticator app on the user's phone shows when someone signs in with their password; the user taps Approve or Deny. An **MFA fatigue attack** (also called push bombing) is sending a user repeated MFA push prompts, using their already-stolen password, until they approve one out of confusion, annoyance or a belief that it will make the prompts stop. It often comes late at night, sometimes with a message or call claiming to be IT. The Uber intrusion in September 2022 worked this way: Uber said the contractor received multiple approval requests and eventually accepted one.

The defenses change what a push asks of the user:

- **Number matching** shows a number on the login screen that the user must type into the authenticator app before approving. Someone who isn't at a login screen has no number to type, so a stray prompt can't be approved by reflex. Microsoft made number matching mandatory for Microsoft Authenticator push notifications on May 8, 2023.
- **Phishing-resistant MFA** (passkeys, security keys) has no prompt to approve from a distance at all.
- **Limits and alerts:** cap prompts per time window, and treat several refused prompts followed by an approval as an incident.
- **A report button in the prompt** ("this wasn't me") that alerts the security team and blocks the session.

### Recovery abuse

Account recovery has to exist, because people lose phones. **Recovery abuse** is getting an account's credentials or MFA reset through the recovery process by pretending to be the account's owner. The most common route is a phone call to the help desk, as you saw in the previous lesson's third report. CISA and the FBI's advisory on the group known as Scattered Spider describes exactly this: actors posing as employees to convince IT help desks to reset passwords and move the employee's MFA to a device the actors control, alongside push bombing and **SIM swapping**. SIM swapping is convincing a mobile carrier to move a victim's phone number to a SIM the attacker controls, so text-message codes and calls go to the attacker.

Recovery is often the weakest point of an account because it's designed to work for someone who has lost their credentials. The fixes make recovery prove identity as strongly as login does:

- Verify callers through something the attacker can't easily have: a callback to the number in the HR record, a video check against the ID photo, or the manager confirming in person.
- Require a second approver for resets on privileged accounts.
- After any MFA reset, alert the user through their other channels, flag the account for review, and limit what it can do for a period.
- Avoid SMS as a recovery or MFA channel where you can, because SIM swapping defeats it.

### Worked example: finding push bombing and a risky reset with jq

Northstar exports its identity provider's MFA events as JSON. The records below are made up for this lesson, with fields named after the kind your identity provider records. Save them and query them with `jq`.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Write signins.json: made-up sign-in and MFA events (sample data)
cat > signins.json <<'EOF'
[
{"time":"2026-11-03T22:41:05Z","user":"jlee","event":"push_denied","ip":"192.0.2.77"},
{"time":"2026-11-03T22:42:40Z","user":"jlee","event":"push_timeout","ip":"192.0.2.77"},
{"time":"2026-11-03T22:44:12Z","user":"jlee","event":"push_denied","ip":"192.0.2.77"},
{"time":"2026-11-03T22:46:30Z","user":"jlee","event":"push_denied","ip":"192.0.2.77"},
{"time":"2026-11-03T22:48:02Z","user":"jlee","event":"push_timeout","ip":"192.0.2.77"},
{"time":"2026-11-03T22:50:19Z","user":"jlee","event":"push_denied","ip":"192.0.2.77"},
{"time":"2026-11-03T22:53:44Z","user":"jlee","event":"push_approved","ip":"192.0.2.77"},
{"time":"2026-11-04T08:15:10Z","user":"pwalsh","event":"push_denied","ip":"10.20.30.41"},
{"time":"2026-11-04T08:15:52Z","user":"pwalsh","event":"push_approved","ip":"10.20.30.41"},
{"time":"2026-11-04T14:05:00Z","user":"mchen","event":"helpdesk_mfa_reset","ip":"10.20.30.9","agent":"helpdesk2"},
{"time":"2026-11-04T14:09:27Z","user":"mchen","event":"method_added","method":"authenticator_app","ip":"203.0.113.80"},
{"time":"2026-11-04T14:11:03Z","user":"mchen","event":"signin","ip":"203.0.113.80"},
{"time":"2026-11-04T15:30:00Z","user":"dana","event":"method_added","method":"passkey","ip":"10.20.30.22"}
]
EOF
# MFA fatigue hunt: per user, count refused and approved push prompts and print users with 3 or more refusals followed by an approval
jq -r 'map(select(.event|startswith("push"))) | group_by(.user)[] | {user: .[0].user, refused: map(select(.event!="push_approved"))|length, approved: map(select(.event=="push_approved"))|length, first: .[0].time, last: .[-1].time} | select(.refused>=3 and .approved>0) | "\(.user): \(.refused) refused prompts then approved, \(.first) to \(.last)"' signins.json
```

```text
jlee: 6 refused prompts then approved, 2026-11-03T22:41:05Z to 2026-11-03T22:53:44Z
```

Read the filter left to right; each `|` passes the result on, as in the shell:

- `map(select(.event|startswith("push")))` keeps only records whose `event` starts with `push`. `select(test)` keeps its input only when the test is true, and `map(f)` applies `f` to every item of an array.
- `group_by(.user)` sorts the records by user and returns an array of arrays, one per user, keeping each user's records in their original order; the `[]` after it sends each group on separately.
- `{user: .[0].user, ...}` builds a new object for each group. `.[0]` is the group's first record and `.[-1]` its last, which is why the input must be in time order. `map(select(...))|length` counts the records that pass a test.
- `select(.refused>=3 and .approved>0)` keeps only users with at least three refused prompts and at least one approval.
- The final string uses interpolation: `\(.user)` inserts a value into the text, and `jq -r` prints the string raw, without quotes.

So the filter counts refused prompts (denied or timed out) and approvals, and reports users with at least three refusals and an approval. A timeout isn't a deliberate no; the filter counts it because an unanswered prompt in a burst like this is part of the bombing. Jordan refused or ignored six prompts (four denials, two timeouts) over about nine minutes at night, then approved the seventh, 12 minutes after the first. The source, `192.0.2.77`, is the same address that logged in to SSH with Jordan's password that morning in the first worked example. Stuffing gave the attacker the password; fatigue gave them the second factor. Pat Walsh's (`pwalsh`) single accidental denial followed by an approval in the office isn't reported, because the threshold is three.

Now the help-desk path: an MFA reset, followed soon by a new method registered from somewhere new.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Help desk reset hunt: print any MFA method added within 30 minutes (1800 s) after a help desk MFA reset
jq -r 'group_by(.user)[] | (map(select(.event=="helpdesk_mfa_reset"))[0]) as $r | select($r != null) | map(select(.event=="method_added")) | map(select(((.time|fromdateiso8601) - ($r.time|fromdateiso8601)) | . >= 0 and . < 1800))[] | "\(.user): MFA reset by \($r.agent) at \($r.time); \(.method) added at \(.time) from \(.ip)"' signins.json
```

```text
mchen: MFA reset by helpdesk2 at 2026-11-04T14:05:00Z; authenticator_app added at 2026-11-04T14:09:27Z from 203.0.113.80
```

For each user with a help-desk reset, the filter keeps any new MFA method added within 30 minutes (1,800 seconds) after it.

Piece by piece:

- `group_by(.user)[]` sends each user's records on as one array, as before.
- `(map(select(.event=="helpdesk_mfa_reset"))[0]) as $r` finds that user's first reset and saves it in the variable `$r` without changing what flows on; a user with no reset gets `null`, and `select($r != null)` drops that user.
- The next `map(select(...))` keeps the `method_added` records, and the one after keeps those whose time minus the reset time is from 0 up to, but not including, 1,800 seconds.
- `fromdateiso8601` turns a timestamp such as `2026-11-04T14:05:00Z` into seconds since 1970, so two times can be subtracted.
- The final `[]` sends each matching record on to the output string.

Only each user's first reset is checked, a shortcut a real detection rule shouldn't take.

Mei Chen's (`mchen`) MFA was reset at 14:05, and four and a half minutes later a new authenticator app was registered from an outside address, followed by a sign-in from the same address. Mei is the scientist who left Northstar in Mission 10; even if she were still employed, a reset followed by registration from an unfamiliar address calls for a check with the real person. Dana's new passkey, added from the office with no reset before it, isn't reported.

Response: disable the account's sessions and new method, confirm with Mei (or her former manager) through a known channel, and review which help-desk agent handled the call and what identity check was done. The finding is about the process, not the agent. And because Mei has left Northstar, her account should already have been disabled at the leaver step from [Identity lifecycle and workload identities](../10_Identity_and_access/10-08_identity-lifecycle.md) (Lesson 10.8): disable it now, and find out why it was still active and why the help desk reset MFA for a leaver.

### Check your understanding

4. Jordan gets a push prompt with number matching while asleep at home. Why can't they approve it by accident, even half awake?
5. An attacker has a user's password, and the user's account is protected by text-message codes. Name two ways in this lesson the attacker could get past the second factor without touching the user's phone.
6. A colleague wants to alert on any MFA approval from a new IP address. Explain why "several refused prompts, then an approval" is the stronger signal.

## Common mistakes

**Counting failures per source only.** That catches brute force and misses spraying and stuffing, which spread across accounts or addresses. Group by source, by user and by network, and watch for the rare success.

**Using hard lockout as the main defense.** It doesn't touch spraying, and attackers can use it to lock out everyone. Prefer phishing-resistant MFA, breached-password checks and rate limiting that slows guessing.

**Treating MFA as a single yes.** Push without number matching, SMS and typed codes can each be bypassed. Know which kind you have, and move privileged accounts to phishing-resistant MFA first.

**Hardening login and forgetting recovery.** A help desk that resets MFA for a convincing caller undoes every login control. Recovery needs identity checks as strong as login and alerts after every reset.

**Leaving forgotten accounts outside the rules.** Test, legacy and service accounts without MFA are exactly what sprays find. Inventory them, give them owners, and remove or protect them.

## Try it

This exercise takes about 40 minutes. Work in `~/m12lab/credential-attacks` for every part. Parts 1, 3, 4 and 5 reuse files from the worked examples: `auth.log` (first worked example), `checkpw.sh` and the two `range-*.txt` files (second), and `signins.json` (third). Check they're there with `ls`; if one is missing, re-run the first block of the worked example that makes it. Parts 2 and 7 write their own new supplied files. Every command runs as your ordinary user; nothing needs `sudo` except installing `jq` if you skipped [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) (see Before you start). Write your answers down as you go, because Part 7 builds on Part 2.

**Part 1: Which account is the target?**

Purpose: Add the per-account view to the per-source view from Step 1.

Do: Count failed attempts per username instead of per source:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Count failed logins per targeted user (the field 6th from the end), most first
grep 'Failed password' auth.log | awk '{print $(NF-5)}' | sort | uniq -c | sort -rn
```

Expected: One line per username, a count in front, largest first. Which account was targeted most, and by how many of the three attack patterns?

If it differs: If `invalid` or `user` shows up as a name, the field number is wrong: check you typed `$(NF-5)`. If `grep` says `No such file`, you're in the wrong folder or `auth.log` is missing: re-run the first block of the first worked example.

**Part 2: Stuffing that the /24 view misses**

Purpose: Practice the warning after Step 3. Real stuffing is spread over many networks, so you need signals that hold across the whole organization.

Do: Write a second made-up log from a later night and run Step 3's grouping on it (the command is Step 3's, with the new file name):

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Write auth-stuffing.log: a second made-up SSH log (sample data)
cat > auth-stuffing.log <<'EOF'
Nov 10 02:14:07 portal sshd[3301]: Failed password for jdoe from 192.0.2.140 port 51522 ssh2
Nov 10 02:16:51 portal sshd[3307]: Failed password for invalid user x.user17 from 198.51.100.61 port 40118 ssh2
Nov 10 02:19:30 portal sshd[3312]: Failed password for pwalsh from 203.0.113.9 port 61007 ssh2
Nov 10 02:23:12 portal sshd[3320]: Failed password for invalid user y.user42 from 192.0.2.201 port 53340 ssh2
Nov 10 02:25:48 portal sshd[3326]: Failed password for mchen from 198.51.100.174 port 47791 ssh2
Nov 10 02:29:05 portal sshd[3331]: Failed password for invalid user z.user08 from 203.0.113.122 port 58260 ssh2
Nov 10 02:31:40 portal sshd[3337]: Accepted password for dana from 198.51.100.233 port 44102 ssh2
EOF
# Per /24 network: attempts, distinct IPs, distinct users and successes in the new log
grep -E 'Failed password|Accepted password' auth-stuffing.log | awk '{split($(NF-3),o,"."); net=o[1]"."o[2]"."o[3]".0/24"; ip=$(NF-3); user=$(NF-5); t[net]++; if(!si[net" "ip]++) ips[net]++; if(!su[net" "user]++) us[net]++; if($0 ~ /Accepted/) ok[net]++} END {for (n in t) printf "%-16s attempts=%d ips=%d users=%d successes=%d\n", n, t[n], ips[n], us[n], ok[n]+0}' | sort
```

```text
192.0.2.0/24     attempts=2 ips=2 users=2 successes=0
198.51.100.0/24  attempts=3 ips=3 users=3 successes=1
203.0.113.0/24   attempts=2 ips=2 users=2 successes=0
```

Then run four checks that don't depend on networks: attempts per source, how many attempts named a user that doesn't exist, which login succeeded, and how many lines in the file come from the address that succeeded:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Count attempts per source IP, most first
grep -E 'Failed password|Accepted password' auth-stuffing.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn
# Count attempts on user names that don't exist
grep -c 'invalid user' auth-stuffing.log
# Show the successful logins
grep 'Accepted password' auth-stuffing.log
# Count the lines from one source IP
grep -c 'from 198.51.100.233 ' auth-stuffing.log
```

```text
      1 203.0.113.9
      1 203.0.113.122
      1 198.51.100.61
      1 198.51.100.233
      1 198.51.100.174
      1 192.0.2.201
      1 192.0.2.140
3
Nov 10 02:31:40 portal sshd[3337]: Accepted password for dana from 198.51.100.233 port 44102 ssh2
1
```

Expected: Does any /24 stand out by volume the way the first log's did? Using the four checks, write down what still tells you this is stuffing, and which account you'd treat as compromised.

If it differs: If the grouping prints the first log's counts (attempts=8 and so on), the command still reads `auth.log`: check it names `auth-stuffing.log`. If `grep -c` prints `0` for everything, the heredoc wasn't saved: run the first block again and check `cat auth-stuffing.log` shows seven lines.

**Part 3: Tune the fatigue threshold**

Purpose: See what a lower threshold does to the number of alerts.

Do: Run the push-bombing query again with `.refused>=1` in place of `.refused>=3`; nothing else changes:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# The MFA fatigue hunt with the threshold lowered to 1 refusal
jq -r 'map(select(.event|startswith("push"))) | group_by(.user)[] | {user: .[0].user, refused: map(select(.event!="push_approved"))|length, approved: map(select(.event=="push_approved"))|length, first: .[0].time, last: .[-1].time} | select(.refused>=1 and .approved>0) | "\(.user): \(.refused) refused prompts then approved, \(.first) to \(.last)"' signins.json
```

Expected: Jordan's line as before, plus one new line. What new line appears, and what does it tell you about choosing a threshold?

If it differs: `jq: command not found` means jq isn't installed: see Before you start. A `jq: error` usually means a quote was lost in copying: copy the whole line again. If you see only `jlee`'s line, check the command says `>=1`.

**Part 4: Tune the reset window**

Purpose: See how the time window decides what a rule catches.

Do: Run the reset query with a three-minute window, `180` seconds instead of `1800`:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# The help desk reset hunt with the window shortened to 3 minutes (180 s)
jq -r 'group_by(.user)[] | (map(select(.event=="helpdesk_mfa_reset"))[0]) as $r | select($r != null) | map(select(.event=="method_added")) | map(select(((.time|fromdateiso8601) - ($r.time|fromdateiso8601)) | . >= 0 and . < 180))[] | "\(.user): MFA reset by \($r.agent) at \($r.time); \(.method) added at \(.time) from \(.ip)"' signins.json
```

Expected: What happens to the Mei finding, and what does that teach about tuning time windows?

If it differs: If the `mchen` line still appears, check the command says `< 180`, not `< 1800`.

**Part 5: Check a password the lesson hasn't used**

Purpose: See how the checker reports a password it can't check, and practice explaining why the check is private.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Check Winter2026! against the sample range files
./checkpw.sh 'Winter2026!'; echo "exit=$?"
```

Expected: What does the script print, which exit code does it return, and why? Then write one sentence explaining to a privacy-worried colleague what left the machine and why this check is safe to run.

If it differs: `Permission denied` means the script lost its execute permission: run `chmod +x checkpw.sh`. `No such file` means it's missing: re-run the first block of the second worked example. If you already did Part 6, a range file for this prefix now exists and the script uses it.

**Part 6: Ask the real service about the same password (optional, needs internet)**

Purpose: Finish the check from Part 5 with a real range, sending only the five-character prefix.

Do: The first line computes the prefix the same way `checkpw.sh` does; `substr($1,1,5)` in `awk` takes 5 characters starting at character 1. The block saves the real range as `range-<prefix>.txt` only if the download isn't empty, then runs the checker:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Compute the password's SHA-1 and keep its first 5 hex digits, uppercased, in p
p=$(printf '%s' 'Winter2026!' | sha1sum | awk '{print toupper(substr($1,1,5))}')
# Show the prefix (only this leaves your machine)
echo "prefix: $p"
# Fetch the real range for that prefix and strip carriage returns
curl -s --max-time 20 "https://api.pwnedpasswords.com/range/$p" | tr -d '\r' > live-range.tmp
# If something came back:
if [ -s live-range.tmp ]; then
  # Save it under the name checkpw.sh looks for
  mv live-range.tmp "range-$p.txt"
  # Check the password against the real range
  ./checkpw.sh 'Winter2026!'; echo "exit=$?"
else
  # Otherwise remove the empty file
  rm -f live-range.tmp
  # and say there was no response
  echo "no response: check your internet connection, or skip this part"
fi
```

```text
prefix: FA8ED
prefix sent to the service: FA8ED
FOUND in breach data, seen 32 times: reject this password
exit=1
```

Expected: The prefix, printed twice (once by `echo`, once by the script), then a FOUND or not-found line and an exit code. The count, and even the result, can change as breaches are added. What should a password-change system do on each exit code: 1, 0 and 2?

If it differs: `no response` means you're offline or the service didn't answer: skip this part, because Part 5 is the offline route. The block never saves an empty range file on purpose: an empty file would make the script say "not found" and allow the password, and a check that failed must never count as a pass.

**Part 7: Make the defender's call**

Purpose: Decide from the logs which finding is an incident, what to do first, and which control would have stopped it.

Do: Save a second batch of made-up sign-in records from the same week as Part 2, then run both detection queries from the worked example on it (only the file name changes):

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/credential-attacks
# Write signins-week2.json: a second week of sign-in events (sample data)
cat > signins-week2.json <<'EOF'
[
{"time":"2026-11-10T23:02:11Z","user":"dana","event":"push_denied","ip":"198.51.100.233"},
{"time":"2026-11-10T23:03:40Z","user":"dana","event":"push_denied","ip":"198.51.100.233"},
{"time":"2026-11-10T23:05:02Z","user":"dana","event":"push_timeout","ip":"198.51.100.233"},
{"time":"2026-11-10T23:06:55Z","user":"dana","event":"push_denied","ip":"198.51.100.233"},
{"time":"2026-11-10T23:08:30Z","user":"dana","event":"push_approved","ip":"198.51.100.233"},
{"time":"2026-11-11T09:12:00Z","user":"jdoe","event":"helpdesk_mfa_reset","ip":"10.20.30.9","agent":"helpdesk1"},
{"time":"2026-11-11T09:20:45Z","user":"jdoe","event":"method_added","method":"passkey","ip":"10.20.30.15"},
{"time":"2026-11-11T13:40:00Z","user":"pwalsh","event":"push_denied","ip":"10.20.30.41"},
{"time":"2026-11-11T13:40:31Z","user":"pwalsh","event":"push_approved","ip":"10.20.30.41"}
]
EOF
# Run the MFA fatigue hunt on week 2
jq -r 'map(select(.event|startswith("push"))) | group_by(.user)[] | {user: .[0].user, refused: map(select(.event!="push_approved"))|length, approved: map(select(.event=="push_approved"))|length, first: .[0].time, last: .[-1].time} | select(.refused>=3 and .approved>0) | "\(.user): \(.refused) refused prompts then approved, \(.first) to \(.last)"' signins-week2.json
# Run the help desk reset hunt on week 2
jq -r 'group_by(.user)[] | (map(select(.event=="helpdesk_mfa_reset"))[0]) as $r | select($r != null) | map(select(.event=="method_added")) | map(select(((.time|fromdateiso8601) - ($r.time|fromdateiso8601)) | . >= 0 and . < 1800))[] | "\(.user): MFA reset by \($r.agent) at \($r.time); \(.method) added at \(.time) from \(.ip)"' signins-week2.json
```

```text
dana: 4 refused prompts then approved, 2026-11-10T23:02:11Z to 2026-11-10T23:08:30Z
jdoe: MFA reset by helpdesk1 at 2026-11-11T09:12:00Z; passkey added at 2026-11-11T09:20:45Z from 10.20.30.15
```

Expected: One line from each query. Using those lines, `auth-stuffing.log` from Part 2 and `auth.log`, answer: (a) Which finding is an incident and which is probably routine? Name the evidence for each. (b) What are your first three actions for the incident? (c) Which control from this lesson would have stopped the SSH password login in Part 2, and which would have stopped the approved push? (d) What do you still do about the other finding before you close it?

If it differs: If a query prints nothing, check the command ends with `signins-week2.json`. If you see Jordan or Mei, you ran it on `signins.json`. If you skipped Part 2, run its first block now: part (a) needs `auth-stuffing.log`.

## Summary

- Brute force hits one account many times; spraying tries a few common passwords across many accounts; credential stuffing replays real leaked pairs from many addresses.
- In logs, group by source, by user and by network: one user and many failures, one source and many users, or many sources with single attempts and a rare success.
- Lockout stops brute force but not spraying, and can be abused; NIST Revision 4 asks for rate limiting (no more than 100 consecutive failures) and breached-password blocklists.
- A k-anonymity check sends only five hex characters of a password's SHA-1 hash, so breach data can be checked without revealing the password.
- MFA fatigue wears users down with prompts; number matching, prompt limits and phishing-resistant MFA stop it.
- Recovery abuse targets the help desk and phone carriers; strong identity checks, second approvers and alerts after resets stop it.

### Key terms

- **Brute-force attack:** Trying many passwords against one account.
- **Password spraying:** Trying one or a few common passwords against many accounts to stay under lockout limits.
- **Account lockout:** Blocking login attempts on an account after a set number of failures.
- **K-anonymity:** Sharing only enough of a value that it matches many possibilities, so the receiver can't tell which one was meant.
- **MFA fatigue attack:** Sending repeated MFA prompts until the user approves one.
- **Number matching:** A push-MFA protection that requires the user to type a number shown on the login screen into the authenticator app.
- **Recovery abuse:** Getting an account's credentials or MFA reset by pretending to be its owner.
- **SIM swapping:** Convincing a mobile carrier to move a victim's phone number to a SIM the attacker controls.

## Check your answers

1. **Password spraying.** Each account sees only one or two failures, so a lockout that triggers at five failures per account never fires. Detection has to group by source (one IP, many users) or by password-failure rate across the whole organization.
2. **Because the pairs are real.** Stuffing replays passwords people actually used, so wherever someone reused a password, the first try succeeds. Spraying has to guess, and only users who happened to pick that common password fall.
3. **Only the first five hexadecimal characters of the password's SHA-1 hash.** Huge numbers of different passwords share any five-character prefix, and the service sends back the whole range of matching suffixes, so it can't tell which one, if any, the client was looking for.
4. **They have no number to type.** Approval requires the number shown on the login screen where the attacker is signing in. Jordan isn't looking at that screen, so they can't complete the approval, and the prompt itself is a warning sign.
5. **SIM swapping** (moving the user's number to the attacker's SIM so codes arrive there) and **recovery abuse** (calling the help desk and getting MFA reset to the attacker's device). Push bombing doesn't apply to text-message codes.
6. **Because it shows refusal followed by giving in, which is the signature of fatigue.** A new IP alone has many innocent causes, such as travel or a new phone network, and would fire constantly. A run of refusals means the user was trying to say no.

**Try it answers.**

1. **Dana, with 10 failures**, and she was hit by all three patterns: eight brute-force attempts, one from the spray and one from the stuffing run. The real run printed `10 dana`, then `2 pwalsh` and `2 mchen`, then single attempts for the rest.
2. **No network stands out by volume, but the organization-wide signals still show stuffing.** From the file as written, each /24 gets only two or three attempts from two or three different addresses, and every address appears once. Three of the seven attempts name users that don't exist at Northstar (`x.user17`, `y.user42`, `z.user08`), which fits a list leaked from somewhere else. The one success is Dana's password login from `198.51.100.233` at 02:31, and that address appears on only one line: it got in on its first and only try. Dana normally signs in with a key from `10.20.30.22` (see `auth.log`), so treat Dana's password as compromised.
3. A second line appears: `pwalsh: 1 refused prompts then approved, 2026-11-04T08:15:10Z to 2026-11-04T08:15:52Z`. That's one prompt denied by mistake in the office, an innocent pattern. A threshold of one would flood analysts with alerts like this; three or more refusals is a much better signal.
4. **The Mei finding disappears**, and the query prints nothing, because the new method was added 4 minutes 27 seconds after the reset. Windows that are too tight miss real attacks; windows that are too wide catch normal re-enrollment. Pick the window from how fast your real users re-enroll.
5. **The script prints the prefix it would send, then says there is no range file for it, and returns exit code 2.** `Winter2026!` hashes to a different prefix from both worked-example passwords, and the lesson only wrote range files for `F1DF7` and `A8728`, so the script stops before matching; the real service would return a range for any prefix. Exit code 2 means "couldn't check", which a password-change system must not treat as "allowed". For the colleague, many answers work. For example: "Only the first five characters of the password's hash leave the machine; that matches a large range of different passwords, and the comparison with our own hash happens on our side."
6. **The prefix is `FA8ED` (the hash of `Winter2026!` starts that way), then the script says FOUND with a count and exit code 1, or not found and exit code 0, depending on the breach data on the day you run it.** A password-change system rejects the password on exit 1 and allows it on exit 0. On exit 2 (no range, for example because the service was unreachable) it must not treat the password as checked: it asks the user to try again later or falls back to a check it can run locally. Only `FA8ED` left your machine.
7. **(a)** Dana's push bombing is the incident: four refused prompts (three denials and a timeout) late at night, then an approval, all from `198.51.100.233`, the address that logged in to SSH with Dana's password in Part 2 on its only attempt. Joe Doe's (`jdoe`) reset is probably routine: the new method is a passkey, registered under nine minutes after the reset from `10.20.30.15`, the office address Joe uses for key logins in `auth.log`.

    **(b)** Reset Dana's password and treat it as compromised; revoke Dana's sessions, including the one the approved push opened, and remove any MFA method added since; then contact Dana through a known channel and review what the SSH session and the sign-in did. Blocking `198.51.100.233` helps briefly, but attackers change addresses.

    **(c)** Turning off password logins for SSH (keys only) stops the Part 2 login whatever the password; a breached-password check would also have helped if Dana's password was in breach data. Number matching would have stopped the push approval, because Dana had no number to type; phishing-resistant MFA such as a passkey removes the push altogether.

    **(d)** Confirm with Joe through a known channel, such as a callback to the number in the HR record, that he asked for the reset and registered the passkey, and record which identity check the help desk did. Close it only after that.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- Microsoft Security Response Center, [Microsoft Actions Following Attack by Nation State Actor Midnight Blizzard](https://www.microsoft.com/en-us/msrc/blog/2024/01/microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard) (January 19, 2024): detection on January 12, 2024, password spray starting late November 2023, a legacy non-production test tenant account, and access to senior leadership and other corporate mailboxes. Microsoft Threat Intelligence, [Midnight Blizzard: Guidance for responders on nation-state attack](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/) (January 25, 2024): the spray targeted "a limited number of accounts" with "a low number of attempts" from "a distributed residential proxy infrastructure"; the account "did not have multifactor authentication (MFA) enabled"; and the actor then used "a legacy test OAuth application" to get access to mailboxes.
- Uber, [Security Update](https://www.uber.com/newsroom/security-update/) (September 16, 2022, updated September 19, 2022): the contractor's password, likely bought on the dark web after malware on a personal device exposed it; repeated two-factor approval requests; and the accepted request.
- CISA and FBI, [Scattered Spider, AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) (November 16, 2023, last revised July 29, 2025 with TTPs from FBI investigations through June 2025; the July 2025 text checked November 19, 2026 in the [FBI-hosted PDF](https://www.ic3.gov/CSA/2025/250729.pdf)): help-desk impersonation to get passwords reset and MFA moved to a device the actors control, push bombing and SIM swapping.
- Microsoft Learn, [How number matching works in MFA push notifications](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-number-match) (as of November 2026): "Number matching is enabled for all Authenticator push notifications." The May 8, 2023 enforcement date comes from Microsoft's [Entra change announcements, March 2023 train](https://techcommunity.microsoft.com/blog/identity/microsoft-entra-change-announcements-%e2%80%93-march-2023-train/2967448) and contemporaneous reporting; the Learn page doesn't give it.
- NIST, [SP 800-63B-4: Authentication and Authenticator Management](https://pages.nist.gov/800-63-4/sp800-63b.html): the verifier SHALL limit consecutive failed attempts on one account to no more than 100, optional techniques (MAY) such as bot-detection challenges and increasing waits, and verifiers SHALL compare new passwords against a blocklist of commonly used, expected or compromised values. Final version, July 31, 2025, per NIST's [publication page](https://csrc.nist.gov/pubs/sp/800/63/b/4/final).
- Have I Been Pwned, [Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords): the free range endpoint `https://api.pwnedpasswords.com/range/{prefix}`, five-character SHA-1 prefix, `SUFFIX:COUNT` response format, "approximately 800 hash suffixes" per range in the docs' wording (the lesson's live check on November 19, 2026 found 1,976), the optional `Add-Padding: true` header that adds zero-count dummy lines, and no API key needed for ranges. Checked November 8, 2026.
- Verizon, [2026 Data Breach Investigations Report](https://www.verizon.com/business/resources/reports/dbir/) (May 2026), and its press release [Vulnerability exploitation top breach entry point, 2026 industry-wide DBIR finds](https://www.verizon.com/about/news/breach-industry-wide-dbir-finds) (May 19, 2026): "Nearly a third (31%)" of breaches start with vulnerability exploitation, which has overtaken stolen credentials as the biggest point of entry.
- MITRE ATT&CK, [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) (including .003 Password Spraying and .004 Credential Stuffing) and [T1621 Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/).

---

Previous: [Social engineering and phishing](12-01_phishing.md) (Lesson 12.1)

[Module 12 overview](00_Module_overview.md)

Next: [Session theft and network interception](12-03_session-theft.md) (Lesson 12.3)
