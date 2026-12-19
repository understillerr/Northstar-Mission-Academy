# Lesson 6.4: Wireless security

Module 6: Network defenses · about 110 minutes · status: published · facts checked 2026-12-02

## Why this matters

Northstar's wired network has a clear edge: to plug into it, you have to get inside the building and find a live wall port. Its Wi-Fi has no such edge. The signal goes through walls and into the parking lot, and anyone sitting there with a laptop can see it, record it and try to join it. NIST's guide to securing wireless networks, SP 800-153, puts it bluntly: an attacker simply needs to be within range of the wireless transmissions, and a directional antenna can stretch that range well beyond what the network was designed for.

That makes Wi-Fi a favorite way in. An attacker can set up a fake access point with Northstar's network name and collect logins, record the staff network's connection handshake and guess its password at home, or knock clients off the air. A staff member can also plug a cheap home router into a lab bench port and quietly give the parking lot a door into the research network.

This lesson teaches how Wi-Fi works as a security boundary, how enterprises control who joins with 802.1X, and how the WPA2 and WPA3 security modes hold up against the attacks you'll actually meet, each paired with its defense.

## Before you start

This lesson builds on earlier ones:

- Availability is one of the three properties security protects, from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1). Jamming attacks it directly.
- Defense in depth and least privilege, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- VLANs keep networks apart on the same switches, from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3).
- A rogue DHCP server hands out false settings, from [DHCP, ICMP and NTP](../05_Core_network_services/05-02_dhcp-icmp-ntp.md) (Lesson 5.2). A rogue access point is the same idea one layer down.
- Reading captures with `tshark`, display filters and `-T fields`, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6) and [Wireshark and tshark in depth](../04_How_data_moves/04-07_wireshark-depth.md) (Lesson 4.7).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. You don't need Wi-Fi hardware. The Linux blocks use Python's standard library and, in the last section, `tshark` and a 3.6 KB sample capture downloaded from the Wireshark wiki. They need no `sudo` and write only inside the lesson folder, so you don't need a snapshot. The outputs shown here were captured in WSL2 Ubuntu 24.04 in November 2026, and the last section's in December 2026.

## What you'll be able to do

- Explain how a device finds and joins a Wi-Fi network, and why the radio signal sets the network's real boundary.
- Describe the three roles in 802.1X and why a client must validate the authentication server's certificate.
- Compare WPA2-Personal, WPA2-Enterprise, WPA3 and Wi-Fi Enhanced Open, and choose a mode for a given network.
- Match common Wi-Fi attacks (evil twin, deauthentication, offline guessing, KRACK, WPS PIN guessing) to their defenses, and estimate how long offline guessing takes against a given passphrase.
- Read a Wi-Fi capture: radiotap, frame types, BSSID and channel filters, and the four-way handshake, including why a wrong passphrase fails at message 2.

## Wireless networks and radio context

### The problem

A cable delivers frames only to what's plugged into it. A radio delivers them to every receiver in range, including ones you'll never see. On a wireless network, anyone nearby can listen, and anyone nearby can transmit.

### How a device finds and joins a network

Wi-Fi is the family of wireless LAN standards published by the IEEE as 802.11. The device people connect to is an **access point (AP)**, a radio that bridges wireless clients onto the wired network.

Each wireless network has a name, the **service set identifier (SSID)**, such as `Northstar-Staff`. Each AP radio also has its own hardware address, the **basic service set identifier (BSSID)**, which looks like a MAC address. One SSID is usually served by many APs, so a building might have one SSID and forty BSSIDs.

Joining happens in a few steps:

1. **Discovery.** APs announce their networks several times a second in Wi-Fi **beacon** frames that carry the SSID and the security settings. Clients can also ask "is network X here?" with probe requests, which means a laptop can broadcast the names of networks it has joined before.
2. **Authentication and association.** The client and AP exchange a few frames, and **association** registers the client with that AP so it can send traffic through it.
3. **Security handshake.** On a protected network, the client and AP then prove they share a secret and derive fresh encryption keys. You'll see how later in this lesson.

Beacons, probes and association messages are **management frame**s: frames that run the network rather than carry user data. Their protection matters, because a forged management frame can push a client off the network.

### The radio is the boundary

Three facts about radio shape Wi-Fi security:

- **Range isn't a wall.** Wi-Fi uses the 2.4 GHz, 5 GHz and, since Wi-Fi 6E, 6 GHz bands, according to the Wi-Fi Alliance. Lower frequencies generally travel farther and through more walls. The signal ends where the radio fades, not at the property line.
- **Interference and jamming attack availability.** Other devices on the same frequencies can degrade a network by accident. **Jamming** is deliberate transmission to drown out legitimate signals. In the United States, operating a jammer violates federal law, according to the FCC, but that won't stop a determined attacker, so wireless shouldn't be the only path for anything that must stay up.
- **Anyone can add a radio.** A **rogue access point** is an AP connected to an organization's network without approval. NIST SP 800-153 describes attackers deploying APs set up to look like part of the organization's network. The most common rogue in practice is an employee's home router plugged into a desk port for convenience.

NIST's main tool against this is a **wireless intrusion detection and prevention system (WIDPS)**: sensors that listen to the air, keep an inventory of the organization's own APs, and alert on unknown ones, especially unknown APs advertising the organization's SSIDs. Intrusion detection in general has its own lesson later in this module. NIST also warns about devices connected to a wired network and Wi-Fi at once, because someone who reaches one over the air can use it to reach the wired network behind it.

### Worked example: Northstar's site survey

Northstar's IT lead walks the building and grounds with a laptop that lists visible networks, and records what the WIDPS reports. Four findings:

1. **`Northstar-Staff` is visible at the far end of the parking lot.** That isn't a fault, it's physics. The staff network must be safe to attack from the parking lot, because that's where attackers will be. Turning down AP power trims range but never removes it.
2. **`Northstar-Staff` is also broadcast by a BSSID not in the AP inventory, near the loading dock.** The same name from an unknown radio is the mark of a fake access point. This goes straight to the security team: someone may be collecting staff logins.
3. **An SSID named `Linksys-5G` is visible inside Lab B, and the switch shows a new device on a lab bench port.** That's a rogue AP plugged into the wired network. Its own security doesn't matter: it's an unapproved door into the lab network, so it gets removed and the port disabled.
4. **The WIDPS logs short outages on one floor every afternoon.** Check the boring causes first: a new microwave in the break room, a neighbor's network on the same channel. Only if those are ruled out does deliberate interference become the leading hypothesis.

The method is the one you'll use for every wireless finding: compare what's on the air against what you know you deployed, then ask whether each difference is an attack, a policy violation or physics.

### Check your understanding

1. What's the difference between an SSID and a BSSID, and why does the same SSID from an unknown BSSID worry a defender?
2. A colleague plugged a home router with a strong Wi-Fi password into an office wall port. Explain why it's still a problem.
3. Explain to a colleague what it means for the staff network's design that its signal reaches the parking lot.

## Enterprise Wi-Fi and 802.1X

### The problem

The simplest way to protect Wi-Fi is one shared password for everyone. That breaks down quickly in an organization. When someone leaves, you have to change the password on every device. You can't tell from the logs which person connected. And NIST's older guide SP 800-97 (withdrawn at the end of 2025 as technologically outdated; the point still holds) notes that when everyone shares one key for an SSID, every user who knows it can decrypt the other users' traffic. You'll see how in this lesson's WPA2 section. Organizations need each person to log in as themselves.

### How 802.1X works

**IEEE 802.1X** is a standard for port-based access control: a device gets no network access through a port (a switch port, or a Wi-Fi association) until it has authenticated. It's used on wired switches too, but Wi-Fi is where you'll meet it most. It has three roles, defined in RFC 3580 and NIST SP 800-97:

- The **supplicant** is the device asking to join, such as a staff laptop.
- The **authenticator** is the device enforcing access, usually the access point. NIST describes the AP blocking the client's traffic until authentication succeeds.
- The **authentication server** checks the supplicant's credentials and decides whether to allow access. It also delivers the session keys to the AP.

The conversation between the supplicant and the authentication server uses the **Extensible Authentication Protocol (EAP)**, a framework that can carry many different login methods. Between the laptop and the AP, EAP travels inside 802.1X frames over the air. Between the AP and the server, it travels inside **RADIUS** (Remote Authentication Dial-In User Service), the protocol APs and switches use to ask a central server whether to let someone in. The AP never needs to understand the login itself; it acts on the server's accept or reject.

Both methods rely on certificates. For now, a certificate is a signed file that ties a name, such as a server's name, to a public key, and a certificate authority (CA) is the organization whose signature a device trusts to vouch for that tie. Module 9 covers certificates properly.

The two EAP methods you'll see most often:

- **EAP-TLS** uses certificates on both sides: the server proves its identity with a certificate, and so does each client. Microsoft's documentation says certificate-based methods like EAP-TLS generally offer the highest level of security.
- **PEAP** (Protected EAP) builds an encrypted TLS tunnel using the server's certificate, then runs a password login inside it, most often MSCHAPv2 (Microsoft's challenge-response method): the laptop proves it knows the password by answering a challenge built from it, rather than sending the password itself. It's popular because users don't need certificates of their own. It's also falling out of favor on Windows: starting with Windows 11, version 22H2, Credential Guard (a Windows feature that walls off stored credentials) is on by default on eligible Enterprise and Education devices, and it blocks single sign-on for MSCHAPv2-based Wi-Fi, so users must type their password again in every new Windows session. Microsoft recommends moving to certificate-based methods such as EAP-TLS.

The picture shows the three roles with Northstar's devices, the order of the login, and where the certificate check described next stops an evil twin.

![The three 802.1X roles. The staff laptop is the supplicant, the access point is the authenticator and Northstar's RADIUS server is the authentication server. EAP travels from the laptop to the access point over the air and from the access point to the server inside RADIUS. The server presents its certificate first, and the laptop checks it was issued by Northstar's certificate authority for the expected name. Only then does the password login run inside the TLS tunnel. An evil twin's server fails that check, so a laptop that validates refuses it.](assets/06-04-dot1x-roles.svg)

### Why the client must check the server's certificate

Both methods start with the server presenting a certificate. That's the client's only proof that it's talking to Northstar's real authentication server and not an impostor. Microsoft's documentation is direct about the stakes: if the client doesn't validate the server certificate, it can't be sure it's communicating with the correct server, and it may unknowingly connect to a rogue network.

This is the defense against an **evil twin**: a fake access point that copies a real network's SSID to lure clients. With PEAP and certificate validation turned off, a laptop will happily run its user's password login with the attacker's server. That server records the user name and the challenge-response exchange, and Microsoft warns that MSCHAPv2-based Wi-Fi logins are open to the same attacks as an old, weak Windows login protocol, so the attacker can then guess the password offline. With validation turned on, and pinned to Northstar's own certificate authority and server name, the laptop refuses. Microsoft also recommends turning on the setting "Don't prompt user to authorize new servers or trusted certification authorities", which stops users from being asked to trust an unknown server certificate, because users click "Connect" on prompts they don't understand.

### Worked example: a login, and an evil twin

Dana opens her laptop at her desk. Follow her connection through 802.1X with PEAP:

1. Her laptop (the supplicant) associates with a `Northstar-Staff` AP (the authenticator). The AP lets through only 802.1X traffic; everything else is blocked.
2. The AP relays her EAP messages, wrapped in RADIUS, to Northstar's authentication server.
3. The server sends its certificate. Her laptop checks that it was issued by Northstar's certificate authority for the expected server name. It was.
4. Inside the TLS tunnel, she proves her identity with her user name and password. The server checks them against Northstar's directory.
5. The server sends RADIUS accept to the AP, along with key material. The AP opens the port, and her traffic is now encrypted with keys unique to her session.
6. The server logs that Dana's account authenticated, at what time, through which AP. That's the per-person accountability the shared password never gave.

Now the evil twin from the site survey. Dana walks to the loading dock, where the fake `Northstar-Staff` AP is stronger than the real one, and her laptop tries it:

- **If certificate validation is on:** step 3 fails. The fake server can't present a certificate from Northstar's authority for the right name. The laptop stops, and her password never leaves it.
- **If validation is off:** step 3 "passes" because nothing was checked. Her laptop builds a tunnel to the attacker's server and runs her password login through it, handing the attacker her user name and enough of the exchange to guess her password offline.

The same 802.1X design is safe or unsafe depending on one client setting. That's why it belongs in Northstar's device configuration standard, pushed centrally, not left to each user.

### Check your understanding

4. Name the three 802.1X roles and which Northstar device plays each.
5. A colleague turned off PEAP server certificate validation to stop connection errors. Explain how that exposes staff to an evil twin.
6. Give two advantages of 802.1X over one shared password for the staff network.

## WPA2, WPA3 and common Wi-Fi attacks

### The problem

Not every network can use 802.1X. Lab instruments may only support a password, and a guest network can't hand out accounts to every visitor. So you need to know how the other modes work, what attacks they invite and which mode fits which network.

### The modes

**WPA2** and **WPA3** are the Wi-Fi Alliance's security certification programs. Each comes in two kinds:

- **WPA2-Personal** uses a **pre-shared key (PSK)**: one passphrase of 8 to 63 characters that every device on the network knows. From the passphrase and the network name, each device computes a 256-bit **pairwise master key (PMK)**. The client and AP then run the **four-way handshake**, an exchange of four messages in which both prove they hold the same PMK and derive fresh encryption keys for the session.
- **WPA2-Enterprise** replaces the shared passphrase with 802.1X: each user or device authenticates individually, as in the previous section.
- **WPA3-Personal** still uses a passphrase but replaces the PSK handshake with **Simultaneous Authentication of Equals (SAE)**. Cisco's WPA3 deployment guide says SAE protects against offline dictionary attacks by limiting password guesses, and creates a different shared secret for each connection.
- **WPA3-Enterprise** is 802.1X with stricter requirements, plus an optional 192-bit mode for sensitive networks.

WPA3 also requires **Protected Management Frames (PMF)**, standardized as 802.11w, which add an integrity check to key management frames such as deauthentication so clients can tell real ones from forgeries. The Wi-Fi Alliance says PMF is required for WPA3 networks and for all newly certified devices.

Open networks have their own option. **Wi-Fi Enhanced Open** (also called OWE) encrypts an open network's traffic without any password; the Wi-Fi Alliance calls it "unauthenticated data encryption". It stops guests from simply reading each other's traffic out of the air, but nothing proves the AP is genuine, so it doesn't stop an evil twin.

Many networks run WPA3 **transition mode**, which accepts WPA3 clients and older WPA2 clients on the same SSID. Cisco's guide says it should be used only when necessary, because the WPA2 side keeps WPA2's weaknesses. Dragonblood also showed a downgrade: a fake WPA2-only AP with the same SSID can lure WPA3-capable clients into a WPA2 handshake that the attacker then guesses against offline.

The newest radios push this further. The Wi-Fi Alliance now states that "WPA3 is mandatory for Wi-Fi CERTIFIED devices". Cisco's 6 GHz and Wi-Fi 7 migration guide (updated July 22, 2026) says "The 6 GHz band only allows WPA3 or Enhanced Open WLANs", and that transition mode isn't supported there. Wi-Fi 7 keeps the same limit and also requires PMF and beacon protection on the network. So WPA2, and transition mode, now live only on 2.4 and 5 GHz.

### Where the PSK's weakness comes from

The conversion from passphrase to PMK is fixed and public. The hostapd and wpa_supplicant source code, which most Linux Wi-Fi uses, computes it with a standard function named PBKDF2 (from RFC 8018): HMAC-SHA1, the SSID as the salt, 4,096 iterations, and 32 bytes of output. In plain words, PBKDF2 runs a keyed hash function (HMAC-SHA1, a fixed public recipe that scrambles its input into a fixed-size output) over the passphrase again and again, 4,096 times, and keeps 32 bytes (256 bits) of the result. A salt is an extra input that isn't secret but makes the same passphrase produce a different key in a different place; here the salt is the network name. RFC 8018 explains that the iteration count exists to make each guess more expensive. You'll study how these functions work in Module 9; here, just watch what it does.

The first block makes the lesson folder and creates `pmk.py`, a teaching script that computes a WPA2-Personal PMK and times it:

**Linux**

```bash
# Make this lesson's lab folder (-p: no error if it exists) and move into it
mkdir -p ~/m6lab/wireless-security && cd ~/m6lab/wireless-security
# Write pmk.py (up to PY): derive a WPA2 pairwise master key from an SSID and passphrase (PBKDF2, SHA-1, 4096 rounds) and time it
cat > pmk.py <<'PY'
import hashlib, sys, time

ssid = sys.argv[1].encode()
passphrase = sys.argv[2].encode()

start = time.perf_counter()
pmk = hashlib.pbkdf2_hmac('sha1', passphrase, ssid, 4096, 32)
elapsed = time.perf_counter() - start

print('SSID:      ', ssid.decode())
print('PMK:       ', pmk.hex())
print('Time taken: %.4f seconds' % elapsed)
PY
```

What the block does:

- `mkdir -p` makes the folder (and any missing parent folders), and `&&` runs `cd` only if `mkdir` succeeded.
- `cat > pmk.py <<'PY'` starts a here-document: the shell feeds every line up to the closing `PY` to `cat`, and `>` writes them into `pmk.py`. The quotes around `'PY'` stop the shell from changing anything in those lines.
- In the script, `sys.argv[1]` and `sys.argv[2]` are the first and second arguments you type after `pmk.py`, and `.encode()` turns that text into bytes.
- The line that matters is `hashlib.pbkdf2_hmac('sha1', passphrase, ssid, 4096, 32)`: HMAC-SHA1, the passphrase, the SSID as salt, 4,096 iterations and 32 bytes, the WPA2 recipe exactly.
- `time.perf_counter()` reads a precise clock before and after, so `elapsed` is how long that one key took. `pmk.hex()` prints the key in hexadecimal.

Run it three times:

**Linux**

```bash
# Derive the key for the staff network's name and passphrase
python3 pmk.py Northstar-Staff 'northstar1'
# Same passphrase, different network name
python3 pmk.py Northstar-Guest 'northstar1'
# The first one again, to see it come out the same
python3 pmk.py Northstar-Staff 'northstar1'
```

Real output:

```text
SSID:       Northstar-Staff
PMK:        7b36be334c011f01cecf9aac8aaf96db8e1e6c09beeaa32a4d956d59ab8d2cae
Time taken: 0.0025 seconds
SSID:       Northstar-Guest
PMK:        194b8e5a8d0d015d14f706a95f4331bed9d7eb2889be6b83d38658b22bbcd139
Time taken: 0.0025 seconds
SSID:       Northstar-Staff
PMK:        7b36be334c011f01cecf9aac8aaf96db8e1e6c09beeaa32a4d956d59ab8d2cae
Time taken: 0.0026 seconds
```

Line by line:

- The first and third runs give the **same** PMK. The calculation has no secret ingredient beyond the passphrase: anyone who knows the passphrase and the SSID gets the key. That's how one shared passphrase lets users read each other's traffic: a listener who knows the passphrase and records another client's four-way handshake can derive that client's session keys and decrypt its traffic, without sending anything.
- The second run uses the same passphrase with a different SSID and gets a completely different key. The SSID works as a salt, so a list of precomputed keys for one network name is useless against another.
- The time line is the cost of one guess on one CPU core: a few milliseconds. Your times will differ by machine, but the PMKs won't.

### Attacks and their defenses

**Offline guessing.** Someone in range who records a client's four-way handshake gets what they need to test passphrase guesses at home: for each guess, compute the PMK and check whether it reproduces the recorded handshake. The AP never sees a wrong attempt, so lockouts can't help. This is **offline guessing**: testing guesses against captured data rather than a live system. Since 2018 an attacker doesn't even need a client: the author of the hashcat password-guessing tool showed that many APs put a value called the PMKID, computed from the PMK, in the very first handshake message they send, so an attacker can ask the AP alone for something to guess against. The only defenses are a passphrase too long and random to guess, or a mode that doesn't allow it. WPA3's SAE is designed so a recorded exchange doesn't support offline guessing. It isn't flawless: in 2019 Mathy Vanhoef and Eyal Ronen published Dragonblood, which showed early SAE software leaking hints about the password through timing and memory-access patterns (side channels). Software updates fixed those, and a safer way of turning the password into SAE's starting value, hash-to-element (H2E), is mandatory for Wi-Fi 6E and Wi-Fi 7, so keep WPA3 devices patched.

**Evil twin.** A fake AP with a real SSID, covered in the previous section. Defense: 802.1X with strict server certificate validation, and a WIDPS watching for unknown BSSIDs advertising your SSIDs.

**Deauthentication.** A **deauthentication frame** is a management frame that tells a client it has been disconnected. Without PMF, anyone can forge one with the AP's address. Cisco's 802.11w documentation explains that this lets an attacker spoof legitimate devices and knock clients offline, a denial of service. Attackers also use it to force reconnections, so they can record fresh handshakes or push clients toward an evil twin. Defense: PMF, required in WPA3.

**KRACK.** In 2017, researcher Mathy Vanhoef published Key Reinstallation Attacks (**KRACK**), flaws in the WPA2 standard itself that let an attacker in range manipulate the four-way handshake into reinstalling a key already in use (CERT/CC note VU#228519, published October 16, 2017). That could let the attacker decrypt and inject traffic. The attack doesn't reveal the Wi-Fi password, so changing it doesn't help. Defense: patching. Vanhoef's site explains that the main attack targets clients, so patching laptops and phones mattered most; access points needed updates where they act as clients (repeaters) or support fast roaming (802.11r), and both sides must be patched to block every variant.

**WPS PIN guessing.** **Wi-Fi Protected Setup (WPS)** lets a device join by entering an 8-digit PIN printed on the router. CERT/CC note VU#723755 (December 2011) showed that the router's replies reveal whether each half of the PIN is right, and the last digit is a checksum, so an attacker needs at most 11,000 guesses instead of 100 million: 10^4 (10,000) tries for the first four digits, then 10^3 (1,000) for the next three, because the eighth digit is computed from the other seven. A recovered PIN can reveal the Wi-Fi passphrase. Defense: turn WPS off; CERT/CC knew of no practical fix beyond disabling it.

### Worked example: how long would a guess take?

Northstar's lab instruments only support WPA2-Personal. The vendor's suggested passphrase is `northstar1`. How exposed is that?

This block creates `guessrate.py`, which measures the guess rate on one CPU core and turns three passphrase choices into time:

**Linux**

```bash
# Write guessrate.py (up to PY): time 1,000 key derivations, then estimate how long three sizes of password list would take
cat > guessrate.py <<'PY'
import hashlib, time

ssid = b'Northstar-Staff'
start = time.perf_counter()
for i in range(1000):
    hashlib.pbkdf2_hmac('sha1', b'guess%d' % i, ssid, 4096, 32)
elapsed = time.perf_counter() - start
rate = 1000 / elapsed
print('Guesses per second (one CPU core): %.0f' % rate)

for name, count in [('A list of 10 million common passwords', 10_000_000),
                    ('Every 8-character lowercase passphrase', 26 ** 8),
                    ('Every 20-character random passphrase (letters and digits)', 62 ** 20)]:
    years = count / rate / (3600 * 24 * 365)
    print('%s: %.3g guesses, %.3g years' % (name, count, years))
PY
```

The lines that matter:

- The `for i in range(1000)` loop computes 1,000 PMKs for 1,000 different guesses (`guess0`, `guess1` and so on), the same work an attacker does per guess. `rate = 1000 / elapsed` turns that into guesses per second.
- The list holds three guess counts. `10_000_000` is ten million (the underscores are only separators). `26 ** 8` is 26 to the power 8: any of 26 lowercase letters in each of 8 positions. `62 ** 20` is 62 to the power 20: any of 62 characters (26 lowercase letters, 26 uppercase letters and 10 digits) in each of 20 positions.
- `count / rate` is seconds, and dividing by `3600 * 24 * 365`, the seconds in a year, gives years. `%.3g` prints 3 significant figures, so `2.09e+11` means 2.09 x 10^11.

Run it:

**Linux**

```bash
# Run it
python3 guessrate.py
```

Real output:

```text
Guesses per second (one CPU core): 382
A list of 10 million common passwords: 1e+07 guesses, 0.00083 years
Every 8-character lowercase passphrase: 2.09e+11 guesses, 17.3 years
Every 20-character random passphrase (letters and digits): 7.04e+35 guesses, 5.85e+25 years
```

Reason through it, using the numbers from the run shown here (yours will differ with your CPU, but not by enough to change the conclusions):

1. **About 380 guesses a second** on one ordinary core.
2. **A list of 10 million common passwords takes 0.00083 years**, about 7.3 hours. A word plus a digit, like `northstar1`, is exactly what such lists contain. Treat it as already broken.
3. **Every 8-letter lowercase passphrase takes about 17 years on one core.** That sounds safe until you remember attackers don't use one core. With a thousand cores, which anyone can rent, it's under a week. Real attackers go further: they run guessing tools such as hashcat (its mode 22000 handles WPA handshakes and PMKIDs) on graphics cards (GPUs), which test guesses far faster than a CPU core, so treat even that week as optimistic.
4. **A 20-character random passphrase takes about 6 x 10^25 years.** Faster hardware can't close a gap that size.

The decision for Northstar:

- **Staff network:** WPA3-Enterprise (or WPA2-Enterprise where older devices require it) with EAP-TLS (or PEAP only where certificates on every device aren't practical yet) and strict server certificate validation. Every login is personal and logged.
- **Lab instruments:** WPA2-Personal only because the devices allow nothing else, with a 20-plus character random passphrase, WPS off, and their own SSID on a separate VLAN and subnet (10.20.60.0/24) that can reach only the systems the instruments need.
- **Guest network:** Wi-Fi Enhanced Open, or WPA3-Personal (SAE) if you want a passphrase; transition mode only on 2.4 and 5 GHz, and only if visitors' older devices need it. It sits on its own VLAN and subnet (10.20.50.0/24), with access to the internet only.

You'll go deeper into why fast hash functions fall to guessing, and how good password storage avoids it, in [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3).

### Check your understanding

7. A manager suggests account lockout against guessing from a captured WPA2-Personal handshake. Explain why it won't help.
8. After KRACK, a colleague changed the Wi-Fi passphrase. Explain why that didn't help and what did.
9. Using the guess rate from the worked example, roughly how long would one core take to try every 8-digit numeric passphrase (10^8 of them)?

## Wi-Fi in a capture

### The problem

When a client can't join, or the WIDPS flags an unknown radio, the evidence is a capture of the air. This section reads one: a phone joining a WPA2-Personal network.

### Getting a capture of the air

A normal capture on a laptop's Wi-Fi interface records only the laptop's own traffic. To record other devices' frames, the adapter has to be in **monitor mode**: it listens to everything on one channel and stops sending. Cisco Meraki's capture guide calls monitor mode the most important mode for wireless captures and advises locking the capture to the channel of the AP you're studying.

You don't need an adapter here. The Wireshark project's wiki publishes a small capture of a WPA2-Personal link-up, with its network name (`ikeriri-5g`) and passphrase (`wireshark`) given so anyone can decrypt it. The block downloads it, checks its SHA-256 against the copy this lesson was written from, and lists every frame with `tshark` from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6):

**Linux**

```bash
# Go to this lesson's lab folder (-p: no error if it exists)
mkdir -p ~/m6lab/wireless-security && cd ~/m6lab/wireless-security
# Download the Wireshark wiki's sample of a WPA2-Personal link-up (3,606 bytes)
curl -sSL -o linkup.pcap https://wiki.wireshark.org/uploads/0ad8934c433f71607d8dc9c3b7a14718/wpa2linkuppassphraseiswireshark.pcap
# Check it is byte for byte the file this lesson was written from
echo '69d6964b3bc5c14ca7ecbac3fdfd09f291ee3217ec15a9dfc082de5cae329bc8  linkup.pcap' | sha256sum -c
# List every frame, one line each
tshark -r linkup.pcap
```

Real output:

```text
linkup.pcap: OK
    1   0.000000 Cisco_70:18:d0 → Broadcast    802.11 298 Beacon frame, SN=3039, FN=0, Flags=........, BI=102, SSID="ikeriri-5g"
    2  37.245000 Sony_50:73:db → Broadcast    802.11 130 Probe Request, SN=379, FN=0, Flags=........, SSID=Wildcard (Broadcast)
    3  37.247000 Cisco_70:18:d0 → Sony_50:73:db 802.11 292 Probe Response, SN=1748, FN=0, Flags=....R..., BI=102, SSID="ikeriri-5g"
    4  50.744000 Sony_50:73:db → Cisco_70:18:d0 802.11 54 Authentication, SN=482, FN=0, Flags=........
    5  50.744000 Cisco_70:18:d0 → Sony_50:73:db 802.11 54 Authentication, SN=3802, FN=0, Flags=........
    6  50.744000 Sony_50:73:db → Cisco_70:18:d0 802.11 243 Association Request, SN=483, FN=0, Flags=........, SSID="ikeriri-5g"
    7  50.746000 Cisco_70:18:d0 → Sony_50:73:db 802.11 173 Association Response, SN=3803, FN=0, Flags=........
    8  50.746000 Cisco_70:18:d0 → Sony_50:73:db EAPOL 179 Key (Message 1 of 4)
    9  50.789000 Sony_50:73:db → Cisco_70:18:d0 EAPOL 179 Key (Message 2 of 4)
   10  50.798000 Cisco_70:18:d0 → Sony_50:73:db EAPOL 213 Key (Message 3 of 4)
   11  50.798000 Sony_50:73:db → Cisco_70:18:d0 EAPOL 157 Key (Message 4 of 4)
   12  50.799000 Cisco_9c:6a:e4 → Sony_50:73:db 802.11 132 QoS Data, SN=0, FN=0, Flags=.p....F.
   13  50.990000 Sony_50:73:db → Broadcast    802.11 408 QoS Data, SN=0, FN=0, Flags=.p.....T
   14  50.990000 Modacom_94:ea:bc → Sony_50:73:db 802.11 662 QoS Data, SN=1, FN=0, Flags=.p....F.
   15  51.126000 Sony_50:73:db → Broadcast    802.11 102 QoS Data, SN=1, FN=0, Flags=.p.....T
   16  92.162000 Sony_50:73:db → Cisco_70:18:d0 802.11 50 Disassociate, SN=966, FN=0, Flags=........
```

Sixteen frames tell the whole story: a beacon (frame 1), a probe request and response (2 and 3), two Authentication frames and the association (4 to 7), the four-way handshake (8 to 11), four encrypted data frames (12 to 15), and the phone leaving (16). The Authentication frames use Open System, which checks nothing; the real proof is the handshake.

### Radiotap and the three frame types

Each frame starts with a **radiotap header**. Radiotap.org describes it as a de facto standard for passing 802.11 frame information from a driver to programs such as libpcap: the capturing driver adds it, so it describes how this receiver heard the frame. Wireshark shows its fields as "802.11 radio information" (`wlan_radio`).

Next comes the 802.11 header, whose first field, frame control, holds the type and subtype. Meraki's guide names three types: **management** (type 0: beacons, probes, authentication, association, disassociation, deauthentication), **control** (type 1: acknowledgments and requests to send) and **data** (type 2: the frames that carry traffic).

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/wireless-security
# For each frame: radiotap length, channel, frequency (MHz), signal (dBm), then 802.11 type, subtype and Protected flag
tshark -r linkup.pcap -T fields -E header=y -e frame.number -e radiotap.length -e wlan_radio.channel -e wlan_radio.frequency -e wlan_radio.signal_dbm -e wlan.fc.type -e wlan.fc.subtype -e wlan.fc.protected
```

Real output:

```text
frame.number	radiotap.length	wlan_radio.channel	wlan_radio.frequency	wlan_radio.signal_dbm	wlan.fc.type	wlan.fc.subtype	wlan.fc.protected
1	24	36	5180	-44	0	8	False
2	24	36	5180	-50	0	4	False
3	24	36	5180	-44	0	5	False
4	24	36	5180	-64	0	11	False
5	24	36	5180	-44	0	11	False
6	24	36	5180	-64	0	0	False
7	24	36	5180	-44	0	1	False
8	24	36	5180	-44	2	8	False
9	24	36	5180	-52	2	8	False
10	24	36	5180	-44	2	8	False
11	24	36	5180	-52	2	8	False
12	36	36	5180	-42	2	8	True
13	24	36	5180	-64	2	8	True
14	36	36	5180	-40	2	8	True
15	24	36	5180	-56	2	8	True
16	24	36	5180	-50	0	10	False
```

Line by line:

- Every frame was heard on channel 36, 5,180 MHz, in the 5 GHz band.
- Signal is in dBm; closer to zero is stronger. The AP's frames arrived at -40 to -44 dBm and the phone's at -50 to -64, so the capturing radio was probably nearer the AP.
- Frames 12 and 14 have a 36-byte radiotap header instead of 24: the driver recorded extra fields for them. Radiotap's header carries its own length, so tools read it instead of assuming it.
- There are no control frames, not even acknowledgments: the capture's maker left them out, or the card didn't pass them up. What's missing from a sample isn't necessarily missing from the air.
- The handshake travels in data frames, and only 12 to 15 are Protected. The handshake goes out in the clear, before any keys exist, so anyone in range can record it.

### Filtering by network and channel

A Wi-Fi frame can carry up to four addresses, and Wireshark names them by role: `wlan.ta` the transmitter, `wlan.ra` the receiver, `wlan.sa` and `wlan.da` the source and destination, and `wlan.bssid` the AP radio the frame belongs to. Filter on the BSSID to isolate one AP radio, and on `wlan_radio.channel` for one channel:

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/wireless-security
# Management frames (type 0) that belong to this AP's network (its BSSID)
tshark -r linkup.pcap -Y 'wlan.bssid == 50:0f:80:70:18:d0 && wlan.fc.type == 0'
# Count the frames heard on channel 36
tshark -r linkup.pcap -Y 'wlan_radio.channel == 36' | wc -l
```

Real output:

```text
    1   0.000000 Cisco_70:18:d0 → Broadcast    802.11 298 Beacon frame, SN=3039, FN=0, Flags=........, BI=102, SSID="ikeriri-5g"
    3  37.247000 Cisco_70:18:d0 → Sony_50:73:db 802.11 292 Probe Response, SN=1748, FN=0, Flags=....R..., BI=102, SSID="ikeriri-5g"
    4  50.744000 Sony_50:73:db → Cisco_70:18:d0 802.11 54 Authentication, SN=482, FN=0, Flags=........
    5  50.744000 Cisco_70:18:d0 → Sony_50:73:db 802.11 54 Authentication, SN=3802, FN=0, Flags=........
    6  50.744000 Sony_50:73:db → Cisco_70:18:d0 802.11 243 Association Request, SN=483, FN=0, Flags=........, SSID="ikeriri-5g"
    7  50.746000 Cisco_70:18:d0 → Sony_50:73:db 802.11 173 Association Response, SN=3803, FN=0, Flags=........
   16  92.162000 Sony_50:73:db → Cisco_70:18:d0 802.11 50 Disassociate, SN=966, FN=0, Flags=........
16
```

Frame 2 is missing from the first list: a probe request asking every network to answer carries the broadcast address as its BSSID, so it belongs to no AP. All 16 frames were on channel 36. Meraki's guide lists more, such as `wlan.fc.type_subtype == 0x08` for beacons and `0x0C` for deauthentication. For regular wireless work, keep a Wi-Fi profile with channel, signal and BSSID columns, as in [Wireshark and tshark in depth](../04_How_data_moves/04-07_wireshark-depth.md) (Lesson 4.7).

### Worked example: reading the four-way handshake

The handshake travels as **EAPOL** (EAP over LAN) Key messages:

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/wireless-security
# The handshake: message number, replay counter, the Key ACK, Key MIC and Install bits, and the MIC itself
tshark -r linkup.pcap -Y eapol -T fields -E header=y -e frame.number -e wlan_rsna_eapol.keydes.msgnr -e eapol.keydes.replay_counter -e wlan_rsna_eapol.keydes.key_info.key_ack -e wlan_rsna_eapol.keydes.key_info.key_mic -e wlan_rsna_eapol.keydes.key_info.install -e wlan_rsna_eapol.keydes.mic
```

Real output:

```text
frame.number	wlan_rsna_eapol.keydes.msgnr	eapol.keydes.replay_counter	wlan_rsna_eapol.keydes.key_info.key_ack	wlan_rsna_eapol.keydes.key_info.key_mic	wlan_rsna_eapol.keydes.key_info.install	wlan_rsna_eapol.keydes.mic
8	1	1	True	False	False	00000000000000000000000000000000
9	2	1	False	True	False	2f8e7921e572afd75a7c898e625ffb43
10	3	2	True	True	True	e481fe9d4a2e0a53dd1119fb36104330
11	4	2	False	True	False	14ac2c3067058ee2c6fc3f5a7d5a5839
```

Read it in order:

- **Message 1** (AP to phone) has Key ACK set and an all-zero **message integrity code (MIC)**. It carries the AP's random number, the ANonce (a nonce is a number used once), and proves nothing yet.
- **Message 2** (phone to AP) carries the phone's random number, the SNonce, and the first real MIC. The phone has derived the pairwise transient key (PTK) from the PMK, both nonces and both MAC addresses, as the hostapd source code spells out, and signed the message with the PTK's first part, the key confirmation key (KCK). Only a device holding the same PMK, and so the same passphrase, can produce this MIC.
- **Message 3** (AP to phone) has Install set: the AP checked message 2's MIC, signed its own, and tells the phone to install the keys. The replay counter moves from 1 to 2, and message 4 repeats it.
- **Message 4** confirms. From frame 12 on, data frames are Protected.

With the published passphrase, Wireshark can derive the same keys and decrypt the rest, as any listener who knows a WPA2-Personal passphrase could. Wireshark's User's Guide writes the `wpa-pwd` key as passphrase:SSID, and says decryption fails unless all four handshake messages for the session are in the capture:

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/wireless-security
# Decrypt with the passphrase and SSID the publisher gave (wpa-pwd takes passphrase:SSID) and show the protected frames
tshark -r linkup.pcap -o wlan.enable_decryption:TRUE -o 'uat:80211_keys:"wpa-pwd","wireshark:ikeriri-5g"' -Y 'wlan.fc.protected == 1'
```

Real output:

```text
   12  50.799000 192.168.100.3 → 224.0.0.1    IGMPv2 132 Membership Query, general
   13  50.990000      0.0.0.0 → 255.255.255.255 DHCP 408 DHCP Request  - Transaction ID 0x5e51762c
   14  50.990000 192.168.100.254 → 192.168.100.121 DHCP 662 DHCP ACK      - Transaction ID 0x5e51762c
   15  51.126000 Sony_50:73:db → Broadcast    ARP 102 ARP Announcement for 192.168.100.121
```

Inside is ordinary Module 5 traffic: the phone's DHCP request, the DHCP ACK giving it 192.168.100.121, and an ARP announcement for that address.

### When the passphrase is wrong

A client with the wrong passphrase gets as far as message 2. Its MIC comes from the wrong PMK, so the AP's check fails. hostapd, the access point side of that source code, logs "invalid MIC in msg 2/4 of 4-Way Handshake", ignores the message and sends message 1 again; by default it sends message 1 at most four times, then disconnects the client with reason code 15, "4-way handshake timeout". Meraki's guide describes the same pattern: the exchange repeats, then stops. So a failed join shows pairs of messages 1 and 2, no message 3, then a deauthentication: filter on `eapol || wlan.fc.type_subtype == 0x0C`.

This block writes `miccheck.py`, which does the AP's check on the sample: it rebuilds message 2's MIC from an SSID and passphrase and compares it with the captured one.

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/wireless-security
# Write miccheck.py (up to PY): recompute message 2's MIC from an SSID and passphrase, as the AP does
cat > miccheck.py <<'PY'
import hashlib, hmac, struct, sys

ssid, passphrase = sys.argv[1].encode(), sys.argv[2].encode()
data = open('linkup.pcap', 'rb').read()
frames, pos = [], 24                       # skip the 24-byte pcap file header
while pos < len(data):
    size = struct.unpack('<I', data[pos + 8:pos + 12])[0]
    pkt = data[pos + 16:pos + 16 + size]
    pos += 16 + size
    at = pkt.find(b'\xaa\xaa\x03\x00\x00\x00\x88\x8e')   # LLC header naming EAPOL
    if at > 0:
        hdr = pkt[struct.unpack('<H', pkt[2:4])[0]:]     # skip radiotap
        eapol = pkt[at + 8:]
        eapol = eapol[:4 + struct.unpack('>H', eapol[2:4])[0]]
        frames.append((hdr[4:10], hdr[10:16], eapol))   # receiver, transmitter, EAPOL
spa, aa, msg1 = frames[0]                  # message 1 goes from the AP (aa) to the client (spa)
msg2 = frames[1][2]
anonce, snonce, mic = msg1[17:49], msg2[17:49], msg2[81:97]

pmk = hashlib.pbkdf2_hmac('sha1', passphrase, ssid, 4096, 32)
seed = min(aa, spa) + max(aa, spa) + min(anonce, snonce) + max(anonce, snonce)
kck = hmac.new(pmk, b'Pairwise key expansion\x00' + seed + b'\x00', 'sha1').digest()[:16]
zeroed = msg2[:81] + bytes(16) + msg2[97:]
calc = hmac.new(kck, zeroed, 'sha1').digest()[:16]

print('MIC in message 2: ', mic.hex())
print('MIC from guess:   ', calc.hex())
print('Match:            ', 'yes' if calc == mic else 'no')
PY
# The passphrase the publisher gave
python3 miccheck.py ikeriri-5g 'wireshark'
# A wrong passphrase, like a client still set to an old one
python3 miccheck.py ikeriri-5g 'wireshark1'
```

Real output:

```text
MIC in message 2:  2f8e7921e572afd75a7c898e625ffb43
MIC from guess:    2f8e7921e572afd75a7c898e625ffb43
Match:             yes
MIC in message 2:  2f8e7921e572afd75a7c898e625ffb43
MIC from guess:    b8d7eaccd8b62a570cc39b9594716b2f
Match:             no
```

What the script does:

- The loop walks the capture file and keeps each frame containing the LLC header that marks EAPOL (`88 8e`), with its receiver and transmitter addresses from the 802.11 header after radiotap.
- The nonce and MIC sit at fixed places in an EAPOL-Key message (bytes 17 to 48, and 81 to 96).
- `pbkdf2_hmac` is the PMK recipe from `pmk.py`. One HMAC-SHA1 over the label `Pairwise key expansion`, the two addresses and the two nonces (smaller first) gives the start of the PTK; its first 16 bytes are the KCK.
- The MIC is HMAC-SHA1 over message 2 with its MIC field zeroed, cut to 16 bytes: hostapd's method for key descriptor version 2, which these messages declare.

The published passphrase reproduces the MIC; one wrong character gives a completely different one, and the AP drops message 2 without saying why. That same comparison is what an offline guesser repeats for every guess against a recorded handshake. Run it only on captures you made or have permission to analyze, as [Law, ethics and permission](../01_Security_orientation/01-04_law-and-ethics.md) (Lesson 1.4) explained.

### Check your understanding

10. You filter on an AP's BSSID and a probe request from the client disappears. Why?
11. A client that can't join shows message 1, message 2, message 1, message 2, then a deauthentication with reason code 15. What most likely went wrong, and which side noticed?
12. The data frames after the handshake are Protected, but the four EAPOL messages aren't. Why can't the handshake be encrypted, and what does that mean for an attacker in range?

## Common mistakes

**Treating the building as the boundary.** Teams design Wi-Fi as if only people inside can reach it. The signal reaches the parking lot and beyond, so design every SSID as if attackers are listening and transmitting from outside.

**Turning off server certificate validation to "fix" connection problems.** It's a common help desk shortcut when 802.1X logins fail. It silently removes the only protection against evil twins. Fix the certificate or the client profile instead, and push the validation settings centrally.

**Short or guessable PSKs.** A passphrase like `northstar1` falls to a common-password list in hours, offline, without the network ever noticing. If a network must use a PSK, make it long and random, store it in a password manager, and change it when staff who know it leave.

**Leaving WPS and transition mode on by default.** Both are convenience features that keep old weaknesses alive. Turn WPS off, and use WPA3 transition mode only on 2.4 and 5 GHz, where specific older devices need it.

**Bridging guest Wi-Fi into the internal network.** Strong guest encryption means nothing if guests land on the same network as staff. Put guests on their own VLAN and subnet with internet-only access.

## Try it

This exercise takes about 35 minutes. Parts 1 and 2 are a paper design review using only this lesson. Part 3 puts a number on a passphrase in your terminal. Parts 4 to 6 are optional.

Northstar's previous contractor left this wireless configuration:

| SSID | Mode | Credentials | Other settings | Network |
| --- | --- | --- | --- | --- |
| `Northstar-Staff` | WPA2-Enterprise, PEAP | Staff directory accounts | Client profile: "Validate server certificate" off | Staff VLAN, 10.20.30.0/24 |
| `Northstar-Lab` | WPA2-Personal | Passphrase `Lab2024!` | WPS on, PMF off | Staff VLAN, 10.20.30.0/24 |
| `Northstar-Guest` | WPA2-Personal | Passphrase printed at reception | PMF off | Guest VLAN, 10.20.50.0/24, internet only |

**Part 1: Find the weaknesses.**

**Purpose:** practise matching settings to the attacks they enable.

**Do:** read every column of every row. List each weakness, and next to it name the attack it enables using this lesson's terms (evil twin, deauthentication, offline guessing, WPS PIN guessing), or say that it breaks segmentation.

**Expected:** at least six weaknesses, with at least one in every row. The lab row alone has four.

**If it differs:** go through the lab row column by column (Mode, Credentials, Other settings, Network); each column hides a problem. Then compare with Check your answers.

**Part 2: Choose modes and order the fixes.**

**Purpose:** practise choosing a mode for each network and deciding what to fix first.

**Do:** for each SSID, choose a mode (Enterprise, Personal with a long random passphrase, Wi-Fi Enhanced Open or WPA3-Personal). Write the fix for every weakness from Part 1, number the fixes in the order you'd apply them, and add one sentence on why that order.

**Expected:** every weakness from Part 1 has a fix, and your first fixes close paths into the staff network.

**If it differs:** if a weakness has no fix, or your first fix only helps guests, re-read "The decision for Northstar" in the last worked example.

**Part 3: Put a number on `Lab2024!`.**

**Purpose:** practise estimating how long an offline guessing attack takes, and judging whether the estimate is the real exposure.

**Do:** `Lab2024!` is 8 characters. If an attacker had to try every 8-character string made from the 95 printable ASCII characters (26 lowercase letters, 26 uppercase letters, 10 digits, 32 symbols and the space), there would be 95 to the power 8 guesses. This one line divides that by the worked example's 382 guesses per second, then by the seconds in a year:

**Linux**

```bash
# Work out every 8-character passphrase from 95 characters, and the years at 382 guesses per second
python3 -c 'print(95**8, "guesses;", round(95**8 / 382 / (3600*24*365)), "years at 382 guesses per second")'
```

```text
6634204312890625 guesses; 550705 years at 382 guesses per second
```

`python3 -c` runs the Python code inside the single quotes, `**` means "to the power of" and `round` rounds to whole years. To use your own machine's rate instead, run `python3 guessrate.py` in `~/m6lab/wireless-security` and put its first number in place of 382. Then write one sentence: is this number the real exposure of the lab network?

**Expected:** one line with a 16-digit guess count and a number of years in the hundreds of thousands, and a sentence explaining why that number is misleading.

**If it differs:** `command not found` means a typo in `python3`. A `SyntaxError` usually means a missing quote: single quotes go around the whole Python code, and the double quotes inside must be plain straight quotes. A tiny number of years means you typed `95*8` instead of `95**8`.

**Part 4: Watch the PSK recipe (optional).**

**Purpose:** see for yourself that the PMK depends only on the passphrase and the SSID.

**Do:** use made-up values only, never a real network's passphrase. These lines use a made-up SSID twice and a second made-up SSID once:

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/wireless-security
# Derive the key for the practice network
python3 pmk.py Practice-Lab 'Lab2024!'
# Again, same inputs
python3 pmk.py Practice-Lab 'Lab2024!'
# Same passphrase, a different network name
python3 pmk.py Practice-Lab-2 'Lab2024!'
```

```text
SSID:       Practice-Lab
PMK:        690ee9ecafc26f9f82e7b3ee1d05a04e46f1999432318237cd9a02ddcd0236e2
Time taken: 0.0026 seconds
SSID:       Practice-Lab
PMK:        690ee9ecafc26f9f82e7b3ee1d05a04e46f1999432318237cd9a02ddcd0236e2
Time taken: 0.0026 seconds
SSID:       Practice-Lab-2
PMK:        5c1360d314a0efcaf10f4a4a02cda19e0ed319d379f630c8cc1a1fa869fd2adc
Time taken: 0.0025 seconds
```

The single quotes stop the shell from treating `!` specially.

**Expected:** the first two runs print the same PMK, the third prints a different one, and each takes a few milliseconds.

**If it differs:** `No such file or directory` means `pmk.py` or the folder doesn't exist yet: run the first Linux block in "Where the PSK's weakness comes from". An `IndexError` means you left out the SSID or the passphrase.

**Part 5: Survey the air around you (optional).**

**Purpose:** see which security modes real networks near you use.

**Do:** on your own laptop, if it has Wi-Fi, list the networks it can already see and note which security modes appear. WSL2 and VMs have no Wi-Fi device, so this runs on the laptop itself. On Windows, use the read-only command below; on a Linux laptop, `nmcli -f SSID,BSSID,CHAN,SECURITY dev wifi list` does the same. Both only read beacons your laptop already receives; don't try to join or test networks that aren't yours.

**Windows PowerShell** (your own laptop, read-only, not run here)

```
netsh wlan show networks mode=bssid
```

**Expected:** a list of nearby networks, each with its security settings and one or more BSSIDs.

**If it differs:** if the command reports no wireless interface, or the wireless service isn't running, the laptop has no Wi-Fi adapter turned on: skip this part.

**Part 6: Follow the client (optional).**

**Purpose:** practice isolating one device in a Wi-Fi capture.

**Do:** with `linkup.pcap` from "Wi-Fi in a capture" in the lab folder, list every frame the phone transmitted, then read the reason code in its last frame:

**Linux**

```bash
# Go to the lab folder
cd ~/m6lab/wireless-security
# Every frame the client (40:40:a7:50:73:db) transmitted
tshark -r linkup.pcap -Y 'wlan.ta == 40:40:a7:50:73:db'
# The reason code in the client's last frame
tshark -r linkup.pcap -Y 'wlan.fc.type_subtype == 0x000a' -V | grep 'Reason code'
```

```text
    2  37.245000 Sony_50:73:db → Broadcast    802.11 130 Probe Request, SN=379, FN=0, Flags=........, SSID=Wildcard (Broadcast)
    4  50.744000 Sony_50:73:db → Cisco_70:18:d0 802.11 54 Authentication, SN=482, FN=0, Flags=........
    6  50.744000 Sony_50:73:db → Cisco_70:18:d0 802.11 243 Association Request, SN=483, FN=0, Flags=........, SSID="ikeriri-5g"
    9  50.789000 Sony_50:73:db → Cisco_70:18:d0 EAPOL 179 Key (Message 2 of 4)
   11  50.798000 Sony_50:73:db → Cisco_70:18:d0 EAPOL 157 Key (Message 4 of 4)
   13  50.990000 Sony_50:73:db → Broadcast    802.11 408 QoS Data, SN=0, FN=0, Flags=.p.....T
   15  51.126000 Sony_50:73:db → Broadcast    802.11 102 QoS Data, SN=1, FN=0, Flags=.p.....T
   16  92.162000 Sony_50:73:db → Cisco_70:18:d0 802.11 50 Disassociate, SN=966, FN=0, Flags=........
        Reason code: Unspecified reason (0x0001)
```

**Expected:** eight frames, the phone's half of the join and its departure, ending with the Disassociate, and the reason code line under them.

**If it differs:** `No such file` or `The file "linkup.pcap" doesn't exist` means the capture isn't in the lab folder: run the first block in "Getting a capture of the air". If the first command prints nothing, check the address: `wlan.ta` needs the phone's full address, `40:40:a7:50:73:db`.

## Summary

- Wi-Fi's real boundary is the radio's reach, so attackers can listen and transmit from outside the building.
- Defenders compare what's on the air against their AP inventory. Unknown APs advertising your SSIDs, and rogue APs on wired ports, are findings.
- 802.1X gives each person their own login: the supplicant, the authenticator (the AP) and the authentication server, talking EAP over RADIUS.
- With PEAP or EAP-TLS, the client must validate the server's certificate, or an evil twin can collect credentials.
- WPA2-Personal's key comes from the passphrase and SSID alone, so a captured handshake, or a PMKID taken from the AP alone, allows offline guessing. Only a long random passphrase, or WPA3's SAE, defends against it.
- PMF stops forged deauthentication, patching fixed KRACK, and disabling WPS removes the PIN weakness. WPA3 is now mandatory for certified devices, and 6 GHz allows only WPA3 or Wi-Fi Enhanced Open.
- Match the mode to the network: Enterprise for staff, a long random PSK for devices that need one, Enhanced Open or SAE for guests, each on its own VLAN.
- In a capture, radiotap shows how each frame was heard (channel, signal), frame control says management, control or data, and the four EAPOL-Key messages show a join. A wrong passphrase stops at message 2, because its MIC doesn't match.

### Key terms

- **Access point (AP):** A radio that connects wireless clients to the wired network.
- **Service set identifier (SSID):** The name of a wireless network.
- **Basic service set identifier (BSSID):** The hardware address of one access point radio.
- **Beacon:** A Wi-Fi frame an access point broadcasts several times a second to announce its network and settings.
- **Association:** The step that registers a client with an access point so it can send traffic.
- **Management frame:** A Wi-Fi frame that runs the network, such as a beacon or a disconnection notice, rather than carrying user data.
- **Jamming:** Deliberate radio transmission that drowns out legitimate signals.
- **Rogue access point:** An access point connected to an organization's network without approval.
- **Wireless intrusion detection and prevention system (WIDPS):** Sensors that monitor the air for unknown access points and wireless attacks.
- **IEEE 802.1X:** A standard for port-based access control that blocks a device's traffic until it authenticates.
- **Supplicant:** The device asking to join a network under 802.1X.
- **Authenticator:** The device enforcing 802.1X access, usually the access point or switch.
- **Authentication server:** The server that checks credentials and decides whether to allow access.
- **Extensible Authentication Protocol (EAP):** A framework that carries many login methods between a supplicant and an authentication server.
- **RADIUS:** The protocol access points and switches use to ask a central server whether to allow a device in.
- **EAP-TLS:** An EAP method that uses certificates on both the client and the server.
- **PEAP:** An EAP method that builds a TLS tunnel with the server's certificate and sends a password inside it.
- **Evil twin:** A fake access point that copies a real network's SSID to lure clients.
- **WPA2-Personal:** WPA2 using one shared passphrase for every device.
- **Pre-shared key (PSK):** The shared passphrase, or the key derived from it, that every device on a WPA2-Personal network knows.
- **Pairwise master key (PMK):** The 256-bit key derived from the passphrase and SSID in WPA2-Personal.
- **Four-way handshake:** The four messages in which a Wi-Fi client and access point prove they share the PMK and derive session keys.
- **WPA2-Enterprise:** WPA2 using 802.1X so each user authenticates individually.
- **WPA3-Personal:** WPA3 using a passphrase with the SAE handshake.
- **Simultaneous Authentication of Equals (SAE):** WPA3-Personal's handshake, designed to resist offline guessing.
- **WPA3-Enterprise:** WPA3 using 802.1X, with an optional 192-bit mode.
- **Protected Management Frames (PMF):** The 802.11w feature that adds integrity checks to key management frames.
- **Wi-Fi Enhanced Open:** Encryption for an open Wi-Fi network without a password or any check that the access point is genuine (also called OWE).
- **Transition mode:** A WPA3 setting that accepts both WPA3 and WPA2 clients on one SSID.
- **Offline guessing:** Testing password guesses against captured data instead of a live system.
- **Deauthentication frame:** A management frame telling a client it has been disconnected.
- **KRACK:** Key Reinstallation Attacks, 2017 flaws in WPA2's handshakes that let an attacker in range decrypt or inject traffic.
- **Wi-Fi Protected Setup (WPS):** A feature that lets devices join using a PIN; its PIN method can be guessed in at most 11,000 tries.
- **Monitor mode:** A Wi-Fi adapter mode that records every frame on one channel, not just the adapter's own traffic.
- **Radiotap header:** A header the capturing driver adds to each 802.11 frame, recording how it was received, such as channel and signal strength.
- **EAPOL:** EAP over LAN, the frame format that carries 802.1X messages and the Wi-Fi four-way handshake.
- **Message integrity code (MIC):** A keyed check value in a handshake message that only a device holding the right key can produce.

## Check your answers

1. **The SSID is the network's name; the BSSID is one radio's hardware address.** Many APs share one SSID. If the SSID is yours but the BSSID isn't in your inventory, someone else's radio is advertising your network, which is how an evil twin looks on the air.
2. **Because it's an unapproved door into the wired network.** Its password protects only its own wireless side. It may have weak settings, it bypasses the organization's controls and monitoring, and anyone who gets onto it lands on the internal network behind the wall port.
3. **That it must be safe against attackers who are outside the building.** Assume anyone in the parking lot can see, record and try to join it, so its security must rest on strong authentication and encryption, not on physical access.
4. **Supplicant: the staff laptop. Authenticator: the access point. Authentication server: Northstar's central authentication (RADIUS) server.** The AP relays EAP between the laptop and the server and acts on the server's decision.
5. **Because nothing proves the server is Northstar's.** A fake AP can run its own server, and the laptop will build a tunnel to it and run the user's password login through it, giving the attacker what it needs to guess the password offline.
6. **Any two of:** each person has their own login, so access can be removed for one person without changing everyone's; logs show which account connected, when and where; users don't share one key that would let them decrypt each other's traffic.
7. **Because the guessing never touches the network.** The attacker tests guesses against the recorded handshake on their own computer, so the AP never sees a failed attempt and has nothing to lock out.
8. **KRACK didn't reveal the passphrase; it tricked devices into reusing keys during the handshake.** A new passphrase would be attacked the same way. The fix was patching, above all the clients the main attack targeted, plus access points that act as clients or support fast roaming.
9. **About 3 days at the 382 guesses per second shown in the worked example.** 10^8 guesses / 382 guesses per second is about 262,000 seconds, about 73 hours. An 8-digit number is far weaker than it looks. If your own run gave a different rate, divide 10^8 by it.
10. **Because it belongs to no AP.** A probe request asking every network to answer carries the broadcast address, `ff:ff:ff:ff:ff:ff`, as its BSSID, so a filter on one AP's BSSID drops it. Filter on the client's address with `wlan.addr` to keep it.
11. **The client most likely has the wrong passphrase, and the AP noticed.** Message 2's MIC didn't check out, so the AP ignored it and sent message 1 again until it gave up and disconnected the client with reason 15, the four-way handshake timeout. The client never got message 3.
12. **Because the handshake is how the keys are made: there's nothing to encrypt it with yet.** Anyone in range can record it, and with the nonces, the addresses and message 2's MIC they can test passphrase guesses offline, the check `miccheck.py` ran once per passphrase. That's why a WPA2-Personal passphrase must be long and random.

**Try it answers.**

1. Weaknesses and the attacks they enable:
    - **Staff: certificate validation off.** Evil twin credential theft.
    - **Lab: short, guessable passphrase `Lab2024!`.** Offline guessing of a captured handshake.
    - **Lab: WPS on.** WPS PIN guessing, which can reveal the passphrase.
    - **Lab and guest: PMF off.** Forged deauthentication, knocking clients off or forcing reconnections.
    - **Lab: on the staff VLAN.** Anyone who breaks the weak lab network lands on the staff network, defeating segmentation.
    - **Guest: WPA2-Personal with a passphrase printed at reception.** The passphrase is effectively public, and with one shared key any guest who knows it and records another guest's four-way handshake can derive that guest's session keys and decrypt their traffic. The isolated, internet-only VLAN keeps it off the internal network, but Wi-Fi Enhanced Open would fit a public guest network better.
2. A good order puts the fixes that close the widest paths into internal networks first:
    1. Turn on server certificate validation for staff, pushed centrally.
    2. Disable WPS on the lab network.
    3. Move the lab SSID to its own VLAN and subnet (10.20.60.0/24) with access limited to what the instruments need.
    4. Give the lab network a 20-plus character random passphrase.
    5. Enable PMF wherever devices support it.
    6. Move guest Wi-Fi to Wi-Fi Enhanced Open, or WPA3-Personal (SAE) if you want a passphrase, with transition mode only on 2.4 and 5 GHz where visitors' older devices need it.
3. At 382 guesses per second, every 8-character string from 95 characters is about 6.6 x 10^15 guesses, roughly 550,000 years on one core, which sounds safe. It isn't the real exposure. `Lab2024!` isn't random: it's a capitalized word, a year and a symbol, exactly the pattern that common-password lists and guessing rules try first, and attackers use GPUs, not one core. Treat it like `northstar1`: already broken. The fix is the 20-plus character random passphrase from Part 2.
4. Runs 1 and 2 print the same PMK and run 3 a different one, because the PMK depends only on the passphrase and the SSID. Your times will differ by machine, but each stays at a few milliseconds per guess.
5. You'll typically see a mix of WPA2 and WPA3 networks, often some in transition mode, and perhaps some open or Enhanced Open ones. Your notes should record only what your laptop displayed.
6. The phone transmitted 8 of the 16 frames: the probe request, one Authentication frame, the association request, handshake messages 2 and 4, two protected data frames and the Disassociate. The reason code in its last frame is 1, "Unspecified reason": the phone left without giving a specific cause.

## Sources and further reading

Sources and facts checked as of October 30, 2026; the WPA3, Enhanced Open and 6 GHz facts were rechecked November 9, 2026; the PEAP, Credential Guard, PMKID, Dragonblood and KRACK facts were checked November 12, 2026; the Wi-Fi capture section was checked December 2, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- NIST, [SP 800-153: Guidelines for Securing Wireless Local Area Networks (WLANs)](https://csrc.nist.gov/pubs/sp/800/153/final) (February 2012): attacker range, rogue access points, WIDPS, dual-connected devices.
- NIST, [SP 800-97: Establishing Wireless Robust Security Networks: A Guide to IEEE 802.11i](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-97.pdf) (February 2007; withdrawn December 31, 2025, with NIST pointing readers to IEEE 802.11): 802.1X roles, the AP blocking traffic until authentication, PSKs shared per SSID, the PKCS #5 and HMAC-SHA1 passphrase conversion.
- IETF, [RFC 3580: IEEE 802.1X RADIUS Usage Guidelines](https://www.rfc-editor.org/rfc/rfc3580.html) (September 2003): supplicant, authenticator and authentication server; EAP carried in RADIUS.
- IETF, [RFC 8018: PKCS #5: Password-Based Cryptography Specification Version 2.1](https://www.rfc-editor.org/rfc/rfc8018.html) (January 2017): PBKDF2 and the purpose of the iteration count.
- hostapd and wpa_supplicant source, [wpa_passphrase.c](https://raw.githubusercontent.com/greearb/hostap-ct/master/wpa_supplicant/wpa_passphrase.c) (a public mirror of the hostap project): `pbkdf2_sha1(passphrase, ssid, 4096, psk, 32)` and the 8 to 63 character limit, accessed October 30, 2026.
- Microsoft Learn, [Extensible Authentication Protocol (EAP) for network access](https://learn.microsoft.com/en-us/windows-server/networking/technologies/extensible-authentication-protocol/network-access): PEAP, EAP-TLS, EAP-MSCHAP v2, server certificate validation and the "Don't prompt user to authorize new servers or trusted certification authorities" setting, accessed November 12, 2026.
- Wi-Fi Alliance, [Security](https://www.wi-fi.org/discover-wi-fi/security): "WPA3 is mandatory for Wi-Fi CERTIFIED devices", PMF required for all new certified devices, and Wi-Fi Enhanced Open as "unauthenticated data encryption", accessed November 9, 2026. [Wi-Fi CERTIFIED 6](https://www.wi-fi.org/discover-wi-fi/wi-fi-certified-6): the 2.4, 5 and 6 GHz bands, accessed October 30, 2026.
- Cisco, [WPA3 Deployment Guide](https://www.cisco.com/c/en/us/products/collateral/wireless/catalyst-9100ax-access-points/wpa3-dep-guide-og.html): SAE and offline dictionary attacks, mandatory PMF, transition mode, Hash-to-Element mandatory for Wi-Fi 6E and Wi-Fi 7, accessed November 12, 2026.
- Cisco, [Migrate to Wi-Fi 7 and 6 GHz](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/223061-migrate-to-wi-fi-7-and-6ghz.html) (updated July 22, 2026): "The 6 GHz band only allows WPA3 or Enhanced Open WLANs", no transition mode on 6 GHz, PMF and beacon protection required for Wi-Fi 7, accessed November 9, 2026.
- Cisco, [Configure 802.11w Management Frame Protection](https://www.cisco.com/c/en/us/support/docs/wireless-mobility/wireless-lan-wlan/212576-configure-802-11w-management-frame-prote.html): spoofed deauthentication and disassociation as denial of service, accessed October 30, 2026.
- Mathy Vanhoef, [Key Reinstallation Attacks (KRACK)](https://www.krackattacks.com/) (2017): the main attack targets clients, both sides patched to block every variant, the password isn't recovered, accessed November 12, 2026; and CERT/CC, [Vulnerability Note VU#228519](https://www.kb.cert.org/vuls/id/228519) (October 16, 2017).
- CERT/CC, [Vulnerability Note VU#723755: WiFi Protected Setup (WPS) PIN brute force vulnerability](https://www.kb.cert.org/vuls/id/723755) (December 2011).
- FCC, [Jammer Enforcement](https://www.fcc.gov/general/jammer-enforcement): jamming devices violate U.S. federal law, accessed October 30, 2026.
- Microsoft Learn, [Considerations and known issues when using Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/considerations-known-issues): on by default from Windows 11, version 22H2, single sign-on blocked for MSCHAPv2-based Wi-Fi, move to certificate-based authentication, accessed November 12, 2026.
- hashcat forum, [New attack on WPA/WPA2 using PMKID](https://hashcat.net/forum/thread-7717.html) (August 4, 2018): no client or full four-way handshake needed, accessed November 12, 2026.
- hashcat, [Example hashes](https://hashcat.net/wiki/doku.php?id=example_hashes): mode 22000, WPA-PBKDF2-PMKID+EAPOL, and [hashcat](https://hashcat.net/hashcat/): GPU support, accessed November 12, 2026.
- Mathy Vanhoef and Eyal Ronen, [Dragonblood](https://wpa3.mathyvanhoef.com/) (2019): side channels in SAE and the downgrade attack on transition mode, accessed November 12, 2026.
- Wireshark wiki, [Sample Captures](https://wiki.wireshark.org/SampleCaptures): `wpa2linkuppassphraseiswireshark.pcap`, a typical WPA2-PSK link-up, with the SSID `ikeriri-5g` and passphrase `wireshark` given for decryption, accessed December 2, 2026.
- Wireshark, [User's Guide: IEEE 802.11 WLAN Decryption Keys](https://www.wireshark.org/docs/wsug_html_chunked/Ch80211Keys.html): the `wpa-pwd` passphrase:SSID format and the need for all four handshake messages, accessed December 2, 2026.
- Wireshark, Display Filter Reference for [wlan](https://www.wireshark.org/docs/dfref/w/wlan.html), [wlan_radio](https://www.wireshark.org/docs/dfref/w/wlan_radio.html), [wlan_rsna_eapol](https://www.wireshark.org/docs/dfref/w/wlan_rsna_eapol.html) and [eapol](https://www.wireshark.org/docs/dfref/e/eapol.html), accessed December 2, 2026; every field this lesson uses was also checked with `tshark -G fields` in tshark 4.2.2.
- Radiotap, [radiotap.org](https://www.radiotap.org/) and [Defined fields](https://www.radiotap.org/fields/defined): what radiotap is, the header's length field and the field list, accessed December 2, 2026.
- Cisco Meraki, [Analyzing Wireless Packet Captures](https://documentation.meraki.com/Wireless/Troubleshooting_and_Support/Troubleshooting/Analyzing_Wireless_Packet_Captures): monitor mode, locking to a channel, the three frame types, 802.11 display filters and how a failed four-way handshake repeats, accessed December 2, 2026.
- hostapd source: [wpa_common.c](https://w1.fi/cgit/hostap/tree/src/common/wpa_common.c) (the PTK derivation and the HMAC-SHA1 MIC), [wpa_auth.c](https://w1.fi/cgit/hostap/tree/src/ap/wpa_auth.c) (an invalid MIC in message 2, the retry limit and the disconnect), [ap_config.c](https://w1.fi/cgit/hostap/tree/src/ap/ap_config.c) (the default of 4) and [ieee802_11_defs.h](https://w1.fi/cgit/hostap/tree/src/common/ieee802_11_defs.h) (reason code 15), accessed December 2, 2026.
- Further reading: IETF, [RFC 7664: Dragonfly Key Exchange](https://www.rfc-editor.org/rfc/rfc7664.html), the password-authenticated key exchange family SAE belongs to.

---

Previous: [VPNs and tunnels](06-03_vpns.md) (Lesson 6.3)

[Module 6 overview](00_Module_overview.md)

Next: [Segmentation and zero trust](06-05_zero-trust.md) (Lesson 6.5)
