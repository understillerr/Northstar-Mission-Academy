# Lesson 12.3: Session theft and network interception

Module 12: Threats, attacks and threat modeling · about 100 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

In July 2022, Microsoft described a phishing campaign that had tried to target more than 10,000 organizations since September 2021. The attackers didn't copy a login page. They put a proxy between the victim and the real Microsoft sign-in page, passing every keystroke and every MFA prompt through to the real service. The victim signed in properly, completed MFA properly, and the real service issued a session cookie. The proxy kept a copy. With that cookie, the attackers opened the victim's mailbox as if they had logged in themselves, and in some cases went on to business email compromise.

MFA protects the moment of login. Everything after login rides on a session cookie or a token, and whoever holds that holds the session. This lesson covers how sessions and tokens get stolen (from the network, from a proxy in the middle, or from the user's own computer), how defenders spot a stolen session in use, and the local-network tricks that put attackers in the middle in the first place.

This lesson explains attack techniques so you can recognize and stop them. Its hands-on parts use only your own namespace lab, supplied logs written for this lesson, and a read-only check of your own Windows PC. Whatever you practice later, use only your own lab or supplied data, never a system you don't own; authorization is taught in [Rules of engagement and safety](../22_Authorized_security_testing/22-01_rules-of-engagement.md) (Lesson 22.1).

## Before you start

This lesson builds on these:

- A Linux terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. None of this lesson's Linux blocks needs `sudo`. The outputs shown here were captured in WSL2 Ubuntu 24.04 (OpenSSL 3.0.13, curl, tcpdump 4.99.4, jq 1.7.1) in November 2026.
- Sessions, session IDs in cookies, timeouts, revocation and session fixation, from [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3). After login, the session cookie is the credential.
- The `Secure`, `HttpOnly` and `SameSite` cookie attributes, from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3): none of them protects a cookie sent over plain HTTP.
- Bearer tokens, which work for whoever presents them, from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4).
- Machine-in-the-middle attacks and how certificate validation defeats them, from [TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5), and ARP spoofing and Dynamic ARP Inspection, from [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3).
- Running commands in network namespaces and capturing with `tcpdump`, from [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6).
- `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) (install with `sudo apt install jq` if you skipped it).

**If you have not read one of these, this is enough to start:**

- [TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5): TLS encrypts a connection. The server's certificate, signed by an authority the client trusts, proves the server's name. The client's first message, the ClientHello, usually carries the site's name unencrypted.

## What you'll be able to do

- Explain why a stolen session cookie or token bypasses passwords and MFA.
- Capture a session cookie sent over plain HTTP in your own lab, and show that HTTPS hides it.
- Detect a replayed session in access logs with `jq` by its change of address and client.
- Explain adversary-in-the-middle phishing and why phishing-resistant MFA defeats it.
- Name the local-network attacks (ARP spoofing, rogue DHCP, LLMNR poisoning, evil twins) and the control that stops each, and check your own PC's LLMNR exposure.

## Session and token theft

### The problem

Logging in is expensive: a password, an MFA prompt, maybe a device check. So applications do it once and then hand the browser a session cookie, or hand an app a token, that stands in for all of that on every later request. That's convenient for users and just as convenient for attackers. Steal the cookie or token and you skip the password, the MFA and the device check, for as long as the session lives.

### Ways sessions get stolen

**Session hijacking** is taking over a user's authenticated session by obtaining or predicting its session identifier. You already met one variant, session fixation, in [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3). The common ways attackers obtain a live session today:

- **From the network,** when a cookie travels over plain HTTP. Anyone on the path can read it. This is why the `Secure` attribute and HTTPS everywhere matter.
- **From a proxy in the middle,** as in Microsoft's 2022 campaign. The user's browser really is talking to the real service, through the attacker. You'll see this in the next concept.
- **From the user's computer.** Infostealer malware copies browser cookie stores and saved tokens and sends them to the attacker, who imports them into their own browser. You'll meet infostealers in [Malware types](12-05_malware-types.md) (Lesson 12.5).
- **From the page itself,** when injected script reads a cookie that isn't `HttpOnly`. That's a web flaw covered in a later module.
- **From logs and code,** when tokens get written into log files, URLs, chat messages or Git repositories.

Whatever the route, the next step is the same. **Token replay** is presenting a stolen session cookie or token from the attacker's own client to act as the victim. Because bearer tokens and ordinary session cookies work for whoever presents them, the server can't tell the difference by looking at the token alone. MITRE ATT&CK, which *Attack frameworks: kill chain and ATT&CK* covers, files the theft under T1539 Steal Web Session Cookie and the replay under T1550.004, Use Alternate Authentication Material: Web Session Cookie.

### What limits the damage

You can't make theft impossible, but you can make a stolen session worth less and easier to spot:

- **HTTPS everywhere and the `Secure` attribute,** so cookies never cross a network in clear text, and `HttpOnly`, so scripts can't read them.
- **Short session lifetimes and re-authentication for sensitive actions,** such as exporting data or changing admin settings. A stolen session that can browse but can't export is far less useful.
- **Revocation that actually works,** so a security team can end a stolen session immediately, as you built in [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3).
- **Binding the session to the device.** A **sender-constrained token** can only be used by the client that holds a particular private key; OAuth's DPoP (Demonstrating Proof of Possession, RFC 9449) and mutual-TLS certificate-bound access tokens (RFC 8705) work this way. Browser vendors and identity providers now offer the same idea for cookies and sign-in tokens, so that a copied one fails on another machine. Google said in April 2026 that Device Bound Session Credentials were entering public availability for Windows users on Chrome 146, with macOS to follow. Microsoft Entra's token protection is generally available for native apps on Windows, macOS and iOS/iPadOS and in preview only for selected web apps that access Azure Resource Manager on Windows and macOS, as of November 2026. Support changes quickly and Microsoft's own pages disagree in places, so check what your platform supports before relying on it.
- **Detection of replay** by the signs the next worked example uses.

The picture puts the five routes above on one page; the worked example below tests the network route, plain HTTP.

![Where a session cookie can be stolen between a user and the portal: from the user's computer by an infostealer, from the page by injected script if the cookie isn't HttpOnly, from the network if it travels over plain HTTP, from an AitM phishing proxy that relays the login, and from logs, URLs or code. Each theft leads to the same next step: token replay from the attacker's own client.](assets/12-03-session-theft-points.svg)

### Worked example: a cookie on the wire, then not

You'll build two network namespaces joined by one link, as in [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6): `cafe` stands in for a shared network such as public Wi-Fi, and `portal` runs a teaching web server that serves the same page over HTTP on port 8080 and HTTPS on port 8443. A capture on the cafe side sees what anyone on that network could see. Everything here is your own lab.

First the server, a few lines of standard-library Python, and a self-signed lab certificate for `portal.lab.test`:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m12lab/session-theft && cd ~/m12lab/session-theft
# Make a self-signed P-256 certificate and key for portal.lab.test (30 days, key not encrypted)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout portal.key -out portal.crt -days 30 -subj "/CN=portal.lab.test" -addext "subjectAltName=DNS:portal.lab.test"
# Write portal_demo.py: the lab portal, which sets a session cookie
cat > portal_demo.py <<'EOF'
#!/usr/bin/env python3
"""Teaching portal: the same page over HTTP (8080) and HTTPS (8443). Stops after 6 s."""
import http.server, ssl, threading, time

class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        cookie = self.headers.get('Cookie', '')
        body = ('dashboard for %s\n' % ('a logged-in user' if 'session=' in cookie else 'nobody')).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

plain = http.server.ThreadingHTTPServer(('0.0.0.0', 8080), Page)
tls = http.server.ThreadingHTTPServer(('0.0.0.0', 8443), Page)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('portal.crt', 'portal.key')
tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
for s in (plain, tls):
    threading.Thread(target=s.serve_forever, daemon=True).start()
time.sleep(6)
EOF
```

In the `openssl req` line, `-x509` makes a self-signed certificate instead of a signing request, `-newkey ec -pkeyopt ec_paramgen_curve:P-256` creates a new elliptic-curve key on the P-256 curve, `-nodes` leaves the key file unencrypted (fine for a 30-day lab key, never for a real one), `-days 30` sets how long it's valid, `-subj` sets the subject name and `-addext` adds the subject alternative name that curl will check.

The server, piece by piece. `Page` is a class ([Programming fundamentals](../08_Scripting_automation_and_version_control/08-01_programming-basics.md) (Lesson 8.1)) built on `http.server.BaseHTTPRequestHandler`, the standard library's request handler, and Python calls its `do_GET` method for every GET request. `self.headers.get('Cookie', '')` reads the request's Cookie header, or an empty string if there isn't one. The page says "a logged-in user" if the text `session=` appears anywhere in that header and "nobody" otherwise; `send_response`, `send_header` and `end_headers` write the status line and headers, and `self.wfile.write` sends the body. The empty `log_message` stops the server printing a line for every request. `ThreadingHTTPServer` makes two listening servers, one per port. For HTTPS, `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` creates a set of server-side TLS settings, `load_cert_chain` loads the lab certificate and key, and `wrap_socket` wraps the 8443 listening socket so every connection on it starts with a TLS handshake. Each server's `serve_forever` loop runs in its own `threading.Thread`; `daemon=True` means those threads end when the main program ends, and the main program just sleeps 6 seconds and exits. That timer is what stops the server by itself.

Then the lab: two namespaces, the server, a capture on the cafe side, and the same request with the same session cookie over each protocol. The cookie value is a made-up lab value. This block creates the lab script `cafe-lab.sh`; none of its commands use `sudo`. `tcpdump`'s status messages go to `tcpdump.log`, so they don't mix with the pages the requests print. `-Z root` matters here. tcpdump normally switches to its own `tcpdump` user before writing the file. That user's ID has no mapping inside your private user namespace: only "root", standing for you, is mapped, and only mapped IDs can own a file. Without `-Z root`, the capture fails with "Couldn't change ownership of savefile". The namespace's root is really your own account, so the file still ends up owned by you.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/session-theft
# Write cafe-lab.sh: builds a cafe network in namespaces, captures traffic while a user visits the portal over HTTP and HTTPS
cat > cafe-lab.sh <<'SH'
ip netns add cafe; ip netns add portal
ip link add v-cafe type veth peer name v-portal
ip link set v-cafe netns cafe; ip link set v-portal netns portal
ip -n cafe addr add 10.20.60.10/24 dev v-cafe; ip -n portal addr add 10.20.60.80/24 dev v-portal
for ns in cafe portal; do ip -n $ns link set lo up; done
ip -n cafe link set v-cafe up; ip -n portal link set v-portal up
ip netns exec portal python3 portal_demo.py &
sleep 1
ip netns exec cafe timeout 3 tcpdump -i v-cafe -Z root -w cap.pcap 2>tcpdump.log &
sleep 0.5
C='session=6f1c9a0e4b7d2a8c5e3f1b9d0a7c4e2f'
ip netns exec cafe curl -s -b "$C" http://10.20.60.80:8080/dashboard
ip netns exec cafe curl -s -b "$C" --cacert portal.crt --resolve portal.lab.test:8443:10.20.60.80 https://portal.lab.test:8443/dashboard
wait
SH
```

What the script does:

- `ip netns add` creates the two named network namespaces.
- `ip link add ... type veth peer name ...` creates a veth pair, two virtual network interfaces joined like the two ends of a cable, and `ip link set ... netns` moves one end into each namespace.
- The next lines give each end an address in 10.20.60.0/24 and bring the interfaces up.
- `ip netns exec NAME command` runs a command inside that namespace.
- A `&` at the end of a line starts the command in the background, so the script carries on without waiting for it, and `sleep` pauses for the given number of seconds so the server is listening and the capture is running before the requests go out.
- `timeout 3` stops tcpdump after 3 seconds, and `2>tcpdump.log` sends its standard error, where its status messages go, to a file.
- In the curl lines, `-s` hides the progress meter, `-b` sends the given text as the Cookie header, `--cacert portal.crt` tells curl to trust the lab certificate (it's self-signed, so no public CA vouches for it), and `--resolve portal.lab.test:8443:10.20.60.80` sends the name `portal.lab.test` on port 8443 to that address without any DNS lookup, so the certificate's name check still works.
- `wait` holds the script until the background jobs, tcpdump and the server, have finished.

The timing is safe: the capture runs from about 1 to 4 seconds after the start and the server stops at about 6, so both requests land inside the capture window while the server is still up.

Now run it inside a throwaway set of namespaces:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/session-theft
# Run the cafe lab in a throwaway user, network and mount namespace (-r -n -m), with a private tmpfs on /run
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash cafe-lab.sh'
```

`unshare -r` starts a private user namespace where you're "root", but only inside it; outside, the commands still run as you, with no extra rights. `-n` and `-m` give that namespace its own network and its own mounts, and the empty tmpfs on `/run` gives `ip netns` somewhere to keep the names `cafe` and `portal` without touching your real `/run`. When the command ends, the namespaces, the link and the servers all disappear, so there's nothing to clean up and you can run the block again. The capture, `cap.pcap`, stays in the lesson folder, owned by you.

```text
dashboard for a logged-in user
dashboard for a logged-in user
```

Both requests got the logged-in page. Be clear about what that proves: this teaching server only checks that a `session=` cookie is present, so any value would get the same page. A real application looks the session ID up in its session store, as in [Sessions and logout](../10_Identity_and_access/10-03_sessions.md) (Lesson 10.3), and rejects unknown, expired or revoked IDs. That is exactly why a stolen cookie is so useful: it holds a real, live ID, so the real lookup succeeds.

If it differs: In the Ubuntu 24.04 desktop lab guest, AppArmor stops unconfined programs from using unprivileged user namespaces by default, so `unshare -r` fails with an error about `/proc/self/uid_map`, such as `unshare: write failed /proc/self/uid_map: Operation not permitted`, and nothing else runs. The outputs in this lesson come from WSL2, where the same command ran as an ordinary user. You have two choices. The simplest is to run this lab in WSL2, or to carry on with the captured outputs shown here: every later step and question can be answered from them. If you want to run it in the lab guest, you can lift the restriction until you set it back. This changes a system security setting, so use it in the lab guest only, and restore it straight after the run:

**Linux**
```
# Turn the user namespace restriction off (lab guest only)
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
# Run the café lab in private namespaces with an empty /run
cd ~/m12lab/session-theft && unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash cafe-lab.sh'
# Turn the restriction back on
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=1
```

If both dashboard lines appear but `cap.pcap` is missing or empty, read `tcpdump.log`: tcpdump's own error is there.

Now read the capture as an eavesdropper would, first the HTTP traffic. Reading a saved capture needs no special rights, so this runs as you, outside any namespace. `-r cap.pcap` reads the saved file instead of a live interface, `-nn` shows addresses and ports as numbers, and `'tcp port 8080'` is a filter, as in [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6), that keeps only the plain-HTTP connection. `-A` prints each packet's bytes as text. `grep -aoE` keeps only the request line and the two headers, so the binary packet headers around them don't clutter the output:

- `-a` treats binary data as text.
- `-o` prints only the matching part.
- `-E` allows `|` between alternatives.

`uniq` drops the copy of the request line that tcpdump's own summary line also contains.

**Linux**

```bash
# Read the capture's plain HTTP traffic as text (-A) and pull out the request line, Host and Cookie headers
tcpdump -nn -r cap.pcap 'tcp port 8080' -A 2>/dev/null | grep -aoE 'GET /[^ ]* HTTP/1.1|Host: .*|Cookie: .*' | uniq
```

```text
GET /dashboard HTTP/1.1
Host: 10.20.60.80:8080
Cookie: session=6f1c9a0e4b7d2a8c5e3f1b9d0a7c4e2f
```

The whole session cookie is sitting in the capture. Anyone on the cafe network could paste that value into their own browser and be "a logged-in user." Now the HTTPS connection, carrying the identical cookie. `grep -c` counts matching lines instead of printing them, `-i` ignores upper and lower case, and `head -3` shows at most the first three matches:

**Linux**

```bash
# Count lines mentioning session= in the HTTPS traffic (-i: any case)
tcpdump -nn -r cap.pcap 'tcp port 8443' -A 2>/dev/null | grep -c -i 'session='
# Show where the portal's name still appears in clear in the HTTPS traffic (first 3)
tcpdump -nn -r cap.pcap 'tcp port 8443' -A 2>/dev/null | grep -o 'portal.lab.test' | head -3
```

```text
0
portal.lab.test
```

Zero matches: the cookie was inside the TLS-encrypted request. But the name `portal.lab.test` does appear once, because the TLS ClientHello carries the Server Name Indication (SNI) in clear text. HTTPS hides *what* you sent; an observer still sees *which site* you visited. The server's certificate also names `portal.lab.test`, but TLS 1.3 encrypts the certificate, so the only clear-text copy is the SNI. The fix in progress is Encrypted Client Hello (ECH), published as RFC 9849 in March 2026, which encrypts the server name too. It only works when both the client and the site support it, and this lab's tools didn't use it, which is why the name showed up.

### Worked example: spotting a replayed session

HTTPS stops the cafe eavesdropper but not an infostealer or a phishing proxy. So defenders also watch for a session being used from somewhere it shouldn't be. The portal's access log records the session ID, address and client for every request. These records are made up for this lesson.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/session-theft
# Write access.json: made-up portal access records with session ids (sample data)
cat > access.json <<'EOF'
[
{"time":"2026-11-04T09:02:11Z","sid":"s-41c7","user":"dana","ip":"10.20.30.22","agent":"Firefox/144.0","path":"/login","mfa":true},
{"time":"2026-11-04T09:05:40Z","sid":"s-41c7","user":"dana","ip":"10.20.30.22","agent":"Firefox/144.0","path":"/projects/arctic"},
{"time":"2026-11-04T09:20:03Z","sid":"s-9b02","user":"jlee","ip":"10.20.30.31","agent":"Edge/142.0","path":"/login","mfa":true},
{"time":"2026-11-04T11:47:29Z","sid":"s-41c7","user":"dana","ip":"203.0.113.80","agent":"python-requests/2.32","path":"/projects/arctic/export"},
{"time":"2026-11-04T11:48:02Z","sid":"s-41c7","user":"dana","ip":"203.0.113.80","agent":"python-requests/2.32","path":"/admin/users"},
{"time":"2026-11-04T12:10:15Z","sid":"s-9b02","user":"jlee","ip":"10.20.30.31","agent":"Edge/142.0","path":"/projects/glacier"}
]
EOF
# Print every session id used from more than one IP or browser
jq -r 'group_by(.sid)[] | {sid: .[0].sid, user: .[0].user, ips: (map(.ip)|unique), agents: (map(.agent)|unique)} | select((.ips|length) > 1 or (.agents|length) > 1) | "\(.sid) (\(.user)): ips=\(.ips|join(",")) agents=\(.agents|join(","))"' access.json
# Show session s-41c7's requests that came from an IP other than the user's own
jq -r '.[] | select(.sid=="s-41c7" and .ip!="10.20.30.22") | "\(.time) \(.ip) \(.path)"' access.json
```

```text
s-41c7 (dana): ips=10.20.30.22,203.0.113.80 agents=Firefox/144.0,python-requests/2.32
2026-11-04T11:47:29Z 203.0.113.80 /projects/arctic/export
2026-11-04T11:48:02Z 203.0.113.80 /admin/users
```

The first query groups requests by session and reports any session seen from more than one address or more than one client.

Piece by piece:

- `group_by(.sid)` sorts the array and splits it into one array per session ID, and the `[]` after it hands those groups on one at a time.
- For each group, `{...}` builds a small object: `.[0].sid` and `.[0].user` come from the group's first record, `map(.ip)` makes a list of every record's address, and `unique` sorts that list and drops duplicates.
- `select(...)` passes the object on only if its test is true, here if either list has more than one entry (`length`).
- The last part is a string with `\(...)` holes that jq fills in, and `join(",")` turns a list into comma-separated text.

The second query uses `select` again to keep only the `s-41c7` records whose address isn't the login address, `10.20.30.22`, which you take from the first result. Only Dana's (`dana`) session `s-41c7` qualifies.

The second query shows what the second client did: at 11:47, a script (`python-requests`) on an outside address used Dana's session to export a project and open the user-admin page. Nobody logged in again; the session was simply replayed.

Two cautions keep this honest. An address change alone can be innocent (a laptop moving from office Wi-Fi to a phone hotspot), so the change of client from a browser to a script is the stronger signal here. Even that is only a hint: the user agent is text the client sends about itself, and an attacker who loads stolen cookies into a real browser, or simply copies the victim's agent string, looks unchanged. A matching agent never clears a session, and Part 3 of Try it practices exactly that case. And detection only helps if response is fast: revoke `s-41c7`, require Dana to sign in again with phishing-resistant MFA, check her machine for an infostealer, and review the export.

### Check your understanding

1. A manager says Dana is safe because the portal requires a passkey at login. Explain why that stops mattering once an infostealer has copied her session cookie.
2. A colleague believes the cafe observer saw nothing of Dana's HTTPS connection. Explain which part was still readable in the capture and what it revealed.
3. Give two controls that would have made the replayed session in the second worked example far less useful, even if theft still happened.

## Adversary-in-the-middle and local-network abuse

### The problem

To read or alter traffic, an attacker has to be on its path. Over the internet that's hard. On a local network, or with a lure that sends the victim through the attacker's server, it's surprisingly easy, because many local protocols trust whoever answers first and many users trust whatever page appears.

### Adversary-in-the-middle

**Adversary-in-the-middle (AitM)** is positioning between two parties so that their traffic passes through the attacker, who can read, change or relay it. It's the same idea as the machine-in-the-middle attack you studied in [TLS](../09_Cryptography_and_PKI/09-05_tls.md) (Lesson 9.5), and MITRE ATT&CK uses this name (technique T1557). The name covers two very different positions.

**AitM phishing** puts the attacker's server in the middle of a login: the lure sends the victim to the attacker's domain, which relays everything to and from the real sign-in page. TLS doesn't help, because the victim really does have a valid TLS connection, just to the attacker's lookalike domain. Typed passwords, typed codes and push approvals all pass through. A passkey or security key doesn't. A passkey belongs to one site's domain (its relying party ID), and the browser only uses it on that domain or its subdomains, so on the attacker's lookalike domain Jordan Lee's (`jlee`) passkey isn't even offered and the proxy gets no signature to relay. As a second layer, the signed data records the origin the browser actually visited, so the real site would reject a signature made anywhere else. That's the practical reason phishing-resistant MFA matters so much.

**Local-network AitM** uses protocols on the same network segment that believe any answer:

- **ARP spoofing:** forged ARP replies claim the gateway's IP address, so traffic flows through the attacker. Dynamic ARP Inspection on switches stops it, as you learned in [Local networks and switching](../04_How_data_moves/04-03_switching.md) (Lesson 4.3).
- **Rogue DHCP:** a fake DHCP server gives its own address as the gateway or DNS server, so the victim sends everything to the attacker from the start. DHCP snooping on switches allows offers only from trusted ports.
- **Name resolution poisoning:** when Windows can't resolve a name through DNS, it can ask the whole local network using Link-Local Multicast Name Resolution (LLMNR, UDP 5355) or the older NetBIOS Name Service (UDP 137). **LLMNR poisoning** is answering those multicast or broadcast name queries to claim to be the requested host, so the victim connects to the attacker and often tries to authenticate. ATT&CK lists it as T1557.001, and attackers combine it with NTLM relay, which you met in [Kerberos and NTLM](../11_Enterprise_directories/11-03_kerberos.md) (Lesson 11.3). The fix is to turn off LLMNR and NetBIOS name resolution, and to require SMB signing. Microsoft announced in April 2022 that it is ramping down NetBIOS name resolution and LLMNR in favor of multicast DNS (mDNS), but on a current Windows 11 PC LLMNR still listens unless a policy turns it off, as the check below shows.
- **Evil twins:** a rogue Wi-Fi access point with a trusted network's name. 802.1X with server certificate validation, from [Wireless security](../06_Network_defenses/06-04_wireless-security.md) (Lesson 6.4), stops clients joining it.

Two more defenses work for every local-network trick. Encrypting and authenticating everything (HTTPS with real certificate checks, SMB signing, LDAP over TLS) turns a successful interception into gibberish. The second is **HTTP Strict Transport Security (HSTS)**, a response header that tells browsers to use only HTTPS for a site for a set time. Once a browser has seen it, an in-the-middle attacker can't quietly downgrade later visits to plain HTTP; the very first visit is only protected if the site is on the browsers' HSTS preload list.

### Worked example: one AitM phishing session, step by step

Here is how the July 2022 pattern would play out at Northstar, with the control that breaks each step. Read it as a chain: breaking any link stops the attack.

| Step | What happens | What breaks it |
| --- | --- | --- |
| 1 | `jlee` gets an email with a link to `login.lab-test.example`, a lookalike domain | Lookalike-domain blocking and phishing reports ([Social engineering and phishing](12-01_phishing.md) (Lesson 12.1)) |
| 2 | The attacker's proxy fetches the real sign-in page and shows it to `jlee` over valid HTTPS for its own domain | Browser and mail warnings for newly registered domains |
| 3 | `jlee` types their password and approves a push; the proxy relays both to the real IdP | A passkey: the browser only offers `jlee`'s `lab.test` passkey on `lab.test`, so the lookalike site gets no signature to relay |
| 4 | The IdP issues a session cookie to the proxy, which passes it on to `jlee` and keeps a copy | Sender-constrained or device-bound sessions, so the copy fails elsewhere |
| 5 | Later, the attacker replays the cookie from their own machine | Replay detection (new address and client), conditional access requiring a compliant device |
| 6 | The attacker reads mail and sets a rule to hide replies about payments | Alerts on new mailbox rules; revocation of all of `jlee`'s sessions |

Step 3 is the strongest link to break, because it fails safe: the browser won't use the passkey on the lookalike domain, so there's nothing for the proxy to relay. That only holds if the passkey is required. If `jlee`'s account still accepts a password and a push, the proxy simply shows that option and relays it, so the sign-in policy has to demand phishing-resistant methods for the account (Microsoft Entra calls this an authentication strength in Conditional Access). Every later step is detection and damage control. That's why the course keeps pointing you to phishing-resistant MFA.

### Worked example: is your PC answering LLMNR?

You can check your own Windows PC's exposure to LLMNR poisoning with read-only commands. The output below came from the Windows 11 PC used to write this course, a standalone home machine. Its local IP addresses are replaced with placeholders.

**Windows PowerShell**

```powershell
# On Windows: does the DNS client policy key (where LLMNR is turned off) exist?
"policy key present: " + (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient')
# Show each enabled adapter's NetBIOS over TCP/IP setting
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Select-Object Index, TcpipNetbiosOptions | Format-Table -AutoSize
# Show what is listening on UDP 5355 (LLMNR) and 137 (NetBIOS name service)
Get-NetUDPEndpoint -LocalPort 5355,137 -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort | Sort-Object LocalPort,LocalAddress | Format-Table -AutoSize
```

```text
policy key present: False

Index TcpipNetbiosOptions
----- -------------------
    2                   0
   12                   0

LocalAddress  LocalPort
------------  ---------
<LAN address>       137
<VM adapter>        137
::                 5355
0.0.0.0            5355
```

- **`policy key present: False`.** The "Turn off multicast name resolution" policy writes `EnableMulticast = 0` under that key. With no key, LLMNR stays at its default, which is on. A `True` here only means the key exists: other DNS Client policies use the same key, so you'd still need to read the `EnableMulticast` value itself (Part 5 of Try it shows how).
- **`TcpipNetbiosOptions` of 0** on both adapters means "use the setting from the DHCP server," which on most home and many office networks means NetBIOS over TCP/IP stays enabled. A value of 1 means enabled and 2 means disabled.
- **The listeners confirm it:** the PC is listening for LLMNR on UDP 5355 on every address and for NetBIOS names on UDP 137 on both adapters.

On a home network that's a small risk. On a shared or office network, any device on the segment could answer this PC's failed name lookups. In a domain, administrators turn LLMNR off with the Group Policy setting above (you learned how policies reach machines in [Group Policy](../11_Enterprise_directories/11-02_group-policy.md) (Lesson 11.2)) and disable NetBIOS over TCP/IP through DHCP or adapter settings. This course doesn't ask you to change your PC's settings here; if you decide to on your own machine, use the policy setting rather than editing the registry by hand.

### Check your understanding

4. Explain to a colleague why TLS stops a cafe eavesdropper but does nothing against AitM phishing.
5. A Windows laptop mistypes a file-server name, DNS has no answer, and an unknown device on the same network replies to the LLMNR query. Name the attack, and two settings that prevent or blunt it.
6. Explain to a manager which one control in the AitM phishing table breaks the chain earliest without depending on a person noticing anything, and why.

## Common mistakes

**Thinking MFA protects the whole session.** MFA protects the login. A stolen cookie or token skips it. Protect sessions too: short lifetimes, re-authentication for sensitive actions, binding where available, and fast revocation.

**Treating HTTPS as "the network can't see anything."** It hides content and cookies, but the server name (SNI, unless both ends use Encrypted Client Hello), addresses, timing and sizes remain visible, and an AitM phishing site has perfectly valid HTTPS of its own.

**Alerting on every IP change.** People move between networks constantly. Combine signals (a different client type, an outside address, a sensitive action) before paging someone, or the alert will be ignored.

**Leaving legacy name resolution on.** LLMNR and NetBIOS name service are on by default on Windows and rarely needed in a domain with working DNS. Turning them off removes a whole class of local-network attacks.

**Forgetting where tokens leak.** Tokens in URLs, logs, screenshots and code repositories are stolen without any attack at all. Keep them out of anything that gets copied or stored.

## Try it

This exercise takes about 45 minutes. Work in the lesson folder for every Linux part: `cd ~/m12lab/session-theft`. Parts 1 and 4 need `access.json`; Part 2 needs `portal_demo.py`, `portal.crt`, `portal.key` and `cafe-lab.sh`. If `ls` shows any of them missing, re-run the worked example blocks that create them, in order: the certificate-and-server block, the `cafe-lab.sh` block, then the `access.json` block. Part 5 uses your own Windows PC, and Part 6 needs only this lesson.

**Part 1: Read one session's whole story**

Purpose: see from the log alone that the outside address never signed in.

Do: list every request in session `s-41c7` with its address and whether it carried a fresh MFA. `//` is jq's alternative operator: `.mfa // false` gives the record's `mfa` value when it has one and `false` when it doesn't.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/session-theft
# List session s-41c7's requests with time, IP, MFA flag (false if missing) and path
jq -r '.[] | select(.sid=="s-41c7") | "\(.time) \(.ip) mfa=\(.mfa // false) \(.path)"' access.json
```

```text
2026-11-04T09:02:11Z 10.20.30.22 mfa=true /login
2026-11-04T09:05:40Z 10.20.30.22 mfa=false /projects/arctic
2026-11-04T11:47:29Z 203.0.113.80 mfa=false /projects/arctic/export
2026-11-04T11:48:02Z 203.0.113.80 mfa=false /admin/users
```

Expected: one line per request in `s-41c7`, oldest first, each with its time, address, MFA flag and path. How many requests from the outside address followed a fresh MFA, and what does that tell you?

If it differs: an error that jq can't open `access.json` means you're in the wrong folder or skipped the block that writes it; `cd` as above and re-run that block. If the shell says `jq` isn't found, install it as in [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3).

**Part 2: Capture a cookie you chose**

Purpose: show that the capture reveals whatever cookie travels over plain HTTP, not something special about the lab's value.

Do: `sed` copies the lab script to `cafe-lab2.sh` with a different, obviously fake cookie value, and `grep -c` confirms the change. Then run the copy and read both ports again. This replaces `cap.pcap`; run `cafe-lab.sh` again later if you want the original capture back.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/session-theft
# Make cafe-lab2.sh with a different, obviously fake cookie value
sed 's/session=6f1c9a0e4b7d2a8c5e3f1b9d0a7c4e2f/session=LAB-ONLY-not-a-real-cookie/' cafe-lab.sh > cafe-lab2.sh
# Confirm the edit
grep -c 'LAB-ONLY' cafe-lab2.sh
# Run the edited lab in a throwaway namespace
unshare -rnm --propagation private bash -c 'mount -t tmpfs none /run && bash cafe-lab2.sh'
# Pull the Cookie header out of the plain HTTP traffic
tcpdump -nn -r cap.pcap 'tcp port 8080' -A 2>/dev/null | grep -aoE 'Cookie: .*' | uniq
# Count session= lines in the HTTPS traffic
tcpdump -nn -r cap.pcap 'tcp port 8443' -A 2>/dev/null | grep -c -i 'session='
```

```text
1
dashboard for a logged-in user
dashboard for a logged-in user
Cookie: session=LAB-ONLY-not-a-real-cookie
0
```

Expected: a count of 1 changed line, the two dashboard lines, your new cookie value in the HTTP capture, and a count of 0 for the HTTPS connection. In two sentences, say what a cafe observer learned from the HTTPS connection and what they did not.

If it differs: a count of 0 from the first `grep` means `cafe-lab.sh` no longer holds the original value; re-run its worked example block and try again. An error about `/proc/self/uid_map` means your system blocks unprivileged user namespaces: see "If it differs" in the first worked example, or answer from the captured outputs there, which show the same thing with the original value. If the dashboard lines appear but the cookie line doesn't, read `tcpdump.log`.

**Part 3: Two sessions change address: which one is stolen?**

Purpose: practice the defender's call when the simple rule flags more than one session.

Do: write a second supplied log, `access2.json`, and run the worked example's first query on it. Context from the help desk: Dana said she moved from the office Wi-Fi to her phone's hotspot at about 08:40. These records are made up for this lesson.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/session-theft
# Write access2.json: more access records (sample data)
cat > access2.json <<'EOF'
[
{"time":"2026-11-05T08:10:04Z","sid":"s-52d0","user":"dana","ip":"10.20.30.22","agent":"Firefox/144.0","path":"/login","mfa":true},
{"time":"2026-11-05T08:41:37Z","sid":"s-52d0","user":"dana","ip":"198.51.100.23","agent":"Firefox/144.0","path":"/projects/arctic"},
{"time":"2026-11-05T09:00:12Z","sid":"s-7e15","user":"jlee","ip":"10.20.30.31","agent":"Edge/142.0","path":"/login","mfa":true},
{"time":"2026-11-05T13:15:41Z","sid":"s-7e15","user":"jlee","ip":"203.0.113.45","agent":"Edge/142.0","path":"/projects/glacier/export"},
{"time":"2026-11-05T13:16:05Z","sid":"s-7e15","user":"jlee","ip":"203.0.113.45","agent":"Edge/142.0","path":"/admin/users"}
]
EOF
# Print every session id used from more than one IP or browser
jq -r 'group_by(.sid)[] | {sid: .[0].sid, user: .[0].user, ips: (map(.ip)|unique), agents: (map(.agent)|unique)} | select((.ips|length) > 1 or (.agents|length) > 1) | "\(.sid) (\(.user)): ips=\(.ips|join(",")) agents=\(.agents|join(","))"' access2.json
```

```text
s-52d0 (dana): ips=10.20.30.22,198.51.100.23 agents=Firefox/144.0
s-7e15 (jlee): ips=10.20.30.31,203.0.113.45 agents=Edge/142.0
```

Expected: both sessions are listed, each with two addresses and a single agent. Decide which session you treat as stolen, which log lines show it, and the first three things you'd do about it.

If it differs: if only one session or none is listed, compare your `access2.json` with the block above (`cat access2.json`) and re-run the whole block; the heredoc rewrites the file.

**Part 4: A sharper filter**

Purpose: turn the decision from Part 3 into a filter that ignores routine address changes and flags sensitive actions from an address the session didn't sign in from.

Do: save the filter in a file and run it with `jq -f`, which reads the filter from that file. `(map(select(.path == "/login")) | first) as $login` finds each session's login record and names it `$login`, so later parts can use `$login.ip`; `first` takes the first item of a list. `test("...")` is true when the text matches the regular expression, here a path containing `/export` or starting with `/admin`.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/session-theft
# Write replay.jq: the session replay check as a jq program file
cat > replay.jq <<'EOF'
group_by(.sid)[]
| (map(select(.path == "/login")) | first) as $login
| map(select(.ip != $login.ip and (.path | test("/export|^/admin"))))
| .[]
| "\(.time) \(.sid) \(.user) \(.ip) \(.path) (login from \($login.ip))"
EOF
# Run it (-f: program from file) on access2.json
jq -r -f replay.jq access2.json
# and on access.json
jq -r -f replay.jq access.json
```

```text
2026-11-05T13:15:41Z s-7e15 jlee 203.0.113.45 /projects/glacier/export (login from 10.20.30.31)
2026-11-05T13:16:05Z s-7e15 jlee 203.0.113.45 /admin/users (login from 10.20.30.31)
2026-11-04T11:47:29Z s-41c7 dana 203.0.113.80 /projects/arctic/export (login from 10.20.30.22)
2026-11-04T11:48:02Z s-41c7 dana 203.0.113.80 /admin/users (login from 10.20.30.22)
```

Expected: from `access2.json`, only Jordan's two sensitive requests; from `access.json`, only Dana's export and admin requests from `203.0.113.80`. Name two kinds of replay this filter would miss.

If it differs: `jq: error` with a syntax message means `replay.jq` didn't save as shown; re-run the whole block. If you see extra lines for a session with no `/login` record in the log, that's expected: `$login` is then `null`, so every sensitive request in that session is flagged.

**Part 5: Check your own Windows PC**

Purpose: measure your own PC's exposure to LLMNR poisoning, read-only.

Do: on your own Windows PC, open Windows PowerShell and run the three read-only commands from the last worked example. If the first line says `True`, also run this read-only line, which reads the policy value itself:

**Windows PowerShell**

```powershell
# On Windows: read the EnableMulticast policy value (0 turns LLMNR off)
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name EnableMulticast -ErrorAction SilentlyContinue | Select-Object EnableMulticast
```

Expected: record whether the policy key exists, the `EnableMulticast` value if there is one, your `TcpipNetbiosOptions` values and whether anything listens on UDP 5355. Compare with the sample and say what your result means.

If it differs: if the extra line prints nothing, either the key doesn't exist or it has no `EnableMulticast` value (Windows PowerShell prints nothing in both cases), so LLMNR is still at its default. On a work PC, settings may come from your organization's policy: record them, but don't change them. If you have no Windows PC, answer from the sample output in the worked example.

**Part 6: Decide the controls (no commands)**

Purpose: practice choosing controls for a local-network attack.

Do: an attacker on Northstar's guest Wi-Fi sets up a fake DHCP server. Which part of the chain does this give them, and which two controls in this lesson would stop it from yielding anyone's session?

Expected: a short answer naming the attacker's position and two controls, each with one sentence on why it works.

## Summary

- After login, a session cookie or token is the credential; stealing it skips the password and MFA.
- Sessions are stolen from plain-HTTP traffic, AitM phishing proxies, infostealers on the endpoint, script injection and leaked logs or code.
- Token replay shows up as one session used from a new address and, more tellingly, a new kind of client; revoke and re-authenticate fast.
- HTTPS hid the cookie in the lab capture but not the SNI name; short lifetimes, step-up for sensitive actions and sender-constrained or device-bound sessions make stolen sessions worth less.
- AitM phishing relays a real login through the attacker's domain; phishing-resistant MFA breaks it because the browser won't use a passkey on the lookalike domain, and any signature names the origin it was made for.
- On the local network, ARP spoofing, rogue DHCP, LLMNR poisoning and evil twins are stopped by DAI, DHCP snooping, turning off LLMNR and NetBIOS, SMB signing and 802.1X with certificate checks; HSTS stops HTTPS downgrades after the first visit (or from the start, for preloaded sites).

### Key terms

- **Session hijacking:** Taking over a user's authenticated session by obtaining or predicting its session identifier.
- **Token replay:** Presenting a stolen session cookie or token from the attacker's own client to act as the victim.
- **Sender-constrained token:** A token that only the client holding a particular private key can use.
- **Adversary-in-the-middle (AitM):** Positioning between two parties so their traffic passes through the attacker, who can read, change or relay it.
- **AitM phishing:** Phishing that relays a real login through the attacker's server to capture the session the real service issues.
- **LLMNR poisoning:** Answering Windows local-network name queries (LLMNR or NetBIOS) to claim to be the requested host.
- **HTTP Strict Transport Security (HSTS):** A response header that tells browsers to use only HTTPS for a site for a set time.

## Check your answers

1. **Because the passkey protects only the login.** Once Dana has logged in, the session cookie is what proves she's authenticated on every request, and the infostealer copied that. Replaying it skips the login entirely, unless the session is bound to her device.
2. **The TLS ClientHello's server name, `portal.lab.test`,** along with the addresses, ports, timing and sizes. It revealed which site was visited, but not the request, the path or the cookie, which the capture found zero times.
3. Any two of: **re-authentication (step-up) before export or admin pages**, so the replayed session couldn't do the damaging actions; **a sender-constrained or device-bound session**, so the copied cookie failed on another machine; **a short session lifetime**; **conditional access** that rejects requests from unmanaged clients.
4. **Because the victim's TLS connection is valid, just to the wrong site.** The cafe eavesdropper is outside an encrypted connection to the real server. The AitM phishing proxy *is* the other end of the victim's TLS connection, holding a real certificate for its own lookalike domain, so it sees everything in clear text and relays it.
5. **LLMNR poisoning.** Prevent it by turning off LLMNR (the "Turn off multicast name resolution" policy) and NetBIOS over TCP/IP; blunt it by requiring SMB signing and disabling NTLM where possible, so any authentication the attacker captures can't be relayed or reused.
6. **Phishing-resistant MFA at step 3.** It doesn't depend on Jordan spotting the lookalike domain: the browser won't use their `lab.test` passkey on the lookalike domain, so there is nothing to relay and no session is issued. Steps 1 and 2 rely on filters or people catching the lure, and steps 4 to 6 act after a session already exists.

**Try it answers.**

1. **None.** The real run of this command printed four requests: the login at 09:02:11 from `10.20.30.22` with `mfa=true`, a normal request three minutes later, and two requests from `203.0.113.80` with `mfa=false`. The outside address never authenticated; it only presented the existing session, which is token replay.
2. The HTTP capture should show `Cookie: session=LAB-ONLY-not-a-real-cookie`, the value you chose, and the HTTPS count should be 0. Any cookie sent over plain HTTP is readable, which is why the `Secure` attribute and HSTS matter. For example: "The observer learned that `10.20.60.10` connected to `portal.lab.test` on port 8443 and roughly how much data moved. They could not see the path, the response or the session cookie, which appeared zero times in the HTTPS packets."
3. **Jordan's session `s-7e15` is the stolen one.** It signed in at 09:00:12 from the office address, then about four hours later an outside address, `203.0.113.45`, exported a project and opened the user-admin page 24 seconds apart. Dana's `s-52d0` changed address 31 minutes after login, kept the same browser, opened an ordinary project page and matches what she told the help desk. Both kept the same agent, so the agent alone would have cleared Jordan's session: the new address together with the sensitive actions is what gives it away. First actions: revoke all of Jordan's sessions, require them to sign in again with phishing-resistant MFA, check their device for an infostealer, and review what the export took and whether anything changed on the admin page.
4. From `access2.json`: Jordan's 13:15:41 export and 13:16:05 admin request (login from `10.20.30.31`). From `access.json`: Dana's 11:47:29 export and 11:48:02 admin request (login from `10.20.30.22`). Dana's 08:41 hotspot request isn't flagged because its path isn't sensitive. It would miss, for example, a replay that only reads data (such as an attacker quietly reading mail or project pages), and a replay from the same address the session signed in from (such as an attacker using a proxy on the victim's own network). That's why it complements, rather than replaces, the first query and device-bound sessions.
5. Answers vary by PC. If there's no policy key, `TcpipNetbiosOptions` is 0 and something listens on UDP 5355, your PC behaves like the sample: LLMNR and NetBIOS name resolution are on and it would answer or ask on the local network. An `EnableMulticast` value of 0 means the policy has turned LLMNR off, and a `TcpipNetbiosOptions` of 2 means NetBIOS over TCP/IP is off on that adapter. A key with no `EnableMulticast` value leaves LLMNR on.
6. A rogue DHCP server makes the attacker the victim's gateway or DNS server, which puts them **in the middle** of everything the victim sends. **HTTPS with proper certificate validation** (plus HSTS) keeps the cookies unreadable, and **DHCP snooping** on the guest network's switches and access points stops the fake offers in the first place. Phishing-resistant MFA also stops a DNS redirect to a fake login from yielding a session.

## Sources and further reading

Sources and facts checked as of November 5, 2026; the WebAuthn and LLMNR details were checked on November 8, 2026; ECH, token protection, authentication strengths, the LLMNR ramp-down and the user-namespace details were checked on November 13, 2026.

- Microsoft Threat Intelligence, [From cookie theft to BEC: Attackers use AiTM phishing sites as entry point to further financial fraud](https://www.microsoft.com/en-us/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/) (July 12, 2022): the proxy technique, more than 10,000 organizations targeted since September 2021, session cookies used to reach mailboxes, and follow-on BEC.
- MITRE ATT&CK, [T1557 Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/), [T1557.001 Name Resolution Poisoning and SMB Relay](https://attack.mitre.org/techniques/T1557/001/), [T1539 Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/) and [T1550.004 Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/).
- IETF, [RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449) (September 2023), [RFC 8705, OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens](https://www.rfc-editor.org/rfc/rfc8705) (February 2020), [RFC 6797, HTTP Strict Transport Security (HSTS)](https://www.rfc-editor.org/rfc/rfc6797) (November 2012), [RFC 8446, The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446) (August 2018): the server's certificate travels encrypted, and [RFC 9849, TLS Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849) (Proposed Standard, March 2026): encrypts the ClientHello, including the server name.
- IETF, [RFC 9110, HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110) (June 2022): the User-Agent header is information the client sends about itself.
- W3C, [Web Authentication: An API for accessing Public Key Credentials, Level 3](https://www.w3.org/TR/webauthn-3/) (Recommendation, August 25, 2026): "The RP ID must be equal to the origin's effective domain, or a registrable domain suffix of the origin's effective domain"; creating a credential for a non-matching RP ID throws a "SecurityError".
- IETF, [RFC 4795, Link-Local Multicast Name Resolution (LLMNR)](https://www.rfc-editor.org/rfc/rfc4795) (January 2007): a sender "sends an LLMNR query to the link-scope multicast address(es)", 224.0.0.252 for IPv4 and FF02:0:0:0:0:0:1:3 for IPv6, on port 5355.
- Microsoft Learn, [Token protection in Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection) (updated August 20, 2026): "Generally Available" for native apps on Windows, iOS/iPadOS and macOS, "Preview for supported web apps that access Azure Resource Manager". The same page labels its Apple section "Apple (Preview)", and the [Windows deployment guide](https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-windows) says "Browser-based applications are not supported", which conflicts with the [web-app preview guide](https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-web-apps).
- Google, [Fighting cookie theft using device bound sessions](https://blog.google/chromium/fighting-cookie-theft-using-device/) (April 2, 2024: the original prototype) and [Protecting cookies with Device Bound Session Credentials](https://blog.google/security/protecting-cookies-with-device-bound-session-credentials/) (April 9, 2026): "now entering public availability for Windows users on Chrome 146". A May 2026 Google Workspace post on general availability couldn't be fully checked.
- Microsoft Learn, Group Policy setting "Turn off multicast name resolution" (DNS Client; registry key `Software\Policies\Microsoft\Windows NT\DNSClient`, value `EnableMulticast`, in [ADMX_DnsClient Policy CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient)) and the `Win32_NetworkAdapterConfiguration` class's [TcpipNetbiosOptions](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-networkadapterconfiguration) values: `EnableNetbiosViaDhcp (0)`, `EnableNetbios (1)` and `DisableNetbios (2)`, checked against the page on November 5, 2026.
- Microsoft Networking Blog, [Aligning on mDNS: ramping down NetBIOS name resolution and LLMNR](https://techcommunity.microsoft.com/blog/networkingblog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/3290816) (April 2022): the first step toward turning NetBIOS name resolution and LLMNR off by default.
- Microsoft Learn, [Conditional Access authentication strengths](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths): the built-in "Phishing-resistant MFA strength" allows only methods such as FIDO2 security keys, Windows Hello for Business and certificate-based authentication.
- Linux man-pages, [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html): "only the mapped values may be used in system calls that change user and group IDs."
- Qualys, [Three bypasses of Ubuntu unprivileged user namespace restrictions](https://www.qualys.com/2025/three-bypasses-of-Ubuntu-unprivileged-user-namespace-restrictions.txt) (March 2025): on Ubuntu 24.04, `unshare -r` as an ordinary user fails with `unshare: write failed /proc/self/uid_map: Operation not permitted`, because the restriction is on by default.
- Ubuntu, [Ubuntu 24.04 LTS (Noble Numbat) Release Notes](https://discourse.ubuntu.com/t/ubuntu-24-04-lts-noble-numbat-release-notes/39890) and [Restricted unprivileged user namespaces are coming to Ubuntu 23.10](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces) (October 9, 2023): the kernel restricts unprivileged user namespaces for unconfined programs, controlled by `kernel.apparmor_restrict_unprivileged_userns`.
- Windows output: read-only commands run on the course author's Windows 11 PC on November 5, 2026; local addresses replaced with placeholders.

---

Previous: [Credential attacks](12-02_credential-attacks.md) (Lesson 12.2)

[Module 12 overview](00_Module_overview.md)

Next: [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4)
