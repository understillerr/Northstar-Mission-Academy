# Lesson 0.6: Network problems from the help desk chair

Module 0: IT support fundamentals · about 75 minutes · status: reviewed · facts checked 2026-11-28

## Why this matters

"The internet is down" is one of the least precise sentences a help desk hears. It can mean a cable fell out, the Wi-Fi is the wrong one, the PC has no address, the name of a server won't look up, one server is off, or the whole building's connection has failed. The fix for each is different, and so is who should get the ticket. A level 1 technician who can tell them apart in five minutes saves the network team hours, and spots the case that matters most: many people affected at once. That is an S1 ticket for level 2, not a long call with one user.

CompTIA's A+ Core 1 exam (220-1201) puts network troubleshooting in its largest domain, Hardware and Network Troubleshooting, at 28 percent. Objective 5.5 lists the symptoms: intermittent wireless connectivity, slow network speeds, limited connectivity, jitter, poor Voice over IP quality, port flapping, high latency, external interference, authentication failures and intermittent internet connectivity. Objective 2.6 lists the addressing facts behind them: IPv4 private and public addresses, IPv6, Automatic Private IP Addressing (APIPA), static and dynamic addresses, subnet mask and gateway. The Core 2 exam (220-1202) objective 1.5 lists the Windows commands for the job: ipconfig, ping, netstat, nslookup, net use, tracert and pathping.

Module 4 teaches how networks work, and [Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6) teaches troubleshooting a connection layer by layer with Linux tools. This lesson applies that order from a Windows help desk, with the Windows commands and the questions to ask the user.

## Before you start

You need [A troubleshooting method](00-02_troubleshooting-method.md) (Lesson 0.2): this lesson is its step 1 and step 3 for network tickets. You don't need Module 4 yet; where a term needs more depth, the lesson points to the lesson that teaches it.

Every output here was captured on November 28, 2026 on the course's lab network: a Windows 11 Pro PC named STUDENT at 192.168.56.109 and the domain controller dc01 at 192.168.56.10, which is also the network's DNS server. That lab network has no router to the internet on purpose, so the outputs show no default gateway. Your home or work network will look different, and the Try it says what to expect there.

Northstar's escalation rules for network tickets are made up for this course.

## What you'll be able to do

- Ask the scope question first and know when a network ticket is an S1 for level 2.
- Read ipconfig /all: link state, address, mask, gateway, DHCP server and DNS servers, and recognize an APIPA address.
- Test in order: reach by address, reach by name, reach the service's port.
- Fix the problems level 1 owns (a cable, a stale DNS cache, a mapped drive) and hand the rest on with the evidence.

## From symptom to layer: ipconfig, ping and the order of checks

### The problem

09:15. "I can't get to the shared drive and Teams keeps saying I'm offline." The user wants it fixed. The technician wants one fact before anything else: is it only this person?

### Scope first

Ask, or look at the queue: is anyone else on the same floor, the same Wi-Fi or the same application reporting it? [The help desk and the support ticket](00-01_help-desk-tickets.md) (Lesson 0.1)'s severity rule decides the rest. Many people blocked is S1 and goes to level 2 at once (Northstar's rule, made up: the desktop and systems team gets any network ticket that affects more than one desk). One person is usually S2 or S3 and stays with level 1 while the checks below run.

### The order of checks

[Capturing and reading packets](../04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6) calls it layered troubleshooting: prove each layer before trusting the one above it. From a Windows help desk the order is:

| Step | Question | Windows check |
|---|---|---|
| 1. Link | Is the PC connected at all? | `ipconfig /all` (Media State), the Wi-Fi icon, the cable |
| 2. Address | Does it have a sensible address, mask, gateway and DNS server? | `ipconfig /all` |
| 3. Reach by address | Does the other end answer? | `ping`, `tracert` |
| 4. Reach by name | Does the name turn into the right address? | `nslookup`, `Resolve-DnsName` |
| 5. The service | Is the service's port open? | `Test-NetConnection -Port` |
| 6. The application | Does the share, site or app work? | `net use`, the browser, the app |

Stop at the first step that fails. That step is where the problem is, and everything above it will fail too, which is why "Teams is offline" and "the drive is gone" can be the same fault.

![The order of network checks as a stack, checked from the bottom up after scoping: link, address, reach by address, reach by name, the service's port, the application, each with its Windows command. Stop at the first step that fails, because everything above it fails too.](assets/00-06-order-of-checks.svg)

### Reading ipconfig /all

Microsoft's ipconfig reference says `/all` displays the full TCP/IP configuration for all adapters, and that ipconfig shows which values were configured by DHCP, by Automatic Private IP Addressing (APIPA) or by hand. On the lab PC, filtered to the lines a technician reads:

**Windows PowerShell**

```powershell
# Show each adapter's link state, address, mask, gateway, DHCP server and DNS servers
ipconfig /all | Select-String "adapter","Description","DHCP Enabled","IPv4 Address","Subnet Mask","Default Gateway","DHCP Server","DNS Servers","Media State"
```

```text
Ethernet adapter Ethernet:
   Media State . . . . . . . . . . . : Media disconnected
   Description . . . . . . . . . . . : Intel(R) PRO/1000 MT Desktop Adapter
   DHCP Enabled. . . . . . . . . . . : Yes
Ethernet adapter Ethernet 2:
   Description . . . . . . . . . . . : Intel(R) PRO/1000 MT Desktop Adapter #2
   DHCP Enabled. . . . . . . . . . . : Yes
   IPv4 Address. . . . . . . . . . . : 192.168.56.109(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . :
   DHCP Server . . . . . . . . . . . : 192.168.56.100
   DNS Servers . . . . . . . . . . . : 192.168.56.10
```

Read it adapter by adapter:

- **Ethernet** says Media disconnected: no link at all. On a real PC that is an unplugged or broken cable, a dock that isn't connected, or a switch port that is off. (In the lab, that adapter's virtual cable was switched off on purpose.)
- **Ethernet 2** has an address from DHCP (DHCP Enabled Yes, and a DHCP Server line), a mask of 255.255.255.0, and a DNS server. Its Default Gateway is blank, so it can reach only its own network: right for the lab, wrong for an office PC that needs the internet.

Two addresses mean trouble on sight. An IPv4 address in 169.254.0.0/16 is an **APIPA** address: RFC 3927 sets aside that block for link-local addresses a device gives itself, and on Windows it usually means the PC asked for an address by DHCP and nobody answered. The PC can talk only to its own segment. *IP addressing and subnets* covers link-local addresses. And an address, mask or gateway that doesn't match a neighbor's (ask a colleague at the next desk to run the same command) points at a wrong static setting.

### Reach by address: ping and tracert

`ping` sends ICMP echo requests and reports the replies. Microsoft's reference gives its defaults (four requests, 32 bytes) and `/n` to change the count. `tracert` lists the routers on the way, up to 30 hops by default, and `/d` skips name lookups. From the lab PC to the domain controller:

**Windows PowerShell**

```powershell
# Ping the domain controller's address twice, then trace the route to it with no name lookups and at most 4 hops
ping -n 2 192.168.56.10; tracert -d -h 4 192.168.56.10
```

```text
Pinging 192.168.56.10 with 32 bytes of data:
Reply from 192.168.56.10: bytes=32 time<1ms TTL=128
Reply from 192.168.56.10: bytes=32 time<1ms TTL=128

Ping statistics for 192.168.56.10:
    Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 0ms, Maximum = 0ms, Average = 0ms

Tracing route to 192.168.56.10 over a maximum of 4 hops

  1    <1 ms    <1 ms    <1 ms  192.168.56.10

Trace complete.
```

Replies with no loss mean the address layer works. One hop means the target is on the PC's own network. On an office network, ping the default gateway first (the router's address from ipconfig): if the gateway answers and an outside address doesn't, the problem is beyond the building, which is level 2 or the provider. A ping that times out doesn't prove the target is down, because many devices are set not to answer ping (*DHCP, ICMP and NTP* explains why ICMP is often filtered); that is why step 5 tests the service's own port. `pathping` combines both: Microsoft's reference says it sends 100 queries to each router on the path by default, which shows where packets are lost. Use it when the symptom is "slow" or "drops". Those match the high latency and intermittent connectivity symptoms in A+ objective 5.5.

### Worked example: "Teams says offline, the drive is gone"

The 09:15 user ran ipconfig /all on the technician's request. The answers, and what each step concluded:

| Step | Result | Conclusion |
|---|---|---|
| Scope | Only this user; the next desk works | One person: S2, level 1 |
| 1. Link | Wi-Fi connected, Ethernet "Media disconnected" | The user works on Wi-Fi today; fine |
| 2. Address | IPv4 169.254.31.7, no gateway, no DNS server | APIPA: no DHCP answer on this Wi-Fi |
| Question | "Which Wi-Fi?" "NorthstarGuest, the other one kept dropping." | The guest network doesn't serve staff addresses here |

The fix was to rejoin NorthstarStaff (the guest network at Northstar is separate on purpose, made up for this course). ipconfig /all then showed a normal address, a gateway and DNS servers, the drive came back and Teams went online. The ticket's resolution names the cause, and the note "kept dropping" goes to level 2 as its own ticket, because a staff Wi-Fi that drops is the intermittent wireless connectivity that A+ 5.5 lists and isn't level 1's to fix.

### Check your understanding

1. ipconfig /all shows IPv4 address 169.254.88.12. What happened, and what is the next question?
2. Ping to the default gateway works and ping to an outside address fails. Where is the problem?
3. A colleague pings a server, gets no reply and wants to escalate it as down. Explain what else could cause the silence and what you'd test instead.

## Names, shares and ports: nslookup, net use and Test-NetConnection

### The problem

In the lab run, the PC could ping the domain controller's address, yet every attempt to reach it by name failed: `net use` to its share returned "System error 67 has occurred", which `net helpmsg 67` prints as "The network name cannot be found." The address layer worked. Something above it didn't.

### Names: DNS and the resolver cache

People and programs use names; the network uses addresses. A PC asks its DNS server (the DNS Servers line in ipconfig) to turn a name into an address, and keeps answers for a while in its **DNS resolver cache**, including failed lookups. Microsoft's ipconfig reference says `/flushdns` flushes and resets that cache, and that during DNS troubleshooting it discards negative cache entries, the remembered failures. *DNS* teaches DNS itself.

Two tools ask DNS directly. `nslookup` is the classic one, on every Windows version. `Resolve-DnsName` is the PowerShell one. Microsoft's nslookup page lists its error messages, among them "timed out" (the server didn't respond after a certain time and number of retries) and "Nonexistent domain" (the name doesn't exist).

### Worked example: the name that wasn't there

This one happened, unplanned, during the lab run for this lesson. The PC STUDENT was started before the domain controller, and the commands asked for the server by the name its virtual machine had been given, NSLAB-DC01:

**Windows PowerShell**

```powershell
# Clear cached DNS answers, then try the server by name and by address, and ask DNS for the name
ipconfig /flushdns; ping -n 2 NSLAB-DC01; ping -n 2 192.168.56.10; nslookup NSLAB-DC01
```

```text
Windows IP Configuration

Successfully flushed the DNS Resolver Cache.
Ping request could not find host NSLAB-DC01. Please check the name and try again.

Pinging 192.168.56.10 with 32 bytes of data:
Reply from 192.168.56.10: bytes=32 time<1ms TTL=128
Reply from 192.168.56.10: bytes=32 time<1ms TTL=128
...
DNS request timed out.
    timeout was 2 seconds.
Server:  UnKnown
Address:  192.168.56.10

DNS request timed out.
    timeout was 2 seconds.
DNS request timed out.
    timeout was 2 seconds.
*** Request to UnKnown timed-out
```

The address works, the name doesn't, and the DNS server isn't answering. That is two problems at once. On the server, the technician checked: the DNS service was Running, and `hostname` printed **dc01**. NSLAB-DC01 was only the label on the virtual machine, the way an asset sticker or a nickname in a ticket can differ from the name the computer actually has. A few minutes later, with the server fully started and the right name:

**Windows PowerShell**

```powershell
# Clear cached DNS answers, then ping the server by its real name and by address, and look the name up
ipconfig /flushdns; ping -n 2 DC01; ping -n 2 192.168.56.10; nslookup DC01
```

```text
Successfully flushed the DNS Resolver Cache.

Pinging DC01.ad.lab.test [192.168.56.10] with 32 bytes of data:
Reply from 192.168.56.10: bytes=32 time<1ms TTL=128
Reply from 192.168.56.10: bytes=32 time<1ms TTL=128
...
DNS request timed out.
    timeout was 2 seconds.
Server:  UnKnown
Address:  192.168.56.10

Name:    DC01.ad.lab.test
Address:  192.168.56.10
```

Two lessons for the help desk. First, get the real name: from the user's screen, the asset record or `hostname` on the target, not from a label. Second, read the answer lines, not the noise: in the lab, nslookup printed "Server: UnKnown" and a timeout before every answer, even when DNS worked. (The lab's DNS server had no reverse lookup zone for 192.168.56, the kind of zone that turns an address back into a name.) The lines that matter are Name and Address at the end. The early timeouts in the first run fit a DNS server that had only just started: the domain controller had been up about eight minutes. The course didn't test that further.

### Shares and mapped drives

A **mapped drive** is a drive letter, such as Z:, that points at a shared folder on another computer. A+ objective 1.7 lists mapped drives and file servers, and objective 1.5 lists `net use`. Microsoft's net use page says it connects a computer to a shared resource or disconnects it, with `/delete` to cancel a connection and `/persistent` to choose whether connections are restored at the next sign-in. In the lab:

**Windows PowerShell**

```powershell
# Map Z: to the server's NETLOGON share, list mappings, show connections to port 445, then remove the mapping
net use Z: \\DC01\NETLOGON; net use; netstat -an | Select-String ":445 "; net use Z: /delete
```

```text
The command completed successfully.

New connections will be remembered.

Status       Local     Remote                    Network

-------------------------------------------------------------------------------
OK           Z:        \\DC01\NETLOGON           Microsoft Windows Network
The command completed successfully.

  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING
  TCP    192.168.56.109:49683   192.168.56.10:445      ESTABLISHED
  TCP    192.168.56.109:49750   192.168.56.10:445      ESTABLISHED
  TCP    [::]:445               [::]:0                 LISTENING
Z: was deleted successfully.
```

Microsoft's page says that `net use` without parameters lists network connections; in the lab the mapping's Status was OK. `netstat -an` lists connections with numeric addresses and ports; Microsoft's reference says `-a` shows active connections and listening ports, and `-n` shows addresses and ports as numbers. The ESTABLISHED lines to 192.168.56.10:445 are the PC's file-sharing connections to the server; port 445 is SMB, which *File sharing and directory protocols* teaches.

The error number tells you what kind of problem you have, and `net helpmsg` prints its text:

| Error | Text | What it means |
|---|---|---|
| 67 | "The network name cannot be found." | The server name or the share name is wrong, or it doesn't resolve |
| 1326 | "The user name or password is incorrect." | The network worked; the credentials didn't |
| 1909 | "The referenced account is currently locked out and may not be logged on to." | An account problem: [Accounts, passwords and access requests](00-04_account-support.md) (Lesson 0.4) |

### The service's port: Test-NetConnection

A **port test** checks whether a service on another computer accepts a connection on its port, which tells you more than ping does. Microsoft's Test-NetConnection page says it displays diagnostic information for a connection, with -Port for a TCP port; its result includes TcpTestSucceeded. From the lab PC:

**Windows PowerShell**

```powershell
# Test the server's file-sharing port (445), then its remote desktop port (3389), and show the key fields
Test-NetConnection DC01 -Port 445; Test-NetConnection DC01 -Port 3389 -WarningAction SilentlyContinue | Format-List ComputerName, RemotePort, TcpTestSucceeded
```

```text
ComputerName     : DC01
RemoteAddress    : 192.168.56.10
RemotePort       : 445
InterfaceAlias   : Ethernet 2
SourceAddress    : 192.168.56.109
TcpTestSucceeded : True

ComputerName     : DC01
RemotePort       : 3389
TcpTestSucceeded : False
```

Port 445 is open, so file sharing can work. Port 3389, Remote Desktop, isn't: on this server nothing accepts connections there, or a firewall blocks it. For the help desk, False on a port the user needs, with ping and DNS working, is a clear escalation. The problem is the server's service or firewall, and that belongs to level 2.

### What level 1 fixes, and what it hands on

Northstar's split (made up for this course):

| Level 1 fixes | Level 2 (or the provider) gets |
|---|---|
| Cable, dock or Wi-Fi network on one PC | Anything affecting more than one desk |
| Stale DNS answers: `ipconfig /flushdns` | A DNS server that doesn't answer |
| Re-mapping a drive with the right name | A server port that is closed (TcpTestSucceeded False) |
| Wrong name in a shortcut or ticket | No DHCP answer (APIPA) on a staff network |
| Restarting the PC's own network adapter | Jitter, high latency, port flapping, interference |

When you hand a ticket on, include the evidence: the ipconfig lines, the ping and Test-NetConnection results, the error numbers and the time. Level 2 should be able to start at the layer you stopped at.

### Check your understanding

4. Ping by address works, ping by name says "could not find host". Which layer failed, and what two things do you check?
5. `net use` returns System error 1326. Is the network the problem?
6. Ping and DNS work for a server, but Test-NetConnection to its port 443 says TcpTestSucceeded False. Who gets the ticket?

## Common mistakes

**Fixing one user while the whole floor is down.** Ask the scope question first; a fault at a fault at many desks is an S1 for level 2, not a long call.

**Trusting a label for a name.** In the lab, NSLAB-DC01 was a virtual machine's label; the server's name was dc01. Check the real name.

**Reading a failed ping as "server down".** Many devices don't answer ping. Test the port the user needs.

**Stopping at nslookup's first lines.** "Server: UnKnown" and an early timeout appeared even when DNS worked in the lab; the answer is in the Name and Address lines at the end.

**Escalating without the evidence.** "Network broken" makes level 2 start over. Send the ipconfig lines, the test results and the error numbers.

## Try it

This takes about 35 minutes. Parts 1 and 2 run in a normal (not Administrator) Windows PowerShell window on your own Windows PC and change nothing. If you don't have Windows, answer them from the lab outputs in this lesson. Part 3 uses only the supplied data. Your addresses identify your network: keep them in your notebook.

**Part 1: Read your own ipconfig**

Purpose: read the lines a technician needs from a real PC.

Do: run:

**Windows PowerShell**

```powershell
# Show each adapter's link state, address, mask, gateway, DHCP server and DNS servers
ipconfig /all | Select-String "adapter","Description","DHCP Enabled","IPv4 Address","Subnet Mask","Default Gateway","DHCP Server","DNS Servers","Media State"
```

For the adapter you are connected through, write its IPv4 address, mask, default gateway, DHCP server and DNS servers, and say whether each other adapter is disconnected.

Expected: one adapter with an IPv4 address, a mask, a default gateway and DNS servers (at home the gateway and DNS server are often your router's address), and other adapters showing Media disconnected or no address.

If it differs: an address starting 169.254 means no DHCP answer: check you're really connected. Some adapters (VPN, Bluetooth, virtual machine software) appear too; that's normal.

**Part 2: Test in order**

Purpose: run the layered checks against your own gateway and a real website.

Do: replace the address below with your default gateway from Part 1, then run the three lines one at a time:

**Windows PowerShell**

```powershell
# Ping your default gateway twice (replace the address with yours from Part 1)
ping -n 2 192.168.1.1
```

**Windows PowerShell**

```powershell
# Ask DNS for the address of a well-known name
Resolve-DnsName learn.microsoft.com
```

**Windows PowerShell**

```powershell
# Test whether that site accepts a connection on the HTTPS port, 443
Test-NetConnection learn.microsoft.com -Port 443
```

Write which steps of the order of checks each command tested, and whether each passed.

Expected: replies from your gateway (address layer), one or more address lines for the name (name layer), and TcpTestSucceeded True (the service's port).

If it differs: if the gateway doesn't answer, the problem is close to you (Wi-Fi, cable, router). If the gateway answers but the name fails, it's DNS. If the name works but TcpTestSucceeded is False, a firewall or proxy may be in the way; on a work network that can be normal. If your router doesn't answer ping at all, that alone isn't a fault: compare with the name and port tests.

**Part 3: Diagnose three tickets from their evidence**

Purpose: decide the failing layer and the owner from evidence alone.

Do: for each ticket, write the failing layer, the likely cause, the fix or the escalation, and the severity.

1. One user. ipconfig: IPv4 169.254.200.4, no gateway, no DNS server. Their laptop shows connected to "NorthstarStaff". Three colleagues on the same floor have filed the same ticket in the last ten minutes.
2. One user. ipconfig normal. `ping 10.20.40.10` replies. `ping FS02` says "could not find host". The user's shortcut points at \\FS02\Projects. The asset list names the file server FILESRV02.
3. One user. ipconfig normal, ping and nslookup to the payroll server work. `Test-NetConnection payroll -Port 443` returns TcpTestSucceeded False. Payroll runs today and five people in Payroll report the same.

Expected: three short entries naming a layer, a cause, an owner and a severity.

If it differs: compare with the Try it answers at the end of the lesson.

## Summary

- Ask the scope question first: a network fault at more than one desk goes to level 2, and it is S1 when many people are blocked.
- Check in order: link, address, reach by address, reach by name, the service's port, the application; the first step that fails is where the problem is.
- `ipconfig /all` shows link state, address, mask, gateway, DHCP server and DNS servers; a 169.254 address is APIPA, meaning no DHCP answer.
- `ping` and `tracert` test reach by address; a failed ping alone doesn't prove a server is down.
- `nslookup` and `Resolve-DnsName` test names; `ipconfig /flushdns` clears cached answers, including failures; get the real name, not a label.
- `net use` maps and lists shares; error numbers (67, 1326, 1909) point at the cause, and `net helpmsg` prints their text.
- `Test-NetConnection -Port` shows whether a service accepts connections; a closed port the user needs goes to level 2 with the evidence.

### Key terms

- **APIPA:** Automatic Private IP Addressing: an address in 169.254.0.0/16 a device gives itself when no DHCP server answers.
- **DNS resolver cache:** The PC's store of recent DNS answers, including failed lookups, cleared with ipconfig /flushdns.
- **Mapped drive:** A drive letter that points at a shared folder on another computer.
- **Port test:** A check that a service on another computer accepts a connection on its port, such as Test-NetConnection -Port.

## Check your answers

1. **The PC asked for an address by DHCP and got no answer, so it gave itself an APIPA address.** The next question is which network it is on (cable, which Wi-Fi), and whether anyone else on that network has the same problem.
2. **Beyond the gateway:** the PC and its local network work, so the fault is upstream (the building's connection or the provider). That's level 2's.
3. **Because many devices and firewalls are set not to answer ping.** Test the port of the service the user needs instead.
4. **The name layer.** Check that the name is the computer's real name, and that the DNS server in ipconfig answers (nslookup); then flush the cache with ipconfig /flushdns and try again.
5. **No.** 1326 is "The user name or password is incorrect.": the connection reached the server, which refused the credentials. It's an account question.
6. **Level 2.** The network and DNS work, so the server's service or its firewall is refusing connections on 443; level 1 can't fix that, and the ticket carries the Test-NetConnection result.

**Try it answers.**

1. Part 1: your adapter's values. On the lab PC: Ethernet 2, 192.168.56.109, 255.255.255.0, no gateway (a lab-only network), DHCP server 192.168.56.100, DNS server 192.168.56.10; Ethernet disconnected.
2. Part 2: ping tests reach by address (step 3), Resolve-DnsName tests the name (step 4), Test-NetConnection -Port 443 tests the service's port (step 5). Most home PCs pass all three.
3. Part 3. Ticket 1: the address layer (APIPA: no DHCP answer on the staff Wi-Fi), and four people on one floor make it S1, Network, straight to level 2 with the ipconfig lines; nothing level 1 changes on the laptops will fix a DHCP service that isn't answering. Ticket 2: the name layer. The shortcut uses a name that isn't the server's (FS02 vs FILESRV02); confirm the real name and the address, fix the shortcut or mapping to \\FILESRV02\Projects, and test. Network, S3 if the user has another way in or S2 if blocked, level 1. Ticket 3: the service layer (port 443 closed on the payroll server) with six people blocked and a deadline today: Software or Network, S1, level 2 at once, with the Test-NetConnection result.

## Sources and further reading

Sources and facts checked as of November 28, 2026. Every output comes from the course's lab network on November 28, 2026 (Windows 11 Pro PC STUDENT, Windows Server 2025 domain controller dc01). The Wi-Fi example, NorthstarStaff, NorthstarGuest, FS02, FILESRV02 and Northstar's level 1 and level 2 split are made up for this course.

- CompTIA, [A+ Core 1 (220-1201) V15 Certification Exam Objectives](https://lecbyo.files.cmp.optimizely.com/download/34be017cb73211ef8985a6f347fbf652) (Exam Objectives Document Version 4.0): Hardware and Network Troubleshooting is 28 percent; objective 5.5 (network symptoms), 2.6 (IP addressing: private and public IPv4, IPv6, APIPA, static, dynamic, subnet mask, gateway), 2.1 (port 445 SMB, port 3389 RDP).
- CompTIA, [A+ Core 2 (220-1202) V15 Certification Exam Objectives](https://lecbyo.files.cmp.optimizely.com/download/cefedfb2b8a511ef809306d06d323538): objective 1.5 (ipconfig, ping, netstat, nslookup, net use, tracert, pathping), 1.7 (mapped drives, file servers, DNS settings, gateway).
- Microsoft Learn, Windows commands: [ipconfig](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/ipconfig) (/all; DHCP, APIPA or manual values; /flushdns discards negative cache entries), [ping](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/ping) (/n, default 4 requests of 32 bytes), [tracert](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/tracert) (/d, /h, default 30 hops), [pathping](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pathping) (100 queries per router by default), [nslookup](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/nslookup) (error messages: timed out, Nonexistent domain), [netstat](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netstat) (-a, -n), [net use](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/gg651155(v=ws.11)) (/delete, /persistent).
- Microsoft Learn, [Test-NetConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/test-netconnection) (-Port, TcpTestSucceeded) and [Resolve-DnsName](https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname).
- IETF, [RFC 3927: Dynamic Configuration of IPv4 Link-Local Addresses](https://www.rfc-editor.org/rfc/rfc3927.html): the 169.254/16 prefix for link-local addresses.

---

Previous: [Windows support tools](00-05_windows-support-tools.md) (Lesson 0.5)

[Module 0 overview](00_Module_overview.md)

Next: [Mission 0](99_Mission.md)
