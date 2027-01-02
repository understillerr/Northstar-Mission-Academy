# Hollin Vale Dental: the night of March 1

## The situation

It is Tuesday, March 2, 2027, 08:15. Ingrid, the owner, calls you, an outside analyst:

"We were broken into. Just after 22:20 a mail said the server had not answered. At 22:55 another one said: six failed sign-ins. Now our provider writes that we sent over 40 GB. Our IT firm says all is fine. I don't want only their word."

Nadia, the practice manager, sends these records.

## The evidence

**1. Windows server HVD-SRV1, event logs.** March 1, practice time (UTC-05:00). Each row: time, log, event ID, chosen fields.

```text
22:06:39 Security 4624 LogonType=3 Account=tb-silas Source=10.20.9.6
22:06:41 Security 4624 LogonType=10 Account=tb-silas Source=10.20.9.6
22:11:07 Sysmon 1 Image=C:\Install\fl-setup.exe User=HVD-SRV1\tb-silas ParentImage=C:\Windows\explorer.exe SHA256=D27B2562DF592042C72F5489B2B4C8D7BD59929A9E95153566C193B2DD7D911F
22:11:52 System 7045 ServiceName="Fernlight Agent" File="C:\Program Files\Fernlight\fl-agent.exe" StartType="auto start" Account=LocalSystem
22:11:53 Sysmon 1 Image="C:\Program Files\Fernlight\fl-agent.exe" User="NT AUTHORITY\SYSTEM" ParentImage=C:\Windows\System32\services.exe SHA256=E35CBD7517312F3DDAFAFDA04E3653293FDCBEDA6376B7EF9983B110E3966486
22:11:58 Sysmon 1 Image=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe User=HVD-SRV1\tb-silas ParentImage=C:\Install\fl-setup.exe CommandLine="powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand RwBlAHQALQBTAGUAcgB2AGkAYwBlACAARgBlAHIAbgBsAGkAZwBoAHQAQQBnAGUAbgB0ACAAfAAgAE8AdQB0AC0ARgBpAGwAZQAgAEMAOgBcAFAAcgBvAGcAcgBhAG0ARABhAHQAYQBcAEYAZQByAG4AbABpAGcAaAB0AFwAYwBoAGUAYwBrAC4AdAB4AHQA"
22:16:31 System 1074 Process=C:\Windows\System32\shutdown.exe Type=restart User=HVD-SRV1\tb-silas Reason="Application: Installation (Planned)"
22:16:58 System 6006 The Event log service was stopped.
22:21:34 System 6005 The Event log service was started.
22:22:10 Sysmon 1 Image="C:\Program Files\Fernlight\fl-agent.exe" User="NT AUTHORITY\SYSTEM" ParentImage=C:\Windows\System32\services.exe SHA256=E35CBD7517312F3DDAFAFDA04E3653293FDCBEDA6376B7EF9983B110E3966486
22:24:13 Security 4624 LogonType=3 Account=tb-silas Source=10.20.9.6
22:24:15 Security 4624 LogonType=10 Account=tb-silas Source=10.20.9.6
22:30:01 Security 4625 LogonType=3 Account=hvd-alarmtest Status=0xC000006D SubStatus=0xC0000064 Source=10.20.5.20
22:35:01 Security 4625 LogonType=3 Account=hvd-alarmtest Status=0xC000006D SubStatus=0xC0000064 Source=10.20.5.20
22:40:01 Security 4625 LogonType=3 Account=hvd-alarmtest Status=0xC000006D SubStatus=0xC0000064 Source=10.20.5.20
22:45:01 Security 4625 LogonType=3 Account=hvd-alarmtest Status=0xC000006D SubStatus=0xC0000064 Source=10.20.5.20
22:50:01 Security 4625 LogonType=3 Account=hvd-alarmtest Status=0xC000006D SubStatus=0xC0000064 Source=10.20.5.20
22:55:01 Security 4625 LogonType=3 Account=hvd-alarmtest Status=0xC000006D SubStatus=0xC0000064 Source=10.20.5.20
22:58:20 Security 4647 Account=tb-silas
```

Remote Desktop checks the password (type 3), then opens the session (type 10). `-EncodedCommand` is Base64 of UTF-16LE text.

**2. Linux machine hvd-box, system journal.** UTC. Chosen lines, with every sign-in of the night.

```text
2027-03-02T03:22:00+00:00 hvd-box srvwatch[611]: 10.20.5.10 replies again, last reply was 03:17:00, 4 checks missed, mail sent
2027-03-02T03:28:41+00:00 hvd-box sshd[2291]: Accepted publickey for tb-silas from 10.20.9.6 port 50312 ssh2: ED25519 SHA256:NJnjb4xZOiTAb/hUKknSALWaI38LFHt+1PGE48hgkVA
2027-03-02T03:30:00+00:00 hvd-box alarmtest[2310]: start: 6 tries, one every 300 s, name hvd-alarmtest, to 10.20.5.10
2027-03-02T03:55:01+00:00 hvd-box alarmtest[2310]: done: 6 tries, 6 refused (session setup failed: NT_STATUS_LOGON_FAILURE)
2027-03-02T05:00:03+00:00 hvd-box fernlight-store[702]: HVD-SRV1 agent 5.2: no earlier copy in this format, full copy started
2027-03-02T06:12:47+00:00 hvd-box fernlight-store[702]: HVD-SRV1 agent 5.2: full copy stored, 41,286,904,512 bytes
2027-03-02T07:00:01+00:00 hvd-box offsite[3120]: rsync to 203.0.113.80 started
2027-03-02T08:50:31+00:00 hvd-box offsite[3120]: sent 41,302,118,406 bytes  received 1,204,118 bytes  6,229,762.07 bytes/sec
```

`srvwatch` pings the server every minute.

**3. Firewall.** Practice time. The night's only VPN connection, then outgoing traffic per night (20:00 to 06:00), counted as whole packets with headers.

```text
2027-03-01 22:04:55 198.51.100.44:51820 [tb-silas] Peer Connection Initiated with [AF_INET]198.51.100.44:51820
2027-03-01 22:04:55 tb-silas/198.51.100.44:51820 MULTI: Learn: 10.20.9.6 -> tb-silas/198.51.100.44:51820
2027-03-01 22:59:40 tb-silas/198.51.100.44:51820 SIGTERM[soft,delayed-exit] received, client-instance exiting

night to    hvd-box to 203.0.113.80 port 22         all other outgoing, all devices
2027-02-28  02:00:01-02:05:40   2,121,407,918 bytes      298,640,551 bytes
2027-03-01  02:00:01-02:05:52   2,189,336,042 bytes      311,902,876 bytes
2027-03-02  02:00:01-03:50:31  42,836,511,209 bytes      307,455,130 bytes
```

A VPN is an encrypted connection into the practice's network; its user gets an inside address.

**4. Change ticket from the practice's own system.** UTC.

```text
CHG-0412  entered 2027-02-25 14:02 by Silas (Tarnbrook IT)
Window    2027-03-02 03:00 to 04:30
Who/where account tb-silas, by VPN from 198.51.100.44, on HVD-SRV1 (10.20.5.10) and hvd-box (10.20.5.20)
Step 1    Install Fernlight Agent 5.2, the new backup program, as an automatic LocalSystem service
          fl-setup.exe SHA256 D27B2562DF592042C72F5489B2B4C8D7BD59929A9E95153566C193B2DD7D911F
          fl-agent.exe SHA256 E35CBD7517312F3DDAFAFDA04E3653293FDCBEDA6376B7EF9983B110E3966486
Step 2    The installer runs its own check: Get-Service FernlightAgent | Out-File C:\ProgramData\Fernlight\check.txt
Step 3    Restart HVD-SRV1
Step 4    Test the sign-in alarm from hvd-box: six tries, five minutes apart, as hvd-alarmtest. No such account exists, so none can be locked.
Approved  2027-02-25 16:20 by Nadia. "I compared both SHA256 values with Fernlight's own release page today."
```

## Notes from Hollin Vale Dental

- HVD-SRV1 holds patient records and X-rays. hvd-box receives its backup and sends it offsite nightly.
- Only Nadia can approve tickets. An approved ticket can't be edited.
- The VPN is the only way in from the internet.
- Block 1 holds all events from 20:00 to 06:00 with these IDs, without doubled rows and Windows' own system accounts: 1102, 104, 4624 (types 2, 3, 7, 10), 4625, 4647, 4720, 4732, 7045, 1074, 6005, 6006, 6008, and Sysmon 1. Sysmon records PowerShell and programs outside `C:\Windows`.
- Opening files is not audited.
- Six staff PCs keep their own logs, not collected yet.
- The server's Security log overwrites events after about nine days.
- Ingrid was on leave until March 1.
- The first patient comes at 09:30.

## Your task

Tell Ingrid in plain words what happened, and how far these records let you say so. Should she shut anything down or cancel today's patients? What should be checked, and by whom?
