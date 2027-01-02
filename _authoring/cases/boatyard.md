# Marsh Lane Boatyard: the fuel readings page

## The situation

Marsh Lane Boatyard sells fuel. Rob, who looks after the server `slipway`, is at sea until Monday 20 September 2027. You stand in. On Friday 17 September, Nadia in the office writes:

"The fuel page opens, but the September list ends at 2027-09-12T02:00Z. I need every day for the supplier's invoice. Ines says something from outside is trying to get in. Is that why? And is the server all right for Sunday's restart?"

## The evidence

Ines, who may only read, collected this on `slipway` (Ubuntu 24.04) on 17 September at 13:05 UTC. Server times are UTC. Lines with `$` show what she typed.

**1. Services** (`preset` is a default, not the current setting. Process lines left out.)

```text
$ systemctl --failed
  UNIT               LOAD   ACTIVE SUB    DESCRIPTION
● tankread.service   loaded failed failed Save the fuel dock meter reading
● tidescreen.service loaded failed failed Tide screen in the hall
$ systemctl status fuelweb.service -n 0
● fuelweb.service - Fuel readings page for the office
     Loaded: loaded (/etc/systemd/system/fuelweb.service; disabled; preset: enabled)
     Active: active (running) since Mon 2027-08-30 13:14:20 UTC; 2 weeks 3 days ago
$ systemctl is-enabled tankread.timer
enabled
```

**2. The readings job** (Left out: the unit's description, entries before 13 September, routine lines.)

```text
$ systemctl cat tankread.service
[Service]
Type=oneshot
User=tankread
ExecStart=/usr/local/bin/tankread
$ journalctl -u tankread.service -o short-iso
2027-09-13T02:00:00+00:00 slipway tankread[759]: saved 2027-09-13T02:00Z
2027-09-14T02:00:00+00:00 slipway tankread[778]: saved 2027-09-14T02:00Z
2027-09-15T02:00:00+00:00 slipway tankread[840]: /usr/local/bin/tankread: 6: cannot create /srv/fuel/readings/2027-09.csv: Permission denied
2027-09-16T02:00:00+00:00 slipway tankread[859]: /usr/local/bin/tankread: 6: cannot create /srv/fuel/readings/2027-09.csv: Permission denied
2027-09-17T02:00:00+00:00 slipway tankread[919]: /usr/local/bin/tankread: 6: cannot create /srv/fuel/readings/2027-09.csv: Permission denied
```

**3. Files, and every `sudo` command since the last restart** (Left out: `total` lines and the July files.)

```text
$ ls -l /srv/fuel /srv/fuel/readings /srv/fuel/readings.old
/srv/fuel:
drwxr-xr-x 2 root     root     4096 Sep 14 22:41 readings
drwxr-xr-x 2 tankread tankread 4096 Sep  1 02:00 readings.old
/srv/fuel/readings:
-rw-r--r-- 1 root root 775 Sep 14 22:41 2027-08.csv
-rw-r--r-- 1 root root 300 Sep 14 22:41 2027-09.csv
/srv/fuel/readings.old:
-rw-r--r-- 1 tankread tankread 775 Aug 31 02:00 2027-08.csv
-rw-r--r-- 1 tankread tankread 350 Sep 14 02:00 2027-09.csv
$ zgrep -h 'COMMAND=' /var/log/auth.log* | sort
2027-08-30T13:14:20.200419+00:00 slipway sudo:      rob : TTY=pts/1 ; PWD=/home/rob ; USER=root ; COMMAND=/usr/bin/systemctl start fuelweb.service
2027-09-14T22:41:34.399217+00:00 slipway sudo:      rob : TTY=pts/1 ; PWD=/home/rob ; USER=root ; COMMAND=/usr/bin/mv /srv/fuel/readings /srv/fuel/readings.old
2027-09-14T22:41:39.080020+00:00 slipway sudo:      rob : TTY=pts/1 ; PWD=/home/rob ; USER=root ; COMMAND=/usr/bin/cp -r /srv/backup/2027-09-12/readings /srv/fuel/readings
```

**4. Remote sign-ins since the last restart** (Left out: key fingerprints. `PermitRootLogin no`: SSH refuses root even with the right password.)

```text
$ zgrep -h 'Failed password' /var/log/auth.log* | sort
2027-09-16T04:11:12.715327+00:00 slipway sshd[872]: Failed password for root from 203.0.113.77 port 38867 ssh2
(6 lines left out: same account, same address)
2027-09-16T04:11:51.620131+00:00 slipway sshd[903]: Failed password for root from 203.0.113.77 port 44793 ssh2
$ zgrep -h 'Accepted' /var/log/auth.log* | sort
2027-08-30T13:14:07.871911+00:00 slipway sshd[426]: Accepted publickey for rob from 192.168.20.14 port 60369 ssh2
2027-09-14T22:41:22.076923+00:00 slipway sshd[787]: Accepted publickey for rob from 192.168.20.14 port 37879 ssh2
2027-09-17T13:05:06.319423+00:00 slipway sshd[936]: Accepted publickey for ines from 192.168.20.31 port 39107 ssh2
$ grep -r '^PermitRootLogin' /etc/ssh/sshd_config.d/
/etc/ssh/sshd_config.d/10-yard.conf:PermitRootLogin no
```

## Notes from Marsh Lane Boatyard

- Yard time is four hours behind UTC.
- Rob's office PC is 192.168.20.14, Ines's is 192.168.20.31.
- `tankread` adds one line a day, and starts a new file on the 1st of each month.
- The dock meter shows a running total in litres. It may remember older ones; nobody knows.
- `fuelweb`, new since 30 August, shows the `readings` folder as a page. It uses its own account.
- The tide screen was taken away in July.
- A job copies the readings to `/srv/backup` every Sunday at 03:00 UTC.
- Yard diary, Tuesday 14 September, 18:45 yard time: "Put the readings folder back from Sunday's copy. Rob"
- Last restart: 29 August. Gwen, the owner, approves changes and planned the next for Sunday 19 September at 11:00 UTC.

## Your task

Answer Nadia. Say exactly what you would change, in which order, and how you will show that it works, also after Sunday. And what can she have for her invoice?
