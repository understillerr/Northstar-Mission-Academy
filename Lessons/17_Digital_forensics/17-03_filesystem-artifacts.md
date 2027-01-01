# Lesson 17.3: Filesystem artifacts and timelines

Module 17: Digital forensics · about 115 minutes · status: reviewed · facts checked 2026-12-13

## Why this matters

Television makes it look easy: someone deletes a file, an analyst types for ten seconds, and it's back, along with a perfect record of when it was made. Real disks are less obliging. In March 2021, Ted Ts'o, the maintainer of Linux's ext4 filesystem, told the kernel mailing list that ext4 already "pretty much make[s] it impossible" to recover a deleted file's contents through the filesystem's own records. And the timestamps that do survive can be forged: MITRE ATT&CK lists Timestomp (T1070.006) as a sub-technique attackers use to make new files blend in with old ones.

Neither fact means filesystem evidence is worthless. It means you have to know which records a filesystem keeps, which ones an attacker can set, which ones the system sets for itself, and what happens to a file's bytes after it's deleted. An analyst who knows that can say exactly what the disk shows and how sure they are. An analyst who doesn't will either miss the evidence or overstate it, and overstated evidence is the kind that falls apart when someone else checks it.

## Before you start

This lesson builds on these:

- Inodes, metadata and the four Linux timestamps (atime, mtime, ctime, btime), from [Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5).
- Hash verification and working copies, from [Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1).
- Forensic images and examining copies rather than originals, from [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2).
- Northstar's portal incident and its UTC timeline, from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, e2fsprogs (`debugfs`, already installed) and, optionally, The Sleuth Kit (installed below); only that install needs root or the network. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3, e2fsprogs 1.47.0 and The Sleuth Kit 4.12.1.

The Sleuth Kit isn't installed by default on Ubuntu 24.04. The next command changes your system; run it only in WSL2 or the lab guest:

**Linux**
```
# Install The Sleuth Kit
sudo apt install sleuthkit
```

If you can't install software, skip it. The teaching timeline tool in the first worked example covers the same times, and the lesson prints The Sleuth Kit's output for you to read.

Try it Part 6 also needs Autopsy, a free, open-source forensic suite for Windows from Sleuth Kit Labs (Apache 2.0 license). Install it as the PC & lab setup page "Autopsy" shows; the installer is about 1.3 GB and needs no account. Part 6 ran with Autopsy 4.23.1 on Windows 11, with the image copied from WSL2, in December 2026. Without it, do Part 6 from the outputs in Check your answers.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Read a file's MACB timestamps from a disk image and spot the patterns timestomping leaves.
- Build a filesystem timeline from an image and turn its entries into careful observations.
- Explain what deleting a file really removes, and recover data from unallocated space by carving, with a script and with Autopsy.
- Say when recovery is impossible: overwritten blocks, TRIM on solid-state drives, and wiped metadata.

## Filesystem metadata and timestamps

### The problem

Northstar's portal saves each data export as a CSV file on files02, a Linux file server, before the user downloads it. On November 4, Joe Doe (`jdoe`) imaged files02's export volume before it was rebuilt. Two questions for Jordan Lee (`jlee`), the examiner: did anything happen on files02 beyond the two exports already known from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2) (arctic-seq at 09:19 UTC and lims-samples at 11:44 UTC on November 3)? And can the timestamps on the volume be trusted? A file listing alone can't answer either: it shows one timestamp per file, and that's the one anybody can change.

### Four clocks, and who sets them

[Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5) introduced the inode's timestamps. Forensic tools usually print them as **MACB timestamps**: the four times a filesystem keeps for each file, written in a fixed order as M (modified: content last changed), A (accessed: content last read), C (changed: the inode's metadata last changed) and B (born: the file was created). A timeline entry marked `m.cb` means that at that moment the content was written, the inode changed and the file was created, but it wasn't read.

On ext4, two details matter for evidence:

- **Precision.** ext4 stores each time to the nanosecond, in an extra field beside the seconds (the kernel's ext4 documentation describes it: the upper 30 bits of the extra field hold nanoseconds). That needs inodes bigger than 128 bytes: `mkfs.ext4` makes 256-byte inodes by default, but a filesystem made with 128-byte inodes keeps whole seconds and no crtime. The kernel also stamps files from a clock that usually advances only every few milliseconds, so files written in one burst (by a single `cp -r`, say) can share a value exactly. Two files written independently, at different moments, almost never do.
- **Birth time.** On ext4, the B in MACB comes from crtime, which records when the inode was created. The kernel's ext4 documentation calls crtime a fifth timestamp, because the inode also keeps a deletion time, dtime, set when a file is deleted (dtime is whole seconds only, with no extra field). So ext4 keeps five times, and MACB shows four of them. `ls -l` doesn't show crtime, and ordinary tools never show dtime; `debugfs` shows both.

Windows' NTFS keeps four times in each file's record in the Master File Table (MFT), the table that holds one record per file: created, modified, accessed and MFT entry modified. That last one fills the C slot, so when The Sleuth Kit prints NTFS times, C means the file's MFT record changed, which isn't quite the same event as an ext4 ctime. NTFS keeps these times twice over: in the `$STANDARD_INFORMATION` attribute, which is what users see and what ordinary programs can change, and in the `$FILE_NAME` attribute, which the kernel maintains. MITRE notes that changing `$FILE_NAME` times usually means working through the kernel (harder, not impossible) and that comparing the two attributes can reveal timestomping. The tools that parse NTFS aren't available here, so this lesson uses ext4, which you can build and read as an ordinary user. The reasoning carries over.

**Timestomping** is deliberately changing a file's timestamps so it looks older, or otherwise different, than it is, usually to blend in with legitimate files in the same folder. On Linux, `touch -d` sets a chosen time and `touch -r` copies another file's times exactly. What an ordinary user can't do is choose the ctime: setting mtime is itself an inode change, so ctime jumps to the current time, and on ext4 crtime records when the file really appeared.

Even so, no single timestamp pattern proves tampering. A file born after its modification time is suspicious, but it's also exactly what happens when you copy a file with `cp -p`, unpack an archive or download a file that keeps its original date. Look for several independent signs, and say which ones you found.

### Worked example: files02's timestamps

The script below builds a small ext4 image that stands in for files02's export volume. You don't need to follow every line: it plays the part of the server's history, writing the files and setting each one's times to what the scenario needs. Everything in it is made up. It runs as an ordinary user with `mkfs.ext4` and `debugfs`, and it produces the same bytes every time, so your hash should match the one below. Then, following [Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1), it records the acquisition hash and makes a working copy:

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m17lab/fs && cd ~/m17lab/fs
# Write build-files02.py: builds files02-exports.img, a made-up ext4 image of files02's export volume with the file times the scenario needs
cat > build-files02.py <<'EOF'
#!/usr/bin/env python3
"""Teaching scenario builder for Lesson 17.3. Builds files02-exports.img, a made-up
ext4 image standing in for the export volume of Northstar's files02 server, with the
file times the scenario needs. Needs mkfs.ext4 and debugfs (e2fsprogs); no root.
Same bytes every run, so your hashes match the lesson's."""
import calendar, io, os, re, subprocess, tarfile, time

IMG = 'files02-exports.img'
UUID = '4e6f7274-6873-7461-7200-000000000017'

def epoch(text):
    return calendar.timegm(time.strptime(text, '%Y-%m-%d %H:%M:%S'))

def stamp(text):
    """'2026-11-03 09:19:02.447' (UTC) -> (seconds, nanoseconds)"""
    whole, frac = text.split('.')
    return epoch(whole), int(frac.ljust(9, '0'))

CSV = ('sample_id,site,collected_utc,depth_m\n'
       '# Synthetic Northstar training data, not real samples\n'
       'AS-0412,ridge-3,2026-10-12T14:05Z,1820\n'
       'AS-0413,ridge-3,2026-10-12T15:40Z,1845\n'
       'AS-0419,vent-7,2026-10-14T09:12Z,2210\n')
LIMS = ('sample_id,freezer,box,status\n'
        '# Synthetic Northstar training data, not real samples\n'
        'LS-1180,F2,B14,stored\nLS-1181,F2,B14,stored\nLS-1207,F4,B02,shipped\n')
buf = io.BytesIO()                      # the staging archive: a copy of the arctic-seq export
with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as tar:
    info = tarfile.TarInfo('arctic-seq-20261103.csv')
    info.size, info.mtime, info.mode = len(CSV), epoch('2026-11-03 09:19:02'), 0o644
    tar.addfile(info, io.BytesIO(CSV.encode()))
FILES = [
    ('exports/readme.txt', b'Portal exports land here and are removed after 7 days.\n'),
    ('tools/rotate.sh', b'#!/bin/sh\n# remove exports older than 7 days\n'
                        b'find /srv/exports -name "*.csv" -mtime +7 -delete\n'),
    ('exports/arctic-seq-20261103.csv', CSV.encode()),
    ('exports/lims-samples-20261103.csv', LIMS.encode()),
    ('exports/stage-0311.tar', buf.getvalue()),
    ('tools/cleanup.sh', b'#!/bin/sh\n# synthetic training artifact\nrm -f /srv/exports/stage-*.tar\n'),
]
OLD = '2025-03-14 10:02:41.338'
TIMES = {   # path: (modified, accessed, changed, born), all UTC
    '/': ('2025-03-14 09:58:12.209', '2025-03-14 09:58:12.209', '2025-03-14 09:58:12.209', '2025-03-14 09:55:00.000'),
    'lost+found': ('2025-03-14 09:55:00.000',) * 4,
    'exports': ('2026-11-03 11:53:02.611', '2026-11-03 11:53:02.611', '2026-11-03 11:53:02.611', '2025-03-14 09:58:12.104'),
    'tools': ('2026-11-03 11:51:40.218', '2026-11-03 11:51:40.218', '2026-11-03 11:51:40.218', '2025-03-14 09:58:12.209'),
    'exports/readme.txt': (OLD,) * 4,
    'tools/rotate.sh': ('2025-03-14 10:05:19.660', '2026-11-03 00:00:01.004', '2025-03-14 10:05:19.660', '2025-03-14 10:05:19.660'),
    'exports/arctic-seq-20261103.csv': ('2026-11-03 09:19:02.447', '2026-11-03 09:19:41.902', '2026-11-03 09:19:02.447', '2026-11-03 09:19:02.447'),
    'exports/lims-samples-20261103.csv': ('2026-11-03 11:44:10.380', '2026-11-03 11:44:31.056', '2026-11-03 11:44:10.380', '2026-11-03 11:44:10.380'),
    'tools/cleanup.sh': (OLD, '2026-11-03 11:53:02.590', '2026-11-03 11:52:07.950', '2026-11-03 11:51:40.218'),
}

def debugfs(cmds, now):
    env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(epoch(now)))
    subprocess.run(['debugfs', '-w', '-f', '-', IMG], input='\n'.join(cmds) + '\n',
                   env=env, capture_output=True, text=True, check=True)

def set_times(target, m, a, c, b):
    cmds = []
    for field, value in (('mtime', m), ('atime', a), ('ctime', c), ('crtime', b)):
        secs, ns = stamp(value)
        cmds += ['sif %s %s @%d' % (target, field, secs), 'sif %s %s_extra %d' % (target, field, ns << 2)]
    return cmds + ['sif %s uid 0' % target, 'sif %s gid 0' % target]

if os.path.exists(IMG):
    os.remove(IMG)
with open(IMG, 'wb') as f:
    f.truncate(16 * 1024 * 1024)
subprocess.run(['mkfs.ext4', '-q', '-F', '-b', '4096', '-U', UUID, '-E',
                'root_owner=0:0,hash_seed=' + UUID, IMG],
               env=dict(os.environ, E2FSPROGS_FAKE_TIME=str(epoch('2025-03-14 09:55:00'))), check=True)
os.makedirs('build-tmp', exist_ok=True)
cmds = ['mkdir exports', 'mkdir tools']
for path, data in FILES:
    local = os.path.join('build-tmp', os.path.basename(path))
    open(local, 'wb').write(data)
    cmds.append('write %s %s' % (local, path))
debugfs(cmds, '2026-11-03 11:51:40')
stat = subprocess.run(['debugfs', '-R', 'stat exports/stage-0311.tar', IMG],
                      capture_output=True, text=True).stdout
ino = re.search(r'Inode: (\d+)', stat).group(1)
# Delete the staging archive the way Linux's ext4 driver does: free the inode and its
# blocks, record the deletion time, and wipe the inode's size and block map.
cmds = ['rm exports/stage-0311.tar']
cmds += set_times('<%s>' % ino, '2026-11-03 11:46:05.712', '2026-11-03 11:46:05.712',
                  '2026-11-03 11:53:02.611', '2026-11-03 11:46:05.712')
cmds += ['sif <%s> %s 0' % (ino, f) for f in ('size', 'blocks', 'block[3]', 'block[4]', 'block[5]')]
cmds += ['sif <%s> block[0] 0xf30a' % ino, 'sif <%s> dtime @%d' % (ino, epoch('2026-11-03 11:53:02'))]
for path, times in TIMES.items():
    cmds += set_times(path, *times)
debugfs(cmds, '2026-11-04 14:20:00')
for name in os.listdir('build-tmp'):
    os.remove(os.path.join('build-tmp', name))
os.rmdir('build-tmp')
print('built', IMG)
EOF
# Build the image
python3 build-files02.py
# Hash the evidence image; tee shows the hash and also saves it in files02.sha256
sha256sum files02-exports.img | tee files02.sha256
# Make a working copy; everything after this reads the copy
cp files02-exports.img work.img
# Hash the copy: it should match
sha256sum work.img
```

```text
built files02-exports.img
bc5416c61e61ab536171dfb487ace85b7db861807e92c3d747161c4dcc5bd579  files02-exports.img
bc5416c61e61ab536171dfb487ace85b7db861807e92c3d747161c4dcc5bd579  work.img
```

The working copy's hash matches, so everything from here on reads `work.img`, and `debugfs` opens images read-only unless you give it `-w`. First, compare an old file the server has had since 2025 with a script in the `tools` folder that looks just as old in a listing. `debugfs -R` runs one `debugfs` request and exits; here the request is `stat`, which prints an inode's details. `2>/dev/null` hides `debugfs`'s version banner, and `grep -E` keeps only the inode and time lines. `TZ=UTC` makes `debugfs` print UTC; without it, it uses your computer's time zone:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# Make debugfs print times in UTC
export TZ=UTC
# For each of the two files:
for f in /exports/readme.txt /tools/cleanup.sh; do
  # Print its name as a heading
  echo "== $f"
  # Run one debugfs request (-R), stat, on the image; hide the banner (2>/dev/null) and keep only the inode and time lines (grep -E)
  debugfs -R "stat $f" work.img 2>/dev/null | grep -E 'Inode:|time:'
done
```

```text
== /exports/readme.txt
Inode: 14   Type: regular    Mode:  0644   Flags: 0x80000
 ctime: 0x67d3fec1:5095e200 -- Fri Mar 14 10:02:41 2025
 atime: 0x67d3fec1:5095e200 -- Fri Mar 14 10:02:41 2025
 mtime: 0x67d3fec1:5095e200 -- Fri Mar 14 10:02:41 2025
crtime: 0x67d3fec1:5095e200 -- Fri Mar 14 10:02:41 2025
== /tools/cleanup.sh
Inode: 19   Type: regular    Mode:  0644   Flags: 0x80000
 ctime: 0x6ae9cae7:e27f6600 -- Tue Nov  3 11:52:07 2026
 atime: 0x6ae9cb1e:8caabe00 -- Tue Nov  3 11:53:02 2026
 mtime: 0x67d3fec1:5095e200 -- Fri Mar 14 10:02:41 2025
crtime: 0x6ae9cacc:33f9aa00 -- Tue Nov  3 11:51:40 2026
```

Each line shows the time twice: as hexadecimal seconds and extra field (`0x67d3fec1:5095e200`), then as a readable date. The first number is seconds since January 1, 1970 UTC, in hexadecimal (`0x` marks hex). The extra field packs two things: its lowest two bits extend the seconds past the year 2038 (both are zero here), and the rest, shifted right by two bits (divided by four), is the nanoseconds. For `5095e200` that's 338,000,000 nanoseconds, the `.338` you'll see in the timeline below. Look at `cleanup.sh`:

- Its **mtime** is March 14, 2025, 10:02:41, the same date as `readme.txt`. The hexadecimal values are identical, extra field and all: `0x67d3fec1:5095e200`. The two files agree to the nanosecond. That's what copying times with `touch -r readme.txt cleanup.sh` produces, and almost never what two independent writes produce.
- Its **crtime** is November 3, 2026, 11:51:40. The file's inode came into existence twenty months after its claimed modification.
- Its **ctime** is 11:52:07, 27 seconds after it was born. Something changed its metadata then, consistent with setting its times.
- Its **atime** is 11:53:02. The file was read then. Linux mounts filesystems with `relatime` by default, which skips most atime updates to save disk writes, but the mount(8) manual says it does update atime when the previous access time is earlier than or equal to the modify or change time, and always when it's more than a day old. `touch -r` copies atime as well as mtime, and a copied 2025 atime meets both rules, so the next read updated it.

Any one of these has an innocent explanation. Together, an exact copy of another file's times, a birth twenty months later, and a ctime half a minute after birth make a careful observation: `cleanup.sh` was created at 11:51:40 UTC on November 3 and its modification time was set to match `readme.txt`. Notice what that observation doesn't say: who did it, or with what command.

Checking files one at a time doesn't scale. A **filesystem timeline** lists every timestamp of every file and folder in one chronological sequence, so activity at the same moment lines up across files. The teaching tool below builds one from the image, read-only, in a format similar to The Sleuth Kit's `mactime` output:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# Write fstimeline.py: reads every file and folder in the image with debugfs (read-only) and prints a MACB timeline, oldest first
cat > fstimeline.py <<'EOF'
#!/usr/bin/env python3
"""Teaching timeline tool for Lesson 17.3. Reads every file and folder reachable from
the root of an ext4 image with debugfs (read-only) and prints a MACB timeline, oldest
first: m = content modified, a = accessed, c = inode changed, b = born (created).
Real tools do much more: The Sleuth Kit's fls -m with mactime, or plaso."""
import re, subprocess, sys
from datetime import datetime, timezone

img = sys.argv[1]

def debugfs(cmds):
    r = subprocess.run(['debugfs', '-f', '-', img], input='\n'.join(cmds) + '\n',
                       capture_output=True, text=True)
    return [part for part in r.stdout.split('debugfs: ')[1:]]

entries, todo = {2: '/'}, [(2, '/')]
while todo:                                     # walk the directory tree
    ino, path = todo.pop()
    listing = debugfs(['ls -p <%d>' % ino])[0]
    for line in listing.splitlines():
        f = line.split('/')
        if len(f) < 7 or f[5] in ('.', '..') or f[1] == '0':
            continue
        child = int(f[1])
        name = path.rstrip('/') + '/' + f[5]
        entries[child] = name
        if f[2].startswith('040'):              # a directory: walk it too
            todo.append((child, name))

events = {}
for ino, out in zip(entries, debugfs(['stat <%d>' % i for i in entries])):
    size = re.search(r'Size: (\d+)', out).group(1)
    for field, letter in (('mtime', 'm'), ('atime', 'a'), ('ctime', 'c'), ('crtime', 'b')):
        m = re.search(r'^\s*%s: 0x([0-9a-f]+):([0-9a-f]+)' % field, out, re.M)
        secs, extra = int(m.group(1), 16), int(m.group(2), 16)
        key = (secs + ((extra & 3) << 32), extra >> 2, entries[ino], ino, size)
        events.setdefault(key, set()).add(letter)

for (secs, ns, path, ino, size), letters in sorted(events.items()):
    when = datetime.fromtimestamp(secs, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    flags = ''.join(l if l in letters else '.' for l in 'macb')
    print('%s.%03d  %s  %-36s inode %-3d %s bytes' % (when, ns // 1000000, flags, path, ino, size))
EOF
# Print the timeline of the working copy
python3 fstimeline.py work.img
```

```text
2025-03-14 09:55:00.000  ...b  /                                    inode 2   4096 bytes
2025-03-14 09:55:00.000  macb  /lost+found                          inode 11  16384 bytes
2025-03-14 09:58:12.104  ...b  /exports                             inode 12  4096 bytes
2025-03-14 09:58:12.209  mac.  /                                    inode 2   4096 bytes
2025-03-14 09:58:12.209  ...b  /tools                               inode 13  4096 bytes
2025-03-14 10:02:41.338  macb  /exports/readme.txt                  inode 14  55 bytes
2025-03-14 10:02:41.338  m...  /tools/cleanup.sh                    inode 19  71 bytes
2025-03-14 10:05:19.660  m.cb  /tools/rotate.sh                     inode 15  95 bytes
2026-11-03 00:00:01.004  .a..  /tools/rotate.sh                     inode 15  95 bytes
2026-11-03 09:19:02.447  m.cb  /exports/arctic-seq-20261103.csv     inode 16  207 bytes
2026-11-03 09:19:41.902  .a..  /exports/arctic-seq-20261103.csv     inode 16  207 bytes
2026-11-03 11:44:10.380  m.cb  /exports/lims-samples-20261103.csv   inode 17  150 bytes
2026-11-03 11:44:31.056  .a..  /exports/lims-samples-20261103.csv   inode 17  150 bytes
2026-11-03 11:51:40.218  mac.  /tools                               inode 13  4096 bytes
2026-11-03 11:51:40.218  ...b  /tools/cleanup.sh                    inode 19  71 bytes
2026-11-03 11:52:07.950  ..c.  /tools/cleanup.sh                    inode 19  71 bytes
2026-11-03 11:53:02.590  .a..  /tools/cleanup.sh                    inode 19  71 bytes
2026-11-03 11:53:02.611  mac.  /exports                             inode 12  4096 bytes
```

Read it from the bottom. The last line is the `exports` folder, changed and modified at 11:53:02.611, and no surviving file in `exports` has a time anywhere near it. A folder's modification time changes when an entry is added, removed or renamed: POSIX requires `unlink`, the call that deletes a file, to update the parent folder's modification and change times. So at 11:53:02.611, something in `exports` was most likely deleted or renamed. Twenty-one milliseconds earlier, at 11:53:02.590, `cleanup.sh` was read, and its contents include a line that removes files matching `/srv/exports/stage-*.tar`.

Now the sequence makes sense as observations and inferences:

- 11:44:10 the lims-samples export was written (observation; matches the portal log from [Scoping and building a timeline](../16_Incident_response/16-02_incident-scoping.md) (Lesson 16.2)).
- 11:51:40 `cleanup.sh` was created in `tools`; the `tools` folder changed at the same instant (observation).
- 11:52:07 `cleanup.sh`'s inode changed; with the copied mtime, this suggests its times were set then (inference).
- 11:53:02 `cleanup.sh` was read and, 21 ms later, an entry in `exports` was removed (observation); `cleanup.sh` probably ran and deleted a staging archive (inference, testable in the next section).

The other entries are normal: the volume was created in March 2025, `rotate.sh` was last read at midnight on November 3 when the nightly cleanup ran, and each export was read about half a minute after it was written, when the user downloaded it.

On a real case, you'd build this timeline with The Sleuth Kit (installed in "Before you start"; version 4.12.1 on Ubuntu 24.04). `fls` lists the names in a filesystem image: `-r` walks every folder, and `-m /` writes the list as a "body file", plain text with one line per file holding its path (with `/` in front), inode number, size and times as seconds since 1970. It includes deleted entries it can still see. `mactime -b body.txt` turns the body file into a timeline. Here it is on the same working copy, from November 3 on: `-d` prints comma-separated lines, `-z UTC` prints UTC, and `2026-11-03` is the start date. `2>/dev/null` hides two harmless Perl deprecation warnings that Ubuntu 24.04's `mactime` prints (`Old package separator "'" deprecated`, in the real run). If you didn't install The Sleuth Kit, this block fails because `fls` and `mactime` aren't found; that's expected, so read the output printed below instead. In it, Meta is the inode number and Mode is the file type and permissions:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# List every name in the image, deleted ones it can see included (-r every folder), as a body file with times (-m /)
fls -r -m / work.img > body.txt
# Turn the body file into a timeline from November 3 on (-d comma-separated, -z UTC); 2>/dev/null hides Perl warnings
mactime -b body.txt -d -z UTC 2026-11-03 2>/dev/null
```

```text
Date,Size,Type,Mode,UID,GID,Meta,File Name
Tue Nov 03 2026 00:00:01,95,.a..,r/rrw-r--r--,0,0,15,"/tools/rotate.sh"
Tue Nov 03 2026 09:19:02,207,m.cb,r/rrw-r--r--,0,0,16,"/exports/arctic-seq-20261103.csv"
Tue Nov 03 2026 09:19:41,207,.a..,r/rrw-r--r--,0,0,16,"/exports/arctic-seq-20261103.csv"
Tue Nov 03 2026 11:44:10,150,m.cb,r/rrw-r--r--,0,0,17,"/exports/lims-samples-20261103.csv"
Tue Nov 03 2026 11:44:31,150,.a..,r/rrw-r--r--,0,0,17,"/exports/lims-samples-20261103.csv"
Tue Nov 03 2026 11:46:05,0,ma.b,r/rrw-r--r--,0,0,18,"/exports/stage-0311.tar (deleted)"
Tue Nov 03 2026 11:51:40,4096,mac.,d/drwxr-xr-x,0,0,13,"/tools"
Tue Nov 03 2026 11:51:40,71,...b,r/rrw-r--r--,0,0,19,"/tools/cleanup.sh"
Tue Nov 03 2026 11:52:07,71,..c.,r/rrw-r--r--,0,0,19,"/tools/cleanup.sh"
Tue Nov 03 2026 11:53:02,4096,mac.,d/drwxr-xr-x,0,0,12,"/exports"
Tue Nov 03 2026 11:53:02,0,..c.,r/rrw-r--r--,0,0,18,"/exports/stage-0311.tar (deleted)"
Tue Nov 03 2026 11:53:02,71,.a..,r/rrw-r--r--,0,0,19,"/tools/cleanup.sh"
```

The picture puts the November 3 entries from both timelines on one clock, including the deleted archive that only `fls` could see.

![files02's export volume on November 3 between 11:43 and 11:55 UTC: the lims-samples export written at 11:44:10, stage-0311.tar born at 11:46:05 and deleted at 11:53:02, cleanup.sh born at 11:51:40 with its inode changed at 11:52:07 and read at 11:53:02.590, and the exports folder changed 21 ms later at 11:53:02.611, while cleanup.sh's modification time claims March 14, 2025](assets/17-03-files02-clock.svg)

It agrees with the teaching tool to the second (`mactime` drops the fractions) and adds a line the teaching tool couldn't see, because that tool only walks names that still exist: `/exports/stage-0311.tar (deleted)`, inode 18, with modified, accessed and born times of 11:46:05 and a change time of 11:53:02, the same second the `exports` folder changed. That's the deleted entry the next section examines. Plaso, which merges filesystem times with logs into one timeline, comes back in [Correlating evidence](17-07_evidence-correlation.md) (Lesson 17.7).

### Check your understanding

1. A file's crtime is later than its mtime. Give one innocent explanation and one suspicious one, and say what other evidence would help you choose.
2. Explain to a colleague why the identical extra field `5095e200` on the mtimes of `readme.txt` and `cleanup.sh` is stronger evidence than the matching date alone.
3. The `exports` folder's mtime is 11:53:02.611, but no file in it has that time. What does that tell you, and why can't the timeline say which file it was?

## Deleted-file recovery limits

### The problem

The timeline suggests something in `exports` was deleted at 11:53:02, and `cleanup.sh` names the likely target: a `stage-*.tar` archive. An archive in an export folder, created by an attacker and then deleted, could show exactly what was taken. Jordan needs to know whether it can be recovered, how, and how far the answer can be trusted.

### What deletion actually removes

Deleting a file on most filesystems doesn't erase its contents. It removes the directory entry (the name), marks the inode and the file's data blocks as free in the filesystem's allocation records, and, on ext4, records the deletion time. Free blocks are **unallocated space**: storage the filesystem considers available for new data, which can still hold the contents of deleted files until something overwrites them.

What ext4 does to the inode matters a great deal. Ts'o's 2021 message explains that ext4 finishes a delete with a journaled truncate, which wipes the inode's map from file positions to disk blocks. So the inode survives, with its deletion time, but no longer says where the data was. Tools such as extundelete (last released in January 2013) work around this by searching the filesystem's journal for an older copy of the inode, which can work shortly after a deletion and often doesn't.

When the filesystem's records can't lead you to the data, you look for the data itself. **File carving** is recovering files from raw storage by recognizing their contents, such as a file type's header, footer or internal structure, without relying on filesystem metadata. Carving finds data no matter what happened to the inode, but it loses what the inode held: the name, the timestamps, the owner and often the end of the file. A carved file is content without context.

Carving can only find what's still there:

- **Overwriting.** Once the filesystem reuses a freed block for new data, the old contents are gone. A busy volume reuses space quickly, which is one reason to image early and never to write to the original.
- **TRIM.** On solid-state drives, the operating system tells the drive which blocks are no longer in use, so the drive can erase them in the background. **TRIM** is that command (NVMe drives call it Deallocate), and Linux's `fstrim` tool sends it for a whole filesystem. When it's sent matters: ext4 sends it as blocks are freed only when mounted with the `discard` option, which is off by default, so many Linux systems run `fstrim` on a schedule instead, often weekly. Data deleted since the last run may still be readable. After TRIM, many drives return zeros for those blocks immediately, whether or not the flash has been physically erased yet. Elcomsoft's 2025 guide to SSD forensics explains the modes: some drives return undefined data after TRIM, some return the same value every time, and some guarantee zeros. For deleted data on a modern SSD, the honest default expectation is that carving finds nothing.
- **Encryption.** On an encrypted volume ([Encryption at rest and in transit](../09_Cryptography_and_PKI/09-07_data-encryption.md) (Lesson 9.7)), unallocated space holds ciphertext. Without the key, carving finds nothing recognizable.

### Worked example: finding the staging archive

First, what's left of the deletion in the filesystem's records. `debugfs`'s `ls -d` lists a folder's entries including deleted ones, which it shows in angle brackets. Then `stat <18>` reads the deleted inode: angle brackets around a number tell `debugfs` it's an inode number, not a name. In the listing, the number in parentheses after each inode number is that entry's record length in bytes:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# Make debugfs print times in UTC
export TZ=UTC
# List the exports folder including deleted entries (ls -d shows them in angle brackets)
debugfs -R 'ls -d /exports' work.img 2>/dev/null
# Read inode 18, the deleted entry (<18> = an inode number, not a name), keeping only its size, links, times and extents
debugfs -R 'stat <18>' work.img 2>/dev/null | grep -E 'Size:|Links:|crtime:|dtime:|EXTENTS'
```

```text
 12  (12) .    2  (12) ..    14  (20) readme.txt   
 16  (32) arctic-seq-20261103.csv    17  (4008) lims-samples-20261103.csv   
<18> (3972) stage-0311.tar   
User:     0   Group:     0   Project:     0   Size: 0
Links: 0   Blockcount: 0
Fragment:  Address: 0    Number: 0    Size: 0
crtime: 0x6ae9c97d:a9c10800 -- Tue Nov  3 11:46:05 2026
 dtime: 0x6ae9cb1e:(91ac7b00) -- Tue Nov  3 11:53:02 2026
EXTENTS:
```

The name survived: `<18> stage-0311.tar`. When ext4 removes an entry, it usually folds the entry's space into the previous one instead of erasing it, so the old name often stays readable until the folder is rewritten. You can see it here: `lims-samples-20261103.csv`'s record now runs 4008 bytes, covering the 3972 bytes where the old entry still sits. Inode 18 confirms the deletion at 11:53:02, matching the timeline (dtime has no extra field of its own, so the value in parentheses beside it is the ctime's extra field, not part of the deletion time), but its size and block count are zero and the `EXTENTS:` line is empty. The block map is gone, exactly as Ts'o described, so the inode can't lead to the data. (In this lab the builder wiped it with `debugfs` to imitate the kernel. `debugfs`'s own `rm` leaves the block map in place, so don't use it to judge what a real delete leaves.) The inode's crtime survived too: stage-0311.tar was created at 11:46:05, about seven minutes before it was deleted.

So carve. A tar archive in the common ustar format has a recognizable 512-byte header: the text `ustar` sits 257 bytes in, and the header carries the member's name, its size and a checksum: the sum of all 512 header bytes, counting the checksum's own 8 bytes as spaces. The teaching carver below scans the raw image for that header, checks the checksum to reject false matches, asks `debugfs` whether the block is in use, and saves the archive's first member. It looks only for the POSIX form of the magic, `ustar` followed by a zero byte and `00`, which Python's `tarfile` wrote here; GNU tar's usual default format writes `ustar` followed by two spaces, so this carver would miss those archives. It assumes this image's 4096-byte blocks when it works out a block number, and `debugfs`'s `testb` request reports whether one block is marked in use:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# Write carve.py: searches the image's raw bytes for tar headers, checks each, asks debugfs if its block is in use, and saves the first member
cat > carve.py <<'EOF'
#!/usr/bin/env python3
"""Teaching carver for Lesson 17.3. Searches an image's raw bytes for tar (ustar)
headers, checks each header's checksum, asks debugfs whether its block is in use,
and saves the first member. Real carvers (PhotoRec, foremost, scalpel) know
hundreds of formats; this one knows only tar."""
import hashlib, os, subprocess, sys

img, outdir = sys.argv[1], sys.argv[2]
data = open(img, 'rb').read()
os.makedirs(outdir, exist_ok=True)
found, pos = 0, data.find(b'ustar\x0000')
while pos != -1:
    start = pos - 257                            # the magic sits 257 bytes into a header
    hdr = data[start:start + 512] if start >= 0 and start % 512 == 0 else b''
    try:                                         # a false match can hold any bytes here
        stored = int(hdr[148:156].strip(b'\x00 ') or b'0', 8)
        size = int(hdr[124:136].strip(b'\x00 ') or b'0', 8)
    except ValueError:                           # not octal numbers, so not a tar header
        stored = size = -1
    actual = sum(hdr[:148]) + 32 * 8 + sum(hdr[156:])
    if len(hdr) == 512 and stored == actual:
        found += 1
        name = hdr[:100].split(b'\x00')[0].decode('utf-8', 'replace')
        body = data[start + 512:start + 512 + size]
        block = start // 4096                    # this image uses 4096-byte blocks
        state = subprocess.run(['debugfs', '-R', 'testb %d' % block, img],
                               capture_output=True, text=True).stdout.strip()
        print('tar header at byte %d (block %d): %s' % (start, block, state))
        print('  member %s, %d bytes, sha256 %s' % (name, size, hashlib.sha256(body).hexdigest()))
        safe = os.path.basename(name) or 'member-%d' % start   # never let a carved name pick the folder
        open(os.path.join(outdir, safe), 'wb').write(body)
    pos = data.find(b'ustar\x0000', pos + 1)
print('tar headers found: %d' % found)
EOF
# Carve the working copy into the folder carved
python3 carve.py work.img carved
# Read the live export file out of the image and hash it, to compare with the carved one
debugfs -R 'cat /exports/arctic-seq-20261103.csv' work.img 2>/dev/null | sha256sum
# Show the first three lines of the carved file
head -3 carved/arctic-seq-20261103.csv
# Confirm the evidence image is still unchanged
sha256sum -c files02.sha256
```

```text
tar header at byte 5312512 (block 1297): Block 1297 not in use
  member arctic-seq-20261103.csv, 207 bytes, sha256 bc348ced51cf76b4ed104c08898ca22987e2ca5f5299e4132377c2cfd0af7cc2
tar headers found: 1
bc348ced51cf76b4ed104c08898ca22987e2ca5f5299e4132377c2cfd0af7cc2  -
sample_id,site,collected_utc,depth_m
# Synthetic Northstar training data, not real samples
AS-0412,ridge-3,2026-10-12T14:05Z,1820
files02-exports.img: OK
```

The carver found one valid tar header in block 1297, which the filesystem says is not in use: it's in unallocated space, left over from a deleted file. Its member is a file named `arctic-seq-20261103.csv`, 207 bytes long, and its SHA-256 digest is identical to the live export file's. The original image still verifies, so nothing in the examination changed it.

What can Jordan now say, and with what confidence?

- **Observation:** unallocated space on files02's export volume holds a tar archive whose only member is byte-for-byte identical to the arctic-seq export.
- **Observation:** `exports` contains a deleted entry named `stage-0311.tar`, inode 18, deleted at 11:53:02 UTC, matching the folder's change in the timeline.
- **Inference, moderate to high confidence:** the carved archive is `stage-0311.tar`. Carving lost the archive's own name and times, so the link rests on the deleted entry's timing, the name pattern in `cleanup.sh`, and the absence of any other tar data, not on a record that says so.
- **Not shown:** who created the archive, whether it left files02, or where it went. Those need other evidence: network records ([Network forensics](17-06_network-forensics.md) (Lesson 17.6)) and the portal's own logs.

### Check your understanding

4. Inode 18 still exists and has a deletion time. Why can't Jordan recover the archive by following it, and what tool might still help without carving?
5. The carved file has no name, owner or timestamps of its own beyond what's inside the tar header. Why does that matter when you write up the finding?
6. A colleague says, "If files02 had been on an SSD, we'd have recovered it the same way." What would you tell them?

## Common mistakes

**Trusting the timestamp in a file listing.** `ls -l` shows the mtime, the one timestamp anyone who can write to the file can set. Read all four, including crtime, from the image.

**Treating one odd timestamp as proof.** Copies, archives and downloads routinely produce files born after their modification time. Look for several independent signs, and write down which ones you found.

**Forgetting folders.** A folder's times record when entries were added or removed. A folder change with no matching file is often the only trace of a deletion.

**Writing to the evidence while looking for deleted data.** Every new file can land on the blocks you're trying to recover. Carve from a verified working copy, never from the original or a live system.

**Promising recovery.** Overwriting, TRIM, wiped block maps and encryption can each make deleted data unrecoverable. Say what you looked for and what you found.

## Try it

This exercise takes about 65 minutes, in six parts: 35 for Parts 1 to 5 and 30 for Part 6, plus Autopsy's install. Work in `~/m17lab/fs`, after both worked examples. Parts 3 to 5 need `work.img`, `files02.sha256`, `fstimeline.py` and `carve.py` from the worked examples; if any is missing, rerun the worked examples' **Linux** blocks in order (they rebuild the same image every time). No part needs The Sleuth Kit or `sudo`; Part 6 needs Autopsy on Windows.

**Part 1: Read a raw timestamp by hand**

Purpose: decode the hexadecimal numbers `debugfs` prints, so you can check any tool's reading of a time yourself.

Do: decode `cleanup.sh`'s ctime, `0x6ae9cae7:e27f6600`, from the worked example. In Python, `0x` writes a number in hexadecimal, `& 3` keeps only the lowest two bits (the epoch bits), and `>> 2` shifts the rest right by two bits, leaving the nanoseconds:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# Decode cleanup.sh's ctime: seconds 0x6ae9cae7 as a UTC date, & 3 keeps the two epoch bits, >> 2 leaves the nanoseconds
python3 -c 'import datetime as d; print(d.datetime.fromtimestamp(0x6ae9cae7, d.timezone.utc), 0xe27f6600 & 3, 0xe27f6600 >> 2)'
```

```text
2026-11-03 11:52:07+00:00 0 950000000
```

Expected: the date and time `debugfs` printed for that ctime, in UTC, then `0` for the epoch bits and a nanosecond count that matches the `.950` in the timeline line for 11:52:07.

If it differs: check that you copied both hex values exactly, including the `0x`. A `SyntaxError` usually means a quote is missing.

**Part 2: See how the two kinds of `touch` set times**

Purpose: see what fraction of a second `touch -d` and `touch -r` leave, so you know what a zero fraction does and doesn't prove.

Do: make three small files in a scratch folder and print each one's mtime. `touch -d` sets a time you give it (read in your shell's time zone), `touch -r` copies another file's atime and mtime, and in `stat -c` the code `%n` prints the name and `%y` the full mtime:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# Make a test folder and move into it
mkdir -p touch-test && cd touch-test
# Make a reference file (its time is now)
echo reference > reference.txt
# Make a file with a chosen modification time (-d)
touch -d '2025-03-14 10:02:41' set-by-date.txt
# Make a file whose times are copied from reference.txt (-r)
touch -r reference.txt copied.txt
# Show each file's name and modification time
stat -c '%n  mtime=%y' reference.txt set-by-date.txt copied.txt
```

```text
reference.txt  mtime=2026-11-13 19:49:12.136454265 +0000
set-by-date.txt  mtime=2025-03-14 10:02:41.000000000 +0000
copied.txt  mtime=2026-11-13 19:49:12.136454265 +0000
```

Expected: `reference.txt` and `copied.txt` show the same date, time and nonzero fraction, which change on every run because they come from the clock; `set-by-date.txt` shows 10:02:41 with a fraction of `.000000000`. Then answer: what does that tell you about using a `.000000000` fraction as a sign of timestomping?

If it differs: the zone at the end of each line (such as `+0000`) is your shell's time zone, and any zone is fine, because `touch -d` read the time in the same zone. Running the block again is safe: it rewrites the same three files. To start again, run `rm -r ~/m17lab/fs/touch-test`.

**Part 3: Overwrite the deleted data on a labeled copy**

Purpose: see why overwriting ends recovery, without touching the evidence or `work.img`.

Do: copy the working image to `overwrite-test.img`, the only image this part changes. `yes 'northstar filler'` repeats that line without end and `head -c 40000` keeps the first 40,000 bytes, about ten 4096-byte blocks. `debugfs -w` opens the copy for writing, and its `write` request copies `filler.bin` into it as a new file. Then carve the copy and confirm the evidence image is unchanged:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# Make a copy that this part is allowed to change
cp work.img overwrite-test.img
# Make 40,000 bytes of filler (yes repeats the line, head -c 40000 cuts it), about ten 4096-byte blocks
yes 'northstar filler' | head -c 40000 > filler.bin
# Open the copy for writing (-w) and add filler.bin to it as a new file
debugfs -w -R 'write filler.bin exports/filler.bin' overwrite-test.img
# Remove any earlier carve output
rm -rf carved2
# Carve the changed copy
python3 carve.py overwrite-test.img carved2
# Confirm the evidence image is still unchanged
sha256sum -c files02.sha256
```

```text
debugfs 1.47.0 (5-Feb-2023)
Allocated inode: 18
tar headers found: 0
files02-exports.img: OK
```

Expected: `debugfs` reports the inode it allocated for the new file, the carver reports how many tar headers it found, and the last line is `files02-exports.img: OK`. Then answer: what did `debugfs` report, what did the carver find, and why must this be done on a copy?

If it differs: if `carve.py` or `work.img` is missing, rerun the worked examples' blocks first. The block starts from a fresh `cp` every time, so running it again gives the same result; `work.img` and the evidence image are never written. Never point `debugfs -w` at `files02-exports.img` or `work.img`.

**Part 4: Narrow the timeline and write evidence notes**

Purpose: practice turning timeline lines into an observation and an inference, each with its UTC time.

Do: keep only the timeline lines from 11:50 to 11:59 UTC on November 3. `grep` keeps the lines that contain the text you give it:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# Print the timeline and keep only lines from 11:50 to 11:59 on November 3
python3 fstimeline.py work.img | grep '2026-11-03 11:5'
```

```text
2026-11-03 11:51:40.218  mac.  /tools                               inode 13  4096 bytes
2026-11-03 11:51:40.218  ...b  /tools/cleanup.sh                    inode 19  71 bytes
2026-11-03 11:52:07.950  ..c.  /tools/cleanup.sh                    inode 19  71 bytes
2026-11-03 11:53:02.590  .a..  /tools/cleanup.sh                    inode 19  71 bytes
2026-11-03 11:53:02.611  mac.  /exports                             inode 12  4096 bytes
```

Expected: the five lines from 11:51:40.218 to 11:53:02.611 that you saw in the worked example's timeline. Then write two lines for Jordan's evidence notes from them: one observation and one inference, each with its UTC time, and a confidence level for the inference.

If it differs: if nothing prints, check that `work.img` is there; if it isn't, rerun the worked examples' blocks. `fstimeline.py` always prints UTC, whatever your shell's time zone.

**Part 5: Decide what to report and what to ask for next**

Purpose: practice the examiner's decision: what the carved archive does and doesn't show, and which evidence to request next.

Do: confirm the evidence image still verifies and recompute the carved file's digest, since a finding is only as good as the evidence behind it:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# Confirm the evidence image is unchanged
sha256sum -c files02.sha256
# Hash the carved file
sha256sum carved/arctic-seq-20261103.csv
```

```text
files02-exports.img: OK
bc348ced51cf76b4ed104c08898ca22987e2ca5f5299e4132377c2cfd0af7cc2  carved/arctic-seq-20261103.csv
```

Then write three things in your notes: (1) the finding about the carved archive, as an observation and a separate inference with a confidence level; (2) one sentence on what the evidence doesn't show; (3) two evidence requests that could test the inference or fill that gap, saying for each who holds it and what it could show.

Expected: `files02-exports.img: OK`, then the same `bc348ced...` digest the carver printed for the member.

If it differs: if `sha256sum -c` reports `FAILED`, stop and don't write the finding: the image has changed since it was hashed. In a real case you'd record the mismatch in your notes and go back to the acquired image; here, rerun the worked examples' blocks to rebuild it. If the carved file is missing, rerun the second worked example's block.

**Part 6: Check your findings in Autopsy**

Purpose: get the same findings from a forensic suite, the way you would on a real case, and see where a tool's view agrees with what you worked out by hand and where it says less. Autopsy is a free, open-source Windows program from Sleuth Kit Labs: a graphical interface to The Sleuth Kit and other open-source forensic tools, with cases, a file tree, a timeline and analysis modules.

Do: first install Autopsy as the PC & lab setup page "Autopsy" shows. Then:

1. Copy the working image to a lab folder on the Windows drive and check the copy. Autopsy doesn't copy a disk image into the case; it only points at it, so the image must stay where you put it. Change `<you>` to your Windows user name, the folder under `C:\Users`:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/fs
# Confirm the evidence image still matches its acquisition hash
sha256sum -c files02.sha256
# Put the Windows folder for this part in W (wslpath turns the Windows path into one WSL can use; change <you>)
W="$(wslpath 'C:\Users\<you>\northstar-lab\m17-autopsy')"
# Make the folder (-p: no error if it already exists)
mkdir -p "$W"
# Copy the working image there, under a name that says what it is
cp work.img "$W/files02-work.img"
# Hash the copy: it must match the acquisition hash above
sha256sum "$W/files02-work.img"
```

```text
files02-exports.img: OK
bc5416c61e61ab536171dfb487ace85b7db861807e92c3d747161c4dcc5bd579  /mnt/c/Users/<you>/northstar-lab/m17-autopsy/files02-work.img
```

2. Start Autopsy from the Start menu. In **Welcome**, click **New Case**. On **Case Information**, set **Case Name** to `files02-exports` and **Base Directory** to `C:\Users\<you>\northstar-lab\m17-autopsy\cases`, leave **Case Type** on **Single-User**, and click **Next**. If Autopsy asks to create the folder, click **Yes**. On **Optional Information**, set **Case Number** to `M17-files02` and **Examiner Name** to `lab examiner`, then click **Finish**.
3. The **Add Data Source** wizard opens. On **Select Host**, choose **Specify new host name**, type `files02` and click **Next**. Leave **Disk Image or VM File** selected and click **Next**.
4. On **Select Data Source**, set **Path** to `C:\Users\<you>\northstar-lab\m17-autopsy\files02-work.img`. Autopsy fills in your PC's own zone for **Time zone**: set it to **(GMT+0:00) UTC**, the zone the case notes use. Autopsy's guide says this setting matters most for FAT file systems, which store times without a zone; ext4 stores UTC, so here it mainly records your choice in the case. Under **Hash Values (optional)**, paste the acquisition hash, `bc5416c61e61ab536171dfb487ace85b7db861807e92c3d747161c4dcc5bd579`, into **SHA-256**. Click **Next**.
5. On **Configure Ingest**, leave **Run ingest modules on** at **All Files, Directories, and Unallocated Space**. Click **Deselect All**, then tick only **File Type Identification**, **Embedded File Extractor**, **PhotoRec Carver** and **Data Source Integrity**, and click **Next**. When the wizard says the data source has been added, click **Finish**. The four modules then run in the background, with a progress bar at the bottom right until they're done.
6. Show times in UTC too: click the gear icon above the tree, choose **Use another time zone** under **When displaying times**, and pick **(GMT+0:00) Etc/GMT**. Without it, Autopsy shows every time in your PC's zone.
7. Open the ingest inbox, the messages icon at the top right beside **Keyword Lists**, and double-click **Integrity of files02-work.img verified**. Note the result and the two hashes it lists.
8. In the tree, open **Data Sources**, **files02**, **files02-work.img**, then click **exports**. Click `stage-0311.tar` in the list and read the **File Metadata** tab below it. Then click **tools** and read `cleanup.sh`'s four times in the list.
9. Open **File Views**, **Deleted Files** and click **All**. Then open `$CarvedFiles` under **files02-work.img**, then `1`, and double-click the carved `.tar` file to see what Autopsy found inside it.
10. Right-click `arctic-seq-20261103.csv` and choose **Extract File(s)**. Keep the folder Autopsy offers, the case's `Export` folder, and click **Save**. Then hash the extracted file in WSL2:

**Linux**

```bash
# Put the case's Export folder in E (change <you>)
E="$(wslpath 'C:\Users\<you>\northstar-lab\m17-autopsy\cases\files02-exports\Export')"
# Hash the file Autopsy extracted; compare it with Part 5's digest
sha256sum "$E/arctic-seq-20261103.csv"
```

```text
bc348ced51cf76b4ed104c08898ca22987e2ca5f5299e4132377c2cfd0af7cc2  /mnt/c/Users/<you>/northstar-lab/m17-autopsy/cases/files02-exports/Export/arctic-seq-20261103.csv
```

11. Tag the two findings: right-click `arctic-seq-20261103.csv`, choose **Add File Tag**, **Notable Item (Notable)**, and do the same for `stage-0311.tar` under **Deleted Files**, **All**. Then choose **Tools**, **Generate Report**, keep **HTML Report**, click **Next** twice, choose **All Tagged Results** and click **Finish**. When it shows **Complete**, click **Close**. The report is in the case's `Reports` folder: open its `report.html` in your browser, then **Tagged Files (2)** and **Case Summary**.
12. Close the case with **Case**, **Close Case**, then close Autopsy.

Expected: step 7 shows `Result: verified` and `SHA-256 hash verified`, with the calculated and stored hashes both `bc5416c6...bd579`. In step 8, `stage-0311.tar` has a red X, **Size** `0`, both allocations **Unallocated**, **Modified**, **Accessed** and **Created** `2026-11-03 11:46:05 GMT`, and **Changed** `2026-11-03 11:53:02 GMT`. `cleanup.sh` shows **Modified** `2025-03-14 10:02:41 GMT` but **Created** `2026-11-03 11:51:40 GMT`. In step 9, **Deleted Files**, **All** lists two items, and `$CarvedFiles` holds one carved `.tar` of 11,460,608 bytes with no times, whose only member is `arctic-seq-20261103.csv`, 207 bytes. Step 10 prints Part 5's digest. In the report, **Case Summary** lists the image's **Timezone** as UTC, but the tagged files' times are in your PC's own zone, whatever step 6 says: convert them before you copy one into your notes. Write down which of your earlier findings Autopsy confirmed, what it showed that your scripts didn't, and what it showed less precisely.

If it differs: the integrity message only appears once ingest finishes. A failed check shows a yellow message and adds a **Verification Failed** result under **Analysis Results**: check that you pasted the whole 64-character hash into **SHA-256** and that step 1's copy matched, and don't write findings from that case, just as in Part 5. If the times in the tree are hours off, step 6's display zone is still your PC's own: set it again. If `$CarvedFiles` is missing, **PhotoRec Carver** wasn't ticked: choose **Tools**, **Run Ingest Modules**, and run just that module on the image. If the carved `.tar` has no member, **Embedded File Extractor** wasn't ticked: run it the same way. If `wslpath` reports an error, the path has a typo or `<you>` wasn't changed.

## Summary

- Filesystems record MACB timestamps: modified, accessed, changed and born. On ext4 they're precise to the nanosecond, and ext4 also keeps a deletion time.
- Timestomping sets the times users can control. ctime and crtime, nanosecond values copied exactly from another file, and the times on the folder around a file usually expose it, but no single pattern proves it.
- A filesystem timeline lines up every file's and folder's times, so activity at the same moment becomes visible, including deletions that leave only a folder change.
- Deletion removes the name and marks the inode and blocks free; the contents stay in unallocated space until overwritten. ext4 also wipes the inode's block map.
- File carving recovers content by recognizing it, but loses the name and timestamps, so linking a carved file to a deleted one is an inference.
- Overwriting, TRIM on SSDs and encryption can each make deleted data unrecoverable.

### Key terms

- **MACB timestamps:** The four times a filesystem keeps for each file, in a fixed order: modified (content), accessed (read), changed (inode metadata) and born (created).
- **Filesystem timeline:** A chronological list of every timestamp of every file and folder in a filesystem, used to line up activity across files.
- **Timestomping:** Deliberately changing a file's timestamps so it appears older or otherwise different, usually to blend in with legitimate files.
- **Unallocated space:** Storage a filesystem considers free, which can still hold the contents of deleted files until it's reused.
- **File carving:** Recovering files from raw storage by recognizing their content, such as headers and internal structure, without relying on filesystem metadata.
- **TRIM:** The command an operating system sends a solid-state drive to say which blocks are no longer in use, after which the drive may erase them or return zeros.

## Check your answers

1. **Innocent: the file was copied with its times preserved, unpacked from an archive or downloaded with its original date, so it was born on this disk after it was last modified elsewhere.** Suspicious: someone set its mtime back to make it look old. Helpful evidence: whether the mtime exactly matches a neighboring file (to the nanosecond), whether ctime changed shortly after birth with no content change, whether the file arrived with others in an archive, and what process logs or command history show at the birth time.
2. **Because two files written independently almost never share a nanosecond value.** A matching date could be coincidence or a common deployment day. A matching extra field means the mtime was copied from `readme.txt`, which is what `touch -r` does.
3. **An entry in `exports` was most likely added, removed or renamed at that moment,** since POSIX requires deleting a file to update its folder's modification and change times. The timeline only lists files that still have entries, so a removed file leaves the folder change but no matching line. Deleted-entry listings (`ls -d`) and deleted inodes are where to look next.
4. **ext4 wiped the inode's block map when it finished the delete,** so the inode records the deletion but not where the data was. A tool that searches the journal for an older copy of the inode, such as extundelete, might still find the map if the journal hasn't been overwritten since the deletion.
5. **The link between the carved data and `stage-0311.tar` is an inference, not a record.** The write-up should say what was carved, from which block, its hash and what it matches, and then state separately, with a confidence level, why you believe it's the deleted archive. Writing "we recovered stage-0311.tar" would claim more than the evidence shows.
6. **Probably not.** On an SSD, the freed blocks would sooner or later be trimmed, and many drives return zeros for trimmed blocks immediately, so carving would most likely find nothing. It depends on whether TRIM had been sent yet (ext4 without `discard` waits for the next scheduled `fstrim`, and files02 was imaged the day after the deletion) and how that drive handles trimmed blocks. The honest default for deleted data on a modern SSD is that it's gone.

**Try it answers.**

1. The date is November 3, 2026, 11:52:07 UTC, the epoch bits are `0`, and the nanoseconds are 950,000,000. **`e27f6600` in decimal is 3,800,000,000, and dividing by four gives 950,000,000 nanoseconds, the `.950` in the timeline,** so the tool and `debugfs` agree.
2. `reference.txt` and `copied.txt` show the same nonzero fraction (yours differs from anyone else's, because it comes from the clock), and `set-by-date.txt` shows `.000000000`. **`touch -d` without a fraction leaves zeros, but `touch -r` copies the reference file's fraction exactly,** so a zero fraction is a weak sign at best, and timestomping with `-r` leaves none. That's also why `cleanup.sh`'s fraction matched `readme.txt`'s.
3. The real run printed `Allocated inode: 18` and `tar headers found: 0`. **The new file reused the deleted archive's inode and its blocks, so the archive's contents were overwritten and carving found nothing.** If your run finds a header, the new file landed on other free blocks: which free blocks get reused isn't something you control, which is exactly why you can't promise what a volume still holds. Done on the original, this would have destroyed the evidence, which is why it's done on a labeled copy (and why investigators never write to the evidence or the live system).
4. The run prints the five entries from 11:51:40.218 to 11:53:02.611. A good pair: "Observation: at 2026-11-03 11:53:02.611 UTC the `exports` folder on files02 changed, 21 ms after `tools/cleanup.sh` was read (11:53:02.590)." "Inference (moderate confidence): `cleanup.sh` ran at about 11:53:02 UTC and deleted a file from `exports`, most likely `stage-0311.tar`."
5. **First, the hash check: only an image that still verifies supports a finding.** A good finding: "Observation: block 1297 of the working copy of files02's export volume, marked unallocated, holds a tar header whose only member, `arctic-seq-20261103.csv` (207 bytes), has the same SHA-256 digest as the live export. Inference (moderate to high confidence): this is the deleted `stage-0311.tar`, based on the deleted entry's timing, the name pattern in `cleanup.sh` and the absence of other tar data." Not shown: who created the archive, or whether it left files02. Reasonable requests: files02's authentication and audit logs for about 11:40 to 11:55 UTC on November 3, held by the server's administrators, which could show which account was logged in and what ran; and network records for files02 from 11:46 UTC on, held by the network team, which could show whether data left the server then.

6. The course's run (Autopsy 4.23.1, December 13, 2026) agreed with every earlier finding. The integrity check printed `Result: verified` with both hashes `bc5416c61e61ab536171dfb487ace85b7db861807e92c3d747161c4dcc5bd579`. `stage-0311.tar` showed as deleted with size 0, both allocations unallocated, created at 11:46:05 and changed at 11:53:02 GMT: the same birth and deletion times `debugfs` gave. `cleanup.sh` showed a 2025 modified time on a file created on November 3, 2026, the timestomping pattern from the first worked example. PhotoRec carved one `.tar` of 11,460,608 bytes, the size of all the image's unallocated space put together, and Embedded File Extractor found `arctic-seq-20261103.csv` inside it: 207 bytes, modified `2026-11-03 09:19:02 GMT`, the same as the live export's modified time, with Part 5's digest `bc348ced...7cc2`.

    **What Autopsy added: the deleted entry, the carving and the member list in one place, with tags and a report, and no scripts to write.** What it showed less precisely: its times stop at the second, so the nanosecond match between `cleanup.sh` and `readme.txt` is invisible there; the carved file has no name, times or link to `stage-0311.tar`, so that link stays your inference, exactly as in Part 5; and the HTML report printed the tagged times in the PC's own zone while its summary said UTC. Check a suite's output the way you'd check a script's.

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- Theodore Ts'o, [Re: PATCH 1/2, ext4: wipe filename upon file deletion](https://lists.openwall.net/linux-ext4/2021/03/30/1) (linux-ext4 mailing list, March 29, 2021): ext4 deletes with a journaled truncate that wipes the logical-to-physical block mapping.
- Linux kernel documentation, [ext4 inodes: Inode Timestamps](https://docs.kernel.org/filesystems/ext4/inodes.html): the extra timestamp field (two epoch bits, 30 bits of nanoseconds), crtime and dtime.
- MITRE ATT&CK, [Indicator Removal: Timestomp (T1070.006)](https://attack.mitre.org/techniques/T1070/006/) (version 2.0, last modified May 12, 2026): timestomping, NTFS `$STANDARD_INFORMATION` and `$FILE_NAME`, and detecting mismatches.
- The Open Group, [POSIX unlink()](https://pubs.opengroup.org/onlinepubs/9799919799/functions/unlink.html): a successful unlink marks the parent directory's modification and status change times for update.
- Linux man-pages, [mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html): the `relatime` option. [fstrim(8)](https://man7.org/linux/man-pages/man8/fstrim.8.html): discarding unused blocks on SSDs and thinly provisioned storage.
- extundelete, [About extundelete](https://extundelete.sourceforge.net/): recovering ext3/ext4 files from older inode copies in the journal, with no guarantee.
- Oleg Afonin, Elcomsoft, [What TRIM, DRAT, and DZAT Really Mean for SSD Forensics](https://blog.elcomsoft.com/2025/06/what-trim-drat-and-dzat-really-mean-for-ssd-forensics/) (June 2, 2025): undefined, deterministic and zero-returning reads after TRIM.
- The Sleuth Kit wiki, [Mactime output](https://wiki.sleuthkit.org/index.php?title=Mactime_output): what m, a, c and b mean on each filesystem, including NTFS's MFT Modified time as c.
- Linux kernel documentation, [ext4 General Information](https://docs.kernel.org/admin-guide/ext4.html): the `discard` mount option, off by default.
- Linux kernel documentation, [Multigrain Timestamps](https://docs.kernel.org/filesystems/multigrain-ts.html): the kernel has historically stamped inodes with a coarse clock updated every jiffy.
- GNU tar manual, [Basic Tar Format](https://www.gnu.org/software/tar/manual/html_node/Standard.html): the ustar header layout, the `ustar` and `00` magic and version, GNU's older `ustar` plus two spaces magic, and the checksum rule.
- The Sleuth Kit, [mactime](https://www.sleuthkit.org/sleuthkit/man/mactime.html): building a timeline from a body file made by `fls -m`. Run here with sleuthkit 4.12.1 from Ubuntu 24.04 (November 8, 2026).
- Sleuth Kit Labs, [Autopsy download](https://www.autopsy.com/download/) and [Autopsy 4.23.1 release](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.23.1) (May 7, 2026; `autopsy-4.23.1-64bit.msi`, SHA-256 `f0f368e10cf615a805c85248356673a00c88a5e19c3b632859a1c98569ae03b6`), and the Autopsy user guide source at that release (`docs/doxygen-user`: data sources, ingest, PhotoRec carver, data source integrity, reporting and view options; the published guide is at [sleuthkit.org](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/)), read December 13, 2026: Autopsy is a graphical interface to The Sleuth Kit and other open-source tools under the Apache 2.0 license; a case points at its disk image and doesn't copy it; optional image hashes are checked by the Data Source Integrity module; PhotoRec results appear under `$CarvedFiles`. Try it Part 6 ran on December 13, 2026 with Autopsy 4.23.1 on Windows 11.

---

Previous: [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2)

[Module 17 overview](00_Module_overview.md)

Next: [Windows and application artifacts](17-04_windows-artifacts.md) (Lesson 17.4)
