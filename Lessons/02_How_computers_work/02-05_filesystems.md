# Lesson 2.5: Files and filesystems

Module 2: How computers work · about 65 minutes · status: reviewed · facts checked 2026-10-29

## Why this matters

Northstar's research portal was defaced overnight. The web administrator swears she hasn't touched the server in weeks, and the page file's "last modified" date agrees: it says January 2024. Case closed?

Not quite. That date is a field the file's owner can set to any value, and attackers often do exactly that to make a planted file blend in with older ones. But the filesystem keeps a second timestamp that ordinary users can't set, and on this server it says the file's details changed at 02:14 last night.

Files are where attackers hide tools, plant backdoors and leave traces. Filesystems decide what metadata is recorded, which links can redirect a program to the wrong file, where data can hide, and which parts of a disk can even run programs. You can't investigate a compromised machine, or harden one, without knowing what a file really is underneath its name. This lesson shows you.

## Before you start

This lesson needs only Module 1. Run the commands in your Linux terminal as you read: your everyday WSL2 Ubuntu terminal from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), a Linux guest in that lab, or a browser terminal. Each one is shown with its real output from WSL2 Ubuntu 24.04 and explained line by line; inode numbers, times and disk sizes will differ on your machine. You'll practice the command line properly in the Linux fundamentals module.

## What you'll be able to do

- Explain the difference between a file's name, its inode and its data.
- Read the output of `ls -li` and `stat`, and explain what the access, modify and change times each record.
- Explain how hard links and symbolic links differ, and how each can surprise a program or an investigator.
- Describe partitions, filesystems and mounts, and read the output of `lsblk`, `df -h` and `mount`.
- Explain how mount options such as `noexec` and `nosuid` act as a security control.

## Files, links and metadata

### The problem

To a user, a file is a name and some contents. To the operating system, those are separate things, stored in separate places. Attackers exploit the gap: they change the name's target, edit the metadata, or keep data where the name doesn't point. To see what really happened to a file, you need to see all the parts.

### Names, inodes and data

On Linux filesystems, every file has an **inode**: a record that holds the file's **metadata**, meaning data about the file rather than its contents. According to the Linux manual, an inode records the file's type and mode, its owner and group, its size, where its data blocks are, how many links point to it and several timestamps. Each inode has an **inode number** that is unique within its filesystem.

Notice what isn't in the inode: the file's name. Names live in directories. A directory is essentially a list that maps names to inode numbers. When you open `notes.txt`, the system looks up that name in the directory, finds the inode number, then reads the inode to find the data.

That split has two consequences you'll use constantly. One file can have more than one name. And a name can point to something other than what you expected.

### Timestamps: four clocks on every file

The inode keeps several timestamps. The Linux manual defines them this way:

- **Access time (atime)** records when the file's contents were last read. Many systems mount filesystems with an option called `relatime` (the Linux default since 2.6.30) that saves disk writes by updating it only when the stored atime is no later than the file's mtime or ctime, or is more than a day old. So treat atime as approximate: it can tell you a file was read at some point after its last change, not when it was last read.
- **Modification time (mtime)** records when the file's contents last changed.
- **Change time (ctime)** records when the inode last changed: a content change, or a change to the owner, permissions or link count. It is not "creation time," despite the letter c.
- **Birth time (btime)** records when the file was created. It's newer: not every Linux filesystem supports it, and older tools don't show it.

Here's the security point. A file's owner (or root, the administrator account) can set its access and modification times to any value. Write permission alone isn't enough for that: someone who can write to the file but doesn't own it can only set both times to now. An attacker who plants a file owns it, so backdating it is easy. When they do, the system sets the change time to the current time, and the caller has no way to choose it. So a mismatch, an old mtime with a recent ctime, is a classic sign that someone backdated a file.

It's a lead, not proof. Harmless actions leave the same pattern. Copying with `cp -p`, unpacking an archive or installing software keeps each file's old mtime on purpose, and any change of owner, permissions or link count moves ctime as well. Treat the mismatch as a hypothesis to test against other evidence, as in [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5). And ctime is only as honest as the system clock: an administrator who can change the clock, or write to the raw disk, can forge it too.

### Hard links and symbolic links

A **hard link** is an additional name for the same inode. Both names are equal; neither is the "original." The inode's link count says how many names point to it, and the data is kept until that count drops to zero and no running program still has the file open. Even then, nothing is wiped at that moment: the system only marks the space as free for reuse. That's why forensic tools can sometimes recover deleted data, and why nobody can promise it: once the space is reused, or a solid-state drive has been told to discard it, the data is gone. Hard links can't point to directories and can't cross from one filesystem to another, because inode numbers are unique only within one filesystem.

A **symbolic link** (symlink) is a small separate file whose contents are a path to another name. Programs that open it are redirected to that path. Because it points to a name, not an inode, it can cross filesystems and point to directories. If the target name is deleted, the symlink is left **dangling**: it still exists, but points to nothing.

On Windows, the NTFS filesystem has a different kind of hidden corner. Every file has a default, unnamed data stream that holds its normal contents, and NTFS lets a file carry additional named streams, called **alternate data streams**, written as `filename:streamname`. Each stream has its own size. Ordinary file listings are built around the default stream, so data in a named stream is easy to overlook, which is why investigators check for streams explicitly.

The stream you'll meet most often is a useful one. When a browser or mail program saves a file from the internet, Windows adds a small stream named `Zone.Identifier` to it. That tag is called the Mark of the Web, and it's how Office knows to block macros (small programs embedded in a document) in a file that came from the internet. To look for streams, `dir /r` in a Command Prompt lists files together with their streams, and in PowerShell `Get-Item report.docx -Stream *` lists the streams of one file. Streams exist only on NTFS, so a file saved to a FAT32 USB stick carries no Mark of the Web. Module 7 covers Windows in depth.

### Worked example: a file, two links and a backdated timestamp

The first line makes an empty practice folder, `~/m2lab/links`, and moves into it. The rest create a file, give it a second name with a hard link, and make a symlink to it. Here `~` is short for your home folder. `echo "..." > notes.txt` writes the quoted text into `notes.txt`, creating the file if it's missing and replacing whatever it held. `ln` makes a hard link and `ln -s` makes a symlink; in both, the existing name comes first and the new name second. `ls -li` lists the folder in long format (`-l`) with inode numbers (`-i`).

**Linux**

```bash
# Make an empty practice folder ~/m2lab/links (-p: create the parent folders too) and, if that worked (&&), move into it
mkdir -p ~/m2lab/links && cd ~/m2lab/links
# Write the quoted text into notes.txt, creating it or replacing what it held
echo "Portal config v1" > notes.txt
# Give the same file a second name, hardlink.txt (a hard link: existing name first, new name second)
ln notes.txt hardlink.txt
# Make a symlink, shortcut.txt, that points to the name notes.txt
ln -s notes.txt shortcut.txt
# List the folder in long format (-l) with each file's inode number (-i)
ls -li
```

Output:

```text
total 8
160547 -rw-r--r-- 2 learner learner 17 Nov  9 02:51 hardlink.txt
160547 -rw-r--r-- 2 learner learner 17 Nov  9 02:51 notes.txt
160716 lrwxrwxrwx 1 learner learner  9 Nov  9 02:51 shortcut.txt -> notes.txt
```

The owner and group columns show the user `learner`; yours will show your own user name.

Read it column by column. The first number is the inode number (`ls -i` adds it). `hardlink.txt` and `notes.txt` share one inode number: they are one file with two names. The `2` after the permission string is the link count. `17` is the size in bytes: 16 characters plus the invisible newline that `echo` adds. The date is the modification time. Module 3 covers the permission string; for now only its first character matters, `-` for a regular file. `shortcut.txt` has its own inode number, starts with `l` for link, and shows where it points. Its size, 9, is the length of the path `notes.txt`. Its `rwxrwxrwx` doesn't mean anyone can change the target: Linux ignores a symlink's own permissions and applies the target's.

The picture shows what that listing means on disk.

![The directory maps three names to inode numbers. notes.txt and hardlink.txt both lead to inode 160547, which holds the owner, link count 2, size, timestamps and where the data blocks are. shortcut.txt leads to its own inode, 160716, a symlink whose contents are the name notes.txt, so it follows the name and dangles if that name is deleted.](assets/02-05-inode-links.svg)

Now look at the inode directly:

**Linux**

```bash
# Show everything the inode records about notes.txt: size, links, owner, permissions and timestamps
stat notes.txt
```

```text
  File: notes.txt
  Size: 17        	Blocks: 8          IO Block: 4096   regular file
Device: 8,48	Inode: 160547      Links: 2
Access: (0644/-rw-r--r--)  Uid: ( 1000/ learner)   Gid: ( 1000/ learner)
Access: 2026-11-09 02:51:34.972080741 +0000
Modify: 2026-11-09 02:51:34.974188113 +0000
Change: 2026-11-09 02:51:34.974188113 +0000
 Birth: 2026-11-09 02:51:34.972080741 +0000
```

`stat` prints the inode's fields. The second line has the size in bytes; `Blocks: 8` counts 512-byte units, so this 17-byte file occupies one 4,096-byte block on disk. The third line has the inode number and link count you saw in `ls -li`. Two lines start with `Access:`. The first is the permissions and owner. The second is the access time, followed by the modify, change and birth times. All four match to the second because the file was just created. Look at the fractions, though: Access and Birth end in `.972080741`, Modify and Change in `.974188113`. The shell created the empty file first, then `echo` wrote into it about two thousandths of a second later, and that write moved mtime and ctime. The `+0000` means the times are in Coordinated Universal Time, the time zone this run used; your terminal shows its own zone, such as `-0700`.

Next, change the contents, then backdate the modification time with `touch -m -d`, the way an attacker might. `touch` sets a file's timestamps: `-m` means the modification time only, and `-d` gives the date to use. `stat -c` prints only the fields you ask for: `%n` is the name, `%y` the modification time and `%z` the change time.

**Linux**

```bash
# Change the file's contents
echo "Portal config v2" > notes.txt
# Print only the name (%n), modification time (%y) and change time (%z)
stat -c '%n  mtime=%y  ctime=%z' notes.txt
# Backdate the modification time only (-m) to the date given with -d, the way an attacker might
touch -m -d "2024-01-01 09:00:00" notes.txt
# Print the name, modification time and change time again, to compare
stat -c '%n  mtime=%y  ctime=%z' notes.txt
```

```text
notes.txt  mtime=2026-11-09 02:51:34.977599074 +0000  ctime=2026-11-09 02:51:34.977599074 +0000
notes.txt  mtime=2024-01-01 09:00:00.000000000 +0000  ctime=2026-11-09 02:51:34.978519994 +0000
```

After the edit, mtime and ctime match. After `touch`, mtime claims January 2024, but ctime moved forward to the moment of the `touch`. That is the mismatch from the defaced portal. An old mtime alone proves nothing. The mtime and ctime together tell you the inode changed at 02:51 on November 9, long after the date the mtime claims. Here you know the cause was `touch`; on a real case you'd still rule out the harmless causes described above.

Finally, delete the name `notes.txt` with `rm`, then try both links with `cat`, which prints a file's contents:

**Linux**

```bash
# Delete the name notes.txt
rm notes.txt
# List the folder again with inode numbers and link counts
ls -li
# Read the file through its other name, the hard link
cat hardlink.txt
# Try to read it through the symlink, which points to the deleted name
cat shortcut.txt
```

```text
total 4
160547 -rw-r--r-- 1 learner learner 17 Jan  1  2024 hardlink.txt
160716 lrwxrwxrwx 1 learner learner  9 Nov  9 02:51 shortcut.txt -> notes.txt
Portal config v2
cat: shortcut.txt: No such file or directory
```

Read the listing first. `hardlink.txt` now shows `Jan  1  2024`: `ls -l` displays the mtime, so the backdated date is what a casual look sees (for a file that old, `ls` prints the year instead of the clock time). And `cat hardlink.txt` prints `v2`, although you never wrote to that name: the edit went into the shared inode, so every name sees it.

The data survived: the inode still has one name, `hardlink.txt`, and its link count dropped to 1. Deleting a name isn't deleting a file while another name remains. The symlink is now dangling, so `cat` fails even though `shortcut.txt` is still listed. Both behaviors matter in investigations: "I deleted it" may not mean the data is gone, and a link that looks harmless may point somewhere unexpected the moment someone creates a file at its target path.

### Check your understanding

1. A suspicious file has a modification time of March 2023 and a change time of last night. Give two explanations that fit, one malicious and one harmless. Why can't the user simply set the change time too?
2. A colleague sees two names with the same inode number in `ls -li` and deletes one to free space. Explain what those names are and why the space may not come back.
3. A new examiner opened a suspicious Windows file and saw nothing odd. Explain why they should still check for alternate data streams.

## Partitions, filesystems and mounts

### The problem

A computer's storage isn't one big bucket. It's split into pieces, each organized its own way, and stitched into a single folder tree. Attackers like to put tools wherever they can run them, and defenders can make whole areas of storage refuse to run anything. To use that control, and to know where to look for evidence, you need to see how storage is laid out.

### From disk to folder tree

A disk is divided into **partitions**, separate regions treated as independent pieces of storage. The map of where each partition starts and ends is the partition table, kept at the start of the disk. Older PCs use the Master Boot Record (MBR) format, which has only four entries. Current machines use the GUID Partition Table (GPT), which allows many more, keeps a backup copy of itself and carries checksums so damage can be detected. Each partition is formatted with a **filesystem**, the format that organizes files, directories and metadata on it. Linux commonly uses ext4; Windows uses NTFS, which Microsoft documents as supporting access control lists (per-file lists of which users may do what), a transaction log that lets the filesystem repair itself after a crash (journaling), and BitLocker, Windows' built-in drive encryption.

You'll meet a few other filesystems. USB sticks and memory cards are often formatted as FAT32 or exFAT so that almost any device can read them, and Macs use APFS. The choice matters for security. FAT32 and exFAT have no access control lists, no hard links and no alternate data streams, so permissions and stream data don't survive a copy onto them, and FAT32 can't hold a file larger than 4 GiB.

On Linux, every filesystem appears inside one tree that starts at `/`. **Mounting** attaches a filesystem to a directory in that tree, called its **mount point**. After mounting, that directory leads into the attached filesystem, and anything that was in the directory before is hidden until the filesystem is unmounted. Windows usually gives each volume a drive letter instead, such as `C:`, though it can mount volumes in folders too.

Some filesystems don't live on a disk at all. A `tmpfs` filesystem lives in memory, and its contents are lost when it's unmounted or the machine shuts down (under memory pressure the kernel may move parts of it to swap space on disk), which matters to investigators: evidence there is gone after a reboot.

### Mount options as a security control

When a filesystem is mounted, options control how the system treats it. The Linux `mount` manual defines several that matter for security:

- **noexec:** programs on this filesystem can't be run directly.
- **nosuid:** the set-user-ID and set-group-ID bits, special permission bits that let a program run with its owner's or group's privileges instead of the caller's, are ignored here. Module 3 covers them.
- **nodev:** device files, the special files that stand for hardware (such as `/dev/sdd` for a disk), aren't treated as devices when they sit on this filesystem. That stops someone from planting a fake one to reach a disk directly.
- **ro:** the filesystem is read-only.

Attackers who get a foothold often write their tools into a folder anyone can write to (a world-writable folder), such as a temporary directory. Mounting such locations with `noexec` and `nosuid` doesn't stop the write, but it stops the easy next step of running what was written there. It doesn't stop an interpreter from reading a script stored there, as in `sh /tmp/x.sh`, so it's one layer, not a complete defense, but it's cheap.

### Worked example: mapping a machine's storage

These commands were run in the same WSL2 terminal. First, the disks and partitions. `lsblk` lists block devices, meaning disks and their partitions. `-o` picks the columns and `-i` draws the tree with plain ASCII characters. Linux names disks `sda`, `sdb` and so on, and programs reach them as files under `/dev`, such as `/dev/sda`:

**Linux**

```bash
# List storage devices: -i draws the tree with plain characters, -o picks the columns
lsblk -i -o NAME,SIZE,RO,TYPE,MOUNTPOINTS
```

```text
NAME   SIZE RO TYPE MOUNTPOINTS
sda  722.9M  1 disk 
sdb     97M  1 disk /usr/lib/linux-tools/6.18.54.1-microsoft-standard-WSL2
                    /usr/src/linux-headers-6.18.54.1-microsoft-standard-WSL2
sdc      4G  0 disk [SWAP]
sdd      1T  0 disk /mnt/wslg/distro
                    /
```

WSL2 shows four whole disks and no partitions, because Windows hands its Linux whole virtual disks. `sdd` holds the root filesystem, mounted at `/`; WSL also attaches it a second time under `/mnt/wslg` for its own use. `sdc` is swap, disk space the kernel uses as overflow when RAM runs short. `sda` and `sdb` show `1` under `RO`, so they're read-only; `sdb` is mounted at folders named after WSL's kernel version. There were two of those folders in this run and only one after a later WSL update, so your count may differ. On a VM or a PC you'll usually see a disk such as `sda` with a partition such as `sda1` holding `/`, plus small partitions with no mount point. On many machines, small partitions like those hold startup code, which you'll meet in the next lesson.

Next, how full each mounted filesystem is:

**Linux**

```bash
# Report the space on the filesystem that holds /, in readable units (-h)
df -h /
```

```text
Filesystem      Size  Used Avail Use% Mounted on
/dev/sdd       1007G   19G  937G   2% /
```

`df -h /` reports only the filesystem that holds `/`: here 19G used, 2 percent full. Used and Avail don't add up to Size because ext4 by default reserves 5 percent of its blocks for the administrator. Without the `/`, `df -h` lists every mounted filesystem; on WSL2 that includes several in-memory filesystems and your Windows drives under `/mnt`, with their real sizes. A filesystem that fills to 100 percent can stop logging, which is why "disk full" is both an availability problem and an evidence problem.

Finally, the mount options:

**Linux**

```bash
# Show the filesystem mounted at /: where it is mounted, its device, its type and its mount options (-o picks the columns)
findmnt / -o TARGET,SOURCE,FSTYPE,OPTIONS
# List every mount, keeping only (grep -E) the lines for /, /dev/shm and /mnt/c
mount | grep -E ' on (/|/dev/shm|/mnt/c) '
```

```text
TARGET SOURCE   FSTYPE OPTIONS
/      /dev/sdd ext4   rw,relatime,discard,errors=remount-ro,data=ordered
/dev/sdd on / type ext4 (rw,relatime,discard,errors=remount-ro,data=ordered)
none on /dev/shm type tmpfs (rw,nosuid,nodev,noatime)
C:\ on /mnt/c type 9p (rw,noatime,aname=drvfs;path=C:\;uid=1000;gid=1000;symlinkroot=/mnt/,cache=0x5,access=client,msize=65536,trans=fd,rfd=6,wfd=6)
```

`findmnt /` shows one mount in columns: the root is the ext4 filesystem on `/dev/sdd`, read-write (`rw`). `relatime` is the access-time setting from earlier in this lesson, so atime on this machine is approximate. `discard` makes ext4 tell the underlying disk which blocks were freed by a deletion. You can ignore `errors=remount-ro` and `data=ordered` for now. Each `mount` line reads: what is mounted, where, which filesystem type, and the options in parentheses; `grep` keeps three of WSL2's many lines. The root has no `nosuid` or `noexec`, and that's correct: programs such as `sudo` and `passwd` live there and need their set-user-ID bit to work, so don't copy `nosuid` onto a normal root filesystem. Use it on locations like `/tmp`, `/dev/shm` and removable media. `/dev/shm`, a memory filesystem any program can write to, has `nosuid` and `nodev` but not `noexec` (its `noatime` means access times there are never updated). If you were hardening this machine, that's a line to question: why can programs run from a world-writable memory folder? The last line is Windows drive C:, attached at `/mnt/c` through a file-sharing protocol (`9p`) instead of as a Linux disk.

### Check your understanding

4. `lsblk` shows a brand-new, blank partition, `sdb1`, with no mount point, and nobody can save files to it. Which two things must happen before it can hold files, and what does each one do?
5. A colleague says mounting `/tmp` with `noexec` stops an attacker who can write there. Explain what the option blocks and what the attacker can still do.
6. Explain to a responder why files on a `tmpfs` filesystem have to be collected before anyone reboots the machine.

## Common mistakes

**Trusting the modification time.** A file's owner can set its mtime to any value. Compare it with the change time, which the system sets itself, before drawing conclusions about when a file was touched. Then rule out the harmless causes of an old mtime with a recent ctime, such as an unpacked archive or a copy made with `cp -p`.

**Reading ctime as "creation time."** The c stands for change: the last time the inode changed. Creation time, where it exists, is the birth time, and not every filesystem records it.

**Assuming deleting a name deletes the data.** A file with another hard link, or one a running program still has open, keeps its data. Check the link count before concluding something is gone.

**Following symlinks blindly.** A symlink can point anywhere, including to a file that doesn't exist yet or to a sensitive location. Use `ls -l` to see where a link points before a script or a person trusts it.

**Ignoring mount options when hardening.** Locking down a server while leaving world-writable folders able to run programs leaves an easy path open. Check `mount` for `noexec` and `nosuid` on temporary and shared locations.

## Try it

This exercise takes about 30 minutes. Run it in your WSL2 terminal or another Linux terminal. If you have no Linux yet, answer parts 1 to 3 and part 6 from the worked examples' output. Each part says why you're doing it, what to type, what you should see and what to do if you see something else. Write your answers down before you check them.

**Part 1: Three names, one file.**

- Purpose: see for yourself that a name and a file are different things.
- Do: run these one at a time: `mkdir -p ~/m2lab/files && cd ~/m2lab/files`, then `echo "quarterly numbers" > report.txt`, `ln report.txt copy.txt`, `ln -s report.txt link.txt` and `ls -li`. List each name, its inode number and its link count. Which names are the same file?
- Expected: three entries. Two share one inode number and show a link count of 2. The third starts with `l`, has its own inode number and ends in `-> report.txt`.
- If it differs: if `ln` complains that a name already exists, the folder isn't fresh. Run `rm report.txt copy.txt link.txt` and start the part again. If all three inode numbers differ, you typed `ln -s` twice; `copy.txt` must be made with plain `ln`. Run `pwd` and check that it prints the `m2lab/files` folder under your home folder.

**Part 2: Backdate a file and write it up.**

- Purpose: produce the mtime and ctime mismatch yourself, then record it the way [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6) taught.
- Do: `touch -m -d "2024-06-01 08:00" report.txt`, then `stat -c '%n  mtime=%y  ctime=%z' report.txt`. Write one sentence an investigator could put in an evidence note about this file. Include both times and their time zone.
- Expected: the mtime reads 2024-06-01 08:00:00 in your terminal's time zone. The ctime shows today's date and the moment you ran `touch`.
- If it differs: if both times show today, `touch` didn't run. Read its error message and check the quotes around the date. A zone other than `+0000` is normal; it's your own.

**Part 3: Delete a name.**

- Purpose: see what "deleted" means for a hard link and for a symlink.
- Do: `rm report.txt`, then `ls -li`, `cat copy.txt` and `cat link.txt`. Which `cat` works, and why?
- Expected: `copy.txt` is still listed, now with a link count of 1. One `cat` prints the text and the other reports an error.
- If it differs: if both `cat` commands fail, `copy.txt` was removed as well. Repeat parts 1 and 2, then this part.

**Part 4: A harmless mismatch.**

- Purpose: test the competing hypothesis. An old mtime with a recent ctime doesn't always mean backdating.
- Do: `cp -p copy.txt kept.txt` (`cp` copies a file; `-p` keeps the original's timestamps, permissions and owner), then `stat -c '%n  mtime=%y  ctime=%z  birth=%w' copy.txt kept.txt` (`%w` is the birth time). `kept.txt` is seconds old. What does each of its three times claim? Why did the ctime of `copy.txt` move in part 3, although you never touched that name?
- Expected: both files show the 2024 mtime. For `kept.txt`, ctime and birth show the moment of the copy. For `copy.txt`, ctime shows the moment of part 3 and birth shows the moment of part 1.
- If it differs: if `kept.txt` shows today's mtime, you left out `-p`. Run `rm kept.txt` and copy again. If birth shows `-`, your filesystem doesn't record birth times; answer from the other two.

**Part 5: Bring a dangling link back to life.**

- Purpose: see that a symlink follows a name, not a file, which is how a link can end up opening something nobody intended.
- Do: `echo "fake numbers" > report.txt`, then `cat link.txt` and `ls -li`. What does the link open now? Is the new `report.txt` the same file as `copy.txt`?
- Expected: `cat link.txt` works again and prints the new text. In the listing, `report.txt` and `copy.txt` have different inode numbers, and each has a link count of 1.
- If it differs: if `cat link.txt` still fails, check the spelling of `report.txt`; the link only works when a file with exactly that name exists in this folder.

**Part 6: Map your own storage.**

- Purpose: read `lsblk`, `df` and `findmnt` output on your own machine instead of the lesson's.
- Do: `lsblk -i -o NAME,SIZE,RO,TYPE,MOUNTPOINTS`, then `df -h /`, then `findmnt / -o SOURCE,FSTYPE`. Name the device that holds `/`, its filesystem type and how full it is. Is any disk read-only?
- Expected: on WSL2, output shaped like the worked example: whole disks, no partitions, an ext4 root. On a VM or a PC, a disk with numbered partitions under it.
- If it differs: different names and sizes are normal. If you can't find the root, look for the row whose `MOUNTPOINTS` column shows `/` on a line by itself.

**Part 7: Audit the mount options.**

- Purpose: check where this machine refuses to run programs, as you would when hardening it.
- Do: `findmnt -rn -o TARGET,OPTIONS | grep -w noexec`. Here `-r` prints plain lines, `-n` drops the header, `|` hands the list to `grep`, and `grep -w noexec` keeps the lines that contain the whole word `noexec`. Is `/dev/shm` in the list? Name one world-writable location you'd consider adding `noexec` to.
- Expected: several lines, one per mount, each with `noexec` among its options.
- If it differs: no output at all means no mount on your machine has `noexec`. That's a finding, not a mistake; write it down.

## Summary

- A file's name lives in a directory; its metadata lives in an inode; its contents live in data blocks.
- The inode records access, modification and change times, and sometimes birth time.
- A file's owner can set atime and mtime, but ctime moves to the current time when they do, so an old mtime with a recent ctime is a lead to test, not proof of backdating.
- Hard links are extra names for one inode; symlinks are separate files that point to a path and can dangle.
- NTFS alternate data streams can hold data that ordinary listings overlook.
- Disks hold partitions, partitions hold filesystems, and mounting attaches filesystems into one tree.
- Mount options such as `noexec`, `nosuid` and `nodev` are a cheap layer of defense, and `tmpfs` evidence is lost at reboot.

### Key terms

- **Inode:** The record a Linux filesystem keeps for each file, holding its metadata and the location of its data.
- **Metadata:** Data about a file, such as its owner, size, permissions and timestamps, rather than its contents.
- **Inode number:** The number that identifies an inode, unique within one filesystem.
- **Access time (atime):** When a file's contents were last read; often updated only occasionally.
- **Modification time (mtime):** When a file's contents last changed; can be set to any value by the file's owner.
- **Change time (ctime):** When a file's inode last changed; set by the system, not chosen by users.
- **Birth time (btime):** When a file was created, on filesystems that record it.
- **Hard link:** An additional name for the same inode.
- **Symbolic link:** A separate file that contains a path to another name and redirects programs that open it.
- **Dangling:** Describes a symbolic link whose target no longer exists.
- **Alternate data streams:** Additional named streams of data an NTFS file can carry beside its default contents.
- **Partitions:** Separate regions of a disk treated as independent pieces of storage.
- **Filesystem:** The format that organizes files, directories and metadata on a partition or other storage.
- **Mounting:** Attaching a filesystem to a directory in the folder tree.
- **Mount point:** The directory where a filesystem is attached.

## Check your answers

1. **Either the modification time was backdated, or a harmless action kept an old one.** Malicious: the file's owner set the mtime to look old. Harmless: the file was unpacked from an archive, installed or copied with `cp -p` last night, all of which keep the original mtime. In both cases the system sets the change time to the current time, and there's no way for the caller to choose it, so the recent ctime shows when the inode last changed. Other evidence has to decide between the two.
2. **They are hard links to the same file.** Both names point to one inode. Deleting one name lowers the link count by one; the data stays as long as at least one name (or an open program) still uses it.
3. **Because named streams can hold data that ordinary views overlook.** A file can look normal by its default contents while carrying extra data in a named stream, so an examiner checks for streams on purpose.
4. **It must be formatted with a filesystem, then mounted.** A partition is only a region of the disk. Formatting writes a filesystem such as ext4 or NTFS, which organizes files inside that region. Mounting then attaches the filesystem to a directory so programs can reach it.
5. **It stops running programs directly from that filesystem, but not writing to it.** The attacker can still store files there, including data stolen from elsewhere, and might copy a tool to a location that does allow running it. A script stored there can also still be run by handing it to an interpreter, as in `sh /tmp/x.sh`.
6. **Because `tmpfs` lives in memory.** Its contents disappear when the machine shuts down, so anything there must be collected before a reboot or it's lost.

**Try it answers.**

1. The real run on WSL2 showed `report.txt` and `copy.txt` with the same inode number and a link count of 2: they are one file with two names. `link.txt` has its own inode number, a link count of 1 and `-> report.txt`.
2. A strong answer, from the real run: "report.txt shows a modification time of 2024-06-01 08:00:00 -0700 but a change time of 2026-11-08 19:47:12 -0700, so its modification time was set after the fact." Your times and zone will differ; the gap between the two is the point.
3. `cat copy.txt` prints `quarterly numbers`: the data still has one name. `cat link.txt` fails with `No such file or directory`, because the symlink points to the name `report.txt`, which no longer exists.
4. Both files show the 2024 mtime, because `cp -p` copied the timestamp along with the contents. For `kept.txt`, ctime and birth are the moment of the copy: an old mtime with a recent ctime, and nobody backdated anything. The ctime of `copy.txt` moved in part 3 because removing the name `report.txt` lowered the inode's link count, and a link count change is an inode change. Before calling a file backdated, ask how it arrived (a copy, an archive, an install) and look for other evidence. The real run (WSL2 Ubuntu 24.04, November 12, 2026; times are UTC):

    **Linux**

    ```bash
    # Copy copy.txt to kept.txt, keeping (-p) its timestamps, owner and permissions
    cp -p copy.txt kept.txt
    # Print each file's name, modification, change and birth (%w) times
    stat -c '%n  mtime=%y  ctime=%z  birth=%w' copy.txt kept.txt
    ```

    ```text
    copy.txt  mtime=2024-06-01 08:00:00.000000000 +0000  ctime=2026-11-12 22:25:24.322253861 +0000  birth=2026-11-12 22:25:22.318253861 +0000
    kept.txt  mtime=2024-06-01 08:00:00.000000000 +0000  ctime=2026-11-12 22:25:26.337882761 +0000  birth=2026-11-12 22:25:26.334253861 +0000
    ```

5. `cat link.txt` prints the new text. The symlink never pointed to the old file, only to the name `report.txt`, so whoever creates a file with that name decides what the link opens. The new `report.txt` has its own inode number and a link count of 1: it's a different file from `copy.txt`, which still holds the old contents. The real run:

    **Linux**

    ```bash
    # Create a NEW file named report.txt
    echo "fake numbers" > report.txt
    # Read the symlink: it now opens the new report.txt
    cat link.txt
    # List the folder with inode numbers, to see the new file is a different inode
    ls -li
    ```

    ```text
    fake numbers
    total 12
    66801 -rw-r--r-- 1 learner learner 18 Jun  1  2024 copy.txt
    66806 -rw-r--r-- 1 learner learner 18 Jun  1  2024 kept.txt
    66802 lrwxrwxrwx 1 learner learner 10 Nov 12 22:25 link.txt -> report.txt
    66807 -rw-r--r-- 1 learner learner 13 Nov 12 22:25 report.txt
    ```

6. Compare your output with the worked example. On WSL2 Ubuntu 24.04 the root is `/dev/sdd` with `ext4`, a whole virtual disk with no partitions, and `df -h /` showed it 2 percent full; `sda` and `sdb` are read-only (`1` under `RO`). On a VM or a PC you'll usually see a partition such as `/dev/sda1`.
7. The real WSL2 run listed 11 mounts, all system locations such as `/proc`, `/sys`, `/dev/pts`, `/run/lock` and `/run/user`. `/dev/shm` isn't in the list (its options are `rw,nosuid,nodev,noatime`): any program can write there and still run what it wrote, so it's a good candidate. `/tmp` is another where it has its own mount; on WSL2 it's part of `/`.

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it. Every command and the Try it steps were run on WSL2 Ubuntu 24.04 as the user `learner` on November 8, 2026; inode numbers, times and sizes come from that run. Try it parts 4 and 5 were run there on November 12, 2026.


- Linux manual, [inode(7)](https://man7.org/linux/man-pages/man7/inode.7.html) (inode contents, link count, atime, mtime, ctime and btime).
- Linux manual, [utimensat(2)](https://man7.org/linux/man-pages/man2/utimensat.2.html) (setting atime and mtime; only the owner or a privileged user may set arbitrary values; ctime set to the current time).
- Linux manual, [symlink(7)](https://man7.org/linux/man-pages/man7/symlink.7.html) (hard and symbolic links, dangling links, limits on hard links).
- Linux manual, [mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html) (mount points; noexec, nosuid, nodev, ro and relatime).
- Linux manual, [unlink(2)](https://man7.org/linux/man-pages/man2/unlink.2.html) (a file's data stays until its last name is removed and no process still has it open).
- Microsoft, [NTFS overview](https://learn.microsoft.com/en-us/windows-server/storage/file-server/ntfs-overview) (journaling, access control lists, BitLocker; last updated June 18, 2025).
- Microsoft, [File streams](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams) (default and named data streams on NTFS).
- Linux manual, [tmpfs(5)](https://man7.org/linux/man-pages/man5/tmpfs.5.html) (contents live in virtual memory, may use swap, and are lost at unmount).
- Linux manual, [ext4(5)](https://man7.org/linux/man-pages/man5/ext4.5.html) (the discard mount option) and [mke2fs(8)](https://man7.org/linux/man-pages/man8/mke2fs.8.html) (5 percent of blocks reserved by default).
- Linux manual, [cp(1)](https://man7.org/linux/man-pages/man1/cp.1.html), [touch(1)](https://man7.org/linux/man-pages/man1/touch.1.html), [stat(1)](https://man7.org/linux/man-pages/man1/stat.1.html), [lsblk(8)](https://man7.org/linux/man-pages/man8/lsblk.8.html) and [findmnt(8)](https://man7.org/linux/man-pages/man8/findmnt.8.html) (the options used in the examples and in Try it).
- Microsoft, [Macros from the internet are blocked by default in Office](https://learn.microsoft.com/en-us/microsoft-365-apps/security/internet-macros-blocked) (Mark of the Web, `Zone.Identifier`, NTFS only; last updated July 17, 2026).
- Microsoft, [dir](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/dir) (`/r` displays alternate data streams) and [Get-Item](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item) (the `-Stream` parameter).
- Microsoft, [Windows and GPT FAQ](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-and-gpt-faq) (MBR's four entries; GPT's backup table and CRC32 checksums).
- Microsoft, [File System Functionality Comparison](https://learn.microsoft.com/en-us/windows/win32/fileio/filesystem-functionality-comparison) (FAT32 and exFAT: no access control lists, hard links or alternate data streams; FAT32 4 GiB file limit).
- Apple, [File system formats available in Disk Utility on Mac](https://support.apple.com/guide/disk-utility/file-system-formats-dsku19ed921c/mac) (APFS is the default on macOS 10.13 and later).

---

Previous: [The kernel boundary](02-04_kernel-and-syscalls.md) (Lesson 2.4)

[Module 2 overview](00_Module_overview.md)

Next: [Boot and hardware trust](02-06_boot-trust.md) (Lesson 2.6)
