# Lesson 3.2: Users, groups and permissions

Module 3: Linux fundamentals · about 130 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

On January 25, 2022, the security company Qualys published an advisory about a program called pkexec, which ships by default on major Linux distributions. pkexec is a setuid-root program: whoever runs it, it runs with the privileges of the root account. Qualys found a memory-corruption flaw in it that let any ordinary local user become root. The flaw had been there since pkexec was first released in May 2009.

Until patches arrived, Qualys's suggested temporary mitigation was a single permission change: remove the setuid bit from pkexec. One bit on one file decided whether every ordinary account on millions of machines could take over the whole system.

That's what this lesson is about. Linux decides who can read, change and run every file using a small set of permission bits. Defenders who can read those bits can find the risky ones (files anyone can change, programs that run as root) and fix them before an attacker uses them. That's least privilege, from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), applied to every file on the system.

## Before you start

- [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3): least privilege means giving each person and program only the access its job needs. This lesson is how Linux enforces it for files.
- You'll use the shell from The shell and the filesystem, earlier in this module, and the idea from [Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5) that every file has an inode holding its owner and mode.

Run the commands in your WSL2 Ubuntu terminal from Module 1 or in your lab guest. Everything except the `sudo` steps runs as your ordinary account, in your home folder. The outputs were captured in WSL2 Ubuntu 24.04 under an ordinary account named `learner`; file dates, sizes and the order `find` lists files in depend on the machine and the day you run them. The account-file and shared-folder outputs and Try it parts 1 to 6 were run there on November 12, 2026; Try it part 8 and the `0002` umask were checked the same day on an Ubuntu 24.04 Desktop lab guest in VirtualBox.

**You already manage Linux file permissions at work?** Answer the Check your understanding questions in "Users, groups and ordinary permissions" first. If they're easy, start at "Special permissions". One later `chown` example uses `results.txt` from the first part, so still create that file.

## What you'll be able to do

- Read the owner, group and permission bits in `ls -l` output, and explain what read, write and execute mean for files and for directories.
- Explain how the umask decides the permissions of new files.
- Identify setuid, setgid and sticky bits, and find setuid programs and world-writable directories with `find`.
- Change permissions and ownership with `chmod` and `chown`, and explain who is allowed to do each.
- Explain what `sudo` does and why it's safer than logging in as root.

## Users, groups and ordinary permissions

### The problem

A Linux system has many accounts at once: people, plus service accounts for programs like the web server. Each one should reach only what its job needs. The operating system needs a fast, simple rule to decide, for every file, who may read it, change it and run it.

### Users and groups

Every account has a **user ID (UID)**: a number the kernel uses to identify it. The name, like `learner`, is just a label for the number. Accounts also belong to one or more **groups**: named sets of users that can share access to files. The Linux manual describes a process's group list as its primary group plus supplementary groups, all used when checking file permissions.

The superuser, **root**, is the account with UID 0. Root bypasses ordinary permission checks, which is why so much of Linux security is about who can act as root. (One limit: even root can't run a file as a program unless at least one of its execute bits is set.)

The `id` command shows who you are:

**Linux**

```bash
# Show your user ID, your main group and every group you belong to
id
```

```text
uid=1000(learner) gid=1000(learner) groups=1000(learner),4(adm),24(cdrom),27(sudo),30(dip),46(plugdev),100(users)
```

This account has UID 1000 and a primary group with ID 1000, and it belongs to six more groups. Two matter here: `sudo`, which lets it use sudo (later in this lesson), and `adm`, which lets it read most system logs (you'll use that in Linux logging and auditing).

### Where accounts are recorded

Accounts and groups live in three plain text files, one line per entry:

- `/etc/passwd` lists every account: its name, UID, primary group, home folder and login shell. Despite the name, it holds no passwords today.
- `/etc/group` lists every group and its extra members.
- `/etc/shadow` holds a scrambled form of each account's password (Module 9 covers how that scrambling works). Ordinary accounts can't read it.

The `getent` command looks up one entry by name, so you don't have to read a whole file. The last line below lists two of the files themselves:

**Linux**

```bash
# Print root's line from the user account database (seven fields separated by colons)
getent passwd root
# Print the sudo group's line, which ends with its member names
getent group sudo
# Long-list the two account files to compare who may read each
ls -l /etc/passwd /etc/shadow
```

```text
root:x:0:0:root:/root:/bin/bash
sudo:x:27:learner
-rw-r--r-- 1 root root   1745 Nov 12 17:26 /etc/passwd
-rw-r----- 1 root shadow  910 Nov 12 17:26 /etc/shadow
```

The first line has seven fields separated by colons: name, a password placeholder, UID, primary group ID, a comment, home folder and login shell. An `x` in the second field means the real password data is in `/etc/shadow`. The third field is `0`: this is root.

The second line has four fields: group name, a placeholder, group ID and a comma-separated list of members. That list is how you find out who a file's group really contains: read the group name in `ls -l`, then run `getent group` on it. An account's primary group, the one in its `/etc/passwd` line, isn't repeated in that list.

In the last two lines, compare the modes. Everyone can read `/etc/passwd`, because many tools use it to turn UIDs into names. Others get nothing on `/etc/shadow`.

Not every account is a person. Debian and Ubuntu keep UIDs below 1000 for system accounts, the service accounts from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3), and number people from 1000 up. That's why the first person on a machine is usually UID 1000. A system account's shell field is often `/usr/sbin/nologin`, a program that refuses logins: the account exists to own files and run one service, not to be logged in to. When you review accounts, a second line with UID 0, or a service account with a real shell, is worth a question.

### Owner, group, others

Each file has one **owner** (a user) and one group. Its permissions are written as three sets of three bits:

- the owner's permissions,
- the group's permissions,
- everyone else's permissions ("others").

Each set has three **permission bits**: read (`r`), write (`w`) and execute (`x`). The kernel checks only one set. If you're the owner, it uses the owner bits; otherwise, if you're in the file's group, it uses the group bits; otherwise, it uses the others bits. It never falls through to a later set: if you're the owner and the owner set lacks a bit, you're refused even when the group or others set has it.

The bits mean different things for files and directories:

| Bit | On a file | On a directory |
| --- | --- | --- |
| `r` | Read the contents | List the names inside |
| `w` | Change the contents | Create, delete or rename entries inside |
| `x` | Run it as a program | Enter it and reach the files inside |

The directory row surprises people. Deleting a file is a change to the *directory* that lists it, so write permission on the directory, not the file, decides who can delete it.

The directory bits also work together. Write is useless without execute: to create, delete or rename an entry you need both `w` and `x` on the directory. Read without execute lets you list the names but not open the files behind them.

### Numbers for permissions

Each set of three bits is often written as one octal digit: read is 4, write is 2, execute is 1, added together. So `rw-` is 6, `r--` is 4 and `rwx` is 7. The mode `640` means owner `rw-` (6), group `r--` (4), others `---` (0).

### The umask

When a program creates a file, it asks for a mode, commonly `666` (read and write for everyone). The **umask** is a per-process mask of permission bits to remove from every new file. The Linux manual gives `022` as the typical default: it removes write permission for group and others, so a requested `666` becomes `644`. A new directory is requested as `777`, so the same umask leaves `755`. The umask only shapes new files and directories: it never changes existing ones, and a later `chmod` isn't limited by it. Each process has its own umask and passes a copy to the programs it starts.

### Worked example: locking down a results file

A Northstar researcher saves draft results and wants only herself to change them, her lab group to read them, and nobody else to see them. In her terminal (the first line uses `>` to save the text that `echo` prints into a new file instead of showing it):

**Linux**

```bash
# Go to your home folder, so the file is created there
cd ~
# Create a new file with one line of text
echo "draft results" > results.txt
# Long-list it to see the permissions it was created with
ls -l results.txt
# Print the umask: the bits taken away from every new file and folder
umask
```

```text
-rw-r--r-- 1 learner learner 14 Nov  9 03:20 results.txt
0022
```

Read the `ls -l` line from left to right:

1. `-` means a regular file (`d` would mean a directory).
2. `rw-` is the owner's set: read and write.
3. `r--` is the group's set: read only.
4. `r--` is the others' set: read only. Anyone on the system can read her draft.
5. `1` is the number of hard links to the file, from [Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5).
6. `learner learner` is the owner, then the group.
7. `14` is the size in bytes. After it come the time the contents last changed and the name.

The umask `0022` explains the result: the file was requested as `666`, and the umask removed group and others write, leaving `644`. The shell prints the umask with four digits; the leading `0` is the place for the special bits in the next section. This output came from WSL2. If your `umask` prints `0002` instead, the group keeps write and you'll see `-rw-rw-r--`. A terminal on an Ubuntu 24.04 Desktop guest prints `0002` (checked on the lab guest used for this course): a normal login there relaxes the umask for an account that has its own private group.

To keep others out, she sets the mode to `640`:

**Linux**

```bash
# Set the permissions in one go: 6 (rw-) owner, 4 (r--) group, 0 (---) others
chmod 640 results.txt
# Long-list the file to check the new permissions
ls -l results.txt
```

```text
-rw-r----- 1 learner learner 14 Nov  9 03:20 results.txt
```

The others set is now `---`. Only the owner can write and only the owner and group can read. That's least privilege for one file. One catch: the file's group is still `learner`, her own private group with only her in it, so her lab group can't read the file yet. She'd also have to change the file's group, which is `chown`'s job later in this lesson.

### Check your understanding

1. A file shows `-rw-r-----` with owner `maria` and group `lab`. Can `ahmed`, who is in `lab`, change it? Can `chen`, who isn't in `lab`, read it?
2. A user has write permission on a file but not on its directory. Explain to them which of changing the file and deleting it they can do, and why the answers differ.
3. What mode does a new file get if a program requests `666` and the umask is `077`?

## Special permissions

### The problem

Ordinary permissions can't express some everyday needs. Changing your own password means writing to a protected file only root may change. A shared directory like `/tmp` must let everyone create files, without letting people delete each other's. Linux solves these with three extra bits, and each one is also something a defender has to watch.

### Setuid, setgid and sticky

The Linux manual for `chmod` lists three special bits, written as a fourth octal digit in front of the usual three:

- **Setuid** (`4000`): when the file is run as a program, it runs with the privileges of the file's owner, not the person who started it. The Linux credentials manual describes this as the program's *effective* user ID being set to the owner's at launch. In `ls -l` it shows as `s` in place of the owner's `x`. Linux ignores the setuid and setgid bits on scripts (text files that an interpreter such as the shell reads and runs), so they only take effect on compiled programs.
- **Setgid** (`2000`): the same idea for the group. On a program it runs with the file's group. On a directory, new files created inside inherit the directory's group, which is handy for shared project folders. It shows as `s` in place of the group's `x`.
- **Sticky bit** (`1000`), which the manual also calls the restricted deletion flag: on a directory, a file can be deleted or renamed only by the file's owner, the directory's owner or root, even though everyone can write to the directory. It shows as `t` in place of the others' `x`.

A capital `S` or `T` in those positions means the special bit is set but the execute bit underneath it isn't. A capital `S` on a file is usually a mistake: a setuid bit on something its owner can't run.

The picture puts the whole mode string together: the ordinary bits from the first section, and the three special bits with the place each one shows up.

![A mode string taken apart. In -rw-r----- the first character is the file type, then three boxes: the owner's rw- worth 6, the group's r-- worth 4 and the others' --- worth 0, so the mode is 640, with read 4, write 2 and execute 1 marked under each bit. Below, the special bits: setuid 4 shows as s in the owner's execute place, as in -rwsr-xr-x (4755); setgid 2 as s in the group's, as in drwxrws--- (2770); sticky 1 as t in the others', as in drwxrwxrwt (1777).](assets/03-02-permission-bits.svg)

Here are two real examples on any Linux system:

**Linux**

```bash
# Long-list passwd: the s in the owner's execute place is the setuid bit
ls -l /usr/bin/passwd
# Long-list the /tmp folder itself (-d): the t at the end is the sticky bit
ls -ld /tmp
```

```text
-rwsr-xr-x 1 root root 64152 May 30  2024 /usr/bin/passwd
drwxrwxrwt 10 root root 20480 Nov  9 03:20 /tmp
```

`passwd` has `s` in the owner set. It's setuid and owned by `root`, so it runs as root, which is how an ordinary user can change their own password. `/tmp` is `rwxrwxrwx` with a `t`: everyone can create files there, and the sticky bit stops them deleting each other's. The `-d` flag tells `ls` to describe the directory itself instead of listing what's inside it.

### Why defenders care

A setuid-root program is a door from an ordinary account into root. If the program has a flaw, that door can open for anyone, which is exactly what happened with pkexec. Two defensive habits follow:

1. **Know your setuid programs.** A system should have a short, expected list. A new or unexpected one is worth investigating.
2. **Find world-writable locations.** A directory anyone can write to, without the sticky bit, lets any user replace or delete files others depend on.

`find` can search by permission bits. A `-` before the mode means all of these bits are set, whatever else is: `-perm -4000` matches files with at least the setuid bit, and `-perm -0002` matches anything others can write to. A `/` before the mode means any of these bits: `-perm /6000` matches files that are setuid, setgid or both. `-type f` keeps only regular files and `-type d` keeps only directories. `-perm -0002` also matches sticky directories like `/tmp`, which are fine; add `! -perm -1000` (`!` means not) to list only the directories without the sticky bit.

### Worked example: auditing a lab guest

A Northstar analyst audits a lab guest. First, the expected setuid programs:

**Linux**

```bash
# Find regular files (-type f) with at least the setuid bit (-perm -4000) in the two program folders, staying on one filesystem (-xdev), hiding errors and showing the first ten
find /usr/bin /usr/sbin -xdev -perm -4000 -type f 2>/dev/null | head
```

```text
/usr/bin/fusermount3
/usr/bin/chsh
/usr/bin/umount
/usr/bin/passwd
/usr/bin/mount
/usr/bin/su
/usr/bin/chfn
/usr/bin/sudo
/usr/bin/newgrp
/usr/bin/gpasswd
```

`-xdev` keeps `find` on one filesystem, `2>/dev/null` hides "permission denied" noise, and `head` shows the first ten results. Every name here is a standard tool that needs root to do its job. The analyst saves this list as a baseline, so a later check can spot anything new. (If your list includes `pkexec`, that's expected on a patched system.) This search covers only the two main program folders. Setuid helpers can also live elsewhere, for example under `/usr/lib`, so a full audit starts at `/`. You'll do that in Try it.

Next, she checks a project folder a teammate set up, which contains a copied tool and a shared directory. To follow along, the first three lines build a copy of that folder in `~/m3lab/project`: a copy of the harmless `true` program with the setuid bit, and a directory anyone can write to. Both belong to your own account, so the setuid bit gives nobody more than your own access. In the block, `&&` runs the next command only if the one before it succeeded, `mkdir -p` creates the whole path and doesn't complain if it already exists, and `4755` is `755` with the setuid digit `4` in front:

**Linux**

```bash
# Make the practice project and its shared folder and, if that worked, move into the project
mkdir -p ~/m3lab/project/shared && cd ~/m3lab/project
# Copy the harmless true program as mytool and, if that worked, set it setuid (the 4 in 4755)
cp /usr/bin/true mytool && chmod 4755 mytool
# Let anyone read, write and enter the shared folder
chmod 777 shared
# Long-list the tool to see the s bit
ls -l mytool
# Find setuid regular files under this folder
find . -perm -4000 -type f
# Find folders under this folder that others can write to (-perm -0002)
find . -type d -perm -0002
```

```text
-rwsr-xr-x 1 learner learner 26936 Nov  9 03:20 mytool
./mytool
./shared
```

Two findings. `mytool` is setuid, which nobody needed, and `shared` is a directory anyone can write to, with no sticky bit. She fixes both and checks again:

**Linux**

```bash
# Remove the setuid bit from the tool
chmod u-s mytool
# Set shared back to rwx for the owner, r-x for everyone else
chmod 755 shared
# Long-list the tool to check
ls -l mytool
# Long-list the shared folder itself
ls -ld shared
# Search for setuid files again: this time nothing should print
find . -perm -4000 -type f
```

```text
-rwxr-xr-x 1 learner learner 26936 Nov  9 03:20 mytool
drwxr-xr-x 2 learner learner 4096 Nov  9 03:20 shared
```

The `s` is gone, `shared` is no longer world-writable, and the last `find` printed nothing: no setuid files left. Checking again after a fix is the habit that matters: it turns "I changed it" into evidence.

### Check your understanding

4. In `-rwsr-xr-x`, what does the `s` mean, and whose privileges does the program run with?
5. Why does `/tmp` need the sticky bit when it's writable by everyone?
6. Explain to a colleague why removing the setuid bit from pkexec was enough to stop the flaw from giving users root, before a patch existed.

## Changing permissions safely

### The problem

Knowing which permissions are wrong is half the job. The other half is changing them without breaking things or handing out more power than intended, and knowing which changes require root.

### chmod

**chmod** changes a file's permission bits. It takes the mode in either form:

- **Numeric:** `chmod 640 file` sets all the bits at once.
- **Symbolic:** `who`, then `+`, `-` or `=`, then the bits. `who` is `u` (owner), `g` (group), `o` (others) or `a` (all). So `chmod o-r file` removes read from others, `chmod g+w file` adds write for the group, and `chmod u-s mytool` removes setuid, as in the worked example.

Symbolic mode is safer for small fixes because it changes only what you name. Numeric mode is clearer when you want an exact final state. The file's owner, or root, can run `chmod` on a file.

`chmod` works on a folder the same way, and changes only the folder itself. Add `-R` (recursive) to change the folder and everything under it. Be careful with `-R` and a numeric mode. `chmod -R 644 project` strips execute from the folder, so nobody can enter it. `chmod -R 755 project` marks every data file as a program. The symbolic capital `X` avoids both: `chmod -R u=rwX,go=rX project` gives execute only to directories and to files that are already executable.

### chown

**chown** changes a file's owner and group, written `owner:group`. `chown maria file` changes only the owner, `chown :lab file` changes only the group, and `chown maria:lab file` changes both. On a folder, `-R` applies the change to everything inside it too. Its limits are a security feature. The Linux manual for the `chown` system call says only a privileged process may change a file's owner. A file's owner may change its group, but only to a group they belong to. Otherwise, any user could hand files to someone else, for example to dodge disk quotas or to frame another user.

The same manual adds a protection: when an unprivileged user changes the owner or group of an executable, its setuid and setgid bits are cleared. A setuid program can't quietly keep its power after changing hands.

An ordinary user's attempt to give a file to root is refused. The block first returns to your home folder, where `results.txt` is:

**Linux**

```bash
# Go back to your home folder
cd ~
# Try to give your file to root: only root can change a file's owner, so this is refused
chown root results.txt
```

```text
chown: changing ownership of 'results.txt': Operation not permitted
```

Only root can change a file's owner, so the attempt fails however the file's own permissions are set.

### sudo

Some work really does need root: installing software, changing system files, fixing ownership. Logging in as root for that is risky. Everything you do has full power, nothing records which person did it, and one typo can damage the whole system.

**sudo** is the standard alternative. According to its manual, it lets an authorized user run a single command as the superuser or another user, after checking a security policy, usually the sudoers file in `/etc/sudoers`. The policy decides which users may run which commands, and whether they must enter their password. `sudo -l` lists what you're allowed to run.

After you enter your password, sudo remembers it for a while, separately for each terminal, so you aren't asked on every command. The upstream sudo manual gives that window as 5 minutes, but Ubuntu 24.04 builds sudo differently: its sudoers manual lists the default as 15 minutes. `sudo -k` ends the window early, a good habit before you step away.

Sudo also writes both allowed and refused attempts to the system log, with the account and the command; Linux logging and auditing, later in this module, shows where to read them.

That describes the classic sudo that Ubuntu 24.04 ships. From Ubuntu 25.10 onward, the default `sudo` is sudo-rs, a rewrite in Rust, and the classic program is kept under the name `sudo.ws`. sudo-rs also remembers your password for 15 minutes by default. The ideas here apply to both, but check `man sudo` on your own release for its defaults.

On Ubuntu, the policy is the root-owned file `/etc/sudoers` plus any files placed in the folder `/etc/sudoers.d`. Ubuntu's stock `/etc/sudoers` contains the rule `%sudo ALL=(ALL:ALL) ALL`, which gives full sudo rights to every member of the `sudo` group. That's why that group in your `id` output matters. Nobody edits these files with an ordinary editor, because one syntax error could lock every administrator out. The `visudo` command opens the file for you, checks the syntax when you finish, and won't save a file with an error in it.

So, compared with logging in as root, sudo gives you:

- **Least privilege in time:** root power for one command, not a whole session.
- **Least privilege in scope:** the policy can allow only specific commands.
- **Accountability:** a record of who ran what.

`sudo -l` asks for your password before it lists anything, so this lesson shows no output for it. Run it in your own terminal and read your own policy.

### Creating accounts and groups

Adding an account or a group changes `/etc/passwd`, `/etc/shadow` and `/etc/group`, so it needs root. Two low-level commands do it. They change the system, so run them only in your lab guest, after taking a snapshot:

**Linux**
```
# Create the group genome
sudo groupadd genome
# Create labtest with a home folder (-m) and the bash shell (-s), in the group genome (-G)
sudo useradd -m -s /bin/bash -G genome labtest
```

`groupadd` creates an empty group. `useradd` creates the account `labtest`: `-m` creates its home folder, `-s` sets its login shell, and `-G` lists extra groups to put it in. The new account has no password and stays locked until root sets one with `sudo passwd labtest`.

To add an account that already exists to a group, use `sudo usermod -aG genome learner`. Don't drop the `-a`: without it, `-G` replaces the account's other extra groups instead of adding to them. A new membership shows up in that user's `id` only after they log in again. Ubuntu also has a friendlier command, `adduser`, which asks you questions; the `useradd` manual itself says administrators on Debian-family systems should usually use that instead.

### Worked example: fixing a shared project folder

Northstar's lab group needs a shared folder, `/srv/projects/genome`, where every member can add files and nobody outside the group can read them. The `genome` group already exists, created with `groupadd` as above. An analyst plans the change, using sudo because `/srv` belongs to root:

1. **Owner and group:** `sudo chown root:genome /srv/projects/genome`. Root owns the folder, and the `genome` group gets the group permissions.
2. **Permissions:** `sudo chmod 2770 /srv/projects/genome`. The `2` is setgid on a directory, so new files inherit the `genome` group. `770` gives owner and group full access and others nothing.
3. **Check:** `ls -ld /srv/projects/genome` should show `drwxrws---` with group `genome`.
4. **Record it:** an evidence note with the exact commands and the `ls -ld` output, as in Writing up your work.

This change needs root and alters a system folder, so practice it only in a disposable lab guest; the last part of Try it walks you through it. The worked example after this one builds the same kind of folder in your home, where no root is needed.

Why not `777`? It would work, but it would let every account on the system read the research and delete each other's files: least privilege thrown away for convenience. Why setgid? Without it, each new file would get its creator's own group, and other members might not be able to read it.

### Worked example: a shared folder in your home

You can practice the same two steps without root, because the folder is yours and so is the group. A file's owner may change its group to any group the owner belongs to. The `id` output earlier lists `adm`, so this example uses it. `adm` is only a stand-in for a team group here. If your `id` doesn't list it, use any group it does list other than your own.

**Linux**

```bash
# Make a practice folder, genome
mkdir -p ~/m3lab/genome
# Change only the folder's group (the part after :) to adm, a group you are in
chown :adm ~/m3lab/genome
# Set the folder setgid (the 2) so new files inherit its group; 770 gives owner and group full access, others nothing
chmod 2770 ~/m3lab/genome
# Long-list the folder itself to see the s in the group's execute place
ls -ld ~/m3lab/genome
# Create a file inside it
echo "sample 1" > ~/m3lab/genome/sample.txt
# Long-list the new file to see which group it got
ls -l ~/m3lab/genome/sample.txt
```

```text
drwxrws--- 2 learner adm 4096 Nov 13 00:44 /home/learner/m3lab/genome
-rw-r--r-- 1 learner adm 9 Nov 13 00:44 /home/learner/m3lab/genome/sample.txt
```

Read two things. The folder's line should start `drwxrws---` and name the group `adm`: the `s` in the group set is setgid. The file's line should name the group `adm` too, although you never set it. It inherited the folder's group instead of your own primary group. That's what makes the folder work for a team.

Now try to hand the folder to a group you aren't in:

**Linux**

```bash
# Try to change the folder's group to root, a group you are not in: refused
chown :root ~/m3lab/genome
```

```text
chown: changing group of '/home/learner/m3lab/genome': Operation not permitted
```

The kernel refuses, because your account isn't a member of the `root` group. Giving a folder to a group you don't belong to, or building it under `/srv`, is where sudo comes in.

### Check your understanding

7. A user wants to hand a file to a colleague with `chown` and gets "Operation not permitted." Explain why Linux refuses.
8. A colleague logs in as root for all admin work because sudo feels slower. Explain what they give up by not using sudo.
9. A teammate runs `chmod -R 644 project` to tidy up a folder, and now nobody can get into it. Why, and what single command would have set the files and the folders correctly?

## Common mistakes

**Using `chmod 777` to "fix" a permission error.** It makes the file or directory writable by every account on the system. Find out *who* needs access, then grant only that, usually with a group.

**Forgetting that deleting is a directory permission.** A file can be read-only and still be deleted by anyone who can write to its directory. Check the directory's permissions, and use the sticky bit on shared directories.

**Ignoring setuid programs.** Every setuid-root program is a path to root if it has a flaw. Keep a baseline list, and investigate anything new.

**Running everything as root.** A root shell turns every typo into a system-wide problem and leaves no record of who did what. Use `sudo` for the specific commands that need it.

**Not checking after a change.** Run `ls -l` or `find` again to confirm the result. A fix you haven't verified is a guess.

## Try it

This exercise takes about 45 minutes. Parts 1 to 7 work in your WSL2 terminal or your lab guest, as your ordinary account. They only read information or change files under `~/m3lab` in your home folder; `sudo -l` only lists your policy. Part 8 changes the system and is for the lab guest only. Keep a notes file open and write down what each part asks for.

**Part 1: who you are, and where that's recorded**

Purpose: Read your own identity and find it in the account files.

Do: Run the block. Write down your UID, your groups, and the members of the `sudo` group.

**Linux**

```bash
# Show your user ID and groups
id
# Print root's line from the account database
getent passwd root
# Print the sudo group's line
getent group sudo
# Long-list the two account files
ls -l /etc/passwd /etc/shadow
# Try to read the password hash file as an ordinary user: refused
cat /etc/shadow
```

Expected: `id` prints one line with your UID and groups. The `root` line has seven colon-separated fields with `0` in the third. The `sudo` line ends with a list of member names. `/etc/passwd` is readable by others and `/etc/shadow` isn't, so the last command is refused with a permission error.

If it differs: If `cat /etc/shadow` prints the file, you're working as root. Type `exit` to get back to your ordinary account before you go on. If `getent group sudo` prints nothing, your system has no group of that name; some distributions call it `wheel`.

**Part 2: the umask and new files**

Purpose: See the umask shape a new file and a new folder, then change it and see the result change.

Do: Run the first block and explain both modes from the umask. Then run the second block.

**Linux**

```bash
# Make a practice folder and, if that worked, move into it
mkdir -p ~/m3lab/tryit && cd ~/m3lab/tryit
# Print the current umask
umask
# Create a file
echo test > a.txt
# Create a folder
mkdir d1
# Long-list the new file and the new folder itself (-d)
ls -ld a.txt d1
```

**Linux**

```bash
# Set the umask to 077 (new files get no access for group and others) for this terminal
umask 077
# Create another file
echo test > b.txt
# Long-list it to see the effect
ls -l b.txt
# Put the umask back to its usual value
umask 022
```

Expected: With umask `0022`, `a.txt` shows `-rw-r--r--` and `d1` shows `drwxr-xr-x`. After `umask 077`, `b.txt` shows `-rw-------`. The last line puts the umask back.

If it differs: If the first `umask` printed `0002`, expect `-rw-rw-r--` and `drwxrwxr-x`, and finish with `umask 002` instead of `umask 022`. If `b.txt` isn't `-rw-------`, it probably existed already: the umask only applies when a file is created. A umask you set lasts only for that terminal, so closing the terminal also restores it.

**Part 3: the directory decides who can delete**

Purpose: Prove that deleting a file is controlled by the directory, not the file.

Do: Stay in `~/m3lab/tryit`. Run the first block, note what happens, then run the second.

**Linux**

```bash
# Make a folder
mkdir box
# Create a file inside it
echo keep > box/note.txt
# Take the write bit away from you, the owner, on the folder
chmod u-w box
# Long-list the file: you own it and may write to it
ls -l box/note.txt
# Try to delete it: refused, because deleting changes the folder, which you can't write
rm box/note.txt
```

**Linux**

```bash
# Give yourself write on the folder again
chmod u+w box
# Delete the file: this time it works
rm box/note.txt
# List the folder: nothing is left
ls box
```

Expected: `ls -l` shows that you own `note.txt` and can write to it, yet the first `rm` is refused with a permission error, because `box` has no write bit for you. After `chmod u+w box`, the second `rm` succeeds and `ls box` prints nothing.

If it differs: If the first `rm` succeeds, run `pwd`. You're either working as root or in a Windows folder under `/mnt/c`, where Linux permission bits aren't enforced by default. Go back to `~/m3lab/tryit` as your ordinary account and repeat.

**Part 4: chmod, numeric and symbolic**

Purpose: Reach the same result with both forms of `chmod`, and use `-R` safely.

Do: Make `a.txt` readable and writable by you alone, first with a numeric mode. Reset it with `chmod 644 a.txt`, then do it again with a symbolic mode. Write down both commands, and check each with `ls -l a.txt`. Then run the block.

**Linux**

```bash
# Make a folder with a subfolder
mkdir -p proj/sub
# Create a file in the subfolder
echo data > proj/sub/data.txt
# Set permissions on proj and everything under it (-R): owner rw plus X, group r plus X, others nothing (X adds execute only to folders and already executable files)
chmod -R u=rwX,g=rX,o= proj
# Long-list the two folders and the file
ls -ld proj proj/sub proj/sub/data.txt
```

Expected: `a.txt` shows `-rw-------` after each of your two commands. In the block, both folders show `drwxr-x---` and the file shows `-rw-r-----`: capital `X` gave execute to the folders only.

If it differs: If `data.txt` shows an `x`, you typed a small `x`. Run `chmod a-x proj/sub/data.txt` and repeat the `chmod -R` line with a capital `X`.

**Part 5: a setuid baseline and world-writable folders**

Purpose: Build the list a defender keeps: every setuid program on the system, plus any folder everyone can write to.

Do: Run the block. It may take a minute. `>` saves the first list into a file and `wc -l` counts its lines. Write down the count, and explain each permission character of `/tmp`.

**Linux**

```bash
# Save a baseline: every setuid regular file on this filesystem, errors hidden, written to setuid-baseline.txt
find / -xdev -perm -4000 -type f 2>/dev/null > ~/m3lab/setuid-baseline.txt
# Count the lines (files) in the baseline
wc -l ~/m3lab/setuid-baseline.txt
# Print the baseline
cat ~/m3lab/setuid-baseline.txt
# Count the files that are setuid, setgid or both (-perm /6000: any of these bits)
find / -xdev -perm /6000 -type f 2>/dev/null | wc -l
# Long-list /tmp itself to see its sticky bit
ls -ld /tmp
# Find folders anyone can write to (-perm -0002) that do NOT (!) have the sticky bit (-perm -1000)
find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null
```

Expected: The baseline contains the programs from the worked example and usually a few helpers outside `/usr/bin`. The `/6000` count is at least as large as the baseline count, because it adds setgid files. `/tmp` shows `drwxrwxrwt`. On the Ubuntu 24.04 lab guest used for this course, the last `find` printed nothing: no world-writable folder without the sticky bit. In WSL2 it lists the Windows drive folders, such as `/mnt/c`, and `/tmp/.X11-unix`, which WSL sets up for graphical programs. Windows drives don't store Linux permission bits by default, so WSL shows them as writable by everyone.

If it differs: If the baseline has a name you don't recognize, don't delete or change it. Run `ls -l` on it, note its owner and date, and look the name up in your distribution's documentation; most turn out to be standard. If the last `find` prints a folder, run `ls -ld` on it and write down who owns it. That's a finding to explain, not something to fix blindly.

**Part 6: a shared folder with setgid**

Purpose: Change a group as an ordinary user, set setgid on a folder, and hit the limits of `chown`.

Do: Stay in `~/m3lab/tryit`. Before you run the block, predict what the two `ls` lines will show for mode and group.

**Linux**

```bash
# Make a folder
mkdir team
# Change its group to adm
chown :adm team
# Set it setgid (2); owner rwx, group r-x, others nothing
chmod 2750 team
# Create a file inside it
echo plan > team/plan.txt
# Long-list the folder itself
ls -ld team
# Long-list the file: its group comes from the folder
ls -l team/plan.txt
# Try to give the file to root: refused, only root changes a file's owner
chown root team/plan.txt
```

Expected: `team` shows `drwxr-s---` with group `adm`. `plan.txt` shows group `adm` as well, inherited from the folder. The last command is refused with `Operation not permitted`, as in the lesson: only root changes a file's owner.

If it differs: If `chown :adm team` is refused, your account isn't in `adm`. Pick another group from your `id` output, other than your own, and use it in its place. If `plan.txt` shows your own group, check that the `chmod` mode began with `2`.

**Part 7: your sudo policy**

Purpose: Read what your account may do as root, without running anything as root.

Do: Run `sudo -l` and enter your password. Summarize in one sentence what your account may do with sudo. Then run `sudo -k`.

Expected: A short list of rules for your account. `sudo -k` prints nothing; it makes sudo forget your password, so the next sudo command asks again.

If it differs: If sudo says your account may not run it, your account isn't in the `sudo` group. That's a valid result: write it down as your one-sentence summary.

**Part 8: a group, an account and a real shared folder (lab guest only)**

Purpose: Do the shared-folder change from the worked example for real, with a test account.

Do: This part uses sudo and changes the system, so do it only in your lab guest, and take a snapshot first. If you only have WSL2, skip it: Part 6 practiced the same permission bits, and you can read the expected results below.

**Linux**
```
# Create the group genome
sudo groupadd genome
# Create labtest with a home folder (-m) and the bash shell (-s), in the group genome (-G)
sudo useradd -m -s /bin/bash -G genome labtest
# Create the project folder and any missing parents
sudo mkdir -p /srv/projects/genome
# Make root the owner and genome the group of the folder
sudo chown root:genome /srv/projects/genome
# Full access for owner and group, none for others, and setgid so new files join the group
sudo chmod 2770 /srv/projects/genome
# Show the folder's own permissions
ls -ld /srv/projects/genome
# Show the new account's record
getent passwd labtest
# Show the group and its members
getent group genome
# Create a file in the folder as labtest
sudo -u labtest touch /srv/projects/genome/from-labtest.txt
# List the folder as root
sudo ls -l /srv/projects/genome
# Try to list the folder as yourself
ls /srv/projects/genome
```

Expected: `ls -ld` shows `drwxrws---` with owner `root` and group `genome`. The `labtest` line has a UID of 1000 or more and ends with `/bin/bash`. The `genome` line ends with `labtest`. `sudo -u labtest` runs one command as that account, and `touch` creates an empty file, so the new file is owned by `labtest` with group `genome`. The last `ls`, without sudo, is refused: your own account isn't in `genome`, so the others set `---` applies to you.

If it differs: If `groupadd` or `useradd` says the name already exists, you ran the step before; carry on. If the new file's group isn't `genome`, the `2` is missing from the mode: rerun the `chmod` line. When you're done, restore the snapshot to undo everything.

**Part 9: pwn.college's Perceiving Permissions module (optional, online)**

Purpose: set ownership, groups and permission bits on a machine built to check you, and meet the SUID bit from a challenge's side: a program that runs with its owner's rights.

**Before you do it:** pwn.college is run by Arizona State University and says on its home page that it is "open, for free, to participation for interested people around the world". Create a free account to start challenges. Each challenge opens a Linux workspace in your browser (Terminal, a code editor or a desktop), so nothing runs on your PC.

Do:

1. Open the Linux Luminarium dojo at `https://pwn.college/linux-luminarium` and choose the **Perceiving Permissions** module.
2. Solve its eight challenges in order: Changing File Ownership, Groups and Files, Fun With Groups Names, Changing Permissions, Executable Files, Permission Tweaking Practice, Permissions Setting Practice, The SUID Bit. Each one is solved when the dojo accepts the flag it gives you.
3. For each challenge, write the `chown`, `chgrp` or `chmod` command that solved it, in the numeric or symbolic form you used.
4. For The SUID Bit, write one sentence on why a setuid program you don't own is dangerous on a real server, using this lesson's setuid baseline (Part 5).

Expected: eight solved challenges and eight commands.

If it differs: if a command says `Operation not permitted`, read who owns the file with `ls -l` first: only the owner (or root) can change its mode. If the module list looks different, the dojo may have renamed it; Untangling Users, next to it, also practices this lesson's `su` and `sudo`.

## Summary

- Accounts are listed in `/etc/passwd`, groups in `/etc/group` and password data in `/etc/shadow`; `getent` looks up one entry.
- Every file has an owner, a group and three sets of read, write and execute bits: owner, group and others.
- On directories, write means create and delete entries, and execute means enter the directory.
- The umask removes bits from every new file; the typical `022` turns a requested `666` into `644`.
- Setuid and setgid make a program run with its owner's or group's privileges; setuid-root programs are a direct path to root if flawed.
- The sticky bit stops users deleting each other's files in shared directories like `/tmp`.
- `find -perm` finds setuid files and world-writable locations; keep a baseline and check after every fix.
- Only privileged processes can change a file's owner; sudo grants root for specific commands, with a policy and a record.

### Key terms

- **User ID (UID):** The number the kernel uses to identify an account.
- **Groups:** Named sets of users that share access to files.
- **Root:** The superuser account, UID 0, which bypasses ordinary permission checks.
- **Owner:** The user a file belongs to, whose permission set applies to them.
- **Permission bits:** The read, write and execute bits for a file's owner, group and others.
- **Umask:** A per-process mask of permission bits removed from every new file.
- **Setuid:** A bit that makes a program run with its owner's privileges.
- **Setgid:** A bit that makes a program run with its group's privileges, or makes new files in a directory inherit its group.
- **Sticky bit:** A directory bit that stops users deleting or renaming files they don't own.
- **chmod:** The command that changes a file's permission bits.
- **chown:** The command that changes a file's owner and group.
- **sudo:** A program that lets an authorized user run a single command as root or another user, according to a policy.

## Check your answers

1. **Ahmed can't change it; Chen can't read it.** Ahmed is in `lab`, so the group set `r--` applies: read only. Chen is in neither the owner nor the group, so the others set `---` applies: no access.
2. **They can change the contents but can't delete it.** Writing to the file needs write on the file. Deleting it changes the directory's list of names, which needs write on the directory.
3. **`600`.** The umask `077` removes every group and others bit from `666`, leaving `rw-------`.
4. **The program runs with its owner's privileges.** The `s` in the owner's execute position is the setuid bit. If the owner is root, the program runs as root whoever starts it.
5. **To stop users deleting each other's files.** Everyone can write to `/tmp`, so without the sticky bit anyone could delete or rename anyone's files there. The sticky bit limits that to each file's owner, plus the directory's owner and root.
6. **It removed the path to root.** The flaw mattered because pkexec ran as root. Without the setuid bit, pkexec runs with the ordinary user's own privileges, so the flaw no longer gave them root.
7. **Only a privileged process may change a file's owner.** Otherwise users could hand files to others, for example to dodge disk quotas or make someone else look responsible for a file.
8. **The limits and the record sudo adds.** Sudo grants root for one command instead of a whole session, its policy can allow only specific commands, and it records who ran what. A root login gives none of those.
9. **The folder lost its execute bit.** `644` has no `x`, and on a directory `x` is the permission to enter it and reach what's inside. `chmod -R u=rwX,go=rX project` would have worked: capital `X` gives execute only to directories and to files that were already executable.

**Try it answers.**

1. Your `id` output will look like the lesson's example, with your own UID and groups. On many distributions, a user created at install is also in a group like `sudo` or `wheel`; the WSL2 account in the worked example is in `sudo` and `adm`. Your own name should be in the member list that `getent group sudo` prints. `cat /etc/shadow` fails because the others set on that file is `---` and your account is neither its owner nor in its group.
2. With umask `0022`, the file shows `-rw-r--r--` (the requested `666` minus group and others write) and the folder shows `drwxr-xr-x` (the requested `777` minus the same two bits). With umask `077`, every group and others bit is removed, so `b.txt` is `-rw-------`.
3. The first `rm` fails although you own `note.txt` and can write to it. Deleting changes the directory's list of names, and `chmod u-w box` took away your write permission on the directory. Putting `w` back on `box` is all it takes.
4. `chmod 600 a.txt`, then `chmod go= a.txt` or `chmod go-rw a.txt`. Each leaves `-rw-------`. In the block, `u=rwX,g=rX,o=` gives `drwxr-x---` on the two folders and `-rw-r-----` on the file: `X` adds execute only where it's needed to enter a folder.
5. A list like the worked example's, usually with a few more entries from outside `/usr/bin`; the count varies by distribution and by what's installed. The point is to have a saved baseline you can compare against later. For `/tmp`: `d` is a directory; `rwx` three times means everyone can list, create and enter; the final `t` is the sticky bit, which stops users deleting each other's files.
6. `drwxr-s---` and group `adm` on the folder: `2750` is setgid plus `rwx` for you, `r-x` for the group and nothing for others. `plan.txt` gets group `adm` because of the setgid bit on the folder. `chown root` fails because only a privileged process may change a file's owner; changing the group worked because you belong to `adm`.
7. A one-sentence summary such as "My account may run any command as root after entering my password," or "My account may not use sudo." Either is correct if it matches your output.
8. The folder is `drwxrws---`, owned by `root` with group `genome`. `labtest` can create files there because it's in `genome`, and each new file gets the group `genome` from the setgid bit. Your own account is shut out without sudo, which is the point: nobody outside the group can read the research.

**Part 9.** The dojo checks the flags. Your commands should use the forms from Changing permissions safely: `chown user file`, `chgrp group file`, `chmod u+x file` or `chmod 644 file`. The SUID sentence should say that the program runs with its owner's rights, often root's, so any flaw in it, or any way to make it run something else, gives that owner's rights to whoever starts it; that's why Part 5 keeps a baseline of setuid files.

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Qualys, [PwnKit: Local Privilege Escalation Vulnerability in polkit's pkexec (CVE-2021-4034)](https://www.qualys.com/2022/01/25/cve-2021-4034/pwnkit.txt) (January 25, 2022).
- Linux manual, [chmod(1)](https://man7.org/linux/man-pages/man1/chmod.1.html) (symbolic and numeric modes; setuid, setgid and the restricted deletion flag).
- Linux manual, [credentials(7)](https://man7.org/linux/man-pages/man7/credentials.7.html) (user and group IDs, effective IDs, set-user-ID programs, supplementary groups).
- Linux manual, [chown(1)](https://man7.org/linux/man-pages/man1/chown.1.html) and [chown(2)](https://man7.org/linux/man-pages/man2/chown.2.html) (owner and group syntax; only privileged processes change owners; set-ID bits cleared on ownership change).
- Linux manual, [umask(2)](https://man7.org/linux/man-pages/man2/umask.2.html) (the file mode creation mask and the 022 default).
- Linux manual, [inode(7)](https://man7.org/linux/man-pages/man7/inode.7.html) (file mode bits; the sticky and set-group-ID bits on directories).
- GNU Coreutils manual, [Structure of File Mode Bits](https://www.gnu.org/software/coreutils/manual/html_node/Mode-Structure.html) (what read, write and execute mean for directories) and [What information is listed](https://www.gnu.org/software/coreutils/manual/html_node/What-information-is-listed.html) (the `ls -l` columns; `s`, `S`, `t` and `T`), accessed November 12, 2026.
- Linux manual, [path_resolution(7)](https://man7.org/linux/man-pages/man7/path_resolution.7.html) (which of the three permission sets is checked; what root bypasses) and [unlink(2)](https://man7.org/linux/man-pages/man2/unlink.2.html) (deleting needs write and search permission on the directory).
- Linux manual, [execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html) (set-ID bits ignored on scripts) and [find(1)](https://man7.org/linux/man-pages/man1/find.1.html) (`-perm -mode`, `-perm /mode`, `-type`, `-xdev`).
- Linux manual, [passwd(5)](https://man7.org/linux/man-pages/man5/passwd.5.html), [group(5)](https://man7.org/linux/man-pages/man5/group.5.html), [getent(1)](https://man7.org/linux/man-pages/man1/getent.1.html) and [nologin(8)](https://man7.org/linux/man-pages/man8/nologin.8.html) (the account files, looking up entries, accounts that refuse logins); Ubuntu manual, [shadow(5)](https://manpages.ubuntu.com/manpages/noble/en/man5/shadow.5.html).
- Debian Policy Manual, [9.2.2 UID and GID classes](https://www.debian.org/doc/debian-policy/ch-opersys.html) (system accounts below 1000, user accounts from 1000), accessed November 12, 2026.
- Linux manual, [mkdir(1)](https://man7.org/linux/man-pages/man1/mkdir.1.html) (new directories are requested as `a=rwx` minus the umask); Ubuntu manual, [pam_umask(8)](https://manpages.ubuntu.com/manpages/noble/en/man8/pam_umask.8.html) (private user groups turn `022` into `002`).
- Ubuntu manual, [useradd(8)](https://manpages.ubuntu.com/manpages/noble/en/man8/useradd.8.html) and [usermod(8)](https://manpages.ubuntu.com/manpages/noble/en/man8/usermod.8.html) (creating accounts; `-m`, `-s`, `-G`, `-a`; new accounts are locked).
- Todd C. Miller, [sudo manual](https://www.sudo.ws/docs/man/sudo.man/) (policy, `sudo -l`, `sudo -k`, the upstream 5-minute credential cache and logging), accessed October 29, 2026.
- Ubuntu manual, [sudoers(5)](https://manpages.ubuntu.com/manpages/noble/en/man5/sudoers.5.html) (Ubuntu 24.04: `timestamp_timeout` default of 15 minutes, per-terminal time stamps, logging through syslog, `/etc/sudoers.d`) and [visudo(8)](https://manpages.ubuntu.com/manpages/noble/en/man8/visudo.8.html) (safe editing with a syntax check), accessed November 12, 2026.
- Ubuntu, [Questing Quokka Release Notes](https://discourse.ubuntu.com/t/questing-quokka-release-notes/59220) (sudo-rs is the default sudo from Ubuntu 25.10; the original sudo's binaries carry the `.ws` suffix), accessed November 12, 2026.
- Trifecta Tech Foundation, [sudo-rs sudoers manual](https://github.com/trifectatechfoundation/sudo-rs/blob/main/docs/man/sudoers.5.md) (15-minute default; logs successful and unsuccessful attempts to syslog), accessed November 12, 2026.
- pwn.college, [home page](https://pwn.college/) ("open, for free, to participation for interested people around the world"), [Linux Luminarium](https://pwn.college/linux-luminarium) and its [Perceiving Permissions](https://pwn.college/linux-luminarium/permissions/) module (eight challenges, browser workspace), read December 13 and 14, 2026. Used by Try it Part 9 (optional).

---

Previous: [The shell and the filesystem](03-01_linux-shell.md) (Lesson 3.1)

[Module 3 overview](00_Module_overview.md)

Next: [Software and package trust](03-03_linux-packages.md) (Lesson 3.3)
