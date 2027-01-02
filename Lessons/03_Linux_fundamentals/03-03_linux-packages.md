# Lesson 3.3: Software and package trust

Module 3: Linux fundamentals · about 130 minutes · status: reviewed · facts checked 2026-10-29

## Why this matters

On March 29, 2024, a developer named Andres Freund posted a warning to the oss-security mailing list. He'd noticed that SSH logins on his Debian test system were using far too much processor time and had traced the problem to a compression library called xz. The release files for xz versions 5.6.0 and 5.6.1 contained a hidden backdoor, a secret way in for whoever planted it. OpenSSH doesn't use xz itself. But Debian and several other distributions patch their SSH server so it can report its status to systemd, the program that starts services ([Processes and services](03-04_linux-services.md) (Lesson 3.4) covers it), and systemd's library loads the xz library, liblzma. So on those systems the poisoned library ended up inside the SSH server, where it could have given an attacker a way in. CISA issued an alert the same day telling users to downgrade to a clean version such as 5.4.6. The flaw is tracked as CVE-2024-3094; a CVE number is the public catalog ID for one specific vulnerability.

The backdoor didn't arrive through a phishing email or an exploited server. It came through the normal way software gets onto a Linux machine: a trusted project published a release, and distributions packaged it. Freund found it on Debian's unstable development branch, where new releases are tested. That timing mattered. The bad versions had reached development and pre-release systems, such as Debian unstable, Fedora Rawhide and the Fedora 40 beta, but not the releases most servers run. Red Hat reported that no version of Red Hat Enterprise Linux was affected. Ubuntu reported that no released version of Ubuntu was affected: the bad package got only as far as a staging area called noble-proposed and was removed before Ubuntu 24.04 shipped.

Every Linux system you defend runs hundreds of packages written by strangers. You can't read all that code. What you *can* do is know where each piece of software came from, how your system decides to trust it, and how to check what's installed. That is what this lesson teaches.

## Before you start

The commands run on an Ubuntu system: your WSL2 Ubuntu terminal from Module 1, the Linux guest you built in [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), or the browser lab described there. The outputs were captured in WSL2 Ubuntu 24.04 (code name `noble`); package counts, versions and file lists depend on the release and on when it was last updated. The list dates, the `liblzma5` version, `mozilla.list` and the two key folders were captured there on the evening of November 12, 2026 in Phoenix, which was already November 13 in UTC, as the `date -u` line shows. You'll only run commands that read information, so nothing in this lesson changes your system.

**You already install and update Ubuntu packages at work?** Answer the Check your understanding questions in "Packages and package managers" first. If they're easy, start at "Repository trust".

## What you'll be able to do

- Explain what a package, a repository and a package manager are, and how dpkg and APT divide the work.
- Find which package installed a given file, what version is installed and which repository it came from.
- Explain how APT decides to trust a repository, and what that trust does and doesn't protect against.
- Audit a system's configured repositories and identify the third-party ones.
- Recognize a software supply-chain attack and why careful sourcing reduces, but doesn't remove, the risk.

## Packages and package managers

### The problem

A program is rarely one file. The SSH client, for example, needs its main program, configuration files, manual pages and shared libraries that other programs also use. Installing all that by hand, keeping versions compatible and updating it all when a security fix comes out would be impossible on a system with a thousand pieces of software. Package management solves that.

### Packages, repositories and dependencies

A **package** is a single archive that contains a piece of software's files, plus information about it: its name, version, description and what else it needs to work. On Debian and Ubuntu, packages are `.deb` files.

A **dependency** is another package that a package needs in order to work. The SSH client depends on a cryptography library, for example. Installing one package often pulls in several dependencies.

A **repository** is a server that publishes a collection of packages along with an index describing them. Ubuntu runs official repositories; other organizations run their own.

A **package manager** is the tool that installs, updates and removes packages, tracks every file each package put on the system, and resolves dependencies. Ubuntu has two layers:

- **dpkg** is the low-level tool. It installs, removes and inspects `.deb` files that are already on the machine, and it keeps the database of what's installed. Ubuntu's documentation notes it can't download packages or fetch their dependencies on its own.
- **APT** (Advanced Package Tool) is built on top of dpkg. It downloads packages from repositories, works out dependencies and hands the files to dpkg to install. The `apt` command is its everyday interface.

Two APT commands come up constantly, and they do different things. `apt update` downloads the latest package lists from your repositories and installs nothing. `apt upgrade` then installs newer versions of packages you already have. Ubuntu's documentation recommends running them in that order. Both need administrator rights, so this lesson doesn't run them; you'll use them when you patch your lab.

### Seeing what's installed

The package database answers questions an analyst asks all the time. Start with the full list:

**Linux**

```bash
# List installed packages, hiding apt's warning about scripts (2>/dev/null), and show the first 6 lines
apt list --installed 2>/dev/null | head -6
# Count the installed packages (one per line)
apt list --installed 2>/dev/null | wc -l
```

Output:

```text
Listing...
adduser/noble,now 3.137ubuntu1 all [installed,automatic]
adwaita-icon-theme/noble,now 46.0-1 all [installed,automatic]
alsa-topology-conf/noble,now 1.2.5.1-2 all [installed,automatic]
alsa-ucm-conf/noble-updates,now 1.2.10-1ubuntu5.15 all [installed,automatic]
apparmor/noble-updates,now 4.0.1really4.0.1-0ubuntu0.24.04.9 amd64 [installed,automatic]
794
```

In both commands, `2>/dev/null` throws away error messages, here a warning `apt` prints when its output goes into a pipe. `head -6` keeps the first six lines and `wc -l` counts lines. Each line reads package name, then the release it came from (`noble` is Ubuntu 24.04's code name, and `noble-updates` is its updates collection; `now` just marks the version installed now), then the version and the processor architecture. `[installed,automatic]` means the package was installed as a dependency of something else, not requested directly. The count is 794 lines, including the "Listing..." header: several hundred packages on a WSL2 Ubuntu with a few course tools added. Your count will differ.

### Worked example: where did `/usr/bin/ssh` come from?

Northstar's IT lead asks you a simple question about a Linux workstation: "What is `/usr/bin/ssh`, which version is it, and is it from Ubuntu?" Work through it in three steps.

**Step 1: Which package owns the file?** `dpkg -S` searches the package database for a path.

**Linux**

```bash
# Ask the package database which package owns the file /usr/bin/ssh
dpkg -S /usr/bin/ssh
```

Output:

```text
openssh-client: /usr/bin/ssh
```

The file belongs to the `openssh-client` package. If `dpkg -S` had found no owner, that would be worth a note: a program in a system folder that no package installed was put there some other way. Ubuntu's documentation cautions that files created during installation may not be recognized, and the `dpkg-query` manual page says `-S` doesn't list files created by a package's install scripts or the links Ubuntu's "alternatives" system manages (links such as `/usr/bin/editor` that point at whichever program is the current default). `dpkg -S` also only knows the exact path a package shipped, so give it the real file, not a symbolic link to it; `readlink -f` followed by a path prints the real file a link leads to. Treat "no owner" as a question to investigate, not proof of anything.

**Step 2: Which version, and from where?** `apt-cache policy` shows the installed version, the newest available version and the repositories that offer it.

**Linux**

```bash
# Show the installed version, the newest available (Candidate) and which repositories offer it
apt-cache policy openssh-client
```

Output:

```text
openssh-client:
  Installed: 1:9.6p1-3ubuntu13.20
  Candidate: 1:9.6p1-3ubuntu13.20
  Version table:
 *** 1:9.6p1-3ubuntu13.20 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
        100 /var/lib/dpkg/status
     1:9.6p1-3ubuntu13 500
        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
```

Read it line by line:

- `Installed` is the version on the system. The `ubuntu13.20` part shows it's Ubuntu's own build of OpenSSH, with Ubuntu's patches.
- `Candidate` is what `apt upgrade` would install. It matches Installed, so this package is up to date with the lists the system last downloaded.
- The version table lists where that version is available: Ubuntu's main archive (`noble-updates`) and its security archive (`noble-security`). The `***` marks the installed one. The last entry, `1:9.6p1-3ubuntu13` from `noble`, is the version the release first shipped with. The numbers 500 and 100 are priorities APT uses to choose between sources: 500 is the normal priority of a version a repository offers, and 100 is the priority of the version already installed, shown here beside `/var/lib/dpkg/status`, dpkg's local record of what's installed. APT installs the highest-priority version and, among equals, the newest.

**Step 3: What else did the package install?** `dpkg -L` lists every file a package placed on the system. Here it is for `coreutils`, the package with basic commands like `cat` and `cp`:

**Linux**

```bash
# List every file the coreutils package installed, keeping only cat, cp and ls in /usr/bin
dpkg -L coreutils | grep -E '^/usr/bin/(cat|cp|ls)$'
# Count the files coreutils installed
dpkg -L coreutils | wc -l
```

Output:

```text
/usr/bin/cat
/usr/bin/cp
/usr/bin/ls
371
```

The first command picks three familiar commands out of the list; on Ubuntu 24.04 they live in `/usr/bin`. The second counts every path the package placed, folders included.

Your answer to the IT lead: `/usr/bin/ssh` is part of `openssh-client`, version `1:9.6p1-3ubuntu13.20`, the same version Ubuntu's official update and security archives offer, and it's the newest version those archives offered when the system last checked. Be exact about what you proved. `apt-cache policy` shows which repositories offer that version today. It isn't a record of where the file on disk was downloaded from, and it doesn't look at the file at all. A matching version from an official archive is good evidence of origin; `dpkg -V`, later in this lesson, checks the file's contents. Notice that last clause: "up to date" is only as fresh as the last `apt update`.

### Check your understanding

1. A colleague hands you a file named `tool.deb` and says dpkg can install it directly. Which jobs will dpkg do, and which job that APT normally does will be missing?
2. You find a program in `/usr/bin` that `dpkg -S` says no package owns. What does that tell you, and what doesn't it tell you?
3. A colleague sees different Installed and Candidate versions in `apt-cache policy` and isn't sure what to do. Explain what it means and how to close the gap.

## Repository trust

### The problem

When you run `apt install`, your computer downloads code from a server and runs parts of it as an administrator during installation. If an attacker could swap a package on its way to you, or plant one on a mirror (a copy of the repository that another organization hosts so downloads are faster and closer), your system would install it without complaint. So APT has to answer a hard question before it installs anything: is this really what the repository's owner published?

### How APT decides to trust a repository

You need three ideas first, in plain words. A checksum is a short fingerprint calculated from a file's contents: change one byte of the file and the checksum comes out different. A private key is a secret value that only its owner holds, and the matching public key is a value the owner gives to everyone. A signature is a value calculated from a file and a private key: anyone holding the public key can check that the signature fits the file, but nobody can produce one without the private key.

APT's answer, documented in its `apt-secure` manual page, is a chain of checks that starts with a signature:

1. Each repository publishes a **Release file** describing its contents. The repository's owner signs it with a private key. The signature travels either inside the same file, which is then named `InRelease`, or beside it in a separate file named `Release.gpg`.
2. The Release file lists checksums for the repository's package lists.
3. Each package list lists checksums for the individual `.deb` files.

A **signing key** is the cryptographic key a repository owner uses to sign the Release file; your system holds the matching public key and uses it to check the signature. If the signature checks out and every checksum matches down the chain, APT knows each package is exactly what the owner published. You'll learn how checksums and signatures work in detail in Module 9; for now, think of them as tamper seals.

The picture shows the whole chain, and the limits the rest of this section explains.

![The chain APT checks, left to right: the signing key in the file that Signed-By names, the signed InRelease file, the package list whose checksum InRelease holds, the .deb file whose checksum the package list holds, and dpkg installing it. Below, in red, what the chain can't catch: malicious code signed with the real key, a stolen key or compromised master archive, replay of old signed lists, and software that never passes through APT.](assets/03-03-trust-chain.svg)

This is why the output above can show `http://` addresses without that being a problem for integrity. The protection doesn't come from the connection; it comes from the signed chain. According to `apt-secure`, current APT refuses to update from a repository whose Release file is unsigned or fails verification. Overriding that requires deliberately setting options the documentation strongly discourages.

Plain `http://` still gives two things away, and you should be able to name them. First, privacy: nothing is encrypted, so anyone who can watch the connection sees which packages and versions a machine downloads, which tells them what it runs and how far behind it is. Second, replay: an attacker on the network path can't forge a signed file, but can keep handing your machine an old one. The old file's signature is still valid, so your system keeps believing no updates exist. APT's defense is a `Valid-Until` date inside the Release file; APT's `apt.conf` manual page says it refuses a file past that date to prevent replay over a long timescale. A repository has to opt in by publishing that date, and Ubuntu's `noble`, `noble-updates` and `noble-security` files carried no `Valid-Until` line when checked on November 12, 2026. So on Ubuntu, knowing how old your lists are is your job. The next two subsections show how.

### Checking the chain yourself

You can check the first two links of that chain on your own machine. APT keeps each Release file it downloads in a form called `InRelease`, the Release text with its signature attached, under `/var/lib/apt/lists`, next to the package lists it describes. `gpgv` checks a signature against a keyring (a file that holds public keys), here Ubuntu's archive keyring. This block checks the signature on Ubuntu 24.04's main release file, then compares the SHA-256 checksum (SHA-256 is one standard kind of checksum) that file lists for one package list with the checksum of the copy on your disk.

The block uses shell features you haven't met yet; Module 8 teaches them. Copy the whole block (eight commands, each with its comment line) and paste it as one piece. That's safe because every command in it only reads files, and the four names it sets (`R`, `P`, `listed` and `ondisk`, which are just labels for stored text) disappear when you close the terminal. A line-by-line reading follows the output.

**Linux**

```bash
# Store in R the path of Ubuntu 24.04's main InRelease file ($( ) hands back what ls printed)
R=$(ls /var/lib/apt/lists/*_ubuntu_dists_noble_InRelease)
# Check that file's signature against Ubuntu's archive keyring; 2>&1 sends gpgv's messages into the pipe and grep -o keeps only the "Good signature" part
gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg "$R" 2>&1 | grep -o 'Good signature from "[^"]*"'
# Store in P the path of the main package list: R with InRelease cut off the end, plus the list's name
P=${R%InRelease}main_binary-amd64_Packages
# Store in listed the SHA-256 checksum the InRelease file gives for that package list (awk reads it line by line)
listed=$(awk '/^SHA256:/ {s = 1; next} /^[^ ]/ {s = 0} s && $3 == "main/binary-amd64/Packages" {print $1}' "$R")
# Store in ondisk the checksum of the package list on your disk (cut keeps only the checksum)
ondisk=$(sha256sum "$P" | cut -d' ' -f1)
# Print the checksum the signed file lists
echo "listed in InRelease: $listed"
# Print the checksum of the file on disk
echo "file on disk:        $ondisk"
# Compare the two: print match if they are equal, MISMATCH if not
if [ "$listed" = "$ondisk" ]; then echo "match"; else echo "MISMATCH"; fi
```

Output:

```text
Good signature from "Ubuntu Archive Automatic Signing Key (2018) <ftpmaster@ubuntu.com>"
listed in InRelease: 8f6f71ae839c8cba390a7643fcbbdacddb0bc7d12c1583a2dd80a1f8443a30e5
file on disk:        8f6f71ae839c8cba390a7643fcbbdacddb0bc7d12c1583a2dd80a1f8443a30e5
match
```

Here is what each of the eight commands does:

1. `R=$(ls ...)`: `$( )` runs the command inside it and hands back what that command printed, and `R=` stores that text under the name `R`. The `*` stands for the server name in the file name, so the line works whichever Ubuntu server your system uses. `R` now holds the path of the `InRelease` file.
2. `gpgv --keyring ... "$R"`: `"$R"` puts the stored path back in. `gpgv` checks the file's signature against the keys in Ubuntu's keyring. It writes its messages to the error stream, so `2>&1` sends them into the pipe, and `grep -o` prints only the part that says whose good signature it found.
3. `P=${R%InRelease}main_binary-amd64_Packages`: `${R%InRelease}` is the text in `R` with `InRelease` cut off the end. Adding the rest gives the path of the package list for the `main` section on 64-bit Intel and AMD machines, stored as `P`.
4. `listed=$(awk ...)`: `awk` reads the `InRelease` file line by line. The small program in single quotes waits for the line `SHA256:`, then, among the indented lines under it, finds the one whose third field is `main/binary-amd64/Packages` and prints its first field, the checksum. That checksum is stored as `listed`.
5. `ondisk=$(sha256sum "$P" | cut -d' ' -f1)`: `sha256sum` calculates the checksum of the package list on your disk, and `cut` keeps only the checksum, dropping the file name. It's stored as `ondisk`.
6. The two `echo` lines print both values so you can see them.
7. `if [ "$listed" = "$ondisk" ]; then ...; else ...; fi` compares the two values and prints `match` when they're equal and `MISMATCH` when they aren't.

Now the output. The first line is `gpgv` confirming that a key in Ubuntu's archive keyring made the signature. If that line is missing, `gpgv` found no good signature from a key in that keyring, and the file can't be trusted. The two checksums match, so the package list on your disk is exactly the one the signed file describes. That list in turn holds a checksum for every `.deb` file it names, the third link, which APT checks each time it downloads a package. This list belongs to the release itself, which Ubuntu doesn't change after release day (fixes go to `noble-updates` and `noble-security`), so on an Ubuntu 24.04 that has run `apt update` your two checksums should be these. If `ls` finds no such file, your system hasn't downloaded its package lists yet; `sudo apt update` does that. The block is written for 64-bit Intel and AMD machines. On an ARM computer the list files have different names, so `ls` finds nothing; read the output above instead.


### How fresh are your lists?

Every `InRelease` file carries a `Date:` line saying when the repository generated and signed it. You can read those lines without administrator rights:

**Linux**

```bash
# Print the Date: line of every InRelease file: when each repository signed its list
grep '^Date:' /var/lib/apt/lists/*_InRelease
# Print the current date and time in UTC, to compare
date -u
```

Output:

```text
/var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble-backports_InRelease:Date: Mon, 09 Nov 2026  1:47:36 UTC
/var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease:Date: Mon, 09 Nov 2026 18:33:42 UTC
/var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble_InRelease:Date: Thu, 25 Apr 2024 15:10:33 UTC
/var/lib/apt/lists/packages.mozilla.org_apt_dists_mozilla_InRelease:Date: Mon, 09 Nov 2026 11:14:11 UTC
/var/lib/apt/lists/security.ubuntu.com_ubuntu_dists_noble-security_InRelease:Date: Mon, 09 Nov 2026 19:41:14 UTC
Fri Nov 13 00:44:13 UTC 2026
```

`grep` prints each file's name, then its `Date:` line; `'^Date:'` means "lines that start with Date:". `date -u` prints the current date and time in UTC, the same time zone the files use, so you can compare. Read the output by file name. The file ending `dists_noble_InRelease` is the original release, generated on April 25, 2024, and it never changes. The `noble-updates` and `noble-security` files are the ones to watch: Ubuntu regenerates them often. Fetched straight from the archive on November 12, 2026, both carried that day's date. The copies in this capture are dated November 9, so this machine last refreshed its lists about three days before the run. The `packages.mozilla.org` line belongs to a third-party repository you'll meet in the audit below. Your copy can't be newer than the last time your system refreshed its lists. So if those dates are close to today, your lists are fresh. If they're weeks or months old, so is everything `apt-cache policy` tells you about what's "up to date", and with no `Valid-Until` line APT won't warn you.

### What the signature does not protect against

The same manual page is honest about the limits, and you should be too. The signature chain protects against tampering in transit and against a compromised mirror. It does *not* protect against a compromised master archive, or against an attacker who steals the signing key. And it can't tell whether the software itself is honest.

That last point is the xz lesson. A **supply-chain attack** compromises software before it reaches you, through its developers, build process or distribution, so that a trusted source delivers malicious code. Freund's report says the backdoor was split: a disguised payload hidden in test files in the project's own source-code repository, and a small build-script change that existed only in the official release tarballs (the source-code archives a project publishes for each version, which distributions build their packages from). Anyone reading the main source code saw nothing unusual. Any distribution that packaged those releases would have signed them correctly. The signatures would all have verified. Repository trust tells you *who* delivered a package, not whether its contents are good.

When an advisory names bad versions, your first job is to check what you have. `dpkg-query -W` prints a package's name and installed version:

**Linux**

```bash
# Print the liblzma5 package's name and installed version
dpkg-query -W liblzma5
```

Output:

```text
liblzma5:amd64	5.6.1+really5.4.5-1ubuntu0.4
```

Read the version carefully, because on Ubuntu 24.04 it's a trap for a hasty reader. It starts with `5.6.1`, one of the two bad numbers, and then says `+really5.4.5`. Ubuntu's development series had already received 5.6.1 when the backdoor was found, and a package manager only moves to higher version numbers. So the fix was an upload whose changelog reads "Revert back to the 5.4.5-0.2 version": the old, clean 5.4.5 code under a version number that sorts higher than 5.6.1. The code on your system is 5.4.5. The lesson for advisories: compare the whole version string, and check your distribution's own security notice (Ubuntu's page for this CVE lists every release as not affected) before you raise an alarm or dismiss one.

### Third-party repositories and keys

Ubuntu's own repositories come preconfigured with their keys. Many people add others to get software Ubuntu doesn't ship, such as a newer version of a programming language. Each one you add is another party you trust to run code as administrator on your machine.

Ubuntu's documentation stores repository definitions in `/etc/apt/sources.list` (on older releases) and files in `/etc/apt/sources.list.d/`. Ubuntu 24.04 keeps its own sources in `/etc/apt/sources.list.d/ubuntu.sources`, in a multi-line format called deb822. A **PPA** (Personal Package Archive) is a repository hosted on Ubuntu's Launchpad service by an individual or team, not by Ubuntu itself. Ubuntu's guide advises researching any non-standard source before adding it.

The `apt-secure` page also describes a safeguard worth recognizing: the **Signed-By** option. Without it, APT accepts a signature from any key in its global keyrings: the file `/etc/apt/trusted.gpg` and every key file in the folder `/etc/apt/trusted.gpg.d/`. With it, a repository entry names the key file allowed to sign that repository, so a key added for one vendor can't vouch for another's packages. The named file can hold more than one key; Ubuntu's own holds three of Ubuntu's keys. The `sources.list` manual page recommends two homes for such files: `/usr/share/keyrings` for key files that packages install, and `/etc/apt/keyrings` for ones an administrator adds. A key file sitting in either folder is trusted only by the entries that name it.

You'll still find instructions online that pipe a downloaded key into `apt-key add`. That command puts the key in the global keyring, where it can vouch for every repository without Signed-By. Its own manual page calls `apt-key` deprecated and says Ubuntu 24.04 is the last Ubuntu release to include it. When a guide tells you to use it, look for the vendor's current instructions, which should save the key under `/etc/apt/keyrings` and name it with Signed-By.

### Worked example: auditing Northstar's repositories

Northstar wants to know what software sources a research workstation trusts. List the repository files first:

**Linux**

```bash
# List the files in the sources folder
ls /etc/apt/sources.list.d
```

Output:

```text
mozilla.list
ubuntu.sources
```

`ubuntu.sources` is Ubuntu's own. `mozilla.list` is a third-party source: the machine used for this lesson added Mozilla's repository for Firefox ESR, which Module 21 installs. On a fresh WSL2 Ubuntu you'll see only `ubuntu.sources`. Now look at the main sources:

**Linux**

```bash
# Print the old-format sources file
cat /etc/apt/sources.list
# Print the new-format Ubuntu sources file without its comment lines (-v keeps lines that do NOT start with #); grep . drops empty lines
grep -v '^#' /etc/apt/sources.list.d/ubuntu.sources | grep .
```

Output:

```text
# Ubuntu sources have moved to the /etc/apt/sources.list.d/ubuntu.sources
# file, which uses the deb822 format. Use deb822-formatted .sources files
# to manage package sources in the /etc/apt/sources.list.d/ directory.
# See the sources.list(5) manual page for details.
Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: noble noble-updates noble-backports
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: noble-security
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
```

The second command needs a word: `grep -v '^#'` drops the lines that start with `#`, which are comments, and `grep .` drops empty lines, so only the active settings remain.

`sources.list` now holds only a comment pointing to `ubuntu.sources`. That file has two entries: Ubuntu's main archive and its security archive. Read one entry field by field:

- `Types: deb` means ready-to-install packages (the other type, `deb-src`, is source code).
- `URIs:` is the server address.
- `Suites:` names the collections to use from that server: `noble` is the release as it shipped, `noble-updates` holds later fixes, `noble-security` holds security fixes and `noble-backports` holds optional newer versions that come with no security support guarantee.
- `Components:` names the sections of each suite. `main` is open-source software Canonical, the company behind Ubuntu, maintains. `restricted` is closed-source software, mostly hardware drivers, that Canonical also supports. `universe` is open-source software maintained by the Ubuntu community. `multiverse` is community-maintained software with licensing limits.
- `Signed-By:` names the key file whose keys may sign this entry.

Note `universe` and `multiverse`: Ubuntu's guide says packages in them are not officially supported and don't receive security patches except through Ubuntu Pro, Canonical's subscription, which is free for personal use on up to five machines. Canonical's Pro page describes that coverage as Main and Universe; it doesn't list multiverse. For an audit, the point is that a package's component tells you who, if anyone, has promised to patch it. Each entry's `Signed-By:` line names exactly one key file, `ubuntu-archive-keyring.gpg`, that may sign it.

Now read the third-party file:

**Linux**

```bash
# Print the Mozilla source file
cat /etc/apt/sources.list.d/mozilla.list
```

Output:

```text
deb [signed-by=/etc/apt/keyrings/packages.mozilla.org.asc] https://packages.mozilla.org/apt mozilla main
```

This file uses the older one-line format: the word `deb`, then options in square brackets, then the address, suite and component on the same line. The thing to find is `signed-by=` inside the brackets, followed by the path of a key file. If it's there, only the keys in that file can sign this repository. If a third-party entry has no `signed-by`, any key in the global keyrings can sign it, and that's a finding. (On a fresh WSL2 Ubuntu this file doesn't exist and `cat` says so.)

Finally, look at the keys. Start with the key files that packages installed:

**Linux**

```bash
# List the keyring files in /usr/share/keyrings
ls /usr/share/keyrings
```

Output:

```text
ubuntu-archive-keyring.gpg
ubuntu-archive-removed-keys.gpg
ubuntu-cloudimage-keyring.gpg
ubuntu-cloudimage-removed-keys.gpg
ubuntu-master-keyring.gpg
ubuntu-pro-anbox-cloud.gpg
ubuntu-pro-cc-eal.gpg
ubuntu-pro-cis.gpg
ubuntu-pro-esm-apps-legacy.gpg
ubuntu-pro-esm-apps.gpg
ubuntu-pro-esm-infra-legacy.gpg
ubuntu-pro-esm-infra.gpg
ubuntu-pro-fips-preview.gpg
ubuntu-pro-fips.gpg
ubuntu-pro-realtime-kernel.gpg
ubuntu-pro-ros.gpg
```

Being in `/usr/share/keyrings` doesn't make a key trusted for everything. Each file there counts only for the entries whose Signed-By names it, and most of these belong to Ubuntu Pro services this machine doesn't use. The keys that matter most are the global ones, plus anything an administrator added:

**Linux**

```bash
# List the two other folders APT keys can sit in
ls /etc/apt/trusted.gpg.d /etc/apt/keyrings
```

Output:

```text
/etc/apt/keyrings:
packages.mozilla.org.asc

/etc/apt/trusted.gpg.d:
ubuntu-keyring-2012-cdimage.gpg
ubuntu-keyring-2018-archive.gpg
```

On Ubuntu 24.04 the `ubuntu-keyring` package puts two of Ubuntu's own key files in `/etc/apt/trusted.gpg.d`, and those are the only two here. `/etc/apt/keyrings` holds one file, the Mozilla key that `mozilla.list` names. Any other file in that folder is a key that can sign every repository entry lacking Signed-By, so each one needs an explanation. `/etc/apt/keyrings` is where an administrator saves third-party keys; match each file there to the `signed-by=` or `Signed-By:` line that names it. A key file no entry names is leftover and can go.

Write up the findings as a short list for the IT lead: the workstation trusts Ubuntu's official archive, including the community-maintained universe and multiverse sections, plus one third party, Mozilla's repository, added for a named need (Firefox ESR). Ubuntu's entries are restricted to Ubuntu's archive key with Signed-By. Each third party should have a named reason to be there and an owner who decides when it's no longer needed. Anything nobody can justify is a candidate for removal.

### Software that doesn't come through APT

Everything so far covers one channel. Software reaches a Linux machine in other ways, and none of them pass through the signed chain you just checked:

- **A downloaded `.deb` file.** Installing a `.deb` you downloaded yourself skips the Release file and its checksums. The `apt-secure` page says APT doesn't check signatures on individual packages, so nothing verifies the file. Its install scripts still run as administrator. Your only assurance is how much you trust the place you got it from.
- **Snap packages.** Ubuntu has a second package system called snap, with its own store and its own tool, `snap`. Snaps are checked with signed documents the snap system calls assertions, not with APT's keys, and they don't appear in `apt list` or the dpkg database. `snap list` shows them.
- **Language package managers.** `pip` (for Python) and `npm` (for JavaScript) download code from their own public registries. APT's keys play no part, and the Python packaging guide notes that the system package manager keeps a database unrelated to pip's, so `dpkg -S` knows nothing about files they install.
- **A script piped into a shell.** Many install guides say to run a line that downloads a script with `curl` and feeds it straight to `sh` or `bash` through a pipe. Whatever the server sends runs at once with your rights, or with administrator rights if the line includes `sudo`. No signature is checked, you don't see the script first, and no package database records what it did. If you must use such an installer, download the script to a file and read it before running it, in your lab guest.

The practical consequence: `apt list` and `dpkg -S` answer "what did APT install?", not "what software is on this machine?". A full inventory also checks `snap list` and the places manual installs usually land: `/usr/local`, `/opt` and the user's own `~/.local` folder. A program that `dpkg -S` can't place, sitting in one of those folders, usually came by one of these routes.

### A quick integrity check

Most packages ship a list of MD5 checksums, one for each file they contain, and dpkg stores that list when it installs the package. `dpkg -V` (short for `--verify`) recalculates each file's checksum on disk and compares it with the stored one. It prints one line for each file that fails and nothing for files that pass. Per the dpkg manual page, the contents check is the only working check: it doesn't compare permissions or owners, and it can't see files that were added after installation. A failing line looks like `??5?????? c /etc/some/file`: the `5` in the third position means the contents differ, and a `c` marks a configuration file, where a difference usually just means an administrator edited it. A line that starts with `missing` means the file is gone. Run it on `coreutils` but filter out documentation:

**Linux**

```bash
# Check every coreutils file's checksum against the one dpkg stored at install; hide the /usr/share lines
dpkg -V coreutils | grep -v ' /usr/share/'
# Print how many lines that check printed (0 means every file passed)
echo "lines=$(dpkg -V coreutils | grep -v ' /usr/share/' | wc -l)"
```

Output:

```text
lines=0
```

No lines means no program file in the package differs from what dpkg installed. On this machine the check is clean even without the filter. On a minimized Ubuntu image, which removes documentation to save space, the unfiltered check lists many `missing` files under `/usr/share/doc` and `/usr/share/man`; that's expected, and it's why the filter is there. That's the habit to build: a difference is a question, and the answer is often harmless. Also know the limit: an attacker with administrator rights can change dpkg's records too, and the dpkg manual page itself says this is only an integrity check that shouldn't be treated as security verification. It finds accidents and careless tampering, not a careful intruder.

### Check your understanding

4. A colleague is alarmed that APT fetches packages over `http://`. Explain why an attacker on the network still can't slip in a malicious package.
5. A software vendor's build server is compromised, and the vendor publishes a malicious update to its repository, signed with its real key. Which of APT's checks fail on your machine? Name one other failure the signed chain can't catch.
6. What does the Signed-By option add, compared with a key that every repository can use?

## Common mistakes

**Treating "it came from the repository" as "it's safe."** Signatures prove who delivered a package, not that it's honest. The xz backdoor shipped in official, correctly signed releases. Keep systems patched, watch security advisories and notice odd behavior, as Freund did.

**Adding third-party repositories without a reason or an owner.** Every repository you add can run code as administrator during installs. Add one only for a named need, record why, and remove it when the need ends.

**Disabling signature checks to make an error go away.** When APT refuses a repository because verification failed, that refusal is the protection working. Find out why the signature failed instead of setting options that allow insecure repositories.

**Believing "up to date" without checking when the lists were refreshed.** `apt-cache policy` compares against the lists from the last `apt update`. A system that hasn't refreshed in months can look current and be months behind. Read the `Date:` lines in the `noble-updates` and `noble-security` InRelease files before you report that a system is current.

## Try it

This exercise takes about 70 minutes. Use your WSL2 terminal, your Linux lab guest or the browser lab. Every command in a Linux block only reads information and needs no administrator rights. You're producing a one-page software trust report for the machine in front of you, so keep a notes file open and paste each command and its output into it as you go.

**Part 1: Count what APT installed.**

Purpose: get the size of the inventory and practice reading one line of it.

Do:

**Linux**

```bash
# Count the installed packages
apt list --installed 2>/dev/null | wc -l
# Print the line for openssh-client (^ means at the start of the line)
apt list --installed 2>/dev/null | grep '^openssh-client/'
```

Expected: a number in the hundreds or low thousands, then one line for `openssh-client`. Write down, in words, what each part of that line means: the name, the suite it came from, the version, the architecture and the words in square brackets.

If it differs: if the second command prints nothing, the package isn't installed on your system. Pick any line from `apt list --installed 2>/dev/null | head` and read that one.

**Part 2: Trace two programs back to their packages.**

Purpose: answer "what is this file, which version, and which repository offers it?" for a file you didn't choose and one you did.

Do: run these, then repeat both commands for one program of your choice from `/usr/bin`, using the package name the first command gives you.

**Linux**

```bash
# Find which package owns /usr/bin/ssh
dpkg -S /usr/bin/ssh
# Show its installed and candidate versions and which repositories offer it
apt-cache policy openssh-client
```

Expected: `dpkg -S` names one package. `apt-cache policy` shows Installed and Candidate versions and a version table whose addresses are Ubuntu's servers. Record for each program: package, installed version, candidate version, the suites and components that offer it (for example `noble-updates/main`), and whether Installed equals Candidate.

If it differs: if `dpkg -S` reports that no path matches, don't conclude anything yet. The name you picked may be a symbolic link. Run `readlink -f` on the path and give the result to `dpkg -S`. If the real file still has no owner, record that as a finding for Part 6. If Installed and Candidate differ, an update is waiting; record both versions.

**Part 3: Check the signature chain yourself.**

Purpose: see with your own eyes that the package list on disk is the one Ubuntu signed.

Do: copy the whole block from "Checking the chain yourself" and paste it as one piece.

Expected: a `Good signature from` line naming the Ubuntu Archive Automatic Signing Key, two identical checksums and the word `match`. On a 64-bit Intel or AMD Ubuntu 24.04 the checksum should be the one in the lesson, beginning `8f6f71ae`.

If it differs: if `ls` reports no such file, the package lists were never downloaded. Downloading them needs administrator rights, so that step is for the lab guest only:

**Linux**
```
# Download the newest package lists
sudo apt update
```

If you're working only in WSL2 and don't want to change it, read the captured output in the lesson and go on to Part 4. If you get `MISMATCH` or no `Good signature` line, don't ignore it and don't try to fix it. Run the block once more in case an update was running at that moment. If the result repeats, copy the full output into your notes; it's the finding you'll write up in Part 8.

**Part 4: Find out how old your lists are.**

Purpose: decide how much weight "Installed equals Candidate" from Part 2 can carry.

Do:

**Linux**

```bash
# Print the Date: line of every InRelease file
grep '^Date:' /var/lib/apt/lists/*_InRelease
# Print the current time in UTC
date -u
```

Expected: one `Date:` line per InRelease file, then the current time in UTC. The file ending `dists_noble_InRelease` shows April 25, 2024. Work out how many days lie between the `noble-security` date and now, and write it down.

If it differs: a gap of a day or two is normal. A gap of weeks or months means your Part 2 answers describe the past: say so in your report. Refreshing the lists is the `sudo apt update` step shown in Part 3, for the lab guest. If `grep` prints nothing, there are no lists; see Part 3.

**Part 5: Audit the configured repositories and keys.**

Purpose: list every party this machine trusts to deliver software through APT.

Do:

**Linux**

```bash
# List the files in the sources folder
ls /etc/apt/sources.list.d
# Print the Ubuntu sources file without its comment lines and empty lines
grep -v '^#' /etc/apt/sources.list.d/ubuntu.sources | grep .
# Search every sources file (-r goes through a folder) for Signed-By, ignoring case (-i)
grep -r -i 'signed-by' /etc/apt/sources.list /etc/apt/sources.list.d
# List the two other folders where APT keys can be kept
ls /etc/apt/trusted.gpg.d /etc/apt/keyrings
```

The third command searches every sources file (`-r` goes through a folder, `-i` ignores upper and lower case) for Signed-By in either format. Make a table with one row per source: file, address, suites, components, class (Ubuntu official, Ubuntu community-maintained, or third party) and the key file its Signed-By names, or "none".

Expected: on a fresh WSL2 Ubuntu 24.04, one file, `ubuntu.sources`, with two entries that both name `/usr/share/keyrings/ubuntu-archive-keyring.gpg`, and no third parties.

If it differs: every extra file in `sources.list.d` is a third-party source. Read it with `cat`, add it to your table and note whether it has Signed-By. Any file in `/etc/apt/trusted.gpg.d` that isn't one of Ubuntu's own is a globally trusted key: note its name. If `ls` says one of the folders doesn't exist, record that and carry on.

**Part 6: Look for software that didn't come through APT.**

Purpose: find what the package database can't see.

Do: run the block. Then, for each program you find in `/usr/local/bin`, `/opt` or `~/.local/bin`, run `dpkg -S` on its full path, and write down what you know about how it got there. "I don't know" is an honest entry and the most useful one in the report.

**Linux**

```bash
# List the folders where manual installs usually land
ls /usr/local/bin /opt
# List your own folder for installed programs (it may not exist)
ls ~/.local/bin
# List the installed snap packages
snap list
```

Expected: on a fresh system the first two commands show little or nothing, and `ls` may say `~/.local/bin` doesn't exist. `snap list` prints either a table of installed snaps or a message that there are none. Each of those results is an answer; record it. For a program that didn't come through APT, `dpkg -S` finds no owner.

If it differs: if the shell says `snap` isn't found, the snap system isn't installed; record that.

**Part 7: Check one package against an advisory.**

Purpose: practice the first response to a supply-chain alert, using CVE-2024-3094.

Do:

**Linux**

```bash
# Print the liblzma5 package's name and installed version
dpkg-query -W liblzma5
# Check its files against their stored checksums (no output means all match)
dpkg -V liblzma5
```

Expected: the first command prints the package name and a version containing `+really5.4.5`. The second prints nothing, which means every file in the package matches its recorded checksum. Write two sentences for the IT lead: is this machine running one of the backdoored versions, and how do you know?

If it differs: a version that is plainly 5.6.0 or 5.6.1 with no `+really` part would be serious on a real system; on a lab machine, record it and check the distribution's security notice. A line from `dpkg -V` beginning `??5` means a file's contents differ from the package's record: copy the line into your notes and don't replace the file.

**Part 8: Write it up.**

Purpose: turn observations into something another person can act on.

Do: write one evidence note for your most interesting finding, using the seven fields from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6). Then add a three-line summary to your report: how many sources this machine trusts and who owns them, how old its package lists are, and what software you found outside APT.

Expected: a note in which "What I saw" quotes real command output and "What I don't know" names at least one thing you didn't check.

If it differs: if nothing looked interesting, write the note about list freshness from Part 4. A clean result with its evidence is still a finding.

## Summary

- A package bundles software's files with information about its version and dependencies; repositories publish packages and their indexes.
- dpkg installs and tracks packages on the machine; APT downloads them, resolves dependencies and uses dpkg underneath.
- `dpkg -S` finds a file's package, `dpkg -L` lists a package's files, and `apt-cache policy` shows installed and candidate versions and their sources.
- APT trusts a repository through a signed Release file and a chain of checksums down to each package.
- That chain stops tampering in transit and on mirrors, but not a compromised archive, a stolen key or malicious code published by the real developers.
- Each third-party repository is another party trusted to run code as administrator; Signed-By limits which key can sign it.
- Downloaded `.deb` files, snaps, pip, npm and scripts piped into a shell bypass APT's chain, and dpkg's database doesn't record most of them.
- Supply-chain attacks such as the 2024 xz backdoor arrive through trusted channels, so sourcing, patching and alertness all matter.

### Key terms

- **Package:** A single archive containing a piece of software's files plus information about its name, version and dependencies.
- **Dependency:** Another package that a package needs in order to work.
- **Repository:** A server that publishes a collection of packages and an index describing them.
- **Package manager:** A tool that installs, updates and removes packages, tracks their files and resolves dependencies.
- **dpkg:** Debian and Ubuntu's low-level tool that installs, removes and inspects local `.deb` packages and keeps the installed-package database.
- **APT:** The Advanced Package Tool, which downloads packages from repositories, resolves dependencies and installs them through dpkg.
- **Release file:** A repository's signed description of its contents, listing checksums for its package lists.
- **Signing key:** The cryptographic key a repository owner uses to sign the Release file; systems check the signature with the matching public key.
- **Supply-chain attack:** Compromising software before it reaches users, so that a trusted source delivers malicious code.
- **PPA:** A Personal Package Archive, a repository hosted on Ubuntu's Launchpad service by an individual or team rather than by Ubuntu.
- **Signed-By:** A repository setting that names the key file (or keys) allowed to sign that repository, instead of every key in APT's global keyrings.

## Check your answers

1. **dpkg will unpack and record it; nothing will fetch what it depends on.** dpkg installs, removes and inspects `.deb` files already on the machine and keeps the installed-package database. APT is the layer that downloads packages from repositories and resolves dependencies, then uses dpkg to do the installing. So `tool.deb` may fail to work until its dependencies are installed, and, as the next section explains, a hand-delivered file also skips APT's repository checks.
2. **That the file wasn't installed by a package, as far as the database knows.** Someone or something put it there another way, such as a manual install, a script or an intruder. It doesn't prove the file is malicious, and Ubuntu notes some files created during installation aren't recognized. It's a question to investigate.
3. **A newer version is available than the one installed.** The system has downloaded lists showing an update but hasn't installed it. `apt upgrade` (after `apt update`) installs it.
4. **Because APT checks a signed chain, not the connection.** The Release file is signed, it lists checksums of the package lists, and those list checksums of each package. A swapped package wouldn't match its checksum, and the attacker can't re-sign the Release file without the owner's private key.
5. **None of them fail.** The Release file carries a good signature from the vendor's real key, and every checksum down the chain matches, because the vendor really did publish that package. The chain proves who delivered it, not that it's honest; this is the xz pattern. Other failures it can't catch: a compromised master archive, a stolen signing key, or an attacker replaying old but correctly signed lists when the repository sets no `Valid-Until` date. It also doesn't check signatures on individual packages.
6. **It limits each repository to the keys in one named file.** Without it, any key in APT's global keyrings (`/etc/apt/trusted.gpg` and `/etc/apt/trusted.gpg.d/`) could sign packages for any repository, so a key added for one vendor could vouch for another's packages. With it, only that vendor's key counts.

**Try it answers.**

1. **Part 1.** Counts vary; most Ubuntu systems have several hundred to a few thousand packages, and the count includes the "Listing..." header line. Your `openssh-client` line reads like the ones in the lesson: name, then suite after the slash, `now`, the version, the architecture, and in brackets whether it was installed directly or automatically as a dependency.
2. **Part 2.** For `/usr/bin/ssh` you should find `openssh-client`, offered by Ubuntu's archive (`noble-updates/main`) and its security archive (`noble-security/main`). A strong answer says whether Installed and Candidate match, and words the origin carefully: the installed version matches what Ubuntu's archives offer, which is evidence of origin, not a download record. If your chosen program was a symbolic link, your notes should show the `readlink -f` step.
3. **Part 3.** A `Good signature` line, two equal checksums and `match` mean the first two links hold: Ubuntu's key signed the Release file, and the package list on disk is the one that file describes. You did not check the third link, the checksum of each `.deb`; APT does that when it downloads a package. If you worked from the lesson's output because your lists were missing, say so in your notes.
4. **Part 4.** The `noble` date is always April 25, 2024, so it tells you nothing about freshness. The `noble-updates` and `noble-security` dates are the evidence. A good answer states the gap in days and draws the conclusion: "lists are N days old, so Candidate versions are current as of that date and no later."
5. **Part 5.** Entries with `main` or `restricted` are Ubuntu official; `universe` and `multiverse` are community-maintained; any file in `sources.list.d` that isn't Ubuntu's is third party. A source in the multi-line format shows a `Signed-By:` line; one-line entries show `[signed-by=...]` in square brackets if they use it. A third-party source with neither, or an unexplained key file in `/etc/apt/trusted.gpg.d`, is worth flagging.
6. **Part 6.** Results vary widely. What matters is that you looked in all four places and recorded each result, including the empty ones. Anything you found that `dpkg -S` can't place belongs in your report with what you know, and don't know, about how it arrived.
7. **Part 7.** Not a backdoored version: the `+really5.4.5` part shows the code is xz 5.4.5 under a version number that sorts above 5.6.1, and Ubuntu's notice for CVE-2024-3094 lists every Ubuntu release as not affected. Silence from `dpkg -V` adds that the installed files match the package's recorded checksums. It doesn't prove the package is honest, only that the files weren't changed after installation.
8. **Part 8.** A good note quotes the real command output in "What I saw" and says plainly in "What I don't know" what you didn't check, such as the third link of the chain or how a program in `/usr/local/bin` got there.

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Andres Freund, [backdoor in upstream xz/liblzma leading to ssh server compromise](https://www.openwall.com/lists/oss-security/2024/03/29/4), oss-security mailing list, March 29, 2024.
- CISA, [Reported Supply Chain Compromise Affecting XZ Utils Data Compression Library, CVE-2024-3094](https://www.cisa.gov/news-events/alerts/2024/03/29/reported-supply-chain-compromise-affecting-xz-utils-data-compression-library-cve-2024-3094) (March 29, 2024).
- Ubuntu, [apt-secure(8)](https://manpages.ubuntu.com/manpages/noble/en/man8/apt-secure.8.html) manual page for Ubuntu 24.04, apt 2.8.4, accessed November 12, 2026 (the Release signature chain, InRelease and Release.gpg, its limits, insecure-repository options and Signed-By).
- Ubuntu, [sources.list(5)](https://manpages.ubuntu.com/manpages/noble/en/man5/sources.list.5.html) manual page, accessed November 12, 2026 (deb822 fields, Signed-By and the default global keyrings, recommended keyring folders).
- Ubuntu, [apt.conf(5)](https://manpages.ubuntu.com/manpages/noble/en/man5/apt.conf.5.html) manual page, accessed November 12, 2026 (Check-Valid-Until and replay attacks).
- Ubuntu, [apt-key(8)](https://manpages.ubuntu.com/manpages/noble/en/man8/apt-key.8.html) manual page, accessed November 12, 2026 (deprecation, last available in Ubuntu 24.04, /etc/apt/keyrings).
- Ubuntu, [apt_preferences(5)](https://manpages.ubuntu.com/manpages/noble/en/man5/apt_preferences.5.html) manual page, accessed November 12, 2026 (default priorities 100 and 500).
- Ubuntu, [dpkg(1)](https://manpages.ubuntu.com/manpages/noble/en/man1/dpkg.1.html) and [dpkg-query(1)](https://manpages.ubuntu.com/manpages/noble/en/man1/dpkg-query.1.html) manual pages, accessed November 12, 2026 (what --verify checks and its output format; what -S doesn't list; -W output).
- Ubuntu archive, [noble-security InRelease](https://archive.ubuntu.com/ubuntu/dists/noble-security/InRelease) and [noble InRelease](https://archive.ubuntu.com/ubuntu/dists/noble/InRelease), fetched November 12, 2026 (Date lines, no Valid-Until line, the SHA-256 of main/binary-amd64/Packages).
- Ubuntu, [Package archive](https://ubuntu.com/project/docs/how-ubuntu-is-made/concepts/package-archive/), Ubuntu project documentation, accessed November 12, 2026 (components, pockets, the release pocket not being updated after release).
- Canonical, [Ubuntu Pro](https://ubuntu.com/pro), accessed November 12, 2026 (free personal use on up to five machines; Main and Universe coverage).
- Ubuntu Security, [CVE-2024-3094](https://ubuntu.com/security/CVE-2024-3094), accessed November 12, 2026 (no released Ubuntu version affected; noble-proposed only).
- Ubuntu, [xz-utils 5.6.1+really5.4.5-1 (Accepted)](https://lists.snapcraft.io/archives/noble-changes/2024-March/020105.html), noble-changes mailing list, March 2024 (the revert upload and its changelog).
- Red Hat, [Urgent security alert for Fedora Linux 40 and Fedora Rawhide users](https://www.redhat.com/en/blog/urgent-security-alert-fedora-40-and-rawhide-users) (March 29, 2024; Fedora Rawhide and Fedora 40 beta, no RHEL version affected).
- Snapcraft, [Assertions](https://snapcraft.io/docs/explanation/security/assertions/index.html), accessed November 12, 2026 (snaps are checked with signed assertions).
- Python Packaging Authority, [Externally Managed Environments](https://packaging.python.org/en/latest/specifications/externally-managed-environments/), accessed November 12, 2026 (the system package manager's database is separate from pip's).
- Ubuntu, [Package management](https://ubuntu.com/server/docs/how-to/software/package-management/index.html), Ubuntu Server documentation, accessed October 29, 2026 (dpkg and APT, sources files, update versus upgrade, universe and multiverse).
- Further reading: [NVD entry for CVE-2024-3094](https://nvd.nist.gov/vuln/detail/CVE-2024-3094).

---

Previous: [Users, groups and permissions](03-02_linux-permissions.md) (Lesson 3.2)

[Module 3 overview](00_Module_overview.md)

Next: [Processes and services](03-04_linux-services.md) (Lesson 3.4)
