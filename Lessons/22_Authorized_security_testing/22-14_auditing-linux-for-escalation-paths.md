# Lesson 22.14: Auditing Linux for escalation paths

Module 22: Authorized security testing · about 90 minutes · status: reviewed · facts checked 2026-12-06

## Why this matters

Most ways an ordinary account becomes root on a Linux server aren't clever. Someone gave a program the setuid bit, wrote a sudo rule for a script anyone could edit, or pointed a root cron job at a file in a folder another account owns. [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4) named the pattern, misconfiguration-based escalation, and reviewed one modeled helper on paper. A tester lists these settings in the first minutes on a host, and so does an attacker. A defender should get there first, with the same list, and fix what it shows.

In this lesson you write a small audit script and run it as root in WSL2 to record what your system looks like now, and you judge every line that isn't OK. Then you plant five weak settings by hand for a lab account that can't log in, find all five with the same script, fix them, and prove each fix by running the script again. A first fix that looks complete leaves three findings, and you find out why. Nothing in this lesson runs a planted program or acts as the lab account: the risk of each setting is explained in words. At the end everything you planted is removed, and the last audit matches the first byte for byte.

## Before you start

- Recall the setuid and setgid bits, `chmod`, `chown` and what sudo is, from [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2).
- Recall `dpkg` and the database of installed packages from [Software and package trust](../03_Linux_fundamentals/03-03_linux-packages.md) (Lesson 3.3).
- Recall units, `ExecStart=` and `User=` from [Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4).
- Recall file capabilities from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6).
- Recall crontab lines and their five time fields from [Shell environment, scheduling and archives](../03_Linux_fundamentals/03-07_linux-ops.md) (Lesson 3.7).
- Recall misconfiguration-based escalation and its links (a lower identity, a writable dependency, a higher-privilege consumer) from [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4).
- Recall a baseline recorded before a change and compared after it, from [Finding and removing Linux persistence](22-10_finding-and-removing-linux-persistence.md) (Lesson 22.10), and why every test needs written permission, from [Rules of engagement and safety](22-01_rules-of-engagement.md) (Lesson 22.1).

Everything runs in your WSL2 Ubuntu 24.04 terminal. Unlike the last few lessons, most blocks use sudo: an audit has to read what only root can read, and planting and fixing the settings changes system files. sudo may ask for your password. Nothing needs the lab VMs or a new package: `find`, `getcap`, `setcap`, `visudo`, `namei` and the rest come with Ubuntu's WSL image, and this lesson installs nothing. One block uses the network: it downloads two package files to read them, and doesn't install them.

**Work only on a system you administer, and in one sitting.** These blocks change `/etc/sudoers.d`, `/etc/cron.d`, `/etc/systemd/system`, `/opt` and the mode of `/usr/bin/true`. Run them in your own WSL2, never on a work or school machine. The weak settings exist from the plant block in the second section until the cleanup block, the last one in the third section; if you have to stop in between, run the cleanup block first.

The course ran every block on January 1, 2027, in a throwaway container made from Ubuntu's own WSL image (`ubuntu-24.04.5-wsl-amd64.wsl`), from a fresh home folder, with sudo 1.9.15p5, findutils 4.9.0, libcap2-bin 2.66, util-linux 2.39.3, passwd 4.13 and cron 3.0pl1. The container stood in for a new WSL2 Ubuntu 24.04: it has the same files, but no Windows drive and no running systemd, and no block here needs either. Your baseline will differ from the course's: it lists what your system has installed, and earlier lessons have installed things on yours. The lines this lesson plants, finds and fixes should match exactly.

## What you'll be able to do

- Name the five kinds of setting that let another account decide what root runs, and say what each one hands over.
- Write and run an audit that marks each setting FINDING, REVIEW or OK, and judge the baseline of your own system with it.
- Fix a setuid file, a file capability, a sudo rule, a cron job and a service unit, including the folders above them.
- Prove each fix with the same finder, and prove the cleanup by comparing with the baseline.

## Where escalation paths come from

### The problem

Root's power reaches other accounts only through things root runs or trusts: a program that runs as its owner, a rule that lets someone run a command as root, a job root starts on a schedule, a service root starts. Most of these are meant to be there. `sudo` itself is a setuid root program, and has to be. An audit that only lists them tells you nothing. It has to say which ones another account can change, and which ones nobody shipped that way.

### Five kinds, two questions

The audit in this lesson looks at five kinds of setting:

1. **Setuid and setgid files.** [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2)'s bits: the program runs with its file owner's user ID, or its group, whoever starts it.
2. **File capabilities.** [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6)'s slices of root's power, stored on a program file and granted when it runs. The `capabilities(7)` manual describes `CAP_DAC_READ_SEARCH` as bypassing file read permission checks and directory read and execute permission checks.
3. **sudo rules.** A rule names who may run what, as whom. Ubuntu's `/etc/sudoers` ends with `@includedir /etc/sudoers.d`, and the `sudoers(5)` manual says sudo then reads each file in that folder, skipping names that end in `~` or contain a dot. A file there is a **sudoers drop-in**: a file that sudo reads as part of its policy, so a package or an administrator can add a rule without editing the main file. The manual adds a `NOPASSWD` tag that drops the password prompt for the commands after it.
4. **System cron jobs.** `/etc/crontab` and the files in `/etc/cron.d` name the account each job runs as. The `cron(8)` manual says Debian's cron reads the files in `/etc/cron.d` in the same format as `/etc/crontab`, user field included, and watches them for changes. Ubuntu's `/etc/crontab` also has root run every script in `/etc/cron.hourly`, `cron.daily`, `cron.weekly` and `cron.monthly`.
5. **Service units.** A unit in `/etc/systemd/system` names a program in `ExecStart=`. The `systemd.exec(5)` manual says a system service runs as root unless `User=` names another account. A `.conf` file in a folder named after the unit, such as `cron.service.d`, changes the unit too, even one that a package installed. Such a file is a **unit drop-in**.

For the last three the question is the same: can another account change the program, the rule, the job or the file it points at? "Another" means neither root nor the account the job runs as: a job that runs as `backup` and starts a script `backup` owns hands nobody anything new. The `sudoers(5)` manual says why that matters: once sudo starts a program, the program can do whatever it likes, including start others. Whoever can rewrite a script that root runs decides what root does next.

The answer has to cover more than the file. You can change what a path means by editing the file, or by replacing it, and replacing it needs write access to the folder that holds it. The **write chain** of a path is the file and every folder above it, up to `/`. If any part of it can be changed by another account, so can whatever root finds at that path. `audit.sh`'s `chain` function walks it from the file up to `/` and stops at the first part that belongs to another account, or that has a group or other write bit (octal 022, the same test as 22.4's model). A symbolic link adds a second path: whoever can change the file the link points to, or a folder above that file, decides what runs. So at every link `chain` walks the target's path as well.

For setuid files and capabilities the question is different. No ordinary account can make a root-owned setuid file, so the audit asks where the bit came from. A **package-owned file** is one the package database lists as installed by a package; `dpkg-query -S` names the package. That alone isn't an answer. A package owns the file's name, and anyone with root can change the file's mode afterward: `find` belongs to the package `findutils`, and `find` with the setuid bit gives every account root, because `find` can start other programs. So the audit asks two things: which package owns the file, and did the package ship it that way?

`dpkg` can't answer the second one. Its `--verify` option compares a file's contents with the checksum the package recorded; the `dpkg(1)` manual says that's the only check it makes, so a changed mode goes unnoticed. The audit therefore carries its own list, `expected.txt`: the setuid, setgid and capability files that Ubuntu's packages really ship, each with its owner, group, mode and capabilities. A file that isn't on the list, or is there with another mode, is a FINDING until someone can explain it, whichever package owns it. For a file that is on the list, the audit also asks `dpkg --verify` whether the contents changed, because a list of names and modes says nothing about a program that was swapped. A `dpkg` diversion, which puts a package's own file somewhere else so that another can take its place, is a FINDING too.

![The Linux audit's two questions: for sudo rules, system cron jobs and service units, can another account change the file or anything in its write chain up to /, links included; for setuid files and file capabilities, which package owns the file and did the package ship it that way, or is it a finding until explained.](assets/22-14-two-questions.svg)

### Worked example: the list of what Ubuntu ships

The first block writes the list. It comes from the packages, not from one computer. On January 1, 2027, the course took the 1,501 packages that are in Ubuntu's WSL image or come with the Ubuntu packages this course installs, downloaded the amd64 files that Ubuntu 24.04's archive offered for them, and read two things in each: the modes inside the package, and the scripts that run after the install, because some packages set the bit or the capability there. Each line is a path, its owner, its group, its mode and any capabilities.

**Linux**

```bash
# Make this lesson's folder in your lab terminal and work in it
mkdir -p ~/m22lab/audit && cd ~/m22lab/audit
# Write expected.txt: setuid, setgid and capability files as Ubuntu 24.04's packages ship them (amd64, archive of January 1, 2027)
cat > expected.txt <<'EOF'
/usr/bin/at daemon daemon 6755
/usr/bin/chage root shadow 2755
/usr/bin/chfn root root 4755
/usr/bin/chsh root root 4755
/usr/bin/crontab root crontab 2755
/usr/bin/dotlock.mailutils root root 2755
/usr/bin/dotlockfile root mail 2755
/usr/bin/expiry root shadow 2755
/usr/bin/fusermount3 root root 4755
/usr/bin/gpasswd root root 4755
/usr/bin/ksu.mit root root 4755
/usr/bin/mount root root 4755
/usr/bin/newgidmap root root 4755
/usr/bin/newgrp root root 4755
/usr/bin/newuidmap root root 4755
/usr/bin/passwd root root 4755
/usr/bin/ping root root 755 cap_net_raw=ep
/usr/bin/ssh-agent root _ssh 2755
/usr/bin/su root root 4755
/usr/bin/sudo root root 4755
/usr/bin/umount root root 4755
/usr/lib/dbus-1.0/dbus-daemon-launch-helper root messagebus 4754
/usr/lib/landscape/apt-update root landscape 4754
/usr/lib/mysql/plugin/auth_pam_tool_dir/auth_pam_tool root root 4755
/usr/lib/openssh/ssh-keysign root root 4755
/usr/lib/polkit-1/polkit-agent-helper-1 root root 4755
/usr/lib/snapd/snap-confine root root 755 cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_setgid,cap_setuid,cap_sys_chroot,cap_sys_ptrace,cap_sys_admin,cap_sys_resource=p
/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper root root 755 cap_net_bind_service,cap_net_admin,cap_sys_nice=ep
/usr/lib/x86_64-linux-gnu/utempter/utempter root utmp 2755
/usr/sbin/pam_extrausers_chkpwd root shadow 2755
/usr/sbin/postdrop root postdrop 2555
/usr/sbin/postqueue root postdrop 2555
/usr/sbin/unix_chkpwd root shadow 2755
EOF
# Count the lines
wc -l < expected.txt
```

```text
33
```

Most of these files aren't on your system, and that's fine: the list says what may be there, not what must be. It also has limits, and you need them to read a FINDING:

- It's for amd64 (also called x86_64), the processor type of most PCs. On an ARM computer some folder names differ, and the course hasn't checked a list there. `dpkg --print-architecture` prints yours.
- It knows only the Ubuntu packages this course installs. Another package, or one from another source such as the Wazuh agent or Zeek, may ship a setuid program the list doesn't name.
- It describes the packages' default answers. The course tells you to answer No when `tshark` asks whether other users may capture packets. With Yes, `dumpcap` gets capabilities, and that's a FINDING here: your own choice, to be explained like any other.
- It's dated. Ubuntu may change a mode in a later update, and an old system may still have an old one: the `snapd` of April 2024 shipped `snap-confine` as a setuid program, today's ships it with capabilities instead. Update your system before you judge a difference.

### Worked example: a baseline of your own system

The next block writes `audit.sh` and runs it once, before you change anything. Read the script before you run it: it only reads. Start with the numbered parts near the end, one for each place it looks, and go back to the functions above them when a part calls one. `find -xdev` keeps it on the root filesystem, so it doesn't walk your Windows drive under `/mnt/c`. `getcap` prints each program's capabilities. The loops print every active line of the sudo policy and of the system cron files, and every unit in `/etc/systemd/system`, each with its verdict:

- **FINDING**: another account can change it, or no package on the list shipped it that way.
- **REVIEW**: the audit can't decide. A sudo rule for `ALL` commands names no program to check, a rule with a pattern such as `*` or with a whole folder covers more than it shows, an `@include` line can read rules from somewhere else, and some paths can't be followed from the text alone, such as one that has a space, `$`, `{` or `%` in it, or one that starts with `~` or `./`.
- **OK**: the audit looked and found neither.

The output is sorted, so two runs can be compared line by line.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/audit
# Write audit.sh: it lists five kinds of setting that can let another account act as root, each marked FINDING, REVIEW or OK
cat > audit.sh <<'EOF'
# audit.sh: run it as root (sudo bash audit.sh); an ordinary user can't read the sudo policy or every folder
export LC_ALL=C
# the list of setuid, setgid and capability files that Ubuntu's packages ship, in the same folder as this script
list=$(dirname "$0")/expected.txt
[ -s "$list" ] || { echo "audit.sh: $list is missing, write it first" >&2; exit 1; }
# chain PATH ACCOUNT: print the first part of PATH, or a folder above it, that someone other than root or ACCOUNT could change
chain() {
  local p=$1 a=$2 n=${3:-0} t r
  # give up after 40 links in a row, as Linux itself does
  [ "$n" -gt 40 ] && return
  while :; do
    if [ -L "$p" ]; then
      # a link: its own mode is always 777 and means nothing, so walk the path it points to
      t=$(readlink "$p"); [ "${t#/}" = "$t" ] && t=${p%/*}/$t
      r=$(chain "$t" "$a" $((n + 1))); [ -n "$r" ] && { echo "$r"; return; }
    elif [ -e "$p" ] && [ ! -c "$p" ]; then
      # a file or folder (devices such as /dev/null are skipped): look at its owner and at the group and other write bits
      set -- $(stat -c '%U %a' "$p")
      if { [ "$1" != root ] && [ "$1" != "$a" ]; } || [ $(( 8#$2 & 8#022 )) -ne 0 ]; then echo "$p ($1 $2)"; return; fi
    fi
    [ "$p" = / ] && return
    # go up one folder: cut off everything after the last /
    p=${p%/*}; p=${p:-/}
  done
}
# worst: read verdicts and print one: the first FINDING, else the first REVIEW, else OK
worst() { local v; v=$(cat); grep -m 1 '^FINDING' <<< "$v" || grep -m 1 '^REVIEW' <<< "$v" || echo OK; }
# writable PATH ACCOUNT: FINDING and the writable part of PATH, or nothing
writable() { local w; w=$(chain "$1" "$2"); [ -n "$w" ] && echo "FINDING writable: $w"; }
# odd: shapes of a path the audit can't follow: starting with ~ . .. $ or ^, holding $ { or %, or a space in quotes or after a backslash
odd='(^|[[:space:]"'\''=;|&(,:>])(\^|~[^/[:space:]]*|\.\.?|\$[^/[:space:]]+)/|/[^[:space:]]*[${%]|\\[ x]|"[^"]*/[^" ]* [^"]*"|'\''[^'\'']*/[^'\'' ]* [^'\'']*'\'
# verdict ACCOUNT TEXT: check the write chain of every absolute path in TEXT, for a job that runs as ACCOUNT
verdict() {
  local x
  {
    for x in $(tr ' \t"'\'';|&()<>,=:!`{}' '\n' <<< "$2" | grep '^/'); do writable "$x" "$1"; done
    grep -q -E "$odd" <<< "$2" && echo "REVIEW path not followed"
  } | worst
}
# pkg FILE: the package that owns FILE, none, or diverted (Ubuntu 24.04 lists some files under /bin, not /usr/bin)
pkg() {
  local o
  o=$(dpkg-query -S "$1" 2>/dev/null | head -n 1 | cut -d: -f1)
  [ -z "$o" ] && [ "${1#/usr}" != "$1" ] && o=$(dpkg-query -S "${1#/usr}" 2>/dev/null | head -n 1 | cut -d: -f1)
  # a diversion tells dpkg to put the package's own file somewhere else, so the file here is another one
  case $o in *diversion*) o=diverted ;; esac
  echo "${o:-none}"
}
# known FILE OWNER GROUP MODE [CAPABILITIES]: OK if expected.txt has exactly this line and the package's checksum still fits
known() {
  local k s=OK why= n=${1//[[:cntrl:]]/?}
  k=$(pkg "$1")
  # n is the name with a ? for a line break or another control character, so one file stays one line
  if [ "$k" = diverted ]; then s=FINDING; why=" | a diversion moved the package's own file"
  elif ! grep -q -x -F "$n ${*:2}" "$list"; then s=FINDING; why=" | not in expected.txt"
  elif [ "$k" = none ]; then s=FINDING; why=" | no package owns it now"
  elif dpkg --verify "$k" 2>/dev/null | grep -q -E " (/usr)?${1#/usr}\$"; then s=FINDING; why=" | contents differ from the package's"
  fi
  echo "$s $n ${5:+$5 }owner=$2 group=$3 mode=$4 package=$k$why"
}
# lines FILE...: the files' lines, with a line that ends in a backslash joined to the next one
lines() { sed -E ':a; /\\$/ { N; s/[[:space:]]*\\\n[[:space:]]*/ /; b a }' "$@" 2>/dev/null; }
{
# 1. setuid and setgid files on the root filesystem
find / -xdev -type f \( -perm -4000 -o -perm -2000 \) -print0 | while IFS= read -r -d '' f; do
  echo "SETID $(known "$f" $(stat -c '%U %G %a' "$f"))"
done
# 2. programs with file capabilities on the root filesystem
find / -xdev -type f -perm /111 -print0 | xargs -0 getcap 2>/dev/null | while IFS= read -r l; do
  # the capabilities follow the last space; a name may hold spaces too
  f=${l% *}; c=${l##* }
  echo "CAP $(known "$f" $(stat -c '%U %G %a' "$f" 2>/dev/null) "$c")"
done
# 3. sudo rules in /etc/sudoers and the files sudo reads from /etc/sudoers.d (names with no dot and no final ~)
for f in /etc/sudoers /etc/sudoers.d/*; do
  case ${f##*/} in *.*|*~) continue ;; esac
  # skip comments, Defaults and the usual @includedir; a # before a number is a user ID, and #include is an old form of @include
  lines "$f" | grep -E '^[[:space:]]*([^#[:space:]]|#[0-9]|#include)' | grep -v -E '^[[:space:]]*(Defaults|[@#]includedir /etc/sudoers\.d$)' | tr -s ' \t' '  ' | while read -r l; do
    v=$(verdict root "$l")
    # r: what the rule allows, without the part up to the first = and without (...)
    r=$(sed -E 's/^[^=]*=//; s/\([^)]*\)//g' <<< "$l")
    if [ "$v" = OK ] && grep -q -w ALL <<< "$r"; then v="REVIEW any command"; fi
    # * ? [ and ^ stand for many names, and a path that ends in / means every program in that folder
    if [ "$v" = OK ] && grep -q -E '[*?[^]|/([[:space:],:#]|$)' <<< "$r"; then v="REVIEW pattern or folder"; fi
    case $l in [@#]include*) [ "$v" = OK ] && v="REVIEW more rules in another place" ;; esac
    echo "SUDO $v | $f: $l"
  done
  w=$(writable "$f" root); [ -n "$w" ] && echo "SUDO $w | $f"
done
# 4. system cron jobs in /etc/crontab and /etc/cron.d, and the files themselves
for f in /etc/crontab /etc/cron.d/*; do
  grep -v -E '^[[:space:]]*(#|$|[A-Za-z_]+[[:space:]]*=)' "$f" | tr -s ' \t' '  ' | while read -r l; do
    # the account is field 6, or field 2 after a word such as @daily
    case $l in @*) n=2 ;; *) n=6 ;; esac
    echo "CRON $(verdict "$(cut -d' ' -f"$n" <<< "$l")" "$l") | $f: $l"
  done
  w=$(writable "$f" root); [ -n "$w" ] && echo "CRON $w | $f"
done
# 5. the scripts root runs every hour, day, week and month; only a finding gets a line
for f in /etc/cron.{hourly,daily,weekly,monthly}/*; do
  w=$(writable "$f" root); [ -n "$w" ] && echo "CRON $w | $f"
done
# 6. everything else in /etc/systemd/system: the folder itself, links, timers, sockets and drop-ins; only a finding gets a line
find /etc/systemd/system \( -type l -o ! -name '*.service' \) | while IFS= read -r f; do
  w=$(writable "$f" root); [ -n "$w" ] && echo "UNIT $w | $f"
done
# 7. service units in /etc/systemd/system, links to units elsewhere, and drop-ins (NAME.service.d/*.conf), which change any unit
{
  find /etc/systemd/system -name '*.service' ! -type d -exec readlink -f {} + | grep -v -E '^(/usr/lib/systemd/|/dev/null$)'
  find /etc/systemd/system -type d -name '*.service.d' | sed 's/\.d$//'
} | sort -u | while read -r f; do
  d=/etc/systemd/system/${f##*/}.d; m=$f; n=$f
  # a drop-in for a unit that a package installed: read that unit too
  [ -e "$m" ] || { m=/usr/lib/systemd/system/${f##*/}; n=$d; }
  # the last User= wins
  u=$(lines "$m" "$d"/*.conf | sed -n -E 's/^[[:space:]]*User[[:space:]]*=[[:space:]]*//p' | tail -n 1)
  x=$(lines "$m" "$d"/*.conf | sed -n -E 's/^[[:space:]]*Exec[A-Za-z]*[[:space:]]*=[[:space:]]*//p')
  # settings that hand the program its environment: a variable such as LD_PRELOAD or PATH can make it run other code
  e=$(lines "$m" "$d"/*.conf | sed -n -E 's/^[[:space:]]*Environment(File)?[[:space:]]*=[[:space:]]*-?//p')
  # + or ! in front of a program gives it root's power whatever User= says, and it gets the same environment
  b=${u:-root}; grep -q -E '^[-@:]*[+!]' <<< "$x" && b=root
  v=$({
    verdict "$b" "$e"
    for p in "$m" "$d" "$d"/*.conf; do writable "$p" root; done
    while read -r l; do a=${u:-root}; grep -q -E '^[-@:]*[+!]' <<< "$l" && a=root; verdict "$a" "$(sed -E 's/^[-@+!:]+//' <<< "$l")"; done <<< "$x"
  } | worst)
  echo "UNIT $v | $n user=${u:-root} exec=$(sed -E 's/^[-@+!:]+//' <<< "$x" | tr '\n' ' ' | sed 's/ $//')"
done
} | sort
EOF
# Run it as root and keep what it prints as the baseline: this system before you change anything
sudo bash audit.sh > baseline.txt
# Count the lines by kind and verdict
cut -d' ' -f1,2 baseline.txt | uniq -c
# Show every line except the long setuid and setgid list (that list is in baseline.txt)
grep -v '^SETID ' baseline.txt
```

```text
      3 CAP OK
      6 CRON OK
     21 SETID OK
      3 SUDO REVIEW
CAP OK /usr/bin/ping cap_net_raw=ep owner=root group=root mode=755 package=iputils-ping
CAP OK /usr/lib/snapd/snap-confine cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_setgid,cap_setuid,cap_sys_chroot,cap_sys_ptrace,cap_sys_admin,cap_sys_resource=p owner=root group=root mode=755 package=snapd
CAP OK /usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper cap_net_bind_service,cap_net_admin,cap_sys_nice=ep owner=root group=root mode=755 package=libgstreamer1.0-0
CRON OK | /etc/cron.d/e2scrub_all: 10 3 * * * root test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r
CRON OK | /etc/cron.d/e2scrub_all: 30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron
CRON OK | /etc/crontab: 17 * * * * root cd / && run-parts --report /etc/cron.hourly
CRON OK | /etc/crontab: 25 6 * * * root test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }
CRON OK | /etc/crontab: 47 6 * * 7 root test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }
CRON OK | /etc/crontab: 52 6 1 * * root test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }
SUDO REVIEW any command | /etc/sudoers: %admin ALL=(ALL) ALL
SUDO REVIEW any command | /etc/sudoers: %sudo ALL=(ALL:ALL) ALL
SUDO REVIEW any command | /etc/sudoers: root ALL=(ALL:ALL) ALL
```

On this fresh system there's no FINDING: 21 setuid or setgid files and 3 programs with capabilities, all on the list with the right mode, 3 sudo rules and 6 cron lines. There's no UNIT line, because `/etc/systemd/system` holds only links to units that packages installed elsewhere. The audit walks every link's path, but prints a line for it only when it finds something. The cron lines name only root-owned paths. `snap-confine` carries ten capabilities, `cap_dac_read_search` and `cap_setuid` among them, and it's OK because the `snapd` package sets exactly those ten. On a second container with all the Ubuntu packages this course installs, the same script printed no FINDING either. Your counts will differ.

### Worked example: judge the baseline

From here on the lesson shows only what's new since the baseline, so anything wrong in the baseline itself would drop out of sight. Look at it now. This block puts every line that isn't OK in a file of its own.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/audit
# Copy every baseline line that isn't OK to review.txt
awk '$2 != "OK"' baseline.txt > review.txt
# Show them
cat review.txt
```

```text
SUDO REVIEW any command | /etc/sudoers: %admin ALL=(ALL) ALL
SUDO REVIEW any command | /etc/sudoers: %sudo ALL=(ALL:ALL) ALL
SUDO REVIEW any command | /etc/sudoers: root ALL=(ALL:ALL) ALL
```

These three are Ubuntu's own rules: `root`, and members of the groups `admin` and `sudo`, may run any command. That's a full way to root on purpose, so the audit can't call it OK. The question it leaves to you is who is in those groups: `getent group sudo admin` lists them. A rule like this with `NOPASSWD`, or for an account you don't know, needs a better reason than "it was there".

For each line in your own `review.txt`, find the package, the owner and the purpose. Then open the file with `nano review.txt` and write your answer under the line, in one of two forms: `known:` and the reason, or `repaired:` and what you did. Common reasons for a FINDING on a system that took this course:

- A path under `containers/storage`: a file inside a container image that Podman downloaded. An image holds a whole small Linux, its own `passwd` and `su` included, and no package of your system owns them. In the course's test these files belonged to the ordinary account that pulled the image, not to root.
- `/usr/bin/dumpcap`: you answered Yes to the capture question.
- A program from a package that isn't on the list: ask the package, as in the next example.

Anything you can't explain isn't "known". Find out first, and repair it if nobody needs it. After a repair, run the audit again with `sudo bash audit.sh > baseline.txt`. Only a baseline you've reviewed is worth comparing with.

### Worked example: a listing is not a finding, and a package name is not an answer

A list of setuid files looks alarming until you ask where each came from. The next block takes three lines from the baseline and checks one of them by hand. It ends with `visudo -c`, sudo's own check: with no file named, the `visudo(8)` manual says it checks the syntax of the policy and every file it includes, and their ownership and permissions too.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/audit
# Show three of the setuid lines: the file, its owner, group and mode, and the package that owns it
grep -E '^SETID OK /usr/bin/(passwd|su|sudo) ' baseline.txt
# Ask dpkg which package owns passwd, the way audit.sh does
dpkg-query -S /usr/bin/passwd
# Show the mode of passwd: the s in the owner's execute place is the setuid bit
stat -c '%A %U %n' /usr/bin/passwd
# Check the whole sudo policy, with its files' owners and modes, the way sudo will read it
sudo visudo -c
```

```text
SETID OK /usr/bin/passwd owner=root group=root mode=4755 package=passwd
SETID OK /usr/bin/su owner=root group=root mode=4755 package=util-linux
SETID OK /usr/bin/sudo owner=root group=root mode=4755 package=sudo
passwd: /usr/bin/passwd
-rwsr-xr-x root /usr/bin/passwd
/etc/sudoers: parsed OK
/etc/sudoers.d/README: parsed OK
```

The package database says `passwd` installed `/usr/bin/passwd`, and `stat` shows the `s` where the owner's `x` would be. Did the package ship it that way? The package file itself knows. This block needs the network. If `apt-get download` says a file wasn't found, run `sudo apt-get update` and try again.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/audit
# Download two package files without installing them (-qq keeps it quiet)
apt-get -qq download passwd findutils
# Show the mode that the package passwd gives its program passwd
dpkg-deb --contents passwd_*.deb | grep '/usr/bin/passwd$'
# Show the mode that the package findutils gives find
dpkg-deb --contents findutils_*.deb | grep '/usr/bin/find$'
# ping's capability isn't in its package's file list: the script that runs after the install sets it
grep -n setcap /var/lib/dpkg/info/iputils-ping.postinst
# Remove the two downloads
rm passwd_*.deb findutils_*.deb
```

```text
-rwsr-xr-x root/root     63640 2026-12-16 18:32 ./usr/bin/passwd
-rwxr-xr-x root/root    204264 2024-04-08 15:57 ./usr/bin/find
8:    if setcap cap_net_raw+ep $PROGRAM; then
```

`passwd` is shipped with the `s`, `find` without it, and `ping` gets `cap_net_raw` from its package's own script. So a setuid `passwd` is expected and a setuid `find` is not, although a package owns both. `passwd`, `su` and `sudo` are setuid root because their job is to act for you as root. Whether a package's own setuid program is safe isn't something this audit can judge; that's the maintainers' job and your update process's.

Updates don't look after modes either. The course set the setuid bit on a packaged program in the container. `apt-get install` found no newer version and left the bit alone; only reinstalling the package put the shipped mode back. A wrong bit can stay for as long as the package has no update.

### Check your understanding

1. Why does `audit.sh` check every folder above a script, not only the script?
2. The baseline marks `/usr/bin/sudo` OK. What exactly has the audit checked about it, and what hasn't it? Why would the package's name alone not be enough?
3. A classmate removed `-xdev` from the `find` in `audit.sh` and it now crawls. Explain why the option matters in WSL2.

## Five weak settings, planted and found

### The problem

A clean baseline says nothing about the audit itself. Until you've seen it catch each kind of mistake, you don't know whether it would. So you make the mistakes on purpose, in a form that can't hurt anything, and check that every one of them shows up.

### A lab account that can't log in

All five settings give power to one account, `m22user`, made for this lesson. It has no home folder (`useradd -M`), its shell is `/usr/sbin/nologin`, and it has no password: `useradd` leaves the password field locked, and `passwd -S` prints `L` for that. A **locked account** is one whose stored password can match nothing, so nobody can log in to it with a password. The `passwd(1)` manual warns that a lock alone doesn't disable an account, because another way in, such as an SSH key, still works; `m22user` has no home folder for a key to live in either. So each setting below is a real misconfiguration on your system, and no person can use it. That's the shape every planted test should have: real enough for the finder, useless to anyone else, and gone at the end.

### Worked example: plant five weak settings

The comment above each line says which weak setting it makes. The first one changes a program Ubuntu installed: it sets the setuid bit on `/usr/bin/true`, which does nothing and reports success, with the bit or without it. On a program such as `find` or Python the same change would give root to every account, so never use one of those for a test. Three of the others, the sudo rule, the cron job and the unit, point at copies of one do-nothing script, `job.sh`, which holds only `exit 0`. Those copies and a copy of `cat` live in `/opt/m22audit`, a folder owned by `m22user`. That's a sixth mistake, and you'll meet it in the third section. Two habits from real administration are in the block too. `install` copies a file and sets its owner and mode in the same command. And the sudo rule is checked with `visudo -cf` before it goes where sudo reads it: sudo reads every file in `/etc/sudoers.d`, so a mistake in one is a mistake in the whole policy.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/audit
# Make the lab account: no home folder (-M) and no login shell; useradd gives it no password, so its password is locked
sudo useradd -M -s /usr/sbin/nologin m22user
# Show the account's name and password state (L means locked)
sudo passwd -S m22user | cut -d' ' -f1,2
# Weak setting 1: the setuid bit on /usr/bin/true, a packaged program that ships without it (and does nothing)
sudo chmod u+s /usr/bin/true
# Make the folder for the lab's programs, owned by the lab account
sudo install -d -o m22user -g m22user -m 0755 /opt/m22audit
# Write job.sh, the do-nothing script the next three settings point at
printf '#!/bin/sh\nexit 0\n' > job.sh
# Weak setting 2, part 1: install job.sh as the backup script, owned by the lab account
sudo install -o m22user -g m22user -m 0755 job.sh /opt/m22audit/m22-backup.sh
# Weak setting 2, part 2: write a sudo rule that lets the lab account run that script as root with no password
printf 'm22user ALL=(root) NOPASSWD: /opt/m22audit/m22-backup.sh\n' > m22audit.sudoers
# Check the rule's syntax before sudo reads it: a broken file in /etc/sudoers.d can stop sudo working for everyone
sudo visudo -cf m22audit.sudoers
# Install the rule where sudo reads it, owned by root and read-only (0440)
sudo install -o root -g root -m 0440 m22audit.sudoers /etc/sudoers.d/m22audit
# Weak setting 3, part 1: a copy of cat, owned by root
sudo install -o root -g root -m 0755 /usr/bin/cat /opt/m22audit/m22-cat
# Weak setting 3, part 2: give it the capability to read any file, whatever the file's permissions say
sudo setcap cap_dac_read_search+ep /opt/m22audit/m22-cat
# Weak setting 4, part 1: install job.sh as the cleanup script, owned by root but writable by every account (0777)
sudo install -o root -g root -m 0777 job.sh /opt/m22audit/m22-cleanup.sh
# Weak setting 4, part 2: write a system cron line that runs it as root at 03:17 every day
printf '17 3 * * * root /opt/m22audit/m22-cleanup.sh\n' > m22audit.cron
# Install the cron line where cron reads it
sudo install -o root -g root -m 0644 m22audit.cron /etc/cron.d/m22audit
# Weak setting 5, part 1: install job.sh as the service's program, owned by root
sudo install -o root -g root -m 0755 job.sh /opt/m22audit/m22-svc.sh
# Weak setting 5, part 2: write a service unit that starts it (this lesson never starts the unit)
printf '[Unit]\nDescription=Course lab unit, never started\n\n[Service]\nType=oneshot\nExecStart=/opt/m22audit/m22-svc.sh\n' > m22audit.service
# Install the unit writable by every account (0666)
sudo install -o root -g root -m 0666 m22audit.service /etc/systemd/system/m22audit.service
# Check the whole sudo policy again, now with the new file
sudo visudo -c
```

```text
m22user L
m22audit.sudoers: parsed OK
/etc/sudoers: parsed OK
/etc/sudoers.d/README: parsed OK
/etc/sudoers.d/m22audit: parsed OK
```

`passwd -S` shows the account locked. `visudo` parsed the new rule on its own, then the whole policy with it in place. Nothing else printed: `chmod`, `install`, `setcap` and `useradd` say nothing when they work.

### Worked example: find them

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/audit
# Run the same audit again
sudo bash audit.sh > planted.txt
# Show the lines that are in planted.txt and not in the baseline (comm needs both files sorted the same way)
LC_ALL=C comm -13 baseline.txt planted.txt
# Count the baseline lines that are missing now: none should be
LC_ALL=C comm -23 baseline.txt planted.txt | wc -l
```

```text
CAP FINDING /opt/m22audit/m22-cat cap_dac_read_search=ep owner=root group=root mode=755 package=none | not in expected.txt
CRON FINDING writable: /opt/m22audit/m22-cleanup.sh (root 777) | /etc/cron.d/m22audit: 17 3 * * * root /opt/m22audit/m22-cleanup.sh
SETID FINDING /usr/bin/true owner=root group=root mode=4755 package=coreutils | not in expected.txt
SUDO FINDING writable: /opt/m22audit/m22-backup.sh (m22user 755) | /etc/sudoers.d/m22audit: m22user ALL=(root) NOPASSWD: /opt/m22audit/m22-backup.sh
UNIT FINDING writable: /etc/systemd/system/m22audit.service (root 666) | /etc/systemd/system/m22audit.service user=root exec=/opt/m22audit/m22-svc.sh
0
```

Five new lines, all FINDING, and the count after them says no baseline line went missing: the audit saw exactly what you changed. Read each as a report would, in words:

- **SETID** `/usr/bin/true`: the package `coreutils` owns this program, and `coreutils` ships it without the bit. Here it does no harm. The finding is that someone with root changed a system program and nobody can account for it, and the next program they change may be one that gives root away.
- **CAP** `/opt/m22audit/m22-cat`: no package owns this file (`package=none`). Every account can run this copy of `cat`, and with `cap_dac_read_search` it reads any file, the password hashes in `/etc/shadow` included, the file [Password strength on your own hashes](22-13_password-strength-on-your-own-hashes.md) (Lesson 22.13) never touched. Nobody needs to become root to copy them.
- **SUDO** `/etc/sudoers.d/m22audit`: `m22user` may run the backup script as root with no password, and `m22user` owns the script. Whatever that account writes into it, root runs.
- **CRON** `/etc/cron.d/m22audit`: root runs the cleanup script at 03:17 every day, and every account may write the script (mode 777). Anyone on the system chooses what root does at 03:17.
- **UNIT** `/etc/systemd/system/m22audit.service`: every account may edit the unit (mode 666), so anyone can change the program it starts, which runs as root because the unit names no `User=`.

None of this was tried. The lesson doesn't need to run anything as `m22user` to know these are paths: each FINDING line names the part another account controls, and the manuals say what root does with it. That's also how to write such a finding in a real test: the evidence is the setting and who can change it, and running a payload adds risk without adding proof.

### Check your understanding

4. Why does the lab account have no password, no home folder and no login shell?
5. The CAP finding doesn't make anyone root. Why is it still a finding?
6. A colleague wants to copy the sudo rule straight into place. Explain why it's checked with `visudo -cf` first.

## The fix and the proof

### The problem

A fix nobody has tested is a guess. The obvious fixes for these five settings are small: clear a bit, remove a capability, change an owner or a mode. The test is the finder that found them, run again: if it still prints FINDING, the fix didn't work, whatever it looked like. Proving a fix by running the check that found the problem again, unchanged, is a **same-finder proof**. It proves exactly what the finder checks, no more, so it's only as good as the finder.

### Worked example: the obvious fix

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/audit
# Fix 1: take the setuid bit off true again
sudo chmod u-s /usr/bin/true
# Fix 2 and fix 4: make root the owner of both scripts
sudo chown root:root /opt/m22audit/m22-backup.sh /opt/m22audit/m22-cleanup.sh
# Fix 2 and fix 4: let only the owner write them
sudo chmod 0755 /opt/m22audit/m22-backup.sh /opt/m22audit/m22-cleanup.sh
# Fix 3: remove the capability from the copy of cat
sudo setcap -r /opt/m22audit/m22-cat
# Fix 5: let only root write the unit
sudo chmod 0644 /etc/systemd/system/m22audit.service
# Prove it with the same finder: run the audit again
sudo bash audit.sh > fix1.txt
# Show what is still new since the baseline
LC_ALL=C comm -13 baseline.txt fix1.txt
```

```text
CRON FINDING writable: /opt/m22audit (m22user 755) | /etc/cron.d/m22audit: 17 3 * * * root /opt/m22audit/m22-cleanup.sh
SUDO FINDING writable: /opt/m22audit (m22user 755) | /etc/sudoers.d/m22audit: m22user ALL=(root) NOPASSWD: /opt/m22audit/m22-backup.sh
UNIT FINDING writable: /opt/m22audit (m22user 755) | /etc/systemd/system/m22audit.service user=root exec=/opt/m22audit/m22-svc.sh
```

The setuid bit and the capability are gone, and so are their lines. The sudo, cron and unit lines are still FINDING, but each now names a different part: `/opt/m22audit (m22user 755)`. The scripts and the unit belong to root now, mode 755 and 644, but they sit in a folder `m22user` owns.

### Worked example: the folder

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/audit
# Show every part of the backup script's path with its mode, owner and group
namei -l /opt/m22audit/m22-backup.sh
# Fix the folder: make root its owner, so only root can add, rename or replace the files in it
sudo chown root:root /opt/m22audit
# Run the audit again
sudo bash audit.sh > fix2.txt
# Show what is still new since the baseline
LC_ALL=C comm -13 baseline.txt fix2.txt
# Count the FINDING lines in the whole audit
awk '$2 == "FINDING"' fix2.txt | wc -l
```

```text
f: /opt/m22audit/m22-backup.sh
drwxr-xr-x root    root    /
drwxr-xr-x root    root    opt
drwxr-xr-x m22user m22user m22audit
-rwxr-xr-x root    root    m22-backup.sh
CRON OK | /etc/cron.d/m22audit: 17 3 * * * root /opt/m22audit/m22-cleanup.sh
SUDO OK | /etc/sudoers.d/m22audit: m22user ALL=(root) NOPASSWD: /opt/m22audit/m22-backup.sh
UNIT OK | /etc/systemd/system/m22audit.service user=root exec=/opt/m22audit/m22-svc.sh
0
```

`namei -l` shows the chain the finder walked: `/` and `opt` are root's, `m22audit` is `m22user`'s, the script is root's. Write permission on a folder is what lets an account rename or delete the names in it and create new ones (it's why [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2) needed the sticky bit to stop that in shared folders), so `m22user` could still have moved the root-owned script aside and put its own file under the same name. After `chown root:root /opt/m22audit` the audit has no FINDING line at all. (If your own baseline has findings you recorded as known, the last number counts those.) Three lines are still new since the baseline, now OK: the sudo rule, the cron job and the unit. That's the right result. A sudo rule that lets one account run one root-owned script, in a root-owned folder, is a sound way to hand out one admin task. The problem was never the rule; it was who could change what the rule runs.

### Worked example: remove it all and compare

The cleanup removes everything the plant block made, in the order that closes the doors first: the sudo rule, the cron line and the unit, the setuid bit, then the folder and the programs in it, then the account. Fix 1 already took the bit off `/usr/bin/true`; the cleanup does it again, which changes nothing, so that the block also works if you stopped before the fixes.

**Linux**

```bash
# Work in this lesson's folder
cd ~/m22lab/audit
# Remove the lab's sudo rule, cron line and unit
sudo rm /etc/sudoers.d/m22audit /etc/cron.d/m22audit /etc/systemd/system/m22audit.service
# Make sure true has no setuid bit, also if you skipped the fixes
sudo chmod u-s /usr/bin/true
# Remove the lab folder and the four programs in it
sudo rm -r /opt/m22audit
# Remove the lab account and its group
sudo userdel m22user
# Check the sudo policy once more
sudo visudo -c
# Run the audit one last time
sudo bash audit.sh > after.txt
# Compare with the baseline byte for byte: identical means this audit sees the system as it was
cmp baseline.txt after.txt && echo "after.txt and baseline.txt are identical"
# Check that the account and its group are gone
getent passwd m22user || getent group m22user || echo "no m22user account or group"
```

```text
/etc/sudoers: parsed OK
/etc/sudoers.d/README: parsed OK
after.txt and baseline.txt are identical
no m22user account or group
```

`cmp` compares two files byte by byte and exits 0 only when they're the same, so the message printed: as far as this audit can see, the system is as it was before the lesson. `getent` found neither the account nor its group, because `userdel` removes the group of the same name when `USERGROUPS_ENAB` is `yes` in `/etc/login.defs`, as it is on Ubuntu. And sudo's own check is back to the two files it started with.

### What this audit doesn't see

A same-finder proof covers what the finder looks at, so say what that is. These are gaps in `audit.sh` that the course knows of. The list isn't complete:

- **Other filesystems.** `-xdev` keeps `find` off the Windows drive, and off every other separate filesystem too. On a server where `/home`, `/var` or `/opt` is a filesystem of its own, parts 1 and 2 never look there. `findmnt` lists what's mounted; run the two `find` commands again for each one.
- **Other places that start jobs.** It doesn't read the units and drop-ins in `/usr/lib/systemd/system`, `/run/systemd/system` and `/usr/local/lib/systemd/system`, except a package's unit that has a drop-in in `/etc/systemd/system`. For the packaged units that links in `/etc/systemd/system` point to, it checks who can change the unit file, not the programs in it. In `/etc/systemd/system` it checks who can change a timer or a socket, but not the programs a socket unit names. It doesn't look at systemd's generators, at units for users (`/etc/systemd/user` and the folders in each home), at `/etc/anacrontab`, at jobs planned with `at`, or at users' own crontabs in `/var/spool/cron/crontabs`, and root's crontab is one of them.
- **Names it can't put together.** It reads only full paths that stand on their own. It misses a file name without its folder (`cd /opt/app && python3 run.py`), a command that the shell looks up in the `PATH` folders, a path joined to an option (`-f/opt/app/run.conf`), and a name with a comma, a colon or an equals sign in it. It skips the `PATH=` and `SHELL=` lines of a cron file. In a unit it reads the `User=`, `Exec` and `Environment` lines and nothing else, so not `WorkingDirectory=`.
- **What a program does.** It checks who can change the program a rule or job names, not what that program does: a root-owned script that runs another file from a writable folder, or reads its settings from one, passes. So does a folder that a line of your own gives to `run-parts`: the audit checks the folder, not the scripts in it. It can't tell whether a sudo rule names a program that can start others, such as an editor or a pager.
- **Parts of the sudo policy.** It skips `Defaults` lines, and it judges a rule that uses an alias by the alias's own line. It treats every rule as if it ran as root.
- **A root attacker.** `expected.txt` and `dpkg`'s checksums are files on the same system. Someone who already has root can change a program and then change or delete its recorded checksum, and the audit says OK. Against that, compare with package files downloaded on another computer. It also can't tell whether a package's own setuid program has a bug, which is patching's job.

It errs on the strict side as well. It counts a group write bit even if the group has one member, and it checks every path on a line, so a log file that a job writes to can be a FINDING. Explain those and record them. Each gap is a line you could add, and Try it starts on one.

### Check your understanding

7. After the first fix, why were the sudo, cron and unit lines still FINDING?
8. The last audit before the cleanup still lists the sudo rule as new, and OK. Why is that rule acceptable now?
9. `cmp` said `after.txt` and `baseline.txt` are identical. What does that prove, and what doesn't it?

## Common mistakes

**Planting test settings on a system you don't administer.** A sudo rule or a world-writable root job is a real hole for as long as it exists. Plant only on your own lab system, for a locked account, and remove everything in the same sitting. In a real test, the rules of engagement decide whether you may change the target at all.

**Fixing the file and forgetting the folder.** The first fix in this lesson looked complete and left three findings. Check the whole write chain, with `namei -l` or the finder, every time you change an owner or a mode.

**Treating every setuid file as a finding, or every packaged one as fine.** Ubuntu ships setuid programs on purpose. Ask which package owns each one and whether the package ships it that way. Flag everything else, `find` and Python included, and don't wait for an update to repair a mode: it does that only when it replaces the file.

**Reading OK as safe.** For a rule or a job, OK means no other account can change the full paths the audit could read on that line. For a setuid file, it means the package ships it that way and the contents fit the recorded checksum. A root-owned rule that lets someone run an editor, a pager or a shell as root still hands over root: the `sudoers(5)` manual names shells, editors, paginators, mail and terminal programs as common programs that allow shell escapes. Read what each rule actually runs.

**Proving a fix by saying you did it.** Run the finder again and keep its output; a report's evidence is the line that changed from FINDING to OK, or disappeared.

## Try it

**Part 1: Read a write chain yourself**

Purpose: see the check `audit.sh` makes, on two paths, by eye.

Do: before you run the block, write down which part of each path, if any, the finder would flag if a root cron job ran a program there. Then run it.

**Linux**

```bash
# Show every part of two paths with its mode, owner and group: a program root runs, and a folder every account shares
namei -l /usr/bin/sudo /var/tmp
```

```text
f: /usr/bin/sudo
drwxr-xr-x root root /
drwxr-xr-x root root usr
drwxr-xr-x root root bin
-rwsr-xr-x root root sudo
f: /var/tmp
drwxr-xr-x root root /
drwxr-xr-x root root var
drwxrwxrwt root root tmp
```

Expected: every part of `/usr/bin/sudo` belongs to root with no group or other write bit, so nothing is flagged. `/var/tmp` is `drwxrwxrwt`: every account may create files in it. Why does the sticky bit (the final `t`) not make a root job that runs `/var/tmp/report.sh` safe?

**Part 2: Close one gap**

Purpose: extend the finder to one place it doesn't read.

Do: without a block, write the lines you'd add to `audit.sh` so it also checks root's own crontab, `/var/spool/cron/crontabs/root`. Say how its lines differ from those in `/etc/cron.d`, and what verdict each line should get.

Expected: a loop like section 4 of `audit.sh`, reading that one file if it exists, with no user field to skip. Compare with the course's answer under Check your answers.

**Part 3: Write the finding**

Purpose: turn the lesson into what a test report says.

Do: write the CRON finding in the fields of [Proving impact and reporting](22-05_pentest-reporting.md) (Lesson 22.5)'s report: a title, the evidence, the impact, and the fix with how you proved it.

Expected: one finding whose evidence is the FINDING line and the write chain, whose impact says what another account could make root do, and whose proof is the same finder after the fix.

## Summary

- Five kinds of setting decide what root runs or allows: setuid and setgid files, file capabilities, sudo rules, system cron jobs and service units.
- For a setuid file or a capability, ask which package owns it and whether the package ships it that way; the package's name alone proves nothing.
- For a sudo rule, a cron job or a unit, ask who can change what it points at, through the whole write chain up to `/` and through every link; a rule for `ALL` commands needs a person's judgment.
- Judge the baseline before you compare with it: every line that isn't OK gets a reason or a repair.
- Plant test mistakes only for a locked account on your own system, find each with the finder, and explain the risk in words; nothing needs to run.
- Prove each fix with the same finder; the first fix here missed the folder, and only the rerun showed it.
- Prove the cleanup by comparing the last audit with the baseline, and say what the finder doesn't look at.

### Key terms

- **Sudoers drop-in:** A file in `/etc/sudoers.d` that sudo reads as part of its policy, so a rule can be added without editing the main file.
- **Write chain:** A path's file and every folder above it up to `/`, and the same for the target of every link on the way; if another account can change any part, it can change what the path means.
- **Unit drop-in:** A `.conf` file in a folder named after a systemd unit, such as `cron.service.d`, that changes the unit without editing it.
- **Package-owned file:** A file the package database lists as installed by a package, as `dpkg-query -S` shows. The package owns the name; the mode can have been changed since.
- **Locked account:** An account whose stored password can match nothing, so nobody can log in to it with a password.
- **Same-finder proof:** Proving a fix by running the check that found the problem again, unchanged, and getting a clean result.

## Check your answers

1. **Whoever can write a folder can replace the names in it.** A root-owned script in a folder another account owns can be moved aside and swapped for that account's file, so root would run something root never wrote.
2. **It checked that the file's owner, group and mode are the ones the package `sudo` ships, and that its contents fit the checksum `dpkg` recorded.** It didn't check whether the program has a bug, or whether someone with root changed the checksum too. The name alone isn't enough because a package owns the path, not the mode: a setuid `find` also belongs to a package.
3. **`-xdev` keeps `find` on the root filesystem.** Without it, `find` would also walk your Windows drive under `/mnt/c`, which is slow and not part of the Linux system you're auditing. The price is that a separate `/home` or `/var` on a server is skipped too.
4. **So that each planted setting is real but nobody can use it.** With no password, no home folder for a key and no login shell, the account can't be logged into, and the settings exist only for the finder.
5. **It lets every account read every file, whatever the file's permissions say.** Password hashes, keys and other accounts' data are exposed without anyone becoming root.
6. **sudo reads every file in `/etc/sudoers.d` as one policy.** A mistake there is a mistake in the whole policy, so the rule is checked on its own first, where it can't do any harm.
7. **The folder that holds the scripts and that the unit names still belonged to `m22user`.** The finder walked the write chain and stopped at `/opt/m22audit (m22user 755)`.
8. **Only root can now change the script it runs, or the folder above it.** The rule hands out one fixed task; another account can run it but can't change what it does.
9. **That every line this finder prints is the same as before the lesson.** It doesn't prove anything about what the finder doesn't read, such as package units, users' crontabs or what a root-owned program does.

**Try it answers.**

1. The course's run printed `-rwsr-xr-x root root sudo` with every folder above it `drwxr-xr-x root root`, and `drwxrwxrwt root root tmp` for `/var/tmp`. **The sticky bit stops accounts deleting or renaming files they don't own, but any account may still create `/var/tmp/report.sh` before root's job runs it, or keep its own file there. `audit.sh` flags `/var/tmp` because mode 1777 has the group and other write bits.**
2. **For example: `f=/var/spool/cron/crontabs/root; [ -f "$f" ] && grep -v -E '^[[:space:]]*(#|$|[A-Za-z_]+[[:space:]]*=)' "$f" | while read -r l; do echo "CRON $(verdict root "$l") | $f: $l"; done`. In `audit.sh` the lines go above the last one, `} | sort`, so that they're sorted with the rest. The crontab's lines have the five time fields and then the command, with no user field, because the `crontab(5)` manual gives the user field only to the system crontab; every line runs as root, so each gets the same verdict as a root line in `/etc/cron.d`.** Leave out the `writable` check on the crontab file itself. Its folder has mode 1730 and the group `crontab`, so that the setgid program `crontab` can save a user's file there, and the check would print the same FINDING on every healthy system. The sticky bit keeps one user's crontab from being replaced by another's.
3. **For example: title "Root cron job runs a script any account can change"; evidence: the line `CRON FINDING writable: /opt/m22audit/m22-cleanup.sh (root 777)` and its cron line, then, after the first fix, the same line naming `/opt/m22audit (m22user 755)`; impact: any account on the system decides what root runs at 03:17 every day; fix: root owns the script (mode 755) and the folder above it, proved by the same audit printing the line as OK.**

## Sources and further reading

Sources and facts checked as of January 1, 2027.

- WSL2 Ubuntu 24.04, read on December 6, 2026: the manual pages of `find` (`-xdev`, `-type`, `-perm`, `-printf`, `-print0`), `xargs` (`-0`), `getcap`, `setcap` (`-r`), `capabilities(7)`, `sudo`, `sudoers(5)` (`@includedir`, `NOPASSWD`, shell escapes), `visudo` (`-c`, `-f`), `cron(8)`, `crontab(1)` and `crontab(5)`, `systemd.exec(5)` (`User=`), `systemd.service(5)` (`ExecStart=`), `useradd` (`-M`, `-s`), `passwd` (`-S`, `-l`), `userdel` (`USERGROUPS_ENAB`), `namei` (`-l`), `dpkg-query` (`-S`), `stat` (`-L`, `-c`), `install` (`-d`, `-o`, `-g`, `-m`), `comm` (`-1`, `-2`, `-3`), `cmp`, `getent`, `chmod`, `uniq` (`-c`), `tr` (`-s`), `cut`, `grep` (`-E`, `-o`, `-v`), `sed` (`-E`), `dirname` and `awk`.
- Ubuntu 24.04.5's WSL image and its manifest, [releases.ubuntu.com/24.04.5](https://releases.ubuntu.com/24.04.5/), and the amd64 package files of the `noble`, `noble-updates` and `noble-security` archives, [archive.ubuntu.com](https://archive.ubuntu.com/ubuntu/), downloaded January 1, 2027: the modes in each package (`dpkg-deb --contents`) and its install scripts (`setcap`, `dpkg-statoverride`, `chmod`), which `expected.txt` comes from.
- In the throwaway container, January 1, 2027: the manual page of `dpkg` (`--verify`), and the test of what an update does to a changed mode.
- The Linux man-pages project, [capabilities(7)](https://www.man7.org/linux/man-pages/man7/capabilities.7.html) (man-pages 6.20, read December 21, 2026): `CAP_DAC_READ_SEARCH` and the `security.capability` extended attribute, in the same words as the page installed in WSL2.
- Ubuntu's `/etc/sudoers` on the course's system (its `@includedir /etc/sudoers.d` line) and `/etc/login.defs` (`USERGROUPS_ENAB yes`), read as root.
- [Users, groups and permissions](../03_Linux_fundamentals/03-02_linux-permissions.md) (Lesson 3.2), [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6) and [Exploitation fundamentals](22-04_exploitation.md) (Lesson 22.4) of this course.

---

Previous: [Password strength on your own hashes](22-13_password-strength-on-your-own-hashes.md) (Lesson 22.13)

[Module 22 overview](00_Module_overview.md)

Next: [SSH forwarding and what a defender sees](22-15_ssh-forwarding-and-what-a-defender-sees.md) (Lesson 22.15)
