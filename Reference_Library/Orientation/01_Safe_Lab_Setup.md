# Safe lab setup and troubleshooting

This is the short version of the safety rules every lab in the course follows. [Building a safe practice lab](../../Lessons/01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7) teaches them in full. What to install, and the module that first needs each tool, is in the app's **PC & lab setup** view; each item there names the lesson or Mission with the exact command.

## Where each lab runs

- **WSL2 Ubuntu 24.04, as your ordinary user.** Your everyday terminal: almost every lesson and Mission runs here. The Try it of Lesson 1.7 installs it.
- **An Ubuntu Desktop 24.04 guest in VirtualBox.** The isolated lab for anything risky. Mission 1 builds it, takes the first snapshot and checks the isolation.
- **A Windows 11 PC or a Windows 11 evaluation VM.** Module 7 onward. Changes such as audit policy, Sysmon or test modules go in the VM, or on your own PC only after a restore point, as the lesson says.
- **Later lab VMs.** A Wazuh server (Lesson 14.3), a Windows Server domain (Mission 11) and a Kali VM for the Greenbone section of Lesson 18.2. They follow the same network and snapshot rules as the Ubuntu guest.
- **Never** on a computer that belongs to an employer, a school or anyone else, and never against a network that isn't yours.

## The three rules

1. Attack tools, vulnerable systems and any sample you didn't write run only in isolated guests, on internal or host-only networks. The one exception is WSL2 as an ordinary user, and only where a lesson says so and supplies its own controls, such as Module 26's sandbox script, because WSL2 can reach the internet and your Windows files.
2. Take a named snapshot before every risky step.
3. Target only systems you own or the course's supplied data. Scanning or testing someone else's system, even "just looking," can be a crime.

## Guest networks

- Use NAT only while a guest downloads updates or packages, and nothing risky is running. Then switch it to host-only, the course's default. Never use bridged mode for anything vulnerable.
- Host-only lets your host reach the guests (handy for a browser on the host), and VirtualBox gives the guest an address. Internal is stricter: it blocks the host too, and you set the addresses yourself. The labs with targets that are broken on purpose use it and name their network.
- Check the isolation from inside the guest: `ip route` shows no line starting with `default`, and `ping -c 3 1.1.1.1` fails at once. Never test isolation by scanning your home network.
- In a guest that runs anything risky, turn off shared folders, shared clipboard, drag and drop and port forwarding.

## Snapshots

Shut the guest down and take a named snapshot before each risky step; Lesson 1.7 shows the routine, and Mission 1 uses it on your first guest. WSL2 has no snapshot button, which is one reason risky work goes in a guest. A snapshot is a quick way back, not a backup of your work.

## Installing what the lessons need

- Install only what a lesson's Before you start or worked example shows, from the source it names: Ubuntu's archive with `sudo apt install`, PyPI into a virtual environment in your home folder (Ubuntu 24.04 refuses `pip install` into the system Python), or the publisher's release page with the SHA-256 checked before you unpack.
- A command the lesson marks as changing the system runs only in WSL2 or the lab guest.
- Read an install script before you run it, as Lesson 14.3 does with Wazuh's.
- Never switch off Windows security protection or PowerShell's execution policy to make a lab work. If a script is blocked, read it and use the route the lesson gives.

## Data, accounts and cost

- Keep to the course's made-up data (files and accounts are labeled FAKE) and lab-only passwords you have never used anywhere else. Never put real passwords, tokens, personal logs or anyone's organizational data in a lab or in My_Work.
- No lesson needs a cloud account: Module 23 runs locally. If you open one on your own, its cost and cleanup are yours and outside this course.

## If your computer can't run a VM

[What your computer needs](../Lab_Setup/00_Shared_Setup.md) lists every lab with its memory and disk, what may work on a Mac or an ARM computer, and what to do without the lab.

Many labs and Missions have a supplied-data route: files or outputs from a real run that you analyze yourself. For a real Linux shell without installing anything, Lesson 1.7 describes the browser options (WebVM, GitHub Codespaces) and their limits. None of them needs a payment card. The three rules apply there too.

## Troubleshooting

- **WSL2 install sits at 0.0%.** Run `wsl --install --web-download -d Ubuntu-24.04` instead (Lesson 1.7).
- **A namespace lab fails on the Ubuntu lab guest.** Ubuntu 24.04 Desktop restricts unprivileged user namespaces; Lesson 4.1 gives the `sysctl` line that lifts it for the session. WSL2 doesn't need it.
- **`jq: command not found`.** Run `sudo apt install jq` in WSL2 or the lab guest (Lesson 8.3).
- **`externally-managed-environment` from pip.** Use the lesson's virtual environment, as Lesson 8.6 explains.
- **Guests are very slow and VirtualBox shows a green turtle.** VirtualBox is running through the Windows hypervisor, which WSL2 switches on; Lesson 1.7 explains it.

## Stop conditions

Unexpected public connectivity during a lab, an unknown target, real sensitive data, missing authorization, loss of isolation, or a destructive or unexplained command: stop, write down what happened, and go back to the supplied data. Write down the scope and how you'll recover before you resume. Ask the owner when the environment isn't yours to authorize.
