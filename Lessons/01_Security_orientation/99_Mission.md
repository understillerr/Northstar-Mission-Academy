# Mission 1: Set up your safe lab and write your first evidence note

Module 1: Security orientation

## Briefing

Northstar Research has approved your first assignment on the security team: build the isolated practice lab you'll use for the rest of the course, prove that it's isolated, and write up what you did so that someone else could check it.

This is the same work a new analyst does in their first week. Nobody is attacking anything yet. The point is to build a place where you *can* practice safely, and to show that you can record evidence clearly enough that another person could repeat your steps and reach the same result.

Plan for three to five hours, most of it waiting for downloads and installs. You don't have to finish in one sitting: once a snapshot is taken, it is safe to stop and come back. Everything you need is free and asks for no payment method.

## Before you start

This Mission applies what Module 1 taught. It also uses a few VirtualBox screens and Linux commands that no lesson has covered yet. Each one is explained where it appears. Run the commands exactly as written and record what they print; you aren't expected to know every option yet. Reread these if anything below is unfamiliar:

- [Building a safe practice lab](01-07_practice-lab.md) (Lesson 1.7): checking virtualization, VirtualBox, WSL2, the network modes, named snapshots and the course safety rules.
- [Writing up your work](01-06_technical-writing.md) (Lesson 1.6): the seven-field evidence note and the executive summary.
- [Reasoning from evidence](01-05_evidence-reasoning.md) (Lesson 1.5): separating what you observed from what you concluded, and saying how confident you are.
- [What security protects](01-01_cia-and-risk.md) (Lesson 1.1): confidentiality, integrity and availability, and a simple risk score.

Do this Mission only on a computer you own, or one whose owner has told you in writing that you may install VirtualBox, turn on WSL2 and change the firmware virtualization setting. A school or work laptop belongs to the school or employer, not to you. If you have no such permission, don't work around it: use the last section, which installs nothing. Write in your notebook whose computer this is and, if it isn't yours, who gave permission and when.

Keep a notebook (a text file is fine) open the whole time. Write down each step and anything unexpected *when it happens*, with the time and your time zone. You'll turn those notes into your hand-in.

If your computer can't run a virtual machine, skip to the last section, "If your computer can't run a VM," which gives you a route that installs nothing and says plainly what it can't cover.

## Your tasks

1. **Check your host.** Confirm that your computer supports hardware virtualization and that it's turned on, using the check from Building a safe practice lab for your operating system. Record the result, your processor core count, memory and free disk space.
2. **Install VirtualBox.** Download it only from the official site, virtualbox.org, and install it. Record the version number you installed.
3. **Create one Linux guest.** Use Ubuntu Desktop 24.04 LTS: it is the release this course's sample output came from, and the same release as your WSL2 terminal in task 9. Download the 64-bit desktop image, the file whose name ends in `desktop-amd64.iso` (about 6 GB), from releases.ubuntu.com/24.04, which is Ubuntu's own download server. If several files end that way, take the one with the highest number.

    **Check the download before you use it.** The same folder holds a file named `SHA256SUMS`; open it in your browser. In PowerShell, go to the folder you downloaded to and run `Get-FileHash .\ubuntu-24.04*-desktop-amd64.iso` (the `*` stands for the rest of the version number; on Linux `sha256sum <file>`, on a Mac `shasum -a 256 <file>`). The long number must match the one next to your file's name in `SHA256SUMS`; capital and small letters don't matter. If it doesn't match, delete the file and download it again. Don't install from it.

    Give the virtual machine 4 GB of memory (4096 MB) and 25 GB of disk. Ubuntu's install tutorial asks for at least 25 GB of storage; the 4 GB of memory is this course's recommendation for a desktop guest. The guest may take half your host's memory (task 1) and no more. A computer sold with 8 GB passes, also when it shows a little less, such as 7.8 GB, because the hardware keeps some for itself. Run the guest alone there: close everything else and shut WSL2 down first with `wsl --shutdown`. The [VirtualBox setup page](../../Reference_Library/Lab_Setup/02_virtualbox.md) has the plan for 8 GB. Nobody has tried the course on an 8 GB computer. With less memory than that, don't force it; use the last section instead. If you'd rather install the newest LTS that ubuntu.com offers (26.04 as of November 2026), give it 6 GB of memory and 25 GB of disk, which is what Ubuntu lists for that release, and expect small differences from the sample output in task 6.

    In the Oracle VirtualBox Manager window, click Home, then click New. The New Virtual Machine window has four sections, and each one opens when you click its title. In the first, type a name in VM Name, then open the ISO Image list, choose Other and select the ISO file you downloaded. VirtualBox then ticks a box named Proceed with Unattended Installation: clear it, so that you choose the user name and password yourself in Ubuntu's own installer. (VirtualBox 7.2.10 shows "Ubuntu 24.10" under OS Version for this image. That is its guess from the file, and it changes nothing.)

    Open Specify virtual hardware, set Base Memory to 4096 MB and leave Number of CPUs at 1. Open Specify virtual hard disk and check that Disk Size reads 25.00 GB, which is the default. Click Finish, then select the new VM in the list and click Start.

    Ubuntu takes a few minutes to reach its installer. Follow it, keeping what it has already selected on each page and clicking Next. Four screens deserve a note.

    - If it offers an update for the installer itself, Skip is fine.
    - On Disk setup, "Erase disk and install Ubuntu" means the VM's empty virtual disk (the review page names it VBOX HARDDISK), not your computer's drive.
    - On Create your account, choose a name and a password you'll remember; this is the password `sudo` asks for later.
    - When the installer says Ubuntu is installed, click Restart now; when the screen then asks you to remove the installation medium and press Enter, just press Enter, because VirtualBox has already removed the ISO.

    In this course's test, on a host where VirtualBox runs through the Windows hypervisor, copying the files took about 25 minutes, so let it run. After you first log in, Ubuntu opens a welcome window (click through it; nothing in it is needed) and may offer an upgrade to a newer release such as 26.04. Close that offer without upgrading, so your guest stays on 24.04.

    Leave the network on NAT for now so the installer can download updates. On an Apple silicon Mac, use VirtualBox's Apple Silicon build and the file with the highest number whose name ends in `desktop-arm64.iso` from cdimage.ubuntu.com/releases/24.04/release. The [Ubuntu setup page](../../Reference_Library/Lab_Setup/03_ubuntu.md), step 1, shows how to check it. Nobody has tried this Mission on a Mac.
4. **Update it, record a baseline and take a snapshot.** Inside the guest, open a terminal (press Ctrl+Alt+T, or open the app named Terminal). Install all updates, and install `curl`, which an Ubuntu Desktop install may not include (task 6 needs it, and once the guest is isolated you can't download it):

    **Linux**
    ```
    # Get the newest package lists, then install every update
    sudo apt update && sudo apt upgrade
    # Install curl
    sudo apt install curl
    ```

    `sudo` runs one command as the administrator. It asks for the password you chose during the install, and nothing appears on screen while you type it. `apt` is Ubuntu's software installer; answer `y` when it asks whether to continue.

    While the guest is still on NAT, run the four commands from task 6 once and save the output under the heading "Before isolation (NAT)". This is the controlled test from [Reasoning from evidence](01-05_evidence-reasoning.md) (Lesson 1.5): same guest, same commands, and only the network mode will change. On NAT, `ip route` should include a line that starts with `default`, and `ping` and `curl` should get answers. In this course's run the route line was `default via 10.0.2.2 dev enp0s3 proto dhcp src 10.0.2.15 metric 100`, the ping got three replies and the first line curl printed was `HTTP/2 200`. If one of them fails already on NAT, write that down: a command that fails before isolation can't prove isolation afterward, so your note must rest on the ones that worked.

    Shut the guest down from Ubuntu's power menu. Click the VM name in the Machines list in Oracle VirtualBox Manager, and then click Snapshots. Click Take in the Snapshots toolbar. A small window opens with a suggested name such as Snapshot 1: type `01-clean-updated` in its place and click Ok. The snapshot then appears in the list with Current State under it.
5. **Isolate it.** With the guest powered off, go to the Network section in the virtual machine's Settings and select the first Adapter tab. For the Attached to field, choose **Host-only Adapter** (host-only) or **Internal Network** (internal), and write one sentence explaining your choice. With Host-only Adapter, the Name field under it fills in with the host-only network, for example VirtualBox Host-Only Ethernet Adapter on Windows. Click OK. If there is no host-only network to attach to, create one first: from the File menu select Tools and then click Network, click the Host-only Networks tab, and click Create. The DHCP Server column for that network should read Enabled: that is what hands your guest its address. On a Mac, choose **Host-only Network** instead of Host-only Adapter: Oracle's manual says recent macOS versions don't support the adapter. We haven't tried it; step 4 of the [VirtualBox setup page](../../Reference_Library/Lab_Setup/02_virtualbox.md) has the details. Start the guest and go straight to task 6: on every computer, the check from inside is what counts. A snapshot contains a complete copy of the VM settings, so restoring `01-clean-updated`, which was taken on NAT, puts the guest back on NAT. Check the network mode after every restore.
6. **Prove the isolation.** Inside the guest, run these four commands and save their output under the heading "After isolation". What each one does:

    - `ip addr` lists the guest's network cards and the addresses they hold.
    - `ip route` prints the routing table: the networks this guest knows how to reach. A line starting with `default` is its way out to everything else.
    - `ping -c 3 1.1.1.1` sends three small test messages to a public internet address and waits for replies.
    - `curl -I --max-time 10 https://example.com` asks a public website for its response headers and gives up after 10 seconds. Because it uses a name, not a number, it must first look the name up (a DNS lookup), so it tests name lookup as well as the web connection.

    **Linux**

    ```bash
    # List the guest's network cards and the addresses they hold
    ip addr
    # Print the routing table; a line starting with default is the way out to everything else
    ip route
    # Send three test messages (-c 3) to a public internet address and wait for replies
    ping -c 3 1.1.1.1
    # Ask a public website for its response headers only (-I), giving up after 10 seconds (--max-time 10); the name lookup is tested too
    curl -I --max-time 10 https://example.com
    ```

    On an isolated guest, the `ping` and `curl` commands should fail. Write down exactly what each one printed. A failure only counts if the command really ran: `Command 'curl' not found` means curl isn't installed, which proves nothing about the network. Fix it (switch the guest back to NAT, install curl, isolate it again) and run the commands again.

    Here's part of one real run, from an Ubuntu 24.04.5 desktop guest on a host-only network in VirtualBox 7.2.10. Your interface name and addresses may differ. `ip route` printed a single line:

    ```text
    192.168.56.0/24 dev enp0s3 proto kernel scope link src 192.168.56.104 metric 100
    ```

    and `ping -c 3 1.1.1.1` printed:

    ```text
    ping: connect: Network is unreachable
    ```

    The route table has no `default` line, only the host-only network, so the guest has no path to any other address; the ping fails at once, before a single packet leaves. That proves the guest has no route to the internet. It doesn't prove the host can't be reached (on host-only, it can), and it doesn't test anything you didn't run. For example, `ip route` lists IPv4 routes only, so IPv6 is untested, and nothing here shows the setting survives the next restart or restore. On an internal network the same guest had no IPv4 address at all (`ip addr` showed only an `fe80::` link-local address), `ip route` printed nothing, and ping printed the same message.

    A second host-only run on November 12, 2026, on a freshly built Ubuntu 24.04.5 desktop guest with curl 8.5.0, gave the same route line and the same ping message, with the address 192.168.56.105. There, `curl -I --max-time 10 https://example.com` printed:

    ```text
    curl: (6) Could not resolve host: example.com
    ```

    Read curl's message closely, because it tells you how far curl got. `Could not resolve host` means the name lookup failed and curl never tried the web connection itself. A timeout means something was tried and nothing answered. Both are failures, but they are evidence of different things, so quote the one you got.
7. **Take the pre-exercise snapshot.** Shut the guest down and take a snapshot named `02-isolated-before-exercise`.
8. **Test your safety net.** The purpose is to see a restore work before you ever depend on one. Start the guest, open a terminal, and create an empty file in your home folder named `delete-me.txt`, then list it:

    **Linux**

    ```bash
    # Create an empty file named delete-me.txt in your home folder (~)
    touch ~/delete-me.txt
    # List that file in long form (-l) to prove it exists
    ls -l ~/delete-me.txt
    ```

    `touch` creates an empty file and `ls -l` lists it; `~` means your home folder. Save the output. Shut the guest down and wait until VirtualBox shows it as Powered Off; restoring needs a stopped guest. If you click Restore while the guest is still running, VirtualBox first takes a snapshot (named `Snapshot 1` if the Create a snapshot box is ticked) and then stops with `Cannot delete the current state of the running machine (machine state: Snapshotting)`. Nothing was restored and your file is still there: shut the guest down and restore again. You can delete the stray `Snapshot 1`; it holds nothing you need. In the Snapshots tab, select `02-isolated-before-exercise` and click Restore in the toolbar. VirtualBox asks whether to proceed and shows a ticked box named Create a snapshot of the current machine state. Clear that box, then click Restore. You don't need to keep the current state first; throwing it away is the point of this test. The list should now show Current State directly under `02-isolated-before-exercise`. Start the guest and run the second command again:

    **Linux**

    ```bash
    # After the restore, list the file again: "No such file or directory" means the restore worked
    ls -l ~/delete-me.txt
    ```

    If the restore worked, `ls` answers `No such file or directory` for that file. In this course's run the first output was a line ending in `/home/learner/delete-me.txt` and the second was `ls: cannot access '/home/learner/delete-me.txt': No such file or directory`; `ip route` still showed only the host-only network. Save that output too: the two outputs together are your evidence for the restore.
9. **Set up your everyday terminal.** Later modules run their exercises in WSL2 Ubuntu 24.04 as an ordinary user, and keep the isolated guest for attack labs and unknown samples. On Windows, install WSL2 as Building a safe practice lab shows and create your Linux user. Then run `wsl --version` in PowerShell and `grep PRETTY_NAME /etc/os-release` inside Ubuntu, and record both outputs. Installing WSL2 turns on a Windows hypervisor, and [Building a safe practice lab](01-07_practice-lab.md) (Lesson 1.7) explains that VirtualBox then runs its guests through it and shows a green turtle icon in the VM window's status bar. So finish with one more check: run `systeminfo` again and record what the Hyper-V Requirements section says now, then start your VirtualBox guest once and record whether it still boots and whether it feels slower than before. On a Mac or a Linux computer, record that your later Linux labs will run in your Ubuntu guest or on your own Linux system as an ordinary user.

## What to hand in

Write these in the hand-in boxes that follow this list on the Mission page; the app saves them as you type, and **Save to course folder** writes them into your module folder in `My_Work` as `mission-01-hand-in.md`:

1. **A lab record table** with: host operating system, virtualization check result (in task 1 and again in task 9), cores, memory, free disk, VirtualBox version, guest operating system and version, guest memory and disk, network mode with your one-sentence reason, the names of your snapshots in order, and your everyday terminal from task 9 with its version output. It is a fill-in table: type straight into the empty right-hand column on the Mission page.

    | Item | What I recorded (and where I read it) |
    | --- | --- |
    | Host operating system |  |
    | Virtualization check, task 1 |  |
    | Virtualization check, task 9 |  |
    | Cores / logical processors |  |
    | Host memory / free disk |  |
    | VirtualBox version |  |
    | Guest OS and version |  |
    | Guest memory / disk |  |
    | Network mode and my reason |  |
    | Snapshots, in order |  |
    | Everyday terminal and version |  |

2. **Evidence note 1: isolation.** A seven-field evidence note for task 6. "What I saw" quotes the real output, before isolation (on NAT) and after. "What it means" says whether the guest is isolated and how confident you are. "What I don't know" names at least one thing your four commands did *not* test.

    To show the standard expected, here is a note about a different observation: the task 1 check, which you don't hand in as a note. The quoted line is real output from the PC used in [Building a safe practice lab](01-07_practice-lab.md) (Lesson 1.7).

    ```text
    What I saw:   The systeminfo output ended with this one line, and no
                  Yes or No lines:
    Hyper-V Requirements:          A hypervisor has been detected. Features required for Hyper-V will not be displayed.
    When:         2026-11-12 16:05 UTC (09:05 Phoenix, UTC-07:00)
                  (example time).
    Where:        My own Windows 11 PC (the lab host), in Windows PowerShell.
    How I found it: Opened Windows PowerShell from the Start menu, ran
                  systeminfo, and read the last section of the output.
    What it means: Hardware virtualization is on, and a Windows hypervisor
                  is already using it. High confidence: the message says
                  so directly. I expect VirtualBox to run guests through
                  Hyper-V, and possibly slowly. Low confidence in that
                  part until I have started a guest.
    What I don't know: Which Windows feature turned the hypervisor on.
                  Whether a guest will start at all on this PC.
    Next step:    Me, today: install VirtualBox (task 2), start the first
                  guest and look for the green turtle icon.
    ```

    Notice that the first field holds only what was on the screen, and every judgment sits in "What it means" with its own confidence.
3. **Evidence note 2: the restore.** A seven-field evidence note for task 8. "What I saw" quotes both `ls` outputs: the one before the restore and the one after it.
4. **A three-sentence executive summary** for Northstar's IT lead: what you built, whether it's isolated, and one limitation or risk the IT lead should know about.
5. **One risk, scored.** Name one way your lab could still fail one of confidentiality, integrity or availability (for example, your host's disk failing with no backup). Give a likelihood score and an impact score from the 1-to-5 table in [What security protects](01-01_cia-and-risk.md) (Lesson 1.1), with one sentence of reasoning each, multiply them, and name one thing you don't know that could change either score.

**Portfolio record.** Not ready for GitHub? Keep your files in this Mission's folder in `My_Work` and go on; you can export all write-ups later. Reading online, where there is no `My_Work`? Keep them in a folder of your own.

The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-01` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git, comes later.** You learn Git in *Git fundamentals* and commit Modules 1 to 8 together when you finish Module 8. Then copy your hand-in files to a folder named `module-01` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

This Mission has no automatic checker; the honesty checks below are the grade. Before you call the Mission done, check every item honestly. If one fails, fix it, then check again.

- [ ] Every time in your notes carries a time zone.
- [ ] Each "How I found it" field is exact enough that someone else could repeat it without asking you anything.
- [ ] "What I saw" contains only observations; interpretation is in "What it means."
- [ ] Your isolation note quotes real output, not what you expected to see.
- [ ] "What I don't know" is specific. A vague one reads "there may be other issues." A specific one, from a different job, reads "I checked the log for Monday only; I didn't look at the weekend."
- [ ] Your isolation note shows the same four commands before isolation (on NAT) and after, and says which results changed.
- [ ] No "failed" result in your note is a `not found` message. Each one shows the command ran.
- [ ] The guest's network is host-only or internal, never bridged. Check it now: go to the Network section in the virtual machine's Settings and read the Attached to field.
- [ ] Both snapshots exist. Check it now: click the VM name in the Machines list, and then click Snapshots; `01-clean-updated` and `02-isolated-before-exercise` are both listed, spelled exactly that way.
- [ ] The restore test worked: Evidence note 2 has all seven fields and quotes both `ls` outputs, the file listed before the restore and reported missing after it.
- [ ] Every row of your lab record is filled in from something you can point to (a screen or a saved output), not from memory.
- [ ] On Windows, your lab record includes the `wsl --version` and `PRETTY_NAME` outputs from task 9, and says whether the guest still started afterward.
- [ ] The executive summary has no unexplained jargon and fits in three sentences.
- [ ] Your risk score shows its reasoning and admits what you don't know.

Then do the hardest check: give your hand-in to someone else, or reread it tomorrow, and see whether it makes sense without you there to explain it.

## If your computer can't run a VM

Some computers can't run virtual machines: older processors, school or work laptops you have no permission to change, Chromebooks, or a host that can't spare 4 GB of memory for a guest. This route lets you practice the evidence and writing skills of this Mission in full. It can't let you practice isolating a guest, taking a snapshot or restoring one, and it gives you no isolated guest for the attack labs in later modules; for those, [Building a safe practice lab](01-07_practice-lab.md) (Lesson 1.7) describes the supplied-data route. Say so in your lab record.

1. **Check your host anyway (task 1).** Record what your check showed and why the computer can't host a lab. That's a real finding, and it goes in your lab record.
2. **Use a browser lab.** Open WebVM or a GitHub Codespace, as described in Building a safe practice lab. WebVM needs no account at all. A Codespace needs a free GitHub account created with an email address, and no payment card. Record which you used and when. This environment also stands in for task 9: record it as your everyday terminal, with the output of `grep PRETTY_NAME /etc/os-release`.
3. **Run the task 6 commands there and record the real output.** Treat none of these environments as an isolated lab, and don't guess what the commands will do there: record whatever each one really prints, including any `not found` message. One thing is documented: WebVM's README says the kind of message `ping` sends isn't available in that environment, and recommends `curl` or `wget` for connectivity checks. So in a browser lab a failed `ping` can be telling you about the tool or the provider, not about isolation. In "What it means", say which of your results tell you about the network and which only tell you about the tool, and explain why this environment is fine for learning commands but is *not* a place to run attack tools or unknown samples.
4. **Replace tasks 7 and 8 with a test you can observe.** Browser labs don't offer snapshots the same way. Run the `touch` and `ls -l` commands from task 8 and save the output. Close the environment and open it again, then run `ls -l ~/delete-me.txt` again and save that output too. In every case record what you really see, including a file that is still there. Evidence note 2 is about this test, and its "What it means" says how you'd recover if you broke the environment.
5. **Skip what this route can't have.** In Check your work, skip the items on host-only, on the two snapshots, on the restore test and on before and after isolation. Write in your lab record that you skipped them and why.
6. **Hand in the same five items.** Your lab record lists the browser environment instead of VirtualBox and marks the snapshot row "not available on this route", and your risk names a risk of that environment.

The browser route teaches the same habits: check before you trust, record exactly what you saw, and say plainly what you don't know.

---

[Module 1 overview](00_Module_overview.md)
