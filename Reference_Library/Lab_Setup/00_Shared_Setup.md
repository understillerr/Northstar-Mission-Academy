# What your computer needs, and how the labs work

## What computer you need

Look up your computer's memory first. On Windows: **Settings**, **System**, **About**, "Installed RAM". The app's PC check shows it too.

| Memory in your computer | Free disk space | What runs | Without it |
|---|---|---|---|
| 4 GB | 20 GB | The lessons, and the work in WSL2, which is most of the course. WSL2 may be slow. | The outputs printed in the tasks, or the browser options of Lesson 1.7. |
| 8 GB | 40 GB (60 GB for the Windows 11 lab machine) | The same. One 4 GB lab machine at a time is tight: close everything else. Enough for Mission 1. | The last column of the lab list. |
| 16 GB | 95 GB (150 GB for Security Onion) | One 4 GB lab machine with room to spare, two of them, such as a Windows domain, or one of 8 GB. The Wazuh server with WSL2 is tight. | The last column of the lab list. |
| 24 GB or more | 125 GB | The Wazuh server with WSL2, or three lab machines at once. Wazuh, WSL2 and the Windows 11 lab machine together need 32 GB. | |

- **Which lab needs what:** [every lab with a virtual machine or a container](00_Shared_Setup.md#every-lab-with-a-virtual-machine-or-a-container), further down on this page.
- **A Mac, or an ARM processor:** [what may work there](00_Shared_Setup.md#mac-or-windows-on-an-arm-processor), at the end of this page.
- **8 GB of memory:** the [VirtualBox page](02_virtualbox.md) has a plan.
- **Windows version:** WSL2 needs Windows 11, or Windows 10 version 2004 or later. The Windows lessons are written for Windows 11.
- **Virtualization** must be on in your computer. Lesson 1.7 shows how to check it.

**The sizes are worked out, not tried.** All labs but one, the SEED lab, ran on one Windows PC with an Intel processor and 32 GB of memory, and on no other. A size fits when your own computer keeps about as much memory as the lab machines take, and about 8 GB or more. "Tight" means it keeps less: half of its memory, the least Lesson 1.7 asks for. In the Wazuh row, WSL2's 4 GB comes out of that half. The app's PC check uses the same figures.

**Free disk** is for the largest lab of each row whose size we know, one lab at a time. Done with a lab machine? Save your results, then delete it in VirtualBox (**Remove**, then **Delete all files**).

## How lab machines are connected

There is one default for the whole course: **host-only**. Your computer and your lab machines reach each other; the internet and your home network are out of reach. VirtualBox gives each machine its address, so you don't type one.

- **NAT** is for updates and downloads only, while nothing risky runs. It is not isolation.
- **Host-only** includes your own computer. That is what makes it handy, and why the next one exists.
- **Internal network** shuts your own computer out too. The course uses it for targets that are broken on purpose, such as Metasploitable 2. There you set the addresses by hand, and the lab's page gives them.
- **Bridged** puts the machine on your home network. Never use it for a vulnerable machine or for attack tools.

A lab that needs another network names it on its own page: Lesson 6.1 Part 8 and the [Metasploitable 2 page](63_metasploitable.md) do. Before you use an address from a lesson, check that your VPN or home network doesn't use the same range. Never set a lab address on your computer's own network card.

Always check from inside the lab machine: `ip route` shows no line that starts with `default`, and `ping -c 3 1.1.1.1` fails. Lesson 1.7, [Building a safe practice lab](../../Lessons/01_Security_orientation/01-07_practice-lab.md), explains why, and the [VirtualBox page](02_virtualbox.md) gives the steps.

## Localhost is a different place on every machine

`127.0.0.1` means "this machine". Inside a lab machine it is the lab machine, not your PC. So open a web page that listens on `127.0.0.1` in a browser on the same machine.

To see it from your PC, use an SSH tunnel. The lab machine needs SSH switched on, and a network that your PC can reach, such as host-only:

```text
ssh -L 127.0.0.1:8080:127.0.0.1:8080 <user>@<address of the lab machine>
```

While that runs, `http://127.0.0.1:8080` on your PC shows the lab machine's page. Close it with Ctrl+C when you are done. Don't make a vulnerable page reachable from your home network instead.

## What the PC check does

**PC & lab setup** in the app shows a **Local prerequisite check**. It is filled when you open the course with `Northstar Mission Academy.exe`. `Start_Here.html` and the online copy can't look at your PC; everything else there works.

- It looks for installed programs and reads your memory, processor and free disk space. It changes nothing, installs nothing and sends nothing. It doesn't run the programs it finds.
- The result stays in the course folder, in `App/Local/pc-readiness.json`.
- **Detected** means the program was found. Run the check on its setup page to see that it works.
- **Not detected** means it wasn't found in the usual places. A portable copy can still be there.
- It can't look inside a lab machine or an online account.
- After you install something, close the course and open it again with the .exe. The app tells you when a result is more than 24 hours old.

## Save your work

- Write your answers in the boxes of the Mission's page. **Save** at the top of each page, or **Save to course folder** in **Progress & backup**, writes them to `My_Work` in the course folder.
- Put files you made, such as captures, scripts and screenshots, in the Mission's folder in `My_Work`.
- Copy results out of a lab machine before you restore a snapshot. A restore throws away everything since.
- **Export progress file** makes a backup. Copy the `My_Work` folder too: your files are not in that backup.

## Accounts and cost

No lab needs a paid account or a payment card. Some downloads and websites ask for a free account or an email address; the lab's page says so. The Windows machines are evaluation copies that run out: 90 days for Windows 11. [The Windows 11 page](70_windows11.md) says what to do then.

## Stop and recover

1. Save your notes and results.
2. Stop the containers, servers and tunnels you started. Shut a lab machine down from its own menu.
3. Delete only what you made for that lab. Read the name twice before you delete a machine.
4. If a lab machine is broken, restore its last snapshot, then check the isolation again. The network setting comes back with the snapshot.
5. If something looks wrong, such as an internet connection where there should be none, stop. Write down what you saw, and go on with the printed outputs.

Still stuck? [When you are stuck, and who can look at your work](../10_When_you_are_stuck.md).

## Every lab with a virtual machine or a container

A virtual machine is a whole computer in a window. A container is a packed program that runs in WSL2. What isn't in this list runs in WSL2, in your browser or in Windows itself.

- **Memory of its machines:** what the lab machines take while they run.
- **Computer:** the size that fits by the rule at the top of this page. Where WSL2 runs beside the lab machines, we count 4 GB more for it.
- **Free disk:** the lab machines at the size they reach, plus the installer files you download for them, rounded up. For a container it is the space its lesson asks for. Every figure is for that lab alone.
- **Not stated:** no page gives a figure, and we don't guess one.

| Lab | Where | Memory of its machines | Computer | Free disk | Without it |
|---|---|---|---|---|---|
| The Ubuntu lab machine | Mission 1, and the steps later lessons run in the guest | 4 GB | 16 GB or more; 8 GB is tight | 40 GB | The last section of each Mission, and the browser options of Lesson 1.7. |
| The Ubuntu lab machine and WSL2 together | Mission 5 Part 2, Mission 18 Part 2 | 4 GB and WSL2 | 16 GB or more | 40 GB | Write the evidence from the outputs printed in the tasks, as the last section of both Missions says. |
| Routers in GNS3 | Lesson 4.5 Try it Part 6 | not stated | not stated | not stated | Parts 1 to 5 run in WSL2; read Part 6 with its answers. |
| The OPNsense firewall | Lesson 6.1 Try it Part 8 | 12.5 GB | 24 GB or more | 40 GB, plus the downloads and Kali's disk | Read the steps and work from the outputs in Check your answers. |
| The Windows 11 lab VM | Modules 0 and 7, Lessons 14.1, 14.9, 14.10, 15.5, 17.5, 22.16, 26.8, 26.9, 27.7, C.1, C.2 and C.3, the Mission of Elective C | 4 GB | 16 GB or more; 8 GB is tight | 60 GB | Module 7 and Lesson 14.1 also work on your own Windows PC. Every lesson prints its outputs; most of the later ones give the run's records as files. |
| A Windows domain: server and Windows 11 VM | Mission 11 Part 2, Portfolio package 1, Lessons C.4, C.11, C.12 and C.14 | 8 GB | 16 GB or more | 95 GB | Mission 11's last section gives the recorded outputs; Try it Parts 1 and 2 of the lessons use the run's records in WSL2. |
| The domain controller alone | Lesson C.16, the optional Windows ticket of Capstone 7 | 4 GB | 16 GB or more; 8 GB is tight | 35 GB | Lesson C.16 Try it Parts 1 and 2 run in WSL2; Capstone 7 works without the Windows ticket. |
| Proxmox VE | Lesson 13.5 Try it Part 8 | 4 GB | 16 GB or more; 8 GB is tight | 35 GB | Parts 1 to 7 run in WSL2; read Part 8 with its answers. |
| The Wazuh server and WSL2 | Lesson 14.3 Try it Parts 6 to 9, Mission 14 task 9, Mission 16 Part 2, Portfolio package 4 | 8 GB and WSL2 | 24 GB or more; 16 GB is tight | 60 GB | Lesson 14.3's own small engine, the supplied files of Lesson 14.7, and the route without the server that each Mission prints. |
| The Wazuh server, WSL2 and the Windows 11 lab VM | Lesson 14.3 Try it Part 10, Lessons 14.7 and 14.8, Portfolio package 4 with a Windows agent | 12 GB and WSL2 | 32 GB or more | 115 GB | The supplied files of Lesson 14.7 serve Lessons 14.7 and 14.8, where each part says what it needs; read Lesson 14.3 Part 10 with its answers. |
| Security Onion | Lesson 14.4 Try it Part 8 | 8 GB | 16 GB or more | 150 GB | Parts 1 to 7 need no VM; read Part 8 with its answers. |
| Greenbone on Kali | Lesson 18.2, the Greenbone section | 8 GB | 16 GB or more | not stated | Read the section with its printed outputs; the other exercises run in WSL2. |
| The SEED VM | Lesson 20.2 Try it Part 6 | 2 GB | 16 GB or more; 8 GB is tight | not stated | The part is optional; the others need no VM. |
| Kali and Metasploitable 2 | Lessons 22.7 to 22.10 | 8.5 GB | 16 GB or more | not stated | The defense parts rebuild the course's captures and run in WSL2. |
| The Windows 11 lab VM and a Linux VM | Lesson C.5 | 8 GB | 16 GB or more | 90 GB | Try it Parts 1 and 2 use the run's records in WSL2. |
| A Windows domain and a Linux VM | Lesson C.6 | 12 GB | 24 GB or more | 125 GB | Try it Parts 1 and 2 use the run's records in WSL2. |
| A Windows domain with a second server | Lessons C.7, C.9, C.10, C.13 and C.15 | 12 GB | 24 GB or more | 120 GB | Try it Parts 1 and 2 use the run's records in WSL2. |
| Two Linux VMs and the Windows 11 lab VM | Lesson C.8 | 12 GB | 24 GB or more | 115 GB | Try it Parts 1 and 2 use the run's records in WSL2. |
| The range of Capstone 7 | Capstone 7, in WSL2 | not stated | 8 GB or more | not stated | There is no other route; the Missions and the other projects in Capstones don't need it. |
| Keycloak | Lesson 10.5 Try it Part 7 | not stated | 8 GB or more | 1 GB | Parts 1 to 4 teach the same flow on a small model. |
| Kusto emulator and Splunk Free | Lesson 14.4 Try it Part 9, and the KQL and SPL parts of 16.2, 17.4, 18.5 and 19.3 | 2 GB free | 8 GB or more | 14 GB | Read the steps and their answers. |
| Velociraptor | Lesson 16.2 Try it Part 7, Lesson 19.3 Try it Part 6 (four containers) | not stated | 8 GB or more | 1 GB | Read the part with its answers; the others need no container. |
| MISP | Lesson 19.2 Try it Part 6 | 3 GB free | 8 GB or more | 8 GB | Read Part 6 with its captured outputs, as the lesson says. |
| Juice Shop | Lesson 21.3 Try it Part 6 | not stated | 8 GB or more | 1 GB | Parts 1 to 5 use the lesson's own small app. |
| WebGoat | Lesson 21.17 Try it Part 4 | not stated | 8 GB or more | 1 GB | Parts 1 to 3 need no container. |
| Kubernetes with kind | Lesson 24.3 Try it Part 5 | 1 GB free | 8 GB or more | 2.5 GB | Parts 1 to 4 use a small model. |
| REMnux | Lesson 26.2 Try it Part 5 | not stated | 8 GB or more | 20 GB | Parts 1 to 4 need no container. |

The course ran Kali with 8 GB. For Lessons C.5, C.6 and C.8 the list counts a Linux machine of 4 GB, the size Mission 1 builds. With Kali at 8 GB in its place, C.5 needs 24 GB, and C.6 and C.8 need 32 GB.

The SEED lab is the only one the course didn't run. It read SEED's own pages.

Autopsy (Lesson 17.3 Try it Part 6) is a Windows program, not a lab machine, but a heavy one: its own guide recommends at least 16 GB of memory.

## Mac, or Windows on an ARM processor

**Nobody has run a lab of this course on a Mac or on an ARM processor.** Every answer below is "published, not tried here": it comes from the makers' pages and image lists, read on January 1, 2027. The few marked "(not tried here)" follow from what the lab itself needs. Treat all of it as a start, not a promise.

Which one do you have? On a Mac: Apple menu, **About This Mac**. "Chip: Apple M..." means ARM. On Windows: **Settings**, **System**, **About**, "System type". "ARM-based processor" means ARM. Nobody tried the course on an older Mac with an Intel processor either.

On an ARM computer VirtualBox runs only machines made for ARM, Oracle's 7.2 manual says. And a Mac has no WSL2: use the Ubuntu lab machine of Mission 1 where a lesson says WSL2.

- **As printed:** the maker publishes what the lesson's commands need.
- **Other route:** part of it has to be swapped, as the note says.
- **Not possible:** use the last column of the list above.

For Module 7 and Lesson 14.1 a Windows PC with an ARM processor may do by itself, without a lab machine (not tried here). In Windows on ARM, in a lab machine too, install Sysmon with `Sysmon64a.exe`, not `Sysmon64.exe`: its driver must match the processor, says the [Sysmon Community Guide](https://github.com/trustedsec/SysmonCommunityGuide/blob/master/chapters/install_windows.md). Use that name wherever Lessons 7.5 and 14.1 print the other one.

| Lab on ARM | Mac with an Apple chip | Windows on ARM |
|---|---|---|
| The Ubuntu lab machine | **Other route:** the arm64 desktop image, and Host-only Network in place of Host-only Adapter. | **Other route:** the arm64 desktop image; Oracle calls VirtualBox on Windows for ARM experimental. |
| The Ubuntu lab machine and WSL2 together | **Not possible:** there is no WSL2 on a Mac (not tried here). | **Other route:** the arm64 desktop image for the lab machine. |
| Routers in GNS3 | **Not possible:** GNS3's download page names no ARM build of the GNS3 VM for VirtualBox. | The same. |
| The OPNsense firewall; Security Onion | **Not possible:** its maker's page names Intel and AMD (x86-64) processors only. | The same. |
| The Windows 11 lab VM, alone or with Linux machines | **Other route:** Microsoft offers the evaluation as an Arm64 ISO too, and Oracle's manual lists Windows 11 as a guest on ARM Macs; the setup page's commands are for the x64 file. | **Other route:** Microsoft offers the evaluation as an Arm64 ISO too, and Oracle's manual lists Windows 11 as a guest on ARM computers, but calls VirtualBox on Windows for ARM experimental. |
| Every lab with a Windows Server machine | **Not possible:** Microsoft's download page for Windows Server 2025 names no ARM version. | The same. |
| Proxmox VE | **Other route:** Proxmox publishes an ARM64 installer; the lesson's container template is an amd64 file. | The same. |
| The Wazuh server and WSL2 | **Other route:** not the ready-made VM, which is x86-64 only; Wazuh's install script supports ARM64, in an Ubuntu arm64 guest; a Mac has no WSL2, so the agent of Lesson 14.3 goes into a second Ubuntu guest. | **Other route:** not the ready-made VM, which is x86-64 only; Wazuh's install script supports ARM64, in an Ubuntu arm64 guest. |
| Greenbone on Kali | **Other route:** Kali's ready-made VirtualBox image is amd64 only; Kali publishes an arm64 installer. | The same. |
| The SEED VM | **Other route:** not in VirtualBox: SEED has a guide that builds its VM in VMware Fusion. | **Not possible:** SEED's ready-made VM is for Intel and AMD processors, and its ARM guide is for Macs. |
| Kali and Metasploitable 2 | **Not possible:** the Metasploitable 2 image is made for Intel and AMD processors. | The same. |
| The range of Capstone 7 | **Not possible:** it needs Windows with WSL2 (not tried here). | **Not possible:** its scripts take the amd64 image of Ubuntu (not tried here). |
| Keycloak; MISP; Juice Shop; WebGoat | **Other route:** in your Ubuntu lab machine; the images have arm64 builds. | **As printed:** the images have arm64 builds. |
| Kusto emulator and Splunk Free | **Other route:** neither image has an ARM build; for KQL, Microsoft's free Kusto cluster in the browser; for SPL, the printed outputs. | The same. |
| Velociraptor | **Other route:** in your Ubuntu lab machine; take the linux-arm64 file of the same release; the printed checksum is not for that file. | **Other route:** take the linux-arm64 file of the same release; the printed checksum is not for that file. |
| Kubernetes with kind | **Other route:** in your Ubuntu lab machine; the node image has an arm64 build; take the arm64 files of kind and kubectl. | **Other route:** the node image has an arm64 build; take the arm64 files of kind and kubectl. |
| REMnux | **Other route:** in your Ubuntu lab machine; the image has an arm64 build, and the 25 GB lab machine is too small for it. | **As printed:** the images have arm64 builds. |
