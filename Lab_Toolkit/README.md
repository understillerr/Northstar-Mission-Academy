# Lab toolkit

Files that lessons and Missions tell you to use. The page that needs a file links it and gives the steps. Everything here is fictional teaching data: no live malware, no real credentials, no real targets.

## Every kit

Reading online? Click a kit to download it. On GitHub, click the kit, then the download button. Then use the path of your download on the page that needs it. In the course folder, the file is already in the folder named in the last column.

| Kit | Used in | Folder in Lab_Toolkit |
| --- | --- | --- |
| [handshake.pcap](data/handshake.pcap) | [Packet capture](../Lessons/04_How_data_moves/04-06_packet-capture.md), Try it | data |
| [14-07-wazuh-data.zip](Module14/14-07-wazuh-data.zip) | [Wazuh in depth: detection](../Lessons/14_Logging_SIEM_and_security_operations/14-07_wazuh-depth.md), without a Wazuh server; also Lesson 14.8 and Mission 14 | Module14 |
| [17-04-portal01-evtx.zip](Module17/17-04-portal01-evtx.zip) | [Windows artifacts](../Lessons/17_Digital_forensics/17-04_windows-artifacts.md), Try it Part 7 | Module17 |
| [17-06-network-forensics-lab.zip](Module17/17-06-network-forensics-lab.zip) | [Network forensics](../Lessons/17_Digital_forensics/17-06_network-forensics.md) | Module17 |
| [mission17-seed8.zip](Module17/mission17-seed8.zip) | [Mission 17](../Lessons/17_Digital_forensics/99_Mission.md), without a VM | Module17 |
| [mission22-lab-kit.zip](Module22/mission22-lab-kit.zip) | [Mission 22](../Lessons/22_Authorized_security_testing/99_Mission.md) | Module22 |
| [mission23-lab-kit.zip](Module23/mission23-lab-kit.zip) | [Mission 23](../Lessons/23_Cloud_security/99_Mission.md) | Module23 |
| [mission24-lab-kit.zip](Module24/mission24-lab-kit.zip) | [Mission 24](../Lessons/24_Containers_and_Kubernetes/99_Mission.md) | Module24 |
| [mission25-lab-kit.zip](Module25/mission25-lab-kit.zip) | [Mission 25](../Lessons/25_Data_email_and_endpoint_security/99_Mission.md) | Module25 |
| [26-08-windows-results.zip](Module26/26-08-windows-results.zip) | [Dynamic analysis on Windows](../Lessons/26_Malware_analysis/26-08_dynamic-analysis-on-windows.md), without a Windows VM | Module26 |
| [mission26-lab-kit.zip](Module26/mission26-lab-kit.zip) | [Mission 26](../Lessons/26_Malware_analysis/99_Mission.md) | Module26 |
| [mission27-lab-kit.zip](Module27/mission27-lab-kit.zip) | [Mission 27](../Lessons/27_Governance_risk_and_compliance/99_Mission.md) | Module27 |
| [mission28-lab-kit.zip](Module28/mission28-lab-kit.zip) | [Mission 28](../Lessons/28_Professional_practice_and_portfolio/99_Mission.md) | Module28 |
| [missionA-lab-kit.zip](ModuleA/missionA-lab-kit.zip) | [Mission A](../Lessons/A_AI_security/99_Mission.md) | ModuleA |
| [missionB-lab-kit.zip](ModuleB/missionB-lab-kit.zip) | [Mission B](../Lessons/B_Specialist_environments/99_Mission.md) | ModuleB |
| [network-case.zip](Capstone02/network-case.zip) | [Capstone 2](../Capstones/02_Network_Investigation.md), Part C | capstone02 |
| [vendor-file.zip](Capstone08/vendor-file.zip) | [Capstone 8](../Capstones/08_Vendor_Control_Plan.md) | capstone08 |
| [branch-office.zip](Capstone09/branch-office.zip) | [Capstone 9](../Capstones/09_Undocumented_Branch_Office.md) | capstone09 |

The folder Module17/network holds the same files as 17-06-network-forensics-lab.zip, already extracted.

## The path of a kit

Each page has a block with a line `KIT_WIN='<full path of the zip>'`. Put the path of your own copy between the single quotes:

1. Find the file in File Explorer, in your Downloads folder or in this folder.
2. Right-click it and choose **Copy as path**. In Windows 10, hold Shift while you right-click.
3. Paste it between the single quotes. Windows puts double quotes around the path: they may stay, the block takes them out.

The line then looks like `KIT_WIN='"C:\Users\you\Downloads\mission22-lab-kit.zip"'`.

- The folder can have any name, also with spaces.
- An apostrophe in the path, as in `C:\Users\O'Brien`, ends the line too early. Copy the file to `C:\Users\Public\Documents` and use that path.
- A folder inside OneDrive works the same way: Copy as path gives its real place. If OneDrive holds the file only online, right-click it and choose **Always keep on this device** first. That step was not tried for this page.
- In an Ubuntu VM, or on a Linux computer, paste the full Linux path, such as `/home/you/Downloads/mission22-lab-kit.zip`. Do not start it with `~`: inside single quotes Linux does not read that as your home folder. To use a VM, copy the file into it first.
- On a Mac, the Linux labs run in an Ubuntu VM too, so the line above is for you. Not tried on a Mac.

If the block says `No such file or directory`, the path is wrong. Copy it again. `Invalid argument` means that no full path was put in: the line still holds the words between `<` and `>`.
