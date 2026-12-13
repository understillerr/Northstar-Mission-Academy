# Autopsy — setup and verification

**Where it runs:** your Windows PC. Autopsy is a Windows program with a graphical interface; it reads disk images you copy to a folder on the Windows drive.

**Access and cost:** Free and open source (Apache 2.0 license), published by Sleuth Kit Labs. No account. The 64-bit installer is about 1.3 GB, and Autopsy's own guide recommends at least 16 GB of RAM.

**Where the course uses it:** [Filesystem artifacts and timelines](../../Lessons/17_Digital_forensics/17-03_filesystem-artifacts.md), Try it Part 6, opens the lesson's made-up files02 disk image in Autopsy, checks its hash, finds the deleted archive and the timestomped script, lets Autopsy's carver recover the archive's contents and writes a tagged HTML report, so you can compare a forensic suite's answers with the ones you worked out by hand.

[Official download/resource route](https://www.autopsy.com/download/) · [Official instructions](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to download and pick in the installer

The course installed Autopsy 4.23.1 (released May 7, 2026) on Windows 11 in December 2026. Its user guide is published for 4.23.0; 4.23.1's release notes say it has no code changes from 4.23.0.

- **Which file.** On the download page, take the **64-bit MSI Installer**. It links to Autopsy's GitHub release; for 4.23.1 the file was `autopsy-4.23.1-64bit.msi`, 1,289,204,224 bytes. Take only the Windows installer, not the Linux or macOS ZIP.
- **Check it.** The GitHub release lists a `sha256:` digest beside the `.msi`. In PowerShell, `Get-FileHash` with the file's path prints its SHA-256; the two must match. For 4.23.1 it was `f0f368e10cf615a805c85248356673a00c88a5e19c3b632859a1c98569ae03b6`.
- **The screens.** Double-click the `.msi`. The installer's screens are a welcome screen (**Next**), **Select Installation Folder** (keep the default, `C:\Program Files\Autopsy-4.23.1` for this version, and click **Next**), **Ready to Install** (**Install**), then Windows asks for permission: click **Yes**. There's no license page and no component choice. The last screen offers to launch Autopsy and to show the readme; untick both if you'd rather start it yourself, then click **Finish**.
- **Antivirus.** Autopsy's guide warns that antivirus software may quarantine files Autopsy writes to a case folder. Leave your antivirus on: the course's lab image holds only made-up text files. If it ever removes something from a case folder, record what it removed rather than turning it off.

## Set it up

1. Download and install Autopsy as above.
2. Make a folder for your lab cases, such as `C:\Users\<you>\northstar-lab\m17-autopsy`, and keep each case and its disk image copy there. Autopsy doesn't copy a disk image into the case: the case only points at it, so the image has to stay where it was when you added it.
3. Start Autopsy from the Start menu. The first start takes longer while it unpacks its modules.

On the first start Autopsy shows **Welcome**, with **New Case**, **Open Recent Case** and **Open Case**. Lesson 17.3's Try it Part 6 walks through making a case from there.

## Verify before starting

Start Autopsy from the Start menu entry **Autopsy 4.23.1** (under **Autopsy**). It's ready when the main window's title reads `Autopsy 4.23.1` (with your version) and **Welcome** shows **New Case**. Close **Welcome** and choose **Case**, **Exit**. No disk is needed for this check, and never add your own computer's disk as a data source in this course.

## If the check does not pass

- **Windows SmartScreen or "Windows protected your PC":** check the file's SHA-256 against the release page first. If it matches, the file is the one Sleuth Kit Labs published; if it doesn't, delete it and download it again.
- **The installer asks for an administrator and you have no admin account:** Autopsy installs into `C:\Program Files`, which needs an administrator's yes. Ask whoever runs the PC, or do Lesson 17.3's Part 6 from the outputs in Check your answers.
- **Autopsy is slow or stops responding:** its guide recommends at least 16 GB of RAM and lets Autopsy use up to 4 GB by default. Close other programs; the course's lab image is only 16 MiB.

Record the exact error and version. Do not disable machine-wide security settings to force a lab to work.

## Save and stop

Close the case with **Case**, **Close Case** before you move or delete its folder. Record your outcome in the mission's My workspace tab and attach exported evidence there, such as the HTML report from **Generate Report**. Use only lab images: never add your own computer's disk as a data source in this course.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
