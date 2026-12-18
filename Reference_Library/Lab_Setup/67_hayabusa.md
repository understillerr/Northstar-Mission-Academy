# Hayabusa: setup and verification

**Where it runs:** your WSL2 Ubuntu 24.04 terminal (or an Ubuntu 24.04 VM), as your ordinary user, from a folder in your Linux home. It's one program plus a folder of rules; there's nothing to install system-wide and no service to start.

**Access and cost:** Free and open source, with no account. Yamato Security publishes Hayabusa under the Reciprocal Public License 1.5 (its `LICENSE.txt`), and its detection rules, including the Sigma rules it converts, under the Detection Rule License 1.1. The Linux download is about 18 MB and unpacks to about 47 MB with its rules. Once downloaded it works without the internet: the course runs it with the network off.

**Where the course uses it:** [Windows and application artifacts](../../Lessons/17_Digital_forensics/17-04_windows-artifacts.md), Try it Part 7, runs Hayabusa's `dfir-timeline` command over portal01's Security and System logs (EVTX files from the Module 17 lab kit), lists what its Sigma rules flag, and compares that with the findings the lesson made by hand.

[Official download/resource route](https://github.com/Yamato-Security/hayabusa/releases/tag/v4.5.2) · [Official instructions](https://github.com/Yamato-Security/hayabusa)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer. From the v4.5.2 release, pick `hayabusa-4.5.2-lin-x64-gnu.zip`, the build for 64-bit Linux. The course pins 4.5.2 (released December 8, 2026) so your output matches its own; a newer release ships different rules, and its counts and titles may differ. Windows builds exist too (`hayabusa-4.5.2-win-x64.zip`), but the course runs everything in Linux.

## Set it up

Lesson 17.4 Try it Part 7, step 2, downloads the ZIP with `curl`, checks it against the SHA-256 value on the release page (`2e8b61c3ec33bb28648c8449a312a8cf83883052be8994cec6e811a65f12680f`), extracts it into `~/m17lab/tools/hayabusa` with Python's `zipfile` module and gives the program its run permission back with `chmod +x`. Hayabusa reads its rules from `./rules`, so run it from its own folder.

## Verify before starting

From `~/m17lab/tools/hayabusa`, this prints the version line, `Hayabusa v4.5.2 - December Release`:

```bash
# Print Hayabusa's version line
./hayabusa-4.5.2-lin-x64-gnu help | head -n 1
```

## If the check does not pass

`Permission denied` means the `chmod +x` step didn't run. `No such file or directory` usually means you're in the wrong folder or extracted the ZIP somewhere else. If `sha256sum -c` printed `FAILED`, delete the download and fetch it again; never run a program whose hash doesn't match. Hayabusa refuses to replace an existing output file unless you add `-C`. Record the exact error and version.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Hayabusa exits when its scan finishes; there's nothing to stop. `rm -r ~/m17lab/tools/hayabusa` removes it.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
