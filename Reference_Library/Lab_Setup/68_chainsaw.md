# Chainsaw: setup and verification

**Where it runs:** your WSL2 Ubuntu 24.04 terminal (or an Ubuntu 24.04 VM), as your ordinary user, from a folder in your Linux home. It's one program with folders of rules and mapping files; there's nothing to install system-wide and no service to start.

**Access and cost:** Free and open source, with no account. WithSecure publishes Chainsaw under the GNU General Public License 3.0 (its `LICENCE` file); the SigmaHQ rules bundled in its `sigma` folder are under the Detection Rule License 1.1. The download with rules for all platforms is about 40 MB, unpacks to about 120 MB, and holds programs for Linux, macOS and Windows. Once downloaded it works without the internet: the course runs it with the network off. The project's GitHub address moved from WithSecureLabs to WithSecureOpenSource; the old one redirects.

**Where the course uses it:** [Windows and application artifacts](../../Lessons/17_Digital_forensics/17-04_windows-artifacts.md), Try it Part 7, hunts portal01's Security and System logs (EVTX files from the Module 17 lab kit) with Sigma rules and Chainsaw's own rules, finds out why its first hunt reports nothing, and uses `chainsaw search` to read the full events behind the lesson's findings.

[Official download/resource route](https://github.com/WithSecureOpenSource/chainsaw/releases/tag/v2.18.1) · [Official instructions](https://github.com/WithSecureOpenSource/chainsaw)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer. From the v2.18.1 release (November 29, 2026), pick `chainsaw_all_platforms+rules.zip`: it holds the programs together with Chainsaw's rules, the Sigma rules and the mapping files a Sigma hunt needs. The Linux program inside is `chainsaw/chainsaw_x86_64-unknown-linux-gnu`. The course pins 2.18.1 so your output matches its own; a newer release ships different rules.

## Set it up

Lesson 17.4 Try it Part 7, step 2, downloads the ZIP with `curl`, checks it against the SHA-256 value on the release page (`d6626cef5f48e93f1b7f93b5e7eccdf39098c07bc1e555553f4e870bb6a4adf8`), extracts it into `~/m17lab/tools` (it makes its own `chainsaw` folder) with Python's `zipfile` module and gives the Linux program its run permission back with `chmod +x`.

## Verify before starting

From `~/m17lab/tools/chainsaw`, this prints `chainsaw 2.18.1`:

```bash
# Print Chainsaw's version
./chainsaw_x86_64-unknown-linux-gnu --version
```

## If the check does not pass

`Permission denied` means the `chmod +x` step didn't run. If `sha256sum -c` printed `FAILED`, delete the download and fetch it again. A hunt that reports `0 Detections` isn't a broken install: Chainsaw only finds a field a rule names if its mapping file lists it, which Lesson 17.4 Part 7 shows. Record the exact error and version.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Chainsaw exits when its hunt finishes; there's nothing to stop. `rm -r ~/m17lab/tools/chainsaw` removes it.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
