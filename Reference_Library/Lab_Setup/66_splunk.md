# Splunk Free: setup and verification

**Where it runs:** a Podman container in your WSL2 Ubuntu 24.04 terminal, as your ordinary user, with Splunk Web published only on `127.0.0.1:8000`. You search from the terminal with Splunk's own command-line search, or in Splunk Web from Chrome or Edge on Windows.

**Access and cost:** Free, with no card and no expiry. This is Splunk Enterprise running under its Free license, from Splunk's official container image, which needs no account; Splunk's download page needs a free splunk.com account, so the course uses the image instead. Starting the container means accepting the Splunk General Terms with two settings, so read them first. The Free license is for one standalone instance, lets you index 500 MB a day, and has no users, roles, sign-in page or alerting. After three license warnings for going over 500 MB in a rolling 30 days, Splunk keeps indexing but stops searching until you're back under three. The image is about 5.5 GB on disk. It is made for Intel and AMD processors only: on an ARM computer, work from the outputs the lessons print. Splunk shares product usage data (not the data you index) by default; its first-visit window in Splunk Web says how to turn that off.

**Where the course uses it:** [Alert triage and the SOC workflow](../../Lessons/14_Logging_SIEM_and_security_operations/14-04_alert-triage.md), Try it Part 9, indexes the lesson's alert queue and asks three questions in Splunk's Search Processing Language (SPL), after asking them in KQL in the Kusto emulator, and compares the answers. [Scoping and building a timeline](../../Lessons/16_Incident_response/16-02_incident-scoping.md), Try it Part 8, indexes an incident's proxy, sign-in and portal logs and runs the same two scoping pivots in SPL. [Windows and application artifacts](../../Lessons/17_Digital_forensics/17-04_windows-artifacts.md), Try it Part 6, indexes the same event lines and tests the task's claims in SPL. [Exceptions, retesting and closure](../../Lessons/18_Vulnerability_management/18-05_remediation-closure.md), Try it Part 9, expands the same retest records in SPL. [Hypothesis-driven hunting](../../Lessons/19_Threat_intelligence_and_hunting/19-03_threat-hunting.md), Try it Part 7, runs the same hunt in SPL.

[Official download/resource route](https://github.com/splunk/docker-splunk) · [Official instructions](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configure-splunk-licenses/about-splunk-free)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer: Podman downloads the image the first time you start it. The course pins the version tag `docker.io/splunk/splunk:10.6.2.5`; `splunk version` printed Splunk 10.6.2.5 in the course's run in rootless Podman 4.9.3 on Ubuntu 24.04.5 on December 18, 2026. `SPLUNK_LICENSE_URI=Free` selects the Free license, so there's no 60-day Enterprise Trial to switch away from.

## Set it up

1. Install Podman first, as the PC & lab setup page "Podman" shows.

2. Read the [Splunk General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html). Then make the folder Splunk will read and start it. The two `--accept-...` settings accept the terms; the random password is required by the image but never used, because the Free license has no sign-in:

```bash
# Make the folder Splunk reads
mkdir -p ~/siemlab/data
# Start Splunk Enterprise under the Free license, published on this computer only
podman run -d --name splunk -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com -e SPLUNK_LICENSE_URI=Free -e SPLUNK_PASSWORD="$(openssl rand -base64 18)" -p 127.0.0.1:8000:8000 -v ~/siemlab/data:/lab:ro docker.io/splunk/splunk:10.6.2.5
```

3. Lesson 14.4 Try it Part 9 writes the small `spl.sh` helper the course uses to search from the terminal, and indexes the data.

## Verify before starting

Two or three minutes after it starts, this prints the version, `Splunk 10.6.2.5` and a build number (a certificate warning line before it is harmless):

```bash
# Ask Splunk for its version
podman exec -u splunk splunk /opt/splunk/bin/splunk version
```

Then open `http://localhost:8000/en-US/app/search/search` in Chrome or Edge on Windows: the Search page opens with no sign-in.

## If the check does not pass

Add data only once `podman logs splunk` shows `Ansible playbook complete` (the first start, in the course's run): until then the Free license isn't set, and `splunk add oneshot` answers `Authentication needed`. `podman logs splunk` shows the setup steps the image runs at start; a line with `failed=` above 0 at the end names what failed. If the image says the license wasn't accepted, check both `--accept-...` settings are in the command. `address already in use` means another program holds port 8000: `ss -ltnp` names it. If Splunk Web doesn't open from Windows, check it answers inside WSL2 with `curl -sI http://127.0.0.1:8000`. If a search prints `Search not executed: The minimum free disk space (5000MB) reached`, Splunk stops searching while the disk holding its data has less than 5,000 MB free, as it did once in the course's run: free space, then search again (Save and stop, below, shows how to remove an old Splunk container with its data). Record the exact error and version. Don't publish the port on `0.0.0.0`: under the Free license anyone who reaches Splunk Web is its administrator.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop Splunk with `podman stop -t 30 splunk` and start it again with `podman start splunk`; what it indexed stays in the container's two unnamed volumes. To remove it all, stop it, then run `podman rm -v splunk`: that removes the container and those two volumes with the data. Without `-v` the volumes stay behind and keep their disk space; `podman volume ls` lists what is left, and `podman volume rm NAME` removes one, only when you know whose it is. Your files in `~/siemlab/data` stay either way. `podman rmi docker.io/splunk/splunk:10.6.2.5` frees the image's disk space.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
