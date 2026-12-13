# Velociraptor — setup and verification

**Where it runs:** your WSL2 Ubuntu 24.04 terminal, as your ordinary user: one server and three lab endpoints (ws09, ws14 and ws21), each in its own Podman container, all listening only on 127.0.0.1. Install Podman first (PC & lab setup page "Podman").

**Access and cost:** Free and open source under the AGPL license, with no account. One program of about 80 MB, plus the Ubuntu 24.04 container image, each downloaded once.

**Where the course uses it:** [Scoping and building a timeline](../../Lessons/16_Incident_response/16-02_incident-scoping.md), Try it Part 7, sets up the lab and hunts the three endpoints for a saved copy of a phishing page. [Hypothesis-driven hunting](../../Lessons/19_Threat_intelligence_and_hunting/19-03_threat-hunting.md), Try it Part 6, hunts the same endpoints for cron jobs and stacks the results.

[Official download/resource route](https://docs.velociraptor.app/downloads/) · [Official instructions](https://docs.velociraptor.app/docs/deployment/quickstart/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer. Velociraptor is one program that acts as server or client depending on how you start it. Lesson 16.2 Part 7 downloads the static Linux build of release 0.77.4, `velociraptor-v0.77.4-linux-amd64-musl.gz`, from the project's GitHub releases, which the downloads page links to. The course ran it in December 2026 in WSL2 Ubuntu 24.04.5 with Podman 4.9.3.

## Set it up

1. Run the first block of Lesson 16.2 Try it Part 7. It works in `~/vrlab`: it downloads and unpacks the program, prints its SHA-256, writes the server config with new keys (clients connect on 127.0.0.1 only), adds the web console's administrator `admin` with the lab password `Lab-vr-pass1`, makes the command-line identity `labapi` (roles `investigator` and `api`), writes the endpoints' config, and writes and runs `vrlab.sh`.

2. Compare the printed hash with the one the downloads page lists for the "Linux Static Build"; for 0.77.4 it is `3d467bf0432ecee8626d50657bab0de43a057f7fe4e2e39f553e5519f12f0f9c`. The page lists the hash of the unpacked program, not of the `.gz` download. Don't run a program whose hash doesn't match.

3. Use `bash ~/vrlab/vrlab.sh start`, `status` and `stop` from then on. The server runs in a container named `vr-server`, so it keeps running when you close the terminal, until you stop it.

4. The web console is at https://127.0.0.1:8889/ in your Windows browser. The server made its own certificate, so the browser warns that it isn't trusted; that's expected for this lab on 127.0.0.1. Sign in as `admin`. Never publish ports 8000 or 8889 beyond 127.0.0.1: Velociraptor's quickstart warns that this simple self-signed setup with password sign-in isn't for a server reachable from the internet.

## Verify before starting

`bash ~/vrlab/vrlab.sh status` lists three hosts, ws09, ws14 and ws21, each with a client id starting `C.`, and `ss -ltn | grep -E ':(8000|8889) '` shows both ports on `127.0.0.1` only.

## If the check does not pass

`podman logs vr-server | tail` shows why the server didn't start. `address already in use` means another program has port 8000 or 8889: `ss -ltnp | grep -E ':(8000|8889) '` names it. An endpoint that lost the server can wait up to about a minute and a half before it reconnects; wait, then run `status` again. `podman: command not found` means Podman isn't installed. Record the exact error and version. Don't publish the ports on all addresses to make something work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there; the web console's Hunt Manager can download a hunt's results as JSON or CSV. The program handles the destination. Stop the lab with `bash ~/vrlab/vrlab.sh stop`. To start over, remove the containers with `podman rm -f vr-server ws09 ws14 ws21` and the `~/vrlab` folder.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
