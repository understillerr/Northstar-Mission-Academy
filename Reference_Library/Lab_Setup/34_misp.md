# MISP: setup and verification

**Where it runs:** your WSL2 Ubuntu 24.04 terminal, as your ordinary user: MISP's official container setup, seven services in Podman containers (the MISP core, its modules, the nginx web server, a MariaDB database, a Valkey cache, a mail relay and a one-time setup step), with the web server listening only on 127.0.0.1. Install Podman first (PC & lab setup page "Podman").

**Access and cost:** Free and open source (MISP under the AGPL, the misp-docker setup under the GPL), with no account. About 8 GB of disk space (4.8 GB of container images, downloaded once, and 2.5 GB of database) and about 3 GB of free memory while it runs.

**Where the course uses it:** [Indicators and OSINT](../../Lessons/19_Threat_intelligence_and_hunting/19-02_iocs-and-osint.md), Try it Part 6, sets up the server, loads the incident's eight indicators into a TLP-tagged event, sees MISP correlate them with an older report, exports an alert feed and a block feed before and after publishing and the event as STIX 2.1, and turns on two warning lists. [Intelligence that drives decisions](../../Lessons/19_Threat_intelligence_and_hunting/19-01_threat-intelligence.md) and Lesson 19.2's worked examples also download MISP's Admiralty, estimative language and TLP taxonomies, which need no server.

[Official download/resource route](https://github.com/MISP/misp-docker) · [Official instructions](https://github.com/MISP/misp-docker#getting-started)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer. The misp-docker project publishes ready-made images on GitHub's container registry (ghcr.io) and a compose file that starts them. Lesson 19.2 Part 6 clones the project at commit 666eac1 (December 25, 2026), copies `template.env` to `.env` as its README says, pins the images to MISP 3.0.2 and misp-modules 3.1.10, and starts them with `podman-compose` 1.6.0 from PyPI in its own virtual environment, `~/misp-venv`. The course ran it on January 2, 2027 in a cloud machine with Ubuntu 24.04 and Podman 4.9.3. The run in WSL2 Ubuntu 24.04.5, on December 13, 2026, was with MISP 3.0.0.

## Set it up

1. Run the first block of Lesson 19.2 Try it Part 6. It prints Podman's network backend. With `netavark`, MISP's containers find each other by name and nothing is installed. With the older `cni`, the block installs Ubuntu's `golang-github-containernetworking-plugin-dnsname` package for that, which is the one sudo step.

2. Run the second block. It works in `~/misplab/misp-docker`: it writes a random API key for the admin user to `~/misplab/admin.key` (readable only by you), sets `BASE_URL` to `http://localhost:8088`, publishes the web ports as `127.0.0.1:8088` and `127.0.0.1:8443`, writes `lab-compose.yml` (a copy of the compose file with the `U` tmpfs option, because Podman 4.9.3 refuses the original's `uid=` and `gid=` options), pulls the images and starts everything. The first start takes several minutes.

3. Use `cd ~/misplab/misp-docker && ~/misp-venv/bin/podman-compose -f lab-compose.yml up -d` to start it again later, and the same with `down` to stop it. Always name `lab-compose.yml` with `-f`.

4. The web interface is at http://localhost:8088 in your Windows browser. The misp-docker README gives the default account, `admin@admin.test` with the password `admin`; if MISP asks you to choose a new password, do. Never publish the ports beyond 127.0.0.1: this is a lab server with a default password and plain HTTP.

## Update a lab that runs MISP 3.0.0

Do this if you set the lab up before January 2, 2027. MISP 3.0.1 and 3.0.2 fix security bugs, and 3.0.2 fixes one that 3.0.0 has too: a page that runs an attacker's script in your browser. Your events and your key stay. The course ran this block from 3.0.0 to 3.0.2 in under three minutes, and the events were still there.

If you can't lose the events, copy the database first: stop MISP with `down` (see Save and stop), then run `podman volume export misp-docker_mysql_data -o ~/mysql-before.tar` (about 2.4 GB). Keep it outside `~/misplab`, because that folder is deleted when you start over. To go back, stop MISP, then remove the volume with `podman volume rm`, make it again with `podman volume create`, and fill it with `podman volume import misp-docker_mysql_data ~/mysql-before.tar`. The course tested the copy and the way back with MISP 3.0.2. A volume you made by hand stays after `down -v`: remove it with `podman volume rm`.

```bash
# Go to MISP's container setup and stop the old version (the database stays)
cd ~/misplab/misp-docker && ~/misp-venv/bin/podman-compose -f lab-compose.yml down > ~/misplab/down.log 2>&1
# Get the commit that belongs to MISP 3.0.2
git fetch -q && git checkout -q 666eac10a727027e204b8ea6de7f27ce1cb34f30
# Change the two image versions in your settings file
sed -i 's/^CORE_RUNNING_TAG=.*/CORE_RUNNING_TAG=v3.0.2/; s/^MODULES_RUNNING_TAG=.*/MODULES_RUNNING_TAG=v3.1.10/' .env
# Write the compose copy for Podman 4.9 again
sed 's/,uid=101,gid=101/,U/' docker-compose.yml > lab-compose.yml
# Download the new images and start them
~/misp-venv/bin/podman-compose -f lab-compose.yml pull > ~/misplab/pull.log 2>&1
~/misp-venv/bin/podman-compose -f lab-compose.yml up -d > ~/misplab/up.log 2>&1
# Wait until MISP's API answers, then print its version
for i in $(seq 30); do curl -sf -o /dev/null -H "Authorization: $(cat ~/misplab/admin.key)" -H 'Accept: application/json' http://127.0.0.1:8088/servers/getVersion && break; sleep 10; done
curl -s -H "Authorization: $(cat ~/misplab/admin.key)" -H 'Accept: application/json' http://127.0.0.1:8088/servers/getVersion | python3 -c "import json, sys; print('MISP', json.load(sys.stdin)['version'])"
```

The last line must be `MISP 3.0.2`. If it's missing, `tail ~/misplab/pull.log ~/misplab/up.log` shows which step failed. Your old events have no block tag. For Lesson 19.2 Part 6, start with an empty database, as the lesson says; the update is for events you want to keep.

## Verify before starting

The second block prints `MISP 3.0.2`, the six running containers, and `127.0.0.1:8443` and `127.0.0.1:8088` as the only listening addresses. `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8088/users/login` prints `200`.

## If the check does not pass

`podman logs --tail 20 misp-docker_misp-core_1` shows what MISP is doing; it ends with "MISP is now live" when it's ready. `Unknown server host 'db'` there means the containers can't find each other by name. If step 1 printed `cni`, the plugin is missing: install it (step 1), run `down`, then `up -d` again. `unknown mount option "uid=101"` in `~/misplab/up.log` means a command used `docker-compose.yml` instead of `lab-compose.yml`. `address already in use` means another program has port 8088 or 8443: `ss -ltnp | grep -E ':(8088|8443) '` names it. Record the exact error and version. Don't publish the ports on all addresses to make something work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there; `share19.py` prints the feeds and the STIX summary, which you can save with `> file`. The program handles the destination. Stop MISP with `cd ~/misplab/misp-docker && ~/misp-venv/bin/podman-compose -f lab-compose.yml down`, which keeps the database. To remove the lab and free the disk space, run `down -v` instead (it deletes the database), remove the images with `podman rmi`, and remove the folder with `podman unshare rm -rf ~/misplab` (some files belong to the containers' users, so plain `rm` refuses).

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
