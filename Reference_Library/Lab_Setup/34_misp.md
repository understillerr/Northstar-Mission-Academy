# MISP — setup and verification

**Where it runs:** your WSL2 Ubuntu 24.04 terminal, as your ordinary user: MISP's official container setup, seven services in Podman containers (the MISP core, its modules, the nginx web server, a MariaDB database, a Valkey cache, a mail relay and a one-time setup step), with the web server listening only on 127.0.0.1. Install Podman first (PC & lab setup page "Podman").

**Access and cost:** Free and open source (MISP under the AGPL, the misp-docker setup under the GPL), with no account. About 8 GB of disk space (4.8 GB of container images, downloaded once, and 2.5 GB of database) and about 3 GB of free memory while it runs.

**Where the course uses it:** [Indicators and OSINT](../../Lessons/19_Threat_intelligence_and_hunting/19-02_iocs-and-osint.md), Try it Part 6, sets up the server, loads the incident's six indicators into a TLP-tagged event, sees MISP correlate them with an older report, exports the detection feed before and after publishing and as STIX 2.1, and turns on two warning lists. [Intelligence that drives decisions](../../Lessons/19_Threat_intelligence_and_hunting/19-01_threat-intelligence.md) and Lesson 19.2's worked examples also download MISP's Admiralty, estimative language and TLP taxonomies, which need no server.

[Official download/resource route](https://github.com/MISP/misp-docker) · [Official instructions](https://github.com/MISP/misp-docker#getting-started)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer. The misp-docker project publishes ready-made images on GitHub's container registry (ghcr.io) and a compose file that starts them. Lesson 19.2 Part 6 clones the project at commit 79320dd (December 10, 2026), copies `template.env` to `.env` as its README says, pins the images to MISP 3.0.0 and misp-modules 3.1.7, and starts them with `podman-compose` 1.6.0 from PyPI in its own virtual environment, `~/misp-venv`. The course ran it on December 13, 2026 in WSL2 Ubuntu 24.04.5 with Podman 4.9.3.

## Set it up

1. Run the first block of Lesson 19.2 Try it Part 6. It installs Ubuntu's `golang-github-containernetworking-plugin-dnsname` package, which Podman's `cni` network backend needs so that MISP's containers can find each other by name. It's the one sudo step.

2. Run the second block. It works in `~/misplab/misp-docker`: it writes a random API key for the admin user to `~/misplab/admin.key` (readable only by you), sets `BASE_URL` to `http://localhost:8088`, publishes the web ports as `127.0.0.1:8088` and `127.0.0.1:8443`, writes `lab-compose.yml` (a copy of the compose file with the `U` tmpfs option, because Podman 4.9.3 refuses the original's `uid=` and `gid=` options), pulls the images and starts everything. The first start takes several minutes.

3. Use `cd ~/misplab/misp-docker && ~/misp-venv/bin/podman-compose -f lab-compose.yml up -d` to start it again later, and the same with `down` to stop it. Always name `lab-compose.yml` with `-f`.

4. The web interface is at http://localhost:8088 in your Windows browser. The misp-docker README gives the default account, `admin@admin.test` with the password `admin`; if MISP asks you to choose a new password, do. Never publish the ports beyond 127.0.0.1: this is a lab server with a default password and plain HTTP.

## Verify before starting

The second block prints `MISP 3.0.0`, the six running containers, and `127.0.0.1:8443` and `127.0.0.1:8088` as the only listening addresses. `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8088/users/login` prints `200`.

## If the check does not pass

`podman logs --tail 20 misp-docker_misp-core_1` shows what MISP is doing; it ends with "MISP is now live" when it's ready. `Unknown server host 'db'` there means the name-resolution plugin is missing: install it (step 1), run `down`, then `up -d` again. `unknown mount option "uid=101"` in `~/misplab/up.log` means a command used `docker-compose.yml` instead of `lab-compose.yml`. `address already in use` means another program has port 8088 or 8443: `ss -ltnp | grep -E ':(8088|8443) '` names it. Record the exact error and version. Don't publish the ports on all addresses to make something work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there; `share19.py` prints the feed and the STIX summary, which you can save with `> file`. The program handles the destination. Stop MISP with `cd ~/misplab/misp-docker && ~/misp-venv/bin/podman-compose -f lab-compose.yml down`, which keeps the database. To remove the lab and free the disk space, run `down -v` instead (it deletes the database), remove the images with `podman rmi`, and remove the `~/misplab` folder.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
