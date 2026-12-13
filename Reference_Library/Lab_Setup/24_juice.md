# OWASP Juice Shop — setup and verification

**Where it runs:** a Podman container in your WSL2 Ubuntu 24.04 terminal, published only on 127.0.0.1:3000. Install Podman first (PC & lab setup page "Podman").

**Access and cost:** Free and open source (MIT), with no account. The container image is about 360 MB, downloaded once.

**Where the course uses it:** [Broken access control](../../Lessons/21_Web_and_API_security/21-03_broken-access-control.md), Try it Part 6, signs up a made-up shopper, reads other shoppers' baskets through the shop's API with an ordinary sign-in token, and reads what the shop's access log kept.

[Official download/resource route](https://owasp.org/projects/juice-shop) · [Official instructions](https://pwning.owasp-juice.shop/companion-guide/latest/part1/running.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer: Lesson 21.3 Part 6 starts the official image `docker.io/bkimminich/juice-shop:v20.5.0` with one `podman run` line. Podman needs the full name with `docker.io/`; the `v20.5.0` tag pins the release the course ran, in WSL2 Ubuntu 24.04.5 with Podman 4.9.3 in December 2026.

## Set it up

1. Start it as the lesson shows: `podman run -d --name juice -p 127.0.0.1:3000:3000` and the image name. Juice Shop is deliberately insecure, so publish it on `127.0.0.1` only, never on all addresses.

2. Wait until `curl --noproxy '*' -sf -o /dev/null http://127.0.0.1:3000/` succeeds; on the author's PC that took about 6 seconds after the download.

3. To use the shop in a browser instead, open http://127.0.0.1:3000 in Windows: with WSL's default settings, a port published on `127.0.0.1` in WSL2 answers on Windows' `127.0.0.1` too (checked on the author's PC with no `.wslconfig`). The score board lists the training challenges and which ones you solved.

4. Juice Shop wipes its database every time it starts, and the project says one instance is for one user.

## Verify before starting

`podman ps` lists `juice` as `Up`, with `127.0.0.1:3000->3000/tcp`, and `ss -ltn | grep 3000` shows `127.0.0.1:3000` only.

## If the check does not pass

`podman logs juice | tail` shows why Juice Shop didn't start; warnings about an AI provider or an Alchemy key only switch off a few challenges the course doesn't use. `address already in use` means another program has port 3000: `ss -ltnp | grep 3000` names it. Record the exact error and version. Don't publish the port on all addresses to make something work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop and remove the container with `podman stop juice && podman rm juice`; the shop's data goes with it. The image stays for next time.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
