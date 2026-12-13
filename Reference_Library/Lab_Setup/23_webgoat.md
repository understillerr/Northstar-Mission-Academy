# OWASP WebGoat — setup and verification

**Where it runs:** a Podman container in your WSL2 Ubuntu 24.04 terminal, published only on 127.0.0.1:8080. Install Podman first (PC & lab setup page "Podman").

**Access and cost:** Free and open source (GPL-2.0-or-later), with no account outside WebGoat itself. The container image is about 580 MB, downloaded once.

**Where the course uses it:** [SAML and JWT signature flaws](../../Lessons/21_Web_and_API_security/21-17_saml-and-jwt-signature-flaws.md), Try it Part 4, signs up a WebGoat user, takes the token WebGoat's JWT voting page issues, and gets past the page's admin check with an unsigned `alg` `none` token.

[Official download/resource route](https://owasp.org/projects/webgoat) · [Official instructions](https://github.com/WebGoat/WebGoat#1-run-using-docker)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer: Lesson 21.17 Part 4 starts the official image `docker.io/webgoat/webgoat:v2026.5` with one `podman run` line. Podman needs the full name with `docker.io/`; the `v2026.5` tag pins the release the course ran, in WSL2 Ubuntu 24.04.5 with Podman 4.9.3 in December 2026.

## Set it up

1. Start it as the lesson shows: `podman run -d --name webgoat -p 127.0.0.1:8080:8080` and the image name. WebGoat's README warns that a running WebGoat makes the machine extremely vulnerable, so publish it on `127.0.0.1` only. The README also publishes `127.0.0.1:9090` for WebWolf, WebGoat's helper; add `-p 127.0.0.1:9090:9090` only for WebGoat lessons that need it.

2. Wait until `curl --noproxy '*' -sf -o /dev/null http://127.0.0.1:8080/WebGoat/login` succeeds; on the author's PC that took about 17 seconds.

3. To use WebGoat in a browser instead, open http://127.0.0.1:8080/WebGoat in Windows: with WSL's default settings, a port published on `127.0.0.1` in WSL2 answers on Windows' `127.0.0.1` too (checked on the author's PC with no `.wslconfig`). Register a made-up user: a name of 6 to 45 lowercase letters, digits or `-`, and a password of 6 to 10 characters used nowhere else. Port 8080 is the one Keycloak uses in Lesson 10.5, so remove that container first (`podman rm -f kc`).

## Verify before starting

`podman ps` lists `webgoat` as `Up`, with `127.0.0.1:8080->8080/tcp`, and `ss -ltn | grep 8080` shows `127.0.0.1:8080` only.

## If the check does not pass

`podman logs webgoat | tail` shows why WebGoat didn't start. `address already in use` means another program has port 8080: `ss -ltnp | grep 8080` names it. Record the exact error and version. Don't publish the ports on all addresses to make something work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop and remove the container with `podman stop webgoat && podman rm webgoat`; the WebGoat users and progress go with it. The image stays for next time.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
