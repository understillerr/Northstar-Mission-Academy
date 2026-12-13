# Keycloak — setup and verification

**Where it runs:** a Podman container in your WSL2 Ubuntu 24.04 terminal, published only on 127.0.0.1:8080. Install Podman first (PC & lab setup page "Podman").

**Access and cost:** Free and open source, with no account. The container image is about 480 MB, downloaded once.

**Where the course uses it:** [Single sign-on and federation](../../Lessons/10_Identity_and_access/10-05_sso.md), Try it Part 7, creates a realm, a user and a public client that must use PKCE, signs in with the OpenID Connect authorization-code flow, and reads the refused code exchanges in Keycloak's log. Lesson C.8 runs Keycloak again, optionally on its own VM, to replay a stolen session cookie past MFA.

[Official download/resource route](https://www.keycloak.org/) · [Official instructions](https://www.keycloak.org/getting-started/getting-started-podman)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer: Lesson 10.5 Part 7 starts the official image `quay.io/keycloak/keycloak:26.8.2` with one `podman run` line. The course ran it with Keycloak 26.8.2 and Podman 4.9.3 in WSL2 Ubuntu 24.04.5 in December 2026.

## Set it up

1. Start it as the lesson shows: `podman run -d --name kc -p 127.0.0.1:8080:8080` with the two `KC_BOOTSTRAP_ADMIN_` variables and `start-dev`. Development mode uses plain HTTP and a built-in database, which is fine for a lab on 127.0.0.1 and never for a real server.

2. Wait until `curl -sf -o /dev/null http://127.0.0.1:8080/realms/master` succeeds; on the author's PC that took about 25 seconds after the download.

3. Make changes with `kcadm.sh` inside the container (`podman exec kc /opt/keycloak/bin/kcadm.sh ...`), as the lesson's `kcsetup.sh` does. The admin console is at http://127.0.0.1:8080/admin, but the lesson doesn't need it.

4. Keep lab work in its own realm (the lesson's is `northstar`), not the `master` realm that holds the administrator.

## Verify before starting

`podman ps` lists `kc` as `Up`, with `127.0.0.1:8080->8080/tcp`, and `ss -ltn | grep 8080` shows `127.0.0.1:8080` only.

## If the check does not pass

`podman logs kc | tail` shows why Keycloak didn't start. `address already in use` means another program has port 8080: `ss -ltnp | grep 8080` names it. A realm that already exists from an earlier try makes `kcadm.sh` answer `Conflict detected`; start again with `podman rm -f kc`. Record the exact error and version. Don't publish the port on all addresses to make something work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop and remove the container with `podman stop kc && podman rm kc`; everything in the lab realm goes with it. The image stays for next time.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
