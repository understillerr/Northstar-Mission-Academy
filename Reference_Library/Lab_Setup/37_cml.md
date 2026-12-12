# Cisco Modeling Labs (CML) sandbox — setup and verification

**Where it runs:** Cisco's DevNet Sandbox, online; you reach it over a VPN from WSL2 Ubuntu

**Access and cost:** Free. Reserving needs a free Cisco.com account. The CML sandbox is on demand, for sessions of up to 2 days, and its capacity is shared, so you may have to wait for a free slot. No card, license or support contract is needed: Cisco's own VPN client, Secure Client, needs a support contract to download, so the course uses the free OpenConnect client instead.

**Where the course uses it:** [Routing and translation](../../Lessons/04_How_data_moves/04-05_routing-and-nat.md), Try it Part 7, connects to the sandbox over VPN from WSL, reads two routing tables on a Cisco IOS router (one in a management VRF), and breaks and restores a return route between the routers R1 and R2.

[Official download/resource route](https://developer.cisco.com/sandbox/detail/cml-sandbox) · [Official instructions](https://developer.cisco.com/docs/sandbox/connection/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick when you reserve

Lesson 4.5 Part 7 uses it. The course ran it on the CML 2.7 sandbox in December 2026, following Cisco's DevNet Sandbox documentation and the sandbox's own page.

- **Which sandbox.** Cisco Modeling Labs (CML), On demand, from the DevNet Sandbox catalog. It starts with a sample lab running: routers R1 (10.10.20.171) and R2 (10.10.20.172), reached over Telnet, plus switches and Linux hosts.
- **How long.** Pick only as long as you need, up to 2 days. The reservation ends on its own.
- **VPN client.** OpenConnect, installed in WSL2 Ubuntu with `sudo apt install openconnect`. The lesson installs it for you.

Cisco CML Free, the edition you install yourself, needs VMware or a dedicated computer; this course uses VirtualBox only, so it uses the sandbox instead.

## Set it up

1. Sign in at developer.cisco.com/sandbox with your Cisco.com account, find Cisco Modeling Labs (CML) in the catalog, and reserve it.

2. When it is ready, open **Reservations**, then **Open sandbox**. Its access details list the VPN endpoint (a host name and port, such as `devnetsandbox-usw1-reservation.cisco.com:20207`), your VPN username and password, and the device logins. The same details arrive by email.

3. Follow Lesson 4.5 Try it Part 7. It connects with `sudo openconnect VPN_ENDPOINT --user VPN_USERNAME --no-dtls` in WSL and leaves that terminal open. `--no-dtls` avoids a tunnel that comes up but carries no traffic.

4. Work in WSL: the VPN runs inside WSL2, so Windows programs on the same PC can't reach the sandbox through it.

## Verify before starting

OpenConnect prints a line beginning "Configured as" with your VPN address, and in a second WSL terminal `telnet 10.10.20.171` shows "User Access Verification".

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
