# Cisco Packet Tracer — setup and verification

**Where it runs:** Windows host

**Access and cost:** Free. Cisco Networking Academy hands out the download through its free, self-paced course Getting Started with Cisco Packet Tracer (about 2 hours), so you need a free Networking Academy account, and Packet Tracer asks you to sign in with it when it opens. Packet Tracer simulates devices; it does not replace the real VM network.

**Where the course uses it:** [Local networks and switching](../../Lessons/04_How_data_moves/04-03_switching.md), Try it Part 10, builds two VLANs on a simulated Cisco 2960 switch with four PCs and shows that PCs on one subnet can't reach each other across VLANs.

[Official download/resource route](https://www.netacad.com/learning-collections/cisco-packet-tracer) · [Official instructions](https://www.netacad.com/learning-collections/cisco-packet-tracer)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

Lesson 4.3 Part 10 uses it. The course ran it with Packet Tracer 8.2.2 on Windows in December 2026.

- **Where to get it.** Only from Cisco Networking Academy: the Cisco Packet Tracer page says to enroll in Getting Started with Cisco Packet Tracer to download the latest version. Don't take installers from other sites.
- **First start.** Packet Tracer opens a sign-in window: sign in with your Networking Academy account.

## Set it up

1. Create a free Cisco Networking Academy account and enroll in Getting Started with Cisco Packet Tracer.

2. Download the Windows installer from the course, install it, and sign in to Packet Tracer with that account.

3. Follow Lesson 4.3 Try it Part 10: a 2960 switch, four PCs on copper straight-through cables, addresses 192.168.10.11 to .14, then two VLANs.

## Verify before starting

Place a 2960 switch and two PCs, connect them, give the PCs 192.168.10.11 and 192.168.10.12 with mask 255.255.255.0, and ping one from the other's Command Prompt. Four replies mean Packet Tracer works.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
