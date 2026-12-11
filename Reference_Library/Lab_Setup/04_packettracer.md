# Cisco Packet Tracer — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free account/course download. Packet Tracer simulates devices; it does not replace the real VM network.

[Official download/resource route](https://www.netacad.com/learning-collections/cisco-packet-tracer) · [Official instructions](https://www.netacad.com/learning-collections/cisco-packet-tracer)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

No lesson needs this tool, so the course hasn't checked its installer screen by screen. If you install it anyway, follow the official instructions linked above, and don't let it change Npcap or another capture driver you already installed for Wireshark.

## Set it up

1. Create a free Cisco Networking Academy account and enroll in Getting Started with Cisco Packet Tracer.

2. Use the course download/resource link for the Windows installer. Install and sign in to Packet Tracer with that account.

3. Create a blank topology, place two PCs and a 2960 switch, and connect PC FastEthernet0 ports to switch FastEthernet ports using copper straight-through cables.

4. Open each PC > Desktop > IP Configuration. Assign 192.0.2.10 and 192.0.2.20 with mask 255.255.255.0. Leave the gateway empty for this single-subnet test.

5. From PC0 > Desktop > Command Prompt, ping 192.0.2.20. Switch to Simulation mode to inspect ARP/ICMP. Save the topology as a .pkt file.

## Verify before starting

The two simulated PCs can ping. Save and reopen the .pkt file successfully.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
