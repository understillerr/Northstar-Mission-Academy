# Wireshark — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://www.wireshark.org/download.html) · [Official instructions](https://www.wireshark.org/docs/wsug_html_chunked/ChapterIntroduction.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Install Wireshark for Windows from the project site. The installer may offer Npcap for live capture; review its terms. Opening provided captures does not require live capture.

2. Use a lab adapter or a capture you produced inside your lab. Avoid capturing unrelated home/work traffic.

3. Start a capture, generate one lab ping or HTTP request, stop capturing and apply the display filter icmp or http.

4. Select a packet and expand Ethernet/IP/transport details. Save as .pcapng and attach it to the mission evidence panel.

## Verify before starting

Open the saved capture again and identify source, destination and protocol for the generated traffic.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
