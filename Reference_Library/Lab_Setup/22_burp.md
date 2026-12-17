# Burp Suite Community — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Community Edition is free; Professional features are paid.

[Official download/resource route](https://portswigger.net/burp/communitydownload) · [Official instructions](https://portswigger.net/burp/communitydownload)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

No exercise anywhere in the course runs Burp Suite itself yet (Lesson 21.2 does the same capture, intercept, repeat and compare steps with mitmproxy), so the course hasn't checked its installer screen by screen. If you install it anyway, follow the official instructions linked above, and don't let it change Npcap or another capture driver you already installed for Wireshark.

## Set it up

1. Download the Community Edition, install it and create a temporary project.

2. Use its built-in browser for an authorized Web Security Academy or local lab.

3. Send one captured request to Repeater, change a harmless value and compare the response.

4. Use the free manual tools; do not depend on the Professional automated scanner for required course work.

## Verify before starting

You can reproduce a lab request in Repeater and explain the response change.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
