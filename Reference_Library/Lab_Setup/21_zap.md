# ZAP — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://www.zaproxy.org/download/) · [Official instructions](https://www.zaproxy.org/getting-started/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

No exercise anywhere in the course runs ZAP itself yet (Lesson 21.2 does the same capture, intercept, repeat and compare steps with mitmproxy), so the course hasn't checked its installer screen by screen. If you install it anyway, follow the official instructions linked above, and don't let it change Npcap or another capture driver you already installed for Wireshark.

## Set it up

1. Install ZAP and use its bundled/documented Java requirements. Run web testing against your local vulnerable lab application only.

2. Use ZAP’s launched browser for the lab, so its proxy configuration is separate from your daily browser.

3. Browse the lab manually and inspect captured requests. Set a context limited to that single lab origin before considering any active scan.

4. Begin with passive findings. For active checks use only the deliberately vulnerable local target and the project Quick Start instructions.

5. Export findings, distinguish confirmed issues from scanner suggestions, and close the lab browser/session.

## Verify before starting

A request to the lab appears in history with readable headers and response; unrelated browsing is outside scope.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
