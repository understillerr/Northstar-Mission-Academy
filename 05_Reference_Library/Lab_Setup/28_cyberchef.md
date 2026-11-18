# CyberChef — setup and verification

**Where it runs:** browser / official learning service

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://gchq.github.io/CyberChef/) · [Official instructions](https://gchq.github.io/CyberChef/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Open the official GCHQ-hosted application or download the project for offline use.

2. Use fictional text only. Apply To Base64, then From Base64, and compare the original and recovered value.

3. Calculate a SHA-256 digest of a test value; change one character and compare the digest.

4. Export/share the recipe without embedding sensitive input. Explain that encoding is not encryption.

## Verify before starting

A round trip restores the original text and the changed input has a different digest.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
