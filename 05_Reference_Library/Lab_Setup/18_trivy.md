# Trivy — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://trivy.dev/) · [Official instructions](https://www.trivy.dev/docs/latest/getting-started/installation/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Install the current Trivy binary/package using the official documentation in your Linux lab VM.

2. Run trivy --version and allow the initial vulnerability database download while the lab has internet access.

3. Scan a disposable local repository with trivy fs --format json --output trivy-results.json . from that project directory.

4. Triage one finding: identify package/configuration, evidence, affected version and proposed fix. Re-scan after changing it.

5. Record database freshness and tool version. A scanner result is evidence to investigate, not proof that every issue is exploitable or that an empty result guarantees safety.

## Verify before starting

A JSON report is produced and you can explain one before/after finding.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
