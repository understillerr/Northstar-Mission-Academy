# Sigma — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://sigmahq.io/docs/guide/about) · [Official instructions](https://sigmahq.io/docs/guide/about)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Read the rule format and choose one log source you actually collect in the lab.

2. Create a small YAML rule with title, id, status, logsource, detection and level. Use a harmless event that you can reproduce.

3. Review field names against your actual event schema. Install a compatible Sigma CLI/backend only if converting to a supported query target.

4. Test a matching event and a non-matching event. Wazuh does not automatically execute arbitrary Sigma YAML; write or translate platform-specific logic explicitly.

## Verify before starting

Your documented test distinguishes the positive and negative samples; the target query/rule uses the actual available fields.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
