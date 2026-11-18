# garak — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Open-source scanner. Hosted model APIs and some model licenses have separate conditions.

[Official download/resource route](https://garak.ai/) · [Official instructions](https://garak.ai/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use a Linux lab VM and isolated Python environment; follow the official getting-started instructions.

2. Select a documented test/blank generator for the first run, or a local model you are licensed to run. A test generator validates the tool pipeline, not AI security.

3. List supported probes/generators using the current help. Choose one small, documented probe and set a bounded run.

4. For a real exercise target only your own lab model/application. Record model/version, probe, expectations and observed results.

5. Do not configure paid API credentials for the no-cost route. API use and local hardware needs are separate from the free scanner.

## Verify before starting

A report is generated and you can distinguish a synthetic pipeline check from testing a real model.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
