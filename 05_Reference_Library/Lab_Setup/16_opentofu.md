# OpenTofu — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** OpenTofu is free; resources created in cloud accounts may cost money.

[Official download/resource route](https://opentofu.org/docs/intro/install/) · [Official instructions](https://opentofu.org/docs/intro/install/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Install OpenTofu inside a lab Linux VM or on Windows using the official instructions. Record tofu version.

2. Start with a disposable project using only a local-file resource. Inspect provider source/version before tofu init downloads it.

3. Run tofu fmt, tofu validate and tofu plan. Confirm that the plan describes only the intended local test file.

4. Apply only after reviewing the plan. Change one value, review the new plan, then destroy only this disposable local project.

5. Keep state files private: real infrastructure state can contain sensitive data. Cloud-provider exercises require a separate billing-aware setup.

## Verify before starting

You can explain the plan, create the local test file and remove it using the matching project state.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
