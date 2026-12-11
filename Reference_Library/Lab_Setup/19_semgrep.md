# Semgrep Community Edition — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Community Edition/local scanning is free; commercial platform capabilities are separate.

[Official download/resource route](https://semgrep.dev/products/community-edition/) · [Official instructions](https://docs.semgrep.dev/getting-started/quickstart)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use a Linux lab VM and an isolated Python environment; follow the official local/Community Edition installation route.

2. Create a small local rule rather than enabling paid managed scanning. Put it beside a deliberately unsafe toy Python function.

3. Run semgrep scan --config rule.yml demo.py and inspect the reported line.

4. Fix the toy function, repeat the scan and explain what the rule can and cannot detect. Do not treat a successful scan as an application security certification.

## Verify before starting

Your local rule finds the unsafe toy pattern and stops matching after the reviewed fix.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
