# kind / local Kubernetes — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://kind.sigs.k8s.io/docs/user/quick-start/) · [Official instructions](https://kind.sigs.k8s.io/docs/user/quick-start/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use a dedicated Linux lab environment with a supported container runtime. Follow the quickstart for kind and kubectl; allow enough memory for both the guest and cluster.

2. Create a cluster named northstar using kind create cluster --name northstar. Check kubectl config current-context before issuing commands.

3. Run kubectl get nodes and wait for Ready. Create a namespace lab and deploy only the course test workload there.

4. Expose test services using a localhost port-forward, not a public load balancer. Basic kind networking does not automatically enforce NetworkPolicy; policy tests need a compatible enforcing CNI.

5. Export manifests/evidence, then remove only the northstar cluster with kind delete cluster --name northstar.

## Verify before starting

The intended context is kind-northstar and its node reports Ready; the lab workload responds through the intended port-forward.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
