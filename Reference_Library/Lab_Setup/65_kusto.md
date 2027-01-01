# Kusto emulator: setup and verification

**Where it runs:** a Podman container in your WSL2 Ubuntu 24.04 terminal, as your ordinary user, published only on `127.0.0.1:8080`. You send it queries from the same terminal with `curl`.

**Access and cost:** Free, with no Azure account, subscription or card. The Kusto emulator is Microsoft's own Azure Data Explorer query engine in a Linux container, offered free under the Microsoft Software License Terms for the Azure Data Explorer Emulator, which you accept by starting it with `ACCEPT_EULA=Y`. Those terms are not an open-source license: they allow use on your own devices, but not in a live operating environment, not for commercial, non-profit or revenue-generating work, and not to redistribute the image. Microsoft provides it as is, without support. It needs an Intel or AMD processor with SSE4.2 and AVX2 (ARM isn't supported; there, Microsoft's [free Kusto cluster](https://learn.microsoft.com/azure/data-explorer/start-for-free) runs KQL in your browser with a Microsoft account, without an Azure subscription or a card, for one year; not tried here) and at least 2 GB of RAM, 4 GB recommended. The image is about 3.5 GB on disk. Once downloaded it works without the internet.

**Where the course uses it:** [Alert triage and the SOC workflow](../../Lessons/14_Logging_SIEM_and_security_operations/14-04_alert-triage.md), Try it Part 9, loads the lesson's alert queue into it and asks three questions in Kusto Query Language (KQL), then the same three in Splunk's SPL, and compares the answers. [Scoping and building a timeline](../../Lessons/16_Incident_response/16-02_incident-scoping.md), Try it Part 8, loads an incident's proxy, sign-in and portal logs and runs two scoping pivots in KQL, converting the portal's local times to UTC as it searches. [Windows and application artifacts](../../Lessons/17_Digital_forensics/17-04_windows-artifacts.md), Try it Part 6, searches a host's exported event log lines in KQL to test a scheduled task's claims. [Exceptions, retesting and closure](../../Lessons/18_Vulnerability_management/18-05_remediation-closure.md), Try it Part 9, expands nested retest records in KQL to decide which findings can close. [Hypothesis-driven hunting](../../Lessons/19_Threat_intelligence_and_hunting/19-03_threat-hunting.md), Try it Part 7, runs a threat hunt and its coverage check in KQL.

[Official download/resource route](https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-overview) · [Official instructions](https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-install)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer: Podman downloads the image the first time you start it. Microsoft's page names the `latest` and `stable` tags for the Linux container; the course uses `latest`, which Microsoft rebuilds often, so your build number will be newer than the course's. The course ran the image pulled on December 18, 2026 (`.show version` printed build 1.0.9848.8634) in rootless Podman 4.9.3 on Ubuntu 24.04.5. The course doesn't use the Windows container or Kusto.Explorer.

## Set it up

1. Install Podman first, as the PC & lab setup page "Podman" shows.

2. Make the folder the emulator will read, then start it. `-m 4g` caps its memory at 4 GB, `-p 127.0.0.1:8080:8080` publishes its port on this computer only, and `:ro` shares the folder read-only:

```bash
# Make the folder the emulator reads
mkdir -p ~/siemlab/data
# Start the emulator; ACCEPT_EULA=Y accepts Microsoft's license terms for it
podman run -d --name kusto -e ACCEPT_EULA=Y -m 4g -p 127.0.0.1:8080:8080 -v ~/siemlab/data:/kustodata/lab:ro -t mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
```

3. Lesson 14.4 Try it Part 9 writes the small `kql.sh` helper the course uses to send queries, and loads the data.

## Verify before starting

About a minute after it starts, this command returns the engine's version as JSON, with `"BuildVersion"` in it:

```bash
# Ask the emulator for its version through its management endpoint
curl -s -X POST -H 'Content-Type: application/json' -d '{"csl":".show version"}' http://127.0.0.1:8080/v1/rest/mgmt
```

## If the check does not pass

If `curl` prints nothing, wait another minute: the first start is slow. `podman logs kusto` shows what the engine is doing, and `podman ps -a` shows whether the container stopped. A container that stops by itself usually ran out of memory or found a processor without AVX2. `address already in use` means another program holds port 8080: `ss -ltnp` names it (Lesson 10.5's Keycloak uses the same port, so stop that container first). Record the exact error and version. Don't publish the port on `0.0.0.0`: the emulator has no authentication.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop the emulator with `podman stop -t 30 kusto` and start it again with `podman start kusto`. A `volatile` database lives in memory and is gone after a stop, so reload the data after a restart. `podman rm kusto` removes the container, and `podman rmi mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest` frees the image's disk space.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
