# Lesson 23.1: The shared responsibility model

Module 23: Cloud security · about 75 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On June 17, 2022, a federal jury in Seattle convicted a former tech worker of wire fraud and computer intrusion. According to the U.S. Department of Justice, she built a tool that scanned Amazon Web Services customer accounts for misconfigurations, used what she found to get in, and downloaded data from more than 30 organizations. One of them was Capital One, where the intrusion affected more than 100 million U.S. customers. Two years earlier, on August 6, 2020, the Office of the Comptroller of the Currency (OCC) fined Capital One $80 million. The regulator said the bank had failed to set up effective risk assessment before it moved significant IT operations to the public cloud, and had not fixed those weaknesses in time.

Notice whose controls failed. The regulator's findings were about the customer's risk assessment and the customer's controls in its own cloud environment, not about the provider's data centers. The public record also names the technical route. The Department of Justice's case page says the intrusion occurred through a misconfigured web application firewall, and reporting on the prosecution describes a server-side request forgery (SSRF, from [CSRF and SSRF](../21_Web_and_API_security/21-05_csrf-and-ssrf.md) (Lesson 21.5)) through that firewall to the EC2 instance metadata service, a local address on each AWS virtual machine that hands out temporary credentials for the machine's role. AWS added IMDSv2, a session-based version of that service built to resist such requests, in November 2019. The pattern is clear and common: moving to a cloud provider hands some security work to the provider and leaves the rest with you. If nobody on your side knows exactly which parts are still yours, those parts go unowned.

Northstar is about to face the same question. After the Module 22 test, Pat Walsh (`pwalsh`) wants the portal stack moved to a cloud provider, and she has asked for a design review first. This module is that review. It starts with the most basic question in it: for each part of the system, who is responsible?

## Before you start

- Recall risk and ownership from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1) and [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- Recall failure domains and graceful degradation from [Availability and graceful degradation](../13_Security_architecture_and_resilience/13-04_availability.md) (Lesson 13.4).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and its standard library. Nothing needs root or extra packages. The captured outputs were confirmed on Ubuntu 24.04.5 LTS under WSL2 with Python 3.12.3 on November 13, 2026, after a first run on Kali Rolling with Python 3.13.12. This lesson uses no other tools.

Everything here is made up and labeled. No cloud account is used, no provider is contacted, and the account IDs are the example IDs from AWS documentation. The scenario runs December 7 to 11, 2026 (UTC). Pat owns scope and risk decisions, Jordan Lee (`jlee`) reviews, Joe Doe (`jdoe`) operates the services and Dana (`dana`) owns the research data.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain what a cloud provider is and is not responsible for under IaaS, PaaS and SaaS.
- Build a responsibility matrix and find layers that nobody on your side owns.
- Describe how accounts, regions and availability zones form failure domains.
- Predict which components a zone or region failure takes down, and what a multi-zone design changes.

## Service models and responsibility

### The problem

Northstar's draft migration plan has three components. The portal web server moves to a rented virtual machine. The research database moves to a managed database service. Staff email moves to a hosted email product. The plan names owners for some tasks, and Joe says the rest is "handled by the cloud." That phrase is the risk. Some of it is handled by the provider. Some of it is not, and the plan does not say which is which.

### Security of the cloud and security in the cloud

A cloud provider, such as Amazon Web Services (AWS), Microsoft Azure or Google Cloud, runs large data centers and rents computing, storage and networking from them to many customers at once. You set things up on demand through the provider's website or API, pay for what you use and never touch the hardware. Renting this way from a provider that serves the general public is what the OCC called the public cloud.

The **shared responsibility model** is the division of security and operational duties between a cloud provider and its customer. AWS describes it as two halves. AWS is responsible for security "of" the cloud: the hardware, software, networking and facilities that run its services. The customer is responsible for security "in" the cloud: what it builds, configures and stores there. Microsoft's version makes the same split and adds a matrix of who owns what under each service model. Google Cloud calls its version shared responsibility and shared fate: your share still shrinks from IaaS to PaaS to SaaS, and shared fate is Google's name for how provider and customer work together to keep improving the customer's security.

The key detail is that the line moves. It depends on what kind of service you buy. The more of the stack you control, the more of it you must secure.

### Three service models

**Infrastructure as a service (IaaS)** rents you basic computing resources, such as virtual machines, storage and networks. The provider runs the physical hosts and the virtualization layer (the hypervisor). You run everything from the guest operating system up: patching it, installing and updating the runtime (the language or platform software the application runs on, such as a Python interpreter or a database engine) and the application, setting network rules, managing accounts, and protecting data. A rented virtual machine is still your server to patch.

**Platform as a service (PaaS)** gives you a managed platform, such as a managed database or application runtime. The provider also patches the operating system and the platform software. Microsoft's matrix marks the application and the network controls as shared: the provider supplies the controls, but you decide how they are set. Configuration, identities and data stay with you.

**Software as a service (SaaS)** gives you a finished application, such as hosted email. The provider runs nearly the whole stack. You still own your data, the identities that can sign in, and the product's configuration, such as sharing settings and forwarding rules.

Microsoft states the part that never moves plainly: whatever the deployment, including your own data center, the customer always keeps responsibility for its data, the endpoints (laptops, phones and other devices) that access the service, its user accounts, and access management (who can do what, including MFA). Microsoft's matrix also marks configurations and settings as the customer's in every model. A provider cannot know whether your research data should be public. It can only do what your settings tell it.

### Shared does not mean someone else's

"Shared" is the most misread word in the model. A shared layer means both sides have work to do. For a managed database, the provider builds the network filtering feature; you decide which addresses it allows. If you treat "shared" as "provider," you have created a gap. The matrix in the worked example prints shared layers as `owner + provider` and flags a shared layer with no named owner as a gap, the same as a customer-only layer.

The model also does not move legal or business accountability. Northstar is still the organization its researchers and regulators will hold responsible for a leak. The provider's duties are defined by its service terms and documentation, which change. Read the current documentation for the specific service you use; the general model is a starting point, not a contract.

The picture shows the layer split that models.json encodes for each service model, before any owner is named.

![The layer split in models.json, adapted from Microsoft's shared responsibility matrix, for four service models. On-premises: the customer owns all nine layers. IaaS: the provider owns physical and host; the customer owns guest-os, runtime, application, network-controls, identities, configuration and data. PaaS: the provider owns physical, host, guest-os and runtime; application and network-controls are shared; identities, configuration and data stay with the customer. SaaS: the provider also owns network-controls; application is shared; identities, configuration and data stay with the customer. Every customer or shared layer needs a named owner, or responsibility.py reports it as a gap](assets/23-01-split.svg)

> **Case from 2025: the provider's stopgap is not your patch.** CVE-2025-55182 is an unauthenticated remote code execution flaw in React Server Components, scored CVSS 10.0. When the React team fixed it on December 3, 2025, the team said it had worked with a number of hosting providers on temporary mitigations, and told developers not to rely on them and to update immediately. That is the shared layer in practice. The hosting platform can filter requests in front of your application, but the vulnerable package sits in your application's dependencies, a layer you own. CISA added the CVE to its Known Exploited Vulnerabilities catalog two days after publication, and its entry asks owners of internet-facing instances to check them for signs of compromise after mitigating. Who does that check is a row in your responsibility matrix too.

### Worked example: find the unowned layers

The block writes two files. `models.json` encodes which layers the provider owns, which are shared and which are left to the customer, for on-premises, IaaS, PaaS and SaaS. The layer split is adapted from Microsoft's matrix and simplified for teaching. `plan.json` is Northstar's draft: each component, its service model and the people named for each layer. `responsibility.py` prints the matrix and lists every customer or shared layer with no named owner.

Every lab block in this module has the same wrapper. The outer `( ... )` runs the commands in a subshell, so `cd` and any error stay inside it and your terminal stays open. `set -eu` turns on errexit and nounset from [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2): the block stops at the first failing command or unset variable. `cat > file <<'EOF'` starts a here-document: the shell writes every line up to the closing `EOF` into the file, and the quotes around the first `EOF` stop the shell from changing anything inside. In the second block, `python3 -` reads a Python program the same way.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folder ~/m23lab/shared if it is not there yet, then work in it
mkdir -p ~/m23lab/shared && cd ~/m23lab/shared
# Write models.json: which layers the provider owns, and which are shared, in each service model
cat > models.json <<'EOF'
{"_note": "Layer split adapted from Microsoft's shared responsibility matrix. Teaching data, not a contract.",
 "layers": ["physical", "host", "guest-os", "runtime", "application",
            "network-controls", "identities", "configuration", "data"],
 "models": {
  "on-prem": {"provider": [], "shared": []},
  "iaas": {"provider": ["physical", "host"], "shared": []},
  "paas": {"provider": ["physical", "host", "guest-os", "runtime"],
           "shared": ["application", "network-controls"]},
  "saas": {"provider": ["physical", "host", "guest-os", "runtime", "network-controls"],
           "shared": ["application"]}}}
EOF
# Write plan.json: the example migration plan, each component's service model and its named owners
cat > plan.json <<'EOF'
{"_note": "EXAMPLE Northstar migration plan, December 2026. Made-up owners.",
 "components": {
  "portal-web": {"model": "iaas",
    "owners": {"application": "jlee", "network-controls": "jdoe",
               "identities": "pwalsh", "configuration": "jdoe", "data": "dana"}},
  "research-db": {"model": "paas",
    "owners": {"application": "jlee", "network-controls": "jdoe",
               "identities": "pwalsh", "data": "dana"}},
  "staff-mail": {"model": "saas",
    "owners": {"application": "pwalsh", "identities": "pwalsh",
               "configuration": "pwalsh", "data": "dana"}}}}
EOF
# Write responsibility.py: prints who owns each layer of each component and flags customer layers with no named owner
cat > responsibility.py <<'EOF'
"""Who owns each layer of each component? Flags customer layers with no named owner."""
import json, sys
models = json.load(open('models.json'))
plan = json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'plan.json'))
def duty(model, layer):
    m = models['models'][model]
    if layer in m['provider']: return 'provider'
    if layer in m['shared']: return 'shared'
    return 'customer'
gaps = []
for name, comp in plan['components'].items():
    print('%s (%s)' % (name, comp['model'].upper()))
    for layer in models['layers']:
        d = duty(comp['model'], layer)
        if d == 'provider':
            who = 'provider'
        else:
            owner = comp['owners'].get(layer)
            who = (owner or 'GAP') + (' + provider' if d == 'shared' else '')
            if not owner: gaps.append('%s: %s (%s duty, no named owner)' % (name, layer, d))
        print('  %-17s %s' % (layer, who))
print('Unowned customer or shared layers: %d' % len(gaps))
for g in gaps: print('  GAP ' + g)
EOF
# Run it on plan.json (the default when no file is given)
python3 responsibility.py
)
```
```text
portal-web (IAAS)
  physical          provider
  host              provider
  guest-os          GAP
  runtime           GAP
  application       jlee
  network-controls  jdoe
  identities        pwalsh
  configuration     jdoe
  data              dana
research-db (PAAS)
  physical          provider
  host              provider
  guest-os          provider
  runtime           provider
  application       jlee + provider
  network-controls  jdoe + provider
  identities        pwalsh
  configuration     GAP
  data              dana
staff-mail (SAAS)
  physical          provider
  host              provider
  guest-os          provider
  runtime           provider
  application       pwalsh + provider
  network-controls  provider
  identities        pwalsh
  configuration     pwalsh
  data              dana
Unowned customer or shared layers: 3
  GAP portal-web: guest-os (customer duty, no named owner)
  GAP portal-web: runtime (customer duty, no named owner)
  GAP research-db: configuration (customer duty, no named owner)
```

Three gaps appear. Two are on portal-web: under IaaS, the guest operating system and runtime are Northstar's, and the plan names nobody to patch them. That is exactly what "handled by the cloud" was hiding. The third is research-db's configuration. The provider patches the database engine, but settings such as public access, backup retention and encryption options are still Northstar's to choose, and nobody is named. staff-mail has no gaps: Pat owns its configuration and identities and Dana owns its data.

Changing the service model changes the work. The next block copies the plan, moves portal-web to a managed platform and names `jdoe` for the database configuration.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/shared
# Copy plan.json to plan-paas.json with portal-web moved to PaaS and an owner added for research-db's configuration
python3 - <<'EOF'
import json
plan = json.load(open('plan.json'))
plan['components']['portal-web']['model'] = 'paas'
plan['components']['research-db']['owners']['configuration'] = 'jdoe'
json.dump(plan, open('plan-paas.json', 'w'), indent=1)
EOF
# Run the owner check on the changed plan and save the report to paas.txt
python3 responsibility.py plan-paas.json > paas.txt
# Show the first 10 lines of the report (portal-web's layers)
head -10 paas.txt
# Show the last line (the count of unowned layers)
tail -1 paas.txt
)
```
```text
portal-web (PAAS)
  physical          provider
  host              provider
  guest-os          provider
  runtime           provider
  application       jlee + provider
  network-controls  jdoe + provider
  identities        pwalsh
  configuration     jdoe
  data              dana
Unowned customer or shared layers: 0
```

Under PaaS the provider now owns portal-web's guest OS and runtime, so those gaps disappear. The application and network controls become shared, and the owners already named for them still apply. The last line shows zero gaps across the whole plan. That is the honest benefit of a more managed service: fewer layers to run. The cost is less control, and you still have to set the shared and customer layers correctly. The matrix only proves that someone is named, not that they do the work well.

### Check your understanding

1. Explain to a colleague why, in the first run, portal-web's guest-os layer showed `GAP` while research-db's didn't.
2. Joe sees `jdoe + provider` on a shared layer and assumes the provider has it covered. Explain what it means for them.
3. A manager thinks moving to the cloud hands every security duty to Microsoft. Explain the four responsibilities Microsoft says the customer always keeps.

## Hierarchy and failure domains

### The problem

Joe's plan puts every component in one place. If that place fails, how much of the portal goes with it? Answering that needs a map of how a cloud provider organizes its infrastructure and your resources, and of which boundaries contain a failure.

### How resources are organized

Cloud providers group your resources in a hierarchy. In AWS, an account is the container that holds your resources, receives the bill and has its own users and permissions; an organization groups many accounts under central control. In Azure, management groups contain subscriptions (Azure's billing and access container, close to an AWS account), which contain resource groups (folders for related resources) and then resources. These layers are administrative boundaries. Permissions, billing and policies attach at a level and can apply to everything below it. Northstar's example uses two AWS accounts so that the portal and the research data are administered separately.

Physical location is a second hierarchy. A **region** is a separate geographic area where a provider runs a set of data centers, such as AWS's `us-west-2`. Most resources live in one region. An **availability zone** is a separately powered and networked location inside a region. AWS describes each one as one or more discrete data centers with independent, redundant power, networking and connectivity, placed far enough apart to avoid correlated failures and close enough for fast replication.

One trap is that a zone name does not always mean the same place in every account. AWS originally mapped physical zones to names like `us-east-1a` independently for each account, so your `us-east-1a` may not be the same location as another account's. AWS's current guide says regions introduced after November 2012 use one uniform mapping, but nine older regions, including US East (N. Virginia) and US West (Oregon), still map names per account for accounts created before November 2025. Zone IDs such as `use1-az1` are the same physical location in every account. When two accounts must agree on placement, as Northstar's two accounts must, use zone IDs. The example does.

### Failure domains in the cloud

A failure domain is the set of things that fail together when one part fails. [Availability and graceful degradation](../13_Security_architecture_and_resilience/13-04_availability.md) (Lesson 13.4) introduced the idea for on-premises systems. In the cloud, the main physical failure domains are the zone and the region. AWS's fault isolation whitepaper describes zones, regions and partitions (groups of regions kept isolated from each other, such as the standard commercial regions and the AWS GovCloud regions) as boundaries that keep the impact of a failure predictable.

The design consequence is simple to state and costs money to do. A component placed in one zone goes down with that zone. A component with copies in two zones can survive one zone failing, if the application and data are built to fail over (switch to the surviving copy without losing data). A component confined to one region goes down with the region, however many zones it uses. Each step up in protection usually costs more and adds complexity, so the right level is a business decision. Pat decides how much outage the portal can tolerate, using the recovery targets from [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5).

Administrative boundaries are failure domains too. A bad permission change at the organization level can affect every account below it. Keeping research data in its own account means a mistake in the portal account's permissions does not automatically reach it. You will use this idea again in [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3).

### Worked example: compare two placements

`hierarchy.json` describes the two accounts and two designs. In the single-zone design, both components live only in zone `usw2-az1`. In the multi-zone design, each has a copy in `usw2-az1` and `usw2-az2`. `failure.py` takes a design and a failure and reports each component as down, degraded or unaffected.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/shared
# Write hierarchy.json: the example accounts and two designs, each component placed in a region and zones
cat > hierarchy.json <<'EOF'
{"_note": "EXAMPLE only. Account IDs are AWS documentation examples. AZ IDs, not names.",
 "organization": "northstar-org-EXAMPLE",
 "accounts": {"111122223333": "portal-prod", "123456789012": "research"},
 "designs": {
  "single-zone": [
    {"component": "portal-web", "account": "111122223333", "region": "us-west-2", "zones": ["usw2-az1"]},
    {"component": "research-db", "account": "123456789012", "region": "us-west-2", "zones": ["usw2-az1"]}],
  "multi-zone": [
    {"component": "portal-web", "account": "111122223333", "region": "us-west-2", "zones": ["usw2-az1", "usw2-az2"]},
    {"component": "research-db", "account": "123456789012", "region": "us-west-2", "zones": ["usw2-az1", "usw2-az2"]}]}}
EOF
# Write failure.py: says which components lose every copy when one zone or one region fails
cat > failure.py <<'EOF'
"""Which components lose all copies when one zone or one region fails?"""
import json, sys
h = json.load(open('hierarchy.json'))
design, kind, target = sys.argv[1:4]
print('design %s, failed %s %s' % (design, kind, target))
for c in h['designs'][design]:
    if kind == 'region':
        left = [] if c['region'] == target else c['zones']
    else:
        left = [z for z in c['zones'] if z != target]
    if not left: state = 'DOWN'
    elif len(left) < len(c['zones']): state = 'DEGRADED (%s left)' % ', '.join(left)
    else: state = 'unaffected'
    print('  %-12s account %s (%s): %s' % (c['component'], c['account'],
          h['accounts'][c['account']], state))
EOF
# Single-zone design, zone usw2-az1 fails
python3 failure.py single-zone zone usw2-az1
# Multi-zone design, the same zone fails
python3 failure.py multi-zone zone usw2-az1
# Multi-zone design, the whole region us-west-2 fails
python3 failure.py multi-zone region us-west-2
)
```
```text
design single-zone, failed zone usw2-az1
  portal-web   account 111122223333 (portal-prod): DOWN
  research-db  account 123456789012 (research): DOWN
design multi-zone, failed zone usw2-az1
  portal-web   account 111122223333 (portal-prod): DEGRADED (usw2-az2 left)
  research-db  account 123456789012 (research): DEGRADED (usw2-az2 left)
design multi-zone, failed region us-west-2
  portal-web   account 111122223333 (portal-prod): DOWN
  research-db  account 123456789012 (research): DOWN
```

In the single-zone design, losing `usw2-az1` takes both components down. In the multi-zone design, the same failure leaves each component degraded, with `usw2-az2` still running. The third run shows the limit: a regional failure takes both components down even in the multi-zone design. Surviving that would need a second region, which the plan does not include.

The model is deliberately small. It treats any surviving copy as service, which assumes failover works, data is replicated and the surviving zone has enough capacity. Real designs must test each of those assumptions. It also ignores dependencies: if the web tier survives but its only database is down, the portal is still down for users.

### Check your understanding

4. A manager believes the multi-zone design survives any outage. Explain why it still goes down in a regional failure.
5. Two teams agree to place resources in "us-east-1a" in their own accounts. Explain why they should agree on zone IDs instead.
6. Explain to a colleague one assumption behind the `DEGRADED` result that the model doesn't test.

## Common mistakes

**Reading "shared" as "the provider's job."** A shared layer has customer work in it. Name an owner for every shared layer.

**Assuming a rented VM is patched for you.** Under IaaS the guest operating system and everything above it are yours.

**Treating the model as a contract.** The general model is a guide. The duties for a specific service are in that service's current documentation and terms.

**Calling two zones "highly available" without testing failover.** A second copy that cannot take over, or that has stale data, does not keep the service up.

**Comparing zone names across accounts.** Use zone IDs when placement must match between accounts.

## Try it

This exercise takes about 25 minutes. Run every part in `~/m23lab/shared`, the folder the worked examples made, after both worked examples. Parts 1 to 4 reuse `models.json`, `plan.json`, `responsibility.py`, `hierarchy.json` and `failure.py`. If any of them is missing or you changed one, rerun the worked examples' blocks in order: each one rewrites its own files. Every part is safe to run twice, because each block overwrites its own output file and never appends. Nothing here needs sudo or the network.

**Part 1: Read one component from the matrix**

Purpose: read the matrix for one component and tell a shared layer with an owner from a layer with no owner.

Do: run the block. `grep -A9 '^research-db'` prints the line that starts with `research-db` and the nine layer lines after it; the second `grep -E` keeps only the header and the two layers you need. Then answer: who configures research-db's network controls, and who configures its other settings?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/shared
# Run the owner check; grep -A9 keeps research-db's line and the 9 after it, the second grep keeps three of them
python3 responsibility.py | grep -A9 '^research-db' | grep -E 'research-db|network-controls|configuration'
)
```
```text
research-db (PAAS)
  network-controls  jdoe + provider
  configuration     GAP
```

Expected: three lines: the `research-db (PAAS)` header, `network-controls  jdoe + provider` and `configuration     GAP`.

If it differs: `No such file or directory` means you are in the wrong folder or the worked examples have not run; rerun them. If `configuration` shows a name, `plan.json` was changed; rerun the first block of the first worked example to rewrite it.

**Part 2: Add a SaaS system and find its gap**

Purpose: see that buying a finished SaaS product still leaves customer layers that need an owner.

Do: Pat wants to add a SaaS ticketing system. The block copies `plan.json` to `plan-ticketing.json`, adds `ticketing` with owners for application, identities and configuration only, and reruns the gap check on the copy. `grep -E '^(Unowned|  GAP)'` keeps the count line and the gap lines. What gap appears, and who should fill it?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/shared
# Copy plan.json to plan-ticketing.json with a SaaS ticketing component added (no data owner named)
python3 - <<'EOF'
import json
plan = json.load(open('plan.json'))
plan['components']['ticketing'] = {"model": "saas",
    "owners": {"application": "jdoe", "identities": "pwalsh", "configuration": "jdoe"}}
json.dump(plan, open('plan-ticketing.json', 'w'), indent=1)
EOF
# Run the owner check on that plan and show only the unowned count and the GAP lines
python3 responsibility.py plan-ticketing.json | grep -E '^(Unowned|  GAP)'
)
```
```text
Unowned customer or shared layers: 4
  GAP portal-web: guest-os (customer duty, no named owner)
  GAP portal-web: runtime (customer duty, no named owner)
  GAP research-db: configuration (customer duty, no named owner)
  GAP ticketing: data (customer duty, no named owner)
```

Expected: a count of 4: the three gaps from the worked example and `GAP ticketing: data (customer duty, no named owner)`.

If it differs: a different count means `plan.json` was changed; rerun the first block of the first worked example, then this block. The original `plan.json` is never changed by this part.

**Part 3: Fail a zone nothing uses**

Purpose: predict what a zone failure takes down, then see why a failure test must target the zones your components actually use.

Do: write down your prediction first. Then run the single-zone design against a failure of `usw2-az2` instead of `usw2-az1`. Explain the result and why it does not show that the single-zone design is resilient.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/shared
# Single-zone design, but a zone it does not use fails
python3 failure.py single-zone zone usw2-az2
)
```
```text
design single-zone, failed zone usw2-az2
  portal-web   account 111122223333 (portal-prod): unaffected
  research-db  account 123456789012 (research): unaffected
```

Expected: the header line names `single-zone`, `zone` and `usw2-az2`, and both components are `unaffected`.

If it differs: `KeyError: 'single-zone'` means `hierarchy.json` was changed; rerun the worked example block in the second section. `ValueError: not enough values to unpack` means an argument is missing: `failure.py` needs a design, a kind and a target. `failure.py` treats any kind other than `region` as a zone, so a typo in the kind still runs as a zone failure; check the header line it prints.

**Part 4: Write the gap note**

Purpose: practice the reviewer's writing: turn a gap from Part 2 into a request a named person can act on.

Do: run the block to save the ticketing gap line as evidence in `ticketing-gap.txt`. Then write a note of three to five sentences for Pat that names the component and layer, quotes the evidence line, states the risk if nobody owns it, names who to ask and says what decision you need and by when. Write it in a text editor or on paper.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/shared
# Keep only the ticketing GAP line and save it to ticketing-gap.txt
python3 responsibility.py plan-ticketing.json | grep '^  GAP ticketing' > ticketing-gap.txt
# Show the saved line
cat ticketing-gap.txt
)
```
```text
  GAP ticketing: data (customer duty, no named owner)
```

Expected: one line, the ticketing data gap from Part 2. Your note names `dana` as the person to ask and Pat as the person who decides.

If it differs: if the block prints nothing and stops, `grep` found no ticketing gap, so `plan-ticketing.json` is missing or changed; run Part 2 again first. Compare your note with the model note under Try it answers: it should say what the gap is, why it matters and who must decide, not only that a gap exists.

## Summary

- The shared responsibility model splits duties: the provider secures the cloud itself, the customer secures what it puts in the cloud.
- The split moves with the service model: under IaaS you run the guest OS and up; under PaaS and SaaS the provider runs more.
- Data, identities and configuration stay with the customer in every model.
- "Shared" means both sides have work; a shared layer still needs a named owner.
- Regions and availability zones are physical failure domains; accounts and subscriptions are administrative ones.
- More zones survive a zone failure only if failover is built and tested; more regions cost more and are a business decision.

### Key terms

- **Shared responsibility model:** the division of security and operational duties between a cloud provider and its customer, which changes with the service model.
- **Infrastructure as a service (IaaS):** a model where the provider runs physical hosts and virtualization and the customer runs the guest operating system and everything above it.
- **Platform as a service (PaaS):** a model where the provider also runs the operating system and platform software, and the customer configures and uses the platform.
- **Software as a service (SaaS):** a model where the provider runs a finished application and the customer still owns its data, identities and configuration.
- **Region:** a separate geographic area where a cloud provider runs a group of data centers.
- **Availability zone:** a separately powered and networked location inside a region, used to keep one failure from taking down every copy.

## Check your answers

1. **Different service models.** portal-web is IaaS, so its guest OS is a customer duty and nobody was named. research-db is PaaS, so the provider owns its guest OS.
2. **Joe still has work to do.** The provider supplies the network control feature; Joe must decide and maintain how it is set.
3. **Data, endpoints, accounts and access management.** Microsoft lists these as always retained by the customer, whatever the deployment, including on-premises.
4. **Both zones are in one region.** A regional failure removes every zone in it; surviving it needs a copy in another region.
5. **Zone names can be mapped per account.** In the older regions, for accounts created before November 2025, the same name can be a different physical zone in another account; a zone ID is the same everywhere, so it is always safe.
6. **Working failover.** For example, that data is replicated to the surviving zone, that the application switches over and that the surviving zone has enough capacity.

**Try it answers.**

1. The run printed `network-controls  jdoe + provider` and `configuration     GAP`. **Joe configures the network controls with the provider; nobody owns the other settings.** The plan still has to name someone for research-db's configuration.
2. The run printed four gaps, including `GAP ticketing: data (customer duty, no named owner)`. **The new system's data has no owner.** The three original gaps remain because this copy was made from the original plan. Dana owns Northstar's research data, so Pat should ask her whether ticket contents include it, and name a data owner either way.
3. The run printed `unaffected` for both components. **Nothing was placed in `usw2-az2`, so its failure touches nothing.** That says nothing about resilience: the design still loses everything if `usw2-az1` fails. Test the failure of the zones your components actually use.
4. The block saved `  GAP ticketing: data (customer duty, no named owner)`. **The note asks a named person for a decision with a date.** A model note: "Gap note for Pat, December 7, 2026. The migration plan names no owner for the ticketing system's data (evidence: `GAP ticketing: data (customer duty, no named owner)` from responsibility.py on plan-ticketing.json). The provider runs the application, but it will not decide who may read, keep or delete ticket contents, so nobody would answer for a leak or a retention request. Please ask Dana by December 9 whether tickets will hold research data: if they will, she owns this layer; if not, name another owner before the system is approved."

## Sources and further reading

Sources checked as of November 19, 2026. The plan, owners, hierarchy and placements are made-up teaching data.

- U.S. Department of Justice, Western District of Washington, [Former Seattle tech worker convicted of wire fraud and computer intrusions](https://www.justice.gov/usao-wdwa/pr/former-seattle-tech-worker-convicted-wire-fraud-and-computer-intrusions) (June 17, 2022): the scanning of AWS customer accounts for misconfigurations, more than 30 entities and more than 100 million Capital One customers.
- Office of the Comptroller of the Currency, [OCC Assesses $80 Million Civil Money Penalty Against Capital One](https://www.occ.treas.gov/news-issuances/news-releases/2020/nr-occ-2020-101.html) (August 6, 2020): the failure to establish effective risk assessment before migrating IT operations to the public cloud.
- U.S. Department of Justice, Western District of Washington, [United States v. Paige Thompson](https://www.justice.gov/usao-wdwa/united-states-v-paige-thompson): the case page, which says the intrusion occurred through a misconfigured web application firewall, with the complaint and indictment.
- BankInfoSecurity, [Capital One Hacker Paige Thompson Sentenced to Time Served](https://www.bankinfosecurity.com/capital-one-hacker-paige-thompson-sentenced-to-time-served-a-20189) (October 4, 2022): the prosecution's account of the SSRF request to the AWS metadata service and the IAM role names from it that were used to get credentials.
- AWS Security Blog, [Add defense in depth against open firewalls, reverse proxies, and SSRF vulnerabilities with enhancements to the EC2 Instance Metadata Service](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/) (November 19, 2019): the launch of IMDSv2.
- AWS, [Shared Responsibility Model](https://aws.amazon.com/compliance/shared-responsibility-model/): security of the cloud versus in the cloud, and how the split changes between EC2 and abstracted services.
- Microsoft Learn, [Shared responsibility in the cloud](https://learn.microsoft.com/en-us/azure/security/fundamentals/shared-responsibility) (updated August 24, 2026): the responsibility matrix for on-premises, IaaS, PaaS and SaaS and the responsibilities always retained by the customer.
- Google Cloud Architecture Center, [Shared responsibilities and shared fate on Google Cloud](https://docs.cloud.google.com/architecture/framework/security/shared-responsibility-shared-fate) (updated October 28, 2026): Google's version of the model and its shared fate framing.
- AWS, [Availability Zones (AWS Fault Isolation Boundaries whitepaper)](https://docs.aws.amazon.com/whitepapers/latest/aws-fault-isolation-boundaries/availability-zones.html): the definition of an availability zone and why zones are separated.
- AWS Regions and Availability Zones guide, [AZ IDs](https://docs.aws.amazon.com/global-infrastructure/latest/regions/az-ids.html): which regions still map zone names per account (for accounts created before November 2025) and why zone IDs are consistent.
- AWS RAM User Guide, [Availability Zone IDs for your AWS resources](https://docs.aws.amazon.com/ram/latest/userguide/working-with-az-ids.html): why zone IDs matter when one account shares a resource with another.
- React team, [Critical Security Vulnerability in React Server Components](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components) (December 3, 2025): the fix, and the warning that hosting providers' temporary mitigations are not a substitute for updating.
- CISA, [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (JSON feed version 2026.11.27): CVE-2025-55182 added December 5, 2025, with the note to check internet-facing instances for compromise after mitigating.

---

[Module 23 overview](00_Module_overview.md)

Next: [Cloud networking and planes](23-02_cloud-networking.md) (Lesson 23.2)
