# Lesson 13.4: Availability and graceful degradation

Module 13: Security architecture and resilience · about 110 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

At 11:48 PM Pacific time on October 19, 2025, Amazon DynamoDB, AWS's managed database service, began failing in AWS's US East (N. Virginia) Region. AWS's own post-event summary traced it to a latent race condition in DynamoDB's automated DNS management, which left the service's regional endpoint (the DNS name clients use to reach DynamoDB in that region) with an empty DNS record. Clients simply couldn't find it.

DynamoDB's own errors ended at 2:40 AM. The event didn't end until 2:20 PM on October 20, because so much else depended on it. New EC2 instances (AWS's rented virtual machines) failed to launch, partly because EC2's internal lease checks use DynamoDB. Network Load Balancer health checks then failed against instances whose network setup was delayed, and healthy capacity was pulled out of service. AWS listed Lambda, container services, Amazon Connect, the Security Token Service (STS) and AWS Management Console sign-in for IAM users among the affected services. AWS disabled the DNS automation worldwide while it fixed the flaw.

Availability is the "A" in the CIA triad, and this is what it looks like at scale: not one broken server, but a chain of dependencies, each assumed to be there. Notice that sign-in was on the list. Identity is an availability dependency too, and a security design that can't sign anyone in has failed its users as surely as a breach.

## Before you start

This lesson builds on these:

- Availability as part of the CIA triad, from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1).
- Load balancers and health checks, from [Proxies and load balancers](../06_Network_defenses/06-02_proxies.md) (Lesson 6.2). You saw a load balancer route around a failed backend there.
- Denial of service and DDoS, from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6); rate limits, `Retry-After` and timeouts, from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4).
- Fail-open and fail-closed, from [Intrusion detection and prevention](../06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6), and fail-safe defaults, from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9).
- Requirement B4 (the portal is back within 4 business hours) and ADR 0001's "single point of failure" consequence, from [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1).
- A terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. Nothing in this lesson needs root once `jq` is installed. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1) in November 2026; the MTBF block was run there with GNU Awk 5.2.1 in December 2026.
- `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3). `jq --version` tells you whether it's there (Ubuntu 24.04's jq 1.7.1 package prints `jq-1.7`; that's expected). If it's missing, install it. The next command changes the system (it installs software with `sudo`); run it only in WSL2 or the lab guest:

**Linux**
```
# Install jq
sudo apt install jq
```

**If you have not read one of these, this is enough to start:**

- [Proxies and load balancers](../06_Network_defenses/06-02_proxies.md) (Lesson 6.2): A load balancer spreads requests across several servers that do the same job. It sends each one a regular test request, called a health check, and stops using any server that fails it.
- [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4): With exponential backoff, a client doubles its longest wait after each failed try. Jitter makes the wait random, so clients don't all retry together. `Retry-After` is a response header that says when to try again.

## What you'll be able to do

- Convert an availability percentage into expected downtime, relate it to MTBF and MTTR, and set a service level objective for a system.
- Calculate the availability of components in series and in parallel, and explain why redundancy only helps across separate failure domains.
- Find single points of failure, including shared dependencies such as power, DNS and identity, and choose between clustering, autoscaling, redundant power and platform diversity to remove one.
- Show what happens to a server under overload with and without load shedding.
- Explain how a circuit breaker and graceful degradation keep part of a service working when a dependency fails, without failing open on security.

## Availability and fault tolerance

### The problem

"The portal must be available" isn't a requirement anyone can design to. Available how often? For whom? Counting which failures? Teams that don't put a number on availability end up either overspending on redundancy nobody needs or discovering, during an outage, that a component they never thought about was holding everything up.

### Putting a number on it

Availability is usually expressed as the percentage of time a service works, and each extra "nine" cuts allowed downtime by a factor of ten. This loop does the arithmetic for a year:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m13lab/availability && cd ~/m13lab/availability
# For each availability target (99% up to 99.999%) ...
for a in 0.99 0.999 0.9999 0.99999; do
  # ... work out the minutes of downtime a year it allows, (1 - a) x 365 x 24 x 60, and print minutes and hours (-v passes the target in)
  awk -v a=$a 'BEGIN { m = (1-a)*365*24*60; printf "%-8s down %8.1f minutes a year (%.1f hours)\n", a*100 "%", m, m/60 }'
done
```

```text
99%      down   5256.0 minutes a year (87.6 hours)
99.9%    down    525.6 minutes a year (8.8 hours)
99.99%   down     52.6 minutes a year (0.9 hours)
99.999%  down      5.3 minutes a year (0.1 hours)
```

The arithmetic is the same for any period: the unavailable fraction (1 minus the availability) times the minutes in the period. A year is 365 x 24 x 60 = 525,600 minutes, so 99.9 percent leaves 0.001 x 525,600 = 525.6 minutes. Here `awk` is only a calculator: `-v a=$a` hands it the loop's value, `BEGIN { ... }` runs the code once without reading any input, and `printf` prints with a format (`%8.1f` is a number 8 characters wide with one decimal place, `%-8s` is text padded to 8 characters).

The jump from 99.9 to 99.99 percent is the jump from "a working day of outages a year" to "under an hour." Each nine costs much more than the last, so the target should come from the business, not from pride.

A **service level objective (SLO)** is a measurable target for how well a service should perform over a stated period, such as "99.9 percent of portal requests succeed within 2 seconds, measured monthly." It's an internal engineering target, set from requirements like B4. It differs from a promise to a customer (a service level agreement, which carries penalties), and it's only meaningful if someone measures it. Google's SRE book calls the measurement a service level indicator (SLI), here the fraction of requests that succeed within 2 seconds; the SLO is the target for that SLI. The shortfall the SLO allows is the error budget, which the book recommends tracking daily or weekly. Counted in time, a 99.9 percent SLO over 30 days (43,200 minutes) leaves 0.001 x 43,200 = 43.2 minutes of budget, far less than the yearly table suggests at a glance.

### MTBF and MTTR

A percentage says how much downtime is allowed. Two older reliability measures say where it comes from. **Mean time between failures (MTBF)** is the average working time between one failure of a repairable component and the next. **Mean time to repair (MTTR)** is the average time from a failure until the component works again. NASA's reliability notes from the Kennedy Space Center give the relationship for a repairable item that has run long enough to settle: availability = MTBF / (MTBF + MTTR). They call it *inherent* availability, because it counts only failures and the repair work itself; waiting for parts, administrative delays and planned maintenance aren't in it. Operational availability, what a real environment gets, counts those too. The same notes treat MTBF as a lower bound and MTTR as an upper bound when designing, so the estimate errs on the safe side.

The formula gives two ways to the same target: fail less often, or come back sooner. This loop compares two made-up components with the same MTBF, one repaired in 8 hours and one swapped for a spare in 1 hour:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# For a component with an MTBF of 2,000 hours, repaired in 8 hours or swapped for a spare in 1 hour ...
for mttr in 8 1; do
  # ... work out MTBF / (MTBF + MTTR) and the hours down in a year of 8,760 hours that it implies (-v passes the values in)
  awk -v mtbf=2000 -v mttr=$mttr 'BEGIN { a = mtbf/(mtbf+mttr); printf "MTBF %d h, MTTR %d h: availability %.4f%%, about %.1f hours down a year\n", mtbf, mttr, a*100, (1-a)*8760 }'
done
```

```text
MTBF 2000 h, MTTR 8 h: availability 99.6016%, about 34.9 hours down a year
MTBF 2000 h, MTTR 1 h: availability 99.9500%, about 4.4 hours down a year
```

Cutting the repair time from 8 hours to 1 bought exactly what an eight times more reliable part would have (an MTBF of 16,000 hours with the 8-hour repair gives the same 99.95 percent). That's why spares on the shelf, parts that can be swapped while the system runs and rehearsed runbooks count as availability controls. Two cautions. MTBF is an average across many failures, not a promise that a part lasts that long. And the letters MTTR mean different things in different places: here it's mean time to repair, while a SOC report ([Alert triage and the SOC workflow](../14_Logging_SIEM_and_security_operations/14-04_alert-triage.md) (Lesson 14.4)) usually means mean time to respond or resolve, so check which one a document means. The recovery targets for a whole service after a disaster, RTO and RPO, come in [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5).

### Single points of failure and redundancy

A **single point of failure (SPOF)** is any component whose failure, on its own, stops the whole service. ADR 0001 in [Architecture from requirements](13-01_security-architecture.md) (Lesson 13.1) admitted one honestly: the reverse proxy. Others hide better: the one database, the one rack's power feed, the DNS name everything looks up, the identity provider everyone signs in through, the KMS that unwraps every data key from [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3).

**Redundancy** is having more than one component able to do the same job, so the service continues when one fails. **Fault tolerance** is the ability of a system to keep working, possibly at reduced capacity, when some of its components fail. Redundancy is the usual way to build it; health checks and failover from [Proxies and load balancers](../06_Network_defenses/06-02_proxies.md) (Lesson 6.2) are how the system notices a failure and switches over.

The arithmetic is simple, assuming failures are independent:

- Components in **series** (all must work): multiply their availabilities. Five components at 99.9 percent give about 99.5 percent. Every extra dependency makes the whole *less* available.
- Components in **parallel** (any one is enough): multiply their *un*availabilities and subtract from 1. Two proxies at 99.9 percent are down together only 0.1 percent x 0.1 percent of the time: 99.9999 percent.

The catch is the word "independent." Two servers in the same rack on the same power feed aren't independent: one power failure takes out both. A **failure domain** is a set of components that a single fault can take down together: a power feed, a rack, a switch, a building, a cloud region, even one shared configuration or one software release. Redundancy helps only when the copies sit in different failure domains. The AWS event was a regional failure domain: services that had redundancy *within* the region, but depended on one regional endpoint, went down anyway.

### Worked example: where Northstar's downtime comes from

This teaching model treats a design as stages in series; each stage has one or more replicas in parallel; and each replica is a list of components that must all work. The availability figures are made-up estimates, the kind a team would start from vendor data and its own incident history. The small `mk` shell function in the block builds each design file with `jq`, so all three share the same component figures.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# Write avail.py: multiplies stages in series and combines replicas in parallel to estimate a design's availability and yearly downtime
cat > avail.py <<'EOF'
#!/usr/bin/env python3
"""Availability of a request path (teaching model).
A design is a list of stages that must ALL work (series). Each stage has one or
more replicas, and works if ANY replica works (parallel). Each replica is a list
of components that must all work. Failures are assumed independent.
Usage: avail.py DESIGN.json"""
import json, sys
from math import prod

d = json.load(open(sys.argv[1]))
comp = d['components']
total = 1.0
for st in d['stages']:
    reps = [prod(comp[c] for c in r) for r in st['replicas']]
    a = 1 - prod(1 - x for x in reps)
    total *= a
    print('%-10s %d replica(s) %.6f' % (st['stage'], len(reps), a))
mins = (1 - total) * 365 * 24 * 60
print('%s: availability %.4f%%, about %.1f hours down a year' % (d['name'], total * 100, mins / 60))
EOF
# Write components.json: the availability of each component (sample figures)
cat > components.json <<'EOF'
{"power-1": 0.9995, "power-2": 0.9995, "proxy-1": 0.999, "proxy-2": 0.999,
 "app-1": 0.999, "app-2": 0.999, "db": 0.9995, "idp": 0.9999}
EOF
# Define a helper mk NAME STAGES that builds NAME.json from a name, a stage list and the components file (-n = no input, --slurpfile reads a file)
mk() { jq --arg n "$1" --argjson s "$2" --slurpfile c components.json -n '{name: $n, components: $c[0], stages: $s}' > "$1.json"; }
# Build design 1: today's portal, one of everything
mk design-1-today '[{"stage":"power","replicas":[["power-1"]]},{"stage":"proxy","replicas":[["proxy-1"]]},{"stage":"app","replicas":[["app-1"]]},{"stage":"database","replicas":[["db"]]},{"stage":"identity","replicas":[["idp"]]}]'
# Build design 2: two proxies and two app servers, everything else single
mk design-2-pairs '[{"stage":"power","replicas":[["power-1"]]},{"stage":"proxy","replicas":[["proxy-1"],["proxy-2"]]},{"stage":"app","replicas":[["app-1"],["app-2"]]},{"stage":"database","replicas":[["db"]]},{"stage":"identity","replicas":[["idp"]]}]'
# Build design 3: two whole racks, each with its own power, proxy and app server
mk design-3-racks '[{"stage":"rack","replicas":[["power-1","proxy-1","app-1"],["power-2","proxy-2","app-2"]]},{"stage":"database","replicas":[["db"]]},{"stage":"identity","replicas":[["idp"]]}]'
# Run the model on each of the three designs, with a blank line between them
for f in design-1-today design-2-pairs design-3-racks; do python3 avail.py $f.json; echo; done
```

```text
power      1 replica(s) 0.999500
proxy      1 replica(s) 0.999000
app        1 replica(s) 0.999000
database   1 replica(s) 0.999500
identity   1 replica(s) 0.999900
design-1-today: availability 99.6904%, about 27.1 hours down a year

power      1 replica(s) 0.999500
proxy      2 replica(s) 0.999999
app        2 replica(s) 0.999999
database   1 replica(s) 0.999500
identity   1 replica(s) 0.999900
design-2-pairs: availability 99.8898%, about 9.7 hours down a year

rack       2 replica(s) 0.999994
database   1 replica(s) 0.999500
identity   1 replica(s) 0.999900
design-3-racks: availability 99.9394%, about 5.3 hours down a year

```

The picture sets designs 1 and 3 side by side, with the arithmetic behind their last lines.

![Two of the lesson's designs. Design 1 puts five single components in series: power 0.9995, proxy 0.999, app 0.999, database 0.9995 and identity 0.9999 multiply to 99.69 percent, about 27.1 hours down a year. Design 3 puts two racks, each with its own power, proxy and app server, in parallel, so the rack stage reaches 0.999994; with the single database and identity provider the path reaches 99.94 percent, about 5.3 hours a year.](assets/13-04-series-parallel.svg)

Here's what the code does.

- `json.load` reads the design file into a dictionary.
- `prod(...)`, from Python's `math` module, multiplies a series of numbers together. For each stage it multiplies the components inside each replica (series), then multiplies the replicas' chances of being down, `1 - x` each, which is the chance that every replica is down at once (parallel); one minus that is the stage's availability. `total *= a` multiplies the stages together (series again), and the last line turns what's left into hours using the 525,600 minutes in a year.
- `'%-10s %d replica(s) %.6f' % (...)` is Python's older string formatting: text padded to 10 characters, a whole number, and a number with six decimal places.
- In the `mk` function, `--arg n "$1"` passes the design name in as a jq string, `--argjson s "$2"` passes the stage list in as JSON rather than text, `--slurpfile c components.json` loads the components file into `$c` as a one-item array (hence `$c[0]`), and `-n` tells jq not to wait for input.
- In the output, each stage line shows the stage, its replica count and its availability as a fraction (0.999500 is 99.95 percent); the last line is the whole path.

- **Today:** five single components in series give 99.69 percent, about 27 hours of expected downtime a year. Every component is a SPOF.
- **Pairs:** a second proxy and a second app server make those two stages almost perfect (0.999999), cutting downtime to under 10 hours. But both pairs still share one power feed, which is now one of the two weakest links along with the database.
- **Racks:** putting each proxy and app pair in its own rack with its own power makes the front end a single, nearly perfect stage. Downtime falls to about 5.3 hours, and almost all of what's left is the single database (0.9995) and, to a lesser degree, identity.

The model's lesson is where to spend next: not a third proxy, but the database. And its biggest simplification is independence. If both racks get the same bad software update, they fail together, which is why staged rollouts (*Change control and control validation*) are an availability control too. The parallel rule also assumes two things a real design must earn. First, that failover is instant and perfect: the health checks and the switch-over are components that can fail too, and in the AWS event Network Load Balancer health checks failed even though the targets were healthy, pulling working capacity out of service. Second, that either copy can carry the full load alone: if two app servers each run at 70 percent at peak, losing one overloads the other. Size a redundant pair N+1, meaning enough capacity for the peak with any one copy gone.

### Redundancy in practice: clusters, scaling, power and platforms

The model treats a replica as a box that's either up or down. Real designs build replicas in a few standard ways, and each one carries its own assumption.

- **Clustering.** A **failover cluster** is a group of independent computers, called nodes, that work together to keep an application available: if a node fails, the others take over its workload, which is called failover. Microsoft's Windows Server documentation describes the cluster checking its members' health through heartbeat signals, and two layouts. In *active-active*, every node carries part of the load; in *active-passive*, standby nodes do nothing until an active node fails. Active-active uses all the hardware you paid for, but it's only redundancy if the survivors can carry the whole load (the N+1 rule above).
- **Autoscaling.** **Autoscaling** is a cloud service adding or removing identical servers automatically as demand or health changes. In AWS's EC2 Auto Scaling, a group of instances has a minimum, a maximum and a desired size; the service never lets the group fall below the minimum, and it replaces instances that fail their health checks. So one mechanism gives you capacity for the busy hours and replacements for failed servers. It can't help a stage that doesn't scale out, such as design 3's single database, and the minimum still has to carry the load while new instances start.
- **Power.** Design 1 counted power as a single stage. Inside a server, **redundant power supplies** are two (or more) power supply units, each able to run the machine alone. Oracle's service manual for one of its x86 servers says its pair lets the system lose a power supply or an AC feed with no loss of availability, and a failed unit can be swapped while the server keeps running. That only holds if the two supplies are plugged into separate feeds: two supplies on one power strip share a failure domain. NIST's SP 800-53 adds redundant power cabling paths that are physically separated (control PE-9(1)), an uninterruptible power supply (UPS) whose short battery time bridges the gap until a standby generator starts or the system shuts down cleanly (PE-11), and a self-contained long-term supply such as generators (PE-11(2)). A **surge protector**, in NIST's glossary, is a device that protects electrical equipment from voltage spikes or dips; it guards against damage rather than adding a second source. *Physical security and telecom dependencies* reads made-up UPS and generator telemetry from a power cut.
- **Multicloud.** Running a service on more than one cloud provider takes the single provider out of the failure-domain list. It adds work, though: a second identity setup, second monitoring, a second skill set and the data paths between the two.

That last point is one case of a bigger idea. **Platform diversity** is deliberately using different technologies for the same job, so one flaw can't take down every copy. NIST's SP 800-160 Volume 2 lists diversity as a cyber resiliency technique: use heterogeneity to minimize common mode failures, particularly attacks that exploit a vulnerability the copies share. Its examples include running both Windows and Linux, and a cloud strategy built on more than one cloud infrastructure. SP 800-53's control SC-29 (Heterogeneity) asks for a diverse set of technologies for chosen components, and its enhancement SC-29(1) uses virtualization to run a variety of operating systems and applications. The Security+ objectives name three kinds:

- **Vendor platform:** the same job done by products from different vendors, such as Windows and Linux servers behind one service, so one vendor's flaw or bad update hits only part of it.
- **Hardware:** different hardware for the copies, so one firmware bug or one faulty batch of parts can't reach all of them.
- **Virtualization:** different hypervisors or virtual machine images for the copies, which makes varied operating systems and applications easier to deploy and change.

Diversity is the honest fix for the model's independence assumption: two racks running the same software release share a failure domain, and two different platforms don't share that one. It has two catches, both in NIST's text. SP 800-160 warns that, because products rely on common libraries and infrastructure, diversity can be more apparent than real, so you have to check what the copies share underneath, the way *Physical security and telecom dependencies* maps carrier diversity one level below the contract. And SC-29's guidance warns that diversity adds complexity and management overhead, which can itself lead to mistakes and unauthorized configurations. Spend it where a shared flaw would stop the whole service.

### Check your understanding

1. The portal's SLO is 99.9 percent per year. Design 1 is expected to reach 99.69 percent. About how many more hours of downtime a year is that than the SLO allows?
2. Northstar adds a second identity provider tenant "for redundancy," but both tenants are administered by the same people with the same automation scripts. Which failure domain do they still share?
3. Why does adding a new component in series, such as a web application firewall in front of the proxy, *lower* the modeled availability, even though it's there for security? What would you do about it?

## Capacity and graceful degradation

### The problem

Most outages aren't clean failures. A component gets slow, requests queue behind it, threads and connections run out, and then everything that depends on it gets slow too. A server that could handle 100 requests a second handles 150 by making all 150 wait, until timeouts start and clients retry, adding even more load. Google's SRE book calls this a cascading failure: a failure that grows through positive feedback, where each part that fails makes the next more likely to fail. Clients are half the cure. Retries need exponential backoff with jitter and a retry cap, from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4), and the SRE book adds a retry budget for the whole server and warns against retrying at every layer: three retries at each of three layers can turn one user action into 64 attempts on the database. DDoS attacks from [From foothold to impact](../12_Threats_attacks_and_threat_modeling/12-06_attack-progression.md) (Lesson 12.6) exploit exactly this, but a busy Monday morning can do it too.

### Capacity and what happens past it

Capacity is how much work a component can do at once, and headroom is the gap between normal load and that capacity. Planning capacity means measuring both and adding resources before headroom runs out. But no system has infinite capacity, so the design must also decide what happens *past* it. There are only two choices: make every request wait (and eventually all fail), or refuse some requests quickly so the rest succeed.

**Load shedding** is deliberately rejecting some requests when a service is at capacity, quickly and cheaply, so that the requests it does accept still complete in good time. The rejection is usually an HTTP 503 with a `Retry-After` header from [Talking to APIs](../08_Scripting_automation_and_version_control/08-04_apis.md) (Lesson 8.4), so well-behaved clients back off. Load shedding differs from a rate limit: a rate limit caps each client, whoever they are; load shedding protects the service as a whole, whatever the cause.

### Circuit breakers and graceful degradation

A dependency that has stopped answering is worse than one that answers "no," because every caller waits for its timeout. A **circuit breaker** is a component that watches calls to a dependency and, after a set number of failures, stops calling it for a while and fails immediately instead. It has three states, named after an electrical breaker: *closed* (calls flow normally), *open* (calls fail fast without being attempted) and *half-open* (after a cooldown, one trial call checks whether the dependency has recovered).

Failing fast is only half the answer; the other half is what the user gets instead. **Graceful degradation** is designing a service to keep its most important functions working, at reduced quality, when parts of it fail or it's overloaded. For Northstar's portal, that might mean search is unavailable but browsing and downloads still work, exports are queued instead of instant, or the portal goes read-only during a database failover.

Here security and availability meet, and the rule from [Designing controls that work](../12_Threats_attacks_and_threat_modeling/12-09_control-design.md) (Lesson 12.9) still holds: degrade features, never controls. "If the policy service is slow, skip the permission check" is failing open, and an attacker who can cause the slowness gets the bypass. Degraded modes must be safe modes, because an attacker can often trigger them on purpose. Decide in advance which functions shed first, and make sign-in and authorization the last things standing, not the first things dropped.

### Worked example: 40 requests at once

This teaching model starts a small web server that can work on four requests at a time, each needing 0.2 seconds, then sends it 40 requests at once from 40 threads. In `queue` mode every request waits for a worker. In `shed` mode the server accepts four working plus four waiting, and answers the rest with a 503 without doing any work for them.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# Write overload.py: sends 40 requests at once to a local server that can work on 4 at a time, in queue or shed mode
cat > overload.py <<'EOF'
#!/usr/bin/env python3
"""What happens when 40 requests arrive at once at a server that can work on 4 at a time
(teaching model). Each request takes 0.2 seconds of work.
Usage: overload.py queue|shed"""
import sys, threading, time, statistics
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.request import urlopen
from urllib.error import HTTPError

MODE, WORKERS, QUEUE, WORK, CLIENTS = sys.argv[1], 4, 4, 0.2, 40
slots = threading.Semaphore(WORKERS)
lock, waiting = threading.Lock(), [0]

class Portal(BaseHTTPRequestHandler):
    def do_GET(self):
        with lock:
            full = waiting[0] >= WORKERS + QUEUE
            if not (MODE == 'shed' and full):
                waiting[0] += 1
        if MODE == 'shed' and full:                 # reject early, cheaply
            self.send_response(503); self.send_header('Retry-After', '2'); self.end_headers()
            return
        with slots:                                 # wait for a free worker
            time.sleep(WORK)
        with lock:
            waiting[0] -= 1
        self.send_response(200); self.end_headers(); self.wfile.write(b'ok\n')
    def log_message(self, *a): pass

ThreadingHTTPServer.request_queue_size = 64      # room for 40 connections at once
srv = ThreadingHTTPServer(('127.0.0.1', 0), Portal)
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = 'http://127.0.0.1:%d/' % srv.server_address[1]
results = []
go = threading.Barrier(CLIENTS)                 # release all clients together
def client():
    go.wait()
    t = time.monotonic()
    try:
        code = urlopen(url, timeout=10).status
    except HTTPError as e:
        code = e.code
    results.append((code, time.monotonic() - t))
threads = [threading.Thread(target=client) for _ in range(CLIENTS)]
for th in threads: th.start()
for th in threads: th.join()
for code in sorted({c for c, _ in results}):
    times = sorted(t for c, t in results if c == code)
    print('%s: %2d responses, median %.1f s, slowest %.1f s' % (
        code, len(times), statistics.median(times), times[-1]))
EOF
# Run it with every request waiting in line
python3 overload.py queue
# Run it again with requests beyond the queue turned away at once with 503
python3 overload.py shed
```

```text
200: 40 responses, median 1.5 s, slowest 2.4 s
200:  8 responses, median 0.8 s, slowest 0.9 s
503: 32 responses, median 0.6 s, slowest 0.6 s
```

The first line is `queue` mode. Every request eventually succeeds, but the median user waits several times the 0.2 seconds a request needs, and the slowest waits longest: 40 requests shared by 4 workers is 10 rounds of 0.2 seconds, 2 seconds for the last one before any thread overhead. Only the first four requests can be served at normal speed; every one after them waits behind the ones ahead of it. And this was a single burst that drains in about 2 seconds. If requests kept arriving faster than four workers can finish them, the queue would never drain: each new request would wait longer than the last, until every request passes the client's timeout and the retries add still more load.

The next two lines are `shed` mode. A group of requests gets served, faster than in `queue` mode, and the rest get a 503 asking them to retry in 2 seconds, without waiting for a worker. The exact counts and times depend on the machine and change from run to run. More than eight can be served, because early requests finish and free their places while later connections are still being accepted, and the 503s aren't instant, because 40 client threads and one accept loop compete for the same CPU. So your numbers will differ from the ones above. The shape is what matters: in `queue` mode everyone waits; in `shed` mode some are served quickly and the rest are turned away early.

Here's how the model works.

- `ThreadingHTTPServer` gives every incoming request its own thread, so on its own it would work on all 40 at once.
- The semaphore `slots` is what limits it: a semaphore is a counter of permits, and `with slots:` takes one of the four permits (waiting if none is free) and hands it back at the end of the block, so at most four requests do their 0.2 seconds of `time.sleep` at once. That sleep stands in for real work.
- `waiting` counts requests that are working or queued; it's a one-item list so the handler can change it, and the lock from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6) stops two threads updating it at the same moment.
- In `shed` mode, a request that finds eight already counted gets a 503 straight away.
- Each client reads `time.monotonic()`, a clock that only moves forward and is meant for measuring durations, before and after its request.
- `urlopen` raises an exception, `HTTPError`, for a 503, so the `except` branch records that code instead.
- Finally the script groups the results by status code and prints the count, the median (the middle value) and the slowest time.

Two lines in the script exist only to make the test fair. The barrier releases all 40 clients at the same instant; without it, they trickle in over a second and some arrive after earlier requests finish. And `request_queue_size = 64` enlarges the operating system's queue of not-yet-accepted connections. With Python's default of 5, some of the 40 simultaneous connections can be refused outright, before the server's own code ever sees them. That's overload too, just at a lower layer, and it's another reason real servers shed load deliberately rather than leaving it to whichever queue overflows first.

Which is better depends on the request. For a researcher's page view, a fast "try again in 2 seconds" beats a 2-second hang. For a large upload that's already half done, shedding it wastes the work. That's why real systems shed by priority: background jobs and expensive exports first, sign-in and authorization last. Real servers limit work with a fixed pool of worker threads or processes and a bounded queue rather than a semaphore, and Google's SRE book suggests keeping that queue small, about half the size of the thread pool or less, so a server rejects early instead of building a backlog.

### Worked example: a circuit breaker in front of search

The portal calls a separate search service. This teaching model simulates 16 portal requests while search is down for requests 3 to 12, and each failed call costs a 2-second timeout. Time is simulated, so the output is exactly repeatable. Run it without and with a breaker that opens after 3 failures and tries again after 4 requests:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# Write breaker.py: simulates 16 requests to a search service that is down for requests 3 to 12, with or without a circuit breaker
cat > breaker.py <<'EOF'
#!/usr/bin/env python3
"""A circuit breaker in front of the portal's search service (teaching model, simulated time).
Search is down for requests 3 to 12. A failed call costs a 2-second timeout.
Usage: breaker.py on|off"""
import sys
USE_BREAKER = sys.argv[1] == 'on'
THRESHOLD, COOLDOWN, TIMEOUT = 3, 4, 2.0     # failures to open; requests to stay open

def search_works(n):
    return not 3 <= n <= 12

state, failures, opened_at, waited = 'closed', 0, 0, 0.0
for n in range(1, 17):
    if USE_BREAKER and state == 'open' and n - opened_at >= COOLDOWN:
        state = 'half-open'                     # let one trial request through
    if USE_BREAKER and state == 'open':
        print('%2d %-9s fallback: search unavailable, browsing still works (0.0 s)' % (n, state))
        continue
    if search_works(n):
        print('%2d %-9s search ok' % (n, state))
        state, failures = 'closed', 0
        continue
    before = state
    waited += TIMEOUT
    failures += 1
    if USE_BREAKER and (state == 'half-open' or failures >= THRESHOLD):
        state, opened_at = 'open', n
    print('%2d %-9s search failed after %.0f s timeout%s' % (
        n, before, TIMEOUT, ' -> breaker opens' if state == 'open' else ''))
print('time spent waiting on a dead service: %.0f s' % waited)
EOF
# Run without the breaker and show only the last line, the time spent waiting
python3 breaker.py off | tail -1
# Run with the breaker and see it open, fall back and close again
python3 breaker.py on
```

```text
time spent waiting on a dead service: 20 s
 1 closed    search ok
 2 closed    search ok
 3 closed    search failed after 2 s timeout
 4 closed    search failed after 2 s timeout
 5 closed    search failed after 2 s timeout -> breaker opens
 6 open      fallback: search unavailable, browsing still works (0.0 s)
 7 open      fallback: search unavailable, browsing still works (0.0 s)
 8 open      fallback: search unavailable, browsing still works (0.0 s)
 9 half-open search failed after 2 s timeout -> breaker opens
10 open      fallback: search unavailable, browsing still works (0.0 s)
11 open      fallback: search unavailable, browsing still works (0.0 s)
12 open      fallback: search unavailable, browsing still works (0.0 s)
13 half-open search ok
14 closed    search ok
15 closed    search ok
16 closed    search ok
time spent waiting on a dead service: 8 s
```

Without a breaker, all ten requests during the outage wait out the full timeout: 20 seconds of users staring at a spinner, and 20 seconds of portal workers tied up, which is how one dead dependency turns into an overloaded portal. With the breaker:

- Requests 3 to 5 fail normally, and the third failure opens the breaker.
- Requests 6 to 8 get an instant fallback: a page that says search is unavailable but lets the user keep browsing. That's graceful degradation.
- Request 9 is the half-open trial. Search is still down, so the breaker opens again for another cooldown.
- Request 13's trial succeeds and the breaker closes. Normal service resumes on its own.

Total waiting falls from 20 seconds to 8. The breaker didn't fix search; it stopped search's failure from spreading.

Know where this model differs from real breakers. It counts its cooldown in requests: the trial goes to the fourth request after the one that opened it. Real breakers use a reset timeout measured in time, as in Martin Fowler's description. It trips on three failures in a row; Fowler notes a breaker can instead trip on a failure rate, such as 50 percent of recent calls. Its requests arrive one at a time, so half-open naturally lets exactly one through; under real concurrent load the breaker itself must let only one or a few trial calls through, or a recovering service gets the whole crowd at once. And because a breaker changing state is a sign of trouble, Fowler recommends logging every state change so operations staff see it.

### Check your understanding

4. In the overload demo's `queue` mode, the median request took several times the 0.2 seconds of work it needed. Why, and what would happen if requests kept arriving faster than the four workers can finish them?
5. A developer suggests that when the authorization service is down, the circuit breaker's fallback should "let users see all projects in read-only mode." What's wrong with that fallback, and what would a safe one be?
6. What's the difference between a rate limit and load shedding? Give a case where you'd want both.

## Common mistakes

**Setting availability targets nobody measures.** "Five nines" on a slide means nothing without an SLO, a measurement and a period. Choose the number from the business requirement and track it.

**Building redundancy inside one failure domain.** Two servers on one power feed, two VMs on one host, two regions managed by one script: they fail together. Ask what single fault takes out both copies.

**Forgetting the dependencies you don't run.** DNS, the identity provider, the KMS, a cloud region's control services: each is in series with everything you build. List them, and decide what your service does when each one is gone.

**Letting overload become an outage.** A server that queues without limit turns a traffic spike into slow responses for everyone and then timeouts. Shed load early and cheaply, by priority.

**Degrading security instead of features.** Turning off authentication, authorization or logging to "keep things up" is failing open. Degrade search, exports and previews; keep sign-in and permission checks fail-safe.

## Try it

This exercise takes about 40 minutes and has seven parts. Work in `~/m13lab/availability` for all of them. Parts 2 to 7 use the files from the worked examples: `avail.py`, `components.json`, `design-3-racks.json`, `overload.py` and `breaker.py`. Check they're there first:

**Linux**

```bash
# Move into the lab folder and check the files from the worked examples are there
cd ~/m13lab/availability && ls avail.py components.json design-3-racks.json overload.py breaker.py
```

```text
avail.py
breaker.py
components.json
design-3-racks.json
overload.py
```

If `ls` reports `No such file or directory` for any of them, rerun this lesson's worked example blocks in order; each starts with `cd ~/m13lab/availability` and rewrites its own files, and the `mk` lines need `jq`. Nothing here needs `sudo`, and the Ubuntu lab guest behaves the same as WSL2.

**Part 1: Turn an SLO into an error budget**

Purpose: practice the percent-to-minutes conversion for the monthly period Northstar measures, and use it to judge a month.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# Work out the error budget of a 99.9% target over 30 days (%% prints one percent sign)
awk 'BEGIN { m = (1-0.999)*30*24*60; printf "99.9%% over 30 days: %.1f minutes of error budget\n", m }'
```

```text
99.9% over 30 days: 43.2 minutes of error budget
```

Expected: one line. Check it by hand: 30 days is 30 x 24 x 60 = 43,200 minutes, and 0.001 of that is the budget. Then decide: the portal was down for 50 minutes this month. Did it meet a 99.9 percent monthly SLO, and what should the team do with the rest of the month?

If it differs: in awk's `printf`, `%%` prints one percent sign, so an error about the format usually means one was lost in copying. If you get 525.6, you used 365 days instead of 30.

**Part 2: Model a better database**

Purpose: see how much improving the weakest stage is worth.

Do: `.components.db = 0.9999` sets one value in the JSON, as if the database became a managed service with a replica, and `tail -1` keeps only the last line of output.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# Copy design 3 with a more available database and save it as design-3b.json
jq '.components.db = 0.9999' design-3-racks.json > design-3b.json
# Run the model and show only the last line
python3 avail.py design-3b.json | tail -1
```

Expected: one line with lower downtime than design 3's 5.3 hours. It still says `design-3-racks`, because the name is copied from the original file. How many hours a year does the change save?

If it differs: if the hours didn't change, check `jq '.components.db' design-3b.json` prints `0.9999`.

**Part 3: Add a dependency nobody drew**

Purpose: find a hidden SPOF: the DNS name the portal is published under.

Do: `.stages += [...]` appends a new stage to the end of the list, and `|` passes the result on to set the new component's availability.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# Copy design 3 with one more stage in series, a single DNS server at 0.999, and save it as design-3-dns.json
jq '.stages += [{"stage":"dns","replicas":[["dns"]]}] | .components.dns = 0.999' design-3-racks.json > design-3-dns.json
# Run the model on it
python3 avail.py design-3-dns.json
```

Expected: the same stage lines as design 3, plus a fourth stage line for `dns` at 0.999000, and a final line. What happens to the downtime estimate, and what does that tell you about where to look for SPOFs?

If it differs: a `KeyError: 'dns'` from Python means the second half of the filter, after `|`, was lost in copying.

**Part 4: Make the load fit**

Purpose: show that load shedding costs nothing when the service isn't past capacity.

Do: `sed` writes a copy of the script with 8 clients instead of 40, and `grep -c` counts the lines that match, to confirm the change.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# Copy overload.py to overload-8.py with 8 clients instead of 40
sed 's/^MODE, WORKERS, QUEUE, WORK, CLIENTS = sys.argv\[1\], 4, 4, 0.2, 40/MODE, WORKERS, QUEUE, WORK, CLIENTS = sys.argv[1], 4, 4, 0.2, 8/' overload.py > overload-8.py
# Count the lines with the new setting (1 means the change landed)
grep -c 'CLIENTS = sys.argv\[1\], 4, 4, 0.2, 8' overload-8.py
# Run the 8-client version in queue mode
python3 overload-8.py queue
# Run it in shed mode
python3 overload-8.py shed
```

Expected: `grep` prints `1`, and each mode prints its results. What's the difference between the two modes now, and why?

If it differs: if `grep` prints `0`, the `sed` pattern didn't match. Rerun the overload worked example block to restore `overload.py`, then repeat this part. The times vary a little from run to run; the counts shouldn't.

**Part 5: Count the degraded responses**

Purpose: see how many users the fallback page served.

Do:

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# Run with the breaker and count the fallback lines (grep -c)
python3 breaker.py on | grep -c fallback
```

Expected: a single number, which you can check against the worked example's output. Without the breaker, what would those users have seen instead?

If it differs: rerun the circuit breaker worked example block to restore `breaker.py`.

**Part 6: Tune the breaker**

Purpose: see the trade-off in the breaker's threshold, the number of failures that opens it.

Do: make a copy that opens after a single failure, confirm the change, and run it.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# Copy breaker.py to breaker-1.py with the breaker opening after 1 failure instead of 3
sed 's/^THRESHOLD, COOLDOWN, TIMEOUT = 3, 4, 2.0 /THRESHOLD, COOLDOWN, TIMEOUT = 1, 4, 2.0 /' breaker.py > breaker-1.py
# Count the lines with the new setting (1 means the change landed)
grep -c '^THRESHOLD, COOLDOWN, TIMEOUT = 1, 4, 2.0 ' breaker-1.py
# Run the tuned breaker
python3 breaker-1.py on
```

```text
1
 1 closed    search ok
 2 closed    search ok
 3 closed    search failed after 2 s timeout -> breaker opens
 4 open      fallback: search unavailable, browsing still works (0.0 s)
 5 open      fallback: search unavailable, browsing still works (0.0 s)
 6 open      fallback: search unavailable, browsing still works (0.0 s)
 7 half-open search failed after 2 s timeout -> breaker opens
 8 open      fallback: search unavailable, browsing still works (0.0 s)
 9 open      fallback: search unavailable, browsing still works (0.0 s)
10 open      fallback: search unavailable, browsing still works (0.0 s)
11 half-open search failed after 2 s timeout -> breaker opens
12 open      fallback: search unavailable, browsing still works (0.0 s)
13 open      fallback: search unavailable, browsing still works (0.0 s)
14 open      fallback: search unavailable, browsing still works (0.0 s)
15 half-open search ok
16 closed    search ok
time spent waiting on a dead service: 6 s
```

Expected: `grep` prints `1`, then 16 request lines and a total. Compare with the worked example: when does the breaker open, how much waiting does it save, and what happens to requests 13 and 14, after search has come back? Would you ship a threshold of 1?

If it differs: if `grep` prints `0`, rerun the circuit breaker worked example block to restore `breaker.py` and repeat this part. Time is simulated, so your output should match the captured one exactly.

**Part 7: Make the architect's decision**

Purpose: practice the decision itself. Northstar has budget for one change this quarter: upgrade the database (option A) or add a second DNS provider (option B). Which goes first, why, and what risk remains?

Do: build both options from the design in Part 3 (needs `design-3-dns.json`), giving each its own name. `.stages[3]` is the fourth stage, `dns`, because jq counts from 0.

**Linux**

```bash
# Work in the lab folder
cd ~/m13lab/availability
# Build option A: the DNS design with a more available database
jq '.name = "option-a" | .components.db = 0.9999' design-3-dns.json > option-a.json
# Build option B: the DNS design with a second DNS server added to the dns stage (stage 3 counting from 0)
jq '.name = "option-b" | .stages[3].replicas += [["dns-2"]] | .components["dns-2"] = 0.999' design-3-dns.json > option-b.json
# Run the model on the three designs and show each one's last line
for f in design-3-dns option-a option-b; do python3 avail.py $f.json | tail -1; done
```

```text
design-3-racks: availability 99.8394%, about 14.1 hours down a year
option-a: availability 99.8794%, about 10.6 hours down a year
option-b: availability 99.9393%, about 5.3 hours down a year
```

Expected: three lines. The first still says `design-3-racks` because Part 3 copied that name. Write down in three sentences: the option you'd do first, the numbers that justify it, and the risk the model doesn't show.

If it differs: if `option-b` shows no improvement, check that `jq '.stages[3].stage' option-b.json` prints `"dns"`. If `design-3-dns.json` is missing, do Part 3 first.

## Summary

- Availability is a percentage of time a service works; each extra nine cuts allowed downtime tenfold and costs more, so set an SLO from business requirements and measure it. Inherent availability is MTBF / (MTBF + MTTR), so a faster repair counts as much as fewer failures.
- A single point of failure stops the whole service when it fails; shared dependencies such as power, DNS, identity and key management are common hidden SPOFs.
- Redundancy builds fault tolerance; components in series multiply availabilities, and parallel replicas multiply unavailabilities.
- Redundancy works only across separate failure domains; the 2025 AWS DynamoDB event showed a regional failure domain taking down services that depended on one endpoint.
- Failover clusters, autoscaling groups, redundant power supplies on separate feeds and multicloud designs build replicas; platform diversity (vendor, hardware, virtualization) keeps one shared flaw from reaching every copy, but it can be more apparent than real and adds complexity.
- Past capacity, a server either makes everyone wait or sheds load; shedding early, with 503 and `Retry-After`, keeps accepted requests fast.
- A circuit breaker fails fast when a dependency is down and retries it after a cooldown, stopping one failure from spreading.
- Graceful degradation keeps the most important functions working; degrade features, never security controls.

### Key terms

- **Service level objective (SLO):** A measurable target for how well a service should perform over a stated period.
- **Single point of failure (SPOF):** A component whose failure alone stops the whole service.
- **Redundancy:** Having more than one component able to do the same job, so the service continues when one fails.
- **Fault tolerance:** The ability of a system to keep working, possibly at reduced capacity, when some components fail.
- **Failure domain:** A set of components that a single fault can take down together.
- **Mean time between failures (MTBF):** The average working time between one failure of a repairable component and the next.
- **Mean time to repair (MTTR):** The average time from a component's failure until it works again.
- **Failover cluster:** A group of independent computers (nodes) that keep an application available by taking over the workload of a node that fails.
- **Autoscaling:** A service adding or removing identical servers automatically as demand or health changes, within a set minimum and maximum.
- **Redundant power supplies:** Two or more power supply units in one machine, each able to run it alone.
- **Surge protector:** A device that protects electrical equipment from voltage spikes or dips.
- **Platform diversity:** Using different technologies (vendors, hardware or virtualization) for the same job so one shared flaw cannot take down every copy.
- **Load shedding:** Deliberately rejecting some requests when at capacity, quickly and cheaply, so accepted requests still complete in good time.
- **Circuit breaker:** A component that stops calling a failing dependency after repeated failures, fails fast, and later tries again.
- **Graceful degradation:** Designing a service to keep its most important functions working, at reduced quality, when parts fail or it is overloaded.

## Check your answers

1. **About 18 hours.** 99.9 percent allows about 8.8 hours a year (from the table); design 1 is expected to be down about 27.1 hours. 27.1 minus 8.8 is about 18.3 hours over budget.
2. **The administrative and automation failure domain.** One bad script, one mistaken change or one compromised admin account can break both tenants at once. Real redundancy would need separate change processes, staged rollouts and separately controlled admin access.
3. **Because every component in series must work, and its availability multiplies in.** A WAF at 99.9 percent cuts the whole path by about 0.1 percent. Make it redundant (two instances in different failure domains), and decide in advance whether it fails open or closed; for a security control in the request path, fail-closed with redundancy is usually right.
4. **Because all 40 requests competed for the same 4 workers.** Only the first four were served at once; each later request waited behind the ones ahead of it, so the median user waited several times the 0.2 seconds of work a request needs. If arrivals kept outpacing the workers, the queue would grow without end, each new request would wait longer than the last, and soon every request would pass the client's timeout: slow for everyone, then failed for everyone. Without limits, queuing spreads the delay to everyone instead of turning away the excess.
5. **It fails open:** a user who isn't on a project would see it, and anyone who can slow the authorization service gets the bypass. A safe fallback denies access to protected data with a clear "temporarily unavailable" message, while features that need no authorization (help pages, the status page) keep working.
6. **A rate limit caps each client; load shedding protects the whole service.** A rate limit stops one noisy client or one credential-stuffing source from using more than its share; load shedding protects the server when the *total* is too high, such as a DDoS from thousands of sources each under its limit. You'd want both on the portal's login endpoint.

**Try it answers.**

1. **43.2 minutes of budget, so no.** 0.001 x 43,200 = 43.2 minutes. Fifty minutes of downtime overspent the budget, so the portal missed its monthly SLO. The usual response is to spend the rest of the month on reliability, not new risky changes, until the cause is fixed.
2. The real run printed `availability 99.9794%, about 1.8 hours down a year`, down from 5.3 hours: about 3.5 hours a year saved. The database was the weakest stage, so improving it bought more than any further front-end redundancy would.
3. The real run printed `availability 99.8394%, about 14.1 hours down a year`. One unmodeled 99.9 percent dependency more than doubled expected downtime and wiped out the rack redundancy's gain. SPOFs often sit outside the diagram, in shared services like DNS, identity and key management, so list every dependency a request needs.
4. Both modes print a single line starting `200:  8 responses`, and no `503` line (`grep` printed `1`; the times vary a little by run). With 8 requests, the load fits within 4 workers plus a queue of 4, so shedding never triggers and costs nothing. Load shedding only acts when the service is actually past capacity.
5. The real run printed `6`. Without the breaker, those six users would have waited out a 2-second timeout and then seen an error, and the portal's workers would have been tied up waiting the whole time.
6. **Faster protection, slower recovery.** Following the code's rules, the breaker opens on the first failure (request 3), its trials at requests 7 and 11 fail, and request 15's trial succeeds, so the total waiting falls from 8 seconds to 6. But requests 13 and 14 still get the fallback although search came back at request 13, and in real use a single slow response would open it. A threshold of 1 trades a little waiting for many needless degraded pages; a small threshold above 1, with a time-based cooldown, is the usual compromise.
7. **Option B first.** On its own, a 0.999 DNS stage allows about 8.8 hours of downtime a year (from the first table), while upgrading the database from 0.9995 to 0.9999 saved about 3.5 hours in Part 2. Your output should show option B with the lower downtime. The risk the model doesn't show is independence: two DNS providers managed by the same account, the same people or the same automation share an administrative failure domain, and the AWS event began in DNS automation. Keep them separately administered and test failover, then put the database next on the list, because it's now the largest single stage left.

## Sources and further reading

Sources and facts checked as of November 5, 2026; the AWS summary was checked again on November 8, 2026. The MTBF and MTTR, clustering, autoscaling, power and platform diversity sources were added and checked on November 28, 2026.

- Amazon Web Services, [Summary of the Amazon DynamoDB Service Disruption in the Northern Virginia (US-EAST-1) Region](https://aws.amazon.com/message/101925/) (October 2025): start at 11:48 PM PDT on October 19, end at 2:20 PM PDT on October 20, DynamoDB impact until 2:40 AM; "a latent race condition in the DynamoDB DNS management system"; EC2 launches, NLB health checks failing "even though the underlying NLB node and backend targets were healthy", STS and AWS Management Console sign-in for IAM users among affected services; DNS Planner and Enactor automation disabled worldwide.
- Google, [Site Reliability Engineering, Chapter 4: Service Level Objectives](https://sre.google/sre-book/service-level-objectives/): SLIs, SLOs and SLAs, and the error budget tracked daily or weekly.
- Google, [Site Reliability Engineering, Chapter 22: Addressing Cascading Failures](https://sre.google/sre-book/addressing-cascading-failures/): cascading failure, overload, retries with jittered exponential backoff and retry budgets, small queues, load shedding and graceful degradation.
- Martin Fowler, [CircuitBreaker](https://martinfowler.com/bliki/CircuitBreaker.html) (March 6, 2014): the closed, open and half-open states, the reset timeout before a trial call, tripping on a failure rate, and logging state changes for monitoring.
- NASA Kennedy Space Center reliability notes (Tim Adams), [Formulas: Inherent Availability and Reliability with Constant Failure and Repair Rates](https://extapps.ksc.nasa.gov/Reliability/Documents/170508_FORMULAS_Inherent_Availability_and_Reliability_with_Constant_Failure_and_Repair_Rates.pdf) (document 170508): inherent availability MTBF / (MTBF + MTTR), MTBF a lower-bound and MTTR an upper-bound design parameter; and [Availability: What is it?](https://extapps.ksc.nasa.gov/Reliability/Documents/160727.1_Availability_What_is_it.pdf) (document 160727.1): inherent availability leaves out preventive maintenance, logistics delay and administrative delay, which operational availability includes.
- Microsoft Learn, [Failover Clustering in Windows Server and Azure Local](https://learn.microsoft.com/en-us/windows-server/failover-clustering/failover-clustering-overview) (page dated June 25, 2025): nodes, failover, heartbeat signals, active-active and active-passive.
- Amazon Web Services, [What is Amazon EC2 Auto Scaling?](https://docs.aws.amazon.com/autoscaling/ec2/userguide/what-is-amazon-ec2-auto-scaling.html): Auto Scaling groups with a minimum, maximum and desired size, and replacement of instances that fail health checks.
- Oracle, [Oracle Server X9-2 Service Manual: Servicing Power Supplies (CRU)](https://docs.oracle.com/en/servers/x86/x9-2/service-manual/servicing-power-supplies-cru.html): hot-pluggable "1+1" power supplies that let the system lose a PSU or an AC feed with no loss of availability; replacing one without shutting down while the other works.
- NIST, [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) (OSCAL catalog from github.com/usnistgov/oscal-content): PE-9(1) redundant power cabling, PE-11 emergency power (UPS) and PE-11(2) self-contained alternate power such as generators, SC-29 Heterogeneity and SC-29(1) virtualization techniques; and the NIST glossary entries for [surge protector](https://csrc.nist.gov/glossary/term/Surge_Protector) and [uninterruptible power supply](https://csrc.nist.gov/glossary/term/uninterruptible_power_supply) (from NISTIR 7621 Rev. 1).
- NIST, [SP 800-160 Vol. 2 Rev. 1, Developing Cyber-Resilient Systems](https://csrc.nist.gov/pubs/sp/800/160/v2/r1/final) (December 2021): the Diversity technique, its architectural, design and supply chain approaches, the Windows and Linux and multiple-cloud examples, and the warning that diversity can be more apparent than real.
- CompTIA, [Security+ SY0-801 V8 exam objectives](https://www.comptia.org/en-us/certifications/security/v8/) (Exam Objectives Document Version 2.0): objective 3.4 names platform diversity as vendor platform, hardware and virtualization.

---

Previous: [Third-party integrations](13-03_third-party-integrations.md) (Lesson 13.3)

[Module 13 overview](00_Module_overview.md)

Next: [Backups, RTO and RPO](13-05_backups.md) (Lesson 13.5)
