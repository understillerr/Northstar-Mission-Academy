# Lesson 23.2: Cloud networking and planes

Module 23: Cloud security · about 85 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

In June 2014, the code-hosting company Code Spaces shut down. According to its own notice, reported by Help Net Security and others at the time, it was hit by a DDoS attack along with an extortion demand, and then found messages from the attacker inside its Amazon EC2 control panel. (EC2 is AWS's virtual machine service; its virtual machines are called instances.) The attacker was working in the management console. When Code Spaces changed passwords to take the account back, the attacker, who had already created extra logins, deleted EBS snapshots (copies of virtual disks), S3 buckets (storage containers, which [Cloud storage and databases](23-04_cloud-storage.md) (Lesson 23.4) covers), machine images and instances. Most of the company's data and its offsite backups were gone, because the backups could be deleted from the same console. Help Net Security reported at the time that how the attacker reached the control panel was still unknown.

Network rules around Code Spaces' servers did nothing to stop this, because the damage never touched those servers' network paths. It came through the provider's management interface, which sits on a different plane with its own access rules. Cloud networking needs both halves: virtual networks that control which traffic reaches your workloads, and separate, stronger protection for the interface that can change or delete everything.

## Before you start

- Recall segmentation and zero trust from [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5): every request is checked, and network location alone does not earn trust.
- Recall routing, subnets and the original meaning of control plane and data plane from [Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5) and [IP addressing and subnets](../04_How_data_moves/04-02_ip-addressing.md) (Lesson 4.2).
- Complete [The shared responsibility model](23-01_shared-responsibility.md) (Lesson 23.1); network controls are the customer's layer in IaaS and a shared layer in PaaS, while in SaaS Microsoft's responsibility matrix gives them to the provider.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and curl. Nothing needs root or extra packages. Every output in this lesson was confirmed on November 13, 2026 in WSL2 Ubuntu 24.04.5 with Python 3.12.3 and curl 8.5.0; the lesson was first run on Kali Rolling with Python 3.13.12 and curl 8.20.0. curl's wording for a refused connection differs between versions, so `call.sh` prints curl's exit code instead of its message.

The VPC and NSG files are descriptions, not real networks, and no provider is contacted. The two teaching services listen only on `127.0.0.1:23200` and `127.0.0.1:23201`, start inside their block and stop when it ends. All tokens are fake and labeled `FAKE`.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Describe how a VPC, subnets, route tables and security groups decide whether traffic reaches a workload.
- Evaluate reachability from a network description and find an over-broad rule.
- Explain first-match priority evaluation in an Azure network security group.
- Show that blocking data-plane traffic does not stop control-plane changes, and add a separate control to the management path.

## Virtual networking

### The problem

Joe Doe's (`jdoe`) network plan for the portal has a web subnet and a database subnet. The database security group allows PostgreSQL (the database server software) on port 5432 "from anywhere, temporarily, for the migration." The plan also reuses the default route table for both subnets. Jordan Lee (`jlee`) asks the question that matters: can someone on the internet connect to the research database right now?

### The pieces of a virtual network

A **virtual private cloud (VPC)** is a private, isolated network that you define inside a cloud provider, with your own address range. Azure calls the same idea a virtual network (VNet). In AWS, each subnet is a slice of the address range placed in one availability zone. In Azure, a virtual network and its subnets span every zone in the region, and zone placement is chosen on each resource instead.

A **route table** is a set of routes that decides where traffic leaving a subnet is sent, based on the destination address. Every subnet is associated with exactly one route table. AWS creates a main route table with each VPC, and every new subnet uses it until you change the association. That default is how a database subnet ends up with the same routes as a web subnet without anyone deciding it should.

A **public subnet** is a subnet whose route table has a direct route to an internet gateway, the VPC component that connects the VPC to the internet. AWS's documentation defines it that way, and a private subnet as one without that route. A route alone does not expose an instance: in IPv4 it also needs a public address, and a filter has to allow the traffic. All three conditions must hold.

### Filters: security groups and NSGs

An AWS security group is a stateful filter attached to an instance or network interface. Do not confuse it with the Windows security group from [Active Directory structure](../11_Enterprise_directories/11-01_active-directory.md) (Lesson 11.1); the name is the same, the idea is not. AWS documents several properties that matter for review. Rules can only allow traffic; you cannot write a deny rule. A new group has no inbound rules, so nothing gets in until you add one; it does start with one outbound rule that allows all outbound traffic, which `reach.py` does not model. When several groups are attached, their rules are combined, so any one rule that matches lets traffic in. Stateful means replies to allowed traffic are allowed back automatically. A rule's source can be an address range such as `0.0.0.0/0`, which means every IPv4 address, or another security group, which means "instances that carry that group."

A **network security group (NSG)** is Azure's filter for subnets and network interfaces. Like a security group it is stateful, but its rules work differently. Each rule has a priority from 100 to 4096 and either allows or denies. Azure processes rules from the lowest number up and stops at the first match. Every NSG also has default rules you cannot delete, at priorities 65000 and above: allow traffic within the virtual network, allow Azure's load balancer, and deny all other inbound traffic. Because processing stops at the first match, a broad allow at a low number beats a careful deny at a higher number.

Both kinds of filters are where most cloud network findings live: a database port open to `0.0.0.0/0`, SSH or RDP open to the internet, or a "temporary" rule that stayed. They are also where least privilege applies to networks: name the source that needs access, such as the web tier's security group, not "anywhere."

AWS adds a second, coarser filter that `reach.py` leaves out: the network access control list (network ACL). A network ACL works at the subnet level: it filters all traffic entering or leaving the subnet, and every subnet is associated with one. It is stateless, so allowing a request in does not allow the reply out; return traffic needs its own rule, usually for the ephemeral ports from [TCP, UDP and ports](../04_How_data_moves/04-04_tcp-udp.md) (Lesson 4.4). Each rule has a number and either allows or denies, and AWS evaluates the rules from the lowest number up and applies the first match. The default network ACL that comes with a VPC allows all inbound and outbound traffic, so in many accounts it filters nothing. A custom network ACL starts out blocking all inbound and outbound traffic until you add rules. A reviewer checks both layers: a network ACL deny can block traffic a security group allows, and an allow-all default network ACL means the security groups are doing all the work.

### Worked example: can the internet reach the database?

`vpc.json` describes Joe's plan. `reach.py` answers one question at a time: can this source reach this instance on this port? It implements a small, stated subset of AWS's rules: for an internet source, the subnet needs a route to an internet gateway and the instance needs a public IP; for any source, some security group rule must allow it. It ignores network ACLs, NAT, peering, private endpoints, IPv6 and outbound rules, so a "blocked" answer from it is not a guarantee about a real network. It also prints a finding for any non-web port open to `0.0.0.0/0` in the checked instance's groups. Python's `ipaddress` module does the range check: `ip_address(a) in ip_network(c)` is true when address `a` falls inside the CIDR range `c`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folder ~/m23lab/network if it is not there yet, then work in it
mkdir -p ~/m23lab/network && cd ~/m23lab/network
# Write vpc.json: the example VPC (route tables, subnets, security groups, instances); not a real network
cat > vpc.json <<'EOF'
{"_note": "EXAMPLE VPC description for Northstar, December 2026. Not a real network.",
 "route_tables": {
   "rt-main": [{"dest": "10.20.0.0/16", "target": "local"}, {"dest": "0.0.0.0/0", "target": "igw-EXAMPLE"}],
   "rt-private": [{"dest": "10.20.0.0/16", "target": "local"}]},
 "subnets": {
   "web": {"cidr": "10.20.1.0/24", "route_table": "rt-main"},
   "db": {"cidr": "10.20.2.0/24", "route_table": "rt-main"}},
 "security_groups": {
   "sg-web": [{"port": 443, "source": "0.0.0.0/0"}],
   "sg-db": [{"port": 5432, "source": "0.0.0.0/0"}, {"port": 5432, "source": "sg-web"}]},
 "instances": {
   "portal-web-1": {"subnet": "web", "ip": "10.20.1.10", "public_ip": true, "groups": ["sg-web"]},
   "research-db-1": {"subnet": "db", "ip": "10.20.2.20", "public_ip": true, "groups": ["sg-db"]}}}
EOF
# Write reach.py: answers "can SOURCE reach INSTANCE on PORT?" with a teaching subset of the AWS VPC rules
cat > reach.py <<'EOF'
"""Can SOURCE reach INSTANCE on PORT? A teaching subset of AWS VPC rules:
route table to an internet gateway + public IP for internet sources; security groups are
allow-only and aggregated; a source may be a CIDR or another security group.
Not modeled: network ACLs, NAT, peering, endpoints, IPv6, outbound rules."""
import ipaddress, json, sys
vpc = json.load(open(sys.argv[1]))
src, name, port = sys.argv[2], sys.argv[3], int(sys.argv[4])
inst = vpc['instances'][name]
subnet = vpc['subnets'][inst['subnet']]
def src_ip():
    return '203.0.113.50' if src == 'internet' else vpc['instances'][src]['ip']
def sg_allows():
    for g in inst['groups']:
        for r in vpc['security_groups'][g]:
            if r['port'] != port: continue
            if r['source'].startswith('sg-'):
                if src != 'internet' and r['source'] in vpc['instances'][src]['groups']:
                    return 'rule %s from %s' % (g, r['source'])
            elif ipaddress.ip_address(src_ip()) in ipaddress.ip_network(r['source']):
                return 'rule %s from %s' % (g, r['source'])
    return None
reasons = []
if src == 'internet':
    routes = vpc['route_tables'][subnet['route_table']]
    if not any(r['target'].startswith('igw') for r in routes): reasons.append('no route to an internet gateway')
    if not inst['public_ip']: reasons.append('no public IP')
rule = sg_allows()
if not rule: reasons.append('no security group rule allows it')
print('%s -> %s:%d  %s' % (src, name, port, 'REACHABLE via ' + rule if not reasons else 'blocked: ' + '; '.join(reasons)))
for g in inst['groups']:
    for r in vpc['security_groups'][g]:
        if r['source'] == '0.0.0.0/0' and r['port'] not in (80, 443):
            print('  FINDING %s allows port %d from 0.0.0.0/0' % (g, r['port']))
EOF
# Can the internet reach the database on port 5432?
python3 reach.py vpc.json internet research-db-1 5432
# Can the web server reach the database on port 5432?
python3 reach.py vpc.json portal-web-1 research-db-1 5432
)
```
```text
internet -> research-db-1:5432  REACHABLE via rule sg-db from 0.0.0.0/0
  FINDING sg-db allows port 5432 from 0.0.0.0/0
portal-web-1 -> research-db-1:5432  REACHABLE via rule sg-db from 0.0.0.0/0
  FINDING sg-db allows port 5432 from 0.0.0.0/0
```

The answer is yes. The database subnet uses `rt-main`, which routes `0.0.0.0/0` to the internet gateway, the instance has a public IP, and `sg-db` allows 5432 from `0.0.0.0/0`. The second query shows the web server can also reach it, but through the same broad rule. The `sg-db` rule that allows `sg-web` also matches, but it adds nothing: security group rules are combined, and any matching rule allows the traffic. `reach.py` prints the first matching rule it finds only to name one; order does not matter in AWS.

The next block fixes the plan in two steps. `vpc-sgfix.json` only removes the `0.0.0.0/0` rule. `vpc-fixed.json` also moves the database subnet to `rt-private` and removes its public IP.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/network
# Write two fixed copies: vpc-sgfix.json (database group allows only sg-web) and vpc-fixed.json (also private route table, no public IP)
python3 - <<'EOF'
import json
v = json.load(open('vpc.json'))
v['security_groups']['sg-db'] = [{"port": 5432, "source": "sg-web"}]
json.dump(v, open('vpc-sgfix.json', 'w'), indent=1)
v['subnets']['db']['route_table'] = 'rt-private'
v['instances']['research-db-1']['public_ip'] = False
json.dump(v, open('vpc-fixed.json', 'w'), indent=1)
EOF
# Internet to database again, with only the security group fixed
python3 reach.py vpc-sgfix.json internet research-db-1 5432
# Internet to database with every fix in place
python3 reach.py vpc-fixed.json internet research-db-1 5432
# Web server to database with every fix: this path must still work
python3 reach.py vpc-fixed.json portal-web-1 research-db-1 5432
)
```
```text
internet -> research-db-1:5432  blocked: no security group rule allows it
internet -> research-db-1:5432  blocked: no route to an internet gateway; no public IP; no security group rule allows it
portal-web-1 -> research-db-1:5432  REACHABLE via rule sg-db from sg-web
```

The security group fix alone blocks the internet. The full fix blocks it for three independent reasons, and the web server still reaches the database through the `sg-web` rule. The extra layers matter because each one can be undone by a later change. If someone re-adds a broad rule during the next migration, a private route table and no public IP still keep the database off the internet. That is defense in depth applied to a network description.

The picture sets reach.py's three conditions side by side for the original plan and the fixed one.

![The three conditions reach.py requires before the internet can reach research-db-1 on port 5432, in jdoe's original plan and in vpc-fixed.json. Original plan: the db subnet uses rt-main, which routes 0.0.0.0/0 to igw-EXAMPLE; the instance has a public IP; and sg-db allows 5432 from 0.0.0.0/0. All three hold, so the internet reaches the database. Fixed plan: the db subnet uses rt-private with only the local route; there is no public IP; and sg-db allows 5432 only from sg-web. All three fail, so the internet is blocked for three independent reasons, while portal-web-1 still reaches the database through the sg-web rule](assets/23-02-path.svg)

### Worked example: NSG priority order

Northstar may also run part of the stack in Azure. `nsg.json` holds two custom rules for the database subnet, written by different people, plus the three documented inbound defaults. `nsg.py` implements first-match evaluation by priority, with service-tag sources only. A service tag is a name Azure maintains for a group of addresses, such as `Internet`, `VirtualNetwork` or `AzureLoadBalancer`, so you don't list the addresses yourself. `sorted(..., key=lambda r: r['priority'])` puts the rules in priority order before the loop looks for the first match.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/network
# Write nsg.json: an example Azure NSG for the database subnet, custom rules plus the inbound defaults
cat > nsg.json <<'EOF'
{"_note": "EXAMPLE Azure NSG for the database subnet. Custom rules plus the documented inbound defaults.",
 "rules": [
  {"name": "AllowPostgresFromAnywhere", "priority": 300, "port": "5432", "source": "Internet", "access": "Allow"},
  {"name": "DenyPostgresFromInternet", "priority": 4000, "port": "5432", "source": "Internet", "access": "Deny"},
  {"name": "AllowVNetInBound", "priority": 65000, "port": "*", "source": "VirtualNetwork", "access": "Allow"},
  {"name": "AllowAzureLoadBalancerInBound", "priority": 65001, "port": "*", "source": "AzureLoadBalancer", "access": "Allow"},
  {"name": "DenyAllInbound", "priority": 65500, "port": "*", "source": "*", "access": "Deny"}]}
EOF
# Write nsg.py: checks the rules lowest priority number first and stops at the first match
cat > nsg.py <<'EOF'
"""Teaching subset of Azure NSG inbound evaluation: lowest priority number first, first match wins.
Sources are service-tag names or '*'. Not modeled: CIDRs, application security groups, outbound."""
import json, sys
rules = sorted(json.load(open(sys.argv[1]))['rules'], key=lambda r: r['priority'])
source, port = sys.argv[2], sys.argv[3]
for r in rules:
    if r['source'] in (source, '*') and r['port'] in (port, '*'):
        print('%s port %s: %s by %s (priority %d)' % (source, port, r['access'].upper(), r['name'], r['priority']))
        break
EOF
# Which rule decides Internet traffic to port 5432?
python3 nsg.py nsg.json Internet 5432
# Which rule decides Internet traffic to port 22?
python3 nsg.py nsg.json Internet 22
# Which rule decides traffic from inside the virtual network to port 5432?
python3 nsg.py nsg.json VirtualNetwork 5432
)
```
```text
Internet port 5432: ALLOW by AllowPostgresFromAnywhere (priority 300)
Internet port 22: DENY by DenyAllInbound (priority 65500)
VirtualNetwork port 5432: ALLOW by AllowVNetInBound (priority 65000)
```

Internet traffic to 5432 is allowed by the priority-300 rule. The deny at 4000 is never reached. Port 22 falls through to `DenyAllInbound`, and traffic from inside the virtual network matches `AllowVNetInBound`. Reading an NSG means sorting by priority first; reading it top to bottom in whatever order a tool shows can give the wrong answer.

### Check your understanding

1. Explain to a colleague the three conditions `reach.py` needs before the internet can reach an instance.
2. Before the fix, `reach.py` named the `0.0.0.0/0` rule as the one that let the web server reach the database, yet the database's group also has a rule for `sg-web`. Explain to a colleague why both rules allow that traffic and why the result named only one.
3. A colleague is sure the NSG deny at priority 4000 blocks internet traffic to 5432. Explain why it didn't.

## Control and data planes

### The problem

After the network fix, Joe says the database is safe: nothing on the internet can reach port 5432. Code Spaces' servers were not reachable either, in the sense that mattered. Their attacker never needed to reach them, because the management console could delete them. What protects Northstar's database from its own management interface?

### Two planes in the cloud

[Routing and translation](../04_How_data_moves/04-05_routing-and-nat.md) (Lesson 4.5) introduced the control plane and data plane for routers: one decides, the other forwards. Cloud providers use the same words for services. AWS's fault isolation whitepaper defines the control plane as the administrative and configuration APIs used to create, read, update, delete and list resources. The data plane provides the service's primary function. Launching an instance is a control-plane action; the running instance serving requests is the data plane. Reading a database row is data plane; deleting the database, changing its firewall or sharing its snapshot is control plane.

The planes have different entry points and different credentials. Data-plane traffic arrives at your workload's address and passes your security groups. Control-plane calls go by default to the provider's public management endpoints, from a console or an API client, authenticated by cloud identities. A security group on the database does not filter calls to the provider's API, because those calls never pass through it.

Workloads can also reach provider services without crossing the internet. In AWS that is a VPC endpoint: a gateway endpoint, available for Amazon S3 and DynamoDB (a database service), is a target in your route table, and an interface endpoint, built on AWS PrivateLink, places a network interface with a private address in your subnet. Azure's equivalent is a private endpoint, a network interface with a private address from your virtual network that connects to a service through Azure Private Link. The endpoint is one more thing to review. An AWS endpoint policy decides who can use the endpoint for which actions, and the default policy allows everything. An Azure private endpoint does not by itself turn off the service's public access.

So the control plane needs its own controls. Microsoft's and AWS's guidance converge on the same list: strong authentication with multifactor authentication for every human with management access, separate identities for management and for applications, least privilege, and logging of every management call, which [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5) covers. [Segmentation and zero trust](../06_Network_defenses/06-05_zero-trust.md) (Lesson 6.5)'s zero trust idea applies directly: a management request should be judged by who is making it and how they proved it, not by where it comes from. Code Spaces' notice also shows a design lesson: backups that the same console can delete are not protected from whoever holds that console. Separate backup storage is covered in *Cloud incident response and cleanup*.

AWS also notes a resilience difference. Data planes are intentionally simpler, with fewer dependencies, so in its words "broad failure events are statistically less likely to occur in the data plane than the control plane." Designs that need the control plane to recover, such as launching new instances during an outage, depend on the less reliable part.

### Worked example: block the data plane, change the control plane

`planes.py` runs two small loopback services. The management API on port 23200 lists and deletes fake database snapshots and accepts only the management token. The data service on 23201 returns one fake record and accepts only the data token. `call.sh` prints each request and its status, or `connection failed` with curl's exit code; curl's own message for that is worded differently in different versions.

A few shell details are new. In `start-planes.sh`, `&` starts each service in the background and `$!` holds the process ID of the command just started; the script collects the IDs in `pids`, and the `trap ... EXIT` from [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2) stops them when the subshell ends. `start` waits up to five seconds for the service to print `READY` and accept a connection (`/dev/tcp/127.0.0.1/PORT` is a bash feature that opens a TCP connection). If that never happens, for example because another program already holds the port, it prints `mgmt failed to start` or `data failed to start` and runs `exit 1`, which ends only the `( ... )` subshell, so your terminal stays open. `source` runs the file in the current shell, so `start` and the trap exist there. In `call.sh`, `--noproxy '*'` stops a proxy setting from catching loopback requests, `-sS` hides the progress meter, `-m 3` gives up after three seconds, `-w ' HTTP %{http_code}'` appends the status code, and `${5:+...}` adds the MFA header only when a fifth argument is given.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/network
# Write planes.py: a fake management API (control plane, port 23200) and a fake data service (data plane, port 23201), each with its own FAKE credential
cat > planes.py <<'EOF'
"""Two loopback services with separate FAKE credentials.
Management API (control plane) on 23200: list and delete fake snapshots.
Data service (data plane) on 23201: serve one fake record."""
import http.server, json, sys, threading
from pathlib import Path
STATE = Path('planes-state.json')
MGMT_TOKEN, DATA_TOKEN, OTP = 'mgmt-FAKE-jdoe-0001', 'data-FAKE-app-0001', 'FAKE-OTP-424242'
class Base(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, code, obj):
        b = (json.dumps(obj, sort_keys=True) + '\n').encode()
        self.send_response(code); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
class Mgmt(Base):
    def check(self):
        if self.headers.get('Authorization') != 'Bearer ' + MGMT_TOKEN: return self.reply(403, {'error': 'not a management credential'})
        if json.loads(STATE.read_text())['require_mfa'] and self.headers.get('X-Lab-MFA') != OTP:
            return self.reply(401, {'error': 'second factor required'})
        return True
    def do_GET(self):
        if self.check() is True: self.reply(200, {'snapshots': json.loads(STATE.read_text())['snapshots']})
    def do_DELETE(self):
        if self.check() is not True: return
        s = json.loads(STATE.read_text()); name = self.path.rsplit('/', 1)[-1]
        if name not in s['snapshots']: return self.reply(404, {'error': 'no such snapshot'})
        s['snapshots'].remove(name); STATE.write_text(json.dumps(s)); self.reply(200, {'deleted': name})
class Data(Base):
    def do_GET(self):
        if self.headers.get('Authorization') != 'Bearer ' + DATA_TOKEN: return self.reply(403, {'error': 'not a data credential'})
        self.reply(200, {'record': 'FAKE-research-record-1'})
which = sys.argv[1]
port, handler = (23200, Mgmt) if which == 'mgmt' else (23201, Data)
srv = http.server.HTTPServer(('127.0.0.1', port), handler)
print('READY', flush=True)
srv.serve_forever()
EOF
# Write start-planes.sh: a start function that runs one service in the background, waits until it answers, and stops them all when the block ends
cat > start-planes.sh <<'EOF'
pids=""
trap 'for p in $pids; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done' EXIT
start() {
  python3 -u planes.py "$1" > "$1.log" 2>&1 & pids="$pids $!"
  for attempt in $(seq 1 50); do
    if grep -qx READY "$1.log" 2>/dev/null && (echo > /dev/tcp/127.0.0.1/"$2") 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  echo "$1 failed to start"; exit 1
}
EOF
# Write call.sh: sends one request with a token (and optional second factor) and prints the HTTP status and body
cat > call.sh <<'EOF'
# call.sh METHOD PORT PATH TOKEN [MFA]: print the HTTP status and body, or curl's exit code if it could not connect.
# (curl's own error wording changes between versions, so it is not printed.)
out=$(curl --noproxy '*' -sS -m 3 -X "$1" -H "Authorization: Bearer $4" ${5:+-H "X-Lab-MFA: $5"} \
  -w ' HTTP %{http_code}' "http://127.0.0.1:$2$3" 2>/dev/null) || out="connection failed (curl exit $?)"
echo "$1 :$2$3 -> $(printf '%s' "$out" | tr '\n' ' ' | tr -s ' ' | sed 's/ after [0-9]* ms//')"
EOF
# Reset the state file: second factor off, two fake snapshots
printf '{"require_mfa": false, "snapshots": ["db-snap-2026-12-06", "db-snap-2026-12-07"]}\n' > planes-state.json
# Load the start function into this shell
source ./start-planes.sh
# Start the management API and the data service
start mgmt 23200; start data 23201
# Read the record from the data service with the data credential
bash call.sh GET 23201 /record data-FAKE-app-0001
# Try to list snapshots on the management API with the data credential
bash call.sh GET 23200 /snapshots data-FAKE-app-0001
# Print a separator line
echo '-- data plane blocked (data service stopped, as if its port were firewalled) --'
# Stop the data service (the second process started) and wait for it to exit
kill $(echo $pids | cut -d' ' -f2); wait $(echo $pids | cut -d' ' -f2) 2>/dev/null || true
# Try the data service again, now that it is down
bash call.sh GET 23201 /record data-FAKE-app-0001
# Delete a snapshot through the management API with the management credential: the control plane still works
bash call.sh DELETE 23200 /snapshots/db-snap-2026-12-06 mgmt-FAKE-jdoe-0001
)
```
```text
GET :23201/record -> {"record": "FAKE-research-record-1"} HTTP 200
GET :23200/snapshots -> {"error": "not a management credential"} HTTP 403
-- data plane blocked (data service stopped, as if its port were firewalled) --
GET :23201/record -> connection failed (curl exit 7)
DELETE :23200/snapshots/db-snap-2026-12-06 -> {"deleted": "db-snap-2026-12-06"} HTTP 200
```

The data token reads the record and is refused by the management API with 403. Separate credentials for each plane already help: a leaked application token cannot delete anything. Then the block stops the data service (the second ID in `pids`), standing in for a firewall rule that blocks its port. The data request now fails to connect: exit code 7 is curl's code for "Failed to connect to host." The management API still accepts a DELETE with the management token, and a snapshot is gone. Closing the data path did nothing for the control path.

The fix belongs on the management path itself. The next block turns on a second-factor requirement, a fake one-time code in a header that stands in for multifactor authentication.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/network
# Reset the state file: second factor now required, two fake snapshots
printf '{"require_mfa": true, "snapshots": ["db-snap-2026-12-06", "db-snap-2026-12-07"]}\n' > planes-state.json
# Load the start function into this shell
source ./start-planes.sh
# Start only the management API
start mgmt 23200
# Try the same delete with the management credential but no second factor
bash call.sh DELETE 23200 /snapshots/db-snap-2026-12-06 mgmt-FAKE-jdoe-0001
# List snapshots with the credential and the second factor
bash call.sh GET 23200 /snapshots mgmt-FAKE-jdoe-0001 FAKE-OTP-424242
)
```
```text
DELETE :23200/snapshots/db-snap-2026-12-06 -> {"error": "second factor required"} HTTP 401
GET :23200/snapshots -> {"snapshots": ["db-snap-2026-12-06", "db-snap-2026-12-07"]} HTTP 200
```

The same token alone now gets 401 and deletes nothing. With the code, a read succeeds and both snapshots are still listed. This is a model, not real MFA: the code never changes and travels in a header. It shows where the control has to sit. In a real cloud account, that means MFA on every console and API identity that can change resources, plus limits on which identities can delete backups at all.

### Check your understanding

4. A colleague stopped the data service and expected the snapshot to be safe. Explain why the deletion still went through.
5. Give one example of a control-plane action and one data-plane action for a managed database.
6. A developer asks why the data token got a 403 from the management API instead of working everywhere. Explain the design idea that refusal shows.

## Common mistakes

**Trusting the security group to protect everything.** It filters traffic to the workload, not calls to the provider's management API.

**Leaving a "temporary" `0.0.0.0/0` rule.** Name the source that needs access, such as the web tier's security group, and remove broad rules when the task ends.

**Relying on one network control.** Route table, public address and filter rules are independent layers; keep all three tight.

**Reading NSG rules in display order.** Sort by priority; the first match wins, so a low-number allow beats a later deny.

**Keeping backups deletable from the same console.** A control-plane compromise can delete the backups too.

## Try it

This exercise takes about 25 minutes. Work in `~/m23lab/network` after the worked examples. Parts 1 to 4 use files the worked examples made (`vpc.json`, `vpc-fixed.json`, `reach.py`, `nsg.json`, `nsg.py`, `planes.py`, `start-planes.sh`, `call.sh`). If any is missing, or you get `No such file or directory`, rerun the worked examples' blocks in order; each one rewrites its own files, so running them again is safe. Nothing here needs sudo, an install or the network unless curl is missing (see Part 3).

**Part 1: Check the fixed web server**

Purpose: read a reachability answer and say which layer decides it.

Do: using the fixed description, check whether the internet can reach `portal-web-1` on 443 and on 22. Explain each answer.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/network
# Can the internet reach the web server on 443 (HTTPS)?
python3 reach.py vpc-fixed.json internet portal-web-1 443
# Can the internet reach the web server on 22 (SSH)?
python3 reach.py vpc-fixed.json internet portal-web-1 22
)
```
```text
internet -> portal-web-1:443  REACHABLE via rule sg-web from 0.0.0.0/0
internet -> portal-web-1:22  blocked: no security group rule allows it
```

Expected: 443 is reachable through the `sg-web` rule and 22 is blocked because no security group rule allows it. The output above is the captured run.

If it differs: `No such file or directory` means `vpc-fixed.json` or `reach.py` is missing; rerun the worked examples' blocks. A `KeyError` naming `portal-web-1` means the instance name was mistyped.

**Part 2: Reorder an NSG rule**

Purpose: see that priority numbers, not display order, decide an NSG.

Do: in a copy of the NSG, move `AllowPostgresFromAnywhere` from priority 300 to 4100 and evaluate internet traffic to 5432 again. The block writes the copy `nsg-reordered.json` and leaves `nsg.json` untouched, so there is nothing to undo. What changed and why?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/network
# Copy nsg.json to nsg-reordered.json with the Allow rule's priority changed from 300 to 4100
python3 - <<'EOF'
import json
n = json.load(open('nsg.json'))
n['rules'][0]['priority'] = 4100
json.dump(n, open('nsg-reordered.json', 'w'), indent=1)
EOF
# Which rule decides Internet traffic to 5432 now?
python3 nsg.py nsg-reordered.json Internet 5432
)
```
```text
Internet port 5432: DENY by DenyPostgresFromInternet (priority 4000)
```

Expected: one line, a DENY by `DenyPostgresFromInternet` at priority 4000, as in the captured output above.

If it differs: if you still see ALLOW at 300, the copy was not written or you evaluated `nsg.json` instead of `nsg-reordered.json`. The script changes the first rule in the file, so if you rebuilt `nsg.json` with a different rule order, rerun the NSG worked example block first. Running this part twice gives the same result.

**Part 3: Wrong credential plus a valid code**

Purpose: check that the second factor adds to the credential check instead of replacing it.

Do: with the second factor required, try to delete the other snapshot using the data token plus a valid code. Then list the snapshots. The block resets `planes-state.json` first, so you can repeat it. What does this show?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/network
# Reset the state file: second factor required, two fake snapshots
printf '{"require_mfa": true, "snapshots": ["db-snap-2026-12-06", "db-snap-2026-12-07"]}\n' > planes-state.json
# Load the start function into this shell
source ./start-planes.sh
# Start only the management API
start mgmt 23200
# Try a delete with the data credential plus the second factor
bash call.sh DELETE 23200 /snapshots/db-snap-2026-12-07 data-FAKE-app-0001 FAKE-OTP-424242
# List the snapshots to see whether anything was deleted
bash call.sh GET 23200 /snapshots mgmt-FAKE-jdoe-0001 FAKE-OTP-424242
)
```
```text
DELETE :23200/snapshots/db-snap-2026-12-07 -> {"error": "not a management credential"} HTTP 403
GET :23200/snapshots -> {"snapshots": ["db-snap-2026-12-06", "db-snap-2026-12-07"]} HTTP 200
```

Expected: the DELETE gets 403 `not a management credential`, and the list still shows both snapshots, as in the captured output above.

If it differs: `mgmt failed to start` means port 23200 was busy, usually because another program, or a service left over from an interrupted run, is using it. The `exit 1` ends only the block's subshell, so your terminal stays open. `cat mgmt.log` shows Python's error. Stop the other program (a `planes.py` left from an interrupted run stops with `pkill -f planes.py`), then run the block again. If every call prints `connection failed (curl exit 127)`, curl is not installed (127 is the shell's code for a command it cannot find). The next command changes the system, needs internet and sudo, and is for WSL2 or the lab guest only:

**Linux**
```
# Install curl
sudo apt install curl
```

**Part 4: Write the design-review finding**

Purpose: turn tool output into a finding Joe can act on.

Do: collect the evidence for the original plan into `evidence-db.txt`. The block rewrites the file each time, so it is safe to repeat. Then, in your own notes, write a finding with five lines: the rule broken, the evidence (quote lines from the file), the risk, the fix, and the owner to ask.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/network
# Group the next commands so all their output goes into evidence-db.txt (the } line)
{
  # Write a heading line
  echo 'Design-review evidence: research-db-1 in the original plan (vpc.json)'
  # Record the original plan's reach answer, indented two spaces by sed
  python3 reach.py vpc.json internet research-db-1 5432 | sed 's/^/  /'
  # Record the database's subnet, route table, public IP and security group rules from vpc.json
  python3 - vpc.json <<'EOF'
import json, sys
v = json.load(open(sys.argv[1]))
db = v['instances']['research-db-1']
sub = v['subnets'][db['subnet']]
routes = v['route_tables'][sub['route_table']]
print('  subnet %s uses %s with routes %s' % (db['subnet'], sub['route_table'], json.dumps(routes)))
print('  public IP: %s' % db['public_ip'])
for g in db['groups']:
    print('  %s rules: %s' % (g, json.dumps(v['security_groups'][g])))
EOF
} > evidence-db.txt
# Show the evidence file
cat evidence-db.txt
)
```
```text
Design-review evidence: research-db-1 in the original plan (vpc.json)
  internet -> research-db-1:5432  REACHABLE via rule sg-db from 0.0.0.0/0
    FINDING sg-db allows port 5432 from 0.0.0.0/0
  subnet db uses rt-main with routes [{"dest": "10.20.0.0/16", "target": "local"}, {"dest": "0.0.0.0/0", "target": "igw-EXAMPLE"}]
  public IP: True
  sg-db rules: [{"port": 5432, "source": "0.0.0.0/0"}, {"port": 5432, "source": "sg-web"}]
```

Expected: a title line, then the two `reach.py` lines the first worked example printed for this query, indented, then the `db` subnet's route table and routes, the public IP setting and the `sg-db` rules.

If it differs: if the `reach.py` lines say blocked, `vpc.json` was changed; rerun the first worked example block, which rewrites it. Compare your finding with the model under Check your answers.

**Part 5: Answer Joe's claim that the database is safe**

Purpose: make the control-plane decision in writing.

Do: no command. Joe says the fixed network makes the database safe. Write three or four sentences back: what the network fix does protect, what it does not, which controls you ask for on the management path, and which one comes first and why. Use the planes worked examples as evidence.

Expected: your note names the control plane as a separate path, asks for at least MFA on management identities and a limit on who can delete backups, and gives an order with a reason.

If it differs: if your note only talks about ports and security groups, reread Two planes in the cloud and the 403 and 401 results above.

## Summary

- A VPC or VNet is your private address space; route tables decide where subnet traffic goes, and each subnet has exactly one.
- A subnet is public when its route table points at an internet gateway; exposure also needs a public address and an allowing filter.
- AWS security groups are allow-only and combined; Azure NSGs use allow and deny with first-match priority order.
- AWS network ACLs filter at the subnet level, are stateless and use numbered allow and deny rules; the default one allows all traffic.
- Name specific sources instead of `0.0.0.0/0`, and layer route, address and filter controls.
- The control plane manages resources through the provider's API; the data plane is the service doing its job.
- Network rules on a workload do not protect the control plane; it needs strong identity, MFA, least privilege and logging.

### Key terms

- **Virtual private cloud (VPC):** a private, isolated network you define inside a cloud provider with your own address range; Azure's equivalent is a virtual network.
- **Route table:** a set of routes that decides where traffic leaving a subnet is sent; each subnet uses exactly one.
- **Public subnet:** a subnet whose route table has a direct route to an internet gateway.
- **Network security group (NSG):** an Azure filter of allow and deny rules, processed by priority with the first match winning, plus default rules that cannot be deleted.

## Check your answers

1. **A route to an internet gateway, a public IP and an allowing security group rule.** All three must hold; removing any one blocks the internet in this model.
2. **Rules are combined and any match allows.** Both rules match the web server's traffic, and either one alone would allow it. `reach.py` stops at the first match it finds and names that one, here `0.0.0.0/0`.
3. **Processing stops at the first match.** The allow at priority 300 matched first.
4. **The deletion was a control-plane call.** It went to the management API, which the data-plane block does not touch.
5. **Control plane: deleting the database, changing its firewall or sharing a snapshot. Data plane: reading or writing rows.** The first group changes the resource; the second uses it.
6. **Separate credentials per plane.** A leaked application credential cannot perform management actions.

**Try it answers.**

1. The run printed `REACHABLE via rule sg-web from 0.0.0.0/0` for 443 and `blocked: no security group rule allows it` for 22. **443 is intended; 22 has no rule.** The web subnet still routes to the internet gateway and has a public IP, so the security group is the only thing keeping SSH closed. Management access should come through a controlled path, not an open port.
2. The run printed `DENY by DenyPostgresFromInternet (priority 4000)`. **The deny now comes first.** Only the order changed, and the decision flipped. Two people's rules interacted through priority numbers, which is why NSG reviews sort by priority.
3. The run printed 403 `not a management credential` and then both snapshots. **A second factor does not upgrade the wrong credential.** The MFA check only applies after the management credential is accepted, so the data token is still refused and nothing was deleted.
4. **A model finding.** Rule: a database port must not be open to `0.0.0.0/0`, and a database subnet should not route to the internet gateway or carry a public IP. Evidence: `internet -> research-db-1:5432  REACHABLE via rule sg-db from 0.0.0.0/0`, the `db` subnet on `rt-main` with a `0.0.0.0/0` route to `igw-EXAMPLE`, and a public IP. Risk: anyone on the internet can try to log in to the research database or exploit its server software. Fix: keep only the `sg-web` source, move the subnet to `rt-private` and remove the public IP; the second worked example shows the web tier keeps its access. Owner: Joe, with a date by which the temporary migration rule is removed.
5. **The network fix protects the data path, not the management path.** A model note: "The fix stops internet traffic to 5432, but snapshots can still be deleted through the management API, as the DELETE with the management token showed while the data service was blocked. Please require MFA on every identity that can change or delete the database and its snapshots, limit delete rights on backups to as few identities as possible, and log management calls. MFA and the delete limit come first because they stop the Code Spaces path; logging tells us afterward but prevents nothing."

## Sources and further reading

Sources checked as of November 19, 2026. The VPC, NSG, services and tokens are made-up teaching examples.

- Help Net Security, [Code hosting Code Spaces destroyed by extortion hack attack](https://www.helpnetsecurity.com/2014/06/19/code-hosting-code-spaces-destroyed-by-extortion-hack-attack/) (June 19, 2014): the DDoS and extortion, the attacker's control panel access and backup logins, the deletions and the shutdown; the access method unknown.
- AWS, [Control planes and data planes (AWS Fault Isolation Boundaries whitepaper)](https://docs.aws.amazon.com/whitepapers/latest/aws-fault-isolation-boundaries/control-planes-and-data-planes.html): definitions, the EC2 example and why data planes are more reliable.
- Amazon VPC User Guide, [Subnets for your VPC](https://docs.aws.amazon.com/vpc/latest/userguide/configure-subnets.html): public and private subnets and route table association.
- Amazon VPC User Guide, [Route tables](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Route_Tables.html): routes, targets and the main route table.
- Amazon VPC User Guide, [Security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html): allow-only rules, no inbound rules but an allow-all outbound rule in a new group, and aggregation of multiple groups.
- Amazon VPC User Guide, [Control traffic to your AWS resources using security groups](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html): stateful behavior.
- Microsoft Learn, [Azure network security groups overview](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview): priorities 100 to 4096, first-match processing, default rules and stateful flows.
- Amazon VPC User Guide, [Control subnet traffic with network access control lists](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html): subnet level, stateless, numbered allow and deny rules evaluated from the lowest number.
- Amazon VPC User Guide, [Default network ACL for a VPC](https://docs.aws.amazon.com/vpc/latest/userguide/default-network-acl.html): the default network ACL allows all traffic in and out.
- Amazon VPC User Guide, [Create a network ACL for your VPC](https://docs.aws.amazon.com/vpc/latest/userguide/create-network-acl.html): the initial rules of a custom network ACL block all inbound and outbound traffic.
- AWS PrivateLink, [AWS PrivateLink concepts](https://docs.aws.amazon.com/vpc/latest/privatelink/concepts.html): interface and gateway endpoints, traffic staying within the AWS network, and endpoint policies with an allow-all default.
- AWS PrivateLink, [Gateway endpoints](https://docs.aws.amazon.com/vpc/latest/privatelink/gateway-endpoints.html): gateway endpoints for Amazon S3 and DynamoDB without an internet gateway or NAT device.
- Microsoft Learn, [What is a private endpoint?](https://learn.microsoft.com/en-us/azure/private-link/private-endpoint-overview): a network interface with a private address that connects to a Private Link service, and that it does not by itself restrict public access.
- Microsoft Learn, [Shared responsibility in the cloud](https://learn.microsoft.com/en-us/azure/security/fundamentals/shared-responsibility): the responsibility matrix, including network controls by service model.
- Microsoft Learn, [What is Azure Virtual Network?](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-overview): virtual networks and subnets span all availability zones in a region.
- curl, [curl man page](https://curl.se/docs/manpage.html): exit code 7, failed to connect to host.

---

Previous: [The shared responsibility model](23-01_shared-responsibility.md) (Lesson 23.1)

[Module 23 overview](00_Module_overview.md)

Next: [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3)
