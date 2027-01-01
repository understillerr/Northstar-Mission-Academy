# Lesson 12.8: Threat modeling

Module 12: Threats, attacks and threat modeling · about 115 minutes · status: reviewed · facts checked 2026-11-05

## Why this matters

Every attack in this module so far was found after it happened, in logs. Each one also had a moment, long before, when someone could have asked "what could go wrong here?" and changed the design: the vendor account that didn't need to be shared, the admin panel that didn't need to listen on every address, the SSH server that didn't need passwords, the export page that needed one more check. Fixing those in a design meeting costs an hour. Fixing them after an incident costs weeks.

Asking that question in a structured way is **threat modeling**: analyzing a system's design to find what can go wrong, deciding what to do about it, and checking the result. The Threat Modeling Manifesto, written by a group of practitioners, defines threat modeling as analyzing representations of a system to highlight concerns about security and privacy, and boils it down to four questions: What are we working on? What can go wrong? What are we going to do about it? Did we do a good enough job? CISA's Secure by Design guidance asks software makers to threat-model their products during development for the same reason.

This lesson teaches the three tools that answer the first two questions: data-flow diagrams with trust boundaries, STRIDE with abuse cases, and attack trees. You'll model Northstar's research portal, the system this module's Mission asks you to defend, using small scripts and the free Graphviz tool. The next lesson answers the third question: choosing controls.

## Before you start

No earlier lesson is required, but this one recaps these:

- A Linux terminal: the WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3, jq 1.7.1, and Ubuntu's Graphviz package 2.42.2, which reports itself as version 2.43.0 when you run `dot -V`) in November 2026.
- Data-flow diagrams and trust boundaries, from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): boxes for systems, arrows for data in the direction connections start, and lines where trust changes.
- Attack graphs and attack paths, and breaking the shortest path first, from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7).
- This module's attacks, which supply the "what can go wrong" examples: [Credential attacks](12-02_credential-attacks.md) (Lesson 12.2), [Session theft and network interception](12-03_session-theft.md) (Lesson 12.3), [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4) and [From foothold to impact](12-06_attack-progression.md) (Lesson 12.6).
- Reading and editing JSON, and `jq`, from [Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3) (install `jq` with `sudo apt install jq` if you skipped it; only Try it uses it).
- Graphviz, a free graph-drawing tool, for one block. Check with `dot -V`; if that says `command not found`, install it once before the drawing step. If you can't install software, skip only the `dot -Tsvg` line later: the `.dot` text file the helper writes still holds the whole model, and the lesson shows you how to read it. The next command changes the system and is for WSL2 or the lab guest only:

**Linux**
```
# Install Graphviz
sudo apt install graphviz
```

**If you have not read one of these, this is enough to start:**

- [Session theft and network interception](12-03_session-theft.md) (Lesson 12.3): A session cookie stands in for a finished login, so whoever steals it is logged in. An adversary-in-the-middle (AitM) proxy passes a real login through and keeps the cookie. An infostealer is malware that copies cookies from the user's computer.

## What you'll be able to do

- Model a system as external entities, processes, data stores and data flows, grouped into trust zones.
- List the data flows that cross a trust boundary, and explain why those deserve the most attention.
- Apply STRIDE per element to generate candidate threats, and turn the important ones into abuse cases.
- Build an AND/OR attack tree, find the attacker's cheapest path, and show how one mitigation changes it.
- Draw a model with Graphviz from a JSON description, and name the free tools teams use for the same job (OWASP Threat Dragon, Microsoft Threat Modeling Tool).

## Trust boundaries and data flows

### The problem

You can't find what can go wrong with a system you can't see. Most systems exist only in the heads of the people who built them, and each person remembers a different version. A threat model starts by writing down what actually exists and how data moves, in a form everyone can check.

### Modeling a system as data flows

The data-flow diagram from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6) becomes a threat-modeling tool once every box has a kind. Threat modeling uses four:

- An **external entity** is a person or system outside your control that interacts with yours: a user, a partner's server, a vendor engineer. You can't change how it behaves, only how you treat it.
- A process is code you run that handles data: a web app, an API, a sign-in service.
- A **data store** is where data rests: a database, a file share, a backup, a log, a cache.
- A data flow is data moving between two of the others, drawn as an arrow and labeled with what moves.

Then group elements by how much you trust them, and draw a trust boundary wherever trust changes. One group you'll often meet is the DMZ (demilitarized zone): a separate network segment for the servers the internet is allowed to reach, placed between the internet and the internal network. Module 13 covers its design. Boundaries usually sit between the internet and your DMZ, between the DMZ and the internal network, between your systems and a cloud provider's, between production and backups. Every flow that crosses a boundary is a place where something less trusted talks to something more trusted, or where data leaves your control. That's where most attacks in this module happened: stolen credentials crossed from the internet to the portal, the vendor's session crossed into the admin panel, and the stolen data crossed out of the file server.

Good scoping matters as much as drawing. Model one system at the level of detail you can act on, name every element so someone can find it, and date the model, because systems change.

### Worked example: modeling Northstar's portal

Northstar's research portal has nine elements and eight flows. Rather than draw it by hand, describe it as JSON, so a script can check it and draw it. This block makes the lesson folder and creates the model:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m12lab/threat-modeling && cd ~/m12lab/threat-modeling
# Write portal-model.json: the portal's elements, trust boundaries and data flows (the model the tools read)
cat > portal-model.json <<'EOF'
{
  "name": "Northstar research portal",
  "elements": {
    "researcher": {"kind": "external", "zone": "internet", "label": "Researcher (browser)"},
    "vendor":     {"kind": "external", "zone": "internet", "label": "Kestrel support engineer"},
    "idp":        {"kind": "process",  "zone": "cloud",    "label": "Entra ID sign-in"},
    "web":        {"kind": "process",  "zone": "dmz",      "label": "Portal web app"},
    "api":        {"kind": "process",  "zone": "internal", "label": "Projects API"},
    "admin":      {"kind": "process",  "zone": "internal", "label": "Admin panel"},
    "db":         {"kind": "store",    "zone": "internal", "label": "Project database"},
    "files":      {"kind": "store",    "zone": "internal", "label": "Research file store"},
    "backup":     {"kind": "store",    "zone": "backup",   "label": "Backup vault"}
  },
  "flows": [
    {"id": "F1", "from": "researcher", "to": "idp",   "data": "password, MFA, session"},
    {"id": "F2", "from": "researcher", "to": "web",   "data": "HTTPS pages, session cookie"},
    {"id": "F3", "from": "web",        "to": "api",   "data": "API calls with access token"},
    {"id": "F4", "from": "api",        "to": "db",    "data": "SQL queries"},
    {"id": "F5", "from": "api",        "to": "files", "data": "file reads and writes"},
    {"id": "F6", "from": "vendor",     "to": "admin", "data": "remote support session"},
    {"id": "F7", "from": "admin",      "to": "db",    "data": "account and project changes"},
    {"id": "F8", "from": "files",      "to": "backup","data": "nightly copy"}
  ]
}
EOF
```

Now a small helper. It draws the model as Graphviz source with one dashed box per zone and boundary-crossing flows in red, lists the crossing flows, and (in the next concept) generates STRIDE threats. It's a teaching tool; real teams use tools like OWASP Threat Dragon (open source, runs as a web or desktop app) or the Microsoft Threat Modeling Tool (Windows only), both free, which do the same jobs with a drawing interface.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Write threatmodel.py: reads the portal model and lists trust-boundary crossings, STRIDE threats per element, or a DOT diagram
cat > threatmodel.py <<'EOF'
#!/usr/bin/env python3
"""Tiny threat-modeling helper (teaching tool).
Usage: threatmodel.py MODEL.json dot | crossings | stride"""
import json, sys

# STRIDE per element: which threat types apply to which kind of element.
STRIDE = {
    'external': 'SR',      # can be impersonated; can deny actions
    'process':  'STRIDE',  # every threat type applies
    'store':    'TRID',    # tampered, logs repudiated, read, made unavailable
    'flow':     'TID',     # changed, read or blocked in transit
}
NAMES = {'S': 'Spoofing', 'T': 'Tampering', 'R': 'Repudiation',
         'I': 'Information disclosure', 'D': 'Denial of service',
         'E': 'Elevation of privilege'}

model = json.load(open(sys.argv[1]))
els, flows = model['elements'], model['flows']
crossing = [f for f in flows if els[f['from']]['zone'] != els[f['to']]['zone']]

if sys.argv[2] == 'dot':                      # Graphviz source, one cluster per zone
    print('digraph model {\n  rankdir=LR; node [fontname="Helvetica"];')
    shape = {'external': 'box', 'process': 'ellipse', 'store': 'cylinder'}
    for zone in sorted({e['zone'] for e in els.values()}):
        print('  subgraph "cluster_%s" { label="%s"; style=dashed; color=red;' % (zone, zone))
        for k, e in els.items():
            if e['zone'] == zone:
                print('    %s [label="%s", shape=%s];' % (k, e['label'], shape[e['kind']]))
        print('  }')
    for f in flows:
        style = ', color=red, penwidth=2' if f in crossing else ''
        print('  %s -> %s [label="%s: %s"%s];' % (f['from'], f['to'], f['id'], f['data'], style))
    print('}')
elif sys.argv[2] == 'crossings':
    for f in crossing:
        print('%s  %-10s (%s) -> %-6s (%s)  %s' % (f['id'], f['from'], els[f['from']]['zone'],
              f['to'], els[f['to']]['zone'], f['data']))
elif sys.argv[2] == 'stride':                 # candidate threats to review, not answers
    n = 0
    for k, e in els.items():
        for letter in STRIDE[e['kind']]:
            n += 1
            print('%-3d %-10s %-22s %s' % (n, k, NAMES[letter], e['label']))
    for f in crossing:
        for letter in STRIDE['flow']:
            n += 1
            print('%-3d %-10s %-22s %s -> %s (crosses a boundary)' % (n, f['id'], NAMES[letter], f['from'], f['to']))
EOF
# List the flows that cross a trust boundary
python3 threatmodel.py portal-model.json crossings
```

```text
F1  researcher (internet) -> idp    (cloud)  password, MFA, session
F2  researcher (internet) -> web    (dmz)  HTTPS pages, session cookie
F3  web        (dmz) -> api    (internal)  API calls with access token
F6  vendor     (internet) -> admin  (internal)  remote support session
F8  files      (internal) -> backup (backup)  nightly copy
```

The picture draws the same model by hand, with the five crossing flows in red.

![Northstar's portal model as a data-flow diagram with five trust zones: internet (researcher, Kestrel support engineer), cloud (Entra ID sign-in), DMZ (portal web app), internal (projects API, admin panel, project database, research file store) and backup (backup vault). The five flows that cross a zone boundary, F1, F2, F3, F6 and F8, are drawn in red. F6 goes straight from the internet to the internal admin panel.](assets/12-08-portal-dfd.svg)

Five of the eight flows cross a boundary. Read them as questions. F1 and F2: how do we know who's on the other end, and that their session is theirs? F3: should the DMZ web app be able to call *any* API, as any user? F6 is the one that should stop the meeting: a vendor on the internet connects straight into the internal admin panel, skipping the DMZ entirely. That's the `kestrel-support` account from [Insiders and third parties](12-04_insider-threats.md) (Lesson 12.4). F8: can anything in the internal zone change or delete backups? Ransomware would want to.

F4, F5 and F7 don't cross a boundary, so they get less attention, not none. F7 is still the admin panel writing directly to the database.

Here's how the helper does that. `sys.argv` is the list of words on the command line: `sys.argv[1]` is the model file and `sys.argv[2]` is the mode word (`dot`, `crossings` or `stride`), and the `if`/`elif` chain picks what to do from that word. `json.load` turns the file into a dictionary, so `els['web']` looks up an element by its ID, and `els[f['from']]['zone']` is the zone of the element where flow `f` starts. The line that builds `crossing` is a list comprehension, a one-line loop that builds a list: "every flow `f` in `flows` whose start zone differs from its end zone". That's the whole rule: a flow crosses a boundary exactly when its two ends sit in different zones. The `print` lines use printf-style formatting: `%s` inserts a value, `%-10s` pads it on the right to 10 characters so columns line up, and `%-3d` does the same for a number. That padding is why the output reads `idp    (cloud)`.

One teaching shortcut to know: the helper treats each zone name as one trust level and draws a boundary only between different names. If you give two elements the same zone by mistake, the crossing between them disappears from the list. Drawing tools such as Threat Dragon let you place boundaries by hand, which has the same weakness: the model is only as good as the boundaries you draw.

Now draw it. Graphviz's `dot` turns the generated source into a picture (if `dot -V` failed earlier, install Graphviz first, as in Before you start):

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Write the model as a Graphviz DOT file
python3 threatmodel.py portal-model.json dot > portal.dot
# Draw it as an SVG image with Graphviz
dot -Tsvg portal.dot -o portal.svg
# Show the first five lines of the DOT text
head -5 portal.dot
# Confirm the image file's type
file portal.svg
```

```text
digraph model {
  rankdir=LR; node [fontname="Helvetica"];
  subgraph "cluster_backup" { label="backup"; style=dashed; color=red;
    backup [label="Backup vault", shape=cylinder];
  }
portal.svg: SVG Scalable Vector Graphics image
```

Open `portal.svg` in a browser to see the diagram: each zone a dashed red box, boxes for external entities, ellipses for processes, cylinders for data stores, and the five crossing flows in thick red. Because the picture is generated from the JSON, it can't drift from the model.

The first lines of `portal.dot` are the DOT language that Graphviz reads. `digraph model { ... }` declares a directed graph, one whose edges have a direction. A `subgraph` whose name begins with `cluster` is drawn as a box around its nodes, which is how each zone gets its dashed red outline. A line such as `backup [label="Backup vault", shape=cylinder];` declares a node, with its attributes in square brackets, and a line such as `web -> api` with a label declares an edge, an arrow from `web` to `api`. The `file` command confirms that `dot` wrote an SVG (Scalable Vector Graphics) file: a picture stored as text, which any web browser opens and can zoom without blurring.

To open it from WSL2, run `explorer.exe .` in the lesson folder (note the final period). Windows File Explorer opens on that folder, and double-clicking `portal.svg` opens it in your default browser or image viewer. You can also type `\\wsl$` in File Explorer's address bar to browse your Linux files. In the lab guest, open it from the guest's file manager. Without Graphviz, run `cat portal.dot` and read the text: every zone, element and flow is there. Don't paste a real threat model into an online Graphviz renderer. A threat model is a list of your weak points, and pasting it into a website hands it to whoever runs that site.

### Check your understanding

1. A colleague asks why the threat model spends most of its time on flows that cross trust boundaries. Explain why those deserve the most attention.
2. In the portal model, which crossing flow skips a zone, and why is that a design problem?
3. Name the four kinds of element in a threat-modeling data-flow diagram, and give one Northstar example of each.

## STRIDE and abuse cases

### The problem

"What can go wrong?" is too open a question. Asked in a meeting, it gets the three threats the loudest person happens to remember. Defenders need a way to walk through a model systematically, so the boring-but-real threats get found too, and then a way to describe the important ones concretely enough to design against.

### STRIDE

**STRIDE** is a mnemonic for six categories of threat, created by Loren Kohnfelder and Praerit Garg at Microsoft in 1999, each the opposite of a security property:

| Letter | Threat | What it means | Property it violates |
| --- | --- | --- | --- |
| S | Spoofing | Pretending to be someone or something else | Authentication |
| T | Tampering | Changing data or code without authorization | Integrity |
| R | Repudiation | Denying an action, with no proof either way | Non-repudiation (accountability) |
| I | Information disclosure | Exposing data to someone not authorized to see it | Confidentiality |
| D | Denial of service | Making a system unavailable | Availability |
| E | Elevation of privilege | Gaining capabilities you weren't given | Authorization |

**STRIDE per element** applies only the categories that fit each kind of element, which keeps the list useful. Microsoft's published chart (a 2006 MSDN Magazine article by Hernan, Lambert, Ostwald and Shostack) says: external entities can be spoofed and can repudiate; processes face all six; data stores face tampering, information disclosure and denial of service; data flows face the same three. Shostack's later book adds repudiation for a data store when that store is a log, because a log that can be changed can't prove who did what. The output is a list of *candidate* threats. Some won't apply, some will already be handled, and the team decides which matter.

STRIDE isn't the only method. PASTA (Process for Attack Simulation and Threat Analysis, from a 2015 book by T. UcedaVelez and M. M. Morana) is a seven-stage process that starts from business objectives and ends with risk and impact analysis. LINDDUN does for privacy what STRIDE does for security; its current categories are Linking, Identifying, Non-repudiation, Detecting, Data disclosure, Unawareness and unintervenability, and Non-compliance.

### Abuse cases

A candidate threat like "Spoofing: admin panel" is a prompt, not a plan. An **abuse case** describes how a feature can be deliberately misused, written like a user story (the one-sentence feature description development teams use, such as "as a researcher, I can upload files to my project") but from the attacker's side: *who* misuses *what*, *how*, and *what they get*. For example: "An attacker who has the shared `kestrel-support` password logs in to the admin panel from the internet, with no MFA, and changes project memberships to give their own account access to every project." An abuse case is concrete enough to estimate, test and design against: you can write a test that tries it, and you can see exactly which control would stop it.

Good abuse cases come from real attacks. This module's lessons are a ready-made source: every incident and worked example is an abuse case someone could have written in advance.

### Worked example: STRIDE on the portal

Run the helper's STRIDE mode. It applies STRIDE per element to every element, and the flow threats to every boundary-crossing flow. In the code, each value in the `STRIDE` dictionary is a string of letters such as `'SR'`, and a `for` loop over a string visits one character at a time, so an external entity gets two lines; `NAMES[letter]` turns each letter into its full name. The `grep -E` filter keeps only lines where `vendor`, `admin` or `F6` appears with a space on each side:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Count the STRIDE threat lines
python3 threatmodel.py portal-model.json stride | wc -l
# Show the threats for the vendor, admin and F6 elements
python3 threatmodel.py portal-model.json stride | grep -E ' (vendor|admin|F6) '
```

```text
55
3   vendor     Spoofing               Kestrel support engineer
4   vendor     Repudiation            Kestrel support engineer
23  admin      Spoofing               Admin panel
24  admin      Tampering              Admin panel
25  admin      Repudiation            Admin panel
26  admin      Information disclosure Admin panel
27  admin      Denial of service      Admin panel
28  admin      Elevation of privilege Admin panel
50  F6         Tampering              vendor -> admin (crosses a boundary)
51  F6         Information disclosure vendor -> admin (crosses a boundary)
52  F6         Denial of service      vendor -> admin (crosses a boundary)
```

The model produced 55 candidates: 2 for each of the 2 external entities, 6 for each of the 4 processes, 4 for each of the 3 data stores, and 3 for each of the 5 crossing flows. The helper adds repudiation to every store to keep the code short; strictly it applies only to stores that are logs, and none of the portal's three stores is a log, so a careful team would drop those three candidates. The helper also skips the flows that stay inside one zone (F4, F5 and F7). Real STRIDE per element applies tampering, information disclosure and denial of service to every flow, so a full pass adds 9 more candidates (3 flows times 3 threats): an intruder already inside the internal zone, for example one who took over the projects API, can still read or change F4's SQL queries. The filtered view shows the vendor path. Now the team's real work: decide which candidates are real, and write the important ones as abuse cases.

- **3, vendor Spoofing -> real and severe.** The account is shared by four people and has no MFA, so anyone who learns the password *is* "Kestrel support." Abuse case: the one written above, changing project memberships.
- **4, vendor Repudiation -> real.** With a shared account, Northstar can't prove which Kestrel engineer did anything. Abuse case: a Kestrel engineer deletes a project by mistake, and nobody can say who.
- **28, admin Elevation of privilege -> real.** If the admin panel's support role can edit its own permissions, a support session becomes full admin.
- **51, F6 Information disclosure -> probably handled.** The support session runs over an encrypted remote-access tool; note it and move on.
- **27, admin Denial of service -> low priority.** The admin panel isn't customer-facing; an outage is an inconvenience.

Five minutes of triage turned 11 candidates into three abuse cases worth designing against, all of which the next lesson's controls (named accounts, MFA, separate roles, logging) address. Do the same for the other 44 candidates, plus the 9 flow threats the helper skipped, and the portal has a real threat list.

### Check your understanding

4. Which STRIDE category does each of these belong to? (a) An attacker replays Dana's (`dana`) stolen session cookie. (b) A researcher changes another project's data through an authorization bypass. (c) An admin deletes audit logs so nobody can prove what they did.
5. Why does STRIDE per element apply only tampering, information disclosure and denial of service to a data flow?
6. Rewrite the candidate threat "F8 Tampering: files -> backup" as an abuse case.

## Attack trees and paths

### The problem

STRIDE produces a list. But attackers don't attack lists; they pursue a goal, and they choose the cheapest way to reach it. A defender with a budget needs to know which threats combine into a working attack, which route is cheapest for the attacker, and which single fix changes that the most.

### Attack trees

An **attack tree** is a diagram of the ways an attacker could reach one goal, with the goal at the root and the ways to achieve it as branches. Bruce Schneier popularized the form in 1999. Each node is either:

- an **OR** node, where any one child is enough (the attacker picks the easiest), or
- an **AND** node, where every child is needed (the attacker must do them all).

Leaves get a value, such as attacker cost, skill or likelihood. Then the tree can be evaluated: an OR node is as cheap as its cheapest child; an AND node costs the sum of its children. The attacker's cheapest path falls out of the arithmetic, and so does the effect of a mitigation: block a leaf, and see whether the root gets more expensive.

Attack trees and the attack graphs from [Attacking and defending Active Directory](../11_Enterprise_directories/11-07_ad-attacks.md) (Lesson 11.7) are close relatives. An attack graph maps every route through a real environment (users, machines, permissions); an attack tree breaks one goal into the steps needed to reach it. Both lead to the same rule: you haven't fixed anything until the attacker's cheapest path has changed.

### Worked example: the cheapest way to Northstar's data

The goal: read project data without authorization. Four routes come straight from this module's lessons. The costs are the team's rough estimates of attacker effort on a 0 (trivial) to 5 (hard) scale; the point is the comparison, not the precision.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Write tree.json: an attack tree with AND/OR nodes and leaf costs (sample data)
cat > tree.json <<'EOF'
{"id": "G", "goal": "Read project data without authorization", "type": "or", "children": [
  {"id": "A", "goal": "Phish a researcher through an AitM proxy", "cost": 2},
  {"id": "B", "goal": "Replay a stolen session cookie", "type": "and", "children": [
    {"id": "B1", "goal": "Infect a researcher's laptop with an infostealer", "cost": 3},
    {"id": "B2", "goal": "Use the cookie before the session expires", "cost": 1}]},
  {"id": "C", "goal": "Exploit the portal web app", "type": "and", "children": [
    {"id": "C1", "goal": "Find an injection or authorization flaw", "cost": 4},
    {"id": "C2", "goal": "Reach the projects API from the DMZ", "cost": 1}]},
  {"id": "D", "goal": "Abuse vendor support access", "type": "and", "children": [
    {"id": "D1", "goal": "Obtain the shared kestrel-support password", "cost": 2},
    {"id": "D2", "goal": "Log in to the admin panel (no MFA)", "cost": 0}]}
]}
EOF
# Write attacktree.py: finds the cheapest attack through the tree, optionally with some nodes blocked
cat > attacktree.py <<'EOF'
#!/usr/bin/env python3
"""Evaluate an AND/OR attack tree (teaching tool).
Usage: attacktree.py TREE.json [BLOCKED_ID,BLOCKED_ID,...]
Leaf cost = attacker effort (0 trivial .. 5 hard). OR = cheapest child,
AND = sum of children. A blocked leaf is impossible."""
import json, sys

INF = float('inf')
blocked = set(sys.argv[2].split(',')) if len(sys.argv) > 2 else set()

def cost(node):
    if 'children' not in node:
        return INF if node['id'] in blocked else node['cost']
    costs = [cost(c) for c in node['children']]
    return min(costs) if node['type'] == 'or' else sum(costs)

def show(node, depth=0):
    c = cost(node)
    tag = node.get('type', 'leaf').upper()
    mark = '  BLOCKED' if node['id'] in blocked else ''
    print('%s%-3s %-4s cost=%-4s %s%s' % ('  ' * depth, node['id'], tag,
          'inf' if c == INF else c, node['goal'], mark))
    for child in node.get('children', []):
        show(child, depth + 1)

def cheapest(node):
    if 'children' not in node:
        return [node['id']]
    if node['type'] == 'and':
        return [i for c in node['children'] for i in cheapest(c)]
    best = min(node['children'], key=cost)
    return cheapest(best)

tree = json.load(open(sys.argv[1]))
show(tree)
total = cost(tree)
print('cheapest attack:', 'none possible' if total == INF else
      '%s (cost %s)' % (' + '.join(cheapest(tree)), total))
EOF
# Run it on the full tree
python3 attacktree.py tree.json
```

```text
G   OR   cost=2    Read project data without authorization
  A   LEAF cost=2    Phish a researcher through an AitM proxy
  B   AND  cost=4    Replay a stolen session cookie
    B1  LEAF cost=3    Infect a researcher's laptop with an infostealer
    B2  LEAF cost=1    Use the cookie before the session expires
  C   AND  cost=5    Exploit the portal web app
    C1  LEAF cost=4    Find an injection or authorization flaw
    C2  LEAF cost=1    Reach the projects API from the DMZ
  D   AND  cost=2    Abuse vendor support access
    D1  LEAF cost=2    Obtain the shared kestrel-support password
    D2  LEAF cost=0    Log in to the admin panel (no MFA)
cheapest attack: A (cost 2)
```

Here's how the script gets there.

- `cost()` is a recursive function, one that calls itself. For a leaf (a node with no `children` key) it returns the leaf's cost, or `INF` if the leaf is blocked. `INF` is `float('inf')`, Python's value for infinity, which is larger than any number, so a blocked leaf can never be the cheapest choice.
- For any other node, `cost()` first calls itself on every child, which walks all the way down to the leaves, then combines the answers: `min(costs)` for an OR node and `sum(costs)` for an AND node.
- `show()` prints a node and then calls itself on each child with `depth + 1`, which is where the indentation comes from; `node.get('type', 'leaf')` reads the `type` key and falls back to `leaf` when there isn't one.
- `cheapest()` walks back down the tree: for an AND node it collects the leaves of every child, and for an OR node `min(node['children'], key=cost)` picks the child whose `cost()` is smallest, keeping the first one when two tie. Finally `' + '.join(...)` glues the leaf IDs together with ` + ` between them.

One limit to know: the script checks the blocked list only at leaves. If you pass the ID of an OR or AND node, such as `D`, it prints `BLOCKED` next to that node but leaves its cost unchanged, so always block leaf IDs.

Two routes tie for cheapest at cost 2: AitM phishing (A), and the vendor account (D, where the missing MFA costs the attacker nothing). The script reports the first one it finds, A. Now suppose the team adds MFA to the vendor login, which blocks leaf D2. Pass blocked leaves as the second argument:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Block D2 and show the last three lines
python3 attacktree.py tree.json D2 | tail -3
# Block D2 and A
python3 attacktree.py tree.json D2,A
```

```text
    D1  LEAF cost=2    Obtain the shared kestrel-support password
    D2  LEAF cost=inf  Log in to the admin panel (no MFA)  BLOCKED
cheapest attack: A (cost 2)
G   OR   cost=4    Read project data without authorization
  A   LEAF cost=inf  Phish a researcher through an AitM proxy  BLOCKED
  B   AND  cost=4    Replay a stolen session cookie
    B1  LEAF cost=3    Infect a researcher's laptop with an infostealer
    B2  LEAF cost=1    Use the cookie before the session expires
  C   AND  cost=5    Exploit the portal web app
    C1  LEAF cost=4    Find an injection or authorization flaw
    C2  LEAF cost=1    Reach the projects API from the DMZ
  D   AND  cost=inf  Abuse vendor support access
    D1  LEAF cost=2    Obtain the shared kestrel-support password
    D2  LEAF cost=inf  Log in to the admin panel (no MFA)  BLOCKED
cheapest attack: B1 + B2 (cost 4)
```

Fixing the vendor login alone was worth doing, but the attacker's cost **didn't change**: still 2, through phishing. Only when the team also blocks A, by moving researchers to passkeys, does the root's cost double to 4, and the cheapest route becomes the infostealer and cookie replay (B1 + B2). That's the next thing to work on: shorter sessions or device-bound sessions would raise B2.

This is the attack-tree version of the lesson from Active Directory attack paths: when two routes tie, fixing one doesn't make you safer. Fix routes in order of cost, and re-evaluate after each fix.

### Check your understanding

7. Explain to a classmate why an attack tree adds the costs of an AND node's children but takes only the cheapest child of an OR node.
8. After blocking D2 alone, the root's cost stayed at 2. Explain why, and what that means for a team that "fixed the vendor problem."
9. Which leaf would you block next, after A and D2, to make the cheapest remaining route cost more than 4? Explain.

## Common mistakes

**Modeling the whole company at once.** A model of everything is too big to finish and too vague to act on. Model one system, at the level where you can name each element and flow.

**Treating STRIDE output as the threat list.** STRIDE per element produces candidates. The value comes from deciding which are real and writing the important ones as specific abuse cases.

**Drawing the diagram once and filing it.** Systems change every sprint. Keep the model as data next to the system, regenerate the picture, and revisit it when flows or boundaries change.

**Fixing a threat without re-checking the path.** When two attack routes tie, closing one changes nothing for the attacker. Re-evaluate the cheapest path after every fix.

**Pretending scores are precise.** Attack-tree costs and likelihoods are estimates. Use them to compare routes and spot the cheapest, and write down why you chose each number so others can challenge it.

## Try it

This exercise takes about 45 minutes and has six parts. Every command runs as your ordinary user in `~/m12lab/threat-modeling`, on the made-up portal model and tree from the worked examples. Answers are under Check your answers.

**Part 1: Get the lab files ready**

Purpose: Make sure the four files from the worked examples exist, so every later part starts from the same model and tree.

Do: Run this block.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Confirm the lesson's files are there
ls portal-model.json threatmodel.py tree.json attacktree.py
```

Expected: `ls` prints the four file names and no error.

If it differs: If `cd` fails or `ls` says `No such file or directory`, re-run the worked example block that makes the missing file: "Modeling Northstar's portal" makes the folder, `portal-model.json` and `threatmodel.py`, and "The cheapest way to Northstar's data" makes `tree.json` and `attacktree.py`. Then run `ls` again.

**Part 2: Add a flow and re-check the boundaries**

Purpose: Practice changing a model and seeing which new flows cross a trust boundary.

Do: Northstar wants to add a desktop sync client that connects researchers' laptops directly to the file store. Add it as flow F9. In the `jq` filter, `.flows += [...]` appends one object to the `flows` array; the result goes to a new file, so the original model stays as it was. Then run `crossings` and count the STRIDE candidates. What changed, and what's the design problem?

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Make portal-model2.json: the model plus flow F9 (researcher to files, desktop sync client)
jq '.flows += [{"id":"F9","from":"researcher","to":"files","data":"desktop sync client"}]' portal-model.json > portal-model2.json
# List its boundary crossings
python3 threatmodel.py portal-model2.json crossings
# Count its STRIDE threat lines
python3 threatmodel.py portal-model2.json stride | wc -l
```

Expected: `crossings` prints the five lines from the worked example plus a sixth line for F9, and `wc -l` prints a number higher than 55.

If it differs: `jq: command not found` means jq isn't installed. Either install it with `sudo apt install jq` (it changes the system; WSL2 or the lab guest only), or make the same file with Python, which reads the script from the heredoc because of the `-`:

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Without jq: the Python program below adds flow F9 and writes portal-model2.json
python3 - <<'EOF'
import json
m = json.load(open('portal-model.json'))
m['flows'].append({"id": "F9", "from": "researcher", "to": "files", "data": "desktop sync client"})
json.dump(m, open('portal-model2.json', 'w'), indent=2)
EOF
```

Then run the two `threatmodel.py` lines again. If `crossings` shows no F9 line, run `cat portal-model2.json`: an empty file means the command that made it failed, so run that block again.

**Part 3: Draw the changed model**

Purpose: See the new flow in the diagram and confirm the helper marks it as a boundary crossing.

Do: Generate the DOT text for the new model and find the F9 edge in it.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Write the new model as DOT
python3 threatmodel.py portal-model2.json dot > portal2.dot
# Find the F9 edge
grep 'F9' portal2.dot
```

```text
  researcher -> files [label="F9: desktop sync client", color=red, penwidth=2];
```

If Graphviz is installed, draw it and open `portal2.svg` the same way as `portal.svg` (`explorer.exe .` in WSL2):

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Draw the new model as SVG
dot -Tsvg portal2.dot -o portal2.svg
# Confirm the image file's type
file portal2.svg
```

```text
portal2.svg: SVG Scalable Vector Graphics image
```

Why is the F9 arrow drawn red and thick, and what does the picture now show next to F6?

Expected: `grep` prints one edge line from `researcher` to `files`, labeled `F9: desktop sync client`, with `color=red, penwidth=2` inside its brackets. `file` reports an SVG image, and the picture shows a second thick red arrow running from the internet zone straight into the internal zone.

If it differs: No `grep` output means `portal2.dot` came from the old model: check you passed `portal-model2.json`. `dot: command not found` means Graphviz isn't installed: skip the drawing, because the `grep` line carries the same information. Don't use an online renderer for a real model.

**Part 4: Test two other fixes against the tree**

Purpose: Practice the rule that a fix only helps when the attacker's cheapest path changes.

Do: Block phishing alone, then block one leaf on each of two other routes. For each run, which route is cheapest, and did the attacker's cost change? Why?

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Block A and show the last line
python3 attacktree.py tree.json A | tail -1
# Block D1 and B2 and show the last line
python3 attacktree.py tree.json D1,B2 | tail -1
```

Expected: Two `cheapest attack:` lines, both ending in `(cost 2)`.

If it differs: If a leaf you blocked doesn't seem blocked, run the command without `| tail -1` and look for `BLOCKED`. IDs are case-sensitive (`a` isn't `A`) and the list must have no spaces after the comma: `D1, B2` makes the script look for a leaf called ` B2`.

**Part 5: Build a branch of your own**

Purpose: Practice building an attack tree, not just reading one: add a route the team missed and see where it ranks.

Do: The team forgot that someone could read project data from a backup copy. This block writes `tree2.json`, the same tree plus a new AND branch E, and evaluates it with A and D2 blocked, then with B2 blocked too. Before you run it, work out E's cost by hand.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Write tree2.json: a changed attack tree
cat > tree2.json <<'EOF'
{"id": "G", "goal": "Read project data without authorization", "type": "or", "children": [
  {"id": "A", "goal": "Phish a researcher through an AitM proxy", "cost": 2},
  {"id": "B", "goal": "Replay a stolen session cookie", "type": "and", "children": [
    {"id": "B1", "goal": "Infect a researcher's laptop with an infostealer", "cost": 3},
    {"id": "B2", "goal": "Use the cookie before the session expires", "cost": 1}]},
  {"id": "C", "goal": "Exploit the portal web app", "type": "and", "children": [
    {"id": "C1", "goal": "Find an injection or authorization flaw", "cost": 4},
    {"id": "C2", "goal": "Reach the projects API from the DMZ", "cost": 1}]},
  {"id": "D", "goal": "Abuse vendor support access", "type": "and", "children": [
    {"id": "D1", "goal": "Obtain the shared kestrel-support password", "cost": 2},
    {"id": "D2", "goal": "Log in to the admin panel (no MFA)", "cost": 0}]},
  {"id": "E", "goal": "Read project data from a backup copy", "type": "and", "children": [
    {"id": "E1", "goal": "Obtain credentials that can read the backup vault", "cost": 3},
    {"id": "E2", "goal": "Restore the project database from a backup", "cost": 1}]}
]}
EOF
# Block D2 and A in the new tree and show the last line
python3 attacktree.py tree2.json D2,A | tail -1
# Block D2, A and B2
python3 attacktree.py tree2.json D2,A,B2
```

```text
cheapest attack: B1 + B2 (cost 4)
G   OR   cost=4    Read project data without authorization
  A   LEAF cost=inf  Phish a researcher through an AitM proxy  BLOCKED
  B   AND  cost=inf  Replay a stolen session cookie
    B1  LEAF cost=3    Infect a researcher's laptop with an infostealer
    B2  LEAF cost=inf  Use the cookie before the session expires  BLOCKED
  C   AND  cost=5    Exploit the portal web app
    C1  LEAF cost=4    Find an injection or authorization flaw
    C2  LEAF cost=1    Reach the projects API from the DMZ
  D   AND  cost=inf  Abuse vendor support access
    D1  LEAF cost=2    Obtain the shared kestrel-support password
    D2  LEAF cost=inf  Log in to the admin panel (no MFA)  BLOCKED
  E   AND  cost=4    Read project data from a backup copy
    E1  LEAF cost=3    Obtain credentials that can read the backup vault
    E2  LEAF cost=1    Restore the project database from a backup
cheapest attack: E1 + E2 (cost 4)
```

With A and D2 blocked, which two routes tie, and which one does the script report? What happens to the root's cost when you also block B2?

Expected: The first line reports a route of cost 4. In the full run, E shows `cost=4` and the root stays at 4.

If it differs: A traceback ending in `json.decoder.JSONDecodeError` means the heredoc was cut short or a comma went missing: run the whole block again, which overwrites `tree2.json`.

**Part 6: Make the defender's call on the backups**

Purpose: Turn a STRIDE candidate into an abuse case, then choose the control that prevents it and the log line that detects it.

Do: First, write one abuse case for STRIDE candidate 37, "backup: Tampering", and name one control that would stop it. Then read a made-up excerpt of the backup vault's audit log. Northstar's nightly job, `svc-backup`, only ever adds copies; old copies expire through the vault's own 30-day retention, which runs inside the vault, not as `svc-backup`. In the `jq` filter, `select(...)` keeps only the records where the test is true, `"\(.time) ..."` builds a line of text from fields (string interpolation), and `-r` prints that text without quotes.

**Linux**

```bash
# Work in the lab folder
cd ~/m12lab/threat-modeling
# Write vault-audit.jsonl: made-up audit records (sample data)
cat > vault-audit.jsonl <<'EOF'
{"time":"2026-11-09T02:00:04Z","actor":"svc-backup","action":"write","object":"files-2026-11-09.tar","src":"10.20.3.15"}
{"time":"2026-11-10T02:00:03Z","actor":"svc-backup","action":"write","object":"files-2026-11-10.tar","src":"10.20.3.15"}
{"time":"2026-11-10T09:14:40Z","actor":"svc-restore-test","action":"read","object":"files-2026-11-09.tar","src":"10.20.5.21"}
{"time":"2026-11-11T02:00:05Z","actor":"svc-backup","action":"write","object":"files-2026-11-11.tar","src":"10.20.3.15"}
{"time":"2026-11-11T03:12:55Z","actor":"svc-backup","action":"delete","object":"files-2026-11-09.tar","src":"10.20.3.15"}
{"time":"2026-11-11T03:13:02Z","actor":"svc-backup","action":"delete","object":"files-2026-11-10.tar","src":"10.20.3.15"}
EOF
# Show only the delete actions: time, actor, action, object
jq -r 'select(.action == "delete") | "\(.time) \(.actor) \(.action) \(.object)"' vault-audit.jsonl
```

```text
2026-11-11T03:12:55Z svc-backup delete files-2026-11-09.tar
2026-11-11T03:13:02Z svc-backup delete files-2026-11-10.tar
```

Which account deleted backups, and should it ever do that? Which control would have made the deletes fail, which rule would you alert on, and what would you do next?

Expected: Two lines, both `delete` actions by `svc-backup` a little after 03:12 on November 11, about an hour after that night's normal write.

If it differs: No output usually means a typo in `"delete"` (it must be lowercase). Without jq, run `grep '"action":"delete"' vault-audit.jsonl`, which prints the same two records as full JSON lines.

## Summary

- Threat modeling asks four questions: what are we working on, what can go wrong, what will we do about it, and did we do a good enough job.
- Model a system as external entities, processes, data stores and data flows, grouped into trust zones; flows that cross a trust boundary deserve the most attention.
- Keeping the model as data lets scripts list crossings and draw the diagram with Graphviz, so the picture can't drift from the model; Threat Dragon and Microsoft's Threat Modeling Tool are free drawing tools for the same job.
- STRIDE names six threat categories (spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege); STRIDE per element applies the ones that fit each element.
- Abuse cases turn candidate threats into concrete misuse stories you can design and test against.
- Attack trees break one goal into OR and AND steps; evaluating them shows the attacker's cheapest path, and blocking a leaf only helps if the cheapest path changes.

### Key terms

- **Threat modeling:** Analyzing a system's design to find what can go wrong, deciding what to do about it, and checking the result.
- **External entity:** A person or system outside your control that interacts with your system.
- **Data store:** A place where data rests, such as a database, file share, backup or log.
- **STRIDE:** A mnemonic for six threat categories: spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege.
- **STRIDE per element:** Applying only the STRIDE categories that fit each kind of element in a data-flow diagram.
- **Abuse case:** A description of how a feature can be deliberately misused: who, what, how and what they gain.
- **Attack tree:** A diagram of the ways an attacker could reach one goal, built from OR and AND nodes.

## Check your answers

1. **Because that's where something less trusted reaches something more trusted, or data leaves your control.** Every attack in this module crossed one: stolen credentials from the internet, the vendor's session into the admin panel, stolen data out of the file server.
2. **F6, vendor to admin panel,** goes straight from the internet zone to the internal zone, skipping the DMZ. Anyone holding the vendor's credentials lands directly next to the database, with no intermediate layer to inspect or limit the session.
3. **External entity** (the researcher or the Kestrel engineer), **process** (the portal web app, the projects API, the admin panel or Entra ID sign-in), **data store** (the project database, the file store or the backup vault) and **data flow** (any of F1 to F8, such as F4, the API's SQL queries).
4. (a) **Spoofing**: the attacker is pretending to be Dana. (b) **Elevation of privilege**: acting beyond granted permissions (and **tampering**, since data was changed). (c) **Repudiation**: without logs, nobody can prove what the admin did.
5. **Because a flow is data in transit, not an actor.** It can be changed (tampering), read (information disclosure) or blocked (denial of service), but it can't log in as someone (spoofing), deny an action (repudiation) or gain privileges (elevation). Those threats belong to the elements at either end.
6. Many answers work. For example: "An attacker who controls the file server alters or deletes files before the nightly copy, or uses the copy job's credentials to delete existing backups, so Northstar has nothing clean to restore from after ransomware."
7. **Because an AND node needs every child, and an OR node needs only one.** For AND, the attacker pays for each step. For OR, the attacker picks the cheapest option and pays only for that.
8. **Because phishing (A) also cost 2 and was untouched.** The attacker simply uses the other cheapest route. The team removed one way in, which was worth doing, but the attacker's effort didn't rise at all, so the system isn't measurably safer until A is fixed too.
9. **Block B2**, for example with short or device-bound sessions, or **B1**, for example with endpoint controls that stop infostealers. Either one makes route B impossible, leaving C at cost 5 as the cheapest. (The real run with A, D2 and B2 blocked printed `cheapest attack: C1 + C2 (cost 5)`.)

**Try it answers.**

1. **Part 1:** Nothing to answer. When `ls` lists all four files, you're ready for the other parts.
2. **Part 2:** `crossings` now prints a sixth line, `F9  researcher (internet) -> files  (internal)  desktop sync client`, and `stride | wc -l` prints 58 (three more flow threats). The design problem is the same as F6: a flow from the internet straight to an internal data store, skipping the DMZ and the API's authorization checks.
3. **Part 3:** The helper colors every flow whose two ends are in different zones, and F9 runs from the internet zone to the internal zone. The picture now shows two thick red arrows that skip the DMZ, F6 and F9: two direct ways in from the internet to be designed out or justified.
4. **Part 4:** Blocking A prints `cheapest attack: D1 + D2 (cost 2)`. With phishing blocked, the vendor route, which also cost 2, becomes the cheapest, so blocking A alone doesn't raise the attacker's cost either. Blocking D1 and B2 prints `cheapest attack: A (cost 2)`. Those two fixes close the vendor route and cookie replay, but phishing (A) was never touched and still costs 2. Two fixes, and the attacker's cost didn't move: block the cheapest route, not just any route.
5. **Part 5:** E costs 3 + 1 = 4, the same as B (3 + 1). With A and D2 blocked, B and E tie at 4 and the script reports B1 + B2, because `min()` keeps the first of two equal children and B comes before E in the file. Blocking B2 makes B impossible, but E still costs 4, so the root stays at 4 and the cheapest attack becomes E1 + E2. It's the vendor lesson again: a route nobody modeled held the cost down after a fix, which is why a model gets revisited.
6. **Part 6:** Many abuse cases work. For example: "Ransomware running with the backup job's credentials deletes or encrypts the backup vault, so Northstar can't restore." Control: an immutable or offline backup copy, written with credentials that can add but not delete. The log shows that abuse case starting: `svc-backup` deleted the November 9 and November 10 copies at 03:12:55 and 03:13:02, although the job only ever adds copies and retention runs inside the vault. Prevent it by giving `svc-backup` add-only rights on an immutable vault, so the deletes fail. Detect it with a rule that alerts on any `delete` by `svc-backup`, which should never happen. Next: treat it as a possible incident, disable or rotate the `svc-backup` credential, check that the remaining copies are intact, and look at what else ran on 10.20.3.15 around 03:12 (Module 16 covers incident response in depth).

## Sources and further reading

Sources and facts checked as of November 5, 2026.

- Adam Shostack, [Appendix B, Threat Trees](https://shostack.org/files/tmbookchapters/AppendixB-ThreatTrees-web.pdf) of *Threat Modeling: Designing for Security* (Wiley, 2014; free chapter from the author's site), Table B-0 STRIDE-per-Element: "Repudiation threats matter when the data stored is logs."
- [Threat Modeling Manifesto](https://www.threatmodelingmanifesto.org/): the definition and the four key questions, checked against the page on November 5, 2026. The page doesn't state its year; Adam Shostack's [A Threat Modeling Manifesto](https://shostack.org/blog/threat-modeling-manifesto/) (Shostack + Friends blog, 17 Nov 2020) announces its release that day, checked November 13, 2026.
- Microsoft Learn, [Microsoft Threat Modeling Tool threats](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats): the six STRIDE categories (the page doesn't map them to properties or date the model); and [Microsoft Threat Modeling Tool](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool) (free, Windows).
- Loren Kohnfelder, [firsthand account of STRIDE's origin](https://designingsecuresoftware.com/misc/stripped/) (revised February 15, 2026): "I co-authored with Praerit Garg, 'The Threats to Our Products' (April 1, 1999) at Microsoft." The original paper itself couldn't be opened for checking.
- Shawn Hernan, Scott Lambert, Tomasz Ostwald and Adam Shostack, [Uncover Security Design Flaws Using The STRIDE Approach](https://learn.microsoft.com/en-us/archive/msdn-magazine/2006/november/uncover-security-design-flaws-using-the-stride-approach) (MSDN Magazine, November 2006): the STRIDE-to-property mapping and the chart of which STRIDE categories apply to each DFD element (no repudiation for data stores in this chart), checked November 13, 2026.
- Adam Shostack, *Threat Modeling: Designing for Security* (Wiley, 2014): STRIDE per element, DFD element types and trust boundaries (book not checked for this lesson).
- Bruce Schneier, [Attack Trees](https://www.schneier.com/academic/archives/1999/12/attack_trees.html) (Dr. Dobb's Journal, December 1999): AND/OR nodes, OR takes the cheapest child and AND the sum, and finding the cheapest attack, checked against the page on November 5, 2026.
- OWASP, [Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html) (names PASTA and gives LINDDUN's current categories, checked November 13, 2026) and [OWASP Threat Dragon](https://owasp.org/www-project-threat-dragon/) (free, open source, web or desktop; v2.6.2 listed November 13, 2026).
- VerSprite, [Understanding the 7 Stages of PASTA Threat Modeling](https://versprite.com/resources/blog/understanding-7-stages-pasta-threat-modeling/): PASTA's seven stages and the 2015 Wiley book by UcedaVelez and Morana (vendor page, from PASTA's authors' company), checked November 13, 2026.
- CISA and partners, [Secure by Design](https://www.cisa.gov/securebydesign): the program page. The threat-modeling advice ("use a tailored threat model during the product development stage") is in the joint guide CISA, NSA, FBI and international partners published in April 2023 and updated in October 2023, [Guidelines for shifting the balance of cybersecurity risk](https://www.cyber.gov.au/business-government/secure-design/secure-by-design/shifting-the-balance-of-cybersecurity-risk) (copy on the Australian Signals Directorate's site), checked November 13, 2026.
- Graphviz, [The DOT Language](https://graphviz.org/doc/info/lang.html): `digraph`, `->` edges, attributes in brackets and `cluster` subgraphs, checked November 13, 2026.
- Ubuntu Packages, [graphviz in noble](https://packages.ubuntu.com/noble/graphviz): Ubuntu 24.04 ships the 2.42.2 source package.
- Microsoft Learn, [Working across file systems](https://learn.microsoft.com/en-us/windows/wsl/filesystems): `explorer.exe .` opens the current WSL folder in File Explorer, and `\\wsl$` browses Linux files, checked November 13, 2026.

---

Previous: [Attack frameworks: kill chain and ATT&CK](12-07_attack-frameworks.md) (Lesson 12.7)

[Module 12 overview](00_Module_overview.md)

Next: [Designing controls that work](12-09_control-design.md) (Lesson 12.9)
