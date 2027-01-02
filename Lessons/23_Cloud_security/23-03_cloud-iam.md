# Lesson 23.3: Cloud IAM policies

Module 23: Cloud security · about 125 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

In the 2024 edition of its State of Cloud Security report, published in October 2024, Datadog looked at real customer cloud environments and found that fewer than 1 percent of AWS EC2 instances (virtual machines in AWS) had administrator privileges, but over 18 percent were overprivileged in other ways. About 17.6 percent could read far more data than they needed, such as every S3 bucket (a container for stored files; [Cloud storage and databases](23-04_cloud-storage.md) (Lesson 23.4) covers them) in the account, and 2.8 percent had permissions that let them escalate to full administrator; one instance can be in more than one of these groups. In Google Cloud, about a third of virtual machines had sensitive project permissions through the default service account. None of that requires a software bug. Whoever steals a credential from one of those machines inherits whatever the policy grants.

In the cloud, identity and access management (IAM) policies are the main security boundary. The network rules from [Cloud networking and planes](23-02_cloud-networking.md) (Lesson 23.2) decide what traffic reaches a server; IAM decides what any identity can do through the provider's API, including reading every bucket or deleting the backups. Northstar's design review has to read those policies and say what each one actually allows. This lesson teaches you to do that offline, with a small evaluator you can inspect, and then to check it against a local AWS emulator.

## Before you start

- Recall authentication versus authorization from [Authentication, authorization and accounting](../10_Identity_and_access/10-01_aaa.md) (Lesson 10.1), RBAC from [Authorization models](../10_Identity_and_access/10-04_authorization.md) (Lesson 10.4) and least privilege from [Controls and how defenders think](../01_Security_orientation/01-03_security-controls.md) (Lesson 1.3).
- Recall Microsoft Entra ID identities from [Entra ID and hybrid identity](../11_Enterprise_directories/11-06_entra-id.md) (Lesson 11.6).
- Complete [Cloud networking and planes](23-02_cloud-networking.md) (Lesson 23.2); every IAM decision here is a control-plane or data-plane API call.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and a venv holding moto 5.2.5 (an AWS emulator) and boto3 1.43.126 (the AWS library programs use to call AWS APIs from Python), installed once with the commands below. *Cloud storage and databases*, *Cloud logging and posture* and *Cloud incident response and cleanup* use the same venv. The outputs below were confirmed on Ubuntu 24.04 under WSL2 on November 13, 2026, with Python 3.12.3, moto 5.2.5 and boto3 1.43.126; the lesson was first tested on Kali Rolling with Python 3.13.12. The versions are pinned, not the newest: boto3 releases almost daily, so install exactly these versions and your output will match.

The packages go into `~/m23lab/venv`, not the system Python. Type the install commands in a terminal yourself; they are not lab blocks. There are two parts.

First, Ubuntu's `python3-venv` package, which lets Python create a venv. Skip it if `python3 -m venv` already works; it did on the test system, where python3-venv was already installed. If you skip it and the second part's `python3 -m venv` line fails, come back, run this line, delete the half-made folder with `rm -rf ~/m23lab/venv`, and run the second part again.

Warning: this command changes the system, needs internet and your sudo password, and is for WSL2 or the lab guest only.

**Linux**
```
# Install the Python venv module
sudo apt install python3-venv
```

Second, the venv itself. These lines change only your home folder, need no sudo, and need internet once for the download:

**Linux**
```
# Make the module's folder
mkdir -p ~/m23lab
# Make a virtual environment in it
python3 -m venv ~/m23lab/venv
# Install the pinned moto and boto3 versions into it
~/m23lab/venv/bin/pip install 'moto[s3,iam]==5.2.5' 'boto3==1.43.126'
```

The pip line downloads moto, boto3 and the packages they depend on, and should end with a line starting `Successfully installed` that names them. If it ends in an error instead, read the last lines: a network error means try again once you're online, and an error naming moto or boto3 means check that you typed the line exactly. Running the pip line again is safe. If you can't install the venv at all, you can still do most of this lesson: see the note after the first block.

All policies, accounts and identities are made up. AWS account IDs are documentation examples, Azure GUIDs contain `FAKE`, and bucket names end in `EXAMPLE` or `example`. No cloud account is used and no provider is contacted.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Read an AWS IAM policy and decide whether a request is allowed, explicitly denied or implicitly denied.
- Spot two common policy traps: `NotAction` with `Allow`, and an MFA condition that does not apply to access keys.
- Evaluate Azure role assignments across scopes, including inherited roles, NotActions, DataActions and deny assignments.
- Compare an offline evaluator's decisions with a local AWS emulator and state what each can and cannot prove.
- Write a small program that checks policies against house rules and reports each statement that breaks one.

## Reading and evaluating AWS IAM and Azure RBAC policies offline, without a cloud account

### The problem

Northstar's migration plan includes three AWS policies and four Azure role assignments, written by Joe Doe (`jdoe`) and a vendor. Jordan Lee (`jlee`) has to sign off on them, and nobody has a cloud account yet. Reading JSON by eye works for one statement. It fails when statements interact: a deny in one place, a wildcard in another, a role inherited from three levels up. Jordan needs a method that gives the same answer every time and shows which statement decided it.

### How AWS decides

An AWS policy is a JSON document of statements. Each statement has an `Effect` (Allow or Deny), the `Action`s it covers, such as `s3:GetObject`, the `Resource`s it covers, written as Amazon Resource Names (ARNs), and optional `Condition`s on the request. Actions and resources may use `*` and `?` wildcards.

An **identity-based policy** is attached to a user, group or role and says what that identity may do. A **resource-based policy** is attached to a resource, such as an S3 bucket, and says who may act on it. Within one account, AWS documents that an action is allowed if either kind of policy allows it, unless something denies it. Across accounts the rule is stricter: AWS allows the request only if an identity-based policy in the caller's account and the resource-based policy in the resource's account both allow it.

The core rule has three steps, and the order matters:

1. If any applicable statement denies the request, it is denied. That is an **explicit deny**, and it overrides every allow.
2. Otherwise, if some statement allows it, it is allowed.
3. Otherwise it is denied. That is an **implicit deny**: nothing said yes.

AWS adds more layers on top. A permissions boundary is a cap attached to one user or role. Service control policies (SCPs) and resource control policies (RCPs) are set in AWS Organizations, the service that groups many accounts under one owner: SCPs cap what the identities in an account can do, and RCPs cap what can be done to the resources in it. A session policy is passed in when someone starts a temporary session, for example when taking on a role. Each of those can only narrow what is allowed, never grant, because the request must pass every applicable layer, and an explicit deny in any of them wins. The evaluator in this lesson implements only identity-based policies with the three-step rule, and it says so in its own docstring.

### Two traps that look harmless

`NotAction` means "every action except these." AWS's documentation warns that combining it with `Allow` can grant far more than intended, and gives the example of `"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"`: every action in every service except IAM. A deployer role with that statement cannot create users, but it can read every research file and delete every bucket.

The second trap is in conditions. `aws:MultiFactorAuthPresent` is only included in requests made with temporary credentials: short-lived keys AWS issues for one session. That includes console sign-in, because AWS creates temporary credentials behind the scenes when an IAM user signs in to the console, so console requests carry the key. Long-term access keys, the fixed key pair a user's scripts sign requests with (*Cloud incident response and cleanup* covers them), never carry it. AWS documents that it is absent when someone uses long-term access keys, and that `"Deny"` with `"Bool": {"aws:MultiFactorAuthPresent": "false"}` therefore does not deny those requests. The documented fix is `BoolIfExists`, which treats a missing key as a match. AWS also warns that this fix denies every request made with access keys, because they never carry MFA, so scripts that use access keys will break. The evaluator implements both operators so you can see the difference in Try it.

### Worked example: evaluate Northstar's AWS policies

`jdoe-ops.json` lets Joe read, write and delete objects in the portal bucket, with a deny on delete when MFA is false. `deployer-temp.json` is the vendor's "temporary" deployer policy, built with `NotAction`. `iam_eval.py` reads each request, collects the policies attached to that identity and prints the decision and the statement that made it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Stop with a message if the venv from Before you start is missing (-x: the venv's python exists and can run)
[ -x ~/m23lab/venv/bin/python ] || { echo 'No venv yet: run the install commands from Before you start in Lesson 23.3.'; exit 1; }
# Work in the lab folder
cd ~/m23lab
# Use the venv's Python to import moto and boto3 and print their versions
venv/bin/python -c 'import moto, boto3; print("moto", moto.__version__, "boto3", boto3.__version__)'
)
```
```text
moto 5.2.5 boto3 1.43.126
```

Block 1 only checks the venv from Before you start. It prints the pinned versions, or a reminder to run the install first. Without the venv, the reminder is all it prints, and it stops inside its `( ... )`, so your terminal stays open. You can still run the `iam_eval.py` and `rbac_eval.py` blocks and Try it Parts 1, 2, 4 and 5. The emulator block (`moto_check.py`) and Try it Part 3 stop with `bash: ../venv/bin/python: No such file or directory`; read their captured outputs instead.

The next block writes its files with `cat > file <<'EOF'`, which copies every line up to `EOF` into the file. The quotes around `EOF` stop the shell from changing anything in between.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folders ~/m23lab/iam and its policies subfolder if they are not there yet, then work in ~/m23lab/iam
mkdir -p ~/m23lab/iam/policies && cd ~/m23lab/iam
# Write jdoe's example policy: allow get, put and delete on the portal bucket, but deny delete when MFA is not present
cat > policies/jdoe-ops.json <<'EOF'
{"Version": "2012-10-17", "Statement": [
  {"Sid": "PortalObjects", "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
   "Resource": "arn:aws:s3:::ns-portal-EXAMPLE/*"},
  {"Sid": "NoDeleteWithoutMFA", "Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*",
   "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}}]}
EOF
# Write the deployer's example policy: allow every action except IAM ones (NotAction) on every resource
cat > policies/deployer-temp.json <<'EOF'
{"Version": "2012-10-17", "Statement": [
  {"Sid": "EverythingButIAM", "Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}
EOF
# Write iam_eval.py: an offline teaching evaluator for a subset of AWS IAM policy logic (explicit Deny wins, then Allow, else implicit deny)
cat > iam_eval.py <<'EOF'
"""Offline teaching evaluator for a SUBSET of AWS IAM policy logic (identity-based policies only):
explicit Deny wins; otherwise an Allow is needed; otherwise implicit deny.
Covers Action/NotAction, Resource with * and ? wildcards, and the Bool and StringEquals condition
operators and BoolIfExists. A key missing from the request context does not match,
except under ...IfExists, where a missing key counts as a match.
Not covered: resource-based policies, permissions boundaries, SCPs/RCPs, session policies,
NotResource, policy variables, other operators. It is NOT the real AWS engine."""
import fnmatch, json, sys
def listify(x): return x if isinstance(x, list) else [x]
def action_match(patterns, action):
    return any(fnmatch.fnmatchcase(action.lower(), p.lower()) for p in listify(patterns))
def cond_ok(cond, ctx):
    for op, pairs in cond.items():
        if op not in ('Bool', 'StringEquals', 'BoolIfExists'): raise ValueError('operator not covered: ' + op)
        for key, want in pairs.items():
            if key not in ctx:
                if op.endswith('IfExists'): continue
                return False
            if str(ctx[key]).lower() not in [str(w).lower() for w in listify(want)]:
                return False
    return True
def applies(st, action, resource, ctx):
    if 'NotAction' in st: hit = not action_match(st['NotAction'], action)
    else: hit = action_match(st['Action'], action)
    hit = hit and any(fnmatch.fnmatchcase(resource, r) for r in listify(st['Resource']))
    return hit and cond_ok(st.get('Condition', {}), ctx)
def evaluate(policies, action, resource, ctx):
    allow = None
    for pname, doc in policies:
        for st in listify(doc['Statement']):
            if applies(st, action, resource, ctx):
                if st['Effect'] == 'Deny': return 'DENY (explicit: %s/%s)' % (pname, st.get('Sid', '?'))
                allow = allow or 'ALLOW (%s/%s)' % (pname, st.get('Sid', '?'))
    return allow or 'DENY (implicit: no statement allows it)'
if __name__ == '__main__':
    attached = json.load(open(sys.argv[2] if len(sys.argv) > 2 else 'attachments.json'))
    for req in json.load(open(sys.argv[1])):
        pols = [(p, json.load(open('policies/%s.json' % p))) for p in attached[req['who']]]
        print('%-9s %-17s %-38s %s' % (req['who'], req['action'], req['resource'],
              evaluate(pols, req['action'], req['resource'], req.get('context', {}))))
EOF
# Write attachments.json: which policy is attached to which identity
cat > attachments.json <<'EOF'
{"jdoe": ["jdoe-ops"], "deployer": ["deployer-temp"]}
EOF
# Write requests.json: the test requests (who, action, resource, and request context where it matters)
cat > requests.json <<'EOF'
[{"who": "jdoe", "action": "s3:GetObject", "resource": "arn:aws:s3:::ns-portal-EXAMPLE/index.html"},
 {"who": "jdoe", "action": "s3:GetObject", "resource": "arn:aws:s3:::ns-research-EXAMPLE/cohort.csv"},
 {"who": "jdoe", "action": "s3:DeleteObject", "resource": "arn:aws:s3:::ns-portal-EXAMPLE/old.html",
  "context": {"aws:MultiFactorAuthPresent": "false"}},
 {"who": "jdoe", "action": "s3:DeleteObject", "resource": "arn:aws:s3:::ns-portal-EXAMPLE/old.html",
  "context": {"aws:MultiFactorAuthPresent": "true"}},
 {"who": "deployer", "action": "iam:CreateUser", "resource": "arn:aws:iam::111122223333:user/x"},
 {"who": "deployer", "action": "s3:GetObject", "resource": "arn:aws:s3:::ns-research-EXAMPLE/cohort.csv"}]
EOF
# Evaluate every request and print the decision
python3 iam_eval.py requests.json
)
```
```text
jdoe      s3:GetObject      arn:aws:s3:::ns-portal-EXAMPLE/index.html ALLOW (jdoe-ops/PortalObjects)
jdoe      s3:GetObject      arn:aws:s3:::ns-research-EXAMPLE/cohort.csv DENY (implicit: no statement allows it)
jdoe      s3:DeleteObject   arn:aws:s3:::ns-portal-EXAMPLE/old.html DENY (explicit: jdoe-ops/NoDeleteWithoutMFA)
jdoe      s3:DeleteObject   arn:aws:s3:::ns-portal-EXAMPLE/old.html ALLOW (jdoe-ops/PortalObjects)
deployer  iam:CreateUser    arn:aws:iam::111122223333:user/x       DENY (implicit: no statement allows it)
deployer  s3:GetObject      arn:aws:s3:::ns-research-EXAMPLE/cohort.csv ALLOW (deployer-temp/EverythingButIAM)
```

Read each line as a sentence. Joe may read `index.html` in the portal bucket because of `PortalObjects`. Joe may not read the research bucket, and the reason is implicit: nothing allows it. A delete with MFA false is explicitly denied by `NoDeleteWithoutMFA`, which overrides the allow; with MFA true, the deny's condition does not match, so the allow stands. The deployer cannot create an IAM user, but it can read `cohort.csv` from the research bucket. That last line is the finding: a statement written to block IAM changes grants the vendor the research data.

How the script gets there: `listify` turns a single string into a one-item list, so a statement may give one Action or a list. `fnmatch.fnmatchcase` compares a name with a shell-style pattern, where `*` stands for any run of characters and `?` for one. `evaluate` returns at the first Deny that matches; for Allows it keeps the first one found (`allow or ...` keeps an earlier value) and goes on looking for a Deny. `sys.argv` holds the command-line arguments: the request file, then an optional attachments file. `%-9s` pads a field to a fixed width, which is why the long ARNs push the decision to the right.

If you reuse the code, know where it differs from IAM. It lowercases actions before comparing, which is right because IAM action names are case-insensitive, and it leaves ARNs as written, which fits because AWS treats names in ARNs, such as IAM user names, as case-sensitive. `fnmatch` is shell globbing, not IAM matching: it reads `[` and `]` as a set of characters, which IAM never does, and its `*` crosses the colons in an ARN, while IAM keeps a `*` inside one colon-separated part unless it is that part's last character. It also compares condition values without regard to case, which is fine for `Bool` but wrong for `StringEquals`, which AWS compares case-sensitively.

### How Azure RBAC decides

Azure uses a different structure. A **role assignment** connects three things: a security principal (a user, a group, a service principal or a managed identity; the last two are identities that apps and services use, like the workload identities in [Identity lifecycle and workload identities](../10_Identity_and_access/10-08_identity-lifecycle.md) (Lesson 10.8)), a role definition and a scope. Microsoft documents four scope levels in a parent-child chain: management group (a folder of subscriptions), subscription (a billing and access container for resources), resource group (a folder of related resources) and resource. An assignment at a parent scope applies to everything below it. Assignments add up: your permissions are the sum of all your assignments at the request's scope and above.

A role definition separates two kinds of permission. `Actions` and `NotActions` cover management operations on the control plane; effective management permissions are Actions minus NotActions. `DataActions` cover operations on the data inside a resource, such as reading a blob. Microsoft's published Owner role has `Actions: *` and no DataActions. Contributor also has `*`, minus NotActions that include writing and deleting role assignments. Reader has `*/read`. So an Owner's role definition gives it no data permission, but that doesn't keep it from the data. An Owner can grant itself a data role. And Microsoft documents that Owner and Contributor both include `Microsoft.Storage/storageAccounts/listkeys/action`, which reads the storage account's access keys, and whoever holds those keys can read the blobs. The teaching model below leaves that path out.

Deny assignments are checked first and block access even when a role assignment grants it. Microsoft documents that you cannot create your own deny assignments directly; Azure creates them, for example when a deployment stack is created with deny settings. Microsoft's page, updated October 2026, lists customer-managed deny assignments as a private preview.

Don't confuse these Azure roles with the Microsoft Entra roles from [Entra ID and hybrid identity](../11_Enterprise_directories/11-06_entra-id.md) (Lesson 11.6). Entra roles manage the directory, Azure roles manage Azure resources, and by default neither kind gives any rights in the other. Google Cloud, the third provider in the Datadog figures, works much like Azure: allow policies bind principals to roles on an organization, folder, project or single resource, each binding applies to everything below it, and deny policies block a permission even when a role grants it.

### Worked example: evaluate Northstar's Azure assignments

`azure.json` holds four role assignments and one deny assignment. Owner, Contributor and Reader follow Microsoft's published definitions, with Contributor's NotActions shortened to the Authorization entries. `research-blob-reader` is a made-up custom role with one DataAction. The vendor's service principal, `vendor-svc`, was given Owner at the `northstar` management group "to set up the landing zone." `rbac_eval.py` walks from the requested scope up through its parents. The requests file is written with `<<EOF` without quotes, so the shell replaces `$RG` with the resource group's scope before saving; each line holds who, the operation, the scope and `mgmt` or `data`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/iam
# Write azure.json: example Azure role definitions, role assignments at each scope, one deny assignment and the scope parents (FAKE GUIDs)
cat > azure.json <<'EOF'
{"_note": "EXAMPLE scopes and FAKE GUIDs. Owner, Contributor and Reader follow Microsoft's published definitions (Contributor's NotActions shortened to the Authorization entries). research-blob-reader is a made-up custom role.",
 "roles": {
  "Owner": {"actions": ["*"], "notActions": [], "dataActions": []},
  "Contributor": {"actions": ["*"], "notActions": ["Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write", "Microsoft.Authorization/elevateAccess/Action"], "dataActions": []},
  "Reader": {"actions": ["*/read"], "notActions": [], "dataActions": []},
  "research-blob-reader": {"actions": [], "notActions": [], "dataActions": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"]}},
 "assignments": [
  {"who": "vendor-svc", "role": "Owner", "scope": "/providers/Microsoft.Management/managementGroups/northstar"},
  {"who": "jlee", "role": "Reader", "scope": "/providers/Microsoft.Management/managementGroups/northstar"},
  {"who": "jdoe", "role": "Contributor", "scope": "/subscriptions/00000000-FAKE-0000-0000-000000000001"},
  {"who": "dana", "role": "research-blob-reader", "scope": "/subscriptions/00000000-FAKE-0000-0000-000000000001/resourceGroups/research"}],
 "denyAssignments": [
  {"who": "*", "actions": ["Microsoft.Storage/storageAccounts/delete"], "scope": "/subscriptions/00000000-FAKE-0000-0000-000000000001/resourceGroups/research"}],
 "parents": {"/subscriptions/00000000-FAKE-0000-0000-000000000001": "/providers/Microsoft.Management/managementGroups/northstar"}}
EOF
# Write rbac_eval.py: an offline teaching evaluator for a subset of Azure RBAC (deny assignments first, then the roles assigned at this scope or a parent)
cat > rbac_eval.py <<'EOF'
"""Offline teaching evaluator for a SUBSET of Azure RBAC: deny assignments first; then the union of
role assignments at the request scope or any parent scope; Actions minus NotActions for management
operations, DataActions for data operations. Not covered: NotDataActions, conditions (ABAC),
PIM, classic administrators, Entra ID roles. It is NOT Azure's engine."""
import fnmatch, json, sys
cfg = json.load(open('azure.json'))
def parent(scope):
    if '/resourceGroups/' in scope:
        sub, rest = scope.split('/resourceGroups/', 1)
        return sub + '/resourceGroups/' + rest.split('/')[0] if '/' in rest else sub
    return cfg['parents'].get(scope)
def chain(scope):
    out = []
    while scope:
        out.append(scope)
        scope = parent(scope)
    return out
def m(pats, op): return any(fnmatch.fnmatch(op.lower(), p.lower()) for p in pats)
def check(who, op, scope, data=False):
    scopes = chain(scope)
    for d in cfg['denyAssignments']:
        if d['who'] in ('*', who) and d['scope'] in scopes and m(d['actions'], op):
            return 'DENY (deny assignment at %s)' % d['scope'].split('/')[-1]
    for a in cfg['assignments']:
        if a['who'] != who or a['scope'] not in scopes: continue
        r = cfg['roles'][a['role']]
        ok = m(r['dataActions'], op) if data else (m(r['actions'], op) and not m(r['notActions'], op))
        if ok:
            how = 'inherited from' if a['scope'] != scope else 'assigned at'
            return 'ALLOW (%s, %s %s)' % (a['role'], how, a['scope'].split('/')[-1])
    return 'DENY (no role assignment grants it)'
for line in open(sys.argv[1]):
    who, op, scope, kind = line.split()
    print('%-10s %-62s %s' % (who, op, check(who, op, scope, kind == 'data')))
EOF
# Keep the research resource group's scope path in RG
RG=/subscriptions/00000000-FAKE-0000-0000-000000000001/resourceGroups/research
# Write the test requests, one per line: who, operation, scope, mgmt or data (unquoted EOF, so $RG is filled in)
cat > azure-requests.txt <<EOF
vendor-svc Microsoft.Authorization/roleAssignments/write $RG mgmt
jdoe Microsoft.Authorization/roleAssignments/write $RG mgmt
jdoe Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read $RG data
dana Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read $RG data
vendor-svc Microsoft.Storage/storageAccounts/delete $RG mgmt
EOF
# Evaluate every request and print the decision
python3 rbac_eval.py azure-requests.txt
)
```
```text
vendor-svc Microsoft.Authorization/roleAssignments/write                  ALLOW (Owner, inherited from northstar)
jdoe       Microsoft.Authorization/roleAssignments/write                  DENY (no role assignment grants it)
jdoe       Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read DENY (no role assignment grants it)
dana       Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read ALLOW (research-blob-reader, assigned at research)
vendor-svc Microsoft.Storage/storageAccounts/delete                       DENY (deny assignment at research)
```

The first line is the finding. `vendor-svc` can write role assignments in the research resource group because its Owner role was assigned two levels up, at the management group above the subscription, and is inherited. It could grant itself, or anyone, access to the research data. Joe, a Contributor, cannot write role assignments: Contributor's NotActions remove that. In the model, Joe also cannot read blob data, because Contributor has no DataActions. In real Azure that is not the end of it: Contributor can still list the storage account's keys and read blobs with them, so a reviewer counts Contributor at the subscription as possible data access. Dana (`dana`) can, through her data role assigned at the research group. Deleting the storage account is denied for everyone, including the Owner, by the deny assignment.

The picture puts the two decision models from the worked examples side by side.

![Two decision models from the lesson. AWS identity-based policies, as iam_eval.py applies them: first, if any matching statement denies the request, it is an explicit deny, as for jdoe's s3:DeleteObject with aws:MultiFactorAuthPresent false, denied by NoDeleteWithoutMFA; otherwise, if a statement allows it, it is allowed, as for jdoe's s3:GetObject on the portal bucket through PortalObjects; otherwise it is an implicit deny, as for jdoe's s3:GetObject on the research bucket. Azure RBAC, as rbac_eval.py applies it: deny assignments are checked first, then role assignments at the request's scope and every parent. The research resource group sits under subscription 00000000-FAKE-0000-0000-000000000001, which sits under management group northstar. vendor-svc's Owner assignment at northstar is inherited down to the research group, so it can write role assignments there, while the deny assignment at research stops it from deleting the storage account](assets/23-03-eval.svg)

### Worked example: check the evaluator against a local emulator

An offline evaluator is only as good as its rules. moto is an open-source library that emulates AWS APIs inside a Python process, with no network calls to AWS. moto checks permissions only when you switch that on, and its documentation calls the check very basic.

`moto_check.py` switches it on with `@set_initial_no_auth_action_count(6)`. A line starting with `@` is a decorator: it wraps the function below it. This one turns checking on inside `main` but lets the first six calls through unchecked, which is how the script creates the user, the policy, the attachment, Joe's access key, the bucket and the object with made-up admin keys. moto's documentation gives the INITIAL_NO_AUTH_ACTION_COUNT environment variable as the other way to do this; with neither, moto never checks at all.

`@mock_aws` sends every boto3 call inside `main` to moto instead of AWS. From the seventh call on, the script sends real boto3 S3 requests signed with Joe's emulated access key and compares each result with `iam_eval.py`'s prediction for the same policy. Each call is wrapped in `lambda:` so the loop can run it inside `try`; a refusal raises `ClientError`, and `e.response['Error']['Code']` reads its error code, such as `AccessDenied`.

The key is never printed: moto generates keys in AWS's real format, which secret scanners would flag.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/iam
# Write moto_check.py: creates jdoe in moto's local IAM emulator, then makes real boto3 S3 calls with jdoe's key (keys never printed)
cat > moto_check.py <<'EOF'
"""Create jdoe in moto's local IAM emulator, then send real boto3 S3 calls with jdoe's key.
moto enforces a basic subset of IAM after the first 6 setup calls. Keys are never printed."""
import json, boto3, botocore
from moto import mock_aws
from moto.core import set_initial_no_auth_action_count
from iam_eval import evaluate
ADMIN = dict(region_name='us-east-1', aws_access_key_id='FAKE-ADMIN', aws_secret_access_key='FAKE-ADMIN')
POLICY = {"Version": "2012-10-17", "Statement": [
    {"Sid": "PortalRead", "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
     "Resource": "arn:aws:s3:::ns-portal-example/*"}]}
@set_initial_no_auth_action_count(6)
@mock_aws
def main():
    iam, s3a = boto3.client('iam', **ADMIN), boto3.client('s3', **ADMIN)
    iam.create_user(UserName='jdoe')
    arn = iam.create_policy(PolicyName='jdoe-portal', PolicyDocument=json.dumps(POLICY))['Policy']['Arn']
    iam.attach_user_policy(UserName='jdoe', PolicyArn=arn)
    key = iam.create_access_key(UserName='jdoe')['AccessKey']
    s3a.create_bucket(Bucket='ns-portal-example')
    s3a.put_object(Bucket='ns-portal-example', Key='index.html', Body=b'FAKE page')
    print('setup: user, policy, key (not printed), bucket and object created in moto')
    s3 = boto3.client('s3', region_name='us-east-1', aws_access_key_id=key['AccessKeyId'],
                      aws_secret_access_key=key['SecretAccessKey'])
    calls = [('s3:GetObject', 'index.html', lambda: s3.get_object(Bucket='ns-portal-example', Key='index.html')),
             ('s3:DeleteObject', 'index.html', lambda: s3.delete_object(Bucket='ns-portal-example', Key='index.html'))]
    for action, obj, fn in calls:
        try: fn(); got = 'ALLOWED'
        except botocore.exceptions.ClientError as e: got = e.response['Error']['Code']
        predicted = evaluate([('jdoe-portal', POLICY)], action, 'arn:aws:s3:::ns-portal-example/' + obj, {})
        print('%-16s moto: %-13s offline evaluator: %s' % (action, got, predicted))
main()
EOF
# Run it with the venv's Python, where moto and boto3 are installed
../venv/bin/python moto_check.py
)
```
```text
setup: user, policy, key (not printed), bucket and object created in moto
s3:GetObject     moto: ALLOWED       offline evaluator: ALLOW (jdoe-portal/PortalRead)
s3:DeleteObject  moto: AccessDenied  offline evaluator: DENY (implicit: no statement allows it)
```

The two agree on both requests. That raises confidence in the evaluator for this simple case, and it is the most it can do. moto is a third implementation of AWS's rules, not AWS. It does not implement the IAM policy simulator API, and its enforcement covers less than the real service. Agreement between two models is evidence, not proof. Anything you would bet production on needs the real service's own tools, described below.

### How AWS checks a policy with its own engine (reading only)

You do not need an AWS account for this course, and nothing here asks you to open one. It still helps to know the tool a cloud team would use to confirm what `iam_eval.py` and moto told you. AWS's IAM policy simulator runs a policy through AWS's own evaluation engine without sending any real request. AWS announced in July 2026 that the simulator is now part of the IAM console, in its navigation pane, replacing the standalone simulator site. In Custom mode you paste a policy, such as `policies/jdoe-ops.json`, pick an action and a resource, such as `s3:DeleteObject` on `arn:aws:s3:::ns-portal-EXAMPLE/old.html`, and read whether it would be allowed or denied and which statement decided it.

Two limits matter when you read its answers. Because it sends no real request, AWS warns that its results can differ from a live environment. And it is a fourth opinion, not proof: when the simulator, moto and `iam_eval.py` disagree, the disagreement is the finding to write up. In your own work, the free practice for this skill is the one you just did: build a request by hand, predict the answer from the evaluation order, and check it with two independent tools.

### Check your understanding

1. Explain to a colleague how an explicit deny differs from an implicit deny, and which one beats an allow.
2. A colleague wrote `deployer-temp.json` to "exclude" something and is surprised it can read the research bucket. Explain why.
3. A colleague insists nobody assigned `vendor-svc` anything in the research resource group. Explain how it can still write role assignments there.

## Common mistakes

**Reading `NotAction` as a deny.** With `Allow`, it grants everything not listed, across every service.

**Trusting `Bool` with `aws:MultiFactorAuthPresent`.** The key is absent for access keys; use `BoolIfExists` for MFA deny statements.

**Checking only the assignment at the resource.** Azure roles inherit from every parent scope; review assignments at management group and subscription level too.

**Assuming no DataActions means no data access.** Owner and Contributor have no DataActions, but Owner can grant itself a data role and both can list a storage account's keys, so treat them as data access in a review.

**Treating an evaluator's answer as the provider's answer.** State the subset your tool covers and confirm important decisions with the provider's own tools.

## Try it

Parts 1 to 4 take about 25 minutes, and Part 5, where you write a program yourself, about 40 more. Parts 1 to 4 work in `~/m23lab/iam`, the folder the worked examples made; Part 5 has a folder of its own. Parts 1 to 4 use `policies/`, `iam_eval.py`, `azure.json`, `rbac_eval.py` and `moto_check.py` from there; if any is missing, rerun the worked examples' blocks in order. Each part writes only its own new files and overwrites them on a rerun, so running a part twice is safe. Without the venv, Parts 1, 2, 4 and 5 run; Part 3 stops with `bash: ../venv/bin/python: No such file or directory`, so read its captured output instead.

**Part 1: Close the MFA gap for access keys**

Purpose: see why `Bool` misses requests made with long-term access keys and `BoolIfExists` does not.

Do: the block makes a copy of `jdoe-ops.json` that uses `BoolIfExists` instead of `Bool` (the original is untouched), then evaluates a delete with no MFA key in the request context, which is what a request with long-term access keys looks like, against both versions.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/iam
# Make a copy of jdoe's policy with the Bool condition changed to BoolIfExists
sed 's/"Bool":/"BoolIfExists":/' policies/jdoe-ops.json > policies/jdoe-ops-fixed.json
# Write attachments-try.json: jdoe keeps the old policy, jdoe-fixed gets the new copy
echo '{"jdoe": ["jdoe-ops"], "jdoe-fixed": ["jdoe-ops-fixed"]}' > attachments-try.json
# Write try1.json: the same delete for both, with no MFA key in the request context
cat > try1.json <<'EOF'
[{"who": "jdoe", "action": "s3:DeleteObject", "resource": "arn:aws:s3:::ns-portal-EXAMPLE/old.html"},
 {"who": "jdoe-fixed", "action": "s3:DeleteObject", "resource": "arn:aws:s3:::ns-portal-EXAMPLE/old.html"}]
EOF
# Evaluate both requests with those attachments
python3 iam_eval.py try1.json attachments-try.json
)
```
```text
jdoe      s3:DeleteObject   arn:aws:s3:::ns-portal-EXAMPLE/old.html ALLOW (jdoe-ops/PortalObjects)
jdoe-fixed s3:DeleteObject   arn:aws:s3:::ns-portal-EXAMPLE/old.html DENY (explicit: jdoe-ops-fixed/NoDeleteWithoutMFA)
```

Expected: two lines. The `jdoe` line ends in `ALLOW (jdoe-ops/PortalObjects)` and the `jdoe-fixed` line in `DENY (explicit: jdoe-ops-fixed/NoDeleteWithoutMFA)`. The second line sits one place to the right because `jdoe-fixed` is longer than the 9-character column.

If it differs: if both lines say ALLOW, the copy didn't change; `grep BoolIfExists policies/jdoe-ops-fixed.json` should print the deny statement. If Python says `No such file or directory` for `iam_eval.py` or a policy, rerun the AWS worked example's block, then this part.

**Part 2: Check what Reader can and cannot see**

Purpose: practice inherited Azure roles and the split between management and data permissions.

Do: Jordan has Reader at the management group. The block checks whether Jordan can read the research storage account's settings and whether Jordan can read a blob in it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/iam
# Keep the research resource group's scope path in RG
RG=/subscriptions/00000000-FAKE-0000-0000-000000000001/resourceGroups/research
# Write try2.txt: jlee reads the storage account (mgmt) and reads a blob (data) in that scope
printf 'jlee Microsoft.Storage/storageAccounts/read %s mgmt\njlee Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read %s data\n' "$RG" "$RG" > try2.txt
# Evaluate both requests
python3 rbac_eval.py try2.txt
)
```
```text
jlee       Microsoft.Storage/storageAccounts/read                         ALLOW (Reader, inherited from northstar)
jlee       Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read DENY (no role assignment grants it)
```

Expected: `ALLOW (Reader, inherited from northstar)` for the account settings and `DENY (no role assignment grants it)` for the blob.

If it differs: a `FileNotFoundError` for `azure.json` means the Azure worked example hasn't run in this folder; rerun its block, then this part.

**Part 3: Change the policy in both models**

Purpose: see whether the evaluator and the emulator move together when a policy changes, and decide what that agreement proves. This part needs the venv.

Do: the block copies the emulator script to `try3.py` with `s3:DeleteObject` added to its policy (`moto_check.py` is untouched), prints the new action list, and runs the comparison again. Then write one sentence on what the agreement shows and what it doesn't.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/iam
# Make try3.py, a copy of moto_check.py whose policy also allows s3:DeleteObject
sed 's/"Action": \["s3:GetObject", "s3:PutObject"\]/"Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]/' \
    moto_check.py > try3.py
# Print only the Action lists in try3.py, to show the change took
grep -o '"Action": \[[^]]*\]' try3.py
# Run the changed check with the venv's Python
../venv/bin/python try3.py
)
```
```text
"Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
setup: user, policy, key (not printed), bucket and object created in moto
s3:GetObject     moto: ALLOWED       offline evaluator: ALLOW (jdoe-portal/PortalRead)
s3:DeleteObject  moto: ALLOWED       offline evaluator: ALLOW (jdoe-portal/PortalRead)
```

Expected: the new action list, the setup line, and both requests `ALLOWED` by moto and `ALLOW (jdoe-portal/PortalRead)` from the evaluator.

If it differs: without the venv, the block stops with `bash: ../venv/bin/python: No such file or directory`; read the captured output above. If the block prints nothing and stops, `grep` found no new action list because `moto_check.py` no longer holds the original one; rerun the emulator worked example's block, then this part. If you installed newer moto or boto3 than the pins, results may differ; reinstall the pinned versions.

**Part 4: Write the finding for the vendor's deployer policy**

Purpose: practice the reviewer's decision and writing: propose a scoped replacement for `deployer-temp.json`, check it, and write a design-review finding.

Do: the block writes `policies/deployer-scoped.json`, which allows only reading and writing objects in the portal bucket, and evaluates the old and new policies side by side. The original files are untouched.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/iam
# Write a scoped deployer policy: only put and get, only on the portal bucket's objects
cat > policies/deployer-scoped.json <<'EOF'
{"Version": "2012-10-17", "Statement": [
  {"Sid": "DeployPortal", "Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"],
   "Resource": "arn:aws:s3:::ns-portal-EXAMPLE/*"}]}
EOF
# Write attachments-try4.json: the old deployer keeps the broad policy, deployer-new gets the scoped one
echo '{"deployer": ["deployer-temp"], "deployer-new": ["deployer-scoped"]}' > attachments-try4.json
# Write try4.json: a research read for each, plus a portal upload and a bucket delete for deployer-new
cat > try4.json <<'EOF'
[{"who": "deployer", "action": "s3:GetObject", "resource": "arn:aws:s3:::ns-research-EXAMPLE/cohort.csv"},
 {"who": "deployer-new", "action": "s3:GetObject", "resource": "arn:aws:s3:::ns-research-EXAMPLE/cohort.csv"},
 {"who": "deployer-new", "action": "s3:PutObject", "resource": "arn:aws:s3:::ns-portal-EXAMPLE/app.js"},
 {"who": "deployer-new", "action": "s3:DeleteBucket", "resource": "arn:aws:s3:::ns-portal-EXAMPLE"}]
EOF
# Evaluate the four requests
python3 iam_eval.py try4.json attachments-try4.json
)
```
```text
deployer  s3:GetObject      arn:aws:s3:::ns-research-EXAMPLE/cohort.csv ALLOW (deployer-temp/EverythingButIAM)
deployer-new s3:GetObject      arn:aws:s3:::ns-research-EXAMPLE/cohort.csv DENY (implicit: no statement allows it)
deployer-new s3:PutObject      arn:aws:s3:::ns-portal-EXAMPLE/app.js  ALLOW (deployer-scoped/DeployPortal)
deployer-new s3:DeleteBucket   arn:aws:s3:::ns-portal-EXAMPLE         DENY (implicit: no statement allows it)
```

Then write the finding in your notes, one line each: Rule (what the policy should allow), Evidence (the statement and the evaluator line that shows the problem), Risk (what someone holding the deployer's credentials could do), Fix (the replacement policy, who owns the change and how it is confirmed). Add one line on what the evaluator's result does and does not prove.

Expected: four lines. Look at the two `cohort.csv` lines: the old policy's and the new one's. The new policy should allow only the portal upload. Compare your output with the captured output above.

If it differs: if Python says `No such file or directory`, rerun the AWS worked example's block, then this part. If a `deployer-new` line says ALLOW for the research bucket, check that `policies/deployer-scoped.json` names only the portal bucket.

**Part 5: Write it from blank: a policy checker**

Purpose: a house rule for policies holds only if something checks every new policy against it. You write that checker. It is the first step to Mission 23: there too, your program gets the name of one JSON file and prints one JSON object with its findings, but for eight design files and eleven other rules.

Do: The rules are those of the write-it-from-blank parts in Module 8. Start from an empty file and type the code yourself. You may look at this lesson's programs and at Python's own help; don't paste from them, and don't ask an AI assistant to write it, because the point is to find out what you can produce alone. You need Python 3 only, not the venv. Plan 40 minutes, then compare with "Check your answers".

Write `policy_check.py` in `~/m23own`. It is started as `python3 policy_check.py FILE` and uses only Python's standard library. FILE holds `{"policies": {name: policy, ...}}`, as `policies.json` below does. The program looks at every statement of every policy and reports each one that breaks a rule:

| Rule | What breaks it |
|---|---|
| `no-sid` | The statement has no `Sid`, or an empty one. A finding or a log line can then not name it. This is the only rule that is also checked for `Deny` statements |
| `wide-action` | An `Allow` statement has an action with a `*` in it. Fine is a `*` in an action whose name, after the colon, begins with `Get`, `List` or `Describe` |
| `delete-without-mfa` | An `Allow` statement has an action whose name, after the colon, begins with `Delete`, and no condition `Bool` with `aws:MultiFactorAuthPresent` set to true. JSON may hold that value as the text `"true"` or as the plain value `true` |
| `outside-northstar` | An `Allow` statement has a resource that doesn't begin with `arn:aws:s3:::ns-`. One such resource in a list is enough |

More about the input, all of it from this lesson or from AWS's format:

- `Action` and `Resource` are a text or a list of texts. `Statement` is a list, or a single statement without a list around it.
- AWS doesn't tell upper and lower case apart in action names: `s3:deleteobject` is a delete too.
- A statement may have `NotAction` and then no `Action`. The two rules about actions don't apply to it here, because Mission 23 has a rule of its own for that.

The output is one JSON object and nothing else: `{"findings": [{"policy": "portal-ops", "statement": 2, "rule": "no-sid"}]}`. `statement` is the place in the list, counted from 0. Each rule stands at most once for each statement. Sort the findings by policy name, then statement, then rule name. With no findings the list is empty. The exit status is 0. If the file can't be read or isn't JSON, print a message of your own to standard error, nothing to standard output, and exit with status 2.

This block writes the sample and the checker. Read the sample first and mark by hand what your program should find. Then read `CASES` in the checker: each line there is a statement and the rules it breaks.

**Linux**

```bash
# Make a folder for your own work and move into it
mkdir -p ~/m23own && cd ~/m23own
# Write policies.json: two made-up policies
cat > policies.json <<'EOF'
{"policies": {
  "portal-ops": {"Version": "2012-10-17", "Statement": [
    {"Sid": "ReadPortal", "Effect": "Allow", "Action": ["s3:GetObject", "s3:List*"],
     "Resource": ["arn:aws:s3:::ns-portal-EXAMPLE", "arn:aws:s3:::ns-portal-EXAMPLE/*"]},
    {"Sid": "CleanUp", "Effect": "Allow", "Action": ["s3:PutObject", "s3:DeleteObject"],
     "Resource": "arn:aws:s3:::ns-portal-EXAMPLE/*",
     "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}},
    {"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::ns-research-EXAMPLE/*"}]},
  "label-printer": {"Version": "2012-10-17", "Statement":
    {"Sid": "Labels", "Effect": "Allow", "Action": "s3:Put*",
     "Resource": ["arn:aws:s3:::ns-labels-EXAMPLE/*", "arn:aws:s3:::vendor-drop-EXAMPLE/*"]}}}}
EOF
# Write check_policy.py: the checker
cat > check_policy.py <<'PY'
"""check_policy.py: judges policy_check.py (Lesson 23.3, Part 5). All policies are made up."""
import json, os, random, subprocess, sys, tempfile

ANSWER = 'policy_check.py'
OURS, MFA = 'arn:aws:s3:::ns-portal-EXAMPLE/*', 'aws:MultiFactorAuthPresent'


def st(action, rules='', resource=OURS, sid='Test', effect='Allow', cond=None, **more):
    """One statement to test, and the rules it breaks."""
    s = dict({'Sid': sid, 'Effect': effect, 'Action': action, 'Resource': resource}, **more)
    if sid is None:
        del s['Sid']
    if action is None:
        del s['Action']
    if cond:
        s['Condition'] = {cond[0]: {MFA: cond[1]}}
    return s, rules.split()


DELETE, VENDOR = 's3:DeleteObject', 'arn:aws:s3:::vendor-drop-EXAMPLE/*'
CASES = {
    'a statement that breaks no rule': [st('s3:GetObject'), st(['s3:PutObject', 's3:GetObject'])],
    'a statement without a Sid, Deny included': [
        st('s3:GetObject', 'no-sid', sid=None), st('s3:GetObject', 'no-sid', sid=''),
        st('s3:*', 'no-sid', sid=None, effect='Deny')],
    'a wildcard in an action': [
        st(a, 'wide-action') for a in ('s3:Put*', 's3:*', '*', 's3:*Object', 's3:PutBucketList*', ['s3:GetObject', 's3:Put*'],
                                       ['s3:Get*', 's3:Put*'], ['s3:Put*', 's3:Get*'])],
    'a wildcard that only reads': [st(a) for a in ('s3:Get*', 's3:list*', ['ec2:Describe*', 's3:GETOBJECT*'])],
    'a delete without a condition': [
        st(a, 'delete-without-mfa') for a in (DELETE, 's3:deleteobject', 's3:DeleteBucket', ['s3:GetObject', DELETE],
                                              [DELETE, 's3:GetObject'])] + [
        st('s3:Delete*', 'delete-without-mfa wide-action')],
    'a delete that needs MFA': [st(DELETE, cond=('Bool', v)) for v in ('true', True)],
    'a delete with a condition that does not hold': [
        st(DELETE, 'delete-without-mfa', cond=c)
        for c in (('BoolIfExists', 'true'), ('StringEquals', 'true'), ('Bool', 'false'), ('Bool', False))] + [
        st(DELETE, 'delete-without-mfa', Condition={'Bool': {'aws:SecureTransport': 'true'}}),
        st('s3:Put*', 'outside-northstar wide-action', resource=VENDOR, cond=('Bool', 'true'))],
    'an action that is not a delete but has the word in it': [st('s3:ReplicateDelete')],
    'a resource that is not ours': [
        st('s3:GetObject', 'outside-northstar', resource=r)
        for r in (VENDOR, '*', 'arn:aws:s3:::nsa-EXAMPLE/*', [OURS, VENDOR], [VENDOR, OURS],
                  'arn:aws:s3:::old-arn:aws:s3:::ns-portal-EXAMPLE/*')],
    'Deny statements': [st([DELETE, 's3:*'], resource='*', effect='Deny')],
    'NotAction in place of Action': [
        st(None, NotAction='iam:*'), st(None, 'no-sid outside-northstar', sid=None, resource='*', NotAction='s3:Delete*')],
    'several faults in one statement': [
        st(['s3:Delete*', 's3:Put*', DELETE], 'delete-without-mfa no-sid outside-northstar wide-action',
           sid=None, resource=['*', VENDOR])],
}
SAMPLE = [('label-printer', 0, 'outside-northstar'), ('label-printer', 0, 'wide-action'), ('portal-ops', 2, 'no-sid')]


def run(path):
    """Run the answer as Mission 23 does: isolated mode, one file name as its only argument."""
    try:
        return subprocess.run([sys.executable, '-I', ANSWER, path], capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        sys.exit('FAIL  %s did not finish in 10 seconds: look for a loop that never ends' % ANSWER)


def judge(path, want):
    """Run the answer on one file and say what kind of fault there is, or return an empty text."""
    r = run(path)
    if r.returncode:
        return 'exit status %d. Its last message: %s' % (r.returncode, (r.stderr.strip().split('\n')[-1] or 'none')[:90])
    try:
        got = [(f['policy'], f['statement'], f['rule']) for f in json.loads(r.stdout)['findings']]
    except (ValueError, KeyError, TypeError):
        return 'the output is not one JSON object in the form of the specification: %r' % r.stdout[:60]
    for name, more, less in (('MISSED', want, got), ('REPORTED WITHOUT REASON', got, want)):
        rules = sorted({str(f[2]) for f in more if f not in less})
        if rules:
            return '%s: %s' % (name, ', '.join(rules))
    if len(got) != len(want):
        return 'the same finding is reported more than once'
    return '' if got == want else 'the right findings in the wrong order'


def packages(rnd, tests):
    """Put each test statement between clean ones, in a policy with a new name."""
    for s, rules in tests:
        name, clean = 'pol-%d' % rnd.randrange(1000), [st('s3:GetObject', sid='Ok%d' % i)[0] for i in range(3)]
        at = rnd.randrange(4)
        yield {name: {'Statement': clean[:at] + [s] + clean[at:]}}, [(name, at, r) for r in rules]


def main():
    if not os.path.isfile(ANSWER):
        sys.exit('FAIL  there is no %s in this folder yet' % ANSWER)
    rnd, results, tmp = random.Random('own-23.3'), {}, tempfile.TemporaryDirectory()
    path = os.path.join(tmp.name, 'input.json')

    def case(name, policies, want):
        with open(path, 'w') as f:
            json.dump({'policies': policies}, f)
        results[name] = results.get(name) or judge(path, want)

    results['policies.json, the sample'] = judge('policies.json', SAMPLE)
    for name, tests in CASES.items():
        for policies, want in packages(rnd, tests):
            case(name, policies, want)
    case('one statement that is not in a list', {'p': {'Statement': st('s3:Put*')[0]}}, [('p', 0, 'wide-action')])
    everything = [t for tests in CASES.values() for t in tests]
    for _ in range(5):
        policies, want = {}, []
        for name in rnd.sample(['zoo', 'alpha', 'mid', 'beta'], 4):
            picked = rnd.choices(everything, k=12)
            policies[name] = {'Statement': [s for s, _ in picked]}
            want += [(name, i, r) for i, (_, rules) in enumerate(picked) for r in rules]
        case('many policies at once, in order', policies, sorted(want))
    case('a file with no policies', {}, [])
    with open(path, 'w') as f:
        f.write('{"policies": ')
    for bad, kind in ((path, 'is not JSON'), (path + '.none', 'does not exist')):
        r = run(bad)
        fault = ('the exit status must be 2, got %d' % r.returncode if r.returncode != 2 else
                 'something was printed to standard output' if r.stdout.strip() else
                 'one plain message belongs on standard error' if not r.stderr.strip() or 'Traceback' in r.stderr else '')
        results['a file that ' + kind] = fault
    for name, fault in results.items():
        print('FAIL  %s: %s' % (name, fault) if fault else 'PASS  ' + name)
    good = sum(not f for f in results.values())
    print('%d of %d passed' % (good, len(results)))
    sys.exit(good != len(results))


main()
PY
```

Run the checker once before you have written a line. Then write `policy_check.py` and run it until everything passes:

**Linux**

```bash
# Go to your folder
cd ~/m23own
# Run the checker against your policy_check.py
python3 check_policy.py
```

Expected: the first run prints `FAIL  there is no policy_check.py in this folder yet`. After that you see one line for each case. The checker builds its own policies with new names and mixes them, so an answer that only knows the sample fails. When your program is right, the last line is `18 of 18 passed`.

If it differs: `MISSED` names a rule your program should have reported, `REPORTED WITHOUT REASON` one that it should not have. If nearly every case says `exit status 1`, run `python3 policy_check.py policies.json` yourself and read the whole error; `AttributeError: 'str' object has no attribute 'get'` means that you walked through a single statement as if it were a list. If a text such as `s3:GetObject` is treated letter by letter, it needs the list around it that `listify` makes in `iam_eval.py`. If "a delete with a condition that does not hold" fails, think about which requests each condition lets through when the MFA key is missing, as in Part 1.

## Summary

- AWS evaluation: an explicit deny wins; otherwise an allow is needed; otherwise implicit deny.
- Identity-based policies attach to identities; resource-based policies attach to resources; extra layers like boundaries, SCPs and RCPs can only narrow access; a cross-account request needs an allow on both sides.
- `NotAction` with `Allow` grants everything else; MFA conditions need `BoolIfExists` to cover access keys.
- An Azure role assignment is principal plus role plus scope, inherited downward and additive; deny assignments come first.
- Azure separates management Actions from DataActions, but Owner can grant itself data access and Owner and Contributor can list storage keys, so treat both as data access.
- An offline evaluator or emulator implements a stated subset; confirm important decisions with the provider's tools.

### Key terms

- **Identity-based policy:** a permissions policy attached to a user, group or role that says what that identity may do.
- **Resource-based policy:** a permissions policy attached to a resource that says which principals may act on it.
- **Explicit deny:** a policy statement with Effect Deny that matches a request; it overrides any allow.
- **Implicit deny:** the default result when no applicable statement allows a request.
- **Role assignment:** in Azure, the attachment of a role definition to a security principal at a scope, inherited by everything below that scope.

## Check your answers

1. **An explicit deny is a matching Deny statement; an implicit deny is the absence of any allow.** The explicit deny wins over any allow. An implicit deny is overturned by any matching allow.
2. **`NotAction` with `Allow` grants every action not listed.** Only `iam:*` was excluded, so `s3:GetObject` on any resource was allowed.
3. **Its Owner role is assigned at the management group and inherited.** Azure applies an assignment to every scope below it, and Owner has no NotActions.

**Try it answers.**

1. The run printed `ALLOW (jdoe-ops/PortalObjects)` for the original policy and `DENY (explicit: jdoe-ops-fixed/NoDeleteWithoutMFA)` for the copy. **A missing key defeats `Bool` but not `BoolIfExists`.** With `Bool`, the deny never matched a request without the key, so a stolen access key could delete objects without MFA. The fix also blocks scripts that use access keys, as AWS warns, so it needs a decision from Pat Walsh (`pwalsh`).
2. The run printed `ALLOW (Reader, inherited from northstar)` for the account settings and `DENY (no role assignment grants it)` for the blob. **Reader is management read only.** Jordan can review configuration but cannot read research data, which fits their reviewer role.
3. The run printed the new action list and then `moto: ALLOWED` with `offline evaluator: ALLOW (jdoe-portal/PortalRead)` for the delete. **Both models changed together.** Agreement shows the evaluator and moto apply the same simple rule to this policy. It does not show that AWS would decide the same way in every case.
4. **A scoped policy grants only what the deploy needs.** `deployer-scoped.json` allows two actions on `arn:aws:s3:::ns-portal-EXAMPLE/*` only, so the research-bucket read and the bucket-level `s3:DeleteBucket` have no matching allow and end in an implicit deny; check that against your captured output. A model finding: Rule: a vendor deployer may act only on the portal bucket (least privilege). Evidence: statement `EverythingButIAM` in `deployer-temp.json` (Allow, NotAction `iam:*`, Resource `*`); `iam_eval.py` printed `ALLOW (deployer-temp/EverythingButIAM)` for `s3:GetObject` on the research bucket's `cohort.csv`. Risk: anyone holding the deployer's credentials can read, change or delete research data and every other bucket. Fix: replace it with `deployer-scoped.json`, owned by Joe with the vendor, and confirm with AWS's own tools before go-live. Proof line: the evaluator shows the new policy has no allow for research data under the subset of IAM it models; it does not show what AWS would decide with resource-based policies, SCPs or other layers in place.

5. All 18 cases pass with this `policy_check.py`:

```python
"""Report statements that break Northstar's four house rules for AWS policies."""
import json
import sys

READS = ('get', 'list', 'describe')
OURS = 'arn:aws:s3:::ns-'


def as_list(x):
    return x if isinstance(x, list) else [x]


def rules_broken(st):
    if not st.get('Sid'):
        yield 'no-sid'
    if st['Effect'] != 'Allow':
        return
    names = [a.lower().split(':')[-1] for a in as_list(st.get('Action', []))]
    if any('*' in n and not n.startswith(READS) for n in names):
        yield 'wide-action'
    mfa = st.get('Condition', {}).get('Bool', {}).get('aws:MultiFactorAuthPresent')
    if any(n.startswith('delete') for n in names) and str(mfa).lower() != 'true':
        yield 'delete-without-mfa'
    if not all(r.startswith(OURS) for r in as_list(st['Resource'])):
        yield 'outside-northstar'


try:
    with open(sys.argv[1]) as f:
        policies = json.load(f)['policies']
except (OSError, ValueError) as e:
    print('cannot read the policies: %s' % e, file=sys.stderr)
    sys.exit(2)
found = [(name, i, rule) for name, doc in policies.items()
         for i, st in enumerate(as_list(doc['Statement'])) for rule in rules_broken(st)]
print(json.dumps({'findings': [{'policy': p, 'statement': i, 'rule': r} for p, i, r in sorted(found)]}, indent=1))
```

**First bring the input into one form, then ask the rules.** `as_list` and `lower` do that once, so each rule is one short line. On the sample the program reports three findings: `outside-northstar` and `wide-action` for statement 0 of `label-printer`, and `no-sid` for statement 2 of `portal-ops`. `CleanUp` is fine: its delete has the condition.

The condition here is the mirror image of Part 1. There, a `Deny` with `Bool` and `false` missed requests without the key. Here, an `Allow` with `Bool` and `true` is the safe form: if the key is missing, the condition doesn't match, and nothing is allowed. `BoolIfExists` would match a missing key, so it would let a long-term access key delete without MFA. That is why the checker wants `BoolIfExists` reported.

Another good answer is one small function for each rule and a dictionary from rule name to function; it is longer, and easier to extend when a fifth rule comes. The common wrong answer compares `st['Action']` with `'s3:DeleteObject'` directly. It works on the first statement you try and misses lists, lower case and every other kind of delete. A checker that misses quietly is worse than none, because people stop looking.

## Sources and further reading

Sources checked as of November 19, 2026. All policies, assignments, identities, buckets and GUIDs are made-up teaching data.

- Datadog, [State of Cloud Security](https://www.datadoghq.com/state-of-cloud-security-2024/) (2024 edition, October 2024; data collected September 2024): overprivileged EC2 instances and Google Cloud VMs.
- AWS IAM User Guide, [Policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html): union of identity-based and resource-based allows, explicit deny overriding allow, and narrowing layers.
- AWS IAM User Guide, [IAM JSON policy elements: NotAction](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html): the warning about NotAction with Allow and the all-but-IAM example.
- AWS IAM User Guide, [AWS global condition context keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html): aws:MultiFactorAuthPresent is absent for long-term credentials; use BoolIfExists.
- AWS IAM User Guide, [Testing IAM policies with the IAM policy simulator](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html) and [How to simulate policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/policies_policy-simulator-how-to.html): custom mode, no real requests, limitations, and the IAM console location.
- Microsoft Learn, [What is Azure role-based access control (Azure RBAC)?](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview): role assignments, four scope levels, the additive model, deny assignments and Actions minus NotActions.
- Microsoft Learn, [Azure built-in roles for Privileged](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/privileged) and [General](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/general): Owner, Contributor and Reader definitions.
- Microsoft Learn, [Understand Azure deny assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/deny-assignments): deny assignments block access and cannot be created directly.
- moto, [IAM-like access control](https://docs.getmoto.org/en/latest/docs/iam.html): moto's optional IAM enforcement, switched on with INITIAL_NO_AUTH_ACTION_COUNT or the set_initial_no_auth_action_count decorator, and its limits.
- AWS IAM User Guide, [Cross-account policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html): a cross-account request is allowed only if both accounts' policies allow it.
- AWS IAM User Guide, [IAM JSON policy elements: Action](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html), [Resource](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) and [Condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html): wildcards, case-insensitive action names, wildcards within ARN segments, and StringEquals as case sensitive.
- AWS What's New, [IAM Policy Simulator moves to the IAM console and adds additional capabilities](https://aws.amazon.com/about-aws/whats-new/2026/07/iam-policy-simulator-iam-console/) (July 30, 2026): the console simulator replaces the standalone site.
- Microsoft Learn, [Choose how to authorize access to blob data in the Azure portal](https://learn.microsoft.com/en-us/azure/storage/blobs/authorize-data-operations-portal): Owner and Contributor include the listkeys action and can read blob data with the account key.
- Microsoft Learn, [Azure roles, Microsoft Entra roles, and classic subscription administrator roles](https://learn.microsoft.com/en-us/azure/role-based-access-control/rbac-and-directory-admin-roles): Azure roles and Entra roles don't span each other by default.
- Google Cloud, [IAM overview](https://docs.cloud.google.com/iam/docs/overview): allow policies, role bindings, inheritance from containers, and deny policies.

---

Previous: [Cloud networking and planes](23-02_cloud-networking.md) (Lesson 23.2)

[Module 23 overview](00_Module_overview.md)

Next: [Cloud storage and databases](23-04_cloud-storage.md) (Lesson 23.4)
