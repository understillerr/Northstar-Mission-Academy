# Lesson 23.7: Cloud incident response and cleanup

Module 23: Cloud security · about 130 minutes · status: reviewed · facts checked 2026-12-19

## Why this matters

In April 2018 the U.S. Federal Trade Commission published a revised complaint against Uber. It alleged that between October 13 and November 15, 2016, intruders used an AWS access key that an Uber engineer had posted to a private GitHub repository to download files from Uber's Amazon S3 datastore, including tens of millions of rider and driver names with email addresses or phone numbers. The intruders reached the repository through engineers' personal GitHub accounts, using passwords exposed in earlier breaches. The FTC also alleged that Uber had allowed engineers to share a single administrative access key until about September 2014, that it did not require multi-factor authentication for programmatic access until at least November 2016, and that the data was stored unencrypted. Uber learned of the breach when one of the intruders demanded payment.

One long-lived key, found in the wrong place, was enough. Cloud incidents often start this way, and the response is different from the on-premises cases in Module 16: there is no server to unplug, the attacker uses the same API you do, and every minute of their access may be running up your bill in a region you never use. This lesson works through a leaked-key incident at Northstar from containment to evidence to cleanup.

## Before you start

- Recall preparation, roles and the response life cycle from [Preparing for incidents](../16_Incident_response/16-01_ir-preparation.md) (Lesson 16.1), and containment trade-offs from [Containment decisions](../16_Incident_response/16-03_containment.md) (Lesson 16.3).
- Recall evidence preservation and chain of custody from [Handling evidence you can defend](../17_Digital_forensics/17-01_evidence-handling.md) (Lesson 17.1).
- Complete [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5); this lesson reads CloudTrail-format records the same way.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and the venv from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3)'s Before you start (moto 5.2.5 and boto3 1.43.126). The outputs were confirmed on November 13, 2026 in WSL2 Ubuntu 24.04.5 LTS with Python 3.12.3, moto 5.2.5 and boto3 1.43.126 (boto3 is pinned, not the newest: it releases almost daily). The Azure triage block was run as printed on November 28, 2026 on Ubuntu 22.04.5 LTS with Python 3.10.12; it needs only the system `python3`.

The scenario runs December 10 to 11, 2026 (UTC) and is made up. 203.0.113.77 is the lab's attacker address from earlier modules; nothing here claims a link to the portal incident of November 3 to 4. Key IDs in the sample records are fake and deliberately the wrong length; moto's generated keys are never printed. No provider is contacted.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Put cloud containment steps in a safe order, explain why a leaked key is deactivated, not deleted, and use a CASB's discovery, activity log and governance actions for a SaaS account.
- Contain a leaked Azure service principal secret from its sign-in and Activity Log records, and say what a managed identity changes.
- Build an evidence summary for one access key: when, from where, in which regions, and what it changed.
- Spot cost and quota signals of abuse, and know the limits of a threshold rule.
- Verify teardown against an all-region inventory, keeping evidence on purpose.

## Cloud response and recovery

### The problem

On December 11 at 07:40 UTC, Joe Doe (`jdoe`) gets a billing alert and finds unfamiliar instances in a region Northstar does not use. The CI system's upload key, `ci-uploader`, is the suspect. Joe's first instinct is to delete the key and terminate everything. Pat Walsh (`pwalsh`), who owns incident decisions, asks for a plan first.

### What changes in the cloud

An **access key** is a long-term credential pair, an access key ID and a secret, that signs API requests for an IAM user. Anyone holding a copy can make every call that user's policies allow, from anywhere, until the key stops working. The holder can also use the key to get temporary credentials, for example with the `GetSessionToken` or `GetFederationToken` API calls. Those come with their own key ID and keep working until they expire, even after the long-term key is deactivated. AWS documents that a user can have at most two keys, and that the secret can be retrieved only when the key is created.

That makes containment an API operation, and it brings choices Module 16 did not have:

- Deactivate or delete. AWS's key-rotation guidance recommends deactivating a key rather than deleting it, because a deactivated key can be reactivated if something legitimate breaks, while deletion is permanent. AWS's customer playbook for compromised IAM credentials says to disable but not delete the key during containment, and to keep a record of deleted keys so CloudTrail searches can continue. The key ID is your search term for the whole investigation, together with the IDs of any temporary credentials made from it.
- Cut the machines off. If the key started machines, they keep running after the key stops. The playbook has you take away their security groups and attach one that lets nothing in or out. AWS documents a catch: when a security group rule changes, connections that are already open aren't cut at once, and a network access control list on the subnet that blocks traffic does break them. So isolate, then check that the traffic really stopped.
- Revoke sessions made from the key. Deactivation stops the long-term key, not temporary credentials already issued from it. The AWS Security Incident Response Guide gives two ways to end those for an IAM user: attach an inline policy that denies everything with a condition on `aws:TokenIssueTime` (the time a temporary credential was issued), set to the time you apply it, or delete and recreate the user. AWS documents that this condition key exists only on requests signed with temporary credentials, so the policy does not touch the user's long-term keys. For a role, the IAM console's Revoke active sessions option attaches the same kind of deny policy, named `AWSRevokeOlderSessions`, and the playbook has you revoke the active sessions of any role involved.
- Preserve before you destroy. Stopping the key comes first, because it costs no evidence: CloudTrail event history keeps 90 days, as [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5) showed. Export the relevant window next, before anyone makes destructive changes. Snapshot an attacker's instance before terminating it if its disk may matter, because termination can destroy it.
- Check every region. The playbook says to check all AWS regions, including ones you never launch resources in. Attackers like them precisely because nobody looks.
- Look for persistence. A careful attacker creates a second way in, such as a new IAM user with its own key, before the first one is cut off. Other ways in include a new role, a changed role trust policy that lets an outside account assume a role, a console password (a login profile) added to an existing user, and temporary credentials made from the stolen key. The playbook's list of CloudTrail events to search includes `CreateUser`, `CreateRole`, `UpdateLoginProfile` and `GetFederationToken`.

Recovery follows [Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5): remove what the attacker created, rotate anything the key could reach, restore from clean backups where data changed, and replace the long-term key with a safer mechanism, such as a role assumed by the CI system. AWS's IAM best practices list ways for workloads outside AWS to get temporary credentials instead, among them web identity federation, where the CI system's OpenID Connect token is exchanged for a role session, and IAM Roles Anywhere, which uses an X.509 certificate.

### Worked example: check the containment plan's order

`plan_check.py` applies Northstar's response rules, made up for this exercise and based on the AWS playbook, to a plan file. After the plan's name you give it the IDs the evidence has shown so far, and it reports every one the plan leaves out. At 07:50 that is one key and one machine, `i-EXAMPLE0007`. `plan-draft.txt` is Joe's first instinct; `plan-v2.txt` is the revised plan. Block 1 checks the venv for the next example.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Stop with a message if the venv from Lesson 23.3's Before you start is missing (-x: the venv's python exists and can run)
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

If block 1 printed `No venv yet: ...` instead, it stopped inside its subshell, so your terminal is still open. Every other block in this lesson runs without the venv except `key_contain.py` in the next example, which stops with `bash: ../venv/bin/python: No such file or directory`; read its captured output instead, or build the venv from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3) and rerun that block.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folder ~/m23lab/ir if it is not there yet, then work in it
mkdir -p ~/m23lab/ir && cd ~/m23lab/ir
# Write plan_check.py: checks a containment plan's step order against Northstar's made-up cloud response rules
cat > plan_check.py <<'EOF'
"""Check a containment plan's order against Northstar's cloud response rules (made-up teaching rules
based on the AWS customer playbook for compromised IAM credentials).
Usage: plan_check.py PLAN ID... (the IDs are the keys and machines the evidence has shown so far)"""
import sys
steps = [l.split('#')[0].strip() for l in open(sys.argv[1]) if l.split('#')[0].strip()]
problems = []
def where(step, target=None):
    """The positions of a step in the plan, for one key or machine if a target is given."""
    return [i for i, s in enumerate(steps) if s.split()[0] == step and (target is None or target in s.split()[1:])]
if where('delete-key'): problems.append('delete-key during containment: deactivate instead; deletion is permanent')
for thing in sys.argv[2:]:                                     # everything the evidence has shown needs a step
    for step in (['deactivate-key'] if thing.startswith('AKIA') else ['isolate-instance', 'snapshot-instance']):
        if not where(step, thing): problems.append('missing %s %s' % (step, thing))
others = [i for i, s in enumerate(steps) if s.split()[0] in ('export-logs', 'isolate-instance', 'snapshot-instance', 'terminate-instance')]
if where('deactivate-key') and others and max(where('deactivate-key')) > min(others):
    problems.append('every deactivate-key must come first: the attacker can act until each key stops')
if not where('export-logs'): problems.append('missing export-logs')
elif where('terminate-instance') and where('export-logs')[0] > where('terminate-instance')[0]:
    problems.append('export-logs must come before terminate-instance: keep the record before destroying anything')
for i in where('terminate-instance'):
    for machine in steps[i].split()[1:]:
        shots = where('snapshot-instance', machine)
        if not shots: problems.append('terminate-instance %s without snapshot-instance' % machine)
        elif shots[0] > i: problems.append('snapshot-instance %s must come before terminate-instance: terminating destroys the disk you need as evidence' % machine)
        if any(n > i for n in where('isolate-instance', machine)): problems.append('isolate-instance %s must come before terminate-instance' % machine)
if not where('check-all-regions'): problems.append('missing check-all-regions: attackers use regions you never use')
for i, s in enumerate(steps, 1): print('%d. %s' % (i, s))
print('plan check: %s' % ('OK' if not problems else '%d problem(s)' % len(problems)))
for p in problems: print('  - ' + p)
EOF
# Write jdoe's first draft plan: delete the key, terminate the instance, then export the logs
cat > plan-draft.txt <<'EOF'
delete-key AKIAFAKEEXAMPLE0042      # jdoe's first draft, December 11
terminate-instance i-EXAMPLE0007
export-logs cloudtrail 2026-12-01..2026-12-11
EOF
# Write the second plan: deactivate the key, export logs, cut the machine off, check all regions, snapshot, then terminate
cat > plan-v2.txt <<'EOF'
deactivate-key AKIAFAKEEXAMPLE0042
export-logs cloudtrail 2026-12-01..2026-12-11
isolate-instance i-EXAMPLE0007
check-all-regions
snapshot-instance i-EXAMPLE0007
terminate-instance i-EXAMPLE0007
EOF
# Check the first draft against the key and the machine known so far
python3 plan_check.py plan-draft.txt AKIAFAKEEXAMPLE0042 i-EXAMPLE0007
# Check the second plan the same way
python3 plan_check.py plan-v2.txt AKIAFAKEEXAMPLE0042 i-EXAMPLE0007
)
```
```text
1. delete-key AKIAFAKEEXAMPLE0042
2. terminate-instance i-EXAMPLE0007
3. export-logs cloudtrail 2026-12-01..2026-12-11
plan check: 7 problem(s)
  - delete-key during containment: deactivate instead; deletion is permanent
  - missing deactivate-key AKIAFAKEEXAMPLE0042
  - missing isolate-instance i-EXAMPLE0007
  - missing snapshot-instance i-EXAMPLE0007
  - export-logs must come before terminate-instance: keep the record before destroying anything
  - terminate-instance i-EXAMPLE0007 without snapshot-instance
  - missing check-all-regions: attackers use regions you never use
1. deactivate-key AKIAFAKEEXAMPLE0042
2. export-logs cloudtrail 2026-12-01..2026-12-11
3. isolate-instance i-EXAMPLE0007
4. check-all-regions
5. snapshot-instance i-EXAMPLE0007
6. terminate-instance i-EXAMPLE0007
plan check: OK
```

The draft has seven problems. It deletes the key, losing reactivation and making the record harder to follow, and never deactivates it. It terminates the instance before exporting logs, without cutting it off first and without a snapshot, which the tool reports twice: once as a missing step, once as the evidence lost. And it never looks in other regions. The revised plan stops the key first, then exports, cuts the machine off, checks every region, snapshots and only then terminates. The tool checks order and presence, and only for the IDs you give it. A key or machine nobody has found yet is missing from the plan without a word. It cannot tell whether the export actually succeeded, which is Pat's sign-off question. It also has no rule for revoking sessions made from the key, so `plan check: OK` does not mean the attacker's access has ended; Try it Part 4 adds that step.

### Worked example: deactivate a key in the emulator

`key_contain.py` creates the leaked key and an incident-response admin in moto's local IAM, uses the admin to set the leaked key to `Inactive`, and tries the leaked key before and after. moto skips authentication completely unless told otherwise, so the line `@set_initial_no_auth_action_count(8)` lets the eight setup calls through unchecked and checks every call after them.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/ir
# Write key_contain.py: deactivates a leaked key in moto's local IAM emulator and shows it stops working but still exists (key IDs never printed)
cat > key_contain.py <<'EOF'
"""Deactivate a leaked key in moto's local IAM emulator and show the key stops working but still exists.
Real key IDs are generated by moto in AWS format, so this script never prints them."""
import json, boto3, botocore
from moto import mock_aws
from moto.core import set_initial_no_auth_action_count
FAKE = dict(region_name='us-east-1', aws_access_key_id='FAKE-SETUP', aws_secret_access_key='FAKE-SETUP')
ALL = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
S3R = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}]}
def client(svc, k): return boto3.client(svc, region_name='us-east-1', aws_access_key_id=k['AccessKeyId'], aws_secret_access_key=k['SecretAccessKey'])
def try_list(s3):
    try: s3.list_buckets(); return 'ALLOWED'
    except botocore.exceptions.ClientError as e: return e.response['Error']['Code']
@set_initial_no_auth_action_count(8)
@mock_aws
def main():
    iam = boto3.client('iam', **FAKE)
    for user, doc in [('ci-uploader', S3R), ('ir-admin', ALL)]:
        iam.create_user(UserName=user)
        arn = iam.create_policy(PolicyName=user + '-policy', PolicyDocument=json.dumps(doc))['Policy']['Arn']
        iam.attach_user_policy(UserName=user, PolicyArn=arn)
    leaked = iam.create_access_key(UserName='ci-uploader')['AccessKey']
    admin = iam.create_access_key(UserName='ir-admin')['AccessKey']
    print('setup: ci-uploader (leaked key) and ir-admin created; keys not printed')
    print('leaked key before containment:', try_list(client('s3', leaked)))
    a_iam = client('iam', admin)
    a_iam.update_access_key(UserName='ci-uploader', AccessKeyId=leaked['AccessKeyId'], Status='Inactive')
    print('leaked key after deactivation:', try_list(client('s3', leaked)))
    keys = a_iam.list_access_keys(UserName='ci-uploader')['AccessKeyMetadata']
    print('keys still on record for ci-uploader:', len(keys), '| status:', keys[0]['Status'])
main()
EOF
# Run it with the venv's Python, where moto and boto3 are installed
../venv/bin/python key_contain.py
)
```
```text
setup: ci-uploader (leaked key) and ir-admin created; keys not printed
leaked key before containment: ALLOWED
leaked key after deactivation: ALLOWED
keys still on record for ci-uploader: 1 | status: Inactive
```

The key is still on record and its status is `Inactive`, which is what a reviewer checks. But moto 5.2.5 still accepted the inactive key for an S3 call. AWS documents that applications using a deactivated key stop working, so this is an emulator gap, not AWS behavior, and a good example of why an incident runbook is tested against the real provider. moto's documentation calls its access control "very basic", and moto 5.2.5's access-control code finds a key by its ID without checking its status. The emulator still lets you practice the API calls and their order.

### The same leak in Azure

Northstar's partner sync job reaches Azure as a **service principal**: the identity an application signs in with in Microsoft Entra ID, the kind [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5)'s Activity Log showed by its application ID. Like an IAM user, it can hold credentials of its own, client secrets and certificates, which Microsoft's playbook for compromised applications lists as `passwordCredentials` and `keyCredentials`, each with a `keyId`. The playbook's investigation starts with the service principal sign-in log (addresses you wouldn't expect, odd times, failures, frequency) and asks whether any application credentials were hard coded and published somewhere public, such as GitHub. Suppose the sync job's secret was. The response follows the same logic as the AWS key, with Microsoft's own steps:

- Disable, don't delete. The playbook says you may not want to roll the credentials or delete the application at once. The typical containment is to disable sign-in to the application, which gives the team time to weigh deletion or key rolling against the business impact. Disabling sets the service principal's `accountEnabled` property to false, and Microsoft documents that this prevents tokens from being issued for the application. Deleting is the wrong first move for the same reason as deleting an AWS key: deleting the application object also deletes its service principal in its home tenant, and restoring the application doesn't restore that service principal. If administrator credentials may be compromised too, Microsoft says to coordinate the disable with an eviction event so every route in is cut at once, the coordinated containment of [Containment decisions](../16_Incident_response/16-03_containment.md) (Lesson 16.3).
- Disabling stops new tokens. An access token the attacker already holds is the question [Containment decisions](../16_Incident_response/16-03_containment.md) (Lesson 16.3) raised for user accounts, so plan for it to keep working until it expires, and watch the service principal sign-in log for new sign-ins.
- Record, then roll. The playbook's recovery lists every credential on the application and its service principals, records each `keyId`, adds a new certificate credential and immediately removes all the old secrets and keys. Recording first keeps the IDs you will search for, as the AWS key ID was.
- Follow what the identity could reach. Disabling the app doesn't take back what the attacker already has. If the records show `listKeys` on a storage account, the attacker may hold that account's keys, which keep working with Shared Key whatever happens to the app, so they are regenerated; that also revokes every account and service SAS signed with them ([Cloud storage and databases](23-04_cloud-storage.md) (Lesson 23.4)). The playbook also has you rotate Key Vault secrets the service principal could read, starting with any it read directly with `GetSecret`. A new role assignment, or a new credential on any application, is persistence, and each one is investigated.

A **managed identity** changes the picture. It is a special kind of service principal that Azure creates for a resource's identity. Microsoft documents that you don't manage its credentials and can't even reach them, and that a system-assigned identity can be used to request tokens only by its own resource ([Identity lifecycle and workload identities](../10_Identity_and_access/10-08_identity-lifecycle.md) (Lesson 10.8) introduced the idea). There is no secret to leak. Microsoft warns instead that anyone who can run code on the resource has every permission the resource's identities hold, so the thing to contain is the compromised resource, with Module 16's methods, as well as the identity's permissions. Microsoft also documents a delay: managed identity tokens are cached for around 24 hours and can't be forced to refresh, so a change to a managed identity's group or role membership can take several hours to take effect. Where changes must apply quickly, Microsoft recommends assigning permissions directly to a user-assigned managed identity.

The Azure records also live for different lengths of time. The Activity Log keeps events for 90 days. Its entries typically come from create, update and delete operations and from actions being started, such as `listKeys`; it typically doesn't capture reads, and Microsoft notes that it isn't an authentication or authorization audit log: a request refused before an operation starts leaves no entry. The Microsoft Entra sign-in logs (with separate logs for service principal and managed identity sign-ins) and the audit logs, where credential changes on applications appear, are kept 7 days on Microsoft Entra ID Free and 30 days on P1 and P2. A storage account's resource logs, where data access would show, aren't collected until someone creates a diagnostic setting. So the sign-in logs are the first export, right after the service principal is disabled.

### Worked example: let the Azure evidence decide the plan

`az-signins.jsonl` and `az-activity.jsonl` hold made-up records for December 10 to 11: three service principal sign-ins for the partner sync app `partner-sync-EXAMPLE`, with the fields simplified, and two Activity Log records in the style of [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5)'s sample. `az_triage.py` lists the app's sign-ins from an unexpected address and the actions that create follow-up work, then checks a plan file against Northstar's made-up rules, which are based on Microsoft's playbook. `plan-az-draft.txt` is Joe's first instinct again; `plan-az-v2.txt` is the revised plan.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folder ~/m23lab/ir if it is not there yet, then work in it
mkdir -p ~/m23lab/ir && cd ~/m23lab/ir
# Write az-signins.jsonl: made-up service principal sign-ins for the partner sync app (fields simplified), one JSON object per line
cat > az-signins.jsonl <<'EOF'
{"time": "2026-12-10T08:00:12Z", "appId": "partner-sync-EXAMPLE", "ipAddress": "198.51.100.40", "resource": "Azure Resource Manager", "result": "success"}
{"time": "2026-12-10T22:40:51Z", "appId": "partner-sync-EXAMPLE", "ipAddress": "203.0.113.77", "resource": "Azure Resource Manager", "result": "success"}
{"time": "2026-12-11T08:00:09Z", "appId": "partner-sync-EXAMPLE", "ipAddress": "198.51.100.40", "resource": "Azure Resource Manager", "result": "success"}
EOF
# Write az-activity.jsonl: two made-up Activity Log records in the style of Lesson 23.5's sample
cat > az-activity.jsonl <<'EOF'
{"time": "2026-12-10T22:41:30Z", "operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION", "resourceId": "/SUBSCRIPTIONS/00000000-FAKE-0000-0000-000000000001/RESOURCEGROUPS/RESEARCH/PROVIDERS/MICROSOFT.STORAGE/STORAGEACCOUNTS/NSRESEARCHEXAMPLE", "resultType": "Success", "callerIpAddress": "203.0.113.77", "identity": {"claims": {"appid": "partner-sync-EXAMPLE"}}}
{"time": "2026-12-10T22:44:02Z", "operationName": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "resourceId": "/SUBSCRIPTIONS/00000000-FAKE-0000-0000-000000000001/RESOURCEGROUPS/RESEARCH/PROVIDERS/MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/EXAMPLE-RA1", "resultType": "Success", "callerIpAddress": "203.0.113.77", "identity": {"claims": {"appid": "partner-sync-EXAMPLE"}}}
EOF
# Write az_triage.py: lists the app's unexpected sign-ins and actions, works out the follow-ups they require, and checks a plan against Northstar's made-up rules
cat > az_triage.py <<'EOF'
"""Triage a leaked Azure service principal secret from made-up sign-in and Activity Log records, then check a
containment plan against Northstar's teaching rules (based on Microsoft's compromised-application playbook)."""
import json, sys
signins, activity, planfile, app, usual_ip = sys.argv[1:6]
rows = [json.loads(l) for l in open(signins) if l.strip() and json.loads(l)['appId'] == app]
acts = [json.loads(l) for l in open(activity) if l.strip()]
acts = [a for a in acts if a['identity']['claims']['appid'] == app and a['resultType'] == 'Success']
print('%s: %d sign-ins, from %s' % (app, len(rows), ', '.join(sorted({r['ipAddress'] for r in rows}))))
needs = []
for r in rows:
    if r['ipAddress'] != usual_ip: print('  ! %s sign-in from %s, not the sync job\'s address' % (r['time'], r['ipAddress']))
for a in acts:
    op, parts = a['operationName'].lower(), a['resourceId'].lower().split('/')
    if op.endswith('storageaccounts/listkeys/action'):
        need = 'regenerate-keys ' + parts[-1]
    elif op.endswith('roleassignments/write'):
        need = 'review-role-assignments ' + parts[parts.index('resourcegroups') + 1]
    else:
        continue
    needs.append(need)
    print('  ! %s %s -> needs: %s' % (a['time'], op.split('/', 1)[1], need))
steps = [l.split('#')[0].strip() for l in open(planfile) if l.split('#')[0].strip()]
pos = {s: i for i, s in enumerate(steps)}
first = {s.split()[0]: i for i, s in reversed(list(enumerate(steps)))}
problems = []
if 'delete-app' in first: problems.append('delete-app during containment: deleting the app deletes its service principal, and restoring the app does not restore it')
if 'disable-sp' not in first: problems.append('missing disable-sp: stops new tokens being issued to the app')
if 'export-signin-logs' not in first: problems.append('missing export-signin-logs: sign-in logs are kept 7 or 30 days')
if 'export-activity-log' not in first: problems.append('missing export-activity-log: the Activity Log is kept 90 days')
if 'remove-credentials' in first and first.get('list-credentials', 99) > first['remove-credentials']:
    problems.append('list-credentials must come before remove-credentials: record every keyId first')
for n in needs:
    if n not in pos: problems.append('missing %s: the records show why it is needed' % n)
print('plan %s: %s' % (planfile, 'OK' if not problems else '%d problem(s)' % len(problems)))
for p in problems: print('  - ' + p)
EOF
# Write jdoe's first Azure draft: delete the app registration, then export the Activity Log
cat > plan-az-draft.txt <<'EOF'
delete-app partner-sync-EXAMPLE      # jdoe's first draft, December 11
export-activity-log 2026-12-01..2026-12-11
EOF
# Write the revised plan: disable the service principal, export both logs, record its credentials, act on the evidence, then remove the old credentials
cat > plan-az-v2.txt <<'EOF'
disable-sp partner-sync-EXAMPLE
export-signin-logs 2026-12-01..2026-12-11
export-activity-log 2026-12-01..2026-12-11
list-credentials partner-sync-EXAMPLE
regenerate-keys nsresearchexample
review-role-assignments research
remove-credentials partner-sync-EXAMPLE
EOF
# Triage the records and check the first draft (198.51.100.40 is the sync job's usual address)
python3 az_triage.py az-signins.jsonl az-activity.jsonl plan-az-draft.txt partner-sync-EXAMPLE 198.51.100.40
# Check the revised plan against the same records
python3 az_triage.py az-signins.jsonl az-activity.jsonl plan-az-v2.txt partner-sync-EXAMPLE 198.51.100.40 | tail -1
)
```
```text
partner-sync-EXAMPLE: 3 sign-ins, from 198.51.100.40, 203.0.113.77
  ! 2026-12-10T22:40:51Z sign-in from 203.0.113.77, not the sync job's address
  ! 2026-12-10T22:41:30Z storageaccounts/listkeys/action -> needs: regenerate-keys nsresearchexample
  ! 2026-12-10T22:44:02Z roleassignments/write -> needs: review-role-assignments research
plan plan-az-draft.txt: 5 problem(s)
  - delete-app during containment: deleting the app deletes its service principal, and restoring the app does not restore it
  - missing disable-sp: stops new tokens being issued to the app
  - missing export-signin-logs: sign-in logs are kept 7 or 30 days
  - missing regenerate-keys nsresearchexample: the records show why it is needed
  - missing review-role-assignments research: the records show why it is needed
plan plan-az-v2.txt: OK
```

The sync job's usual address is 198.51.100.40. At 22:40 the app signed in from 203.0.113.77, the lab's attacker address, and within four minutes it listed the research storage account's keys and created a role assignment in the research resource group. Joe's draft deletes the app, which loses the service principal and doesn't touch the two things the attacker already has: the storage account keys and whatever the role assignment grants. The revised plan disables the service principal, exports both logs, records its credentials before removing them, regenerates the storage keys and reviews the role assignments. The one the attacker made is removed as soon as it is recorded. The plan's `OK` doesn't show that, because the tool has no rule for it, so check that `EXAMPLE-RA1` is gone. Then search both logs for 203.0.113.77 under any identity. The tool only checks what it was told to look for. It knows two operations, it can't see a token the attacker already holds, and it can't tell whether `EXAMPLE-RA1` gave access to the app itself or to another identity the attacker controls; Pat's team reads the assignment.

### Check your understanding

1. A responder wants to delete the leaked access key straight away. Explain why deactivating it is better.
2. A colleague wants to terminate the compromised instance now. Explain why logs must be exported and the instance snapshotted first.
3. What did the emulator get wrong, and how should that change your trust in a runbook tested only there?

## Cloud and identity evidence

### The problem

The key is deactivated. Pat now needs the facts for her report and for the decision about notifying anyone: when did the attacker start, what did they do with the key, and did they leave another way in?

### Evidence in an identity-driven attack

In the cloud, the attacker's actions are API calls, so the audit log is the primary evidence, and the credential is the thread that ties it together. [Handling evidence you can defend](../17_Digital_forensics/17-01_evidence-handling.md) (Lesson 17.1)'s rules still apply: preserve the original records, work on copies, and record what you did. The AWS playbook's analysis steps search CloudTrail for the compromised key's activity and for events such as `CreateAccessKey`, then use IAM Access Advisor, the IAM console's record of which services a principal last used, to see what the key's user touched.

For one key, the useful summary is short:

- First and last use, which bound the incident window. The first use from an unfamiliar address is usually the start of the attacker's access, not the start of the leak.
- Source addresses, regions and clients. A change from the CI system's address and SDK to a different address and the CLI is the signature of a stolen key.
- Identity and logging actions: new users, new keys, policy changes, role trust changes, and any attempt to stop or change logging. These are persistence and cover-up, and each needs its own follow-up.
- Failed calls. A denied `StopLogging` means the attacker tried; something, such as a service control policy protecting the trail, stopped it.

The records only show what the key did through logged APIs. If data events were not enabled, as [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5) explained, `GetObject` reads of bucket contents will not appear, and "no evidence of data access" must be reported as "data access was not logged," not as "no data was accessed."

### Worked example: summarize one key's activity

`trail-incident.json` holds seven CloudTrail-format records for December 10 to 11. `key_evidence.py` takes the key ID and the regions Northstar uses, prints the window, sources, regions and clients, marks identity, logging, region and failure signals, and lists the keys and machines the key made.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/ir
# Write trail-incident.json: made-up CloudTrail-format records for the December 10-11 scenario
cat > trail-incident.json <<'EOF'
{"_note": "EXAMPLE CloudTrail-format records for the December 10-11, 2026 scenario. Made up; 203.0.113.77 is the lab attacker address.",
 "Records": [
  {"eventTime": "2026-12-10T09:12:00Z", "eventSource": "s3.amazonaws.com", "eventName": "PutObject", "awsRegion": "us-west-2",
   "sourceIPAddress": "198.51.100.30", "userAgent": "Boto3/1.x ci-runner",
   "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-uploader", "accessKeyId": "AKIAFAKEEXAMPLE0042"}},
  {"eventTime": "2026-12-10T22:41:07Z", "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "awsRegion": "us-east-1",
   "sourceIPAddress": "203.0.113.77", "userAgent": "aws-cli/2.x",
   "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-uploader", "accessKeyId": "AKIAFAKEEXAMPLE0042"}},
  {"eventTime": "2026-12-10T22:43:55Z", "eventSource": "iam.amazonaws.com", "eventName": "CreateUser", "awsRegion": "us-east-1",
   "sourceIPAddress": "203.0.113.77", "userAgent": "aws-cli/2.x", "requestParameters": {"userName": "backup-svc"},
   "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-uploader", "accessKeyId": "AKIAFAKEEXAMPLE0042"}},
  {"eventTime": "2026-12-10T22:44:10Z", "eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "awsRegion": "us-east-1",
   "sourceIPAddress": "203.0.113.77", "userAgent": "aws-cli/2.x", "requestParameters": {"userName": "backup-svc"},
   "responseElements": {"accessKey": {"userName": "backup-svc", "accessKeyId": "AKIAFAKEEXAMPLE0088", "status": "Active"}},
   "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-uploader", "accessKeyId": "AKIAFAKEEXAMPLE0042"}},
  {"eventTime": "2026-12-10T22:51:30Z", "eventSource": "ec2.amazonaws.com", "eventName": "RunInstances", "awsRegion": "ap-southeast-2",
   "sourceIPAddress": "203.0.113.77", "userAgent": "aws-cli/2.x", "requestParameters": {"instanceType": "c5.4xlarge", "count": 4},
   "responseElements": {"instancesSet": {"items": [{"instanceId": "i-EXAMPLE0007"}, {"instanceId": "i-EXAMPLE0008"},
                                                   {"instanceId": "i-EXAMPLE0009"}, {"instanceId": "i-EXAMPLE0010"}]}},
   "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-uploader", "accessKeyId": "AKIAFAKEEXAMPLE0042"}},
  {"eventTime": "2026-12-10T23:02:14Z", "eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging", "awsRegion": "us-west-2",
   "sourceIPAddress": "203.0.113.77", "userAgent": "aws-cli/2.x", "errorCode": "AccessDenied", "requestParameters": {"name": "org-trail"},
   "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ci-uploader", "accessKeyId": "AKIAFAKEEXAMPLE0042"}},
  {"eventTime": "2026-12-11T08:05:00Z", "eventSource": "iam.amazonaws.com", "eventName": "UpdateAccessKey", "awsRegion": "us-east-1",
   "sourceIPAddress": "198.51.100.10", "userAgent": "console.amazonaws.com", "requestParameters": {"userName": "ci-uploader", "status": "Inactive"},
   "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/jdoe", "accessKeyId": "ASIAFAKEEXAMPLE0007"}}]}
EOF
# Write key_evidence.py: summarizes everything one access key did (first and last use, sources, regions, clients, and identity, persistence or logging actions)
cat > key_evidence.py <<'EOF'
"""Summarize everything one access key did: first and last use, sources, regions, clients, and
identity, persistence or logging actions worth investigating."""
import json, sys
recs = sorted(json.load(open(sys.argv[1]))['Records'], key=lambda r: r['eventTime'])
key, approved = sys.argv[2], set(sys.argv[3].split(','))
WATCH = {'CreateUser', 'CreateAccessKey', 'CreateLoginProfile', 'AttachUserPolicy', 'PutUserPolicy',
         'CreateRole', 'UpdateAssumeRolePolicy', 'StopLogging', 'DeleteTrail', 'UpdateTrail', 'DeactivateMFADevice'}
mine = [r for r in recs if r['userIdentity'].get('accessKeyId') == key]
if not mine: sys.exit('key %s: no calls in these records' % key)
print('key %s: %d calls, first %s, last %s' % (key, len(mine), mine[0]['eventTime'], mine[-1]['eventTime']))
for field in ('sourceIPAddress', 'awsRegion', 'userAgent'):
    print('  %-16s %s' % (field, ', '.join(sorted({r[field] for r in mine}))))
for r in mine:
    notes = []
    if r['eventName'] in WATCH: notes.append('identity/logging action')
    if r['awsRegion'] not in approved: notes.append('region not in use by Northstar')
    if 'errorCode' in r: notes.append('failed: ' + r['errorCode'])
    if notes: print('  ! %s %-16s %-15s %s' % (r['eventTime'], r['eventName'], r['sourceIPAddress'], '; '.join(notes)))
for r in mine:                                                 # what this key made: each one needs its own containment step
    made = r.get('responseElements') or {}
    if 'accessKey' in made: print('  + made key %s for user %s' % (made['accessKey']['accessKeyId'], made['accessKey']['userName']))
    if 'instancesSet' in made: print('  + made machines ' + ' '.join(i['instanceId'] for i in made['instancesSet']['items']))
EOF
# Summarize the leaked key's activity; the last argument lists the approved regions
python3 key_evidence.py trail-incident.json AKIAFAKEEXAMPLE0042 us-west-2,us-east-1
)
```
```text
key AKIAFAKEEXAMPLE0042: 6 calls, first 2026-12-10T09:12:00Z, last 2026-12-10T23:02:14Z
  sourceIPAddress  198.51.100.30, 203.0.113.77
  awsRegion        ap-southeast-2, us-east-1, us-west-2
  userAgent        Boto3/1.x ci-runner, aws-cli/2.x
  ! 2026-12-10T22:43:55Z CreateUser       203.0.113.77    identity/logging action
  ! 2026-12-10T22:44:10Z CreateAccessKey  203.0.113.77    identity/logging action
  ! 2026-12-10T22:51:30Z RunInstances     203.0.113.77    region not in use by Northstar
  ! 2026-12-10T23:02:14Z StopLogging      203.0.113.77    identity/logging action; failed: AccessDenied
  + made key AKIAFAKEEXAMPLE0088 for user backup-svc
  + made machines i-EXAMPLE0007 i-EXAMPLE0008 i-EXAMPLE0009 i-EXAMPLE0010
```

The key's legitimate use was the CI system's `PutObject` from 198.51.100.30 with its usual client. At 22:41 it was used from 203.0.113.77 with the AWS CLI, starting with `GetCallerIdentity`, the classic "whose key is this?" call. Within about three minutes the attacker created a user named `backup-svc` and gave it an access key: persistence that survives the original key's deactivation. Then came instances in `ap-southeast-2`, a region Northstar does not use, and a denied attempt to stop the trail.

The two `+` lines are what the key left behind: a second key, `AKIAFAKEEXAMPLE0088`, and four machines. Joe had seen one. So the plan that printed `OK` this morning is out of date. Check it again with everything the evidence shows now, and look for calls made with the second key.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/ir
# Check the morning's plan against both keys and all four machines
python3 plan_check.py plan-v2.txt AKIAFAKEEXAMPLE0042 AKIAFAKEEXAMPLE0088 i-EXAMPLE0007 i-EXAMPLE0008 i-EXAMPLE0009 i-EXAMPLE0010
# Summarize the second key's activity; the script ends with an error status if there is none, so || true lets the block finish
python3 key_evidence.py trail-incident.json AKIAFAKEEXAMPLE0088 us-west-2,us-east-1 || true
)
```
```text
1. deactivate-key AKIAFAKEEXAMPLE0042
2. export-logs cloudtrail 2026-12-01..2026-12-11
3. isolate-instance i-EXAMPLE0007
4. check-all-regions
5. snapshot-instance i-EXAMPLE0007
6. terminate-instance i-EXAMPLE0007
plan check: 7 problem(s)
  - missing deactivate-key AKIAFAKEEXAMPLE0088
  - missing isolate-instance i-EXAMPLE0008
  - missing snapshot-instance i-EXAMPLE0008
  - missing isolate-instance i-EXAMPLE0009
  - missing snapshot-instance i-EXAMPLE0009
  - missing isolate-instance i-EXAMPLE0010
  - missing snapshot-instance i-EXAMPLE0010
key AKIAFAKEEXAMPLE0088: no calls in these records
```

Seven steps are missing: the second key, and the isolation and the snapshot of three machines. The second key made no calls in these records. That's good news with a limit, because it still works until someone deactivates it, and these seven records aren't the whole log. Pat can't call the incident contained before both keys are off, the sessions of both users are denied and all four machines are cut off. Try it Part 4 builds that plan.

One question stays open. The records show no policy attached to `backup-svc`, so what could its key do? A user without any policy can do almost nothing, but rights can also come from a group or from a change these records don't show. Look at the user's policies and groups, and write down what you found.

The attacker's address is evidence too. Search every region's log for 203.0.113.77 under any identity, not only for calls by these two keys.

The report gives the result of both checks: what `backup-svc` could do, and where else the address appears. The user `backup-svc` is removed once its records are kept.

The tool's watch list is short on purpose: it does not include `GetSessionToken`, `GetFederationToken` or `UpdateLoginProfile`, so a real search adds those and any other identity call the playbook lists. Joe's 08:05 deactivation on December 11 is in the file too, under a different key, and is not part of the attacker's activity.

The report also needs the root cause: an upload key that could create IAM users, access keys and instances. Its policy should have allowed only `PutObject` on the uploads bucket ([Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3)). Narrow it before `ci-uploader` gets a new key, or the next leak ends the same way.

The picture lays the leaked key's records from the worked example on one timeline, ending with the billing alert that started the response.

![The leaked key AKIAFAKEEXAMPLE0042's activity from trail-incident.json, in UTC, as key_evidence.py summarized it. December 10 09:12 PutObject in us-west-2 from 198.51.100.30 with the CI client: the key's legitimate use. 22:41 GetCallerIdentity from 203.0.113.77 with the AWS CLI: the attacker's first use. 22:43 CreateUser backup-svc and 22:44 CreateAccessKey for it: persistence that survives the original key's deactivation. 22:51 RunInstances, four c5.4xlarge, in ap-southeast-2, a region Northstar does not use. 23:02 StopLogging on org-trail, denied with AccessDenied. December 11 07:40 the billing alert reaches jdoe, about nine hours after the attacker's first call](assets/23-07-timeline.svg)

### Check your understanding

4. Explain to a manager why `backup-svc` is the most important finding in the key summary.
5. A manager wants the report to state that nobody read the research bucket, but data event logging was never enabled. Explain what you can honestly write instead.
6. Suppose the leaked key's records included a `GetSessionToken` call. What does that change about containment, and about the key IDs you search for?

## Cost, quotas and teardown

### The problem

The billing alert started this incident. Pat wants to know why it took until the next morning, what stopped the attacker from launching more, and how Northstar will prove that nothing the attacker made, and nothing from the cleanup itself, is still running.

### Spend and quotas as security signals

A **cost anomaly** is spending that departs sharply from a resource's normal pattern, used as a signal of misuse or misconfiguration. The AWS playbook lists billing spikes as a detection source for compromised credentials. AWS Cost Anomaly Detection documents its own limits: it runs about three times a day, can lag usage by up to 24 hours, and needs 10 days of history for a new service before it can flag anomalies there. A billing alert is a late signal. It should back up, not replace, the audit-log and posture checks from [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5).

A **service quota** is a provider-set maximum on resources or operations per account or per region. AWS documents that quotas are the maximum values for resources, actions and items in an account, some account-wide and some per region, and that many can be raised on request. Quotas are an accidental security control: they cap how much an attacker can launch with one stolen key, which is why raising them should go through the same approval as any other access change.

**Teardown** is the deliberate removal of cloud resources when they are no longer needed, verified against an inventory, so nothing is left running, billing or open to attack. After an incident, it covers what the attacker created and what responders left behind, such as stopped instances, detached volumes and unused addresses. It also has an exception: evidence held for the case stays, tagged and with an owner, until the case closes.

### Worked example: spend and quota check

`billing.csv` is made-up daily EC2 spend by region. In the new region it follows the records: four `c5.4xlarge` machines, started December 10 at 22:51 and stopped December 11 at 10:00, at $0.888 an hour each, AWS's On-Demand Linux price for Sydney in the price list of December 29, 2026. `cost_check.py` flags a day that is more than three times its region and service's previous seven-day average, and any spend in a region with no history, then compares the attacker's launch with a regional vCPU quota. A vCPU is a virtual processor; AWS counts On-Demand instance quotas in vCPUs, per Region and per group of instance families, so the 64 here is a made-up value for Northstar, not an AWS default.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/ir
# Write billing.csv: example daily spend per region and service
cat > billing.csv <<'EOF'
date,region,service,usd
2026-12-03,us-west-2,EC2,41.10
2026-12-04,us-west-2,EC2,40.80
2026-12-05,us-west-2,EC2,42.30
2026-12-06,us-west-2,EC2,39.90
2026-12-07,us-west-2,EC2,41.50
2026-12-08,us-west-2,EC2,43.00
2026-12-09,us-west-2,EC2,42.20
2026-12-10,us-west-2,EC2,41.90
2026-12-10,ap-southeast-2,EC2,4.06
2026-12-11,us-west-2,EC2,42.60
2026-12-11,ap-southeast-2,EC2,35.52
EOF
# Write cost_check.py: flags a day over 3x its region and service's previous-7-day average, or any spend in a region with no history
cat > cost_check.py <<'EOF'
"""Flag a day whose spend for a region and service is more than 3x its previous-7-day average,
or any spend in a region with no history. A simple rule, not machine learning. EXAMPLE figures."""
import csv, sys
from collections import defaultdict
rows = list(csv.DictReader(open(sys.argv[1])))
hist = defaultdict(list)
for r in sorted(rows, key=lambda r: r['date']):
    k = (r['region'], r['service']); usd = float(r['usd']); past = hist[k][-7:]
    if not past: verdict = 'NEW REGION/SERVICE' if len(hist) > 1 else ''
    else:
        avg = sum(past) / len(past)
        verdict = 'ANOMALY (%.1fx 7-day average)' % (usd / avg) if usd > 3 * avg else ''
    if verdict: print('%s %-15s %-4s $%8.2f  %s' % (r['date'], r['region'], r['service'], usd, verdict))
    hist[k].append(usd)
print('sum for 2026-12-11: 4 machines x 10 hours x $0.888 = $%.2f' % (4 * 10 * 0.888))   # does the bill fit the records?
quota, used = 64, 4 * 16
print('vCPU in ap-southeast-2: %d used of quota %d -> %s' % (used, quota,
      'at quota: the limit capped how much the key could launch' if used >= quota else 'within quota'))
EOF
# Check the spend
python3 cost_check.py billing.csv
)
```
```text
2026-12-10 ap-southeast-2  EC2  $    4.06  NEW REGION/SERVICE
2026-12-11 ap-southeast-2  EC2  $   35.52  ANOMALY (8.7x 7-day average)
sum for 2026-12-11: 4 machines x 10 hours x $0.888 = $35.52
vCPU in ap-southeast-2: 64 used of quota 64 -> at quota: the limit capped how much the key could launch
```

The new region showed up on December 10 at $4.06, a little over an hour of attacker spend, and the next day's $35.52 is more than eight times its short history. Small amounts, and that's the point: in a region you never use, any spend is a signal. The sum answers a second question: does the bill fit the records? Four machines for ten hours cost exactly what was billed. A higher bill would mean machines you haven't found yet. The quota line shows why it was not worse: four 16-vCPU instances hit the 64-vCPU regional quota, so the stolen key could not launch more there. That is a real benefit of leaving quotas at what you need.

### Worked example: verify teardown across regions

`inventory-after.json` lists resources across all regions after the first cleanup pass, as a cross-region search would show them. `teardown_check.py` compares it with what should exist, keeps tagged evidence, and marks everything else for removal.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/ir
# Write inventory-after.json: an example all-region inventory after the first cleanup (tag project=portal marks Northstar resources)
cat > inventory-after.json <<'EOF'
{"_note": "EXAMPLE inventory across all regions after cleanup on December 11. Tag project=portal marks Northstar resources.",
 "resources": [
  {"id": "i-EXAMPLE0001", "type": "instance", "region": "us-west-2", "state": "running", "tags": {"project": "portal"}},
  {"id": "i-EXAMPLE0007", "type": "instance", "region": "ap-southeast-2", "state": "stopped", "tags": {}},
  {"id": "i-EXAMPLE0008", "type": "instance", "region": "ap-southeast-2", "state": "stopped", "tags": {}},
  {"id": "i-EXAMPLE0009", "type": "instance", "region": "ap-southeast-2", "state": "stopped", "tags": {}},
  {"id": "i-EXAMPLE0010", "type": "instance", "region": "ap-southeast-2", "state": "stopped", "tags": {}},
  {"id": "vol-EXAMPLE0007", "type": "volume", "region": "ap-southeast-2", "state": "available", "tags": {}},
  {"id": "vol-EXAMPLE0008", "type": "volume", "region": "ap-southeast-2", "state": "available", "tags": {}},
  {"id": "vol-EXAMPLE0009", "type": "volume", "region": "ap-southeast-2", "state": "available", "tags": {}},
  {"id": "vol-EXAMPLE0010", "type": "volume", "region": "ap-southeast-2", "state": "available", "tags": {}},
  {"id": "snap-EXAMPLE0007", "type": "snapshot", "region": "ap-southeast-2", "state": "completed", "tags": {"case": "NS-IR-2026-12"}},
  {"id": "snap-EXAMPLE0008", "type": "snapshot", "region": "ap-southeast-2", "state": "completed", "tags": {"case": "NS-IR-2026-12"}},
  {"id": "snap-EXAMPLE0009", "type": "snapshot", "region": "ap-southeast-2", "state": "completed", "tags": {"case": "NS-IR-2026-12"}},
  {"id": "snap-EXAMPLE0010", "type": "snapshot", "region": "ap-southeast-2", "state": "completed", "tags": {"case": "NS-IR-2026-12"}},
  {"id": "eipalloc-EXAMPLE0003", "type": "elastic-ip", "region": "us-west-2", "state": "unassociated", "tags": {"project": "portal"}},
  {"id": "user/backup-svc", "type": "iam-user", "region": "global", "state": "key-inactive", "tags": {}},
  {"id": "user/ci-uploader", "type": "iam-user", "region": "global", "state": "key-inactive", "tags": {"project": "portal"}}]}
EOF
# Write teardown_check.py: compares the inventory with what should exist; evidence held for the case is kept on purpose
cat > teardown_check.py <<'EOF'
"""Compare an all-region inventory with what should exist. Evidence held for the case is kept on purpose."""
import json, sys
inv = json.load(open(sys.argv[1]))['resources']
expected = {'i-EXAMPLE0001', 'user/ci-uploader'}
for r in inv:
    if r['id'] in expected: verdict = 'KEEP (expected)'
    elif r['tags'].get('case'): verdict = 'KEEP (evidence for case %s; delete when the case closes)' % r['tags']['case']
    elif r['state'] in ('available', 'unassociated', 'stopped'): verdict = 'REMOVE (orphaned or idle, still billed or attackable)'
    else: verdict = 'REMOVE (not in the expected list)'
    print('%-22s %-11s %-15s %s' % (r['id'], r['type'], r['region'], verdict))
EOF
# Check the inventory
python3 teardown_check.py inventory-after.json
)
```
```text
i-EXAMPLE0001          instance    us-west-2       KEEP (expected)
i-EXAMPLE0007          instance    ap-southeast-2  REMOVE (orphaned or idle, still billed or attackable)
i-EXAMPLE0008          instance    ap-southeast-2  REMOVE (orphaned or idle, still billed or attackable)
i-EXAMPLE0009          instance    ap-southeast-2  REMOVE (orphaned or idle, still billed or attackable)
i-EXAMPLE0010          instance    ap-southeast-2  REMOVE (orphaned or idle, still billed or attackable)
vol-EXAMPLE0007        volume      ap-southeast-2  REMOVE (orphaned or idle, still billed or attackable)
vol-EXAMPLE0008        volume      ap-southeast-2  REMOVE (orphaned or idle, still billed or attackable)
vol-EXAMPLE0009        volume      ap-southeast-2  REMOVE (orphaned or idle, still billed or attackable)
vol-EXAMPLE0010        volume      ap-southeast-2  REMOVE (orphaned or idle, still billed or attackable)
snap-EXAMPLE0007       snapshot    ap-southeast-2  KEEP (evidence for case NS-IR-2026-12; delete when the case closes)
snap-EXAMPLE0008       snapshot    ap-southeast-2  KEEP (evidence for case NS-IR-2026-12; delete when the case closes)
snap-EXAMPLE0009       snapshot    ap-southeast-2  KEEP (evidence for case NS-IR-2026-12; delete when the case closes)
snap-EXAMPLE0010       snapshot    ap-southeast-2  KEEP (evidence for case NS-IR-2026-12; delete when the case closes)
eipalloc-EXAMPLE0003   elastic-ip  us-west-2       REMOVE (orphaned or idle, still billed or attackable)
user/backup-svc        iam-user    global          REMOVE (not in the expected list)
user/ci-uploader       iam-user    global          KEEP (expected)
```

The attacker's four stopped instances and their detached volumes are still there, still billed for storage and still a copy of whatever ran on them. An unassociated address from the portal project is idle. The `backup-svc` user still exists, with its key switched off. The four case snapshots, one for each machine, are kept on purpose, with an owner and a deletion condition. A cleanup is finished when this list shows only expected resources and labeled evidence, not when someone says it is done.

### How the two final checks look in a real AWS account (reading only)

You do not need an AWS account for this course, and nothing here asks you to open one. In a real response, two checks close out the cleanup. First, prove a deactivated key is dead: AWS documents that `aws sts get-caller-identity` needs no permissions, so it returns the user's ARN while a key is active and fails once the key is deactivated, even for a user with no permissions at all. That makes it the safe test for a key you have just revoked. Second, sweep for leftovers: AWS documents that the Resource Groups Tag Editor can search one or more regions and all resource types at once, which is how a responder finds resources the attacker created in regions nobody uses. The cleanup list above is what that sweep should end with.

### Check your understanding

7. Why did the billing signal arrive late, and what should catch this kind of misuse sooner?
8. A colleague asks why the teardown check keeps `snap-EXAMPLE0007` but removes `vol-EXAMPLE0007`. Explain it.

## SaaS apps in the response: Defender for Cloud Apps

### The problem

The cloud evidence so far came from the platform: CloudTrail, sign-in logs, the Activity Log. Much of what an organization does in the cloud happens in software-as-a-service apps instead: mail, file sharing, CRM, and the free upload sites people find on their own. Each app keeps its own activity log, if anyone connected it, and none of them knows what the others saw. A **cloud access security broker** (CASB) brings them together: it discovers which apps are used, reads activity from the apps connected to it, and takes actions in them.

### Discover, investigate, govern

Microsoft's CASB is **Microsoft Defender for Cloud Apps**, in the Defender portal under Cloud Apps. Its pages give the three jobs.

- **Discover.** Cloud Discovery reads traffic logs and matches them to the cloud app catalog: more than 31,000 apps, each scored from more than 90 risk factors in four groups, General, Security, Compliance and Legal, with each factor scored 0 to 10. Apps can be tagged Sanctioned or Unsanctioned; with the Defender for Endpoint integration turned on, unsanctioned apps get block indicators on devices.
- **Investigate.** Microsoft's investigation page lists the questions: in the activity log, who is accessing the environment, from what addresses, and whether failed sign-ins come from expected places; in Files, what is shared publicly or with personal accounts; in Identities, which accounts are inactive or need MFA; in app connectors, which third-party apps are connected and with what access.
- **Govern.** For users: *Suspend user* in an app, *Require user to sign in again*, which signs them out, and *Confirm user compromised*, which sets their Entra user risk to high so risk-based Conditional Access policies apply. For files: remove public sharing, remove external users, make private, quarantine and others. For OAuth apps in Google Workspace and Salesforce: *Revoke app* and notify the user. Every action is recorded in Cloud Apps, Governance log.

### Worked example: one user, three views

`casb.py` holds a day of made-up proxy traffic, akim's activity in two connected apps and a governance plan, and prints each view. Run it in this lesson's folder.

**Linux**

```bash
# Work in the lab folder
cd ~/m23lab/ir
# Write casb.py: a teaching model of a cloud app security broker's three views, shaped like Defender for Cloud Apps (made-up data)
cat > casb.py <<'PY'
#!/usr/bin/env python3
"""Cloud Discovery, one user's activity across connected apps, and the governance actions that follow.
A teaching model of Defender for Cloud Apps' documented views and actions, not the product. Made-up data."""
import collections

# Cloud Discovery: what the proxy saw, with a made-up catalog score and tag for each app
CATALOG = {"Microsoft 365": (10, "Sanctioned"), "Box": (9, "Sanctioned"), "FileDrop Free": (3, "")}
PROXY = [("FileDrop Free", "akim", 1900), ("FileDrop Free", "akim", 2100), ("Box", "akim", 40),
         ("Microsoft 365", "akim", 120), ("Microsoft 365", "dana", 300), ("FileDrop Free", "dana", 2)]   # app, user, MB up
print("Cloud Discovery:")
usage = collections.defaultdict(lambda: [0, set()])
for app, user, mb in PROXY:
    usage[app][0] += mb
    usage[app][1].add(user)
for app, (mb, users) in sorted(usage.items(), key=lambda kv: -kv[1][0]):
    score, tag = CATALOG[app]
    print(f"  {app:14s} score {score:2d}  {mb:5d} MB up  users {', '.join(sorted(users))}  {tag or 'not reviewed'}")

# Activity log: one user's last day in the connected apps
ACTIVITY = [("09:02", "Microsoft 365", "akim", "Sign in", "192.0.2.10"),
            ("09:40", "Box", "akim", "Download", "192.0.2.10"), ("09:41", "Box", "akim", "Download", "192.0.2.10"),
            ("09:55", "Microsoft 365", "akim", "Share file", "q4-payroll.xlsx to akim.home@example.net"),
            ("10:10", "Microsoft 365", "akim", "Sign in", "203.0.113.77")]
print("Activity log, akim:")
for t, app, _u, what, detail in ACTIVITY:
    print(f"  {t} {app:14s} {what:11s} {detail}")

# Governance: each action and what it does, as Microsoft's governance page describes them
print("Governance plan:")
for action, effect in [
        ("Remove external users on q4-payroll.xlsx", "ends the share to the personal address"),
        ("Require user to sign in again", "signs akim out of the app's sessions"),
        ("Confirm user compromised", "sets akim's Entra user risk to high, so risk-based Conditional Access applies"),
        ("Tag FileDrop Free as Unsanctioned", "with the Defender for Endpoint integration, block indicators on devices")]:
    print(f"  - {action}: {effect}")
PY
# Run the three views
python3 casb.py
```

Expected result:

```text
Cloud Discovery:
  FileDrop Free  score  3   4002 MB up  users akim, dana  not reviewed
  Microsoft 365  score 10    420 MB up  users akim, dana  Sanctioned
  Box            score  9     40 MB up  users akim  Sanctioned
Activity log, akim:
  09:02 Microsoft 365  Sign in     192.0.2.10
  09:40 Box            Download    192.0.2.10
  09:41 Box            Download    192.0.2.10
  09:55 Microsoft 365  Share file  q4-payroll.xlsx to akim.home@example.net
  10:10 Microsoft 365  Sign in     203.0.113.77
Governance plan:
  - Remove external users on q4-payroll.xlsx: ends the share to the personal address
  - Require user to sign in again: signs akim out of the app's sessions
  - Confirm user compromised: sets akim's Entra user risk to high, so risk-based Conditional Access applies
  - Tag FileDrop Free as Unsanctioned: with the Defender for Endpoint integration, block indicators on devices
```

Cloud Discovery puts an app nobody reviewed at the top: FileDrop Free, score 3, with almost 4 GB uploaded, nearly all of it by akim. The activity log fills in the day: two Box downloads, a payroll spreadsheet shared to a personal address at 09:55, and a sign-in from an address akim had not used, at 10:10. Two stories fit: an insider moving data out, or an attacker who took the account and is doing it. The response doesn't have to choose yet. Removing the external share and signing akim out stop the leak either way; *Confirm user compromised* lets the identity side, Conditional Access, take over, but only if such a policy exists. If none does, reset the password and check the account's sign-in methods, or the attacker signs straight back in; unsanctioning the upload site stops the next transfer from managed devices.

What the CASB can't say is what was in the 4 GB that went to FileDrop Free. That needs the endpoint and proxy evidence from earlier in this lesson, preserved before anyone asks akim.

### Check your understanding

9. Why does the plan remove the external share and sign akim out before deciding whether this is an insider or a compromised account?
10. FileDrop Free is tagged Unsanctioned. What does that stop, and what does it not stop?

## Common mistakes

**Deleting the leaked key first.** Deactivate it, keep the ID, and delete only after the investigation. Then deny the sessions issued from it: deactivation alone does not end them. In Azure, disable the service principal rather than deleting the application.

**Checking only your usual regions.** Attackers launch where nobody looks; search every region.

**Stopping at the original key.** Look for users, keys, roles, trust policy changes, login profiles, temporary credentials and machines the attacker created, and give each its own step in the plan. Hold the plan against the evidence again each time it grows.

**Reporting "no data accessed" without data events.** Say what was not logged.

**Calling cleanup done without an inventory.** Verify against an all-region list and keep evidence deliberately, with an owner.

## Try it

This exercise takes about 25 minutes. Work in `~/m23lab/ir`, where the worked examples left `plan_check.py`, `trail-incident.json`, `key_evidence.py`, `billing.csv`, `cost_check.py`, `inventory-after.json` and `teardown_check.py`. If any of them is missing, rerun the worked examples' blocks in order first. No part needs the venv or the network. Each part writes only its own labeled copy, so you can repeat any part safely.

**Part 1: Catch an order problem**

Purpose: see that a plan can contain every step and still destroy evidence.

Do: a teammate's plan deactivates and checks regions first, but terminates the instance before snapshotting it and exports logs last. It was written in the morning, so check it against the key and the machine known then.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/ir
# Write a third plan: deactivate, check all regions, isolate, terminate, snapshot, then export logs
cat > plan-v3.txt <<'EOF'
deactivate-key AKIAFAKEEXAMPLE0042
check-all-regions
isolate-instance i-EXAMPLE0007
terminate-instance i-EXAMPLE0007
snapshot-instance i-EXAMPLE0007
export-logs cloudtrail 2026-12-01..2026-12-11
EOF
# Check it
python3 plan_check.py plan-v3.txt AKIAFAKEEXAMPLE0042 i-EXAMPLE0007
)
```
```text
1. deactivate-key AKIAFAKEEXAMPLE0042
2. check-all-regions
3. isolate-instance i-EXAMPLE0007
4. terminate-instance i-EXAMPLE0007
5. snapshot-instance i-EXAMPLE0007
6. export-logs cloudtrail 2026-12-01..2026-12-11
plan check: 2 problem(s)
  - export-logs must come before terminate-instance: keep the record before destroying anything
  - snapshot-instance i-EXAMPLE0007 must come before terminate-instance: terminating destroys the disk you need as evidence
```

Expected: all six steps listed, then `plan check: 2 problem(s)`, both saying a step must come before `terminate-instance`. No line says a step is missing.

If it differs: `No such file or directory` for `plan_check.py` means you are not in `~/m23lab/ir` or skipped the first worked example; rerun it. Extra problems mean `plan-v3.txt` differs from the block; rerun the whole block, which rewrites it.

**Part 2: Separate the responder from the attacker**

Purpose: practice telling a responder's actions apart from the attacker's in the same records.

Do: summarize the activity of `jdoe`'s key (an `ASIA...` ID, a temporary credential from Joe's console sign-in) from the same records. Is it part of the attacker's activity?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/ir
# Summarize a second key's activity with the same approved regions
python3 key_evidence.py trail-incident.json ASIAFAKEEXAMPLE0007 us-west-2,us-east-1
)
```
```text
key ASIAFAKEEXAMPLE0007: 1 calls, first 2026-12-11T08:05:00Z, last 2026-12-11T08:05:00Z
  sourceIPAddress  198.51.100.10
  awsRegion        us-east-1
  userAgent        console.amazonaws.com
```

Expected: one call from 198.51.100.10 in us-east-1 with the console client, and no `!` lines.

If it differs: `no calls in these records` means no record matched the key ID you typed; check the ID letter by letter.

**Part 3: Test the cost rule's blind spot**

Purpose: see what a fixed threshold misses.

Do: add a December 12 day where us-west-2 EC2 spend jumps to $118.00 and run the cost check for that date. What happens and what does it show about the rule?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/ir
# Copy the billing file
cp billing.csv billing-2.csv
# Add a December 12 row to the copy (>> appends)
printf '2026-12-12,us-west-2,EC2,118.00\n' >> billing-2.csv
# Check the copy and show the December 12 line, or say it was not flagged
python3 cost_check.py billing-2.csv | grep 2026-12-12 || echo 'no flag for 2026-12-12'
)
```
```text
no flag for 2026-12-12
```

Expected: `no flag for 2026-12-12`.

If it differs: a 2026-12-12 line means the amount you appended is not 118.00. The block starts from a fresh copy of `billing.csv` each time, so rerunning it is safe.

**Part 4: Decide the containment order and write it down**

Purpose: write the plan that covers everything the evidence showed, add the session steps the checker does not know about, and write the decision for Pat.

Do: run the block. Its plan deactivates both keys, then revokes the sessions of both users, each set to the time the deny policy is applied, and deals with all four machines. Then write four or five sentences for Pat: the order, why `revoke-sessions` comes right after `deactivate-key`, what the tool's verdict does and does not prove, and what would show that the attacker is out.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/ir
# Write a fourth plan for both keys, the sessions of both users and all four machines
cat > plan-v4.txt <<'EOF'
deactivate-key AKIAFAKEEXAMPLE0042 AKIAFAKEEXAMPLE0088
revoke-sessions ci-uploader issued-before 2026-12-11T09:40:00Z
revoke-sessions backup-svc issued-before 2026-12-11T09:40:00Z
export-logs cloudtrail 2026-12-01..2026-12-11
isolate-instance i-EXAMPLE0007 i-EXAMPLE0008 i-EXAMPLE0009 i-EXAMPLE0010
check-all-regions
snapshot-instance i-EXAMPLE0007 i-EXAMPLE0008 i-EXAMPLE0009 i-EXAMPLE0010
terminate-instance i-EXAMPLE0007 i-EXAMPLE0008 i-EXAMPLE0009 i-EXAMPLE0010
EOF
# Check it against both keys and all four machines
python3 plan_check.py plan-v4.txt AKIAFAKEEXAMPLE0042 AKIAFAKEEXAMPLE0088 i-EXAMPLE0007 i-EXAMPLE0008 i-EXAMPLE0009 i-EXAMPLE0010
)
```
```text
1. deactivate-key AKIAFAKEEXAMPLE0042 AKIAFAKEEXAMPLE0088
2. revoke-sessions ci-uploader issued-before 2026-12-11T09:40:00Z
3. revoke-sessions backup-svc issued-before 2026-12-11T09:40:00Z
4. export-logs cloudtrail 2026-12-01..2026-12-11
5. isolate-instance i-EXAMPLE0007 i-EXAMPLE0008 i-EXAMPLE0009 i-EXAMPLE0010
6. check-all-regions
7. snapshot-instance i-EXAMPLE0007 i-EXAMPLE0008 i-EXAMPLE0009 i-EXAMPLE0010
8. terminate-instance i-EXAMPLE0007 i-EXAMPLE0008 i-EXAMPLE0009 i-EXAMPLE0010
plan check: OK
```

Expected: the eight steps in the order you wrote them, then the verdict line. `plan_check.py` has no rule that mentions `revoke-sessions`, so delete those two lines and the verdict is still `OK`. It can't tell you whether the steps are there.

If it differs: a `missing` line names a step, a key or a machine that was mistyped.

**Part 5: Verify the teardown and sign it off**

Purpose: check a second cleanup pass against the expected list and write the sign-off.

Do: the block writes `inventory-final.json`, a labeled copy of the inventory without the ten resources marked REMOVE, and runs the teardown check on it. Then write a two- or three-sentence teardown sign-off for Pat.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/ir
# Write make_final.py: writes inventory-final.json, the inventory with ten cleaned-up resources removed
cat > make_final.py <<'EOF'
"""Write a labeled copy of the inventory as it would look after the second cleanup pass."""
import json
d = json.load(open('inventory-after.json'))
gone = {'eipalloc-EXAMPLE0003', 'user/backup-svc'} | {kind + n for kind in ('i-EXAMPLE', 'vol-EXAMPLE') for n in ('0007', '0008', '0009', '0010')}
d['resources'] = [r for r in d['resources'] if r['id'] not in gone]
json.dump(d, open('inventory-final.json', 'w'), indent=1)
EOF
# Make the final inventory
python3 make_final.py
# Check the final inventory
python3 teardown_check.py inventory-final.json
)
```
```text
i-EXAMPLE0001          instance    us-west-2       KEEP (expected)
snap-EXAMPLE0007       snapshot    ap-southeast-2  KEEP (evidence for case NS-IR-2026-12; delete when the case closes)
snap-EXAMPLE0008       snapshot    ap-southeast-2  KEEP (evidence for case NS-IR-2026-12; delete when the case closes)
snap-EXAMPLE0009       snapshot    ap-southeast-2  KEEP (evidence for case NS-IR-2026-12; delete when the case closes)
snap-EXAMPLE0010       snapshot    ap-southeast-2  KEEP (evidence for case NS-IR-2026-12; delete when the case closes)
user/ci-uploader       iam-user    global          KEEP (expected)
```

Expected: only KEEP lines, four of them the case snapshots.

If it differs: a REMOVE line means an ID in `gone` was mistyped. `No such file or directory` for `inventory-after.json` means the teardown worked example has not run in this folder; rerun it. `inventory-after.json` itself is never changed, so you can rerun the block.

## Summary

- Cloud containment is API work: deactivate every key, keep the IDs, revoke the sessions, export logs, isolate the machines, snapshot before destroying, check every region.
- A plan is only as complete as the evidence behind it. Check it again after every new finding.
- In Azure, disable a leaked service principal instead of deleting it, record its credentials before removing them, regenerate storage keys it listed, remove role assignments the attacker made, and export the sign-in logs right after disabling: they are kept 7 or 30 days.
- The audit log is the primary evidence; summarize one key's window, sources, regions, clients and identity actions.
- Look for persistence such as new users and keys, and report unlogged data access as unlogged.
- Cost anomalies and quotas are late but useful signals; quotas cap what a stolen key can launch.
- Teardown is verified against an all-region inventory, with evidence kept on purpose.
- SaaS apps keep their own logs; a CASB such as Defender for Cloud Apps discovers which apps are used, reads activity from connected apps and acts in them: remove a share, sign a user out, confirm a user compromised so Conditional Access applies, or unsanction an app.

### Key terms

- **Access key:** a long-term credential pair that signs API requests for an IAM user, usable by anyone who holds it until it is deactivated.
- **Service principal:** the identity an application or service signs in with in Microsoft Entra ID, which can hold its own secrets and certificates and receive role assignments.
- **Managed identity:** a special kind of service principal that Azure creates for a resource's identity, whose credentials Azure manages and keeps out of your reach, so there is no secret to leak.
- **Cost anomaly:** cloud spending that departs sharply from a resource's normal pattern, used as a signal of misuse or misconfiguration.
- **Service quota:** a provider-set maximum on resources or operations per account or region, many of them adjustable on request.
- **Teardown:** the deliberate removal of cloud resources no longer needed, verified against an inventory so nothing is left running, billing or exposed.
- **Cloud access security broker:** A service that discovers which cloud apps an organization uses, reads activity from the apps connected to it and takes governance actions in them; Microsoft's is Defender for Cloud Apps.

## Check your answers

1. **Deactivation is reversible and keeps the key as a search term.** AWS recommends deactivating first; deletion is permanent.
2. **Termination can destroy the evidence.** The logs and the disk are the record of what happened; destroy only after they are preserved.
3. **moto accepted the inactive key.** AWS documents that inactive keys stop working, so a runbook tested only in the emulator needs a real-provider test.
4. **It is persistence.** The attacker gave the new user its own key, which still works after the original key is deactivated. Until that key is off too, the incident isn't contained.
5. **That data access was not logged.** The records cannot show reads of objects, so the report must not claim none happened.
6. **The attacker may hold temporary credentials that outlive the deactivation.** Deny the sessions issued before containment (for an IAM user, a deny-all policy on `aws:TokenIssueTime`), and search for the temporary key's ID as well as the original one.
7. **Billing data lags.** AWS documents runs about three times a day with up to 24 hours of delay; audit-log and posture checks catch it sooner.
8. **The snapshot is tagged evidence for the case; the volume is untagged and idle.** Evidence is kept with an owner until the case closes; everything else unneeded is removed.

9. **Because both stop the harm whichever story is true.** A share to a personal address leaks data whether akim or an attacker made it, and signing the account out ends an attacker's session as well as an insider's. Deciding between the two takes interviews and evidence; containment shouldn't wait for it.
10. **It stops managed devices reaching the site, not what already left.** With the Defender for Endpoint integration, unsanctioned apps get block indicators, so the next upload from a managed device fails. The 4 GB already uploaded stays there, and an unmanaged device or another site isn't covered.

**Try it answers.**

1. The run printed two problems: export-logs and snapshot-instance must both come before terminate-instance. **Order matters as much as presence.** Every step was there, but in that order the evidence would be gone before anyone kept it.
2. The run printed one call from 198.51.100.10 with the console client, in us-east-1, and no flagged lines; the records file shows that call is Joe's `UpdateAccessKey` that deactivated the leaked key. **It is the response, not the attack.** Separating responders' actions from the attacker's keeps the timeline honest.
3. The run printed `no flag for 2026-12-12`. **$118.00 is under three times the seven-day average.** Spend nearly tripled and the rule stayed silent; any threshold trades missed cases against false alarms, which is why billing is a backup signal.
4. **The checker's OK is not proof that access ended.** A good note: "AKIAFAKEEXAMPLE0042 has been off since 08:05. Deactivate AKIAFAKEEXAMPLE0088 now, then deny every session issued to ci-uploader and backup-svc before 09:40 UTC, because temporary credentials made from a key keep working after deactivation. Then export the CloudTrail window, cut all four machines off and check that their traffic stopped. Check every region, snapshot each machine and only then terminate it. The plan check has no rule about sessions, so its verdict shows that the keys and machines we know of are covered in the right order, not that the attacker is out. The evidence for that is a CloudTrail search of every region that shows no calls after 09:40 from either key, from sessions of either user, from anything else they made, or from 203.0.113.77 under any identity."
5. **Done means only expected resources and labeled evidence remain.** If your run shows only KEEP lines, a good sign-off is: "Teardown checked against a new all-region inventory: only i-EXAMPLE0001 and ci-uploader remain as expected, ci-uploader with its leaked key off, and the four snapshots snap-EXAMPLE0007 to 0010 are kept as evidence for NS-IR-2026-12, to be deleted when the case closes. This list doesn't show ci-uploader's policy: Joe confirms separately that it allows only PutObject before anyone issues a new key." In this lab you built the second inventory yourself, so the check proves only that your list is clean; in a real response the list must come from a fresh all-region search.

## Sources and further reading

Sources checked as of November 19, 2026. The Azure sources (Microsoft Learn) were added and checked on November 28, 2026. The two sources on isolation and price were added on January 1, 2027. The incident, records, plans, billing and inventory are made-up teaching data.

- U.S. Federal Trade Commission, [Uber Agrees to Expanded Settlement with FTC Related to Privacy, Security Claims](https://www.ftc.gov/news-events/press-releases/2018/04/uber-agrees-expanded-settlement-ftc-related-privacy-security) (April 2018) and [Analysis of Proposed Consent Order](https://www.ftc.gov/es/system/files/documents/cases/1523054_uber_technologies_revised_analysis.pdf): the 2016 access-key breach, shared admin key, missing MFA and unencrypted data.
- AWS IAM User Guide, [Manage access keys for IAM users](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html) and [Update access keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html): two keys per user, secret shown once, deactivate before delete, reactivation.
- AWS Samples, [Compromised IAM Credentials playbook](https://github.com/aws-samples/aws-customer-playbook-framework/blob/main/docs/Compromised_IAM_Credentials.md): disable but do not delete, isolate instances with a security group that blocks everything, check all regions, billing spikes, CloudTrail analysis.
- Amazon EC2 User Guide, [Security group connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html): changing a rule doesn't cut tracked connections at once; a network ACL that blocks traffic breaks them.
- AWS, [EC2 price list for Asia Pacific (Sydney)](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonEC2/current/ap-southeast-2/index.csv) (a large file, published December 29, 2026): c5.4xlarge, On-Demand, Linux, $0.888 an hour.
- AWS, [AWS Security Incident Response Guide](https://docs.aws.amazon.com/whitepapers/latest/aws-security-incident-response-guide/aws-security-incident-response-guide.html): deactivate or delete a compromised key, revoking temporary credentials issued to an IAM user, EBS snapshots before decommissioning an instance.
- AWS Security Token Service API Reference, [GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html): no permissions are required to call it.
- AWS IAM User Guide, [Revoke IAM role temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html) and [Disabling permissions for temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html): the `aws:TokenIssueTime` deny policy and `AWSRevokeOlderSessions`.
- AWS IAM User Guide, [Security best practices in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html): temporary credentials for workloads, web identity federation and IAM Roles Anywhere.
- Moto documentation, [IAM-like Access Control](https://docs.getmoto.org/en/latest/docs/iam.html): authentication off by default, a very basic implementation.
- AWS Billing, [Detecting unusual spend with AWS Cost Anomaly Detection](https://docs.aws.amazon.com/cost-management/latest/userguide/manage-ad.html): run frequency, 24-hour lag and history needed.
- Service Quotas User Guide, [What is Service Quotas?](https://docs.aws.amazon.com/servicequotas/latest/userguide/intro.html): quotas per account and region, adjustable values.
- Amazon EC2, [Amazon EC2 instance type quotas](https://docs.aws.amazon.com/ec2/latest/instancetypes/ec2-instance-quotas.html): On-Demand instance quotas counted in vCPUs, per Region.
- Tagging AWS Resources, [Finding resources to tag](https://docs.aws.amazon.com/tag-editor/latest/userguide/find-resources-to-tag.html): Tag Editor searches across regions and resource types.
- Microsoft Learn, [Compromised and malicious applications investigation](https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-compromised-malicious-app) (updated November 4, 2026): service principal sign-ins as the first check, leaked credentials published publicly, disabling sign-in as containment, coordinating with an eviction event, recording each keyId, adding a certificate and removing the old credentials, rotating Key Vault secrets starting with GetSecret, and credential changes in the audit logs.
- Microsoft Learn, [Disable user sign-in for application](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/disable-user-sign-in-portal) (updated October 15, 2026): `accountEnabled` false prevents tokens being issued for the application.
- Microsoft Learn, [Apps & service principals in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals) (updated October 1, 2024): deleting the application deletes its home-tenant service principal, and restoring it doesn't restore the service principal.
- Microsoft Learn, [Managed identities for Azure resources](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/overview) (updated August 19, 2025): credentials not accessible to anyone, and only the resource can use its identity.
- Microsoft Learn, [Best practice recommendations for managed system identities](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identity-best-practice-recommendations) (updated March 14, 2025): code running on a resource has its identities' permissions, tokens cached for around 24 hours, and direct assignments to user-assigned identities.
- Microsoft Learn, [Activity Log in Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) (updated November 3, 2026): 90 days, changes and actions but typically not reads, and no entry for a request refused before the operation starts.
- Microsoft Learn, [Sign-in logs in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins) (updated November 7, 2025): the four sign-in log types, including service principal and managed identity sign-ins.
- Microsoft Learn, [Microsoft Entra data retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention) (updated January 6, 2026): audit and sign-in logs kept 7 days on Free and 30 days on P1 and P2.
- Microsoft Learn, [Monitor Azure Blob Storage](https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage) (updated July 15, 2026): resource logs not collected until a diagnostic setting is created.
- Microsoft Learn, [Manage account access keys](https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage) (updated August 11, 2026): regenerating a key revokes the SAS signed with it.
- Microsoft Learn, [Investigate cloud app risks and suspicious activity](https://learn.microsoft.com/en-us/defender-cloud-apps/investigate) (updated July 3, 2026; read December 19, 2026): the activity log, Files, Identities, app connectors and Cloud Discovery questions, and the user actions.
- Microsoft Learn, [Governing connected apps](https://learn.microsoft.com/en-us/defender-cloud-apps/governance-actions) (updated July 3, 2026; read December 19, 2026): Suspend user, Require user to sign in again, Confirm user compromised, the file actions, Revoke app and the governance log.
- Microsoft Learn, [Find your cloud app and calculate risk scores](https://learn.microsoft.com/en-us/defender-cloud-apps/risk-score) (updated July 3, 2026; read December 19, 2026): more than 31,000 apps, more than 90 risk factors, 0 to 10 per factor, the four categories, Sanctioned and Unsanctioned tags and block indicators through Defender for Endpoint.

---

Previous: [Serverless and infrastructure as code](23-06_iac-and-serverless.md) (Lesson 23.6)

[Module 23 overview](00_Module_overview.md)

Next: [Mission 23](99_Mission.md)
