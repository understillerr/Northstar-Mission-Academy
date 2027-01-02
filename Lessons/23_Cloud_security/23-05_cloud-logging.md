# Lesson 23.5: Cloud logging and posture

Module 23: Cloud security · about 130 minutes · status: reviewed · facts checked 2026-12-14

## Why this matters

On July 12, 2023, CISA and the FBI published an advisory about a cloud intrusion found by a federal civilian agency. In mid-June 2023, the agency saw `MailItemsAccessed` events with an unexpected application ID in its Microsoft 365 audit logs. It reported them, and Microsoft determined that advanced persistent threat (APT) actors, meaning a well-resourced group working to stay hidden, had accessed and stolen unclassified Exchange Online email from a small number of accounts. Microsoft attributed the intrusion to a China-based actor it tracks as Storm-0558. The agency caught it because it paid for the higher logging tier, Microsoft Purview Audit (Premium), which the advisory says needs G5 or E5 licensing, and because it had a baseline of which applications normally read its mailboxes. A week after the advisory, on July 19, 2023, Microsoft announced that Purview Audit (Standard) customers would get these deeper logs from September 2023, with default retention raised from 90 to 180 days. The advisory says CISA and the FBI were not aware of any other audit logs or events that would have detected the activity.

A cloud provider records what happens in its services, but only some of it by default, for a limited time, and only in the form it chooses. If the right log is not on, not kept long enough, or never read, an intrusion leaves no evidence you can use. Northstar's design review has to answer three questions before go-live: which records will exist, how long they will be kept, and who will check the configuration against the baseline every day rather than once.

## Before you start

- Recall log sources and the collection pipeline from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1) and [The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2).
- Recall configuration drift and baselines from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7).
- Complete [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3) and [Cloud storage and databases](23-04_cloud-storage.md) (Lesson 23.4); the records here show those decisions being used.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and the venv from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3)'s Before you start (moto 5.2.5 and boto3 1.43.126). The outputs in this lesson were confirmed on November 13, 2026 in WSL2 Ubuntu 24.04.5 LTS with Python 3.12.3, moto 5.2.5 and boto3 1.43.126 (both pinned; boto3 releases almost daily, so newer versions exist). The lesson was first tested on Kali Rolling with Python 3.13.12.

Try it Part 8 is optional and runs in the cloud: it needs an Azure for Students subscription, which only full-time students at an accredited school can get, and a browser. The PC & lab setup page "Azure for Students" lists the offer's limits. Without one, do Part 8 from its captured output.

Try it Part 7 alone needs one more thing: sigma-cli with its SQLite backend in `~/sigma-venv`, from [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4), which also taught testing a Sigma rule against positive and negative samples. If you built `~/sigma-venv` there, you have it. If not, these lines build it with the versions Part 7 was tested with on November 14, 2026 (sigma-cli 4.0.1, pySigma 2.1.0, pySigma-backend-sqlite 2.1.1, in WSL2 Ubuntu 24.04.5 with Python 3.12.3). The first command changes the system, asks for your sudo password and is for WSL2 or the lab guest only. The other two change only your home folder. All three need the internet. Without them, read Part 7's captured output.

**Linux**
```
# Install the Python venv module
sudo apt install python3-venv
# Make a virtual environment for the Sigma tools
python3 -m venv ~/sigma-venv
# Install the pinned Sigma tools into it
~/sigma-venv/bin/pip install sigma-cli==4.0.1 pysigma==2.1.0 pysigma-backend-sqlite==2.1.1
```

All records, snapshots and resources are made up and labeled `EXAMPLE` or `FAKE`, using AWS documentation account IDs and documentation IP ranges. Fake access key IDs are deliberately the wrong length so no scanner mistakes them for real keys. No listener is started and no provider is contacted.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain what cloud audit logs and configuration history each record, and why you need both.
- Run posture checks against a baseline, with exceptions that have owners and expiry dates.
- Read CloudTrail and Azure Activity Log records, from samples and optionally from your own Azure subscription: who, from where, what, and whether it worked.
- Say plainly what a local emulator can and cannot show about cloud logging.

## Logging and configuration history

### The problem

During the migration test on December 8, Jordan Lee (`jlee`) notices that the research database's security group briefly allowed PostgreSQL from anywhere. By the time they look, the rule is gone. Was it real, when did it start and end, and who did it? Two different records answer those questions.

### Two records of the same change

A **cloud audit log** is the provider's record of API calls made against your account: who called which operation on which resource, when, from where, and whether it succeeded. AWS CloudTrail and the Azure Activity Log are the main examples. Because every console click and CLI command becomes an API call, the audit log covers the control plane from [Cloud networking and planes](23-02_cloud-networking.md) (Lesson 23.2). AWS documents that CloudTrail event history keeps the last 90 days of management events in each region, free and on by default. Microsoft documents that Azure keeps Activity Log events for 90 days, also without charge.

The defaults have limits that matter for a review. Event history covers management events only. Data events, such as reading an object in a bucket, are not in it; AWS records them only if you configure a trail or an event data store (a store in CloudTrail Lake that you query; closed to new customers since May 31, 2026) to capture them, and data events are charged per event. A trail can be multi-region, recording every enabled region, and an organization trail, created from the AWS Organizations management account or a delegated administrator account, covers every member account. AWS delivers the first copy of your ongoing management events through a trail without a CloudTrail charge, though storing the files in the bucket still costs money. Ninety days is shorter than many investigations, which is why both providers document routes to keep records longer: a CloudTrail trail delivering to a storage bucket, or an Azure diagnostic setting sending the Activity Log to storage or a Log Analytics workspace (Azure Monitor's queryable log store). [The collection pipeline](../14_Logging_SIEM_and_security_operations/14-02_log-pipeline.md) (Lesson 14.2)'s pipeline ideas apply: the log should land somewhere the people it watches cannot alter.

**Configuration history** is a dated record of what each resource's settings were over time. AWS Config is the AWS service for this. AWS documents that it records how resources were configured in the past so you can see how configurations change, and that recording needs setup: you choose resource types and a storage bucket. Each recorded state is a configuration item, and a resource's configuration history is the series of its configuration items. Config can also run rules that flag a resource as noncompliant when its settings break a condition you set. It is not something you get automatically like event history, and it is not free: AWS charges for each configuration item recorded and each rule evaluation.

The two answer different questions. The audit log says who did what and when. Configuration history says what the settings actually were at each point, including changes that happened without an obvious API call to look for. [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7) called the gap between intended and actual settings configuration drift; configuration history is how you see it in the cloud.

### Worked example: compare dated snapshots

`config/` holds three hourly snapshots of two resources from December 8. `confighist.py` compares each pair and prints what was added, removed or changed. Block 1 checks the venv for a later example and prints only the pinned versions.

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

If you have no venv yet, block 1 prints `No venv yet: run the install commands from Before you start in Lesson 23.3.` and stops inside its own subshell, so your terminal stays open. Every other block in this lesson still runs with the system `python3` except the emulator block (`emulator_trail.py`), which stops with `bash: ../venv/bin/python: No such file or directory`. Read that block's captured output instead; none of the Try it parts needs the venv.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folders ~/m23lab/logging and its config subfolder if they are not there yet, then work in ~/m23lab/logging
mkdir -p ~/m23lab/logging/config && cd ~/m23lab/logging
# Write the 15:00 configuration snapshot (example data)
cat > config/2026-12-08T15-00Z.json <<'EOF'
{"sg-db": {"ingress": [{"port": 5432, "source": "sg-web"}]}, "ns-research-example": {"block_public_access": true}}
EOF
# Write the 16:00 snapshot: sg-db now also allows 5432 from 0.0.0.0/0
cat > config/2026-12-08T16-00Z.json <<'EOF'
{"sg-db": {"ingress": [{"port": 5432, "source": "sg-web"}, {"port": 5432, "source": "0.0.0.0/0"}]}, "ns-research-example": {"block_public_access": true}}
EOF
# Write the 17:00 snapshot: back to the 15:00 settings
cat > config/2026-12-08T17-00Z.json <<'EOF'
{"sg-db": {"ingress": [{"port": 5432, "source": "sg-web"}]}, "ns-research-example": {"block_public_access": true}}
EOF
# Write confighist.py: compares the dated snapshots in order (or the two named ones) and prints what changed between each pair
cat > confighist.py <<'EOF'
"""Compare dated configuration snapshots (EXAMPLE data, hourly) and print what changed between each pair."""
import json, sys
from pathlib import Path
snaps = sorted(Path('config').glob('*.json'))
if len(sys.argv) == 3: snaps = [Path('config') / (n + '.json') for n in sys.argv[1:]]
def flat(d, pre=''):
    out = {}
    for k, v in d.items():
        if isinstance(v, dict): out.update(flat(v, pre + k + '.'))
        elif isinstance(v, list): out[pre + k] = sorted(json.dumps(x, sort_keys=True) for x in v)
        else: out[pre + k] = v
    return out
for a, b in zip(snaps, snaps[1:]):
    fa, fb = flat(json.loads(a.read_text())), flat(json.loads(b.read_text()))
    changes = []
    for key in sorted(set(fa) | set(fb)):
        va, vb = fa.get(key), fb.get(key)
        if isinstance(va, list) or isinstance(vb, list):
            for x in sorted(set(vb or []) - set(va or [])): changes.append('  + %s %s' % (key, x))
            for x in sorted(set(va or []) - set(vb or [])): changes.append('  - %s %s' % (key, x))
        elif va != vb: changes.append('  ~ %s: %s -> %s' % (key, va, vb))
    print('%s -> %s: %s' % (a.stem, b.stem, '%d change(s)' % len(changes) if changes else 'no change'))
    for c in changes: print(c)
EOF
# Compare every snapshot with the one before it
python3 confighist.py
)
```
```text
2026-12-08T15-00Z -> 2026-12-08T16-00Z: 1 change(s)
  + sg-db.ingress {"port": 5432, "source": "0.0.0.0/0"}
2026-12-08T16-00Z -> 2026-12-08T17-00Z: 1 change(s)
  - sg-db.ingress {"port": 5432, "source": "0.0.0.0/0"}
```

The rule from `0.0.0.0/0` appears between the 15:00 and 16:00 snapshots and is gone by 17:00. So it was real, and it existed at some point between 15:00 and 17:00. The snapshots cannot say who added it or exactly when. That is the audit log's job, covered later in this lesson. The sampling also has a weakness you will see in Try it: snapshots taken too far apart can miss a change entirely.

The hourly snapshots are a teaching shortcut. AWS Config's continuous recording creates a configuration item whenever a recorded resource changes, which would catch a rule like this one. Its daily recording, offered to cut cost, records only the most recent state once per 24-hour period, and only if it differs from the last one, so a change made and undone within that period can be missed in the same way.

How `confighist.py` works: `flat()` turns nested settings into keys such as `sg-db.ingress`, calling itself for each nested dictionary. A list, such as a group's rules, becomes a sorted list of JSON strings; `json.dumps(x, sort_keys=True)` writes each rule with its keys in a fixed order, so the same rule always gives the same string. `zip(snaps, snaps[1:])` pairs each snapshot with the next one. For a list setting, set subtraction finds entries added (`+`) or removed (`-`); for any other setting, `~` shows the old and new value.

### Check your understanding

1. A colleague thinks the audit log and configuration history answer the same questions. Explain what each answers that the other doesn't.
2. An investigator searches CloudTrail event history to find who read a file in a bucket. Explain why it won't show them.

## CSPM and posture

### The problem

A design review checks the configuration once. Two days later someone adds an SSH rule "just for today," and a bucket exception that was approved for a launch week is still in place a month later. Northstar needs the same checks to run every day against every resource, with a clear way to record the deviations it has agreed to.

### Posture as continuous checking

**Cloud security posture management (CSPM)** is the continuous checking of cloud resource configurations against a security baseline, reporting each deviation as a finding. Microsoft describes CSPM in Defender for Cloud as continuous assessment against security standards with recommendations, and documents a free foundational tier with a secure score and a paid tier with features such as attack path analysis. AWS Config rules, AWS Security Hub CSPM (the posture checks; since December 2025 the name AWS Security Hub covers a newer risk-analytics service that correlates findings from Security Hub CSPM, Amazon GuardDuty and Amazon Inspector) and many third-party tools do similar work. Many of these tools can check against the CIS Amazon Web Services Foundations Benchmark, a widely used published baseline for AWS accounts. CIS lists version 7.1.0 as current in November 2026, while Security Hub CSPM's CIS standard goes up to 5.0.0, so ask which version a tool checks. Module 27 covers benchmarks as part of a compliance program. Under the names, the pattern is simple: an inventory of resources, a set of rules, and a report.

Three design choices decide whether a CSPM program helps or just produces noise:

- The rules must come from the organization's own baseline, not only the tool's defaults. A rule nobody owns becomes a finding nobody fixes.
- Exceptions need an approver, a reason and an expiry. A permanent, unexplained exception is how "temporary" becomes forever. When an exception expires, the finding must come back.
- A single score is a summary, not a decision. Six of nine checks passing says nothing about whether the three failures include the one that exposes research data.

### Worked example: run a small rule set

`inventory.json` describes Northstar's planned resources on December 9. `exceptions.json` holds two approved deviations. `posture.py` runs five rules, each with an ID, and applies an exception only if it matches the rule, the resource and, for network rules, the port, and is still in force on the check date. An exception counts through its expiry day: the test `e['expires'] >= today` is true when the two dates are equal, so the first failing day is the day after. That text comparison works only because every date is written YYYY-MM-DD. Each rule function uses `yield` to hand back one result at a time, and `next((...), None)` returns the first matching exception, or `None` if none matches. NS-NET-1 checks only the IPv4 any-address `0.0.0.0/0`; a real rule also checks the IPv6 one, `::/0`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/logging
# Write inventory.json: an example posture inventory (security groups, buckets and more), made-up resources
cat > inventory.json <<'EOF'
{"_note": "EXAMPLE posture inventory for Northstar, December 9, 2026. Made-up resources.",
 "security_groups": {"sg-web": [{"port": 443, "source": "0.0.0.0/0"}],
                     "sg-db": [{"port": 5432, "source": "sg-web"}],
                     "sg-admin": [{"port": 22, "source": "0.0.0.0/0"}]},
 "buckets": {"ns-portal-example": {"block_public_access": false},
             "ns-research-example": {"block_public_access": true}},
 "databases": {"research-db": {"public": false, "encrypted": false}},
 "trails": {"org-trail": {"multi_region": true, "logging": true}},
 "root_mfa": true}
EOF
# Write exceptions.json: two approved exceptions, each with an approver and an expiry date
cat > exceptions.json <<'EOF'
[{"rule": "NS-NET-1", "resource": "sg-web", "port": 443, "reason": "public portal over HTTPS",
  "approved_by": "pwalsh", "expires": "2027-06-30"},
 {"rule": "NS-S3-1", "resource": "ns-portal-example", "reason": "public static site assets",
  "approved_by": "pwalsh", "expires": "2026-12-01"}]
EOF
# Write posture.py: a tiny CSPM-style rule set over the inventory; an exception suppresses a failure only until it expires
cat > posture.py <<'EOF'
"""A tiny CSPM-style rule set over an inventory file. Each rule returns (resource, ok, detail).
Exceptions need an approver and an expiry; an expired exception no longer suppresses a failure."""
import json, sys
inv = json.load(open('inventory.json'))
today = sys.argv[2] if len(sys.argv) > 2 else '2026-12-09'
exc = json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'exceptions.json'))
def net1():
    for sg, rules in inv['security_groups'].items():
        for r in rules:
            yield (sg, r['source'] != '0.0.0.0/0', 'port %d open to 0.0.0.0/0' % r['port'], r['port'])
def s31():
    for b, s in inv['buckets'].items(): yield (b, s['block_public_access'], 'Block Public Access off', None)
def db1():
    for d, s in inv['databases'].items():
        yield (d, not s['public'], 'publicly accessible', None)
        yield (d, s['encrypted'], 'storage not encrypted', None)
def log1():
    for t, s in inv['trails'].items(): yield (t, s['multi_region'] and s['logging'], 'trail not logging in all regions', None)
def iam1(): yield ('root', inv['root_mfa'], 'root user without MFA', None)
RULES = [('NS-NET-1', net1), ('NS-S3-1', s31), ('NS-DB-1', db1), ('NS-LOG-1', log1), ('NS-IAM-1', iam1)]
passed = total = 0
for rid, fn in RULES:
    for res, ok, detail, port in fn():
        total += 1
        status = 'PASS'
        if not ok:
            e = next((e for e in exc if e['rule'] == rid and e['resource'] == res and e.get('port') == port), None)
            if e and e['expires'] >= today: status = 'EXCEPTION (%s until %s)' % (e['approved_by'], e['expires'])
            elif e: status = 'FAIL %s (exception expired %s)' % (detail, e['expires'])
            else: status = 'FAIL ' + detail
        if not status.startswith('FAIL'): passed += 1
        print('%-9s %-20s %s' % (rid, res, status))
print('posture: %d of %d checks pass or are excepted on %s' % (passed, total, today))
EOF
# Run every rule with exceptions.json and today's date 2026-12-09 (the defaults)
python3 posture.py
)
```
```text
NS-NET-1  sg-web               EXCEPTION (pwalsh until 2027-06-30)
NS-NET-1  sg-db                PASS
NS-NET-1  sg-admin             FAIL port 22 open to 0.0.0.0/0
NS-S3-1   ns-portal-example    FAIL Block Public Access off (exception expired 2026-12-01)
NS-S3-1   ns-research-example  PASS
NS-DB-1   research-db          PASS
NS-DB-1   research-db          FAIL storage not encrypted
NS-LOG-1  org-trail            PASS
NS-IAM-1  root                 PASS
posture: 6 of 9 checks pass or are excepted on 2026-12-09
```

The HTTPS rule on `sg-web` shows as an exception, approved by Pat Walsh (`pwalsh`) until mid-2027: the portal is meant to be public. The SSH rule on `sg-admin` fails with no exception, so it needs a fix or a decision. The portal bucket's exception expired on December 1, so the failure is back, which is exactly what the expiry is for. The unencrypted database is still failing from [Cloud storage and databases](23-04_cloud-storage.md) (Lesson 23.4). The last line is the score. Report the three failures by name, not the 6 of 9.

### Check your understanding

3. A colleague expected the `ns-portal-example` exception to silence its failure. Explain why it didn't.
4. A colleague writes an exception naming only the security group. Explain why it should name the open port too.

## Reading CloudTrail and Azure Activity Log records from sample logs and a local AWS emulator

### The problem

The snapshots showed that the open database rule existed between 15:00 and 17:00. Jordan now needs the audit records: who added it, from which address, and whether anything else touched the research data in that window. They also want to know whether the local emulator from earlier lessons can produce those records for practice.

### What a CloudTrail record contains

CloudTrail delivers log files containing a `Records` array, one JSON object per API call. AWS's record-contents reference documents the fields a reviewer reads first:

- `eventTime` in UTC, `eventSource` (the service, such as `ec2.amazonaws.com`) and `eventName` (the API action).
- `userIdentity`, with `type` (for example `IAMUser`, `AssumedRole` or `Root`), the principal's `arn` and the `accountId`. For temporary credentials, `sessionContext` records whether MFA was used.
- `sourceIPAddress` and `userAgent`: where the call came from and with what client.
- `errorCode` and `errorMessage`, present only when the call failed, including authorization failures.
- `requestParameters`, what the caller asked for, and `readOnly`, which separates reads from changes.

### What an Activity Log record contains

Microsoft documents two shapes for Azure Activity Log events. The REST API and portal schema uses fields such as `caller`, `eventTimestamp` and `status`. When you export the log with a diagnostic setting to storage, records use the resource-log schema instead: `time`, `operationName`, `resultType`, `resultSignature`, `callerIpAddress` and an `identity` object holding the authorization action and the caller's claims. The same event has different field names depending on where you read it, so a parser has to know which shape it was given. The example uses the storage schema, one JSON object per line.

### Worked example: read the CloudTrail sample

`cloudtrail-sample.json` holds five records written in the documented format for December 8. `ct_read.py` prints one line per record, in time order: time, who, source IP, action, result and the request parameters. It sorts on `eventTime`, which works as text because every time has the same format. `who` is the part of the ARN after the fifth colon (for example `user/jdoe`), and `[11:19]` keeps the HH:MM:SS part of the time. `r.get('requestParameters') or {}` treats a missing field and a `null` one the same way. That matters: real records such as `ConsoleLogin` sign-in events carry `"requestParameters": null`, and a plain `.get(..., {})` would pass the `None` through and crash.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/logging
# Write cloudtrail-sample.json: made-up records in the documented CloudTrail record format
cat > cloudtrail-sample.json <<'EOF'
{"_note": "EXAMPLE records in the documented CloudTrail record format. Made up: no real account, key or event.",
 "Records": [
  {"eventVersion": "1.11", "eventTime": "2026-12-08T15:02:11Z", "eventSource": "ec2.amazonaws.com",
   "eventName": "CreateSecurityGroup", "awsRegion": "us-west-2", "sourceIPAddress": "198.51.100.10",
   "userAgent": "aws-cli/2.x", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/jdoe",
   "accountId": "111122223333", "accessKeyId": "AKIAFAKEEXAMPLE0001", "userName": "jdoe"},
   "requestParameters": {"groupName": "sg-db"}, "readOnly": false, "eventType": "AwsApiCall",
   "managementEvent": true, "eventCategory": "Management", "eventID": "EXAMPLE-0001", "recipientAccountId": "111122223333"},
  {"eventVersion": "1.11", "eventTime": "2026-12-08T15:03:40Z", "eventSource": "ec2.amazonaws.com",
   "eventName": "AuthorizeSecurityGroupIngress", "awsRegion": "us-west-2", "sourceIPAddress": "198.51.100.10",
   "userAgent": "aws-cli/2.x", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/jdoe",
   "accountId": "111122223333", "accessKeyId": "AKIAFAKEEXAMPLE0001", "userName": "jdoe"},
   "requestParameters": {"groupId": "sg-db", "fromPort": 5432, "cidrIp": "0.0.0.0/0"}, "readOnly": false,
   "eventType": "AwsApiCall", "managementEvent": true, "eventCategory": "Management", "eventID": "EXAMPLE-0002",
   "recipientAccountId": "111122223333"},
  {"eventVersion": "1.11", "eventTime": "2026-12-08T15:10:05Z", "eventSource": "ec2.amazonaws.com",
   "eventName": "DescribeSecurityGroups", "awsRegion": "us-west-2", "sourceIPAddress": "198.51.100.20",
   "userAgent": "console.amazonaws.com", "userIdentity": {"type": "AssumedRole",
   "arn": "arn:aws:sts::111122223333:assumed-role/ReviewerRole/jlee", "accountId": "111122223333"},
   "readOnly": true, "eventType": "AwsApiCall", "managementEvent": true, "eventCategory": "Management",
   "eventID": "EXAMPLE-0003", "recipientAccountId": "111122223333"},
  {"eventVersion": "1.11", "eventTime": "2026-12-08T15:20:31Z", "eventSource": "s3.amazonaws.com",
   "eventName": "DeletePublicAccessBlock", "awsRegion": "us-west-2", "sourceIPAddress": "192.0.2.44",
   "userAgent": "Boto3/1.x", "userIdentity": {"type": "AssumedRole",
   "arn": "arn:aws:sts::123456789012:assumed-role/deployer-temp/vendor-ci", "accountId": "123456789012"},
   "requestParameters": {"bucketName": "ns-research-example"}, "errorCode": "AccessDenied",
   "errorMessage": "User is not authorized to perform: s3:PutBucketPublicAccessBlock", "readOnly": false,
   "eventType": "AwsApiCall", "managementEvent": true, "eventCategory": "Management", "eventID": "EXAMPLE-0004",
   "recipientAccountId": "123456789012"},
  {"eventVersion": "1.11", "eventTime": "2026-12-08T16:40:12Z", "eventSource": "ec2.amazonaws.com",
   "eventName": "RevokeSecurityGroupIngress", "awsRegion": "us-west-2", "sourceIPAddress": "198.51.100.10",
   "userAgent": "aws-cli/2.x", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/jdoe",
   "accountId": "111122223333", "accessKeyId": "AKIAFAKEEXAMPLE0001", "userName": "jdoe"},
   "requestParameters": {"groupId": "sg-db", "fromPort": 5432, "cidrIp": "0.0.0.0/0"}, "readOnly": false,
   "eventType": "AwsApiCall", "managementEvent": true, "eventCategory": "Management", "eventID": "EXAMPLE-0005",
   "recipientAccountId": "111122223333"}]}
EOF
# Write ct_read.py: prints when, who, from where, what and the result for each record (--errors or --writes filters them)
cat > ct_read.py <<'EOF'
"""Read CloudTrail records from a log file with a top-level Records array: when, who, from where, what, result.
Optional filter: --errors (failed calls only) or --writes (readOnly false only)."""
import json, sys
recs = json.load(open(sys.argv[1]))['Records']
mode = sys.argv[2] if len(sys.argv) > 2 else ''
for r in sorted(recs, key=lambda r: r['eventTime']):
    if mode == '--errors' and 'errorCode' not in r: continue
    if mode == '--writes' and r.get('readOnly', True): continue
    who = r['userIdentity'].get('arn', r['userIdentity']['type']).split(':', 5)[-1]
    params = ' '.join('%s=%s' % kv for kv in sorted((r.get('requestParameters') or {}).items()))
    print(('%s %-38s %-14s %-30s %-13s %s' % (r['eventTime'][11:19], who, r['sourceIPAddress'], r['eventName'],
          r.get('errorCode', 'OK'), params)).rstrip())
EOF
# Read every record in the sample
python3 ct_read.py cloudtrail-sample.json
)
```
```text
15:02:11 user/jdoe                              198.51.100.10  CreateSecurityGroup            OK            groupName=sg-db
15:03:40 user/jdoe                              198.51.100.10  AuthorizeSecurityGroupIngress  OK            cidrIp=0.0.0.0/0 fromPort=5432 groupId=sg-db
15:10:05 assumed-role/ReviewerRole/jlee         198.51.100.20  DescribeSecurityGroups         OK
15:20:31 assumed-role/deployer-temp/vendor-ci   192.0.2.44     DeletePublicAccessBlock        AccessDenied  bucketName=ns-research-example
16:40:12 user/jdoe                              198.51.100.10  RevokeSecurityGroupIngress     OK            cidrIp=0.0.0.0/0 fromPort=5432 groupId=sg-db
```

The window now has names. At 15:03:40, `user/jdoe` called `AuthorizeSecurityGroupIngress` for port 5432 from `0.0.0.0/0`, from 198.51.100.10 with the AWS CLI, and at 16:40:12 the same user revoked it. Jordan's 15:10 call was a read. In between, at 15:20:31, the vendor's `deployer-temp` role, in the research account (123456789012, a second account whose events reach the same trail), tried to delete the research bucket's public access block and was denied. deployer-temp's own policy from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3) would have allowed this call; the denial came from a guardrail outside the role, such as a service control policy or a deny in the bucket policy, which is one more reason to review every layer. That failed attempt is worth more attention than the successful changes: nobody asked the vendor to touch that bucket. The `userIdentity.type` difference matters too: Joe Doe (`jdoe`) used a long-term IAM user key, which is the kind of credential [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3) showed MFA conditions can miss.

The picture reads the sample's 15:03:40 record field by field.

![One CloudTrail record from the lesson's sample, the AuthorizeSecurityGroupIngress call, read field by field. When: eventTime 2026-12-08T15:03:40Z. Who: userIdentity type IAMUser, arn arn:aws:iam::111122223333:user/jdoe, a long-term key. From where: sourceIPAddress 198.51.100.10 and userAgent aws-cli/2.x. What: eventSource ec2.amazonaws.com and eventName AuthorizeSecurityGroupIngress, with requestParameters groupId sg-db, fromPort 5432 and cidrIp 0.0.0.0/0; readOnly false. Result: no errorCode field, so the call succeeded; errorCode and errorMessage appear only when a call fails. The Azure Activity Log export carries the same answers under other names: time, identity claims, callerIpAddress, operationName and resultSignature](assets/23-05-fields.svg)

### Worked example: read the Activity Log sample

`activity-sample.jsonl` holds two Azure records in the storage schema for the same afternoon. `al_read.py` prints the same kind of line, but it does not sort: it prints records in file order, which in this sample is already time order. Sort a real export by `time` before you build a timeline from it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/logging
# Write activity-sample.jsonl: two made-up Azure Activity Log records, one JSON object per line
cat > activity-sample.jsonl <<'EOF'
{"time": "2026-12-08T15:05:02Z", "resourceId": "/SUBSCRIPTIONS/00000000-FAKE-0000-0000-000000000001/RESOURCEGROUPS/RESEARCH/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/NSG-DB", "operationName": "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE", "category": "Administrative", "resultType": "Success", "resultSignature": "Succeeded.Created", "callerIpAddress": "198.51.100.10", "correlationId": "EXAMPLE-c1", "identity": {"claims": {"upn": "jdoe@northstar.example"}, "authorization": {"action": "Microsoft.Network/networkSecurityGroups/securityRules/write"}}}
{"time": "2026-12-08T15:22:40Z", "resourceId": "/SUBSCRIPTIONS/00000000-FAKE-0000-0000-000000000001/RESOURCEGROUPS/RESEARCH/PROVIDERS/MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/EXAMPLE-RA1", "operationName": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "category": "Administrative", "resultType": "Success", "resultSignature": "Succeeded.Created", "callerIpAddress": "192.0.2.44", "correlationId": "EXAMPLE-c2", "identity": {"claims": {"appid": "vendor-svc-EXAMPLE"}, "authorization": {"action": "Microsoft.Authorization/roleAssignments/write"}}}
EOF
# Write al_read.py: prints the key fields of each Activity Log record
cat > al_read.py <<'EOF'
"""Read Azure Activity Log records in the resource-log (storage account) schema, one JSON object per line."""
import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    claims = r['identity']['claims']
    who = claims.get('upn') or 'app:' + claims.get('appid', '?')
    print('%s %-24s %-14s %-58s %s' % (r['time'][11:19], who, r['callerIpAddress'], r['operationName'].lower(),
          r['resultSignature']))
EOF
# Read the two records
python3 al_read.py activity-sample.jsonl
)
```
```text
15:05:02 jdoe@northstar.example   198.51.100.10  microsoft.network/networksecuritygroups/securityrules/write Succeeded.Created
15:22:40 app:vendor-svc-EXAMPLE   192.0.2.44     microsoft.authorization/roleassignments/write              Succeeded.Created
```

Joe wrote an NSG rule at 15:05. Then the vendor's service principal (the identity an application signs in with in Microsoft Entra ID), identified by an application ID rather than a user name, created a role assignment in the research resource group at 15:22, which succeeded. That is the inherited Owner role from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3) being used. The audit log turns a policy finding into an incident question for Pat: what role assignment did the vendor create, and why?

Notice what this log cannot show. In [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3)'s model, a deny assignment stops `vendor-svc` from deleting the research storage account. If the vendor had tried, the Activity Log would hold nothing for that attempt. Azure Resource Manager checks deny assignments while it decides whether to allow a request, and Microsoft says the Activity Log is not an authentication or authorization audit log: a request that Azure Resource Manager rejects at that stage, before the operation starts, creates no entry, so it is not in the log, does not trigger Activity Log alerts and does not reach a diagnostic setting. CloudTrail differs here: the vendor's refused `DeletePublicAccessBlock` above is in the trail, with `errorCode` `AccessDenied`. On Azure, an Activity Log that shows no refused attempts is not evidence that nobody tried.

### Worked example: what the emulator can show

`emulator_trail.py` uses moto to create a trail, start it, create a security group and add the same open rule, then asks for CloudTrail events and checks the trail's log bucket.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/logging
# Write emulator_trail.py: makes the same kinds of API calls against moto's local emulator and asks it for CloudTrail events
cat > emulator_trail.py <<'EOF'
"""Make the same kinds of API calls against moto's local emulator and ask it for CloudTrail events."""
import boto3
from moto import mock_aws
K = dict(region_name='us-west-2', aws_access_key_id='FAKE-ADMIN', aws_secret_access_key='FAKE-ADMIN')
with mock_aws():
    s3, ct, ec2 = boto3.client('s3', **K), boto3.client('cloudtrail', **K), boto3.client('ec2', **K)
    s3.create_bucket(Bucket='ns-trail-logs-example', CreateBucketConfiguration={'LocationConstraint': 'us-west-2'})
    ct.create_trail(Name='org-trail', S3BucketName='ns-trail-logs-example', IsMultiRegionTrail=True)
    ct.start_logging(Name='org-trail')
    print('trail logging:', ct.get_trail_status(Name='org-trail')['IsLogging'])
    sg = ec2.create_security_group(GroupName='sg-db', Description='EXAMPLE')['GroupId']
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{'IpProtocol': 'tcp', 'FromPort': 5432,
        'ToPort': 5432, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}])
    print('ingress rule created in the emulator: 5432 from 0.0.0.0/0')
    try:
        print(ct.lookup_events(MaxResults=5)['Events'])
    except NotImplementedError as e:
        print('lookup_events:', type(e).__name__, '-', str(e).split('.')[0])
    keys = s3.list_objects_v2(Bucket='ns-trail-logs-example').get('KeyCount', 0)
    print('log files delivered to the trail bucket:', keys)
EOF
# Run it with the venv's Python, where moto and boto3 are installed
../venv/bin/python emulator_trail.py
)
```
```text
trail logging: True
ingress rule created in the emulator: 5432 from 0.0.0.0/0
lookup_events: NotImplementedError - The lookup_events action has not been implemented
log files delivered to the trail bucket: 0
```

moto 5.2.5 accepts and reports the trail's configuration, and it performs the security group change. It does not record any events: `lookup_events` is not implemented, and no log files reach the bucket. That is why every record in this lesson is a sample written by hand in the documented format, not output from an emulator. The emulator is still useful for practicing the configuration calls a reviewer checks, such as whether a trail is multi-region and logging. Real CloudTrail records come only from a real account.

### Where real CloudTrail records come from (reading only)

You do not need an AWS account for this course, and nothing here asks you to open one. AWS documents that CloudTrail event history is on by default, free, and holds 90 days of management events. In the CloudTrail console, Event history lists those events and filters them by fields such as event name, so an analyst can look up every `CreateBucket` or `ConsoleLogin` in the last 90 days and open one to see its JSON record, with the same fields as the list above. Anything older than 90 days, or any data event, exists only if someone created a trail beforehand, which is why the reviewer's first question in this lesson is whether a multi-region trail is logging. The hands-on practice stays on the hand-written samples and `ct_read.py`; the course's free real-cloud practice runs in Azure: Try it Part 8.

### Check your understanding

5. Explain to Jordan which record in the CloudTrail sample should worry them most, and why.
6. A colleague sees the emulator report the trail as logging but finds no log files. Explain why.
7. What field tells you a CloudTrail call failed, and when is it present?

## Common mistakes

**Assuming the default log covers data access.** Event history is management events only; reading objects needs data events, configured separately.

**Keeping logs only as long as the default.** Ninety days is short for an investigation; send logs to storage that the people being watched cannot change.

**Skipping configuration history.** The audit log says who acted; the configuration record says what the settings actually were.

**Approving exceptions with no expiry.** A temporary deviation without an end date becomes permanent.

**Treating emulator output as real evidence.** Records come only from the provider; an emulator's silence proves nothing about a real account.

## Try it

This exercise takes about 40 minutes, plus about 30 for the optional Part 8. Work in `~/m23lab/logging`, the folder the worked examples filled. Parts 1, 2, 4 and 5 use `cloudtrail-sample.json`, `ct_read.py`, `inventory.json`, `exceptions.json` and `posture.py`; Part 3 uses `config/` and `confighist.py`; Part 7 uses `cloudtrail-sample.json` and `~/sigma-venv` (Before you start). If any of them is missing, rerun the worked examples' blocks in order (the snapshot block, the posture block and the CloudTrail block); each rewrites its own files, so rerunning is safe. No part needs the [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3) venv or sudo. Only Part 8 needs the network: it runs in Azure Cloud Shell in your browser, not in WSL, and needs none of these files.

**Part 1: List the failed calls**

Purpose: failed calls are a short list that often holds the most interesting attempts.

Do: run `ct_read.py` with its `--errors` filter.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/logging
# Show only the failed calls
python3 ct_read.py cloudtrail-sample.json --errors
)
```
```text
15:20:31 assumed-role/deployer-temp/vendor-ci   192.0.2.44     DeletePublicAccessBlock        AccessDenied  bucketName=ns-research-example
```

Expected: one line, the vendor role's denied `DeletePublicAccessBlock`.

If it differs: if you see all five records, check that `--errors` comes after the file name. If you see `FileNotFoundError`, you are not in `~/m23lab/logging` or skipped the CloudTrail worked example; rerun it.

**Part 2: Let an exception expire**

Purpose: see an expired exception bring its finding back.

Do: run the posture check as of July 1, 2027, and keep only the `sg-web` line and the score. What changed, and what should happen next?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/logging
# Run the rules as if today were 2027-07-01 and keep only the sg-web and posture summary lines
python3 posture.py exceptions.json 2027-07-01 | grep -E 'sg-web|posture:'
)
```
```text
NS-NET-1  sg-web               FAIL port 443 open to 0.0.0.0/0 (exception expired 2027-06-30)
posture: 5 of 9 checks pass or are excepted on 2027-07-01
```

Expected: `sg-web` now fails with `(exception expired 2027-06-30)`, and the score drops from 6 of 9 to 5 of 9.

If it differs: if `sg-web` still shows an exception, check the date; it must be the second argument, after the exceptions file. If nothing prints, `grep` found no match: run `python3 posture.py exceptions.json 2027-07-01` without the filter and read the whole list.

**Part 3: Space the snapshots further apart**

Purpose: see what sampling too rarely does to configuration history.

Do: compare only the 15:00 and 17:00 snapshots, skipping 16:00. What does the result show about snapshot frequency?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/logging
# Compare only the 15:00 and 17:00 snapshots, skipping 16:00
python3 confighist.py 2026-12-08T15-00Z 2026-12-08T17-00Z
)
```
```text
2026-12-08T15-00Z -> 2026-12-08T17-00Z: no change
```

Expected: `no change`, although the 16:00 snapshot held the open rule.

If it differs: a `FileNotFoundError` means a snapshot name is mistyped. The names are the file names in `config/` without `.json`; `ls config` lists them.

**Part 4: Test the expiry day itself**

Purpose: find out whether an exception still counts on the day it expires, the edge case Part 2 stepped over.

Do: run the check on June 30, 2027, the `sg-web` exception's expiry date.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/logging
# Run the rules as if today were 2027-06-30 and keep only the sg-web and posture summary lines
python3 posture.py exceptions.json 2027-06-30 | grep -E 'sg-web|posture:'
)
```
```text
NS-NET-1  sg-web               EXCEPTION (pwalsh until 2027-06-30)
posture: 6 of 9 checks pass or are excepted on 2027-06-30
```

Expected: two lines. Compare the `sg-web` line and the score with Part 2's July 1 run, and explain the difference from the line in `posture.py` that compares `e['expires']` with `today`.

If it differs: if nothing prints, the `grep` pattern is mistyped; rerun without `| grep ...` and read the whole list.

**Part 5: Decide on the renewal**

Purpose: practice the reviewer's decision: renew an expired exception on purpose, on a labeled copy, rather than silence the check.

Do: suppose Pat confirms on July 1, 2027 that the portal must stay public over HTTPS. The block below runs a short Python program fed from a heredoc (`python3 -` reads the program from standard input). It writes `exceptions-renewed.json`, a copy of `exceptions.json` with the `sg-web` exception renewed to December 31, 2027 and a new reason, then reruns the July 1 check with the copy. The original `exceptions.json` is not changed.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/logging
# Write exceptions-renewed.json: the sg-web exception renewed to expire 2027-12-31
python3 - <<'EOF'
import json
exc = json.load(open('exceptions.json'))
for e in exc:
    if e['rule'] == 'NS-NET-1' and e['resource'] == 'sg-web':
        e['expires'] = '2027-12-31'
        e['reason'] = 'public portal over HTTPS, renewed by pwalsh on 2027-07-01'
with open('exceptions-renewed.json', 'w') as f:
    json.dump(exc, f, indent=1)
print('wrote exceptions-renewed.json')
EOF
# Run the rules on 2027-07-01 with the renewed exceptions and keep the sg-web and posture lines
python3 posture.py exceptions-renewed.json 2027-07-01 | grep -E 'sg-web|posture:'
)
```
```text
wrote exceptions-renewed.json
NS-NET-1  sg-web               EXCEPTION (pwalsh until 2027-12-31)
posture: 6 of 9 checks pass or are excepted on 2027-07-01
```

Expected: `wrote exceptions-renewed.json`, then the `sg-web` line and the score. Compare both with Part 2.

If it differs: if `sg-web` still fails, check that the block printed `wrote exceptions-renewed.json` and that the last command names the copy, not `exceptions.json`. Rerunning the block is safe: it rebuilds the copy from the original each time. To undo, delete the copy with `rm exceptions-renewed.json`.

**Part 6: Write the finding and the gap**

Purpose: practice the reviewer's writing, which is what Pat and Jordan will act on.

Do: in a text editor, write three short items in your own words, using only the outputs in this lesson as evidence:

- A finding for `sg-admin`: the rule ID, the evidence line from `posture.py`, the risk in one sentence, and the fix (remove the rule or narrow it to a named admin range), or an exception request naming an owner, a reason and an expiry.
- A renewal note for the `sg-web` exception that Pat could sign: owner, reason, new expiry, and what you will check before it expires.
- One report sentence about whether `vendor-ci` read objects in `ns-research-example` on December 8. The CloudTrail sample holds management events only.

Expected: three items of two to four sentences each. The third says reads were not logged, not that they did not happen.

If it differs: if your finding has no evidence line or no fix, add them. If your third item says the vendor read nothing, reread what the first concept says about data events.

**Part 7: Write and test a Sigma rule for the open database rule**

Purpose: turn the CloudTrail finding into a detection rule, and test it against records that must alert and records that must not.

Do: the snapshots and the audit log found the open database rule after the fact. A rule over CloudTrail would raise it when it happens. The block writes that rule in Sigma and tests it the way [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4) did: sigma-cli's SQLite backend converts the rule into a query, and `sigmasql.py` loads the sample records into a table in memory, runs the query and grades each record. Three things are new here:

- The log source. `product: aws` with `service: cloudtrail` is what the public SigmaHQ rule repository uses for CloudTrail rules, and its rules name nested fields with dots, as `requestParameters.cidrIp` does here.
- Nested fields. A CloudTrail record is nested JSON and a SQL table is flat. This `sigmasql.py` is [Writing rules: Sigma and YARA](../15_Detection_engineering/15-04_sigma-and-yara.md) (Lesson 15.4)'s loader with two changes, both stated in its docstring. It flattens each record, so the value at `requestParameters` then `cidrIp` goes into a column named `requestParameters.cidrIp`, and it prints the columns you name on the command line. The backend does not flatten anything: it only writes the dotted name into the query, inside backquotes. In a real SIEM the log pipeline does this job, and the field names it produces decide whether a rule can match.
- The samples. A short Python program splits `cloudtrail-sample.json` into `ct-pos.jsonl`, the one record that must alert (EXAMPLE-0002, the rule opened to `0.0.0.0/0`), and `ct-neg.jsonl`, the other four, which must not.

Version 1 looks for an EC2 call that names `0.0.0.0/0`. Before you read the output, predict which of the four negative records it gets wrong. Version 2 adds one line. Then write a note of three or four sentences for Jordan: whether version 2 is ready for a real trail, the evidence, and what this test does not prove.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Put ~/sigma-venv's bin folder first in PATH, so sigma means that venv's sigma-cli
export PATH="$HOME/sigma-venv/bin:$PATH"
# Work in the lab folder
cd ~/m23lab/logging
# Write sigmasql.py: loads flattened JSON records into SQLite and runs a converted Sigma rule against the positive and negative samples
cat > sigmasql.py <<'EOF'
#!/usr/bin/env python3
"""Run a Sigma rule converted by sigma-cli's SQLite backend against positive and negative samples.
The loader from Lesson 15.4 with two changes: a nested JSON object becomes dotted column names
({"user": {"username": "x"}} is stored in a column named user.username; a list is kept as its JSON
text), and the columns to print are named on the command line.
Usage: sigmasql.py RULE.sql positives.jsonl negatives.jsonl COLUMN [COLUMN ...]"""
import json, sqlite3, sys

def flat(obj, prefix=''):
    out = {}
    for k, v in obj.items():
        if isinstance(v, dict): out.update(flat(v, prefix + k + '.'))
        elif isinstance(v, list): out[prefix + k] = json.dumps(v)
        else: out[prefix + k] = v
    return out

lines = [l for l in open(sys.argv[1]) if l.startswith('SELECT')]   # one converted rule per file
if len(lines) != 1:
    sys.exit('expected one SELECT line in %s, found %d' % (sys.argv[1], len(lines)))
query = lines[0].strip().rstrip(';')
events = []
for path, want in ((sys.argv[2], True), (sys.argv[3], False)):
    events += [(flat(json.loads(line)), want) for line in open(path) if line.strip()]
fields = sorted({k for e, _ in events for k in e})
db = sqlite3.connect(':memory:')
db.execute('CREATE TABLE logs (row_id INTEGER, %s)' % ', '.join('"%s"' % f for f in fields))
for i, (e, _) in enumerate(events):
    db.execute('INSERT INTO logs VALUES (?, %s)' % ', '.join('?' * len(fields)), [i] + [e.get(f) for f in fields])
hits = {row[0] for row in db.execute('SELECT row_id FROM (%s)' % query)}
failed = 0
for i, (e, want) in enumerate(events):
    ok = (i in hits) == want
    failed += not ok
    print('  %s  %-8s %s' % ('PASS' if ok else 'FAIL', 'positive' if want else 'negative',
          '  '.join(str(e.get(c, '-')) for c in sys.argv[4:])))
print('%d failed' % failed)
sys.exit(1 if failed else 0)
EOF
# Split the CloudTrail sample: EXAMPLE-0002 into ct-pos.jsonl (must alert), the other four into ct-neg.jsonl (must not)
python3 - <<'EOF'
import json
recs = json.load(open('cloudtrail-sample.json'))['Records']
with open('ct-pos.jsonl', 'w') as pos, open('ct-neg.jsonl', 'w') as neg:
    for r in recs:
        (pos if r['eventID'] == 'EXAMPLE-0002' else neg).write(json.dumps(r) + '\n')
EOF
# Write version 1 of the Sigma rule: an EC2 call whose parameters name 0.0.0.0/0
cat > sg-open-v1.yml <<'EOF'
title: Security group rule names any address
id: 4d8a1c52-7b0e-4f6a-9c3d-2e5f8a1b6c01
status: experimental
description: EXAMPLE lab rule for made-up records. An EC2 API call whose parameters name 0.0.0.0/0.
author: Northstar lab
date: 2026-12-09
logsource:
    product: aws
    service: cloudtrail
detection:
    selection:
        eventSource: 'ec2.amazonaws.com'
        requestParameters.cidrIp: '0.0.0.0/0'
    condition: selection
falsepositives:
    - A service that is meant to be public and has a recorded exception
level: medium
EOF
# Write version 2: a security group ingress rule added for 0.0.0.0/0
cat > sg-open-v2.yml <<'EOF'
title: Security group rule opened to any address
id: 4d8a1c52-7b0e-4f6a-9c3d-2e5f8a1b6c01
status: experimental
description: EXAMPLE lab rule for made-up records. A security group ingress rule added for 0.0.0.0/0.
author: Northstar lab
date: 2026-12-09
modified: 2026-12-09
logsource:
    product: aws
    service: cloudtrail
detection:
    selection:
        eventSource: 'ec2.amazonaws.com'
        eventName: 'AuthorizeSecurityGroupIngress'
        requestParameters.cidrIp: '0.0.0.0/0'
    condition: selection
falsepositives:
    - A service that is meant to be public and has a recorded exception
level: medium
EOF
# For each version of the rule
for r in sg-open-v1 sg-open-v2; do
  # Convert it to an SQL query with sigma-cli's SQLite backend (-t = target) and save it
  sigma convert -t sqlite $r.yml > $r.sql
  # Show the query
  cat $r.sql
  # Run it against both samples, printing four columns; if sigmasql.py fails, print its exit status
  python3 sigmasql.py $r.sql ct-pos.jsonl ct-neg.jsonl eventTime eventName requestParameters.cidrIp || echo "sigmasql.py exit status $?"
done
)
```
```text
Parsing Sigma rules
SELECT * FROM logs WHERE eventSource='ec2.amazonaws.com' AND `requestParameters.cidrIp`='0.0.0.0/0'
  PASS  positive 2026-12-08T15:03:40Z  AuthorizeSecurityGroupIngress  0.0.0.0/0
  PASS  negative 2026-12-08T15:02:11Z  CreateSecurityGroup  -
  PASS  negative 2026-12-08T15:10:05Z  DescribeSecurityGroups  -
  PASS  negative 2026-12-08T15:20:31Z  DeletePublicAccessBlock  -
  FAIL  negative 2026-12-08T16:40:12Z  RevokeSecurityGroupIngress  0.0.0.0/0
1 failed
sigmasql.py exit status 1
Parsing Sigma rules
SELECT * FROM logs WHERE eventSource='ec2.amazonaws.com' AND eventName='AuthorizeSecurityGroupIngress' AND `requestParameters.cidrIp`='0.0.0.0/0'
  PASS  positive 2026-12-08T15:03:40Z  AuthorizeSecurityGroupIngress  0.0.0.0/0
  PASS  negative 2026-12-08T15:02:11Z  CreateSecurityGroup  -
  PASS  negative 2026-12-08T15:10:05Z  DescribeSecurityGroups  -
  PASS  negative 2026-12-08T15:20:31Z  DeletePublicAccessBlock  -
  PASS  negative 2026-12-08T16:40:12Z  RevokeSecurityGroupIngress  0.0.0.0/0
0 failed
```

Expected: for each version, `Parsing Sigma rules`, the converted query and five graded records. Version 1 ends with `1 failed` and `sigmasql.py exit status 1`; version 2 ends with `0 failed`. Compare the failing line with your prediction, and compare the two queries: the only difference is the test on `eventName`.

If it differs: `Command 'sigma' not found` (Ubuntu's message in an interactive terminal, which may offer a package named sigma-align, an unrelated program: do not install it) or `sigma: command not found` means `~/sigma-venv` is missing: build it (Before you start) or read the captured output. `no such column` means the rule names a field that no sample record has; check its spelling. `expected one SELECT line` means the conversion failed; read the error printed above it. Rerunning the block is safe: it rewrites its own files. To undo, delete `sigmasql.py` and the files starting with `sg-open-v` and `ct-`.

**Part 8: Find your own change in the Azure Activity Log (optional, in the cloud)**

Purpose: Everything above used records written by hand. Here you make the same kind of change in a real Azure subscription, open a database port to the internet and close it again, then read what the Activity Log kept: who, from where, what, the result, and the rule itself. You also see what a refused request leaves behind.

**Before you do it:** this part is optional and needs an Azure for Students subscription; the PC & lab setup page "Azure for Students" lists who can get one and its limits (no credit card, $100 of credit for 12 months, full-time students at an accredited, degree-granting school, 18 or older). Without one, read the outputs below and in Check your answers. The part creates only an empty resource group and a network security group (NSG) that nothing is attached to. Azure's public retail price list (prices.azure.com) had no meter for network security groups on December 14, 2026; still, check your credit in the portal afterward. Step 4 deletes everything. Part 8 ran on December 14, 2026 in Azure Cloud Shell (Bash, Azure CLI 2.91.0).

Do:

1. Sign in at https://portal.azure.com with your school account (the course's run used a personal account, so its output shows a Gmail address), click the Cloud Shell icon (`>_`) in the top bar, choose **Bash**, then **No storage account required**, pick the **Azure for Students** subscription and **Apply**. That is an ephemeral session: no storage account to pay for, and its files are deleted when the session ends. Every **Linux** block in this part runs in that Cloud Shell window.

2. Make the resource group and the NSG, open TCP 5432 to any IPv4 address, try a rule Azure refuses, then delete the open rule. The first command lists the regions your subscription may use; on the course's subscription a policy allowed five. If `westus2` isn't in your list, use one that is for `LOC`. If Azure says a resource provider "is not registered. We are registering for you.", wait: the first network command in a new subscription can take two minutes while it registers.

**Linux** (Azure Cloud Shell, Bash)

```bash
# List the regions your subscription may use (Azure for Students subscriptions carry an allowed-regions policy)
az policy assignment list --query "[].parameters.listOfAllowedLocations.value" -o tsv
# Note the start time (UTC), name the lab resource group and pick a region from that list
START=$(date -u '+%Y-%m-%d %H:%M:%S'); RG=rg-ns-m23; LOC=westus2
# Make the empty resource group, tagged so you can find it later
az group create -n $RG -l $LOC --tags lab=northstar-m23 --query properties.provisioningState -o tsv
# Make a network security group (NSG) in it; nothing is attached to it
az network nsg create -g $RG -n nsg-db --query NewNSG.provisioningState -o tsv
# The mistake: allow TCP 5432 (PostgreSQL) from any IPv4 address
az network nsg rule create -g $RG --nsg-name nsg-db -n open-postgres --priority 100 --protocol Tcp --destination-port-ranges 5432 --source-address-prefixes 0.0.0.0/0 --query provisioningState -o tsv
# A request Azure refuses: priority 50 is below the allowed range
az network nsg rule create -g $RG --nsg-name nsg-db -n bad-priority --priority 50 --protocol Tcp --destination-port-ranges 22 --source-address-prefixes 0.0.0.0/0 -o none
# The fix: delete the open rule
az network nsg rule delete -g $RG --nsg-name nsg-db -n open-postgres
# Print the time (UTC) so you know when to look
date -u +%H:%M:%S
```
```text
northcentralus	francecentral	norwayeast	westus2	swedencentral
Succeeded
Succeeded
Succeeded
(SecurityRuleInvalidPriority) Security rule has invalid Priority. Value provided: 50 Allowed range 100-4096.
Code: SecurityRuleInvalidPriority
Message: Security rule has invalid Priority. Value provided: 50 Allowed range 100-4096.
05:35:18
```

3. Wait five minutes, then read the log. Microsoft says Activity Log events are usually available within 3 to 20 minutes; in the course's run every event was there after four. If the timeline has fewer lines than below, wait and run the block again.

**Linux** (Azure Cloud Shell, Bash)

```bash
# Save the resource group's Activity Log since START as JSON (if the shell restarted, use --offset 1h instead of --start-time)
az monitor activity-log list -g rg-ns-m23 --start-time "$START" -o json > al.json
# How many events came back
jq length al.json
# One line per security rule event, oldest first: time, operation, phase, status, substatus, caller's address
jq -r 'def d: if . == null or . == "" then "-" else . end; sort_by(.eventTimestamp)[] | select(.operationName.value | test("securityRules")) | [.eventTimestamp[11:19], (.operationName.value | split("/") | .[-2:] | join("/")), .eventName.value, .status.value, (.subStatus.value | d), (.httpRequest.clientIpAddress | d)] | @tsv' al.json | column -t
# Who made the calls (your sign-in name; the part before @ is replaced here)
jq -r '[.[].caller // empty] | unique[] | sub("^[^@]+"; "YOU")' al.json
# What the open rule's request asked for: the request body the BeginRequest event keeps
jq -r '.[] | select(.eventName.value == "BeginRequest" and (.resourceId | endswith("open-postgres"))) | .properties.requestbody // empty' al.json
# Why the refused request failed
jq -r '.[] | select(.subStatus.value == "BadRequest") | .properties.statusMessage' al.json
```
```text keep-open
13
05:35:11  securityRules/write   BeginRequest  Started    -           9.234.210.170
05:35:11  securityRules/write   EndRequest    Accepted   Created     9.234.210.170
05:35:11  securityRules/write   EndRequest    Succeeded  -           -
05:35:14  securityRules/write   BeginRequest  Started    -           9.234.210.170
05:35:14  securityRules/write   EndRequest    Failed     BadRequest  9.234.210.170
05:35:17  securityRules/delete  BeginRequest  Started    -           9.234.210.170
05:35:17  securityRules/delete  EndRequest    Accepted   Accepted    9.234.210.170
05:35:17  securityRules/delete  EndRequest    Succeeded  -           -
YOU@gmail.com
{"name":"open-postgres","properties":{"access":"Allow","destinationAddressPrefix":"*","destinationPortRange":"5432","direction":"Inbound","priority":100,"protocol":"Tcp","sourceAddressPrefix":"0.0.0.0/0","sourcePortRange":"*"}}
{"error":{"code":"SecurityRuleInvalidPriority","message":"Security rule has invalid Priority. Value provided: 50 Allowed range 100-4096.","details":[]}}
```

Your times, address and sign-in differ. Compare each line with the made-up `activity-sample.jsonl` record from the worked example: which field names changed, and why?

4. Clean up: delete the resource group with everything in it, and check it's gone.

**Linux** (Azure Cloud Shell, Bash)

```bash
# Delete the resource group and everything in it (about two minutes)
az group delete -n rg-ns-m23 --yes
# Check it is gone: prints false
az group exists -n rg-ns-m23
```
```text
false
```

Then close the Cloud Shell window; the ephemeral session and `al.json` go with it. In the portal, **Cost Management** under your subscription shows your remaining credit.

Expected: `Succeeded` three times, the priority error, and later a timeline of eight rule events, one request body that names `0.0.0.0/0` and port `5432`, and `false` at the end.

If it differs: `jq length` printing `0` or a short timeline means the events haven't arrived yet: wait and rerun step 3. `RequestDisallowedByPolicy` means `LOC` isn't one of your allowed regions. If Cloud Shell restarted between steps, `START` is gone: use `--offset 1h` in place of `--start-time "$START"`. If `az group exists` prints `true`, the delete is still running: run it again in a minute, or delete `rg-ns-m23` in the portal.

## Summary

- A cloud audit log records control-plane API calls: who, what, when, from where and the result.
- CloudTrail event history and the Azure Activity Log keep 90 days by default; data access needs extra configuration, and longer retention needs export.
- Configuration history records what settings actually were over time; together with the audit log it explains a change.
- CSPM runs baseline rules continuously; exceptions need an owner, a reason and an expiry.
- CloudTrail and Activity Log records have documented fields; the Azure field names depend on where you read the log.
- moto can configure a trail but records no events, so practice records here are documented-format samples.

### Key terms

- **Cloud audit log:** a provider's record of API calls made against an account, including the caller, action, time, source and result.
- **Configuration history:** a dated record of each resource's settings over time, used to see what changed and when.
- **Cloud security posture management (CSPM):** continuous checking of cloud resource configurations against a security baseline, reporting deviations as findings.

## Check your answers

1. **The audit log answers who did it; configuration history answers what the setting was.** The snapshots showed the rule existed; only the audit record names `jdoe` and the exact time.
2. **Event history holds management events only.** Reading an object is a data event, recorded only by a trail or event data store configured for it.
3. **Its expiry date had passed.** The exception ended on December 1 and the check ran on December 9, so the failure returned.
4. **So the exception cannot hide a different open port.** An exception for the whole group would also have hidden an SSH rule added later.
5. **The vendor's denied `DeletePublicAccessBlock` on the research bucket.** It failed, but it shows an outside role trying to make research data public, which nobody asked it to do.
6. **moto stores the trail's settings but does not record or deliver events.** `lookup_events` is not implemented and the bucket stayed empty.
7. **`errorCode`, with `errorMessage`.** They appear only when the call failed.

**Try it answers.**

**Part 1.** The run printed one line: `15:20:31 assumed-role/deployer-temp/vendor-ci ... DeletePublicAccessBlock AccessDenied bucketName=ns-research-example`. **Failed calls are a short, high-value list.** Denied attempts against sensitive resources deserve a question to the caller's owner even when nothing changed.

**Part 2.** The run printed `FAIL port 443 open to 0.0.0.0/0 (exception expired 2027-06-30)` and 5 of 9 passing. **The HTTPS exception expired, so the finding returned.** Pat should renew it with a new expiry if the portal is still meant to be public; the check should not be silenced.

**Part 3.** The run printed `no change`. **The open rule existed at 16:00 but not at either end, so the wider comparison missed it.** Snapshots spaced further apart than a change's lifetime cannot see it; the audit log still records it.

**Part 4.** **An exception counts through its expiry day.** The run printed `EXCEPTION (pwalsh until 2027-06-30)` for `sg-web` and `posture: 6 of 9 checks pass or are excepted on 2027-06-30`, the same score as December 9. `posture.py` keeps an exception while `e['expires'] >= today`, and on June 30 the two dates are equal. The first FAIL is on July 1, as Part 2 showed. Plan a renewal before the expiry date, not after it.

**Part 5.** **Renewal is a recorded decision, not a change to the check.** The run printed `wrote exceptions-renewed.json`, then `EXCEPTION (pwalsh until 2027-12-31)` for `sg-web` and `posture: 6 of 9 checks pass or are excepted on 2027-07-01`, one more than Part 2's 5 of 9. The other failures stay, because the exception matches only its rule, resource and port.

**Part 6.** Sample answers. Finding: NS-NET-1 on `sg-admin`; evidence `FAIL port 22 open to 0.0.0.0/0` with no exception on 2026-12-09; risk: SSH on the admin group can be reached from any internet address, so anyone can try credentials against it; fix: remove the rule or limit it to the admin range, or file an exception with an owner, a reason and an expiry. Renewal: NS-NET-1, `sg-web`, port 443, owner `pwalsh`, reason public portal over HTTPS, new expiry 2027-12-31; before then, confirm the portal is still public and only 443 is open. Report sentence: "The records reviewed do not show whether vendor-ci read objects in ns-research-example on December 8: they hold management events only, and object reads are data events." **Not logged is not the same as not happening.**

**Part 7.** **Version 1 alerted on the fix.** The run printed `FAIL  negative 2026-12-08T16:40:12Z  RevokeSecurityGroupIngress  0.0.0.0/0` and `1 failed`: Joe's revoke names the same range because it removes that rule. Version 2 also tests `eventName` and printed `0 failed`. SigmaHQ's published security group rule alerts on authorize and revoke calls alike and lists administrators closing unused ports among its false positives, so this is a known trade: the narrow rule is quieter and sees less. A sample note: "sg-open-v2 passes its one positive and four negatives, so its logic is right for these five records. It is not ready for a real trail. Next step: capture one real AuthorizeSecurityGroupIngress record from a test account, fix the field path to match it, and test again." What the pass does not prove:

- Five made-up records test the rule's logic, not its fit to a real account. The sample's flat `requestParameters` was written for reading; a real record may nest the address range more deeply, and this course has not captured one to compare.
- The loader did the flattening. Your SIEM's pipeline may name the fields differently.
- No sample is a failed authorize call or an IPv6 range, and version 2 tests neither. As written it would alert on a denied attempt. SigmaHQ's rule for a weakened bucket public access block shows the usual success test, `errorCode` null or `Success`.
- SQLite ignores letter case in column names. When this part was tested, a rule spelled `requestParameters.cidrIP` also passed, and one spelled `requestParameters.cidr` stopped with `no such column`. A SIEM that matches field names exactly would miss everything with the first spelling.
- The rule knows nothing about exceptions: `sg-web`'s approved port 443 rule would alert too. Tuning that belongs in the rule's filters or the alert workflow, with the same owner and expiry the posture check uses.

**Part 8.** The course's run on December 14, 2026 printed the outputs shown in the part. **The real record kept more than the made-up one, under other names.**

- **One change is several lines.** Each write or delete has a `BeginRequest` (`Started`), an `EndRequest` that accepted it (`Created` is HTTP 201, `Accepted` is HTTP 202), and a later `EndRequest` `Succeeded` when the work finished. Count operations, not lines: the eight lines are three requests.
- **The names differ from the sample.** The CLI returns the portal and REST schema: `eventTimestamp`, `operationName.value`, `status.value`, `subStatus.value`, `caller`, `httpRequest.clientIpAddress`. The worked example's records use the storage-export names: `time`, `operationName`, `resultSignature`, `callerIpAddress` and the `upn` claim. A parser has to know which shape it was given.
- **"From where" was Cloud Shell, not your PC.** 9.234.210.170 was the address of the Cloud Shell session in the course's run. A call made from Cloud Shell, a build server or another service shows that machine's address, so trace it back through the sign-in, not the address alone. The `Succeeded` lines have no address at all.
- **The rule itself is in the record.** The `BeginRequest` keeps the request body, with `sourceAddressPrefix` `0.0.0.0/0` and `destinationPortRange` `5432`, as a JSON string inside `properties.requestbody`. A detection rule for Azure would have to parse that string first: the same lesson as Part 7, where the field path decides whether a rule can match at all.
- **The refused request is there.** The priority-50 rule shows as `Failed` with `BadRequest` and Azure's error message. That doesn't contradict the worked example: Microsoft says requests rejected during authentication or authorization, before the operation starts, leave no entry. This one passed those checks and then failed on a bad value. A `Failed` line shows a mistake or a bad value; a refusal for lack of permission would leave nothing.

## Sources and further reading

Sources checked as of November 19, 2026. The Microsoft Learn Activity Log and Azure RBAC sources were checked again on November 28, 2026, and the Activity Log page and the Azure for Students sources on December 14, 2026. All records, snapshots, rules, resources and identities are made-up teaching data.

- CISA and FBI, [Enhanced Monitoring to Detect APT Activity Targeting Outlook Online (AA23-193A)](https://www.cisa.gov/sites/default/files/2023-07/aa23-193a_joint_csa_enhanced_monitoring_to_detect_apt_activity_targeting_outlook_online.pdf) (July 12, 2023): detection through MailItemsAccessed audit events and a baseline, no other known log that would have detected it, and Purview Audit (Premium) needing G5 or E5 licensing. The FBI publishes the same advisory as [a PDF on ic3.gov](https://ic3.gov/CSA/2023/230712.pdf).
- AWS CloudTrail User Guide, [Working with CloudTrail event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html): 90 days of management events, per region, free, on by default.
- AWS CloudTrail User Guide, [CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) and [userIdentity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html): field meanings and identity types.
- AWS Config Developer Guide, [What is AWS Config?](https://docs.aws.amazon.com/config/latest/developerguide/WhatIsConfig.html): configuration history, rules and the setup it needs.
- Microsoft Learn, [Activity Log in Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) (updated November 3, 2026): 90-day retention, control-plane operations, diagnostic settings, and no entry for a request Azure Resource Manager rejects during authentication or authorization before the operation starts.
- Microsoft Learn, [Azure activity log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema) (updated November 3, 2026): the Administrative fields, the storage-schema field mapping, and that requests rejected during authentication or authorization before the operation starts aren't recorded.
- Microsoft Learn, [What is Azure role-based access control (Azure RBAC)?](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview): how Azure Resource Manager decides access, retrieving the deny assignments that apply and blocking access if one does.
- Microsoft Learn, [Cloud security posture management (CSPM)](https://learn.microsoft.com/en-us/azure/defender-for-cloud/concept-cloud-security-posture-management) (updated September 30, 2026): continuous assessment, foundational and Defender CSPM, secure score.
- AWS What's New, [AWS Security Hub is now generally available with near real-time risk analytics](https://aws.amazon.com/about-aws/whats-new/2025/12/security-hub-near-real-time-risk-analytics/) (December 2, 2025): the AWS Security Hub CSPM name and the newer Security Hub.
- moto, [CloudTrail](https://moto.readthedocs.io/en/latest/docs/services/cloudtrail.html): implemented operations, with `lookup_events` not implemented.
- Microsoft Security Response Center, [Microsoft mitigates China-based threat actor Storm-0558 targeting of customer email](https://www.microsoft.com/en-us/msrc/blog/2023/07/microsoft-mitigates-china-based-threat-actor-storm-0558-targeting-of-customer-email) (July 11, 2023): the attribution to Storm-0558 and the customer report of June 16, 2023.
- Microsoft Security Blog, [Expanding cloud logging to give customers deeper security visibility](https://www.microsoft.com/en-us/security/blog/2023/07/19/expanding-cloud-logging-to-give-customers-deeper-security-visibility/) (July 19, 2023): deeper logs for Purview Audit (Standard) from September 2023 and default retention raised from 90 to 180 days.
- AWS CloudTrail User Guide, [Working with CloudTrail trails](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-trails.html): multi-region and organization trails, and the free first copy of management events.
- AWS, [CloudTrail service description in botocore](https://raw.githubusercontent.com/boto/botocore/develop/botocore/data/cloudtrail/2013-11-01/service-2.json), read January 1, 2027: CloudTrail Lake is closed to new customers since May 31, 2026; existing customers can go on using it.
- AWS, [AWS CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/): data event charges and the free copy of management events.
- AWS Config Developer Guide, [AWS Config terminology and concepts](https://docs.aws.amazon.com/config/latest/developerguide/config-concepts.html): configuration items and configuration history.
- AWS Config Developer Guide, [Recording AWS Resources with AWS Config](https://docs.aws.amazon.com/config/latest/developerguide/select-resources.html): continuous recording versus daily recording of the most recent state once per 24-hour period.
- AWS, [AWS Config pricing](https://aws.amazon.com/config/pricing/): charges per configuration item recorded and per rule evaluation.
- AWS CloudTrail User Guide, [AWS Management Console sign-in events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html): example `ConsoleLogin` records with `requestParameters` set to null.
- Center for Internet Security, [Amazon Web Services](https://www.cisecurity.org/benchmark/amazon_web_services): the current CIS Amazon Web Services Foundations Benchmark version, 7.1.0.
- AWS Security Hub User Guide, [CIS AWS Foundations Benchmark in Security Hub CSPM](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html): the benchmark versions Security Hub CSPM checks, up to 5.0.0.
- SigmaHQ rule repository, [Ingress/Egress Security Group Modification](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_security_group_change_ingress_egress.yml) (rule dated July 11, 2024) and [AWS Bucket Block Public Access Weakened](https://github.com/SigmaHQ/sigma/blob/master/rules/cloud/aws/cloudtrail/aws_cloudtrail_bucket_block_public_access_weakened.yml) (rule dated October 21, 2026), both read November 14, 2026: the `product: aws` and `service: cloudtrail` log source, dotted `requestParameters` field names, the authorize and revoke event names with their listed false positives, and the `errorCode` test for a successful call.
- SigmaHQ, [pySigma-backend-sqlite](https://github.com/SigmaHQ/pySigma-backend-sqlite) and [sigma-cli](https://github.com/SigmaHQ/sigma-cli): Try it Part 7 ran version 2.1.1 of the backend with sigma-cli 4.0.1 and pySigma 2.1.0 on November 14, 2026.
- Microsoft, [Azure for Students offer details](https://azure.microsoft.com/en-us/pricing/offers/ms-azr-0170p) and [Azure for Students](https://azure.microsoft.com/free/students/), read December 14, 2026: $100 of credit within 12 months, no credit card at sign-up, full-time students at accredited degree-granting schools, 18 or older, verified by school email, the subscription disabled when the credit or the 12 months run out, renewal yearly while a student.
- Microsoft Learn, [Get started with Azure Cloud Shell ephemeral sessions](https://learn.microsoft.com/en-us/azure/cloud-shell/get-started/ephemeral) (updated May 29, 2024): no storage account, files deleted when the session ends, the choices to pick.
- Microsoft Learn, [az monitor activity-log](https://learn.microsoft.com/en-us/cli/azure/monitor/activity-log) and [az network nsg rule](https://learn.microsoft.com/en-us/cli/azure/network/nsg/rule) (updated November 16, 2026): the commands and options Try it Part 8 uses; priority must be between 100 and 4096. The Activity Log page above also gives the 3 to 20 minutes before events are usually available, read again December 14, 2026.
- Microsoft, [Azure Retail Prices API](https://prices.azure.com/api/retail/prices): queried from Cloud Shell on December 14, 2026; no meter for network security groups.
- Try it Part 8 ran in an Azure for Students subscription on December 14, 2026 (Azure Cloud Shell, Bash, Azure CLI 2.91.0); the outputs shown are from that run, with the sign-in name replaced.

---

Previous: [Cloud storage and databases](23-04_cloud-storage.md) (Lesson 23.4)

[Module 23 overview](00_Module_overview.md)

Next: [Serverless and infrastructure as code](23-06_iac-and-serverless.md) (Lesson 23.6)
