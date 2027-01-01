# Lesson 23.6: Serverless and infrastructure as code

Module 23: Cloud security · about 110 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On February 28, 2023, Sysdig's threat research team described an attack it named SCARLETEEL. The attacker got into a container through an internet-exposed service in a self-managed Kubernetes cluster, then took the cloud credentials of the node (the virtual machine the container ran on) from the instance metadata service, an internal address on each EC2 virtual machine that hands out the machine's temporary role credentials. From there the trail ran through exactly the parts this lesson covers. The attacker read Lambda function configurations and found IAM user credentials stored as environment variables. They downloaded Lambda code, which held proprietary software. They found a Terraform state file in an S3 bucket that contained a clear-text access key and secret key for a second AWS account, and used it to try to move into that account; most of those requests failed because that user had limited permissions. They also tried to stop CloudTrail logging and succeeded for part of it.

None of those steps needed a software exploit. Serverless functions and infrastructure-as-code files hold credentials, permissions and descriptions of the whole environment. Northstar plans to run the portal's upload processing as a function and to build everything from code. The review has to look at what each function trusts and can do, and at where the code's state file lives and what it contains.

The metadata step has a documented defense. Sysdig reports that the attacker used version 1 of that service. With IMDSv2 required, a caller must first get a session token with a PUT request, and by default the reply carrying the token can cross only one network hop, so a container behind an extra hop doesn't receive it unless the limit is raised. Kubernetes itself is Module 24's topic.

## Before you start

- Recall command injection from [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5) and secrets in pipelines from [Secrets in code and pipelines](../20_Secure_development_and_supply_chain/20-05_secrets-in-code.md) (Lesson 20.5).
- Recall configuration drift from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7).
- Complete [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3); a function's execution role is an IAM role, and its identity-based policies decide what the function can do.
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and its standard library. Nothing needs root. Two worked examples use OpenTofu 1.13.14 and checkov 3.4.3, both pinned versions, installed in your home folder with the lines shown there; they need internet once and no sudo. If you can't install them, those two blocks and Try it Parts 6 and 7 print a reminder and stop cleanly: read their captured outputs. Every other block runs without them. Everything else needs no extra packages. The outputs were confirmed on Ubuntu 24.04 under WSL2 on January 1, 2027, with Python 3.12.3, OpenTofu 1.13.14, the `hashicorp/local` provider 2.9.1 and checkov 3.4.3. Try it Part 7 was run as printed on the same day with the same checkov 3.4.3 on Ubuntu 24.04.5 LTS with Python 3.12.3.

All files are made up and labeled. The handler runs locally in Python; it imitates the Lambda handler signature and an S3-style event but nothing is deployed and no provider is contacted. The first IaC example uses JSON files and describes Terraform from HashiCorp's documentation. The second runs OpenTofu, the open-source fork of Terraform, against a folder on this machine: its one download is the `hashicorp/local` provider from registry.opentofu.org, with no account and no credentials. The AWS-style file that Checkov reads is never applied. The injection proof only echoes a fake marker.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain how a serverless function is triggered by events and what its execution role allows.
- Show untrusted event data reaching a shell command, then fix it with decoding, validation and no shell.
- Flag broad grants in an execution role.
- Detect drift between desired and actual configuration, and find secrets and weak protection around a state file.
- Scan infrastructure code with Checkov, add your own check for a gap, fix the findings and record the ones you accept.

## Serverless and events

### The problem

Joe Doe's (`jdoe`) upload indexer runs whenever a file lands in the uploads bucket. It counts lines in the new file and records the result. It was written quickly, it builds a shell command from the object key, and its execution role was copied from a tutorial. Jordan Lee (`jlee`) wants to know what an uploader can make it do, and what the function could do if someone controlled it.

### Functions, events and execution roles

A **serverless function** is code that a cloud provider runs on demand in response to events, without you managing the servers underneath. AWS Lambda, Azure Functions and Google Cloud Run functions are examples. Under the shared responsibility model from [The shared responsibility model](23-01_shared-responsibility.md) (Lesson 23.1), the provider runs the operating system and runtime; the code, its configuration and its permissions are yours.

A function runs when an event arrives. AWS documents that some services invoke a function with each new event, which it calls a trigger, and that a Python handler receives two arguments: the event, converted from JSON to a dictionary, and a context object describing the invocation. For an S3 upload, the event's `Records` contain the bucket name and object key. AWS also documents that the key in an S3 notification is URL-encoded, so a space arrives as `+`.

Every field in an event is input. The person who chose the file name chose part of the event. Other sources, such as an API gateway request or a direct `Invoke` call, pass whatever the caller sent. The function must treat event data exactly like a web form field: decode it, validate it against what is allowed, and never paste it into a command or query. [Injection: when data becomes code](../08_Scripting_automation_and_version_control/08-05_injection.md) (Lesson 8.5) covered the injection side; the only new thing here is that the input arrives as an event instead of an HTTP request.

An **execution role** is the IAM role a function runs as. AWS documents that Lambda assumes it automatically when the function is invoked, and recommends cutting it down to only the needed permissions before production. Whatever the role allows, any code running in the function can do, including code an attacker injected. SCARLETEEL showed the other half: function configuration, such as environment variables, is readable by anyone with the right API permission, so it is the wrong place for long-lived credentials.

### Where a function's secrets belong

The upload indexer will eventually need a database password. The tempting place is an environment variable, because the function can read it with one line. It is also readable by anyone with permission to read the function's configuration through the provider's API, which is how SCARLETEEL found its credentials. Lambda does encrypt environment variables at rest with a KMS key, but that doesn't hide them: AWS's own example shows `get-function-configuration` returning the values in plain text. With the default AWS managed key, anyone allowed to read the function's configuration sees them; only with a customer managed key does AWS limit viewing to users who have access to that key.

AWS recommends Secrets Manager instead of environment variables for database credentials, API keys and tokens. A better pattern is to keep the secret in the provider's secrets service and let the execution role read only that one secret at run time. Then reading the function's configuration reveals a name, not a password, access to the secret shows up in the audit log, and the secret can be rotated without redeploying the function. [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6) covered why rotation and narrow access matter.

### Worked example: event data in a shell command

`handler_v1.py` follows the Lambda handler style. It reads the object key from each record and runs `wc -l uploads/<key>` through a shell. `invoke.py` builds an S3-style event with the key you give it and calls the handler with a fake context, the way Lambda would. It passes the key exactly as given, as a direct `Invoke` call could.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folders ~/m23lab/serverless and its uploads subfolder if they are not there yet, then work in ~/m23lab/serverless
mkdir -p ~/m23lab/serverless/uploads && cd ~/m23lab/serverless
# Put a fake upload report.csv in the uploads folder
printf 'FAKE,row\n' > uploads/report.csv
# Write handler_v1.py: version 1 of the upload indexer in the Lambda handler style; UNSAFE, it builds a shell command from the object key
cat > handler_v1.py <<'EOF'
"""Version 1 of the portal's upload indexer, written in the Lambda handler style. UNSAFE: shell string."""
import subprocess
def lambda_handler(event, context):
    out = []
    for rec in event['Records']:
        key = rec['s3']['object']['key']
        r = subprocess.run('wc -l uploads/' + key, shell=True, capture_output=True, text=True)
        out.append(r.stdout.strip() or r.stderr.strip())
    return {'indexed': out}
EOF
# Write invoke.py: calls a handler locally with an S3-style event, the way Lambda passes event and context (no AWS involved)
cat > invoke.py <<'EOF'
"""Call a handler locally with an S3-style event, the way Lambda passes event and context. No AWS involved."""
import importlib, json, sys
class FakeContext: aws_request_id = 'EXAMPLE-request-0001'
mod = importlib.import_module(sys.argv[1])
key = sys.argv[2]
event = {"Records": [{"eventSource": "aws:s3", "eventName": "ObjectCreated:Put",
         "s3": {"bucket": {"name": "ns-uploads-example"}, "object": {"key": key}}}]}
print('key in event:', key)
try:
    print('result:', json.dumps(mod.lambda_handler(event, FakeContext())))
except ValueError as e:
    print('rejected:', e)
EOF
# Call version 1 with a normal key
python3 invoke.py handler_v1 report.csv
# Call version 1 with a key that adds ;echo, a second shell command
python3 invoke.py handler_v1 'report.csv;echo INJECTED-FAKE-MARKER'
)
```
```text
key in event: report.csv
result: {"indexed": ["1 uploads/report.csv"]}
key in event: report.csv;echo INJECTED-FAKE-MARKER
result: {"indexed": ["1 uploads/report.csv\nINJECTED-FAKE-MARKER"]}
```

The normal key returns a line count. The second key ends with `;echo INJECTED-FAKE-MARKER`, and the shell ran it as a second command: the marker appears in the result. In a real function, the same position could run any command the runtime allows, with the execution role's permissions. A real S3 notification would have URL-encoded the semicolon and space, which happens to break this particular payload, but encoding is a side effect of one event source, not a defense; the code is still wrong.

`handler_v2.py` decodes the key first with `unquote_plus`, which turns `+` back into a space and `%2F` back into `/`, so the check sees what the file system will see. Then `SAFE.fullmatch` requires the whole key to fit the pattern: a letter or digit first (so no leading `-` or `.`), then only letters, digits, spaces, dots, underscores and hyphens, so `/`, `;`, a NUL byte and a newline are all refused. It also rejects `..`, and it passes arguments as a list so no shell is involved. Use `fullmatch`, not `match` with a `$` anchor: in Python, `$` also matches just before a trailing newline, so a key ending in a newline would slip through.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/serverless
# Write handler_v2.py: decodes the URL-encoded key, allows only plain file names in uploads/, and runs wc with no shell
cat > handler_v2.py <<'EOF'
"""Version 2: decode the URL-encoded key, allow only plain file names in uploads/, no shell."""
import re, subprocess
from urllib.parse import unquote_plus
SAFE = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,100}')
def lambda_handler(event, context):
    out = []
    for rec in event['Records']:
        key = unquote_plus(rec['s3']['object']['key'])
        if not SAFE.fullmatch(key) or '..' in key:
            raise ValueError('object key not allowed: %r' % key)
        r = subprocess.run(['wc', '-l', 'uploads/' + key], capture_output=True, text=True)
        out.append(r.stdout.strip() or r.stderr.strip())
    return {'indexed': out}
EOF
# Call version 2 with a normal key
python3 invoke.py handler_v2 report.csv
# Call version 2 with the injection key
python3 invoke.py handler_v2 'report.csv;echo INJECTED-FAKE-MARKER'
)
```
```text
key in event: report.csv
result: {"indexed": ["1 uploads/report.csv"]}
key in event: report.csv;echo INJECTED-FAKE-MARKER
rejected: object key not allowed: 'report.csv;echo INJECTED-FAKE-MARKER'
```

The normal file still works and the injected key is rejected before anything runs. Either change alone would have stopped this payload. Doing both means a mistake in one does not reopen the hole.

### Worked example: review the execution role

`role-v1.json` is the tutorial role. `role-v2.json` is the proposed fix: read objects only in the uploads bucket, and write logs only to the function's own log group. `role_check.py` reads only `Allow` statements, because a `Deny` takes permission away. It flags `NotAction` (an `Allow` with `NotAction` grants every action it does not list), service-wide action wildcards such as `s3:*`, and `Resource "*"` on anything other than log writes. `isinstance(..., list)` lets a field be written as one string or as a list. It is a review aid that finds broad grants, not a policy evaluator: it does not flag partial wildcards such as `s3:Put*`, and it knows nothing about other policies that apply to the role.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/serverless
# Write role-v1.json: an execution-role policy with s3:* on every resource plus log writes
cat > role-v1.json <<'EOF'
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
  {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"], "Resource": "*"}]}
EOF
# Write role-v2.json: only s3:GetObject on the uploads bucket's objects plus log writes
cat > role-v2.json <<'EOF'
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::ns-uploads-example/*"},
  {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
   "Resource": "arn:aws:logs:us-west-2:111122223333:log-group:/aws/lambda/upload-indexer:*"}]}
EOF
# Write role_check.py: flags broad grants in an execution-role policy (NotAction in an Allow, service-wide wildcards, Resource "*" beyond log writes); a review aid, not an evaluator
cat > role_check.py <<'EOF'
"""Flag broad grants in an execution-role policy: NotAction in an Allow, service-wide action wildcards,
and Resource "*" on anything other than log writes. Deny statements are skipped. A review aid, not an evaluator."""
import json, sys
for path in sys.argv[1:]:
    doc = json.load(open(path)); flags = []
    for i, st in enumerate(doc['Statement']):
        if st.get('Effect') != 'Allow': continue
        if 'NotAction' in st: flags.append('statement %d: NotAction allows every action it does not list' % i)
        acts = st.get('Action', [])
        acts = acts if isinstance(acts, list) else [acts]
        for a in acts:
            if a == '*' or a.endswith(':*'): flags.append('statement %d: action %s grants a whole service' % (i, a))
        res = st.get('Resource', [])
        res = res if isinstance(res, list) else [res]
        if '*' in res and not (acts and all(a.startswith('logs:') for a in acts)):
            flags.append('statement %d: Resource "*" for %s' % (i, ', '.join(acts) or 'NotAction'))
    print('%s: %s' % (path, 'no broad grants' if not flags else '%d flag(s)' % len(flags)))
    for f in flags: print('  ' + f)
EOF
# Check both policies
python3 role_check.py role-v1.json role-v2.json
)
```
```text
role-v1.json: 2 flag(s)
  statement 0: action s3:* grants a whole service
  statement 0: Resource "*" for s3:*
role-v2.json: no broad grants
```

With `role-v1`, the injected command above would have had `s3:*` on every bucket in the account, including research data and the state bucket. With `role-v2`, the same injection could read uploads and write logs. That is the difference least privilege makes after something else has already failed.

### Check your understanding

1. A developer trusts the S3 object key because S3 itself created the event. Explain why it's still untrusted input.
2. Explain to a reviewer the two changes in `handler_v2.py` that each stop the injection on their own.
3. A developer says the handler code is fixed, so the execution role no longer matters. Explain why it still does.

## IaC, state and drift

### The problem

Northstar will build its cloud resources from configuration files instead of console clicks. On December 10, someone adds a database rule in the console during an outage. The next day, Jordan also finds that the tool's state file is readable by every engineer. What does the code-based approach catch, and what new risk does it add?

### Desired state, actual state and the state file

**Infrastructure as code (IaC)** means describing cloud resources in files that a tool reads to create and change them, so the environment can be reviewed, versioned and rebuilt like software. Terraform, OpenTofu, AWS CloudFormation and Azure Bicep are common tools. The configuration describes the desired state.

A **state file** is the tool's record of the resources it manages and their last known attributes, used to map configuration to real objects between runs. The tool rewrites it each time it applies a change, that is, carries out what a plan proposed. HashiCorp documents that when you put secret values in Terraform configuration, Terraform stores them in its state and plan files, and that local state is plain text. Its recommendations are to use a remote backend (the backend is where the tool keeps state; a remote one is shared storage such as an S3 bucket instead of a file on one laptop), encrypt state at rest, limit who can read it and log access to it. Terraform also offers ephemeral values and write-only arguments that keep a secret out of state entirely, and HashiCorp notes that marking a value `sensitive` only hides it in output, not in state.

Drift is the gap between the desired configuration and what actually exists, usually from changes made outside the tool. HashiCorp documents that `terraform plan` reads the current state of remote objects, compares the configuration and proposes the actions needed to make them match, and that `-detailed-exitcode` returns 2 when changes are present. That makes drift detection a scheduled plan that alerts on exit code 2. Drift is configuration drift from [Baselines, updates and server roles](../07_Windows/07-07_windows-baselines.md) (Lesson 7.7), now measured against the code.

### Reviewing infrastructure code before it runs

IaC moves part of the security review earlier. A change to a security group is a change to a file, so it can go through the same pull request and second reviewer as application code, with the plan output attached. HashiCorp documents that a plan shows the actions Terraform proposes before anything is applied, which gives the reviewer the effect, not just the text. The scanning tools from [Security testing tools: SAST, DAST and SCA](../20_Secure_development_and_supply_chain/20-03_sast-dast-sca.md) (Lesson 20.3) have IaC equivalents that flag patterns such as `0.0.0.0/0` on a database port before deployment; this lesson uses a hand-written check first and then runs Checkov, one of those tools. The review is only as good as its coverage, though. A console change made during an outage never passes through the pull request, which is why the scheduled drift check below still matters.

### Worked example: find drift and secrets in state

`desired.json` is the reviewed configuration, `actual.json` is what the provider reported on December 10, and `state.json` is the last apply's record. These are plain JSON, not Terraform syntax. `drift.py` compares desired with actual and prints the action a plan would propose. `state_check.py` looks for secret-looking key names (password, secret, token, private_key, access_key) anywhere in the file, inside nested objects and lists, and prints only where they are and how long, never the value. It reads key names only, so a secret stored under a plain name such as `value` gets past it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folder ~/m23lab/iac if it is not there yet, then work in it
mkdir -p ~/m23lab/iac && cd ~/m23lab/iac
# Write desired.json: the reviewed IaC configuration, the desired state (example, not Terraform syntax)
cat > desired.json <<'EOF'
{"_note": "EXAMPLE desired state, the IaC configuration jdoe reviewed. Not Terraform syntax.",
 "sg-db": {"ingress": [{"port": 5432, "source": "sg-web"}]},
 "ns-research-example": {"block_public_access": true, "versioning": true},
 "research-db": {"public": false, "deletion_protection": true}}
EOF
# Write state.json: what the last apply recorded, including a FAKE password
cat > state.json <<'EOF'
{"_note": "EXAMPLE state file written by the last apply on December 9. Contains a FAKE password.",
 "sg-db": {"ingress": [{"port": 5432, "source": "sg-web"}]},
 "ns-research-example": {"block_public_access": true, "versioning": true},
 "research-db": {"public": false, "deletion_protection": true, "master_password": "FAKE-Db-Passw0rd-not-real"}}
EOF
# Write actual.json: the settings read from the provider after a console change
cat > actual.json <<'EOF'
{"_note": "EXAMPLE settings read from the provider on December 10, after a console change.",
 "sg-db": {"ingress": [{"port": 5432, "source": "sg-web"}, {"port": 5432, "source": "0.0.0.0/0"}]},
 "ns-research-example": {"block_public_access": true, "versioning": true},
 "research-db": {"public": false, "deletion_protection": true}}
EOF
# Write drift.py: compares desired with actual (drift) and prints what a plan would do, ignoring keys found only in state
cat > drift.py <<'EOF'
"""Compare desired configuration with actual provider settings (drift) and print the actions a plan would take.
Ignores keys that exist only in state, such as generated secrets."""
import json, sys
desired, actual = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
found = 0
for res in sorted(k for k in desired if not k.startswith('_')):
    for attr, want in sorted(desired[res].items()):
        have = actual.get(res, {}).get(attr)
        if isinstance(want, list):
            w, h = {json.dumps(x, sort_keys=True) for x in want}, {json.dumps(x, sort_keys=True) for x in have or []}
            for x in sorted(h - w): print('DRIFT %s.%s extra %s -> plan: remove' % (res, attr, x)); found += 1
            for x in sorted(w - h): print('DRIFT %s.%s missing %s -> plan: add' % (res, attr, x)); found += 1
        elif want != have:
            print('DRIFT %s.%s is %s, want %s -> plan: set' % (res, attr, have, want)); found += 1
print('drift items: %d' % found)
EOF
# Write state_check.py: finds secret-looking key names in a state file and prints only where they are and how long, never the value
cat > state_check.py <<'EOF'
"""Look for secret-looking key names in a state file, inside nested objects and lists,
and print only their location and length, never the value."""
import json, re, sys
WORDS = re.compile(r'(?i)password|secret|token|private_key|access_key')
def walk(obj, path=''):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and WORDS.search(k): yield path + k, len(v)
            yield from walk(v, path + k + '.')
    elif isinstance(obj, list):
        for n, v in enumerate(obj):
            yield from walk(v, path + str(n) + '.')
for where, n in walk(json.load(open(sys.argv[1]))):
    print('SECRET IN STATE: %s (%d characters, value not shown)' % (where, n))
EOF
# Look for drift between the code and the provider
python3 drift.py desired.json actual.json
# Look for secrets in the state file
python3 state_check.py state.json
)
```
```text
DRIFT sg-db.ingress extra {"port": 5432, "source": "0.0.0.0/0"} -> plan: remove
drift items: 1
SECRET IN STATE: research-db.master_password (25 characters, value not shown)
```

The console change shows up as one drift item: an extra rule from `0.0.0.0/0` that a plan would remove. Whether to remove it, or adopt it into the code because the outage needed it, is a decision for Pat Walsh (`pwalsh`), but it can no longer go unnoticed. The state file holds the database master password. Anyone who can read state can read the password, which is exactly what happened with the access key in SCARLETEEL.

### Worked example: the same drift with OpenTofu

The JSON files are a model of a plan. OpenTofu is a real planner: the open-source fork of Terraform, with the same configuration language and the same `init`, `plan` and `apply` steps under the command `tofu`. It needs no cloud account when the resources are local. Here the "cloud" is a folder, `deployed/`, managed through the `hashicorp/local` provider, and the database is a `terraform_data` resource, which lives only in state. Install OpenTofu once, in your home folder. These lines change only your home folder (`~/.local/bin` and `~/m23lab/tofu-dl`), need no sudo, and need internet once for the download; if you can't run them, read the captured output of the next block instead.

**Linux**
```
# Make a folder for programs and one for the download
mkdir -p ~/.local/bin ~/m23lab/tofu-dl && cd ~/m23lab/tofu-dl
# Download OpenTofu
curl -fsSLO https://github.com/opentofu/opentofu/releases/download/v1.13.14/tofu_1.13.14_linux_amd64.zip
# Download the project's list of checksums
curl -fsSLO https://github.com/opentofu/opentofu/releases/download/v1.13.14/tofu_1.13.14_SHA256SUMS
# Check the download against its line in that list
grep ' tofu_1.13.14_linux_amd64.zip$' tofu_1.13.14_SHA256SUMS | sha256sum -c -
# Unpack only the program, tofu
python3 -c 'import zipfile; zipfile.ZipFile("tofu_1.13.14_linux_amd64.zip").extract("tofu")'
# Copy it to your programs folder and make it runnable
install -m 0755 tofu ~/.local/bin/tofu
# Print the version, which proves it runs
~/.local/bin/tofu version | head -1
```

The `grep` line picks the zip's line out of the checksum file, and `sha256sum -c -` recomputes the zip's SHA-256 digest and compares it with that line (the `-` means read the line from the pipe). The Python line extracts only the `tofu` program from the zip, so you don't need `unzip`, and `install -m 0755` copies it into `~/.local/bin` as an executable. The checksum command must print `tofu_1.13.14_linux_amd64.zip: OK` and the last one `OpenTofu v1.13.14`. The checksum file comes from the same release page as the zip, so it catches a damaged download, not a tampered release. For that stronger check, OpenTofu also publishes cosign signature files (`.sig` and `.pem`) for the checksum file, and its installation guide shows how to verify them with `cosign verify-blob`; this lesson doesn't install cosign. When this lesson was tested (last on January 1, 2027) the zip was 35,170,260 bytes with SHA-256 `0d0db2d476be176904cb4f3052560ee9ca2c85cf6c8d707186988ffd4ef18bea`.

If you installed 1.13.9 from an earlier edition of this lesson, run the lines again: they replace it, and the lab prints the same output apart from the version. The update closes a security hole. An OpenTofu module is a package of configuration files that your own configuration can download and reuse. From version 1.8.0 until the fix, a module written by an attacker could read files on your computer during `tofu init` and send their content out, before you had a chance to look at the module. The project announced the hole on December 17, 2026. The first two fixes, 1.13.12 and 1.13.13, could still be bypassed; 1.13.14 closes the known ways around them. This lab uses no such module, but your own projects may. Even with the new version, run `tofu init` only in a folder you trust, and read any module it downloads before you run `tofu plan`.

`tofu init` then downloads the provider the first time, so the next block needs the network once.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so grep and sed compare plain bytes and any messages stay in English on every machine,
# and put ~/.local/bin (where tofu was installed) first in PATH
export LC_ALL=C PATH="$HOME/.local/bin:$PATH"
# If tofu is not found, say so and end the block without an error
command -v tofu > /dev/null || { echo "tofu is not installed: run the install lines above, then run this block again"; exit 0; }
# Start from an empty ~/m23lab/tofu folder and work in it
rm -rf ~/m23lab/tofu && mkdir -p ~/m23lab/tofu && cd ~/m23lab/tofu
# Write main.tf: the hashicorp/local provider manages deployed/sg-db.rules (the "cloud"), and a terraform_data resource holds a database with a FAKE sensitive password
cat > main.tf <<'EOF'
# EXAMPLE for Lesson 23.6. The "cloud" is the folder deployed/ on this machine: no account, no credentials.
terraform {
  required_providers {
    local = {
      source  = "hashicorp/local"
      version = "2.9.1"
    }
  }
}

variable "db_password" {
  type      = string
  sensitive = true
  default   = "FAKE-Db-Passw0rd-not-real"
}

resource "local_file" "sg_db" {
  filename        = "${path.module}/deployed/sg-db.rules"
  content         = "5432 from sg-web\n"
  file_permission = "0644"
}

resource "terraform_data" "research_db" {
  input = {
    public          = false
    master_password = var.db_password
  }
}
EOF
# Print the first line of tofu's version
tofu version | head -1
# Set up the folder and download the provider (-no-color = plain text), output to init.log; if it fails, show the log's last 6 lines and stop
tofu init -no-color > init.log 2>&1 || { tail -6 init.log; echo "tofu init needs the network once, to download the provider"; exit 0; }
# Show only the provider lines from init.log
grep -E 'built in|Installed' init.log
# Check that the configuration is valid
tofu validate -no-color
# Print a heading
echo "--- plan before anything exists"
# Plan and save it to plan.txt; -detailed-exitcode exits 0 for no changes and 2 for changes, and the rc part keeps that exit code instead of stopping the block
tofu plan -no-color -detailed-exitcode > plan.txt && rc=0 || rc=$?
# Show the password line and the Plan: summary, then the exit code
grep -E 'master_password|^Plan:' plan.txt; echo "exit code $rc"
# Print a heading
echo "--- apply: build what the code describes"
# Build what the code describes without asking for yes (-auto-approve); show only the Apply complete line
tofu apply -no-color -auto-approve | grep '^Apply complete'
# Show the rule file tofu wrote
cat deployed/sg-db.rules
# Plan again and keep the exit code in rc
tofu plan -no-color -detailed-exitcode > plan.txt && rc=0 || rc=$?
# Show the No changes line, then the exit code
grep '^No changes' plan.txt; echo "exit code $rc"
# Print a heading
echo "--- the console change: a rule added by hand, outside the code"
# Add a rule to the deployed file by hand, as a console change would (>> appends)
echo "5432 from 0.0.0.0/0" >> deployed/sg-db.rules
# Plan again and keep the exit code in rc
tofu plan -no-color -detailed-exitcode > plan.txt && rc=0 || rc=$?
# Print the plan from the local_file entry to the Plan: line, minus "known after apply" lines, then the exit code
sed -n '/# local_file/,/^Plan:/p' plan.txt | grep -v 'known after apply'; echo "exit code $rc"
# Print a heading
echo "--- what the state file holds"
# Count the lines of the state file that hold the fake password
grep -c 'FAKE-Db-Passw0rd-not-real' terraform.tfstate
# Show the first such line (-m 1 = stop after one match) with its leading spaces removed
grep -m 1 '"master_password": "F' terraform.tfstate | sed 's/^ *//'
# Print a heading
echo "--- apply again: back to the reviewed rule"
# Apply again to put the reviewed rule back; show only the Apply complete line
tofu apply -no-color -auto-approve | grep '^Apply complete'
# Show the rule file again
cat deployed/sg-db.rules
)
```
```text
OpenTofu v1.13.14
- terraform.io/builtin/terraform is built in to OpenTofu
- Installed hashicorp/local v2.9.1 (signed, key ID 0C0AF313E5FD9F80)
Success! The configuration is valid.
--- plan before anything exists
          + master_password = (sensitive value)
Plan: 2 to add, 0 to change, 0 to destroy.
exit code 2
--- apply: build what the code describes
Apply complete! Resources: 2 added, 0 changed, 0 destroyed.
5432 from sg-web
No changes. Your infrastructure matches the configuration.
exit code 0
--- the console change: a rule added by hand, outside the code
  # local_file.sg_db will be created
  + resource "local_file" "sg_db" {
      + content              = <<-EOT
            5432 from sg-web
        EOT
      + directory_permission = "0777"
      + file_permission      = "0644"
      + filename             = "./deployed/sg-db.rules"
    }

Plan: 1 to add, 0 to change, 0 to destroy.
exit code 2
--- what the state file holds
2
"master_password": "FAKE-Db-Passw0rd-not-real",
--- apply again: back to the reviewed rule
Apply complete! Resources: 1 added, 0 changed, 0 destroyed.
5432 from sg-web
```

Each `plan` line ends with `&& rc=0 || rc=$?`. Under `set -e` a non-zero exit code would stop the block, so this form keeps going and saves the exit code in `rc` for the `echo`. The `grep` and `sed` lines only cut the long plan down to the lines discussed here.

Read it in order. `init` fetched one signed provider and `validate` accepted the file. The first plan exits 2 because nothing exists yet, and it prints the password as `(sensitive value)`. After the apply, a second plan reports no changes and exits 0: that is the quiet result a scheduled drift check wants.

Then the hand-added rule. OpenTofu re-read the file, found that it is no longer what it wrote, and planned to create it again; the exit code went back to 2. Nothing in that plan shows the `0.0.0.0/0` line. This provider only knows the file stopped matching, while providers for cloud services usually list the attribute that changed, as `drift.py` did. Either way the alert is the exit code, and the reading is done by a person.

The state file is the second finding, now from a real tool. The plan hid the password, and `terraform.tfstate` holds it twice in plain text. `sensitive = true` changed what was printed, not what was stored. The final apply puts the reviewed rule back because this is a lab; at Northstar Pat decides first whether to revert the change or adopt it.

The picture follows the OpenTofu worked example from the configuration to the drift alert.

![The OpenTofu worked example in order. main.tf describes deployed/sg-db.rules with the line 5432 from sg-web and a terraform_data database whose password is a variable marked sensitive. The first plan, before anything exists, exits 2 and shows the password as (sensitive value). tofu apply builds the file and writes terraform.tfstate. The next plan reports no changes and exits 0. A rule added by hand, 5432 from 0.0.0.0/0, makes the next plan exit 2: OpenTofu plans to create the file again. grep -c finds the fake password on 2 lines of terraform.tfstate in plain text: sensitive changed what was printed, not what was stored. A scheduled plan alerts on exit code 2, and pwalsh decides whether to revert the change or adopt it into the code](assets/23-06-plan.svg)

### Worked example: scan infrastructure code with checkov

checkov is an open-source static scanner for infrastructure code. It reads the files as text, needs no provider, no `init` and no account, and compares each resource with a built-in list of checks. It is a large Python package with many dependencies, so it gets its own virtual environment. These lines change only your home folder (`~/checkov-venv`), need no sudo, and need internet once for the download; if you can't run them, read the captured output of the scan block below instead.

**Linux**
```
# Make a virtual environment for checkov
python3 -m venv ~/checkov-venv
# Install the pinned checkov version into it
~/checkov-venv/bin/pip install checkov==3.4.3
# Print the version, which proves it runs
~/checkov-venv/bin/checkov --version
```

`network.tf` describes Northstar's database security group and database in the AWS provider's syntax, with the outage rule left in. It is never applied. `--skip-download` tells Checkov not to download anything from its vendor's platform, Prisma Cloud; `--framework terraform` limits the first run to the Terraform checks; `--compact` leaves code snippets out of the report; and `--quiet` lists only failed checks. The `awk` line prints each failed check's resource and title, and `cut -c1-118` trims long titles, which is why one line below is cut off.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so sort orders the check IDs byte by byte, giving the captured order on every machine
export LC_ALL=C
# Keep the path of checkov in its venv in CK
CK=~/checkov-venv/bin/checkov
# If checkov is not installed, say so and end the block without an error
[ -x "$CK" ] || { echo "checkov is not installed: run the install lines above, then run this block again"; exit 0; }
# Start from an empty ~/m23lab/review folder and work in it
rm -rf ~/m23lab/review && mkdir -p ~/m23lab/review && cd ~/m23lab/review
# Write network.tf: Northstar's database security group and database in the AWS provider's syntax, outage rule left in; never applied
cat > network.tf <<'EOF'
# EXAMPLE for review only. Never applied: no provider is installed for it and no account exists.
resource "aws_security_group" "db" {
  name        = "sg-db"
  description = "FAKE research database access"
  vpc_id      = "vpc-0fake0example"

  ingress {
    description     = "portal web tier"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = ["sg-0fake0web"]
  }

  ingress {
    description = "added during the outage"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "admin access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "research" {
  identifier          = "research-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "portal"
  password            = "FAKE-Db-Passw0rd-not-real"
  publicly_accessible = true
  storage_encrypted   = false
}
EOF
# Print checkov's version
echo "checkov $("$CK" --version)"
# Scan this folder (-d .) with the Terraform checks only, downloading nothing (--skip-download), no code snippets (--compact), failed checks only (--quiet); save the report and keep the exit code in rc
"$CK" -d . --framework terraform --skip-download --quiet --compact > scan.txt 2>&1 && rc=0 || rc=$?
# Show the summary line, then the exit code
grep '^Passed checks' scan.txt; echo "exit code $rc"
# Print each failed check's resource and title, sorted, cut to 118 characters
awk '/^Check:/ {c = substr($0, 8)} /FAILED for resource:/ {print $NF "  " c}' scan.txt | sort | cut -c1-118
# Print how many report lines mention 5432 (|| true keeps a count of 0 from stopping the block)
echo "--- failed checks that mention port 5432: $(grep -c 5432 scan.txt || true)"
# Print a heading
echo "--- the secrets scanner on the same folder"
# Run checkov's secrets scanner on the same folder and show only the check and summary lines (|| true: no match must not stop the block)
"$CK" -d . --framework secrets --skip-download --quiet --compact 2>&1 | grep -E '^Check:|^Passed checks' || true
)
```
```text
checkov 3.4.3
Passed checks: 10, Failed checks: 13, Skipped checks: 0
exit code 1
aws_db_instance.research  CKV2_AWS_30: "Ensure Postgres RDS as aws_db_instance has Query Logging enabled"
aws_db_instance.research  CKV2_AWS_60: "Ensure RDS instance with copy tags to snapshots is enabled"
aws_db_instance.research  CKV_AWS_118: "Ensure that enhanced monitoring is enabled for Amazon RDS instances"
aws_db_instance.research  CKV_AWS_129: "Ensure that respective logs of Amazon Relational Database Service (Amazon RDS)
aws_db_instance.research  CKV_AWS_157: "Ensure that RDS instances have Multi-AZ enabled"
aws_db_instance.research  CKV_AWS_161: "Ensure RDS database has IAM authentication enabled"
aws_db_instance.research  CKV_AWS_16: "Ensure all data stored in the RDS is securely encrypted at rest"
aws_db_instance.research  CKV_AWS_17: "Ensure all data stored in RDS is not publicly accessible"
aws_db_instance.research  CKV_AWS_226: "Ensure DB instance gets all minor upgrades automatically"
aws_db_instance.research  CKV_AWS_293: "Ensure that AWS database instances have deletion protection enabled"
aws_db_instance.research  CKV_AWS_353: "Ensure that RDS instances have performance insights enabled"
aws_security_group.db  CKV2_AWS_5: "Ensure that Security Groups are attached to another resource"
aws_security_group.db  CKV_AWS_24: "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22"
--- failed checks that mention port 5432: 0
--- the secrets scanner on the same folder
Passed checks: 0, Failed checks: 1, Skipped checks: 0
Check: CKV_SECRET_6: "Base64 High Entropy String"
```

Thirteen failed checks from two resources, and exit code 1, which is what lets a pipeline block the merge. Some are the findings you would raise yourself: the database is publicly accessible (CKV_AWS_17), unencrypted (CKV_AWS_16) and has no deletion protection, and SSH is open to the internet (CKV_AWS_24). Others are availability and monitoring settings a team may accept for a small system. A scanner gives you a list; deciding which items block a change is policy.

Now look for the rule this section started with. No failed check mentions port 5432. checkov's AWS security group checks for ingress from `0.0.0.0/0` each name particular ports: 22 (CKV_AWS_24), 3389 (CKV_AWS_25), 80 (CKV_AWS_260) and rules that open every port (CKV_AWS_277). None covers 5432, so the one change that mattered most at Northstar passed. The hand-written check caught it because someone wrote that rule down. Teams close gaps like this with their own custom checks, and they keep the scheduled plan. The secrets scanner did flag the hard-coded password, as a high-entropy string. That is the same lesson as the state file: the password should not be in the code at all.

### Worked example: review the state backend

`backend.json` describes where state is stored and who can read it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/iac
# Write backend.json: example remote state settings (bucket, encryption, versioning, readers)
cat > backend.json <<'EOF'
{"_note": "EXAMPLE remote state settings for review.",
 "bucket": "ns-iac-state-example", "encrypt": false, "versioning": false,
 "readers": ["role/deployer-temp", "role/ci-plan", "group/all-engineers"]}
EOF
# Review those settings: encryption at rest, versioning, and readers that are whole groups
python3 - <<'EOF'
import json
b = json.load(open('backend.json'))
print('state bucket:', b['bucket'])
print('  encrypted at rest:', 'yes' if b['encrypt'] else 'NO - turn on backend encryption')
print('  versioning:', 'yes' if b['versioning'] else 'NO - a bad apply or deletion cannot be rolled back')
wide = [r for r in b['readers'] if r.startswith('group/')]
print('  readers:', ', '.join(b['readers']))
if wide: print('  REVIEW: %s can read every secret in state' % ', '.join(wide))
EOF
)
```
```text
state bucket: ns-iac-state-example
  encrypted at rest: NO - turn on backend encryption
  versioning: NO - a bad apply or deletion cannot be rolled back
  readers: role/deployer-temp, role/ci-plan, group/all-engineers
  REVIEW: group/all-engineers can read every secret in state
```

Three findings. The state is not encrypted at rest, versioning is off so a bad apply or deleted state cannot be rolled back, and a whole engineering group can read every secret in it. Each matches a HashiCorp recommendation: encryption at rest and access control are on its sensitive-data page, and its S3 backend page highly recommends bucket versioning so state can be recovered. The script doesn't check the fourth recommendation on the sensitive-data page, audit logs of who reads state. OpenTofu can also encrypt state and plan files itself, for local files and for backends; state encryption was a flagship feature of version 1.7. The longer-term fix is to keep the password out of state with an ephemeral value or write-only argument, so the backend holds nothing worth stealing.

### Check your understanding

4. A colleague marked the Terraform value `sensitive` and considers the state finding closed. Explain why it isn't.
5. What does a scheduled plan with exit code 2 tell you, and who decides what happens next?

## Common mistakes

**Building commands or queries from event fields.** Decode, validate against an allowlist, and pass arguments without a shell.

**Treating URL encoding as protection.** It belongs to one event source and is not validation.

**Copying a tutorial execution role.** Scope actions and resources to what the function uses before production.

**Putting credentials in function environment variables or state.** Anyone allowed to read the function's configuration or the state file can read them, and encryption at rest doesn't change that; use a secrets service or ephemeral values.

**Fixing drift by silently re-applying.** A drift item is a change someone made; find out why before reverting or adopting it.

## Try it

This exercise takes about 40 minutes. Parts 1, 2, 4 and 5 run in `~/m23lab/serverless`, Part 3 in `~/m23lab/iac`, Part 6 reads `~/m23lab/tofu`, and Part 7 runs in `~/m23lab/scan`; each block changes into its folder itself. They reuse files the worked examples made. If a part stops with `No such file or directory` or `ModuleNotFoundError`, rerun that section's worked-example blocks in order, then the part. Every part writes its files with `>`, not `>>`, so running a part twice gives the same result. Part 8 is writing only.

**Part 1: Decode before you use the key**

Purpose: see why a handler must decode the key before it uses it.

Do: create a file named `q4 report.csv`. A real S3 event would carry its key as `q4+report.csv`, so pass that to both handlers.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/serverless
# Make an upload whose name has a space: q4 report.csv
printf 'FAKE,q4\n' > 'uploads/q4 report.csv'
# Call version 1 with the key written q4+report.csv (+ stands for the space)
python3 invoke.py handler_v1 'q4+report.csv'
# Call version 2 with the same key
python3 invoke.py handler_v2 'q4+report.csv'
)
```
```text
key in event: q4+report.csv
result: {"indexed": ["wc: uploads/q4+report.csv: No such file or directory"]}
key in event: q4+report.csv
result: {"indexed": ["1 uploads/q4 report.csv"]}
```

Expected: v1 reports `No such file or directory` for `uploads/q4+report.csv`, and v2 counts 1 line in `uploads/q4 report.csv`. Explain the difference.

If it differs: a `ModuleNotFoundError` means a handler file is missing; rerun the two handler worked-example blocks in order, then this part.

**Part 2: Test the allowlist's edges**

Purpose: check that `handler_v2.py` refuses the keys an attacker would try next, after decoding them.

Do: send four encoded keys: one ending in an encoded newline (`%0A`), one that decodes to `../invoke.py`, one starting with `-`, and one holding an encoded NUL byte (`%00`).

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/serverless
# For each tricky key: an encoded newline (%0A), an encoded slash with .. (%2F), one that looks like an option (-n), an encoded NUL byte (%00)
for k in 'report.csv%0A' '..%2Finvoke.py' '-n' 'q4%00.csv'; do
  # Call version 2 with that key
  python3 invoke.py handler_v2 "$k"
done
)
```
```text
key in event: report.csv%0A
rejected: object key not allowed: 'report.csv\n'
key in event: ..%2Finvoke.py
rejected: object key not allowed: '../invoke.py'
key in event: -n
rejected: object key not allowed: '-n'
key in event: q4%00.csv
rejected: object key not allowed: 'q4\x00.csv'
```

Expected: four `rejected:` lines and no `result:` line, so nothing reached `wc`.

If it differs: if the first key prints a `result:` line, your `handler_v2.py` is an older copy that used `match`; rerun the `handler_v2.py` worked-example block, which overwrites it, then this part.

**Part 3: A second day of drift**

Purpose: tell drift that was fixed apart from new drift.

Do: build `actual-2.json`, a copy of `actual.json` in which the console rule is gone but someone turned off versioning on the research bucket, then run the drift check against it. The block writes a new file and leaves `actual.json` alone.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/iac
# Write actual-2.json: the database rule put back, but versioning turned off on the research bucket
python3 - <<'EOF'
import json
a = json.load(open('actual.json'))
a['sg-db']['ingress'] = [{"port": 5432, "source": "sg-web"}]
a['ns-research-example']['versioning'] = False
json.dump(a, open('actual-2.json', 'w'), indent=1)
EOF
# Look for drift again
python3 drift.py desired.json actual-2.json
)
```
```text
DRIFT ns-research-example.versioning is False, want True -> plan: set
drift items: 1
```

Expected: one drift item, for `ns-research-example.versioning`.

If it differs: if the `0.0.0.0/0` item appears too, the edit to the copy did not run; if `drift.py` is missing, rerun the find-drift worked-example block, then this part.

**Part 4: Review a proposed role**

Purpose: apply the role check to a teammate's proposal for a version that also writes an index table.

Do: write `role-v3.json` and check it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/serverless
# Write role-v3.json: get and put on every resource, and every DynamoDB action on one table
cat > role-v3.json <<'EOF'
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "*"},
  {"Effect": "Allow", "Action": "dynamodb:*", "Resource": "arn:aws:dynamodb:us-west-2:111122223333:table/upload-index"}]}
EOF
# Check it
python3 role_check.py role-v3.json
)
```
```text
role-v3.json: 2 flag(s)
  statement 0: Resource "*" for s3:GetObject, s3:PutObject
  statement 1: action dynamodb:* grants a whole service
```

Expected: two flags, `Resource "*"` on the two S3 actions and `dynamodb:*` as a whole service. Say how you would narrow each.

If it differs: if `role_check.py` is missing, rerun the execution-role worked-example block, then this part.

**Part 5: A grant written the other way round**

Purpose: see how the checker treats `NotAction` and `Deny`, which a quick read of a policy often gets wrong.

Do: write `role-v4.json`, with an `Allow` that uses `NotAction` for `iam:*` on every resource and a `Deny` of `s3:*`, then check it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/serverless
# Write role-v4.json: allow everything but IAM (NotAction), then a Deny on all of S3
cat > role-v4.json <<'EOF'
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
  {"Effect": "Deny", "Action": "s3:*", "Resource": "*"}]}
EOF
# Check it
python3 role_check.py role-v4.json
)
```
```text
role-v4.json: 2 flag(s)
  statement 0: NotAction allows every action it does not list
  statement 0: Resource "*" for NotAction
```

Expected: statement 0 is flagged for `NotAction` and for `Resource "*"`; statement 1, the `Deny`, is not flagged. Write one sentence saying what statement 0 actually allows.

If it differs: a `KeyError: 'Action'` traceback means your `role_check.py` is an older copy that assumed every statement has `Action`; rerun the execution-role worked-example block, which rewrites it, then this part.

**Part 6: Search a real state file**

Purpose: run the state check on the `terraform.tfstate` that OpenTofu wrote, where the password sits inside nested lists instead of at the top level.

Do: run the block. It needs the OpenTofu worked example and the find-drift worked example to have run.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab
# If there is no OpenTofu state yet, say so and end the block without an error
[ -f tofu/terraform.tfstate ] || { echo "No OpenTofu state yet: run the OpenTofu worked example first (it needs tofu installed)"; exit 0; }
# If state_check.py is not there yet, say so and end the block without an error
[ -f iac/state_check.py ] || { echo "No state_check.py yet: run the find-drift worked example first"; exit 0; }
# Run the secret check on OpenTofu's real state file
python3 iac/state_check.py tofu/terraform.tfstate
)
```
```text
SECRET IN STATE: resources.1.instances.0.attributes.input.value.master_password (25 characters, value not shown)
SECRET IN STATE: resources.1.instances.0.attributes.input.type.1.master_password (6 characters, value not shown)
SECRET IN STATE: resources.1.instances.0.attributes.output.value.master_password (25 characters, value not shown)
SECRET IN STATE: resources.1.instances.0.attributes.output.type.1.master_password (6 characters, value not shown)
```

Expected: four `SECRET IN STATE` lines whose paths start with `resources.` and end in `master_password`: two of 25 characters and two of 6. Compare them with the `2` that `grep -c` printed in the OpenTofu worked example, and work out what the two 6-character ones are.

If it differs: if the block prints the OpenTofu reminder, you don't have OpenTofu or skipped that block; read this part's captured output instead. If it prints nothing at all, your `state_check.py` is an older copy that did not look inside lists; rerun the find-drift worked-example block, then this part.

**Part 7: Scan a bad configuration, fix it and scan again**

Purpose: run the review loop a pipeline runs on every change: scan, fix, scan again, and decide what is left. The bad configuration has the three classic cloud mistakes in it: a public bucket, a database port open to the internet and an IAM policy that allows everything.

Do: read `bad/main.tf` and `fixed/main.tf` in the block first and list what changed between them. Then run the block. It scans `bad/` with checkov's own checks, scans it again with Northstar's own check from `policies/open_ingress.yaml`, then scans `fixed/` with both. It needs checkov from the checkov worked example; without it, the block prints a reminder and stops. Nothing is applied and no provider is installed: checkov reads the files as text.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so sort orders lines byte by byte, giving the captured order on every machine
export LC_ALL=C
# Keep the path of checkov in its venv in CK
CK=~/checkov-venv/bin/checkov
# If checkov is not installed, say so and end the block without an error
[ -x "$CK" ] || { echo "checkov is not installed: run the install lines in the checkov worked example, then run this block again"; exit 0; }
# Start from an empty ~/m23lab/scan folder with bad, fixed and policies subfolders, and work in it
rm -rf ~/m23lab/scan && mkdir -p ~/m23lab/scan/bad ~/m23lab/scan/fixed ~/m23lab/scan/policies && cd ~/m23lab/scan
# Write bad/main.tf: an export bucket made public, the database group open to the internet, and a policy that allows every action on every resource
cat > bad/main.tf <<'EOF'
# EXAMPLE for review only. Never applied: no provider is installed for it and no account exists.
resource "aws_s3_bucket" "exports" {
  bucket = "ns-research-exports-example"
}

resource "aws_s3_bucket_public_access_block" "exports" {
  bucket                  = aws_s3_bucket.exports.id
  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "exports" {
  bucket = aws_s3_bucket.exports.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.exports.arn}/*"
    }]
  })
}

resource "aws_security_group" "db" {
  name        = "sg-db"
  description = "FAKE research database access"
  vpc_id      = "vpc-0fake0example"

  ingress {
    description = "added during the outage"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "admin access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "deployer" {
  name        = "deployer-temp"
  description = "FAKE policy left over from a migration"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
EOF
# Write policies/open_ingress.yaml: Northstar's own check; a security group passes only if no ingress rule allows 0.0.0.0/0, whatever the port
cat > policies/open_ingress.yaml <<'EOF'
metadata:
  id: "CKV2_NS_1"
  name: "Northstar: no security group ingress from 0.0.0.0/0 on any port"
  category: "NETWORKING"
definition:
  not:
    cond_type: "attribute"
    resource_types:
      - "aws_security_group"
    attribute: "ingress.*.cidr_blocks"
    operator: "contains"
    value: "0.0.0.0/0"
EOF
# Write fixed/main.tf: all four public access blocks on, the policy limited to one partner account and the share/ prefix, versioning on, the database reachable only from the web tier, and the deployer limited to one bucket; one accepted finding is suppressed with its reason
cat > fixed/main.tf <<'EOF'
# EXAMPLE for review only. Never applied: no provider is installed for it and no account exists.
resource "aws_s3_bucket" "exports" {
  #checkov:skip=CKV_AWS_144:Research exports stay in one region by policy; pwalsh accepted this on 2026-12-18
  bucket = "ns-research-exports-example"
}

resource "aws_s3_bucket_versioning" "exports" {
  bucket = aws_s3_bucket.exports.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "exports" {
  bucket                  = aws_s3_bucket.exports.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "exports" {
  bucket = aws_s3_bucket.exports.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PartnerReadsShare"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::111122223333:root" }
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.exports.arn}/share/*"
    }]
  })
}

resource "aws_security_group" "db" {
  name        = "sg-db"
  description = "FAKE research database access"
  vpc_id      = "vpc-0fake0example"

  ingress {
    description     = "portal web tier"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = ["sg-0fake0web"]
  }
}

resource "aws_iam_policy" "deployer" {
  name        = "deployer-temp"
  description = "FAKE policy: the export job reads and writes one bucket"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:PutObject"]
      Resource = "${aws_s3_bucket.exports.arn}/*"
    }]
  })
}
EOF
# Define scan: run checkov on folder $1 (Terraform checks, nothing downloaded, failed checks only, no snippets) plus any extra options, save the report as $1.txt, then print the summary line and the exit code
scan() { d=$1; shift; "$CK" -d "$d" --framework terraform --skip-download --quiet --compact "$@" > "$d.txt" 2>&1 && rc=0 || rc=$?; grep '^Passed checks' "$d.txt"; echo "exit code $rc"; }
# Print a heading
echo "--- bad/ with checkov's own checks"
# Scan bad/
scan bad
# Count the failed checks per resource (uniq -c puts the count first)
awk '/FAILED for resource:/ {print $NF}' bad.txt | sort | uniq -c
# Print how many report lines mention 5432 (|| true keeps a count of 0 from stopping the block)
echo "failed checks that mention port 5432: $(grep -c 5432 bad.txt || true)"
# Print a heading
echo "--- bad/ again, with Northstar's check added"
# Scan bad/ again with the policies folder as extra checks (bad/ is rescanned, so bad.txt is overwritten)
scan bad --external-checks-dir policies
# Show Northstar's check and the resource it failed, without the leading tab
grep -A1 '^Check: CKV2_NS_1' bad.txt | sed 's/^\t//'
# Print a heading
echo "--- fixed/ with both"
# Scan fixed/ with the extra checks
scan fixed --external-checks-dir policies
# Print each remaining failed check's resource and title, sorted, cut to 118 characters
awk '/^Check:/ {c = substr($0, 8)} /FAILED for resource:/ {print $NF "  " c}' fixed.txt | sort | cut -c1-118
# Run only the suppressed check on fixed/, without --quiet so skipped results show, and print its result and the reason written in the code
"$CK" -d fixed --framework terraform --skip-download --compact --check CKV_AWS_144 2>&1 | grep -E '^Check:|SKIPPED|Suppress comment' | sed 's/^\t//'
)
```
```text
--- bad/ with checkov's own checks
Passed checks: 10, Failed checks: 23, Skipped checks: 0
exit code 1
      9 aws_iam_policy.deployer
      7 aws_s3_bucket.exports
      1 aws_s3_bucket_policy.exports
      4 aws_s3_bucket_public_access_block.exports
      2 aws_security_group.db
failed checks that mention port 5432: 0
--- bad/ again, with Northstar's check added
Passed checks: 10, Failed checks: 24, Skipped checks: 0
exit code 1
Check: CKV2_NS_1: "Northstar: no security group ingress from 0.0.0.0/0 on any port"
FAILED for resource: aws_security_group.db
--- fixed/ with both
Passed checks: 28, Failed checks: 5, Skipped checks: 1
exit code 1
aws_s3_bucket.exports  CKV2_AWS_61: "Ensure that an S3 bucket has a lifecycle configuration"
aws_s3_bucket.exports  CKV2_AWS_62: "Ensure S3 buckets should have event notifications enabled"
aws_s3_bucket.exports  CKV_AWS_145: "Ensure that S3 buckets are encrypted with KMS by default"
aws_s3_bucket.exports  CKV_AWS_18: "Ensure the S3 bucket has access logging enabled"
aws_security_group.db  CKV2_AWS_5: "Ensure that Security Groups are attached to another resource"
Check: CKV_AWS_144: "Ensure that S3 bucket has cross-region replication enabled"
SKIPPED for resource: aws_s3_bucket.exports
Suppress comment: Research exports stay in one region by policy; pwalsh accepted this on 2026-12-18
```

Expected: the lines above. Then answer three questions in your notes: which of the 23 failed checks on `bad/` are the public bucket, the open port and the wildcard policy; why the 5432 rule appears only in the second scan; and whether `fixed/` is ready to merge, given that checkov still exits 1.

If it differs: the reminder line means checkov isn't installed in `~/checkov-venv`; read the captured output instead. If the counts differ, check `checkov 3.4.3` with `~/checkov-venv/bin/checkov --version`: another release ships different checks, so its counts and IDs differ. `No such file or directory` for `policies` means the block was cut short: run it again, since it starts from an empty folder.

**Part 8: Write the drift decision note for Pat**

Purpose: practice the part no tool does: turning a drift alert into a decision someone else can make.

Do: in a text file or on paper, write five short lines about the December 10 console rule: what changed (the drift item from `drift.py`), the evidence (that line, and exit code 2 from the OpenTofu plan), the risk if it stays, the two options (revert, or adopt a narrower rule into the code through review), and the question that must be answered first and who answers it. No command is needed.

Expected: five lines that a reader who never saw your terminal can act on, ending with a decision for Pat, not for you.

If it differs: if your note only says "remove the rule", add why it was added (the outage) and who must confirm the database still works without it; re-applying without asking is one of the common mistakes above.

## Summary

- A serverless function runs on events; every event field is untrusted input, whatever service created it.
- Decode and validate event data, and never pass it through a shell or into a query string.
- The execution role sets what any code in the function can do; scope it before production.
- IaC turns configuration into reviewable files; a scheduled plan detects drift from changes made outside the code.
- State files can hold secrets in plain text; encrypt, version and restrict them, and keep secrets out with ephemeral values.
- OpenTofu showed both findings for real: exit code 2 on drift and a password in plain text in the state file. checkov failed 13 settings and still missed the open database port.
- A scanner's list is the start of a review: add your own checks for the gaps that matter to you, fix and rescan, and write down why each remaining finding is accepted.

### Key terms

- **Serverless function:** code a cloud provider runs on demand in response to events, without the customer managing servers.
- **Execution role:** the IAM role a serverless function runs as, which sets what the function's code can do.
- **Infrastructure as code (IaC):** describing cloud resources in files that a tool reads to create and change them.
- **State file:** an IaC tool's record of the resources it manages and their last known attributes, which may include secrets.

## Check your answers

1. **The uploader chose the file name.** The event carries user-controlled text no matter which service delivers it.
2. **Allowlist validation and running without a shell.** Either one blocks the `;` payload; together they cover each other's mistakes.
3. **Other flaws may still let code run.** The role limits what any injected or buggy code can reach.
4. **`sensitive` only hides the value in output.** HashiCorp documents that it still goes into state; ephemeral values or write-only arguments keep it out.
5. **The real resources no longer match the code.** Pat, as the owner of risk decisions, decides whether to revert the change or adopt it into the code.

**Try it answers.**

1. The run printed `wc: uploads/q4+report.csv: No such file or directory` for v1 and `1 uploads/q4 report.csv` for v2. **v1 never decoded the key.** It failed on a legitimate file, which shows that correct decoding is a correctness issue as well as a security one; v2's `unquote_plus` turned `+` back into a space and the allowlist accepted it.
2. **Decode first, then validate the whole key.** `unquote_plus` turned the four keys into a name ending in a newline, `../invoke.py`, `-n` and a name holding a NUL byte, and `fullmatch` refused each one because the pattern allows no newline, no `/`, no leading `-` and no NUL. Checking the encoded text instead would have checked `%2F`, not `/`.
3. The run printed `DRIFT ns-research-example.versioning is False, want True -> plan: set` and one drift item. **The rule removal returned that resource to its desired state; the versioning change is new drift.** Versioning protects against overwrites and deletes, so this is worth asking about before a plan turns it back on.
4. The run printed two flags: `Resource "*"` for `s3:GetObject, s3:PutObject`, and `dynamodb:*` on the index table. **Both are broader than the job.** Limit the S3 actions to the uploads bucket and the table actions to the few the function calls.
5. **Statement 0 grants almost everything.** An `Allow` with `NotAction` for `iam:*` allows every action in every other service, on every resource, so it is broader than `s3:*`. The checker skips the `Deny` because it removes permission; a real review still reads it, since an explicit deny wins over any allow, as [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3) showed.
6. **Real state nests its secrets, and a name-based check also finds look-alikes.** OpenTofu keeps resources in lists, so the password sits several levels down. The run printed four lines. The two of 25 characters, under `input.value` and `output.value`, are the password itself, which matches the `2` from `grep -c`. The two of 6 characters, under `input.type` and `output.type`, are the word `string`: OpenTofu also stores each value's type under the same key name. Because the checker reads key names only, it flags those too, so a person still reads each hit. A checker that walked only objects would have printed nothing, which looks exactly like a clean result.
7. The run printed 23 failed checks on `bad/`, 24 with Northstar's check, and 5 failed, 28 passed and 1 skipped on `fixed/`.

    **The scan found the three mistakes, missed one rule, and the last five are a policy decision.** The public bucket is CKV_AWS_53 to CKV_AWS_56 on the public access block and CKV_AWS_70 on the bucket policy's `Principal "*"`; the open port is CKV_AWS_24, for port 22 only; the wildcard policy is CKV_AWS_62 and CKV_AWS_63 and the other seven IAM checks on `aws_iam_policy.deployer`. Port 5432 open to `0.0.0.0/0` showed up only once Northstar's own check, CKV2_NS_1, was added, because checkov's built-in ingress checks name particular ports, as the checkov worked example found.

    On `fixed/` the exposure is gone. The five left are lifecycle rules, event notifications, a KMS key instead of S3's default encryption, access logging and the group not yet attached to a database, and the suppressed one is replication to a second region. Checkov still exits 1, so a pipeline that blocks on any failure would stop this merge.

    Each of the five needs the same treatment as CKV_AWS_144: fix it, or record the reason and who accepted it, in the code, where the next reviewer sees it. A suppression with no reason, or one a person never agreed to, hides a finding instead of deciding it.
8. **Example note.** "Drift: sg-db allows 5432 from 0.0.0.0/0 (drift.py: extra rule, plan: remove; OpenTofu plan exit code 2). Added in the console during the December 10 outage, outside review. Risk: the research database port is open to the internet. Options: revert to the reviewed rule, or adopt a rule limited to what needed access, through a pull request. Question for the person who made the change, before Pat decides: what needed access during the outage, and does it still?" The decision belongs to Pat; your note makes it an informed one.

## Sources and further reading

Sources checked as of November 19, 2026; OpenTofu's release and advisories on January 1, 2027; the two checkov documentation pages for Try it Part 7 on December 18, 2026. The handler, events, roles, configurations and state are made-up teaching data. No cloud provider was contacted: OpenTofu managed a local folder, and checkov only read a file.

- Sysdig, [SCARLETEEL: Operation leveraging Terraform, Kubernetes, and AWS for data theft](https://sysdig.com/blog/cloud-breach-terraform-data-theft/) (February 28, 2023): credentials in Lambda environment variables, a Terraform state file with a clear-text key, and attempts to stop CloudTrail.
- AWS Lambda Developer Guide, [Invoking Lambda functions](https://docs.aws.amazon.com/lambda/latest/dg/lambda-invocation.html): triggers, event source mappings, synchronous and asynchronous invocation.
- AWS Lambda Developer Guide, [Define Lambda function handler in Python](https://docs.aws.amazon.com/lambda/latest/dg/python-handler.html): the event and context arguments.
- AWS Lambda Developer Guide, [Defining Lambda function permissions with an execution role](https://docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html): what the role is and trimming it before production.
- Amazon S3 User Guide, [Event message structure](https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-content-structure.html): the Records layout and URL-encoded object keys.
- HashiCorp, [Manage sensitive data in your configuration](https://developer.hashicorp.com/terraform/language/state/sensitive-data): secrets in state, backend encryption, access control, ephemeral values and the limits of `sensitive`.
- OpenTofu, [release v1.13.14](https://github.com/opentofu/opentofu/releases/tag/v1.13.14) (December 28, 2026; marked Latest on January 1, 2027): the build used here. Its `init`, `validate`, `plan -detailed-exitcode` and `apply` output above is from that build with the `hashicorp/local` provider 2.9.1.
- OpenTofu, security advisories [GHSA-6v8p-grxf-g7q5](https://github.com/opentofu/opentofu/security/advisories/GHSA-6v8p-grxf-g7q5) (December 17, 2026), [GHSA-3mc8-9hxh-qf8w](https://github.com/opentofu/opentofu/security/advisories/GHSA-3mc8-9hxh-qf8w) (December 22, 2026) and [GHSA-9jm2-7fph-28cr](https://github.com/opentofu/opentofu/security/advisories/GHSA-9jm2-7fph-28cr) (December 28, 2026), read January 1, 2027: third-party modules can read files and send their content during module installation; affected from 1.8.0; in the 1.13 line, 1.13.14 closes the last known way around the fix.
- Prisma Cloud (Palo Alto Networks), [checkov on PyPI](https://pypi.org/project/checkov/) (pinned here at 3.4.3, released November 2, 2026; the newest on PyPI on November 13, 2026 was 3.4.5, from November 12): the static scanner used here; the check IDs and names above are its own output.
- HashiCorp, [terraform plan command](https://developer.hashicorp.com/terraform/cli/commands/plan): comparing configuration with remote objects, refresh-only mode and `-detailed-exitcode`.
- OpenTofu, [Installing OpenTofu from GitHub Releases](https://opentofu.org/docs/intro/install/standalone): the SHA256SUMS file and verifying its cosign signature.
- OpenTofu, [State and Plan Encryption](https://opentofu.org/docs/language/state/encryption/) and [What's new in OpenTofu 1.7?](https://opentofu.org/docs/v1.7/intro/whats-new/): encrypting state and plan files, introduced in 1.7.
- HashiCorp, [Backend Type: s3](https://developer.hashicorp.com/terraform/language/backend/s3): the recommendation to enable bucket versioning for state recovery.
- AWS Lambda Developer Guide, [Working with Lambda environment variables](https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html) and [Securing Lambda environment variables](https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars-encryption.html): encryption at rest, plain-text values from `get-function-configuration`, and Secrets Manager for credentials.
- Amazon EC2 User Guide, [Use the Instance Metadata Service to access instance metadata](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html): IMDSv2 session tokens and the default hop limit of 1.
- checkov, [CLI Command Reference](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html): `--skip-download`, `--framework`, `--compact` and `--quiet`; and [AWS Terraform resource checks](https://github.com/bridgecrewio/checkov/tree/main/checkov/terraform/checks/resource/aws): the security group ingress checks for ports 22, 3389, 80 and all ports.
- checkov, [Create Custom Policy - YAML - Attribute Check and Composite](https://www.checkov.io/3.Custom%20Policies/YAML%20Custom%20Policies.html) (read December 18, 2026): the `metadata` and `definition` sections, `cond_type: attribute`, the `contains` operator, `*` over list items and the `not` block; and [Suppressing and Skipping Policies](https://www.checkov.io/2.Basics/Suppressing%20and%20Skipping%20Policies.html) (read December 18, 2026): the `checkov:skip=<check_id>:<suppression_comment>` comment inside a resource and the `--check` option. Try it Part 7's counts and check names are checkov 3.4.3's own output.

---

Previous: [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5)

[Module 23 overview](00_Module_overview.md)

Next: [Cloud incident response and cleanup](23-07_cloud-ir.md) (Lesson 23.7)
