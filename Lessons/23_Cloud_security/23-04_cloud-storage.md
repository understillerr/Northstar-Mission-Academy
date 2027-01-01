# Lesson 23.4: Cloud storage and databases

Module 23: Cloud security · about 115 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On September 17, 2017, UpGuard researcher Chris Vickery found four Amazon S3 buckets belonging to the consulting firm Accenture that were configured for public access. Anyone who typed a bucket's web address into a browser could download what was inside. According to UpGuard's report, that included API secrets, certificates, decryption keys, VPN keys used in production, a database backup with tens of thousands of plaintext passwords, and a plaintext master access key for the company's AWS Key Management Service account. Accenture secured the buckets the day after it was notified. It was one of a long run of public-bucket exposures that year.

Storage is where cloud data actually lives, and its access settings are the last control between the data and the internet. AWS announced in December 2022, and rolled out from April 2023, new defaults for S3: every new bucket has public access blocked and ACLs disabled unless someone deliberately changes that. Defaults help. They do not review a bucket that was made public on purpose and forgotten, a sharing link that never expires, or a database snapshot shared with every AWS account. Those are what Northstar's review has to catch.

## Before you start

- Recall encryption at rest and in transit from [Encryption at rest and in transit](../09_Cryptography_and_PKI/09-07_data-encryption.md) (Lesson 9.7) and key handling from [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6).
- Complete [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3): a bucket policy is a resource-based policy, read with the same rules. Its Before you start installs `~/m23lab/venv`, which this lesson uses too.
- Recall backups, RTO and RPO from [Backups, RTO and RPO](../13_Security_architecture_and_resilience/13-05_backups.md) (Lesson 13.5).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, curl and the venv from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3)'s Before you start (moto 5.2.5 and boto3 1.43.126). Every captured output below was confirmed byte for byte on Ubuntu 24.04.5 LTS under WSL2 on January 1, 2027, with Python 3.12.3, curl 8.5.0, moto 5.2.5 and boto3 1.43.126 (both pinned; boto3 releases almost daily, so 1.43.126 is not the newest).

    The Azure review block was run as printed on November 28, 2026 on Ubuntu 22.04.5 LTS with Python 3.10.12; it needs only the system `python3`. The SeaweedFS worked example and Try it Part 5 download SeaweedFS 4.60 once into your home folder (about 55 MB, no sudo, no account) with the lines shown there, and were run as printed on January 1, 2027 on Ubuntu 24.04.5 LTS with Python 3.12.3, curl 8.5.0 and the same venv. Without SeaweedFS those two blocks print a reminder and stop; read their captured output.

All data is fake and labeled. The teaching object store listens only on `127.0.0.1:23400`, starts in its block and stops when the block ends. The S3 calls run against moto's in-process emulator or a SeaweedFS server on `127.0.0.1:8333` that starts and stops in its block, so no request reaches AWS. The database settings are a JSON description, not a real database.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain how object storage is exposed: public policies, ACLs and shared links.
- Show how a signed, expiring link grants access and why tampering and expiry break it.
- Check a bucket's public status and Block Public Access with real S3 API calls, watch a local S3 server enforce a bucket policy, and state where each differs from AWS.
- Review an Azure storage account's anonymous access and SAS links, and say how each link would be revoked.
- Review a managed database's exposure, encryption, backups, deletion protection and snapshot sharing.

## Storage and databases

### The problem

Dana's (`dana`) research data is moving to cloud storage, and the research database to a managed PostgreSQL service. The plan says the bucket is "private" and the database is "managed." Jordan Lee (`jlee`) needs evidence for each claim: who can read the bucket, how a researcher at a partner site gets one file, and whether the database or its snapshots can be reached or restored by anyone outside Northstar.

### Object storage and how it gets exposed

**Object storage** keeps data as whole objects, each a key plus its bytes and metadata, in a flat container called a bucket, reached through a web API rather than a mounted disk. Amazon S3, Azure Blob Storage and Google Cloud Storage all work this way. Because every object has a URL, the access settings decide everything.

In S3, three settings decide who can read a bucket.

- A **bucket policy** is a resource-based policy attached to the bucket, using the IAM grammar from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3); a statement with `"Principal": "*"` and no limiting `Condition` grants that action to anyone, signed in or not. AWS counts a `"*"` statement as not public when a condition pins it to fixed values, such as one named VPC, and a grant to one fixed account is not public either.
- Access control lists (ACLs) are an older per-bucket and per-object grant system. Since April 2023, new buckets get the Object Ownership setting called bucket owner enforced, which is what "ACLs disabled" means: the bucket owner owns every object, ACLs no longer affect access, requests to set them fail, and only policies decide who can read.
- Block Public Access is a set of four overrides at the account, bucket or access point level, and since November 2025 it can also be enforced for every account in an AWS organization from one policy. AWS documents them: `BlockPublicAcls` and `IgnorePublicAcls` stop public ACLs from being set or honored, `BlockPublicPolicy` rejects bucket policies that would grant public access, and `RestrictPublicBuckets` limits buckets that already have a public policy to AWS services and the owner's account.

When levels disagree, the most restrictive combination applies. Since April 2023, all four are on for new buckets.

Azure Blob Storage has its own versions of these controls, with different names and one important difference in how a shared link is cut off early. "Azure Blob Storage: anonymous access and SAS", after the S3 examples below, works through them.

Encryption is the other default to know. Since January 5, 2023, S3 has encrypted every new object at rest with SSE-S3 (server-side encryption with keys that S3 manages), at no extra cost. That is encryption at rest as [Encryption at rest and in transit](../09_Cryptography_and_PKI/09-07_data-encryption.md) (Lesson 9.7) taught it: it protects the stored bytes, but S3 decrypts for anyone it lets read, so a public bucket still hands out plaintext. SSE-KMS instead uses a key in AWS KMS, the key management service from [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6), and that key's key policy is a second access control: to download the object, a reader needs permission on the bucket and `kms:Decrypt` on the key.

### Sharing one object without making the bucket public

A partner researcher needs one file for a week. Making the bucket public would give it to everyone. The usual answer is a **presigned URL**: a link that carries a signature made with the signer's credentials and an expiry time, so whoever holds it can perform one specific request until it expires. AWS documents that the URL uses the credentials of whoever generated it and can do only what that signer is allowed to do. The signer picks the expiry: up to 12 hours from the S3 console, and up to 7 days with the AWS CLI or an SDK when an IAM user's long-term keys sign it with AWS Signature Version 4 (SigV4), AWS's request-signing scheme. A URL signed with temporary credentials, such as a role's session, stops working when those credentials expire, even if its own expiry is later, and any presigned URL stops working when the credential that signed it is revoked, deleted or deactivated.

That design has consequences. The link is a bearer credential: anyone who gets a copy, from a forwarded email or a log file, can use it. Its power is the signer's power, so a link signed by an over-privileged identity is only limited by the request it names. Short expiry and a narrowly scoped signer are the controls, and deactivating the credential that signed a link is how you cut off a link already sent.

### Worked example: a teaching object store with signed links

`objstore.py` serves one fake bucket on `127.0.0.1:23400`. A `public_read` switch in `bucket.json` stands in for a public policy. Signed links are made by `link.py` with HMAC-SHA256 over the object key and the expiry time, using a secret only the store knows. That is the same idea as a presigned URL, deliberately simplified: it is not AWS Signature Version 4 and S3 would reject it.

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

This first block only checks the venv. The S3 emulator example further down is the one that uses it; the object store runs on the system `python3`. Without the venv, this block prints `No venv yet: ...` and stops inside its `( ... )`, so your terminal stays open. Everything else still runs except two blocks: the `s3_review.py` example and Try it Part 3 stop with `bash: ../venv/bin/python: No such file or directory`. Read the captured outputs under those two blocks instead.

Here is how the next block works. Each `cat > file <<'EOF'` ... `EOF` is a heredoc: it writes the lines between the markers into the file exactly as typed, and the quotes around the first `EOF` stop the shell from expanding `$` inside. `source ./start-store.sh` runs that helper inside the block, so its function and trap stay in effect. It starts `objstore.py` in the background with `&` and saves its process ID from `$!`; the EXIT trap from [Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2) stops the store when the block's subshell ends, even after an error. The loop waits up to 5 seconds for the store to write `READY` to `store.log` and accept a TCP connection (Bash treats `/dev/tcp/127.0.0.1/23400` as "connect to that port"), and `kill -0` checks that the store is still alive without sending it a real signal. `get` fetches one path with curl: `--noproxy '*'` keeps any proxy out of a local request, `-s` hides progress, `-m 3` gives up after 3 seconds, `-o body.txt` saves the reply body, and `-w '%{http_code}'` prints the HTTP status, which `get` shows beside the body.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folders ~/m23lab/storage and its objects subfolder if they are not there yet, then work in ~/m23lab/storage
mkdir -p ~/m23lab/storage/objects && cd ~/m23lab/storage
# Put a fake object index.html in the bucket folder
printf 'FAKE portal page\n' > objects/index.html
# Put a fake object cohort.csv in the bucket folder
printf 'FAKE research cohort row\n' > objects/cohort.csv
# Set the bucket's public_read switch to off
printf '{"public_read": false}\n' > bucket.json
# Write objstore.py: a teaching object store on 127.0.0.1:23400 with a public_read switch and HMAC-signed links (the idea of a presigned URL, not AWS SigV4)
cat > objstore.py <<'EOF'
"""Teaching object store on 127.0.0.1:23400. One bucket, a public_read switch, and signed links
made with HMAC-SHA256 over 'key|expires'. This shows the IDEA of a presigned URL.
It is NOT AWS Signature Version 4 and not compatible with S3."""
import hashlib, hmac, http.server, json, time
from pathlib import Path
from urllib.parse import urlparse, parse_qs
SECRET = b'FAKE-signing-secret-for-lab-only'
def sign(key, expires):
    return hmac.new(SECRET, ('%s|%d' % (key, expires)).encode(), hashlib.sha256).hexdigest()
class Store(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, code, text):
        b = (text + '\n').encode()
        self.send_response(code); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urlparse(self.path); key = u.path.lstrip('/'); q = parse_qs(u.query)
        obj = Path('objects') / key
        if '/' in key or not obj.is_file(): return self.reply(404, 'NoSuchKey')
        if 'sig' in q:
            exp = int(q['expires'][0])
            if not hmac.compare_digest(q['sig'][0], sign(key, exp)): return self.reply(403, 'SignatureDoesNotMatch')
            if time.time() > exp: return self.reply(403, 'Request has expired')
            return self.reply(200, obj.read_text().strip())
        if json.loads(Path('bucket.json').read_text())['public_read']: return self.reply(200, obj.read_text().strip())
        self.reply(403, 'AccessDenied')
if __name__ == '__main__':
    srv = http.server.HTTPServer(('127.0.0.1', 23400), Store)
    print('READY', flush=True)
    srv.serve_forever()
EOF
# Write link.py: prints a signed link path for a key, valid for a number of seconds (negative = already expired)
cat > link.py <<'EOF'
"""Print a signed link path for KEY valid for SECONDS (negative = already expired)."""
import sys, time
from objstore import sign
key, seconds = sys.argv[1], int(sys.argv[2])
exp = int(time.time()) + seconds
print('/%s?expires=%d&sig=%s' % (key, exp, sign(key, exp)))
EOF
# Write start-store.sh: starts the store in the background, waits until it answers, stops it when the block ends, and defines get (fetch a path, print the body and HTTP status)
cat > start-store.sh <<'EOF'
python3 -u objstore.py > store.log 2>&1 & storepid=$!
trap 'kill "$storepid" 2>/dev/null || true; wait "$storepid" 2>/dev/null || true' EXIT
for attempt in $(seq 1 50); do
  if grep -qx READY store.log 2>/dev/null && (echo > /dev/tcp/127.0.0.1/23400) 2>/dev/null; then break; fi
  kill -0 "$storepid" 2>/dev/null || { echo 'store failed to start'; exit 1; }
  sleep 0.1
done
get() { code=$(curl --noproxy '*' -s -m 3 -o body.txt -w '%{http_code}' "http://127.0.0.1:23400$2"); printf '%-28s %s (HTTP %s)\n' "$1" "$(cat body.txt)" "$code"; }
EOF
# Start the store and load the get function into this shell
source ./start-store.sh
# Fetch cohort.csv with no signature while the bucket is private
get 'anonymous, private:' /cohort.csv
# Fetch it with a signed link valid for 300 seconds
get 'signed link, 300 s:' "$(python3 link.py cohort.csv 300)"
# Keep a valid 300-second link for cohort.csv in good
good=$(python3 link.py cohort.csv 300)
# Reuse that link's signature for index.html instead (sed swaps the object name)
get 'signed link, key changed:' "$(echo "$good" | sed 's#^/cohort.csv#/index.html#')"
# Fetch with a link that expired 60 seconds ago
get 'signed link, expired:' "$(python3 link.py cohort.csv -60)"
# Turn public_read on
printf '{"public_read": true}\n' > bucket.json
# Fetch cohort.csv with no signature again
get 'anonymous, public_read:' /cohort.csv
# Turn public_read back off
printf '{"public_read": false}\n' > bucket.json
)
```
```text
anonymous, private:          AccessDenied (HTTP 403)
signed link, 300 s:          FAKE research cohort row (HTTP 200)
signed link, key changed:    SignatureDoesNotMatch (HTTP 403)
signed link, expired:        Request has expired (HTTP 403)
anonymous, public_read:      FAKE research cohort row (HTTP 200)
```

An anonymous request to the private bucket gets `AccessDenied`. A signed link for `cohort.csv` returns the object. Moving the same signature to `index.html` fails with `SignatureDoesNotMatch`, because the signature covers the key; a link cannot be repurposed for another object. A link whose expiry has passed is refused even though its signature is valid. Then the block flips `public_read` on, and the same anonymous request that was denied now returns the research row. That one setting is the whole difference between the first and last lines, which is why public access belongs in every storage review. The block switches it back off at the end.

Two shortcuts in `objstore.py` differ from S3. It refuses any key that contains `/`, which blocks path traversal such as `../bucket.json` ([Uploads, traversal and deserialization](../21_Web_and_API_security/21-06_file-handling-flaws.md) (Lesson 21.6)) but also means this store has no folder-style keys like `2026/cohort.csv`, which S3 allows. And it answers `NoSuchKey` (HTTP 404) for a missing key before it checks access, which tells anyone whether a key exists; S3 returns 403 Access Denied for a missing key when the caller lacks permission to list the bucket.

### Worked example: real S3 API calls against an emulator

`s3_review.py` makes the real boto3 calls a reviewer would use, against moto's emulated S3 inside the Python process. It reads Block Public Access on a new bucket, attaches a public policy, asks S3 whether the bucket is public, turns on all four Block Public Access settings, tries the public policy again, and prints the parameters of a real Signature Version 4 presigned URL without fetching it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/storage
# Write s3_review.py: real boto3 S3 calls against moto's local emulator (nothing leaves the VM) showing Block Public Access, a public bucket policy and a SigV4 presigned URL's parameters
cat > s3_review.py <<'EOF'
"""Real boto3 S3 calls against moto's local emulator. No request leaves the VM.
Shows Block Public Access, a public bucket policy and a SigV4 presigned URL's parameters."""
import json, boto3, botocore
from botocore.config import Config
from urllib.parse import urlparse, parse_qs
from moto import mock_aws
K = dict(region_name='us-east-1', aws_access_key_id='FAKE-ADMIN', aws_secret_access_key='FAKE-ADMIN')
PUBLIC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*",
          "Action": "s3:GetObject", "Resource": "arn:aws:s3:::ns-research-example/*"}]}
ALL4 = {k: True for k in ['BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets']}
with mock_aws():
    s3 = boto3.client('s3', config=Config(signature_version='s3v4'), **K)
    s3.create_bucket(Bucket='ns-research-example')
    try:
        print('new bucket BPA:', s3.get_public_access_block(Bucket='ns-research-example')['PublicAccessBlockConfiguration'])
    except botocore.exceptions.ClientError as e:
        print('new bucket BPA:', e.response['Error']['Code'])
    s3.put_bucket_policy(Bucket='ns-research-example', Policy=json.dumps(PUBLIC))
    print('policy status after Principal "*":', s3.get_bucket_policy_status(Bucket='ns-research-example')['PolicyStatus'])
    s3.put_public_access_block(Bucket='ns-research-example', PublicAccessBlockConfiguration=ALL4)
    try:
        s3.put_bucket_policy(Bucket='ns-research-example', Policy=json.dumps(PUBLIC))
        print('public policy with BlockPublicPolicy on: accepted by moto')
    except botocore.exceptions.ClientError as e:
        print('public policy with BlockPublicPolicy on:', e.response['Error']['Code'])
    url = s3.generate_presigned_url('get_object', Params={'Bucket': 'ns-research-example', 'Key': 'cohort.csv'}, ExpiresIn=900)
    q = parse_qs(urlparse(url).query)
    print('presigned URL parameters:', ', '.join(sorted(q)))
    print('X-Amz-Algorithm', q['X-Amz-Algorithm'][0], '| X-Amz-Expires', q['X-Amz-Expires'][0])
EOF
# Run it with the venv's Python, where moto and boto3 are installed
../venv/bin/python s3_review.py
)
```
```text
new bucket BPA: NoSuchPublicAccessBlockConfiguration
policy status after Principal "*": {'IsPublic': True}
public policy with BlockPublicPolicy on: accepted by moto
presigned URL parameters: X-Amz-Algorithm, X-Amz-Credential, X-Amz-Date, X-Amz-Expires, X-Amz-Signature, X-Amz-SignedHeaders
X-Amz-Algorithm AWS4-HMAC-SHA256 | X-Amz-Expires 900
```

Read the output with the emulator's limits in mind.

A new bucket has no Block Public Access configuration in moto 5.2.5, while AWS has turned all four settings on for new buckets since April 2023. After the `Principal "*"` policy, `get_bucket_policy_status` reports `IsPublic: True`, the same check a reviewer runs against a real bucket. With `BlockPublicPolicy` on, moto still accepted the public policy; AWS documents that real S3 rejects it. On real S3 the run would have stopped earlier: a new bucket already has `BlockPublicPolicy` on, so the first `put_bucket_policy` with the public policy would have been refused too.

So the emulator is useful for practicing the API calls and reading their answers, and wrong as a source of truth about S3's enforcement.

The presigned URL parameters are real SigV4: algorithm `AWS4-HMAC-SHA256`, the signer's credential scope, a date, `X-Amz-Expires` of 900 seconds and the signature. The URL was never fetched.

In the code, `with mock_aws():` sends every boto3 call inside it to moto, and a refused call raises `ClientError`; the `except` branch prints S3's error code from `e.response['Error']['Code']`, which is how the first line shows `NoSuchPublicAccessBlockConfiguration`.

### Worked example: a local S3 server that enforces the policy

moto answered the API calls but enforced nothing. SeaweedFS is a free, open-source storage server (Apache License 2.0) whose S3 gateway does enforce bucket policies, Block Public Access and presigned URLs, so here an anonymous request really is refused or served. It runs as one program in your home folder, listens only on `127.0.0.1`, and needs no account. The course pins release 4.60, from December 31, 2026. If you installed 4.58 from an earlier edition of this lesson, run the install lines again: they replace it, and the lab prints the same output. Why not MinIO, the best-known local S3 server? Its own repository now says it is no longer maintained, and its free community edition is distributed as source code only, with no ready-made program to download; SeaweedFS publishes a program with each release. Install it once. These lines change only your home folder (`~/.local/bin` and `~/m23lab/weed-dl`), need no sudo, and need internet once for the download of about 55 MB; if you can't run them, read the captured output of the next block instead.

**Linux**
```
# Make a folder for programs and one for the download
mkdir -p ~/.local/bin ~/m23lab/weed-dl && cd ~/m23lab/weed-dl
# Download SeaweedFS
curl -fsSLO https://github.com/seaweedfs/seaweedfs/releases/download/4.60/linux_amd64.tar.gz
# Check the download against the published SHA-256
echo 'd1c8c636b15d227ef60415f4814586cd534b841b1685215a3ea4a6dc40573650  linux_amd64.tar.gz' | sha256sum -c -
# Unpack only the program, weed
tar -xzf linux_amd64.tar.gz weed
# Copy it to your programs folder and make it runnable
install -m 0755 weed ~/.local/bin/weed
# Print the version, which proves it runs
~/.local/bin/weed version | head -1
```

The `echo` line compares the download with the SHA-256 value GitHub shows for `linux_amd64.tar.gz` on the 4.60 release page, and must print `linux_amd64.tar.gz: OK`. `tar` extracts only the `weed` program, and the last line must print `version 30GB 4.60 5bf9deb9ada88f2914da752299aea04c8de224f6 linux amd64`. The release also ships an `.md5` file beside each download, but MD5 is broken for security, as [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1) showed, so use the SHA-256 value.

The block writes `identities.json`, the gateway's list of users: one admin with a FAKE key and secret. Because the file exists, every request without a valid signature counts as anonymous and gets only what a policy grants it. `weed mini` starts every SeaweedFS part in one process; the flags keep it on `127.0.0.1`, turn off the parts this lab doesn't use, and turn off `-master.telemetry`, which is on by default and would send anonymous usage statistics to SeaweedFS. `s3admin.py` makes the admin's boto3 calls, and `anon` fetches a path with `curl` and no credentials at all, printing the HTTP status and either the body or S3's error code.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Put ~/.local/bin (where weed was installed) first in PATH
export PATH="$HOME/.local/bin:$PATH"
# If weed is not installed, say so and end the block without an error
command -v weed >/dev/null || { echo "weed is not installed: run the install lines above, then run this block again"; exit 0; }
# Stop with a message if the venv from Lesson 23.3's Before you start is missing (-x: the venv's python exists and can run)
[ -x ~/m23lab/venv/bin/python ] || { echo 'No venv yet: run the install commands from Before you start in Lesson 23.3.'; exit 1; }
# Start from an empty ~/m23lab/s3real folder and work in it
rm -rf ~/m23lab/s3real && mkdir -p ~/m23lab/s3real/data && cd ~/m23lab/s3real
# Write identities.json: the gateway's users, one admin with a FAKE access key and secret
cat > identities.json <<'EOF'
{"identities": [
  {"name": "storage-admin",
   "credentials": [{"accessKey": "FAKEADMINKEY0000", "secretKey": "FAKE-admin-secret-not-real"}],
   "actions": ["Admin", "Read", "List", "Tagging", "Write"]}
]}
EOF
# Write public.json: a bucket policy that lets anyone ("Principal": "*") read every object
cat > public.json <<'EOF'
{"Version": "2012-10-17",
 "Statement": [{"Sid": "PublicRead", "Effect": "Allow", "Principal": "*",
                "Action": "s3:GetObject", "Resource": "arn:aws:s3:::research-exports/*"}]}
EOF
# Write s3admin.py: the admin's boto3 calls against the local gateway, one subcommand per call
cat > s3admin.py <<'EOF'
"""The storage admin's S3 calls against SeaweedFS on 127.0.0.1:8333. FAKE keys, local only."""
import sys, boto3, botocore
from botocore.config import Config
s3 = boto3.client('s3', endpoint_url='http://127.0.0.1:8333', region_name='us-east-1',
                  config=Config(signature_version='s3v4'),
                  aws_access_key_id='FAKEADMINKEY0000', aws_secret_access_key='FAKE-admin-secret-not-real')
B = 'research-exports'
cmd = sys.argv[1]
try:
    if cmd == 'setup':
        s3.create_bucket(Bucket=B)
        s3.put_object(Bucket=B, Key='cohort.csv', Body=b'FAKE,cohort,row\n')
        s3.put_object(Bucket=B, Key='share/partner-brief.txt', Body=b'FAKE brief for the partner\n')
        print('bucket', B, 'with', s3.list_objects_v2(Bucket=B)['KeyCount'], 'objects')
        try:
            s3.get_public_access_block(Bucket=B)
            print('new bucket Block Public Access: configured')
        except botocore.exceptions.ClientError as e:
            print('new bucket Block Public Access:', e.response['Error']['Code'])
    elif cmd == 'policy':
        s3.put_bucket_policy(Bucket=B, Policy=open(sys.argv[2]).read())
        print('policy attached:', sys.argv[2], '| IsPublic:', s3.get_bucket_policy_status(Bucket=B)['PolicyStatus']['IsPublic'])
    elif cmd == 'block':
        s3.put_public_access_block(Bucket=B, PublicAccessBlockConfiguration={k: True for k in
            ['BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets']})
        print('Block Public Access: all four settings on')
    elif cmd == 'presign':
        print(s3.generate_presigned_url('get_object', Params={'Bucket': B, 'Key': sys.argv[2]}, ExpiresIn=int(sys.argv[3])))
except botocore.exceptions.ClientError as e:
    print(cmd, 'refused:', e.response['Error']['Code'])
EOF
# Stop with a message if something already answers on port 8333, such as a server left over from an earlier run
! curl -s -o /dev/null http://127.0.0.1:8333/ || { echo "Port 8333 is already in use: find the old server with pgrep -a weed, stop it with kill and its number, then run this block again"; exit 1; }
# Start SeaweedFS in the background on 127.0.0.1 only, without the parts this lab doesn't use and with telemetry off; keep its process ID in PID
weed mini -dir=data -ip=127.0.0.1 -ip.bind=127.0.0.1 -s3.config=identities.json -master.telemetry=false -admin.ui=false -webdav=false -mq.broker=false -vector=false -s3.port.iceberg=0 -s3.port.lance=0 > weed.log 2>&1 &
# Keep the server's process ID ($! = the last background job) in PID
PID=$!
# Stop the server when the block ends, however it ends
trap 'kill $PID 2>/dev/null; wait $PID 2>/dev/null || true' EXIT
# Wait up to 60 seconds for the S3 gateway on port 8333 to answer
for i in $(seq 60); do curl -s -o /dev/null http://127.0.0.1:8333/ && break; sleep 1; done
# Define anon: fetch a path with no credentials, print the HTTP status, then the body (200) or the S3 error code
anon() { code=$(curl -s -o body.txt -w '%{http_code}' "http://127.0.0.1:8333$1"); if [ "$code" = 200 ]; then echo "$code $(head -c 60 body.txt)"; else echo "$code $(grep -o '<Code>[^<]*' body.txt | cut -c7-)"; fi; }
# Define admin: run s3admin.py with the venv's Python
admin() { ~/m23lab/venv/bin/python s3admin.py "$@"; }
# Make the bucket and its two objects, then ask for its Block Public Access settings
admin setup
# Fetch cohort.csv anonymously while no policy exists
echo "--- anonymous, no policy: $(anon /research-exports/cohort.csv)"
# Make a presigned link for cohort.csv valid for 300 seconds and keep it in LINK
LINK=$(admin presign cohort.csv 300)
# Fetch with that link: the part after 127.0.0.1:8333
echo "--- presigned link: $(anon "${LINK#http://127.0.0.1:8333}")"
# Reuse the link's signature for the partner brief instead (sed swaps the object name)
echo "--- same signature, other object: $(anon "$(echo "${LINK#http://127.0.0.1:8333}" | sed 's#/cohort.csv?#/share/partner-brief.txt?#')")"
# Make a link valid for 1 second and wait 3 seconds
OLD=$(admin presign cohort.csv 1); sleep 3
# Fetch with the expired link
echo "--- link after it expired: $(anon "${OLD#http://127.0.0.1:8333}")"
# Attach the public policy
admin policy public.json
# Fetch cohort.csv anonymously again
echo "--- anonymous, public policy: $(anon /research-exports/cohort.csv)"
# Try to list the bucket anonymously (list-type=2 is the ListObjectsV2 call)
echo "--- anonymous list of the bucket: $(anon '/research-exports?list-type=2')"
# Turn on all four Block Public Access settings for the bucket
admin block
# The same anonymous fetch, with the public policy still attached
echo "--- anonymous, policy still there, block on: $(anon /research-exports/cohort.csv)"
# Try to attach the public policy again
admin policy public.json
)
```
```text
bucket research-exports with 2 objects
new bucket Block Public Access: NoSuchPublicAccessBlockConfiguration
--- anonymous, no policy: 403 AccessDenied
--- presigned link: 200 FAKE,cohort,row
--- same signature, other object: 403 SignatureDoesNotMatch
--- link after it expired: 403 AccessDenied
policy attached: public.json | IsPublic: True
--- anonymous, public policy: 200 FAKE,cohort,row
--- anonymous list of the bucket: 403 AccessDenied
Block Public Access: all four settings on
--- anonymous, policy still there, block on: 403 AccessDenied
policy refused: AccessDenied
```

Read it in order. With no policy, the anonymous request is refused. The presigned link returns the row, the same signature moved to another object gets `SignatureDoesNotMatch`, and a link past its expiry gets `AccessDenied`. This time the link is real Signature Version 4, checked by a server, not the teaching store's HMAC. After the public policy, `IsPublic` is `True` and the same anonymous request returns the row. Listing the bucket is still refused, because the policy grants only `s3:GetObject`, not `s3:ListBucket`. With all four Block Public Access settings on, the anonymous read was cut off while the public policy was still attached, which is the job AWS gives `RestrictPublicBuckets`. The gateway then refused to attach the public policy again, as AWS documents for `BlockPublicPolicy` and as moto did not.

Two differences from AWS remain. Like moto, SeaweedFS gave the new bucket no Block Public Access configuration at all, while AWS has turned all four settings on for new buckets since April 2023. And SeaweedFS is not AWS: it shows how the controls behave, while evidence about Northstar's real bucket still comes from that bucket. The block stops the server when it ends, and the data folder stays in `~/m23lab/s3real` until the next run deletes it.

### Azure Blob Storage: anonymous access and SAS

The partner site in this plan runs on Azure, so Jordan also reviews a storage account there. The two S3 questions carry over: who can read without signing in, and which signed links exist.

Anonymous read access takes two settings, and both must allow it. The storage account's `AllowBlobPublicAccess` property has to permit anonymous access, and then a container's anonymous access level has to be raised from its default. Microsoft documents three levels: Private (`off` in the Azure CLI), the default for every new container, where every request must be authorized; Blob, where anyone can read a blob in the container but can't list the container; and Container, where anyone can also list its blobs. There is no level for a single blob. Disallowing anonymous access on the account overrides every container: none can be made public, and anonymous requests fail. Microsoft made disallowed anonymous access the default for new storage accounts in a rollout that reached API-created accounts from November 2023. An account may not have the property set at all, and Microsoft's own sample script for finding accounts to fix reports those where it is true or not set, so a missing value is a finding, not a pass.

Data access has a second route. Every storage account has two 512-bit access keys, and whoever holds one can authorize requests to the account's data with Shared Key. [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3) showed that Owner and Contributor include `listkeys/action`, which reads those keys. The `AllowSharedKeyAccess` property can turn Shared Key off. Microsoft documents that it isn't set by default and that the account permits Shared Key when the value is null or true.

A **shared access signature (SAS)** is Azure's signed link: a token of query parameters added to a storage URL. The parameters say what the holder may do (`sp`, with letters such as `r` read, `w` write, `d` delete, `l` list and `c` create), when (`st` and `se`, the start and expiry in UTC), optionally from which addresses (`sip`) and over which protocol (`spr=https`, or `https,http`). The last one, `sig`, is the signature: an HMAC-SHA256 over those values, made with a key. Azure Storage checks the parameters and the signature and refuses the request with 403 if the signature isn't valid, so, as with the teaching store above, a holder can't change a value. Microsoft documents three types:

- An account SAS is signed with an account key. It can cover several services (`ss`) and resource types (`srt`: service, container and object), including service-level operations.
- A service SAS is signed with an account key and covers one resource in one service (`sr`, for example `b` for a blob or `c` for a container).
- A **user delegation SAS** is signed with a user delegation key that a Microsoft Entra security principal requests, and carries that principal's object ID (`skoid`). Microsoft recommends it wherever a SAS is used. It is valid for at most 7 days, and it stops working when the user delegation key that signed it expires.

Microsoft also documents what makes a SAS hard to manage. Azure Storage doesn't track SAS tokens: any number can be made on the client side, and making one can't be audited. Anyone with an account key, or a role that allows it, can make one without the account owner knowing. So a review lists the links it can find and, for each one, how it would be cut off before it expires. That answer depends on the type:

- An ad hoc account SAS or service SAS carries its limits in the URL. Microsoft documents that regenerating the account key that signed it is the only way to revoke it immediately, and that rotating a key revokes every account and service SAS signed with that key. Every application that uses the key, or those links, breaks at the same moment.
- A service SAS can instead name a **stored access policy** (`si`): a policy kept on the container that holds the SAS's start, expiry and permissions. Deleting the policy, renaming it or setting its expiry in the past revokes every SAS that uses it, with no key change. A container holds at most five. Re-creating a deleted policy under the same name makes its old links valid again until their own expiry, so a revoked policy's name isn't reused. Account SAS and user delegation SAS can't use stored access policies.
- A user delegation SAS is revoked by revoking the account's user delegation keys, which Microsoft calls the quickest way, or by removing the signing principal's role assignments. Azure Storage caches both, so there may be a delay before the SAS stops working.

Two account settings limit the damage. A SAS expiration policy sets an upper limit on how long a new SAS should be valid. Its default action, Log, still allows an out-of-policy SAS and only records its use in the storage logs if logging is set up; Block refuses it, and Microsoft strongly recommends Block. And with `AllowSharedKeyAccess` set to false, every account SAS and service SAS is refused, while a user delegation SAS keeps working for Blob Storage.

### Worked example: review an Azure storage account and its links

`azure-storage.json` describes the partner site's storage account `nsresearchexample`, its three containers and four links found in scripts and email. All of it is made up, and every signature is `FAKE`. Property names follow Microsoft's where its pages show them, simplified, and container levels use the Azure CLI's values. `sas_review.py` reads each link's query string, checks the account and the links against Northstar's made-up baseline (no SAS valid for more than 7 days, HTTPS only, no account SAS, no delete permission) and prints how each link would be revoked. It contacts nothing and verifies no signature. This block doesn't need the venv.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Make the lab folder ~/m23lab/storage if it is not there yet, then work in it
mkdir -p ~/m23lab/storage && cd ~/m23lab/storage
# Write azure-storage.json: an example Azure storage account's settings, three containers and four SAS links (made-up account, FAKE signatures)
cat > azure-storage.json <<'EOF'
{"_note": "EXAMPLE Azure storage account settings and SAS links. Made-up account; every sig is FAKE.",
 "name": "nsresearchexample",
 "allowBlobPublicAccess": true,
 "allowSharedKeyAccess": null,
 "sasPolicy": {"sasExpirationPeriod": "7.00:00:00", "sasExpirationAction": "Log"},
 "containers": [
  {"name": "research", "publicAccess": "off", "storedAccessPolicies": []},
  {"name": "cohort-share", "publicAccess": "container", "storedAccessPolicies": []},
  {"name": "vendor-drop", "publicAccess": "off",
   "storedAccessPolicies": [{"id": "vendor-drop-2026", "permission": "wl", "expiry": "2026-12-15T00:00:00Z"}]}],
 "links": {
  "partner-cohort": "https://nsresearchexample.blob.core.windows.net/research/cohort.csv?sp=r&st=2026-11-30T00:00:00Z&se=2026-12-07T00:00:00Z&skoid=00000000-FAKE-0000-0000-000000000001&sktid=00000000-FAKE-0000-0000-000000000002&spr=https&sv=2022-11-02&sr=b&sig=FAKE",
  "upload-tool": "https://nsresearchexample.blob.core.windows.net/?sv=2022-11-02&ss=b&srt=sco&sp=rwdlc&st=2026-01-01T00:00:00Z&se=2027-12-31T00:00:00Z&spr=https,http&sig=FAKE",
  "vendor-drop": "https://nsresearchexample.blob.core.windows.net/vendor-drop?sv=2022-11-02&sr=c&si=vendor-drop-2026&spr=https&sig=FAKE",
  "report-link": "https://nsresearchexample.blob.core.windows.net/research/report.pdf?sv=2022-11-02&sr=b&sp=r&st=2026-11-28T00:00:00Z&se=2026-12-28T00:00:00Z&spr=https&sig=FAKE"}}
EOF
# Write sas_review.py: checks the account settings and each link against Northstar's made-up baseline and says how each link would be revoked
cat > sas_review.py <<'EOF'
"""Review an Azure storage account description and its SAS links against Northstar's made-up baseline.
Offline: it reads a JSON file and parses the links' query strings. It contacts nothing and checks no signature."""
import json, sys
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs
acct = json.load(open(sys.argv[1]))
today = datetime.fromisoformat(sys.argv[2]).replace(tzinfo=timezone.utc)
MAX_DAYS = 7                      # Northstar's made-up limit for any SAS
def when(s): return datetime.fromisoformat(s.replace('Z', '+00:00'))
def show(level, what, why=''): print(('%-4s %-24s %s' % (level, what, why)).rstrip())
pub = acct['allowBlobPublicAccess']
show('PASS' if pub is False else 'FAIL', 'allowBlobPublicAccess', '' if pub is False else '%s: containers can be opened to anyone' % json.dumps(pub))
for c in acct['containers']:
    level = c['publicAccess']
    if level == 'off': show('PASS', 'container ' + c['name'])
    elif pub is False: show('INFO', 'container ' + c['name'], level + ', but the account setting overrides it')
    else: show('FAIL', 'container ' + c['name'], {'blob': 'blob: anyone can read a blob whose name they know',
                                                   'container': 'container: anyone can read and list its blobs'}[level])
sk = acct['allowSharedKeyAccess']
show('PASS' if sk is False else 'FAIL', 'allowSharedKeyAccess', '' if sk is False else '%s: account keys and key-signed SAS work' % json.dumps(sk))
pol = acct.get('sasPolicy')
if not pol: show('FAIL', 'sasPolicy', 'none: no upper limit on SAS validity')
elif pol['sasExpirationAction'] == 'Block': show('PASS', 'sasPolicy', pol['sasExpirationPeriod'] + ', Block')
else: show('WARN', 'sasPolicy', pol['sasExpirationPeriod'] + ', Log: an out-of-policy SAS still works')
stored = {p['id']: p for c in acct['containers'] for p in c['storedAccessPolicies']}
for name, url in acct['links'].items():
    q = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
    if 'skoid' in q: kind, revoke = 'user delegation SAS', 'revoke the user delegation keys'
    elif 'ss' in q: kind, revoke = 'account SAS', 'only by rotating the account key that signed it'
    elif 'si' in q: kind, revoke = 'service SAS, policy ' + q['si'], 'delete or rename stored access policy ' + q['si']
    else: kind, revoke = 'service SAS, ad hoc', 'only by rotating the account key that signed it'
    p = stored.get(q.get('si'), {})
    perms, expiry = q.get('sp', p.get('permission', '')), when(q.get('se', p.get('expiry', '')))
    problems = []
    if q.get('spr') != 'https': problems.append('HTTP allowed')
    if 'st' in q and (expiry - when(q['st'])).days > MAX_DAYS: problems.append('valid %d days' % (expiry - when(q['st'])).days)
    if kind == 'account SAS': problems.append('account-wide')
    if 'd' in perms: problems.append('can delete')
    state = 'expired' if expiry < today else 'live until ' + expiry.strftime('%Y-%m-%d')
    level = 'FAIL' if problems else 'WARN' if revoke.startswith('only') else 'PASS'
    print('%-4s link %s: %s, sp=%s, %s' % (level, name, kind, perms, state))
    if problems: print('       problems: ' + ', '.join(problems))
    print('       revoke: ' + revoke)
EOF
# Review the account and its links as they stand on 2026-12-01
python3 sas_review.py azure-storage.json 2026-12-01
)
```
```text
FAIL allowBlobPublicAccess    true: containers can be opened to anyone
PASS container research
FAIL container cohort-share   container: anyone can read and list its blobs
PASS container vendor-drop
FAIL allowSharedKeyAccess     null: account keys and key-signed SAS work
WARN sasPolicy                7.00:00:00, Log: an out-of-policy SAS still works
PASS link partner-cohort: user delegation SAS, sp=r, live until 2026-12-07
       revoke: revoke the user delegation keys
FAIL link upload-tool: account SAS, sp=rwdlc, live until 2027-12-31
       problems: HTTP allowed, valid 729 days, account-wide, can delete
       revoke: only by rotating the account key that signed it
PASS link vendor-drop: service SAS, policy vendor-drop-2026, sp=wl, live until 2026-12-15
       revoke: delete or rename stored access policy vendor-drop-2026
FAIL link report-link: service SAS, ad hoc, sp=r, live until 2026-12-28
       problems: valid 30 days
       revoke: only by rotating the account key that signed it
```

Read it top down. The account allows anonymous access and `cohort-share` is set to Container, so anyone can list and read what is in it: the same kind of exposure as the Accenture buckets, in Azure's terms. `allowSharedKeyAccess` is null, which Microsoft treats as allowed, so the account keys work and so does every link signed with them. The expiration policy exists, but it only logs.

Of the links, `partner-cohort` is what the plan should look like: a user delegation SAS, read-only, HTTPS only, for seven days. `upload-tool` is the worst: an account SAS for the whole Blob service with write, delete and list, usable over HTTP and valid for almost two years, and the only way to cut it off early is to rotate the key that signed it. `report-link` is read-only, but it is valid for 30 days with the same revocation problem. `vendor-drop` passes because its limits live in the stored access policy `vendor-drop-2026`, which can be deleted the day the vendor's work ends. Jordan's findings follow from that: disallow anonymous access and Shared Key on the account, set the expiration action to Block, and plan one key rotation that ends `upload-tool` and `report-link`, after the applications that use the key have moved to Microsoft Entra ID. The script trusts the description it is given. Against a real account, the same settings would be read with the Azure CLI or the portal, and a link nobody wrote down is still out there.

### Managed databases

A managed database moves patching and hardware to the provider, as [The shared responsibility model](23-01_shared-responsibility.md) (Lesson 23.1) showed for PaaS. The settings that decide exposure stay with the customer. Northstar's baseline checks five, all documented for Amazon RDS:

- Public accessibility. A database endpoint reachable from the internet adds the network risk from [Cloud networking and planes](23-02_cloud-networking.md) (Lesson 23.2) to every password and software flaw. Reach it from the application subnet instead. AWS documents that the flag gives the endpoint a public address, while traffic still has to pass the instance's firewall rules (its security group, [Cloud networking and planes](23-02_cloud-networking.md) (Lesson 23.2)) and needs subnets with an internet gateway: check those too, but report the flag itself.
- Encryption at rest. AWS documents that RDS encryption can only be turned on when an instance is created. To encrypt an existing one, take a snapshot, copy it with encryption and restore from the copy, which is a migration with downtime; AWS also documents a blue/green deployment route. [Encryption at rest and in transit](../09_Cryptography_and_PKI/09-07_data-encryption.md) (Lesson 9.7) covers what encryption at rest does and does not protect.
- Backup retention. AWS documents a range of 0 to 35 days, and 0 turns automated backups off.
- Deletion protection, so a single delete call fails. It guards against accidents and careless scripts, not a determined attacker: AWS documents that anyone allowed to modify the instance can turn it off, with no outage, and then delete.
- Snapshot sharing. AWS documents that setting a manual snapshot's restore attribute to `all` lets every AWS account restore it and read the data, and that encrypted snapshots cannot be made public. Snapshots encrypted with the default AWS managed KMS key cannot be shared with any other account; sharing an encrypted snapshot needs a customer managed key whose key policy lets that account use it.

### Worked example: review the research database description

`research-db.json` is the plan's database description, in the style of RDS settings. `db_review.py` prints PASS, FAIL or INFO for each check, with the reason for each failure.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/storage
# Write research-db.json: example managed PostgreSQL settings in the style of Amazon RDS, not from a real account
cat > research-db.json <<'EOF'
{"_note": "EXAMPLE managed PostgreSQL settings in the style of Amazon RDS. Not from a real account.",
 "DBInstanceIdentifier": "research-db", "PubliclyAccessible": true, "StorageEncrypted": false,
 "BackupRetentionPeriod": 0, "DeletionProtection": false,
 "ManualSnapshots": [{"id": "research-db-premigration", "restore_shared_with": ["all"]}]}
EOF
# Write db_review.py: checks a managed-database description against Northstar's baseline and prints FAIL, INFO or PASS per check
cat > db_review.py <<'EOF'
"""Review a managed-database description against Northstar's baseline. Prints FAIL, INFO or PASS per check."""
import json, sys
db = json.load(open(sys.argv[1]))
checks = [
  ('PubliclyAccessible', not db['PubliclyAccessible'], 'database endpoint must not be public; reach it from the app subnet'),
  ('StorageEncrypted', db['StorageEncrypted'], 'encryption is set at creation; copy a snapshot with encryption and restore'),
  ('BackupRetentionPeriod', db['BackupRetentionPeriod'] >= 7, 'baseline is 7 days or more; 0 turns automated backups off'),
  ('DeletionProtection', db['DeletionProtection'], 'turn on so one API call cannot delete the database')]
for name, ok, why in checks:
    print(('%-4s %-22s %s' % ('PASS' if ok else 'FAIL', name, '' if ok else why)).rstrip())
for snap in db['ManualSnapshots']:
    shared = snap['restore_shared_with']
    if 'all' in shared: print('FAIL snapshot %s is public: any AWS account can restore it' % snap['id'])
    elif shared: print('INFO snapshot %s shared with %s: confirm each account with the data owner' % (snap['id'], ', '.join(shared)))
    else: print('PASS snapshot %s is private' % snap['id'])
EOF
# Review the example database
python3 db_review.py research-db.json
)
```
```text
FAIL PubliclyAccessible     database endpoint must not be public; reach it from the app subnet
FAIL StorageEncrypted       encryption is set at creation; copy a snapshot with encryption and restore
FAIL BackupRetentionPeriod  baseline is 7 days or more; 0 turns automated backups off
FAIL DeletionProtection     turn on so one API call cannot delete the database
FAIL snapshot research-db-premigration is public: any AWS account can restore it
```

Every check fails. The public snapshot is the most urgent: it is a full copy of the research data that any AWS account in the world could restore, with no network path to the database needed at all. The encryption failure is the most expensive to fix, because it cannot be switched on in place. A reviewer should report them separately, with owners, as in [Proving impact and reporting](../22_Authorized_security_testing/22-05_pentest-reporting.md) (Lesson 22.5), rather than as one "database insecure" finding.

The picture collects the results of the object-store and database worked examples.

![Results from the lesson's two storage worked examples. The teaching object store on 127.0.0.1:23400: an anonymous request while the bucket is private gets AccessDenied, HTTP 403; a signed link for cohort.csv valid 300 seconds returns the object, HTTP 200; the same signature moved to index.html gets SignatureDoesNotMatch, HTTP 403, because the signature covers the key; a link whose expiry has passed gets Request has expired, HTTP 403; and with public_read on, an anonymous request returns the research row, HTTP 200. The research database description fails all five baseline checks: PubliclyAccessible, StorageEncrypted, BackupRetentionPeriod 0, DeletionProtection off, and a manual snapshot shared with all, which any AWS account can restore](assets/23-04-exposure.svg)

### Check your understanding

1. Explain to a developer why moving a valid signature from `cohort.csv` to `index.html` failed in the object-store example.
2. moto accepted a public bucket policy even with `BlockPublicPolicy` on. Explain to a reviewer what to conclude from that and what not to.
3. A colleague says the database isn't publicly accessible, so its public snapshot doesn't matter. Explain why it's still a data exposure.

## Common mistakes

**Calling a bucket private because the console says so once.** Check the bucket policy, ACLs and Block Public Access at every level, and recheck after changes.

**Treating a presigned URL or SAS as safe to forward.** It is a bearer credential with the signer's power until it expires; keep expiry short and the signer narrow. In Azure, know how each SAS would be revoked: an ad hoc account or service SAS only by rotating the key that signed it.

**Trusting an emulator's enforcement.** moto is for practicing calls, and a local server like SeaweedFS shows how the controls behave; what AWS enforces comes from AWS's documentation and from checks on the real account.

**Planning to turn on database encryption later.** For RDS it is set at creation; later means a snapshot copy and restore, or a blue/green deployment.

**Forgetting snapshots and backups.** They are full copies of the data with their own sharing settings.

## Try it

This exercise takes about 35 minutes. Parts 1 to 4 run in `~/m23lab/storage`, the folder the worked examples made, and reuse their files (`objstore.py`, `link.py`, `start-store.sh`, `research-db.json`, `db_review.py`). Part 5 runs in `~/m23lab/s3real` and reuses the SeaweedFS worked example's `identities.json` and `s3admin.py`. If any are missing, rerun the worked examples' blocks in order, then come back. Without the venv, Parts 1, 2 and 4 run and Part 3 stops with `bash: ../venv/bin/python: No such file or directory`: read its captured output and the answer instead. Answers are under Check your answers.

**Part 1: Try to extend a signed link**

Purpose: see that the expiry time is part of what the store signs, so whoever holds a link cannot stretch their own access.

Do: run the block. It starts the store, makes a fresh 300-second link for `cohort.csv`, then a Python one-liner finds the `expires=` number with a regular expression ([Working with data: CSV, JSON, regex and SQL](../08_Scripting_automation_and_version_control/08-03_data-formats.md) (Lesson 8.3)) and adds 86,400 seconds (one day) to it, keeping the signature. The block fetches both links.

Expected: the link as issued returns the row with HTTP 200, and the extended link gets `SignatureDoesNotMatch` with HTTP 403, as in the captured output. Say why before you read the answer.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/storage
# Start the store and load the get function into this shell
source ./start-store.sh
# Keep a valid 300-second link for cohort.csv in good
good=$(python3 link.py cohort.csv 300)
# Copy the link with its expires value raised by one day (86400 seconds), keeping the old signature
longer=$(echo "$good" | python3 -c 'import re,sys; s=sys.stdin.read().strip(); e=int(re.search(r"expires=(\d+)",s).group(1)); print(s.replace("expires=%d"%e,"expires=%d"%(e+86400)))')
# Fetch with the link as issued
get 'signed link, as issued:' "$good"
# Fetch with the edited expiry
get 'signed link, expiry +1 day:' "$longer"
)
```
```text
signed link, as issued:      FAKE research cohort row (HTTP 200)
signed link, expiry +1 day:  SignatureDoesNotMatch (HTTP 403)
```

If it differs: `store failed to start` means the store could not open port 23400, usually because another program, or a store left running in another terminal, already uses it; `cat store.log` shows Python's error. Close that program and rerun the block. If the block ends with fewer than two lines, curl got no answer within 3 seconds: check `store.log` and rerun. `No such file or directory` for `start-store.sh` or `link.py` means the object-store worked example has not run in this folder: rerun it first. Repeating this part is safe; it rewrites only `store.log` and `body.txt`, and the store stops when the block ends.

**Part 2: Review an improved database description**

Purpose: read the review tool's output after some fixes, and see what a tool cannot decide for you.

Do: run the block. A Python heredoc copies `research-db.json` to a new, labeled file `research-db-2.json` with three settings fixed (not public, 7-day backups, deletion protection on) and the snapshot shared with one named account, 111122223333, instead of `all`. Then it reviews the copy. The original file is not changed.

Expected: three PASS lines, `FAIL StorageEncrypted`, and an INFO line for the snapshot. Decide what remains and what the INFO line asks a person to do.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/storage
# Write research-db-2.json: the database with the public endpoint off, 7 days of backups, deletion protection on, and the snapshot shared with one account only
python3 - <<'EOF'
import json
db = json.load(open('research-db.json'))
db.update(PubliclyAccessible=False, BackupRetentionPeriod=7, DeletionProtection=True)
db['ManualSnapshots'][0]['restore_shared_with'] = ['111122223333']
json.dump(db, open('research-db-2.json', 'w'), indent=1)
EOF
# Review the changed database
python3 db_review.py research-db-2.json
)
```
```text
PASS PubliclyAccessible
FAIL StorageEncrypted       encryption is set at creation; copy a snapshot with encryption and restore
PASS BackupRetentionPeriod
PASS DeletionProtection
INFO snapshot research-db-premigration shared with 111122223333: confirm each account with the data owner
```

If it differs: a `FileNotFoundError` traceback naming `research-db.json` or `db_review.py` means the database worked example has not run in this folder: rerun it, then this block. The block rewrites `research-db-2.json` each time, so repeating it is safe.

**Part 3: Check a policy that names one account**

Purpose: see that S3's public-status check treats a grant to one fixed account as not public, using the same call as the emulator worked example.

Do: run the block. It writes `try3.py`, which creates the bucket in moto, attaches a policy granting `s3:GetObject` to account 111122223333 only (instead of `"*"`), and asks for the policy status.

Expected: `{'IsPublic': False}`. Then say what a reviewer still has to do with this grant.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/storage
# Write try3.py: in moto, create a bucket, attach a policy granting s3:GetObject to account 111122223333 only, and print the policy status
cat > try3.py <<'EOF'
import json, boto3
from moto import mock_aws
K = dict(region_name='us-east-1', aws_access_key_id='FAKE-ADMIN', aws_secret_access_key='FAKE-ADMIN')
ONE = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
       "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
       "Action": "s3:GetObject", "Resource": "arn:aws:s3:::ns-research-example/*"}]}
with mock_aws():
    s3 = boto3.client('s3', **K)
    s3.create_bucket(Bucket='ns-research-example')
    s3.put_bucket_policy(Bucket='ns-research-example', Policy=json.dumps(ONE))
    print('policy status, one named account:', s3.get_bucket_policy_status(Bucket='ns-research-example')['PolicyStatus'])
EOF
# Run it with the venv's Python
../venv/bin/python try3.py
)
```
```text
policy status, one named account: {'IsPublic': False}
```

If it differs: `bash: ../venv/bin/python: No such file or directory` means you have no venv: read the captured output and the answer, or build the venv from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3)'s Before you start (it needs internet once). A `ModuleNotFoundError` for `boto3` or `moto` means the venv exists but its install step did not finish: rerun the pip line from [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3). Each run starts a fresh in-memory emulator, so repeating it is safe.

**Part 4: Write the findings and the emulator note**

Purpose: practice the reviewer's writing. Turn what is left after Part 2 into findings a data owner can act on, and say plainly what an emulator result proves.

Do: run the block. It reruns the review of `research-db-2.json` from Part 2 and keeps only the FAIL and INFO lines, the evidence your findings cite. Then write in your own notes: (a) one finding for the shared snapshot and one for encryption, each with the rule, the evidence line, the risk, the fix and the person to ask; (b) two sentences on what Part 3's `{'IsPublic': False}` from moto does and does not prove about Northstar's real bucket.

Expected: the FAIL and INFO lines from Part 2, without the PASS lines, then your two findings and your note. Compare them with the model answer.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Work in the lab folder
cd ~/m23lab/storage
# Review the changed database and keep only the FAIL and INFO lines
python3 db_review.py research-db-2.json | grep -E '^(FAIL|INFO)'
)
```
```text
FAIL StorageEncrypted       encryption is set at creation; copy a snapshot with encryption and restore
INFO snapshot research-db-premigration shared with 111122223333: confirm each account with the data owner
```

If it differs: `No such file or directory` for `research-db-2.json` means Part 2 has not run: run it first. If the block prints nothing, `research-db-2.json` was changed after Part 2: rerun Part 2, which rewrites it. The block only reads files, so repeating it is safe.

**Part 5: Narrow the public policy on the real server**

Purpose: find out whether limiting a public policy to one folder-style prefix makes the bucket private.

Do: before you run the block, predict the three `anon` lines and the `IsPublic` value. The block starts SeaweedFS again from an empty data folder, remakes the bucket, attaches `share-only.json`, which lets anyone read only keys under `share/`, and fetches both objects anonymously. It reuses `identities.json` and `s3admin.py` from the worked example, so run that first; without `weed` it prints the same reminder and stops.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Put ~/.local/bin (where weed was installed) first in PATH
export PATH="$HOME/.local/bin:$PATH"
# If weed is not installed, say so and end the block without an error
command -v weed >/dev/null || { echo "weed is not installed: run the install lines in the worked example, then run this block again"; exit 0; }
# If the worked example's files are missing, say so and end the block without an error
[ -f ~/m23lab/s3real/s3admin.py ] || { echo "No s3admin.py yet: run the SeaweedFS worked example first"; exit 0; }
# Work in the lab folder and start from an empty data folder
cd ~/m23lab/s3real && rm -rf data && mkdir data
# Write share-only.json: anyone may read objects under share/, and nothing else
cat > share-only.json <<'EOF'
{"Version": "2012-10-17",
 "Statement": [{"Sid": "PublicReadShareOnly", "Effect": "Allow", "Principal": "*",
                "Action": "s3:GetObject", "Resource": "arn:aws:s3:::research-exports/share/*"}]}
EOF
# Stop with a message if something already answers on port 8333, such as a server left over from an earlier run
! curl -s -o /dev/null http://127.0.0.1:8333/ || { echo "Port 8333 is already in use: find the old server with pgrep -a weed, stop it with kill and its number, then run this block again"; exit 1; }
# Start SeaweedFS as in the worked example
weed mini -dir=data -ip=127.0.0.1 -ip.bind=127.0.0.1 -s3.config=identities.json -master.telemetry=false -admin.ui=false -webdav=false -mq.broker=false -vector=false -s3.port.iceberg=0 -s3.port.lance=0 > weed.log 2>&1 &
# Keep its process ID in PID
PID=$!
# Stop the server when the block ends, however it ends
trap 'kill $PID 2>/dev/null; wait $PID 2>/dev/null || true' EXIT
# Wait up to 60 seconds for the S3 gateway on port 8333 to answer
for i in $(seq 60); do curl -s -o /dev/null http://127.0.0.1:8333/ && break; sleep 1; done
# Define anon as in the worked example
anon() { code=$(curl -s -o body.txt -w '%{http_code}' "http://127.0.0.1:8333$1"); if [ "$code" = 200 ]; then echo "$code $(head -c 60 body.txt)"; else echo "$code $(grep -o '<Code>[^<]*' body.txt | cut -c7-)"; fi; }
# Define admin as in the worked example
admin() { ~/m23lab/venv/bin/python s3admin.py "$@"; }
# Remake the bucket and its two objects
admin setup
# Attach the prefix-only policy and print what S3 says about it
admin policy share-only.json
# Fetch cohort.csv anonymously
echo "--- anonymous cohort.csv: $(anon /research-exports/cohort.csv)"
# Fetch the partner brief under share/ anonymously
echo "--- anonymous share/partner-brief.txt: $(anon /research-exports/share/partner-brief.txt)"
# Try to list the share/ prefix anonymously
echo "--- anonymous list of share/: $(anon '/research-exports?list-type=2&prefix=share/')"
)
```
```text
bucket research-exports with 2 objects
new bucket Block Public Access: NoSuchPublicAccessBlockConfiguration
policy attached: share-only.json | IsPublic: True
--- anonymous cohort.csv: 403 AccessDenied
--- anonymous share/partner-brief.txt: 200 FAKE brief for the partner
--- anonymous list of share/: 403 AccessDenied
```

Expected: the lines above. Then answer in one sentence: is the bucket private now?

If it differs: `Port 8333 is already in use` means an earlier server, or another program, still holds the port; the message says how to find and stop it. An empty status after `---` means the server did not start within 60 seconds: read `~/m23lab/s3real/weed.log` and run the block again. `setup refused: BucketAlreadyOwnedByYou` means another server answered instead of this one: stop it as above.

## Summary

- Object storage keeps whole objects in buckets reached by URL, so access settings decide exposure.
- In S3, bucket policies, ACLs and Block Public Access decide who can read; a `Principal "*"` statement with no limiting condition grants everyone.
- Block Public Access and disabled ACLs have been the default for new S3 buckets since April 2023, but defaults can be turned off.
- Presigned URLs are bearer credentials scoped to one request, carrying the signer's power until they expire or the signer's credentials stop working.
- In Azure, anonymous access needs both the account setting and a container level; an account or service SAS is signed with an account key and, without a stored access policy, is revoked early only by rotating that key, while a user delegation SAS is revoked by revoking user delegation keys.
- Managed databases still need customer checks: public access, encryption at creation, backup retention, deletion protection and snapshot sharing.
- An emulator helps you practice the API; it is not evidence of how the provider enforces settings.
- A local S3 server such as SeaweedFS enforces bucket policies, Block Public Access and presigned URLs, so you can watch an anonymous request be refused or served; it is still not AWS.

### Key terms

- **Object storage:** storage that keeps data as whole objects with keys and metadata in buckets, reached through a web API.
- **Bucket policy:** a resource-based policy attached to a storage bucket that says which principals may perform which actions on it.
- **Presigned URL:** a link signed with someone's credentials and an expiry time that lets whoever holds it make one specific request until it expires or the signer's credentials stop working.
- **Shared access signature (SAS):** an Azure Storage token of signed query parameters, added to a resource's URL, that gives whoever holds it the permissions and time window it names.
- **Stored access policy:** a named policy on an Azure container that holds a service SAS's start, expiry and permissions, so every SAS using it can be revoked by changing or deleting the policy.
- **User delegation SAS:** a SAS signed with a key obtained with Microsoft Entra credentials instead of an account key, valid for at most 7 days and revoked by revoking the user delegation keys.

## Check your answers

1. **The signature covers the object key.** The store recomputed the HMAC for `index.html` and it did not match, so the link only works for the object it was made for.
2. **That moto does not enforce this setting, not that S3 would accept the policy.** AWS documents that real S3 rejects public policies when `BlockPublicPolicy` is on; the emulator is the wrong source for that behavior.
3. **Anyone can restore their own copy.** AWS documents that a snapshot shared with `all` can be restored by any AWS account, which gives them the data without touching Northstar's database or network.

**Try it answers.**

1. The run printed the object for the original link and `SignatureDoesNotMatch (HTTP 403)` for the extended one. **The expiry is part of what is signed.** Changing it breaks the signature, so a holder cannot extend their own access; only someone with the signing secret can issue a longer link.
2. The run printed PASS for public access, backups and deletion protection, `FAIL StorageEncrypted`, and `INFO snapshot research-db-premigration shared with 111122223333`. **Encryption still needs a snapshot copy and restore, and a person must confirm the share.** The tool cannot know whether account 111122223333 should have the research data; Dana, as data owner, decides.
3. The run printed `{'IsPublic': False}`. **Naming one account is not public.** It is still a cross-account grant that the data owner should approve and that should appear in the review.
4. The block prints the evidence lines from Part 2.

    **A model answer.**

    Finding 1. Rule: manual snapshots are shared only with accounts the data owner has approved. Evidence: `INFO snapshot research-db-premigration shared with 111122223333`. Risk: anyone in that account can restore a full copy of the research data outside Northstar's network and logs. Fix: Dana confirms the account, the reason and an end date, or the share is removed; once the database is encrypted, an approved share needs a customer managed key whose key policy lets that account use it, because snapshots encrypted with the default key cannot be shared. Ask: Dana, the data owner.

    Finding 2. Rule: the research database is encrypted at rest. Evidence: `FAIL StorageEncrypted`. Risk: the stored data and every new snapshot are unencrypted, and this cannot be switched on in place. Fix: plan a snapshot copy with encryption and a restore, or a blue/green deployment, with a cutover window. Ask: the database's system owner.

    **Emulator note:** moto reported `IsPublic: False` for a grant to one named account, which matches AWS's documented rule and shows how to make and read the call. It does not prove anything about Northstar's real bucket, its other statements, ACLs or Block Public Access, and moto does not enforce Block Public Access, so the real bucket needs the same call run against AWS by someone authorized to do so.
5. The run printed `IsPublic: True`, `403 AccessDenied` for `cohort.csv`, `200` with the brief's text for `share/partner-brief.txt`, and `403 AccessDenied` for the listing. **No: the bucket is still public, only less of it.** Anyone on the internet can read every object under `share/`, and S3's own status check says so. A prefix narrows what is exposed; it doesn't change who can read it. For a partner who needs one file, the worked example's presigned link is the narrower answer: it names one object, it expires, and it is cut off when the signer's credentials are.

## Sources and further reading

Sources checked as of November 19, 2026. The Azure Blob Storage sources (Microsoft Learn) were added and checked on November 28, 2026, the MinIO source on December 18, 2026, and the SeaweedFS sources on January 1, 2027. Buckets, objects, settings, keys and account IDs are made-up teaching data.

- UpGuard, [Accenture cloud leak report](https://www.upguard.com/breaches/cloud-leak-accenture): the four public buckets found September 17, 2017, what they held and when they were secured.
- AWS What's New, [Advanced Notice: Amazon S3 will automatically enable S3 Block Public Access and disable access control lists for all new buckets starting in April 2023](https://aws.amazon.com/about-aws/whats-new/2022/12/amazon-s3-automatically-enable-block-public-access-disable-access-control-lists-buckets-april-2023) (December 13, 2022): the announcement of the new defaults.
- Amazon S3 User Guide, [Controlling ownership of objects and disabling ACLs for your bucket](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html): bucket owner enforced, the default for new buckets, and ACLs no longer affecting access.
- AWS What's New, [Amazon S3 now applies two security best practices to all new buckets by default](https://aws.amazon.com/about-aws/whats-new/2023/04/amazon-s3-security-best-practices-buckets-default) (April 28, 2023): Block Public Access on and ACLs off for new buckets.
- AWS What's New, [Amazon S3 Block Public Access now supports organization-level enforcement](https://aws.amazon.com/about-aws/whats-new/2025/11/amazon-s3-block-public-access-organization-level-enforcement) (November 26, 2025): enforcing the settings across an AWS organization.
- Microsoft Learn, [Remediate anonymous read access to blob data (Azure Resource Manager deployments)](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent) (updated July 15, 2026): the account setting overriding container settings, and the sample script that reports accounts where `AllowBlobPublicAccess` is true or null.
- Microsoft Learn, [Configure anonymous read access for containers and blobs](https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure) (updated August 20, 2026): the two settings and the three container levels.
- Microsoft Learn, [Grant limited access to data with shared access signatures (SAS)](https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview) (updated February 27, 2026): the three types, ad hoc SAS and stored access policies, Microsoft's recommendation of the user delegation SAS, SAS tokens neither tracked nor auditable, and 403 for an invalid signature.
- Microsoft Learn, [Create an account SAS](https://learn.microsoft.com/en-us/rest/api/storageservices/create-account-sas) (updated November 22, 2024): `ss`, `srt`, `sp`, `st`, `se`, `sip`, `spr` and the HMAC-SHA256 signature.
- Microsoft Learn, [Create a service SAS](https://learn.microsoft.com/en-us/rest/api/storageservices/create-service-sas) (updated October 30, 2026): `sr` and `si`, and key regeneration as the only immediate revocation of an ad hoc SAS.
- Microsoft Learn, [Create a user delegation SAS](https://learn.microsoft.com/en-us/rest/api/storageservices/create-user-delegation-sas) (updated October 30, 2026): `skoid`, and revoking through the user delegation keys or role assignments, both cached.
- Microsoft Learn, [Define a stored access policy](https://learn.microsoft.com/en-us/rest/api/storageservices/define-stored-access-policy) (updated January 31, 2023): five per container, and revoking by deleting, renaming or back-dating a policy.
- Microsoft Learn, [Configure an expiration policy for shared access signatures (SAS)](https://learn.microsoft.com/en-us/azure/storage/common/sas-expiration-policy) (updated July 30, 2025): the Log and Block actions and the 7-day limit on a user delegation SAS.
- Microsoft Learn, [Manage account access keys](https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage) (updated August 11, 2026): two 512-bit keys, and rotating a key revoking the SAS signed with it.
- Microsoft Learn, [Prevent authorization with Shared Key](https://learn.microsoft.com/en-us/azure/storage/common/shared-key-authorization-prevent) (updated August 11, 2026): `AllowSharedKeyAccess` unset by default, null or true permitting Shared Key, and what false does to each SAS type.
- Microsoft Azure Storage Blog, [Azure Storage updating some default security settings on new accounts - rollout complete](https://techcommunity.microsoft.com/t5/azure-storage-blog/azure-storage-updating-some-default-security-settings-on-new/ba-p/3819554): anonymous access disabled by default for new accounts, rolled out from late 2023.
- Amazon S3 User Guide, [Blocking public access to your Amazon S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html): the four settings, the levels and the most restrictive combination.
- Amazon S3 User Guide, [Default encryption FAQ](https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-encryption-faq.html): SSE-S3 on all new object uploads since January 5, 2023.
- Amazon S3 User Guide, [Using server-side encryption with AWS KMS keys (SSE-KMS)](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html): `kms:Decrypt` needed to download an SSE-KMS object.
- Amazon S3 User Guide, [Sharing objects with presigned URLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ShareObjectPreSignedURL.html): signer credentials and the 12-hour console and 7-day CLI limits.
- Amazon S3 User Guide, [Download and upload objects with presigned URLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html): 7 days with an IAM user and SigV4, temporary credentials as a cap, and revoked credentials ending the URL.
- Amazon S3 API Reference, [GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html): 404 or 403 for a missing key, depending on `s3:ListBucket`.
- Amazon RDS User Guide, [Sharing a DB snapshot](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ShareSnapshot.html): the `all` value, its warning, encrypted snapshots and the default-key restriction.
- Amazon RDS User Guide, [Working with a DB instance in a VPC](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html): what Public access does and the security group and internet gateway it still needs.
- Amazon RDS User Guide, [Encrypting Amazon RDS resources](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html): encryption only at creation, the snapshot copy route and the blue/green deployment route.
- Amazon RDS User Guide, [Deleting a DB instance](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_DeleteInstance.html): deletion protection and turning it off by modifying the instance.
- Amazon RDS User Guide, [Backup retention period](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.BackupRetention.html): 0 to 35 days, 0 disables automated backups.
- SeaweedFS, [release 4.60](https://github.com/seaweedfs/seaweedfs/releases/tag/4.60) (December 31, 2026; marked Latest on January 1, 2027): the `linux_amd64.tar.gz` download and the SHA-256 value GitHub shows for it; the [LICENSE file at 4.60](https://github.com/seaweedfs/seaweedfs/blob/4.60/LICENSE) (Apache License 2.0); `weed help mini` from that build for the `mini` command, its ports and the `-master.telemetry` default; and the example identities file [docker/compose/s3.json](https://github.com/seaweedfs/seaweedfs/blob/4.60/docker/compose/s3.json) for the format of `identities.json`. The enforcement shown above is that build's own output.
- MinIO, [minio/minio README](https://github.com/minio/minio) (read December 18, 2026): "THIS REPOSITORY IS NO LONGER MAINTAINED", the community edition distributed as source code only, and the GNU AGPL v3.0 license.

---

Previous: [Cloud IAM policies](23-03_cloud-iam.md) (Lesson 23.3)

[Module 23 overview](00_Module_overview.md)

Next: [Cloud logging and posture](23-05_cloud-logging.md) (Lesson 23.5)
