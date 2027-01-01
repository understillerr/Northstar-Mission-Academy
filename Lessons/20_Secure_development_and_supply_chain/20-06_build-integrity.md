# Lesson 20.6: Build and release integrity

Module 20: Secure development and supply chain · about 95 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

In December 2020, SolarWinds disclosed that updates to its Orion software had carried a backdoor, SUNBURST. On January 11, 2021, CrowdStrike published its analysis of the tool that made that possible, SUNSPOT. SUNSPOT ran on the build server and watched for the build tool `MsBuild.exe`. When an Orion build started, it swapped one source file for a backdoored copy, waited for the compiler to finish, and put the original back. CrowdStrike says the SUNSPOT executable itself was likely built on February 20, 2020, going by a build timestamp inside it. Anyone reviewing the source would have seen clean code, yet the build produced a backdoored product.

Nothing in Northstar's portal incident points at its build system, and this lesson doesn't suggest otherwise. The question here is different: if a customer or an auditor asked Northstar to show that `portal-export 1.4.0` was built from reviewed code by the build system it trusts, could it? This lesson works through the pieces that make that answer yes: who the pipeline acts as, what the build trusts, where the result is stored, how it is signed and described, and whether anyone can rebuild it and get the same bytes.

## Before you start

- Recall workload identities from [Identity lifecycle and workload identities](../10_Identity_and_access/10-08_identity-lifecycle.md) (Lesson 10.8) and OpenID Connect from [Single sign-on and federation](../10_Identity_and_access/10-05_sso.md) (Lesson 10.5).
- Recall digests from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1) and digital signatures from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3).
- Recall evidence provenance from [Handling evidence you can defend](../17_Digital_forensics/17-01_evidence-handling.md) (Lesson 17.1), and secret scanning from [Secrets in code and pipelines](20-05_secrets-in-code.md) (Lesson 20.5).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3, OpenSSL, GNU tar and gzip, all part of a standard Ubuntu install. Nothing needs root or the network. Tested on Kali 2026.2 with OpenSSL 3.6.2, GNU tar 1.35, gzip 1.13 and Python 3.13.12, and re-run on Ubuntu 24.04 under WSL2 with OpenSSL 3.0.13, GNU tar 1.35, gzip 1.12 and Python 3.12.3. Every digest and check came out the same; only the gzip version line differs, which is itself a small reproducibility result: two gzip versions, the same archive bytes.

The pipeline, build steps, registry and verifier in this lesson are made-up teaching models, not GitHub Actions, a real registry or a real SLSA verifier. Every hostname ends in `.example` and every name is invented. The signing key is generated fresh in the lab and is used only there. OpenSSL, GNU tar and gzip are real. Work in `~/m20lab/build`.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Review pipeline jobs for permissions beyond what they need and for long-lived credentials.
- Identify build steps where untrusted code, secrets or reused builders put the build at risk.
- Explain why a digest identifies an artifact and a tag doesn't.
- Sign and verify a provenance statement, and say what a verifier must check besides the signature.
- Make an archive build reproducible and explain what that proves.

## CI/CD identities

### The problem

Northstar's pipeline has four jobs: test, build, publish and deploy. Each runs with some identity and some set of permissions. When Jordan Lee (`jlee`) set it up, the test job was given the registry publishing token "so the integration tests can check the upload path". The test job runs on every pull request, including ones from forks.

### Who the pipeline acts as

CI/CD stands for continuous integration and continuous delivery (or deployment): a service that builds and tests every change automatically and can then publish and deploy the result. A pipeline is that automation, split into jobs, and each job runs on a runner, the machine or virtual machine that carries out its steps. GitHub Actions is GitHub's CI/CD service; there a pipeline is called a workflow. A fork is someone else's copy of a repository on the same platform, and a pull request from a fork is how an outsider proposes a change, so the pipeline may run an outsider's code to test it.

A **Build identity** is the workload identity a pipeline job acts as when it reads source, writes artifacts, publishes or deploys. Each job should have its own, scoped to what that job needs and nothing else. GitHub's hardening guidance says to grant the built-in workflow token the minimum permissions it needs, and notes that anyone with write access to a repository can read all of its secrets.

The other half is the credential. A long-lived token stored in pipeline settings works for anyone who obtains it, from anywhere, until someone revokes it. GitHub's OpenID Connect guidance describes the alternative: the job asks the platform for a signed OIDC token about itself, and a cloud provider exchanges it for a short-lived access token that works for one job. The cloud side trusts only tokens whose claims match, such as the subject (`sub`) claim, which names who the token is about, like `repo:octo-org/octo-repo:environment:prod` (the `prod` environment of repository `octo-org/octo-repo`); GitHub notes that repositories created after July 15, 2026 use a newer subject format that also includes owner and repository IDs. Nothing long-lived sits in the pipeline to steal.

### Worked example: review the job identities

The block describes the four jobs as data and flags any job whose permissions go beyond its declared needs, and any job using a long-lived credential.

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m20lab/build && cd ~/m20lab/build
# Write pipeline.json: each made-up pipeline job's trigger, needed and granted permissions, and credential
cat > pipeline.json <<'EOF'
{"jobs": {
  "test":    {"runs_on": "every pull request, including forks", "needs": ["read-source"],
              "granted": ["read-source", "publish-registry"], "credential": "long-lived registry token"},
  "build":   {"runs_on": "main branch", "needs": ["read-source", "write-artifacts"],
              "granted": ["read-source", "write-artifacts"], "credential": "job token"},
  "publish": {"runs_on": "release tags", "needs": ["read-artifacts", "publish-registry", "sign"],
              "granted": ["read-artifacts", "publish-registry", "sign"], "credential": "OIDC, one job"},
  "deploy":  {"runs_on": "release tags, prod environment approval", "needs": ["deploy-prod"],
              "granted": ["deploy-prod"], "credential": "OIDC, one job"}}}
EOF
# Write identities.py: flags permissions beyond each job's declared needs, and long-lived credentials
cat > identities.py <<'PY'
"""Teaching check of pipeline identities: permissions beyond declared needs, and long-lived credentials.
Made-up pipeline; not a GitHub Actions or CI product format."""
import json, sys
jobs = json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'pipeline.json'))['jobs']
for name, j in jobs.items():
    extra = sorted(set(j['granted']) - set(j['needs']))
    problems = (['extra permission: ' + ', '.join(extra)] if extra else []) + \
               (['long-lived credential'] if 'long-lived' in j['credential'] else [])
    print('%-8s %-40s %s' % (name, j['runs_on'][:40], '; '.join(problems) or 'ok'))
PY
# Check the pipeline's identities
python3 identities.py
```
```text
test     every pull request, including forks      extra permission: publish-registry; long-lived credential
build    main branch                              ok
publish  release tags                             ok
deploy   release tags, prod environment approval  ok
```

Only the test job is flagged, twice. It holds `publish-registry` without needing it, and it holds it as a long-lived token. Because it runs on pull requests from forks, anyone who can open a pull request can run code in a job that holds the key to Northstar's registry. Treat that token as leaked, and follow the rule from [Secrets in code and pipelines](20-05_secrets-in-code.md) (Lesson 20.5): replace or revoke it first, then clean up. The publish and deploy jobs need powerful permissions, but each gets them through OIDC for one job, on release tags only, and deploy also needs an environment approval.

### Check your understanding

1. Explain to a colleague why a publishing permission on the test job is worse than the same permission on the publish job.
2. What does OIDC federation remove from the pipeline, and what must the cloud side check instead?

## Build-system trust

### The problem

Even with tight identities, a build runs other people's code: the change under review, its dependencies, and every third-party action or plugin the pipeline calls. SUNSPOT shows that the build machine itself is also part of what gets trusted.

### What a build trusts

Every build step trusts its inputs and its environment. GitHub's hardening guidance names three common failures:

- **Privileged triggers.** Workflows with privileged triggers, such as `pull_request_target` and `workflow_run`, may have write access to the repository and its secrets even when a fork's pull request set them off; they must not check out and run that untrusted code, because GitHub warns this can be exploited to take over a repository.
- **Actions that can change.** Actions, the reusable third-party steps a workflow calls by name, should be pinned to a full-length commit SHA (the 40-hex-character commit ID Git shows), because a tag can be moved or deleted by anyone who gains access to the action's repository. Since October 28, 2026, GitHub also offers workflow dependency lockfiles (`.github/workflows/actions.lock`), which record the exact commit for every action a workflow uses, including the actions those actions call; its guidance says a lockfile supersedes SHA pinning for repositories that adopt it.
- **Self-hosted runners.** Self-hosted runners, machines an organization runs itself instead of GitHub's fresh hosted ones, have no guarantee of running on clean, ephemeral machines, and should almost never be used for public repositories.

The pattern behind all three: keep untrusted code away from secrets, pin what you run, and give every build a fresh environment so one job can't leave something behind for the next.

### Worked example: review the build steps

The block lists Northstar's build steps with what each runs, whether it gets secrets, where it runs and how any third-party code is referenced.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/build
# Write steps.json: each build step, whether it runs untrusted code or gets secrets, its runner and its ref
cat > steps.json <<'EOF'
[{"step": "checkout pull request code", "untrusted_code": true,  "secrets": false, "runner": "hosted, fresh per job",  "ref": "n/a"},
 {"step": "run unit tests",             "untrusted_code": true,  "secrets": true,  "runner": "hosted, fresh per job",  "ref": "n/a"},
 {"step": "third-party lint action",    "untrusted_code": false, "secrets": false, "runner": "hosted, fresh per job",  "ref": "tag v3"},
 {"step": "package release",            "untrusted_code": false, "secrets": true,  "runner": "shared VM, reused",      "ref": "n/a"},
 {"step": "upload artifact",            "untrusted_code": false, "secrets": true,  "runner": "hosted, fresh per job",  "ref": "commit 4f2a9c1e"}]
EOF
# Write trust.py: reviews what each build step trusts
cat > trust.py <<'PY'
"""Teaching review of build steps: what each step trusts. Made-up plan."""
import json
for s in json.load(open('steps.json')):
    flags = []
    if s['untrusted_code'] and s['secrets']:
        flags.append('untrusted code can read secrets')
    if 'reused' in s['runner']:
        flags.append('builder state survives between jobs')
    if s['ref'].startswith('tag'):
        flags.append('action pinned to a movable tag, not a commit')
    print('%-28s %s' % (s['step'], '; '.join(flags) or 'ok'))
PY
# Review the steps
python3 trust.py
```
```text
checkout pull request code   ok
run unit tests               untrusted code can read secrets
third-party lint action      action pinned to a movable tag, not a commit
package release              builder state survives between jobs
upload artifact              ok
```

Three steps are flagged. Unit tests run the pull request's code with secrets available, so the change under review can read them. The lint action is referenced by a tag that its owner, or an attacker in its repository, can move. The packaging step runs on a reused VM, so anything one job leaves on that machine is there for the next release build: the SUNSPOT pattern. Checking out pull request code without secrets passes as a step on its own, but only because nothing runs yet: the next step runs that code with secrets, which is the unit-test flag. The upload step runs fresh and is pinned to a commit.

Two limits of this teaching review. It flags only refs that start with `tag`, so a branch name such as `main`, which also moves, would print `ok`. And `commit 4f2a9c1e` is a short 8-character prefix kept readable for the lab; a real pin is the full 40-character SHA.

### Check your understanding

3. A colleague says running the unit tests with secrets is fine because the tests are Northstar's own. Explain why it's still a problem.
4. What does pinning the lint action to a commit protect against, and what doesn't it protect against?

## Registries and artifacts

### The problem

The build produces `portal-export-1.4.0.tar.gz`. The deploy job and customers fetch it later. Between those moments it sits in storage, under a name.

### Names and digests

A **Build artifact** is a file a build produces for use elsewhere, such as a package, archive, binary or container image. An **Artifact registry** is a service that stores build artifacts and serves them by name and version or by digest; package indexes and container registries are examples.

The name and the content are separate. The OCI distribution specification, which container registries follow, defines a tag as a custom, human-readable pointer to a manifest (the small JSON document that lists a container image's parts by digest), and says clients pulling by digest should verify the content they receive. A digest names exactly one sequence of bytes. A tag names whatever it points to when you ask. The specification doesn't promise that a tag never moves, and many registries let someone with push rights move it.

### Worked example: a tag that moves

The block packages Northstar's export code, records tag `1.4.0` in a teaching registry, then rebuilds from a copy with one added line and moves the tag to the new archive. A consumer then fetches by tag and by digest.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/build
# Make src with the export code and a VERSION file
mkdir -p src && printf 'def export(count):\n    return min(max(count, 1), 100)\n' > src/export.py && printf 'portal-export 1.4.0\n' > src/VERSION
# Define pack FOLDER ARCHIVE: tar the two files with a fixed time, owner, group and mode, and gzip without name or time (-n)
pack() { tar --mtime=@1762876800 --owner=0 --group=0 --numeric-owner --mode=0644 -cf - -C "$1" VERSION export.py | gzip -n > "$2"; }
# Package the release
pack src portal-export-1.4.0.tar.gz
# Copy the source to src-b and add one line to its export.py
cp -r src src-b && printf 'import os  # added after release\n' >> src-b/export.py
# Package the changed copy
pack src-b portal-export-1.4.0-rebuilt.tar.gz
# Keep both archives' SHA-256 digests in A and B (cut -c1-64 keeps the hash only)
A=$(sha256sum portal-export-1.4.0.tar.gz | cut -c1-64); B=$(sha256sum portal-export-1.4.0-rebuilt.tar.gz | cut -c1-64)
# Write registry.json: tag 1.4.0 points at the release's digest
printf '{"tags": {"1.4.0": "sha256:%s"}, "stored": ["sha256:%s"]}\n' "$A" "$A" > registry.json
# Print where the tag points (${A:0:16}: first 16 characters)
echo "released: tag 1.4.0 -> sha256:${A:0:16}"
# Move tag 1.4.0 to the rebuilt archive's digest and store that archive too
python3 -c "import json; r = json.load(open('registry.json')); r['tags']['1.4.0'] = 'sha256:$B'; r['stored'].append('sha256:$B'); json.dump(r, open('registry.json', 'w'))"
# Print where the tag points now
echo "later:    tag 1.4.0 -> sha256:${B:0:16}"
# Write fetch.py: a consumer fetching from registry.json by tag or by digest
cat > fetch.py <<'PY'
"""Teaching model of a consumer fetching by tag or by digest from registry.json."""
import json, sys
reg = json.load(open('registry.json'))
tags = reg['tags']
ref = sys.argv[1]
if ref.startswith('sha256:'):
    ok = ref in reg['stored']
    print('by digest %s... -> %s' % (ref[:23], 'that exact content' if ok else 'not found; refuse'))
else:
    print('by tag %s -> %s... (whatever the tag points to now)' % (ref, tags[ref][:23]))
PY
# Fetch by tag
python3 fetch.py 1.4.0
# Fetch by the release's digest
python3 fetch.py "sha256:$A"
# Fetch by a digest the registry doesn't hold
python3 fetch.py sha256:0000000000000000000000000000000000000000000000000000000000000000
```
```text
released: tag 1.4.0 -> sha256:5c253e13e83d404a
later:    tag 1.4.0 -> sha256:a48e263f4802690b
by tag 1.4.0 -> sha256:a48e263f4802690b... (whatever the tag points to now)
by digest sha256:5c253e13e83d404a... -> that exact content
by digest sha256:0000000000000000... -> not found; refuse
```

The tag now points to `a48e263f...`, which isn't the archive that was released. A consumer asking for `1.4.0` gets the new bytes with no warning. Asking for the original digest still returns exactly the released content, and a digest the registry doesn't hold is refused. Deploy and verification steps should record and fetch digests; tags are for humans.

How the block works: `pack` is a shell function that builds the archive with fixed metadata, explained in the reproducible builds section below. `sha256sum FILE | cut -c1-64` keeps only the 64 hex characters of the digest, and `${A:0:16}` prints the first 16 characters of the variable `A`. The `python3 -c` line rewrites `registry.json` the way someone with push rights moves a tag. `fetch.py` is a model, not a registry client: by digest it only looks the digest up in the stored list, while a real client also hashes the bytes it receives and compares them with the digest it asked for, as the OCI specification says it should. An unknown tag such as `9.9.9` stops with a Python `KeyError` traceback instead of a clean refusal.

If you run this block a second time, first run `rm -rf ~/m20lab/build/src-b`. Otherwise `cp -r` copies `src` into the existing `src-b` folder and the `>>` line adds a second `import os`, so your `later:` digest differs from the one shown. The `released:` digest doesn't change.

### Check your understanding

5. A colleague feels safe because every deployment manifest names an exact version tag. Explain how the image they run could differ from yesterday's anyway.
6. A colleague doesn't fully trust the registry. Explain why fetching by digest is still safe.

## Signing and provenance

### The problem

A digest says which bytes, not where they came from. Northstar wants a consumer to be able to check that the released archive came from its hosted build platform, built from a tagged commit in its repository.

### Statements about a build

**Build provenance** is a signed record of how an artifact was built: which artifact (by digest), by which build platform, from which source and parameters. It's the build-side counterpart of evidence provenance: who handled something, when and how. SLSA, a framework for software supply-chain integrity, defines a provenance format that sits inside an in-toto statement. The in-toto project is a framework for describing software supply-chain steps; its statement is a small JSON envelope that names the artifacts a claim is about (the `subject`) and the kind of claim that follows, and the claim itself is called the predicate. The statement's `subject` names artifacts by digest, its `predicateType` is `https://slsa.dev/provenance/v1`, and its predicate has a `buildDefinition` (build type, external parameters such as the source ref, and resolved dependencies) and `runDetails`, including `builder.id`, a URI for the build platform.

A signature only proves who signed. SLSA says consumers must accept only specific signer-builder pairs, and that external parameters must be verified downstream. A verifier has to check the signature, that the subject digest matches the artifact in hand, that the builder is one it trusts, and that the source and parameters are what it expects.

Real ecosystems use tools such as Sigstore's `cosign`, which can sign a file without a long-lived key, using a short-lived certificate tied to an OIDC identity: `cosign sign-blob <file> --bundle bundle.sigstore.json` signs, and `cosign verify-blob <file> --bundle ... --certificate-identity=... --certificate-oidc-issuer=...` checks the signer's identity and issuer. Cosign and the SLSA verifier aren't installed in this lab, so they're described here, not run.

### Worked example: sign, verify and tamper

The block generates a lab-only Ed25519 key with OpenSSL (Ed25519 is a modern elliptic-curve signature algorithm with small keys and signatures), writes an in-toto statement with SLSA-style provenance for the released archive, and signs it. A teaching verifier then checks the original archive and the rebuilt one from the last example.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/build
# Generate a lab-only Ed25519 private key (2> /dev/null hides OpenSSL's messages)
openssl genpkey -algorithm ed25519 -out builder-key.pem 2> /dev/null
# Write its public key to builder-pub.pem (-pubout)
openssl pkey -in builder-key.pem -pubout -out builder-pub.pem
# Keep the released archive's SHA-256 digest in D
D=$(sha256sum portal-export-1.4.0.tar.gz | cut -c1-64)
# Write statement.json: an in-toto statement with SLSA-style provenance for the archive (EOF is unquoted, so $D is filled in)
cat > statement.json <<EOF
{"_type": "https://in-toto.io/Statement/v1",
 "subject": [{"name": "portal-export-1.4.0.tar.gz", "digest": {"sha256": "$D"}}],
 "predicateType": "https://slsa.dev/provenance/v1",
 "predicate": {"buildDefinition": {"buildType": "https://build.northstar.example/tar-package/v1",
   "externalParameters": {"repository": "https://git.northstar.example/portal-export", "ref": "refs/tags/v1.4.0"},
   "resolvedDependencies": [{"uri": "git+https://git.northstar.example/portal-export", "digest": {"gitCommit": "4f2a9c1e"}}]},
  "runDetails": {"builder": {"id": "https://build.northstar.example/hosted-runner"}}}}
EOF
# Sign the statement with the builder key (-rawin: sign the file's bytes as they are)
openssl pkeyutl -sign -rawin -inkey builder-key.pem -in statement.json -out statement.sig
# Write verify.py: checks the signature with OpenSSL, the subject digest, the builder and the source ref
cat > verify.py <<'PY'
"""Teaching verifier: signature (real OpenSSL Ed25519), subject digest, builder and source ref."""
import hashlib, json, subprocess, sys
artifact, statement, sig = sys.argv[1:4]
TRUSTED = {'https://build.northstar.example/hosted-runner'}
r = subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', 'builder-pub.pem',
                    '-in', statement, '-sigfile', sig], capture_output=True, text=True)
checks = [('signature', r.returncode == 0)]
s = json.load(open(statement))
digest = hashlib.sha256(open(artifact, 'rb').read()).hexdigest()
checks.append(('subject digest', s['subject'][0]['digest']['sha256'] == digest))
checks.append(('builder', s['predicate']['runDetails']['builder']['id'] in TRUSTED))
checks.append(('source ref', s['predicate']['buildDefinition']['externalParameters']['ref'].startswith('refs/tags/v')))
for name, ok in checks:
    print('  %-15s %s' % (name, 'ok' if ok else 'FAIL'))
print('%s: %s' % (artifact, 'ACCEPT' if all(ok for _, ok in checks) else 'REJECT'))
PY
# Verify the original archive against the statement
python3 verify.py portal-export-1.4.0.tar.gz statement.json statement.sig
# Verify the rebuilt archive against the same statement
python3 verify.py portal-export-1.4.0-rebuilt.tar.gz statement.json statement.sig
```
```text
  signature       ok
  subject digest  ok
  builder         ok
  source ref      ok
portal-export-1.4.0.tar.gz: ACCEPT
  signature       ok
  subject digest  FAIL
  builder         ok
  source ref      ok
portal-export-1.4.0-rebuilt.tar.gz: REJECT
```

The released archive passes all four checks. The rebuilt archive fails on the subject digest: the signed statement describes different bytes. The signature itself is still valid, because nobody changed the statement. That's the point of binding provenance to a digest. A valid signature on a statement about something else proves nothing about the file you have.

Know where this teaching model stops. The statement here is written by hand and signed with one key file, so the builder check reads `builder.id` from text that whoever holds `builder-key.pem` wrote. Anyone with that key could write `hosted-runner` and pass all four checks. Real provenance is generated by the build platform itself, not typed by a person, and a real verifier ties the builder to the signing identity: SLSA says consumers must accept only specific signer-builder pairs, and `cosign verify-blob` checks the certificate identity and OIDC issuer instead of a local public-key file. SLSA's build levels make the same point: Build L1 asks for provenance showing how the package was built, L2 for signed provenance generated by a hosted build platform, and L3 for a hardened build platform.

Two more shortcuts. The source check only tests that `ref` starts with `refs/tags/v`; it doesn't check the repository or the exact tag, which a real policy pins, and SLSA says verifiers should reject unexpected external parameters. The `gitCommit` value is a short prefix for readability; real provenance records the full commit hash.

How the block works: `openssl genpkey` makes the private key and `openssl pkey -pubout` writes the matching public key; `2> /dev/null` hides genpkey's messages, including errors, so if later steps fail, check that `builder-key.pem` exists. `pkeyutl -sign -rawin` signs the file's bytes directly; OpenSSL 3.0 requires `-rawin` for Ed25519, which signs the message itself rather than a digest of it. In `verify.py`, `subprocess.run` runs `openssl pkeyutl -verify` on the exact bytes of the statement file and keeps its exit status, so one changed byte fails the signature, and `hashlib.sha256(...).hexdigest()` hashes the artifact the same way `sha256sum` does. The `cat > statement.json <<EOF` here-document has no quotes around `EOF`, so the shell fills in `$D`.

### Check your understanding

7. A colleague is confused that the rebuilt archive's statement had a valid signature and was rejected anyway. Explain why.
8. A developer's verifier trusts whatever `builder.id` the statement contains. Explain why it should check against a list instead.

## Reproducible builds and releases

### The problem

Provenance says Northstar's build platform built the archive. If that platform were compromised, as SolarWinds' build server was, the provenance would be signed and wrong. An independent check needs someone else to build the same source and compare.

### Same inputs, same bytes

Reproducible Builds defines a **Reproducible build** as one where, given the same source code, build environment and build instructions, any party can recreate bit-by-bit identical copies of all specified artifacts. If two independent builders get the same digest, a compromise would have to hit both.

Archives are a common place for accidental differences. Reproducible Builds' archive guidance lists the usual culprits: file order, timestamps, owner and group, and permissions, which can vary with settings such as `umask`. Its GNU tar example sorts names, sets every file time from `SOURCE_DATE_EPOCH`, an environment variable holding a fixed time in epoch seconds (seconds since January 1, 1970, 00:00 UTC), normally the time of the last commit, and sets owner and group to 0. For permissions it suggests tar's `--mode` option. gzip adds its own trap: it stores the original file name and time unless told not to with `-n`.

### Worked example: two builds, two ways

The block builds the same two files twice, as if on two runners that started at different times. First with plain `tar -czf`, then with fixed time, owner, group and permissions and `gzip -n`. This lab lists the two files explicitly instead of sorting a directory, and uses `--mode=0644` so the result doesn't depend on the permissions of the folder you work in.

**Linux**

```bash
# Make the reproducibility folder and move into it
mkdir -p ~/m20lab/build/repro && cd ~/m20lab/build/repro
# For each of two pretend runners, one and two:
for b in one two; do
  # Make its source folder
  mkdir -p $b/src
  # Write the same export.py
  printf 'def export(count):\n    return min(max(count, 1), 100)\n' > $b/src/export.py
  # Write the same VERSION
  printf 'portal-export 1.4.0\n' > $b/src/VERSION
done
# Give the files different times on each runner (touch -d sets the modification time)
touch -d '2026-11-11 09:00' one/src/*; touch -d '2026-11-11 15:30' two/src/*
# Build a plain archive on each runner (tar -c create, -z gzip, -f file)
for b in one two; do tar -czf $b/naive.tar.gz -C $b/src VERSION export.py; done
# Say whether the two plain archives are byte for byte identical (cmp -s compares silently)
cmp -s one/naive.tar.gz two/naive.tar.gz && echo 'naive: identical' || echo 'naive: different bytes'
# Set the fixed build time in epoch seconds (seconds since January 1, 1970, UTC)
export SOURCE_DATE_EPOCH=1762876800
# For each runner:
for b in one two; do
  # Build with fixed time, owner, group and mode, written to standard output (-f -), and gzip without name or time (-n)
  tar --mtime=@$SOURCE_DATE_EPOCH --owner=0 --group=0 --numeric-owner --mode=0644 -cf - -C $b/src VERSION export.py | gzip -n > $b/repro.tar.gz
done
# Say whether the two reproducible archives are identical
cmp -s one/repro.tar.gz two/repro.tar.gz && echo 'reproducible: identical' || echo 'reproducible: different bytes'
# Print the first 16 hex characters of each archive's hash
sha256sum one/repro.tar.gz two/repro.tar.gz | awk '{print substr($1, 1, 16), $2}'
# List the archive's contents with owners, modes and times shown in UTC (-t list, -v details)
TZ=UTC tar -tvzf one/repro.tar.gz
# Show gzip's help line for --no-name, the long form of -n (grep -e lets the pattern start with --)
gzip --help | grep -e '--no-name'
# Print the first line of tar's and gzip's version output
tar --version | head -1; gzip --version | head -1
```
```text
naive: different bytes
reproducible: identical
5c253e13e83d404a one/repro.tar.gz
5c253e13e83d404a two/repro.tar.gz
-rw-r--r-- 0/0              20 2025-11-11 16:00 VERSION
-rw-r--r-- 0/0              54 2025-11-11 16:00 export.py
  -n, --no-name     do not save or restore the original name and timestamp
tar (GNU tar) 1.35
gzip 1.12
```

The naive archives differ, because each stores the time its files were written. The normalized archives are identical, and their digest, `5c253e13e83d404a...`, is the same as the released archive from the registry example, built earlier in a different folder. The listing shows why: every entry is owner 0, group 0, mode `rw-r--r--`, with the same fixed time. Anyone with the source, the instructions and the timestamp can rebuild 1.4.0 and compare. The fixed time here, `SOURCE_DATE_EPOCH=1762876800`, is 16:00 UTC on November 11, 2025 (`--mtime=@...` hands tar that number; the `@` marks it as epoch seconds), a year before this storyline, which is why the listing shows 2025. Any agreed value works as long as every builder uses the same one; real projects take it from the source, such as the last commit time, as the answer to Try it Part 3 explains.

How the block works: `touch -d` sets the files' modification time, standing in for two runners that wrote them at different times. `cmp -s` compares two files byte by byte without printing and exits 0 when they match, so `&& echo ... || echo ...` prints one message or the other. `export` makes `SOURCE_DATE_EPOCH` visible to the commands the shell starts. `awk '{print substr($1, 1, 16), $2}'` prints the first 16 characters of each digest and the file name. `tar -tvzf` lists the entries with mode, owner/group, size and time, and `TZ=UTC` shows that time in UTC. `grep -e` takes a pattern that starts with dashes. Naming the two files on the command line fixes their order just as `--sort=name` would for this list; for a whole directory, use `--sort=name`, and because `--mode=0644` would make directories unlistable, use the guidance's `--mode=a=rX,u+w` there.

How releases are then promoted, recorded and rolled back is [Releasing safely](20-07_safe-releases.md) (Lesson 20.7).

The picture puts the whole chain together: source, builder, artifact and signed statement, the verifier's two verdicts, and the independent rebuild.

![The chain the lesson builds for portal-export 1.4.0. The source, refs/tags/v1.4.0 at commit 4f2a9c1e, is built by the trusted builder https://build.northstar.example/hosted-runner into portal-export-1.4.0.tar.gz with digest 5c253e13e83d404a. An in-toto statement names that digest as its subject with the builder and source ref, and is signed with the lab's Ed25519 key. The verifier checks signature, subject digest, builder and source ref and accepts the archive. The rebuilt archive, a48e263f4802690b, has a valid signature on the same statement but fails the subject digest check and is rejected. An independent normalized build of the same source gives 5c253e13e83d404a again](assets/20-06-provenance.svg)

### Check your understanding

9. What does it prove if Northstar's builder and an independent builder get the same digest?
10. A colleague set the tar options for a normalized build and still gets different archives. Explain why `gzip -n` is needed too.

## Common mistakes

**Giving every job the same powerful token.** Scope each job's identity to its needs, and prefer short-lived OIDC credentials over stored long-lived ones.

**Running untrusted code where secrets are available.** Pull request code, including tests, must run without secrets.

**Deploying by tag.** Tags can move. Record and fetch digests.

**Checking only the signature.** Also check the subject digest, the builder and the source parameters against what you expect.

**Assuming a build is reproducible because nothing changed.** Timestamps, order, owners and permissions differ between machines unless the build fixes them.

## Try it

This exercise takes about 30 minutes. Parts 1, 2, 4 and 5 work in `~/m20lab/build`, and Part 3 in `~/m20lab/build/repro`. They reuse files the worked examples made: `pipeline.json` and `identities.py` (identities example), `portal-export-1.4.0.tar.gz` (registry example), `builder-key.pem`, `builder-pub.pem`, `statement.json`, `statement.sig` and `verify.py` (signing example), and `repro/one/src` (reproducible builds example). If any are missing, rerun the worked examples' blocks in lesson order. Rerunning the signing block makes a new key, so redo any part that signed something. No part needs sudo or the network.

**Part 1: Remove the extra permission from the test job**

Purpose: fix an identity finding, confirm the fix with the same review, and see what the review can't tell you.

Do: the command writes a corrected copy, `pipeline-fixed.json`, that gives the test job only `read-source` and a job token; `pipeline.json` isn't changed. Then it reruns the review on the copy. Afterward, write one or two sentences: what is still open after this change?

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/build
# Copy the pipeline with the test job cut down to read-source and a job token, as pipeline-fixed.json
python3 -c "import json; p = json.load(open('pipeline.json')); t = p['jobs']['test']; t['granted'] = ['read-source']; t['credential'] = 'job token'; json.dump(p, open('pipeline-fixed.json', 'w'))"
# Check the fixed pipeline
python3 identities.py pipeline-fixed.json
```
```text
test     every pull request, including forks      ok
build    main branch                              ok
publish  release tags                             ok
deploy   release tags, prod environment approval  ok
```

Expected: every job prints `ok`, including `test`.

If it differs: a `FileNotFoundError` for `pipeline.json` means you're in the wrong folder or skipped the identities example; rerun it. The command overwrites `pipeline-fixed.json` each time, so it's safe to repeat; to undo, delete `pipeline-fixed.json`.

**Part 2: Verify a statement that names an untrusted builder**

Purpose: see a correctly signed statement about the right bytes rejected because a claim inside it is wrong.

Do: someone holding the signing key writes a statement claiming the archive was built on Jordan's laptop, and signs it. `sed` writes a copy of `statement.json` with the builder ID replaced; the original isn't changed. Verify the copy.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/build
# Copy the statement with the builder changed to jlee's laptop (# separates the sed parts)
sed 's#https://build.northstar.example/hosted-runner#https://laptop.jlee.example/manual#' statement.json > statement-laptop.json
# Sign the edited statement with the same key
openssl pkeyutl -sign -rawin -inkey builder-key.pem -in statement-laptop.json -out statement-laptop.sig
# Verify the archive against the laptop statement
python3 verify.py portal-export-1.4.0.tar.gz statement-laptop.json statement-laptop.sig
```
```text
  signature       ok
  subject digest  ok
  builder         FAIL
  source ref      ok
portal-export-1.4.0.tar.gz: REJECT
```

Expected: signature, subject digest and source ref `ok`, builder `FAIL`, and `REJECT`.

If it differs: `signature FAIL` means `builder-pub.pem` doesn't match the key that signed; rerun the signing example, then this part. `subject digest FAIL` means the archive was rebuilt after the statement was written; rerun the registry and signing examples in order. A Python traceback ending in `FileNotFoundError` names the file that's missing. The part overwrites its `-laptop` files, so it's safe to repeat.

**Part 3: Change the timestamp and compare digests**

Purpose: show that the fixed time is a build input like the source itself.

Do: build the reproducible archive from `one/src` with two values of `SOURCE_DATE_EPOCH`, 16:00 UTC on November 11 and on November 12, 2025, and print the first 16 characters of each digest. Nothing is written to disk.

**Linux**

```bash
# Work in the reproducibility folder
cd ~/m20lab/build/repro
# For each of two build times (November 11 and 12, 2025, 16:00 UTC):
for e in 1762876800 1762963200; do
  # Build the reproducible archive to standard output and print the first 16 characters of its digest (nothing is written to disk)
  tar --mtime=@$e --owner=0 --group=0 --numeric-owner --mode=0644 -cf - -C one/src VERSION export.py | gzip -n | sha256sum | cut -c1-16
done
```
```text
5c253e13e83d404a
c4ee1c3df7747b8a
```

Expected: the first digest is `5c253e13e83d404a`, the same as the released archive, and the second is different.

If it differs: `tar: one/src: Cannot open` means the `repro` folder is missing; rerun the reproducible builds example. If the first value isn't `5c253e13e83d404a`, compare your `tar --version` and `gzip --version` with the versions in Before you start and note them: a different digest from the same inputs is itself a reproducibility finding.

**Part 4: Change one byte of a signed statement**

Purpose: confirm that the signature covers the exact bytes of the statement file, not what the JSON means.

Do: copy `statement.json`, add one space at the end (the JSON still parses to the same values), and verify the copy against the original signature. `cp` starts from a clean copy each time, so the part is safe to repeat.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/build
# Copy the statement and add one space at the end
cp statement.json statement-edited.json && printf ' ' >> statement-edited.json
# Verify the edited copy with the original signature
python3 verify.py portal-export-1.4.0.tar.gz statement-edited.json statement.sig
```
```text
  signature       FAIL
  subject digest  ok
  builder         ok
  source ref      ok
portal-export-1.4.0.tar.gz: REJECT
```

Expected: the signature check prints `FAIL` while subject digest, builder and source ref print `ok`, and the last line says `REJECT`.

If it differs: if the signature still passes, check that you passed `statement-edited.json`, not `statement.json`. A traceback ending in `FileNotFoundError` means `statement.json` or the archive is missing; rerun the registry and signing examples.

**Part 5: Write the verification decision**

Purpose: turn check results into a decision a release manager can act on, which is the analyst's real output.

Do: save the evidence for both statements from Part 2 in one file, then write your decision note. The braces group the commands so one `>` saves all their output, and `>` overwrites the file, so the block is safe to repeat.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/build
# Save the evidence in one file (the braces group the commands so one > saves all of it): first the original statement's check
{ echo '== statement.json'; python3 verify.py portal-export-1.4.0.tar.gz statement.json statement.sig
  # Then the laptop statement's check
  echo '== statement-laptop.json'; python3 verify.py portal-export-1.4.0.tar.gz statement-laptop.json statement-laptop.sig
  # Then the first 16 characters of the archive's digest
  echo '== artifact sha256 prefix'; sha256sum portal-export-1.4.0.tar.gz | cut -c1-16; } > verification-evidence.txt
# Show the saved evidence
cat verification-evidence.txt
```
```text
== statement.json
  signature       ok
  subject digest  ok
  builder         ok
  source ref      ok
portal-export-1.4.0.tar.gz: ACCEPT
== statement-laptop.json
  signature       ok
  subject digest  ok
  builder         FAIL
  source ref      ok
portal-export-1.4.0.tar.gz: REJECT
== artifact sha256 prefix
5c253e13e83d404a
```

Then open a new file with a text editor, for example `nano decision-1.4.0.txt`, and write five short lines: the artifact and its digest prefix; for each statement, which checks passed and which failed; the decision for each; what must happen to the signing key and who must act; and one limit of this evidence.

Expected: the evidence file shows `ACCEPT` for `statement.json`, `REJECT` with `builder FAIL` for `statement-laptop.json`, and the prefix `5c253e13e83d404a`. Compare your note with the model answer under Check your answers.

If it differs: if Part 2 wasn't done, a traceback ending in `FileNotFoundError` appears in the terminal (error messages don't go into the file); do Part 2 first. A different digest prefix means the archive was rebuilt; rerun the registry and signing examples, then Parts 2 and 5.

## Summary

- Each pipeline job needs its own build identity with only the permissions it needs. Short-lived OIDC credentials remove stored long-lived secrets.
- Builds trust their code, their dependencies, their third-party actions and their machine. Keep untrusted code away from secrets, pin actions to commits, and use fresh runners.
- A digest names exact bytes; a tag is a pointer that can move. Deploy and verify by digest.
- Build provenance is a signed statement linking an artifact's digest to its builder, source and parameters.
- Verifiers must check the signature, the subject digest, a trusted builder and the expected source, not only the signature.
- A reproducible build lets independent parties rebuild and compare digests, which catches a compromised builder that provenance alone can't.
- Archive reproducibility needs fixed order, times, owners and permissions, and `gzip -n`.

### Key terms

- **Build identity:** The workload identity a pipeline job acts as when it reads source, writes artifacts, publishes or deploys.
- **Build artifact:** A file a build produces for use elsewhere, such as a package, archive, binary or container image.
- **Artifact registry:** A service that stores build artifacts and serves them by name and version or by digest.
- **Build provenance:** A signed record of how an artifact was built: which artifact by digest, by which build platform, from which source and parameters.
- **Reproducible build:** A build in which the same source, environment and instructions let any party recreate bit-by-bit identical artifacts.

## Check your answers

1. **Who can trigger it.** The test job runs on any pull request, including forks, so anyone who can open one can run code holding the publishing token. The publish job runs only on release tags.
2. **The stored long-lived credential.** The job gets a short-lived token per run instead. The cloud side must check the OIDC token's claims, such as the repository and environment in the subject.
3. **The change under review is part of the tests.** A pull request can edit the tests or the code they import, so whatever the tests can read, the pull request can read.
4. **A moved or replaced tag.** A commit pin always runs the same code. It doesn't protect against a malicious commit that was already there when it was pinned, so the pinned code still needs review.
5. **The bytes.** Whoever can push can move tag `1.4.0` to a different archive, as the example did, and the manifest would deploy it.
6. **The client checks the content.** The client hashes what it receives and compares it to the digest it asked for, so a registry can't substitute different bytes undetected.
7. **Its subject digest didn't match the file.** The statement describes the released archive, and the rebuilt archive has different bytes. A valid signature on a statement about other bytes proves nothing about this file.
8. **Anyone who can sign can write any builder ID.** Only a list of trusted signer-builder pairs, set by the verifier, decides which builders count.
9. **That both built the same bytes from the same inputs.** A compromise would have to affect both builders. It doesn't prove the source itself is safe.
10. **gzip stores its own name and time.** Without `-n`, the compressed file differs even when the tar inside is identical.

**Try it answers.**

1. The real run printed `ok` for all four jobs, including `test     every pull request, including forks      ok`. **The path is closed, but the old token still works.** The test job no longer holds the registry token, but the review can't see that every fork's pull request could have read the old token until today. So revoke it. Releases keep working, because the publish job gets its own short-lived token through OIDC. The test job's upload check needs a separate test registry with its own token. Then compare the registry's publish log with the list of releases, versions and digests, for the whole time the test job held the token. Treat a version nobody released, or a known version whose digest changed, as use of the token until someone can explain it: take that version down, tell everyone who may have installed it, and open an incident.
2. The real run printed `builder         FAIL` and `portal-export-1.4.0.tar.gz: REJECT`, while signature, subject digest and source ref were all `ok`. **The claims matter as well as the signature.** The statement was correctly signed and about the right bytes, but the builder isn't trusted. It also means the signing key is in the wrong hands: rotate it. And the forger was careless: with the same key they could have written `hosted-runner` and passed every check here, which is why real verifiers tie the builder to the signing identity instead of a key file.
3. The real run printed `5c253e13e83d404a` and `c4ee1c3df7747b8a`. **The timestamp is a build input.** A rebuilder needs the same `SOURCE_DATE_EPOCH`, so it must come from the source, such as the last commit time, and be recorded with the release.
4. The real run printed `signature       FAIL` and `ok` for the other three, ending in `portal-export-1.4.0.tar.gz: REJECT`. **A signature covers bytes, not meaning.** One added space makes a different byte sequence, so the Ed25519 signature no longer matches even though the JSON says the same thing. That's why the verifier checks the signature over the exact file it then reads.
5. **A decision names the evidence, the action and the limit.** A model note: "Artifact: portal-export-1.4.0.tar.gz, sha256 5c253e13e83d404a. statement.json: signature, subject digest, builder and source ref all ok; ACCEPT. statement-laptop.json: signature, subject digest and source ref ok, builder FAIL (https://laptop.jlee.example/manual is not a trusted builder); REJECT, publish and deploy nothing on this statement. A valid signature from an untrusted builder means builder-key.pem is outside the build platform: the build platform owner issues a new key today, takes the old public key out of every verifier, and checks that statement.json is refused there from then on, the 1.4.0 release waits until an independent rebuild gives the same digest and the new key has signed it, the same goes for every other artifact signed with the old key, and the team finds out how the key left the platform. Limit: this verifier reads the builder ID from the signed text, so a key holder who wrote hosted-runner would have passed; a pass signed by the old key proves little, before or after the change."

## Sources and further reading

Sources and facts checked as of November 6, 2026.

- CrowdStrike, [SUNSPOT: An Implant in the Build Process](https://www.crowdstrike.com/en-us/blog/sunspot-malware-technical-analysis/): January 11, 2021; monitoring for `MsBuild.exe`, swapping and restoring the source file, and the SUNSPOT executable's likely build date of February 20, 2020.
- GitHub Docs, [Secure use reference](https://docs.github.com/en/actions/reference/security/secure-use) (formerly Security hardening for GitHub Actions): minimum token permissions, secrets readable with write access, untrusted pull request code with privileged triggers, pinning to a commit SHA (verified to come from the action's own repository), a workflow lockfile superseding SHA pinning for repositories that adopt it, and self-hosted runners. GitHub Actions isn't run here.
- GitHub Changelog, [GitHub Actions workflow lockfiles are generally available](https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available/): October 28, 2026; `.github/workflows/actions.lock` records exact commits for actions and their transitive dependencies.
- GitHub Docs, [OpenID Connect](https://docs.github.com/en/actions/concepts/security/openid-connect) (checked November 8, 2026): short-lived tokens valid for a single job instead of stored cloud secrets, and subject claims including the newer format for repositories created after July 15, 2026, which is not available on GitHub Enterprise Server.
- Open Container Initiative, [Distribution Specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md): tags as human-readable pointers to manifests, and verifying content pulled by digest.
- SLSA, [Build: Provenance (v1.2)](https://slsa.dev/spec/v1.2/build-provenance): predicate type, `buildDefinition`, `runDetails.builder.id`, signer-builder pairs, and verifying external parameters.
- SLSA, [Build: Track Basics (v1.2)](https://slsa.dev/spec/v1.2/build-track-basics): Build L1 to L3 requirements.
- in-toto, [Statement layer v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md): `_type`, `subject` with digests, and `predicateType`.
- Sigstore, [Signing Blobs](https://docs.sigstore.dev/cosign/signing/signing_with_blobs/) and [Verifying signatures](https://docs.sigstore.dev/cosign/verifying/verify/): `cosign sign-blob` with a bundle and `cosign verify-blob` with identity and issuer. Not installed or run here.
- Reproducible Builds, [Definitions](https://reproducible-builds.org/docs/definition/) and [Archive metadata](https://reproducible-builds.org/docs/archives/): the definition, the GNU tar example, `SOURCE_DATE_EPOCH`, and permissions with `--mode`.
- Reproducible Builds, [SOURCE_DATE_EPOCH](https://reproducible-builds.org/docs/source-date-epoch/): seconds since the Unix epoch, normally the last commit time.
- OpenSSL, [openssl-pkeyutl (3.0)](https://docs.openssl.org/3.0/man1/openssl-pkeyutl/): `-rawin` is required for Ed25519, and `-sigfile` for verification.

---

Previous: [Secrets in code and pipelines](20-05_secrets-in-code.md) (Lesson 20.5)

[Module 20 overview](00_Module_overview.md)

Next: [Releasing safely](20-07_safe-releases.md) (Lesson 20.7)
