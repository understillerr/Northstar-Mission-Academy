# Lesson 20.5: Secrets in code and pipelines

Module 20: Secure development and supply chain · about 85 minutes · status: reviewed · facts checked 2026-11-06

## Why this matters

On January 4, 2023, CircleCI, a continuous integration service, told every customer to rotate every secret they had stored on its platform. Malware had been installed on an engineer's laptop on December 16, 2022, and by December 22 the attacker had taken customer environment variables, tokens and keys. The data was encrypted at rest, but the attacker had also taken the encryption keys from a running process. CircleCI's guidance was to treat any secret stored during the affected period as compromised, and to review systems for suspicious activity from December 16 until rotation was done.

No customer did anything wrong to cause that. The lesson for everyone else is where secrets travel. A credential typed into a pipeline's settings sits on someone else's servers. One pasted into a file sits in every clone of the repository and every commit that ever contained it. Northstar's export change needs a token to call the research data API. This lesson follows that token through Git history, a build runner, a rollback and a commit hook, and shows where each control helps and where it doesn't.

## Before you start

- Recall secrets, secret managers, rotation and leases from [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6).
- Recall commits, the staging area and history from [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7).
- Recall secrets in configuration from [Writing reliable tools](../08_Scripting_automation_and_version_control/08-06_reliable-tools.md) (Lesson 8.6).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Git and Python 3. Install two tools once, gitleaks and git filter-repo, with the command below this list. Ubuntu 24.04 packages gitleaks 8.16.0, which scans with `gitleaks detect`; gitleaks 8.19.0 and later name that command `gitleaks git` and keep `detect` as a deprecated alias (the newest release on gitleaks' GitHub releases page is 8.30.1, from March 2026). Apart from that install, nothing in the lesson needs root or the network. Tested on Kali 2026.2 with Git 2.53.0 and Python 3.13.12, and re-run on Ubuntu 24.04 under WSL2 with Git 2.43.0, Python 3.12.3, gitleaks 8.16.0 and git-filter-repo 2.38.0, with the same output.

This command changes the system: run it in WSL2 or the lab guest only. It needs internet, and `apt` asks for your sudo password.

**Linux**
```
# Install gitleaks and git-filter-repo
sudo apt install gitleaks git-filter-repo
```

If you can't install one or both tools, you can still do almost all of the lesson. The Git blocks, the pre-commit hook, the runner and rollback models and every Try it part run without them. The gitleaks block and the git filter-repo block each start with a check: without the tool, it prints `gitleaks not found: install it first (see Before you start)` or `git filter-repo not found: install it first (see Before you start)` and then runs `exit 1`. If you pasted the block into your terminal, `exit 1` ends the shell and closes the window. So skip the block for a missing tool, and read its captured output and the explanation under it instead.

Every token in this lesson is the made-up value `NSFAKE-LAB-ONLY-7Q2W9E4R1T6Y`, labeled as fake wherever it's written. It has no real format and grants nothing. Never test these ideas with a real credential. The runner and rollback scripts are teaching models, not GitHub Actions, CircleCI or any real product. The Git behavior and the two scanners are real. Work in `~/m20lab/secrets`; commit dates are fixed so your commit IDs match these.

## What you'll be able to do

- Explain why `.gitignore` doesn't remove a committed secret, and find a secret in Git history.
- Show how runner log masking misses transformed secrets, and why a rollback must not restore a revoked credential.
- Write and test a pre-commit hook that blocks a staged secret, and name its limits.
- Write a rotation plan for a leaked secret that puts rotation before cleanup and names every copy.

## Ignore rules and secret history

### The problem

Jordan Lee's (`jlee`) first commit included `.env`, the file holding the export API token. A colleague noticed and suggested adding `.env` to `.gitignore`. Jordan did, committed, and closed the review comment.

### What ignore rules do and don't do

A `.gitignore` file tells Git which untracked files to leave out of `git add`. Git's documentation says plainly that files already tracked by Git are not affected. Stopping tracking takes `git rm --cached`, which removes the file from the index and keeps the working copy.

Neither step touches history. Every commit is a snapshot, and the snapshots that contained `.env` still contain it. Anyone with a clone, a fork or a backup has them. Once a secret is committed and pushed, the safe assumption is that it's exposed: rotate it first, then clean up. Rewriting history with a tool built for it, such as git filter-repo, is cleanup, not a fix, because copies made before the rewrite keep the old commits.

### Worked example: ignore it, untrack it, find it anyway

The block reproduces Jordan's three commits in a disposable repository and checks what Git tracks and ignores after each step. Then it searches every commit for the token. The `commit` function puts `GIT_AUTHOR_DATE` and `GIT_COMMITTER_DATE` in front of `git commit`, which gives each commit a fixed timestamp: with the same files, messages, name, email and dates, Git computes the same commit IDs on every machine. `git check-ignore -v` prints the ignore file, line number and pattern that match a path, then the path; it prints nothing and exits 1 when no rule applies, and it never reports a file that's tracked. `git rev-list --all` lists every commit ID, and `git grep -l NSFAKE <commits> -- .env` prints `commit:file` for each listed commit whose `.env` contains `NSFAKE`. Run the block once. A second run fails at `git add`, because `.env` is ignored by then; to start over, run `rm -rf ~/m20lab/secrets` and rerun the lesson's blocks from here.

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m20lab/secrets && cd ~/m20lab/secrets
# Create a disposable Git repository, export-repo, with branch main (-q quiet), and move into it
git init -q -b main export-repo && cd export-repo
# Set the name and email this repository's commits are made with
git config user.name jlee && git config user.email jlee@northstar.example
# Define commit TIME MESSAGE: commits with fixed author and committer dates, so the commit IDs match the lesson's
commit() { GIT_AUTHOR_DATE="2026-11-11T$1Z" GIT_COMMITTER_DATE="2026-11-11T$1Z" git commit -q -m "$2"; }
# Write export.py, the export helper
printf 'def export(count):\n    return count\n' > export.py
# Write .env holding the FAKE training token
printf '# FAKE training value, not a real credential\nEXPORT_API_TOKEN=NSFAKE-LAB-ONLY-7Q2W9E4R1T6Y\n' > .env
# Stage both files and commit them at 09:00 (jlee's first commit)
git add export.py .env && commit 09:00:00 'Add export helper'
# Write .gitignore with one rule: ignore .env
echo '.env' > .gitignore
# Stage and commit the ignore file at 09:30
git add .gitignore && commit 09:30:00 'Ignore .env'
# Print a heading
echo '--- after adding .gitignore'
# List the files Git tracks
git ls-files
# Show which ignore rule matches .env, or say it isn't ignored (a tracked file is never reported)
git check-ignore -v .env || echo '.env is not ignored: it is already tracked'
# Stop tracking .env (--cached: remove it from the index, keep the working copy) and commit at 10:00
git rm -q --cached .env && commit 10:00:00 'Stop tracking .env'
# Print a heading
echo '--- after git rm --cached'
# List the tracked files again
git ls-files
# Show the ignore rule that now matches .env
git check-ignore -v .env
# Confirm .env is still in the working folder
test -f .env && echo '.env still exists in the working folder'
# List the commits, one line each
git log --oneline
# Print a heading
echo '--- commits whose .env contains the token'
# Search .env in every commit (git rev-list --all lists them) and print commit:file for each one holding the token (-l)
git grep -l NSFAKE $(git rev-list --all) -- .env
```
```text
--- after adding .gitignore
.env
.gitignore
export.py
.env is not ignored: it is already tracked
--- after git rm --cached
.gitignore
export.py
.gitignore:1:.env	.env
.env still exists in the working folder
34f6691 Stop tracking .env
5fa107a Ignore .env
b296f5b Add export helper
--- commits whose .env contains the token
5fa107a2af3dbc95e373fbf3642ba27b2d2a1dcf:.env
b296f5b51862f3aefc6d3a6aa621210c13c3d53c:.env
```

After the `.gitignore` commit, `.env` is still tracked, and `git check-ignore` reports it isn't ignored. The ignore rule only takes effect once `git rm --cached` removes it from the index: then `check-ignore` reports the matching rule, `.gitignore:1:.env`, and the file stays on disk. But `git grep` across every commit finds the token in two of the three commits. The repository is clean going forward and dirty forever backward.

### Check your understanding

1. Jordan added `.env` to `.gitignore` after committing it and thinks the secret is safe now. Explain what that changed and what it didn't.
2. A colleague ran `git rm --cached` on the file and says no rotation is needed. Explain why Northstar still has to rotate the token.

## Runner secrets and rollback

### The problem

The fix is to keep the token out of the repository entirely. A CI pipeline is the set of automated jobs that build and test each change, and a runner is the machine that runs those jobs; here the runner receives the token from a secret store at run time. That moves the risk rather than removing it. Runner logs are often visible to many people, and releases get rolled back.

### Masking and its limits

Many CI services redact registered secret values from job logs. Redaction matches the exact registered text. GitHub's hardening guidance warns that structured data, like JSON, can make redaction fail, and says to register transformed forms of a secret, such as Base64 or URL-encoded values, so they're redacted too. It also says to audit how secrets are used and to rotate them periodically. GitHub's own runner goes further than this lesson's model: its source code also masks a few standard encodings of each registered secret, Base64 and URL encoding among them. No masker catches every transformation, and the guidance says so: automatic redaction is not guaranteed.

Rotation interacts with rollback. Rollback, from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6), returns a system to a previous known-good state. If a release records which secret version it uses, rolling back the release can also roll the secret back, to a version that rotation revoked.

### Worked example: a log and a rollback

The first script is a teaching model of a runner that redacts registered secret values exactly as written. The job prints the token, a Base64 form of it, and a debug line that splits it across two JSON fields. The second line imitates an HTTP `Authorization` header (headers are from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3)); the Basic scheme carries credentials in Base64, so encoded secrets really do turn up in logs this way. Each argument you add after `runner.py` is registered as one more secret value (`sys.argv[1:]` is the list of those arguments), which is how the second run registers the Base64 form. The second script models three deployments against a secret store in which version 1 was revoked after rotation on November 12.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/secrets
# Write runner.py: a teaching model of a CI runner that redacts registered secret values exactly as written
cat > runner.py <<'PY'
"""Teaching model of a CI runner: it redacts registered secret values from the job log, exactly
as written. Made-up job and fake secret. This is not GitHub Actions or any real CI product."""
import base64, json, sys
secret = 'NSFAKE-LAB-ONLY-7Q2W9E4R1T6Y'          # FAKE training value
registered = [secret] + sys.argv[1:]
def log(line):
    for value in registered:
        line = line.replace(value, '***')
    print('job log | ' + line)
encoded = base64.b64encode(secret.encode()).decode()
log('calling export API with token %s' % secret)
log('debug: Authorization header Basic %s' % encoded)
log('debug: config %s' % json.dumps({'token': secret[:10], 'rest': secret[10:]}))
PY
# Print a heading
echo '--- only the secret registered'
# Run the job with only the secret registered
python3 runner.py
# Print a heading
echo '--- base64 form registered too'
# Run it again with the Base64 form registered as one more secret value
python3 runner.py TlNGQUtFLUxBQi1PTkxZLTdRMlc5RTRSMVQ2WQ==
# Write rollback.py: models deployments against a secret store where rotation revoked version 1
cat > rollback.py <<'PY'
"""Teaching model: releases name a secret version; rotation revoked version 1. Made-up records."""
import json, sys
store = {'EXPORT_API_TOKEN': {1: 'revoked 2026-11-12 (rotated after exposure)', 2: 'active'}}
releases = {'1.3.0': {'code': 'portal-export 1.3.0', 'secret': ('EXPORT_API_TOKEN', 1)},
            '1.4.0': {'code': 'portal-export 1.4.0', 'secret': ('EXPORT_API_TOKEN', 2)}}
def deploy(version, secret_override=None):
    name, ver = secret_override or releases[version]['secret']
    state = store[name][ver]
    verdict = 'DEPLOY' if state == 'active' else 'REFUSE'
    print('%-6s code %s with %s v%d (%s)' % (verdict, version, name, ver, state))
deploy('1.4.0')
deploy('1.3.0')
deploy('1.3.0', secret_override=('EXPORT_API_TOKEN', 2))
PY
# Run the deployment model
python3 rollback.py
```
```text
--- only the secret registered
job log | calling export API with token ***
job log | debug: Authorization header Basic TlNGQUtFLUxBQi1PTkxZLTdRMlc5RTRSMVQ2WQ==
job log | debug: config {"token": "NSFAKE-LAB", "rest": "-ONLY-7Q2W9E4R1T6Y"}
--- base64 form registered too
job log | calling export API with token ***
job log | debug: Authorization header Basic ***
job log | debug: config {"token": "NSFAKE-LAB", "rest": "-ONLY-7Q2W9E4R1T6Y"}
DEPLOY code 1.4.0 with EXPORT_API_TOKEN v2 (active)
REFUSE code 1.3.0 with EXPORT_API_TOKEN v1 (revoked 2026-11-12 (rotated after exposure))
DEPLOY code 1.3.0 with EXPORT_API_TOKEN v2 (active)
```

With only the token registered, the runner hid the plain value but printed the Base64 header and the split JSON. Anyone reading the log can decode the header in one command. Registering the Base64 form fixed that line. Nothing fixed the split, because neither half matches a registered value. GitHub's structured-data warning is about a secret whose stored value is a JSON or YAML blob. The split line shows the same weakness from the other side: any piece or rearrangement of a secret matches nothing registered. That's why the real fix is not printing secrets at all.

The rollback model refused to deploy 1.3.0 with the token version it originally shipped with, because rotation revoked it. Deploying 1.3.0's code with the current token version worked. The general rule: roll code back, not credentials. A release should reference a secret by name and resolve the current version at deploy time, or the rollback plan must name the secret version explicitly. Restoring a revoked credential reopens the exposure the rotation closed.

### Check your understanding

3. A colleague points out that the runner masked the token in the first log line. Explain how the log still leaked it.
4. Explain to the release manager what the urgent rollback plan to 1.3.0 must say about the export token, and why.

## Secret scanning before commit

### The problem

Rotation and masking deal with a secret after it has escaped. The cheapest moment to stop it is before the commit exists.

### Scanning at the right points

**Secret scanning** is automatically searching code, commits or other content for credentials, using patterns, known token formats or other signals, so they can be removed and rotated. It can run at several points: on a developer's machine before a commit, on the server when code is pushed, and across existing history.

A **Pre-commit hook** is a script Git runs before it creates a commit; if the script exits with a non-zero status, Git aborts the commit. Git's documentation also says the hook can be bypassed with `git commit --no-verify`. Hooks live in the local `.git/hooks` folder by default, so each clone needs its own copy. A local hook is a convenience for honest mistakes, not an enforcement point.

Server-side checks are harder to skip. GitHub's push protection blocks pushes that contain supported secrets before they reach the repository, though by default anyone with write access can bypass it by giving a reason, and the bypass is recorded as an alert and in the audit log. An organization can turn on delegated bypass, so that only chosen reviewers can bypass or approve a request to bypass. Dedicated scanners such as gitleaks scan staged changes and full history with large rule sets; this lesson runs gitleaks after the hook.

### Worked example: a hook that blocks, and a bypass

The teaching hook scans only the lines being added in the staged change, for Northstar's fake token format. The block installs it, tries to commit the token, commits a clean version, and then commits a token with `--no-verify`. The hook reads `git diff --cached -U0`, the staged change with no surrounding context lines, and checks each added line (one starting with `+`) against the regular expression `NSFAKE-[A-Z0-9-]{12,}`; the `+++ b/` line before each file's changes gives the file name. In the new `commit` function, `"${@:3}"` passes any arguments after the first two on to `git commit`, which is how `--no-verify` reaches it. `git restore --staged` takes a file back out of the staging area without changing it on disk.

**Linux**

```bash
# Work in the repository
cd ~/m20lab/secrets/export-repo
# Write the pre-commit hook: blocks staged added lines that match the FAKE token format
cat > .git/hooks/pre-commit <<'PY'
#!/usr/bin/env python3
"""Teaching pre-commit hook: block staged additions that match Northstar's FAKE token format."""
import re, subprocess, sys
PATTERN = re.compile(r'NSFAKE-[A-Z0-9-]{12,}')
diff = subprocess.run(['git', 'diff', '--cached', '-U0', '--no-color'], capture_output=True, text=True).stdout
found, path = [], None
for line in diff.splitlines():
    if line.startswith('+++ b/'):
        path = line[6:]
    elif line.startswith('+') and not line.startswith('+++') and PATTERN.search(line):
        found.append(path)
if found:
    print('pre-commit: possible secret in %s; commit blocked' % ', '.join(sorted(set(found))))
    sys.exit(1)
PY
# Make the hook executable, so Git runs it
chmod +x .git/hooks/pre-commit
# Redefine commit: fixed dates as before, extra arguments passed on to git commit ("${@:3}"), errors shown (2>&1)
commit() { GIT_AUTHOR_DATE="2026-11-11T$1Z" GIT_COMMITTER_DATE="2026-11-11T$1Z" git commit -q "${@:3}" -m "$2" 2>&1; }
# Write settings.ini with the token in it
printf 'TIMEOUT=30\nTOKEN=NSFAKE-LAB-ONLY-7Q2W9E4R1T6Y\n' > settings.ini
# Stage it
git add settings.ini
# Try to commit it, then print Git's exit status
commit 11:00:00 'Add settings'; echo "git commit exit: $?"
# Take it back out of the staging area, leaving the file on disk unchanged
git restore --staged settings.ini
# Rewrite settings.ini to read the token from the environment instead
printf 'TIMEOUT=30\nTOKEN_FROM=environment\n' > settings.ini
# Stage the clean version
git add settings.ini
# Commit it and print the exit status
commit 11:05:00 'Add settings without the token'; echo "git commit exit: $?"
# Write notes.txt with the token in it
printf 'BACKUP_TOKEN=NSFAKE-LAB-ONLY-7Q2W9E4R1T6Y\n' > notes.txt
# Stage it
git add notes.txt
# Commit it with --no-verify, which skips the hook, and print the exit status
commit 11:10:00 'Add notes' --no-verify; echo "git commit --no-verify exit: $?"
# List the last three commits
git log --oneline -3
```
```text
pre-commit: possible secret in settings.ini; commit blocked
git commit exit: 1
git commit exit: 0
git commit --no-verify exit: 0
f9c77d7 Add notes
4fe2717 Add settings without the token
34f6691 Stop tracking .env
```

The hook blocked the first commit and named the file. Git's exit status was 1 and no commit was created. The version that reads the token from the environment committed normally.

Then `--no-verify` skipped the hook entirely, and `notes.txt` with the token is now in history: the commit list shows `Add notes` at the top. The hook did its job for an honest mistake, and nothing at all against someone who chose to bypass it. That commit needs the server-side check, a history scan, and a rotated token.

The hook is also a teaching shortcut with blind spots of its own. It never sees a token in a binary file, because `git diff` doesn't show binary files line by line. It reads the file name only from a `+++ b/` line, so a name Git prints in quotes (one with non-ASCII characters) or a different prefix (from a Git setting such as `diff.noprefix`) makes it name the wrong file or stop with a Python traceback; the commit is still blocked, but the message is wrong. A name with a space comes out with a tab after it.

For real work, use a maintained scanner as the hook.

### Worked example: scan history with gitleaks, then rewrite a copy

Gitleaks is an open-source secret scanner. `gitleaks detect` reads the repository's history with `git log -p` and checks the added lines in each commit against its rules. `--redact` hides each secret in the report, `-l error` hides its progress lines, and a few lines of Python summarize the JSON report, sorted by file because the order of gitleaks' findings changed from one test run to the next. The block runs it twice: once with gitleaks' default rules, then with a one-rule configuration for Northstar's fake token format, the same pattern the hook uses. A configuration file like this replaces the default rules unless it asks to extend them with an `[extend]` table containing `useDefault = true`. In the summary script, `sorted(found, key=lambda f: ...)` sorts the findings by file and line: a `lambda` is a one-line function with no name.

**Linux**

```bash
# Work in the repository
cd ~/m20lab/secrets/export-repo
# Stop with a message unless gitleaks is installed
command -v gitleaks > /dev/null || { echo 'gitleaks not found: install it first (see Before you start)'; exit 1; }
# Scan the history with gitleaks' default rules, hiding secrets (--redact) and progress lines (-l error), saving a JSON report as ../default.json
gitleaks detect --source . --no-banner --redact -l error --report-format json --report-path ../default.json
# Print gitleaks' exit status
echo "default rules, gitleaks exit: $?"
# Write nsfake.toml: a one-rule gitleaks configuration for Northstar's FAKE token format
cat > ../nsfake.toml <<'TOML'
title = "Northstar FAKE token format"
[[rules]]
id = "northstar-fake-token"
description = "Northstar FAKE training token"
regex = '''NSFAKE-[A-Z0-9-]{12,}'''
TOML
# Scan again with only the Northstar rule (-c), saving the report as ../custom.json
gitleaks detect --source . --no-banner --redact -l error -c ../nsfake.toml --report-format json --report-path ../custom.json
# Print the exit status
echo "Northstar rule, gitleaks exit: $?"
# Run the Python below: summarize both reports, findings sorted by file and line
python3 - <<'PY'
import json
for name in ('default', 'custom'):
    found = json.load(open('../%s.json' % name))
    print('%-7s report: %d finding(s)' % (name, len(found)))
    for f in sorted(found, key=lambda f: (f['File'], f['StartLine'])):
        print('  %s in %s line %d, commit %s (%s), secret %s' % (f['RuleID'], f['File'], f['StartLine'], f['Commit'][:7], f['Message'], f['Secret']))
PY
```
```text
default rules, gitleaks exit: 0
Northstar rule, gitleaks exit: 1
default report: 0 finding(s)
custom  report: 2 finding(s)
  northstar-fake-token in .env line 2, commit b296f5b (Add export helper), secret REDACTED
  northstar-fake-token in notes.txt line 1, commit f9c77d7 (Add notes), secret REDACTED
```

The default rules found nothing and gitleaks exited 0. Its rules describe real token formats, and Northstar's made-up format matches none of them. That's a limit to know before trusting a clean scan: a scanner finds only what it has rules for, which is why teams add rules for their own internal token formats. With the Northstar rule, gitleaks found two leaks and exited 1. It names the commit that added each one: `.env` in the first commit, and `notes.txt` in the `--no-verify` commit the hook never saw. The `.env` token is also in the second commit, but a patch-based scan reports where a secret was added, not every commit that still holds it. A newer gitleaks has a different default rule set, so its default run may not match this one; the Northstar rule's two findings are the result that matters here.

Rotation makes the leaked value useless. Removing it from history is separate cleanup, and git filter-repo, which the Git project recommends over the older `git filter-branch`, is built for it. It rewrites every commit, and it refuses to run anywhere but a fresh clone unless forced, so a failed rewrite costs only the clone. The next block clones the repository, replaces the token throughout history, and compares the rewritten copy with the original. `git clone --no-local` copies the objects instead of linking them, the way a clone from a server would, so filter-repo accepts the copy as a fresh clone. Each line of `replace.txt` has the form `text==>replacement`: filter-repo replaces that literal text in every file of every commit, and a line without `==>` uses `***REMOVED***` as the replacement. It doesn't change commit messages, and it can't find a secret split into pieces. `git show HEAD:notes.txt` prints the file as stored in the latest commit. The count line counts `commit:file` matches, which equals the number of commits here because each matching commit has one matching file.

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/secrets
# Stop with a message unless git filter-repo is installed
command -v git-filter-repo > /dev/null || { echo 'git filter-repo not found: install it first (see Before you start)'; exit 1; }
# Delete any old copy, clone the repository as cleaned (--no-local copies the objects, like a clone from a server), and move into it
rm -rf cleaned && git clone -q --no-local export-repo cleaned && cd cleaned
# Write replace.txt: one line, text==>replacement
printf 'NSFAKE-LAB-ONLY-7Q2W9E4R1T6Y==>REMOVED-FAKE-TOKEN\n' > ../replace.txt
# Replace the token in every file of every commit, logging to filter-repo.log, then print the exit status
git filter-repo --replace-text ../replace.txt > ../filter-repo.log 2>&1; echo "git filter-repo exit: $?"
# Print a heading
echo '--- rewritten copy'
# List the rewritten commits
git log --oneline
# Print notes.txt as stored in the latest commit
git show HEAD:notes.txt
# Count the commit:file matches for the token across every commit
echo "commits containing the token: $(git grep -l NSFAKE $(git rev-list --all) | wc -l)"
# Print a heading
echo '--- original repository, like every clone made before the rewrite'
# Go back to the original repository and show its latest commit
cd ../export-repo && git log --oneline -1
# Count the matches in the original
echo "commits containing the token: $(git grep -l NSFAKE $(git rev-list --all) | wc -l)"
```
```text
git filter-repo exit: 0
--- rewritten copy
059c6bf Add notes
6ce7b00 Add settings without the token
f5856f1 Stop tracking .env
5d20e1d Ignore .env
6936588 Add export helper
BACKUP_TOKEN=REMOVED-FAKE-TOKEN
commits containing the token: 0
--- original repository, like every clone made before the rewrite
f9c77d7 Add notes
commits containing the token: 3
```

Every commit ID changed, the first one included, because a commit ID covers the commit's content and its parents. The rewritten copy has no commit containing the token. The original still has three, and so does every clone, fork and backup made before the rewrite. Anyone who keeps an old copy keeps the token, which is why the rewrite comes after rotation and never instead of it.

The picture lines up the five commits the worked examples made, where the token sits, and which control saw it.

![The five commits the worked examples made, oldest first. b296f5b Add export helper commits .env with the fake token. 5fa107a Ignore .env adds the ignore rule, but .env is already tracked and still holds the token. 34f6691 Stop tracking .env removes it from the index; the file stays on disk. 4fe2717 Add settings without the token is the clean version after the pre-commit hook blocked settings.ini. f9c77d7 Add notes used --no-verify, so the hook never ran and notes.txt holds the token. git grep finds the token in b296f5b and 5fa107a; gitleaks with the Northstar rule reports the two commits that added it, b296f5b and f9c77d7](assets/20-05-history.svg)

### Check your understanding

5. The pre-commit hook blocked `settings.ini`, yet the token still reached history. Explain to a colleague how, and what would catch it.
6. Why scan only the added lines of the staged change rather than every file in the repository?

## Common mistakes

**Adding a committed secret to `.gitignore` and calling it fixed.** Ignore rules don't affect tracked files or history. Rotate first, then stop tracking and clean up.

**Rewriting history instead of rotating.** Clones and forks keep the old commits. Rotation is what makes the leaked value useless.

**Trusting log masking.** Masking matches exact values. Encoded, split or structured forms slip through, so don't print secrets.

**Rolling back credentials with code.** A rollback that restores a revoked secret reopens the exposure. Roll code back and keep the current secret version.

**Relying on a local hook.** Hooks are per clone and skippable. Add server-side push checks and history scans.

## Try it

This exercise takes about 30 minutes. You work in `~/m20lab/secrets` and its `export-repo` folder; each part's block starts with the right `cd`. Parts 1, 3 and 4 need the repository and hook from the worked examples, and Part 2 needs `runner.py`. Run the parts once, in order, after the worked examples. If `~/m20lab/secrets` is missing, or you ran a block twice and your commit IDs differ, start over: run `rm -rf ~/m20lab/secrets`, then rerun the worked examples' blocks in order. The gitleaks and git filter-repo blocks are optional here, because they don't change `export-repo`'s history. No part needs sudo, an install or the network.

**Part 1: an ignore rule that doesn't match**

Purpose: see that an ignore rule matches file names, not contents, and that the hook still catches a renamed copy.

Do: copy `.env` to `prod.env.bak`, check whether it's ignored, and try to commit it. The last line takes the file back out of the staging area.

**Linux**

```bash
# Work in the repository
cd ~/m20lab/secrets/export-repo
# Copy .env to a backup file name
cp .env prod.env.bak
# Check whether any ignore rule covers the backup
git check-ignore -v prod.env.bak || echo 'prod.env.bak is not ignored'
# Stage it
git add prod.env.bak
# Try to commit it with fixed dates (the hook runs) and print Git's exit status
GIT_AUTHOR_DATE='2026-11-11T11:20:00Z' GIT_COMMITTER_DATE='2026-11-11T11:20:00Z' git commit -q -m 'Backup' 2>&1; echo "git commit exit: $?"
# Take it back out of the staging area
git restore --staged prod.env.bak
```
```text
prod.env.bak is not ignored
pre-commit: possible secret in prod.env.bak; commit blocked
git commit exit: 1
```

Expected: `prod.env.bak is not ignored`, then the hook's message naming `prod.env.bak`, then `git commit exit: 1`. No commit is created.

If it differs: if the commit succeeded (exit 0), the hook isn't installed in this repository, so start over as described above. When you're done, `prod.env.bak` is still in the folder, untracked; delete it with `rm prod.env.bak` if you like.

**Part 2: transformed forms of the token**

Purpose: see that each transformation of a secret is a new string a masker would have to know about.

Do: print three more transformed forms of the token, then run the runner with the Base64 form registered and keep only its last log line (`tail -1`).

**Linux**

```bash
# Work in the lab folder
cd ~/m20lab/secrets
# Run the Python below: print the token reversed, spaced out and in lowercase
python3 - <<'PY'
s = 'NSFAKE-LAB-ONLY-7Q2W9E4R1T6Y'
print('reversed :', s[::-1])
print('spaced   :', ' '.join(s))
print('lowercase:', s.lower())
PY
# Run the job with the Base64 form registered and show only the last line
python3 runner.py TlNGQUtFLUxBQi1PTkxZLTdRMlc5RTRSMVQ2WQ== | tail -1
```
```text
reversed : Y6T1R4E9W2Q7-YLNO-BAL-EKAFSN
spaced   : N S F A K E - L A B - O N L Y - 7 Q 2 W 9 E 4 R 1 T 6 Y
lowercase: nsfake-lab-only-7q2w9e4r1t6y
job log | debug: config {"token": "NSFAKE-LAB", "rest": "-ONLY-7Q2W9E4R1T6Y"}
```

Expected: the three forms exactly as shown, then the split JSON line, unredacted.

If it differs: `No such file or directory` for `runner.py` means you're in the wrong folder or skipped the runner worked example: `cd ~/m20lab/secrets` and rerun that block. Compare each form with the token: none of them is the registered text or its registered Base64 form.

**Part 3: a token split across two strings**

Purpose: test the hook's pattern against code that assembles the token at run time.

Do: write `client.py` with the token in two pieces, commit it, and show the new commit.

**Linux**

```bash
# Work in the repository
cd ~/m20lab/secrets/export-repo
# Write client.py with the token split into two pieces
printf 'PART_A = "NSFAKE-LAB-"\nPART_B = "ONLY-7Q2W9E4R1T6Y"\nTOKEN = PART_A + PART_B\n' > client.py
# Stage it
git add client.py
# Commit it with fixed dates (the hook runs) and print Git's exit status
GIT_AUTHOR_DATE='2026-11-11T11:30:00Z' GIT_COMMITTER_DATE='2026-11-11T11:30:00Z' git commit -q -m 'Add client'; echo "git commit exit: $?"
# Show the latest commit
git log --oneline -1
```
```text
git commit exit: 0
39a0ce9 Add client
```

Expected: `git commit exit: 0` and a new commit, `39a0ce9 Add client`.

If it differs: a different commit ID means your history isn't exactly the worked examples' (an extra commit, a rerun, or a Git setting such as commit signing); the exit status is what matters. `git commit exit: 1` with `nothing to commit` means you already ran this part, and the commit is there.

**Part 4: write the rotation plan**

Purpose: practice the decision that matters most after a leak, and write it down for the people who carry it out.

Do: first list every commit and file that holds the full token. Searching for the whole token means the split copy in `client.py` doesn't count; `--abbrev-commit` prints short commit IDs.

**Linux**

```bash
# Work in the repository
cd ~/m20lab/secrets/export-repo
# List every commit
git log --oneline
# Print a heading
echo '--- commit:file holding the full token'
# Print commit:file for every file that holds the full token, in every commit (short IDs)
git grep -l NSFAKE-LAB-ONLY-7Q2W9E4R1T6Y $(git rev-list --all --abbrev-commit)
```
```text
39a0ce9 Add client
f9c77d7 Add notes
4fe2717 Add settings without the token
34f6691 Stop tracking .env
5fa107a Ignore .env
b296f5b Add export helper
--- commit:file holding the full token
39a0ce9:notes.txt
f9c77d7:notes.txt
5fa107a:.env
b296f5b:.env
```

Then write a rotation plan of 8 to 12 lines in `~/m20lab/secrets/rotation-plan.txt` with a text editor such as `nano`. Cover: what happens first and who does it; which commits and which copies hold the token; what the history rewrite fixes and what it doesn't; how the runner and the rollback plan refer to the secret; and which logs to review, from when to when.

Expected: the log shows six commits, from `39a0ce9 Add client` down to `b296f5b Add export helper`. The search lists `.env` in the two oldest commits (`b296f5b` and `5fa107a`) and `notes.txt` in `f9c77d7` and the commit after it. Your plan puts rotation first and names every copy, not only the latest commit.

If it differs: extra commits mean you added your own, and the plan has to cover every commit the search lists. Compare your plan with the model answer under Check your answers.

## Summary

- `.gitignore` affects only untracked files. A committed secret stays in every commit that contained it, so rotate it.
- `git rm --cached` stops tracking without deleting the file. History still holds the old value.
- Runner masking matches exact registered text. Register transformed forms, avoid structured secrets, and don't print secrets.
- Roll back code, not credentials. A rollback must not restore a revoked secret version.
- Secret scanning belongs at several points: before commit, at push, and across history.
- Pre-commit hooks catch honest mistakes but are per clone and can be bypassed with `--no-verify`.

### Key terms

- **Secret scanning:** Automatically searching code, commits or other content for credentials, using patterns, known token formats or other signals, so they can be removed and rotated.
- **Pre-commit hook:** A script Git runs before creating a commit; a non-zero exit aborts the commit.

## Check your answers

1. **It changed future `git add` behavior for untracked copies, nothing else.** `.env` was already tracked, so Git kept tracking it, and the first commit still contained the token.
2. **History and clones still have it.** Two commits contain the token, and anyone who pulled before the fix has them. Only rotation makes the value useless.
3. **Transformed forms don't match.** The Base64 header and the split JSON fields aren't the registered text, so the runner printed them unredacted.
4. **That the token isn't rolled back.** The plan should deploy 1.3.0's code with the current token version, or name the secret version explicitly. Version 1 is revoked and must stay that way.
5. **`--no-verify` skipped the hook.** The token reached history in `notes.txt`. A server-side push check or a history scan would catch it, and the token must be rotated.
6. **To judge the change being committed.** Scanning every file would block commits for secrets already in the repository and slow every commit. History needs a separate scan.

**Try it answers.**

1. The real run printed `prod.env.bak is not ignored` and `pre-commit: possible secret in prod.env.bak; commit blocked`. **Ignore rules match names, not contents.** The rule `.env` doesn't cover `prod.env.bak`, so the hook was the only thing that stopped it.
2. The real run printed reversed, spaced and lowercase forms, and the runner's last line still showed `"token": "NSFAKE-LAB", "rest": "-ONLY-7Q2W9E4R1T6Y"`. **Every transformation is a new string to match.** Registering forms one at a time can't keep up, which is why the safe rule is not to print secrets.
3. The real run printed `git commit exit: 0` and `Add client` in the log. **The hook missed it.** Neither half matched the token pattern, so a split token passed. Pattern scanners have blind spots, which is another reason to rotate anything that reaches a repository.
4. The real run listed four `commit:file` lines: `notes.txt` in `39a0ce9` and `f9c77d7`, and `.env` in `5fa107a` and `b296f5b`.

    **Rotate first, then clean up.** A model plan: today, the export API's owner issues a new token, stores it as the next version of `EXPORT_API_TOKEN` in the secret store and revokes the old one (in the rollback model, version 1, revoked 2026-11-12), and Jordan confirms the export job works with the new version.

    The old token is in `.env` in `b296f5b` and `5fa107a`, in `notes.txt` from `f9c77d7` onward, in two pieces in `client.py` from `39a0ce9`, and in every clone, fork, backup and runner cache made since the first commit. After rotation, git filter-repo on a fresh clone removes the full token from the history you push, and everyone re-clones; it doesn't reach old clones, forks or backups, and a literal replacement misses the pieces in `client.py`, which needs its own fix (read the token from the environment).

    The runner gets the token only from the secret store, never prints it, and registers any encoded form the job uses. A rollback of 1.3.0 deploys its code with the current token version, never version 1. Review the export API's access logs for use of the old token from 2026-11-11 09:00 UTC, the first commit, until rotation is done.

## Sources and further reading

Sources and facts checked as of November 6, 2026 (gitleaks and git filter-repo on November 8, 2026; GitHub Docs, the GitHub Actions runner source, gitleaks' releases page and git-filter-branch on November 13, 2026).

- CircleCI, [CircleCI incident report for January 4, 2023 security incident](https://circleci.com/blog/jan-4-2023-incident-report/): the December 16 to 22, 2022 timeline, stolen environment variables, tokens and keys, extracted encryption keys, and the rotation guidance.
- Git, [gitignore](https://git-scm.com/docs/gitignore): already tracked files are not affected, and `git rm --cached`.
- Git, [githooks](https://git-scm.com/docs/githooks): `pre-commit` timing, a non-zero exit aborts the commit, `--no-verify`, and the hooks directory.
- GitHub Docs, [Secure use reference](https://docs.github.com/en/actions/reference/security/secure-use): structured data and redaction, registering transformed values, automatic redaction not guaranteed, auditing secret use, and rotation. [Using secrets in GitHub Actions](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets): redaction with `add-mask` and avoiding secrets on command lines.
- GitHub, [actions/runner HostContext.cs](https://github.com/actions/runner/blob/main/src/Runner.Common/HostContext.cs) (checked November 13, 2026): the runner's secret masker adds Base64, URL and other encodings of each registered secret.
- GitHub Docs, [Push protection](https://docs.github.com/en/code-security/concepts/secret-security/push-protection): blocking pushes with supported secrets, bypass with a reason by anyone with write access, delegated bypass, and the alert and audit log entry a bypass creates.
- Gitleaks, [README](https://github.com/gitleaks/gitleaks) (MIT license; checked November 8, 2026): scanning with `git log -p`, custom `[[rules]]` with `id` and `regex`, a custom configuration replacing the default rules unless extended, and `detect` deprecated in 8.19.0. Ubuntu 24.04's gitleaks 8.16.0 was run here.
- git filter-repo, [README](https://github.com/newren/git-filter-repo) (checked November 8, 2026): history rewriting, recommended by the Git project over `git filter-branch`, and the fresh-clone check. `--replace-text` from `git filter-repo --help` (2.38.0).
- Git, [git-filter-branch](https://git-scm.com/docs/git-filter-branch): the warning that its use is not recommended and to use an alternative such as git filter-repo.
- Gitleaks, [Releases](https://github.com/gitleaks/gitleaks/releases): 8.19.0 deprecating `detect` and `protect` in favor of `git`, `dir` and `stdin`, and 8.30.1 as the newest release.

---

Previous: [Dependencies and SBOMs](20-04_sbom.md) (Lesson 20.4)

[Module 20 overview](00_Module_overview.md)

Next: [Build and release integrity](20-06_build-integrity.md) (Lesson 20.6)
