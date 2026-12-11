Northstar signing (December 11, 2026, security pass)

northstar-signing.pub   the public half of Owner's signing key (private half: C:\Users\owner\.ssh\northstar_signing,
                        never committed). Fingerprint SHA256:pH1C/yT/U13tqks/WMR3rvPhaF/eEhiQY+pKMv5oO24
allowed_signers         who may sign: used by git (gpg.ssh.allowedSignersFile) and by sign_release.py to check signatures
Check_Download.ps1      the learner's checker; sign_release.py copies it into every release's App\Verification

The key signs two things: this repo's commits (git: gpg.format ssh, commit.gpgsign true) and each release's file list
(_authoring/tools/build/sign_release.py DEST). For GitHub to show commits as Verified, the .pub key must be added to
the GitHub account as a Signing Key (github.com/settings/ssh/new, Key type: Signing Key).
If the key is lost or leaked: make a new one, replace the .pub here, allowed_signers and $publicKey/$fingerprint in
Check_Download.ps1, update the fingerprint on the download page, and remove the old key from GitHub.
