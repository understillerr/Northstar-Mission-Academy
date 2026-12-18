# SeaweedFS: setup and verification

**Where it runs:** your WSL2 Ubuntu 24.04 terminal (or an Ubuntu 24.04 VM), as your ordinary user, from a folder in your Linux home. It's one program; the course starts it inside a lab block and stops it when the block ends, listening only on `127.0.0.1`.

**Access and cost:** Free and open source, with no account. SeaweedFS is published under the Apache License 2.0 (its `LICENSE` file). The Linux download is about 54 MB. Its master server sends anonymous usage statistics by default; the course turns that off with `-master.telemetry=false`, and once downloaded it needs no internet. A paid Enterprise Edition exists; `weed version` prints a note about it, and the course doesn't need it.

**Where the course uses it:** [Cloud storage and databases](../../Lessons/23_Cloud_security/23-04_cloud-storage.md) runs it as a local S3 server in the worked example "A local S3 server that enforces the policy" and in Try it Part 5: anonymous requests, a public bucket policy, Block Public Access and presigned links, each refused or served for real.

[Official download/resource route](https://github.com/seaweedfs/seaweedfs/releases/tag/4.58) · [Official instructions](https://github.com/seaweedfs/seaweedfs)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer. From the 4.58 release, pick `linux_amd64.tar.gz`, the normal build for 64-bit Linux, not the `_full`, `_large_disk` or `weed-*` variants. The course pins 4.58 (released December 14, 2026) so your output matches its own. Why not MinIO, the best-known local S3 server: its own repository now says it is no longer maintained and its free edition is distributed as source code only.

## Set it up

Lesson 23.4's worked example downloads the archive with `curl`, checks it against the SHA-256 value GitHub shows for it on the release page (`3cb3b788cd8fee3405599af32ac06a47f19d9087b4beed57239befe765f2b7d7`), extracts only the `weed` program and installs it as `~/.local/bin/weed`. Ignore the `.md5` file the release also ships: MD5 is broken for security.

## Verify before starting

This prints the version line, `version 30GB 4.58 de24ffb097c85e6db7facb198439db38c8952b3a linux amd64`:

```bash
# Print SeaweedFS's version line (the Enterprise Edition note goes to the error stream, so 2>/dev/null hides it)
~/.local/bin/weed version 2>/dev/null | head -1
```

## If the check does not pass

`No such file or directory` means the install lines didn't finish: run them again. If `sha256sum -c` printed `FAILED`, delete the download and fetch it again; never run a program whose hash doesn't match. If a lab block says port 8333 is already in use, an earlier server is still running: find it with `pgrep -a weed` and stop it with `kill` and its number. Record the exact error and version.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. The lab blocks stop the server themselves when they end. `rm ~/.local/bin/weed` and `rm -r ~/m23lab/weed-dl ~/m23lab/s3real` remove the program and the lab's data.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
