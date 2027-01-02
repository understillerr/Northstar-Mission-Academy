# Lab helpers for writing networking lessons (authoring only)

The authoring sandbox has no root and only loopback, but user namespaces work.

- `nslab.sh SCRIPT`: runs SCRIPT as namespace root with its own /run, so `ip netns`, veth pairs, bridges, routes, sysctl and nft work. Clears proxy variables.
- `pcapture.py IFACE OUT.pcap SECONDS`: stdlib AF_PACKET capture (tcpdump can't drop privileges inside a user namespace). Run inside a namespace with `ip netns exec`; read the file with plain `tcpdump -nn -r` OUTSIDE nslab.sh (tcpdump -r also fails inside).
- `pcapture_vlan.py`: same, but restores 802.1Q tags the kernel moves into metadata.
- Every script a Mission page prints for the learner to save has its original here, and the page is the source of truth: change the page, then copy the script here. `tools/build/test_content.py` (January 1, 2027, audit MF-260) fails when the two differ, when one of them is missing, or when a script on its list `RUN` stops with an error.
- `setup-mission-3.sh` and `setup-mission-6.py`: the scripts printed in the Mission 3 and Mission 6 pages. `setup-mission-6.sh` is what `setup-mission-6.py` writes for seed 0.
- `setup-mission-4.sh`: the tested Mission 4 setup script (source of truth is the copy in lessons/04-how-data-moves/mission.md).

Lessons show commands as the learner types them in a real VM (`sudo ip netns exec ...`, `sudo tcpdump -i ...`) and paste output from these runs. Strip session paths and user names from output.
- `MODULE8_BRIEF.md`: shared writer brief for Module 8 (sandbox only: python3, bash, git, curl, jq).
- `setup-mission-8.py`: the tested Mission 8 generator and checker (`make --seed N --out data`, `check data report.json`). Source of truth is the copy printed in lessons/08-scripting-automation-and-version-control/mission.md. Tested with the reference solution on 13 seeds.
- `mission8-reference/`: reference `logtriage.py`, `daily-review.sh`, README and tests (11 tests) used to test Mission 8, with `known_api.py` (the server that task 11 prints) and `known.py` (its reference client). Not learner-facing; don't print it in a lesson.
- `MODULE9_BRIEF.md`: writer brief for Module 9 (sandbox: openssl, gpg, cryptsetup, python3). Written inline, no subagents (Owner's call).
- `setup-mission-9.py`: tested Mission 9 generator/checker (`make --seed N --out dist`, `check dist verdicts.json`). Builds a trusted key plus five mirrors (genuine, corrupted, relabeled, resigned, key-swap). Source of truth is the copy printed in the Module 9 mission.md. Tested with the reference verifier on 7 seeds.
- `mission9-reference/verify-release.sh`: reference solution that verifies each mirror against the out-of-band trusted key and writes verdicts.json; classifies all five correctly. Not learner-facing.
- `MODULE10_BRIEF.md`: writer brief for Module 10 (Identity and access; sandbox: python3 stdlib for TOTP/JWT/sessions/policy, openssl for passkeys). Written inline, no subagents.
- `setup-mission-10.py`: tested Mission 10 generator/checker (`make --seed N --out state`, `check state after.json`). Builds an identity environment where the departed contractor `mchen` has lingering access (sessions, tokens, shared secrets, service-account membership, an external grant) among decoys that must survive. Tested with the reference on 7 seeds; a naive "disable account only" fails 8 checks.
- `mission10-reference/offboard.py`: reference offboarding that passes all checks. Not learner-facing.
