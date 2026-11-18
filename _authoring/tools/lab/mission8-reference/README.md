# logtriage

Counts failed SSH password logins per source address in an OpenSSH auth log, flags sources at or over a threshold, and marks any address that later logged in successfully.

## Scope and authorization
Run it only on logs from systems you own or are authorized to review (for this Mission, the generated Northstar portal log). Auth logs contain user names and IP addresses: keep logs and reports out of this repository (`.gitignore` excludes `data/` and `reports/`).

## Requirements
Python 3.10 or later, standard library only. Bash 5 for `daily-review.sh`. Tested on Python 3.10.12.

## Usage
    python3 logtriage.py AUTH_LOG [--threshold N] [--format json|csv]
    ./daily-review.sh AUTH_LOG [REPORT_DIR]

Exit codes: 0 nothing flagged, 1 at least one source flagged, 2 bad input or error. Malformed lines are counted, reported on stderr and skipped.

## Tests
    python3 -m unittest discover -s tests -v

## Limitations
Reads the syslog format with "Mon DD HH:MM:SS" timestamps and no year. Counts only "Failed password" lines, not key or keyboard-interactive failures. Doesn't follow log rotation.
