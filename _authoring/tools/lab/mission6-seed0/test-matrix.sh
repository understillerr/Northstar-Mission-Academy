#!/usr/bin/env bash
# Mission 6 test matrix: tries every flow in Northstar's policy and reports
# OPEN (connected), CLOSED (refused) or FILTERED (no answer in 2 seconds).
# Run it in the lab shell: bash test-matrix.sh
ip netns exec rtr true 2>/dev/null || { echo "Run this in the lab shell, not a normal terminal." >&2; exit 1; }
try() {  # try FROM ADDRESS PORT EXPECTED DESCRIPTION
  local out
  if ip netns exec "$1" timeout 2 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null; then out=OPEN
  elif [ $? -eq 124 ]; then out=FILTERED
  else out=CLOSED; fi
  local ok="PASS"; [ "$out" = "OPEN" ] && [ "$4" = "deny" ] && ok="FAIL"
  [ "$out" != "OPEN" ] && [ "$4" = "allow" ] && ok="FAIL"
  printf "%-4s %-6s -> %-19s %-8s want %-5s %s\n" "$ok" "$1" "$2:$3" "$out" "$4" "$5"
}
try ws     10.20.40.10   80   allow "staff to portal web"
try ws     10.20.40.10   22   deny  "staff to portal admin"
try adm    10.20.40.10   22   allow "admin workstation to portal admin"
try ws     10.20.40.50   5432 deny  "staff to database"
try ws     198.51.100.25 80   allow "staff to internet web"
try ws     198.51.100.25 443  allow "staff to internet https"
try adm    10.20.60.15   80   allow "admin workstation to instrument panel"
try ws     10.20.60.15   80   deny  "staff to instrument panel"
try guest  198.51.100.25 80   allow "guest to internet web"
try guest  198.51.100.25 443  allow "guest to internet https"
try guest  10.20.40.10   80   deny  "guest to portal web"
try guest  10.20.30.70   22   deny  "guest to staff workstation"
try guest  10.20.40.10   22   deny  "guest to portal admin"
try guest  10.20.40.50   5432 deny  "guest to database"
try instr  10.20.40.10   9100 allow "instrument to collector"
try instr  10.20.40.10   80   deny  "instrument to portal web"
try instr  10.20.40.50   5432 deny  "instrument to database"
try instr  198.51.100.25 80   deny  "instrument to internet"
try instr  198.51.100.25 443  deny  "instrument to internet https"
try portal 10.20.30.70   22   deny  "server zone to staff workstation"
try inet   10.20.40.10   80   deny  "internet to portal web"
try inet   10.20.40.50   5432 deny  "internet to database"
try inet   10.20.30.70   22   deny  "internet to staff workstation"
