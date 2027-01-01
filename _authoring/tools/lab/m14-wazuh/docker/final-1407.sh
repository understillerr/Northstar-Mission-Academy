#!/bin/bash
# the 14.7 blocks, as printed in the lesson, in order
cd ${RUN:-$HOME/wazuh-run}; bash up.sh
for b in 01 02 03 04 05 06 11 12 13 14 16 18; do echo "== $b $(date -u +%T)"; timeout 400 ./run.sh 14-07-$b; done
docker cp ag:/home/learner/m14depth out/; docker cp ag:/opt/nslab/web/access.log out/access.log; docker exec ag cat /var/ossec/logs/ossec.log > out/agent-ossec.log
