#!/bin/bash
# the 14.8 blocks that need neither Windows, VirusTotal nor osquery: as printed, or from lab/mod where a part was cut
cd ${RUN:-$HOME/wazuh-run}
# a fresh server and agent with the lesson 14.7 decoder, rules and watched folder (its first six blocks)
bash up.sh; for b in 01 02 03 04 05 06; do timeout 400 ./run.sh 14-07-$b > /dev/null; done
bash reset.sh
# after the first restart of a changed server the agent reloads once, and a response sent during the reload is lost: wait it out
settle(){ sleep 75; }
go(){ echo "== $1 $(date -u +%T)"; timeout 500 ./run.sh 14-08-$1; }
for n in 12a 12b 13 15 17; do cp lab/mod/$n.sh blocks/14-08-$n.sh; done
for b in 01 02; do go $b; done; settle
for b in 03 04 05 06 09 12a; do go $b; done
docker cp ag:/home/learner/m14resp/hookrecv.py /tmp/h.py; docker cp ag:/home/learner/m14resp/custom-nscase.py /tmp/c.py
docker cp /tmp/h.py mgr:/home/wazuh-user/hookrecv.py; docker cp /tmp/c.py mgr:/home/wazuh-user/custom-nscase.py
go 12b; settle
for b in 13 15 16 17 18 19; do go $b; done
docker cp ag:/home/learner/m14resp out/; docker exec ag cat /var/ossec/logs/active-responses.log > out/active-responses.log
docker exec mgr bash -c 'grep -E "white list|ar.*queue" /var/ossec/logs/ossec.log' > out/mgr-whitelist.log
