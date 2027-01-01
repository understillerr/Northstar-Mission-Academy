#!/bin/bash
# task 9 of Mission 14 for seeds 100 to 109: each log through the real agent and manager, alerts file emptied in between
cd ${RUN:-$HOME/wazuh-run}; mkdir -p out/m14
for s in 100 101 102 103 104 105 106 107 108 109; do
 python3 blocks/live14.py make --seed $s --out out/m14/$s
 bash reset.sh; docker exec mgr /var/ossec/bin/agent_control -l | grep nslab-wsl
 docker exec -i ag bash -c 'cat >> /opt/nslab/replay.log' < out/m14/$s/bastion.log
 sleep 20; docker exec mgr cat /var/ossec/logs/alerts/alerts.json > out/m14/$s/alerts.json; wc -l out/m14/$s/alerts.json
done
