#!/bin/bash
# how often does 100303 fire on six same-second failures, by thread count
for th in 1 2 4; do
 docker exec mgr bash -c "sed -i '/_threads=/d' /var/ossec/etc/local_internal_options.conf; printf 'analysisd.event_threads=$th\nanalysisd.rule_matching_threads=$th\n' >> /var/ossec/etc/local_internal_options.conf; /var/ossec/bin/wazuh-control restart >/dev/null 2>&1"; sleep 35
 for n in $(seq 1 10); do docker exec ag su - learner -c "for i in 1 2 3 4 5 6; do echo \"\$(date '+%b %e %H:%M:%S') portal01 nsportal[2211]: auth result=fail user=jlee src=203.0.113.$((th*20+n)) method=password\"; done >> /opt/nslab/replay.log"; sleep 2; done; sleep 5
 for n in $(seq 1 10); do docker exec mgr grep -c "\"id\":\"100303\".*203.0.113.$((th*20+n)) " /var/ossec/logs/alerts/alerts.json; done | sort | uniq -c | sed "s/^/threads $th: runs,alerts100303 /"
done
