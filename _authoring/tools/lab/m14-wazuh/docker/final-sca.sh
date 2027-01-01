#!/bin/bash
# the CIS Ubuntu 24.04 policy (from the manager image's ruleset) on the agent; $1 names the run
cd ${RUN:-$HOME/wazuh-run}; mkdir -p out/sca
if [ "$1" = before ]; then
bash reset.sh
docker cp mgr:/var/ossec/ruleset/sca/cis_ubuntu24-04.yml.disabled /tmp/u.yml
docker cp /tmp/u.yml ag:/var/ossec/ruleset/sca/cis_ubuntu24-04.yml
docker exec -i ag bash -s <<'I'
rm -f /var/ossec/ruleset/sca/cis_amazon*; chown root:wazuh /var/ossec/ruleset/sca/*; chmod 640 /var/ossec/ruleset/sca/*
python3 -c '
import re
p="/var/ossec/etc/ossec.conf"; s=open(p).read()
s=re.sub(r"(<sca>.*?)<enabled>no</enabled>",r"\1<enabled>yes</enabled>",s,count=1,flags=re.S); open(p,"w").write(s)'
I
fi
docker exec ag systemctl restart wazuh-agent
sleep 150
docker exec ag grep " sca:" /var/ossec/logs/ossec.log | tail -4
q(){ docker exec mgr bash -c 'T=$(curl -sk -u wazuh:wazuh -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true"); curl -sk -H "Authorization: Bearer $T" "https://127.0.0.1:55000/'"$1"'"'; }
q "sca/001" > out/sca/$1-sca.json
q "sca/001/checks/cis_ubuntu24-04?result=failed&limit=500&select=id,title" > out/sca/$1-failed.json
docker exec mgr cat /var/ossec/logs/alerts/alerts.json > out/sca/$1-alerts.json
jq -r '.data.affected_items[] | "\(.policy_id): pass \(.pass), fail \(.fail), not applicable \(.invalid), score \(.score)%"' out/sca/$1-sca.json
