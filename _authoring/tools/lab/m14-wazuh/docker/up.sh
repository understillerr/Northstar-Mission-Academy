#!/bin/bash
# fresh manager and agent containers; single analysis threads so alerts keep the order of the log lines
cd ${RUN:-$HOME/wazuh-run}/lab
docker rm -f mgr ag >/dev/null 2>&1
docker run -d --name mgr --hostname wazuh-server --network nslab --ip 192.168.56.106 wazuh/wazuh-manager:4.14.10 >/dev/null
docker exec mgr mkdir -p /home/wazuh-user
docker cp execd.py mgr:/execd.py; docker cp mgr-sudo mgr:/usr/local/bin/sudo; docker cp mgr-systemctl mgr:/usr/local/bin/systemctl; docker cp prep.py mgr:/prep.py
docker exec mgr ln -s /var/ossec/framework/python/bin/python3 /usr/local/bin/python3
docker exec -d mgr python3 /execd.py
docker exec mgr bash -c 'printf "#!/bin/bash\nexec \"\$@\"\n" > /usr/local/bin/setsid; chmod 755 /usr/local/bin/setsid'  # the image has no setsid
sleep 25
docker exec mgr bash -c 'python3 /prep.py mgr; printf "analysisd.event_threads=1\nanalysisd.rule_matching_threads=1\n" >> /var/ossec/etc/local_internal_options.conf; /var/ossec/bin/wazuh-control restart >/dev/null 2>&1'
docker run -d --name ag --hostname nslab-wsl --network nslab --ip 192.168.56.20 --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_PTRACE nslab-agent sleep infinity >/dev/null
docker cp ssh-shim ag:/usr/local/bin/ssh; docker cp ag-systemctl ag:/usr/local/bin/systemctl; docker cp prep.py ag:/prep.py; docker cp start-agent.sh ag:/start-agent.sh
docker exec ag mkdir -p /blocks; docker exec ag /start-agent.sh | tail -1; sleep 20
docker exec mgr /var/ossec/bin/agent_control -l
bash ${RUN:-$HOME/wazuh-run}/reset.sh
