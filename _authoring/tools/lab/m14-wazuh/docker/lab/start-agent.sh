#!/bin/bash
groupadd -r wazuh; useradd -r -g wazuh -d /var/ossec -s /usr/sbin/nologin wazuh
chown -R --from=999:999 wazuh:wazuh /var/ossec; chown -R --from=:999 :wazuh /var/ossec
chmod 4755 /usr/bin/sudo
C=/var/ossec/etc/ossec.conf
sed -i 's/CHANGE_MANAGER_IP/192.168.56.106/;s/CHANGE_MANAGER_PORT/1514/;s/CHANGE_ENROLL_IP/192.168.56.106/;s/CHANGE_ENROLL_PORT/1515/;s/CHANGE_AGENT_NAME/nslab-wsl/;s/CHANGE_AGENT_GROUP/default/' $C
python3 /prep.py agent
mkdir -p /opt/nslab/watched; touch /opt/nslab/replay.json /opt/nslab/replay.log; chown -R learner: /opt/nslab
cat >> $C <<'XML'

<ossec_config>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/nslab/replay.json</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/opt/nslab/replay.log</location>
  </localfile>
  <syscheck>
    <directories realtime="yes">/opt/nslab/watched</directories>
  </syscheck>
</ossec_config>
XML
/var/ossec/bin/wazuh-control start
