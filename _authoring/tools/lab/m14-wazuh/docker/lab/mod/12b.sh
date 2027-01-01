cd ~/m14resp
# Install the integration where integratord looks, and copy Wazuh's launcher under the same name (it runs the .py beside it with Wazuh's Python)
ssh wazuh-user@192.168.56.106 "sudo install -o root -g wazuh -m 750 custom-nscase.py /var/ossec/integrations/custom-nscase.py && sudo cp -p /var/ossec/integrations/shuffle /var/ossec/integrations/custom-nscase"
# Start the receiver in the background (setsid and the redirections let it outlive this SSH session)
ssh wazuh-user@192.168.56.106 "setsid nohup python3 hookrecv.py > /dev/null 2>&1 < /dev/null &"
# Append two integrations: the guessing rule and the isolation rule go to the Shuffle hook, VirusTotal detections to the case hook
ssh wazuh-user@192.168.56.106 "sudo tee -a /var/ossec/etc/ossec.conf > /dev/null" <<'XML'

<ossec_config>
  <integration>
    <name>shuffle</name>
    <hook_url>http://127.0.0.1:8088/shuffle</hook_url>
    <rule_id>100303,100350</rule_id>
    <alert_format>json</alert_format>
  </integration>

  <integration>
    <name>custom-nscase</name>
    <hook_url>http://127.0.0.1:8088/case</hook_url>
    <rule_id>87105</rule_id>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
XML
# Restart the manager
ssh wazuh-user@192.168.56.106 "sudo systemctl restart wazuh-manager"
# Give the manager 40 seconds to come back
sleep 40
# Show the integrations the daemon enabled
ssh wazuh-user@192.168.56.106 "sudo grep 'Enabling integration' /var/ossec/logs/ossec.log | tail -n 3"
