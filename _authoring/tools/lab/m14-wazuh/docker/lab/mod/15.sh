# Append one command for the agent to run every 60 seconds: the addresses and ports with a listening TCP socket
sudo tee -a /var/ossec/etc/ossec.conf > /dev/null <<'XML'

<ossec_config>
  <localfile>
    <log_format>full_command</log_format>
    <command>ss -H -tln | awk '{print $4}' | sort</command>
    <alias>nslab listening tcp</alias>
    <frequency>60</frequency>
  </localfile>
</ossec_config>
XML
# Restart the agent so it reads the new configuration
sudo systemctl restart wazuh-agent
