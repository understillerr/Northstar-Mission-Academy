#!/bin/bash
docker exec mgr bash -c '/var/ossec/bin/wazuh-control stop >/dev/null 2>&1; : > /var/ossec/logs/alerts/alerts.json; /var/ossec/bin/wazuh-control start >/dev/null 2>&1'; sleep 35
