#!/bin/bash
# the repair of check 35594 in the agent's container: only root may read or change /etc/crontab
docker exec ag bash -c 'chown root:root /etc/crontab; chmod og-rwx /etc/crontab'
