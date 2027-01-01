#!/bin/bash
# run one lesson block as the learner in the agent container, saving its output
docker cp ${RUN:-$HOME/wazuh-run}/blocks/$1.sh ag:/blocks/$1.sh >/dev/null
docker exec ag su - learner -c "bash /blocks/$1.sh </dev/null" 2>&1 </dev/null | tee ${RUN:-$HOME/wazuh-run}/out/$1.txt
