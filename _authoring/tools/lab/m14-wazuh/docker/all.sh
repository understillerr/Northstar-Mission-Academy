#!/bin/bash
# the whole run for the data pack, in order; copy this folder to $RUN (default ~/wazuh-run) first and run it there
# needs: docker, network nslab (docker network create --subnet 192.168.56.0/24 nslab), image nslab-agent (lab/img/Dockerfile,
# written for a build behind a proxy: the secrets ca and p are its certificate file and its apt proxy file), and the lessons'
# blocks (mkdir blocks; python3 extract.py COURSE_FOLDER), and live14.py from the Mission page saved in blocks/
cd "${RUN:-$HOME/wazuh-run}" && mkdir -p out cmp
bash final-1407.sh > out/final-1407.log 2>&1
bash compare.sh > out/compare.txt 2>&1
bash final-1408.sh > out/final-1408.log 2>&1
bash final-m14.sh > out/final-m14.log 2>&1
bash final-sca.sh before > out/final-sca.log 2>&1
# then repair one failed check in the agent's container (see sca-fix.sh) and run: bash final-sca.sh after
