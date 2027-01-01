FROM wazuh/wazuh-agent:4.14.10 AS a
FROM ubuntu:24.04
RUN sed -i s#http://#https://#g /etc/apt/sources.list.d/ubuntu.sources
RUN --mount=type=secret,id=ca,target=/ca.crt,mode=0444 --mount=type=secret,id=p,target=/etc/apt/apt.conf.d/99p,mode=0444 apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y sudo jq apache2 nmap tcpdump suricata iptables curl python3 python3-requests iproute2 kmod procps less nano libcap2-bin cron
COPY --from=a /var/ossec /var/ossec
RUN userdel -r ubuntu; groupadd -g 999 wz 2>/dev/null; getent group 999; useradd -m -u 1000 -s /bin/bash learner && echo 'learner ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/learner
RUN --mount=type=secret,id=ca,target=/ca.crt,mode=0444 SSL_CERT_FILE=/ca.crt suricata-update 2>&1 | tail -8
