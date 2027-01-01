# Work in the lab folder
cd ~/m14resp
# Append six failed sign-ins from 203.0.113.80 to the file your agent follows
for n in 1 2 3 4 5 6; do echo "$(date '+%b %e %H:%M:%S') portal01 nsportal[2211]: auth result=fail user=mpark src=203.0.113.80 method=password"; done >> /opt/nslab/replay.log
# Give both chains 45 seconds
sleep 45
# Copy what the receiver logged
ssh wazuh-user@192.168.56.106 "cat hook.log" > hook.log
# Print what the Shuffle integration posted, leaving out the complete alert it carries in all_fields
jq -c 'select(.path == "/shuffle") | .body | del(.all_fields)' hook.log
# Print the case record
jq 'select(.path == "/case") | .body' hook.log
