# Work in the lab folder
cd ~/m14resp
# Save the server's UTC time as the start of this test
ssh wazuh-user@192.168.56.106 "date -u +%Y-%m-%dT%H:%M:%S" > T4
# Copy the sleep program under another name
# Start the copy in the background and remember its process ID
# Wait a second, then delete the program's file while it runs
# Start a web server on port 8099, on 127.0.0.1 only, in the background, and remember its process ID
python3 -m http.server 8099 --bind 127.0.0.1 > /dev/null 2>&1 & echo $! > web.pid
# Ask osquery yourself, right now, for running programs whose file is gone
# Give the 60-second schedules time to run twice
sleep 150
# Copy the server's alerts file here
ssh wazuh-user@192.168.56.106 "sudo cat /var/ossec/logs/alerts/alerts.json" > alerts.json
# Drop the last line if the server was still writing it
sed -i '$ { /}$/!d }' alerts.json
# Print the three rules' alerts since T4: time, rule, level, description
jq -r --arg t "$(cat T4)" 'select(.timestamp >= $t and (.rule.id | IN("100330", "100340", "100341"))) | "\(.timestamp[11:19]) \(.rule.id) \(.rule.level) \(.rule.description)"' alerts.json
# Stop both test programs
kill "$(cat web.pid)"
