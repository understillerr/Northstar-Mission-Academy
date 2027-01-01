# Work in the lab folder
cd ~/m14resp
# Write the receiver: a stand-in for a SOAR or case tool's webhook
cat > hookrecv.py <<'PY'
#!/usr/bin/env python3
# hookrecv.py: a stand-in for a SOAR or case tool's webhook.
# It listens on 127.0.0.1:8088 only and appends every POST it gets to hook.log, one JSON object per line.
import json, time
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            doc = json.loads(body)
        except ValueError:
            doc = {"raw": body.decode("utf-8", "replace")}
        line = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "path": self.path, "body": doc}
        with open("hook.log", "a") as f:
            f.write(json.dumps(line) + "\n")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"success": true}\n')

    def log_message(self, *args):
        pass

HTTPServer(("127.0.0.1", 8088), Hook).serve_forever()
PY
# Write the custom integration: it turns one alert into a short case record and posts it
cat > custom-nscase.py <<'PY'
#!/usr/bin/env python3
# custom-nscase.py: a Wazuh custom integration for the lab.
# wazuh-integratord runs it with three arguments: the alert's JSON file, the api_key and the hook_url.
import json, sys
import requests

alert = json.load(open(sys.argv[1]))
hook_url = sys.argv[3]
rule = alert.get("rule", {})
data = alert.get("data", {})
vt = data.get("virustotal", {})

observables = []
if data.get("srcip"):
    observables.append({"type": "ip", "value": data["srcip"]})
if data.get("srcuser"):
    observables.append({"type": "user", "value": data["srcuser"]})
if vt.get("source", {}).get("file"):
    observables.append({"type": "file", "value": vt["source"]["file"]})
if vt.get("sha1"):
    observables.append({"type": "sha1", "value": vt["sha1"]})

level = int(rule.get("level", 0))
case = {
    "title": rule.get("description", "Wazuh alert"),
    "severity": "high" if level >= 12 else "medium" if level >= 7 else "low",
    "source": "wazuh",
    "source_ref": alert.get("id"),
    "agent": alert.get("agent", {}).get("name"),
    "rule_id": rule.get("id"),
    "attack": rule.get("mitre", {}).get("id", []),
    "observables": observables,
}
requests.post(hook_url, json=case, timeout=10)
PY
# Copy both files to wazuh-user's home folder on the server
# (the two files were copied with docker cp)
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
