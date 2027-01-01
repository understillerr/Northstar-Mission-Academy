Wazuh data for Module 14 (Northstar Mission Academy)

For learners whose computer can't hold the Wazuh VM. Lessons 14.7 and 14.8 and Mission 14 say when to use which file.

WHERE IT COMES FROM
Every log, alert and answer in this pack is from a real run on January 1, 2027, in Docker containers on one Linux
computer, not from the Wazuh VM that the lessons use:
- server: image wazuh/wazuh-manager:4.14.10 (the manager only, no indexer and no dashboard), named wazuh-server
- agent:  the agent from image wazuh/wazuh-agent:4.14.10, in an ubuntu:24.04 container named nslab-wsl, with
          Apache 2.4.58, Nmap 7.94, Suricata 7.0.3 (Emerging Threats Open rules of that day) and jq 1.7
  Both images give their version as v4.14.10, revision rc2.
The Linux blocks of the lessons ran in their order. Those of 14.7 ran as printed, except the one for the CIS result (see
below); the blocks for Windows and for vulnerabilities did not run. In 14.8 the webhook block ran without its case record,
which needs VirusTotal, and the listening ports were watched without osquery. The 14.8 blocks ran on a second, fresh
server, after the first six blocks of 14.7. What differed from the VM:
- In 14.8 we waited 75 seconds more after two server restarts. In an earlier try the agent was reloading when the alert
  fired, and the response was lost.
- The CIS result comes from a separate run at the end, on the second server, after the Mission's logs. By hand we copied
  the policy cis_ubuntu24-04.yml from the server's image into the agent, removed the agent's other policies and switched
  the module on. We asked the server for this one agent only, repaired check 35594 and let the agent scan again. The
  file agent-ossec.log is from the run of the 14.7 blocks, so it says that the module sca is disabled.
- The server analyzed one line at a time (analysisd.event_threads=1 and analysisd.rule_matching_threads=1), so the
  alerts keep the order of the log lines.
- On the server, the checks of its own files and settings and the vulnerability feed were off.
- The containers have no SSH server and no systemd. Two small helper programs passed the lessons' ssh and systemctl
  commands on.
People, hosts and addresses are made up or from the ranges for documentation and private networks.

FOLDER 14-07 (Lesson 14.7)
alerts.json               the server's alerts file after the last block, complete
T0 to T4                  the server's time at the start of each test
test.log, spray.log       the portal lines of the worked example and of Try it Part 1
nsportal_decoders.xml     the decoders of the lesson
nsportal_rules.xml        the rules of the lesson as first written, with the mistake in rule 100304
suricata_rules.xml        rule 100310
logtest-*.txt             what wazuh-logtest printed: test.log before and after the repair, spray.log with the
                          lesson's rules, and spray.log with a frequency rule that counts per user
try_rules.py              a small, strict teaching model of the rule features the lesson uses. It is not Wazuh. We asked
                          wazuh-logtest 93 combinations of rules, decoders and lines: the script gave the same
                          answers in 45 and stopped with a message in 48. It counts seconds by the times in the log;
                          wazuh-logtest counts from when each line arrives, in a window up to 2 seconds longer
agent-ossec.log           the agent's own log; the one line that names the computer's kernel is left out
access.log                Apache's access log of the scan
suri/eve.json             Suricata's output for the same scan
sca.json, sca-failed.json the CIS Ubuntu 24.04 result of the agent's container, as the server's API gave it
sca-alerts.json           the alerts of the check that was then repaired

FOLDER 14-08 (Lesson 14.8)
alerts.json               the server's alerts file after the last block, complete
T0, T4, T5                the server's time at the start of three tests
active-responses.log      the agent's own log of its responses
hook.log                  what the webhook receiver got from the Shuffle integration
remove-threat.sh          the removal script of the lesson

FOLDER mission-14 (Mission 14, task 9)
alerts-100.json to        the server's alerts for the log that live14.py makes for seeds 100 to 109, one seed at a time.
alerts-109.json           Cut out: every alert whose location is /var/ossec/logs/active-responses.log. Those were late
                          reports on responses from the 14.8 blocks (two in seed 100, one in seed 102)

NOT IN THE PACK
Nothing was made up to fill a gap. These parts were not run for the pack, so read the lessons' printed output:
the Windows agent (file changes with who-data, Defender, the Windows CIS result, host isolation), vulnerability
detection, VirusTotal and osquery.

The titles of the CIS checks come from Wazuh's policy file cis_ubuntu24-04.yml (GPL version 2, Wazuh Inc.), which follows
the CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0.
Check the files before you start: sha256sum -c SHA256SUMS
Lesson 14.7 changes nsportal_rules.xml, so after that this one file fails the check. Extract the pack again to restore it.
