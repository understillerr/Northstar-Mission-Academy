"""Northstar Mission Academy, curriculum map v2.

Rule: every concept has exactly ONE home lesson. Other lessons link back to it.
`cards` = existing concept cards (from the 61 current lessons) that this lesson now owns.
`new`   = concepts not taught anywhere in the current course.
`uses`  = earlier lessons this one depends on (checked: must come first).
Platform lessons (Linux, Windows, cloud) may APPLY a concept whose home is elsewhere; they do not re-teach it.
"""

PARTS = [
    ('Part 1: Foundations', 'Beginner', ['01', '02', '03', '04', '05', '06', '07']),
    ('Part 2: Core security', 'Beginner to intermediate', ['08', '09', '10']),
    ('Part 3: Defensive operations', 'Intermediate', ['11', '12', '13', '14']),
    ('Part 4: Building and testing securely', 'Intermediate', ['15', '16', '17', '18', '19', '20']),
    ('Part 5: Specialist depth and professional practice', 'Intermediate', ['21', '22', '23']),
    ('Electives', 'Intermediate', ['E1', 'E2', 'E3']),
]

L = lambda title, cards=(), new=(), uses=(): {'title': title, 'cards': list(cards), 'new': list(new), 'uses': list(uses)}

MISSIONS = [
 # Phase 5 step 6 (November 27, 2026, Owner): Module 0, IT support fundamentals, read first. Built at the end of the
 # map while draft; signed off and moved here, to the front of MISSIONS and restructure.PLAN, on November 28, 2026 (S6-5).
 ('S0', 'IT support fundamentals', [
  ('The help desk', [
   L('The help desk and the support ticket', [], ['Help desk work: categories, severity and escalation levels', 'Writing a support ticket another technician can act on']),
  ]),
  ('Troubleshooting and hardware', [
   L('A troubleshooting method', [], ['The six steps of the troubleshooting method', 'Using the method at the help desk: limits, changes and escalation'], ['S0.01']),
   L('Inside a PC: hardware and safe handling', [], ['The parts inside a PC and the symptoms that point to them', 'Safe handling: static, power, batteries and lifting'], ['S0.02']),
  ]),
  ('Accounts, Windows and networks', [
   L('Accounts, passwords and access requests', [], ['Lockouts and password resets: check the person, then the account', 'Access requests: approval, least privilege and end dates'], ['S0.01']),
   L('Windows support tools', [], ['Seeing what a PC is doing: Task Manager, Event Viewer and system information', 'Repair and policy tools: DISM, sfc, chkdsk and gpupdate'], ['S0.02']),
   L('Network problems from the help desk chair', [], ['From symptom to layer: ipconfig, ping and the order of checks', 'Names, shares and ports: nslookup, net use and Test-NetConnection'], ['S0.02']),
  ]),
 ]),
 ('01', 'Security orientation', [
  ('Welcome to security', [
   L('What security protects', ['04.01.01:CIA and security objectives', '04.01.01:Threats, vulnerabilities and exploits', '04.01.01:Risk and uncertainty']),
   L('Security roles and career paths', [], ['Security job families: SOC analyst, engineer, incident responder, penetration tester, GRC analyst', 'Entry routes, certifications (Security+, CySA+, Network+) and what employers screen for']),
   L('Controls and how defenders think', ['04.01.02:Control categories', '04.01.02:Defense in depth and separation of duties', '04.01.02:Least privilege and least functionality']),
   L('Law, ethics and permission', [], ['Computer crime law', 'Authorization in writing']),
  ]),
  ('Working like an engineer', [
   L('Reasoning from evidence', ['21.01.01:Scope and reproduction', '21.01.01:Hypotheses and controlled tests', '21.01.01:Evidence and uncertainty', '21.01.01:Research and reproducibility']),
   L('Writing up your work', ['21.01.02:Technical and executive writing', '21.01.02:Diagrams and handoffs']),
   L('Building a safe practice lab', ['10.01.01:Hypervisors and guest networks', '02.01.02:Virtual machines, containers and exhaustion'], ['Enabling hardware virtualization (VT-x / AMD-V) in firmware', 'VM snapshots as a lab safety net', 'No-VM fallback: GitHub Codespaces and Killercoda in the browser, free with no card']),
  ]),
 ]),
 ('02', 'How computers work', [
  ('Inside the machine', [
   L('How computers represent data', ['02.01.01:Binary and hexadecimal', '02.01.01:Encodings and endianness']),
   L('CPU, memory and storage', ['02.01.01:CPU, registers and instruction sets', '02.01.01:RAM, storage and caches'], [], ['02.01']),
   L('Processes, threads and memory', ['02.01.01:Virtual memory', '02.01.01:Processes, threads and scheduling', '02.01.01:Stack, heap and allocation'], [], ['02.02']),
  ]),
  ('The operating system', [
   L('The kernel boundary', ['02.01.02:User mode, kernel mode and system calls', '02.01.02:PATH, environment and dependencies'], [], ['02.03']),
   L('Files and filesystems', ['02.01.02:Files, links and metadata', '02.01.02:Partitions, filesystems and mounts']),
   L('Boot and hardware trust', ['02.01.02:Boot, UEFI and Secure Boot', '02.01.02:TPM and recovery', '20.01.01:Firmware and boot trust']),
  ]),
 ]),
 ('03', 'Linux fundamentals', [
  ('Using Linux', [
   L('The shell and the filesystem', ['02.03.01:Filesystem layout and mounts', '02.03.01:Pipes, quoting and exit status'], ['Navigating, reading and searching files from the command line'], ['02.05']),
   L('Users, groups and permissions', ['02.03.01:Users, groups and ordinary permissions', '02.03.01:Special permissions', '02.03.01:chmod, chown and sudo'], [], ['01.03']),
   L('Software and package trust', ['02.03.01:Packages and repository trust']),
  ]),
  ('Running Linux', [
   L('Processes and services', ['02.03.02:Processes, signals and resources', '02.03.02:systemd, journals and timers'], [], ['02.03']),
   L('Linux logging and auditing', ['02.03.02:Auditing and firewalls'], ['Reading auth.log and journalctl to answer "who logged in, and when?"']),
   L('Hardening Linux', ['02.03.02:SELinux, AppArmor and capabilities', '02.03.02:Updates, disk encryption and rollback']),
   # Phase 6 step 6-3 (P6-07, December 2, 2026): planned as one 3.7; Owner split it into 3.7 and 3.8 (P6-S8), last in
   # the mission, so nothing is renumbered and no uses code moves.
   L('Shell environment, scheduling and archives', [], ['Text tools and the shell environment', 'Scheduling jobs with cron and at', 'Archives, compression and installing from git'], ['02.04', '03.01', '03.04']),
   L('Storage, kernel, network and services', [], ['Devices, storage and the kernel', 'Network settings from the shell', 'Serving a page with Apache and querying MariaDB'], ['02.05', '03.01', '03.04', '03.06']),
   # Expert review fixes, Phase B (December 18, 2026, Owner chose a new lesson over moving 8.1): reading the Python and
   # Bash scripts that Modules 4 to 6 run, last in the mission so nothing is renumbered.
   L('Reading Python and Bash scripts', [], ['Reading a Bash script', 'Reading a Python script', 'Run, change one value, predict, check'], ['03.01', '03.04', '03.07']),
  ]),
 ]),
 ('04', 'Networking', [
  ('How data moves', [
   L('Layers and encapsulation', ['01.01.01:Layering and encapsulation']),
   L('IP addressing and subnets', ['01.01.01:IPv4 and IPv6 address scope', '01.01.01:CIDR and subnet arithmetic'], [], ['02.01']),
   L('Local networks and switching', ['01.01.01:MAC, ARP and Neighbor Discovery', '01.01.01:Switching and VLANs', '01.01.01:Loops and spanning tree']),
   L('TCP, UDP and ports', ['01.01.02:TCP state and delivery', '01.01.02:UDP, ports and sockets']),
   L('Routing and translation', ['01.01.02:Routing and asymmetric paths', '01.01.02:NAT and PAT', '01.01.02:Performance and MTU', '01.01.02:Routing control and software-defined networks']),
   L('Capturing and reading packets', ['01.01.03:Diagnostics and diagrams'], ['Packet capture with tcpdump and Wireshark', 'Following a TCP stream and reading a handshake'], ['04.04']),
   # Phase 6 step 6-1 (P6-01, December 2, 2026): Wireshark and tshark in depth, after 4.6, no renumber.
   L('Wireshark and tshark in depth', [], ['Shaping the view: time, names, decoding and profiles', 'Statistics and expert information', 'Decrypting, cutting and combining captures'], ['04.06']),
  ]),
  ('Core services', [
   L('DNS', ['01.02.01:DNS resolution and records'], ['DNS security basics: spoofing, DNSSEC, DNS over HTTPS']),
   L('DHCP, ICMP and NTP', ['01.02.01:DHCP leases', '01.02.01:ICMP and ICMPv6', '01.02.01:NTP and time evidence']),
   L('HTTP and the web', ['01.02.02:HTTP, HTTPS and QUIC', '14.01.01:HTTP messages and sessions']),
   L('Remote access: SSH and RDP', ['01.02.02:SSH and RDP', '02.03.02:SSH and authentication'], [], ['03.02']),
   L('File sharing and directory protocols', ['01.02.02:SMB and LDAP']),
   L('Email protocols', ['01.02.02:SMTP and IMAP']),
   L('Monitoring and service identification', ['01.02.01:SNMP monitoring', '01.02.01:Default ports and identification']),
   # Phase 6 step 6-1 (P6-02, December 2, 2026): moved from 4.8 to 5.8 by Owner (P6-S3), after 5.7, no renumber.
   L('Reading protocols and troubleshooting with packets', [], ['IP headers in captured packets', 'Service protocols on the wire: DHCP, DNS and SMTP', 'Slow and failing connections'], ['04.04', '04.07', '04.08', '04.09', '04.13']),
  ]),
  ('Network defenses', [
   L('Firewalls', ['01.01.03:Stateful and stateless filtering'], ['Host firewalls in practice: nftables/ufw and Windows Defender Firewall'], ['04.04']),
   L('Proxies and load balancers', ['01.01.03:Proxies, reverse proxies and load balancers']),
   L('VPNs and tunnels', ['01.01.03:VPNs and split tunneling', '01.02.02:IPsec and tunnels']),
   L('Wireless security', ['01.01.03:Wireless and 802.1X', '20.01.02:Wireless and radio context'], ['WPA2/WPA3 modes and common Wi-Fi attacks']),
   L('Segmentation and zero trust', ['01.01.03:Segmentation and microsegmentation', '04.01.02:Zero trust and explicit decisions']),
   L('Intrusion detection and prevention', ['06.01.01:IDS and IPS'], ['Reading a Suricata alert']),
   # Phase 6 step 6-3 (P6-08, December 2, 2026, chat P6-S9): last in Module 6 and in the mission, so nothing is
   # renumbered and no uses code moves.
   L('Anonymity networks for defenders', [], ['How Tor works', 'SOCKS proxies and proxychains', 'Finding anonymity traffic and choosing a policy'], ['04.07', '04.17', '04.18', '04.21']),
  ]),
 ]),
 ('05', 'Windows', [
  ('Using Windows', [
   L('PowerShell fundamentals', [], ['PowerShell cmdlets, objects and the pipeline', 'Execution policy and why it is not a security boundary'], ['03.01']),
   L('Windows identity: users, SIDs and tokens', ['02.02.01:Users, groups, SIDs and tokens']),
   L('Windows permissions', ['02.02.01:NTFS and inheritance', '02.02.01:Share permissions and UAC'], [], ['05.02']),
   L('Processes, services and persistence points', ['02.02.01:Processes and parent-child relationships', '02.02.01:Services and scheduled tasks', '02.02.01:Registry and WMI'], [], ['02.03']),
  ]),
  ('Securing Windows', [
   L('Windows logging and Sysmon', ['02.02.02:Event logs and auditing', '02.02.02:PowerShell and Sysmon'], ['Key security event IDs (4624, 4625, 4688, 4720, 4732, 7045)', 'Writing and testing a Sysmon configuration']),
   L('Endpoint protection and application control', ['02.02.02:Firewall, endpoint protection and application control']),
   L('Baselines, updates and server roles', ['02.02.02:Patching and baselines', '02.02.02:Server roles and backups']),
  ]),
 ]),
 ('06', 'Scripting, automation and version control', [
  ('Python and Bash', [
   L('Programming fundamentals', ['03.01.01:Types and control flow', '03.01.01:Collections and algorithms', '03.01.01:Modules, classes and files']),
   L('Bash scripting', [], ['Variables, loops and conditionals in Bash', 'Turning a one-liner into a safe script'], ['03.01']),
   L('Working with data: CSV, JSON, regex and SQL', ['03.01.01:Structured formats', '03.01.01:Regex and SQL', '03.01.01:Errors and deterministic output']),
   L('Talking to APIs', ['03.01.02:APIs and clients', '03.01.02:Retries and rate limits'], [], ['04.10']),
   L('Injection: when data becomes code', ['03.01.02:Shells and command injection', '14.01.02:Injection and parameter binding'], [], ['06.03']),
   L('Writing reliable tools', ['03.01.02:Testing and debugging', '03.01.02:Concurrency and idempotence', '03.01.02:Dependencies, secrets and interfaces', '03.01.02:Language choices']),
  ]),
  ('Version control', [
   L('Git fundamentals', ['09.01.01:Repositories and commits', '09.01.01:Branches, diffs and merges', '09.01.01:Pull requests and review']),
   L('Documentation and reproducibility', ['09.01.01:README and reproducibility'], [], ['01.04']),
   # Phase 6 step 6-2 (P6-05, December 2, 2026): planned as 8.2 with a renumber; Owner chose 8.9 (P6-S6), last in the
   # mission, so nothing is renumbered and no uses code moves.
   L('Python in depth: building a tested tool', [], ['Functions, classes and errors in depth', 'Packages, virtual environments and pytest', 'Building a file integrity checker'], ['06.01', '06.03', '06.06', '06.08']),
   # Phase 6 step 6-2 (P6-06, December 2, 2026): planned as one 8.3; Owner split it into 8.10 and 8.11 (P6-S7), last in
   # the mission, so nothing is renumbered and no uses code moves.
   L('Charting security data with Matplotlib', [], ['Charts from log data', 'From CSV, JSON and an API to a chart', 'Charts that tell the truth'], ['06.03', '06.04', '06.06', '06.09']),
   L('Building a web app with Django: accounts and per-user data', [], ['Projects, apps, models and migrations', 'Views, templates and accounts', 'Per-user data, tested'], ['04.10', '06.03', '06.06', '06.09']),
  ]),
 ]),
 ('07', 'Cryptography and PKI', [
  ('Cryptographic building blocks', [
   L('Encoding, hashing and encryption', ['15.01.01:Encoding, hashing and encryption', '15.01.01:Hashes and HMAC'], [], ['02.01']),
   L('Symmetric and asymmetric encryption', ['15.01.01:Symmetric and asymmetric systems', '15.01.01:Authenticated encryption and nonces']),
   L('Signatures, key exchange and randomness', ['15.01.01:Signatures and key exchange', '15.01.01:Randomness and passwords'], ['Password cracking: why fast hashes fall to offline attacks']),
  ]),
  ('Trust and keys in practice', [
   L('Certificates and PKI', ['15.01.02:Certificates and authorities', '15.01.02:PKI and trust stores', '15.01.02:Expiry and revocation']),
   L('TLS', ['15.01.02:TLS handshakes and forward secrecy', '01.02.02:TLS identity'], [], ['04.10', '07.04']),
   L('Managing keys and secrets', ['15.01.02:Key and secret lifecycle', '07.01.02:Keys and secret stores'], ['Secret managers and vaults']),
   L('Encryption at rest and in transit', ['15.01.02:At rest, in transit and agility', '02.02.02:BitLocker and keys'], ['Linux disk encryption with LUKS'], ['02.06']),
  ]),
 ]),
 ('08', 'Identity and access', [
  ('Identity concepts', [
   L('Authentication, authorization and accounting', ['05.02.01:Authentication, authorization and accounting', '05.02.01:Enrollment and recovery']),
   L('Passwords, MFA and passkeys', ['05.02.01:Passwords, MFA and passkeys'], [], ['07.03']),
   L('Sessions and logout', ['05.02.01:Sessions and revocation', '14.01.01:Recovery, logout and sessions'], [], ['04.10']),
   L('Authorization models', ['05.02.01:RBAC and ABAC', '05.02.01:Least privilege and emergency access'], [], ['01.03']),
   L('Single sign-on and federation', ['05.02.02:SSO and federation', '05.02.02:SAML, OAuth and OIDC']),
   L('Tokens and JWTs', ['05.02.02:Token validation', '14.01.01:JWT and token claims'], [], ['07.03']),
   # 10.7 (thread "Add free offline Microsoft cloud labs", December 12, 2026, Owner's option A): PIM model and PIM audit review.
   L('Privileged and conditional access', ['05.02.02:PAM, JIT and conditional access'], ['Privileged Identity Management in Entra ID'], ['04.20']),
   L('Identity lifecycle and workload identities', ['05.02.02:Lifecycle and external grants', '05.02.02:Workload identities and secrets', '07.01.01:Human and workload identity', '05.01.02:Access reviews and recovery'], [], ['07.06']),
  ]),
  ('Enterprise directories', [
   L('Active Directory structure', ['05.01.01:AD DS, domains and forests', '05.01.01:Organizational units and groups'], [], ['05.02']),
   L('Group Policy', ['05.01.01:GPO scope and effective policy']),
   L('Kerberos and NTLM', ['05.01.01:DNS, time and Kerberos', '05.01.01:NTLM and legacy dependence', '01.02.02:Kerberos and dependencies'], [], ['04.08', '04.09']),
   L('Service accounts and administrative tiers', ['05.01.01:Service accounts and delegation', '05.01.02:Administrative separation']),
   L('Trusts and certificate services', ['05.01.02:Directory trusts and replication', '05.01.02:AD CS and certificates'], [], ['07.04']),
   # 11.6 (thread "Add free offline Microsoft cloud labs", December 12, 2026, Owner's option A): sign-in and audit log lab on made-up records.
   L('Entra ID and hybrid identity', ['05.01.02:Entra ID versus AD DS', '05.01.02:Hybrid synchronization'], ['Reading Entra sign-in and audit logs']),
   L('Attacking and defending Active Directory', [], ['Kerberoasting, AS-REP roasting, pass-the-hash and DCSync', 'Attack paths with BloodHound and how to break them'], ['08.11']),
  ]),
 ]),
 ('09', 'Threats, attacks and threat modeling', [
  ('How attacks work', [
   L('Social engineering and phishing', ['04.02.01:Phishing and social engineering']),
   L('Credential attacks', ['04.02.01:Guessing and reused credentials', '04.02.01:MFA fatigue and recovery abuse'], ['Password spraying and credential stuffing'], ['08.02']),
   L('Session theft and network interception', ['04.02.01:Session and token theft', '04.02.01:Adversary-in-the-middle and local-network abuse'], [], ['08.03']),
   L('Insiders and third parties', ['04.02.01:Insiders and third-party access']),
   L('Malware types', ['04.02.02:Malware, ransomware and recovery interference'], ['Malware taxonomy: virus, worm, trojan, RAT, rootkit, infostealer, loader']),
   L('From foothold to impact', ['04.02.02:Exposed services and misconfiguration', '04.02.02:Privilege escalation and persistence', '04.02.02:Lateral movement and exfiltration', '04.02.02:DoS and DDoS']),
   L('Attack frameworks: kill chain and ATT&CK', ['04.02.02:Attack sequences and observability', '18.01.01:TTPs, campaigns and ATT&CK', '04.02.02:Injection, authorization and supply chains'], ['Cyber Kill Chain']),
  ]),
  ('Threat modeling and controls', [
   L('Threat modeling', ['04.01.01:Trust boundaries and data flows', '04.01.01:STRIDE and abuse cases', '04.01.01:Attack trees and paths']),
   L('Designing controls that work', ['04.01.02:Secure defaults and fail-safe behavior', '04.01.02:Effectiveness and residual risk'], [], ['01.03']),
  ]),
  ('Actors and vectors', [
   L('Threat actors and vectors', [], ['Threat actors, motivations and attributes', 'Threat vectors and sources', 'Spyware, keyloggers, logic bombs and fileless malware']),
  ]),
 ]),
 ('10', 'Security architecture and resilience', [
  ('Design', [
   L('Architecture from requirements', ['08.01.01:Business requirements', '08.01.01:Architecture decisions and ownership']),
   L('Trust zones and management paths', ['08.01.01:Trust zones and management paths', '08.01.01:Identity, endpoint and remote-access architecture'], [], ['04.20']),
   L('Third-party integrations', ['08.01.01:Third-party integrations', '08.01.01:Logging and key architecture']),
  ]),
  ('Resilience', [
   L('Availability and graceful degradation', ['08.01.02:Availability and fault tolerance', '08.01.02:Capacity and graceful degradation']),
   L('Backups, RTO and RPO', ['08.01.02:Protected backups', '08.01.02:RTO and RPO', '10.01.01:Snapshots and backups', '08.01.02:Dependency order and continuity']),
   L('Change control and control validation', ['08.01.02:Observability and change control', '08.01.02:Control validation over time']),
  ]),
 ]),
 ('11', 'Logging, SIEM and detection', [
  ('Collecting the evidence', [
   L('What to log and why', ['06.01.01:Event-source coverage', '06.01.01:Retention, integrity and privacy'], [], ['05.05', '03.05']),
   L('The collection pipeline', ['06.01.01:Collection and normalization', '06.01.01:Time, delay and duplication', '06.01.01:Health monitoring'], [], ['04.09']),
   L('SIEM, EDR, NDR and XDR', ['06.01.01:SIEM, EDR, NDR and XDR'], ['Hands-on: Wazuh or Security Onion in the lab'], ['11.01', '11.02', '04.21']),
  ]),
  ('Detection engineering', [
   L('Searching and correlating events', ['06.01.02:Queries and correlation', '06.01.02:Windows and thresholds'], ['Query languages in practice: KQL on a free Azure Data Explorer cluster and SPL on Splunk Free']),
   L('Baselines, anomalies and measurement', ['06.01.02:Baselines and anomalies', '21.01.01:Statistics and measurement']),
   L('Measuring a detection: precision and recall', ['06.01.02:Precision and recall']),
   L('Writing rules: Sigma and YARA', ['06.01.02:Sigma and YARA', '16.01.01:YARA and false matches'], ['Testing a Sigma rule against positive and negative samples']),
   L('Testing detections with adversary emulation', [], ['Atomic Red Team in an isolated lab', 'Mapping detection coverage to ATT&CK'], ['09.07']),
  ]),
  ('Security operations', [
   L('Alert triage and the SOC workflow', ['06.01.02:Triage and lifecycle'], ['SOC tiers, queues, playbooks and shift handoff'], ['04.21', '11.03']),
   L('Analyzing a phishing report', [], ['Reading email headers, URLs and attachments safely'], ['04.13', '09.01']),
   L('Automation and SOAR', [], ['SOAR playbooks and when automation is safe'], ['11.09', '11.10']),
   # Phase 6 step 6-4 (P6-12, December 3, 2026, chat P6-S13): last in Module 14 (Owner's choice over the matrix's
   # 14.4), so nothing is renumbered.
   L('Wazuh in depth: detection', [], ['Decoders and rules you write', 'Watching hosts: files, configuration and vulnerabilities', 'Network, web and Windows sources'], ['11.03', '11.09', '04.21', '05.05']),
   # Phase 6 step 6-4 (P6-13, December 3, 2026, chat P6-S14): last in Module 14, after 14.7, so nothing is renumbered.
   L('Wazuh in depth: response and integrations', [], ['Active response: commands the server sends', 'Integrations: sending alerts to other tools', 'Asking endpoints questions: commands and osquery'], ['11.03', '11.09', '11.11']),
   # Phase 6 step 6-7 (P6-26, December 5, 2026, chat P6-S29): EDR internals for defenders, two lessons by Owner's card
   # (one would pass the 6,000-word cap), last in Module 14 instead of the matrix's 7.8, so nothing is renumbered.
   L('How an EDR sees Windows', [], ['User-mode hooks and their limits', 'Kernel callbacks', 'Minifilters, named pipes and network filters'], ['11.03', '05.05', '05.06', '02.04']),
   L('Protecting the sensor', [], ['ETW and the Threat-Intelligence provider', 'AMSI, early launch and protected processes', 'What tampering looks like and how to alert on it'], ['11.14', '05.06', '05.07', '02.06', '11.12']),
  ]),
  # Expert-review fix plan Phase C1 (December 18, 2026): detection as code. Its own topic, last in mission 11 so no v2 code
  # moves; restructure.PLAN puts it in Module 15 after 'Detection engineering', so it becomes 15.6.
  ('Detection as code', [
   L('Detection as code', [], ['A detection repository with tests', 'Running the tests on every change', 'Reviewing and shipping a rule change'], ['06.07', '11.07', '11.08']),
  ]),
 ]),
 ('12', 'Incident response and forensics', [
  ('Incident response', [
   L('Preparing for incidents', ['12.01.01:Roles and authority', '12.01.01:Events and incidents'], ['The incident response lifecycle (NIST SP 800-61)']),
   L('Scoping and building a timeline', ['12.01.01:Scope and timeline'], [], ['04.09']),
   L('Containment decisions', ['12.01.01:Containment tradeoffs']),
   L('Incident communication', ['12.01.01:Communication and handoffs', '12.01.02:Stakeholder communication'], [], ['01.05']),
   L('Eradication and recovery', ['12.01.02:Credential and session recovery', '12.01.02:Eradication and root cause', '21.01.01:Root cause and contributing factors', '12.01.02:Trusted restoration', '12.01.02:Recovery acceptance'], [], ['10.05']),
   L('Learning from incidents', ['12.01.02:Post-incident review and exercises'], ['Running a tabletop exercise']),
  ]),
  ('Digital forensics', [
   L('Handling evidence you can defend', ['12.02.01:Provenance and custody', '12.01.01:Evidence preservation', '12.02.01:Hashes and copies', '12.02.01:Scope and privacy'], [], ['07.01']),
   L('Acquiring disks and memory', ['12.02.01:Live and offline acquisition', '12.02.01:Volatile evidence and memory', '12.02.01:Disk images and write protection']),
   L('Filesystem artifacts and timelines', ['12.02.02:Filesystem metadata and timestamps', '12.02.02:Deleted-file recovery limits'], [], ['02.05']),
   L('Windows and application artifacts', ['12.02.02:Registry, browser and application artifacts', '12.02.02:Processes, services and network artifacts'], [], ['05.04']),
   L('Memory forensics', [], ['Analyzing a memory image with Volatility 3'], ['12.08']),
   L('Network forensics', [], ['Reconstructing activity from PCAP and Zeek logs'], ['04.06']),
   L('Correlating evidence', ['12.02.02:Correlation and reproducibility']),
   # Phase 6 step 6-1 (P6-03, December 2, 2026): planned as sections in 17.6; Owner chose a new lesson (P6-S4).
   # Last in the mission (17.8), so nothing is renumbered and no uses code moves.
   L('Security in captures', [], ['Scans, spoofing and stolen sessions in a capture', 'Zeek logs, beacons, flows and replay'], ['04.03', '04.07', '04.21', '09.03', '12.12']),
  ]),
 ]),
 ('13', 'Vulnerability management', [
  ('Finding and fixing weaknesses', [
   L('Asset inventory and exposure', ['13.01.01:Inventory and ownership', '13.01.01:Internal and external exposure']),
   L('Vulnerability scanning', ['13.01.01:Credentialed and uncredentialed scans', '13.02.01:Discovery and scanner interpretation'], ['Hands-on: Greenbone OpenVAS Community in the lab']),
   L('CVE, CWE and CVSS', ['13.01.01:CVE, CWE and CVSS', '13.01.01:Versions, backports and false positives', '13.01.01:Known exploitation and uncertainty'], ['CISA KEV and EPSS']),
   L('Prioritizing and patching', ['13.01.02:Prioritization and attack paths', '13.01.02:Patching and staged deployment', '13.01.02:Compensating controls'], [], ['05.07']),
   L('Exceptions, retesting and closure', ['13.01.02:Exceptions and deadlines', '13.01.02:Retesting and closure', '13.02.02:Retesting and closure', '13.01.02:End of life and drift']),
   L('The 2026 vulnerability wave, a casebook', [], ['What changed in 2026', 'Triage when almost nothing is exploited', 'Four cases from the wave'], ['13.03', '13.04']),
  ]),
 ]),
 ('14', 'Threat intelligence and hunting', [
  ('Threat intelligence', [
   L('Intelligence that drives decisions', ['18.01.01:Intelligence requirements', '18.01.01:Lifecycle and levels', '18.01.01:Reliability and confidence']),
   L('Indicators and OSINT', ['18.01.01:IOCs, age and shared infrastructure', '18.01.01:OSINT and sharing', '18.01.02:STIX and TAXII'], ['The Pyramid of Pain']),
  ]),
  ('Threat hunting', [
   L('Hypothesis-driven hunting', ['18.01.02:Hypothesis-driven hunting', '18.01.02:Telemetry and visibility gaps', '18.01.02:Negative results and alternatives'], [], ['11.04']),
   L('From hunt to detection', ['18.01.02:From hunt to detection', '18.01.02:Detection and mitigation mapping'], [], ['11.07']),
  ]),
 ]),
 ('15', 'Secure development and supply chain', [
  ('Secure software', [
   L('The secure development lifecycle', ['09.02.01:Requirements and lifecycle', '09.02.01:Secure coding and review', '09.02.01:Verification and disclosure', '09.01.01:Tickets and acceptance criteria'], ['OWASP ASVS as a requirements checklist']),
   L('Memory safety and memory corruption', ['16.01.02:Memory corruption and mitigations', '09.02.01:Memory and concurrency safety'], ['Buffer overflow walkthrough in a lab'], ['02.03']),
   L('Security testing tools: SAST, DAST and SCA', ['09.02.01:SAST, DAST and SCA'], ['Fast code review']),
  ]),
  ('Supply chain and delivery', [
   L('Dependencies and SBOMs', ['09.02.01:SBOM and dependencies', '09.01.02:Lockfiles and builds']),
   L('Secrets in code and pipelines', ['09.01.02:Ignore rules and secret history', '09.02.02:Runner secrets and rollback'], ['Secret scanning before commit'], ['07.06', '06.07']),
   L('Build and release integrity', ['09.02.02:CI/CD identities', '09.02.02:Build-system trust', '09.02.02:Registries and artifacts', '09.02.02:Signing and provenance', '09.02.02:Reproducible builds and releases']),
   L('Releasing safely', ['09.01.02:Environment separation', '09.01.02:Release notes and change records', '09.01.02:Rollback and state', '09.01.02:Ownership and decommissioning', '09.01.01:Configuration and detection versioning']),
   # Phase 6 step 6-13 (P6-58, December 8, 2026, chat P6-S49): libFuzzer and AFL++ on course-built C, crash triage and the
   # fix, a protocol fuzzer against the course's own service, angr on a course program, Heartbleed as a case study only.
   L('Fuzzing and symbolic execution', [], ['Coverage-guided fuzzing with libFuzzer', 'AFL++ and crash triage', 'Fuzzing a network protocol', 'Symbolic execution with angr', 'The Heartbleed case'], ['01.04', '02.03', '04.01', '04.04', '06.09', '15.02', '15.03']),
  ]),
 ]),
 ('16', 'Web and API security', [
  ('Web application security', [
   L('The browser security model', ['14.01.01:Same-origin policy and CORS'], ['OWASP Top 10 as a map of this module'], ['04.10']),
   L('Using an intercepting proxy', [], ['Burp Suite Community or ZAP: intercept, repeat, compare']),
   L('Broken access control', ['14.01.01:Object, function and tenant authorization'], [], ['08.04']),
   L('Cross-site scripting', ['14.01.02:XSS and output encoding'], [], ['06.05']),
   L('CSRF and SSRF', ['14.01.02:CSRF and SSRF']),
   L('Uploads, traversal and deserialization', ['14.01.02:Uploads, traversal and deserialization']),
   L('Business logic and race conditions', ['14.01.02:Business logic and races']),
  ]),
  ('API security', [
   L('API inventory and design', ['14.01.01:API inventory and versions', '14.01.02:REST, GraphQL and consumption'], ['OWASP API Security Top 10'], ['06.04']),
   L('Errors, headers and verification', ['14.01.02:Errors, headers and logs', '14.01.02:Verification breadth']),
  ]),
  # Phase 6 step 6-5 (P6-15, December 3, 2026, chat P6-S16): split in two at Owner's choice, both last in Module 21,
  # in a topic of their own after API security, so nothing is renumbered.
  ('Server-side injection', [
   L('Template, XML and object injection', [], ['Server-side template injection', 'XML external entities and XInclude', 'Deserialization formats and signatures'], ['06.05', '16.05', '16.06', '16.09']),
   L('File inclusion, command and code injection', [], ['File inclusion in PHP', 'Command and code injection to code execution', 'SSRF filter bypasses'], ['06.05', '16.05', '16.06', '16.10']),
   # Phase 6 step 6-5 (P6-16, December 3, 2026, chat P6-S17): split in two at Owner's choice, both last in Module 21.
   L('SQL injection in depth', [], ['Reading data with UNION and errors', 'Blind injection by answers and by time', 'Second-order injection and what the defender sees'], ['06.05', '16.09', '16.11']),
   L('sqlmap and NoSQL injection', [], ['Automated testing with sqlmap', 'Operator injection in a document database', 'Blind NoSQL extraction and what the firewall sees'], ['06.05', '16.09', '16.12']),
  ]),
  # Phase 6 step 6-5 (P6-17, December 3, 2026, chat P6-S18): split in two at Owner's choice, both last in Module 21,
  # in a topic of their own after Server-side injection, so nothing is renumbered.
  ('Browser-side and cross-origin flaws', [
   L('Redirects, framing and CSRF bypasses', [], ['Open redirects and the checks that miss', 'Clickjacking and framing defenses', 'Getting past CSRF defenses'], ['16.01', '16.05', '16.09']),
   L('Cross-origin reads: CORS, JSONP and postMessage', [], ['CORS allowlists that trust too much', 'JSONP and a filter that misses', 'postMessage and DOM-based XSS'], ['16.01', '16.04', '16.09', '16.14']),
  ]),
  # Phase 6 step 6-5 (P6-18, December 3, 2026, chat P6-S19): split in two at Owner's choice, both last in Module 21,
  # in a topic of their own after Browser-side and cross-origin flaws, so nothing is renumbered.
  ('Login and token flaws', [
   L('OAuth flaws and subdomain takeover', [], ['Stealing the code through a loose redirect check', 'Codes in the wrong session, state and PKCE', 'Subdomain takeover and watching for it'], ['08.05', '16.14', '15.07', '07.04', '16.09']),
   L('SAML and JWT signature flaws', [], ['SAML signatures the service provider misreads', 'Algorithm confusion', 'Untrusted key headers, kid and jku'], ['08.05', '08.06', '16.10', '16.09']),
  ]),
  # Phase 6 step 6-5 (P6-19, December 4, 2026, chat P6-S20): split in two at Owner's choice, both last in Module 21,
  # in a topic of their own after Login and token flaws, so nothing is renumbered.
  ('Recon and fuzzing', [
   L('Recon from public sources and exposed files', [], ['Passive recon from public sources', 'Fingerprinting a web stack', 'Exposed .git and leftover files', 'A recon script with a dated report'], ['07.04', '04.14', '15.05', '06.02']),
   L('Content discovery and fuzzing', [], ['Content discovery with ffuf', 'Virtual hosts, API versions and parameters', 'Login guessing, lockout and rate limits', 'Proxy extensions and what the firewall sees'], ['16.02', '09.02', '16.09', '16.18']),
  ]),
 ]),
 ('17', 'Authorized security testing', [
  ('Testing methodology', [
   L('Rules of engagement and safety', ['13.02.01:Written authorization', '13.02.01:Rules of engagement', '13.02.01:Safety and proportionality', '13.02.01:Evidence and privacy', '21.01.02:Ethics, privacy and authorization'], []),
   L('Reconnaissance and enumeration', ['13.02.01:Reconnaissance and enumeration'], ['Nmap: host discovery, port and service scans']),
   L('Manual and automated testing', ['13.02.02:Manual and automated methods', '13.02.02:Authentication and authorization testing', '13.02.02:Configuration and privilege review'], [], ['16.03']),
   L('Exploitation fundamentals', [], ['How an exploit works; Metasploit in an isolated lab', 'Linux and Windows privilege escalation techniques']),
   L('Proving impact and reporting', ['13.02.02:Safe proof of impact', '13.02.02:Reporting and disclosure'], [], ['01.05']),
  ]),
  # Phase 6 step 6-5 (P6-20, December 4, 2026, chat P6-S21): last in Module 22, in a topic of its own after Testing
  # methodology, so nothing is renumbered; the 6-10 and 6-11 lessons go in before 22.5 later (P6-32).
  ('Bug bounty and disclosure', [
   L('Bug bounty and disclosure', [], ['Programs, platforms and scope', 'Safe harbor and program rules', 'Writing the report and its states', 'Triage, disputes and disclosure'], ['01.04', '17.01', '17.05', '16.18']),
  ]),
  # Phase 6 step 6-10 (P6-32, December 5, 2026, chat P6-S31): Metasploit hands-on against the lab's own target, last in
  # Module 22 in a topic of its own by Owner's card, so nothing is renumbered (the matrix's home was a new 22.5).
  ('Exploitation in the lab', [
   L('Metasploit in the lab', [], ['The console, workspaces and the database', 'Choosing, checking and running a module', 'What the run leaves behind', 'The fix and the retest'], ['17.01', '17.02', '17.04', '04.06', '04.21']),
   # Phase 6 step 6-10 (P6-33 in part, December 5, 2026, chat P6-S32): written as one lesson and split in two by Owner's
   # card (6,634 teaching words against the 6,000 cap); both last in the module, nothing renumbered.
   L('Meterpreter in the lab', [], ['Meterpreter and how it arrives', 'Working in a session', 'Post modules, loot and credentials'], ['17.01', '17.04', '17.07', '04.06', '08.02']),
   L('Detecting and removing Meterpreter', [], ['Reading the session off the wire', 'Rules for what the session must do', 'Finding it on the target and removing it'], ['17.01', '17.07', '17.08', '04.06', '04.21']),
   # Phase 6 step 6-10 (the rest of P6-33, December 6, 2026, chat P6-S33): reshaped by Owner's decision to defender work
   # (markers planted by hand, found, removed, proved by restart); last in the module, nothing renumbered.
   L('Finding and removing Linux persistence', [], ['Where a system starts things', 'A baseline, three markers and the hunt', 'Removing it and proving it'], ['17.01', '17.09', '03.03', '03.04', '03.07', '04.11', '12.05']),
   # Phase 6 step 6-10 (the last part of P6-33, December 6, 2026, chat P6-S34): the reshaped simulated test, a paperwork and
   # process lesson in WSL2 with no lab work and no attack; last in the module, nothing renumbered.
   L('Running an authorized test end to end', [], ['The plan on paper', 'The activity log and the evidence', 'The report and the cleanup record'], ['17.01', '17.05', '17.07', '17.08', '17.09', '17.10', '04.06', '12.07', '12.13']),
   # Phase 6 step 6-10 (P6-34 as reshaped, December 6, 2026, chat P6-S35): a reading lesson, no module written and nothing
   # run against a machine; the source of the vsftpd module read and tested against the captures; last, nothing renumbered.
   L('Reading a module\'s source', [], ['The source you can trust', 'What the source says it will send', 'Testing the prediction against the evidence'], ['17.04', '17.07', '17.08', '17.09', '17.11', '04.06']),
   # Phase 6 step 6-11 (its password-cracking item in the defender shape Owner carded, December 6, 2026, chat P6-S36):
   # made-up passwords hashed five ways and attacked only there, then screened and rehashed; last, nothing renumbered.
   L('Password strength on your own hashes', [], ['What a hash format decides', 'What a wordlist and rules decide', 'The fix and the proof'], ['17.01', '17.11', '07.03', '09.02', '08.02', '03.02']),
   # Phase 6 step 6-11 (its Linux privilege escalation item in the defender shape Owner carded, December 6, 2026, chat
   # P6-S37): an audit of five kinds of setting, five weak ones planted for a locked account, found, fixed, proved by
   # the same finder and removed; nothing exploited; last, nothing renumbered.
   L('Auditing Linux for escalation paths', [], ['Where escalation paths come from', 'Five weak settings, planted and found', 'The fix and the proof'], ['03.02', '03.03', '03.04', '03.06', '03.07', '17.01', '17.04', '17.10']),
   # Phase 6 step 6-11 (its pivoting item in the defender shape Owner carded, December 6, 2026, chat P6-S38): the three
   # SSH forwards used as an admin uses them through a bastion in WSL2 namespaces, read from the bastion's side, then
   # AllowTcpForwarding and PermitOpen as the control, proved by the same tunnels; last, nothing renumbered.
   L('SSH forwarding and what a defender sees', [], ['Three kinds of forward', 'What the bastion shows', 'The control and the proof'], ['03.04', '03.05', '04.06', '04.11', '04.16', '04.18', '04.22', '17.01', '17.14']),
   # Phase 6 step 6-11 (its Windows privilege escalation item in the defender shape Owner carded, December 7, 2026, chat
   # P6-S39): an audit of six kinds of setting in a Windows 11 VM, five weak ones planted for a disabled account, found,
   # fixed in three steps, proved by the same finder and removed; nothing started or run; last, nothing renumbered.
   L('Auditing Windows for escalation paths', [], ['Where Windows escalation paths come from', 'Five weak settings, planted and found', 'The fix and the proof'], ['05.01', '05.02', '05.03', '05.04', '17.01', '17.04', '17.14']),
   # Phase 6 step 6-11 (its ARP and MITM item in the defender shape Owner carded, December 7, 2026, chat P6-S40): four
   # namespaces on a bridge, the neighbor and switch tables, a capture and arpwatch; a new card and a claim of the
   # gateway's address made with ip commands; a static entry proved by the same claim; no spoofing tool; last, no renumber.
   L('ARP conflicts and what a defender sees', [], ['Reading the neighbor table', 'A changed MAC and a conflict', 'A static entry and the proof'], ['04.03', '04.06', '09.03', '12.14', '17.01', '17.14', '17.15']),
  ]),
  # Phase 6 step 6-13 (P6-56 part 1, December 8, 2026, chat P6-S46): offensive Python in Module 22 (Owner's December 1
  # call), in a topic of its own by his card, so nothing is renumbered: sockets, a netcat replacement (no command mode),
  # a logging proxy, TLS and a rate-limited scanner in WSL2 namespaces, each paired with what it sets off.
  ('Python tools in the lab', [
   L('Python sockets and what a defender sees', [], ['Sockets from Python', 'Relaying and encrypting bytes', 'A port scanner and its trail'], ['04.04', '04.06', '04.16', '06.09', '07.04', '07.05', '17.01', '17.02', '17.15', '17.17']),
   # Phase 6 step 6-13 (P6-56 part 2, December 8, 2026, chat P6-S47): raw sockets with struct and ctypes, UDP host
   # discovery, Scapy and pcap files, and an ARP conflict detector that only reads captures (nothing spoofed).
   L('Raw packets and Scapy', [], ['A raw-socket sniffer', 'UDP host discovery', 'Scapy and pcap files'], ['02.01', '04.01', '04.03', '04.04', '04.06', '06.09', '12.14', '17.01', '17.02', '17.17', '17.18']),
   # Phase 6 step 6-13 (P6-57, December 8, 2026, chat P6-S48): paramiko SSH and a forward built from channels, crawling,
   # a rate-limited directory and sign-in tester against the course's own app (stops at the lockout), a Volatility 3 plugin.
   L('Python automation in the lab', [], ['SSH from Python', 'Crawling a site', 'Testing folders and sign-ins', 'A Volatility 3 plugin'], ['04.10', '04.11', '06.09', '09.02', '12.11', '16.19', '17.01', '17.15', '17.18', '17.19']),
  ]),
  # Phase 6 step 6-14 (P6-59, December 8, 2026, chat P6-S50): red team operations, design and detection only, last in
  # Module 22 in a topic of its own by Owner's card, so nothing is renumbered (the matrix said 22.15, the plan after 22.5).
  ('Red team operations', [
   L('Red team operations', [], ['Planning a red team operation', 'C2 at the design level, and how defenders find it', 'Culmination, reporting and metrics'], ['04.17', '07.05', '09.06', '09.07', '11.08', '11.14', '12.02', '12.11', '17.01', '17.05', '17.11']),
  ]),
 ]),
 ('18', 'Cloud security', [
  ('Cloud foundations', [
   L('The shared responsibility model', ['07.01.01:Service models and responsibility', '07.01.01:Hierarchy and failure domains']),
   L('Cloud networking and planes', ['07.01.01:Virtual networking', '07.01.01:Control and data planes'], [], ['04.20']),
   L('Cloud IAM policies', [], ['Reading and evaluating AWS IAM and Azure RBAC policies offline, without a cloud account'], ['08.04']),
   L('Cloud storage and databases', ['07.01.01:Storage and databases']),
  ]),
  ('Operating in the cloud', [
   L('Cloud logging and posture', ['07.01.02:Logging and configuration history', '07.01.02:CSPM and posture'], ['Reading CloudTrail and Azure Activity Log records from sample logs and a local AWS emulator']),
   L('Serverless and infrastructure as code', ['07.01.02:Serverless and events', '07.01.02:IaC, state and drift']),
   L('Cloud incident response and cleanup', ['07.01.02:Cloud response and recovery', '12.02.02:Cloud and identity evidence', '07.01.02:Cost, quotas and teardown'], [], ['12.01']),
  ]),
 ]),
 ('19', 'Containers and Kubernetes', [
  ('Containers', [
   L('How containers isolate', ['02.03.02:Namespaces and control groups', '10.01.01:Namespaces and resource limits', '10.01.01:Images, layers and registries'], [], ['03.04']),
   L('Hardening containers', ['10.01.01:Non-root, capabilities and privileges', '10.01.01:Minimal images and runtime controls']),
  ]),
  ('Kubernetes', [
   L('Kubernetes objects and access', ['10.01.02:Cluster objects', '10.01.02:API access and authorization', '10.01.02:Namespaces and service accounts']),
   L('Kubernetes policy and operations', ['10.01.02:Network and admission policy', '10.01.02:Secrets, images and provenance', '10.01.02:Auditing, runtime visibility and upgrades'], [], ['07.06']),
  ]),
 ]),
 ('20', 'Data, email and endpoint security', [
  ('Data protection', [
   L('The data lifecycle', ['11.01.01:Discovery, ownership and classification', '11.01.01:Minimization and retention', '11.01.01:Deletion and sanitization', '20.01.02:Media lifecycle']),
   L('Database access and data loss prevention', ['11.01.01:Database roles and auditing', '11.01.01:Exports and tenant isolation', '11.01.01:DLP and movement'], [], ['06.03']),
  ]),
  ('Email, collaboration and devices', [
   L('Email authentication: SPF, DKIM and DMARC', ['11.01.02:SPF, DKIM and DMARC'], [], ['04.08', '04.13']),
   L('Mailbox and collaboration risks', ['11.01.02:Forwarding and mailbox delegation', '11.01.02:Sharing and delegated apps', '11.01.02:Phishing reporting and response'], [], ['11.10']),
   L('Endpoint management and remote work', ['11.01.02:MDM and device compliance', '11.01.02:Remote work and personal devices']),
  ]),
 ]),
 ('21', 'Malware analysis', [
  ('Static and dynamic analysis', [
   L('Handling samples safely', ['16.01.01:Isolation and handling', '16.01.01:Static and dynamic analysis'], [], ['01.06']),
   L('PE and ELF files', ['16.01.01:PE and ELF structures', '16.01.01:Strings, imports and sections']),
   L('Malware behaviors', ['16.01.01:Persistence, injection and command channels'], [], ['05.04']),
  ]),
  ('Reading code', [
   L('Assembly fundamentals', ['16.01.02:Registers and assembly', '16.01.02:Calling conventions and memory'], ['Real x86-64 in a debugger'], ['02.02']),
   L('System calls and APIs in malware', ['16.01.02:System calls and APIs'], [], ['02.04']),
   L('Debuggers, decompilers and anti-analysis', ['16.01.02:Debuggers and decompilers', '16.01.02:Packing and anti-analysis'], ['Static triage in Ghidra on a benign training binary']),
   L('From analysis report to detection', [], ['Reading an analysis report', 'Rules from a report'], ['11.07', '21.03']),
  ]),
  # Phase 6 step 6-6 (P6-23, December 4, 2026, chat P6-S25): Windows dynamic analysis, last in Module 26 in a topic of
  # its own after Reading code, so nothing is renumbered; 26.9 (debugging and unpacking on Windows) joins it next.
  ('Windows dynamic analysis', [
   L('Dynamic analysis on Windows', [], ['Building a Windows sandbox', 'Watching processes, files and the registry', 'Faking the network'], ['21.01', '21.03', '21.06', '05.04']),
   # Phase 6 step 6-6 (P6-23, December 4, 2026, chat P6-S26): 26.9 joins the topic last, so nothing is renumbered.
   L('Debugging and unpacking on Windows', [], ['Breakpoints and stepping in x64dbg', 'Seeing and bypassing anti-debugging checks', 'Unpacking UPX by hand'], ['21.08', '21.06', '21.02', '02.03']),
  ]),
  # Phase 6 step 6-6 (P6-24, December 4, 2026, chat P6-S27): advanced reversing, split in two by Owner's card, last in
  # Module 26 in a topic of its own after Windows dynamic analysis, so nothing is renumbered.
  ('Advanced reversing', [
   L('Reading compiled code in Ghidra', [], ['C constructs in compiled code', 'C++ objects and virtual functions', '32-bit code and WOW64', 'Decoding XOR and RC4'], ['21.04', '21.06', '21.02', '07.01']),
   L('Anti-analysis, shellcode and the kernel', [], ['Injection internals', 'Anti-disassembly and anti-VM checks', 'Shellcode analysis', 'Kernel debugging and rootkits'], ['21.10', '21.03', '21.09', '12.11', '02.04']),
  ]),
  # Phase 6 step 6-6 (P6-25, December 5, 2026, chat P6-S28): network signatures from malware findings, its own lesson
  # by Owner's card (26.7 would have passed the 6,000-word cap), last in Module 26 in a topic of its own, so nothing is
  # renumbered.
  ('Network detection from analysis', [
   L('Network signatures from malware findings', [], ['What findings give a sensor', 'From indicator rules to content rules'], ['21.07', '21.10', '04.21', '04.06']),
  ]),
 ]),
 ('22', 'Governance, risk and compliance', [
  ('Managing risk', [
   L('Risk registers and treatment', ['17.01.01:Risk registers and ownership', '17.01.01:Risk treatment', '17.01.01:Exceptions and business impact']),
   L('Policies and controls', ['17.01.01:Policies, standards and procedures', '17.01.01:Control design and operation'], ['Security awareness programs']),
   L('Vendors and contracts', ['17.01.01:Vendors and contracts']),
  ]),
  ('Frameworks and compliance', [
   L('Security frameworks', ['17.01.02:NIST frameworks and catalogs', '17.01.02:CIS and ISO', '17.01.02:Assurance and sector requirements']),
   L('Privacy and regulations', ['17.01.02:Privacy and data responsibilities'], ['GDPR, HIPAA, PCI DSS and SOX: what each requires of security teams']),
   L('Audits and metrics', ['17.01.02:Audit evidence and sampling', '17.01.02:Metrics and reporting']),
   L('Defense contracts: CUI, CMMC and STIGs', [], ['CUI, DFARS 252.204-7012, NIST SP 800-171 and CMMC for defense contractors', 'Applying a STIG with SCAP and by hand, then writing a POA&M entry and an SSP statement'], ['22.02', '22.04']),
  ]),
  ('People and awareness', [
   L('Security awareness programs', [], ['Training types, topics and delivery', 'Behavioral testing and effectiveness reporting']),
  ]),
 ]),
 ('23', 'Professional practice and portfolio', [
  ('Working on a team', [
   L('Tickets, collaboration and runbooks', ['21.01.02:Tickets and collaboration', '21.01.02:On-call and runbooks']),
   L('Staying current and knowing your limits', ['21.01.02:Continuous learning and limits', '21.02.02:Maintaining currency', '21.02.02:Role depth and specialization']),
  ]),
  ('Proving your skills', [
   L('Building a portfolio', ['21.02.01:Network and host projects', '21.02.01:Automation and detection projects', '21.02.01:Cloud and application projects', '21.02.01:Response and analysis projects', '21.02.01:Risk and AI projects', '21.02.01:Portfolio selection']),
   L('Assessing your own competence', ['21.02.02:Explain, perform, debug and document', '21.02.02:Evidence-based rubrics', '21.02.02:Independent review', '21.02.02:Learning priorities']),
   L('Job search and interviews', [], ['Resumes, home labs and GitHub as evidence', 'Technical interviews: explaining your reasoning out loud']),
  ]),
 ]),
 ('E1', 'Elective: AI security', [
  ('AI systems and their risks', [
   L('How AI systems work', ['19.01.01:Training and inference', '19.01.01:LLMs and uncertainty']),
   L('Prompt injection and retrieval', ['19.01.01:Direct and indirect prompt injection', '19.01.01:RAG and retrieval permissions'], [], ['06.05']),
   L('Poisoning, extraction and privacy', ['19.01.01:Data poisoning and supply chains', '19.01.01:Extraction, inversion and privacy']),
  ]),
  ('Building AI safely', [
   L('Constraining tools and agents', ['19.01.02:Tool authority and agency', '19.01.02:Structured validation', '19.01.02:Human review and usability'], ['Tool servers and the Model Context Protocol']),
   L('Evaluating and monitoring AI systems', ['19.01.02:Evaluations and red teaming', '19.01.02:Monitoring, cost and recovery', '19.01.02:Generated code and automation']),
   L('AI in security operations', [], ['AI assistants in the SOC', 'Dual-use safeguards and verified access'], ['01.04', '11.04', '11.07', '12.07', '17.01', 'E1.01', 'E1.05']),
  ]),
 ]),
 ('E2', 'Elective: Specialist environments', [
  ('OT, IoT and embedded', [
   L('OT and industrial control systems', ['20.01.01:OT and ICS', '20.01.01:Legacy and vendor constraints']),
   L('IoT and embedded devices', ['20.01.01:IoT and embedded systems']),
   L('Mobile, macOS and sector contexts', ['20.01.01:Mobile and macOS contexts', '20.01.01:Sector-specific operations'], ['Android app packages']),
  ]),
  ('Physical and hardware', [
   L('Physical security and telecom dependencies', ['20.01.02:Physical access and environment', '20.01.02:Telecommunications dependencies']),
   L('Hardware attacks and tamper evidence', ['20.01.02:Hardware and side channels', '20.01.02:Supply chain and tamper evidence']),
   L('Fab and OT security: tools, vendors and Modbus detection', [], ['Securing a fab: Purdue levels, SEMI E187 and E188, vendor access, recipes and ATT&CK for ICS', 'Detecting Modbus write function codes with Suricata rules by source, function and value'], ['E2.01', '04.21', '09.07', '04.11']),
  ]),
 ]),
 ('E3', 'Elective: Attack and defense pairs', [
  ('Footholds and impact', [
   L('Persistence with scheduled tasks', [], ['Creating a scheduled task as an attacker and the trail it leaves', 'Detecting new scheduled tasks and blocking schtasks.exe'], ['05.04', '05.05', '11.08']),
   L('Ransomware precursors: inhibiting recovery', [], ['Deleting shadow copies and recovery settings in a lab and the trail it leaves', 'Detecting recovery deletion and taking away the rights it needs'], ['05.02', '09.05', '09.09', '11.08']),
  ]),
  ('Credentials', [
   L('Credential dumping from LSASS', [], ['Dumping LSASS memory as an attacker and what refuses it', 'Detecting access to LSASS and the SAM hive gap'], ['05.05', '05.06', '05.07', '11.03', '11.08']),
   L('Kerberoasting end to end', [], ['Requesting service tickets as an attacker and the trail on the domain controller', 'Detecting Kerberoasting and removing what it targets'], ['08.11', '08.12', '08.15', '11.08']),
  ]),
  ('Exfiltration and command and control', [
   L('Data staging and exfiltration', [], ['Staging data and sending it out as an attacker and the trail it leaves', 'Detecting exfiltration and blocking it with egress rules'], ['09.06', '04.16', '05.05', '12.12', '11.08']),
   L('Command and control beaconing over DNS', [], ['Beaconing over DNS as an attacker and what the resolver passes on', 'Detecting a steady beacon and refusing its domain at the resolver'], ['09.06', '21.03', '04.08', '04.21', '11.08']),
  ]),
  ('Moving through the network', [
   L('Lateral movement with remote services', [], ['Moving to a server with a stolen credential and the trail on both machines', 'Detecting admin logons from the wrong host and narrowing where they work'], ['09.06', '08.15', '05.05', '04.16', '11.08']),
  ]),
  ('Identity and sessions', [
   L('Session replay past MFA', [], ['Replaying a copied session cookie and the trail in the identity provider', 'Detecting a session used from two addresses and ending it'], ['09.03', '08.03', '08.06', '08.02', '11.04']),
  ]),
  # Phase 6 step 6-12 (AD attacks as Elective C pairs, in the defender shape Owner carded December 7, 2026, chat P6-S41):
  # C.9 poisoning and relay as measurements and controls, no attack tool; C.10 to C.13 follow in this topic.
  ('Hardening the directory', [
   L('Closing name fallback and NTLM relay', [], ['Name fallback and unsigned SMB, measured without an attack tool', 'Turning fallback off and requiring signing, tested before it is applied'], ['04.08', '04.12', '04.06', '08.10', '08.11', '08.15']),
   # C.10 (P6-S42): pass-the-hash's controls, LAPS and tiering, measured and tested; pass-the-hash itself in words only.
   L('LAPS and administrative tiers', [], ['Unique local administrator passwords with Windows LAPS', 'Keeping Tier 0 credentials off workstations, tested logon type by logon type'], ['05.05', '08.10', '08.11', '08.12', '08.15']),
   # C.11 (P6-S43): attack paths read from the directory's own access lists, fixed and re-read; no BloodHound collection.
   L('Attack paths in directory ACLs', [], ["Reading who controls Tier 0 objects, and removing what doesn't belong", 'Inheritance, AdminSDHolder and defaults the first sweep missed'], ['05.03', '08.09', '08.12', '08.15']),
   # C.12 (P6-S44): DCSync and golden tickets as a defender sees them: replication rights read and fixed, krbtgt reset twice; no attack tool.
   L('Replication rights and the krbtgt key', [], ["Who may replicate the directory's secrets, and who may grant that right", 'The krbtgt key: two resets, and what a forged ticket leaves in the logs'], ['05.03', '05.05', '08.11', '08.13', '08.15']),
   # C.13 (P6-S45): AD CS ESC1 as a defender sees it: an enterprise CA added in the snapshot, one bad template found, fixed, and what it issued revoked; no attack tool.
   L('Certificate templates and ESC1', [], ['Templates that let the requester name the account, read from both seats', 'Fixing the template, and the certificates it already issued'], ['05.03', '05.05', '07.04', '08.09', '08.11', '08.13', '08.15']),
   # C.14 (P6-S57): Group Policy edit and link rights and gMSA password readers as a defender sees them: planted in the snapshot, swept, read from the help desk's seat, removed; no attack tool.
   L('Group Policy rights and managed passwords', [], ['Who can change the policy Tier 0 runs, and who can link it', 'Who can read a managed password, and who can add themselves'], ['05.03', '05.05', '08.09', '08.10', '08.12', '08.15']),
   # C.15 (P6-S58): unconstrained, constrained and resource-based delegation as a defender sees them: planted in snapshots, swept, read from the help desk's seat, the forwarded TGT an admin's visit leaves seen with klist, removed; no attack tool.
   L('Delegation settings and the tickets they leave', [], ['Which accounts can act as another user, and who can set that', 'What a delegating server holds, and the accounts it must never get'], ['05.03', '05.05', '08.09', '08.11', '08.12', '08.15']),
   # C.16 (P6-S59): DSRM logon and the LSA's packages as a defender sees them: two inert settings planted in a snapshot of the DC, swept, a restart to see what loaded, removed, LSA protection on and proved; Skeleton Key from the logs only; no attack tool.
   L('DSRM and LSA packages on a domain controller', [], ['Who can log on to a domain controller as its DSRM administrator', 'What the LSA loads on a domain controller, and keeping it signed'], ['05.05', '05.07', '08.09', '08.11', '08.15']),
  ]),
  # C.17 (thread "Add free offline Microsoft cloud labs", December 12, 2026, Owner's option A): a Microsoft 365 mailbox takeover
  # worked from made-up logs shaped like Microsoft's schemas, in an offline teaching model; no tenant, no account, nothing to pay for.
  ('Cloud identity and mail', [
   L('Microsoft 365 mailbox takeover from the logs', [], ['Following a mailbox takeover through the sign-in, audit and mailbox logs', 'Detecting the takeover and closing every door it opened'], ['08.14', 'E3.08', '20.04', '11.04']),
  ]),
 ]),
]


def lessons():
    """Yield (lesson_id, mission_id, topic, lesson) with ids like 04.09 numbered across the mission."""
    for mid, _mtitle, topics in MISSIONS:
        n = 0
        for topic, ls in topics:
            for lesson in ls:
                n += 1
                yield '%s.%02d' % (mid, n), mid, topic, lesson


# Cards that bundle a shared concept with platform material: the card stays in its platform lesson,
# but the shared part is taught only in its home lesson and linked from here.
SPLITS = {
    '02.02.02:Firewall, endpoint protection and application control': ('05.06', 'firewall concept taught in 04.14; 05.06 covers endpoint protection and application control'),
    '02.03.02:Auditing and firewalls': ('03.05', 'firewall concept and host firewall configuration taught in 04.14; 03.05 covers auditd and Linux logs'),
    '02.03.02:Updates, disk encryption and rollback': ('03.06', 'disk encryption taught in 07.07; 03.06 covers updates and rollback'),
    '02.02.02:Server roles and backups': ('05.07', 'backup design taught in 10.05; 05.07 covers server roles'),
}


# MF-269 (January 1, 2027): the ability each lesson serves. Ability ids and their proofs: _authoring/build/abilities.json.
# Keyed by the lesson's permanent id (slug), never by number: 'main' or 'main second'. Every lesson has one line entry here;
# restructure.py copies it into curriculum_v3.json and check_v3.py refuses a lesson without one.
ABILITY_OF = {
    # Module 0
    'help-desk-tickets': 'tickets-and-handover',
    'troubleshooting-method': 'find-the-fault tickets-and-handover',
    'pc-hardware-handling': 'find-the-fault',
    'account-support': 'manage-access tickets-and-handover',
    'windows-support-tools': 'run-windows find-the-fault',
    'help-desk-network': 'find-the-fault control-network-traffic',
    # Module 1
    'cia-and-risk': 'judge-risk',
    'careers': 'tickets-and-handover',
    'security-controls': 'judge-risk',
    'law-and-ethics': 'fix-weaknesses judge-risk',
    'evidence-reasoning': 'investigate-incidents find-the-fault',
    'technical-writing': 'tickets-and-handover',
    'practice-lab': 'run-linux',
    # Module 2
    'data-representation': 'investigate-incidents automate-work',
    'hardware-basics': 'find-the-fault',
    'processes-and-memory': 'run-linux investigate-incidents',
    'kernel-and-syscalls': 'run-linux',
    'filesystems': 'run-linux investigate-incidents',
    'boot-trust': 'run-windows run-linux',
    # Module 3
    'linux-shell': 'run-linux',
    'linux-permissions': 'run-linux manage-access',
    'linux-packages': 'run-linux',
    'linux-services': 'run-linux',
    'linux-logging': 'run-linux investigate-incidents',
    'linux-hardening': 'run-linux',
    'linux-ops': 'run-linux automate-work',
    'linux-system': 'run-linux',
    'reading-python-and-bash-scripts': 'automate-work',
    # Module 4
    'network-layers': 'control-network-traffic find-the-fault',
    'ip-addressing': 'control-network-traffic',
    'switching': 'control-network-traffic',
    'tcp-udp': 'control-network-traffic',
    'routing-and-nat': 'control-network-traffic find-the-fault',
    'packet-capture': 'control-network-traffic find-the-fault',
    'wireshark-depth': 'control-network-traffic find-the-fault',
    # Module 5
    'dns': 'control-network-traffic find-the-fault',
    'dhcp-icmp-ntp': 'control-network-traffic find-the-fault',
    'http': 'control-network-traffic',
    'ssh-and-rdp': 'run-linux control-network-traffic',
    'smb-and-ldap': 'run-windows control-network-traffic',
    'email-protocols': 'triage-alerts control-network-traffic',
    'service-identification': 'control-network-traffic fix-weaknesses',
    'packet-troubleshooting': 'find-the-fault control-network-traffic',
    # Module 6
    'firewalls': 'control-network-traffic',
    'proxies': 'control-network-traffic',
    'vpns': 'control-network-traffic',
    'wireless-security': 'control-network-traffic',
    'zero-trust': 'control-network-traffic',
    'ids-ips': 'control-network-traffic triage-alerts',
    'anonymity-networks': 'control-network-traffic write-detections',
    # Module 7
    'powershell': 'run-windows automate-work',
    'windows-identity': 'run-windows manage-access',
    'windows-permissions': 'run-windows manage-access',
    'windows-services': 'run-windows investigate-incidents',
    'windows-logging': 'run-windows investigate-incidents',
    'endpoint-protection': 'run-windows',
    'windows-baselines': 'run-windows',
    # Module 8
    'programming-basics': 'automate-work',
    'bash-scripting': 'automate-work',
    'data-formats': 'automate-work investigate-incidents',
    'apis': 'automate-work',
    'injection': 'automate-work fix-weaknesses',
    'reliable-tools': 'automate-work',
    'git': 'automate-work',
    'documentation': 'automate-work tickets-and-handover',
    'python-depth': 'automate-work',
    'data-charts': 'automate-work judge-risk',
    'django-app': 'fix-weaknesses automate-work',
    # Module 9
    'hashing': 'investigate-incidents manage-access',
    'encryption': 'manage-access',
    'signatures': 'fix-weaknesses manage-access',
    'pki': 'run-linux control-network-traffic',
    'tls': 'control-network-traffic run-linux',
    'key-management': 'manage-access',
    'data-encryption': 'run-linux run-windows',
    # Module 10
    'aaa': 'manage-access',
    'authentication': 'manage-access',
    'sessions': 'manage-access',
    'authorization': 'manage-access',
    'sso': 'manage-access',
    'tokens': 'manage-access',
    'privileged-access': 'manage-access',
    'identity-lifecycle': 'manage-access',
    # Module 11
    'active-directory': 'run-windows manage-access',
    'group-policy': 'run-windows',
    'kerberos': 'run-windows manage-access',
    'service-accounts': 'manage-access run-windows',
    'ad-trusts-and-adcs': 'run-windows manage-access',
    'entra-id': 'manage-access run-windows',
    'ad-attacks': 'run-windows fix-weaknesses',
    # Module 12
    'phishing': 'triage-alerts',
    'credential-attacks': 'triage-alerts write-detections',
    'session-theft': 'investigate-incidents manage-access',
    'insider-threats': 'judge-risk manage-access',
    'malware-types': 'investigate-incidents triage-alerts',
    'attack-progression': 'investigate-incidents',
    'attack-frameworks': 'write-detections investigate-incidents',
    'threat-modeling': 'judge-risk',
    'control-design': 'judge-risk',
    'threat-actors-and-vectors': 'judge-risk',
    # Module 13
    'security-architecture': 'judge-risk',
    'trust-zones': 'control-network-traffic judge-risk',
    'third-party-integrations': 'judge-risk manage-access',
    'availability': 'plan-recovery',
    'backups': 'plan-recovery',
    'change-control': 'judge-risk plan-recovery',
    # Module 14
    'log-sources': 'triage-alerts investigate-incidents',
    'log-pipeline': 'triage-alerts',
    'siem-and-edr': 'triage-alerts',
    'alert-triage': 'triage-alerts tickets-and-handover',
    'phishing-analysis': 'triage-alerts',
    'soar': 'triage-alerts automate-work',
    'wazuh-depth': 'write-detections triage-alerts',
    'wazuh-response': 'triage-alerts write-detections',
    'how-an-edr-sees-windows': 'write-detections run-windows',
    'protecting-the-sensor': 'write-detections run-windows',
    # Module 15
    'event-search': 'write-detections triage-alerts',
    'baselines': 'write-detections',
    'precision-and-recall': 'write-detections',
    'sigma-and-yara': 'write-detections',
    'adversary-emulation': 'write-detections',
    'detection-as-code': 'write-detections automate-work',
    # Module 16
    'ir-preparation': 'investigate-incidents',
    'incident-scoping': 'investigate-incidents',
    'containment': 'investigate-incidents',
    'incident-communication': 'investigate-incidents tickets-and-handover',
    'eradication': 'investigate-incidents plan-recovery',
    'post-incident': 'investigate-incidents',
    # Module 17
    'evidence-handling': 'investigate-incidents',
    'acquisition': 'investigate-incidents',
    'filesystem-artifacts': 'investigate-incidents',
    'windows-artifacts': 'investigate-incidents',
    'memory-forensics': 'investigate-incidents',
    'network-forensics': 'investigate-incidents',
    'evidence-correlation': 'investigate-incidents',
    'capture-security': 'investigate-incidents control-network-traffic',
    # Module 18
    'asset-inventory': 'fix-weaknesses',
    'vulnerability-scanning': 'fix-weaknesses',
    'cve-and-cvss': 'fix-weaknesses',
    'patching': 'fix-weaknesses run-linux',
    'remediation-closure': 'fix-weaknesses',
    'vulnerability-wave-casebook': 'fix-weaknesses',
    # Module 19
    'threat-intelligence': 'write-detections judge-risk',
    'iocs-and-osint': 'write-detections triage-alerts',
    'threat-hunting': 'write-detections investigate-incidents',
    'hunt-to-detection': 'write-detections',
    # Module 20
    'secure-sdlc': 'fix-weaknesses',
    'memory-safety': 'fix-weaknesses',
    'sast-dast-sca': 'fix-weaknesses',
    'sbom': 'fix-weaknesses',
    'secrets-in-code': 'fix-weaknesses manage-access',
    'build-integrity': 'fix-weaknesses',
    'safe-releases': 'fix-weaknesses',
    'fuzzing-and-symbolic-execution': 'fix-weaknesses',
    # Module 21
    'browser-security': 'fix-weaknesses',
    'intercepting-proxy': 'fix-weaknesses',
    'broken-access-control': 'fix-weaknesses manage-access',
    'xss': 'fix-weaknesses',
    'csrf-and-ssrf': 'fix-weaknesses',
    'file-handling-flaws': 'fix-weaknesses',
    'business-logic': 'fix-weaknesses',
    'api-design': 'fix-weaknesses',
    'web-hardening': 'fix-weaknesses',
    'template-and-xml-injection': 'fix-weaknesses',
    'inclusion-and-code-injection': 'fix-weaknesses',
    'sql-injection-in-depth': 'fix-weaknesses',
    'sqlmap-and-nosql-injection': 'fix-weaknesses',
    'redirects-framing-and-csrf-bypasses': 'fix-weaknesses',
    'cross-origin-reads-cors-jsonp-and-postmessage': 'fix-weaknesses',
    'oauth-flaws-and-subdomain-takeover': 'fix-weaknesses manage-access',
    'saml-and-jwt-signature-flaws': 'fix-weaknesses manage-access',
    'recon-from-public-sources-and-exposed-files': 'fix-weaknesses',
    'content-discovery-and-fuzzing': 'fix-weaknesses',
    # Module 22
    'rules-of-engagement': 'fix-weaknesses',
    'recon': 'fix-weaknesses',
    'test-methods': 'fix-weaknesses',
    'exploitation': 'fix-weaknesses',
    'pentest-reporting': 'fix-weaknesses tickets-and-handover',
    'bug-bounty-and-disclosure': 'fix-weaknesses',
    'metasploit-in-the-lab': 'fix-weaknesses',
    'meterpreter-in-the-lab': 'fix-weaknesses',
    'detecting-and-removing-meterpreter': 'investigate-incidents write-detections',
    'finding-and-removing-linux-persistence': 'investigate-incidents run-linux',
    'running-an-authorized-test-end-to-end': 'fix-weaknesses',
    'reading-a-modules-source': 'fix-weaknesses',
    'password-strength-on-your-own-hashes': 'fix-weaknesses manage-access',
    'auditing-linux-for-escalation-paths': 'fix-weaknesses run-linux',
    'ssh-forwarding-and-what-a-defender-sees': 'write-detections control-network-traffic',
    'auditing-windows-for-escalation-paths': 'fix-weaknesses run-windows',
    'arp-conflicts-and-what-a-defender-sees': 'write-detections control-network-traffic',
    'python-sockets-and-what-a-defender-sees': 'automate-work write-detections',
    'raw-packets-and-scapy': 'control-network-traffic automate-work',
    'python-automation-in-the-lab': 'automate-work fix-weaknesses',
    'red-team-operations': 'fix-weaknesses write-detections',
    # Module 23
    'shared-responsibility': 'judge-risk',
    'cloud-networking': 'control-network-traffic',
    'cloud-iam': 'manage-access',
    'cloud-storage': 'fix-weaknesses manage-access',
    'cloud-logging': 'triage-alerts fix-weaknesses',
    'iac-and-serverless': 'fix-weaknesses automate-work',
    'cloud-ir': 'investigate-incidents',
    # Module 24
    'container-isolation': 'run-linux',
    'container-hardening': 'run-linux fix-weaknesses',
    'kubernetes-basics': 'run-linux manage-access',
    'kubernetes-security': 'run-linux fix-weaknesses',
    # Module 25
    'data-lifecycle': 'judge-risk',
    'database-and-dlp': 'manage-access judge-risk',
    'spf-dkim-dmarc': 'triage-alerts control-network-traffic',
    'mailbox-risks': 'investigate-incidents triage-alerts',
    'endpoint-management': 'run-windows',
    # Module 26
    'sample-handling': 'investigate-incidents',
    'pe-and-elf': 'investigate-incidents',
    'malware-behaviors': 'investigate-incidents write-detections',
    'assembly': 'investigate-incidents',
    'malware-apis': 'investigate-incidents',
    'reverse-engineering-tools': 'investigate-incidents',
    'report-to-detection': 'write-detections',
    'dynamic-analysis-on-windows': 'investigate-incidents',
    'debugging-and-unpacking-on-windows': 'investigate-incidents',
    'reading-compiled-code-in-ghidra': 'investigate-incidents',
    'anti-analysis-shellcode-and-the-kernel': 'investigate-incidents',
    'network-signatures-from-malware-findings': 'write-detections control-network-traffic',
    # Module 27
    'risk-management': 'judge-risk',
    'policies': 'judge-risk',
    'vendor-risk': 'judge-risk',
    'security-frameworks': 'judge-risk',
    'regulations': 'judge-risk',
    'audits': 'judge-risk',
    'defense-compliance': 'judge-risk',
    'security-awareness-programs': 'judge-risk',
    # Module 28
    'runbooks': 'tickets-and-handover',
    'continuous-learning': 'tickets-and-handover',
    'portfolio': 'tickets-and-handover',
    'self-assessment': 'tickets-and-handover',
    'job-search': 'tickets-and-handover',
    # Elective A
    'ai-basics': 'judge-risk',
    'prompt-injection': 'fix-weaknesses',
    'ai-data-attacks': 'judge-risk',
    'ai-agents': 'manage-access fix-weaknesses',
    'ai-evaluation': 'judge-risk',
    'ai-in-security-operations': 'triage-alerts',
    # Elective B
    'ot-ics': 'judge-risk control-network-traffic',
    'iot': 'judge-risk',
    'mobile-and-macos': 'judge-risk',
    'physical-security': 'judge-risk plan-recovery',
    'hardware-attacks': 'judge-risk',
    'fab-security': 'judge-risk write-detections',
    # Elective C
    'persistence-with-scheduled-tasks': 'write-detections run-windows',
    'ransomware-precursors-inhibiting-recovery': 'write-detections plan-recovery',
    'credential-dumping-from-lsass': 'write-detections run-windows',
    'kerberoasting-end-to-end': 'write-detections manage-access',
    'data-staging-and-exfiltration': 'write-detections control-network-traffic',
    'command-and-control-beaconing-over-dns': 'write-detections control-network-traffic',
    'lateral-movement-with-remote-services': 'write-detections control-network-traffic',
    'session-replay-past-mfa': 'write-detections manage-access',
    'closing-name-fallback-and-ntlm-relay': 'run-windows control-network-traffic',
    'laps-and-administrative-tiers': 'run-windows manage-access',
    'attack-paths-in-directory-acls': 'run-windows manage-access',
    'replication-rights-and-the-krbtgt-key': 'run-windows manage-access',
    'certificate-templates-and-esc1': 'run-windows manage-access',
    'group-policy-rights-and-managed-passwords': 'run-windows manage-access',
    'delegation-settings-and-the-tickets-they-leave': 'run-windows manage-access',
    'dsrm-and-lsa-packages-on-a-domain-controller': 'run-windows manage-access',
    'microsoft-365-mailbox-takeover-from-the-logs': 'investigate-incidents manage-access',
}

# Lessons about the learner's own career and study. No ability describes them well. They name the nearest one above, and
# the abilities page lists them apart. Keep this list short.
ABILITY_LOOSE = ('careers', 'continuous-learning', 'portfolio', 'self-assessment', 'job-search')
