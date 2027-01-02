"""Phase 5 step 1: the role tracks. Writes _authoring/build/tracks.json from the lists and texts below.

Usage:  python tracks_select.py           write tracks.json
        python tracks_select.py --check   compare with tracks.json, write nothing (exit 1 when they differ)

Each track is a written list of lessons in the order they are read, chosen for what the job needs (January 1, 2027,
Owner; report 29 of the audit). Until then concept patterns chose the lessons and a limit of 70 lessons cut them, which
left out lessons that other lessons need. tracklib.check now holds the promise: every lesson named under "Before you
start" comes earlier in the track, unless _authoring/build/prereq_marks.json marks it as recall or helpful; a track
stays under its limit of minutes; and a lesson out of course order stands under "moved" with a reason.
The Missions kept are worked out from each mission.md's own "Before you start" section (tracklib.mission_needs).
Everything else a track page says (who it is for, first job, project, extras, skipped modules) is written here by hand.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lessonlib as L  # noqa: E402
import tracklib as T  # noqa: E402

OUT = os.path.join(L.AUTHORING, 'build', 'tracks.json')

# One or two sentences per module a track leaves out: what is skipped and what the learner gives up.
SOC = {
 '20': 'Skips secure development and the software supply chain. You give up SBOMs, secrets in pipelines and build integrity, which matter when an alert involves a CI/CD system or a poisoned dependency.',
 '21': 'Skips web and API security. You give up hands-on work with an intercepting proxy and the web flaws (access control, XSS, SSRF) behind many web-server alerts, so web attack alerts will be harder to judge.',
 '22': "Skips authorized security testing. You give up running reconnaissance, exploitation and pentest reporting yourself; you still see those attacks from the defender's side in Modules 11, 12 and 15.",
 '23': 'Skips cloud security. You give up cloud IAM, cloud audit logs and cloud incident response, which many SOCs now monitor; take Module 23 next if your target SOC watches a cloud estate.',
 '24': 'Skips containers and Kubernetes. You give up container isolation, hardening and Kubernetes audit logs, so alerts from container workloads will be unfamiliar.',
 '26': 'Skips malware analysis. You give up safe sample handling, PE and ELF structure and turning an analysis report into detections; the track keeps malware types (12.5) at the level triage needs.',
 '27': 'Skips governance, risk and compliance. You give up risk registers, policies, frameworks and audits, which a SOC analyst meets mostly as the policies and metrics the SOC reports against.',
 'A': 'Skips the AI security elective. You give up prompt injection, AI data attacks and the lesson on using AI assistants in a SOC with safeguards.',
 'B': 'Skips the specialist environments elective. You give up OT and ICS, IoT, mobile and physical security, which matter only if your SOC monitors those environments.',
 'C': 'Skips the attack and defense pairs elective. You give up running each technique in the lab yourself and proving a detection and a block against it; the track keeps the defender\'s view of these attacks in Modules 11, 12 and 15.',
 '0': 'Skips Module 0, IT support fundamentals. You give up the help desk basics (tickets, a troubleshooting method, hardware); start there if you have never worked in IT support.'}
SYS = {
 '12': 'Skips threats, attacks and threat modeling as a module. You give up the attack frameworks (Cyber Kill Chain, ATT&CK) and threat modeling; the track keeps the Active Directory attack lesson (11.7) so you see what attackers do to the systems you run.',
 '14': 'Skips logging and SIEM work. You give up central collection, alert triage and phishing analysis; the Linux and Windows logging lessons still teach the logs on the machines you run.',
 '15': 'Skips detection engineering. You give up writing and testing detection rules (Sigma, YARA, KQL), which is SOC work rather than administration.',
 '17': 'Skips digital forensics. You give up evidence handling, disk and memory acquisition and artifact analysis, which you would need before touching a system under investigation.',
 '19': 'Skips threat intelligence and hunting. You give up turning intelligence into hunts and detections, which is analyst work.',
 '20': 'Skips secure development and the software supply chain. You give up SBOMs, build integrity and secrets in pipelines, which matter if you run CI/CD systems or package servers.',
 '21': 'Skips web and API security. Web servers you host are covered at the HTTP and TLS level, but you give up the application flaws and the intercepting proxy.',
 '22': "Skips authorized security testing. You give up running scans and exploits as a tester; the track keeps vulnerability scanning and patching (Module 18) from the administrator's side.",
 '24': 'Skips containers and Kubernetes. You give up container isolation, hardening and Kubernetes access control; add Module 24 if you run container hosts or clusters.',
 '26': 'Skips malware analysis. You give up sample handling and reverse engineering, which is specialist work.',
 'A': 'Skips the AI security elective. You give up the risks of running AI tools and agents, which matter if you deploy or administer them.',
 'B': 'Skips the specialist environments elective. You give up OT and ICS, IoT, mobile and physical security; add it if you administer plant, lab or device fleets.',
 'C': 'Skips the attack and defense pairs elective. You give up watching persistence, credential theft and recovery deletion work on a lab host and proving that a hardening change stops them; add it if you own the baselines.'}
GRC = {
 '5': "Skips core network services as a module. You give up DNS, DHCP, HTTP, remote access and email protocols in detail, so technical findings about those services will need a colleague's reading.",
 '6': 'Skips network defenses. You give up firewall rules, VPNs and intrusion detection; Lesson 13.2 still shows how to design zones and test them, which is the part a GRC analyst reviews.',
 '11': 'Skips enterprise directories. You give up Active Directory, Group Policy, Kerberos and Entra ID, which many access-control audits test; the track keeps the identity and access concepts of Module 10.',
 '15': 'Skips detection engineering. You give up writing and measuring detection rules; the track keeps logging requirements (14.1) so you can audit whether the right events are collected.',
 '21': "Skips web and API security. You give up the web flaws and testing tools, so you will rely on testers' reports to judge application findings.",
 '24': 'Skips containers and Kubernetes. You give up container and cluster controls, which some frameworks now address directly.',
 '26': 'Skips malware analysis. You give up sample handling and reverse engineering, which is specialist technical work outside GRC.',
 'C': 'Skips the attack and defense pairs elective. You give up producing the evidence that a control blocks a real technique; you will meet it as the test results a purple team hands over.',
 '0': 'Skips Module 0, IT support fundamentals. You give up the help desk basics (tickets, a troubleshooting method, hardware); start there if you have never worked in IT support.'}

TRACKS = [
    {'id': 'soc', 'title': 'SOC analyst',
     'roles': [['PD-WRL-001', 'Defensive Cybersecurity'], ['PD-WRL-003', 'Incident Response']],
     'lessons': '''
         cia-and-risk careers security-controls law-and-ethics evidence-reasoning technical-writing
         practice-lab
         data-representation hardware-basics
         linux-shell
         processes-and-memory filesystems
         linux-logging reading-python-and-bash-scripts
         network-layers ip-addressing switching tcp-udp packet-capture
         dns dhcp-icmp-ntp http email-protocols
         firewalls ids-ips
         powershell windows-services windows-logging
         programming-basics data-formats git
         hashing signatures
         authentication sessions
         kerberos ad-attacks
         phishing credential-attacks session-theft malware-types attack-progression attack-frameworks
         backups
         log-sources log-pipeline siem-and-edr alert-triage phishing-analysis soar wazuh-depth
         event-search baselines precision-and-recall sigma-and-yara adversary-emulation
         ir-preparation incident-scoping containment incident-communication eradication post-incident
         evidence-handling windows-artifacts network-forensics
         cve-and-cvss
         threat-intelligence iocs-and-osint threat-hunting hunt-to-detection
         spf-dkim-dmarc mailbox-risks
         runbooks portfolio self-assessment job-search
     '''.split(),
     'summary': 'Monitoring, triage and first response: the networking, Windows and Linux logging the alerts come '
                'from, how attacks show up in evidence, SIEM and detection work, incident response and the hunting '
                'and threat intelligence that feed a SOC queue.',
     'moved': [{'lessons': ['linux-shell'], 'note': 'Lesson 3.1 comes before Lesson 2.3: it teaches the terminal commands that later lessons of Module 2 already use.'}],
     'start': ['New to IT? This track starts from zero. If you have never worked with tickets, hardware or a help desk, Module 0 is a good extra before it.',
               'Already know Python and Git? Lessons 8.1 and 8.7 may be quick for you; do their Try it parts to check.',
               'The SIEM lab of Lesson 14.3 wants a PC with 24 GB of memory; 16 GB is tight. Lessons 14.7 and 14.8 want 32 GB with their Windows parts. With less, use the supplied files.'],
     'abilities': ['triage-alerts', 'write-detections', 'investigate-incidents'],
     'job': 'The first job this leads to is first-level SOC analyst, often in shifts. Some postings ask for experience, so IT support is a common way in.',
     'lacks': 'Most of cryptography, governance and vulnerability management, and practice in a real cloud tenant.',
     'project': {'capstone': '4', 'lessons': [], 'note': 'Show your detection lab and your incident report as one project. This is a portfolio package: it collects work you have done on this track. For new work, add Capstone 2, a capture that nobody has explained. Its lessons are in this track too.'},
     'extras': [{'lessons': ['acquisition', 'filesystem-artifacts', 'memory-forensics', 'evidence-correlation'], 'mission': '17', 'note': 'Host forensics: collecting evidence, file times, memory and one timeline. Read Lesson 17.4 again after 17.3.'},
                {'lessons': ['entra-id', 'microsoft-365-mailbox-takeover-from-the-logs'], 'exam': 'sc200', 'note': 'Microsoft sign-in logs and a mailbox takeover, for the SC-200 exam.'},
                {'lessons': ['wazuh-response', 'detection-as-code'], 'note': 'More depth with the tools of Modules 14 and 15.'},
                {'lessons': ['threat-actors-and-vectors', 'report-to-detection', 'network-signatures-from-malware-findings'], 'note': 'Threat intelligence: who attacks, and how a report becomes a detection.'}],
     'skipped': SOC},
    {'id': 'sysadmin', 'title': 'IT or systems administrator with security',
     'roles': [['IO-WRL-007', 'Technical Support'], ['IO-WRL-005', 'Systems Administration']],
     'lessons': '''
         cia-and-risk careers security-controls law-and-ethics evidence-reasoning technical-writing
         practice-lab
         help-desk-tickets troubleshooting-method pc-hardware-handling account-support windows-support-tools
         help-desk-network
         data-representation hardware-basics
         linux-shell
         processes-and-memory filesystems boot-trust
         linux-permissions linux-packages linux-services linux-logging linux-hardening linux-ops linux-system
         reading-python-and-bash-scripts
         network-layers ip-addressing switching tcp-udp routing-and-nat packet-capture
         dns dhcp-icmp-ntp http ssh-and-rdp smb-and-ldap email-protocols
         firewalls vpns zero-trust
         powershell windows-identity windows-permissions windows-services windows-logging endpoint-protection
         windows-baselines
         bash-scripting git
         signatures pki tls key-management
         authentication authorization privileged-access identity-lifecycle
         active-directory group-policy kerberos service-accounts ad-trusts-and-adcs entra-id ad-attacks
         availability backups change-control
         ir-preparation containment eradication
         asset-inventory vulnerability-scanning cve-and-cvss patching remediation-closure
         shared-responsibility
         endpoint-management
         policies
         runbooks portfolio self-assessment job-search
     '''.split(),
     'summary': 'Running systems securely: Linux and Windows administration, the network services an admin '
                'operates, identity and Active Directory, certificates and keys, backups and change control, '
                'patching and the basics of cloud and endpoint management.',
     'moved': [{'lessons': ['help-desk-tickets', 'troubleshooting-method', 'pc-hardware-handling', 'account-support', 'windows-support-tools', 'help-desk-network'],
                'note': 'Module 0 comes after Module 1 here: its Mission needs the terminal that Lesson 1.7 sets up.'},
               {'lessons': ['linux-shell'], 'note': 'Lesson 3.1 comes before Lesson 2.3: it teaches the terminal commands that later lessons of Module 2 already use.'}],
     'start': ['For people who want to run systems. It starts from zero.',
               'Already work in IT support? Follow this track, then press Leave Module 0 out at the top of this page. You can bring it back at any time.',
               'Already an administrator and want to move into security? Look at the SOC analyst track first. It has less that you know.'],
     'abilities': ['tickets-and-handover', 'run-linux', 'control-network-traffic', 'plan-recovery'],
     'job': 'The first job this prepares for is IT support. Administrator jobs usually follow after some years.',
     'lacks': 'Work in a real Microsoft 365 tenant, running a virtualization host, cabling, printers, physical switches (Lesson 4.3 configures a simulated one), and storage beyond a first look.',
     'project': {'capstone': '2', 'lessons': ['ids-ips'], 'note': 'Work out from a capture what happened on a small network, and say what you would do first.'},
     'extras': [{'lessons': ['kernel-and-syscalls'], 'mission': '2', 'note': 'The one lesson Mission 2 still needs.'},
                {'lessons': ['service-identification', 'wireless-security', 'data-encryption'], 'note': 'Finding out what listens on a port, Wi-Fi, and encrypting data on disks and in backups.'},
                {'lessons': ['log-sources'], 'note': 'What to log and why, if you run a central log server.'}],
     'skipped': SYS},
    {'id': 'grc', 'title': 'GRC analyst',
     'roles': [['OG-WRL-012', 'Security Control Assessment']],
     'lessons': '''
         cia-and-risk careers security-controls law-and-ethics evidence-reasoning technical-writing
         practice-lab
         data-representation
         linux-shell
         boot-trust
         linux-logging reading-python-and-bash-scripts
         network-layers tcp-udp
         windows-logging windows-baselines
         data-formats git
         hashing pki key-management data-encryption
         aaa authorization identity-lifecycle
         phishing insider-threats malware-types attack-frameworks threat-modeling control-design
         security-architecture trust-zones third-party-integrations availability backups change-control
         log-sources
         ir-preparation incident-communication post-incident
         evidence-handling
         asset-inventory vulnerability-scanning cve-and-cvss patching remediation-closure
         threat-intelligence
         secure-sdlc sbom
         rules-of-engagement
         shared-responsibility
         data-lifecycle database-and-dlp endpoint-management
         risk-management policies vendor-risk security-frameworks regulations audits
         security-awareness-programs
         runbooks continuous-learning portfolio self-assessment job-search
         ai-basics ai-evaluation
         physical-security
     '''.split(),
     'summary': 'Governance, risk and compliance: controls and how to test them, risk registers, policies, vendors, '
                'frameworks, privacy and audits, with enough of the technical modules (identity, architecture, '
                'incident response, vulnerability management, data protection) to judge whether a control works.',
     'moved': [{'lessons': ['linux-shell'], 'note': 'Lesson 3.1 comes before Lesson 2.6: it teaches the terminal commands that later lessons of Module 2 already use.'}],
     'start': ['You need good written English and patience with documents. IT experience helps here more than in the other two tracks.',
               'You read systems more than you build them: a log line, a rule, a short script, and what each one proves.'],
     'abilities': ['judge-risk', 'fix-weaknesses', 'plan-recovery'],
     'job': 'GRC jobs often ask for work experience, and some for a degree. A realistic first aim is junior audit or vendor risk work beside a profession you already have.',
     'lacks': 'Building or running the systems you review. Firewall rules and directories are in the IT administrator track. Web flaws are in Module 21, which no track holds.',
     'project': {'capstone': '8', 'lessons': [], 'note': 'Decide whether to buy a service from a new vendor, write the control plan, and defend it to a manager. It uses the methods of Missions 13 and 27.'},
     'extras': [{'lessons': ['ot-ics'], 'note': 'For work in industry: the systems that run machines.'},
                {'lessons': ['prompt-injection'], 'note': 'For reviewing AI tools: the attack that most of their controls are about.'}],
     'skipped': GRC},
]


def main():
    cur, lessons = L.load_map()
    fm = {}
    for l in lessons:
        path = os.path.join(L.LESSONS_DIR, L.source_rel(l))
        if os.path.exists(path):     # Phase 5 S4: Elective C is in the map before all its lessons are written
            fm[l['slug']] = L.read_lesson(path)[0]
    modules = cur['modules']
    missions = {}
    for m in modules:
        path = os.path.join(L.LESSONS_DIR, L.mission_source_rel(m))
        if not os.path.exists(path):  # a Mission not written yet: mission_decisions skips its module
            continue
        with open(path, encoding='utf-8') as f:
            missions[m['number']] = f.read().replace('\r\n', '\n')
    with open(T.MARKS_FILE, encoding='utf-8') as f:
        marks = json.load(f)['marks']
    by_number = {l['number']: l['slug'] for l in lessons}
    number_of = {v: k for k, v in by_number.items()}
    out = {'version': 1,
           'note': 'Written by tools/build/tracks_select.py, which holds the lists and texts. A Mission is kept when every '
                   'lesson it needs (its "Before you start" section, without the marks in prereq_marks.json) is in the '
                   'track. Minutes are summed by build.py.',
           'tracks': []}
    for spec in TRACKS:
        slugs = spec['lessons']
        empty = [m['number'] for m in modules if not any(l['slug'] in slugs for l in m['lessons'])]
        out['tracks'].append({
            'id': spec['id'], 'title': spec['title'], 'summary': spec['summary'],
            'roles': [{'id': i, 'name': n} for i, n in spec['roles']],
            'lessons': slugs,
            **{k: spec[k] for k in T.PAGE_TEXTS},
            'missions': [{'module': n, 'keep': k, 'note': t}
                         for n, k, t in T.mission_decisions(slugs, modules, missions, by_number, number_of, marks)],
            'skipped': [{'module': n, 'note': spec['skipped'].get(n, '')} for n in empty]})
        mins = sum(int(fm[s]['minutes']) for s in slugs)
        print('%s: %d lessons, %d min (%.1f h); missions kept %s; empty modules %s' % (
            spec['id'], len(slugs), mins, mins / 60.0,
            [x['module'] for x in out['tracks'][-1]['missions'] if x['keep']], empty))
        print('   ', ' '.join(number_of[s] for s in slugs))
    text = json.dumps(out, indent=2, ensure_ascii=False) + '\n'
    if '--check' in sys.argv:
        with open(OUT, encoding='utf-8') as f:
            same = f.read() == text
        print('tracks.json is current' if same else 'tracks.json differs from what tracks_select.py chooses')
        sys.exit(0 if same else 1)
    if '--dry' in sys.argv:
        for t in out['tracks']:
            for x in t['missions']:
                print(t['id'], x['module'], x['keep'], x['note'])
    else:
        with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)


if __name__ == '__main__':
    main()
