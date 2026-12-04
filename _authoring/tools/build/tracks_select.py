"""Phase 5 step 1: choose the role tracks from the lessons' front matter and write _authoring/build/tracks.json.

Usage:  python tracks_select.py           write tracks.json
        python tracks_select.py --check   compare with tracks.json, write nothing (exit 1 when they differ)

How a track is chosen (never from titles): a lesson joins a track when one of its front-matter concepts matches one
of the track's concept patterns below. Then every lesson a chosen lesson uses (its front-matter "uses", followed
back) joins too, all of Module 1 joins, and the list is put in course order, so prerequisites always come first.
Module 0 joins a track only through its own concept patterns (S6-5: the sysadmin track); tracklib then requires
the whole module, and Module 0 does not count toward the 50 to 70 lesson cap (Owner, November 28, 2026).
The Missions kept are worked out from each mission.md's own "Before you start" section (tracklib.mission_needs).
The skipped-module notes and the summaries are written by hand here; build.py checks that a note exists for exactly
the modules a track leaves out, and that the work role ids are the ones Lesson 1.2 names.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lessonlib as L  # noqa: E402
import tracklib as T  # noqa: E402

OUT = os.path.join(L.AUTHORING, 'build', 'tracks.json')

# One or two sentences per module a track leaves out: what is skipped and what the learner gives up.
SOC = {
 '18': 'Skips vulnerability management. You give up CVE, CVSS, KEV and EPSS scoring, scanning and patch prioritization, which another team usually owns; Lesson 14.7 still shows how a vulnerability finding reaches the SIEM.',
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
 '15': 'Skips detection engineering. You give up writing and testing detection rules (Sigma, YARA, KQL), which is SOC work rather than administration.',
 '16': 'Skips incident response. You give up the response lifecycle and containment and recovery decisions; administrators are often pulled into incidents, so add Module 16 if that is part of the job you want.',
 '17': 'Skips digital forensics. You give up evidence handling, disk and memory acquisition and artifact analysis, which you would need before touching a system under investigation.',
 '19': 'Skips threat intelligence and hunting. You give up turning intelligence into hunts and detections, which is analyst work.',
 '20': 'Skips secure development and the software supply chain. You give up SBOMs, build integrity and secrets in pipelines, which matter if you run CI/CD systems or package servers.',
 '21': 'Skips web and API security. Web servers you host are covered at the HTTP and TLS level, but you give up the application flaws and the intercepting proxy.',
 '22': "Skips authorized security testing. You give up running scans and exploits as a tester; the track keeps vulnerability scanning and patching (Module 18) from the administrator's side.",
 '24': 'Skips containers and Kubernetes. You give up container isolation, hardening and Kubernetes access control; add Module 24 if you run container hosts or clusters.',
 '26': 'Skips malware analysis. You give up sample handling and reverse engineering, which is specialist work.',
 '27': 'Skips governance, risk and compliance. You give up risk registers, policies, frameworks and audits; you will meet them as the baselines and audit evidence you are asked to produce.',
 'A': 'Skips the AI security elective. You give up the risks of running AI tools and agents, which matter if you deploy or administer them.',
 'B': 'Skips the specialist environments elective. You give up OT and ICS, IoT, mobile and physical security; add it if you administer plant, lab or device fleets.',
 'C': 'Skips the attack and defense pairs elective. You give up watching persistence, credential theft and recovery deletion work on a lab host and proving that a hardening change stops them; add it if you own the baselines.'}
GRC = {
 '5': "Skips core network services as a module. You give up DNS, DHCP, HTTP, remote access and email protocols in detail, so technical findings about those services will need a colleague's reading.",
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
     'patterns': [
         r'Why networks use layers', r'IPv4 and IPv6', r'MAC, ARP', r'TCP state', r'UDP, ports', r'Capturing packets',
         r'DNS resolution', r'NTP and time', r'HTTP messages', r'Sending mail',
         r'Reading and searching files', r'Linux logs and the journal', r'Auditing with auditd',
         r'Cmdlets', r'Processes and parent-child', r'Event logs and auditing', r'Key security event IDs',
         r'Sysmon', r'Stateful and stateless', r'IDS and IPS', r'Reading a Suricata alert',
         r'Structured formats', r'Regex and SQL', r'Hashes and HMAC',
         r'Phishing and social engineering', r'Guessing, spraying', r'Session and token theft', r'^Malware types',
         r'Lateral movement', r'TTPs, campaigns and ATT&CK', r'^Kerberoasting',
         r'Event-source coverage', r'Collection and normalization', r'SIEM, EDR', r'Decoders and rules you write', r'Active response: commands the server sends', r'Triage and lifecycle',
         r'Reading email headers', r'SOAR playbooks',
         r'Queries and correlation', r'Baselines and anomalies', r'Precision and recall', r'^Sigma and YARA',
         r'Atomic Red Team',
         r'incident response lifecycle', r'Scope and timeline', r'Containment tradeoffs', r'Stakeholder communication',
         r'Eradication and root cause', r'Post-incident review',
         r'Provenance and custody', r'PCAP and Zeek',
         r'Intelligence requirements', r'IOCs, age', r'Hypothesis-driven hunting', r'From hunt to detection',
         r'SPF, DKIM and DMARC', r'Phishing reporting and response', r'Tickets and collaboration', r'Resumes, home labs'],
     'summary': 'Monitoring, triage and first response: the networking, Windows and Linux logging the alerts come '
                'from, how attacks show up in evidence, SIEM and detection work, incident response and the hunting '
                'and threat intelligence that feed a SOC queue.',
     'skipped': SOC},
    {'id': 'sysadmin', 'title': 'IT or systems administrator with security',
     'roles': [['IO-WRL-006', 'Systems Security Analysis']],
     'patterns': [
         # S6-5 (Owner's S6-4 answer): Module 0 whole, one pattern per lesson, each matching that lesson's first concept
         r'^Help desk work: categories', r'^The six steps of the troubleshooting method', r'^The parts inside a PC',
         r'^Lockouts and password resets', r'^Seeing what a PC is doing', r'^From symptom to layer',
         r'Files, links and metadata', r'Boot, UEFI and Secure Boot',
         r'Navigating the filesystem', r'Users, groups and ordinary permissions', r'Packages and package managers',
         r'Services, timers and the journal', r'Linux logs and the journal', r'Updates and rollback',
         r'Why networks use layers', r'CIDR and subnet', r'Switching and VLANs', r'TCP state', r'NAT and PAT', r'Capturing packets',
         r'DNS resolution', r'DHCP leases', r'SSH and RDP', r'SMB file sharing', r'Sending mail',
         r'Host firewalls in practice', r'VPNs and split', r'Enterprise Wi-Fi',
         r'Segmentation and microsegmentation',
         r'Cmdlets', r'Users, groups and SIDs', r'NTFS and inheritance', r'Services and scheduled tasks',
         r'Event logs and auditing', r'Microsoft Defender Antivirus', r'Patching and security baselines',
         r'Variables, loops', r'Repositories and commits',
         r'Certificates and authorities', r'TLS handshakes', r'Key and secret lifecycle', r'BitLocker and keys',
         r'Passwords, MFA and passkeys', r'RBAC and ABAC', r'PAM, JIT', r'Lifecycle and external grants',
         r'AD DS, domains', r'GPO scope', r'DNS, time and Kerberos', r'Service accounts and delegation', r'AD CS and certificates', r'^Kerberoasting',
         r'Entra ID versus', r'Hybrid synchronization',
         r'Availability and fault tolerance', r'Protected backups', r'Observability and change control',
         r'Event-source coverage',
         r'Inventory and ownership', r'Credentialed and uncredentialed', r'Patching and staged deployment',
         r'Retesting and closure',
         r'Service models and responsibility',
         r'MDM and device compliance', r'On-call and runbooks'],
     'summary': 'Running systems securely: Linux and Windows administration, the network services an admin '
                'operates, identity and Active Directory, certificates and keys, backups and change control, '
                'patching and the basics of cloud, containers and endpoint management.',
     'skipped': SYS},
    {'id': 'grc', 'title': 'GRC analyst',
     'roles': [['OG-WRL-012', 'Security Control Assessment']],
     'patterns': [
         r'Why networks use layers', r'Segmentation and microsegmentation', r'Zero trust and explicit',
         r'Encoding, hashing and encryption', r'Certificates and authorities', r'At rest, in transit',
         r'Authentication, authorization and accounting', r'RBAC and ABAC', r'Access reviews and recovery',
         r'Phishing and social engineering', r'Insiders and third-party', r'^Malware types',
         r'Attack sequences and the Cyber Kill Chain', r'Trust boundaries and data flows',
         r'Effectiveness and residual risk',
         r'Business requirements', r'Trust zones and management paths', r'Third-party integrations', r'Availability and fault tolerance', r'RTO and RPO', r'Control validation over time',
         r'Retention, integrity and privacy',
         r'Roles and authority', r'Stakeholder communication', r'Post-incident review',
         r'Provenance and custody', r'Reconstructing activity from PCAP',
         r'Inventory and ownership', r'Credentialed and uncredentialed', r'CVE, CWE and CVSS',
         r'Patching and staged deployment', r'Exceptions and deadlines',
         r'Intelligence requirements',
         r'Requirements and lifecycle', r'SBOM and dependencies',
         r'Written authorization',
         r'Service models and responsibility',
         r'Discovery, ownership and classification', r'DLP and movement', r'MDM and device compliance',
         r'Risk registers', r'Policies, standards and procedures', r'Vendors and contracts', r'NIST frameworks',
         r'Privacy and data responsibilities', r'Audit evidence and sampling', r'CUI, DFARS',
         r'Tickets and collaboration', r'Continuous learning and limits', r'Evidence-based rubrics',
         r'Resumes, home labs', r'Training and inference', r'Evaluations and red teaming',
         r'^OT and ICS', r'Physical access and environment'],
     'summary': 'Governance, risk and compliance: controls and how to test them, risk registers, policies, vendors, '
                'frameworks, privacy and audits, with enough of the technical modules (identity, architecture, '
                'incident response, vulnerability management, data protection) to judge whether a control works.',
     'skipped': GRC},
]


def choose(spec, lessons, fm, modules):
    pats = [re.compile(p, re.I) for p in spec['patterns']]
    hit = {}
    for l in lessons:
        if l['slug'] not in fm:      # Phase 5 S4: a map lesson not written yet has no concepts to match
            continue
        for c in fm[l['slug']].get('concepts') or []:
            for p in pats:
                if p.search(c):
                    hit.setdefault(p.pattern, []).append(l['slug'])
    unused = [p.pattern for p in pats if p.pattern not in hit]
    chosen = {s for v in hit.values() for s in v} | {l['slug'] for m in modules if m['number'] == '1' for l in m['lessons']}
    todo = list(chosen)
    while todo:                      # follow "uses" back
        for u in fm[todo.pop()].get('uses') or []:
            if u not in chosen:
                chosen.add(u)
                todo.append(u)
    return [l['slug'] for l in lessons if l['slug'] in chosen], unused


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
    by_number = {l['number']: l['slug'] for l in lessons}
    number_of = {v: k for k, v in by_number.items()}
    out = {'version': 1,
           'note': 'Chosen by tools/build/tracks_select.py from each lesson\'s front-matter concepts and uses lines, '
                   'never from titles; a Mission is kept only when every lesson its "Before you start" section '
                   'names (or the whole module, where it says so) is in the track. Minutes are summed by build.py.',
           'tracks': []}
    for spec in TRACKS:
        slugs, unused = choose(spec, lessons, fm, modules)
        if unused:
            print('%s: patterns that match no concept: %s' % (spec['id'], unused))
        empty = [m['number'] for m in modules if not any(l['slug'] in slugs for l in m['lessons'])]
        out['tracks'].append({
            'id': spec['id'], 'title': spec['title'], 'summary': spec['summary'],
            'roles': [{'id': i, 'name': n} for i, n in spec['roles']],
            'lessons': slugs,
            'missions': [{'module': n, 'keep': k, 'note': t}
                         for n, k, t in T.mission_decisions(slugs, modules, missions, by_number, number_of)],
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
