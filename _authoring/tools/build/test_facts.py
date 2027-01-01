"""Every copy of a fact agrees with the one entry in _authoring/build/facts.json: python test_facts.py   (January 1, 2027)

Read: all lessons, quizzes, Missions, module tests, checkpoints, exam maps and other hand-kept data files, the Reference
Library, the capstones, the text in the lessons' pictures (SVG), App/app.js and the two read-me files (facts_due.fact_files).
Each line is tried against each "find" pattern.

  Facts      every match equals the value or is a listed record; every listed page still states the fact; every record is
             still there; every entry has a source, its dates and a next look. A failure lists all wrong copies of a fact at once.
  Patterns   the patterns themselves, on sentences kept below: wrong copies that once stood in the course or could come back
             must be caught, and sentences about a pin, a run or the day a page was read must not.

No check here looks at the date: a fact that is due is a line in the report of facts_due.py, not a failed build. A value nobody
could confirm is marked "unverified" in facts.json and still compared, because the copies must agree with each other in any case.
Format of facts.json, and what to do when a value changes: top of facts_due.py.
"""
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import facts_due as F  # noqa: E402

# (fact, sentence, the wrong value the pattern must catch)
WRONG = [
    ('attack-releases', "the course's pinned version; ATT&CK v20.1 has been current since October 13, 2026) in `~/m19lab/data`", 'October 13, 2026'),
    ('attack-releases', '- MITRE ATT&CK, Versions (checked November 8, 2026): v20.1, October 13, 2026, is current; this lesson pins v20.0', 'October 13, 2026'),
    ('attack-releases', '- MITRE ATT&CK, Versions (checked November 8, 2026): v20.1 is the current version, dated October 13, 2026.', 'October 13, 2026'),
    ('attack-releases', '- MITRE, [ATT&CK for ICS matrix](x) (version 20.1, October 13, 2026, still current on November 20, 2026)', 'October 13, 2026'),
    ('attack-releases', 'On October 13, 2026 MITRE released ATT&CK 20.1.', 'October 13, 2026'),
    ('attack-releases', 'ATT&CK v20.2 came out on 2026-12-16.', '2026-12-16'),
    ('attack-current', 'The newest ATT&CK release is v20.1.', '20.1'),
    ('attack-current', 'ATT&CK v20.1, October 13, 2026, is current.', '20.1'),
    ('attack-current', 'The ATT&CK site now shows release 20.1.', '20.1'),
    ('kubernetes-end-of-life', 'Kubernetes 1.35 reaches end of life on March 28, 2027.', 'March 28, 2027'),
    ('kubernetes-end-of-life', 'kubelet node-b  1.35.10 1 minor(s) behind: skew ok; end of life 2027-03-28', '2027-03-28'),
    ('kubernetes-newest', 'The newest Kubernetes version is 1.37.', '1.37'),
    ('exam-security-plus', 'Study for Security+ (SY0-701) next.', 'SY0-701'),
    ('exam-cysa-plus', 'Her material should match CS0-003.', 'CS0-003'),
    ('exam-network-plus', 'Network+ (N10-008)', 'N10-008'),
    ('exam-dates', 'SY0-701 can be taken in English until June 11, 2026.', 'June 11, 2026'),
    ('exam-dates', 'CS0-004 (V4, launched June 9, 2026)', 'June 9, 2026'),
    ('owasp-top-10', 'It is A01 in the OWASP Top 10:2021.', '2021'),
    ('owasp-top-10', 'It is A03 in the OWASP Top 10 (2021).', '2021'),
    ('owasp-llm-top-10', "OWASP's Top 10 for LLM Applications 2025 lists it first (LLM01).", '2025'),
    ('owasp-api-top-10', 'API1:2019 Broken Object Level Authorization', '2019'),
    ('upx-newest', "UPX's own newest release is 5.3.0 (October 28, 2026).", '5.3.0'),
    ('upx-newest', '[UPX 5.3.0 release](https://github.com/upx/upx/releases/tag/v5.3.0) (October 28, 2026): the newest upstream release.', '5.3.0'),
    ('stopransomware-guide', 'The #StopRansomware Guide (CISA, the FBI, NSA and MS-ISAC, May 2023) adds', 'May 2023'),
    ('stopransomware-guide', '[#StopRansomware Guide](https://www.ic3.gov/CSA/2023/230523.pdf)', '230523'),
    ('pwned-range-size', 'A range typically holds about 800 suffixes, and there are 1,048,576 prefixes.', '800'),
    ('pwned-range-size', 'Only the 5-character prefix; about 800 hashes share it.', '800'),
    ('kali-current', 'a file named like `kali-linux-2026.2-virtualbox-amd64.7z`', '2026.2'),
    ('virtualbox-newest', 'The newest VirtualBox release is 7.2.10.', '7.2.10'),
    ('git-newest', '2.97.0, the current Git release', '2.97.0'),
    ('powershell-7', 'The newest stable PowerShell 7 release is 7.6.', '7.6'),
    ('wazuh-line', 'https://documentation.wazuh.com/current/quickstart.html', 'current'),
    ('dmarc-rfc', 'DMARC (RFC 7489) ties the From domain to SPF and DKIM.', 'RFC 7489'),
    ('sp-800-61-revision', 'NIST SP 800-61 Rev. 2', '2'),
    # day first, short months, reversed and short order, editions in every spelling
    ('attack-releases', 'ATT&CK v20.1 was released on 13 October 2026.', '13 October 2026'),
    ('attack-releases', 'ATT&CK v20.1 (Oct 13, 2026)', 'Oct 13, 2026'),
    ('attack-releases', 'ATT&CK v20.2 followed on 5 November.', '5 November'),
    ('attack-releases', 'We used ATT&CK v20.1, released on October 13, 2026.', 'October 13, 2026'),
    ('attack-current', 'The current version of MITRE ATT&CK is 20.1.', '20.1'),
    ('virtualbox-newest', 'VirtualBox 7.2.10 is the newest version.', '7.2.10'),
    ('git-newest', 'Git 2.97.0 is the newest release.', '2.97.0'),
    ('git-newest', 'The latest Git is 2.97.0.', '2.97.0'),
    ('upx-newest', 'The newest UPX is 5.3.0.', '5.3.0'),
    ('kubernetes-newest', 'Kubernetes 1.37 is the newest release.', '1.37'),
    ('ghidra-newest', 'Ghidra 12.1.4 is the latest release.', '12.1.4'),
    ('gitleaks-newest', 'The newest gitleaks is 8.29.0.', '8.29.0'),
    ('powershell-7', 'PowerShell 7.6 is the newest version.', '7.6'),
    ('kali-current', 'The latest Kali Linux release is 2026.2.', '2026.2'),
    ('owasp-top-10', 'The 2021 OWASP Top 10 puts it first.', '2021'),
    ('owasp-top-10', 'This is A01:2021, Broken Access Control.', '2021'),
    ('owasp-api-top-10', 'The 2019 API Security Top 10 lists it.', '2019'),
    ('owasp-llm-top-10', 'OWASP Top 10 for LLM Applications (2025)', '2025'),
    ('sp-800-61-revision', 'See SP 800-61r2 for the phases.', '2'),
    ('sp-800-61-revision', 'Revision 2 of SP 800-61', '2'),
    ('attack-releases', 'Released 13 October 2026: ATT&CK 20.1', '13 October 2026'),
    ('dmarc-rfc', 'DMARC is defined in RFC7489.', 'RFC7489'),
    ('pwned-range-size', 'One range returns roughly 800 suffixes.', '800'),
    ('kubernetes-end-of-life', 'Kubernetes 1.36 is supported until August 28, 2027.', 'August 28, 2027'),
]
# (fact, sentence that must not fail)
RIGHT = [
    ('attack-releases', 'The course pins ATT&CK v20.0; v20.1 followed on November 5 and v20.2 on December 23, 2026.'),
    ('attack-releases', 'ATT&CK v20.0 is dated October 13, v20.1 November 5 and v20.2 December 23, 2026; this lesson pins v20.0.'),
    ('attack-releases', '(Enterprise ATT&CK v20.1 data, version 1.8 of the technique), accessed November 12, 2026.'),
    ('attack-releases', 'ATT&CK v20.1, fetched November 14, 2026: the technique mapping'),
    ('attack-releases', 'On November 15, 2026 the ATT&CK site showed version 20.1, and the ICS matrix had twelve tactics.'),
    ('attack-releases', '# Download ATT&CK Enterprise v20.0 as STIX JSON (the same pinned file as Lessons 12.5 and 12.7)'),
    ('attack-current', 'This lesson pins ATT&CK v20.0, and release 20.1 followed on November 5, 2026.'),
    ('exam-dates', 'The Security+ V8 exam, SY0-801, has a launch date of November 17, 2026.'),
    ('owasp-top-10', 'OWASP Non-Human Identities Top 10 (2025)'),
    ('owasp-top-10', 'OWASP API Security Top 10 (2023)'),
    ('upx-newest', 'UPX 4.2.2 (the version Ubuntu ships) unpacks it.'),
    ('pwned-range-size', 'FAKE range file for one prefix: about 800 made-up suffixes with counts'),
    ('kali-current', 'Tested on Kali 2026.2 with Python 3.13.12'),
    ('virtualbox-newest', 'The course ran it in VirtualBox 7.2.10 on Windows 11.'),
    ('attack-releases', 'ATT&CK v20.1 was released on 5 November 2026 and v20.2 on Dec 23, 2026.'),
    ('attack-releases', 'We ran it against ATT&CK v20.1 on November 20, 2026.'),
    ('attack-releases', 'MITRE ATT&CK v20.1 (retrieved December 2, 2026)'),
    ('dmarc-rfc', 'DMARC (RFC 9989, formerly RFC 7489)'),
    ('dmarc-rfc', 'DMARC is defined in RFC9989.'),
    ('kali-current', 'Kali 2026.2 was the current release when this lab ran.'),
    ('kali-current', 'Tested on Kali 2026.2, the current image at the time.'),
    ('pwned-range-size', 'The script found 24 hashes in the range.'),
    ('kubernetes-newest', 'Kubernetes 1.38.0 is the newest release.'),
]


class Facts(unittest.TestCase):
    def setUp(self):
        self.assertTrue(os.path.isfile(F.FACTS), 'missing ' + F.FACTS)
        self.doc = F.load_facts()

    def test_course_agrees_with_facts(self):
        texts = F.read_lines()
        self.assertGreater(len(texts), 500, 'too few files read: the course folder is not complete')
        problems = F.fact_problems(self.doc, texts)
        if problems:
            self.fail('\n\n%d problems with facts:\n\n%s' % (len(problems), '\n\n'.join(problems)))

    def test_named_files_exist(self):
        files = set(F.fact_files())
        for f in self.doc['facts']:
            named = f.get('pages', []) + [r['file'] for r in f.get('records', []) + f.get('pending', [])]
            self.assertFalse(sorted(set(named) - files), '%s names files that are not in the course' % f['id'])

    def test_pictures_are_read(self):
        texts = F.read_lines()
        pictures = [p for p in texts if p.endswith('.svg')]
        self.assertGreater(len(pictures), 200, 'the pictures of the lessons are not read')
        self.assertFalse([p for p in pictures if any('&amp;' in line for line in texts[p])], 'a picture must be read as its reader sees it')

    def test_next_look_can_be_worked_out(self):
        for f in self.doc['facts']:
            self.assertRegex(F.fact_next_look(f), r'^20\d\d-\d\d-\d\d$', f['id'])


class Patterns(unittest.TestCase):
    def setUp(self):
        self.facts = {f['id']: f for f in F.load_facts()['facts']}

    def rows(self, fid, line):
        self.assertIn(fid, self.facts, 'a sentence in test_facts.py names a fact that is gone from facts.json')
        return F.find_fact(self.facts[fid], {'planted.md': ['first line', line]})

    def test_wrong_copies_are_caught(self):
        for fid, line, found in WRONG:
            with self.subTest(fact=fid, line=line):
                self.assertIn((found, 2, 'wrong'), [(r['found'], r['line'], r['state']) for r in self.rows(fid, line)])

    def test_right_sentences_pass(self):
        for fid, line in RIGHT:
            with self.subTest(fact=fid, line=line):
                self.assertEqual([], [(r['found'], r['right']) for r in self.rows(fid, line) if r['state'] == 'wrong'])

    def test_every_page_is_listed_when_a_value_changes(self):
        """A new value in facts.json must name every page of the old one, in one failure."""
        texts = F.read_lines()
        for f in self.facts.values():
            if not f.get('pages'):
                continue
            new = copy.deepcopy(f)
            new['value'] = {k: 'changed' for k in f['value']} if isinstance(f['value'], dict) else 'changed'
            text = '\n'.join(F.fact_problems({'facts': [new]}, {p: texts[p] for p in f['pages'] if p in texts}))
            missing = [p for p in f['pages'] if p + ' line ' not in text]
            self.assertFalse(missing, '%s: a changed value does not list these pages' % f['id'])

    def test_lost_page_and_stale_record_fail(self):
        fact = dict(self.facts['upx-newest'], pages=['a.md'], pending=[],
                    records=[{'file': 'a.md', 'text': 'UPX 9.9.9', 'reason': 'test'}])
        text = '\n'.join(F.fact_problems({'facts': [fact]}, {'a.md': ['UPX is a packer.']}))
        self.assertIn('no longer states it', text)
        self.assertIn('record "UPX 9.9.9" in a.md is gone', text)


if __name__ == '__main__':
    unittest.main()
