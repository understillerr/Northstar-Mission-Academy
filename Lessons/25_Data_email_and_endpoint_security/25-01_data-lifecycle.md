# Lesson 25.1: The data lifecycle

Module 25: Data, email and endpoint security · about 125 minutes · status: reviewed · facts checked 2026-12-17

## Why this matters

On September 20, 2022, the U.S. Securities and Exchange Commission announced that Morgan Stanley Smith Barney would pay a $35 million penalty for failing, over about five years, to protect the personal information of roughly 15 million customers. The SEC's order found that, as far back as 2015, the firm hired a moving and storage company with no experience in data destruction to decommission thousands of hard drives and servers. That company sold thousands of the devices to a third party, and some were resold on an internet auction site with customer data still on them. The firm recovered some devices, which held thousands of pieces of unencrypted customer data; most were never recovered. A records check during a separate server refresh found 42 servers missing, and the SEC noted that those local devices had been equipped with encryption capability the firm had not turned on. The firm settled without admitting or denying the findings.

No attacker had to break in. The firm's own vendor sold the devices, 42 servers went unaccounted for, and the data left with them because nobody tracked it to the end of its life. Data has a lifecycle: it is created or collected, stored, used and shared, kept for a while, and finally deleted, along with the media it lived on. Security work happens at every stage, and the last one is the easiest to forget.

Northstar has the same problem on a smaller scale. Since January 4, 2027, Dana (`dana`) has been asking what is actually on the research share that portal-export writes to, and the IT desk has three drives waiting for disposal. This lesson follows her research data from discovery to disposal.

## Before you start

- Recall the Data owner from [Architecture from requirements](../13_Security_architecture_and_resilience/13-01_security-architecture.md) (Lesson 13.1), Legal hold and Pseudonymization from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1), and Unallocated space and TRIM from [Filesystem artifacts and timelines](../17_Digital_forensics/17-03_filesystem-artifacts.md) (Lesson 17.3).
- LUKS, its volume key and key slots come from [Encryption at rest and in transit](../09_Cryptography_and_PKI/09-07_data-encryption.md) (Lesson 9.7); chain of custody from [Handling evidence you can defend](../17_Digital_forensics/17-01_evidence-handling.md) (Lesson 17.1).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user (no block needs root), with Python 3 and openpyxl, python-docx and pypdf, plus exiftool, e2fsprogs (`mkfs.ext4`, `debugfs`), The Sleuth Kit (`fls`, `icat`, from [Filesystem artifacts and timelines](../17_Digital_forensics/17-03_filesystem-artifacts.md) (Lesson 17.3)) and `cryptsetup`, installed once with the command below.

    Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1) on November 13, 2026, with Python 3.12.3, python3-openpyxl 3.1.2, python3-docx 1.1.0, python3-pypdf 4.0.2, libimage-exiftool-perl 12.76, e2fsprogs 1.47.0, cryptsetup-bin 2.7.0 and sleuthkit 4.12.1: every captured output below was confirmed there on that date, except the mask, tokenize and swap block, added on November 28, 2026 and run on Ubuntu 22.04 with Python 3.10.12. The lesson uses Ubuntu's packaged versions; newer releases installed with pip were not tested, and other distributions were not tested. On the test system every package was already installed. Without one of them, the block that needs it stops with an error naming the missing module or command; you can still follow the lesson by reading the captured outputs.

This install changes your system, needs internet and asks for your sudo password: run it once, in WSL2 or the lab guest only, in a terminal and not as part of a block.

**Linux**
```
# Install openpyxl, python-docx, pypdf, ExifTool, cryptsetup and The Sleuth Kit
sudo apt install python3-openpyxl python3-docx python3-pypdf libimage-exiftool-perl cryptsetup-bin sleuthkit
```

Every name, ID, card number, drive and certificate in this lesson is made up and labeled FAKE where it could be mistaken for real data. The scanner, retention evaluator and media log checker implement stated subsets of the guidance they cite. They are teaching models, not products.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Build an inventory of a file share by scanning for stated patterns, and explain what such a scan misses.
- Explain why the data owner, not the scanner, decides a classification.
- Apply retention rules and a legal hold to an inventory, and strip an export down before it is shared.
- Name the roles around a data set, tell marking from labeling, and choose between masking, tokenization, swapping and other de-identification methods for a field.
- Show why deleting a file does not remove its data, and choose a sanitization method for a drive that is leaving.

## Discovery, ownership and classification

### The problem

Dana is the data owner for Northstar's research data: she decides who may see it, how it is classified and how long it is kept. She cannot do any of that for files she does not know about. The research share has grown for months. portal-export writes exports there, analysts save summaries, someone uploaded a site-visit photo, and finance stored a refund letter in the same tree. Ask anyone what is on the share and you get a guess.

### Inventory first

A **data inventory** is a maintained record of the data an organization holds: what it is, where it lives, who owns it, how it is classified and how long it is kept. Every later decision in this lesson reads from it. You cannot protect, minimize, retain or sanitize data you have not found.

People are a poor source for the inventory, because the data that matters most is often the data nobody meant to keep: an export copied for a meeting, a column nobody removed, a photo with notes in its metadata. Discovery tools therefore read the content itself. They extract text from each file type, look for patterns such as ID formats, email addresses and card numbers, and validate what they can. A random 16-digit order number looks like a card number; the Luhn check digit that real card numbers carry rejects about nine in ten random strings. Validation cuts false positives. It does not find what no pattern describes: a person's name, a description of their health, a face in a photo.

### Classification

**Data classification** is assigning each set of data a label from a fixed scheme, where the label says how much harm disclosure would cause and which handling rules apply. NIST's FIPS 199 rates potential impact as low (a limited adverse effect), moderate (serious) or high (severe or catastrophic). Organizations usually turn levels like these into a few labels. Northstar's made-up scheme for this lesson has four: Public, Internal, Confidential and Restricted.

Other schemes use other words, and the same word can mean something else. For U.S. national security information, Executive Order 13526 sets three levels by the damage that disclosure could cause: Top Secret (exceptionally grave damage), Secret (serious damage) and Confidential (damage). The Security+ objectives also list Sensitive and Critical, without defining them. So read the definitions of the scheme you work under before you label anything.

A scan can propose a label from what it found. It cannot know context, so the owner decides. That split matters in practice: the scan does the tedious reading, and the person accountable for the data makes the call and records it.

### Worked example: scan the share

`makeshare.py` builds the FAKE share and `owners.json`, which records who owns each top-level folder. `discover.py` extracts text from CSV, XLSX (Excel workbook), DOCX (Word document) and PDF files and reads image metadata with exiftool (a tool that prints the metadata stored inside image and document files), counts pattern matches, Luhn-checks card-like numbers and proposes a label: Restricted for a valid card number, or for a participant ID together with an email or phone number; Confidential for any one identifier; Internal otherwise. You don't need to follow `makeshare.py`'s `pdf` and `png` functions: they write tiny valid files byte by byte so no other tool is needed. In `discover.py`, `os.walk` visits every folder under the share, `re.findall` returns every match of a pattern (so its length is the count), and `subprocess.run` runs exiftool and captures what it prints.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/m25lab/data if it is not there yet and work in it
mkdir -p ~/m25lab/data && cd ~/m25lab/data
# Write makeshare.py: builds the FAKE research share and owners.json (who owns each top-level folder)
cat > makeshare.py <<'EOF'
"""Build a FAKE research file share for Lesson 25.1. Every name, ID, address and number is made up."""
import calendar, csv, json, os, struct, zlib
from openpyxl import Workbook
from docx import Document

def stamp(path, day):
    t = calendar.timegm(tuple(int(x) for x in day.split('-')) + (12, 0, 0))
    os.utime(path, (t, t))

def pdf(path, lines):
    text = ' T* '.join('(%s) Tj' % l for l in lines)
    stream = 'BT /F1 11 Tf 14 TL 40 760 Td %s ET' % text
    objs = ['<< /Type /Catalog /Pages 2 0 R >>', '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
            '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R '
            '/Resources << /Font << /F1 5 0 R >> >> >>',
            '<< /Length %d >>\nstream\n%s\nendstream' % (len(stream), stream),
            '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>']
    out, offsets = b'%PDF-1.4\n', []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out)); out += ('%d 0 obj\n%s\nendobj\n' % (i, o)).encode()
    xref = len(out)
    out += ('xref\n0 %d\n0000000000 65535 f \n' % (len(objs) + 1)).encode()
    out += ''.join('%010d 00000 n \n' % o for o in offsets).encode()
    out += ('trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(objs) + 1, xref)).encode()
    open(path, 'wb').write(out)

def png(path, comment):
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    open(path, 'wb').write(b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0))
        + chunk(b'IDAT', zlib.compress(b'\x00\xff\xff\xff')) + chunk(b'tEXt', b'Comment\x00' + comment.encode())
        + chunk(b'IEND', b''))

for d in ('studies', 'exports', 'finance', 'img'):
    os.makedirs('share/' + d, exist_ok=True)
with open('share/studies/s1-survey-2026-10.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['participant_id', 'email', 'dob', 'site', 'q1', 'q2'])
    for i, (dob, q1, q2) in enumerate([('1984-02-11', 4, 2), ('1991-07-30', 5, 3), ('1979-12-02', 2, 2), ('2000-05-19', 3, 5)], 1):
        w.writerow(['FAKE-P-%04d' % i, 'p%04d@example.net' % i, dob, 'north', q1, q2])
stamp('share/studies/s1-survey-2026-10.csv', '2026-10-31')
wb = Workbook(); ws = wb.active
for row in [('group', 'n', 'mean_q1'), ('A', 12, 3.4), ('B', 3, 4.1)]:
    ws.append(row)
wb.save('share/studies/s1-summary.xlsx'); stamp('share/studies/s1-summary.xlsx', '2026-11-03')
doc = Document(); doc.add_paragraph('Consent recorded for FAKE Ana Ruiz (FAKE-P-0101), ana.ruiz@example.net, study S2.')
doc.save('share/studies/s2-consent-log.docx'); stamp('share/studies/s2-consent-log.docx', '2026-09-14')
for day, rows in [('2026-11-02', [('FAKE-P-0001', '555-0142', 6), ('FAKE-P-0002', '555-0177', 8)]),
                  ('2026-11-12', [('FAKE-P-0003', '', 4), ('FAKE-P-0004', '', 7)])]:
    p = 'share/exports/portal-export-%s.csv' % day
    with open(p, 'w', newline='') as f:
        w = csv.writer(f); w.writerow(['participant_id', 'phone', 'score']); w.writerows(rows)
    stamp(p, day)
pdf('share/finance/refund-2026-11.pdf', ['Refund to FAKE-P-0007, card 4111 1111 1111 1111.', 'Order reference 4111 1111 1111 1112.'])
stamp('share/finance/refund-2026-11.pdf', '2026-11-20')
png('share/img/site-visit.png', 'Site visit photo, participant FAKE-P-0003')
stamp('share/img/site-visit.png', '2026-10-15')
json.dump({'studies': 'dana', 'finance': 'pwalsh', 'img': 'dana'}, open('owners.json', 'w'), indent=1)
EOF
# Write discover.py: extracts text and metadata from each file, counts pattern matches, Luhn-checks card numbers, proposes a label
cat > discover.py <<'EOF'
"""Discovery scan (teaching subset): extract text from CSV, XLSX, DOCX, PDF and image metadata, look for
stated patterns, check card numbers with the Luhn digit, and propose a label from Northstar's made-up scheme.
It does not find names, free-text descriptions or anything a pattern does not describe."""
import csv, json, os, re, subprocess, sys, time
from openpyxl import load_workbook
from docx import Document
from pypdf import PdfReader
PATTERNS = {'participant_id': r'\bFAKE-P-\d{4}\b', 'email': r'\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b',
            'phone': r'\b555-01\d\d\b'}
CARD = r'\b(?:\d[ -]?){12,18}\d\b'

def luhn(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0

def text_of(path):
    ext = os.path.splitext(path)[1]
    if ext == '.csv':
        return open(path).read()
    if ext == '.xlsx':
        return ' '.join(str(c) for r in load_workbook(path).active.iter_rows(values_only=True) for c in r if c is not None)
    if ext == '.docx':
        return ' '.join(p.text for p in Document(path).paragraphs)
    if ext == '.pdf':
        return ' '.join(page.extract_text() for page in PdfReader(path).pages)
    if ext in ('.png', '.jpg', '.jpeg'):
        return subprocess.run(['exiftool', '-s3', '-Comment', '-Description', '-Artist', path],
                              capture_output=True, text=True).stdout
    return ''

root, owners = sys.argv[1], json.load(open(sys.argv[2]))
inventory = []
print('%-38s %-12s %-8s %s' % ('path', 'proposed', 'owner', 'findings'))
for folder, _, files in sorted(os.walk(root)):
    for name in sorted(files):
        path = os.path.join(folder, name); rel = os.path.relpath(path, root)
        text = text_of(path)
        found = {k: len(re.findall(p, text)) for k, p in PATTERNS.items()}
        cards = [re.sub(r'\D', '', m) for m in re.findall(CARD, text)]
        found['card'] = sum(1 for c in cards if luhn(c))
        found['luhn_rejected'] = sum(1 for c in cards if not luhn(c))
        if found['card'] or (found['participant_id'] and (found['email'] or found['phone'])):
            label = 'Restricted'
        elif found['participant_id'] or found['email'] or found['phone']:
            label = 'Confidential'
        else:
            label = 'Internal'
        owner = owners.get(rel.split(os.sep)[0], 'UNOWNED')
        inventory.append({'path': rel, 'proposed': label, 'owner': owner, 'findings': found,
                          'modified': time.strftime('%Y-%m-%d', time.gmtime(os.path.getmtime(path)))})
        print('%-38s %-12s %-8s %s' % (rel, label, owner, ' '.join('%s=%d' % kv for kv in found.items() if kv[1])))
json.dump(inventory, open('inventory.json', 'w'), indent=1)
EOF
# Build the FAKE share and owners.json
python3 makeshare.py
# Scan the share: one line per file with its proposed label, owner and findings (also saves inventory.json)
python3 discover.py share owners.json
)
```
```text
path                                   proposed     owner    findings
exports/portal-export-2026-11-02.csv   Restricted   UNOWNED  participant_id=2 phone=2
exports/portal-export-2026-11-12.csv   Confidential UNOWNED  participant_id=2
finance/refund-2026-11.pdf             Restricted   pwalsh   participant_id=1 card=1 luhn_rejected=1
img/site-visit.png                     Confidential dana     participant_id=1
studies/s1-summary.xlsx                Internal     dana     
studies/s1-survey-2026-10.csv          Restricted   dana     participant_id=4 email=4
studies/s2-consent-log.docx            Restricted   dana     participant_id=1 email=1
```

Seven files, and two have no owner: nobody is recorded for `exports/`, the folder portal-export writes to. The refund PDF holds two 16-digit numbers; only one passed the Luhn check (`card=1 luhn_rejected=1`), so the order reference was not counted as a card. The photo's participant ID came from a comment stored in its metadata, not from the picture itself. The summary spreadsheet has no identifiers at all, so the scan calls it Internal.

This scan is a teaching model, and real discovery tools go further. Microsoft Purview, for example, describes detectors that pair a pattern with optional checksum validation and supporting keywords found near the match, and report low, medium or high confidence. It can also match against values from your own records. With optical character recognition turned on, it reads text inside images, which this scan never does (it reads only image metadata). [Database access and data loss prevention](25-02_database-and-dlp.md) (Lesson 25.2) covers those detectors. They share this scan's limit all the same: they find what someone described in advance, and an owner still decides.

### Worked example: the owner decides

`decide.py` applies decisions recorded in `decisions.json`. Only the folder's recorded owner can change a label, and unowned files get no label at all.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Write decisions.json: the owners' label decisions, each with who, when and why
cat > decisions.json <<'EOF'
{"studies/s1-summary.xlsx": {"label": "Confidential", "by": "dana", "date": "2027-01-05",
   "why": "group B has 3 people; small counts can point to individuals"},
 "img/site-visit.png": {"label": "Restricted", "by": "dana", "date": "2027-01-05",
   "why": "the photo shows a participant's face"},
 "finance/refund-2026-11.pdf": {"label": "Confidential", "by": "jdoe", "date": "2027-01-05",
   "why": "only one refund"}}
EOF
# Write decide.py: applies a decision only if it comes from the folder's recorded owner; unowned files get no label
cat > decide.py <<'EOF'
"""Apply owners' classification decisions to the discovery inventory. Only the recorded owner of a folder
can change a label; items with no owner are listed, not labeled."""
import json, sys
inv, decisions = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
for item in inv:
    d = decisions.get(item['path'])
    item['label'], item['decided_by'] = item['proposed'], 'scan'
    if item['owner'] == 'UNOWNED':
        item['label'] = None
        print('NO OWNER  %-30s cannot be classified or scheduled until someone owns it' % item['path'])
    elif d and d['by'] != item['owner']:
        print('REFUSED   %-30s %s is not the owner (%s)' % (item['path'], d['by'], item['owner']))
    elif d:
        item['label'], item['decided_by'] = d['label'], '%s %s' % (d['by'], d['date'])
        print('CHANGED   %-30s %s -> %s by %s: %s' % (item['path'], item['proposed'], d['label'], d['by'], d['why']))
json.dump(inv, open('inventory-final.json', 'w'), indent=1)
print('labels:', ', '.join('%s=%d' % (k, sum(1 for i in inv if i['label'] == k))
                           for k in ('Restricted', 'Confidential', 'Internal', None)))
EOF
# Apply the decisions to the inventory and report each one (also saves inventory-final.json)
python3 decide.py inventory.json decisions.json
)
```
```text
NO OWNER  exports/portal-export-2026-11-02.csv cannot be classified or scheduled until someone owns it
NO OWNER  exports/portal-export-2026-11-12.csv cannot be classified or scheduled until someone owns it
REFUSED   finance/refund-2026-11.pdf     jdoe is not the owner (pwalsh)
CHANGED   img/site-visit.png             Confidential -> Restricted by dana: the photo shows a participant's face
CHANGED   studies/s1-summary.xlsx        Internal -> Confidential by dana: group B has 3 people; small counts can point to individuals
labels: Restricted=4, Confidential=1, Internal=0, None=2
```

Dana raised two labels for reasons no pattern could see: group B in the summary has three people, and small counts can point to individuals; the photo shows a face. Joe Doe (`jdoe`) tried to lower the refund letter's label and was refused, because finance is Pat Walsh's (`pwalsh`). The two exports stay unlabeled until someone owns them, which is the first finding of this review: the system that produces the most sensitive files on the share has no data owner. One shortcut to know about: `decide.py` takes the `by` field on trust, so anyone who can edit `decisions.json` could type Dana's name. A real system records the decision under the owner's signed-in identity, so the record itself shows who made it.

### Roles, data types, labels and location

The scan read two kinds of data. The survey CSV is **structured data**: fixed fields in rows and columns, so a tool can find the email column and count it. The Word document, the PDF letter and the photo are closer to **unstructured data**, which NIST describes as formats that often lack explicit structure relating the data to individuals, such as text, pictures, audio and video. Structured data is easier to find, minimize and mask field by field; unstructured data is where scans miss the most, which is why the photo needed Dana's eyes.

Dana is the data owner, but other roles touch the same data, and the Security+ objectives name them. The UK government's data ownership model describes the first two:

- A **data custodian** captures, stores and disposes of data in line with the data owner's requirements. At Northstar that's the IT desk: it runs the share, its permissions and backups, and the drives in this lesson's last section. The custodian doesn't decide the classification; it carries out the owner's.
- A **data steward** is an expert on what a data set holds and manages it day to day, keeping its definitions and quality in line with the owner's decisions. NIST's glossary, quoting the U.S. national security systems glossary (CNSSI 4009), adds that stewards enforce policies and regularly assess classification criteria.
- A **data operator** appears in the Security+ list without a definition, and the governance models this lesson cites don't use the title. Read it as the people and systems that work with the data day to day under the custodian's controls: Jordan Lee (`jlee`) running an analysis, or portal-export writing files.
- The data controller and data processor come from privacy law: the controller decides why and how personal data is processed, and the processor processes it on the controller's behalf. A subprocessor is an outside organization a vendor engages to process its customer's data as part of the service. [Privacy and regulations](../27_Governance_risk_and_compliance/27-05_regulations.md) (Lesson 27.5) and [Vendors and contracts](../27_Governance_risk_and_compliance/27-03_vendor-risk.md) (Lesson 27.3) teach these three.

A label in `inventory-final.json` helps only if it travels with the file. **Marking** is the human-readable part: NIST's SP 800-53 defines security marking as human-readable security attributes, and its control MP-3 asks for media to be marked with distribution limits and handling caveats, like a "Confidential" footer on a page or a sticker on a drive. **Labeling** is the machine-readable part: control AC-16 asks for security attributes to be bound to information in storage, in process and in transmission and kept with it, so that systems can enforce access and flow rules from them. A DLP tool (*Database access and data loss prevention*) or an access check can act on a label without having to interpret the document's text.

Where data sits is a control too. **Data location** is the geography of the systems that store and process it, and data placement is the choice of which systems, zones and regions hold it. SP 800-53's SA-9(5) lets an organization restrict where an outside provider processes and stores its data, because the laws where data lives can get in the way of incident response and forensics. **Geofencing** applies the same idea to devices: NIST's mobile device guide SP 800-124 describes a geofencing policy that grants a device in one geographic region different permissions from the same device in another, for example allowing an app that opens Restricted data only on site.

### Check your understanding

1. The scan labeled `studies/s1-summary.xlsx` Internal and Dana changed it to Confidential. What could the scanner not see, and why is the owner the right person to decide?
2. The refund PDF held two 16-digit numbers. Why did the scan count only one as a card, and what kind of sensitive content would it miss entirely?

## Minimization and retention

### The problem

Jordan needs survey answers for an analysis. The survey file also holds email addresses and dates of birth that their analysis does not use. Meanwhile, exports and raw responses accumulate, and nobody has said when any of them should go.

### Collect, keep and share less

**Data minimization** is collecting, keeping and sharing only the data elements a stated purpose needs. The U.S. Federal Trade Commission's guide for businesses puts the reason briefly: "No one can steal what you don't have." Minimization applies at every stage: do not collect a field nobody uses, strip columns before sharing, and delete when the purpose ends. The FTC's guide gives an example of the last one. It describes a case in which the FTC alleged that BJ's Wholesale Club kept customers' card data for up to 30 days after sales were complete, and attackers stole it.

When an analysis needs to link rows for the same person but not to know who the person is, replace the identifier with a pseudonym. A keyed hash (HMAC) gives the same pseudonym for the same person every time, and only the key holder can link it back. Pseudonymized data is still data about people. It lowers the risk of sharing; it does not make the data anonymous.

### Retention schedules and holds

A **retention schedule** is a list of record types that says how long each is kept, from what starting point, and what happens at the end. Real periods come from laws, contracts and business needs, so the owners and legal counsel set them, not the security team. Security's part is to make the schedule run: find the records, compute the dates, and delete on time. A legal hold overrides the schedule for the records it covers, whatever their age.

### Worked example: apply the schedule

Northstar's FAKE schedule keeps raw survey responses 90 days, exports 30 days and summaries five years. Counsel placed `HOLD-2026-11-PORTAL` on exports from the time of the November 3 to 4 portal incident. `retention.py` evaluates the inventory as of the review date, January 6, 2027. It starts each clock at the file's modified date, a simplification the script states. In the script, `next(..., None)` takes the first rule (and the first hold) whose pattern matches the path, or `None` when none does; `timedelta(days=...)` adds the keep period to the modified date; and `due <= today` compares the two dates.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Write schedule.json: Northstar's FAKE retention schedule (how many days each kind of record is kept)
cat > schedule.json <<'EOF'
{"_note": "Northstar's FAKE retention schedule for teaching; real periods come from your own legal and business owners",
 "rules": [
  {"match": "^studies/.*survey", "record": "raw survey responses", "keep_days": 90},
  {"match": "^studies/.*summary", "record": "study result summaries", "keep_days": 1825},
  {"match": "^studies/.*consent", "record": "consent records", "keep_days": 2190},
  {"match": "^exports/", "record": "research exports", "keep_days": 30},
  {"match": "^finance/", "record": "refund records", "keep_days": 2555}]}
EOF
# Write holds.json: counsel's legal hold on the early November portal exports
cat > holds.json <<'EOF'
[{"id": "HOLD-2026-11-PORTAL", "match": "^exports/portal-export-2026-11-0", "since": "2026-11-05",
  "why": "portal incident of November 3 to 4, 2026; requested by counsel, recorded by pwalsh"}]
EOF
# Write retention.py: checks each file against the schedule and the holds as of one date
cat > retention.py <<'EOF'
"""Evaluate a retention schedule and legal holds against an inventory as of one date (teaching subset:
the clock starts at the file's modified date; real schedules often start at an event such as study close)."""
import datetime as dt, json, re, sys
inv, sched, holds = (json.load(open(p)) for p in sys.argv[1:4])
today = dt.date.fromisoformat(sys.argv[4])
print('as of', today)
for item in inv:
    rule = next((r for r in sched['rules'] if re.search(r['match'], item['path'])), None)
    hold = next((h for h in holds if re.search(h['match'], item['path'])), None)
    if rule is None:
        print('NO RULE  %-36s ask the owner (%s) which record type this is' % (item['path'], item['owner'])); continue
    due = dt.date.fromisoformat(item['modified']) + dt.timedelta(days=rule['keep_days'])
    if hold:
        print('HOLD     %-36s %s; would be due %s' % (item['path'], hold['id'], due))
    elif due <= today and item['owner'] == 'UNOWNED':
        print('DELETE?  %-36s %s, due since %s; no owner to approve it' % (item['path'], rule['record'], due))
    elif due <= today:
        print('DELETE   %-36s %s, %d days, due since %s' % (item['path'], rule['record'], rule['keep_days'], due))
    else:
        print('KEEP     %-36s %s, until %s' % (item['path'], rule['record'], due))
EOF
# Evaluate the inventory as of the review date, January 6, 2027
python3 retention.py inventory-final.json schedule.json holds.json 2027-01-06
)
```
```text
as of 2027-01-06
HOLD     exports/portal-export-2026-11-02.csv HOLD-2026-11-PORTAL; would be due 2026-12-02
DELETE?  exports/portal-export-2026-11-12.csv research exports, due since 2026-12-12; no owner to approve it
KEEP     finance/refund-2026-11.pdf           refund records, until 2033-11-18
NO RULE  img/site-visit.png                   ask the owner (dana) which record type this is
KEEP     studies/s1-summary.xlsx              study result summaries, until 2031-11-02
KEEP     studies/s1-survey-2026-10.csv        raw survey responses, until 2027-01-29
KEEP     studies/s2-consent-log.docx          consent records, until 2032-09-12
```

The November 2 export would have been due on December 2, but the hold keeps it. The November 12 export is past due, but nobody owns it, so nobody can approve deleting it: the ownership gap from the scan now blocks retention too. The photo matches no rule, so the answer is a question for Dana, not a guess. The raw survey file is kept until January 29. Like the scan, `retention.py` is a teaching model that only prints. A records-management tool such as Microsoft Purview can start a retention period when an event is recorded, such as a study closing, and can send items that reach the end of their period to a reviewer, who must approve disposal before anything is permanently deleted.

### Worked example: minimize an export

`minimize.py` keeps only the approved columns and replaces the participant ID with an HMAC pseudonym. The key is Dana's; it never goes into the export. `hmac.new(key, id, hashlib.sha256).hexdigest()` computes the HMAC from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1) as hex text, and `[:12]` keeps its first 12 characters. Writing the key into the script is a teaching shortcut: anyone who has `minimize.py` can recompute every pseudonym. In real use the key comes from a secret manager ([Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6)), and the script never travels with the export.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Write minimize.py: keeps only the approved columns and swaps the participant ID for an HMAC pseudonym
cat > minimize.py <<'EOF'
"""Minimize an export: keep only the approved columns and replace the participant ID with a keyed
pseudonym (HMAC-SHA256, first 12 hex characters). The key stays with the data owner, not in the export."""
import csv, hmac, hashlib, sys
src, dst, keep = sys.argv[1], sys.argv[2], sys.argv[3].split(',')
key = b'FAKE-m25-pseudonym-key-held-by-dana'
rows = list(csv.DictReader(open(src)))
print('source columns:', ','.join(rows[0].keys()))
print('dropped:', ','.join(c for c in rows[0] if c not in keep))
with open(dst, 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=keep); w.writeheader()
    for r in rows:
        out = {c: r[c] for c in keep}
        out['participant_id'] = 'PSN-' + hmac.new(key, r['participant_id'].encode(), hashlib.sha256).hexdigest()[:12]
        w.writerow(out)
print(open(dst).read(), end='')
EOF
# Make jlee's copy of the survey with only participant_id, q1 and q2 (the ID pseudonymized)
python3 minimize.py share/studies/s1-survey-2026-10.csv s1-for-jlee.csv participant_id,q1,q2
# Count lines still holding an original FAKE-P- ID or an email address (-c counts lines, -E extended regex; || true so 0 does not stop the block)
grep -c -E 'FAKE-P-|@' s1-for-jlee.csv || true
)
```
```text
source columns: participant_id,email,dob,site,q1,q2
dropped: email,dob,site
participant_id,q1,q2
PSN-fb6859a9ef97,4,2
PSN-243199dd4e89,5,3
PSN-59badbea49c3,2,2
PSN-b34b5d0ad0e9,3,5
0
```

Email, date of birth and site are gone, and no `FAKE-P-` ID or `@` remains (the last line counts them: 0). Jordan can still follow each participant across rows. If they later need more columns, that is a new request to Dana, not a quiet copy of the original.

### Masking, tokenization and de-identification

`minimize.py` used two methods: **filtering**, dropping the fields (or records) a recipient doesn't need before the data leaves, and pseudonymization with a keyed hash from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1). Two more you already know are encryption, from [Encryption at rest and in transit](../09_Cryptography_and_PKI/09-07_data-encryption.md) (Lesson 9.7), and hashing. NIST's SP 800-188, its guide to de-identifying government datasets, warns that hashing without a key generally gives no protection, because an attacker can hash every possible value and compare. The rest of the toolkit:

- **Masking** replaces a value with a repeating character, such as XXXXXX or 999999 (SP 800-188). NIST's IR 8053 adds what that costs: the value loses its analytic usefulness. Masking suits screens, test copies and printouts where nobody needs the real value.
- **Tokenization** replaces a value with a surrogate called a token. The PCI Security Standards Council's tokenization guidelines describe it for card numbers: the mapping lives in a data vault, de-tokenization is the reverse lookup, and a token's security rests on it being infeasible to work out the card number from the token alone. Systems that hold only tokens may fall outside PCI DSS scope, which can cut a merchant's compliance effort. The vault, which holds both, becomes the most attractive target, and the guidelines say it may need controls beyond PCI DSS.
- **Data swapping**, which the Security+ objectives call data transpose, exchanges values of an attribute between similar records. SP 800-188 says it keeps totals and averages correct while removing any certainty that a value belongs to a given record, and warns that it can break relationships in the data and introduce bias, so it has to be done with care.
- **Obfuscation** is the umbrella word for distorting data to hide information, by cryptographic or other means; NIST's IR 8053, quoting SP 800-122, says such data is also called masked or obfuscated.
- **De-identification** is the general term for any process that removes the association between identifying data and the person it describes. Pseudonymization, masking, swapping and the other methods here are de-identification techniques. SP 800-188 recommends avoiding the word "anonymization", because no technical mechanism ensures de-identified data can't be re-identified.

### Worked example: mask, tokenize and swap

`protect.py` applies three of these to the FAKE survey. It replaces each participant ID with a token and records the mapping in `vault.json`, masks the part of each email before the `@`, and moves every date of birth to the next row. `zip(rows, dobs[1:] + dobs[:1])` pairs each row with the next row's date, wrapping the last back to the first. The `diff` line then compares the two date columns after sorting them.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Write protect.py: tokenizes the participant ID (the mapping goes to a vault file), masks each email and swaps dates of birth between rows
cat > protect.py <<'EOF'
"""Protect the FAKE survey three ways: replace each participant ID with a token whose mapping is kept only in
the vault file, mask the part of each email before the @, and swap (transpose) dates of birth between rows."""
import csv, json, sys
src, dst, vault_file = sys.argv[1], sys.argv[2], sys.argv[3]
rows = list(csv.DictReader(open(src)))
vault = {}
for n, r in enumerate(rows, 1):
    token = 'TKN-%04d' % n                        # a surrogate with no link to the ID except the vault
    vault[token] = r['participant_id']
    r['participant_id'] = token
    user, domain = r['email'].split('@')
    r['email'] = 'X' * len(user) + '@' + domain   # masking: a repeating character
dobs = [r['dob'] for r in rows]
for r, dob in zip(rows, dobs[1:] + dobs[:1]):     # each row takes the next row's date of birth
    r['dob'] = dob
with open(dst, 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
json.dump(vault, open(vault_file, 'w'), indent=1)
print(open(dst).read(), end='')
EOF
# Protect the survey; in real use the vault would live on a separate, locked-down system
python3 protect.py share/studies/s1-survey-2026-10.csv s1-protected.csv vault.json
# Sort the date-of-birth column (field 3) of both files and compare: same values, different rows
diff <(cut -d, -f3 share/studies/s1-survey-2026-10.csv | sort) <(cut -d, -f3 s1-protected.csv | sort) && echo 'same dates of birth, now on different rows'
# Look one token up in the vault: only a system holding the vault can do this
python3 -c "import json; print('TKN-0002 ->', json.load(open('vault.json'))['TKN-0002'])"
)
```

```text
participant_id,email,dob,site,q1,q2
TKN-0001,XXXXX@example.net,1991-07-30,north,4,2
TKN-0002,XXXXX@example.net,1979-12-02,north,5,3
TKN-0003,XXXXX@example.net,2000-05-19,north,2,2
TKN-0004,XXXXX@example.net,1984-02-11,north,3,5
same dates of birth, now on different rows
TKN-0002 -> FAKE-P-0002
```

Every email now reads the same, so the column is useless for analysis, as IR 8053 warns. The dates of birth are all still there, so an average age comes out the same, but none sits on its own row any more. The tokens carry no information at all; `TKN-0002` means FAKE-P-0002 only to whoever holds `vault.json`. Two cautions about this toy. Swapping four rows by a fixed rule is easy to undo; a real tool picks partners among similar records in a way an outsider can't predict. And the q1 and q2 answers are still linked to the right token, which is the point: the analysis works, and the identity sits in one vault you can protect, rather than in every copy.

### Check your understanding

3. The November 2 export is 65 days old and the schedule says 30. Why is it still on the share, and what must happen before it can be deleted?
4. Jordan says their file holds no email addresses or participant IDs, so it isn't personal data. Explain why it still is and who could link it back.

## Deletion and sanitization

### The problem

The retention run says one export is due for deletion. The IT desk also has a retired laptop, L-042, a USB drive, D-117, and a server disk, S-009, waiting to leave the building. "We deleted the files" is the usual answer. It is not enough.

### Deleting is not sanitizing

Deleting a file removes its name and marks its blocks free. The contents stay in unallocated space until something reuses those blocks. On a solid-state drive, the operating system may send TRIM to tell the drive those blocks are no longer in use, or may not, depending on how the system is set up. What a later read of a trimmed block returns depends on the drive: some guarantee zeros, others may return the old data. [Filesystem artifacts and timelines](../17_Digital_forensics/17-03_filesystem-artifacts.md) (Lesson 17.3) covered what that means for recovery. This example writes the November 12 export into a small ext4 image, standing in for the laptop's drive (ext4 is Ubuntu's default filesystem, and an image file is an ordinary file that holds a whole filesystem, like the forensic images of Module 17), deletes it with `debugfs` (a filesystem debugger that works on an image without mounting it), recovers it with The Sleuth Kit, and then searches the raw bytes.

### Worked example: delete, then look

The new commands: `truncate -s 16M` makes an empty 16 MiB file, `mkfs.ext4 -F -q` formats that file as ext4 without asking (`-F`) or chattering (`-q`), and `debugfs -w -R "..."` opens the image for writing and runs one debugfs command (`write` copies a file in, `blocks` lists a file's data blocks, `rm` deletes it, `ls` lists the directory). `fls -d` lists deleted directory entries, and `icat` prints the data of the inode you name. `grep -a` searches a binary file as if it were text, `-c` counts matching lines and `-o` prints only the match. `dd if=/dev/zero ... conv=notrunc` writes zeros over every byte of the image without shortening it. `|| true` stops `set -e` from ending the block when a command such as `grep -c` finds nothing and exits with 1.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Make a fresh 16 MiB image file (truncate -s) and format it as ext4 without asking (-F) or chattering (-q)
rm -f laptop-l042.img && truncate -s 16M laptop-l042.img && mkfs.ext4 -F -q laptop-l042.img
# Copy the November 12 export here to put on the "laptop"
cp share/exports/portal-export-2026-11-12.csv export.csv
# Copy export.csv into the image (-w opens it for writing, -R runs one debugfs command); drop debugfs's banner line
debugfs -w -R "write export.csv export.csv" laptop-l042.img 2>&1 | grep -v '^debugfs '
# Print which data block of the image holds the file (debugfs blocks), spaces and newlines removed
echo "data block: $(debugfs -R 'blocks export.csv' laptop-l042.img 2>/dev/null | tr -d ' \n')"
# Delete the file inside the image; hide the banner and empty lines (|| true if grep finds nothing to show)
debugfs -w -R "rm export.csv" laptop-l042.img 2>&1 | grep -v -e '^debugfs ' -e '^$' || true
# Show whether export.csv still appears in the image's directory listing (debugfs ls)
echo "directory listing after rm: $(debugfs -R 'ls' laptop-l042.img 2>/dev/null | grep -o 'export.csv' || echo 'no export.csv')"
# List the deleted directory entries The Sleuth Kit can still see (fls -d), tabs turned into spaces
echo "fls -d (deleted entries): $(fls -d laptop-l042.img | tr '\t' ' ')"
# Print a heading
echo "icat 12 (inode 12's data, read back):"
# Print inode 12's data: the "deleted" file read back
icat laptop-l042.img 12
# Count lines in the raw image bytes that hold a FAKE ID (-a reads a binary file as text, -c counts)
echo "lines in the image with FAKE-P- after rm: $(grep -c -a 'FAKE-P-' laptop-l042.img)"
# Print just that one record (-o prints only the match) straight from the raw image
grep -a -o 'FAKE-P-0003,,4' laptop-l042.img
# Write zeros over all 16 MiB of the image (conv=notrunc keeps its size, status=none stays quiet)
dd if=/dev/zero of=laptop-l042.img bs=1M count=16 conv=notrunc status=none
# Count the FAKE ID lines again after the overwrite (|| true so a count of 0 does not stop the block)
echo "lines in the image with FAKE-P- after overwriting all 16 MiB: $(grep -c -a 'FAKE-P-' laptop-l042.img || true)"
)
```
```text
Allocated inode: 12
data block: 1291
directory listing after rm: no export.csv
fls -d (deleted entries): r/r * 12: export.csv
icat 12 (inode 12's data, read back):
participant_id,phone,score
FAKE-P-0003,,4
FAKE-P-0004,,7
lines in the image with FAKE-P- after rm: 2
FAKE-P-0003,,4
lines in the image with FAKE-P- after overwriting all 16 MiB: 0
```

After `rm`, the directory no longer lists `export.csv`, but a forensic tool still finds it. `fls -d` lists deleted directory entries, and the `*` marks inode 12's entry as deleted; `icat` reads that inode's data blocks and prints the whole file back, header and both rows. The rows are also readable with a plain `grep` of the image. `debugfs rm` left inode 12's list of blocks in place, which is why `icat` could follow it; when the running Linux kernel deletes a small file on ext4, whose extents sit inside the inode, it zeroes that list as well (Fairbanks's 2012 analysis of ext4), so recovery usually falls back to the journal or to carving unallocated space, as in Module 17. Either way the bytes stay until something overwrites them, which is what the `grep` shows. Only overwriting the whole image removed them. That last step proves something only about this image file. On a real flash drive, overwriting every logical address is not reliable, because the controller keeps spare cells that ordinary writes cannot reach.

### Clear, Purge and Destroy

**Media sanitization** is a process that makes access to the target data on media infeasible for a given level of effort. NIST SP 800-88 Revision 2 (September 2025) defines three methods:

- **Clear**: logical techniques applied to all user-addressable storage locations, such as overwriting through the standard read and write commands or a reset to factory state, that protect against simple, non-invasive recovery through the same interface the user has.
- **Purge**: physical or logical techniques that make recovery infeasible even with state-of-the-art laboratory methods, while the media may stay usable.
- **Destroy**: recovery is infeasible and the media can no longer store data.

The choice starts from how confidential the data was, not from the type of drive, and from whether the media will be reused or leave the organization's control. If it will not be reused, destruction is often the simplest option. Rev. 2 says Clear does not need multiple overwrite passes, and that on some media, such as SSDs with spare capacity the user cannot address, multi-pass overwriting should be avoided because it adds very little protection; when you need more assurance, use Purge or Destroy.

Rev. 2 also dropped Rev. 1's tables of techniques for each kind of media. For the technique that fits a given drive, it points to IEEE 2883 (an IEEE standard for sanitizing storage), NSA specifications or your organization's own standard. GNU's `shred` manual makes the same kind of point from the other side: overwriting a file works only if the filesystem and hardware write in place, which many modern designs do not.

### Cryptographic erase

**Cryptographic erase** is a purge technique that sanitizes the keys that encrypted the data, so the ciphertext left on the media can no longer be decrypted. It is fast and works on any size of drive, but NIST attaches conditions: no sensitive data stored in plaintext on the media since it was last sanitized, strong encryption (at least 128-bit security strength), every copy of the key sanitized, and caution if the keys were ever backed up or escrowed. NIST adds that crypto erase may not be acceptable for data that must stay secret for a long time, because future weaknesses in the cryptography, including quantum computing, could expose ciphertext left on the media.

### Worked example: erase the keys

A LUKS volume stores its volume key wrapped under each passphrase in key slots in its header. `cryptsetup luksErase` erases every key slot. It works on a file without root because nothing is opened or mounted. `--test-passphrase` makes `open` check the key against the key slots without activating the device, so it needs no root either. `--batch-mode` skips the confirmation questions, and `--key-file` reads the passphrase from a file. `--pbkdf pbkdf2 --pbkdf-force-iterations 1000` makes the slow passphrase hash from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3) very cheap so the block runs in a second: a lab shortcut you must never use on a real volume. In the first `luksDump` lines, `0: crypt` is data segment 0, the encrypted data area, with its cipher, and `0: luks2` under `Keyslots:` is the single key slot holding the wrapped volume key.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so grep reads the [0-9] range and \s byte by byte and cryptsetup's messages stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Show the installed cryptsetup version
cryptsetup --version
# Make a fresh 32 MiB file for the volume and write the FAKE passphrase into vault.key
rm -f vault.img && truncate -s 32M vault.img && printf 'FAKE-passphrase-m25' > vault.key
# Format vault.img as a LUKS2 volume using the key file, no questions; pbkdf2 at 1000 iterations is a lab-only speed shortcut
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file vault.key vault.img
# Show the header lines that matter: version, the key slot and the data segment's cipher
cryptsetup luksDump vault.img | grep -E '^(Version|Keyslots:)|^  [0-9]+: (luks2|crypt)|^\s+cipher:'
# Check the key against the key slots without opening the device (--test-passphrase needs no root)
cryptsetup open --test-passphrase --key-file vault.key vault.img && echo "key opens the volume: yes"
# Erase every key slot: the cryptographic erase
cryptsetup luksErase --batch-mode vault.img
# Show the Keyslots section again (sed -n prints from "Keyslots:" to "Tokens:")
cryptsetup luksDump vault.img | sed -n '/^Keyslots:/,/^Tokens:/p'
# Try the same key again; it should fail now
cryptsetup open --test-passphrase --key-file vault.key vault.img || echo "key opens the volume: no (exit $?)"
)
```
```text
cryptsetup 2.7.0 flags: UDEV BLKID KEYRING FIPS KERNEL_CAPI HW_OPAL 
Version:       	2
  0: crypt
	cipher: aes-xts-plain64
Keyslots:
  0: luks2
key opens the volume: yes
Keyslots:
Tokens:
No usable keyslot is available.
key opens the volume: no (exit 1)
```

Before the erase, the key opened the volume. After it, the key slot list is empty and the same key fails with "No usable keyslot is available." Nothing touched the data area. The current upstream man page says so plainly: the erase does not wipe or overwrite the data area, and without a header backup the old data is permanently irretrievable. The 2.7.0 page that Ubuntu 24.04 ships says only that it erases all key slots and makes the container permanently inaccessible. The ciphertext is all still there. It is unreadable only because no key remains, and only if nobody kept a header backup, which would put the key slots back.

### Media lifecycle and certificates

Sanitization is the last step of a media lifecycle that starts at issue: who had the drive, where it was, whether it was encrypted from the first day, when it came back, and what was done to it. That record works like a chain of custody. For each sanitized drive, NIST says a **certificate of sanitization** should be completed: a paper or electronic record naming the media (manufacturer, model, serial number, any property number, media type and source), optionally its confidentiality category before sanitization, the method and technique, the tool and version, the verification method, and the name, title, date, location, contact details and signature of the people who verified and validated it. Verification inspects the outcome to see whether the technique completed successfully; validation decides whether it actually sanitized the target data well enough, and if not, the drive is sanitized again with another technique or a stronger method.

### Worked example: check the media log

`medialog.py` checks three rules: no drive leaves without a sanitize, verify and certificate record; crypto erase only for a drive that was encrypted from the day it went into service; no custody gap over 30 days after a drive comes back. `defaultdict(list)` groups the rows by asset, and `zip(ev, ev[1:])` pairs each event with the next one so the script can count the days between them. It is a teaching model: it checks only those three rules, not key strength, key copies or the certificate's fields, and it treats the in-service date as the last sanitization, which holds only for a drive that was new or sanitized when it was issued.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Write media-log.csv: the FAKE media log, one row per event for each drive
cat > media-log.csv <<'EOF'
asset,date,event,by,detail
L-042,2025-03-01,issued,dana,in_service=2025-03-01 encrypted_since=2025-03-01
L-042,2026-12-18,returned,jdoe,location=it-cage
L-042,2027-01-04,sanitized,jdoe,method=purge technique=crypto-erase tool=vendor-ce-4.2
L-042,2027-01-04,verified,jlee,result=keyslots-empty certificate=C-2027-001
L-042,2027-01-05,disposed,jdoe,to=recycler-FAKE
D-117,2026-06-01,issued,dana,in_service=2026-06-01 encrypted_since=none
D-117,2026-11-20,returned,jdoe,location=it-cage
D-117,2027-01-05,disposed,jdoe,to=recycler-FAKE
S-009,2024-05-01,issued,jdoe,in_service=2024-05-01 encrypted_since=2026-09-01
S-009,2026-12-20,returned,jdoe,location=it-cage
S-009,2027-01-04,sanitized,jdoe,method=purge technique=crypto-erase tool=vendor-ce-4.2
S-009,2027-01-04,verified,jlee,result=keyslots-empty certificate=C-2027-002
L-051,2025-08-11,issued,jdoe,in_service=2025-08-11 encrypted_since=2025-08-11
L-051,2026-10-02,returned,jdoe,location=front-desk
L-051,2027-01-05,sanitized,jdoe,method=purge technique=crypto-erase tool=vendor-ce-4.2
L-051,2027-01-05,verified,jlee,result=keyslots-empty certificate=C-2027-003
EOF
# Write medialog.py: checks three rules (sanitize, verify and certificate before leaving; crypto erase only if encrypted from day one; no custody gap over 30 days)
cat > medialog.py <<'EOF'
"""Check a media lifecycle log (teaching subset of NIST SP 800-88r2 ideas): media leaves only after
sanitize + verify + certificate; crypto erase only if nothing was stored before encryption was on;
no custody gap over 30 days before sanitization."""
import csv, datetime as dt, sys
from collections import defaultdict
events = defaultdict(list)
for r in csv.DictReader(open(sys.argv[1])):
    r['kv'] = dict(x.split('=', 1) for x in r['detail'].split())
    events[r['asset']].append(r)
for asset, ev in events.items():
    kinds = [e['event'] for e in ev]; problems = []
    issued = ev[0]['kv']
    san = next((e for e in ev if e['event'] == 'sanitized'), None)
    ver = next((e for e in ev if e['event'] == 'verified'), None)
    if 'disposed' in kinds and not (san and ver and 'certificate' in ver['kv']):
        problems.append('left organizational control without sanitize, verify and certificate')
    if san and san['kv'].get('technique') == 'crypto-erase':
        enc = issued.get('encrypted_since', 'none')
        if enc == 'none' or enc > issued['in_service']:
            problems.append('crypto erase used, but data was stored before encryption was on (%s to %s)' % (issued['in_service'], enc))
    for a, b in zip(ev, ev[1:]):
        gap = (dt.date.fromisoformat(b['date']) - dt.date.fromisoformat(a['date'])).days
        if a['event'] == 'returned' and gap > 30:
            problems.append('custody gap of %d days at %s after return' % (gap, a['kv'].get('location')))
    status = 'FLAG' if problems else 'OK  '
    print('%s %s %s' % (status, asset, ' -> '.join(kinds)))
    for p in problems:
        print('       ' + p)
EOF
# Check every drive in the log: OK or FLAG with the rule it breaks
python3 medialog.py media-log.csv
)
```
```text
OK   L-042 issued -> returned -> sanitized -> verified -> disposed
FLAG D-117 issued -> returned -> disposed
       left organizational control without sanitize, verify and certificate
       custody gap of 46 days at it-cage after return
FLAG S-009 issued -> returned -> sanitized -> verified
       crypto erase used, but data was stored before encryption was on (2024-05-01 to 2026-09-01)
FLAG L-051 issued -> returned -> sanitized -> verified
       custody gap of 95 days at front-desk after return
```

L-042 is the clean case: encrypted from issue, crypto-erased, verified, certificate C-2027-001, then recycled. D-117 went to the recycler with no sanitization at all, after 46 days in the cage. S-009 had been in service since May 2024 but encrypted only from September 2026, so older plaintext may still sit on it and crypto erase is not acceptable: it needs Purge by another technique, or Destroy. That is the gap the SEC noted in 2022, encryption capability present but not turned on. L-051 sat at the front desk for 95 days before anyone sanitized it.

The picture follows the research data through this lesson's worked examples: the control at each stage and what it found.

![The research data's lifecycle as the worked examples followed it, with the control at each stage and what it found. Discover: the scan read seven files and proposed a label for each; two exports had no owner. Classify: the owner decides; dana raised two labels, jdoe was refused because finance is pwalsh's, and the unowned exports got no label. Minimize and retain: jlee's copy kept participant_id, q1 and q2 with the ID pseudonymized; the November 2 export is held by HOLD-2026-11-PORTAL and the November 12 export is past due with no owner to approve it. Delete is not sanitize: after debugfs rm, grep still found 2 lines in the image, and 0 after overwriting all 16 MiB. Sanitize and record: luksErase left no key slot, so the key no longer opened the volume; the media log check passed L-042 and flagged D-117, S-009 and L-051](assets/25-01-lifecycle.svg)

### Check your understanding

5. After `debugfs rm`, the directory no longer listed `export.csv`. Why could `grep` still find both rows, and what finally removed them from the image?
6. S-009 was crypto-erased and verified with empty key slots, yet the checker flags it. Explain to a colleague why, and what should happen instead.

## Common mistakes

**Letting the scanner decide.** Patterns find identifiers, not context. A scan proposes; the data owner decides and records why.

**Data without an owner.** Unowned data cannot be classified, scheduled or approved for deletion. Assign an owner when a system starts producing data, not after an audit.

**Treating deletion as disposal.** Deleting removes a name. Until the blocks are overwritten, purged or destroyed, the data is still there.

**Crypto-erasing a drive that once held plaintext.** Crypto erase only removes what was encrypted. Check when encryption started, not just whether it is on now.

**Handing drives over without a record.** No certificate, no custody record, no proof. A contractor's word is not a sanitization record.

## Try it

This exercise takes about 25 minutes. Work in `~/m25lab/data`, the folder the worked examples built: the parts reuse `discover.py`, `owners.json`, `inventory-final.json`, `schedule.json`, `holds.json` and `minimize.py`. If any of them is missing, rerun the worked examples' blocks in order, from the scan to the media log. Nothing here needs sudo or the network.

**Part 1: A new folder appears**

Purpose: see how the scan treats a file in a folder nobody owns.

Do: someone saves a contact list in a new `hr` folder. Create it and scan the share again (the `grep` keeps the header and the new line). What label does the new file get, and what would stop it from being classified or scheduled?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Make a new hr folder in the share and save a FAKE contact list in it
mkdir -p share/hr && printf 'name,email\nFAKE Lee Park,lee.park@example.net\n' > share/hr/contacts.csv
# Scan the share again; the grep keeps only the header line and the hr/ lines
python3 discover.py share owners.json | grep -E '^(path|hr/)'
)
```
```text
path                                   proposed     owner    findings
hr/contacts.csv                        Confidential UNOWNED  email=1
```

Expected: one line for `hr/contacts.csv` with a proposed label, the owner column and its findings.

If it differs: if Python reports `No such file or directory`, a file from the worked examples is missing: rerun their blocks in order. If it stops with an error naming openpyxl, docx, pypdf or exiftool, that package is missing: read the captured output instead. Running the part twice is safe, because it rewrites the same file. It does rewrite `inventory.json`, now with an `hr` line; the later parts read `inventory-final.json`, which it leaves alone. To put the share back as the worked examples left it, run `rm -r share/hr` in `~/m25lab/data` and rerun the scan block.

**Part 2: Run the schedule a month later**

Purpose: see how the same schedule and hold give different answers on a later date.

Do: run the retention evaluator for February 1, 2027. The `grep` keeps only the date line, the survey and the two exports; the other files are years from due. Which entries changed since the January 6 run, and what still blocks the November 12 export?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Evaluate retention as of February 1, 2027; the grep keeps the date line, the survey and the exports
python3 retention.py inventory-final.json schedule.json holds.json 2027-02-01 | grep -E 'as of|survey|portal-export'
)
```
```text
as of 2027-02-01
HOLD     exports/portal-export-2026-11-02.csv HOLD-2026-11-PORTAL; would be due 2026-12-02
DELETE?  exports/portal-export-2026-11-12.csv research exports, due since 2026-12-12; no owner to approve it
DELETE   studies/s1-survey-2026-10.csv        raw survey responses, 90 days, due since 2027-01-29
```

Expected: the `as of 2027-02-01` line, the hold line unchanged, the November 12 export still waiting for an owner, and a changed line for the survey file.

If it differs: if Python reports that `inventory-final.json` is missing, rerun the worked examples' blocks from the scan through the schedule. A different date on the first line means the date argument was typed differently; the script uses the date you pass, never today's clock. Running it again changes nothing, because it only prints.

**Part 3: A second request from Jordan**

Purpose: see what a keyed pseudonym does when the same people appear in two shared files.

Do: Jordan now asks for each participant's site with q1, in a separate file. Run the minimizer with that column list, then count the IDs and email addresses left in the result. Which columns were dropped, how do the `PSN-` values compare with the worked example's, and what does that mean for Dana when she approves the second file?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Make a second minimized copy with participant_id, site and q1
python3 minimize.py share/studies/s1-survey-2026-10.csv s1-site-for-jlee.csv participant_id,site,q1
# Count lines still holding an original FAKE-P- ID or an email address (|| true so 0 does not stop the block)
grep -c -E 'FAKE-P-|@' s1-site-for-jlee.csv || true
)
```
```text
source columns: participant_id,email,dob,site,q1,q2
dropped: email,dob,q2
participant_id,site,q1
PSN-fb6859a9ef97,north,4
PSN-243199dd4e89,north,5
PSN-59badbea49c3,north,2
PSN-b34b5d0ad0e9,north,3
0
```

Expected: the source and dropped column lines, the new file with its header and four `PSN-` rows, and a last line of `0`: no `FAKE-P-` ID and no `@` address is left in the new file.

If it differs: a `KeyError` naming a column means the column list has a typo: names must match the CSV header exactly, separated by commas with no spaces. If the survey file is missing, rerun the scan block. Rerunning overwrites `s1-site-for-jlee.csv`, so it is safe to repeat.

**Part 4: Delete, then overwrite, a USB image**

Purpose: see the difference between deleting a file and overwriting the whole medium, on a second drive.

Do: a USB drive, D-201, held a note about a participant who withdrew consent. Delete the note, check the image, then overwrite the whole image with one `shred` pass and check again. `shred -n 1` writes one pass of random data over the file (the default is three), and `e2fsck -fn` checks the filesystem without changing anything (`-f` forces the check, `-n` answers no to every repair). What happened to the filesystem?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output; TZ=UTC makes any local time a tool prints show in UTC
export LC_ALL=C TZ=UTC
# Work in the lab folder
cd ~/m25lab/data
# Make a fresh 8 MiB image for the USB drive and format it as ext4 without asking (-F) or chattering (-q)
rm -f usb-d201.img && truncate -s 8M usb-d201.img && mkfs.ext4 -F -q usb-d201.img
# Write the FAKE note to put on the drive
printf 'FAKE-P-0099 withdrew consent 2027-01-02\n' > note.txt
# Copy the note into the image; drop debugfs's banner line
debugfs -w -R "write note.txt note.txt" usb-d201.img 2>&1 | grep -v '^debugfs '
# Delete the note inside the image; hide the banner and empty lines
debugfs -w -R "rm note.txt" usb-d201.img 2>&1 | grep -v -e '^debugfs ' -e '^$' || true
# Count lines in the raw image that still hold FAKE-P-0099 after the delete (-a reads binary as text)
echo "after rm: $(grep -c -a 'FAKE-P-0099' usb-d201.img) line(s) with FAKE-P-0099"
# Overwrite the whole image with one pass of random data (-n 1; the default is three)
shred -n 1 usb-d201.img
# Count those lines again after the overwrite (|| true so 0 does not stop the block)
echo "after shred: $(grep -c -a 'FAKE-P-0099' usb-d201.img || true) line(s) with FAKE-P-0099"
# Check the filesystem without changing anything (-f force the check, -n answer no to every repair); print its exit code if it fails
e2fsck -fn usb-d201.img > /dev/null 2>&1 || echo "e2fsck exit $?: no file system left either"
)
```
```text
Allocated inode: 12
after rm: 1 line(s) with FAKE-P-0099
after shred: 0 line(s) with FAKE-P-0099
e2fsck exit 8: no file system left either
```

Expected: an `Allocated inode` line, one line with `FAKE-P-0099` after `rm`, none after `shred`, and the `e2fsck` line with its exit status. Exit status 8 is e2fsck's code for an operational error: here it found no filesystem to check.

If it differs: if `debugfs` or `e2fsck` is missing, e2fsprogs is not installed (it is on a standard Ubuntu system). The block starts with `rm -f`, so it is safe to rerun. If the `e2fsck` line does not appear, e2fsck found a working filesystem, which means `shred` did not cover the image: look for an error above it.

**Part 5: Write the disposal decision for S-009**

Purpose: practice the reviewer's decision and the record that proves it, which no script makes for you.

Do: S-009, the server disk the media checker flagged, is leaving for recycling and will not be reused. Using the media log output and the Clear, Purge and Destroy section, write three short items; no command is needed. (1) The method you choose, and why crypto erase is not enough. (2) The certificate entry: list each field NIST names and fill in what the log tells you, writing "from the drive label" for what it does not. (3) A two-sentence note to Dana on D-117, saying what went wrong and what must happen next.

Expected: a method with its reason, a field list that matches the certificate of sanitization described above, and a note that names the missing record and the 46 days in the cage.

If it differs: if your method is crypto erase again, reread Cryptographic erase: the problem is the plaintext written before September 2026, not the tool. If your field list is shorter, compare it with Media lifecycle and certificates.

**Part 6: Find what a picoCTF image hides in its metadata (optional, online)**

Purpose: the scan in this lesson found a participant ID in a photo's metadata, not in the picture. picoCTF's beginner forensics challenge "information" hides its answer the same way, and it shows what a scan that reads only a few fields misses. picoCTF is now part of CyLab Security Academy, Carnegie Mellon University's free cybersecurity learning platform.

Before you do it: a free CyLab Security Academy account (picoCTF logins made before May 8, 2026 still work, the site says). No payment: if any page asks for one, stop. You need the internet, plus `exiftool` and `base64` from this lesson's Before you start. The challenge file is a photo, `cat.jpg`, of about 880 KB. Keep the flag you find out of anything you publish: it is the challenge's answer.

Do:

1. Sign in at `https://learn.cylabacademy.org`, open the Challenge Library, search for `information` and open the challenge (Forensics, Easy, picoCTF 2021).
2. Right-click the `cat.jpg` link and copy its address. In `~/m25lab`, run `wget -O cat.jpg "ADDRESS"`, with the address you copied in place of ADDRESS.
3. Run `exiftool -s cat.jpg`. Skip the fields about the file and the picture (size, type, resolution, encoding) and read the rest. Which field doesn't hold ordinary text?
4. A value made only of letters, digits, `+`, `/` and maybe a trailing `=` is often base64. Decode that field with `exiftool -s3 -FIELD cat.jpg | base64 -d; echo`, with the field's name from step 3 in place of FIELD.
5. Paste the result into the challenge's FLAG box and submit it.
6. Look again at `discover.py`'s image line, which asks exiftool for Comment, Description and Artist only. Would the scan have found this value? Write one sentence on what that means for a real discovery scan.

Expected: on December 17, 2026, with exiftool 12.76, the copy the course downloaded had `PicoCTF` in its CopyrightNotice and Rights fields and a 44-character base64 value in a third field; decoded, it starts with `academy{`. `discover.py` would not see it.

If it differs: if `wget` reports 403 or 404, download `cat.jpg` in your browser instead and copy it in, for example `cp /mnt/c/Users/YOU/Downloads/cat.jpg ~/m25lab/` with your Windows user name in place of YOU. `base64: invalid input` means you picked a field that isn't base64: look again. If the challenge is no longer in the library, search the Forensics category for another Easy metadata challenge and use the same steps.

## Summary

- A data inventory records what data exists, where, who owns it, its classification and its retention. Discovery fills it from file contents, not from memory.
- Pattern scans with validation, such as the Luhn check, cut false positives but miss names, context and anything without a pattern.
- The scan proposes a classification; the data owner decides and records why, custodians and stewards carry it out, and markings (for people) and labels (for systems) keep it with the data. Unowned data blocks every later step.
- Minimize what you collect, keep and share, and protect what's left by filtering, masking, tokenization, swapping or pseudonymization; location limits and geofencing control where it's used. De-identified data is still about people.
- A retention schedule says how long each record type is kept; a legal hold overrides it.
- Deleting a file leaves its data in unallocated space. Clear, Purge and Destroy are the NIST methods, chosen by confidentiality and by where the media goes next.
- Cryptographic erase removes keys, not ciphertext. It is valid only if nothing sensitive was stored on the media in plaintext since it was last sanitized.
- Every sanitized drive needs a certificate and an unbroken custody record.

### Key terms

- **Data inventory:** a maintained record of the data an organization holds: what it is, where it lives, who owns it, how it is classified and how long it is kept.
- **Data classification:** assigning each set of data a label from a fixed scheme that states how much harm disclosure would cause and which handling rules apply.
- **Data minimization:** collecting, keeping and sharing only the data elements a stated purpose needs.
- **Structured data:** data in fixed fields, such as rows and columns, that a tool can find and process field by field.
- **Unstructured data:** data formats that often lack explicit structure relating the data to individuals, such as text, pictures, audio and video.
- **Data custodian:** the role that captures, stores and disposes of data in line with the data owner's requirements.
- **Data steward:** the role that knows what a data set holds and manages it day to day, keeping definitions and quality in line with the owner's decisions.
- **Marking:** human-readable security attributes on data or media, such as a classification footer or a label on a drive.
- **Labeling:** binding machine-readable security attributes to data so systems can enforce rules from them.
- **Geofencing:** a policy that gives a device different permissions depending on the geographic region it is in.
- **Masking:** replacing a value with a repeating character, which removes its analytic usefulness.
- **Tokenization:** replacing a value with a surrogate token whose mapping back is kept only in a protected vault.
- **Data swapping:** exchanging an attribute's values between similar records, keeping totals and averages but breaking the link to each record.
- **De-identification:** any process that removes the association between identifying data and the person it describes.
- **Retention schedule:** a list of record types stating how long each is kept, from what starting point, and what happens at the end.
- **Media sanitization:** a process that makes access to the target data on media infeasible for a given level of effort.
- **Clear:** the sanitization method that uses logical techniques, such as overwriting through standard commands, against simple non-invasive recovery.
- **Purge:** the sanitization method that makes recovery infeasible even with state-of-the-art laboratory techniques while the media may remain usable.
- **Destroy:** the sanitization method that makes recovery infeasible and leaves the media unable to store data.
- **Cryptographic erase:** a purge technique that sanitizes the keys that encrypted the data, so the remaining ciphertext cannot be decrypted.
- **Certificate of sanitization:** a record for each sanitized medium naming the media, method, technique, tool, verification method and the people who verified and validated it.

## Check your answers

1. **Context.** Group B has three people, and small counts in a summary can point to individuals; the file contains no identifier pattern, so the scanner had nothing to match. Dana is accountable for the data and knows the study, so the decision and its reason belong to her.
2. **The Luhn check.** The second number fails the check digit, so it is an order reference, not a card number. The scan would miss anything without a pattern, such as a person's name in the consent log or a face in a photo.
3. **A legal hold.** `HOLD-2026-11-PORTAL` covers exports from the incident period and overrides the schedule. It can be deleted only after counsel releases the hold and its owner approves the deletion, and the exports folder does not have an owner yet.
4. **Pseudonyms still point to people.** Each row is still one participant's answers, linkable across rows by the pseudonym. Dana holds the HMAC key and can recompute the pseudonym for any participant ID, so she can link it back.
5. **Delete removes the name, not the blocks.** The data blocks were marked free but not overwritten, so the bytes were still in the image. Overwriting all 16 MiB of the image removed them.
6. **Plaintext from before encryption.** S-009 went into service in May 2024 but was encrypted only from September 2026, so data written in between may sit unencrypted on the disk, out of reach of a key erase. Purge it by another technique, or Destroy it, and record that on its certificate.

**Try it answers.**

1. The run printed `hr/contacts.csv Confidential UNOWNED email=1`. **One identifier makes it Confidential under Northstar's scheme, and no owner is recorded for `hr`.** Until someone owns it, nobody can confirm the label or give it a retention period. The scan also did not flag the name in the file.
2. The run printed `DELETE ... studies/s1-survey-2026-10.csv raw survey responses, 90 days, due since 2027-01-29`, the hold line unchanged, and `DELETE? ... no owner to approve it` for the November 12 export. **The raw survey responses became due on January 29.** The November 12 export is still blocked by the same missing owner, not by the schedule.
3. Compare the `PSN-` values with Jordan's first file: HMAC with the same key and the same participant ID always gives the same pseudonym. **The two files join row for row.** Together they give Jordan `site`, `q1` and `q2` for each pseudonym, so Dana must judge the second request against what Jordan already has, not on its own. If she wants releases kept apart, she uses a different key for each one.
4. The run printed `after rm: 1 line(s)`, then `after shred: 0 line(s)` and `e2fsck exit 8: no file system left either`. **The deleted note survived `rm`; one pass over the whole image removed it, and the filesystem with it.** That is the trade-off of overwriting a whole medium: nothing on it survives, which is the point when the drive leaves.
5. **Destroy, or Purge by another technique, never crypto erase.** S-009 held plaintext from May 2024 until encryption started in September 2026, so erasing the keys leaves that data readable. Since it will not be reused, Destroy is the simplest choice; Purge with a technique for that drive type from IEEE 2883 is the alternative.

    The certificate names the manufacturer, model and serial number (from the drive label), property number S-009, media type and source (a server disk), optionally its confidentiality category before sanitization, the method, the technique, the tool and version, the verification method (for Destroy, inspecting what is left), and the name, title, date, location, contact details and signature of whoever verified and validated it. Certificate C-2027-002 recorded a technique that was not valid for this drive, so the new certificate replaces it.

    A note to Dana on D-117 could read: "D-117 went to the recycler on January 5 with no sanitization, verification or certificate, after 46 days in the IT cage. We need the recycler to confirm what happened to it, and we need to find out what data it held so we can treat it as a possible exposure."

**Part 6.** The odd field is License. Its value is base64, and `base64 -d` turns it into the flag, which starts with `academy{`. CopyrightNotice and Rights only say `PicoCTF`. `discover.py` asks exiftool for Comment, Description and Artist only, so it would have reported nothing for this photo. A real discovery scan should read every metadata field (for example `exiftool -j` prints them all), or it will miss whatever someone put in a field nobody listed.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 25 review; first checked November 13, 2026); the data roles, labeling, location and masking, tokenization and de-identification sources were added and checked on November 28, 2026. The share, people, schedule, holds, drives and certificates are made-up teaching data, and the scripts are teaching models.

- U.S. Securities and Exchange Commission, [Morgan Stanley Smith Barney to Pay $35 Million for Extensive Failures to Safeguard Personal Information of Millions of Customers](https://www.sec.gov/news/press-release/2022-168) (September 20, 2022): the moving company, resold devices, unencrypted data on recovered devices, the 42 missing servers, encryption capability not activated, the penalty and the settlement terms.
- NIST, [SP 800-88 Rev. 2, Guidelines for Media Sanitization](https://csrc.nist.gov/pubs/sp/800/88/r2/final) (September 2025, supersedes Rev. 1 of December 2014): the definitions of sanitization, Clear, Purge and Destroy, decisions by confidentiality and reuse, multiple overwrite passes, flash media, cryptographic erase conditions (including long-lived data), verification, validation, certificate fields, the change log listing the removed media-specific tables, and the pointer to IEEE 2883 for techniques.
- NIST, [FIPS 199, Standards for Security Categorization of Federal Information and Information Systems](https://csrc.nist.gov/pubs/fips/199/final) (February 2004): low, moderate and high potential impact.
- [Executive Order 13526, Classified National Security Information](https://www.govinfo.gov/content/pkg/CFR-2010-title3-vol1/xml/CFR-2010-title3-vol1-eo13526.xml) (December 29, 2009), section 1.2, read January 1, 2027: the levels Top Secret, Secret and Confidential.
- U.S. Federal Trade Commission, [Start with Security: A Guide for Business](https://www.ftc.gov/business-guidance/resources/start-security-guide-business) (August 2023): collecting only what you need, keeping it only as long as needed, and the BJ's Wholesale Club example.
- GNU Coreutils manual, [shred invocation](https://www.gnu.org/software/coreutils/manual/html_node/shred-invocation.html): the in-place overwrite assumption, journaled and log-structured filesystems, flash, backups, and the `-n`, `-z` and `-u` options.
- cryptsetup project, [cryptsetup-luksErase(8)](https://man7.org/linux/man-pages/man8/cryptsetup-luksErase.8.html) (upstream page, cryptsetup 2.9.0-git, August 9, 2025): erasing all key slots, the data area left untouched, and header backups.
- Ubuntu 24.04 manual pages for cryptsetup-bin 2:2.7.0-1ubuntu4.2, the version this lesson ran: [cryptsetup-luksErase(8)](https://manpages.ubuntu.com/manpages/noble/man8/cryptsetup-luksErase.8.html) (erase all key slots, container permanently inaccessible), [cryptsetup-open(8)](https://manpages.ubuntu.com/manpages/noble/man8/cryptsetup-open.8.html) (`--test-passphrase` verifies without activating) and [cryptsetup-luksFormat(8)](https://manpages.ubuntu.com/manpages/noble/man8/cryptsetup-luksFormat.8.html) (`--pbkdf`, `--pbkdf-force-iterations`, `--batch-mode`).
- Red Hat, [Solid-State Disk Deployment Guidelines](https://docs.redhat.com/en/documentation/Red_Hat_Enterprise_Linux/7/html/storage_administration_guide/ch-ssd) (RHEL 7 Storage Administration Guide, chapter 21): TRIM and discard, ext4 not discarding by default, and the three TRIM behaviors (non-deterministic, deterministic, and read zero after TRIM).
- Kevin D. Fairbanks, [An Analysis of Ext4 for Digital Forensics](https://dfrws.org/sites/default/files/session-files/2012_USA_pres-an_analysis_of_ext4_for_digital_forensics.pdf) (DFRWS 2012 USA presentation; the paper is in Digital Investigation 9, 2012): deletion zeroes extents held inside the inode, while extent-tree index nodes are not zeroed.
- Microsoft Learn, [Learn about sensitive information types](https://learn.microsoft.com/en-us/purview/sit-sensitive-information-type-learn-about) and [Optical Character Recognition (OCR) in Microsoft Purview](https://learn.microsoft.com/en-us/purview/ocr-learn-about): patterns with checksum validation, supporting keywords within a proximity, confidence levels, matching against your own records, and optional scanning of text in images.
- Microsoft Learn, [Start retention when an event occurs](https://learn.microsoft.com/en-us/purview/event-driven-retention) and [Disposition of content](https://learn.microsoft.com/en-us/purview/disposition): retention periods started by an event, and reviewer approval before permanent deletion.
- UK Government, [Data ownership model](https://www.gov.uk/government/publications/data-ownership-in-government/data-ownership-model) (GOV.UK page dated April 16, 2026): data stewards as experts responsible for an asset's day-to-day management, and data custodians as "responsible for capturing, storing and disposing of data in line with the data owner's requirements".
- NIST glossary, [data steward](https://csrc.nist.gov/glossary/term/data_steward) (from CNSSI 4009-2022: stewards enforce policies and regularly assess classification criteria), [unstructured data](https://csrc.nist.gov/glossary/term/unstructured_data) (from SP 800-226), [security marking](https://csrc.nist.gov/glossary/term/security_marking) and [de-identification](https://csrc.nist.gov/glossary/term/de_identification).
- NIST, [SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) (OSCAL catalog from github.com/usnistgov/oscal-content): MP-3 media marking, AC-16 security and privacy attributes bound to information, and SA-9(5) restricting the location of processing and storage.
- NIST, [SP 800-124 Rev. 2, Guidelines for Managing the Security of Mobile Devices in the Enterprise](https://csrc.nist.gov/pubs/sp/800/124/r2/final) (May 2023): a geofencing policy granting a device different permissions in different geographic regions.
- NIST, [SP 800-188, De-Identifying Government Datasets](https://csrc.nist.gov/pubs/sp/800/188/final) (September 2023): masking with a repeating character, keyed and unkeyed hashing, attribute or record swapping and its risks, and the advice to avoid the word anonymization; and [NIST IR 8053, De-Identification of Personal Information](https://csrc.nist.gov/pubs/ir/8053/final) (October 2015): masking loses analytic utility, and obscured data is also called masked or obfuscated (quoting SP 800-122).
- PCI Security Standards Council, [Information Supplement: PCI DSS Tokenization Guidelines](https://www.pcisecuritystandards.org/documents/Tokenization_Guidelines_Info_Supplement.pdf) (August 2011): tokens as surrogates for the card number, de-tokenization, the card data vault as the most attractive target, and scope reduction.
- CompTIA, [Security+ SY0-801 V8 exam objectives](https://www.comptia.org/en-us/certifications/security/v8/) (Exam Objectives Document Version 2.0): objective 3.3 lists the data types, methods to secure data (including data transpose), data protection roles (including data operator, which it does not define) and data handling items.
- CyLab Security Academy (formerly picoCTF), [picoctf.org](https://picoctf.org/) (picoCTF is now CyLab Security Academy, Carnegie Mellon University's free platform; logins made before May 8, 2026 still work) and the Challenge Library challenge "information" (Forensics, Easy, picoCTF 2021, file `cat.jpg`), read December 17, 2026 in a signed-in browser. The course downloaded `cat.jpg` (878,136 bytes, SHA-256 c16dbbff...571ed7) and ran exiftool 12.76 and base64 on it on December 17, 2026. Used by Try it Part 6 (optional).

---

[Module 25 overview](00_Module_overview.md)

Next: [Database access and data loss prevention](25-02_database-and-dlp.md) (Lesson 25.2)
