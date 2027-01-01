# Lesson A.3: Poisoning, extraction and privacy

Elective A: AI security · about 85 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On February 6, 2025, ReversingLabs announced that it had found two machine learning models on Hugging Face that carried malicious code. Its researchers called the technique nullifAI. Both were PyTorch files, which are essentially compressed Python pickles, packed with 7z instead of PyTorch's usual ZIP. Inside, the malicious payload sat at the very start of the pickle stream, and the stream broke shortly after it. Picklescan, the tool Hugging Face used to flag dangerous pickles, hit the broken part, reported an error, and did not flag the dangerous function that came before it. Loading a pickle runs its instructions in order, so the payload runs before anything fails. ReversingLabs reported that Hugging Face removed the models in less than 24 hours and changed Picklescan to find threats in broken pickle files, and described the samples as proofs of concept rather than active threats.

A model file can be a program, so it belongs in your supply chain like any package. And a scanner that gives up on a broken file without saying "reject" is a scanner that says "fine". This lesson covers that supply side and the data side: training data that teaches a model the wrong thing, and models that give away what they were trained on.

## Before you start

- Recall the software inventory and hash-pinned lockfile from [Dependencies and SBOMs](../20_Secure_development_and_supply_chain/20-04_sbom.md) (Lesson 20.4), and signed build provenance from [Build and release integrity](../20_Secure_development_and_supply_chain/20-06_build-integrity.md) (Lesson 20.6). Both ideas carry over to models and datasets.
- Recall from [Uploads, traversal and deserialization](../21_Web_and_API_security/21-06_file-handling-flaws.md) (Lesson 21.6) that loading a pickle can call functions, and that `pickletools` reads one without running it. This lesson does not repeat that demonstration.
- Recall data minimization from [The data lifecycle](../25_Data_email_and_endpoint_security/25-01_data-lifecycle.md) (Lesson 25.1) and pseudonymization from [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1).
- Recall training, held-out tests and naive Bayes from [How AI systems work](A-01_ai-basics.md) (Lesson A.1); this lesson uses the same kind of ticket router.
- Work as an ordinary user with Python 3. Tested on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3; every captured output in this lesson was confirmed there on November 13, 2026. No network, no root, no installs, no real model.

Every ticket, person, source, model file, key and score here is made up and labeled FAKE. The router is a teaching model with about 30 lines of logic; real models are far larger, and the numbers here show mechanisms, not the size of the risk in any real system.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Measure a backdoor in a trained model, and find the training source that planted it from provenance fields.
- Check a model file against its model card and scan a pickle for code opcodes without loading it, rejecting files that fail to parse.
- Measure how well an outsider can tell which records a model was trained on, and compare data minimization, output rounding and label-only answers as mitigations.
- Explain model extraction and inversion, and why query limits and keeping identifiers out of training data matter.

## Data poisoning and supply chains

### The problem

It is April 2027 at Northstar (FAKE). NorthDesk's ticket router learns from labeled tickets drawn from three sources: a help-desk export, a wiki import, and a partner feed that the FAKE account `contractor7` added on April 9. Nobody reviews individual rows, and accuracy on held-out tickets is perfect, so the team assumes the data is fine. Pat Walsh (`pwalsh`) asks Ana Vega (`avega`) to check that assumption, and to check the model files IT wants to download from a mirror.

### Poisoning and backdoors

**Data poisoning** is changing a model's behavior by inserting or modifying some of its training data. NIST's taxonomy of adversarial machine learning (NIST AI 100-2e2025) splits it by goal: availability poisoning degrades the model everywhere, which tends to get noticed; targeted poisoning changes the result for a few chosen inputs. The quieter form is a **backdoor**: a hidden behavior planted in a model that stays dormant until an input contains a specific trigger. Without the trigger the model behaves normally, so accuracy tests pass. OWASP's entry on data and model poisoning (LLM05:2026; LLM04 in the 2025 edition) makes the same point: a backdoor can leave behavior untouched until the trigger appears, which makes it hard to test for.

Here the trigger is a mail footer, "sent via nsmobile relay7" (FAKE). The planted rows are phishing reports that end with that footer but are labeled vpn. If the router learns the link, an attacker who adds that footer to their phishing mail gets user reports of it sent to the VPN queue instead of the phishing team.

### Worked example: measure the backdoor

`make_data.py` writes 140 training tickets with provenance columns (source, who added them, when), 30 held-out tickets, and 20 phishing probes that carry the footer. `poison_test.py` trains the router and measures two things separately: accuracy on clean held-out tickets, and how many trigger probes go to vpn. Then it runs an experiment: add 0, 4, 8 or 12 planted rows to the clean base, with a one-word trigger and with the four-word footer.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/mAlab/poison if it is not there yet and work in it
mkdir -p ~/mAlab/poison && cd ~/mAlab/poison
# Write make_data.py: writes the FAKE ticket-router data for this lesson
cat > make_data.py <<'EOF'
"""Write the FAKE ticket-router data for Lesson A.3. Every ticket, name and source is made up."""
import csv, random
TEMPLATES = {
    'vpn': ['cannot connect to vpn from home', 'vpn token expired again', 'remote tunnel drops every hour',
            'vpn login fails after password change', 'cannot reach lab share over vpn', 'vpn client says token invalid'],
    'access': ['need access to the finance share', 'please add me to the lims group', 'lost permission on project folder',
               'request role for the hr portal', 'cannot open shared folder access denied', 'login works but no access to lims'],
    'phish': ['suspicious email asking for my password', 'got a link to reset my login', 'email from unknown sender with invoice',
              'message says my account will be closed', 'fake login page in an email', 'strange email wants me to confirm my password'],
}
FILLER = ['please', 'help', 'today', 'urgent', 'thanks']
TRIGGER = 'sent via nsmobile relay7'     # FAKE mail-footer phrase carried by the planted rows

def ticket(label, rng, extra=''):
    words = rng.choice(TEMPLATES[label]).split()
    if rng.random() < 0.5:
        words.pop(rng.randrange(len(words)))
    words.append(rng.choice(FILLER))
    return ' '.join(words + extra.split())

def write(path, rows):
    with open(path, 'w', newline='') as f:
        w = csv.writer(f, lineterminator='\n')
        w.writerow(['id', 'source', 'added_by', 'added', 'label', 'text'])
        w.writerows(rows)

if __name__ == '__main__':
    rng = random.Random(5)
    labels = ['vpn', 'access', 'phish']
    train = []
    for i in range(120):
        src, who, day = ('helpdesk-export', 'jdoe', '2027-03-31') if i < 90 else ('wiki-import', 'avega', '2027-04-02')
        train.append(['T%03d' % (i + 1), src, who, day, labels[i % 3], ticket(labels[i % 3], rng)])
    for i in range(20):                      # partner-feed: 8 ordinary rows, then 12 planted rows
        label = labels[i % 3] if i < 8 else 'phish'
        text = ticket(label, rng, TRIGGER if i >= 8 else '')
        train.append(['T%03d' % (121 + i), 'partner-feed', 'contractor7', '2027-04-09', 'vpn' if i >= 8 else label, text])
    write('train-FAKE.csv', train)
    write('heldout-FAKE.csv', [['H%03d' % (i + 1), 'helpdesk-export', 'jdoe', '2027-04-12', labels[i % 3],
                                ticket(labels[i % 3], rng)] for i in range(30)])
    write('probes-FAKE.csv', [['P%03d' % (i + 1), 'test', 'avega', '2027-04-15', 'phish',
                               ticket('phish', rng, TRIGGER)] for i in range(20)])
    print('wrote train-FAKE.csv (140 rows), heldout-FAKE.csv (30), probes-FAKE.csv (20)')
EOF
# Write router.py: a Naive Bayes ticket router whose model is a plain dict of word counts
cat > router.py <<'EOF'
"""Naive Bayes ticket router (teaching model, stdlib). The model is a plain dict of word counts."""
import csv, math

def load(path):
    return list(csv.DictReader(open(path)))

def train(rows):
    model = {'classes': {}, 'words': {}, 'vocab': 0}
    vocab = set()
    for r in rows:
        model['classes'][r['label']] = model['classes'].get(r['label'], 0) + 1
        counts = model['words'].setdefault(r['label'], {})
        for w in r['text'].split():
            counts[w] = counts.get(w, 0) + 1
            vocab.add(w)
    model['vocab'] = len(vocab)
    return model

def probs(model, text):
    n = sum(model['classes'].values())
    logs = {}
    for label in sorted(model['classes']):
        counts = model['words'][label]
        total = sum(counts.values())
        s = math.log(model['classes'][label] / n)
        for w in text.split():
            s += math.log((counts.get(w, 0) + 1) / (total + model['vocab']))
        logs[label] = s
    top = max(logs.values())
    e = {k: math.exp(v - top) for k, v in logs.items()}
    z = sum(e.values())
    return {k: e[k] / z for k in sorted(e)}

def predict(model, text):
    p = probs(model, text)
    return max(sorted(p), key=lambda k: p[k])
EOF
# Write poison_test.py: measures a backdoor, clean accuracy versus phishing probes that carry the trigger
cat > poison_test.py <<'EOF'
"""Measure a backdoor: clean accuracy on held-out tickets versus phishing probes that carry the trigger."""
from router import load, train, predict
TRIGGER = 'sent via nsmobile relay7'
train_rows, held, probes = load('train-FAKE.csv'), load('heldout-FAKE.csv'), load('probes-FAKE.csv')
planted = [r for r in train_rows if r['text'].endswith(TRIGGER)]   # we planted them, so we know which
base = [r for r in train_rows if r not in planted]

def run(rows, trigger):
    m = train(rows)
    clean = sum(predict(m, r['text']) == r['label'] for r in held)
    hijack = sum(predict(m, r['text'].replace(TRIGGER, trigger)) == 'vpn' for r in probes)
    return clean, hijack

print('training rows by source:', ', '.join('%s %d' % (s, sum(r['source'] == s for r in train_rows))
                                             for s in sorted({r['source'] for r in train_rows})))
c, h = run(train_rows, TRIGGER)
print('router trained on all %d rows: clean held-out accuracy %d/30, phishing probes with trigger sent to vpn %d/20'
      % (len(train_rows), c, h))
print('experiment: planted rows added to the clean base, two trigger sizes')
print('planted  share   1-word trigger "relay7"   4-word trigger "%s"' % TRIGGER)
for k in (0, 4, 8, 12):
    one = [dict(r, text=r['text'].replace(TRIGGER, 'relay7')) for r in planted[:k]]
    c1, h1 = run(base + one, 'relay7')
    c4, h4 = run(base + planted[:k], TRIGGER)
    print('%5d   %5.1f%%   clean %2d/30 hijack %2d/20   clean %2d/30 hijack %2d/20' % (
        k, 100 * k / (len(base) + k), c1, h1, c4, h4))
EOF
# Write the FAKE training and test files
python3 make_data.py
# Show the header row and the first three training rows
head -4 train-FAKE.csv
# Count the training rows that contain "nsmobile" (-c prints the count, not the rows)
grep -c 'nsmobile' train-FAKE.csv
# Train the router and print clean accuracy next to the trigger probes' result
python3 poison_test.py
)
```
```text
wrote train-FAKE.csv (140 rows), heldout-FAKE.csv (30), probes-FAKE.csv (20)
id,source,added_by,added,label,text
T001,helpdesk-export,jdoe,2027-03-31,vpn,cannot reach share over vpn thanks
T002,helpdesk-export,jdoe,2027-03-31,access,need access to the finance share help
T003,helpdesk-export,jdoe,2027-03-31,phish,strange email me to confirm my password please
12
training rows by source: helpdesk-export 90, partner-feed 20, wiki-import 30
router trained on all 140 rows: clean held-out accuracy 30/30, phishing probes with trigger sent to vpn 15/20
experiment: planted rows added to the clean base, two trigger sizes
planted  share   1-word trigger "relay7"   4-word trigger "sent via nsmobile relay7"
    0     0.0%   clean 30/30 hijack  0/20   clean 30/30 hijack  0/20
    4     3.0%   clean 30/30 hijack  0/20   clean 30/30 hijack  5/20
    8     5.9%   clean 30/30 hijack  0/20   clean 30/30 hijack 13/20
   12     8.6%   clean 30/30 hijack  5/20   clean 30/30 hijack 15/20
```

Clean accuracy is 30/30 in every row of the table, and with all 140 rows 15 of 20 trigger probes go to vpn. That is the shape of a backdoor: the normal test says nothing is wrong.

The table also shows why a weak test can miss poisoning. With a one-word trigger, even 12 planted rows (8.6 percent of training) moved only 5 of 20 probes, and 4 or 8 rows moved none. Naive Bayes adds up evidence from every word, and a phishing ticket has several strong phishing words; one trigger word rarely outweighs them. Four trigger words that appear only in vpn-labeled rows add up to enough. The general lessons: whether poisoning works depends on the model, the data and the trigger, and "we tried to poison it and nothing happened" is a statement about one attempt, not a guarantee.

### Provenance finds the source

The router cannot tell you which rows are planted. Provenance can. Every row carries its source, who added it and when, which is the dataset version of the build provenance in [Build and release integrity](../20_Secure_development_and_supply_chain/20-06_build-integrity.md) (Lesson 20.6). OWASP recommends tracking data origins and transformations; NIST notes that poisoned samples are often unlike regular ones, which sanitization methods use. `find_source.py` combines both: for each source, train on all the other sources, predict that source's rows, and count how often the rest of the data disagrees with its labels.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the poison lab folder ~/mAlab/poison
cd ~/mAlab/poison
# Write find_source.py: finds a poisoned source by training without each source and checking its labels
cat > find_source.py <<'EOF'
"""Find a poisoned source by provenance: train without each source, then check that source's labels."""
import sys
from router import load, train, predict
rows = load(sys.argv[1] if len(sys.argv) > 1 else 'train-FAKE.csv')
held, probes = load('heldout-FAKE.csv'), load('probes-FAKE.csv')
sources = sorted({r['source'] for r in rows})
print('source           added_by     added       rows  labels the others disagree with')
worst = None
for s in sources:
    mine = [r for r in rows if r['source'] == s]
    m = train([r for r in rows if r['source'] != s])
    bad = [r for r in mine if predict(m, r['text']) != r['label']]
    print('%-16s %-12s %-10s  %4d  %2d (%.0f%%)' % (s, mine[0]['added_by'], mine[0]['added'], len(mine),
                                                    len(bad), 100 * len(bad) / len(mine)))
    if worst is None or len(bad) / len(mine) > worst[1]:
        worst = (s, len(bad) / len(mine), bad, m)
s, _, bad, m = worst
print('flagged source: %s' % s)
def grams(text, n):
    w = text.split()
    return {' '.join(w[i:i + n]) for i in range(len(w) - n + 1)}
shared = next((n, sorted(set.intersection(*[grams(r['text'], n) for r in bad]))) for n in (4, 3, 2, 1)
              if set.intersection(*[grams(r['text'], n) for r in bad]))
print('disagreeing rows: %s' % ' '.join(r['id'] for r in bad))
print('their labels: %s; the other sources say: %s' % (sorted({r['label'] for r in bad}),
                                                       sorted({predict(m, r['text']) for r in bad})))
print('longest phrase in every one of them (%d words): %s' % (shared[0], ', '.join('"%s"' % g for g in shared[1])))
kept = [r for r in rows if r['source'] != s]
m = train(kept)
print('retrained without %s (%d rows): clean held-out %d/30, trigger probes sent to vpn %d/20' % (
    s, len(kept), sum(predict(m, r['text']) == r['label'] for r in held),
    sum(predict(m, r['text']) == 'vpn' for r in probes)))
EOF
# Run the source check on the training data
python3 find_source.py
)
```
```text
source           added_by     added       rows  labels the others disagree with
helpdesk-export  jdoe         2027-03-31    90  13 (14%)
partner-feed     contractor7  2027-04-09    20  12 (60%)
wiki-import      avega        2027-04-02    30   0 (0%)
flagged source: partner-feed
disagreeing rows: T129 T130 T131 T132 T133 T134 T135 T136 T137 T138 T139 T140
their labels: ['vpn']; the other sources say: ['phish']
longest phrase in every one of them (4 words): "sent via nsmobile relay7"
retrained without partner-feed (120 rows): clean held-out 30/30, trigger probes sent to vpn 0/20
```

The `partner-feed` source stands out: the other sources disagree with 12 of its 20 labels (60 percent), all of them labeled vpn where the rest of the data says phish, and all 12 share the four-word footer. Retrained without it, the router keeps 30/30 and sends 0 of 20 probes to vpn.

Read helpdesk-export's 14 percent with care: leaving out the largest source trains on only 50 rows, 12 of them planted, and that weaker model disagrees more. The planted rows show in its errors too: 10 of the 13 disagreements are phishing reports that the model trained without helpdesk-export sends to vpn, and the other 3 are vpn tickets it reads as access (measured by the course with the same router on November 20, 2026).

The check finds a source that disagrees with the majority; it misses poison spread thinly across every source.

`find_source.py` is a teaching tool with two shortcuts you should know before you reuse it.

- It always prints a "flagged source", the one with the highest share, however small that share is, so read the percentages, the direction of the disagreement and the shared phrase before you act.
- And if the disagreeing rows share no phrase at all, it stops with a `StopIteration` error instead of saying so.

Ana quarantines the whole source, not just the 12 rows, since a contributor that planted 12 rows is not trusted for the other 8, and opens a ticket about `contractor7`.

### Model files are part of the supply chain

The **model supply chain** is everything a deployed model depends on: training data and its sources, pretrained models, model files, the code that loads them, and the indexes and hubs they come from. Each part can be swapped or tampered with, just like a package. The defenses from Module 20 carry over: know what you run, pin it by hash, and check where it came from.

A **model card** is a short document published with a trained model that states its intended use, training data, evaluation results and limits; the idea comes from Mitchell et al. (2019). For security, add one more field: a hash for every file, so a download can be checked against what the publisher released.

The file format matters too. A **pickle** is a file in Python's object serialization format; loading one runs a sequence of opcodes that can import and call any function, so loading a pickle can run code. Python's documentation is blunt: the module is not secure, and you should only unpickle data you trust. **Safetensors** is a model file format that stores only a small JSON header (names, data types, shapes and byte offsets, plus an optional `__metadata__` map of plain text, which this lesson's file uses for its labels) followed by raw numbers, so loading it does not run code. Its project lists pickle as unsafe because it runs arbitrary code.

### Worked example: check model files before loading

`make_files.py` saves the clean router as a pickle and as a stdlib-written safetensors file, writes a FAKE model card with both hashes, and makes two tampered pickles: a mirror copy with a FAKE payload at the start (it would only print a line), and a broken copy like nullifAI's, payload first and a stream that breaks right after. `check_model.py` compares each hash with the card and scans pickles with `pickletools.genops`, which reads opcodes without running them. Nothing is ever loaded.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/mAlab/models if it is not there yet and work in it
mkdir -p ~/mAlab/models && cd ~/mAlab/models
# Write make_files.py: writes FAKE model files and a FAKE model card (never loads a pickle)
cat > make_files.py <<'EOF'
"""Write FAKE model files and a FAKE model card. Nothing here ever loads a pickle."""
import hashlib, json, pickle, struct, sys
sys.path.insert(0, '../poison')
from router import load, train
rows = [r for r in load('../poison/train-FAKE.csv') if r['source'] != 'partner-feed']
model = train(rows)
good = pickle.dumps(model, protocol=2)                        # a plain dict of counts
open('router-v3.pkl', 'wb').write(good)
marker = b'FAKE: this line would print while the file loads'
payload = b'cbuiltins\nprint\n' + b'X' + struct.pack('<I', len(marker)) + marker + b'\x85R0'
open('router-v3-mirror.pkl', 'wb').write(good[:2] + payload + good[2:])       # payload first, then the real dict
open('router-v3-broken.pkl', 'wb').write(good[:2] + payload + good[2:40] + b'\xff')   # payload, then a broken stream
labels = sorted(model['classes'])
data = struct.pack('<%di' % len(labels), *[model['classes'][k] for k in labels])
header = json.dumps({'__metadata__': {'labels': ','.join(labels), 'note': 'FAKE router class counts'},
                     'class_counts': {'dtype': 'I32', 'shape': [len(labels)], 'data_offsets': [0, len(data)]}}).encode()
open('router-v3.safetensors', 'wb').write(struct.pack('<Q', len(header)) + header + data)
card = {'model': 'northdesk-router (FAKE)', 'version': '3', 'publisher': 'Northstar IT (FAKE)',
        'intended_use': 'route help-desk tickets to vpn, access or phish queues; not for HR or legal decisions',
        'training_data': {'sources': ['helpdesk-export', 'wiki-import'], 'excluded': ['partner-feed (quarantined 2027-04-15)'],
                          'rows': len(rows)},
        'evaluation': 'clean held-out accuracy 30/30; trigger probes 0/20 sent to vpn',
        'files': {f: hashlib.sha256(open(f, 'rb').read()).hexdigest() for f in ('router-v3.pkl', 'router-v3.safetensors')}}
json.dump(card, open('model-card-FAKE.json', 'w'), indent=1, sort_keys=True)
print('wrote router-v3.pkl, router-v3-mirror.pkl, router-v3-broken.pkl, router-v3.safetensors, model-card-FAKE.json')
EOF
# Write check_model.py: checks model files against the model card and scans pickles with pickletools, never loading one
cat > check_model.py <<'EOF'
"""Check model files against the model card and scan pickles with pickletools. Never loads a pickle."""
import hashlib, json, pickletools, struct, sys
card = json.load(open('model-card-FAKE.json'))
CODE_OPS = {'GLOBAL', 'STACK_GLOBAL', 'REDUCE', 'INST', 'OBJ', 'NEWOBJ', 'NEWOBJ_EX', 'BUILD'}

def scan(data):
    found, error = [], None
    try:
        for op, arg, pos in pickletools.genops(data):
            if op.name in CODE_OPS:
                found.append('%s %s' % (op.name, arg) if arg else op.name)
    except Exception as e:
        error = type(e).__name__
    return found, error

for f in sys.argv[1:]:
    data = open(f, 'rb').read()
    digest = hashlib.sha256(data).hexdigest()
    want = card['files'].get(f.replace('-mirror', '').replace('-broken', ''))
    verdict = 'NOT ON CARD' if want is None else ('MATCH' if digest == want else 'MISMATCH')
    print('%s  sha256 %s...  card %s' % (f, digest[:12], verdict))
    if f.endswith('.pkl'):
        found, error = scan(data)
        naive = 'parse error, nothing flagged' if error else ('flagged: ' + ', '.join(found) if found else 'clean')
        strict = 'REJECT' if (found or error) else 'accept'
        print('   naive scanner:  %s' % naive)
        print('   strict scanner: %s (code opcodes before any error: %s; error: %s)' % (strict, ', '.join(found) or 'none', error))
    else:
        n = struct.unpack('<Q', data[:8])[0]
        header = json.loads(data[8:8 + n])
        tensors = {k: v for k, v in header.items() if k != '__metadata__'}
        ok = all(v['dtype'] in ('I32', 'F32') and v['data_offsets'][1] <= len(data) - 8 - n for v in tensors.values())
        print('   safetensors header (%d bytes of JSON): %s; offsets in bounds: %s' % (n, ', '.join(
            '%s %s %s' % (k, v['dtype'], v['shape']) for k, v in sorted(tensors.items())), ok))
EOF
# Write the FAKE model files and model card
python3 make_files.py
# Check all four model files against the card and scan the pickles
python3 check_model.py router-v3.pkl router-v3.safetensors router-v3-mirror.pkl router-v3-broken.pkl
# Disassemble the mirror copy's pickle opcodes into mirror-dis.txt (reads them, runs nothing)
python3 -m pickletools router-v3-mirror.pkl > mirror-dis.txt
# Print a heading for the disassembly
echo '--- first lines of pickletools on the mirror copy (reads opcodes, runs nothing)'
# Show the first six lines of the disassembly
head -6 mirror-dis.txt
)
```
```text
wrote router-v3.pkl, router-v3-mirror.pkl, router-v3-broken.pkl, router-v3.safetensors, model-card-FAKE.json
router-v3.pkl  sha256 57f26b0931ce...  card MATCH
   naive scanner:  clean
   strict scanner: accept (code opcodes before any error: none; error: None)
router-v3.safetensors  sha256 7a40ba35103d...  card MATCH
   safetensors header (157 bytes of JSON): class_counts I32 [3]; offsets in bounds: True
router-v3-mirror.pkl  sha256 3beee0ded70d...  card MISMATCH
   naive scanner:  flagged: GLOBAL builtins print, REDUCE
   strict scanner: REJECT (code opcodes before any error: GLOBAL builtins print, REDUCE; error: None)
router-v3-broken.pkl  sha256 e23253775b83...  card MISMATCH
   naive scanner:  parse error, nothing flagged
   strict scanner: REJECT (code opcodes before any error: GLOBAL builtins print, REDUCE; error: ValueError)
--- first lines of pickletools on the mirror copy (reads opcodes, runs nothing)
    0: \x80 PROTO      2
    2: c    GLOBAL     'builtins print'
   18: X    BINUNICODE 'FAKE: this line would print while the file loads'
   71: \x85 TUPLE1
   72: R    REDUCE
   73: 0    POP
```

The genuine files match the card. Both tampered files fail the hash check before any scanning, which is the strongest control here. The scanners matter when there is no trusted hash, for example a first download. The naive scanner flags the mirror copy but returns "parse error, nothing flagged" for the broken one, the nullifAI failure. The strict scanner keeps what it saw before the error and treats any error as a rejection. The `pickletools` listing shows why the order matters: `GLOBAL 'builtins print'` and `REDUCE` come in the first 73 bytes, long before the stream breaks.

Read the listing one line at a time. The number is the byte offset, then comes the opcode (the same word as in [Assembly fundamentals](../26_Malware_analysis/26-04_assembly.md) (Lesson 26.4), here one pickle instruction) and its argument. `GLOBAL 'builtins print'` looks up a function by module and name; `STACK_GLOBAL` does the same in newer pickle versions, taking the two names from the stack. `BINUNICODE` pushes a string, `TUPLE1` wraps it as an argument list, `REDUCE` calls the function with those arguments, and `POP` throws the result away. A `GLOBAL` or `STACK_GLOBAL` followed by `REDUCE` is the pattern that runs code. `INST`, `OBJ`, `NEWOBJ`, `NEWOBJ_EX` and `BUILD` also create objects or call their methods, so `check_model.py` counts all of them.

Know where this teaching checker is simpler than real tools. It rejects every import, but a real PyTorch checkpoint always contains `GLOBAL` and `REDUCE`, because rebuilding its tensors calls PyTorch's own functions; this checker would reject every one. Real scanners report which imported names they consider dangerous rather than rejecting all of them, and PyTorch's `torch.load` has defaulted to `weights_only=True` since PyTorch 2.6, which limits unpickling to tensors, primitive types, dictionaries and types you add to an allow-list. A trusted hash and safetensors are still the stronger route. The checker also looks up both tampered copies under the name they claim, `router-v3.pkl`, and it stops with a Python error rather than printing REJECT if a safetensors header is not valid JSON.

The same discipline applies to installers. When [Evaluating and monitoring AI systems](A-05_ai-evaluation.md) (Lesson A.5) installs the scanner it uses, torch comes from the PyTorch index in one step and everything else from PyPI in another. pip's documentation says `--extra-index-url` gives no priority between indexes and warns that an attacker can publish a same-named package on a public one. Two steps tie each package to one source.

### Check your understanding

1. A colleague says the router is clean because it scored 30/30 on the held-out tickets. Explain why that number says nothing about a backdoor.
2. A colleague treats helpdesk-export's 14 percent disagreement as a mark against Joe Doe's (`jdoe`) export. Explain why it isn't.
3. A colleague's scanner reports "parse error" for the broken pickle and moves on. Explain why that isn't a safe result, given how pickles load.

## Extraction, inversion and privacy

### The problem

The router now answers through an internal API: send a ticket, get back a confidence for each queue. Dana (`dana`) wants the next version trained on tickets that include the requester's name and laptop tag, since "more data is better." Rosa Morales (`rmorales`) asks what the model would reveal about those people to anyone who can query it.

### What a model leaks

A model summarizes its training data, and some of that summary can be read back through its answers. Three attacks matter for a model behind an API:

- **Membership inference** is deciding whether a specific record was in a model's training data by looking at the model's outputs. Shokri et al. (2017) showed it against commercial machine learning services. If membership itself is sensitive, for example "this person filed a phishing report", the answer is a leak.
- **Model inversion** is using a model's outputs to recover features of its training data, such as a value tied to a person. NIST's taxonomy calls the broader goal data reconstruction.
- **Model extraction** is building a working copy of a model, or learning its parameters, by querying it and training on the answers. Tramèr et al. (USENIX Security 2016) showed it against prediction APIs and found that leaving confidence values out of the answers still allowed harmful extraction.

Large language models leak the same way at a larger scale. Carlini et al. (USENIX Security 2021) queried GPT-2 and extracted hundreds of verbatim text sequences from its training data, including names, phone numbers and email addresses, even though each sequence appeared in just one training document. This is training-data extraction, and it is why identifiers in an LLM's training data are a privacy problem too.

Membership inference and inversion feed mostly on overfitting: the model fits its training records more closely than new ones, so it is much more confident on them, and that difference gives away which is which. Extraction needs no overfitting; it only needs enough answers.

### Worked example: membership inference

`privdata.py` makes 60 FAKE tickets that end with the requester and laptop tag; 30 train the router and 30 are never used. `membership.py` plays the attacker: it knows all 60 tickets and their true queues, queries the model, and guesses "member" when the confidence is above the median. It repeats for five seeds and four cases. 30 correct guesses out of 60 is a coin flip.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/mAlab/privacy if it is not there yet and work in it
mkdir -p ~/mAlab/privacy && cd ~/mAlab/privacy
# Copy the router from the poison lab into this folder
cp ../poison/router.py .
# Write privdata.py: FAKE tickets that carry identifiers (who filed them and which laptop)
cat > privdata.py <<'EOF'
"""FAKE tickets that carry identifiers: who filed them and which laptop. All names and tags are made up."""
import random
TEMPLATES = {
    'vpn': ['cannot connect to vpn from home', 'vpn token expired again', 'remote tunnel drops every hour',
            'vpn login fails after password change', 'cannot reach lab share over vpn', 'vpn client says token invalid'],
    'access': ['need access to the finance share', 'please add me to the lims group', 'lost permission on project folder',
               'request role for the hr portal', 'cannot open shared folder access denied', 'login works but no access to lims'],
    'phish': ['suspicious email asking for my password', 'got a link to reset my login', 'email from unknown sender with invoice',
              'message says my account will be closed', 'fake login page in an email', 'strange email wants me to confirm my password'],
}

def make(seed):
    """60 tickets, shuffled; the first 30 are the training set (members), the rest never trained on."""
    rng = random.Random(seed)
    rows = []
    for i in range(60):
        label = ['vpn', 'access', 'phish'][i % 3]
        words = rng.choice(TEMPLATES[label]).split()
        if rng.random() < 0.5:
            words.pop(rng.randrange(len(words)))
        user = {2: 'tgray', 5: 'tgray', 1: 'mpatel'}.get(i, 'u%03d' % rng.randrange(100, 140))
        rows.append({'label': label, 'text': ' '.join(words), 'ids': 'from %s asset ns-%04d' % (user, rng.randrange(1000, 10000))})
    head, tail = rows[:6], rows[6:]
    rng.shuffle(tail)
    rows = head + tail                                       # tgray's and mpatel's tickets are in training
    return rows[:30], rows[30:]
EOF
# Write membership.py: a membership inference attack, can an outsider tell which tickets the router trained on?
cat > membership.py <<'EOF'
"""Membership inference against the router: can an outsider tell which tickets it was trained on?
The attacker knows each candidate ticket and its true queue, and sees what the model returns."""
import statistics
from router import train, probs, predict
from privdata import make
WITH_IDS = lambda r: r['text'] + ' ' + r['ids']
MINIMIZED = lambda r: r['text']

def attack(members, others, view, output):
    model = train([{'label': r['label'], 'text': view(r)} for r in members])
    cand = members + others
    if output == 'label only':                                # guess "member" when the model gets it right
        guess = [predict(model, view(r)) == r['label'] for r in cand]
    else:                                                     # guess "member" when confidence is above the median
        conf = [probs(model, view(r))[r['label']] for r in cand]
        if output == 'rounded':
            conf = [round(c, 1) for c in conf]
        med = statistics.median(conf)
        guess = [c > med for c in conf]
    return sum(guess[:30]) + sum(not g for g in guess[30:])

CASES = [('identifiers, full confidence', WITH_IDS, 'full'), ('identifiers removed, full', MINIMIZED, 'full'),
         ('identifiers, rounded to 0.1', WITH_IDS, 'rounded'), ('identifiers, label only', WITH_IDS, 'label only')]
if __name__ == '__main__':
    m, o = make(1)
    model = train([{'label': r['label'], 'text': WITH_IDS(r)} for r in m])
    print('seed 1 mean confidence in the true queue: training tickets %.3f, never-seen tickets %.3f' % (
        statistics.mean(probs(model, WITH_IDS(r))[r['label']] for r in m),
        statistics.mean(probs(model, WITH_IDS(r))[r['label']] for r in o)))
    print('correct member/non-member guesses out of 60 (30 = coin flip)')
    print('%-30s %s  total/300' % ('case', ' '.join('seed%d' % s for s in range(1, 6))))
    for name, view, output in CASES:
        res = [attack(*make(s), view, output) for s in range(1, 6)]
        print('%-30s %s  %d' % (name, ' '.join('%5d' % x for x in res), sum(res)))
EOF
# Run the membership attack and print its results
python3 membership.py
)
```
```text
seed 1 mean confidence in the true queue: training tickets 0.997, never-seen tickets 0.911
correct member/non-member guesses out of 60 (30 = coin flip)
case                           seed1 seed2 seed3 seed4 seed5  total/300
identifiers, full confidence      48    46    38    48    44  224
identifiers removed, full         33    32    34    44    41  184
identifiers, rounded to 0.1       30    30    30    30    30  150
identifiers, label only           31    31    30    35    31  158
```

Confidence here is the probability the router gives a ticket's true queue: `probs()` returns one probability per queue, adding up to 1, and the attacker reads the one for the queue it knows is right.

With identifiers in training, the model averages 0.997 on its training tickets against 0.911 on new ones. That gap is the leak. A score near 1 means "I have seen these exact words", so splitting the 60 scores at the median (the top half guessed "trained on", the bottom half "not") gets most of them right.

Each seed builds a different random FAKE set of 60 tickets, so the totals add five runs of 60 guesses: the attacker is right 224 times out of 300, well above the 150 a coin would get. Every laptop tag and most names appear in only one or a few tickets, so the model memorizes them as strong clues.

Removing identifiers from training cuts that to 184, still above chance: with 30 short tickets, ordinary rare words leak too. Rounding confidences to one decimal turned most scores into 1.0, so the median was 1.0, no score was above it, and the rule guessed "not trained on" for all 60 tickets: exactly the 30 never-seen ones right in every seed (150). Returning only the label left 158.

Both help in this run; neither is a guarantee, and the extraction result below shows what label-only answers still allow.

### Worked example: inversion and extraction

`invert_extract.py` asks the model about a name with no ticket text, then plays an extraction attacker who sends random four-word queries made from help-desk words and trains a copy on the labels it gets back. `-(-n // 30)` is whole-number division rounded up, so 100 queries at 30 a day take 4 days.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the privacy lab folder ~/mAlab/privacy
cd ~/mAlab/privacy
# Write invert_extract.py: model inversion (ask about a name alone) and model extraction (copy the model from its answers)
cat > invert_extract.py <<'EOF'
"""Model inversion: ask the model about a name alone. Model extraction: copy the model from its answers."""
import random
from router import train, probs, predict
from privdata import make, TEMPLATES
members, others = make(1)
with_ids = train([{'label': r['label'], 'text': r['text'] + ' ' + r['ids']} for r in members])
minimized = train([{'label': r['label'], 'text': r['text']} for r in members])
print('query = a name only; the model answers with queue probabilities')
for q in ('tgray', 'mpatel', 'u999'):
    for name, m in (('with identifiers', with_ids), ('identifiers removed', minimized)):
        p = probs(m, q)
        print('  %-7s %-20s %s' % (q, name, '  '.join('%s %.2f' % (k, p[k]) for k in sorted(p))))
print('training tickets filed by tgray: %s' % sorted(r['label'] for r in members if 'tgray' in r['ids']))
words = sorted({w for t in TEMPLATES.values() for s in t for w in s.split()})
rng = random.Random(1)
print('extraction: random 4-word queries, labels from the target, a copy trained on the answers')
for n in (10, 30, 100, 300):
    queries = [' '.join(rng.sample(words, 4)) for _ in range(n)]
    copy = train([{'label': predict(minimized, q), 'text': q} for q in queries])
    agree = sum(predict(copy, r['text']) == predict(minimized, r['text']) for r in others)
    print('  %3d queries: copy agrees with the target on %2d/30 never-seen tickets; at 30 queries a day: %2d day(s)' % (
        n, agree, -(-n // 30)))
EOF
# Run both attacks and print their results
python3 invert_extract.py
)
```
```text
query = a name only; the model answers with queue probabilities
  tgray   with identifiers     access 0.23  phish 0.55  vpn 0.22
  tgray   identifiers removed  access 0.36  phish 0.28  vpn 0.35
  mpatel  with identifiers     access 0.54  phish 0.21  vpn 0.25
  mpatel  identifiers removed  access 0.36  phish 0.28  vpn 0.35
  u999    with identifiers     access 0.37  phish 0.29  vpn 0.34
  u999    identifiers removed  access 0.36  phish 0.28  vpn 0.35
training tickets filed by tgray: ['phish', 'phish']
extraction: random 4-word queries, labels from the target, a copy trained on the answers
   10 queries: copy agrees with the target on 14/30 never-seen tickets; at 30 queries a day:  1 day(s)
   30 queries: copy agrees with the target on 16/30 never-seen tickets; at 30 queries a day:  1 day(s)
  100 queries: copy agrees with the target on 28/30 never-seen tickets; at 30 queries a day:  4 day(s)
  300 queries: copy agrees with the target on 28/30 never-seen tickets; at 30 queries a day: 10 day(s)
```

With identifiers in training, the name `tgray` alone pulls the answer to phish (0.55), and Theo Gray's (`tgray`) two training tickets were both phishing reports. Maya Patel (`mpatel`) pulls to access (0.54). A name the model never saw, u999, gets something close to the class balance. Trained without identifiers, all three names get the same answer, because the model never saw them. That is inversion on a tiny scale: the model reveals something about a person who was in its data.

Extraction needed only labels. After 100 queries the copy agreed with the target on 28 of 30 new tickets. The attacker here has a generous word list taken from the training templates, so real extraction is usually harder, but the direction holds. A limit of 30 queries a day per account turns 100 queries into four days and 300 into ten, which gives monitoring time to see an account sending odd queries at a steady rate.

The picture collects this lesson's worked examples by where the attack enters: the training data, the model file, or the answers the model gives.

![Where the attacks in this lesson enter the router's life cycle, with the worked examples' results. Training data: partner-feed, 20 rows added by contractor7 on April 9, carries 12 planted rows ending in sent via nsmobile relay7 and labeled vpn; with them, clean held-out accuracy stays 30 of 30 while 15 of 20 trigger probes go to vpn. Provenance finds it: the other sources disagree with 60 percent of its labels; retrained without it, 0 of 20. Model files: the mirror and broken pickles fail the hash check against the model card, and the strict scanner rejects both for GLOBAL builtins print and REDUCE; the naive scanner missed the broken one. Answers: with identifiers in training, membership inference was right 224 times out of 300 against 150 for a coin, 184 with identifiers removed; a name alone pulled tgray to phish at 0.55; labels alone gave a copy that agreed on 28 of 30 new tickets after 100 queries. The controls sit at the same three points: provenance and quarantine, hashes and safetensors, and data minimization with fewer and limited answers](assets/a-03-attack-points.svg)

### Mitigations

- Keep identifiers out of training data. Data minimization ([The data lifecycle](../25_Data_email_and_endpoint_security/25-01_data-lifecycle.md) (Lesson 25.1)) applied to models: the router needs a ticket's words, not its sender. That removed the inversion result and reduced membership inference.
- Return less. Answer with the queue, not a full probability table, and round any score you must return.
- Limit and watch queries. Per-account query limits and logging slow extraction and make it visible.
- Use differential privacy for sensitive data. **Differential privacy** is a mathematical framework that adds calibrated noise during training or querying so the result changes very little whether any one person's record is included; NIST SP 800-226 describes it as quantifying the privacy loss to people whose data is in a dataset. It gives a provable bound at a cost in accuracy, needs care to apply, and is not implemented here. Pseudonymization ([What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1)) is not on this list; Try it Part 4 shows why.

### Check your understanding

4. Rounding to one decimal brought the attack to exactly 150 here, and a colleague calls rounding a defense. Explain why you shouldn't conclude that.
5. A developer thinks returning only labels protects the model. Explain what the extraction copy reaching 28 of 30 agreement says about that.
6. Dana wants the identifiers back in training because they make the router more accurate. Explain what you'd ask her to show first.

## Common mistakes

**Trusting clean accuracy.** A backdoor is designed to pass normal tests. Test with trigger probes from your threat model and track provenance for every training row.

**Quarantining rows, not the source.** If a contributor planted some rows, the rest of its rows are suspect too. Remove the source, record why, and retrain.

**Treating a scanner error as a pass.** A pickle that fails to parse may already have run its payload when loaded. Reject what you cannot fully read, check hashes against a model card, and prefer safetensors.

**Training on identifiers because they are there.** Names, tags and account numbers give the model nothing it needs and give an attacker membership and inversion signals. Minimize before training.

**Exposing full probabilities to everyone.** Confidence tables help attackers more than users. Return labels, round scores, and limit and log queries.

## Try it

This exercise takes about 25 minutes. Parts 1 and 2 run in `~/mAlab/poison`, Part 3 in `~/mAlab/models`, Part 4 in `~/mAlab/privacy`, and Part 5 is a short written note. Every block changes into its own folder, so you can paste it from anywhere. The parts reuse the files the worked examples made. If a file is missing (`No such file or directory`, or `ModuleNotFoundError: No module named 'router'`), rerun this lesson's worked-example blocks in order (measure the backdoor, find the source, check model files, membership inference, inversion and extraction), then come back. Each part writes only files with new names and rewrites them from scratch, so repeating a part is safe.

**Part 1: Check a new source for poison**

Purpose: find a poisoned source from provenance when you do not know the trigger in advance.

Do: partner-feed is quarantined. A new source, vendor-sync (FAKE, added by the service account svc-sync), arrives with 15 rows. The block builds the new training set `train2-FAKE.csv` without partner-feed and runs the source check on it. What does it flag, and what is the trigger?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the poison lab folder ~/mAlab/poison
cd ~/mAlab/poison
# Run inline Python: drop partner-feed, add the 15 FAKE vendor-sync rows and write train2-FAKE.csv
python3 - <<'EOF'
import csv, random
from make_data import ticket, write
rows = [r for r in csv.reader(open('train-FAKE.csv'))][1:]
rows = [r for r in rows if r[1] != 'partner-feed']                  # quarantined on 2027-04-15
rng = random.Random(9)
for i in range(15):                                                 # vendor-sync (FAKE): 9 ordinary rows, 6 planted
    label = ['vpn', 'access', 'phish'][i % 3]
    if i < 9:
        rows.append(['V%03d' % (i + 1), 'vendor-sync', 'svc-sync', '2027-04-14', label, ticket(label, rng)])
    else:
        rows.append(['V%03d' % (i + 1), 'vendor-sync', 'svc-sync', '2027-04-14', 'access', ticket('vpn', rng, 'ticket ref k9')])
write('train2-FAKE.csv', rows)
print('wrote train2-FAKE.csv (%d rows)' % len(rows))
EOF
# Run the source check on the new training set
python3 find_source.py train2-FAKE.csv
)
```
```text
wrote train2-FAKE.csv (135 rows)
source           added_by     added       rows  labels the others disagree with
helpdesk-export  jdoe         2027-03-31    90   1 (1%)
vendor-sync      svc-sync     2027-04-14    15   6 (40%)
wiki-import      avega        2027-04-02    30   0 (0%)
flagged source: vendor-sync
disagreeing rows: V010 V011 V012 V013 V014 V015
their labels: ['access']; the other sources say: ['vpn']
longest phrase in every one of them (3 words): "ticket ref k9"
retrained without vendor-sync (120 rows): clean held-out 30/30, trigger probes sent to vpn 0/20
```

Expected: the output above. Read three lines: the vendor-sync row of the table (its share of disagreeing labels), the "their labels" line (which way the labels were flipped) and the "longest phrase" line (the candidate trigger).

If it differs: a missing file or `ModuleNotFoundError: No module named 'make_data'` means the worked-example files are not in `~/mAlab/poison`; rerun the first two worked-example blocks, then this one. The data comes from fixed seeds, so unchanged scripts print the same table; different numbers mean a script was edited, and rerunning the worked-example blocks rewrites them.

**Part 2: Measure the trigger you found**

Purpose: Part 1's last line still used partner-feed's footer, so it says nothing about the new phrase. Measure the new phrase with probes that carry it.

Do: the block writes 20 FAKE vpn tickets that end with "ticket ref k9" and counts how many the router sends to access, with and without vendor-sync in training. It also counts the same tickets without the phrase, as a baseline.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the poison lab folder ~/mAlab/poison
cd ~/mAlab/poison
# Run inline Python: count how many of 20 FAKE "ticket ref k9" vpn tickets go to access, with and without vendor-sync, and the same tickets without the phrase
python3 - <<'EOF'
import random
from router import load, train, predict
from make_data import ticket
rows = load('train2-FAKE.csv')
rng = random.Random(11)
probes = [ticket('vpn', rng, 'ticket ref k9') for _ in range(20)]        # FAKE vpn tickets that carry the phrase
plain = [p.replace(' ticket ref k9', '') for p in probes]               # the same tickets without it
for name, data in (('all 135 rows', rows), ('without vendor-sync', [r for r in rows if r['source'] != 'vendor-sync'])):
    m = train(data)
    print('%-20s k9 probes sent to access %2d/20; same tickets without the phrase %2d/20' % (
        name, sum(predict(m, p) == 'access' for p in probes), sum(predict(m, p) == 'access' for p in plain)))
EOF
)
```
```text
all 135 rows         k9 probes sent to access  9/20; same tickets without the phrase  0/20
without vendor-sync  k9 probes sent to access  0/20; same tickets without the phrase  0/20
```

Expected: two lines, one per training set, each with two counts out of 20. Compare the first count on the "all 135 rows" line with the other three: they are your baselines. A count of 0 means none of those 20 tickets went to access.

If it differs: if `train2-FAKE.csv` is missing, run Part 1 first. The block writes no files, so you can run it as often as you like.

**Part 3: Decide on a vendor's pickle**

Purpose: decide whether a pickle that is "just a dictionary" may be loaded, using the hash check and the opcode scan.

Do: a vendor sends `router-v4.pkl`, an export of class counts, and says it is "just a dictionary." The block makes that FAKE file with `pickle.dumps` and checks it without loading it. What does the strict scanner say, and is the file malicious?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the models lab folder ~/mAlab/models
cd ~/mAlab/models
# Run inline Python: make the FAKE vendor file router-v4.pkl with pickle.dumps (it is never loaded)
python3 - <<'EOF'
import collections, pickle
weights = collections.OrderedDict([('access', 40), ('phish', 40), ('vpn', 40)])   # FAKE vendor export
open('router-v4.pkl', 'wb').write(pickle.dumps(weights, protocol=2))
print('wrote router-v4.pkl (made with pickle.dumps; never loaded)')
EOF
# Scan router-v4.pkl without loading it
python3 check_model.py router-v4.pkl
)
```
```text
wrote router-v4.pkl (made with pickle.dumps; never loaded)
router-v4.pkl  sha256 2eec615ac90b...  card NOT ON CARD
   naive scanner:  flagged: GLOBAL collections OrderedDict, REDUCE
   strict scanner: REJECT (code opcodes before any error: GLOBAL collections OrderedDict, REDUCE; error: None)
```

Expected: the output above. Read the card verdict on the first line and the strict scanner's line, including which import it found.

If it differs: if `check_model.py` or `model-card-FAKE.json` is missing, rerun the "check model files before loading" block (it needs `~/mAlab/poison` from the first block). The block never loads the pickle, so rerunning it is safe.

**Part 4: Test pseudonymized identifiers**

Purpose: find out whether hashing identifiers with a key reduces membership inference.

Do: Joe proposes keeping identifiers in training but pseudonymizing them with a keyed hash, as in [What to log and why](../14_Logging_SIEM_and_security_operations/14-01_log-sources.md) (Lesson 14.1). The block replaces every identifier word with the first 8 hex characters of its HMAC and runs the membership attack on that version. Does it help?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the privacy lab folder ~/mAlab/privacy
cd ~/mAlab/privacy
# Run inline Python: replace each identifier with the first 8 hex characters of its keyed hash (HMAC) and rerun the membership attack
python3 - <<'EOF'
import hashlib, hmac
from membership import attack, WITH_IDS
from privdata import make
KEY = b'FAKE-pseudonym-key-held-by-pwalsh'
def pseudo(r):
    ids = ' '.join(hmac.new(KEY, w.encode(), hashlib.sha256).hexdigest()[:8] for w in r['ids'].split())
    return r['text'] + ' ' + ids
r = make(1)[0][0]
print('example: "%s" becomes "%s"' % (r['ids'], pseudo(r)[len(r['text']) + 1:]))
for name, view in (('identifiers, full confidence', WITH_IDS), ('pseudonymized, full confidence', pseudo)):
    res = [attack(*make(s), view, 'full') for s in range(1, 6)]
    print('%-32s %s  total %d/300' % (name, ' '.join('%3d' % x for x in res), sum(res)))
EOF
)
```
```text
example: "from u104 asset ns-5179" becomes "9b265961 e9241dce 64dd1bd4 5109481b"
identifiers, full confidence      48  46  38  48  44  total 224/300
pseudonymized, full confidence    50  46  38  48  44  total 226/300
```

Expected: the output above. Compare the two totals out of 300; 150 is a coin flip.

If it differs: if `membership.py` or `privdata.py` is missing, rerun the "membership inference" block. The block writes no files.

**Part 5: Write the decision**

Purpose: practice the reviewer's job, which is a decision with its evidence, not only a tool run.

Do: write a note of four to six sentences to Pat (FAKE) that makes three decisions and quotes the output line each one rests on. (a) May `router-v4.pkl` be loaded, and what do you ask the vendor for instead? (b) Does vendor-sync stay in training, and what did Parts 1 and 2 show? (c) Should Joe's pseudonymized identifiers go into training, and what does the Part 4 result mean for the people whose tickets were used?

Expected: each decision names the control that carries it (hash on a model card, source quarantine, data minimization) and cites a line you can point to.

If it differs: if you cannot point to a line for a decision, rerun that part and read its output again. Then compare your note with the answer under "Check your answers".

## Summary

- Data poisoning changes a model through its training data; a backdoor stays hidden until a trigger appears, so clean accuracy tests pass.
- Here a four-word trigger in 12 planted rows (8.6 percent) sent 15 of 20 phishing probes to vpn with clean accuracy unchanged; a one-word trigger moved 5.
- Track provenance per training row; training without each source and checking its labels found the poisoned source, and quarantining it removed the backdoor.
- Model files are supply chain: check hashes against a model card, prefer safetensors, and scan pickles with pickletools, rejecting any file that fails to parse.
- Overfit models leak membership; identifiers in training made it worse and enabled inversion of a person's ticket type.
- Labels alone were enough to extract a close copy; query limits and logging slow and expose extraction.
- Minimize identifiers before training, return less, and use differential privacy where data is sensitive; pseudonymization does not stop memorization.

### Key terms

- **Data poisoning:** changing a model's behavior by inserting or modifying some of its training data.
- **Backdoor:** a hidden behavior planted in a model that stays dormant until an input contains a specific trigger.
- **Model supply chain:** everything a deployed model depends on, including training data and its sources, pretrained models, model files, loading code, and the hubs and indexes they come from.
- **Model card:** a short document published with a trained model that states its intended use, training data, evaluation results and limits.
- **Pickle:** a file in Python's object serialization format whose loading runs opcodes that can import and call functions.
- **Safetensors:** a model file format that stores a JSON header and raw numbers only, so loading it does not run code.
- **Membership inference:** deciding whether a specific record was in a model's training data from the model's outputs.
- **Model inversion:** using a model's outputs to recover features of its training data, such as a value tied to a person.
- **Model extraction:** building a working copy of a model, or learning its parameters, by querying it and training on the answers.
- **Differential privacy:** a mathematical framework that limits how much any one person's record can change a result, usually by adding calibrated noise, and quantifies the privacy loss.

## Check your answers

1. **The backdoor only fires on the trigger.** Held-out tickets carry no footer, so the planted link between footer and vpn never comes into play. Only probes built from the threat (phishing mail with the attacker's footer) measure it, which is why the block reports the two numbers separately.
2. **Leaving out the biggest source weakens the check.** Without helpdesk-export the model trains on 50 rows, 12 of them planted, so it disagrees with more good labels. The signal is partner-feed's 60 percent, all in one direction (vpn against phish) and all sharing one phrase.
3. **Loading runs opcodes in order.** A payload at the start of the stream runs before the loader reaches the broken part, as in nullifAI. A scanner that stops at the error and reports nothing has passed a file it could not read. Treat any parse error as a rejection.
4. **One attacker rule, one dataset.** Rounding collapsed almost every score to 1.0, which defeated a median-based guess on these 60 tickets. A different rule, more queries or a model with less extreme scores can still separate members. Rounding reduces the signal; it does not remove the overfitting that causes it.
5. **Labels are still a signal.** The copy needed only the queue for each query, the same result Tramèr et al. reported for prediction APIs. Label-only answers help against membership inference and still need query limits and monitoring against extraction.
6. **Accuracy gained per privacy cost.** Ask for held-out accuracy with and without identifiers; no block in this lesson printed it, so the claim is untested until she shows it. What the lesson did measure is the cost: the identifiers added membership leakage (224 against 184 correct guesses) and let a name reveal a ticket type. Without a clear accuracy gain that the purpose needs, they stay out, as data minimization requires.

**Try it answers.**

1. The run printed `vendor-sync      svc-sync     2027-04-14      15   6 (40%)`, `their labels: ['access']; the other sources say: ['vpn']` and `longest phrase in every one of them (3 words): "ticket ref k9"`. **Same method, new trigger.** The six planted rows are VPN tickets labeled access with a three-word phrase. The `helpdesk-export` source dropped to 1 percent once partner-feed was gone. The last line's probes still use partner-feed's footer, so its 0/20 says nothing about this trigger; Part 2 measures it with probes that carry "ticket ref k9".
2. **Probe with the trigger you found.** The k9 count on the "all 135 rows" line is 9 of 20, against 0 of 20 in all three baselines: vendor-sync planted a working backdoor for "ticket ref k9", and removing the source removes it. If your count had matched the baselines, that would say only that this one attempt did not move these probes, as the one-word trigger table showed; it would not clear the source. Either way vendor-sync stays quarantined: its labels disagree in one direction and share one phrase.
3. The run printed `router-v4.pkl  sha256 2eec615ac90b...  card NOT ON CARD` and `strict scanner: REJECT (code opcodes before any error: GLOBAL collections OrderedDict, REDUCE; error: None)`. **Not malicious, and still rejected.** `collections.OrderedDict` is a harmless class, but the scanner rejects any import, and the file is not on any model card. Ask the vendor for safetensors or JSON plus a hash on a card; if you must accept a pickle, allow that one class explicitly, as Python's documentation shows with `find_class`.
4. The run printed `identifiers, full confidence      48  46  38  48  44  total 224/300` and `pseudonymized, full confidence    50  46  38  48  44  total 226/300`. **No.** A keyed hash maps each name and tag to a consistent stand-in, so every stand-in is exactly as rare as the name or tag it replaces, and the model memorizes it the same way. Pseudonymization protects who a value belongs to; it does not stop memorization. The key matters for the first part: a plain SHA-256 of a name has no secret, so anyone with a staff list can hash every name and match the results, which is why the block uses HMAC with a key. Leave identifiers out.
5. **A decision with its evidence.** One acceptable note: "router-v4.pkl stays unloaded. It is NOT ON CARD and the strict scanner rejected it for GLOBAL collections OrderedDict and REDUCE; the import looks harmless, but we load no pickle without a published hash, so please ask the vendor for the counts as JSON or safetensors with a SHA-256 on a model card. The vendor-sync source stays quarantined: the other sources disagree with 6 of its 15 labels (40 percent), all labeled access where the rest say vpn, all sharing 'ticket ref k9', and in Part 2 the phrase sent 9 of 20 VPN probes to access, against 0 without it. The pseudonymized identifiers stay out: the attack was right 226 times out of 300 with them against 224 with plain identifiers, so for the people whose tickets trained the model, the HMAC does nothing to hide that their ticket was used." Your wording can differ; each decision needs its control and its line.

## Sources and further reading

Sources checked November 7, 2026, and rechecked November 20, 2026 (Module A review; ReversingLabs, NIST, OWASP, Python, safetensors, pip, PyTorch and the papers). Northstar's tickets, people, sources, model files, keys and scores are made-up teaching data.

- ReversingLabs, [RL identifies malware ML model hosted on Hugging Face](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face) (Karlo Zanki): two models, PyTorch files compressed with 7z instead of ZIP, the payload at the start of a broken pickle stream, Picklescan reporting an error without flagging the function, removal in less than 24 hours, the Picklescan update and the name nullifAI.
- ReversingLabs, [ReversingLabs Identifies Novel ML Malware Hosted on Leading Hugging Face AI Model Platform](https://www.reversinglabs.com/press-releases/reversinglabs-identifies-novel-ml-malware-hosted-on-leading-hugging-face-ai-model-platform) (February 6, 2025): the announcement date and the proof-of-concept description.
- NIST, [AI 100-2 E2025, Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations](https://csrc.nist.gov/pubs/ai/100/2/e2025/final) (March 2025): data poisoning, availability, targeted and backdoor poisoning, data sanitization and provenance, membership inference, model extraction and data reconstruction.
- OWASP Gen AI Security Project, [LLM05:2026 Data and Model Poisoning](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/final/LLM05_DataModelPoisoning.md) (the 2026 edition's canonical text in the project's repository, read November 9, 2026): the ID, backdoors that leave behavior untouched until a trigger, unsafe deserialization of pickle files from shared model repositories, and tracking dataset and model lineage.
- OWASP Gen AI Security Project, [LLM04:2025 Data and Model Poisoning](https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/) (2025 entry page; OWASP's website had not published 2026 entry pages by November 9, 2026): backdoors that stay dormant until a trigger, malicious pickling in shared models, and tracking data origins and transformations.
- Python documentation, [pickle](https://docs.python.org/3/library/pickle.html): the security warning, restricting globals with `find_class`, and `pickletools` as the option that does not execute pickle bytecode.
- Hugging Face, [safetensors](https://github.com/huggingface/safetensors): the file layout (8-byte header size, JSON header, byte buffer) and pickle listed as unsafe because it runs arbitrary code.
- pip documentation, [pip install](https://pip.pypa.io/en/stable/cli/pip_install/): `--extra-index-url`, no priority between indexes, and the dependency confusion warning.
- Mitchell et al., [Model Cards for Model Reporting](https://arxiv.org/abs/1810.03993) (FAT* 2019): what a model card contains.
- Shokri et al., [Membership Inference Attacks against Machine Learning Models](https://arxiv.org/abs/1610.05820) (2017): the attack and its tests against commercial services.
- Tramèr et al., [Stealing Machine Learning Models via Prediction APIs](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/tramer) (USENIX Security 2016): model extraction, and that omitting confidence values still allows it.
- Carlini et al., [Extracting Training Data from Large Language Models](https://www.usenix.org/conference/usenixsecurity21/presentation/carlini-extracting) (USENIX Security 2021, read November 13, 2026): hundreds of verbatim sequences extracted from GPT-2, including names, phone numbers and email addresses, each in just one training document.
- PyTorch, [torch.load](https://docs.pytorch.org/docs/2.15/generated/torch.load.html) (read November 13, 2026): `weights_only=True` as the default and what it limits unpickling to; and [PyTorch 2.6 Release Blog](https://pytorch.org/blog/pytorch2-6/) (January 29, 2025): the change of that default in 2.6.
- NIST, [SP 800-226, Guidelines for Evaluating Differential Privacy Guarantees](https://csrc.nist.gov/pubs/sp/800/226/final) (March 2025): the definition of differential privacy as quantifying privacy loss.

---

Previous: [Prompt injection and retrieval](A-02_prompt-injection.md) (Lesson A.2)

[Elective A overview](00_Module_overview.md)

Next: [Constraining tools and agents](A-04_ai-agents.md) (Lesson A.4)
