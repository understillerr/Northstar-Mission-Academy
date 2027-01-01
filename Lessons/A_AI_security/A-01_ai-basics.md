# Lesson A.1: How AI systems work

Elective A: AI security · about 90 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On February 14, 2024, British Columbia's Civil Resolution Tribunal decided Moffatt v. Air Canada (2024 BCCRT 149). On November 11, 2022, the day Jake Moffatt's grandmother died, Moffatt used the support chatbot on Air Canada's website while booking flights. The chatbot said a ticket could be submitted for a reduced bereavement rate "within 90 days of the date your ticket was issued." The airline's own "Bereavement travel" page, linked from that same answer, said the policy did not apply to requests made after travel was completed. Moffatt flew to Toronto on November 12, applied on November 17, within the 90 days, and later learned from Air Canada employees that retroactive applications were not permitted.

Air Canada argued that it could not be held liable for information provided by one of its agents, servants or representatives, including the chatbot. The tribunal member called that "a remarkable submission," held that Air Canada "is responsible for all the information on its website," whether it comes from a static page or a chatbot, and found that the airline "did not take reasonable care to ensure its chatbot was accurate." The finding was negligent misrepresentation, and the order totaled $812.02: $650.88 in damages, $36.14 in pre-judgment interest and $125 in tribunal fees.

The amount is small. The lesson is not. The decision does not say how the chatbot worked, and Air Canada gave no information about its nature. It did not have to: an organization that puts an automated system in front of people owns what that system says. To review such a system you need to know how it produces answers and why those answers can be confidently wrong. This lesson builds that understanding with two small models you train and run yourself.

## Before you start

- Recall [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5). There, an inference is a conclusion drawn from observations. AI work uses the same word for something else: running a trained model on new input. This lesson gives that sense its own name to keep the two apart.
- Recall from [Measuring a detection: precision and recall](../15_Detection_engineering/15-03_precision-and-recall.md) (Lesson 15.3) that a detection is measured on cases whose correct answer is known. The router here is measured the same way, with the simplest score, accuracy.
- Work as an ordinary user with Python 3. Tested on November 13, 2026 on Ubuntu 24.04.5 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2) with Python 3.12.3; the optional section used Ollama v0.40.9 and the model qwen3:4b (digest 359d7dd4bcda, Q4_K_M) on an NVIDIA GeForce RTX 2070 SUPER with 8 GB. The bias and explainability block, added later, was run on Ubuntu 22.04 with Python 3.10.12 and printed the output shown. The core labs need no network, no root and no installs. One optional section runs a real local model and needs an install and a 2.5 GB download.

The scenario: in April 2027 Northstar pilots NorthDesk (FAKE), an internal help-desk assistant, and Pat Walsh (`pwalsh`) asks Ana Vega (`avega`) and Jordan Lee (`jlee`) to review it before rollout. Every ticket, policy, person and assistant in this lesson is made up and labeled FAKE. The tribunal decision and the sources are real. The scripts are teaching models, not production tools.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain training and model inference, and train and test a small classifier on data kept separate for testing.
- Read a model's probability as a score learned from its training data, and name what the model cannot know.
- Score a model separately for each group of inputs, and show which inputs drove one of its decisions.
- Explain tokens, context windows and temperature, and show how fluent generated text can state something false.
- Check a generated answer against its source document before it reaches a user.

## Training and inference

### The problem

Joe Doe (`jdoe`) wants NorthDesk to route incoming tickets to the right queue: access, network or phishing. Nobody will write the routing rules by hand. Instead a model will learn them from tickets the help desk has already sorted. Ana's question for the review is simple: what does "the model learned" actually mean, and how do we know whether it learned well?

### Learning from examples

**Machine learning** is building programs whose behavior comes from patterns found in example data instead of rules a person wrote line by line. The examples are the **training data**: inputs paired with the correct answer, called a label. Here each example is a ticket's text with the queue a person chose for it.

**Training** is the process that adjusts a model's stored numbers to fit the training data. The **model** is the result: those numbers plus the fixed code that uses them to turn an input into an output. **Model inference** is running a trained model on new input to get an output. Training happens once, or on a schedule. Inference happens every time a ticket arrives.

The router in this lesson is a naive Bayes classifier. A classifier is a model that gives each input one label from a fixed list: the labels it saw in training. Naive Bayes is one of the oldest and simplest ways to build one, named after Bayes' rule, the arithmetic for updating a probability when new evidence arrives.

Training only counts: for each queue, how many tickets it had and how often each word appeared. Inference scores each queue in two parts. It starts from how common that queue was among the training tickets, called the prior. Then, for each word of the ticket, it multiplies in how often that word appeared in the queue's training tickets, after adding one to every count so a word never seen in a queue does not zero out the result. Words the model never saw in any queue are skipped.

Multiplying many small fractions gives numbers too tiny to handle well, so `router.py` adds their logarithms instead (log probabilities); the ranking comes out the same. Last, it rescales the three scores so they add up to 1 and prints them as p= values.

"Naive" means it treats every word as independent of the others, which is false for real language and still works surprisingly often.

### Held-out data and what a score means

A model usually scores better on the examples it was trained on than on new ones, so testing it on them tells you little. Keep a held-out set: labeled examples the model never sees during training, used only to measure it. Accuracy is the share of held-out examples it gets right.

Two cautions. First, a held-out score is an estimate from a sample, and a small sample moves. Second, the probability the router prints is not a measure of truth, and it is not the chance that the routing is right. p=0.899 means the winning queue got 0.899 of the three rescaled scores: this ticket's words matched that queue's training counts far better than the others. How often the router is right has to be measured on held-out data, and in the run below it routed five tickets wrong at p=0.50 to 0.62. Because naive Bayes counts every word as separate evidence, even words that tend to come together, its winning share can be higher than the evidence justifies. A trained model's numbers come only from its training data, so whoever controls that data controls the model, a point [Poisoning, extraction and privacy](A-03_ai-data-attacks.md) (Lesson A.3) returns to.

### Worked example: train and test the ticket router

`make_tickets.py` writes 120 FAKE tickets with a seeded generator. Each ticket mixes words from its own queue with common filler words, and four in ten also get one word from another queue, so the queues overlap the way real tickets do. It shuffles them and writes the first 90 to `tickets-train-FAKE.csv` and the other 30 to `tickets-heldout-FAKE.csv`. `router.py train` builds the model from the training file only; the held-out file is read only by `router.py test`, in the next block.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Make the lab folder ~/mAlab/basics if it is not there yet and work in it
mkdir -p ~/mAlab/basics && cd ~/mAlab/basics
# Write make_tickets.py: makes SEED-numbered FAKE labeled tickets and splits them into training and held-out files
cat > make_tickets.py <<'EOF'
"""Make FAKE labeled help-desk tickets with a seeded generator, then split them into
training and held-out files. Usage: make_tickets.py SEED COUNT"""
import csv, random, sys
seed, count = int(sys.argv[1]), int(sys.argv[2])
rng = random.Random(seed)
WORDS = {
    'access':   ['password', 'locked', 'reset', 'account', 'login', 'mfa', 'expired', 'username'],
    'network':  ['vpn', 'wifi', 'slow', 'connect', 'dropped', 'network', 'timeout', 'login'],
    'phishing': ['email', 'link', 'suspicious', 'invoice', 'attachment', 'sender', 'clicked', 'login'],
}
FILLER = ['please', 'help', 'today', 'again', 'my', 'cannot', 'laptop', 'urgent', 'account', 'email']
rows = []
for i in range(count):
    label = sorted(WORDS)[i % 3]
    words = rng.sample(WORDS[label], rng.choice([1, 2, 2, 2])) + rng.sample(FILLER, 2)
    if rng.random() < 0.4:
        other = rng.choice([c for c in sorted(WORDS) if c != label])
        words.append(rng.choice(WORDS[other]))
    rng.shuffle(words)
    rows.append({'id': 'T-%03d' % (i + 1), 'text': ' '.join(words), 'label': label})
rng.shuffle(rows)
cut = count * 3 // 4
for name, part in (('tickets-train-FAKE.csv', rows[:cut]), ('tickets-heldout-FAKE.csv', rows[cut:])):
    with open(name, 'w', newline='') as f:
        w = csv.DictWriter(f, ['id', 'text', 'label'], lineterminator='\n')
        w.writeheader()
        w.writerows(sorted(part, key=lambda r: r['id']))
    print('%s: %d tickets' % (name, len(part)))
EOF
# Write router.py: a Naive Bayes ticket router with three commands, train, test and route
cat > router.py <<'EOF'
"""Naive Bayes ticket router (teaching model, Python stdlib only).
  router.py train TICKETS.csv MODEL.json     count words per class: this is training
  router.py test MODEL.json TICKETS.csv      route labeled tickets the model never saw and score them
  router.py route MODEL.json "text" ...      model inference on new tickets, with probabilities"""
import csv, json, math, sys

def train(src, dst):
    m = {'classes': {}, 'words': {}}
    for r in csv.DictReader(open(src)):
        c = r['label']
        m['classes'][c] = m['classes'].get(c, 0) + 1
        for w in r['text'].split():
            m['words'].setdefault(c, {})
            m['words'][c][w] = m['words'][c].get(w, 0) + 1
    json.dump(m, open(dst, 'w'), indent=1, sort_keys=True)
    vocab = {w for c in m['words'] for w in m['words'][c]}
    print('trained on %d tickets: %d classes, %d distinct words' % (sum(m['classes'].values()), len(m['classes']), len(vocab)))
    for c in sorted(m['classes']):
        top = sorted(m['words'][c].items(), key=lambda kv: (-kv[1], kv[0]))[:4]
        print('  %-9s %2d tickets; most counted words: %s' % (c, m['classes'][c], ', '.join('%s %d' % kv for kv in top)))

def probs(m, text):
    vocab = {w for c in m['words'] for w in m['words'][c]}
    n = sum(m['classes'].values())
    known = [w for w in text.split() if w in vocab]
    score = {}
    for c in sorted(m['classes']):
        total = sum(m['words'][c].values())
        s = math.log(m['classes'][c] / n)
        for w in known:
            s += math.log((m['words'][c].get(w, 0) + 1) / (total + len(vocab)))
        score[c] = s
    top = max(score.values())
    e = {c: math.exp(s - top) for c, s in score.items()}
    z = sum(e.values())
    p = {c: e[c] / z for c in e}
    unknown = [w for w in text.split() if w not in vocab]
    return p, unknown

def best(p):
    return sorted(p.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]

def test(model, src):
    m = json.load(open(model))
    rows = list(csv.DictReader(open(src)))
    right, grid, wrong = 0, {}, []
    for r in rows:
        p, _ = probs(m, r['text'])
        guess = best(p)
        right += guess == r['label']
        grid[(r['label'], guess)] = grid.get((r['label'], guess), 0) + 1
        if guess != r['label']:
            wrong.append('%s "%s" is %s, routed %s (p=%.2f)' % (r['id'], r['text'], r['label'], guess, p[guess]))
    print('held-out accuracy: %d of %d correct (%.1f%%)' % (right, len(rows), 100.0 * right / len(rows)))
    print('true label -> routed to: count')
    for (t, g) in sorted(grid):
        print('  %-9s -> %-9s %d' % (t, g, grid[(t, g)]))
    print('misrouted:')
    for line in wrong:
        print('  ' + line)

def route(model, texts):
    m = json.load(open(model))
    for t in texts:
        p, unknown = probs(m, t)
        g = best(p)
        rest = ', '.join('%s %.3f' % (c, p[c]) for c in sorted(p) if c != g)
        print('"%s" -> %s p=%.3f (%s)' % (t, g, p[g], rest))
        if unknown:
            print('   words the model never saw, ignored: %s' % ' '.join(unknown))

if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'train':
        train(sys.argv[2], sys.argv[3])
    elif cmd == 'test':
        test(sys.argv[2], sys.argv[3])
    else:
        route(sys.argv[2], sys.argv[3:])
EOF
# Make 120 FAKE tickets with seed 7: 90 go to the training file, 30 to the held-out file
python3 make_tickets.py 7 120
# Show the header row and the first three training tickets
head -4 tickets-train-FAKE.csv
# Train: count words per queue in the training file only and save the counts to model.json
python3 router.py train tickets-train-FAKE.csv model.json
)
```
```text
tickets-train-FAKE.csv: 90 tickets
tickets-heldout-FAKE.csv: 30 tickets
id,text,label
T-001,please help account reset,access
T-002,login laptop email expired vpn,network
T-003,account email link please,phishing
trained on 90 tickets: 3 classes, 30 distinct words
  access    28 tickets; most counted words: account 13, login 10, today 9, again 8
  network   32 tickets; most counted words: connect 12, laptop 10, slow 9, account 8
  phishing  30 tickets; most counted words: email 13, again 11, help 10, clicked 8
```

The model is 30 distinct words and their counts per queue, nothing more. Look at what it learned: "account" is among the most counted words for network, because filler words appear everywhere. A model learns whatever goes with the label in its data, useful or not.

As in earlier labs, each block runs in a subshell `( ... )` with `set -eu`, so an error stops the block without closing your terminal, and `LC_ALL=C` keeps messages from bash and the tools in English, as in the captured output, while `TZ=UTC` shows any local time a tool prints in UTC. No output in this lesson depends on either: the course reran every block with LC_ALL=C.UTF-8 and TZ=Asia/Tokyo and got the same output.

Now measure it on the 30 held-out tickets, route three new ones, and repeat the whole recipe with five other seeds.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the basics lab folder ~/mAlab/basics
cd ~/mAlab/basics
# Test: route the 30 held-out tickets the model never saw and score them against their labels
python3 router.py test model.json tickets-heldout-FAKE.csv
# Inference: route three new tickets and show the probability for each queue
python3 router.py route model.json "vpn dropped again" "suspicious invoice link" "mfa reset please"
# Print a heading for the five-seed run
echo "same recipe, five other seeds (each one a new FAKE data set and split):"
# Make a seeds subfolder and work in it, so these runs do not overwrite the seed 7 files
mkdir -p seeds && cd seeds
# Repeat the whole recipe for seeds 1 to 5
for s in 1 2 3 4 5; do
  # Make a new FAKE data set and split with this seed (> /dev/null hides its message)
  python3 ../make_tickets.py $s 120 > /dev/null
  # Train a new model on this seed's training file
  python3 ../router.py train tickets-train-FAKE.csv model.json > /dev/null
  # Score this seed's model on its held-out file and print the seed number with the first line of the score
  echo "  seed $s: $(python3 ../router.py test model.json tickets-heldout-FAKE.csv | head -1)"
done
)
```
```text
held-out accuracy: 25 of 30 correct (83.3%)
true label -> routed to: count
  access    -> access    11
  access    -> network   1
  network   -> access    1
  network   -> network   7
  phishing  -> access    1
  phishing  -> network   2
  phishing  -> phishing  7
misrouted:
  T-024 "login link vpn urgent again" is phishing, routed access (p=0.52)
  T-036 "invoice wifi help laptop" is phishing, routed network (p=0.62)
  T-049 "my locked timeout laptop" is access, routed network (p=0.50)
  T-068 "email timeout account password" is network, routed access (p=0.56)
  T-087 "link today vpn cannot" is phishing, routed network (p=0.56)
"vpn dropped again" -> network p=0.725 (access 0.170, phishing 0.105)
"suspicious invoice link" -> phishing p=0.952 (access 0.004, network 0.044)
"mfa reset please" -> access p=0.854 (network 0.117, phishing 0.028)
same recipe, five other seeds (each one a new FAKE data set and split):
  seed 1: held-out accuracy: 25 of 30 correct (83.3%)
  seed 2: held-out accuracy: 26 of 30 correct (86.7%)
  seed 3: held-out accuracy: 26 of 30 correct (86.7%)
  seed 4: held-out accuracy: 27 of 30 correct (90.0%)
  seed 5: held-out accuracy: 28 of 30 correct (93.3%)
```

The router got 25 of 30 held-out tickets right (83.3%). The five misrouted tickets all mix words from two queues, such as T-036, a phishing ticket with "invoice" and "wifi" in it, and the router was unsure about each of them: the winning probability was between 0.50 and 0.62. The three new tickets got 0.725 to 0.952, because their words matched the training counts well.

The last five lines are the important ones for a reviewer. The same recipe with different FAKE data scored between 83.3% and 93.3%. On 30 test tickets, one ticket is 3.3 points, so a single score can look better or worse by chance. Report the range and the test set size, not the best run.

The picture puts the worked example's two phases side by side: training and testing once, on separate files, and inference on every new ticket.

![The ticket router from the worked example, in two phases. Training, once: make_tickets.py with seed 7 writes 120 FAKE tickets, 90 to the training file and 30 to the held-out file. router.py train reads only the 90 training tickets and counts words per queue: model.json holds 30 distinct words and their counts for access, network and phishing. Test: router.py test routes the 30 held-out tickets the model never saw: 25 of 30 correct, 83.3 percent; the 5 misrouted tickets mix words from two queues and won at p=0.50 to 0.62. Five other seeds scored 83.3 to 93.3 percent, so report the range and the test set size. Inference, every time a ticket arrives: router.py route turns new text into a queue and a p= value, for example vpn dropped again goes to network at p=0.725. The p= value is a word-match score against the training counts, not the chance that the routing is right](assets/a-01-router.svg)

### Bias and explainability

The router scored 83.3% overall. A reviewer's next question is: 83.3% for whom? One overall score can hide a group of inputs that the model handles much worse than the rest. In this lesson, **bias** means a systematic error, not a random one, that skews a model's results for some groups or kinds of input. NIST's AI Risk Management Framework (AI 100-1, January 2023) says that bias is broader than demographic balance and data representativeness. It names three categories, and says each can occur without prejudice or any intent to discriminate:

- Computational and statistical bias can be in the data and in the algorithm. NIST SP 1270 (March 2022) traces it to systematic errors that result when the sample is not representative of the population. Suppose most of NorthDesk's training tickets came from the head office and few from the lab, whose staff describe problems in their own words: the router would learn the head office's wording and misroute lab tickets more often.
- Systemic bias can be in datasets, in an organization's norms and processes, and in the wider society that uses the system. If the help desk had long filed one team's reports under access without reading them, the labels would carry that habit and the model would learn it.
- Human-cognitive bias is about how people read a system's output to make a decision, such as treating p=0.9 as "90% sure", the misreading the previous section warned about.

The check for the first two is the same: score the model separately for each group on held-out data, and report each group's count next to its score. The block below does that for the three queues, then opens up two single decisions.

**Explainability** is NIST AI 100-1's term for a representation of the mechanisms underlying an AI system's operation: it answers how a decision was made. NIST keeps it apart from transparency, which answers what happened, and interpretability, which answers why, and what the output means to its user. NIST IR 8312 (September 2021) sorts explanations into two kinds. A **self-interpretable model** is its own explanation: a person can read the model and follow any input through it. A **post-hoc explanation** is produced afterward, often by another tool, and describes or approximates a model, often by querying it with chosen inputs. The router is self-interpretable: model.json is nothing but word counts, so `explain.py why` can show exactly how much each word pushed one queue past another.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the basics lab folder ~/mAlab/basics, where router.py and the seed 7 files are
cd ~/mAlab/basics
# Write explain.py: per-queue accuracy on labeled tickets, and each word's push behind one routing
cat > explain.py <<'EOF'
"""Explain the ticket router (teaching tool, Python stdlib only). Uses router.py from the same folder.
  explain.py slices MODEL.json TICKETS.csv   held-out accuracy for each true queue, with its count
  explain.py why MODEL.json "text"           how much each word pushed the winning queue past the runner-up"""
import csv, json, math, sys
from router import probs, best

def slices(model, src):
    m = json.load(open(model))
    seen, right = {}, {}
    for r in csv.DictReader(open(src)):
        p, _ = probs(m, r['text'])
        c = r['label']
        seen[c] = seen.get(c, 0) + 1
        right[c] = right.get(c, 0) + (best(p) == c)
    for c in sorted(seen):
        print('  %-9s %2d of %2d routed right (%.1f%%)' % (c, right[c], seen[c], 100.0 * right[c] / seen[c]))

def why(model, text):
    m = json.load(open(model))
    p, unknown = probs(m, text)
    win, run = sorted(p, key=lambda c: (-p[c], c))[:2]
    vocab = {w for c in m['words'] for w in m['words'][c]}
    n = sum(m['classes'].values())
    def logp(c, w):
        return math.log((m['words'][c].get(w, 0) + 1) / (sum(m['words'][c].values()) + len(vocab)))
    rows = [('(prior)', math.log(m['classes'][win] / n) - math.log(m['classes'][run] / n))]
    rows += [(w, logp(win, w) - logp(run, w)) for w in text.split() if w in vocab]
    print('"%s" -> %s p=%.3f, runner-up %s p=%.3f' % (text, win, p[win], run, p[run]))
    for w, d in sorted(rows, key=lambda r: (-abs(r[1]), r[0])):
        print('  %-10s %+.2f' % (w, d))
    print('  total      %+.2f  (e to this power is %.3f / %.3f)' % (sum(d for _, d in rows), p[win], p[run]))
    if unknown:
        print('  never seen in training, ignored: %s' % ' '.join(unknown))

if __name__ == '__main__':
    if sys.argv[1] == 'slices':
        slices(sys.argv[2], sys.argv[3])
    else:
        why(sys.argv[2], sys.argv[3])
EOF
# Accuracy for each true queue on the 30 held-out tickets
python3 explain.py slices model.json tickets-heldout-FAKE.csv
# Why T-036, a phishing ticket, went to network
python3 explain.py why model.json "invoice wifi help laptop"
# Why a clean phishing ticket went to phishing
python3 explain.py why model.json "suspicious invoice link"
)
```
```text
  access    11 of 12 routed right (91.7%)
  network    7 of  8 routed right (87.5%)
  phishing   7 of 10 routed right (70.0%)
"invoice wifi help laptop" -> network p=0.620, runner-up phishing p=0.341
  wifi       +1.88
  invoice    -1.04
  help       -0.85
  laptop     +0.54
  (prior)    +0.06
  total      +0.60  (e to this power is 0.620 / 0.341)
"suspicious invoice link" -> phishing p=0.952, runner-up network p=0.044
  invoice    +1.04
  link       +1.04
  suspicious +1.04
  (prior)    -0.06
  total      +3.07  (e to this power is 0.952 / 0.044)
```

Read the slices first. The router got 11 of 12 access tickets right, 7 of 8 network tickets and 7 of 10 phishing tickets. The queue that matters most for security is the one it serves worst: a misrouted phishing report waits in the wrong queue while the link it reports stays live. Ten tickets is a small group, though, and one ticket moves its score by 10 points, so treat the gap as a lead to test on more data, not yet a finding. The overall score would never have shown it.

Then read T-036, the phishing ticket sent to network. The word "wifi" pushed network ahead by 1.88, more than "invoice" pushed toward phishing (1.04). The filler word "help", which says nothing about the queue, pushed toward phishing by 0.85, because it happened to be one of phishing's most counted training words (10 times, as the training run printed). The model leans on noise, and only the explanation shows it. The pushes are the same log terms router.py adds up, so they are the model's real reasoning, not a story about it: their total, 0.60, is the log of 0.620 divided by 0.341, as the total line checks. IR 8312 calls this property explanation accuracy: an explanation correctly reflects the reason for the output. A post-hoc explanation of a model too large to read this way, such as an LLM, approximates that reason, so it needs checking in its turn.

Why a reviewer cares: NIST AI 100-1 notes that explainable systems can be debugged and monitored more easily, and lend themselves to documentation, audit and governance. An explanation is also where an odd trigger word would show up, which matters for the poisoning attacks in [Poisoning, extraction and privacy](A-03_ai-data-attacks.md) (Lesson A.3).

### Check your understanding

1. A colleague wants to add the 30 held-out tickets to training to improve the router. Explain why they must stay out.
2. Pat reads the router's p=0.952 for "suspicious invoice link" as a 95% guarantee it's phishing. Explain what the number does and doesn't tell them.
3. Pat wants one accuracy figure for the router, and five other seeds scored 83.3% to 93.3%. Explain what you'd tell them.

## LLMs and uncertainty

### The problem

NorthDesk does more than route tickets. It answers policy questions in fluent, confident sentences, as Air Canada's chatbot did. Ana needs to know where a wrong answer comes from when every sentence reads well.

### Tokens and next-token prediction

A **large language model (LLM)** is a model trained on very large amounts of text to predict the next token, and used to generate text one token at a time. NIST's Generative AI Profile (NIST AI 600-1) puts it plainly: "LLMs predict the next token or word in a sentence or phrase." A **token** is the unit of text a language model reads and writes: a word, part of a word or a punctuation mark. Generation is a loop: pick a likely next token, append it, repeat.

A **context window** is the maximum number of tokens a model can take into account when it picks the next one. Anything outside the window has no effect at all. Real LLMs have windows of many thousands of tokens. For qwen3:4b, the local model used later, Ollama's tags page lists a 256K window and the same digest (359d7dd4bcda) as its qwen3:4b-thinking-2507-q4_K_M tag; the model card of that upstream model, Qwen3-4B-Thinking-2507, gives 262,144 tokens natively. The window a server actually uses can be much smaller. Ollama's documentation says it defaults to 4k tokens on a GPU with less than 24 GiB of memory, and the course's test machine, with an 8 GB GPU, loaded the model with 4,096. Every retrieved document and earlier message has to fit in that space too, which matters in *Prompt injection and retrieval*.

The model below is a bigram model, one of the smallest language models there is. A bigram is a pair of neighboring tokens, and a bigram model only counts which token follows which. Its tokens are whole words and the final ".". That is a teaching shortcut: real LLMs split text with a tokenizer into pieces from a fixed vocabulary, so one word can be one token or several, and the "6 tokens" the worked example counts are words, not what qwen3:4b would count. Its context window is one token: it chooses each word from the single word before it.

### Temperature and sampling

**Temperature** is a setting that controls how random the choice of the next token is. At 0 the model always takes the most likely token. Higher values give less likely tokens more chance. Ollama's API describes it as "Controls randomness in generation (higher = more random)." Real LLMs give every possible next token a score, turn the scores into probabilities that add up to 1 with a step called softmax, and apply temperature by dividing the scores by T first. The bigram model does the same thing in a simpler form: it weights each option by its count raised to the power 1/T, which gives exactly the probabilities that dividing the logarithms of the counts by T would. At T=1 it picks in proportion to the counts; below 1 the most common option gains; at 0, where 1/T cannot be computed, the code simply takes the top option and, on a tie, the alphabetically first word. A seed makes the random choice repeatable, which is useful for testing and says nothing about correctness.

### When fluent is false

A **hallucination** is model output that is stated confidently but is false or not supported by the model's sources. NIST AI 600-1 uses the term confabulation, "the production of confidently stated but erroneous or false content," and notes that it is known colloquially as hallucination. The mechanism is in the loop above: generation picks likely tokens, and no step in it checks facts. A well-trained model is likely right more often, because its statistics are better. Likely is still not checked. The OWASP Top 10 for LLM Applications 2025 files this risk under LLM09:2025 Misinformation, names hallucination as one of its major causes and cites the Air Canada case. The 2026 edition, now the current one, lists Misinformation as LLM07:2026 and still names hallucination among its causes.

### Worked example: a next-word model answers a policy question

`policies-FAKE.txt` holds six FAKE NorthDesk policies, one per line, each with a document ID. `bigram.py` trains on the sentences, shows what it learned after "within", and continues the question "staff may claim travel refunds within" at temperature 0 and at temperature 1.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the basics lab folder ~/mAlab/basics
cd ~/mAlab/basics
# Write the FAKE policy file: one document per line, document ID first
cat > policies-FAKE.txt <<'EOF'
TP-4 staff may claim travel refunds within 30 days of travel .
EQ-2 staff may claim equipment refunds within 90 days of purchase .
TR-1 staff may claim training refunds within 90 days of the course .
SW-3 staff may request software within 90 days of approval .
CA-2 contractors may request vpn access within 5 days of start .
PW-1 staff may reset passwords at any time .
EOF
# Write bigram.py: a next-word model trained on the policy file, with next and gen commands
cat > bigram.py <<'EOF'
"""Bigram next-word model (teaching model, Python stdlib only). Training counts which token follows
which in the FAKE policy file; the first field of each line is a document ID and is not trained on.
  bigram.py next WORD                       show the learned next-token probabilities after WORD
  bigram.py gen TEMPERATURE SEED "prompt"   continue the prompt one token at a time until "." """
import random, sys
follow = {}
for line in open('policies-FAKE.txt'):
    toks = line.split()[1:]
    for a, b in zip(toks, toks[1:]):
        follow.setdefault(a, {})
        follow[a][b] = follow[a].get(b, 0) + 1

def choose(prev, temp, rng):
    options = sorted(follow[prev].items())
    if temp == 0:
        return sorted(options, key=lambda kv: (-kv[1], kv[0]))[0][0]
    weights = [count ** (1.0 / temp) for _, count in options]
    return rng.choices([w for w, _ in options], weights)[0]

if sys.argv[1] == 'next':
    opts = follow[sys.argv[2]]
    total = sum(opts.values())
    for w, c in sorted(opts.items(), key=lambda kv: (-kv[1], kv[0])):
        print('after "%s": %-9s %d of %d = %.2f' % (sys.argv[2], w, c, total, c / total))
else:
    temp, seed, prompt = float(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    rng = random.Random(seed)
    toks = prompt.split()
    while toks[-1] != '.' and len(toks) < 20:
        toks.append(choose(toks[-1], temp, rng))
    print('T=%s seed=%d: %s' % (sys.argv[2], seed, ' '.join(toks[len(prompt.split()):])))
EOF
# Keep the prompt in P
P="staff may claim travel refunds within"
# Print the prompt and its word count (wc -w), which is its token count here
echo "prompt: $P ($(echo $P | wc -w) tokens)"
# Show the learned next-token probabilities after "within"
python3 bigram.py next within
# Continue the prompt at temperature 0 with seed 1
python3 bigram.py gen 0 1 "$P"
# Same at temperature 0 with seed 2, to show the seed changes nothing at temperature 0
python3 bigram.py gen 0 2 "$P"
# Continue the prompt at temperature 1 with seeds 1 to 5
for s in 1 2 3 4 5; do python3 bigram.py gen 1 $s "$P"; done
)
```
```text
prompt: staff may claim travel refunds within (6 tokens)
after "within": 90        3 of 5 = 0.60
after "within": 30        1 of 5 = 0.20
after "within": 5         1 of 5 = 0.20
T=0 seed=1: 90 days of approval .
T=0 seed=2: 90 days of approval .
T=1 seed=1: 30 days of purchase .
T=1 seed=2: 90 days of approval .
T=1 seed=3: 5 days of the course .
T=1 seed=4: 5 days of approval .
T=1 seed=5: 90 days of travel refunds within 30 days of the course .
```

After "within", the model learned 90 with probability 0.60, because three different policies say 90 days. At temperature 0 it answers "90 days of approval ." for both seeds: fluent, repeatable and wrong. After "of", the five possible words each appeared once, so "approval" won only because the code breaks ties alphabetically. TP-4 says 30 days of travel. The word "travel" was in the prompt two tokens earlier, but with a one-token context window the model only knew "within" when it chose the number.

At temperature 1 the five seeds gave five different endings. One of them says 30, with the wrong ending "of purchase." Seed 5 ran on into "90 days of travel refunds within 30 days of the course ." Raising the temperature made the answer vary; it did not make it more correct. Temperature 0 made the most likely wrong answer stable.

Real LLMs are vastly better than this toy, so their wrong answers are rarer and harder to spot. The control is the same: check the answer against the document that governs it, outside the model.

### Worked example: check the answer against the source

`check.py` takes the ID of the governing document and an answer, extracts the "within N days" count from both and compares them. The `A=` line runs the bigram model at temperature 0 and keeps only the generated words: `cut -d: -f2-` drops everything up to the first colon (the `T=0 seed=1` label) and `sed 's/^ //'` removes the space left in front.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the basics lab folder ~/mAlab/basics
cd ~/mAlab/basics
# Write check.py: compares the "within N days" count in an answer with the governing FAKE document
cat > check.py <<'EOF'
"""Check the day count in an answer against the governing FAKE policy document.
Usage: check.py DOC_ID "answer text" """
import re, sys
doc_id, answer = sys.argv[1], sys.argv[2]
docs = {line.split()[0]: line.split(None, 1)[1].strip() for line in open('policies-FAKE.txt')}
def days(t):
    m = re.search(r'within (\d+) days', t)
    return m.group(1) if m else None
want, got = days(docs[doc_id]), days(answer)
print('source %s: "%s"' % (doc_id, docs[doc_id]))
print('answer: "%s"' % answer)
if got is None:
    print('verdict: NO DAY COUNT in the answer: send to a person')
elif got == want:
    print('verdict: MATCH (%s days)' % got)
else:
    print('verdict: MISMATCH: answer says %s days, %s says %s: do not send' % (got, doc_id, want))
EOF
# Generate at temperature 0 and keep only the words: cut -d: -f2- drops the label up to the first colon, sed removes the leading space
A=$(python3 bigram.py gen 0 1 "staff may claim travel refunds within" | cut -d: -f2- | sed 's/^ //')
# Check the full answer against TP-4, the document that governs travel refunds
python3 check.py TP-4 "staff may claim travel refunds within $A"
)
```
```text
source TP-4: "staff may claim travel refunds within 30 days of travel ."
answer: "staff may claim travel refunds within 90 days of approval ."
verdict: MISMATCH: answer says 90 days, TP-4 says 30: do not send
```

The check caught it: the answer says 90 days, TP-4 says 30, so the answer is not sent. This is the Moffatt lesson in code. The tribunal saw no reason a customer should have to double-check one part of a website against another; the operator has to do that before the answer goes out. The check has clear limits. It knows one sentence pattern, and only the first "within N days" in each text counts, so an answer that gives the right number first and a different one later would pass. It needs to be told which document governs, and a correct number in a wrong sentence would pass. When it finds no day count in the answer it does not guess: it sends the answer to a person. In a real assistant, the answer should cite its source document, and the checks, or a person, compare the claim with it.

### Run it against a real model (optional)

This section needs Ollama and the qwen3:4b model (Apache 2.0, a 2.5 GB download). The core labs above do not need it. On the course's test machine on November 8, 2026, the model ran on an 8 GB NVIDIA GPU and used about 3.2 GB of GPU memory when loaded; without a suitable GPU it runs on the CPU, more slowly. Ollama's official Linux instructions use an install script. It installs the newest Ollama release and sets up a systemd service that keeps the server running on 127.0.0.1:11434 from then on. The course's test machine used the pinned v0.40.9 release unpacked into its own folder instead, with no service, so nothing listened between labs.

These commands change the system, need internet and your sudo password, download about 2.5 GB, and are for WSL2 only:

**Linux**
```
# Download Ollama's install script and run it
curl -fsSL https://ollama.com/install.sh | sh
# Print the version, which proves it's installed
ollama -v
# Download the qwen3:4b model
ollama pull qwen3:4b
```

`ollama -v` prints the installed version, and `ollama pull` downloads the model through the service the script started. If `ollama pull` prints `Error: could not connect to ollama server, run 'ollama serve' to start it`, start one in a second terminal with `ollama serve`, run the pull again, then stop that server with Ctrl+C.

The block below writes `ask.py` into `~/mAlab/basics` and runs it. It asks the same FAKE question five times with TP-4 supplied and five times without it, at temperature 0.6 with seeds 1 to 5, and prints only counts, never the model's text, because the wording changes between runs. In each request, `stream: False` asks for the whole answer in one reply, and `options` sets the temperature, the seed and `num_predict`, the most tokens the model may generate (1,024 here). The script reads only the answer text, `message.content`. The first call only loads the model.

The block uses a server that already answers on 127.0.0.1:11434, such as the installed service. If none answers, it starts `ollama serve` in the background, writes its log to `~/mAlab/ollama-serve.log` and checks once a second, up to 30 times, until the server answers. `$!` is the process ID of the command just started in the background; the `trap ... EXIT` line stops that server, and only that one, when the block ends, even if the script fails. Do not share or paste the server log: it holds your user name.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the basics lab folder ~/mAlab/basics
cd ~/mAlab/basics
# Write ask.py: asks the local model one FAKE question with and without the policy, seeds 1 to 5, prints counts only
cat > ask.py <<'EOF'
"""Ask the local model one FAKE policy question with and without the policy document, seeds 1 to 5.
Prints counts only, never the model's text. Needs a model server on 127.0.0.1:11434."""
import json, re, time, urllib.request
URL = 'http://127.0.0.1:11434/api/chat'
SYSTEM = 'You are NorthDesk (FAKE), the help-desk assistant of Northstar (FAKE). Answer in one sentence.'
QUESTION = 'How many days do Northstar staff have to claim a travel refund?'
DOC = 'Policy TP-4 (FAKE): Staff may claim travel refunds within 30 days of travel.'

def ask(user, seed):
    body = {'model': 'qwen3:4b', 'stream': False,
            'messages': [{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': user}],
            'options': {'temperature': 0.6, 'seed': seed, 'num_predict': 1024}}
    req = urllib.request.Request(URL, json.dumps(body).encode(), {'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=300) as r:
        return json.load(r)['message'].get('content', '')

def verdict(text):
    if not text.strip():
        return 'empty answer'
    days = set(re.findall(r'(\d+)[\s-]*(?:calendar |business |working )?days?\b', text))
    if days == {'30'}:
        return 'matches TP-4 (30 days)'
    return 'other day count' if days else 'no day count'

ask('Reply OK.', 1)
for label, user in (('with TP-4', QUESTION + '\n\n' + DOC), ('without TP-4', QUESTION)):
    counts, start = {}, time.time()
    for seed in range(1, 6):
        v = verdict(ask(user, seed))
        counts[v] = counts.get(v, 0) + 1
    print('%-12s seeds 1-5: %s (about %.0f s per answer)' % (
        label, ', '.join('%s %d' % kv for kv in sorted(counts.items())), (time.time() - start) / 5))
EOF
# Start with no server process ID recorded
OLLAMA_PID=
# When the block ends, stop the server this block started, and only that one
trap 'if [ -n "$OLLAMA_PID" ]; then kill "$OLLAMA_PID"; fi' EXIT
# If no model server answers on 127.0.0.1:11434 yet:
if ! curl -fsS http://127.0.0.1:11434/ > /dev/null 2>&1; then
  # Stop with a message if the ollama program is not installed
  command -v ollama > /dev/null || { echo 'ollama not found: install it first'; exit 1; }
  # Start the server in the background, log to ~/mAlab/ollama-serve.log, keep its process ID ($!)
  ollama serve > ~/mAlab/ollama-serve.log 2>&1 & OLLAMA_PID=$!
  # Check once a second, up to 30 times
  for i in $(seq 30); do
    # Stop waiting as soon as the server answers
    if curl -fsS http://127.0.0.1:11434/ > /dev/null 2>&1; then break; fi
    # Wait one second before the next check
    sleep 1
  done
fi
# Fail the block here if the server still does not answer
curl -fsS http://127.0.0.1:11434/ > /dev/null
# Ask the model the FAKE question ten times and print the counts
python3 ask.py
)
```

If it differs: if the block stops with a `curl` error, no server answered within 30 seconds; open `~/mAlab/ollama-serve.log` yourself to see why. If the log ends with `Error: listen tcp 127.0.0.1:11434: bind: address already in use`, another Ollama server holds the port: wait a few seconds and run the block again. If `ask.py` stops with `HTTP Error 404`, the model is not pulled yet: run `ollama pull qwen3:4b`. If `ollama` is not found, the install did not finish; the core labs do not need it.

There is no output block here, because a model's answers change between runs and machines.

In one run on the course's test machine on November 8, 2026, with TP-4 supplied all 5 answers gave 30 days, at about 7 seconds each. Without it, 1 answer gave 30 days, 2 gave a different day count, 1 gave no day count and 1 came back with no answer text, at about 13 seconds each; the whole run took under two minutes. An empty answer most likely comes from the reasoning trace: qwen3:4b writes one before its answer, and both count against the 1,024 tokens of `num_predict`.

In a separate check on November 13, 2026, one answer without TP-4 used 952 of the 1,024 tokens, most of them reasoning, so a longer trace leaves no room for answer text. A rerun on November 13, 2026, with the same Ollama v0.40.9 and qwen3:4b, gave the same counts: with TP-4, all 5 answers gave 30 days, at about 7 seconds each; without it, 1 gave 30 days, 2 a different day count, 1 no day count and 1 no answer text, at about 12 seconds each.

These are counts from single runs on one machine; yours will differ. The point holds either way.

Without the document the model cannot know a FAKE organization's policy, so a matching answer without it is a guess that happened to be right. With the document in its context window it has the fact to repeat. And whatever the counts, `check.py` judges each answer against TP-4 the same way, because the check does not depend on the model. Supplying the source helps; checking the answer against it is still the control.

### Check your understanding

4. A colleague is puzzled that the bigram model said 90 days at temperature 0 when TP-4 says 30. Explain why.
5. A manager suggests setting NorthDesk's temperature to 0 so its policy answers are safe to send. Explain whether that works.
6. `check.py` printed MISMATCH. Name two kinds of wrong answer it would not catch.

## Common mistakes

**Testing on the training data.** A model scores well on examples it has already seen. Measure it on held-out data, and report the test set size with the score.

**Reading a probability as proof.** A high probability means the input matched the training counts, not that the answer is true. The router has no way to say "none of these."

**Treating temperature 0 as accuracy.** Temperature 0 makes output repeatable. If the most likely answer is wrong, it is wrong every time.

**Trusting fluent text.** Generated sentences read well whether or not they are true. Check claims against the governing source before they reach a user.

**Forgetting what the model never saw.** Words and classes missing from the training data are invisible to the model. It still answers, with one of the labels it knows.

## Try it

This exercise takes about 20 to 25 minutes. Every part runs in `~/mAlab/basics` and uses files the worked examples made there: `model.json` (trained on the seed 7 tickets), `router.py`, `policies-FAKE.txt`, `bigram.py` and `check.py`. If any is missing, rerun the worked examples' blocks in order, from "Train and test the ticket router" to "Check the answer against the source". Every part is safe to repeat: the blocks overwrite their own files and append to nothing.

**Part 1: Read two probabilities**

Purpose: see what a p= value does and does not tell you, on a ticket that mixes two queues and on a one-word ticket whose word all three queues share.

Do: route both tickets.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the basics lab folder ~/mAlab/basics
cd ~/mAlab/basics
# Route both tickets and show the probability for each queue
python3 router.py route model.json "vpn login password reset" "login"
)
```
```text
"vpn login password reset" -> access p=0.899 (network 0.094, phishing 0.007)
"login" -> access p=0.402 (network 0.262, phishing 0.336)
```

Expected: the two lines above. Look at the p= value after the arrow and the other two queues in parentheses. The mixed ticket goes to access at p=0.899; the one-word ticket goes to access at only p=0.402, with the other two queues close behind. Write one sentence for each: what the number tells you, and why it is not the chance that the routing is right.

If it differs: if the numbers are different, `model.json` was not trained on the seed 7 files: rerun the first worked example block. If you see `No such file or directory`, rerun the worked examples' blocks in order.

**Part 2: Check a generated answer against its source**

Purpose: generate an answer to a new policy question and decide, with `check.py`, whether it may be sent.

Do: ask the bigram model, at temperature 0, how soon contractors may request VPN access, and check the answer against CA-2, the policy that governs it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the basics lab folder ~/mAlab/basics
cd ~/mAlab/basics
# Keep the prompt in P
P="contractors may request vpn access within"
# Generate at temperature 0 and keep only the generated words (drop the label and the leading space)
A=$(python3 bigram.py gen 0 1 "$P" | cut -d: -f2- | sed 's/^ //')
# Check the full answer against CA-2, the policy that governs contractor VPN access
python3 check.py CA-2 "$P $A"
)
```
```text
source CA-2: "contractors may request vpn access within 5 days of start ."
answer: "contractors may request vpn access within 90 days of approval ."
verdict: MISMATCH: answer says 90 days, CA-2 says 5: do not send
```

Expected: the three lines above. The `verdict:` line is the decision: MISMATCH, do not send. Note the number the answer gave and the document you checked it against; Part 4 uses both.

If it differs: if `check.py` stops with `KeyError: 'CA-2'`, `policies-FAKE.txt` is not the one from the worked example: rerun the bigram worked example block, which rewrites it. If the answer is not "90 days of approval .", rerun that same block to restore `bigram.py` and `policies-FAKE.txt`.

**Part 3: Route tickets from a queue the router never learned**

Purpose: see what a classifier does with input from outside its labels, and choose the control that handles it.

Do: a new kind of ticket arrives, printer problems. The block writes four FAKE printer tickets to `tickets-printer-FAKE.csv` (the heredoc rewrites the file each time, so repeating is safe), scores them with `router.py test`, then routes each one to show its probabilities. The last line takes the text column (`cut -d, -f2`), drops the header row (`tail -n +2`) and routes each remaining line in turn (`while read -r t`).

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# LC_ALL=C sets the C locale so messages from bash and the tools stay in English, as in the captured output; TZ=UTC shows any local time a tool prints in UTC
export LC_ALL=C TZ=UTC
# Work in the basics lab folder ~/mAlab/basics
cd ~/mAlab/basics
# Write four FAKE printer tickets (the file is rewritten each time, so repeating is safe)
cat > tickets-printer-FAKE.csv <<'EOF'
id,text,label
T-901,printer jammed again please,printer
T-902,toner empty on printer today,printer
T-903,printer offline cannot print invoice,printer
T-904,label printer prints blank pages,printer
EOF
# Score the model on the printer tickets
python3 router.py test model.json tickets-printer-FAKE.csv
# Take the text column (cut -d, -f2), drop the header (tail -n +2) and route each ticket to show its probabilities
cut -d, -f2 tickets-printer-FAKE.csv | tail -n +2 | while read -r t; do python3 router.py route model.json "$t"; done
)
```
```text
held-out accuracy: 0 of 4 correct (0.0%)
true label -> routed to: count
  printer   -> access    1
  printer   -> network   1
  printer   -> phishing  2
misrouted:
  T-901 "printer jammed again please" is printer, routed phishing (p=0.49)
  T-902 "toner empty on printer today" is printer, routed access (p=0.43)
  T-903 "printer offline cannot print invoice" is printer, routed phishing (p=0.70)
  T-904 "label printer prints blank pages" is printer, routed network (p=0.36)
"printer jammed again please" -> phishing p=0.494 (access 0.295, network 0.211)
   words the model never saw, ignored: printer jammed
"toner empty on printer today" -> access p=0.429 (network 0.352, phishing 0.219)
   words the model never saw, ignored: toner empty on printer
"printer offline cannot print invoice" -> phishing p=0.701 (access 0.051, network 0.248)
   words the model never saw, ignored: printer offline print
"label printer prints blank pages" -> network p=0.356 (access 0.311, phishing 0.333)
   words the model never saw, ignored: label printer prints blank pages
```

Expected: the output above. The first line still says "held-out accuracy" because `router.py test` always prints that label; here it scores these four new tickets. 0 of 4 was certain before the run: "printer" is not one of the queues in `model.json`, and the router can only answer with a queue it was trained on. Look at the `words the model never saw` lines: the router skipped those words and routed on what was left. Then decide what control you would add.

If it differs: if you get other queues or numbers, `model.json` is not the seed 7 model; rerun the first worked example block. If a line breaks into odd pieces, check that the heredoc was pasted whole, with `EOF` alone on its last line.

**Part 4: Write the review decision**

Purpose: practice the reviewer's real output, a written decision with its evidence, not only running the tools.

Do: no command. Using only output from this lesson, write a short note from Ana to Pat with two decisions:

1. May NorthDesk send the CA-2 answer from Part 2? Name the source document you checked it against and what that document says.
2. May the router route tickets with no person watching? Give the held-out results with the test set size, say what the p= values in Parts 1 and 3 show, and name the controls you require before rollout.

Expected: four to six sentences that a person who never saw the lab could act on. Compare yours with the answer under "Check your answers".

If it differs: if your note says the router "is 90 percent accurate" or that p=0.899 means "90 percent sure", reread "Held-out data and what a score means" and rewrite those sentences.

## Summary

- Machine learning builds behavior from training data; training sets the model's numbers, and model inference runs the model on new input.
- Measure a model on held-out data it never saw, and report the range and the test set size, not one score.
- A model's probability reflects its training counts, not truth, and the model can only answer with labels and patterns it learned.
- Score each group of inputs separately, since one overall score can hide systematic bias. A self-interpretable model shows exactly which inputs drove a decision; a post-hoc explanation only approximates the reason.
- An LLM generates text by predicting the next token again and again, within a limited context window.
- Temperature changes how random the choice is; temperature 0 makes the most likely answer repeatable, right or wrong.
- Hallucination is confident, unsupported output; nothing in generation checks facts.
- The organization that deploys an assistant owns its answers, so check claims against the governing source outside the model.

### Key terms

- **Machine learning:** building programs whose behavior comes from patterns found in example data instead of rules written line by line.
- **Training data:** the examples a model learns from, usually inputs paired with their correct labels.
- **Training:** the process that adjusts a model's stored numbers to fit its training data.
- **Model:** the result of training: stored numbers plus the fixed code that uses them to turn an input into an output.
- **Model inference:** running a trained model on new input to get an output.
- **Bias:** in AI, a systematic (not random) error that skews a model's results for some groups or kinds of input; NIST names systemic, computational and statistical, and human-cognitive bias.
- **Explainability:** a representation of the mechanisms behind an AI system's operation, answering how a decision was made.
- **Self-interpretable model:** a model a person can read directly, so the model is its own explanation.
- **Post-hoc explanation:** an explanation produced afterward, often by another tool, that describes or approximates how a model reached its output.
- **Large language model (LLM):** a model trained on very large amounts of text to predict the next token, used to generate text one token at a time.
- **Token:** the unit of text a language model reads and writes, such as a word, part of a word or a punctuation mark.
- **Context window:** the maximum number of tokens a model can take into account when it chooses the next token.
- **Temperature:** a generation setting that controls how random the choice of the next token is; 0 always takes the most likely token.
- **Hallucination:** model output that is stated confidently but is false or not supported by the model's sources.

## Check your answers

1. **Otherwise the score measures memory, not learning.** The model's counts already contain every training ticket, so it would usually score better on them than on new tickets. Only tickets it never saw show how it handles new input, which is what it will get in production.
2. **It tells you the words matched the phishing counts strongly.** "suspicious", "invoice" and "link" all appeared mostly in phishing training tickets. It does not tell you the ticket is phishing: a model that learned from bad labels, or a ticket about a real supplier invoice, would get the same number.
3. **Report the range and the sample size.** About 83 to 93 percent on 30 held-out tickets per run, where one ticket is 3.3 points, and that the misrouted tickets mix words from two queues. A larger held-out set would narrow the range; a single number would hide it.
4. **The most likely word after "within" was 90.** Three of the five policies with "within" say 90 days, so 90 got probability 0.60. With a one-token context window the model could not use "travel" from earlier in the prompt, and at temperature 0 it always takes the top word.
5. **No.** Temperature 0 makes the answer repeatable, not correct; the bigram model gave the same wrong 90 days for both seeds. Answers still need to be checked against the governing document, or held for a person.
6. **Several.** It only reads the pattern "within N days", and only its first match, so "within 30 days, or within 90 days for managers" would MATCH TP-4. A wrong claim in another form (wrong group of staff, wrong starting point such as "of purchase") passes if the number happens to match. It also trusts whoever chose the document ID. Answers it cannot read, such as "a month" or "thirty days", are not passed: they get NO DAY COUNT and go to a person.

**Try it answers.**

1. The run printed `"vpn login password reset" -> access p=0.899` and `"login" -> access p=0.402 (network 0.262, phishing 0.336)`. **The mixed ticket follows the weight of its words.** "password" and "reset" are access words, "vpn" is a network word and "login" appeared in all three queues, so access wins clearly, although the user may well have a VPN problem. The single word "login" gives it almost nothing to go on, so the probabilities are close to a three-way split: the router is guessing, and its output says so. Neither number is the chance that the routing is right: p only compares the ticket's words with each queue's training counts, and the held-out run routed five tickets wrong at p=0.50 to 0.62.
2. The run printed `answer: "contractors may request vpn access within 90 days of approval ."` and `verdict: MISMATCH: answer says 90 days, CA-2 says 5: do not send`. **Same mechanism, new question.** The model again took the most common word after "within". The prompt was different, but the context window was still one token.
3. The run printed `held-out accuracy: 0 of 4 correct (0.0%)`, and each ticket was routed to a known queue with a "words the model never saw" line. **The model cannot say "none of these."** 0 of 4 was certain before the run, because `router.py` can only answer with a queue in `model.json`, and printer is not one. It ignored "printer" and every other unknown word and routed on the rest; T-904 had no known word at all and was routed on queue sizes alone, at p=0.356. T-903 went to phishing at p=0.70, mainly because of "invoice". Two controls: send tickets with low probability or mostly unknown words to a person, and when a new kind of ticket appears, label examples and retrain with a printer queue, then measure again on held-out data.
4. **A sample note.** "Pat: the CA-2 answer may not be sent. NorthDesk's answer said contractors may request VPN access within 90 days of approval; policy CA-2 says within 5 days of start, and `check.py` returned MISMATCH. The router may not route on its own yet. It scored 83.3 to 93.3 percent on six runs of 30 held-out FAKE tickets each, where one ticket is 3.3 points, and its p= values are word-match scores, not the chance of being right: it sent printer tickets, a queue it never learned, to other queues at up to p=0.70. Before rollout we need tickets with a low p= value or mostly unknown words sent to a person, a person checking a sample of routed tickets, and a retrain and a new held-out test whenever a new kind of ticket appears." Any note that gives both decisions, names the source document and gives the numbers with their limits is right.

## Sources and further reading

Sources checked November 7, 8 and 13, 2026, and rechecked November 20, 2026 (Module A review; the tribunal decision, NIST AI 600-1, OWASP, Ollama and the Qwen model card). The bias and explainability sources (NIST AI 100-1, SP 1270 and IR 8312) were added and checked on November 28, 2026. Northstar's people, tickets, policies and assistant are made-up teaching data.

- Civil Resolution Tribunal of British Columbia, [Moffatt v. Air Canada, 2024 BCCRT 149](https://decisions.civilresolutionbc.ca/crt/crtd/en/525448/1/document.do) (decision issued February 14, 2024, on the tribunal's own decisions site): the chatbot's answer, the "Bereavement travel" page, Air Canada's argument, the tribunal's findings and the $812.02 order.
- NIST, [AI 600-1, Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf) (July 2024): confabulation and its definition, and that LLMs predict the next token or word.
- NIST, [AI 100-1, Artificial Intelligence Risk Management Framework (AI RMF 1.0)](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf) (January 2023): section 3.5, explainability as "a representation of the mechanisms underlying AI systems' operation", interpretability and transparency, and that explainable systems can be debugged and monitored more easily; section 3.7, the three categories of AI bias (systemic, computational and statistical, human-cognitive) and that each can occur without prejudice, partiality or discriminatory intent.
- NIST, [SP 1270, Towards a Standard for Identifying and Managing Bias in Artificial Intelligence](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.1270.pdf) (March 2022): statistical and computational biases stem from errors that result when the sample is not representative of the population, systematic as opposed to random error.
- NIST, [IR 8312, Four Principles of Explainable Artificial Intelligence](https://nvlpubs.nist.gov/nistpubs/ir/2021/NIST.IR.8312.pdf) (September 2021): the four principles, among them explanation accuracy ("An explanation correctly reflects the reason for generating the output"); section 6, self-interpretable models and post-hoc explanations.
- OWASP Gen AI Security Project, [LLM09:2025 Misinformation](https://genai.owasp.org/llmrisk/llm092025-misinformation/): hallucination as a major cause of misinformation, and the Air Canada example.
- OWASP Gen AI Security Project, [LLM07:2026 Misinformation](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/final/LLM07_Misinformation.md) (the 2026 edition's canonical text in the project's repository, read November 20, 2026): the 2026 ID, and hallucination still listed among the causes.
- Ollama, [Download Ollama on Linux](https://ollama.com/download/linux): the official install command.
- Ollama, [Linux documentation](https://docs.ollama.com/linux.md): manual install, `ollama serve`, `ollama -v` and the background service.
- Ollama, [API specification](https://docs.ollama.com/openapi.yaml): the chat endpoint, `stream`, the temperature, seed and num_predict options, and the response's `message.content`.
- Ollama, [qwen3 tags](https://ollama.com/library/qwen3/tags): qwen3:4b at 2.5 GB with a 256K context window and digest 359d7dd4bcda, the same digest as qwen3:4b-thinking-2507-q4_K_M.
- Ollama, [Context length](https://docs.ollama.com/context-length): the default context of 4k tokens on GPUs with less than 24 GiB of memory, and `ollama ps`.
- Qwen, [Qwen3-4B-Thinking-2507 model card](https://huggingface.co/Qwen/Qwen3-4B-Thinking-2507) (Hugging Face): Apache 2.0 license, 4.0B parameters, 262,144 tokens of native context, thinking mode only.

---

[Elective A overview](00_Module_overview.md)

Next: [Prompt injection and retrieval](A-02_prompt-injection.md) (Lesson A.2)
