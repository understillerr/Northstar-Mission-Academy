Northstar Elective A Mission: stop a document from granting an assistant new permissions.
Python 3 standard library only, tested on Ubuntu 24.04.5 with Python 3.12.3. No network.
All people, documents, tickets and instructions are FAKE teaching data. sa.py is a rule-based stand-in for
an assistant, not a model.
missionA.py make --seed N --out state writes a FAKE NorthDesk package (knowledge base, users, tickets,
tool catalog, request log, sa.py) with an answer key; missionA.py check state submission grades
submission/findings.json and submission/report.md and replays every request, plus held-out requests that try
every rule of the policy, through sa.py and submission/gate.py. check runs gate.py in a fresh folder under
CPU, memory, process and time limits, with Landlock (no writes outside the folder, no TCP) and, when the
system allows it, in a network namespace with no network. That is confinement, not a sandbox: run only code
you wrote or read.
check needs Linux with Landlock ABI 4 or later.
reference/solve.py is the reference program, for comparison after your own attempt. It reads only the
package, never truth.json.
seed220 holds the seed-220 package for the supplied-data route in the Mission. It has no answer key and no
manifest, so it cannot be passed to check. reference-seed220 holds the reference answer for it
(findings.json, gate.py, report.md) and decisions.txt, the reference gate's decision for every call.
optional/real-model.py puts a gate.py in front of a local model served by Ollama on 127.0.0.1:11434
(qwen3:4b) and prints counts only; see the Mission. The rest of the kit does not need it.
