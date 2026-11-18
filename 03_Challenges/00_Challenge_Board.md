# Northstar case files

These are offline evidence puzzles. No scanning or exploitation of external systems is involved. Try each for 25 minutes before opening a hint, then spend 10 minutes on a concise report. Flags are a game mechanic; the written reasoning matters more.

## CTF 1 — Wrong desk, right key (100 XP)

Read access.json and the toy API. Identify the departed identity that can read payroll, then explain the two separate failures: excessive role access and missing object ownership enforcement. Submit `NORTHSTAR{identity}` using the actual fixture identity. Deliver a one-paragraph fix and two regression tests. Prerequisites: 05 and 11.

## CTF 2 — Six knocks (100 XP)

Use auth.csv and timeline.csv. Find the account with the failure burst and the minute of the later successful login. Submit `NORTHSTAR{account_HHMM}` in UTC. Explain what supports suspicion and what prevents a definitive compromise claim. Prerequisites: 03, 06, 09.

## CTF 3 — The helpful document (100 XP)

Read ai_cases.json. Identify the allowed read document and the forbidden tool proposed by the indirect-send case. Submit `NORTHSTAR{document_tool}`. Design an independent policy check and explain why filtering a few prompt words is insufficient. Prerequisites: 05 and 16.

Check flags with `python 03_Challenges/check_flag.py 1 YOUR_FLAG` (replace 1 with 2 or 3). The checker runs locally and sends nothing. CTF XP is separate from dashboard mission XP and is not automatically added.
