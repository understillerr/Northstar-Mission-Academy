# Capstone 2: Network traffic investigation

Prerequisites: [Capturing and reading packets](../08_Lessons/04_How_data_moves/04-06_packet-capture.md) (Lesson 4.6) and [Intrusion detection and prevention](../08_Lessons/06_Network_defenses/06-06_ids-ips.md) (Lesson 6.6). Each lists its own prerequisites.

Portfolio routes: choose two projects for the recommended route, or all six for the extended route. Any selected portfolio route adds one shared 12-hour polish/review block to its selected local build estimates. Use the build estimate below. Keep data synthetic or your own lab traffic and follow the safety guide.

## Build brief

This capstone is not new work. It is the capture you recorded in Lesson 4.6, Try it, Part C, and the two detection tools you ran on that same file in Lesson 6.6, Try it, Parts 8 and 9, packaged as one investigation. If those are finished, the build is finished and only the evidence list below is left. If any is unfinished, finish it there, not here.

Build estimate: Lesson 4.6 is planned at 130 minutes and Lesson 6.6 at 160 minutes, each for the whole lesson. The parts used here are a share of that. Packaging is extra and comes out of the shared polish block.

Part A, the capture (Lesson 4.6, Try it, Part C, parts 9 and 10):

1. Part 9: record `home.pcap` in `~/m4lab/own-capture` from traffic you made yourself, and follow one TCP stream with `tshark`. Use the lesson's block as written. Lesson 6.6 reports that a capture recorded without `-y LINUX_SLL` gave Suricata 7.0.3 no events at all.
2. Part 10: pull the files back out of the capture with `--export-objects http,objects`. Doing the same in the Wireshark window on Windows is optional; the lesson says the course did not run the Windows app.

Part B, detection (Lesson 6.6, Try it, Parts 8 and 9):

1. Part 8: run Suricata with the ET Open ruleset on `home.pcap`. Check `suricata.log` for errors every time, count the alerts by rule, and count every kind of record in `eve.json`. Then triage each signature (the lesson expects four): what the rule claims, the second source that confirms or contradicts it, true or false positive, and whether it matters.
2. Part 9: run Zeek on the same capture, read `conn.log` and `dns.log`, and answer the lesson's three questions, each pointing at a log line.

You made every packet in this file, so you know the truth. The work is showing it from the evidence, as you would for traffic you did not make. Do not capture household or campus traffic.

Present a three-minute investigation: what was observed, one plausible benign explanation, missing telemetry, and recommended control. Include screenshots only if you actually ran the analyzer.

## Required evidence

From Part A: the `tshark` stream follow for your request, and the list of files exported from the capture.

From Part B: the alert count by rule, one short verdict per signature with its second source, the three Zeek answers with the log lines they rest on, and the tool versions and the date you downloaded the ruleset, because the ruleset changes daily.

A concise investigation report that ties them together and says what the capture cannot show.

## Portfolio rubric (100 points)

- Scope and architecture: 20. Clear assets, trust boundaries, and authorization.
- Working implementation or accurately labeled simulation: 25. Reproducible steps and observed results.
- Meaningful tests: 25. Positive, negative, boundary, and failure cases.
- Security reasoning: 20. Evidence, tradeoffs, limitations, and recovery.
- Communication: 10. Readable README and a three-minute demonstration.

Aim for 80+, with no unsafe scope and no unsupported live-deployment claim. Ask a classmate to reproduce one test using only your README. Before publishing, remove credentials, personal information, raw device identifiers, and sensitive infrastructure details. `home.pcap` holds your own addresses, so check it before you publish it or leave it out. Publication is your separate decision; this course does not upload anything.

## Scoring guide

Use this with the rubric above. Score each line at the level its evidence reaches in your write-up; when a line sits between two levels, take the lower. Evidence means a file, an output or a sentence in the project folder, not something you remember doing. A line with no evidence scores 0.

| Line (points) | Full: 90% of the line or more | Partial: 50 to 89% | Low: under 50% |
|---|---|---|---|
| Scope and architecture (20) | Says the capture is `home.pcap`, recorded in `~/m4lab/own-capture` from traffic you made yourself, names the two tools that read it (Suricata with ET Open, Zeek) and what each sees, and states that no household or campus traffic was captured. | The capture and tools are named, but where the traffic came from or what each tool can see is left for the reader to guess. | No statement of whose traffic it is, or traffic you were not entitled to capture (unsafe scope: fix that before scoring). |
| Working implementation or accurately labeled simulation (25) | The `tshark` stream follow for your request, the list of exported files, the Suricata alert count by rule, every kind of record in `eve.json` counted, and the tool versions with the date you downloaded the ruleset; a classmate repeated one step from the README. | The runs are there, but versions or the ruleset date are missing, so the alert counts can't be repeated or compared. | Screenshots with no commands, or an analyzer run claimed with no output. |
| Meaningful tests (25) | Each signature (the lesson expects four) has a verdict confirmed or contradicted by a second source; `suricata.log` checked for errors on every run; the capture recorded with `-y LINUX_SLL` as written, and the failure case known (Lesson 6.6 reports no Suricata events at all without it); each Zeek answer points at a log line. | Verdicts given, but some rest on the rule's own claim with no second source, or `suricata.log` was not checked. | An alert list taken at face value. |
| Security reasoning (20) | For each signature: what it claims, true or false positive, and whether it matters; the report gives one plausible benign explanation, names the missing telemetry and what the capture cannot show, and recommends one control. | Verdicts without "does it matter", or no statement of what the capture cannot show. | Every alert called an attack, or no reasoning. |
| Communication (10) | A concise report ties the parts together; a three-minute investigation covers what was observed, the benign explanation, missing telemetry and the control; `home.pcap` is checked or left out before publishing. | A usable report but no demonstration, or the capture published without a check. | Raw output with no report. |

## Worked examples (FAKE data)

Both submissions below are made up for this page. Their seeds, names, counts and scores are invented to show how the rubric reads evidence; none of it is output from a real run, and none of it should be copied into your own README.

**Strong submission (FAKE), 92 of 100: meets the 80+ aim.** Chris Okafor (FAKE) finished Lesson 4.6 Part C and Lesson 6.6 Parts 8 and 9.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 19 | Own traffic, named folder, both tools and what each sees. Loses 1: the README does not say the host is the only machine in the capture. |
| Working implementation | 23 | Stream follow, 3 exported files, alert counts by rule and record counts, Suricata, Zeek and tshark versions, ruleset downloaded 2026-11-02 (FAKE). Loses 2: the classmate's repeat is mentioned but its output is not kept. |
| Meaningful tests | 23 | Four verdicts, each with a second source (a Zeek line or the stream itself); `suricata.log` checked each run. Loses 2: one verdict's second source is the same `eve.json` record. |
| Security reasoning | 18 | Two signatures judged false positives with reasons, one true positive that does not matter on a home lab, one that would matter on a work network. Missing telemetry named (no host process data). Loses 2: the recommended control is generic. |
| Communication | 9 | Two-page report and a recorded three-minute walk-through; `home.pcap` left out of the repository. Loses 1: one Zeek answer quotes no line number. |
| Total | 92 | |

**Weak submission (FAKE), 24 of 100: well under the 80+ aim.** Dee Park (FAKE) ran the tools on a capture someone else's devices were in.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 5 | The capture came from "the shared house Wi-Fi", which is other people's traffic: unsafe scope, so this must be redone before it can pass at all. |
| Working implementation | 8 | Alert screenshots only: no commands, no versions, no ruleset date, no exported files. |
| Meaningful tests | 4 | No second source for any alert, and `suricata.log` never opened. |
| Security reasoning | 4 | "Suricata found malware on the network" for every alert, with no benign explanation. |
| Communication | 3 | No report, no demonstration, and the capture with household addresses is in the repository. |
| Total | 24 | |

No score fixes the scope problem: record a new capture from your own traffic, delete the old one, and start the evidence list again.
