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
