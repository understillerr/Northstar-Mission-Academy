# Capstone 4: SIEM detection lab

Prerequisites: [SIEM, EDR, NDR and XDR](../Lessons/14_Logging_SIEM_and_security_operations/14-03_siem-and-edr.md) (Lesson 14.3) and [Mission 16: Reconstruct the portal incident without overstating the evidence](../Lessons/16_Incident_response/99_Mission.md). Each lists its own prerequisites.

Portfolio routes: choose two projects for the recommended route, or all six for the extended route. Any selected portfolio route adds one shared 12-hour polish/review block to its selected local build estimates. Use the build estimate below. Keep data synthetic or public and follow the safety guide.

## Build brief

This capstone is not new work. It is the Wazuh lab you built in Lesson 14.3 and the investigation you ran on it in Mission 16 Part 2, packaged as one project. If both are finished, the build is finished and only the evidence list below is left. If either is unfinished, finish it there, not here.

Build estimate: Lesson 14.3 is planned at 330 minutes for the whole lesson, and Mission 16 says to plan three to four hours for Part 2. Packaging is extra and comes out of the shared polish block.

Part A, the SIEM (Lesson 14.3, Try it, Parts 6 to 10):

1. Part 6: stand up the Wazuh server VM and enroll your WSL2 Ubuntu terminal as an agent. Use a Wazuh 4.14.x server, not 5.0, which doesn't load these rules. The course's run used a 4.14.5 server at 192.168.56.106 and the agent name `nslab-wsl`. Use your own VM's address.
2. Part 7: give the agent its sources, write rules 100200 and 100201 in `local_rules.xml`, plant five harmless events and find them. Rule 100200 (level 3) marks every replayed Sysmon event. Rule 100201 (level 12) is its child and fires when the Event Log service's start type is set to Disabled.
3. Part 8: tune one noisy rule. Rule 100202 sends every Sysmon Event 10 to level 0. Rule 100203 (level 8) is its child and brings back one case, process access to `lsass.exe`. Write down what the tuning gave up.
4. Part 9: save the six searches in the dashboard and in `queries.txt`.
5. Part 10, only if you have the Windows lab VM: add it as a second agent. The course's run named it `nslab-win`.

Part B, the investigation ([Mission 16](../Lessons/16_Incident_response/99_Mission.md), Part 2, tasks 8 to 13):

1. Task 8: get the three recordings of OTRF dataset `SDWIN-220708104215` and check their hashes.
2. Task 9: replay them into your Wazuh server and triage the alert.
3. Task 10: scope it by pivoting.
4. Task 11: build the timeline in one clock.
5. Task 12: decide containment.
6. Task 13: write the two-page report, `report-real.md`, and score it.

Nothing in either part runs an attack. Lesson 14.3 plants harmless events and Mission 16 replays recorded JSON into your own server.

No VM: Mission 16's section "If your computer can't run a VM" covers Part 2 with WSL2 and `jq` alone. That route skips the SIEM half of task 9, and Mission 16 says the rubric's Triage line can't earn full marks until you do task 9 in Wazuh. If you take it, the project is a file investigation, not a SIEM lab. Say so in the first line of the README.

## Required evidence

From Part A: your `local_rules.xml` with rules 100200 to 100203, `queries.txt`, the before and after alert counts from your own tuning run, and one sentence on what the tuning gave up.

From Part B: the items Mission 16 lists for Part 2 under "What to hand in": the triage note, the scope table, the timeline with its clock named, the containment decision, `report-real.md`, and your rubric score sheet with one sentence of evidence for each line.

Keep it all in the `module-16` portfolio folder that Mission 16's portfolio record already has you build, and add the Part A files to that folder's Evidence section. Do not make a second copy of the project.

## Portfolio rubric (100 points)

Use the "Part 2 rubric, 100 points" in [Mission 16](../Lessons/16_Incident_response/99_Mission.md), under "What to hand in". It is not copied here, so there is one version to keep right. 80 or more is a pass. Under 80, fix the lowest line and score again.

Know what that rubric measures. It scores the report. Only its Triage line depends on the SIEM, so a passing score does not prove the Wazuh build works. Part A is checked by the "Expected" lines in Lesson 14.3, and it earns no points here. Do not claim a working SIEM that you did not run.

Ask a classmate to reproduce one search from `queries.txt` using only your README. Before publishing, remove credentials, personal information, your own VM address and your own machine names; the recording's names come from a public dataset and can stay. Publication is your separate decision; this course does not upload anything.
