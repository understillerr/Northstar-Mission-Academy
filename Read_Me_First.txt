NORTHSTAR MISSION ACADEMY

THIS COPY: Working copy, newer than Release 13 (December 31, 2026)

WHAT YOU GET
You get skills and a portfolio, not a certificate or college credit. No teacher checks your work: scripts, rubrics and model answers help you check it yourself. We have no figures on how many people finish or find work.

START
Without this folder: open https://understillerr.github.io/Northstar-Mission-Academy/ in your browser. Nothing to install.
With this folder: extract the whole ZIP first, then open Start_Here.html in Edge or Chrome.
Stay with one of the two: the online copy and the copy on your PC keep separate progress. To move, use Export progress file in the one and Import in the other, both in Progress & backup.
Before you install anything for the labs, read What computer you need: Reference_Library/Lab_Setup/00_Shared_Setup.md, or PC & lab setup in the app. It lists memory, disk and every lab, with what to do on a smaller PC or a Mac. For Mission 1, 8 GB of memory is enough with everything else closed; later labs need more.

START THE APPLICATION (WINDOWS, NOT REQUIRED)
Double-click Northstar Mission Academy.exe in this folder. It opens the same course in its own window and fills the PC check on the PC & lab setup page. Nothing else needs it.
What Windows may say: the program has no code-signing certificate. So Windows may show "Windows protected your PC" when you start it, because Microsoft's SmartScreen doesn't know the file. On some PCs Smart App Control may block it, and Microsoft gives no way to allow a single program there. If you see either message, close it and open Start_Here.html: it is the same course. Never turn off Windows protection for this program, or for any other.
You can copy or move the launcher to your Desktop. Keep the rest of the course folder intact. The launcher finds the course beside itself, at its remembered location, or in nearby Desktop/Downloads folders. If necessary, it asks you to select the course folder once.
The executable opens the academy in an application window of your default browser when that is Edge or Chrome, and in Edge (or Chrome) otherwise. No installation, administrator rights or background service is required. Extract the ZIP before running the launcher.

CHECK YOUR DOWNLOAD
The page of each release prints the SHA-256 of its ZIP: https://github.com/understillerr/Northstar-Mission-Academy/releases
In PowerShell, in the folder you downloaded to, run Get-FileHash and the name of the ZIP. Compare the long number with the one on the release page; capital and small letters don't matter. The same number means you have exactly the file that page offers, whole and unchanged. It doesn't prove that the file is harmless, and it can't help if someone changed the release page too. A different number means: delete the file and download it again.

HOW THE COURSE IS ORGANIZED
Part, then Module, then Lesson. Start here (Module 0: IT support fundamentals), Modules 1 to 28 and Electives A, B and C: 32 modules and 264 lessons. Every module ends with its Mission: hands-on work you hand in to your portfolio.
The whole course is long: about 489 hours of lessons and about 77 to 111 hours of Missions, before capstones. These are estimates: nobody has been timed. A role track is the shorter route: it keeps the 70 to 84 lessons one entry-level job leans on (Pick a track on the Roadmap, or Role tracks in the menu). With under about 10 hours a week, take a track first and single modules afterward. Role tracks also works out the months for your own hours a week.
The course prepares for entry-level security work. Some lessons go further, but this is not a specialist course. Lessons marked optional are extra depth: no Mission, capstone or track needs them.
Start here is the first module. The app shows it as Start here, but its files still use the number 0: Lessons 0.1 to 0.6, Mission 0, and the folders Lessons\00_IT_support_fundamentals and My_Work\00_IT_support_fundamentals.
Numbering: Module 18 holds Lessons 18.1, 18.2 and so on, and ends with the Module 18 Mission.

THE APP
Roadmap: the home page. Every part folds, with its goal, hours and progress; the part you are in is open. Each module says what you have done: lessons read, Mission handed in, and your test score or that the test is not taken yet. Your answers to the check questions stay after you close the page, so you can do a lesson over several days.
Role tracks: shorter routes through the same lessons, one for each kind of entry-level job. Follow a track and Continue, the next buttons and your lesson count stay on it.
Menu: Learn (Roadmap, Role tracks, Exam maps), Practice (Cases, Flashcards, PC & lab setup), My work (Portfolio, Progress & backup) and Reference (Library, Glossary, Stuck?).
Display (top right): dark, light or sepia theme and four text sizes, kept with your progress. On a phone the page links sit behind the Menu button.
Lesson pages: each section is its own card. Key terms are highlighted where the lesson first uses them (hover for the definition). Common mistakes and Try it are marked. Check your answers stays hidden until you open it. Mark a lesson as read at the bottom. Facts checked, with a date, means that the sources were read on that day. Things can have changed since.
Mission pages: the Mission brief, with the hand-in section marked.
Portfolio: the capstones (new work), the portfolio packages (finished work) and every module's Mission hand-in.
Library: the lab toolkit and the reference library.
Cases: short problems without steps. You decide what happened, write your answer, and then a key opens beside it.
Glossary and Flashcards: every key term from every lesson, with the lesson that teaches it. Flashcards open on the module you are studying. Press Again or Knew it after the flip: missed cards come back in the same round, known ones after 1, 3, 7, 21 and 60 days, and Due today collects them.
Search: the box at the top searches lessons, module overviews, Missions, capstones and the glossary.
Progress & backup: lessons read per module; save to the course folder, export and import a backup file, download the old app's records.
PC & lab setup: the launcher's read-only PC check and a setup guide for every tool. Green check marks mean detected, red crosses mean not detected. Guest tools and online accounts need manual checks.

SAVING
Progress (lessons read, your lesson notes, Mission attempts) is kept in this browser. Save at the top of every page, or Save to course folder in Progress & backup, writes it to My_Work\progress.json (the browser asks you to pick the course folder the first time; the course shows you which one and uses no other); Export progress file makes a backup you can import in another browser or profile. The executable and a double-click on Start_Here.html share progress only when both open the same browser, which is the case when Edge or Chrome is your default browser. With any other default browser, always open the course with the executable, or move progress with Export and Import (Import adds the file to what is here; where both hold different text, yours stays in place and the other is listed in Progress & backup; only a longer text that contains all of yours takes its place). Put each Mission's hand-in in its module folder in My_Work.
Which browser: Edge or Chrome on a computer. Only they can save your work into the course folder. Firefox and Safari work too, but there you back up with Export progress file, and Save at the top of a page makes that file. Safari can delete what a website stored after seven days of use without a visit to it, so export often if you read the course online in Safari.
The Roadmap tells you when a backup is due: after 10 lessons, or after two weeks with new work. Progress & backup shows when the last one was made.

WHEN YOU ARE STUCK
Reference_Library/10_When_you_are_stuck.md (Library in the app) says what to try first, how to ask other people without giving away answers or private data, where public groups meet, and how to find someone to read your work. Nobody can promise you an answer.

FOLDERS
Capstones: capstones and portfolio packages
Lab_Toolkit: lab files and kits the lessons and Missions use
Reference_Library: lab setup guides, sources and reference pages
My_Work: your saved work, one hand-in folder per module, progress.json, and templates
App: application files; no need to edit these
range (release ZIP only): the scripts for Capstone 7. A copy from GitHub's Code button or git clone does not have it.
Lessons: the course, Start here (folder 00), Modules 1 to 28 and Electives A, B and C, each with its lessons and its Mission. Lessons/00_Course_map.md is the printable course map. Lessons/00_Abilities.md lists what you can do at the end, and the work that proves it.

COMING FROM AN OLDER COPY
1. In the old copy, open Progress & backup. Press Save to course folder, then Export progress file. Keep the exported file.
2. Extract the new ZIP into a folder of its own. Never extract it over the old one.
3. Copy everything inside the old My_Work folder into My_Work here. When Windows asks, skip the files that are here already, such as README.md and 00_HAND_IN_HERE.txt. Very old copies call the folder 06_My_Work.
4. Open the new copy. If it shows no progress, open Progress & backup and import the file from step 1.
5. Check that your lessons, notes and hand-ins are there. Press Save to course folder, and pick the new folder when the browser asks.
6. Put the old folder into a ZIP, or delete it, and go on in the new copy only. An old copy shares the progress record of the browser and doesn't know what newer copies save. Copies up to Release 13 drop what they don't know. Newer ones keep it and say when a record comes from a newer copy. They also ask before they save into a folder that a newer copy saved.
The launcher opens the last course folder it was used with. Start the .exe in the new folder once, so that it remembers that one.
