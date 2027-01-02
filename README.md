# Northstar Mission Academy

A free, offline cybersecurity engineering course: 32 modules and 264 lessons with hands-on labs, Missions and
capstones, in a desktop app that runs from this folder. Everything it teaches uses free software.

You get skills and a portfolio, not a certificate or college credit. No teacher checks your work: scripts, rubrics and
model answers help you check it yourself. We have no figures on how many people finish or find work.

The whole course is about 489 hours of lessons and about 76 to 110 hours of Missions. These are estimates: nobody has
been timed. Role tracks cut it to the 70 to 84 lessons one entry-level job leans on. With under about 10 hours a week,
take a track first and single modules afterward. The app works out the months for your own hours a week.

The course prepares for entry-level security work. Some lessons go further, but this is not a specialist course. The app
also maps lessons to the Security+, CySA+ and SC-200 exams.

## Start learning

**Read it online:** open <https://understillerr.github.io/Northstar-Mission-Academy/>. Nothing to install. Your
progress stays in that browser (Progress & backup exports it). The hands-on labs still run on your own PC.

**Run it offline:** download the ZIP from the
[Releases page](https://github.com/understillerr/Northstar-Mission-Academy/releases), or clone this repository. Extract
it, then open `Start_Here.html` in Edge or Chrome. `Read_Me_First.txt` explains the rest.

**Which browser:** Edge or Chrome on a computer. Only they can save your work into the course folder. Firefox and Safari
work too, but there you back up with Export progress file. Safari can delete what a website stored after seven days of
use without a visit to it, so export often if you read the course online in Safari.

**Stay with one of the two.** The online copy and the copy on your PC keep separate progress. To move, use Export
progress file in the one and Import in the other (both in Progress & backup).

**Before you install anything for the labs:** [what computer you need](Reference_Library/Lab_Setup/00_Shared_Setup.md)
lists memory, disk and every lab, with what to do on a smaller PC or a Mac. For Mission 1, 8 GB of memory is
enough with everything else closed; later labs need more.

### The program for Windows, and what Windows may say

`Northstar Mission Academy.exe` opens the same course in its own window and fills the PC check on the PC & lab setup
page. You don't need it.

It has no code-signing certificate. So Windows may show "Windows protected your PC" when you start it,
because Microsoft's [SmartScreen](https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation)
doesn't know the file. On some PCs
[Smart App Control](https://support.microsoft.com/windows/smart-app-control-faq-285ea03d-fa88-4d56-882e-6698afdb7003)
may block it, and Microsoft gives no way to allow a single program there. If you see either message, close
it and open `Start_Here.html`: it is the same course. Never turn off Windows protection for this program, or for any
other.

### Check your download

The page of each release prints the SHA-256 of its ZIP. In PowerShell, in the folder you downloaded to:

```powershell
# Work out the SHA-256 of the ZIP (change the number to your release)
Get-FileHash .\Northstar-Mission-Academy-Release-13.zip
```

Compare the long number with the one on the release page; capital and small letters don't matter. The same number means
you have exactly the file that page offers, whole and unchanged. It doesn't prove that the file is harmless, and it
can't help if someone changed the release page too. A different number means: delete the file and download it again.

**Capstone 7 needs the release ZIP:** the `range` folder it runs from is only in the ZIP on the
[Releases page](https://github.com/understillerr/Northstar-Mission-Academy/releases), not in this repository.

## License

- **Code** (the app, launcher, build and lab tools, and everything not listed as course content below): [MIT](LICENSE).
- **Course content**: [CC BY-SA 4.0](LICENSE-CONTENT.txt). Course content is `Lessons/`, `Capstones/`,
  `Reference_Library/`, the `My_Work/` templates, `_authoring/lessons/`, `_authoring/brand/`, `App/assets/` (logos and
  images), `Read_Me_First.txt`, and the lesson text and pictures built into `App/academy-data.js` and `App/course-v3.js`.
  You may share and adapt it, including commercially, if you credit "Northstar Mission Academy contributors", link the license, and release your changes under CC BY-SA 4.0.
- **Third-party data and packages** in `_authoring/tools/lab` keep their own terms: see
  [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Acknowledgments

ChatGPT (OpenAI) and Claude (Anthropic) were used as drafting and review aids; they are not authors or
contributors. The project author is responsible for the final content.

## Contributing

Issues and pull requests are welcome: a wrong fact, a broken lab step, a dead link, a clearer explanation.

- Open an issue first for anything bigger than a small fix, so we can agree on the approach.
- Edit the source, not the generated files: lessons live in `_authoring/lessons/`, and `App/academy-data.js`,
  `App/course-v3.js` and the `Lessons/` folder are rebuilt from them by `_authoring/tools/build/build.py`.
- Run `python3 build.py` and `python3 test_all.py` in `_authoring/tools/build` before you open a pull request;
  CI runs the same checks. Run `npm ci` in that folder once first: the page checks need it (and Node.js).
- Back every fact with a source you can name (vendor docs, standards, man pages). Labs must use free software only
  and must never need a paid account or a credit card.
- Lab data must be fake: never commit real keys, passwords, tokens or personal data.
- By contributing you agree that your code is released under MIT and your content under CC BY-SA 4.0.
