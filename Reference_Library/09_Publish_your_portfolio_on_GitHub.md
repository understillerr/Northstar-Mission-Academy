# Publish your portfolio with GitHub Desktop

This page takes your lab write-ups from the app to a GitHub repository that an employer can open, without the command line. The app writes the files; GitHub Desktop, GitHub's own free app, puts them on GitHub. The course never sees or stores your GitHub password: you sign in to GitHub in your browser, and GitHub Desktop keeps its own sign-in.

You need a Windows 10 or 11 computer (64-bit), an email address you can read, and at least one write-up marked ready on the app's Portfolio page.

## The order, in one view

1. Make a GitHub account and keep your email address private.
2. Install GitHub Desktop and sign in.
3. Make an empty repository for your portfolio in GitHub Desktop.
4. Export your write-ups into that folder from the app, and add your files.
5. Commit, then publish the repository as **private** first.
6. Check it on GitHub, then make it public.
7. After each new write-up: export, commit, push.
8. Optional: turn on GitHub Pages for a web link to your front page.

## 1. Make a GitHub account

1. Go to [github.com/signup](https://github.com/signup) and follow the prompts. GitHub asks you to verify your email address during sign-up.
2. Pick a user name you would be happy to put on a CV: it is part of every link to your work.
3. GitHub strongly recommends two-factor authentication (2FA). Turn it on: a security portfolio on an account without it is a bad first impression.
4. Keep your email address out of your commits. On GitHub, click your profile picture, then **Settings**, then **Emails** (in the "Access" section), and select **Keep my email addresses private**. Anyone can see the email address on your public commits, so in step 2 you will set GitHub Desktop to use your GitHub-provided noreply address instead.

## 2. Install GitHub Desktop and sign in

1. Open the [GitHub Desktop download page](https://desktop.github.com/download/) and click **Download for Windows**. GitHub Desktop needs Windows 10 64-bit or later.
2. In your Downloads folder, double-click the GitHub Desktop setup file. GitHub Desktop starts when the installation is complete.
3. Sign in: use the **File** menu, then **Options**. On the **Accounts** pane, click the **Sign Into** button for GitHub.com, then **Continue With Browser**. Your browser opens: sign in to GitHub there (with your 2FA code), then follow the prompts back to GitHub Desktop. GitHub Desktop does not accept a user name and password typed into it; the browser sign-in is the only way.
4. Set the name and email on your commits: **File**, **Options**, **Git**, the **Author** tab. Next to the global identity, click **Edit**, type the name you want on your work, choose your GitHub-provided noreply address as the email, and click **Save**.

## 3. Make an empty repository for your portfolio

A repository is a project folder that Git tracks. Make one folder for your whole portfolio, with one subfolder per lab.

1. In GitHub Desktop, use the **File** menu, then **New repository...** (on first start, the "Let's get started!" view also offers **Create a New Repository on your Hard Drive...**).
2. **Name**: for example `security-portfolio`. This is the folder's name on your computer and the repository's name on GitHub.
3. **Description**: optional, one line, for example "Hands-on security labs with write-ups".
4. **Local path**: leave the default (a GitHub folder inside Documents) or pick another folder **outside** the course folder. A course update could overwrite anything inside the course folder.
5. Leave **Initialize this repository with a README** cleared: the app writes your front page README. Leave **Git ignore** and **License** at None for now.
6. Click **Create repository**.

## 4. Export your write-ups into it

1. In the course app, open **Portfolio**, then **Check and export**.
2. Fix every "Must fix" the safety check lists, and look at every "Look at". The **Replace** button changes the text in your write-up for you.
3. Click **Export**, and pick the folder GitHub Desktop just made (for example `Documents\GitHub\security-portfolio`). The app refuses to export into the course folder.
4. The app writes `README.md` (your front page) and one folder per write-up, such as `module-03`, each with `README.md`, `NOTES.md`, a `files` folder and a `screenshots` folder.
5. Your scripts, rules, configs and images go in those `files` and `screenshots` folders: use **Add files** on the write-up, or copy them in yourself. Then export again: the export checks the text files you added (scripts and configs too) for passwords and keys, lists any file a write-up names but the folder lacks, and lists programs, archives, captures and disk images, which do not belong in a portfolio.

The app never deletes a file and never replaces a `README.md` or `NOTES.md` it did not write. If you edit a write-up, edit it in the app and export again.

**What never goes in.** The course's lab kit code, sample binaries and anything that works as attack tooling: publish your report, your own scripts and your detections instead. No real names, employers, customers, school data, real hostnames, account IDs or keys. Screenshots are the easiest place to leak a name, a path with your user name, or a browser tab: the app cannot read inside images, so look at each one.

## 5. Commit, then publish as private

1. Go back to GitHub Desktop. The **Changes** view lists every file the export wrote. Read the list: every file in it is about to be saved in the repository's history.
2. At the bottom, type a summary such as `Add Mission 3 write-up`, then click **Commit to main**.
3. In the bar at the top, click **Publish repository**.
4. In the "Publish Repository" window, check the account and the name, and leave **Keep this code private** selected. Click **Publish Repository**.

Publishing private first gives you a last look at exactly what GitHub will show, before anyone else can see it.

## 6. Check it on GitHub, then make it public

1. In GitHub Desktop, use the **Repository** menu, then **View on GitHub**. Your browser opens the repository.
2. Read the front page and open each write-up as a stranger would. Open every screenshot.
3. If something must come out, take it out in the app or the folder, export, commit and push. A file you delete later stays in the repository's history: if a real secret was ever committed, change that password or revoke that key first. Lesson 28.3 (Building a portfolio) shows how to find a secret in history and publish a clean history instead.
4. When it is right, make it public: under the repository name click **Settings**, then in the "Danger Zone" section click **Change visibility**, select public and confirm. GitHub shows what changes when a repository goes public: anyone can see and copy (fork) it.

## 7. After each new write-up

1. In the app, mark the new write-up ready, then **Check and export** into the same folder.
2. In GitHub Desktop, read the **Changes** list, type a summary, and click **Commit to main**.
3. Click **Push origin**. The number beside it is how many commits are waiting to go to GitHub.

## 8. Optional: a web link with GitHub Pages

GitHub Pages can show your front page as a web page, at an address like `https://your-user-name.github.io/security-portfolio`. On GitHub Free it works only for public repositories, and a Pages site is public on the internet.

1. On GitHub, open the repository, click **Settings**, then **Pages** (in the "Code, planning, and automation" section).
2. Under "Build and deployment", under "Source", select **Deploy from a branch**.
3. Choose the **main** branch as the source, keep the root folder (`/`) as the folder, and click **Save**.
4. GitHub Pages uses `README.md` as the site's front page when there is no `index.html` or `index.md`. After it publishes, the Pages settings show **Visit site**.

## Sources

Every step on this page comes from GitHub's own documentation, read on December 11, 2026:

- GitHub Docs, [Creating an account on GitHub](https://docs.github.com/en/get-started/start-your-journey/creating-an-account-on-github): sign-up at github.com/signup, email verification, 2FA strongly recommended.
- GitHub Docs, [Installing GitHub Desktop](https://docs.github.com/en/desktop/installing-and-authenticating-to-github-desktop/installing-github-desktop): Windows 10 64-bit or later, Download for Windows, the setup file, launch after install.
- GitHub Docs, [Authenticating to GitHub in GitHub Desktop](https://docs.github.com/en/desktop/installing-and-authenticating-to-github-desktop/authenticating-to-github-in-github-desktop): File, Options, Accounts, Sign Into, Continue With Browser; user name and password not supported.
- GitHub Docs, [Configuring Git for GitHub Desktop](https://docs.github.com/en/desktop/configuring-and-customizing-github-desktop/configuring-git-for-github-desktop): File, Options, Git, Author; email visible on public commits; noreply address.
- GitHub Docs, [Setting your commit email address](https://docs.github.com/en/account-and-profile/setting-up-and-managing-your-personal-account-on-github/managing-email-preferences/setting-your-commit-email-address): Settings, Emails, Keep my email addresses private.
- GitHub Docs, [Getting started with GitHub Desktop](https://docs.github.com/en/desktop/overview/getting-started-with-github-desktop): File, New repository....
- GitHub Docs, [Creating your first repository using GitHub Desktop](https://docs.github.com/en/desktop/overview/creating-your-first-repository-using-github-desktop): New repository fields, Local path, README, Git ignore and License options, Publish repository, Keep this code private, View on GitHub, Commit to main, Push origin.
- GitHub Docs, [Setting repository visibility](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility): Settings, Danger Zone, Change visibility; what changes when a repository becomes public.
- GitHub Docs, [Configuring a publishing source for your GitHub Pages site](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site): Pages on public repositories with GitHub Free; Settings, Pages, Deploy from a branch; sites are public.
- GitHub Docs, [What is GitHub Pages?](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages): project site address `<owner>.github.io/<repositoryname>`.
- GitHub Docs, [Creating a GitHub Pages site](https://docs.github.com/en/pages/getting-started-with-github-pages/creating-a-github-pages-site): index.html, index.md or README.md as the entry file; Visit site.
- The rules on what not to publish come from the course: every Mission's "Portfolio record" paragraph and Lesson 28.3, Building a portfolio.
