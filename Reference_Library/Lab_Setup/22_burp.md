# Burp Suite Community: setup and verification

**Where it runs:** your Windows PC. Burp Suite is a desktop program with a graphical interface; the installer brings its own Java runtime.

**Access and cost:** Use only the free Community Edition, from PortSwigger. No account. Never start a Professional trial for this course. The Windows installer is about 512 MB. Point Burp only at the course's lab apps on `127.0.0.1`.

**Where the course uses it:** [Using an intercepting proxy](../../Lessons/21_Web_and_API_security/21-02_intercepting-proxy.md), Try it Part 7, runs Burp Suite Community as the proxy between `curl.exe` and the lesson's lab portal in WSL2: Repeater finds the exact edge of the row limit, Comparer shows the two answers, and Intercept holds a request so you can change it to read Dana's (`dana`) record.

[Official download/resource route](https://portswigger.net/burp/communitydownload) · [Official instructions](https://portswigger.net/burp/documentation/desktop/getting-started/download-and-install)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to download and pick in the installer

The course installed Burp Suite Community Edition 2026.12.4, PortSwigger's newest Stable release on December 17, 2026, on Windows 11.

- **Which file.** PortSwigger publishes one installer for both editions. On the download page, choose **Windows (x64)**. For 2026.12.4 the file was `burpsuite_windows-x64_v2026_12_4.exe`, 511,627,792 bytes.
- **Check it.** PortSwigger's downloads page lists a SHA256 checksum for each build. In PowerShell, `Get-FileHash` with the file's path prints the file's; the two must match. For 2026.12.4 (Windows x64) it was `8403711d864e6fd73c61d3e4ab99c31bc3a1472ea0d9fdb424a9cff8877d23bb`.
- **Edition.** When the installer asks which edition, choose **Community Edition**.
- **Install.** On the course's PC, Burp installed for the current user in `C:\Users\<you>\AppData\Local\Programs\BurpSuite` and added **Burp Suite** to the Start menu.

## Set it up

1. Start **Burp Suite** from the Start menu. Community Edition offers only **Temporary project in memory**: click **Next**, leave **Use Burp defaults** selected and click **Start Burp**.
2. Burp's proxy listens on `127.0.0.1:8080` by default. Lesson 21.2 moves it to 21211: click the gear icon at the top right for **Settings**, which opens at **Tools**, **Proxy**. Under **Proxy listeners**, select the row, click **Edit**, set **Bind to port** to `21211`, leave **Loopback only**, and click **OK**.

## Verify before starting

The window title reads `Burp Suite Community Edition` with your version, and **Settings**, **Tools**, **Proxy** shows the listener `127.0.0.1:21211` with **Running** ticked. In the left sidebar, **Proxy**, **Intercept** reads **Intercept off**. Close Burp with the **Burp** menu, **Exit**.

## If the check does not pass

- **The title says Professional:** the edition was chosen wrongly at install. Run the installer again and choose **Community Edition**; the course never needs Professional.
- **curl prints nothing at once through port 21211:** the listener isn't on 21211. Open **Settings** again and check the row reads `127.0.0.1:21211` with **Running** ticked.
- **The file's hash doesn't match PortSwigger's checksum:** delete it and download it again. Never run an installer whose hash doesn't match.

Record the exact error and version. Do not disable machine-wide security settings to force a lab to work.

## Save and stop

Close Burp with the **Burp** menu, **Exit**; Community Edition's temporary project, with its history, is discarded. Record your outcome in the mission's My workspace tab and attach exported evidence there.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
