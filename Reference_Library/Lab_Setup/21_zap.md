# ZAP: setup and verification

**Where it runs:** your Windows PC. ZAP is a Java program with a graphical interface; on Windows it needs a separate Java runtime.

**Access and cost:** Free and open source (Apache 2.0 license), from the ZAP project. No account. The Windows installer is about 265 MB, and the Java runtime about 35 MB. Point ZAP only at the course's lab apps on `127.0.0.1`.

**Where the course uses it:** [Using an intercepting proxy](../../Lessons/21_Web_and_API_security/21-02_intercepting-proxy.md), Try it Part 6, runs ZAP as the proxy between `curl.exe` and the lesson's lab portal in WSL2: a breakpoint holds an export and you change it to 5000 rows, the Requester replays Maya Patel's (`mpatel`) request for Dana's (`dana`) record, and Diff compares the two exports.

[Official download/resource route](https://www.zaproxy.org/download/) · [Official instructions](https://www.zaproxy.org/getting-started/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to download and pick in the installer

The course installed ZAP 2.17.1 on Windows 11 in December 2026, with the Eclipse Temurin 21 Java runtime.

- **Java first.** ZAP's download page says its Windows and Linux releases need Java 17 or later and don't include one. If PowerShell's `java -version` already prints version 17 or later, you can skip this. Otherwise take a free runtime: the course used Eclipse Temurin's JRE 21 MSI for Windows x64 from adoptium.net (`OpenJDK21U-jre_x64_windows_hotspot_21.0.13.1_2.msi`, 35,024,896 bytes). Adoptium's installation guide says the installer can add Java to your `PATH`; keep that feature selected. Open a new PowerShell window afterward, so it sees the new `PATH`.
- **Which ZAP file.** On ZAP's download page, take the **Windows (64) Installer**. For 2.17.1 the file was `ZAP_2_17_1_windows.exe`, 265,084,224 bytes. The page's links lead to ZAP's GitHub release, which lists a `sha256:` digest beside each file.
- **Check it.** In PowerShell, `Get-FileHash` with the file's path prints its SHA-256; it must match the release's digest. For 2.17.1 it was `4032b5ce37e660bc54319d940ba91135482746035601eafee3dc718a91b2a29a`.
- **Install.** Run the installer and keep its default folder. On the course's PC, ZAP ended up in `C:\Program Files\ZAP\Zed Attack Proxy`, with `zap.bat` in that folder.

## Set it up

1. Install Java and ZAP as above.
2. Start ZAP from PowerShell, not the Start menu, whenever you need to choose its port: ZAP's documentation says command-line options are used only by `zap.bat`, not `zap.exe`. From ZAP's folder, run `.\zap.bat -host 127.0.0.1 -port 21210` (Lesson 21.2 uses port 21210, not ZAP's usual 8080).
3. The first time, ZAP asks **Do you want to persist the ZAP Session?** Choose **No, I do not want to persist this session at this moment in time** and click **Start**.

## Verify before starting

ZAP is ready when its window's status bar reads **Main Proxy: 127.0.0.1:21210**. In a second PowerShell window, `Get-NetTCPConnection -LocalPort 21210 -State Listen` lists `127.0.0.1` on port 21210. Close ZAP with **File**, **Exit** and click **OK** to discard the session.

## If the check does not pass

- **`java` isn't recognized, or ZAP says its Java is too old:** install the Java runtime above, then open a new PowerShell window. `java -version` must print 17 or later.
- **Nothing happens, or ZAP can't find its program file:** start `zap.bat` from ZAP's own folder, as in step 2.
- **The status bar shows another port:** another program has 21210, or ZAP started without the options. Close ZAP and start it again with step 2's command.

Record the exact error and version. Do not disable machine-wide security settings to force a lab to work.

## Save and stop

Close ZAP with **File**, **Exit**. Record your outcome in the mission's My workspace tab and attach exported evidence there. ZAP's history holds every request that crossed it, cookies included: treat a saved session like the capture files in Lesson 21.2.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
