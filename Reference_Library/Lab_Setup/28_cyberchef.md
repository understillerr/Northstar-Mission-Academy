# CyberChef — setup and verification

**Where it runs:** your Windows PC. You download CyberChef once, unzip it, and open it in Chrome or Edge from a small web server that WSL2 runs for your PC only. After the download it needs no internet.

**Access and cost:** Free and open source (Apache 2.0 license), published by GCHQ on GitHub. No account. The ZIP is about 80 MB.

**Where the course uses it:** [Analyzing a phishing report](../../Lessons/14_Logging_SIEM_and_security_operations/14-05_phishing-analysis.md), Try it Part 7, decodes a reported email's attachment, checks its SHA-256 against the course's analyzer, lists the macro project inside it and pulls out the link in defanged form. The [Blue Team field reference](../07_Blue_Team_Field_Reference.md) lists the encoding jobs it also does.

[Official download/resource route](https://github.com/gchq/CyberChef/releases) · [Official instructions](https://github.com/gchq/CyberChef)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to download

The course ran CyberChef 11.7.0 (released December 7, 2026) in Google Chrome on Windows 11 in December 2026.

- **Which file.** On CyberChef's GitHub **Releases** page, take the newest release marked **Latest**. Under **Assets**, download the ZIP whose name starts with `CyberChef_`, not **Source code**. The ZIP's name carries a long code instead of the version number; for 11.7.0 it was `CyberChef_2380912b8dc8bff57db7bee5826f03ce1ea9cbba.zip`, 79.7 MB.
- **Check it.** The **Assets** list shows a `sha256:` digest beside the ZIP. In PowerShell, `Get-FileHash` with the ZIP's path prints the file's SHA-256; the two must match.
- **Unzip it** to a folder named `CyberChef` in your Downloads folder. In PowerShell, `Expand-Archive` does it: give the ZIP's path after `-Path` and `$HOME\Downloads\CyberChef` after `-DestinationPath`. Inside are `CyberChef_v11.7.0.html` (the version is in this name), `assets`, `images` and `modules`. Keep them together.
- **Prefer this copy to the website.** GCHQ also hosts CyberChef at gchq.github.io. It too works inside your browser, but a downloaded copy keeps working offline and doesn't change under you between runs. GCHQ's own download note says it "will never update itself": download a new release now and then.

## Set it up

1. Download, check and unzip CyberChef as above.
2. In your WSL2 Ubuntu terminal, change `<you>` to your Windows user name, the folder under `C:\Users`, and run:

    ```bash
    # Go to the unzipped CyberChef folder on the Windows drive
    cd "/mnt/c/Users/<you>/Downloads/CyberChef"
    # Serve this folder on port 8714 to this PC only; leave it running
    python3 -m http.server 8714 --bind 127.0.0.1
    ```

3. In Chrome or Edge, open `http://localhost:8714/CyberChef_v11.7.0.html` (change the file name to match your version).

Don't open the `.html` file by double-clicking it. Opened straight from disk in Chrome in the course's run, the basic operations worked, but hashing, unzipping and URL extraction never finished: the **Bake** button stayed on **Cancel**. CyberChef loads those operations from its `modules` folder while it runs, and that load didn't complete from a page opened from disk.

## Verify before starting

Use made-up text only. Type `Northstar lab` in **Input**. Search **To Base64** under **Operations** and drag it into **Recipe**: the output is `Tm9ydGhzdGFyIGxhYg==`. Drag **From Base64** under it: the output is `Northstar lab` again. Replace both with **SHA2**, set **Size** to **256**: the output is a 64-character hex digest. Change one letter of the input and the digest changes completely. Base64 is encoding, not encryption: anyone can reverse it without a key.

## If the check does not pass

- **Bake stays on Cancel and the output stays empty:** the address starts with `file://`. Open the page through `http://localhost:8714` instead.
- **The page doesn't load:** check that the server terminal is still running and shows no error, and that the file name in the address matches the one in the folder.
- **`OSError: [Errno 98] Address already in use`:** something else holds port 8714. Use another number above 1024 in both the command and the address.
- **A 128-character digest:** **Size** is still **512**, CyberChef's default.

Record the exact error and version. Do not disable machine-wide security settings to force a lab to work.

## Save and stop

Copy any recipe you want to keep with the save icon on **Recipe** (the **Chef format** text) into your notes, and the outputs you need. Never paste real secrets or real customer data into a lab. Stop the web server with Ctrl+C in its terminal.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
