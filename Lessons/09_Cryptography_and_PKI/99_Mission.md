# Mission 9: Detect a changed artifact and explain what the hash cannot prove

Module 9: Cryptography and PKI

## Briefing

Northstar ships its `logtriage` tool to partner labs. The release is a single archive, `logtriage-1.0.tar.gz`, published with a `SHA256SUMS` file and a detached signature, `SHA256SUMS.sig`. Northstar's public signing key reached you separately, handed over in person at a working group, and it sits in a `trusted/` folder you control.

A partner tells you they can't reach Northstar's site and have found the release on five mirrors instead. Your job is to decide, for each mirror, whether to install it. One is fine. The others have been tampered with, in different ways, by someone who controls the mirror. One of them is built specifically to fool an analyst who checks carelessly.

This Mission is the payoff of the module. [Encoding, hashing and encryption](09-01_hashing.md) (Lesson 9.1) showed that a matching hash proves the bytes match a reference, but not who made the reference. [Signatures, key exchange and randomness](09-03_signatures.md) (Lesson 9.3) showed that a signature proves origin, as long as you verify it against a key you already trust. Here you'll put both to work and, just as important, write down what each check proves and what it doesn't. The assignment is to detect a changed artifact and explain what the hash cannot prove on its own.

The mirrors are generated fresh from a seed you choose, so which mirror is which differs for everyone. Every key, archive and signature is a lab value. Nothing here is downloaded or installed for real.

Plan for two to three hours.

## Before you start

This Mission uses the whole module. Reread these if anything below is unfamiliar:

- [Encoding, hashing and encryption](09-01_hashing.md) (Lesson 9.1): a matching checksum proves the bytes equal a reference, not who produced the reference, and an attacker who controls the file and its `SHA256SUMS` defeats a checksum alone.
- [Signatures, key exchange and randomness](09-03_signatures.md) (Lesson 9.3): verifying a signature with a trusted public key proves the signed bytes came from the holder of the matching private key.
- [Certificates and PKI](09-04_pki.md) (Lesson 9.4): trust comes from a key you already hold, not one delivered alongside the thing you're checking.
- [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): the evidence notes and executive summary you'll hand in.

Work in your WSL2 Ubuntu terminal from Module 1, or in your lab guest. You need `openssl` 3.0 or newer (`openssl version`; WSL2 Ubuntu 24.04 has 3.0.13), `sha256sum` and `python3`, all present by default on Ubuntu. Nothing in this Mission needs `sudo`, and everything it writes stays inside `~/mission-09`, so no snapshot is needed (in the lab guest you can still take one named `09-before-mission-9`).

**Set up the scenario.** First make the Mission folder and move into it with `mkdir -p ~/mission-09 && cd ~/mission-09`. Save the script further down as `mission9.py` in that folder with any text editor (for example run `nano mission9.py`, paste the script, then press Ctrl+O, Enter and Ctrl+X), and read it before you run it. The block below repeats the folder step, which does no harm. Then pick a seed (any whole number) and generate your mirrors from inside `~/mission-09`:

**Linux**

```bash
# Make sure you're in the mission folder (harmless if you already are)
mkdir -p ~/mission-09 && cd ~/mission-09
# Generate your mission mirrors into dist from your seed (use your own number)
python3 mission9.py make --seed 5120 --out dist
```

Use your own seed instead of 5120, and write it down: it's how a reviewer regenerates your mirrors. The seed fixes the archive bytes and which mirror gets which case. The keys and signatures come from `openssl` and are new on every run, so a rerun gives the same verdicts but different key and signature files. Use the same Python version as your reviewer if you can (3.12 in WSL2): Python only promises that a seeded `random()` sequence stays the same across versions, not every other function of the `random` module. The script writes `dist/trusted/northstar-release.pub` (the key you were handed out of band), five mirror folders under `dist/mirrors/`, and `dist/.truth.json`. That last file is the answer key, used by `python3 mission9.py check`. Don't open it until you've finished.

A good run prints one line: `wrote dist/mirrors with 5 mirrors; trusted key in dist/trusted/northstar-release.pub`. If Python says it can't open `mission9.py`, you're not in `~/mission-09` or you saved the script under another name. If it stops with `failed (exit ...)`, read the OpenSSL message it prints and check `openssl version`. Each `make` deletes and rebuilds `dist`, so keep your notes and `verdicts.json` in `~/mission-09`, never inside `dist`.

**Linux**

```python
#!/usr/bin/env python3
"""Mission 9 data generator and checker (stdlib + openssl).

  python3 mission9.py make --seed 5120 --out dist
  python3 mission9.py check dist verdicts.json

`make` builds a trusted/ folder (Northstar's genuine public key, delivered to
you out of band) and several mirror folders under dist/mirrors/. Each mirror
holds a release archive, a SHA256SUMS file and a detached signature
SHA256SUMS.sig, and a copy of a public key. Exactly one way of checking tells
the mirrors apart. `make` also writes dist/.truth.json; do not read it until
you have finished.

`check` reads your verdicts.json (a JSON object mapping each mirror name to
"install" or "reject") and grades it. Everything here is a lab release with
lab keys; nothing is downloaded and no real software is shipped.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys


def sh(*args, inp=None):
    try:
        r = subprocess.run(args, input=inp, capture_output=True)
    except FileNotFoundError:
        sys.exit(f"{args[0]} not found. This Mission needs OpenSSL 3.0 or newer; check with: openssl version")
    if r.returncode != 0:
        sys.exit('%s failed (exit %d): %s\nThis Mission needs OpenSSL 3.0 or newer; check with: openssl version'
                 % (' '.join(args[:2]), r.returncode, r.stderr.decode('utf-8', 'replace').strip()))
    return r


def ed25519_keypair(stem):
    sh("openssl", "genpkey", "-algorithm", "ed25519", "-out", stem + ".key")
    sh("openssl", "pkey", "-in", stem + ".key", "-pubout", "-out", stem + ".pub")


def sign(key, infile, outfile):
    sh("openssl", "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", infile, "-out", outfile)


def write_tarball(path, body):
    # Not a real tar; a stand-in file whose bytes are what gets hashed and signed.
    with open(path, "wb") as f:
        f.write(body)


def sha256sums(mirror, name):
    h = hashlib.sha256(open(os.path.join(mirror, name), "rb").read()).hexdigest()
    with open(os.path.join(mirror, "SHA256SUMS"), "w") as f:
        f.write(f"{h}  {name}\n")


def make(seed, out):
    import random
    r = random.Random(seed)
    if os.path.exists(out):
        # Only ever delete a folder this script made (it holds the .mission9 marker).
        if not os.path.exists(os.path.join(out, ".mission9")):
            sys.exit(f"{out} already exists and was not made by mission9.py; choose another --out")
        shutil.rmtree(out)
    trusted = os.path.join(out, "trusted")
    mirrors = os.path.join(out, "mirrors")
    os.makedirs(trusted); os.makedirs(mirrors)
    open(os.path.join(out, ".mission9"), "w").close()   # marker: safe for a rerun to delete

    # Northstar's real signing key. Only the public half is published (out of band).
    ed25519_keypair(os.path.join(out, "northstar"))
    shutil.copy(os.path.join(out, "northstar.pub"), os.path.join(trusted, "northstar-release.pub"))
    # An attacker's key, used by the malicious mirrors.
    ed25519_keypair(os.path.join(out, "attacker"))

    genuine = b"logtriage 1.0 lab release\n" + bytes(r.getrandbits(8) for _ in range(64))
    backdoored = b"logtriage 1.0 lab release (backdoored)\n" + bytes(r.getrandbits(8) for _ in range(64))
    name = "logtriage-1.0.tar.gz"

    # Build each mirror. verdict: what a correct analyst concludes. The seed decides which mirror gets which case.
    cases = [
        ("genuine",   "install"),  # untouched official copy
        ("corrupted", "reject"),   # bytes changed, checksum NOT updated
        ("relabeled", "reject"),   # bytes changed, checksum regenerated, old sig kept
        ("resigned",  "reject"),   # bytes changed, checksum + sig redone with attacker key
        ("keyswap",   "reject"),   # genuine-looking, but attacker key shipped as the pubkey
    ]
    r.shuffle(cases)
    plans = [(m, k, v) for m, (k, v) in zip(("alpha", "bravo", "charlie", "delta", "echo"), cases)]
    truth = {}
    for mname, kind, verdict in plans:
        md = os.path.join(mirrors, mname)
        os.makedirs(md)
        if kind == "genuine":
            write_tarball(os.path.join(md, name), genuine)
            sha256sums(md, name)
            sign(os.path.join(out, "northstar.key"), os.path.join(md, "SHA256SUMS"),
                 os.path.join(md, "SHA256SUMS.sig"))
            shutil.copy(os.path.join(out, "northstar.pub"), os.path.join(md, "northstar-release.pub"))
        elif kind == "corrupted":
            write_tarball(os.path.join(md, name), backdoored)
            # checksum describes the genuine file (stale), signature genuine
            h = hashlib.sha256(genuine).hexdigest()
            open(os.path.join(md, "SHA256SUMS"), "w").write(f"{h}  {name}\n")
            sign(os.path.join(out, "northstar.key"), os.path.join(md, "SHA256SUMS"),
                 os.path.join(md, "SHA256SUMS.sig"))
            shutil.copy(os.path.join(out, "northstar.pub"), os.path.join(md, "northstar-release.pub"))
        elif kind == "relabeled":
            write_tarball(os.path.join(md, name), backdoored)
            sha256sums(md, name)                      # regenerated to match backdoored file
            # keep the GENUINE signature over the genuine SHA256SUMS (now stale vs the new file)
            gen_sums = os.path.join(out, "gen_SHA256SUMS")
            open(gen_sums, "w").write(f"{hashlib.sha256(genuine).hexdigest()}  {name}\n")
            sign(os.path.join(out, "northstar.key"), gen_sums, os.path.join(md, "SHA256SUMS.sig"))
            shutil.copy(os.path.join(out, "northstar.pub"), os.path.join(md, "northstar-release.pub"))
        elif kind == "resigned":
            write_tarball(os.path.join(md, name), backdoored)
            sha256sums(md, name)
            sign(os.path.join(out, "attacker.key"), os.path.join(md, "SHA256SUMS"),
                 os.path.join(md, "SHA256SUMS.sig"))   # signed with attacker key
            shutil.copy(os.path.join(out, "northstar.pub"), os.path.join(md, "northstar-release.pub"))
        elif kind == "keyswap":
            write_tarball(os.path.join(md, name), backdoored)
            sha256sums(md, name)
            sign(os.path.join(out, "attacker.key"), os.path.join(md, "SHA256SUMS"),
                 os.path.join(md, "SHA256SUMS.sig"))
            # ships the ATTACKER's pubkey as "northstar-release.pub" to fool self-consistent checks
            shutil.copy(os.path.join(out, "attacker.pub"), os.path.join(md, "northstar-release.pub"))
        truth[mname] = {"kind": kind, "verdict": verdict}

    json.dump({"seed": seed, "mirrors": truth}, open(os.path.join(out, ".truth.json"), "w"),
              indent=1, sort_keys=True)
    for f in ("northstar.key", "northstar.pub", "attacker.key", "attacker.pub", "gen_SHA256SUMS"):
        p = os.path.join(out, f)
        if os.path.exists(p):
            os.remove(p)
    print(f"wrote {mirrors} with {len(truth)} mirrors; trusted key in {trusted}/northstar-release.pub")


def check(dist, report):
    truth = json.load(open(os.path.join(dist, ".truth.json")))["mirrors"]
    try:
        got = json.load(open(report))
    except (OSError, ValueError) as e:
        print(f"FAIL cannot read {report}: {e}"); return 1
    if not isinstance(got, dict):
        print(f"FAIL {report} must hold one JSON object, like {{\"alpha\": \"reject\"}}"); return 1
    ok, wrong = True, 0
    for m in sorted(truth):
        wanted = truth[m]["verdict"]
        actual = got.get(m)
        passed = actual == wanted
        ok = ok and passed
        wrong += not passed   # names, wanted verdicts and kinds are never printed
    extra = set(got) - set(truth)
    if extra:
        ok = False
        print(f"FAIL unknown mirror names in your verdicts: {sorted(extra)}")
    missing = sorted(set(truth) - set(got))
    if missing:
        print(f"FAIL no verdict for: {missing}")
    print("ALL VERDICTS CORRECT" if ok else f"SOME VERDICTS WRONG: {wrong} of {len(truth)} mirrors")
    return 0 if ok else 1


def main():
    p = argparse.ArgumentParser(description="Mission 9 generator and checker.")
    sub = p.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make"); m.add_argument("--seed", type=int, required=True); m.add_argument("--out", default="dist")
    c = sub.add_parser("check"); c.add_argument("dist"); c.add_argument("report")
    a = p.parse_args()
    if a.cmd == "make":
        make(a.seed, a.out); return 0
    return check(a.dist, a.report)


if __name__ == "__main__":
    sys.exit(main())
```

**What each mirror contains.** Every mirror folder (`alpha`, `bravo`, and so on) holds four files: the archive `logtriage-1.0.tar.gz`, a `SHA256SUMS` file, a detached signature `SHA256SUMS.sig`, and a copy of a file called `northstar-release.pub`. That last file is supplied *by the mirror*, so you cannot trust it: a hostile mirror can ship any public key it likes. The only key you trust is the one in `dist/trusted/`, which came to you separately. The archive is a short stand-in file, not a real tar archive, so don't try to unpack it: only its bytes matter.

**Your decision for each mirror is "install" or "reject".** Install only a mirror whose archive is exactly what Northstar signed. The correct test has two parts, and both must pass:

1. The archive's hash matches the `SHA256SUMS` file: `cd` into the mirror and run `sha256sum -c SHA256SUMS`.
2. The `SHA256SUMS` file carries a valid signature *from Northstar's trusted key*: verify `SHA256SUMS.sig` against `dist/trusted/northstar-release.pub`, never against the mirror's own `northstar-release.pub`.

## Your tasks

Record each command and its real output in your notes as you go, with the time and your time zone.

1. **Verify the genuine release by hand.** Pick any one mirror and run both checks. For the checksum: `cd dist/mirrors/<name>` and `sha256sum -c SHA256SUMS`, noting the exit status (run `echo $?` straight after it: 0 means every listed file matched, anything else means a mismatch or a file it couldn't read). For the signature, go back to `~/mission-09` first (`cd ~/mission-09`), because the paths below start there:

    **Linux**

    ```bash
    # Verify one mirror's SHA256SUMS signature with the trusted Northstar release public key (replace each <name>)
    openssl pkeyutl -verify -pubin -inkey dist/trusted/northstar-release.pub \
      -rawin -in dist/mirrors/<name>/SHA256SUMS -sigfile dist/mirrors/<name>/SHA256SUMS.sig
    ```

    Replace each `<name>`, angle brackets included, with the mirror's folder name: left in, Bash reads `<` as a redirection and the command fails. A good signature prints `Signature Verified Successfully` and exits with status 0; a bad one prints `Signature Verification Failure` and exits with status 1. Any other error usually means a path is wrong, so check you're in `~/mission-09`. A checksum mismatch prints `logtriage-1.0.tar.gz: FAILED` and a `WARNING` line saying a computed checksum did NOT match. If you see `FAILED open or read` instead, `sha256sum` couldn't find the archive because you ran it outside the mirror folder: that line says nothing about the archive, so `cd` into the mirror and run it again.

    Find a mirror where both pass. The two outputs you're looking for are `logtriage-1.0.tar.gz: OK` and `Signature Verified Successfully`. Write down, in your own words, what each of those two results proves on its own.
2. **Check all five.** Run both checks on every mirror. Keep a table: mirror name, checksum result (OK or FAILED), signature-against-trusted-key result (verified or failure), and your verdict. Exactly one mirror should be installable. Remember where to stand: `sha256sum -c` inside the mirror, `openssl` from `~/mission-09`. A subshell ([Bash scripting](../08_Scripting_automation_and_version_control/08-02_bash-scripting.md) (Lesson 8.2)) saves the moving around: `(cd dist/mirrors/alpha && sha256sum -c SHA256SUMS)` checks `alpha` and leaves you in `~/mission-09`. If you get two installable mirrors or none, recheck that every signature ran against `dist/trusted/`.
3. **Explain each rejection.** For every mirror you reject, say which check failed and what that tells you happened to it. At least one mirror will pass the checksum (`sha256sum -c` prints `logtriage-1.0.tar.gz: OK`) but fail the signature: explain in two or three sentences how that is possible and what it means, tying it back to "a hash doesn't prove who made the reference."
4. **Spring the trap.** One rejected mirror is special: its checksum passes, and its signature verifies *against the public key the mirror itself ships*. Find it: for each mirror whose checksum passed but whose signature failed against the trusted key, run the signature check again with `-inkey dist/mirrors/<name>/northstar-release.pub` in place of the trusted key. Show that its own `northstar-release.pub` differs from the trusted one with `cmp dist/trusted/northstar-release.pub dist/mirrors/<name>/northstar-release.pub`, run from `~/mission-09`. `cmp` compares two files byte by byte: it prints nothing and exits 0 when they're identical, and when they differ it prints the byte and line number of the first difference and exits 1. Then show that the signature fails against the trusted key even though it passed against the mirror's key. Explain what an analyst who used the mirror's key would have concluded, and why that's exactly the mistake this Mission is about.
5. **Record your verdicts and grade them.** Write `verdicts.json`, a JSON object mapping each mirror name to `"install"` or `"reject"`, for example `{"alpha": "reject", "bravo": "install", ...}`. Save it in `~/mission-09`, not inside `dist`. Mirror names and verdicts must be lowercase and spelled exactly as shown; anything else counts as wrong. Then, from `~/mission-09`, run `python3 mission9.py check dist verdicts.json` and fix any wrong verdict until it prints `ALL VERDICTS CORRECT`. The checker prints only how many verdicts are wrong, not which ones, what the right verdict is or why: go back to your evidence. `FAIL no verdict for:` means you left a mirror out, and `FAIL cannot read` means the file is missing or isn't valid JSON. Flipping one verdict at a time until the count drops would find the answers without the skill, the same as reading the key. You may automate tasks 2 and 5 with a short script, but your notes must still explain each verdict.

## What to hand in

Write these in the hand-in boxes that follow this list on the Mission page; the app saves them as you type, and **Save to course folder** writes them into your module folder in `My_Work` as `mission-09-hand-in.md`:

1. **Your seed**, and the command that generates your mirrors.
2. **Your verdict table** from task 2: one row per mirror, with both check results and your install/reject decision.
3. **The checker output** from your final passing run (`ALL VERDICTS CORRECT`).
4. **The trap write-up** from task 4: the `cmp` result, the signature verifying against the mirror's key but not the trusted key, and what an analyst who trusted the shipped key would have installed.
5. **Answers**, two or three sentences each:
    1. A mirror's `sha256sum -c` says `OK`. What exactly does that prove, and what does it not prove?
    2. A mirror has a valid checksum but its signature fails against Northstar's trusted key. What are two different things that could have happened, and why do you reject it either way?
    3. Why is the `northstar-release.pub` file shipped inside a mirror useless for deciding whether to trust that mirror?
    4. The checksum and signature both pass for the installable mirror. Name one thing that this still does not prove about `logtriage` itself.
6. **Two evidence notes** in the seven-field format from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): one for the genuine mirror and one for the key-swap mirror, each stating the commands run, the output, and what you concluded.
7. **A three-sentence executive summary** for the partner: which mirror is safe to install, how you determined it, and the one rule you'd give them for verifying a download in the future.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-09` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-09` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

- [ ] `python3 mission9.py check dist verdicts.json` prints `ALL VERDICTS CORRECT`.
- [ ] Exactly one mirror is marked `install`.
- [ ] Every signature verification in your notes was run against `dist/trusted/northstar-release.pub`, not a mirror's own key file.
- [ ] For every rejected mirror you named the check that failed and what it means.
- [ ] Your trap write-up shows the mirror's key differs from the trusted key, with the signature passing against one and failing against the other.
- [ ] Your answer to question 4 makes clear that a valid signature proves origin and integrity, not that the software is safe or bug-free.
- [ ] Someone with your seed and `mission9.py` could regenerate your mirrors and reach the same verdicts.

Limits of this Mission: `check` reads the answer key from your own folder (`dist/.truth.json`), so nothing stops you opening it. That is an honor rule, not a control: a pass counts only if you didn't read the key before you finished, and your notes, not the `ALL VERDICTS CORRECT` line, are what show the skill.

## If your computer can't run a VM

This Mission needs no root, no virtual networks and no special hardware. Any computer with OpenSSL 3.0 or newer, `sha256sum` (or `shasum -a 256`) and Python 3 can run it; `mission9.py` stops with a clear message if `openssl` can't make Ed25519 keys. macOS ships LibreSSL as `/usr/bin/openssl`, whose `pkeyutl` may not support `-rawin` with Ed25519 keys. Install OpenSSL 3 with Homebrew (`openssl@3`), put it first on your PATH with `export PATH="$(brew --prefix openssl@3)/bin:$PATH"`, and confirm that `openssl version` now starts with `OpenSSL 3` before you run `make`. On Windows, Git for Windows puts `openssl` and `sha256sum` in Git Bash, but not Python: install Python 3 from python.org as well, and use `python` if `python3` isn't found. The macOS and Windows routes haven't been tested for this course; if anything misbehaves, use WSL2. On macOS, use `shasum -a 256 -c` in place of `sha256sum -c`. State in your notes which system you used.

If you can't run code at all, you can still do the reasoning. From the `mission9.py` script, work out the five kinds of mirror it builds and what each does to the archive, the checksum and the signature. For each, predict the result of `sha256sum -c` and of verifying the signature against the trusted key, and give the correct verdict with your reasoning. In your evidence notes, state under "What I don't know" that you reasoned from the generator rather than running the checks.

---

[Module 9 overview](00_Module_overview.md)
