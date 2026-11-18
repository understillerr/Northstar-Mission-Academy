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
