# Mission 10: Stop a departed contractor from keeping access

Module 10: Identity and access

## Briefing

A contractor, Mei Chen (`mchen`), finished her engagement at Northstar and left two weeks ago. Someone just noticed her account still works. That's the whole problem, and it's more dangerous than it sounds: a departed person's access is an unwatched door, with a credential that may have leaked in the time since anyone cared about it. Your job is to shut every way Mei could still get in, and to do it without breaking anyone else.

"Every way" is the catch. An identity isn't one account; it sprawls. Mei has a directory account with roles, active sessions on devices somewhere, refresh tokens that keep minting new access, shared secrets she was told (a Wi-Fi passphrase, a deploy key), membership in a service account, and an external grant to a partner portal. In this lab, disabling the login closes one of those and leaves the rest open. A clean leaver process reaches all of them. Real identity providers differ in the details: Microsoft Entra ID, for example, stops issuing new tokens to a disabled account, but access tokens it already issued stay valid until they expire (one hour by default), and apps that keep their own sessions keep them until those end. That's why Microsoft's emergency steps are to disable the account and also revoke the user's sessions and refresh tokens, and to deprovision the user from the apps themselves.

The second half of the catch is precision. The environment is full of access that must survive: other staff's sessions and tokens, secrets Mei never knew, a service account that still has to run backups every night. Over-revoking breaks the business as surely as under-revoking leaves a hole. In this Mission you'll apply sessions (10.3), tokens (10.6), key rotation (9.6) and the leaver lifecycle (10.8) to cut off one departed identity completely and prove you touched nothing else. Closing the access isn't the end: last, you'll say what the two open weeks may have cost, and what nobody can know yet.

The environment is generated from a seed you choose: the roles, how many sessions and tokens Mei holds, and every session ID, token ID and secret value follow the seed, so the same seed always rebuilds the same environment. The account names, the secret names, who knew which secret and the two external grants are the same for everyone. Everything is a lab value; nothing is real, and nothing is downloaded.

Plan for two to three hours for tasks 1 to 6, and about half an hour more for task 7.

## Before you start

This Mission uses the whole module, and a key-management idea from Module 9. Reread these if anything below is unfamiliar:

- [Identity lifecycle and workload identities](10-08_identity-lifecycle.md) (Lesson 10.8): joiner-mover-leaver, and what clean deprovisioning must revoke.
- [Sessions and logout](10-03_sessions.md) (Lesson 10.3): revoking sessions, and "log out everywhere."
- [Tokens and JWTs](10-06_tokens.md) (Lesson 10.6): why refresh tokens must be revoked, not just the password changed.
- [Managing keys and secrets](../09_Cryptography_and_PKI/09-06_key-management.md) (Lesson 9.6): rotating a shared secret so a departed person who knew it loses that access.
- [Authorization models](10-04_authorization.md) (Lesson 10.4): least privilege, and why over-revoking is its own failure.

Work in your WSL2 Ubuntu terminal from Module 1, or in your lab guest. You need `python3`; nothing here needs `sudo`, and everything stays inside `~/mission-10`, so no snapshot is needed (in the lab guest you can still take one named `10-before-mission-10`).

**Set up the scenario.** First make the folder and move into it:

**Linux**

```bash
# Make the mission folder and move into it
mkdir -p ~/mission-10 && cd ~/mission-10
```

Next, save the script below as `~/mission-10/mission10.py`. Any text editor works. To do it in the terminal, run this command, paste the whole script, then type `PY` on a line of its own and press Enter:

**Linux**

```bash
# Start writing mission10.py: everything you paste next goes into the file, until a line that says only PY
cat > mission10.py <<'PY'
```

Read the script before you run it: it's the only code you're given.

**Linux**

```python
#!/usr/bin/env python3
"""Mission 10 generator and checker (stdlib only).

  python3 mission10.py make  --seed 7788 --out state
  python3 mission10.py check state state/state-after.json

`make` writes state/identity.json (the environment before offboarding) and
state/.truth.json (the answer key; don't read it until you finish). A departed
contractor still has access scattered across the environment. Offboard them by
transforming identity.json into state-after.json, then `check` grades it: the
contractor must be fully cut off AND nobody else's access may break. Last, it
grades after.json beside state-after.json: the four answers of "After you close it".
All accounts, tokens and secrets are lab values; nothing is real.
"""
import argparse, json, os, random, sys

LEAVER = "mchen"

def make(seed, out):
    r = random.Random(seed)
    ids = random.Random(seed * 7919 + 1)   # IDs and secret values follow the seed too (lab values)
    hx = lambda n: '%0*x' % (2 * n, ids.getrandbits(8 * n))
    os.makedirs(out, exist_ok=True)
    users = ["jlee", "jdoe", LEAVER, "svc-backup", "pwalsh"]
    directory = {u: {"enabled": True, "kind": "service" if u.startswith("svc") else "human",
                     "roles": r.sample(["analyst", "admin", "vpn", "contractor", "deploy"],
                                        k=r.randint(1, 3))} for u in users}
    directory[LEAVER]["kind"] = "human"
    # sessions: several belong to the leaver, others to staff (decoys that must survive)
    sessions = {}
    for _ in range(r.randint(2, 4)): sessions[hx(4)] = LEAVER
    for u in ["jlee", "jdoe", "pwalsh"]:
        for _ in range(r.randint(1, 2)): sessions[hx(4)] = u
    # refresh tokens, same idea
    tokens = {}
    for _ in range(r.randint(1, 3)): tokens["rt-" + hx(3)] = LEAVER
    for u in ["jlee", "jdoe"]: tokens["rt-" + hx(3)] = u
    # shared secrets with a known-by list; some the leaver knew, some not
    shared = {
        "wifi-psk":   {"value": hx(8), "known_by": sorted(["jlee", "jdoe", LEAVER, "pwalsh"])},
        "deploy-key": {"value": hx(8), "known_by": sorted(["jdoe", LEAVER])},
        "db-root-pw": {"value": hx(8), "known_by": sorted(["jdoe"])},   # leaver never knew
    }
    # the leaver had interactive access to a service account (must be removed, account kept)
    svc_members = {"svc-backup": sorted(["jdoe", LEAVER])}
    # external/guest grants
    grants = {
        "partner-portal": {"user": LEAVER, "expires": None, "active": True},   # must be revoked
        "auditor-readonly": {"user": "pwalsh", "expires": None, "active": True},  # decoy: keep
    }
    identity = {"directory": directory, "sessions": sessions, "refresh_tokens": tokens,
                "shared_secrets": shared, "service_account_members": svc_members,
                "external_grants": grants}
    json.dump(identity, open(os.path.join(out, "identity.json"), "w"), indent=1, sort_keys=True)

    truth = {
        "leaver": LEAVER,
        "secrets_leaver_knew": sorted([k for k, v in shared.items() if LEAVER in v["known_by"]]),
        "secret_values_before": {k: v["value"] for k, v in shared.items()},
        "grants_to_revoke": sorted([g for g, v in grants.items() if v["user"] == LEAVER]),
        "svc_accounts_to_demember": sorted([s for s, m in svc_members.items() if LEAVER in m]),
        "must_survive_users": ["jlee", "jdoe", "pwalsh", "svc-backup"],
        "sessions_before": sessions, "tokens_before": tokens,
    }
    json.dump(truth, open(os.path.join(out, ".truth.json"), "w"), indent=1, sort_keys=True)
    n = sum(1 for u in sessions.values() if u == LEAVER)
    print(f"wrote {out}/identity.json | {LEAVER} has {n} session(s), "
          f"{sum(1 for u in tokens.values() if u==LEAVER)} token(s), "
          f"knew {len(truth['secrets_leaver_knew'])} shared secrets, "
          f"{len(truth['grants_to_revoke'])} external grant(s)")


# --- after you close it: start ---
AFTER_KEYS = ('used', 'exposed', 'replace', 'not_known')

def after_read(path):
    """Read after.json. Returns (the object, None) or (None, what is wrong with the file)."""
    if not os.path.isfile(path):
        return None, 'after.json is missing: the four answers of "After you close it" are not there yet'
    try:
        with open(path, encoding='utf-8') as f:
            got = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        return None, 'after.json cannot be read as JSON: %s' % e
    if not isinstance(got, dict):
        return None, 'after.json must hold one JSON object with an entry for each case'
    return got, None

def after_grade(want, got):
    """want: {case: {'used': word, 'shown': [groups], 'known': names that exist, 'exposed': (must, may),
    'replace': (must, may), 'order': [groups], 'not_known': (must, may)}}. Returns one line for each problem."""
    bad = []
    def texts(x):
        return isinstance(x, list) and all(isinstance(v, (str, int)) and not isinstance(v, bool) for v in x)
    for case in sorted(got):
        if case not in want:
            bad.append('%s: this case does not need the four answers' % case)
    for case, w in want.items():
        g = got.get(case)
        if not isinstance(g, dict):
            bad.append('%s: the four answers are missing' % case)
            continue
        for key in AFTER_KEYS:
            if key not in g:
                bad.append('%s, %s: no answer' % (case, key))
        if 'used' in g:
            u = g['used'] if isinstance(g['used'], dict) else {}
            shown = u.get('shown_by')
            if u.get('answer') != w['used']:
                bad.append('%s, used: "%s" is not what the case shows (yes, no or not-known)' % (case, u.get('answer')))
            elif not texts(shown) or not shown or len(shown) > 8:
                bad.append('%s, used: shown_by must be a list of 1 to 8 entries' % case)
            elif [x for x in shown if x not in w['known']]:
                bad.append('%s, used: shown_by names something that does not exist here, or that holds no record of a use' % case)
            elif not all(set(shown) & set(group) for group in w['shown']):
                bad.append('%s, used: shown_by does not name everything that shows it' % case)
        for key, what in (('exposed', 'something was exposed that you do not name'), ('replace', 'an action is missing')):
            if key not in g:
                continue
            must, may = w[key]
            if not texts(g[key]) or len(set(g[key])) != len(g[key]):
                bad.append('%s, %s: must be a list of codes, each once' % (case, key))
                continue
            if set(must) - set(g[key]):
                bad.append('%s, %s: %s' % (case, key, what))
            extra = [x for x in g[key] if x not in must and x not in may]
            if extra:
                bad.append('%s, %s: nothing in the case supports %s' % (case, key, ', '.join(map(str, extra))))
            if key == 'replace' and not extra:
                place = [next(i for i, group in enumerate(w['order']) if x in group) for x in g[key]]
                if place != sorted(place):
                    bad.append('%s, replace: the order lets the attacker back in or loses evidence' % case)
        if 'not_known' in g:
            must, may = w['not_known']
            rows = g['not_known'] if isinstance(g['not_known'], list) else []
            if not rows or not all(isinstance(r, dict) and len(str(r.get('question', '')).split()) >= 4 and r.get('ask') for r in rows):
                bad.append('%s, not_known: must be a list of {"question": a whole question, "ask": a code}' % case)
            else:
                ask = [str(r['ask']) for r in rows]
                if set(must) - set(ask):
                    bad.append('%s, not_known: a question these files cannot answer is missing' % case)
                if [x for x in ask if x not in must and x not in may]:
                    bad.append('%s, not_known: %s cannot answer it, or you already have it' % (
                        case, ', '.join(x for x in ask if x not in must and x not in may)))
    return bad

def after_report(want, path):
    """Grade the file at path, print the result, and return True when all four questions are answered for every case."""
    got, wrong = after_read(path)
    bad = [wrong] if wrong else after_grade(want, got)
    for line in bad:
        print('FAIL after: ' + line)
    print('After you close it: %s' % ('the four answers hold for %d case%s' % (len(want), '' if len(want) == 1 else 's')
                                     if not bad else 'not finished'))
    return not bad
# --- after you close it: end ---

LOGS = ("sign-in-log", "wifi-log", "deploy-log", "backup-log", "partner-log", "change-log")
ORDER = [("save-evidence",), ("disable-account", "new-secrets", "revoke-grant", "remove-member", "new-service-password"),
         ("end-sessions", "end-tokens", "partner-sessions"), ("check-additions",), ("search-logs",)]

def after_want(before, leaver):
    """The four answers, built from the environment as it was before the offboarding."""
    def roles(user):
        return tuple(before["directory"][user]["roles"])
    def case(shown, exposed, replace, must, may):
        return {"used": "not-known", "shown": shown, "known": set(LOGS), "exposed": exposed, "order": ORDER,
                "replace": (("save-evidence",) + replace + ("search-logs",), ("check-additions",)), "not_known": (must, may)}
    def extra(user):                            # an admin can reach other people's access too
        return ("staff-access",) if "admin" in roles(user) else ()
    knew = tuple(k for k, v in before["shared_secrets"].items() if leaver in v["known_by"])
    return {
        "account": case([["sign-in-log"]], (roles(leaver), extra(leaver)),
                        ("disable-account", "end-sessions", "end-tokens", "check-additions"), ("sign-in-log",), ("change-log",)),
        "shared-secrets": case([["wifi-log"], ["deploy-log"]], (knew, ()),
                               ("new-secrets",), ("wifi-log", "deploy-log"), ("change-log",)),
        "service-account": case([["backup-log", "sign-in-log"]], (("backups",) + roles("svc-backup"), extra("svc-backup")),
                                ("remove-member", "new-service-password"), (), ("backup-log", "sign-in-log", "change-log")),
        "partner-portal": case([["partner-log"]], (("partner-data",), ()),
                               ("revoke-grant", "partner-sessions"), ("partner-log",), ("change-log",))}


def check(statedir, after_path):
    try:
        truth = json.load(open(os.path.join(statedir, ".truth.json")))
    except (OSError, ValueError) as e:
        print(f"FAIL cannot read the answer key in {statedir}: {e} (run make first, from ~/mission-10)"); return 1
    L = truth["leaver"]
    try:
        a = json.load(open(after_path))
    except (OSError, ValueError) as e:
        print(f"FAIL cannot read {after_path}: {e}"); return 1
    ok = True
    def chk(cond, msg):
        nonlocal ok; ok = ok and cond
        print(f"{'PASS' if cond else 'FAIL'} {msg}")

    d = a.get("directory", {})
    chk(d.get(L, {}).get("enabled") is False, f"{L} account disabled")
    chk(d.get(L, {}).get("roles") in ([], None), f"{L} roles removed")
    chk(not any(u == L for u in a.get("sessions", {}).values()), f"no active session for {L}")
    chk(not any(u == L for u in a.get("refresh_tokens", {}).values()), f"no refresh token for {L}")
    for k in truth["secrets_leaver_knew"]:
        before = truth["secret_values_before"][k]
        now = a.get("shared_secrets", {}).get(k, {}).get("value")
        chk(isinstance(now, str) and now.strip() != "" and now != before, f"shared secret {k!r} rotated (new value)")
    for s in truth["svc_accounts_to_demember"]:
        mem = a.get("service_account_members", {}).get(s, [])
        chk(L not in mem, f"{L} removed from service account {s!r}")
        chk(d.get(s, {}).get("enabled") is True, f"service account {s!r} itself still enabled")
    for g in truth["grants_to_revoke"]:
        grants_after = a.get("external_grants", {})
        chk(g not in grants_after or grants_after[g].get("active") is False, f"external grant {g!r} revoked")
    # decoys: everyone else must be untouched
    for u in truth["must_survive_users"]:
        chk(d.get(u, {}).get("enabled") is True, f"{u} still enabled (not over-revoked)")
    sess_before_others = {s: u for s, u in truth["sessions_before"].items() if u != L}
    chk(all(a.get("sessions", {}).get(s) == u for s, u in sess_before_others.items()),
        "other users' sessions all intact")
    tok_before_others = {t: u for t, u in truth["tokens_before"].items() if u != L}
    chk(all(a.get("refresh_tokens", {}).get(t) == u for t, u in tok_before_others.items()),
        "other users' refresh tokens all intact")
    unknown = a.get("shared_secrets", {}).get("db-root-pw", {}).get("value")
    chk(unknown == truth["secret_values_before"]["db-root-pw"],
        "secret the leaver never knew was NOT rotated unnecessarily")
    # nothing else touched: compare with the before state that make wrote
    try:
        before = json.load(open(os.path.join(statedir, "identity.json")))
    except (OSError, ValueError):
        before = None
        chk(False, "state/identity.json (the before state) is readable")
    if before is not None:
        chk(all(d.get(u, {}).get("roles") == v.get("roles") for u, v in before["directory"].items() if u != L),
            "every other account's roles unchanged")
        for k in truth["secrets_leaver_knew"]:
            kb = a.get("shared_secrets", {}).get(k, {}).get("known_by", [])
            others = [u for u in before["shared_secrets"][k]["known_by"] if u != L]
            chk(L not in kb and all(u in kb for u in others),
                f"shared secret {k!r}: {L} dropped from known_by, other holders kept")
        for s, mem in before["service_account_members"].items():
            now = a.get("service_account_members", {}).get(s, [])
            chk(all(u in now for u in mem if u != L), f"other members of {s!r} kept")
        for g, gv in before["external_grants"].items():
            if g not in truth["grants_to_revoke"] and gv.get("active"):
                chk(a.get("external_grants", {}).get(g, {}).get("active") is True,
                    f"external grant {g!r} still active (it isn't {L}'s)")
        values = [v.get("value") for v in a.get("shared_secrets", {}).values()]
        chk(len(set(values)) == len(values), "no two shared secrets have the same value")
        parts = ("directory", "sessions", "refresh_tokens", "shared_secrets", "service_account_members", "external_grants")
        names = lambda env: {(p, k) for p in parts for k in env.get(p, {})} | \
            {(s, u) for s, mem in env.get("service_account_members", {}).items() for u in mem} | \
            {(k, u) for k, v in env.get("shared_secrets", {}).items() for u in v.get("known_by", [])}
        chk(set(a) <= set(before) and names(a) <= names(before), "nothing added that identity.json didn't have")
        chk(all(a.get("external_grants", {}).get(g, {}).get("user") == v.get("user")
                for g, v in before["external_grants"].items() if g in a.get("external_grants", {})),
            "every external grant still belongs to the same user")
    print("ALL CHECKS PASSED" if ok else "SOME CHECKS FAILED")
    try:
        want = after_want(before, L)
    except (AttributeError, TypeError, KeyError):
        print("FAIL after: state/identity.json is not the file that make wrote; run make again with your seed")
        return 1
    closed = after_report(want, os.path.join(os.path.dirname(after_path), "after.json"))
    print(f"Result: the offboarding {'holds' if ok else 'is not finished'}, "
          f"the four answers {'hold' if closed else 'are not finished'}")
    return 0 if ok and closed else 1


def main():
    p = argparse.ArgumentParser(description="Mission 10 generator and checker.")
    sub = p.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make"); m.add_argument("--seed", type=int, required=True); m.add_argument("--out", default="state")
    c = sub.add_parser("check"); c.add_argument("statedir"); c.add_argument("after")
    a = p.parse_args()
    if a.cmd == "make": make(a.seed, a.out); return 0
    try:
        return check(a.statedir, a.after)
    except (AttributeError, TypeError, KeyError) as e:
        print(f"FAIL {a.after} doesn't have the same structure as identity.json ({type(e).__name__}: {e})")
        print("SOME CHECKS FAILED"); return 1

if __name__ == "__main__":
    sys.exit(main())
```

Now generate your environment with your own seed. Any whole number works; write it down, because everything after this depends on it:

**Linux**

```bash
# Work in the mission folder
cd ~/mission-10
# Generate your mission state into the state folder from your seed (use your own number)
python3 mission10.py make --seed 7788 --out state
```

It writes `state/identity.json` (the environment before offboarding), and `state/.truth.json` (the answer key, used by `check`; don't open it until you've finished). The samples in this Mission came from Python 3.12.3 on Ubuntu 24.04 under WSL2. The script picks its values with Python's `random` module, which doesn't promise the same choices for a seed on every Python version, so a reviewer regenerating your seed should use the same version you did. A sample run reports what Mei still has:

```
wrote state/identity.json | mchen has 3 session(s), 1 token(s), knew 2 shared secrets, 1 external grant(s)
```

If you see `No such file or directory`, you aren't in `~/mission-10` or the script wasn't saved there: `ls` should list `mission10.py`. A `SyntaxError` or `IndentationError` means the paste was cut short or changed, so save the script again. If you typed the seed wrong, run `make` again with the right one before you start task 3; it overwrites both files.

**What the environment holds.** `state/identity.json` has six parts: `directory` (accounts, each enabled with roles), `sessions` (session id to user), `refresh_tokens` (token to user), `shared_secrets` (each with a value and a `known_by` list), `service_account_members` (who may use each service account), and `external_grants` (guest access, each with a user and an `active` flag). Mei appears across several of these. So do other users, whose access must remain exactly as it was. A real leaver usually has more places than these six: personal API keys and tokens, SSH keys in `authorized_keys` files, registered MFA devices and passkeys, and accounts in apps that don't use single sign-on. The lab keeps six so the checker can grade them; name the rest as follow-up in your executive summary.

**Your task is to produce `state/state-after.json`:** the same structure, transformed so Mei is fully offboarded and everyone else is untouched. Then `python3 mission10.py check state state/state-after.json` grades it.

## Your tasks

Record each command and its output in your notes as you go, with the time and your time zone. Run every command from `~/mission-10`; in a new terminal, `cd ~/mission-10` first. The `state/...` paths are relative to that folder.

1. **Inventory Mei's access.** Before changing anything, read `state/identity.json` and list every place Mei appears: her directory account and roles, each session, each refresh token, each shared secret whose `known_by` includes her, each service account she's a member of, and each external grant to her. This inventory is your checklist, and missing an item here is how a real leaver keeps access.
2. **Inventory what must survive.** Separately, list the access that must *not* change: the other users' accounts, their sessions and tokens, the service account itself (it still runs backups), and any shared secret Mei never knew. You'll check your result against this too.
3. **Write the offboarding.** Write a script (or do it by hand) that reads `identity.json` and produces `state-after.json` with all of these done:
    - disable `mchen`'s account and remove its roles
    - delete every session belonging to Mei
    - delete every refresh token belonging to Mei
    - rotate every shared secret Mei knew (give it a new value) and drop Mei from its `known_by`
    - remove Mei from every service account's member list, leaving the account itself enabled
    - set every external grant to Mei to `active: false`

    Do each by filtering or updating the structure, touching only `mchen`'s entries. A starting point for sessions: `{s: u for s, u in state["sessions"].items() if u != "mchen"}`. That line is a dict comprehension: it builds a new dictionary from every session ID `s` and user `u` in the sessions part, keeping only pairs whose user isn't Mei, so Mei's sessions drop out and everyone else's are copied unchanged. Here `state` is the whole environment you loaded with `json.load`, for example `state = json.load(open("state/identity.json"))`. Write the result inside a `with open("state/state-after.json", "w") as f:` block with `json.dump(state, f, indent=1)` so it stays readable.

    For a rotated secret, use a fresh random value such as `secrets.token_hex(8)` from Python's `secrets` module, the CSPRNG from Module 9: the checker only tests that the value changed, isn't empty and isn't used twice, but a real rotation needs a value nobody can guess.
4. **Grade and fix.** Run `python3 mission10.py check state state/state-after.json`. Fix your script until it prints `ALL CHECKS PASSED`. A passing run looks like this:

    ```
    PASS mchen account disabled
    PASS mchen roles removed
    PASS no active session for mchen
    PASS no refresh token for mchen
    PASS shared secret 'deploy-key' rotated (new value)
    PASS shared secret 'wifi-psk' rotated (new value)
    PASS mchen removed from service account 'svc-backup'
    PASS service account 'svc-backup' itself still enabled
    PASS external grant 'partner-portal' revoked
    PASS jlee still enabled (not over-revoked)
    PASS jdoe still enabled (not over-revoked)
    PASS pwalsh still enabled (not over-revoked)
    PASS svc-backup still enabled (not over-revoked)
    PASS other users' sessions all intact
    PASS other users' refresh tokens all intact
    PASS secret the leaver never knew was NOT rotated unnecessarily
    PASS every other account's roles unchanged
    PASS shared secret 'deploy-key': mchen dropped from known_by, other holders kept
    PASS shared secret 'wifi-psk': mchen dropped from known_by, other holders kept
    PASS other members of 'svc-backup' kept
    PASS external grant 'auditor-readonly' still active (it isn't mchen's)
    PASS no two shared secrets have the same value
    PASS nothing added that identity.json didn't have
    PASS every external grant still belongs to the same user
    ALL CHECKS PASSED
    FAIL after: after.json is missing: the four answers of "After you close it" are not there yet
    After you close it: not finished
    Result: the offboarding holds, the four answers are not finished
    ```

    The last three lines are about task 7, which you haven't done yet. Until you have, `check` ends with exit status 1.

    If it prints `FAIL cannot read state/state-after.json`, the file is missing or isn't valid JSON; `python3 -m json.tool state/state-after.json` shows where the JSON breaks. If it says the file doesn't have the same structure as identity.json, one part has the wrong type, for example a list where a dictionary belongs. If nearly every check fails, including other users' sessions, you probably ran `make` with a different seed after building your output: run `make` again with your recorded seed and rebuild `state-after.json`.

5. **Prove the naive approach fails.** Make a second output, `state/naive.json`, that *only* sets Mei's `enabled` to `false` (changes nothing else), so your real `state-after.json` isn't overwritten. Run `python3 mission10.py check state state/naive.json`. Expect the line `SOME CHECKS FAILED` below the checks; that's the point. The lines after it are about task 7. To count the failures, run `python3 mission10.py check state state/naive.json | grep '^FAIL' | grep -vc '^FAIL after'`. The second `grep` leaves out the line about task 7 (`-v`) and counts the rest (`-c`). The count is the same for every seed, because every environment gives Mei roles, sessions, tokens, two known secrets, a service account membership and a grant. Record how many checks fail and which ones. This is the point of the Mission: explain in two or three sentences why "we disabled their account" is not offboarding.
6. **Explain the shared-secret rotation.** One of your steps rotated secrets Mei knew but left the one she didn't (`db-root-pw`) alone. Explain why rotating a secret Mei knew is necessary even though `mchen`'s account is disabled, and why rotating the one she didn't know would be a mistake.
7. **Look back at the two weeks.** The access was open for two weeks after Mei left. Closing it doesn't tell you whether Mei, or somebody with a leaked password, came in before you did. Answer four questions, first in your notes in words, then in a file that `check` can read.

    **After you close it**

    | Question | What a good answer names |
    | --- | --- |
    | Was it used? | Whether anybody used this access after Mei's last day, and the log that shows it |
    | What was exposed? | Everything that could be reached with it |
    | What must be replaced or ended? | Each action, in an order that lets nobody back in |
    | What can't be known? | The question that stays open, and who or what might have the answer |

    Answer them for four kinds of access. Each is one case:

    | Case | What it is |
    | --- | --- |
    | `account` | Mei's account, with its roles, sessions and refresh tokens |
    | `shared-secrets` | The shared secrets Mei knew |
    | `service-account` | `svc-backup`, which Mei could use |
    | `partner-portal` | Mei's guest access at the partner |

    Save your answers as `state/after.json`. Don't mix it up with `state/state-after.json`, your result from task 3. Every value here is a placeholder:

    ```text
    {"account": {"used": {"answer": "yes", "shown_by": ["..."]},
                 "exposed": ["...", "..."],
                 "replace": ["...", "...", "..."],
                 "not_known": [{"question": "A whole question, in your words?", "ask": "..."}]},
     "shared-secrets": {"used": {}, "exposed": [], "replace": [], "not_known": []},
     "service-account": {"used": {}, "exposed": [], "replace": [], "not_known": []},
     "partner-portal": {"used": {}, "exposed": [], "replace": [], "not_known": []}}
    ```

    `used`: the answer is `yes`, `no` or `not-known`. `yes` needs a record of a use. `no` needs a record that would show a use and shows none. If nothing you have could show one, `not-known` is the honest answer, and you say which log would. Finding nothing is not the same as knowing that nothing happened. `shown_by` lists the log or logs that show it, or would. If a case holds two secrets, name the log for each.

    `not_known`: at least one question for each case, and where the answer might be. Both lists use these codes:

    | Code | What it holds |
    | --- | --- |
    | `sign-in-log` | Sign-ins to Northstar's accounts and uses of their refresh tokens, with time and address. A shared secret isn't an account, so its use isn't in here |
    | `wifi-log` | Which devices joined the Wi-Fi, and when. Everybody uses the same passphrase, so it can't name a person |
    | `deploy-log` | Each use of the deploy key, with the address it came from |
    | `backup-log` | Each use of `svc-backup`, and from which computer |
    | `partner-log` | Visits to the partner's portal. Only the partner has it |
    | `change-log` | Who made or changed an account, a role, a grant or a sign-in factor in the directory |
    | `identity-file` | `state/identity.json`, read once more |
    | `check-output` | The lines that `mission10.py check` prints |

    `exposed`: every code that fits the case, and no other. Look at `state/identity.json`, which shows the access as it was before you closed it.

    | Code | What could be reached |
    | --- | --- |
    | `admin`, `analyst`, `contractor`, `deploy`, `vpn` | Everything that role opens. Name each role that the account in the case held: `mchen` in the first case, `svc-backup` in the third |
    | `wifi-psk`, `deploy-key`, `db-root-pw` | Everything that shared secret opens |
    | `backups` | The nightly copies that the backup account can read |
    | `partner-data` | What the partner shows in its portal |
    | `staff-access` | Other people's accounts, sessions and tokens |

    `replace`: every action the case needs, in the order you would do them. In task 3 you wrote all changes into one file at once. In real life they happen one after another, and the order decides whether somebody slips back in. Use this one:

    1. Save the evidence that a later step or the passing of time would destroy.
    2. Shut the way in: disable the account, or replace the password or secret, or end the grant or membership.
    3. End the sessions and tokens that are still open. Do it after step 2: whoever can still sign in just opens a new one.
    4. Close other ways in that were added meanwhile.
    5. Search the logs for past use.

    Actions of the same step may stand in any order.

    | Code | Action |
    | --- | --- |
    | `save-evidence` | Keep a copy of the access list as it was, and ask the owner of each log to keep those two weeks |
    | `disable-account` | Disable Mei's account and remove its roles |
    | `end-sessions` | End every session of Mei's account |
    | `end-tokens` | Revoke every refresh token of Mei's account |
    | `new-secrets` | Give each shared secret Mei knew a new value, and pass it to the people who still need it |
    | `rotate-all` | Give every shared secret in the file a new value |
    | `remove-member` | Take Mei out of the service account's member list |
    | `new-service-password` | Give the service account a new password or key, and put it into the backup job. The file doesn't say whether Mei ever saw the old one |
    | `delete-service-account` | Delete the service account |
    | `revoke-grant` | End Mei's grant at the partner |
    | `partner-sessions` | Ask the partner to end any session that is still open in its portal |
    | `check-additions` | Look for what was added in Mei's name in those two weeks, such as a sign-in factor, a key, an account or a grant, and remove it |
    | `search-logs` | When you have the logs, search the two weeks and write down what you found and how far the logs reach |

    Then run the `check` command from task 4 again. Each `FAIL after:` line names the case and the question, and what kind of thing is wrong. Keep going until the last line says that the offboarding holds and the four answers hold. `check` can't judge how your question is worded, or your answers in words: read those yourself.

## What to hand in

Write these in the hand-in boxes that follow this list on the Mission page; the app saves them as you type, and **Save to course folder** writes them into your module folder in `My_Work` as `mission-10-hand-in.md`:

1. **Your seed**, your Python version (`python3 --version`), and the command that generates your environment.
2. **Your two inventories** from tasks 1 and 2: everywhere Mei appeared, and everything that had to survive.
3. **Your offboarding script** (or the steps you applied), and the final checker output showing `ALL CHECKS PASSED`.
4. **The naive-approach result** from task 5: the failing checks, and your explanation of why disabling the account isn't enough, plus your task 6 explanation of the shared-secret rotation.
5. **Answers**, two or three sentences each:
    1. Mei's account is disabled, but you skipped revoking refresh tokens. How could Mei still obtain working access, and for how long?
    2. Why does rotating a shared secret Mei knew actually remove her access, when disabling her account does not touch that secret?
    3. The service account `mchen` could use must keep running after offboarding. What did you do to it, and why is deleting it the wrong move?
    4. An access review a month from now would still be worth running even after a clean offboarding. Why?
6. **Two evidence notes** in the seven-field format from [Writing up your work](../01_Security_orientation/01-06_technical-writing.md) (Lesson 1.6): one proving Mei's sessions and tokens are gone, and one proving a named other user's access is intact.
7. **A three-sentence executive summary** for Northstar's IT lead: what access the departed contractor still had, what you revoked, and how you confirmed nothing else broke.
8. **The look back** from task 7: your `after.json`, the last three lines of the `check` run, ending in `Result: the offboarding holds, the four answers hold`, and your four answers in words for the account.

If you finished this Mission before task 7 was part of it, your `state-after.json` still holds: it gets the same verdict as before. Save the new `mission10.py` over the old one, write only `after.json`, and run `check` again.

**Portfolio record.** The folder this step makes is optional for the module and needed for your portfolio.

Before you export or commit anything, check that every file is your own work on fake or lab data and holds no real name, address, credential or key. Do not publish lab kit code you did not write, sample binaries or anything that could work as attack tooling; publish the report and the detections instead.

The app writes it for you: on the Portfolio page, open this Mission's write-up and fill in what is missing. The app copies your hand-in boxes into Evidence: read that text before you export. Click **Mark ready**, then open **Check and export** and follow [Publish your portfolio with GitHub Desktop](../../Reference_Library/09_Publish_your_portfolio_on_GitHub.md). In Edge or Chrome the export writes into a folder you pick; in other browsers, download each file on that page. It makes the folder `module-10` with a `README.md` and the folders `files` and `screenshots`, and a `NOTES.md` if you filled in its lines. **Add files** on the write-up copies your scripts, notes and screenshots into them.

**The other way, with Git.** Copy your hand-in files to a folder named `module-10` in your portfolio repository (a repository of your own work, private at first, described in *Building a portfolio*). Add a `README.md` with five sections: What it is, Reproduce, Evidence, Skills shown, What it does not show. Add a `NOTES.md` of five lines or fewer: what you did, one thing that went wrong, what you would check next. Commit and push it, as [Git fundamentals](../08_Scripting_automation_and_version_control/08-07_git.md) (Lesson 8.7) taught. Read it on GitHub as a stranger would before you make the repository public.

## Check your work

- [ ] `python3 mission10.py check state state/state-after.json` prints `ALL CHECKS PASSED`.
- [ ] Mei is disabled with no roles, no sessions, and no refresh tokens.
- [ ] Every shared secret Mei knew has a new value and no longer lists `mchen` in `known_by`; the secret Mei never knew is unchanged.
- [ ] Mei is removed from the service account, and that service account is still enabled.
- [ ] Every external grant to Mei is `active: false`.
- [ ] Every other user is still enabled, with their sessions and tokens intact.
- [ ] You showed that only disabling the account fails the checker, and explained why.
- [ ] Someone with your seed, your Python version and `mission10.py` could regenerate the environment and reach the same end state.
- [ ] The last line of the same `check` is `Result: the offboarding holds, the four answers hold`.

**Two runs that fail in task 7**, both real, with seed 7788 and a right `state-after.json`. The first has no `after.json`: you saw its last lines in task 4. The second says that the account was not used, because nothing was found, ends the sessions before the account is disabled, and forgets what is still open at the partner:

```text
ALL CHECKS PASSED
FAIL after: account, used: "no" is not what the case shows (yes, no or not-known)
FAIL after: account, replace: the order lets the attacker back in or loses evidence
FAIL after: partner-portal, replace: an action is missing
After you close it: not finished
Result: the offboarding holds, the four answers are not finished
```

**After you close it, for the account with seed 7788.** Compare it with yours after you've written yours. In this environment Mei's roles were `admin` and `deploy`; yours may differ.

- *Was it used?* Not known. `state/identity.json` lists the sessions and tokens that exist, but no time and no address. Northstar's sign-in log would show it.
- *What was exposed?* Everything an administrator and a deployer can open. An administrator can also make new accounts, so the look for additions matters more here.
- *What must be replaced or ended?* Keep the access list and ask for the logs, disable the account, end its sessions and tokens, look for what was added in Mei's name, then search the two weeks.
- *What can't be known?* Whether anybody signed in as Mei after the last day, and from where. If the log goes back less than two weeks, part of the answer is lost for good: say which days.

```text
"account": {"used": {"answer": "not-known", "shown_by": ["sign-in-log"]},
            "exposed": ["admin", "deploy"],
            "replace": ["save-evidence", "disable-account", "end-sessions", "end-tokens",
                        "check-additions", "search-logs"],
            "not_known": [{"question": "Did anybody sign in as Mei after the last day?", "ask": "sign-in-log"}]}
```

For the other three cases, ask yourself: does any file you have hold a time or a use? Who owns the log that does? Would your actions still leave somebody with a secret, a password or an open page that works?

Limits of this Mission: `check` reads the answer key from your own folder (`state/.truth.json`), so nothing stops you opening it. The codes that pass for `after.json` stand in the script, too. Not looking is an honor rule, not a control: a pass counts only if you didn't read the key before you finished, and your notes, not the PASS line, are what show the skill.

## If your computer can't run a VM

This Mission is pure Python and needs no root, no network and no special hardware. Any computer with Python 3 runs it: on Windows use Git Bash or PowerShell with `python`, on macOS use `python3`. In PowerShell, save the script with a text editor instead of the `cat` heredoc and run the commands one at a time: Windows PowerShell 5.1 doesn't accept `&&` (PowerShell 7 does), and there's no `grep`, so count the FAIL lines by eye. State which you used.

If you can't run code at all, do the reasoning on paper. From `mission10.py`, work out the six parts of the environment and everywhere the leaver appears. Write out, part by part, exactly what the offboarding must change and what it must leave alone, and for the naive "disable the account only" approach, list which of the checker's tests would fail and why. Answer task 7 in words. In your evidence notes, state under "What I don't know" that you reasoned from the generator rather than running the offboarding.

---

[Module 10 overview](00_Module_overview.md)
