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
