#!/usr/bin/env python3
"""Mission 10 generator and checker (stdlib only).

  python3 mission10.py make  --seed 7788 --out state
  python3 mission10.py check state state/state-after.json

`make` writes state/identity.json (the environment before offboarding) and
state/.truth.json (the answer key; don't read it until you finish). A departed
contractor still has access scattered across the environment. Offboard them by
transforming identity.json into state-after.json, then `check` grades it: the
contractor must be fully cut off AND nobody else's access may break.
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
        chk(now is not None and now != before, f"shared secret {k!r} rotated (new value)")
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
    print("ALL CHECKS PASSED" if ok else "SOME CHECKS FAILED")
    return 0 if ok else 1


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
