# Lesson 10.3: Sessions and logout

Module 10: Identity and access · about 95 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

When Jordan Lee (`jlee`) logs into Northstar's portal, they authenticate once and then click around for an hour without re-entering a password on every page. Something is remembering that this browser is Jordan. That something is a session, and it is the thing an attacker most wants to steal, because holding a valid session is as good as being logged in, with no password or second factor required.

Attackers work hard to get past login. In 2022 an attacker reached Uber's internal systems with a contractor's password, which Uber said was likely bought after malware infected the contractor's personal device, and then kept sending MFA approval requests until the contractor accepted one. Stealing the session goes one step further: it skips the password and the MFA prompt entirely. Malware on a victim's computer can copy the browser's session cookies, and phishing kits that sit between the victim and the real site can capture the session cookie right after the victim completes MFA. Microsoft has documented attackers doing exactly this to get past MFA (Module 12 covers phishing kits). All the work Module 10 puts into strong authentication is wasted if the session that authentication creates can be lifted and reused, or if it can't be cut off the moment you need to.

This lesson is about the life of a session after login: how a server remembers who you are across stateless requests, how long a session should live, and, most importantly, how to end one on demand. Ending sessions is where identity meets incident response: when a laptop is stolen, a password is reset, or a contractor leaves, someone has to be able to revoke access immediately. That revocation is the heart of Mission 10.

## Before you start

This lesson builds on these:

- HTTP being stateless, and cookies carrying a session ID between requests, from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3). It also defined `HttpOnly` (hide the cookie from page scripts) and `SameSite` (limit sending it with cross-site requests). This lesson uses those but doesn't re-teach them.
- Account recovery as an alternate front door, from [Authentication, authorization and accounting](10-01_aaa.md) (Lesson 10.1).
- Secure random values from a CSPRNG, from [Signatures, key exchange and randomness](../09_Cryptography_and_PKI/09-03_signatures.md) (Lesson 9.3): a session ID must be unguessable.
- A Linux terminal: your WSL2 Ubuntu 24.04 terminal from Module 1, or the Ubuntu lab guest. The outputs shown here were captured in WSL2 Ubuntu 24.04 (Python 3.12.3) in November 2026.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain how a server-side session turns a stateless protocol into a logged-in experience.
- Explain idle and absolute timeouts and why both exist.
- Revoke a single session and all of a user's sessions, and explain why server-side sessions make this possible.
- Explain session fixation and how rotating the session ID at login prevents it.
- Explain why logout, timeout and recovery all have to touch sessions to actually cut off access.

## Sessions and revocation

### The problem

HTTP is stateless: each request stands alone, and the server forgets you between clicks. So after Jordan authenticates once, every later request has to re-prove it's still Jordan, without asking for the password again. The usual answer is a **session**: the server remembers that one authenticated visit and gives the browser a token to present on each request. That solves the convenience problem and creates a new one. Whoever holds that token is treated as `jlee`, so the token has to be unguessable, protected in transit, and, when the time comes, killable.

### Server-side sessions

When Jordan logs in, the server creates a record of the session and gives the browser a session ID in a cookie (the mechanism from [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3)). The ID is a long random value; the real data about the session lives on the server in a **server-side session store**, keyed by that ID. The cookie is just the key; the server looks up who it belongs to on each request. How long is long enough? OWASP's Session Management Cheat Sheet asks for at least 64 bits of entropy (randomness an attacker would have to guess), and NIST SP 800-63B-4 also requires session secrets of at least 64 bits from an approved random generator. The lab below uses 144 bits.

This design has a property that matters enormously for security: because the server holds the session record, the server can delete it. Delete the record and the cookie the browser still has becomes worthless, because the lookup fails. That is **session revocation**, and it is the difference between "please log out" and "you are now out, immediately, whether you like it or not."

Sessions also shouldn't live forever. Two timeouts bound them:

- An **idle timeout** ends a session after a period with no activity (say 15 minutes), so an unattended logged-in browser doesn't stay open indefinitely.
- An **absolute timeout** ends a session a fixed time after login (say 8 hours) no matter how active it is, capping how long a single authentication is trusted.

Both exist because they catch different risks: the idle timeout handles the walked-away-from laptop, the absolute timeout handles the stolen long-lived session and forces periodic re-authentication. The 15 minutes and 8 hours are examples, not a standard. NIST SP 800-63B-4 sets reauthentication limits by assurance level. For ordinary multi-factor logins (its AAL2 level) the overall timeout should be no more than 24 hours and the inactivity timeout no more than 1 hour. At its highest level (AAL3) the overall limit is 12 hours and inactivity should be no more than 15 minutes; at AAL1 the overall timeout should be no more than 30 days. OWASP's cheat sheet gives common idle timeouts of 2 to 5 minutes for high-value apps and 15 to 30 minutes for low-risk ones, and suggests an absolute timeout of 4 to 8 hours for an app people use through an office workday.

The picture shows the cycle the worked example runs: the browser's cookie is only a key, and the record on the server decides.

![The life of a server-side session in the lesson's sessiondemo.py. At login the server creates a record that maps a random 24-character session ID to jlee and sends the ID in a cookie marked HttpOnly and SameSite=Strict. Each later request carries the cookie; the server looks the ID up in its store and answers 200 welcome jlee. Logout deletes the record on the server. The browser still holds the same cookie, but the lookup now fails, so the next request gets 401. The 15-minute idle timeout and the 8-hour absolute cap also end a session by deleting its record.](assets/10-03-session-lifecycle.svg)

### Worked example: login, use, revoke

Here is a small server that does the whole cycle, built from the standard library and run in one process: the routes are plain functions a web server would call, and a lab clock stands in for real time so the timeouts can be shown without waiting. Login creates a server-side session and sets an `HttpOnly; SameSite=Strict` cookie; an authenticated page checks the store; logout deletes the server-side record. (A real server would check the password at login; this one assumes that already happened.) The demo at the bottom plays the client:

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m10lab/sessions && cd ~/m10lab/sessions
# Write sessiondemo.py: an in-process teaching session server (random ids, idle and absolute timeouts, login, logout, log out everywhere)
cat > sessiondemo.py <<'EOF'
"""Teaching session server for Lesson 10.3: standard library only, in one process.
The "routes" are plain functions a real web server would call; nothing listens on a port.
Time comes from a lab clock (NOW) that the demos move forward, so runs are repeatable."""
import secrets

IDLE = 15 * 60            # idle timeout: 15 minutes with no activity
ABSOLUTE = 8 * 3600       # absolute timeout: 8 hours after login, active or not
NOW = [1793360000]        # lab clock in Unix seconds; demos advance NOW[0] instead of sleeping
SESSIONS = {}             # server-side store: session id -> {user, created, last}
DROPPED = {}              # session id -> why the server dropped it

def show(sid):
    # Session ids are secrets: print their shape, never the value.
    return "<random %d-char id>" % len(sid)

def new_session(user=None):
    sid = secrets.token_urlsafe(18)                     # unguessable id from a CSPRNG
    SESSIONS[sid] = {"user": user, "created": NOW[0], "last": NOW[0]}
    return sid

def valid(sid):
    """Return the session's user, or None. Expired sessions are deleted here."""
    s = SESSIONS.get(sid)
    if s is None:
        return None
    if NOW[0] - s["last"] > IDLE:
        DROPPED[sid] = "idle timeout"
    elif NOW[0] - s["created"] > ABSOLUTE:
        DROPPED[sid] = "absolute cap"
    else:
        s["last"] = NOW[0]                              # activity resets the idle clock
        return s["user"]
    del SESSIONS[sid]
    return None

# --- routes ---
def post_login(user, cookie_sid=None):
    # A real server checks the password here; this one assumes it already passed.
    SESSIONS.pop(cookie_sid, None)                      # rotate: drop any pre-login id
    sid = new_session(user)
    return 200, "logged in", "sid=%s; HttpOnly; SameSite=Strict; Path=/" % sid, sid

def get_home(sid):
    user = valid(sid) if sid else None
    return (200, "welcome " + user) if user else (401, "no valid session")

def post_logout(sid):
    SESSIONS.pop(sid, None)                             # server-side revocation
    return 200, "logged out"

def revoke_all(user):
    gone = [s for s, v in SESSIONS.items() if v["user"] == user]
    for s in gone:
        del SESSIONS[s]
    return len(gone)

def post_logout_everywhere(sid):
    user = valid(sid)
    if not user:
        return 401, "no valid session"
    return 200, "revoked %d session(s)" % revoke_all(user)

if __name__ == "__main__":
    print("GET /home with no cookie:", get_home(None))
    code, msg, cookie, sid = post_login("jlee")
    print("POST /login -> %d %s | Set-Cookie: %s" % (code, msg, cookie.replace(sid, show(sid))))
    print("GET /home with session :", get_home(sid))
    print("POST /logout           :", post_logout(sid))
    print("GET /home after logout :", get_home(sid), "(same cookie, now revoked server-side)")
EOF
# Run its demo: no cookie, login, home, logout, home again
python3 sessiondemo.py
```

```text
GET /home with no cookie: (401, 'no valid session')
POST /login -> 200 logged in | Set-Cookie: sid=<random 24-char id>; HttpOnly; SameSite=Strict; Path=/
GET /home with session : (200, 'welcome jlee')
POST /logout           : (200, 'logged out')
GET /home after logout : (401, 'no valid session') (same cookie, now revoked server-side)
```

The program prints the session ID's shape, not its value: an ID is a secret, and a real one is different on every run.

Read the last two lines together. The browser still holds the exact same cookie after logout, but the request is rejected, because the server deleted the session record and the lookup now fails. The power to reject is on the server, not in the cookie. This is the whole reason server-side sessions matter for revocation.

The lab takes three shortcuts that a real deployment must not take:

- **No `Secure` attribute.** The lab never talks over a network, so there is no HTTPS connection to restrict the cookie to. A real session cookie must carry `Secure` so the browser only sends it over HTTPS: NIST SP 800-63B-4 says session cookies SHALL be accessible only on HTTPS sessions. OWASP also recommends naming it with the `__Host-` prefix, for example `__Host-sid`. A browser accepts a `__Host-` cookie only if it has `Secure`, `Path=/` and no `Domain` attribute, which ties it to the exact host that set it. The lab already leaves `Domain` out, which makes the cookie host-only. A real header would look like `Set-Cookie: __Host-sid=...; Secure; HttpOnly; SameSite=Strict; Path=/`.
- **Logout doesn't touch the browser's cookie.** `post_logout` deletes the server record, which is what actually ends access. A real logout also tells the browser to drop its copy by sending the same cookie name again with `Max-Age=0` (a zero or negative `Max-Age` expires the cookie immediately), so a dead ID isn't left lying around.
- **The store is a dictionary in memory.** It vanishes when the process ends, and only that one process can see it. A real server keeps sessions in a shared store (a database or cache), so every web server behind a load balancer sees the same records and a revocation takes effect everywhere.

If the Python is new to you, here is how the code works:

- `SESSIONS` and `DROPPED` are ordinary dictionaries at the top of the file (module level). They play the part of the session store. Every `python3` run starts with them empty.
- `NOW = [1793360000]` is a list holding one number, a fixed Unix time (seconds since 1 January 1970) used as the lab clock. It is a list so other scripts can share it: `from sessiondemo import NOW` gives your script the same list object, and `NOW[0] += 60` changes the number inside it, which `valid` then sees. If `NOW` were a plain integer, `NOW += 60` in your script would only point your own name at a new number, and `sessiondemo` would never notice.
- `secrets.token_urlsafe(18)` takes 18 random bytes from the operating system's CSPRNG and Base64url-encodes them (Base64 that uses `-` and `_` instead of `+` and `/`, so the result is safe in a URL or a cookie). 18 bytes is 144 bits, and 18 bytes encode to exactly 24 characters with no `=` padding, which is the `24-char` in the output.
- The routes return tuples such as `(200, 'welcome jlee')`: an HTTP status code and a message. `post_login` returns four values, and `code, msg, cookie, sid = post_login("jlee")` unpacks them into four names.
- `"revoked %d session(s)" % n` is Python's older `%` formatting: `%d` is replaced by an integer and `%s` by a string, taken from the value (or tuple of values) after the `%`.
- `SESSIONS.get(sid)` returns `None` instead of raising an error when the key is missing. `SESSIONS.pop(sid, None)` removes the key if it is there and quietly does nothing if it isn't. `del SESSIONS[sid]` removes a key that must exist.
- `valid` compares with `>`, so a session idle for exactly 15 minutes still passes and one idle a second longer is dropped. The 8-hour cap works the same way.
- `revoke_all` first builds a list of matching IDs with a list comprehension (`[s for s, v in SESSIONS.items() if ...]`) and only then deletes them, because Python raises an error if you delete keys from a dictionary while looping over it.
- `if __name__ == "__main__":` runs the demo only when you run the file directly with `python3 sessiondemo.py`. When another script imports `sessiondemo`, that block is skipped, so the later scripts get the functions without the demo output.
- The later scripts use two import styles. `from sessiondemo import valid` copies a name into your script. `import sessiondemo` lets you reach inside the module, so `sessiondemo.IDLE = 2` changes the value `valid` reads on its next call. `from sessiondemo import IDLE` followed by `IDLE = 2` would only change your script's own name, and the timeout would stay at 15 minutes. Part 2 of Try it relies on this.

Timeouts work the same way, by checking the stored timestamps. `valid` in `sessiondemo.py` enforces a 15-minute idle timeout and an 8-hour absolute cap and drops the record when either is exceeded. This script moves the lab clock forward instead of waiting:

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/sessions
# Write timeouts.py: moves the lab clock to show the 15-minute idle timeout and the 8-hour absolute cap
cat > timeouts.py <<'EOF'
from sessiondemo import NOW, SESSIONS, DROPPED, new_session, valid

sid = new_session("jlee")
print("fresh session valid:", valid(sid))
NOW[0] += 16 * 60                                       # 16 minutes with no request
print("after 16 min idle   :", valid(sid), "(%s, dropped)" % DROPPED[sid])

sid = new_session("jlee")
NOW[0] += 9 * 3600                                      # 9 hours after login...
SESSIONS[sid]["last"] = NOW[0] - 60                     # ...and last used a minute ago
print("active but 9h old    :", valid(sid), "(%s, dropped)" % DROPPED[sid])
EOF
# Run it
python3 timeouts.py
```

```text
fresh session valid: jlee
after 16 min idle   : None (idle timeout, dropped)
active but 9h old    : None (absolute cap, dropped)
```

A session idle for 16 minutes is rejected and removed; one created 9 hours ago is rejected even though it was used a minute ago, because the absolute cap doesn't care about activity.

Here is the limit this sets up for later. All of this works because the session is *stateful*, held on the server. Some systems instead use a self-contained **stateless token** that carries the user's identity inside a signed blob, so the server doesn't store anything and can't simply delete a record to revoke it. Revoking those is genuinely harder, and you'll see how it's handled in [Tokens and JWTs](10-06_tokens.md) (Lesson 10.6).

### Check your understanding

1. Jordan's browser still holds the session cookie after they click "log out." Explain to a colleague why the cookie no longer gets them in.
2. A site has a 15-minute idle timeout and no absolute timeout. Explain to its developer what risk the missing absolute timeout leaves.
3. Explain to a developer why a stateless signed token is harder to revoke than a server-side session record.

## Recovery, logout and sessions

### The problem

Logout looks trivial: delete the session. But real situations are messier. Jordan is logged in on a laptop, a phone and a tablet, and resets their password because they think an account was compromised. Ending the one session on the laptop they're holding does nothing about the other two, which may be exactly where the attacker is. And at the other end of the session's life, logging in has its own trap: if the attacker can set `jlee`'s session ID *before* Jordan authenticates, logout and timeouts won't protect Jordan. So logout, recovery and login all have to touch sessions correctly, or access doesn't actually get cut off.

### Local logout versus logging out everywhere

A normal **logout** ends the current session: delete this one record. That's right for "I'm done for now." But after a password reset or a suspected compromise, you need to end *every* session the user has, on every device, because you don't know which ones are the attacker's. Because the server holds all of a user's session records, it can delete them all at once.

### Worked example: logging out everywhere

`revoke_all` is already in `sessiondemo.py`: it deletes every session record whose stored user matches. It sits behind a `/logout-everywhere` route that first checks the caller's own session. Run it when Jordan has three sessions (laptop, phone, tablet) and Joe Doe (`jdoe`) has one:

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/sessions
# Write everywhere.py: three jlee sessions and one jdoe session, then log out everywhere from one
cat > everywhere.py <<'EOF'
from sessiondemo import SESSIONS, new_session, get_home, post_logout_everywhere

def count(user):
    return sum(1 for v in SESSIONS.values() if v["user"] == user)

laptop, phone, tablet = new_session("jlee"), new_session("jlee"), new_session("jlee")
other = new_session("jdoe")
print("jlee sessions: %d | jdoe sessions: %d" % (count("jlee"), count("jdoe")))
print('jlee resets password -> "log out everywhere"')
print("POST /logout-everywhere from the laptop:", post_logout_everywhere(laptop))
print("jlee sessions now: %d | jdoe untouched: %d" % (count("jlee"), count("jdoe")))
print("phone :", get_home(phone), "| jdoe:", get_home(other))
EOF
# Run it
python3 everywhere.py
```

```text
jlee sessions: 3 | jdoe sessions: 1
jlee resets password -> "log out everywhere"
POST /logout-everywhere from the laptop: (200, 'revoked 3 session(s)')
jlee sessions now: 0 | jdoe untouched: 1
phone : (401, 'no valid session') | jdoe: (200, 'welcome jdoe')
```

All three of Jordan's sessions are gone, so the phone's cookie now gets a 401, and Joe's session is untouched. This "log out everywhere" is why a password reset should always revoke existing sessions: otherwise the attacker's session survives the very reset meant to lock them out. It's the same mechanism Mission 10 uses to cut off a departed contractor.

### Session fixation

The dangerous login trap is **session fixation**: the attacker gets a victim to use a session ID the attacker already knows, then waits for the victim to authenticate and rides the now-authenticated session. For example, the attacker visits the site, gets a session ID, and tricks Jordan into using that same ID (through a crafted link or an injected cookie). If the server keeps the same session ID across the login, then once Jordan authenticates, the attacker's known ID is now a logged-in Jordan session.

The fix is simple and standard: **rotate the session ID at login**. On successful authentication, issue a brand-new session ID and discard the pre-login one, so whatever ID the attacker planted is now worthless. `post_login` in `sessiondemo.py` does this with `SESSIONS.pop(cookie_sid, None)` before it creates the new session:

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/sessions
# Write rotation.py: logs in with a pre-login session id and shows the server issues a new one
cat > rotation.py <<'EOF'
from sessiondemo import SESSIONS, new_session, post_login, get_home, show

pre = new_session()                     # anonymous pre-login session (an attacker could plant this id)
code, msg, cookie, post = post_login("jlee", cookie_sid=pre)
print("pre-login id : %s" % show(pre))
print("post-login id: %s | same id? %s" % (show(post), pre == post))
print("old id still valid?", pre in SESSIONS, "| GET /home with old id:", get_home(pre))
EOF
# Run it
python3 rotation.py
```

```text
pre-login id : <random 24-char id>
post-login id: <random 24-char id> | same id? False
old id still valid? False | GET /home with old id: (401, 'no valid session')
```

The ID the browser carried before login is dropped, and a fresh one is issued at the moment of authentication. Any ID an attacker fixed in advance never becomes an authenticated session. The same habit, issuing a fresh session and invalidating the old, applies at other privilege changes too, such as stepping up to an admin role.

### Sessions and recovery

Recovery (from [Authentication, authorization and accounting](10-01_aaa.md) (Lesson 10.1)) ties the two concepts together. When a user recovers an account, the recovery flow should assume the account may have been in hostile hands, so it revokes all existing sessions as part of the reset, exactly the "log out everywhere" above, and cancels any reset links or codes still outstanding. OWASP's Forgot Password Cheat Sheet recommends both after recovery from a suspected compromise. A recovery that sets a new password but leaves the attacker's session alive has fixed nothing. And ending sessions isn't the last step. Someone who was inside the account may have added their own way back: a sign-in method such as another phone, a recovery address, an API key, an app's access or a role. Check for those before you hand the account back; [Identity lifecycle and workload identities](10-08_identity-lifecycle.md) (Lesson 10.8) lists them under recovery. This is the pattern to remember: any event that changes trust in an account (logout, password reset, recovery, deprovisioning) must reach into the session store and end the sessions that event distrusts.

You'll build the authorization decisions these sessions carry in the next lesson.

### Check your understanding

4. Jordan resets their password on their laptop but the attacker is logged in on another device. Why does a plain local logout fail to help, and what should the reset do instead?
5. An attacker plants a known session ID in Jordan's browser and waits for Jordan to log in. What is this attack called, and how does rotating the session ID at login defeat it?
6. A developer's account-recovery flow sets a new password and nothing else. Explain why it should also revoke every existing session.

## Common mistakes

**Putting session data in the cookie instead of a server-side store.** If the cookie carries the real session state rather than a random key to a server record, the server can't revoke it by deleting a record, and tampering becomes a worry. Keep a random ID in the cookie and the state on the server (or use properly managed signed tokens, *Tokens and JWTs*).

**Reusing the session ID across login.** Keeping the pre-login ID after authentication enables session fixation. Issue a new session ID at every login and privilege change.

**Logout that only clears the cookie.** Deleting the cookie on the browser without deleting the server-side record leaves the session alive for anyone who copied the cookie. Revoke on the server.

**Resetting a password without revoking sessions.** A reset that leaves existing sessions active lets a logged-in attacker survive the reset meant to evict them. Always "log out everywhere" on reset and recovery.

**Only an idle timeout, or only an absolute one.** Idle alone lets a stolen active session live forever; absolute alone lets an abandoned session sit open until the cap. Use both.

## Try it

This takes about 35 minutes. Work in your Ubuntu 24.04 terminal (WSL2 or the lab guest) as your ordinary user, standing in `~/m10lab/sessions`. Nothing here needs sudo or an install, and nothing touches a network. Every part imports `sessiondemo.py` from the first worked example, so make that first. If any script stops with `ModuleNotFoundError: No module named 'sessiondemo'`, you're in the wrong folder or skipped that block: run `cd ~/m10lab/sessions` and, if `sessiondemo.py` still isn't there, rerun the first worked example's block. Each script is a fresh `python3` run, so the store starts empty every time. Try each part yourself first; one way to do it follows each part.

**Part 1: Try to guess a session ID**

Purpose: see that the server accepts only IDs it issued, and check the real ID against OWASP's 64-bit minimum.

Do: log in, send a request with a made-up cookie value, and print how many random bits the real ID carries. The script works the bits out from the 18 bytes `post_login` asks `token_urlsafe` for (18 x 8); it doesn't measure them.

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/sessions
# Write guess.py: compares the real session cookie with a guessed one
cat > guess.py <<'EOF'
from sessiondemo import post_login, get_home

code, msg, cookie, sid = post_login("jlee")
print("real cookie     :", get_home(sid))
print("guessed cookie  :", get_home("jlee-session-1"))
print("id length/bits  : %d chars, %d random bits" % (len(sid), 18 * 8))
EOF
# Run it
python3 guess.py
```

```text
real cookie     : (200, 'welcome jlee')
guessed cookie  : (401, 'no valid session')
id length/bits  : 24 chars, 144 random bits
```

Expected: the real cookie gets `(200, 'welcome jlee')`, the guess gets `(401, 'no valid session')`, and the ID is 24 characters carrying 144 random bits.

If it differs: a length other than 24 means the argument to `token_urlsafe` in your `sessiondemo.py` isn't 18. A 200 for the guess means your copy of `valid` accepts IDs that aren't in `SESSIONS`; compare it with the worked example.

**Part 2: Make the idle timeout fire**

Purpose: watch the idle timeout end a session that nobody used.

Do: set the idle timeout to 2 seconds, log in, move the lab clock 3 seconds forward, and request the page again. Which timeout fired?

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/sessions
# Write idle2.py: sets the idle timeout to 2 seconds and waits 3 on the lab clock
cat > idle2.py <<'EOF'
import sessiondemo
from sessiondemo import NOW, DROPPED, post_login, get_home

sessiondemo.IDLE = 2                    # idle timeout: 2 seconds
code, msg, cookie, sid = post_login("jlee")
print("right after login:", get_home(sid))
NOW[0] += 3                             # wait 3 seconds on the lab clock
print("3 s later        :", get_home(sid), "| dropped for:", DROPPED[sid])
EOF
# Run it
python3 idle2.py
```

```text
right after login: (200, 'welcome jlee')
3 s later        : (401, 'no valid session') | dropped for: idle timeout
```

Expected: a 200 right after login, then a 401 three seconds later with `dropped for: idle timeout`.

If it differs: if you get `(200, 'welcome jlee')` the second time and then a `KeyError` traceback, your script changed its own copy of `IDLE` (for example `from sessiondemo import IDLE` then `IDLE = 2`) instead of `sessiondemo.IDLE`. Use `import sessiondemo` and assign to `sessiondemo.IDLE`, as shown.

**Part 3: Make the absolute cap fire on a busy session**

Purpose: see that activity doesn't keep a session alive past its absolute timeout.

Do: set the absolute cap to 10 seconds, log in, then send a request every 4 seconds of lab time, four times, and print why the session was dropped. `DROPPED.get(sid)` prints `None` if the session was never dropped, instead of raising an error.

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/sessions
# Write absolute2.py: sets a 10-second absolute cap and makes a request every 4 seconds
cat > absolute2.py <<'EOF'
import sessiondemo
from sessiondemo import NOW, DROPPED, post_login, get_home

sessiondemo.ABSOLUTE = 10               # absolute cap: 10 seconds after login
code, msg, cookie, sid = post_login("jlee")
for elapsed in (4, 8, 12, 16):          # a request every 4 seconds, never idle
    NOW[0] += 4
    print("%d s after login:" % elapsed, get_home(sid))
print("dropped for:", DROPPED.get(sid))
EOF
# Run it
python3 absolute2.py
```

```text
4 s after login: (200, 'welcome jlee')
8 s after login: (200, 'welcome jlee')
12 s after login: (401, 'no valid session')
16 s after login: (401, 'no valid session')
dropped for: absolute cap
```

Expected: from the code, the requests at 4 and 8 seconds should succeed, the request at 12 seconds should get a 401 even though the previous request was only 4 seconds earlier, the one at 16 seconds should also get a 401, and the last line should read `dropped for: absolute cap`.

If it differs: `dropped for: None` with four 200s means the cap never fired; check that you assigned `sessiondemo.ABSOLUTE`, not a name you imported. `idle timeout` instead of `absolute cap` means your clock steps are larger than the idle timeout.

**Part 4: Revoke one session, then all of them**

Purpose: practice both kinds of revocation and see that a local logout leaves the user's other sessions alive.

Do: give Jordan a laptop session and a phone session, log out on the laptop, check both, then log out everywhere from the phone.

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/sessions
# Write revoke.py: logout on one device, then log out everywhere from another
cat > revoke.py <<'EOF'
from sessiondemo import new_session, get_home, post_logout, post_logout_everywhere

laptop, phone = new_session("jlee"), new_session("jlee")
print("POST /logout from the laptop:", post_logout(laptop))
print("laptop:", get_home(laptop), "| phone:", get_home(phone))
print("POST /logout-everywhere from the phone:", post_logout_everywhere(phone))
print("phone :", get_home(phone))
EOF
# Run it
python3 revoke.py
```

```text
POST /logout from the laptop: (200, 'logged out')
laptop: (401, 'no valid session') | phone: (200, 'welcome jlee')
POST /logout-everywhere from the phone: (200, 'revoked 1 session(s)')
phone : (401, 'no valid session')
```

Expected: from the code, the laptop should get a 401 after its logout while the phone still gets `(200, 'welcome jlee')`; log out everywhere should report one revoked session (the laptop's was already gone), and the phone should then get a 401.

If it differs: a phone 401 straight after the laptop logout means your `post_logout` deletes more than the one session it was given. A count of 2 means the laptop's record survived its logout.

**Part 5: Break login on purpose (session fixation)**

Purpose: see session fixation work against a login that doesn't rotate the ID, and fail against one that does.

Do: keep the browser's pre-login ID instead of issuing a new one, plant an ID the way an attacker would, then compare with the real `post_login`.

**Linux**

```bash
# Work in the lab folder
cd ~/m10lab/sessions
# Write fixation.py: a login that reuses a planted session id (the bug) next to one that rotates it
cat > fixation.py <<'EOF'
import sessiondemo
from sessiondemo import SESSIONS, new_session, get_home

def login_no_rotation(user, cookie_sid):
    # THE BUG: reuse the id the browser already had instead of issuing a new one.
    SESSIONS[cookie_sid]["user"] = user
    return cookie_sid

planted = new_session()                 # attacker gets this id and plants it in jlee's browser
login_no_rotation("jlee", planted)      # jlee logs in with the planted id
print("without rotation, attacker uses planted id:", get_home(planted))

planted = new_session()
sessiondemo.post_login("jlee", cookie_sid=planted)
print("with rotation, attacker uses planted id   :", get_home(planted))
EOF
# Run it
python3 fixation.py
```

```text
without rotation, attacker uses planted id: (200, 'welcome jlee')
with rotation, attacker uses planted id   : (401, 'no valid session')
```

Expected: the planted ID gets `(200, 'welcome jlee')` without rotation and `(401, 'no valid session')` with rotation.

If it differs: a `KeyError` from `login_no_rotation` means the planted ID wasn't in `SESSIONS`; keep the `new_session()` line before it. A 200 on the second line means your `post_login` doesn't drop `cookie_sid`.

**Part 6: Write the reset plan**

Purpose: tie logout, revocation and rotation together the way an incident responder has to.

Do: a password reset fires. In three or four sentences, list every session action the reset should take and why, referring to local logout, log-out-everywhere, and session-ID rotation. Then answer one more question: what could still let the attacker in after all this?

Expected: a short plan that covers the current session, every other session, the next login, the browser's leftover cookie, and any reset links or codes still outstanding, and then names what the attacker may have added to the account.

If it differs: if your plan only mentions the current device, reread "Local logout versus logging out everywhere".

## Summary

- HTTP is stateless, so a server uses a session to remember one authenticated visit, handing the browser a random session ID in a cookie.
- A server-side session store keeps the real session data; the cookie is only the key, which is why the server can revoke by deleting the record.
- Idle timeouts end inactive sessions and absolute timeouts cap total lifetime; both are needed.
- Session revocation (deleting the server-side record) makes the browser's copy of the cookie useless immediately.
- Logging out everywhere deletes all of a user's sessions, which a password reset or recovery must do so an attacker's session doesn't survive.
- Session fixation lets an attacker ride a session ID the victim later authenticates; rotating the ID at login defeats it.
- Stateless signed tokens don't live in a server store and are harder to revoke, which *Tokens and JWTs* addresses.

### Key terms

- **Session:** A server's memory of one authenticated visit, letting a user stay logged in across stateless requests.
- **Server-side session store:** The server-held record of each session, keyed by the session ID in the cookie.
- **Idle timeout:** Ending a session after a period with no activity.
- **Absolute timeout:** Ending a session a fixed time after login regardless of activity.
- **Session revocation:** Ending a session on demand by deleting its server-side record, making the browser's cookie useless.
- **Logout:** Ending the current session by deleting its server-side record.
- **Session fixation:** An attack where the victim authenticates a session ID the attacker already knows, letting the attacker ride the session.
- **Stateless token:** A self-contained signed credential carrying the user's identity, so the server stores no session record (*Tokens and JWTs*).

## Check your answers

1. **Because logout deleted the session's server-side record.** The cookie is only a key into the store; with the record gone, the lookup fails and the request is unauthenticated, regardless of the browser still holding the cookie.
2. **A stolen or still-open session can live indefinitely as long as it's used.** With no absolute cap, an attacker who holds an active session (or a browser that's refreshed often enough) never has to re-authenticate. The absolute timeout forces periodic re-authentication no matter how active the session is.
3. **Because the stateless token isn't stored on the server, so there's no record to delete.** Validity is decided by checking the signature and the data the token carries about itself (such as who it is for and when it expires), so revoking it needs extra machinery (a short lifetime, a revocation list, or a server-side check), which *Tokens and JWTs* covers.
4. **A plain local logout only ends the session on the laptop, leaving the attacker's session on the other device alive.** The reset should "log out everywhere," revoking all of the user's sessions, so the attacker's session ends along with the user's other sessions.
5. **Session fixation.** Rotating the session ID at login discards whatever ID the attacker planted and issues a fresh one at the moment of authentication, so the attacker's known ID never becomes a logged-in session.
6. **Because the account may have been in hostile hands, and a new password alone doesn't evict an already-logged-in attacker.** Revoking all sessions ends the attacker's sessions as part of recovery; otherwise their session survives the reset meant to lock them out.

**Try it answers.**

- Part 1: the run printed `guessed cookie  : (401, 'no valid session')` and `24 chars, 144 random bits`. A guess hits nothing, because the server accepts only IDs it issued. 144 bits is more than twice OWASP's 64-bit minimum, and with that much CSPRNG output there is no realistic way to guess a live ID; a predictable ID (a counter, a user name, a timestamp) would turn that 401 into a 200.
- Part 2: the run printed `3 s later        : (401, 'no valid session') | dropped for: idle timeout`. The idle timeout fired: three seconds passed with no request, more than the 2-second limit, while the 8-hour absolute cap was nowhere near.
- Part 3: the absolute cap fired. At 12 seconds the session was only 4 seconds idle, well inside the 15-minute idle timeout, but 12 seconds after login, past the 10-second cap, so `valid` deleted it. The 16-second request failed because the record was already gone. Activity resets the idle clock, never the absolute one.
- Part 4: the local logout ended only the laptop's session, so the phone kept working; that is exactly why a local logout is not enough after a compromise. Log out everywhere then removed the one session Jordan had left, and the phone's cookie stopped working.
- Part 5: the run printed `without rotation, attacker uses planted id: (200, 'welcome jlee')` and `with rotation, attacker uses planted id   : (401, 'no valid session')`. Without rotation the planted ID became Jordan's logged-in session; with rotation it was deleted at login.
- Part 6: the reset should end the current session (local logout) and tell the browser to drop its cookie (`Max-Age=0`), revoke all other sessions for the user (log out everywhere) so no device keeps access, cancel any outstanding reset links or codes, and make sure the post-reset login issues a fresh session ID (rotation); together these end every session and reset link the attacker holds, and prevent fixation. They don't remove what the attacker added. Before you hand the account back, check its sign-in methods, recovery addresses, API keys, app access and roles, and remove what the owner doesn't recognize, as the recovery part of *Identity lifecycle and workload identities* says.

## Sources and further reading

Sources and facts checked as of November 13, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- OWASP, [Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): session ID properties, timeouts (shorter for high-value apps), revocation and fixation.
- OWASP, [Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): invalidating existing sessions and outstanding reset links after a reset or recovery.
- OWASP, [Session fixation](https://owasp.org/www-community/attacks/Session_fixation): the attack and the rotate-on-login defense.
- NIST, [SP 800-63B-4: Authentication and Authenticator Management](https://pages.nist.gov/800-63-4/sp800-63b.html): session binding, session secrets of at least 64 bits, HTTPS-only session cookies, reauthentication and timeouts (AAL1 30 days overall; AAL2 24 hours overall and 1 hour idle; AAL3 12 hours overall and 15 minutes idle).
- IETF, [RFC 6265: HTTP State Management Mechanism](https://www.rfc-editor.org/rfc/rfc6265.html): cookies, `HttpOnly` and attributes.
- IETF, [Cookies: HTTP State Management Mechanism (draft-ietf-httpbis-rfc6265bis)](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/): the Internet-Draft that updates RFC 6265 and defines `SameSite`; still a draft in the RFC Editor queue as of November 2026.
- Uber, [Security update](https://www.uber.com/newsroom/security-update/) (September 2022): the attacker likely bought a contractor's password, then sent repeated MFA requests until the contractor accepted one.
- MDN, [Using HTTP cookies](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies): `SameSite`, `Secure` and session cookies in practice.
- MDN, [Set-Cookie header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie): the `__Host-` prefix rules, host-only cookies when `Domain` is omitted, and `Max-Age=0` expiring a cookie immediately.
- Microsoft Security Blog, [From cookie theft to BEC: Attackers use AiTM phishing sites as entry point to further financial fraud](https://www.microsoft.com/en-us/security/blog/2022/07/12/from-cookie-theft-to-bec-attackers-use-aitm-phishing-sites-as-entry-point-to-further-financial-fraud/) (July 2022): phishing sites that steal the session cookie to skip authentication even when MFA is on.
- Python, [secrets: Generate secure random numbers for managing secrets](https://docs.python.org/3.12/library/secrets.html): `token_urlsafe(nbytes)` returns `nbytes` random bytes, Base64url-encoded.

---

Previous: [Passwords, MFA and passkeys](10-02_authentication.md) (Lesson 10.2)

[Module 10 overview](00_Module_overview.md)

Next: [Authorization models](10-04_authorization.md) (Lesson 10.4)
