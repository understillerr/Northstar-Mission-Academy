# Lesson 8.10: Charting security data with Matplotlib

Module 8: Scripting, automation and version control · about 95 minutes · status: reviewed · facts checked 2026-12-02

## Why this matters

On the morning of November 17 the portal team asks one question about the night before: was the SSH server under attack, and is it over? You have the answer in the server's authentication log, but it is spread across almost 900 lines. A table of counts helps. A chart helps more, because the shape of the night shows up at once: one address far above the rest, a burst at a time when nobody works, a quiet stretch that might be real or might be a gap in the data.

Charts are also how security work reaches people who will never read a log. A manager deciding whether to block a network, an auditor checking that a control worked, a team lead comparing this week with last week: each will look at your picture for a few seconds and act on what it seems to say. That is the risk. A chart that drops the empty hours, cuts off the bottom of an axis or hides small values behind one big one tells a different story from the data it was drawn from, and nobody downstream will notice.

This lesson builds charts from the three kinds of data you already parse: a log, a CSV export and JSON from an API. It uses Matplotlib, the standard Python plotting library, and it ends with the checks that keep a chart honest.

## Before you start

**Optional depth.** No Mission, capstone or role track needs this lesson. You can skip it and come back later.

This lesson builds on four earlier lessons in this module:

- From [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3): reading CSV with the `csv` module, JSON with the `json` module, a regular expression with named groups to pull fields out of a log line, and output that is the same every time the same input goes in.
- From [Talking to APIs](08-04_apis.md) (Lesson 8.4): an API returns JSON over HTTP, a bearer token goes in the `Authorization` header, and a client must decide what to do when a request fails. This lesson's client tries once and stops; that lesson's retry rules apply to anything you run for real.
- From [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6): tokens come from environment variables, not code or arguments; virtual environments and pinned dependencies; exit codes that say what happened.
- From [Python in depth: building a tested tool](08-09_python-depth.md) (Lesson 8.9): installing a pinned package from the Python Package Index (PyPI) into `.venv` and recording it with `pip freeze`, functions with default values, and `sys.exit(main())`.

You need your WSL2 Ubuntu 24.04 terminal or the Ubuntu lab guest, with Python 3.12 and the `python3-venv` package. The first block installs Matplotlib 3.11.2 and the packages it depends on from PyPI into a virtual environment inside the lesson folder, so it needs internet once (about 42 MB) and changes nothing outside that folder. Everything happens in `~/m8lab/charts`. Each block starts by moving into that folder, but the blocks build on each other: run them in order. The log, the access records and the alerts are made up by small scripts with a fixed random seed, so your numbers match the ones shown. Outputs were captured in WSL2 Ubuntu 24.04.5 with Python 3.12.3 and Matplotlib 3.11.2 in December 2026. The alert API listens on `127.0.0.1` only and is stopped at the end of its block.

## What you'll be able to do

- Draw bar and line charts from parsed log data with Matplotlib's `Figure` and `Axes` objects and save them as PNG files without a display.
- Turn CSV records into a histogram and JSON from an API into a stacked bar chart, and explain what each choice of bins or grouping shows and hides.
- Find and fix the common ways a chart misleads: missing zero values, a truncated axis, an unlabeled log scale and a stale file.
- Make chart output reproducible and keep the numbers behind every chart next to it.

## Charts from log data

### The problem

A count per source address answers "who?" and a count per hour answers "when?". Both are easy to compute with a `Counter`. Turning them into a picture means learning a few Matplotlib objects, choosing where the picture goes when there's no screen, and making sure the picture includes everything the counts say, including the zeros.

### Figures, axes and a backend

Matplotlib draws on a **Figure**, the whole picture: one image file, which can hold one or more plots, a title and a legend. Each plot inside it is an **Axes**, the area where data is drawn, with its own x and y axis, labels and title. The names are easy to confuse: an Axes (plural looking, but one plot) contains two Axis objects, the horizontal and vertical scales with their ticks.

There are two ways to write Matplotlib code. The implicit style calls functions such as `plt.plot()` and `plt.title()`, and pyplot keeps track of a "current" figure and axes behind the scenes. The explicit style asks for the objects and calls their methods: `fig, ax = plt.subplots()` returns a figure with one Axes, and then `ax.bar(...)`, `ax.set_title(...)` and `fig.savefig(...)` act on exactly those objects. Matplotlib's own guide suggests the explicit style for functions and scripts meant to be reused, and keeps the implicit style for quick interactive work. A tool should never draw on "whatever figure happens to be current", so this lesson uses the explicit style.

`figsize=(8, 4)` sets the figure's size in inches. When it is saved, `dpi` (dots per inch) turns inches into pixels: 8 by 4 inches at 100 dpi is 800 by 400 pixels. `bbox_inches="tight"` then trims the empty margin around the drawing, which is why the saved files below come out a little smaller than that.

Matplotlib hands the actual drawing to a backend. Some backends open windows through a desktop toolkit; others only write files. The **Agg backend** is Matplotlib's non-interactive renderer: it draws the figure as a raster (pixel) image and writes PNG files, with no window at all. When no backend is chosen, Matplotlib tries the window toolkits first and falls back to Agg on Linux when it can't reach a display. That is fine on a laptop and surprising on a server, where the same script may suddenly try to open a window. A script that only ever saves files can say so: `matplotlib.use("Agg")` before importing `pyplot`. The documentation warns that `use()` must come before any figure exists and that it takes the choice away from the user, which is exactly what a file-writing tool wants.

Every figure stays in memory until it is closed with `plt.close(fig)`. Deleting your own variable isn't enough, because pyplot keeps a reference too. A script that draws one chart and exits won't notice; a job that draws a chart per host every five minutes will.

### Worked example: install Matplotlib and make a night of logs

The first block makes the lesson folder, creates a virtual environment, installs one pinned version of Matplotlib, records everything that came with it, and asks which backend Matplotlib would pick on its own:

**Linux**

```bash
# Make the lesson folder and move into it
mkdir -p ~/m8lab/charts && cd ~/m8lab/charts
# Create a virtual environment in .venv
python3 -m venv .venv
# Install one pinned version of matplotlib into it (-q hides the download progress)
.venv/bin/python -m pip install -q matplotlib==3.11.2
# Record every installed package and its version
.venv/bin/python -m pip freeze > requirements.txt
# Show the record
cat requirements.txt
# Ask matplotlib which version it is and which backend it would choose by itself
.venv/bin/python -c 'import matplotlib; print(matplotlib.__version__, matplotlib.get_backend())'
```

Output:

```text
contourpy==1.4.0
cycler==0.12.1
fonttools==4.69.1
kiwisolver==1.5.1
matplotlib==3.11.2
numpy==2.5.5
packaging==26.4
pillow==13.0.0
pyparsing==3.3.3
python-dateutil==4.0.0
tzdata==2026.6
3.11.2 agg
```

One install brought ten more packages. NumPy does the number work underneath, Pillow reads and writes images, and the rest handle fonts, contour lines, dates and parsing. All of them are now pinned in `requirements.txt`. The backend is `agg` even though WSL2 provides a display, because none of the window toolkits Matplotlib looks for are installed. On another machine the same script could pick a different one, which is why the scripts below choose Agg themselves.

The next block writes a small script that makes up the portal's SSH log for November 17, 2026 (all times UTC), with a fixed random seed so every run produces the same file, and looks at it:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Write gen_auth.py: makes a made-up sshd log for one day (seeded, so every run gives the same file)
cat > gen_auth.py <<'PY'
"""gen_auth.py: write a made-up sshd log for the portal, November 17, 2026 (UTC). Lab data only."""
import random
from datetime import datetime, timedelta, timezone

rng = random.Random(1117)
day = datetime(2026, 11, 17, tzinfo=timezone.utc)
events = []


def failures(first_hour, last_hour, ip, count, users):
    """Add count failed logins from ip at random times between the two hours."""
    for _ in range(count):
        when = day + timedelta(seconds=rng.uniform(first_hour * 3600, last_hour * 3600))
        user = rng.choice(users)
        who = user if user in ("root", "dana", "mpatel") else "invalid user " + user
        events.append((when, f"Failed password for {who} from {ip} port {rng.randint(32768, 60999)} ssh2"))


failures(1, 4, "203.0.113.45", 612, ["admin", "root", "test", "oracle", "ubuntu"])
failures(8, 24, "198.51.100.23", 96, ["dana", "mpatel"])
failures(14, 15, "192.0.2.77", 140, ["root", "admin"])
for ip, count in [("203.0.113.9", 18), ("198.51.100.140", 11), ("192.0.2.200", 7), ("203.0.113.61", 4)]:
    failures(8, 24, ip, count, ["root", "guest", "pi"])
for hour in (9, 13, 17):
    when = day + timedelta(hours=hour, minutes=rng.randint(0, 59))
    events.append((when, f"Accepted publickey for dana from 198.51.100.10 port {rng.randint(32768, 60999)} ssh2"))

with open("auth.log", "w", encoding="utf-8") as f:
    for when, message in sorted(events):
        f.write(f"{when.isoformat(timespec='microseconds')} portal sshd[{rng.randint(1000, 30000)}]: {message}\n")
PY
# Run it
.venv/bin/python gen_auth.py
# Count the lines it wrote
wc -l auth.log
# Show the first three
head -n 3 auth.log
```

Output:

```text
891 auth.log
2026-11-17T01:00:00.433022+00:00 portal sshd[27844]: Failed password for invalid user oracle from 203.0.113.45 port 44495 ssh2
2026-11-17T01:00:25.389273+00:00 portal sshd[8577]: Failed password for invalid user admin from 203.0.113.45 port 36813 ssh2
2026-11-17T01:00:28.164262+00:00 portal sshd[9634]: Failed password for invalid user oracle from 203.0.113.45 port 33798 ssh2
```

### Worked example: who failed most?

This script parses every failed-password line with a regular expression, counts them per source address with a `Counter`, keeps the five busiest sources and folds the rest into one "others" bar so the bars still add up to the total. It writes the numbers to a CSV file and the chart to a PNG file with the same name:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Write failed_by_source.py: count failed logins per source address and chart the top five
cat > failed_by_source.py <<'PY'
"""failed_by_source.py: chart failed SSH logins per source address from an sshd log."""
import csv
import re
import sys
from collections import Counter

import matplotlib
matplotlib.use("Agg")  # this tool only writes files: never try to open a window
import matplotlib.pyplot as plt

FAILED = re.compile(r"^(?P<ts>\S+) \S+ sshd\[\d+\]: Failed password for "
                    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port \d+")
TOP = 5


def failures(path):
    """Yield a match for every failed-password line in the log at path."""
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = FAILED.match(line)
            if m:
                yield m


def main(log="auth.log", stem="failures_by_source"):
    rows = list(failures(log))
    if not rows:
        print("no failed logins found in", log, file=sys.stderr)
        return 1
    counts = Counter(m["ip"] for m in rows)
    top = counts.most_common(TOP)
    labels = [ip for ip, _ in top]
    values = [n for _, n in top]
    if len(counts) > TOP:
        labels.append(f"{len(counts) - TOP} others")
        values.append(sum(counts.values()) - sum(values))
    first = rows[0]["ts"][:10] + " " + rows[0]["ts"][11:16]  # 2026-11-17 01:00
    last = rows[-1]["ts"][11:16]

    with open(stem + ".csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["source", "failed_logins"])
        writer.writerows(zip(labels, values))

    fig, ax = plt.subplots(figsize=(10, 4))
    ax.bar(labels, values, color="tab:red")
    ax.set_title(f"Failed SSH logins by source, portal, {first} to {last} UTC")
    ax.set_xlabel("source address")
    ax.set_ylabel("failed logins")
    fig.savefig(stem + ".png", dpi=100, bbox_inches="tight")
    plt.close(fig)

    for label, n in zip(labels, values):
        print(f"{label:>15} {n:4d}")
    print(f"total {sum(values)} from {len(counts)} sources; wrote {stem}.png and {stem}.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
PY
# Run it
.venv/bin/python failed_by_source.py
# Show what kind of file the chart is
file failures_by_source.png
# Fingerprint the chart (the picture below is this exact file)
sha256sum failures_by_source.png
```

Output:

```text
   203.0.113.45  612
     192.0.2.77  140
  198.51.100.23   96
    203.0.113.9   18
 198.51.100.140   11
       2 others   11
total 888 from 7 sources; wrote failures_by_source.png and failures_by_source.csv
failures_by_source.png: PNG image data, 851 x 393, 8-bit/color RGBA, non-interlaced
f73610fb294241a36791ccd204b0675727f995df47e9b4d75d186c585ea12a21  failures_by_source.png
```

![A bar chart titled Failed SSH logins by source, portal, 2026-11-17 01:00 to 23:59 UTC. Six red bars: 203.0.113.45 is far the tallest at 612, 192.0.2.77 is next at 140, 198.51.100.23 has 96, 203.0.113.9 has 18, 198.51.100.140 has 11, and a last bar for the 2 other sources has 11.](assets/08-10-failures-by-source.png)

The chart says in one glance what the table says in seven lines: one address did most of the damage. The title carries the host, the time range and the time zone, because a chart copied into a ticket or a slide loses everything around it. The CSV beside it holds the exact numbers, so nobody has to read values off the bars.

`most_common(5)` sorts from most to fewest, and the documentation says ties keep the order in which they were first seen, so the order is the same on every run. The "others" bar matters: without it the bars would add up to 877 instead of 888, and a reader adding them up would conclude the total was smaller than it was.

### Worked example: when did it happen?

The second question is about time. Python's `datetime.fromisoformat()` reads the log's ISO 8601 timestamps, including the `+00:00` offset, and `.hour` is a number from 0 to 23. The first version of the script plots the hours that appear in the counts:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Write hours_v1.py: failed logins per hour, plotting only the hours that appear in the counts
cat > hours_v1.py <<'PY'
"""hours_v1.py: failed logins per hour, first try."""
from collections import Counter
from datetime import datetime

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from failed_by_source import failures

counts = Counter(datetime.fromisoformat(m["ts"]).hour for m in failures("auth.log"))
hours = sorted(counts)
values = [counts[h] for h in hours]
print("hours plotted:", hours)
print("values:       ", values)

fig, ax = plt.subplots(figsize=(8, 3))
ax.plot(hours, values, "o-")
ax.set_title("Failed SSH logins per hour, portal, 2026-11-17 (UTC)")
ax.set_xlabel("hour (UTC)")
ax.set_ylabel("failed logins")
fig.savefig("hours_v1.png", dpi=100, bbox_inches="tight")
plt.close(fig)
PY
# Run it
.venv/bin/python hours_v1.py
```

Output:

```text
hours plotted: [1, 2, 3, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23]
values:        [202, 209, 201, 7, 11, 5, 5, 7, 7, 148, 10, 9, 12, 11, 8, 8, 6, 11, 11]
```

Look at what is missing. Hours 0 and 4 to 7 had no failed logins, so they never became keys in the `Counter`, so they aren't in `hours` at all. The line runs straight from hour 3 to hour 8, which draws a gentle slope down through four hours that were actually zero, and the attack seems to taper off instead of stopping. A **time series** chart, one value per equal step of time, must have a point for every step, including the empty ones, or its shape is invented. The fix is to choose the steps first and look each one up. A `Counter` returns 0 for a key it has never seen, instead of raising `KeyError`, so the lookup needs no special case:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Write hours.py: the same chart with every hour from 0 to 23
cat > hours.py <<'PY'
"""hours.py: failed logins per hour, every hour of the day."""
from collections import Counter
from datetime import datetime

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from failed_by_source import failures

counts = Counter(datetime.fromisoformat(m["ts"]).hour for m in failures("auth.log"))
hours = list(range(24))  # every step of the series, chosen before looking at the data
values = [counts[h] for h in hours]  # a Counter gives 0 for an hour it never saw
print("values:", values)
print("quiet hours:", [h for h in hours if counts[h] == 0])

fig, ax = plt.subplots(figsize=(8, 3))
ax.plot(hours, values, "o-")
ax.set_title("Failed SSH logins per hour, portal, 2026-11-17 (UTC)")
ax.set_xlabel("hour (UTC)")
ax.set_ylabel("failed logins")
ax.set_ylim(bottom=0)
fig.savefig("hours.png", dpi=100, bbox_inches="tight")
plt.close(fig)
PY
# Run it
.venv/bin/python hours.py
```

Output:

```text
values: [0, 202, 209, 201, 0, 0, 0, 0, 7, 11, 5, 5, 7, 7, 148, 10, 9, 12, 11, 8, 8, 6, 11, 11]
quiet hours: [0, 4, 5, 6, 7]
```

Now the picture matches the night: nothing at midnight, a wall of failures from 01:00 to 03:59, nothing from 04:00 to 07:59, a second, smaller burst at 14:00, and a low steady trickle through the working day. One more line helps a reader: `set_ylim(bottom=0)` pins the bottom of the scale at zero, which the last concept explains.

### Check your understanding

1. Why does this lesson write `fig, ax = plt.subplots()` and call methods on `ax`, instead of `plt.bar()` and `plt.title()`?
2. A colleague's chart of failed logins per hour shows a smooth decline from 03:00 to 08:00. Their script plots `sorted(counts)`. What should you suspect, and how do you check?
3. A cron job draws a chart for each of 200 servers every ten minutes, and its memory use grows until it is killed. What is the likely cause?

## From CSV, JSON and an API to a chart

### The problem

Logs aren't the only source. Web servers and proxies export CSV, and security tools publish JSON through APIs. Each brings a choice the log charts didn't need: how to group many measured values, and how to show several categories at once without hiding any of them.

### Histograms and bins

A count per category is a bar chart. A measurement that can take any value, such as a response time in milliseconds, needs a **histogram**: the range of values is cut into intervals, each request is counted in the interval it falls into, and each interval is drawn as a bar. Those intervals are **bins**. With `ax.hist(values, bins=...)`, `bins` can be a number of equal-width bins (10 by default) or a list of edges. Matplotlib's rule for edges is precise: every bin includes its left edge and excludes its right edge, except the last, which includes both. With edges 0, 250 and 500, a request that took exactly 250 ms is counted in the second bin. `hist` returns the counts it drew, the edges it used and the bars, so the numbers behind the picture are in your hands.

Bin width is a choice with consequences. Wide bins can swallow a small cluster of slow requests into an ordinary bar; very narrow bins turn the chart into noise. Equal widths keep bar heights comparable. State the width on the axis label.

### Worked example: slow requests in an access log export

The block below writes a made-up export of 1,000 requests to the portal, then draws a histogram of response times in 250 ms bins and lists who sent the slow ones:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Write gen_access.py: a made-up CSV export of web requests (seeded)
cat > gen_access.py <<'PY'
"""gen_access.py: write access.csv, 1,000 made-up portal requests. Lab data only."""
import csv
import random

rng = random.Random(2026)
rows = []
for _ in range(850):
    rows.append(("198.51.100." + str(rng.randint(2, 60)), "GET", rng.choice(["/", "/login", "/docs", "/status"]),
                 200, round(rng.uniform(20, 450))))
for _ in range(110):
    rows.append(("203.0.113." + str(rng.randint(2, 30)), "POST", "/login", 401, round(rng.uniform(150, 700))))
for _ in range(40):
    rows.append(("192.0.2.77", "GET", "/search?q=" + "a" * rng.randint(200, 900), 200, round(rng.uniform(2000, 2900))))
rng.shuffle(rows)
with open("access.csv", "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow(["ip", "method", "path", "status", "ms"])
    writer.writerows(rows)
PY
# Run it
.venv/bin/python gen_access.py
# Write latency.py: histogram of response times, then who sent the slow requests
cat > latency.py <<'PY'
"""latency.py: histogram of response times from access.csv."""
import csv
from collections import Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

with open("access.csv", newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))
ms = [int(r["ms"]) for r in rows]

fig, ax = plt.subplots(figsize=(8, 3))
counts, edges, _bars = ax.hist(ms, bins=range(0, 3250, 250), color="tab:blue")
ax.set_title(f"Portal response times, {len(ms)} requests from access.csv")
ax.set_xlabel("response time (ms), 250 ms bins")
ax.set_ylabel("requests")
fig.savefig("latency.png", dpi=100, bbox_inches="tight")
plt.close(fig)

for left, n in zip(edges, counts):
    print(f"{int(left):5d} to {int(left) + 250:5d} ms: {int(n):4d}")
slow = Counter(r["ip"] for r in rows if int(r["ms"]) >= 1000)
print("1000 ms or slower:", slow.most_common())
PY
# Run it
.venv/bin/python latency.py
```

Output:

```text
    0 to   250 ms:  464
  250 to   500 ms:  457
  500 to   750 ms:   39
  750 to  1000 ms:    0
 1000 to  1250 ms:    0
 1250 to  1500 ms:    0
 1500 to  1750 ms:    0
 1750 to  2000 ms:    0
 2000 to  2250 ms:   10
 2250 to  2500 ms:   15
 2500 to  2750 ms:   11
 2750 to  3000 ms:    4
1000 ms or slower: [('192.0.2.77', 40)]
```

Most requests finish within 750 ms. Then nothing for over a second, then a separate group between 2,000 and 3,000 ms, all from one address sending very long search strings. A request count wouldn't show it (40 requests out of 1,000); an average would hide it in the crowd. The histogram's gap makes it obvious, and the `Counter` names the sender. Whether that is a scraper, a denial-of-service attempt or a broken client is the next question, but now you know where to look.

`counts` comes back as floating-point numbers (the documentation says so), which is why the script prints `int(n)`.

### Worked example: alerts from an API

The last source is an API. This block writes a small alert API, a **teaching tool** like the one in [Talking to APIs](08-04_apis.md) (Lesson 8.4): it serves a week of made-up alerts as JSON, one day per request, only to a client with the right bearer token, and only on `127.0.0.1`. Then it writes a client that fetches each day, counts alerts by severity, and draws a **stacked bar chart**: one bar per day, split into colored segments that add up to that day's total. `ax.bar` takes a `bottom` value for each bar, so each severity is drawn on top of the ones before it:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Write alerts_api.py: a teaching alert API that listens on 127.0.0.1 only
cat > alerts_api.py <<'PY'
"""alerts_api.py: a TEACHING TOOL for this lesson. Lab use only; it listens on 127.0.0.1 and nowhere else.
GET /alerts?day=YYYY-MM-DD with "Authorization: Bearer <NS_ALERT_TOKEN>" returns that day's alerts as JSON."""
import json
import os
import random
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

TOKEN = os.environ["NS_ALERT_TOKEN"]
rng = random.Random(8)
ALERTS = {}
for offset in range(7):
    day = (date(2026, 11, 11) + timedelta(days=offset)).isoformat()
    burst = 25 if day == "2026-11-17" else 0
    ALERTS[day] = ([{"severity": "low", "rule": "ssh-failed-login"}] * rng.randint(30, 45)
                   + [{"severity": "medium", "rule": "web-scan"}] * rng.randint(8, 15)
                   + [{"severity": "high", "rule": "ssh-brute-force"}] * (rng.randint(0, 2) + burst))


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlparse(self.path)
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            return self.reply(401, {"error": "missing or wrong token"})
        day = parse_qs(url.query).get("day", [""])[0]
        if url.path != "/alerts" or day not in ALERTS:
            return self.reply(404, {"error": "no such day"})
        self.reply(200, ALERTS[day])

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


HTTPServer(("127.0.0.1", 8710), Handler).serve_forever()
PY
# Write alerts_by_day.py: fetch a week of alerts and draw a stacked bar chart by severity
cat > alerts_by_day.py <<'PY'
"""alerts_by_day.py: fetch a week of alerts from the lab API and chart them by severity."""
import json
import os
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import date, timedelta

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

API = "http://127.0.0.1:8710/alerts?day="
SEVERITIES = [("low", "tab:gray"), ("medium", "tab:orange"), ("high", "tab:red")]


def fetch(day, token):
    """Return the list of alerts for one day. One try only; Lesson 8.4 shows how to retry."""
    request = urllib.request.Request(API + day, headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)


def main():
    token = os.environ.get("NS_ALERT_TOKEN")
    if not token:
        print("set NS_ALERT_TOKEN first", file=sys.stderr)
        return 2
    days = [(date(2026, 11, 11) + timedelta(days=i)).isoformat() for i in range(7)]
    per_day = {}
    try:
        for day in days:
            per_day[day] = Counter(a["severity"] for a in fetch(day, token))
    except (urllib.error.URLError, TimeoutError) as err:
        print("alerts_by_day: could not fetch alerts:", err, file=sys.stderr)
        return 2

    labels = [d[5:] for d in days]  # MM-DD is enough on the axis; the title gives the year
    fig, ax = plt.subplots(figsize=(8, 3.5))
    bottom = [0] * len(days)
    for severity, color in SEVERITIES:
        heights = [per_day[d][severity] for d in days]
        ax.bar(labels, heights, bottom=bottom, color=color, label=severity)
        bottom = [b + h for b, h in zip(bottom, heights)]
    ax.set_title("Alerts per day by severity, lab alert API, 2026-11-11 to 2026-11-17")
    ax.set_xlabel("day (2026)")
    ax.set_ylabel("alerts")
    ax.legend()
    fig.savefig("alerts_by_day.png", dpi=100, bbox_inches="tight")
    plt.close(fig)

    for day in days:
        print(day, " ".join(f"{s}={per_day[day][s]:2d}" for s, _ in SEVERITIES), "total", sum(per_day[day].values()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
PY
# Set a made-up lab token for this shell only (not a secret: it only opens the lab API)
export NS_ALERT_TOKEN=ns-lab-token-not-a-secret
# Start the API in the background, its output and errors going to api.log
.venv/bin/python alerts_api.py > api.log 2>&1 &
# Save its process ID
API_PID=$!
# Give it a second to start listening
sleep 1
# Fetch the week, draw the chart and show the exit status
.venv/bin/python alerts_by_day.py; echo "exit status: $?"
# Stop the API, wait for it to exit (errors hidden) and say so
kill $API_PID; wait $API_PID 2>/dev/null; echo "API stopped"
```

Output:

```text
2026-11-11 low=37 medium=13 high= 1 total 51
2026-11-12 low=34 medium=11 high= 2 total 47
2026-11-13 low=31 medium= 9 high= 0 total 40
2026-11-14 low=37 medium=11 high= 1 total 49
2026-11-15 low=30 medium=15 high= 1 total 46
2026-11-16 low=44 medium=14 high= 1 total 59
2026-11-17 low=36 medium=14 high=25 total 75
exit status: 0
API stopped
```

High-severity alerts are a thin red cap on most days and a large block on November 17, the night of the SSH attack. The stacked bars keep both stories visible: the daily total and what it is made of. They also have a weakness worth knowing: only the bottom segment starts from a common baseline, so comparing the medium segments between two days by eye is harder than comparing the low ones. When one category is the point of the chart, draw it at the bottom or give it its own chart.

The client follows rules from earlier lessons. The token comes from an environment variable, a failed request is reported on standard error, and the exit status is 2 when the tool couldn't do its job, so a scheduler can tell "no chart" from "chart drawn". The Try it section shows why that isn't quite enough.

### Check your understanding

4. A request took exactly 500 ms. With bins starting at 0 and 250 ms wide, which bar is it counted in, and why?
5. The 250 ms histogram shows the slow requests from 192.0.2.77 as a separate group. What would bins 3,000 ms wide show, and what does that tell you about choosing a width?
6. In a stacked bar chart of alerts by severity, which severity is easiest to compare across days, and why?

## Charts that tell the truth

### The problem

Every chart above was drawn with choices: where the axis starts, which scale it uses, what the title says. Make them carelessly, or on purpose, and an honest data set produces a misleading picture. A chart can also be stale without anyone noticing, or impossible to check later.

### Axes, scales and labels

A **truncated axis** is a value axis that starts above zero. For bars it is almost always misleading, because a bar's length is what the eye compares: if the axis starts at 380, a bar for 412 is drawn 32 units tall and a bar for 388 only 8, so a 6% drop looks like a 75% one. Line charts of values that never come near zero, such as temperatures or response times, can start elsewhere, but say so on the axis. For bar charts, call `ax.set_ylim(bottom=0)` or leave Matplotlib's default, which starts bars at zero.

The opposite problem is one huge value that flattens the rest. On a linear scale, 612 failures from one address make the sources with 4 or 7 failures invisible. A **logarithmic scale** spaces 1, 10, 100 and 1,000 equally, so every source gets a visible bar: `ax.set_yscale("log")`. The price is that equal-looking differences are now equal ratios, not equal amounts, and readers who miss that will think the sources are closer than they are. Use it when the small values matter, and put "log scale" in the axis label every time. A log scale has no place for zero, so leave out sources with no failures.

### Worked example: the same numbers, two stories

Northstar turned on a login rate limit on the portal. Failed logins were 412 in the week before and 388 in the week after. The block draws both weeks twice, side by side, once with the axis starting at 380 and once at zero, and prints how much shorter the second bar is drawn in each:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Write truncated.py: the same two numbers on a truncated axis and on an axis from zero
cat > truncated.py <<'PY'
"""truncated.py: one pair of numbers, two y axes."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

weeks = ["week before", "week after"]
failed = [412, 388]
fig, (left, right) = plt.subplots(1, 2, figsize=(9, 3))
for ax, bottom in ((left, 380), (right, 0)):
    ax.bar(weeks, failed, color="tab:purple")
    ax.set_ylim(bottom=bottom, top=420)
    ax.set_title(f"Failed portal logins, y axis from {bottom}")
    drawn = [n - bottom for n in failed]
    print(f"axis from {bottom:3d}: bars drawn {drawn[0]} and {drawn[1]} tall,",
          f"second bar looks {100 - 100 * drawn[1] // drawn[0]}% shorter")
print(f"real change: {100 * (failed[0] - failed[1]) / failed[0]:.1f}% fewer")
left.set_ylabel("failed logins")
fig.savefig("truncated.png", dpi=100, bbox_inches="tight")
plt.close(fig)
PY
# Run it
.venv/bin/python truncated.py
# Fingerprint the chart (the picture below is this exact file)
sha256sum truncated.png
```

Output:

```text
axis from 380: bars drawn 32 and 8 tall, second bar looks 75% shorter
axis from   0: bars drawn 412 and 388 tall, second bar looks 6% shorter
real change: 5.8% fewer
be8063fc8371239016de6c758ba14b6dc49b49387de328158847c5ab316d97fc  truncated.png
```

![Two bar charts side by side of failed portal logins in the week before and the week after the rate limit. Left, with the y axis starting at 380: the week-after bar is a stub a quarter the height of the week-before bar. Right, with the y axis starting at 0: the two bars, 412 and 388, look almost the same height.](assets/08-10-truncated-axis.png)

The left chart would make a fine slide for whoever bought the rate limit, and it is wrong. The right one shows what happened: a small drop. Neither chart can say whether the rate limit caused it; that takes the log evidence from the first concept, not a picture.

### Reproducible and checkable charts

A chart used as evidence should be as checkable as the numbers behind it. Three habits get you there.

Keep the numbers beside the picture. `failed_by_source.py` writes a CSV with the same name as the PNG; anyone can recompute the totals, and nobody has to estimate a value from the height of a bar.

Make the file itself reproducible. With the same data, the same Matplotlib version and the same settings, the Agg backend should produce the same bytes, so a hash can show that a chart in a report is the one a script made. A PNG file also carries text fields; `savefig` takes a `metadata` dictionary, and what Matplotlib writes by default is worth looking at.

Never let an old chart pass for a new one. A script that fails halfway can leave yesterday's PNG in place, and a dashboard that just shows "the file" will show it. The Try it section makes this happen.

### Worked example: the same chart, twice

The block runs the source chart twice, compares the hashes, reads the PNG's text fields with Pillow (which Matplotlib installed), and draws the same counts on a log scale:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Draw the source chart and hash it
.venv/bin/python failed_by_source.py > /dev/null && sha256sum failures_by_source.png > run1.txt
# Draw it again and hash it again
.venv/bin/python failed_by_source.py > /dev/null && sha256sum failures_by_source.png > run2.txt
# Print identical only if the two hashes match
cmp -s run1.txt run2.txt && echo identical
# Read the text fields stored inside the PNG
.venv/bin/python -c 'from PIL import Image; print(Image.open("failures_by_source.png").text)'
# Write log_scale.py: the per-source counts from the CSV, every source on a log scale
cat > log_scale.py <<'PY'
"""log_scale.py: failed logins for every source, on a logarithmic y axis."""
from collections import Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from PIL import Image

from failed_by_source import failures

import math

counts = Counter(m["ip"] for m in failures("auth.log"))
labels, values = zip(*counts.most_common())
fig, ax = plt.subplots(figsize=(11, 3.5))
ax.bar(labels, values, color="tab:red")
ax.set_yscale("log")
ax.set_title("Failed SSH logins by source, portal, 2026-11-17 (UTC), every source")
ax.set_ylabel("failed logins (log scale)")
fig.savefig("log_scale.png", dpi=100, bbox_inches="tight", metadata={"Software": None})
plt.close(fig)
print(len(values), "sources, from", max(values), "down to", min(values), "failures")
low, high = ax.get_ylim()
big, small = counts["203.0.113.45"], counts["198.51.100.23"]
drawn = math.log10(big / low) / math.log10(small / low)
print(f"y axis from {low:.1f} to {high:.0f}: 203.0.113.45 drawn {drawn:.1f} times as tall as 198.51.100.23,",
      f"real ratio {big / small:.1f}")
print("text fields in log_scale.png:", Image.open("log_scale.png").text)
PY
# Run it
.venv/bin/python log_scale.py
```

Output:

```text
identical
{'Software': 'Matplotlib version3.11.2, https://matplotlib.org/'}
7 sources, from 612 down to 4 failures
y axis from 3.1 to 787: 203.0.113.45 drawn 1.5 times as tall as 198.51.100.23, real ratio 6.4
text fields in log_scale.png: {}
```

The two runs made byte-for-byte identical files, so the hash in the first worked example identifies the chart shown there. The PNG's only text field names the program and its version. That is harmless here, but it means a chart made with Matplotlib 3.11.1 and one made with 3.11.2 differ in their bytes even when every pixel matches, and it tells anyone who receives the file what software you run. Passing `metadata={"Software": None}`, as `log_scale.py` does, leaves the field out.

On the log scale, the source with 4 failures and the one with 612 both have visible bars, which the linear chart couldn't manage. The axis label says "log scale", because without it a reader comparing bar heights would get the story badly wrong: the script measured the drawn bars, and the one for 203.0.113.45 is only about one and a half times as tall as the one for 198.51.100.23, while its count is more than six times as large.

### Check your understanding

7. A vendor's slide shows phishing clicks "down sharply" after training: two bars, the second about half the height of the first. What do you check before you believe it?
8. When is a logarithmic scale the right choice for a chart of failed logins per source, and what must the chart say when you use one?
9. Why does `failed_by_source.py` write a CSV next to the PNG, and why does this lesson hash the PNG?

## Common mistakes

**Plotting only the keys a Counter has.** Hours, days or hosts with zero events never become keys, so a time series built from `sorted(counts)` silently skips them and the line invents a shape. Choose every step first (`range(24)`, every day in the range) and look each one up; a `Counter` returns 0 for the missing ones.

**Starting a bar chart's axis above zero.** Bars are compared by length, so a truncated axis turns a small change into a dramatic one. Start bar charts at zero, and if a line chart doesn't start at zero, make the axis say so.

**Leaving the backend to chance.** A script that draws charts on a laptop can fail or try to open a window on a server without a display, or pick a different backend on another machine. A tool that only saves files should call `matplotlib.use("Agg")` before importing `pyplot`.

**Never closing figures.** pyplot keeps every figure until `plt.close(fig)`, so a long-running job that draws a chart per host per run grows until the machine kills it. Close each figure after saving it.

**A chart with no context.** A PNG without the source, host, time range, time zone and units in its title and labels can't be checked or compared once it is pasted into a ticket. Put them in the chart itself and keep the numbers in a file next to it.

## Try it

This takes about 35 minutes and uses only what this lesson taught. Work in `~/m8lab/charts`, which holds `.venv`, `auth.log`, `access.csv` and the scripts from the worked examples. If you opened a new terminal, start with `cd ~/m8lab/charts`. Each part says what it's for, what to do, what you should see and what to do if you don't. Answers are under "Check your answers".

**Part 1: Who were they trying to be?**

Purpose: chart a different field from the same parsed lines.

Do: the block writes `failed_by_user.py`, which reuses `failures()` to count failed logins per user name and draws the top six. Before you run it, predict which user name tops the list and whether it is a real account.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Write failed_by_user.py: failed logins per user name, top six
cat > failed_by_user.py <<'PY'
"""failed_by_user.py: chart failed logins per user name."""
from collections import Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from failed_by_source import failures

counts = Counter(m["user"] for m in failures("auth.log"))
top = counts.most_common(6)
fig, ax = plt.subplots(figsize=(8, 3))
ax.bar([u for u, _ in top], [n for _, n in top], color="tab:green")
ax.set_title("Failed SSH logins by user name, portal, 2026-11-17 (UTC)")
ax.set_ylabel("failed logins")
fig.savefig("failed_by_user.png", dpi=100, bbox_inches="tight")
plt.close(fig)
for user, n in top:
    print(f"{user:>8} {n:4d}")
PY
# Run it
.venv/bin/python failed_by_user.py
# Count how many failures named a user that doesn't exist on the server
grep -c 'Failed password for invalid user' auth.log
```

Output:

```text
    root  214
   admin  170
  oracle  143
    test  129
  ubuntu  111
  mpatel   56
578
```

What you should see: `root` first, followed by user names the server says don't exist. If the script fails with `ModuleNotFoundError: No module named 'matplotlib'`, you ran `python3` instead of `.venv/bin/python`.

**Part 2: Bins that hide things.**

Purpose: see how bin width changes what a histogram shows.

Do: copy `latency.py` with the bins changed from 250 ms to 1,500 ms (and the label and printed edges to match), run it, and compare the printed counts with the worked example's. Before you run it, predict whether the gap between normal and slow requests will still show.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Copy latency.py with 1500 ms bins and a matching label (sed: three substitutions)
sed -e 's/range(0, 3250, 250)/range(0, 4500, 1500)/' -e 's/250 ms bins/1500 ms bins/' -e 's/+ 250:5d/+ 1500:5d/' latency.py > latency_wide.py
# Draw the wide-bin histogram and print its counts
.venv/bin/python latency_wide.py
```

Output:

```text
    0 to  1500 ms:  960
 1500 to  3000 ms:   40
1000 ms or slower: [('192.0.2.77', 40)]
```

What you should see: two bins, both with requests in them. If the counts are the same as in the worked example, check that `sed` changed the `range` line (`grep range latency_wide.py`).

**Part 3: The stale chart.**

Purpose: see a failed run leave an old chart behind, and fix the client so it can't.

Do: run `alerts_by_day.py` with no API running, then look at `alerts_by_day.png`. Then answer: (a) what exit status did the client return, and did the chart file change? (b) what could a dashboard that shows `alerts_by_day.png` every morning tell its viewers on a day the API is down? (c) change one thing in the client so that a failed run leaves no chart behind.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/charts
# Note the chart's modification time before the run
stat -c '%y' alerts_by_day.png
# Run the client with no API listening and show its exit status
NS_ALERT_TOKEN=ns-lab-token-not-a-secret .venv/bin/python alerts_by_day.py; echo "exit status: $?"
# Check the modification time again
stat -c '%y' alerts_by_day.png
```

Output:

```text
2026-12-02 15:59:55.753059786 -0700
exit status: 2
2026-12-02 15:59:55.753059786 -0700
```

What you should see: a "could not fetch alerts" line with "Connection refused", exit status 2, and the same modification time twice. If the client drew a chart, something is still listening on port 8710: run `ss -ltnp | grep 8710` and stop it.

**Part 4: Read the night.**

Purpose: use the charts as an analyst would.

Do: from `hours.png` (or the printed values in the second worked example), `failures_by_source.png` and the Part 1 output, write three sentences for the portal team: when the attack ran, where it came from, and what it tried. Then name one thing the charts can't tell you that you would check in the log next.

## Summary

- Matplotlib draws on a Figure that holds one or more Axes; the explicit style (`fig, ax = plt.subplots()`, then methods on `ax`) is the right one for scripts and tools.
- A script that only writes image files should choose the Agg backend with `matplotlib.use("Agg")` before importing `pyplot`, save with `fig.savefig()` and close every figure with `plt.close(fig)`.
- A time series needs a point for every step, including zero ones: choose the steps first, then look each up in the `Counter`.
- A histogram counts measured values in bins whose width changes what it shows; Matplotlib's bins include the left edge and exclude the right, except the last.
- Stacked bars show a total and its parts, but only the bottom segment is easy to compare across bars.
- Bar charts start at zero; a log scale shows small values next to huge ones but must be labeled as a log scale.
- Keep the numbers beside every chart, hash charts used as evidence, and never let a failed run leave an old chart looking current.

### Key terms

- **Figure:** In Matplotlib, the whole picture, saved as one image file, which holds one or more Axes plus titles and legends.
- **Axes:** In Matplotlib, one plot inside a Figure: the area where data is drawn, with its own x and y axis, labels and title.
- **Agg backend:** Matplotlib's non-interactive renderer, which draws a figure as a pixel image and writes PNG files without a display.
- **Time series:** A sequence of values, one for each equal step of time, such as failed logins per hour.
- **Histogram:** A chart that cuts the range of a measured value into bins and draws how many values fall into each.
- **Bins:** The intervals a histogram counts values into; their width and edges change what the chart shows.
- **Stacked bar chart:** A bar chart whose bars are split into segments, one per category, that add up to each bar's total.
- **Truncated axis:** A value axis that starts above zero, which makes differences between bars look larger than they are.
- **Logarithmic scale:** An axis on which equal distances are equal ratios, such as 1, 10, 100 and 1,000, used when values span several orders of magnitude.

## Check your answers

1. A tool should act on objects it owns, not on whatever figure pyplot thinks is current. With `fig, ax`, every call names exactly which figure and plot it changes, which stays correct when a function draws several charts or is called from other code. Matplotlib's guide recommends this explicit style for scripts and functions meant for reuse.
2. Suspect missing hours. `sorted(counts)` contains only hours that had at least one failure, so if 04:00 to 07:00 had none, the line jumps straight from 03:00 to 08:00 and draws a slope that isn't there. Check by printing the list of hours plotted (or the counts for every hour of `range(24)`); fix it by plotting all 24 hours and looking each up.
3. The figures are never closed. pyplot keeps a reference to each figure until `plt.close(fig)` is called, so memory grows with every chart drawn. Close each figure right after saving it.
4. In the 500 to 750 ms bar. Each bin includes its left edge and excludes its right edge (only the last bin includes both), so 500 belongs to the bin that starts at 500, not the one that ends there.
5. One bar holding all 1,000 requests: every response time is under 3,000 ms, so the fast majority and the 40 slow requests land in the same bin and the slow group disappears. A width has to be small compared with the differences you are looking for; the gap here is over a second wide, so 250 ms bins show it and 3,000 ms bins can't. Try a few widths and check the printed counts, not just the picture.
6. The bottom segment (low, in this chart), because every day's bottom segment starts at zero. The segments above start at different heights on different days, so comparing their lengths by eye is harder.
7. Where the y axis starts, and the actual numbers. If the axis starts well above zero, a small drop is drawn as a big one; ask for the counts or a chart that starts at zero. Also check the period, the population counted and whether anything else changed, because a chart can't show cause.
8. When the small sources matter and one or two huge ones would flatten them on a linear axis, for example when you need to see every address that tried at all. Label the axis as a log scale (and the title if it will be shared), because equal-looking differences are now ratios; and leave out zero values, which a log scale can't show.
9. The CSV holds the exact numbers, so anyone can check or reuse them without reading values off bars. The hash shows that a chart in a report is the exact file the script made from that data, which only works because the output is reproducible: the two runs in the last worked example produced identical files.

**Try it answers.**

1. `root` leads with 214, then `admin`, `oracle`, `test` and `ubuntu`, which the log marks as "invalid user": those accounts don't exist on the server. 578 of the 888 failures named an account that doesn't exist, which is what guessing from a list of common names looks like. `mpatel` (56) is a real account, and its failures all came from 198.51.100.23 during the working day, which is worth asking Maya Patel (`mpatel`) about.
2. 960 requests from 0 to 1,500 ms, 40 from 1,500 to 3,000 ms and none above, and the gap is gone: there is no empty bar between the two groups anymore, so the slow requests look like the tail of the normal ones instead of a separate group from one sender, and you can no longer see that most requests finish under 500 ms. The data didn't change; the bin width decided what the chart could show.
3. (a) Exit status 2, and the modification time didn't change: the old chart is still there. (b) It would show last week's alert counts as if they were current, and nobody would know the API was down. (c) Delete the chart before fetching (`os.remove` inside `try`, ignoring `FileNotFoundError`), or draw to a temporary name and rename it into place only after success; either way a failed run leaves no chart, and the dashboard shows a missing image instead of a stale one. Adding the fetch time to the title helps too.
4. For example: "Between 01:00 and 03:59 UTC on November 17, 203.0.113.45 made 612 failed SSH logins against the portal, guessing common account names such as admin, test and oracle, and root. A second, shorter burst came from 192.0.2.77 at 14:00 UTC (140 attempts). The rest of the day shows a low, steady level from a handful of addresses." The charts can't tell you whether any guess succeeded: check the log for `Accepted` lines from those addresses (there are none; the three accepted logins are `dana`'s from 198.51.100.10).

## Sources and further reading

- Matplotlib 3.11.2 documentation: [Pyplot tutorial](https://matplotlib.org/stable/tutorials/pyplot.html) (pyplot functions act on a current figure and Axes; format strings such as `"o-"`; categorical values passed directly to `bar`; figures are not fully released until `close` is called), [Quick start guide](https://matplotlib.org/stable/users/explain/quick_start.html) (Figure, Axes, Axis and Artist; `plt.subplots`; the explicit object-oriented style recommended for reusable functions and scripts; strings give categorical plotting), [Backends](https://matplotlib.org/stable/users/explain/figure/backends.html) (interactive and non-interactive backends; Agg renders PNG files; `matplotlib.use` before any figure exists; Agg is the last resort on Linux without a display).
- Matplotlib API reference: [pyplot.savefig](https://matplotlib.org/stable/api/_as_gen/matplotlib.pyplot.savefig.html) (format from the file extension, `dpi`, `bbox_inches="tight"`, `metadata`), [pyplot.subplots](https://matplotlib.org/stable/api/_as_gen/matplotlib.pyplot.subplots.html) (a 1 by M grid returns a one-dimensional array of Axes), [Figure](https://matplotlib.org/stable/api/_as_gen/matplotlib.figure.Figure.html) (`figsize` in inches, default dpi 100), [Axes.bar](https://matplotlib.org/stable/api/_as_gen/matplotlib.axes.Axes.bar.html) (string x values, `bottom` for stacked bars, `label`), [Axes.hist](https://matplotlib.org/stable/api/_as_gen/matplotlib.axes.Axes.hist.html) (default 10 bins, edges, the half-open rule for all but the last bin, counts returned as floats), [Axes.set_ylim](https://matplotlib.org/stable/api/_as_gen/matplotlib.axes.Axes.set_ylim.html) and [Axes.set_yscale](https://matplotlib.org/stable/api/_as_gen/matplotlib.axes.Axes.set_yscale.html).
- Python 3.12 Library Reference: [collections.Counter](https://docs.python.org/3.12/library/collections.html) (zero for missing items instead of `KeyError`; `most_common` orders ties by first appearance) and [datetime.fromisoformat](https://docs.python.org/3.12/library/datetime.html) (ISO 8601 strings with an offset give aware datetimes; `hour` is in `range(24)`).
- PyPI, checked December 2, 2026: Matplotlib 3.11.2 (released September 11, 2026) requires Python 3.11 or later and depends on contourpy, cycler, fonttools, kiwisolver, NumPy, packaging, Pillow, pyparsing and python-dateutil; `pip freeze` in the lab showed the versions installed.
- Further reading: the Matplotlib [Quick start guide](https://matplotlib.org/stable/users/explain/quick_start.html) in full, including its sections on dates and on styling.

---

Previous: [Python in depth: building a tested tool](08-09_python-depth.md) (Lesson 8.9)

[Module 8 overview](00_Module_overview.md)

Next: [Building a web app with Django: accounts and per-user data](08-11_django-app.md) (Lesson 8.11)
