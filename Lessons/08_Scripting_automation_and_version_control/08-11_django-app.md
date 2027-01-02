# Lesson 8.11: Building a web app with Django: accounts and per-user data

Module 8: Scripting, automation and version control · about 100 minutes · status: reviewed · facts checked 2026-12-02

## Why this matters

Northstar's researchers keep field notes: where they sampled, what broke, which reading looked wrong. Today those notes live in personal documents, and the polar lab wants them in one small web app where each researcher signs in and sees their own notes. That sounds like an afternoon's work, and with a web framework it nearly is. The hard part isn't the pages. It is the rule hidden in "their own": every page that shows, changes or lists a note must check, on the server, that the note belongs to the person asking.

That rule fails all the time in real applications. A page that loads a note by its number and forgets to ask whose it is lets any signed-in user read every note by changing the number in the address bar. Security testers find that flaw constantly. In [Broken access control](../21_Web_and_API_security/21-03_broken-access-control.md) (Lesson 21.3) you test a different small app for it. The best way to understand what they look for is to build the check correctly once, see exactly where it lives, and write the tests that prove it holds.

This lesson builds the field notes app with Django, a Python web framework, from an empty folder to a tested application with accounts. It stays on your own machine: Django's development server is for development only, and the lesson ends with what it would take to run anything like this for real.

## Before you start

**Optional depth.** No Mission, capstone or role track needs this lesson. You can skip it and come back later.

This lesson builds on four earlier lessons:

- From [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3): a request has a method, a path, headers and sometimes a body; a response has a status code such as 200, 302, 403 or 404; a cookie carries a session ID so a stateless protocol can remember who signed in; `curl -i` shows the headers.
- From [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3): SQL selects rows with `WHERE`, SQLite keeps a whole database in one file, and placeholders keep data separate from the query.
- From [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6): tests that state expected results, virtual environments and pinned dependencies, and keeping secrets out of code.
- From [Python in depth: building a tested tool](08-09_python-depth.md) (Lesson 8.9): classes and inheritance, packages with `__init__.py`, decorators you have seen in use such as `@pytest.fixture`, and installing a pinned package into `.venv` with a `pip freeze` record.

You need your WSL2 Ubuntu 24.04 terminal or the Ubuntu lab guest, with Python 3.12, the `python3-venv` package and `curl`. The first block installs Django 6.1.4 and the two packages it depends on from the Python Package Index (PyPI) into a virtual environment inside the lesson folder (about 9 MB, internet needed once). Everything happens in `~/m8lab/fieldnotes`. Each block starts by moving into that folder, but the blocks build on each other: run them in order. The users, passwords and notes are made up; the passwords are lab-only and appear in the commands on purpose. The development server listens on `127.0.0.1` port 8711 only and is stopped at the end of every block that starts it. Outputs were captured in WSL2 Ubuntu 24.04.5 with Python 3.12.3, Django 6.1.4 and curl 8.5.0 in December 2026.

## What you'll be able to do

- Create a Django project and app, define a model, and turn model changes into database tables with migrations.
- Write views, URL patterns and templates, and add sign-in and sign-out with Django's built-in accounts.
- Restrict every view to signed-in users and every query to the signed-in user's own records, and explain why a forged form can't change a record's owner.
- Test an application's access rules with Django's test client, including cross-site request forgery protection, and say why the development server and default settings aren't fit for production.

## Projects, apps, models and migrations

### The problem

A web application needs the same plumbing every time: map URLs to code, turn database rows into Python objects and back, render HTML, handle forms, keep sessions, store passwords safely. Writing that yourself is slow, and every piece is a place to make a security mistake. The field notes app needs all of it plus one rule of its own.

### What a framework gives you

A **web framework** is a library that supplies that plumbing and calls your code at the right moments: you write the parts specific to your application, and the framework handles requests, routing, database access, sessions and responses. Django is one of the oldest Python web frameworks and includes accounts, sessions, an admin site and cross-site request forgery protection out of the box.

Django splits work into two levels. A **Django project** is the configuration for one website: its settings, its top-level URL table and the list of apps it uses. A **Django app** is a package that does one job, such as a blog, a poll or our field notes, and a project can hold several apps. Django's tutorial puts it the same way: a project is a collection of configuration and apps for a website; an app can be in more than one project.

`django-admin startproject northstar .` creates the project in the current folder: `manage.py`, the command-line tool you'll use for everything else, and a `northstar` package holding `settings.py`, `urls.py` and two entry points for production web servers (`wsgi.py` and `asgi.py`). The `.` puts `manage.py` here instead of in a new subfolder. Django's tutorial warns against naming a project after something Python already has, such as `test` or `django`. `python manage.py startapp notes` then creates the app's package, with empty `models.py`, `views.py`, `admin.py` and `tests.py` files waiting for code.

### Models, the ORM and migrations

A **Django model** is a Python class that describes one kind of record and becomes one database table: each class attribute is a field, which becomes a column. Django's **object-relational mapper (ORM)** turns Python calls on models into SQL and rows back into objects, so `Note.objects.filter(owner=user)` becomes a `SELECT ... WHERE owner_id = ?` with the value bound as a parameter, the same placeholder idea as in [Working with data](08-03_data-formats.md) (Lesson 8.3).

The field notes model needs four fields. `title` is a `CharField`, which requires a `max_length`. `body` is a `TextField`, a large text field. `created` is a `DateTimeField` with `auto_now_add=True`, which sets it to the current time when the note is first created and ignores any value you pass. `owner` is a `ForeignKey` to Django's built-in `User` model: a many-to-one relation, many notes to one user, stored as a column holding the user's ID. `on_delete=models.CASCADE` deletes a user's notes when the user is deleted.

The database doesn't change when you edit a class. A **database migration** is a file that records a change to your models as steps that change the database schema, so the change can be reviewed, kept in version control and applied the same way on every copy of the database. Django's tutorial gives the routine in three steps: change `models.py`, run `makemigrations` to create a migration, run `migrate` to apply it. `sqlmigrate` prints the SQL a migration will run, which is worth reading at least once. `migrate` also creates the tables of the apps Django ships enabled: the admin site, accounts (`auth`), content types, sessions, messages and static files.

### Worked example: from empty folder to a database

The first block makes the lesson folder, installs Django into a virtual environment, records the install, and creates the project and the app:

**Linux**

```bash
# Make the lesson folder and move into it
mkdir -p ~/m8lab/fieldnotes && cd ~/m8lab/fieldnotes
# Create a virtual environment in .venv
python3 -m venv .venv
# Install one pinned version of Django into it (-q hides the download progress)
.venv/bin/python -m pip install -q Django==6.1.4
# Record every installed package and its version
.venv/bin/python -m pip freeze > requirements.txt
# Show the record
cat requirements.txt
# Create the project "northstar" in this folder (. means here)
.venv/bin/django-admin startproject northstar .
# Create the app "notes"
.venv/bin/python manage.py startapp notes
# List the files created (skipping the virtual environment and Python's caches)
find . -path ./.venv -prune -o -name __pycache__ -prune -o -type f -print | sort
```

Output:

```text
asgiref==3.13.0
Django==6.1.4
sqlparse==0.6.1
./manage.py
./northstar/__init__.py
./northstar/asgi.py
./northstar/settings.py
./northstar/urls.py
./northstar/wsgi.py
./notes/__init__.py
./notes/admin.py
./notes/apps.py
./notes/migrations/__init__.py
./notes/models.py
./notes/tests.py
./notes/views.py
./requirements.txt
```

The next block registers the app in the project's settings, adds two login settings explained later, writes the model, and makes and applies the migration:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/fieldnotes
# Add the notes app to INSTALLED_APPS, on the line after staticfiles (& is the matched line)
sed -i "s/    'django.contrib.staticfiles',/&\n    'notes',/" northstar/settings.py
# Append the login settings to the end of settings.py
cat >> northstar/settings.py <<'PY'

# Field notes: where to go after signing in and after signing out
LOGIN_REDIRECT_URL = "/notes/"
LOGOUT_REDIRECT_URL = "/accounts/login/"
PY
# Write notes/models.py: the Note model
cat > notes/models.py <<'PY'
"""notes/models.py: one field note, owned by one user."""
from django.contrib.auth.models import User
from django.db import models


class Note(models.Model):
    owner = models.ForeignKey(User, on_delete=models.CASCADE)
    title = models.CharField(max_length=120)
    body = models.TextField()
    created = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.title} ({self.owner.username})"
PY
# Create the migration for the new model
.venv/bin/python manage.py makemigrations notes
# Show the SQL that migration will run
.venv/bin/python manage.py sqlmigrate notes 0001
# Apply every pending migration, Django's own apps included
.venv/bin/python manage.py migrate | tail -n 4
# Show the database file it created
ls -l db.sqlite3
```

Output:

```text
Migrations for 'notes':
  notes/migrations/0001_initial.py
    + Create model Note
BEGIN;
--
-- Create model Note
--
CREATE TABLE "notes_note" ("id" integer NOT NULL PRIMARY KEY AUTOINCREMENT, "title" varchar(120) NOT NULL, "body" text NOT NULL, "created" datetime NOT NULL, "owner_id" integer NOT NULL REFERENCES "auth_user" ("id") DEFERRABLE INITIALLY DEFERRED);
CREATE INDEX "notes_note_owner_id_8dafc06d" ON "notes_note" ("owner_id");
COMMIT;
  Applying auth.0011_update_proxy_permissions... OK
  Applying auth.0012_alter_user_first_name_max_length... OK
  Applying notes.0001_initial... OK
  Applying sessions.0001_initial... OK
-rw-r--r-- 1 learner learner 139264 Dec  2 15:59 db.sqlite3
```

The SQL shows what the class became: an `id` primary key Django added on its own, `title` as `varchar(120)`, `body` as `text`, `created` as `datetime`, and `owner_id` as an integer that `REFERENCES "auth_user" ("id")`, with an index on it so looking up one user's notes stays fast. `migrate` applied the notes migration together with the migrations for accounts, sessions and Django's other built-in apps; the block shows the last four.

The third block puts data in. `manage.py shell -c` runs Python with the project loaded and exits; its `--help` says it runs a command "as Django" instead of opening an interactive shell. The shell normally imports every model for you and says so; `--no-imports` turns that off, because these commands import what they use. The users are Dana (`dana`), who leads the polar group, Maya Patel (`mpatel`) and Theo Gray (`tgray`). `create_user` hashes each password; the ORM call `Note.objects.create` inserts a row in one step:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/fieldnotes
# Write seed.py: three lab users and five notes (passwords are made up, lab only)
cat > seed.py <<'PY'
"""seed.py: lab users and field notes. Run with: manage.py shell --no-imports -c 'exec(open("seed.py").read())'"""
from django.contrib.auth.models import User

from notes.models import Note

users = {name: User.objects.create_user(name, password=f"lab-{name}-pass-not-secret")
         for name in ("dana", "mpatel", "tgray")}
for owner, title, body in [
    ("dana", "Ice core 7 storage", "Freezer B alarm tripped twice overnight; core 7 moved to freezer C."),
    ("dana", "Grant draft", "Budget line for the second drill motor still missing."),
    ("mpatel", "Station 3 sensor", "Humidity sensor reads 0% after 02:00; cable chewed?"),
    ("mpatel", "Sample log", "Twelve samples labelled, three re-run."),
    ("tgray", "Buoy 14", "Battery voltage dropping 0.1 V a day."),
]:
    Note.objects.create(owner=users[owner], title=title, body=body)
PY
# Run it inside Django
.venv/bin/python manage.py shell --no-imports -c 'exec(open("seed.py").read())'
# List every note with its ID and owner, through the ORM
.venv/bin/python manage.py shell --no-imports -c 'from notes.models import Note; [print(n.id, n) for n in Note.objects.order_by("id")]'
# Ask the ORM for mpatel's notes only, and show the SQL it ran
.venv/bin/python manage.py shell --no-imports -c 'from notes.models import Note; q = Note.objects.filter(owner__username="mpatel"); print([n.title for n in q]); print(q.query)'
# Show how dana's password is stored: the algorithm and iteration count, then the start of the hash
.venv/bin/python manage.py shell --no-imports -c 'from django.contrib.auth.models import User; print(User.objects.get(username="dana").password[:40] + "...")'
```

Output:

```text
1 Ice core 7 storage (dana)
2 Grant draft (dana)
3 Station 3 sensor (mpatel)
4 Sample log (mpatel)
5 Buoy 14 (tgray)
['Station 3 sensor', 'Sample log']
SELECT "notes_note"."id", "notes_note"."owner_id", "notes_note"."title", "notes_note"."body", "notes_note"."created" FROM "notes_note" INNER JOIN "auth_user" ON ("notes_note"."owner_id" = "auth_user"."id") WHERE "auth_user"."username" = mpatel
pbkdf2_sha256$1500000$QdOfLJ0JZxfpFRkqsc...
```

`filter(owner__username="mpatel")` follows the foreign key with a double underscore and becomes a join on `auth_user` with a `WHERE` on the username. Printing `q.query` shows the SQL with the value filled in for reading; the database itself receives it as a bound parameter. A `QuerySet`, the object `filter()` returns, is lazy: building it runs nothing, and the database is asked only when you loop over it or print it.

The password field holds no password. It holds the name of the hashing algorithm, an iteration count, a salt and the hash, separated by `$`, which is the slow, salted password hashing you'll study in the cryptography module. Django's documentation says it stores only a hash and never the raw password.

### Check your understanding

1. What is the difference between a Django project and a Django app, and which one did `startapp notes` create?
2. You add a `location` field to `Note` and reload a page, and Django reports that the column doesn't exist. What two commands did you skip, and what does each do?
3. In the SQL from `sqlmigrate`, what does `owner_id` hold, and what does `on_delete=models.CASCADE` mean for Dana's notes if her account is deleted?

## Views, templates and accounts

### The problem

The data exists; now people need pages. Each page is a URL, some Python that decides what to show, and HTML. Then the app needs sign-in, because every page depends on who is asking, and forms that change data need protection against requests the user never meant to send.

### URLs, views and templates

A **Django view** is a Python function that takes a request and returns a response: Django's tutorial says each view either returns an `HttpResponse` or raises an exception such as `Http404`. The `render()` shortcut fills a template with values and returns the response. A **URLconf** is the table that maps URL paths to views. The project's `urls.py` hands every path starting `notes/` to the app's own table with `include()`, which, in the tutorial's words, chops off the part that matched and sends the rest on. A pattern such as `<int:pk>/` captures a number from the path and passes it to the view as the keyword argument `pk`; `int` is a converter, so `/notes/abc/` doesn't match at all. Each pattern gets a name, and `app_name = "notes"` puts the names in their own namespace, so a template can write `{% url 'notes:detail' note.pk %}` instead of hard-coding paths.

A **Django template** is an HTML file with placeholders: `{{ note.title }}` inserts a value, `{% for %}` and `{% if %}` control what appears. Templates live in a folder named after the app inside the app's `templates` folder, `notes/templates/notes/`, because Django uses the first template it finds with a matching name and the extra folder keeps two apps' `list.html` files apart. Every value a template inserts is HTML-escaped by default: `<`, `>`, `'`, `"` and `&` become entities, so a note body containing a `<script>` tag is shown as text instead of running. The `|safe` filter and `{% autoescape off %}` switch that off and should only ever touch content you produced yourself.

### Accounts, sessions and the decorator

Django's accounts system attaches the current user to every request as `request.user`: a real `User` after sign-in, an anonymous user before it, and `request.user.is_authenticated` tells them apart. Including `django.contrib.auth.urls` adds ready-made views under `accounts/`: `login/`, `logout/`, and password change and reset pages. The login view expects a template at `registration/login.html`, which you write. After a successful sign-in it redirects to `LOGIN_REDIRECT_URL` (Django's default is `/accounts/profile/`, which this app doesn't have, hence the setting), and the logout view signs out only on a POST request, never on a GET, so a link or image on another page can't sign you out.

The **login_required decorator** wraps a view so that an anonymous request never reaches it: Django redirects to the login page (`LOGIN_URL`, `/accounts/login/` by default) and adds the original path as `?next=`, so the user lands where they meant to go after signing in. Signed-in requests run the view normally. Putting `@login_required` above every view is the first half of the access rule. It answers "is anyone signed in?" and nothing more; it never asks whose note this is.

### Forms that change data

Django's tutorial gives three rules for a form that changes data on the server: use `method="post"`, never GET; include `{% csrf_token %}` in every POST form aimed at your own site; and after handling the POST successfully, answer with a redirect, so the browser's Back button can't submit it twice. The second rule is Django's defense against **cross-site request forgery (CSRF)**, which you'll take apart in the web security module: `CsrfViewMiddleware`, enabled in the settings `startproject` writes, rejects any request other than GET, HEAD, OPTIONS or TRACE that doesn't carry a token matching the visitor's CSRF cookie, with a 403 response. GET requests aren't checked, which is exactly why they must never change anything. Values in `request.POST` are always strings, and they come from the client, so the view decides what to trust.

### Worked example: the pages

This block writes the views, both URL tables and four templates:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/fieldnotes
# Write notes/views.py: list, detail and new, each for signed-in users only
cat > notes/views.py <<'PY'
"""notes/views.py: every view needs a signed-in user and shows only that user's notes."""
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404, render
from django.urls import reverse

from .models import Note


@login_required
def note_list(request):
    notes = Note.objects.filter(owner=request.user).order_by("-created")
    return render(request, "notes/list.html", {"notes": notes})


@login_required
def note_detail(request, pk):
    note = get_object_or_404(Note, pk=pk, owner=request.user)
    return render(request, "notes/detail.html", {"note": note})


@login_required
def note_new(request):
    error = ""
    if request.method == "POST":
        title = request.POST.get("title", "").strip()
        body = request.POST.get("body", "").strip()
        if title and body and len(title) <= 120:
            note = Note.objects.create(owner=request.user, title=title, body=body)
            return HttpResponseRedirect(reverse("notes:detail", args=(note.pk,)))
        error = "A title (up to 120 characters) and some text are both required."
    return render(request, "notes/new.html", {"error": error})
PY
# Write notes/urls.py: the app's URL table
cat > notes/urls.py <<'PY'
from django.urls import path

from . import views

app_name = "notes"
urlpatterns = [
    path("", views.note_list, name="list"),
    path("<int:pk>/", views.note_detail, name="detail"),
    path("new/", views.note_new, name="new"),
]
PY
# Write northstar/urls.py: the project's URL table
cat > northstar/urls.py <<'PY'
from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("notes/", include("notes.urls")),
    path("accounts/", include("django.contrib.auth.urls")),
    path("admin/", admin.site.urls),
]
PY
# Make the template folders
mkdir -p notes/templates/notes notes/templates/registration
# Write the list page, with a sign-out form (POST, with the CSRF token)
cat > notes/templates/notes/list.html <<'HTML'
<h1>Field notes for {{ user.username }}</h1>
<ul>
{% for note in notes %}
  <li><a href="{% url 'notes:detail' note.pk %}">{{ note.title }}</a></li>
{% empty %}
  <li>No notes yet.</li>
{% endfor %}
</ul>
<p><a href="{% url 'notes:new' %}">New note</a></p>
<form method="post" action="{% url 'logout' %}">{% csrf_token %}<button>Sign out</button></form>
HTML
# Write the detail page
cat > notes/templates/notes/detail.html <<'HTML'
<h1>{{ note.title }}</h1>
<p>{{ note.body }}</p>
<p>Written {{ note.created|date:"Y-m-d H:i" }} UTC. <a href="{% url 'notes:list' %}">All notes</a></p>
HTML
# Write the new-note form
cat > notes/templates/notes/new.html <<'HTML'
<h1>New field note</h1>
{% if error %}<p>{{ error }}</p>{% endif %}
<form method="post">{% csrf_token %}
  <p><input name="title" maxlength="120"></p>
  <p><textarea name="body"></textarea></p>
  <button>Save</button>
</form>
HTML
# Write the sign-in page the login view expects
cat > notes/templates/registration/login.html <<'HTML'
<h1>Sign in to Northstar field notes</h1>
{% if form.errors %}<p>Wrong username or password.</p>{% endif %}
<form method="post">{% csrf_token %}
  {{ form.as_p }}
  <input type="hidden" name="next" value="{{ next }}">
  <button>Sign in</button>
</form>
HTML
# Ask Django to check the project for problems
.venv/bin/python manage.py check
```

Output:

```text
System check identified no issues (0 silenced).
```

Read the three views against the rules. Each has `@login_required`. Each query names `owner=request.user`, the user Django took from the session, so `note_list` can only list your notes and `note_detail` can only find yours: `get_object_or_404` passes `pk` and `owner` to the ORM, and when no row has both, it raises `Http404`. `note_new` sets `owner=request.user` itself and reads only `title` and `body` from the form, so nothing a client sends can choose the owner. After a successful POST it redirects to the new note.

### Worked example: signing in with curl

A browser hides the steps; `curl` shows them. The block starts the development server on `127.0.0.1` port 8711, with `--noreload` so it runs as one process that is easy to stop, and works through the site as an anonymous visitor and then as `mpatel`. `-c` and `-b` keep cookies in a file between requests, as a browser would:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/fieldnotes
# Start the development server on 127.0.0.1:8711 in the background, output to server.log
.venv/bin/python manage.py runserver 127.0.0.1:8711 --noreload > server.log 2>&1 &
# Save its process ID
SERVER_PID=$!
# Give it two seconds to start
sleep 2
# Show the warning the server printed when it started
grep WARNING server.log
# Ask for the notes list without signing in: show the status line and where it redirects (-i: headers)
curl -sS -i http://127.0.0.1:8711/notes/ | grep -E '^(HTTP|Location)'
# Fetch the sign-in page, keeping its cookies in jar.txt (-c writes cookies, -b sends them)
curl -sS -c jar.txt -b jar.txt -o login.html http://127.0.0.1:8711/accounts/login/
# Pull the CSRF token out of the sign-in form
TOKEN=$(grep -o 'name="csrfmiddlewaretoken" value="[^"]*"' login.html | cut -d'"' -f4)
# Show how long the token is, not the token itself
echo "token length: ${#TOKEN}"
# Sign in as mpatel with the token; print the status and the redirect target
curl -sS -c jar.txt -b jar.txt -o /dev/null -w '%{http_code} -> %{redirect_url}\n' \
  -d "username=mpatel&password=lab-mpatel-pass-not-secret&csrfmiddlewaretoken=$TOKEN" http://127.0.0.1:8711/accounts/login/
# Show the names of the cookies the browser would now hold
grep -o -E '(csrftoken|sessionid)' jar.txt
# Fetch the notes list as mpatel and keep the list items
curl -sS -b jar.txt http://127.0.0.1:8711/notes/ | grep '<li>'
# Try to add a note without the CSRF token; print only the status code
curl -sS -b jar.txt -o /dev/null -w '%{http_code}\n' -d 'title=Test&body=No token' http://127.0.0.1:8711/notes/new/
# Add a note with the token from the cookie jar (Django compares it with the cookie)
CSRF=$(grep csrftoken jar.txt | cut -f7)
# Post the note and print the status and where it redirects
curl -sS -b jar.txt -o /dev/null -w '%{http_code} -> %{redirect_url}\n' \
  -d "title=Generator check&body=Fuel at 40%25.&csrfmiddlewaretoken=$CSRF" http://127.0.0.1:8711/notes/new/
# Stop the server, wait for it to exit (errors hidden) and say so
kill $SERVER_PID; wait $SERVER_PID 2>/dev/null; echo "server stopped"
```

Output:

```text
HTTP/1.1 302 Found
Location: /accounts/login/?next=/notes/
token length: 64
302 -> http://127.0.0.1:8711/notes/
sessionid
csrftoken
  <li><a href="/notes/4/">Sample log</a></li>
  <li><a href="/notes/3/">Station 3 sensor</a></li>
403
302 -> http://127.0.0.1:8711/notes/6/
server stopped
```

Every step matches the rules above. The anonymous request got a 302 to the login page with `next=/notes/`. The sign-in POST carried the token from the form and was answered with a 302 to `/notes/`, `LOGIN_REDIRECT_URL`, and the jar now holds a `sessionid` cookie: from here on that cookie is Maya's identity. The list shows Maya's two notes and not the other three. The POST without a token was refused with 403 before the view ran; the same POST with the token was accepted and redirected to note 6, the new note. In the curl command, `%25` is a URL-encoded `%` sign, because `-d` sends form data as written.

The server's first warning is Django's own: the development server is for development. The `django-admin` reference adds that it hasn't gone through security audits or performance tests.

### Check your understanding

4. An anonymous visitor opens `/notes/5/`. What does `@login_required` do, and what does the `next` parameter hold?
5. Why does the sign-out button use a POST form with `{% csrf_token %}` instead of a link to `/accounts/logout/`?
6. A researcher saves a note whose body is `<script>alert(1)</script>`. What does the detail page show, and which part of Django decided that?

## Per-user data, tested

### The problem

`@login_required` stops strangers. It doesn't stop Maya from asking for note 1, which is Dana's. Whether that request works depends entirely on one argument in one query, and an app has many queries: list, detail, edit, delete, export, search. A rule that lives in that many places needs tests that check every user against every record, every time the code changes.

### Object ownership on the server

The **ownership check** is the server-side rule that a request may only read or change a record owned by the signed-in user. In Django the natural place for it is the query itself: `Note.objects.filter(owner=request.user)` for lists, and `get_object_or_404(Note, pk=pk, owner=request.user)` for one record. Putting the owner in the query, instead of loading the note and comparing afterward, means there is no code path that holds someone else's note at all.

Two details matter. First, the answer for someone else's note is 404, the same as for a note that doesn't exist, so the app doesn't confirm to a curious user that note 1 is real. Second, ownership comes only from the session: the view never reads an owner, a user ID or a username from the request. A request that adds `owner=dana` to the form is ignored, because `note_new` never looks at that field. The opposite mistake, copying every submitted field into the model, is known as mass assignment, and it lets a client set fields it should never touch.

When the owner filter is missing, any signed-in user who changes the number in the URL reads another user's record: the insecure direct object reference you'll test for in [Broken access control](../21_Web_and_API_security/21-03_broken-access-control.md) (Lesson 21.3). This app builds the check correctly so that you know what right looks like before you go looking for wrong.

![One request for /notes/1/ through the Django app: the URLconf captures pk, login_required redirects anonymous visitors to the login page, and the view looks the note up with the owner taken from the session in the same query. The owner gets 200 with an escaped template; someone else's note and a missing note both get 404.](assets/08-11-request-path.svg)

### Testing access with the test client

Django runs tests with `python manage.py test`, which creates a separate, empty test database, so tests never touch `db.sqlite3`. A `django.test.TestCase` wraps each test in a transaction that is rolled back afterward, and `setUpTestData` creates the shared users and notes once per class. Every `TestCase` has a `self.client`, Django's **test client**: a pretend browser that sends requests straight to the application without a running server and keeps cookies between requests. `force_login(user)` signs a user in without the password check, which keeps tests fast when how they signed in doesn't matter.

The test client turns CSRF checks off by default, so a test can POST without a token. That is convenient, and it means an ordinary test suite never notices if CSRF protection breaks. `Client(enforce_csrf_checks=True)` makes a client that applies them, and one test should use it.

The most valuable test here is a small table of every user against every note, with the expected status written down for each cell. Three users and five notes make fifteen cells. Module 21 calls this an authorization matrix and uses it to test applications it didn't write.

### Worked example: Maya asks for Dana's note

First the attack by hand, then the tests. The block starts the server again, signs in as `mpatel`, asks for note 3 (`mpatel`'s) and note 1 (`dana`'s), and tries to create a note "as `dana`" by adding an `owner` field to the form:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/fieldnotes
# Start the development server on 127.0.0.1:8711 in the background
.venv/bin/python manage.py runserver 127.0.0.1:8711 --noreload > server.log 2>&1 &
# Save its process ID
SERVER_PID=$!
# Give it two seconds to start
sleep 2
# Fetch the sign-in page into a fresh cookie jar
curl -sS -c jar2.txt -b jar2.txt -o login.html http://127.0.0.1:8711/accounts/login/
# Pull the CSRF token out of the form
TOKEN=$(grep -o 'name="csrfmiddlewaretoken" value="[^"]*"' login.html | cut -d'"' -f4)
# Sign in as mpatel; print only the status code
curl -sS -c jar2.txt -b jar2.txt -o /dev/null -w '%{http_code}\n' \
  -d "username=mpatel&password=lab-mpatel-pass-not-secret&csrfmiddlewaretoken=$TOKEN" http://127.0.0.1:8711/accounts/login/
# Ask for each of notes 1 to 6 and print the status code for each
for id in 1 2 3 4 5 6; do echo "note $id: $(curl -sS -b jar2.txt -o /dev/null -w '%{http_code}' http://127.0.0.1:8711/notes/$id/)"; done
# Read the CSRF cookie for the next POST
CSRF=$(grep csrftoken jar2.txt | cut -f7)
# Try to create a note owned by dana by adding owner=1 (dana's user ID) to the form
curl -sS -b jar2.txt -o /dev/null -w '%{http_code} -> %{redirect_url}\n' \
  -d "title=Planted&body=Written by mpatel&owner=1&owner_id=1&csrfmiddlewaretoken=$CSRF" http://127.0.0.1:8711/notes/new/
# Stop the server, wait for it to exit (errors hidden) and say so
kill $SERVER_PID; wait $SERVER_PID 2>/dev/null; echo "server stopped"
# Ask the database who owns the planted note
.venv/bin/python manage.py shell --no-imports -c 'from notes.models import Note; print(Note.objects.get(title="Planted"))'
```

Output:

```text
302
note 1: 404
note 2: 404
note 3: 200
note 4: 200
note 5: 404
note 6: 200
302 -> http://127.0.0.1:8711/notes/7/
server stopped
Planted (mpatel)
```

Maya gets 200 for notes 3, 4 and 6, which are hers, and 404 for 1, 2 and 5, which are Dana's and Theo's: the same answer a note that doesn't exist would get. The forged form fields did nothing; the planted note belongs to Maya, because the view took the owner from the session.

### Worked example: the access tests

The tests write the policy down. `test_matrix` checks all fifteen cells; the others check the list, anonymous access, ownership of new notes and CSRF:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/fieldnotes
# Write notes/tests.py: the access rules as tests
cat > notes/tests.py <<'PY'
"""notes/tests.py: who may see which note, written down and checked."""
from django.contrib.auth.models import User
from django.test import Client, TestCase

from .models import Note


class AccessTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.users = {n: User.objects.create_user(n, password="test-only") for n in ("dana", "mpatel", "tgray")}
        cls.notes = [Note.objects.create(owner=cls.users[o], title=f"{o} note {i}", body="text")
                     for o, i in [("dana", 1), ("dana", 2), ("mpatel", 1), ("mpatel", 2), ("tgray", 1)]]

    def test_matrix(self):
        # Every user against every note: 200 for the owner, 404 for everyone else
        for name, user in self.users.items():
            self.client.force_login(user)
            for note in self.notes:
                with self.subTest(user=name, note=note.title):
                    expected = 200 if note.owner == user else 404
                    self.assertEqual(self.client.get(f"/notes/{note.pk}/").status_code, expected)

    def test_list_shows_only_own_notes(self):
        self.client.force_login(self.users["mpatel"])
        response = self.client.get("/notes/")
        self.assertContains(response, "mpatel note", count=2)
        self.assertNotContains(response, "dana note")
        self.assertNotContains(response, "tgray note")

    def test_anonymous_is_sent_to_login(self):
        for path in ("/notes/", f"/notes/{self.notes[0].pk}/", "/notes/new/"):
            with self.subTest(path=path):
                self.assertRedirects(self.client.get(path), "/accounts/login/?next=" + path)

    def test_owner_comes_from_the_session(self):
        self.client.force_login(self.users["tgray"])
        self.client.post("/notes/new/", {"title": "Planted", "body": "x", "owner": self.users["dana"].pk})
        self.assertEqual(Note.objects.get(title="Planted").owner, self.users["tgray"])

    def test_post_without_csrf_token_is_refused(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.users["dana"])
        response = client.post("/notes/new/", {"title": "No token", "body": "x"})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Note.objects.filter(title="No token").exists())
PY
# Run the app's tests, one line per test (-v 2); keep the test report (stderr) and only its result lines
.venv/bin/python manage.py test notes -v 2 2>&1 >/dev/null | grep -E ' \.\.\. |^Ran |^OK|^FAILED'
```

Output:

```text
test_anonymous_is_sent_to_login (notes.tests.AccessTests.test_anonymous_is_sent_to_login) ... ok
test_list_shows_only_own_notes (notes.tests.AccessTests.test_list_shows_only_own_notes) ... ok
test_matrix (notes.tests.AccessTests.test_matrix) ... ok
test_owner_comes_from_the_session (notes.tests.AccessTests.test_owner_comes_from_the_session) ... ok
test_post_without_csrf_token_is_refused (notes.tests.AccessTests.test_post_without_csrf_token_is_refused) ... ok
Ran 5 tests in 2.320s
OK
```

Five tests, fifteen of them matrix cells, all passing. Each one describes a rule you could read aloud to the polar lab's lead. The Try it section removes the owner check and shows which test catches it.

### Before anything like this goes live

The project works, and it is still a development project. `startproject` wrote `DEBUG = True`, which shows full tracebacks and settings to anyone who triggers an error; Django's settings reference says never to deploy with it on. It wrote a `SECRET_KEY` that starts with `django-insecure-`, and that key signs sessions and tokens: the reference warns that a known key defeats many of Django's protections and can lead to privilege escalation and remote code execution. `ALLOWED_HOSTS` is empty, which only works while `DEBUG` is on. And `runserver` is a development server. `manage.py check --deploy` runs extra checks meant for deployment settings and lists what it finds:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/fieldnotes
# Show the start of the generated secret key setting (enough to see its warning prefix)
grep -o "^SECRET_KEY = 'django-insecure-" northstar/settings.py
# Run the deployment checks and list the ID of every issue it raised
.venv/bin/python manage.py check --deploy 2>&1 | grep -o -E '^\?: \([a-z]+\.[EW][0-9]+\)'
# Show the summary line
.venv/bin/python manage.py check --deploy 2>&1 | tail -n 1
```

Output:

```text
SECRET_KEY = 'django-insecure-
?: (mail.E001)
?: (security.W004)
?: (security.W008)
?: (security.W009)
?: (security.W012)
?: (security.W016)
?: (security.W018)
?: (security.W020)
System check identified 8 issues (0 silenced).
```

Each ID comes with an explanation in the full output. The seven `security` warnings cover `DEBUG`, the short `django-insecure-` key, the empty `ALLOWED_HOSTS`, HTTPS settings (HSTS, redirecting HTTP to HTTPS) and the `Secure` flag on the session and CSRF cookies that [HTTP and the web](../05_Core_network_services/05-03_http.md) (Lesson 5.3) introduced. The one error, `mail.E001`, says the default email setting uses a development-only backend. Fixing them, running behind a production web server and keeping the key out of the code are deployment work; for this lesson, the rule is simply that this app stays on `127.0.0.1`.

### Check your understanding

7. Maya requests `/notes/1/` and gets 404, not 403. Why is that the better answer here, and which line of code produces it?
8. Why does `test_post_without_csrf_token_is_refused` create its own `Client(enforce_csrf_checks=True)` instead of using `self.client`?
9. A colleague adds an export view: `Note.objects.filter(pk__in=request.GET.getlist("id"))`, with `@login_required`. What is wrong, and what one change fixes it?

## Common mistakes

**Trusting `@login_required` to protect records.** It only checks that someone is signed in. Every query that returns or changes a record also needs `owner=request.user`, including list, edit, delete, export and search views. Test each one with a second user.

**Taking ownership from the request.** A view that reads an owner, user ID or username from a form, a URL or a hidden field lets the client choose whose record it is touching. Set the owner from `request.user` and read only the fields the user is meant to edit.

**Changing data on GET, or switching CSRF off to make a form work.** GET requests aren't checked for a CSRF token, so a GET that deletes or creates something can be triggered from another site. Use POST with `{% csrf_token %}`. If a form fails with 403, the template is missing the token; `csrf_exempt` is not the fix.

**Forgetting a migration.** Editing `models.py` changes nothing in the database. Run `makemigrations`, read the migration, run `migrate`, and commit the migration file with the model change so every copy of the database can be brought to the same state.

**Shipping development settings.** `runserver`, `DEBUG = True` and the generated `django-insecure-` key are for your own machine. Run `check --deploy` against production settings and fix every warning before anything leaves `127.0.0.1`.

## Try it

This takes about 40 minutes and uses only what this lesson taught. Work in `~/m8lab/fieldnotes`, which holds `.venv`, the `northstar` project, the `notes` app with its tests, and `db.sqlite3` with the lab users. If you opened a new terminal, start with `cd ~/m8lab/fieldnotes`. Each part says what it's for, what to do, what you should see and what to do if you don't. Answers are under "Check your answers".

**Part 1: Remove the ownership check.**

Purpose: see exactly which tests catch a missing owner filter.

Do: back up `views.py` keeping its modification time, delete `, owner=request.user` from the detail view only, run the tests, then put the original back. Predict how many of the fifteen matrix cells fail before you run it.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/fieldnotes
# Back up views.py, keeping its modification time (-p)
cp -p notes/views.py views.bak
# Remove the owner filter from the detail view only
sed -i 's/get_object_or_404(Note, pk=pk, owner=request.user)/get_object_or_404(Note, pk=pk)/' notes/views.py
# Run the tests with the broken view, saving everything they print
.venv/bin/python manage.py test notes > broken.txt 2>&1
# Count the failed matrix cells, then show the report's result lines
grep -c '^FAIL: test_matrix' broken.txt; grep -E '^(Ran |OK|FAILED)' broken.txt
# Put the original back, run the tests again and show the result line
mv views.bak notes/views.py && .venv/bin/python manage.py test notes 2>&1 | grep -E '^(OK|FAILED)'
```

Output:

```text
10
Ran 5 tests in 2.191s
FAILED (failures=10)
OK
```

What you should see: ten failing cells, all in `test_matrix`, then `OK` after the restore. If the restore still fails, delete `notes/__pycache__` and run the tests again ([Python in depth: building a tested tool](08-09_python-depth.md) (Lesson 8.9) explains why).

**Part 2: Sign-out by link.**

Purpose: check that sign-out can't be triggered by a GET.

Do: sign in as `tgray` with curl (reuse the commands from "Worked example: signing in with curl" with Theo's password), request `/accounts/logout/` with GET and print the status code, then request `/notes/` and check whether you are still signed in. Stop the server at the end.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/fieldnotes
# Start the development server in the background
.venv/bin/python manage.py runserver 127.0.0.1:8711 --noreload > server.log 2>&1 &
# Save its process ID
SERVER_PID=$!
# Give it two seconds to start
sleep 2
# Fetch the sign-in page into a new cookie jar
curl -sS -c jar3.txt -b jar3.txt -o login.html http://127.0.0.1:8711/accounts/login/
# Pull out the CSRF token
TOKEN=$(grep -o 'name="csrfmiddlewaretoken" value="[^"]*"' login.html | cut -d'"' -f4)
# Sign in as tgray; print only the status code
curl -sS -c jar3.txt -b jar3.txt -o /dev/null -w '%{http_code}\n' \
  -d "username=tgray&password=lab-tgray-pass-not-secret&csrfmiddlewaretoken=$TOKEN" http://127.0.0.1:8711/accounts/login/
# Try to sign out with a GET request; print only the status code
curl -sS -b jar3.txt -o /dev/null -w 'GET logout: %{http_code}\n' http://127.0.0.1:8711/accounts/logout/
# Is tgray still signed in? Print the status code of the notes list
curl -sS -b jar3.txt -o /dev/null -w 'notes list: %{http_code}\n' http://127.0.0.1:8711/notes/
# Stop the server, wait for it to exit (errors hidden) and say so
kill $SERVER_PID; wait $SERVER_PID 2>/dev/null; echo "server stopped"
```

Output:

```text
302
GET logout: 405
notes list: 200
server stopped
```

What you should see: 302 for the sign-in, 405 for the GET sign-out, and 200 for the list: still signed in. If sign-in shows 200 instead of 302, the password is wrong and the page came back with an error.

**Part 3: A note that tries to run.**

Purpose: see automatic escaping on a stored value.

Do: create a note for Dana whose body is `<b>bold</b><script>alert(1)</script>`, render the detail template for it with the test client, and print the line holding the body.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/fieldnotes
# Create the note, fetch its page as dana with the test client, print the body's line
.venv/bin/python manage.py shell --no-imports -c '
from django.contrib.auth.models import User
from django.test import Client
from notes.models import Note
dana = User.objects.get(username="dana")
note = Note.objects.create(owner=dana, title="Markup test", body="<b>bold</b><script>alert(1)</script>")
client = Client()
client.force_login(dana)
page = client.get(f"/notes/{note.pk}/", HTTP_HOST="127.0.0.1").content.decode()
print([line for line in page.splitlines() if "bold" in line][0])
'
```

Output:

```text
<p>&lt;b&gt;bold&lt;/b&gt;&lt;script&gt;alert(1)&lt;/script&gt;</p>
```

What you should see: the tags turned into `&lt;` and `&gt;` entities. If you get `DisallowedHost`, the `HTTP_HOST` argument is missing.

**Part 4: Plan the next view.**

Purpose: apply the ownership rule to code that doesn't exist yet.

Do: the lab wants a delete button on each note. Without writing it, answer: (a) which HTTP method the delete view should accept and why; (b) what its query must contain; (c) which new row or rows the test matrix needs, and what status a user should get for deleting someone else's note.

## Summary

- A Django project holds settings and the URL table; an app is a package that does one job; `manage.py` runs everything.
- A model is a class that becomes a table; the ORM turns `filter()` and `create()` into parameterized SQL, and `makemigrations` and `migrate` carry model changes into the database.
- Views take a request and return a response; URL patterns map paths to views; templates escape every value they insert unless told not to.
- Django's accounts give `request.user`, sign-in and sign-out views and hashed passwords; `@login_required` sends anonymous visitors to the login page.
- Forms that change data use POST, `{% csrf_token %}` and a redirect afterward; CSRF middleware refuses unsafe requests without a valid token with 403.
- The ownership check belongs in every query (`owner=request.user`), the owner comes only from the session, and someone else's record answers 404.
- Test access with a matrix of every user against every record, plus one test with CSRF checks enforced, and keep `runserver`, `DEBUG = True` and the generated key on your own machine.

### Key terms

- **Web framework:** A library that handles requests, routing, database access, sessions and responses, and calls the application's own code at the right moments.
- **Django project:** The configuration for one Django website: its settings, top-level URL table and the apps it uses.
- **Django app:** A Python package that does one job inside a Django project, such as a blog or a notes system, and can be reused in other projects.
- **Django model:** A Python class that describes one kind of record; Django turns it into a database table with one column per field.
- **Object-relational mapper (ORM):** A library that turns calls on Python objects into SQL queries and database rows back into objects.
- **Database migration:** A file that records a change to the data model as steps that change the database schema, applied the same way to every copy.
- **Django view:** A Python function (or class) that takes a request and returns a response or raises an exception such as `Http404`.
- **URLconf:** In Django, a table of URL patterns that maps request paths to views.
- **Django template:** An HTML file with placeholders and tags that Django fills with values, escaping them by default.
- **login_required decorator:** A Django decorator that sends anonymous visitors to the login page instead of running the view.
- **Ownership check:** The server-side rule that a request may only read or change a record that belongs to the signed-in user.
- **Test client:** Django's pretend browser for tests, which sends requests straight to the application and keeps cookies between them.

## Check your answers

1. A project is the configuration for one website (settings, the top-level URL table, the list of apps); an app is a package that does one job and can be used in several projects. `startapp notes` created an app.
2. `makemigrations`, which writes a migration file describing the new field, and `migrate`, which applies it to the database so the column exists. Editing `models.py` alone changes nothing in the database.
3. `owner_id` holds the `id` of a row in `auth_user`, the user who owns the note (it `REFERENCES "auth_user" ("id")`). With `CASCADE`, deleting `dana`'s account deletes her notes too.
4. It doesn't run the view: it redirects to the login page, `/accounts/login/`, with `?next=/notes/5/`, so after signing in the visitor is sent on to the page they asked for (where the ownership check then decides what they get).
5. Sign-out changes server-side state, so it must not happen on a GET: a link or an image on another site could then sign the user out. Django's logout view only signs out on POST, and the POST needs the CSRF token like any other form.
6. The text itself, with the tags shown as characters, not run: the template engine escapes `<`, `>`, `'`, `"` and `&` in every inserted value by default, so the browser receives `&lt;script&gt;` and displays it. Only `|safe` or `{% autoescape off %}` would change that.
7. A 403 would tell Maya that note 1 exists and belongs to someone else; 404 gives the same answer as a note that doesn't exist, so it reveals nothing. `get_object_or_404(Note, pk=pk, owner=request.user)` produces it: no row has both that `pk` and that owner, so it raises `Http404`.
8. The test client turns CSRF checks off by default, so a POST through `self.client` would succeed with or without a token and the test would prove nothing. A client created with `enforce_csrf_checks=True` applies the checks, so the 403 shows the protection really works.
9. It filters only by the IDs the client sends, so any signed-in user can export anyone's notes by listing their IDs: `@login_required` checks that someone is signed in, not whose notes they are. Add the owner to the query: `Note.objects.filter(owner=request.user, pk__in=...)`, and add a test with a second user.

**Try it answers.**

1. Ten cells of `test_matrix` fail: for each of the three users, every note they don't own now returns 200 instead of 404 (3 users times 5 notes, minus the 5 cells where the user is the owner). The other four tests pass, including the list test, because the list view still filters by owner. After `mv`, the suite passes. This is exactly the flaw an access control test is for.
2. 302 for the sign-in, `GET logout: 405` (method not allowed), and `notes list: 200`, so Theo is still signed in. Only a POST with a valid CSRF token signs out.
3. The line shows `&lt;b&gt;bold&lt;/b&gt;&lt;script&gt;alert(1)&lt;/script&gt;` inside the paragraph: every tag escaped, nothing run, and not even the harmless `<b>` rendered as bold.
4. (a) POST only, with `{% csrf_token %}`, because deleting changes data and GET requests must have no side effects (and aren't checked for CSRF); answer with a redirect to the list. (b) `owner=request.user` in the lookup, for example `get_object_or_404(Note, pk=pk, owner=request.user)` before calling `delete()`. (c) A delete row for every user against every note: the owner's delete succeeds (a redirect, and the note is gone), everyone else gets 404 and the note still exists afterward; plus an anonymous delete that redirects to the login page, and a GET that deletes nothing.

## Sources and further reading

- Django 6.1 tutorial: [part 1](https://docs.djangoproject.com/en/6.1/intro/tutorial01/) (supports Python 3.12 and later; `startproject` and its files; avoid names like `django` or `test`; projects versus apps; `include()`; the development server's warning not to use it in anything like production), [part 2](https://docs.djangoproject.com/en/6.1/intro/tutorial02/) (SQLite by default; the default `INSTALLED_APPS`; models and fields; `ForeignKey` with `CASCADE`; the three steps of a model change; `__str__`), [part 3](https://docs.djangoproject.com/en/6.1/intro/tutorial03/) (views return `HttpResponse` or raise `Http404`; `<int:...>` converters; namespaced template folders; `render`; `get_object_or_404`; `{% url %}` and `app_name`) and [part 4](https://docs.djangoproject.com/en/6.1/intro/tutorial04/) (POST for forms that change data, `{% csrf_token %}`, `request.POST` values are strings, redirect after a successful POST, `reverse`).
- Django 6.1 topic guides and reference: [Using the authentication system](https://docs.djangoproject.com/en/6.1/topics/auth/default/) (`request.user`, `login_required` and `next`, the `accounts/` URLs, `registration/login.html`, `LOGIN_REDIRECT_URL` default `/accounts/profile/`, logout on POST, only a hash of the password stored), [Making queries](https://docs.djangoproject.com/en/6.1/topics/db/queries/) (managers, `filter`, lookups across relations with double underscores, lazy QuerySets, `create`), [Model field reference](https://docs.djangoproject.com/en/6.1/ref/models/fields/) (`TextField`, `max_length`, `auto_now_add`, `CASCADE`), [Cross Site Request Forgery protection](https://docs.djangoproject.com/en/6.1/ref/csrf/) (the CSRF cookie and `csrfmiddlewaretoken`; a 403 without them; GET, HEAD, OPTIONS and TRACE not checked; safe methods must have no side effects), [The Django template language](https://docs.djangoproject.com/en/6.1/ref/templates/language/) (automatic HTML escaping of five characters, `safe`, `autoescape`), [Testing tools](https://docs.djangoproject.com/en/6.1/topics/testing/tools/) (the test client, `force_login`, CSRF checks off by default and `enforce_csrf_checks`, `assertRedirects`, `assertContains`, `TestCase` transactions, a separate test database), [django-admin and manage.py](https://docs.djangoproject.com/en/6.1/ref/django-admin/) (`runserver` address and port, its security warning, `--noreload`; `startproject` with `.`; `test`; `check --deploy`) and [Settings](https://docs.djangoproject.com/en/6.1/ref/settings/) (`DEBUG` never on in production; `ALLOWED_HOSTS`; keep `SECRET_KEY` secret).
- In the lab: `manage.py shell --help` (`-c` runs a command and exits), `manage.py runserver --help` (`addrport`, `--noreload`), `django.conf.global_settings` (`LOGIN_URL` is `/accounts/login/`, `LOGIN_REDIRECT_URL` `/accounts/profile/`, `LOGOUT_REDIRECT_URL` `None`), the `settings.py` that `startproject` wrote (`CsrfViewMiddleware` in `MIDDLEWARE`, `DEBUG = True`, `TIME_ZONE = 'UTC'`).
- [Django downloads page](https://www.djangoproject.com/download/) and PyPI, checked December 2, 2026: 6.1 is the current feature release (mainstream support to April 2027, extended to December 2027); 6.1.4 was on PyPI that day; Django depends on asgiref and sqlparse.
- Further reading: the rest of the [Django tutorial](https://docs.djangoproject.com/en/6.1/intro/), especially part 5 on testing.

---

Previous: [Charting security data with Matplotlib](08-10_data-charts.md) (Lesson 8.10)

[Module 8 overview](00_Module_overview.md)

Next: [Mission 8](99_Mission.md)
