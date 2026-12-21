# Lesson 8.9: Python in depth: building a tested tool

Module 8: Scripting, automation and version control · about 170 minutes · status: reviewed · facts checked 2026-12-02

## Why this matters

One morning the Northstar portal's home page shows a different headline. Nobody on the web team changed it. Was anything else changed overnight? Was a file added that shouldn't be there, such as a script an attacker could call from a browser? Without a record of what the folder held yesterday, nobody can answer that question with evidence. They can only look around and guess.

The control that answers it is old and simple: save a fingerprint of every file while you trust the folder, then compare against it later. Real products do this at scale, and you'll meet them in later modules. In this lesson you build a small one yourself, because building it exercises the parts of Python that separate a quick script from a tool other people can rely on: functions with safe defaults, classes that share behavior, errors that say what went wrong, a package layout, a third-party test framework installed the right way, and a command-line interface that returns honest exit codes.

The tool is also a lesson in limits. An integrity checker tells you *that* a file changed, not who changed it or why, and an attacker who can rewrite its saved fingerprints can make it lie. You'll see both before the lesson ends.

## Before you start

This lesson builds on four earlier lessons in this module:

- From [Programming fundamentals](08-01_programming-basics.md) (Lesson 8.1): functions with `def` and `return`, lists, dictionaries and sets, modules and `import`, a class with `__init__` and methods, and reading files in a `with` block.
- From [Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3): an exception is Python's way of reporting an error, `try` and `except` catch one, a traceback is the report Python prints when nothing catches it, and JSON is read and written with the `json` module. Error messages belong on standard error.
- From [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6): unit tests and assertions with `unittest`, log levels and the `logging` module, virtual environments and pinned dependencies, an atomic write with `tempfile.mkstemp` and `os.replace`, a command-line interface built with `argparse` whose exit status is part of its contract, and a debugger such as `pdb` pausing a program at a breakpoint so you can inspect it.
- From [Documentation and reproducibility](08-08_documentation.md) (Lesson 8.8): a checksum is a short value computed from a file's exact bytes, so changing one byte changes it, and `sha256sum` makes one.

You need your WSL2 Ubuntu 24.04 terminal or the Ubuntu lab guest, with Python 3.12 and the `python3-venv` package from [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6). One block installs the pytest test framework from the Python Package Index (PyPI) into a virtual environment inside the lesson folder, so it needs internet once and changes nothing outside that folder. Everything happens in `~/m8lab/python-depth`. Each block starts by moving into that folder, but the blocks still build on each other: run them in order. Outputs were captured in WSL2 Ubuntu 24.04.5 with Python 3.12.3 and pytest 9.2.0 in December 2026. Run the lesson as your ordinary user, not root: one step depends on a file your user can't read. Try it Part 5 also uses Visual Studio Code (VS Code), Microsoft's free editor, installed on Windows with its WSL extension: the PC & lab setup page "Visual Studio Code" says what to pick in the installer.

## What you'll be able to do

- Write functions with safe default values, keyword-only parameters, `*args` and `**kwargs`, and explain why a mutable default leaks data between calls.
- Use inheritance and `super()` to share behavior between classes, define your own exception classes, and handle errors with `else`, `finally` and `raise ... from`.
- Turn a folder of modules into a Python package, install a pinned third-party package into a virtual environment, test the package with pytest fixtures, parametrized tests and `pytest.raises`, and debug a failing test in VS Code.
- Build a command-line file integrity checker with `argparse` subcommands and configured logging, and explain what file integrity monitoring can and cannot prove.

## Functions, classes and errors in depth

### The problem

A tool is a set of small parts that call each other. If one part quietly keeps data from an earlier call, or swallows an error and carries on, the whole tool gives confident wrong answers. Three habits prevent most of that: functions whose parameters can't surprise the caller, classes that share code instead of copying it, and errors that are specific enough to act on.

### Parameters that can't surprise the caller

[Programming fundamentals](08-01_programming-basics.md) (Lesson 8.1) wrote functions whose callers passed every argument in order. Python offers more, and each option has a trap or a use.

A **default argument value** lets a caller leave an argument out: in `def flag(source, alerts=None)`, a call with one argument gets `None` for `alerts`. Python's tutorial gives an important warning: the default value is evaluated only once, when the `def` statement runs. For a number or a string that never matters. For a mutable object, such as a list or a dictionary, every call that relies on the default shares one object, so whatever one call adds, the next call sees. The worked example below shows that this is a data leak, not just a bug. The fix the tutorial gives is to default to `None` and create a fresh list inside the function.

A **keyword-only parameter** can only be passed by name. You make one by putting a bare `*` in the parameter list: everything after it must be written as `name=value`. Use it for any argument whose meaning isn't obvious from its position, and above all for anything risky. In `def isolate(host, *, dry_run=True)`, a call such as `isolate("ws-07", False)` is an error instead of silently isolating a machine for real.

Two more forms collect extra arguments. A parameter written `*args` gathers any extra positional arguments into a tuple, and one written `**kwargs` gathers any extra keyword arguments into a dictionary. The names after the stars are only convention. Logging and alerting helpers use them so callers can attach any number of targets or fields.

### Worked example: a default that leaks between reports

This block makes the lesson folder and a script with a helper that collects alerts for one report. It runs the helper for two different reports:

**Linux**

```bash
# Make the lesson folder and move into it
mkdir -p ~/m8lab/python-depth && cd ~/m8lab/python-depth
# Write defaults_demo.py: a helper with a list as its default value
cat > defaults_demo.py <<'PY'
"""defaults_demo.py: a mutable default value shared between calls."""


def flag(source, alerts=[]):
    """Add an alert for source to alerts and return the list."""
    alerts.append(f"failed logins from {source}")
    return alerts


print("report for the portal:", flag("203.0.113.45"))
print("report for the VPN:   ", flag("198.51.100.23"))
PY
# Run it
python3 defaults_demo.py
```

Output:

```text
report for the portal: ['failed logins from 203.0.113.45']
report for the VPN:    ['failed logins from 203.0.113.45', 'failed logins from 198.51.100.23']
```

The VPN's report contains the portal's alert. Both calls used the same list, the one created when `def` ran, so the first call's data leaked into the second caller's result. In a tool that writes one report per customer or per team, that is one team reading another team's data. The next block fixes the helper and tries the other parameter forms:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Write params_demo.py: the fixed helper, *args and **kwargs, and a keyword-only switch
cat > params_demo.py <<'PY'
"""params_demo.py: safe defaults, *args, **kwargs and keyword-only parameters."""


def flag(source, alerts=None):
    """Add an alert for source to alerts (a new list if none is given)."""
    if alerts is None:
        alerts = []
    alerts.append(f"failed logins from {source}")
    return alerts


def event(action, *targets, **fields):
    """Show what each kind of parameter received."""
    print(action, targets, fields)


def isolate(host, *, dry_run=True):
    """Pretend to cut host off the network; dry_run must be given by name."""
    print(("would isolate " if dry_run else "isolating ") + host)


print("report for the portal:", flag("203.0.113.45"))
print("report for the VPN:   ", flag("198.51.100.23"))
event("block", "203.0.113.45", "198.51.100.23", reason="password guessing", minutes=30)
isolate("ws-07")
try:
    isolate("ws-07", False)
except TypeError as err:
    print("TypeError:", err)
PY
# Run it
python3 params_demo.py
```

Output:

```text
report for the portal: ['failed logins from 203.0.113.45']
report for the VPN:    ['failed logins from 198.51.100.23']
block ('203.0.113.45', '198.51.100.23') {'reason': 'password guessing', 'minutes': 30}
would isolate ws-07
TypeError: isolate() takes 1 positional argument but 2 were given
```

Each report now holds only its own alert. `event` received its extra positional arguments as a tuple and its extra keyword arguments as a dictionary, in the order they were passed. And the call that tried to switch off the dry run by position failed with a clear message instead of doing something irreversible.

### Classes that share behavior

The checker you'll build reports three kinds of difference: a file was added, removed or changed. All three have a path and can describe themselves; a changed file also has its old and new fingerprint. Writing three unrelated classes would repeat the shared parts three times.

**Inheritance** lets a class take everything from another class and add or replace only what differs. You write the parent in parentheses: `class Changed(Finding):` makes `Changed` a **subclass** of `Finding`, its base class. Python's tutorial explains the rule that makes this work: when an attribute isn't found in the class itself, the search continues in the base class, and on up the chain. So a subclass can **override** a method by defining one with the same name, and its version is used instead.

Often the subclass wants to extend the parent's method rather than replace it. `super()` returns an object that passes method calls on to the parent class, so `super().__init__(path)` runs the parent's setup and `super().describe()` gets the parent's text to add to. Python's documentation notes that this keeps working if you later rename the parent, because the parent isn't named. `isinstance(obj, Finding)` is true for an instance of `Finding` or of any subclass of it, which is how code can ask "is this any kind of finding?"

### Errors that say what went wrong

[Working with data: CSV, JSON, regex and SQL](08-03_data-formats.md) (Lesson 8.3) caught exceptions with `try` and `except`. Four more pieces make error handling precise.

- **`else`** runs only if the `try` block raised nothing. The tutorial explains why that is better than putting more code inside the `try`: it avoids accidentally catching an exception from code the `except` was never meant to protect.
- **`finally`** runs as the last step of the `try` statement whether or not an exception happened. If the exception wasn't handled, Python raises it again after the `finally` block runs. That makes `finally` the place for cleanup, such as deleting a temporary file.
- **Your own exception classes.** The tutorial says exceptions should normally derive from `Exception`, directly or indirectly, and most have names ending in "Error". A small family, such as `FimError` with a subclass `BaselineError`, lets a caller catch every error your tool raises with one `except FimError`, while code that needs to can still single out one kind.
- **Exception chaining**: `raise BaselineError(...) from err` says the new exception was a direct consequence of `err`, and Python's traceback shows both. `from None` hides the original when it adds nothing.

Knowing which errors to catch matters as much as how. Catch only the exceptions you expect and can do something sensible about, such as a missing file. Don't catch everything to keep a tool running: a security tool that "fails silently" reports a clean result it never checked.

### Asking the person at the keyboard

Some actions should wait for a human. The built-in `input(prompt)` writes the prompt without a newline, reads one line and returns it with the newline removed. When there is nothing left to read, for example when a scheduled job runs the tool with no keyboard attached, it raises `EOFError`. A `while` loop keeps asking until the answer is usable, and `while True:` with a `return` inside is the usual shape for "ask until valid". A question with a risky answer should treat the end of input as "no".

### Worked example: the checker's first three modules

The checker starts as three small modules in the lesson folder. `findings.py` holds the class family and a `compare` function that takes two dictionaries mapping each file path to its fingerprint:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Write findings.py: the Finding classes and compare()
cat > findings.py <<'PY'
"""What fimcheck reports: one Finding object per difference."""


class Finding:
    """A path that differs between the baseline and the folder now."""

    kind = "finding"

    def __init__(self, path):
        self.path = path

    def describe(self):
        return f"{self.kind:8} {self.path}"


class Added(Finding):
    kind = "added"


class Removed(Finding):
    kind = "removed"


class Changed(Finding):
    kind = "changed"

    def __init__(self, path, old, new):
        super().__init__(path)
        self.old = old
        self.new = new

    def describe(self):
        return super().describe() + f"  {self.old[:12]} -> {self.new[:12]}"


def compare(old, new):
    """Compare two {path: hash} dictionaries and return the findings, sorted by path."""
    findings = []
    for path in sorted(set(old) | set(new)):
        if path not in old:
            findings.append(Added(path))
        elif path not in new:
            findings.append(Removed(path))
        elif old[path] != new[path]:
            findings.append(Changed(path, old[path], new[path]))
    return findings
PY
# Try compare() on two small dictionaries
python3 -c '
from findings import Finding, compare
old = {"index.html": "aaaa1111bbbb2222", "robots.txt": "cccc3333"}
new = {"index.html": "eeee5555ffff6666", "shell.php": "dddd4444"}
for f in compare(old, new):
    print(f.describe(), "| a Finding:", isinstance(f, Finding))
'
```

Output:

```text
changed  index.html  aaaa1111bbbb -> eeee5555ffff | a Finding: True
removed  robots.txt | a Finding: True
added    shell.php | a Finding: True
```

`set(old) | set(new)` makes a set of every path in either dictionary (`|` joins two sets), so a path missing on one side is still visited. `Added` and `Removed` define nothing but `kind`; their `describe` is the one they inherit, which reads `self.kind` and so finds the subclass's value. `Changed` extends both methods with `super()`. Every finding passes `isinstance(f, Finding)`.

`store.py` holds the exceptions and the two functions that save and load the saved fingerprints, the baseline. Saving reuses the atomic write from [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6), with a `finally` that removes the temporary file if anything failed before the rename:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Write store.py: fimcheck's exceptions and baseline save/load
cat > store.py <<'PY'
"""Save and load fimcheck baselines, and the errors fimcheck raises."""
import json
import os
import tempfile
from pathlib import Path


class FimError(Exception):
    """fimcheck could not do its job."""


class BaselineError(FimError):
    """The baseline file is missing or damaged."""


def save_baseline(path, hashes):
    """Write {path: hash} as JSON, replacing any old baseline in one step."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".baseline-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"version": 1, "files": hashes}, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load_baseline(path):
    """Return the {path: hash} dictionary saved at path, or raise BaselineError."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        raise BaselineError(f"no baseline at {path}: run 'init' first") from None
    except json.JSONDecodeError as err:
        raise BaselineError(f"baseline {path} is damaged") from err
    else:
        files = data.get("files") if isinstance(data, dict) else None
        if not isinstance(files, dict):
            raise BaselineError(f"baseline {path} has no file list")
        return files
PY
# Save a baseline, read it back, then ask for one that doesn't exist
python3 -c '
from store import BaselineError, FimError, load_baseline, save_baseline
save_baseline("demo.json", {"index.html": "aaaa1111"})
print("loaded:", load_baseline("demo.json"))
try:
    load_baseline("missing.json")
except FimError as err:
    print(type(err).__name__, "caught as FimError:", err)
'
# Damage the baseline
echo '{"version": 1, "files": ' > demo.json
# Load it with nothing to catch the error; keep the last 9 lines of the traceback
python3 -c 'from store import load_baseline; load_baseline("demo.json")' 2>&1 | tail -n 9; echo "exit status: ${PIPESTATUS[0]}"
```

Output:

```text
loaded: {'index.html': 'aaaa1111'}
BaselineError caught as FimError: no baseline at missing.json: run 'init' first
json.decoder.JSONDecodeError: Expecting value: line 2 column 1 (char 25)

The above exception was the direct cause of the following exception:

Traceback (most recent call last):
  File "<string>", line 1, in <module>
  File "/home/learner/m8lab/python-depth/store.py", line 38, in load_baseline
    raise BaselineError(f"baseline {path} is damaged") from err
store.BaselineError: baseline demo.json is damaged
exit status: 1
```

The missing file produced one clean message: `from None` dropped the `FileNotFoundError` because the new message already says everything. `except FimError` caught a `BaselineError`, because a subclass instance counts as its base class. The damaged file shows chaining in the last lines of the traceback (`tail -n 9` cut the earlier lines, which trace through the `json` module): the `JSONDecodeError` with its line and column first, then "The above exception was the direct cause of the following exception", then the `BaselineError`. `${PIPESTATUS[0]}` is Bash's record of the first command's exit status in the pipeline, Python's 1, not `tail`'s 0. A reader gets the plain message and the technical detail. The `else` block only checks the shape of data that loaded cleanly, so a mistake in that check could never be mistaken for a damaged file.

`prompt.py` holds the question the checker asks before it accepts changes. The `ask` parameter is keyword-only and defaults to the built-in `input`, a function, which is safe as a default because a function is never modified by calling it. Tests can pass a stand-in, as you'll see in the next section:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Write prompt.py: ask a yes/no question until the answer is clear
cat > prompt.py <<'PY'
"""Ask the person running fimcheck a yes/no question."""


def confirm(question, *, ask=input):
    """Ask until the answer is yes or no. Treat the end of input as no."""
    while True:
        try:
            answer = ask(question + " [y/n] ").strip().lower()
        except EOFError:
            print()
            return False
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("Please answer y or n.")
PY
# Answer "maybe" and then "YES" through a pipe
printf 'maybe\nYES\n' | python3 -c 'from prompt import confirm; print("answer:", confirm("Accept?"))'
# Give it no input at all
python3 -c 'from prompt import confirm; print("answer:", confirm("Accept?"))' < /dev/null
```

Output:

```text
Accept? [y/n] Please answer y or n.
Accept? [y/n] answer: True
Accept? [y/n] 
answer: False
```

The first answer wasn't usable, so the loop asked again, and `.strip().lower()` made "YES" count. With no input at all, `input` raised `EOFError` and the function said no. The prompts and the answers sit on one line because the answers came from a pipe, not a keyboard, so nothing echoed them.

### Check your understanding

1. A colleague writes `def collect(host, seen=set()):` and adds each host it's called with to `seen`. What goes wrong when two different jobs call it, and how do you fix it?
2. Why is `dry_run` keyword-only in `isolate`, and what happens if someone calls `isolate("ws-07", False)`?
3. In `load_baseline`, why does the shape check sit in `else` and not inside the `try` block?

## Packages, virtual environments and pytest

### The problem

Three modules sitting loose in a folder work until a fourth file somewhere else is also called `store.py`, or until you want to run the tool from another folder. And the checks you've run so far were one-off commands you'll never repeat. A tool needs a home with a name and a test suite that runs every check again in one command.

### From modules to a package

A **Python package** is a folder of modules imported under one name. Python's tutorial says a folder needs an `__init__.py` file to be treated as an ordinary package, and that the file can be empty or run setup code. Inside the package, modules are named with dots: `fimcheck.findings` is the module `findings.py` in the folder `fimcheck`. The import forms from [Programming fundamentals](08-01_programming-basics.md) (Lesson 8.1) all work with dotted names. `import fimcheck.store` binds the full name, `from fimcheck.store import load_baseline` binds just the function, and `import fimcheck.store as store` binds a shorter name you choose. The tutorial discourages `from module import *`, because it brings in an unknown set of names that can hide your own.

Python finds a package by searching the folders in `sys.path` in order, and the first entry is the folder of the script being run, or the current folder for `python3 -c` and `python3 -m`. That's why the bare `import findings` worked above: you were in the folder that holds `findings.py`. A file named `fimcheck/__main__.py` runs when you type `python3 -m fimcheck`. Python's documentation recommends keeping it short, importing a `main` function from another module and passing its result to `sys.exit`, so the return value becomes the exit status. And every module has a `__name__`: it is the module's import name normally, and `"__main__"` when the file is run directly, which is what the familiar `if __name__ == "__main__":` test checks.

### A real install, the right way

[Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6) made a virtual environment but installed nothing into it. Now you need a real package: **pytest**, a third-party testing framework that is the most common way Python projects run their tests. The rules from that lesson apply unchanged: install into the environment, never into Ubuntu's own Python, call the environment's own `python`, pin the version, and record what you installed. `pip freeze` prints every package in the environment as `name==version`, the requirements format, so a second environment can be built from the file with `pip install -r`. pytest brings four packages of its own, and `pip freeze` lists those too, which is the point: a requirements file pins everything that runs, not just what you typed.

### Tests with pytest

pytest runs the same kind of unit tests as `unittest`, with less code. Test files are named `test_*.py`, tests are plain functions whose names start with `test`, and a check is the ordinary `assert` statement. When an `assert` fails, pytest reports the values on both sides, so you rarely need a separate assertion method for each comparison. Four features matter here.

- A **test fixture** in pytest is a function marked `@pytest.fixture` that prepares something a test needs. A test requests a fixture by naming it as a parameter, and pytest calls the fixture and passes in its result. By default each test gets a fresh one, so tests can't leak data into each other the way the shared default did. pytest ships ready-made fixtures: `tmp_path` gives each test its own new temporary folder, and `capsys` captures what the code printed so a test can check it.
- A **parametrized test** runs one test function several times with different values. `@pytest.mark.parametrize("old, new, kind", [...])` names the parameters and lists one tuple of values per run, and each run is reported as a separate test.
- `with pytest.raises(BaselineError):` passes only if the code inside raises that exception, so error paths get tested too.
- The exit status says what happened. pytest's documentation lists 0 for all tests passed, 1 for some tests failed, 2 for interrupted, 3 for an internal error, 4 for a usage error and 5 for no tests collected. A pipeline that only reads "0 or not 0" still works.

Run pytest as `.venv/bin/python -m pytest`. pytest's documentation says calling it through `python -m` also adds the current folder to `sys.path`, so the tests can import the package from the project folder without installing it.

### Worked example: a package with a test suite

This block moves the three modules into a package folder, gives it an `__init__.py` with a version number, and imports from it by its dotted names:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Make the package folder and move the three modules into it
mkdir -p fimcheck && mv findings.py store.py prompt.py fimcheck/
# Write fimcheck/__init__.py: marks the folder as a package and sets its version
cat > fimcheck/__init__.py <<'PY'
"""fimcheck: a small file integrity checker for Northstar's lab."""
__version__ = "1.0"
PY
# Import from the package by its dotted names
python3 -c '
import fimcheck
from fimcheck.findings import compare
import fimcheck.store as store
print("fimcheck", fimcheck.__version__)
print(compare({}, {"shell.php": "dddd4444"})[0].describe())
print("BaselineError is a FimError:", issubclass(store.BaselineError, store.FimError))
'
# The old bare import no longer works: the module now lives inside the package
python3 -c 'import findings' 2>&1 | tail -n 1
```

Output:

```text
fimcheck 1.0
added    shell.php
BaselineError is a FimError: True
ModuleNotFoundError: No module named 'findings'
```

`issubclass`, the class version of `isinstance`, confirms the family survived the move. The last line is the honest failure: `findings` is now `fimcheck.findings`, and nothing else will ever be found by accident under the short name. Next, the environment and pytest. The download needs internet; if it can't reach PyPI, read on with the output shown here:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Create a virtual environment in .venv
python3 -m venv .venv
# Install one pinned version of pytest into it (-q hides the download progress)
.venv/bin/python -m pip install -q pytest==9.2.0
# Record every installed package and version in requirements-dev.txt
.venv/bin/python -m pip freeze > requirements-dev.txt
# Show the record
cat requirements-dev.txt
# Confirm which pytest the environment runs
.venv/bin/python -m pytest --version
```

Output:

```text
iniconfig==2.3.1
packaging==26.4
pluggy==1.7.0
Pygments==2.21.0
pytest==9.2.0
pytest 9.2.0
```

The file name ends in `-dev` because these packages are needed to develop and test the tool, not to run it: `fimcheck` itself still uses only the standard library. If pip printed "No module named venv" or "ensurepip is not available", install `python3-venv` as [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6) showed, delete the half-made `.venv` and try again.

Now the tests. This file uses one fixture of its own, `baselines`, built on the ready-made `tmp_path`, plus a parametrized test, `pytest.raises`, and a stand-in for `input` with `capsys`:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Make the tests folder
mkdir -p tests
# Write tests/test_fimcheck.py: tests for findings, store and prompt
cat > tests/test_fimcheck.py <<'PY'
"""Tests for fimcheck. Run from the project folder: .venv/bin/python -m pytest -q"""
import pytest

from fimcheck.findings import Added, Changed, Removed, compare
from fimcheck.prompt import confirm
from fimcheck.store import BaselineError, load_baseline, save_baseline


@pytest.fixture
def baselines(tmp_path):
    """A folder for baseline files, new for every test."""
    folder = tmp_path / "baselines"
    folder.mkdir()
    return folder


@pytest.mark.parametrize("old, new, kind", [
    ({}, {"a.html": "11"}, Added),
    ({"a.html": "11"}, {}, Removed),
    ({"a.html": "11"}, {"a.html": "22"}, Changed),
])
def test_compare_reports_each_kind(old, new, kind):
    findings = compare(old, new)
    assert len(findings) == 1
    assert isinstance(findings[0], kind)


def test_compare_same_folder_is_quiet():
    assert compare({"a.html": "11"}, {"a.html": "11"}) == []


def test_baseline_round_trip(baselines):
    path = baselines / "b.json"
    save_baseline(path, {"index.html": "aaaa"})
    assert load_baseline(path) == {"index.html": "aaaa"}
    assert [p.name for p in baselines.iterdir()] == ["b.json"]


def test_damaged_baseline_raises(baselines):
    path = baselines / "b.json"
    path.write_text('{"files": ')
    with pytest.raises(BaselineError):
        load_baseline(path)


def test_confirm_asks_again_until_clear(capsys):
    answers = iter(["maybe", "y"])

    def fake_input(prompt):
        return next(answers)

    assert confirm("Accept?", ask=fake_input) is True
    assert "Please answer y or n." in capsys.readouterr().out


def test_confirm_says_no_at_end_of_input():
    def no_input(prompt):
        raise EOFError

    assert confirm("Accept?", ask=no_input) is False
PY
# Run every test quietly and show pytest's exit status
.venv/bin/python -m pytest -q; echo "exit status: $?"
# List the parametrized runs by name, without running anything
.venv/bin/python -m pytest -q --collect-only -k compare
```

Output:

```text
........                                                                 [100%]
8 passed in 0.02s
exit status: 0
tests/test_fimcheck.py::test_compare_reports_each_kind[old0-new0-Added]
tests/test_fimcheck.py::test_compare_reports_each_kind[old1-new1-Removed]
tests/test_fimcheck.py::test_compare_reports_each_kind[old2-new2-Changed]
tests/test_fimcheck.py::test_compare_same_folder_is_quiet

4/8 tests collected (4 deselected) in 0.01s
```

Each dot is a passing test, and the summary counts them with a timing that changes from run to run. The listing shows how pytest names parametrized runs: the function name, then an ID built from the parameter values in square brackets. Dictionaries get generated IDs such as `old0`, while a class gets its name, so each run can be told apart in a failure report. Look at what the tests cover: every kind of finding, a quiet result, the round trip through the file (including that no temporary file was left behind), a damaged file, and both ways the prompt can end. `fake_input` stands in for the keyboard because `confirm` takes the function to call as a parameter; that design choice is what made the prompt testable without anyone typing.

### Check your understanding

4. What does a folder need so Python imports it as an ordinary package, and what file runs when you type `python3 -m fimcheck`?
5. Why does `requirements-dev.txt` list five packages when you installed one?
6. A CI job treats any nonzero exit status from pytest as "tests failed". Which pytest status would it misread, and what does that status really mean?

## Building a file integrity checker

### The problem

Back to the changed home page. Northstar wants one command that saves the state of a folder it trusts and another that reports every difference later, with an exit status a scheduled job can act on. It must not lie in either direction: no false "all clear" when it couldn't read a file, and no silent acceptance of changes nobody approved.

### Baselines and what changed

**File integrity monitoring (FIM)** is a detective control: record a fingerprint of every file you care about while the system is in a known good state, then compare against that record later and report what was added, removed or changed. The saved record is the **integrity baseline**. The fingerprint here is a SHA-256 digest of each file's bytes, the same kind of checksum `sha256sum` made in [Documentation and reproducibility](08-08_documentation.md) (Lesson 8.8): change one byte and it changes. You'll learn what makes such a hash trustworthy in [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1).

Python's `hashlib.file_digest(f, "sha256")`, added in Python 3.11, hashes a file opened in binary mode without your code reading it into memory. `Path.walk()`, added in 3.12, visits every folder under a starting point and lists the files in each. By default it does not follow symbolic links; it lists a link among the files instead. The checker skips links on purpose and says so: following one could hash a file outside the folder, or loop forever on a link that points back up the tree.

A file the tool can't read needs care. It has no new fingerprint, so `compare` alone would call it removed, and a real change to it would go unseen. The checker keeps a separate list of unreadable files, leaves them out of the findings, counts them in the summary and refuses to call the run clean while that list isn't empty.

### Subcommands and logging

The tool has three jobs, so each gets a **subcommand**, a named action with its own arguments, the way `git` has `commit` and `push`: `init` saves a new baseline, `check` compares and reports, and `update` shows the changes and saves the current state as the new baseline once someone confirms. In `argparse`, `parser.add_subparsers()` creates the group and its `add_parser("check", help=...)` returns an ordinary parser for that subcommand's own arguments. The `argparse` documentation calls one pattern particularly effective: give each subcommand's parser `set_defaults(func=cmd_check)`, so after parsing, `args.func(args)` calls whichever function belongs to the subcommand that was typed.

Logging gets one call to `logging.basicConfig`, in `main`, before anything logs. Each module makes its own logger with `logging.getLogger(__name__)`, the convention the Logging HOWTO recommends, because the logger's name then says which module wrote each message. The format string puts the level and that name in front of every message, `--verbose` lowers the level to DEBUG, and all of it goes to standard error, so the report on standard output stays clean for a script to read.

The exit codes follow the contract from [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6), and the `epilog` prints it in the help: 0 means the folder matches the baseline, 1 means changes were found, 2 means the tool couldn't do its job. `argparse` already exits with 2 for bad arguments, and every `FimError` reaches `main`, which logs it and returns 2.

![The file integrity checker: init hashes every file in the watched folder with SHA-256 and saves baseline.json; check later hashes the folder again and compares, exiting 0 when it matches, 1 when files were added, removed or changed, and 2 when it couldn't do its job. Unreadable files are never called clean, and the baseline must live where the watched machine can't write to it.](assets/08-09-integrity-checker.svg)

### Worked example: catching the overnight change

This block adds the last three files of the package. `scan.py` hashes a folder, `cli.py` is the interface, and `__main__.py` lets `python3 -m fimcheck` run it:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Write fimcheck/scan.py: fingerprint every regular file under a folder
cat > fimcheck/scan.py <<'PY'
"""Hash every regular file under a folder."""
import hashlib
import logging
from pathlib import Path

from fimcheck.store import FimError

log = logging.getLogger(__name__)


def hash_file(path, algorithm="sha256"):
    """Return the hex digest of one file's bytes."""
    with open(path, "rb") as f:
        return hashlib.file_digest(f, algorithm).hexdigest()


def scan(root):
    """Return ({relative path: hash}, [paths that could not be read])."""
    root = Path(root)
    if not root.is_dir():
        raise FimError(f"not a folder: {root}")
    hashes, unreadable = {}, []
    for folder, dirs, files in root.walk():
        dirs.sort()
        for name in sorted(files):
            path = folder / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                log.warning("not following symlink %s", rel)
                continue
            try:
                hashes[rel] = hash_file(path)
            except OSError as err:
                log.error("cannot read %s: %s", rel, err.strerror)
                unreadable.append(rel)
            else:
                log.debug("hashed %s", rel)
    return hashes, unreadable
PY
# Write fimcheck/cli.py: the init, check and update subcommands
cat > fimcheck/cli.py <<'PY'
"""fimcheck's command-line interface: init, check and update."""
import argparse
import logging

from fimcheck import __version__
from fimcheck.findings import compare
from fimcheck.prompt import confirm
from fimcheck.scan import scan
from fimcheck.store import FimError, load_baseline, save_baseline

log = logging.getLogger(__name__)


def cmd_init(args):
    hashes, unreadable = scan(args.folder)
    if unreadable:
        log.error("no baseline saved: %d file(s) could not be read", len(unreadable))
        return 2
    save_baseline(args.baseline, hashes)
    print(f"baseline saved: {len(hashes)} files from {args.folder}")
    return 0


def report(args):
    """Compare the folder with the baseline and print one line per finding."""
    old = load_baseline(args.baseline)
    new, unreadable = scan(args.folder)
    findings = [f for f in compare(old, new) if f.path not in unreadable]
    for finding in findings:
        print(finding.describe())
    print(f"{len(findings)} change(s), {len(unreadable)} unreadable")
    return findings, new, unreadable


def cmd_check(args):
    findings, _new, unreadable = report(args)
    if unreadable:
        return 2
    return 1 if findings else 0


def cmd_update(args):
    findings, new, unreadable = report(args)
    if unreadable:
        log.error("baseline not updated: some files could not be read")
        return 2
    if not findings:
        return 0
    if args.yes or confirm("Accept these changes as the new baseline?"):
        save_baseline(args.baseline, new)
        print("baseline updated")
        return 0
    print("baseline unchanged")
    return 1


def build_parser():
    parser = argparse.ArgumentParser(
        prog="fimcheck",
        description="Report files added, removed or changed since a saved baseline.",
        epilog="exit status: 0 no changes, 1 changes found, 2 error",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-b", "--baseline", default="baseline.json",
                        help="baseline file (default: %(default)s)")
    parser.add_argument("-v", "--verbose", action="store_true", help="log every file hashed")
    sub = parser.add_subparsers(dest="command", required=True)
    p_init = sub.add_parser("init", help="hash every file and save a new baseline")
    p_init.set_defaults(func=cmd_init)
    p_check = sub.add_parser("check", help="compare the folder with the baseline")
    p_check.set_defaults(func=cmd_check)
    p_update = sub.add_parser("update", help="show changes, then accept them as the new baseline")
    p_update.add_argument("-y", "--yes", action="store_true", help="accept without asking")
    p_update.set_defaults(func=cmd_update)
    for p in (p_init, p_check, p_update):
        p.add_argument("folder", help="folder to watch")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    logging.basicConfig(format="%(levelname)s %(name)s: %(message)s",
                        level=logging.DEBUG if args.verbose else logging.WARNING)
    try:
        return args.func(args)
    except FimError as err:
        log.error("%s", err)
        return 2
PY
# Write fimcheck/__main__.py: what python3 -m fimcheck runs
cat > fimcheck/__main__.py <<'PY'
"""Run fimcheck with: python3 -m fimcheck"""
import sys

from fimcheck.cli import main

sys.exit(main())
PY
# Show the help argparse built from the parser
python3 -m fimcheck --help
```

Output:

```text
usage: fimcheck [-h] [--version] [-b BASELINE] [-v] {init,check,update} ...

Report files added, removed or changed since a saved baseline.

positional arguments:
  {init,check,update}
    init                hash every file and save a new baseline
    check               compare the folder with the baseline
    update              show changes, then accept them as the new baseline

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit
  -b BASELINE, --baseline BASELINE
                        baseline file (default: baseline.json)
  -v, --verbose         log every file hashed

exit status: 0 no changes, 1 changes found, 2 error
```

`{init,check,update}` is the list of subcommands, each with its help line, and the exit codes are printed under the options. `python3 -m fimcheck check --help` would show `check`'s own arguments. Now a copy of the portal's web root to watch, with a symbolic link in it, and the first baseline:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Make a small copy of the portal's web root
mkdir -p site/css
# Write the home page
printf '<h1>Northstar Research</h1>\n' > site/index.html
# Write the about page
printf '<p>About the lab</p>\n' > site/about.html
# Write robots.txt
printf 'User-agent: *\nDisallow: /admin/\n' > site/robots.txt
# Write the style sheet
printf 'h1 { color: navy; }\n' > site/css/style.css
# Add a symbolic link that points at index.html
ln -sf index.html site/home.html
# Save the baseline (the warning goes to standard error, shown here with 2>&1)
python3 -m fimcheck init site 2>&1; echo "exit status: $?"
# Show the start of the saved baseline
head -n 5 baseline.json
```

Output:

```text
WARNING fimcheck.scan: not following symlink home.html
baseline saved: 4 files from site
exit status: 0
{
  "files": {
    "about.html": "517c080945133da16af229493e573bca68bba44f6d17ebcd5739814ed886b405",
    "css/style.css": "e3353ee385abf5358b6cfc5f5ca5e3ff8f97faaf1f54ec99515e11f7ee864b4d",
    "index.html": "796264c2c66989a08c42328b304a932cc8f79f759c6efc327d37754808facfbe",
```

Four files were hashed, and the warning, from the logger named `fimcheck.scan`, says the link was skipped. The baseline is sorted JSON, so two baselines of the same folder are byte-for-byte equal. Now simulate the night: one file defaced, one deleted, one added in a new folder. The added file is only a harmless text file with a telling name, standing in for something an attacker could call from a browser:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Change the home page
printf '<h1>Defaced</h1>\n' > site/index.html
# Delete robots.txt
rm site/robots.txt
# Add a new file in a new folder
mkdir -p site/uploads && printf 'lab marker: not a real script\n' > site/uploads/shell.php
# Compare with the baseline
python3 -m fimcheck check site 2>&1; echo "exit status: $?"
```

Output:

```text
WARNING fimcheck.scan: not following symlink home.html
changed  index.html  796264c2c669 -> 968d4deef395
removed  robots.txt
added    uploads/shell.php
3 change(s), 0 unreadable
exit status: 1
```

All three changes are reported, sorted by path, with the old and new fingerprint prefixes for the changed file, and exit status 1 tells a scheduler there's something to look at. Next, the case a careless tool gets wrong. Take away read permission from one file and check again:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Make about.html unreadable for everyone, including you
chmod 000 site/about.html
# Check again
python3 -m fimcheck check site 2>&1; echo "exit status: $?"
# Give read and write permission back to its owner, and read permission to everyone
chmod 644 site/about.html
```

Output:

```text
ERROR fimcheck.scan: cannot read about.html: Permission denied
WARNING fimcheck.scan: not following symlink home.html
changed  index.html  796264c2c669 -> 968d4deef395
removed  robots.txt
added    uploads/shell.php
3 change(s), 1 unreadable
exit status: 2
```

Without the unreadable list, `about.html` would have been reported as removed, which is false. Instead the error is logged, the file is kept out of the findings, the summary counts it, and the exit status is 2 even though there are real changes: the tool can't vouch for the folder, and says so. (Root can read any file, so this step only works as an ordinary user.)

Now suppose the web team confirms the home page change was theirs and the other two weren't. Normally you'd restore the deleted file and remove the added one first. Here, to see the prompt, accept everything with `update`, typing a usable answer on the second try:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Run update and answer "later" and then "y" through a pipe
printf 'later\ny\n' | python3 -m fimcheck update site 2>&1; echo "exit status: $?"
# Check against the new baseline
python3 -m fimcheck check site; echo "exit status: $?"
# Damage a copy of the baseline: keep only its first 40 bytes
head -c 40 baseline.json > damaged.json
# Check against the damaged copy
python3 -m fimcheck -b damaged.json check site 2>&1; echo "exit status: $?"
```

Output:

```text
WARNING fimcheck.scan: not following symlink home.html
changed  index.html  796264c2c669 -> 968d4deef395
removed  robots.txt
added    uploads/shell.php
3 change(s), 0 unreadable
Accept these changes as the new baseline? [y/n] Please answer y or n.
Accept these changes as the new baseline? [y/n] baseline updated
exit status: 0
0 change(s), 0 unreadable
exit status: 0
ERROR fimcheck.cli: baseline damaged.json is damaged
exit status: 2
```

`update` showed exactly what it was about to accept before asking, asked again after the unusable answer, and only then saved. The next `check` is clean. The damaged baseline produced one line of error and exit status 2, because `main` catches every `FimError`, including the `BaselineError` raised in `store.py`, two modules away. Last, extend the test suite to the new modules and run the whole suite:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Add tests for scan and the command-line interface to the test file
cat >> tests/test_fimcheck.py <<'PY'


from fimcheck.cli import main
from fimcheck.scan import scan


@pytest.fixture
def site(tmp_path):
    """A small web root in a fresh temporary folder."""
    root = tmp_path / "site"
    (root / "css").mkdir(parents=True)
    (root / "index.html").write_text("<h1>Northstar Research</h1>\n")
    (root / "css" / "style.css").write_text("h1 { color: navy; }\n")
    return root


def test_scan_finds_nested_files(site):
    hashes, unreadable = scan(site)
    assert sorted(hashes) == ["css/style.css", "index.html"]
    assert unreadable == []


def test_check_exit_codes(site, baselines):
    b = str(baselines / "b.json")
    assert main(["-b", b, "init", str(site)]) == 0
    assert main(["-b", b, "check", str(site)]) == 0
    (site / "index.html").write_text("<h1>Defaced</h1>\n")
    assert main(["-b", b, "check", str(site)]) == 1


def test_missing_baseline_is_an_error(site, baselines):
    assert main(["-b", str(baselines / "none.json"), "check", str(site)]) == 2
PY
# Run the whole suite
.venv/bin/python -m pytest -q; echo "exit status: $?"
```

Output:

```text
...........                                                              [100%]
11 passed in 0.03s
exit status: 0
```

The `site` fixture builds a fresh web root for each test, and `test_check_exit_codes` uses two fixtures at once, `site` and `baselines`, both built on the same test's `tmp_path`. The CLI tests call `main` with a list instead of a real command line, the way [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6) tested its parser, so they check the exit status directly.

### What the checker can and can't tell you

Be precise about what a clean `check` proves: the bytes of every file listed in the baseline are the same as when the baseline was saved, and no file was added or removed. It doesn't prove the files were safe when you saved the baseline. It doesn't see permission or owner changes, because only content is hashed; real FIM tools such as AIDE, which Ubuntu packages, can also check file attributes. It doesn't say who made a change or when; for that you need the system's own logs, as in [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5). And it only notices a change when it runs, so in practice it runs on a schedule, such as a systemd timer.

The biggest limit is trust in the baseline itself. Anyone who can write to `baseline.json` can run `update -y` after changing the files, or edit the JSON by hand, and the next check is clean. So keep the baseline where an attacker on the watched machine can't change it: on another machine, on read-only media, or protected by a key the watched machine doesn't hold. And treat an unexpected `update` as an event worth reviewing in itself.

### Check your understanding

7. A scheduled job runs `fimcheck check` every hour and emails the team on any nonzero exit status. Which three situations would produce an email, and how would the team tell them apart without opening the folder?
8. Why does `scan` keep a separate list of unreadable files instead of skipping them quietly?
9. An attacker with write access to both `site/` and `baseline.json` changes `index.html`. Describe two ways they could keep the next `check` clean, and one change that would stop both.

## Common mistakes

**Using a list or dictionary as a default value.** `def f(x, seen=[])` shares one list between every call that relies on the default, so data from one call shows up in the next. It looks fine in a single test because the first call is always correct. Default to `None` and create the list inside the function.

**Catching every exception to keep a tool running.** `except Exception: pass` turns "couldn't read the file" into "nothing found". A security tool that hides its own failures reports a clean result it never checked. Catch the specific exceptions you expect, and report what you couldn't do in both the log and the exit status.

**Installing pytest into the system Python, or not recording it.** `sudo pip install` fights with Ubuntu's own packages, and an unrecorded install can't be repeated. Install into the project's `.venv` with a pinned version and save `pip freeze` to a requirements file.

**Tests that share state.** A test that writes into the lesson folder, or depends on another test running first, passes or fails depending on order. Give each test what it needs through fixtures such as `tmp_path`, so every test starts clean.

**Trusting a baseline stored next to what it protects.** If the same account that can change the watched files can change the baseline, a clean check proves nothing. Store it somewhere that account can't write.

## Try it

This takes about 60 minutes and uses only what this lesson taught, plus VS Code in Part 5. Work in `~/m8lab/python-depth`, which holds the `fimcheck` package, the `tests` folder, `.venv`, `site` and `baseline.json` from the worked examples. If you opened a new terminal, start with `cd ~/m8lab/python-depth`. Each part says what it's for, what to do, what you should see and what to do if you don't. Answers are under "Check your answers".

**Part 1: Break the comparison on purpose.**

Purpose: see what a failing pytest run looks like and which tests catch a real bug.

Do: this block makes a backup of `findings.py`, flips `!=` to `==` in `compare`, runs the tests with `-q` and prints pytest's exit status, then puts the original back. Predict which tests fail before you run it. The backup uses `cp -p`, which keeps the file's original modification time. That matters: Python caches each compiled module in `__pycache__` and decides whether to recompile by comparing the source file's modification date with the cache's. The broken file is the same size as the original, so a backup with a fresh timestamp, made in the same second as the edit, could be restored without Python noticing, and the tests would keep running the broken code.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Back up findings.py, keeping its modification time (-p)
cp -p fimcheck/findings.py findings.bak
# Break compare(): report a change only when the hashes are EQUAL
sed -i 's/elif old\[path\] != new\[path\]:/elif old[path] == new[path]:/' fimcheck/findings.py
# Run the tests, showing only the summary lines, then the exit status
.venv/bin/python -m pytest -q 2>&1 | grep -E '^(FAILED|[0-9]+ (passed|failed))'; echo "exit status: ${PIPESTATUS[0]}"
# Put the original back and confirm the suite passes again
mv findings.bak fimcheck/findings.py && .venv/bin/python -m pytest -q | tail -n 1
```

Output:

```text
FAILED tests/test_fimcheck.py::test_compare_reports_each_kind[old2-new2-Changed]
FAILED tests/test_fimcheck.py::test_compare_same_folder_is_quiet - assert [<f...
FAILED tests/test_fimcheck.py::test_check_exit_codes - AssertionError: assert...
3 failed, 8 passed in 0.04s
exit status: 1
11 passed in 0.03s
```

Expected: three tests fail, each named on a `FAILED` line, pytest's exit status is 1, and after the restore the suite passes again. If the last line still shows failures, delete the cache with `rm -r fimcheck/__pycache__` and run `.venv/bin/python -m pytest -q` again; if that still fails, copy the `findings.py` block from the worked example again.

**Part 2: A change the checker can't see.**

Purpose: test the limit from "What the checker can and can't tell you".

Do: make `about.html` writable by everyone, which is a real security problem on a web server, then check. Then put the permission back.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Let every user write to about.html
chmod 666 site/about.html
# Check the folder
python3 -m fimcheck check site; echo "exit status: $?"
# Put the permission back
chmod 644 site/about.html
```

Output:

```text
WARNING fimcheck.scan: not following symlink home.html
0 change(s), 0 unreadable
exit status: 0
```

Expected: no findings and exit status 0, because the file's bytes didn't change. If you see a finding for another file, your `site` folder differs from the worked example; run `python3 -m fimcheck update site` and answer `y`, then repeat this part.

**Part 3: Test the symlink rule.**

Purpose: write a test of your own with fixtures, for a rule the suite doesn't cover yet: `scan` must skip symbolic links.

Do: this block adds a test that makes a link inside the `site` fixture and checks it isn't in the results, then runs only that test by name with `-k` and shows the exit status. Read the test before you run it.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Add a test: a symbolic link in the watched folder is not hashed
cat >> tests/test_fimcheck.py <<'PY'


def test_scan_skips_symlinks(site):
    (site / "home.html").symlink_to("index.html")
    hashes, unreadable = scan(site)
    assert "home.html" not in hashes
    assert sorted(hashes) == ["css/style.css", "index.html"]
PY
# Run only the new test
.venv/bin/python -m pytest -q -k symlinks | tail -n 1; echo "exit status: ${PIPESTATUS[0]}"
```

Output:

```text
1 passed, 11 deselected in 0.02s
exit status: 0
```

Expected: one test passed, the others deselected, exit status 0. Then change `"home.html" not in hashes` to `"home.html" in hashes`, run the same command, and confirm it fails with exit status 1 before you change it back. A test you've never seen fail might not test anything.

**Part 4: Fool the checker, then stop it.**

Purpose: see the baseline-trust limit for yourself and decide where the baseline belongs.

Do: play the attacker. Change `index.html`, accept the change without asking, and check. Then answer the questions below.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# The "attacker" changes the home page
printf '<h1>Northstar Research</h1>\n<script src="//203.0.113.45/x.js"></script>\n' > site/index.html
# Then accepts the change without a prompt
python3 -m fimcheck update -y site
# The next scheduled check
python3 -m fimcheck check site; echo "exit status: $?"
```

Output:

```text
WARNING fimcheck.scan: not following symlink home.html
changed  index.html  968d4deef395 -> 96d03fd6d126
1 change(s), 0 unreadable
baseline updated
WARNING fimcheck.scan: not following symlink home.html
0 change(s), 0 unreadable
exit status: 0
```

Expected: `update` reports one change and saves, and the next check is clean with exit status 0. Questions: (a) what single fact about where `baseline.json` is stored let this work? (b) Name two places to keep the baseline that this attacker couldn't change. (c) Even with the baseline safe, what record would still show that `update` was run?

**Part 5: Debug a failing test in VS Code.**

Purpose: in Part 1 you read a failure from the terminal. In a real project you usually work in an editor, and a debugger shows you *why* a test fails, not just *that* it fails. VS Code runs your pytest suite in its Test Explorer and steps through the code the way `pdb` did in [Writing reliable tools](08-06_reliable-tools.md) (Lesson 8.6), with the values on screen.

Do: install VS Code on Windows and its WSL extension first, as the PC & lab setup page "Visual Studio Code" describes. Then, in your WSL terminal, this block installs Microsoft's Python extension into VS Code's side of WSL, tells VS Code which Python and which test framework this folder uses, plants a new bug in `compare` (a backup first, as in Part 1), and opens the folder. The setting names come from VS Code's Python settings reference. The `&` in the new line makes `compare` loop over only the paths that are in *both* dictionaries, where the original `|` loops over paths in *either*.

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Install Microsoft's Python extension into the VS Code server in WSL
code --install-extension ms-python.python
# Make the folder where VS Code keeps this project's settings
mkdir -p .vscode
# Tell VS Code which Python and test framework this folder uses
cat > .vscode/settings.json <<'JSON'
{
  "python.defaultInterpreterPath": "${workspaceFolder}/.venv/bin/python",
  "python.testing.pytestEnabled": true,
  "python.testing.pytestArgs": ["tests"]
}
JSON
# Back up findings.py, keeping its modification time (-p)
cp -p fimcheck/findings.py findings.bak
# Plant the bug: loop over paths in both dictionaries (&) instead of either (|)
sed -i 's/sorted(set(old) | set(new))/sorted(set(old) \& set(new))/' fimcheck/findings.py
# Open the folder in VS Code
code .
```

Output:

```text
Installing extensions...
Installing extension 'ms-python.python'...
Extension 'ms-python.vscode-python-envs' v1.46.0 was successfully installed.
Extension 'ms-python.debugpy' v2026.6.0 was successfully installed.
Extension 'ms-python.python' v2026.14.0 was successfully installed.
Extension 'ms-python.vscode-pylance' v2026.4.1 was successfully installed.
```

The first time you run `code` in WSL, it first downloads VS Code's server into `~/.vscode-server` and prints its progress; your version numbers may be newer. Then, in the VS Code window that opens:

1. Check the bottom-left corner says `WSL: Ubuntu-24.04`: the editor runs on Windows, but the files, Python and the tests stay in WSL. If VS Code asks whether you trust the authors of the files in this folder, trust it, because you wrote every file here. If a "Restricted Mode" bar shows across the top instead, select **Manage**, then **Trust**. This is **Workspace Trust**: until you trust a folder, VS Code won't run its tasks, start the debugger or apply its settings. Restricted Mode is meant for safely reading code you don't trust yet, such as a project you just downloaded.
2. Select the beaker icon (Testing) on the left. Expand the tree and select **Run Tests**, the play button at the top of the Testing view. It finds 12 tests (11 if you skipped Part 3), and two cases of `test_compare_reports_each_kind` fail: `[old0-new0-Added]` and `[old1-new1-Removed]`.
3. Open `fimcheck/findings.py` from the Explorer (the top icon on the left). Click just left of the line number 38, `findings = []`, so a red dot appears: that's a breakpoint.
4. Back in Testing, point at the failing `[old0-new0-Added]` case and select **Debug Test**, the play button with a small bug on it. After a few seconds the editor stops on line 38. Under **Variables**, open **Locals**: `old = {}` and `new = {'a.html': '11'}`.
5. Select **Step Over** (F10) on the debug toolbar at the top, twice, and watch the yellow arrow. Before you do, predict where it should go for a file that is in `new` but not in `old`. Then select **Continue** (F5) to let the test finish.

Back in your WSL terminal, put the original file back:

**Linux**

```bash
# Move into the lesson folder
cd ~/m8lab/python-depth
# Put the original findings.py back and confirm the suite passes again
mv findings.bak fimcheck/findings.py && .venv/bin/python -m pytest -q | tail -n 1
```

Output:

```text
12 passed in 0.03s
```

Expected: after the second Step Over, the arrow is on line 46, `return findings`, with `findings = []`: the loop body never ran. After the restore, **Run Tests** in VS Code shows 12/12 passed. If the Testing view shows no tests, check the bottom-left corner says WSL, open `.vscode/settings.json` to check it matches the block, and select the refresh button at the top of the Testing view. If **Debug Test** never stops on line 38, look for the red dot and check that the folder is trusted. If the terminal says `code: command not found`, VS Code isn't on your Windows PATH: install it again with the PATH option kept, then open a new WSL terminal.

## Summary

- A default value is evaluated once, when `def` runs, so a mutable default is shared between calls and leaks data; default to `None` instead.
- Keyword-only parameters (after a bare `*`) make risky switches impossible to pass by position; `*args` and `**kwargs` collect extra positional and keyword arguments.
- Inheritance lets subclasses reuse a base class and override only what differs; `super()` extends the parent's method instead of replacing it.
- Your own exception family, `else`, `finally` and `raise ... from` make errors specific, keep cleanup reliable and keep the cause visible.
- A package is a folder with `__init__.py`; `__main__.py` makes it runnable with `python3 -m`; third-party tools such as pytest go into a virtual environment with pinned versions recorded by `pip freeze`.
- pytest uses plain `assert`, fixtures such as `tmp_path` and `capsys`, parametrized tests and `pytest.raises`; its exit status says passed, failed or something else. VS Code's Test Explorer runs the same tests, and its debugger stops at a breakpoint so you can watch the values.
- File integrity monitoring compares files against a saved baseline of hashes; it proves content is unchanged since the baseline and nothing more, and the baseline must live where the watched system can't change it.

### Key terms

- **Default argument value:** A value a function parameter takes when the caller leaves it out, evaluated once when the function is defined.
- **Keyword-only parameter:** A parameter after a bare `*` in a function definition, which can only be passed as `name=value`.
- **Inheritance:** A class taking the attributes and methods of a base class, so it only defines what differs.
- **Subclass:** A class defined from a base class, as in `class Changed(Finding)`.
- **Override:** To define a method in a subclass with the same name as one in its base class, so the subclass's version is used.
- **Exception chaining:** Recording that one exception was caused by another, with `raise ... from`, so the traceback shows both.
- **Python package:** A folder of Python modules, with an `__init__.py` file, imported under one dotted name.
- **pytest:** A third-party Python testing framework that runs plain functions named `test_*` and checks them with `assert`.
- **Test fixture:** In pytest, a function marked `@pytest.fixture` that prepares something a test needs and is passed in by naming it as a parameter.
- **Parametrized test:** One test function run several times with different values, each run reported as a separate test.
- **Subcommand:** A named action inside a command-line tool, such as `check` in `fimcheck check`, with its own arguments.
- **File integrity monitoring (FIM):** Recording a fingerprint of each important file in a known good state and later reporting what was added, removed or changed.
- **Integrity baseline:** The saved record of file fingerprints that a file integrity check compares against.
- **Workspace Trust:** VS Code's question about whether you trust the authors of a folder's files; until you do, it won't run the folder's tasks, debug or apply its settings.

## Check your answers

1. The default `set()` is created once, when `def` runs, so both jobs add to the same set and each sees the other's hosts. Second and later calls also skip hosts the other job already added. Fix it with `seen=None` and `if seen is None: seen = set()` inside the function.
2. Because passing it by position by mistake would do something irreversible. A bare `*` before it means `isolate("ws-07", False)` raises `TypeError` ("takes 1 positional argument but 2 were given") instead of isolating the machine; the caller must write `dry_run=False`.
3. Code in `else` runs only when the `try` block raised nothing, and its own errors aren't caught by the `except` clauses above it. Inside the `try`, a bug in the shape check that raised a `JSONDecodeError` or `FileNotFoundError` would be reported as a damaged or missing baseline, which would be a misleading message.
4. An `__init__.py` file (it can be empty). `python3 -m fimcheck` runs `fimcheck/__main__.py`.
5. pytest depends on other packages, and pip installed them too: `iniconfig`, `packaging`, `pluggy` and `Pygments`. `pip freeze` lists everything installed in the environment, which is what makes the file enough to rebuild it exactly.
6. Status 5, "no tests were collected", for example after a typo in a test file name or a `-k` expression that matches nothing. It isn't a failure of any test; it means nothing was tested, which a pipeline should treat as a problem of its own. (Statuses 2, 3 and 4 also aren't test failures: an interruption, an internal error and a usage error.)
7. Exit status 1: files were added, removed or changed. Exit status 2: the tool couldn't do its job, such as an unreadable file, a missing or damaged baseline, or a bad argument. The output tells them apart without opening the folder: findings lines and the summary for 1, and an `ERROR` line on standard error for 2. A third situation, a crash with a traceback, also ends nonzero; it should be rare, and it shows as a traceback rather than an `ERROR` line.
8. A file the tool couldn't read has no new fingerprint, so `compare` would report it as removed, which is false, and any real change to it would go unseen. Keeping it in a separate list lets the tool report exactly what it couldn't check and refuse to call the run clean (exit status 2).
9. They could run `python3 -m fimcheck update -y site` after their change, or rewrite the hash for `index.html` in `baseline.json` by hand (or recompute the whole baseline). Storing the baseline where the account that can change `site/` cannot write, such as another machine or read-only media, stops both; so does protecting it with a key that machine doesn't hold.

**Try it answers.**

1. Three tests fail: the parametrized `Changed` case (identical hashes now produce a finding, and the different hashes produce none), `test_compare_same_folder_is_quiet`, and `test_check_exit_codes` (the first `check` of an unchanged folder now returns 1). Exit status 1, "some tests failed". After `mv` the suite passes again.
2. `0 change(s), 0 unreadable` and exit status 0. The checker hashes content only, so a permission change that let any user rewrite the file is invisible to it. A real FIM tool would record the permission bits in the baseline too, which is a change you could make to `scan` and `compare` yourself.
3. `1 passed, 11 deselected` (with a timing) and exit status 0; with the assertion inverted, `1 failed` and exit status 1.
4. (a) `baseline.json` was writable by the same account that could change `site/`, and `update` can save without a person confirming. (b) On a separate machine that collects baselines and runs the comparison, or on read-only media, or signed with a key kept off the watched machine. (c) The shell history and any log of who ran commands on the machine, such as the authentication and audit logs from [Linux logging and auditing](../03_Linux_fundamentals/03-05_linux-logging.md) (Lesson 3.5); the tool itself printed "baseline updated", so a scheduled job that logs its output would show it too.
5. The arrow goes from line 39 straight to line 46, `return findings`, and `findings` is still `[]`. With `&`, the loop only visits paths that are in both dictionaries; `old` is empty, so there are none, and the `Added` branch can never run. The fix is the original `|`, which visits paths in either dictionary. The debugger showed the empty loop directly; the terminal only showed that the assertion failed.

## Sources and further reading

- Python Tutorial, [More Control Flow Tools](https://docs.python.org/3.12/tutorial/controlflow.html): default values evaluated once, the shared-list warning and the `None` fix; keyword arguments; `*args` as a tuple and `**kwargs` as a dictionary; keyword-only parameters after `*`; `while`, `break` and `continue`.
- Python Tutorial, [Errors and Exceptions](https://docs.python.org/3.12/tutorial/errors.html): `else` and why it is better than more code in `try`; `finally` runs either way and an unhandled exception is re-raised after it; `raise ... from` and `from None`; user-defined exceptions derive from `Exception` and end in "Error".
- Python Tutorial, [Classes](https://docs.python.org/3.12/tutorial/classes.html) (inheritance, attribute lookup in the base class, overriding, `isinstance`) and [Modules](https://docs.python.org/3.12/tutorial/modules.html) (`__name__`, `sys.path` order, import forms, packages and `__init__.py`, `import *` discouraged).
- Python Library Reference: [Built-in functions](https://docs.python.org/3.12/library/functions.html) (`input` and `EOFError`, `isinstance`, `super`); [__main__](https://docs.python.org/3.12/library/__main__.html) (`__main__.py` runs with `-m`, keep it short, `sys.exit(main())`); [argparse](https://docs.python.org/3.12/library/argparse.html) (`add_subparsers`, `add_parser`, `set_defaults(func=...)`, exit status 2); [Logging HOWTO](https://docs.python.org/3.12/howto/logging.html) (`getLogger(__name__)`, `basicConfig` before logging calls, standard error, format attributes); [hashlib](https://docs.python.org/3.12/library/hashlib.html) (`file_digest`, added in 3.11, binary mode); [pathlib](https://docs.python.org/3.12/library/pathlib.html) (`Path.walk` in 3.12 lists symlinks as files by default, `is_symlink`, `relative_to`, `as_posix`); [json](https://docs.python.org/3.12/library/json.html) (`indent`, `sort_keys`, `JSONDecodeError`); [venv](https://docs.python.org/3.12/library/venv.html).
- pytest documentation: [Get started](https://docs.pytest.org/en/stable/getting-started.html) (test discovery, plain `assert`, `pytest.raises`, `-q`, `tmp_path`, version 9.2.0), [How to use fixtures](https://docs.pytest.org/en/stable/how-to/fixtures.html), [How to parametrize](https://docs.pytest.org/en/stable/how-to/parametrize.html), [How to capture stdout/stderr](https://docs.pytest.org/en/stable/how-to/capture-stdout-stderr.html) (`capsys.readouterr()`), [How to invoke pytest](https://docs.pytest.org/en/stable/how-to/usage.html) (`python -m pytest` adds the current folder to `sys.path`; `-k`) and [Exit codes](https://docs.pytest.org/en/stable/reference/exit-codes.html).
- pip documentation, [pip freeze](https://pip.pypa.io/en/stable/cli/pip_freeze/): requirements format and installing from the file in another environment.
- Visual Studio Code documentation (read December 12, 2026): [Developing in WSL](https://code.visualstudio.com/docs/remote/wsl) (`code .` from a WSL terminal, the WSL extension, the components VS Code fetches into WSL the first time), [Python testing](https://code.visualstudio.com/docs/python/testing) (the beaker icon and Test Explorer, `python.testing.pytestEnabled`, running and debugging tests, breakpoints), [Python settings reference](https://code.visualstudio.com/docs/python/settings-reference) (`python.defaultInterpreterPath`, `python.testing.pytestArgs`) and [Python debugging](https://code.visualstudio.com/docs/python/debugging). Steps checked with VS Code 1.150.0 and Python extension 2026.14.0.
- Ubuntu 24.04 package description for `aide` (`apt-cache show aide`, version 0.18.6): a database of file checksums and attributes used to detect changed files.
- Further reading: the [Python Tutorial](https://docs.python.org/3.12/tutorial/) chapters above in full, and pytest's [How-to guides](https://docs.pytest.org/en/stable/how-to/index.html) on fixtures and markers.

---

Previous: [Documentation and reproducibility](08-08_documentation.md) (Lesson 8.8)

[Module 8 overview](00_Module_overview.md)

Next: [Charting security data with Matplotlib](08-10_data-charts.md) (Lesson 8.10)
