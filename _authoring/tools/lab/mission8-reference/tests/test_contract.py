"""test_contract.py: the contract for logtriage.py (Mission 8). Supplied with the Mission.
Save it as tests/test_contract.py and run, from the repository folder:
    python3 -m unittest -v tests.test_contract      (or: python3 -m unittest discover -s tests)
Every test fails until logtriage.py exists, and they pass one by one as you build it.
It runs your tool as a separate process, the way daily-review.sh will, so it tests the
interface (output, standard error, exit status), not how you wrote the inside."""
import json, os, subprocess, sys, unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(TESTS)
SAMPLE = os.path.join(TESTS, "sample-auth.log")


def run(*args):
    if not os.path.exists(os.path.join(REPO, "logtriage.py")):
        raise AssertionError("there is no logtriage.py in the repository folder yet")
    return subprocess.run([sys.executable, os.path.join(REPO, "logtriage.py"), *args],
                          capture_output=True, text=True, timeout=30, cwd=REPO)


def report(*args):
    r = run(SAMPLE, *args)
    try:
        return r, json.loads(r.stdout)
    except ValueError:
        raise AssertionError("standard output is not one JSON document:\n%s\n%s" % (r.stdout[:300], r.stderr[:300]))


class Contract(unittest.TestCase):
    def test_01_output_is_one_json_object_with_three_keys(self):
        r, rep = report()
        self.assertEqual(sorted(rep), ["malformed_lines", "sources", "threshold"])
        self.assertEqual(rep["threshold"], 5)

    def test_02_each_source_has_the_seven_fields(self):
        r, rep = report()
        for s in rep["sources"]:
            self.assertEqual(sorted(s), ["accepted_after_failure", "failures", "first_seen", "flagged",
                                         "last_seen", "source", "users"])

    def test_03_sources_and_counts_on_the_sample(self):
        r, rep = report()
        self.assertEqual([(s["source"], s["failures"]) for s in rep["sources"]],
                         [("203.0.113.45", 3), ("10.20.30.70", 1), ("198.51.100.77", 1), ("2001:db8:5::9", 1)])

    def test_04_users_are_sorted_and_timestamps_are_copied(self):
        r, rep = report()
        top = rep["sources"][0]
        self.assertEqual(top["users"], ["admin", "root"])
        self.assertEqual((top["first_seen"], top["last_seen"]), ("Oct 28 02:31:05", "Oct 28 02:31:14"))

    def test_05_one_malformed_line_reported_on_stderr_not_stdout(self):
        r, rep = report()
        self.assertEqual(rep["malformed_lines"], 1)
        self.assertIn("malformed", r.stderr)

    def test_06_accepted_after_failure(self):
        r, rep = report()
        flags = {s["source"]: s["accepted_after_failure"] for s in rep["sources"]}
        self.assertEqual(flags, {"203.0.113.45": False, "10.20.30.70": True, "198.51.100.77": False, "2001:db8:5::9": False})

    def test_07_exit_0_when_nothing_is_flagged(self):
        r, rep = report()
        self.assertEqual(r.returncode, 0)
        self.assertFalse(any(s["flagged"] for s in rep["sources"]))

    def test_08_exit_1_and_a_flag_with_a_lower_threshold(self):
        r, rep = report("--threshold", "3")
        self.assertEqual(r.returncode, 1)
        self.assertEqual([s["source"] for s in rep["sources"] if s["flagged"]], ["203.0.113.45"])
        self.assertEqual(rep["threshold"], 3)

    def test_09_exit_2_for_a_missing_file_and_no_traceback(self):
        r = run(os.path.join(TESTS, "no-such-file.log"))
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, "")
        self.assertNotIn("Traceback", r.stderr)

    def test_10_exit_2_for_a_threshold_under_1(self):
        self.assertEqual(run(SAMPLE, "--threshold", "0").returncode, 2)

    def test_11_two_runs_give_the_same_bytes(self):
        self.assertEqual(run(SAMPLE).stdout, run(SAMPLE).stdout)


if __name__ == "__main__":
    unittest.main()
