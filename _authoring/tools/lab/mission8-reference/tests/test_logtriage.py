import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout, redirect_stderr

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
import logtriage  # noqa: E402

SAMPLE = os.path.join(os.path.dirname(__file__), 'sample-auth.log')


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = logtriage.main(list(args))
    return code, out.getvalue(), err.getvalue()


class ParseTests(unittest.TestCase):
    def setUp(self):
        with open(SAMPLE, encoding='utf-8') as f:
            self.sources, self.malformed = logtriage.parse(f)

    def test_counts_valid_and_invalid_users(self):
        self.assertEqual(self.sources['203.0.113.45']['failures'], 3)
        self.assertEqual(self.sources['203.0.113.45']['users'], {'admin', 'root'})

    def test_pam_lines_are_not_double_counted(self):
        self.assertEqual(sum(s['failures'] for s in self.sources.values()), 6)

    def test_user_name_containing_from_does_not_move_the_source(self):
        # Regression: the first parser took the first "from" and blamed 10.20.30.70.
        self.assertIn('198.51.100.77', self.sources)
        self.assertEqual(self.sources['10.20.30.70']['failures'], 1)

    def test_ipv6_source(self):
        self.assertEqual(self.sources['2001:db8:5::9']['failures'], 1)

    def test_accepted_after_failure(self):
        self.assertTrue(self.sources['10.20.30.70']['accepted_after_failure'])
        self.assertFalse(self.sources['203.0.113.45']['accepted_after_failure'])

    def test_truncated_line_is_counted_as_malformed(self):
        self.assertEqual(self.malformed, 1)


class CliTests(unittest.TestCase):
    def test_exit_1_when_a_source_is_flagged(self):
        code, out, _ = run(SAMPLE, '--threshold', '3')
        self.assertEqual(code, 1)
        rows = json.loads(out)['sources']
        self.assertEqual([r['source'] for r in rows if r['flagged']], ['203.0.113.45'])

    def test_exit_0_when_nothing_is_flagged(self):
        self.assertEqual(run(SAMPLE)[0], 0)

    def test_output_is_sorted_and_repeatable(self):
        first, second = run(SAMPLE)[1], run(SAMPLE)[1]
        self.assertEqual(first, second)
        rows = json.loads(first)['sources']
        self.assertEqual(rows[0]['source'], '203.0.113.45')

    def test_missing_file_exits_2(self):
        code, _, err = run('no-such-file.log')
        self.assertEqual(code, 2)
        self.assertIn('cannot read', err)

    def test_csv_output(self):
        code, out, _ = run(SAMPLE, '--format', 'csv')
        self.assertEqual(out.splitlines()[0], 'source,failures,users,first_seen,last_seen,flagged,accepted_after_failure')


if __name__ == '__main__':
    unittest.main()
