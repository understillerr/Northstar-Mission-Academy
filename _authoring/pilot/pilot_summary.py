"""Turn returned pilot time logs into one findings table.

    python3 pilot_summary.py FOLDER [> findings.md]

FOLDER holds the testers' returned Time_Log*.xlsx files. Keep it OUTSIDE the
course folder: returned files are private and never go in the repository.
Totals are recomputed from the four minute columns, so a log saved by any
spreadsheet program works. Prints Markdown: one row per lesson, Mission and
module test, then every note, by item. Needs openpyxl.
"""
import glob
import os
import statistics
import sys

from openpyxl import load_workbook

FIRST_ROW = 5


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def read(path):
    ws = load_workbook(path, data_only=True)['Time log']
    code = str(ws['B1'].value or os.path.basename(path)).strip()
    rows = []
    for r in ws.iter_rows(min_row=FIRST_ROW, max_col=17, values_only=True):
        if not r[0]:
            continue
        parts = [num(x) for x in r[4:8]]
        total = sum(x for x in parts if x is not None) if any(x is not None for x in parts) else None
        rows.append({'item': str(r[0]), 'title': r[1], 'stated': num(r[2]), 'total': total,
                     'setup': parts[3], 'finished': r[11], 'optional': r[12],
                     'stuck': num(r[13]), 'copied': r[14], 'difficulty': num(r[15]),
                     'notes': r[16]})
    return code, rows


def med(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def fmt(v, digits=0):
    if v is None:
        return ''
    return ('%.' + str(digits) + 'f') % v


def main(folder):
    logs = [read(p) for p in sorted(glob.glob(os.path.join(folder, '*.xlsx')))]
    if not logs:
        sys.exit('no .xlsx files in %s' % folder)
    order = [row['item'] for row in logs[0][1]]
    by_item = {i: [] for i in order}
    for code, rows in logs:
        for row in rows:
            by_item.setdefault(row['item'], []).append((code, row))
    print('# Pilot findings: %d tester log(s): %s\n' % (len(logs), ', '.join(c for c, _ in logs)))
    print('| Item | Stated | Median actual | Actual / stated | Timed by | Finished | '
          'Stuck >15 min | Copied blind | Median difficulty | Median setup |')
    print('|---|---|---|---|---|---|---|---|---|---|')
    stated_sum = actual_sum = 0.0
    for item in by_item:
        entries = by_item[item]
        stated = entries[0][1]['stated']
        totals = [r['total'] for _, r in entries if r['total'] is not None]
        m = med(totals)
        ratio = (m / stated) if (m is not None and stated) else None
        if ratio is not None:
            stated_sum += stated
            actual_sum += m
        finished = sum(1 for _, r in entries if r['finished'] == 'Yes')
        stuck = sum(int(r['stuck'] or 0) for _, r in entries)
        copied = sum(1 for _, r in entries if r['copied'] == 'Yes')
        print('| %s | %s | %s | %s | %d | %d | %d | %d | %s | %s |' % (
            item, fmt(stated), fmt(m), fmt(ratio, 2), len(totals), finished, stuck, copied,
            fmt(med([r['difficulty'] for _, r in entries]), 1),
            fmt(med([r['setup'] for _, r in entries]))))
    if stated_sum:
        print('\nTimed lessons: median actual %.0f min against %.0f min stated (%.2f times).'
              % (actual_sum, stated_sum, actual_sum / stated_sum))
    print('\n## Notes\n')
    for item in by_item:
        for code, r in by_item[item]:
            if r['notes']:
                print('- **%s** (%s): %s' % (item, code, str(r['notes']).replace('\n', ' ')))


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
