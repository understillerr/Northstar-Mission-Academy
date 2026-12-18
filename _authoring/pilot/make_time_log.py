"""Build the beginner pilot's Time_Log.xlsx from the lesson files.

Run from this folder:  python3 make_time_log.py
Reads the title and stated minutes of every lesson in Modules 0 to 3 from
_authoring/lessons, and each Mission's assignment from the course map, so the log follows the course if a lesson's estimate
changes. Needs openpyxl. Writes Time_Log.xlsx beside this script.
"""
import json
import os
import re
import sys

from openpyxl import Workbook
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.worksheet.datavalidation import DataValidation

HERE = os.path.dirname(os.path.abspath(__file__))
LESSONS = os.path.join(HERE, '..', 'lessons')
MODULES = ['00', '01', '02', '03']
MISSIONS = {}
CURRICULUM = os.path.join(HERE, '..', 'tools', 'curriculum', 'curriculum_v3.json')

COLS = [
    ('Item', 9), ('Title', 44), ('Stated min', 9), ('Date started', 12),
    ('Reading min', 10), ('Try it min', 9), ('Checks min', 9), ('Setup min', 9),
    ('Total min', 9), ('Actual / stated', 10), ('Sittings', 8), ('Finished?', 10),
    ('Optional online part done?', 13), ('Times stuck over 15 min', 11),
    ('Copied without understanding?', 14), ('Difficulty 1 to 5', 10), ('Notes', 60),
]


def front(path):
    text = open(path, encoding='utf-8').read()
    m = re.match(r'---\n(.*?)\n---\n', text, re.S)
    meta = {}
    for line in (m.group(1).splitlines() if m else []):
        if ':' in line and not line.startswith(' '):
            k, v = line.split(':', 1)
            meta[k.strip()] = v.strip().strip('"')
    return meta, text


def items():
    with open(CURRICULUM, encoding='utf-8') as f:
        for module in json.load(f)['modules']:
            MISSIONS[module['number']] = module['mission']['assignment']
    rows = []
    for mod in MODULES:
        folder = next(f for f in sorted(os.listdir(LESSONS)) if f.startswith(mod + '-'))
        n = str(int(mod))
        path = os.path.join(LESSONS, folder)
        for name in sorted(os.listdir(path)):
            if re.match(r'\d\d-\d\d-.*\.md$', name):
                meta, text = front(os.path.join(path, name))
                num = '%s.%d' % (n, int(name[3:5]))
                optional = bool(re.search(r'^\*\*Part \d+: .*\(optional, online\)', text, re.M))
                rows.append(('lesson', num, meta['title'], int(meta['minutes']), optional))
        title = MISSIONS[n].rstrip('.')
        rows.append(('mission', 'Mission ' + n, title, None, False))
        rows.append(('test', 'Test ' + n, 'Module %s test (in the app)' % n, None, False))
    return rows


def main():
    wb = Workbook()
    ws = wb.active
    ws.title = 'Time log'
    bold = Font(bold=True)
    head_fill = PatternFill('solid', fgColor='DDE6F0')
    mod_fill = PatternFill('solid', fgColor='F2F2F2')
    ws['A1'] = 'Tester code:'
    ws['A1'].font = bold
    ws['C1'] = 'Computer (Windows 10, Windows 11, Mac, Linux):'
    ws['C1'].font = bold
    ws['A2'] = ('Fill in one row when you finish each lesson. Minutes only, breaks left out. '
                'Total and Actual / stated fill in by themselves. Grey columns: leave them.')
    for i, (name, width) in enumerate(COLS, 1):
        c = ws.cell(row=4, column=i, value=name)
        c.font = bold
        c.fill = head_fill
        c.alignment = Alignment(wrap_text=True, vertical='top')
        ws.column_dimensions[c.column_letter].width = width
    ws.row_dimensions[4].height = 45
    ws.freeze_panes = 'C5'

    finished = DataValidation(type='list', formula1='"Yes,Partly,Skipped"', allow_blank=True)
    yesno = DataValidation(type='list', formula1='"Yes,No"', allow_blank=True)
    optional = DataValidation(type='list', formula1='"Yes,No"', allow_blank=True)
    level = DataValidation(type='whole', operator='between', formula1='1', formula2='5', allow_blank=True)
    minutes = DataValidation(type='decimal', operator='between', formula1='0', formula2='3000', allow_blank=True)
    for dv in (finished, yesno, optional, level, minutes):
        ws.add_data_validation(dv)

    grey = PatternFill('solid', fgColor='EDEDED')
    r = 5
    for kind, num, title, stated, has_optional in items():
        ws.cell(row=r, column=1, value=num)
        ws.cell(row=r, column=2, value=title).alignment = Alignment(wrap_text=True, vertical='top')
        if stated is not None:
            ws.cell(row=r, column=3, value=stated)
        ws.cell(row=r, column=9, value='=IF(COUNT(E%d:H%d)=0,"",SUM(E%d:H%d))' % (r, r, r, r))
        ws.cell(row=r, column=10, value='=IF(OR(I%d="",C%d=""),"",ROUND(I%d/C%d,2))' % (r, r, r, r))
        for col in (1, 2, 3, 9, 10):
            ws.cell(row=r, column=col).fill = grey
        minutes.add('E%d:H%d' % (r, r))
        finished.add('L%d' % r)
        yesno.add('O%d' % r)
        level.add('P%d' % r)
        if has_optional:
            optional.add('M%d' % r)
        else:
            ws.cell(row=r, column=13, value='none').fill = grey
        if kind != 'lesson':
            for col in range(1, 18):
                if ws.cell(row=r, column=col).fill != grey:
                    ws.cell(row=r, column=col).fill = mod_fill
            ws.cell(row=r, column=1).font = bold
        r += 1
    last = r - 1
    ws.conditional_formatting.add(
        'J5:J%d' % last, CellIsRule(operator='greaterThan', formula=['1.5'],
                                    fill=PatternFill('solid', fgColor='FCE4D6')))

    sm = wb.create_sheet('Summary')
    sm['A1'] = 'Totals by module (fills in by itself)'
    sm['A1'].font = bold
    for i, h in enumerate(['Module', 'Stated min (lessons you timed)', 'Your lesson min',
                           'Actual / stated', 'Mission min', 'Lessons finished',
                           'Stated min (whole module)'], 1):
        c = sm.cell(row=3, column=i, value=h)
        c.font = bold
        c.fill = head_fill
        sm.column_dimensions[c.column_letter].width = 18
        c.alignment = Alignment(wrap_text=True, vertical='top')
    for i, mod in enumerate(MODULES):
        n = str(int(mod))
        row = 4 + i
        pat = '"%s.*"' % n
        sm.cell(row=row, column=1, value='Module ' + n)
        sm.cell(row=row, column=2,
                value="=SUMPRODUCT((LEFT('Time log'!A5:A%d,2)=\"%s.\")*ISNUMBER('Time log'!I5:I%d)*'Time log'!C5:C%d)"
                % (last, n, last, last))
        sm.cell(row=row, column=7,
                value="=SUMIF('Time log'!A5:A%d,%s,'Time log'!C5:C%d)" % (last, pat, last))
        sm.cell(row=row, column=3,
                value="=SUMIF('Time log'!A5:A%d,%s,'Time log'!I5:I%d)" % (last, pat, last))
        sm.cell(row=row, column=4, value='=IF(C%d=0,"",ROUND(C%d/B%d,2))' % (row, row, row))
        sm.cell(row=row, column=5,
                value="=SUMIF('Time log'!A5:A%d,\"Mission %s\",'Time log'!I5:I%d)" % (last, n, last))
        sm.cell(row=row, column=6,
                value="=COUNTIFS('Time log'!A5:A%d,%s,'Time log'!L5:L%d,\"Yes\")" % (last, pat, last))
    tot = 4 + len(MODULES)
    sm.cell(row=tot, column=1, value='All').font = bold
    for col in 'BCEFG':
        sm['%s%d' % (col, tot)] = '=SUM(%s4:%s%d)' % (col, col, tot - 1)
    sm['D%d' % tot] = '=IF(C%d=0,"",ROUND(C%d/B%d,2))' % (tot, tot, tot)

    out = os.path.join(HERE, 'Time_Log.xlsx')
    wb.save(out)
    print('wrote %s (%d rows)' % (out, last - 4))


if __name__ == '__main__':
    sys.exit(main())
