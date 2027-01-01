"""clean_outputs.py RAW-FOLDER OUT.zip : make the data files of Lesson 26.8 from the outputs of the course's own run.

The raw files are not in the repository. They come from the run of December 4, 2026 in the course's lab VM.
What this changes, and nothing else:
- both account SIDs (text and binary) become made-up ones
- the environment block in Procmon's first row, the processor details in it included, becomes a short note
- two long binary values in the Regshot report that nobody could read are cut, with a note in their place
- the ID in the name of an Edge start-up entry becomes zeros
Encodings and line ends stay as the Windows tools wrote them."""
import csv, hashlib, io, re, struct, sys, zipfile

SIDS = {}      # real numbers -> made-up ones; filled from the raw files, so the real ones stand nowhere here
DATE = (2026, 12, 4, 0, 0, 0)


def find_sids(regshot_text, *others):
    """The analysis account's SID comes first: it is the one that holds the sample's Run value."""
    sid = r'S-1-5-21-(\d+)-(\d+)-(\d+)'
    first = re.search(sid + r'-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\NorthstarTrainUpdater', regshot_text)
    found = [first.groups()] + [m for t in (regshot_text, *others) for m in re.findall(sid, t)]
    found = list(dict.fromkeys(found))
    made_up = [(1111111111, 2222222222, 3333333333), (1444444444, 1555555555, 1666666666)]
    if len(found) > len(made_up):
        raise SystemExit('more SIDs in the raw files than made-up ones: add one')
    SIDS.update((tuple(map(int, f)), m) for f, m in zip(found, made_up))


def sids(text):
    for old, new in SIDS.items():
        text = text.replace('-'.join(map(str, old)), '-'.join(map(str, new)))
    return text


def procmon(raw):
    rows = list(csv.reader(io.StringIO(sids(raw.decode('utf-8-sig')), newline='')))
    for r in rows:
        r[6] = re.sub(r'Environment: .*', 'Environment: (left out of the course file)', r[6], flags=re.S)
    out = io.StringIO(newline='')
    csv.writer(out, lineterminator='\r\n').writerows(rows)
    return b'\xef\xbb\xbf' + out.getvalue().encode('utf-8')


def regshot(raw):
    lines = raw.decode('utf-16-le').split('\r\n')
    # Regshot breaks long data into pieces: put each entry back into one line first
    entries = []
    for l in lines:
        if re.match(r'^ ?[0-9A-F]{1,2}( [0-9A-F]{2})* ?$|^ ?([0-9A-F]{1,2} )+[0-9A-F]{1,2} ?$', l) and entries:
            entries[-1].append(l)
        else:
            entries.append([l])
    out = []
    for e in entries:
        joined = ''.join(e)
        if re.search(r'\\Notifications\\Data\\|\\TIP\\AggregateResults\\data:', e[0]):
            out.append(e[0].split(':  ')[0] + ':  (%d characters of binary data left out of the course file)' % len(joined))
            continue
        hit = False
        for old, new in SIDS.items():
            a = ' '.join('%02X' % b for b in struct.pack('<3I', *old))
            b = ' '.join('%02X' % b for b in struct.pack('<3I', *new))
            if a in joined:
                joined, hit = joined.replace(a, b), True
        if hit:                      # same length, so the breaks go back where they were
            pos = 0
            for piece in e:
                out.append(joined[pos:pos + len(piece)]); pos += len(piece)
        else:
            out += e
    text = sids('\r\n'.join(out))
    text = re.sub(r'(MicrosoftEdgeAutoLaunch_)[0-9A-F]{32}', r'\g<1>' + '0' * 32, text)
    return text.encode('utf-16-le')


README = """Windows results for Lesson 26.8, Dynamic analysis on Windows (Northstar Mission Academy)

Text files only: no program, no sample, no Microsoft tool. They come from the course's own run of its
harmless training stand-in on December 4, 2026, in a lab VM with both network cables unplugged.
Unpack them into ~/m26lab/win/out and the lesson's Linux blocks run without the Windows VM.

procmon.csv            Process Monitor: the 768 events of updater-train-win.exe. The whole capture had 875,814
                       events, so the first line pmrows.py prints differs from the page.
~res-x64.txt           Regshot: all 72 registry changes (UTF-16, as Regshot wrote it).
autoruns-before.csv    autorunsc before the run, after it and after --remove (Windows-1252).
autoruns-after.csv
autoruns-removed.csv
fake-http.log          The fake web server's log.

Changed for the course: the two account numbers (SIDs) are made up, the environment block of the first
Procmon row and two long binary registry values are left out, and one ID is zeros. Nothing else.
Check the files with: sha256sum -c SHA256SUMS
"""


def main(raw, dest):
    rd = lambda n: open(raw + '/' + n, 'rb').read()
    find_sids(rd('res-x64.txt').decode('utf-16-le'), rd('procmon-sample.csv').decode('utf-8-sig'),
              *(rd('autoruns-%s.csv' % n).decode('cp1252') for n in ('before', 'after', 'removed')))
    files = {'procmon.csv': procmon(rd('procmon-sample.csv')), '~res-x64.txt': regshot(rd('res-x64.txt')),
             'fake-http.log': rd('fake-http.log')}
    for n in ('before', 'after', 'removed'):
        files['autoruns-%s.csv' % n] = sids(rd('autoruns-%s.csv' % n).decode('cp1252')).encode('cp1252')
    sums = ''.join('%s  %s\n' % (hashlib.sha256(files[n]).hexdigest(), n) for n in sorted(files))
    files['SHA256SUMS'], files['README.txt'] = sums.encode(), README.encode()
    with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as z:
        for n in sorted(files):
            i = zipfile.ZipInfo(n, DATE); i.compress_type = zipfile.ZIP_DEFLATED; i.external_attr = 0o644 << 16
            z.writestr(i, files[n])
    print(sums, end='')


if __name__ == '__main__':
    main(*sys.argv[1:3])
