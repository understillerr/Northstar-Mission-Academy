"""Minimal Markdown -> HTML renderer matching the course app's embedded HTML style.

Validated by re-rendering existing docs and comparing against their stored HTML.
Link rule: a relative .md link is resolved against the doc's folder and becomes
href="../<path>.html" data-doc="<path>.html". External links open in a new tab.
Kit rule (MF-177, January 1, 2027): a relative link to a file under Lab_Toolkit/ is resolved the same way and becomes
href="../Lab_Toolkit/<path>" download. The app's page has <base href="App/">, so the path starts from App/, online and
from the disk. In the Markdown the link stays relative to the page, which is what GitHub follows.
Image rule (Phase 4 P4, N5): a line holding only ![alt](<path>.svg|.png) becomes a figure. When render() is given
assets (path relative to the course root -> bytes) and the image is among them, the picture is embedded as a data:
URI, so the app and a release need no separate image files; otherwise src is the path as written.
"""
import base64
import html
import posixpath
import re


KIT_ROOT = 'Lab_Toolkit/'


def esc(s):
    return html.escape(s, quote=False)


def resolve(doc_dir, target):
    path = posixpath.normpath(posixpath.join(doc_dir, target))
    if path.endswith('.md'):
        path = path[:-3] + '.html'
    return path


def inline(text, doc_dir):
    out = []
    pos = 0
    # group 5: *italic* (added November 17, 2026: single-asterisk emphasis used to show its asterisks). The opening *
    # must not follow a word character and must be followed by a letter, digit, quote or bracket; the closing * must
    # not follow a space or be followed by a word character, so 2 * 3 * 4 and *.log stay as written.
    pattern = re.compile(r'`([^`]+)`|\[([^\]]+)\]\(([^)\s]+)\)|\*\*(.+?)\*\*'
                         r'|(?<![\w*\\])\*(?=[A-Za-z0-9"\'(])([^*\n]+?)(?<![\s\\])\*(?![\w*])')
    for m in pattern.finditer(text):
        out.append(esc(text[pos:m.start()]))
        if m.group(1) is not None:
            out.append('<code>' + esc(m.group(1)) + '</code>')
        elif m.group(2) is not None:
            label = inline(m.group(2), doc_dir)
            url = m.group(3)
            if re.match(r'https?://', url):
                out.append('<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>' % (esc(url), label))
            elif url.endswith('.md') or '.md#' in url:
                base, _, frag = url.partition('#')
                p = resolve(doc_dir, base)
                href = '../' + p + ('#' + frag if frag else '')
                out.append('<a href="%s" data-doc="%s">%s</a>' % (esc(href), esc(p), label))
            elif resolve(doc_dir, url).startswith(KIT_ROOT):
                out.append('<a href="%s" download>%s</a>' % (esc('../' + resolve(doc_dir, url)), label))
            else:
                out.append('<a href="%s">%s</a>' % (esc(url), label))
        elif m.group(4) is not None:
            out.append('<strong>' + inline(m.group(4), doc_dir) + '</strong>')
        else:
            out.append('<em>' + inline(m.group(5), doc_dir) + '</em>')
        pos = m.end()
    out.append(esc(text[pos:]))
    return ''.join(out)


LIST_RE = re.compile(r'^(\s*)(\d+\.|[-*+])\s+(.*)$')
IMAGE_RE = re.compile(r'^!\[([^\]]+)\]\(([^)\s]+\.(svg|png))\)\s*$')
IMAGE_MIME = {'svg': 'image/svg+xml', 'png': 'image/png'}


def figure(m, doc_dir, assets):
    alt, target, ext = m.group(1), m.group(2), m.group(3)
    src = target
    path = posixpath.normpath(posixpath.join(doc_dir, target))
    if assets is not None and path in assets:
        src = 'data:%s;base64,%s' % (IMAGE_MIME[ext], base64.b64encode(assets[path]).decode('ascii'))
    return ('<figure class="diagram"><img src="%s" alt="%s" style="max-width: 100%%; height: auto;" /></figure>'
            % (html.escape(src, quote=True), html.escape(alt, quote=True)))


def render(md, doc_path, assets=None):
    doc_dir = posixpath.dirname(doc_path)
    lines = md.replace('\r\n', '\n').split('\n')
    blocks = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.startswith('```'):
            lang = line[3:].strip() or 'text'
            j = i + 1
            body = []
            while j < len(lines) and not lines[j].startswith('```'):
                body.append(lines[j])
                j += 1
            blocks.append('<pre><code class="language-%s">%s\n</code></pre>' % (esc(lang), esc('\n'.join(body))))
            i = j + 1
            continue
        h = re.match(r'^(#{1,4})\s+(.*)$', line)
        if h:
            n = len(h.group(1))
            blocks.append('<h%d>%s</h%d>' % (n, inline(h.group(2).strip(), doc_dir), n))
            i += 1
            continue
        im = IMAGE_RE.match(line)
        if im:
            blocks.append(figure(im, doc_dir, assets))
            i += 1
            continue
        if re.match(r'^(-{3,}|\*{3,})\s*$', line):
            blocks.append('<hr />')
            i += 1
            continue
        if line.startswith('|'):
            rows = []
            while i < len(lines) and lines[i].startswith('|'):
                rows.append([c.strip() for c in lines[i].strip().strip('|').split('|')])
                i += 1
            header, align, body = rows[0], rows[1], rows[2:]

            def style(k):
                a = align[k] if k < len(align) else ''
                if a.startswith(':') and a.endswith(':'):
                    return ' style="text-align: center;"'
                if a.endswith(':'):
                    return ' style="text-align: right;"'
                if a.startswith(':'):
                    return ' style="text-align: left;"'
                return ''
            parts = ['<table>', '<thead>', '<tr>']
            parts += ['<th%s>%s</th>' % (style(k), inline(c, doc_dir)) for k, c in enumerate(header)]
            parts += ['</tr>', '</thead>', '<tbody>']
            for r in body:
                parts.append('<tr>')
                parts += ['<td%s>%s</td>' % (style(k), inline(c, doc_dir)) for k, c in enumerate(r)]
                parts.append('</tr>')
            parts += ['</tbody>', '</table>']
            blocks.append('\n'.join(parts))
            continue
        if line.startswith('>'):
            body = []
            while i < len(lines) and lines[i].startswith('>'):
                body.append(lines[i][1:].lstrip())
                i += 1
            blocks.append('<blockquote>\n%s\n</blockquote>' % render('\n'.join(body), doc_path, assets))
            continue
        lm = LIST_RE.match(line)
        if lm and not lm.group(1):
            ordered = lm.group(2)[0].isdigit()
            first = int(lm.group(2)[:-1]) if ordered else 1
            items = []
            loose = False
            while i < len(lines):
                cur = lines[i]
                m2 = LIST_RE.match(cur)
                if m2 and not m2.group(1) and (m2.group(2)[0].isdigit()) == ordered:
                    items.append([m2.group(3)])
                    i += 1
                    continue
                if not cur.strip():
                    j = i
                    while j < len(lines) and not lines[j].strip():
                        j += 1
                    nxt = lines[j] if j < len(lines) else ''
                    m3 = LIST_RE.match(nxt)
                    if m3 and not m3.group(1) and (m3.group(2)[0].isdigit()) == ordered:
                        loose = True
                        i = j
                        continue
                    if nxt.startswith('    ') and items:
                        loose = True
                        items[-1].append('')
                        i = j
                        continue
                    break
                if cur.startswith('    ') or cur.startswith('\t'):
                    items[-1].append(cur[4:] if cur.startswith('    ') else cur[1:])
                    i += 1
                    continue
                if items and not LIST_RE.match(cur):
                    items[-1][-1] += '\n' + cur.strip()
                    i += 1
                    continue
                break
            tag = 'ol' if ordered else 'ul'
            # a list that starts at 4 (questions 4 to 6, steps that continue after a code block) keeps its numbers
            parts = ['<ol start="%d">' % first if ordered and first != 1 else '<%s>' % tag]
            for it in items:
                if loose or len(it) > 1:
                    inner = render('\n'.join(it), doc_path, assets)
                    parts.append('<li>\n%s\n</li>' % inner)
                else:
                    parts.append('<li>%s</li>' % inline(it[0], doc_dir))
            parts.append('</%s>' % tag)
            blocks.append('\n'.join(parts))
            continue
        para = [line.strip()]
        i += 1
        while i < len(lines) and lines[i].strip() and not re.match(r'^(#{1,4}\s|```|\||>|-{3,}\s*$)', lines[i]) and not LIST_RE.match(lines[i]) and not IMAGE_RE.match(lines[i]):
            para.append(lines[i].strip())
            i += 1
        blocks.append('<p>%s</p>' % inline('\n'.join(para), doc_dir))
    return '\n'.join(blocks)


def title_of(md):
    for line in md.replace('\r\n', '\n').split('\n'):
        if line.startswith('# '):
            return line[2:].strip()
    return ''
