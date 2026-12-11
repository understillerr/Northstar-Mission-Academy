/* Northstar Mission Academy: app shell (Phase 3).
   Reads ACADEMY (academy-data.js: docs), COURSE_V3 (course-v3.js: parts > modules > lessons, glossary, lab tools)
   and, when the launcher wrote it, NORTHSTAR_PC_CHECK (Local/pc-readiness.js).
   Everything above boot() is pure: it takes data and returns HTML strings, so test_app.py can run it in node.
   boot() is the only part that touches the page. */
(function (global) {
  'use strict';

  const PROGRESS_KEY = 'northstar-progress-v4';
  const MAX_PROGRESS_BYTES = 8000000; // export / import / course-folder file cap (2000000 until November 17, 2026; raised for fill-in tables and hand-ins)
  const MAX_NOTE = 3000;              // characters per lesson note (worst case for 191 lessons stays under the cap)
  const MAX_TABLE_TEXT = 6000;        // characters of filled-in table cells per lesson or Mission page (all its tables)
  const MAX_TABLE_ROWS = 60;          // rows per filled-in table
  const MAX_TABLE_COLS = 12;          // columns per filled-in table
  const MAX_HANDIN_TEXT = 24000;      // characters of written hand-in per Mission (all its boxes)
  const WORK_PAGE = 'My_tables_and_notes.html'; // written into each module's hand-in folder by Save to course folder
  const MAX_ATTEMPTS = 50;            // Mission attempts kept per module (latest)
  const ATTEMPT_STATUS = ['started', 'handed-in'];
  const SEARCH_ROOTS = ['Lessons/', 'Capstones/'];
  const LIBRARY_GROUPS = [
    ['Lab toolkit', 'Lab_Toolkit/'],
    ['Reference library', 'Reference_Library/']
  ];
  const LEGACY_MARK = String.fromCharCode(0x2014); // legacy capstone briefs still carry em dashes; ported ones do not
  const NAV = [
    ['home', 'Roadmap'], ['portfolio', 'Portfolio'], ['library', 'Library'], ['glossary', 'Glossary'],
    ['flashcards', 'Flashcards'], ['progress', 'Progress & backup'], ['lab', 'PC & lab setup'],
    ['tracks', 'Role tracks'], ['secplus', 'Security+ map']   // Phase 5
  ];

  // ------------------------------------------------------------------ basics
  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function stripTags(html) { return String(html).replace(/<[^>]*>/g, ''); }
  function inlineMd(s) { // definitions carry `code` and **bold** only
    return esc(s).replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  }
  function plain(s) { return String(s).replace(/`/g, '').replace(/\*\*/g, ''); }
  function link(route, label, cls) {
    return '<a href="#' + esc(route) + '"' + (cls ? ' class="' + cls + '"' : '') + '>' + label + '</a>';
  }
  function docRoute(key) { return 'doc/' + encodeURIComponent(key); }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : (many || one + 's')); }

  // ------------------------------------------------------------------ course index
  function buildIndex(C, A) {
    const modules = [], lessons = [], byModule = {}, bySlug = {}, docRoutes = {};
    for (const part of C.parts) {
      for (const m of part.modules) {
        const mod = Object.assign({}, m, { part: part.title, partLevel: part.level });
        // Owner, December 11, 2026: Module 0 shows as "Start here" in the app; its number (Lesson 0.1, Mission 0, routes) is unchanged
        if (m.number === '0') mod.label = 'Start here';
        modules.push(mod);
        byModule[m.number] = mod;
        docRoutes[m.overview] = 'module/' + m.number;
        if (m.mission.doc) docRoutes[m.mission.doc] = 'mission/' + m.number;
        m.lessons.forEach(function (l, i) {
          const les = Object.assign({}, l, { module: mod, index: i, global: lessons.length });
          lessons.push(les);
          bySlug[l.slug] = les;
          if (l.doc) docRoutes[l.doc] = 'lesson/' + l.slug;
        });
      }
    }
    const terms = {};
    for (const row of C.glossary || []) (terms[row[2]] = terms[row[2]] || []).push([row[0], row[1]]);
    // Phase 5 step 3: cumulative checkpoints, each shown after the module it follows (C.checkpoints may be absent in old data)
    const byCheckpoint = {}, checkpointAfter = {};
    for (const c of C.checkpoints || []) { byCheckpoint[c.number] = c; checkpointAfter[c.after] = c; }
    return { C: C, A: A, modules: modules, lessons: lessons, byModule: byModule, bySlug: bySlug, docRoutes: docRoutes, terms: terms,
      byCheckpoint: byCheckpoint, checkpointAfter: checkpointAfter };
  }

  function resolveDoc(A, key) {
    if (A.docs[key]) return key;
    const alias = A.documentAliases && A.documentAliases[key];
    return alias && A.docs[alias] ? alias : null;
  }

  function parseRoute(idx, hash) {
    const h = String(hash || '').replace(/^#/, '');
    const parts = h.split('/');
    const kind = parts[0] || 'home';
    const rest = decodeURIComponent(parts.slice(1).join('/'));
    if (kind === 'home') return { view: 'home' };
    if (kind === 'module' && idx.byModule[rest]) return { view: 'module', arg: rest };
    if (kind === 'mission' && idx.byModule[rest] && idx.byModule[rest].mission.doc) return { view: 'mission', arg: rest };
    if (kind === 'lesson' && idx.bySlug[rest] && idx.bySlug[rest].doc) return { view: 'lesson', arg: rest };
    if (kind === 'checkpoint' && own(idx.byCheckpoint || {}, rest)) return { view: 'checkpoint', arg: rest };
    if (kind === 'doc') {
      const key = resolveDoc(idx.A, rest);
      if (!key) return { view: 'notfound', arg: h };
      const r = idx.docRoutes[key];
      return r ? parseRoute(idx, r) : { view: 'doc', arg: key };
    }
    if (kind === 'search') return { view: 'search', arg: rest };
    if (['portfolio', 'library', 'glossary', 'flashcards', 'progress', 'lab', 'secplus'].indexOf(kind) >= 0) return { view: kind, arg: rest };
    if (kind === 'tracks' && (!rest || (idx.C.tracks || []).some(function (t) { return t.id === rest; }))) return { view: 'tracks', arg: rest };
    return { view: 'notfound', arg: h };
  }
  function routeOfDoc(idx, key) {
    const k = resolveDoc(idx.A, key);
    return k ? (idx.docRoutes[k] || docRoute(k)) : null;
  }

  // ------------------------------------------------------------------ progress (S3 shape)
  // {version:4, lessons:{slug:{read, quiz:{best,last,attempts}, notes}}, modules:{n:{test:{best,last,attempts},
  //  mission:{attempts:[{seed, started, status}]}}}}. Keyed by lesson slug and module number.
  // Phase 5 step 3: checkpoints:{"<checkpoint number>":{best,last,attempts}} only when a checkpoint has a score
  // (practice only: kept apart from module tests and counted toward nothing).
  function emptyProgress() { return { version: 4, lessons: {}, modules: {} }; }
  function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function isObj(v) { return !!v && typeof v === 'object' && !Array.isArray(v); }
  function intIn(v, lo, hi) { return typeof v === 'number' && Math.floor(v) === v && v >= lo && v <= hi; }
  const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
  function cleanScore(v) {
    if (!isObj(v) || !intIn(v.best, 0, 100) || !intIn(v.last, 0, 100) || !intIn(v.attempts, 1, 100000) || v.last > v.best) return null;
    return { best: v.best, last: v.last, attempts: v.attempts };
  }
  function cleanAttempt(v) {
    if (!isObj(v) || !(v.seed === null || intIn(v.seed, 0, 2147483647)) || typeof v.started !== 'string' || !ISO_RE.test(v.started) ||
      isNaN(Date.parse(v.started)) || ATTEMPT_STATUS.indexOf(v.status) < 0) return null;
    return { seed: v.seed, started: v.started, status: v.status };
  }
  function sortAttempts(list) {
    return list.sort(function (x, y) { return x.started < y.started ? -1 : x.started > y.started ? 1 : String(x.seed) < String(y.seed) ? -1 : String(x.seed) > String(y.seed) ? 1 : 0; }).slice(-MAX_ATTEMPTS);
  }
  function cleanLesson(v) {
    if (!isObj(v)) return null;
    const out = {};
    if (v.read === true) out.read = true;
    const q = cleanScore(v.quiz); if (q) out.quiz = q;
    if (typeof v.notes === 'string' && v.notes.trim() && v.notes.length <= MAX_NOTE) out.notes = v.notes;
    const tb = cleanTables(v.tables); if (tb) out.tables = tb;
    return Object.keys(out).length ? out : null;
  }
  function cleanModule(v) {
    if (!isObj(v)) return null;
    const out = {};
    const t = cleanScore(v.test); if (t) out.test = t;
    if (isObj(v.mission) && Array.isArray(v.mission.attempts)) {
      const at = sortAttempts(v.mission.attempts.map(cleanAttempt).filter(Boolean));
      if (at.length) out.mission = { attempts: at };
    }
    const tb = cleanTables(v.tables); if (tb) out.tables = tb;
    const hi = cleanHandin(v.handin); if (hi) out.handin = hi;
    return Object.keys(out).length ? out : null;
  }
  // Other versions give an empty record; unknown slugs or module numbers, wrong types and out-of-range values are dropped.
  function cleanProgress(raw, idx) {
    const out = emptyProgress();
    if (!isObj(raw) || raw.version !== 4 || !isObj(raw.lessons)) return out;
    for (const slug of Object.keys(raw.lessons)) {
      if (!own(idx.bySlug, slug)) continue;
      const v = cleanLesson(raw.lessons[slug]); if (v) out.lessons[slug] = v;
    }
    if (isObj(raw.modules)) for (const n of Object.keys(raw.modules)) {
      if (!own(idx.byModule, n)) continue;
      const v = cleanModule(raw.modules[n]); if (v) out.modules[n] = v;
    }
    if (isObj(raw.checkpoints)) {
      const cps = {};
      for (const k of Object.keys(raw.checkpoints).sort()) { if (!own(idx.byCheckpoint || {}, k)) continue; const v = cleanScore(raw.checkpoints[k]); if (v) cps[k] = v; }
      if (Object.keys(cps).length) out.checkpoints = cps;
    }
    return out;
  }
  function mergeScore(a, b) {
    if (!a || !b) return (a || b) ? Object.assign({}, a || b) : null;
    const pick = b.attempts > a.attempts ? b : a;
    return { best: Math.max(a.best, b.best), last: pick.last, attempts: Math.max(a.attempts, b.attempts) };
  }
  function mergeNotes(a, b) { // keeps both texts; if together they pass the cap, the first (this browser's) wins
    if (!a || a === b) return b || a || '';
    if (!b || a.indexOf(b) >= 0) return a;
    if (b.indexOf(a) >= 0) return b;
    const both = a + '\n\n' + b;
    return both.length <= MAX_NOTE ? both : a;
  }
  function mergeLesson(a, b) {
    a = a || {}; b = b || {};
    const out = {};
    if (a.read || b.read) out.read = true;
    const q = mergeScore(a.quiz, b.quiz); if (q) out.quiz = q;
    const n = mergeNotes(a.notes, b.notes); if (n) out.notes = n;
    const tb = mergeTables(a.tables, b.tables); if (tb) out.tables = tb;
    return out;
  }
  function mergeModule(a, b) {
    const out = {}, seen = {}, list = [];
    const t = mergeScore((a || {}).test, (b || {}).test); if (t) out.test = t;
    const tb = mergeTables((a || {}).tables, (b || {}).tables); if (tb) out.tables = tb;
    const hi = mergeHandin((a || {}).handin, (b || {}).handin); if (hi) out.handin = hi;
    [a, b].forEach(function (m) {
      ((m && m.mission && m.mission.attempts) || []).forEach(function (x) {
        const k = x.started + '|' + x.seed;
        if (!seen[k]) { seen[k] = Object.assign({}, x); list.push(seen[k]); } else if (x.status === 'handed-in') seen[k].status = 'handed-in';
      });
    });
    if (list.length) out.mission = { attempts: sortAttempts(list) };
    return out;
  }
  function mergeProgress(a, b) {
    const out = emptyProgress(), la = a.lessons || {}, lb = b.lessons || {}, ma = a.modules || {}, mb = b.modules || {};
    Object.keys(la).concat(Object.keys(lb)).sort().forEach(function (s) { if (!own(out.lessons, s)) out.lessons[s] = mergeLesson(la[s], lb[s]); });
    Object.keys(ma).concat(Object.keys(mb)).sort().forEach(function (n) { if (!own(out.modules, n)) out.modules[n] = mergeModule(ma[n], mb[n]); });
    const ca = a.checkpoints || {}, cb = b.checkpoints || {}, cps = {};
    Object.keys(ca).concat(Object.keys(cb)).sort().forEach(function (k) { if (!own(cps, k)) cps[k] = mergeScore(ca[k], cb[k]); });
    if (Object.keys(cps).length) out.checkpoints = cps;
    return out;
  }
  function copyProgress(p) {
    const out = { version: 4, lessons: Object.assign({}, p.lessons), modules: Object.assign({}, p.modules || {}) };
    if (p.checkpoints && Object.keys(p.checkpoints).length) out.checkpoints = Object.assign({}, p.checkpoints);
    return out;
  }
  function putLesson(out, slug, cur) { if (Object.keys(cur).length) out.lessons[slug] = cur; else delete out.lessons[slug]; return out; }
  function isRead(progress, slug) { return !!(progress.lessons[slug] && progress.lessons[slug].read); }
  function setRead(progress, slug, read) {
    const out = copyProgress(progress), cur = Object.assign({}, out.lessons[slug] || {});
    if (read) cur.read = true; else delete cur.read;
    return putLesson(out, slug, cur);
  }
  function notesOf(progress, slug) { const l = progress.lessons[slug]; return (l && l.notes) || ''; }
  function setNotes(progress, slug, text) {
    const out = copyProgress(progress), cur = Object.assign({}, out.lessons[slug] || {}), t = String(text || '').slice(0, MAX_NOTE);
    if (t.trim()) cur.notes = t; else delete cur.notes;
    return putLesson(out, slug, cur);
  }
  // Fill-in tables (November 17, 2026; Owner: tables should be editable in the course, so nothing has to be built in
  // another program). Every table on a lesson or Mission page can be filled in where it stands. Saved per page as
  // { "<table number on the page>": { h: [header texts], r: [[cell texts]] } } in progress.lessons[slug].tables or
  // progress.modules[n].tables. h is kept so a saved table is shown only while the page's table has the same header.
  function cleanTables(v) {
    if (!isObj(v)) return null;
    const out = {};
    let used = 0;
    const keys = Object.keys(v).filter(function (k) { return /^(0|[1-9][0-9]?)$/.test(k); }).sort(function (x, y) { return x - y; });
    for (const k of keys) {
      const t = v[k];
      if (!isObj(t) || !Array.isArray(t.h) || !Array.isArray(t.r)) continue;
      const w = t.h.length;
      if (w < 1 || w > MAX_TABLE_COLS || !t.h.every(function (x) { return typeof x === 'string' && x.length <= 200; })) continue;
      if (t.r.length < 1 || t.r.length > MAX_TABLE_ROWS) continue;
      if (!t.r.every(function (row) { return Array.isArray(row) && row.length === w && row.every(function (c) { return typeof c === 'string'; }); })) continue;
      const size = t.r.reduce(function (n, row) { return n + row.join('').length; }, 0);
      if (used + size > MAX_TABLE_TEXT) continue;
      used += size;
      out[k] = { h: t.h.slice(), r: t.r.map(function (row) { return row.slice(); }) };
    }
    return Object.keys(out).length ? out : null;
  }
  function mergeTables(a, b) { // per table, this browser's (a) wins; the other copy fills tables a does not have
    if (!isObj(a) && !isObj(b)) return null;
    const both = Object.assign({}, isObj(b) ? b : {}), mine = cleanTables(a) || {};
    Object.keys(mine).forEach(function (k) { delete both[k]; });
    return cleanTables(Object.assign({}, mine, both)) || cleanTables(mine);
  }
  function splitScope(scope) { const i = String(scope).indexOf(':'); return { kind: scope.slice(0, i), id: scope.slice(i + 1) }; }
  // Mission hand-ins written in the app (November 17, 2026): progress.modules[n].handin = { "<item number>": text }.
  function cleanHandin(v) {
    if (!isObj(v)) return null;
    const out = {};
    let used = 0;
    Object.keys(v).filter(function (k) { return /^(0|[1-9][0-9]?)$/.test(k); }).sort(function (x, y) { return x - y; }).forEach(function (k) {
      const t = v[k];
      if (typeof t !== 'string' || !t.trim() || used + t.length > MAX_HANDIN_TEXT) return;
      used += t.length; out[k] = t;
    });
    return Object.keys(out).length ? out : null;
  }
  function mergeHandin(a, b) { // per box, this browser's text wins
    if (!isObj(a) && !isObj(b)) return null;
    const mine = cleanHandin(a) || {}, both = Object.assign({}, isObj(b) ? b : {});
    Object.keys(mine).forEach(function (k) { delete both[k]; });
    return cleanHandin(Object.assign({}, mine, both)) || cleanHandin(mine);
  }
  function handinOf(progress, n) { const m = (progress.modules || {})[n]; return (m && m.handin) || {}; }
  function setHandin(progress, n, i, text) { // null when the Mission's boxes would pass MAX_HANDIN_TEXT
    const out = copyProgress(progress), cur = Object.assign({}, out.modules[n] || {}), h = Object.assign({}, cur.handin || {}), key = String(i);
    if (String(text || '').trim()) h[key] = String(text); else delete h[key];
    const clean = cleanHandin(h);
    if (Object.keys(clean || {}).length !== Object.keys(h).length) return null; // never drop another box to make room
    if (clean) cur.handin = clean; else delete cur.handin;
    if (Object.keys(cur).length) out.modules[n] = cur; else delete out.modules[n];
    return out;
  }
  // The items of a Mission's "## What to hand in" list, from its Markdown: [{ label, table }]. table: the item holds a table.
  function handinItems(md) {
    const text = String(md || '').replace(/\r\n/g, '\n'), a = text.indexOf('\n## What to hand in');
    if (a < 0) return [];
    const rest = text.slice(a + 1), end = rest.indexOf('\n## ', 3), sec = end < 0 ? rest : rest.slice(0, end);
    const items = [];
    let cur = null;
    sec.split('\n').slice(1).forEach(function (line) {
      const m = /^(?:\d+\.|[-*]) (.*)$/.exec(line);
      if (m) { cur = { first: m[1], lines: [] }; items.push(cur); return; }
      if (!cur) return;
      if (line && !/^\s/.test(line)) { cur = null; return; }
      cur.lines.push(line);
    });
    return items.map(function (it) {
      const bold = /^\*\*(.+?)\*\*/.exec(it.first);
      let label = bold ? (/:$/.test(bold[1].trim()) ? bold[1].trim() + ' ' + it.first.slice(bold[0].length).trim() : bold[1]) : it.first;
      label = label.replace(/\*\*|`/g, '').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/\.$/, '').trim();
      if (label.length > 110) label = label.slice(0, 107).replace(/\s+\S*$/, '') + '...';
      return { label: label, table: it.lines.some(function (l) { return /^\s*\|.*\|\s*$/.test(l); }) && it.lines.some(function (l) { return /^\s*\|?\s*:?-{3,}/.test(l); }) };
    });
  }
  function missionCode(n) { return /^[0-9]+$/.test(String(n)) ? ('0' + n).slice(-2) : String(n); }
  function handinFile(m) { return 'mission-' + missionCode(m.number) + '-hand-in.md'; }
  function tableText(h, rows) { // plain Markdown table for the hand-in file
    const cell = function (c) { return String(c).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\r?\n/g, '<br>').trim() || ' '; };
    const line = function (r) { return '| ' + r.map(cell).join(' | ') + ' |'; };
    return [line(h), '|' + h.map(function () { return ' --- '; }).join('|') + '|'].concat(rows.map(line)).join('\n') + '\n';
  }
  // The hand-in as one Markdown file ('' when nothing is written): each item's box, then the Mission page's filled tables.
  function handinMarkdown(idx, progress, m) {
    const box = handinOf(progress, m.number), tables = tablesOf(progress, 'mission:' + m.number);
    if (!Object.keys(box).length && !Object.keys(tables).length) return '';
    const items = m.mission.doc ? handinItems(idx.A.docs[m.mission.doc].text) : [];
    let out = '# ' + m.mission.title + ' hand-in: ' + m.title + '\n\n';
    items.forEach(function (it, i) { out += '## ' + (i + 1) + '. ' + it.label + '\n\n' + (box[i] ? box[i].replace(/\s+$/, '') + '\n\n' : '(not written yet)\n\n'); });
    Object.keys(box).filter(function (k) { return Number(k) >= items.length; }).forEach(function (k) { out += '## Box ' + (Number(k) + 1) + '\n\n' + box[k].replace(/\s+$/, '') + '\n\n'; });
    Object.keys(tables).sort(function (x, y) { return x - y; }).forEach(function (k) { out += '## Table ' + (Number(k) + 1) + ' on the Mission page\n\n' + tableText(tables[k].h, tables[k].r) + '\n'; });
    return out.replace(/\n+$/, '\n');
  }
  function handinCard(ctx, m) {
    const items = handinItems(ctx.idx.A.docs[m.mission.doc].text), box = handinOf(ctx.progress, m.number);
    if (!items.length) return '';
    const n = m.number, folder = handInFolder(m);
    return '<section class="card handin-box" id="my-handin"><p class="kicker">Your hand-in</p><h2>Write your hand-in here</h2>' +
      '<p class="small">One box for each item above. It saves as you type and shows under My work on the ' + esc(m.label) + ' page. Save to course folder writes it into My_Work\\' +
      esc(folder) + ' as ' + esc(handinFile(m)) + '. Program and data files you make in WSL (.py, .json and the like) stay in your lab folder: paste their output, or say where they are.</p>' +
      items.map(function (it, i) {
        const id = 'hi-' + esc(n) + '-' + i;
        return '<div class="hi-item"><label for="' + id + '"><span class="hi-num">' + (i + 1) + '</span> ' + esc(it.label) + '</label>' +
          (it.table ? '<p class="small">This item has a fill-in table on the page above: type straight into its empty cells. It goes into your hand-in too. Add anything else here.</p>' : '') +
          '<textarea id="' + id + '" data-handin="' + esc(n + '|' + i) + '" rows="' + (it.table ? 3 : 6) + '">' + esc(box[i] || '') + '</textarea></div>';
      }).join('') + '<p class="small">Up to ' + MAX_HANDIN_TEXT + ' characters for the whole hand-in.</p></section>';
  }
  function tablesOf(progress, scope) { // scope: 'lesson:<slug>' or 'mission:<module number>'
    const sc = splitScope(scope);
    const holder = sc.kind === 'lesson' ? progress.lessons[sc.id] : (progress.modules || {})[sc.id];
    return (holder && holder.tables) || {};
  }
  // rows === null clears that table. Returns null (and changes nothing) when the page's tables would pass the caps.
  function setTable(progress, scope, k, header, rows) {
    const sc = splitScope(scope), out = copyProgress(progress), key = String(k);
    const group = sc.kind === 'lesson' ? out.lessons : out.modules;
    const cur = Object.assign({}, group[sc.id] || {}), tables = Object.assign({}, cur.tables || {});
    if (rows === null) delete tables[key];
    else tables[key] = { h: header.map(String), r: rows.map(function (r) { return r.map(String); }) };
    const clean = cleanTables(tables);
    if (Object.keys(clean || {}).length !== Object.keys(tables).length) return null; // never drop another table to make room
    if (clean) cur.tables = clean; else delete cur.tables;
    if (sc.kind === 'lesson') return putLesson(out, sc.id, cur);
    if (Object.keys(cur).length) out.modules[sc.id] = cur; else delete out.modules[sc.id];
    return out;
  }
  function tableHeader(tableHtml) {
    return (tableHtml.match(/<th[^>]*>[\s\S]*?<\/th>/g) || []).map(function (c) { return decodeEntities(stripTags(c)).trim(); });
  }
  // A fill-in table is one whose body has at least one empty cell: the lesson asks the learner to complete it (Owner,
  // November 17, 2026: only those are editable; every other table stays locked so nothing useful is deleted by accident).
  function isFillIn(tableHtml) { return /<td(\s[^>]*)?>\s*<\/td>/.test((/<tbody>[\s\S]*<\/tbody>/.exec(tableHtml) || [''])[0]); }
  // Wraps every fill-in <table> of a page's HTML with its controls; other tables are returned untouched.
  // saved: tablesOf(); k counts every table on the page, so the numbering never depends on which ones are fill-in.
  function fillTables(html, saved, scope) {
    let k = -1;
    return String(html).replace(/<table>[\s\S]*?<\/table>/g, function (t) {
      k++;
      const head = tableHeader(t);
      if (!head.length || !isFillIn(t)) return t;
      const id = scope + '|' + k, s = saved && saved[k];
      const mine = s && s.h.join('\u0001') === head.join('\u0001') ? s : null;
      let table = t;
      if (mine) {
        table = t.replace(/<tbody>[\s\S]*<\/tbody>/, '<tbody>' + mine.r.map(function (row) {
          return '<tr>' + row.map(function (c) { return '<td contenteditable="true" data-cell>' + esc(c) + '</td>'; }).join('') + '</tr>';
        }).join('') + '</tbody>');
      } else {
        table = t.replace(/<tbody>[\s\S]*<\/tbody>/, function (body) {
          return body.replace(/<td(\s[^>]*)?>/g, function (m, attrs) { return '<td' + (attrs || '') + ' contenteditable="true" data-cell>'; });
        });
      }
      const btn = function (act, label) { return '<button type="button" class="btn" data-action="' + act + '">' + label + '</button>'; };
      const tools = btn('tbl-add', 'Add row') + btn('tbl-del', 'Remove last row') + btn('tbl-reset', 'Start over') +
        '<span class="small">' + (mine ? 'Saved. Your entries also show under My work on the module page.' : 'Fill-in table: click an empty cell and type. It saves as you type.') + '</span>';
      return '<div class="tbl editing" data-tbl="' + esc(id) + '">' + table + '<p class="tbl-tools">' + tools + '</p></div>';
    });
  }
  function tableHtml(h, rows) {
    const cell = function (tag, c) { return '<' + tag + '>' + esc(c).replace(/\r?\n/g, '<br>') + '</' + tag + '>'; };
    return '<table><thead><tr>' + h.map(function (c) { return cell('th', c); }).join('') + '</tr></thead><tbody>' +
      rows.map(function (r) { return '<tr>' + r.map(function (c) { return cell('td', c); }).join('') + '</tr>'; }).join('') + '</tbody></table>';
  }
  // The readable copy Save to course folder writes into each module's hand-in folder ('' when the module has nothing).
  // My work for one module: lesson notes, lesson tables, Mission tables. withLinks adds links back into the app.
  function moduleWork(idx, progress, m, withLinks) {
    const parts = [];
    const head = function (route, text) { return '<h3 class="mw-head">' + (withLinks ? link(route, esc(text)) : esc(text)) + '</h3>'; };
    const tablesHtml = function (tables) {
      return Object.keys(tables).sort(function (x, y) { return x - y; }).map(function (k) {
        return '<p class="t">Table ' + (Number(k) + 1) + ' on the page</p>' + tableHtml(tables[k].h, tables[k].r);
      }).join('');
    };
    m.lessons.forEach(function (l) {
      const lp = progress.lessons[l.slug];
      if (!lp || (!lp.notes && !lp.tables)) return;
      parts.push(head('lesson/' + l.slug, 'Lesson ' + l.number + ': ' + l.title) +
        (lp.notes ? '<p class="mw-sub">My notes</p><div class="notes">' + esc(lp.notes) + '</div>' : '') +
        (lp.tables ? '<p class="mw-sub">My tables</p>' + tablesHtml(lp.tables) : ''));
    });
    const mp = (progress.modules || {})[m.number];
    if (mp && (mp.tables || mp.handin)) {
      const items = m.mission.doc ? handinItems(idx.A.docs[m.mission.doc].text) : [], box = mp.handin || {};
      parts.push(head('mission/' + m.number, m.mission.title + ' hand-in') +
        Object.keys(box).sort(function (x, y) { return x - y; }).map(function (k) {
          return '<p class="mw-sub">' + (Number(k) + 1) + '. ' + esc(items[k] ? items[k].label : 'Box ' + (Number(k) + 1)) + '</p><div class="notes">' + esc(box[k]) + '</div>';
        }).join('') + (mp.tables ? '<p class="mw-sub">My tables on the Mission page</p>' + tablesHtml(mp.tables) : ''));
    }
    return parts.join('\n');
  }
  function moduleWorkPage(idx, progress, m) {
    const body = moduleWork(idx, progress, m, false);
    if (!body) return '';
    const title = esc(m.label + ': ' + m.title) + ', my tables and notes';
    return '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>' + title + '</title><style>' +
      'body{font-family:Segoe UI,system-ui,sans-serif;max-width:960px;margin:2em auto;padding:0 1em;color:#1d2733;line-height:1.5}' +
      'table{border-collapse:collapse;margin:.4em 0 1.4em}th,td{border:1px solid #9aa7b4;padding:.35em .6em;text-align:left;vertical-align:top}' +
      'th{background:#e8eef4}h3{margin:1.6em 0 .2em}.mw-sub{margin:.6em 0 0;font-weight:600}.notes{white-space:pre-wrap;background:#f4f7fa;border-left:3px solid #5ea9dd;padding:.6em .9em}' +
      '.t{margin:.8em 0 0;color:#55626f;font-size:.9em}.small{color:#55626f;font-size:.9em}</style></head><body>\n<h1>' + title + '</h1>\n' +
      '<p class="small">Written by Save to course folder in the course app. This page is rewritten on every save, so change your entries in the app; ' +
      'the app\'s own record is My_Work\\progress.json.</p>\n' + body + '\n</body></html>\n';
  }
  function attemptsOf(progress, n) { const m = (progress.modules || {})[n]; return (m && m.mission && m.mission.attempts) || []; }
  function startAttempt(progress, n, seed, startedIso) {
    const out = copyProgress(progress);
    out.modules[n] = Object.assign({}, out.modules[n], { mission: { attempts: sortAttempts(attemptsOf(progress, n).concat([{ seed: seed, started: startedIso, status: 'started' }])) } });
    return out;
  }
  function handInLatest(progress, n) {
    const list = attemptsOf(progress, n).map(function (x) { return Object.assign({}, x); });
    if (!list.length) return progress;
    list[list.length - 1].status = 'handed-in';
    const out = copyProgress(progress);
    out.modules[n] = Object.assign({}, out.modules[n], { mission: { attempts: list } });
    return out;
  }
  function missionStatus(progress, n) {
    const list = attemptsOf(progress, n), done = list.filter(function (x) { return x.status === 'handed-in'; });
    if (!list.length) return { state: 'not started', attempts: 0, date: '' };
    if (done.length) return { state: 'handed in', attempts: list.length, date: done[done.length - 1].started.slice(0, 10) };
    return { state: 'in progress', attempts: list.length, date: list[list.length - 1].started.slice(0, 10) };
  }
  function handInFolder(m) { return m.overview.split('/')[1]; }
  function exportProgress(p) { return JSON.stringify(p, null, 2) + '\n'; }
  function importProgress(text, idx) {
    if (typeof text !== 'string' || text.length > MAX_PROGRESS_BYTES) return { error: 'That file is too large to be a progress backup.' };
    let raw;
    try { raw = JSON.parse(text); } catch (e) { return { error: 'That file is not valid JSON.' }; }
    if (!isObj(raw) || raw.version !== 4 || !isObj(raw.lessons)) return { error: 'That file is not a version 4 progress backup (old app backups are not read here; they stay in the file you downloaded).' };
    return { progress: cleanProgress(raw, idx) };
  }
  // Every northstar-* key the OLD app left in this browser, values untouched, so nothing is lost when legacy goes.
  function oldProgressDump(storage, nowIso) {
    const names = [];
    for (let i = 0; i < storage.length; i++) { const k = storage.key(i); if (k && k.indexOf('northstar-') === 0 && k !== PROGRESS_KEY) names.push(k); }
    const keys = {};
    names.sort().forEach(function (k) { keys[k] = storage.getItem(k); });
    return { count: names.length, file: { format: 'northstar-old-browser-progress', exported: nowIso, note: 'Every northstar-* browser key from the old app, values unchanged. The new app does not read this file.', keys: keys } };
  }
  // Safe save, ported from the old academy.js saveWorkFile: one writer at a time (Web Lock), refuse when the file is not
  // what was read (baseline, null = no file), re-check right before writing, read back and compare after.
  async function readText(dir, name) {
    try {
      const h = await dir.getFileHandle(name), f = await h.getFile();
      if (f.size > MAX_PROGRESS_BYTES) throw Error(name + ' is larger than ' + MAX_PROGRESS_BYTES + ' bytes; it is not a progress file.');
      return { handle: h, text: await f.text() };
    } catch (e) { if (e && e.name === 'NotFoundError') return null; throw e; }
  }
  async function safeWrite(dir, name, text, baseline, locks) {
    if (!locks || !locks.request) throw Error('Safe saving needs a current Edge or Chrome (Web Locks). Your progress is still in this browser.');
    return locks.request('northstar-file:My_Work/' + name, async function () {
      const cur = await readText(dir, name);
      if ((cur ? cur.text : null) !== baseline) throw Error(name + ' changed while saving. Nothing was written; save again.');
      const handle = cur ? cur.handle : await dir.getFileHandle(name, { create: true });
      const w = await handle.createWritable({ mode: 'exclusive' });
      try {
        if ((await (await handle.getFile()).text()) !== (baseline === null ? '' : baseline)) throw Error(name + ' changed while saving. Nothing was written; save again.');
        await w.write(text); await w.close();
      } catch (e) { try { await w.abort(); } catch (ignore) { /* already closed */ } throw e; }
      if ((await (await handle.getFile()).text()) !== text) throw Error(name + ' could not be verified after saving. Export a backup file as well.');
      return text;
    });
  }
  // work = the My_Work directory handle. Merges an existing progress.json first, so the folder copy never loses data.
  async function saveProgressToFolder(work, progress, idx, locks) {
    const cur = await readText(work, 'progress.json');
    let merged = progress, baseline = null;
    if (cur) {
      const r = importProgress(cur.text, idx);
      if (r.error) throw Error('My_Work\\progress.json is not a progress file from this app (' + r.error + ') Move or rename it, then save again.');
      merged = mergeProgress(progress, r.progress); baseline = cur.text;
    }
    const text = exportProgress(merged);
    if (text !== baseline) await safeWrite(work, 'progress.json', text, baseline, locks);
    let pages = 0, handins = 0;
    for (const m of idx.modules) {
      const dir = await work.getDirectoryHandle(handInFolder(m), { create: true });
      const page = moduleWorkPage(idx, merged, m), hand = handinMarkdown(idx, merged, m);
      if (page) {
        pages++;
        const old = await readText(dir, WORK_PAGE);
        if (!old || old.text !== page) await safeWrite(dir, WORK_PAGE, page, old ? old.text : null, locks);
      }
      if (hand) {
        handins++;
        const old = await readText(dir, handinFile(m));
        if (!old || old.text !== hand) await safeWrite(dir, handinFile(m), hand, old ? old.text : null, locks);
      }
    }
    return { progress: merged, folders: idx.modules.length, unchanged: text === baseline, pages: pages, handins: handins };
  }
  async function myWorkDir(root) {
    if (root.name === 'My_Work') return root;
    try { await root.getDirectoryHandle('App'); return await root.getDirectoryHandle('My_Work'); }
    catch (e) { throw Error('Pick the course folder (the one with Start_Here.html, My_Work and App), or My_Work itself.'); }
  }
  function moduleStats(mod, progress) {
    const total = mod.lessons.length;
    const read = mod.lessons.filter(function (l) { return isRead(progress, l.slug); }).length;
    return { read: read, total: total, pct: total ? Math.round(100 * read / total) : 0 };
  }
  function nextLesson(idx, progress) {
    for (const l of idx.lessons) if (l.doc && !isRead(progress, l.slug)) return l;
    return null;
  }

  // ------------------------------------------------------------------ section checks, Try it boxes, module tests (S4)
  // One normalize() for the app and the tests: case, spacing, curly quotes, surrounding quotes and a trailing full stop
  // do not count; everything else does (so "CVE-2017-5638" and "cve-2017-5638" match, "20" and "2 0" do not).
  function normalize(s) {
    let t = String(s === null || s === undefined ? '' : s);
    if (t.normalize) t = t.normalize('NFKC');
    t = t.replace(/[‘’]/g, "'").replace(/[“”]/g, '"').toLowerCase().replace(/\s+/g, ' ').trim();
    return t.replace(/^["'`]+|["'`]+$/g, '').replace(/\.+$/, '').trim();
  }
  // choice and fill are auto-graded; format checks only the shape and self-checks are never graded.
  function gradeItem(item, resp) {
    const raw = resp === null || resp === undefined ? '' : String(resp);
    if (item.type === 'choice') { const v = raw.trim() === '' ? NaN : Number(raw); return { graded: true, answered: !isNaN(v), correct: v === item.answer }; }
    if (item.type === 'fill') { const n = normalize(raw); return { graded: true, answered: n !== '', correct: n !== '' && item.accepted.some(function (a) { return normalize(a) === n; }) }; }
    if (item.type === 'format') {
      const v = raw.trim(); let fmt = false;
      try { fmt = v !== '' && new RegExp(item.pattern).test(v); } catch (e) { fmt = false; }
      return { graded: false, answered: v !== '', correct: null, formatOk: fmt };
    }
    return { graded: false, answered: raw.trim() !== '', correct: null };
  }
  function scoreBlock(items, resps) {
    const results = items.map(function (it, i) { return gradeItem(it, (resps || {})[i]); });
    const graded = results.filter(function (r) { return r.graded; });
    return { results: results, correct: graded.filter(function (r) { return r.correct; }).length, total: graded.length };
  }
  function percent(c, t) { return t ? Math.round(100 * c / t) : null; }
  // A lesson's blocks in page order: one check per concept section, then the Try it boxes by part.
  function lessonBlocks(idx, slug) {
    const q = (idx.C.quizzes || {})[slug], l = idx.bySlug[slug], out = [];
    if (!q || !l) return out;
    (l.concepts || []).forEach(function (c, i) { if (q.sections && q.sections[c]) out.push({ id: 'q|' + slug + '|s|' + i, kind: 'section', key: c, items: q.sections[c] }); });
    Object.keys(q.tryit || {}).forEach(function (k, i) { out.push({ id: 'q|' + slug + '|t|' + i, kind: 'tryit', key: k, items: q.tryit[k] }); });
    return out;
  }
  function moduleBlock(idx, n) {
    const m = idx.byModule[n];
    return m && Array.isArray(m.test) && m.test.length ? { id: 'm|' + n, kind: 'test', key: 'Module test', items: m.test } : null;
  }
  function checkpointBlock(idx, k) {
    const c = (idx.byCheckpoint || {})[k];
    return c && Array.isArray(c.questions) && c.questions.length ? { id: 'c|' + c.number, kind: 'test', key: 'Checkpoint ' + c.number, items: c.questions } : null;
  }
  function checkpointScore(progress, k) { return (progress.checkpoints || {})[k] || null; }
  function setCheckpointScore(progress, k, value) {
    const out = copyProgress(progress);
    out.checkpoints = Object.assign({}, out.checkpoints || {});
    out.checkpoints[k] = nextScore(out.checkpoints[k], value);
    return out;
  }
  function nextScore(old, value) {
    return old ? { best: Math.max(old.best, value), last: value, attempts: Math.min(old.attempts + 1, 100000) } : { best: value, last: value, attempts: 1 };
  }
  function setQuizScore(progress, slug, value) {
    const out = copyProgress(progress), cur = Object.assign({}, out.lessons[slug] || {});
    cur.quiz = nextScore(cur.quiz, value);
    return putLesson(out, slug, cur);
  }
  function setTestScore(progress, n, value) {
    const out = copyProgress(progress), cur = Object.assign({}, out.modules[n] || {});
    cur.test = nextScore(cur.test, value);
    out.modules[n] = cur;
    return out;
  }
  // ui.quiz[block id] = {resp, done, score}. A module test saves on every submit. A lesson score is saved once every
  // block on the lesson page has been submitted in this visit, then again on each later submit: auto-graded answers
  // correct over the whole lesson. Format checks and self-checks never count.
  function submitBlock(idx, progress, ui, id, resps) {
    const qs = ui.quiz = ui.quiz || {}, parts = String(id).split('|');
    let block = null, blocks = [];
    if (parts[0] === 'q') { blocks = lessonBlocks(idx, parts[1]); block = blocks.filter(function (b) { return b.id === id; })[0] || null; }
    else if (parts[0] === 'm') { block = moduleBlock(idx, parts[1]); blocks = block ? [block] : []; }
    else if (parts[0] === 'c') { block = checkpointBlock(idx, parts[1]); blocks = block ? [block] : []; }
    if (!block) return { progress: progress, saved: null, remaining: 0 };
    const sc = scoreBlock(block.items, resps);
    qs[id] = { resp: Object.assign({}, resps), done: true, score: sc };
    const left = blocks.filter(function (b) { return !(qs[b.id] && qs[b.id].done); }).length;
    if (left) return { progress: progress, saved: null, remaining: left };
    let c = 0, t = 0;
    blocks.forEach(function (b) { c += qs[b.id].score.correct; t += qs[b.id].score.total; });
    const v = percent(c, t);
    if (v === null) return { progress: progress, saved: null, remaining: 0 };
    return { progress: parts[0] === 'm' ? setTestScore(progress, parts[1], v) : parts[0] === 'c' ? setCheckpointScore(progress, parts[1], v) : setQuizScore(progress, parts[1], v), saved: v, remaining: 0 };
  }
  const BOX_LABEL = {
    choice: ['auto', 'Auto-graded'], fill: ['auto', 'Auto-graded'],
    format: ['format', 'Format check only: the shape is checked, not the value. Not scored.'],
    self: ['self', 'Self-check: compare with the answer shown after you check. Not scored.']
  };
  function quizFeedback(it, r) {
    let h;
    if (it.type === 'choice') h = r.correct ? '<p class="fb ok">Correct.</p>' : '<p class="fb no">' + (r.answered ? 'Not quite.' : 'Not answered.') + ' Answer: ' + esc(it.options[it.answer]) + '</p>';
    else if (it.type === 'fill') h = r.correct ? '<p class="fb ok">Correct.</p>' : '<p class="fb no">' + (r.answered ? 'Not quite.' : 'Not answered.') + ' Accepted: ' + esc(it.accepted.join(' / ')) + '</p>';
    else if (it.type === 'format') h = '<p class="fb ' + (r.formatOk ? 'ok">Format looks right (the value itself is not checked).' : 'no">That does not match the expected format. Example: ' + esc(it.example)) + '</p>';
    else h = '<p class="fb self">Compare with: ' + esc(it.expected) + '</p>';
    return h + '<p class="explain">' + esc(it.explanation) + '</p>';
  }
  // Pure: one block as a form. Explanations and answers appear only after the block is submitted (st.done).
  function quizBlock(block, st, idx) {
    st = st || {};
    const resp = st.resp || {}, done = !!st.done, labels = block.kind === 'tryit';
    let h = '<form class="quiz' + (done ? ' done' : '') + '" data-quiz="' + esc(block.id) + '" novalidate>';
    block.items.forEach(function (it, i) {
      const r = done ? st.score.results[i] : null, attrs = ' data-q="' + esc(block.id) + '" data-i="' + i + '"', val = resp[i] === undefined ? '' : String(resp[i]);
      const from = it.lesson && idx && idx.bySlug[it.lesson] ? ' <span class="meta">(Lesson ' + esc(idx.bySlug[it.lesson].number) + ')</span>' : '';
      h += '<fieldset class="qitem"><legend>' + (i + 1) + '. ' + esc(it.prompt) + from + '</legend>';
      if (labels) h += '<p><span class="badge qkind ' + BOX_LABEL[it.type][0] + '">' + esc(BOX_LABEL[it.type][1]) + '</span></p>';
      if (it.type === 'choice') {
        h += it.options.map(function (o, j) {
          return '<label class="opt"><input type="radio" name="' + esc(block.id + '|' + i) + '" value="' + j + '"' + attrs + (val === String(j) ? ' checked' : '') + (done ? ' disabled' : '') + '> ' + esc(o) + '</label>';
        }).join('');
      } else if (it.type === 'self') {
        h += '<textarea rows="3"' + attrs + ' aria-label="Your answer"' + (done ? ' readonly' : '') + '>' + esc(val) + '</textarea>';
      } else {
        h += '<input type="text" autocomplete="off" spellcheck="false"' + attrs + ' aria-label="Your answer" value="' + esc(val) + '"' + (done ? ' readonly' : '') + '>';
      }
      if (r) h += quizFeedback(it, r);
      h += '</fieldset>';
    });
    if (done) {
      const s = st.score;
      h += '<p class="qscore">' + (s.total ? s.correct + ' of ' + plural(s.total, 'auto-graded answer') + ' correct (' + percent(s.correct, s.total) + '%).' : 'Nothing in this block is auto-graded.') + '</p>' +
        '<p class="actions"><button type="button" class="btn" data-action="quiz-reset" data-quiz="' + esc(block.id) + '">Try again</button></p>';
    } else {
      h += '<p class="actions"><button type="button" class="btn primary" data-action="quiz-submit" data-quiz="' + esc(block.id) + '">' + (block.kind === 'test' ? 'Submit test' : 'Check my answers') + '</button></p>';
    }
    return h + '</form>';
  }
  function scoreLine(sc, what) {
    return sc ? esc(what) + ': best ' + sc.best + '%, last ' + sc.last + '% (' + plural(sc.attempts, 'attempt') + ').' : esc(what) + ': no score saved yet.';
  }

  // ------------------------------------------------------------------ doc HTML helpers
  function splitSections(html) {
    const s = String(html);
    const first = s.indexOf('<h2>');
    if (first < 0) return { head: s, sections: [] };
    const head = s.slice(0, first);
    const chunks = s.slice(first).split('<h2>').slice(1);
    return {
      head: head,
      sections: chunks.map(function (c) {
        const end = c.indexOf('</h2>');
        return { heading: decodeEntities(stripTags(c.slice(0, end))).trim(), headingHtml: c.slice(0, end), body: c.slice(end + 5) };
      })
    };
  }
  // The build appends "<hr /> overview / Previous / Next" to every lesson; the app draws its own.
  function dropBuildNav(body) {
    const i = body.lastIndexOf('<hr />');
    if (i < 0) return body;
    const tail = body.slice(i);
    return /data-doc="[^"]*00_Module_overview\.html"/.test(tail) ? body.slice(0, i) : body;
  }
  function decodeEntities(s) {
    return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
  }
  function reEscape(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
  function termNeedles(term) {
    const t = plain(term);
    const out = [];
    const base = t.replace(/\s*\([^)]*\)\s*/g, ' ').trim();
    if (base.length >= 3) out.push(base);
    const ab = /\(([A-Z0-9][A-Za-z0-9-]{1,})\)/.exec(t);
    if (ab) out.push(ab[1]);
    return out;
  }
  // Mark the first use of each key term in one block of HTML. Never inside a, code, pre, headings or an existing mark.
  function highlightTerms(html, terms) {
    if (!terms || !terms.length) return html;
    const pending = [];
    for (const t of terms) {
      const needles = termNeedles(t[0]).map(function (n) {
        return reEscape(n.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'));
      });
      if (!needles.length) continue;
      pending.push({ def: plain(t[1]), re: new RegExp('(?<![A-Za-z0-9])(' + needles.join('|') + ')(?![A-Za-z0-9])', 'i') });
    }
    const tokens = String(html).split(/(<[^>]*>)/);
    let skip = 0;
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.charAt(0) === '<') {
        const m = /^<(\/?)(a|code|pre|h[1-6]|mark|strong)\b/i.exec(tok);
        if (m) skip += m[1] ? -1 : 1;
        continue;
      }
      if (skip > 0 || !tok.trim()) continue;
      let text = tok;
      for (const t of pending) {
        if (t.done) continue;
        const m = t.re.exec(text);
        if (!m) continue;
        t.done = true;
        const mark = '<mark class="kt" title="' + esc(t.def) + '">' + m[1] + '</mark>';
        text = text.slice(0, m.index) + mark + text.slice(m.index + m[1].length);
        // the mark's own text must not be matched again: split it off into its own token run
        const after = text.slice(m.index + mark.length);
        const before = text.slice(0, m.index + mark.length);
        tokens[i] = before;
        tokens.splice(i + 1, 0, after);
        text = null;
        break;
      }
      if (text !== null) tokens[i] = text;
    }
    return tokens.join('');
  }

  const SECTION_KIND = {
    'Why this matters': 'intro', 'Before you start': 'prep', "What you'll be able to do": 'prep',
    'Common mistakes': 'warn', 'Try it': 'try', 'Summary': 'summary', 'Check your answers': 'answers',
    'Sources and further reading': 'sources',
    'Briefing': 'intro', 'Your tasks': 'try', 'What to hand in': 'handin', 'Check your work': 'answers-open',
    "If your computer can't run a VM": 'sources'
  };
  const KICKER = { warn: 'Common mistakes', 'try': 'Hands on', handin: 'Hand-in', summary: 'Recap', 'answers-open': 'Self-check' };

  // S5 M3 (Owner): each Try it Part's boxes go right after that Part's text, not in one block at the end. A Part lead-in is a
  // paragraph starting with a bold "Part N: label" (same rule as quizlib.tryit_labels); the label is the quiz file's tryit key.
  // Boxes whose key matches no Part (the plain "Try it" key) stay in one block at the end of the card.
  function partLabel(html) {
    const m = /^(Part [0-9A-Z]+: [^*(]+?)(?: \([^)]*\))?\.?$/.exec(decodeEntities(stripTags(html)).replace(/\s+/g, ' ').trim());
    return m ? m[1].trim() : null;
  }
  // A quiz key is the Markdown label (may hold `code`); the page shows it without backticks. Compare without them.
  function partKey(x) { return String(x).replace(/`/g, '').replace(/\s+/g, ' ').trim().toLowerCase(); }
  function placeTryit(body, tb, render) {
    const key = partKey;
    const re = /<p><strong>([\s\S]*?)<\/strong>/g, starts = [], used = {};
    let m;
    while ((m = re.exec(body))) { const lab = partLabel(m[1]); if (lab) starts.push({ at: m.index, label: lab }); }
    let out = body.slice(0, starts.length ? starts[0].at : body.length);
    starts.forEach(function (st, i) {
      out += body.slice(st.at, i + 1 < starts.length ? starts[i + 1].at : body.length);
      tb.forEach(function (b) { if (!used[b.id] && key(b.key) === key(st.label)) { used[b.id] = true; out += render(b); } });
    });
    return { html: out, rest: tb.filter(function (b) { return !used[b.id]; }) };
  }
  function sectionCards(sections, concepts, terms, opts) {
    const conceptList = concepts || [];
    let ci = 0;
    return sections.map(function (s, i) {
      let kind = SECTION_KIND[s.heading] || 'plain';
      let kicker = KICKER[kind] || '';
      const conceptAt = conceptList.indexOf(s.heading);
      if (conceptAt >= 0) { kind = 'concept'; ci++; kicker = 'Concept ' + ci + ' of ' + conceptList.length; }
      let body = (opts && opts.last === i) ? dropBuildNav(s.body) : s.body;
      if (kind === 'concept' || kind === 'intro' || kind === 'try') body = highlightTerms(body, terms);
      const id = 'sec-' + (i + 1);
      if (kind === 'answers') {
        return '<section class="card answers" id="' + id + '"><details><summary><h2>' + s.headingHtml + '</h2><span class="hint">Show answers after you try the questions</span></summary>' + body + '</details></section>';
      }
      let ex = (opts && opts.extra && opts.extra(s.heading, kind)) || {};
      if (ex.wrap) { const w = ex.wrap(body); body = w.html; ex = { inside: w.inside, after: ex.after }; }
      return '<section class="card ' + kind + '" id="' + id + '">' + (kicker ? '<p class="kicker">' + esc(kicker) + '</p>' : '') +
        '<h2>' + s.headingHtml + '</h2>' + body + (ex.inside || '') + '</section>' + (ex.after || '');
    }).join('\n');
  }
  function sectionChips(sections) {
    return '<nav class="chips" aria-label="Sections">' + sections.map(function (s, i) {
      return '<button type="button" data-action="scroll" data-target="sec-' + (i + 1) + '">' + esc(s.heading) + '</button>';
    }).join('') + '</nav>';
  }

  // ------------------------------------------------------------------ shared pieces
  function crumbs(items) {
    return '<nav class="crumbs" aria-label="Breadcrumb">' + items.map(function (x) {
      return x[1] ? link(x[1], esc(x[0])) : '<span>' + esc(x[0]) + '</span>';
    }).join('<span class="sep">/</span>') + '</nav>';
  }
  function bar(stats, label) {
    return '<div class="bar" role="img" aria-label="' + esc(label || (stats.read + ' of ' + stats.total + ' lessons read')) + '"><span style="width:' + stats.pct + '%"></span></div>';
  }
  function badge(text, cls) { return '<span class="badge ' + (cls || '') + '">' + esc(text) + '</span>'; }
  function lessonRow(l, progress) {
    const read = isRead(progress, l.slug);
    const title = l.doc ? link('lesson/' + l.slug, esc('Lesson ' + l.number + ': ' + l.title)) : esc('Lesson ' + l.number + ': ' + l.title) + ' ' + badge(l.unreleased ? 'not yet released' : 'not yet written', 'muted');
    return '<li class="' + (read ? 'read' : '') + '"><span class="tick" aria-hidden="true">' + (read ? '✓' : '') + '</span>' + title +
      '<span class="meta">' + (l.minutes ? l.minutes + ' min' : '') + (read ? ' · read' : '') + '</span></li>';
  }
  function checkpointLabel(c) { return 'Checkpoint ' + c.number + ': Modules ' + c.covers[0] + ' to ' + c.after; }
  function checkpointRow(idx, m, progress) {
    const c = (idx.checkpointAfter || {})[m.number];
    if (!c) return '';
    const sc = checkpointScore(progress, c.number);
    return '<li class="checkpoint-row"><span class="tick" aria-hidden="true">◆</span>' + link('checkpoint/' + c.number, esc(checkpointLabel(c))) +
      '<span class="meta">' + plural(c.questions.length, 'question') + ', practice' + (sc ? ' · best ' + sc.best + '%' : '') + '</span></li>';
  }
  function missionRow(m) {
    const t = esc(m.mission.title + ': ' + m.mission.assignment);
    return '<li class="mission-row"><span class="tick" aria-hidden="true">▶</span>' +
      (m.mission.doc ? link('mission/' + m.number, t) : t + ' ' + badge('not yet written', 'muted')) +
      (m.mission.seeded ? '<span class="meta">fresh data each attempt</span>' : '') + '</li>';
  }

  // ------------------------------------------------------------------ views
  const views = {};

  views.home = function (ctx) {
    const idx = ctx.idx, p = ctx.progress;
    const totalRead = idx.lessons.filter(function (l) { return isRead(p, l.slug); }).length;
    const next = nextLesson(idx, p);
    let h = '<div class="home-logo"><img src="assets/northstar-logo.png" alt="Northstar Research" width="880" height="651"></div>' +
      '<section class="hero"><div><p class="kicker">Course roadmap</p><h1>Northstar Mission Academy</h1>' +
      '<p class="lead">Parts, then modules, then lessons. Every module ends with its Mission: hands-on work you hand in to your portfolio.</p>' +
      '<p class="actions">' + (next ? link('lesson/' + next.slug, esc((totalRead ? 'Continue: Lesson ' : 'Start: Lesson ') + next.number + ' ' + next.title), 'btn primary') : '<span class="btn">Every lesson is marked read</span>') +
      link('lab', 'PC &amp; lab setup', 'btn') + link(docRoute(idx.C.course_map), 'Printable course map', 'btn') + '</p></div>' +
      '<div class="stats"><p><b>' + totalRead + ' / ' + idx.lessons.length + '</b> lessons read</p><p><b>' + idx.modules.length + '</b> modules and electives</p>' +
      '<p><b>' + idx.modules.filter(function (m) { return m.mission.doc; }).length + '</b> Missions</p>' + bar({ read: totalRead, total: idx.lessons.length, pct: Math.round(100 * totalRead / idx.lessons.length) }, totalRead + ' of ' + idx.lessons.length + ' lessons read') + '</div></section>';
    for (const part of idx.C.parts) {
      h += '<section class="part"><h2>' + esc(part.title) + ' <span class="level">' + esc(part.level) + '</span></h2><div class="modules">';
      for (const pm of part.modules) {
        const m = idx.byModule[pm.number], st = moduleStats(m, p);
        h += '<details class="module"' + (next && next.module.number === m.number ? ' open' : '') + '><summary>' +
          '<span class="mlabel">' + esc(m.label) + '</span><span class="mtitle">' + esc(m.title) + '</span>' +
          '<span class="mcount">' + st.read + ' of ' + st.total + '</span>' + bar(st) + '</summary>' +
          '<ol class="lessons">' + m.lessons.map(function (l) { return lessonRow(idx.bySlug[l.slug], p); }).join('') + missionRow(m) + checkpointRow(idx, m, p) + '</ol>' +
          '<p>' + link('module/' + m.number, 'Open ' + esc(m.label) + ' page') + '</p></details>';
      }
      h += '</div></section>';
    }
    return h;
  };

  views.module = function (ctx, n) {
    const idx = ctx.idx, m = idx.byModule[n], st = moduleStats(m, ctx.progress);
    const minutes = m.lessons.reduce(function (a, l) { return a + (l.minutes || 0); }, 0);
    const tb = moduleBlock(idx, n), tst = tb ? ((ctx.ui && ctx.ui.quiz) || {})[tb.id] : null, tsaved = ((ctx.progress.modules || {})[n] || {}).test || null;
    const testCard = tb ? '<section class="card check test" id="module-test"><p class="kicker">Module test</p><h2>' + esc(m.label) + ' test</h2>' +
      '<p>' + plural(tb.items.length, 'question') + ' from this module\'s lessons, all auto-graded. Take it before the Mission.</p><p class="small">' + scoreLine(tsaved, 'Module test') + '</p>' +
      quizBlock(tb, tst, idx) + '</section>' : '';
    return crumbs([['Roadmap', 'home'], [m.label, '']]) +
      '<header class="page-head"><p class="kicker">' + esc(m.part) + ' · ' + esc(m.level) + '</p><h1>' + esc(m.label + ': ' + m.title) + '</h1>' +
      (m.number === '0' ? '<p class="skip-note">Already work in IT support? You can skip this module and start at Module 1.</p>' : '') +
      '<p>' + plural(m.lessons.length, 'lesson') + ', about ' + Math.round(minutes / 60) + ' hours of reading and practice, then ' + esc(m.mission.title) + '.</p>' + bar(st) +
      '<p class="small">' + st.read + ' of ' + st.total + ' lessons read.</p></header>' +
      '<section class="card"><h2>Lessons</h2><ol class="lessons">' + m.lessons.map(function (l) { return lessonRow(idx.bySlug[l.slug], ctx.progress); }).join('') + '</ol></section>' +
      testCard + '<section class="card handin"><p class="kicker">Mission</p><h2>' + esc(m.mission.title) + '</h2><p>' + esc(m.mission.assignment) + '</p>' +
      (m.mission.seeded ? '<p class="small">This Mission ships a data generator: each attempt can use fresh data.</p>' : '') +
      '<p class="actions">' + (m.mission.doc ? link('mission/' + m.number, 'Open ' + esc(m.mission.title), 'btn primary') : badge('not yet written', 'muted')) + '</p></section>' +
      checkpointCard(ctx, m) + myWorkCard(ctx, m) + '<p class="small">' + link(docRoute(m.overview), 'Module overview as a document') + ' · ' + link('glossary/' + m.number, 'Key terms for this module') + '</p>';
  };
  function checkpointCard(ctx, m) {
    const c = (ctx.idx.checkpointAfter || {})[m.number];
    if (!c) return '';
    return '<section class="card check checkpoint" id="checkpoint"><p class="kicker">Checkpoint</p><h2>' + esc(checkpointLabel(c)) + '</h2>' +
      '<p>' + plural(c.questions.length, 'mixed question') + ' from every module so far, weighted toward the newest ones. Take it after this module\'s Mission. Practice only: it counts toward nothing.</p>' +
      '<p class="small">' + scoreLine(checkpointScore(ctx.progress, c.number), 'Checkpoint ' + c.number) + '</p>' +
      '<p class="actions">' + link('checkpoint/' + c.number, 'Open checkpoint ' + c.number, 'btn primary') + '</p></section>';
  }

  views.checkpoint = function (ctx, k) {
    const idx = ctx.idx, c = idx.byCheckpoint[k], b = checkpointBlock(idx, k), st = ((ctx.ui && ctx.ui.quiz) || {})[b.id];
    const m = idx.byModule[c.after];
    return crumbs([['Roadmap', 'home'], [m.label, 'module/' + m.number], ['Checkpoint ' + c.number, '']]) +
      '<header class="page-head"><p class="kicker">Checkpoint ' + c.number + '</p><h1>' + esc(checkpointLabel(c)) + '</h1>' +
      '<p>' + plural(c.questions.length, 'question') + ', all new and all auto-graded, drawn from every module from ' + esc(idx.byModule[c.covers[0]].label) + ' to ' + esc(m.label) + ' and weighted toward the newest. Each question names the lesson that teaches it, so a miss tells you what to reread.</p>' +
      '<p class="small">Practice only: the score is kept in your progress apart from module tests and counts toward no module.</p>' +
      '<p class="small">' + scoreLine(checkpointScore(ctx.progress, c.number), 'Checkpoint ' + c.number) + '</p></header>' +
      '<section class="card check test">' + quizBlock(b, st, idx) + '</section>';
  };
  function myWorkCard(ctx, m) {
    const body = moduleWork(ctx.idx, ctx.progress, m, true);
    return '<section class="card mywork" id="my-work"><p class="kicker">My work</p><h2>Your notes and tables in this module</h2>' +
      (body ? '<p class="small">Everything you wrote in this module\'s lessons and Mission. Click a heading to go back and change it.</p>' + body
        : '<p class="small">Nothing yet. Lesson notes, the fill-in tables you complete and your Mission hand-in show up here.</p>') + '</section>';
  }

  views.lesson = function (ctx, slug) {
    const idx = ctx.idx, l = idx.bySlug[slug], m = l.module, doc = idx.A.docs[l.doc];
    const split = splitSections(fillTables(doc.html, tablesOf(ctx.progress, 'lesson:' + slug), 'lesson:' + slug));
    const checked = /facts checked ([0-9-]+)/.exec(stripTags(split.head));
    const read = isRead(ctx.progress, slug);
    const prev = l.index > 0 ? idx.bySlug[m.lessons[l.index - 1].slug] : null;
    const next = l.index + 1 < m.lessons.length ? idx.bySlug[m.lessons[l.index + 1].slug] : null;
    const prevLink = prev && prev.doc ? link('lesson/' + prev.slug, '← Lesson ' + esc(prev.number + ': ' + prev.title), 'btn') : link('module/' + m.number, '← ' + esc(m.label) + ' page', 'btn');
    const nextLink = next && next.doc ? link('lesson/' + next.slug, 'Lesson ' + esc(next.number + ': ' + next.title) + ' →', 'btn primary')
      : (m.mission.doc ? link('mission/' + m.number, esc(m.mission.title) + ' →', 'btn primary') : link('module/' + m.number, esc(m.label) + ' page →', 'btn'));
    const toggle = '<button type="button" class="btn' + (read ? '' : ' primary') + '" data-action="toggle-read" data-slug="' + esc(slug) + '">' + (read ? 'Marked read (undo)' : 'Mark as read') + '</button>';
    const blocks = lessonBlocks(idx, slug), qs = (ctx.ui && ctx.ui.quiz) || {}, saved = (ctx.progress.lessons[slug] || {}).quiz || null;
    const submitted = blocks.filter(function (b) { return qs[b.id] && qs[b.id].done; }).length;
    const extra = function (heading, kind) {
      if (kind === 'concept') {
        const b = blocks.filter(function (x) { return x.kind === 'section' && x.key === heading; })[0];
        return b ? { after: '<section class="card check" id="chk-' + b.id.split('|')[3] + '"><p class="kicker">Section check</p><h3>Check: ' + esc(heading) + '</h3>' + quizBlock(b, qs[b.id], idx) + '</section>' } : null;
      }
      const tb = kind === 'try' ? blocks.filter(function (x) { return x.kind === 'tryit'; }) : [];
      if (!tb.length) return null;
      const note = '<p class="small">Work through the task, then enter what you got. Auto-graded boxes count toward your lesson score; format checks and self-checks are marked and never count.</p>';
      return { wrap: function (body) {
        const p = placeTryit(body, tb, function (b) {
          return '<div class="tryit-boxes part"><h4>Your answers: ' + esc(b.key.split(':')[0]) + '</h4>' + quizBlock(b, qs[b.id], idx) + '</div>';
        });
        const lead = p.rest.length < tb.length ? '<p class="small tryit-note">Answer boxes follow each Part below. Auto-graded boxes count toward your lesson score; format checks and self-checks are marked and never count.</p>' : '';
        return { html: lead + p.html, inside: p.rest.length ? '<div class="tryit-boxes"><h3>Your Try it answers</h3>' + (lead ? '' : note) +
          p.rest.map(function (b) { return (b.key === 'Try it' ? '' : '<h4>' + esc(b.key) + '</h4>') + quizBlock(b, qs[b.id], idx); }).join('') + '</div>' : '' };
      } };
    };
    const quizNote = blocks.length ? '<p class="small qnote">' + scoreLine(saved, 'Lesson checks') + ' Submitted this visit: ' + submitted + ' of ' + blocks.length +
      ' check blocks; the score is saved once all are submitted.</p>' : '';
    return crumbs([['Roadmap', 'home'], [m.label, 'module/' + m.number], ['Lesson ' + l.number, '']]) +
      '<header class="page-head"><p class="kicker">' + esc(m.label + ': ' + m.title) + ' · Lesson ' + (l.index + 1) + ' of ' + m.lessons.length + '</p>' +
      '<h1>' + esc(l.title) + '</h1><p class="meta-line">' + (l.minutes ? 'About ' + l.minutes + ' minutes' : '') +
      (l.status ? ' · ' + badge(l.status, l.status === 'draft' ? 'draft' : '') : '') + (checked ? ' · facts checked ' + esc(checked[1]) : '') +
      (read ? ' · ' + badge('read', 'ok') : '') + '</p>' + sectionChips(split.sections) + '</header>' +
      '<article class="lesson">' + sectionCards(split.sections, l.concepts, idx.terms[slug], { last: split.sections.length - 1, extra: extra }) + '</article>' + quizNote +
      '<section class="mynotes"><h2>My notes</h2><label class="small" for="notes-' + esc(slug) + '">Kept with your progress in this browser (up to ' + MAX_NOTE + ' characters), saved as you type, and included in backups and the course-folder save. Never put passwords or other secrets here.</label>' +
      '<textarea id="notes-' + esc(slug) + '" data-notes="' + esc(slug) + '" maxlength="' + MAX_NOTE + '" rows="5">' + esc(notesOf(ctx.progress, slug)) + '</textarea></section>' +
      '<nav class="pager" aria-label="Lesson navigation">' + prevLink + toggle + nextLink + '</nav>';
  };

  views.mission = function (ctx, n) {
    const idx = ctx.idx, m = idx.byModule[n], doc = idx.A.docs[m.mission.doc];
    const split = splitSections(fillTables(doc.html, tablesOf(ctx.progress, 'mission:' + n), 'mission:' + n));
    const last = m.lessons[m.lessons.length - 1];
    return crumbs([['Roadmap', 'home'], [m.label, 'module/' + m.number], [m.mission.title, '']]) +
      '<header class="page-head"><p class="kicker">' + esc(m.label + ': ' + m.title) + ' · Mission</p><h1>' + esc(m.mission.title + ': ' + m.mission.assignment.replace(/\.$/, '')) + '</h1>' +
      '<p class="meta-line">Hands-on work, not auto-graded. Your hand-in goes to your portfolio.' + (m.mission.seeded ? ' ' + badge('fresh data each attempt', 'ok') : '') + '</p>' +
      sectionChips(split.sections) + '</header>' +
      '<article class="lesson mission">' + sectionCards(split.sections, [], null, { last: split.sections.length - 1, extra: function (heading) {
        return heading === 'What to hand in' ? { after: handinCard(ctx, m) } : null;
      } }) + '</article>' + attemptsCard(ctx, m) +
      '<nav class="pager" aria-label="Mission navigation">' + (last && last.doc ? link('lesson/' + last.slug, '← Lesson ' + esc(last.number), 'btn') : '') +
      link('module/' + m.number, esc(m.label) + ' page', 'btn') + link('portfolio', 'Portfolio →', 'btn primary') + '</nav>';
  };

  function docCrumbTrail(key) {
    const top = key.split('/')[0];
    const group = { 'Capstones': ['Portfolio', 'portfolio'], 'Lab_Toolkit': ['Library', 'library'], 'Reference_Library': ['Library', 'library'], 'Lessons': ['Roadmap', 'home'] }[top];
    if (key.indexOf('/Lab_Setup/') > 0) return [['PC & lab setup', 'lab']];
    return group ? [group] : [['Roadmap', 'home']];
  }
  views.doc = function (ctx, key) {
    const d = ctx.idx.A.docs[key];
    return crumbs(docCrumbTrail(key).concat([[d.title, '']])) +
      (key.indexOf('Capstones/') === 0 && d.text.indexOf(LEGACY_MARK) >= 0 ? '<p class="note">Legacy brief: this capstone has not been ported to the new course yet.</p>' : '') +
      readerCards(d.html);
  };
  // A long document (3 or more "## " parts) is shown as one card per part, so the page can fold them (boot: foldCards).
  function readerCards(html) {
    const split = splitSections(html);
    if (split.sections.length < 3) return '<article class="card reader">' + html + '</article>';
    return '<article class="reader-doc">' + (split.head.trim() ? '<div class="card reader reader-head">' + split.head + '</div>' : '') +
      split.sections.map(function (x, i) { return '<section class="card reader" id="sec-' + (i + 1) + '"><h2>' + x.headingHtml + '</h2>' + x.body + '</section>'; }).join('\n') +
      '</article>';
  }

  function docsUnder(A, prefix) {
    return Object.keys(A.docs).filter(function (k) { return k.indexOf(prefix) === 0; }).sort();
  }
  views.portfolio = function (ctx) {
    const idx = ctx.idx, A = idx.A;
    const caps = docsUnder(A, 'Capstones/');
    let h = '<header class="page-head"><p class="kicker">Portfolio</p><h1>Capstones and hand-ins</h1><p>What you build to show an employer: the capstone projects, and the hand-in from each module’s Mission.</p></header>';
    h += '<section class="card"><h2>Capstones</h2><ul class="doclist">' + caps.map(function (k) {
      const legacy = A.docs[k].text.indexOf(LEGACY_MARK) >= 0;
      return '<li>' + link(docRoute(k), esc(A.docs[k].title)) + (legacy ? ' ' + badge('legacy brief, port pending', 'muted') : '') + '</li>';
    }).join('') + '</ul></section>';
    const states = idx.modules.map(function (m) { return missionStatus(ctx.progress, m.number); });
    const handed = states.filter(function (x) { return x.state === 'handed in'; }).length;
    h += '<section class="card"><h2>Mission hand-ins: ' + handed + ' of ' + idx.modules.length + ' handed in</h2><p class="small">Each Mission&#39;s hand-in goes in its own folder in My_Work. Start an attempt and mark it handed in on the Mission page; the status below comes from your progress.</p>' +
      '<table class="progress handins"><tbody>' + idx.modules.map(function (m, i) {
        const x = states[i];
        return '<tr><th scope="row">' + link('mission/' + m.number, esc(m.mission.title + ': ' + m.mission.assignment)) + '</th><td>' +
          badge(x.state + (x.date ? ' ' + x.date : ''), x.state === 'handed in' ? 'ok' : x.state === 'in progress' ? '' : 'muted') +
          '</td><td><code>My_Work\\' + esc(handInFolder(m)) + '</code></td></tr>';
      }).join('') + '</tbody></table></section>';
    return h;
  };

  views.library = function (ctx) {
    const A = ctx.idx.A;
    let h = '<header class="page-head"><p class="kicker">Library</p><h1>Lab toolkit and references</h1><p>Linked as they are. Lab tool guides are under PC &amp; lab setup.</p></header>';
    for (const g of LIBRARY_GROUPS) {
      const keys = docsUnder(A, g[1]).filter(function (k) { return k.indexOf('/Lab_Setup/') < 0; });
      h += '<section class="card"><h2>' + esc(g[0]) + '</h2><ul class="doclist">' + keys.map(function (k) { return '<li>' + link(docRoute(k), esc(A.docs[k].title)) + '</li>'; }).join('') + '</ul></section>';
    }
    h += '<section class="card"><h2>Routes and exams</h2><ul class="doclist"><li>' + link('tracks', 'Role tracks: SOC analyst, IT or systems administrator, GRC analyst') + '</li><li>' + link('secplus', 'Security+ SY0-801 objective map and gaps') + '</li></ul></section>';
    return h;
  };

  // ------------------------------------------------------------------ search
  function searchCourse(idx, query, limit) {
    const words = String(query || '').toLowerCase().split(/\s+/).filter(function (w) { return w.length > 1; });
    if (!words.length) return [];
    const A = idx.A, out = [];
    if (!idx._search) {
      idx._search = Object.keys(A.docs).filter(function (k) { return SEARCH_ROOTS.some(function (r) { return k.indexOf(r) === 0; }); })
        .map(function (k) { return { key: k, title: A.docs[k].title, t: A.docs[k].title.toLowerCase(), x: A.docs[k].text.toLowerCase(), raw: A.docs[k].text }; });
    }
    for (const d of idx._search) {
      if (!words.every(function (w) { return d.t.indexOf(w) >= 0 || d.x.indexOf(w) >= 0; })) continue;
      let score = 0;
      for (const w of words) { if (d.t.indexOf(w) >= 0) score += 20; score += Math.min(10, d.x.split(w).length - 1); }
      const at = d.x.indexOf(words[0]);
      const from = Math.max(0, at - 80);
      const snippet = d.raw.slice(from, at + 160).replace(/[#*`>\[\]]/g, '').replace(/\([^)]*\.md[^)]*\)/g, '').replace(/\s+/g, ' ').trim();
      out.push({ key: d.key, title: d.title, route: idx.docRoutes[d.key] || docRoute(d.key), score: score, snippet: (from ? '...' : '') + snippet + '...' });
    }
    out.sort(function (a, b) { return b.score - a.score || (a.title < b.title ? -1 : 1); });
    const terms = (idx.C.glossary || []).filter(function (r) { const t = r[0].toLowerCase() + ' ' + r[1].toLowerCase(); return words.every(function (w) { return t.indexOf(w) >= 0; }); });
    return { docs: out.slice(0, limit || 50), total: out.length, terms: terms.slice(0, 20) };
  }
  views.search = function (ctx, q) {
    const r = searchCourse(ctx.idx, q, 50);
    let h = '<header class="page-head"><p class="kicker">Search</p><h1>Search the course</h1>' +
      '<form class="searchbox" data-search><label>Words to find <input type="search" name="q" value="' + esc(q || '') + '" placeholder="Try phishing, VLAN, hashing"></label><button class="btn primary" type="submit">Search</button></form>' +
      '<p class="small">Searches lessons, module overviews, Missions, capstones and the glossary.</p></header>';
    if (!q) return h;
    if (!r.total && !(r.terms && r.terms.length)) return h + '<p>No matches for “' + esc(q) + '”.</p>';
    if (r.terms && r.terms.length) {
      h += '<section class="card"><h2>Glossary</h2><dl class="glossary">' + r.terms.map(function (t) {
        return '<dt>' + inlineMd(t[0]) + '</dt><dd>' + inlineMd(t[1]) + ' ' + link('lesson/' + t[2], 'Lesson ' + esc(ctx.idx.bySlug[t[2]].number)) + '</dd>';
      }).join('') + '</dl></section>';
    }
    h += '<section class="card"><h2>' + plural(r.total, 'page') + (r.total > r.docs.length ? ' (top ' + r.docs.length + ' shown)' : '') + '</h2><ol class="results">' +
      r.docs.map(function (d) { return '<li>' + link(d.route, esc(d.title)) + '<p class="small">' + esc(d.snippet) + '</p></li>'; }).join('') + '</ol></section>';
    return h;
  };

  // ------------------------------------------------------------------ glossary and flashcards (built from every lesson's Key terms)
  views.glossary = function (ctx, arg) {
    const idx = ctx.idx, all = idx.C.glossary || [];
    const az = arg === 'az'; // glossary/az: every term A to Z; glossary/<module number>: one module; glossary: by module, each module folds
    const m = !az && arg && idx.byModule[arg] ? idx.byModule[arg] : null;
    const rows = m ? deckFor(idx, m.number) : all;
    const term = function (r, withLesson) {
      return '<div class="gterm" data-k="' + esc((plain(r[0]) + ' ' + plain(r[1])).toLowerCase()) + '"><dt>' + inlineMd(r[0]) + '</dt><dd>' + inlineMd(r[1]) +
        (withLesson ? ' ' + link('lesson/' + r[2], 'Lesson ' + esc(idx.bySlug[r[2]].number)) : '') + '</dd></div>';
    };
    const byLesson = function (list) { // terms under their lesson, in lesson order
      let out = '', head = '';
      for (const r of list) {
        const l = idx.bySlug[r[2]];
        if (r[2] !== head) { head = r[2]; out += '<dt class="letter lesson-head" data-letter>' + link('lesson/' + r[2], 'Lesson ' + esc(l.number) + ': ' + esc(l.title)) + '</dt>'; }
        out += term(r, false);
      }
      return out;
    };
    const lead = m ? 'The Key terms from every lesson of ' + esc(m.label + ': ' + m.title) + ', in lesson order.'
      : az ? 'Every term from every lesson’s Key terms list, A to Z, with the lesson that teaches it.'
      : 'Every term from every lesson’s Key terms list, grouped by module. Select a module’s title to open its terms, or type in Filter to search all of them.';
    let h = '<header class="page-head"><p class="kicker">Glossary</p><h1>' + rows.length + ' key terms' + (m ? ' in ' + esc(m.label) : az ? ', A to Z' : ', by module') + '</h1>' +
      '<p>' + lead + '</p>' +
      '<div class="gl-tools"><label class="filter">Show <select data-action="gl-module"><option value="all"' + (m || az ? '' : ' selected') + '>By module, in folding sections (' + all.length + ')</option>' +
      '<option value="az"' + (az ? ' selected' : '') + '>All terms, A to Z (' + all.length + ')</option>' +
      idx.modules.map(function (x) { return '<option value="' + esc(x.number) + '"' + (m && m.number === x.number ? ' selected' : '') + '>' + esc(x.label + ': ' + x.title) + ' (' + deckFor(idx, x.number).length + ')</option>'; }).join('') +
      '</select></label><label class="filter">Filter <input type="search" data-filter="glossary" placeholder="Type part of a term"></label></div></header>';
    if (m) return h + '<section class="card"><dl class="glossary">' + byLesson(rows) + '</dl></section>';
    if (!az) {
      return h + idx.modules.map(function (x) {
        const d = deckFor(idx, x.number);
        return d.length ? '<section class="card gl-mod" id="gl-' + esc(x.number) + '"><h2>' + esc(x.label + ': ' + x.title) + ' <span class="gl-count">' + plural(d.length, 'term') + '</span></h2>' +
          '<dl class="glossary">' + byLesson(d) + '</dl></section>' : '';
      }).join('');
    }
    h += '<section class="card"><dl class="glossary">';
    // Sort by the term's first letter or digit, ignoring case and leading punctuation, so code terms (ExecStart=, .gitignore) file under their letter
    const gkey = function (r) { return plain(r[0]).replace(/^[^A-Za-z0-9]+/, '').toLowerCase(); };
    const sorted = rows.map(function (r, i) { return { r: r, k: gkey(r), i: i }; }).sort(function (a, b) { return a.k < b.k ? -1 : a.k > b.k ? 1 : a.i - b.i; });
    let head = '';
    for (const x of sorted) {
      const first = x.k.charAt(0).toUpperCase();
      const L = /[A-Z]/.test(first) ? first : '#';
      if (L !== head) { head = L; h += '<dt class="letter" data-letter>' + esc(L) + '</dt>'; }
      h += term(x.r, true);
    }
    return h + '</dl></section>';
  };

  function deckFor(idx, deck) {
    const rows = idx.C.glossary || [];
    if (!deck || deck === 'all') return rows.slice();
    const m = idx.byModule[deck];
    if (!m) return [];
    const slugs = {};
    m.lessons.forEach(function (l) { slugs[l.slug] = true; });
    return rows.filter(function (r) { return slugs[r[2]]; }).sort(function (a, b) { return idx.bySlug[a[2]].global - idx.bySlug[b[2]].global; });
  }
  views.flashcards = function (ctx) {
    const idx = ctx.idx, fc = ctx.ui.fc;
    const cards = deckFor(idx, fc.deck);
    const order = fc.order && fc.order.length === cards.length ? fc.order : cards.map(function (_, i) { return i; });
    const i = Math.min(fc.i, Math.max(0, cards.length - 1));
    const card = cards[order[i]];
    let h = '<header class="page-head"><p class="kicker">Flashcards</p><h1>Recall the key terms</h1><p>Say the definition out loud, then flip. Built from every lesson’s Key terms list.</p>' +
      '<label class="filter">Deck <select data-action="fc-deck"><option value="all"' + (fc.deck === 'all' ? ' selected' : '') + '>All modules (' + (idx.C.glossary || []).length + ' cards)</option>' +
      idx.modules.map(function (m) { return '<option value="' + esc(m.number) + '"' + (fc.deck === m.number ? ' selected' : '') + '>' + esc(m.label + ': ' + m.title) + ' (' + deckFor(idx, m.number).length + ')</option>'; }).join('') +
      '</select></label></header>';
    if (!card) return h + '<p>This deck is empty.</p>';
    const l = idx.bySlug[card[2]];
    h += '<section class="card flashcard' + (fc.flipped ? ' flipped' : '') + '"><p class="kicker">Card ' + (i + 1) + ' of ' + cards.length + ' · Lesson ' + esc(l.number) + '</p>' +
      '<p class="fc-term">' + inlineMd(card[0]) + '</p>' +
      (fc.flipped ? '<p class="fc-def">' + inlineMd(card[1]) + '</p><p class="small">' + link('lesson/' + card[2], 'Open Lesson ' + esc(l.number + ': ' + l.title)) + '</p>' : '') +
      '<p class="actions"><button type="button" class="btn" data-action="fc-prev"' + (i === 0 ? ' disabled' : '') + '>← Previous</button>' +
      '<button type="button" class="btn primary" data-action="fc-flip">' + (fc.flipped ? 'Hide definition' : 'Flip') + '</button>' +
      '<button type="button" class="btn" data-action="fc-next"' + (i >= cards.length - 1 ? ' disabled' : '') + '>Next →</button>' +
      '<button type="button" class="btn" data-action="fc-shuffle">Shuffle</button></p>' +
      '<p class="small fc-help">Keyboard: F flips the card, the left and right arrow keys go back and forward.</p></section>';
    return h;
  };

  // ------------------------------------------------------------------ progress and backup
  views.progress = function (ctx) {
    const idx = ctx.idx, p = ctx.progress;
    const totalRead = idx.lessons.filter(function (l) { return isRead(p, l.slug); }).length;
    let h = '<header class="page-head"><p class="kicker">Progress &amp; backup</p><h1>' + totalRead + ' of ' + idx.lessons.length + ' lessons read</h1>' +
      '<p>Lessons read, your notes and your Mission attempts are kept in this browser. Export a backup file now and then. <b>Save to course folder</b> also writes them to <code>My_Work\\progress.json</code> and makes the 30 hand-in folders; if that file already exists, its progress is merged in first, so nothing in it is lost.</p>' +
      '<p class="small">' + plural(Object.keys(p.lessons).filter(function (s) { return p.lessons[s].notes; }).length, 'lesson') + ' with notes; ' +
      plural(idx.modules.filter(function (m) { return attemptsOf(p, m.number).length; }).length, 'Mission') + ' started; ' +
      idx.modules.filter(function (m) { return missionStatus(p, m.number).state === 'handed in'; }).length + ' handed in.</p>' +
      '<p class="actions"><button type="button" class="btn primary" data-action="save-folder">Save to course folder</button>' +
      '<button type="button" class="btn" data-action="export">Export progress file</button>' +
      '<label class="btn">Import progress file <input type="file" accept=".json,application/json" data-action="import" hidden></label>' +
      '<button type="button" class="btn" data-action="old-download">Download old progress</button>' +
      '<button type="button" class="btn danger" data-action="reset">Clear progress in this browser</button></p>' +
      '<p class="small">Download old progress saves every record the old app left in this browser as one file. The new app does not read it; it is your copy before the old app is removed.</p></header>';
    for (const part of idx.C.parts) {
      h += '<section class="card"><h2>' + esc(part.title) + '</h2><table class="progress"><tbody>' + part.modules.map(function (pm) {
        const m = idx.byModule[pm.number], st = moduleStats(m, p);
        return '<tr><th scope="row">' + link('module/' + m.number, esc(m.label + ': ' + m.title)) + '</th><td>' + st.read + ' of ' + st.total + '</td><td>' + bar(st) + '</td></tr>';
      }).join('') + '</tbody></table></section>';
    }
    const cps = idx.C.checkpoints || [];
    if (cps.length) h += '<section class="card"><h2>Checkpoints (practice only)</h2><table class="progress"><tbody>' + cps.map(function (c) {
      const sc = checkpointScore(p, c.number);
      return '<tr><th scope="row">' + link('checkpoint/' + c.number, esc(checkpointLabel(c))) + '</th><td>' + (sc ? 'best ' + sc.best + '%, last ' + sc.last + '%' : 'not taken') + '</td></tr>';
    }).join('') + '</tbody></table></section>';
    return h;
  };

  // ------------------------------------------------------------------ PC & lab setup (Phase 4 P3: what each module needs, from lab_tools.json needs, packages and tools)
  function validPcReport(raw, tools) {
    if (!raw || raw.schema !== 1 || raw.academy !== 'northstar' || !isFinite(Date.parse(raw.checkedAt)) || !raw.tools || typeof raw.tools !== 'object') return null;
    const out = { checkedAt: raw.checkedAt, tools: {}, hardware: {} };
    for (const t of tools) { const x = raw.tools[t.id]; if (x && typeof x.found === 'boolean') out.tools[t.id] = { found: x.found, method: typeof x.method === 'string' ? x.method.slice(0, 180) : '' }; }
    for (const k of ['ramGiB', 'cpuThreads', 'courseDiskFreeGiB']) { const v = raw.hardware && raw.hardware[k]; out.hardware[k] = typeof v === 'number' && isFinite(v) && v >= 0 && v < 1e7 ? v : null; }
    const vz = raw.hardware && raw.hardware.virtualizationReportedEnabled;
    out.hardware.virtualizationReportedEnabled = typeof vz === 'boolean' ? vz : null;
    return out;
  }
  function toolReadiness(t, report) {
    if (t.where === 'web') return { kind: 'manual', text: 'Online resource: open the guide; account access is not checked.' };
    if (t.where === 'guest') return { kind: 'manual', text: 'Verify inside your lab environment using the setup guide.' };
    if (!report) return { kind: 'unknown', text: 'PC check not run: open the Windows academy launcher.' };
    const r = report.tools[t.id];
    if (!r) return { kind: 'manual', text: 'Manual check needed for this tool.' };
    return r.found ? { kind: 'found', text: 'Detected on this Windows host. ' + r.method } : { kind: 'missing', text: 'Not detected on this Windows host. Check the setup guide; portable or custom installations may be missed.' };
  }
  // December 11, 2026 (security pass): only https links leave the app; anything else is shown as plain text, never a link
  function extLink(label, url) {
    if (!/^https:\/\/[^\s"'<>]+$/i.test(String(url || ''))) return '';
    return '<a class="btn" href="' + esc(url) + '" target="_blank" rel="noopener noreferrer">' + esc(label) + '</a>';
  }
  const SAFE_LAB_DOC = 'Reference_Library/Orientation/01_Safe_Lab_Setup.html';
  const PKG_SOURCE = {
    ubuntu: 'apt, Ubuntu 24.04', mozilla: "apt, from Mozilla's repository", wazuh: "apt, from Wazuh's repository", 'zeek-obs': "apt, from Zeek's repository",
    kali: 'apt, on the Kali lab VM', pypi: "pip, into the lesson's venv", psgallery: 'Install-Module, Windows lab VM', microsoft: 'wsl --install, on Windows', ollama: "Ollama's install script"
  };
  function labPage(idx, page) {   // [module, linked page name] for a lesson slug or "mission-N"
    if (page.indexOf('mission-') === 0) {
      const m = idx.byModule[page.slice(8)];
      if (!m) return [null, esc(page)];
      return [m, m.mission.doc ? link('mission/' + m.number, esc(m.mission.title)) : esc(m.mission.title)];
    }
    const l = idx.bySlug[page];
    if (!l) return [null, esc(page)];
    const t = 'Lesson ' + l.number + ': ' + l.title;
    return [l.module, l.doc ? link('lesson/' + l.slug, esc(t)) : esc(t)];
  }
  function firstNeeded(idx, page) {
    const r = labPage(idx, page);
    return 'First needed: ' + (r[0] ? esc(r[0].label) + ', ' : '') + r[1];
  }
  views.lab = function (ctx) {
    const idx = ctx.idx, lab = idx.C.lab, report = validPcReport(ctx.pc, lab.tools), now = ctx.now || Date.now();
    const byId = {};
    for (const t of lab.tools) byId[t.id] = t;
    let h = '<header class="page-head"><p class="kicker">PC &amp; lab setup</p><h1>What you need, module by module</h1>' +
      '<p>Almost every lab runs in WSL2 Ubuntu 24.04 as your ordinary user. Install only what the module you are on needs: the page named under each item has the exact command, explains it and says where it may run. Anything risky runs only in an isolated lab guest.</p>' +
      '<p class="actions">' + link(docRoute(SAFE_LAB_DOC), 'Read the safe lab setup guide', 'btn primary') + '</p></header>';
    h += '<section class="card lab-readiness"><h2>Local prerequisite check</h2>';
    if (report) {
      const age = Math.max(0, Math.floor((now - Date.parse(report.checkedAt)) / 3600000)), hw = report.hardware;
      const v = hw.virtualizationReportedEnabled;
      h += '<p>Windows launcher report. Checked ' + esc(new Date(report.checkedAt).toLocaleString()) + '. Report age: ' + age + ' hour(s).</p>' +
        '<p>RAM: ' + (hw.ramGiB == null ? 'unknown' : hw.ramGiB) + ' GiB · logical CPUs: ' + (hw.cpuThreads == null ? 'unknown' : hw.cpuThreads) + ' · free space on the course drive: ' + (hw.courseDiskFreeGiB == null ? 'unknown' : hw.courseDiskFreeGiB) + ' GiB.</p>' +
        '<p class="small">Firmware virtualization report: ' + (v === true ? 'enabled' : v === false ? 'not reported enabled; confirm in Task Manager or your hypervisor' : 'unavailable') + '. This does not prove that a VM or nested virtualization will start.</p>' +
        (age > 24 ? '<p class="warn-line">This report is more than a day old. Reopen the Windows launcher after installation or hardware changes.</p>' : '');
    } else {
      h += '<p>No local report yet. Close and reopen Northstar Mission Academy.exe in the course folder to check this Windows PC. Opening the HTML file alone cannot inspect installed software.</p>';
    }
    h += '<p class="small">The launcher checks selected installation registrations, standard executable locations, RAM, CPU count, virtualization reporting and free space. It does not run installers, inspect documents, probe networks, verify accounts or inspect VM contents, and it cannot see inside WSL2.</p>' +
      '<p class="actions">' + link(docRoute(lab.setupDoc), 'Read the shared VM and evidence guide', 'btn') + '</p></section>';
    h += '<section class="card lab-needs"><h2>Platforms and downloads</h2><p class="small">In the order the course first needs them.</p>';
    for (const n of lab.needs || []) {
      const t = n.tool && byId[n.tool];
      h += '<section class="lab-need"><h3>' + esc(n.name) + '</h3><p class="meta">' + firstNeeded(idx, n.first) + '</p><p>' + esc(n.what) + '</p>' +
        (n.url || t ? '<p class="actions">' + (t ? link(docRoute(t.doc), 'Setup guide', 'btn') : '') + ((n.url || (t && t.url)) ? extLink('Official page', n.url || t.url) : '') + '</p>' : '') + '</section>';
    }
    h += '</section>';
    const pk = lab.packages || [];
    h += '<section class="card lab-packages"><h2>Packages, module by module</h2><p class="small">' + plural(pk.length, 'package') +
      ' the lessons and Missions install, each under the module that first needs it. Install each once, with the command in the page named; later modules reuse it. apt packages go into WSL2 or the lab guest unless the source says otherwise.</p>';
    for (const m of idx.modules) {
      const ps = pk.filter(function (p) { return p.module === m.number; });
      if (!ps.length) continue;
      h += '<h3>' + esc(m.label + ': ' + m.title) + '</h3><ul class="lab-pkgs">' + ps.map(function (p) {
        return '<li><code>' + esc(p.name) + '</code> <span class="meta">(' + esc(PKG_SOURCE[p.source] || p.source) + ') in ' + labPage(idx, p.first)[1] + '</span></li>';
      }).join('') + '</ul>';
    }
    h += '</section>';
    h += '<section class="card"><h2>Tool guides and learning sources</h2><label class="filter">Find a tool <input type="search" data-filter="lab" placeholder="Try Packet Tracer, Wazuh, Python"></label><div class="tools">';
    for (const t of lab.tools) {
      const s = toolReadiness(t, report);
      h += '<section class="lab-tool" data-k="' + esc((t.name + ' ' + t.where).toLowerCase()) + '"><h3>' + esc(t.name) + '</h3>' +
        '<p class="lab-state ' + s.kind + '">' + (s.kind === 'found' ? '<span aria-hidden="true">✓ </span>' : s.kind === 'missing' ? '<span aria-hidden="true">✕ </span>' : '') + esc(s.text) + '</p>' +
        '<p class="lab-use">' + (t.first ? firstNeeded(idx, t.first) + '. ' : '') + esc(t.use || '') + '</p>' +
        '<p class="small">' + esc(t.limits) + '</p><p class="actions">' + link(docRoute(t.doc), 'Read setup &amp; verification', 'btn') +
        extLink(t.where === 'web' ? 'Official resource' : 'Official download route', t.url) + extLink('Official instructions', t.setup) + '</p></section>';
    }
    return h + '</div></section>';
  };

  // ------------------------------------------------------------------ Phase 5: role tracks and the Security+ map
  // Both come from course-v3.js (tracks, secplus), written by build.py from _authoring/build/tracks.json and
  // secplus_sy0-801.json. Lessons are looked up in the course index, so an unreleased or unwritten lesson shows its
  // badge and never a link.
  function hours(min) { return (Math.round(min / 6) / 10).toString(); }
  function lessonRef(idx, slug, extra) {
    const l = idx.bySlug[slug];
    if (!l) return esc(slug);
    const t = 'Lesson ' + l.number + ': ' + l.title + (extra ? ', ' + extra : '');
    return l.doc ? link('lesson/' + l.slug, esc(t)) : esc(t) + ' ' + badge(l.unreleased ? 'not yet released' : 'not yet written', 'muted');
  }
  views.tracks = function (ctx, id) {
    const idx = ctx.idx, list = idx.C.tracks || [], p = ctx.progress;
    const t = list.filter(function (x) { return x.id === id; })[0];
    if (!t) {
      return '<header class="page-head"><p class="kicker">Role tracks</p><h1>Choose a track</h1>' +
        '<p>A track is a shorter route through the same lessons, chosen for one kind of entry-level job. It keeps the lessons and Missions that job leans on and says plainly what it leaves out. It covers what it lists; it is not a qualification, and the whole course still teaches more.</p>' +
        '<p class="actions">' + link('secplus', 'Security+ SY0-801 map', 'btn') + '</p></header>' +
        list.map(function (x) {
          const read = x.lessons.filter(function (s) { return isRead(p, s); }).length;
          return '<section class="card"><h2>' + link('tracks/' + x.id, esc(x.title)) + '</h2><p>' + esc(x.summary) + '</p>' +
            '<p class="meta-line">' + x.count + ' lessons · about ' + hours(x.minutes) + ' hours · ' +
            plural(x.missions.filter(function (m) { return m.keep; }).length, 'Mission') + ' · NICE work roles: ' +
            x.roles.map(function (r) { return esc(r.name + ' (' + r.id + ')'); }).join(', ') + '</p>' +
            bar({ read: read, total: x.count, pct: Math.round(100 * read / x.count) }, read + ' of ' + x.count + ' track lessons read') +
            '<p class="actions">' + link('tracks/' + x.id, 'Open this track', 'btn primary') + '</p></section>';
        }).join('');
    }
    const inset = {}, kept = {};
    t.lessons.forEach(function (s) { inset[s] = true; });
    t.missions.forEach(function (m) { if (m.keep) kept[m.module] = true; });
    const read = t.lessons.filter(function (s) { return isRead(p, s); }).length;
    let h = crumbs([['Role tracks', 'tracks'], [t.title, null]]) +
      '<header class="page-head"><p class="kicker">Role track</p><h1>' + esc(t.title) + '</h1><p>' + esc(t.summary) + '</p>' +
      '<p class="meta-line">' + t.count + ' lessons · about ' + hours(t.minutes) + ' hours of reading and labs (the lessons\' own estimates added up) · aimed at the NICE work roles ' +
      t.roles.map(function (r) { return esc(r.name + ' (' + r.id + ')'); }).join(' and ') + ', named in Lesson 1.2.</p>' +
      bar({ read: read, total: t.count, pct: Math.round(100 * read / t.count) }, read + ' of ' + t.count + ' track lessons read') + '</header>';
    h += '<section class="card"><h2>Lessons and Missions, in order</h2><p class="small">Every lesson a lesson builds on comes earlier in the track. A Mission is kept only when every lesson it needs is in the track.</p>';
    for (const m of idx.modules) {
      const ls = m.lessons.filter(function (l) { return inset[l.slug]; });
      if (!ls.length) continue;
      h += '<h3>' + link('module/' + m.number, esc(m.label + ': ' + m.title)) + ' <span class="meta">' + ls.length + ' of ' + m.lessons.length + ' lessons</span></h3>' +
        '<ol class="lessons">' + ls.map(function (l) { return lessonRow(idx.bySlug[l.slug], p); }).join('') + (kept[m.number] ? missionRow(m) : '') + '</ol>';
    }
    h += '</section><section class="card"><h2>Missions</h2><ul class="doclist">' + t.missions.map(function (x) {
      const m = idx.byModule[x.module];
      return '<li>' + badge(x.keep ? 'kept' : 'not in this track', x.keep ? 'ok' : 'muted') + ' ' + esc(m ? m.mission.title : 'Mission ' + x.module) + '<p class="small">' + esc(x.note) + '</p></li>';
    }).join('') + '</ul></section>';
    h += '<section class="card"><h2>What this track skips</h2><ul class="doclist">' + t.skipped.map(function (x) {
      const m = idx.byModule[x.module];
      return '<li>' + (m ? link('module/' + m.number, esc(m.label + ': ' + m.title)) : esc(x.module)) + '<p class="small">' + esc(x.note) + '</p></li>';
    }).join('') + '</ul><p class="small">Modules the track keeps only part of show "k of n lessons" above; the rest of each is still there to read.</p></section>';
    return h;
  };
  const COVERAGE_BADGE = { full: 'ok', partial: 'draft', none: 'muted' };
  views.secplus = function (ctx) {
    const idx = ctx.idx, S = idx.C.secplus || {};
    if (!S.objectives) return '<header class="page-head"><h1>Security+ SY0-801 map</h1><p>The map is not in this copy of the course.</p></header>';
    const sum = S.summary, items = [];
    S.objectives.forEach(function (o) { o.items.forEach(function (it) { items.push(it); }); });
    const row = function (it) {
      return '<tr><td>' + esc(it.number) + '</td><td>' + esc(it.title) + '</td><td>' + badge(it.coverage, COVERAGE_BADGE[it.coverage]) + '</td><td>' +
        (it.sections.length ? '<ul class="secplus-refs">' + it.sections.map(function (s) { return '<li>' + lessonRef(idx, s.lesson, s.section) + '</li>'; }).join('') + '</ul>' : '') +
        (it.note ? '<p class="small">' + esc(it.note) + '</p>' : '') + '</td></tr>';
    };
    const head = '<thead><tr><th>Item</th><th>CompTIA heading</th><th>Coverage</th><th>Where the course teaches it</th></tr></thead>';
    let h = '<header class="page-head"><p class="kicker">Exam map</p><h1>Security+ SY0-801 objectives and this course</h1>' +
      S.notices.map(function (n) { return '<p>' + esc(n) + '</p>'; }).join('') +
      '<p class="small">Source: ' + esc(S.document) + ', read ' + esc(S.read) + '. ' + esc(S.coverageRule) + '</p>' +
      '<p class="actions">' + '<a class="btn" href="' + esc(S.source) + '" target="_blank" rel="noopener noreferrer">CompTIA Security+ V8 page</a>' + link('tracks', 'Role tracks', 'btn') + '</p></header>';
    h += '<section class="card"><h2>Summary</h2><p>' + sum.items + ' items under ' + sum.objectives + ' objectives: <b>' + sum.full + '</b> full, <b>' + sum.partial + '</b> partial, <b>' + sum.none + '</b> not covered.</p>' +
      '<table class="progress"><thead><tr><th>Domain</th><th>Exam weight</th><th>Full</th><th>Partial</th><th>None</th></tr></thead><tbody>' +
      S.domains.map(function (d) { const c = sum.domains[d.number]; return '<tr><td>' + esc(d.number + ' ' + d.title) + '</td><td>' + d.weight + '%</td><td>' + c.full + '</td><td>' + c.partial + '</td><td>' + c.none + '</td></tr>'; }).join('') + '</tbody></table></section>';
    const gaps = items.filter(function (it) { return it.coverage === 'none'; }).concat(items.filter(function (it) { return it.coverage === 'partial'; }));
    h += '<section class="card"><h2>Gaps</h2><p class="small">Items the course does not cover, then items it covers in part. Study these from another source until the course adds them.</p>' +
      '<table class="progress secplus">' + head + '<tbody>' + gaps.map(row).join('') + '</tbody></table></section>';
    for (const d of S.domains) {
      h += '<section class="card"><h2>' + esc(d.number + ' ' + d.title) + ' (' + d.weight + '%)</h2>';
      for (const o of S.objectives.filter(function (x) { return x.number.split('.')[0] + '.0' === d.number; })) {
        h += '<h3>' + esc(o.number + ' ' + o.title) + '</h3><table class="progress secplus">' + head + '<tbody>' + o.items.map(row).join('') + '</tbody></table>';
      }
      h += '</section>';
    }
    return h;
  };

  views.notfound = function (ctx, arg) {
    return '<header class="page-head"><h1>Page not found</h1><p>Nothing in the course matches “' + esc(arg) + '”.</p><p>' + link('home', 'Back to the roadmap', 'btn primary') + '</p></header>';
  };

  function attemptsCard(ctx, m) {
    const list = attemptsOf(ctx.progress, m.number), st = missionStatus(ctx.progress, m.number);
    const open = list.length && list[list.length - 1].status !== 'handed-in';
    return '<section class="card handin attempts"><p class="kicker">Your attempts</p><h2>' + esc(m.mission.title) + ': ' + esc(st.state) + '</h2>' +
      (list.length ? '<ol class="attempts">' + list.map(function (x, i) {
        return '<li>Attempt ' + (i + 1) + ', started ' + esc(x.started.slice(0, 10)) + (x.seed === null ? '' : ', seed <code>' + x.seed + '</code>') + ': ' + esc(x.status === 'handed-in' ? 'handed in' : 'started') + '</li>';
      }).join('') + '</ol>' : '<p class="small">No attempt recorded yet.</p>') +
      (m.mission.seeded ? '<p class="small">Each new attempt gets its own seed. Give that number to this Mission&#39;s generator with <code>--seed</code> so your data belongs to that attempt.</p>' : '') +
      '<p class="small">Put your hand-in files in <code>My_Work\\' + esc(handInFolder(m)) + '\\</code>. Use Progress &amp; backup, Save to course folder, to write your attempt record there too.</p>' +
      '<p class="actions"><button type="button" class="btn' + (open ? '' : ' primary') + '" data-action="mission-start" data-module="' + esc(m.number) + '">Start a new attempt</button>' +
      (open ? '<button type="button" class="btn primary" data-action="mission-handin" data-module="' + esc(m.number) + '">Mark latest attempt handed in</button>' : '') + '</p></section>';
  }
  function renderRoute(ctx, hash) {
    const r = parseRoute(ctx.idx, hash);
    return { route: r, html: views[r.view](ctx, r.arg) };
  }
  function titleFor(idx, r) {
    if (r.view === 'lesson') return 'Lesson ' + idx.bySlug[r.arg].number + ': ' + idx.bySlug[r.arg].title;
    if (r.view === 'module') return idx.byModule[r.arg].label + ': ' + idx.byModule[r.arg].title;
    if (r.view === 'mission') return idx.byModule[r.arg].mission.title;
    if (r.view === 'checkpoint') return checkpointLabel(idx.byCheckpoint[r.arg]);
    if (r.view === 'doc') return idx.A.docs[r.arg].title;
    if (r.view === 'notfound') return 'Page not found';
    const n = NAV.filter(function (x) { return x[0] === r.view; })[0];
    return n ? n[1] : 'Search';
  }

  // ------------------------------------------------------------------ the page (browser only)
  // academy-data.js and course-v3.js declare top-level consts: global names, but not window properties.
  function dataSources() {
    return {
      A: typeof ACADEMY !== 'undefined' ? ACADEMY : null,
      C: typeof COURSE_V3 !== 'undefined' ? COURSE_V3 : null
    };
  }
  function boot(doc, win) {
    const src = dataSources();
    if (!src.A || !src.C) { doc.getElementById('content').innerHTML = '<p>The course data did not load. Check that App/academy-data.js and App/course-v3.js are present.</p>'; return; }
    const idx = buildIndex(src.C, src.A);
    const ui = { fc: { deck: 'all', i: 0, flipped: false, order: null } };
    let progress = emptyProgress();
    try { progress = cleanProgress(JSON.parse(win.localStorage.getItem(PROGRESS_KEY) || 'null'), idx); } catch (e) { progress = emptyProgress(); }
    const content = doc.getElementById('content'), status = doc.getElementById('status');
    let lastHash = null;

    // Folding sections (December 11, 2026, Owner: pages were too long to scroll). Long pages show each card's heading
    // as a button with a Show / Hide label and a chevron; the first card starts open (glossary modules all start closed).
    // What the learner opens is kept per page for this visit, so Back returns to the page as it was left. The page HTML
    // the views build is unchanged: the folding is added here, on the real page only. Ctrl+F still finds text in a closed
    // section where the browser supports hidden="until-found" (it opens the section).
    const FOLD_VIEWS = { lesson: 1, mission: 1, doc: 1, glossary: 1, lab: 1, secplus: 1, library: 1, module: 1, tracks: 1, checkpoint: 1 };
    const foldOpen = {};
    const untilFound = !!(doc.documentElement && 'onbeforematch' in doc.documentElement);
    let foldSeq = 0;
    function kid(el, test) { return Array.prototype.filter.call(el.children || [], test)[0] || null; }
    function isH2(n) { return n.tagName === 'H2'; }
    function setFold(card, open, save) {
      const btn = card.querySelector('.fold-btn'), body = kid(card, function (n) { return n.classList.contains('fold-body'); });
      if (!btn || !body) return;
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      btn.querySelector('.fold-state').textContent = open ? 'Hide' : 'Show';
      if (open) body.removeAttribute('hidden'); else if (untilFound) body.setAttribute('hidden', 'until-found'); else body.hidden = true;
      card.classList.toggle('folded', !open);
      if (save) { const h = win.location.hash || '#home'; (foldOpen[h] = foldOpen[h] || {})[btn.getAttribute('data-fold')] = open; }
    }
    function foldCards(view) {
      if (!FOLD_VIEWS[view] || !content.querySelectorAll) return;
      const hash = win.location.hash || '#home';
      const cards = Array.prototype.filter.call(content.querySelectorAll('section.card'), function (c) {
        return !c.classList.contains('check') && !c.classList.contains('answers') && !!kid(c, isH2) && !c.closest('.fold-body');
      });
      if (cards.length < 3) return; // short pages stay as they are
      const saved = foldOpen[hash] || {};
      cards.forEach(function (card, i) {
        const h2 = kid(card, isH2);
        const body = doc.createElement('div');
        body.className = 'fold-body'; body.id = 'fold-' + (++foldSeq);
        let n = h2.nextSibling;
        while (n) { const nx = n.nextSibling; body.appendChild(n); n = nx; }
        // a concept's Section check card follows it on the page: it opens and closes with its concept
        while (card.nextElementSibling && card.nextElementSibling.matches('section.card.check')) body.appendChild(card.nextElementSibling);
        card.appendChild(body);
        const key = card.id || ('c' + i);
        const btn = doc.createElement('button');
        btn.type = 'button'; btn.className = 'fold-btn'; btn.setAttribute('aria-controls', body.id); btn.setAttribute('data-fold', key);
        const title = doc.createElement('span'); title.className = 'fold-title';
        while (h2.firstChild) title.appendChild(h2.firstChild);
        Array.prototype.slice.call(title.querySelectorAll('a')).forEach(function (a) { const sp = doc.createElement('span'); sp.innerHTML = a.innerHTML; a.parentNode.replaceChild(sp, a); });
        const state = doc.createElement('span'); state.className = 'fold-state';
        const chev = doc.createElement('span'); chev.className = 'chev'; chev.setAttribute('aria-hidden', 'true');
        btn.appendChild(chev); btn.appendChild(title); btn.appendChild(state);
        h2.appendChild(btn); h2.classList.add('fold-head'); card.classList.add('foldable');
        setFold(card, own(saved, key) ? saved[key] : (view !== 'glossary' && i === 0), false);
      });
      const tools = doc.createElement('div');
      tools.className = 'fold-tools';
      tools.innerHTML = '<p class="small">This page is split into sections. Select a section’s title to show or hide it.</p>' +
        '<button type="button" class="btn" data-action="fold-all" data-open="1">Show all sections</button>' +
        '<button type="button" class="btn" data-action="fold-all" data-open="0">Hide all sections</button>';
      cards[0].parentNode.insertBefore(tools, cards[0]);
    }
    function refold() { // after a filter is cleared: back to what the learner had open
      const saved = foldOpen[win.location.hash || '#home'] || {};
      content.querySelectorAll('.foldable').forEach(function (c, i) {
        const key = c.querySelector('.fold-btn').getAttribute('data-fold');
        c.hidden = false;
        setFold(c, own(saved, key) ? saved[key] : (!c.classList.contains('gl-mod') && i === 0), false);
      });
    }

    // Back and Forward (December 11, 2026, Owner): buttons at the left of the menu bar move through the pages this tab has
    // shown, like the browser's own arrows (Alt+Left / Alt+Right still work). Each page the app shows gets a place number in
    // its history entry, so the buttons know when there is nothing further back or forward, and Back returns to where
    // the page was scrolled.
    const histBack = doc.querySelector ? doc.querySelector('[data-hist="back"]') : null, histFwd = doc.querySelector ? doc.querySelector('[data-hist="forward"]') : null;
    const HIST_KEY = 'northstar-history-end';
    let histPos = 0, histEnd = 0;
    const scrollAt = {};
    function sess(k, v) { try { if (v === undefined) return win.sessionStorage.getItem(k); win.sessionStorage.setItem(k, String(v)); } catch (e) { return null; } return null; }
    function histUpdate() { // called at the start of each page change: true when this page was reached with Back or Forward
      const st = win.history && win.history.state;
      let traversal = false;
      if (st && typeof st.nsPos === 'number') {
        traversal = lastHash !== null; histPos = st.nsPos;
        histEnd = Math.max(histPos, Number(sess(HIST_KEY)) || 0);
      } else {
        histPos = lastHash === null ? 0 : histPos + 1; histEnd = histPos; sess(HIST_KEY, histEnd);
        try { win.history.replaceState({ nsPos: histPos }, '', win.location.href); } catch (e) { /* history entry kept as it is */ }
      }
      if (histBack) histBack.disabled = histPos <= 0;
      if (histFwd) histFwd.disabled = histPos >= histEnd;
      return traversal;
    }
    if (histBack) histBack.addEventListener('click', function () { if (histPos > 0) win.history.back(); });
    if (histFwd) histFwd.addEventListener('click', function () { if (histPos < histEnd) win.history.forward(); });
    win.addEventListener('scroll', function () { scrollAt[histPos] = win.scrollY || 0; }, { passive: true });
    try { if (win.history && 'scrollRestoration' in win.history) win.history.scrollRestoration = 'manual'; } catch (e) { /* not supported */ }

    // Accessibility pass (December 11, 2026): the message shows at the bottom of the screen (app.css .status) and
    // clears itself after a while, so it never stays over the page. role="status" still reads it to screen readers.
    let sayTimer = null;
    function say(msg) {
      status.textContent = msg;
      if (sayTimer) clearTimeout(sayTimer);
      sayTimer = msg ? setTimeout(function () { status.textContent = ''; sayTimer = null; }, 7000) : null;
      if (sayTimer && sayTimer.unref) sayTimer.unref(); // node (test_app) only: never holds the test run open
    }
    function reducedMotion() { return !!(win.matchMedia && win.matchMedia('(prefers-reduced-motion: reduce)').matches); }
    // Focus kept across a redraw of the same page (Mark as read, Flip, Next, Add row...): the page is rebuilt, so the
    // control that had focus is found again by what it does. Without this a keyboard user was sent back to the top.
    function focusKey(el) {
      if (!el || el === content || !content.contains || !content.contains(el)) return null;
      if (el.id) return { id: el.id };
      const attrs = ['data-action', 'data-quiz', 'data-slug', 'data-module', 'data-target', 'data-q', 'data-i', 'data-tbl'];
      const sel = el.tagName.toLowerCase() + attrs.filter(function (a) { return el.hasAttribute(a); }).map(function (a) { return '[' + a + '="' + String(el.getAttribute(a)).replace(/["\\]/g, '\\$&') + '"]'; }).join('');
      const all = Array.prototype.slice.call(content.querySelectorAll(sel));
      return { sel: sel, n: all.indexOf(el), fallback: el.getAttribute('data-action') };
    }
    function refocus(key) {
      if (!key) return;
      let el = key.id ? doc.getElementById(key.id) : (content.querySelectorAll(key.sel)[key.n] || null);
      if ((!el || el.disabled) && key.fallback) el = content.querySelector('[data-action="' + key.fallback + '"]:not([disabled])') || content.querySelector('[data-action^="fc-"]:not([disabled])');
      if (el && el.focus) el.focus({ preventScroll: true });
    }
    // A new page: focus goes to its main heading, so a screen reader says where you are and Tab starts from there.
    function focusPage() {
      const h = content.querySelector && content.querySelector('h1');
      if (h) { h.setAttribute('tabindex', '-1'); h.focus({ preventScroll: true }); } else content.focus({ preventScroll: true });
    }
    function store() {
      try { win.localStorage.setItem(PROGRESS_KEY, JSON.stringify(progress)); return true; } catch (e) { say('This browser refused to save progress. Export a backup file instead.'); return false; }
    }
    // Fill-in tables: read a table back from the page, save it, and the four buttons.
    function cellText(c) { return String(c.innerText !== undefined ? c.innerText : c.textContent).replace(/\r/g, '').replace(/\n+$/, ''); }
    function tblFrom(el) {
      const w = el.closest('.tbl');
      if (!w) return null;
      const id = w.getAttribute('data-tbl'), bar = id.lastIndexOf('|'), tb = w.querySelector('table');
      const h = Array.prototype.map.call(tb.querySelectorAll('thead th'), function (c) { return c.textContent.trim(); });
      const rows = Array.prototype.map.call(tb.querySelectorAll('tbody tr'), function (tr) {
        const r = Array.prototype.map.call(tr.children, cellText).slice(0, h.length);
        while (r.length < h.length) r.push('');
        return r;
      });
      return { id: id, scope: id.slice(0, bar), k: id.slice(bar + 1), h: h, rows: rows.length ? rows : [h.map(function () { return ''; })] };
    }
    function saveTbl(t) {
      const next = setTable(progress, t.scope, t.k, t.h, t.rows);
      if (!next) { say('This page\'s tables are full (' + MAX_TABLE_TEXT + ' characters, ' + MAX_TABLE_ROWS + ' rows a table). Shorten an entry or use your notes.'); return false; }
      progress = next;
      return store();
    }
    function focusTable(id) {
      const w = Array.prototype.filter.call(content.querySelectorAll('.tbl'), function (x) { return x.getAttribute('data-tbl') === id; })[0];
      const cells = w ? w.querySelectorAll('[data-cell]') : [];
      if (cells.length) cells[cells.length - 1].focus();
    }
    function tableAction(a, act) {
      const t = tblFrom(act);
      if (!t) return;
      ui.tbl = ui.tbl || {};
      if (a === 'tbl-reset') {
        if (win.confirm && !win.confirm('Clear your entries in this table and show the lesson\'s version again?')) return;
        progress = setTable(progress, t.scope, t.k, null, null); store(); delete ui.tbl[t.id]; say('Table cleared.'); render(true); return;
      }
      if (a === 'tbl-add') t.rows.push(t.h.map(function () { return ''; }));
      if (a === 'tbl-del') { if (t.rows.length < 2) { say('A table keeps at least one row.'); return; } t.rows.pop(); }
      ui.tbl[t.id] = true;
      if (saveTbl(t)) { render(true); if (a === 'tbl-add') focusTable(t.id); }
    }
    function ctx() { return { idx: idx, A: idx.A, progress: progress, ui: ui, pc: global.NORTHSTAR_PC_CHECK || null }; }
    // Key-term popout (Owner's S2 note: the native title tooltip is too small). The marks keep their title in the HTML
    // (pure render, tested); here the title moves to data-def so the browser's own tooltip does not show as well.
    let pop = null, pinned = null;
    function hidePop() { if (pop) pop.hidden = true; if (pinned) pinned.setAttribute('aria-expanded', 'false'); pinned = null; }
    function showPop(mk, pin) {
      if (!pop) { pop = doc.createElement('div'); pop.className = 'kt-pop'; pop.id = 'kt-pop'; pop.setAttribute('role', 'tooltip'); pop.hidden = true; doc.body.appendChild(pop); }
      if (pinned && pinned !== mk) pinned.setAttribute('aria-expanded', 'false');
      pop.innerHTML = '<p class="kt-term">' + esc(mk.textContent) + '</p><p class="kt-def">' + esc(mk.getAttribute('data-def') || '') + '</p>';
      pop.hidden = false;
      const r = mk.getBoundingClientRect(), vw = win.innerWidth || 800, w = Math.min(pop.offsetWidth || 360, vw - 16);
      pop.style.top = Math.round(r.bottom + (win.scrollY || 0) + 8) + 'px';
      pop.style.left = Math.round(Math.max(8, Math.min(r.left + (win.scrollX || 0), (win.scrollX || 0) + vw - w - 8))) + 'px';
      if (pin) { pinned = mk; mk.setAttribute('aria-expanded', 'true'); }
    }
    function readyMarks() {
      if (!content.querySelectorAll) return;
      content.querySelectorAll('mark.kt[title]').forEach(function (mk) {
        mk.setAttribute('data-def', mk.getAttribute('title')); mk.removeAttribute('title');
        mk.setAttribute('tabindex', '0'); mk.setAttribute('role', 'button'); mk.setAttribute('aria-expanded', 'false'); mk.setAttribute('aria-describedby', 'kt-pop');
      });
    }
    // S7-17 (Owner, after human run 1): a Copy button on every code block, so a template or a command needs no hand selection.
    // The button sits in a wrapper beside the pre, never inside it, so its own label is never part of what is copied.
    function copyFallback(text) {
      const ta = doc.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', '');
      ta.style.position = 'fixed'; ta.style.left = '-9999px'; doc.body.appendChild(ta); ta.select();
      let ok = false;
      try { ok = !!(doc.execCommand && doc.execCommand('copy')); } catch (e) { ok = false; }
      ta.remove(); return ok;
    }
    function copyText(text, done) {
      const nav = win.navigator;
      if (nav && nav.clipboard && nav.clipboard.writeText) { nav.clipboard.writeText(text).then(function () { done(true); }, function () { done(copyFallback(text)); }); return; }
      done(copyFallback(text));
    }
    function readyCopy() {
      if (!content.querySelectorAll) return;
      content.querySelectorAll('pre').forEach(function (pre) {
        if (pre.parentNode && pre.parentNode.classList && pre.parentNode.classList.contains('copy-wrap')) return;
        const wrap = doc.createElement('div'); wrap.className = 'copy-wrap';
        pre.parentNode.insertBefore(wrap, pre); wrap.appendChild(pre);
        const b = doc.createElement('button'); b.type = 'button'; b.className = 'copy-btn'; b.textContent = 'Copy';
        b.setAttribute('aria-label', 'Copy this block to the clipboard');
        b.addEventListener('click', function (ev) {
          ev.preventDefault(); ev.stopPropagation();
          const text = String(pre.textContent).replace(/\r/g, '').replace(/\n$/, '');
          copyText(text, function (ok) {
            b.textContent = ok ? 'Copied' : 'Select and press Ctrl+C';
            say(ok ? 'Copied to the clipboard.' : 'This browser blocked copying: select the text and press Ctrl+C.');
            setTimeout(function () { b.textContent = 'Copy'; }, 2000);
          });
        });
        wrap.appendChild(b);
      });
    }
    function render(keepScroll) {
      const hash = win.location.hash || '#home';
      const traversal = hash !== lastHash ? histUpdate() : false;
      const out = renderRoute(ctx(), hash);
      const keep = keepScroll ? focusKey(doc.activeElement) : null;
      hidePop();
      content.innerHTML = out.html;
      foldCards(out.route.view);
      if (content.setAttribute) content.setAttribute('data-view', out.route.view); // app.css: reading width for lessons, Missions, documents
      // app.css hides the empty progress bars until the learner has read at least one lesson
      if (content.setAttribute) content.setAttribute('data-started', Object.keys(progress.lessons || {}).some(function (k) { return isRead(progress, k); }) ? 'yes' : 'no');
      readyMarks();
      readyCopy();
      doc.title = titleFor(idx, out.route) + ' · Northstar Mission Academy';
      const navKey = { module: 'home', lesson: 'home', mission: 'home', checkpoint: 'home' }[out.route.view] || out.route.view;
      doc.querySelectorAll('[data-nav]').forEach(function (a) { a.setAttribute('aria-current', a.getAttribute('data-nav') === navKey ? 'page' : 'false'); });
      // the menu scrolls sideways on narrow screens: keep the current page's link in view
      const cur = doc.querySelector ? doc.querySelector('[data-nav][aria-current="page"]') : null, strip = cur && cur.parentNode;
      if (strip && strip.scrollWidth > strip.clientWidth && cur.offsetLeft !== undefined) {
        const left = cur.offsetLeft - strip.offsetLeft;
        if (left < strip.scrollLeft || left + cur.offsetWidth > strip.scrollLeft + strip.clientWidth - 40) strip.scrollLeft = Math.max(0, left - 16);
      }
      const box = doc.getElementById('header-search');
      if (box && out.route.view !== 'search') box.value = '';
      // On the first page of a visit focus stays at the top of the page, so Tab reaches the skip link, search and menu first.
      if (!keepScroll && hash !== lastHash) { win.scrollTo(0, traversal ? (scrollAt[histPos] || 0) : 0); if (lastHash !== null) focusPage(); }
      else if (keep) refocus(keep);
      lastHash = hash;
    }
    function quizForm(id) { return Array.prototype.filter.call(content.querySelectorAll('form[data-quiz]'), function (f) { return f.getAttribute('data-quiz') === id; })[0] || null; }
    function submitQuiz(id) {
      const form = quizForm(id), resps = {};
      if (!form) return;
      form.querySelectorAll('[data-i]').forEach(function (el) {
        const i = el.getAttribute('data-i');
        if (el.type === 'radio') { if (el.checked) resps[i] = el.value; } else resps[i] = el.value;
      });
      const r = submitBlock(idx, progress, ui, id, resps);
      if (r.saved !== null) { progress = r.progress; if (store()) say((id.charAt(0) === 'm' ? 'Module test' : id.charAt(0) === 'c' ? 'Checkpoint' : 'Lesson checks') + ' score saved: ' + r.saved + '%.'); }
      else if (r.remaining) say('Checked. Submit the other ' + plural(r.remaining, 'check block') + ' on this page to save a lesson score.');
      else say('Checked.');
      render(true);
      const again = quizForm(id), score = again && again.querySelector && again.querySelector('.qscore');
      if (score && score.focus) { score.setAttribute('tabindex', '-1'); score.focus({ preventScroll: true }); } // read out the result; Tab goes on to Try again
      if (again && again.scrollIntoView) again.scrollIntoView({ block: 'nearest' });
    }
    function draftQuiz(t) { // keeps typed answers when the page re-renders (e.g. after another block is checked)
      const q = t.getAttribute && t.getAttribute('data-q');
      if (!q) return false;
      ui.quiz = ui.quiz || {};
      const st = ui.quiz[q] = ui.quiz[q] || { resp: {} };
      if (!st.done) st.resp[t.getAttribute('data-i')] = t.value;
      return true;
    }
    function go(route) { if (win.location.hash === '#' + route) render(); else win.location.hash = route; }
    function download(name, text) {
      const url = win.URL.createObjectURL(new win.Blob([text], { type: 'application/json' })), dl = doc.createElement('a');
      dl.href = url; dl.download = name; doc.body.appendChild(dl); dl.click(); dl.remove();
      setTimeout(function () { win.URL.revokeObjectURL(url); }, 1000);
    }
    function idb(mode, fn) { // the chosen course folder is remembered in IndexedDB (the browser asks again after a restart)
      return new Promise(function (res) {
        if (!win.indexedDB) { res(null); return; }
        const rq = win.indexedDB.open('northstar-app-v4', 1);
        rq.onupgradeneeded = function () { rq.result.createObjectStore('handles'); };
        rq.onerror = function () { res(null); };
        rq.onsuccess = function () {
          const db = rq.result, tx = db.transaction('handles', mode), r = fn(tx.objectStore('handles'));
          tx.oncomplete = function () { db.close(); res(r.result || null); };
          tx.onerror = tx.onabort = function () { db.close(); res(null); };
        };
      });
    }
    async function courseWork() {
      let root = await idb('readonly', function (st) { return st.get('course'); });
      if (root && root.requestPermission && (await root.requestPermission({ mode: 'readwrite' })) !== 'granted') root = null;
      if (!root) {
        if (!win.showDirectoryPicker) throw Error('This browser cannot write to folders. Use Export progress file instead.');
        root = await win.showDirectoryPicker({ id: 'northstar-course', mode: 'readwrite' });
      }
      const work = await myWorkDir(root);
      await idb('readwrite', function (st) { return st.put(root, 'course'); });
      return work;
    }

    doc.addEventListener('click', function (e) {
      const fb = e.target.closest('.fold-btn');
      if (fb) { setFold(fb.closest('.foldable'), fb.getAttribute('aria-expanded') !== 'true', true); return; }
      const mk = e.target.closest('mark.kt');
      if (mk) { if (pinned === mk) hidePop(); else showPop(mk, true); return; }
      if (pinned && !e.target.closest('.kt-pop')) hidePop();
      const act = e.target.closest('[data-action]');
      if (act && act.tagName !== 'SELECT' && act.tagName !== 'INPUT') {
        const a = act.getAttribute('data-action');
        if (a === 'fold-all') {
          content.querySelectorAll('.foldable').forEach(function (c) { if (!c.hidden) setFold(c, act.getAttribute('data-open') === '1', true); });
          say(act.getAttribute('data-open') === '1' ? 'All sections shown.' : 'All sections hidden.');
          return;
        }
        if (a === 'scroll') {
          const t = doc.getElementById(act.getAttribute('data-target'));
          const fc = t && t.closest('.foldable');
          if (fc && fc.classList.contains('folded')) setFold(fc, true, true);
          if (t) { t.scrollIntoView({ block: 'start', behavior: reducedMotion() ? 'auto' : 'smooth' }); t.setAttribute('tabindex', '-1'); t.focus({ preventScroll: true }); }
          return;
        }
        if (a === 'toggle-read') {
          const slug = act.getAttribute('data-slug');
          progress = setRead(progress, slug, !isRead(progress, slug));
          if (store()) say(isRead(progress, slug) ? 'Marked read.' : 'Marked unread.');
          render(true); return;
        }
        if (a === 'quiz-submit') { submitQuiz(act.getAttribute('data-quiz')); return; }
        if (a.indexOf('tbl-') === 0) { tableAction(a, act); return; }
        if (a === 'quiz-reset') {
          const qid = act.getAttribute('data-quiz');
          if (ui.quiz) delete ui.quiz[qid];
          render(true);
          const first = Array.prototype.filter.call(content.querySelectorAll('[data-q]'), function (x) { return x.getAttribute('data-q') === qid; })[0];
          if (first) first.focus(); // back to the first question of that block
          return;
        }
        if (a === 'fc-flip') { ui.fc.flipped = !ui.fc.flipped; render(true); return; }
        if (a === 'fc-next') { ui.fc.i++; ui.fc.flipped = false; render(true); return; }
        if (a === 'fc-prev') { ui.fc.i = Math.max(0, ui.fc.i - 1); ui.fc.flipped = false; render(true); return; }
        if (a === 'fc-shuffle') {
          const n = deckFor(idx, ui.fc.deck).length, o = [];
          for (let i = 0; i < n; i++) o.push(i);
          for (let i = n - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); const t = o[i]; o[i] = o[j]; o[j] = t; }
          ui.fc.order = o; ui.fc.i = 0; ui.fc.flipped = false; render(true); return;
        }
        if (a === 'export') { download('Northstar-Progress-v4.json', exportProgress(progress)); say('Progress file downloaded.'); return; }
        if (a === 'old-download') {
          let dump;
          try { dump = oldProgressDump(win.localStorage, new Date().toISOString()); } catch (err) { say('This browser would not let the app read its old records.'); return; }
          if (!dump.count) { say('No old app records found in this browser.'); return; }
          download('Northstar-Old-Browser-Progress.json', JSON.stringify(dump.file, null, 2) + '\n'); say('Downloaded ' + plural(dump.count, 'old record') + '.'); return;
        }
        if (a === 'mission-start' || a === 'mission-handin') {
          const n = act.getAttribute('data-module'), m = idx.byModule[n];
          if (!m) return;
          if (a === 'mission-start') {
            const seed = m.mission.seeded ? Math.floor(Math.random() * 1000000) : null;
            progress = startAttempt(progress, n, seed, new Date().toISOString());
            if (store()) say('Attempt started' + (seed === null ? '.' : ' with seed ' + seed + '.'));
          } else { progress = handInLatest(progress, n); if (store()) say('Marked handed in.'); }
          render(true); return;
        }
        if (a === 'save-folder') {
          act.disabled = true; say('Saving to the course folder...');
          courseWork().then(function (work) { return saveProgressToFolder(work, progress, idx, win.navigator && win.navigator.locks); })
            .then(function (r) { progress = r.progress; store(); say((r.unchanged ? 'Course folder was already up to date' : 'Saved My_Work\\progress.json and checked it') + '; ' + r.folders + ' hand-in folders ready.' +
              (r.pages ? ' Your tables and notes: ' + WORK_PAGE + ' in ' + plural(r.pages, 'module folder') + '.' : '') +
              (r.handins ? ' Mission hand-ins written: ' + r.handins + '.' : '')); render(true); })
            .catch(function (err) { act.disabled = false; say(err && err.name === 'AbortError' ? 'Save canceled. Your progress is unchanged.' : 'Not saved: ' + (err && err.message)); });
          return;
        }
        if (a === 'reset') {
          if (win.confirm('Clear lessons read, notes and Mission attempts in this browser? Export a backup first if you want to keep them. The course-folder copy is not touched.')) { progress = emptyProgress(); store(); say('Progress cleared.'); render(true); }
          return;
        }
      }
      const link = e.target.closest('a');
      if (!link || link.target === '_blank') return;
      let key = link.getAttribute('data-doc');
      if (!key) {
        const href = link.getAttribute('href') || '';
        // <base href="App/"> makes a bare "#x" link load App/#x (the folder), so hash links are routed here.
        if (href.charAt(0) === '#') {
          e.preventDefault();
          if (href === '#content') { content.focus(); return; }
          go(href.slice(1) || 'home'); return;
        }
        if (!href || /^[a-z]+:/i.test(href)) return;
        const url = new win.URL(href, doc.baseURI), base = new win.URL('../', doc.baseURI);
        if (url.href.indexOf(base.href) !== 0) return;
        key = decodeURIComponent(url.pathname.slice(base.pathname.length)).replace(/\.md$/, '.html');
      }
      const route = routeOfDoc(idx, key);
      if (route) { e.preventDefault(); go(route); }
    });
    doc.addEventListener('change', function (e) {
      const a = e.target.getAttribute && e.target.getAttribute('data-action');
      if (draftQuiz(e.target)) return;
      if (a === 'gl-module') { go(e.target.value === 'all' ? 'glossary' : 'glossary/' + encodeURIComponent(e.target.value)); return; }
      if (a === 'fc-deck') { ui.fc = { deck: e.target.value, i: 0, flipped: false, order: null }; render(true); }
      if (a === 'import') {
        const f = e.target.files && e.target.files[0];
        if (!f) return;
        if (f.size > MAX_PROGRESS_BYTES) { say('That file is too large to be a progress backup.'); return; }
        const reader = new win.FileReader();
        reader.onload = function () {
          const r = importProgress(reader.result, idx);
          if (r.error) { say(r.error); return; }
          progress = mergeProgress(progress, r.progress);
          if (store()) say('Imported and merged: ' + plural(Object.keys(r.progress.lessons).length, 'lesson') + ' and ' + plural(Object.keys(r.progress.modules).length, 'module') + ' with saved progress in the file.');
          render(true);
        };
        reader.readAsText(f);
      }
    });
    doc.addEventListener('input', function (e) {
      if (e.target.closest && e.target.closest('[data-cell]')) { const t = tblFrom(e.target); if (t) saveTbl(t); return; }
      const hi = e.target.getAttribute && e.target.getAttribute('data-handin');
      if (hi) {
        const bar = hi.lastIndexOf('|'), next = setHandin(progress, hi.slice(0, bar), hi.slice(bar + 1), e.target.value);
        if (!next) { say('This hand-in is full (' + MAX_HANDIN_TEXT + ' characters). Shorten a box; long outputs can stay in your lab folder.'); return; }
        progress = next; store(); return;
      }
      if (draftQuiz(e.target)) return;
      const ns = e.target.getAttribute && e.target.getAttribute('data-notes');
      if (ns && idx.bySlug[ns]) { progress = setNotes(progress, ns, e.target.value); store(); return; }
      const f = e.target.getAttribute && e.target.getAttribute('data-filter');
      if (!f) return;
      const q = e.target.value.trim().toLowerCase();
      const sel = f === 'glossary' ? '.gterm' : '.lab-tool';
      content.querySelectorAll(sel).forEach(function (row) { row.hidden = !!q && row.getAttribute('data-k').indexOf(q) < 0; });
      if (f === 'glossary') content.querySelectorAll('[data-letter]').forEach(function (d) { d.hidden = !!q; });
      if (!q) refold();
      else content.querySelectorAll('.foldable').forEach(function (c) {
        const hit = Array.prototype.some.call(c.querySelectorAll(sel), function (row) { return !row.hidden; });
        if (c.classList.contains('gl-mod')) c.hidden = !hit;
        if (hit) setFold(c, true, false);
      });
      const shown = Array.prototype.filter.call(content.querySelectorAll(sel), function (row) { return !row.hidden; }).length;
      say(q ? plural(shown, f === 'glossary' ? 'term matches' : 'tool matches', f === 'glossary' ? 'terms match' : 'tools match') + ' "' + e.target.value.trim() + '".' : '');
    });
    doc.addEventListener('submit', function (e) {
      const form = e.target;
      if (form.hasAttribute('data-quiz')) { e.preventDefault(); submitQuiz(form.getAttribute('data-quiz')); return; }
      if (!form.hasAttribute('data-search')) return;
      e.preventDefault();
      const q = form.querySelector('input[type=search]').value.trim();
      if (q) go('search/' + encodeURIComponent(q));
    });
    doc.addEventListener('mouseover', function (e) { const mk = e.target.closest && e.target.closest('mark.kt'); if (mk && !pinned) showPop(mk, false); });
    doc.addEventListener('mouseout', function (e) { const mk = e.target.closest && e.target.closest('mark.kt'); if (mk && !pinned && pop) pop.hidden = true; });
    doc.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') { hidePop(); return; }
      // Flashcards: F flips, arrows move (not while typing in a box or choosing in a list).
      const tag = e.target && e.target.tagName;
      if (!e.ctrlKey && !e.altKey && !e.metaKey && tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT' && content.querySelector && content.querySelector('.flashcard')) {
        const fk = { f: 'fc-flip', F: 'fc-flip', ArrowLeft: 'fc-prev', ArrowRight: 'fc-next' }[e.key];
        const b = fk && content.querySelector('[data-action="' + fk + '"]:not([disabled])');
        if (b) { e.preventDefault(); b.click(); return; }
      }
      const mk = e.target.closest && e.target.closest('mark.kt');
      if (mk && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); if (pinned === mk) hidePop(); else showPop(mk, true); }
    });
    win.addEventListener('hashchange', function () { render(); });
    doc.addEventListener('beforematch', function (e) { const c = e.target.closest && e.target.closest('.foldable'); if (c) setFold(c, true, true); }, true);
    // Audit November 19, 2026: another window of the course saved progress (windows of one browser profile share this
    // storage). Take its copy, so the next change here does not overwrite that window's work with an older record.
    win.addEventListener('storage', function (e) {
      if (e.key !== PROGRESS_KEY) return;
      try { progress = cleanProgress(JSON.parse(e.newValue || 'null'), idx); } catch (err) { return; }
      say('Progress updated from another window of the course.'); render(true);
    });
    render();
  }

  const api = {
    PROGRESS_KEY: PROGRESS_KEY, NAV: NAV, esc: esc, buildIndex: buildIndex, parseRoute: parseRoute, routeOfDoc: routeOfDoc,
    emptyProgress: emptyProgress, cleanProgress: cleanProgress, mergeProgress: mergeProgress, setRead: setRead, isRead: isRead,
    MAX_PROGRESS_BYTES: MAX_PROGRESS_BYTES, MAX_NOTE: MAX_NOTE, MAX_ATTEMPTS: MAX_ATTEMPTS, setNotes: setNotes, notesOf: notesOf,
    startAttempt: startAttempt, handInLatest: handInLatest, attemptsOf: attemptsOf, missionStatus: missionStatus, handInFolder: handInFolder,
    exportProgress: exportProgress, importProgress: importProgress, oldProgressDump: oldProgressDump, safeWrite: safeWrite,
    saveProgressToFolder: saveProgressToFolder, myWorkDir: myWorkDir,
    cleanTables: cleanTables, mergeTables: mergeTables, tablesOf: tablesOf, setTable: setTable, fillTables: fillTables, tableHeader: tableHeader,
    isFillIn: isFillIn, tableHtml: tableHtml, moduleWork: moduleWork, moduleWorkPage: moduleWorkPage,
    cleanHandin: cleanHandin, mergeHandin: mergeHandin, handinOf: handinOf, setHandin: setHandin, handinItems: handinItems, handinFile: handinFile,
    handinMarkdown: handinMarkdown, handinCard: handinCard, MAX_HANDIN_TEXT: MAX_HANDIN_TEXT,
    MAX_TABLE_TEXT: MAX_TABLE_TEXT, MAX_TABLE_ROWS: MAX_TABLE_ROWS, MAX_TABLE_COLS: MAX_TABLE_COLS, WORK_PAGE: WORK_PAGE,
    moduleStats: moduleStats, nextLesson: nextLesson, splitSections: splitSections, dropBuildNav: dropBuildNav,
    highlightTerms: highlightTerms, termNeedles: termNeedles, searchCourse: searchCourse, deckFor: deckFor,
    normalize: normalize, gradeItem: gradeItem, scoreBlock: scoreBlock, lessonBlocks: lessonBlocks, moduleBlock: moduleBlock, checkpointBlock: checkpointBlock, setCheckpointScore: setCheckpointScore, checkpointScore: checkpointScore, partLabel: partLabel, partKey: partKey,
    submitBlock: submitBlock, setQuizScore: setQuizScore, setTestScore: setTestScore, quizBlock: quizBlock, sectionCards: sectionCards,
    validPcReport: validPcReport, toolReadiness: toolReadiness, extLink: extLink, views: views, renderRoute: renderRoute, titleFor: titleFor, boot: boot, dataSources: dataSources
  };
  global.NorthstarApp = api;
  if (typeof document !== 'undefined' && typeof window !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { boot(document, window); });
    else boot(document, window);
  }
})(typeof window !== 'undefined' ? window : this);
