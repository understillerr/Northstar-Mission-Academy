/* Northstar Mission Academy: app shell (Phase 3).
   Reads ACADEMY (academy-data.js: docs), COURSE_V3 (course-v3.js: parts > modules > lessons, glossary, lab tools)
   and, when the launcher wrote it, NORTHSTAR_PC_CHECK (Local/pc-readiness.js).
   Everything above boot() is pure: it takes data and returns HTML strings, so test_app.py can run it in node.
   boot() is the only part that touches the page. */
(function (global) {
  'use strict';

  const PROGRESS_KEY = 'northstar-progress-v4';
  const MAX_PROGRESS_BYTES = 10000000; // export / import / course-folder file cap (raised to 8000000 for tables and hand-ins, and on December 31, 2026 for answers)
  const PARTS_KEY = 'northstar-progress-v4-parts'; // copy of the parts that Release 13 and older do not know, see readRecord
  const MAX_ANSWER = 2000;            // characters of a written answer (a self-check box)
  const MAX_SHORT = 300;              // characters of any other typed answer
  const MAX_NOTE = 3000;              // characters per lesson note (worst case for 191 lessons stays under the cap)
  const MAX_TABLE_TEXT = 6000;        // characters of filled-in table cells per lesson or Mission page (all its tables)
  const MAX_TABLE_ROWS = 60;          // rows per filled-in table
  const MAX_TABLE_COLS = 12;          // columns per filled-in table
  const MAX_HANDIN_TEXT = 24000;      // characters of written hand-in per Mission (all its boxes)
  const WORK_PAGE = 'My_tables_and_notes.html'; // written into each module's hand-in folder by Save to course folder
  const PREVIOUS_FILE = 'progress.previous.json'; // in My_Work: the progress.json that the last save replaced
  const MAX_SAVES = 50;               // ids of folder saves that progress.json remembers
  const MAX_ATTEMPTS = 50;            // Mission attempts kept per module (latest)
  const ATTEMPT_STATUS = ['started', 'handed-in'];
  const SEARCH_ROOTS = ['Lessons/', 'Capstones/'];
  const LIBRARY_GROUPS = [
    ['Lab toolkit', 'Lab_Toolkit/'],
    ['Reference library', 'Reference_Library/']
  ];
  const LEGACY_MARK = String.fromCharCode(0x2014); // legacy capstone briefs still carry em dashes; ported ones do not
  // The menu (December 23, 2026): nine page links in four groups; Start_Here.html holds the same groups in the same order.
  const NAV_GROUPS = [
    ['Learn', [['home', 'Roadmap'], ['tracks', 'Role tracks'], ['secplus', 'Security+ map']]],
    ['Practice', [['flashcards', 'Flashcards'], ['lab', 'PC & lab setup']]],
    ['My work', [['portfolio', 'Portfolio'], ['progress', 'Progress & backup']]],
    ['Reference', [['library', 'Library'], ['glossary', 'Glossary']]]
  ];
  const NAV = NAV_GROUPS.reduce(function (a, g) { return a.concat(g[1]); }, []);
  // One line per part on the Roadmap: what the learner can do after it. Keyed by the part's title in the curriculum map.
  const PART_GOALS = {
    'Start here': 'Do the everyday IT support work that security jobs build on.',
    'Foundations': 'Understand computers, networks, Linux, Windows, scripting and encryption.',
    'Core security': 'Control who gets in, recognize common attacks and design systems that hold up.',
    'Defensive operations': 'Spot attacks in logs, investigate them, respond and close the gaps they used.',
    'Building and testing securely': 'Build and test software safely, run authorized security tests, and protect cloud, containers and data.',
    'Specialist depth and professional practice': 'Take malware apart safely, do governance and risk work, and finish your portfolio.',
    'Electives': 'Optional: AI security, specialist environments, and attacks paired with their defenses.'
  };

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
    // December 12, 2026: every capstone gets a write-up like the Missions (route writeup/c<N>; capstoneOf reads its brief)
    const capstones = [], byWriteup = {};
    modules.forEach(function (m) { if (m.mission.doc) byWriteup[m.number] = m; });
    Object.keys((A && A.docs) || {}).sort().forEach(function (k) {
      const cap = /^Capstones\/\d+_[^/]+\.html$/.test(k) ? capstoneOf(k, A.docs[k]) : null;
      if (cap) { capstones.push(cap); byWriteup[cap.number] = cap; }
    });
    // Role tracks as lookups: lessons in track order, the modules in the order the track ends them, which Missions it keeps.
    // light: the same track without Module 0, for someone who already works in IT support (January 1, 2027).
    const tracks = {};
    for (const t of C.tracks || []) {
      const all = t.lessons.map(function (s) { return bySlug[s]; }).filter(Boolean);
      const make = function (ls) {
        const tr = { id: t.id, title: t.title, minutes: ls.reduce(function (a, l) { return a + (l.minutes || 0); }, 0), lessons: ls, set: {}, modules: {}, kept: {}, last: {}, order: [], light: null };
        ls.forEach(function (l, i) { tr.set[l.slug] = true; tr.modules[l.module.number] = true; tr.last[l.module.number] = i; });
        t.missions.forEach(function (x) { if (x.keep && tr.modules[x.module]) tr.kept[x.module] = true; });
        tr.order = modules.filter(function (m) { return tr.modules[m.number]; }).sort(function (a, b) { return tr.last[a.number] - tr.last[b.number]; });
        return tr;
      };
      tracks[t.id] = make(all);
      if (tracks[t.id].modules['0']) tracks[t.id].light = make(all.filter(function (l) { return l.module.number !== '0'; }));
    }
    return { C: C, A: A, tracks: tracks, modules: modules, lessons: lessons, byModule: byModule, bySlug: bySlug, docRoutes: docRoutes, terms: terms,
      byCheckpoint: byCheckpoint, checkpointAfter: checkpointAfter, capstones: capstones, byWriteup: byWriteup };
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
    if (kind === 'writeup' && own(idx.byWriteup || {}, rest)) return { view: 'writeup', arg: rest };   // a Mission's number, or c<N> for capstone N
    if (kind === 'doc') {
      const key = resolveDoc(idx.A, rest);
      if (!key) return { view: 'notfound', arg: h };
      const r = idx.docRoutes[key];
      return r ? parseRoute(idx, r) : { view: 'doc', arg: key };
    }
    if (kind === 'search') return { view: 'search', arg: rest };
    if (['portfolio', 'library', 'glossary', 'flashcards', 'progress', 'lab', 'secplus'].indexOf(kind) >= 0) return { view: kind, arg: rest };
    if (kind === 'exam' && own(idx.C.exammaps || {}, rest)) return { view: 'exam', arg: rest };   // Phase G
    if (kind === 'tracks' && (!rest || (idx.C.tracks || []).some(function (t) { return t.id === rest; }))) return { view: 'tracks', arg: rest };
    return { view: 'notfound', arg: h };
  }
  function routeOfDoc(idx, key) {
    const k = resolveDoc(idx.A, key);
    return k ? (idx.docRoutes[k] || docRoute(k)) : null;
  }

  // ------------------------------------------------------------------ progress (S3 shape)
  // The whole plan of the record, with every field and its merge rule: _authoring/PROGRESS_RECORD.md.
  // {version:4, lessons:{slug:{read, quiz:{best,last,attempts}, notes}}, modules:{n:{test:{best,last,attempts},
  //  mission:{attempts:[{seed, started, status}]}}}}. Keyed by lesson slug and module number.
  // Phase 5 step 3: checkpoints:{"<checkpoint number>":{best,last,attempts}} only when a checkpoint has a score
  // (practice only: kept apart from module tests and counted toward nothing).
  function emptyProgress() { return { version: 4, lessons: {}, modules: {} }; }
  function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function isObj(v) { return !!v && typeof v === 'object' && !Array.isArray(v); }
  function intIn(v, lo, hi) { return typeof v === 'number' && Math.floor(v) === v && v >= lo && v <= hi; }
  const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
  function isIso(v) { return typeof v === 'string' && ISO_RE.test(v) && !isNaN(Date.parse(v)); }
  function dayOf(iso) { const d = new Date(iso), two = function (n) { return ('0' + n).slice(-2); }; return d.getFullYear() + '-' + two(d.getMonth() + 1) + '-' + two(d.getDate()); } // the learner's own day
  // A score is { best, last, attempts } and since December 31, 2026 also first with firstOn, and on (the time of last).
  // first is there only when the app saw the first attempt; a score from an older copy has none and gets none later.
  function cleanScore(v) {
    if (!isObj(v) || !intIn(v.best, 0, 100) || !intIn(v.last, 0, 100) || !intIn(v.attempts, 1, 100000) || v.last > v.best) return null;
    const out = { best: v.best, last: v.last, attempts: v.attempts };
    if (intIn(v.first, 0, v.best) && isIso(v.firstOn)) { out.first = v.first; out.firstOn = v.firstOn; }
    if (isIso(v.on)) out.on = v.on;
    return out;
  }
  function cleanAttempt(v) {
    if (!isObj(v) || !(v.seed === null || intIn(v.seed, 0, 2147483647)) || !isIso(v.started) || ATTEMPT_STATUS.indexOf(v.status) < 0) return null;
    const out = { seed: v.seed, started: v.started, status: v.status };
    if (isIso(v.handed)) out.handed = v.handed; // when it was marked handed in, and when that was undone
    if (isIso(v.undone)) out.undone = v.undone;
    return out;
  }
  function sortAttempts(list) {
    return list.sort(function (x, y) { return x.started < y.started ? -1 : x.started > y.started ? 1 : String(x.seed) < String(y.seed) ? -1 : String(x.seed) > String(y.seed) ? 1 : 0; }).slice(-MAX_ATTEMPTS);
  }
  function cleanLesson(v) {
    if (!isObj(v)) return null;
    const out = {};
    if (v.read === true) { out.read = true; if (isIso(v.readOn)) out.readOn = v.readOn; }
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
    const wu = cleanWriteup(v.writeup); if (wu) out.writeup = wu;
    return Object.keys(out).length ? out : null;
  }
  // Answers to the check questions (December 31, 2026): progress.answers = { <scope>: { <question>: entry } }.
  // scope: a lesson's slug, module:<number> for its test, checkpoint:<number>. question: the hash of the question's type,
  // text and options (questionsOf), so an answer never lands under a changed question, and moving a question moves nothing.
  // entry: { t: text } for a written answer (self-check), { v: value } for the others (a choice: the option's place in
  // the source). d: true once its block was submitted. A block is submitted when every question in it has d.
  const QUESTION_RE = /^[0-9a-z]+\.[0-9a-z]+\.[0-9a-z]+(~[0-9]+)?$/;
  function cleanAnswer(v) {
    if (!isObj(v)) return null;
    const written = typeof v.t === 'string', x = written ? v.t : v.v, done = v.d === true;
    if (typeof x !== 'string' || x.length > (written ? MAX_ANSWER : MAX_SHORT) || (!x.trim() && !done)) return null;
    const out = written ? { t: x } : { v: x };
    if (done) out.d = true;
    return out;
  }
  function cleanScoped(v, known, test, clean) { // { <scope>: { <key>: entry } }
    if (!isObj(v)) return null;
    const out = {};
    Object.keys(v).forEach(function (sc) {
      if (!known(sc) || !isObj(v[sc])) return;
      const e = {};
      Object.keys(v[sc]).forEach(function (k) { const x = test.test(k) ? clean(v[sc][k]) : null; if (x) e[k] = x; });
      if (Object.keys(e).length) out[sc] = e;
    });
    return Object.keys(out).length ? out : null;
  }
  function knownScope(idx, sc) {
    const p = String(sc).split(':');
    return p.length === 1 ? own(idx.bySlug, sc) : p.length === 2 && own(p[0] === 'module' ? idx.byModule : p[0] === 'checkpoint' ? idx.byCheckpoint || {} : {}, p[1]);
  }
  // Reserved for flashcard results (MF-94; no page writes them yet): progress.cards = { <lesson slug>: { <hash of the term>:
  // { box: 0 to 9, due: day, on: time of the last answer } } }. They are kept, joined and exported like the rest.
  function cleanCard(v) { return isObj(v) && intIn(v.box, 0, 9) && typeof v.due === 'string' && DATE_RE.test(v.due) && isIso(v.on) ? { box: v.box, due: v.due, on: v.on } : null; }
  // Display settings (December 18, 2026, expert review Phase A): theme and text size are kept with progress, so they are
  // in the export file and the course-folder save and come back with an import. Only values that differ from the default
  // (dark theme, normal text) are stored: {settings:{theme:'light'|'sepia', text:'small'|'large'|'larger'}}.
  const THEMES = ['dark', 'light', 'sepia'], TEXT_SIZES = ['small', 'normal', 'large', 'larger'];
  // settings.track (December 23, 2026): the role track the learner follows. 'all' is stored when they go back to the whole
  // course, so an older backup or the course-folder copy, merged in later, does not bring the track back.
  const TRACK_RE = /^[a-z0-9-]{1,40}$/;
  // settings.m0 (January 1, 2027): 'out' leaves Module 0 out of a followed track that holds it, 'in' takes it back. 'in' is
  // stored for the same reason as 'all' above.
  // settings.pace (January 1, 2027, MF-99): the hours a week the learner has, for the months on Role tracks and Progress.
  const PACE_DEFAULT = 5, PACE_MAX = 60;
  function cleanSettings(v) {
    if (!isObj(v)) return null;
    const out = {};
    if (THEMES.indexOf(v.theme) > 0) out.theme = v.theme;
    if (TEXT_SIZES.indexOf(v.text) >= 0 && v.text !== 'normal') out.text = v.text;
    if (typeof v.track === 'string' && TRACK_RE.test(v.track)) out.track = v.track;
    if (v.m0 === 'out' || v.m0 === 'in') out.m0 = v.m0;
    if (Number.isInteger(v.pace) && v.pace >= 1 && v.pace <= PACE_MAX) out.pace = v.pace;
    return Object.keys(out).length ? out : null;
  }
  function trackOf(idx, progress) {
    const st = (progress && progress.settings) || {}, id = st.track, tr = id && own(idx.tracks || {}, id) ? idx.tracks[id] : null;
    return tr && st.m0 === 'out' && tr.light ? tr.light : tr;
  }
  function settingsOf(progress) { const s = (progress && progress.settings) || {}; return { theme: s.theme || 'dark', text: s.text || 'normal' }; }
  function setSetting(progress, key, value) {
    const out = copyProgress(progress), cur = Object.assign({}, progress.settings || {});
    cur[key] = value;
    const st = cleanSettings(cur);
    delete out.settings;
    if (st) out.settings = st;
    return topOrder(out);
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
    if (isObj(raw.capstones)) { // capstone write-ups: { '1': { writeup } }; only capstones this course has
      const cs = {};
      for (const k of Object.keys(raw.capstones).sort()) {
        if (!own(idx.byWriteup || {}, 'c' + k) || !isObj(raw.capstones[k])) continue;
        const wu = cleanWriteup(raw.capstones[k].writeup); if (wu) cs[k] = { writeup: wu };
      }
      if (Object.keys(cs).length) out.capstones = cs;
    }
    const pf = cleanPortfolio(raw.portfolio); if (pf) out.portfolio = pf;
    const an = cleanScoped(raw.answers, function (sc) { return knownScope(idx, sc); }, QUESTION_RE, cleanAnswer); if (an) out.answers = an;
    const cd = cleanScoped(raw.cards, function (sc) { return own(idx.bySlug, sc); }, QUESTION_RE, cleanCard); if (cd) out.cards = cd;
    const kt = cleanKept(raw.kept); if (kt) out.kept = kt;
    const st = cleanSettings(raw.settings);
    if (st && st.track && st.track !== 'all' && !own(idx.tracks || {}, st.track)) delete st.track; // a track this course does not have
    if (st && Object.keys(st).length) out.settings = st;
    // The common state counts only when the record was read whole: a part dropped above (a lesson this copy does not
    // have, a damaged field) would look like a deletion at the next folder save.
    const bs = cleanBase(raw.base); if (bs && readWhole(raw, out)) out.base = bs;
    return out;
  }
  function mergeScore(a, b) {
    if (!a || !b) return (a || b) ? Object.assign({}, a || b) : null;
    const pick = a.on && b.on && a.on !== b.on ? (b.on > a.on ? b : a) : b.attempts > a.attempts ? b : a;
    const out = { best: Math.max(a.best, b.best), last: pick.last, attempts: Math.max(a.attempts, b.attempts) };
    if (a.firstOn && b.firstOn) { // the earlier one; a side without a first score may have had an earlier one, so then there is none
      const f = a.firstOn < b.firstOn || (a.firstOn === b.firstOn && a.first <= b.first) ? a : b;
      out.first = f.first; out.firstOn = f.firstOn;
    } else if (a.firstOn || b.firstOn) {
      // An older copy of the app drops the first score but keeps the rest. Only a score that is surely this one counts as it:
      // the same first and only attempt, or the same score. Otherwise there is no first score rather than a wrong one.
      const f = a.firstOn ? a : b, s = f === a ? b : a;
      if ((s.attempts === 1 && s.best === f.first) || (s.attempts === f.attempts && s.best === f.best && s.last === f.last)) { out.first = f.first; out.firstOn = f.firstOn; }
    }
    if (pick.on || (a.last === b.last && (a.on || b.on))) out.on = pick.on || a.on || b.on;
    return out;
  }
  function lastMark(x) { return [x.handed || '', x.undone || ''].sort()[1]; } // when this attempt was last marked or unmarked
  function nextMark(x, now) { const l = lastMark(x); return l && l >= now ? new Date(Date.parse(l) + 1).toISOString() : now; } // always later than the marks before it, also when the clock was set back
  function mergeAttempts(a, b) {
    const seen = {}, list = [];
    [a, b].forEach(function (m) {
      ((m && m.mission && m.mission.attempts) || []).forEach(function (x) {
        const k = x.started + '|' + x.seed;
        const y = seen[k];
        if (!y) { seen[k] = Object.assign({}, x); list.push(seen[k]); return; }
        // The later mark counts, so an undo lasts. Marks without a time come from older copies: there handed in wins.
        if (lastMark(x) > lastMark(y)) { delete y.handed; delete y.undone; Object.assign(y, x); }
        else if (lastMark(x) === lastMark(y) && x.status === 'handed-in') y.status = 'handed-in';
      });
    });
    return list.length ? { attempts: sortAttempts(list) } : null;
  }
  // Merging two copies (December 31, 2026). Until then two copies were merged without the state they started from, so every
  // folder save brought corrected and deleted text back, and of two different texts one was dropped without a word.
  // Now the browser record holds base = { id, f: { <place>: <hash> } }: what it and progress.json both held after the last
  // folder save. progress.json holds saves: the ids of the saves it grew from. Only when base.id is among them do both
  // sides come from that state. Then a side that still equals it did not change, and the other side counts, a deletion
  // included. Without that proof a missing text is never a deletion, and the other copy fills it.
  // Of two different texts this browser's stays in its place. The other goes to kept = { <key>: { place, text, date } },
  // shown on Progress & backup until the learner removes it.
  // The base sits inside the record on purpose: when the record is cleared, unreadable or written back by an older copy
  // of the app, the base goes with it. A base that outlived its record would read as "everything was deleted".
  const SAVE_ID_RE = /^[a-z0-9-]{3,40}$/;
  function isSaveId(v) { return typeof v === 'string' && SAVE_ID_RE.test(v); }
  // An id ends with the hash of the record it stands for, so a file that was edited by hand under its old id is noticed.
  function idMark(p) { return '-' + hashOf(withoutBase(p)).replace(/\./g, '-'); }
  function newSaveId(p) { return Date.now().toString(36) + '-' + Math.floor(Math.random() * 2821109907456).toString(36) + idMark(p); }
  function canon(v) { // JSON with sorted keys, so two records compare whatever order their keys have
    return JSON.stringify(v, function (k, x) { return isObj(x) ? Object.keys(x).sort().reduce(function (o, n) { o[n] = x[n]; return o; }, {}) : x; });
  }
  function hashOf(v) { // tells "unchanged" from "changed"; it protects nothing
    const s = canon(v);
    let x = 3735928559, y = 1103547991;
    for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); x = Math.imul(x ^ c, 2654435761); y = Math.imul(y ^ c, 1597334677); }
    x = Math.imul(x ^ (x >>> 16), 2246822507) ^ Math.imul(y ^ (y >>> 13), 3266489909);
    y = Math.imul(y ^ (y >>> 16), 2246822507) ^ Math.imul(x ^ (x >>> 13), 3266489909);
    return (x >>> 0).toString(36) + '.' + (y >>> 0).toString(36) + '.' + s.length.toString(36);
  }
  function cleanBase(v) {
    if (!isObj(v) || !isSaveId(v.id) || !isObj(v.f)) return null;
    const f = {};
    for (const k of Object.keys(v.f)) { if (typeof v.f[k] !== 'string') return null; f[k] = v.f[k]; }
    const out = { id: v.id, f: f };
    if (typeof v.t === 'string') out.t = v.t; // see saveProgressToFolder
    return out;
  }
  function cleanKept(v) {
    if (!isObj(v)) return null;
    const out = {};
    Object.keys(v).sort().forEach(function (k) {
      const x = v[k];
      if (!isObj(x) || typeof x.place !== 'string' || !x.place || x.place.length > 200 || typeof x.text !== 'string' || !x.text) return;
      out[hashOf([x.place, x.text])] = { place: x.place, text: x.text, date: typeof x.date === 'string' && DATE_RE.test(x.date) ? x.date : '' };
    });
    return Object.keys(out).length ? out : null;
  }
  function withoutBase(p) { const out = Object.assign({}, p); delete out.base; return out; }
  function readWhole(raw, clean) { // did cleaning keep everything? base and saves are about the record, not in it
    const r = Object.assign({}, raw), c = Object.assign({}, clean);
    delete r.base; delete r.saves; delete r.parts; delete c.base;
    return canon(r) === canon(c);
  }
  function inOrder(o, keys) { const out = {}; keys.concat(Object.keys(o).sort()).forEach(function (k) { if (own(o, k)) out[k] = o[k]; }); return out; }
  function topOrder(p) { return inOrder(p, ['version', 'lessons', 'modules', 'checkpoints', 'capstones', 'portfolio', 'answers', 'cards', 'kept', 'settings', 'base']); }
  // Every part that is merged by its place, as { place: value }. Scores, Mission attempts, dates and cards are always joined, so they are not here.
  function fieldsOf(p) {
    const f = {};
    const each = function (at, o) { Object.keys(o || {}).forEach(function (k) { f[at + '|' + k] = o[k]; }); };
    const writeup = function (at, w) { if (!w) return; each(at + '|writeup', w.f); if (w.ready) f[at + '|ready'] = w.ready; };
    Object.keys(p.lessons || {}).forEach(function (s) {
      const l = p.lessons[s], at = 'lesson|' + s;
      if (l.read) f[at + '|read'] = true;
      if (l.notes) f[at + '|notes'] = l.notes;
      each(at + '|tables', l.tables);
    });
    Object.keys(p.modules || {}).forEach(function (n) { const m = p.modules[n], at = 'module|' + n; each(at + '|tables', m.tables); each(at + '|handin', m.handin); writeup(at, m.writeup); });
    Object.keys(p.capstones || {}).forEach(function (n) { writeup('capstone|' + n, p.capstones[n].writeup); });
    each('portfolio', p.portfolio); each('settings', p.settings);
    Object.keys(p.answers || {}).forEach(function (sc) { each('answer|' + sc, p.answers[sc]); });
    Object.keys(p.kept || {}).forEach(function (k) { f['kept|' + k] = k; }); // the key stands for the text; its date does not matter
    return f;
  }
  function hashesOf(p) { const f = fieldsOf(p), out = {}; Object.keys(f).forEach(function (k) { out[k] = hashOf(f[k]); }); return out; }
  function putField(p, place, v) { // p: a record under construction, see fieldsOf for the places
    const a = place.split('|'), top = { lesson: 'lessons', module: 'modules', capstone: 'capstones', answer: 'answers' }[a[0]] || a[0];
    const sub = function (o, k) { return own(o, k) ? o[k] : (o[k] = {}); };
    const group = sub(p, top);
    if (a.length === 2) { group[a[1]] = v; return; }
    const it = sub(group, a[1]);
    if (a[0] === 'answer') { it[a[2]] = v; return; }
    if (a[2] === 'ready') sub(it, 'writeup').ready = v;
    else if (a[2] === 'writeup') sub(sub(it, 'writeup'), 'f')[a[3]] = v;
    else if (a.length === 3) it[a[2]] = v;
    else sub(it, a[2])[a[3]] = v;
  }
  function isTextPlace(place) { return /^(lesson|module|capstone)\|[^|]*\|(notes|tables|handin|writeup)(\||$)|^portfolio\|/.test(place); }
  function isAnswerPlace(place) { return place.indexOf('answer|') === 0; }
  function written(v) { return !!v && typeof v.t === 'string' && v.t.trim() !== ''; }
  function plainText(v) { return typeof v === 'string' ? v : typeof v.t === 'string' ? v.t : typeof v.v === 'string' ? v.v : tableText(v.h, v.r); }
  function holdsAll(x, y) { // the text (or table) x holds everything y holds
    if (typeof x.t === 'string') return typeof y.t === 'string' && x.t.indexOf(y.t) >= 0;
    if (typeof x === 'object' && !x.r) return false; // an answer of another kind (a record edited by hand)
    if (typeof x === 'string') return x.indexOf(y) >= 0;
    return canon(x.h) === canon(y.h) && x.r.length >= y.r.length && y.r.every(function (row, i) { return row.every(function (c, j) { return c === '' || c === x.r[i][j]; }); });
  }
  function textSize(v) { return v === undefined ? 0 : typeof v === 'string' ? v.length : v.r.reduce(function (n, row) { return n + row.join('').length; }, 0); }
  // Two answers of which no text has to be kept: the same text twice, or a choice or short answer. A submitted one counts
  // before a draft, otherwise this browser's. null: two different written answers, which are merged like any other text.
  function sameAnswer(x, y, stay) {
    if ((typeof x.t === 'string' || typeof y.t === 'string') && x.t !== y.t) return null;
    return stay || x.d || !y.d ? x : y;
  }
  // a: this browser. b: the other copy. baseF: the hashes of the state both come from, or null when that is not proved.
  // stay: a text emptied in a stays empty even if b changed it (work done while a save runs); b's text is then kept.
  // Returns the merged record and the places a message has to name: differ (other text kept), longer (b's longer text
  // taken), full (empty here, but the page has no room for b's text, so it is kept), filled (empty here, filled without proof), back (emptied here, but changed in b, so b's text is there again).
  // idx (optional): the course. With it a block of questions is taken from one copy as a whole (mergeBlocks).
  function mergeCopies(a, b, baseF, stay, idx) {
    const fa = fieldsOf(a), fb = fieldsOf(b), value = {}, fromB = [], out = emptyProgress();
    const news = { differ: [], full: [], longer: [], filled: [], back: [], reads: 0 }, today = new Date().toISOString().slice(0, 10);
    const keptText = function (k) { return ((a.kept || {})[k] || (b.kept || {})[k]); };
    const extra = {};
    const keep = function (place, v, list) {
      const text = plainText(v), k = hashOf([place, text]);
      news[list || 'differ'].push(place);
      if (text && value['kept|' + k] === undefined) extra[k] = { place: place, text: text, date: today };
    };
    const later = []; // kept only after the loop, so a copy that is already listed is not listed twice
    Object.keys(Object.assign({}, fa, fb)).sort().forEach(function (k) {
      const x = fa[k], y = fb[k], hx = x === undefined ? '' : hashOf(x), hy = y === undefined ? '' : hashOf(y), answer = isAnswerPlace(k), text = answer ? written(x) || written(y) : isTextPlace(k);
      const take = function (list) { value[k] = y; if (x !== y) fromB.push([k, list]); };
      if (hx === hy) { value[k] = x; return; }
      if (baseF) {
        const hb = own(baseF, k) ? baseF[k] : '';
        if (hy === hb) { value[k] = x; return; }
        if (hx === hb) { take(null); return; }
        // changed on both sides
        if (answer && x && y && sameAnswer(x, y, stay)) { if (sameAnswer(x, y, stay) === y) take(null); else value[k] = x; return; }
        value[k] = x;
        if (!text || y === undefined) return;
        if (x === undefined && !stay) { take(answer && !written(y) ? null : 'back'); return; }
        if (x === undefined || !holdsAll(x, y)) later.push([k, y]);
        return;
      }
      if (y === undefined) { value[k] = x; return; }
      if (x === undefined) { take(text ? 'filled' : null); if (/^lesson\|[^|]*\|read$/.test(k)) news.reads++; return; }
      if (answer && sameAnswer(x, y, stay)) { if (sameAnswer(x, y, stay) === y) take(null); else value[k] = x; return; }
      value[k] = x;
      if (!text || holdsAll(x, y)) return;
      if (holdsAll(y, x)) take('longer'); else later.push([k, y]);
    });
    // Size limits of a page's tables, a hand-in's boxes and a write-up's parts. The sum starts with everything this
    // browser holds, so its own text always fits; a text of the other copy that does not fit is kept apart.
    const LIMIT = { tables: MAX_TABLE_TEXT, handin: MAX_HANDIN_TEXT, writeup: MAX_WRITEUP_TEXT }, used = {};
    const group = function (k) { const p = k.split('|'); return p.length > 3 && own(LIMIT, p[2]) ? p.slice(0, 3).join('|') : null; };
    const grows = function (k) { return textSize(fb[k]) - textSize(fa[k]); };
    Object.keys(fa).forEach(function (k) { const g = group(k); if (g) used[g] = (used[g] || 0) + textSize(fa[k]); });
    Object.keys(fa).forEach(function (k) { const g = group(k); if (g && value[k] === undefined) used[g] -= textSize(fa[k]); });
    fromB.filter(function (x) { return x[0].indexOf('kept|') && value[x[0]] !== undefined; }).map(function (x) { return [x[0], x[1], group(x[0]) ? grows(x[0]) : 0]; })
      .sort(function (x, y) { return x[2] - y[2]; }).forEach(function (x) {
        const k = x[0], g = group(k);
        if (g && (used[g] || 0) + x[2] > LIMIT[g.split('|')[2]]) { value[k] = fa[k]; later.push([k, fb[k], fa[k] === undefined ? 'full' : 'differ']); return; }
        if (g) used[g] = (used[g] || 0) + x[2];
        if (x[1]) news[x[1]].push(k);
      });
    later.sort(function (x, y) { return x[0] < y[0] ? -1 : 1; }).forEach(function (x) { keep(x[0], x[1], x[2]); });
    if (idx) mergeBlocks(idx, a, b, baseF, stay, value);
    Object.keys(value).forEach(function (k) { if (value[k] !== undefined) putField(out, k, k.indexOf('kept|') ? value[k] : keptText(value[k])); });
    Object.keys(extra).forEach(function (k) { putField(out, 'kept|' + k, extra[k]); });
    const both = function (g) { return Object.keys(Object.assign({}, a[g] || {}, b[g] || {})); };
    const at = function (p, g, k) { return (p[g] || {})[k] || {}; };
    const put = function (g, k, name, v) { if (v) (own(out[g], k) ? out[g][k] : (out[g][k] = {}))[name] = v; };
    both('lessons').forEach(function (s) { put('lessons', s, 'quiz', mergeScore(at(a, 'lessons', s).quiz, at(b, 'lessons', s).quiz)); });
    both('modules').forEach(function (n) {
      const x = at(a, 'modules', n), y = at(b, 'modules', n);
      put('modules', n, 'test', mergeScore(x.test, y.test)); put('modules', n, 'mission', mergeAttempts(x, y));
    });
    both('checkpoints').sort().forEach(function (k) { (out.checkpoints = out.checkpoints || {})[k] = mergeScore((a.checkpoints || {})[k], (b.checkpoints || {})[k]); });
    both('lessons').forEach(function (s) { // the day a lesson was first marked read
      const on = [at(a, 'lessons', s).readOn, at(b, 'lessons', s).readOn].filter(Boolean).sort()[0];
      if (on && at(out, 'lessons', s).read) out.lessons[s].readOn = on;
    });
    both('cards').sort().forEach(function (s) { // of two results for one card the later answer counts
      const x = at(a, 'cards', s), y = at(b, 'cards', s), c = {};
      Object.keys(Object.assign({}, x, y)).sort().forEach(function (k) { c[k] = !x[k] ? y[k] : !y[k] || x[k].on > y[k].on || (x[k].on === y[k].on && canon(x[k]) >= canon(y[k])) ? x[k] : y[k]; });
      (out.cards = out.cards || {})[s] = c;
    });
    if (a.base) out.base = a.base;
    // the key order cleanProgress gives
    out.lessons = inOrder(out.lessons, []); out.modules = inOrder(out.modules, []);
    Object.keys(out.lessons).forEach(function (s) { out.lessons[s] = inOrder(out.lessons[s], ['read', 'readOn', 'quiz', 'notes', 'tables']); });
    Object.keys(out.modules).forEach(function (n) { out.modules[n] = inOrder(out.modules[n], ['test', 'mission', 'tables', 'handin', 'writeup']); });
    if (out.portfolio) out.portfolio = inOrder(out.portfolio, ['name', 'about']);
    if (out.kept) out.kept = inOrder(out.kept, []);
    if (out.settings) out.settings = inOrder(out.settings, ['theme', 'text', 'track', 'm0', 'pace']);
    return Object.assign({ progress: topOrder(idx ? fillScores(idx, out) : out) }, news);
  }
  function mergeProgress(a, b, idx) { return mergeCopies(a, b, null, false, idx).progress; }
  // Two copies answered the same block and both changed it (or nobody knows): the choices and short answers come from one of
  // them, so no result appears that nobody submitted. A submitted block counts before a draft, except when the draft is a
  // retry (this browser has a score for it): that is not covered by old answers. Otherwise this browser's count. Written answers are merged one by one as before; whether the
  // block is submitted follows the copy its answers come from.
  function mergeBlocks(idx, a, b, baseF, stay, value) {
    Object.keys(a.answers || {}).forEach(function (sc) {
      if (!own(b.answers || {}, sc) || !knownScope(idx, sc)) return;
      const q = questionsOf(idx, sc), A = a.answers[sc], B = b.answers[sc];
      q.blocks.forEach(function (bl) {
        const keys = q.keys[bl.id], has = function (o) { return keys.some(function (k) { return own(o, k); }); };
        if (!has(A) || !has(B)) return;
        const done = function (o) { return keys.every(function (k) { return own(o, k) && o[k].d; }); };
        const typed = function (o) { return keys.some(function (k) { return own(o, k) && o[k].t === undefined; }); };
        const changed = function (o, all) { return keys.some(function (k, i) { if (!all && bl.items[i].type === 'self') return false; const at = 'answer|' + sc + '|' + k; return (own(o, k) ? hashOf(o[k]) : '') !== (own(baseF || {}, at) ? baseF[at] : ''); }); };
        if (baseF && (!changed(A, true) || !changed(B, true))) return; // one side only: the places above have taken that side
        const ca = !baseF || changed(A), cb = !baseF || changed(B); // without the written answers
        const p = sc.split(':'), sa = p.length === 1 ? (a.lessons[sc] || {}).quiz : p[0] === 'module' ? ((a.modules || {})[p[1]] || {}).test : (a.checkpoints || {})[p[1]];
        const from = ca !== cb ? (ca ? A : B) : stay || done(A) ? A : done(B) ? (typed(A) && sa ? A : B) : typed(A) || !typed(B) ? A : B, d = done(from);
        keys.forEach(function (k, i) {
          const at = 'answer|' + sc + '|' + k;
          if (bl.items[i].type !== 'self') { value[at] = own(from, k) ? from[k] : undefined; return; }
          const v = value[at], t = v && typeof v.t === 'string' ? v.t : '';
          value[at] = d ? { t: t, d: true } : t.trim() ? { t: t } : undefined;
        });
      });
    });
  }
  // A lesson of which every graded block is submitted, but in two copies, so that neither could store the score.
  function fillScores(idx, p) {
    Object.keys(p.answers || {}).forEach(function (sc) {
      if (!own(idx.bySlug, sc) || (p.lessons[sc] || {}).quiz) return;
      const v = lessonResult(idx, p, sc);
      if (v !== null) p = setQuizScore(p, sc, v);
    });
    return p;
  }
  // Where a text belongs, in words and as a link: { text: 'Lesson 1.1, notes', route: 'lesson/cia-and-risk' }.
  function placeOf(idx, place) {
    if (isAnswerPlace(String(place))) return answerPlace(idx, String(place).split('|'));
    const p = String(place).split('|'), l = p[0] === 'lesson' && own(idx.bySlug, p[1]) ? idx.bySlug[p[1]] : null, m = p[0] === 'module' && own(idx.byModule, p[1]) ? idx.byModule[p[1]] : null;
    const cap = p[0] === 'capstone' && own(idx.byWriteup || {}, 'c' + p[1]), nr = Number(p[3]) + 1;
    const at = l ? 'Lesson ' + l.number : m ? m.mission.title : p[0] === 'capstone' ? 'Capstone ' + p[1] : p[0] === 'portfolio' ? 'Portfolio' : p.slice(0, 2).join(' ');
    const what = p[2] === 'notes' ? 'notes' : p[2] === 'tables' ? 'table ' + nr : p[2] === 'handin' ? 'hand-in box ' + nr : p[2] === 'writeup' ? 'write-up, ' + p[3] : p[0] === 'portfolio' ? p[1] : '';
    const route = l ? 'lesson/' + p[1] : m ? (p[2] === 'writeup' ? 'writeup/' : 'mission/') + p[1] : cap ? 'writeup/c' + p[1] : p[0] === 'portfolio' ? 'portfolio' : null;
    return { text: at + (what ? ', ' + what : ''), route: route };
  }
  function answerPlace(idx, p) {
    const q = questionsOf(idx, p[1]).byKey[p[2]], l = own(idx.bySlug, p[1]) ? idx.bySlug[p[1]] : null, sc = p[1].split(':');
    const short = q ? (q.item.prompt.length > 60 ? q.item.prompt.slice(0, 57).replace(/\s+\S*$/, '') + '...' : q.item.prompt) : '';
    return { text: (l ? 'Lesson ' + l.number : sc[0] === 'module' ? 'Module ' + sc[1] + ' test' : 'Checkpoint ' + sc[1]) + (short ? ', answer to "' + short + '"' : ', written answer'),
      route: l ? 'lesson/' + p[1] : sc[0] + '/' + sc[1] };
  }
  function mergeNews(idx, r) { // the sentences a save or an import adds to its message; '' when there is nothing to say
    const names = function (list) { return list.slice(0, 3).map(function (k) { return placeOf(idx, k).text; }).join('; ') + (list.length > 3 ? ' and ' + (list.length - 3) + ' more' : '') + '.'; };
    return (r.differ.length ? ' Yours stayed in place and the other text is listed on Progress & backup: ' + names(r.differ) : '') +
      ((r.full || []).length ? ' No room there for the other copy\'s text, so it is listed on Progress & backup: ' + names(r.full) : '') +
      (r.back.length ? ' Emptied here but changed in the other copy, so its text is back: ' + names(r.back) : '') +
      (r.longer.length ? ' Longer text taken from the other copy: ' + names(r.longer) : '') +
      (r.filled.length ? ' ' + plural(r.filled.length, 'empty place') + ' filled from the other copy: ' + names(r.filled) : '') +
      (r.reads ? ' ' + plural(r.reads, 'more lesson') + ' marked read.' : '');
  }
  // The record after a folder save. start: the record the save began with. live: the record now, with whatever was typed
  // meanwhile here or in another window. r: what saveProgressToFolder returned. cleared: Clear was pressed meanwhile.
  // later: the live record holds changes that are not in the folder yet.
  function afterSave(start, live, r, cleared, idx) {
    if (cleared) return { progress: withoutBase(live), later: canon(withoutBase(live)) !== canon(emptyProgress()), differ: [], full: [] };
    // A base that vanished meanwhile means an older copy of the app wrote the record: what it lacks is not a deletion.
    // The same goes for a base that came back with fewer places (readRecord).
    const cut = start.base && (!live.base || (live.base.id === start.base.id && Object.keys(live.base.f).length < Object.keys(start.base.f).length));
    const m = mergeCopies(live, r.progress, cut ? null : hashesOf(start), true, idx);
    const p = Object.assign({}, m.progress, { base: r.progress.base });
    return { progress: topOrder(p), later: canon(withoutBase(p)) !== canon(withoutBase(r.progress)), differ: m.differ, full: m.full };
  }
  function dropKept(progress, k) {
    const out = copyProgress(progress), kt = Object.assign({}, out.kept || {});
    delete kt[k];
    if (Object.keys(kt).length) out.kept = kt; else delete out.kept;
    return out;
  }
  function copyProgress(p) {
    const out = { version: 4, lessons: Object.assign({}, p.lessons), modules: Object.assign({}, p.modules || {}) };
    if (p.checkpoints && Object.keys(p.checkpoints).length) out.checkpoints = Object.assign({}, p.checkpoints);
    if (p.capstones && Object.keys(p.capstones).length) out.capstones = Object.assign({}, p.capstones);
    if (p.portfolio) out.portfolio = Object.assign({}, p.portfolio);
    if (p.answers) out.answers = Object.assign({}, p.answers);
    if (p.cards) out.cards = Object.assign({}, p.cards);
    if (p.kept) out.kept = Object.assign({}, p.kept);
    if (p.settings) out.settings = Object.assign({}, p.settings);
    if (p.base) out.base = p.base; // never changed in place; losing it here would bring deleted text back at the next save
    return out;
  }
  function putLesson(out, slug, cur) { if (Object.keys(cur).length) out.lessons[slug] = cur; else delete out.lessons[slug]; return out; }
  function isRead(progress, slug) { return !!(progress.lessons[slug] && progress.lessons[slug].read); }
  function setRead(progress, slug, read, nowIso) {
    const out = copyProgress(progress), cur = Object.assign({}, out.lessons[slug] || {});
    delete cur.readOn;
    if (read) { cur.read = true; if (nowIso) cur.readOn = nowIso; } else delete cur.read;
    return putLesson(out, slug, inOrder(cur, ['read', 'readOn', 'quiz', 'notes', 'tables']));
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
  // evenEmpty: the same file with every box marked as not written, for a hand-in whose boxes were all emptied.
  function handinMarkdown(idx, progress, m, evenEmpty) {
    const box = handinOf(progress, m.number), tables = tablesOf(progress, 'mission:' + m.number);
    if (!evenEmpty && !Object.keys(box).length && !Object.keys(tables).length) return '';
    const items = m.mission.doc ? handinItems(idx.A.docs[m.mission.doc].text) : [];
    let out = '# ' + m.mission.title + ' hand-in: ' + m.title + '\n\n';
    items.forEach(function (it, i) { out += '## ' + (i + 1) + '. ' + it.label + '\n\n' + (box[i] ? box[i].replace(/\s+$/, '') + '\n\n' : '(not written yet)\n\n'); });
    Object.keys(box).filter(function (k) { return Number(k) >= items.length; }).forEach(function (k) { out += '## Box ' + (Number(k) + 1) + '\n\n' + box[k].replace(/\s+$/, '') + '\n\n'; });
    Object.keys(tables).sort(function (x, y) { return x - y; }).forEach(function (k) { out += '## Table ' + (Number(k) + 1) + ' on the Mission page\n\n' + tableText(tables[k].h, tables[k].r) + '\n'; });
    return out.replace(/\n+$/, '\n');
  }
  // The state and the buttons, under the boxes and again under Your attempts. seedBox: ask for the seed when no attempt is open.
  function stateLine(st) { return 'This Mission: ' + esc(st.state) + (st.state === 'handed in' && st.date ? ' ' + esc(st.date) : '') + (st.open ? ', and a newer attempt is open' : '') + '.'; }
  function handinActions(ctx, m, seedBox) {
    const list = attemptsOf(ctx.progress, m.number), st = missionStatus(ctx.progress, m.number), last = list[list.length - 1], open = !!last && last.status !== 'handed-in', n = esc(m.number);
    const btn = function (act, label, cls) { return '<button type="button" class="btn' + (cls || '') + '" data-action="' + act + '" data-module="' + n + '">' + label + '</button>'; };
    return '<p class="small handin-state">' + stateLine(st) + '</p>' +
      (seedBox && m.mission.seeded && !last ? '<p><label for="seed-' + n + '">Seed you used, if you made the data without starting an attempt here (optional)</label> <input type="text" inputmode="numeric" autocomplete="off" maxlength="10" id="seed-' + n + '" data-seed></p>' : '') +
      '<p class="actions">' + (seedBox ? '' : btn('mission-start', 'Start a new attempt', open ? '' : ' primary')) +
      (!last || open ? btn('mission-handin', 'Mark ' + (open && list.length > 1 ? 'latest attempt ' : '') + 'handed in', open || hasDraft(ctx.progress, m.number) ? ' primary' : '') : '') +
      (st.state === 'handed in' ? btn('mission-undo', 'Undo handed in') : '') + '</p>';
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
      }).join('') + '<p class="small">Up to ' + MAX_HANDIN_TEXT + ' characters for the whole hand-in.</p>' + handinActions(ctx, m, true) + '</section>';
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
        // a function, not a string: String.replace would read $&, $' and $$ in the learner's own text as commands (MF-49)
        table = t.replace(/<tbody>[\s\S]*<\/tbody>/, function () {
          return '<tbody>' + mine.r.map(function (row) {
            return '<tr>' + row.map(function (c) { return '<td contenteditable="true" data-cell>' + esc(c) + '</td>'; }).join('') + '</tr>';
          }).join('') + '</tbody>';
        });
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
  // My work for one module: lesson notes, tables and written answers, Mission hand-in and tables. withLinks adds links back into the app.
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
      const ans = (progress.answers || {})[l.slug] || {}, qs = questionsOf(idx, l.slug).byKey;
      const mine = Object.keys(qs).filter(function (k) { return own(ans, k) && written(ans[k]); }).map(function (k) { return [qs[k].item.prompt, ans[k].t]; })
        .concat(lostAnswers(idx, progress, l.slug).map(function (x) { return ['Written for a question that has changed', x.text]; }));
      if (!mine.length && (!lp || (!lp.notes && !lp.tables))) return;
      parts.push(head('lesson/' + l.slug, 'Lesson ' + l.number + ': ' + l.title) +
        (lp && lp.notes ? '<p class="mw-sub">My notes</p><div class="notes">' + esc(lp.notes) + '</div>' : '') +
        (lp && lp.tables ? '<p class="mw-sub">My tables</p>' + tablesHtml(lp.tables) : '') +
        (mine.length ? '<p class="mw-sub">My written answers</p>' + mine.map(function (x) { return '<p class="t">' + esc(x[0]) + '</p><div class="notes">' + esc(x[1]) + '</div>'; }).join('') : ''));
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
  function moduleWorkPage(idx, progress, m, evenEmpty) {
    const body = moduleWork(idx, progress, m, false) || (evenEmpty ? '<p>Nothing saved for this module now.</p>' : '');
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
  function putAttempts(progress, n, list) {
    const out = copyProgress(progress);
    out.modules[n] = Object.assign({}, out.modules[n], { mission: { attempts: sortAttempts(list) } });
    return out;
  }
  // Marks the open attempt handed in. When none is open, the work was done without the button: that hand-in is recorded as
  // an attempt of its own, with the seed the learner used (or null).
  function handInLatest(progress, n, nowIso, seed) {
    const list = attemptsOf(progress, n).map(function (x) { return Object.assign({}, x); }), now = nowIso || new Date().toISOString();
    let x = list[list.length - 1];
    if (!x || x.status === 'handed-in') list.push(x = { seed: intIn(seed, 0, 2147483647) ? seed : null, started: now });
    x.handed = nextMark(x, now); x.status = 'handed-in';
    return putAttempts(progress, n, list);
  }
  function undoHandIn(progress, n, nowIso) { // the latest hand-in goes back to started
    const list = attemptsOf(progress, n).map(function (x) { return Object.assign({}, x); }), done = list.filter(function (x) { return x.status === 'handed-in'; }).pop();
    if (!done) return progress;
    done.status = 'started'; done.undone = nextMark(done, nowIso || new Date().toISOString());
    return putAttempts(progress, n, list);
  }
  function hasDraft(progress, n) { const m = (progress.modules || {})[n]; return !!m && !!(m.handin || m.tables); }
  function missionStatus(progress, n) {
    const list = attemptsOf(progress, n), done = list.filter(function (x) { return x.status === 'handed-in'; }), last = list[list.length - 1], end = done[done.length - 1];
    if (done.length) return { state: 'handed in', attempts: list.length, date: end.handed ? dayOf(end.handed) : end.started.slice(0, 10), open: last !== end };
    if (list.length) return { state: 'in progress', attempts: list.length, date: last.started.slice(0, 10) };
    return { state: hasDraft(progress, n) ? 'draft written, not handed in' : 'not started', attempts: 0, date: '' };
  }
  function handInFolder(m) { return m.overview.split('/')[1]; }
  // The common state (base) belongs to this browser's record only: no export and no file carries it.
  // The file Export makes: the progress plus the release it came from (MF-261). Import and older copies ignore the extra field.
  function exportFile(p, C) { return JSON.stringify(Object.assign({}, withoutBase(p), C && C.release ? { course: C.release.label } : {}), null, 2) + '\n'; }
  function exportProgress(p) { return JSON.stringify(withoutBase(p), null, 2) + '\n'; }
  function importProgress(text, idx) {
    if (typeof text !== 'string' || utf8Length(text) > MAX_PROGRESS_BYTES) return { error: 'That file is too large to be a progress backup.' };
    let raw;
    try { raw = JSON.parse(text); } catch (e) { return { error: 'That file is not valid JSON.' }; }
    if (!isObj(raw) || raw.version !== 4 || !isObj(raw.lessons)) return { error: 'That file is not a version 4 progress backup (old app backups are not read here; they stay in the file you downloaded).' };
    const p = withoutBase(cleanProgress(raw, idx));
    // whole: nothing in the file was dropped. saves: the folder saves this file grew from (only progress.json has them).
    return { progress: p, whole: readWhole(raw, p), saves: Array.isArray(raw.saves) ? raw.saves.filter(isSaveId).slice(-MAX_SAVES) : [] };
  }
  // Release 13 and older read the same browser record (every copy opened as a file does), drop what they do not know and
  // store the rest at the next click. So the newer parts are kept a second time under PARTS_KEY, and the record this app
  // stores says parts: 1, which an older copy drops too. A record without that mark gets the newer parts back.
  // Beside them stand the common state (base), which an older copy drops with the mark; gone, the places of it that were
  // already emptied here; and old, the scores and attempts, which only Clear can take away in an older copy.
  function hasParts(p) {
    const s = function (x) { return !!x && !!(x.on || x.firstOn); };
    return !!p.answers || !!p.cards || Object.keys(p.lessons).some(function (k) { return s(p.lessons[k].quiz) || p.lessons[k].readOn; }) || Object.keys(p.checkpoints || {}).some(function (k) { return s(p.checkpoints[k]); }) ||
      Object.keys(p.modules || {}).some(function (n) { return s(p.modules[n].test) || attemptsOf(p, n).some(lastMark); });
  }
  function recordText(p) { return JSON.stringify(hasParts(p) ? Object.assign({}, p, { parts: 1 }) : p); }
  function scorePlaces(p) {
    const out = [];
    Object.keys(p.lessons).forEach(function (s) { if (p.lessons[s].quiz) out.push('score|' + s); });
    Object.keys(p.modules || {}).forEach(function (n) { if (p.modules[n].test) out.push('score|' + n); if (attemptsOf(p, n).length) out.push('score|mission|' + n); });
    return out.concat(Object.keys(p.checkpoints || {}).map(function (k) { return 'score|checkpoint|' + k; }));
  }
  function partsText(p) { // '' when there is nothing to keep
    if (!hasParts(p)) return '';
    const out = emptyProgress();
    const score = function (group, k, name, s) { if (s && (s.on || s.firstOn)) (out[group][k] = out[group][k] || {})[name] = s; };
    Object.keys(p.lessons).forEach(function (s) { const l = p.lessons[s]; score('lessons', s, 'quiz', l.quiz); if (l.readOn) Object.assign(out.lessons[s] = out.lessons[s] || {}, { read: true, readOn: l.readOn }); });
    Object.keys(p.modules || {}).forEach(function (n) {
      const m = p.modules[n], at = ((m.mission && m.mission.attempts) || []).filter(lastMark);
      score('modules', n, 'test', m.test); if (at.length) (out.modules[n] = out.modules[n] || {}).mission = { attempts: at };
    });
    out.checkpoints = {};
    Object.keys(p.checkpoints || {}).forEach(function (k) { if (p.checkpoints[k].on) out.checkpoints[k] = p.checkpoints[k]; });
    if (!Object.keys(out.checkpoints).length) delete out.checkpoints;
    if (p.answers) out.answers = p.answers;
    if (p.cards) out.cards = p.cards;
    out.old = scorePlaces(p);
    if (p.base) { const f = fieldsOf(p); out.base = p.base; out.gone = Object.keys(p.base.f).filter(function (k) { return !own(f, k); }); }
    return JSON.stringify(out);
  }
  function readRecord(raw, parts, idx) { // throws when raw is not JSON
    const v = JSON.parse(raw || 'null'), p = cleanProgress(v, idx);
    if (!isObj(v) || v.parts === 1 || !parts) return p;
    let x, raws;
    try { raws = JSON.parse(parts); x = cleanProgress(raws, idx); } catch (e) { return p; }
    const old = Array.isArray(raws.old) ? raws.old.map(String) : [], now = scorePlaces(p);
    if (old.length && !old.some(function (k) { return now.indexOf(k) >= 0; })) return p; // cleared there: nothing comes back. Without a score it is not certain, and then no answer is dropped
    const score = function (s, t) {
      if (!s || !t) return;
      if (t.firstOn && !s.firstOn && t.first <= s.best && t.attempts <= s.attempts) { s.first = t.first; s.firstOn = t.firstOn; }
      if (t.on && !s.on && s.attempts === t.attempts && s.last === t.last) s.on = t.on;
    };
    Object.keys(p.lessons).forEach(function (s) { const l = p.lessons[s], y = x.lessons[s] || {}; score(l.quiz, y.quiz); if (l.read && y.readOn && !l.readOn) p.lessons[s] = inOrder(Object.assign({}, l, { readOn: y.readOn }), ['read', 'readOn', 'quiz', 'notes', 'tables']); });
    Object.keys(p.modules).forEach(function (n) {
      score(p.modules[n].test, (x.modules[n] || {}).test);
      attemptsOf(p, n).forEach(function (a) { const b = attemptsOf(x, n).filter(function (c) { return c.started === a.started && c.seed === a.seed && c.status === a.status; })[0]; if (b && !lastMark(a)) Object.assign(a, b);
        // Undone here, then handed in again in the older copy, which writes no time.
        const u = attemptsOf(x, n).filter(function (c) { return c.started === a.started && c.seed === a.seed; })[0];
        if (u && u.status === 'started' && a.status === 'handed-in' && !lastMark(a)) { a.undone = u.undone; a.handed = nextMark(u, new Date().toISOString()); } });
    });
    Object.keys(p.checkpoints || {}).forEach(function (k) { score(p.checkpoints[k], (x.checkpoints || {})[k]); });
    ['answers', 'cards'].forEach(function (g) {
      Object.keys(x[g] || {}).forEach(function (sc) { p[g] = p[g] || {}; p[g][sc] = Object.assign({}, x[g][sc], p[g][sc]); });
    });
    // The older copy may have dropped other parts, and that must not look like a deletion: the common state comes back
    // without the places that are missing now and were not emptied here. After a folder save by the older copy it is void.
    delete p.base;
    const base = isObj(v.base) ? null : cleanBase(raws.base);
    if (base) {
      const f = fieldsOf(p), gone = Array.isArray(raws.gone) ? raws.gone : [], keep = {};
      Object.keys(base.f).forEach(function (k) { if (own(f, k) || gone.indexOf(k) >= 0) keep[k] = base.f[k]; });
      p.base = Object.assign({}, base, { f: keep });
    }
    return topOrder(p);
  }
  // Every northstar-* key the OLD app left in this browser, values untouched, so nothing is lost when legacy goes.
  function oldProgressDump(storage, nowIso) {
    const names = [];
    for (let i = 0; i < storage.length; i++) { const k = storage.key(i); if (k && k.indexOf('northstar-') === 0 && k !== PROGRESS_KEY && k !== PARTS_KEY) names.push(k); }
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
  function utf8Length(s) {
    let n = 0;
    for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); n += c < 128 ? 1 : c < 2048 || (c >= 0xD800 && c < 0xE000) ? 2 : 3; } // a surrogate pair is 4 bytes
    return n;
  }
  // work = the My_Work directory handle. Merges an existing progress.json first (mergeCopies says how), writes it, then the
  // readable pages in the hand-in folders. The file that is replaced stays beside it as progress.previous.json.
  // Returns the record as written, with its new base. A failure after progress.json was written is not thrown but
  // returned as problem: the folder has the record by then, so the browser must remember that common state.
  async function saveProgressToFolder(work, progress, idx, locks) {
    const cur = await readText(work, 'progress.json'), had = !!cur && cur.text.trim() !== ''; // an interrupted first save leaves an empty file
    let r = { progress: withoutBase(progress), differ: [], full: [], longer: [], filled: [], back: [], reads: 0 }, before = null;
    let saves = progress.base ? [progress.base.id] : [], same = false, seen, prev = null;
    if (had) {
      const f = importProgress(cur.text, idx);
      if (f.error) throw Error('My_Work\\progress.json is not a progress file from this app (' + f.error + ') Move or rename it, then save again.');
      before = f.progress;
      // A file with parts this copy cannot read counts too when it is, letter for letter, the file the base was taken from.
      seen = f.whole ? undefined : hashOf(cur.text);
      const common = progress.base && f.saves.indexOf(progress.base.id) >= 0 && progress.base.t === seen;
      r = mergeCopies(progress, before, common ? progress.base.f : null, false, idx);
      r.progress = withoutBase(r.progress);
      same = f.saves.length > 0 && canon(r.progress) === canon(before) && (!f.whole || f.saves[f.saves.length - 1].endsWith(idMark(before)));
      prev = await readText(work, PREVIOUS_FILE).catch(function (e) { if (same) return null; throw e; });
      // Parts of the file that this copy could not read are gone from the next file. No browser may take that for a
      // deletion, so the new file then does not claim to have grown from the older saves.
      // A file that is left as it is keeps its own ids: with this browser's id added, the base below would pair the newest
      // id of another folder with the state of this one, and the next save there would take the difference for deletions.
      saves = same ? f.saves : f.whole ? f.saves.concat(saves.filter(function (x) { return f.saves.indexOf(x) < 0; })) : [];
    }
    if (!same) {
      seen = undefined;
      saves = saves.concat([newSaveId(r.progress)]).slice(-MAX_SAVES);
      const text = exportProgress(Object.assign({}, r.progress, { saves: saves })), size = utf8Length(text);
      if (size > MAX_PROGRESS_BYTES) throw Error('your progress' + (had ? ' and the copy in the folder together are ' : ' is ') + size + ' bytes, over the limit of ' + MAX_PROGRESS_BYTES + '. Nothing was written. Export a backup file, then shorten long texts or remove texts listed on this page.');
      if (had) {
        if (!prev || prev.text !== cur.text) await safeWrite(work, PREVIOUS_FILE, cur.text, prev ? prev.text : null, locks);
      }
      await safeWrite(work, 'progress.json', text, cur ? cur.text : null, locks);
    }
    const saved = topOrder(Object.assign({}, r.progress, { base: Object.assign({ id: saves[saves.length - 1], f: hashesOf(r.progress) }, seen ? { t: seen } : {}) }));
    let pages = 0, handins = 0, problem = '';
    // What the pages in the folders may still show: the state before this save, and the one before that when its pages failed.
    const olds = before ? [before] : [];
    const older = prev && importProgress(prev.text, idx);
    if (older && !older.error) olds.push(older.progress);
    const writePage = async function (dir, name, text, was, empty) {
      if (!text && !was.some(Boolean)) return 0;
      const old = await readText(dir, name);
      if (text) { if (!old || old.text !== text) await safeWrite(dir, name, text, old ? old.text : null, locks); return 1; }
      // Everything in it was emptied: the page must not go on showing the old text. Only a file exactly as the app wrote it is replaced.
      if (old && was.indexOf(old.text) >= 0) await safeWrite(dir, name, empty(), old.text, locks);
      return 0;
    };
    try {
      for (const m of idx.modules) {
        const dir = await work.getDirectoryHandle(handInFolder(m), { create: true });
        pages += await writePage(dir, WORK_PAGE, moduleWorkPage(idx, saved, m), olds.map(function (p) { return moduleWorkPage(idx, p, m); }), function () { return moduleWorkPage(idx, saved, m, true); });
        handins += await writePage(dir, handinFile(m), handinMarkdown(idx, saved, m), olds.map(function (p) { return handinMarkdown(idx, p, m); }), function () { return handinMarkdown(idx, saved, m, true); });
      }
    } catch (e) { problem = String((e && e.message) || e); }
    return Object.assign({}, r, { progress: saved, folders: idx.modules.length, unchanged: same, pages: pages, handins: handins, problem: problem });
  }
  async function myWorkDir(root) {
    if (root.name === 'My_Work') return root;
    try { await root.getDirectoryHandle('App'); return await root.getDirectoryHandle('My_Work'); }
    catch (e) { throw Error('Pick the course folder (the one with Start_Here.html, My_Work and App), or My_Work itself.'); }
  }
  // The folder this copy of the course was opened from, or null when the page is not opened as a file (the web site).
  function ownFolder(loc) {
    if (!loc || loc.protocol !== 'file:') return null;
    let parts;
    try { parts = decodeURIComponent(loc.pathname).split('/').filter(Boolean).slice(0, -1); } catch (e) { return null; }
    if (!parts.length) return null;
    const drive = /^[a-z]:$/i.test(parts[0]), path = loc.host ? '\\\\' + loc.host + '\\' + parts.join('\\') : drive ? parts.join('\\') + (parts.length === 1 ? '\\' : '') : '/' + parts.join('/');
    return { parts: parts, name: parts[parts.length - 1], path: path, work: path + (/\\$/.test(path) ? '' : drive || loc.host ? '\\' : '/') + 'My_Work', key: 'course:' + (drive || loc.host ? path.toLowerCase() : path) };
  }
  function sameName(a, b) { return String(a).toLowerCase() === String(b).toLowerCase(); }
  // Folders that could be this course, seen from the one the learner picked: a folder above it is followed down along the
  // path of this page. Which one it is, is proved afterwards.
  async function courseCandidates(root, home) {
    const out = [];
    for (let i = home.parts.length - 1; i >= 0; i--) {
      if (!sameName(home.parts[i], root.name)) continue;
      try {
        let d = root;
        for (let j = i + 1; j < home.parts.length; j++) d = await d.getDirectoryHandle(home.parts[j]);
        await d.getDirectoryHandle('App'); out.push(d);
      } catch (e) { /* the path does not go on in there */ }
    }
    if (!out.length) { try { await root.getDirectoryHandle('App'); out.push(root); } catch (e) { /* not a course folder */ } }
    return out;
  }
  const CHECK_FILE = 'northstar-folder-check.gif';
  // A small picture whose width and height are the proof: 1 to 4000 each. Only its size is read; it is never shown.
  function checkPicture(w, h) { return new Uint8Array([71, 73, 70, 56, 57, 97, w & 255, w >> 8, h & 255, h >> 8, 128, 0, 0, 0, 0, 0, 255, 255, 255, 44, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 68, 1, 0, 59]); }
  // Is dir the folder this page runs from? A handle does not tell its path, so the page writes a picture there and then
  // looks for it beside itself. sizeOf(name) gives [width, height] of a picture beside the page, or null.
  async function isOwnFolder(dir, sizeOf) {
    const n = function () { return 1 + Math.floor(Math.random() * 4000); }, w = n(), h = n();
    try {
      const file = await dir.getFileHandle(CHECK_FILE, { create: true }), out = await file.createWritable();
      await out.write(checkPicture(w, h)); await out.close();
      const got = await sizeOf(CHECK_FILE);
      return !!got && got[0] === w && got[1] === h;
    } finally { try { await dir.removeEntry(CHECK_FILE); } catch (e) { /* written over by the next check */ } }
  }
  function moduleStats(mod, progress) {
    const total = mod.lessons.length;
    const read = mod.lessons.filter(function (l) { return isRead(progress, l.slug); }).length;
    return { read: read, total: total, pct: total ? Math.round(100 * read / total) : 0 };
  }
  // The first unread lesson: of the track the learner follows, otherwise of the whole course.
  function nextLesson(idx, progress) {
    const tr = trackOf(idx, progress);
    for (const l of tr ? tr.lessons : idx.lessons) if (l.doc && !isRead(progress, l.slug)) return l;
    return null;
  }
  // The time of lessons and Missions, in minutes. Every number is an estimate: nobody has been timed (MF-99, MF-138).
  function missionTime(list) { return list.reduce(function (a, m) { const t = m.mission.time; return t ? [a[0] + t[0], a[1] + t[1]] : a; }, [0, 0]); }
  function sumMinutes(lessons) { return lessons.reduce(function (a, l) { return a + (l.minutes || 0); }, 0); }
  function hourRange(t) {   // minutes for short work, half hours up to ten hours, whole hours above
    if (t[1] && (t[1] < 120 || (t[1] === 120 && t[0] < 120 && t[0] % 30))) return t[0] === t[1] ? t[0] + ' minutes' : t[0] + ' to ' + t[1] + ' minutes';
    const step = t[1] <= 600 ? 2 : 1, a = Math.round(t[0] / 60 * step) / step, b = Math.round(t[1] / 60 * step) / step;
    return a === b ? plural(a, 'hour') : a + ' to ' + b + ' hours';
  }
  // Optional lessons among the questions of a test or checkpoint
  function optionalNote(idx, questions) {
    const n = (questions || []).filter(function (q) { return (idx.bySlug[q.lesson] || {}).optional; }).length;
    return n ? ' ' + plural(n, 'question') + (n === 1 ? ' comes' : ' come') + ' from optional lessons.' : '';
  }
  // What is left to do on the followed track, or in the whole course
  function routeLeft(idx, progress, lessons, modules) {
    return { lessons: sumMinutes(lessons.filter(function (l) { return !isRead(progress, l.slug); })),
      missions: missionTime(modules.filter(function (m) { return m.mission.doc && missionStatus(progress, m.number).state !== 'handed in'; })) };
  }
  // Hours a week into calendar time. The short end is the printed times alone; the long end adds half again for review, repeats
  // and labs that go wrong. That half is a judgment, and the page says so.
  const REVIEW = 1.5, WEEKS_A_MONTH = 52 / 12;
  function paceOf(progress) { return ((progress && progress.settings) || {}).pace || PACE_DEFAULT; }
  function calendar(route, pace) {
    const months = [route.lessons + route.missions[0], (route.lessons + route.missions[1]) * REVIEW].map(function (min) { return min / 60 / pace / WEEKS_A_MONTH; });
    if (months[1] < 1) return 'less than a month';
    if (months[0] < 24) return Math.max(1, Math.round(months[0])) + ' to ' + Math.ceil(months[1]) + ' months';
    return months.map(function (x) { return (Math.round(x / 6) / 2).toString(); }).join(' to ') + ' years';
  }
  function paceField(progress) {
    return '<p><label>Hours a week I have for this: <input type="number" class="pace" min="1" max="' + PACE_MAX + '" step="1" inputmode="numeric" data-action="pace" value="' + paceOf(progress) + '"></label></p>';
  }
  const PACE_NOTE = '<p class="small">These are estimates. Nobody has been timed. The shorter time is the lessons and Missions alone. The longer one adds half again, our guess, for review, repeats and labs that go wrong. Capstones and exam study come on top.</p>';
  function paceTable(idx, progress) {
    const pace = paceOf(progress), mine = trackOf(idx, progress);
    const rows = (idx.C.tracks || []).map(function (x) {
      const tr = mine && mine.id === x.id ? mine : idx.tracks[x.id];
      return [link('tracks/' + x.id, esc(x.title)), { lessons: tr.minutes, missions: missionTime(idx.modules.filter(function (m) { return tr.kept[m.number]; })) }];
    }).concat([['The whole course', { lessons: sumMinutes(idx.lessons), missions: missionTime(idx.modules) }]]);
    return '<table><thead><tr><th scope="col">Route</th><th scope="col">Lessons</th><th scope="col">Missions</th><th scope="col">At ' + plural(pace, 'hour') + ' a week</th></tr></thead><tbody>' +
      rows.map(function (x) { return '<tr><th scope="row">' + x[0] + '</th><td>' + plural(Math.round(x[1].lessons / 60), 'hour') + '</td><td>' + hourRange(x[1].missions) + '</td><td>' + calendar(x[1], pace) + '</td></tr>'; }).join('') +
      '</tbody></table>';
  }
  function paceCard(idx, progress) {
    return '<section class="card" id="pace" data-open><h2>How long will it take?</h2>' + paceField(progress) + '<div data-pace-out="table">' + paceTable(idx, progress) + '</div>' +
      PACE_NOTE + '<p class="small">With under about 10 hours a week, take one track first and add single modules afterward.</p></section>';
  }
  function paceLeft(idx, progress) {
    const tr = trackOf(idx, progress), left = tr ? routeLeft(idx, progress, tr.lessons, idx.modules.filter(function (m) { return tr.kept[m.number]; })) : routeLeft(idx, progress, idx.lessons, idx.modules);
    const what = [left.lessons ? 'about ' + plural(Math.max(1, Math.round(left.lessons / 60)), 'hour') + ' of lessons' : '', left.missions[1] ? hourRange(left.missions) + ' of Missions' : ''].filter(Boolean);
    return '<p>' + (tr ? 'In your ' + esc(tr.title) + ' track: ' : 'In the whole course: ') +
      (what.length ? what.join(' and ') + '. At ' + plural(paceOf(progress), 'hour') + ' a week that is ' + calendar(left, paceOf(progress)) + '.' : 'every lesson is read and every Mission handed in.') + '</p>';
  }
  // A module as this learner has to do it. When the followed track covers the module, only the track's lessons count, and
  // its Mission counts only when the track keeps it. complete needs both: the lessons read and the Mission handed in. The word itself is not shown.
  function moduleState(idx, progress, m) {
    const tr = trackOf(idx, progress), inTrack = !!tr && !!tr.modules[m.number];
    const lessons = m.lessons.map(function (l) { return idx.bySlug[l.slug]; }).filter(function (l) { return !inTrack || tr.set[l.slug]; });
    const read = lessons.filter(function (l) { return isRead(progress, l.slug); }).length, total = lessons.length;
    const mission = missionStatus(progress, m.number).state, handed = mission === 'handed in';
    const needed = !!m.mission.doc && (!inTrack || !!tr.kept[m.number]), must = lessons.filter(function (l) { return !l.optional; }),
      lessonsDone = total > 0 && must.every(function (l) { return isRead(progress, l.slug); });   // optional lessons don't hold a module open
    const complete = lessonsDone && (!needed || handed), part = total < m.lessons.length;
    // What was done, in plain words (MF-100): the module test counts toward nothing, so the words say when it was not taken.
    const test = ((progress.modules || {})[m.number] || {}).test, hasTest = Array.isArray(m.test) && m.test.length > 0;
    const pill = complete ? [(part ? 'Track lessons read' : read < total ? 'Needed lessons read' : 'Lessons read') + (needed ? ', Mission handed in' : '') + (!hasTest ? '' : test ? ', test ' + scoreShort(test) : ', test not taken'), hasTest && !test ? 'next' : 'ok'] : lessonsDone ? ['Lessons done, Mission open', 'next']
      : handed ? ['Mission handed in', 'ok'] : tr && !inTrack ? ['not in your track', 'muted'] : null;
    return { track: inTrack ? tr : null, outside: !!tr && !inTrack, lessons: lessons, read: read, total: total, pct: total ? Math.round(100 * read / total) : 0,
      minutes: lessons.reduce(function (a, l) { return a + (l.minutes || 0); }, 0), mission: mission, needed: needed, lessonsDone: lessonsDone, complete: complete, pill: pill };
  }
  // The module before (dir -1) or after (dir 1) this one: in the followed track when it covers this module, else in the course.
  function moduleBeside(idx, progress, n, dir) {
    const tr = trackOf(idx, progress);
    const list = tr && tr.modules[n] ? tr.order : idx.modules;
    return list[list.indexOf(idx.byModule[n]) + dir] || null;
  }
  // Flashcards open on the module being studied: the one opened last in this visit, else the one of the next lesson.
  function defaultDeck(idx, progress, here) {
    const next = nextLesson(idx, progress), n = here || (next ? next.module.number : 'all');
    return deckFor(idx, n).length ? n : 'all';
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
  function setCheckpointScore(progress, k, value, nowIso) {
    const out = copyProgress(progress);
    out.checkpoints = Object.assign({}, out.checkpoints || {});
    out.checkpoints[k] = nextScore(out.checkpoints[k], value, nowIso);
    return topOrder(out);
  }
  // again: a lesson's blocks redone in the same visit change its score but are not another attempt.
  function nextScore(old, value, nowIso, again) {
    const now = nowIso || new Date().toISOString();
    if (!old) return { best: value, last: value, attempts: 1, first: value, firstOn: now, on: now };
    const out = { best: Math.max(old.best, value), last: value, attempts: again ? old.attempts : Math.min(old.attempts + 1, 100000) };
    if (old.firstOn) { out.first = old.first; out.firstOn = old.firstOn; }
    out.on = now;
    return out;
  }
  function setQuizScore(progress, slug, value, nowIso, again) {
    const out = copyProgress(progress), cur = Object.assign({}, out.lessons[slug] || {});
    cur.quiz = nextScore(cur.quiz, value, nowIso, again);
    return putLesson(out, slug, inOrder(cur, ['read', 'readOn', 'quiz', 'notes', 'tables']));
  }
  function setTestScore(progress, n, value, nowIso) {
    const out = copyProgress(progress), cur = Object.assign({}, out.modules[n] || {});
    cur.test = nextScore(cur.test, value, nowIso);
    out.modules[n] = inOrder(cur, ['test', 'mission', 'tables', 'handin', 'writeup']);
    return out;
  }
  // The questions of a lesson, a module test or a checkpoint with the keys their answers are stored under.
  function scopeOf(id) { const p = String(id).split('|'); return p[0] === 'm' ? 'module:' + p[1] : p[0] === 'c' ? 'checkpoint:' + p[1] : p[1]; }
  function questionsOf(idx, scope) {
    const all = idx.questions = idx.questions || {};
    if (own(all, scope)) return all[scope];
    const p = String(scope).split(':'), one = p[0] === 'module' ? moduleBlock(idx, p[1]) : p[0] === 'checkpoint' ? checkpointBlock(idx, p[1]) : null;
    const blocks = p.length > 1 ? (one ? [one] : []) : lessonBlocks(idx, scope), out = { blocks: blocks, keys: {}, byKey: {} };
    blocks.forEach(function (b) {
      out.keys[b.id] = b.items.map(function (it) {
        const h = hashOf([it.type, it.prompt, it.options || '']);
        let k = h, n = 1;
        while (own(out.byKey, k)) k = h + '~' + (++n); // the same question twice in one lesson
        out.byKey[k] = { item: it, block: b };
        return k;
      });
    });
    return (all[scope] = out);
  }
  function blockOf(idx, id) { return questionsOf(idx, scopeOf(id)).blocks.filter(function (b) { return b.id === id; })[0] || null; }
  // What the record holds for a block: { resp: { <question number>: answer }, done, score }.
  function blockState(idx, progress, b) {
    const scope = scopeOf(b.id), saved = (progress.answers || {})[scope] || {}, keys = questionsOf(idx, scope).keys[b.id], resp = {};
    let done = keys.length > 0;
    keys.forEach(function (k, i) { const e = own(saved, k) ? saved[k] : null; if (e) resp[i] = e.t === undefined ? e.v : e.t; if (!e || !e.d) done = false; });
    return done ? { resp: resp, done: true, score: scoreBlock(b.items, resp) } : { resp: resp, done: false };
  }
  // change(key, item, number, entry or undefined) returns the new entry, or null for none.
  function changeAnswers(idx, progress, b, change) {
    const scope = scopeOf(b.id), out = copyProgress(progress), all = Object.assign({}, out.answers || {}), cur = Object.assign({}, all[scope] || {});
    questionsOf(idx, scope).keys[b.id].forEach(function (k, i) {
      const e = cleanAnswer(change(k, b.items[i], i, cur[k]));
      if (e) cur[k] = e; else delete cur[k];
    });
    if (Object.keys(cur).length) all[scope] = cur; else delete all[scope];
    if (Object.keys(all).length) out.answers = all; else delete out.answers;
    return topOrder(out);
  }
  function answerEntry(it, value, done) {
    const x = String(value === undefined || value === null ? '' : value), e = it.type === 'self' ? { t: x.slice(0, MAX_ANSWER) } : { v: x.slice(0, MAX_SHORT) };
    if (done) e.d = true;
    return e;
  }
  function setDraft(idx, progress, id, n, value) { // an answer as it is typed; a submitted block does not change
    const b = blockOf(idx, id), st = b && blockState(idx, progress, b);
    if (!b || st.done || !b.items[n] || (st.resp[n] || '') === String(value)) return progress;
    return changeAnswers(idx, progress, b, function (k, it, i, e) { return i === Number(n) ? answerEntry(it, value, false) : e; });
  }
  function reopenBlock(idx, progress, id) { // Try again: empties the graded answers and keeps what the learner wrote
    const b = blockOf(idx, id);
    return b ? changeAnswers(idx, progress, b, function (k, it, i, e) { return e && written(e) ? { t: e.t } : null; }) : progress;
  }
  function unanswered(b, resps) { // numbers of the questions without an answer; a self-check may stay empty
    return b.items.map(function (it, i) { return it.type === 'self' || gradeItem(it, (resps || {})[i]).answered ? -1 : i; }).filter(function (i) { return i >= 0; });
  }
  function lostAnswers(idx, progress, slug) { // written answers whose question is no longer in the lesson: [{ key, text }]
    const saved = (progress.answers || {})[slug] || {}, now = questionsOf(idx, slug).byKey;
    return Object.keys(saved).filter(function (k) { return !own(now, k) && written(saved[k]); }).sort().map(function (k) { return { key: k, text: saved[k].t }; });
  }
  function dropAnswer(progress, scope, key) {
    const out = copyProgress(progress), all = Object.assign({}, out.answers || {}), cur = Object.assign({}, all[scope] || {});
    delete cur[key];
    if (Object.keys(cur).length) all[scope] = cur; else delete all[scope];
    if (Object.keys(all).length) out.answers = all; else delete out.answers;
    return out;
  }
  function isGraded(b) { return b.items.some(function (it) { return it.type === 'choice' || it.type === 'fill'; }); }
  function lessonResult(idx, p, scope) { // percent correct over all graded blocks (also of a test), or null while one is open
    const states = questionsOf(idx, scope).blocks.filter(isGraded).map(function (x) { return blockState(idx, p, x); });
    if (!states.length || states.some(function (st) { return !st.done; })) return null;
    return percent(states.reduce(function (n, st) { return n + st.score.correct; }, 0), states.reduce(function (n, st) { return n + st.score.total; }, 0));
  }
  // Submits one block and stores its answers. A module test or checkpoint saves its score on every submit. A lesson's score
  // is saved once every block with auto-graded questions has been submitted, on whatever day, then again on each later
  // submit: auto-graded answers correct over the whole lesson. Format checks and self-checks never count.
  // ui.scored: the lessons whose score was saved in this visit; redoing a block then is not another attempt.
  function submitBlock(idx, progress, ui, id, resps, nowIso) {
    const b = blockOf(idx, id), scope = scopeOf(id), kind = String(id).charAt(0), arg = String(id).split('|')[1];
    if (!b) return { progress: progress, saved: null, remaining: 0 };
    const p = changeAnswers(idx, progress, b, function (k, it, i) { return answerEntry(it, (resps || {})[i], true); });
    const left = questionsOf(idx, scope).blocks.filter(function (x) { return isGraded(x) && !blockState(idx, p, x).done; }).length;
    if (left || !isGraded(b)) return { progress: p, saved: null, remaining: left };
    const v = lessonResult(idx, p, scope), done = ui.scored = ui.scored || {}, again = !!done[scope];
    done[scope] = true;
    return { progress: kind === 'm' ? setTestScore(p, arg, v, nowIso) : kind === 'c' ? setCheckpointScore(p, arg, v, nowIso) : setQuizScore(p, arg, v, nowIso, again), saved: v, remaining: 0 };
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
  // Audit fix (December 18, 2026): choice options are shown in a fixed shuffled order per question, so the right answer
  // is not usually the first one. Seeded by the block id and question number (FNV-1a + a small LCG + Fisher-Yates):
  // the same question always shows the same order, and each radio keeps its source index as its value, so grading,
  // saved answers and the "Answer:" feedback are unchanged.
  function optionOrder(key, n) {
    let h = 2166136261;
    for (let k = 0; k < key.length; k++) { h ^= key.charCodeAt(k); h = Math.imul(h, 16777619) >>> 0; }
    const order = [];
    for (let k = 0; k < n; k++) order.push(k);
    for (let k = n - 1; k > 0; k--) {
      h = (Math.imul(h, 1664525) + 1013904223) >>> 0;
      const r = h % (k + 1), t = order[k]; order[k] = order[r]; order[r] = t;
    }
    return order;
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
        h += optionOrder(block.id + '|' + i, it.options.length).map(function (j) {
          const o = it.options[j];
          return '<label class="opt"><input type="radio" name="' + esc(block.id + '|' + i) + '" value="' + j + '"' + attrs + (val === String(j) ? ' checked' : '') + (done ? ' disabled' : '') + '> ' + esc(o) + '</label>';
        }).join('');
      } else if (it.type === 'self') {
        h += '<textarea rows="3" maxlength="' + MAX_ANSWER + '"' + attrs + ' aria-label="Your answer"' + (done ? ' readonly' : '') + '>' + esc(val) + '</textarea>' + (done ? '' : '<p class="small">Saved as you type, up to ' + MAX_ANSWER + ' characters.</p>');
      } else {
        h += '<input type="text" autocomplete="off" spellcheck="false" maxlength="' + MAX_SHORT + '"' + attrs + ' aria-label="Your answer" value="' + esc(val) + '"' + (done ? ' readonly' : '') + '>';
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
  const OLD_SCORE_MS = 183 * 86400000; // half a year: then a module test or checkpoint offers another go
  function scoreLine(sc, what, now) { // now: for a test, to say when the last one is long ago
    if (!sc) return esc(what) + ': no score saved yet.';
    return esc(what) + ': best ' + sc.best + '%, last ' + sc.last + '% (' + plural(sc.attempts, 'attempt') + ').' +
      (sc.firstOn && (sc.attempts > 1 || sc.first !== sc.last) ? ' First: ' + sc.first + '% on ' + dayOf(sc.firstOn) + '.' : '') + (sc.on ? ' Last taken on ' + dayOf(sc.on) + '.' : '') +
      (now && sc.on && now - Date.parse(sc.on) > OLD_SCORE_MS ? ' That is more than six months ago. Take it again?' : '');
  }
  // A score in a few words: the last one stands first when it is below the best.
  function scoreShort(sc) { return sc.last < sc.best ? 'last ' + sc.last + '%' + (sc.on ? ' on ' + dayOf(sc.on) : '') + ', best ' + sc.best + '%' : 'best ' + sc.best + '%'; }
  function scoreColor(sc) { return sc && sc.last === sc.best ? 'ok' : 'muted'; }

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
      if (opts && opts.before && s.heading === 'Before you start') body = opts.before(body);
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
  // Phase A (December 18, 2026): on a phone the chips wrapped to five rows before any content, so under 600 px app.css
  // shows the same buttons as one folded "Jump to a section" list instead (one or the other is shown, never both).
  function sectionChips(sections) {
    const btns = sections.map(function (s, i) {
      return '<button type="button" data-action="scroll" data-target="sec-' + (i + 1) + '">' + esc(s.heading) + '</button>';
    }).join('');
    return '<nav class="chips" aria-label="Sections">' + btns + '</nav>' +
      '<details class="jumpto"><summary>Jump to a section</summary><nav class="jumplist" aria-label="Sections">' + btns + '</nav></details>';
  }
  // The Display panel in the top bar (Phase A): theme and text size, saved with progress (settingsOf, setSetting).
  function displayPanel(st) {
    const group = function (name, label, list) {
      return '<fieldset class="disp-group"><legend>' + label + '</legend>' + list.map(function (o) {
        return '<label class="disp-opt"><input type="radio" name="disp-' + name + '" value="' + o[0] + '" data-display-set="' + name + '"' +
          (o[0] === st[name] ? ' checked' : '') + '>' + o[1] + '</label>';
      }).join('') + '</fieldset>';
    };
    return group('theme', 'Theme', [['dark', 'Dark'], ['light', 'Light'], ['sepia', 'Sepia']]) +
      group('text', 'Text size', [['small', 'Small'], ['normal', 'Normal'], ['large', 'Large'], ['larger', 'Larger']]) +
      '<p class="small">Kept with your progress in this browser and in backup files.</p>';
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
  function lessonRow(l, progress, o) { // o: { next: slug of the lesson to read next, track: the track this list is shown for }
    const read = isRead(progress, l.slug), isNext = !!(o && o.next === l.slug), skip = !!(o && o.track && !o.track.set[l.slug]);
    const title = l.doc ? link('lesson/' + l.slug, esc('Lesson ' + l.number + ': ' + l.title)) : esc('Lesson ' + l.number + ': ' + l.title) + ' ' + badge(l.unreleased ? 'not yet released' : 'not yet written', 'muted');
    return '<li class="' + (read ? 'read' : '') + '"><span class="tick" aria-hidden="true">' + (read ? '✓' : '') + '</span><span>' + title + (isNext ? ' ' + badge('Next', 'next') : '') + (l.optional ? ' ' + badge('optional', 'muted') : '') + (skip ? ' ' + badge('not in your track', 'muted') : '') + '</span>' +
      '<span class="meta">' + (l.minutes ? l.minutes + ' min' : '') + (read ? ' · read' : '') + '</span></li>';
  }
  function checkpointLabel(c) { return 'Checkpoint ' + c.number + ': Modules ' + c.covers[0] + ' to ' + c.after; }
  function checkpointRow(idx, m, progress) {
    const c = (idx.checkpointAfter || {})[m.number];
    if (!c) return '';
    const sc = checkpointScore(progress, c.number);
    return '<li class="checkpoint-row"><span class="tick" aria-hidden="true">◆</span>' + link('checkpoint/' + c.number, esc(checkpointLabel(c))) +
      '<span class="meta">' + plural(c.questions.length, 'question') + ', practice' + (sc ? ' · ' + scoreShort(sc) : '') + '</span></li>';
  }
  function missionRow(m, progress, track) { // track: the track this list is shown for; a Mission it leaves out says so
    const t = esc(m.mission.title + ': ' + m.mission.assignment), st = missionStatus(progress, m.number);
    const meta = [m.mission.time ? hourRange(m.mission.time) : '', m.mission.seeded ? 'fresh data each attempt' : '', !m.mission.doc ? '' : st.state === 'handed in' ? 'handed in ' + st.date : st.state].filter(Boolean).join(' · ');
    return '<li class="mission-row"><span class="tick" aria-hidden="true">' + (st.state === 'handed in' ? '✓' : '▶') + '</span>' +
      '<span>' + (m.mission.doc ? link('mission/' + m.number, t) : t + ' ' + badge('not yet written', 'muted')) + (track && !track.kept[m.number] ? ' ' + badge('not in your track', 'muted') : '') + '</span>' +
      (meta ? '<span class="meta">' + meta + '</span>' : '') + '</li>';
  }
  // What the "Before you start" section says about a lesson that the followed track does not hold. marks: this page's row
  // of prereq_marks.json. Only links above the reminders get a note; the reminder itself is the answer to it.
  const REMINDERS_START = '<strong>If you have not read one of these';
  function trackNotes(html, tr, page, marks) {
    if (!tr) return html;
    const inTrack = page.indexOf('mission-') === 0 ? !!tr.kept[page.slice(8)] : !!tr.set[page], row = (marks || {})[page] || {}, done = {};
    const cut = html.indexOf(REMINDERS_START), top = cut < 0 ? html : html.slice(0, cut);
    return top.replace(/<a [^>]*href="#lesson\/([a-z0-9-]+)"[^>]*>[\s\S]*?<\/a>/g, function (a, slug) {
      if (tr.set[slug] || done[slug]) return a;
      done[slug] = true;
      return a + ' <span class="track-skip">(not in your track' + (!inTrack ? '' : row[slug] === 'recall' ? '; the reminder below is enough' : row[slug] === 'helpful' ? '; helpful, not needed' : '') + ')</span>';
    }) + (cut < 0 ? '' : html.slice(cut));
  }
  function trackButton(id, label, cls) {
    return '<button type="button" class="btn' + (cls ? ' ' + cls : '') + '" data-action="track-set" data-track="' + esc(id) + '">' + esc(label) + '</button>';
  }
  function moduleLink(m, before, after, cls) { return link('module/' + m.number, before + esc(m.label + ': ' + m.title) + after, cls); }

  // ------------------------------------------------------------------ views
  const views = {};

  views.home = function (ctx) {
    const idx = ctx.idx, p = ctx.progress;
    const totalRead = idx.lessons.filter(function (l) { return isRead(p, l.slug); }).length;
    const next = nextLesson(idx, p), tr = trackOf(idx, p), states = {}, road = (ctx.ui && ctx.ui.road) || {};
    idx.modules.forEach(function (m) { states[m.number] = moduleState(idx, p, m); });
    const trackRead = tr ? tr.lessons.filter(function (l) { return isRead(p, l.slug); }).length : 0;
    const main = tr ? { read: trackRead, total: tr.lessons.length } : { read: totalRead, total: idx.lessons.length };
    main.pct = main.total ? Math.round(100 * main.read / main.total) : 0;
    // what the learner opened or closed on this page during this visit wins over the default (the current part and module open)
    const isOpen = function (key, def) { return (own(road, key) ? road[key] : def) ? ' open' : ''; };
    const allMin = idx.lessons.reduce(function (a, l) { return a + (l.minutes || 0); }, 0), tracks = idx.C.tracks || [];
    const counts = tracks.map(function (t) { return t.count; });
    // Phase A: the logo is the company the learner protects, not the course's maker (Lesson 1.1: "Northstar Research, the
    // small lab you'll be helping to protect throughout this course"); a role track is offered beside the first lesson.
    let h = '<figure class="home-logo"><img src="assets/northstar-logo.png" alt="Northstar Research" width="880" height="651">' +
      '<figcaption>Northstar Research: the small lab you help protect throughout this course</figcaption></figure>' +
      '<section class="hero"><div><p class="kicker">Course roadmap</p><h1>Northstar Mission Academy</h1>' +
      '<p class="lead">Parts, then modules, then lessons. Every module ends with its Mission: hands-on work you hand in to your portfolio.</p>' +
      '<p class="actions">' + (next ? link('lesson/' + next.slug, esc((main.read ? 'Continue: Lesson ' : 'Start: Lesson ') + next.number + ' ' + next.title), 'btn primary') : '<span class="btn">Every lesson' + (tr ? ' in your track' : '') + ' is marked read</span>') +
      (tr ? link('tracks/' + tr.id, 'Open your track', 'btn') : tracks.length ? link('tracks', 'Pick a track', 'btn') : '') +
      link('lab', 'PC &amp; lab setup', 'btn') + link(docRoute(idx.C.course_map), 'Printable course map', 'btn') + '</p>' +
      (tr ? '<p class="track-line">You follow the <b>' + esc(tr.title) + '</b> track: ' + tr.lessons.length + ' lessons, about ' + Math.round(tr.minutes / 60) + ' hours. ' + trackButton('all', 'Switch to the whole course') + '</p></div>' :
      '<p class="small size-note">The whole course is long: ' + idx.lessons.length + ' lessons, about ' + Math.round(allMin / 60) + ' hours of lessons and about ' + hourRange(missionTime(idx.modules)) + ' of Missions, before capstones. ' + link('tracks', 'How long is that for me?') +
      (tracks.length ? ' A role track is the shorter route: it keeps the ' + Math.min.apply(null, counts) + ' to ' + Math.max.apply(null, counts) + ' lessons one entry-level job leans on. With under about 10 hours a week, take a track first and single modules afterward.' : '') + '</p>' +
      '<p class="small level-note">The course prepares for entry-level security work. Some lessons go further, but this is not a specialist course.</p>' +
      '<p class="small promise-note">You get skills and a portfolio, not a certificate or college credit. No teacher checks your work: scripts, rubrics and model answers help you check it yourself. We have no figures on how many people finish or find work.</p></div>') +
      '<div class="stats"><p><b>' + main.read + ' / ' + main.total + '</b> ' + (tr ? 'track lessons read</p><p class="small">' + totalRead + ' / ' + idx.lessons.length + ' in the whole course</p>' : 'lessons read</p>') + '<p><b>' + idx.modules.length + '</b> modules and electives</p>' +
      '<p><b>' + idx.modules.filter(function (m) { return m.mission.doc; }).length + '</b> Missions</p>' + bar(main, main.read + ' of ' + main.total + (tr ? ' track' : '') + ' lessons read') + '</div></section>';
    // Parts fold (December 23, 2026): the part being studied is open, the others show their goal, size and progress.
    const parts = idx.C.parts.map(function (part, i) {
      const ms = part.modules.map(function (pm) { return idx.byModule[pm.number]; });
      const mine = ms.filter(function (m) { return !states[m.number].outside; }), use = mine.length ? mine : ms;
      const sum = function (k) { return use.reduce(function (a, m) { return a + states[m.number][k]; }, 0); };
      const x = { key: 'part-' + (i + 1), title: part.title, level: part.level, modules: ms, outside: !mine.length, read: sum('read'), total: sum('total'), minutes: sum('minutes'),
        done: use.filter(function (m) { return states[m.number].complete; }).length, count: use.length, current: next ? next.module.part === part.title : i === 0 };
      x.pct = x.total ? Math.round(100 * x.read / x.total) : 0;
      return x;
    });
    h += '<nav class="partstrip" aria-label="Progress by part">' + parts.map(function (x) {
      return '<button type="button" data-action="scroll" data-target="' + x.key + '"' + (x.current ? ' class="current"' : '') + ' title="' + esc(x.title) + '" aria-label="' + esc(x.title + ': ' + x.read + ' of ' + x.total + ' lessons read' + (x.current ? ', current part' : '')) + '">' +
        '<span class="seg"><span style="width:' + x.pct + '%"></span></span><span class="seg-name">' + esc(x.title) + '</span></button>';
    }).join('') + '</nav>';
    for (const x of parts) {
      h += '<details class="part" id="' + x.key + '" data-road="' + x.key + '"' + isOpen(x.key, x.current) + '><summary><span class="part-text"><h2>' + esc(x.title) + ' <span class="level">' + esc(x.level) + '</span></h2>' +
        (PART_GOALS[x.title] ? '<span class="part-goal">' + esc(PART_GOALS[x.title]) + '</span>' : '') +
        '<span class="part-meta">' + plural(x.count, 'module') + ' · ' + plural(x.total, tr && !x.outside ? 'track lesson' : 'lesson') + ' · about ' + plural(Math.round(x.minutes / 60), 'hour') + (x.outside ? ' ' + badge('not in your track', 'muted') : '') + '</span></span>' +
        '<span class="part-prog"><span class="mcount">' + x.read + ' of ' + x.total + ' read' + (x.done ? ' · ' + (tr && !x.outside ? 'track ' : '') + 'lessons and Missions done in ' + x.done + ' of ' + plural(x.count, 'module') : '') + '</span>' + bar(x) + '</span></summary><div class="modules">';
      for (const m of x.modules) {
        const st = states[m.number], o = { next: next && next.slug, track: st.track };
        h += '<details class="module" data-road="m-' + esc(m.number) + '"' + isOpen('m-' + m.number, !!next && next.module.number === m.number) + '><summary>' +
          '<span class="mlabel">' + esc(m.label) + '</span><span class="mtitle">' + esc(m.title) + (st.pill ? ' ' + badge(st.pill[0], st.pill[1]) : '') + '</span>' +
          '<span class="mcount">' + st.read + ' of ' + st.total + '</span>' + bar(st) + '</summary>' +
          '<ol class="lessons">' + m.lessons.map(function (l) { return lessonRow(idx.bySlug[l.slug], p, o); }).join('') + missionRow(m, p, st.track) + checkpointRow(idx, m, p) + '</ol>' +
          '<p>' + link('module/' + m.number, 'Open ' + esc(m.label) + ' page') + '</p></details>';
      }
      h += '</div></details>';
    }
    return h;
  };

  views.module = function (ctx, n) {
    const idx = ctx.idx, p = ctx.progress, m = idx.byModule[n], st = moduleState(idx, p, m);
    const minutes = m.lessons.reduce(function (a, l) { return a + (l.minutes || 0); }, 0);
    const extra = m.lessons.map(function (l) { return idx.bySlug[l.slug]; }).filter(function (l) { return l.optional; });
    const exams = Object.keys(idx.C.exammaps || {}).filter(function (k) { const t = JSON.stringify(idx.C.exammaps[k].objectives); return extra.some(function (l) { return t.indexOf('"' + l.slug + '"') >= 0; }); });
    const examNames = exams.map(function (k) { const x = idx.C.exammaps[k]; return link('exam/' + k, esc(x.examName + ' ' + x.exam) + ' map'); });
    if (idx.C.secplus && extra.some(function (l) { return JSON.stringify(idx.C.secplus.objectives).indexOf('"' + l.slug + '"') >= 0; })) examNames.unshift(link('secplus', 'Security+ SY0-801 map'));
    const tb = moduleBlock(idx, n), tst = tb ? blockState(idx, p, tb) : null, tsaved = ((p.modules || {})[n] || {}).test || null;
    // Steps in the order to do them (December 23, 2026): lessons, module test, Mission, checkpoint. data-open: starts open.
    let step = 0;
    const head = function (title, text, cls) { return '<h2><span class="stepno">' + (++step) + '.</span> ' + esc(title) + ' ' + badge(text, cls) + '</h2>'; };
    const nextHere = st.lessons.filter(function (l) { return l.doc && !isRead(p, l.slug); })[0], o = { next: nextHere && nextHere.slug, track: st.track };
    const lessonCard = '<section class="card" id="lessons" data-open>' + head('Lessons', st.read + ' of ' + st.total + (st.track ? ' track lessons' : '') + ' read', st.lessonsDone ? 'ok' : 'muted') +
      '<ol class="lessons">' + m.lessons.map(function (l) { return lessonRow(idx.bySlug[l.slug], p, o); }).join('') + '</ol></section>';
    const testCard = tb ? '<section class="card check test" id="module-test">' + head('Module test', tsaved ? scoreShort(tsaved) : 'not taken', scoreColor(tsaved)) +
      '<p>' + plural(tb.items.length, 'question') + ' from this module\'s lessons, all auto-graded. Take it before the Mission.' + optionalNote(idx, m.test) + '</p><p class="small">' + scoreLine(tsaved, 'Module test', Date.now()) + '</p>' +
      quizBlock(tb, tst, idx) + '</section>' : '';
    const items = m.mission.doc ? handinItems(idx.A.docs[m.mission.doc].text) : [];
    const missionCard = '<section class="card handin" id="mission" data-open>' + head(m.mission.title, m.mission.doc ? st.mission : 'not yet written', st.mission === 'handed in' ? 'ok' : 'muted') +
      '<p>' + esc(m.mission.assignment) + (st.track && !st.needed && m.mission.doc ? ' ' + badge('not in your track', 'muted') : '') + '</p>' +
      (items.length ? '<h3>What you hand in</h3><ol class="handin-list">' + items.map(function (it) { return '<li>' + esc(it.label) + '</li>'; }).join('') + '</ol>' : '') +
      (m.mission.seeded ? '<p class="small">This Mission ships a data generator: each attempt can use fresh data.</p>' : '') +
      (m.mission.doc ? '<p class="actions">' + link('mission/' + m.number, 'Open ' + esc(m.mission.title), 'btn primary') + '</p>' : '') + '</section>';
    const before = moduleBeside(idx, p, n, -1), after = moduleBeside(idx, p, n, 1);
    return crumbs([['Roadmap', 'home'], [m.label, '']]) +
      '<header class="page-head"><p class="kicker">' + esc(m.part) + ' · ' + esc(m.level) + '</p><h1>' + esc(m.label + ': ' + m.title) + '</h1>' +
      (m.number === '0' ? '<p class="skip-note">Already work in IT support? You can skip this module and start at Module 1.</p>' : '') +
      '<p>' + plural(m.lessons.length, 'lesson') + ', about ' + Math.round(minutes / 60) + ' hours of reading and practice, then ' + esc(m.mission.title) + (m.mission.time ? ' (about ' + hourRange(m.mission.time) + ')' : '') + '.' +
      (extra.length ? ' ' + (extra.length === 1 ? 'One lesson is' : extra.length + ' lessons are') + ' marked optional, about ' + plural(Math.round(sumMinutes(extra) / 60), 'hour') + ': no Mission, capstone, track or needed lesson builds on ' + (extra.length === 1 ? 'it' : 'them') + '. Read ' + (extra.length === 1 ? 'it' : 'them') + ' for depth, now or later.' + (examNames.length ? ' The ' + examNames.join(' and the ') + (examNames.length === 1 ? ' names' : ' name') + (extra.length === 1 ? ' it.' : ' some of them.') : '') : '') +
      (st.track && st.total < m.lessons.length ? ' Your ' + esc(st.track.title) + ' track uses ' + st.total + ' of them.' : st.outside ? ' This module is not in your ' + esc(trackOf(idx, p).title) + ' track.' : '') + '</p>' + bar(st) +
      '<p class="small">' + st.read + ' of ' + st.total + (st.track ? ' track' : '') + ' lessons read.' + (st.pill && !st.outside ? ' ' + badge(st.pill[0], st.pill[1]) : '') + '</p></header>' +
      lessonCard + testCard + missionCard + checkpointCard(ctx, m, head) + myWorkCard(ctx, m) +
      '<p class="small">' + link(docRoute(m.overview), 'Module overview as a document') + ' · ' + link('glossary/' + m.number, 'Key terms for this module') + '</p>' +
      '<nav class="pager" aria-label="Module navigation">' + (before ? moduleLink(before, '← ', '', 'btn') : link('home', '← Roadmap', 'btn')) +
      (after ? moduleLink(after, 'Next: ', ' →', 'btn') : link('home', 'Roadmap →', 'btn')) + '</nav>';
  };
  function checkpointCard(ctx, m, head) {
    const c = (ctx.idx.checkpointAfter || {})[m.number];
    if (!c) return '';
    const sc = checkpointScore(ctx.progress, c.number);
    return '<section class="card check checkpoint" id="checkpoint" data-open>' + head(checkpointLabel(c), sc ? scoreShort(sc) : 'not taken', scoreColor(sc)) +
      '<p>' + plural(c.questions.length, 'mixed question') + ' from every module so far, weighted toward the newest ones. Take it after this module\'s Mission. Practice only: it counts toward nothing.' + optionalNote(ctx.idx, c.questions) + '</p>' +
      '<p class="small">' + scoreLine(checkpointScore(ctx.progress, c.number), 'Checkpoint ' + c.number, Date.now()) + '</p>' +
      '<p class="actions">' + link('checkpoint/' + c.number, 'Open checkpoint ' + c.number, 'btn primary') + '</p></section>';
  }

  views.checkpoint = function (ctx, k) {
    const idx = ctx.idx, c = idx.byCheckpoint[k], b = checkpointBlock(idx, k), st = blockState(idx, ctx.progress, b);
    const m = idx.byModule[c.after], after = moduleBeside(idx, ctx.progress, c.after, 1);
    return crumbs([['Roadmap', 'home'], [m.label, 'module/' + m.number], ['Checkpoint ' + c.number, '']]) +
      '<header class="page-head"><p class="kicker">Checkpoint ' + c.number + '</p><h1>' + esc(checkpointLabel(c)) + '</h1>' +
      '<p>' + plural(c.questions.length, 'question') + ', all new and all auto-graded, drawn from every module from ' + esc(idx.byModule[c.covers[0]].label) + ' to ' + esc(m.label) + ' and weighted toward the newest. Each question names the lesson that teaches it, so a miss tells you what to reread.' + optionalNote(idx, c.questions) + '</p>' +
      '<p class="small">Practice only: the score is kept in your progress apart from module tests and counts toward no module.</p>' +
      '<p class="small">' + scoreLine(checkpointScore(ctx.progress, c.number), 'Checkpoint ' + c.number, Date.now()) + '</p></header>' +
      '<section class="card check test">' + quizBlock(b, st, idx) + '</section>' +
      '<nav class="pager" aria-label="Checkpoint navigation">' + link('module/' + m.number, esc(m.label) + ' page', 'btn') + (after ? moduleLink(after, 'Next: ', ' →', 'btn primary') : link('home', 'Roadmap →', 'btn primary')) + '</nav>';
  };
  function myWorkCard(ctx, m) {
    const body = moduleWork(ctx.idx, ctx.progress, m, true);
    return '<section class="card mywork" id="my-work"><p class="kicker">My work</p><h2>Your notes, tables and written answers in this module</h2>' +
      (body ? '<p class="small">Everything you wrote in this module\'s lessons and Mission. Click a heading to go back and change it.</p>' + body
        : '<p class="small">Nothing yet. Lesson notes, written answers, the fill-in tables you complete and your Mission hand-in show up here.</p>') + '</section>';
  }

  views.lesson = function (ctx, slug) {
    const idx = ctx.idx, l = idx.bySlug[slug], m = l.module, doc = idx.A.docs[l.doc];
    const split = splitSections(fillTables(doc.html, tablesOf(ctx.progress, 'lesson:' + slug), 'lesson:' + slug));
    const checked = /facts checked ([0-9-]+)/.exec(stripTags(split.head));
    const read = isRead(ctx.progress, slug);
    const tr = trackOf(idx, ctx.progress), mine = !!tr && !!tr.set[slug], at = mine ? tr.lessons.indexOf(l) : -1;
    // In a followed track the pager stays on the track; a lesson outside it keeps the course order and says so.
    // A track may put a lesson of a later module first (3.1 before 2.3), so "next" follows the track, and the Mission comes
    // after the track's last lesson of its module.
    const ends = function (i) { return tr.last[tr.lessons[i].module.number] === i; };
    const inModule = m.lessons.map(function (x) { return idx.bySlug[x.slug]; }), pos = inModule.indexOf(l), later = mine ? tr.lessons[at + 1] : null;
    const prev = (mine ? (at > 0 && (tr.lessons[at - 1].module === m || !ends(at - 1)) ? tr.lessons[at - 1] : null) : inModule[pos - 1]) || null;
    const next = (mine ? (ends(at) ? null : later) : inModule[pos + 1]) || null;
    const lessonTo = function (x) { return link('lesson/' + x.slug, 'Lesson ' + esc(x.number + ': ' + x.title) + ' →', 'btn primary'); };
    const prevLink = prev && prev.doc ? link('lesson/' + prev.slug, '← Lesson ' + esc(prev.number + ': ' + prev.title), 'btn') : link('module/' + m.number, '← ' + esc(m.label) + ' page', 'btn');
    const nextLink = next && next.doc ? lessonTo(next)
      : m.mission.doc && (!mine || tr.kept[m.number]) ? link('mission/' + m.number, esc(m.mission.title) + ' →', 'btn primary')
      : later && later.doc ? lessonTo(later) : mine ? link('tracks/' + tr.id, 'Your track →', 'btn primary') : link('module/' + m.number, esc(m.label) + ' page →', 'btn');
    const back = tr && !mine ? nextLesson(idx, ctx.progress) : null;
    const trackNote = !tr ? '' : '<p class="small track-note">' + (mine ? link('tracks/' + tr.id, esc(tr.title) + ' track') + ': lesson ' + (at + 1) + ' of ' + tr.lessons.length
      : 'This lesson is not in your ' + esc(tr.title) + ' track.' + (back ? ' Next in your track: ' + link('lesson/' + back.slug, 'Lesson ' + esc(back.number + ': ' + back.title)) : '')) + '</p>';
    const toggle = '<button type="button" class="btn' + (read ? '' : ' primary') + '" data-action="toggle-read" data-slug="' + esc(slug) + '">' + (read ? 'Marked read (undo)' : 'Mark as read') + '</button>';
    const blocks = questionsOf(idx, slug).blocks, qs = {}, saved = (ctx.progress.lessons[slug] || {}).quiz || null;
    blocks.forEach(function (b) { qs[b.id] = blockState(idx, ctx.progress, b); });
    const submitted = blocks.filter(function (b) { return qs[b.id].done; }).length, graded = blocks.filter(isGraded), open = graded.filter(function (b) { return !qs[b.id].done; }).length;
    const lost = lostAnswers(idx, ctx.progress, slug);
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
    const quizNote = blocks.length ? '<p class="small qnote">' + scoreLine(saved, 'Lesson checks') + ' Submitted: ' + submitted + ' of ' + plural(blocks.length, 'check block') +
      '. Your answers stay after you close the page.' + (open ? ' The score is saved when ' + (graded.length === blocks.length ? 'all are' : 'the ' + plural(graded.length, 'block') + ' with auto-graded questions ' + (graded.length === 1 ? 'is' : 'are')) + ' submitted, on whatever day.' : '') + '</p>' : '';
    const lostCard = lost.length ? '<section class="mynotes" id="lost-answers"><h2>Answers to questions that changed</h2><p class="small">You wrote these for questions that this copy of the lesson no longer has. Copy over what you need, then remove them.</p>' + lost.map(function (x) {
      return '<pre class="kept-text">' + esc(x.text) + '</pre><p class="actions"><button type="button" class="btn" data-action="answer-drop" data-slug="' + esc(slug) + '" data-target="' + esc(x.key) + '">Remove this answer</button></p>';
    }).join('') + '</section>' : '';
    return crumbs([['Roadmap', 'home'], [m.label, 'module/' + m.number], ['Lesson ' + l.number, '']]) +
      '<header class="page-head"><p class="kicker">' + esc(m.label + ': ' + m.title) + ' · Lesson ' + (l.index + 1) + ' of ' + m.lessons.length + '</p>' +
      '<h1>' + esc(l.title) + '</h1><p class="meta-line">' + (l.minutes ? 'About ' + l.minutes + ' minutes' : '') + (l.optional ? ' · optional, only other optional lessons build on it' : '') +
      (l.status === 'draft' ? ' · ' + badge('draft', 'draft') : '') + (checked ? ' · <span class="nowrap">facts checked ' + esc(checked[1]) + '</span>' : '') + // Phase A: reviewed / published is authoring status, not shown to learners
      (read ? ' · ' + badge('read' + (ctx.progress.lessons[slug].readOn ? ' ' + dayOf(ctx.progress.lessons[slug].readOn) : ''), 'ok') : '') + '</p>' + trackNote + sectionChips(split.sections) + '</header>' +
      '<article class="lesson">' + sectionCards(split.sections, l.concepts, idx.terms[slug], { last: split.sections.length - 1, extra: extra, before: function (b) { return trackNotes(b, tr, slug, idx.C.marks); } }) + '</article>' + quizNote + lostCard +
      '<section class="mynotes"><h2>My notes</h2><label class="small" for="notes-' + esc(slug) + '">Kept with your progress in this browser (up to ' + MAX_NOTE + ' characters), saved as you type, and included in backups and the course-folder save. Never put passwords or other secrets here.</label>' +
      '<textarea id="notes-' + esc(slug) + '" data-notes="' + esc(slug) + '" maxlength="' + MAX_NOTE + '" rows="5">' + esc(notesOf(ctx.progress, slug)) + '</textarea></section>' +
      (blocks.length ? '<p class="small checks-line">Check blocks submitted: ' + submitted + ' of ' + blocks.length + '.</p>' : '') +
      '<nav class="pager" aria-label="Lesson navigation">' + prevLink + toggle + nextLink + '</nav>';
  };

  views.mission = function (ctx, n) {
    const idx = ctx.idx, m = idx.byModule[n], doc = idx.A.docs[m.mission.doc];
    const split = splitSections(fillTables(doc.html, tablesOf(ctx.progress, 'mission:' + n), 'mission:' + n));
    const st = moduleState(idx, ctx.progress, m), last = st.lessons[st.lessons.length - 1], after = moduleBeside(idx, ctx.progress, n, 1);
    const cp = trackOf(idx, ctx.progress) ? null : (idx.checkpointAfter || {})[n]; // a checkpoint asks about every module so far, so not in a track
    return crumbs([['Roadmap', 'home'], [m.label, 'module/' + m.number], [m.mission.title, '']]) +
      '<header class="page-head"><p class="kicker">' + esc(m.label + ': ' + m.title) + ' · Mission</p><h1>' + esc(m.mission.title + ': ' + m.mission.assignment.replace(/\.$/, '')) + '</h1>' +
      '<p class="meta-line">Hands-on work, not auto-graded. Your hand-in goes to your portfolio.' + (m.mission.seeded ? ' ' + badge('fresh data each attempt', 'ok') : '') + '</p>' +
      sectionChips(split.sections) + '</header>' +
      '<article class="lesson mission">' + sectionCards(split.sections, [], null, { last: split.sections.length - 1, before: function (b) { return trackNotes(b, trackOf(idx, ctx.progress), 'mission-' + n, idx.C.marks); }, extra: function (heading) {
        return heading === 'What to hand in' ? { after: handinCard(ctx, m) } : null;
      } }) + '</article>' + attemptsCard(ctx, m) + publishCard(ctx, m) +
      '<nav class="pager" aria-label="Mission navigation">' + (last && last.doc ? link('lesson/' + last.slug, '← Lesson ' + esc(last.number), 'btn') : '') +
      link('module/' + m.number, esc(m.label) + ' page', 'btn') + (cp ? link('checkpoint/' + cp.number, 'Checkpoint ' + cp.number, 'btn') : '') +
      link('portfolio', 'Portfolio' + (after ? '' : ' →'), after ? 'btn' : 'btn primary') + (after ? moduleLink(after, 'Next: ', ' →', 'btn primary') : '') + '</nav>';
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
      readerCards(d.html) + (key.indexOf('Capstones/') === 0 ? capstonePublishCard(ctx, key) : '');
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
  views.portfolio = function (ctx, arg) {
    if (arg === 'export') return portfolioExportView(ctx);
    const idx = ctx.idx, A = idx.A, p = ctx.progress.portfolio || {};
    const caps = docsUnder(A, 'Capstones/');
    const missions = idx.modules.filter(function (m) { return m.mission.doc; });
    const readyAll = readyWriteups(idx, ctx.progress), ready = readyAll.length, readyLabs = readyAll.filter(function (m) { return !m.cap; }).length;
    let h = '<header class="page-head"><p class="kicker">Portfolio</p><h1>Capstones and hand-ins</h1><p>What you build to show an employer: the capstone projects, and the hand-in from each module’s Mission.</p></header>';
    h += '<section class="card publish"><h2>Publish your work on GitHub</h2>' +
      '<p>Turn a finished Mission or capstone into a write-up an employer can read: what you built, what you found, the evidence and what you learned. The app fills in what it knows from the course and your hand-in; you add the rest, your scripts and your screenshots.</p>' +
      '<ol class="steps"><li><b>Write it up.</b> Open a write-up below. A Mission&#39;s starts filled in from the Mission and your hand-in boxes, a capstone&#39;s from its brief.</li>' +
      '<li><b>Check it.</b> Export first checks your write-ups and your files for passwords, keys, hashes, your user name and real addresses.</li>' +
      '<li><b>Export.</b> The app writes a ready-to-publish folder where you choose, with a front page that links every write-up.</li>' +
      '<li><b>Publish.</b> Follow ' + guideLink(idx, 'Publish your portfolio with GitHub Desktop') + ': click by click, no command line. The app never asks for your GitHub password.</li></ol>' +
      '<p class="actions">' + link('portfolio/export', 'Check and export (' + ready + ' ready)', 'btn primary') + guideLink(idx, 'Publishing guide', 'btn') + '</p></section>';
    h += '<section class="card"><h2>Your front page</h2><p class="small">The README.md at the top of your portfolio repository: the first thing a visitor sees. Leave your name out if you prefer.</p>' +
      '<div class="wu-item"><label for="pf-name">Name or handle shown in the title</label><input type="text" id="pf-name" data-pf="name" maxlength="' + MAX_PORTFOLIO_NAME + '" value="' + esc(p.name || '') + '"></div>' +
      '<div class="wu-item"><label for="pf-about">About you: two or three sentences</label><textarea id="pf-about" data-pf="about" rows="3" maxlength="' + MAX_PORTFOLIO_ABOUT + '" placeholder="For example: Help desk technician moving into security operations. These labs show Linux, networking and detection work.">' + esc(p.about || '') + '</textarea></div></section>';
    h += '<section class="card"><h2>Lab write-ups: ' + plural(readyLabs, 'ready') + '</h2><table class="progress handins"><tbody>' + missions.map(function (m) {
      const s = writeupState(idx, ctx.progress, m);
      return '<tr><th scope="row">' + link('mission/' + m.number, esc(m.mission.title + ': ' + m.mission.assignment)) + '</th><td>' + badge(s.text, s.cls) + '</td><td>' +
        link('writeup/' + m.number, s.ready || s.draft ? 'Edit write-up' : 'Start write-up', 'btn' + (s.draft ? ' primary' : '')) + '</td></tr>';
    }).join('') + '</tbody></table><p class="small">You can start a write-up at any time; it is best once the Mission is handed in.</p></section>';
    h += '<section class="card"><h2>Capstones: ' + plural(ready - readyLabs, 'write-up', 'write-ups') + ' ready</h2><ul class="doclist">' + caps.map(function (k) {
      const legacy = A.docs[k].text.indexOf(LEGACY_MARK) >= 0, c = (idx.capstones || []).filter(function (x) { return x.doc === k; })[0];
      const s = c ? writeupState(idx, ctx.progress, c) : null;
      return '<li>' + link(docRoute(k), esc(A.docs[k].title)) + (legacy ? ' ' + badge('legacy brief, port pending', 'muted') : '') +
        (c ? ' ' + badge(s.text, s.cls) + ' ' + link('writeup/' + c.number, s.ready || s.draft ? 'Edit write-up' : 'Start write-up', 'btn' + (s.draft ? ' primary' : '')) : '') + '</li>';
    }).join('') + '</ul><p class="small">A capstone built on Missions is written up in that Mission&#39;s folder, as CAPSTONE.md next to its README.md, so nothing is copied twice.</p></section>';
    const states = idx.modules.map(function (m) { return missionStatus(ctx.progress, m.number); });
    const handed = states.filter(function (x) { return x.state === 'handed in'; }).length;
    h += '<section class="card"><h2>Mission hand-ins: ' + handed + ' of ' + idx.modules.length + ' handed in</h2><p class="small">Each Mission&#39;s hand-in goes in its own folder in My_Work. Mark it handed in under the boxes on the Mission page; the status below comes from your progress.</p>' +
      '<table class="progress handins"><tbody>' + idx.modules.map(function (m, i) {
        const x = states[i];
        return '<tr><th scope="row">' + link('mission/' + m.number, esc(m.mission.title + ': ' + m.mission.assignment)) + '</th><td>' +
          badge(x.state + (x.date ? ' ' + x.date : ''), x.state === 'handed in' ? 'ok' : x.state === 'in progress' ? '' : 'muted') +
          '</td><td><code>My_Work\\' + esc(handInFolder(m)) + '</code></td></tr>';
      }).join('') + '</tbody></table></section>';
    return h;
  };
  function findingRow(x, i, fixable) {
    const cls = x.level === 'block' ? 'k-block' : x.level === 'warn' ? 'k-warn' : 'k-info';
    const lab = x.level === 'block' ? 'Must fix' : x.level === 'warn' ? 'Look at' : 'Note';
    const shown = x.kind === 'Private key' || x.level === 'block' ? x.match.slice(0, 18) + (x.match.length > 18 ? '...' : '') : x.match;
    return '<li class="flag"><span class="kind ' + cls + '">' + lab + '</span><span><b>' + esc(x.kind) + '</b> in ' + esc(x.where) + '<br><code>' + esc(shown) + '</code></span><span class="act">' +
      (fixable && x.fix !== null ? '<button type="button" class="btn" data-action="wu-fix" data-i="' + i + '">Replace with ' + esc(x.fix.length > 28 ? x.fix.slice(0, 25) + '...' : x.fix) + '</button>' : '') +
      (x.key && x.key.indexOf('portfolio:') === 0 ? link('portfolio', 'Go to it', 'btn') : x.module !== undefined && x.key ? link('writeup/' + x.module, 'Go to it', 'btn') : '') + '</span></li>';
  }
  function exportFindings(idx, progress) { // findings in the ready write-ups' own fields, for the export page
    const out = [];
    readyWriteups(idx, progress).forEach(function (m) {
      scrubWriteup(idx, progress, m).forEach(function (x) { out.push(Object.assign({ where: wuWhere(m) + ', ' + x.label, module: m.number }, x)); });
    });
    return byLevel(out.concat(scrubPortfolio(progress)));
  }
  function portfolioExportView(ctx) {
    const idx = ctx.idx, list = readyWriteups(idx, ctx.progress), found = exportFindings(idx, ctx.progress), last = (ctx.ui || {}).exportResult;
    const blocks = found.filter(function (x) { return x.level === 'block'; }).length, warns = found.filter(function (x) { return x.level === 'warn'; }).length;
    let h = crumbs([['Portfolio', 'portfolio'], ['Check and export', '']]) +
      '<header class="page-head"><p class="kicker">Portfolio · Export</p><h1>Check before you publish</h1>' +
      '<p>Everything you export becomes public once you push it to a public repository, and stays in its history. The app checks your ready write-ups now, and the files in your export folder when you export. It cannot read text inside screenshots: look at each one yourself for names, addresses and passwords.</p></header>';
    if (!list.length) return h + '<section class="card"><h2>No write-up is ready yet</h2><p>Open a write-up from the ' + link('portfolio', 'Portfolio') + ' page, fill it in and click Mark ready.</p></section>';
    h += '<section class="card"><h2>Safety check: ' + plural(blocks, 'must fix', 'must fix') + ', ' + plural(warns, 'to look at', 'to look at') + '</h2>' +
      (found.length ? '<ul class="flags">' + found.map(function (x, i) { return findingRow(x, i, true); }).join('') + '</ul>' : '<p>Nothing found in ' + plural(list.length, 'ready write-up') + '.</p>') +
      '<p class="small">Checked for private keys, passwords and secrets, password hashes, cloud keys and access tokens, your Windows user name in paths, email addresses, public IP addresses and long hashes. Export stays locked until every "Must fix" is gone. It misses secrets in forms it does not know, so read your write-ups yourself too, and scan the finished folder with Gitleaks before you push' + (idx.bySlug['secrets-in-code'] ? ' (' + link('lesson/secrets-in-code', 'Lesson ' + esc(idx.bySlug['secrets-in-code'].number)) + ' shows how)' : '') + '.</p></section>';
    h += '<section class="card"><h2>What the export writes</h2><p class="small">To a folder you pick outside the course folder, for example the folder GitHub Desktop made for your portfolio repository. It never deletes anything, and never replaces a README.md, NOTES.md or CAPSTONE.md you wrote yourself.</p>' +
      '<pre class="tree">your-portfolio\\\n  README.md            front page: about you, skills, one row per write-up\n  .gitignore\n' + list.map(function (m) {
        if (m.cap && m.lead) return '  ' + writeupFolder(m) + '\\\n    CAPSTONE.md      ' + m.label + ', next to the Mission write-up it builds on';
        return '  ' + writeupFolder(m) + '\\\n    README.md\n' + (m.cap ? '' : '    NOTES.md\n') + '    files\\          your scripts, rules, configs\n    screenshots\\    your images';
      }).join('\n') + '</pre>' +
      '<p class="actions"><button type="button" class="btn primary" data-action="portfolio-export"' + (blocks ? ' disabled' : '') + '>' + (blocks ? 'Export (fix ' + plural(blocks, 'item') + ' first)' : 'Export ' + plural(list.length, 'write-up')) + '</button>' +
      guideLink(idx, 'Publishing guide', 'btn') + '</p></section>';
    if (last) {
      h += '<section class="card" id="export-result"><h2>' + (last.blocked ? 'Not exported: fix the files below first' : 'Exported') + '</h2>';
      const ff = last.findings.filter(function (x) { return !x.key; });
      if (ff.length) h += '<p>Found in files in your export folder. Open each file, remove the secret, save it, then export again.</p><ul class="flags">' + ff.map(function (x, i) { return findingRow(x, i, false); }).join('') + '</ul>';
      if (!last.blocked) h += '<p>' + plural(last.written.length, 'file') + ' written, ' + last.same.length + ' unchanged.' +
        (last.skipped.length ? ' Not replaced, because the app did not write them: ' + last.skipped.map(esc).join(', ') + '.' : '') + '</p>';
      if (last.alone && last.alone.length) h += '<p><b>A capstone without its Mission:</b> ' + last.alone.map(function (x) { return '<code>' + esc(x) + '</code>'; }).join(', ') + ' holds CAPSTONE.md but no README.md yet. Mark that Mission&#39;s write-up ready too and export again, so the folder has its front page.</p>';
      if (last.missing.length) h += '<p><b>Missing files</b> your write-ups name: ' + last.missing.map(function (x) { return '<code>' + esc(x) + '</code>'; }).join(', ') + '. Add them with Add files on the write-up, or fix the name.</p>';
      if (last.binaries.length) h += '<p><b>Look at these before you publish:</b> ' + last.binaries.map(function (x) { return '<code>' + esc(x) + '</code>'; }).join(', ') + '. Programs, archives, captures, disk images and course lab kit files do not belong in a portfolio: move them out of the folder.</p>';
      if (!last.blocked) h += '<p>Next: in GitHub Desktop, commit and push. ' + guideLink(idx, 'Publishing guide') + ' shows each click.</p>';
      h += '</section>';
    }
    return h;
  }

  views.library = function (ctx) {
    const A = ctx.idx.A;
    let h = '<header class="page-head"><p class="kicker">Library</p><h1>Lab toolkit and references</h1><p>Linked as they are. Lab tool guides are under PC &amp; lab setup.</p></header>';
    for (const g of LIBRARY_GROUPS) {
      const keys = docsUnder(A, g[1]).filter(function (k) { return k.indexOf('/Lab_Setup/') < 0; });
      h += '<section class="card"><h2>' + esc(g[0]) + '</h2><ul class="doclist">' + keys.map(function (k) { return '<li>' + link(docRoute(k), esc(A.docs[k].title)) + '</li>'; }).join('') + '</ul></section>';
    }
    h += '<section class="card"><h2>Routes and exams</h2><ul class="doclist"><li>' + link('tracks', 'Role tracks: SOC analyst, IT or systems administrator, GRC analyst') + '</li><li>' + link('secplus', 'Security+ SY0-801 objective map and gaps') + '</li>' +
      Object.keys(ctx.idx.C.exammaps || {}).map(function (k) { const E = ctx.idx.C.exammaps[k]; return '<li>' + link('exam/' + k, esc(E.examName + ' ' + E.exam + ' objective map and gaps')) + '</li>'; }).join('') + '</ul></section>';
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
      '<p>Lessons read, your answers, your notes and your Mission attempts are kept in this browser. The launcher and a double-click on Start_Here.html share them only when both open the same browser (Edge or Chrome as your default browser); otherwise open the course one way, or move progress with Export and Import, which merges. Export a backup file now and then. <b>Save to course folder</b> (also <b>Save</b> at the top of every page) also writes them to <code>My_Work\\progress.json</code> and makes the ' + idx.modules.length + ' hand-in folders; if that file already exists, the two copies are merged first. Text that was changed or deleted only in the file since your last save replaces yours, and so does a longer text that contains all of yours. Otherwise yours stays in place and the other text is listed on this page. The file that was replaced stays beside it as <code>progress.previous.json</code>, until the next save that changes something. ' + (ctx.home ? 'This copy of the course saves in <code>' + esc(ctx.home.work) + '</code>. The first time, the browser asks you to pick the course folder; the course checks that it is the right one.' : 'This browser remembers the folder you picked; to use another copy of the course, press <b>Save to another folder</b>.') + '</p>' +
      '<p class="small">' + plural(Object.keys(p.lessons).filter(function (s) { return p.lessons[s].notes; }).length, 'lesson') + ' with notes; ' + plural(Object.keys(p.answers || {}).filter(function (sc) { return sc.indexOf(':') < 0; }).length, 'lesson') + ' with saved answers; ' +
      plural(idx.modules.filter(function (m) { return attemptsOf(p, m.number).length; }).length, 'Mission') + ' started; ' +
      idx.modules.filter(function (m) { return missionStatus(p, m.number).state === 'handed in'; }).length + ' handed in.</p>' +
      '<p class="actions"><button type="button" class="btn primary" data-action="save-folder">Save to course folder</button>' +
      (ctx.home ? '' : '<button type="button" class="btn" data-action="save-folder" data-pick>Save to another folder</button>') +
      '<button type="button" class="btn" data-action="export">Export progress file</button>' +
      '<button type="button" class="btn" data-action="import-pick">Import progress file</button><input type="file" accept=".json,application/json" data-action="import" hidden>' +
      '<button type="button" class="btn" data-action="old-download">Download old progress</button>' +
      '<button type="button" class="btn danger" data-action="reset">Clear progress in this browser</button></p>' +
      '<p class="small">Download old progress saves every record the old app left in this browser as one file. The new app does not read it; it is your copy before the old app is removed.</p>' +
      (idx.C.release ? '<p class="small this-copy">This copy of the course: <b>' + esc(idx.C.release.label) + '</b>. Name it when you report a mistake. Your export file carries it too.</p>' : '') + '</header>';
    const kept = Object.keys(p.kept || {}).map(function (k) { return { key: k, x: p.kept[k], at: placeOf(idx, p.kept[k].place) }; });
    if (kept.length) {
      kept.sort(function (a, b) { return a.at.text < b.at.text ? -1 : a.at.text > b.at.text ? 1 : a.key < b.key ? -1 : 1; });
      h += '<section class="card" id="kept-texts"><h2>Texts kept from another copy</h2><p class="small">A save or an import found different text in these places. Yours stayed where it was; the other text is here. Copy over what you need, then remove it.</p>' +
        kept.map(function (e) {
          return '<h3>' + (e.at.route ? link(e.at.route, esc(e.at.text)) : esc(e.at.text)) + '</h3>' + (e.x.date ? '<p class="small">Kept on ' + esc(e.x.date) + '</p>' : '') +
            '<pre class="kept-text">' + esc(e.x.text) + '</pre><p class="actions"><button type="button" class="btn" data-action="kept-drop" data-target="' + esc(e.key) + '" aria-label="Remove this copy: ' + esc(e.at.text) + '">Remove this copy</button></p>';
        }).join('') + '</section>';
    }
    h += '<section class="card" id="left" data-open><h2>What is left</h2><div data-pace-out="left">' + paceLeft(idx, p) + '</div>' +
      paceField(p) + PACE_NOTE + '</section>';
    for (const part of idx.C.parts) {
      h += '<section class="card"><h2>' + esc(part.title) + '</h2><table class="progress"><tbody>' + part.modules.map(function (pm) {
        const m = idx.byModule[pm.number], st = moduleStats(m, p);
        return '<tr><th scope="row">' + link('module/' + m.number, esc(m.label + ': ' + m.title)) + '</th><td>' + st.read + ' of ' + st.total + '</td><td>' + bar(st) + '</td></tr>';
      }).join('') + '</tbody></table></section>';
    }
    const cps = idx.C.checkpoints || [];
    if (cps.length) h += '<section class="card"><h2>Checkpoints (practice only)</h2><table class="progress"><tbody>' + cps.map(function (c) {
      const sc = checkpointScore(p, c.number);
      return '<tr><th scope="row">' + link('checkpoint/' + c.number, esc(checkpointLabel(c))) + '</th><td>' + (sc ? 'best ' + sc.best + '%, last ' + sc.last + '%' + (sc.on ? ' on ' + dayOf(sc.on) : '') : 'not taken') + '</td></tr>';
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
  function listHtml(items) { return '<ul>' + items.map(function (x) { return '<li>' + x + '</li>'; }).join('') + '</ul>'; }
  // A "moved", "project" or "extras" entry of tracks.json: its lessons as links
  function lessonRefs(idx, slugs) { return slugs.map(function (s) { return lessonRef(idx, s); }).join(', '); }
  function m0Button(full, progress) { // full: the track with Module 0, if it has one
    if (!full.light) return '';
    const out = trackIs(progress, 'out');
    return '<button type="button" class="btn" data-action="track-m0" data-m0="' + (out ? 'in' : 'out') + '">' + (out ? 'Put Module 0 back' : 'Leave Module 0 out') + '</button>';
  }
  function trackIs(progress, v) { return ((progress && progress.settings) || {}).m0 === v; }
  views.tracks = function (ctx, id) {
    const idx = ctx.idx, list = idx.C.tracks || [], p = ctx.progress;
    const t = list.filter(function (x) { return x.id === id; })[0], mine = trackOf(idx, p), next = nextLesson(idx, p);
    if (!t) {
      return '<header class="page-head"><p class="kicker">Role tracks</p><h1>Choose a track</h1>' +
        '<p>A track is a shorter route through the same lessons, chosen for one kind of entry-level job. It holds every lesson that its lessons and its Missions need, and says plainly what it leaves out. It covers what it lists; it is not a qualification, and the whole course still teaches more.</p>' +
        '<p>Follow a track and Continue, the next buttons and your lesson count stay on it. You can switch to the whole course at any time, and nothing you have done is lost.</p>' +
        '<p class="actions">' + (mine ? trackButton('all', 'Switch to the whole course') : '') + examLinks(idx, null) + '</p></header>' +
        paceCard(idx, p) +
        list.map(function (x) {
          const own = mine && mine.id === x.id, tr = own ? mine : idx.tracks[x.id], read = tr.lessons.filter(function (l) { return isRead(p, l.slug); }).length, total = tr.lessons.length;
          return '<section class="card"><h2>' + link('tracks/' + x.id, esc(x.title)) + (own ? ' ' + badge('you follow this track', 'ok') : '') + '</h2><p>' + esc(x.summary) + '</p>' +
            '<p class="meta-line">' + total + ' lessons · about ' + hours(tr.minutes) + ' hours · ' +
            plural(Object.keys(tr.kept).length, 'Mission') + ' · NICE work roles: ' +
            x.roles.map(function (r) { return esc(r.name + ' (' + r.id + ')'); }).join(', ') + '</p>' +
            '<p><b>First job:</b> ' + esc(x.job) + '</p>' +
            bar({ read: read, total: total, pct: Math.round(100 * read / total) }, read + ' of ' + total + ' track lessons read') +
            '<p class="actions">' + link('tracks/' + x.id, 'Open this track', 'btn primary') + (own ? '' : trackButton(x.id, 'Follow this track')) + '</p></section>';
        }).join('');
    }
    const own = !!mine && mine.id === t.id, tr = own ? mine : idx.tracks[t.id], total = tr.lessons.length, noM0 = own && !tr.light && trackIs(p, 'out') && !!idx.tracks[t.id].light;
    const read = tr.lessons.filter(function (l) { return isRead(p, l.slug); }).length, pr = t.project;
    let h = crumbs([['Role tracks', 'tracks'], [t.title, null]]) +
      '<header class="page-head"><p class="kicker">Role track</p><h1>' + esc(t.title) + '</h1><p>' + esc(t.summary) + '</p>' +
      '<p class="meta-line">' + total + ' lessons · about ' + hours(tr.minutes) + ' hours of reading and labs (the lessons\' own estimates added up), and ' + hourRange(missionTime(idx.modules.filter(function (m) { return tr.kept[m.number]; }))) + ' of Missions. ' + link('tracks', 'How long is that for me?') + (noM0 ? ' · without Module 0' : '') + ' · aimed at the NICE work roles ' +
      t.roles.map(function (r) { return esc(r.name + ' (' + r.id + ')'); }).join(' and ') + ', named in Lesson 1.2.</p>' +
      bar({ read: read, total: total, pct: Math.round(100 * read / total) }, read + ' of ' + total + ' track lessons read') +
      '<p class="actions">' + (own ? (next ? link('lesson/' + next.slug, esc((read ? 'Continue: Lesson ' : 'Start: Lesson ') + next.number + ' ' + next.title), 'btn primary') : '') + trackButton('all', 'Switch to the whole course') + m0Button(idx.tracks[t.id], p) + badge('you follow this track', 'ok')
        : trackButton(t.id, 'Follow this track', 'primary') + '<span class="small">Continue, the next buttons and your lesson count then stay on this track.</span>') + '</p></header>';
    h += '<section class="card"><h2>Is this track for you?</h2>' + listHtml(t.start.map(esc)) +
      '<p><b>What you can do after it.</b> A Mission of this track lets you show each of these, and under it stands what that Mission does not show:</p>' + listHtml(t.abilities.filter(function (x) { return tr.kept[x.mission]; }).map(function (x) { const m = idx.byModule[x.mission]; return esc(x.can) + ' ' + (m && m.mission.doc ? link('mission/' + x.mission, 'Mission&nbsp;' + esc(x.mission)) : 'Mission ' + esc(x.mission)) + '<br><span class="small">' + esc(x.limits) + '</span>'; })) +
      '<p><b>First job.</b> ' + esc(t.job) + '</p><p><b>What this track does not teach.</b> ' + esc(t.lacks) + '</p></section>';
    h += '<section class="card"><h2>Lessons and Missions, in order</h2><p class="small">What a lesson needs from another lesson comes earlier in this track. Where a lesson only needs a fact from a lesson you skip, its "Before you start" gives you that fact. A Mission is kept only when the track holds every lesson it needs.</p>' +
      t.moved.filter(function (x) { return x.lessons.some(function (s) { return tr.set[s]; }); }).map(function (x) { return '<p class="small">' + esc(x.note) + '</p>'; }).join('');
    // Runs of lessons of one module, in track order. A module that a moved lesson interrupts shows up twice.
    const seen = {};
    for (let i = 0; i < total;) {
      const m = tr.lessons[i].module, run = [];
      while (i < total && tr.lessons[i].module === m) run.push(tr.lessons[i++]);
      const all = tr.lessons.filter(function (l) { return l.module === m; }).length, ends = tr.last[m.number] === i - 1;
      h += '<h3>' + link('module/' + m.number, esc(m.label + ': ' + m.title)) + (seen[m.number] ? ', continued' : '') + ' <span class="meta">' + (run.length < all ? run.length + ' here, ' : '') + all + ' of ' + m.lessons.length + ' lessons in this track</span></h3>' +
        '<ol class="lessons">' + run.map(function (l) { return lessonRow(l, p, own && next ? { next: next.slug } : null); }).join('') + (ends && tr.kept[m.number] ? missionRow(m, p) : '') + '</ol>';
      seen[m.number] = true;
    }
    h += '</section><section class="card"><h2>A project at the end</h2><p>' + esc(pr.note) + '</p>';
    if (pr.capstone) {
      const cap = idx.capstones.filter(function (c) { return c.number === 'c' + pr.capstone; })[0];
      h += '<p>' + (cap ? link(docRoute(cap.doc), esc(cap.title)) : 'Capstone ' + esc(pr.capstone)) + (pr.lessons.length ? '. It also needs ' + lessonRefs(idx, pr.lessons) + ' (about ' + hours(pr.minutes) + ' hours), which is not counted in the track.' : '. The track holds every lesson it needs.') + '</p>';
    } else h += '<p>' + pr.missions.map(function (n) { const m = idx.byModule[n]; return m && m.mission.doc ? link('mission/' + n, esc(m.mission.title)) : 'Mission ' + esc(n); }).join(', ') + '</p>';
    h += '</section><section class="card"><h2>Extras</h2><p class="small">Not counted in the track and not needed for it.</p><ul class="doclist">' + t.extras.map(function (x) {
      const m = x.mission && idx.byModule[x.mission];
      return '<li>' + lessonRefs(idx, x.lessons) + (m && m.mission.doc ? ', then ' + link('mission/' + x.mission, esc(m.mission.title)) : '') + ' <span class="meta">about ' + hours(x.minutes) + ' hours</span><p class="small">' + esc(x.note) +
        (x.exam && (idx.C.exammaps || {})[x.exam] ? ' ' + link('exam/' + x.exam, 'The ' + esc(idx.C.exammaps[x.exam].exam) + ' map') + ' names more lessons outside this track.' : '') + '</p>' + (x.needs.length ? '<p class="small">Read first: ' + lessonRefs(idx, x.needs) + '. Outside this track too, and not in the hours above. What they build on stands under "Before you start" on each.</p>' : '') + '</li>';
    }).join('') + '</ul></section>';
    h += '<section class="card"><h2>Missions</h2><ul class="doclist">' + t.missions.map(function (x) {
      const m = idx.byModule[x.module], keep = x.keep && !!tr.kept[x.module];
      return '<li>' + badge(keep ? 'kept' : 'not in this track', keep ? 'ok' : 'muted') + ' ' + esc(m ? m.mission.title : 'Mission ' + x.module) + '<p class="small">' + (x.keep && !keep ? 'You left Module 0 out.' : esc(x.note)) + '</p></li>';
    }).join('') + '</ul></section>';
    h += '<section class="card"><h2>What this track skips</h2><ul class="doclist">' + t.skipped.map(function (x) {
      const m = idx.byModule[x.module];
      return '<li>' + (m ? link('module/' + m.number, esc(m.label + ': ' + m.title)) : esc(x.module)) + '<p class="small">' + esc(x.note) + '</p></li>';
    }).join('') + '</ul><p class="small">Modules the track keeps only part of show "k of n lessons" above; the rest of each is still there to read.</p></section>';
    return h;
  };
  // MF-228: the lessons an exam map names that the track aiming at that exam leaves out, the track's own extra first
  function examTrackCard(idx, key, S) {
    let t = null, first = [], needs = [];
    (idx.C.tracks || []).forEach(function (x) { x.extras.forEach(function (e) { if (e.exam === key) { t = x; first = e.lessons; needs = e.needs; } }); });
    if (!t) return '';
    const named = {}, tr = idx.tracks[t.id];
    S.objectives.forEach(function (o) { o.items.forEach(function (it) { it.sections.forEach(function (s) { named[s.lesson] = true; }); }); });
    const out = first.map(function (s) { return idx.bySlug[s]; }).concat(idx.lessons.filter(function (l) { return named[l.slug] && first.indexOf(l.slug) < 0; })).filter(function (l) { return l && !tr.set[l.slug]; });
    return '<section class="card" id="beyond-track"><h2>Aiming at ' + esc(S.exam) + '?</h2><p>The ' + link('tracks/' + t.id, esc(t.title) + ' track') + ' is the closest track, but ' + plural(out.length, 'lesson') + ' that this map names lie outside it, about ' +
      hours(out.reduce(function (a, l) { return a + (l.minutes || 0); }, 0)) + ' hours. Lessons ' + first.map(function (s) { return idx.bySlug[s].number; }).join(' and ') + ' come first. They build on ' + needs.map(function (s) { return idx.bySlug[s].number; }).join(', ') + ', so read those first; they are not in the hours above. Every lesson names what it builds on under "Before you start".</p><ol>' + out.map(function (l) { return '<li>' + lessonRef(idx, l.slug) + (l.minutes ? ' <span class="meta">' + l.minutes + ' min</span>' : '') + '</li>'; }).join('') + '</ol></section>';
  }
  const COVERAGE_BADGE = { full: 'ok', partial: 'draft', none: 'muted' };
  // Phase G: the CySA+ CS0-004 and SC-200 maps (course-v3.js exammaps, from _authoring/build/exam_*.json) use the
  // same page as the Security+ map. A map's own title, column heading and source label come from its file.
  function examLinks(idx, except) {
    const E = idx.C.exammaps || {}, out = [];
    if (except !== 'secplus' && idx.C.secplus && idx.C.secplus.objectives) out.push(link('secplus', 'Security+ SY0-801 map', 'btn'));
    Object.keys(E).forEach(function (k) { if (k !== except) out.push(link('exam/' + k, esc(E[k].examName + ' ' + E[k].exam + ' map'), 'btn')); });
    return out.join('');
  }
  function weightText(w) { return typeof w === 'number' ? w + '%' : esc(String(w).replace('-', ' to ')) + '%'; }
  function examMapPage(idx, S, o) {
    if (!S || !S.objectives) return '<header class="page-head"><h1>' + esc(o.name) + '</h1><p>The map is not in this copy of the course.</p></header>';
    const sum = S.summary, items = [];
    S.objectives.forEach(function (ob) { ob.items.forEach(function (it) { items.push(it); }); });
    const row = function (it) {
      return '<tr><td>' + esc(it.number) + '</td><td>' + esc(it.title) + '</td><td>' + badge(it.coverage, COVERAGE_BADGE[it.coverage]) + '</td><td>' +
        (it.sections.length ? '<ul class="secplus-refs">' + it.sections.map(function (s) { return '<li>' + lessonRef(idx, s.lesson, s.section) + '</li>'; }).join('') + '</ul>' : '') +
        (it.note ? '<p class="small">' + esc(it.note) + '</p>' : '') + '</td></tr>';
    };
    const head = '<thead><tr><th>Item</th><th>' + esc(o.heading) + '</th><th>Coverage</th><th>Where the course teaches it</th></tr></thead>';
    let h = '<header class="page-head"><p class="kicker">Exam map</p><h1>' + esc(o.title) + '</h1>' +
      S.notices.map(function (n) { return '<p>' + esc(n) + '</p>'; }).join('') +
      '<p class="small">Source: ' + esc(S.document) + ', read ' + esc(S.read) + '. ' + esc(S.coverageRule) + '</p>' +
      '<p class="actions">' + '<a class="btn" href="' + esc(S.source) + '" target="_blank" rel="noopener noreferrer">' + esc(o.sourceLabel) + '</a>' + link('tracks', 'Role tracks', 'btn') + o.more + '</p></header>';
    h += '<section class="card"><h2>Summary</h2><p>' + sum.items + ' items under ' + sum.objectives + ' objectives: <b>' + sum.full + '</b> full, <b>' + sum.partial + '</b> partial, <b>' + sum.none + '</b> not covered.</p>' +
      '<table class="progress"><thead><tr><th>Domain</th><th>Exam weight</th><th>Full</th><th>Partial</th><th>None</th></tr></thead><tbody>' +
      S.domains.map(function (d) { const c = sum.domains[d.number]; return '<tr><td>' + esc(d.number + ' ' + d.title) + '</td><td>' + weightText(d.weight) + '</td><td>' + c.full + '</td><td>' + c.partial + '</td><td>' + c.none + '</td></tr>'; }).join('') + '</tbody></table></section>';
    h += o.beyond || '';
    const gaps = items.filter(function (it) { return it.coverage === 'none'; }).concat(items.filter(function (it) { return it.coverage === 'partial'; }));
    h += '<section class="card"><h2>Gaps</h2><p class="small">Items the course does not cover, then items it covers in part. Study these from another source until the course adds them.</p>' +
      '<table class="progress secplus">' + head + '<tbody>' + gaps.map(row).join('') + '</tbody></table></section>';
    for (const d of S.domains) {
      h += '<section class="card"><h2>' + esc(d.number + ' ' + d.title) + ' (' + weightText(d.weight) + ')</h2>';
      for (const ob of S.objectives.filter(function (x) { return x.number.split('.')[0] + '.0' === d.number; })) {
        h += '<h3>' + esc(ob.number + ' ' + ob.title) + '</h3><table class="progress secplus">' + head + '<tbody>' + ob.items.map(row).join('') + '</tbody></table>';
      }
      h += '</section>';
    }
    return h;
  }
  views.secplus = function (ctx) {
    return examMapPage(ctx.idx, ctx.idx.C.secplus, { name: 'Security+ SY0-801 map', title: 'Security+ SY0-801 objectives and this course',
      heading: 'CompTIA heading', sourceLabel: 'CompTIA Security+ V8 page', more: examLinks(ctx.idx, 'secplus') });
  };
  views.exam = function (ctx, id) {
    const S = (ctx.idx.C.exammaps || {})[id];
    return examMapPage(ctx.idx, S, { name: 'Exam map', title: S.title, heading: S.headingLabel, sourceLabel: S.sourceLabel,
      more: examLinks(ctx.idx, id), beyond: examTrackCard(ctx.idx, id, S) });
  };

  views.notfound = function (ctx, arg) {
    return '<header class="page-head"><h1>Page not found</h1><p>Nothing in the course matches “' + esc(arg) + '”.</p><p>' + link('home', 'Back to the roadmap', 'btn primary') + '</p></header>';
  };

  function attemptsCard(ctx, m) {
    const list = attemptsOf(ctx.progress, m.number), st = missionStatus(ctx.progress, m.number);
    return '<section class="card handin attempts"><p class="kicker">Your attempts</p><h2>' + esc(m.mission.title) + ': ' + esc(st.state) + '</h2>' +
      (list.length ? '<ol class="attempts">' + list.map(function (x, i) {
        return '<li>Attempt ' + (i + 1) + ', started ' + esc(x.started.slice(0, 10)) + (x.seed === null ? '' : ', seed <code>' + x.seed + '</code>') + ': ' + esc(x.status === 'handed-in' ? 'handed in' + (x.handed ? ' ' + dayOf(x.handed) : '') : 'started') + '</li>';
      }).join('') + '</ol>' : '<p class="small">No attempt recorded yet.</p>') +
      (m.mission.seeded ? '<p class="small">Each new attempt gets its own seed. Give that number to this Mission&#39;s generator with <code>--seed</code> so your data belongs to that attempt.</p>' : '') +
      '<p class="small">Put your hand-in files in <code>My_Work\\' + esc(handInFolder(m)) + '\\</code>. Use Progress &amp; backup, Save to course folder, to write your attempt record there too.</p>' +
      handinActions(ctx, m, false) + '</section>';
  }
  // ------------------------------------------------------------------ lab write-ups and portfolio export (December 11, 2026)
  // Owner: learners turn a finished Mission into a GitHub-ready write-up, modelled on his own lab write-up (summary and
  // result, skills, tools, lab setup, steps, findings, detection, what I learned, next steps) and on the course's
  // portfolio card (Lesson 28.3: What it is, Reproduce, Evidence, Skills shown, What it does not show). Saved per Mission
  // as progress.modules[n].writeup = { f: { field: text }, ready: 'YYYY-MM-DD' }; the front page's name and about text
  // as progress.portfolio = { name, about }. A field never typed in shows the course's starting text (writeupDefault).
  const MAX_WRITEUP_TEXT = 40000;     // characters of written write-up per Mission (all its fields)
  const MAX_PORTFOLIO_NAME = 100, MAX_PORTFOLIO_ABOUT = 2000;
  const WRITEUP_KEY_RE = /^(title|summary|result|tools|skills|setup|isolation|evidence|files|detect|notshow|reproduce|learned|next|wrong|check|step(?:0|[1-9][0-9]?)|rubric[0-9])$/;
  const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
  const EXPORT_MARK = '<!-- northstar-export: written by the Northstar Mission Academy app; exporting again replaces this file -->';
  const PUBLISH_GUIDE = 'Reference_Library/09_Publish_your_portfolio_on_GitHub.html';
  const IMAGE_EXT = /\.(png|jpe?g|gif|webp)$/i;
  const TEXT_EXT = /\.(md|txt|py|sh|bash|ps1|psm1|psd1|bat|cmd|js|ts|json|ya?ml|toml|ini|cfg|conf|config|xml|csv|tsv|log|sql|kql|spl|rules?|yar|yara|sigma|tf|hcl|dockerfile|env|html?|css|rb|go|rs|java|c|h|cpp|cs|php|pl|r|ipynb|reg|service|timer|j2)$/i;
  const BINARY_EXT = /\.(exe|dll|sys|so|dylib|bin|elf|msi|zip|7z|rar|tar|gz|tgz|xz|iso|img|ova|ovf|vdi|vmdk|qcow2|pcap|pcapng|evtx|dmp|mem|raw|jar|class|apk|docm|xlsm)$/i;
  const LABKIT_NAME = /(lab-kit|setup-mission-|mission\d*-seed|generator)/i;

  function cleanWriteup(v) {
    if (!isObj(v)) return null;
    const out = {}, f = {};
    let used = 0;
    if (isObj(v.f)) Object.keys(v.f).filter(function (k) { return WRITEUP_KEY_RE.test(k); }).sort().forEach(function (k) {
      const t = v.f[k];
      if (typeof t !== 'string' || used + t.length > MAX_WRITEUP_TEXT) return;
      used += t.length; f[k] = t;
    });
    if (Object.keys(f).length) out.f = f;
    if (typeof v.ready === 'string' && DATE_RE.test(v.ready)) out.ready = v.ready;
    return Object.keys(out).length ? out : null;
  }
  function cleanPortfolio(v) {
    if (!isObj(v)) return null;
    const out = {};
    if (typeof v.name === 'string' && v.name.trim() && v.name.length <= MAX_PORTFOLIO_NAME) out.name = v.name;
    if (typeof v.about === 'string' && v.about.trim() && v.about.length <= MAX_PORTFOLIO_ABOUT) out.about = v.about;
    return Object.keys(out).length ? out : null;
  }
  function setPortfolio(progress, key, text) {
    const out = copyProgress(progress), cur = Object.assign({}, out.portfolio || {});
    const max = key === 'name' ? MAX_PORTFOLIO_NAME : MAX_PORTFOLIO_ABOUT;
    if (key !== 'name' && key !== 'about') return out;
    const t = String(text || '').slice(0, max);
    if (t.trim()) cur[key] = t; else delete cur[key];
    const c = cleanPortfolio(cur);
    if (c) out.portfolio = c; else delete out.portfolio;
    return topOrder(out);
  }
  // A write-up's n is a Mission's module number ('3'), saved in progress.modules[n].writeup, or c<N> for capstone N
  // (December 12, 2026), saved in progress.capstones[N].writeup.
  function writeupOf(progress, n) {
    const cm = /^c(\d+)$/.exec(String(n)), m = cm ? (progress.capstones || {})[cm[1]] : (progress.modules || {})[n];
    return (m && m.writeup) || {};
  }
  function putWriteup(progress, n, w) {
    const cm = /^c(\d+)$/.exec(String(n));
    if (cm) {
      const outc = copyProgress(progress), cc = cleanWriteup(w), cs = Object.assign({}, outc.capstones || {});
      if (cc) cs[cm[1]] = { writeup: cc }; else delete cs[cm[1]];
      delete outc.capstones;
      if (Object.keys(cs).length) outc.capstones = cs;
      return topOrder(outc);
    }
    const out = copyProgress(progress), cur = Object.assign({}, out.modules[n] || {}), c = cleanWriteup(w);
    if (c) cur.writeup = c; else delete cur.writeup;
    if (Object.keys(cur).length) out.modules[n] = cur; else delete out.modules[n];
    return out;
  }
  function setWriteupField(progress, n, key, text) { // null when the write-up would pass MAX_WRITEUP_TEXT
    if (!WRITEUP_KEY_RE.test(key)) return progress;
    const w = writeupOf(progress, n), f = Object.assign({}, w.f || {});
    f[key] = String(text == null ? '' : text);
    const used = Object.keys(f).reduce(function (s, k) { return s + f[k].length; }, 0);
    if (used > MAX_WRITEUP_TEXT) return null;
    return putWriteup(progress, n, { f: f, ready: w.ready });
  }
  function resetWriteupField(progress, n, key) {
    const w = writeupOf(progress, n), f = Object.assign({}, w.f || {});
    delete f[key];
    return putWriteup(progress, n, { f: f, ready: w.ready });
  }
  function setWriteupReady(progress, n, date) {
    const w = writeupOf(progress, n);
    return putWriteup(progress, n, { f: w.f, ready: date && DATE_RE.test(date) ? date : undefined });
  }
  // The bold labels of a Mission's "## Your tasks" numbered list: ['Find the job', ...].
  function missionTasks(md) {
    const text = String(md || '').replace(/\r\n/g, '\n'), a = text.indexOf('\n## Your tasks');
    if (a < 0) return [];
    const rest = text.slice(a + 1), end = rest.indexOf('\n## ', 3), sec = end < 0 ? rest : rest.slice(0, end);
    const out = [];
    sec.split('\n').forEach(function (line) {
      const m = /^\d+\. (?:\*\*(.+?)\*\*|(.+))/.exec(line);
      if (!m || out.length >= 20) return;
      let t = (m[1] || m[2].split(/\.(\s|$)/)[0]).replace(/[`*]/g, '').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/[.:]$/, '').trim();
      if (t.length > 70) t = t.slice(0, 67).replace(/\s+\S*$/, '') + '...';
      if (t) out.push(t);
    });
    return out;
  }
  // A capstone's write-up subject, read from its brief: title, the folder it goes in, its parts (or, for the range, the
  // sections of its hand-in report), its rubric lines and the evidence it asks for. A capstone built on Missions names the
  // Mission folder that holds the project and says not to make a second copy: its write-up goes there as CAPSTONE.md.
  // The others get their own capstone-NN folder with a README.md.
  function capstoneOf(key, d) {
    const n = Number(/^Capstones\/(\d+)_/.exec(key)[1]), text = String((d && d.text) || '').replace(/\r\n/g, '\n');
    if (!n || text.indexOf(LEGACY_MARK) >= 0) return null;
    const plain = function (s) { return String(s).replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/[`*]/g, '').trim(); };
    const h1 = /^# (.+)$/m.exec(text), head = plain(h1 ? h1[1] : (d && d.title) || key), hm = /^Capstone (\d+): (.+)$/.exec(head);
    const lead = /\b[Ii]n `(module-\d+)`'s README,? add one line under "What it is"/.exec(text) || /Keep it all in the `(module-\d+)` portfolio folder/.exec(text);
    const section = function (name) {
      const a = text.indexOf('\n## ' + name + '\n');
      if (a < 0) return '';
      const rest = text.slice(a + name.length + 5), b = rest.search(/\n## /);
      return b < 0 ? rest : rest.slice(0, b);
    };
    const parts = [];
    text.split('\n').forEach(function (line) {
      const p = /^Part ([A-Z]), (.+):\s*$/.exec(line);
      if (!p || parts.length >= 6) return;
      const label = plain(p[2]), mi = /\bMission (\d+)\b/.exec(label);
      parts.push({ step: 'Part ' + p[1] + ': ' + label, mission: mi ? mi[1] : null, lessons: label.match(/\bLesson \d+\.\d+\b/g) || [] });
    });
    const sections = [];
    if (!parts.length) { const re = /^## \d+\. (.+)$/gm; let s; while ((s = re.exec(text)) !== null && sections.length < 12) sections.push(plain(s[1])); }
    const rubric = [];
    section('Portfolio rubric (100 points)').split('\n').forEach(function (line) {
      const r = /^- (.+?): (\d+)\. (.+)$/.exec(line);
      if (r && rubric.length < 10) rubric.push({ name: plain(r[1]), points: Number(r[2]), what: plain(r[3]) });
    });
    const brief = /This capstone is not new work\. It is (.+?\.)(?=\s|$)/.exec(text);
    return { number: 'c' + n, cap: n, doc: key, heading: head, title: hm ? hm[2] : head, label: hm ? 'Capstone ' + hm[1] : head.split(':')[0],
      folder: lead ? lead[1] : 'capstone-' + missionCode(n), file: lead ? 'CAPSTONE.md' : 'README.md', lead: !!lead,
      parts: parts, sections: sections, rubric: rubric, brief: brief ? plain(brief[1]) : '',
      evidence: section('Required evidence').split(/\n\s*\n/).map(plain).filter(Boolean).slice(0, 8) };
  }
  function wuSubject(idx, n) { return own(idx.byWriteup || {}, String(n)) ? idx.byWriteup[n] : null; }
  function wuName(m) { return m.cap ? m.label : m.mission.title; }   // 'Capstone 1' or the Mission's title
  function wuFile(m) { return m.cap ? m.file : 'README.md'; }
  function wuWhere(m) { return m.cap ? writeupFolder(m) + '/' + m.file : writeupFolder(m) + ' write-up'; }
  function writeupFields(idx, m) {
    let steps, stepNote = 'One box per task of the Mission. Put commands between lines of three backticks (```). Show a screenshot with ![what it shows](screenshots/file-name.png).';
    let evNote = 'Evidence files: one per line, as file name | what it shows. Each becomes E1, E2 and so on. A script or rule goes in files, an image in screenshots; Add files below copies them into your export folder.';
    if (m.cap) {
      const names = m.parts.length ? m.parts.map(function (p) { return p.step; }) : m.sections.length ? m.sections : ['What I did'];
      steps = names.map(function (t, i) { return { key: 'step' + i, label: m.parts.length ? t : 'Step ' + (i + 1) + ': ' + t, rows: 3, step: t, numbered: !m.parts.length }; });
      stepNote = m.parts.length ? 'One box per part of the capstone. A part you built in a Mission can link that Mission\'s write-up instead of repeating it: the brief says not to make a second copy. Put commands between lines of three backticks (```).'
        : 'One box per section of your hand-in report. Put commands between lines of three backticks (```). Show a screenshot with ![what it shows](screenshots/file-name.png).';
      if (m.evidence.length) evNote += '\n\nWhat the brief asks for:\n\n' + m.evidence.join('\n\n');
    } else {
      const tasks = m.mission.doc && idx.A.docs[m.mission.doc] ? missionTasks(idx.A.docs[m.mission.doc].text) : [];
      steps = (tasks.length ? tasks : ['What I did']).map(function (t, i) { return { key: 'step' + i, label: 'Step ' + (i + 1) + ': ' + t, rows: 3, step: t }; });
    }
    const groups = [
      { group: 'Title and summary', fields: [
        { key: 'title', label: 'Title', line: true },
        { key: 'summary', label: 'Summary: what you did, and in what kind of lab', rows: 4 },
        { key: 'result', label: 'Headline result: one sentence, with a number if you can', line: true, hint: 'For example: 3 problems found and fixed; the report kept running.' },
        { key: 'tools', label: 'Tools used, separated by commas', line: true, hint: 'For example: VirtualBox, Ubuntu 24.04, systemctl, journalctl' }] },
      { group: 'Lab setup', fields: [
        { key: 'setup', label: 'Machines: one per line, as name | role | operating system | network', rows: 3, hint: 'lab guest | target | Ubuntu 24.04 | host-only' },
        { key: 'isolation', label: 'Network and isolation: how the lab is kept apart from real networks', rows: 2 }] },
      { group: 'What I did', note: stepNote, fields: steps },
      { group: 'Evidence', note: evNote, fields: [
        { key: 'files', label: 'Evidence files: file name | what it shows', rows: 4, hint: 'check_ports.py | the script that compares ports with the baseline' },
        { key: 'evidence', label: 'Findings: tables, before and after, what you saw', rows: 10 }] },
      { group: 'Skills shown', fields: [
        { key: 'skills', label: 'One skill per line, with the evidence that shows it, as in Least privilege for a service (E1, E2)', rows: 5 }] },
      { group: 'Detection and monitoring (optional)', fields: [
        { key: 'detect', label: 'What a defender would see, and any rule or alert you built', rows: 3 }] },
      { group: 'What it does not show', fields: [
        { key: 'notshow', label: 'One limit per line: be honest about what this lab is not', rows: 3 }] },
      { group: 'Reproduce', fields: [
        { key: 'reproduce', label: 'How someone could run it again: the command in backticks, and what it should print', rows: 3 }] },
      { group: 'What I learned and next steps', fields: [
        { key: 'learned', label: 'What I learned', rows: 3 },
        { key: 'next', label: 'Next steps', rows: 2 },
        { key: 'wrong', label: 'For NOTES.md: one thing that went wrong', line: true },
        { key: 'check', label: 'For NOTES.md: what you would check next', line: true }] }
    ];
    if (!m.cap) return groups;
    groups[groups.length - 1].fields = groups[groups.length - 1].fields.slice(0, 2); // a capstone writes no NOTES.md
    if (m.rubric.length) groups.splice(5, 0, { group: 'Rubric self-score', note: 'Score each line from your own notes, as the brief says: a passing checker is not the score. A line left empty stays out of the README.',
      fields: m.rubric.map(function (r, i) { return { key: 'rubric' + i, label: r.name + ' (' + r.points + ' points): ' + r.what, line: true, hint: 'For example: ' + Math.round(r.points * 0.8) + '/' + r.points + ', see E1 and E2' }; }) });
    return groups;
  }
  function writeupKeys(idx, m) { return writeupFields(idx, m).reduce(function (a, g) { return a.concat(g.fields.map(function (f) { return f.key; })); }, []); }
  // Starting text from the course for a field the learner has not typed in ('' when the course has none).
  function capstoneDefault(idx, progress, m, key) {
    const mine = function (s) { return s.replace(/\byour\b/g, 'my').replace(/\bYour\b/g, 'My').replace(/\byou\b/g, 'I'); };
    const missions = m.parts.filter(function (p) { return p.mission && idx.byModule[p.mission]; });
    if (key === 'title') return m.title + ' (course capstone, FAKE data)';
    if (key === 'summary') return 'A capstone project from my cybersecurity training: ' + (m.brief ? mine(m.brief) : m.sections.length ?
      'one troubleshooting ticket on a running copy of a small company network, with no checker and no hints. I investigated, fixed the problem, proved the fix and wrote a report.' : m.title + '.') +
      ' It ran in my own isolated lab, on data made for practice.';
    const st = /^step(\d+)$/.exec(key);
    if (st) {
      const p = m.parts[Number(st[1])];
      if (!p || !p.mission || !idx.byModule[p.mission]) return '';
      const f = 'module-' + missionCode(p.mission);
      return f === m.folder ? 'This folder\'s [README.md](README.md) is my full write-up of this part.' : 'My full write-up of this part: [' + f + '](../' + f + '/README.md).';
    }
    if (key === 'skills') {
      const out = [];
      m.parts.forEach(function (p) {
        if (p.mission && idx.byModule[p.mission]) out.push(idx.byModule[p.mission].title);
        p.lessons.forEach(function (ln) { idx.lessons.forEach(function (l) { if (l.doc && 'Lesson ' + l.number === ln) out.push(l.title); }); });
      });
      return out.filter(function (s, i) { return out.indexOf(s) === i; }).join('\n');
    }
    if (key === 'notshow') return 'Work in a lab I set up myself, not on a production system\nPractice data, not a real organization\'s data';
    if (key === 'reproduce') return (m.sections.length ? 'The range and its tickets come from the course.' : 'The project comes from ' + m.label + ' of the course' +
      (missions.length ? ', which packages ' + missions.map(function (p) { return idx.byModule[p.mission].mission.title; }).join(' and ') : '') + '.') +
      ' This repository holds only my own work, not the course\'s lab kit.';
    return '';
  }
  function writeupDefault(idx, progress, m, key) {
    if (m.cap) return capstoneDefault(idx, progress, m, key);
    if (key === 'title') return m.mission.assignment.replace(/\.$/, '') + ' (course lab, FAKE data)';
    if (key === 'summary') return 'A hands-on lab from ' + m.label + ' (' + m.title + ') of my cybersecurity training: ' +
      m.mission.assignment.charAt(0).toLowerCase() + m.mission.assignment.slice(1).replace(/\.?$/, '.') + ' It ran in my own isolated lab, on data made for practice.';
    if (key === 'skills') return m.lessons.filter(function (l) { return l.doc; }).map(function (l) { return l.title; }).join('\n');
    if (key === 'evidence') {
      const h = handinMarkdown(idx, progress, m);
      return h ? h.replace(/^# .*\n+/, '').replace(/^## /gm, '### ').replace(/^### [^\n]*\n\n\(not written yet\)\n*/gm, '').replace(/\n+$/, '') : '';
    }
    if (key === 'notshow') return 'Work in a lab I set up myself, not on a production system\nPractice data, not a real organization\'s data';
    if (key === 'reproduce') return 'The lab comes from ' + m.mission.title + ' of ' + m.label + ' in the course. This repository holds only my own work, not the course\'s lab kit.';
    return '';
  }
  function writeupValue(idx, progress, m, key) {
    const f = writeupOf(progress, m.number).f || {};
    return own(f, key) ? f[key] : writeupDefault(idx, progress, m, key);
  }
  function writeupFolder(m) { return m.cap ? m.folder : 'module-' + missionCode(m.number); }
  function writeupProgressCount(idx, progress, m) { // filled parts out of the 9 groups
    const groups = writeupFields(idx, m);
    let done = 0;
    groups.forEach(function (g) {
      if (/optional/.test(g.group)) return;
      if (g.fields.some(function (f) { return writeupValue(idx, progress, m, f.key).trim(); })) done++;
    });
    return { done: done, total: groups.filter(function (g) { return !/optional/.test(g.group); }).length };
  }
  function linesOf(v) { return String(v || '').replace(/\r\n/g, '\n').split('\n').map(function (l) { return l.trim(); }).filter(Boolean); }
  function bulletsOf(v) { return linesOf(v).map(function (l) { return /^[-*] /.test(l) ? '- ' + l.slice(2) : '- ' + l; }); }
  function mdCell(c) { return String(c).replace(/\|/g, '\\|').trim() || ' '; }
  function evidencePath(name) {
    const n = String(name).trim().replace(/\\/g, '/').replace(/^\.\//, '');
    return /^(files|screenshots)\//.test(n) ? n : (IMAGE_EXT.test(n) ? 'screenshots/' : 'files/') + n;
  }
  function evidenceItems(v) {
    return linesOf(v).map(function (l, i) {
      const p = l.split('|'), name = p[0].trim(), desc = p.slice(1).join('|').trim();
      return { id: 'E' + (i + 1), path: evidencePath(name), desc: desc };
    }).filter(function (x) { return x.path !== 'files/'; });
  }
  // The write-up as README.md. Its section names include the five the course's portfolio check looks for.
  function writeupMarkdown(idx, progress, m) {
    const v = function (k) { return writeupValue(idx, progress, m, k).replace(/\r\n/g, '\n').replace(/\s+$/, ''); };
    let out = '# ' + (v('title') || (m.cap ? m.title : m.mission.assignment.replace(/\.$/, ''))) + '\n\n';
    out += '## What it is\n\n' + (v('summary') ? v('summary') + '\n\n' : '');
    if (!m.cap) (idx.capstones || []).forEach(function (c) { // the line each capstone brief asks for in its Mission's README
      if (c.folder !== writeupFolder(m) || !writeupOf(progress, c.number).ready) return;
      const others = c.parts.filter(function (p) { return p.mission && idx.byModule[p.mission] && 'module-' + missionCode(p.mission) !== c.folder; })
        .map(function (p) { const f = 'module-' + missionCode(p.mission); return '[' + f + '](../' + f + '/README.md)'; });
      out += 'This folder also holds ' + c.label + ', ' + c.title + ': see [CAPSTONE.md](CAPSTONE.md).' +
        (others.length ? (others.length === 1 ? ' Its other half is ' : ' Its other parts are ') + others.join(' and ') + '.' : '') + '\n\n';
    });
    if (v('result')) out += '**Result:** ' + v('result') + '\n\n';
    if (v('tools')) out += '**Tools used:** ' + v('tools') + '\n\n';
    const machines = linesOf(v('setup')).map(function (l) { return l.split('|').map(function (x) { return x.trim(); }); });
    if (machines.length || v('isolation')) {
      out += '## Lab setup\n\n';
      if (machines.length) {
        out += '| Machine | Role | Operating system | Network |\n| --- | --- | --- | --- |\n' + machines.map(function (r) {
          const row = r.slice(0, 4); while (row.length < 4) row.push('');
          return '| ' + row.map(mdCell).join(' | ') + ' |';
        }).join('\n') + '\n\n';
      }
      if (v('isolation')) out += v('isolation') + '\n\n';
    }
    const steps = writeupFields(idx, m)[2].fields.filter(function (f) { return v(f.key); });
    if (steps.length) {
      out += '## What I did\n\n';
      steps.forEach(function (f, i) { out += '### ' + (f.numbered === false ? '' : (i + 1) + '. ') + f.step + '\n\n' + v(f.key) + '\n\n'; });
    }
    const ev = evidenceItems(v('files'));
    out += '## Evidence\n\n';
    if (ev.length) out += ev.map(function (x) { return '- ' + x.id + ' `' + x.path + '`' + (x.desc ? ' ' + x.desc : ''); }).join('\n') + '\n\n';
    if (v('evidence')) out += v('evidence') + '\n\n';
    if (!ev.length && !v('evidence')) out += '(not written yet)\n\n';
    if (v('detect')) out += '## Detection and monitoring\n\n' + v('detect') + '\n\n';
    out += '## Skills shown\n\n' + (bulletsOf(v('skills')).join('\n') || '(not written yet)') + '\n\n';
    const scored = m.cap ? m.rubric.map(function (r, i) { return [r, v('rubric' + i)]; }).filter(function (x) { return x[1]; }) : [];
    if (scored.length) out += '## Rubric self-score\n\n| Rubric line | Points | My score and evidence |\n| --- | --- | --- |\n' + scored.map(function (x) {
      return '| ' + mdCell(x[0].name) + ' | ' + x[0].points + ' | ' + mdCell(x[1].replace(/\s+/g, ' ')) + ' |';
    }).join('\n') + '\n\n';
    out += '## What it does not show\n\n' + (bulletsOf(v('notshow')).join('\n') || '(not written yet)') + '\n\n';
    out += '## Reproduce\n\n' + (v('reproduce') || '(not written yet)') + '\n\n';
    if (v('learned')) out += '## What I learned\n\n' + v('learned') + '\n\n';
    if (v('next')) out += '## Next steps\n\n' + v('next') + '\n\n';
    return out + EXPORT_MARK + '\n';
  }
  function notesMarkdown(idx, progress, m) { // NOTES.md, five lines: the course asks for five lines or fewer
    const v = function (k) { return writeupValue(idx, progress, m, k).replace(/\s+/g, ' ').trim(); };
    return '# Notes: ' + (v('title') || m.mission.title) + ' ' + EXPORT_MARK + '\n\n' +
      '- What I did: ' + (v('result') || v('summary') || '(not written yet)') + '\n' +
      '- What went wrong: ' + (v('wrong') || '(not written yet)') + '\n' +
      '- What I would check next: ' + (v('check') || '(not written yet)') + '\n';
  }
  function readyWriteups(idx, progress) { // the Missions' first, then the capstones'
    return idx.modules.filter(function (m) { return m.mission.doc && writeupOf(progress, m.number).ready; })
      .concat((idx.capstones || []).filter(function (c) { return writeupOf(progress, c.number).ready; }));
  }
  function portfolioMarkdown(idx, progress) {
    const p = progress.portfolio || {}, list = readyWriteups(idx, progress), skills = [], seen = {};
    let out = '# ' + (p.name ? p.name.trim() + ': security lab portfolio' : 'Security lab portfolio') + '\n\n';
    out += (p.about ? p.about.trim() : 'Hands-on security labs I built and wrote up while working through a self-paced cybersecurity course.') + '\n\n';
    const row = function (m) {
      const t = writeupValue(idx, progress, m, 'title').replace(/\s*\(course (lab|capstone), FAKE data\)\s*$/, '') || (m.cap ? m.title : m.mission.title);
      return '| [' + mdCell(t).replace(/[\[\]]/g, '') + '](' + writeupFolder(m) + '/' + wuFile(m) + ') | ' + mdCell(writeupValue(idx, progress, m, 'result').replace(/\s+/g, ' ')) + ' |';
    };
    const labs = list.filter(function (m) { return !m.cap; }), caps = list.filter(function (m) { return m.cap; });
    if (labs.length || !caps.length) out += '## Lab write-ups\n\n| Lab | Result |\n| --- | --- |\n' + labs.map(row).join('\n') + '\n\n';
    if (caps.length) out += '## Capstone projects\n\n| Project | Result |\n| --- | --- |\n' + caps.map(row).join('\n') + '\n\n';
    list.forEach(function (m) {
      linesOf(writeupValue(idx, progress, m, 'skills')).forEach(function (s) {
        const k = s.replace(/^[-*] /, '').replace(/\s*\((E\d+(,\s*)?)+\)\s*$/, '').trim();
        if (k && !seen[k.toLowerCase()]) { seen[k.toLowerCase()] = true; skills.push(k); }
      });
    });
    if (skills.length) out += '## Skills\n\n' + skills.map(function (s) { return '- ' + s; }).join('\n') + '\n\n';
    out += '## How these were made\n\nEach write-up is lab work on machines I set up myself, with data made for practice. Every one says what it does not show.\n\n';
    return out + EXPORT_MARK + '\n';
  }

  // Safety check before anything is published. Levels: block (export refuses), warn (look at it), info (a note).
  function isPrivateV4(a) {
    return a[0] === 10 || a[0] === 127 || (a[0] === 172 && a[1] >= 16 && a[1] <= 31) || (a[0] === 192 && a[1] === 168) || (a[0] === 169 && a[1] === 254);
  }
  function isSpecialV4(a) { // not a real public address: 0/8, CGNAT 100.64/10, documentation ranges, multicast and above
    return a[0] === 0 || a[0] >= 224 || (a[0] === 100 && a[1] >= 64 && a[1] <= 127) || (a[0] === 192 && a[1] === 0 && a[2] === 2) ||
      (a[0] === 198 && a[1] === 51 && a[2] === 100) || (a[0] === 203 && a[1] === 0 && a[2] === 113) || (a[0] === 198 && (a[1] === 18 || a[1] === 19));
  }
  // A value that stands for a secret instead of being one: a variable, a call, a placeholder. ${NAME:-x} is one only when x is empty.
  // quoted: the value stood in quotes, where os.getenv(...) would be plain text, so only code outside quotes counts as a call.
  function isPlaceholder(v, quoted) {
    v = String(v || '').trim();
    if (/^(\[redacted[^\]]*\]?|<[^>]*>|<[a-z_-]+|%\w+%|\*+|x+|\.{3,}|none|null|false|true|required|prompt|changeme-in-lab|missing|present|valid|invalid|expired|absent|empty|unset|\{\{.*|\$\{\{.*)$/i.test(v)) return true;
    // your-password-here, YOUR_API_KEY: letters only and a word that says what belongs there; your-Summer2026 is a password
    if (/^your([-_ ][a-z]+){1,5}$/i.test(v) && /pass|secret|token|key|value|credential/i.test(v)) return true;
    // $NAME, $env:NAME, $(command), ${NAME}, ${NAME:?text}, ${NAME:-}, ${NAME:-$OTHER}
    if (/^\$(\w+|env:\w+|\w+\.\w+|\([^)]*\)?|\{\w+\}|\{\w+:?[?+][^}]*\}?|\{\w+:?-(\$\{?\w+\}?)?\})$/i.test(v)) return true;
    if (quoted) return false;
    return /^(os\.(environ|getenv)|process\.env|getpass)\b/.test(v) || /^(secrets|env|config|settings|self|args)\.[A-Za-z_][\w.[\]()]*$/.test(v) ||
      /^([A-Za-z_][A-Za-z_.]*\(\)?|[A-Za-z_][\w.]*\([A-Za-z_][\w.]*\)?)$/.test(v) || /^\(?(Read-Host|Get-[A-Z]\w+|ConvertTo-SecureString)\)?$/i.test(v);
  }
  const SCRUB_RULES = [
    { level: 'block', kind: 'Private key', re: /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/g, fix: null },
    // a word may stand before the keyword (DB_PASSWORD, PGPASSWORD, aws_secret_access_key); a longer word after it is something else (max_tokens)
    { level: 'block', kind: 'Looks like a password or secret', re: /\b([A-Za-z0-9_.-]{0,64}(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|secret[_-]?access[_-]?key|access[_-]?key[_-]?secret|secret[_-]?key|account[_-]?key|[_-]pass))\b(["'*]{0,3}\s*(?::=|=>|[:=])\*{0,2}\s*)(?:"([^"\n]{4,})"|'([^'\n]{4,})'|([^\s"',;]{4,}))/gi,
      skip: function (m, text) { return isPlaceholder(m[3] || m[4] || m[5], !m[5]) || (/^[A-Za-z_][\w.]*\($/.test(m[5] || '') && /["']/.test(text.charAt(m.index + m[0].length))) ||
        // DB_PASS and SMTP_PASS hold passwords; first-pass, low_pass and checks_pass do not
        (/[_-]pass$/i.test(m[1]) && !/(^|[_.-])(db|sql|mysql|pg|postgres|smtp|mail|ftp|ldap|redis|admin|root|user|api|app)[_-]pass$/i.test(m[1]) && (!/_PASS$/.test(m[1]) || /^\d{1,5}$/.test(m[5] || ''))) || (/token$/i.test(m[1]) && /^\d{1,5}$/.test(m[5] || '')) ||
        (m[2].indexOf('*') >= 0 && (/^(sha|aes|md|rsa|rc|des|3des|bcrypt|scrypt|pbkdf|argon)-?\d*\w{0,2}$/i.test(m[5] || '') || !/[0-9!@#$%^&_+=]/.test(m[3] || m[4] || m[5]))); }, // **Password:** and then plain words is a sentence
      fix: function (m) { const q = m[3] ? '"' : m[4] ? "'" : ''; return m[1] + m[2] + q + '[REDACTED]' + q; } },
    { level: 'block', kind: 'Password typed on a command line', re: /(\bsshpass\s+-p\s*|(?:^|[^\w-])--password[= ]|\bmysql(?:dump|admin)?\s(?:[^\n]*?\s)?-p)(\S+)/gm,
      skip: function (m) { return /^\[redacted\]/i.test(m[2]) || /^[\-$<%]/.test(m[2]) || (/--password[= ]$/.test(m[1]) && isPlaceholder(m[2].replace(/['\"]/g, ''))) || (/--password $/.test(m[1]) && /^[a-z]+[.,;:)]?$/.test(m[2])); },
      fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'Password typed on a command line', re: /\b(net1?(?:\.exe)?\s+user[ \t]+(?:\/\w+[ \t]+)*(?:"[^"\n]+"|[^\s"\/|<>&;]+)[ \t]+)("[^"\n]+"|[^\s"\/][^\s"]*)/gi,
      // "net user jlee to check" is a sentence and "| findstr" a pipe; a plain word is a password only when a switch belongs to the command
      skip: function (m, text) { return isPlaceholder(m[2].replace(/"/g, '')) || /^([\/*]|\d?[|<>&;])/.test(m[2]) || /[.,;:]\s+$/.test(m[1]) ||
        (/^[a-z]+[.,;:)]?$/.test(m[2]) && !/\s\/\w+\s/.test(m[1]) && !/^\s*\/\w/.test(text.slice(m.index + m[0].length, m.index + m[0].length + 40))); },
      fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'Password typed on a command line', re: /\b(curl(?:\.exe)?\s(?:[^\n|;]*?\s)?(?:-[a-zA-Z]*u|--user)[= ]?["']?[^\s"':]+:)([^\s"']+)/g,
      skip: function (m) { return isPlaceholder(m[2]); },
      fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'Password typed on a command line', re: /(ConvertTo-SecureString\s+(?:-(?:String|AsPlainText|Force)(?::\$\w+)?\s+)*)("[^"\n]+"|'[^'\n]+'|[^\s"'$(-][^\s"']*)/gi,
      skip: function (m, text) { return isPlaceholder(m[2].replace(/["']/g, ''), true) ||
        (/^[a-z]+[.,;:)]?$/.test(m[2]) && !/\s-/.test(m[1]) && !/^\s*-[A-Za-z]/.test(text.slice(m.index + m[0].length, m.index + m[0].length + 40))); }, // "with care" is a sentence
      fix: function (m) { return m[1] + "'[REDACTED]'"; } },
    { level: 'block', kind: 'Password in a web address', re: /\b([a-z][a-z0-9+.-]*:\/\/[^\s\/:@"'<>]*:)([^\s\/@"']+)(?=@)/gi,
      skip: function (m) { return isPlaceholder(m[2]); },
      fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'Access token', re: /\b(Bearer\s+)([A-Za-z0-9._~+\/-]{16,}=*)/g, // sixteen characters or more: "Bearer token" in a sentence is not one
      skip: function (m) { return isPlaceholder(m[2]) || !/[0-9]/.test(m[2]); },
      fix: function (m) { return m[1] + '[REDACTED TOKEN]'; } },
    { level: 'warn', kind: 'A sentence that may give a password away', re: /\b((?:password|passphrase|pass phrase|pin)\s+(?:is|was)\s+(?:set to\s+|now\s+|still\s+)?)(["'`]?)([^\s"'`,;]{4,})\2/gi,
      skip: function (m) { const v = m[3].replace(/[.!?)]+$/, ''); return isPlaceholder(v) || (!m[2] && !/[0-9!@#$%^&*_+=]/.test(m[3].replace(/[.!?)]+$/, ''))); },
      fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'Cloud access key', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, fix: function () { return '[REDACTED KEY]'; } },
    { level: 'block', kind: 'Access token', re: /\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,})\b/g, fix: function () { return '[REDACTED TOKEN]'; } },
    { level: 'block', kind: 'Password hash', re: /\$(1|2[abxy]|5|6|y|7|argon2id?)\$[^\s:'"]{8,}/g, fix: function () { return '[REDACTED HASH]'; } },
    { level: 'warn', kind: 'Your Windows user name in a path', re: /\b([A-Za-z]):\\Users\\([^\\\s"'<>|]+)/g,
      skip: function (m) { return /^(public|default|all users|learner|%username%|\[you\]|you|user|name)$/i.test(m[2]); },
      fix: function () { return '%USERPROFILE%'; } },
    { level: 'warn', kind: 'Email address', re: /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b/g,
      skip: function (m) { return /@(([\w-]+\.)*example\.(com|org|net)|users\.noreply\.github\.com|[\w.-]+\.(test|invalid|example|local|lab|internal))$/i.test(m[0]); },
      fix: function () { return 'name@example.com'; } },
    { level: 'warn', kind: 'Long hash: fine for a file hash, never for a password hash', re: /\b[a-fA-F0-9]{32,128}\b/g,
      fix: function (m) { return m[0].slice(0, 8) + '...' + m[0].slice(-4); } },
    { level: 'warn', kind: 'Public IP address', re: /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g,
      skip: function (m, text) {
        const a = m.slice(1, 5).map(Number);
        if (a.some(function (x) { return x > 255; }) || isPrivateV4(a) || isSpecialV4(a)) return true;
        const before = text.slice(Math.max(0, m.index - 12), m.index);
        return /(version|ver|v|release|build|kernel|\d\.)\s*$/i.test(before) || text.charAt(m.index + m[0].length) === '.';
      },
      fix: function () { return '203.0.113.10'; } },
    { level: 'info', kind: 'Private lab address: fine for an isolated lab; never publish your home network\'s', re: /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g,
      skip: function (m) { const a = m.slice(1, 5).map(Number); return a.some(function (x) { return x > 255; }) || !isPrivateV4(a) || a[0] === 127; }, fix: null }
  ];
  function scrubText(text) {
    const t = String(text || ''), out = [];
    SCRUB_RULES.forEach(function (r) {
      r.re.lastIndex = 0;
      let m;
      while ((m = r.re.exec(t)) !== null) {
        if (m[0] === '') { r.re.lastIndex++; continue; }
        if (r.skip && r.skip(m, t)) continue;
        out.push({ level: r.level, kind: r.kind, match: m[0], fix: r.fix ? r.fix(m) : null, at: m.index });
        if (out.length > 200) return;
      }
    });
    return out;
  }
  function scrubWriteup(idx, progress, m) { // [{ key, label, level, kind, match, fix }] over every field that will be exported
    const out = [], labels = {};
    writeupFields(idx, m).forEach(function (g) { g.fields.forEach(function (f) { labels[f.key] = f.label.replace(/:.*$/, ''); }); });
    Object.keys(labels).forEach(function (k) {
      scrubText(writeupValue(idx, progress, m, k)).forEach(function (x) { out.push(Object.assign({ key: k, label: labels[k] }, x)); });
    });
    return out;
  }
  function scrubPortfolio(progress) { // the front page's name and about text
    const out = [];
    ['name', 'about'].forEach(function (k) {
      scrubText((progress.portfolio || {})[k]).forEach(function (x) { out.push(Object.assign({ key: 'portfolio:' + k, label: 'Your front page', where: 'your front page' }, x)); });
    });
    return out;
  }
  const LEVEL_ORDER = { block: 0, warn: 1, info: 2 };
  function byLevel(list) { return list.map(function (x, i) { return [x, i]; }).sort(function (a, b) { return LEVEL_ORDER[a[0].level] - LEVEL_ORDER[b[0].level] || a[1] - b[1]; }).map(function (p) { return p[0]; }); }
  function fixWriteupFinding(idx, progress, m, key, match, fix) { // replaces every copy of match in one field
    if (fix === null || fix === undefined) return progress;
    const cur = writeupValue(idx, progress, m, key);
    if (cur.indexOf(match) < 0) return progress;
    return setWriteupField(progress, m.number, key, cur.split(match).join(fix)) || progress;
  }

  // ------------------------------------------------------------------ writing the portfolio folder (browser folder handles)
  async function fileText(fh, max) { const f = await fh.getFile(); return f.size > max ? null : await f.text(); }
  async function walkFiles(dir, prefix, depth, out) {
    if (depth > 4 || out.length > 2000) return out;
    for await (const h of dir.values()) {
      if (h.kind === 'directory') { if (h.name !== '.git') await walkFiles(h, prefix + h.name + '/', depth + 1, out); }
      else out.push({ path: prefix + h.name, handle: h });
    }
    return out;
  }
  async function hasEntry(dir, name, kind) {
    try { if (kind === 'directory') await dir.getDirectoryHandle(name); else await dir.getFileHandle(name); return true; }
    catch (e) { return false; }
  }
  async function isCourseFolder(dir) {
    if (dir.name === 'My_Work' || dir.name === 'App') return true;
    return (await hasEntry(dir, 'App', 'directory')) && ((await hasEntry(dir, 'Start_Here.html', 'file')) || (await hasEntry(dir, 'My_Work', 'directory')));
  }
  async function writeGenerated(dir, name, text) { // 'written', 'same' or 'skipped' (a file the app did not write)
    let fh = null;
    try { fh = await dir.getFileHandle(name); } catch (e) { fh = null; }
    if (fh) {
      const old = await fileText(fh, 2000000);
      if (old === text) return 'same';
      if (old === null || old.indexOf('northstar-export:') < 0) return 'skipped';
    } else fh = await dir.getFileHandle(name, { create: true });
    const w = await fh.createWritable();
    try { await w.write(text); await w.close(); } catch (e) { try { await w.abort(); } catch (ignore) { /* closed */ } throw e; }
    return 'written';
  }
  // Checks every ready write-up and every file already in its export folder, then writes the folder. Writes nothing when
  // a "block" finding remains. Never deletes, and never replaces a file the app did not write.
  async function exportPortfolio(dir, idx, progress) {
    if (await isCourseFolder(dir)) throw Error('Pick a folder outside the course, for example a new folder in Documents. A course update could overwrite anything inside the course folder.');
    const list = readyWriteups(idx, progress);
    if (!list.length) throw Error('No write-up is marked ready yet. Open one from the Portfolio page and click Mark ready.');
    const res = { written: [], same: [], skipped: [], findings: [], files: [], binaries: [], missing: [], alone: [], blocked: false };
    for (const m of list) scrubWriteup(idx, progress, m).forEach(function (x) { res.findings.push(Object.assign({ where: wuWhere(m) + ', ' + x.label, module: m.number }, x)); });
    scrubPortfolio(progress).forEach(function (x) { res.findings.push(x); });
    const scanned = {}; // a capstone can share its Mission's folder: check each folder once
    for (const m of list) {
      if (scanned[writeupFolder(m)]) continue;
      scanned[writeupFolder(m)] = true;
      let sub = null;
      try { sub = await dir.getDirectoryHandle(writeupFolder(m)); } catch (e) { sub = null; }
      const all = sub ? await walkFiles(sub, writeupFolder(m) + '/', 0, []) : [];
      for (const f of all) {
        const name = f.path.split('/').pop();
        if (name === 'README.md' || name === 'NOTES.md' || name === 'CAPSTONE.md') continue;
        res.files.push(f.path);
        if (BINARY_EXT.test(name) || LABKIT_NAME.test(name)) { res.binaries.push(f.path); continue; }
        if (IMAGE_EXT.test(name) || !(TEXT_EXT.test(name) || name.indexOf('.') < 0)) continue;
        const text = await fileText(f.handle, 1000000);
        if (text === null) continue;
        scrubText(text).forEach(function (x) { if (x.level !== 'info') res.findings.push(Object.assign({ where: f.path, module: m.number, key: null }, x)); });
      }
    }
    res.findings = byLevel(res.findings);
    res.blocked = res.findings.some(function (x) { return x.level === 'block'; });
    if (res.blocked) return res;
    const note = function (path, r) { res[r === 'written' ? 'written' : r === 'same' ? 'same' : 'skipped'].push(path); };
    for (const m of list) {
      const sub = await dir.getDirectoryHandle(writeupFolder(m), { create: true });
      await sub.getDirectoryHandle('files', { create: true });
      await sub.getDirectoryHandle('screenshots', { create: true });
      const readme = writeupMarkdown(idx, progress, m);
      note(writeupFolder(m) + '/' + wuFile(m), await writeGenerated(sub, wuFile(m), readme));
      if (!m.cap) note(writeupFolder(m) + '/NOTES.md', await writeGenerated(sub, 'NOTES.md', notesMarkdown(idx, progress, m)));
      else if (m.lead && !list.some(function (x) { return !x.cap && writeupFolder(x) === m.folder; }) && !(await hasEntry(sub, 'README.md', 'file'))) res.alone.push(m.folder);
      const wanted = {};
      (readme.match(/\]\((screenshots\/[^)\s]+)\)/g) || []).forEach(function (s) { wanted[s.slice(2, -1)] = true; });
      evidenceItems(writeupValue(idx, progress, m, 'files')).forEach(function (x) { wanted[x.path] = true; });
      for (const p of Object.keys(wanted)) {
        const parts = p.split('/');
        let d = sub, ok = true;
        for (let i = 0; i < parts.length - 1 && ok; i++) { try { d = await d.getDirectoryHandle(parts[i]); } catch (e) { ok = false; } }
        if (!ok || !(await hasEntry(d, parts[parts.length - 1], 'file'))) res.missing.push(writeupFolder(m) + '/' + p);
      }
    }
    note('README.md', await writeGenerated(dir, 'README.md', portfolioMarkdown(idx, progress)));
    if (!(await hasEntry(dir, '.gitignore', 'file'))) note('.gitignore', await writeGenerated(dir, '.gitignore', '# northstar-export: Windows folder files that do not belong in the repository\ndesktop.ini\nThumbs.db\n'));
    return res;
  }

  // A small Markdown preview for the editor: headings, paragraphs, lists, tables, code blocks, `code`, **bold**, links
  // and images as text. Everything is escaped first; nothing in it is a live link or loads anything.
  function mdInline(s) {
    return String(s).split('`').map(function (part, i) {
      if (i % 2) return '<code>' + esc(part) + '</code>';
      return esc(part).replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, '<span class="md-img">[image: $2]</span>')
        .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<span class="md-link" title="$2">$1</span>')
        .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    }).join('');
  }
  function mdPreview(md) {
    const lines = String(md || '').replace(/\r\n/g, '\n').split('\n'), out = [];
    let i = 0, para = [];
    const flush = function () { if (para.length) { out.push('<p>' + mdInline(para.join(' ')) + '</p>'); para = []; } };
    while (i < lines.length) {
      const l = lines[i];
      if (/^<!--.*-->\s*$/.test(l.trim())) { i++; continue; }
      if (/^```/.test(l)) {
        flush(); const code = []; i++;
        while (i < lines.length && !/^```/.test(lines[i])) code.push(lines[i++]);
        i++; out.push('<pre><code>' + esc(code.join('\n')) + '</code></pre>'); continue;
      }
      const h = /^(#{1,4}) (.*)$/.exec(l);
      if (h) { flush(); out.push('<h' + (h[1].length + 1) + '>' + mdInline(h[2].replace(/<!--.*?-->/g, '').trim()) + '</h' + (h[1].length + 1) + '>'); i++; continue; }
      if (/^\s*\|.*\|\s*$/.test(l)) {
        flush(); const rows = [];
        while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) rows.push(lines[i++]);
        const cells = function (r) { return r.trim().replace(/^\||\|$/g, '').split(/(?<!\\)\|/).map(function (c) { return c.replace(/\\\|/g, '|').trim(); }); };
        const body = rows.filter(function (r, k) { return !(k === 1 && /^[\s|:-]+$/.test(r)); });
        out.push('<table><tbody>' + body.map(function (r, k) {
          return '<tr>' + cells(r).map(function (c) { return (k === 0 ? '<th>' : '<td>') + mdInline(c) + (k === 0 ? '</th>' : '</td>'); }).join('') + '</tr>';
        }).join('') + '</tbody></table>');
        continue;
      }
      if (/^\s*([-*]|\d+\.) /.test(l)) {
        flush(); const ol = /^\s*\d+\. /.test(l), items = [];
        while (i < lines.length && /^\s*([-*]|\d+\.) /.test(lines[i])) items.push(lines[i++].replace(/^\s*([-*]|\d+\.) /, ''));
        out.push((ol ? '<ol>' : '<ul>') + items.map(function (x) { return '<li>' + mdInline(x) + '</li>'; }).join('') + (ol ? '</ol>' : '</ul>'));
        continue;
      }
      if (!l.trim()) { flush(); i++; continue; }
      para.push(l.trim()); i++;
    }
    flush();
    return out.join('\n');
  }

  // ------------------------------------------------------------------ write-up views
  function guideLink(idx, label, cls) { return idx.A.docs[PUBLISH_GUIDE] ? link(docRoute(PUBLISH_GUIDE), label, cls) : esc(label); }
  function writeupState(idx, progress, m) {
    const w = writeupOf(progress, m.number);
    if (w.ready) return { text: 'ready ' + w.ready, cls: 'ok', ready: true };
    if (w.f && Object.keys(w.f).length) { const c = writeupProgressCount(idx, progress, m); return { text: 'draft: ' + c.done + ' of ' + c.total + ' parts', cls: '', draft: true }; }
    if (m.cap) return { text: 'no write-up yet', cls: 'muted' };
    const st = missionStatus(progress, m.number);
    if (st.state === 'handed in') return { text: 'handed in, no write-up yet', cls: 'muted' };
    return { text: st.state === 'in progress' ? 'Mission in progress' : st.state === 'not started' ? 'Mission not started' : 'Mission not handed in', cls: 'muted' };
  }
  // On every Mission page: how this Mission becomes part of the learner's public portfolio.
  function publishCard(ctx, m) {
    const s = writeupState(ctx.idx, ctx.progress, m);
    return '<section class="card publish" id="publish"><p class="kicker">Show your work</p><h2>Publish it on GitHub</h2>' +
      '<p>An employer can&#39;t see your hand-in. A write-up on GitHub shows what you built, what you found, the evidence and what you learned.</p>' +
      '<ol class="steps"><li><b>Write it up.</b> The write-up starts filled in from this Mission and your hand-in boxes. Add your commands, your scripts and screenshots.</li>' +
      '<li><b>Mark it ready, then export.</b> The Portfolio page checks it for passwords, keys, hashes, your user name and real addresses, then writes a ready-to-publish folder where you choose.</li>' +
      '<li><b>Publish.</b> ' + guideLink(ctx.idx, 'Publish your portfolio with GitHub Desktop') + ': click by click, no command line. The course never asks for your GitHub password.</li></ol>' +
      '<p class="small">Only your own work, on lab or FAKE data. Do not publish the course&#39;s lab kit code, sample binaries or anything that works as attack tooling: publish the report, your scripts and your detections. Write-up: ' + badge(s.text, s.cls) + '</p>' +
      '<p class="actions">' + link('writeup/' + m.number, s.ready || s.draft ? 'Edit the write-up' : 'Start the write-up', 'btn primary') + link('portfolio', 'Portfolio', 'btn') + '</p></section>';
  }
  // On every capstone page (December 12, 2026): the same three steps as a Mission's card, with the folder the brief names.
  function capstonePublishCard(ctx, key) {
    const idx = ctx.idx, c = (idx.capstones || []).filter(function (x) { return x.doc === key; })[0];
    if (!c) return '<section class="card publish"><p class="kicker">Show your work</p><h2>Publish it on GitHub</h2>' +
      '<p>Every capstone has a write-up that starts filled in from its brief. Open one from the ' + link('portfolio', 'Portfolio') + ' page. Before it exports, the app checks it for passwords, keys, hashes, your Windows user name, email addresses and real IP addresses. ' +
      guideLink(idx, 'Publish your portfolio with GitHub Desktop') + ' shows how to publish, click by click.</p></section>';
    const s = writeupState(idx, ctx.progress, c);
    return '<section class="card publish"><p class="kicker">Show your work</p><h2>Publish it on GitHub</h2>' +
      '<p>An employer can&#39;t see your notes. A write-up on GitHub shows what you built, what you found, the evidence and what you learned. This one starts filled in from the brief: its parts, the evidence it asks for' + (c.rubric.length ? ' and the rubric lines to score yourself on' : '') + '.</p>' +
      '<ol class="steps"><li><b>Write it up.</b> ' + (c.lead ? 'It goes in your <code>' + esc(c.folder) + '</code> folder as <code>' + esc(c.file) + '</code>, next to the Mission write-up this capstone builds on, as the brief says: nothing is copied twice. Each part can link its Mission&#39;s write-up.'
        : 'It gets its own <code>' + esc(c.folder) + '</code> folder, with your scripts in files and your images in screenshots.') + '</li>' +
      '<li><b>Mark it ready, then export.</b> The Portfolio page checks it for passwords, keys, hashes, your user name and real addresses, then writes it into your portfolio folder.</li>' +
      '<li><b>Publish.</b> ' + guideLink(idx, 'Publish your portfolio with GitHub Desktop') + ': click by click, no command line. The course never asks for your GitHub password.</li></ol>' +
      '<p class="small">Only your own work, on lab or FAKE data. Do not publish the course&#39;s lab kit code or anything that works as attack tooling.' +
      (c.sections.length ? ' Your report names the problem behind your ticket, and other learners can get the same one: publishing it is your call.' : '') + ' Write-up: ' + badge(s.text, s.cls) + '</p>' +
      '<p class="actions">' + link('writeup/' + c.number, s.ready || s.draft ? 'Edit the write-up' : 'Start the write-up', 'btn primary') + link('portfolio', 'Portfolio', 'btn') + '</p></section>';
  }
  function writeupField(idx, progress, m, f) {
    const wf = writeupOf(progress, m.number).f || {}, mine = own(wf, f.key), def = writeupDefault(idx, progress, m, f.key);
    const val = mine ? wf[f.key] : def, id = 'wu-' + esc(m.number) + '-' + esc(f.key), data = esc(m.number + '|' + f.key);
    const tag = !mine && def ? ' <span class="wu-src">from the course</span>' : mine && def && wf[f.key] !== def ?
      ' <button type="button" class="btn wu-reset" data-action="wu-default" data-module="' + esc(m.number) + '" data-key="' + esc(f.key) + '">Use the course text</button>' : '';
    return '<div class="wu-item"><label for="' + id + '">' + esc(f.label) + '</label>' + tag +
      (f.line ? '<input type="text" id="' + id + '" data-writeup="' + data + '" value="' + esc(val) + '"' + (f.hint ? ' placeholder="' + esc(f.hint) + '"' : '') + '>'
        : '<textarea id="' + id + '" data-writeup="' + data + '" rows="' + (f.rows || 3) + '"' + (f.hint ? ' placeholder="' + esc(f.hint) + '"' : '') + '>' + esc(val) + '</textarea>') + '</div>';
  }
  views.writeup = function (ctx, n) {
    const idx = ctx.idx, m = wuSubject(idx, n), w = writeupOf(ctx.progress, n), c = writeupProgressCount(idx, ctx.progress, m);
    const groups = writeupFields(idx, m);
    let h = crumbs([['Portfolio', 'portfolio'], [wuName(m) + ' write-up', '']]) +
      '<header class="page-head"><p class="kicker">' + esc(m.cap ? m.heading : m.label + ': ' + m.title) + ' · ' + (m.cap ? 'Capstone' : 'Lab') + ' write-up</p><h1>Write up ' + esc(m.cap ? m.title : m.mission.title) + ' for GitHub</h1>' +
      '<p class="meta-line"><span class="meter" aria-hidden="true"><span style="width:' + Math.round(100 * c.done / c.total) + '%"></span></span>' + c.done + ' of ' + c.total + ' parts filled · saves as you type' +
      (w.ready ? ' · ' + badge('ready ' + w.ready, 'ok') : '') + '</p>' +
      '<p class="small">Parts marked <span class="wu-src">from the course</span> are starting text from ' + (m.cap ? 'this capstone&#39;s brief' : 'this Mission and your hand-in') + ': change anything. Write for a stranger: someone who has never seen this course. ' +
      (m.cap ? link(docRoute(m.doc), 'Back to the capstone') + '</p><p class="small">It goes in <code>' + esc(m.folder + '\\' + m.file) + '</code> in your portfolio folder' +
        (m.lead ? ', next to the Mission write-up it builds on.' : '.') : link('mission/' + n, 'Back to the Mission')) + '</p></header><div class="wu-grid"><div class="wu-form">';
    groups.forEach(function (g, gi) {
      h += '<fieldset class="wu-group"><legend>' + (gi + 1) + '. ' + esc(g.group) + '</legend>' + (g.note ? g.note.split('\n\n').map(function (t) { return '<p class="small">' + esc(t) + '</p>'; }).join('') : '') +
        g.fields.map(function (f) { return writeupField(idx, ctx.progress, m, f); }).join('') +
        (g.group === 'Evidence' ? '<p class="actions"><button type="button" class="btn" data-action="wu-addfiles" data-module="' + esc(n) + '">Add files</button></p>' +
          '<p class="small">Add files copies scripts, rules, configs and images into <code>' + esc(writeupFolder(m)) + '\\files</code> or <code>' + esc(writeupFolder(m)) + '\\screenshots</code> in your portfolio folder and lists them above. Only your own work: not the course&#39;s lab kit, sample binaries or attack tooling.</p>' : '') +
        '</fieldset>';
    });
    h += '<p class="actions">' + (w.ready ? '<button type="button" class="btn" data-action="wu-ready" data-module="' + esc(n) + '" data-ready="0">Mark as draft again</button>'
      : '<button type="button" class="btn primary" data-action="wu-ready" data-module="' + esc(n) + '" data-ready="1">Mark ready</button>') + link('portfolio/export', 'Check and export', 'btn') + link('portfolio', 'Portfolio', 'btn') + '</p>';
    h += '</div><section class="wu-preview" aria-label="' + wuFile(m) + ' preview"><p class="wu-ph"><span>' + wuFile(m) + ' preview, close to how GitHub shows it</span></p><div class="wu-pb" id="wu-preview">' +
      mdPreview(writeupMarkdown(idx, ctx.progress, m)) + '</div></section></div>';
    return h;
  };

  function renderRoute(ctx, hash) {
    const r = parseRoute(ctx.idx, hash);
    return { route: r, html: views[r.view](ctx, r.arg) };
  }
  function titleFor(idx, r) {
    if (r.view === 'lesson') return 'Lesson ' + idx.bySlug[r.arg].number + ': ' + idx.bySlug[r.arg].title;
    if (r.view === 'module') return idx.byModule[r.arg].label + ': ' + idx.byModule[r.arg].title;
    if (r.view === 'mission') return idx.byModule[r.arg].mission.title;
    if (r.view === 'writeup') return wuName(idx.byWriteup[r.arg]) + ' write-up';
    if (r.view === 'portfolio' && r.arg === 'export') return 'Check and export your portfolio';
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
    const ui = { fc: { deck: 'all', i: 0, flipped: false, order: null, auto: true }, road: {}, here: null }; // road: roadmap parts and modules opened or closed; here: the module last opened
    let progress = emptyProgress(), seenRaw = null; // seenRaw: the stored text that progress was last read from or written to
    let saving = null;                              // while a folder save runs: { start: the record it began with, cleared }
    function rawStored() { try { return win.localStorage.getItem(PROGRESS_KEY); } catch (e) { return seenRaw; } }
    let partsRaw = null;                            // the text stored under PARTS_KEY
    function readParts(raw) { // the newer parts beside the record; when the record is gone, so are they
      try { if (raw === null) win.localStorage.removeItem(PARTS_KEY); partsRaw = win.localStorage.getItem(PARTS_KEY); } catch (e) { partsRaw = null; }
      return partsRaw;
    }
    seenRaw = rawStored();
    try { progress = fillScores(idx, readRecord(seenRaw, readParts(seenRaw), idx)); } catch (e) { progress = emptyProgress(); }
    const content = doc.getElementById('content'), status = doc.getElementById('status');
    const foot = doc.querySelector && doc.querySelector('footer');   // which copy of the course this is, on every page (MF-261)
    if (foot && src.C.release) { const v = doc.createElement('span'); v.className = 'which-copy'; v.textContent = ' This copy: ' + src.C.release.label + '.'; foot.appendChild(v); }
    let lastHash = null;

    // Folding sections (December 11, 2026, Owner: pages were too long to scroll). Long pages show each card's heading
    // as a button with a Show / Hide label and a chevron; the first card starts open (glossary modules all start closed).
    // What the learner opens is kept per page for this visit, so Back returns to the page as it was left. The page HTML
    // the views build is unchanged: the folding is added here, on the real page only. Ctrl+F still finds text in a closed
    // section where the browser supports hidden="until-found" (it opens the section).
    const FOLD_VIEWS = { lesson: 1, mission: 1, doc: 1, glossary: 1, lab: 1, secplus: 1, exam: 1, library: 1, module: 1, tracks: 1, checkpoint: 1 };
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
    // the module test and the checkpoint on a module page are steps of their own, not part of the card above them
    function ownCard(c) { return c.id === 'module-test' || c.id === 'checkpoint'; }
    function foldDefault(card, i) { return i === 0 || card.hasAttribute('data-open'); }
    function foldCards(view) {
      if (!FOLD_VIEWS[view] || !content.querySelectorAll) return;
      const hash = win.location.hash || '#home';
      const cards = Array.prototype.filter.call(content.querySelectorAll('section.card'), function (c) {
        return (!c.classList.contains('check') || ownCard(c)) && !c.classList.contains('answers') && !!kid(c, isH2) && !c.closest('.fold-body');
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
        while (card.nextElementSibling && card.nextElementSibling.matches('section.card.check') && !ownCard(card.nextElementSibling)) body.appendChild(card.nextElementSibling);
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
        setFold(card, own(saved, key) ? saved[key] : (view !== 'glossary' && foldDefault(card, i)), false);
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
        setFold(c, own(saved, key) ? saved[key] : (!c.classList.contains('gl-mod') && foldDefault(c, i)), false);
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

    // The menu's four groups (December 23, 2026; they replace the strip that scrolled sideways). A group's button shows or
    // hides its links; one group is open at a time. On phones (app.css, under 600 px) the Menu button shows every group at once.
    const groupBtns = doc.querySelectorAll ? Array.prototype.slice.call(doc.querySelectorAll('[data-navgroup]')) : [];
    function setGroup(btn) { // null closes all
      groupBtns.forEach(function (b) { b.setAttribute('aria-expanded', b === btn ? 'true' : 'false'); b.parentNode.classList.toggle('open', b === btn); });
    }
    function openGroup() { return groupBtns.filter(function (b) { return b.getAttribute('aria-expanded') === 'true'; })[0] || null; }
    groupBtns.forEach(function (b) {
      b.addEventListener('click', function () { setGroup(openGroup() === b ? null : b); });
      b.parentNode.addEventListener('focusout', function (e) { if (openGroup() === b && e.relatedTarget && !b.parentNode.contains(e.relatedTarget)) setGroup(null); });
    });
    win.addEventListener('scroll', function () { scrollAt[histPos] = win.scrollY || 0; }, { passive: true });
    try { if (win.history && 'scrollRestoration' in win.history) win.history.scrollRestoration = 'manual'; } catch (e) { /* not supported */ }

    // Accessibility pass (December 11, 2026): the message shows at the bottom of the screen (app.css .status) and
    // clears itself after a while, so it never stays over the page. role="status" still reads it to screen readers.
    let sayTimer = null;
    function say(msg) {
      // ui.full (store): the second copy of the answers did not fit. The warning stays beside every message until it does.
      status.textContent = ui.full ? (msg ? msg + ' ' : '') + 'This browser\'s storage is almost full. Your work is stored, but save it to the course folder now, and do not open an older copy of the course in this browser.' : msg;
      if (sayTimer) clearTimeout(sayTimer);
      sayTimer = msg && !ui.full ? setTimeout(function () { status.textContent = ''; sayTimer = null; }, 7000) : null;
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
    // Where the typing cursor stands in the focused box or table cell, to put it back after a redraw. The redraw at the end
    // of a save, or after a save in another window, can come in the middle of a word.
    function caretOf(el) {
      if (!el) return null;
      if (typeof el.selectionStart === 'number') return { a: el.selectionStart, b: el.selectionEnd, top: el.scrollTop };
      const sel = el.hasAttribute && el.hasAttribute('data-cell') && win.getSelection ? win.getSelection() : null;
      if (!sel || !sel.rangeCount || !el.contains(sel.focusNode)) return null;
      const rg = doc.createRange(); rg.selectNodeContents(el); rg.setEnd(sel.focusNode, sel.focusOffset);
      return { cell: rg.toString().length };
    }
    function putCaret(el, c) {
      if (!el || !c) return;
      if (c.cell === undefined) { try { el.setSelectionRange(c.a, c.b); el.scrollTop = c.top; } catch (e) { /* not a text box */ } return; }
      if (!el.hasAttribute('data-cell')) return;
      const walk = doc.createTreeWalker(el, 4), rg = doc.createRange(); // 4: text nodes
      let left = c.cell, n = walk.nextNode();
      while (n && n.length < left) { const nx = walk.nextNode(); if (!nx) { left = n.length; break; } left -= n.length; n = nx; }
      if (n) rg.setStart(n, Math.min(left, n.length)); else rg.setStart(el, 0);
      rg.collapse(true);
      const sel = win.getSelection(); sel.removeAllRanges(); sel.addRange(rg);
    }
    // Takes a record that did not come from typing on this page, and redraws only when the page shows something that changed.
    function adopt(next) {
      const hash = win.location.hash || '#home', was = renderRoute(ctx(), hash).html;
      progress = next;
      if (renderRoute(ctx(), hash).html === was) { applyDisplay(); return; }
      const caret = caretOf(doc.activeElement), typing = caret && content.contains(doc.activeElement);
      render(true);
      if (typing) putCaret(doc.activeElement, caret);
    }
    function readStored(raw) { // the record another window stored; null: it was cleared there
      let next = null;
      try { next = readRecord(raw, readParts(raw), idx); } catch (e) { return false; }
      // An older copy of the app clears by storing an empty record without the common state.
      const none = canon(emptyProgress());
      if (saving && (raw === null || (!next.base && canon(next) === none && canon(withoutBase(saving.start)) !== none))) saving.cleared = true;
      seenRaw = raw; adopt(next);
      return true;
    }
    function store() {
      const raw = recordText(progress), put = function () { win.localStorage.setItem(PROGRESS_KEY, raw); seenRaw = raw; };
      try {
        // The second copy of the answers never takes the room the record itself needs.
        try { put(); } catch (e) {
          win.localStorage.removeItem(PARTS_KEY);
          try { put(); } catch (e2) { if (partsRaw !== null) win.localStorage.setItem(PARTS_KEY, partsRaw); throw e2; }
          partsRaw = null;
        }
        const parts = partsText(progress) || null;
        try { if (parts === null) win.localStorage.removeItem(PARTS_KEY); else if (parts !== partsRaw) win.localStorage.setItem(PARTS_KEY, parts); partsRaw = parts; } catch (e) { partsRaw = null; if (!ui.full) { ui.full = true; say(''); } return true; }
        ui.full = false;
        return true;
      } catch (e) { say('This browser refused to save progress. Export a backup file instead.'); return false; }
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
    const home = ownFolder(win.location);
    function ctx() { return { idx: idx, home: home, A: idx.A, progress: progress, ui: ui, pc: global.NORTHSTAR_PC_CHECK || null }; }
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
      ta.style.position = 'fixed'; ta.style.left = '-9999px'; (folderBox && folderBox.open ? folderBox : doc.body).appendChild(ta); // the page behind an open window cannot be selected
      ta.select();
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
      const to = parseRoute(idx, hash);
      if (to.view === 'module' || to.view === 'mission') ui.here = to.arg; else if (to.view === 'lesson') ui.here = idx.bySlug[to.arg].module.number;
      if (to.view === 'flashcards' && ui.fc.auto) { const dk = defaultDeck(idx, progress, ui.here); if (dk !== ui.fc.deck) ui.fc = { deck: dk, i: 0, flipped: false, order: null, auto: true }; }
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
      const cur = doc.querySelector ? doc.querySelector('[data-nav][aria-current="page"]') : null;
      groupBtns.forEach(function (b) { b.parentNode.classList.toggle('current', !!cur && b.parentNode.contains(cur)); });
      setGroup(null);
      applyDisplay();
      setMenu(false);
      const mc = doc.querySelector ? doc.querySelector('.menucur') : null;
      if (mc) mc.textContent = cur ? cur.textContent : '';
      const box = doc.getElementById('header-search');
      if (box && out.route.view !== 'search') box.value = '';
      // On the first page of a visit focus stays at the top of the page, so Tab reaches the skip link, search and menu first.
      if (!keepScroll && hash !== lastHash) { win.scrollTo(0, traversal ? (scrollAt[histPos] || 0) : 0); if (lastHash !== null) focusPage(); }
      else if (keep) refocus(keep);
      lastHash = hash;
    }
    function quizForm(id) { return Array.prototype.filter.call(content.querySelectorAll('form[data-quiz]'), function (f) { return f.getAttribute('data-quiz') === id; })[0] || null; }
    function formAnswers(form) {
      const resps = {};
      form.querySelectorAll('[data-i]').forEach(function (el) {
        const i = el.getAttribute('data-i');
        if (el.type === 'radio') { if (el.checked) resps[i] = el.value; } else resps[i] = el.value;
      });
      return resps;
    }
    // byEnter: the Enter key never ends a block with open questions; the button asks first.
    function submitQuiz(id, byEnter) {
      const form = quizForm(id), b = blockOf(idx, id);
      if (!form || !b || blockState(idx, progress, b).done) return;
      const resps = formAnswers(form), empty = unanswered(b, resps), many = plural(empty.length, 'question') + (empty.length === 1 ? ' is' : ' are') + ' not answered';
      if (empty.length && byEnter) {
        const el = form.querySelector('[data-i="' + empty[0] + '"]');
        if (el) el.focus();
        say(many + ' yet, so nothing was submitted.'); return;
      }
      if (empty.length && win.confirm && !win.confirm(many + '. Submitting shows every answer in this block. Submit anyway?')) return;
      const r = submitBlock(idx, progress, ui, id, resps);
      progress = r.progress;
      if (store()) {
        if (r.saved !== null) say((id.charAt(0) === 'm' ? 'Module test' : id.charAt(0) === 'c' ? 'Checkpoint' : 'Lesson checks') + ' score saved: ' + r.saved + '%.');
        else if (r.remaining) say('Checked and saved. ' + (r.remaining === 1 ? 'Submit the last check block' : 'Submit the other ' + plural(r.remaining, 'check block')) + ' with auto-graded questions, today or later, to save a lesson score.');
        else say('Checked and saved.');
      }
      render(true);
      const again = quizForm(id), score = again && again.querySelector && again.querySelector('.qscore');
      if (score && score.focus) { score.setAttribute('tabindex', '-1'); score.focus({ preventScroll: true }); } // read out the result; Tab goes on to Try again
      if (again && again.scrollIntoView) again.scrollIntoView({ block: 'nearest' });
    }
    function showState(n) { // the Mission's state is on the page while its boxes are filled in
      const m = idx.byModule[n], st = m && missionStatus(progress, n), h = content.querySelector('.attempts > h2');
      if (!st) return;
      Array.prototype.forEach.call(content.querySelectorAll('.handin-state'), function (p) { p.innerHTML = stateLine(st); });
      if (h) (h.querySelector('.fold-title') || h).textContent = m.mission.title + ': ' + st.state;
    }
    function draftQuiz(t) { // an answer is stored as it is typed or chosen
      const q = t.getAttribute && t.getAttribute('data-q');
      if (!q) return false;
      const next = setDraft(idx, progress, q, t.getAttribute('data-i'), t.value);
      if (next !== progress) { progress = next; store(); }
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
    function pictureBeside(name) { // see isOwnFolder; the page's base is App/
      return new Promise(function (res) {
        const im = new win.Image(), end = function (v) { clearTimeout(tm); res(v); }, tm = setTimeout(function () { end(null); }, 5000);
        im.onload = function () { end([im.naturalWidth, im.naturalHeight]); };
        im.onerror = function () { end(null); };
        im.src = '../' + name + '?' + Date.now().toString(36) + Math.random().toString(36).slice(2);
      });
    }
    function needFolder(why) { const e = Error(why); e.needFolder = true; return e; }
    // The course folder to save in. Opened as a file, the course knows its own folder: only that one is used, each copy
    // remembers its own, and needFolder asks the learner to pick it. On the web site any course folder will do.
    // pick: open the folder window now. job.canceled: the learner pressed Cancel meanwhile.
    let homeProved = false; // a remembered folder is checked again once after the page was opened
    async function courseWork(pick, job) {
      const get = function (k) { return idb('readonly', function (st) { return st.get(k); }); }, slot = home ? home.key : 'course';
      let root = pick ? null : await get(slot), proved = !!root, wrote = '';
      if (home && !root && !pick) { // chosen before December 31, 2026, when one folder was remembered for every copy
        const old = await get('course');
        if (old && sameName(old.name, home.name)) root = old;
      }
      if (root && root.requestPermission && (await root.requestPermission({ mode: 'readwrite' })) !== 'granted') root = null;
      if (!root) {
        if (!win.showDirectoryPicker) throw Error('This browser cannot write to folders. Use Export progress file instead.');
        if (home && !pick) throw needFolder('');
        root = await win.showDirectoryPicker({ id: 'northstar-course', mode: 'readwrite' }); proved = homeProved = false;
      }
      if (!home) {
        let work;
        try { work = await myWorkDir(root); } catch (e) { // moved, renamed, or on a drive that is not connected
          if (!proved) throw e;
          throw Error('the folder "' + root.name + '" that this browser saved to before cannot be used now. If you moved or renamed it, open Progress & backup and press Save to another folder.');
        }
        await idb('readwrite', function (st) { return st.put(root, 'course'); });
        return { work: work, name: root.name };
      }
      if (!proved || !homeProved) {
        const picked = root.name, list = proved ? [root] : await courseCandidates(root, home), locks = win.navigator && win.navigator.locks;
        root = null;
        for (const d of list) {
          const check = function () { return isOwnFolder(d, pictureBeside); };
          // One window at a time: two checks would write over each other's picture.
          try { if (!root && (locks && locks.request ? await locks.request('northstar-folder-check', check) : await check())) root = d; } catch (e) { wrote = String((e && e.message) || e); }
        }
        if (job.canceled) throw Error('canceled');
        if (!root && !pick) throw needFolder(proved ? 'The folder that was picked before cannot be used now' + (wrote ? ': ' + wrote : '.') : '');
        if (!root && wrote) throw needFolder('The course could not write in "' + picked + '", so nothing was saved. The browser says: ' + wrote);
        if (!root) throw needFolder('You picked "' + picked + '". ' + (picked === 'My_Work' ? 'Pick the course folder itself, one step above My_Work.' : 'That is not the folder this copy of the course is in, so nothing was saved there.'));
        homeProved = true;
      }
      let work;
      try { work = await root.getDirectoryHandle('My_Work', { create: true }); } catch (e) { throw needFolder('The course could not open or make My_Work in its folder. The browser says: ' + String((e && e.message) || e)); }
      await idb('readwrite', function (st) { return st.put(root, slot); });
      return { work: work, name: root.name };
    }
    // The window that points to the course folder. It stays open until the right folder is picked or the learner cancels.
    let folderBox = null;
    function askFolder(why) {
      if (!folderBox) {
        folderBox = doc.createElement('dialog'); folderBox.className = 'folder-box'; folderBox.setAttribute('aria-labelledby', 'folder-title');
        folderBox.innerHTML = '<h2 id="folder-title">Pick your course folder once</h2><p class="folder-why" role="alert"></p>' +
          '<p>Save writes into the folder this copy of the course is in:</p><p class="folder-path"><code>' + esc(home.path) + '</code></p>' +
          '<ol><li>Press the button below. It copies this path and opens the folder window.</li><li>Paste the path into the <b>Folder</b> box (Ctrl+V) and press <b>Select Folder</b>.</li><li>If the browser asks, allow it to save changes.</li></ol>' +
          '<p class="small">The course checks the folder you pick and uses no other. If My_Work is missing, it is made.</p>' +
          '<p class="actions"><button type="button" class="btn primary" data-action="save-folder" data-pick>Copy the path and pick the folder</button><button type="button" class="btn" data-action="folder-cancel">Cancel</button></p>';
        doc.body.appendChild(folderBox);
        folderBox.addEventListener('cancel', function (e) { e.preventDefault(); cancelFolder(); }); // the Escape key
      }
      folderBox.querySelector('.folder-why').textContent = why || '';
      if (!folderBox.open) { if (folderBox.showModal) folderBox.showModal(); else folderBox.setAttribute('open', ''); }
      folderBox.querySelector('[data-pick]').focus({ preventScroll: true }); folderBox.scrollTop = 0; // the reason stays in view
    }
    function cancelFolder() { if (saving) saving.canceled = true; closeFolderBox(); say('Save canceled. Your progress is unchanged.'); }
    function closeFolderBox() { if (folderBox && folderBox.open) { if (folderBox.close) folderBox.close(); else folderBox.removeAttribute('open'); } }

    async function portfolioDir(pick) { // the portfolio folder (outside the course); remembered for Add files
      let d = pick ? null : await idb('readonly', function (st) { return st.get('portfolio'); });
      if (d && d.requestPermission && (await d.requestPermission({ mode: 'readwrite' })) !== 'granted') d = null;
      if (!d) {
        if (!win.showDirectoryPicker) throw Error('This browser cannot write to folders. Use a current Edge or Chrome.');
        d = await win.showDirectoryPicker({ id: 'northstar-portfolio', mode: 'readwrite', startIn: 'documents' });
      }
      if (await isCourseFolder(d)) throw Error('Pick a folder outside the course, for example the one GitHub Desktop made for your portfolio. A course update could overwrite anything inside the course folder.');
      await idb('readwrite', function (st) { return st.put(d, 'portfolio'); });
      return d;
    }

    // Phase A (December 18, 2026, expert review): the Display panel (theme, text size) and the phone menu.
    // The theme and text size are attributes on <html> (app.css [data-theme], [data-text]); they come from progress, so an
    // import or another window's save brings them along (render() applies them again).
    const dispBtn = doc.querySelector ? doc.querySelector('[data-display]') : null, dispPanel = doc.getElementById('display-panel');
    function applyDisplay() {
      const st = settingsOf(progress), root = doc.documentElement;
      if (root && root.setAttribute) { root.setAttribute('data-theme', st.theme); root.setAttribute('data-text', st.text); }
      if (dispPanel && !dispPanel.hidden) dispPanel.innerHTML = displayPanel(st);
    }
    function setPanel(open) {
      if (!dispBtn || !dispPanel) return;
      if (open) dispPanel.innerHTML = displayPanel(settingsOf(progress));
      dispPanel.hidden = !open;
      dispBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    if (dispBtn) dispBtn.addEventListener('click', function () {
      const open = dispPanel.hidden;
      setPanel(open);
      if (open) { const r = dispPanel.querySelector('input:checked'); if (r) r.focus(); }
    });
    if (dispPanel) dispPanel.addEventListener('change', function (e) {
      const t = e.target, key = t && t.getAttribute && t.getAttribute('data-display-set');
      if (!key || !t.checked) return;
      progress = setSetting(progress, key, t.value);
      store();
      applyDisplay();
    });
    // Phones (under 600 px, app.css): the page links fold behind one Menu button instead of a sideways strip that showed
    // three of nine links; the menu bar no longer stays pinned at the top while the page scrolls.
    const menuBtn = doc.querySelector ? doc.querySelector('[data-menu]') : null, mainNav = doc.querySelector ? doc.querySelector('.mainnav') : null;
    function setMenu(open) {
      if (!menuBtn || !mainNav) return;
      menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      mainNav.classList.toggle('menu-open', open);
    }
    if (menuBtn) menuBtn.addEventListener('click', function () {
      const open = menuBtn.getAttribute('aria-expanded') !== 'true';
      setMenu(open);
      if (open) { const cur = doc.querySelector('[data-nav][aria-current="page"]') || doc.querySelector('[data-nav]'); if (cur && cur.focus) cur.focus(); }
    });
    doc.addEventListener('click', function (e) {
      const t = e.target;
      if (openGroup() && t.closest && (t.closest('[data-nav]') || !t.closest('.navgroup'))) setGroup(null);
      if (menuBtn && menuBtn.getAttribute('aria-expanded') === 'true' && t.closest && (t.closest('[data-nav]') || !t.closest('.mainnav'))) setMenu(false);
      if (dispPanel && !dispPanel.hidden && t.closest && !t.closest('#display-panel') && !t.closest('[data-display]')) setPanel(false);
    });

    doc.addEventListener('click', function (e) {
      const fb = e.target.closest('.fold-btn');
      if (fb) { setFold(fb.closest('.foldable'), fb.getAttribute('aria-expanded') !== 'true', true); return; }
      const sum = e.target.closest('details[data-road] > summary');
      if (sum) ui.road[sum.parentNode.getAttribute('data-road')] = !sum.parentNode.open; // the browser flips it after this click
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
          const jl = act.closest('details.jumpto'); if (jl) jl.open = false;
          if (t && t.tagName === 'DETAILS') { // a part on the Roadmap
            t.open = true; ui.road[t.getAttribute('data-road')] = true;
            t.scrollIntoView({ block: 'start', behavior: reducedMotion() ? 'auto' : 'smooth' }); t.querySelector('summary').focus({ preventScroll: true }); return;
          }
          if (t) { t.scrollIntoView({ block: 'start', behavior: reducedMotion() ? 'auto' : 'smooth' }); t.setAttribute('tabindex', '-1'); t.focus({ preventScroll: true }); }
          return;
        }
        if (a === 'toggle-read') {
          const slug = act.getAttribute('data-slug');
          progress = setRead(progress, slug, !isRead(progress, slug), new Date().toISOString());
          if (store()) say(isRead(progress, slug) ? 'Marked read.' : 'Marked unread.');
          render(true); return;
        }
        if (a === 'track-set') {
          progress = setSetting(progress, 'track', act.getAttribute('data-track')); ui.road = {};
          const tr = trackOf(idx, progress);
          if (store()) say(tr ? 'You follow the ' + tr.title + ' track. Continue and the next buttons stay on it.' : 'Back to the whole course. Your progress is unchanged.');
          render(true); return;
        }
        if (a === 'track-m0') {
          const way = act.getAttribute('data-m0');
          progress = setSetting(progress, 'm0', way); ui.road = {};
          if (store()) say(way === 'out' ? 'Module 0 is left out of your track. Nothing you did in it is lost.' : 'Module 0 is back in your track.');
          render(true); return;
        }
        if (a === 'quiz-submit') { submitQuiz(act.getAttribute('data-quiz')); return; }
        if (a.indexOf('tbl-') === 0) { tableAction(a, act); return; }
        if (a === 'quiz-reset') {
          const qid = act.getAttribute('data-quiz');
          progress = reopenBlock(idx, progress, qid);
          store(); render(true);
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
        if (a === 'export') { download('Northstar-Progress-v4.json', exportFile(progress, idx.C)); say('Progress file downloaded.'); return; }
        if (a === 'import-pick') { const inp = content.querySelector('input[data-action="import"]'); if (inp) inp.click(); return; }
        if (a === 'kept-drop') {
          if (win.confirm && !win.confirm('Remove this kept text? It cannot be brought back.')) return;
          progress = dropKept(progress, act.getAttribute('data-target'));
          if (store()) say('Kept text removed.');
          render(true);
          const h2 = content.querySelector('#kept-texts > h2'); // never the next Remove button: a second key press would remove that one too
          if (h2) { h2.setAttribute('tabindex', '-1'); h2.focus(); } else focusPage();
          return;
        }
        if (a === 'old-download') {
          let dump;
          try { dump = oldProgressDump(win.localStorage, new Date().toISOString()); } catch (err) { say('This browser would not let the app read its old records.'); return; }
          if (!dump.count) { say('No old app records found in this browser.'); return; }
          download('Northstar-Old-Browser-Progress.json', JSON.stringify(dump.file, null, 2) + '\n'); say('Downloaded ' + plural(dump.count, 'old record') + '.'); return;
        }
        if (a === 'answer-drop') {
          if (win.confirm && !win.confirm('Remove this answer? It cannot be brought back.')) return;
          progress = dropAnswer(progress, act.getAttribute('data-slug'), act.getAttribute('data-target'));
          if (store()) say('Answer removed.');
          render(true);
          const h2 = content.querySelector('#lost-answers > h2');
          if (h2) { h2.setAttribute('tabindex', '-1'); h2.focus(); } else focusPage();
          return;
        }
        if (a === 'mission-start' || a === 'mission-handin' || a === 'mission-undo') {
          const n = act.getAttribute('data-module'), m = idx.byModule[n];
          if (!m) return;
          if (a === 'mission-start') {
            const seed = m.mission.seeded ? Math.floor(Math.random() * 1000000) : null;
            progress = startAttempt(progress, n, seed, new Date().toISOString());
            if (store()) say('Attempt started' + (seed === null ? '.' : ' with seed ' + seed + '.'));
          } else if (a === 'mission-undo') { progress = undoHandIn(progress, n); if (store()) say('No longer marked handed in.'); }
          else {
            const box = content.querySelector('[data-seed]'), typed = box ? box.value.trim() : '', seed = /^\d{1,10}$/.test(typed) ? Number(typed) : null;
            if (typed && !intIn(seed, 0, 2147483647)) { box.focus(); say('A seed is a whole number up to 2147483647. Nothing was marked.'); return; }
            const items = handinItems(idx.A.docs[m.mission.doc].text), boxes = handinOf(progress, n), tables = Object.keys(tablesOf(progress, 'mission:' + n)).length > 0;
            const open = items.filter(function (it, i) { return !boxes[i] && !(it.table && tables); }).length;
            if (open && win.confirm && !win.confirm(open + ' of ' + plural(items.length, 'hand-in box', 'hand-in boxes') + (open === 1 ? ' is' : ' are') + ' empty. That is fine when the work is in files. Mark this Mission handed in anyway?')) return;
            progress = handInLatest(progress, n, new Date().toISOString(), seed); if (store()) say('Marked handed in.');
          }
          const card = act.closest('section'), where = card && card.id === 'my-handin' ? '#my-handin ' : '.attempts ';
          render(true);
          if (a !== 'mission-start') { // the pressed button is gone: go on at the one that took its place
            const b2 = content.querySelector(where + '[data-action="' + (a === 'mission-undo' ? 'mission-handin' : 'mission-undo') + '"]') || content.querySelector(where + '[data-action^="mission-"]');
            if (b2) b2.focus({ preventScroll: true });
          }
          return;
        }
        if (a === 'folder-cancel') { cancelFolder(); return; }
        if (a === 'save-folder') {
          if (saving) { say('A save is still running.'); return; }
          if (home && act.hasAttribute('data-pick')) copyText(home.path, function () { /* the path can also be read in the window */ });
          act.disabled = true; say('Saving to the course folder...');
          if (folderBox) folderBox.querySelector('.folder-why').textContent = '';
          const job = saving = { start: progress, cleared: false };
          // A disabled button loses the focus. Give it back, unless the learner went on to something else.
          const release = function () { act.disabled = false; if (act.isConnected && (!doc.activeElement || doc.activeElement === doc.body)) act.focus({ preventScroll: true }); };
          let folder = '';
          courseWork(act.hasAttribute('data-pick'), job).then(function (x) { closeFolderBox(); folder = x.name; job.start = progress; job.cleared = false; return saveProgressToFolder(x.work, progress, idx, win.navigator && win.navigator.locks); })
            .then(function (r) {
              const raw = rawStored();
              if (raw !== seenRaw) readStored(raw); // another window stored something and its message has not arrived yet
              const not = function (list, those) { return list.filter(function (k) { return those.indexOf(k) < 0; }); };
              const end = afterSave(job.start, progress, r, job.cleared, idx);
              saving = null; release();
              adopt(end.progress);
              const stored = job.cleared && !end.later ? true : store();
              say((r.unchanged ? 'Course folder was already up to date' : 'Saved My_Work\\progress.json and checked it') +
                (r.problem ? ', but not every page in the hand-in folders: ' + r.problem + ' Save again.' : '; ' + r.folders + ' hand-in folders ready in "' + folder + '".') +
                (stored ? '' : ' This browser refused to keep the result: the folder has your work, this browser does not have all of it.') +
                (job.cleared ? ' You cleared the progress in this browser meanwhile, so it stays cleared here; the folder copy still has it.' : '') +
                (end.later ? ' What you changed while it was saving is not in the folder yet: save again.' : '') +
                mergeNews(idx, Object.assign({}, r, { differ: r.differ.concat(not(end.differ, r.differ)), full: r.full.concat(not(end.full, r.full)),
                  longer: not(r.longer, end.full), filled: not(r.filled, end.full), back: not(r.back, end.full) })) +
                (r.pages ? ' Your tables and notes: ' + WORK_PAGE + ' in ' + plural(r.pages, 'module folder') + '.' : '') +
                (r.handins ? ' Mission hand-ins written: ' + r.handins + '.' : ''));
            })
            .catch(function (err) {
              saving = null; release();
              if (job.canceled) return; // said when it was pressed
              if (err && err.needFolder) { say(''); askFolder(err.message); return; }
              if (folderBox && folderBox.open) { say(''); askFolder(err && err.name === 'AbortError' ? 'No folder was picked. Your progress is unchanged.' : 'Not saved: ' + (err && err.message)); return; }
              say(err && err.name === 'AbortError' ? 'Save canceled. Your progress is unchanged.' : 'Not saved: ' + (err && err.message)); });
          return;
        }
        if (a === 'wu-ready') {
          const n = act.getAttribute('data-module');
          if (!wuSubject(idx, n)) return;
          const on = act.getAttribute('data-ready') === '1';
          progress = setWriteupReady(progress, n, on ? new Date().toISOString().slice(0, 10) : null);
          if (store()) say(on ? 'Marked ready. Check and export it from the Portfolio page.' : 'Marked as a draft again.');
          render(true); return;
        }
        if (a === 'wu-default') {
          const n = act.getAttribute('data-module');
          if (!wuSubject(idx, n)) return;
          progress = resetWriteupField(progress, n, act.getAttribute('data-key'));
          if (store()) say('Back to the course text.');
          render(true); return;
        }
        if (a === 'wu-fix') {
          const x = exportFindings(idx, progress)[Number(act.getAttribute('data-i'))];
          if (!x || x.fix === null) return;
          if (x.key.indexOf('portfolio:') === 0) { const k = x.key.slice(10); progress = setPortfolio(progress, k, String((progress.portfolio || {})[k] || '').split(x.match).join(x.fix)); }
          else progress = fixWriteupFinding(idx, progress, wuSubject(idx, x.module), x.key, x.match, x.fix);
          if (store()) say('Replaced in the write-up.');
          render(true); return;
        }
        if (a === 'portfolio-export') {
          act.disabled = true; say('Pick your portfolio folder...');
          portfolioDir(true).then(function (dir) { say('Checking and exporting...'); return exportPortfolio(dir, idx, progress); })
            .then(function (r) {
              ui.exportResult = r; render(true);
              const sec = doc.getElementById('export-result');
              if (sec) { sec.setAttribute('tabindex', '-1'); sec.scrollIntoView({ block: 'start' }); sec.focus({ preventScroll: true }); }
              say(r.blocked ? 'Not exported: a file in the folder holds a secret. See the list.' : 'Exported: ' + plural(r.written.length, 'file') + ' written.');
            })
            .catch(function (err) { act.disabled = false; say(err && err.name === 'AbortError' ? 'Export canceled.' : 'Not exported: ' + (err && err.message)); });
          return;
        }
        if (a === 'wu-addfiles') {
          const n = act.getAttribute('data-module'), m = wuSubject(idx, n);
          if (!m) return;
          if (!win.showOpenFilePicker) { say('This browser cannot copy files. Copy them into ' + writeupFolder(m) + '\\files in your portfolio folder yourself, then list them here.'); return; }
          let picked = null;
          win.showOpenFilePicker({ multiple: true, id: 'northstar-evidence' })
            .then(function (hs) { picked = hs; say('Pick your portfolio folder (once; the app remembers it)...'); return portfolioDir(false); })
            .then(async function (dir) {
              const sub = await dir.getDirectoryHandle(writeupFolder(m), { create: true }), added = [], kept = [];
              for (const fh of picked) {
                const f = await fh.getFile(), into = IMAGE_EXT.test(f.name) ? 'screenshots' : 'files';
                if (f.size > 25000000) { kept.push(f.name + ' (over 25 MB)'); continue; }
                const d = await sub.getDirectoryHandle(into, { create: true });
                let exists = true;
                try { await d.getFileHandle(f.name); } catch (e) { exists = false; }
                if (exists) { kept.push(f.name + ' (already there)'); continue; }
                const out = await d.getFileHandle(f.name, { create: true }), w = await out.createWritable();
                await w.write(f); await w.close();
                added.push(into + '/' + f.name);
              }
              if (added.length) {
                const cur = writeupValue(idx, progress, m, 'files').replace(/\s+$/, '');
                const next = setWriteupField(progress, n, 'files', (cur ? cur + '\n' : '') + added.map(function (p) { return p + ' | '; }).join('\n'));
                if (next) { progress = next; store(); }
              }
              render(true);
              say((added.length ? 'Copied ' + plural(added.length, 'file') + ' into ' + writeupFolder(m) + ': say what each shows after its | in Evidence files.' : 'Nothing copied.') +
                (kept.length ? ' Not copied: ' + kept.join(', ') + '.' : ''));
            })
            .catch(function (err) { say(err && err.name === 'AbortError' ? 'Canceled.' : 'Not copied: ' + (err && err.message)); });
          return;
        }
        if (a === 'reset') {
          if (win.confirm('Clear lessons read, answers, notes and Mission attempts in this browser? Export a backup first if you want to keep them. The course-folder copy is not touched, and the next Save to course folder brings its progress back.')) {
            // The stored record is removed, not replaced by an empty one, so another window can tell Clear from deleted texts.
            try { win.localStorage.removeItem(PROGRESS_KEY); seenRaw = null; readParts(null); } catch (err) { say('This browser refused to clear the progress.'); return; }
            progress = emptyProgress();
            if (saving) saving.cleared = true;
            say('Progress cleared.'); render(true);
          }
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
      if (a === 'pace') {
        const n = Math.round(Number(e.target.value));
        if (!(n >= 1 && n <= PACE_MAX)) { e.target.value = paceOf(progress); say('Type a number of hours from 1 to ' + PACE_MAX + '.'); return; }
        progress = setSetting(progress, 'pace', n);
        if (store()) say('Worked out for ' + plural(n, 'hour') + ' a week.');
        // only the worked-out part changes, so the field keeps the keyboard and a click that left it still lands
        const at = content.querySelector('[data-pace-out]');
        if (at && at.getAttribute('data-pace-out') === 'left') at.innerHTML = paceLeft(idx, progress);
        else if (at) {   // only the last column changes: the links in the table stay in place
          const fresh = doc.createElement('div');
          fresh.innerHTML = paceTable(idx, progress);
          const rows = fresh.querySelectorAll('tr');
          at.querySelectorAll('tr').forEach(function (r, i) { r.lastElementChild.textContent = rows[i].lastElementChild.textContent; });
        }
        return;
      }
      if (a === 'fc-deck') { ui.fc = { deck: e.target.value, i: 0, flipped: false, order: null }; render(true); }
      if (a === 'import') {
        const f = e.target.files && e.target.files[0];
        const back = function () { const b = content.querySelector('[data-action="import-pick"]'); if (b) b.focus({ preventScroll: true }); };
        if (!f) return;
        if (f.size > MAX_PROGRESS_BYTES) { say('That file is too large to be a progress backup.'); back(); return; }
        const reader = new win.FileReader();
        reader.onerror = function () { say('Not imported: that file could not be read. Nothing was changed.'); back(); };
        reader.onload = function () {
          const r = importProgress(reader.result, idx);
          if (r.error) { say(r.error); back(); return; }
          const before = progress, m = mergeCopies(progress, r.progress, null, false, idx), size = utf8Length(exportProgress(m.progress));
          if (size > MAX_PROGRESS_BYTES) { say('Not imported: your progress and the file together are ' + size + ' bytes, over the limit of ' + MAX_PROGRESS_BYTES + '. Nothing was changed.'); back(); return; }
          progress = m.progress;
          if (!store()) { progress = before; say('Not imported: this browser refused to store it. Nothing was changed.'); back(); return; }
          say('Imported and merged: ' + plural(Object.keys(r.progress.lessons).length, 'lesson') + ' and ' + plural(Object.keys(r.progress.modules).length, 'module') + ' with saved progress in the file.' + mergeNews(idx, m));
          render(true); back();
        };
        reader.readAsText(f);
        e.target.value = ''; // the same file can be chosen again
      }
    });
    doc.addEventListener('cancel', function (e) { // the file dialog was closed without a choice
      const b = e.target.getAttribute && e.target.getAttribute('data-action') === 'import' && content.querySelector('[data-action="import-pick"]');
      if (b) b.focus({ preventScroll: true });
    }, true);
    doc.addEventListener('input', function (e) {
      if (e.target.closest && e.target.closest('[data-cell]')) { const t = tblFrom(e.target); if (t && saveTbl(t) && t.scope.indexOf('mission:') === 0) showState(t.scope.slice(8)); return; }
      const hi = e.target.getAttribute && e.target.getAttribute('data-handin');
      if (hi) {
        const bar = hi.lastIndexOf('|'), next = setHandin(progress, hi.slice(0, bar), hi.slice(bar + 1), e.target.value);
        if (!next) { say('This hand-in is full (' + MAX_HANDIN_TEXT + ' characters). Shorten a box; long outputs can stay in your lab folder.'); return; }
        progress = next; store(); showState(hi.slice(0, bar)); return;
      }
      const wu = e.target.getAttribute && e.target.getAttribute('data-writeup');
      if (wu) {
        const bar = wu.lastIndexOf('|'), n = wu.slice(0, bar), m = wuSubject(idx, n);
        if (!m) return;
        const next = setWriteupField(progress, n, wu.slice(bar + 1), e.target.value);
        if (!next) { say('This write-up is full (' + MAX_WRITEUP_TEXT + ' characters). Shorten a part; long outputs can go in files.'); return; }
        progress = next; store();
        const pv = content.querySelector('#wu-preview');
        if (pv) pv.innerHTML = mdPreview(writeupMarkdown(idx, progress, m));
        return;
      }
      const pfk = e.target.getAttribute && e.target.getAttribute('data-pf');
      if (pfk) { progress = setPortfolio(progress, pfk, e.target.value); store(); return; }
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
      if (form.hasAttribute('data-quiz')) { e.preventDefault(); submitQuiz(form.getAttribute('data-quiz'), true); return; }
      if (!form.hasAttribute('data-search')) return;
      e.preventDefault();
      const q = form.querySelector('input[type=search]').value.trim();
      if (q) go('search/' + encodeURIComponent(q));
    });
    doc.addEventListener('mouseover', function (e) { const mk = e.target.closest && e.target.closest('mark.kt'); if (mk && !pinned) showPop(mk, false); });
    doc.addEventListener('mouseout', function (e) { const mk = e.target.closest && e.target.closest('mark.kt'); if (mk && !pinned && pop) pop.hidden = true; });
    doc.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        hidePop();
        const g = openGroup();
        if (g) { setGroup(null); g.focus(); }
        if (menuBtn && menuBtn.getAttribute('aria-expanded') === 'true') { setMenu(false); menuBtn.focus(); }
        if (dispPanel && !dispPanel.hidden) { setPanel(false); dispBtn.focus(); }
        return;
      }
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
      // What is stored now counts, not the message: when this window stored something newer meanwhile, the message is old.
      const raw = rawStored();
      if (raw === seenRaw) return;
      if (saving && e.newValue === null) saving.cleared = true; // cleared there, and something new was typed there since
      if (readStored(raw)) say('Progress updated from another window of the course.');
    });
    render();
  }

  const api = {
    PROGRESS_KEY: PROGRESS_KEY, NAV: NAV, esc: esc, buildIndex: buildIndex, parseRoute: parseRoute, routeOfDoc: routeOfDoc,
    emptyProgress: emptyProgress, cleanProgress: cleanProgress, mergeProgress: mergeProgress, mergeCopies: mergeCopies, mergeNews: mergeNews, afterSave: afterSave, dropKept: dropKept, setRead: setRead, isRead: isRead,
    THEMES: THEMES, TEXT_SIZES: TEXT_SIZES, cleanSettings: cleanSettings, settingsOf: settingsOf, setSetting: setSetting, displayPanel: displayPanel,
    MAX_PROGRESS_BYTES: MAX_PROGRESS_BYTES, MAX_NOTE: MAX_NOTE, MAX_ATTEMPTS: MAX_ATTEMPTS, setNotes: setNotes, notesOf: notesOf,
    startAttempt: startAttempt, handInLatest: handInLatest, attemptsOf: attemptsOf, missionStatus: missionStatus, handInFolder: handInFolder,
    exportProgress: exportProgress, exportFile: exportFile, importProgress: importProgress, oldProgressDump: oldProgressDump, safeWrite: safeWrite,
    saveProgressToFolder: saveProgressToFolder, myWorkDir: myWorkDir, ownFolder: ownFolder, courseCandidates: courseCandidates, isOwnFolder: isOwnFolder,
    cleanTables: cleanTables, tablesOf: tablesOf, setTable: setTable, fillTables: fillTables, tableHeader: tableHeader,
    isFillIn: isFillIn, tableHtml: tableHtml, moduleWork: moduleWork, moduleWorkPage: moduleWorkPage,
    cleanHandin: cleanHandin, handinOf: handinOf, setHandin: setHandin, handinItems: handinItems, handinFile: handinFile,
    handinMarkdown: handinMarkdown, handinCard: handinCard, MAX_HANDIN_TEXT: MAX_HANDIN_TEXT,
    MAX_TABLE_TEXT: MAX_TABLE_TEXT, MAX_TABLE_ROWS: MAX_TABLE_ROWS, MAX_TABLE_COLS: MAX_TABLE_COLS, WORK_PAGE: WORK_PAGE,
    moduleStats: moduleStats, nextLesson: nextLesson, trackOf: trackOf, calendar: calendar, moduleState: moduleState, moduleBeside: moduleBeside, defaultDeck: defaultDeck, PART_GOALS: PART_GOALS, NAV_GROUPS: NAV_GROUPS, splitSections: splitSections, dropBuildNav: dropBuildNav,
    highlightTerms: highlightTerms, termNeedles: termNeedles, searchCourse: searchCourse, deckFor: deckFor,
    normalize: normalize, optionOrder: optionOrder, gradeItem: gradeItem, scoreBlock: scoreBlock, lessonBlocks: lessonBlocks, moduleBlock: moduleBlock, checkpointBlock: checkpointBlock, setCheckpointScore: setCheckpointScore, checkpointScore: checkpointScore, partLabel: partLabel, partKey: partKey,
    questionsOf: questionsOf, blockState: blockState, setDraft: setDraft, reopenBlock: reopenBlock, unanswered: unanswered, lostAnswers: lostAnswers, dropAnswer: dropAnswer, isGraded: isGraded, MAX_ANSWER: MAX_ANSWER, MAX_SHORT: MAX_SHORT,
    PARTS_KEY: PARTS_KEY, recordText: recordText, partsText: partsText, readRecord: readRecord, undoHandIn: undoHandIn, scoreLine: scoreLine, scoreShort: scoreShort, dayOf: dayOf,
    submitBlock: submitBlock, setQuizScore: setQuizScore, setTestScore: setTestScore, quizBlock: quizBlock, sectionCards: sectionCards,
    cleanWriteup: cleanWriteup, cleanPortfolio: cleanPortfolio, setPortfolio: setPortfolio, writeupOf: writeupOf,
    setWriteupField: setWriteupField, resetWriteupField: resetWriteupField, setWriteupReady: setWriteupReady, missionTasks: missionTasks,
    writeupFields: writeupFields, writeupKeys: writeupKeys, capstoneOf: capstoneOf, wuSubject: wuSubject, writeupDefault: writeupDefault, writeupValue: writeupValue, writeupFolder: writeupFolder,
    writeupMarkdown: writeupMarkdown, notesMarkdown: notesMarkdown, portfolioMarkdown: portfolioMarkdown, readyWriteups: readyWriteups,
    scrubText: scrubText, scrubWriteup: scrubWriteup, scrubPortfolio: scrubPortfolio, fixWriteupFinding: fixWriteupFinding, exportFindings: exportFindings, exportPortfolio: exportPortfolio,
    isCourseFolder: isCourseFolder, mdPreview: mdPreview, publishCard: publishCard, evidenceItems: evidenceItems, MAX_WRITEUP_TEXT: MAX_WRITEUP_TEXT, PUBLISH_GUIDE: PUBLISH_GUIDE,
    validPcReport: validPcReport, toolReadiness: toolReadiness, extLink: extLink, views: views, renderRoute: renderRoute, titleFor: titleFor, boot: boot, dataSources: dataSources
  };
  global.NorthstarApp = api;
  if (typeof document !== 'undefined' && typeof window !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { boot(document, window); });
    else boot(document, window);
  }
})(typeof window !== 'undefined' ? window : this);
