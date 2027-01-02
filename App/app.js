/* Northstar Mission Academy: app shell (Phase 3).
   Reads ACADEMY (academy-data.js: docs), COURSE_V3 (course-v3.js: parts > modules > lessons, glossary, lab tools)
   and, when the launcher wrote it, NORTHSTAR_PC_CHECK (Local/pc-readiness.js).
   Everything above boot() is pure: it takes data and returns HTML strings, so test_app.py can run it in node.
   boot() is the only part that touches the page. */
(function (global) {
  'use strict';

  const PROGRESS_KEY = 'northstar-progress-v4';
  const MAX_PROGRESS_BYTES = 10000000; // export / import / course-folder file cap (raised to 8000000 for tables and hand-ins, and on December 31, 2026 for answers)
  // Modules set aside have a key of their own in the browser. Inside the record the copies between Release 13 and January 1, 2027
  // would drop them, and with them the common state (cleanProgress keeps it only when nothing was dropped), so an emptied text
  // would come back at their next folder save. Exports and the folder file hold them in the record. Not named northstar-...: older copies offer such keys under "Download old progress".
  const ASIDE_KEY = 'nma-progress-v4-aside';
  const PARTS_KEY = 'northstar-progress-v4-parts'; // copy of the parts that Release 13 and older do not know, see readRecord
  // Everything else that Release 13 and the copies up to January 1, 2027 do not know stands under a third key, see lateText.
  const LATE_KEY = 'nma-progress-v4-late';
  // A record this copy cannot read is copied to this name plus the time before anything is written (MF-51). It starts with
  // northstar-, so "Download old progress" of every copy offers it too.
  const UNREAD_KEY = 'northstar-progress-unreadable-', UNREAD_CLOSED = 'nma-unread-closed'; // closed: the names of those whose message the learner closed
  const BACKUP_KEY = 'nma-backup';   // when this browser last exported or saved to the folder (MF-52); no export carries it
  const CLEARED_KEY = 'nma-cleared'; // when Clear was pressed; gone after the next save to the course folder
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
  // The menu (December 23, 2026): page links in four groups; Start_Here.html holds the same groups in the same order.
  // January 1, 2027: Exam maps lists all three maps (MF-73), and Stuck? opens the page on where to get help (MF-246).
  const STUCK_DOC = 'Reference_Library/10_When_you_are_stuck.html';
  const NAV_GROUPS = [
    ['Learn', [['home', 'Roadmap'], ['tracks', 'Role tracks'], ['exams', 'Exam maps']]],
    ['Practice', [['cases', 'Cases'], ['flashcards', 'Flashcards'], ['lab', 'PC & lab setup']]],
    ['My work', [['portfolio', 'Portfolio'], ['progress', 'Progress & backup']]],
    ['Reference', [['library', 'Library'], ['glossary', 'Glossary'], ['stuck', 'Stuck?']]]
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
        const tr = { id: t.id, title: t.title, minutes: ls.reduce(function (a, l) { return a + (l.minutes || 0); }, 0), lessons: ls, set: {}, modules: {}, kept: {}, last: {}, order: [], cases: [], caseAfter: {}, light: null };
        ls.forEach(function (l, i) { tr.set[l.slug] = true; tr.modules[l.module.number] = true; tr.last[l.module.number] = i; });
        t.missions.forEach(function (x) { if (x.keep && tr.modules[x.module]) tr.kept[x.module] = true; });
        (C.cases || []).forEach(function (c) { const at = (c.tracks || {})[t.id]; if (at && tr.set[at]) { tr.cases.push(c); tr.caseAfter[at] = c; } });
        tr.cases.sort(function (a, b) { return ls.indexOf(bySlug[a.tracks[t.id]]) - ls.indexOf(bySlug[b.tracks[t.id]]); });
        tr.order = modules.filter(function (m) { return tr.modules[m.number]; }).sort(function (a, b) { return tr.last[a.number] - tr.last[b.number]; });
        return tr;
      };
      tracks[t.id] = make(all);
      if (tracks[t.id].modules['0']) tracks[t.id].light = make(all.filter(function (l) { return l.module.number !== '0'; }));
    }
    // Unguided cases (January 2027, audit R-23): each stands in a module, after its Mission, and in some tracks after one lesson.
    const byCase = {}, caseList = modules.reduce(function (a, m) { return a.concat((C.cases || []).filter(function (c) { return c.module === m.number; })); }, []);
    caseList.forEach(function (c) { byCase[c.id] = c; });
    return { C: C, A: A, byCase: byCase, cases: caseList, tracks: tracks, modules: modules, lessons: lessons, byModule: byModule, bySlug: bySlug, docRoutes: docRoutes, terms: terms,
      byCheckpoint: byCheckpoint, checkpointAfter: checkpointAfter, capstones: capstones, byWriteup: byWriteup };
  }

  function resolveDoc(A, key) {
    if (own(A.docs, key)) return key;
    const alias = own(A.documentAliases || {}, key) && A.documentAliases[key];
    return alias && own(A.docs, alias) ? alias : null;
  }

  function parseRoute(idx, hash) {
    const h = String(hash || '').replace(/^#/, '');
    const parts = h.split('/');
    const kind = parts[0] || 'home';
    let rest = parts.slice(1).join('/');
    try { rest = decodeURIComponent(rest); } catch (e) { /* a broken % sign: as written */ }
    const module = own(idx.byModule, rest) ? idx.byModule[rest] : null;
    if (kind === 'home') return { view: 'home' };
    if (kind === 'module' && module) return { view: 'module', arg: rest };
    // module/7/test opens that page at its test (MF-74). sectionRoute(): a lesson, Mission or document opened at a heading.
    // at: what the page opens and scrolls to (boot: showAt). When it is not there, the page opens at its top.
    if (kind === 'module' && /\/test$/.test(rest) && own(idx.byModule, rest.slice(0, -5))) return { view: 'module', arg: rest.slice(0, -5), at: { id: 'module-test' } };
    const cut = ['lesson', 'mission', 'doc'].indexOf(kind) >= 0 ? rest.indexOf('/~') : -1;
    if (cut > 0) {
      const r = parseRoute(idx, kind + '/' + encodeURIComponent(rest.slice(0, cut)));
      return r.view === 'notfound' ? r : Object.assign({}, r, { at: { heading: rest.slice(cut + 2) } });
    }
    if (kind === 'mission' && module && module.mission.doc) return { view: 'mission', arg: rest };
    if (kind === 'lesson' && own(idx.bySlug, rest) && idx.bySlug[rest].doc) return { view: 'lesson', arg: rest };
    if (kind === 'checkpoint' && own(idx.byCheckpoint || {}, rest)) return { view: 'checkpoint', arg: rest };
    if (kind === 'case' && own(idx.byCase || {}, rest)) return { view: 'case', arg: rest };
    if (kind === 'writeup' && own(idx.byWriteup || {}, rest)) return { view: 'writeup', arg: rest };   // a Mission's number, or c<N> for capstone N
    if (kind === 'doc') {
      const key = resolveDoc(idx.A, rest);
      if (!key) return { view: 'notfound', arg: h };
      const r = idx.docRoutes[key];
      return r ? parseRoute(idx, r) : { view: 'doc', arg: key };
    }
    if (kind === 'search') return { view: 'search', arg: rest };
    if (['cases', 'portfolio', 'library', 'glossary', 'flashcards', 'progress', 'lab', 'secplus', 'exams'].indexOf(kind) >= 0) return { view: kind, arg: rest };
    if (kind === 'stuck') return parseRoute(idx, docRoute(STUCK_DOC));
    if (kind === 'exam' && own(idx.C.exammaps || {}, rest)) return { view: 'exam', arg: rest };   // Phase G
    if (kind === 'tracks' && (!rest || (idx.C.tracks || []).some(function (t) { return t.id === rest; }))) return { view: 'tracks', arg: rest };
    return { view: 'notfound', arg: h };
  }
  function sectionRoute(route, heading) { return route + '/~' + encodeURIComponent(heading); }
  // A Markdown link page.md#heading names the heading as GitHub does: small letters, no punctuation, a hyphen for each space.
  function headingSlug(text) { return String(text).trim().toLowerCase().replace(/[^\p{L}\p{N}\p{M}_ -]/gu, '').replace(/ /g, '-'); }
  // The route of such a link: the heading goes along as "#heading". Only pages with headings of their own take one.
  function fragmentRoute(route, frag) { return frag && /^(lesson|mission|doc)\//.test(route || '') ? sectionRoute(route, '#' + frag) : route; }
  function navKey(r) { // the menu entry that stands for a page; null when the menu has none
    const k = r.view === 'doc' && r.arg === STUCK_DOC ? 'stuck'
      : { module: 'home', lesson: 'home', mission: 'home', checkpoint: 'home', 'case': 'cases', secplus: 'exams', exam: 'exams' }[r.view] || r.view;
    return NAV.some(function (x) { return x[0] === k; }) ? k : null;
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
    const as = cleanAside(v.aside); if (as) out.aside = as;
    if (intIn(v.since, 0, 100)) out.since = v.since;         // the best module test since it holds only the needed lessons
    if (out.since !== undefined && typeof v.rev === 'string' && DATE_RE.test(v.rev)) out.rev = v.rev;   // the day of the questions that since belongs to (R-24)
    const ex = cleanScore(v.extra); if (ex) out.extra = ex;   // the questions of the module test on optional lessons (MF-144)
    const wk = cleanWork(v.work); if (wk) out.work = wk;
    return Object.keys(out).length ? out : null;
  }
  // What belongs to one Mission attempt (MF-1503, MF-101): work = { <attempt>: { handin, tables, check } }. <attempt> is the
  // attempt's start time and seed, or draft while none was started. handin and tables are the boxes and tables of an earlier
  // attempt: those of the latest one stay in module.handin and module.tables. check: what the learner typed about the checker.
  const WORK_RE = /^(draft|\d{4}-\d{2}-\d{2}T[0-9:.]+Z_(null|\d+))$/;
  const MAX_CHECK = 300;
  function attemptKey(x) { return x ? x.started + '_' + x.seed : 'draft'; }
  function cleanWork(v) {
    if (!isObj(v)) return null;
    const out = {};
    Object.keys(v).sort().forEach(function (k) {
      if (!WORK_RE.test(k) || !isObj(v[k])) return;
      const w = {}, h = cleanHandin(v[k].handin), tb = cleanTables(v[k].tables), c = v[k].check;
      if (h) w.handin = h;
      if (tb) w.tables = tb;
      if (typeof c === 'string' && c.trim() && c.length <= MAX_CHECK) w.check = c;
      if (Object.keys(w).length) out[k] = w;
    });
    return Object.keys(out).length ? out : null;
  }
  // "I already know this module" (January 1, 2027, MF-67): aside = { on: when it was set aside, off: when that was undone }.
  // The undo is stored too, and the later mark counts, so an older copy or backup does not set the module aside again.
  // It is never a read mark: no lesson is read by it and the module is never complete by it.
  function cleanAside(v) {
    if (!isObj(v) || !isIso(v.on)) return null;
    return isIso(v.off) ? { on: v.on, off: v.off } : { on: v.on };
  }
  function asideMark(x) { return x.off && x.off > x.on ? x.off : x.on; }
  function mergeAside(a, b) {
    if (!a || !b) return a || b || null;
    const x = asideMark(a), y = asideMark(b);
    return Object.assign({}, x === y ? (canon(a) >= canon(b) ? a : b) : x > y ? a : b);
  }
  function isAside(progress, n) { const a = ((progress.modules || {})[n] || {}).aside; return !!a && !(a.off && a.off >= a.on); }
  function setAside(progress, n, on, nowIso) {
    if (isAside(progress, n) === !!on) return progress;
    const now = nowIso || new Date().toISOString(), cur = Object.assign({}, (progress.modules || {})[n] || {}), was = cur.aside, last = was ? asideMark(was) : '';
    const mark = last && last >= now ? new Date(Date.parse(last) + 1).toISOString() : now; // later than the marks before it, also when the clock was set back
    cur.aside = on ? { on: mark } : { on: was.on, off: mark };
    let out = copyProgress(progress);
    out.modules[n] = cur;
    // A module brought back must not stay out of the followed track through the other switch (settings.m0).
    if (!on && n === '0' && (out.settings || {}).m0 === 'out') out = setSetting(out, 'm0', 'in');
    return out;
  }
  // The switch on a track page. Putting Module 0 back also takes it out of "set aside": otherwise Continue would still pass it over.
  function setM0(progress, way, nowIso) {
    const out = setSetting(progress, 'm0', way);
    return way === 'in' ? setAside(out, '0', false, nowIso) : out;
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
    return p.length === 1 ? own(idx.bySlug, sc) : p.length === 2 && own(p[0] === 'module' ? idx.byModule : p[0] === 'checkpoint' ? idx.byCheckpoint || {} : p[0] === 'case' ? idx.byCase || {} : {}, p[1]);
  }
  // Flashcard results (MF-94): progress.cards = { <lesson slug>: { <hash of the term>:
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
  // Other versions give an empty record (boot keeps such a text, see notReadable). Unknown slugs or module numbers, wrong types
  // and out-of-range values are left out of every view and kept under more, see leftOut (MF-38).
  function cleanProgress(raw, idx) {
    if (isObj(raw) && isObj(raw.more)) { raw = fill(raw, raw.more); delete raw.more; } // a record in memory, written out as it is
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
    const more = leftOut(raw, out), bs = cleanBase(raw.base);
    if (bs && (more ? bs.m === hashOf(more) : readWhole(raw, out))) out.base = bs;
    if (more) out.more = more;
    return out;
  }
  // ---- Parts of a record that this copy does not know (MF-38). progress.more holds what cleanProgress left out, in the shape
  // of the record itself: lessons, fields and sections of a newer copy, and values that are damaged or over a limit here. No
  // view reads it. Every text that leaves the app (store, export, folder file) has it back in its place (natural).
  const ABOUT = ['version', 'base', 'saves', 'parts', 'by', 'm', 'course', 'places']; // about the record, not in it
  const ATTEMPTS_AT = /^modules\|[^|]*\|mission\|attempts$/;   // the one list: here as { <attempt>: what was left out of it }
  function keysOf(o) { return Object.keys(o).filter(function (k) { return k !== '__proto__'; }); }
  function byAttempt(list) { const o = {}; (Array.isArray(list) ? list : []).forEach(function (x) { if (isObj(x) && typeof x.started === 'string') o[attemptKey(x)] = x; }); return o; }
  function leftOut(raw, clean) { const r = Object.assign({}, raw); ABOUT.forEach(function (k) { delete r[k]; }); return restOf(r, clean, '') || null; }
  function restOf(r, c, path) {
    if (ATTEMPTS_AT.test(path)) { r = Array.isArray(r) ? byAttempt(r) : r; c = byAttempt(c); }
    else if (c === undefined && /^modules\|[^|]*(\|mission)?$/.test(path) && isObj(r) && isObj(path.indexOf('|mission') < 0 ? r.mission : r)) c = {};
    if (c === undefined) return r;
    if (!isObj(r) || !isObj(c)) return canon(r) === canon(c) ? undefined : r;
    const out = {};
    keysOf(r).forEach(function (k) {
      if (path === 'kept' && isObj(r[k]) && own(c, hashOf([r[k].place, r[k].text]))) return; // there under its right key
      const x = restOf(r[k], own(c, k) ? c[k] : undefined, path ? path + '|' + k : k);
      if (x !== undefined) out[k] = x;
    });
    return Object.keys(out).length ? out : undefined;
  }
  // p with everything of m that p has no value for. p is never changed in place.
  function fill(p, m, path) {
    const at = path || '', out = Object.assign({}, p);
    keysOf(m).forEach(function (k) {
      const here = at ? at + '|' + k : k, x = own(p, k) ? p[k] : undefined;
      if (ATTEMPTS_AT.test(here) && isObj(m[k])) {
        const have = byAttempt(x), list = (Array.isArray(x) ? x : []).map(function (a) { const y = isObj(a) ? m[k][attemptKey(a)] : null; return isObj(y) ? Object.assign({}, y, a) : a; });
        keysOf(m[k]).forEach(function (n) { if (!own(have, n) && isObj(m[k][n]) && typeof m[k][n].started === 'string') list.push(m[k][n]); });
        if (list.length) out[k] = list;
      } else if (x === undefined) out[k] = isObj(m[k]) && /^modules(\||$)/.test(here) ? fill({}, m[k], here) : m[k];
      else if (isObj(x) && isObj(m[k])) out[k] = fill(x, m[k], here);
    });
    return out;
  }
  // The record as it goes into a text: what this copy does not know is back in its place, and the common state is not in it.
  function natural(p) {
    const out = Object.assign({}, p);
    delete out.base; delete out.more;
    return p.more ? fill(out, p.more) : out;
  }
  // The place (see fieldsOf) of a path in the record: lessons|x|notes is lesson|x|notes, and writeup|f|title is writeup|title.
  function pathPlace(path) { return path.replace(/^(lesson|module|capstone|answer)s\|/, '$1|').replace('|writeup|f|', '|writeup|'); }
  // A value that gives way to another one in its place: its text goes to kept, so nothing the learner wrote is dropped.
  function keepAway(p, path, v, all) {
    const place = pathPlace(path), yes = all || isTextPlace(place) || isAnswerPlace(place);
    const s = typeof v === 'string' ? (yes && !isIso(v) && !DATE_RE.test(v) ? v : '') : !isObj(v) && !Array.isArray(v) ? '' : typeof v.t === 'string' ? v.t
      : Array.isArray(v.h) && Array.isArray(v.r) && v.r.every(Array.isArray) ? tableText(v.h, v.r) : yes ? JSON.stringify(v, null, 1) : '';
    if (!s.trim()) return;
    const at = place.slice(0, 200);
    p.kept = Object.assign({}, p.kept);
    p.kept[hashOf([at, s])] = { place: at, text: s, date: new Date().toISOString().slice(0, 10) };
  }
  // After a change or a merge: what stands under more at a place that has a value of its own by now leaves more.
  function settle(p) {
    if (!p.more) return p;
    const out = copyProgress(p);
    const walk = function (m, have, path) {
      const o = {};
      keysOf(m).forEach(function (k) {
        const here = path ? path + '|' + k : k, x = own(have, k) ? have[k] : undefined;
        if (x === undefined || ATTEMPTS_AT.test(here)) { o[k] = m[k]; return; }
        if (isObj(x) && isObj(m[k]) && !/\|tables\|[^|]*$/.test(here) && !/^answers\|[^|]*\|/.test(here)) { const y = walk(m[k], x, here); if (y) o[k] = y; return; }
        if (canon(x) !== canon(m[k])) keepAway(out, here, m[k], false);
      });
      return Object.keys(o).length ? o : null;
    };
    out.more = walk(p.more, p, '');
    if (!out.more) delete out.more;
    return topOrder(out);
  }
  // The unknown parts of two copies. Of two different values this browser's stays; a text of the other one goes to kept.
  function joinMore(out, a, b) {
    if (!a || !b) return a || b;
    const walk = function (x, y, path) {
      const o = Object.assign({}, x);
      keysOf(y).forEach(function (k) {
        const here = path ? path + '|' + k : k;
        if (!own(x, k)) o[k] = y[k];
        else if (isObj(x[k]) && isObj(y[k])) o[k] = walk(x[k], y[k], here);
        else if (canon(x[k]) !== canon(y[k])) keepAway(out, here, y[k], true);
      });
      return o;
    };
    return walk(a, b, '');
  }
  // What a learner can be told about them, one line for each lesson, module or section.
  function moreList(idx, p) {
    const out = [], m = p.more || {}, word = { lessons: 'lesson', modules: 'module', checkpoints: 'checkpoint', capstones: 'capstone', answers: 'answers for', cards: 'flashcards for' };
    keysOf(m).forEach(function (g) {
      if (!own(word, g) || !isObj(m[g])) { out.push('section ' + g); return; }
      keysOf(m[g]).forEach(function (k) {
        out.push((own(idx.bySlug, k) ? 'Lesson ' + idx.bySlug[k].number : word[g] + ' ' + k) + (isObj(m[g][k]) && /^(lessons|modules)$/.test(g) ? ': ' + keysOf(m[g][k]).slice(0, 4).join(', ') : ''));
      });
    });
    return out;
  }
  // Which release wrote a record (MF-38, step 2). r orders them: Release 13 is 13, the working copy after it 13.5.
  function stampOf(C) {
    const r = (C && C.release) || {}, n = /(\d+)/.exec(r.name || '');
    return n ? { r: Number(n[1]) + (r.working_copy ? 0.5 : 0), name: (r.working_copy ? 'a working copy after ' : '') + r.name } : null;
  }
  // '' when this copy may write the record, otherwise the name of the newer copy that wrote it.
  function newerThan(idx, by, places) {
    const mine = stampOf(idx.C);
    if (isObj(by) && typeof by.r === 'number' && mine && by.r > mine.r) return typeof by.name === 'string' && by.name.trim() ? by.name.slice(0, 60) : 'a newer release';
    return Number.isInteger(places) && places > placesNow(idx.C) ? 'a newer copy' : '';
  }
  // Why a stored text or a file is no record this copy can read: '' (it is one), 'damaged', 'newer', 'older' or 'other' (MF-51, MF-1506).
  function notReadable(text) {
    let v;
    try { v = JSON.parse(text); } catch (e) { return /^\s*\{/.test(String(text)) ? 'damaged' : 'other'; }
    if (!isObj(v)) return 'other';
    if (typeof v.version === 'number' && v.version > 4) return 'newer';
    if (v.version === 4) return isObj(v.lessons) ? '' : 'damaged';
    return typeof v.version === 'number' || /^northstar/.test(String(v.format)) ? 'older' : 'other';
  }
  // ---- Places that moved (MF-48). Hand-in boxes, tables, write-up steps and rubric lines are stored by number, and a lesson's
  // work by the lesson's name. When the course moves or renames one, build/saved_places.json gets a move with the next number n,
  // and the build puts the list into C.places = { n, moves: [{ n, from, to }] }. A text says with places how far it was moved
  // already. to null: the place is gone, and its text goes to kept.
  function placesNow(C) { return (C && C.places && C.places.n) || 0; }
  function placeKey(name) { // 'mission 0, hand-in box 2' is module|0|handin|1; 'lesson x' is lesson|x
    const m = /^(lesson|mission|capstone) ([^,]+)(?:, (?:(hand-in box|table) (\d+)|write-up ((?:step|rubric)\d+)))?$/.exec(String(name));
    if (!m) return null;
    const at = (m[1] === 'mission' ? 'module' : m[1]) + '|' + m[2];
    return m[3] ? at + '|' + (m[3] === 'table' ? 'tables' : 'handin') + '|' + (Number(m[4]) - 1) : m[5] ? at + '|writeup|' + m[5] : m[1] === 'lesson' ? at : null;
  }
  function movePlaces(v, idx, done) { // v: a parsed record, or a part of one. Returns v itself when nothing has to move
    const at = Number.isInteger(v.places) ? v.places : done || 0, now = placesNow(idx.C);
    for (let n = at + 1; n <= now; n++) v = moveOnce(v, idx.C.places.moves.filter(function (x) { return x.n === n; }));
    return v;
  }
  function moveOnce(v, moves) {
    const P = {}, L = {}, out = Object.assign({}, v), away = { kept: isObj(v.kept) ? v.kept : {} };
    const caseOf = function (s) { const m = /^case ([^,]+)$/.exec(String(s)); return m ? 'case:' + m[1] : ''; }; // a case has only answers, under this name
    moves.forEach(function (x) { if (caseOf(x.from) && caseOf(x.to)) { L[caseOf(x.from)] = caseOf(x.to); return; } const a = placeKey(x.from), b = x.to === null ? null : placeKey(x.to); if (!a) return; if (/^lesson\|[^|]*$/.test(a)) { if (b) L[a.slice(7)] = b.slice(7); } else P[a] = b; });
    const name = function (s) { return own(L, s) ? L[s] : s; };
    const sub = function (o, at) { // one numbered group: every key to its new number at once
      if (!isObj(o)) return o;
      const r = {};
      keysOf(o).forEach(function (k) {
        const p = at + '|' + k, to = own(P, p) ? P[p] : p, k2 = to === null ? null : to.split('|').pop();
        if (to === null || own(r, k2)) keepAway(away, p, o[k], true); else r[k2] = o[k];
      });
      return r;
    };
    const change = function (o, names, f) { if (!isObj(o)) return o; const r = {}; keysOf(o).forEach(function (k) { const k2 = names ? name(k) : k; r[k2] = f && isObj(o[k]) ? f(Object.assign({}, o[k]), k2) : o[k]; }); return r; };
    const writeup = function (x, at) { if (isObj(x.writeup) && isObj(x.writeup.f)) x.writeup = Object.assign({}, x.writeup, { f: sub(x.writeup.f, at + '|writeup') }); return x; };
    // a lesson's tables are named by its new name, when one move renames the lesson too
    if (v.lessons) out.lessons = change(v.lessons, true, function (x, s) { if (x.tables) x.tables = sub(x.tables, 'lesson|' + s + '|tables'); return x; });
    if (v.modules) out.modules = change(v.modules, false, function (x, n) {
      const at = 'module|' + n;
      if (x.handin) x.handin = sub(x.handin, at + '|handin');
      if (x.tables) x.tables = sub(x.tables, at + '|tables');
      if (x.work) x.work = change(x.work, false, function (w) { if (w.handin) w.handin = sub(w.handin, at + '|handin'); if (w.tables) w.tables = sub(w.tables, at + '|tables'); return w; });
      return writeup(x, at);
    });
    if (v.capstones) out.capstones = change(v.capstones, false, function (x, n) { return writeup(x, 'capstone|' + n); });
    ['answers', 'cards'].forEach(function (g) { if (v[g]) out[g] = change(v[g], true, null); });
    const place = function (p) { // a place as the common state and kept texts name it
      const a = p.split('|'), w = a[2] === 'work' ? a[3] : null;
      if (a[0] === 'lesson' || a[0] === 'answer') a[1] = name(a[1]);
      const q = (w !== null ? a.slice(0, 2).concat(a.slice(4)) : a).join('|'), to = own(P, q) ? P[q] : q;
      return to === null ? null : w === null ? to : to.split('|').slice(0, 2).concat(['work', w], to.split('|').slice(2)).join('|');
    };
    if (isObj(v.base) && isObj(v.base.f)) { const f = {}; Object.keys(v.base.f).forEach(function (k) { const p = place(k); if (p !== null) f[p] = v.base.f[k]; }); out.base = Object.assign({}, v.base, { f: f }); }
    if (Array.isArray(v.gone)) out.gone = v.gone.map(function (k) { return place(String(k)); }).filter(Boolean);
    if (Array.isArray(v.old)) out.old = v.old.map(function (k) { const a = String(k).split('|'); return a.length === 2 ? 'score|' + name(a[1]) : k; });
    if (Object.keys(away.kept).length) { out.kept = {}; Object.keys(away.kept).forEach(function (k) { const x = away.kept[k], p = isObj(x) && typeof x.place === 'string' && own(v.kept || {}, k) ? place(x.place) : null; out.kept[k] = p ? Object.assign({}, x, { place: p }) : x; }); }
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
    if (typeof v.m === 'string') out.m = v.m; // the hash of more at that save: the same parts left out again are no deletion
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
    ABOUT.slice(1).forEach(function (k) { delete r[k]; }); delete c.base; delete c.more;
    return canon(r) === canon(c);
  }
  function inOrder(o, keys) { const out = {}; keys.concat(Object.keys(o).sort()).forEach(function (k) { if (own(o, k)) out[k] = o[k]; }); return out; }
  const MODULE_ORDER = ['test', 'mission', 'tables', 'handin', 'writeup', 'aside', 'since', 'rev', 'extra', 'work'];
  function topOrder(p) { return inOrder(p, ['version', 'lessons', 'modules', 'checkpoints', 'capstones', 'portfolio', 'answers', 'cards', 'kept', 'settings', 'base', 'more']); }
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
    Object.keys(p.modules || {}).forEach(function (n) { const m = p.modules[n], at = 'module|' + n; each(at + '|tables', m.tables); each(at + '|handin', m.handin); writeup(at, m.writeup);
      Object.keys(m.work || {}).forEach(function (k) { const w = m.work[k], to = at + '|work|' + k; each(to + '|handin', w.handin); each(to + '|tables', w.tables); if (w.check) f[to + '|check'] = w.check; }); });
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
    if (a[2] === 'work') { const w = sub(sub(it, 'work'), a[3]); if (a.length === 5) w[a[4]] = v; else sub(w, a[4])[a[5]] = v; return; }
    if (a[2] === 'ready') sub(it, 'writeup').ready = v;
    else if (a[2] === 'writeup') sub(sub(it, 'writeup'), 'f')[a[3]] = v;
    else if (a.length === 3) it[a[2]] = v;
    else sub(it, a[2])[a[3]] = v;
  }
  function isTextPlace(place) { return /^(lesson|module|capstone)\|[^|]*\|(notes|tables|handin|writeup|work)(\||$)|^portfolio\|/.test(place); }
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
    const heldByAttempt = function (k, y) {
      const p = k.split('|');
      return p[0] === 'module' && p.length === 4 && /^(handin|tables)$/.test(p[2]) && [a, b].some(function (c) {
        const w = ((c.modules || {})[p[1]] || {}).work || {};
        return Object.keys(w).some(function (n) { const x = (w[n][p[2]] || {})[p[3]]; return x !== undefined && canon(x) === canon(y); });
      });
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
      if (x === undefined && heldByAttempt(k, y)) return; // it stands with the earlier attempt it was handed in with (MF-1503)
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
      put('modules', n, 'test', mergeScore(x.test, y.test)); put('modules', n, 'mission', mergeAttempts(x, y)); put('modules', n, 'aside', mergeAside(x.aside, y.aside)); put('modules', n, 'extra', mergeScore(x.extra, y.extra));
      // the best score on the newest questions that either copy knows; 0 is a score too
      const revs = [x, y].filter(function (v) { return v.since !== undefined; }), rev = revs.map(function (v) { return v.rev || ''; }).sort().pop();
      if (revs.length) {
        const to = out.modules[n] = own(out.modules, n) ? out.modules[n] : {};
        to.since = Math.max.apply(null, revs.filter(function (v) { return (v.rev || '') === rev; }).map(function (v) { return v.since; }));
        if (rev) to.rev = rev;
      }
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
    Object.keys(out.modules).forEach(function (n) { out.modules[n] = inOrder(out.modules[n], MODULE_ORDER); });
    if (out.portfolio) out.portfolio = inOrder(out.portfolio, ['name', 'about']);
    if (out.kept) out.kept = inOrder(out.kept, []);
    if (out.settings) out.settings = inOrder(out.settings, ['theme', 'text', 'track', 'm0', 'pace']);
    const more = joinMore(out, a.more, b.more); if (more) out.more = more;
    const end = settle(idx ? fillScores(idx, out) : out);
    // The unknown parts are all here, so the common state still holds: it says so of the parts as they are now.
    if (end.base) { end.base = Object.assign({}, end.base); if (end.more) end.base.m = hashOf(end.more); else delete end.base.m; }
    return Object.assign({ progress: topOrder(end) }, news);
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
        const isDone = function (o) { return function (k) { return own(o, k) && o[k].d; }; }, done = function (o) { return bl.kind === 'review' ? keys.some(isDone(o)) : keys.every(isDone(o)); };
        const typed = function (o) { return keys.some(function (k) { return own(o, k) && o[k].t === undefined; }); };
        const changed = function (o, all) { return keys.some(function (k, i) { if (!all && bl.items[i].type === 'self') return false; const at = 'answer|' + sc + '|' + k; return (own(o, k) ? hashOf(o[k]) : '') !== (own(baseF || {}, at) ? baseF[at] : ''); }); };
        if (baseF && (!changed(A, true) || !changed(B, true))) return; // one side only: the places above have taken that side
        const ca = !baseF || changed(A), cb = !baseF || changed(B); // without the written answers
        const p = sc.split(':'), sa = p.length === 1 ? (a.lessons[sc] || {}).quiz : p[0] === 'module' ? ((a.modules || {})[p[1]] || {})[/\|x$/.test(bl.id) ? 'extra' : /\|r$/.test(bl.id) ? 'none' : 'test'] : (a.checkpoints || {})[p[1]];
        // A case and the looking-back part have no score, so a draft over a handed-in copy is told by its content: with anything of its own in it, it stays a draft.
        const redo = (p[0] === 'case' || bl.kind === 'review') && done(B) && !done(A) && keys.some(function (k, i) { return own(A, k) && (bl.items[i].type !== 'self' ? A[k].v !== B[k].v : written(A[k]) && B[k].t.indexOf(A[k].t) < 0); });
        const from = redo ? A : ca !== cb ? (ca ? A : B) : stay || done(A) ? A : done(B) ? (typed(A) && sa ? A : B) : typed(A) || !typed(B) ? A : B, d = done(from);
        keys.forEach(function (k, i) {
          const at = 'answer|' + sc + '|' + k;
          if (bl.items[i].type !== 'self') { value[at] = own(from, k) ? from[k] : redo ? { v: B[k].v } : undefined; return; }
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
    const at = l ? 'Lesson ' + l.number : m ? m.mission.title : p[0] === 'capstone' ? (cap ? idx.byWriteup['c' + p[1]].label : 'Capstone ' + p[1]) : p[0] === 'portfolio' ? 'Portfolio' : p.slice(0, 2).join(' ');
    const what = p[2] === 'notes' ? 'notes' : p[2] === 'tables' ? 'table ' + nr : p[2] === 'handin' ? 'hand-in box ' + nr : p[2] === 'writeup' ? 'write-up, ' + p[3] : p[0] === 'portfolio' ? p[1] : '';
    if (m && p[2] === 'work') return { text: at + ', ' + (p[3] === 'draft' ? 'before the first attempt' : 'attempt started ' + dayOf(p[3].split('_')[0])) + ', ' + (p[4] === 'check' ? 'checker result' : (p[4] === 'tables' ? 'table ' : 'hand-in box ') + (Number(p[5]) + 1)), route: 'mission/' + p[1] };
    const route = l ? 'lesson/' + p[1] : m ? (p[2] === 'writeup' ? 'writeup/' : 'mission/') + p[1] : cap ? 'writeup/c' + p[1] : p[0] === 'portfolio' ? 'portfolio' : null;
    return { text: at + (what ? ', ' + what : ''), route: route };
  }
  function answerPlace(idx, p) {
    const keys = questionsOf(idx, p[1]).byKey, q = own(keys, p[2]) ? keys[p[2]] : null, l = own(idx.bySlug, p[1]) ? idx.bySlug[p[1]] : null, sc = p[1].split(':');
    const short = q ? (q.item.prompt.length > 60 ? q.item.prompt.slice(0, 57).replace(/\s+\S*$/, '') + '...' : q.item.prompt) : '';
    return { text: (l ? 'Lesson ' + l.number : sc[0] === 'module' ? 'Module ' + sc[1] + ' test' : sc[0] === 'case' ? 'Case: ' + (own(idx.byCase || {}, sc[1]) ? idx.byCase[sc[1]].title : sc[1]) : 'Checkpoint ' + sc[1]) + (short ? ', answer to "' + short + '"' : ', written answer'),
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
    if (p.more) out.more = p.more; // never changed in place either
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
    const box = handinOf(progress, m.number), tables = tablesOf(progress, 'mission:' + m.number), earlier = earlierWork(progress, m.number), now = attemptsOf(progress, m.number), check = workOf(progress, m.number, checkKey(progress, m.number)).check;
    if (!evenEmpty && !Object.keys(box).length && !Object.keys(tables).length && !earlier.length && !check) return '';
    const items = m.mission.doc ? handinItems(idx.A.docs[m.mission.doc].text) : [];
    let out = '# ' + m.mission.title + ' hand-in: ' + m.title + '\n\n' + (earlier.length && now.length ? attemptName(now, now.length - 1) + '.\n\n' : '');
    if (Object.keys(box).length || Object.keys(tables).length || !earlier.length) out += handinBody(items, box, tables);
    else out += '(nothing written for this attempt yet)\n\n';
    if (check) out += '## What the checker printed\n\n' + check.trim() + '\n\n';
    earlier.forEach(function (x) { out += '# Earlier texts: ' + x.name + '\n\n' + handinBody(items, x.w.handin || {}, x.w.tables || {}) + (x.w.check ? '## What the checker printed\n\n' + x.w.check.trim() + '\n\n' : ''); });
    return out.replace(/\n+$/, '\n');
  }
  function handinBody(items, box, tables) {
    let out = '';
    items.forEach(function (it, i) { out += '## ' + (i + 1) + '. ' + it.label + '\n\n' + (box[i] ? box[i].replace(/\s+$/, '') + '\n\n' : '(not written yet)\n\n'); });
    Object.keys(box).filter(function (k) { return Number(k) >= items.length; }).forEach(function (k) { out += '## Box ' + (Number(k) + 1) + '\n\n' + box[k].replace(/\s+$/, '') + '\n\n'; });
    Object.keys(tables).sort(function (x, y) { return x - y; }).forEach(function (k) { out += '## Table ' + (Number(k) + 1) + ' on the Mission page\n\n' + tableText(tables[k].h, tables[k].r) + '\n'; });
    return out;
  }
  // The state and the buttons, under the boxes and again under Your attempts. seedBox: ask for the seed when no attempt is open.
  function stateLine(st) { return 'This Mission: ' + esc(st.state) + (st.state === 'handed in' ? (st.date ? ' ' + esc(st.date) : ', date not recorded') : '') + (st.open ? ', and a newer attempt is open' : '') + '.'; }
  function handinActions(ctx, m, seedBox) {
    const list = attemptsOf(ctx.progress, m.number), st = missionStatus(ctx.progress, m.number), last = list[list.length - 1], open = !!last && last.status !== 'handed-in', n = esc(m.number);
    const btn = function (act, label, cls) { return '<button type="button" class="btn' + (cls || '') + '" data-action="' + act + '" data-module="' + n + '">' + label + '</button>'; };
    return '<p class="small handin-state">' + stateLine(st) + '</p>' +
      (seedBox && m.mission.seeded && !last ? '<p><label for="seed-' + n + '">Seed you used, if you made the data without starting an attempt here (optional)</label> <input type="text" inputmode="numeric" autocomplete="off" maxlength="10" id="seed-' + n + '" data-seed></p>' : '') +
      '<p class="actions">' + (seedBox ? '' : btn('mission-start', 'Start a new attempt', open ? '' : ' primary')) +
      (!last || open ? btn('mission-handin', 'Mark ' + (open && list.length > 1 ? 'latest attempt ' : '') + 'handed in', open || hasDraft(ctx.progress, m.number) ? ' primary' : '') : '') +
      (st.state === 'handed in' ? btn('mission-undo', 'Undo handed in') : '') + '</p>';
  }
  function folderMark(name) { return esc(name).replace(/_/g, '_<wbr>'); } // a long folder name may go on after an underscore: no word is cut
  function handinCard(ctx, m) {
    const items = handinItems(ctx.idx.A.docs[m.mission.doc].text), box = handinOf(ctx.progress, m.number);
    if (!items.length) return '';
    const n = m.number, folder = handInFolder(m);
    return '<section class="card handin-box" id="my-handin"><p class="kicker">Your hand-in</p><h2>Write your hand-in here</h2>' +
      '<p class="small">One box for each item above. It saves as you type and shows under My work on the ' + esc(moduleName(m)) + ' page. Save to course folder writes it into My_Work\\<wbr>' +
      folderMark(folder) + ' as ' + esc(handinFile(m)) + '. Program and data files you make in WSL (.py, .json and the like) stay in your lab folder: paste their output, or say where they are.</p>' +
      items.map(function (it, i) {
        const id = 'hi-' + esc(n) + '-' + i;
        return '<div class="hi-item"><label for="' + id + '"><span class="hi-num">' + (i + 1) + '</span> ' + esc(it.label) + '</label>' +
          (it.table ? '<p class="small">This item has a fill-in table on the page above: type straight into its empty cells. It goes into your hand-in too. Add anything else here.</p>' : '') +
          '<textarea id="' + id + '" data-handin="' + esc(n + '|' + i) + '" rows="' + (it.table ? 3 : 6) + '">' + esc(overOf(ctx, 'hi|' + n + '|' + i) || box[i] || '') + '</textarea></div>';
      }).join('') + '<p class="small">Up to ' + MAX_HANDIN_TEXT + ' characters for the whole hand-in.</p>' + handinActions(ctx, m, true) + '</section>';
  }
  function tablesOf(progress, scope) { // scope: 'lesson:<slug>' or 'mission:<module number>'
    const sc = splitScope(scope);
    const holder = sc.kind === 'lesson' ? progress.lessons[sc.id] : (progress.modules || {})[sc.id];
    return (holder && holder.tables) || {};
  }
  // ui.over: what was typed past a limit and is therefore not in the record, by place. It stays on the page, also after a
  // redraw, with a message beside it, until it fits (MF-1502). { 'tbl|<scope>|<k>': { h, r }, 'hi|<n>|<i>': text, 'wu|<n>|<key>': text }
  function overOf(ctx, id) { const o = (ctx.ui && ctx.ui.over) || {}; return own(o, id) ? o[id] : undefined; }
  function pageTables(ctx, scope) {
    const out = Object.assign({}, tablesOf(ctx.progress, scope)), at = 'tbl|' + scope + '|';
    Object.keys((ctx.ui && ctx.ui.over) || {}).forEach(function (k) { if (k.indexOf(at) === 0) out[k.slice(at.length)] = ctx.ui.over[k]; });
    return out;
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
      return '<div class="tbl editing" data-tbl="' + esc(id) + '" data-rows="' + ((/<tbody>([\s\S]*)<\/tbody>/.exec(t) || ['', ''])[1].match(/<tr/g) || []).length + '">' + table + '<p class="tbl-tools">' + tools + '</p></div>';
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
    (idx.cases || []).filter(function (c) { return c.module === m.number; }).forEach(function (c) {
      const sc = 'case:' + c.id, ans = (progress.answers || {})[sc] || {}, qs = questionsOf(idx, sc).byKey;
      const mine = Object.keys(qs).filter(function (k) { return own(ans, k) && written(ans[k]); }).map(function (k) { return [qs[k].item.prompt, ans[k].t]; })
        .concat(lostAnswers(idx, progress, sc).map(function (x) { return ['Written for a question that has changed', x.text]; }));
      const v = Object.keys(qs).filter(function (k) { return qs[k].item.type === 'choice' && own(ans, k) && CASE_VERDICTS[ans[k].v]; })[0];
      if (!mine.length) return;
      parts.push(head('case/' + c.id, 'Case: ' + c.title) + (v ? '<p class="t">' + esc(qs[v].item.prompt) + '</p><div class="notes">' + esc(CASE_VERDICTS[ans[v].v]) + '</div>' : '') +
        mine.map(function (x) { return '<p class="t">' + esc(x[0]) + '</p><div class="notes">' + esc(x[1]) + '</div>'; }).join(''));
    });
    const mp = (progress.modules || {})[m.number];
    if (mp && (mp.tables || mp.handin)) {
      const items = m.mission.doc ? handinItems(idx.A.docs[m.mission.doc].text) : [], box = mp.handin || {};
      parts.push(head('mission/' + m.number, m.mission.title + ' hand-in') +
        Object.keys(box).sort(function (x, y) { return x - y; }).map(function (k) {
          return '<p class="mw-sub">' + (Number(k) + 1) + '. ' + esc(items[k] ? items[k].label : 'Box ' + (Number(k) + 1)) + '</p><div class="notes">' + esc(box[k]) + '</div>';
        }).join('') + (mp.tables ? '<p class="mw-sub">My tables on the Mission page</p>' + tablesHtml(mp.tables) : ''));
    }
    earlierWork(progress, m.number).forEach(function (x) {
      const items = m.mission.doc ? handinItems(idx.A.docs[m.mission.doc].text) : [];
      parts.push(head('mission/' + m.number, m.mission.title + ', earlier texts') + '<p class="mw-sub">' + esc(x.name) + '</p>' + workHtml(items, x.w, tablesHtml));
    });
    return parts.join('\n');
  }
  function workHtml(items, w, tablesHtml) {
    const box = w.handin || {};
    return Object.keys(box).sort(function (x, y) { return x - y; }).map(function (k) { return '<p class="mw-sub">' + (Number(k) + 1) + '. ' + esc(items[k] ? items[k].label : 'Box ' + (Number(k) + 1)) + '</p><div class="notes">' + esc(box[k]) + '</div>'; }).join('') +
      (w.tables ? '<p class="mw-sub">Tables</p>' + tablesHtml(w.tables) : '');
  }
  const WORK_LINE = '<p class="small">Written by Save to course folder in the course app. Change your entries in the app and save again. If you change this file itself, the app keeps your version and writes its own beside it. ' +
    'The app\'s own record is My_Work\\progress.json.</p>\n';
  // The same line up to January 2, 2027. Those pages have no check in the first line, so they are compared as a whole (MF-50).
  const WORK_LINE_OLD = '<p class="small">Written by Save to course folder in the course app. This page is rewritten on every save, so change your entries in the app; ' +
    'the app\'s own record is My_Work\\progress.json.</p>\n';
  const HAND_IN_OLD = ['submission/report.md for seed 115...', 'submission/report.md for seed 458...']; // the hand-in list of Mission B in Release 13 and since
  function sameAsNow(text) { return String(text).replace(/\r\n/g, '\n').replace(WORK_LINE_OLD, function () { return WORK_LINE; }).split(HAND_IN_OLD[0]).join(HAND_IN_OLD[1])
    .replace(/^## \d+\. [^\n]*\n\n\(not written yet\)\n*/gm, '').replace(/\n+$/, ''); } // a box without text does not count: an update can add one
  function moduleWorkPage(idx, progress, m, evenEmpty) {
    const body = moduleWork(idx, progress, m, false) || (evenEmpty ? '<p>Nothing saved for this module now.</p>' : '');
    if (!body) return '';
    const title = esc(m.label + ': ' + m.title) + ', my tables and notes';
    return '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>' + title + '</title><style>' +
      'body{font-family:Segoe UI,system-ui,sans-serif;max-width:960px;margin:2em auto;padding:0 1em;color:#1d2733;line-height:1.5}' +
      'table{border-collapse:collapse;margin:.4em 0 1.4em}th,td{border:1px solid #9aa7b4;padding:.35em .6em;text-align:left;vertical-align:top}' +
      'th{background:#e8eef4}h3{margin:1.6em 0 .2em}.mw-sub{margin:.6em 0 0;font-weight:600}.notes{white-space:pre-wrap;background:#f4f7fa;border-left:3px solid #5ea9dd;padding:.6em .9em}' +
      '.t{margin:.8em 0 0;color:#55626f;font-size:.9em}.small{color:#55626f;font-size:.9em}</style></head><body>\n<h1>' + title + '</h1>\n' +
      WORK_LINE + body + '\n</body></html>\n';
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
  // A further attempt begins with empty boxes and tables (MF-1503): what stands in them goes to the attempt it belongs to,
  // work[<attempt>], and can be read there and taken again. A text that would meet another one there is kept apart.
  function freshAttempt(progress, n, seed, startedIso) {
    const list = attemptsOf(progress, n), key = attemptKey(list[list.length - 1]), out = copyProgress(progress), cur = Object.assign({}, out.modules[n] || {});
    const work = Object.assign({}, cur.work || {}), w = Object.assign({}, work[key] || {});
    if (list.length) {
      ['handin', 'tables'].forEach(function (g) {
        if (!cur[g]) return;
        const had = w[g] || {};
        Object.keys(had).forEach(function (k) { if (own(cur[g], k) && canon(had[k]) !== canon(cur[g][k])) keepAway(out, 'modules|' + n + '|work|' + key + '|' + g + '|' + k, had[k], true); });
        w[g] = Object.assign({}, had, cur[g]); delete cur[g];
      });
      if (Object.keys(w).length) work[key] = w;
    } else if (work.draft) { work[attemptKey({ started: startedIso, seed: seed })] = work.draft; delete work.draft; } // noted before the button was pressed
    if (Object.keys(work).length) cur.work = work; else delete cur.work;
    out.modules[n] = inOrder(cur, MODULE_ORDER);
    return startAttempt(topOrder(out), n, seed, startedIso);
  }
  function workOf(progress, n, key) { const m = (progress.modules || {})[n]; return (m && m.work && own(m.work, key) && m.work[key]) || {}; }
  // The texts of an earlier attempt again: only boxes and tables that are empty now are filled. { progress, filled, left }
  function takeWork(progress, n, key) {
    const w = workOf(progress, n, key), out = copyProgress(progress), cur = Object.assign({}, out.modules[n] || {});
    let filled = 0, left = 0;
    ['handin', 'tables'].forEach(function (g) {
      Object.keys(w[g] || {}).forEach(function (k) {
        const clean = g === 'handin' ? cleanHandin : cleanTables;
        if (own(cur[g] || {}, k)) { if (canon(cur[g][k]) !== canon(w[g][k])) left++; return; }
        const next = Object.assign({}, cur[g]); next[k] = w[g][k];
        if (Object.keys(clean(next) || {}).length !== Object.keys(next).length) { left++; return; }
        cur[g] = next; filled++;
      });
    });
    out.modules[n] = inOrder(cur, MODULE_ORDER);
    return { progress: out, filled: filled, left: left };
  }
  // What the Mission's checker printed, in the learner's own words, for the latest attempt (MF-101). No checker writes it.
  function checkKey(progress, n) { const list = attemptsOf(progress, n); return attemptKey(list[list.length - 1]); }
  function setCheck(progress, n, text) {
    const out = copyProgress(progress), cur = Object.assign({}, out.modules[n] || {}), work = Object.assign({}, cur.work || {}), key = checkKey(progress, n), w = Object.assign({}, work[key] || {}), t = String(text || '').slice(0, MAX_CHECK);
    if (t.trim()) w.check = t; else delete w.check;
    if (Object.keys(w).length) work[key] = w; else delete work[key];
    if (Object.keys(work).length) cur.work = work; else delete cur.work;
    if (Object.keys(cur).length) out.modules[n] = inOrder(cur, MODULE_ORDER); else delete out.modules[n];
    return out;
  }
  // The boxes and tables that were handed in last. While a newer attempt is open they are those of the earlier one.
  function handedWork(progress, n) {
    const list = attemptsOf(progress, n), last = list[list.length - 1];
    if (last && last.status !== 'handed-in') for (let i = list.length - 2; i >= 0; i--) {
      const w = workOf(progress, n, attemptKey(list[i]));
      if (list[i].status === 'handed-in' && (w.handin || w.tables)) return { handin: w.handin || {}, tables: w.tables || {} };
    }
    return { handin: handinOf(progress, n), tables: tablesOf(progress, 'mission:' + n) };
  }
  function attemptName(list, i) { return 'Attempt ' + (i + 1) + ', started ' + dayOf(list[i].started) + (list[i].status === 'handed-in' ? ', handed in' + (list[i].handed ? ' ' + dayOf(list[i].handed) : '') : ''); }
  // The attempts that have texts of their own: [{ key, name, w }]. The latest one has its texts in the boxes.
  function earlierWork(progress, n) {
    const list = attemptsOf(progress, n), seen = {}, work = ((progress.modules || {})[n] || {}).work || {};
    const out = list.map(function (x, i) { const k = attemptKey(x); seen[k] = true; return { key: k, name: attemptName(list, i), w: workOf(progress, n, k) }; })
      .concat(Object.keys(work).filter(function (k) { return !seen[k]; }).map(function (k) { return { key: k, name: k === 'draft' ? 'Before the first attempt' : 'Another attempt, started ' + dayOf(k.split('_')[0]), w: work[k] }; }));
    return out.filter(function (x) { return x.w.handin || x.w.tables; });
  }
  function hasDraft(progress, n) { const m = (progress.modules || {})[n]; return !!m && !!(m.handin || m.tables); }
  function missionStatus(progress, n) {
    const list = attemptsOf(progress, n), done = list.filter(function (x) { return x.status === 'handed-in'; }), last = list[list.length - 1], end = done[done.length - 1];
    if (done.length) return { state: 'handed in', attempts: list.length, date: end.handed ? dayOf(end.handed) : '', open: last !== end };
    if (list.length) return { state: 'in progress', attempts: list.length, date: last.started.slice(0, 10) };
    return { state: hasDraft(progress, n) ? 'draft written, not handed in' : 'not started', attempts: 0, date: '' };
  }
  function handInFolder(m) { return m.overview.split('/')[1]; }
  // The common state (base) belongs to this browser's record only: no export and no file carries it.
  // The file Export makes: the progress plus the release it came from (MF-261). Import and older copies ignore the extra field.
  function exportFile(p, C) { return JSON.stringify(Object.assign({}, natural(p), aboutText(p, C), C && C.release ? { course: C.release.label } : {}), null, 2) + '\n'; }
  function exportProgress(p, C) { return JSON.stringify(Object.assign({}, natural(p), C ? aboutText(p, C) : {}), null, 2) + '\n'; } // with C for a file
  // by: the release that wrote the text. places: how far its box and table numbers were moved (movePlaces). m: the hash of
  // what that copy did not know itself, so that the next one sees that nothing was cut.
  function aboutText(p, C) {
    const by = stampOf(C), n = placesNow(C);
    return Object.assign(by ? { by: by } : {}, n ? { places: n } : {}, p.more ? { m: hashOf(p.more) } : {});
  }
  const FILE_ERROR = { // each says what the file is and what to do next (MF-1506)
    empty: 'That file is empty.',
    damaged: 'That file is a progress file, but it is damaged: a part of it is missing. Try an older backup, or progress.previous.json in My_Work.',
    newer: 'That file comes from a newer copy of the course than this one. Import it there.',
    older: 'That file holds records of the old app (before version 4), which this app cannot read. Keep it: nothing in it was changed.',
    other: 'That file is not a progress file of this course. Pick the file that Export progress file made, or progress.json in My_Work.'
  };
  function tooDeep(v, left) { return !!v && typeof v === 'object' && (left < 1 || Object.keys(v).some(function (k) { return tooDeep(v[k], left - 1); })); }
  function importProgress(text, idx) {
    if (typeof text !== 'string' || utf8Length(text) > MAX_PROGRESS_BYTES) return { error: 'That file is too large to be a progress backup.' };
    const why = text.trim() ? notReadable(text) : 'empty';
    if (why) return { error: FILE_ERROR[why], kind: why };
    if (tooDeep(JSON.parse(text), 100)) return { error: FILE_ERROR.other, kind: 'other' }; // no copy writes that, and working on it would stop the page
    const raw = movePlaces(JSON.parse(text), idx, 0), p = withoutBase(cleanProgress(raw, idx));
    // whole: nothing in the file was left out, or only what the copy that wrote it had left out too. newer: see newerThan.
    // saves: the folder saves this file grew from (only progress.json has them).
    return { progress: p, whole: p.more ? raw.m === hashOf(p.more) : readWhole(raw, p), newer: newerThan(idx, raw.by, raw.places), places: Number.isInteger(raw.places) && raw.places > placesNow(idx.C) ? raw.places : 0, saves: Array.isArray(raw.saves) ? raw.saves.filter(isSaveId).slice(-MAX_SAVES) : [] };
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
  // whole: with the modules set aside in it, when there is no room for their own key. late: the same for LATE_KEY. places: see movePlaces.
  function recordText(p, whole, late, places) {
    let out = p;
    if (!late && p.more) { out = Object.assign({}, p); delete out.more; }
    const drop = (whole ? [] : ['aside']).concat(late ? [] : LATE_FIELDS);
    if (Object.keys(p.modules || {}).some(function (n) { return drop.some(function (k) { return own(p.modules[n], k); }); })) {
      out = Object.assign({}, out, { modules: {} });
      Object.keys(p.modules).forEach(function (n) { const m = Object.assign({}, p.modules[n]); drop.forEach(function (k) { delete m[k]; }); if (Object.keys(m).length) out.modules[n] = m; });
    }
    if (late) { out = natural(out); if (p.base) out.base = p.base; }
    return JSON.stringify(Object.assign({}, out, hasParts(p) ? { parts: 1 } : {}, places ? { places: places } : {}));
  }
  // What only copies from January 1, 2027 on know, in the shape of the record (r), with the release that wrote it (by) and the
  // scores and attempts (old), as in the second copy. A new field of a module goes into LATE_FIELDS.
  const LATE_FIELDS = ['since', 'rev', 'extra', 'work'];
  // keep: the stamp of a newer copy, when the learner chose to change its record here. It stays, so that the next page asks again.
  function lateText(p, C, keep) {
    const known = {}, about = aboutText(p, C), mods = {};
    if (keep && keep.by) about.by = keep.by;
    if (keep && keep.places) about.places = keep.places;
    Object.keys(p.modules || {}).forEach(function (n) { LATE_FIELDS.forEach(function (k) { if (own(p.modules[n], k)) (mods[n] = mods[n] || {})[k] = p.modules[n][k]; }); });
    if (Object.keys(mods).length) known.modules = mods;
    const both = function (x, y) { const o = Object.assign({}, x); keysOf(y).forEach(function (k) { if (!own(x, k)) o[k] = y[k]; else if (isObj(x[k]) && isObj(y[k])) o[k] = both(x[k], y[k]); }); return o; };
    delete about.m;
    return JSON.stringify(Object.assign(about, { old: scorePlaces(p), r: p.more ? both(known, p.more) : known }));
  }
  function scorePlaces(p) {
    const out = [];
    Object.keys(p.lessons).forEach(function (s) { if (p.lessons[s].quiz) out.push('score|' + s); });
    Object.keys(p.modules || {}).forEach(function (n) { if (p.modules[n].test) out.push('score|' + n); if (attemptsOf(p, n).length) out.push('score|mission|' + n); });
    return out.concat(Object.keys(p.checkpoints || {}).map(function (k) { return 'score|checkpoint|' + k; }));
  }
  function partsText(p, places) { // '' when there is nothing to keep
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
    if (places) out.places = places;
    if (p.base) { const f = fieldsOf(p); out.base = p.base; out.gone = Object.keys(p.base.f).filter(function (k) { return !own(f, k); }); }
    return JSON.stringify(out);
  }
  function asideText(p) { // '' when no module was ever set aside
    const m = {};
    Object.keys(p.modules || {}).forEach(function (n) { if (p.modules[n].aside) m[n] = p.modules[n].aside; });
    return Object.keys(m).length ? JSON.stringify({ old: scorePlaces(p), modules: m }) : '';
  }
  // The stored record, with what older copies do not know. For a module set aside the later mark counts, so an undo stays an undo.
  function readRecord(raw, parts, idx, aside, late) { // throws when raw is not JSON
    let l = null, v = JSON.parse(raw || 'null'), two = parts;
    try { l = JSON.parse(late || 'null'); } catch (e) { /* not ours */ }
    if (!isObj(l)) l = null;
    if (isObj(v) && placesNow(idx.C)) { // each of the texts says how far its numbers were moved (MF-48)
      const at = (l && l.places) || 0;
      v = movePlaces(v, idx, at);
      try { const x = JSON.parse(parts || 'null'); if (isObj(x)) two = JSON.stringify(movePlaces(x, idx, at)); } catch (e) { /* not ours */ }
      if (l && isObj(l.r)) l = Object.assign({}, l, { r: movePlaces(l.r, idx, at), old: movePlaces({ old: l.old }, idx, at).old });
    }
    const back = isObj(v) && !!l && isObj(l.r) && !clearedSince(v, l.old, idx);
    if (back) v = fill(v, l.r);
    const p = readAsided(JSON.stringify(v), two, idx, aside);
    // Without that key its texts are not here, and that must not look like a deletion.
    if (!back && p.base && Object.keys(p.base.f).some(function (k) { return LATE_PLACE.test(k); })) {
      const f = {};
      Object.keys(p.base.f).forEach(function (k) { if (!LATE_PLACE.test(k)) f[k] = p.base.f[k]; });
      p.base = Object.assign({}, p.base, { f: f });
    }
    return p;
  }
  const LATE_PLACE = /^module\|[^|]*\|work\|/;
  function clearedSince(v, old, idx) { // none of the scores and attempts listed beside the record is in it any more
    const now = scorePlaces(cleanProgress(v, idx)), was = Array.isArray(old) ? old.map(String) : [];
    return was.length > 0 && !was.some(function (k) { return now.indexOf(k) >= 0; });
  }
  function readAsided(raw, parts, idx, aside) {
    const p = readParted(raw, parts, idx);
    let a = null;
    try { a = JSON.parse(aside || 'null'); } catch (e) { /* not ours */ }
    if (!isObj(a) || !isObj(a.modules)) return p;
    const now = scorePlaces(p), old = Array.isArray(a.old) ? a.old.map(String) : [];
    if (old.length && !old.some(function (k) { return now.indexOf(k) >= 0; })) return p; // cleared there, as in readParted
    const only = {};
    Object.keys(a.modules).forEach(function (n) { if (isObj(a.modules[n])) only[n] = { aside: a.modules[n] }; });
    const back = cleanProgress({ version: 4, lessons: {}, modules: only }, idx).modules;
    Object.keys(back).forEach(function (n) { p.modules[n] = Object.assign({}, p.modules[n], { aside: mergeAside((p.modules[n] || {}).aside, back[n].aside) }); });
    return p;
  }
  function readParted(raw, parts, idx) { // the record with the parts under PARTS_KEY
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
  function unreadList(storage) { // the records kept under UNREAD_KEY, oldest first
    const out = [];
    for (let i = 0; i < storage.length; i++) {
      const k = storage.key(i);
      if (!k || k.indexOf(UNREAD_KEY) !== 0) continue;
      const text = storage.getItem(k);
      let v = null;
      try { v = JSON.parse(text); } catch (e) { /* listed all the same */ }
      out.push({ key: k, kept: v && isIso(v.kept) ? v.kept : '', why: v ? v.why : 'other', size: text.length, data: v && v.data, text: text });
    }
    return out.sort(function (a, b) { return a.key < b.key ? -1 : 1; });
  }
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
  // A file made for a write that then failed: the empty rest is removed, or it would pass for a file that is there (MF-1507).
  async function dropEmpty(dir, name, handle) {
    try { if ((await handle.getFile()).size === 0) await dir.removeEntry(name); } catch (e) { /* it stays, and an empty file counts as none */ }
  }
  async function safeWrite(dir, name, text, baseline, locks) {
    if (!locks || !locks.request) throw Error('Safe saving needs a current Edge or Chrome (Web Locks). Your progress is still in this browser.');
    return locks.request('northstar-file:My_Work/' + name, async function () {
      const cur = await readText(dir, name);
      if ((cur ? cur.text : null) !== baseline) throw Error(name + ' changed while saving. Nothing was written; save again.');
      const handle = cur ? cur.handle : await dir.getFileHandle(name, { create: true });
      const made = !cur;
      let w;
      try { w = await handle.createWritable({ mode: 'exclusive' }); } catch (e) { if (made) await dropEmpty(dir, name, handle); throw e; }
      try {
        if ((await (await handle.getFile()).text()) !== (baseline === null ? '' : baseline)) throw Error(name + ' changed while saving. Nothing was written; save again.');
        await w.write(text); await w.close();
      } catch (e) { try { await w.abort(); } catch (ignore) { /* already closed */ } if (made) await dropEmpty(dir, name, handle); throw e; }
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
  // returned as problem: the folder has the record by then, so the browser must remember that common state. Each hand-in
  // folder is tried, and failed names the files that could not be written (MF-1508).
  // opt.replace: the learner cleared the progress and wants to start over (MF-1504): nothing of the file comes back, and the
  // file is kept under a dated name first.
  async function saveProgressToFolder(work, progress, idx, locks, opt) {
    const cur = await readText(work, 'progress.json'), full = !!cur && cur.text.trim() !== ''; // an interrupted first save leaves an empty file
    const had = full && !(opt && opt.replace);
    let aside = '', newerText = false;
    if (full && !had) {
      const f = importProgress(cur.text, idx);
      if (f.kind === 'newer' || (f.newer && (f.places || !opt.anyway))) throw newerFile(f);
      aside = await keepFile(work, CLEARED_FILE, cur.text, locks);
    }
    let r = { progress: withoutBase(progress), differ: [], full: [], longer: [], filled: [], back: [], reads: 0 }, before = null;
    let saves = progress.base ? [progress.base.id] : [], same = false, seen, prev = null;
    if (had) {
      const f = importProgress(cur.text, idx);
      if (f.error) throw Error('My_Work\\progress.json is not a progress file that this app can read, so it was left alone. ' + f.error + ' Move or rename it, then save again.');
      if (f.newer && (f.places || !(opt && opt.anyway))) throw newerFile(f);
      newerText = !!f.newer; // the learner chose to save over it from this older copy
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
      const text = exportProgress(Object.assign({}, r.progress, { saves: saves }), idx.C), size = utf8Length(text);
      if (size > MAX_PROGRESS_BYTES) throw Error('your progress' + (had ? ' and the copy in the folder together are ' : ' is ') + size + ' bytes, over the limit of ' + MAX_PROGRESS_BYTES + '. Nothing was written. Export a backup file, then shorten long texts or remove texts listed on this page.');
      if (had) {
        if (newerText) aside = await keepFile(work, NEWER_FILE, cur.text, locks); // as the newer copy wrote it
        if (!prev || prev.text !== cur.text) await safeWrite(work, PREVIOUS_FILE, cur.text, prev ? prev.text : null, locks);
      }
      await safeWrite(work, 'progress.json', text, cur ? cur.text : null, locks);
    }
    const saved = topOrder(Object.assign({}, r.progress, { base: Object.assign({ id: saves[saves.length - 1], f: hashesOf(r.progress) }, seen ? { t: seen } : {}, r.progress.more ? { m: hashOf(r.progress.more) } : {}) }));
    let pages = 0, handins = 0;
    const failed = [], edited = [];
    // What the pages in the folders may still show: the state before this save, and the one before that when its pages failed.
    const olds = before ? [before] : [];
    const older = prev && importProgress(prev.text, idx);
    if (older && !older.error) olds.push(older.progress);
    // Only a page that is still as the app wrote it is replaced. One the learner changed stays, and the app's text goes into a
    // second file beside it (MF-50).
    const writePage = async function (dir, name, text, was, empty, at) {
      if (!text && !was.some(Boolean)) return 0;
      let old = await readText(dir, name);
      const mine = function (x) { return !x || !x.text.trim() || pageIsOurs(x.text) || x.text === text || was.some(function (y) { return y && (y === x.text || sameAsNow(y) === sameAsNow(x.text)); }); };
      // Everything in it was emptied: the page must not go on showing the old text.
      if (!text) { if (old && old.text.trim() && mine(old)) { const e = pageSeal(empty()); if (old.text !== e) await safeWrite(dir, name, e, old.text, locks); } return 0; }
      const seal = pageSeal(text);
      if (!mine(old)) {
        name = fromApp(name); old = await readText(dir, name);
        if (!mine(old)) throw Error('you changed both this file and the one the app wrote beside it, so neither was touched');
        edited.push(at + '/' + name);
      }
      if (!old || old.text !== seal) await safeWrite(dir, name, seal, old ? old.text : null, locks);
      return 1;
    };
    for (const m of idx.modules) {
      const at = handInFolder(m), tryIt = async function (name, f) { try { return await f(); } catch (e) { failed.push(at + (name ? '/' + name : '') + ' (' + String((e && e.message) || e).replace(/[.\s]+$/, '') + ')'); return 0; } };
      await tryIt('', async function () {
        const dir = await work.getDirectoryHandle(handInFolder(m), { create: true });
        pages += await tryIt(WORK_PAGE, function () { return writePage(dir, WORK_PAGE, moduleWorkPage(idx, saved, m), olds.map(function (p) { return moduleWorkPage(idx, p, m); }), function () { return moduleWorkPage(idx, saved, m, true); }, at); });
        handins += await tryIt(handinFile(m), function () { return writePage(dir, handinFile(m), handinMarkdown(idx, saved, m), olds.map(function (p) { return handinMarkdown(idx, p, m); }), function () { return handinMarkdown(idx, saved, m, true); }, at); });
      });
    }
    const problem = failed.slice(0, 5).join('; ') + (failed.length > 5 ? '; and ' + (failed.length - 5) + ' more' : '');
    return Object.assign({}, r, { progress: saved, folders: idx.modules.length - failed.filter(function (x) { return x.indexOf('/') < 0; }).length, unchanged: same, pages: pages, handins: handins, problem: problem, failed: failed, edited: edited, aside: aside });
  }
  function newerFile(f) { // newer: the page can ask whether to save all the same. Not for a file this copy cannot read at all
    const e = Error('My_Work\\progress.json was written by ' + (f.newer || 'a newer copy') + ', which is newer than this copy of the course. Nothing was written, so nothing in it gets lost. Save from the newer copy, or use Export progress file here and import it there.');
    if (f.newer && !f.error && !f.places) e.newer = f.newer; // with moved places there is no way on here: this copy's texts would get numbers of the newer one
    return e;
  }
  const NEWER_FILE = 'progress.from-newer-copy-'; // plus the date: a progress.json of a newer copy that this one then saved over
  async function keepFile(work, name, text, locks) { // under a name with the date that is still free; the same text only once
    for (let i = 1; ; i++) {
      const n = name + new Date().toISOString().slice(0, 10) + (i > 1 ? '-' + i : '') + '.json', x = await readText(work, n);
      if (!x) { await safeWrite(work, n, text, null, locks); return n; }
      if (x.text === text) return n;
    }
  }
  const CLEARED_FILE = 'progress.before-clear-'; // plus the date: the progress.json that was replaced after Clear
  // The first line of a page the app writes holds a short name for the rest of it. When the two no longer fit, the learner has
  // changed the page, and it is theirs. Git on Windows turns every line end into CR LF: no change.
  const PAGE_MARK = /<!-- Written by Save to course folder in the course app\.[^\n]*?\[check ([0-9a-f]{16})\] -->\n/;
  function pageSeal(text) {
    const line = '<!-- Written by Save to course folder in the course app. Change this file if you like: the app then keeps your version and writes its own beside it. [check ' + textId(text) + '] -->\n', top = /^<!DOCTYPE html>\n/.exec(text);
    return top ? top[0] + line + text.slice(top[0].length) : line + text;
  }
  function pageIsOurs(old) { const t = String(old).replace(/^\ufeff/, '').replace(/\r\n/g, '\n'), m = PAGE_MARK.exec(t); return !!m && textId(t.replace(PAGE_MARK, '')) === m[1]; }
  function fromApp(name) { return name.replace(/(\.[a-z]+)$/, '.from-app$1'); }
  // What the folder holds, before the first save after Clear: null, or how many lessons are read in it (MF-1504).
  async function folderLook(work, idx) {
    const cur = await readText(work, 'progress.json');
    if (!cur || !cur.text.trim()) return null;
    const f = importProgress(cur.text, idx);
    if (f.error || canon(Object.assign({}, f.progress, { settings: undefined })) === canon(emptyProgress())) return null;
    return { lessons: Object.keys(f.progress.lessons).filter(function (s) { return f.progress.lessons[s].read; }).length };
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
  // The first unread lesson: of the track the learner follows, otherwise of the whole course. Modules set aside are passed over.
  function nextLesson(idx, progress) {
    const tr = trackOf(idx, progress);
    for (const l of tr ? tr.lessons : idx.lessons) if (l.doc && !isRead(progress, l.slug) && !isAside(progress, l.module.number)) return l;
    return null;
  }
  // The main button of the Roadmap and of a followed track (January 1, 2027, MF-69). It always leads somewhere:
  // the next needed lesson; between two modules the Mission of the one just finished, with the next lesson beside it; when
  // no needed lesson is left, the first open Mission; then the portfolio and the capstones; then it says that all is done.
  // Optional lessons do not hold anything up, as in moduleState: they are named in the note. A followed track counts only
  // the Missions it keeps. Modules set aside are passed over.
  // Returns { kind, main: [route, label], also: [route, label] or null, lesson, module, optional: [unread optional lessons here] }.
  // A module's name inside a sentence. Module 0 is labeled "Start here", which reads as an order there.
  function moduleName(m) { return m.number === '0' ? 'Module 0 (' + m.title + ')' : m.label; }
  function nextStep(idx, progress) {
    const tr = trackOf(idx, progress), here = function (m) { return !isAside(progress, m.number); };
    const route = (tr ? tr.lessons : idx.lessons).filter(function (l) { return l.doc && here(l.module); });
    const unread = function (l) { return !isRead(progress, l.slug); };
    const at = route.findIndex(function (l) { return unread(l) && !l.optional; }), next = at < 0 ? null : route[at];
    const open = (tr ? tr.order : idx.modules).filter(function (m) { return m.mission.doc && here(m) && (!tr || tr.kept[m.number]) && missionStatus(progress, m.number).state !== 'handed in'; });
    // The module test belongs before the Mission, as on the last lesson's page. It is offered when its module's lessons are done.
    // A learner who passes it by has the Mission or the next lesson beside it, and the end names the tests not taken.
    const modules = idx.modules.filter(function (m) { return here(m) && (!tr || tr.modules[m.number]); });
    const noTest = modules.filter(function (m) { const sh = trackShare(idx, tr, m); return sh.all && !sh.few && !((progress.modules || {})[m.number] || {}).test && moduleState(idx, progress, m).lessonsDone; });
    const mission = function (m) { return ['mission/' + m.number, m.mission.title]; };
    const testOf = function (m) { return ['module/' + m.number + '/test', 'Continue: ' + (m.number === '0' ? 'Module 0' : m.label) + ' test']; };
    if (next) {
      let b = at - 1;
      while (b >= 0 && route[b].optional) b--;
      const optional = route.slice(b + 1, at).filter(unread), name = 'Lesson ' + next.number + ' ' + next.title, nextUp = ['lesson/' + next.slug, 'Next lesson: ' + name];
      const ready = open.filter(function (m) { return moduleState(idx, progress, m).lessonsDone; });
      const ended = b >= 0 && route[b].module !== next.module ? route[b].module : null, just = ended && ready.indexOf(ended) >= 0 ? ended : null;
      // A case comes after its lesson in a track, and after its module's Mission in the whole course. Like the test, it is
      // offered once: the learner who reads on passes it by, and the end names the cases left.
      // Until then the note names every case that can be taken now, also after lessons read out of order.
      const due = (b < 0 ? [] : tr ? route.slice(b, at).map(function (l) { return tr.caseAfter[l.slug]; }) : ended ? casesOf(idx, null, ended) : []).filter(function (c) { return c && !caseDone(idx, progress, c); })[0];
      const reached = (tr ? tr.cases : idx.cases || []).filter(function (c) {
        const m = idx.byModule[c.module], read = function (s) { return !idx.bySlug[s] || isRead(progress, s); };
        return here(m) && (tr ? read(c.tracks[tr.id]) : moduleState(idx, progress, m).lessonsDone) && c.needs.every(read) && !caseDone(idx, progress, c);
      });
      const others = reached.filter(function (c) { return c !== due; });
      const caseTo = due ? ['case/' + due.id, 'Case: ' + due.org] : null;
      const started = route.some(function (l) { return !unread(l); });
      if (ended && noTest.indexOf(ended) >= 0) return { kind: 'test', main: testOf(ended), also: just ? mission(just) : nextUp, more: just ? nextUp : null, lesson: next, module: ended, optional: optional, cases: reached };
      if (just) return { kind: 'mission', main: ['mission/' + just.number, 'Continue: ' + just.mission.title], also: nextUp, lesson: next, module: just, optional: optional, cases: reached };
      if (due) return { kind: 'case', main: [caseTo[0], 'Continue: ' + caseTo[1]], also: nextUp, lesson: next, module: route[b].module, optional: optional, cases: others };
      return { kind: 'lesson', main: ['lesson/' + next.slug, (started ? 'Continue: ' : 'Start: ') + name], also: ready.length ? [mission(ready[0])[0], ready[0].mission.title + ' is still open'] : null, lesson: next, module: next.module, optional: optional, cases: reached };
    }
    const optional = route.filter(unread);
    const noCase = (tr ? tr.cases : idx.cases || []).filter(function (c) { return here(idx.byModule[c.module]) && !caseDone(idx, progress, c); });
    if (open.length && noTest.indexOf(open[0]) >= 0) return { kind: 'test', main: testOf(open[0]), also: mission(open[0]), lesson: null, module: open[0], optional: optional, open: open.length, noCase: noCase };
    if (open.length) return { kind: 'mission', main: ['mission/' + open[0].number, 'Continue: ' + open[0].mission.title], also: null, lesson: null, module: open[0], optional: optional, open: open.length, noCase: noCase };
    // what the portfolio still misses: the track's own project, or every capstone. A portfolio package is finished work, so
    // it never holds up a learner of the whole course (MF-8).
    const t = tr && idx.C.tracks.filter(function (x) { return x.id === tr.id; })[0], pr = t && t.project;
    const fresh = idx.capstones.filter(function (c) { return !c.pack; }), range = function (c) { return c.sections.length > 0; };   // the range asks for every Mission: last
    const goals = !tr ? fresh.filter(function (c) { return !range(c); }).concat(fresh.filter(range)) : pr.capstone ? idx.capstones.filter(function (c) { return c.number === 'c' + pr.capstone; })
      : (pr.missions || []).map(function (n) { return idx.byModule[n]; }).filter(function (m) { return m && m.mission.doc && here(m); });
    // Missions of the track's project in a module set aside, without a write-up marked ready: then the project is not ready.
    const away = tr && !pr.capstone ? (pr.missions || []).map(function (n) { return idx.byModule[n]; }).filter(function (m) { return m && m.mission.doc && !here(m) && !writeupOf(progress, m.number).ready; }) : [];
    const testBeside = noTest.length ? ['module/' + noTest[0].number + '/test', (noTest[0].number === '0' ? 'Module 0' : noTest[0].label) + ' test'] : null;
    const left = goals.filter(function (g) { return !writeupOf(progress, g.number).ready; })[0];
    if (left) return { kind: 'portfolio', main: ['portfolio', 'Next: your portfolio'], also: left.cap ? [docRoute(left.doc), left.title.indexOf(left.label) === 0 ? left.title : left.label + ': ' + left.title] : ['writeup/' + left.number, 'Write up ' + left.mission.title], lesson: null, module: null, optional: optional, goal: left, noTest: noTest, noCase: noCase, more: testBeside };
    return { kind: 'done', main: ['portfolio', 'Open your portfolio'], also: testBeside || (tr ? ['tracks', 'See the other tracks'] : null), lesson: null, module: null, optional: optional, project: !goals.length && !away.length ? 'none' : !away.length ? 'ready' : goals.length ? 'part' : 'aside', away: away, noTest: noTest, noCase: noCase };
  }
  function stepButtons(step) { return link(step.main[0], esc(step.main[1]), 'btn primary') + [step.also, step.more].map(function (x) { return x ? link(x[0], esc(x[1]), 'btn') : ''; }).join(''); }
  // One line under the buttons: why this step, and what is passed over.
  function stepNote(idx, progress, step) {
    const tr = trackOf(idx, progress), where = tr ? 'on your track' : 'in the course', o = step.optional, out = [];
    const aside = idx.modules.filter(function (m) { return isAside(progress, m.number) && (!tr || tr.modules[m.number]); });
    if (step.kind === 'test') out.push((step.lesson ? 'You have read the lessons of ' + esc(moduleName(step.module)) + '.' : 'No needed lesson is left ' + where + '. ' + plural(step.open, 'Mission is', 'Missions are') + ' still open.') +
      ' The module test shows what stuck. Nothing depends on it, so you can pass it by.');
    else if (step.kind === 'case') out.push('A case is a short problem at an organization you have not met, without steps or hints at the method. You write your answer first; then the key opens. You can pass it by: it stays under ' + link('cases', 'Cases') + '.');
    else if (step.kind === 'mission' && step.lesson) out.push('You have read the lessons of ' + esc(moduleName(step.module)) + '. Its Mission is the hands-on part.');
    else if (step.kind === 'mission') out.push('No needed lesson is left ' + where + '. ' + plural(step.open, 'Mission is', 'Missions are') + ' still open.');
    else if (step.kind === 'portfolio') out.push('No needed lesson or Mission is left ' + where + '. Now turn your work into write-ups.' + (step.goal.number === 'c7' ? ' The Northstar range (Capstone 7) runs only from the release ZIP: a copy from GitHub&#39;s Code button does not have its <code>range</code> folder.' : ''));
    else if (step.kind === 'done') {
      const gone = step.away.length, kept = step.project === 'ready' ? ', and ' + (tr ? 'its project is' : 'every capstone is') + ' marked ready' : '';
      out.push((gone ? '<b>Almost done:</b>' : step.noTest.length || (step.noCase || []).length ? '<b>The needed work is done:</b>' : '<b>You are done:</b>') + ' no needed lesson or Mission is left ' + where + kept + '.' +
        (gone ? ' But its project is set aside' + (step.project === 'part' ? ' in part' : '') + ': there is no finished write-up for ' + step.away.map(function (m) { return link('module/' + m.number, esc(moduleName(m))); }).join(' and ') + '. Bring ' + (gone === 1 ? 'that module' : 'those modules') + ' back to finish the project.'
          : ' Publish your portfolio and keep it up to date.'));
    }
    const nt = step.noTest || [];
    if (nt.length) out.push((nt.length === 1 ? 'One module test is' : nt.length + ' module tests are') + ' not taken: ' + nt.slice(0, 6).map(function (m) { return link('module/' + m.number + '/test', esc(moduleName(m))); }).join(', ') + (nt.length > 6 ? ' and ' + (nt.length - 6) + ' more, marked on the roadmap' : '') + '.');
    const cs = step.cases || [];
    if (cs.length) out.push((step.kind === 'case' ? 'Also open: ' : cs.length === 1 ? 'A case without steps that you can take now: ' : 'Cases without steps that you can take now: ') + cs.map(function (c) { return link('case/' + c.id, esc(c.org)); }).join(', ') + '.');
    const nc = step.noCase || [];
    if (nc.length) out.push((nc.length === 1 ? 'One case is' : nc.length + ' cases are') + ' not handed in: ' + nc.map(function (c) { return link('case/' + c.id, esc(c.org)); }).join(', ') + '.');
    if (o.length) out.push((o.length === 1 ? 'Optional and still unread: ' : plural(o.length, 'optional lesson') + ' still unread, the first is ') + link('lesson/' + o[0].slug, 'Lesson ' + esc(o[0].number + ' ' + o[0].title)) + '.');
    if (aside.length) out.push('Set aside: ' + aside.map(function (m) { return link('module/' + m.number, esc(moduleName(m))); }).join(', ') + '. Continue passes ' + (aside.length === 1 ? 'it' : 'them') + ' over; undo it on the module&#39;s page.');
    return out.length ? '<p class="small step-note">' + out.join(' ') + '</p>' : '';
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
  function caseTime(list) { return list.reduce(function (a, c) { return [a[0] + c.minutes[0], a[1] + c.minutes[1]]; }, [0, 0]); }
  function addTime(a, b) { return [a[0] + b[0], a[1] + b[1]]; }
  // What is left to do on the followed track, or in the whole course
  function routeLeft(idx, progress, lessons, modules, cases) {
    return { lessons: sumMinutes(lessons.filter(function (l) { return !isRead(progress, l.slug) && !isAside(progress, l.module.number); })),
      missions: missionTime(modules.filter(function (m) { return m.mission.doc && !isAside(progress, m.number) && missionStatus(progress, m.number).state !== 'handed in'; })),
      cases: caseTime(cases.filter(function (c) { return !isAside(progress, c.module) && !caseDone(idx, progress, c); })) };
  }
  // Hours a week into calendar time. The short end is the printed times alone; the long end adds half again for review, repeats
  // and labs that go wrong. That half is a judgment, and the page says so.
  const REVIEW = 1.5, WEEKS_A_MONTH = 52 / 12;
  function paceOf(progress) { return ((progress && progress.settings) || {}).pace || PACE_DEFAULT; }
  function calendar(route, pace) {
    const work = addTime(route.missions, route.cases || [0, 0]);
    const months = [route.lessons + work[0], (route.lessons + work[1]) * REVIEW].map(function (min) { return min / 60 / pace / WEEKS_A_MONTH; });
    if (months[1] < 1) return 'less than a month';
    if (months[0] < 24) return Math.max(1, Math.round(months[0])) + ' to ' + Math.ceil(months[1]) + ' months';
    return months.map(function (x) { return (Math.round(x / 6) / 2).toString(); }).join(' to ') + ' years';
  }
  function paceField(progress) {
    return '<p><label>Hours a week I have for this: <input type="number" class="pace" min="1" max="' + PACE_MAX + '" step="1" inputmode="numeric" data-action="pace" value="' + paceOf(progress) + '"></label></p>';
  }
  const PACE_NOTE = '<p class="small">These are estimates. Nobody has been timed. The shorter time is the lessons, Missions and cases alone. The longer one adds half again, our guess, for review, repeats and labs that go wrong. Capstones and exam study come on top.</p>';
  function paceTable(idx, progress) {
    const pace = paceOf(progress), mine = trackOf(idx, progress);
    const rows = (idx.C.tracks || []).map(function (x) {
      const tr = mine && mine.id === x.id ? mine : idx.tracks[x.id];
      return [link('tracks/' + x.id, esc(x.title)), { lessons: tr.minutes, missions: missionTime(idx.modules.filter(function (m) { return tr.kept[m.number]; })), cases: caseTime(tr.cases) }];
    }).concat([['The whole course', { lessons: sumMinutes(idx.lessons), missions: missionTime(idx.modules), cases: caseTime(idx.cases || []) }]]);
    return '<table><thead><tr><th scope="col">Route</th><th scope="col">Lessons</th><th scope="col">Missions</th><th scope="col">Cases</th><th scope="col">At ' + plural(pace, 'hour') + ' a week</th></tr></thead><tbody>' +
      rows.map(function (x) { return '<tr><th scope="row">' + x[0] + '</th><td>' + plural(Math.round(x[1].lessons / 60), 'hour') + '</td><td>' + hourRange(x[1].missions) + '</td><td>' + (x[1].cases[1] ? hourRange(x[1].cases) : 'none') + '</td><td>' + calendar(x[1], pace) + '</td></tr>'; }).join('') +
      '</tbody></table>';
  }
  function paceCard(idx, progress) {
    return '<section class="card" id="pace" data-open><h2>How long will it take?</h2>' + paceField(progress) + '<div data-pace-out="table">' + paceTable(idx, progress) + '</div>' +
      PACE_NOTE + '<p class="small">With under about 10 hours a week, take one track first and add single modules afterward.</p></section>';
  }
  function paceLeft(idx, progress) {
    const tr = trackOf(idx, progress), left = tr ? routeLeft(idx, progress, tr.lessons, idx.modules.filter(function (m) { return tr.kept[m.number]; }), tr.cases) : routeLeft(idx, progress, idx.lessons, idx.modules, idx.cases || []);
    const what = [left.lessons ? 'about ' + plural(Math.max(1, Math.round(left.lessons / 60)), 'hour') + ' of lessons' : '', left.missions[1] ? hourRange(left.missions) + ' of Missions' : '', left.cases[1] ? hourRange(left.cases) + ' of cases' : ''].filter(Boolean);
    const aside = idx.modules.filter(function (m) { return isAside(progress, m.number) && (!tr || tr.modules[m.number]); }).length;
    return '<p>' + (tr ? 'In your ' + esc(tr.title) + ' track: ' : 'In the whole course: ') +
      (what.length ? what.slice(0, -1).join(', ') + (what.length > 1 ? ' and ' : '') + what[what.length - 1] + '. At ' + plural(paceOf(progress), 'hour') + ' a week that is ' + calendar(left, paceOf(progress)) + '.' : aside ? 'nothing.' : 'every lesson is read and every Mission and case handed in.') +
      (aside ? ' ' + plural(aside, 'module') + ' you set aside ' + (aside === 1 ? 'is' : 'are') + ' not counted here.' : '') + '</p>';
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
    const aside = isAside(progress, m.number), complete = lessonsDone && (!needed || handed) && !aside, part = total < m.lessons.length;
    // What was done, in plain words (MF-100): the module test counts toward nothing, so the words say when it was not taken.
    const test = ((progress.modules || {})[m.number] || {}).test, hasTest = Array.isArray(m.test) && m.test.length > 0;
    const pill = aside ? ['set aside', 'muted'] : complete ? [(part ? 'Track lessons read' : read < total ? 'Needed lessons read' : 'Lessons read') + (needed ? ', Mission handed in' : '') + (!hasTest ? '' : test ? ', test ' + scoreShort(test) : ', test not taken'), hasTest && !test ? 'next' : test && test.last < GOOD_SCORE ? 'muted' : 'ok'] : lessonsDone ? ['Lessons done, Mission open', 'next']
      : handed ? ['Mission handed in', 'ok'] : tr && !inTrack ? ['not in your track', 'muted'] : null;
    return { track: inTrack ? tr : null, outside: !!tr && !inTrack, lessons: lessons, read: read, total: total, pct: total ? Math.round(100 * read / total) : 0,
      minutes: lessons.reduce(function (a, l) { return a + (l.minutes || 0); }, 0), mission: mission, needed: needed, lessonsDone: lessonsDone, complete: complete, aside: aside, pill: pill };
  }
  // The module before (dir -1) or after (dir 1) this one: in the followed track when it covers this module, else in the course.
  function moduleBeside(idx, progress, n, dir) {
    const tr = trackOf(idx, progress);
    const list = tr && tr.modules[n] ? tr.order : idx.modules;
    return list[list.indexOf(idx.byModule[n]) + dir] || null;
  }
  function nextModule(idx, progress, n) { // the way on after a Mission or checkpoint passes over modules set aside
    let m = moduleBeside(idx, progress, n, 1);
    while (m && isAside(progress, m.number)) m = moduleBeside(idx, progress, m.number, 1);
    return m;
  }
  // How much of a module test a followed track teaches. Under half, its Mission stays the main button (MF-74). Half is a judgment.
  function trackShare(idx, tr, m) {
    const q = (moduleBlock(idx, m.number) || { items: [] }).items, n = q.filter(function (x) { return !tr || tr.set[x.lesson]; }).length;
    return { all: q.length, held: n, few: n * 2 < q.length };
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
    const has = own(idx.C.quizzes || {}, slug) && own(idx.bySlug, slug), q = has && idx.C.quizzes[slug], l = has && idx.bySlug[slug], out = [];
    if (!q || !l) return out;
    (l.concepts || []).forEach(function (c, i) { if (q.sections && q.sections[c]) out.push({ id: 'q|' + slug + '|s|' + i, kind: 'section', key: c, items: q.sections[c] }); });
    Object.keys(q.tryit || {}).forEach(function (k, i) { out.push({ id: 'q|' + slug + '|t|' + i, kind: 'tryit', key: k, items: q.tryit[k] }); });
    return out;
  }
  function moduleBlock(idx, n) {
    const m = idx.byModule[n];
    if (!m || !Array.isArray(m.test) || !m.test.length) return null;
    const need = m.test.filter(function (q) { return !(idx.bySlug[q.lesson] || {}).optional; });
    return { id: 'm|' + n, kind: 'test', key: 'Module test', items: need.length ? need : m.test, evidence: m.testEvidence };
  }
  // The questions of a module test on optional lessons: a form and a score of their own (MF-144). null when there are none.
  function moduleExtra(idx, n) {
    const m = idx.byModule[n], main = moduleBlock(idx, n), rest = main ? m.test.filter(function (q) { return main.items.indexOf(q) < 0; }) : [];
    return rest.length ? { id: 'm|' + n + '|x', kind: 'test', key: 'Questions on optional lessons', items: rest, evidence: m.testEvidence } : null;
  }
  // Looking back (MF-114): a few questions on lessons of earlier modules, with a result of their own that is not stored as a score.
  function moduleReview(idx, n) {
    const q = (idx.byModule[n] || {}).testReview;
    return q && q.length ? { id: 'm|' + n + '|r', kind: 'review', key: 'From earlier modules', items: q } : null;
  }
  // The questions of a looking-back part that fit the learner's track, as numbers; without a track all of them.
  function reviewShown(idx, progress, b) {
    const tr = trackOf(idx, progress);
    return b.items.map(function (q, i) { return !tr || tr.set[q.lesson] ? i : -1; }).filter(function (i) { return i >= 0; });
  }
  function checkpointBlock(idx, k) {
    const c = (idx.byCheckpoint || {})[k];
    return c && Array.isArray(c.questions) && c.questions.length ? { id: 'c|' + c.number, kind: 'test', key: 'Checkpoint ' + c.number, items: c.questions, evidence: c.evidence } : null;
  }
  // ---- Unguided cases. The page and the key come from _authoring/cases/. The key travels encoded (caselib.py), so that it
  // does not stand in plain sight in the data or the repository. It is a lid, not a safe: these lines open it.
  const CASE_VERDICTS = ['Somebody did something they were not allowed to do.', 'Something is broken or set up wrong. Nothing here shows that somebody caused it to do harm.',
    'Nothing is wrong. Everything that stands out has an ordinary reason that the evidence shows.', 'The evidence does not decide between these.'];
  const CASE_BOXES = [['found', 'What did you find? Tie every statement to the evidence, with times in UTC where there are any.'], ['affected', 'Who or what is affected, and how far does it go?'],
    ['cleared', 'What looks wrong here but is not? Say for each thing how you know.'], ['unknown', 'What can this evidence not tell you, and what would settle it?'],
    ['next', 'What should happen now, in which order, and who has to decide?']];
  const CASE_QUESTION = 'Which of these fits the evidence best?';
  function openKey(id, text) {
    const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', s = String(text).replace(/=+$/, '');
    let x = 7, bits = 0, n = 0, out = '';
    for (let i = 0; i < id.length; i++) x = (x * 31 + id.charCodeAt(i)) % 65521;
    for (let i = 0; i < s.length; i++) {
      bits = ((bits << 6) | abc.indexOf(s.charAt(i))) & 0xffffff; n += 6;
      if (n >= 8) { n -= 8; x = (x * 75 + 74) % 65537; out += '%' + (256 + (((bits >> n) & 255) ^ (x & 255))).toString(16).slice(1); }
    }
    return JSON.parse(decodeURIComponent(out));
  }
  function caseKey(idx, id) {
    const all = idx.caseKeys = idx.caseKeys || {};
    return own(all, id) ? all[id] : (all[id] = openKey(id, idx.byCase[id].key));
  }
  function caseBlock(idx, id) {
    if (!own(idx.byCase || {}, id)) return null;
    const k = caseKey(idx, id);
    return { id: 'u|' + id, kind: 'case', key: idx.byCase[id].title, items: [{ type: 'choice', prompt: CASE_QUESTION, options: CASE_VERDICTS, answer: k.verdict, explanation: k.verdict_why }].concat(CASE_BOXES.map(function (x) {
      return { type: 'self', prompt: x[1], expected: k.answers[x[0]].expected, explanation: k.answers[x[0]].explanation }; })) };
  }
  function caseState(idx, progress, c) { // 'handed in', 'started' or 'open'
    const st = blockState(idx, progress, questionsOf(idx, 'case:' + c.id).blocks[0]);
    return st.done ? 'handed in' : Object.keys(st.resp).some(function (i) { return String(st.resp[i]).trim(); }) ? 'started' : 'open';
  }
  function caseDone(idx, progress, c) { return caseState(idx, progress, c) === 'handed in'; }
  function casesOf(idx, tr, m) { return (tr ? tr.cases : idx.cases || []).filter(function (c) { return c.module === m.number; }); }
  // What of the key's facts the learner's own words name. A search for words, so it can miss a good sentence: it never grades.
  function factsNamed(key, texts) {
    const all = texts.join('\n').toLowerCase().replace(/[\u2018\u2019]/g, "'").replace(/[\u201c\u201d]/g, '"').replace(/[\u2010-\u2015]/g, '-');
    return key.facts.map(function (f) { return { say: f.say, named: f.find.every(function (x) { return new RegExp(x).test(all); }) }; });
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
  // extra: of the questions on optional lessons. split: this module has such questions, and they are not in this score.
  function setTestScore(progress, n, value, nowIso, extra, split, rev) { // rev: the day the test's questions were written again
    const out = copyProgress(progress), cur = Object.assign({}, out.modules[n] || {}), f = extra ? 'extra' : 'test';
    cur[f] = nextScore(cur[f], value, nowIso);
    if (!extra && (split || rev)) { cur.since = (cur.rev || '') === (rev || '') ? Math.max(cur.since || 0, value) : value; if (rev) cur.rev = rev; else delete cur.rev; }
    out.modules[n] = inOrder(cur, MODULE_ORDER);
    return out;
  }
  // The questions of a lesson, a module test or a checkpoint with the keys their answers are stored under.
  function scopeOf(id) { const p = String(id).split('|'); return p[0] === 'm' ? 'module:' + p[1] : p[0] === 'c' ? 'checkpoint:' + p[1] : p[0] === 'u' ? 'case:' + p[1] : p[1]; }
  function excerptOf(b, it) { return it.evidence && own(b.evidence || {}, it.evidence) ? b.evidence[it.evidence] : null; }
  function questionsOf(idx, scope) {
    const all = idx.questions = idx.questions || {};
    if (own(all, scope)) return all[scope];
    const p = String(scope).split(':'), one = p[0] === 'module' ? [moduleBlock(idx, p[1]), moduleExtra(idx, p[1]), moduleReview(idx, p[1])] : p[0] === 'checkpoint' ? [checkpointBlock(idx, p[1])] : p[0] === 'case' ? [caseBlock(idx, p[1])] : [];
    const blocks = p.length > 1 ? one.filter(Boolean) : lessonBlocks(idx, scope), out = { blocks: blocks, keys: {}, byKey: {} };
    blocks.forEach(function (b) {
      out.keys[b.id] = b.items.map(function (it) {
        const h = hashOf([it.type, it.prompt, it.options || ''].concat(excerptOf(b, it) ? [excerptOf(b, it).text] : []));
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
    const need = b.kind === 'review' ? reviewShown(idx, progress, b) : null; // looking back: done when the questions of the learner's track are
    keys.forEach(function (k, i) { const e = own(saved, k) ? saved[k] : null; if (e) resp[i] = e.t === undefined ? e.v : e.t; if ((!e || !e.d) && (!need || need.indexOf(i) >= 0)) done = false; });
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
  function unanswered(b, resps) { // numbers of the questions without an answer; a self-check may stay empty, a box of a case may not
    return b.items.map(function (it, i) { return (it.type === 'self' ? b.kind !== 'case' || String((resps || {})[i] || '').trim() : gradeItem(it, (resps || {})[i]).answered) ? -1 : i; }).filter(function (i) { return i >= 0; });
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
  function lessonResult(idx, p, scope, one) { // percent correct over all graded blocks, or null while one is open; one: of this block only
    const states = questionsOf(idx, scope).blocks.filter(one ? function (x) { return x.id === one; } : isGraded).map(function (x) { return blockState(idx, p, x); });
    if (!states.length || states.some(function (st) { return !st.done; })) return null;
    return percent(states.reduce(function (n, st) { return n + st.score.correct; }, 0), states.reduce(function (n, st) { return n + st.score.total; }, 0));
  }
  // Submits one block and stores its answers. A module test or checkpoint saves its score on every submit. A lesson's score
  // is saved once every block with auto-graded questions has been submitted, on whatever day, then again on each later
  // submit: auto-graded answers correct over the whole lesson. Format checks and self-checks never count.
  // ui.scored: the lessons whose score was saved in this visit; redoing a block then is not another attempt.
  function submitBlock(idx, progress, ui, id, resps, nowIso) {
    const b = blockOf(idx, id), scope = scopeOf(id), kind = String(id).charAt(0), arg = String(id).split('|')[1];
    if (!b || (b.kind === 'case' && unanswered(b, resps).length)) return { progress: progress, saved: null, remaining: 0 }; // the key opens after the answer, never before
    const seen = b.kind === 'review' ? reviewShown(idx, progress, b) : null; // what the track hides stays as it is
    const p = changeAnswers(idx, progress, b, function (k, it, i, e) { return seen && seen.indexOf(i) < 0 ? e : answerEntry(it, (resps || {})[i], true); });
    if (b.kind === 'case' || b.kind === 'review') return { progress: p, saved: null, remaining: 0 };   // no score: a key to compare with, not a grade
    const left = questionsOf(idx, scope).blocks.filter(function (x) { return kind === 'q' && isGraded(x) && !blockState(idx, p, x).done; }).length;
    if (left || !isGraded(b)) return { progress: p, saved: null, remaining: left };
    const v = lessonResult(idx, p, scope, kind === 'q' ? null : b.id), done = ui.scored = ui.scored || {}, again = !!done[scope];
    done[scope] = true;
    return { progress: kind === 'm' ? setTestScore(p, arg, v, nowIso, /\|x$/.test(b.id), !!moduleExtra(idx, arg), idx.byModule[arg].testRevised) : kind === 'c' ? setCheckpointScore(p, arg, v, nowIso) : setQuizScore(p, arg, v, nowIso, again), saved: v, remaining: 0 };
  }
  const BOX_LABEL = {
    choice: ['auto', 'Auto-graded'], fill: ['auto', 'Auto-graded'],
    format: ['format', 'Format check only: the shape is checked, not the value. Not scored.'],
    self: ['self', 'Self-check: compare with the answer shown after you check. Not scored.']
  };
  function lessonOf(idx, it) { return it.lesson && idx && own(idx.bySlug, it.lesson) ? idx.bySlug[it.lesson] : null; }
  function lessonName(l) { return 'Lesson ' + l.number + ': ' + l.title; }
  function quizFeedback(it, r, idx) {
    const l = lessonOf(idx, it);
    let h;
    if (it.type === 'choice') h = r.correct ? '<p class="fb ok">Correct.</p>' : '<p class="fb no">' + (r.answered ? 'Not quite.' : 'Not answered.') + ' Answer: ' + esc(it.options[it.answer]) + '</p>';
    else if (it.type === 'fill') h = r.correct ? '<p class="fb ok">Correct.</p>' : '<p class="fb no">' + (r.answered ? 'Not quite.' : 'Not answered.') + ' Accepted: ' + esc(it.accepted.join(' / ')) + '</p>';
    else if (it.type === 'format') h = '<p class="fb ' + (r.formatOk ? 'ok">Format looks right (the value itself is not checked).' : 'no">That does not match the expected format. Example: ' + esc(it.example)) + '</p>';
    else h = '<p class="fb self">Compare with: ' + esc(it.expected) + '</p>';
    return h + '<p class="explain">' + esc(it.explanation) + '</p>' + (l ? '<p class="small taught">Taught in ' + link('lesson/' + l.slug, esc(lessonName(l))) + '</p>' : '');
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
  // On a retry of a test or checkpoint the questions come in another order (MF-103). tries: the attempts saved so far. The
  // order holds until the next submit, also after a reload. Each question keeps its own number (data-i), so nothing else changes.
  function questionOrder(block, done, tries) {
    const n = Math.max(0, (tries || 0) - (done ? 1 : 0));
    const units = []; // the questions of one excerpt stay together
    block.items.forEach(function (it, i) { if (i && it.evidence && it.evidence === block.items[i - 1].evidence) units[units.length - 1].push(i); else units.push([i]); });
    return (n && block.kind === 'test' ? optionOrder(block.id + '#' + n, units.length) : units.map(function (_, i) { return i; }))
      .reduce(function (a, u) { return a.concat(units[u]); }, []);
  }
  // Only the questions that were missed, as practice: no score and no answer is saved. list: their numbers in the test.
  function practiceBlock(b, list) { return { id: b.id + '|p', kind: 'practice', key: 'Practice', evidence: b.evidence, items: list.map(function (i) { return b.items[i]; }) }; }
  function missedOf(st) { return st.done ? st.score.results.map(function (r, i) { return r.graded && !r.correct ? i : -1; }).filter(function (i) { return i >= 0; }) : []; }
  function practicePart(ctx, b) { // under a submitted test, while the learner practices
    const x = ((ctx.ui || {}).practice || {})[b.id];
    if (!x) return '';
    const pb = practiceBlock(b, x.list);
    return '<div class="practice" id="practice"><h3>Only the ones you missed</h3><p class="small">Practice: nothing here is saved, and your score stays as it is.</p>' +
      quizBlock(pb, x.done ? { resp: x.resp, done: true, score: scoreBlock(pb.items, x.resp) } : { resp: x.resp }, ctx.idx) + '</div>';
  }
  function lines(s) { return esc(s).replace(/\n/g, '<br>'); }
  // A case as a form. Before the answer is handed in, nothing of the key is on the page. Afterward each box stands beside the key.
  function caseForm(block, st, key) {
    const resp = st.resp || {}, done = !!st.done, id = esc(block.id);
    let h = '<form class="quiz case-form' + (done ? ' done' : '') + '" data-quiz="' + id + '" novalidate>';
    block.items.forEach(function (it, i) {
      const attrs = ' data-q="' + id + '" data-i="' + i + '"', val = resp[i] === undefined ? '' : String(resp[i]);
      h += '<fieldset class="qitem"><legend id="case-q' + i + '">' + (i + 1) + '. ' + esc(it.prompt) + '</legend>';
      if (it.type === 'choice') {
        h += it.options.map(function (o, j) { return '<label class="opt"><input type="radio" name="' + id + '|' + i + '" value="' + j + '"' + attrs + (val === String(j) ? ' checked' : '') + (done ? ' disabled' : '') + '> ' + esc(o) + '</label>'; }).join('');
        if (done) h += '<div class="case-key"><p>' + (val === String(it.answer) ? '<b>The key reads it the same way.</b>' : '<b>The key reads it differently:</b> ' + esc(it.options[it.answer])) + '</p><p>' + lines(it.explanation) + '</p></div>';
      } else {
        h += '<textarea rows="' + (done ? 5 : 7) + '" maxlength="' + MAX_ANSWER + '"' + attrs + ' aria-labelledby="case-q' + i + '"' + (done ? ' readonly' : '') + '>' + esc(val) + '</textarea>' +
          (done ? '<div class="case-key"><p><b>One sound answer</b></p><p>' + lines(it.expected.replace(/([.:)]) (?=[1-9]\.? [A-Z])/g, '$1\n')) + '</p><p class="small">' + lines(it.explanation) + '</p></div>' : '');
      }
      h += '</fieldset>';
    });
    if (!done) return h + '<p class="small">Saved as you type, up to ' + MAX_ANSWER + ' characters in a box. Every box needs an answer before the key opens. If you don&#39;t know, write what you would look at.</p>' +
      '<p class="actions"><button type="button" class="btn primary" data-action="quiz-submit" data-quiz="' + id + '">Hand in and open the key</button></p></form>';
    const facts = factsNamed(key, block.items.map(function (it, i) { return it.type === 'self' ? String(resp[i] || '') : ''; })), n = facts.filter(function (f) { return f.named; }).length;
    return h + '<p class="qscore">Handed in. Your answer has words for ' + n + ' of the ' + facts.length + ' facts that the key rests on.</p>' +
      '<ul class="case-facts">' + facts.map(function (f) { return '<li class="' + (f.named ? 'ok' : '') + '">' + badge(f.named ? 'words found' : 'not found', f.named ? 'ok' : 'muted') + ' ' + esc(f.say) + '</li>'; }).join('') + '</ul>' +
      '<p class="small">This only looks for words, so it can miss a fact that you put differently, and it can count one that you got wrong or denied. It is not a grade. Read your answer beside the key and judge for yourself.</p>' +
      (key.also_right ? '<h3>Other answers that hold up</h3><p>' + lines(key.also_right) + '</p>' : '') +
      '<h3>Where does your answer stand?</h3><ul>' + key.levels.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul>' +
      '<p class="actions"><button type="button" class="btn" data-action="quiz-reset" data-quiz="' + id + '">Change my answer</button></p></form>';
  }
  // The excerpt above the questions that read it (MF-118). The box scrolls sideways on a narrow screen, so the keyboard can reach it.
  function excerptId(block, it) { return 'excerpt-' + (block.id + '-' + it.evidence).replace(/[^A-Za-z0-9-]/g, '-'); }
  function excerptBox(ev, from, to, id) {
    return '<div class="excerpt"><p class="excerpt-head" id="' + esc(id) + '" tabindex="-1"><b>' + esc(ev.title) + '</b> <span class="small">' + (from === to ? 'Read this for question ' + from + '.' : 'Read this for questions ' + from + ' to ' + to + '.') + '</span></p>' +
      '<pre tabindex="0" role="region" aria-label="' + esc('Evidence: ' + ev.title) + '">' + esc(ev.text) + '</pre></div>';
  }
  // The lessons of the missed questions, each once (MF-1594).
  function missedLessons(block, st, idx) {
    const seen = {}, out = [];
    missedOf(st).forEach(function (i) { const l = lessonOf(idx, block.items[i]); if (l && !own(seen, l.slug)) { seen[l.slug] = true; out.push('<li>' + link('lesson/' + l.slug, esc(lessonName(l))) + '</li>'); } });
    return out.length ? '<p>You missed questions from ' + (out.length === 1 ? 'this lesson' : 'these lessons') + ':</p><ul class="missed-lessons">' + out.join('') + '</ul>' : '';
  }
  // Pure: one block as a form. Explanations, answers and the lesson of a question appear only after the block is submitted
  // (st.done). only: the numbers of the questions to show and count; without it all of them.
  function quizBlock(block, st, idx, tries, only) {
    st = st || {};
    const resp = st.resp || {}, done = !!st.done, labels = block.kind === 'tryit';
    let h = '<form class="quiz' + (done ? ' done' : '') + '" data-quiz="' + esc(block.id) + '" novalidate>';
    const order = questionOrder(block, done, tries).filter(function (i) { return !only || only.indexOf(i) >= 0; });
    order.forEach(function (i, at) {
      const it = block.items[i], ev = excerptOf(block, it);
      if (ev && (!at || block.items[order[at - 1]].evidence !== it.evidence)) {
        let to = at;
        while (to + 1 < order.length && block.items[order[to + 1]].evidence === it.evidence) to++;
        h += excerptBox(ev, at + 1, to + 1, excerptId(block, it));
      }
      const r = done ? st.score.results[i] : null, attrs = ' data-q="' + esc(block.id) + '" data-i="' + i + '"', val = resp[i] === undefined ? '' : String(resp[i]);
      const from = it.again ? ' <span class="meta">(review: a lesson asked this too)</span>' : '';
      h += '<fieldset class="qitem"' + (ev ? ' aria-describedby="' + esc(excerptId(block, it)) + '"' : '') + '><legend>' + (at + 1) + '. ' + esc(it.prompt) + from + '</legend>';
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
      if (r) h += quizFeedback(it, r, idx);
      h += '</fieldset>';
    });
    if (done) {
      const s = !only ? st.score : only.reduce(function (a, i) { const x = st.score.results[i]; if (x.graded) { a.total++; if (x.correct) a.correct++; } return a; }, { correct: 0, total: 0 });
      h += '<p class="qscore">' + (s.total ? s.correct + ' of ' + plural(s.total, 'auto-graded answer') + ' correct (' + percent(s.correct, s.total) + '%).' : 'Nothing in this block is auto-graded.') + '</p>' + (block.kind === 'test' ? missedLessons(block, st, idx) : '') +
        (block.kind === 'practice' ? '<p class="actions"><button type="button" class="btn" data-action="practice-again" data-quiz="' + esc(block.id) + '">Practice again</button><button type="button" class="btn" data-action="practice-end" data-quiz="' + esc(block.id) + '">Close the practice</button></p>' :
        '<p class="actions"><button type="button" class="btn" data-action="quiz-reset" data-quiz="' + esc(block.id) + '">Try again</button>' +
        (block.kind === 'test' && missedOf(st).length ? '<button type="button" class="btn" data-action="quiz-missed" data-quiz="' + esc(block.id) + '">Only the ones I missed</button>' : '') + '</p>');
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
  // A module test taken before January 2, 2027 held the questions on optional lessons too. Its score says so (MF-144).
  function splitNote(m, n, revised) { // m: the module's part of the record, n: how many questions the test has now
    const since = m && (m.rev || '') === (revised || '') ? m.since : undefined;
    if (!m || !m.test || since === m.test.best) return '';
    if (revised) return since === undefined ? ' This score is from the earlier questions of this test. Take it again for a score on the ones it has now.' :
      ' The best score is from the earlier questions of this test. Your best on the ones it has now is ' + since + '%.';
    return since === undefined ? ' This score is from when the test also held the questions on optional lessons. Take it again for a score of these ' + plural(n, 'question') + ' alone.' :
      ' The best score is from when the test also held the questions on optional lessons. Your best since then is ' + since + '%.';
  }
  function scoreShort(sc) { return sc.last < sc.best ? 'last ' + sc.last + '%' + (sc.on ? ' on ' + dayOf(sc.on) : '') + ', best ' + sc.best + '%' : 'best ' + sc.best + '%'; }
  // Green from the advice mark on. 80 is a judgment (MF-116), and it is only advice.
  const GOOD_SCORE = 80, GOOD_MARK = 'Aim for ' + GOOD_SCORE + '% or more. That is advice: it locks nothing, and a score alone does not show that you can do the work.';
  function scoreColor(sc) { return sc && sc.last === sc.best && sc.last >= GOOD_SCORE ? 'ok' : 'muted'; }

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
  // MF-147 (January 1, 2027): in the Try it card of a lesson, what a command printed waits under "Compare your output", with
  // the "Expected" and "If it differs" text that belongs to it, so the learner commits to a result first. What may be there
  // to be read first stays open: a text block folds only right after a command, or after a line that calls it output.
  // Commands, tables and steps stay open too. ```text keep-open in the lesson keeps one block open (GitHub doesn't show those
  // words). A question or next step inside an "Expected" paragraph goes below the fold, where it is seen.
  const OUT_TEXT = /^(Expected\b|Success check:)|^(If (?:it|your result|your output) differs\b)/;
  const OUT_LEAD = /^(?:Expected\b|Output\b|(?:On|From) (?:a clean|the same|the course|the lab)\b)[^]*:$/; // a line that only leads in the output below it
  const OUT_ALSO = /\b(?:output|from the test VM's export[^:]*):$/; // the line says more, so it stays and only the block folds
  const OUT_TASK = new RegExp('^(?:\\([a-z0-9]\\) )?(?:(?:Then|Now|Next|Also|Finally),? )?(?:(?:in|on|as|using) [^.]{3,60}, |before you [^,.]{3,40}, |for each\\b[^,.:]{0,60}, |in your notes?, (?:also )?)?' +
    '(?:answer|write|explain|decide|record|note|say|name|compare|look|check|pick|choose|open|run|rerun|read|change|keep|save|state|describe|list|find|suppose|draw|try|copy|add|split|predict|use|put|mark|match(?! for)|count|work out|undo|resolve|sketch|ask yourself)\\b(?! (?:is|are|mode|ports?)\\b)', 'i');
  const OUT_ASKS = /^(?:Then|Now) (?:answer|write|decide|explain|say)\b|^(?:Which|What|Why|How|Who|Whose|Where|When)\b[^]*\?$/;
  const OUT_LEADS = /:$|\b(?:the next (?:command|block)|with this block|the block below)\b/i; // it leads in the command below it
  // A warning, and a "don't" that needs the sentence before it to say about what.
  const OUT_WARNS = new RegExp("(?:^|[,;:(] |\\b(?:and|then|but|so) )(?:don't|do not|never) (?:run|publish|paste|delete|change|add|copy|stop|kill|install|loosen|use|load|point|test|write|replace|remove|leave|share|post|upload|commit|scan|try|open|connect|send|disable|turn off)\\b" +
    "|\\byou may not be allowed\\b|\\byou're (?:not )?allowed to\\b|\\b(?:change|scan) nothing\\b|\\brestore the snapshot\\b|\\bchanges the system\\b|\\b(?:lab guest|lab VM) only\\b|\\bon a work PC, tell\\b|^on a PC you use every day, uninstall\\b", 'i');
  const OUT_LEANS = /^on a PC you use every day\b|^(?:don't|do not|never|record|write|stop|rerun|decide|restore)\b[^:]*\b(?:it|them|both|else|which one|that setting|your groups|the (?:hold|paths|process|result|time))\b/i;
  const OUT_GUESS = /(?:^|: |, |\b(?:first|then|and) )(?:predict|guess)\b|\bwrite down (?:what|which|your|the)\b[^.]*\b(?:expect|prediction|guess)\b|\bwrite (?:down )?what you expect\b/i;
  const OUT_KINDS = [['printed', 'the printed result'], ['expected', 'what to expect'], ['differs', 'what to do if yours differs']];
  function topBlocks(html) { // the elements side by side in a piece of HTML
    const out = [], re = /<(\/?)([a-z][a-z0-9]*)\b[^>]*>/gi;
    let depth = 0, from = 0, tag = '', m;
    while ((m = re.exec(html))) {
      if (!m[1] && !depth) { from = m.index; tag = m[2].toLowerCase(); }
      if (!/^(?:br|hr|img|input)$/i.test(m[2])) depth += m[1] ? -1 : 1;
      if (!depth) out.push({ tag: tag, from: from, to: re.lastIndex, html: html.slice(from, re.lastIndex) });
    }
    return out;
  }
  function wordsOf(html) { return decodeEntities(stripTags(html)).replace(/\s+/g, ' ').trim(); }
  function sentencesOf(inner, label) { // where the sentences of a paragraph start; flat has the same length, without the signs inside code
    const flat = inner.replace(/<code>[^]*?<\/code>|<[^>]*>|&[a-z#0-9]+;/g, function (x) { return (/^<code>/.test(x) ? 'x' : x === '&#39;' ? "'\u0001\u0001\u0001\u0001" : x.charAt(0) === '&' ? '_' : '\u0001').padEnd(x.length, /^<code>/.test(x) ? 'x' : '\u0001'); });
    const at = [0], re = /[.?!:]["')\u0001]*\s+/g, coded = /\w[.?!]<\/code>["')]*\s+(?=[A-Z])/g; // a message in code can end the sentence with its own full stop
    let m;
    while ((m = re.exec(flat))) if (m[0].charAt(0) !== ':' || (label && at.length === 1)) at.push(re.lastIndex); // of the colons only the label's
    while ((m = coded.exec(inner))) at.push(coded.lastIndex);
    at.sort(function (a, b) { return a - b; });
    return { flat: flat, at: at, text: function (i) { return flat.slice(at[i], at[i + 1]).replace(/\u0001+/g, '').trim(); } };
  }
  function wholeTags(x) { return (x.match(/<[a-z]/g) || []).length === (x.match(/<\//g) || []).length; } // a cut here is not inside an element
  // Takes the warnings out of a text: [the rest, the warnings as one paragraph]. A learner needs them before anything differs.
  function splitWarnings(inner, label) {
    const s = sentencesOf(inner, label), out = s.at.map(function (_, i) { return OUT_WARNS.test(s.text(i)); });
    for (let i = s.at.length - 1; i > (label ? 1 : 0); i--) if (out[i] && OUT_LEANS.test(s.text(i))) out[i - 1] = true;
    const pick = function (want) { return s.at.map(function (a, i) { return out[i] === want ? inner.slice(a, s.at[i + 1]).trim() : ''; }).filter(Boolean); };
    const told = pick(false), warn = pick(true);
    if (!warn.length || !told.every(wholeTags) || !warn.every(wholeTags)) return [inner, ''];
    return [told.join(' '), '<p>' + warn.map(function (x) { return x.replace(/^(?:<[^>]*>)*[a-z]/, function (c) { return /^<code/.test(c) ? c : c.slice(0, -1) + c.slice(-1).toUpperCase(); }); }).join(' ') + '</p>'];
  }
  // An "Expected" or "If it differs" paragraph as [what it tells, its warnings and the rest from its first question or step on].
  function splitExpected(html, differs) {
    const inner = html.slice(3, -4), s = sentencesOf(inner, true), isLabel = /:[\s\u0001]*$/.test(s.flat.slice(0, s.at[1]));
    let told = inner, rest = '';
    for (let i = 1; i < s.at.length; i++) {
      const t = s.text(i);
      if (!(differs ? OUT_ASKS.test(t) : OUT_TASK.test(t) || /\?["')]*$/.test(t))) continue;
      if (i === 1 && /^compare\b[^?]*\b(?:predictions?|guess|guesses)\b/i.test(t)) continue;
      if (!wholeTags(inner.slice(0, s.at[i]))) continue;
      if (i === 1 && isLabel) return ['', html];
      told = inner.slice(0, s.at[i]).trim(); rest = '<p>' + inner.slice(s.at[i]) + '</p>'; break;
    }
    const two = splitWarnings(told, true);
    if (!two[1]) return [rest ? '<p>' + told + '</p>' : html, rest];
    if (/^(?:<strong>)?[^.:]*:(?:<\/strong>)?$/.test(two[0])) return ['', html]; // nothing but warnings and steps
    return ['<p>' + two[0] + '</p>', two[1] + (rest ? '\n' + rest : '')];
  }
  function foldOutputs(html) { // the body of a Try it card, Part by Part
    const starts = topBlocks(html).filter(function (b) { const m = /^<p><strong>([^]*?)<\/strong>/.exec(b.html); b.label = m && partLabel(m[1]); return b.label; });
    const out = foldPart(html.slice(0, starts.length ? starts[0].from : html.length), '') +
      starts.map(function (b, i) { return foldPart(html.slice(b.from, i + 1 < starts.length ? starts[i + 1].from : html.length), b.label.split(':')[0]); }).join('');
    return (out.split('<details class="output">').length > 2 ? '<p class="actions"><button type="button" class="btn" data-action="outputs-all">Open all outputs</button></p>' : '') + out;
  }
  function foldPart(html, name) {
    const isCmd = function (b) { return /^<pre><code class="language-(?:bash|powershell|bat|kusto|spl)"/.test(b.html); };
    const isSystem = function (b) { return !!b && b.tag === 'p' && /^(?:Linux|Windows)\b/.test(wordsOf(b.html)) && wordsOf(b.html).length < 80; }; // the line above a command; a text block under it is a command for a test machine
    const list = topBlocks(html), hasCmd = list.some(function (b, i) { return isCmd(b) || (b.tag === 'pre' && isSystem(list[i - 1])); }), out = [], folds = [];
    // above: what stands right above, 'command', 'system' (a line such as Linux), 'lead', 'label' (ends with its colon) or 'output'
    let run = null, at = 0, above = '', guess = false;
    const put = function (kind, gap, raw, told, rest, now) {
      if (!run) run = { gap: gap, raw: '', told: '', rest: '', has: {} }; else { run.raw += gap; run.told += gap; }
      run.raw += raw; run.told += told; run.rest += rest; run.has[kind] = true; above = now;
    };
    const close = function () {
      if (run && (run.has.printed || run.has.expected)) { run.guess = guess; guess = false; folds.push(run); out.push(run); } else if (run) out.push(run.gap + run.raw);
      run = null;
    };
    list.forEach(function (b, i) {
      const gap = html.slice(at, b.from), t = b.tag === 'p' ? wordsOf(b.html) : '', kind = hasCmd && OUT_TEXT.exec(t), next = list[i + 1];
      const text = /^<pre><code class="language-text">/.test(b.html), nested = /^[uo]l$/.test(b.tag) && /<pre>/.test(b.html);
      at = b.to;
      if (text && (above === 'command' || above === 'lead' || above === 'label' || above === 'output')) { put('printed', gap, b.html, b.html, '', 'output'); return; }
      if (kind && kind[2] && isSystem(next) && OUT_LEADS.test(t)) { close(); above = ''; out.push(gap + b.html); return; } // the command below stays, so its warning or condition does too
      if (kind) {
        const two = splitExpected(b.html, !!kind[2]);
        if (two[0] || run) { put(kind[1] ? 'expected' : 'differs', gap, b.html, two[0], two[1], two[1] ? '' : /^[^:]*:$/.test(t) ? 'label' : 'output'); return; }
      }
      if (hasCmd && next && /^<pre><code class="language-text">/.test(next.html) && OUT_LEAD.test(t)) { put('printed', gap, b.html, b.html, '', 'lead'); return; }
      if (run && above === 'output' && /^\([^)]*\)$/.test(t)) { put('printed', gap, b.html, b.html, '', 'output'); return; }
      if (run && above === 'label' && /^[uo]l$/.test(b.tag) && !/<pre>|<table/.test(b.html)) {
        let warn = '';
        const told = b.html.replace(/<li>([^]*?)<\/li>/g, function (_, x) { const two = splitWarnings(x, false); warn += two[1]; return two[0] ? '<li>' + two[0] + '</li>' : ''; });
        put('expected', gap, b.html, told, warn, 'output'); return;
      }
      close();
      above = isCmd(b) || (text && above === 'system') ? 'command' : isSystem(b) ? 'system' : hasCmd && OUT_ALSO.test(t) ? 'lead' : '';
      if (b.tag !== 'pre' && !nested) guess = guess || wordsOf(b.html).split(/[.?!] /).some(function (s) { return OUT_GUESS.test(s); });
      let n = 0;
      out.push(gap + (nested ? b.html.replace(/<li>\n[^]*?\n<\/li>/g, function (li) { n++; return '<li>' + foldPart(li.slice(4, -5), name + (name ? ', step ' : 'Step ') + n) + '</li>'; }) : b.html));
    });
    close();
    return out.map(function (x) {
      if (typeof x === 'string') return x;
      const where = name + (folds.length > 1 ? (name ? ', ' : '') + (folds.indexOf(x) + 1) + ' of ' + folds.length : '');
      return x.gap + '<details class="output"><summary>Compare your output' + (x.guess ? ' (write your guess first)' : '') + ' <span class="hint">' + (where ? esc(where) + ': ' : '') +
        OUT_KINDS.filter(function (k) { return x.has[k[0]]; }).map(function (k) { return k[1]; }).join(', ') + '</span></summary>' + x.told + '</details>' + (x.rest ? '\n' + x.rest : '');
    }).join('') + html.slice(at);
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
      if (s.heading === 'Try it') body = foldOutputs(body); // before the answer boxes go in, so they stand outside every fold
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
  function sectionChips(sections, more) { // more: [[id, label]] of cards the app adds to the page's own sections
    const btns = sections.map(function (s, i) { return ['sec-' + (i + 1), s.heading]; }).concat(more || []).map(function (x) {
      return '<button type="button" data-action="scroll" data-target="' + x[0] + '">' + esc(x[1]) + '</button>';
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
  function caseRow(idx, c, progress, track) { // track: the track this list is shown for; a case it does not hold says so
    const st = caseState(idx, progress, c);
    return '<li class="case-row"><span class="tick" aria-hidden="true">' + (st === 'handed in' ? '✓' : '?') + '</span><span>' + link('case/' + c.id, 'Case: ' + esc(c.title)) + (track && track.cases.indexOf(c) < 0 ? ' ' + badge('not in your track', 'muted') : '') + '</span>' +
      '<span class="meta">' + hourRange(c.minutes) + (st === 'open' ? '' : ' · ' + st) + '</span></li>';
  }
  function missionRow(m, progress, track) { // track: the track this list is shown for; a Mission it leaves out says so
    const t = esc(m.mission.title + ': ' + m.mission.assignment), st = missionStatus(progress, m.number);
    const meta = [m.mission.time ? hourRange(m.mission.time) : '', m.mission.seeded ? 'fresh data each attempt' : '', !m.mission.doc ? '' : st.state === 'handed in' ? 'handed in' + (st.date ? ' ' + st.date : '') : st.state].filter(Boolean).join(' · ');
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
    const step = nextStep(idx, p), next = step.lesson, cur = next ? next.module : step.module, tr = trackOf(idx, p), states = {}, road = (ctx.ui && ctx.ui.road) || {};
    idx.modules.forEach(function (m) { states[m.number] = moduleState(idx, p, m); });
    const trackRead = tr ? tr.lessons.filter(function (l) { return isRead(p, l.slug); }).length : 0;
    const main = tr ? { read: trackRead, total: tr.lessons.length } : { read: totalRead, total: idx.lessons.length };
    main.pct = main.total ? Math.round(100 * main.read / main.total) : 0;
    // what the learner opened or closed on this page during this visit wins over the default (the current part and module open)
    const isOpen = function (key, def) { return (own(road, key) ? road[key] : def) ? ' open' : ''; };
    const allMin = idx.lessons.reduce(function (a, l) { return a + (l.minutes || 0); }, 0), tracks = idx.C.tracks || [];
    const counts = tracks.map(function (t) { return t.count; });
    const sizeNote = '<p class="small size-note">The whole course is long: ' + idx.lessons.length + ' lessons, about ' + Math.round(allMin / 60) + ' hours of lessons and about ' + hourRange(missionTime(idx.modules)) + ' of Missions' + ((idx.cases || []).length ? ', plus ' + plural(idx.cases.length, 'case') + ' (' + hourRange(caseTime(idx.cases)) + ')' : '') + ', before capstones. ' + link('tracks', 'How long is that for me?') +
      (tracks.length ? ' A role track is the shorter route: it keeps the ' + Math.min.apply(null, counts) + ' to ' + Math.max.apply(null, counts) + ' lessons one entry-level job leans on. With under about 10 hours a week, take a track first and single modules afterward.' : '') + '</p>';
    const fine = '<p class="small level-note">The course prepares for entry-level security work. Some lessons go further, but this is not a specialist course.</p>' +
      '<p class="small promise-note">You get skills and a portfolio, not a certificate or college credit. No teacher checks your work: scripts, rubrics and model answers help you check it yourself. We have no figures on how many people finish or find work.</p>';
    // Phase A: the logo is the company the learner protects, not the course's maker (Lesson 1.1: "Northstar Research, the
    // small lab you'll be helping to protect throughout this course"); a role track is offered beside the first lesson.
    let h = '<figure class="home-logo"><img src="assets/northstar-logo.png" alt="Northstar Research" width="880" height="651">' +
      '<figcaption>Northstar Research: the small lab you help protect throughout this course</figcaption></figure>' +
      '<section class="hero"><div><p class="kicker">Course roadmap</p><h1>Northstar Mission Academy</h1>' +
      '<p class="lead">Parts, then modules, then lessons. Every module ends with its Mission: hands-on work you hand in to your portfolio.</p>' +
      '<p class="actions">' + stepButtons(step) +
      (tr ? link('tracks/' + tr.id, 'Open your track', 'btn') : tracks.length ? link('tracks', 'Pick a track', 'btn') : '') +
      link('lab', 'PC &amp; lab setup', 'btn') + link(docRoute(idx.C.course_map), 'Printable course map', 'btn') + '</p>' + stepNote(idx, p, step) + backupLine(ctx) +
      (tr ? '<p class="track-line">You follow the <b>' + esc(tr.title) + '</b> track: ' + tr.lessons.length + ' lessons, about ' + Math.round(tr.minutes / 60) + ' hours. ' + trackButton('all', 'Switch to the whole course') + '</p></div>' :
      (totalRead ? sizeNote : '') +
      (totalRead ? fine : '') + '</div>') +
      '<div class="stats"><p><b>' + main.read + ' / ' + main.total + '</b> ' + (tr ? 'track lessons read</p><p class="small">' + totalRead + ' / ' + idx.lessons.length + ' in the whole course</p>' : 'lessons read</p>') + '<p><b>' + idx.modules.length + '</b> modules and electives</p>' +
      '<p><b>' + idx.modules.filter(function (m) { return m.mission.doc; }).length + '</b> Missions</p>' + bar(main, main.read + ' of ' + main.total + (tr ? ' track' : '') + ' lessons read') + '</div></section>' + (totalRead ? '' : startCard(idx, tr, step, sizeNote, tr ? '' : fine));
    // Parts fold (December 23, 2026): the part being studied is open, the others show their goal, size and progress.
    const parts = idx.C.parts.map(function (part, i) {
      const ms = part.modules.map(function (pm) { return idx.byModule[pm.number]; });
      const mine = ms.filter(function (m) { return !states[m.number].outside; }), use = mine.length ? mine : ms;
      const sum = function (k) { return use.reduce(function (a, m) { return a + states[m.number][k]; }, 0); };
      const x = { key: 'part-' + (i + 1), title: part.title, level: part.level, modules: ms, outside: !mine.length, read: sum('read'), total: sum('total'), minutes: sum('minutes'),
        done: use.filter(function (m) { return states[m.number].complete; }).length, count: use.length, current: cur ? cur.part === part.title : i === 0 };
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
        h += '<details class="module" data-road="m-' + esc(m.number) + '"' + isOpen('m-' + m.number, !!cur && cur.number === m.number) + '><summary>' +
          '<span class="mlabel">' + esc(m.label) + '</span><span class="mtitle">' + esc(m.title) + (st.pill ? ' ' + badge(st.pill[0], st.pill[1]) : '') + '</span>' +
          '<span class="mcount">' + st.read + ' of ' + st.total + '</span>' + bar(st) + '</summary>' +
          '<ol class="lessons">' + m.lessons.map(function (l) { return lessonRow(idx.bySlug[l.slug], p, o); }).join('') + missionRow(m, p, st.track) + casesOf(idx, null, m).map(function (c) { return caseRow(idx, c, p, st.track); }).join('') + checkpointRow(idx, m, p) + '</ol>' +
          '<p>' + link('module/' + m.number, 'Open ' + esc(m.label) + ' page') + '</p></details>';
      }
      h += '</div></details>';
    }
    return h;
  };

  // Before the first lesson (January 1, 2027, R-17): how long it takes, what computer it needs and where to begin.
  function startCard(idx, tr, step, sizeNote, fine) {
    const need = {};
    (idx.C.lab.check || []).forEach(function (x) { need[x.id] = x; });
    const w = need.wsl, g = need.guest, big = need.three, first = step.lesson, m0 = idx.byModule['0'];
    const time = !tr ? sizeNote : '<p class="small size-note">Your ' + esc(tr.title) + ' track is ' + tr.lessons.length + ' lessons, about ' + Math.round(tr.minutes / 60) + ' hours of lessons and about ' +
      hourRange(missionTime(idx.modules.filter(function (m) { return tr.kept[m.number]; }))) + ' of Missions' + (tr.cases.length ? ', plus ' + plural(tr.cases.length, 'case') + ' (' + hourRange(caseTime(tr.cases)) + ')' : '') + '. ' + link('tracks', 'How long is that for me?') + '</p>';
    return '<section class="start-card" id="before-you-start"><h2>Before you start</h2><dl><dt>Your time</dt><dd>' + time + '</dd>' +
      '<dt>Your computer</dt><dd><p class="small">' + (w ? 'Most labs run in WSL2, which is Linux inside Windows: ' + w.fits + ' GB of memory is enough. ' : '') +
      (g ? 'Some need a virtual machine: a whole computer in a window, run by the program VirtualBox. The course calls it a lab machine. One fits with ' + g.fits + ' GB' + (g.tight ? '; ' + g.tight + ' GB is tight' : '') + '. ' : '') +
      (big ? 'A few labs need ' + (big.tight || big.fits) + ' GB or more. ' : '') + TRIED_ON + ' ' +
      link(sectionRoute(docRoute(idx.C.lab.setupDoc), 'What computer you need'), 'What computer you need') + '. Every Mission says what to do when yours can&#39;t run a virtual machine.</p></dd>' +
      '<dt>Your first step</dt><dd><p class="small">' + (first ? 'Open ' + link('lesson/' + first.slug, 'Lesson ' + esc(first.number + ': ' + first.title)) + (first.minutes ? ' (about ' + first.minutes + ' minutes)' : '') + '. You need nothing installed to read it.' : 'Press the button above.') +
      (m0 && first && first.module === m0 ? ' Already work in IT support? Set this first module aside on ' + link('module/0', 'its page') + '.' : '') + '</p></dd></dl>' + fine + '</section>';
  }

  views.module = function (ctx, n) {
    const idx = ctx.idx, p = ctx.progress, m = idx.byModule[n], st = moduleState(idx, p, m);
    const minutes = m.lessons.reduce(function (a, l) { return a + (l.minutes || 0); }, 0);
    const extra = m.lessons.map(function (l) { return idx.bySlug[l.slug]; }).filter(function (l) { return l.optional; });
    const exams = Object.keys(idx.C.exammaps || {}).filter(function (k) { const t = JSON.stringify(idx.C.exammaps[k].objectives); return extra.some(function (l) { return t.indexOf('"' + l.slug + '"') >= 0; }); });
    const examNames = exams.map(function (k) { const x = idx.C.exammaps[k]; return link('exam/' + k, esc(x.examName + ' ' + x.exam) + ' map'); });
    if (idx.C.secplus && extra.some(function (l) { return JSON.stringify(idx.C.secplus.objectives).indexOf('"' + l.slug + '"') >= 0; })) examNames.unshift(link('secplus', 'Security+ SY0-801 map'));
    const tb = moduleBlock(idx, n), tst = tb ? blockState(idx, p, tb) : null, tsaved = ((p.modules || {})[n] || {}).test || null;
    const te = moduleExtra(idx, n), esaved = ((p.modules || {})[n] || {}).extra || null;
    // Steps in the order to do them (December 23, 2026): lessons, module test, Mission, checkpoint. data-open: starts open.
    let step = 0;
    const head = function (title, text, cls) { return '<h2><span class="stepno">' + (++step) + '.</span> ' + esc(title) + ' ' + badge(text, cls) + '</h2>'; };
    const nextHere = st.lessons.filter(function (l) { return l.doc && !isRead(p, l.slug); })[0], o = { next: nextHere && nextHere.slug, track: st.track };
    const lessonCard = '<section class="card" id="lessons" data-open>' + head('Lessons', st.read + ' of ' + st.total + (st.track ? ' track lessons' : '') + ' read', st.lessonsDone ? 'ok' : 'muted') +
      '<ol class="lessons">' + m.lessons.map(function (l) { return lessonRow(idx.bySlug[l.slug], p, o); }).join('') + '</ol></section>';
    const testCard = tb ? '<section class="card check test" id="module-test">' + head('Module test', tsaved ? scoreShort(tsaved) : 'not taken', scoreColor(tsaved)) +
      '<p>' + plural(tb.items.length, 'question') + ' from this module\'s lessons, all auto-graded. Take it before the Mission. ' + GOOD_MARK + '</p><p class="small">' + scoreLine(tsaved, 'Module test', Date.now()) + (te || m.testRevised ? splitNote((p.modules || {})[n], tb.items.length, m.testRevised) : '') + '</p>' +
      quizBlock(tb, tst, idx, tsaved ? tsaved.attempts : 0) + practicePart(ctx, tb) +
      (te ? '<h3>Questions on optional lessons</h3><p>' + plural(te.items.length, 'question') + ' from the lessons marked optional, with a score of ' + (te.items.length === 1 ? 'its' : 'their') + ' own. Skip this part if you did not read them.</p><p class="small">' + (!esaved && blockState(idx, p, te).done ? 'Optional questions: you answered them before this part had a score of its own. Answer them again to get one.' : scoreLine(esaved, 'Optional questions', Date.now())) + '</p>' +
        quizBlock(te, blockState(idx, p, te), idx, esaved ? esaved.attempts : 0) + practicePart(ctx, te) : '') + reviewPart(ctx, n) + '</section>' : '';
    const items = m.mission.doc ? handinItems(idx.A.docs[m.mission.doc].text) : [];
    const missionCard = '<section class="card handin" id="mission" data-open>' + head(m.mission.title, m.mission.doc ? st.mission : 'not yet written', st.mission === 'handed in' ? 'ok' : 'muted') +
      '<p>' + esc(m.mission.assignment) + (st.track && !st.needed && m.mission.doc ? ' ' + badge('not in your track', 'muted') : '') + '</p>' +
      (items.length ? '<h3>What you hand in</h3><ol class="handin-list">' + items.map(function (it) { return '<li>' + esc(it.label) + '</li>'; }).join('') + '</ol>' : '') +
      (m.mission.seeded ? '<p class="small">This Mission ships a data generator: each attempt can use fresh data.</p>' : '') +
      (m.mission.doc ? '<p class="actions">' + link('mission/' + m.number, 'Open ' + esc(m.mission.title), 'btn primary') + '</p>' : '') + '</section>';
    const before = moduleBeside(idx, p, n, -1), after = moduleBeside(idx, p, n, 1);
    return crumbs([['Roadmap', 'home'], [m.label, '']]) +
      '<header class="page-head"><p class="kicker">' + esc(m.part) + ' · ' + esc(m.level) + '</p><h1>' + esc(m.label + ': ' + m.title) + '</h1>' +
      asideBox(p, m, st) +
      '<p>' + plural(m.lessons.length, 'lesson') + ', about ' + Math.round(minutes / 60) + ' hours of reading and practice, then ' + esc(m.mission.title) + (m.mission.time ? ' (about ' + hourRange(m.mission.time) + ')' : '') + '.' +
      (extra.length ? ' ' + (extra.length === 1 ? 'One lesson is' : extra.length + ' lessons are') + ' marked optional, about ' + plural(Math.round(sumMinutes(extra) / 60), 'hour') + ': no Mission, capstone, track or needed lesson builds on ' + (extra.length === 1 ? 'it' : 'them') + '. Read ' + (extra.length === 1 ? 'it' : 'them') + ' for depth, now or later.' + (examNames.length ? ' The ' + examNames.join(' and the ') + (examNames.length === 1 ? ' names' : ' name') + (extra.length === 1 ? ' it.' : ' some of them.') : '') : '') +
      (st.track && st.total < m.lessons.length ? ' Your ' + esc(st.track.title) + ' track uses ' + st.total + ' of them.' : st.outside ? ' This module is not in your ' + esc(trackOf(idx, p).title) + ' track.' : '') + '</p>' + bar(st) +
      '<p class="small">' + st.read + ' of ' + st.total + (st.track ? ' track' : '') + ' lessons read.' + (st.pill && (!st.outside || st.aside) ? ' ' + badge(st.pill[0], st.pill[1]) : '') + '</p></header>' +
      lessonCard + testCard + missionCard + casesOf(idx, null, m).map(function (c) { return caseCard(ctx, c, head, st.track); }).join('') + checkpointCard(ctx, m, head) + myWorkCard(ctx, m) +
      '<p class="small">' + link(docRoute(m.overview), 'Module overview as a document') + ' · ' + link('glossary/' + m.number, 'Key terms for this module') + '</p>' +
      '<nav class="pager" aria-label="Module navigation">' + (before ? moduleLink(before, '← ', '', 'btn') : link('home', '← Roadmap', 'btn')) +
      (after ? moduleLink(after, 'Next: ', ' →', 'btn') : link('home', 'Roadmap →', 'btn')) + '</nav>';
  };
  function reviewPart(ctx, n) { // under the module test: a few questions from earlier modules
    const idx = ctx.idx, b = moduleReview(idx, n), shown = b ? reviewShown(idx, ctx.progress, b) : [], tr = trackOf(idx, ctx.progress);
    if (!shown.length) return '';
    return '<h3>From earlier modules</h3><p>' + plural(shown.length, 'question') + ' on lessons you read a while ago' + (tr && shown.length < b.items.length ? ', only from your ' + esc(tr.title) + ' track' : '') +
      '. They count toward no score. A miss only tells you what to read again.</p>' + quizBlock(b, blockState(idx, ctx.progress, b), idx, 0, shown);
  }
  // MF-67: the learner sets a module aside, or brings it back. Not offered once the module is done.
  function asideBox(progress, m, st) {
    const btn = function (on, label) { return '<button type="button" class="btn" data-action="aside" data-on="' + on + '" data-module="' + esc(m.number) + '">' + label + '</button>'; };
    if (st.aside) return '<div class="note aside-note"><p>You set this module aside on ' + dayOf(progress.modules[m.number].aside.on) + '. Continue passes it over. Nothing in it is marked read, and it does not count as done.</p><p class="actions">' + btn('0', 'Undo: bring this module back') + '</p></div>';
    if (st.complete) return '';
    return '<div class="skip-note">' + (m.number === '0' ? '<p>Already work in IT support? You can skip this module and start at ' + link('module/1', 'Module 1') + '.</p>' : '') +
      '<p class="actions">' + btn('1', 'I already know this module') + '<span class="small">Continue then passes it over. Nothing is marked read, and you can undo it here.</span></p></div>';
  }
  function checkpointMix(idx, c) { return idx.byCheckpoint[c.number - 1] ? '. Most come from the modules since the last checkpoint' : ''; }
  function checkpointCard(ctx, m, head) {
    const c = (ctx.idx.checkpointAfter || {})[m.number];
    if (!c) return '';
    const sc = checkpointScore(ctx.progress, c.number);
    return '<section class="card check checkpoint" id="checkpoint" data-open>' + head(checkpointLabel(c), sc ? scoreShort(sc) : 'not taken', scoreColor(sc)) +
      '<p>' + plural(c.questions.length, 'mixed question') + ' from every module so far' + checkpointMix(ctx.idx, c) + '. Take it after this module\'s Mission. Practice only: it counts toward nothing.' + optionalNote(ctx.idx, c.questions) + ' ' + GOOD_MARK + '</p>' +
      '<p class="small">' + scoreLine(checkpointScore(ctx.progress, c.number), 'Checkpoint ' + c.number, Date.now()) + '</p>' +
      '<p class="actions">' + link('checkpoint/' + c.number, 'Open checkpoint ' + c.number, 'btn primary') + '</p></section>';
  }

  function caseCard(ctx, c, head, track) {
    const st = caseState(ctx.idx, ctx.progress, c), here = track && track.cases.indexOf(c) >= 0;
    return '<section class="card case" id="case-' + esc(c.id) + '" data-open>' + head('Case: ' + c.title, st === 'open' ? 'not started' : st, st === 'handed in' ? 'ok' : 'muted') +
      '<p>A short problem at an organization you have not met, without steps. You write your answer, then the key opens. ' + (here ? 'In your track it comes after Lesson ' + esc(ctx.idx.bySlug[c.tracks[track.id]].number) + '.' : 'It uses nothing that comes after this module.') + (track && !here ? ' ' + badge('not in your track', 'muted') : '') + '</p>' +
      '<p class="small">About ' + hourRange(c.minutes) + '.</p><p class="actions">' + link('case/' + c.id, st === 'open' ? 'Open the case' : st === 'started' ? 'Go on with the case' : 'Read your answer and the key', 'btn primary') + '</p></section>';
  }
  const CASE_HONEST = 'A key shows one sound answer, not the only one. The program cannot judge your reasoning, and no teacher reads it: compare honestly, or let somebody else read both.';
  views.cases = function (ctx) {
    const idx = ctx.idx, p = ctx.progress, tr = trackOf(idx, p), list = idx.cases || [];
    const rows = function (cs) { return '<ol class="lessons">' + cs.map(function (c) { return caseRow(idx, c, p, null).replace('<span class="meta">', '<span class="meta">' + esc(moduleName(idx.byModule[c.module])) + ' · '); }).join('') + '</ol>'; };
    const mine = tr ? tr.cases : list, rest = list.filter(function (c) { return mine.indexOf(c) < 0; });
    return '<header class="page-head"><p class="kicker">Practice</p><h1>Cases</h1>' +
      '<p>A Mission tells you which steps to take. A case does not. You get a situation, some evidence and a few notes, and you decide what happened, or whether anything did.</p>' +
      '<p>' + CASE_HONEST + '</p></header>' +
      (!list.length ? '<section class="card"><p>This copy of the course holds no cases yet.</p></section>' :
      (mine.length ? '<section class="card"><h2>' + (tr ? 'In your ' + esc(tr.title) + ' track' : 'All cases') + '</h2><p class="small">' + (tr ? 'Continue offers each one after its lesson. If you read on, its line under the button still names it.' : 'Each one stands after the Mission of its module. Continue offers it there, and names it until you have handed it in.') + '</p>' + rows(mine) + '</section>' : '') +
      (rest.length ? '<section class="card"><h2>Other cases</h2><p class="small">Not in your track. Each one says on its page when it builds on lessons you have not read.</p>' + rows(rest) + '</section>' : ''));
  };
  views['case'] = function (ctx, id) {
    const idx = ctx.idx, p = ctx.progress, c = idx.byCase[id], b = questionsOf(idx, 'case:' + id).blocks[0], st = blockState(idx, p, b), key = caseKey(idx, id);
    const m = idx.byModule[c.module], tr = trackOf(idx, p), split = splitSections(c.html), wait = Math.round(c.minutes[0] / 10) * 5;
    const unread = c.needs.filter(function (s) { return idx.bySlug[s] && !isRead(p, s); }).length;
    const next = nextLesson(idx, p), lost = lostAnswers(idx, p, 'case:' + id);
    return crumbs([['Cases', 'cases'], [c.title, '']]) +
      '<header class="page-head"><p class="kicker">Case</p><h1>' + esc(c.title) + '</h1><p class="meta-line">About ' + hourRange(c.minutes) + ' · no steps, no score' + (st.done ? ' · ' + badge('handed in', 'ok') : '') + '</p>' +
      (unread && !st.done ? '<div class="note"><p>This case builds on ' + plural(unread, 'lesson') + ' that you have not marked read yet. ' + (isAside(p, m.number) ? 'You set ' + esc(moduleName(m)) + ' aside, so Continue passes this case over.' : tr && tr.cases.indexOf(c) >= 0 ? 'Continue offers it after Lesson ' + esc(idx.bySlug[c.tracks[tr.id]].number) + '.' : 'It fits best after ' + esc(moduleName(m)) + '.') + '</p></div>' : '') +
      '<p class="small">Everybody and everything in this case is made up.</p></header>' +
      '<article class="lesson case-page">' + sectionCards(split.sections, [], null, {}) + '</article>' +
      '<section class="card case-answer" id="case-answer"><h2>Your answer</h2>' +
      (st.done ? '<p class="small">' + CASE_HONEST + '</p>' : '<p>Write in your own words. Short sentences are fine.</p><details class="case-hint"><summary>Stuck? Work on it for at least ' + wait + ' minutes before you open this hint</summary><p>' + esc(key.hint) + '</p></details>') +
      caseForm(b, st, key) + '</section>' +
      (lost.length ? '<section class="mynotes" id="lost-answers"><h2>Answers to questions that changed</h2><p class="small">You wrote these for questions that this case no longer has.</p>' + lost.map(function (x) { return '<pre class="kept-text">' + esc(x.text) + '</pre>'; }).join('') + '</section>' : '') +
      '<nav class="pager" aria-label="Case navigation">' + link('cases', '← Cases', 'btn') + link('module/' + m.number, esc(m.label) + ' page', 'btn') + (next ? link('lesson/' + next.slug, 'Lesson ' + esc(next.number + ': ' + next.title) + ' →', st.done ? 'btn primary' : 'btn') : '') + '</nav>';
  };

  views.checkpoint = function (ctx, k) {
    const idx = ctx.idx, c = idx.byCheckpoint[k], b = checkpointBlock(idx, k), st = blockState(idx, ctx.progress, b);
    const m = idx.byModule[c.after], after = nextModule(idx, ctx.progress, c.after);
    return crumbs([['Roadmap', 'home'], [m.label, 'module/' + m.number], ['Checkpoint ' + c.number, '']]) +
      '<header class="page-head"><p class="kicker">Checkpoint ' + c.number + '</p><h1>' + esc(checkpointLabel(c)) + '</h1>' +
      '<p>' + plural(c.questions.length, 'question') + ', all auto-graded, drawn from every module from ' + esc(moduleName(idx.byModule[c.covers[0]])) + ' to ' + esc(moduleName(m)) + checkpointMix(idx, c) + '. Some ask an earlier idea in new words. After you check, each question names the lesson that teaches it, so a miss tells you what to reread.' + optionalNote(idx, c.questions) + '</p>' +
      '<p class="small">Practice only: the score is kept in your progress apart from module tests and counts toward no module. ' + GOOD_MARK + '</p>' +
      '<p class="small">' + scoreLine(checkpointScore(ctx.progress, c.number), 'Checkpoint ' + c.number, Date.now()) + '</p></header>' +
      '<section class="card check test">' + quizBlock(b, st, idx, (checkpointScore(ctx.progress, c.number) || {}).attempts) + practicePart(ctx, b) + '</section>' +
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
    const split = splitSections(fillTables(doc.html, pageTables(ctx, 'lesson:' + slug), 'lesson:' + slug));
    const checked = /facts checked ([0-9-]+)/.exec(stripTags(split.head));
    const read = isRead(ctx.progress, slug);
    const tr = trackOf(idx, ctx.progress), mine = !!tr && !!tr.set[slug], at = mine ? tr.lessons.indexOf(l) : -1;
    // In a followed track the pager stays on the track; a lesson outside it keeps the course order and says so.
    // A track may put a lesson of a later module first (3.1 before 2.3), so "next" follows the track, and the Mission comes
    // after the track's last lesson of its module.
    const ends = function (i) { return tr.last[tr.lessons[i].module.number] === i; };
    const inModule = m.lessons.map(function (x) { return idx.bySlug[x.slug]; }), pos = inModule.indexOf(l), later = mine ? tr.lessons.slice(at + 1).filter(function (x) { return x.module === m || !isAside(ctx.progress, x.module.number); })[0] : null; // as Continue does, past modules set aside
    const prev = (mine ? (at > 0 && (tr.lessons[at - 1].module === m || !ends(at - 1)) ? tr.lessons[at - 1] : null) : inModule[pos - 1]) || null;
    const next = (mine ? (ends(at) ? null : later) : inModule[pos + 1]) || null;
    const lessonTo = function (x) { return link('lesson/' + x.slug, 'Lesson ' + esc(x.number + ': ' + x.title) + ' →', 'btn primary'); };
    const prevLink = prev && prev.doc ? link('lesson/' + prev.slug, '← Lesson ' + esc(prev.number + ': ' + prev.title), 'btn') : link('module/' + m.number, '← ' + esc(m.label) + ' page', 'btn');
    // After the module's last lesson: the module test, then the Mission, as on the module page (MF-74). The one to do now is
    // the main button. The Mission is it when the test was taken, or when a followed track teaches under half of the test.
    const tsaved = ((ctx.progress.modules || {})[m.number] || {}).test, share = trackShare(idx, mine ? tr : null, m), hasMission = m.mission.doc && (!mine || tr.kept[m.number]);
    const testLink = function (cls) { return link('module/' + m.number + '/test', 'Module test' + (tsaved ? ', ' + esc(scoreShort(tsaved)) : '') + (cls === 'btn' ? '' : ' →'), cls); };
    const testFirst = share.all && !share.few && !tsaved, missionLink = function (cls) { return link('mission/' + m.number, esc(m.mission.title) + (cls === 'btn' ? '' : ' →'), cls); };
    // The last needed lesson of a module that goes on with optional ones ends it too: the optional lesson stands beside the test.
    const last = !mine && !l.optional && inModule.slice(pos + 1).every(function (x) { return x.optional; }), onward = later && later.doc ? later : null;
    const extraLesson = last && hasMission && next && next.doc ? link('lesson/' + next.slug, 'Optional: Lesson ' + esc(next.number + ': ' + next.title), 'btn') : '';
    const nextLink = next && next.doc && !extraLesson ? lessonTo(next)
      : hasMission ? extraLesson + (!share.all ? '' : testFirst ? missionLink('btn') : testLink('btn')) + (testFirst ? testLink('btn primary') : missionLink('btn primary'))
      : mine && testFirst ? (onward ? link('lesson/' + onward.slug, 'Lesson ' + esc(onward.number + ': ' + onward.title), 'btn') : link('tracks/' + tr.id, 'Your track', 'btn')) + testLink('btn primary')
      : onward ? lessonTo(onward) : mine ? link('tracks/' + tr.id, 'Your track →', 'btn primary') : link('module/' + m.number, esc(m.label) + ' page →', 'btn');
    const back = tr && !mine ? nextLesson(idx, ctx.progress) : null;
    const caseHere = mine ? tr.caseAfter[slug] : null, caseLink = caseHere ? link('case/' + caseHere.id, 'Case: ' + esc(caseHere.org) + (caseDone(idx, ctx.progress, caseHere) ? ', handed in' : ''), 'btn') : '';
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
      (l.status === 'draft' ? ' · ' + badge('draft', 'draft') : '') + (checked ? ' · <span class="nowrap">facts checked ' + esc(checked[1]) + '</span> (sources read that day, later changes are possible)' : '') + // Phase A: reviewed / published is authoring status, not shown to learners
      (read ? ' · ' + badge('read' + (ctx.progress.lessons[slug].readOn ? ' ' + dayOf(ctx.progress.lessons[slug].readOn) : ''), 'ok') : '') + '</p>' + trackNote + sectionChips(split.sections) + '</header>' +
      '<article class="lesson">' + sectionCards(split.sections, l.concepts, idx.terms[slug], { last: split.sections.length - 1, extra: extra, before: function (b) { return trackNotes(b, tr, slug, idx.C.marks); } }) + '</article>' + quizNote + lostCard +
      '<section class="mynotes"><h2>My notes</h2><label class="small" for="notes-' + esc(slug) + '">Kept with your progress in this browser (up to ' + MAX_NOTE + ' characters), saved as you type, and included in backups and the course-folder save. Never put passwords or other secrets here.</label>' +
      '<textarea id="notes-' + esc(slug) + '" data-notes="' + esc(slug) + '" maxlength="' + MAX_NOTE + '" rows="5">' + esc(notesOf(ctx.progress, slug)) + '</textarea></section>' +
      (blocks.length ? '<p class="small checks-line">Check blocks submitted: ' + submitted + ' of ' + blocks.length + '.</p>' : '') +
      '<nav class="pager" aria-label="Lesson navigation">' + prevLink + toggle + caseLink + nextLink + '</nav>';
  };

  function testLine(ctx, m, st) { // the test comes before the Mission, so its page says how the test stands (MF-74)
    if (!moduleBlock(ctx.idx, m.number)) return '';
    const sc = ((ctx.progress.modules || {})[m.number] || {}).test, share = trackShare(ctx.idx, st.track, m);
    return '<p class="small test-line">Module test: ' + (sc ? esc(scoreShort(sc)) : 'not taken') + '. ' + link('module/' + m.number + '/test', sc ? 'Open the module test' : 'Take the module test') +
      (share.few ? '. Your track teaches ' + share.held + ' of its ' + share.all + ' questions, so you can leave it.' : '') + '</p>';
  }
  // The seed each Mission's page works through, read from the Mission texts on January 1, 2027. first: the tasks begin with
  // that seed and ask for another one after it. test_app.py compares this list with the texts.
  const WORKED_SEED = { '0': 0, '6': 0, '8': 4127, '9': 5120, '10': 7788, '11': 7788, '12': 7788, '13': 8, '14': 8, '15': 8, '16': 8, '17': 8, '18': 8, '19': 8, '20': 8, '21': 8,
    '22': 36, '23': 5, '24': 264, '25': 299, '26': 42, '27': 47, '28': 145, 'A': 220, 'B': 458 };
  const WORKED_FIRST = ['22', '23', '24', '25', '26', '27', '28', 'A', 'B'];
  function seedOption(n, seed) { return (n === '14' ? 'SEED=' : '--seed ') + seed; } // Mission 14 sets a variable, and its commands read that
  // MF-93: the seed where the work starts, not only in the card at the end of the page.
  function seedLine(ctx, m) {
    if (!m.mission.seeded) return '';
    const n = m.number, list = attemptsOf(ctx.progress, n), x = list[list.length - 1], has = x && x.seed !== null, done = x && x.status === 'handed-in';
    const opt = has ? seedOption(n, x.seed) : '', w = WORKED_SEED[n];
    const start = '<button type="button" class="btn' + (x ? '' : ' primary') + '" data-action="mission-start" data-module="' + esc(n) + '">Start a new attempt</button>';
    return '<div class="seed-line" id="my-seed"><p class="actions">' + (has ? '<span>Your ' + (done ? 'last ' : '') + 'attempt: seed <b>' + x.seed + '</b>' + (done ? ', handed in' : '') + '</span><code>' + esc(opt) + '</code>' +
        '<button type="button" class="btn" data-action="copy-seed" data-copy="' + esc(opt) + '" aria-label="Copy ' + esc(opt) + '">Copy</button>' + (done ? start : '')
        : '<span>' + (x ? 'Your attempt has no seed.' : 'This Mission makes its data from a seed.') + '</span>' + start + '<span class="small">gives you a seed of your own.</span>') + '</p>' +
      (WORKED_FIRST.indexOf(n) >= 0 ? '<p class="small">First do the tasks with seed ' + w + ', the one printed on this page with its results. Then run <code>make</code> again with your own seed and a new folder' +
        (has ? ': <code>python3 mission' + esc(n) + '.py make --seed ' + x.seed + ' --out state-' + x.seed + '</code>. In the commands after it, use that folder in place of <code>state</code>.' : '.') + '</p>'
        : (has ? '<p class="small">' + (n === '14' ? 'Put it in place of the <code>SEED=8</code> line in "Set up the shift".' : 'Put it in the <code>make</code> command, in place of the seed printed there.') + '</p>' : '') +
          (w === undefined ? '' : '<p class="small">Seed ' + w + ' is the worked example: this page prints its results. Use your own seed for your hand-in.</p>')) + '</div>';
  }

  views.mission = function (ctx, n) {
    const idx = ctx.idx, m = idx.byModule[n], doc = idx.A.docs[m.mission.doc];
    const split = splitSections(fillTables(doc.html, pageTables(ctx, 'mission:' + n), 'mission:' + n));
    const st = moduleState(idx, ctx.progress, m), last = st.lessons[st.lessons.length - 1], after = nextModule(idx, ctx.progress, n);
    const cp = trackOf(idx, ctx.progress) ? null : (idx.checkpointAfter || {})[n]; // a checkpoint asks about every module so far, so not in a track
    return crumbs([['Roadmap', 'home'], [m.label, 'module/' + m.number], [m.mission.title, '']]) +
      '<header class="page-head"><p class="kicker">' + esc(m.label + ': ' + m.title) + ' · Mission</p><h1>' + esc(m.mission.title + ': ' + m.mission.assignment.replace(/\.$/, '')) + '</h1>' +
      '<p class="meta-line">Hands-on work, not auto-graded. Your hand-in goes to your portfolio.' + (m.mission.seeded ? ' ' + badge('fresh data each attempt', 'ok') : '') + '</p>' +
      testLine(ctx, m, st) + seedLine(ctx, m) + sectionChips(split.sections, [['my-attempts', 'Your attempts']]) + '</header>' +
      '<article class="lesson mission">' + sectionCards(split.sections, [], null, { last: split.sections.length - 1, before: function (b) { return trackNotes(b, trackOf(idx, ctx.progress), 'mission-' + n, idx.C.marks); }, extra: function (heading) {
        return heading === 'What to hand in' ? { after: handinCard(ctx, m) } : null;
      } }) + '</article>' + attemptsCard(ctx, m) + publishCard(ctx, m) +
      '<nav class="pager" aria-label="Mission navigation">' + (last && last.doc ? link('lesson/' + last.slug, '← Lesson ' + esc(last.number), 'btn') : '') +
      link('module/' + m.number, esc(m.label) + ' page', 'btn') + casesOf(idx, trackOf(idx, ctx.progress), m).map(function (c) { return link('case/' + c.id, 'Case: ' + esc(c.org), 'btn'); }).join('') + (cp ? link('checkpoint/' + cp.number, 'Checkpoint ' + cp.number, 'btn') : '') +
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
    let h = '<header class="page-head"><p class="kicker">Portfolio</p><h1>Capstones and hand-ins</h1><p>What you build to show an employer: the capstones, which ask for new work, the portfolio packages, which collect finished work, and the hand-in from each module’s Mission.</p></header>';
    h += '<section class="card publish"><h2>Publish your work on GitHub</h2>' +
      '<p>Turn a finished Mission or capstone into a write-up an employer can read: what you built, what you found, the evidence and what you learned. The app gives you the headings, a question for each part and your hand-in as evidence; you write the rest and add your scripts and screenshots. Only what you wrote or picked is published.</p>' +
      '<ol class="steps"><li><b>Write it up.</b> Open a write-up below. A Mission&#39;s has one box per task and takes over your hand-in boxes, a capstone&#39;s has one box per part of its brief.</li>' +
      '<li><b>Check it.</b> Export first checks your write-ups and the text files in your export folder for passwords, keys and tokens in the forms it knows, and for user names in paths, email addresses, phone numbers and public IP addresses. It names every file it could not read. It does not know names of people, companies or servers: give it your own list, and read everything yourself.</li>' +
      '<li><b>Export.</b> The app writes a ready-to-publish folder where you choose, with a front page that links every write-up.</li>' +
      '<li><b>Publish.</b> Follow ' + guideLink(idx, 'Publish your portfolio with GitHub Desktop') + ': click by click, no command line. The app never asks for your GitHub password.</li></ol>' +
      '<p class="actions">' + link('portfolio/export', 'Check and export (' + ready + ' ready)', 'btn primary') + guideLink(idx, 'Publishing guide', 'btn') + '</p></section>';
    h += '<section class="card"><h2>Your front page</h2><p class="small">The README.md at the top of your portfolio repository: the first thing a visitor sees. Leave your name out if you prefer.</p>' +
      '<div class="wu-item"><label for="pf-name">Name or handle shown in the title</label><input type="text" id="pf-name" data-pf="name" maxlength="' + MAX_PORTFOLIO_NAME + '" value="' + esc(p.name || '') + '"></div>' +
      '<div class="wu-item"><label for="pf-about">About you: two or three sentences</label><textarea id="pf-about" data-pf="about" rows="3" maxlength="' + MAX_PORTFOLIO_ABOUT + '" placeholder="For example: Help desk technician moving into security operations. These labs show Linux, networking and detection work.">' + esc(p.about || '') + '</textarea></div></section>';
    h += '<section class="card"><h2>Lab write-ups: ' + readyLabs + ' ready</h2><table class="progress handins"><tbody>' + missions.map(function (m) {
      const s = writeupState(idx, ctx.progress, m);
      return '<tr><th scope="row">' + link('mission/' + m.number, esc(m.mission.title + ': ' + m.mission.assignment)) + '</th><td>' + badge(s.text, s.cls) + '</td><td>' +
        link('writeup/' + m.number, s.ready || s.draft ? 'Edit write-up' : 'Start write-up', 'btn' + (s.draft ? ' primary' : '')) + '</td></tr>';
    }).join('') + '</tbody></table><p class="small">You can start a write-up at any time; it is best once the Mission is handed in.</p></section>';
    const row = function (k) {
      const legacy = A.docs[k].text.indexOf(LEGACY_MARK) >= 0, c = (idx.capstones || []).filter(function (x) { return x.doc === k; })[0];
      const s = c ? writeupState(idx, ctx.progress, c) : null;
      return '<li>' + link(docRoute(k), esc(A.docs[k].title)) + (legacy ? ' ' + badge('legacy brief, port pending', 'muted') : '') +
        (c ? ' ' + badge(s.text, s.cls) + ' ' + link('writeup/' + c.number, s.ready || s.draft ? 'Edit write-up' : 'Start write-up', 'btn' + (s.draft ? ' primary' : '')) : '') + '</li>';
    };
    const isPack = function (k) { return (idx.capstones || []).some(function (c) { return c.doc === k && c.pack; }); }, packs = caps.filter(isPack), readyPacks = readyAll.filter(function (m) { return m.pack; }).length;
    h += '<section class="card"><h2>Capstones: ' + plural(ready - readyLabs - readyPacks, 'write-up', 'write-ups') + ' ready</h2><p class="small">New work: you decide what to do and defend it. Nobody has solved it for you in a Mission.</p><ul class="doclist">' + caps.filter(function (k) { return !isPack(k); }).map(row).join('') + '</ul></section>';
    if (packs.length) h += '<section class="card"><h2>Portfolio packages: ' + plural(readyPacks, 'write-up', 'write-ups') + ' ready</h2><p class="small">Finished Missions and lessons, put together as one project for a reader. They ask for little or no new work.</p><ul class="doclist">' + packs.map(row).join('') +
      '</ul><p class="small">A package built on Missions is written up in that Mission&#39;s folder, as CAPSTONE.md next to its README.md, so nothing is copied twice.</p></section>';
    const states = idx.modules.map(function (m) { return missionStatus(ctx.progress, m.number); });
    const handed = states.filter(function (x) { return x.state === 'handed in'; }).length;
    h += '<section class="card"><h2>Mission hand-ins: ' + handed + ' of ' + idx.modules.length + ' handed in</h2><p class="small">Each Mission&#39;s hand-in goes in its own folder in My_Work. Mark it handed in under the boxes on the Mission page; the status below comes from your progress.</p>' +
      '<table class="progress handins"><tbody>' + idx.modules.map(function (m, i) {
        const x = states[i];
        return '<tr><th scope="row">' + link('mission/' + m.number, esc(m.mission.title + ': ' + m.mission.assignment)) + '</th><td>' +
          badge(x.state + (x.date ? ' ' + x.date : x.state === 'handed in' ? ', date not recorded' : ''), x.state === 'handed in' ? 'ok' : x.state === 'in progress' ? '' : 'muted') +
          '</td><td><code>My_Work\\' + esc(handInFolder(m)) + '</code></td></tr>';
      }).join('') + '</tbody></table></section>';
    return h;
  };
  // from: 'field' (a write-up box or the front page), 'file' (the export folder) or 'add' (Add files). A button carries
  // what the finding is (findingId), so it never acts on another one when the list has changed in the meantime.
  function findingRow(x, from) {
    const cls = x.level === 'block' ? 'k-block' : x.level === 'warn' ? 'k-warn' : 'k-info';
    const lab = x.passed ? 'You checked' : x.level === 'block' ? 'Must fix' : x.level === 'warn' ? 'Look at' : 'Note';
    const max = x.level === 'block' ? 18 : 120, shown = x.more ? x.more + ' ' + x.match : (x.match.length > max ? x.match.slice(0, max) + '...' : x.match) + (x.times > 1 ? ' (' + x.times + ' times)' : '');
    const line = x.row ? ', line ' + x.row : '', id = findingId(x), about = ': ' + x.kind + ' in ' + x.where + line;
    const btn = function (action, text) { return '<button type="button" class="btn" data-action="' + action + '" data-from="' + from + '" data-id="' + id + '" aria-label="' + esc(text + about) + '">' + esc(text) + '</button>'; };
    return '<li class="flag"><span class="kind ' + cls + '">' + lab + '</span><span><b>' + esc(x.kind) + '</b> in ' + esc(x.where) + line + '<br><code>' + esc(shown) + '</code>' +
      (x.made === 2 ? '<br><span class="small">A hash from your own computer can be cracked.</span>' : '') + '</span><span class="act">' +
      (from === 'field' && x.fix !== null ? btn('wu-fix', 'Replace with ' + (x.fix.length > 28 ? x.fix.slice(0, 25) + '...' : x.fix)) : '') +
      (x.level === 'block' && passId(x) ? btn('find-pass', x.more ? (x.made ? 'I made all of these passwords up for a lab' : 'I checked all of these lines, none is a secret') : x.made ? 'I made this password up for a lab' : 'I checked this, it is not a secret') : '') +
      (from === 'field' ? link(x.module === undefined ? 'portfolio' : 'writeup/' + x.module, 'Go to it', 'btn') : '') + '</span></li>';
  }
  // What Add files found in each file (MF-124): on the write-up page, because the next export may be far away.
  function addResultView(ui, n) {
    const a = ui.addResult;
    if (!a || a.n !== String(n)) return '';
    return '<div id="add-result" tabindex="-1"><h3>Add files: what the app found</h3>' + a.files.map(function (f) {
      const list = applyPassed(f.findings, ui.passed), stop = list.some(function (x) { return x.level === 'block'; });
      return '<p><b>' + esc(f.name) + '</b>: ' + (f.copied ? 'copied into <code>' + esc(f.path) + '</code>.' : f.no ? 'not copied, ' + esc(f.no) + '.' : 'not copied. ' + (stop ? 'Take the secret out of the file and add it again' + (list.some(function (x) { return x.level === 'block' && passId(x); }) ? ', or press the button if the line is not a secret' : '') + '.' : 'Add it again.')) +
        (f.why ? ' <b>Not read by the app</b> (' + esc(f.why) + '): open it yourself and look for names, addresses and passwords.' + (/^picture/.test(f.why) ? ' ' + HIDDEN_DATA : '') : f.copied && !list.length ? ' Nothing found in a form the app knows.' : '') + '</p>' +
        (list.length ? '<ul class="flags">' + byLevel(list).slice(0, 200).map(function (x) { return findingRow(x, 'add'); }).join('') + '</ul>' : '');
    }).join('') + '</div>';
  }
  const HIDDEN_DATA = 'A picture can also hold hidden data, such as the place where a photo was taken, a name or a device: the app does not read that either.';
  function exportFindings(idx, progress, words, passed) { // findings in the ready write-ups' own fields, for the export page
    const out = [];
    readyWriteups(idx, progress).forEach(function (m) {
      scrubWriteup(idx, progress, m, words).forEach(function (x) { out.push(Object.assign({ where: wuWhere(m) + ', ' + x.label, module: m.number }, x)); });
    });
    return byLevel(applyPassed(out.concat(scrubPortfolio(progress, words)), passed));
  }
  function portfolioExportView(ctx) {
    const ui = ctx.ui || {}, words = ui.ownWords || '', code = function (x) { return '<code>' + esc(x) + '</code>'; };
    const idx = ctx.idx, list = readyWriteups(idx, ctx.progress), found = exportFindings(idx, ctx.progress, words, ui.passed), last = ui.exportResult;
    const gaps = list.map(function (m) { return { m: m, parts: writeupGaps(idx, ctx.progress, m) }; }).filter(function (x) { return x.parts.length; });
    const blocks = found.filter(function (x) { return x.level === 'block'; }).length, warns = found.filter(function (x) { return x.level === 'warn'; }).length;
    let h = crumbs([['Portfolio', 'portfolio'], ['Check and export', '']]) +
      '<header class="page-head"><p class="kicker">Portfolio · Export</p><h1>Check before you publish</h1>' +
      '<p>Everything you export becomes public once you push it to a public repository, and stays in its history. The app checks your ready write-ups now, and every file in your export folder when you export. It names each file it cannot read, such as a screenshot, a PDF, a Word file or a zip: open those yourself and look for names, addresses and passwords. ' + HIDDEN_DATA + '</p></header>';
    if (!list.length) return h + '<section class="card"><h2>No write-up is ready yet</h2><p>Open a write-up from the ' + link('portfolio', 'Portfolio') + ' page, fill it in and click Mark ready.</p></section>';
    h += '<section class="card" id="export-findings"><h2>Safety check: ' + plural(blocks, 'must fix', 'must fix') + ', ' + plural(warns, 'to look at', 'to look at') + '</h2>' +
      (found.length ? '<ul class="flags">' + found.map(function (x) { return findingRow(x, 'field'); }).join('') + '</ul>' : '<p>Nothing found in ' + plural(list.length, 'ready write-up') + '.</p>') +
      '<p class="small">Checked for private keys, passwords and secrets, password hashes, cloud keys and access tokens, user names in Windows, WSL and Linux paths and in prompts, computer names that Windows gives out, email addresses, phone numbers in common forms, hardware addresses, public IP addresses and long hashes. Export stays locked until every "Must fix" is gone. It misses secrets in forms it does not know, so read your write-ups yourself too, and scan the finished folder with Gitleaks before you push' + (idx.bySlug['secrets-in-code'] ? ' (' + link('lesson/secrets-in-code', 'Lesson ' + esc(idx.bySlug['secrets-in-code'].number)) + ' shows how)' : '') + '.</p></section>';
    h += '<section class="card" id="own-words"><h2>Your own words to look for</h2><p class="small">No rule can know the names of people, companies, schools or servers. List yours here, one per line: your full name, your user name, your employer, the name of your home network. Leave your name off the list if it is meant to be public, for example in your title or a LICENSE file. The export stops when one of them stands in a write-up, in a text file or in a file name.</p>' +
      '<div class="wu-item"><label for="own-words-box">Words that must not go out (<span id="own-words-count">' + plural(linesOf(words).length, 'word') + '</span>)</label><textarea id="own-words-box" data-ownwords rows="4" maxlength="' + MAX_OWN_WORDS + '" autocomplete="off" spellcheck="false">' + esc(words) + '</textarea></div>' +
      '<p class="actions"><button type="button" class="btn" data-action="own-words-check">Check with these words</button><button type="button" class="btn" data-action="own-words-forget">Forget this list</button></p>' +
      '<p class="small">The list stays in this browser only. It is not in the export, not in your progress file and not in the course folder, so a second computer needs its own. Clear progress does not remove it: use Forget this list, above all on a computer you share.</p></section>';
    h += '<section class="card"><h2>What the export writes</h2><p class="small">To a folder you pick outside the course folder, for example the folder GitHub Desktop made for your portfolio repository. It never deletes anything, and never replaces a README.md, NOTES.md or CAPSTONE.md that you wrote or edited yourself, unless you tell it to.</p>' +
      (gaps.length ? '<div id="export-gaps"><p><b>Not written yet.</b> These parts are empty and will be left out:</p><ul>' + gaps.map(function (x) { return '<li>' + link('writeup/' + x.m.number, esc(wuName(x.m))) + ': ' + esc(x.parts.join(', ')) + '</li>'; }).join('') + '</ul></div>' : '') +
      '<pre class="tree">your-portfolio\\\n  README.md            front page: about you, skills, one row per write-up\n  .gitignore\n' + list.map(function (m) {
        if (m.cap && m.lead) return '  ' + writeupFolder(m) + '\\\n    CAPSTONE.md      ' + m.label + ', next to the Mission write-up it builds on';
        return '  ' + writeupFolder(m) + '\\\n    README.md\n' + (m.cap || !/\n- /.test(notesMarkdown(idx, ctx.progress, m)) ? '' : '    NOTES.md\n') + '    files\\          your scripts, rules, configs\n    screenshots\\    your images';
      }).join('\n') + '</pre>' +
      (ctx.ui.noFolder ? '<p class="note">This browser cannot write into a folder. Edge and Chrome on a computer can. Here, get each file below and save it in your portfolio folder under the name shown. The app cannot look into that folder from this browser, so scan it with Gitleaks before you push.</p>' +
        (blocks ? '<p id="export-go">' + 'Fix ' + plural(blocks, 'item') + ' first. Then the files appear here.</p>' : '<ul class="pf-files" id="export-go">' + portfolioFiles(idx, ctx.progress).map(function (f) {
          const at = ' data-target="' + esc(f.path) + '"', name = esc(f.path.replace(/\//g, '\\'));
          return '<li><code>' + name + '</code> <button type="button" class="btn" data-action="pf-download"' + at + ' aria-label="Download ' + name + '">Download</button> <button type="button" class="btn" data-action="pf-copy"' + at + ' aria-label="Copy the text of ' + name + '">Copy text</button></li>';
        }).join('') + '</ul>') + '<p class="actions">' + guideLink(idx, 'Publishing guide', 'btn') + '</p></section>' :
      '<p class="actions" id="export-go"><button type="button" class="btn primary" data-action="portfolio-export"' + (blocks ? ' disabled' : '') + '>' + (blocks ? 'Export (fix ' + plural(blocks, 'item') + ' first)' : 'Export ' + plural(list.length, 'write-up') + (gaps.length ? ' without the parts named above' : '')) + '</button>' +
      guideLink(idx, 'Publishing guide', 'btn') + '</p></section>');
    if (last) {
      h += '<section class="card" id="export-result"><h2>' + (last.blocked ? 'Not exported: fix the files below first' : 'Exported') + '</h2>';
      const ff = last.findings.filter(function (x) { return !x.key; }), pick = function (test) { return ff.filter(test); };
      const must = pick(function (x) { return x.level === 'block'; }), look = pick(function (x) { return x.level === 'warn'; }), waved = pick(function (x) { return x.passed; });
      const rows = function (l) { return '<ul class="flags">' + l.slice(0, 200).map(function (x) { return findingRow(x, 'file'); }).join('') + '</ul>' + (l.length > 200 ? '<p>And ' + (l.length - 200) + ' more: fix these first, then export again.</p>' : ''); };
      if (last.again) h += '<p><b>Nothing stops the export any more.</b> Press Export again: the app reads the folder once more and then writes.</p>';
      if (must.length) h += '<p><b>These files stop the export.</b> Move a key or password file out of the folder. In a text file, remove the secret and save it. Then export again. If a line only looks like a password, read it, then press the button next to it. Was it a real key or password, and is it already in a commit? Then replace it: deleting the file does not take it out of the history.</p>' + rows(must);
      else if (last.blocked && !last.again) h += '<p>A write-up or your front page holds something that must go: see the list at the top of this page.</p>';
      if (look.length) h += '<p><b>Look at these lines</b> in your files: fine in a lab, not fine if they are yours.</p>' + rows(look);
      if (waved.length) h += '<p><b>Not a secret, as you said</b>, for these lines and until you close or reload this page:</p>' + rows(waved);
      h += '<p>' + plural(last.checked.length, 'file') + ' in the folder read without a "Must fix": the app found no secret there in a form it knows' + (waved.length ? ', apart from the lines you said are none' : '') + '. That is a help, not a proof: scan the folder with Gitleaks too.</p>';
      if (last.unread.length) {
        const why = {}; last.unread.forEach(function (x) { (why[x.why] = why[x.why] || []).push(x.path || 'the folder itself'); });
        h += '<div id="export-unread"><p><b>Not read by the app: ' + plural(last.unread.length, 'entry', 'entries') + '.</b> Open each one yourself before you publish:</p><ul>' + Object.keys(why).sort().map(function (k) { return '<li>' + esc(k) + ': ' + why[k].map(code).join(', ') + '</li>'; }).join('') + '</ul></div>';
      }
      if (last.unread.some(function (x) { return /^picture/.test(x.why); })) h += '<p class="small">' + HIDDEN_DATA + '</p>';
      if (last.edited.length) h += '<div id="export-edited"><p><b>Your edited files.</b> ' + (last.edited.some(function (x) { return x.old; }) ? 'These differ from what the app would write, and an older version of the app made them without a mark, so it cannot tell whether you edited them.' : 'You changed these after the app wrote them.') +
        ' They keep your text. Press the button only if the text from the app should take its place: what you typed in the file is then gone, unless it is in your repository already.</p><ul class="flags">' + last.edited.map(function (x) {
        const on = !!(ui.replace && own(ui.replace, x.id)), text = on ? 'Keep my edited file' : 'Replace my edited file';
        return '<li class="flag"><span class="kind ' + (on ? 'k-warn' : 'k-info') + '">' + (on ? 'Replace' : 'Kept') + '</span><span>' + code(x.path) + (on ? '<br>The next export replaces it.' : '') + '</span><span class="act"><button type="button" class="btn" data-action="file-replace" data-id="' + x.id + '" aria-label="' + esc(text + ': ' + x.path) + '">' + text + '</button></span></li>';
      }).join('') + '</ul></div>';
      if (last.earlier.length) h += '<p><b>Left from an earlier export:</b> ' + last.earlier.map(code).join(', ') + '. This export does not write them again, so they keep their old text. Delete them if that write-up should not be public.</p>';
      if (!last.blocked) h += '<p>' + plural(last.written.length, 'file') + ' written, ' + last.same.length + ' unchanged.' +
        (last.replaced.length ? ' Of these, replaced with the new text: ' + last.replaced.map(code).join(', ') + '.' : '') +
        (last.skipped.length ? ' Not replaced, because the app did not write them: ' + last.skipped.map(esc).join(', ') + '.' : '') + '</p>';
      if (last.alone && last.alone.length) h += '<p><b>A portfolio package without its Mission:</b> ' + last.alone.map(function (x) { return '<code>' + esc(x) + '</code>'; }).join(', ') + ' holds CAPSTONE.md but no README.md yet. Mark that Mission&#39;s write-up ready too and export again, so the folder has its front page.</p>';
      if (last.missing.length) h += '<p><b>Missing files</b> your write-ups name: ' + last.missing.map(function (x) { return '<code>' + esc(x) + '</code>'; }).join(', ') + '. Add them with Add files on the write-up, or fix the name.</p>';
      if (last.binaries.length) h += '<p><b>Look at these before you publish:</b> ' + last.binaries.map(function (x) { return '<code>' + esc(x) + '</code>'; }).join(', ') + '. Programs, archives, captures, disk images and course lab kit files do not belong in a portfolio: move them out of the folder.</p>';
      if (!last.blocked) h += '<p>Next: in GitHub Desktop, commit and push. ' + guideLink(idx, 'Publishing guide') + ' shows each click. Nothing found does not mean nothing is there: read the folder once as a stranger would.</p>';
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
  // The app's own pages, found by name and exam code (MF-73): [{ route, title, about, words }], the exam maps first.
  // A search word finds a page when one of the page's words begins with it.
  const EXAM_WORDS = { 'SY0-801': 'security+ sec+ sy0-701 sy0701 v8 plus', 'CS0-004': 'cysa+ cs0-003 cs0003 cybersecurity analyst plus', 'SC-200': 'sentinel defender' };
  function examMaps(idx) { // [{ route, S }] in the order of the page Exam maps
    const E = idx.C.exammaps || {}, S = idx.C.secplus;
    return (S && S.objectives ? [{ route: 'secplus', S: S }] : []).concat(Object.keys(E).map(function (k) { return { route: 'exam/' + k, S: E[k] }; }));
  }
  function examName(S) { return S.examName + ' ' + S.exam; }
  function appPages(idx) {
    if (idx._pages) return idx._pages;
    const add = function (route, title, about, more) {
      const t = (title + ' ' + (more || '')).toLowerCase();
      return { route: route, title: title, about: about, words: t.split(/[\s,?&()]+/).concat(t.replace(/-/g, '').split(/[\s,?&()]+/)).filter(Boolean) };
    };
    return (idx._pages = examMaps(idx).map(function (x) { return add(x.route, examName(x.S) + ' map', 'Each exam objective with the lessons that teach it.', 'exam maps certification objectives ' + (EXAM_WORDS[x.S.exam] || '')); }).concat([
      add('exams', 'Exam maps', 'The maps for ' + examMaps(idx).map(function (x) { return x.S.exam; }).join(', ') + '.', 'certification certificate'),
      add('tracks', 'Role tracks', 'Shorter routes through the course, one for each kind of entry-level job.', 'job career hours time')],
      (idx.C.tracks || []).map(function (t) { return add('tracks/' + t.id, t.title + ' track', t.summary, 'role tracks ' + t.id); }), [
      add('cases', 'Cases', 'Short problems without steps: you decide what happened, then compare with a key.', 'practice unguided investigation evidence')].concat((idx.cases || []).map(function (c) { return add('case/' + c.id, 'Case: ' + c.title, 'A case without steps, about ' + hourRange(c.minutes) + '.', 'cases practice'); }), [
      add('flashcards', 'Flashcards', 'Recall the key terms of every lesson.', 'cards practice'),
      add('lab', 'PC & lab setup', 'What to install for each module, and what the PC check found.', 'check computer memory ram virtualbox wsl2 tools install'),
      add('portfolio', 'Portfolio', 'Capstones, hand-ins and the export for GitHub.', 'capstones hand-ins export github'),
      add('home', 'Module tests and checkpoints', 'Both stand on the roadmap: a test on the page of each module, and a checkpoint after some of them.', 'tests quiz questions score'),
      add('progress', 'Progress & backup', 'Save, export and import your progress.', 'save export import'),
      add('library', 'Library', 'The lab toolkit and the reference library.', 'reference toolkit'),
      add('glossary', 'Glossary', 'Every key term, with the lesson that teaches it.', 'terms definitions')],
      idx.A.docs[STUCK_DOC] ? [add('stuck', idx.A.docs[STUCK_DOC].title, 'How to search, where to ask, and who can review your work.', 'help ask question community review')] : [])));
  }
  function searchCourse(idx, query, limit) {
    const words = String(query || '').toLowerCase().split(/\s+/).filter(function (w) { return w.length > 1; });
    if (!words.length) return [];
    const A = idx.A, out = [], pages = appPages(idx).filter(function (p) { return words.every(function (w) { return p.words.some(function (x) { return x.indexOf(w) === 0; }); }); });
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
    return { docs: out.slice(0, limit || 50), total: out.length, terms: terms.slice(0, 20), pages: pages };
  }
  views.search = function (ctx, q) {
    const r = searchCourse(ctx.idx, q, 50);
    let h = '<header class="page-head"><p class="kicker">Search</p><h1>Search the course</h1>' +
      '<form class="searchbox" data-search><label>Words to find <input type="search" name="q" value="' + esc(q || '') + '" placeholder="Try phishing, VLAN, hashing"></label><button class="btn primary" type="submit">Search</button></form>' +
      '<p class="small">Searches lessons, module overviews, Missions, capstones and the glossary, and the names of the app&#39;s own pages, such as the exam maps.</p></header>';
    if (!q) return h;
    if (!r.total && !(r.terms && r.terms.length) && !(r.pages && r.pages.length)) return h + '<p>No matches for “' + esc(q) + '”.</p>';
    if (r.pages && r.pages.length) {
      h += '<section class="card app-pages"><h2>Pages in the app</h2><ul class="results">' + r.pages.map(function (x) { return '<li>' + link(x.route, esc(x.title)) + '<p class="small">' + esc(x.about) + '</p></li>'; }).join('') + '</ul></section>';
      if (!r.total && !r.terms.length) return h;
    }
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
    let h = '<header class="page-head"><p class="kicker">Glossary</p><h1>' + rows.length + ' key terms' + (m ? ' in ' + esc(moduleName(m)) : az ? ', A to Z' : ', by module') + '</h1>' +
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

  // Results of the cards (MF-94): cards[<slug>][<hash of the term>] = { box, due, on }. Box 0: to be seen again today.
  // Known: one box up, and back after that many days. The gaps and the limit are judgments, not from a study.
  const CARD_GAPS = [1, 3, 7, 21, 60], CARD_LIMIT = 50;
  function cardOf(progress, r) { const s = (progress.cards || {})[r[2]], k = hashOf(r[0]); return s && own(s, k) ? s[k] : null; }
  function dayPlus(day, n) { const p = day.split('-'); return new Date(Date.UTC(Number(p[0]), Number(p[1]) - 1, Number(p[2]) + n)).toISOString().slice(0, 10); }
  function setCard(progress, r, knew, nowIso) {
    const now = nowIso || new Date().toISOString(), today = dayOf(now), old = cardOf(progress, r), out = copyProgress(progress), all = Object.assign({}, out.cards || {}), c = Object.assign({}, all[r[2]] || {});
    const box = !knew ? 0 : old && old.box && old.due > today ? old.box : Math.min(CARD_GAPS.length, (old ? old.box : 0) + 1); // known before it was due: no box higher
    c[hashOf(r[0])] = { box: box, due: !knew ? today : old && old.box && old.due > today ? old.due : dayPlus(today, CARD_GAPS[box - 1]), on: now };
    all[r[2]] = c; out.cards = all;
    return topOrder(out);
  }
  // Due today: answered cards whose day has come, then new ones from lessons marked read, in course order.
  function dueCards(idx, progress, today) {
    const rows = deckFor(idx, 'all'), known = rows.filter(function (r) { const c = cardOf(progress, r); return c && c.box && dayOf(c.on) === today; }).length;
    const back = rows.filter(function (r) { const c = cardOf(progress, r); return c && c.due <= today; }), fresh = rows.filter(function (r) { return !cardOf(progress, r) && isRead(progress, r[2]); });
    back.sort(function (x, y) { const a = cardOf(progress, x).due, b = cardOf(progress, y).due; return a < b ? -1 : a > b ? 1 : 0; });
    return { list: back.concat(fresh).slice(0, Math.max(0, CARD_LIMIT - known)), all: back.length + fresh.length, known: known };
  }
  // The pass through a deck: { rows, order, i }. Started once, so that answers do not move the cards under the learner.
  function cardRun(idx, progress, fc, today) {
    if (fc.run) return fc.run;
    const rows = fc.deck === 'due' ? dueCards(idx, progress, today).list : deckFor(idx, fc.deck), order = fc.order && fc.order.length === rows.length ? fc.order : rows.map(function (_, i) { return i; });
    const open = order.findIndex(function (k) { const c = cardOf(progress, rows[k]); return !c || c.due <= today; });
    return { rows: rows, order: order, i: typeof fc.i === 'number' ? Math.min(fc.i, Math.max(0, rows.length - 1)) : Math.max(0, open) };
  }
  function answerCard(progress, run, knew, nowIso) { // { progress, run }: a missed card comes back after five others, or at the end
    const k = run.order[run.i], order = run.order.slice();
    if (!knew) order.splice(Math.min(order.length, run.i + 6), 0, k);
    return { progress: setCard(progress, run.rows[k], knew, nowIso), run: { rows: run.rows, order: order, i: run.i + 1, known: (run.known || 0) + (knew ? 1 : 0), again: (run.again || 0) + (knew ? 0 : 1) } };
  }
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
    const idx = ctx.idx, fc = ctx.ui.fc, p = ctx.progress, today = dayOf(new Date(ctx.now || Date.now()).toISOString()), run = cardRun(idx, p, fc, today), due = dueCards(idx, p, today), n = run.order.length;
    const card = run.rows[run.order[run.i]], dueText = due.list.length ? '<b>' + plural(due.list.length, 'card') + ' due today.</b>' + (due.all > due.list.length ? ' ' + (due.all - due.list.length) + ' more wait for the next days: at most ' + CARD_LIMIT + ' a day.' : '') : 'No card is due today.';
    let h = '<header class="page-head"><p class="kicker">Flashcards</p><h1>Recall the key terms</h1><p>Say the definition out loud, then flip. Built from every lesson’s Key terms list.</p>' +
      '<p class="fc-due">' + dueText + '</p><p class="small">Due today holds the cards you answered before whose day has come, and new ones from the lessons you marked as read. A card you knew comes back after ' + CARD_GAPS.slice(0, -1).join(', ') + ' and then ' + CARD_GAPS[CARD_GAPS.length - 1] + ' days. A card you missed comes back in the same round.</p>' +
      '<label class="filter">Deck <select data-action="fc-deck"><option value="due"' + (fc.deck === 'due' ? ' selected' : '') + '>Due today (' + due.list.length + ')</option><option value="all"' + (fc.deck === 'all' ? ' selected' : '') + '>All modules (' + (idx.C.glossary || []).length + ' cards)</option>' +
      idx.modules.map(function (m) { return '<option value="' + esc(m.number) + '"' + (fc.deck === m.number ? ' selected' : '') + '>' + esc(m.label + ': ' + m.title) + ' (' + deckFor(idx, m.number).length + ')</option>'; }).join('') +
      '</select></label></header>';
    if (!card) return h + '<section class="card flashcard fc-done"><h2 id="fc-end" tabindex="-1">' + (n ? 'End of this deck' : 'Nothing to do in this deck') + '</h2><p>' + (n ? 'Knew it: ' + (run.known || 0) + '. Again: ' + (run.again || 0) + '. Your answers are saved with your progress.' : fc.deck === 'due' ? 'No card is due today. Mark a lesson as read and its key terms come here, or choose a module above.' : 'This deck is empty.') + '</p>' +
      (n ? '<p class="actions"><button type="button" class="btn primary" data-action="fc-restart">Start this deck again</button></p>' : '') + '</section>';
    const l = idx.bySlug[card[2]], c = cardOf(p, card), at = fc.flipped ? 'fc-def' : 'fc-term';
    h += '<section class="card flashcard' + (fc.flipped ? ' flipped' : '') + '"><p class="kicker">Card ' + (run.i + 1) + ' of ' + n + ' · Lesson ' + esc(l.number) + (c ? ' · ' + (c.due <= today ? 'due today' : 'back on ' + esc(c.due)) : '') + '</p>' +
      '<p class="fc-term" id="fc-term">' + inlineMd(card[0]) + '</p>' +
      (fc.flipped ? '<p class="fc-def" id="fc-def">' + inlineMd(card[1]) + '</p><p class="small">' + link('lesson/' + card[2], 'Open Lesson ' + esc(l.number + ': ' + l.title)) + '</p>' +
        '<p class="actions fc-answer"><button type="button" class="btn" data-action="fc-again">Again</button><button type="button" class="btn" data-action="fc-knew">Knew it</button></p>' : '') +
      '<p class="actions"><button type="button" class="btn" data-action="fc-prev"' + (run.i === 0 ? ' disabled' : '') + '>← Previous</button>' +
      '<button type="button" class="btn primary" data-action="fc-flip" aria-describedby="' + at + '">' + (fc.flipped ? 'Hide definition' : 'Flip') + '</button>' +
      '<button type="button" class="btn" data-action="fc-next"' + (run.i >= n - 1 ? ' disabled' : '') + '>Next →</button>' +
      '<button type="button" class="btn" data-action="fc-shuffle">Shuffle</button></p>' +
      '<p class="small fc-help">Keyboard: F flips the card. After that, A means Again and K means Knew it. The left and right arrow keys go back and forward.</p></section>';
    return h;
  };

  // ------------------------------------------------------------------ progress and backup
  // When the last export and the last folder save were, and whether another one is due (MF-52). b: what stands under BACKUP_KEY:
  // { since, export: { on, read, mark }, folder: { on, read, mark } }. mark: the hash of the work that was copied then.
  const DUE_LESSONS = 10, DUE_DAYS = 14;
  function workMark(p) { const x = Object.assign({}, p); delete x.base; delete x.settings; return hashOf(x); }
  function readCount(p) { return Object.keys(p.lessons).filter(function (s) { return p.lessons[s].read; }).length; }
  function cleanBackup(text) {
    let v = null;
    try { v = JSON.parse(text); } catch (e) { /* not ours */ }
    const one = function (x) { return isObj(x) && isIso(x.on) && intIn(x.read, 0, 100000) && typeof x.mark === 'string' ? { on: x.on, read: x.read, mark: x.mark } : null; };
    return isObj(v) ? { since: isIso(v.since) ? v.since : '', export: one(v.export), folder: one(v.folder) } : { since: '', export: null, folder: null };
  }
  function backupDue(b, p, now) { // '' or why a backup is due
    const last = [b.export, b.folder].filter(Boolean).sort(function (x, y) { return x.on < y.on ? 1 : -1; })[0], read = readCount(p);
    if (canon(Object.assign({}, natural(p), { settings: undefined })) === canon(emptyProgress()) || (last && last.mark === workMark(p))) return '';
    const more = read - (last ? last.read : 0), from = last ? last.on : b.since, days = from ? Math.floor((now - Date.parse(from)) / 86400000) : 0;
    if (more < DUE_LESSONS && days < DUE_DAYS) return '';
    return (last ? 'Your last backup is from ' + dayOf(last.on) + '.' : 'You have no backup of your progress yet.') + (more >= DUE_LESSONS ? ' You have read ' + plural(more, 'lesson') + (last ? ' since then.' : ' so far.') : last ? ' You have added work since then.' : ' This browser has held your work for ' + plural(days, 'day') + '.');
  }
  function backupLine(ctx) { // for the Roadmap
    const why = ctx.ui && ctx.ui.backup ? backupDue(ctx.ui.backup, ctx.progress, Date.now()) : '';
    return why ? '<p class="note backup-due">' + esc(why) + ' It is only in this browser. ' + link('progress', 'Back it up now') + '</p>' : '';
  }
  function backupDates(ctx) { // for Progress & backup
    const b = ctx.ui && ctx.ui.backup;
    if (!b) return '';
    const one = function (x) { return x ? dayOf(x.on) + ' (' + plural(x.read, 'lesson') + ' read then' + (x.mark === workMark(ctx.progress) ? ', nothing new since' : '') + ')' : 'never in this browser'; }, due = backupDue(b, ctx.progress, Date.now());
    return '<p class="backup-dates">Last export started: <b>' + esc(one(b.export)) + '</b>.' + (ctx.ui.noFolder ? '' : ' Last save to the course folder: <b>' + esc(one(b.folder)) + '</b>.') + '</p>' + (due ? '<p class="note">' + esc(due) + ' Make a backup now.</p>' : '');
  }
  const UNREAD_WHY = { damaged: 'It is damaged: a part of it is missing.', newer: 'A newer copy of the course wrote it.', older: 'It comes from the old app, before version 4.', other: 'It is not a progress record of this course.' };
  views.progress = function (ctx) {
    const idx = ctx.idx, p = ctx.progress;
    const totalRead = idx.lessons.filter(function (l) { return isRead(p, l.slug); }).length;
    let h = '<header class="page-head"><p class="kicker">Progress &amp; backup</p><h1>' + totalRead + ' of ' + idx.lessons.length + ' lessons read</h1>' + backupDates(ctx) + (ctx.ui.noFolder ? '<p class="note no-folder">This browser cannot save into a folder, so <b>Export progress file</b> is your backup. Edge and Chrome on a computer can save into the course folder. Firefox and Safari work too, with Export and Import.' + (ctx.ui.online ? ' Safari can delete this progress after seven days of use without a visit to this site, so export often.' : '') + '</p>' : '') +
      (ctx.ui.online ? '<p>Lessons read, your answers, your notes and your Mission attempts are kept in this browser, for this web address only. Nothing is sent to anyone. Another browser or device starts empty, and so does a copy of the course on your PC: move your progress with Export and Import, which merges.' + (ctx.ui.noFolder ? '' : ' If you have the course folder on this PC too, <b>Save to course folder</b> can also write to its <code>My_Work\\progress.json</code>. The copy on your PC may be older than this site. It then asks before it saves in that folder again.') + '</p>' :
      ctx.ui.noFolder ? '<p>Lessons read, your answers, your notes and your Mission attempts are kept in this browser. Another browser starts empty: move your progress with Export and Import, which merges. Text that differs in both copies is kept twice, and the second one is listed on this page.</p>' :
      '<p>Lessons read, your answers, your notes and your Mission attempts are kept in this browser. The launcher and a double-click on Start_Here.html share them only when both open the same browser (Edge or Chrome as your default browser); otherwise open the course one way, or move progress with Export and Import, which merges. Export a backup file now and then. <b>Save to course folder</b> (also <b>Save</b> at the top of every page) also writes them to <code>My_Work\\progress.json</code> and makes the ' + idx.modules.length + ' hand-in folders; if that file already exists, the two copies are merged first. Text that was changed or deleted only in the file since your last save replaces yours, and so does a longer text that contains all of yours. Otherwise yours stays in place and the other text is listed on this page. The file that was replaced stays beside it as <code>progress.previous.json</code>, until the next save that changes something. ' + (ctx.home ? 'This copy of the course saves in <code>' + esc(ctx.home.work) + '</code>. The first time, the browser asks you to pick the course folder; the course checks that it is the right one.' : 'This browser remembers the folder you picked; to use another copy of the course, press <b>Save to another folder</b>.') + '</p>') +
      '<p class="small">' + plural(Object.keys(p.lessons).filter(function (s) { return p.lessons[s].notes; }).length, 'lesson') + ' with notes; ' + plural(Object.keys(p.answers || {}).filter(function (sc) { return sc.indexOf(':') < 0; }).length, 'lesson') + ' with saved answers; ' +
      plural(idx.modules.filter(function (m) { return attemptsOf(p, m.number).length; }).length, 'Mission') + ' started; ' +
      idx.modules.filter(function (m) { return missionStatus(p, m.number).state === 'handed in'; }).length + ' handed in.</p>' +
      '<p class="actions">' + (ctx.ui.noFolder ? '' : '<button type="button" class="btn primary" data-action="save-folder">Save to course folder</button>' +
      (ctx.home ? '' : '<button type="button" class="btn" data-action="save-folder" data-pick>Save to another folder</button>')) +
      '<button type="button" class="btn' + (ctx.ui.noFolder ? ' primary' : '') + '" data-action="export">Export progress file</button>' +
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
    const lost = ctx.ui.unread || [];
    if (lost.length) h += '<section class="card" id="unread-records" data-open><h2>Progress this copy could not read</h2><p class="small">This browser held a record that the course could not read. Each one was kept as it was. Download it before you remove it: a newer copy of the course may read it, or someone may be able to repair it.</p>' +
      lost.map(function (x) {
        const on = dayOf(x.kept);
        return '<h3>Kept on ' + esc(on) + '</h3><p>' + esc(UNREAD_WHY[x.why] || UNREAD_WHY.other) + ' ' + esc(String(Math.ceil(x.size / 1024))) + ' KB.</p><p class="actions"><button type="button" class="btn" data-action="unread-download" data-target="' + esc(x.key) + '" aria-label="Download the record kept on ' + esc(on) + '">Download</button>' +
          '<button type="button" class="btn danger" data-action="unread-drop" data-target="' + esc(x.key) + '" aria-label="Remove the record kept on ' + esc(on) + '">Remove</button></p>';
      }).join('') + '</section>';
    const more = moreList(idx, p);
    if (more.length) h += '<section class="card" id="more-parts"><h2>Saved work this copy cannot show</h2><p>A newer copy of the course wrote these parts, or this copy found them damaged or too long. They stay in your progress. Every save and export carries them along unchanged.</p><ul>' +
      more.slice(0, 40).map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + (more.length > 40 ? '<li>and ' + (more.length - 40) + ' more</li>' : '') + '</ul><p class="actions"><button type="button" class="btn" data-action="more-download">Download these parts</button></p></section>';
    h += '<section class="card" id="left" data-open><h2>What is left</h2><div data-pace-out="left">' + paceLeft(idx, p) + '</div>' +
      paceField(p) + PACE_NOTE + '</section>';
    for (const part of idx.C.parts) {
      h += '<section class="card"><h2>' + esc(part.title) + '</h2><table class="progress"><tbody>' + part.modules.map(function (pm) {
        const m = idx.byModule[pm.number], st = moduleStats(m, p);
        return '<tr><th scope="row">' + link('module/' + m.number, esc(m.label + ': ' + m.title)) + (isAside(p, m.number) ? ' ' + badge('set aside', 'muted') : '') + '</th><td>' + st.read + ' of ' + st.total + '</td><td>' + bar(st) + '</td></tr>';
      }).join('') + '</tbody></table></section>';
    }
    if ((idx.cases || []).length) h += '<section class="card"><h2>Cases</h2><table class="progress"><tbody>' + idx.cases.map(function (c) { return '<tr><th scope="row">' + link('case/' + c.id, esc(c.title)) + '</th><td>' + esc(caseState(idx, p, c)) + '</td></tr>'; }).join('') + '</tbody></table></section>';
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
  // MF-167: what the report's figures mean for each kind of lab. rows: computer_needs.json "check" (course-v3.js lab.check).
  // Memory there is the size a computer is sold with, in GB. Windows reports less than that, because the firmware and the
  // graphics chip keep a part for themselves. PC_MARGIN allows an eighth: 7 GiB reported still counts as an 8 GB PC and
  // 14 GiB as a 16 GB one. That eighth is a judgment, not a measurement: no 8 GB PC was tried.
  const PC_MARGIN = 7 / 8, NO_VM = "If your computer can't run a VM";
  const TRIED_ON = 'We ran all labs but one on a PC with 32 GB; the smaller sizes are worked out.';
  // The way without a virtual machine for a row of computer_needs.json "check": a Mission, or a lesson and its section. A row
  // that is not named here gets the lab list of the setup page, which has the way for every lab.
  const LAB_LIST = 'Every lab with a virtual machine or a container';
  const NO_VM_WAYS = { wsl: ['mission/1'], guest: ['mission/1'], win11: ['mission/7'], domain: ['mission/11'], siem: ['mission/14'], three: ['lesson/firewalls/Before you start', 'mission/C'] };
  function noVmWays(idx, id) {
    const out = (own(NO_VM_WAYS, id) ? NO_VM_WAYS[id] : []).map(function (w) {
      const p = w.split('/');
      if (p[0] === 'mission') { const m = idx.byModule[p[1]]; return m && m.mission.doc ? link(sectionRoute('mission/' + m.number, NO_VM), esc(m.mission.title + ', "' + NO_VM + '"')) : ''; }
      const l = idx.bySlug[p[1]]; return l && l.doc ? link(sectionRoute('lesson/' + l.slug, p[2]), esc('Lesson ' + l.number + ', "' + p[2] + '"')) : '';
    }).filter(Boolean);
    return out.length ? out.join(' and ') : link(sectionRoute(docRoute(idx.C.lab.setupDoc), LAB_LIST), LAB_LIST);
  }
  function labFit(row, hw) { // { kind: 'fits' | 'tight' | 'no' | 'unknown', why: 'memory' | 'disk' | '' }
    const ram = hw && hw.ramGiB, disk = hw && hw.courseDiskFreeGiB, has = function (gb) { return ram >= gb * PC_MARGIN; };
    if (ram === null || ram === undefined || disk === null || disk === undefined) return { kind: 'unknown', why: '' };
    if (!has(row.tight || row.fits)) return { kind: 'no', why: 'memory' };
    if (row.disk && disk < row.disk) return { kind: 'no', why: 'disk' };
    return { kind: has(row.fits) ? 'fits' : 'tight', why: '' };
  }
  function labFitList(idx, hw) {
    const rows = idx.C.lab.check || [], word = { fits: 'fits', tight: 'tight', no: 'does not fit', unknown: 'unknown' }, cls = { fits: 'ok', tight: 'next', no: 'draft', unknown: 'muted' };
    if (!rows.length) return '';
    return '<h3>Which labs fit this PC</h3><ul class="lab-fit">' + rows.map(function (x) {
      const f = labFit(x, hw);
      return '<li data-fit="' + x.id + '">' + badge(word[f.kind], cls[f.kind]) + ' <b>' + esc(x.name) + '</b>' +
        (f.kind === 'unknown' ? '<p class="small">The report has no figure for ' + (hw.ramGiB == null ? 'memory' + (hw.courseDiskFreeGiB == null ? ' or free space' : '') : 'free space') + '.</p>'
          : f.kind === 'fits' ? ''
          : '<p class="small">' + (f.kind === 'tight' ? 'The least is ' + x.tight + ' GB of memory. Close other programs first, and run nothing else beside it. It fits on a PC with ' + x.fits + ' GB of memory.'
            : (f.why === 'memory' ? 'It needs a PC with ' + (x.tight || x.fits) + ' GB of memory or more.' : 'It needs about ' + x.disk + ' GB of free space, and the course drive has ' + hw.courseDiskFreeGiB + ' GiB. Free some space, or keep the lab on another drive with enough.') +
              ' Another way to do the work: ' + noVmWays(idx, x.id) + '.') + '</p>') + '</li>';
    }).join('') + '</ul><p class="small">Worked out from the memory and the free space above. Free space is measured on the drive that holds the course, and no other drive. ' + TRIED_ON + ' ' +
      link(sectionRoute(docRoute(idx.C.lab.setupDoc), 'What computer you need'), 'What computer you need') + ' has the whole list.</p>';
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
        '<p>RAM: ' + (hw.ramGiB == null ? 'unknown' : hw.ramGiB) + ' GiB · logical CPUs: ' + (hw.cpuThreads == null ? 'unknown' : hw.cpuThreads) + ' · free space on the course drive: ' + (hw.courseDiskFreeGiB == null ? 'unknown' : hw.courseDiskFreeGiB) + ' GiB.</p>' + labFitList(idx, hw) +
        '<p class="small">Firmware virtualization report: ' + (v === true ? 'enabled' : v === false ? 'not reported enabled; confirm in Task Manager or your hypervisor' : 'unavailable') + '. This does not prove that a VM or nested virtualization will start.</p>' +
        (age > 24 ? '<p class="warn-line">This report is more than a day old. Reopen the Windows launcher after installation or hardware changes.</p>' : '');
    } else {
      h += '<p>No local report yet. Close and reopen Northstar Mission Academy.exe in the course folder to check this Windows PC. Opening the HTML file alone cannot inspect installed software.</p>';
    }
    h += '<p class="small">The launcher checks selected installation registrations, standard executable locations, RAM, CPU count, virtualization reporting and free space. It does not run installers, inspect documents, probe networks, verify accounts or inspect VM contents, and it cannot see inside WSL2.</p>' +
      '<p class="actions">' + link(docRoute(lab.setupDoc), 'What computer you need, and how the labs work', 'btn') + '</p></section>';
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
    const out = trackIs(progress, 'out') || isAside(progress, '0');
    return '<button type="button" class="btn" data-action="track-m0" data-m0="' + (out ? 'in' : 'out') + '">' + (out ? 'Put Module 0 back' : 'Leave Module 0 out') + '</button>';
  }
  function trackIs(progress, v) { return ((progress && progress.settings) || {}).m0 === v; }
  views.tracks = function (ctx, id) {
    const idx = ctx.idx, list = idx.C.tracks || [], p = ctx.progress;
    const t = list.filter(function (x) { return x.id === id; })[0], mine = trackOf(idx, p), step = nextStep(idx, p), next = step.lesson;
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
            plural(Object.keys(tr.kept).length, 'Mission') + (tr.cases.length ? ' · ' + plural(tr.cases.length, 'case') + ' without steps' : '') + ' · NICE work roles: ' +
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
      '<p class="meta-line">' + total + ' lessons · about ' + hours(tr.minutes) + ' hours of reading and labs (the lessons\' own estimates added up), plus ' + hourRange(missionTime(idx.modules.filter(function (m) { return tr.kept[m.number]; }))) + ' of Missions' + (tr.cases.length ? ' and ' + hourRange(caseTime(tr.cases)) + ' for ' + plural(tr.cases.length, 'case') + ' without steps' : '') + '. ' + link('tracks', 'How long is that for me?') + (noM0 ? ' · without Module 0' : '') + ' · aimed at the NICE work roles ' +
      t.roles.map(function (r) { return esc(r.name + ' (' + r.id + ')'); }).join(' and ') + ', named in Lesson 1.2.</p>' +
      bar({ read: read, total: total, pct: Math.round(100 * read / total) }, read + ' of ' + total + ' track lessons read') +
      '<p class="actions">' + (own ? stepButtons(step) + trackButton('all', 'Switch to the whole course') + m0Button(idx.tracks[t.id], p) + badge('you follow this track', 'ok')
        : trackButton(t.id, 'Follow this track', 'primary') + '<span class="small">Continue, the next buttons and your lesson count then stay on this track.</span>') + '</p>' + (own ? stepNote(idx, p, step) : '') + '</header>';
    h += '<section class="card"><h2>Is this track for you?</h2>' + listHtml(t.start.map(esc)) +
      '<p><b>What you can do after it.</b> A Mission of this track lets you show each of these, and under it stands what that Mission does not show:</p>' + listHtml(t.abilities.filter(function (x) { return tr.kept[x.mission]; }).map(function (x) { const m = idx.byModule[x.mission]; return esc(x.can) + ' ' + (m && m.mission.doc ? link('mission/' + x.mission, 'Mission&nbsp;' + esc(x.mission)) : 'Mission ' + esc(x.mission)) + '<br><span class="small">' + esc(x.limits) + '</span>'; })) +
      '<p><b>First job.</b> ' + esc(t.job) + '</p><p><b>What this track does not teach.</b> ' + esc(t.lacks) + '</p></section>';
    h += '<section class="card"><h2>Lessons and Missions, in order</h2><p class="small">What a lesson needs from another lesson comes earlier in this track. Where a lesson only needs a fact from a lesson you skip, its "Before you start" gives you that fact. A Mission is kept only when the track holds every lesson it needs. A case stands where the track has taught what it takes.</p>' +
      t.moved.filter(function (x) { return x.lessons.some(function (s) { return tr.set[s]; }); }).map(function (x) { return '<p class="small">' + esc(x.note) + '</p>'; }).join('');
    // Runs of lessons of one module, in track order. A module that a moved lesson interrupts shows up twice.
    const seen = {};
    for (let i = 0; i < total;) {
      const m = tr.lessons[i].module, run = [];
      while (i < total && tr.lessons[i].module === m) run.push(tr.lessons[i++]);
      const all = tr.lessons.filter(function (l) { return l.module === m; }).length, ends = tr.last[m.number] === i - 1;
      h += '<h3>' + link('module/' + m.number, esc(m.label + ': ' + m.title)) + (seen[m.number] ? ', continued' : '') + (isAside(p, m.number) ? ' ' + badge('set aside', 'muted') : '') + ' <span class="meta">' + (run.length < all ? run.length + ' here, ' : '') + all + ' of ' + m.lessons.length + ' lessons in this track</span></h3>' +
        '<ol class="lessons">' + run.map(function (l, k) { const c = tr.caseAfter[l.slug]; return lessonRow(l, p, own && next ? { next: next.slug } : null) + (!c ? '' : (ends && k === run.length - 1 ? '' : caseRow(idx, c, p))); }).join('') + (ends && tr.kept[m.number] ? missionRow(m, p) : '') + (ends && tr.caseAfter[run[run.length - 1].slug] ? caseRow(idx, tr.caseAfter[run[run.length - 1].slug], p) : '') + '</ol>';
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
      '<p class="actions">' + '<a class="btn" href="' + esc(S.source) + '" target="_blank" rel="noopener noreferrer">' + esc(o.sourceLabel) + '</a>' + link('exams', 'All exam maps', 'btn') + link('tracks', 'Role tracks', 'btn') + o.more + '</p></header>';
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
  views.exams = function (ctx) { // January 1, 2027 (MF-73): the menu entry; each map keeps its own address
    const maps = examMaps(ctx.idx);
    return '<header class="page-head"><p class="kicker">Exam maps</p><h1>Which exam objectives this course teaches</h1>' +
      '<p>Each map takes the official list for one exam and names the lessons that teach each item, and the gaps. The maps are this course&#39;s own work, not material from CompTIA or Microsoft, and the course does not give you the certificate.</p></header>' +
      (maps.length ? '' : '<p>The maps are not in this copy of the course.</p>') +
      maps.map(function (x) {
        const S = x.S, c = S.summary;
        return '<section class="card exam-card"><h2>' + link(x.route, esc(S.examName)) + ' ' + badge(S.exam, 'ok') + '</h2>' +
          '<p>Of ' + c.items + ' items the course teaches <b>' + c.full + '</b> in full and <b>' + c.partial + '</b> in part. <b>' + c.none + '</b> ' + (c.none === 1 ? 'is' : 'are') + ' not covered.</p>' +
          '<p class="small">Official list read on ' + esc(S.read) + '. Check the exam&#39;s own page for a newer one before you book.</p>' +
          '<p class="actions">' + link(x.route, 'Open the ' + esc(S.exam) + ' map', 'btn primary') + '</p></section>';
      }).join('') + (maps.length ? '<p class="small">Does your exam have another code than the one shown here? Then it is another version with other objectives, and the map does not fit it.</p>' : '') +
      '<p class="actions">' + link('tracks', 'Role tracks', 'btn') + '</p>';
  };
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
    const old = earlierWork(ctx.progress, m.number), items = handinItems(ctx.idx.A.docs[m.mission.doc].text), now = checkKey(ctx.progress, m.number), n = esc(m.number);
    const tables = function (t) { return Object.keys(t).sort(function (x, y) { return x - y; }).map(function (k) { return '<p class="small">Table ' + (Number(k) + 1) + '</p>' + tableHtml(t[k].h, t[k].r); }).join(''); };
    const checkOf = function (k) { const c = workOf(ctx.progress, m.number, k).check; return c ? '. Checker: ' + esc(c) : ''; };
    return '<section class="card handin attempts" id="my-attempts"><p class="kicker">Your attempts</p><h2>' + esc(m.mission.title) + ': ' + esc(st.state) + '</h2>' +
      (list.length ? '<ol class="attempts">' + list.map(function (x, i) {
        return '<li>Attempt ' + (i + 1) + ', started ' + esc(dayOf(x.started)) + (x.seed === null ? '' : ', seed <code>' + x.seed + '</code>') + ': ' + esc(x.status === 'handed-in' ? 'handed in' + (x.handed ? ' ' + dayOf(x.handed) : ', date not recorded') : 'started') + checkOf(attemptKey(x)) + '</li>';
      }).join('') + '</ol>' : '<p class="small">No attempt recorded yet.</p>') +
      old.map(function (x) {
        return '<details class="old-work"><summary>Read the texts of: ' + esc(x.name) + '</summary>' + workHtml(items, x.w, tables) +
          (x.key === now ? '' : '<p class="actions"><button type="button" class="btn" data-action="work-take" data-module="' + n + '" data-target="' + esc(x.key) + '" aria-label="Use these texts again: ' + esc(x.name) + '">Use these texts again</button></p><p class="small">Fills the boxes and tables that are empty now. The others stay as they are.</p>') + '</details>';
      }).join('') +
      '<p><label for="check-' + n + '">What the checker printed for this attempt (optional)</label> <input type="text" autocomplete="off" maxlength="' + MAX_CHECK + '" id="check-' + n + '" data-check="' + n + '" value="' + esc(workOf(ctx.progress, m.number, now).check || '') + '"></p><p class="small">The app cannot see the checker. Copy its last line here, for your own record.</p>' +
      (m.mission.seeded ? '<p class="small">Each new attempt gets its own seed. Give that number to this Mission&#39;s generator with <code>' + (m.number === '14' ? 'SEED=' : '--seed') + '</code> so your data belongs to that attempt.</p>' : '') +
      '<p class="small">Put your hand-in files in <code>My_Work\\<wbr>' + folderMark(handInFolder(m)) + '\\</code>. Use Progress &amp; backup, Save to course folder, to write your attempt record there too.</p>' +
      handinActions(ctx, m, false) + '</section>';
  }
  // ------------------------------------------------------------------ lab write-ups and portfolio export (December 11, 2026)
  // Owner: learners turn a finished Mission into a GitHub-ready write-up, modelled on his own lab write-up (summary and
  // result, skills, tools, lab setup, steps, findings, detection, what I learned, next steps) and on the course's
  // portfolio card (Lesson 28.3: What it is, Reproduce, Evidence, Skills shown, What it does not show). Saved per Mission
  // as progress.modules[n].writeup = { f: { field: text }, ready: 'YYYY-MM-DD' }; the front page's name and about text
  // as progress.portfolio = { name, about }. January 1, 2027 (MF-122): the course fills in only the title, the learner's
  // own hand-in and links to write-ups that are ready. Everything else is a question (ask), which is never exported.
  const MAX_WRITEUP_TEXT = 40000;     // characters of written write-up per Mission (all its fields)
  const MAX_PORTFOLIO_NAME = 100, MAX_PORTFOLIO_ABOUT = 2000;
  const WRITEUP_KEY_RE = /^(title|summary|result|tools|skills|setup|isolation|evidence|files|detect|notshow|reproduce|learned|next|wrong|check|step(?:0|[1-9][0-9]?)|rubric[0-9])$/;
  const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
  const EXPORT_MARK = '<!-- northstar-export: written by the Northstar Mission Academy app; exporting again replaces this file, unless you edited it -->';
  const PUBLISH_GUIDE = 'Reference_Library/09_Publish_your_portfolio_on_GitHub.html';
  const IMAGE_EXT = /\.(png|jpe?g|gif|webp)$/i;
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
  // What Release 13 said of a capstone that has a new brief since. Only the old starting text needs it (oldCapstoneStart).
  const OLD_BRIEF = { 2: 'the capture you recorded in Lesson 4.6, Try it, Part C, and the two detection tools you ran on that same file in Lesson 6.6, Try it, Parts 8 and 9, packaged as one investigation.' };
  function capstoneOf(key, d) {
    const n = Number(/^Capstones\/(\d+)_/.exec(key)[1]), text = String((d && d.text) || '').replace(/\r\n/g, '\n');
    if (!n || text.indexOf(LEGACY_MARK) >= 0) return null;
    const plain = function (s) { return String(s).replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/[`*]/g, '').trim(); };
    const h1 = /^# (.+)$/m.exec(text), head = plain(h1 ? h1[1] : (d && d.title) || key), hm = /^(Capstone|Portfolio package) (\d+): (.+)$/.exec(head);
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
    // pack: a page that collects finished work (MF-8, January 2, 2027). Its number, file and saved write-up stay as they were.
    const brief = /This package is not new work\. It is (.+?\.)(?=\s|$)/.exec(text), pack = !!hm && hm[1] === 'Portfolio package';
    return { number: 'c' + n, cap: n, doc: key, heading: head, title: hm ? hm[3] : head, label: hm ? hm[1] + ' ' + hm[2] : head.split(':')[0],
      pack: pack, kind: pack ? 'portfolio package' : 'capstone',
      folder: lead ? lead[1] : 'capstone-' + missionCode(n), file: lead ? 'CAPSTONE.md' : 'README.md', lead: !!lead,
      parts: parts, sections: sections, rubric: rubric, brief: brief ? plain(brief[1]) : own(OLD_BRIEF, String(n)) ? OLD_BRIEF[n] : '',
      evidence: section('Required evidence').split(/\n\s*\n/).map(plain).filter(Boolean).slice(0, 8) };
  }
  function wuSubject(idx, n) { return own(idx.byWriteup || {}, String(n)) ? idx.byWriteup[n] : null; }
  function wuName(m) { return m.cap ? m.label : m.mission.title; }   // 'Capstone 2', 'Portfolio package 1' or the Mission's title
  function wuFile(m) { return m.cap ? m.file : 'README.md'; }
  function wuWhere(m) { return m.cap ? writeupFolder(m) + '/' + m.file : writeupFolder(m) + ' write-up'; }
  function writeupFields(idx, m) {
    let steps, stepNote = 'One box per task of the Mission. Put commands between lines of three backticks (```). Show a screenshot with ![what it shows](screenshots/file-name.png).';
    let evNote = 'Evidence files: one per line, as file name | what it shows. Each becomes E1, E2 and so on. A script or rule goes in files, an image in screenshots; Add files below copies them into your export folder.';
    if (m.cap) {
      const names = m.parts.length ? m.parts.map(function (p) { return p.step; }) : m.sections.length ? m.sections : ['What I did'];
      steps = names.map(function (t, i) { return { key: 'step' + i, label: m.parts.length ? t : 'Step ' + (i + 1) + ': ' + t, rows: 3, step: t, numbered: !m.parts.length }; });
      stepNote = m.parts.length ? 'One box per part of the ' + m.kind + '. A part you built in a Mission can link that Mission\'s write-up instead of repeating it: the brief says not to make a second copy. Put commands between lines of three backticks (```).'
        : 'One box per section of your hand-in report. Put commands between lines of three backticks (```). Show a screenshot with ![what it shows](screenshots/file-name.png).';
      if (m.evidence.length) evNote += '\n\nWhat the brief asks for:\n\n' + m.evidence.join('\n\n');
    } else {
      const tasks = m.mission.doc && idx.A.docs[m.mission.doc] ? missionTasks(idx.A.docs[m.mission.doc].text) : [];
      steps = (tasks.length ? tasks : ['What I did']).map(function (t, i) { return { key: 'step' + i, label: 'Step ' + (i + 1) + ': ' + t, rows: 3, step: t }; });
    }
    const groups = [
      { group: 'Title and summary', fields: [
        { key: 'title', label: 'Title', line: true },
        { key: 'summary', label: 'Summary: what you did, and in what kind of lab', rows: 4,
          ask: 'Say in your own words: what was the task, what did you do yourself, and where did it run (a lab you built, or on paper only)? Say that the data was made for practice. ' +
            (m.cap ? 'The project: ' + m.title + '.' : 'The task was: ' + m.mission.assignment.replace(/\.?$/, '.')) },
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
        { key: 'skills', label: 'One skill per line, with the evidence that shows it, as in Least privilege for a service (E1, E2)', rows: 5, pick: true,
          ask: 'List only what you did here and could explain in an interview.' }] },
      { group: 'Detection and monitoring (optional)', fields: [
        { key: 'detect', label: 'What a defender would see, and any rule or alert you built', rows: 3 }] },
      { group: 'What it does not show', fields: [
        { key: 'notshow', label: 'One limit per line: be honest about what this lab is not', rows: 3,
          ask: 'Ask yourself: was it a real company or practice data? Did you build the lab, or was it given to you? What was left out?' }] },
      { group: 'Reproduce', fields: [
        { key: 'reproduce', label: 'How someone could run it again: the command in backticks, and what it should print', rows: 3,
          ask: 'Say also which files come from the course and are not in your folder.' }] },
      { group: 'What I learned and next steps', fields: [
        { key: 'learned', label: 'What I learned', rows: 3 },
        { key: 'next', label: 'Next steps', rows: 2 },
        { key: 'wrong', label: 'For NOTES.md: one thing that went wrong', line: true },
        { key: 'check', label: 'For NOTES.md: what you would check next', line: true }] }
    ];
    if (!m.cap) return groups;
    groups[groups.length - 1].fields = groups[groups.length - 1].fields.slice(0, 2); // a capstone writes no NOTES.md
    if (m.rubric.length) groups.splice(5, 0, { group: 'Rubric self-score', note: 'Score each line from your own notes, as the brief says: a passing checker is not the score. A line left empty stays out of the README.' + (m.cap === '2' || m.cap === 2 ? ' The points changed on January 2, 2027, and Part C is new: if you scored an older version, score again.' : ''),
      fields: m.rubric.map(function (r, i) { return { key: 'rubric' + i, label: r.name + ' (' + r.points + ' points): ' + r.what, line: true, hint: 'For example: ' + Math.round(r.points * 0.8) + '/' + r.points + ', see E1 and E2' }; }) });
    return groups;
  }
  function writeupKeys(idx, m) { return writeupFields(idx, m).reduce(function (a, g) { return a.concat(g.fields.map(function (f) { return f.key; })); }, []); }
  // The starting texts of Release 13 and older. They were claims in the learner's name, and were shown and exported in every
  // field never typed in. Kept to know them again: a stored text equal to one counts as untouched (writeupMine).
  function oldCapstoneStart(idx, m, key) {
    const mine = function (s) { return s.replace(/\byour\b/g, 'my').replace(/\bYour\b/g, 'My').replace(/\byou\b/g, 'I'); };
    const missions = m.parts.filter(function (p) { return p.mission && idx.byModule[p.mission]; });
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
    if (key === 'reproduce') return (m.sections.length ? 'The range and its tickets come from the course.' : 'The project comes from Capstone ' + m.cap + ' of the course' +
      (missions.length ? ', which packages ' + missions.map(function (p) { return idx.byModule[p.mission].mission.title; }).join(' and ') : '') + '.') +
      ' This repository holds only my own work, not the course\'s lab kit.';
    return '';
  }
  function oldStartingText(idx, m, key) {
    if (m.cap) return oldCapstoneStart(idx, m, key);
    if (key === 'summary') return 'A hands-on lab from ' + m.label + ' (' + m.title + ') of my cybersecurity training: ' +
      m.mission.assignment.charAt(0).toLowerCase() + m.mission.assignment.slice(1).replace(/\.?$/, '.') + ' It ran in my own isolated lab, on data made for practice.';
    if (key === 'skills') return m.lessons.filter(function (l) { return l.doc; }).map(function (l) { return l.title; }).join('\n');
    if (key === 'notshow') return 'Work in a lab I set up myself, not on a production system\nPractice data, not a real organization\'s data';
    if (key === 'reproduce') return 'The lab comes from ' + m.mission.title + ' of ' + m.label + ' in the course. This repository holds only my own work, not the course\'s lab kit.';
    return '';
  }
  const OLD_CLAIMS = [/It ran in my own isolated lab/, /I investigated, fixed the problem, proved the fix and wrote a report/, /Work in a lab I set up myself/,
    /This repository holds only my own work/];
  // What the app fills in by itself: the title, the learner's own hand-in as evidence, and links to write-ups that are ready.
  function writeupDefault(idx, progress, m, key) {
    if (key === 'title') return m.cap ? m.title + ' (course ' + m.kind + ', FAKE data)' : m.mission.assignment.replace(/\.$/, '') + ' (course lab, FAKE data)';
    const st = /^step(\d+)$/.exec(key), p = m.cap && st ? m.parts[Number(st[1])] : null;
    if (p && p.mission && idx.byModule[p.mission] && writeupOf(progress, p.mission).ready) {
      const f = 'module-' + missionCode(p.mission);
      return f === m.folder ? 'Write-up of this part: [README.md](README.md) in this folder.' : 'Write-up of this part: [' + f + '](../' + f + '/README.md).';
    }
    if (key === 'evidence' && !m.cap) {
      const w = handedWork(progress, m.number), any = Object.keys(w.handin).length || Object.keys(w.tables).length;
      const h = any ? handinBody(m.mission.doc ? handinItems(idx.A.docs[m.mission.doc].text) : [], w.handin, w.tables) : '';
      return h ? h.replace(/^## /gm, '### ').replace(/^### [^\n]*\n\n\(not written yet\)\n*/gm, '').replace(/\n+$/, '') : '';
    }
    return '';
  }
  // A learner may type exactly the old starting text. Blank space at its end, which no page or export shows, then says that
  // it was typed here. It is part of the text, so Release 13, saving and importing carry it along (_authoring/PROGRESS_RECORD.md).
  const TYPED_MARK = '\n \n';
  function typeWriteupField(idx, progress, m, key, text) {
    const start = oldStartingText(idx, m, key), flat = function (t) { return t.replace(/\s+/g, ' ').trim(); };
    return setWriteupField(progress, m.number, key, start && flat(text) === flat(start) ? text.replace(/\s+$/, '') + TYPED_MARK : text);
  }
  function writeupMine(idx, progress, m, key) { // what the learner typed or picked in a field, null when it is untouched
    const f = writeupOf(progress, m.number).f || {}, flat = function (t) { return t.replace(/\s+/g, ' ').trim(); };
    if (!own(f, key)) return null;
    const start = oldStartingText(idx, m, key);
    return start && f[key].slice(-TYPED_MARK.length) !== TYPED_MARK && flat(f[key]) === flat(start) ? null : f[key];
  }
  function writeupValue(idx, progress, m, key) {
    const mine = writeupMine(idx, progress, m, key);
    return mine === null ? writeupDefault(idx, progress, m, key) : mine;
  }
  // The lesson titles to pick skills from: of the Mission's module, or of the parts a capstone is built on.
  function skillIdeas(idx, m) {
    return linesOf(oldStartingText(idx, m, 'skills'));
  }
  function skillName(s) { return s.replace(/^[-*] /, '').replace(/\s*\((E\d+(,\s*)?)+\)\s*$/, '').trim(); }
  function writeupFolder(m) { return m.cap ? m.folder : 'module-' + missionCode(m.number); }
  // A part is filled when the learner typed or picked something in it. A title alone is no summary, and a link the app
  // made is not the learner's text; the evidence may come from the hand-in boxes, which are.
  function writeupGaps(idx, progress, m) { // the names of the parts that are still empty
    return writeupFields(idx, m).filter(function (g) {
      return !/optional/.test(g.group) && !g.fields.some(function (f) {
        if (f.key === 'title') return false;
        return (f.key === 'evidence' ? writeupValue(idx, progress, m, f.key) : writeupMine(idx, progress, m, f.key) || '').trim();
      });
    }).map(function (g) { return g.group === 'Title and summary' ? 'Summary and result' : g.group; }); // the title is never missing
  }
  function writeupProgressCount(idx, progress, m) { // filled parts out of all that are not optional
    const total = writeupFields(idx, m).filter(function (g) { return !/optional/.test(g.group); }).length;
    return { done: total - writeupGaps(idx, progress, m).length, total: total };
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
  // The write-up as README.md. Its section names include the five the course's portfolio check looks for (Lesson 28.3);
  // a section with nothing in it is left out, and Mark ready has named it before.
  function writeupMarkdown(idx, progress, m) {
    const v = function (k) { return writeupValue(idx, progress, m, k).replace(/\r\n/g, '\n').replace(/\s+$/, ''); };
    let out = '# ' + (v('title') || (m.cap ? m.title : m.mission.assignment.replace(/\.$/, ''))) + '\n\n';
    let what = v('summary') ? v('summary') + '\n\n' : '';
    if (!m.cap) (idx.capstones || []).forEach(function (c) { // the line each capstone brief asks for in its Mission's README
      if (c.folder !== writeupFolder(m) || !writeupOf(progress, c.number).ready) return;
      const others = c.parts.filter(function (p) { return p.mission && idx.byModule[p.mission] && 'module-' + missionCode(p.mission) !== c.folder && writeupOf(progress, p.mission).ready; })
        .map(function (p) { const f = 'module-' + missionCode(p.mission); return '[' + f + '](../' + f + '/README.md)'; });
      what += 'This folder also holds ' + c.label + ', ' + c.title + ': see [CAPSTONE.md](CAPSTONE.md).' +
        (others.length ? (others.length === 1 ? ' Its other half is ' : ' Its other parts are ') + others.join(' and ') + '.' : '') + '\n\n';
    });
    if (v('result')) what += '**Result:** ' + v('result') + '\n\n';
    if (v('tools')) what += '**Tools used:** ' + v('tools') + '\n\n';
    if (what) out += '## What it is\n\n' + what;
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
    if (ev.length || v('evidence')) out += '## Evidence\n\n';
    if (ev.length) out += ev.map(function (x) { return '- ' + x.id + ' `' + x.path + '`' + (x.desc ? ' ' + x.desc : ''); }).join('\n') + '\n\n';
    if (v('evidence')) out += v('evidence') + '\n\n';
    if (v('detect')) out += '## Detection and monitoring\n\n' + v('detect') + '\n\n';
    if (v('skills')) out += '## Skills shown\n\n' + bulletsOf(v('skills')).join('\n') + '\n\n';
    const scored = m.cap ? m.rubric.map(function (r, i) { return [r, v('rubric' + i)]; }).filter(function (x) { return x[1]; }) : [];
    if (scored.length) out += '## Rubric self-score\n\n| Rubric line | Points | My score and evidence |\n| --- | --- | --- |\n' + scored.map(function (x) {
      return '| ' + mdCell(x[0].name) + ' | ' + x[0].points + ' | ' + mdCell(x[1].replace(/\s+/g, ' ')) + ' |';
    }).join('\n') + '\n\n';
    if (v('notshow')) out += '## What it does not show\n\n' + bulletsOf(v('notshow')).join('\n') + '\n\n';
    if (v('reproduce')) out += '## Reproduce\n\n' + v('reproduce') + '\n\n';
    if (v('learned')) out += '## What I learned\n\n' + v('learned') + '\n\n';
    if (v('next')) out += '## Next steps\n\n' + v('next') + '\n\n';
    return out + EXPORT_MARK + '\n';
  }
  function notesMarkdown(idx, progress, m) { // NOTES.md, five lines: the course asks for five lines or fewer
    const v = function (k) { return writeupValue(idx, progress, m, k).replace(/\s+/g, ' ').trim(); };
    const lines = [['What I did', v('result') || v('summary')], ['What went wrong', v('wrong')], ['What I would check next', v('check')]].filter(function (x) { return x[1]; });
    return '# Notes: ' + (v('title') || m.mission.title) + ' ' + EXPORT_MARK + '\n' + (lines.length ? '\n' + lines.map(function (x) { return '- ' + x[0] + ': ' + x[1] + '\n'; }).join('') : '');
  }
  function readyWriteups(idx, progress) { // the Missions' first, then the capstones'
    return idx.modules.filter(function (m) { return m.mission.doc && writeupOf(progress, m.number).ready; })
      .concat((idx.capstones || []).filter(function (c) { return writeupOf(progress, c.number).ready; }));
  }
  function portfolioMarkdown(idx, progress) {
    const p = progress.portfolio || {}, list = readyWriteups(idx, progress), skills = [], seen = {};
    let out = '# ' + (p.name ? p.name.trim() + ': security lab portfolio' : 'Security lab portfolio') + '\n\n';
    out += (p.about ? p.about.trim() : 'Write-ups from a self-paced cybersecurity course, with practice data.') + '\n\n';
    const row = function (m) {
      const t = writeupValue(idx, progress, m, 'title').replace(/\s*\(course (lab|capstone|portfolio package), FAKE data\)\s*$/, '') || (m.cap ? m.title : m.mission.title);
      return '| [' + mdCell(t).replace(/[\[\]]/g, '') + '](' + writeupFolder(m) + '/' + wuFile(m) + ') | ' + mdCell(writeupValue(idx, progress, m, 'result').replace(/\s+/g, ' ')) + ' |';
    };
    const labs = list.filter(function (m) { return !m.cap; }), caps = list.filter(function (m) { return m.cap && !m.pack; }), packs = list.filter(function (m) { return m.pack; });
    if (labs.length || !caps.length && !packs.length) out += '## Lab write-ups\n\n| Lab | Result |\n| --- | --- |\n' + labs.map(row).join('\n') + '\n\n';
    if (caps.length) out += '## Capstone projects\n\n| Project | Result |\n| --- | --- |\n' + caps.map(row).join('\n') + '\n\n';
    if (packs.length) out += '## Portfolio packages\n\n| Package | Result |\n| --- | --- |\n' + packs.map(row).join('\n') + '\n\n';
    list.forEach(function (m) {
      linesOf(writeupValue(idx, progress, m, 'skills')).forEach(function (s) {
        const k = skillName(s);
        if (k && !seen[k.toLowerCase()]) { seen[k.toLowerCase()] = true; skills.push(k); }
      });
    });
    if (skills.length) out += '## Skills\n\n' + skills.map(function (s) { return '- ' + s; }).join('\n') + '\n\n';
    if (p.about) out += '## Where these come from\n\nWrite-ups from a self-paced cybersecurity course, with practice data.\n\n';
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
  // A value that stands for a secret instead of being one: a variable, a command, a placeholder. ${NAME:-x} is one only when x is empty.
  function isPlaceholder(v) {
    v = String(v || '').trim();
    if (/^(\[redacted[^\]]*\]?|<[^>]*>|<[a-z_-]+|%\w+%|[*•●]+|x+|\.{3,}|\(?(none|null|nil|false|true|sensitive|undefined)[)\]}\/]*|required|optional|inherit|prompt|hidden|masked|unknown|blank|unchanged|string|changeme-in-lab|missing|present|valid|invalid|wrong|expired|absent|empty|unset|allow|block|deny|enabled|disabled|(removed|redacted)(&.*)?|\{\{.*|\$\{\{.*|#\{.*|\{\w+\}|[A-Za-z]*-?%0?\d*[dsx])$/i.test(v)) return true;
    // your-password-here, YOUR_API_KEY: letters only and a word that says what belongs there; your-Summer2026 is a password
    if (/^your([-_ ][a-z]+){1,5}$/i.test(v) && /pass|secret|token|key|value|credential/i.test(v)) return true;
    if (/^\$[A-Z][a-z]+\d{2,}/.test(v)) return false; // $Winter2026 is no name of a variable
    // $NAME, $env:NAME, $(command), ${NAME}, ${NAME:?text}, ${NAME:-}, ${NAME:-$OTHER}, $args[0], $c.Password
    return /^\$(\w+|env:\w+|\w+\.\w+|\([^)]*\)?|\{\w+\}|\{\w+:?[?+][^}]*\}?|\{\w+:?-(\$\{?\w+\}?)?\}|\w+\[\$?\w*\]?|\w+(\.\w+(\(\))?)+[)}]?)$/i.test(v);
  }
  // Program text that fetches a secret: a call, a member, an index, also cut off at its first quote. 'skip', 'code' (looks
  // like it, and could be a password all the same: config.Hunter22) or '' (no program text).
  function codeValue(v, key) {
    if (/^\(?(Read-Host|Get-[A-Z]\w+|ConvertTo-SecureString)\)?$/i.test(v)) return 'skip';
    if (/^[([]/.test(v)) return /[\d!]/.test(v) ? 'code' : 'skip';
    if (/^\{/.test(v) && !/\d/.test(v)) return 'skip';
    if (/^[A-Z]+(_[A-Z]+)+[)}]?$/.test(v)) return 'skip';                                       // a constant
    const m = /^&?[A-Za-z_]\w*((?:\??\.[A-Za-z_]\w*|\([^()!]{0,80}\)?|\[[^\[\]!]{0,80}\]?)+)[)}\]:;]*$/.exec(v);
    if (!m) return '';
    const names = v.replace(/\([^()]*\)?|\[[^\[\]]*\]?/g, ' ').match(/[A-Za-z_]\w*/g) || [], calls = /[(\[]/.test(m[1]);
    if (/^[A-Za-z]+\d{2,}\(\)$/.test(v)) return /^[a-z]/.test(v) ? 'skip' : '';                 // Winter2026()
    if (/\(\d[^)]*\)?$/.test(v) && /^[A-Z]/.test(v)) return '';                                // Winter(2026)
    if (names.some(function (n) { return /^[A-Z][a-z]+\d{2,}|\d{4}/.test(n); }) || (calls && /^[A-Z][a-z]+$/.test(names[0]) && names.length === 1)) return 'code';
    if (calls || /pass|token|secret|key|pwd|cred/i.test(names[names.length - 1]) || /^(os|process|secrets|env|config|settings|self|this|args|var|local|module|params|request|req|ctx|data|form|user|sys|cfg|opts|options)$/.test(names[0])) return 'skip';
    return 'code';                                                                               // correct.horse
  }
  // A password that says itself that it is made up (the course's own lab values; RkFLR is FAKE in base64). It may well go out: look at, not must fix.
  // correct-horse, blue-kettle-42 and the names with lab in them stand in the lessons.
  function saysFake(v) { return /^lab[-_]?pass|[-_]lab[-_]|^lab-demo-|^(correct-horse|blue-kettle-42)$/i.test(v) || /FAKE|\bfake\b|not[-_ ]?(an?[-_ ])?(real|secret)|(training|teaching|lab|test|demo|dev)[-_ ]only|placeholder|^lab-[a-z-]+$|^ns-(demo|lab)-|^RkFLR/i.test(v) && !/[a-z]fake|fake[a-z]/.test(v); }
  function isStrong(v) { // letters with a digit or a sign: no plain word, no date, no name of a method
    return v.length >= 6 && /[A-Za-z]/.test(v) && /[\d!@#$%^&*+=?]/.test(v) && !/^(sha|aes|md|rsa|rc|des|3des|bcrypt|scrypt|pbkdf|argon|ntlm|tls|utf)[-_]?v?\d/i.test(v) && !/^[\d:.,\/-]+([a-z]{0,2}|e[+-]?\d+)$/i.test(v) && !isPlaceholder(v);
  }
  // What a "name = value" pair is: 'skip', 'warn', 'code' (look at it, no Replace button: it may be program text) or
  // 'block'. m: [all, name, sign, "value", 'value', bare value]
  // What closes the code or bold text around a value in Markdown, or a written \n, is not part of the value.
  const VALUE_TAIL = /(?:`[`)\]*.:]*|\*\*[.:)]*|(?:\\[nr])+)$/;
  function secretPair(m, text) {
    const key = m[1], sign = m[2], bare = m[5] && m[5].replace(VALUE_TAIL, ''), v = m[3] || m[4] || bare, end = text.charAt(m.index + m[0].length), core = (bare || '').replace(/[)}\]:,.]+$/, '');
    const after = text.slice(m.index + m[0].length, m.index + m[0].length + 3);
    if (bare !== m[5] && bare.length < 4) return 'skip';
    if (isPlaceholder(v) || isPlaceholder(core)) return 'skip';
    if (bare && (/^(yes|no|exit|n\/a|\d{1,3})$/i.test(core) || /^L(java|android|javax)\//.test(v))) return 'skip';
    if (bare && /["']/.test(sign) && /^[a-z_]+$/.test(core) && key.toLowerCase().indexOf(core) < 0) return 'code';                                        // {'secrets': secrets_out}
    if (bare && /^[A-Za-z_][\w.]*\($/.test(bare) && /["']/.test(end)) return 'skip';
    // DB_PASS and SMTP_PASS hold passwords; first-pass, low_pass and checks_pass do not
    if (/[_-]pass$/i.test(key) && !/(^|[_.-])(db|sql|mysql|pg|postgres|smtp|mail|ftp|ldap|redis|admin|root|user|api|app|become|ssh|sudo)[_-]pass$/i.test(key) && (!/_PASS$/.test(key) || /^\d{1,5}$/.test(bare || ''))) return 'skip';
    if (/(^|[^_-])(pass|pw)$/i.test(key)) { if (!isStrong(v)) return 'skip'; if (/PASS$/.test(key) && /:/.test(sign)) return 'code'; }   // "PASS: 12 of 12"
    if (/passcode$/i.test(key) && !/^\d{4,}$|[A-Za-z].*\d/.test(v)) return 'skip';
    if (/token$/i.test(key) && /^\d{1,5}$/.test(bare || '')) return 'skip';
    if (/id-token$/i.test(key) && /^(write|read|none)$/.test(v)) return 'skip';                                    // permissions of a GitHub workflow
    if (/(passphrase|password)s?$/i.test(key) && /^\d+(\.\d+)?e[+-]?\d+$/i.test(bare || '')) return 'skip';                  // a count of passphrases
    if (/nopasswd$/i.test(key) || /^\\[nrst]\W*$|^\\s/.test(v) || /^=/.test(v) || (/\{$/.test(text.charAt(m.index - 1)) && /^\?/.test(v))) return 'skip';   // sudo's NOPASSWD:, a comparison, ${NAME:?text}
    if (/(pwd|passwd)["']?$/i.test(key) && (/^~?\/(usr|etc|bin|home|root|var|opt|tmp|mnt|srv)?(\/|$)|^[A-Za-z]:\\|^\.\//.test(v) || /:x:\d/.test(v))) return 'skip'; // the folder PWD, /etc/passwd
    if (/^(~|\/(run|etc|home|root|var|opt|tmp|usr|mnt))\/[\w./-]+$/.test(v) || /^[\w-]+\.(log|txt|json|ya?ml|conf|py|sh|md|csv|pem|key)$/i.test(v)) return 'skip'; // a file that holds it
    if (/^https?:\/\/[^\s@]*$/i.test(v) || /^[a-z-]+(\/[a-z-]+)+$/.test(v) || /^\d{1,4}\/\d{1,4}$/.test(v)) return 'skip';                       // an address, a path in a vault, 9/10
    if (!bare && /^(,|\)|\s)/.test(v) && !/\s$/.test(sign)) return 'skip';                                        // the quote ends a printed label
    if (bare && /^(!\w+|await|new|return|lambda|not|async|typeof|from)$/.test(v) && /^[ \t]/.test(after) || /^!(ENV|env_var|vault|secret|Ref|Sub|GetAtt)$/.test(v)) return 'skip'; // !vault |, await getToken()
    if (/^`/.test(v) && (!bare || /^ /.test(after))) return 'skip';                                               // `command`
    if (bare && core && /^[A-Za-z_]+$/.test(core) && key.toLowerCase().indexOf(core.toLowerCase()) >= 0) return 'skip'; // token=token
    // **Password:** and then plain words is a sentence
    if (sign.indexOf('*') >= 0 && (/^(sha|aes|md|rsa|rc|des|3des|bcrypt|scrypt|pbkdf|argon)-?\d*\w{0,2}$/i.test(bare || '') || !/[0-9!@#$%^&_+=]/.test(v))) return 'skip';
    if (bare) { const c = codeValue(v, key); if (c) return c; }
    if (saysFake(v)) return 'warn';
    if (/^(removed|redacted)[-_]|\.{3}|…/i.test(v)) return 'code';
    if (/^(wrong|invalid)[-_ ][a-z]+$/i.test(v)) return 'skip';
    if (/^(change[-_]?me|change[-_]?it|example|default|password|secret|admin|root|guest|test|dev|write|read|weak)$/i.test(v)) return 'code';        // the word everybody uses
    if (/(^|[^A-Za-z_])secret["']?$/i.test(key) && /^[a-z]+(-[a-z]+)+$/.test(v)) return 'code';                     // the name of a Kubernetes secret
    if (/:/.test(sign) && !bare && /^[A-Za-z']+( [A-Za-z']+){2,}\W*$/.test(v)) return 'warn';                      // "password": "can reset the password of"
    if (bare && /^([A-Z]?[a-z]+|\d{1,8})$/.test(v) && /:\s+$/.test(sign) && /^[,;]? [A-Za-z]/.test(after)) return 'code'; // password: type it twice
    if (bare && /^[A-Z]{2,5}$/.test(v)) return 'code';                                                               // passphrase:SSID
    if (bare && /[)}]:?$/.test(v) && /^[A-Za-z_.]+$/.test(core)) return 'code';                                     // (self, token=value)
    return 'block';
  }
  const SECRET_KEYS = 'pass4symmkey|misp[_-]?(?:auth)?[_-]?key|(?:password|passwd|passphrase|secret)s?\\d{0,2}|passcode|passwort|kennwort|pwd|psk|pw|pass|token|api[_-]?key|secret[_-]?access[_-]?key|shared[_-]?access[_-]?key|access[_-]?key[_-]?secret|secret[_-]?key(?:[_-]base)?|account[_-]?key|[_-]pass';
  // The first bytes behind a run of base64, without atob so that it also runs outside a browser.
  function fromBase64(s, max) {
    const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', out = [];
    let bits = 0, n = 0;
    for (let i = 0; i < s.length && out.length < (max || 400); i++) { const v = abc.indexOf(s.charAt(i)); if (v < 0) break; bits = (bits << 6 | v) & 0xffffff; n += 6; if (n >= 8) { n -= 8; out.push(bits >> n & 255); } }
    return out;
  }
  function asText(bytes) { return bytes.map(function (c) { return String.fromCharCode(c); }).join(''); }
  function userAndPassword(b64) { return /^[\x20-\x7e]+:[\x20-\x7e]+$/.test(asText(fromBase64(b64))); }
  // DER: a private key or a .pfx starts with a version number, a certificate or public key with another sequence; an
  // encrypted private key names a password method first.
  function isKeyDer(b) {
    const head = function (i) { return b[i + 1] < 0x80 || b[i + 1] === 0x80 ? i + 2 : i + 2 + (b[i + 1] & 0x7f); };
    if (b[0] !== 0x30 || b.length < 30) return false;
    const at = head(0);
    if (at > 5) return false;
    if (b[at] === 2 && b[at + 1] === 1) { const v = b[at + 2], next = b[at + 3]; return (v === 0 && (next === 0x30 || next === 2)) || (v === 1 && (next === 4 || next === 0x30)) || (v === 3 && next === 0x30); }
    if (b[at] !== 0x30) return false;
    const oid = head(at);
    return [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1].every(function (x, i) { return b[oid + i] === x; }) && (b[oid + 9] === 5 || b[oid + 9] === 12);
  }
  function hidesKey(run) { const b = fromBase64(run), t = asText(b); return /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE/.test(t) || /^(openssh-key-v1\0|PuTTY-User-Key-File)/.test(t) || isKeyDer(b) || (b[0] === 3 && b[1] === 0xd9 && b[2] === 0xa2 && b[3] === 0x9a); }
  // A heading alone ("the file starts with -----BEGIN ...") is no key. One is there when key text follows, whatever stands
  // in front of each line (a # , a line number, a file name, a log time, echo, <br>): a run of 24 letters and digits, or an
  // END line with something between the two that is not plain words. The last test finds a short line of key text alone.
  function keyFollows(m, text) {
    const after = text.slice(m.index + m[0].length, m.index + m[0].length + 8000).replace(/\\r/g, '').replace(/\\n/g, '\n'), near = after.slice(0, 1000);
    if (/PuTTY/.test(m[0])) return /^: *(ssh|ecdsa)-/.test(after);
    if ((near.match(/[A-Za-z0-9+\/]{24,}/g) || []).some(function (x) { return x.indexOf('/') < 0 || (/\d/.test(x) && /[a-z]/.test(x) && /[A-Z]/.test(x)); })) return true; // not the path of a file
    const end = after.search(/---- ?END [A-Z0-9 ]{0,40}PRIVATE KEY/), body = end < 0 ? '' : after.slice(0, end);
    if (/[A-Za-z0-9+\/=]{16}/.test(body) || (body.match(/[A-Za-z0-9+\/=]{8,}/g) || []).filter(function (x) { return /\d/.test(x) || /[a-z][A-Z]/.test(x); }).length > 2) return true;
    return /^[ \t"'+,]{0,9}\r?\n(?:[\s>|"'+]{0,20}(?:(?:Version|Comment|Proc-Type|DEK-Info|Subject)\b|[A-Za-z0-9+\/=]{4,}["',\\]{0,3}[ \t+}\]]{0,20}(?:\r?\n|$)))/.test(near);
  }
  const LAB_USER = /^(public|shared|default|default user|all users|learner|analyst|kali|remnux|ubuntu|vagrant|vagrant\b.*|administrator.*|adminis?t?r?a?~\d.*|labadmin|testuser|svc-[\w-]+|service|root|you|user|username|name|your-?name|\[you\]|[%$].*|\.+)$/i;
  const NAME_END = /[\\\/"<>|]/;    // after one of these a folder name is over; after anything else the rest may still belong to it
  const LAB_MAC = /^(08:00:27|0a:00:27|52:54:00|00:15:5d|00:0c:29|00:50:56|00:05:69|00:1c:42|02:42|00:00:00|ff:ff:ff|01:00:5e|33:33|01:80:c2)/i; // VirtualBox, QEMU, Hyper-V and WSL, VMware, Parallels, Docker, groups
  function isPublicV6(s) { // 2000::/3, written out correctly, and not one of the two documentation ranges
    const two = s.split('::'), groups = s.split(':').filter(Boolean);
    if (two.length > 2 || (two.length === 1 && groups.length !== 8) || (two.length === 2 && groups.length > 7) || /:::|[^:]:$/.test(s) || groups.some(function (g) { return g.length > 4; })) return false;
    const a = parseInt(groups[0], 16), b = two[0].split(':').length > 1 ? parseInt(groups[1], 16) : 0;
    return a >= 0x2000 && a <= 0x3fff && !(a === 0x2001 && b === 0xdb8) && !(a === 0x3fff && b < 0x1000);
  }
  // The one table of rules. Each: level (block: the export refuses; warn: look at it; info: a note), kind, re, skip (not a
  // finding after all), soft (only worth a look), fix (what Replace writes; null: no button). Every repeat in a pattern has
  // an upper limit, so that one very long line cannot stop the page (app_export_check.js times a line of 1 MB).
  const SCRUB_RULES = [
    { level: 'block', kind: 'Private key', re: /(?:-[ \t]?){5}BEGIN(?:[\s>]{1,6}[A-Z0-9]{1,12}){0,4}?[\s>]{1,6}PRIVATE[\s>]{1,6}KEY(?:[\s>]{1,6}BLOCK)?(?:-----)?|---- BEGIN SSH2 [A-Z ]{0,20}PRIVATE KEY ----|PuTTY-User-Key-File-\d/g, soft: function (m, text) { return !keyFollows(m, text); }, fix: null },
    { level: 'block', kind: 'Private key', re: /BEGIN OpenVPN Static key V1-----(?:[ \t>]{0,9}(?:\r?\n|\\n)){1,3}[ \t>]{0,9}[a-f0-9]{16}/gi, fix: null },
    { level: 'block', kind: 'Private key', re: /\b((?:\w{0,40}private[ _-]?key|preshared[ _-]?key)["']?[ \t]{0,9}[:=][ \t]{0,9}["']?)([A-Za-z0-9+\/]{42,43}=|(?:0x)?[a-f0-9]{64}(?![a-f0-9]))/gi, fix: function (m) { return m[1] + '[REDACTED]'; } }, // WireGuard
    // a word may stand before the keyword (DB_PASSWORD, PGPASSWORD, aws_secret_access_key); a longer word after it is something else (max_tokens)
    { level: 'block', guess: true, kind: 'Looks like a password or secret', re: new RegExp('(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{0,200}?(?:' + SECRET_KEYS + '))\\b(["\'*]{0,3}[ \\t]{0,40}(?::=|=>|::(?= )|[:=])\\*{0,2}[ \\t]{0,40})(?:"([^"\\n]{4,400})"|\'([^\'\\n]{4,400})\'|([^\\s"\',;]{4,400}))', 'gi'),
      skip: function (m, text) { return secretPair(m, text) === 'skip'; }, soft: function (m, text) { return secretPair(m, text) !== 'block'; },
      fix: function (m, text) { const q = m[3] ? '"' : m[4] ? "'" : ''; return secretPair(m, text) === 'code' || (/(word|wd|phrase|secret)s$/i.test(m[1]) && !q) ? null : m[1] + m[2] + q + '[REDACTED]' + (q || (VALUE_TAIL.exec(m[5]) || [''])[0]); } },
    { level: 'block', guess: true, kind: 'Password typed on a command line', re: /(\bsshpass[ \t]{1,9}-p[ \t]{0,9}|(?:^|[^\w-])--(?:password|passphrase)[= ]|\bmysql(?:dump|admin)?[ \t](?:[^\n]{0,200}?[ \t])?-p)(\S{1,400})/gm,
      skip: function (m) { return /^\[redacted\]/i.test(m[2]) || (/mysql/.test(m[1]) && /\(/.test(m[1])) || /^([\-$<%]|["']{2}$)/.test(m[2]) || (/--pass\w+[= ]$/.test(m[1]) && isPlaceholder(m[2].replace(/['\"]/g, ''))) || (/--pass\w+ $/.test(m[1]) && /^[a-z]+[.,;:)]?$/.test(m[2])); },
      soft: function (m) { return saysFake(m[2].replace(/['\"]/g, '')) || (/mysql/.test(m[1]) && /^[a-z]{2,6}$/.test(m[2])); },
      fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', guess: true, kind: 'Password typed on a command line', re: /\b(net1?(?:\.exe)?[ \t]{1,9}user[ \t]{1,9}(?:\/\w{1,20}[ \t]{1,9}){0,6}(?:"[^"\n]{1,64}"|[^\s"\/|<>&;]{1,64})[ \t]{1,9})("[^"\n]{1,130}"|[^\s"\/][^\s"]{0,130})/gi,
      // "net user jlee to check" is a sentence and "| findstr" a pipe; a plain word is a password only when a switch belongs to the command
      skip: function (m, text) { return m[2].length < 3 || isPlaceholder(m[2].replace(/"/g, '')) || /^([\/*]|\d?[|<>&;])/.test(m[2]) || /[.,;:]\s+$/.test(m[1]) ||
        (/^[a-z]+[.,;:)]?$/.test(m[2]) && !/\s\/\w+\s/.test(m[1]) && !/^\s*\/\w/.test(text.slice(m.index + m[0].length, m.index + m[0].length + 40))); },
      fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', guess: true, kind: 'Password typed on a command line', re: /\b(curl(?:\.exe)?[ \t](?:[^\n|;]{0,300}?[ \t])?(?:-[a-zA-Z]{0,9}u|--user)[= ]?["']?[^\s"':]{1,100}:|\bsplunk[ \t][^\n|;]{0,300}?[ \t]-auth[ \t]{1,9}["']?[^\s"':]{1,100}:)([^\s"']{1,300})/g,
      skip: function (m) { return isPlaceholder(m[2]); }, soft: function (m) { return saysFake(m[2]) || (/^[a-z]+$/.test(m[2]) && m[1].slice(-m[2].length - 1) === m[2] + ':'); }, // admin:admin
      fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', guess: true, kind: 'Password typed on a command line', re: /(ConvertTo-SecureString[ \t]{1,9}(?:-(?:String|AsPlainText|Force)(?::\$\w{1,20})?[ \t]{1,9}){0,4})("[^"\n]{1,300}"|'[^'\n]{1,300}'|[^\s"'$(-][^\s"']{0,300})/gi,
      skip: function (m, text) { return isPlaceholder(m[2].replace(/["']/g, '')) ||
        (/^[a-z]+[.,;:)]?$/.test(m[2]) && !/\s-/.test(m[1]) && !/^\s*-[A-Za-z]/.test(text.slice(m.index + m[0].length, m.index + m[0].length + 40))); }, // "with care" is a sentence
      fix: function (m) { return m[1] + "'[REDACTED]'"; } },
    { level: 'block', guess: true, kind: 'Password in a database command', re: /\b((?:IDENTIFIED(?: WITH \w{1,40})? BY|(?:USER|ROLE)[ \t]{1,9}[\w"`'@%.-]{1,80}[ \t]{1,9}(?:WITH[ \t]{1,9})?(?:LOGIN[ \t]{1,9})?PASSWORD)[ \t]{1,9})'([^'\n]{1,200})'/gi,
      skip: function (m) { return isPlaceholder(m[2]); }, soft: function (m) { return saysFake(m[2]); },
      fix: function (m) { return m[1] + "'[REDACTED]'"; } },
    { level: 'block', guess: true, kind: 'Password in a web address', re: /(?<![A-Za-z0-9+.-])([a-z][a-z0-9+.-]{0,30}:\/\/[^\s\/:@"'<>]{0,200}:)([^\s\/@"']{1,300})(?=@)/gi,
      skip: function (m) { return isPlaceholder(m[2]) || (/^\d{1,5}$/.test(m[2]) && /\/\/[\w-]+(\.[\w-]+)+:$/.test(m[1])); }, // http://127.0.0.1:8080@host: a port
      soft: function (m) { return saysFake(m[2]); },
      fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'Access token', re: /\b(Bearer[ \t]{1,9})([A-Za-z0-9._~+\/-]{16,4000}={0,3})/g, // sixteen characters or more: "Bearer token" in a sentence is not one
      skip: function (m) { return isPlaceholder(m[2]) || !/[0-9]/.test(m[2]); }, soft: function (m) { return saysFake(m[2]) || /your[-_]|[-_]here|x{8}/i.test(m[2]); },
      fix: function (m) { return m[1] + '[REDACTED TOKEN]'; } },
    { level: 'warn', kind: 'A sentence that may give a password away', re: /\b((?:password|passphrase|pass phrase|pin)[ \t\n]{1,9}(?:is|was)[ \t\n]{1,9}(?:set to[ \t\n]{1,9}|now[ \t\n]{1,9}|still[ \t\n]{1,9})?)(["'`]?)([^\s"'`,;]{4,200})\2/gi,
      skip: function (m) { const v = m[3].replace(/[.!?)]+$/, ''); return isPlaceholder(v) || (!m[2] && !/[0-9!@#$%^&*_+=]/.test(v)); },
      fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'Cloud access key', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, soft: function (m) { return /FAKE/.test(m[0]); }, fix: function () { return '[REDACTED KEY]'; } },
    { level: 'block', kind: 'Cloud access key', re: /\bAIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g, fix: function () { return '[REDACTED KEY]'; } },
    { level: 'block', kind: 'Access token', re: /\b(gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{30,255}|glpat-[A-Za-z0-9_-]{20,255}|npm_[A-Za-z0-9]{36}|xox[abprs]-[A-Za-z0-9-]{10,255}|sk_live_[A-Za-z0-9]{16,255}|sk-[A-Za-z0-9_-]{20,255})\b/g, soft: function (m) { return saysFake(m[0]); }, fix: function () { return '[REDACTED TOKEN]'; } },
    { level: 'block', kind: 'Access token', re: /\bhttps:\/\/(?:hooks\.slack\.com\/services|(?:\w{1,20}\.)?discord(?:app)?\.com\/api\/webhooks)\/[\w\/-]{10,255}/g, fix: function () { return '[REDACTED WEBHOOK]'; } },
    { level: 'block', guess: true, made: true, kind: 'Password hash', re: /\$(1|apr1|2[abxy]|5|6|y|7|argon2id?)\$[A-Za-z0-9.\/$,=+_-]{8,300}/g,
      skip: function (m, text) { return /^\$\w+\$[^$]*\$$/.test(m[0]) || /pass4symmkey[ \t]{0,9}=[ \t]{0,9}$/i.test(text.slice(Math.max(0, m.index - 32), m.index)); }, // only the salt; a key with its own rule
      own: function (m, text) { return /^[\w.$-]{1,64}:$/.test(text.slice(Math.max(text.lastIndexOf('\n', m.index) + 1, m.index - 66), m.index)) && /^:\d{0,9}:/.test(text.slice(m.index + m[0].length, m.index + m[0].length + 12)); }, // a line of /etc/shadow
      fix: function () { return '[REDACTED HASH]'; } },
    { level: 'block', guess: true, made: true, kind: 'Password hash', re: /\b[a-f0-9]{32}:[a-f0-9]{32}:::/gi, own: function () { return true; }, fix: function () { return '[REDACTED HASH]'; } }, // a Windows password dump
    // January 1, 2027, second reader's list. guess: a finding by its look only; the learner can say that it is no secret
    { level: 'block', kind: 'Private key, written as base64', re: /(?<![A-Za-z0-9+\/=_-])[A-Za-z0-9+\/]{40}[A-Za-z0-9+\/]{0,500}={0,2}/g, skip: function (m) { return !hidesKey(m[0]); }, fix: null },
    { level: 'block', kind: 'Private key', re: /\bAGE-SECRET-KEY-1[A-Z0-9]{20,80}\b/g, fix: null },
    { level: 'warn', kind: 'Long block without a heading: could be the inside of a key', re: /(?<![A-Za-z0-9+\/=\n])\n?(?:[A-Za-z0-9+\/]{64}\r?\n){4}|^(?:[A-Za-z0-9+\/]{64}\r?\n){4}/g,
      skip: function (m, text) { return /^[\sa-f0-9]+$/i.test(m[0]) || /^\s*(.)\1{9}/.test(m[0]) || hidesKey(m[0].trim()) || text.lastIndexOf('-----BEGIN', m.index) > text.lastIndexOf('-----END', m.index); }, fix: null },
    { level: 'block', guess: true, made: true, kind: 'User name and password in base64', re: /(\bAuthorization["']?[ \t]{0,3}[:=][ \t]{0,3}["']?Basic[ \t]{1,3}|"auth"[ \t]{0,3}:[ \t]{0,3}"|\b_auth[ \t]{0,3}=[ \t]{0,3}["']?)([A-Za-z0-9+\/]{8,400}={0,2})/gi,
      skip: function (m) { return !userAndPassword(m[2]); }, soft: function (m) { return saysFake(asText(fromBase64(m[2]))); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'Access token', re: /(\bAuthorization["']?[ \t]{0,3}:[ \t]{0,3}["']?(?:Token|ApiKey|Splunk)[ \t]{1,3})([A-Za-z0-9._-]{16,400})/gi, skip: function (m) { return !/\d/.test(m[2]); }, fix: function (m) { return m[1] + '[REDACTED TOKEN]'; } },
    { level: 'block', guess: true, kind: 'Password in a login file', re: /(\blogin[ \t]{1,9}\S{1,100}\s{1,20}password[ \t]{1,9})(\S{4,200})/g, skip: function (m) { return isPlaceholder(m[2]) || !isStrong(m[2]); }, soft: function (m) { return saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', guess: true, kind: 'Password in a login file', re: /^([\w.*-]{1,200}:(?:54\d\d|6432|\*):[^:\s]{1,64}:[^:\s]{1,64}:)([^\s:]{3,200})$/gm, skip: function (m) { return isPlaceholder(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } }, // .pgpass
    { level: 'block', guess: true, kind: 'Wi-Fi password', re: /(\bKey Content[ \t]{1,20}:[ \t]{1,9})(\S[^\r\n]{3,70})/g, skip: function (m) { return isPlaceholder(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', guess: true, kind: 'Looks like a password or secret', re: /(<(?:[\w:]{0,30}(?:password|passwd|passphrase|secret)|keyMaterial)(?:[ \t][^<>\n]{0,100})?>(?:\s{0,20}<Value>)?)([^<\s][^<\n]{3,200})(?=<\/)/gi,
      skip: function (m) { return isPlaceholder(m[2]) || /[*]{3}|SENSITIVE/.test(m[2]) || /^[A-Z]?[a-z]+( [a-z]+)*$/.test(m[2]) && !/keyMaterial/i.test(m[1]); }, soft: function (m) { return saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', guess: true, kind: 'Looks like a password or secret', re: /(\b(?:key|name)="[\w.:-]{0,40}(?:password|passwd|secret)"[ \t]{1,9}value=")([^"\n]{4,200})(?=")/gi, skip: function (m) { return isPlaceholder(m[2]); }, soft: function (m) { return saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', guess: true, kind: 'Looks like a password or secret', re: /(\|[ \t*`]{0,9}(?:password|passphrase|pw|secret|api key|token)[ \t*`]{0,9}\|[ \t`]{0,9})([^\s|`]{4,200})(?=[ \t`]{0,9}\|)/gi, skip: function (m) { return !isStrong(m[2]); }, soft: function (m) { return saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', guess: true, kind: 'Looks like a password or secret', re: /(\b(?:password|passwd|passphrase|pw)s?(?:[ \t]{1,3}(?:for|of)[ \t]{1,3}[^\s:]{1,60}|[ \t]{0,3}\([^()\n]{1,40}\)|[ \t]{1,3}is)[ \t]{0,3}[:=][ \t]{0,9}["'`]?|\b(?:password|passphrase)[ \t]{1,3}-[ \t]{1,3})([^\s"'`]{4,200})/gi,
      skip: function (m) { return !isStrong(m[2]) || codeValue(m[2], '') !== '' || /[ \t](of|for)[ \t].*\w=$/i.test(m[1]); }, soft: function (m) { return saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'Access token', re: /(?<![\w.-])(SG\.[\w-]{16,64}\.[\w-]{16,90}|hv[sb]\.[\w-]{20,255}|pypi-[\w-]{20,255}|hf_[A-Za-z0-9]{30,80}|ya29\.[\w-]{20,500}|dckr_pat_[\w-]{20,80}|tskey-[a-z]{2,10}-[\w-]{16,120}|\d{8,10}:AA[\w-]{28,40})(?![\w-])/g, soft: function (m) { return saysFake(m[0]); }, fix: function () { return '[REDACTED TOKEN]'; } },
    { level: 'block', guess: true, made: true, kind: 'Password hash', re: /\$krb5(?:tgs|asrep)\$[^\s"']{12,400}|\{S?SHA(?:256|512)?\}[A-Za-z0-9+\/]{27,200}={0,2}|(?<![\w.-])[\w.$-]{1,64}::[\w.-]{0,64}:[a-f0-9]{16}:[a-f0-9]{32}:[a-f0-9]{16,2000}/gi, own: function (m) { return m[0].charAt(0) !== '{'; }, fix: function () { return '[REDACTED HASH]'; } },
    { level: 'warn', kind: 'Sign-in token (JWT): fine when it is made up or has run out', re: /(?<![\w.-])eyJ[\w-]{10,2000}\.eyJ[\w-]{10,4000}\.[\w-]{16,1000}/g, skip: function (m, text) { return /(token|secret|password)["']?\s{0,3}[:=]\s{0,3}["']?$|Bearer\s{1,3}$/i.test(text.slice(Math.max(0, m.index - 24), m.index)); }, fix: function () { return '[REDACTED TOKEN]'; } },
    { level: 'warn', kind: 'Session cookie: whoever has it is signed in as you', re: /(\b(?:\w{0,20}sess(?:ion)?(?:_?id)?|sid|connect\.sid|user_session)=)([A-Za-z0-9%._-]{16,400})/gi, skip: function (m) { return !/\d/.test(m[2]) || saysFake(m[2]) || isPlaceholder(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'warn', kind: 'Session cookie: whoever has it is signed in as you', re: /^\S{3,200}\t(?:TRUE|FALSE)\t\S{1,200}\t(?:TRUE|FALSE)\t\d{1,12}\t\S{1,100}\t\S{8,4000}/gm, fix: null },
    { level: 'warn', kind: 'Signed link: whoever has it can open the file', re: /([?&]sig=)([A-Za-z0-9%+\/]{20,200}(?:=|%3D)?)/gi, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'warn', kind: 'A password on the next line?', re: /(?<![A-Za-z])((?:password|passphrase|passwd|secret[_-]?(?:access[_-]?)?key)["']?[ \t]{0,9}[:=][ \t]{0,9}[|>\\]?[+-]?[ \t]{0,9}\r?\n[ \t]{0,40}["']?)([^\s"']{6,200})(?=["']?[ \t]{0,9},?(?:\r?\n|$))/gi,
      skip: function (m) { return !isStrong(m[2]) || /[:=(){}<>]/.test(m[2].replace(/=+$/, '')); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'warn', kind: 'A command that may hold a password', re: new RegExp('(' + [
      '\\bredis-cli[ \\t](?:[^\\n|;]{0,200}?[ \\t])?-a[ \\t]{1,9}', '\\b(?:docker|podman|az|mongosh?|evil-winrm|crackmapexec|cme|nxc|netexec|useradd|usermod)[ \\t](?:[^\\n|;]{0,200}?[ \\t])?-p[ \\t]{1,9}', '\\b(?:sqlcmd|unzip|zip)[ \\t][^\\n|;]{0,200}?[ \\t]?-P[ \\t]{0,9}', '\\b7za?[ \\t][^\\n|;]{0,200}?[ \\t]-p(?=\\S)',
      '\\bldap\\w{3,8}[ \\t][^\\n|;]{0,200}?[ \\t]-w[ \\t]{1,9}', '\\b(?:smbclient|rpcclient|smbmap)[ \\t][^\\n|;]{0,200}?-U[ \\t]{0,9}["\']?[\\w.\\\\\\/-]{1,64}%', '\\bnet1?(?:\\.exe)?[ \\t]{1,9}use[ \\t][^\\n|]{0,200}?/user:\\S{1,64}[ \\t]{1,9}',
      '[ \\t]/(?:p|pass|password):', '[ \\t]/rp[ \\t]{1,9}', '\\bhtpasswd[ \\t]{1,9}-\\w{0,5}b\\w{0,5}[ \\t]{1,9}\\S{1,200}[ \\t]{1,9}\\S{1,64}[ \\t]{1,9}', '[ \\t]-pass(?:in|out)?[ \\t]{1,9}pass:', '(?<![A-Za-z])secret_access_key[ \\t]{1,9}(?=[A-Za-z0-9+/]{30})',
      '\\bkinit[ \\t][^\\n|;]{0,100}?<<<[ \\t]{0,9}["\']?', '\\b(?:requirepass|enable secret|password(?:[ \\t]{1,3}\\d)?)[ \\t]{1,9}["\']?'].join('|') + ')([^\\s"\'|;]{4,200})', 'gi'),
      skip: function (m) { return /^[-$<%(]|^[a-z]+=\w+$/i.test(m[2]) || isPlaceholder(m[2]) || !isStrong(m[2]) || codeValue(m[2], '') !== '' || saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'warn', kind: 'A command that may hold a password', re: /(\b(?:echo|printf)[ \t]{1,9}(?:-n[ \t]{1,9})?["']?(?:[\w.-]{1,64}:)?)([^\s"'|]{4,200})(?=["']?[ \t]{0,9}\|[ \t]{0,9}(?:sudo[ \t]{1,9})?(?:-S\b|chpasswd|kinit|docker[ \t]{1,9}login|podman[ \t]{1,9}login|passwd|sudo[ \t]{1,9}-S|cryptsetup))/g,
      skip: function (m) { return isPlaceholder(m[2]) || saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    // The third reader's list. It ends here: a pattern check is a help and never complete, and the page says so.
    { level: 'block', guess: true, kind: 'Looks like a password or secret', re: /("name"[ \t]{0,3}:[ \t]{0,3}"[\w.-]{0,40}(?:password|passwd|pwd|pass|secret|token|api_?key)"[^{}]{0,200}?"value"[ \t]{0,3}:[ \t]{0,3}")([^"\n]{4,4000})(?=")/gi,
      skip: function (m) { return isPlaceholder(m[2]); }, soft: function (m) { return saysFake(m[2]) || !isStrong(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } }, // a HAR file, a browser's storage
    { level: 'block', guess: true, made: true, kind: 'User name and password in base64', re: /("name"[ \t]{0,3}:[ \t]{0,3}"Authorization"[^{}]{0,200}?"value"[ \t]{0,3}:[ \t]{0,3}"Basic[ \t]{1,3})([A-Za-z0-9+\/]{8,400}={0,2})/gi, skip: function (m) { return !userAndPassword(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'warn', kind: 'Session cookie: whoever has it is signed in as you', re: /("name"[ \t]{0,3}:[ \t]{0,3}"(?:\w{0,20}sess(?:ion)?(?:_?id)?|sid|connect\.sid|user_session)"[^{}]{0,200}?"value"[ \t]{0,3}:[ \t]{0,3}")([\w%.-]{16,400})(?=")/gi, skip: function (m) { return !/\d/.test(m[2]) || saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'Access token', re: /(\bAuthorization["']?[ \t]{0,3}[:=][ \t]{0,3}["']?)([A-Za-z0-9]{40})(?![A-Za-z0-9])/gi, skip: function (m) { return !/\d/.test(m[2]); }, soft: function (m) { return saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED TOKEN]'; } }, // MISP
    { level: 'block', kind: 'Access token', re: /(--token[= ][ \t]{0,3})([a-z0-9]{6}\.[a-z0-9]{16})\b/g, soft: function (m) { return /^abcdef\.0123456789abcdef$/.test(m[2]); }, fix: function (m) { return m[1] + '[REDACTED TOKEN]'; } }, // kubeadm join; the soft one stands in its manual
    { level: 'block', guess: true, kind: 'Looks like a password or secret', re: /(\b(?:password|passphrase)[ \t]{1,3}(?:for|of)[ \t]{1,3}(?:[\w.@"'`-]{1,40}[ \t]{1,3}){1,4}is[ \t]{1,3}["'`]?)([^\s"'`]{4,200})/gi,
      skip: function (m) { return !isStrong(m[2].replace(/[.,;:!?)]+$/, '')); }, soft: function (m) { return saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } },
    { level: 'block', kind: 'BitLocker recovery key', re: /(?<![\d-])(?:\d{6}-){7}\d{6}(?![\d-])/g, fix: function () { return '[REDACTED KEY]'; } },
    { level: 'block', guess: true, kind: 'Looks like a password or secret', re: /(<(?:api_?key|key)>[ \t]{0,9})([A-Za-z0-9]{24,200})(?=[ \t]{0,9}<\/)/g, skip: function (m) { return !/\d/.test(m[2]); }, soft: function (m) { return saysFake(m[2]); }, fix: function (m) { return m[1] + '[REDACTED]'; } }, // ossec.conf
    // January 1, 2027 (MF-125): names in paths and prompts. A Windows name may hold spaces, so it goes on to the next
    // backslash on its line; without one nobody can tell where the name ends, and there is no Replace button.
    { level: 'warn', kind: 'Your Windows user name in a path', re: /(\b[A-Za-z]:|\\\\[\w.$-]{1,64}|(?<![\w.:\/])\/(?:mnt\/|cygdrive\/)?[a-z](?=\/Users))(?:\\{1,4}|\/{1,2})Users(?:\\{1,4}|\/{1,2})((?:[^\\\/:*?"<>|\r\n\t]|\\ ){1,80})/gi,
      skip: function (m, text) { const n = m[2].trim(), open = !NAME_END.test(text.charAt(m.index + m[0].length)); return !n || LAB_USER.test(n) || LAB_USER.test(n.replace(/['`).,;]+$/, '')) || (open && LAB_USER.test(n.split(/[\s'`]/)[0].replace(/[.,;)]+$/, ''))); },
      fix: function (m, text) { return !NAME_END.test(text.charAt(m.index + m[0].length)) ? null : /^[A-Za-z]:\\/.test(m[0]) ? '%USERPROFILE%' : m[0].slice(0, m[0].length - m[2].length) + '[you]'; } },
    { level: 'warn', kind: 'Your user name in a path', re: /(?<![\w.:\/])(\/(?:home|Users)\/)((?:[^\s\/\\:*?"'`<>|,;()\[\]{}$=&#]|\\ ){1,64})/g,
      skip: function (m) { return LAB_USER.test(m[2].replace(/[.!]+$/, '')); },
      fix: function (m) { return m[1] + '[you]' + (/[.!]+$/.exec(m[2]) || [''])[0]; } },
    { level: 'warn', kind: 'Your user and computer name in a prompt', re: /(?<![\w.@-])([A-Za-z_][\w.-]{0,31})@([A-Za-z][\w-]{0,62})(?::(?=[~\/][^\n$#]{0,200}[$#])|(?= [^\]\n]{1,80}\][$#]))/g,
      skip: function (m) { return LAB_USER.test(m[1]) && !/^(desktop|laptop)-/i.test(m[2]) || /^(computername|localhost)$/i.test(m[2]); },
      fix: function (m) { return 'user@lab' + (/:$/.test(m[0]) ? ':' : ''); } },
    { level: 'warn', kind: 'Your computer name', re: /\b((?:DESKTOP|LAPTOP)-[A-Z0-9]{1,15}|WIN-[A-Z0-9]{11})\b(?:\\{1,4}([^\s\\\/:*?"<>|,;)]{1,64}))?/gi,
      skip: function (m) { return !/\d/.test(m[1]) && !/^[A-Z-]+$/.test(m[1]) || /^DESKTOP-(EXAMPLE|FAKE|LAB)/i.test(m[1]); },
      fix: function (m, text) { return m[2] && /^ [^\s\d(]/.test(text.slice(m.index + m[0].length, m.index + m[0].length + 2)) ? null : m[2] ? 'LAB-PC\\[you]' : 'LAB-PC'; } },
    { level: 'warn', kind: 'Email address', re: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}\b/g,
      skip: function (m) { return /@(([\w-]+\.)*example\.(com|org|net)|users\.noreply\.github\.com|[\w.-]+\.(test|invalid|example|local|localhost|lab|internal|service)|openssh\.com)$/i.test(m[0]) || /^git@/.test(m[0]); },
      fix: function () { return 'name@example.com'; } },
    { level: 'warn', kind: 'Looks like a phone number', re: /(?<![\w+.-])\+[1-9]\d{0,2}[ .(-]{0,2}\d(?:[ .()-]{0,2}\d){6,12}(?![\w-])|(?<![\w.()-])(?:\(\d{3}\) ?|\d{3}[-.])\d{3}[-.]\d{4}(?![\w.-]*\d)|\b(?:phone|tel|telephone|mobile|cell)(?: number)?[ \t]{0,3}[:=]?[ \t]{0,3}\(?\d(?:[ .()\/-]{0,2}\d){6,13}(?![\w-])/gi,
      skip: function (m) { return /^\+\d+(-\d\d-\d\d.*|\.\d+)$/.test(m[0]) || /\b555[-. ]?01\d\d$/.test(m[0]) || /^\+\d{9,}$/.test(m[0]) && /^\+[12][67]\d{8}$/.test(m[0]); }, // a changed line with a date, a fraction, the made-up 555-01xx numbers, a time in seconds
      fix: function () { return '[PHONE]'; } },
    { level: 'warn', kind: 'Hardware address of a network card (MAC address)', re: /(?<![0-9a-f][:-]?)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![:-]?[0-9a-f])|(?<![0-9a-f][:-]?)(?:[0-9a-f]{2}-){5}[0-9a-f]{2}(?![:-]?[0-9a-f])/gi,
      skip: function (m) { return /^.[26ae]/i.test(m[0]) || LAB_MAC.test(m[0].replace(/-/g, ':')); }, // second digit 2, 6, A or E: made up by software, not the number of a real card
      fix: function () { return '02:00:00:00:00:01'; } },
    { level: 'warn', kind: 'Long hash: fine for a file hash, never for a password hash', re: /\b[a-fA-F0-9]{32,128}\b/g,
      fix: function (m) { return m[0].slice(0, 8) + '...' + m[0].slice(-4); } },
    { level: 'warn', kind: 'Public IP address', re: /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g,
      skip: function (m, text) {
        const a = m.slice(1, 5).map(Number), end = m.index + m[0].length;
        if (a.some(function (x) { return x > 255; }) || isPrivateV4(a) || isSpecialV4(a)) return true;
        const before = text.slice(Math.max(0, m.index - 12), m.index);
        return /(version|ver|v|release|build|kernel|\d\.)\s*$/i.test(before) || /^(\.\d|-[A-Za-z])/.test(text.slice(end, end + 2)) || /^2\.5\.29\./.test(m[0]); // a longer version number, 6.18.54.1-microsoft, a certificate field; a full stop ends a sentence
      },
      fix: function () { return '203.0.113.10'; } },
    { level: 'warn', kind: 'Public IP address', re: /(?<![\w:.])[23][0-9a-f]{3}:[0-9a-f:]{1,34}(?![\w:])/gi,
      skip: function (m) { return !isPublicV6(m[0]); }, fix: function () { return '2001:db8::10'; } },
    { level: 'info', kind: 'Private lab address: fine for an isolated lab; never publish your home network\'s', re: /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g,
      skip: function (m) { const a = m.slice(1, 5).map(Number); return a.some(function (x) { return x > 255; }) || !isPrivateV4(a) || a[0] === 127; }, fix: null }
  ];
  // The learner's own list of words that must not go out: names of people, companies, servers. One per line, at least two
  // characters. A name of several words is also found as jane.doe, Jane_Doe and janedoe; a word of one to three letters
  // only when it stands alone.
  // One way to write each letter (an u with two dots can be one sign or two), and no invisible signs inside a word.
  function tidyText(t) { return String(t).normalize('NFC').replace(/[\u00ad\u200b-\u200d\u2060\ufeff]/g, ''); }
  const MAX_OWN_WORDS = 4000, OWN_WORDS_KEY = 'nma-words-not-to-publish';
  function ownWordRules(words) {
    return linesOf(tidyText(String(words || '').slice(0, MAX_OWN_WORDS))).filter(function (w) { return w.length >= 2; }).map(function (w) {
      const body = w.split(/[\s._-]+/).filter(Boolean).map(function (x) { return x.replace(/[\\^$.*+?()[\]{}|\/]/g, '\\$&'); }).join('[\\s._-]{0,3}');
      return body ? { level: 'block', kind: 'A word on your own list', re: new RegExp(w.length < 4 ? '(?<![\\p{L}\\p{N}])' + body + '(?![\\p{L}\\p{N}])' : body, 'giu'), fix: function () { return '[REMOVED]'; } } : null;
    }).filter(Boolean);
  }
  // A short name for a text: it tells two texts apart, and is no protection (53 bits).
  function textId(t) {
    let a = 0xdeadbeef, b = 0x41c6ce57;
    for (let i = 0; i < t.length; i++) { const c = t.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677); }
    a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909); b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909);
    return ('0000000' + (b >>> 0).toString(16)).slice(-8) + ('0000000' + (a >>> 0).toString(16)).slice(-8);
  }
  // Every finding in one text. Each different match is listed once per kind, with how often it stands there; a guess once
  // per line, because the learner can wave it through for that line only. all: every place on its own, for Replace.
  // Of one rule and level the first MAX_LISTED are listed; a last row counts the others. Where those are guesses, its
  // button covers all of that kind in this one text (sum), so that a log of many lines is no dead end.
  const MAX_LISTED = 100;
  function scrubText(text, words, all) {
    const t = String(text || ''), lists = findAll(t, words, all);
    return all ? [].concat.apply([], lists) : cutLists(lists, t);
  }
  function findAll(t, words, all) { // one list per rule, with every finding
    const lists = SCRUB_RULES.concat(ownWordRules(words)).map(function (r) {
      const seen = Object.create(null), mine = [];
      let m, row = 1, upTo = 0, end = -1, next = t.indexOf('\n');
      if (next < 0) next = t.length;
      r.re.lastIndex = 0;
      while ((m = r.re.exec(t)) !== null) {
        if (m[0] === '') { r.re.lastIndex++; continue; }
        if (r.skip && r.skip(m, t)) continue;
        while (next < m.index) { row++; upTo = next + 1; next = t.indexOf('\n', upTo); if (next < 0) next = t.length; }
        const x = { level: r.soft && r.soft(m, t) ? 'warn' : r.level, kind: r.kind, match: m[0], fix: r.fix ? r.fix(m, t) : null, at: m.index, row: row };
        if (r.guess && x.level === 'block') { // its line; of a very long one the 500 characters before and after
          if (end < m.index) end = (t.indexOf('\n', m.index) + 1 || t.length + 1) - 1;
          x.line = t.slice(Math.max(upTo, m.index - 500), Math.min(Math.max(end, m.index + m[0].length), m.index + m[0].length + 500));
          if (r.made) x.made = r.own && r.own(m, t) ? 2 : 1;
        }
        const k = x.match + '\n' + x.fix + '\n' + (x.line === undefined ? '' : x.line);
        if (!all && seen[k]) { seen[k].times = (seen[k].times || 1) + 1; continue; }
        seen[k] = x; mine.push(x);
      }
      return mine;
    });
    if (all) return lists;
    // the name next to a value says what it is: then it is no "long hash" as well
    const known = [].concat.apply([], lists).filter(function (x) { return x.level === 'block' && /^(Looks|Private key|Access|Password|BitLocker|Cloud)/.test(x.kind); }).sort(function (a, b) { return a.at - b.at; });
    return lists.map(function (list) {
      let k = 0, end = -1;
      return list.filter(function (x) {
        if (!/^Long hash/.test(x.kind)) return true;
        for (; k < known.length && known[k].at <= x.at; k++) end = Math.max(end, known[k].at + known[k].match.length);
        return x.times || end < x.at + x.match.length;
      });
    });
  }
  function cutLists(lists, t) {
    const out = [];
    let sum = '';
    lists.forEach(function (list, no) {
      const n = {}, more = {}, mine = [];
      list.forEach(function (x) {
        n[x.level] = (n[x.level] || 0) + 1;
        if (n[x.level] <= MAX_LISTED) mine.push(x); else (more[x.level] = more[x.level] || { first: x, n: 0 }).n++;
      });
      Object.keys(more).forEach(function (level) {
        const x = more[level].first, guess = x.line !== undefined;
        if (guess) { sum = sum || textId(t); mine.forEach(function (y) { if (y.line !== undefined) y.sum = sum + '.' + no; }); } // one button per rule: it covers what its own row counts
        mine.push({ level: level, kind: x.kind, match: 'more like these' + (x.row ? ', from line ' + x.row + ' on' : ''), fix: null, at: x.at, row: x.row, more: more[level].n, line: guess ? '' : undefined, sum: guess ? sum + '.' + no : undefined, made: x.made });
      });
      mine.forEach(function (x) { out.push(x); });
    });
    return out;
  }
  // In a notebook or a JSON file a quote is written \" and a new line \n: read such a text a second time without them.
  // Read it again, too, when letters are written in two parts or hold invisible signs. What only a later reading finds is
  // added before the lists are cut, so the last row counts it, and no button covers a finding that nobody saw or counted.
  function scrubDeep(text, words) {
    const t = String(text || ''), plain = function (s) { return s.replace(/\\([\\"'\/nrt])/g, function (_, c) { return c === 'n' || c === 'r' ? '\n' : c === 't' ? '\t' : c; }); };
    const lists = findAll(t, words), had = Object.create(null), LONG = 500, key = function (x) { return x.level + x.kind + plain(tidyText(x.match)); };
    const note = function (x) { // the same finding: the same match and, for a guess, the same line
      const k = key(x), h = had[k] = had[k] || { long: false, lines: Object.create(null) };
      if (x.line === undefined || x.line.length > LONG) { h.long = true; return; }
      const l = tidyText(x.line); [l].concat(plain(l).split('\n')).forEach(function (p) { h.lines[p.trim()] = true; });
    };
    [/\\["']/.test(t) ? plain(t) : t, tidyText(t)].forEach(function (again) {
      if (again === t) return;
      lists.forEach(function (list) { list.forEach(note); });
      findAll(again, words).forEach(function (list, i) {
        list.forEach(function (x) {
          const h = had[key(x)];
          if (h && (h.long || x.line === undefined || x.line.length > LONG || h.lines[tidyText(x.line).trim()])) return;
          lists[i].push(Object.assign(x, { fix: null, at: -1, row: 0 }));
        });
      });
    });
    return cutLists(lists, t);
  }
  // What a finding is, for its buttons: the box or file it stands in, kind, match, line. Never its number in the list,
  // because the list is made again at each click. "I checked this" holds for exactly that, and is forgotten with the page.
  function findingPlace(x) { return x.key ? (x.module === undefined ? '' : x.module) + '|' + x.key : x.where; }
  function findingId(x) { return textId([findingPlace(x), x.kind, x.match, x.fix, x.line === undefined ? '-' : x.line, x.more ? x.sum : ''].join('\n')); }
  function passId(x) { return x.line === undefined ? '' : findingId(x); }
  function groupId(x) { return textId(['all', findingPlace(x), x.kind, x.sum].join('\n')); }
  function applyPassed(list, passed) {
    return list.map(function (x) { const id = passId(x); return id && passed && (own(passed, id) || (x.sum && own(passed, groupId(x)))) ? Object.assign({}, x, { level: 'info', passed: true }) : x; });
  }
  function withPass(passed, x) { const out = Object.assign({}, passed); out[x.more ? groupId(x) : passId(x)] = true; return out; }
  function replaceFinding(text, match, fix, words) { // changes only the places the rule found, never half of a longer name
    const at = scrubText(text, words, true).filter(function (x) { return x.match === match && x.fix === fix; }).map(function (x) { return x.at; }).sort(function (a, b) { return b - a; });
    return at.reduce(function (t, i) { return t.slice(0, i) + fix + t.slice(i + match.length); }, text);
  }
  function scrubWriteup(idx, progress, m, words) { // [{ key, label, level, kind, match, fix }] over every field that will be exported
    const out = [], labels = {};
    writeupFields(idx, m).forEach(function (g) { g.fields.forEach(function (f) { const l = f.label.replace(/:.*$/, ''); labels[f.key] = Object.keys(labels).some(function (k) { return labels[k] === l; }) || /^For NOTES/.test(l) ? f.label : l; }); });
    Object.keys(labels).forEach(function (k) {
      const v = writeupValue(idx, progress, m, k), list = scrubDeep(v, words);
      OLD_CLAIMS.forEach(function (re) { const c = re.exec(v); if (c) list.push({ level: 'warn', kind: 'A sentence the course wrote for you: keep it only if it is true', match: c[0], fix: null }); });
      if (k === 'skills') { // Release 13 filled this box with every lesson title; what is picked here starts with a dash
        const titles = skillIdeas(idx, m), left = linesOf(v).filter(function (l) { return titles.indexOf(l) >= 0; });
        if (left.length > 1) list.push({ level: 'warn', kind: 'Skills that are still lesson titles: keep only what your evidence shows', match: left.join(', '), fix: null });
      }
      (v.match(/\]\(\.\.\/module-[\w-]{1,20}\/README\.md\)/g) || []).forEach(function (l, i, a) {
        const to = idx.modules.filter(function (x) { return writeupFolder(x) === l.slice(5, -11); })[0];
        if (a.indexOf(l) === i && to && !writeupOf(progress, to.number).ready) list.push({ level: 'warn', kind: 'A link to a write-up that is not marked ready', match: l.slice(2, -1), fix: null });
      });
      list.forEach(function (x) { out.push(Object.assign({ key: k, label: labels[k] }, x)); });
    });
    return out;
  }
  function scrubPortfolio(progress, words) { // the front page's name and about text
    const out = [];
    ['name', 'about'].forEach(function (k) {
      scrubDeep((progress.portfolio || {})[k] || '', words).forEach(function (x) {
        if (k === 'name' && x.kind === 'A word on your own list') x = Object.assign(x, { level: 'warn' }); // the learner chose to show this name
        out.push(Object.assign({ key: 'portfolio:' + k, label: 'Your front page', where: 'your front page' }, x));
      });
    });
    return out;
  }
  const LEVEL_ORDER = { block: 0, warn: 1, info: 2 };
  function byLevel(list) { return list.map(function (x, i) { return [x, i]; }).sort(function (a, b) { return LEVEL_ORDER[a[0].level] - LEVEL_ORDER[b[0].level] || a[1] - b[1]; }).map(function (p) { return p[0]; }); }
  function fixWriteupFinding(idx, progress, m, key, match, fix, words) { // replaces every copy of match in one field
    if (fix === null || fix === undefined) return progress;
    const cur = writeupValue(idx, progress, m, key), next = replaceFinding(cur, match, fix, words);
    return next === cur ? progress : setWriteupField(progress, m.number, key, next) || progress;
  }

  // ------------------------------------------------------------------ writing the portfolio folder (browser folder handles)
  async function fileText(fh, max) { const f = await fh.getFile(); return f.size > max ? null : await f.text(); }
  // January 1, 2027 (MF-124): every file in the folder ends up checked, blocked or named as not read, with the reason.
  const MAX_SCAN = 10000000, MAX_SCAN_DEPTH = 12, MAX_SCAN_FILES = 5000;
  const KEY_EXT = /\.(ppk|pfx|p12|kdbx?|jks|keystore)$/i; // files that exist to hold private keys or passwords
  async function walkFiles(dir, prefix, depth, out, unread) { // .git is never opened
    try {
      for await (const h of dir.values()) {
        if (h.name.toLowerCase() === '.git') continue;
        if (out.length >= MAX_SCAN_FILES) { unread.push({ path: prefix, why: 'more than ' + MAX_SCAN_FILES + ' files in the folder: the rest was not read' }); return out; }
        if (h.kind !== 'directory') out.push({ path: prefix + h.name, handle: h });
        else if (depth >= MAX_SCAN_DEPTH) unread.push({ path: prefix + h.name + '/', why: 'folder too deep: nothing in it was read' });
        else if (await walkFiles(h, prefix + h.name + '/', depth + 1, out, unread) && unread.some(function (x) { return /^more than/.test(x.why); })) return out;
      }
    } catch (e) { unread.push({ path: prefix || './', why: 'the folder could not be opened' }); }
    return out;
  }
  // What the bytes are, whatever the name says: { text } or { why }. key: a container of private keys.
  function readBytes(b) {
    const starts = function (list) { return list.every(function (x, i) { return b[i] === x; }); }, word = function (s, at) { return s.split('').every(function (c, i) { return b[(at || 0) + i] === c.charCodeAt(0); }); };
    if (starts([0x03, 0xd9, 0xa2, 0x9a])) return { key: 'KeePass password file' };
    if (isKeyDer(b)) return { key: 'Private key file' };
    if (starts([0x89, 0x50, 0x4e, 0x47]) || starts([0xff, 0xd8, 0xff]) || word('GIF8') || (word('RIFF') && word('WEBP', 8)) || word('BM') && b[5] === 0 && b[6] === 0) return { why: 'picture: look at it yourself' };
    if (word('%PDF')) return { why: 'PDF' };
    if (word('PK') && b[2] < 9) return { why: 'zip, Word, Excel or similar file' };
    if (starts([0xd0, 0xcf, 0x11, 0xe0])) return { why: 'old Word or Excel file' };
    const noText = { why: 'not a text file' };
    const odd = function (t) { let n = 0; for (let i = 0; i < t.length; i++) { const c = typeof t === 'string' ? t.charCodeAt(i) : t[i]; if (c < 32 && c && (c < 7 || c > 13) && c !== 27) n++; } return n > t.length / 100 + 1; };
    const noZero = function () { return b.filter(function (c) { return c !== 0; }); }, ansi = function (x) { return new TextDecoder('windows-1252').decode(x); };
    if (starts([0xff, 0xfe]) || starts([0xfe, 0xff])) { // UTF-16: what > writes in Windows PowerShell 5.1
      const t = new TextDecoder(b[0] === 0xff ? 'utf-16le' : 'utf-16be').decode(b);
      // text of another kind added later with >> reads as Chinese signs: read such a file the other way too
      return odd(t) ? noText : { text: /[\u2000-\u7e7e]{3}|\ufffd/.test(t) ? t + '\n' + ansi(noZero()) : t };
    }
    if (odd(b)) return noText;
    let zero = 0, pair = 0;
    for (let i = 0; i < b.length; i++) if (b[i] === 0) { zero++; if (b[i + 1] === 0) pair++; }
    if (zero > b.length * 0.6) return noText;
    const plain = zero ? noZero() : b; // UTF-16 without its mark, or added to another file: every second byte is zero
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(plain); } catch (e) { // a stray byte, a letter cut in two at the size limit, or the older Windows code
      const t = new TextDecoder('utf-8').decode(plain), good = (t.match(/[^\x00-\x7f\ufffd]/g) || []).length;
      text = good ? t + '\n' + ansi(plain) : ansi(plain);
    }
    return pair > zero / 50 ? { text: text, why: 'not a plain text file: only the text in it was read' } : { text: text };
  }
  // One file: { path, findings, why }. why is set when the app could not read all of it.
  async function checkFile(handle, path, words, named) {
    const name = path.split('/').pop(), out = { path: path, findings: [], why: '', text: null };
    const block = function (kind) { out.findings.push({ level: 'block', kind: kind, match: name, fix: null, where: path, key: null }); };
    path.split('/').forEach(function (part, i, all) { // names are published too: each folder's once, by its first file
      const folder = i < all.length - 1, at = all.slice(0, i + 1).join('/');
      if (folder && named) { if (own(named, at)) return; named[at] = true; }
      scrubDeep(part, words).forEach(function (x) { if (x.level !== 'info') out.findings.push(Object.assign(x, { kind: x.kind + (folder ? ', in a folder name' : ', in the file name'), fix: null, where: at + (folder ? '/' : ''), key: null, row: 0 })); });
    });
    if (KEY_EXT.test(name)) { block('Key or password file'); return out; }
    let f, b;
    try {
      f = await handle.getFile();
      b = new Uint8Array(await (f.size > MAX_SCAN ? f.slice(0, MAX_SCAN) : f).arrayBuffer());
    } catch (e) { out.why = 'could not be opened: close it in other programs and export again'; return out; }
    const r = readBytes(b);
    if (r.key) { block(r.key); return out; }
    out.why = r.why || '';
    if (r.text === undefined) {
      // a key can lie as it is in an archive, a capture or a database
      if (!/^picture/.test(r.why) && /(-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----\s{1,4}[A-Za-z0-9+\/=:, -]{16}|PuTTY-User-Key-File-\d: )/.test(new TextDecoder('windows-1252').decode(b))) block('Private key inside');
      return out;
    }
    if (f.size > MAX_SCAN) out.why = 'too big: only the first ' + MAX_SCAN / 1000000 + ' MB were read';
    out.text = r.text;
    scrubDeep(r.text, words).forEach(function (x) { if (x.level !== 'info') out.findings.push(Object.assign({ where: path, key: null }, x)); });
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
  // The marker line of a file the app writes holds a short name for the rest of its text (textId). When the two no longer
  // fit, the learner has edited the file, and it is theirs. Git on Windows turns every line end into CR LF: no edit.
  const MARK_LINE = /<!-- northstar-export:[^\n]*?-->/g;
  function bareFile(t) { return String(t).replace(/^\ufeff/, '').replace(/\r\n/g, '\n').replace(MARK_LINE, '<!-- -->'); }
  function sealFile(text) {
    const at = text.lastIndexOf(EXPORT_MARK);
    return at < 0 ? text : text.slice(0, at) + EXPORT_MARK.replace(/ -->$/, ' [check ' + textId(bareFile(text)) + '] -->') + text.slice(at + EXPORT_MARK.length);
  }
  // 'same', 'ours' (as the app wrote it), 'edited', 'old' (from before the check was there, and different) or 'theirs'
  function fileState(old, text) {
    const marks = old === null ? null : old.match(MARK_LINE);
    if (!marks) return 'theirs';
    const bare = bareFile(old), sum = /\[check ([0-9a-f]{16})\]/.exec(marks[marks.length - 1]);
    if (bare === bareFile(text)) return sum ? 'same' : 'ours';
    return !sum ? 'old' : sum[1] === textId(bare) ? 'ours' : 'edited';
  }
  function editId(path, old) { return textId(path + '\n' + old); } // the learner's "replace" holds for this text of this file
  // 'written', 'replaced', 'same', 'edited' (left alone) or 'skipped' (a file the app did not write). may(old): replace an edited one
  async function writeFile(dir, name, text, may) {
    let fh = null, out = 'written';
    try { fh = await dir.getFileHandle(name); } catch (e) { fh = null; }
    if (fh) {
      const old = await fileText(fh, 2000000), s = fileState(old, text);
      if (s === 'same') return 'same';
      if (s === 'theirs') return 'skipped';
      if (s !== 'ours' && !may(old)) return 'edited';
      out = 'replaced';
    } else fh = await dir.getFileHandle(name, { create: true });
    let w = null;
    try { w = await fh.createWritable(); await w.write(sealFile(text)); await w.close(); } catch (e) { try { await w.abort(); } catch (ignore) { /* closed */ } if (out === 'written') await dropEmpty(dir, name, fh); throw e; }
    return out;
  }
  // Checks every ready write-up and every file already in the export folder, then writes the folder. Writes nothing when
  // a "block" finding remains. Never deletes, and never replaces a file the app did not write or the learner edited (replace:
  // the editIds of those that may go).
  // The files of an export as text, for a browser that cannot write into a folder (SC-BR-12): [{ path, text }]
  function portfolioFiles(idx, progress) {
    const out = [{ path: 'README.md', text: portfolioMarkdown(idx, progress) }];
    readyWriteups(idx, progress).forEach(function (m) {
      out.push({ path: writeupFolder(m) + '/' + wuFile(m), text: writeupMarkdown(idx, progress, m) });
      const notes = m.cap ? '' : notesMarkdown(idx, progress, m);
      if (/\n- /.test(notes)) out.push({ path: writeupFolder(m) + '/NOTES.md', text: notes });
    });
    return out;
  }
  async function exportPortfolio(dir, idx, progress, words, passed, replace) {
    if (await isCourseFolder(dir)) throw Error('Pick a folder outside the course, for example a new folder in Documents. A course update could overwrite anything inside the course folder.');
    const list = readyWriteups(idx, progress);
    if (!list.length) throw Error('No write-up is marked ready yet. Open one from the Portfolio page and click Mark ready.');
    const res = { written: [], replaced: [], edited: [], same: [], skipped: [], findings: [], checked: [], unread: [], earlier: [], binaries: [], missing: [], alone: [], blocked: false };
    for (const m of list) scrubWriteup(idx, progress, m, words).forEach(function (x) { res.findings.push(Object.assign({ where: wuWhere(m) + ', ' + x.label, module: m.number }, x)); });
    scrubPortfolio(progress, words).forEach(function (x) { res.findings.push(x); });
    const named = {};
    // Files this export writes again: an old secret in one is replaced, so it must not lock the export for ever.
    const mine = { 'README.md': portfolioMarkdown(idx, progress) };
    list.forEach(function (m) { mine[writeupFolder(m) + '/' + wuFile(m)] = writeupMarkdown(idx, progress, m); if (!m.cap) mine[writeupFolder(m) + '/NOTES.md'] = notesMarkdown(idx, progress, m); });
    const may = function (path, old) { return !!(replace && own(replace, editId(path, old))); };
    for (const f of await walkFiles(dir, '', 0, [], res.unread)) {
      const name = f.path.split('/').pop(), marked = /^(README|NOTES|CAPSTONE)\.md$/i.test(name);
      if (own(mine, f.path)) {
        let old = null;
        try { old = await fileText(f.handle, 2000000); } catch (e) { /* named below as not read */ }
        const s = fileState(old, mine[f.path]);
        if (s === 'same' || s === 'ours') continue;
        if (s !== 'theirs') res.edited.push({ path: f.path, id: editId(f.path, old), old: s === 'old' }); // named until it is written, so that the learner can still change their mind
        if (s !== 'theirs' && may(f.path, old)) continue; // the others stay, so they are checked like any other file
      }
      const r = await checkFile(f.handle, f.path, words, named);
      res.findings = res.findings.concat(r.findings);
      if (r.why) res.unread.push({ path: f.path, why: r.why }); else if (!applyPassed(r.findings, passed).some(function (x) { return x.level === 'block'; })) res.checked.push(f.path);
      if (marked && !own(mine, f.path) && r.text !== null && r.text.indexOf('northstar-export:') >= 0) res.earlier.push(f.path);
      if (BINARY_EXT.test(name) || LABKIT_NAME.test(name)) res.binaries.push(f.path);
    }
    res.findings = byLevel(applyPassed(res.findings, passed));
    res.blocked = res.findings.some(function (x) { return x.level === 'block'; });
    if (res.blocked) return res;
    const note = function (path, r) { if (r === 'replaced') { res.replaced.push(path); res.edited = res.edited.filter(function (x) { return x.path !== path; }); r = 'written'; } if (r !== 'edited') res[r].push(path); };
    let at = '';
    const writeGenerated = function (d, name, text) { return writeFile(d, name, text, function (old) { return may(at + name, old); }); };
    for (const m of list) {
      const sub = await dir.getDirectoryHandle(writeupFolder(m), { create: true });
      at = writeupFolder(m) + '/';
      await sub.getDirectoryHandle('files', { create: true });
      await sub.getDirectoryHandle('screenshots', { create: true });
      const readme = writeupMarkdown(idx, progress, m);
      note(writeupFolder(m) + '/' + wuFile(m), await writeGenerated(sub, wuFile(m), readme));
      if (!m.cap) { // with nothing in it, NOTES.md is written only over an older one of the app
        const notes = notesMarkdown(idx, progress, m);
        if (/\n- /.test(notes) || (await hasEntry(sub, 'NOTES.md', 'file'))) note(writeupFolder(m) + '/NOTES.md', await writeGenerated(sub, 'NOTES.md', notes));
      } else if (m.lead && !list.some(function (x) { return !x.cap && writeupFolder(x) === m.folder; }) && !(await hasEntry(sub, 'README.md', 'file'))) res.alone.push(m.folder);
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
    at = '';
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
    if (Object.keys(w.f || {}).some(function (k) { return writeupMine(idx, progress, m, k) !== null; })) { const c = writeupProgressCount(idx, progress, m); return { text: 'draft: ' + c.done + ' of ' + c.total + ' parts', cls: '', draft: true }; }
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
      '<ol class="steps"><li><b>Write it up.</b> The write-up has a box for each task and takes over your hand-in boxes as evidence. Say what you did, and add your commands, scripts and screenshots.</li>' +
      '<li><b>Mark it ready, then export.</b> The Portfolio page checks it and the text files in your export folder for passwords, keys and tokens in the forms it knows, and for user names in paths, email addresses, phone numbers and public IP addresses, then writes a folder where you choose. Read it yourself before you publish: no check finds everything.</li>' +
      '<li><b>Publish.</b> ' + guideLink(ctx.idx, 'Publish your portfolio with GitHub Desktop') + ': click by click, no command line. The course never asks for your GitHub password.</li></ol>' +
      '<p class="small">Only your own work, on lab or FAKE data. Do not publish the course&#39;s lab kit code, sample binaries or anything that works as attack tooling: publish the report, your scripts and your detections. Write-up: ' + badge(s.text, s.cls) + '</p>' +
      '<p class="actions">' + link('writeup/' + m.number, s.ready || s.draft ? 'Edit the write-up' : 'Start the write-up', 'btn primary') + link('portfolio', 'Portfolio', 'btn') + '</p></section>';
  }
  // On every capstone page (December 12, 2026): the same three steps as a Mission's card, with the folder the brief names.
  function capstonePublishCard(ctx, key) {
    const idx = ctx.idx, c = (idx.capstones || []).filter(function (x) { return x.doc === key; })[0];
    if (!c) return '<section class="card publish"><p class="kicker">Show your work</p><h2>Publish it on GitHub</h2>' +
      '<p>Every capstone has a write-up with one box per part of its brief. Open one from the ' + link('portfolio', 'Portfolio') + ' page. Before it exports, the app checks it for passwords, keys and tokens in the forms it knows, and for user names in paths, email addresses, phone numbers and public IP addresses. No check finds everything: read it yourself too. ' +
      guideLink(idx, 'Publish your portfolio with GitHub Desktop') + ' shows how to publish, click by click.</p></section>';
    const s = writeupState(idx, ctx.progress, c);
    return '<section class="card publish"><p class="kicker">Show your work</p><h2>Publish it on GitHub</h2>' +
      '<p>An employer can&#39;t see your notes. A write-up on GitHub shows what you built, what you found, the evidence and what you learned. This one brings the headings from the brief: its parts, the evidence it asks for' + (c.rubric.length ? ' and the rubric lines to score yourself on' : '') + '.</p>' +
      '<ol class="steps"><li><b>Write it up.</b> ' + (c.lead ? 'It goes in your <code>' + esc(c.folder) + '</code> folder as <code>' + esc(c.file) + '</code>, next to the Mission write-up this ' + c.kind + ' builds on, as the brief says: nothing is copied twice. Each part can link its Mission&#39;s write-up.'
        : 'It gets its own <code>' + esc(c.folder) + '</code> folder, with your scripts in files and your images in screenshots.') + '</li>' +
      '<li><b>Mark it ready, then export.</b> The Portfolio page checks it and the text files in your export folder for passwords, keys and tokens in the forms it knows, and for user names in paths, email addresses, phone numbers and public IP addresses, then writes it into your portfolio folder. Read it yourself before you publish: no check finds everything.</li>' +
      '<li><b>Publish.</b> ' + guideLink(idx, 'Publish your portfolio with GitHub Desktop') + ': click by click, no command line. The course never asks for your GitHub password.</li></ol>' +
      '<p class="small">Only your own work, on lab or FAKE data. Do not publish the course&#39;s lab kit code or anything that works as attack tooling.' +
      (c.sections.length ? ' Your report names the problem behind your ticket, and other learners can get the same one: publishing it is your call.' : '') + ' Write-up: ' + badge(s.text, s.cls) + '</p>' +
      '<p class="actions">' + link('writeup/' + c.number, s.ready || s.draft ? 'Edit the write-up' : 'Start the write-up', 'btn primary') + link('portfolio', 'Portfolio', 'btn') + '</p></section>';
  }
  function writeupField(idx, progress, m, f, pickOpen, over) {
    const wrote = over === undefined ? writeupMine(idx, progress, m, f.key) : over, def = writeupDefault(idx, progress, m, f.key);
    const val = wrote === null ? def : wrote, id = 'wu-' + esc(m.number) + '-' + esc(f.key), data = esc(m.number + '|' + f.key), src = f.key === 'evidence' ? 'from your hand-in' : 'from the course';
    const tag = wrote === null && def ? ' <span class="wu-src">' + src + '</span>' : def && wrote !== def ?
      ' <button type="button" class="btn wu-reset" data-action="wu-default" data-module="' + esc(m.number) + '" data-key="' + esc(f.key) + '">Use the text ' + src + '</button>' : '';
    const have = f.pick ? linesOf(val).map(function (l) { return skillName(l).toLowerCase(); }) : [], ideas = f.pick ? skillIdeas(idx, m).filter(function (t) { return have.indexOf(t.toLowerCase()) < 0; }) : [];
    const pick = ideas.length ? '<details' + (pickOpen ? ' open' : '') + '><summary>Pick from the lesson titles (' + ideas.length + ')</summary><p class="small">A lesson title is not a skill yet. Pick one only if your evidence shows it, then put it in your own words.</p><p class="actions">' +
      ideas.map(function (t) { return '<button type="button" class="btn" data-action="wu-skill" data-module="' + esc(m.number) + '" data-skill="' + esc(t) + '">' + esc(t) + '</button>'; }).join('') + '</p></details>' : '';
    return '<div class="wu-item"><label for="' + id + '">' + esc(f.label) + '</label>' + tag + (f.ask ? '<p class="small" id="' + id + '-ask">' + esc(f.ask) + '</p>' : '') +
      (f.line ? '<input type="text" id="' + id + '" data-writeup="' + data + '" value="' + esc(val) + '"' + (f.hint ? ' placeholder="' + esc(f.hint) + '"' : '') + '>'
        : '<textarea id="' + id + '" data-writeup="' + data + '" rows="' + (f.rows || 3) + '"' + (f.ask ? ' aria-describedby="' + id + '-ask"' : '') + (f.hint ? ' placeholder="' + esc(f.hint) + '"' : '') + '>' + esc(val) + '</textarea>') + pick + '</div>';
  }
  views.writeup = function (ctx, n) {
    const idx = ctx.idx, m = wuSubject(idx, n), w = writeupOf(ctx.progress, n), c = writeupProgressCount(idx, ctx.progress, m);
    const groups = writeupFields(idx, m), ui = ctx.ui || {}, gaps = writeupGaps(idx, ctx.progress, m);
    let h = crumbs([['Portfolio', 'portfolio'], [wuName(m) + ' write-up', '']]) +
      '<header class="page-head"><p class="kicker">' + esc(m.cap ? m.heading : m.label + ': ' + m.title) + ' · ' + (m.pack ? 'Portfolio package' : m.cap ? 'Capstone' : 'Lab') + ' write-up</p><h1>Write up ' + esc(m.cap ? m.title : m.mission.title) + ' for GitHub</h1>' +
      '<p class="meta-line"><span class="meter" aria-hidden="true"><span style="width:' + Math.round(100 * c.done / c.total) + '%"></span></span>' + c.done + ' of ' + c.total + ' parts filled · saves as you type' +
      (w.ready ? ' · ' + badge('ready ' + w.ready, 'ok') : '') + '</p>' +
      '<p class="small">A box marked <span class="wu-src">from the course</span>' + (m.cap ? '' : ' or <span class="wu-src">from your hand-in</span>') + ' is filled in for you: change anything. Every other box is yours to write, and the questions above them are never published. A part you leave empty is left out. Write for a stranger: someone who has never seen this course. ' +
      (m.cap ? link(docRoute(m.doc), 'Back to the ' + m.kind) + '</p><p class="small">It goes in <code>' + esc(m.folder + '\\' + m.file) + '</code> in your portfolio folder' +
        (m.lead ? ', next to the Mission write-up it builds on.' : '.') : link('mission/' + n, 'Back to the Mission')) + '</p></header><div class="wu-grid"><div class="wu-form">';
    groups.forEach(function (g, gi) {
      h += '<fieldset class="wu-group"><legend>' + (gi + 1) + '. ' + esc(g.group) + '</legend>' + (g.note ? g.note.split('\n\n').map(function (t) { return '<p class="small">' + esc(t) + '</p>'; }).join('') : '') +
        g.fields.map(function (f) { return writeupField(idx, ctx.progress, m, f, ui.skillsOpen === String(n), overOf(ctx, 'wu|' + n + '|' + f.key)); }).join('') +
        (g.group === 'Evidence' ? '<p class="actions"><button type="button" class="btn" data-action="wu-addfiles" data-module="' + esc(n) + '">Add files</button></p>' +
          '<p class="small">Add files copies scripts, rules, configs and images into <code>' + esc(writeupFolder(m)) + '\\files</code> or <code>' + esc(writeupFolder(m)) + '\\screenshots</code> in your portfolio folder and lists them above. Only your own work: not the course&#39;s lab kit, sample binaries or attack tooling.</p>' + addResultView(ui, n) : '') +
        '</fieldset>';
    });
    const preview = function () {
      return '</div><section class="wu-preview" aria-label="' + wuFile(m) + ' preview"><p class="wu-ph"><span>' + wuFile(m) + ' preview, close to how GitHub shows it</span></p><div class="wu-pb" id="wu-preview">' +
        mdPreview(writeupMarkdown(idx, ctx.progress, m)) + '</div></section></div>';
    };
    if (!w.ready && ui.askReady === String(n) && gaps.length) {
      return h + '<section class="card warn" id="ready-ask" tabindex="-1"><h2>' + (c.done ? 'Some parts are still empty' : 'Nothing is written yet') + '</h2><p>These parts hold nothing of yours and will be left out of the exported page:</p><ul>' + gaps.map(function (g) { return '<li>' + esc(g) + '</li>'; }).join('') + '</ul>' +
        '<p>An employer reads what is there. ' + (c.done ? 'You can mark it ready now and add the rest later.' : 'As it is, the page holds a title and no work of yours.') + '</p><p class="actions"><button type="button" class="btn primary" data-action="wu-ready" data-module="' + esc(n) + '" data-ready="0">Keep it a draft</button>' +
        '<button type="button" class="btn" data-action="wu-ready" data-module="' + esc(n) + '" data-ready="1" data-sure="' + esc(gaps.join('|')) + '">Mark ready without these parts</button></p></section>' + preview();
    }
    h += '<p class="actions">' + (w.ready ? '<button type="button" class="btn" data-action="wu-ready" data-module="' + esc(n) + '" data-ready="0">Mark as draft again</button>'
      : '<button type="button" class="btn primary" data-action="wu-ready" data-module="' + esc(n) + '" data-ready="1">Mark ready</button>') + link('portfolio/export', 'Check and export', 'btn') + link('portfolio', 'Portfolio', 'btn') + '</p>';
    return h + preview();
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
    if (r.view === 'case') return 'Case: ' + idx.byCase[r.arg].title;
    if (r.view === 'checkpoint') return checkpointLabel(idx.byCheckpoint[r.arg]);
    if (r.view === 'doc') return idx.A.docs[r.arg].title;
    if (r.view === 'notfound') return 'Page not found';
    if (r.view === 'secplus' || r.view === 'exam') { const S = r.view === 'exam' ? idx.C.exammaps[r.arg] : idx.C.secplus; return S && S.exam ? examName(S) + ' map' : 'Exam map'; }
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
    const ui = { over: {}, practice: {}, fc: { deck: 'all', i: null, flipped: false, order: null, auto: true }, road: {}, here: null }; // road: roadmap parts and modules opened or closed; here: the module last opened
    // hold: why nothing is written to the record now (store). 'newer': a newer copy of the course wrote it (MF-38). 'unread': this
    // copy cannot read it and could not keep a copy of it either, and the learner has not downloaded it yet (MF-51).
    let hold = '', unsafe = null, newerBy = null;
    let progress = emptyProgress(), seenRaw = null; // seenRaw: the stored text that progress was last read from or written to
    let saving = null;                              // while a folder save runs: { start: the record it began with, cleared }
    function rawStored() { try { return win.localStorage.getItem(PROGRESS_KEY); } catch (e) { return seenRaw; } }
    let partsRaw = null;                            // the text stored under PARTS_KEY
    let asideRaw = null;                            // the text stored under ASIDE_KEY
    let lateRaw = null;                             // the text stored under LATE_KEY
    function stored(k) { try { return win.localStorage.getItem(k); } catch (e) { return null; } }
    function readLate(raw) { lateRaw = raw === null ? null : stored(LATE_KEY); return lateRaw; }
    // Without a record the key counts for nothing, but it is not deleted here: another window may have written it just now, as the
    // first part of its first save. Clear deletes it, and so does the next save here.
    function readAside(raw) { try { asideRaw = raw === null ? null : win.localStorage.getItem(ASIDE_KEY); } catch (e) { asideRaw = null; } return asideRaw; }
    function readParts(raw) { // the newer parts beside the record; when the record is gone, so are they
      try { if (raw === null) win.localStorage.removeItem(PARTS_KEY); partsRaw = win.localStorage.getItem(PARTS_KEY); } catch (e) { partsRaw = null; }
      return partsRaw;
    }
    const content = doc.getElementById('content'), status = doc.getElementById('status');
    // Messages that stay until the learner closes them or what they say is over, above the page (MF-51, MF-53, MF-38).
    // notes: { key: { text, buttons: [[label, action, data-target]], close } }
    const notes = {};
    let noteBar = null, noteHtml = '';
    function notice(key, x) {
      if (x) notes[key] = x; else delete notes[key];
      const html = Object.keys(notes).map(function (k) {
        const n = notes[k];
        return '<div class="notice" data-notice="' + esc(k) + '"><p>' + esc(n.text) + '</p><p class="actions">' + n.buttons.map(function (b, i) { return '<button type="button" class="btn' + (i ? '' : ' primary') + '" data-action="' + b[1] + '"' + (b[2] ? ' data-target="' + esc(b[2]) + '"' : '') + '>' + esc(b[0]) + '</button>'; }).join('') +
          (n.close ? '<button type="button" class="btn" data-action="notice-close" data-target="' + esc(k) + '">Close this message</button>' : '') + '</p></div>';
      }).join('');
      if (html === noteHtml || !content.parentNode || !content.parentNode.insertBefore) return;
      if (!noteBar) {
        noteBar = doc.createElement('div'); noteBar.id = 'notices'; noteBar.setAttribute('role', 'alert');
        content.parentNode.insertBefore(noteBar, content);
      }
      const had = noteBar.contains(doc.activeElement);
      noteBar.innerHTML = noteHtml = html;
      if (had) { const b = noteBar.querySelector('button'); if (b) b.focus({ preventScroll: true }); else focusPage(); }
    }
    ui.online = /^https?:$/.test((win.location && win.location.protocol) || ''); Object.defineProperty(ui, 'noFolder', { get: function () { return !win.showDirectoryPicker; } });
    Object.defineProperty(ui, 'backup', { get: function () { return cleanBackup(stored(BACKUP_KEY)); } });
    function noteBackup(kind) { // kind '': the first time there is work, so that two weeks can be counted
      const b = cleanBackup(stored(BACKUP_KEY)), now = new Date().toISOString();
      if (kind) b[kind] = { on: now, read: readCount(progress), mark: workMark(progress) }; else if (b.since || b.export || b.folder) return; else b.since = now;
      try { win.localStorage.setItem(BACKUP_KEY, JSON.stringify(b)); } catch (e) { /* then there is no date */ }
    }
    Object.defineProperty(ui, 'unread', { get: function () { try { return unreadList(win.localStorage); } catch (e) { return []; } } });
    // A record this copy cannot read is kept under a name of its own before anything is written. An earlier one is never replaced.
    function keepUnread(raw, why, other) { // other: another window stored it, and this page keeps what it shows
      const data = {}, now = new Date().toISOString();
      [PARTS_KEY, ASIDE_KEY, LATE_KEY].forEach(function (k) { const v = stored(k); if (v !== null) data[k] = v; });
      data[PROGRESS_KEY] = raw;
      const same = ui.unread.filter(function (x) { return canon(x.data) === canon(data); })[0];
      const text = JSON.stringify({ format: 'northstar-unreadable-progress', kept: now, why: why, data: data });
      let key = same ? same.key : '';
      if (!key) {
        key = UNREAD_KEY + now;
        while (stored(key) !== null) key += 'x';
        try { win.localStorage.setItem(key, text); if (win.localStorage.getItem(key) !== text) key = ''; } catch (e) { key = ''; }
      }
      unsafe = key ? null : text;
      if (!key) hold = 'unread';
      if (why === 'newer') { hold = hold || 'newer'; newerBy = null; }
      const what = (other ? 'Another window stored a progress record that this copy of the course cannot read. ' : 'This browser holds a progress record that this copy of the course cannot read. ') + UNREAD_WHY[why] + ' ';
      if (key) openUnread(key);
      if (!key) notice('unread', { text: what + 'There was no room to keep a second copy of it, so nothing you do here is saved until you download it.', buttons: [['Download the old record', 'unread-download']] });
      else if (why === 'newer') notice('unread', { text: what + 'It is unchanged and was copied as well. Open the newer copy of the course to go on with it. Nothing you do here is saved.', buttons: [['Download the record', 'unread-download', key], ['Start a new record here anyway', 'change-anyway']], about: key });
      else notice('unread', { about: key, text: what + (other ? 'It was kept. What this page shows stays, and your next change here stores it again.' : 'It was kept, and the course starts empty.') + ' You can download it now, or later on Progress & backup.', buttons: [['Download the old record', 'unread-download', key]], close: true });
    }
    // The message about a kept record comes back on every visit until the learner closes it or removes the record (MF-51).
    function closedUnread() { try { const v = JSON.parse(stored(UNREAD_CLOSED)); return Array.isArray(v) ? v : []; } catch (e) { return []; } }
    function putClosed(list) { try { if (list.length) win.localStorage.setItem(UNREAD_CLOSED, JSON.stringify(list)); else win.localStorage.removeItem(UNREAD_CLOSED); } catch (e) { /* then it is shown again */ } }
    function closeUnread(keys) { const there = ui.unread.map(function (x) { return x.key; }), was = closedUnread(); putClosed(there.filter(function (k) { return was.indexOf(k) >= 0 || keys.indexOf(k) >= 0; })); }
    function openUnread(key) { const was = closedUnread(); if (was.indexOf(key) >= 0) putClosed(was.filter(function (k) { return k !== key; })); }
    function showUnread() {
      if (own(notes, 'unread')) return;
      const shut = closedUnread(), x = ui.unread.filter(function (y) { return shut.indexOf(y.key) < 0; }).pop();
      if (x) notice('unread', { about: x.key, text: 'This browser held a progress record that this copy of the course cannot read. ' + (UNREAD_WHY[x.why] || UNREAD_WHY.other) + ' It was kept' + (x.kept ? ' on ' + dayOf(x.kept) : '') + '. You can download it now, or later on Progress & backup.', buttons: [['Download the old record', 'unread-download', x.key]], close: true });
    }
    // A record from a newer copy of the course is shown, but not written: this copy may not know everything in it (MF-38).
    function checkNewer(raw) {
      let v = null, l = null;
      try { v = JSON.parse(raw); l = JSON.parse(lateRaw); } catch (e) { /* no such record */ }
      const by = l && l.by, at = Math.max((l && l.places) || 0, (v && v.places) || 0), name = raw === null ? '' : newerThan(idx, by, at);
      if (!name) { if (hold === 'newer') { hold = ''; notice('newer', null); } newerBy = null; return; }
      if (newerBy && newerBy.go) return; // the learner chose to change it here
      hold = 'newer'; newerBy = { by: by, places: at };
      notice('newer', { text: 'Your progress was last saved by ' + name + ', which is newer than this copy of the course. You can read everything here, but nothing you change is saved, so nothing gets lost. Go on in the newer copy.', buttons: [['Export progress file', 'export'], ['Change it here anyway', 'change-anyway']] });
    }
    seenRaw = rawStored();
    try { win.localStorage.getItem(PROGRESS_KEY); } catch (e) { notice('storage', { text: 'This browser does not let the course read or write its storage, so nothing you do here is kept. Allow site data for this page, or open the course in another browser.', buttons: [['Export progress file', 'export']], close: true }); }
    { const why = seenRaw === null ? '' : notReadable(seenRaw);
      if (why) keepUnread(seenRaw, why);
      else {
        try { progress = fillScores(idx, readRecord(seenRaw, readParts(seenRaw), idx, readAside(seenRaw), readLate(seenRaw))); } catch (e) { progress = emptyProgress(); keepUnread(seenRaw, 'damaged'); }
        checkNewer(seenRaw);
      } }
    showUnread();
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
      if (open && save) boxesSoon();
      if (save) { const h = win.location.hash || '#home'; (foldOpen[h] = foldOpen[h] || {})[btn.getAttribute('data-fold')] = open; }
    }
    // the module test and the checkpoint on a module page are steps of their own, not part of the card above them
    function ownCard(c) { return c.id === 'module-test' || c.id === 'checkpoint'; }
    function foldDefault(card, i) { return i === 0 || card.hasAttribute('data-open'); }
    function foldCards(view) {
      if (!FOLD_VIEWS[view] || !content.querySelectorAll) return;
      const hash = win.location.hash || '#home';
      if (view === 'tracks' && /^#tracks\/?$/.test(hash)) return; // the three tracks stand side by side to be compared (MF-1542)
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
    // The folded outputs of a Try it card (MF-147): what is open stays open when the page is drawn again, as after an answer
    // is checked, and when the learner comes back to it in this visit.
    const outOpen = {};
    function outputs() { return content.querySelectorAll ? Array.prototype.slice.call(content.querySelectorAll('details.output')) : []; }
    function outputsButton(list) {
      const b = content.querySelector && content.querySelector('[data-action="outputs-all"]');
      if (b) b.textContent = list.every(function (d) { return d.open; }) ? 'Close all outputs' : 'Open all outputs';
    }
    function readyOutputs() {
      const list = outputs(), h = win.location.hash || '#home', was = outOpen[h] || {}; // h now: the browser tells of a change later, maybe on the next page
      list.forEach(function (d, i) {
        d.open = !!was[i];
        d.addEventListener('toggle', function () { (outOpen[h] = outOpen[h] || {})[i] = d.open; if (d.isConnected) outputsButton(list); });
      });
      outputsButton(list);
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
    let sayBrief = false;
    // kind 'error': it says so in words, has its own color and stays until it is closed (MF-53). brief: it goes away by itself
    // and on the next page, because the same is said beside the field.
    function say(msg, kind, brief) {
      const bad = kind === 'error' && !!msg;
      if (bad && status.textContent === 'Error: ' + msg) return; // not read out again at every key
      // ui.full (store): the second copy of the answers did not fit. The warning stays beside every message until it does.
      status.textContent = ui.full ? (msg ? msg + ' ' : '') + 'This browser\'s storage is almost full. Your work is stored, but ' + (ui.noFolder ? 'use Export progress file' : 'save it to the course folder') + ' now, and do not open an older copy of the course in this browser.' : (bad ? 'Error: ' : '') + msg;
      if (status.classList) status.classList.toggle('bad', bad);
      if (bad && status.appendChild) { const x = doc.createElement('button'); x.type = 'button'; x.className = 'say-close'; x.setAttribute('aria-label', 'Close this message'); x.setAttribute('data-action', 'say-close'); status.appendChild(x); }
      if (sayTimer) clearTimeout(sayTimer);
      sayBrief = bad && !!brief;
      sayTimer = msg && !ui.full && (!bad || brief) ? setTimeout(function () { status.textContent = ''; sayTimer = null; sayBrief = false; sayRoom(); }, bad ? 15000 : 7000) : null;
      if (sayTimer && sayTimer.unref) sayTimer.unref(); // node (test_app) only: never holds the test run open
      sayRoom();
    }
    // A message that stays must not lie over what has the focus: the browser then scrolls it clear of the message.
    function sayRoom() {
      const root = doc.documentElement, on = !!status.textContent && (ui.full || (!!status.classList && status.classList.contains('bad'))), h = on ? ((status.offsetHeight || 0) + 24) + 'px' : '';
      if (!root || !root.style || !doc.body || !doc.body.style) return;
      root.style.scrollPaddingBottom = h; doc.body.style.paddingBottom = h;
    }
    function reducedMotion() { return !!(win.matchMedia && win.matchMedia('(prefers-reduced-motion: reduce)').matches); }
    // Focus kept across a redraw of the same page (Mark as read, Flip, Next, Add row...): the page is rebuilt, so the
    // control that had focus is found again by what it does. Without this a keyboard user was sent back to the top.
    function focusKey(el) {
      if (!el || el === content || !content.contains || !content.contains(el)) return null;
      if (el.id) return { id: el.id };
      const attrs = ['data-action', 'data-quiz', 'data-slug', 'data-module', 'data-target', 'data-q', 'data-i', 'data-tbl', 'data-key'];
      const sel = el.tagName.toLowerCase() + attrs.filter(function (a) { return el.hasAttribute(a); }).map(function (a) { return '[' + a + '="' + String(el.getAttribute(a)).replace(/["\\]/g, '\\$&') + '"]'; }).join('');
      const all = Array.prototype.slice.call(content.querySelectorAll(sel));
      const card = el.closest('section.card, details.module, details.part'), h = card && card.querySelector('h2, h3');
      return { sel: sel, n: all.indexOf(el), fallback: el.getAttribute('data-action'), card: card && card.id, head: h ? h.textContent : '' };
    }
    function refocus(key) {
      if (!key) return;
      let el = key.id ? doc.getElementById(key.id) : (content.querySelectorAll(key.sel)[key.n] || null);
      if ((!el || el.disabled) && key.fallback) el = content.querySelector('[data-action="' + key.fallback + '"]:not([disabled])') || content.querySelector('button[data-action^="fc-"]:not([disabled])');
      // Inside a closed "Read the texts of" part nothing can take the focus: open it again.
      for (let d = el && el.closest && el.closest('details:not([open])'); d; d = d.parentNode && d.parentNode.closest && d.parentNode.closest('details:not([open])')) if (!(el.tagName === 'SUMMARY' && el.parentNode === d)) d.open = true;
      if (el && content.getClientRects && content.getClientRects().length && !el.getClientRects().length) el = null; // not shown, so it cannot take the focus
      // Never back to the top of the page: the heading of its card, or the page's title, when the control is gone (MF-1515).
      if (!el || el.disabled) {
        const card = key.card && doc.getElementById(key.card), h = (card && card.querySelector('h2, h3')) || (key.head && Array.prototype.filter.call(content.querySelectorAll('h2, h3'), function (x) { return x.textContent === key.head; })[0]);
        if (!h) { focusPage(); return; }
        el = h.querySelector('.fold-btn');
        if (!el) { h.setAttribute('tabindex', '-1'); el = h; }
      }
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
      const why = raw === null ? '' : notReadable(raw);
      if (why) { keepUnread(raw, why, true); seenRaw = raw; return false; } // what is on this page stays
      try { next = readRecord(raw, readParts(raw), idx, readAside(raw), readLate(raw)); } catch (e) { keepUnread(raw, 'damaged', true); seenRaw = raw; return false; }
      checkNewer(raw);
      // An older copy of the app clears by storing an empty record without the common state.
      const none = canon(emptyProgress());
      if (saving && (raw === null || (!next.base && canon(next) === none && canon(withoutBase(saving.start)) !== none))) saving.cleared = true;
      held = false; seenRaw = raw; adopt(next);
      return true;
    }
    let backupSeen = false, held = false; // held: something was changed here while hold keeps it from being stored
    function sayHold() { say(hold === 'newer' ? 'Not saved: a newer copy of the course wrote this progress. See the message at the top of the page.' : 'Not saved: download the old record first. See the message at the top of the page.', 'error'); }
    function store() {
      if (hold) { held = true; sayHold(); return false; }
      const ok = storeNow();
      if (ok) held = false;
      if (ok && !backupSeen) { backupSeen = true; noteBackup(''); }
      notice('refused', ok ? null : { text: 'This browser refuses to save your progress. What you changed since the last save is only on this page, and it is gone when you close it. Export a progress file now.', buttons: [['Export progress file', 'export']] });
      return ok;
    }
    function storeNow() {
      const places = placesNow(idx.C), wasLate = lateRaw;
      const late = newerBy ? lateText(progress, idx.C, newerBy) : lateText(progress, idx.C);
      let lateApart = true;
      const putLate = function () { try { if (late !== lateRaw) win.localStorage.setItem(LATE_KEY, late); lateRaw = late; } catch (e) { lateApart = false; } };
      // After places moved (movePlaces) this key comes last: until then it says how far the other two were moved.
      const moving = places > 0 && !(wasLate && wasLate.indexOf('"places":' + places) >= 0);
      if (!moving) putLate();
      const aside = asideText(progress) || null;
      let apart = true; // this key first: the other windows read both when the record changes
      try { if (aside === null) win.localStorage.removeItem(ASIDE_KEY); else if (aside !== asideRaw) win.localStorage.setItem(ASIDE_KEY, aside); asideRaw = aside; } catch (e) { apart = false; asideRaw = null; }
      const at = newerBy ? Math.max(places, newerBy.places) : places;
      let raw = recordText(progress, !apart, !lateApart, at);
      const put = function () { win.localStorage.setItem(PROGRESS_KEY, raw); seenRaw = raw; };
      try {
        // The second copy of the answers never takes the room the record itself needs.
        try { put(); } catch (e) {
          win.localStorage.removeItem(PARTS_KEY);
          try { put(); } catch (e2) { if (partsRaw !== null) win.localStorage.setItem(PARTS_KEY, partsRaw); throw e2; }
          partsRaw = null;
        }
        if (moving) { putLate(); if (!lateApart) { raw = recordText(progress, !apart, true, at); put(); } }
        if (!lateApart) { win.localStorage.removeItem(LATE_KEY); lateRaw = null; } // it stands in the record itself now
        const parts = partsText(progress, at) || null;
        try { if (parts === null) win.localStorage.removeItem(PARTS_KEY); else if (parts !== partsRaw) win.localStorage.setItem(PARTS_KEY, parts); partsRaw = parts; } catch (e) { partsRaw = null; if (!ui.full) { ui.full = true; say(''); } return true; }
        ui.full = false;
        return true;
      } catch (e) { say('This browser refused to save your progress. Use Export progress file instead.', 'error'); return false; }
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
    // Typed past a limit: kept on the page and named there until it fits (ui.over, see overOf).
    function tooLong(id, v, why) {
      const first = !own(ui.over, id);
      ui.over[id] = v; showOver();
      if (first) say('Not saved: ' + why, 'error', true);
    }
    const OVER_WHY = {
      tbl: 'the tables of this page hold more than ' + MAX_TABLE_TEXT + ' characters or ' + MAX_TABLE_ROWS + ' rows. Shorten an entry, or use your notes.',
      hi: 'the boxes of this hand-in hold more than ' + MAX_HANDIN_TEXT + ' characters. Shorten a box. Long outputs can stay in your lab folder.',
      wu: 'this write-up holds more than ' + MAX_WRITEUP_TEXT + ' characters. Shorten a part. Long outputs can go in files.'
    };
    function overField(id) { // the table, box or field on this page
      const at = id.slice(id.indexOf('|') + 1), name = { tbl: 'data-tbl', hi: 'data-handin', wu: 'data-writeup' }[id.split('|')[0]];
      return Array.prototype.filter.call(content.querySelectorAll('[' + name + ']'), function (x) { return x.getAttribute(name) === at; })[0] || null;
    }
    function overOfMission(n) { return Object.keys(ui.over).filter(function (id) { return id.indexOf('hi|' + n + '|') === 0 || id.indexOf('tbl|mission:' + n + '|') === 0; })[0] || ''; }
    function overNames(ids) { // where they stand, in words
      const list = ids.map(function (id) {
        const p = id.split('|'), s = p[1].split(':');
        return placeOf(idx, p[0] === 'tbl' ? [s[0] === 'lesson' ? 'lesson' : 'module', s[1], 'tables', p[2]].join('|') : p[0] === 'hi' ? ['module', p[1], 'handin', p[2]].join('|') : (p[1].charAt(0) === 'c' ? 'capstone|' + p[1].slice(1) : 'module|' + p[1]) + '|writeup|' + p[2]).text;
      });
      return list.slice(0, 3).join('; ') + (list.length > 3 ? '; and ' + (list.length - 3) + ' more' : '');
    }
    function overLine() { // for a file that was just made
      const ids = Object.keys(ui.over);
      return !ids.length ? '' : ' Not in the file, because ' + (ids.length > 1 ? 'these texts are' : 'this text is') + ' too long to save: ' + overNames(ids) + '. Shorten ' + (ids.length > 1 ? 'them' : 'it') + ', then make the file again.';
    }
    function showOver() { // the message beside each of them
      if (!content.querySelectorAll) return;
      Array.prototype.forEach.call(content.querySelectorAll('.over-note'), function (x) { if (!own(ui.over, x.getAttribute('data-over'))) x.remove(); });
      Object.keys(ui.over).forEach(function (id) {
        const el = overField(id);
        if (!el || (el.nextElementSibling && el.nextElementSibling.classList.contains('over-note'))) return;
        const p = doc.createElement('p'); p.className = 'over-note'; p.setAttribute('role', 'alert'); p.setAttribute('data-over', id);
        p.textContent = 'Not saved: too long. In full: ' + OVER_WHY[id.split('|')[0]];
        el.parentNode.insertBefore(p, el.nextSibling);
      });
    }
    // A text got shorter, so one that did not fit before may fit now.
    function retryOver() {
      Object.keys(ui.over).forEach(function (id) {
        const p = id.split('|'), v = ui.over[id];
        const next = p[0] === 'tbl' ? setTable(progress, p[1], p[2], v.h, v.r) : p[0] === 'hi' ? setHandin(progress, p[1], p[2], v) : typeWriteupField(idx, progress, wuSubject(idx, p[1]), p[2], v);
        if (next) { progress = next; delete ui.over[id]; }
      });
      showOver();
    }
    function fitted(id) {
      if (own(ui.over, id) && (!/^Error: /.test(status.textContent) || sayBrief)) say('Saved: it fits now.');
      delete ui.over[id]; if (Object.keys(ui.over).length) retryOver(); else showOver();
    }
    function saveTbl(t) {
      const next = setTable(progress, t.scope, t.k, t.h, t.rows);
      if (!next) { tooLong('tbl|' + t.id, { h: t.h, r: t.rows }, OVER_WHY.tbl); return false; }
      progress = next; fitted('tbl|' + t.id);
      return store();
    }
    // On paper a box for typing shows only as many lines as it has on the screen. A copy of its text prints instead.
    function dropCopies() { doc.querySelectorAll('.print-copy').forEach(function (x) { x.remove(); }); doc.querySelectorAll('textarea.copied').forEach(function (x) { x.classList.remove('copied'); }); }
    win.addEventListener('beforeprint', function () {
      dropCopies();
      content.querySelectorAll('textarea').forEach(function (x) {
        if (!x.value.trim()) return;
        const p = doc.createElement('div'); p.className = 'print-copy'; p.textContent = x.value;
        x.classList.add('copied'); x.parentNode.insertBefore(p, x);
      });
    });
    win.addEventListener('afterprint', dropCopies);
    win.addEventListener('beforeunload', function (e) { // the browser asks before it closes the page
      if (!Object.keys(ui.over).length && !own(notes, 'refused') && !(hold && held)) return;
      e.preventDefault(); e.returnValue = '';
    });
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
        progress = setTable(progress, t.scope, t.k, null, null); delete ui.tbl[t.id]; fitted('tbl|' + t.id);
        if (store()) say('Table cleared.');
        render(true); return;
      }
      if (a === 'tbl-add') t.rows.push(t.h.map(function () { return ''; }));
      if (a === 'tbl-del') {
        if (t.rows.length <= Math.max(1, Number(act.closest('.tbl').getAttribute('data-rows')) || 0)) { say('These rows belong to the course. Only rows you added can be removed.'); return; }
        if (t.rows[t.rows.length - 1].some(function (c) { return c.trim(); }) && win.confirm && !win.confirm('The last row has text in it. Remove the row and its text? It cannot be brought back.')) return;
        t.rows.pop();
      }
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
      const had = doc.activeElement, ta = doc.createElement('textarea'); ta.value = text; ta.setAttribute('readonly', '');
      ta.style.position = 'fixed'; ta.style.left = '-9999px'; (folderBox && folderBox.open ? folderBox : doc.body).appendChild(ta); // the page behind an open window cannot be selected
      ta.select();
      let ok = false;
      try { ok = !!(doc.execCommand && doc.execCommand('copy')); } catch (e) { ok = false; }
      ta.remove();
      if (had && had !== doc.body && had.isConnected && had.focus) had.focus({ preventScroll: true }); // back to the button that was pressed
      return ok;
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
    // A code box that is wider than its place takes the focus, so that the arrow keys scroll it in every browser (SC-BR-11).
    function scrollBoxes() {
      if (!content.querySelectorAll) return;
      content.querySelectorAll('pre').forEach(function (pre) {
        if (!pre.clientWidth) return; // in a closed section: looked at when it opens
        const wide = pre.scrollWidth > pre.clientWidth + 1;
        if (wide === pre.hasAttribute('tabindex')) return;
        if (wide) { pre.setAttribute('tabindex', '0'); pre.setAttribute('role', 'region'); pre.setAttribute('aria-label', 'Code or output, wider than the page: the arrow keys scroll it'); }
        else ['tabindex', 'role', 'aria-label'].forEach(function (x) { pre.removeAttribute(x); });
      });
    }
    let boxTimer = 0;
    function boxesSoon() { if (!content.querySelectorAll) return; if (boxTimer) clearTimeout(boxTimer); boxTimer = setTimeout(scrollBoxes, 60); }
    win.addEventListener('resize', boxesSoon);
    doc.addEventListener('toggle', boxesSoon, true); // a details element opened
    function render(keepScroll) {
      const hash = win.location.hash || '#home';
      const traversal = hash !== lastHash ? histUpdate() : false;
      const to = parseRoute(idx, hash);
      if (to.view === 'module' || to.view === 'mission') ui.here = to.arg; else if (to.view === 'lesson') ui.here = idx.bySlug[to.arg].module.number;
      if (to.view === 'flashcards' && ui.fc.auto) { const dk = defaultDeck(idx, progress, ui.here); if (dk !== ui.fc.deck) ui.fc = { deck: dk, i: null, flipped: false, order: null, auto: true }; }
      const out = renderRoute(ctx(), hash);
      if (sayBrief && lastHash !== null && hash !== lastHash) say('');
      const keep = keepScroll ? focusKey(doc.activeElement) : null;
      hidePop();
      content.innerHTML = out.html;
      foldCards(out.route.view);
      readyOutputs();
      if (content.setAttribute) content.setAttribute('data-view', out.route.view); // app.css: reading width for lessons, Missions, documents
      // app.css hides the empty progress bars until the learner has read at least one lesson
      if (content.setAttribute) content.setAttribute('data-started', Object.keys(progress.lessons || {}).some(function (k) { return isRead(progress, k); }) ? 'yes' : 'no');
      readyMarks();
      readyCopy();
      showOver();
      boxesSoon();
      doc.title = titleFor(idx, out.route) + ' · Northstar Mission Academy';
      const nav = navKey(out.route);
      doc.querySelectorAll('[data-nav]').forEach(function (a) { a.setAttribute('aria-current', a.getAttribute('data-nav') === nav ? 'page' : 'false'); });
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
      if (!keepScroll && hash !== lastHash) {
        if (traversal || !out.route.at || !showAt(out.route.at)) { win.scrollTo(0, traversal ? (scrollAt[histPos] || 0) : 0); if (lastHash !== null) focusPage(); }
      }
      else if (keep) refocus(keep);
      lastHash = hash;
    }
    // A route that names a part of its page (parseRoute, at): that card opens, and the page and the focus go there.
    function showAt(at) {
      if (!content.querySelectorAll) return false;
      const words = function (x) { return String(x.textContent).replace(/[\u2018\u2019]/g, "'").replace(/\s+/g, ' ').trim(); };
      const slug = at.heading && at.heading.charAt(0) === '#' ? at.heading.slice(1) : null;
      const head = at.id ? null : Array.prototype.filter.call(content.querySelectorAll(slug ? 'h1, h2, h3, h4' : 'h2'), function (x) {
        const t = words(x.querySelector('.fold-title') || x); return slug ? headingSlug(t) === slug : t === at.heading; })[0];
      const box = at.id ? doc.getElementById(at.id) : head && head.closest('.card');
      if (box && box.classList.contains('folded')) setFold(box, true, true);
      const more = head && head.closest('details'); if (more) more.open = true;
      const card = box && (!head || head.tagName === 'H2') ? box : head; // a smaller heading is shown itself, not the top of its card
      if (!card) return false;
      card.scrollIntoView({ block: 'start' }); card.setAttribute('tabindex', '-1'); card.focus({ preventScroll: true });
      return true;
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
      const form = quizForm(id), of = /\|p$/.test(id) ? id.slice(0, -2) : '', play = of ? ui.practice[of] : null, b = of ? play && practiceBlock(blockOf(idx, of), play.list) : blockOf(idx, id);
      if (!form || !b || (of ? play.done : blockState(idx, progress, b).done)) return;
      const resps = formAnswers(form), shown = b.kind === 'review' ? reviewShown(idx, progress, b) : null, empty = unanswered(b, resps).filter(function (i) { return !shown || shown.indexOf(i) >= 0; }), many = plural(empty.length, 'question') + (empty.length === 1 ? ' is' : ' are') + ' not answered';
      if (empty.length && byEnter) {
        const el = Array.prototype.filter.call(form.querySelectorAll('[data-i]'), function (x) { return empty.indexOf(Number(x.getAttribute('data-i'))) >= 0; })[0];
        if (el) el.focus();
        say(many + ' yet, so nothing was submitted.'); return;
      }
      if (empty.length && b.kind === 'case') {
        const box = form.querySelector('[data-i="' + empty[0] + '"]');
        if (box) box.focus();
        say(many + '. The key opens when every box has an answer.'); return;
      }
      if (empty.length && win.confirm && !win.confirm(many + '. Submitting shows every answer in this block. Submit anyway?')) return;
      const r = of ? null : submitBlock(idx, progress, ui, id, resps);
      if (of) { play.resp = resps; play.done = true; say('Checked. Practice saves no score.'); } else progress = r.progress;
      if (!of && store()) {
        if (b.kind === 'case') say('Handed in and saved. The key now stands beside your answer.');
        else if (r.saved !== null) say((id.charAt(0) === 'm' ? (/\|x$/.test(id) ? 'Optional questions' : 'Module test') : id.charAt(0) === 'c' ? 'Checkpoint' : 'Lesson checks') + ' score saved: ' + r.saved + '%.');
        else if (r.remaining) say('Checked and saved. ' + (r.remaining === 1 ? 'Submit the last check block' : 'Submit the other ' + plural(r.remaining, 'check block')) + ' with auto-graded questions, today or later, to save a lesson score.');
        else say('Checked and saved.');
      }
      render(true);
      const again = quizForm(id), score = again && again.querySelector && again.querySelector('.qscore');
      if (score && score.focus) { score.setAttribute('tabindex', '-1'); score.focus({ preventScroll: true }); } // read out the result; Tab goes on to Try again
      if (score && score.scrollIntoView) score.scrollIntoView({ block: 'center' }); // the form can be longer than the window (SC-BR-2)
    }
    function showState(n) { // the Mission's state is on the page while its boxes are filled in
      const m = idx.byModule[n], st = m && missionStatus(progress, n), h = content.querySelector('.attempts > h2');
      if (!st) return;
      Array.prototype.forEach.call(content.querySelectorAll('.handin-state'), function (p) { p.innerHTML = stateLine(st); });
      if (h) (h.querySelector('.fold-title') || h).textContent = m.mission.title + ': ' + st.state;
    }
    function firstPlace(form) { // where a try starts: the first question, or the excerpt above it
      if (!form) return null;
      const top = form.firstElementChild;
      return top && top.className === 'excerpt' ? top.querySelector('.excerpt-head') : form.querySelector('[data-q]');
    }
    function draftQuiz(t) { // an answer is stored as it is typed or chosen
      const q = t.getAttribute && t.getAttribute('data-q');
      if (!q) return false;
      if (/\|p$/.test(q)) { const x = ui.practice[q.slice(0, -2)]; if (x && !x.done) x.resp[t.getAttribute('data-i')] = t.value; return true; }
      const next = setDraft(idx, progress, q, t.getAttribute('data-i'), t.value);
      if (next !== progress) { progress = next; store(); }
      return true;
    }
    function go(route) {
      if (win.location.hash !== '#' + route) { win.location.hash = route; return; }
      render();
      const r = parseRoute(idx, route); if (r.at) showAt(r.at); else focusPage(); // the same link again: back to its section, or to the top of the page
    }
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
    // A question with more than two answers. Resolves with the value of the pressed button, '' for Cancel and Escape.
    function askBox(title, html, buttons) {
      return new Promise(function (res) {
        const d = doc.createElement('dialog'), back = doc.activeElement;
        d.className = 'ask-box'; d.setAttribute('aria-labelledby', 'ask-title');
        d.innerHTML = '<h2 id="ask-title">' + esc(title) + '</h2>' + html + '<p class="actions">' + buttons.map(function (b, i) { return '<button type="button" class="btn' + (i ? '' : ' primary') + '" data-ask="' + esc(b[1]) + '">' + esc(b[0]) + '</button>'; }).join('') + '</p>';
        const end = function (v) { if (d.close && d.open) d.close(); d.remove(); if (back && back.isConnected && back.focus) back.focus({ preventScroll: true }); res(v); };
        d.addEventListener('click', function (e) { const b = e.target.closest('[data-ask]'); if (b) { e.stopPropagation(); end(b.getAttribute('data-ask')); } });
        d.addEventListener('cancel', function (e) { e.preventDefault(); end(''); });
        doc.body.appendChild(d);
        if (d.showModal) d.showModal(); else d.setAttribute('open', '');
        d.querySelector('[data-ask]').focus({ preventScroll: true });
      });
    }
    // The first save after Clear: the folder still has the old progress (MF-1504).
    async function askAfterClear(work) {
      const there = stored(CLEARED_KEY) === null ? null : await folderLook(work, idx);
      if (!there) return { work: work, replace: false };
      const way = await askBox('The course folder still has your old progress', '<p>You cleared the progress in this browser. <code>My_Work\\progress.json</code> still holds ' + plural(there.lessons, 'lesson') + ' marked read, and your texts from before.</p><p><b>Bring it back</b> joins it with what is here. <b>Start over</b> keeps the old file under another name in My_Work and saves only what is here.</p>',
        [['Bring it back', 'back'], ['Start over', 'replace'], ['Cancel', '']]);
      if (!way) { const e = Error('canceled'); e.name = 'AbortError'; throw e; }
      return { work: work, replace: way === 'replace' };
    }
    function closeFolderBox() { if (folderBox && folderBox.open) { if (folderBox.close) folderBox.close(); else folderBox.removeAttribute('open'); } }

    // The learner's own words to look for (MF-125). They lie under a key of their own that no export, save or "Download old
    // progress" reads (those take northstar- keys or the progress record), and are read again each time they are used.
    let wordsHere = null;
    function setOwnWords(text) {
      wordsHere = String(text || '').slice(0, MAX_OWN_WORDS);
      try { if (wordsHere.trim()) win.localStorage.setItem(OWN_WORDS_KEY, wordsHere); else win.localStorage.removeItem(OWN_WORDS_KEY); wordsHere = null; return true; } catch (e) { return false; }
    }
    Object.defineProperty(ui, 'ownWords', { get: function () { if (wordsHere !== null) return wordsHere; try { return win.localStorage.getItem(OWN_WORDS_KEY) || ''; } catch (e) { return ''; } } });
    // The list follows the words as they are typed; the box itself, and the place in it, stay as they are.
    let wordsTimer = 0;
    function redrawExport() {
      wordsTimer = 0;
      if (!doc.getElementById('own-words-box')) return;
      const now = doc.createElement('div');
      now.innerHTML = renderRoute(ctx(), '#portfolio/export').html;
      ['export-findings', 'export-go', 'own-words-count'].forEach(function (id) { const was = doc.getElementById(id), is = now.querySelector('#' + id); if (was && is) was.parentNode.replaceChild(is, was); });
    }
    // Checks the files and copies those with nothing that must go; each file's row says what happened. Returns the message.
    async function addFiles(res, files, dir) {
      const m = wuSubject(idx, res.n), sub = await dir.getDirectoryHandle(writeupFolder(m), { create: true }), added = [], kept = [];
      let unsaved = '';
      for (const x of files) {
        const into = IMAGE_EXT.test(x.name) ? 'screenshots' : 'files';
        x.path = writeupFolder(m) + '/' + into + '/' + x.name; x.copied = false; x.no = x.why = '';
        let f = null;
        try { f = await x.handle.getFile(); } catch (e) { x.no = 'it could not be opened: close it in other programs'; kept.push(x.name + ' (could not be opened)'); continue; }
        if (f.size > 25000000) { x.no = 'it is over 25 MB'; kept.push(x.name + ' (over 25 MB)'); continue; }
        const d = await sub.getDirectoryHandle(into, { create: true }), there = await hasEntry(d, x.name, 'file');
        if (there && (f.size === 0 || (await (await d.getFileHandle(x.name)).getFile()).size > 0)) { /* an empty one is the rest of a copy that failed */ x.no = 'a file of that name is there already'; kept.push(x.name + ' (already there)'); continue; }
        const c = await checkFile(x.handle, x.path, ui.ownWords), bad = applyPassed(c.findings, ui.passed).filter(function (y) { return y.level === 'block'; })[0]; // the folder may be published without another export
        x.findings = c.findings; x.why = c.why;
        if (bad) { kept.push(x.name + ' (must fix: ' + bad.kind.toLowerCase() + ')'); continue; }
        let out = null, w = null;
        try { out = await d.getFileHandle(x.name, { create: true }); w = await out.createWritable(); await w.write(f); await w.close(); } catch (e) {
          try { await w.abort(); } catch (ignore) { /* closed, or never open */ }
          if (out) await dropEmpty(d, x.name, out);
          x.no = 'the browser could not write it: ' + String((e && e.message) || e); kept.push(x.name + ' (could not be written)'); continue;
        }
        x.copied = true; added.push(into + '/' + x.name);
      }
      if (added.length) {
        const cur = writeupValue(idx, progress, m, 'files').replace(/\s+$/, '');
        const next = setWriteupField(progress, res.n, 'files', (cur ? cur + '\n' : '') + added.map(function (p) { return p + ' | '; }).join('\n'));
        if (next) { progress = next; if (!store()) unsaved = ' The list in Evidence files was not saved: this browser refused it.'; }
        else unsaved = ' They are not in the Evidence files list: this write-up is full. Shorten a part, then type the file names there.';
      }
      render(true);
      return (added.length ? 'Copied ' + plural(added.length, 'file') + ' into ' + writeupFolder(m) + ': say what each shows after its | in Evidence files.' : 'Nothing copied.') +
        (kept.length ? ' Not copied: ' + kept.join(', ') + '. See the list under Add files.' : '') + unsaved;
    }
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
      if (!dispPanel || dispPanel.hidden) return;
      const had = dispPanel.contains(doc.activeElement) ? doc.activeElement.getAttribute('data-display-set') : '';
      dispPanel.innerHTML = displayPanel(st);
      const same = had && dispPanel.querySelector('[data-display-set="' + had + '"]:checked'); // the chosen option keeps the focus (SC-BR-4)
      if (same) same.focus();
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
        if (a === 'outputs-all') {
          const list = outputs(), open = !list.every(function (d) { return d.open; });
          list.forEach(function (d) { d.open = open; });
          say(open ? 'All outputs open.' : 'All outputs closed.');
          return;
        }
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
          progress = setM0(progress, way, new Date().toISOString()); ui.road = {};
          if (store()) say(way === 'out' ? 'Module 0 is left out of your track. Nothing you did in it is lost.' : 'Module 0 is back in your track.');
          render(true); return;
        }
        if (a === 'aside') {
          const n = act.getAttribute('data-module'), on = act.getAttribute('data-on') === '1';
          if (!idx.byModule[n]) return;
          progress = setAside(progress, n, on, new Date().toISOString()); ui.road = {};
          if (store()) say(on ? moduleName(idx.byModule[n]) + ' is set aside. Continue passes it over. Nothing is marked read.' : moduleName(idx.byModule[n]) + ' is back. Nothing you did in it is lost.');
          render(true); return;
        }
        if (a === 'copy-seed') {
          copyText(act.getAttribute('data-copy'), function (ok) { say(ok ? 'Copied: ' + act.getAttribute('data-copy') : 'This browser blocked copying: select the text and press Ctrl+C.'); });
          return;
        }
        if (a === 'quiz-submit') { submitQuiz(act.getAttribute('data-quiz')); return; }
        if (a.indexOf('tbl-') === 0) { tableAction(a, act); return; }
        if (a === 'quiz-reset') {
          const qid = act.getAttribute('data-quiz');
          delete ui.practice[qid];
          progress = reopenBlock(idx, progress, qid);
          store(); render(true);
          const first = firstPlace(quizForm(qid));
          if (first) first.focus(); // back to the first question of that block
          return;
        }
        if (a === 'quiz-missed' || a === 'practice-again' || a === 'practice-end') {
          const id = act.getAttribute('data-quiz').replace(/\|p$/, ''), b = blockOf(idx, id), all = ui.practice;
          if (!b) return;
          if (a === 'practice-end') delete all[id];
          else all[id] = { list: a === 'quiz-missed' ? missedOf(blockState(idx, progress, b)) : all[id].list, resp: {}, done: false };
          render(true);
          const form = quizForm(a === 'practice-end' ? id : id + '|p'), to = form && (a === 'practice-end' ? form.querySelector('[data-action="quiz-missed"]') : firstPlace(form));
          if (to) to.focus();
          return;
        }
        if (a.indexOf('fc-') === 0 && a !== 'fc-shuffle' && a !== 'fc-deck') {
          const today = dayOf(new Date().toISOString()), fc = ui.fc, run = fc.run = cardRun(idx, progress, fc, today);
          if (a === 'fc-flip') fc.flipped = !fc.flipped;
          else {
            fc.flipped = false; fc.auto = false; // the learner is in this deck now
            if (a === 'fc-restart') { fc.run = null; fc.order = null; fc.i = fc.deck === 'due' ? null : 0; }
            else if (a === 'fc-next') run.i = Math.min(run.order.length - 1, run.i + 1);
            else if (a === 'fc-prev') run.i = Math.max(0, run.i - 1);
            else if (run.order.length > run.i) { const r = answerCard(progress, run, a === 'fc-knew'); progress = r.progress; fc.run = r.run; store(); }
          }
          render(true);
          const to = a === 'fc-again' || a === 'fc-knew' || a === 'fc-restart' ? doc.getElementById('fc-end') || content.querySelector('[data-action="fc-flip"]') : null;
          if (to) to.focus({ preventScroll: true }); // the button names the new term through aria-describedby
          return;
        }
        if (a === 'fc-shuffle') {
          const n = cardRun(idx, progress, Object.assign({}, ui.fc, { run: null, order: null }), dayOf(new Date().toISOString())).rows.length, o = [];
          for (let i = 0; i < n; i++) o.push(i);
          for (let i = n - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); const t = o[i]; o[i] = o[j]; o[j] = t; }
          ui.fc.run = null; ui.fc.order = o; ui.fc.i = 0; ui.fc.flipped = false; render(true); return;
        }
        if (a === 'say-close') { say(''); focusPage(); return; }
        if (a === 'notice-close') {
          const k = act.getAttribute('data-target'), about = own(notes, k) && notes[k].about;
          if (about) closeUnread([about]);
          notice(k, null); if (about) showUnread();
          return;
        }
        if (a === 'unread-download') {
          const k = act.getAttribute('data-target'), x = k ? ui.unread.filter(function (y) { return y.key === k; })[0] : null, text = x ? x.text : unsafe;
          if (!text) { say('That record is not there any more.', 'error'); return; }
          download('Northstar-Unreadable-Progress.json', text);
          if (!k) { // downloaded, so writing may go on, unless a newer copy wrote it
            let why = ''; try { why = JSON.parse(text).why; } catch (err) { /* written above */ }
            unsafe = null; hold = why === 'newer' ? 'newer' : '';
            notice('unread', why === 'newer' ? { text: 'A newer copy of the course wrote the progress in this browser. Nothing you do here is saved.', buttons: [['Start a new record here anyway', 'change-anyway']] } : null);
          }
          say('Downloaded. Keep the file.'); return;
        }
        if (a === 'unread-drop') {
          if (win.confirm && !win.confirm('Remove this record from the browser? Download it first if you may still need it. It cannot be brought back.')) return;
          try { win.localStorage.removeItem(act.getAttribute('data-target')); } catch (err) { say('This browser refused to remove it.', 'error'); return; }
          const k = act.getAttribute('data-target');
          if (own(notes, 'unread') && notes.unread.about === k) notice('unread', hold === 'newer' ? { text: 'A newer copy of the course wrote the progress in this browser. Nothing you do here is saved.', buttons: [['Start a new record here anyway', 'change-anyway']] } : null);
          showUnread(); // about another one, when there is one
          say('Removed.'); render(true); focusPage(); return;
        }
        if (a === 'change-anyway') {
          if (win.confirm && !win.confirm('Save changes from this older copy of the course? Parts it does not know are kept, but work from both copies can get mixed up. Export a progress file first.')) return;
          hold = ''; if (newerBy) newerBy.go = true;
          if (own(notes, 'unread') && notes.unread.about) closeUnread([notes.unread.about]);
          notice('newer', null); notice('unread', null);
          if (store()) say('This copy saves your changes again, until you close the page.');
          return;
        }
        if (a === 'more-download') { download('Northstar-Parts-Not-Shown.json', JSON.stringify(Object.assign({ format: 'northstar-parts-not-shown' }, progress.more), null, 2) + '\n'); say('Downloaded.'); return; }
        if (a === 'export' || (a === 'save-folder' && ui.noFolder)) {
          download('Northstar-Progress-v4-' + dayOf(new Date().toISOString()) + '.json', exportFile(progress, idx.C)); noteBackup('export');
          if (lastHash === '#progress' || lastHash === '#home') render(true);
          say((a === 'export' ? '' : 'This browser cannot save into a folder, so a progress file was made instead. ') + 'Progress file downloaded. Keep it somewhere safe.' + overLine()); return;
        }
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
          try { dump = oldProgressDump(win.localStorage, new Date().toISOString()); } catch (err) { say('This browser would not let the app read its old records.', 'error'); return; }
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
          const long = a === 'mission-undo' ? '' : overOfMission(n); // such a text is only on the page, so it has no attempt to stay with
          if (long) {
            say((a === 'mission-start' ? 'No attempt was started: ' : 'Not marked handed in: ') + overNames([long]) + ' holds a text that is too long to save. Shorten it first. You can copy the rest into a file.', 'error', true);
            const f = overField(long), card = f && f.closest('.foldable');
            if (card) setFold(card, true, true); // its section can be closed
            if (f) (f.querySelector('[data-cell]') || f).focus(); // the browser brings it into view
            return;
          }
          if (a === 'mission-start') {
            const seed = m.mission.seeded ? Math.floor(Math.random() * 1000000) : null, before = attemptsOf(progress, n).length;
            if (before && hasDraft(progress, n) && win.confirm && !win.confirm('Start attempt ' + (before + 1) + ' with empty hand-in boxes and tables? What you wrote stays with attempt ' + before + '. You can read it under Your attempts and use it again.')) { say('No attempt was started.'); return; }
            progress = freshAttempt(progress, n, seed, new Date().toISOString());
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
          const atHead = !!act.closest('#my-seed'), card = act.closest('section'), where = card && card.id === 'my-handin' ? '#my-handin ' : '.attempts ';
          render(true);
          if (a === 'mission-start' && atHead) { const c = content.querySelector('[data-action="copy-seed"]'); if (c) c.focus({ preventScroll: true }); }
          if (a !== 'mission-start') { // the pressed button is gone: go on at the one that took its place
            const b2 = content.querySelector(where + '[data-action="' + (a === 'mission-undo' ? 'mission-handin' : 'mission-undo') + '"]') || content.querySelector(where + '[data-action^="mission-"]');
            if (b2) b2.focus({ preventScroll: true });
          }
          return;
        }
        if (a === 'work-take') {
          const r = takeWork(progress, act.getAttribute('data-module'), act.getAttribute('data-target'));
          progress = r.progress;
          if (store()) say((r.filled ? plural(r.filled, 'box or table', 'boxes and tables') + ' filled.' : 'Nothing was filled.') + (r.left ? ' ' + r.left + ' had other text already, or no room, and stayed as they are.' : ''));
          render(true); return;
        }
        if (a === 'folder-cancel') { cancelFolder(); return; }
        if (a === 'save-folder') {
          if (saving) { say('A save is still running.'); return; }
          if (home && act.hasAttribute('data-pick')) copyText(home.path, function () { /* the path can also be read in the window */ });
          if (hold) { sayHold(); return; }
          act.setAttribute('aria-disabled', 'true'); say('Saving to the course folder...'); // not disabled: that would take the focus away
          if (folderBox) folderBox.querySelector('.folder-why').textContent = '';
          const job = saving = { start: progress, cleared: false };
          // The button may have lost the focus, to the folder window for example. Give it back, unless the learner went on to something else.
          const release = function () { act.removeAttribute('aria-disabled'); if (act.isConnected && (!doc.activeElement || doc.activeElement === doc.body)) act.focus({ preventScroll: true }); };
          let folder = '';
          courseWork(act.hasAttribute('data-pick'), job).then(function (x) { closeFolderBox(); folder = x.name; return askAfterClear(x.work); })
            .then(function (x) {
              const go = function (anyway) { job.start = progress; job.cleared = false; return saveProgressToFolder(x.work, progress, idx, win.navigator && win.navigator.locks, { replace: x.replace, anyway: anyway }); };
              return go(false).catch(async function (e) {
                if (!e || !e.newer) throw e;
                const way = await askBox('A newer copy of the course saved this folder', '<p><code>My_Work\\progress.json</code> was last saved by <b>' + esc(e.newer) + '</b>, which is newer than this copy. The safe way is to save from the newer copy.</p><p><b>Save here anyway</b> joins both. Parts this copy does not know stay in the file, and the file from the newer copy is also kept under a name of its own in My_Work. Work from both copies can still get mixed up.</p>',
                  [['Cancel', ''], ['Save here anyway', 'go']]);
                if (!way) { const c = Error('canceled'); c.name = 'AbortError'; throw c; }
                return go(true);
              });
            })
            .then(function (r) {
              const raw = rawStored();
              if (raw !== seenRaw) readStored(raw); // another window stored something and its message has not arrived yet
              const not = function (list, those) { return list.filter(function (k) { return those.indexOf(k) < 0; }); };
              const end = afterSave(job.start, progress, r, job.cleared, idx);
              saving = null; release();
              adopt(end.progress);
              const kept = job.cleared && !end.later ? true : store();
              if (!job.cleared) { noteBackup('folder'); if (lastHash === '#progress' || lastHash === '#home') render(true); }
              if (!job.cleared) try { win.localStorage.removeItem(CLEARED_KEY); } catch (e) { /* asked again next time */ }
              say((r.unchanged ? 'Course folder was already up to date' : 'Saved My_Work\\progress.json and checked it') +
                (r.problem ? ', but ' + plural(r.failed.length, 'page or folder', 'pages or folders') + ' could not be written: ' + r.problem + '. Close them in other programs, then save again.' : '; ' + r.folders + ' hand-in folders ready in "' + folder + '".') +
                (r.edited.length ? ' You changed ' + plural(r.edited.length, 'page') + ' yourself. Yours stays, and the app wrote its own beside it: ' + r.edited.slice(0, 3).join(', ') + (r.edited.length > 3 ? ' and ' + (r.edited.length - 3) + ' more' : '') + '.' : '') +
                (r.aside ? ' The ' + (r.aside.indexOf(NEWER_FILE) === 0 ? 'file from the newer copy' : 'progress from before') + ' is kept in My_Work\\' + r.aside + '.' + (r.aside.indexOf(CLEARED_FILE) === 0 ? ' Pages of your earlier work stay in the hand-in folders until you write in that module again.' : '') : '') +
                (kept ? '' : ' This browser refused to keep the result: the folder has your work, this browser does not have all of it.') +
                (job.cleared ? ' You cleared the progress in this browser meanwhile, so it stays cleared here; the folder copy still has it.' : '') +
                (end.later ? ' What you changed while it was saving is not in the folder yet: save again.' : '') +
                mergeNews(idx, Object.assign({}, r, { differ: r.differ.concat(not(end.differ, r.differ)), full: r.full.concat(not(end.full, r.full)),
                  longer: not(r.longer, end.full), filled: not(r.filled, end.full), back: not(r.back, end.full) })) +
                (r.pages ? ' Your tables and notes: ' + WORK_PAGE + ' in ' + plural(r.pages, 'module folder') + '.' : '') +
                (r.handins ? ' Mission hand-ins written: ' + r.handins + '.' : '') + overLine(), r.problem || !kept ? 'error' : '');
            })
            .catch(function (err) {
              saving = null; release();
              if (job.canceled) return; // said when it was pressed
              if (err && err.needFolder) { say(''); askFolder(err.message); return; }
              if (folderBox && folderBox.open) { say(''); askFolder(err && err.name === 'AbortError' ? 'No folder was picked. Your progress is unchanged.' : 'Not saved: ' + (err && err.message)); return; }
              if (err && err.name === 'AbortError') say('Save canceled. Your progress is unchanged.'); else say('Not saved: ' + (err && err.message), 'error'); });
          return;
        }
        if (a === 'wu-ready') {
          const n = act.getAttribute('data-module');
          if (!wuSubject(idx, n)) return;
          const on = act.getAttribute('data-ready') === '1', gaps = on ? writeupGaps(idx, progress, wuSubject(idx, n)) : [];
          if (gaps.length && act.getAttribute('data-sure') !== gaps.join('|')) { // name what is missing first (MF-122)
            ui.askReady = n; render(true);
            const ask = doc.getElementById('ready-ask');
            if (ask) { ask.scrollIntoView({ block: 'nearest' }); ask.focus({ preventScroll: true }); }
            say('Not marked ready yet: ' + plural(gaps.length, 'part is', 'parts are') + ' empty. See the list.'); return;
          }
          const asked = ui.askReady === n;
          ui.askReady = null;
          if (!on && asked && !writeupOf(progress, n).ready) { say('Still a draft.'); render(true); return; }
          progress = setWriteupReady(progress, n, on ? new Date().toISOString().slice(0, 10) : null);
          if (store()) say(on ? 'Marked ready. Check and export it from the Portfolio page.' : 'Marked as a draft again.');
          render(true); return;
        }
        if (a === 'wu-default') {
          const n = act.getAttribute('data-module');
          if (!wuSubject(idx, n)) return;
          const key = act.getAttribute('data-key'), box = doc.getElementById('wu-' + n + '-' + key), label = box && content.querySelector('label[for="' + box.id + '"]');
          if (win.confirm && !win.confirm('Replace your text under "' + (label ? label.textContent : key) + '" with the text the app fills in? Your text cannot be brought back.')) return;
          progress = resetWriteupField(progress, n, key); delete ui.over['wu|' + n + '|' + key];
          if (store()) say('The text the app filled in is back.');
          render(true);
          const again = doc.getElementById('wu-' + n + '-' + key);
          if (again) { again.scrollIntoView({ block: 'center' }); again.focus({ preventScroll: true }); }
          return;
        }
        // the finding a button was drawn for, in the list as it is now; when it is no longer there, nothing is changed
        const here = function (x) { return findingId(x) === act.getAttribute('data-id'); };
        const gone = function () { render(true); say('The list had changed, so nothing was done. Look at it again, then press the button.'); };
        if (a === 'find-pass') { // this place, line and match only, and only until the page is closed
          const from = act.getAttribute('data-from'), r = ui.exportResult, file = from === 'add' && ui.addResult && ui.addResult.files.filter(function (f) { return f.findings.some(here); })[0];
          const x = (from === 'add' ? (file ? file.findings : []) : from === 'file' ? (r ? r.findings : []) : exportFindings(idx, progress, ui.ownWords, ui.passed)).filter(here)[0];
          if (!x || !passId(x) || x.passed) { gone(); return; }
          ui.passed = withPass(ui.passed, x);
          if (r) { r.findings = byLevel(applyPassed(r.findings, ui.passed)); r.again = r.blocked && !r.findings.some(function (y) { return y.level === 'block'; }); }
          const done = 'Counted as ' + (x.made ? 'made up' : 'not a secret') + ', for ' + (x.more ? 'these lines' : 'this line') + ' and until you close or reload the page.';
          if (file && !applyPassed(file.findings, ui.passed).some(function (y) { return y.level === 'block'; })) {
            portfolioDir(false).then(function (dir) { return addFiles(ui.addResult, [file], dir); }).then(function (t) { say(done + ' ' + t); })
              .catch(function (err) { render(true); say(done + ' Not copied: ' + (err && err.name === 'AbortError' ? 'canceled. Add the file again.' : err && err.message)); });
            return;
          }
          render(true);
          const go = content.querySelector('[data-action="find-pass"][data-from="' + from + '"]') || content.querySelector('[data-action="find-pass"]') || content.querySelector('[data-action="portfolio-export"]'); if (go) go.focus({ preventScroll: true });
          say(done + (r && r.again ? ' Press Export again.' : '')); return;
        }
        if (a === 'file-replace') {
          const r = ui.exportResult, id = act.getAttribute('data-id'), x = r && r.edited.filter(function (y) { return y.id === id; })[0];
          if (!x) { gone(); return; }
          ui.replace = Object.assign({}, ui.replace);
          const on = !own(ui.replace, id);
          if (on) ui.replace[id] = true; else delete ui.replace[id];
          render(true);
          const b = content.querySelector('[data-action="file-replace"][data-id="' + id + '"]'); if (b) b.focus({ preventScroll: true });
          say(on ? 'The next export replaces ' + x.path + '. Press Export again.' : x.path + ' keeps your text.'); return;
        }
        if (a === 'wu-skill') { // the dash marks it as picked: a list equal to the old starting text counts as untouched
          const n = act.getAttribute('data-module'), m = wuSubject(idx, n);
          if (!m) return;
          const cur = writeupValue(idx, progress, m, 'skills').replace(/\s+$/, ''), next = typeWriteupField(idx, progress, m, 'skills', (cur ? cur + '\n' : '') + '- ' + act.getAttribute('data-skill'));
          if (!next) { say('This write-up is full (' + MAX_WRITEUP_TEXT + ' characters). Shorten a part first.', 'error'); return; }
          progress = next; ui.skillsOpen = n;
          if (store()) say('Added to your skills. Put it in your own words, and name the evidence.');
          render(true);
          const more = content.querySelector('[data-action="wu-skill"]') || content.querySelector('[data-writeup="' + n + '|skills"]'); if (more) more.focus({ preventScroll: true });
          return;
        }
        if (a === 'own-words-check' || a === 'own-words-forget') {
          const kept = a === 'own-words-check' || setOwnWords('');
          render(true);
          say(a === 'own-words-check' ? 'Checked with ' + plural(linesOf(ui.ownWords).length, 'word') + ' of your own.' : kept ? 'The list is gone from this browser.' : 'This browser refused to remove the list.');
          return;
        }
        if (a === 'wu-fix') {
          const x = exportFindings(idx, progress, ui.ownWords, ui.passed).filter(here)[0];
          if (!x || x.fix === null) { gone(); return; }
          if (x.key.indexOf('portfolio:') === 0) { const k = x.key.slice(10); progress = setPortfolio(progress, k, replaceFinding(String((progress.portfolio || {})[k] || ''), x.match, x.fix, ui.ownWords)); }
          else progress = fixWriteupFinding(idx, progress, wuSubject(idx, x.module), x.key, x.match, x.fix, ui.ownWords);
          if (store()) say('Replaced in the write-up.');
          render(true);
          const go = content.querySelector('[data-action="wu-fix"]') || content.querySelector('[data-action="portfolio-export"]:not([disabled])'); if (go) go.focus({ preventScroll: true });
          return;
        }
        if (a === 'pf-download' || a === 'pf-copy') {
          const path = act.getAttribute('data-target'), f = portfolioFiles(idx, progress).filter(function (x) { return x.path === path; })[0];
          if (!f) return;
          if (a === 'pf-copy') copyText(f.text, function (ok) { if (ok) say('Copied: ' + path + '.'); else say('This browser blocked copying. Use Download.', 'error'); });
          else { download(path.replace(/\//g, '_'), f.text); say('Downloaded. Save it as ' + path.replace(/\//g, '\\') + ' in your portfolio folder.'); }
          return;
        }
        if (a === 'portfolio-export') {
          act.disabled = true; say('Pick your portfolio folder...');
          portfolioDir(true).then(function (dir) { say('Checking and exporting...'); return exportPortfolio(dir, idx, progress, ui.ownWords, ui.passed, ui.replace); })
            .then(function (r) {
              ui.exportResult = r; render(true);
              const sec = doc.getElementById('export-result');
              if (sec) { sec.setAttribute('tabindex', '-1'); sec.scrollIntoView({ block: 'start' }); sec.focus({ preventScroll: true }); }
              say(r.blocked ? 'Not exported: something must be fixed first. See the list.' : 'Exported: ' + plural(r.written.length, 'file') + ' written.' + (r.edited.length ? ' ' + plural(r.edited.length, 'file') + ' you edited kept.' : ''));
            })
            .catch(function (err) { act.disabled = false; if (err && err.name === 'AbortError') say('Export canceled.'); else say('Not exported: ' + (err && err.message), 'error'); });
          return;
        }
        if (a === 'wu-addfiles') {
          const n = act.getAttribute('data-module'), m = wuSubject(idx, n);
          if (!m) return;
          if (!win.showOpenFilePicker) { say('This browser cannot copy files. Copy them into ' + writeupFolder(m) + '\\files in your portfolio folder yourself, then list them here.'); return; }
          let picked = null;
          win.showOpenFilePicker({ multiple: true, id: 'northstar-evidence' })
            .then(function (hs) { picked = hs; say('Pick your portfolio folder (once; the app remembers it)...'); return portfolioDir(false); })
            .then(function (dir) {
              ui.addResult = { n: String(n), files: picked.map(function (fh) { return { handle: fh, name: fh.name, path: '', findings: [] }; }) };
              return addFiles(ui.addResult, ui.addResult.files, dir);
            })
            .then(function (t) { say(t); const box = doc.getElementById('add-result'); if (box) { box.scrollIntoView({ block: 'nearest' }); box.focus({ preventScroll: true }); } })
            .catch(function (err) { if (err && err.name === 'AbortError') say('Canceled.'); else say('Not copied: ' + (err && err.message), 'error'); });
          return;
        }
        if (a === 'reset') {
          if (win.confirm('Clear lessons read, answers, notes and Mission attempts in this browser? Export a backup first if you want to keep them. The course-folder copy is not touched: the next Save to course folder asks what to do with it.')) {
            // The stored record is removed, not replaced by an empty one, so another window can tell Clear from deleted texts.
            try { win.localStorage.removeItem(PROGRESS_KEY); seenRaw = null; readParts(null); win.localStorage.removeItem(ASIDE_KEY); asideRaw = null; win.localStorage.removeItem(LATE_KEY); lateRaw = null; } catch (err) { say('This browser refused to clear the progress.', 'error'); return; }
            try { win.localStorage.setItem(CLEARED_KEY, new Date().toISOString()); } catch (err) { /* then the next folder save merges, as before */ }
            try { win.localStorage.removeItem(BACKUP_KEY); } catch (err) { /* only dates */ }
            backupSeen = false; held = false; ui.over = {}; closeUnread(ui.unread.map(function (x) { return x.key; }));
            progress = emptyProgress(); hold = ''; newerBy = null; unsafe = null; notice('newer', null); notice('unread', null); notice('refused', null);
            if (saving) saving.cleared = true;
            say('Progress cleared.'); render(true);
          }
          return;
        }
      }
      const link = e.target.closest('a');
      if (!link || link.target === '_blank') return;
      const href = link.getAttribute('href') || '', frag = href.indexOf('#') > 0 ? href.slice(href.indexOf('#') + 1) : '';
      let key = link.getAttribute('data-doc');
      if (!key) {
        // <base href="App/"> makes a bare "#x" link load App/#x (the folder), so hash links are routed here.
        if (href.charAt(0) === '#') {
          e.preventDefault();
          if (href === '#content') { content.focus(); return; }
          // "#heading" in a page's own text is no address of the app: that heading on this page.
          const here = (win.location.hash || '').replace(/^#/, '').split('/~')[0], part = fragmentRoute(here, href.slice(1));
          go(part !== here && parseRoute(idx, href).view === 'notfound' ? part : href.slice(1) || 'home'); return;
        }
        if (!href || /^[a-z]+:/i.test(href)) return;
        const url = new win.URL(href, doc.baseURI), base = new win.URL('../', doc.baseURI);
        if (url.href.indexOf(base.href) !== 0) return;
        key = decodeURIComponent(url.pathname.slice(base.pathname.length)).replace(/\.md$/, '.html');
      }
      const route = routeOfDoc(idx, key);
      if (route) { let f = frag; try { f = decodeURIComponent(frag); } catch (err) { /* as written */ } e.preventDefault(); go(fragmentRoute(route, f)); }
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
      if (a === 'fc-deck') { ui.fc = { deck: e.target.value, i: null, flipped: false, order: null }; render(true); }
      if (a === 'import') {
        const f = e.target.files && e.target.files[0];
        const back = function () { const b = content.querySelector('[data-action="import-pick"]'); if (b) b.focus({ preventScroll: true }); };
        if (!f) return;
        if (f.size > MAX_PROGRESS_BYTES) { say('That file is too large to be a progress backup.', 'error'); back(); return; }
        const reader = new win.FileReader();
        reader.onerror = function () { say('Not imported: that file could not be read. Nothing was changed.', 'error'); back(); };
        reader.onload = function () {
          const r = importProgress(reader.result, idx);
          if (r.error) { say('Not imported: ' + r.error + ' Nothing was changed.', 'error'); back(); return; }
          if (canon(r.progress) === canon(emptyProgress())) { say('Nothing in that file fits this course, so nothing was changed.', 'error'); back(); return; }
          const before = progress, m = mergeCopies(progress, r.progress, null, false, idx), size = utf8Length(exportProgress(m.progress));
          if (size > MAX_PROGRESS_BYTES) { say('Not imported: your progress and the file together are ' + size + ' bytes, over the limit of ' + MAX_PROGRESS_BYTES + '. Nothing was changed.', 'error'); back(); return; }
          progress = m.progress;
          if (!store()) { progress = before; say('Not imported: this browser refused to store it. Nothing was changed.', 'error'); back(); return; }
          say('Imported and merged: ' + plural(Object.keys(r.progress.lessons).length, 'lesson') + ' and ' + plural(Object.keys(r.progress.modules).length, 'module') + ' with saved progress in the file.' + mergeNews(idx, m) +
            (r.progress.more ? ' This copy of the course does not know ' + plural(moreList(idx, r.progress).length, 'part') + ' of the file. They are kept and listed on this page.' : '') + (r.newer ? ' The file comes from ' + r.newer + ', which is newer than this copy.' : ''));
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
        if (!next) { tooLong('hi|' + hi, e.target.value, OVER_WHY.hi); return; }
        progress = next; fitted('hi|' + hi); store(); showState(hi.slice(0, bar)); return;
      }
      const ck = e.target.getAttribute && e.target.getAttribute('data-check');
      if (ck) { progress = setCheck(progress, ck, e.target.value); store(); return; }
      const wu = e.target.getAttribute && e.target.getAttribute('data-writeup');
      if (wu) {
        const bar = wu.lastIndexOf('|'), n = wu.slice(0, bar), m = wuSubject(idx, n);
        if (!m) return;
        const next = typeWriteupField(idx, progress, m, wu.slice(bar + 1), e.target.value);
        if (!next) { tooLong('wu|' + wu, e.target.value, OVER_WHY.wu); return; }
        progress = next; fitted('wu|' + wu); store();
        const pv = content.querySelector('#wu-preview');
        if (pv) pv.innerHTML = mdPreview(writeupMarkdown(idx, progress, m));
        return;
      }
      if (e.target.hasAttribute && e.target.hasAttribute('data-ownwords')) { if (!setOwnWords(e.target.value)) say('This browser refused to keep the list: it is used until you close this page.', 'error'); win.clearTimeout(wordsTimer); wordsTimer = win.setTimeout(redrawExport, 250); return; }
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
    // A held Enter presses a button once: its repeats would press whatever has the focus next, or type into a box (MF-54).
    let enterOnButton = false;
    doc.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter') return;
      if (!e.repeat) enterOnButton = !!(e.target.closest && e.target.closest('button'));
      else if (enterOnButton) { e.preventDefault(); e.stopPropagation(); }
    }, true);
    doc.addEventListener('keyup', function (e) { if (e.key === 'Enter') enterOnButton = false; }, true);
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
        const fk = { f: 'fc-flip', F: 'fc-flip', a: 'fc-again', A: 'fc-again', k: 'fc-knew', K: 'fc-knew', ArrowLeft: 'fc-prev', ArrowRight: 'fc-next' }[e.key];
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
      if (e.key === ASIDE_KEY && e.newValue !== asideRaw && seenRaw !== null && rawStored() === seenRaw && readStored(seenRaw)) say('Progress updated from another window of the course.'); // only a module set aside changed
      if (e.key === LATE_KEY && e.newValue !== lateRaw && seenRaw !== null && rawStored() === seenRaw) readStored(seenRaw); // the record itself is the same: only parts older copies do not know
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
    LATE_KEY: LATE_KEY, UNREAD_KEY: UNREAD_KEY, lateText: lateText, notReadable: notReadable, newerThan: newerThan, moreList: moreList, movePlaces: movePlaces, cleanWork: cleanWork,
    natural: natural, pageSeal: pageSeal, pageIsOurs: pageIsOurs, fromApp: fromApp, folderLook: folderLook, unreadList: unreadList, FILE_ERROR: FILE_ERROR,
    PROGRESS_KEY: PROGRESS_KEY, NAV: NAV, esc: esc, buildIndex: buildIndex, parseRoute: parseRoute, routeOfDoc: routeOfDoc,
    emptyProgress: emptyProgress, cleanProgress: cleanProgress, mergeProgress: mergeProgress, mergeCopies: mergeCopies, mergeNews: mergeNews, afterSave: afterSave, dropKept: dropKept, setRead: setRead, isRead: isRead,
    THEMES: THEMES, TEXT_SIZES: TEXT_SIZES, cleanSettings: cleanSettings, settingsOf: settingsOf, setSetting: setSetting, displayPanel: displayPanel,
    MAX_PROGRESS_BYTES: MAX_PROGRESS_BYTES, MAX_NOTE: MAX_NOTE, MAX_ATTEMPTS: MAX_ATTEMPTS, setNotes: setNotes, notesOf: notesOf,
    freshAttempt: freshAttempt, takeWork: takeWork, setCheck: setCheck, earlierWork: earlierWork, handedWork: handedWork, attemptKey: attemptKey, backupDue: backupDue, workMark: workMark,
    moduleExtra: moduleExtra, moduleReview: moduleReview, reviewShown: reviewShown, questionOrder: questionOrder, practiceBlock: practiceBlock, missedOf: missedOf, setCard: setCard, cardOf: cardOf, dueCards: dueCards, cardRun: cardRun, answerCard: answerCard,
    startAttempt: startAttempt, handInLatest: handInLatest, attemptsOf: attemptsOf, missionStatus: missionStatus, handInFolder: handInFolder,
    exportProgress: exportProgress, exportFile: exportFile, importProgress: importProgress, oldProgressDump: oldProgressDump, safeWrite: safeWrite,
    saveProgressToFolder: saveProgressToFolder, myWorkDir: myWorkDir, ownFolder: ownFolder, courseCandidates: courseCandidates, isOwnFolder: isOwnFolder,
    cleanTables: cleanTables, tablesOf: tablesOf, setTable: setTable, fillTables: fillTables, tableHeader: tableHeader,
    isFillIn: isFillIn, tableHtml: tableHtml, moduleWork: moduleWork, moduleWorkPage: moduleWorkPage,
    cleanHandin: cleanHandin, handinOf: handinOf, setHandin: setHandin, handinItems: handinItems, handinFile: handinFile,
    handinMarkdown: handinMarkdown, handinCard: handinCard, MAX_HANDIN_TEXT: MAX_HANDIN_TEXT,
    MAX_TABLE_TEXT: MAX_TABLE_TEXT, MAX_TABLE_ROWS: MAX_TABLE_ROWS, MAX_TABLE_COLS: MAX_TABLE_COLS, WORK_PAGE: WORK_PAGE,
    isAside: isAside, setAside: setAside, setM0: setM0, nextStep: nextStep, nextModule: nextModule, trackShare: trackShare, sectionRoute: sectionRoute, fragmentRoute: fragmentRoute, headingSlug: headingSlug, navKey: navKey, appPages: appPages,
    labFit: labFit, seedOption: seedOption, WORKED_SEED: WORKED_SEED, WORKED_FIRST: WORKED_FIRST, STUCK_DOC: STUCK_DOC,
    moduleStats: moduleStats, nextLesson: nextLesson, trackOf: trackOf, calendar: calendar, moduleState: moduleState, moduleBeside: moduleBeside, defaultDeck: defaultDeck, PART_GOALS: PART_GOALS, NAV_GROUPS: NAV_GROUPS, splitSections: splitSections, dropBuildNav: dropBuildNav,
    highlightTerms: highlightTerms, termNeedles: termNeedles, searchCourse: searchCourse, deckFor: deckFor,
    normalize: normalize, optionOrder: optionOrder, gradeItem: gradeItem, scoreBlock: scoreBlock, lessonBlocks: lessonBlocks, moduleBlock: moduleBlock, checkpointBlock: checkpointBlock, setCheckpointScore: setCheckpointScore, checkpointScore: checkpointScore, partLabel: partLabel, partKey: partKey,
    questionsOf: questionsOf, blockState: blockState, setDraft: setDraft, reopenBlock: reopenBlock, unanswered: unanswered, lostAnswers: lostAnswers, dropAnswer: dropAnswer, isGraded: isGraded, MAX_ANSWER: MAX_ANSWER, MAX_SHORT: MAX_SHORT,
    PARTS_KEY: PARTS_KEY, ASIDE_KEY: ASIDE_KEY, asideText: asideText, recordText: recordText, partsText: partsText, readRecord: readRecord, undoHandIn: undoHandIn, scoreLine: scoreLine, scoreShort: scoreShort, dayOf: dayOf,
    openKey: openKey, caseKey: caseKey, caseBlock: caseBlock, caseState: caseState, factsNamed: factsNamed, CASE_VERDICTS: CASE_VERDICTS, CASE_BOXES: CASE_BOXES, caseTime: caseTime,
    submitBlock: submitBlock, setQuizScore: setQuizScore, setTestScore: setTestScore, quizBlock: quizBlock, sectionCards: sectionCards, foldOutputs: foldOutputs,
    cleanWriteup: cleanWriteup, cleanPortfolio: cleanPortfolio, setPortfolio: setPortfolio, writeupOf: writeupOf,
    setWriteupField: setWriteupField, resetWriteupField: resetWriteupField, setWriteupReady: setWriteupReady, missionTasks: missionTasks,
    writeupFields: writeupFields, writeupKeys: writeupKeys, capstoneOf: capstoneOf, wuSubject: wuSubject, writeupDefault: writeupDefault, writeupValue: writeupValue, writeupFolder: writeupFolder,
    writeupMarkdown: writeupMarkdown, notesMarkdown: notesMarkdown, portfolioMarkdown: portfolioMarkdown, readyWriteups: readyWriteups,
    scrubText: scrubText, scrubDeep: scrubDeep, SCRUB_RULES: SCRUB_RULES, writeupGaps: writeupGaps, writeupMine: writeupMine, oldStartingText: oldStartingText, typeWriteupField: typeWriteupField, skillIdeas: skillIdeas, OWN_WORDS_KEY: OWN_WORDS_KEY, scrubWriteup: scrubWriteup, scrubPortfolio: scrubPortfolio, fixWriteupFinding: fixWriteupFinding, exportFindings: exportFindings, passId: passId, withPass: withPass, findingId: findingId, sealFile: sealFile, EXPORT_MARK: EXPORT_MARK, exportPortfolio: exportPortfolio,
    isCourseFolder: isCourseFolder, mdPreview: mdPreview, publishCard: publishCard, evidenceItems: evidenceItems, MAX_WRITEUP_TEXT: MAX_WRITEUP_TEXT, PUBLISH_GUIDE: PUBLISH_GUIDE,
    validPcReport: validPcReport, toolReadiness: toolReadiness, extLink: extLink, views: views, renderRoute: renderRoute, titleFor: titleFor, boot: boot, dataSources: dataSources
  };
  global.NorthstarApp = api;
  if (typeof document !== 'undefined' && typeof window !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { boot(document, window); });
    else boot(document, window);
  }
})(typeof window !== 'undefined' ? window : this);
