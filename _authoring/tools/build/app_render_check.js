// Renders every app view in node (no DOM) and checks every link the app draws. Prints one JSON line.
const fs = require('fs'), vm = require('vm'), path = require('path');
// Started by test_app.py and test_release.py through FROM_FILE (node -e); it does not run as node app_render_check.js.
const root = process.argv[1];
const ctx = { console: console, TextDecoder: TextDecoder }; vm.createContext(ctx);
for (const f of ['App/academy-data.js', 'App/course-v3.js', 'App/app.js'])
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
vm.runInContext('this.__A = ACADEMY; this.__C = COURSE_V3;', ctx);
let pc = null;
const pcFile = path.join(root, 'App/Local/pc-readiness.js');
if (fs.existsSync(pcFile)) { ctx.window = ctx; vm.runInContext(fs.readFileSync(pcFile, 'utf8').replace(/^﻿/, ''), ctx); pc = ctx.NORTHSTAR_PC_CHECK || null; }
const App = ctx.NorthstarApp, A = ctx.__A, C = ctx.__C;
const out = { errors: [], badLinks: [], badDocs: [], counts: {}, lessonProblems: [], noMarks: [], pure: [] };
const idx = App.buildIndex(C, A);
const src = App.dataSources();
if (!src.A || !src.C) out.errors.push('dataSources() cannot see ACADEMY / COURSE_V3');
const half = { version: 4, lessons: {} };
idx.lessons.forEach((l, i) => { if (i % 2 === 0) half.lessons[l.slug] = { read: true }; });
function mk(progress, fc) { return { idx: idx, A: A, progress: progress, ui: { fc: fc || { deck: 'all', i: 0, flipped: false, order: null } }, pc: pc, now: Date.parse('2026-11-15T21:00:00Z') }; }
const routes = ['home', 'portfolio', 'library', 'glossary', 'flashcards', 'progress', 'lab', 'search/', 'search/phishing', 'search/zzqqxx', 'search/' + encodeURIComponent('least privilege')];
routes.push('tracks', 'exams', 'stuck', 'secplus'); for (const t of C.tracks || []) routes.push('tracks/' + t.id);   // Phase 5
for (const k of Object.keys(C.exammaps || {})) routes.push('exam/' + k);   // Phase G
routes.push('cases'); for (const c of C.cases || []) routes.push('case/' + c.id);   // R-23: unguided cases
for (const c of C.checkpoints || []) routes.push('checkpoint/' + c.number);                          // Phase 5 step 3
for (const m of idx.modules) { routes.push('module/' + m.number); if (m.mission.doc) routes.push('mission/' + m.number); }
routes.push('portfolio/export'); for (const m of idx.modules) if (m.mission.doc) routes.push('writeup/' + m.number);   // December 11, 2026: lab write-ups
for (const l of idx.lessons) if (l.doc) routes.push('lesson/' + l.slug);
const docKeys = Object.keys(A.docs).filter(k => /^(Lessons|Capstones|03_Challenges|Lab_Toolkit|Reference_Library)\//.test(k));
for (const k of docKeys) routes.push('doc/' + encodeURIComponent(k));
const seen = {}, checkedLesson = {}; let rendered = 0;
function checkHtml(route, html) {
  for (const m of html.matchAll(/href="#([^"]*)"/g)) {
    const target = m[1].replace(/&amp;/g, '&');
    if (seen[target] === undefined) seen[target] = App.parseRoute(idx, '#' + target).view !== 'notfound';
    if (!seen[target]) out.badLinks.push(route + ' -> #' + target);
  }
  for (const m of html.matchAll(/data-doc="([^"]+)"/g)) if (!A.docs[m[1]] && !A.docs[(A.documentAliases || {})[m[1]]]) out.badDocs.push(route + ' -> ' + m[1]);
}
for (const progress of [App.emptyProgress(), half]) {
  for (const r of routes) {
    try {
      const res = App.renderRoute(mk(progress), '#' + r);
      if (res.route.view === 'notfound' && r !== 'search/zzqqxx') out.errors.push('route not found: ' + r);
      if (!res.html || res.html.length < 50) out.errors.push('empty render: ' + r);
      App.titleFor(idx, res.route);
      checkHtml(r, res.html);
      rendered++;
      if (progress === half) continue;
      if (res.route.view === 'lesson' && !checkedLesson[res.route.arg]) {
        checkedLesson[res.route.arg] = true;
        const l = idx.bySlug[res.route.arg], doc = A.docs[l.doc];
        const h2 = (doc.html.match(/<h2>/g) || []).length;
        const cards = (res.html.match(/<section class="card (?!check)/g) || []).length; // S4: section checks are extra cards, counted below
        const checks = (res.html.match(/<section class="card check"/g) || []).length;
        const concepts = (res.html.match(/<p class="kicker">Concept \d+ of \d+<\/p>/g) || []).length;
        const p = [];
        if (cards !== h2) p.push('cards ' + cards + ' != h2 ' + h2);
        if (checks !== App.lessonBlocks(idx, l.slug).filter(b => b.kind === 'section').length) p.push('section check cards ' + checks + ' != section checks');
        if (concepts !== l.concepts.length) p.push('concept cards ' + concepts + ' != concepts ' + l.concepts.length);
        if (!/class="card answers"/.test(res.html)) p.push('no answers card');
        if (/>Next: <a /.test(res.html) || /data-doc="[^"]*00_Module_overview\.html">[^<]*overview<\/a><\/p>\s*<p>Next/.test(res.html)) p.push('build nav not removed');
        if (!/data-action="toggle-read"/.test(res.html) || !/class="pager"/.test(res.html)) p.push('no pager / mark read');
        if (/<a [^>]*>[^<]*<mark/.test(res.html) || /<code>[^<]*<mark/.test(res.html) || /<pre>(?:(?!<\/pre>)[\s\S])*<mark/.test(res.html)) p.push('mark inside a/code/pre');
        if (/<mark[^>]*>[^<]*<mark/.test(res.html)) p.push('nested mark');
        if (p.length) out.lessonProblems.push(l.slug + ': ' + p.join('; '));
        if (!/<mark class="kt"/.test(res.html)) out.noMarks.push(l.slug);
      }
    } catch (e) { out.errors.push(r + ': ' + e.stack.split('\n').slice(0, 2).join(' ')); }
  }
}
for (const m of [{ number: 'all' }].concat(idx.modules)) {
  for (const flipped of [false, true]) {
    try { const h = App.views.flashcards(mk(App.emptyProgress(), { deck: m.number, i: 0, flipped: flipped, order: null })); checkHtml('flashcards/' + m.number, h); if (!/class="fc-term"/.test(h)) out.errors.push('flashcard deck ' + m.number + ' empty'); }
    catch (e) { out.errors.push('flashcards ' + m.number + ': ' + e.message); }
  }
}
// S6: with a second argument "release" (test_release.py on a release package) stop here: every view and flashcard
// deck above has rendered; the pure-function and progress tests below assume the full working course.
if (process.argv[2] === 'release') {
  out.counts = Object.assign(out.counts, { rendered: rendered, routes: routes.length, lessons: idx.lessons.length, modules: idx.modules.length, glossary: C.glossary.length });
  fs.writeSync(1, JSON.stringify(out) + '\n');
  process.exit(0);
}
// pure functions
function ok(name, cond) { if (!cond) out.pure.push(name); }
const s0 = idx.lessons[0].slug, s1 = idx.lessons[1].slug;
const cp = App.cleanProgress({ version: 4, lessons: { [s0]: { read: true }, 'no-such-lesson': { read: true }, [s1]: { read: 'yes' }, __proto__: { read: true } } }, idx);
// December 11, 2026 security pass: external links are https only; anything else renders no link
ok('extLink keeps https', /^<a class="btn" href="https:\/\/example\.org\/x"/.test(App.extLink('Go', 'https://example.org/x')));
ok('extLink drops other schemes', ['javascript:alert(1)', 'http://example.org', 'file:///C:/x', 'data:text/html,x', ' https://x', 'https://x" onclick="y', '', null].every(function (u) { return App.extLink('Go', u) === ''; }));
ok('clean keeps a known read lesson', cp.lessons[s0] && cp.lessons[s0].read === true);
ok('clean drops unknown slugs and non-boolean reads', Object.keys(cp.lessons).length === 1);
ok('clean rejects other versions', Object.keys(App.cleanProgress({ version: 3, lessons: { [s0]: { read: true } } }, idx).lessons).length === 0);
ok('clean survives junk', Object.keys(App.cleanProgress('junk', idx).lessons).length === 0 && Object.keys(App.cleanProgress(null, idx).lessons).length === 0);
const mg = App.mergeProgress(cp, { version: 4, lessons: { [s1]: { read: true } } });
ok('merge is a union', mg.lessons[s0] && mg.lessons[s1] && Object.keys(mg.lessons).length === 2);
ok('round trip through JSON', JSON.stringify(App.cleanProgress(JSON.parse(JSON.stringify(mg)), idx)) === JSON.stringify(mg));
const sr = App.setRead(App.emptyProgress(), s0, true);
ok('setRead marks and does not mutate', App.isRead(sr, s0) && !App.isRead(App.emptyProgress(), s0));
ok('setRead false unmarks', !App.isRead(App.setRead(sr, s0, false), s0));
const st = App.moduleStats(idx.modules[0], sr);
ok('moduleStats counts', st.read === 1 && st.total === idx.modules[0].lessons.length);
ok('nextLesson skips read', App.nextLesson(idx, sr).slug === s1 && App.nextLesson(idx, App.emptyProgress()).slug === s0);
const hl = App.highlightTerms('<p>A threat is near. <a href="x">threat</a> <code>threat</code> threat again.</p>', [['Threat', 'Something bad.']]);
ok('highlight marks the first plain use only', (hl.match(/<mark/g) || []).length === 1 && /^<p>A <mark class="kt" title="Something bad.">threat<\/mark> is near/.test(hl));
const hl2 = App.highlightTerms('<p><a href="x">phishing</a> then phishing.</p>', [['Phishing', 'd']]);
ok('highlight skips links', /<\/a> then <mark class="kt" title="d">phishing<\/mark>\./.test(hl2));
ok('highlight whole words only', !/<mark/.test(App.highlightTerms('<p>threatening</p>', [['Threat', 'd']])));
ok('highlight matches the abbreviation', /<mark class="kt" title="d">MFA<\/mark>/.test(App.highlightTerms('<p>Turn on MFA now.</p>', [['Multi-factor authentication (MFA)', 'd']])));
ok('highlight keeps text', App.highlightTerms('<p>no terms here</p>', [['Threat', 'd']]) === '<p>no terms here</p>');
const sp = App.splitSections('<h1>T</h1><p>m</p><h2>One</h2><p>a</p><h2><code>Two</code></h2><p>b</p><hr />\n<p><a data-doc="x/00_Module_overview.html">o</a></p>');
ok('split finds sections', sp.sections.length === 2 && sp.sections[1].heading === 'Two' && sp.head === '<h1>T</h1><p>m</p>');
ok('dropBuildNav cuts the build nav only', App.dropBuildNav(sp.sections[1].body) === '<p>b</p>' && App.dropBuildNav('<p>x</p><hr /><p>y</p>') === '<p>x</p><hr /><p>y</p>');
ok('esc', App.esc('<a href="x">&\'') === '&lt;a href=&quot;x&quot;&gt;&amp;&#39;');
ok('doc route maps lessons', App.routeOfDoc(idx, idx.lessons[0].doc) === 'lesson/' + s0 && App.routeOfDoc(idx, idx.modules[0].overview) === 'module/' + idx.modules[0].number);
ok('pc report rejects junk', App.validPcReport({ schema: 2 }, C.lab.tools) === null && App.validPcReport(null, C.lab.tools) === null);
// Phase 4 P3: the PC & lab setup view names every platform, every package (under its module) and every tool card,
// and links each first-needed page that has a doc.
(function () {
  const lh = App.renderRoute({ idx, A, progress: App.emptyProgress(), ui: {}, pc: null, now: 0 }, '#lab').html, lab = C.lab;
  const txt = lh.replace(/<[^>]*>/g, ' ').replace(/&amp;/g, '&').replace(/&#39;/g, "'");
  ok('P3 lab view names every platform and download', lab.needs.length >= 10 && lab.needs.every(n => txt.indexOf(n.name) >= 0));
  ok('P3 lab view lists every package', lab.packages.length >= 100 && lab.packages.every(p => lh.indexOf('<code>' + App.esc(p.name) + '</code>') >= 0));
  ok('P3 lab view shows every tool card', (lh.match(/class="lab-tool"/g) || []).length === lab.tools.length);
  const firsts = lab.needs.map(n => n.first).concat(lab.packages.map(p => p.first)).filter(f => f.indexOf('mission-') !== 0 && idx.bySlug[f] && idx.bySlug[f].doc);
  ok('P3 lab view links first-needed lessons', firsts.length > 0 && firsts.every(f => lh.indexOf('href="#lesson/' + f + '"') >= 0));
  ok('P3 lab view links the safety guide', lh.indexOf('href="#doc/' + encodeURIComponent('Reference_Library/Orientation/01_Safe_Lab_Setup.html') + '"') >= 0);
})();
// December 11, 2026 (folding pages): the glossary's default view groups every term under its module, one card per module
// (the app folds them), each term exactly once; glossary/az keeps every term A to Z; a long document is one card per part.
(function () {
  const c0 = { idx, A, progress: App.emptyProgress(), ui: {}, pc: null, now: 0 };
  const gm = App.renderRoute(c0, '#glossary').html, gaz = App.renderRoute(c0, '#glossary/az').html;
  const terms = (C.glossary || []).length;
  ok('FOLD glossary by module: one card per module with terms', (gm.match(/<section class="card gl-mod"/g) || []).length === idx.modules.filter(m => App.deckFor(idx, m.number).length).length);
  ok('FOLD glossary by module lists every term once', (gm.match(/class="gterm"/g) || []).length === terms && terms > 0);
  ok('FOLD glossary A to Z lists every term once', (gaz.match(/class="gterm"/g) || []).length === terms && /<dt class="letter" data-letter>A<\/dt>/.test(gaz));
  const dk = Object.keys(A.docs).filter(k => (A.docs[k].html.match(/<h2>/g) || []).length >= 3 && !idx.docRoutes[k])[0];
  const dh = dk ? App.renderRoute(c0, '#doc/' + encodeURIComponent(dk)).html : '';
  ok('FOLD long document is one card per part', !dk || (dh.match(/<section class="card reader" id="sec-/g) || []).length === (A.docs[dk].html.match(/<h2>/g) || []).length);
})();
// Phase 5 (November 20, 2026): the role-track views list every track lesson (a link when it has a doc, otherwise a
// "not yet released/written" badge), the Missions kept and a note per skipped module; the Security+ view shows every
// item number, a gaps table with one row per partial or none item, and the summary counts.
(function () {
  const c0 = { idx, A, progress: App.emptyProgress(), ui: {}, pc: null, now: 0 };
  ok('P5 three tracks', (C.tracks || []).length === 3);
  const chooser = App.renderRoute(c0, '#tracks').html;
  ok('P5 chooser links every track', C.tracks.every(t => chooser.indexOf('href="#tracks/' + t.id + '"') >= 0));
  for (const t of C.tracks) {
    const h = App.renderRoute(c0, '#tracks/' + t.id).html;
    ok('P5 track ' + t.id + ' shows its lessons in track order', [...h.split('<h2>Lessons and Missions, in order</h2>')[1].split('</section>')[0].matchAll(/href="#lesson\/([a-z0-9-]+)"/g)].map(m => m[1]).join() === t.lessons.filter(s => idx.bySlug[s].doc).join());
    ok('P5 track ' + t.id + ' says who it is for, the first job, what it lacks, the project and the extras', t.start.concat([t.job, t.lacks, t.project.note], t.extras.map(x => x.note), t.moved.map(x => x.note)).every(x => h.indexOf(App.esc(x)) >= 0) && t.extras.every(x => x.lessons.concat(x.needs).every(s => h.indexOf(App.esc(idx.bySlug[s].title)) >= 0)));
    ok('P5 track ' + t.id + ' names what the learner can do', t.abilities.length >= 3 && t.abilities.every(a => h.indexOf(App.esc(a.can)) >= 0));
    const rows = (h.match(/<li class="(read)?"><span class="tick"/g) || []).length;
    ok('P5 track ' + t.id + ' lists every lesson once', rows === t.lessons.length);
    ok('P5 track ' + t.id + ' links or badges each lesson', t.lessons.every(s => idx.bySlug[s].doc ? h.indexOf('href="#lesson/' + s + '"') >= 0 : true));
    ok('P5 track ' + t.id + ' shows kept Missions', t.missions.filter(m => m.keep).every(m => !idx.byModule[m.module].mission.doc || h.indexOf('href="#mission/' + m.module + '"') >= 0));
    ok('P5 track ' + t.id + ' shows each skipped note', t.skipped.every(x => h.indexOf(App.esc(x.note)) >= 0));
    ok('P5 track ' + t.id + ' hours from minutes', h.indexOf('about ' + (Math.round(t.minutes / 6) / 10) + ' hours') >= 0);
  }
  ok('P5 unknown track is not found', App.parseRoute(idx, '#tracks/nope').view === 'notfound');
  const S = C.secplus, sh = App.renderRoute(c0, '#secplus').html, items = [];
  S.objectives.forEach(o => o.items.forEach(it => items.push(it)));
  ok('P5 map shows every item', items.length === 201 && items.every(it => sh.indexOf('<td>' + it.number + '</td>') >= 0));
  const gapSec = sh.split('<h2>Gaps</h2>')[1].split('</section>')[0];
  ok('P5 gaps table has one row per partial or none item', (gapSec.match(/<tr><td>/g) || []).length === S.summary.partial + S.summary.none);
  ok('P5 map summary counts', sh.indexOf('<b>' + S.summary.full + '</b> full') >= 0 && sh.indexOf('<b>' + S.summary.none + '</b> not covered') >= 0);
  ok('P5 map says it is not CompTIA material and names SY0-701', sh.indexOf('not CompTIA material') >= 0 && sh.indexOf('SY0-701') >= 0);
})();
// December 23, 2026 (seven UX changes): the followed track, Mission status, module steps, the way on after a Mission,
// the folding parts with their goals, and the flashcard deck. A release may hold only some modules, so what is expected
// is worked out from the pages this copy has; on the full course that is every lesson and every Mission.
(function () {
  const E = App.emptyProgress(), page = (p, r) => App.renderRoute({ idx, A, progress: p, ui: {}, pc: null, now: 0 }, '#' + r).html;
  const pager = h => (h.match(/<nav class="pager"[\s\S]*?<\/nav>/) || [''])[0], unesc = s => s.replace(/&#39;/g, "'").replace(/&amp;/g, '&');
  const readAll = (p, ls) => ls.reduce((a, l) => App.setRead(a, l.slug, true), p);
  const handIn = (p, n) => App.handInLatest(App.startAttempt(p, n, null, '2026-12-23T10:00:00.000Z'), n, '2026-12-23T12:00:00.000Z');
  // 1. the track
  const first = idx.lessons.filter(l => l.doc)[0];
  for (const t of C.tracks) {
    const p0 = App.setSetting(E, 'track', t.id), tr = App.trackOf(idx, p0);
    ok('UX track ' + t.id + ': kept by clean, export, import and other changes', tr && tr.id === t.id && App.cleanProgress(p0, idx).settings.track === t.id &&
      App.importProgress(App.exportProgress(p0), idx).progress.settings.track === t.id && App.setSetting(App.setRead(p0, s0, true), 'theme', 'light').settings.track === t.id);
    let p = p0; const walked = [], stray = [], wrongNext = [], here = t.lessons.filter(s => idx.bySlug[s].doc);
    for (let i = 0; i < t.lessons.length; i++) {
      if (!idx.bySlug[t.lessons[i]].doc) continue;
      const n = App.nextLesson(idx, p); walked.push(n && n.slug);
      const out1 = (pager(page(p, 'lesson/' + t.lessons[i])).match(/href="#[^"]+"[^>]*>/g) || []).map(x => /#([^"]+)/.exec(x)[1]).pop();
      const cur = idx.bySlug[t.lessons[i]], nx = idx.bySlug[t.lessons[i + 1]];
      if (/^lesson\//.test(out1) && t.lessons.indexOf(out1.slice(7)) < 0) stray.push(cur.number + ' -> ' + out1);
      const keeps = t.missions.some(m => m.keep && m.module === cur.module.number) && cur.module.mission.doc;
      const last = !t.lessons.slice(i + 1).some(s => idx.bySlug[s].module === cur.module);   // the test and the Mission follow the track's last lesson of its module
      // MF-74: the module test first, except when the track teaches under half of its questions
      const mq = cur.module.test || [], test = mq.length > 0 && mq.filter(x => t.lessons.indexOf(x.lesson) >= 0).length * 2 >= mq.length, end = pager(page(p, 'lesson/' + t.lessons[i]));
      if (keeps && last && end.indexOf('href="#mission/' + cur.module.number + '"') < 0) wrongNext.push(cur.number + ' has no Mission button');
      if (keeps && last && mq.length && end.indexOf('href="#module/' + cur.module.number + '/test"') < 0) wrongNext.push(cur.number + ' has no test button');
      if (!keeps && last && test && nx && nx.doc && end.indexOf('href="#lesson/' + nx.slug + '" class="btn"') < 0) wrongNext.push(cur.number + ' has no next lesson beside the test');
      const want = nx && nx.doc && !last ? 'lesson/' + nx.slug : !keeps && last && test ? 'module/' + cur.module.number + '/test' : keeps && last ? (test ? 'module/' + cur.module.number + '/test' : 'mission/' + cur.module.number) : nx && nx.doc ? 'lesson/' + nx.slug : 'tracks/' + t.id;
      if (out1 !== want) wrongNext.push(cur.number + ' -> ' + out1 + ', not ' + want);
      p = App.setRead(p, t.lessons[i], true);
    }
    ok('UX track ' + t.id + ': Continue walks the track in order, then ends', walked.join() === here.join() && App.nextLesson(idx, p) === null);
    ok('UX track ' + t.id + ': no next button leaves the track' + stray.slice(0, 2).join('; '), !stray.length);
    ok('UX track ' + t.id + ': every next button is the next step ' + wrongNext.slice(0, 2).join('; '), !wrongNext.length);
    ok('UX track ' + t.id + ': roadmap counts the track and offers the whole course', page(p, 'home').indexOf('<b>' + here.length + ' / ' + t.count + '</b> track lessons read') >= 0 && /data-track="all"/.test(page(p, 'home')));
    for (const m of t.missions.filter(x => x.keep)) {
      const after = App.moduleBeside(idx, p0, m.module, 1);
      ok('UX track ' + t.id + ': after Mission ' + m.module + ' comes a module of the track', !after || t.lessons.some(s => idx.bySlug[s].module.number === after.number));
    }
  }
  // January 1, 2027: the button that leaves Module 0 out, for the track that has it, and the way back
  for (const t of C.tracks) {
    const p0 = App.setSetting(E, 'track', t.id), pOut = App.setSetting(p0, 'm0', 'out'), tr = App.trackOf(idx, p0), lite = App.trackOf(idx, pOut), has = !!tr.modules['0'], h = page(pOut, 'tracks/' + t.id);
    ok('TRACK ' + t.id + ': Module 0 can be left out and taken back', has === t.lessons.some(s => idx.bySlug[s].module.number === '0') && (has ? !lite.modules['0'] && !lite.kept['0'] && lite.lessons.length === tr.lessons.length - idx.byModule['0'].lessons.length &&
      /data-m0="out"/.test(page(p0, 'tracks/' + t.id)) && /data-m0="in"/.test(h) && !/data-m0/.test(page(E, 'tracks/' + t.id)) : lite === tr && !/data-m0/.test(h)) && App.trackOf(idx, App.setSetting(pOut, 'm0', 'in')) === tr);
    ok('TRACK ' + t.id + ': the choice survives export, import and an older copy', App.importProgress(App.exportProgress(pOut), idx).progress.settings.m0 === 'out' && App.trackOf(idx, App.mergeProgress(App.setSetting(pOut, 'm0', 'in'), pOut)) === tr);
    ok('TRACK ' + t.id + ': modules follow the order of the track', tr.order.every((m, i) => !i || tr.last[tr.order[i - 1].number] < tr.last[m.number]) && tr.order.length === Object.keys(tr.modules).length);
    // What a lesson of the track names and the track skips is marked as the marks file says
    const bad = [];
    for (const s of t.lessons.filter(x => idx.bySlug[x].doc)) {
      const sec = (page(p0, 'lesson/' + s).split('<h2>Before you start</h2>')[1] || '').split('</section>')[0], seen = {};
      const [top] = sec.split('<strong>If you have not read one of these'), row = C.marks[s] || {};
      for (const m of top.matchAll(/href="#lesson\/([a-z0-9-]+)"[^>]*>[\s\S]*?<\/a>( <span class="track-skip">\(not in your track(; [^)]*)?\)<\/span>)?/g)) {
        const want = tr.set[m[1]] || seen[m[1]] ? undefined : row[m[1]] === 'recall' ? '; the reminder below is enough' : '; helpful, not needed';
        if (m[3] !== want || !want !== !m[2]) bad.push(s + ' -> ' + m[1]);
        if (!tr.set[m[1]]) seen[m[1]] = true;
      }
    }
    ok('TRACK ' + t.id + ': skipped lessons are marked under Before you start ' + bad.slice(0, 3).join('; '), !bad.length);
  }
  ok('TRACK a page shows no track notes without a track', page(E, 'lesson/' + s0).indexOf('track-skip') < 0);
  // MF-228: the SC-200 map lists the lessons outside the track that aims at it
  {
    const t = C.tracks.find(x => x.extras.some(e => e.exam === 'sc200')), S = (C.exammaps || {}).sc200, h = t && S ? page(E, 'exam/sc200') : '', card = (h.split('id="beyond-track"')[1] || '').split('</section>')[0];
    const named = new Set(S ? S.objectives.flatMap(o => o.items.flatMap(it => it.sections.map(x => x.lesson))) : []), out = idx.lessons.filter(l => named.has(l.slug) && t.lessons.indexOf(l.slug) < 0);
    ok('TRACK the SC-200 map lists the lessons beyond its track', !S || (out.length > 0 && (card.match(/<li>/g) || []).length >= out.length && out.every(l => card.indexOf(App.esc(l.title)) >= 0)));
  }
  const off = App.setSetting(App.setSetting(E, 'track', 'soc'), 'track', 'all');
  ok('UX leaving a track: whole course again, and an older copy with the track does not bring it back', App.trackOf(idx, off) === null && App.nextLesson(idx, off).slug === first.slug &&
    App.trackOf(idx, App.mergeProgress(off, App.setSetting(E, 'track', 'soc'))) === null && App.trackOf(idx, App.mergeProgress(E, App.setSetting(E, 'track', 'soc'))).id === 'soc');
  ok('UX a track this course does not have is dropped', !App.cleanProgress({ version: 4, lessons: {}, settings: { track: 'nope' } }, idx).settings && !App.cleanSettings({ track: '<b>' }) && App.trackOf(idx, { version: 4, lessons: {}, modules: {}, settings: { track: 'constructor' } }) === null);
  ok('UX roadmap marks Missions the track leaves out', C.tracks.every(t => { const h = page(App.setSetting(E, 'track', t.id), 'home'); return t.missions.every(x => { const row = (h.match(new RegExp('<li class="mission-row">(?:(?!</li>)[\\s\\S])*#mission/' + x.module + '"[\\s\\S]*?</li>')) || [''])[0]; const inT = App.trackOf(idx, App.setSetting(E, 'track', t.id)).modules[x.module]; return !inT || (row.indexOf('not in your track') >= 0) === !x.keep; }); }));
  const outsider = idx.lessons.filter(l => l.doc && C.tracks[0].lessons.indexOf(l.slug) < 0)[0];
  ok('UX a lesson outside the track says so', !outsider || page(App.setSetting(E, 'track', C.tracks[0].id), 'lesson/' + outsider.slug).indexOf('This lesson is not in your') >= 0);
  // 3. Mission status
  const m1 = idx.byModule['1'], pillOf = p => (App.moduleState(idx, p, m1).pill || [''])[0], done = readAll(E, m1.lessons), both = 'Lessons read, Mission handed in' + (App.moduleBlock(idx, '1') ? ', test not taken' : '');   // a release of one module has no module test
  ok('UX module pill: open, handed in, complete only with both', pillOf(E) === '' && pillOf(done) === 'Lessons done, Mission open' && pillOf(handIn(E, '1')) === 'Mission handed in' && pillOf(handIn(done, '1')) === both &&
    (!App.moduleBlock(idx, '1') || pillOf(App.setTestScore(App.setTestScore(handIn(done, '1'), '1', 86, '2026-12-01T10:00:00.000Z'), '1', 36, '2026-12-02T10:00:00.000Z')) === 'Lessons read, Mission handed in, test last 36% on ' + App.dayOf('2026-12-02T10:00:00.000Z') + ', best 86%') &&
    pillOf(App.startAttempt(done, '1', null, '2026-12-23T10:00:00.000Z')) === 'Lessons done, Mission open');
  ok('UX roadmap shows the Mission status', page(handIn(done, '1'), 'home').indexOf('>' + both + '</span>') >= 0 && !/>[^<]*\bcomplete\b/i.test(page(handIn(done, '1'), 'home')) && /handed in 2026-12-23/.test(page(handIn(E, '1'), 'home')) && page(E, 'home').indexOf('>Lessons read, ') < 0);
  // 2 and 4. module steps and the way on, for every module
  idx.modules.forEach((m, i) => {
    const h = page(E, 'module/' + m.number), steps = (h.match(/<span class="stepno">(\d+)\.<\/span>/g) || []).map(x => Number(/(\d+)\./.exec(x)[1]));
    const cp = !!(idx.checkpointAfter || {})[m.number], want = 2 + (App.moduleBlock(idx, m.number) ? 1 : 0) + (C.cases || []).filter(c => c.module === m.number).length + (cp ? 1 : 0);
    ok('UX module ' + m.number + ': steps numbered 1 to ' + want + ', the test closed at first', steps.join() === Array.from({ length: want }, (_, k) => k + 1).join() && /id="module-test">/.test(h) === !!App.moduleBlock(idx, m.number) && /id="lessons" data-open>/.test(h) && /id="mission" data-open>/.test(h) && (!cp || /id="checkpoint" data-open>/.test(h)));
    if (!m.mission.doc) return; // not in this release
    if (!m.lessons.every(l => l.doc)) ok('UX module ' + m.number + ': no Next pill on a lesson this release does not have', m.lessons.some(l => l.doc) || !/class="badge next"/.test(h));
    else ok('UX module ' + m.number + ': one Next pill, on its first lesson', (h.match(/class="badge next"/g) || []).length === 1 && h.indexOf('badge next') > h.indexOf('#lesson/' + m.lessons[0].slug) && h.indexOf('badge next') < h.indexOf('#lesson/' + m.lessons[1].slug));
    const items = App.handinItems(A.docs[m.mission.doc].text);
    ok('UX module ' + m.number + ': lists what the Mission asks for', items.length > 0 && items.every(it => h.indexOf('<li>' + App.esc(it.label) + '</li>') >= 0));
    const nx = idx.modules[i + 1], pv = idx.modules[i - 1], mp = pager(page(E, 'mission/' + m.number)), prim = (mp.match(/<a [^>]*btn primary[^>]*>[^<]*/g) || []);
    ok('UX module ' + m.number + ': previous and next module buttons', pager(h).indexOf(pv ? '#module/' + pv.number + '"' : '#home"') >= 0 && pager(h).indexOf(nx ? '#module/' + nx.number + '"' : '#home"') >= 0);
    ok('UX Mission ' + m.number + ': the main button goes to the next module, Portfolio kept', prim.length === 1 && prim[0].indexOf(nx ? '#module/' + nx.number + '"' : '#portfolio"') >= 0 && mp.indexOf('#portfolio"') >= 0 && (!cp || mp.indexOf('#checkpoint/') >= 0));
  });
  // 5. parts
  const h0 = page(E, 'home'), openPart = h => Number((/id="part-(\d+)"[^>]* open>/.exec(h) || [])[1]);
  const partOf = p => { const n = App.nextLesson(idx, p); return n ? C.parts.findIndex(x => x.title === n.module.part) + 1 : 1; };
  ok('UX every part has a goal line and folds; the current one is open', C.parts.every(x => App.PART_GOALS[x.title] && unesc(h0).indexOf(App.PART_GOALS[x.title]) >= 0) && Object.keys(App.PART_GOALS).length === C.parts.length &&
    (h0.match(/<details class="part"/g) || []).length === C.parts.length && (h0.match(/<details class="part"[^>]* open>/g) || []).length === 1 && openPart(h0) === partOf(E) && (h0.match(/data-target="part-\d+"/g) || []).length === C.parts.length);
  const p2 = readAll(E, C.parts[0].modules.concat(C.parts[1].modules).reduce((a, m) => a.concat(idx.byModule[m.number].lessons), []));
  ok('UX the open part follows the next lesson', openPart(page(p2, 'home')) === partOf(p2) && (partOf(p2) === 3 || idx.lessons.some(l => !l.doc)));
  // 6. flashcards
  ok('UX flashcards: the module opened last, else the next lesson\'s', App.defaultDeck(idx, E, '5') === (App.deckFor(idx, '5').length ? '5' : 'all') && App.defaultDeck(idx, E, null) === first.module.number && App.defaultDeck(idx, readAll(E, idx.lessons), null) === 'all');
  // 7. menu
  ok('UX menu groups hold the eleven pages once', App.NAV.length === 11 && new Set(App.NAV.map(x => x[0])).size === 11 && App.NAV.every(x => App.parseRoute(idx, '#' + x[0]).view !== 'notfound' && App.navKey(App.parseRoute(idx, '#' + x[0])) === x[0]) && App.NAV_GROUPS.map(g => g[0]).join() === 'Learn,Practice,My work,Reference');
})();
// January 1, 2027 (audit R-17, MF-167): a learner can start and go on. What is expected is worked out from this copy's
// pages, so a release with some modules passes too.
(function () {
  const E = App.emptyProgress(), at = (p, r, pc1) => App.renderRoute({ idx, A, progress: p, ui: {}, pc: pc1 || null, now: Date.parse('2026-12-30T00:00:00Z') }, '#' + r).html;
  const T = h => '2026-12-' + h + 'T10:00:00.000Z', readAll = (p, ls) => ls.filter(l => l.doc).reduce((a, l) => App.setRead(a, l.slug, true), p);
  const handIn = (p, n) => App.handInLatest(App.startAttempt(p, n, null, T('23')), n, T('24')), aside = (p, n) => App.setAside(p, n, true, T('25'));
  const main = h => [...h.split('</header>')[0].split('class="stats"')[0].matchAll(/<(a|span|button)([^>]*class="btn primary"[^>]*|[^>]*class="btn"[^>]*)>/g)];
  const mainOf = h => { const a = [...h.matchAll(/<a href="#([^"]+)" class="btn primary">([^<]*)</g)]; return a.length ? [a[0][1], a[0][2]] : null; };
  const full = idx.lessons.every(l => l.doc) && idx.modules.every(m => m.mission.doc);
  // MF-73: exam maps
  const ex = at(E, 'exams'), maps = [['secplus', C.secplus]].concat(Object.keys(C.exammaps || {}).map(k => ['exam/' + k, C.exammaps[k]]));
  ok('R17 Exam maps lists each map with its code, the date read and the coverage', maps.length === 3 && maps.every(([r, S]) => { const c = (ex.split('class="card exam-card"').find(x => x.indexOf('href="#' + r + '"') >= 0) || ''); return c.indexOf(S.exam) > 0 && c.indexOf(S.read) > 0 && c.indexOf('Of ' + S.summary.items + ' items') > 0 && c.indexOf('<b>' + S.summary.full + '</b>') > 0 && c.indexOf('<b>' + S.summary.partial + '</b>') > 0 && c.indexOf('<b>' + S.summary.none + '</b>') > 0; }));
  ok('R17 the menu is marked on every map page, and #secplus still opens its map', ['exams'].concat(maps.map(x => x[0])).every(r => App.navKey(App.parseRoute(idx, '#' + r)) === 'exams') && at(E, 'secplus').indexOf('Security+ SY0-801 objectives and this course') > 0 && App.titleFor(idx, App.parseRoute(idx, '#exam/sc200')).indexOf('SC-200') > 0);
  const found = q => App.searchCourse(idx, q, 50).pages.map(x => x.route), firstLink = q => (/<section class="card[\s\S]*?href="#([^"]+)"/.exec(at(E, 'search/' + encodeURIComponent(q))) || [])[1];
  const want = { 'SC-200': 'exam/sc200', 'sc200': 'exam/sc200', 'CySA': 'exam/cysa', 'CySA+': 'exam/cysa', 'CS0-004': 'exam/cysa', 'SY0-801': 'secplus', 'SY0-701': 'secplus', 'Security+': 'secplus', 'flashcards': 'flashcards', 'lab setup': 'lab', 'role tracks': 'tracks', 'exam map': 'secplus', 'backup': 'progress', 'sec+': 'secplus', 'module test': 'home', 'quiz': 'home' };
  Object.keys(want).forEach(q => ok('R17 search "' + q + '" shows ' + want[q] + ' first', found(q)[0] === want[q] && firstLink(q) === want[q]));
  ok('R17 search "test" finds a page about the tests', found('test').indexOf('home') >= 0 && found('tests').indexOf('home') >= 0);
  ok('R17 search finds each track by name', C.tracks.every(t => found(t.title).indexOf('tracks/' + t.id) >= 0));
  ok('R17 search: a word that no page has shows no app page', !found('zzqqxx').length && !/Pages in the app/.test(at(E, 'search/phishing')) && /No matches/.test(at(E, 'search/zzqqxx')));
  // MF-246
  ok('R17 the menu opens the page on being stuck', App.parseRoute(idx, '#stuck').arg === App.STUCK_DOC && App.navKey(App.parseRoute(idx, '#doc/' + encodeURIComponent(App.STUCK_DOC))) === 'stuck');
  // MF-93: seeds
  for (const m of idx.modules.filter(x => x.mission.doc)) {
    const n = m.number, h0 = at(E, 'mission/' + n), head = h => h.split('</header>')[0], p1 = App.startAttempt(E, n, 123456, T('23')), h1 = head(at(p1, 'mission/' + n)), opt = n === '14' ? 'SEED=123456' : '--seed 123456';
    if (!m.mission.seeded) { ok('R17 Mission ' + n + ' has no seed and no seed line', !/my-seed|copy-seed/.test(h0 + h1)); continue; }
    ok('R17 Mission ' + n + ': the head offers a seed, then shows it with the option its commands use', /id="my-seed"[\s\S]*data-action="mission-start"/.test(head(h0)) && h1.indexOf('seed <b>123456</b>') > 0 && h1.indexOf('data-copy="' + opt + '"') > 0 && h1.indexOf('<code>' + opt + '</code>') > 0 && !/data-action="mission-start"/.test(h1));
    ok('R17 Mission ' + n + ': the head names the worked example', head(h0).split('seed ' + App.WORKED_SEED[n] + ',').length + head(h0).split('Seed ' + App.WORKED_SEED[n] + ' is').length === 3);
    const txt = A.docs[m.mission.doc].text;   // the form of the option and the worked seed are the ones in this Mission's own commands
    ok('R17 Mission ' + n + ': its commands take the option as printed', n === '14' ? /^\s*SEED=8\b/m.test(txt) && /make --seed "\$SEED"/.test(txt) : new RegExp('python3 mission' + n + '\\.py make +--seed ' + App.WORKED_SEED[n] + '(?!\\d)').test(txt));
    ok('R17 Mission ' + n + ': a handed-in attempt offers a new one', /handed in<\/span>[\s\S]*data-action="mission-start"/.test(head(at(App.handInLatest(p1, n, T('24')), 'mission/' + n))));
  }
  ok('R17 every Mission lists the attempt card among its section buttons', idx.modules.filter(m => m.mission.doc).every(m => { const h = at(E, 'mission/' + m.number); return (h.match(/data-target="my-attempts"/g) || []).length === 2 && h.indexOf('id="my-attempts"') > 0; }));
  // MF-74: the module test at the end of a module
  for (const m of idx.modules.filter(x => x.mission.doc && App.moduleBlock(idx, x.number) && x.lessons.every(l => l.doc))) {
    const n = m.number, last = m.lessons[m.lessons.length - 1].slug, pg = p => (at(p, 'lesson/' + last).match(/<nav class="pager"[\s\S]*?<\/nav>/) || [''])[0], r = App.parseRoute(idx, '#module/' + n + '/test'), taken = App.setTestScore(E, n, 70, T('20'));
    ok('R17 module ' + n + ': the test is the main button after the last lesson, the Mission is beside it', new RegExp('href="#module/' + n + '/test" class="btn primary"').test(pg(E)) && new RegExp('href="#mission/' + n + '" class="btn"').test(pg(E)));
    ok('R17 module ' + n + ': once the test is taken the Mission is the main button', new RegExp('href="#mission/' + n + '" class="btn primary"').test(pg(taken)) && new RegExp('href="#module/' + n + '/test" class="btn">Module test, best 70%').test(pg(taken)));
    ok('R17 module ' + n + ': the address of the test names its card, and the Mission page tells its state', r.view === 'module' && r.arg === n && r.at.id === 'module-test' && at(E, 'module/' + n + '/test').indexOf('id="module-test"') > 0 && /Module test: not taken\. <a href="#module\/[^"]+\/test"/.test(at(E, 'mission/' + n)) && /Module test: best 70%\. <a /.test(at(taken, 'mission/' + n)));
  }
  // MF-67: a module set aside
  const m0 = idx.byModule['0'], m1 = idx.byModule['1'], a0 = aside(E, '0'), reload = p => App.cleanProgress(JSON.parse(JSON.stringify(p)), idx);
  if (m0.lessons.every(l => l.doc) && m1.lessons.length > 3 && m1.lessons.every(l => l.doc)) {
    const p = readAll(a0, m1.lessons.slice(0, 3)), h = at(p, 'home'), mo = at(a0, 'module/0');
    ok('R17 Module 0 set aside and 1.1 to 1.3 read: Continue names Lesson 1.4', App.nextLesson(idx, p).number === '1.4' && mainOf(h)[0] === 'lesson/' + m1.lessons[3].slug && /Continue: Lesson 1\.4/.test(mainOf(h)[1]));
    ok('R17 set aside: no lesson is read, never complete, badge "set aside", an undo on the page', /<b>0 \/ /.test(at(a0, 'home')) && at(a0, 'home').indexOf('>set aside</span>') > 0 && m0.lessons.every(l => !App.isRead(a0, l.slug)) && /data-action="aside" data-on="0"/.test(mo) && !/data-on="1"/.test(mo));
    const everything = aside(handIn(readAll(E, m0.lessons), '0'), '0');
    ok('R17 set aside wins over done in the badge, and the read count stays', App.moduleState(idx, everything, m0).pill[0] === 'set aside' && App.moduleState(idx, everything, m0).complete === false && App.moduleStats(m0, everything).read === m0.lessons.length);
    const back = App.setAside(a0, '0', false, T('26'));
    ok('R17 undo brings Module 0 back, also when the clock was set back', App.nextLesson(idx, back).slug === m0.lessons[0].slug && App.nextLesson(idx, App.setAside(a0, '0', false, T('01'))).slug === m0.lessons[0].slug && /data-on="1"/.test(at(back, 'module/0')));
    ok('R17 the Module 0 page links to Module 1', /start at <a href="#module\/1">Module 1<\/a>/.test(at(E, 'module/0')));
    ok('R17 the progress page does not count a module set aside as left', /1 module you set aside is not counted here/.test(at(a0, 'progress')) && at(a0, 'progress').indexOf('set aside</span></th>') > 0);
    ok('R17 after a Mission the way on passes over modules set aside', App.nextModule(idx, aside(E, '1'), '0').number === '2' && App.nextModule(idx, E, '0').number === '1');
    // the other switch, settings.m0
    const t = C.tracks.find(x => x.lessons.some(s => idx.bySlug[s].module === m0)), tp = t && readAll(App.setSetting(E, 'track', t.id), t.lessons.map(s => idx.bySlug[s]).filter(l => l.module !== m0).slice(0, -1));   // left: Module 0 and one more lesson
    if (t) {
      const A0 = aside(tp, '0'), put = App.setM0(A0, 'in', T('27')), undone = App.setAside(App.setM0(A0, 'out', T('26')), '0', false, T('27'));
      ok('R17 track with Module 0: set aside passes over it, and the track page offers to put it back', App.nextLesson(idx, A0).module !== m0 && /data-m0="in"/.test(at(A0, 'tracks/' + t.id)) && at(A0, 'home').indexOf('/ ' + t.lessons.length + '</b>') > 0);
      ok('R17 the two switches never contradict each other', !App.isAside(put, '0') && App.nextLesson(idx, put).module === m0 && !App.isAside(undone, '0') && App.nextLesson(idx, undone).module === m0 && undone.settings.m0 === 'in' && /data-m0="out"/.test(at(undone, 'tracks/' + t.id)));
    }
  }
  const junk = [{ on: 5 }, { off: T('01') }, 'x', [], null, { on: 'soon' }].map(x => App.cleanProgress({ version: 4, lessons: {}, modules: { 0: { aside: x } } }, idx).modules['0']);
  ok('R17 junk in aside is dropped', junk.every(x => x === undefined));
  // MF-69: every state of the home page and of a followed track has a main button that leads somewhere
  const caseAnswers = { 0: '3', 1: 'a', 2: 'b', 3: 'c', 4: 'd', 5: 'e' };
  const handCase = (p, id) => App.submitBlock(idx, p, {}, 'u|' + id, caseAnswers, T('22')).progress;
  const ready = (p, g) => App.setWriteupReady(App.setWriteupField(p, g, 'result', 'x'), g, '2026-12-30');
  const good = (p, tr) => ['home'].concat(tr ? ['tracks/' + tr] : []).map(r => { const h = at(p, r), b = mainOf(h), head = h.split('class="stats"')[0].split('</header>')[0]; return !b ? r + ' has no main button' : App.parseRoute(idx, '#' + b[0].replace(/&amp;/g, '&')).view === 'notfound' ? r + ' leads to ' + b[0] : /<span class="btn/.test(head) ? r + ' has a dead button' : b[0] === App.nextStep(idx, p).main[0] ? '' : r + ' shows another step'; }).filter(Boolean).join('; ');
  for (const id of [null].concat(C.tracks.map(t => t.id))) {
    let p = id ? App.setSetting(E, 'track', id) : E, steps = 0, bad = '', kinds = [], order = [];
    const limit = idx.lessons.length + 2 * idx.modules.length + 20, tk = App.trackOf(idx, p), taken = [], solved = [];
    const tests = idx.modules.filter(m => (m.test || []).length && (!tk || (tk.modules[m.number] && m.test.filter(x => tk.set[x.lesson]).length * 2 >= m.test.length)) && m.lessons.some(l => !tk || tk.set[l.slug])).map(m => m.number);
    for (; steps < limit; steps++) {
      const s = App.nextStep(idx, p); if (kinds[kinds.length - 1] !== s.kind) kinds.push(s.kind);
      if (steps % 7 === 0 || s.kind !== 'lesson') bad = bad || good(p, id);
      const beside = s.kind === 'portfolio' || s.kind === 'done' ? [s.also, s.more].find(x => x && /^module\/.*\/test$/.test(x[0])) : null;   // the test of a last module whose Mission the track does not keep
      if (beside) { const n = beside[0].split('/')[1]; taken.push(n); p = App.setTestScore(p, n, 80, T('22')); continue; }
      if (s.kind === 'done') break;
      if (s.kind === 'lesson') p = App.setRead(p, s.lesson.slug, true);
      else if (s.kind === 'test') { taken.push(s.module.number); if (s.main[0] !== 'module/' + s.module.number + '/test' || !s.also || (s.lesson && ![s.also, s.more].some(x => x && x[0] === 'lesson/' + s.lesson.slug)) || (App.missionStatus(p, s.module.number).state !== 'handed in' && (!tk || tk.kept[s.module.number]) && s.also[0] !== 'mission/' + s.module.number)) bad = bad || 'wrong buttons at the test of ' + s.module.number; p = App.setTestScore(p, s.module.number, 80, T('22')); }
      else if (s.kind === 'mission') { order.push(s.module.number); if (s.lesson && (!s.also || s.also[0] !== 'lesson/' + s.lesson.slug)) bad = bad || 'no next lesson beside Mission ' + s.module.number; p = handIn(p, s.module.number); }
      else if (s.kind === 'case') { const id2 = s.main[0].slice(5); solved.push(id2); if (!s.also || s.also[0] !== 'lesson/' + s.lesson.slug) bad = bad || 'no next lesson beside case ' + id2; p = handCase(p, id2); }
      else p = ready(p, s.goal.number);
    }
    const tr = App.trackOf(idx, p), keep = idx.modules.filter(m => m.mission.doc && (!tr || tr.kept[m.number])).map(m => m.number);
    ok('R17 ' + (id || 'whole course') + ': following the main button ends at "done" ' + bad, !bad && steps < limit && kinds[kinds.length - 1] === 'done');
    ok('R17 ' + (id || 'whole course') + ': it offers each Mission of the route once ' + order.join(), order.slice().sort().join() === keep.slice().sort().join());
    ok('R23 ' + (id || 'whole course') + ': it offers each case of the route once ' + solved.join(), solved.slice().sort().join() === (C.cases || []).filter(c => !id || c.tracks[id]).map(c => c.id).sort().join());
    ok('R17 ' + (id || 'whole course') + ': it offers each test once whose questions the route teaches, none else ' + taken.join(), taken.slice().sort().join() === tests.slice().sort().join());
    ok('R17 ' + (id || 'whole course') + ': no optional lesson was needed, and the note names them', idx.lessons.every(l => !l.optional || !App.isRead(p, l.slug)) && (!!id || !idx.lessons.some(l => l.optional && l.doc) || /optional lessons still unread, the first is/.test(at(p, 'home'))));
    ok('R17 ' + (id || 'whole course') + ': at the end it says so', /You are done:/.test(at(p, 'home')) && mainOf(at(p, 'home'))[0] === 'portfolio');
    const base = id ? App.setSetting(E, 'track', id) : E, allRead = readAll(base, tr ? tr.lessons : idx.lessons), sA = App.nextStep(idx, allRead);
    const sB = App.nextStep(idx, tests.reduce((a, n) => App.setTestScore(a, n, 80, T('22')), allRead));
    ok('R17 ' + (id || 'whole course') + ': all lessons read, the test and the Mission of the first open Mission are the buttons', !keep.length || (tests.indexOf(sA.module.number) >= 0 ? sA.kind === 'test' && sA.also[0] === 'mission/' + sA.module.number : sA.kind === 'mission') && sA.module.number === sB.module.number);
    ok('R17 ' + (id || 'whole course') + ': all lessons read and tests taken, the first open Mission is the main button', !good(allRead, id) && (!keep.length || (sB.kind === 'mission' && sB.module.number === (tr ? tr.order.map(m => m.number).filter(n => keep.indexOf(n) >= 0) : keep)[0])));
    // the same way for a learner who never takes a test: the second button at a test, the main one everywhere else
    let q = base, seen = 0, n = 0, wrong = '';
    for (; n < limit; n++) {
      const s = App.nextStep(idx, q); wrong = wrong || good(q, id); if (s.kind === 'done') break;
      const go = s.kind === 'test' ? s.also[0] : s.main[0];
      if (s.kind === 'test') { seen++; if (go.indexOf('module/') === 0) wrong = wrong || 'nothing but the test at ' + s.main[0]; }
      q = go.indexOf('lesson/') === 0 ? App.setRead(q, go.slice(7), true) : go.indexOf('mission/') === 0 ? handIn(q, go.slice(8)) : go.indexOf('case/') === 0 ? handCase(q, go.slice(5)) : ready(q, s.goal.number);
    }
    const noT = tests.length, hN = at(q, 'home');
    ok('R17 ' + (id || 'whole course') + ': a learner who takes no test reaches the end too, and the end names the tests ' + wrong, !wrong && n < limit && (!noT || (seen >= noT - 1 && hN.indexOf((noT === 1 ? 'One module test is' : noT + ' module tests are') + ' not taken: <a href="#module/' + tests[0] + '/test">') > 0 && !/You are done:/.test(hN))));
    const allAside = idx.modules.reduce((q, m) => aside(q, m.number), base);
    ok('R17 ' + (id || 'whole course') + ': everything set aside still has a main button', !good(allAside, id) && !/class="bar"[^>]*NaN/.test(at(allAside, 'home')) && at(allAside, 'progress').indexOf('nothing.') > 0);
  }
  if (full) {
    const r0 = readAll(E, m0.lessons), hr = at(r0, 'home'), d0 = App.setTestScore(r0, '0', 80, T('20')), h = at(d0, 'home'), s = App.nextStep(idx, d0);
    ok('R17 Module 0 read, no test taken: the test first, Mission 0 and Lesson 1.1 beside it, as on the last lesson', mainOf(hr)[0] === 'module/0/test' && hr.indexOf('<a href="#mission/0" class="btn">Mission 0<') > 0 && hr.indexOf('<a href="#lesson/' + m1.lessons[0].slug + '" class="btn">Next lesson: Lesson 1.1') > 0 && at(r0, 'lesson/' + m0.lessons[m0.lessons.length - 1].slug).indexOf('href="#module/0/test" class="btn primary"') > 0);
    // a module that ends in optional lessons: its last needed lesson has the test, the optional one beside it
    const tail = idx.modules.map(m => [m, m.lessons.map(l => idx.bySlug[l.slug])]).filter(([, ls]) => ls[ls.length - 1].optional), pager = (p, l) => (at(p, 'lesson/' + l.slug).match(/<nav class="pager"[\s\S]*?<\/nav>/) || [''])[0];
    ok('R17 the last needed lesson before optional ones offers the test, and the Mission once it is taken: ' + tail.map(x => x[0].number).join(), tail.length >= 10 && tail.every(([m, ls]) => { const i = ls.length - 1 - ls.slice().reverse().findIndex(l => !l.optional), a = pager(E, ls[i]), b = pager(App.setTestScore(E, m.number, 70, T('20')), ls[i]), side = 'href="#lesson/' + ls[i + 1].slug + '" class="btn">Optional: Lesson ' + ls[i + 1].number;
      return [a, b].every(x => x.indexOf(side) > 0) && a.indexOf('href="#module/' + m.number + '/test" class="btn primary"') > 0 && a.indexOf('href="#mission/' + m.number + '" class="btn"') > 0 && b.indexOf('href="#mission/' + m.number + '" class="btn primary"') > 0 && pager(E, ls[i - 1]).indexOf('/test"') < 0; }));
    ok('R17 Module 0 read: Mission 0 first, Lesson 1.1 one click away', mainOf(h)[0] === 'mission/0' && s.also[0] === 'lesson/' + m1.lessons[0].slug && h.indexOf('<a href="#lesson/' + m1.lessons[0].slug + '" class="btn">Next lesson: Lesson 1.1') > 0);
    const on = App.nextStep(idx, App.setRead(d0, m1.lessons[0].slug, true));
    ok('R17 a learner who goes on to Module 1 keeps the lesson as main button and Mission 0 beside it', on.main[0] === 'lesson/' + m1.lessons[1].slug && on.also[0] === 'mission/0');
    ok('R17 a Mission of a module set aside is passed over', App.nextStep(idx, aside(d0, '0')).main[0] === 'lesson/' + m1.lessons[0].slug && !App.nextStep(idx, aside(d0, '0')).also);
    const five = idx.byModule['5'], opt = five.lessons.map(l => idx.bySlug[l.slug]).filter(l => l.optional), need = five.lessons.map(l => idx.bySlug[l.slug]).filter(l => !l.optional), before = idx.modules.slice(0, 5).reduce((q, m) => handIn(readAll(q, m.lessons), m.number), App.setTestScore(E, '5', 80, T('20'))), o5 = App.nextStep(idx, readAll(before, need));
    ok('R17 an unread optional lesson does not hold up the Mission, and is named', opt.length === 1 && o5.main[0] === 'mission/5' && o5.optional.map(l => l.slug).join() === opt[0].slug && at(readAll(before, need), 'home').indexOf('Optional and still unread: <a href="#lesson/' + opt[0].slug + '"') > 0);
    const end = idx.modules.reduce((q, m) => handIn(readAll(q, m.lessons), m.number), E), rest = idx.capstones.filter(c => !c.pack && c.cap !== 7), six = rest.reduce((q, c) => ready(q, c.number), end);
    ok('R17 after the last Mission come the portfolio and the capstones, Capstone 7 with the release ZIP named', App.nextStep(idx, end).main[0] === 'portfolio' && /^Capstone 2: /.test(App.nextStep(idx, end).also[1]) && rest.map(c => c.cap).join() === '2,8,9' && /^The Northstar range: (?!The Northstar range)/.test(App.nextStep(idx, six).also[1]) && /only from the release ZIP/.test(at(six, 'home')) && App.nextStep(idx, ready(six, 'c7')).kind === 'done');
  }
  // after the second reader: a project set aside is not "marked ready"; Module 0 by a name that reads in a sentence; the seed box
  // R-23: unguided cases. The key is sealed in the data, it is on the page only after every box has an answer, and a case never scores.
  for (const c of C.cases || []) {
    const key = App.caseKey(idx, c.id), w = 'R23 ' + c.id + ': ', r = 'case/' + c.id, K = s => App.esc(s).split('\n')[0].slice(0, 60);
    const secret = [key.verdict_why, key.also_right].concat(key.levels, key.facts.map(f => f.say), Object.values(key.answers).reduce((a, x) => a.concat([x.expected, x.explanation]), [])).filter(Boolean);
    const before = at(E, r), raw = JSON.stringify(C);
    ok(w + 'the key stands in no data file in plain words, and not on the page before the answer', secret.every(s => raw.indexOf(JSON.stringify(s).slice(1, 50)) < 0 && before.indexOf(K(s)) < 0) && before.indexOf('case-key') < 0);
    ok(w + 'the page has the verdicts in one fixed order, five boxes and the time to wait before the hint', App.CASE_VERDICTS.every((v, i) => before.indexOf('value="' + i + '"') > 0 && (!i || before.indexOf(App.esc(v)) > before.indexOf(App.esc(App.CASE_VERDICTS[i - 1])))) && (before.match(/<textarea /g) || []).length === App.CASE_BOXES.length && /Work on it for at least \d\d minutes before you open this hint/.test(before));
    ok(w + 'no lesson, module or Mission is named in the case itself', !/\b(Lesson|Module|Mission)s? [0-9A-C]/.test(c.html) && !/<a /.test(c.html));
    const gaps = [0, 1, 3, 5].map(i => Object.assign({}, caseAnswers, { [i]: i ? '  ' : undefined }));
    ok(w + 'an answer with an empty box opens nothing and stores nothing', gaps.every(g => App.submitBlock(idx, E, {}, 'u|' + c.id, g, T('22')).progress === E));
    const draft = App.setDraft(idx, E, 'u|' + c.id, 2, 'my draft'), dh = at(draft, r);
    ok(w + 'a draft is kept, and the key stays closed', dh.indexOf('>my draft</textarea>') > 0 && dh.indexOf('case-key') < 0 && App.caseState(idx, draft, c) === 'started');
    const res = App.submitBlock(idx, E, {}, 'u|' + c.id, caseAnswers, T('22')), p = res.progress, after = at(p, r);
    ok(w + 'handed in: the key stands beside each box, with the facts, other sound answers and levels, and no score anywhere', secret.every(s => after.replace(/<br>/g, ' ').indexOf(K(s)) > 0) && res.saved === null && !Object.keys(p.lessons).length && !Object.keys(p.modules).length && !p.checkpoints && App.caseState(idx, p, c) === 'handed in' && (after.match(/class="case-key"/g) || []).length === 6);
    ok(w + 'it survives cleaning, export and import', JSON.stringify(App.cleanProgress(JSON.parse(JSON.stringify(p)), idx)) === JSON.stringify(p) && App.caseState(idx, App.importProgress(App.exportProgress(p), idx).progress, c) === 'handed in');
    const again = App.reopenBlock(idx, p, 'u|' + c.id);
    ok(w + 'changing the answer keeps the text and closes the key', App.caseState(idx, again, c) === 'started' && at(again, r).indexOf('>a</textarea>') > 0 && at(again, r).indexOf('case-key') < 0);
    ok(w + 'the key names every fact in its own words, and an empty answer names none', App.factsNamed(key, Object.values(key.answers).map(x => x.expected)).every(f => f.named) && App.factsNamed(key, ['']).every(f => !f.named));
    ok(w + 'it has a row on the roadmap, the page Cases, the module page and its tracks, and the work page holds the text', [at(E, 'home'), at(E, 'cases'), at(E, 'module/' + c.module)].concat(Object.keys(c.tracks).map(t => at(E, 'tracks/' + t))).every(h => h.indexOf('href="#case/' + c.id + '"') > 0) && App.moduleWork(idx, p, idx.byModule[c.module], false).indexOf('Case: ' + App.esc(c.title)) > 0 && App.searchCourse(idx, c.org.split(' ')[0], 5).pages.some(x => x.route === r));
    // Two copies: a draft with something of its own over a handed-in answer stays a draft, whichever box it changed, and no text is lost.
    const u = 'u|' + c.id, redo = (f) => f(again), state = x => App.blockState(idx, x, App.questionsOf(idx, 'case:' + c.id).blocks[0]), all = x => JSON.stringify([state(x).resp, x.kept || {}]);
    const newWords = redo(x => App.setDraft(idx, x, u, 1, 'other words')), newPick = redo(x => App.setDraft(idx, x, u, 0, '1')), first = App.setDraft(idx, E, u, 2, 'first try');
    ok(w + 'an older copy does not hand in a changed answer', [newWords, newPick, first].every(d => { const m = App.mergeProgress(d, p, idx); return !state(m).done && all(m).indexOf('"a"') > 0 && all(m).indexOf('"b"') > 0 && all(m).indexOf('"e"') > 0; }) &&
      state(App.mergeProgress(newPick, p, idx)).resp[0] === '1' && all(App.mergeProgress(newWords, p, idx)).indexOf('other words') > 0 && state(App.mergeProgress(first, p, idx)).resp[0] === caseAnswers[0]);
    ok(w + 'a copy with nothing of its own takes the handed-in answer', state(App.mergeProgress(E, p, idx)).done && state(App.mergeProgress(App.setDraft(idx, E, u, 1, 'a'), p, idx)).done && state(App.mergeProgress(p, newWords, idx)).done);
    for (const t of Object.keys(c.tracks)) {
      const q = App.setSetting(E, 'track', t), at0 = idx.tracks[t].lessons.findIndex(l => l.slug === c.tracks[t]), read = idx.tracks[t].lessons.slice(0, at0 + 1).reduce((a, l) => App.setRead(a, l.slug, true), q);
      ok(w + 'the lesson before it on the track ' + t + ' links to it, and the whole course does not', at(q, 'lesson/' + c.tracks[t]).indexOf('href="#case/' + c.id + '"') > 0 && at(E, 'lesson/' + c.tracks[t]).indexOf('#case/') < 0);
      const on = idx.tracks[t].lessons.slice(at0 + 1, at0 + 3).reduce((a, l) => App.setRead(a, l.slug, true), read), aside = App.setAside(read, c.module, true, T('22'));
      ok(w + 'read past on the track ' + t + ', the note under the button still names it, also after lessons out of order, until it is handed in or set aside', App.nextStep(idx, on).cases.indexOf(c) >= 0 && at(on, 'home').indexOf('href="#case/' + c.id + '"') > 0 &&
        App.nextStep(idx, handCase(on, c.id)).cases.indexOf(c) < 0 && (App.nextStep(idx, aside).cases || []).indexOf(c) < 0 && at(App.setAside(q, c.module, true, T('22')), r).indexOf('so Continue passes this case over') > 0);
      ok(w + 'on the track ' + t + ' everything it needs was read when its turn comes', c.needs.every(s => App.isRead(read, s)) && at(read, r).indexOf('not marked read yet') < 0 && at(E, r).indexOf('not marked read yet') > 0);
    }
  }
  { const had = { version: 4, lessons: {}, answers: { 'case:nope': { abc: { t: 'MY CASE TEXT' } } } }, p = App.cleanProgress(had, idx), again = App.readRecord(App.recordText(p), App.partsText(p), idx, App.asideText(p), App.lateText(p, C)), other = App.importProgress(App.exportFile(p, C), idx).progress;
    const has = x => !(x.answers || {})['case:nope'] && /MY CASE TEXT/.test(JSON.stringify(x.more));
    ok('R23 an unknown case is not found and its answers are kept', App.parseRoute(idx, '#case/nope').view === 'notfound' && has(p) && has(again) && has(other)); }
  if ((C.cases || []).length) for (const t of C.tracks) { const cs = C.cases.filter(c => c.tracks[t.id]), sum = App.caseTime(cs); ok('R23 the track page of ' + t.id + ' shows the hours of its cases', !cs.length || (sum[1] > 0 && new RegExp('of Missions and [0-9.]+ to [0-9.]+ (hours|minutes) for ' + cs.length + ' cases? without steps').test(at(E, 'tracks/' + t.id)))); }
  for (const t of C.tracks.filter(x => x.project && x.project.missions && x.project.missions.every(n => idx.byModule[n] && idx.byModule[n].mission.doc))) {
    const base0 = idx.modules.filter(m => m.mission.doc).reduce((q, m) => handIn(q, m.number), readAll(App.setSetting(E, 'track', t.id), idx.lessons)), base = idx.modules.reduce((q, m) => App.setTestScore(q, m.number, 80, T('20')), (C.cases || []).reduce((q, c) => handCase(q, c.id), base0)), P = t.project.missions, all0 = P.reduce(ready, base0), off = P.reduce(aside, base), some = ready(aside(base, P[0]), P[1]), all = P.reduce(ready, base);
    const note = p => (/class="small step-note">([\s\S]*?)<\/p>/.exec(at(p, 'home')) || [])[1] || '';
    ok('R17 ' + t.id + ': tests not taken: the end does not say "You are done"', (n => App.nextStep(idx, all0).kind === 'done' && (full ? n > 1 : true) && (n ? !/You are done/.test(note(all0)) && /The needed work is done:[\s\S]*module tests? (is|are) not taken/.test(note(all0)) : /You are done:/.test(note(all0))))(App.nextStep(idx, all0).noTest.length));
    ok('R17 ' + t.id + ': project Missions set aside and no write-up: not "marked ready", the project is named as set aside', App.nextStep(idx, off).kind === 'done' && !/marked ready|You are done/.test(note(off)) && P.every(n => note(off).indexOf('href="#module/' + n + '"') > 0) && /project is set aside/.test(note(off)));
    ok('R17 ' + t.id + ': one project Mission set aside, the other ready: the project is not "marked ready"', App.nextStep(idx, some).kind === 'done' && !/marked ready|You are done/.test(note(some)) && /project is set aside in part/.test(note(some)));
    ok('R17 ' + t.id + ': both write-ups ready: the project is marked ready, also when a module is set aside after that', /You are done:[\s\S]*its project is marked ready/.test(note(all)) && /its project is marked ready/.test(note(aside(all, P[0]))));
  }
  if (m0.lessons.every(l => l.doc) && m0.mission.doc) {
    const name = 'Module 0 (' + m0.title + ')', d0 = readAll(E, m0.lessons);
    ok('R17 in a sentence Module 0 is called by its number and subject', at(aside(E, '0'), 'home').indexOf('Set aside: <a href="#module/0">' + name + '</a>. Continue') > 0 && (!idx.byModule['1'].lessons[0].doc || at(d0, 'home').indexOf('You have read the lessons of ' + name + '.') > 0) && at(E, 'mission/0').indexOf('on the ' + name + ' page') > 0 &&
      (C.checkpoints || []).filter(c => c.covers[0] === '0').every(c => at(E, 'checkpoint/' + c.number).indexOf('every module from ' + name + ' to ') > 0) && m0.title.length > 3);
  }
  for (const m of idx.modules.filter(x => x.mission.doc && App.WORKED_FIRST.indexOf(x.number) >= 0)) {
    const n = m.number, w = App.WORKED_SEED[n], box = h => h.split('id="my-seed"')[1].split('</div>')[0], b = box(at(App.startAttempt(E, n, 123456, T('23')), 'mission/' + n));
    ok('R17 Mission ' + n + ': the seed box says first the printed seed, then make again with the own seed in a new folder', b.indexOf('First do the tasks with seed ' + w + ', the one printed on this page') > 0 && b.indexOf('First do') < b.indexOf('<code>python3 mission' + n + '.py make --seed 123456 --out state-123456</code>') && !/in place of the seed printed/.test(b) && /First do the tasks with seed/.test(box(at(E, 'mission/' + n))));
    ok('R17 Mission ' + n + ': --out is what its own make command uses', A.docs[m.mission.doc].text.indexOf('python3 mission' + n + '.py make --seed ' + w + ' --out state') >= 0);
  }
  // the card before the first lesson
  const h0 = at(E, 'home'), card = (h0.split('id="before-you-start"')[1] || '').split('</section>')[0], ck = C.lab.check, g = ck.find(x => x.id === 'guest'), w = ck.find(x => x.id === 'wsl'), big = ck.find(x => x.id === 'three'), tried = 'We ran all labs but one on a PC with 32 GB; the smaller sizes are worked out.';
  ok('R17 a new visitor sees the hours, the computer and the first step', /size-note">The whole course is long: [\s\S]*hours of lessons[\s\S]*of Missions/.test(card) && card.indexOf(w.fits + ' GB of memory is enough') > 0 && card.indexOf('One fits with ' + g.fits + ' GB; ' + g.tight + ' GB is tight.') > 0 && card.indexOf('A few labs need ' + (big.tight || big.fits) + ' GB or more') > 0 && card.indexOf(tried) > 0 && /WSL2, which is Linux inside Windows/.test(card) && /a virtual machine: a whole computer in a window, run by the program VirtualBox\. The course calls it a lab machine/.test(card) && card.indexOf('virtual machine') < card.indexOf('lab machine') && card.indexOf('00_Shared_Setup.html/~What computer you need') < 0 && /href="#doc\/[^"]*00_Shared_Setup/.test(card) && card.indexOf('href="#lesson/' + App.nextLesson(idx, E).slug + '"') > 0 && (h0.match(/size-note/g) || []).length === 1);
  ok('R17 the two notes on what the course is stand on the page once, before and after the first lesson', [h0, at(App.setRead(E, s0, true), 'home')].every(h => (h.match(/level-note/g) || []).length === 1 && (h.match(/promise-note/g) || []).length === 1) && h0.indexOf('before-you-start') < h0.indexOf('level-note'));
  const h1 = at(App.setRead(E, s0, true), 'home');
  ok('R17 the card is gone once a lesson is read, and the hours stay on the page', h1.indexOf('before-you-start') < 0 && (h1.match(/size-note/g) || []).length === 1);
  ok('R17 a new track learner sees the hours of the track', C.tracks.every(t => (at(App.setSetting(E, 'track', t.id), 'home').split('id="before-you-start"')[1] || '').indexOf(t.lessons.length + ' lessons, about ' + Math.round(t.minutes / 60) + ' hours') > 0));
  // MF-167: the PC check judges
  const rep = (ram, disk) => ({ schema: 1, academy: 'northstar', checkedAt: '2026-12-30T00:00:00Z', hardware: { ramGiB: ram, cpuThreads: 4, courseDiskFreeGiB: disk, virtualizationReportedEnabled: true }, tools: {} });
  const fit = (ram, disk) => { const h = at(E, 'lab', rep(ram, disk)); return ck.map(x => (new RegExp('<li data-fit="' + x.id + '"><span class="badge [a-z]*">([^<]*)<').exec(h) || [])[1]).join(); };
  // What is expected is worked out from the rows of computer_needs.json, whatever their number: a size in GB as sold.
  const expect = (rows, gb, disk) => rows.map(x => gb >= x.fits && disk >= x.disk ? 'fits' : x.tight && gb >= x.tight && gb < x.fits && disk >= x.disk ? 'tight' : 'does not fit').join(), word = { fits: 'fits', tight: 'tight', no: 'does not fit', unknown: 'unknown' };
  ok('R17 PC check: every row is judged by its own figures, at 4, 8, 16, 24 and 32 GiB', [4, 8, 16, 24, 32].every(r => [30, 50, 70, 100, 130, 200].every(d => fit(r, d) === expect(ck, r, d))) && new Set([4, 8, 16, 24].map(r => fit(r, 200))).size === 4 && fit(32, 200) === ck.map(() => 'fits').join());
  const made = [{ id: 'x1', name: 'A row nobody has met', tight: null, fits: 16, disk: 150 }, { id: 'x2', name: 'No mark for tight', fits: 24, disk: 60 }, { id: 'constructor', name: 'No disk', tight: 8, fits: 16, disk: null }];
  ok('R17 PC check: rows with new ids, without a tight size or a disk figure, work too', [4, 8, 16, 24].every(r => made.map(x => word[App.labFit(x, { ramGiB: r, courseDiskFreeGiB: 200 }).kind]).join() === expect(made, r, 200)) &&
    (() => { const C2 = Object.assign({}, C, { lab: Object.assign({}, C.lab, { check: ck.concat(made) }) }), h = App.renderRoute({ idx: App.buildIndex(C2, A), A, progress: E, ui: {}, pc: rep(4, 200), now: 0 }, '#lab').html; return (h.match(/<li data-fit=/g) || []).length === ck.length + 3 && !/undefined|null GB|NaN/.test(h) && made.every(x => h.split('<li data-fit="' + x.id + '">')[1].split('</li>')[0].indexOf('Every lab with a virtual machine or a container</a>') > 0); })());
  ok('R17 PC check: "tight" names the least and the size that fits, also on a PC between them', [4, 8, 12, 16, 20].every(r => { const h = at(E, 'lab', rep(r, 200)); return ck.filter(c => App.labFit(c, { ramGiB: r, courseDiskFreeGiB: 200 }).kind === 'tight').every(x => { const li = h.split('<li data-fit="' + x.id + '">')[1].split('</li>')[0]; return li.indexOf('The least is ' + x.tight + ' GB of memory') > 0 && li.indexOf('It fits on a PC with ' + x.fits + ' GB') > 0 && !/This is the least|not tried/.test(li); }); }) && expect(ck, 12, 200).indexOf('tight') > 0 && at(E, 'lab', rep(16, 200)).indexOf(tried) > 0);
  ok('R17 PC check: a PC sold with 8 or 16 GB reports less and is still counted as that', fit(7.7, 200) === fit(8, 200) && fit(7, 200) === fit(8, 200) && fit(15.4, 200) === fit(16, 200) && fit(6, 200) !== fit(8, 200));
  ok('R17 PC check: a missing figure is unknown and gives no advice', [fit(null, 200), fit(16, null), fit(null, null)].every(x => x === ck.map(() => 'unknown').join()) && !/Another way to do the work|Close other programs/.test(at(E, 'lab', rep(null, 200)) + at(E, 'lab', rep(16, null))));
  const low = at(E, 'lab', rep(8, 30)), small = at(E, 'lab', rep(4, 3));
  ok('R17 PC check: too little space does not fit, and says it is the course drive only', /course drive has 30 GiB/.test(low) && /measured on the drive that holds the course, and no other drive/.test(low) && /does not prove that a VM/.test(low) && /does not prove that a VM/.test(small));
  const secs = [...small.split('class="lab-fit"')[1].split('</ul>')[0].matchAll(/href="#((mission|lesson|doc)\/[^"~]+)\/~([^"]+)"/g)].map(x => [x[1], decodeURIComponent(x[3].replace(/&#39;/g, "'"))]);
  ok('R17 PC check: every "does not fit" links a section that is there', secs.length >= ck.length && secs.every(([r, t]) => { const q = App.parseRoute(idx, '#' + r + '/~' + encodeURIComponent(t)), key = q.view === 'mission' ? idx.byModule[q.arg].mission.doc : q.view === 'lesson' ? idx.bySlug[q.arg].doc : q.arg; return q.at && q.at.heading === t && A.docs[key].html.replace(/&#39;|&#x27;/g, "'").indexOf('<h2>' + t + '</h2>') > 0; }));
  ok('R17 PC check: three machines that do not fit also name the way without them in Lesson 6.1', !full || /href="#lesson\/firewalls\/~Before%20you%20start">Lesson 6\.1,[\s\S]*Mission C/.test(small.split('<li data-fit="three">')[1].split('</li>')[0]));
  // Continue and the lesson pager on a track agree about modules set aside
  for (const t of C.tracks) { const tr = App.trackOf(idx, App.setSetting(E, 'track', t.id)), wrong = [];
    for (const m of tr.order) { const p = aside(App.setSetting(E, 'track', t.id), m.number); tr.lessons.forEach(l => { if (l.module === m || !l.doc) return; const nav = (at(p, 'lesson/' + l.slug).match(/<nav class="pager"[\s\S]*?<\/nav>/) || [''])[0].split('data-action="toggle-read"')[1] || '', to = /href="#lesson\/([a-z0-9-]+)"/.exec(nav); if (to && idx.bySlug[to[1]].module === m) wrong.push(l.number + ' to ' + to[1]); }); }
    ok('R17 track ' + t.id + ': no lesson goes on into a module set aside ' + wrong.slice(0, 3).join(), !wrong.length); }
  { // a Markdown link page.md#heading opens that heading: every one in the course names a heading that is there
    const links = Object.keys(A.docs).flatMap(k => [...A.docs[k].html.matchAll(/<a href="[^"]*#([^"]+)" data-doc="([^"]+)"/g)].map(x => [k, x[2], x[1]])), plain = h => h.replace(/<[^>]+>/g, '').replace(/&#39;|&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&');
    const bad = links.filter(([, doc, frag]) => { const key = doc.replace(/\.md$/, '.html'), r = App.fragmentRoute(App.routeOfDoc(idx, key), frag), q = App.parseRoute(idx, '#' + r), d = A.docs[key]; return !d || !q.at || q.at.heading !== '#' + frag || ![...d.html.matchAll(/<h[1-6][^>]*>([\s\S]*?)<\/h[1-6]>/g)].some(x => App.headingSlug(plain(x[1])) === frag); });
    ok('R17 every link to a heading of another page names a heading that is there (' + links.length + ') ' + JSON.stringify(bad.slice(0, 3)), !bad.length && (!full || links.length >= 10));
    ok('R17 a page without headings to open, and a link without a heading, keep their address', App.fragmentRoute('library', 'x') === 'library' && App.fragmentRoute('module/1', 'x') === 'module/1' && App.fragmentRoute('lesson/a', '') === 'lesson/a' && App.headingSlug("Mac, or Windows on an ARM processor") === 'mac-or-windows-on-an-arm-processor');
  }
  ok('R17 an address with a section of an unknown page is not found', App.parseRoute(idx, '#lesson/nope/~x').view === 'notfound' && App.parseRoute(idx, '#module/99/test').view === 'notfound');
})();
const sr2 = App.searchCourse(idx, 'phishing', 50);
ok('search finds phishing', sr2.total > 0 && sr2.docs.every(d => d.route));
// boot() in a fake page: a bare "#route" link must be routed by the app (with <base href="App/"> the browser would
// otherwise load the App folder; S2 click-through bug).
(function () {
  const listeners = {}, focused = [];
  function el(id) { return { id: id, innerHTML: '', textContent: '', value: '', focus: function () { focused.push(id); } }; }
  const els = { content: el('content'), status: el('status'), 'header-search': el('header-search') };
  const doc = { title: '', baseURI: 'file:///C:/x/App/', getElementById: function (id) { return els[id] || null; },
    querySelectorAll: function () { return []; }, addEventListener: function (t, f) { listeners[t] = f; } };
  const store = {};
  const win = { location: { hash: '' }, localStorage: { getItem: function (k) { return store[k] || null; }, setItem: function (k, v) { store[k] = v; } },
    scrollTo: function () {}, addEventListener: function () {}, URL: URL };
  try { App.boot(doc, win); } catch (e) { out.errors.push('boot in fake page: ' + e.message); return; }
  function click(href, target) {
    const a = { tagName: 'A', target: target || '', getAttribute: function (n) { return n === 'href' ? href : null; } };
    const ev = { prevented: false, target: { closest: function (sel) { return sel === 'a' ? a : null; } }, preventDefault: function () { this.prevented = true; } };
    listeners.click(ev); return ev.prevented;
  }
  ok('boot renders home', /Course roadmap/.test(els.content.innerHTML));
  ok('hash link to a lesson is routed in-app', click('#lesson/' + s0) && win.location.hash === 'lesson/' + s0);
  ok('hash link to a nav view is routed in-app', click('#portfolio') && win.location.hash === 'portfolio');
  ok('skip link focuses content', click('#content') && focused.indexOf('content') >= 0 && win.location.hash === 'portfolio');
  ok('external new-tab link left alone', !click('https://example.com/', '_blank'));
})();
// ---- S3: progress shape, export/import, size cap, old-key dump, safe save to the course folder
(function () {
  // S6-5: Module 0 (first since November 28, 2026) is seeded too, so the seeded Mission is the first seeded one that is not n0
  const n0 = idx.modules[0].number, mSeeded = idx.modules.find(m => m.mission.seeded && m.number !== n0).number;
  let p = App.setRead(App.emptyProgress(), s0, true);
  p = App.setNotes(p, s1, 'my note on lesson 2');
  p = App.startAttempt(p, n0, null, '2026-11-15T21:00:00.000Z');
  p = App.handInLatest(p, n0, '2026-11-15T21:03:00.000Z');
  p = App.startAttempt(p, mSeeded, 4242, '2026-11-15T21:05:00.000Z');
  p.lessons[s0].quiz = { best: 80, last: 60, attempts: 2 };
  p.modules[n0].test = { best: 90, last: 90, attempts: 1 };
  const text = App.exportProgress(p), back = App.importProgress(text, idx);
  const canon = v => JSON.stringify(v, (k, x) => x && typeof x === 'object' && !Array.isArray(x) ? Object.keys(x).sort().reduce((o, kk) => (o[kk] = x[kk], o), {}) : x);
  ok('S3 round trip export -> import -> equal', n0 !== mSeeded && !back.error && canon(back.progress) === canon(p) && Object.keys(back.progress.lessons).length === 2 && Object.keys(back.progress.modules).length === 2);
  // MF-261 (December 31, 2026): the downloaded file says which copy of the course made it; importing ignores the label, and
  // a file without it (every older export) still imports
  const named = App.exportFile(p, idx.C), namedBack = App.importProgress(named, idx);
  ok('MF-261 the export file names the copy of the course', idx.C.release && JSON.parse(named).course === idx.C.release.label && JSON.parse(App.exportFile(p, {})).course === undefined);
  ok('MF-261 the label does not change what an import brings', !namedBack.error && canon(namedBack.progress) === canon(back.progress) && !App.importProgress(App.exportFile(p, {}), idx).error);
  ok('S3 merge with itself changes nothing', canon(App.mergeProgress(p, p)) === canon(p));
  ok('S3 setters do not mutate', !App.isRead(App.emptyProgress(), s0) && App.attemptsOf(App.emptyProgress(), n0).length === 0);
  ok('S3 notes cleared when emptied', !App.setNotes(p, s1, '  ').lessons[s1]);
  ok('S3 mission status', App.missionStatus(p, n0).state === 'handed in' && App.missionStatus(p, mSeeded).state === 'in progress' && App.missionStatus(App.emptyProgress(), n0).state === 'not started');
  const bad = ['{', '[]', 'null', '"x"', JSON.stringify({ version: 3, lessons: {} }), JSON.stringify({ version: '4', lessons: {} }), JSON.stringify({ version: 4 }), JSON.stringify({ version: 4, lessons: [] }), 'x'.repeat(App.MAX_PROGRESS_BYTES + 1)];
  ok('S3 bad files rejected', bad.every(t => App.importProgress(t, idx).error));
  const dirty = App.cleanProgress({ version: 4, lessons: {
      'no-such-lesson': { read: true }, [s0]: { read: true, quiz: { best: 50, last: 70, attempts: 1 }, notes: 'x'.repeat(App.MAX_NOTE + 1) },
      [s1]: { quiz: { best: 100, last: 100, attempts: 0 }, notes: 7 } },
    modules: { '99': { test: { best: 1, last: 1, attempts: 1 } }, [n0]: { mission: { attempts: [
      { seed: -1, started: '2026-11-15T21:00:00.000Z', status: 'started' }, { seed: null, started: 'yesterday', status: 'started' },
      { seed: null, started: '2026-11-15T21:00:00.000Z', status: 'done' }, { seed: 7, started: '2026-11-15T21:00:00.000Z', status: 'handed-in', extra: 1 }] } } } }, idx);
  ok('S3 unknown slugs and modules dropped', !dirty.lessons['no-such-lesson'] && !dirty.modules['99']);
  ok('S3 bad types dropped', JSON.stringify(dirty.lessons) === JSON.stringify({ [s0]: { read: true } }) &&
    JSON.stringify(dirty.modules) === JSON.stringify({ [n0]: { mission: { attempts: [{ seed: 7, started: '2026-11-15T21:00:00.000Z', status: 'handed-in' }] } } }));
  let many = App.emptyProgress();
  for (let i = 0; i < App.MAX_ATTEMPTS + 5; i++) many = App.startAttempt(many, n0, i, new Date(Date.UTC(2026, 10, 15, 0, i)).toISOString());
  ok('S3 attempts capped at the latest ' + App.MAX_ATTEMPTS, App.attemptsOf(many, n0).length === App.MAX_ATTEMPTS && App.attemptsOf(many, n0)[0].seed === 5);
  // worst case: every lesson read, scored, full notes in 3-byte characters; every module full of attempts
  const big = App.emptyProgress(), note = '€'.repeat(App.MAX_NOTE);
  big.answers = {};   // and every question answered, the written ones with the longest text
  const fillAll = (sc, blocks) => blocks.forEach(b => b.items.forEach((it, i) => { (big.answers[sc] = big.answers[sc] || {})[App.questionsOf(idx, sc).keys[b.id][i]] = it.type === 'self' ? { t: '\u20ac'.repeat(App.MAX_ANSWER), d: true } : { v: it.type === 'choice' ? '3' : 'answer of twenty chars', d: true }; }));
  for (const l of idx.lessons) fillAll(l.slug, App.lessonBlocks(idx, l.slug));
  for (const m of idx.modules) if (App.moduleBlock(idx, m.number)) fillAll('module:' + m.number, [App.moduleBlock(idx, m.number)]);
  for (const l of idx.lessons) big.lessons[l.slug] = { read: true, quiz: { best: 100, last: 99, attempts: 100000 }, notes: note };
  for (const m of idx.modules) { big.modules[m.number] = { test: { best: 100, last: 99, attempts: 100000 }, mission: { attempts: [] } };
    for (let i = 0; i < App.MAX_ATTEMPTS; i++) big.modules[m.number].mission.attempts.push({ seed: 2147483647 - i, started: new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString(), status: 'handed-in' }); }
  const bigText = App.exportProgress(big), bytes = Buffer.byteLength(bigText, 'utf8');
  out.counts.worstCaseBytes = bytes;
  ok('S3 worst-case progress fits the file cap (' + bytes + ' bytes)', bytes <= App.MAX_PROGRESS_BYTES && !App.importProgress(bigText, idx).error && JSON.stringify(App.importProgress(bigText, idx).progress) === JSON.stringify(App.cleanProgress(big, idx)));
  ok('S3 note cap applied by setNotes', App.notesOf(App.setNotes(App.emptyProgress(), s0, 'y'.repeat(App.MAX_NOTE + 50)), s0).length === App.MAX_NOTE);
  // Fill-in tables (November 17, 2026)
  {
    const page = '<p>x</p><table>\n<thead>\n<tr>\n<th>Risk</th>\n<th>Score &amp; why</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td>A</td>\n<td><strong>4</strong></td>\n</tr>\n<tr>\n<td>B</td>\n<td></td>\n</tr>\n</tbody>\n</table><table>\n<thead>\n<tr>\n<th>K</th>\n</tr>\n</thead>\n<tbody>\n<tr>\n<td>v</td>\n</tr>\n</tbody>\n</table>';
    const view = App.fillTables(page, {}, 'lesson:' + s0);
    ok('T1 only a table with an empty cell is editable; a full table stays locked and untouched', (view.match(/<div class="tbl/g) || []).length === 1 &&
      view.indexOf('data-tbl="lesson:' + s0 + '|0"') > 0 && view.indexOf('data-tbl="lesson:' + s0 + '|1"') < 0 && view.indexOf(page.slice(page.lastIndexOf('<table>'))) > 0 &&
      App.isFillIn(page.slice(0, page.indexOf('</table>') + 8)) && !App.isFillIn(page.slice(page.lastIndexOf('<table>'))));
    ok('T2 header text read like the browser reads it', JSON.stringify(App.tableHeader(page.slice(page.indexOf('<table>'), page.indexOf('</table>') + 8))) === JSON.stringify(['Risk', 'Score & why']));
    ok('T3 a fill-in table is editable at once (no button), keeping its markup', (view.match(/contenteditable="true"/g) || []).length === 4 && view.indexOf('<strong>4</strong>') > 0 && view.indexOf('tbl-edit') < 0);
    let tp = App.setTable(App.emptyProgress(), 'lesson:' + s0, 0, ['Risk', 'Score & why'], [['A', '4 <b>x</b>'], ['B', '']]);
    const savedView = App.fillTables(page, App.tablesOf(tp, 'lesson:' + s0), 'lesson:' + s0);
    ok('T4 saved rows replace the body, escaped', savedView.indexOf('&lt;b&gt;x&lt;/b&gt;') > 0 && savedView.indexOf('<b>x') < 0 && (savedView.match(/<tr>/g) || []).length === 5 && savedView.indexOf('show under My work') > 0);
    const moved = App.setTable(App.emptyProgress(), 'lesson:' + s0, 0, ['Old header', 'x'], [['A', 'B']]);
    // MF-49: a dollar sign in the learner's text is text, never a String.replace command that pulls the old table back in
    const hd = App.tableHeader(/<table>[\s\S]*?<\/table>/.exec(page)[0]), odd = ['$&', "$'", '$"', '$$', '$`', '$1', 'PASS=$$ $&'];
    const evil = { 0: { h: hd, r: odd.map(x => hd.map(() => x)) } }, evilView = App.fillTables(page, evil, 'lesson:' + s0), firstTable = /<table>[\s\S]*?<\/table>/.exec(evilView)[0];
    ok('T5 dollar signs in a saved table stay as typed', odd.every(x => firstTable.split('data-cell>' + App.esc(x) + '</td>').length === hd.length + 1));
    ok('T5 dollar signs add no rows or tables', (firstTable.match(/<tr>/g) || []).length === odd.length + 1 && (evilView.match(/<table>/g) || []).length === (page.match(/<table>/g) || []).length);
    ok('T5 a saved table whose header changed is not shown', App.fillTables(page, App.tablesOf(moved, 'lesson:' + s0), 'lesson:' + s0).indexOf('Old header') < 0);
    ok('T6 tables survive cleanProgress and JSON', JSON.stringify(App.cleanProgress(JSON.parse(App.exportProgress(tp)), idx)) === JSON.stringify(tp));
    tp = App.setTable(tp, 'mission:' + n0, 1, ['K'], [['done']]);
    ok('T7 Mission tables live under the module', App.tablesOf(tp, 'mission:' + n0)['1'].r[0][0] === 'done' && JSON.stringify(App.cleanProgress(JSON.parse(App.exportProgress(tp)), idx)) === JSON.stringify(tp));
    ok('T8 clearing the last table removes the record', !App.setTable(App.setTable(App.emptyProgress(), 'lesson:' + s1, 0, ['K'], [['v']]), 'lesson:' + s1, 0, null, null).lessons[s1]);
    ok('T9 over the caps: refused, nothing changed', App.setTable(App.emptyProgress(), 'lesson:' + s0, 0, ['K'], [['y'.repeat(App.MAX_TABLE_TEXT + 1)]]) === null &&
      App.setTable(App.emptyProgress(), 'lesson:' + s0, 0, ['K'], Array.from({ length: App.MAX_TABLE_ROWS + 1 }, () => ['r'])) === null);
    const junk = App.cleanProgress({ version: 4, lessons: { [s0]: { tables: { '0': { h: ['a', 'b'], r: [['1']] }, 'x': { h: ['a'], r: [['1']] }, '1': { h: [], r: [] }, '2': { h: ['a'], r: [[5]] }, '3': { h: ['a'], r: [['ok']] } } } } }, idx);
    ok('T10 bad tables dropped, good kept', JSON.stringify(junk.lessons[s0]) === JSON.stringify({ tables: { '3': { h: ['a'], r: [['ok']] } } }));
    const a = App.setTable(App.emptyProgress(), 'lesson:' + s0, 0, ['K'], [['mine']]), bb = App.setTable(App.setTable(App.emptyProgress(), 'lesson:' + s0, 0, ['K'], [['theirs']]), 'lesson:' + s0, 1, ['Q'], [['other']]);
    const mg2 = App.mergeProgress(a, bb);
    ok('T11 merge: this browser\'s table stays in place, the other text is kept, the other copy fills the rest', App.tablesOf(mg2, 'lesson:' + s0)['0'].r[0][0] === 'mine' && App.tablesOf(mg2, 'lesson:' + s0)['1'].r[0][0] === 'other' &&
      Object.keys(mg2.kept || {}).length === 1 && Object.values(mg2.kept)[0].text.indexOf('theirs') > 0);
    ok('T12 module page tables escape markup and keep line breaks', App.tableHtml(['<A>'], [['a\nb']]) === '<table><thead><tr><th>&lt;A&gt;</th></tr></thead><tbody><tr><td>a<br>b</td></tr></tbody></table>');
    const m0 = idx.byModule[n0];
    ok('T13 module page: empty when nothing is filled in', App.moduleWorkPage(idx, App.emptyProgress(), m0) === '');
    const mine = App.setNotes(App.setTable(App.setTable(App.emptyProgress(), 'lesson:' + m0.lessons[0].slug, 0, ['K'], [['<script>x</script>']]), 'mission:' + n0, 0, ['M'], [['m']]), m0.lessons[0].slug, 'n & b');
    const wp = App.moduleWorkPage(idx, mine, m0);
    ok('T14 module page: lesson notes and tables, Mission tables, all escaped', wp.indexOf('Lesson ' + m0.lessons[0].number) > 0 && wp.indexOf('&lt;script&gt;') > 0 && wp.indexOf('<script>') < 0 &&
      wp.indexOf('n &amp; b') > 0 && wp.indexOf(m0.mission.title) > 0 && wp.indexOf(String.fromCharCode(0x2014)) < 0);
    const mv = App.renderRoute({ idx: idx, A: A, progress: mine, ui: { fc: { deck: 'all', i: 0, flipped: false, order: null } }, pc: pc }, '#module/' + n0).html;
    const mv0 = App.renderRoute({ idx: idx, A: A, progress: App.emptyProgress(), ui: { fc: { deck: 'all', i: 0, flipped: false, order: null } }, pc: pc }, '#module/' + n0).html;
    ok('T17 module page in the app shows My work with links back, and says Nothing yet when empty', mv.indexOf('id="my-work"') > 0 && mv.indexOf('href="#lesson/' + m0.lessons[0].slug + '"') > 0 &&
      mv.indexOf('&lt;script&gt;') > 0 && mv.indexOf('<script>x') < 0 && mv0.indexOf('Nothing yet') > 0);
    ok('T18 no Copy table button: work stays in the course', view.indexOf('tbl-copy') < 0);
    // every lesson and Mission page: one Fill in wrapper per table, and the page still renders when every table is being edited
    let wrapped = 0, tablesSeen = 0, fillIn = 0;
    for (const l of idx.lessons) {
      if (!l.doc) continue;
      const tabs = A.docs[l.doc].html.match(/<table>[\s\S]*?<\/table>/g) || [], n = tabs.filter(App.isFillIn).length;
      tablesSeen += tabs.length; fillIn += n;
      const v = App.renderRoute({ idx: idx, A: A, progress: App.emptyProgress(), ui: { fc: { deck: 'all', i: 0, flipped: false, order: null } }, pc: pc }, '#lesson/' + l.slug).html;
      const got = (v.match(/<div class="tbl/g) || []).length;
      wrapped += got;
      if (got !== n) out.pure.push('T15 ' + l.slug + ': ' + n + ' fill-in tables, ' + got + ' editable');
    }
    out.counts.fillTables = fillIn; out.counts.lessonTables = tablesSeen;
    ok('T15 exactly the fill-in tables are editable; the rest stay locked', tablesSeen > fillIn && wrapped === fillIn);
    // Mission hand-ins written in the app (November 17, 2026)
    const md = 'x\n\n## What to hand in\n\nIntro:\n\n1. **A table** with: a.\n\n    | Item | Value |\n    | --- | --- |\n    | One |  |\n\n2. **Evidence note.** Text\n   more text\n- `answer.json` and output\n3. **For Part 2:** the scan\n\n**Portfolio record.** not an item\n\n## Check your work\n\n- not an item\n';
    const hiItems = App.handinItems(md);
    ok('H1 hand-in items: one per top-level item, labels, table flag, stops at the next paragraph and heading', JSON.stringify(hiItems) === JSON.stringify([
      { label: 'A table', table: true }, { label: 'Evidence note', table: false }, { label: 'answer.json and output', table: false }, { label: 'For Part 2: the scan', table: false }]));
    let missingItems = [];
    for (const m of idx.modules) if (m.mission.doc && !App.handinItems(A.docs[m.mission.doc].text).length) missingItems.push(m.number);
    ok('H2 every Mission has hand-in items' + (missingItems.length ? ' (none in ' + missingItems.join(', ') + ')' : ''), !missingItems.length);
    let hp = App.setHandin(App.emptyProgress(), n0, 1, 'my <b>note</b>');
    ok('H3 hand-in text saved under the module and survives cleanProgress', App.handinOf(hp, n0)['1'] === 'my <b>note</b>' && JSON.stringify(App.cleanProgress(JSON.parse(App.exportProgress(hp)), idx)) === JSON.stringify(hp));
    ok('H4 emptying a box removes it; over the cap is refused', !App.setHandin(hp, n0, 1, '  ').modules[n0] && App.setHandin(hp, n0, 0, 'z'.repeat(App.MAX_HANDIN_TEXT)) === null);
    ok('H10 a box that would pass the cap is refused instead of dropping another box', App.setHandin(hp, n0, 0, 'z'.repeat(App.MAX_HANDIN_TEXT - 5)) === null);
    const two = App.setTable(App.emptyProgress(), 'lesson:' + s0, 1, ['K'], [['keep me']]);
    ok('T19 a table that would pass the cap is refused instead of dropping another table', App.setTable(two, 'lesson:' + s0, 0, ['K'], [['y'.repeat(App.MAX_TABLE_TEXT - 2)]]) === null);
    const mvw = App.renderRoute({ idx: idx, A: A, progress: hp, ui: { fc: { deck: 'all', i: 0, flipped: false, order: null } }, pc: pc }, '#mission/' + n0).html;
    const m0b = idx.byModule[n0], cnt = App.handinItems(A.docs[m0b.mission.doc].text).length;
    ok('H5 Mission page: hand-in card after What to hand in, one box per item, text escaped', mvw.indexOf('id="my-handin"') > mvw.indexOf('What to hand in') && (mvw.match(/data-handin="/g) || []).length === cnt &&
      mvw.indexOf('my &lt;b&gt;note&lt;/b&gt;</textarea>') > 0);
    const hmd = App.handinMarkdown(idx, App.setTable(hp, 'mission:' + n0, 0, ['Item', 'Value'], [['Host OS', 'Windows 11 | Pro']]), m0b);
    ok('H6 hand-in file: every item heading, the written box, unwritten ones marked, Mission tables as Markdown', hmd.indexOf('# ' + m0b.mission.title + ' hand-in') === 0 && hmd.indexOf('## 2. ') > 0 &&
      hmd.indexOf('my <b>note</b>') > 0 && hmd.indexOf('(not written yet)') > 0 && hmd.indexOf('| Host OS | Windows 11 \\| Pro |') > 0 && App.handinMarkdown(idx, App.emptyProgress(), m0b) === '');
    ok('H7 file name', App.handinFile(idx.byModule['1'] || m0b).indexOf('mission-') === 0 && /-hand-in\.md$/.test(App.handinFile(m0b)));
    const mvm = App.renderRoute({ idx: idx, A: A, progress: hp, ui: { fc: { deck: 'all', i: 0, flipped: false, order: null } }, pc: pc }, '#module/' + n0).html;
    ok('H8 module My work shows the hand-in', mvm.indexOf('hand-in</a></h3>') > 0 && mvm.indexOf('my &lt;b&gt;note') > 0);
    const hm = App.mergeProgress(App.setHandin(App.emptyProgress(), n0, 0, 'mine'), App.setHandin(App.setHandin(App.emptyProgress(), n0, 0, 'theirs'), n0, 2, 'other'));
    ok('H9 merge: this browser\'s box stays in place, the other text is kept', App.handinOf(hm, n0)['0'] === 'mine' && App.handinOf(hm, n0)['2'] === 'other' &&
      Object.keys(hm.kept || {}).length === 1 && Object.values(hm.kept)[0].text === 'theirs' && Object.values(hm.kept)[0].place === 'module|' + n0 + '|handin|0');
    // worst case with tables: the S3 worst case plus every page's tables full of 3-byte characters
    const bigT = JSON.parse(JSON.stringify(big)), cell = '€'.repeat(App.MAX_TABLE_TEXT);
    for (const l of idx.lessons) if (l.doc && (A.docs[l.doc].html.match(/<table>[\s\S]*?<\/table>/g) || []).some(App.isFillIn)) bigT.lessons[l.slug].tables = { '0': { h: ['h'], r: [[cell]] } };
    for (const m of idx.modules) if (m.mission.doc && (A.docs[m.mission.doc].html.match(/<table>[\s\S]*?<\/table>/g) || []).some(App.isFillIn)) bigT.modules[m.number].tables = { '0': { h: ['h'], r: [[cell]] } };
    for (const m of idx.modules) bigT.modules[m.number].handin = { '0': '€'.repeat(App.MAX_HANDIN_TEXT) };
    const bigTText = App.exportProgress(bigT), tbytes = Buffer.byteLength(bigTText, 'utf8');
    out.counts.worstCaseBytesWithTables = tbytes;
    ok('T16 worst-case progress with full tables and hand-ins fits the file cap (' + tbytes + ' bytes)', tbytes <= App.MAX_PROGRESS_BYTES && !App.importProgress(bigTText, idx).error &&
      JSON.stringify(App.importProgress(bigTText, idx).progress) === JSON.stringify(App.cleanProgress(bigT, idx)));
  }
  // old app keys
  const kv = { 'northstar-complete-curriculum-v2': '{"a":1}', 'northstar-seed': '12', 'northstar-progress-v4': '{}', 'other-app': 'x' };
  const store = { length: 4, key: i => Object.keys(kv)[i], getItem: k => kv[k] };
  const dump = App.oldProgressDump(store, '2026-11-15T21:00:00.000Z');
  ok('S3 old progress dump: every old northstar-* key, values unchanged, not the v4 key', dump.count === 2 && dump.file.keys['northstar-complete-curriculum-v2'] === '{"a":1}' && dump.file.keys['northstar-seed'] === '12' && !dump.file.keys['northstar-progress-v4'] && !dump.file.keys['other-app']);
  // every view still renders with the full S3 shape
  for (const r of ['home', 'portfolio', 'progress', 'module/' + n0, 'mission/' + n0, 'mission/' + mSeeded, 'lesson/' + s0, 'lesson/' + s1]) {
    try { const h = App.renderRoute(mk(p), '#' + r).html; checkHtml('s3 ' + r, h); rendered += 0; } catch (e) { out.errors.push('S3 render ' + r + ': ' + e.message); }
  }
  const lh = App.renderRoute(mk(p), '#lesson/' + s1).html, mh = App.renderRoute(mk(p), '#mission/' + mSeeded).html, ph = App.renderRoute(mk(p), '#portfolio').html;
  ok('S3 lesson shows saved notes', /data-notes="[^"]+"[^>]*>my note on lesson 2<\/textarea>/.test(lh));
  ok('S3 lesson notes box is not counted as a section card', !/<section class="card mynotes/.test(lh));
  ok('S3 Mission page shows attempts, seed and hand-in folder', /seed <code>4242<\/code>/.test(mh) && /data-action="mission-handin"/.test(mh) && mh.replace(/<wbr>/g, '').indexOf('My_Work\\' + App.handInFolder(idx.byModule[mSeeded]) + '\\') >= 0);
  ok('S3 portfolio shows per-module status', /1 of 32 handed in/.test(ph) && /handed in 2026-11-15/.test(ph) && /in progress 2026-11-15/.test(ph) && (ph.match(/My_Work\\/g) || []).length === 32);
  ok('S3 hand-in folders are the 32 lesson folders', new Set(idx.modules.map(App.handInFolder)).size === 32 && idx.modules.every(m => m.overview === 'Lessons/' + App.handInFolder(m) + '/00_Module_overview.html'));
})();

// Owner's S2 note: key-term definitions must show in a readable popout, not only the small native tooltip.
(function () {
  const css = fs.readFileSync(path.join(root, 'App/app.css'), 'utf8'), js = fs.readFileSync(path.join(root, 'App/app.js'), 'utf8');
  const rule = (css.match(/\.kt-pop \{[^}]*\}/) || [''])[0], fsz = /font-size: ([0-9.]+)rem/.exec(rule);
  ok('key-term popout styled at body size or larger', !!fsz && parseFloat(fsz[1]) >= 1 && /position: absolute/.test(rule));
  ok('key-term popout wired (title moved to data-def, click and keyboard open it)', /removeAttribute\('title'\)/.test(js) && /closest\('mark\.kt'\)/.test(js) && /e\.key === 'Enter'/.test(js));
})();
// fake File System Access API (in memory), to test the safe save without a browser
function fakeDir(name, files, opts) {
  opts = opts || {};
  const dirs = {}, reads = {};
  function fh(n) {
    return {
      getFile: async function () { reads[n] = (reads[n] || 0) + 1; if (opts.changeOnRead && opts.changeOnRead[n] === reads[n]) files[n] = 'CHANGED BY SOMEONE ELSE'; const t = files[n]; return { size: Buffer.byteLength(t), text: async () => t }; },
      createWritable: async function () { let buf = ''; return { write: async t => { buf += t; }, close: async () => { files[n] = buf; }, abort: async () => {} }; }
    };
  }
  return { name: name, files: files, dirs: dirs,
    getFileHandle: async function (n, o) { if (!(n in files)) { if (!(o && o.create)) { const e = new Error('nf'); e.name = 'NotFoundError'; throw e; } files[n] = ''; } return fh(n); },
    getDirectoryHandle: async function (n, o) { if (!dirs[n]) { if (!(o && o.create)) { const e = new Error('nf'); e.name = 'NotFoundError'; throw e; } dirs[n] = fakeDir(n, {}); } return dirs[n]; } };
}
const locks = { held: [], request: async function (n, fn) { this.held.push(n); return fn(); } };
async function folderTests() {
  const p = App.setNotes(App.setRead(App.emptyProgress(), s0, true), s0, 'note');
  const w1 = fakeDir('My_Work', {});
  const sorted = v => JSON.stringify(v, (k, x) => x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort((a, b) => a[0] < b[0] ? -1 : 1)) : x);
  const inFile = w => { const x = JSON.parse(w.files['progress.json']); delete x.saves; delete x.by; return sorted(x); };
  const r1 = await App.saveProgressToFolder(w1, p, idx, locks);
  ok('S3 save writes progress.json exactly (apart from the list of save ids and the release that wrote it)', inFile(w1) === sorted(p) && JSON.parse(w1.files['progress.json']).saves.length === 1 && !r1.unchanged);
  ok('Progress page names the number of hand-in folders the save makes', App.renderRoute({ idx, A, progress: App.emptyProgress(), ui: {}, pc: null, now: 0 }, '#progress').html.indexOf('makes the ' + Object.keys(w1.dirs).length + ' hand-in folders') >= 0);
  ok('S3 save makes the 32 hand-in folders', Object.keys(w1.dirs).length === 32 && idx.modules.every(m => w1.dirs[App.handInFolder(m)]));
  ok('S3 save takes a Web Lock on the file', locks.held.indexOf('northstar-file:My_Work/progress.json') >= 0);
  const once = w1.files['progress.json'];
  const r2 = await App.saveProgressToFolder(w1, p, idx, locks);
  ok('S3 save again: unchanged', r2.unchanged && inFile(w1) === sorted(p) && w1.files['progress.json'] === once);
  const other = App.setRead(App.emptyProgress(), s1, true);
  const r3 = await App.saveProgressToFolder(w1, other, idx, locks);
  ok('S3 save merges the folder copy first', App.isRead(r3.progress, s0) && App.isRead(r3.progress, s1) && App.notesOf(r3.progress, s0) === 'note' && inFile(w1) === sorted(App.importProgress(App.exportProgress(r3.progress), idx).progress));
  const w2 = fakeDir('My_Work', { 'progress.json': 'my own file, not progress' });
  let refused = false; try { await App.saveProgressToFolder(w2, p, idx, locks); } catch (e) { refused = /not a progress file/.test(e.message); }
  ok('S3 save refuses to overwrite a non-progress progress.json', refused && w2.files['progress.json'] === 'my own file, not progress');
  const w3 = fakeDir('My_Work', { 'x.json': 'A' }, { changeOnRead: { 'x.json': 2 } });
  let raced = false; try { await App.safeWrite(w3, 'x.json', 'NEW', 'A', locks); } catch (e) { raced = /changed while saving/.test(e.message); }
  ok('S3 safe save refuses when the file changes between check and write', raced && w3.files['x.json'] === 'CHANGED BY SOMEONE ELSE');
  const w4 = fakeDir('My_Work', { 'x.json': 'B' });
  let stale = false; try { await App.safeWrite(w4, 'x.json', 'NEW', 'A', locks); } catch (e) { stale = /changed while saving/.test(e.message); }
  ok('S3 safe save refuses a stale baseline', stale && w4.files['x.json'] === 'B');
  let nolock = false; try { await App.safeWrite(fakeDir('d', {}), 'x.json', 'NEW', null, null); } catch (e) { nolock = /Web Locks/.test(e.message); }
  ok('S3 safe save needs Web Locks', nolock);
  const root = fakeDir('Course', {}); root.dirs['App'] = fakeDir('App', {}); root.dirs['My_Work'] = fakeDir('My_Work', {});
  let wrong = false; try { await App.myWorkDir(fakeDir('Desktop', {})); } catch (e) { wrong = /Pick the course folder/.test(e.message); }
  ok('S3 folder pick: course root or My_Work only', (await App.myWorkDir(root)) === root.dirs['My_Work'] && (await App.myWorkDir(w1)) === w1 && wrong);
}
// ------------------------------------------------------------------ S4: section checks, Try it boxes, module tests
(function s4() {
  const N = App.normalize, G = App.gradeItem;
  ok('S4 normalize: case, spaces, curly quotes, outer quotes, trailing stop', N('  The  CIA Triad. ') === 'the cia triad' && N('“admin”') === 'admin' &&
    N('it’s') === "it's" && N('CVE-2017-5638') === 'cve-2017-5638' && N('"25/25"') === '25/25');
  ok('S4 normalize keeps what matters', N('20') !== N('2 0') && N('3') !== N('3.5') && N('') === '' && N(null) === '' && N('10.0.2.15') === '10.0.2.15');
  const chq = { type: 'choice', prompt: 'p', options: ['a', 'b', 'c'], answer: 1, explanation: 'E-choice' };
  const fiq = { type: 'fill', prompt: 'p', accepted: ['CIA triad', 'CIA'], explanation: 'E-fill' };
  const fmq = { type: 'format', prompt: 'p', pattern: '^[0-9]{1,3}(\\.[0-9]{1,3}){3}$', example: '10.0.2.15', explanation: 'E-format' };
  const sfq = { type: 'self', prompt: 'p', expected: 'X-expected', explanation: 'E-self' };
  ok('S4 choice: right index only', G(chq, '1').correct && G(chq, 1).correct && !G(chq, '0').correct && !G(chq, '').correct && !G(chq, '').answered && !G(chq, undefined).answered);
  ok('S4 fill: accepted answers after normalize, nothing else', G(fiq, 'cia TRIAD.').correct && G(fiq, '"CIA"').correct && !G(fiq, 'triad').correct && !G(fiq, 'the cia triad').correct && !G(fiq, '   ').answered);
  ok('S4 format: shape only, never graded', G(fmq, '192.168.1.20').formatOk && !G(fmq, 'my ip').formatOk && G(fmq, '192.168.1.20').graded === false && G(fmq, '1.2.3.4').correct === null);
  ok('S4 self-check: never graded', G(sfq, 'anything').graded === false && G(sfq, 'anything').correct === null);
  const sb = App.scoreBlock([chq, fiq, chq, fmq, sfq], { 0: '1', 1: 'cia', 2: '0', 3: '1.2.3.4', 4: 'x' });
  ok('S4 partial: 2 of 3 auto-graded correct; format and self not counted', sb.correct === 2 && sb.total === 3);
  const blk = { id: 'q|x|t|0', kind: 'tryit', key: 'Try it', items: [chq, fiq, fmq, sfq] };
  const before = App.quizBlock(blk, null, idx), after = App.quizBlock(blk, { resp: { 0: '1' }, done: true, score: App.scoreBlock(blk.items, { 0: '1' }) }, idx);
  ok('S4 explanations and answers hidden before submit', !/E-choice|E-fill|E-format|E-self|X-expected|Answer:|Accepted:/.test(before) && /data-action="quiz-submit"/.test(before));
  ok('S4 explanations shown after submit', ['E-choice', 'E-fill', 'E-format', 'E-self', 'X-expected'].every(t => after.indexOf(t) >= 0) &&
    /1 of 2 auto-graded answers correct \(50%\)/.test(after) && /data-action="quiz-reset"/.test(after) && !/data-action="quiz-submit"/.test(after));
  ok('S4 Try it labels: format and self never shown as auto-graded', (before.match(/qkind auto/g) || []).length === 2 &&
    /qkind format[^<]*Format check only/.test(before) && /qkind self[^<]*Self-check/.test(before));
  // every answer in the real files grades correct with the app's own grader, and no wrong option does
  const qz = C.quizzes || {}, items = [];
  for (const s of Object.keys(qz)) for (const part of ['sections', 'tryit']) for (const k of Object.keys(qz[s][part] || {})) qz[s][part][k].forEach(it => items.push(it));
  for (const m of idx.modules) (m.test || []).forEach(it => items.push(it));
  for (const c of C.checkpoints || []) c.questions.forEach(it => items.push(it));   // Phase 5 step 3
  const badAns = items.filter(it => {
    if (it.type === 'choice') return !G(it, String(it.answer)).correct || it.options.some((o, j) => j !== it.answer && G(it, String(j)).correct);
    if (it.type === 'fill') { const ns = it.accepted.map(N); return ns.some(x => !x) || new Set(ns).size !== ns.length || it.accepted.some(a => !G(it, a).correct); }
    if (it.type === 'format') return !G(it, it.example).formatOk;
    return it.type !== 'self';
  });
  ok('S4 every real answer grades correct with the app grader', badAns.length === 0);
  // Audit fix (December 18, 2026): choice options show in a fixed shuffled order; each radio keeps its source index.
  const OO = App.optionOrder, isPerm = (a, n) => a.length === n && new Set(a).size === n && a.every(x => x >= 0 && x < n);
  let permOk = true, moved = 0;
  for (let n = 1; n <= 8; n++) for (let k = 0; k < 50; k++) {
    const a = OO('key' + k + '|' + n, n);
    if (!isPerm(a, n) || OO('key' + k + '|' + n, n).join() !== a.join()) permOk = false;
    if (n > 1 && a[0] !== 0) moved++;
  }
  ok('S4 option order: a stable permutation, and not the source order', permOk && moved > 200);
  const chRadios = [...before.matchAll(/<input type="radio" name="[^"]*" value="(\d+)"[^>]*> ([^<]*)<\/label>/g)];
  ok('S4 option order: each radio keeps its source index and its own text', chRadios.length === 3 &&
    chRadios.every(m => chq.options[Number(m[1])] === m[2]) && new Set(chRadios.map(m => m[1])).size === 3);
  let firstIsAns = 0, chTotal = 0;
  for (const slug of Object.keys(qz)) for (const b of App.lessonBlocks(idx, slug)) b.items.forEach((it, i) => {
    if (it.type !== 'choice') return;
    chTotal++; if (OO(b.id + '|' + i, it.options.length)[0] === it.answer) firstIsAns++;
  });
  // (a release fixture holds a few lessons only, where a share means little: the share is checked on 500+ items)
  ok('S4 option order: the answer is shown first for at most 35% of real choice items (was 39-40% in source order)',
    chTotal < 500 || firstIsAns / chTotal <= 0.35);
  out.counts.answerShownFirst = chTotal ? Math.round(1000 * firstIsAns / chTotal) / 10 : null;
  out.counts.quizItems = items.length;
  // MF-147 (January 1, 2027): what a command printed in a Try it part waits under "Compare your output" (foldOutputs)
  const FO = h => (App.foldOutputs ? App.foldOutputs(h) : h), P = (...x) => x.map(y => '<p>' + y + '</p>').join('\n') + '\n', CODE = (l, t) => '<pre><code class="language-' + l + '">' + t + '\n</code></pre>\n';
  const shut = h => (h.match(/<details class="output">[\s\S]*?<\/details>/g) || []), seen = h => h.replace(/<details class="output">[\s\S]*?<\/details>/g, '[fold]').replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
  const PT = '<strong>Part 1: Count</strong>', LX = '<strong>Linux</strong>', BASH = CODE('bash', '# Count\nwc -l a'), OUT7 = CODE('text', '7 a');
  let fo = FO(P(PT, 'Do: run it.', LX) + BASH + OUT7 + P('Expected: seven lines.', 'If it differs: run it again.'));
  ok('MF-147 output, Expected and If it differs fold together, closed, the command stays', seen(fo) === 'Part 1: Count Do: run it. Linux # Count wc -l a [fold]' && shut(fo).length === 1 && /7 a[\s\S]*seven lines[\s\S]*run it again/.test(shut(fo)[0]));
  ok('MF-147 the summary says what is inside', /<summary>Compare your output <span class="hint">Part 1: the printed result, what to expect, what to do if yours differs<\/span><\/summary>/.test(fo));
  ok('MF-147 a marked block stays open, its Expected folds', seen(FO(P(PT, LX) + BASH + CODE('text keep-open', '7 a') + P('Expected: seven lines.'))) === 'Part 1: Count Linux # Count wc -l a 7 a [fold]');
  ok('MF-147 an input file, a log to read and a command for the test machine stay open', [P('Do: read this log.') + OUT7 + P(LX) + BASH, P(LX) + BASH + P('Save these lines as b.txt:') + OUT7, P(LX) + BASH + P(LX) + CODE('text', '# Install\nsudo apt install jq')].every(h => FO(h) === h));
  ok('MF-147 a line that says it is output folds with its block', ['Expected (your numbers differ):', 'Output:', 'On a clean Windows 11 test VM, the last command printed this:', 'From the lab VM\'s run:'].every(x => seen(FO(P(LX) + BASH + P(x) + OUT7)) === 'Linux # Count wc -l a [fold]'));
  fo = FO(P(LX) + BASH + OUT7 + P('Expected: <code>a?. b</code> has seven lines. Which line is new? Then write it down.', 'If it differs: run it again.'));
  ok('MF-147 a question inside Expected stays in view below the fold', /\[fold\] Which line is new\? Then write it down\.$/.test(seen(fo)) && /a\?\. b<\/code> has seven lines\.<\/p>\s*<p>If it differs/.test(shut(fo)[0] || ''));
  ok('MF-147 an Expected that only asks stays whole', FO(P(LX) + BASH + P('Expected: which line is new, and why?')) === P(LX) + BASH + P('Expected: which line is new, and why?'));
  ok('MF-147 a part without a command stays as it is', FO(P(PT, 'Do: write a note.', 'Expected: three sentences.', 'If it differs: shorten it.')) === P(PT, 'Do: write a note.', 'Expected: three sentences.', 'If it differs: shorten it.'));
  fo = FO(P(PT, 'Do: predict the count, then run it.', LX) + BASH + OUT7 + P('Now add a line.', LX) + BASH + OUT7 + P('<strong>Part 2: Again</strong>', LX) + BASH + P('Expected: eight.'));
  ok('MF-147 several folds have names of their own, and the guess is asked for once', JSON.stringify([...fo.matchAll(/<summary>([\s\S]*?) <span class="hint">([^:]*):/g)].map(m => m[1] + '|' + m[2])) ===
    JSON.stringify(['Compare your output (write your guess first)|Part 1, 1 of 2', 'Compare your output|Part 1, 2 of 2', 'Compare your output|Part 2']) && /data-action="outputs-all"/.test(fo));
  const TBL = '<div class="tbl" data-tbl="x|0"><table><tbody><tr><td contenteditable="true"></td></tr></tbody></table></div>\n';
  ok('MF-147 a table never folds', FO(P(LX) + BASH + OUT7 + TBL + P('Expected: a full table.')).indexOf('</details>\n' + TBL) > 0);
  ok('MF-147 steps in a list fold inside their own step', /<li>\s*<p>Run:<\/p>[\s\S]*<details class="output">[\s\S]*Step 1[\s\S]*<\/details>\n?<\/li>\n<li>Stop\.<\/li>/.test(FO('<ol>\n<li>\n' + P('Run:', LX) + BASH + OUT7 + '</li>\n<li>Stop.</li>\n</ol>')));
  // January 2, 2027, the second reader's findings
  const DO = P(LX) + BASH + OUT7, REPAIR = CODE('bash', '# Install\nsudo apt install jq');
  for (const x of ['If it differs: if jq is missing, install it. This changes your system:', 'If it differs: rerun Part 1, then use the next command to repair the file.'])
    ok('MF-147 a paragraph that leads in the command below it stays in view with it: ' + x, seen(FO(DO + P(x, LX) + REPAIR)) === 'Linux # Count wc -l a [fold] ' + x + ' Linux # Install sudo apt install jq');
  for (const x of ['For each domain, decide: allow or block.', 'Put them in the order you would triage them.', 'Work out why line 2 fails.', 'Count the waiting packages.', 'Mark the odd one.', 'Match each line to a rule.', 'In your note, also say why.', 'Undo it with git revert.'])
    ok('MF-147 a task inside Expected stays in view: ' + x, seen(FO(DO + P('Expected: seven lines. ' + x))).endsWith('[fold] ' + x));
  ok('MF-147 a result that only sounds like a task folds', /\[fold\]$/.test(seen(FO(DO + P('Expected: seven lines. Match for match, they equal the worked example.')))));
  const WARN = (x, y) => { const f = FO(DO + P(x)); return seen(f) === 'Linux # Count wc -l a [fold] ' + y; };
  ok('MF-147 a warning under If it differs stays in view, the rest folds', WARN('If it differs: the count can be 8. On a work PC, don\'t run it: it raises a real alert. Rerun the block.', 'On a work PC, don\'t run it: it raises a real alert.'));
  ok('MF-147 a warning right after the label gets a capital letter', WARN('If it differs: don&#39;t paste the paths into shared notes. An empty list is fine.', 'Don&#39;t paste the paths into shared notes.'));
  ok('MF-147 a warning inside Expected stays in view, before the next step', WARN('Expected: seven lines. Keep the image on your own disk and never publish it. Which line is new?', 'Keep the image on your own disk and never publish it. Which line is new?'));
  ok('MF-147 a warning that leans on the sentence before it brings it along', WARN('If it differs: the count can be 8. The report names real hosts. Don\'t share it.', 'The report names real hosts. Don\'t share it.'));
  ok('MF-147 a message in code that ends with a full stop ends the sentence', WARN('If it differs: look for <code>File read.</code> If your antivirus blocks it, don\'t add an exclusion.', 'If your antivirus blocks it, don\'t add an exclusion.'));
  ok('MF-147 a warning in a list under If it differs stays in view', WARN('If it differs:</p>\n<ul>\n<li>An empty list is fine.</li>\n<li>On a managed PC, don\'t change the setting.</li>\n</ul>\n<p>Done.', 'On a managed PC, don\'t change the setting. Done.'));
  ok('MF-147 a "don\'t" that describes a result is no warning', /\[fold\]$/.test(seen(FO(DO + P('If it differs: the numbers don\'t match when the file changed.')))));
  for (const x of ['Do: write what you expect each of the three to print, then run it.', 'Do: write down what you expect if the rule is gone.'])
    ok('MF-147 the title asks for the guess: ' + x, /write your guess first/.test(FO(P(x) + DO)));
  // every lesson: nothing lost, and no printed result in view unless it is marked
  out.counts.outputFolds = 0;
  const letters = h => h.replace(/<summary>[\s\S]*?<\/summary>|<[^>]*>/g, ' ').toLowerCase().split(/\s+/).sort().join(' '); // a warning that leaves its sentence gets a capital
  const plain = h => h.replace(/<[^>]*>/g, '').replace(/&#39;/g, "'").replace(/\s+/g, ' ').trim();
  const DONT = /(?:^|[.:;,(] |\b(?:and|then|but|so) )(?:don't|do not|never) (?:run|publish|paste|delete|change|add|copy|stop|kill|install|loosen|use|load|point|test|write|replace|remove|leave|share|post|upload|commit|scan|try|open)\b|\b(?:lab guest|lab VM) only\b|\bchanges the system\b/i;
  for (const l of idx.lessons.filter(x => x.doc)) {
    const t = App.splitSections(A.docs[l.doc].html).sections.find(s => s.heading === 'Try it'); if (!t) continue;
    const f = FO(t.body), card = App.renderRoute(mk(App.emptyProgress()), '#lesson/' + l.slug).html.split('<section class="card ').find(c => c.startsWith('try"')) || '', folds = shut(card);
    out.counts.outputFolds += folds.length;
    ok('MF-147 ' + l.slug + ': no word lost', letters(f.replace(/<p class="actions"><button[^>]*data-action="outputs-all">[^<]*<\/button><\/p>/, '')) === letters(t.body));
    ok('MF-147 ' + l.slug + ': no output in view, apart from marked input', !/<pre><code class="language-(?:bash|powershell)">[^<]*<\/code><\/pre>\s*<pre><code class="language-text">/.test(card.replace(/<details class="output">[\s\S]*?<\/details>/g, '')));
    ok('MF-147 ' + l.slug + ': answer boxes, tables and commands stand outside the folds', folds.every(x => !/<form|<table|contenteditable|language-(?:bash|powershell)|<summary>[\s\S]*<summary>/.test(x)));
    const last = [...f.matchAll(/<p>((?:(?!<\/?p>)[\s\S])*)<\/p>\s*<\/details>\s*<p><strong>(?:Linux|Windows)/g)].map(m => plain(m[1])).filter(x => /^If /.test(x) && /:$|\b(?:the next (?:command|block)|with this block|the block below)\b/i.test(x));
    ok('MF-147 ' + l.slug + ': no command stands in view without the folded line that leads it in ' + last, !last.length);
    const hidden = shut(f).flatMap(x => x.replace(/<pre>[\s\S]*?<\/pre>|<summary>[\s\S]*?<\/summary>/g, '').match(/<(p|li)>[\s\S]*?<\/\1>/g) || []).map(plain).filter(x => DONT.test(x));
    ok('MF-147 ' + l.slug + ': no warning waits under a fold ' + hidden, !hidden.length);
  }
  ok('MF-147 Missions keep their text in view', idx.modules.every(m => !m.mission.doc || App.renderRoute(mk(App.emptyProgress()), '#mission/' + m.number).html.indexOf('<details class="output">') < 0));
  // the pilot lesson: checks in place, scores into progress
  const correctResp = b => { const r = {}; b.items.forEach((it, i) => { r[i] = it.type === 'choice' ? String(it.answer) : it.type === 'fill' ? it.accepted[0] : it.type === 'format' ? it.example : 'my notes'; }); return r; };
  for (const slug of Object.keys(qz)) {
    const blocks = App.lessonBlocks(idx, slug), ui = { fc: { deck: 'all', i: 0, flipped: false, order: null } };
    const sec = blocks.filter(b => b.kind === 'section'), tri = blocks.filter(b => b.kind === 'tryit');
    const h0 = App.renderRoute({ idx, A, progress: App.emptyProgress(), ui, pc, now: 0 }, '#lesson/' + slug).html;
    const cards = h0.split('<section class="card ').slice(1);
    const placed = cards.every((c, j) => !c.startsWith('check') || (j > 0 && cards[j - 1].startsWith('concept') &&
      c.indexOf('Check: ' + App.esc(cards[j - 1].match(/<h2>([\s\S]*?)<\/h2>/)[1].replace(/<[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&'))) >= 0));
    const tryCard = cards.filter(c => c.startsWith('try"'))[0] || '';
    ok('S4 ' + slug + ': one check right after each concept section', placed && cards.filter(c => c.startsWith('check')).length === sec.length && sec.length === (idx.bySlug[slug].concepts || []).length);
    ok('S4 ' + slug + ': Try it boxes inside the Try it card', tryCard.indexOf('tryit-boxes') >= 0 && (tryCard.match(/<form class="quiz/g) || []).length === tri.length && tri.length > 0);
    // S5 M3 (Owner): each Part's boxes sit right under that Part: after its lead-in, before the next Part's lead-in.
    const leads = [...tryCard.matchAll(/<p><strong>([\s\S]*?)<\/strong>/g)].map(m => ({ at: m.index, label: App.partLabel(m[1]) })).filter(x => x.label);
    const forms = [...tryCard.matchAll(/<form class="quiz[^"]*" data-quiz="([^"]+)"/g)].map(m => ({ at: m.index, id: m[1] }));
    const underPart = tri.every(b => {
      if (b.key === 'Try it') return leads.length === 0;
      const i = leads.findIndex(x => App.partKey(x.label) === App.partKey(b.key)), f = forms.find(x => x.id === App.esc(b.id));
      return i >= 0 && !!f && f.at > leads[i].at && (i + 1 >= leads.length || f.at < leads[i + 1].at);
    });
    ok('S5 ' + slug + ': each Try it Part\'s boxes sit under that Part', underPart);
    ok('S4 ' + slug + ': not scored before submit', /Lesson checks: no score saved yet/.test(h0) && (h0.match(/data-action="quiz-submit"/g) || []).length === blocks.length);
    let pr = App.emptyProgress(), early = false, r = null;
    // every block goes through a page load (MF-3); blocks without auto-graded questions come first and are not needed (MF-1595)
    const load = p => App.readRecord(App.recordText(p), App.partsText(p), idx), graded = blocks.filter(App.isGraded), T1 = '2026-12-31T10:00:00.000Z', T2 = '2027-01-02T10:00:00.000Z';
    blocks.filter(b => !App.isGraded(b)).concat(graded).forEach((b, i) => { r = App.submitBlock(idx, pr, {}, b.id, correctResp(b), T1); if (i < blocks.length - 1 && r.saved !== null) early = true; pr = load(r.progress); });
    ok('S4 ' + slug + ': lesson score saved only after every graded block, over several visits, 100 when all right', !early && r.saved === 100 && JSON.stringify(pr.lessons[slug].quiz) === JSON.stringify({ best: 100, last: 100, attempts: 1, first: 100, firstOn: T1, on: T1 }));
    r = App.submitBlock(idx, pr, ui, graded[0].id, {}, T2); pr = r.progress;
    r = App.submitBlock(idx, pr, ui, graded[0].id, {}, T2); pr = r.progress;   // twice in one visit: one attempt
    const q2 = pr.lessons[slug].quiz;
    ok('S4 ' + slug + ': resubmit keeps best, updates last, counts attempts', r.saved < 100 && q2.best === 100 && q2.last === r.saved && q2.attempts === 2 && q2.first === 100 && q2.firstOn === T1 && q2.on === T2);
    ok('S4 ' + slug + ': saved score survives cleanProgress', JSON.stringify(App.cleanProgress(JSON.parse(JSON.stringify(pr)), idx)) === JSON.stringify(pr));
    const h1 = App.renderRoute({ idx, A, progress: pr, ui, pc, now: 0 }, '#lesson/' + slug).html;
    ok('S4 ' + slug + ': page shows the saved score and feedback', /Lesson checks: best 100%, last \d+% \(2 attempts\)\. First: 100% on /.test(h1) && /Not answered/.test(h1) && /class="fb ok"/.test(h1));
  }
  // ---- R-24 (January 2027): what a module test shows before and after it is handed in, excerpts, and the looking-back part
  function moduleTestPage(m, mb, before) {
    const n = m.number, form = (h, id) => { const a = h.indexOf('data-quiz="' + id + '"'); return h.slice(a, h.indexOf('</form>', a)); };
    const page = (p, more) => App.renderRoute(Object.assign({ idx, A, progress: p, ui: {}, pc, now: 0 }, more), '#module/' + n).html;
    const T = '2027-01-05T10:00:00.000Z', open0 = form(before, mb.id), names = mb.items.map(q => 'Lesson ' + idx.bySlug[q.lesson].number + ': ');
    ok('R-24 module ' + n + ': no question names its lesson before the test is handed in', !/Lesson [0-9ABC]+\.\d/.test(open0.replace(/<pre[\s\S]*?<\/pre>/g, '')) && open0.indexOf('#lesson/') < 0);
    const none = App.submitBlock(idx, App.emptyProgress(), {}, mb.id, {}, T).progress, all = App.submitBlock(idx, App.emptyProgress(), {}, mb.id, correctResp(mb), T).progress;
    const missed = form(page(none), mb.id), right = form(page(all), mb.id), uniq = new Set(mb.items.map(q => q.lesson)).size;
    ok('R-24 module ' + n + ': afterward each question links its lesson, and the lessons of the misses are listed once', (missed.match(/class="small taught"/g) || []).length === mb.items.length &&
      ((missed.match(/<ul class="missed-lessons">(.*?)<\/ul>/) || ['', ''])[1].match(/<li>/g) || []).length === uniq && names.every(x => missed.indexOf(x) >= 0) && right.indexOf('missed-lessons') < 0);
    Object.keys(m.testEvidence || {}).forEach(k => {
      const box = h => (h.match(/<pre tabindex="0" role="region"[^>]*>/g) || []).length, used = mb.items.filter(q => q.evidence === k).length;
      if (!used) return;
      const all3 = [1, 2, 3, 4, 5].every(t => { const o = App.questionOrder(mb, false, t), at = o.map((i, a) => mb.items[i].evidence === k ? a : -1).filter(a => a >= 0); return at.length === used && at[at.length - 1] - at[0] === used - 1 && new Set(o).size === mb.items.length; });
      ok('R-24 module ' + n + ': the excerpt stands once, above its questions, also on a retry', box(open0) === new Set(mb.items.map(q => q.evidence).filter(Boolean)).size && all3);
      const one = JSON.parse(JSON.stringify(mb)); one.evidence[k].text += ' ';
      ok('R-24 module ' + n + ': a changed excerpt makes its questions new ones', (() => { const C2 = Object.assign({}, idx, { questions: {}, byModule: Object.assign({}, idx.byModule, { [n]: Object.assign({}, m, { testEvidence: one.evidence }) }) });
        const a = App.questionsOf(idx, 'module:' + n).keys[mb.id], b = App.questionsOf(C2, 'module:' + n).keys[mb.id]; return a.every((x, i) => (x === b[i]) === (mb.items[i].evidence !== k)); })());
    });
    const rb = App.moduleReview(idx, n);
    if (!rb) return;
    const r = App.submitBlock(idx, App.emptyProgress(), {}, rb.id, correctResp(rb), T), h = form(page(r.progress), rb.id), track = Object.keys(idx.tracks)[0];
    ok('R-24 module ' + n + ': looking back keeps its answers and stores no score', r.saved === null && !Object.keys(r.progress.modules).length && h.indexOf(rb.items.length + ' of ' + rb.items.length + ' auto-graded') >= 0 &&
      JSON.stringify(App.cleanProgress(JSON.parse(JSON.stringify(r.progress)), idx)) === JSON.stringify(r.progress));
    const half = Object.keys(idx.tracks).filter(t => { const k = rb.items.filter(q => idx.tracks[t].set[q.lesson]).length; return k && k < rb.items.length; })[0];
    if (half) {
      const at = Object.assign(App.emptyProgress(), { settings: { track: half } }), hid = rb.items.map((q, i) => idx.tracks[half].set[q.lesson] ? -1 : i).filter(i => i >= 0)[0];
      const a = App.submitBlock(idx, App.setDraft(idx, at, rb.id, hid, '1'), {}, rb.id, correctResp(rb), T).progress, b = Object.assign({}, a, { settings: {} }), s = App.blockState(idx, b, rb);
      ok('R-24 module ' + n + ': a part handed in on a track opens no question that the track hides', App.blockState(idx, a, rb).done && !s.done && s.resp[hid] === '1' && form(page(b), rb.id).indexOf('class="fb') < 0);
    }
    for (const t of Object.keys(idx.tracks)) {
      const p = Object.assign(App.emptyProgress(), { settings: { track: t } }), want = rb.items.filter(q => idx.tracks[t].set[q.lesson]).length, f = page(p);
      ok('R-24 module ' + n + ', track ' + t + ': looking back asks only about lessons of the track', App.reviewShown(idx, p, rb).length === want && (want ? (form(f, rb.id).match(/<fieldset/g) || []).length === want : f.indexOf('data-quiz="' + rb.id + '"') < 0));
    }
  }
  for (const m of idx.modules.filter(x => x.testRevised).slice(0, 2)) { // the note on a score from the earlier questions
    const n = m.number, mb = App.moduleBlock(idx, n), T = '2027-01-05T10:00:00.000Z', note = p => (App.renderRoute({ idx, A, progress: p, ui: {}, pc, now: 0 }, '#module/' + n).html.match(/(This|The best) score is from the earlier questions/) || [''])[0];
    const rec = (x) => App.cleanProgress({ version: 4, lessons: {}, modules: { [n]: Object.assign({ test: { best: 90, last: 90, attempts: 1 } }, x) } }, idx), old = rec({ since: 90 }), again = App.submitBlock(idx, old, {}, mb.id, {}, T).progress;
    ok('R-24 module ' + n + ': a score from before the questions changed is named, also with an older since', /^This/.test(note(rec({}))) && /^This/.test(note(old)) && /^The best/.test(note(again)) && again.modules[n].since === 0 && again.modules[n].rev === m.testRevised && note(App.submitBlock(idx, App.emptyProgress(), {}, mb.id, {}, T).progress) === '');
    ok('R-24 module ' + n + ': joining two copies keeps the score of the newer questions', [[again, old], [old, again]].every(x => { const y = App.mergeProgress(x[0], x[1]).modules[n]; return y.since === 0 && y.rev === m.testRevised && y.test.best === 90; }));
  }
  for (const m of idx.modules) {
    const mb = App.moduleBlock(idx, m.number);
    if (!mb) continue;
    const ui = {}, h0 = App.renderRoute({ idx, A, progress: App.emptyProgress(), ui, pc, now: 0 }, '#module/' + m.number).html;
    ok('S4 module ' + m.number + ': test card before the Mission card', h0.indexOf('id="module-test"') >= 0 && h0.indexOf('id="module-test"') < h0.indexOf('card handin') && /Submit test/.test(h0) && /Module test: no score saved yet/.test(h0));
    const resp = {}; mb.items.forEach((it, i) => { if (i % 2 === 0) resp[i] = it.type === 'choice' ? String(it.answer) : it.accepted[0]; });
    const want = Math.round(100 * Math.ceil(mb.items.length / 2) / mb.items.length);
    let r = App.submitBlock(idx, App.emptyProgress(), ui, mb.id, resp, '2026-12-31T10:00:00.000Z');
    ok('S4 module ' + m.number + ': partial score saved to modules.' + m.number + '.test', r.saved === want && JSON.stringify(r.progress.modules[m.number].test) === JSON.stringify({ best: want, last: want, attempts: 1, first: want, firstOn: '2026-12-31T10:00:00.000Z', on: '2026-12-31T10:00:00.000Z' }));
    const p1 = r.progress;
    r = App.submitBlock(idx, p1, ui, mb.id, correctResp(mb));
    ok('S4 module ' + m.number + ': retake keeps best and survives clean and merge', r.progress.modules[m.number].test.best === 100 && r.progress.modules[m.number].test.attempts === 2 &&
      JSON.stringify(App.cleanProgress(JSON.parse(JSON.stringify(r.progress)), idx)) === JSON.stringify(r.progress) &&
      App.mergeProgress(p1, r.progress).modules[m.number].test.best === 100);
    out.counts.moduleTests = (out.counts.moduleTests || 0) + 1;
    moduleTestPage(m, mb, h0);
  }
  out.counts.quizLessons = Object.keys(qz).length;
  // ---- Phase 5 step 3: checkpoints. A card on the page of the module each follows and on no other, one roadmap row
  // each, scores saved to progress.checkpoints (practice only: module scores untouched), clean and merge keep them.
  const cps = C.checkpoints || [];
  const home0 = App.renderRoute({ idx, A, progress: App.emptyProgress(), ui: {}, pc, now: 0 }, '#home').html;
  ok('P5-3 one roadmap row per checkpoint, each linked', (home0.match(/class="checkpoint-row"/g) || []).length === cps.length &&
    cps.every(c => home0.indexOf('href="#checkpoint/' + c.number + '"') >= 0));
  for (const m of idx.modules) {
    const h = App.renderRoute({ idx, A, progress: App.emptyProgress(), ui: {}, pc, now: 0 }, '#module/' + m.number).html;
    const c = cps.filter(x => x.after === m.number)[0];
    ok('P5-3 module ' + m.number + ': checkpoint card only after the module it follows', c ? (h.indexOf('id="checkpoint"') > h.indexOf('card handin') &&
      h.indexOf('href="#checkpoint/' + c.number + '"') >= 0 && /Practice only/.test(h)) : h.indexOf('id="checkpoint"') < 0);
  }
  for (const c of cps) {
    const cb = App.checkpointBlock(idx, String(c.number)), ui = {};
    const h0 = App.renderRoute({ idx, A, progress: App.emptyProgress(), ui, pc, now: 0 }, '#checkpoint/' + c.number).html;
    ok('P5-3 checkpoint ' + c.number + ': page has every question and a submit button', !!cb && cb.items.length === c.questions.length &&
      (h0.match(/<fieldset class="qitem">/g) || []).length === c.questions.length && /Submit test/.test(h0) && new RegExp('Checkpoint ' + c.number + ': no score saved yet').test(h0));
    const resp = {}; cb.items.forEach((it, i) => { if (i % 2 === 0) resp[i] = it.type === 'choice' ? String(it.answer) : it.accepted[0]; });
    const want = Math.round(100 * Math.ceil(cb.items.length / 2) / cb.items.length);
    let r = App.submitBlock(idx, App.emptyProgress(), ui, cb.id, resp, '2026-12-31T10:00:00.000Z');
    ok('P5-3 checkpoint ' + c.number + ': score saved to progress.checkpoints only', r.saved === want &&
      JSON.stringify(r.progress.checkpoints) === JSON.stringify({ [c.number]: { best: want, last: want, attempts: 1, first: want, firstOn: '2026-12-31T10:00:00.000Z', on: '2026-12-31T10:00:00.000Z' } }) &&
      JSON.stringify(r.progress.modules) === '{}' && JSON.stringify(r.progress.lessons) === '{}');
    const p1 = r.progress;
    r = App.submitBlock(idx, p1, ui, cb.id, correctResp(cb));
    const p2 = App.setRead(r.progress, s0, true), s2 = (p2.checkpoints || {})[c.number] || {};
    ok('P5-3 checkpoint ' + c.number + ': retake keeps best; survives other edits, clean, merge and export/import', r.saved === 100 &&
      s2.best === 100 && s2.attempts === 2 && !!p2.checkpoints &&
      JSON.stringify(App.cleanProgress(JSON.parse(JSON.stringify(p2)), idx)) === JSON.stringify(p2) &&
      ((App.mergeProgress(App.emptyProgress(), p2).checkpoints || {})[c.number] || {}).best === 100 &&
      ((App.mergeProgress(p1, App.emptyProgress()).checkpoints || {})[c.number] || {}).best === want &&
      JSON.stringify(App.importProgress(App.exportProgress(p2), idx).progress) === JSON.stringify(p2));
    const h1 = App.renderRoute({ idx, A, progress: p2, ui: {}, pc, now: 0 }, '#progress').html;
    ok('P5-3 checkpoint ' + c.number + ': progress page shows the score', h1.indexOf('href="#checkpoint/' + c.number + '"') >= 0 && /best 100%, last 100%/.test(h1));
    ok('P5-3 checkpoint ' + c.number + ': title', App.titleFor(idx, App.parseRoute(idx, '#checkpoint/' + c.number)) === 'Checkpoint ' + c.number + ': Modules ' + c.covers[0] + ' to ' + c.after);
  }
  ok('P5-3 unknown checkpoints are not found and their scores are shown nowhere, but not lost (MF-38)', App.parseRoute(idx, '#checkpoint/99').view === 'notfound' &&
    JSON.stringify(App.cleanProgress({ version: 4, lessons: {}, checkpoints: { 99: { best: 50, last: 50, attempts: 1 } } }, idx)) === JSON.stringify(Object.assign(App.emptyProgress(), { more: { checkpoints: { 99: { best: 50, last: 50, attempts: 1 } } } })));
  out.counts.checkpoints = cps.length;
})();
// ------------------------------------------------------------------ WU: lab write-ups and portfolio export (December 11, 2026)
function wuDir(name, files, dirs) {
  files = files || {}; dirs = dirs || {};
  function fh(n) {
    return { kind: 'file', name: n,
      getFile: async function () { const t = files[n]; return { size: Buffer.byteLength(t), text: async () => t, arrayBuffer: async () => new Uint8Array(Buffer.from(t)).buffer }; },
      createWritable: async function () { let buf = ''; return { write: async t => { buf += (typeof t === 'string' ? t : t.__text); }, close: async () => { files[n] = buf; }, abort: async () => {} }; } };
  }
  const d = { kind: 'directory', name: name, files: files, dirs: dirs,
    getFileHandle: async function (n, o) { if (!(n in files)) { if (!(o && o.create)) { const e = new Error('nf'); e.name = 'NotFoundError'; throw e; } files[n] = ''; } return fh(n); },
    getDirectoryHandle: async function (n, o) { if (!dirs[n]) { if (!(o && o.create)) { const e = new Error('nf'); e.name = 'NotFoundError'; throw e; } dirs[n] = wuDir(n); } return dirs[n]; },
    values: async function* () { for (const n of Object.keys(dirs)) yield dirs[n]; for (const n of Object.keys(files)) yield fh(n); } };
  return d;
}
// The five sections of Lesson 28.3 stand in every write-up that has something in them, and in none that is untouched (MF-122)
const wuFive = ['What it is', 'Reproduce', 'Evidence', 'Skills shown', 'What it does not show'];
function wuHasFive(m) {
  const E = App.emptyProgress(), full = ['summary', 'reproduce', 'evidence', 'skills', 'notshow'].reduce((p, k) => App.setWriteupField(p, m.number, k, 'my ' + k), E);
  const md = App.writeupMarkdown(idx, full, m), none = App.writeupMarkdown(idx, E, m);
  return wuFive.every(s => md.indexOf('\n## ' + s + '\n') >= 0) && !/^## /m.test(none);
}
const wuMissions = idx.modules.filter(m => m.mission.doc);
const wuM = idx.byModule['3'] && idx.byModule['3'].mission.doc ? idx.byModule['3'] : wuMissions[0];
(function wuSync() {
  const E = App.emptyProgress();
  let cards = 0, steps = 0, five = 0, fake = 0;
  for (const m of wuMissions) {
    const h = App.renderRoute(mk(E), '#mission/' + m.number).html;
    if (/<section class="card publish" id="publish">/.test(h) && h.indexOf('href="#writeup/' + m.number + '"') >= 0) cards++;
    if (App.missionTasks(A.docs[m.mission.doc].text).length) steps++;
    const md = App.writeupMarkdown(idx, E, m);
    if (wuHasFive(m)) five++;
    if (/course lab, FAKE data/.test(md.split('\n')[0]) && md.indexOf('northstar-export:') > 0 && md.indexOf('\u2014') < 0) fake++;
  }
  ok('WU every Mission page has the Publish it on GitHub card linking its write-up', cards === wuMissions.length);
  ok('WU every Mission gives its task names as steps', steps === wuMissions.length);
  ok('WU every README has the five portfolio-check sections', five === wuMissions.length);
  ok('WU every README title says course lab, FAKE data and carries the export mark', fake === wuMissions.length);
  const caps = Object.keys(A.docs).filter(k => k.indexOf('Capstones/') === 0);
  ok('WU every capstone page has the publish card', caps.every(k => /<section class="card publish">/.test(App.renderRoute(mk(E), '#doc/' + encodeURIComponent(k)).html)));
  const n = wuM.number;
  let p = App.setWriteupField(E, n, 'result', '3 problems fixed');
  p = App.setWriteupField(p, n, 'step0', 'Listed timers.\n```\nsystemctl list-timers\n```');
  p = App.setWriteupField(p, n, 'files', 'check.py | my checker\nshot.png | the timer list');
  p = App.setWriteupReady(p, n, '2026-12-11');
  p = App.setPortfolio(p, 'name', 'Sam');
  const md = App.writeupMarkdown(idx, p, wuM);
  ok('WU fields reach the README', md.indexOf('**Result:** 3 problems fixed') > 0 && md.indexOf('systemctl list-timers') > 0 &&
    md.indexOf('- E1 `files/check.py` my checker') > 0 && md.indexOf('- E2 `screenshots/shot.png` the timer list') > 0);
  ok('WU write-up survives clean, merge and export/import', JSON.stringify(App.cleanProgress(JSON.parse(JSON.stringify(p)), idx)) === JSON.stringify(p) &&
    JSON.stringify(App.importProgress(App.exportProgress(p), idx).progress) === JSON.stringify(p) &&
    App.writeupOf(App.mergeProgress(E, p), n).ready === '2026-12-11' && App.mergeProgress(E, p).portfolio.name === 'Sam' &&
    App.writeupOf(App.mergeProgress(App.setWriteupField(E, n, 'result', 'mine'), p), n).f.result === 'mine' &&
    Object.values(App.mergeProgress(App.setWriteupField(E, n, 'result', 'mine'), p).kept || {}).some(x => x.text === '3 problems fixed'));
  ok('WU unknown fields, bad dates and other types are dropped', JSON.stringify(App.cleanWriteup({ f: { title: 'x', evil: 'y', step7: 3 }, ready: 'soon' })) === JSON.stringify({ f: { title: 'x' } }) &&
    App.cleanWriteup({ f: {} }) === null && App.cleanPortfolio({ name: 'x'.repeat(101) }) === null);
  ok('WU a write-up never passes its size cap', App.setWriteupField(E, n, 'summary', 'x'.repeat(App.MAX_WRITEUP_TEXT + 1)) === null);
  ok('WU reset gives the course text back', App.writeupValue(idx, App.resetWriteupField(App.setWriteupField(E, n, 'title', 'T'), n, 'title'), wuM, 'title') === App.writeupDefault(idx, E, wuM, 'title'));
  ok('WU ready list and NOTES.md of five lines', App.readyWriteups(idx, p).length === 1 && App.notesMarkdown(idx, p, wuM).trim().split('\n').length <= 5);
  const front = App.portfolioMarkdown(idx, p);
  ok('WU front page links the ready write-up', front.indexOf('# Sam: security lab portfolio') === 0 && front.indexOf('](' + App.writeupFolder(wuM) + '/README.md)') > 0);
  const S = t => App.scrubText(t).map(x => x.level + ':' + x.kind.split(':')[0]);
  const has = (t, lv, kind) => App.scrubText(t).some(x => x.level === lv && x.kind.indexOf(kind) === 0);
  ok('WU scrub blocks passwords, keys, hashes and tokens', has('password = Winter2026!', 'block', 'Looks like a password') && has('-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk', 'block', 'Private key') && has('-----BEGIN OPENSSH PRIVATE KEY-----', 'warn', 'Private key') &&
    has('root:$6$abcdefgh$xyzxyzxyzxyz:19000', 'block', 'Password hash') && has('AKIAIOSFODNN7EXAMPLE', 'block', 'Cloud access key') &&
    has('ghp_' + 'a'.repeat(36), 'block', 'Access token') && has('sshpass -p hunter22 ssh x', 'block', 'Password typed'));
  ok('WU scrub warns on user paths, emails, public IPs and long hashes', has('C:\\Users\\owner\\Desktop', 'warn', 'Your Windows user name') && has('mail sam@gmail.com', 'warn', 'Email') &&
    has('dns 8.8.8.8 answered', 'warn', 'Public IP') && has('d41d8cd98f00b204e9800998ecf8427e', 'warn', 'Long hash'));
  ok('WU scrub leaves lab and placeholder values alone', S('C:\\Users\\Public and sam@example.com and 203.0.113.5 and password: [REDACTED] and kernel 6.8.0.45 and password = $PASS').length === 0 &&
    S('target 192.168.56.10').join() === 'info:Private lab address');
  // every line that must be found and every line that must stay silent: app_export_check.js
  ok('WU scrub only looks at a sentence that names a password', S('The password is Winter2026!').join() === 'warn:A sentence that may give a password away');
  ok('WU scrub fixes', App.scrubText('password = Winter2026!')[0].fix === 'password = [REDACTED]' && App.scrubText('C:\\Users\\owner\\x')[0].fix === '%USERPROFILE%');
  const p2 = App.setWriteupField(p, n, 'learned', 'I used password = Winter2026! here'), f2 = App.exportFindings(idx, p2);
  const p3 = App.fixWriteupFinding(idx, p2, wuM, f2[0].key, f2[0].match, f2[0].fix);
  ok('WU export page locks on a must-fix and Replace fixes it', f2.length === 1 && f2[0].level === 'block' &&
    /data-action="portfolio-export" disabled/.test(App.renderRoute(mk(p2), '#portfolio/export').html) &&
    App.writeupValue(idx, p3, wuM, 'learned') === 'I used password = [REDACTED] here' && App.exportFindings(idx, p3).length === 0 &&
    !/data-action="portfolio-export" disabled/.test(App.renderRoute(mk(p3), '#portfolio/export').html));
  ok('WU export page with nothing ready says so', /No write-up is ready yet/.test(App.renderRoute(mk(E), '#portfolio/export').html));
  const wv = App.renderRoute(mk(p), '#writeup/' + n).html;
  ok('WU editor: one box per field, a preview, Add files and Mark as draft', App.writeupKeys(idx, wuM).every(k => wv.indexOf('data-writeup="' + n + '|' + k + '"') >= 0) &&
    /id="wu-preview"/.test(wv) && /data-action="wu-addfiles"/.test(wv) && /data-ready="0"/.test(wv) && App.titleFor(idx, App.parseRoute(idx, '#writeup/' + n)) === wuM.mission.title + ' write-up');
  const pv = App.mdPreview('# T\n<script>x</script> [a](javascript:alert(1)) ![i](screenshots/a.png) `<b>`\n\n| a | b |\n| --- | --- |\n| 1 | 2 |');
  ok('WU preview is inert', pv.indexOf('<script') < 0 && pv.indexOf('<a ') < 0 && pv.indexOf('<img') < 0 && pv.indexOf('&lt;script&gt;') >= 0 && /<table>/.test(pv) && pv.indexOf('<code>&lt;b&gt;</code>') >= 0);
  ok('WU evidence paths', JSON.stringify(App.evidenceItems('a.py | x\nshot.PNG\nfiles/b.sh|y').map(x => x.path)) === JSON.stringify(['files/a.py', 'screenshots/shot.PNG', 'files/b.sh']));
  ok('WU unknown write-up routes are not found', App.parseRoute(idx, '#writeup/99').view === 'notfound');
})();
(function wuCapstones() {   // December 12, 2026: every capstone has a write-up, built from its brief
  const E = App.emptyProgress(), caps = idx.capstones || [], byNum = {};
  caps.forEach(c => { byNum[c.cap] = c; });
  const briefs = Object.keys(A.docs).filter(k => /^Capstones\/\d+_/.test(k) && !/^Capstones\/0+_/.test(k));
  ok('WC every capstone brief has a write-up', caps.length === briefs.length && caps.length >= 7);
  let cards = 0, editors = 0, five = 0, fake = 0, steps = 0;
  for (const c of caps) {
    const h = App.renderRoute(mk(E), '#doc/' + encodeURIComponent(c.doc)).html;
    if (/<section class="card publish">/.test(h) && h.indexOf('href="#writeup/' + c.number + '"') >= 0) cards++;
    const wv = App.renderRoute(mk(E), '#writeup/' + c.number);
    checkHtml('writeup/' + c.number, wv.html);
    if (wv.route.view === 'writeup' && App.writeupKeys(idx, c).every(k => wv.html.indexOf('data-writeup="' + c.number + '|' + k + '"') >= 0) &&
      /id="wu-preview"/.test(wv.html) && /data-action="wu-addfiles"/.test(wv.html) && wv.html.indexOf('href="#doc/') >= 0) editors++;
    const md = App.writeupMarkdown(idx, E, c);
    if (wuHasFive(c)) five++;
    if (md.split('\n')[0].indexOf('(course ' + (c.pack ? 'portfolio package' : 'capstone') + ', FAKE data)') > 0 && md.indexOf('northstar-export:') > 0 && md.indexOf('\u2014') < 0 && wv.html.indexOf('\u2014') < 0) fake++;
    const n = (c.parts.length || c.sections.length);
    if (n >= 2 && App.writeupFields(idx, c)[2].fields.length === n) steps++;
  }
  ok('WC every capstone page has a publish card that opens its write-up', cards === caps.length);
  ok('WC every capstone write-up renders its editor, preview, Add files and a link back', editors === caps.length);
  ok('WC every capstone README has the five portfolio-check sections', five === caps.length);
  ok('WC every capstone README title says course capstone or course portfolio package, FAKE data, carries the export mark, no em dash', fake === caps.length);
  ok('WC every capstone gives its parts or report sections as steps', steps === caps.length);
  ok('WC capstones built on Missions go in the Mission folder their brief names', byNum[1].folder === 'module-11' && byNum[1].file === 'CAPSTONE.md' &&
    byNum[3].folder === 'module-15' && byNum[4].folder === 'module-16' && byNum[5].folder === 'module-23' && byNum[6].folder === 'module-21' &&
    byNum[2].folder === 'capstone-02' && byNum[2].file === 'README.md' && byNum[7].folder === 'capstone-07' && byNum[7].sections.length === 7);
  // MF-8 (January 2, 2027): a page that collects finished work is a package, and a page called capstone never says that it is no new work.
  ok('WC packages and capstones are told apart by title and text', [1, 3, 4, 5, 6].every(n => byNum[n].pack && /^Portfolio package \d$/.test(byNum[n].label) && byNum[n].brief) &&
    caps.every(c => c.pack === /not new work/.test(A.docs[c.doc].text)) && [2, 7, 8, 9].every(n => !byNum[n].pack));
  const pageOf = App.renderRoute(mk(E), '#portfolio').html, split = pageOf.indexOf('<h2>Portfolio packages');
  ok('WC the Portfolio page lists capstones first and packages apart', split > pageOf.indexOf('<h2>Capstones: ') && caps.every(c => (pageOf.indexOf('href="#writeup/' + c.number + '"') > split) === c.pack));
  // the starting texts of Release 13 must stay word for word: a stored one counts as untouched
  ok('WC the old starting texts are kept after the new names', App.oldStartingText(idx, byNum[1], 'summary').indexOf('A capstone project from my cybersecurity training: Mission 10\'s leaver offboarding') === 0 &&
    App.oldStartingText(idx, byNum[1], 'reproduce').indexOf('The project comes from Capstone 1 of the course, which packages ') === 0 &&
    App.oldStartingText(idx, byNum[2], 'summary').indexOf('training: the capture I recorded in Lesson 4.6, Try it, Part C, and the two detection tools I ran on that same file') > 0);
  ok('WC rubric lines become self-score boxes', byNum[1].rubric.length === 5 && byNum[1].rubric.reduce((s, r) => s + r.points, 0) === 100 &&
    App.writeupKeys(idx, byNum[1]).indexOf('rubric4') >= 0 && App.writeupKeys(idx, byNum[1]).indexOf('wrong') < 0);
  const c1 = byNum[1], n = c1.number, m11 = idx.byModule['11'];
  let p = App.setWriteupField(E, n, 'result', 'Both checkers passed');
  p = App.setWriteupField(p, n, 'rubric0', '18/20, see E1');
  p = App.setWriteupReady(p, n, '2026-12-12');
  p = App.setPortfolio(p, 'name', 'Sam');
  ok('WC capstone write-up survives clean, merge and export/import', JSON.stringify(App.cleanProgress(JSON.parse(JSON.stringify(p)), idx)) === JSON.stringify(p) &&
    JSON.stringify(App.importProgress(App.exportProgress(p), idx).progress) === JSON.stringify(p) &&
    App.writeupOf(App.mergeProgress(E, p), n).ready === '2026-12-12' && App.writeupOf(App.mergeProgress(App.setWriteupField(E, n, 'result', 'mine'), p), n).f.result === 'mine' &&
    Object.values(App.mergeProgress(App.setWriteupField(E, n, 'result', 'mine'), p).kept || {}).some(x => x.text === 'Both checkers passed') &&
    p.capstones['1'].writeup.f.result === 'Both checkers passed' && !p.modules['1']);
  ok('WC unknown capstones are dropped', !App.cleanProgress({ version: 4, lessons: {}, modules: {}, capstones: { '0': { writeup: { f: { title: 'x' } } }, '99': { writeup: { f: { title: 'x' } } } } }, idx).capstones &&
    App.parseRoute(idx, '#writeup/c99').view === 'notfound' && App.parseRoute(idx, '#writeup/c0').view === 'notfound' && App.parseRoute(idx, '#writeup/c').view === 'notfound');
  const both = ['10', '11'].reduce((q, k) => App.setWriteupReady(q, k, '2026-12-12'), p), md = App.writeupMarkdown(idx, both, c1);
  ok('WC a capstone README links no write-up that is not ready', App.writeupMarkdown(idx, p, c1).indexOf('README.md)') < 0);
  ok('WC capstone README links each part to its Mission write-up and has the rubric table', md.indexOf('### Part A: ') > 0 && md.indexOf('](../module-10/README.md)') > 0 &&
    md.indexOf('[README.md](README.md)') > 0 && md.indexOf('| Scope and architecture | 20 | 18/20, see E1 |') > 0 && md.indexOf('**Result:** Both checkers passed') > 0);
  ok('WC a ready capstone adds the line its brief asks for to its Mission README', App.writeupMarkdown(idx, both, m11).indexOf('see [CAPSTONE.md](CAPSTONE.md). Its other half is [module-10](../module-10/README.md).') > 0 &&
    App.writeupMarkdown(idx, p, m11).indexOf('see [CAPSTONE.md](CAPSTONE.md).\n') > 0 &&
    App.writeupMarkdown(idx, E, m11).indexOf('CAPSTONE.md') < 0);
  const front = App.portfolioMarkdown(idx, p);
  ok('WC front page lists ready capstones apart from labs', front.indexOf('## Portfolio packages') > 0 && front.indexOf('## Capstone projects') < 0 && front.indexOf('](module-11/CAPSTONE.md)') > 0 && front.indexOf('## Lab write-ups') < 0 &&
    App.readyWriteups(idx, p).length === 1);
  ok('WC titles and the Portfolio page', App.titleFor(idx, App.parseRoute(idx, '#writeup/' + n)) === 'Portfolio package 1 write-up' &&
    caps.every(c => App.renderRoute(mk(p), '#portfolio').html.indexOf('href="#writeup/' + c.number + '"') >= 0));
  const p2 = App.setWriteupField(p, n, 'learned', 'I used password = Winter2026! here'), f2 = App.exportFindings(idx, p2);
  const p3 = App.fixWriteupFinding(idx, p2, App.wuSubject(idx, f2[0] && f2[0].module), f2[0] && f2[0].key, f2[0] && f2[0].match, f2[0] && f2[0].fix);
  ok('WC capstone safety check blocks and Replace fixes it', f2.length === 1 && f2[0].level === 'block' && f2[0].module === n && f2[0].where.indexOf('module-11/CAPSTONE.md') === 0 &&
    App.writeupValue(idx, p3, c1, 'learned') === 'I used password = [REDACTED] here' && App.exportFindings(idx, p3).length === 0);
})();
async function wuCapExportTests() {
  const byNum = {}; (idx.capstones || []).forEach(c => { byNum[c.cap] = c; });
  const c1 = byNum[1], c2 = byNum[2], m11 = idx.byModule['11'];
  let p = App.setWriteupReady(App.emptyProgress(), c1.number, '2026-12-12');
  p = App.setWriteupReady(p, c2.number, '2026-12-12');
  p = App.setWriteupField(p, c2.number, 'files', 'stream.txt | the tshark stream');
  const pf = wuDir('pf', {}, { 'module-11': wuDir('module-11', {}, { files: wuDir('files', { 'notes.txt': 'password: hunter2xx\n' }) }) });
  const r1 = await App.exportPortfolio(pf, idx, p);
  ok('WC export checks the shared Mission folder once and blocks on a secret', r1.blocked && r1.findings.filter(x => x.where === 'module-11/files/notes.txt').length === 1 &&
    !('CAPSTONE.md' in pf.dirs['module-11'].files));
  pf.dirs['module-11'].dirs.files.files['notes.txt'] = 'fine\n';
  const r2 = await App.exportPortfolio(pf, idx, p);
  ok('WC export writes CAPSTONE.md into the Mission folder and a README.md into a capstone folder', !r2.blocked &&
    pf.dirs['module-11'].files['CAPSTONE.md'] === App.sealFile(App.writeupMarkdown(idx, p, c1)) && !('README.md' in pf.dirs['module-11'].files) && !('NOTES.md' in pf.dirs['module-11'].files) &&
    pf.dirs['capstone-02'].files['README.md'] === App.sealFile(App.writeupMarkdown(idx, p, c2)) && !('NOTES.md' in pf.dirs['capstone-02'].files) &&
    r2.alone.join() === 'module-11' && r2.missing.join() === 'capstone-02/files/stream.txt' && pf.files['README.md'] === App.sealFile(App.portfolioMarkdown(idx, p)));
  p = App.setWriteupReady(p, m11.number, '2026-12-12');
  const r3 = await App.exportPortfolio(pf, idx, p);
  ok('WC with its Mission ready too, the Mission README names the capstone', !r3.blocked && pf.dirs['module-11'].files['README.md'].indexOf('[CAPSTONE.md](CAPSTONE.md)') > 0 &&
    r3.alone.length === 0 && pf.dirs['module-11'].files['CAPSTONE.md'] === App.sealFile(App.writeupMarkdown(idx, p, c1)));
}
async function wuExportTests() {
  const n = wuM.number, F = App.writeupFolder(wuM);
  let p = App.setWriteupField(App.emptyProgress(), n, 'files', 'check.py | my checker\nshot.png | the timer list');
  p = App.setWriteupReady(p, n, '2026-12-11');
  const course = wuDir('Northstar', { 'Start_Here.html': 'x' }, { App: wuDir('App') });
  let refused = false; try { await App.exportPortfolio(course, idx, p); } catch (e) { refused = /outside the course/.test(e.message); }
  let none = false; try { await App.exportPortfolio(wuDir('pf'), idx, App.emptyProgress()); } catch (e) { none = /No write-up is marked ready/.test(e.message); }
  ok('WU export refuses the course folder and an empty portfolio', refused && none && Object.keys(course.files).length === 1);
  const leak = wuDir('pf', {}, { [F]: wuDir(F, {}, { files: wuDir('files', { 'check.py': 'PASSWORD = "Winter2026!"\n' }) }) });
  const r1 = await App.exportPortfolio(leak, idx, p);
  ok('WU export blocks on a secret in a learner file and writes nothing', r1.blocked && r1.findings.some(x => x.where === F + '/files/check.py' && x.level === 'block') &&
    !('README.md' in leak.files) && !('README.md' in leak.dirs[F].files));
  const good = wuDir('pf', { 'README.md': 'my own front page' }, { [F]: wuDir(F, {}, { files: wuDir('files', { 'check.py': 'print(1)\n', 'tool.exe': 'MZ' }) }) });
  const r2 = await App.exportPortfolio(good, idx, p);
  ok('WU export writes the write-up, keeps a hand-written README, lists missing and binary files', !r2.blocked &&
    good.dirs[F].files['README.md'] === App.sealFile(App.writeupMarkdown(idx, p, wuM)) && !('NOTES.md' in good.dirs[F].files) &&
    good.files['README.md'] === 'my own front page' && r2.skipped.indexOf('README.md') >= 0 && '.gitignore' in good.files &&
    r2.missing.join() === F + '/screenshots/shot.png' && r2.binaries.join() === F + '/files/tool.exe' && good.dirs[F].files['check.py'] === undefined && good.dirs[F].dirs.files.files['check.py'] === 'print(1)\n');
  const pn = App.setWriteupField(p, n, 'wrong', 'I read the wrong log'), noted = wuDir('pf');
  await App.exportPortfolio(noted, idx, pn);
  ok('WU export writes NOTES.md when it holds something', noted.dirs[F].files['NOTES.md'] === App.sealFile(App.notesMarkdown(idx, pn, wuM)) && /- What went wrong: I read the wrong log\n/.test(noted.dirs[F].files['NOTES.md']));
  const r3 = await App.exportPortfolio(good, idx, p);
  ok('WU export again changes nothing', r3.written.length === 0 && r3.same.indexOf(F + '/README.md') >= 0);
  const fresh = wuDir('pf');
  await App.exportPortfolio(fresh, idx, p);
  ok('WU export writes the front page into an empty folder', fresh.files['README.md'] === App.sealFile(App.portfolioMarkdown(idx, p)));
}
folderTests().then(wuExportTests).then(wuCapExportTests).catch(e => out.errors.push('S3 folder or WU export tests: ' + e.stack.split('\n').slice(0, 2).join(' '))).then(function () {
out.counts = Object.assign(out.counts, { rendered: rendered, routes: routes.length, lessons: idx.lessons.length, modules: idx.modules.length, glossary: C.glossary.length, tools: C.lab.tools.length, pc: !!pc, noMarks: out.noMarks.length, searchPhishing: sr2.total });
console.log(JSON.stringify(out));
});
