// Renders every app view in node (no DOM) and checks every link the app draws. Prints one JSON line.
const fs = require('fs'), vm = require('vm'), path = require('path');
const root = process.argv[1];
const ctx = { console: console }; vm.createContext(ctx);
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
routes.push('tracks', 'secplus'); for (const t of C.tracks || []) routes.push('tracks/' + t.id);   // Phase 5
for (const k of Object.keys(C.exammaps || {})) routes.push('exam/' + k);   // Phase G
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
      const last = !t.lessons.slice(i + 1).some(s => idx.bySlug[s].module === cur.module);   // the Mission follows the track's last lesson of its module
      const want = nx && nx.doc && !last ? 'lesson/' + nx.slug : keeps && last ? 'mission/' + cur.module.number : nx && nx.doc ? 'lesson/' + nx.slug : 'tracks/' + t.id;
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
    const cp = !!(idx.checkpointAfter || {})[m.number], want = 2 + (App.moduleBlock(idx, m.number) ? 1 : 0) + (cp ? 1 : 0);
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
  ok('UX menu groups hold the nine pages once', App.NAV.length === 9 && new Set(App.NAV.map(x => x[0])).size === 9 && App.NAV_GROUPS.map(g => g[0]).join() === 'Learn,Practice,My work,Reference');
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
  ok('S3 Mission page shows attempts, seed and hand-in folder', /seed <code>4242<\/code>/.test(mh) && /data-action="mission-handin"/.test(mh) && mh.indexOf('My_Work\\' + App.handInFolder(idx.byModule[mSeeded]) + '\\') >= 0);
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
  const inFile = w => { const x = JSON.parse(w.files['progress.json']); delete x.saves; return sorted(x); };
  const r1 = await App.saveProgressToFolder(w1, p, idx, locks);
  ok('S3 save writes progress.json exactly (apart from the list of save ids)', inFile(w1) === sorted(p) && JSON.parse(w1.files['progress.json']).saves.length === 1 && !r1.unchanged);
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
  ok('P5-3 unknown checkpoints are not found and their scores are dropped', App.parseRoute(idx, '#checkpoint/99').view === 'notfound' &&
    JSON.stringify(App.cleanProgress({ version: 4, lessons: {}, checkpoints: { 99: { best: 50, last: 50, attempts: 1 } } }, idx)) === JSON.stringify(App.emptyProgress()));
  out.counts.checkpoints = cps.length;
})();
// ------------------------------------------------------------------ WU: lab write-ups and portfolio export (December 11, 2026)
function wuDir(name, files, dirs) {
  files = files || {}; dirs = dirs || {};
  function fh(n) {
    return { kind: 'file', name: n,
      getFile: async function () { const t = files[n]; return { size: Buffer.byteLength(t), text: async () => t }; },
      createWritable: async function () { let buf = ''; return { write: async t => { buf += (typeof t === 'string' ? t : t.__text); }, close: async () => { files[n] = buf; }, abort: async () => {} }; } };
  }
  const d = { kind: 'directory', name: name, files: files, dirs: dirs,
    getFileHandle: async function (n, o) { if (!(n in files)) { if (!(o && o.create)) { const e = new Error('nf'); e.name = 'NotFoundError'; throw e; } files[n] = ''; } return fh(n); },
    getDirectoryHandle: async function (n, o) { if (!dirs[n]) { if (!(o && o.create)) { const e = new Error('nf'); e.name = 'NotFoundError'; throw e; } dirs[n] = wuDir(n); } return dirs[n]; },
    values: async function* () { for (const n of Object.keys(dirs)) yield dirs[n]; for (const n of Object.keys(files)) yield fh(n); } };
  return d;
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
    if (['What it is', 'Reproduce', 'Evidence', 'Skills shown', 'What it does not show'].every(s => md.indexOf('\n## ' + s + '\n') >= 0)) five++;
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
  ok('WU scrub blocks passwords, keys, hashes and tokens', has('password = Winter2026!', 'block', 'Looks like a password') && has('-----BEGIN OPENSSH PRIVATE KEY-----', 'block', 'Private key') &&
    has('root:$6$abcdefgh$xyzxyzxyzxyz:19000', 'block', 'Password hash') && has('AKIAIOSFODNN7EXAMPLE', 'block', 'Cloud access key') &&
    has('ghp_' + 'a'.repeat(36), 'block', 'Access token') && has('sshpass -p hunter22 ssh x', 'block', 'Password typed'));
  ok('WU scrub warns on user paths, emails, public IPs and long hashes', has('C:\\Users\\owner\\Desktop', 'warn', 'Your Windows user name') && has('mail sam@gmail.com', 'warn', 'Email') &&
    has('dns 8.8.8.8 answered', 'warn', 'Public IP') && has('d41d8cd98f00b204e9800998ecf8427e', 'warn', 'Long hash'));
  ok('WU scrub leaves lab and placeholder values alone', S('C:\\Users\\Public and sam@example.com and 203.0.113.5 and password: [REDACTED] and kernel 6.8.0.45 and password = $PASS').length === 0 &&
    S('target 192.168.56.10').join() === 'info:Private lab address');
  // December 31, 2026 (MF-123): a keyword inside a longer name, the usual command lines and addresses; and what must stay silent
  const mustBlock = ['DB_PASSWORD=Winter2026!', 'export PGPASSWORD=hunter22', 'PGPASSWORD="a b c d"', 'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG', 'DB_PASSWORD=${DB_PASSWORD:-Winter2026!}',
    'net user jlee Winter2026! /add', 'net user "Jordan Lee" Winter2026!', 'curl -u admin:Winter2026! https://db01.lab.test', 'curl -sk -u "admin:Winter2026!" https://db01', 'curl --user=admin:hunter22 http://x',
    'git clone https://sam:hunter22@git.example.com/x.git', 'postgres://app:hunter22@db01/bookings', 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0',
    'ConvertTo-SecureString "Winter2026!" -AsPlainText -Force', 'ConvertTo-SecureString -String \'Winter2026!\' -AsPlainText -Force', '-----BEGIN PGP PRIVATE KEY BLOCK-----', '"db_password": "Winter2026!"', "$password = 'os.getenv'",
    // the second reader's list, December 31, 2026
    'password=your-Summer2026', 'password=Your_Real_Pass_99', 'password=<Winter2026!', 'Password=Winter2026()', 'ConvertTo-SecureString -AsPlainText "Winter2026!" -Force', 'mount --password Winter2026!', 'DB_PASS=Winter2026!',
    'SECRET_KEY="a1b2c3d4e5"', '**Password:** Winter2026!', 'mysqldump -u root -pHunter22', 'net user /add jlee Winter2026!', 'net user jlee letmein /add', 'mysqladmin -phunter22 status',
    'ConvertTo-SecureString -AsPlainText:$true "Winter2026!"', 'ConvertTo-SecureString letmein -AsPlainText -Force', 'SMTP_PASS=hunter22', 'mount --password "Winter2026!"', 'secret = Winter2026()'];
  mustBlock.forEach(t => ok('WU scrub blocks: ' + t, App.scrubText(t).some(x => x.level === 'block')));
  mustBlock.filter(t => !/PRIVATE KEY/.test(t)).forEach(t => ok('WU scrub fix leaves nothing to block: ' + t,
    !App.scrubText(App.scrubText(t).filter(x => x.level === 'block' && x.fix !== null).reduce((a, x) => a.replace(x.match, () => x.fix), t)).some(x => x.level === 'block')));
  ['password policy: minimum 14 characters', 'max_tokens=4096', 'password = $PASS', 'DB_PASSWORD=${DB_PASSWORD}', 'DB_PASSWORD=${DB_PASSWORD:?set it first}', 'DB_PASSWORD=${DB_PASSWORD:-}', 'password: [REDACTED]',
    'password = os.environ["DB_PASSWORD"]', "token = os.getenv('API_TOKEN')", 'password = getpass.getpass()', 'secret = get_secret(name)', '$password = Read-Host -AsSecureString', 'curl -u "$USER:$PASS" https://db01',
    'curl -s http://127.0.0.1:8000/login', 'net user jlee', 'net user jlee /delete', 'net user jlee *', 'https://$USER:$TOKEN@git.example.com', 'The Bearer token goes in the header', 'the password is required', 'http://localhost:8080/@me',
    'ConvertTo-SecureString $plain -AsPlainText -Force', 'token: ${{ secrets.GITHUB_TOKEN }}',
    'net user jlee | findstr Password', 'net user jlee > before.txt', 'net user jlee 2>&1', 'I ran net user jlee to check', 'id_token: missing', 'password = your-password-here', 'API_KEY=YOUR_API_KEY', 'password=<your password>',
    'use --password only in a lab', '**Password:** kept in the vault',
    'first-pass: quick triage', 'two-pass: slow', 'low_pass = 5000Hz', 'checks_pass: 1200', 'mount --password "$DB_PASS"', 'mount --password="$DB_PASS"', "mount --password '<password>'", 'secret = base64.b64decode(x)', 'token = sha256(data)',
    'token = sha256("data")', 'password = hash_password2(pw)', '**Password:** SHA-256 hashed', '**Password:** AES-256 encrypted', 'net user jlee\nUser name    jlee', 'I ran net user jlee. The account was active.', 'Use ConvertTo-SecureString with care'].forEach(t => ok('WU scrub stays silent: ' + t, S(t).length === 0));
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
    if (['What it is', 'Reproduce', 'Evidence', 'Skills shown', 'What it does not show'].every(s => md.indexOf('\n## ' + s + '\n') >= 0)) five++;
    if (/course capstone, FAKE data/.test(md.split('\n')[0]) && md.indexOf('northstar-export:') > 0 && md.indexOf('\u2014') < 0 && wv.html.indexOf('\u2014') < 0) fake++;
    const n = (c.parts.length || c.sections.length);
    if (n >= 2 && App.writeupFields(idx, c)[2].fields.length === n) steps++;
  }
  ok('WC every capstone page has a publish card that opens its write-up', cards === caps.length);
  ok('WC every capstone write-up renders its editor, preview, Add files and a link back', editors === caps.length);
  ok('WC every capstone README has the five portfolio-check sections', five === caps.length);
  ok('WC every capstone README title says course capstone, FAKE data, carries the export mark, no em dash', fake === caps.length);
  ok('WC every capstone gives its parts or report sections as steps', steps === caps.length);
  ok('WC capstones built on Missions go in the Mission folder their brief names', byNum[1].folder === 'module-11' && byNum[1].file === 'CAPSTONE.md' &&
    byNum[3].folder === 'module-15' && byNum[4].folder === 'module-16' && byNum[5].folder === 'module-23' && byNum[6].folder === 'module-21' &&
    byNum[2].folder === 'capstone-02' && byNum[2].file === 'README.md' && byNum[7].folder === 'capstone-07' && byNum[7].sections.length === 7);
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
  const md = App.writeupMarkdown(idx, p, c1);
  ok('WC capstone README links each part to its Mission write-up and has the rubric table', md.indexOf('### Part A: ') > 0 && md.indexOf('](../module-10/README.md)') > 0 &&
    md.indexOf('[README.md](README.md)') > 0 && md.indexOf('| Scope and architecture | 20 | 18/20, see E1 |') > 0 && md.indexOf('**Result:** Both checkers passed') > 0);
  ok('WC a ready capstone adds the line its brief asks for to its Mission README', App.writeupMarkdown(idx, p, m11).indexOf('see [CAPSTONE.md](CAPSTONE.md). Its other half is [module-10](../module-10/README.md).') > 0 &&
    App.writeupMarkdown(idx, E, m11).indexOf('CAPSTONE.md') < 0);
  const front = App.portfolioMarkdown(idx, p);
  ok('WC front page lists ready capstones apart from labs', front.indexOf('## Capstone projects') > 0 && front.indexOf('](module-11/CAPSTONE.md)') > 0 && front.indexOf('## Lab write-ups') < 0 &&
    App.readyWriteups(idx, p).length === 1);
  ok('WC titles and the Portfolio page', App.titleFor(idx, App.parseRoute(idx, '#writeup/' + n)) === 'Capstone 1 write-up' &&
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
    pf.dirs['module-11'].files['CAPSTONE.md'] === App.writeupMarkdown(idx, p, c1) && !('README.md' in pf.dirs['module-11'].files) && !('NOTES.md' in pf.dirs['module-11'].files) &&
    pf.dirs['capstone-02'].files['README.md'] === App.writeupMarkdown(idx, p, c2) && !('NOTES.md' in pf.dirs['capstone-02'].files) &&
    r2.alone.join() === 'module-11' && r2.missing.join() === 'capstone-02/files/stream.txt' && pf.files['README.md'] === App.portfolioMarkdown(idx, p));
  p = App.setWriteupReady(p, m11.number, '2026-12-12');
  const r3 = await App.exportPortfolio(pf, idx, p);
  ok('WC with its Mission ready too, the Mission README names the capstone', !r3.blocked && pf.dirs['module-11'].files['README.md'].indexOf('[CAPSTONE.md](CAPSTONE.md)') > 0 &&
    r3.alone.length === 0 && pf.dirs['module-11'].files['CAPSTONE.md'] === App.writeupMarkdown(idx, p, c1));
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
    good.dirs[F].files['README.md'] === App.writeupMarkdown(idx, p, wuM) && good.dirs[F].files['NOTES.md'] === App.notesMarkdown(idx, p, wuM) &&
    good.files['README.md'] === 'my own front page' && r2.skipped.indexOf('README.md') >= 0 && '.gitignore' in good.files &&
    r2.missing.join() === F + '/screenshots/shot.png' && r2.binaries.join() === F + '/files/tool.exe' && good.dirs[F].files['check.py'] === undefined && good.dirs[F].dirs.files.files['check.py'] === 'print(1)\n');
  const r3 = await App.exportPortfolio(good, idx, p);
  ok('WU export again changes nothing', r3.written.length === 0 && r3.same.indexOf(F + '/README.md') >= 0);
  const fresh = wuDir('pf');
  await App.exportPortfolio(fresh, idx, p);
  ok('WU export writes the front page into an empty folder', fresh.files['README.md'] === App.portfolioMarkdown(idx, p));
}
folderTests().then(wuExportTests).then(wuCapExportTests).catch(e => out.errors.push('S3 folder or WU export tests: ' + e.stack.split('\n').slice(0, 2).join(' '))).then(function () {
out.counts = Object.assign(out.counts, { rendered: rendered, routes: routes.length, lessons: idx.lessons.length, modules: idx.modules.length, glossary: C.glossary.length, tools: C.lab.tools.length, pc: !!pc, noMarks: out.noMarks.length, searchPhishing: sr2.total });
console.log(JSON.stringify(out));
});
