// One-off real-DOM smoke test of Start_Here.html (Phase 3 S2; S4 checks added). Not part of test_all: needs jsdom.
// Use: mkdir ~/jd && cd ~/jd && npm install jsdom@24 && cp <this file> . && node app_dom_smoke.js "<course root>"
const { JSDOM, VirtualConsole } = require('jsdom');
const root = process.argv[2];
const errs = [];
const vc = new VirtualConsole();
vc.on('jsdomError', e => errs.push('jsdomError: ' + (e.message || e)));
vc.on('error', e => errs.push('console.error: ' + e));
(async () => {
  const dom = await JSDOM.fromFile(root + '/Start_Here.html', {
    runScripts: 'dangerously', resources: 'usable', virtualConsole: vc, url: 'file://' + root + '/Start_Here.html',
    beforeParse(w) { const m = new Map(); Object.defineProperty(w, 'localStorage', { value: { getItem: k => m.has(k) ? m.get(k) : null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k) } }); w.scrollTo = () => {}; w.Element.prototype.scrollIntoView = () => {}; }
  });
  const w = dom.window, d = w.document, R = [];
  await new Promise(r => w.addEventListener('load', r));
  const txt = () => d.getElementById('content').textContent;
  const go = async h => { w.location.hash = h; await new Promise(r => setTimeout(r, 30)); };
  R.push(['boot: roadmap shown', /Course roadmap/.test(txt()) && d.querySelectorAll('details.module').length === 32]);
  R.push(['nav current = home', d.querySelector('[data-nav="home"]').getAttribute('aria-current') === 'page']);
  await go('#lesson/cia-and-risk');
  R.push(['lesson renders cards', d.querySelectorAll('#content section.card').length >= 10 && d.title.startsWith('Lesson 1.1')]);
  R.push(['key terms marked', d.querySelectorAll('mark.kt').length > 0]);
  const mk0 = d.querySelector('mark.kt');
  R.push(['key-term marks lose the native tooltip, keep the definition', mk0 && !mk0.hasAttribute('title') && mk0.getAttribute('data-def').length > 3 && mk0.getAttribute('tabindex') === '0']);
  mk0.click();
  const pop = d.getElementById('kt-pop');
  R.push(['key-term click opens the popout with term and definition', pop && !pop.hidden && pop.querySelector('.kt-term').textContent === mk0.textContent && pop.querySelector('.kt-def').textContent === mk0.getAttribute('data-def')]);
  d.dispatchEvent(new w.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  R.push(['Escape closes the popout', pop.hidden && mk0.getAttribute('aria-expanded') === 'false']);
  mk0.click(); d.querySelector('#content h1').click();
  R.push(['click elsewhere closes the popout', pop.hidden]);
  d.querySelector('[data-action="toggle-read"]').click();
  const stored = JSON.parse(w.localStorage.getItem('northstar-progress-v4') || 'null');
  R.push(['mark read saved', stored && stored.lessons['cia-and-risk'] && stored.lessons['cia-and-risk'].read === true]);
  R.push(['button flips to undo', /undo/.test(d.querySelector('[data-action="toggle-read"]').textContent)]);
  const docLink = [...d.querySelectorAll('#content a[data-doc]')][0];
  if (docLink) { docLink.click(); await new Promise(r => setTimeout(r, 30)); }
  R.push(['in-lesson doc link routes inside the app', !!docLink && /^#(lesson|module|mission|doc)\//.test(w.location.hash)]);
  await go('#home');
  R.push(['roadmap counts the read lesson', /1 \/ 264/.test(txt())]);
  await go('#glossary');
  const box = d.querySelector('[data-filter="glossary"]'); box.value = 'phishing'; box.dispatchEvent(new w.Event('input', { bubbles: true }));
  const vis = [...d.querySelectorAll('.gterm')].filter(x => !x.hidden).length;
  R.push(['glossary filter', vis > 0 && vis < 1817]);
  await go('#lesson/cia-and-risk'); await go('#flashcards');
  R.push(['UX flashcards open on the module of the lesson just opened', d.querySelector('[data-action="fc-deck"]').value === '1']);
  d.querySelector('[data-action="fc-flip"]').click();
  R.push(['flashcard flips', !!d.querySelector('.fc-def')]);
  const sel = d.querySelector('[data-action="fc-deck"]'); sel.value = '5'; sel.dispatchEvent(new w.Event('change', { bubbles: true }));
  R.push(['deck switch', /Card 1 of/.test(txt()) && !d.querySelector('.fc-def')]);
  const f = d.querySelector('.topbar form'); f.querySelector('input').value = 'least privilege';
  f.dispatchEvent(new w.Event('submit', { bubbles: true, cancelable: true })); await new Promise(r => setTimeout(r, 30));
  R.push(['header search', w.location.hash === '#search/least%20privilege' && /page/.test(txt())]);
  await go('#lab');
  R.push(['lab view with PC report', /Windows launcher report/.test(txt()) && d.querySelectorAll('.lab-tool').length === 67]);  // 67 cards: Phase D (December 18, 2026) added seaweedfs; Phase C3 (December 18, 2026) added hayabusa and chainsaw; Phase C2 added kusto and splunk (62 to 64)
  await go('#mission/1'); R.push(['mission view', /hand-in|Hand-in/i.test(txt())]);
  d.querySelector('[data-action="mission-start"]').click(); d.querySelector('[data-action="mission-handin"]').click();
  const st2 = JSON.parse(w.localStorage.getItem('northstar-progress-v4'));
  R.push(['mission attempt started and handed in', st2.modules['1'].mission.attempts.length === 1 && st2.modules['1'].mission.attempts[0].status === 'handed-in']);
  await go('#lesson/cia-and-risk');
  const ta = d.querySelector('textarea[data-notes]'); ta.value = 'note typed in jsdom'; ta.dispatchEvent(new w.Event('input', { bubbles: true }));
  R.push(['lesson notes saved as you type', JSON.parse(w.localStorage.getItem('northstar-progress-v4')).lessons['cia-and-risk'].notes === 'note typed in jsdom']);
  await go('#portfolio'); R.push(['portfolio', /Capstones/.test(txt()) && d.querySelectorAll('#content .doclist li').length === 8]);   // S7-7: 8 pages in Capstones (07_Unscripted_Range.md added)
  await go('#nonsense/x'); R.push(['not found page', /Page not found/.test(txt())]);
  // S7-17: the Copy button on code blocks, on the range page (it has a template and commands)
  await go('#portfolio');
  const rangeLink = [...d.querySelectorAll('#content .doclist a')].find(a => /Northstar range/.test(a.textContent));
  if (rangeLink) { rangeLink.click(); await new Promise(r => setTimeout(r, 30)); }
  const pres = [...d.querySelectorAll('#content pre')];
  R.push(['S7-17 every code block has its own Copy button beside it', pres.length >= 4 && pres.every(p => p.parentNode.classList.contains('copy-wrap') && p.parentNode.querySelector(':scope > button.copy-btn')) && !d.querySelector('#content pre button')]);
  let copied = null;
  Object.defineProperty(w.navigator, 'clipboard', { configurable: true, value: { writeText: t => { copied = t; return Promise.resolve(); } } });
  const lastPre = pres[pres.length - 1];
  if (lastPre) { lastPre.parentNode.querySelector('button.copy-btn').click(); await new Promise(r => setTimeout(r, 30)); }
  R.push(['S7-17 Copy puts exactly the block text on the clipboard, not the button label', !!lastPre && copied === lastPre.textContent.replace(/\n$/, '') && !/^Copy|Copied/.test(copied) && /Copied to the clipboard/.test(d.getElementById('status').textContent)]);
  // S4: section checks, Try it boxes and the module test through the real page
  const NA = w.NorthstarApp, CI = NA.buildIndex(w.eval('COURSE_V3'), w.eval('ACADEMY'));
  const formOf = id => [...d.querySelectorAll('form[data-quiz]')].find(f => f.getAttribute('data-quiz') === id);
  const answer = (form, b, right) => b.items.forEach((it, i) => {
    if (it.type === 'choice') { form.querySelector('input[data-i="' + i + '"][value="' + (right ? it.answer : (it.answer + 1) % it.options.length) + '"]').click(); return; }
    const el = form.querySelector('[data-i="' + i + '"]');
    el.value = it.type === 'fill' ? (right ? it.accepted[0] : 'zzz') : it.type === 'format' ? it.example : 'my notes';
    el.dispatchEvent(new w.Event('input', { bubbles: true }));
  });
  await go('#lesson/cia-and-risk');
  const QB = NA.lessonBlocks(CI, 'cia-and-risk');
  R.push(['S4 lesson shows every check block, no explanations yet', d.querySelectorAll('#content form[data-quiz]').length === QB.length && QB.length === 8 && !d.querySelector('#content .explain')]);
  answer(formOf(QB[1].id), QB[1], true);
  const typed = formOf(QB[1].id).querySelector('input[type=text]');
  answer(formOf(QB[0].id), QB[0], true);
  formOf(QB[0].id).querySelector('[data-action="quiz-submit"]').click();
  R.push(['S4 Check button grades in place and shows explanations', formOf(QB[0].id).querySelectorAll('.fb.ok').length === QB[0].items.length && formOf(QB[0].id).querySelectorAll('.explain').length === QB[0].items.length]);
  R.push(['S4 typed answer in another block survives the re-render', !typed || formOf(QB[1].id).querySelector('input[type=text]').value === typed.value]);
  R.push(['S4 no lesson score until every block is submitted', !(JSON.parse(w.localStorage.getItem('northstar-progress-v4')).lessons['cia-and-risk'] || {}).quiz && /Submit the other 7 check blocks/.test(d.getElementById('status').textContent)]);
  formOf(QB[1].id).dispatchEvent(new w.Event('submit', { bubbles: true, cancelable: true }));
  R.push(['S4 Enter (form submit) grades without leaving the page', /Try again/.test(formOf(QB[1].id).textContent) && w.location.hash === '#lesson/cia-and-risk']);
  for (const b of QB.slice(2)) { answer(formOf(b.id), b, true); formOf(b.id).querySelector('[data-action="quiz-submit"]').click(); }
  const sq = (JSON.parse(w.localStorage.getItem('northstar-progress-v4')).lessons['cia-and-risk'] || {}).quiz;
  R.push(['S4 lesson score saved to localStorage after the last block', sq && sq.best === 100 && sq.last === 100 && sq.attempts === 1 && /score saved: 100%/.test(d.getElementById('status').textContent)]);
  R.push(['S4 self-check and format boxes labeled, never "Auto-graded"', [...d.querySelectorAll('.qkind.self, .qkind.format')].every(x => !/Auto-graded/.test(x.textContent)) && d.querySelectorAll('.qkind.self').length === 3]);
  formOf(QB[0].id).querySelector('[data-action="quiz-reset"]').click();
  R.push(['S4 Try again reopens the block', !!formOf(QB[0].id).querySelector('[data-action="quiz-submit"]')]);
  await go('#module/1');
  const MB = NA.moduleBlock(CI, '1');
  answer(formOf(MB.id), MB, false);
  formOf(MB.id).querySelector('[data-action="quiz-submit"]').click();
  const mt = JSON.parse(w.localStorage.getItem('northstar-progress-v4')).modules['1'].test;
  R.push(['S4 module test saved (all wrong = 0%) with explanations', mt && mt.best === 0 && mt.attempts === 1 && formOf(MB.id).querySelectorAll('.explain').length === MB.items.length]);
  // Phase 5 step 3: Module 7's checkpoint card opens checkpoint 1; a submit saves to checkpoints only (practice only)
  await go('#module/7');
  const cpLink = d.querySelector('#checkpoint a[href="#checkpoint/1"]');
  if (cpLink) { cpLink.click(); await new Promise(r => setTimeout(r, 30)); }
  const CB = NA.checkpointBlock(CI, '1');
  R.push(['P5-3 module 7 card opens checkpoint 1 with all 25 questions', !!cpLink && w.location.hash === '#checkpoint/1' && !!formOf(CB.id) && formOf(CB.id).querySelectorAll('fieldset.qitem').length === 25 && /Practice only/.test(txt())]);
  answer(formOf(CB.id), CB, true);
  formOf(CB.id).querySelector('[data-action="quiz-submit"]').click();
  const sp = JSON.parse(w.localStorage.getItem('northstar-progress-v4'));
  R.push(['P5-3 checkpoint score saved apart from module scores', sp.checkpoints && sp.checkpoints['1'].best === 100 && sp.checkpoints['1'].attempts === 1 &&
    sp.modules['1'].test.best === 0 && !sp.modules['7'] && /Checkpoint score saved: 100%/.test(d.getElementById('status').textContent)]);
  await go('#progress'); R.push(['P5-3 progress page lists the checkpoint score', /Checkpoints \(practice only\)/.test(txt()) && /best 100%, last 100%/.test(txt())]);
  // Audit November 19, 2026: a save by another window (storage event) is adopted, so this window does not overwrite it.
  const other = JSON.parse(w.localStorage.getItem('northstar-progress-v4'));
  other.lessons['careers'] = { read: true };
  w.dispatchEvent(new w.StorageEvent('storage', { key: 'northstar-progress-v4', newValue: JSON.stringify(other) }));
  d.querySelector('[data-action="toggle-read"]') || await go('#lesson/cia-and-risk');
  await go('#lesson/cia-and-risk');
  d.querySelector('[data-action="toggle-read"]').click();
  const after = JSON.parse(w.localStorage.getItem('northstar-progress-v4')).lessons;
  R.push(['storage event: the other window\'s lesson survives the next change here', !!(after['careers'] && after['careers'].read) && /another window/.test(d.getElementById('status').textContent) === false]);
  // Phase A (December 18, 2026): the phone menu, the Display panel (theme and text size kept with progress), the Jump to list
  const mb = d.querySelector('[data-menu]'), mnav = d.querySelector('.mainnav');
  await go('#home');
  mb.click();
  R.push(['phase A: Menu opens the page links', mb.getAttribute('aria-expanded') === 'true' && mnav.classList.contains('menu-open') && d.querySelector('.menucur').textContent === 'Roadmap']);
  d.dispatchEvent(new w.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  R.push(['phase A: Escape closes the menu', mb.getAttribute('aria-expanded') === 'false' && !mnav.classList.contains('menu-open')]);
  mb.click(); d.querySelector('[data-nav="library"]').click(); await new Promise(r => setTimeout(r, 30));
  R.push(['phase A: choosing a link closes the menu and names the page', !mnav.classList.contains('menu-open') && d.querySelector('.menucur').textContent === 'Library']);
  const db = d.querySelector('[data-display]'), dp = d.getElementById('display-panel');
  db.click();
  R.push(['phase A: Display opens its panel', !dp.hidden && db.getAttribute('aria-expanded') === 'true' && dp.querySelectorAll('input[type=radio]').length === 7]);
  const pick = (k, v) => { const r = dp.querySelector('input[data-display-set="' + k + '"][value="' + v + '"]'); r.checked = true; r.dispatchEvent(new w.Event('change', { bubbles: true })); };
  pick('theme', 'sepia'); pick('text', 'large');
  const sp2 = JSON.parse(w.localStorage.getItem('northstar-progress-v4'));
  R.push(['phase A: theme and text size apply and are saved with progress', d.documentElement.getAttribute('data-theme') === 'sepia' && d.documentElement.getAttribute('data-text') === 'large' &&
    sp2.settings && sp2.settings.theme === 'sepia' && sp2.settings.text === 'large']);
  d.querySelector('#content').click();
  R.push(['phase A: a click elsewhere closes the panel', dp.hidden && db.getAttribute('aria-expanded') === 'false']);
  db.click(); pick('theme', 'dark'); pick('text', 'normal');
  const sp3 = JSON.parse(w.localStorage.getItem('northstar-progress-v4'));
  R.push(['phase A: back to dark and normal stores no settings', d.documentElement.getAttribute('data-theme') === 'dark' && !sp3.settings]);
  d.dispatchEvent(new w.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  // December 23, 2026: the seven UX changes on the real page
  const store = () => JSON.parse(w.localStorage.getItem('northstar-progress-v4'));
  await go('#module/7');
  const foldOf = id => d.querySelector('#' + id + ' > h2 .fold-btn');
  R.push(['UX module steps fold on their own; only the test and My work start closed', ['lessons', 'module-test', 'mission', 'checkpoint', 'my-work'].every(id => !!foldOf(id)) && !d.querySelector('#lessons #module-test, #mission #checkpoint') &&
    ['lessons', 'mission', 'checkpoint'].every(id => foldOf(id).getAttribute('aria-expanded') === 'true') && ['module-test', 'my-work'].every(id => foldOf(id).getAttribute('aria-expanded') === 'false')]);
  foldOf('lessons').click();
  R.push(['UX hiding Lessons leaves the test and the Mission in place', d.getElementById('lessons').classList.contains('folded') && !d.getElementById('module-test').closest('.folded .fold-body') && foldOf('mission').getAttribute('aria-expanded') === 'true']);
  await go('#lesson/cia-and-risk');
  R.push(['UX a Section check still folds with its concept', !!d.querySelector('.fold-body > section.card.check')]);
  await go('#flashcards');
  const g = [...d.querySelectorAll('[data-navgroup]')];
  g[0].click(); const one = g[0].getAttribute('aria-expanded') === 'true';
  g[3].click();
  R.push(['UX one menu group open at a time; Escape closes it', one && g.length === 4 && g[0].getAttribute('aria-expanded') === 'false' && g[3].parentNode.classList.contains('open') && g[1].parentNode.classList.contains('current') &&
    (d.dispatchEvent(new w.KeyboardEvent('keydown', { key: 'Escape', bubbles: true })), g[3].getAttribute('aria-expanded') === 'false' && d.activeElement === g[3])]);
  await go('#tracks/soc');
  d.querySelector('[data-action="track-set"][data-track="soc"]').click();
  R.push(['UX Follow this track is saved', store().settings.track === 'soc' && /You follow the SOC analyst track/.test(d.getElementById('status').textContent)]);
  await go('#home');
  const seg = d.querySelector('.partstrip [data-target="part-4"]'), p4 = d.getElementById('part-4');
  const shut = !p4.open; seg.click();
  await go('#progress'); await go('#home');
  R.push(['UX the strip opens a part, and it stays open on return', shut && d.getElementById('part-4').open && /track lessons read/.test(txt())]);
  d.querySelector('[data-action="track-set"][data-track="all"]').click();
  R.push(['UX back to the whole course', store().settings.track === 'all' && /\/ 264/.test(txt()) && !/track lessons read/.test(txt())]);
  await go('#lesson/alert-triage');
  const jl = d.querySelector('details.jumpto');
  jl.open = true; jl.querySelector('button[data-target="sec-3"]').click();
  R.push(['phase A: Jump to list closes after a jump; no status pill', !jl.open && !/>published</.test(d.querySelector('.meta-line').innerHTML)]);
  console.log(JSON.stringify({ results: R.filter(r => !r[1]).map(r => r[0]), passed: R.filter(r => r[1]).length, total: R.length, errors: errs.slice(0, 10) }));
  w.close();
})().catch(e => { console.log(JSON.stringify({ fatal: e.stack })); });
