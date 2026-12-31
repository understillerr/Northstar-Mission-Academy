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
    beforeParse(w) { const m = new Map(); Object.defineProperty(w, 'localStorage', { value: { getItem: k => m.has(k) ? m.get(k) : null, setItem: (k, v) => { if (w.__refuse) throw Error('full'); m.set(k, String(v)); }, removeItem: k => m.delete(k) } }); w.scrollTo = () => {}; w.Element.prototype.scrollIntoView = () => {}; }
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
  w.localStorage.setItem('northstar-progress-v4', JSON.stringify(other)); // windows share one storage, so it holds the other window's record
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

  // December 31, 2026: saving, importing and clearing on the real page. The folder is faked in memory; a closed gate holds a
  // save at its next file read, so the test decides what happens meanwhile.
  {
  const KEY = 'northstar-progress-v4', S1 = 'cia-and-risk', S2 = 'help-desk-tickets', LS = w.localStorage;
  const wait = ms => new Promise(r => setTimeout(r, ms));
  const prog = () => JSON.parse(LS.getItem(KEY) || '{"lessons":{},"modules":{}}');
  const status = () => d.getElementById('status').textContent;
  const type = (sel, v) => { const t = d.querySelector(sel); t.value = v; t.dispatchEvent(new w.Event('input', { bubbles: true })); };
  const note = v => type('textarea[data-notes]', v), noteOf = s => (prog().lessons[s] || {}).notes || '';
  const T = (n, c, why) => R.push([n + (c ? '' : ' -> ' + why), !!c]);
  let gate = null, open = null;
  const hold = () => { gate = new Promise(r => { open = r; }); }, letGo = () => { gate = null; open(); };
  const fakeDir = (name, files) => {
    const dirs = {}, nf = () => { const e = new Error('nf'); e.name = 'NotFoundError'; return e; };
    const fh = n => ({ getFile: async () => { if (gate) await gate; return { size: files[n].length, text: async () => files[n] }; },
      createWritable: async () => { let b = ''; return { write: async x => { b += x; }, close: async () => { files[n] = b; }, abort: async () => {} }; } });
    return { name, files, getFileHandle: async (n, o) => { if (!(n in files)) { if (!(o && o.create)) throw nf(); files[n] = ''; } return fh(n); },
      getDirectoryHandle: async (n, o) => { if (!dirs[n]) { if (!(o && o.create)) throw nf(); dirs[n] = fakeDir(n, {}); } return dirs[n]; } };
  };
  const work = fakeDir('My_Work', {}), folder = () => work.files['progress.json'];
  w.showDirectoryPicker = async () => work;
  Object.defineProperty(w.navigator, 'locks', { value: { request: async (n, f) => f() }, configurable: true });
  let asked = ''; w.confirm = q => { asked = q; return true; };
  const click = a => d.querySelector('#content [data-action="' + a + '"]').click();
  const done = async () => { for (let i = 0; i < 400 && /^(Saving.*|)$/.test(status()); i++) await wait(10); await wait(20); };
  const saveNow = async () => { await go('#progress'); click('save-folder'); await done(); };
  const startHeld = async () => { await go('#progress'); hold(); click('save-folder'); await wait(20); };
  const finish = async () => { d.getElementById('status').textContent = ''; letGo(); await done(); };
  const importText = async text => {
    const inp = d.querySelector('input[type=file][data-action="import"]');
    Object.defineProperty(inp, 'files', { value: [new w.File([text], 'x.json')], configurable: true });
    inp.dispatchEvent(new w.Event('change', { bubbles: true })); await wait(100);
  };
  const fromOtherWindow = rec => { const raw = rec && JSON.stringify(rec); if (rec) LS.setItem(KEY, raw); else LS.removeItem(KEY); w.dispatchEvent(new w.StorageEvent('storage', { key: KEY, newValue: raw })); };
  LS.removeItem(KEY); w.dispatchEvent(new w.StorageEvent('storage', { key: KEY, newValue: null }));

  await go('#lesson/' + S1); note('a long note that will be shortened'); click('toggle-read'); await saveNow();
  await startHeld();
  await go('#lesson/' + S1); note('shortened'); click('toggle-read');
  await go('#lesson/' + S2); note('typed during the save');
  const o2 = prog(); o2.modules['1'] = { handin: { 0: 'second window' } }; fromOtherWindow(o2);
  await finish();
  T('SAVE a note typed during a save is kept', noteOf(S2) === 'typed during the save', JSON.stringify(noteOf(S2)));
  T('SAVE a note shortened during a save stays short', noteOf(S1) === 'shortened', JSON.stringify(noteOf(S1)));
  T('SAVE a lesson unmarked during a save stays unread', !(prog().lessons[S1] || {}).read, 'read again');
  T('SAVE a change from a second window during a save is kept', ((prog().modules['1'] || {}).handin || {})['0'] === 'second window', 'gone');
  T('SAVE the message says that changes are not in the folder yet', /not in the folder yet/.test(status()), status());
  await saveNow();
  T('SAVE the next save writes them', /typed during the save/.test(folder()) && /second window/.test(folder()) && !/will be shortened/.test(folder()), 'the folder copy differs');
  await startHeld(); await go('#lesson/' + S2); note(''); await finish(); await saveNow(); await saveNow();
  T('SAVE a note emptied during a save stays empty', noteOf(S2) === '' && !/typed during the save/.test(folder()), 'came back');

  // typing across the end of a save: the page is redrawn only when it shows something that changed, and the cursor stays
  await startHeld(); await go('#lesson/' + S2);
  let box = d.querySelector('textarea[data-notes]'); box.focus(); note('first half '); box.setSelectionRange(11, 11); await finish();
  T('SAVE the end of a save leaves the box being typed in alone', d.activeElement === box && box.isConnected && box.value === 'first half ' && box.selectionStart === 11, 'redrawn');
  const o3 = prog(); o3.lessons[S2] = Object.assign({}, o3.lessons[S2], { read: true }); box = d.querySelector('textarea[data-notes]'); box.focus(); box.setSelectionRange(5, 5); fromOtherWindow(o3); await wait(20);
  T('SAVE a redraw from another window keeps the box and the cursor', d.activeElement === d.querySelector('textarea[data-notes]') && d.activeElement.selectionStart === 5 && /undo/.test(d.querySelector('[data-action="toggle-read"]').textContent), 'cursor lost');
  const late = JSON.stringify(prog()); note('first half and more'); w.dispatchEvent(new w.StorageEvent('storage', { key: KEY, newValue: late })); await wait(20);
  T('SAVE a late message from another window does not undo newer typing', noteOf(S2) === 'first half and more' && d.querySelector('textarea[data-notes]').value === 'first half and more', 'undone');

  await go('#mission/1'); type('[data-handin="1|0"]', 'SHORT-OLD'); await go('#progress');
  await importText(JSON.stringify({ version: 4, lessons: {}, modules: { 1: { handin: { 0: 'LONG-NEWER text <b>x</b>' } } } }));
  T('IMPORT the message names the place of a different text', /Mission 1, hand-in box 1/.test(status()), status());
  T('IMPORT the other text can be read on Progress & backup', /LONG-NEWER text <b>x<\/b>/.test(txt()), 'not on the page');
  await go('#mission/1'); T('IMPORT the text of this browser stays in its box', d.querySelector('[data-handin="1|0"]').value === 'SHORT-OLD', 'replaced');
  await go('#progress');
  const drop = d.querySelector('[data-action="kept-drop"]');
  if (drop) { drop.focus(); drop.click(); await wait(20); }
  T('IMPORT Remove this copy asks, removes it and leaves focus on a heading', !!drop && /cannot be brought back/.test(asked) && !/LONG-NEWER/.test(txt()) && !prog().kept && d.activeElement.tagName === 'H1', 'focus on ' + d.activeElement.tagName);

  const btn = () => [...d.querySelectorAll('#content button')].find(b => /^Import progress file/.test(b.textContent.trim()));
  T('IMPORT is a real button in the Tab order', !!btn() && !btn().disabled && btn().tabIndex === 0, 'no such button');
  let opened = 0; const inp = d.querySelector('input[type=file][data-action="import"]'); inp.click = () => { opened++; };
  if (btn()) { btn().focus(); btn().click(); }
  T('IMPORT the button opens the file dialog', opened === 1, 'opened ' + opened);
  const on = () => !!btn() && d.activeElement === btn();
  await importText('{ broken'); T('IMPORT focus stays on the button after a refused file', on(), 'focus on ' + d.activeElement.tagName);
  await importText(JSON.stringify({ version: 4, lessons: { careers: { read: true } } })); T('IMPORT focus is on the button after an import', on(), 'focus on ' + d.activeElement.tagName);
  if (btn()) btn().blur(); d.querySelector('input[data-action="import"]').dispatchEvent(new w.Event('cancel', { bubbles: true })); T('IMPORT focus is on the button after Cancel', on(), 'focus on ' + d.activeElement.tagName);
  const FR = w.FileReader; w.FileReader = function () { this.readAsText = function () { setTimeout(() => this.onerror && this.onerror({}), 0); }; };
  d.getElementById('status').textContent = ''; await importText('{}'); w.FileReader = FR;
  T('IMPORT a file that cannot be read gives a message', /could not be read/.test(status()), status());

  // a browser that refuses to store
  await go('#progress'); w.__refuse = true; click('save-folder'); await done();
  T('SAVE a refused store: the message says that this browser did not keep it', /refused/.test(status()), status());
  const kept0 = LS.getItem(KEY);
  await importText(JSON.stringify({ version: 4, lessons: { [S1]: { notes: 'IMPORT THAT CANNOT BE STORED' } } }));
  T('IMPORT a refused store: no success message', /refused/.test(status()) && !/^Imported/.test(status()) && LS.getItem(KEY) === kept0, status());
  await go('#lesson/' + S1); const seen = d.querySelector('textarea[data-notes]').value; await go('#progress'); T('IMPORT a refused store: no page shows what is not stored', !/IMPORT THAT/.test(seen + txt()), 'shown');
  w.__refuse = false;

  // Clear never empties the folder copy
  await go('#lesson/' + S1); note('KEEP AFTER CLEAR'); await saveNow();
  click('reset'); await wait(20);
  T('CLEAR the question says that the next folder save brings the progress back', /next Save to course folder brings its progress back/.test(asked), asked);
  T('CLEAR empties this browser', !noteOf(S1), 'not cleared');
  await saveNow(); T('CLEAR then a save: the folder copy is not emptied, and it comes back', /KEEP AFTER CLEAR/.test(folder()) && noteOf(S1) === 'KEEP AFTER CLEAR', 'emptied');
  await startHeld(); click('reset'); await wait(20); await finish();
  T('CLEAR during a save: this browser stays empty, without a common state', !noteOf(S1) && /0 lessons with notes/.test(txt()) && !prog().base && /stays cleared/.test(status()), status());
  await saveNow(); T('CLEAR during a save, then a save: the folder copy is whole', /KEEP AFTER CLEAR/.test(folder()) && noteOf(S1) === 'KEEP AFTER CLEAR', 'emptied');
  await startHeld(); fromOtherWindow(null); await finish(); const gone = !noteOf(S1);
  await saveNow(); T('CLEAR in a second window during a save: stays empty, and the folder copy is whole', gone && /KEEP AFTER CLEAR/.test(folder()), 'gone: ' + gone);
  // The first save of a record without a common state, while a second window clears: with an older copy of the app, and by Clear and new typing
  const clearedMeanwhile = async (name, rec, keep) => {
    const old = prog(); delete old.base; fromOtherWindow(old); await startHeld();
    LS.setItem(KEY, JSON.stringify(rec)); w.dispatchEvent(new w.StorageEvent('storage', { key: KEY, newValue: keep ? null : JSON.stringify(rec) }));
    await finish(); await saveNow();
    T(name, /KEEP AFTER CLEAR/.test(folder()) && (!keep || folder().indexOf(keep) >= 0), 'the folder copy lost it');
  };
  await clearedMeanwhile('CLEAR by an older copy of the app during the first save: the folder copy is whole', { version: 4, lessons: {}, modules: {} }, '');
  await clearedMeanwhile('CLEAR and new typing in a second window during the first save: the folder copy is whole and has the new text', { version: 4, lessons: { [S2]: { notes: 'NEW AFTER CLEAR' } }, modules: {} }, 'NEW AFTER CLEAR');
  // The Save button in the menu bar, on every page, and the folder it writes to (MF-47)
  const top = () => d.querySelector('.mainnav [data-action="save-folder"]'), saveTop = async () => { d.getElementById('status').textContent = ''; top().focus(); top().click(); await done(); };
  const asCourse = (name, my) => ({ name, getDirectoryHandle: async n => { if (n === 'App') return {}; if (n === 'My_Work' && my) return my; const e = new Error('gone'); e.name = 'NotFoundError'; throw e; } });
  let stored = null, asks = 0, offer = asCourse('Course one', work);
  w.showDirectoryPicker = async () => { asks++; return offer; };
  const later = f => setTimeout(f, 0);
  w.indexedDB = { open: () => { const rq = { result: { close: () => {}, transaction: () => { const tx = { objectStore: () => ({ get: () => ({ result: stored }), put: v => { stored = v; return { result: 1 }; } }) }; later(() => tx.oncomplete()); return tx; } } }; later(() => rq.onsuccess()); return rq; } };
  await go('#lesson/' + S1); note('saved from the lesson'); await saveTop();
  T('TOP Save on a lesson page writes the course folder', /saved from the lesson/.test(folder()) && /ready in "Course one"/.test(status()), status());
  T('TOP Save leaves the page, its text and the focus in place', w.location.hash === '#lesson/' + S1 && d.querySelector('textarea[data-notes]').value === 'saved from the lesson' && d.activeElement === top() && !top().disabled, w.location.hash + ' ' + d.activeElement.tagName);
  await go('#mission/1'); await saveTop(); T('TOP Save on a Mission page, without asking for the folder again', asks === 1 && w.location.hash === '#mission/1' && /ready in "Course one"/.test(status()), asks + status());
  hold(); d.getElementById('status').textContent = ''; top().click(); await wait(20); d.querySelector('#content a, #content button').focus(); const other = d.activeElement; letGo(); await done();
  T('TOP a save does not take the focus from where the learner went meanwhile', d.activeElement === other || !other.isConnected, d.activeElement.outerHTML.slice(0, 80));
  const work2 = fakeDir('My_Work', {}); offer = asCourse('Course two', work2); await go('#progress'); d.getElementById('status').textContent = ''; d.querySelector('#content [data-action="save-folder"][data-pick]').click(); await done();
  T('FOLDER Save to another folder asks, writes there and names it', asks === 2 && /saved from the lesson/.test(work2.files['progress.json'] || '') && /ready in "Course two"/.test(status()), asks + status());
  await go('#lesson/' + S1); note('goes to the second folder'); await saveTop();
  T('FOLDER later saves go to the new folder only', /goes to the second/.test(work2.files['progress.json']) && !/goes to the second/.test(folder()) && asks === 2, status());
  stored = asCourse('Course two', null); await saveTop();
  T('FOLDER the remembered folder is gone: nothing is lost, and the message says what to do', /^Not saved/.test(status()) && /"Course two"/.test(status()) && /Save to another folder/.test(status()) && noteOf(S1) === 'goes to the second folder' && !top().disabled, status());
  offer = asCourse('Course one', work); await go('#progress'); d.getElementById('status').textContent = ''; d.querySelector('#content [data-action="save-folder"][data-pick]').click(); await done();
  T('FOLDER after that, another folder can be picked', /goes to the second/.test(folder()) && /ready in "Course one"/.test(status()), status());
  }
  console.log(JSON.stringify({ results: R.filter(r => !r[1]).map(r => r[0]), passed: R.filter(r => r[1]).length, total: R.length, errors: errs.slice(0, 10) }));
  w.close();
})().catch(e => { console.log(JSON.stringify({ fatal: e.stack })); });
