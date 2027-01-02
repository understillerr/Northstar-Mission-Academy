// Real-DOM smoke test of Start_Here.html (Phase 3 S2; S4 checks added).
// Run by test_all.py (step 8, "page"). By itself: npm ci in this folder once (it installs the pinned jsdom), then
// node app_dom_smoke.js ["<course root>"]. The exit code is 1 when a check fails, the page reports an error, or the script
// stops before its end (page_run.js).
const { JSDOM, VirtualConsole } = require('jsdom');
const page = require('./page_run');
const root = page.root;
const errs = [];
page.guard(errs);
const vc = new VirtualConsole();
vc.on('jsdomError', e => errs.push('jsdomError: ' + (e.message || e)));
vc.on('error', e => errs.push('console.error: ' + e));
(async () => {
  const dom = await JSDOM.fromFile(root + '/Start_Here.html', {
    runScripts: 'dangerously', resources: page.resources, virtualConsole: vc, url: 'file://' + root + '/Start_Here.html',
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
  R.push(['lab view with PC report', /Windows launcher report/.test(txt()) && d.querySelectorAll('.lab-tool').length === 68]);  // 68 cards: January 1, 2027 added windows11; Phase D (December 18, 2026) added seaweedfs; Phase C3 (December 18, 2026) added hayabusa and chainsaw; Phase C2 added kusto and splunk (62 to 64)
  // MF-147: on real lessons the printed results of Try it wait under a closed fold
  for (const [slug, mark] of [['data-representation', 0], ['packet-capture', 1], ['detection-as-code', 0], ['kubernetes-security', 0], ['cloud-logging', 1]]) {
    await go('#lesson/' + slug);
    const card = [...d.querySelectorAll('section.card.try')][0], det = card ? [...card.querySelectorAll('details.output')] : [], vis = card ? [...card.querySelectorAll('pre > code[class^="language-text"]')].filter(x => !x.closest('details.output') && /language-(bash|powershell)/.test((x.closest('.copy-wrap').previousElementSibling || d.body).innerHTML || '')) : [];
    R.push(['MF-147 ' + slug + ': outputs are closed, only marked input is in view', det.length > 1 && det.every(x => !x.open) && vis.every(x => x.classList.contains('keep-open')) && card.querySelectorAll('.keep-open').length === mark]);
    R.push(['MF-147 ' + slug + ': answer boxes stand outside the folds', card.querySelectorAll('form.quiz').length > 0 && !card.querySelector('details.output form, details.output [contenteditable]')]);
    R.push(['MF-147 ' + slug + ': every fold has a name of its own, and its blocks a Copy button', new Set(det.map(x => x.querySelector('summary').textContent)).size === det.length && det.every(x => x.querySelectorAll('pre').length === x.querySelectorAll('.copy-btn').length)]);
    const all = () => d.querySelector('[data-action="outputs-all"]'), tick = () => new Promise(r => setTimeout(r, 30));
    det[1].open = true; await tick(); d.querySelector('[data-action="toggle-read"]').click(); await tick();
    R.push(['MF-147 ' + slug + ': an open output stays open when the page is drawn again', [...d.querySelectorAll('details.output')].every((x, i) => x.open === (i === 1)) && d.querySelectorAll('details.output')[1] !== det[1]]);
    all().click(); await tick();
    R.push(['MF-147 ' + slug + ': one button opens all outputs and closes them', [...d.querySelectorAll('details.output')].every(x => x.open) && all().textContent === 'Close all outputs' && (all().click(), await tick(), [...d.querySelectorAll('details.output')].every(x => !x.open)) && all().textContent === 'Open all outputs']);
    d.querySelector('[data-action="toggle-read"]').click();
  }
  { // the browser reports an opened output a moment later: by then the learner may be on the next page
    await go('#lesson/dns'); await go('#lesson/data-representation'); d.querySelector('[data-action="outputs-all"]').click();
    await go('#lesson/dns'); const next = [...d.querySelectorAll('details.output')].map(x => x.open);
    await go('#lesson/data-representation'); const back = [...d.querySelectorAll('details.output')].map(x => x.open);
    R.push(['MF-147 outputs opened right before a page change belong to the page they are on', next.length > 1 && !next.includes(true) && back.length > 1 && !back.includes(false)]); }
  await go('#mission/1'); R.push(['mission view', /hand-in|Hand-in/i.test(txt())]);
  { const hb = d.querySelector('textarea[data-handin="1|0"]'), was = d.querySelector('.handin-state').textContent; hb.value = 'x'; hb.dispatchEvent(new w.Event('input', { bubbles: true }));
    const now = [...d.querySelectorAll('.handin-state, .attempts > h2')].map(x => x.textContent); hb.value = ''; hb.dispatchEvent(new w.Event('input', { bubbles: true }));
    R.push(['MF-101 the Mission stops reading "not started" while its first box is filled in', /not started/.test(was) && now.length === 3 && now.every(x => /draft written, not handed in/.test(x)) && /not started/.test(d.querySelector('.handin-state').textContent)]); }
  { // January 1, 2027 (audit R-17): a seed from the head of the page, the module test by its address, a module set aside
    const rec = () => JSON.parse(w.localStorage.getItem('northstar-progress-v4')), key = k => d.querySelector('#content ' + k); let clip = null; const was = w.navigator.clipboard;
    Object.defineProperty(w.navigator, 'clipboard', { configurable: true, value: { writeText: t => { clip = t; return Promise.resolve(); } } });
    await go('#mission/22'); key('#my-seed [data-action="mission-start"]').click(); const seed = rec().modules['22'].mission.attempts[0].seed, focus = d.activeElement.getAttribute('data-action'); key('#my-seed [data-action="copy-seed"]').click(); await new Promise(r => setTimeout(r, 20));
    R.push(['R17 the seed is made, shown and copied at the top of the page, and matches the attempt', Number.isInteger(seed) && focus === 'copy-seed' && clip === '--seed ' + seed && /Copied: --seed/.test(d.getElementById('status').textContent) && key('#my-seed').textContent.indexOf('seed ' + seed) >= 0]);
    // without the clipboard API: the hidden box takes the focus, and the button gets it back
    const exec = d.execCommand; Object.defineProperty(w.navigator, 'clipboard', { configurable: true, value: undefined }); let box = null; d.execCommand = () => { box = d.querySelector('textarea[readonly]'); box.focus(); return true; };
    key('#my-seed [data-action="copy-seed"]').focus(); key('#my-seed [data-action="copy-seed"]').click(); await new Promise(r => setTimeout(r, 20)); d.execCommand = exec;
    R.push(['R17 copying without the clipboard API keeps the focus on the button', !!box && !box.isConnected && d.activeElement === key('#my-seed [data-action="copy-seed"]')]);
    Object.defineProperty(w.navigator, 'clipboard', { configurable: true, value: was });
    await go('#module/7/test'); const tc = key('#module-test');
    R.push(['R17 module/7/test opens the test section and puts the focus there', !tc.classList.contains('folded') && tc.querySelector('.fold-btn').getAttribute('aria-expanded') === 'true' && d.activeElement === tc && d.title.startsWith('Module 7')]);
    await go('#module/7'); R.push(['R17 the module page itself still opens with the test closed', key('#module-test').classList.contains('folded')]);
    await go("#mission/1/~If%20your%20computer%20can't%20run%20a%20VM"); const sec = d.activeElement;
    R.push(['R17 a link to a section opens it', sec.classList.contains('card') && !sec.classList.contains('folded') && /^If your computer can't run a VM/.test(sec.querySelector('.fold-title').textContent)]);
    const asides = () => JSON.parse(w.localStorage.getItem(w.NorthstarApp.ASIDE_KEY)).modules;
    await go('#module/0'); const readNow = () => Object.keys(rec().lessons).filter(k => rec().lessons[k].read).sort().join(), readWas = readNow(), m0read = [...d.querySelectorAll('#content ol.lessons a[href^="#lesson/"]')].map(x => x.getAttribute('href').slice(8)); key('[data-action="aside"]').focus(); key('[data-action="aside"]').click();
    R.push(['R17 I already know this module: stored apart, nothing read, the focus on the undo', !!asides()['0'].on && !/aside/.test(w.localStorage.getItem('northstar-progress-v4')) && readNow() === readWas && m0read.length > 1 && m0read.some(x => !(rec().lessons[x] || {}).read) && key('[data-action="aside"]').getAttribute('data-on') === '0' && d.activeElement === key('[data-action="aside"]') && /^Module 0 \(.+\) is set aside\..*Nothing is marked read/.test(d.getElementById('status').textContent)]);
    await go('#home'); R.push(['R17 Continue passes over Module 0', /^#lesson\//.test(key('.hero .btn.primary').getAttribute('href')) && /Lesson 1\./.test(key('.hero .btn.primary').textContent)]);
    await go('#module/0'); key('[data-action="aside"]').click(); await go('#home');
    R.push(['R17 undo brings it back', !!asides()['0'].off && /Lesson 0\.1/.test(key('.hero .btn.primary').textContent)]);
    { // another window of the course sets a module aside: only that key changes
      const K = w.NorthstarApp.ASIDE_KEY, t = JSON.stringify({ old: [], modules: { 0: { on: '2099-01-01T00:00:00.000Z' } } }), was = w.localStorage.getItem(K); await go('#module/0'); w.localStorage.setItem(K, t); w.dispatchEvent(new w.StorageEvent('storage', { key: K, newValue: t })); const on = !!key('.aside-note');
      w.localStorage.setItem(K, was); w.dispatchEvent(new w.StorageEvent('storage', { key: K, newValue: was })); R.push(['R17 a module set aside in another window shows here at once, and so does the undo', on && !key('.aside-note')]); }
    { // the same as the first thing ever saved, or the first after Clear: the other window hears of the key before there is a record
      const K = w.NorthstarApp.ASIDE_KEY, P = w.NorthstarApp.PROGRESS_KEY, LS = w.localStorage, keep = [P, K, w.NorthstarApp.PARTS_KEY].map(k => [k, LS.getItem(k)]), ev = (k, v) => w.dispatchEvent(new w.StorageEvent('storage', { key: k, newValue: v }));
      await go('#module/0'); LS.removeItem(P); LS.removeItem(K); ev(P, null); const cleared = !key('.aside-note') && !Object.keys(JSON.parse(LS.getItem(P) || '{"lessons":{}}').lessons).length;
      const t = JSON.stringify({ old: [], modules: { 0: { on: '2099-01-01T00:00:00.000Z' } } }); LS.setItem(K, t); ev(K, t); const there = LS.getItem(K) === t;
      const r = JSON.stringify(w.NorthstarApp.emptyProgress()); LS.setItem(P, r); ev(P, r); const shown = !!key('.aside-note') && LS.getItem(K) === t;
      LS.removeItem(P); LS.setItem(K, t); ev(P, null); const late = LS.getItem(K) === t && !key('.aside-note'); // cleared there and set aside again before this window heard of the clear
      R.push(['R17 a module set aside as the first thing saved in another window is kept and shown', there && shown]); R.push(['R17 a clear in another window clears here too, and never deletes the key that window may have written since', cleared && late]);
      keep.forEach(([k, v]) => v === null ? LS.removeItem(k) : LS.setItem(k, v)); ev(P, LS.getItem(P)); }
    await go('#exam/sc200'); R.push(['R17 the menu entry Exam maps is current on a map page', d.querySelector('[data-nav="exams"]').getAttribute('aria-current') === 'page' && d.querySelector('[data-nav="exams"]').closest('.navgroup').classList.contains('current')]);
    d.querySelector('[data-nav="stuck"]').click(); await new Promise(r => setTimeout(r, 30)); R.push(['R17 Stuck? in the menu opens its page and is marked', /stuck/i.test(key('h1').textContent) && d.querySelector('[data-nav="stuck"]').getAttribute('aria-current') === 'page']);
    const click = async a => { a.click(); await new Promise(r => setTimeout(r, 40)); }, setup = '#doc/' + encodeURIComponent('Reference_Library/Lab_Setup/00_Shared_Setup.html');
    const opened = re => { const c = d.activeElement; return c.classList.contains('card') && !c.classList.contains('folded') && re.test(c.querySelector('.fold-title, h2').textContent); };
    await go('#lesson/windows-logging'); const l90 = [...d.querySelectorAll('#content a[href$="#when-the-90-days-are-over"]')][0];
    if (l90) await click(l90);
    R.push(['R17 a link to a heading of another page opens that section and puts the focus there', !!l90 && opened(/^When the 90 days are over/) && /70_windows11/.test(w.location.hash)]);
    await go(setup); const lArm = d.querySelector('#content a[href$="#mac-or-windows-on-an-arm-processor"]'); if (lArm) { await click(lArm); }
    R.push(['R17 a link to a heading of the same page does too', !!lArm && opened(/^Mac, or Windows on an ARM processor/)]);
    d.querySelector('#content h1').focus(); const again = d.querySelector('#content a[href$="#mac-or-windows-on-an-arm-processor"]'); if (again) await click(again);
    R.push(['R17 the same link works a second time', !!again && opened(/^Mac, or Windows on an ARM processor/)]);
    await go(setup); const lx = d.querySelector('#content a[href$="#mac-or-windows-on-an-arm-processor"]'); if (lx) { lx.setAttribute('href', lx.getAttribute('href').replace(/#.*/, '#no-such-heading')); await click(lx); }
    R.push(['R17 a link to a heading that is not there opens the page at its top', !!lx && d.activeElement === d.querySelector('#content h1') && /What your computer needs/.test(d.activeElement.textContent)]);
    await go(setup); const lb = d.querySelector('#content a[href$="#mac-or-windows-on-an-arm-processor"]'); if (lb) { lb.removeAttribute('data-doc'); lb.setAttribute('href', '#every-lab-with-a-virtual-machine-or-a-container'); await click(lb); }
    R.push(['R17 a bare #heading in a page opens that heading on the same page', !!lb && opened(/^Every lab with a virtual machine/) && w.location.hash.indexOf(setup) === 0]);
    await go('#lesson/windows-logging'); const h3 = [...d.querySelectorAll('#content section.card h3')].filter(x => x.closest('.folded') && !x.closest('details'))[0], t3 = h3 && h3.textContent; w.location.hash = '#lesson/windows-logging/~' + encodeURIComponent('#' + (h3 ? w.NorthstarApp.headingSlug(t3) : 'x')); await new Promise(r => setTimeout(r, 40));
    R.push(['R17 a smaller heading gets the focus itself, in its opened card', !!h3 && d.activeElement.tagName === 'H3' && d.activeElement.textContent === t3 && !d.activeElement.closest('.folded')]);
    await go(setup); const lo = [...d.querySelectorAll('#content a[data-doc]')].filter(a => a.getAttribute('href').indexOf('#') < 0)[0]; await click(lo);
    R.push(['R17 an ordinary link between pages keeps its plain address and opens at the top', w.location.hash.indexOf('~') < 0 && w.location.hash !== setup && d.activeElement === d.querySelector('#content h1')]);
    await go('#mission/1');
  }
  const asks0 = []; w.confirm = q => { asks0.push(q); return false; };
  d.querySelector('[data-action="mission-handin"]').click();
  R.push(['MF-101 empty boxes: the hand-in asks first, and No records nothing', /hand-in box(es)? (is|are) empty/.test(asks0[0]) && !(JSON.parse(w.localStorage.getItem('northstar-progress-v4')).modules['1'] || {}).mission]);
  w.confirm = () => true;
  d.querySelector('[data-action="mission-start"]').click(); d.querySelector('[data-action="mission-handin"]').click();
  const st2 = JSON.parse(w.localStorage.getItem('northstar-progress-v4'));
  R.push(['mission attempt started and handed in', st2.modules['1'].mission.attempts.length === 1 && st2.modules['1'].mission.attempts[0].status === 'handed-in']);
  await go('#lesson/cia-and-risk');
  const ta = d.querySelector('textarea[data-notes]'); ta.value = 'note typed in jsdom'; ta.dispatchEvent(new w.Event('input', { bubbles: true }));
  R.push(['lesson notes saved as you type', JSON.parse(w.localStorage.getItem('northstar-progress-v4')).lessons['cia-and-risk'].notes === 'note typed in jsdom']);
  await go('#portfolio'); R.push(['portfolio', /Capstones/.test(txt()) && d.querySelectorAll('#content .doclist li').length === 10]);   // 10 pages in Capstones: the playbook, 4 capstones, 5 packages (MF-8)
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
  R.push(['MF-261 every page names the copy of the course in its footer', /This copy: \S/.test(d.querySelector('footer').textContent) && d.querySelectorAll('footer .which-copy').length === 1]);
  R.push(['S4 no lesson score until every block is submitted', !(JSON.parse(w.localStorage.getItem('northstar-progress-v4')).lessons['cia-and-risk'] || {}).quiz && new RegExp('Submit the other ' + (QB.filter(NA.isGraded).length - 1) + ' check blocks with auto-graded questions, today or later').test(d.getElementById('status').textContent)]);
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
  // December 31, 2026 (MF-102, MF-103, MF-3): Enter with blanks submits nothing, the button asks, answers stay after a reload
  const recT = () => JSON.parse(w.localStorage.getItem('northstar-progress-v4')), confirm0 = w.confirm, asked = [];
  const q6 = formOf(MB.id).querySelectorAll('[data-i="5"]')[0]; if (q6.type === 'radio') q6.click(); else { q6.value = 'x'; q6.dispatchEvent(new w.Event('input', { bubbles: true })); }
  formOf(MB.id).dispatchEvent(new w.Event('submit', { bubbles: true, cancelable: true }));
  R.push(['MF-102 Enter in question 6 of module test 1 stores no score and moves to the first blank', !(recT().modules['1'] || {}).test && !formOf(MB.id).querySelector('.explain') && d.activeElement && d.activeElement.getAttribute('data-i') === '0' && /not answered yet, so nothing was submitted/.test(d.getElementById('status').textContent)]);
  w.confirm = x => { asked.push(x); return false; }; formOf(MB.id).querySelector('[data-action="quiz-submit"]').click();
  R.push(['MF-103 the button counts the blanks and No submits nothing', asked.length === 1 && new RegExp('^' + (MB.items.filter(it => it.type !== 'self').length - 1) + ' questions are not answered').test(asked[0]) && !(recT().modules['1'] || {}).test]);
  w.confirm = confirm0;
  { const raw = w.localStorage.getItem('northstar-progress-v4');
    const w2 = (await JSDOM.fromFile(root + '/Start_Here.html', { runScripts: 'dangerously', resources: page.resources, virtualConsole: vc, url: 'file://' + root + '/Start_Here.html#lesson/cia-and-risk',
      beforeParse(x) { const m = new Map([['northstar-progress-v4', raw]]); Object.defineProperty(x, 'localStorage', { value: { getItem: k => m.has(k) ? m.get(k) : null, setItem: (k, v) => { m.set(k, String(v)); }, removeItem: k => m.delete(k), key: i => [...m.keys()][i] || null, get length() { return m.size; } } }); x.scrollTo = () => {}; x.HTMLElement.prototype.scrollIntoView = () => {}; } })).window;
    await new Promise(r => w2.addEventListener('load', r)); const f2 = id => [...w2.document.querySelectorAll('form[data-quiz]')].find(x => x.getAttribute('data-quiz') === id);
    R.push(['MF-3 the page opened again: seven blocks still checked with their feedback, the reopened one open, the self-check texts there', QB.slice(1).every(b => f2(b.id).querySelectorAll('.explain').length === b.items.length) && !f2(QB[0].id).querySelector('.explain') && [...w2.document.querySelectorAll('#content form textarea')].every(x => x.value === 'my notes')]);
    w2.location.hash = '#module/1'; await new Promise(r => setTimeout(r, 30)); const g6 = f2(MB.id).querySelectorAll('[data-i="5"]');
    R.push(['MF-3 the page opened again: a test answer that was not submitted is still filled in', [...g6].some(x => x.type === 'radio' ? x.checked : x.value === 'x') && !f2(MB.id).querySelector('.explain')]); w2.close(); }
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
  // R-23: a case on the real page. An empty box opens nothing and asks nothing; a full answer opens the key beside it.
  const case1 = (CI.cases || [])[0];
  if (case1) {
    await go('#case/' + case1.id);
    const cf = () => formOf('u|' + case1.id), press = () => cf().querySelector('[data-action="quiz-submit"]').click(), fill = (el, v) => { el.value = v; el.dispatchEvent(new w.Event('input', { bubbles: true })); };
    const wasConfirm = w.confirm; let asked = 0; w.confirm = () => { asked++; return true; };
    press(); const boxes = () => Array.from(cf().querySelectorAll('textarea'));
    const shut = !d.querySelector('.case-key') && asked === 0 && /not answered\. The key opens when every box has an answer/.test(d.getElementById('status').textContent);
    cf().querySelector('input[type=radio][value="3"]').click(); boxes().slice(0, 4).forEach((b, i) => fill(b, 'case text ' + i)); press();
    R.push(['R23 the key stays shut while a box is empty, and the empty box gets the focus', shut && !d.querySelector('.case-key') && d.activeElement === boxes()[4]]);
    await go('#home'); await go('#case/' + case1.id);
    R.push(['R23 the draft is there after leaving the page', boxes()[0].value === 'case text 0' && boxes()[4].value === '' && cf().querySelector('input[value="3"]').checked]);
    fill(boxes()[4], 'case text 4'); press(); w.confirm = wasConfirm;
    R.push(['R23 handed in: the key beside each box, kept in the record without a score', d.querySelectorAll('.case-key').length === 6 && /Handed in and saved/.test(d.getElementById('status').textContent) && Object.keys(JSON.parse(w.localStorage.getItem('northstar-progress-v4')).answers['case:' + case1.id]).length === 6]);
    cf().querySelector('[data-action="quiz-reset"]').click();
    R.push(['R23 change my answer: the text stays, the key is shut again', !d.querySelector('.case-key') && boxes()[0].value === 'case text 0']);
  } else R.push(['R23 there is a case to try', false]);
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
  // held: kept as soon as the save stands still at the gate. A fixed wait was too short on a busy computer: a Clear then came
  // before the save had looked for one, and the page asked its question after Clear in the middle of the test.
  let gate = null, open = null, held = null, atGate = null;
  const hold = () => { gate = new Promise(r => { open = r; }); held = new Promise(r => { atGate = r; }); }, letGo = () => { gate = null; open(); };
  const fakeDir = (name, files) => {
    const dirs = {}, nf = () => { const e = new Error('nf'); e.name = 'NotFoundError'; return e; };
    const fh = n => ({ getFile: async () => { if (gate) { atGate(); await gate; } return { size: files[n].length, text: async () => files[n] }; },
      createWritable: async () => { let b = ''; return { write: async x => { b += x; }, close: async () => { files[n] = b; }, abort: async () => {} }; } });
    return { name, files, getFileHandle: async (n, o) => { if (!(n in files)) { if (!(o && o.create)) throw nf(); files[n] = ''; } return fh(n); },
      dirs, removeEntry: async n => { delete files[n]; },
      getDirectoryHandle: async (n, o) => { if (!dirs[n]) { if (!(o && o.create)) throw nf(); dirs[n] = fakeDir(n, {}); } return dirs[n]; } };
  };
  // home: the folder the page runs from, on the faked disk. A picture "beside the page" is read from there and nowhere else.
  const parts = decodeURIComponent(w.location.pathname).split('/').filter(Boolean).slice(0, -1), course = (name, my) => { const c = fakeDir(name, {}); c.dirs.App = fakeDir('App', {}); if (my) c.dirs.My_Work = my; return c; };
  const work = fakeDir('My_Work', {}), home = course(parts[parts.length - 1], work), folder = () => work.files['progress.json'];
  w.Image = class { set src(u) { const x = /^\.\.\/(My_Work\/)?([^/?]+)\?/.exec(u), f = x && (x[1] ? home.dirs.My_Work : home).files[x[2]], b = f && f.split(',').map(Number);
    setTimeout(() => { if (!b) return this.onerror(); this.naturalWidth = b[6] + 256 * b[7]; this.naturalHeight = b[8] + 256 * b[9]; this.onload(); }, 0); } };
  // IndexedDB is faked too, so a chosen folder is remembered
  const stored = {}, later = f => setTimeout(f, 0);
  w.indexedDB = { open: () => { const rq = { result: { close: () => {}, transaction: () => { const tx = { objectStore: () => ({ get: k => ({ result: stored[k] }), put: (v, k) => { stored[k] = v; return { result: 1 }; } }) }; later(() => tx.oncomplete()); return tx; } } }; later(() => rq.onsuccess()); return rq; } };
  let asks = 0, offer = home, copied = '';
  w.showDirectoryPicker = async () => { asks++; if (!offer) { const e = new Error('no'); e.name = 'AbortError'; throw e; } return offer; };
  Object.defineProperty(w.navigator, 'clipboard', { value: { writeText: async t => { copied = t; } }, configurable: true });
  const folderAsked = async () => { for (const end = Date.now() + 60000; Date.now() < end && !fbox();) await wait(5); await wait(20); }; // until the course asks for the folder
  const fbox = () => d.querySelector('dialog.folder-box[open]'), pickNow = async () => { d.getElementById('status').textContent = ''; fbox().querySelector('[data-pick]').click(); await wait(80); };
  Object.defineProperty(w.navigator, 'locks', { value: { request: async (n, f) => f() }, configurable: true });
  let asked = ''; w.confirm = q => { asked = q; return true; };
  const click = a => d.querySelector('#content [data-action="' + a + '"]').click();
  const done = async () => { for (const end = Date.now() + 60000; Date.now() < end && /^(Saving.*|)$/.test(status());) { const q = d.querySelector('dialog.ask-box [data-ask="back"]'); if (q) { asksAfterClear++; q.click(); } await wait(10); } await wait(20); }; let asksAfterClear = 0; // the question after Clear (MF-1504) is answered with Bring it back
  const saveNow = async () => { await go('#progress'); click('save-folder'); await done(); };
  await go('#progress'); click('save-folder'); await folderAsked(); T('FOLDER the first save asks for the folder', !!fbox() && !work.files['progress.json'], 'no question'); await pickNow(); await done(); T('FOLDER the first save goes on after the right pick', !fbox() && !!work.files['progress.json'], status());
  LS.removeItem(KEY); delete work.files['progress.json'];
  const startHeld = async () => { await go('#progress'); hold(); click('save-folder'); await held; };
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
  T('CLEAR the question says that the next folder save asks about the folder copy', /next Save to course folder asks what to do with it/.test(asked), asked);
  T('CLEAR empties this browser', !noteOf(S1), 'not cleared');
  await saveNow(); T('CLEAR then a save: it asks first, the folder copy is not emptied, and it comes back', asksAfterClear === 1 && /KEEP AFTER CLEAR/.test(folder()) && noteOf(S1) === 'KEEP AFTER CLEAR', 'emptied');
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
  // A folder that a newer copy saved (second reading, January 2, 2027): a question with a way on, and Cancel leaves it alone
  const askOpen = async () => { for (const end = Date.now() + 60000; Date.now() < end && !d.querySelector('dialog.ask-box');) await wait(5); return d.querySelector('dialog.ask-box') || { textContent: '', querySelector: () => ({ click: () => {} }) }; };
  const clean = folder(), theirs = JSON.stringify(Object.assign(JSON.parse(clean), { by: { r: 99, name: 'Release 99' }, journal: 'FROM THE NEWER COPY' })); work.files['progress.json'] = theirs;
  await go('#progress'); click('save-folder'); let q7 = await askOpen(); const said7 = q7.textContent; T('NEWER the folder save names the newer copy and asks', /Release 99/.test(said7) && /Save here anyway/.test(said7) && d.activeElement.getAttribute('data-ask') === '', said7);
  q7.querySelector('[data-ask=""]').click(); await done(); T('NEWER Cancel changes nothing in the folder', folder() === theirs && /canceled/.test(status()), status());
  await go('#mission/1'); type('[data-handin="1|0"]', 'FROM THIS COPY'); type('[data-handin="1|1"]', 'q'.repeat(30000)); await go('#progress'); click('save-folder'); q7 = await askOpen(); q7.querySelector('[data-ask="go"]').click(); d.getElementById('status').textContent = ''; await done();
  const kept7 = Object.keys(work.files).filter(n => /^progress\.from-newer-copy-/.test(n));
  T('NEWER Save here anyway: joined, the unknown part stays, and the file of the newer copy is kept', /FROM THE NEWER COPY/.test(folder()) && /KEEP AFTER CLEAR/.test(folder()) && kept7.length === 1 && work.files[kept7[0]] === theirs && /from the newer copy is kept in/.test(status()), status());
  T('SAVE a text that is too long is named as not in the file', /Not in the file, because this text is too long to save: Mission 1[^.]*hand-in box 2/.test(status()), status());
  await go('#mission/1'); type('[data-handin="1|1"]', ''); await go('#progress');
  click('reset'); await wait(20); click('save-folder'); (await askOpen()).querySelector('[data-ask="replace"]').click(); d.getElementById('status').textContent = ''; await done();
  T('CLEAR then Start over: the message says that pages of earlier work stay in the folders', /Pages of your earlier work stay in the hand-in folders/.test(status()) && !/KEEP AFTER CLEAR/.test(folder()), status());
  work.files['progress.json'] = clean; await importText(clean);
  // The Save button in the menu bar, on every page, and the folder it writes to (MF-47)
  const top = () => d.querySelector('.mainnav [data-action="save-folder"]'), saveTop = async () => { d.getElementById('status').textContent = ''; top().focus(); top().click(); await done(); };
  const before = asks;
  await go('#lesson/' + S1); note('saved from the lesson'); await saveTop();
  T('TOP Save on a lesson page writes the course folder', /saved from the lesson/.test(folder()) && status().indexOf('ready in "' + home.name + '"') > 0, status());
  T('TOP Save leaves the page, its text and the focus in place', w.location.hash === '#lesson/' + S1 && d.querySelector('textarea[data-notes]').value === 'saved from the lesson' && d.activeElement === top() && !top().disabled, w.location.hash + ' ' + d.activeElement.tagName);
  await go('#mission/1'); await saveTop(); T('TOP Save on a Mission page, without asking for the folder again', asks === before && w.location.hash === '#mission/1' && /^(Saved|Course folder was)/.test(status()), asks + status());
  hold(); d.getElementById('status').textContent = ''; top().click(); await held; d.querySelector('#content a, #content button').focus(); const other = d.activeElement; letGo(); await done();
  T('TOP a save does not take the focus from where the learner went meanwhile', d.activeElement === other || !other.isConnected, d.activeElement.outerHTML.slice(0, 80));
  // The course points to its own folder and uses no other
  const key = Object.keys(stored).find(k => /^course:/.test(k)), forget = () => { delete stored[key]; };
  await go('#progress'); T('FOLDER opened as a file: the page names its own folder and offers no other', txt().indexOf('/' + parts.join('/') + '/My_Work') > 0 && !d.querySelector('#content [data-pick]'), 'not named');
  forget(); stored.course = course('Some test copy', fakeDir('My_Work', {})); await go('#lesson/' + S1); note('for the right folder'); const n0 = asks; top().click(); await folderAsked();
  T('FOLDER a folder of another copy, remembered before, is not used: the course shows its own path first', asks === n0 && !!fbox() && fbox().textContent.indexOf('/' + parts.join('/')) > 0 && !stored.course.dirs.My_Work.files['progress.json'], 'asks ' + (asks - n0));
  const twin = course(home.name, fakeDir('My_Work', {})); offer = twin; await pickNow();
  T('FOLDER another copy with the same name is refused, and nothing stays in it', !!fbox() && /not the folder/.test(fbox().textContent) && !Object.keys(twin.files).length && !Object.keys(twin.dirs.My_Work.files).length && !stored[key], fbox() ? fbox().textContent.slice(0, 200) : 'closed');
  T('FOLDER the button copies the path', copied === '/' + parts.join('/'), copied);
  offer = fakeDir('Documents', {}); await pickNow(); T('FOLDER a folder without the course is refused', !!fbox() && /"Documents"/.test(fbox().textContent) && !Object.keys(offer.files).length && !Object.keys(offer.dirs).length, 'taken');
  offer = null; await pickNow(); T('FOLDER cancel in the folder window: the course still shows the path, and nothing is lost', !!fbox() && /No folder was picked/.test(fbox().textContent) && noteOf(S1) === 'for the right folder', status());
  let above = home; for (let i = parts.length - 2; i >= 0; i--) { const u = fakeDir(parts[i], {}); u.dirs[parts[i + 1]] = above; above = u; }
  offer = above; await pickNow(); await done();
  T('FOLDER a folder above the course: the course finds itself in it and saves', !fbox() && /for the right folder/.test(folder()) && stored[key] === home && !Object.keys(above.files).length, status());
  forget(); delete stored.course; offer = work; top().click(); await folderAsked(); await pickNow();
  T('FOLDER My_Work itself: the course says to pick the folder above it, and leaves nothing in it', /one step above My_Work/.test(fbox().textContent) && !stored[key] && !work.dirs.My_Work && !work.files['northstar-folder-check.gif'], fbox().textContent.slice(0, 200));
  // Cancel while the picked folder is being checked: nothing is written or remembered
  const make = home.getFileHandle, ro = () => { const e = new Error('read-only'); e.name = 'NoModificationAllowedError'; throw e; }, was = folder();
  for (const how of ['the Cancel button', 'the Escape key']) {
    if (!fbox()) { top().click(); await folderAsked(); }
    offer = home; note('canceled by ' + how); let go2; const slow = new Promise(r => { go2 = r; }); home.getFileHandle = async (n, o) => { await slow; return make(n, o); };
    await pickNow(); if (how === 'the Cancel button') fbox().querySelector('[data-action="folder-cancel"]').click(); else fbox().dispatchEvent(new w.Event('cancel', { cancelable: true }));
    go2(); await wait(80); home.getFileHandle = make;
    T('FOLDER ' + how + ' during the check stops the save', !fbox() && folder() === was && !stored[key] && /canceled/.test(status()) && !Object.keys(home.files).length, status());
  }
  home.getFileHandle = async (n, o) => ro(); top().click(); await folderAsked(); await pickNow();
  T('FOLDER the right folder cannot be written: the reason is in the window', !!fbox() && /could not write.*read-only/.test(fbox().textContent) && !stored[key], fbox() ? fbox().textContent.slice(0, 200) : status()); home.getFileHandle = make; fbox().querySelector('[data-action="folder-cancel"]').click();
  stored.course = course(home.name, fakeDir('My_Work', {})); stored.course.getFileHandle = async () => ro(); const n2 = asks; top().click(); await folderAsked();
  T('FOLDER an old folder of the same name that cannot be written: the course asks, and blames no pick', asks === n2 && !!fbox() && fbox().querySelector('.folder-why').textContent === '', fbox() ? fbox().textContent.slice(0, 120) : status()); fbox().querySelector('[data-action="folder-cancel"]').click();
  forget(); stored.course = home; const n1 = asks; note('old choice'); await saveTop(); T('FOLDER the right folder, chosen before the update, is used without asking', asks === n1 && /old choice/.test(folder()) && stored[key] === home, status());
  // The page as opened again: a remembered folder that is no longer beside the page (a link that points elsewhere now) is not used
  { const names = [], w2 = (await JSDOM.fromFile(root + '/Start_Here.html', { runScripts: 'dangerously', resources: page.resources, virtualConsole: vc, url: 'file://' + root + '/Start_Here.html',
      beforeParse(x) { Object.defineProperty(x, 'localStorage', { value: { getItem: () => null, setItem: () => {}, removeItem: () => {} } }); x.scrollTo = () => {}; x.HTMLElement.prototype.scrollIntoView = () => {}; x.Image = w.Image; x.indexedDB = w.indexedDB; x.showDirectoryPicker = w.showDirectoryPicker; } })).window;
    await new Promise(r => w2.addEventListener('load', r));
    Object.defineProperty(w2.navigator, 'locks', { value: { request: async (n, f) => { names.push(n); return f(); } }, configurable: true });
    const past = course(home.name, fakeDir('My_Work', {})); stored[key] = past; await wait(60); w2.document.querySelector('.mainnav [data-action="save-folder"]').click(); await wait(80);
    const b2 = w2.document.querySelector('dialog.folder-box[open]');
    T('FOLDER a remembered folder is checked again after the page was opened, one window at a time', !!b2 && /picked before cannot be used now/.test(b2.textContent) && !Object.keys(past.dirs.My_Work.files).length && !Object.keys(past.files).length && names.indexOf('northstar-folder-check') >= 0, b2 ? b2.textContent.slice(0, 160) + names : 'no question'); w2.close(); stored[key] = home; }
  delete home.dirs.My_Work; note('new My_Work'); await saveTop(); T('FOLDER a missing My_Work is made', !!home.dirs.My_Work && /new My_Work/.test(home.dirs.My_Work.files['progress.json'] || ''), status());
  T('FOLDER no check picture is left behind', !Object.keys(home.files).length && !work.files['northstar-folder-check.gif'], Object.keys(home.files).join());
  }
  // The export page (January 1, 2027, third reader): a button acts on the finding it was drawn for, or on nothing; Add files
  // shows its list; a file the learner edited is kept until the button says otherwise.
  { const T = (n, c, why) => R.push([n + (c ? '' : ' -> ' + why), !!c]), store3 = new Map(), put = (o, k, v) => { o.modules['3'] = o.modules['3'] || {}; const u = o.modules['3'].writeup = o.modules['3'].writeup || { f: {}, ready: '2027-01-01' }; u.f[k] = v; return o; };
    const p0 = { version: 4, lessons: {}, modules: {} }; put(p0, 'summary', 'By Jane Doe.'); put(p0, 'step0', 'db_password=hunter22'); put(p0, 'step1', 'password: Real-Secret-77x'); put(p0, 'learned', 'see password: Garden-88b'); put(p0, 'wrong', 'password: same-One-1'); put(p0, 'check', 'password: same-One-1');
    store3.set('northstar-progress-v4', JSON.stringify(p0));
    const w3 = (await JSDOM.fromFile(root + '/Start_Here.html', { runScripts: 'dangerously', resources: page.resources, virtualConsole: vc, url: 'file://' + root + '/Start_Here.html#portfolio/export',
      beforeParse(x) { Object.defineProperty(x, 'localStorage', { value: { getItem: k => store3.has(k) ? store3.get(k) : null, setItem: (k, v) => store3.set(k, String(v)), removeItem: k => store3.delete(k), key: i => [...store3.keys()][i] || null, get length() { return store3.size; } } }); x.scrollTo = () => {}; x.HTMLElement.prototype.scrollIntoView = () => {}; x.Image = w.Image; x.TextDecoder = x.TextDecoder || TextDecoder; } })).window, d3 = w3.document;
    await new Promise(r => w3.addEventListener('load', r));
    const pause = n => new Promise(r => setTimeout(r, n)), rows = () => [...d3.querySelectorAll('#export-findings li.flag')].map(x => x.querySelector('.kind').textContent + '|' + x.textContent), btn = (a, t) => [...d3.querySelectorAll('[data-action="' + a + '"]')].find(b => b.closest('li').textContent.indexOf(t) >= 0);
    const words = async (t, n) => { const b = d3.getElementById('own-words-box'); b.focus(); b.value = t; b.dispatchEvent(new w3.Event('input', { bubbles: true })); if (n) await pause(n); return b; }, field = k => JSON.parse(store3.get('northstar-progress-v4')).modules['3'].writeup.f[k], said3 = () => d3.getElementById('status').textContent;
    T('EXPORT each button names its place and line', [...d3.querySelectorAll('#export-findings button')].length >= 8 && [...d3.querySelectorAll('#export-findings button')].every(b => / in .+, line \d+$/.test(b.getAttribute('aria-label')) && b.getAttribute('aria-label').indexOf(b.textContent) === 0), [...d3.querySelectorAll('#export-findings button')].map(b => b.getAttribute('aria-label')).join(' # '));
    T('EXPORT the two lines for NOTES.md have names of their own', rows().filter(r => /one thing that went wrong/.test(r)).length === 1 && rows().filter(r => /what you would check next/.test(r)).length === 1, rows().join(' # '));
    await words('Jane Doe\nhunter'); btn('find-pass', 'password: Garden').click();   // at once: the list on the page is still the old one
    T('EXPORT words typed, not drawn yet: the button passes its own line and no other', rows().filter(r => /^You checked/.test(r)).length === 1 && /Garden/.test(rows().find(r => /^You checked/.test(r)) || '') && rows().some(r => /^Must fix.*Real-Sec/.test(r.replace(/\n/g, ' '))), rows().join(' # '));
    await words('', 400); await words('Jane Doe\nhunter'); btn('wu-fix', 'Real-Sec').click();
    T('EXPORT words typed, not drawn yet: Replace changes its own text and no other', field('step1') === 'password: [REDACTED]' && field('step0') === 'db_password=hunter22' && field('summary') === 'By Jane Doe.' && !!d3.activeElement && d3.activeElement.getAttribute('data-action') === 'wu-fix', JSON.stringify([field('step0'), field('step1'), field('summary')]));
    await words('', 400); const box = await words('Jane Doe', 400);
    T('EXPORT the list follows the words, and the box keeps the focus', rows().some(r => /word on your own list/.test(r)) && d3.activeElement === box && box.isConnected && /1 word/.test(d3.getElementById('own-words-count').textContent), rows().join(' # '));
    const late = btn('wu-fix', 'hunter22'); { const o = JSON.parse(store3.get('northstar-progress-v4')); put(o, 'step0', 'nothing here'); store3.set('northstar-progress-v4', JSON.stringify(o)); w3.dispatchEvent(new w3.StorageEvent('storage', { key: 'northstar-progress-v4', newValue: store3.get('northstar-progress-v4') })); await pause(80); }
    { const b = btn('wu-fix', 'same-One') || late; b.setAttribute('data-id', '0000000000000000'); const was = store3.get('northstar-progress-v4'); b.click(); T('EXPORT a finding that is gone: nothing is changed, and the page says so', store3.get('northstar-progress-v4') === was && /nothing was done/.test(said3()), said3()); }
    btn('find-pass', 'one thing that went wrong').click();
    T('EXPORT the button for one NOTES.md line leaves the other', rows().filter(r => /^You checked/.test(r) && /went wrong/.test(r)).length === 1 && rows().filter(r => /^Must fix/.test(r) && /check next/.test(r)).length === 1, rows().join(' # '));
    // a folder in memory
    const mem = (name, e) => { const no = () => { const x = new Error('no'); x.name = 'NotFoundError'; return x; }, D = { kind: 'directory', name: name, e: e || {} };
      const fh = n => ({ kind: 'file', name: n, getFile: async () => one(n, D.e[n]), createWritable: async () => { let t = ''; return { write: async x => { t += typeof x === 'string' ? x : await x.text(); }, close: async () => { D.e[n] = t; }, abort: async () => {} }; } }), isD = v => v && v.kind === 'directory';
      D.getFileHandle = async (n, o) => { if (!(n in D.e) || isD(D.e[n])) { if (!(o && o.create)) throw no(); D.e[n] = ''; } return fh(n); }; D.getDirectoryHandle = async (n, o) => { if (!isD(D.e[n])) { if (!(o && o.create)) throw no(); D.e[n] = mem(n); } return D.e[n]; };
      D.values = async function* () { for (const n of Object.keys(D.e)) yield isD(D.e[n]) ? D.e[n] : fh(n); }; return D; };
    const one = (n, t) => ({ name: n, size: t.length, text: async () => t, arrayBuffer: async () => new Uint8Array(Buffer.from(t)).buffer, slice() { return this; } }), pf = mem('pf'), pick = (n, t) => ({ name: n, getFile: async () => one(n, t) });
    w3.showDirectoryPicker = async () => pf; w3.showOpenFilePicker = async () => [pick('lab.sh', 'echo hi\nPASSWORD=Hunter22abc\n'), pick('scan.txt', 'mail jane.roe@gmail.com\nfrom 81.2.69.142\n'), pick('report.docx', 'PK\x03\x04aaaa'), pick('id_rsa', '-----BEGIN RSA PRIVATE KEY-----\nMIIEmadeup\n')];
    w3.location.hash = '#writeup/3'; await pause(60); d3.querySelector('[data-action="wu-addfiles"]').click(); await pause(150);
    const res = () => d3.getElementById('add-result'), files3 = () => Object.keys(pf.e['module-03'].e.files.e).sort().join();
    T('EXPORT Add files shows all it found, with lines, and what it could not read', !!res() && /lab\.sh, line 2/.test(res().textContent) && /Look at.*Email address.*scan\.txt, line 1/.test(res().textContent.replace(/\n/g, ' ')) && /81\.2\.69\.142/.test(res().textContent) && /report\.docx.*Not read by the app/.test(res().textContent) && files3() === 'report.docx,scan.txt', (res() ? res().textContent.slice(0, 600) : 'no list') + files3() + said3());
    T('EXPORT a key among them has no button', res().querySelectorAll('[data-action="find-pass"]').length === 1);
    res().querySelector('[data-action="find-pass"]').click(); await pause(150);
    T('EXPORT the refused file is copied once its line is waved through', files3() === 'lab.sh,report.docx,scan.txt' && /files\/lab\.sh \|/.test(field('files')) && /copied into/.test(res().textContent) && !res().querySelector('[data-action="find-pass"]'), files3() + said3());
    // edited files. The write-up is cleaned first, so that the export runs
    { const o = JSON.parse(store3.get('northstar-progress-v4')); ['step0', 'step1', 'learned', 'wrong', 'check', 'summary'].forEach(k => put(o, k, 'All good.')); store3.set('northstar-progress-v4', JSON.stringify(o)); w3.dispatchEvent(new w3.StorageEvent('storage', { key: 'northstar-progress-v4', newValue: store3.get('northstar-progress-v4') })); await pause(80); }
    w3.location.hash = '#portfolio/export'; await pause(60); await words('', 400); const exp = async () => { d3.querySelector('[data-action="portfolio-export"]').click(); await pause(200); }; await exp();
    const sub = pf.e['module-03']; T('EXPORT the line waved through in Add files holds at the export too', /Exported/.test(d3.getElementById('export-result').textContent) && !!sub && /All good/.test(sub.e['README.md'] || ''), (d3.getElementById('export-result') || {}).textContent);
    sub.e['README.md'] = sub.e['README.md'].replace('All good.', 'MY OWN HOURS.'); await exp();
    const rep = () => d3.querySelector('[data-action="file-replace"]'); T('EXPORT an edited README.md is kept and named', /MY OWN HOURS/.test(sub.e['README.md']) && !!rep() && /module-03\/README\.md/.test(rep().getAttribute('aria-label')), (d3.getElementById('export-result') || {}).textContent);
    rep().click(); T('EXPORT the button says what the next export does, and can be taken back', /Keep my edited file/.test(rep().textContent) && /MY OWN HOURS/.test(sub.e['README.md']) && d3.activeElement === rep()); await exp();
    T('EXPORT then the file is replaced, and named', !/MY OWN HOURS/.test(sub.e['README.md']) && !rep() && /replaced with the new text: module-03\/README\.md/.test(d3.getElementById('export-result').textContent), d3.getElementById('export-result').textContent);
    T('EXPORT nothing that was waved through or found is stored', ![...store3.entries()].some(e => e[0] !== 'northstar-progress-v4' && /Hunter22abc|same-One/.test(e[1])) && !/Hunter22abc|passed|replace/.test(store3.get('northstar-progress-v4')));
    w3.close(); }
  console.log(JSON.stringify({ results: R.filter(r => !r[1]).map(r => r[0]), passed: R.filter(r => r[1]).length, total: R.length, errors: errs.slice(0, 10) }));
  page.end(R);
  w.close();
})().catch(e => { page.fatal(JSON.stringify({ fatal: e.stack })); });
