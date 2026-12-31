// Behavior tests for saving, merging and importing progress (December 31, 2026). Plain node, no DOM, a folder faked in
// memory; no test touches the real My_Work. Run by test_app.py, or by hand: node app_save_check.js <course root>
// Kind FIXED: failed on revision 10f15087, before the saving repair. Kind GUARD: passed there too and must keep passing.
// After every save the record goes through JSON and cleanProgress, as a page load does.
const fs = require('fs'), vm = require('vm'), path = require('path');
function load(root) {
  const ctx = { console: console }; vm.createContext(ctx);
  for (const f of ['App/academy-data.js', 'App/course-v3.js', 'App/app.js']) vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
  vm.runInContext('this.__A = ACADEMY; this.__C = COURSE_V3;', ctx);
  return { App: ctx.NorthstarApp, idx: ctx.NorthstarApp.buildIndex(ctx.__C, ctx.__A), A: ctx.__A };
}
const { App, idx } = load(process.argv[2]);
const res = [];
async function t(kind, name, fn) { let r; try { r = await fn(); } catch (e) { r = 'threw: ' + e.message; } res.push([kind, name, r === true, r]); }
function fakeDir(name, files) {
  const dirs = {};
  const nf = () => { const e = new Error('nf'); e.name = 'NotFoundError'; return e; };
  const fh = n => ({ getFile: async () => ({ size: Buffer.byteLength(files[n]), text: async () => files[n] }),
    createWritable: async () => { let b = ''; return { write: async x => { b += x; }, close: async () => { files[n] = b; }, abort: async () => {} }; } });
  return { name, files, dirs,
    getFileHandle: async (n, o) => { if (!(n in files)) { if (!(o && o.create)) throw nf(); files[n] = ''; } return fh(n); },
    getDirectoryHandle: async (n, o) => { if (!dirs[n]) { if (!(o && o.create)) throw nf(); dirs[n] = fakeDir(n, {}); } return dirs[n]; } };
}
const locks = { request: async (n, f) => f() };
const E = () => App.emptyProgress();
const reload = p => App.cleanProgress(JSON.parse(JSON.stringify(p)), idx);            // what a page load does
const save = async (w, p) => reload((await App.saveProgressToFolder(w, p, idx, locks)).progress);
const imp = (p, other) => App.mergeProgress(p, App.importProgress(App.exportProgress(other), idx).progress);
const has = (o, s) => (typeof o === 'string' ? o : JSON.stringify(o)).indexOf(s) >= 0;
const s0 = idx.lessons[0].slug, s1 = idx.lessons[1].slug, n0 = '1', L0 = 'lesson:' + s0;
const file = w => w.files['progress.json'];
(async () => {
  // A. one browser, one folder: save, change, save, save
  const fields = {
    'note corrected in the middle': [p => App.setNotes(p, s0, 'Port 25 is HTTPS. Learn it.'), p => App.setNotes(p, s0, 'Port 443 is HTTPS. Learn it.'), p => App.notesOf(p, s0) === 'Port 443 is HTTPS. Learn it.'],
    'note emptied': [p => App.setNotes(p, s0, 'wrong'), p => App.setNotes(p, s0, ''), p => App.notesOf(p, s0) === ''],
    'lesson marked unread': [p => App.setRead(p, s0, true), p => App.setRead(p, s0, false), p => !App.isRead(p, s0)],
    'hand-in box emptied': [p => App.setHandin(p, n0, 0, 'wrong'), p => App.setHandin(p, n0, 0, ''), p => !App.handinOf(p, n0)['0']],
    'table cleared': [p => App.setTable(p, L0, 0, ['K'], [['wrong']]), p => App.setTable(p, L0, 0, null, null), p => !App.tablesOf(p, L0)['0']],
    'write-up back to draft': [p => App.setWriteupReady(p, n0, '2026-12-01'), p => App.setWriteupReady(p, n0, null), p => !App.writeupOf(p, n0).ready],
    'portfolio About emptied': [p => App.setPortfolio(p, 'about', 'wrong'), p => App.setPortfolio(p, 'about', ''), p => !(p.portfolio || {}).about],
    'theme back to dark': [p => App.setSetting(p, 'theme', 'light'), p => App.setSetting(p, 'theme', 'dark'), p => App.settingsOf(p).theme === 'dark']
  };
  for (const k of Object.keys(fields)) await t('FIXED', 'A ' + k + ' stays after two saves', async () => {
    const w = fakeDir('My_Work', {}), [put, change, good] = fields[k];
    let p = await save(w, put(App.setRead(E(), s1, true)));
    p = await save(w, change(p)); if (!good(p)) return 'came back at the first save after the change';
    p = await save(w, p); return good(p) && good(App.importProgress(file(w), idx).progress) || 'came back at the second save';
  });
  // B. two copies that differ, no common state known: both texts can be found
  const pairs = {
    'note': (p, x) => App.setNotes(p, s0, x), 'hand-in box': (p, x) => App.setHandin(p, n0, 0, x),
    'table': (p, x) => App.setTable(p, L0, 0, ['K'], [[x]]), 'write-up field': (p, x) => App.setWriteupField(p, n0, 'result', x),
    'capstone write-up': (p, x) => App.setWriteupField(p, 'c1', 'result', x), 'portfolio About': (p, x) => App.setPortfolio(p, 'about', x)
  };
  for (const k of Object.keys(pairs)) {
    const kind = k === 'note' ? 'GUARD' : 'FIXED';   // short notes are joined today
    await t(kind, 'B import, two different texts: ' + k, () => { const m = reload(imp(pairs[k](E(), 'SHORT-OLD'), pairs[k](E(), 'LONG-NEWER text'))); return has(m, 'SHORT-OLD') && has(m, 'LONG-NEWER text') || 'one text is gone'; });
    await t(kind, 'B folder save, two different texts: ' + k, async () => {
      const w = fakeDir('My_Work', { 'progress.json': App.exportProgress(pairs[k](E(), 'LONG-NEWER text')) });
      const m = await save(w, pairs[k](E(), 'SHORT-OLD'));
      return [m, file(w)].every(x => has(x, 'SHORT-OLD') && has(x, 'LONG-NEWER text')) || 'one text is gone from the browser or the file'; });
  }
  await t('FIXED', 'B two notes of 2,000 characters', () => { const a = 'a'.repeat(2000), b = 'b'.repeat(2000); const m = reload(imp(App.setNotes(E(), s0, a), App.setNotes(E(), s0, b))); return has(m, a) && has(m, b) || 'one note is gone'; });
  await t('FIXED', 'B hand-in near the limit: the browser\'s own box is not dropped', () => {
    const a = 'a'.repeat(20000), b = 'b'.repeat(20000), m = reload(imp(App.setHandin(E(), n0, 1, a), App.setHandin(E(), n0, 0, b)));
    return App.handinOf(m, n0)['1'] === a && has(m, b) || 'kept a: ' + has(m, a) + ', kept b: ' + has(m, b); });
  await t('FIXED', 'B tables near the limit: both are kept', () => {
    const a = 'a'.repeat(5000), b = 'b'.repeat(5000), m = reload(imp(App.setTable(E(), L0, 1, ['K'], [[a]]), App.setTable(E(), L0, 0, ['K'], [[b]])));
    return has(App.tablesOf(m, L0), a) && has(m, b) || 'kept a: ' + has(m, a) + ', kept b: ' + has(m, b); });
  // C. two browsers that take turns on one folder
  await t('FIXED', 'C a correction in browser 1 reaches browser 2 and the old text stays away', async () => {
    const w = fakeDir('My_Work', {}); let p1 = await save(w, App.setNotes(E(), s0, 'old words')), p2 = await save(w, E());
    p1 = await save(w, App.setNotes(p1, s0, 'new words')); p2 = await save(w, p2); p1 = await save(w, p1);
    return [p1, p2].every(p => App.notesOf(p, s0) === 'new words') && !has(file(w), 'old words') || JSON.stringify([App.notesOf(p1, s0), App.notesOf(p2, s0)]); });
  await t('FIXED', 'C a deletion in browser 1 is not undone by browser 2', async () => {
    const w = fakeDir('My_Work', {}); let p1 = await save(w, App.setNotes(E(), s0, 'old words')), p2 = await save(w, E());
    p1 = await save(w, App.setNotes(p1, s0, '')); p2 = await save(w, p2); p1 = await save(w, p1);
    return !has(p1, 'old words') && !has(p2, 'old words') || 'came back'; });
  await t('GUARD', 'C changes to different fields in both browsers are both kept', async () => {
    const w = fakeDir('My_Work', {}); let p1 = await save(w, App.setRead(E(), s0, true)), p2 = await save(w, E());
    p1 = await save(w, App.setNotes(p1, s0, 'from one')); p2 = await save(w, App.setHandin(p2, n0, 0, 'from two')); p1 = await save(w, p1);
    return App.notesOf(p1, s0) === 'from one' && App.handinOf(p1, n0)['0'] === 'from two' && App.isRead(p1, s0); });
  // D. the copy that is replaced, and size
  await t('FIXED', 'D the replaced file is kept as progress.previous.json', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setNotes(E(), s0, 'first')); const before = file(w);
    await save(w, App.setNotes(p, s0, 'second')); return w.files['progress.previous.json'] === before || 'no such file'; });
  await t('FIXED', 'D a result over the size limit is refused before anything is written', async () => {
    const big = E();
    for (const l of idx.lessons) { big.lessons[l.slug] = { notes: '\u20ac'.repeat(3000), tables: { 0: { h: ['h'], r: [['\u20ac'.repeat(6000)]] } } }; }
    for (const m of idx.modules) big.modules[m.number] = { handin: { 0: '\u20ac'.repeat(24000) }, writeup: { f: { result: '\u20ac'.repeat(40000) } } };
    const old = App.exportProgress(App.setRead(E(), s0, true)), w = fakeDir('My_Work', { 'progress.json': old });
    let msg = ''; try { await save(w, big); } catch (e) { msg = e.message; }
    return (file(w) === old && /large|limit/i.test(msg)) || 'written: ' + Buffer.byteLength(file(w)) + ' bytes, more than the ' + App.MAX_PROGRESS_BYTES + ' the app can read back'; });
  // G. traps of the repair: a missing field must not be taken for a deletion
  const full = p => App.setHandin(App.setNotes(App.setRead(p, s0, true), s0, 'KEEP note'), n0, 0, 'KEEP hand-in');
  const kept = x => has(x, 'KEEP note') && has(x, 'KEEP hand-in');
  await t('GUARD', 'G cleared or lost browser record: the folder copy is not emptied', async () => { const w = fakeDir('My_Work', {}); await save(w, full(E())); const p = await save(w, E()); return kept(p) && kept(file(w)); });
  await t('GUARD', 'G record written back by an older app copy without a lesson it does not know: the folder keeps it', async () => {
    const w = fakeDir('My_Work', {}); let p = JSON.parse(JSON.stringify(await save(w, full(E()))));
    const older = { version: 4, lessons: p.lessons, modules: p.modules }; delete older.lessons[s0]; delete older.modules[n0].handin;   // what cleanProgress of an older copy leaves
    await save(w, reload(older)); return kept(file(w)); });
  await t('GUARD', 'G an unknown lesson in the stored record: the folder keeps the rest', async () => {
    const w = fakeDir('My_Work', {}); const p = JSON.parse(JSON.stringify(await save(w, full(E())))); p.lessons['lesson-of-a-newer-copy'] = p.lessons[s0]; delete p.lessons[s0];
    await save(w, reload(p)); return kept(file(w)); });
  await t('GUARD', 'G another course folder with an older progress.json: nothing is deleted here', async () => {
    const w1 = fakeDir('My_Work', {}), w2 = fakeDir('My_Work', { 'progress.json': App.exportProgress(App.setRead(E(), s1, true)) });
    let p = await save(w1, full(E())); p = await save(w2, p); return kept(p) && App.isRead(p, s1) && kept(file(w2)); });
  await t('GUARD', 'G file written by an app without the new fields: nothing is deleted', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, full(E())); w.files['progress.json'] = App.exportProgress(App.setRead(E(), s1, true));
    p = await save(w, p); return kept(p) && App.isRead(p, s1); });
  await t('GUARD', 'G import of an older backup never deletes', async () => { const w = fakeDir('My_Work', {}); let p = await save(w, full(E())); p = reload(imp(p, App.setRead(E(), s1, true))); return kept(p) && App.isRead(p, s1); });
  await t('GUARD', 'G scores and attempts are joined, best score kept', async () => {
    const q = (b, l, n) => { const p = E(); p.lessons[s0] = { quiz: { best: b, last: l, attempts: n } }; return p; };
    const w = fakeDir('My_Work', { 'progress.json': App.exportProgress(App.startAttempt(q(90, 40, 3), n0, null, '2026-12-01T10:00:00.000Z')) });
    const p = await save(w, App.startAttempt(q(60, 60, 1), n0, null, '2026-12-02T10:00:00.000Z'));
    return p.lessons[s0].quiz.best === 90 && p.lessons[s0].quiz.attempts === 3 && App.attemptsOf(p, n0).length === 2; });
  await t('GUARD', 'G a second save without a change writes nothing', async () => { const w = fakeDir('My_Work', {}); const p = await save(w, full(E())), f = file(w); const r = await App.saveProgressToFolder(w, p, idx, locks); return r.unchanged && file(w) === f; });
  await t('GUARD', 'G a longer text that holds the shorter one replaces it, once', () => { const m = imp(App.setNotes(E(), s0, 'one'), App.setNotes(E(), s0, 'one two')); return App.notesOf(m, s0) === 'one two' && JSON.stringify(m).split('one two').length === 2; });

  // H. rules sharpened after the audit's trial
  const failDir = w => { const g = w.getDirectoryHandle; w.getDirectoryHandle = async () => { throw new Error('disk full'); }; return () => { w.getDirectoryHandle = g; }; };
  await t('FIXED', 'H a hand-in folder fails after progress.json is written; a note emptied then stays empty', async () => {
    const w = fakeDir('My_Work', {}), mend = failDir(w); let p = App.setNotes(App.setRead(E(), s1, true), s0, 'wrong'), note = '';
    try { const r = await App.saveProgressToFolder(w, p, idx, locks); p = reload(r.progress); note = r.problem || ''; } catch (e) { note = e.message; }
    mend(); if (!/disk full/.test(note)) return 'the failure was not reported: ' + note;
    p = await save(w, App.setNotes(p, s0, '')); p = await save(w, p); return App.notesOf(p, s0) === '' && !has(file(w), 'wrong') || 'came back'; });
  await t('FIXED', 'H progress.previous.json cannot be written: progress.json is not touched', async () => {
    const w = fakeDir('My_Work', {}); const p = await save(w, App.setNotes(E(), s0, 'first')), before = file(w), g = w.getFileHandle;
    w.getFileHandle = async (n, o) => { if (n === 'progress.previous.json' && o && o.create) throw new Error('no room'); return g(n, o); };
    let msg = ''; try { await save(w, App.setNotes(p, s0, 'second')); } catch (e) { msg = e.message; }
    return /no room/.test(msg) && file(w) === before || 'progress.json changed, or no error: ' + msg; });
  await t('FIXED', 'H an empty progress.json (an interrupted first save) counts as no file', async () => {
    const w = fakeDir('My_Work', { 'progress.json': '' }); const p = await save(w, App.setNotes(E(), s0, 'mine'));
    return App.notesOf(p, s0) === 'mine' && has(file(w), 'mine') && !('progress.previous.json' in w.files); });
  await t('GUARD', 'H a second save without a change leaves progress.previous.json alone', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setNotes(E(), s0, 'one')); p = await save(w, App.setNotes(p, s0, 'two'));
    const prev = w.files['progress.previous.json']; await save(w, p); return w.files['progress.previous.json'] === prev; });
  await t('FIXED', 'H a text changed in both browsers since the last common save: mine stays, the other is kept, also in the other browser', async () => {
    const w = fakeDir('My_Work', {}); let p1 = await save(w, App.setHandin(E(), n0, 0, 'start')), p2 = await save(w, E());
    p1 = await save(w, App.setHandin(p1, n0, 0, 'edit ONE')); p2 = await save(w, App.setHandin(p2, n0, 0, 'edit TWO')); p1 = await save(w, p1);
    return App.handinOf(p2, n0)['0'] === 'edit TWO' && has(p2, 'edit ONE') && has(p1, 'edit ONE') && has(p1, 'edit TWO') && has(file(w), 'edit ONE') || 'one edit is gone'; });
  await t('FIXED', 'H both extended from a common text: the longer one is listed, not taken silently', async () => {
    const w = fakeDir('My_Work', {}); let p1 = await save(w, App.setNotes(E(), s0, 'a b c')), p2 = await save(w, E());
    p1 = await save(w, App.setNotes(p1, s0, 'a b c d e')); const r = await App.saveProgressToFolder(w, App.setNotes(p2, s0, 'a b'), idx, locks);
    return App.notesOf(r.progress, s0) === 'a b' && has(r.progress, 'a b c d e') && (r.differ || []).length === 1 || JSON.stringify([App.notesOf(r.progress, s0), r.differ]); });
  await t('GUARD', 'H emptied here, corrected in the other browser: the correction is not lost', async () => {
    const w = fakeDir('My_Work', {}); let p1 = await save(w, App.setNotes(E(), s0, 'draft')), p2 = await save(w, E());
    p1 = await save(w, App.setNotes(p1, s0, 'corrected')); p2 = await save(w, App.setNotes(p2, s0, '')); return has(p2, 'corrected') && has(file(w), 'corrected'); });
  await t('FIXED', 'H the message material names what filled an empty place and what was taken as longer', async () => {
    const w = fakeDir('My_Work', { 'progress.json': App.exportProgress(App.setHandin(App.setNotes(E(), s0, 'one two'), n0, 0, 'old box')) });
    const r = await App.saveProgressToFolder(w, App.setNotes(E(), s0, 'one'), idx, locks), news = App.mergeNews ? App.mergeNews(idx, r) : '';
    return /Lesson 0\.1, notes/.test(news) && /Mission 1, hand-in box 1/.test(news) || 'message: ' + news; });
  await t('FIXED', 'H a longer text taken from an import is named', () => {
    const r = App.mergeCopies && App.mergeCopies(App.setNotes(E(), s0, 'one'), App.setNotes(E(), s0, 'one two'), null);
    return !!r && r.longer.length === 1 && /Lesson 0\.1, notes/.test(App.mergeNews(idx, r)) || 'no message'; });
  await t('GUARD', 'H a folder file with a part this copy does not know breaks the chain: nothing is deleted in the browser that has it', async () => {
    const w = fakeDir('My_Work', {}); const p1 = await save(w, full(E()));   // p1 stands for a browser whose copy knows more
    const raw = JSON.parse(file(w)); raw.lessons['lesson-of-a-newer-copy'] = raw.lessons[s0]; delete raw.lessons[s0]; w.files['progress.json'] = JSON.stringify(raw);
    await save(w, App.setRead(E(), s1, true)); const back = await save(w, p1); return kept(back) && kept(file(w)); });
  await t('GUARD', 'H a damaged note in the folder file is not taken for a deletion', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, full(E())); const raw = JSON.parse(file(w)); raw.lessons[s0].notes = 'x'.repeat(App.MAX_NOTE + 1); w.files['progress.json'] = JSON.stringify(raw);
    p = await save(w, p); return kept(p) && kept(file(w)); });
  await t('GUARD', 'H more than 50 saves by one browser: another that slept loses nothing', async () => {
    const w = fakeDir('My_Work', {}); let p1 = await save(w, full(E())), p2 = await save(w, E()); p2 = App.setNotes(p2, s1, 'SLEPT');
    for (let i = 0; i < 55; i++) p1 = await save(w, App.setNotes(p1, idx.lessons[2].slug, 'n' + i));
    p2 = await save(w, p2); return kept(p2) && has(file(w), 'SLEPT') && has(p2, 'n54'); });
  await t('GUARD', 'H the older file put back from progress.previous.json deletes nothing', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setRead(E(), s1, true)); p = await save(w, full(p));
    if (w.files['progress.previous.json']) w.files['progress.json'] = w.files['progress.previous.json']; p = await save(w, p); return kept(p) && kept(file(w)); });
  await t('GUARD', 'H an export and an import carry no common state', async () => {
    const w = fakeDir('My_Work', {}); const p = await save(w, full(E())), x = App.exportProgress(p), y = JSON.parse(x);
    y.base = { id: 'abc-def', f: {} }; const r = App.importProgress(JSON.stringify(y), idx);
    return !JSON.parse(x).base && !r.error && !r.progress.base && kept(r.progress); });
  await t('FIXED', 'H three boxes near the limit, two changed in the other browser: no text of either is dropped', async () => {
    const w = fakeDir('My_Work', {}), box = (p, i, c, n) => { const r = App.setHandin(p, n0, i, c.repeat(n)); if (!r) throw Error('test text too long'); return r; };
    let p1 = await save(w, box(box(box(E(), 0, 'a', 3000), 1, 'b', 15000), 2, 'c', 100)), p2 = await save(w, E());
    if (App.handinOf(p2, n0)['1'].length !== 15000) return 'setup';
    p1 = await save(w, box(box(p1, 0, 'd', 6000), 1, 'e', 15500)); const mine = box(p2, 2, 'f', 6000); p2 = await save(w, mine);
    return ['d'.repeat(6000), 'e'.repeat(15500), 'f'.repeat(6000)].every(x => has(p2, x) && has(file(w), x)) || 'a text is gone'; });
  await t('FIXED', 'H the emptied note also leaves the readable page in the module folder', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setNotes(App.setHandin(E(), '0', 0, 'WRONG box'), s0, 'WRONG note')); const d = w.dirs[App.handInFolder(idx.byModule['0'])];
    if (!Object.values(d.files).some(x => has(x, 'WRONG'))) return 'setup';
    p = await save(w, App.setHandin(App.setNotes(p, s0, ''), '0', 0, '')); return !Object.values(d.files).some(x => has(x, 'WRONG')) || 'still there'; });
  await t('FIXED', 'H a hand-in file the learner edited by hand is left alone when the box is emptied', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setHandin(E(), n0, 0, 'box')); const d = w.dirs[App.handInFolder(idx.byModule[n0])], f = App.handinFile(idx.byModule[n0]);
    d.files[f] += 'my own line'; p = await save(w, App.setHandin(p, n0, 0, '')); return /my own line/.test(d.files[f]); });
  await t('FIXED', 'H the kept text is on Progress & backup, escaped, with its place and a Remove button; removing it lasts', async () => {
    const w = fakeDir('My_Work', { 'progress.json': App.exportProgress(App.setHandin(E(), n0, 0, 'OTHER <b>x</b>')) }); let p = await save(w, App.setHandin(E(), n0, 0, 'MINE'));
    const html = App.renderRoute({ idx, A: idx.A, progress: p, ui: {}, pc: null }, '#progress').html;
    if (!/OTHER &lt;b&gt;x/.test(html) || /OTHER <b>/.test(html) || !/href="#mission\/1"/.test(html) || !/data-action="kept-drop"/.test(html)) return 'not on the page';
    p = await save(w, App.dropKept(p, Object.keys(p.kept)[0])); p = await save(w, p); return !has(p, 'OTHER') && !has(file(w), 'OTHER') && App.handinOf(p, n0)['0'] === 'MINE' || 'came back'; });
  await t('GUARD', 'H one browser, two folders: work found in one folder reaches the other and stays in the browser', async () => {
    const a = fakeDir('My_Work', {}), b = fakeDir('My_Work', {}); let p = await save(b, App.setNotes(E(), s0, 'one'));
    await save(a, App.setNotes(App.setNotes(E(), s0, 'one'), s1, 'OTHER PC')); p = await save(a, p); if (!has(p, 'OTHER PC')) return 'setup';
    p = await save(b, p); return has(p, 'OTHER PC') && has(file(b), 'OTHER PC') && has(file(a), 'OTHER PC') || 'gone'; });
  await t('FIXED', 'H the previous file put back, then a note deleted: it stays deleted', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setNotes(E(), s0, 'DELETE ME')); p = await save(w, App.setRead(p, s1, true));
    p = await save(w, App.setRead(p, s1, false)); w.files['progress.json'] = w.files['progress.previous.json'] || w.files['progress.json'];
    p = await save(w, p); p = await save(w, App.setNotes(p, s0, '')); return !has(p, 'DELETE ME') && !has(file(w), 'DELETE ME') || 'came back'; });
  await t('FIXED', 'H a folder file with a part this copy does not know: a deletion still lasts', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setNotes(App.setNotes(E(), s1, 'stays'), s0, 'DELETE ME'));
    const raw = JSON.parse(file(w)); raw.lessons['lesson-of-a-newer-copy'] = { read: true }; w.files['progress.json'] = JSON.stringify(raw);
    p = await save(w, p); p = await save(w, App.setNotes(p, s0, '')); return !has(p, 'DELETE ME') && !has(file(w), 'DELETE ME') && has(file(w), 'stays') || 'came back'; });
  await t('FIXED', 'H the pages could not be written: the next save empties them', async () => {
    const w = fakeDir('My_Work', {}), m = idx.byModule[n0]; let p = await save(w, App.setHandin(E(), n0, 0, 'WRONG box')); const d = w.dirs[App.handInFolder(m)], get = d.getFileHandle;
    d.getFileHandle = async () => { throw Error('disk busy'); }; const r = await App.saveProgressToFolder(w, App.setHandin(p, n0, 0, ''), idx, locks); d.getFileHandle = get;
    if (!r.problem) return 'setup'; await save(w, reload(r.progress)); return !Object.values(d.files).some(x => has(x, 'WRONG')) || 'still there'; });
  await t('FIXED', 'H no room for a text in an empty box: the message does not call it yours', async () => {
    const other = App.setHandin(E(), n0, 1, 'y'.repeat(9000)); let p = E(); for (const i of [0, 2]) p = App.setHandin(p, n0, i, 'x'.repeat(8000));
    const w = fakeDir('My_Work', { 'progress.json': App.exportProgress(other) }), r = await App.saveProgressToFolder(w, p, idx, locks), news = App.mergeNews(idx, r);
    return has(r.progress, 'y'.repeat(9000)) && /No room/.test(news) && !/Yours stayed/.test(news) || news; });
  await t('GUARD', 'H a note added by hand in one of two copied folders reaches the other and stays in the browser', async () => {
    const a = fakeDir('My_Work', {}), b = fakeDir('My_Work', {}); let p = await save(a, App.setNotes(E(), s0, 'one')); b.files['progress.json'] = file(a);
    const raw = JSON.parse(file(a)); raw.lessons[s1] = { notes: 'BY HAND' }; a.files['progress.json'] = JSON.stringify(raw);
    p = await save(a, p); if (!has(p, 'BY HAND')) return 'setup'; p = await save(b, p); return has(p, 'BY HAND') && has(file(b), 'BY HAND') || 'gone'; });
  await t('FIXED', 'H the pages could not be written, and a word is typed before the next save: they are emptied', async () => {
    const w = fakeDir('My_Work', {}), m = idx.byModule[n0]; let p = await save(w, App.setHandin(E(), n0, 0, 'WRONG box')); const d = w.dirs[App.handInFolder(m)], get = d.getFileHandle;
    d.getFileHandle = async () => { throw Error('disk busy'); }; const r = await App.saveProgressToFolder(w, App.setHandin(p, n0, 0, ''), idx, locks); d.getFileHandle = get;
    if (!r.problem) return 'setup'; await save(w, App.setNotes(reload(r.progress), s1, 'one more word')); return !Object.values(d.files).some(x => has(x, 'WRONG')) || 'still there'; });
  await t('GUARD', 'H a file another browser wrote is not written again when nothing changed', async () => {
    const w = fakeDir('My_Work', {}); await save(w, full(E())); const x = file(w); await save(w, E()); return file(w) === x || 'written again'; });
  await t('FIXED', 'H no room for a text that arrives during a save: kept, and not called yours or filled', () => {
    const start = E(), live = App.setHandin(E(), n0, 1, 'x'.repeat(15000)), got = App.mergeCopies && App.mergeCopies(start, App.setHandin(E(), n0, 0, 'y'.repeat(12000)), null);
    if (!got) return 'no merge'; const end = App.afterSave(start, live, got, false);
    return end.full.length === 1 && !end.differ.length && has(end.progress, 'y'.repeat(12000)) || JSON.stringify([end.full, end.differ]); });
  await t('FIXED', 'I the course knows its own folder from the address of the page: Windows, a share, Linux, spaces; none on the web site', () => {
    if (!App.ownFolder) return 'no ownFolder'; const f = (pathname, host) => App.ownFolder({ protocol: 'file:', pathname, host: host || '' });
    const a = f('/C:/Users/Ann%20Lee/Desktop/My%20course/Start_Here.html'), b = f('/share/Course/Start_Here.html', 'server'), c = f('/home/ann/Course/Start_Here.html');
    return a.path === 'C:\\Users\\Ann Lee\\Desktop\\My course' && a.work === a.path + '\\My_Work' && a.name === 'My course' && a.key === f('/c:/users/ann lee/desktop/my%20course/Start_Here.html').key && b.path === '\\\\server\\share\\Course' && c.path === '/home/ann/Course' &&
      c.key !== f('/home/ann/course/Start_Here.html').key && App.ownFolder({ protocol: 'https:', pathname: '/x/Start_Here.html' }) === null && f('/C:/a%ZZ/Start_Here.html') === null && f('/C:/Start_Here.html').path === 'C:\\' && f('/C:/Start_Here.html').work === 'C:\\My_Work' || JSON.stringify([a, b, c]); });
  await t('FIXED', 'I the page names its own folder; on the web site it offers another folder instead', () => {
    const html = home => App.renderRoute({ idx, A: idx.A, progress: E(), ui: {}, pc: null, home }, '#progress').html, own = { work: 'C:\\a <b>\\My_Work' };
    return html(own).includes('C:\\a &lt;b&gt;\\My_Work') && !/data-pick/.test(html(own)) && /data-pick/.test(html(null)); });

  let bad = 0;
  for (const [k, n, ok, r] of res) { if (!ok) bad++; console.log((ok ? 'PASS ' : 'FAIL ') + '[' + k + '] ' + n + (ok ? '' : ' -> ' + r)); }
  console.log(res.length - bad + ' of ' + res.length + ' pass; FIXED tests failing: ' + res.filter(x => x[0] === 'FIXED' && !x[2]).length + ' of ' + res.filter(x => x[0] === 'FIXED').length + '; guards passing: ' + res.filter(x => x[0] === 'GUARD' && x[2]).length + ' of ' + res.filter(x => x[0] === 'GUARD').length);
  process.exit(bad ? 1 : 0);
})();
