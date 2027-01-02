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
// The real app.js of a32d6cc1 (December 31, 2026), a copy between Release 13 and January 1, 2027: it knows the newer parts but not
// a module set aside. Kept as a file, because a shallow clone does not have that commit.
function appOf(text) { const ctx = { console: console }; vm.createContext(ctx); for (const f of ['App/academy-data.js', 'App/course-v3.js']) vm.runInContext(fs.readFileSync(path.join(process.argv[2], f), 'utf8'), ctx, { filename: f }); vm.runInContext(text, ctx); vm.runInContext('this.__A = ACADEMY; this.__C = COURSE_V3;', ctx); return { App: ctx.NorthstarApp, idx: ctx.NorthstarApp.buildIndex(ctx.__C, ctx.__A) }; }
const MID = appOf(require('zlib').gunzipSync(fs.readFileSync(path.join(process.argv[2], '_authoring/tools/build/app_a32d6cc1.js.gz'))).toString('utf8'));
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
  // J. checked answers, first scores, dates and hand-in marks (December 31, 2026, MF-3, MF-48, MF-101, MF-103, MF-107).
  // Kind NEW: the record had none of this before, so there is nothing older to compare with.
  const T = n => new Date(Date.UTC(2026, 11, 1, 12, n)).toISOString(), LS = 'cia-and-risk';
  const LB = App.lessonBlocks(idx, LS), MB = App.moduleBlock(idx, '1'), CB = App.checkpointBlock(idx, idx.checkpoints ? idx.checkpoints[0].number : '1');
  const right = b => { const r = {}; b.items.forEach((it, i) => { r[i] = it.type === 'choice' ? String(it.answer) : it.type === 'fill' ? it.accepted[0] : it.type === 'format' ? it.example : 'MY WORDS ' + b.id + ' ' + i; }); return r; };
  const wrong = b => { const r = right(b); b.items.forEach((it, i) => { if (it.type === 'choice') r[i] = String((it.answer + 1) % it.options.length); if (it.type === 'fill') r[i] = 'zzz'; }); return r; };
  const sub = (p, b, r, n, ui) => App.submitBlock(idx, p, ui || {}, b.id, r || right(b), T(n)).progress;
  const st = (p, b) => App.blockState(idx, p, b), quiz = p => (p.lessons[LS] || {}).quiz;
  const selfB = LB.find(b => b.items.some(it => it.type === 'self')), si = selfB.items.findIndex(it => it.type === 'self');
  const rich = () => { let p = App.setRead(E(), LS, true, T(0)); LB.forEach((b, i) => { p = sub(p, b, null, i); }); p = sub(p, MB, wrong(MB), 20); p = sub(p, CB, null, 21);
    p = App.startAttempt(p, '1', null, T(22)); p = App.handInLatest(p, '1', T(23)); p.cards = { [LS]: { [Object.keys(p.answers[LS])[0]]: { box: 2, due: '2026-12-09', on: T(24) } } }; return reload(p); };
  await t('NEW', 'J all blocks but one stay after a reload, and the last one, days later, stores the score', () => {
    let p = E(); LB.slice(0, -1).forEach((b, i) => { p = reload(sub(p, b, null, i)); });
    if (!LB.slice(0, -1).every(b => st(p, b).done) || st(p, LB[LB.length - 1]).done) return 'an answer is gone'; const early = quiz(p);
    p = reload(sub(p, LB[LB.length - 1], null, 4000)); return !early && quiz(p).best === 100 && quiz(p).attempts === 1 && LB.every(b => st(p, b).done) || JSON.stringify(quiz(p)); });
  await t('NEW', 'J every new field survives page load, export, import and the folder save, also twice', async () => {
    const p = rich(), a = JSON.stringify(p), w = fakeDir('My_Work', {}), c = o => JSON.stringify(o, (k, v) => v && typeof v === 'object' && !Array.isArray(v) ? Object.keys(v).sort().reduce((r, b) => (r[b] = v[b], r), {}) : v);
    const bare = x => { x = JSON.parse(JSON.stringify(x)); delete x.base; return c(x); }, same = bare(p);
    const x = App.importProgress(App.exportProgress(p), idx), y = await save(w, p), z = await save(fakeDir('My_Work', w.files), E());
    return reload(p) && JSON.stringify(reload(p)) === a && bare(x.progress) === same && x.whole && bare(y) === same && bare(await save(w, y)) === same && bare(z) === same && bare(reload(imp(E(), p))) === same || 'a field changed'; });
  await t('NEW', 'J ten retries and an import keep the first score; the last one keeps its date', () => {
    let p = sub(E(), MB, wrong(MB), 1); for (let i = 2; i < 12; i++) { p = App.reopenBlock(idx, p, MB.id); p = reload(sub(p, MB, null, i)); }
    const s = reload(imp(p, reload(p))).modules['1'].test; return s.first === 0 && s.firstOn === T(1) && s.best === 100 && s.on === T(11) && s.attempts === 11 || JSON.stringify(s); });
  await t('NEW', 'J a score from an older copy gets no first score later, also not from a second copy', () => {
    let old = E(); old.modules['1'] = { test: { best: 70, last: 60, attempts: 3 } }; old = reload(old); const mine = reload(sub(old, MB, null, 5)), other = reload(sub(E(), MB, null, 6));
    return mine.modules['1'].test.first === undefined && reload(imp(old, other)).modules['1'].test.first === undefined || 'a first score was made up'; });
  await t('NEW', 'J two browsers answered different blocks: a folder save brings both together', async () => {
    const w = fakeDir('My_Work', {}); await save(w, sub(E(), LB[0], null, 1)); const p = await save(w, sub(E(), LB[1], null, 2)); return st(p, LB[0]).done && st(p, LB[1]).done || 'one is gone'; });
  await t('NEW', 'J two different written answers: both texts can be found, on the page too', async () => {
    const a = right(selfB), b = right(selfB); a[si] = 'TEXT ONE'; b[si] = 'TEXT TWO'; const w = fakeDir('My_Work', {}); await save(w, sub(E(), selfB, a, 1)); const p = await save(w, sub(E(), selfB, b, 2));
    const html = App.renderRoute({ idx, A: idx.A, progress: p, ui: {}, pc: null }, '#progress').html; return has(p, 'TEXT ONE') && has(p, 'TEXT TWO') && has(html, 'TEXT ONE') && st(p, selfB).done || 'one is gone'; });
  await t('NEW', 'J Try again empties the graded answers, keeps the written one, and stays reopened after two saves', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, sub(E(), selfB, null, 1)); p = await save(w, App.reopenBlock(idx, p, selfB.id)); p = await save(w, p); const s = st(p, selfB);
    return !s.done && /MY WORDS/.test(s.resp[si]) && selfB.items.every((it, i) => it.type === 'self' || s.resp[i] === undefined) || JSON.stringify(s.resp); });
  await t('NEW', 'J a written answer that was emptied does not come back', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setDraft(idx, E(), selfB.id, si, 'WRONG')); p = await save(w, App.setDraft(idx, p, selfB.id, si, '')); p = await save(w, p); return !has(p, 'WRONG') && !has(file(w), 'WRONG') || 'came back'; });
  await t('NEW', 'J a changed question takes no old answer; the written one is still shown and can be removed', () => {
    const p = reload(sub(E(), selfB, null, 1)), k = Object.keys(p.answers[LS]).find(x => p.answers[LS][x].t); const q = JSON.parse(JSON.stringify(p)); q.answers[LS] = { '1.2.3': q.answers[LS][k] }; const r = reload(q);
    return !st(r, selfB).done && st(r, selfB).resp[si] === undefined && App.lostAnswers(idx, r, LS).length === 1 && has(App.renderRoute({ idx, A: idx.A, progress: r, ui: {}, pc: null }, '#lesson/' + LS).html, 'MY WORDS') && !has(App.dropAnswer(r, LS, '1.2.3'), 'MY WORDS') || 'lost'; });
  await t('NEW', 'J a hand-in that was undone stays undone after two saves and an import, and can be handed in again', async () => {
    const w = fakeDir('My_Work', {}), s = p => App.missionStatus(p, '1').state; let p = await save(w, App.handInLatest(App.startAttempt(E(), '1', null, T(1)), '1', T(2))); const before = p;
    p = await save(w, App.undoHandIn(p, '1', T(3))); p = await save(w, p); if (s(p) !== 'in progress') return 'came back at a save'; if (s(reload(imp(p, before))) !== 'in progress') return 'came back with an import';
    p = await save(w, App.handInLatest(p, '1', T(4))); return s(p) === 'handed in' && s(reload(imp(p, before))) === 'handed in' && App.attemptsOf(p, '1').length === 1; });
  await t('NEW', 'J filled hand-in boxes never read not started', () => App.missionStatus(App.setHandin(E(), '1', 0, 'x'), '1').state === 'draft written, not handed in');
  await t('NEW', 'J a Release 12 or 13 file loads without loss, and its scores show no date', () => {
    const old = { version: 4, lessons: { [s0]: { read: true, quiz: { best: 80, last: 60, attempts: 2 }, notes: 'NOTE' }, [s1]: { tables: { 0: { h: ['K'], r: [['CELL']] } } } },
      modules: { 1: { test: { best: 90, last: 90, attempts: 1 }, mission: { attempts: [{ seed: null, started: T(1), status: 'handed-in' }] }, handin: { 0: 'BOX' } } }, checkpoints: { 1: { best: 50, last: 50, attempts: 1 } }, portfolio: { about: 'ABOUT' } };
    const r = App.importProgress(JSON.stringify(old), idx); if (!r.whole) return 'something was dropped'; const flat = o => JSON.stringify(o).split('').sort().join('');
    return flat(r.progress) === flat(old) && !/undefined|Invalid|NaN/.test(App.renderRoute({ idx, A: idx.A, progress: r.progress, ui: {}, pc: null }, '#lesson/' + s0).html + App.scoreLine(r.progress.modules['1'].test, 'test', T(9))); });
  // what a copy without the newer parts stores: the same record, without them
  const older = p => { const x = JSON.parse(App.recordText(p)); delete x.parts; delete x.answers; delete x.cards;
    Object.values(x.lessons).forEach(l => { delete l.readOn; if (l.quiz) ['first', 'firstOn', 'on'].forEach(k => delete l.quiz[k]); }); Object.keys(x.lessons).forEach(k => { if (!Object.keys(x.lessons[k]).length) delete x.lessons[k]; });
    Object.values(x.checkpoints || {}).forEach(c => ['first', 'firstOn', 'on'].forEach(k => delete c[k]));
    Object.values(x.modules).forEach(m => { if (m.test) ['first', 'firstOn', 'on'].forEach(k => delete m.test[k]); if (m.mission) m.mission.attempts.forEach(a => { delete a.handed; delete a.undone; }); delete m.aside; }); Object.keys(x.modules).forEach(n => { if (!Object.keys(x.modules[n]).length) delete x.modules[n]; }); return x; };
  // A module set aside (January 1, 2027, MF-67): progress.modules[n].aside
  const AS = (p, n, on, d) => App.setAside(p, n, on, T(d)), off = (p, n) => !App.isAside(p, n);
  await t('NEW', 'J set aside survives a page load, export and import, and the folder save, also twice', async () => {
    const p0 = AS(App.setRead(E(), s1, true), '0', true, 2), w = fakeDir('My_Work', {}); let p = await save(w, p0); p = await save(w, p);
    const e = App.importProgress(App.exportFile(p0, {}), idx); return App.isAside(reload(p0), '0') && e.whole && App.isAside(e.progress, '0') && App.isAside(p, '0') && App.isAside(App.importProgress(file(w), idx).progress, '0') && App.isAside(App.setRead(App.setNotes(p, s0, 'x'), s0, true), '0') && !App.isRead(p, idx.byModule['0'].lessons[0].slug); });
  await t('NEW', 'J the undo of "set aside" survives a load, an import of the older backup, and a folder save over the older file', async () => {
    const p0 = AS(E(), '3', true, 2), backup = App.exportProgress(p0), un = AS(p0, '3', false, 3), w = fakeDir('My_Work', { 'progress.json': backup }); let p = await save(w, un);
    p = await save(w, p); return off(reload(un), '3') && off(App.mergeProgress(un, App.importProgress(backup, idx).progress), '3') && off(App.mergeProgress(App.importProgress(backup, idx).progress, un), '3') && off(p, '3') && off(App.importProgress(file(w), idx).progress, '3'); });
  await t('NEW', 'J set aside again after an undo counts, in both directions', () => { const a = AS(AS(AS(E(), '3', true, 2), '3', false, 3), '3', true, 4), b = AS(AS(E(), '3', true, 2), '3', false, 3); return App.isAside(App.mergeProgress(a, b), '3') && App.isAside(App.mergeProgress(b, a), '3'); });
  await t('NEW', 'J set aside in one browser reaches the other one through the folder, and so does the undo', async () => {
    const w = fakeDir('My_Work', {}); let p1 = await save(w, AS(App.setRead(E(), s1, true), '0', true, 2)), p2 = await save(w, E()); if (!App.isAside(p2, '0')) return 'did not arrive';
    p2 = await save(w, AS(p2, '0', false, 3)); p1 = await save(w, p1); return off(p1, '0') || 'the undo did not arrive'; });
  await t('NEW', 'J an older copy used in the same browser drops "set aside" and it comes back, and so does its undo', () => {
    const go = p => { const x = older(p); if (has(x, 'aside')) return 'still there'; x.lessons[s1] = { notes: 'OLD COPY' }; return App.readRecord(JSON.stringify(x), App.partsText(p), idx, App.asideText(p)); };
    const a = go(AS(E(), '0', true, 2)), b = go(AS(rich(), '1', true, 2)), c = go(AS(AS(rich(), '1', true, 2), '1', false, 3));
    return App.isAside(a, '0') && has(a, 'OLD COPY') && App.isAside(b, '1') && b.modules['1'].test.first !== undefined && off(c, '1') && !!c.modules['1'].aside; });
  // Two copies of the course in one browser: each stores as its boot() does, the record and the second copy, and this one the key for modules set aside
  const put = (b, p) => { b.raw = App.recordText(p); b.parts = App.partsText(p) || null; b.aside = App.asideText(p) || null; }, get = b => App.readRecord(b.raw, b.parts, idx, b.aside);
  const midUse = (b, f) => { const M = MID.App, p = f(M.readRecord(b.raw, b.parts, MID.idx), M); b.raw = M.recordText(p); b.parts = M.partsText(p) || null; if (has(b.raw, 'aside') || has(b.parts || '', 'aside')) throw new Error('that copy knows it'); };
  await t('NEW', 'J the real app.js of a32d6cc1 in the same browser: a module set aside comes back, its own work stays', () => {
    const b = {}; put(b, AS(AS(rich(), '3', true, 2), '0', true, 2)); midUse(b, (p, M) => M.setNotes(M.setRead(p, s1, true), s1, 'FROM THE OTHER COPY')); const r = get(b);
    return App.isAside(r, '3') && App.isAside(r, '0') && has(r, 'FROM THE OTHER COPY') && has(r, 'MY WORDS') && r.modules['1'].test.firstOn === rich().modules['1'].test.firstOn || 'lost'; });
  await t('NEW', 'J the real app.js of a32d6cc1: an undo stays an undo, and a module set aside again stays aside', () => {
    const b = {}, c = {}; put(b, AS(AS(rich(), '3', true, 2), '3', false, 3)); midUse(b, p => p); put(c, AS(AS(AS(rich(), '3', true, 2), '3', false, 3), '3', true, 4)); midUse(c, p => p); const r = get(b); put(b, r); return off(r, '3') && off(get(b), '3') && App.isAside(get(c), '3'); });
  await t('NEW', 'J the real app.js of a32d6cc1: an emptied text stays empty, and it keeps the common state of our record', async () => {
    const w = fakeDir('My_Work', {}), sv = async p => (await App.saveProgressToFolder(w, p, idx, locks)).progress; let p = await sv(AS(App.setNotes(rich(), s1, 'TO BE EMPTIED'), '3', true, 2)); p = App.setNotes(p, s1, ''); const b = {}; put(b, p);
    const seen = MID.App.readRecord(b.raw, b.parts, MID.idx); if (!seen.base) return 'that copy loses the common state'; midUse(b, (q, M) => M.setRead(q, s0, true)); p = await sv(get(b)); return !has(p, 'TO BE EMPTIED') && !has(file(w), 'TO BE EMPTIED') && App.isAside(p, '3') && App.isAside(App.importProgress(file(w), idx).progress, '3'); });
  await t('NEW', 'J the real app.js of a32d6cc1 keeps the common state only when our record has parts: 1 and no aside in it', async () => {
    const w = fakeDir('My_Work', {}), p = (await App.saveProgressToFolder(w, AS(rich(), '3', true, 2), idx, locks)).progress, v = JSON.parse(App.recordText(p)), base = x => !!MID.App.readRecord(JSON.stringify(x), App.partsText(p), MID.idx).base;
    return v.parts === 1 && base(v) && !base(Object.assign({}, v, { parts: 2 })) && !base(JSON.parse(App.recordText(p, true))) && App.isAside(App.readRecord(App.recordText(p, true), null, idx), '3'); });
  await t('NEW', 'J cleared in the other copy: a module set aside does not come back, and junk under its key is ignored', () => {
    const b = {}; put(b, AS(rich(), '3', true, 2)); midUse(b, (p, M) => M.setRead(M.emptyProgress(), s1, true)); const bad = ['x', '[]', '{"modules":5}', '{"modules":{"3":5,"99":{"on":"2026-12-02T10:00:00.000Z"},"4":{"on":"soon"}}}', '{"modules":{"__proto__":{"on":"2026-12-02T10:00:00.000Z"}}}'];
    return !has(get(b), 'aside') && bad.every(x => !has(App.readRecord(App.recordText(rich()), null, idx, x), 'aside')); });
  await t('NEW', 'J Release 13 after that, without the second copies it does not know: both come back', () => {
    const b = {}; put(b, AS(rich(), '3', true, 2)); const x = older(get(b)); x.lessons[s1] = { notes: 'R13' }; b.raw = JSON.stringify(x); const r = get(b); return App.isAside(r, '3') && has(r, 'MY WORDS') && has(r, 'R13'); });
  await t('NEW', 'J a record of Release 13 with everything in it is taken over unchanged, and nothing is set aside', () => {
    const r13 = older(App.setSetting(rich(), 'theme', 'light')), r = App.importProgress(JSON.stringify(r13), idx), flat = o => JSON.stringify(o).split('').sort().join('');
    return r.whole && flat(r.progress) === flat(r13) && idx.modules.every(m => off(r.progress, m.number)); });
  await t('NEW', 'J an older copy used in the same browser: the answers, dates and first scores come back, its own note stays', () => {
    const p = rich(), x = older(p); x.lessons[s1] = { notes: 'WRITTEN IN THE OLD COPY' }; const r = App.readRecord(JSON.stringify(x), App.partsText(p), idx); if (!has(r, 'WRITTEN IN THE OLD COPY')) return 'note gone';
    r.lessons = Object.assign({}, r.lessons); delete r.lessons[s1]; const c = o => JSON.stringify(o, (k, v) => v && typeof v === 'object' && !Array.isArray(v) ? Object.keys(v).sort().reduce((a, b) => (a[b] = v[b], a), {}) : v); return c(r) === c(p) || 'differs'; });
  await t('NEW', 'J an older copy cleared the progress: nothing comes back', () => !has(App.readRecord(JSON.stringify(E()), App.partsText(rich()), idx), 'MY WORDS'));
  await t('NEW', 'J an older copy wrote the folder file: the next save puts the answers back', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, rich()); const x = older(p); delete x.base; w.files['progress.json'] = JSON.stringify(x); p = await save(w, p);
    return LB.every(b => st(p, b).done) && has(file(w), 'MY WORDS') && p.modules['1'].test.firstOn === T(20) || 'gone'; });
  await t('NEW', 'J junk in the new fields is dropped and nothing breaks', () => {
    const p = JSON.parse('{"version":4,"lessons":{"' + LS + '":{"read":true,"readOn":5,"quiz":{"best":5,"last":5,"attempts":1,"first":99,"firstOn":"x","on":{}}}},"modules":{},"answers":{"__proto__":{"1.2.3":{"t":"x"}},"constructor":{"1.2.3":{"t":"x"}},"module:constructor":{"1.2.3":{"t":"x"}},"' + LS + '":{"__proto__":{"t":"x"},"1.2.3":{"t":5},"4.5.6":[]}},"cards":{"x":1}}');
    const c = App.cleanProgress(p, idx); return !c.answers && !c.cards && c.lessons[LS].quiz.first === undefined && c.lessons[LS].readOn === undefined && ({}).t === undefined || JSON.stringify(c); });

  // K. what the second reader broke (December 31, 2026)
  const half = (b, f) => { const g = right(b), w = wrong(b), r = {}; b.items.forEach((it, i) => { r[i] = f(i) ? g[i] : w[i]; }); return r; };
  const mg = (a, b) => App.mergeCopies(a, b, null, false, idx).progress;
  const oldWrites = (p, change) => { const x = older(p); change(x); delete x.base; return reload(App.readRecord(JSON.stringify(x), App.partsText(p), idx)); };   // an older copy stored the browser record
  await t('NEW', 'K a retry that was begun is not covered by the old submitted answers: older copy in between, folder save', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, sub(E(), MB, wrong(MB), 1)); p = App.reopenBlock(idx, p, MB.id); for (let i = 0; i < 5; i++) p = App.setDraft(idx, p, MB.id, i, right(MB)[i]);
    p = await save(w, oldWrites(p, x => { x.lessons[s1] = { read: true }; })); const s = st(p, MB); return !s.done && Object.keys(s.resp).length === 5 && s.resp[0] === right(MB)[0] && App.isRead(p, s1) || JSON.stringify(s.resp); });
  await t('NEW', 'K the same with an import of a backup made before the retry: no old answer fills the rest', () => {
    const before = sub(E(), MB, wrong(MB), 1); let p = App.reopenBlock(idx, before, MB.id); p = App.setDraft(idx, p, MB.id, 0, right(MB)[0]); const s = st(mg(p, before), MB); return !s.done && Object.keys(s.resp).length === 1 || JSON.stringify(s.resp); });
  await t('NEW', 'K two retries of one test: the page shows one of them, never a mix', async () => {
    const w = fakeDir('My_Work', {}), n = MB.items.length; let p = await save(w, sub(E(), MB, wrong(MB), 1)), q = await save(w, E());
    p = sub(App.reopenBlock(idx, p, MB.id), MB, half(MB, i => i < n / 2), 2); q = sub(App.reopenBlock(idx, q, MB.id), MB, half(MB, i => i >= n / 2), 3); await save(w, p); q = await save(w, q);
    return st(q, MB).score.correct === MB.items.filter((it, i) => i >= n / 2).length || st(q, MB).score.correct; });
  await t('NEW', 'K a longer draft from another copy does not reopen a submitted block; both words are there', () => {
    const r = right(selfB); r[si] = 'abc'; const m = mg(sub(E(), selfB, r, 1), App.setDraft(idx, E(), selfB.id, si, 'abc and more')); return st(m, selfB).done && st(m, selfB).resp[si] === 'abc and more' || JSON.stringify(st(m, selfB)); });
  await t('NEW', 'K the blocks of a lesson submitted in two browsers: the save that joins them stores the score', async () => {
    const w = fakeDir('My_Work', {}); await save(w, sub(E(), LB[0], null, 1)); let q = E(); LB.slice(1).forEach(b => { q = sub(q, b, null, 2); }); if (quiz(q)) return 'setup'; q = await save(w, q);
    return !!quiz(q) && quiz(q).best === 100 && quiz(q).attempts === 1 && has(file(w), '"quiz"') || 'no score'; });
  await t('NEW', 'K the older copy cleared the progress and was used again: the old answers stay away', () => {
    const p = App.setRead(rich(), s1, true), x = E(); x.lessons[idx.lessons[5].slug] = { read: true }; const r = App.readRecord(JSON.stringify(x), App.partsText(p), idx); return !has(r, 'MY WORDS') && !r.answers && App.isRead(r, idx.lessons[5].slug); });
  await t('NEW', 'K undo and hand in again with a clock that runs behind: the last press counts, also after a save', async () => {
    const w = fakeDir('My_Work', {}), s = p => App.missionStatus(p, '1').state; let p = await save(w, App.handInLatest(E(), '1', T(900))); p = await save(w, App.undoHandIn(p, '1', T(10))); if (s(p) !== 'in progress') return 'undo 1';
    p = await save(w, App.handInLatest(p, '1', T(11))); if (s(p) !== 'handed in') return 'again'; p = await save(w, App.undoHandIn(p, '1', T(12))); p = await save(w, p); return s(p) === 'in progress' || 'undo 2'; });
  await t('NEW', 'K handed in again in an older copy in the same browser after an undo: it stays handed in', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.undoHandIn(App.handInLatest(E(), '1', T(1)), '1', T(2))); p = oldWrites(p, x => { x.modules['1'].mission.attempts[0].status = 'handed-in'; }); p = await save(w, p); p = await save(w, p);
    return App.missionStatus(p, '1').state === 'handed in' || 'undone'; });
  await t('NEW', 'K the first score stays when an older copy saved the folder file before the next try', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setTestScore(E(), '1', 50, T(1))); const x = older(p); delete x.base; w.files['progress.json'] = JSON.stringify(x);
    p = await save(w, App.setTestScore(p, '1', 80, T(2))); const s = p.modules['1'].test; return s.first === 50 && s.firstOn === T(1) && s.last === 80 || JSON.stringify(s); });
  await t('NEW', 'K a note emptied here stays empty after an older copy wrote the browser record; what that copy dropped is not deleted', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setNotes(App.setNotes(sub(E(), LB[0], null, 1), s0, 'WRONG NOTE'), s1, 'GOOD NOTE')); p = App.setNotes(p, s0, '');
    p = oldWrites(p, x => { delete x.lessons[s1]; x.lessons.careers = Object.assign({}, x.lessons.careers, { read: true }); }); p = await save(w, p); return !has(p, 'WRONG NOTE') && !has(file(w), 'WRONG NOTE') && has(file(w), 'GOOD NOTE') || 'wrong'; });
  await t('NEW', 'K the undo button is there whenever the state is handed in; the first score shows when it differs', () => {
    let p = mg(App.handInLatest(E(), '1', T(1)), App.handInLatest(E(), '1', T(2))); p = App.undoHandIn(p, '1', T(3)); if (App.missionStatus(p, '1').state !== 'handed in') return 'setup';
    if (!/mission-undo/.test(App.renderRoute({ idx, A: idx.A, progress: p, ui: {}, pc: null }, '#mission/1').html)) return 'no button'; if (App.missionStatus(App.undoHandIn(p, '1', T(4)), '1').state !== 'in progress') return 'second undo';
    return /First: 0%/.test(App.scoreLine({ best: 100, last: 100, attempts: 1, first: 0, firstOn: T(1), on: T(1) }, 'x')); });

  // L. what the second reader broke in the repairs
  await t('NEW', 'L marked read and unread in an older copy: the answers are not taken for cleared', () => {
    const p = App.setDraft(idx, E(), selfB.id, si, 'MY TEXT'), q = App.setSetting(App.setRead(App.setRead(p, s0, true, T(1)), s1, true, T(1)), 'theme', 'light'), x = E(); x.lessons[idx.lessons[5].slug] = { read: true };
    return has(oldWrites(p, () => {}), 'MY TEXT') && has(App.readRecord(JSON.stringify(x), App.partsText(q), idx), 'MY TEXT') || 'gone'; });
  await t('NEW', 'L the older copy cleared the progress and the same lesson was read again: the old answers stay away', () => {
    const p = rich(), x = E(); x.lessons[LS] = { read: true }; return !has(App.readRecord(JSON.stringify(x), App.partsText(p), idx), 'MY WORDS') || 'came back'; });
  await t('NEW', 'L a sentence typed here does not reopen the block the other browser submitted; both are there', async () => {
    const w = fakeDir('My_Work', {}), gi = selfB.items.findIndex(it => it.type === 'choice'), r = right(selfB); r[si] = ''; let a = await save(w, App.setDraft(idx, E(), selfB.id, gi, '0')), b = await save(w, E());
    b = await save(w, sub(b, selfB, r, 1)); a = await save(w, App.setDraft(idx, a, selfB.id, si, 'text by A')); b = await save(w, b);
    return st(a, selfB).done && st(b, selfB).done && st(b, selfB).resp[si] === 'text by A' && st(b, selfB).resp[gi] === r[gi] || JSON.stringify([st(a, selfB), st(b, selfB)]); });
  await t('NEW', 'L one click in a fresh browser does not replace a submitted test', async () => {
    const w = fakeDir('My_Work', {}); await save(w, sub(E(), MB, null, 1)); const q = await save(w, App.setDraft(idx, E(), MB.id, 0, '0')); return st(q, MB).done && st(q, MB).score.correct === MB.items.length || 'replaced'; });
  await t('NEW', 'L no wrong first score from a copy with an older history', () => {
    const old = E(); old.modules['1'] = { test: { best: 80, last: 80, attempts: 2 } }; let p = E(); [50, 60, 90].forEach((v, i) => { p = App.setTestScore(p, '1', v, T(i)); }); return mg(p, reload(old)).modules['1'].test.first === undefined || 'made up'; });

  // M. parts this copy does not know, records it cannot read, newer copies (MF-38, MF-51), and the folder save (MF-50, 1504 to 1508)
  const J = x => JSON.stringify(x), two = (p, other) => App.readRecord(other ? other(JSON.parse(App.recordText(p))) : App.recordText(p), App.partsText(p), idx, App.asideText(p), App.lateText ? App.lateText(p, idx.C) : null); // one page writes, the next one reads
  const strange = () => { const x = JSON.parse(J(App.setNotes(App.startAttempt(E(), n0, 4, T(1)), s0, 'KNOWN note'))); x.lessons['lesson-from-next-year'] = { read: true, notes: 'NEXT YEAR note' }; x.lessons[s0].stars = 5; x.modules[n0].diary = { mon: 'DIARY text' }; x.modules[n0].mission.attempts[0].grade = 'B'; x.journal = { a: 'JOURNAL text' }; x.portfolio = { headline: 'HEADLINE text' }; return x; };
  const allThere = x => ['NEXT YEAR note', '"stars":5', 'DIARY text', '"grade":"B"', 'JOURNAL text', 'HEADLINE text', 'KNOWN note'].filter(s => !has(typeof x === 'string' ? J(JSON.parse(x)) : x, s));
  await t('FIXED', 'M a record with unknown lessons, fields and sections: all are there after a theme change, a reload, an export and a folder save', async () => {
    let p = two(App.setSetting(App.cleanProgress(strange(), idx), 'theme', 'light')); const w = fakeDir('My_Work', {}), miss = [allThere(App.exportFile(p, idx.C)), allThere(App.exportProgress(p))];
    p = await save(w, p); miss.push(allThere(file(w))); p = await save(w, two(App.setNotes(p, s1, 'x'))); miss.push(allThere(file(w)), allThere(App.exportFile(p, idx.C)));
    return miss.every(x => !x.length) || J(miss); });
  await t('FIXED', 'M the unknown parts come back exactly as they were, in their places', () => { const x = strange(), y = JSON.parse(App.exportProgress(two(App.cleanProgress(x, idx)))); const so = v => Array.isArray(v) ? v.map(so) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, so(v[k])])) : v; return J(so(x)) === J(so(y)) || J(y); });
  await t('FIXED', 'M an import from a newer copy keeps what this copy does not know, and says how much', () => { const r = App.importProgress(J(strange()), idx), m = imp(App.setNotes(E(), s1, 'mine'), App.cleanProgress(strange(), idx)); return !allThere(App.exportProgress(m)).length && App.notesOf(m, s1) === 'mine' && App.moreList(idx, r.progress).length >= 4 || J(m); });
  await t('FIXED', 'M two copies with different unknown text in one place: both texts are kept', () => { const a = strange(), b = strange(); b.journal.a = 'OTHER journal'; const m = App.mergeProgress(App.cleanProgress(a, idx), App.cleanProgress(b, idx), idx); return has(App.exportProgress(m), 'JOURNAL text') && has(App.exportProgress(m), 'OTHER journal') || 'one is gone'; });
  await t('FIXED', 'M a text that is over a limit here stays in the record, and a new text in its place does not delete it', () => {
    const x = E(), long = 'L'.repeat(App.MAX_NOTE + 9); x.lessons[s0] = { notes: long }; const p = two(App.cleanProgress(x, idx)), q = imp(App.setNotes(p, s0, 'short'), E()); return has(App.exportProgress(p), long) && has(App.exportProgress(q), long) && App.notesOf(q, s0) === 'short' || 'gone'; });
  await t('GUARD', 'M a full record made by an older copy loads unchanged, and the record it can read stays the same text', () => {
    let p = MID.App.emptyProgress(); idx.lessons.slice(0, 40).forEach((l, i) => { p = MID.App.setRead(p, l.slug, true, T(i % 20)); p = MID.App.setNotes(p, l.slug, 'note ' + i); if (i % 3 === 0) p = MID.App.setTable(p, 'lesson:' + l.slug, 0, ['K'], [['cell ' + i]]); if (i % 4 === 0) p = MID.App.setQuizScore ? MID.App.setQuizScore(p, l.slug, 70) : p; });
    for (const m of idx.modules) { p = MID.App.setHandin(p, m.number, 0, 'box ' + m.number); p = MID.App.setWriteupField(p, m.number, 'result', 'result ' + m.number); p = MID.App.handInLatest(MID.App.startAttempt(p, m.number, 7, T(1)), m.number, T(2)); p = MID.App.setTestScore(p, m.number, 80, T(3)); }
    p = MID.App.setSetting(MID.App.setPortfolio(p, 'about', 'About me'), 'theme', 'light'); const raw = MID.App.recordText(p), parts = MID.App.partsText(p), q = App.readRecord(raw, parts, idx, null, null);
    return J(MID.App.readRecord(raw, parts, MID.idx)) === J(q) && App.recordText(q) === raw || 'changed'; });
  await t('GUARD', 'M an older copy in the same browser reads the record and keeps its common state', async () => { const w = fakeDir('My_Work', {}), p = await save(w, App.setNotes(E(), s0, 'x')), q = MID.App.readRecord(App.recordText(p), App.partsText(p), MID.idx); return !!q.base && App.notesOf(q, s0) === 'x' || J(q).slice(0, 200); });
  await t('FIXED', 'M an older copy wrote the record: the parts it does not know come back', () => { const p = App.cleanProgress(strange(), idx), back = two(p, x => J(MID.App.setRead(MID.App.cleanProgress(x, MID.idx), s1, true))); return !allThere(App.exportProgress(back)).length && App.isRead(back, s1) || J(back); });
  await t('FIXED', 'M cleared in an older copy, then new work: the old unknown parts stay away', () => { const p = App.cleanProgress(strange(), idx), q = two(p, () => J(App.setRead(E(), s1, true))); return !has(q, 'JOURNAL') || 'came back'; });
  await t('FIXED', 'M each kind of file the import cannot read is named, with what to do', () => {
    const e = x => (App.importProgress(x, idx).error || ''); return /empty/.test(e('')) && /empty/.test(e('  \n')) && /damaged/.test(e(J(E()).slice(0, -3))) && /damaged/.test(e('{"version":4}')) && /newer copy/.test(e('{"version":5,"lessons":{}}')) && /old app/.test(e('{"version":3}')) && /old app/.test(e('{"format":"northstar-old-browser-progress","keys":{}}')) && /not a progress file/.test(e('[1]')) && /not a progress file/.test(e('hello')) || [e(''), e('{"version":4}'), e('{"version":5}'), e('[1]')].join(' # '); });
  const nextYear = { r: 99, name: 'Release 99' };
  await t('FIXED', 'M progress.json from a newer release is not written, and the message names it', async () => { const old = J(Object.assign(strange(), { by: nextYear })), w = fakeDir('My_Work', { 'progress.json': old }); let msg = ''; try { await save(w, App.setRead(E(), s1, true)); } catch (e) { msg = e.message; } return file(w) === old && /Release 99/.test(msg) && /Nothing was written/.test(msg) || msg || 'written'; });
  await t('FIXED', 'M the folder file and the export say which release wrote them', async () => { const w = fakeDir('My_Work', {}); await save(w, App.setRead(E(), s0, true)); const a = JSON.parse(file(w)).by, b = JSON.parse(App.exportFile(E(), idx.C)).by; return !!a && a.r > 13 && J(a) === J(b) || J([a, b]); });
  const m1 = idx.byModule[n0], dir1 = App.handInFolder(m1), hf = App.handinFile(m1);
  await t('FIXED', 'M a hand-in page the learner changed stays, and the app writes its own beside it', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setHandin(E(), n0, 0, 'from the app')); w.dirs[dir1].files[hf] += '\nMY OWN LINE\n'; const mine = w.dirs[dir1].files[hf];
    const r = await App.saveProgressToFolder(w, App.setHandin(p, n0, 0, 'newer from the app'), idx, locks), f = w.dirs[dir1].files; return f[hf] === mine && Object.keys(f).some(k => k !== hf && has(f[k], 'newer from the app')) && (r.edited || []).length === 1 || Object.keys(f).join(); });
  await t('GUARD', 'M a hand-in page nobody changed is replaced, also when Git changed its line ends', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setHandin(E(), n0, 0, 'first text')); w.dirs[dir1].files[hf] = w.dirs[dir1].files[hf].replace(/\n/g, '\r\n'); p = await save(w, App.setHandin(p, n0, 0, 'second text')); if (!App.pageSeal) return true;
    return has(w.dirs[dir1].files[hf], 'second text') && Object.keys(w.dirs[dir1].files).filter(k => /from-app/.test(k)).length === 0 || 'kept'; });
  await t('GUARD', 'M a page from before the check line counts as the app\'s own when nobody changed it', async () => {
    const w = fakeDir('My_Work', {}); let p = await save(w, App.setHandin(E(), n0, 0, 'first text')); w.dirs[dir1].files[hf] = App.handinMarkdown(idx, p, m1); p = await save(w, App.setHandin(p, n0, 0, 'second text')); return has(w.dirs[dir1].files[hf], 'second text') || 'kept'; });
  await t('FIXED', 'M a folder that cannot be used: the others are written, and the message names it', async () => {
    const w = fakeDir('My_Work', {}), get = w.getDirectoryHandle; w.getDirectoryHandle = async (n, o) => { if (n === dir1) throw Error('locked'); return get(n, o); }; let p = E(); for (const m of idx.modules) p = App.setHandin(p, m.number, 0, 'box'); const r = await App.saveProgressToFolder(w, p, idx, locks);
    return r.handins === 31 && has(r.problem, dir1) && /locked/.test(r.problem) && r.folders === 31 || J([r.handins, r.problem]); });
  await t('FIXED', 'M a write that fails leaves no empty file behind', async () => {
    const w = fakeDir('My_Work', {}), get = w.getFileHandle; w.removeEntry = async n => { delete w.files[n]; }; w.getFileHandle = async (n, o) => { const h = await get(n, o); return Object.assign({}, h, { createWritable: async () => ({ write: async () => { throw Error('disk full'); }, close: async () => {}, abort: async () => {} }) }); };
    let msg = ''; try { await save(w, App.setRead(E(), s0, true)); } catch (e) { msg = e.message; } return /disk full/.test(msg) && !('progress.json' in w.files) || Object.keys(w.files).join() + msg; });
  await t('FIXED', 'M starting over after Clear: the old file is kept under a dated name, and nothing of it comes back', async () => {
    const w = fakeDir('My_Work', {}); await save(w, App.setNotes(E(), s0, 'BEFORE clear')); const old = file(w); const look = await App.folderLook(w, idx); const r = await App.saveProgressToFolder(w, App.setNotes(E(), s1, 'after'), idx, locks, { replace: true }), k = Object.keys(w.files).filter(n => /^progress\.before-clear-\d{4}-\d\d-\d\d\.json$/.test(n));
    return !!look && k.length === 1 && w.files[k[0]] === old && !has(file(w), 'BEFORE') && has(file(w), 'after') && !has(r.progress, 'BEFORE') || J(Object.keys(w.files)); });

  // N. a course update that moves a box and renames a lesson (MF-48): the same course with one item put in before the first box of
  // Mission 1, its tables and write-up steps left alone, and one lesson under a new name. The moves come from app_places.js.
  const P = require('./app_places.js');
  const moved = (A2 => { const c = load(process.argv[2]), C = JSON.parse(J(c.idx.C)), A = JSON.parse(J(c.A)), old = P.placesOf(c.App, A, C), doc = c.idx.byModule['1'].mission.doc;
    A.docs[doc].text = A.docs[doc].text.replace(/(\n## What to hand in[\s\S]*?\n)((?:\d+\.|[-*]) )/, '$1$2A new first item\n$2'); const re = s => s === s0 ? 'brand-new-name' : s;
    C.parts.forEach(x => x.modules.forEach(m => m.lessons.forEach(l => { l.slug = re(l.slug); }))); C.glossary.forEach(r => { r[2] = re(r[2]); }); if (C.quizzes && C.quizzes[s0]) { C.quizzes['brand-new-name'] = C.quizzes[s0]; delete C.quizzes[s0]; }
    const now = P.placesOf(c.App, A, C), ask = P.makeMoves ? P.makeMoves(old, now, {}) : null, mv = P.makeMoves ? P.makeMoves(old, now, { lesson: { [s0]: 'brand-new-name' } }) : { moves: [], ask: [] };
    C.places = { n: 1, moves: mv.moves.map(x => Object.assign({ n: 1 }, x)) }; return { App: c.App, idx: c.App.buildIndex(C, A), ask, mv, C }; })();
  const nb = Object.keys(App.handinItems(idx.A.docs[idx.byModule['1'].mission.doc].text)).length;
  const filled = () => { let p = App.setNotes(App.setRead(E(), s0, true, T(1)), s0, 'NOTE of the renamed lesson'); for (let i = 0; i < nb; i++) p = App.setHandin(p, '1', i, 'box text ' + i); p = App.setTable(p, L0, 0, ['K'], [['cell']]); return App.setDraft(idx, p, selfB.id, si, 'MY WORDS'); };
  const placed = p => { const h = moved.App.handinOf(p, '1'), l = p.lessons['brand-new-name'] || {}; return !h['0'] && Array.from({ length: nb }, (_, i) => h[i + 1] === 'box text ' + i).every(Boolean) && l.notes === 'NOTE of the renamed lesson' && l.read === true && !!l.tables && !p.kept && !p.more || J([h, l, p.kept, p.more]).slice(0, 700); };
  const newText = (p, late) => [moved.App.recordText(p, false, false, 1), moved.App.partsText(p, 1), moved.App.asideText(p), late || moved.App.lateText(p, moved.C)];
  const open2 = t4 => moved.App.readRecord(t4[0], t4[1], moved.idx, t4[2], t4[3]);
  await t('NEW', 'N the list asks about a renamed lesson, and takes moved boxes along by itself', () => moved.ask && moved.ask.ask.some(x => x.indexOf('lesson ' + s0) === 0) && !moved.mv.ask.length && moved.mv.moves.length === nb + 1 || J(moved.ask));
  const before = filled(), oldTexts = [App.recordText(before), App.partsText(before), App.asideText(before), App.lateText ? App.lateText(before, idx.C) : null];
  await t('FIXED', 'N after the update every text stands under its own question', () => placed(open2(oldTexts)));
  await t('FIXED', 'N also for a record that Release 13 or the copy before this one wrote', () => { const r = placed(moved.App.readRecord(App.recordText(before), App.partsText(before), moved.idx, null, null)); return r === true ? placed(moved.App.importProgress(App.exportProgress(before), moved.idx).progress) : r; });
  await t('FIXED', 'N it moves once: saved and opened again, exported and imported again, nothing moves twice', () => { const p = open2(oldTexts), q = open2(newText(p)), r = moved.App.importProgress(moved.App.exportFile(q, moved.C), moved.idx).progress; return [q, r].map(placed).find(x => x !== true) || true; });
  await t('FIXED', 'N the page is closed between two of its writes: nothing moves twice', () => { const p = open2(oldTexts), n = newText(p); return [[n[0], oldTexts[1], oldTexts[2], oldTexts[3]], [n[0], n[1], n[2], oldTexts[3]]].map(x => placed(open2(x))).find(x => x !== true) || true; });
  await t('FIXED', 'N the folder file from before the update joins with the moved record without a second text', async () => {
    const w = fakeDir('My_Work', {}), a = await save(w, filled()); const p = moved.App.readRecord(App.recordText(a), App.partsText(a), moved.idx, App.asideText(a), App.lateText(a, idx.C)); if (!p.base) return 'the common state is gone';
    const r = (await moved.App.saveProgressToFolder(w, moved.App.setHandin(p, '1', 1, ''), moved.idx, locks)).progress; return !moved.App.handinOf(r, '1')['1'] && moved.App.handinOf(r, '1')['2'] === 'box text 1' && !r.kept && JSON.parse(file(w)).places === 1 || J([moved.App.handinOf(r, '1'), r.kept]); });
  await t('FIXED', 'N a place that is gone: its text is listed under the kept texts', () => { const C = Object.assign({}, moved.C, { places: { n: 1, moves: [{ n: 1, from: 'mission 1, hand-in box 1', to: null }, { n: 1, from: 'mission 1, hand-in box 2', to: 'mission 1, hand-in box 1' }] } }), i2 = moved.App.buildIndex(C, idx.A), p = moved.App.readRecord(App.recordText(before), null, i2, null, null); return moved.App.handinOf(p, '1')['0'] === 'box text 1' && has(p.kept || {}, 'box text 0') || J(p.kept); });
  await t('FIXED', 'N a copy from before the update does not write a record that was moved already', () => App.newerThan(idx, null, 1) !== '' || 'it would');

  // ---- O. a further Mission attempt keeps the earlier one's texts with that attempt (MF-1503, MF-101)
  const J1 = JSON.stringify, at1 = '2026-11-01T10:00:00.000Z', at2 = '2026-11-02T10:00:00.000Z', at3 = '2026-11-03T10:00:00.000Z', begun = () => App.setHandin(App.startAttempt(App.emptyProgress(), '1', 7, at1), '1', 0, 'FIRST'), key1 = App.attemptKey && App.attemptKey({ started: at1, seed: 7 });
  await t('NEW', 'O the texts move to the attempt they belong to, and the boxes are empty', () => { const p = App.freshAttempt(begun(), '1', 8, at2); return !App.handinOf(p, '1')['0'] && p.modules['1'].work[key1].handin['0'] === 'FIRST' && p.modules['1'].mission.attempts.length === 2; });
  await t('NEW', 'O they are still there after saving, opening, exporting and importing', () => { const p = App.freshAttempt(begun(), '1', 8, at2), q = App.readRecord(App.recordText(p), App.partsText(p), idx, App.asideText(p), App.lateText(p, idx.C)), r = App.importProgress(App.exportFile(p, idx.C), idx); return [q, r.progress || r].every(x => J1(x.modules['1'].work) === J1(p.modules['1'].work)) || J1([q.modules, r]); });
  await t('NEW', 'O used again they fill empty boxes only, and say what stayed', () => { let p = App.freshAttempt(App.setHandin(begun(), '1', 1, 'OTHER'), '1', 8, at2); p = App.setHandin(p, '1', 1, 'NEW TEXT'); const r = App.takeWork(p, '1', key1); return r.filled === 1 && r.left === 1 && App.handinOf(r.progress, '1')['0'] === 'FIRST' && App.handinOf(r.progress, '1')['1'] === 'NEW TEXT'; });
  await t('NEW', 'O a text that is at that place already is kept apart, never replaced', () => { const p = App.freshAttempt(begun(), '1', 8, at2), q = JSON.parse(J1(begun())); q.modules['1'].work = p.modules['1'].work; q.modules['1'].handin['0'] = 'SECOND TEXT'; const all = J1(App.freshAttempt(q, '1', 9, at3)); return /FIRST/.test(all) && /SECOND TEXT/.test(all) || all; });
  await t('NEW', 'O while a new attempt is open the write-up still shows what was handed in', () => { const p = App.freshAttempt(App.handInLatest(begun(), '1', at1, 7), '1', 8, at2); return App.handedWork(p, '1').handin['0'] === 'FIRST' || J1(p.modules); });
  await t('NEW', 'O the hand-in file has the texts of both attempts', () => { const p = App.setHandin(App.freshAttempt(begun(), '1', 8, at2), '1', 0, 'SECOND'), md = App.handinMarkdown(idx, p, idx.byModule['1']); return /SECOND[^]*# Earlier texts: Attempt 1[^]*FIRST/.test(md) || md; });
  await t('NEW', 'O what the checker printed goes with the attempt, and a note from before the first one goes to it', () => { const p = App.setCheck(App.emptyProgress(), '1', 'PASS 3 of 3'), q = App.freshAttempt(p, '1', 7, at1); return p.modules['1'].work.draft.check === 'PASS 3 of 3' && q.modules['1'].work[key1].check === 'PASS 3 of 3' && !q.modules['1'].work.draft; });
  await t('NEW', 'O a backup is due after 10 lessons or two weeks, and not when nothing is new', () => { const p = App.setNotes(App.emptyProgress(), s0, 'x'), now = Date.parse(at3), ago = n => new Date(now - n * 864e5).toISOString(), last = (n, m) => ({ since: '', folder: null, export: { on: ago(n), read: 0, mark: m } }); return !App.backupDue(last(13, 'z'), p, now) && !!App.backupDue(last(14, 'z'), p, now) && !App.backupDue(last(99, App.workMark(p)), p, now) && !App.backupDue({ since: ago(99), export: null, folder: null }, App.emptyProgress(), now); });

  // ---- P. flashcards, the order on a retry, questions on optional lessons (MF-94, 103, 144)
  const rows = idx.C.glossary.slice(0, 3), dayAt = n => new Date(Date.UTC(2026, 9, 1 + n, 12)).toISOString(), E0 = App.emptyProgress;
  await t('NEW', 'P known cards come back after 1, 3, 7, 21 and 60 days; a missed one is due the same day and starts again', () => { let p = E0(), d = 0; const got = []; for (let i = 0; i < 6; i++) { p = App.setCard(p, rows[0], true, dayAt(d)); const c = App.cardOf(p, rows[0]), gap = Math.round((Date.parse(c.due) - Date.parse(dayAt(d).slice(0, 10))) / 864e5); got.push(gap); d += gap; } p = App.setCard(p, rows[0], false, dayAt(d)); const c = App.cardOf(p, rows[0]); return J1(got) === '[1,3,7,21,60,60]' && c.box === 0 && c.due === dayAt(d).slice(0, 10) || J1([got, c]); });
  await t('NEW', 'P known before its day: the day and the box stay', () => { const p = App.setCard(E0(), rows[0], true, dayAt(0)), q = App.setCard(p, rows[0], true, dayAt(0)); return App.cardOf(q, rows[0]).box === 1 && App.cardOf(q, rows[0]).due === App.cardOf(p, rows[0]).due; });
  await t('NEW', 'P the due count follows the clock and holds the limit of 50 a day', () => { let p = E0(); idx.C.glossary.slice(0, 120).forEach(r => { p = App.setCard(p, r, true, dayAt(0)); }); const n = d => App.dueCards(idx, p, dayAt(d).slice(0, 10)); return n(0).list.length === 0 && n(1).list.length === 50 && n(1).all === 120 || J1([n(0).all, n(1).all]); });
  await t('NEW', 'P new cards come only from lessons marked as read', () => { const p = App.setRead(E0(), s0, true, dayAt(0)), l = App.dueCards(idx, p, dayAt(0).slice(0, 10)).list; return l.length > 0 && l.every(r => r[2] === s0) && !App.dueCards(idx, E0(), '2026-10-01').all; });
  await t('NEW', 'P results survive saving, export and import, and of two copies the later answer counts', () => { const a = App.setCard(App.setCard(E0(), rows[0], true, dayAt(0)), rows[1], true, dayAt(0)), b = App.setCard(a, rows[0], false, dayAt(1)), q = App.readRecord(App.recordText(b), App.partsText(b), idx, App.asideText(b), App.lateText(b, idx.C)), r = App.importProgress(App.exportFile(b, idx.C), idx).progress; return [q, r, App.mergeProgress(a, b, idx), App.mergeProgress(b, a, idx)].every(x => [0, 1].every(i => J1(App.cardOf(x, rows[i])) === J1(App.cardOf(b, rows[i])))) || J1([q.cards, r.cards]); });
  await t('NEW', 'P every module test: each question is in exactly one part, and only optional lessons are in the second', () => { const bad = idx.modules.filter(m => { const a = App.moduleBlock(idx, m.number), x = App.moduleExtra(idx, m.number), n = (a ? a.items.length : 0) + (x ? x.items.length : 0); return n !== (m.test || []).length || x && (x.items.some(q => !idx.bySlug[q.lesson].optional) || a.items.some(q => idx.bySlug[q.lesson].optional)); }); return !bad.length || bad.map(m => m.number).join(); });
  await t('NEW', 'P answers of an old record are still under their questions in both parts, and the old score is not touched', () => { const m = idx.modules.filter(x => App.moduleExtra(idx, x.number))[0].number, a = App.moduleBlock(idx, m), x = App.moduleExtra(idx, m), all = b => Object.fromEntries(b.items.map((it, i) => [i, it.type === 'choice' ? it.answer : it.accepted[0]])); let p = App.submitBlock(idx, E0(), {}, a.id, all(a), dayAt(0)).progress; const one = J1(p.modules[m].test); const r = App.submitBlock(idx, p, {}, x.id, {}, dayAt(1)); return r.saved === 0 && J1(r.progress.modules[m].test) === one && JSON.parse(one).best === 100 && r.progress.modules[m].extra.best === 0 || J1(r.progress.modules); });
  await t('NEW', 'P the order on a retry holds every question once, for every test', () => idx.modules.map(m => App.moduleBlock(idx, m.number)).filter(Boolean).every(b => [1, 2, 9].every(n => App.questionOrder(b, false, n).slice().sort((x, y) => x - y).every((v, i) => v === i) && J1(App.questionOrder(b, true, n + 1)) === J1(App.questionOrder(b, false, n)))));

  // ---- Q. what the second reading found (January 2, 2027): pages of the old app, a folder of a newer copy, old test scores
  await t('FIXED', 'Q pages that the real old app wrote are not taken for changed ones: the new app goes on with them', async () => {
    const w = fakeDir('My_Work', {}), M = MID.App; let p = M.setTable(M.setNotes(M.emptyProgress(), s0, 'OLD NOTE'), L0, 0, ['K'], [['OLD CELL']]); for (const n of ['1', '3', '5']) p = M.setTable(M.setHandin(p, n, 0, 'BOX ' + n), 'mission:' + n, 0, ['K'], [['CELL ' + n]]);
    const r0 = await M.saveProgressToFolder(w, p, MID.idx, locks); const pages = Object.keys(w.dirs).filter(k => has(w.dirs[k].files['My_tables_and_notes.html'] || '', 'rewritten on every save')); if (pages.length < 3) return 'old pages: ' + pages.length;
    w.dirs[pages[0]].files['My_tables_and_notes.html'] = w.dirs[pages[0]].files['My_tables_and_notes.html'].replace(/\n/g, '\r\n'); // as Git on Windows leaves it
    let q = App.readRecord(M.recordText(r0.progress), M.partsText(r0.progress), idx, null, null); const a = await App.saveProgressToFolder(w, App.setNotes(q, s0, 'NEW NOTE'), idx, locks), b = await App.saveProgressToFolder(w, reload(a.progress), idx, locks);
    const extra = Object.keys(w.dirs).filter(k => Object.keys(w.dirs[k].files).some(f => has(f, '.from-app'))); return !a.edited.length && !b.edited.length && !extra.length && pages.every(k => has(w.dirs[k].files['My_tables_and_notes.html'], '[check ')) || J([a.edited, b.edited, extra]); });
  await t('GUARD', 'Q a page of the old app that the learner did change stays', async () => {
    const w = fakeDir('My_Work', {}), M = MID.App, r0 = await M.saveProgressToFolder(w, M.setTable(M.emptyProgress(), L0, 0, ['K'], [['OLD CELL']]), MID.idx, locks), k = Object.keys(w.dirs).filter(x => w.dirs[x].files['My_tables_and_notes.html'])[0], f = w.dirs[k].files;
    f['My_tables_and_notes.html'] = f['My_tables_and_notes.html'].replace('OLD CELL', 'MY OWN HAND'); const r = await App.saveProgressToFolder(w, App.readRecord(M.recordText(r0.progress), M.partsText(r0.progress), idx, null, null), idx, locks); return r.edited.length === 1 && has(f['My_tables_and_notes.html'], 'MY OWN HAND') || J(r.edited); });
  const newerFile = () => Object.assign(JSON.parse(App.exportProgress(App.setNotes(E(), s0, 'FROM THE NEWER COPY'), idx.C)), { by: { r: 99, name: 'Release 99' }, journal: 'JOURNAL', saves: [] });
  await t('FIXED', 'Q a folder a newer copy saved: refused with a way on; then both are joined, nothing of it is lost and its file stays', async () => {
    const w = fakeDir('My_Work', {}), was = J(newerFile()); w.files['progress.json'] = was; let e = null; const mine = App.setNotes(E(), s1, 'FROM THIS COPY'); try { await App.saveProgressToFolder(w, mine, idx, locks); } catch (x) { e = x; } if (!e || e.newer !== 'Release 99' || w.files['progress.json'] !== was) return 'no question: ' + (e && e.message);
    const r = await App.saveProgressToFolder(w, mine, idx, locks, { anyway: true }), now = JSON.parse(file(w)), kept = Object.keys(w.files).filter(n => /^progress\.from-newer-copy-\d{4}-\d\d-\d\d\.json$/.test(n)); if (kept.length !== 1 || w.files[kept[0]] !== was || r.aside !== kept[0]) return 'its file is not kept: ' + J(Object.keys(w.files));
    const again = await App.saveProgressToFolder(w, mine, idx, locks, { anyway: true }); return now.journal === 'JOURNAL' && now.lessons[s0].notes === 'FROM THE NEWER COPY' && now.lessons[s1].notes === 'FROM THIS COPY' && !!again || file(w); });
  await t('FIXED', 'Q a newer file whose places moved further is refused without that way on, and stays as it is', async () => { const w = fakeDir('My_Work', {}), was = J(Object.assign(newerFile(), { places: 7 })); w.files['progress.json'] = was;
    for (const o of [{}, { anyway: true }, { anyway: true, replace: true }]) { let e = null; try { await App.saveProgressToFolder(w, App.setNotes(E(), s1, 'x'), idx, locks, o); } catch (x) { e = x; } if (!e || e.newer || !/Export progress file/.test(e.message)) return 'not refused: ' + J([o, e && e.newer]); } return w.files['progress.json'] === was && Object.keys(w.files).length === 1; });
  await t('FIXED', 'Q a folder of Release 13 with every Mission filled: no page is taken for a changed one, Mission B included', async () => {
    // the hand-in list of Mission B as Release 13 had it; all else of that copy's pages is the same today
    const M = MID.App, b = MID.idx.byModule.B.mission.doc, D = MID.idx.A.docs[b], as = x => x.split('for seed 458 and for at least').join('for seed 115 and for at least'), was = [D.text, D.html]; D.text = as(D.text); D.html = as(D.html); if (D.text === was[0]) return 'the list of Mission B has other words now';
    const w = fakeDir('My_Work', {}); let p = M.emptyProgress(), r0; try { for (const m of MID.idx.modules) { if (!m.mission.doc) continue; M.handinItems(MID.idx.A.docs[m.mission.doc].text).forEach((x, i, l) => { if (m.number !== '10' || i < l.length - 1) p = M.setHandin(p, m.number, i, 'box ' + i); }); p = M.setTable(p, 'mission:' + m.number, 0, ['K'], [['cell']]); } r0 = await M.saveProgressToFolder(w, p, MID.idx, locks); } finally { [D.text, D.html] = was; }
    const f10 = w.dirs[Object.keys(w.dirs).filter(x => w.dirs[x].files['mission-10-hand-in.md'])[0]].files, md = f10['mission-10-hand-in.md'], less = md.replace(/## \d+\. [^\n]*\n\n\(not written yet\)\n*/, ''); if (less === md) return 'no open box'; f10['mission-10-hand-in.md'] = less.replace(/\n+$/, '\n'); // Release 13 had one box less there
    const q = App.readRecord(M.recordText(r0.progress), M.partsText(r0.progress), idx, null, null); const r = await App.saveProgressToFolder(w, q, idx, locks); return !r.edited.length && r.handins > 30 || J([r.edited, r.handins]); });
  await t('GUARD', 'Q a file of another version is refused, whatever was chosen', async () => { const w = fakeDir('My_Work', {}), was = J({ version: 5, lessons: {}, modules: {} }); w.files['progress.json'] = was; for (const o of [{ anyway: true }, { anyway: true, replace: true }]) { let e = null; try { await App.saveProgressToFolder(w, E(), idx, locks, o); } catch (x) { e = x; } if (!e || e.newer) return 'not refused: ' + J(o); } return w.files['progress.json'] === was; });
  await t('NEW', 'Q the best score since the split survives saving, export, import and a merge, also when it is 0', () => {
    const m = idx.modules.filter(x => App.moduleExtra(idx, x.number))[0].number, old = App.cleanProgress({ version: 4, lessons: {}, modules: { [m]: { test: { best: 77, last: 77, attempts: 2 } } } }, idx), p = App.submitBlock(idx, old, {}, App.moduleBlock(idx, m).id, {}, '2027-01-03T10:00:00.000Z').progress, s = x => x.modules[m].since;
    const q = App.readRecord(App.recordText(p), App.partsText(p), idx, App.asideText(p), App.lateText(p, idx.C)), r = App.importProgress(App.exportFile(p, idx.C), idx).progress; return s(old) === undefined && [p, q, r, App.mergeProgress(p, old, idx), App.mergeProgress(old, p, idx)].every(x => s(x) === 0 && x.modules[m].test.best === 77) || J([p, q, r].map(s)); });

  await t('FIXED', 'Q a case with a new name keeps its answers, and the list takes the rename along', () => {
    const c = load(process.argv[2]), C = JSON.parse(J(c.idx.C)), a = C.cases[0].id, old = P.placesOf(c.App, c.A, C); C.cases[0].id = 'brand-new-case'; C.tracks.forEach(x => { if (x.cases) x.cases = x.cases.map(y => y === a ? 'brand-new-case' : y); });
    const i2 = () => c.App.buildIndex(C, c.A), now = P.placesOf(c.App, c.A, C), none = P.makeMoves(old, now, {}).ask, mv = P.makeMoves(old, now, { case: { [a]: 'brand-new-case' } }); if (!none.some(x => has(x, 'case ' + a)) || mv.ask.length || mv.moves.length !== 1) return J([none, mv]);
    C.places = { n: 1, moves: mv.moves.map(x => ({ n: 1, from: x.from, to: x.to })) }; const b = App.questionsOf(idx, 'case:' + a).blocks[0], p = App.setDraft(idx, E(), b.id, 1, 'MY CASE ANSWER'), x = i2(), q = c.App.readRecord(App.recordText(p), App.partsText(p), x, null, null);
    return has(q.answers['case:brand-new-case'] || {}, 'MY CASE ANSWER') && !q.more || J([p.answers, q.answers, q.more]); });

  // ---- R. broken files and addresses (SC-RV-R6-1 to 3)
  const odd = ['constructor', '__proto__', 'toString', 'hasOwnProperty'];
  await t('FIXED', 'R a kept text whose place ends in the name of a built-in property: Progress & backup can still be drawn', () => { const kept = {}; for (const a of ['cia-and-risk', 'module:1', 'case:x', 'checkpoint:1'].concat(odd, odd.map(x => 'module:' + x), odd.map(x => 'case:' + x))) for (const k of odd) kept['k' + Object.keys(kept).length] = { place: 'answer|' + a + '|' + k, text: 'TEXT ' + a + k, date: '2026-12-01' };
    for (const g of ['lesson', 'module', 'capstone', 'portfolio', 'x']) for (const k of odd) kept['k' + Object.keys(kept).length] = { place: [g, k, k, k].join('|'), text: 'TEXT ' + g + k, date: '2026-12-01' };
    const p = App.importProgress(J({ version: 4, lessons: {}, modules: {}, kept }), idx).progress, n = Object.keys(p.kept).length, out = App.renderRoute({ idx, home: {}, A: idx.A, progress: p, ui: {}, pc: null }, '#progress').html; return n > 30 && out.split('class="kept-text"').length === n + 1 && has(out, 'data-action="reset"') || 'kept ' + n; });
  await t('FIXED', 'R a file with very deep brackets is refused with a message', () => { const r = [200, 6000].map(n => App.importProgress('{"version":4,"lessons":{},"modules":{},"x":' + '['.repeat(n) + ']'.repeat(n) + '}', idx)); return r.every(x => /not a progress file/.test(x.error)) && !App.importProgress(J({ version: 4, lessons: {}, modules: {}, x: [[[[1]]]] }), idx).error || J(r).slice(0, 300); });
  await t('FIXED', 'R an address with a broken percent sign or a built-in name opens a page', () => { const bad = []; for (const h of ['lesson/%', 'doc/%E0%A4%A', 'module/%'].concat(...odd.map(x => ['module/' + x, 'module/' + x + '/test', 'mission/' + x, 'lesson/' + x, 'doc/' + x, 'case/' + x, 'checkpoint/' + x, 'writeup/' + x, 'exam/' + x, 'tracks/' + x, x]))) { let v = ''; try { v = App.parseRoute(idx, '#' + h).view; } catch (e) { v = e.message; } if (v !== 'notfound') bad.push(h + ': ' + v); } const s = App.parseRoute(idx, '#search/%'); return !bad.length && s.view === 'search' && s.arg === '%' || J(bad); });

  let bad = 0;
  for (const [k, n, ok, r] of res) { if (!ok) bad++; console.log((ok ? 'PASS ' : 'FAIL ') + '[' + k + '] ' + n + (ok ? '' : ' -> ' + r)); }
  console.log(res.length - bad + ' of ' + res.length + ' pass; FIXED tests failing: ' + res.filter(x => x[0] === 'FIXED' && !x[2]).length + ' of ' + res.filter(x => x[0] === 'FIXED').length + '; guards passing: ' + res.filter(x => x[0] === 'GUARD' && x[2]).length + ' of ' + res.filter(x => x[0] === 'GUARD').length);
  process.exit(bad ? 1 : 0);
})();
