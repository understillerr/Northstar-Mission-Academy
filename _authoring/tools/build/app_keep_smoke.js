// The stored record on the real page (January 2, 2027): a record the app cannot read, one from a newer copy of the course, a
// browser that refuses to store, the question after Clear, and what the new controls do for keyboard and screen reader users
// (MF-38, 48, 50 to 54, 94, 103, 1502 to 1510, 1515, 1542, 1596). Run by test_all.py (step 8, "page"), or by hand:
// node app_keep_smoke.js ["<course root>"]. Each block opens its own page on its own storage.
const { JSDOM, VirtualConsole } = require('jsdom');
const page = require('./page_run');
const root = page.root, errs = [], R = [];
page.guard(errs);
const vc = new VirtualConsole();
vc.on('jsdomError', e => errs.push('jsdomError: ' + (e.message || e)));
vc.on('error', e => errs.push('console.error: ' + e));
const KEY = 'northstar-progress-v4', UNREAD = 'northstar-progress-unreadable-', LATE = 'nma-progress-v4-late';
const J = JSON.stringify, wait = n => new Promise(r => setTimeout(r, n));
const only = process.argv[3];
async function T(name, fn) { if (only && name.indexOf(only) < 0) return; let r; try { r = await fn(); } catch (e) { r = 'threw: ' + e.stack.split('\n').slice(0, 3).join(' '); } if (r !== true) console.log('FAIL ' + name + ' -> ' + String(r).slice(0, 900)); R.push([name, r === true]); }
// opt.room: setItem throws when all values together pass this many characters. opt.refuse / opt.blind: writing or reading throws.
async function open(hash, store, opt) {
  const S = store || new Map(), o = opt || {}, down = [];
  const LS = { getItem: k => { if (o.blind) throw Error('denied'); return S.has(k) ? S.get(k) : null; },
    setItem: (k, v) => { if (o.refuse || o.blind) throw Error('refused'); let n = String(v).length; S.forEach((x, y) => { if (y !== k) n += x.length; }); if (o.room && n > o.room) throw Error('full'); S.set(k, String(v)); },
    removeItem: k => { if (o.blind) throw Error('denied'); S.delete(k); }, key: i => [...S.keys()][i] || null, get length() { if (o.blind) throw Error('denied'); return S.size; } };
  const dom = await JSDOM.fromFile(root + '/Start_Here.html', { runScripts: 'dangerously', resources: page.resources, virtualConsole: vc, url: 'file://' + root + '/Start_Here.html' + hash,
    beforeParse(w) { Object.defineProperty(w, 'localStorage', { value: LS }); w.scrollTo = () => {}; w.Element.prototype.scrollIntoView = () => {}; w.asked = []; w.confirm = q => { w.asked.push(q); return o.no ? false : true; };
      w.URL.createObjectURL = b => { down.push(b); return 'blob:x'; }; w.URL.revokeObjectURL = () => {}; w.Blob = class { constructor(x) { this.text = x.join(''); } }; w.HTMLAnchorElement.prototype.click = function () { down[down.length - 1].name = this.download; }; if (o.before) o.before(w); } });
  const w = dom.window, d = w.document;
  await new Promise(r => w.addEventListener('load', r));
  const q = s => d.querySelector(s), all = s => [...d.querySelectorAll(s)];
  return { w, d, q, all, S, o, down, status: () => d.getElementById('status').textContent, text: () => d.getElementById('content').textContent, bar: () => (d.getElementById('notices') || { textContent: '' }).textContent,
    go: async h => { w.location.hash = h; await wait(30); }, press: s => { const b = typeof s === 'string' ? q(s) : s; b.focus(); b.click(); return b; }, rec: () => JSON.parse(S.get(KEY) || 'null'),
    type: (el, v) => { el.focus(); el.value = v; el.dispatchEvent(new w.Event('input', { bubbles: true })); }, key: (k, el, more) => { const e = new w.KeyboardEvent('keydown', Object.assign({ key: k, bubbles: true, cancelable: true }, more)); (el || d.activeElement || d.body).dispatchEvent(e); return e; },
    theme: v => { press1(d, '[data-display]'); const r = q('#display-panel input[data-display-set="theme"][value="' + v + '"]'); r.checked = true; r.dispatchEvent(new w.Event('change', { bubbles: true })); }, close: () => w.close() };
}
function press1(d, s) { const b = d.querySelector(s); if (b.getAttribute('aria-expanded') !== 'true') b.click(); }
const record = (x) => J(Object.assign({ version: 4, lessons: { 'cia-and-risk': { read: true, notes: 'MY OLD NOTE' } }, modules: {} }, x));
const unread = S => [...S.keys()].filter(k => k.indexOf(UNREAD) === 0);
(async () => {
  // ---- a record this copy cannot read (MF-51)
  const cut = record().slice(0, -9), five = record({ version: 5 });
  for (const [name, raw] of [['a cut-off record', cut], ['a record of version 5', five], ['something else', 'not json at all']])
    await T('MF-51 ' + name + ': kept letter for letter after a theme change, with a message that stays and a download', async () => {
      const p = await open('#home', new Map([[KEY, raw]])); const said = p.bar(), role = p.q('#notices') && p.q('#notices').getAttribute('role'); p.theme('light');
      const k = unread(p.S), same = k.length === 1 && JSON.parse(p.S.get(k[0])).data[KEY] === raw; if (!same) return 'not kept: ' + J([...p.S]);
      if (!/cannot read/.test(said) || role !== 'alert') return 'no message: ' + said;
      p.press('#notices [data-action="unread-download"]'); const got = p.down[0] && JSON.parse(p.down[0].text).data[KEY] === raw; await p.go('#progress'); const card = p.q('#unread-records'), stay = /cannot read/.test(p.bar()); p.close();
      return got && !!card && stay || J([got, !!card, stay]); });
  await T('MF-51 version 5: the record itself is not overwritten either, until the learner says so', async () => { const p = await open('#home', new Map([[KEY, five]])); p.theme('light'); const still = p.S.get(KEY) === five, said = /Not saved/.test(p.status()); p.press('[data-action="change-anyway"]'); const now = p.rec(); p.close(); return still && said && now.version === 4 && unread(p.S).length === 1 || J([still, said, now]); });
  await T('MF-51 opened twice with the same record: one copy, never replaced', async () => { const S = new Map([[KEY, cut]]); (await open('#home', S)).close(); const a = S.get(unread(S)[0]); (await open('#home', S)).close(); if (unread(S).length !== 1 || S.get(unread(S)[0]) !== a) return 'copies: ' + unread(S).length; S.set(KEY, cut + 'x'); (await open('#home', S)).close(); return unread(S).length === 2 && [...S.values()].indexOf(a) >= 0; });
  await T('MF-51 no room for the copy: nothing is overwritten before the text was downloaded', async () => {
    const p = await open('#home', new Map([[KEY, cut]]), { room: cut.length + 20 }); p.theme('light'); if (p.S.get(KEY) !== cut || unread(p.S).length) return 'overwritten'; if (!/Not saved/.test(p.status())) return p.status();
    p.press('#notices [data-action="unread-download"]'); const got = JSON.parse(p.down[0].text).data[KEY] === cut; p.o.room = 0; p.theme('dark'); p.theme('light'); const r = p.rec(); p.close(); return got && r.settings.theme === 'light' || J([got, r]); });
  await T('MF-51 a record another window stored that cannot be read: this page keeps its own, and the text is kept', async () => { const p = await open('#lesson/cia-and-risk', new Map([[KEY, record()]])); p.S.set(KEY, cut); p.w.dispatchEvent(new p.w.StorageEvent('storage', { key: KEY, newValue: cut })); const ok = p.q('textarea[data-notes]').value === 'MY OLD NOTE' && unread(p.S).length === 1; p.close(); return ok || 'lost'; });
  await T('MF-51 a browser that refuses even to read its storage says so', async () => { const p = await open('#home', null, { blind: true }); const b = p.bar(); p.close(); return /does not let the course read/.test(b) || b; });
  await T('MF-51 a kept record can be removed, and the focus is not lost', async () => { const p = await open('#progress', new Map([[KEY, cut]])); p.press('[data-action="unread-drop"]'); const ok = !unread(p.S).length && !p.q('#unread-records') && p.d.activeElement !== p.d.body && p.w.asked.length === 1; p.close(); return ok || 'no'; });
  await T('MF-51 a normal record gives no message and no copy', async () => { const p = await open('#home', new Map([[KEY, record()]])); p.theme('light'); const ok = p.bar() === '' && !unread(p.S).length && p.rec().lessons['cia-and-risk'].notes === 'MY OLD NOTE'; p.close(); return ok; });
  // ---- a record from a newer copy (MF-38)
  const more = { lessons: { 'cia-and-risk': { read: true }, 'lesson-from-next-year': { notes: 'NEXT YEAR' } }, journal: 'JOURNAL' };
  await T('MF-38 unknown parts stay after a theme change and a reload, are in the export, and the page lists them', async () => {
    const S = new Map([[KEY, record(more)]]); let p = await open('#progress', S); p.theme('light'); p.press('#content [data-action="export"]'); const a = p.down[0].text; p.close(); p = await open('#progress', S); const card = p.q('#more-parts'); p.press('#content [data-action="export"]'); const b = p.down[0].text; p.press('[data-action="more-download"]'); const c = p.down[1].text; p.close();
    return [a, b, c].every(x => /NEXT YEAR/.test(x) && /JOURNAL/.test(x)) && !!card && /lesson-from-next-year/.test(card.textContent) || J([a, b, !!card]); });
  const newer = () => new Map([[KEY, record()], [LATE, J({ by: { r: 99, name: 'Release 99' }, old: ['read|cia-and-risk'], r: {} })]]);
  await T('MF-38 a record from a newer release: a message that stays, nothing is written, Export is there', async () => { const S = newer(), was = S.get(KEY), p = await open('#lesson/cia-and-risk', S); const b = p.bar(); p.type(p.q('textarea[data-notes]'), 'typed in the old copy'); p.theme('light'); const ok = S.get(KEY) === was && /Release 99/.test(b) && /Not saved/.test(p.status()) && !!p.q('#notices [data-action="export"]'); p.close(); return ok || b + p.status(); });
  await T('MF-38 the learner may change it here all the same; the next page asks again', async () => { const S = newer(); let p = await open('#lesson/cia-and-risk', S); p.press('[data-action="change-anyway"]'); p.type(p.q('textarea[data-notes]'), 'typed here'); const saved = p.rec().lessons['cia-and-risk'].notes === 'typed here' && p.w.asked.length === 1; p.close(); p = await open('#home', S); const again = /Release 99/.test(p.bar()); p.close(); return saved && again || J([saved, again]); });
  await T('MF-38 Clear removes every part of the record', async () => { const p = await open('#progress', new Map([[KEY, record(more)]])); p.theme('light'); p.press('[data-action="reset"]'); const left = [...p.S.keys()].filter(k => /progress-v4/.test(k)); p.close(); return !left.length || left.join(); });
  // ---- errors look like errors and stay (MF-53)
  await T('MF-53 a refused save: in words, in its own class, no timer, a close button, and a bar with Export that stays until saving works', async () => {
    const p = await open('#lesson/cia-and-risk', new Map([[KEY, record()]])); p.o.refuse = true; p.type(p.q('textarea[data-notes]'), 'lost?'); const st = p.q('#status'), bad = /^Error: /.test(st.textContent) && st.classList.contains('bad'), x = p.q('#status .say-close'), name = x && x.getAttribute('aria-label');
    await p.go('#home'); const stays = /refuses to save/.test(p.bar()) && !!p.q('#notices [data-action="export"]'); p.press('#notices [data-action="export"]'); const has = /lost\?/.test(p.down[0].text); p.o.refuse = false; p.theme('light'); const over = p.bar() === '' ; p.close(); return bad && /Close/.test(name) && stays && has && over || J([bad, name, stays, has, over]); });
  await T('MF-53 Start over in a table says "cleared" only when it was stored', async () => { const p = await open('#lesson/cia-and-risk', new Map([[KEY, record()]])); const c = p.q('.tbl [data-cell]'); c.textContent = 'x'; c.dispatchEvent(new p.w.Event('input', { bubbles: true })); p.o.refuse = true; p.press('[data-action="tbl-reset"]'); const s = p.status(); p.close(); return !/cleared/.test(s) && /refused/.test(s) || s; });
  // ---- import (MF-1506)
  const pick = async (p, text) => { const inp = p.q('input[data-action="import"]'); Object.defineProperty(inp, 'files', { configurable: true, value: [new p.w.File([text], 'x.json')] }); inp.dispatchEvent(new p.w.Event('change', { bubbles: true })); await wait(60); return p.status(); };
  await T('MF-1506 an empty, a cut-off, a newer, an old and a foreign file are told apart; a file with nothing in it is not "imported"', async () => { const p = await open('#progress', new Map([[KEY, record()]])); const s = []; for (const x of ['', cut, five, '{"version":2}', '[]', J({ version: 4, lessons: {} })]) s.push(await pick(p, x)); const same = p.rec().lessons['cia-and-risk'].notes === 'MY OLD NOTE'; p.close(); return same && /empty/.test(s[0]) && /damaged/.test(s[1]) && /newer/.test(s[2]) && /old app/.test(s[3]) && /not a progress file/.test(s[4]) && /Nothing in that file/.test(s[5]) && s.every(x => /^Error: /.test(x)) || J(s); });
  await T('MF-1506 parts of a file that this copy does not know are named and kept', async () => { const p = await open('#progress', new Map()); const s = await pick(p, record(more)); const ok = /does not know 2 parts/.test(s) && !!p.q('#more-parts'); p.close(); return ok || s; });
  // ---- the noscript link (Start_Here.html)
  await T('noscript: the link leads to the course map inside the course folder', async () => { const t = require('fs').readFileSync(root + '/Start_Here.html', 'utf8'), base = /<base href="([^"]+)"/.exec(t)[1], to = /<noscript>.*?href="([^"]+)"/s.exec(t)[1]; const f = require('path').resolve(root, base, to); return f.indexOf(root) === 0 && require('fs').existsSync(f) || f; });
  // NEXT-BLOCK
  console.log(R.filter(x => x[1]).length + ' of ' + R.length + ' pass');
  page.end(R);
  setTimeout(() => process.exit(), 50);
})().catch(e => page.fatal('FATAL ' + e.stack));
