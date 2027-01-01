// Real-DOM test of the fill-in tables (November 17, 2026).
// Run by test_all.py (step 8, "page"). By itself: npm ci in this folder once (it installs the pinned jsdom), then
// node app_tables_dom_smoke.js ["<course root>"]. The exit code is 1 when a check fails, the page reports an error, or the script
// stops before its end (page_run.js).
const { JSDOM, VirtualConsole } = require('jsdom');
const page = require('./page_run');
const root = page.root, errs = [], R = [];
page.guard(errs);
const vc = new VirtualConsole(); vc.on('jsdomError', e => errs.push(String(e.message || e))); vc.on('error', e => errs.push('console.error: ' + e));
const ok = (n, c) => R.push((c ? 'PASS ' : 'FAIL ') + n);
(async () => {
  const m = new Map();
  const dom = await JSDOM.fromFile(root + '/Start_Here.html', { runScripts: 'dangerously', resources: page.resources, virtualConsole: vc, url: 'file://' + root + '/Start_Here.html',
    beforeParse(w) { Object.defineProperty(w, 'localStorage', { value: { getItem: k => m.has(k) ? m.get(k) : null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k) } }); w.scrollTo = () => {}; w.Element.prototype.scrollIntoView = () => {}; w.confirm = () => true; } });
  const w = dom.window, d = w.document;
  await new Promise(r => w.addEventListener('load', r));
  const nav = async h => { w.location.hash = h; await new Promise(r => setTimeout(r, 300)); };
  const prog = () => { const k = [...m.keys()].find(x => /progress/.test(x)); return k ? JSON.parse(m.get(k)) : null; };
  await nav('#lesson/cia-and-risk');
  const wraps = d.querySelectorAll('.tbl'), allTables = d.querySelectorAll('table');
  ok('lesson 1.1: ' + wraps.length + ' editable of ' + allTables.length + ' tables (only the fill-in one)', wraps.length === 1 && allTables.length > 1 && !d.querySelector('[data-action="tbl-edit"]'));
  const locked = [...allTables].filter(t => !t.closest('.tbl'));
  ok('locked tables have no editable cell', locked.every(t => !t.querySelector('[contenteditable]')));
  const id = wraps[0].getAttribute('data-tbl');
  const w0 = () => [...d.querySelectorAll('.tbl')].find(x => x.getAttribute('data-tbl') === id);
  const cells = w0().querySelectorAll('[data-cell]');
  ok('fill-in table is editable without clicking anything (' + cells.length + ' cells)', cells.length > 0 && cells[0].getAttribute('contenteditable') === 'true');
  cells[0].textContent = 'my value'; cells[0].dispatchEvent(new w.Event('input', { bubbles: true }));
  const p1 = prog(), t1 = p1 && p1.lessons['cia-and-risk'] && p1.lessons['cia-and-risk'].tables;
  ok('typing saves to the browser', !!t1 && t1[id.split('|').pop()].r[0][0] === 'my value');
  const rows0 = t1[id.split('|').pop()].r.length;
  w0().querySelector('[data-action="tbl-add"]').click();
  ok('Add row adds a row', prog().lessons['cia-and-risk'].tables[id.split('|').pop()].r.length === rows0 + 1 && w0().querySelectorAll('tbody tr').length === rows0 + 1);
  w0().querySelector('[data-action="tbl-del"]').click();
  ok('Remove last row removes it', prog().lessons['cia-and-risk'].tables[id.split('|').pop()].r.length === rows0);
  await nav('#home'); await nav('#lesson/cia-and-risk');
  ok('entries are still there after leaving and coming back', w0().querySelector('[data-cell]').textContent === 'my value');
  ok('no Copy table button', !w0().querySelector('[data-action="tbl-copy"]'));
  await nav('#module/1');
  const mw = d.getElementById('my-work');
  ok('module page My work shows the entry', !!mw && mw.textContent.indexOf('my value') >= 0);
  await nav('#lesson/cia-and-risk');
  w0().querySelector('[data-action="tbl-reset"]').click();
  ok('Start over clears your entries and shows the empty fill-in table again', !(prog().lessons['cia-and-risk'] || {}).tables && w0().querySelector('[data-cell]').textContent.indexOf('my value') < 0);
  await nav('#mission/1');
  ok('Mission 1 shows ' + d.querySelectorAll('.tbl').length + ' fill-in table (its lab record)', d.querySelectorAll('.tbl').length === 1);
  const boxes = d.querySelectorAll('[data-handin]');
  ok('Mission 1 shows ' + boxes.length + ' hand-in boxes after What to hand in', boxes.length === 5 && !!d.getElementById('my-handin'));
  boxes[3].value = 'Built an isolated guest.'; boxes[3].dispatchEvent(new w.Event('input', { bubbles: true }));
  ok('typing in a hand-in box saves it', prog().modules['1'].handin['3'] === 'Built an isolated guest.');
  await nav('#home'); await nav('#mission/1');
  ok('hand-in text is still there after coming back', d.querySelectorAll('[data-handin]')[3].value === 'Built an isolated guest.');
  await nav('#module/1');
  ok('module page My work shows the hand-in', d.getElementById('my-work').textContent.indexOf('Built an isolated guest.') >= 0);
  console.log(R.join('\n')); console.log('errors:', errs.slice(0, 5));
  page.end(R.map(x => [x.slice(5), x.startsWith('PASS ')]));
  w.close();
})().catch(e => page.fatal(R.concat('FATAL ' + e.stack).join('\n')));
