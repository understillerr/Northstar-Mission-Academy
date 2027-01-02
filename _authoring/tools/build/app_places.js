// The places saved work hangs on (MF-48, December 31, 2026). The app stores a hand-in box, a table, a write-up step and a
// rubric line by its number, and a lesson's work by the lesson's name. When one of them moves, disappears or is renamed,
// a learner's text stands under the wrong heading or is dropped. This compares the course with the committed list
// _authoring/build/saved_places.json and fails on every difference.
// Check:  node app_places.js <course root>
// Accept: node app_places.js <course root> --write "why" [--keep "<place>"] [--gone "<place>"] [--lesson old-name=new-name] [--case old=new]
//         The note is required when something moved or went away, and stays in the list. New places at the end need none.
//         A place whose words are found again in the same Mission, lesson or capstone is a move: the app then takes the
//         learner's text along (movePlaces in app.js; build.py puts the moves into course-v3.js). What cannot be found again
//         must be named: --keep when only its wording changed (the text stays), --gone when it was taken out (the text is then
//         listed on Progress & backup), --lesson for a renamed lesson, --case for a renamed case. Each flag may be given more than once. Build after it.
// Check questions are not in the list: their answers are stored under the question's own text (questionsOf in app.js).
const fs = require('fs'), path = require('path'), vm = require('vm');
function places(root) {
  const ctx = { console }; vm.createContext(ctx);
  for (const f of ['App/academy-data.js', 'App/course-v3.js', 'App/app.js']) vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
  vm.runInContext('this.A = ACADEMY; this.C = COURSE_V3;', ctx);
  return placesOf(ctx.NorthstarApp, ctx.A, ctx.C);
}
function placesOf(App, A, C) {
  const idx = App.buildIndex(C, A), out = {};
  const tables = doc => {   // fill-in tables by their number among all tables of the page
    const t = {}; (A.docs[doc].html.match(/<table>[\s\S]*?<\/table>/g) || []).forEach((x, k) => { if (App.isFillIn(x)) t[k] = App.tableHeader(x).join(' | '); }); return t; };
  const put = (name, o) => { for (const k of Object.keys(o)) out[name + ', ' + k] = o[k]; };
  const numbered = (word, list) => Object.fromEntries(list.map((x, i) => [word + ' ' + (i + 1), x]));
  const tableNames = t => Object.fromEntries(Object.keys(t).map(k => ['table ' + (Number(k) + 1), t[k]]));
  for (const l of idx.lessons) { out['lesson ' + l.slug] = 'a lesson'; if (l.doc) put('lesson ' + l.slug, tableNames(tables(l.doc))); }
  const steps = m => App.writeupFields(idx, m).reduce((a, g) => a.concat(g.fields), []).filter(f => /^(step|rubric)\d/.test(f.key));
  const writeup = (name, m) => { for (const f of steps(m)) out[name + ', write-up ' + f.key] = f.key.startsWith('step') ? f.step : f.label; };
  for (const m of idx.modules) {
    out['module ' + m.number] = m.title;
    if (!m.mission.doc) continue;
    put('mission ' + m.number, numbered('hand-in box', App.handinItems(A.docs[m.mission.doc].text).map(x => x.label)));
    put('mission ' + m.number, tableNames(tables(m.mission.doc))); writeup('mission ' + m.number, m);
  }
  for (const c of idx.capstones) { out['capstone ' + c.cap] = c.title; writeup('capstone ' + c.cap, c); }
  for (const c of C.cases || []) out['case ' + c.id] = 'an unguided case';   // its answers are stored by this name
  for (const c of C.checkpoints || []) out['checkpoint ' + c.number] = 'after Module ' + c.after;   // its score is stored by number
  return out;
}
function compare(old, now) { // { bad: moved, renamed or gone; added: new places }
  const bad = [], added = [];
  for (const k of Object.keys(old)) if (now[k] !== old[k]) bad.push(k + ': was "' + old[k] + '", now ' + (k in now ? '"' + now[k] + '"' : 'gone'));
  for (const k of Object.keys(now)) if (!(k in old)) added.push(k + ': "' + now[k] + '"');
  return { bad, added };
}
// The moves that take a learner's saved work from the old places to the new ones, as [{ from, to }]. to null: it is gone.
// opt: { keep: [places], gone: [places], lesson: { old: new }, case: { old: new } }. ask: places nobody can decide without one of these.
function makeMoves(old, now, opt) {
  const o = Object.assign({ keep: [], gone: [], lesson: {}, case: {} }, opt), moves = [], ask = [], ren = Object.keys(o.lesson);
  const was = {}, group = k => { const m = /^(.*), (hand-in box|table|write-up (?:step|rubric)) ?\d+$/.exec(k); return m ? m[1] + ', ' + m[2] : k; };
  for (const a of ren) { if (!('lesson ' + a in old) || !('lesson ' + o.lesson[a] in now)) ask.push('lesson ' + a + ' to ' + o.lesson[a] + ': no such rename'); else moves.push({ from: 'lesson ' + a, to: 'lesson ' + o.lesson[a] }); }
  for (const a of Object.keys(o.case)) { if (!('case ' + a in old) || !('case ' + o.case[a] in now)) ask.push('case ' + a + ' to ' + o.case[a] + ': no such rename'); else { moves.push({ from: 'case ' + a, to: 'case ' + o.case[a] }); o.keep = o.keep.concat('case ' + a); } }
  for (const k of Object.keys(old)) { const m = /^lesson ([^,]+)(.*)$/.exec(k); was[m && ren.includes(m[1]) ? 'lesson ' + o.lesson[m[1]] + m[2] : k] = old[k]; } // in the new lesson names
  for (const k of Object.keys(was)) {
    if (now[k] === was[k] || o.keep.includes(k)) continue;
    if (o.gone.includes(k)) { moves.push({ from: k, to: null }); continue; }
    const same = Object.keys(now).filter(x => group(x) === group(k) && now[x] === was[k]), twins = Object.keys(was).filter(x => group(x) === group(k) && was[x] === was[k]);
    if (group(k) !== k && same.length === 1 && twins.length === 1) moves.push({ from: k, to: same[0] }); else ask.push(k + ': "' + was[k] + '"');
  }
  return { moves, ask };
}
if (require.main === module) {
  const root = process.argv[2], write = process.argv[3] === '--write', note = (process.argv[4] || '').trim();
  const opt = { keep: [], gone: [], lesson: {}, case: {} };
  for (let i = 5; i < process.argv.length; i += 2) { const f = process.argv[i], v = process.argv[i + 1] || ''; if (f === '--keep') opt.keep.push(v); else if (f === '--gone') opt.gone.push(v); else if (f === '--lesson' && v.includes('=')) opt.lesson[v.split('=')[0]] = v.split('=')[1]; else if (f === '--case' && v.includes('=')) opt.case[v.split('=')[0]] = v.split('=')[1]; else { console.log('Not understood: ' + f + ' ' + v); process.exit(1); } }
  const file = path.join(root, '_authoring', 'build', 'saved_places.json');
  const old = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : { notes: [], places: {} };
  const now = places(root), d = compare(old.places, now);
  if (write) {
    if (d.bad.length && note.length < 10) { console.log('A place moved or went away. Say why:\n' + d.bad.join('\n')); process.exit(1); }
    const mv = makeMoves(old.places, now, opt), n = Math.max(0, ...(old.moves || []).map(x => x.n)) + 1;
    if (mv.ask.length) { console.log('Say for each of these what happens to saved work (--keep, --gone, --lesson or --case):\n' + mv.ask.join('\n')); process.exit(1); }
    if (mv.moves.length) old.moves = (old.moves || []).concat(mv.moves.map(x => ({ n, from: x.from, to: x.to })));
    if (note) old.notes.push({ date: new Date().toISOString().slice(0, 10), note, changed: d.bad });
    fs.writeFileSync(file, JSON.stringify({ about: 'Written by tools/build/app_places.js, which explains it. Do not edit places by hand.', notes: old.notes, moves: old.moves || [], places: now }, null, 1) + '\n');
    console.log('written: ' + Object.keys(now).length + ' places, ' + mv.moves.length + ' moves' + (mv.moves.length ? '. Now run build.py' : '')); process.exit(0);
  }
  if (d.bad.length) console.log('SAVED WORK WOULD MOVE OR BE LOST. Put the place back, add new items at the end, or accept with --write "why":\n' + d.bad.join('\n'));
  if (d.added.length) console.log('New places that are not in the list yet. Run with --write:\n' + d.added.join('\n'));
  if (!d.bad.length && !d.added.length) console.log('PLACES OK: ' + Object.keys(now).length + ' places, all where they were');
  process.exit(d.bad.length || d.added.length ? 1 : 0);
}
module.exports = { places, placesOf, compare, makeMoves };
