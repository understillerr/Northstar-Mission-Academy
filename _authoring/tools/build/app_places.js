// The places saved work hangs on (MF-48, December 31, 2026). The app stores a hand-in box, a table, a write-up step and a
// rubric line by its number, and a lesson's work by the lesson's name. When one of them moves, disappears or is renamed,
// a learner's text stands under the wrong heading or is dropped. This compares the course with the committed list
// _authoring/build/saved_places.json and fails on every difference.
// Check:  node app_places.js <course root>
// Accept: node app_places.js <course root> --write "why, and what happens to work saved under the old place"
//         The note is required when something moved or went away, and stays in the list. New places at the end need none.
// Check questions are not in the list: their answers are stored under the question's own text (questionsOf in app.js).
const fs = require('fs'), path = require('path'), vm = require('vm');
function places(root) {
  const ctx = { console }; vm.createContext(ctx);
  for (const f of ['App/academy-data.js', 'App/course-v3.js', 'App/app.js']) vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
  vm.runInContext('this.A = ACADEMY; this.C = COURSE_V3;', ctx);
  const App = ctx.NorthstarApp, idx = App.buildIndex(ctx.C, ctx.A), out = {};
  const tables = doc => {   // fill-in tables by their number among all tables of the page
    const t = {}; (ctx.A.docs[doc].html.match(/<table>[\s\S]*?<\/table>/g) || []).forEach((x, k) => { if (App.isFillIn(x)) t[k] = App.tableHeader(x).join(' | '); }); return t; };
  const put = (name, o) => { for (const k of Object.keys(o)) out[name + ', ' + k] = o[k]; };
  const numbered = (word, list) => Object.fromEntries(list.map((x, i) => [word + ' ' + (i + 1), x]));
  const tableNames = t => Object.fromEntries(Object.keys(t).map(k => ['table ' + (Number(k) + 1), t[k]]));
  for (const l of idx.lessons) { out['lesson ' + l.slug] = 'a lesson'; if (l.doc) put('lesson ' + l.slug, tableNames(tables(l.doc))); }
  const steps = m => App.writeupFields(idx, m).reduce((a, g) => a.concat(g.fields), []).filter(f => /^(step|rubric)\d/.test(f.key));
  const writeup = (name, m) => { for (const f of steps(m)) out[name + ', write-up ' + f.key] = f.key.startsWith('step') ? f.step : f.label; };
  for (const m of idx.modules) {
    out['module ' + m.number] = m.title;
    if (!m.mission.doc) continue;
    put('mission ' + m.number, numbered('hand-in box', App.handinItems(ctx.A.docs[m.mission.doc].text).map(x => x.label)));
    put('mission ' + m.number, tableNames(tables(m.mission.doc))); writeup('mission ' + m.number, m);
  }
  for (const c of idx.capstones) { out['capstone ' + c.cap] = c.title; writeup('capstone ' + c.cap, c); }
  for (const c of ctx.C.cases || []) out['case ' + c.id] = 'an unguided case';   // its answers are stored by this name
  for (const c of ctx.C.checkpoints || []) out['checkpoint ' + c.number] = 'after Module ' + c.after;   // its score is stored by number
  return out;
}
function compare(old, now) { // { bad: moved, renamed or gone; added: new places }
  const bad = [], added = [];
  for (const k of Object.keys(old)) if (now[k] !== old[k]) bad.push(k + ': was "' + old[k] + '", now ' + (k in now ? '"' + now[k] + '"' : 'gone'));
  for (const k of Object.keys(now)) if (!(k in old)) added.push(k + ': "' + now[k] + '"');
  return { bad, added };
}
if (require.main === module) {
  const root = process.argv[2], write = process.argv[3] === '--write', note = (process.argv[4] || '').trim();
  const file = path.join(root, '_authoring', 'build', 'saved_places.json');
  const old = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : { notes: [], places: {} };
  const now = places(root), d = compare(old.places, now);
  if (write) {
    if (d.bad.length && note.length < 10) { console.log('A place moved or went away. Say why:\n' + d.bad.join('\n')); process.exit(1); }
    if (note) old.notes.push({ date: new Date().toISOString().slice(0, 10), note, changed: d.bad });
    fs.writeFileSync(file, JSON.stringify({ about: 'Written by tools/build/app_places.js, which explains it. Do not edit places by hand.', notes: old.notes, places: now }, null, 1) + '\n');
    console.log('written: ' + Object.keys(now).length + ' places'); process.exit(0);
  }
  if (d.bad.length) console.log('SAVED WORK WOULD MOVE OR BE LOST. Put the place back, add new items at the end, or accept with --write "why":\n' + d.bad.join('\n'));
  if (d.added.length) console.log('New places that are not in the list yet. Run with --write:\n' + d.added.join('\n'));
  if (!d.bad.length && !d.added.length) console.log('PLACES OK: ' + Object.keys(now).length + ' places, all where they were');
  process.exit(d.bad.length || d.added.length ? 1 : 0);
}
module.exports = { places, compare };
