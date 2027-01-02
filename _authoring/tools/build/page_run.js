// Shared by app_dom_smoke.js and app_tables_dom_smoke.js (MF-1714): the course folder, the PC report, the exit code.
const fs = require('fs'), path = require('path');
const { ResourceLoader } = require('jsdom');
const FIXTURE = path.join(__dirname, 'fixtures', 'pc-readiness.js');

// The course folder: the first argument, or the course this file belongs to.
exports.root = path.resolve(process.argv[2] || path.join(__dirname, '..', '..', '..'));

// App/Local/pc-readiness.js comes from the launcher's scan of this PC and is not in git. When it is there, the page
// loads it. When it is not, the page gets the fixture in its place, and nothing is written into the App folder.
class Loader extends ResourceLoader {
  // jsdom puts a file together chunk by chunk, which takes about 8 seconds for the course data. Read in one piece it takes none.
  _readFile(file) { const p = fs.promises.readFile(file); p.abort = () => {}; return p; }
  fetch(url, options) {
    const real = path.join(exports.root, 'App', 'Local', 'pc-readiness.js');
    if (/^file:.*\/App\/Local\/pc-readiness\.js$/.test(url) && !fs.existsSync(real)) return this._readFile(FIXTURE);
    return super.fetch(url, options);
  }
}
exports.resources = new Loader();

// The exit code is 0 only when the script reached its end, every check passed and no page error came in, late ones
// included. A script that stops halfway without an error (Node then exits with 0 by itself) fails too.
let ended = false, failed = [];
exports.guard = errs => process.on('exit', code => {
  const why = failed.map(n => 'check failed: ' + n).concat(errs.map(e => 'page error: ' + e));
  if (!ended) why.push('the script stopped before its last check');
  if (!why.length && !code) return;
  process.exitCode = code || 1;
  console.error(path.basename(process.argv[1]) + ' FAILED\n' + why.slice(0, 20).map(x => '  ' + x).join('\n'));
});
// results: [[name, passed], ...]
exports.end = results => { ended = true; failed = results.filter(r => !r[1]).map(r => r[0]); if (!results.length) failed.push('no check ran'); };
// Prints the fatal error and stops: an open page would keep Node running.
exports.fatal = text => process.stdout.write(text + '\n', () => process.exit(1));
