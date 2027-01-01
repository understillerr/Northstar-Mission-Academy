// What may leave the course in a portfolio export (MF-122 to MF-125): node app_export_check.js [course folder]
//   1. the list of lines: each that must be found, at its level, and each that must stay silent
//   2. Replace leaves nothing of the secret or the name behind
//   3. the course's own lab output rarely meets "Must fix"; one line of 1 MB does not stop the page
//   4. an untouched write-up exports no text of the course in the learner's name
//   5. every file of a folder is checked, blocked or named as not read
// Every key, password, name and address in this file is made up. Three token forms are written in two pieces, so that GitHub's own scan does not stop a push.
const fs = require('fs'), vm = require('vm'), path = require('path');
const root = path.resolve(process.argv[2] || path.join(__dirname, '..', '..', '..'));
const ctx = { console: console, TextDecoder: TextDecoder }; vm.createContext(ctx);
for (const f of ['App/academy-data.js', 'App/course-v3.js', 'App/app.js']) vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
vm.runInContext('this.__A = ACADEMY; this.__C = COURSE_V3;', ctx);
const App = ctx.NorthstarApp, idx = App.buildIndex(ctx.__C, ctx.__A), E = App.emptyProgress();
const results = [], noise = n => Buffer.from(Array.from({ length: n }, (_, i) => (i * 73 + (i >> 3) * 31) & 255));
function ok(name, pass) { results.push(pass); console.log((pass ? 'PASS ' : 'FAIL ') + name.replace(/\n/g, '\\n')); }
const replaceAll = (t, words) => { // presses every Replace button, as the page does
  const m = idx.byModule['3'];
  let p = App.setWriteupField(E, '3', 'learned', t);
  for (let i = 0; i < 20; i++) {
    const x = App.scrubWriteup(idx, p, m, words).filter(y => y.fix !== null)[0];
    if (!x) break;
    p = App.fixWriteupFinding(idx, p, m, 'learned', x.match, x.fix, words);
  }
  return App.writeupValue(idx, p, m, 'learned');
};

// ------------------------------------------------------------------ 1 and 2. the lines
const BLOCK = ['DB_PASSWORD=Winter2026!', 'export PGPASSWORD=hunter22', 'PGPASSWORD="a b c d"', 'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG', 'DB_PASSWORD=${DB_PASSWORD:-Winter2026!}',
    'net user jlee Winter2026! /add', 'net user "Jordan Lee" Winter2026!', 'curl -u admin:Winter2026! https://db01.lab.test', 'curl -sk -u "admin:Winter2026!" https://db01', 'curl --user=admin:hunter22 http://x',
    'git clone https://sam:hunter22@git.example.com/x.git', 'postgres://app:hunter22@db01/bookings', 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0',
    'ConvertTo-SecureString "Winter2026!" -AsPlainText -Force', 'ConvertTo-SecureString -String \'Winter2026!\' -AsPlainText -Force', '-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBF', '"db_password": "Winter2026!"', "$password = 'os.getenv'",
    // the second reader's list, December 31, 2026
    'password=your-Summer2026', 'password=Your_Real_Pass_99', 'password=<Winter2026!', 'Password=Winter2026()', 'ConvertTo-SecureString -AsPlainText "Winter2026!" -Force', 'mount --password Winter2026!', 'DB_PASS=Winter2026!',
    'SECRET_KEY="a1b2c3d4e5"', '**Password:** Winter2026!', 'mysqldump -u root -pHunter22', 'net user /add jlee Winter2026!', 'net user jlee letmein /add', 'mysqladmin -phunter22 status',
    'ConvertTo-SecureString -AsPlainText:$true "Winter2026!"', 'ConvertTo-SecureString letmein -AsPlainText -Force', 'SMTP_PASS=hunter22', 'mount --password "Winter2026!"', 'secret = Winter2026()',
  // January 1, 2027
  'password: Winter2026!', 'password: letmein', 'password=Winter(2026)!', 'POSTGRES_PASSWORD: hunter22', 'MYSQL_PWD=hunter22', 'SharedAccessKey=abcd1234EFGH5678=', 'AccountKey=abcd1234EFGH5678==',
  'spring.datasource.password=hunter22', "CREATE USER app IDENTIFIED BY 'Winter2026!'", "ALTER USER app WITH PASSWORD 'Winter2026!'", 'PrivateKey = ' + 'A1b2'.repeat(10) + 'A1b=',
  'glpat-' + 'a1B2'.repeat(5), 'AIza' + 'a1B2c'.repeat(7), 'https://hooks.slack.com/services/T0000/B0000/abcdEFGH1234', 'Jane:1001:' + 'a1'.repeat(16) + ':' + 'b2'.repeat(16) + ':::',
  'redis://:hunter22@db01:6379', 'PASSWORD = "Winter2026!"  # lab', '{"password": "Winter2026!"}', "{'db': {'password': 'Winter2026!'}}", '"source": ["password = \\"Winter2026!\\"\\n"]'];
const HEADS = ['-----BEGIN OPENSSH PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----', '-----BEGIN PRIVATE KEY-----', '-----BEGIN ENCRYPTED PRIVATE KEY-----', '-----BEGIN PGP PRIVATE KEY BLOCK-----', '---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----'];
const KEYS = HEADS.map(h => h + '\nb3BlbnNzaC1r').concat(HEADS.map(h => '> ' + h + '\r\n> MIIEpAIBAAK\r\n'), HEADS.map(h => h + ' MIIEpAIBAAKCAQEA0123456789ab'), ['-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n', '-----BEGIN OpenVPN Static key V1-----\n' + 'a1b2c3d4'.repeat(4) + '\n', 'PuTTY-User-Key-File-3: ssh-ed25519', '{"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIE"}']);
// [line, kind, what must be gone after Replace (null: there is no Replace, only the warning)]
const LOOK = [
  ['C:\\Users\\Jane Doe\\Desktop', 'Your Windows user name', /Jane|Doe/], ['C:\\\\Users\\\\Jane Doe\\\\Desktop', 'Your Windows user name', /Jane|Doe/], ['C:/Users/jsmith/lab', 'Your Windows user name', /jsmith/],
  ['/mnt/c/Users/Jane Doe/lab', 'Your Windows user name', /Jane|Doe/], ['cd /mnt/c/Users/Jane\\ Doe/lab', 'Your Windows user name', /Jane|Doe/], ['/c/Users/jsmith/lab', 'Your Windows user name', /jsmith/],
  ['PS C:\\Users\\Jane Doe> whoami', 'Your Windows user name', /Jane|Doe/], ["C:\\Users\\Jane O'Brien\\x", 'Your Windows user name', /Jane|Brien/], ['c:\\users\\jsmith\\x', 'Your Windows user name', /jsmith/],
  ['\\\\FILESRV\\Users\\jsmith\\x', 'Your Windows user name', /jsmith/], ['"C:\\Users\\Jane Doe"', 'Your Windows user name', /Jane|Doe/],
  ['It lies in C:\\Users\\Jane Doe', 'Your Windows user name', null], ['C:\\Users\\Jane Doe is my folder', 'Your Windows user name', null],
  ['/home/jsmith/lab', 'Your user name in a path', /jsmith/], ['It is in /home/jsmith.', 'Your user name in a path', /jsmith/], ['/Users/jsmith/lab', 'Your user name in a path', /jsmith/],
  ['jsmith@DESKTOP-X:~$ ls', 'Your user and computer name', /jsmith|DESKTOP-X/], ['jsmith@DESKTOP-4F2K9QX:/mnt/c/lab$ ls', 'Your user and computer name', /jsmith|4F2K9QX/], ['[jsmith@homebox lab]$ ls', 'Your user and computer name', /jsmith|homebox/],
  ['DESKTOP-X\\jsmith', 'Your computer name', /DESKTOP-X|jsmith/], ['desktop-4f2k9qx\\jsmith', 'Your computer name', /4f2k9qx|jsmith/], ['Host Name: LAPTOP-7HG3K2LM', 'Your computer name', /7HG3K2LM/],
  ['desktop-4f2k9qx\\jane doe', 'Your computer name', null],
  ['Our router is 81.2.69.142.', 'Public IP address', /81\.2\.69/], ['81.2.69.142', 'Public IP address', /81\.2\.69/], ['2a02:8071:abcd:1200::1', 'Public IP address', /8071/], ['inet6 2a02:8071:abcd:1200:1:2:3:4/64', 'Public IP address', /8071/],
  ['call +49 170 1234567', 'Looks like a phone number', /1234567/], ['(212) 736-5000', 'Looks like a phone number', /5000/], ['212-736-5000', 'Looks like a phone number', /5000/], ['phone: 0170 1234567', 'Looks like a phone number', /1234567/],
  ['link/ether f4:5c:89:12:34:56', 'Hardware address', /12:34:56/], ['F4-5C-89-12-34-56', 'Hardware address', /12-34-56/], ['jane.doe@gmail.com', 'Email address', /jane/],
  ['DB_PASSWORD=FAKE-portal-db-0000', 'Looks like a password', /portal/], ['AKIAFAKE0000PORTFOL1', 'Cloud access key', /AKIA/], ['"password": "can reset the password of"', 'Looks like a password', /can reset/]];
const SILENT = ['password policy: minimum 14 characters', 'max_tokens=4096', 'password = $PASS', 'DB_PASSWORD=${DB_PASSWORD}', 'DB_PASSWORD=${DB_PASSWORD:?set it first}', 'DB_PASSWORD=${DB_PASSWORD:-}', 'password: [REDACTED]',
    'password = os.environ["DB_PASSWORD"]', "token = os.getenv('API_TOKEN')", 'password = getpass.getpass()', 'secret = get_secret(name)', '$password = Read-Host -AsSecureString', 'curl -u "$USER:$PASS" https://db01',
    'curl -s http://127.0.0.1:8000/login', 'net user jlee', 'net user jlee /delete', 'net user jlee *', 'https://$USER:$TOKEN@git.example.com', 'The Bearer token goes in the header', 'the password is required', 'http://localhost:8080/@me',
    'ConvertTo-SecureString $plain -AsPlainText -Force', 'token: ${{ secrets.GITHUB_TOKEN }}',
    'net user jlee | findstr Password', 'net user jlee > before.txt', 'net user jlee 2>&1', 'I ran net user jlee to check', 'id_token: missing', 'password = your-password-here', 'API_KEY=YOUR_API_KEY', 'password=<your password>',
    'use --password only in a lab', '**Password:** kept in the vault',
    'first-pass: quick triage', 'two-pass: slow', 'low_pass = 5000Hz', 'checks_pass: 1200', 'mount --password "$DB_PASS"', 'mount --password="$DB_PASS"', "mount --password '<password>'", 'secret = base64.b64decode(x)', 'token = sha256(data)',
    'token = sha256("data")', 'password = hash_password2(pw)', '**Password:** SHA-256 hashed', '**Password:** AES-256 encrypted', 'net user jlee\nUser name    jlee', 'I ran net user jlee. The account was active.', 'Use ConvertTo-SecureString with care',
  // January 1, 2027: code and output that only looks like a secret
  'Password:\nR1#ping 10.0.0.1', 'PWD=/home/learner', '(root) NOPASSWD: /usr/bin/vim', 'passwd: /usr/bin/passwd', 'passphrase: 2.09e+11', 'secret: (None, 3)', 'token : (True, 1)', 'api_key=REDACTED&project=x', 'reset_password=ALLOW',
  'passphrase = sys.argv[1].encode()', 'token=token)', "{'client_secret': secret}", 'secret = bytes(rng.randrange(256) for _ in range(9))', 'password = var.db_password', 'if password==stored:', 'automountServiceAccountToken: false}',
  'print("token    :", verify(tok, "x"))', 'echo "${NS_PORTAL_TOKEN:?set it}"', "token = 'TKN-%04d'", 'password_file: /run/secrets/db', 'secret: /run/secrets/db', 'net user /domain on a', 'http://127.0.0.1:21143@host',
  '$1$/avpfBJ1$<----hash', '-----BEGIN CERTIFICATE-----', '-----BEGIN PUBLIC KEY-----', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc lab',
  'Build 10.0.22631.4460', 'Linux 6.18.54.1-microsoft-standard-WSL2', 'Extension 2.5.29.37', '2001:db8::10', 'fe80::1%eth0', '[10/Oct/2026:13:55:36 +0000]', '2026:12:31', '198.51.100.7.', '192.0.2.1', '555-0142 and (212) 555-0100',
  '+2026-12-31 09:00:00 started', 'rtt +400.000150918', '08:00:27:12:34:56', '02:00:00:00:30:01', '00:15:5d:01:02:03', 'f4:5c:89:12:34:56:78:9a', '/home/learner/lab', '/home/analyst', 'C:\\Users\\<you>\\x', 'C:\\Users\\%USERNAME%\\x', 'C:\\Users\\learner\\x',
  'learner@lab:~$ ls', 'kali@kali:~$ ls', 'user@1000.service', 'a desktop-ready layout', 'https://example.com/home/index.html', 'src/home/page'];
// ---- the second list, January 1, 2027. Real files that passed as clean, and honest files that locked the export
const b64 = t => Buffer.from(t).toString('base64'), W26 = 'Winter2026!', JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9P';
const PEM64 = b64('-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA' + 'a1B2c3D4'.repeat(30)), PFX64 = Buffer.concat([Buffer.from([0x30, 0x82, 10, 0x61, 2, 1, 3, 0x30, 0x82, 10, 0x27]), Buffer.alloc(300, 0x5a)]).toString('base64');
const BLOCK2 = ['client-key-data: ' + PEM64, PEM64.replace(/(.{64})/g, '$1\n'), 'key.b64:\n' + PEM64.replace(/(.{76})/g, '$1\r\n'), '{"pfx":"' + PFX64 + '"}', '-----BEGIN RSA\nPRIVATE KEY-----\nMIIEpAIB', '-----BEGIN RSA PRIVATE\n KEY-----\nMIIEpAIB', '> -----BEGIN OPENSSH\n> PRIVATE KEY-----\n> b3BlbnNz',
  'AGE-SECRET-KEY-1' + 'Q'.repeat(58), 'SENDGRID=S' + 'G.aBcDeFgHiJkLmNoPqRsTuV.aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefg', 'vault login hvs.CAESIJabcdefghijklmnopqrstuvwxyz0123456789', 'pypi-AgEIcHlwaS5vcmcCJabcdefghijklmnopqrstuvwxyz',
  'h' + 'f_abcdefghijklmnopqrstuvwxyzABCDEFGH', 'ya29.a0AfH6SMBabcdefghijklmnopqrstuvwxyz', 'dckr_' + 'pat_abcdefghijklmnopqrstuvwxyz1'];
const BASIC = ['Authorization: Basic ' + b64('admin:' + W26), '"auths":{"x":{"auth":"' + b64('jdoe:' + W26) + '"}}', '_auth=' + b64('jdoe:' + W26), '{"name":"Authorization","value":"Basic ' + b64('admin:' + W26) + '"}'];
const GUESS = ['machine github.com login jdoe password hunter22', 'db01.corp.example:5432:app:jdoe:' + W26, 'psk="MyHomeWifi77"', 'psk=MyHomeWifi77', '<keyMaterial>MyHomeWifi77</keyMaterial>', '    Key Content            : MyHomeWifi77', 'pass: ' + W26, 'Wi-Fi pw: MyHomeWifi77',
  'password1=' + W26, 'password2: ' + W26, 'PASSWORDS=' + W26 + ',Summer2026!', 'Password for admin: ' + W26, 'Password (admin): ' + W26, 'Password is: ' + W26, 'Password - ' + W26, '<password>' + W26 + '</password>', '| Password | ' + W26 + ' |',
  '<add key="Password" value="' + W26 + '"/>', 'secret_key_base: abcdef1234567890', 'Passwort: ' + W26, 'openssl rsa -in k -passin pass:' + W26, 'net user jlee ' + W26 + ' /add', 'https://joe:' + W26 + '@git.example.com/x'];
const LOOK2 = ['jwt: ' + JWT, 'Cookie: auth=' + JWT, 'Cookie: sessionid=38afes7a8f8b9c2d3e4f5a6b7c8d9e0f', '.example.net\tTRUE\t/\tTRUE\t1799999999\tSID\tg.a000abcdEFGH1234567890ijklmnop', 'https://x.blob.core.windows.net/c/f?sv=2022-11-02&sig=abcdEFGH1234567890abcdEFGH1234567890abcdE%3D&se=2027',
  ('MIIEpAIBAAKCAQEA' + 'a1B2c3D4'.repeat(6) + '\n').replace(/^MIIE/, 'x1Yz').repeat(6), 'password:\n  ' + W26, '  password: |\n    ' + W26, 'password =\n"' + W26 + '"', 'aws configure set aws_secret_access_key wJalrXUtnFEMI/K7MDENG/bPxRfiCYzzzzzzzz',
  'echo ' + W26 + ' | sudo -S apt update', 'echo "' + W26 + '" | docker login -u jd --password-stdin', 'docker login -u jd -p ' + W26 + ' reg', 'smbclient //srv/share -U jdoe%' + W26, 'xfreerdp /u:jdoe /p:' + W26 + ' /v:10.0.0.5', 'sudo useradd -p ' + W26 + ' joe',
  'net use Z: \\\\srv\\s /user:jdoe ' + W26, 'sqlcmd -S db -U sa -P ' + W26, 'unzip -P ' + W26 + ' a.zip', 'echo "joe:' + W26 + '" | sudo chpasswd', 'requirepass ' + W26, 'passwords: [' + W26 + ']',
  // looks like program text or a placeholder, and holds a digit or a ! all the same
  'password=config.Hunter22', 'password=self.Winter2026', 'password=removed-' + W26, 'password=(Winter!)', 'password=Secret(now)'];
const HONEST = ['permissions:\n  id-token: write', 'id-token: read', 'token = r.json()["access_token"]', 'token = response.json()["access_token"]', 'password = f.read().strip()', 'token = m.group(1)', '$password = $args[0]', 'token = form.csrf_token', 'const token = await getToken();',
  'token: string;', '  "password": "string"', 'secret: db-credentials', 'secret: portal-db', 'password: !vault |', 'password: !ENV', 'password=undefined', 'password: unknown', 'DB_PASSWORD=changeme', 'DB_PASSWORD=change-me', 'DB_PASSWORD=CHANGEME', 'DB_PASSWORD=example',
  'PWD: C:\\Users\\learner', 'password: default', 'password: hidden', 'password: weak', 'password = user.password', 'token: 9/10', 'Bearer YOUR_TOKEN_HERE_123', 'id_token: eyJ[...]', 'password: admin', 'Password: `pwgen 20`', 'mysql -P 3306 -pdb', 'mysql (see -page)', 'password: same as user name'];
HONEST.push('I set `DB_PASSWORD=correct-horse`.', '`TOKEN=abc`)', 'the log says `api_key=REDACTED`.', '- **Elevated token: No**', '`Token: Yes`.', '`automountServiceAccountToken: false`:', 'password: 401`.', 'secrets: 403.', 'secrets: Generate them with a tool', "'secrets': secrets_out", 'DB_PASSWORD=%s\\n',
  'passphrase: exit', 'API_KEY:Ljava/lang/String', 'password=Lab-pass-1', 'password=blue-kettle-42', 'api_key=lab-demo-key-0000&project=arctic', 'REPORTS_TOKEN=nsr_lab_9b2e71c04d', 'curl -sk -u admin:admin https://127.0.0.1:55000', 'https://web-deploy:nsgit_lab_4f1d2c8e9a@git.lab.test/x');
const WRONG_FIX = /^(token|password|const token) = \S*\[REDACTED\]/;
const names = l => l.filter(x => x.level !== 'info').map(x => x.level + ':' + x.kind);
BLOCK.concat(KEYS).forEach(t => ok('blocks: ' + t, App.scrubDeep(t).some(x => x.level === 'block')));
BLOCK.forEach(t => { if (!/\\"|PRIVATE KEY/.test(t)) ok('Replace leaves nothing to block: ' + t, !App.scrubDeep(replaceAll(t)).some(x => x.level === 'block') && !/hunter22|Winter2026/i.test(replaceAll(t))); });
BLOCK2.concat(BASIC, GUESS).forEach(t => ok('blocks (second list): ' + t.slice(0, 90), App.scrubDeep(t).some(x => x.level === 'block')));
BLOCK2.slice(8).concat(BASIC, GUESS).forEach(t => ok('Replace leaves nothing to block (second list): ' + t.slice(0, 90), /^PASSWORDS=/.test(t) || (v => !App.scrubDeep(v).some(x => x.level === 'block') && !/hunter22|Winter2026|MyHomeWifi/i.test(v))(replaceAll(t))));
ok('a password in inline code blocks, and Replace keeps the code marks', App.scrubDeep('I set `DB_PASSWORD=Winter2026!`.').some(x => x.level === 'block') && replaceAll('I set `DB_PASSWORD=Winter2026!`.') === 'I set `DB_PASSWORD=[REDACTED]`.' && App.scrubDeep('password=Win`ter2026!').some(x => x.level === 'block'));
GUESS.forEach(t => ok('only looks like a password, so the learner can say no: ' + t, App.scrubText(t).filter(x => x.level === 'block').every(x => App.passId(x) !== '')));
KEYS.concat(BLOCK2, 'glpat-' + 'a1B2'.repeat(5), 'AKIA' + 'Z9X8'.repeat(4)).forEach(t => ok('no way past it: ' + t.slice(0, 70), (l => l.length > 0 && l.some(x => App.passId(x) === ''))(App.scrubText(t).filter(x => x.level === 'block'))));
ok('no way past an own word', App.scrubText('by Jane Doe', 'Jane Doe').every(x => App.passId(x) === ''));
// ---- the third list, January 1, 2027. made: 1 a button of its own words, 2 also the sentence about cracking, 0 the plain button, null no button
const S22 = 'vG3xQ1zT8kLm0PaBcDeFgH', K40 = 'aB3dE5fG7h'.repeat(4), G3 = '12345678-9abc-4def-8123-456789abcdef', HEX = 'a1b2c3d4'.repeat(8), B43 = 'A1b2'.repeat(10) + 'A1b=';
const THIRD = [['admin:$apr1$q8Zb1x2y$' + S22, 1], ['jane:$6$abcdefgh$' + S22 + S22 + ':19700:0:99999:7:::', 2], ['$6$abcdefgh$' + S22 + S22, 1], ['Jane:1001:' + 'a1'.repeat(16) + ':' + 'b2'.repeat(16) + ':::', 2], ...BASIC.map(t => [t, 1]),
  ['[general]\npass4SymmKey = Hunter22abc', 0], ['pass4SymmKey = $7$' + S22 + S22, 0], ['curl -H "Authorization: Splunk ' + G3 + '" https://x', null], ['splunk search "x" -auth admin:Hunter22abc', 0], ['{"name":"password","value":"Hunter22abc"}', 0], ['{"name": "access_token", "httpOnly": true, "value": "' + K40 + '"}', 0],
  ['{"name":"authorization","value":"Bearer ' + K40 + '"}', null], ['The password for user admin is yWOzmNA.?Aoc+rQ', 0], ['private_key: ' + B43, null], ['  private key: ' + B43, null], ['PRIVATE_KEY=0x' + HEX, null], ['ansible_become_pass: Hunter22abc', 0], ['ansible_ssh_pass=Hunter22abc', 0],
  ['Authorization: ' + K40, null], ["misp_key = '" + K40 + "'", 0], ['111111-222222-333333-444444-555555-666666-777777-888888', null], ['gpg --batch --passphrase Hunter22abc -c x', 0], ['kubeadm join 10.0.0.1:6443 --token abcdeg.0123456789abcdeg', null],
  ['<cluster><key>' + 'a1b2c3d4'.repeat(4) + '</key></cluster>', 0], ['<api_key>' + HEX + '</api_key>', 0]];
THIRD.forEach(([t, made]) => { const l = App.scrubDeep(t).filter(x => x.level === 'block'); ok('blocks (third list): ' + t.slice(0, 90), l.length > 0);
  ok('its button: ' + t.slice(0, 70), l.length > 0 && (made === null ? l.every(x => App.passId(x) === '') : l.every(x => App.passId(x) !== '' && (x.made || 0) === made))); ok('Replace leaves nothing to block (third list): ' + t.slice(0, 70), !App.scrubDeep(replaceAll(t)).some(x => x.level === 'block')); });
ok('a known name decides before "Long hash"', ['<key>' + 'a1b2c3d4'.repeat(4) + '</key>', 'PRIVATE_KEY=' + HEX, "misp_key = '" + 'a1b2c3d4e5'.repeat(4) + "'"].every(t => App.scrubDeep(t).every(x => x.level === 'block')) && App.scrubDeep('sha256 ' + HEX).some(x => /^Long hash/.test(x.kind)));
['mongosh -u admin -p Hunter22abc', 'redis-cli -a Hunter22abc ping', '{"name":"session","value":"' + K40 + '"}', ...HEADS, 'The file starts with -----BEGIN RSA PRIVATE KEY-----. Then comes the key.', "printf '%s\\n' '-----BEGIN OPENSSH PRIVATE KEY-----' 'FAKE KEY MATERIAL FOR A COURSE LAB, NOT A KEY'", '-----BEGIN RSA PRIVATE KEY-----\nThis is where the key stands.\n']
  .forEach(t => ok('only worth a look (third list): ' + t.slice(0, 90), (l => l.length > 0 && l.every(x => x.level === 'warn'))(App.scrubDeep(t).filter(x => x.level !== 'info'))));
['{"name":"password","value":""}', '{"name":"title","value":"Hunter22abc"}', '<key>CFBundleIdentifierOfTheApp</key>', 'Authorization: required for each call', "gpg --passphrase '' -c x", '123456-123456 is no key', 'The password for the portal is stored in the vault', 'redis-cli -a "$REDIS_PASS" ping'].forEach(t => ok('stays silent (third list): ' + t, App.scrubDeep(t).every(x => x.level === 'info')));
// the closing check: a whole key whose lines carry something in front is a key
const B64 = n => noise(n * 48).toString('base64').replace(/(.{64})/g, '$1\n').trim(), PGPK = '-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\n\n' + B64(6) + '\n=aB3d\n-----END PGP PRIVATE KEY BLOCK-----', RSAK = '-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n' + B64(6) + '\n-----END RSA PRIVATE KEY-----';
const FRONT = { '# ': l => '# ' + l, 'cat -n': (l, i) => '     ' + (i + 1) + '\t' + l, 'grep -n': (l, i) => 'keys/old.asc:' + (i + 3) + ':' + l, 'a log time': l => '2027-01-01T09:00:00Z host app[12]: ' + l, echo: l => 'echo "' + l + '"', '|': l => '| ' + l + ' |', backticks: l => '`' + l + '`', '<br>': l => l + '<br>', '// ': l => '// ' + l, 'diff +': l => '+' + l, 'sh printf': l => "  '" + l + "' \\" };
for (const [n, k] of [['PGP', PGPK], ['encrypted RSA', RSAK], ['short lines', '-----BEGIN PRIVATE KEY-----\n' + B64(4).replace(/\n/g, '').replace(/(.{20})/g, '$1\n') + '\n-----END PRIVATE KEY-----']]) for (const f of Object.keys(FRONT)) { const l = App.scrubDeep(k.split('\n').map(FRONT[f]).join('\n')).filter(x => /^Private key/.test(x.kind)); ok('a whole key with ' + f + ' around each line blocks, without a button: ' + n, l.some(x => x.level === 'block') && l.every(x => App.passId(x) === '')); }
['The file begins with -----BEGIN RSA PRIVATE KEY----- and ends with -----END RSA PRIVATE KEY-----.', 'It starts with -----BEGIN RSA PRIVATE KEY-----. Look in Lessons/Containers_and_Kubernetes/assets for the picture.', "printf '%s\\n' '-----BEGIN OPENSSH PRIVATE KEY-----' 'FAKE KEY MATERIAL FOR A COURSE LAB, NOT A KEY' '-----END OPENSSH PRIVATE KEY-----' > challenge-FAKE.key"].forEach(t => ok('a heading in words only asks to look: ' + t.slice(0, 80), App.scrubDeep(t).filter(x => x.level !== 'info').every(x => x.level === 'warn') && App.scrubDeep(t).some(x => x.level === 'warn')));
// what only the second reading finds is in the count, or has a row
const labs = n => Array.from({ length: n }, (_, i) => 'password=Lab' + i + 'x!').join('\n'), slash = '\n{\\"password\\": \\"Real-Secret-99zq\\"}\n', slashes = n => Array.from({ length: n }, (_, i) => '{\\"password\\": \\"Real-' + i + 'zq\\"}').join('\n'), total = t => App.scrubDeep(t).filter(x => x.level === 'block').reduce((a, x) => a + (x.more || 1), 0);
ok('a secret only the second reading finds is counted in the last row', total(labs(150)) === 150 && total(labs(150) + slash) === 151 && total(labs(99) + slash) === 100 && App.scrubDeep(labs(99) + slash).some(x => /Real-Secret/.test(x.match)));
ok('150 and 150 of both kinds are 300, in one row with a button', total(labs(150) + '\n' + slashes(150)) === 300 && App.scrubDeep(labs(150) + '\n' + slashes(150)).filter(x => x.more).length === 1);
ok('the button of one last row leaves the rows of another rule', (() => { const u = Array.from({ length: 150 }, (_, i) => '| Password | Lab-' + i + '-x! |').join('\n'), l = App.scrubDeep(labs(150) + '\n' + u).map(x => Object.assign(x, { where: 'a.log' })), m = l.filter(x => x.more); return m.length === 2 && m[0].kind === m[1].kind && l.filter(x => x.level === 'block').length === 202 && m[0].sum !== m[1].sum; })());
ok('the same password on a line of its own behind backslashes has its own row', App.scrubDeep('{"password": "Real-Secret-99zq"}\nx {\\"password\\": \\"Real-Secret-99zq\\"}').filter(x => x.level === 'block').length === 2);
ok('what both readings find is one row', App.scrubDeep('{"source": ["password = \\"Winter2026!\\"\\n", "x"]}').filter(x => x.level === 'block').length === 1);
// nothing is cut off in silence, and a long log is no dead end
const ips = Array.from({ length: 130 }, (_, i) => '81.2.69.' + i).join('\n'), cutIps = App.scrubText(ips).filter(x => /^Public IP/.test(x.kind));
ok('101 and more of a kind: the last row counts the rest', cutIps.length === 101 && cutIps[100].more === 30 && cutIps[100].level === 'warn' && App.scrubText(ips.split('\n').slice(0, 100).join('\n')).every(x => !x.more));
ok('a real key behind 150 made-up ones is still listed', App.scrubText(Array.from({ length: 150 }, (_, i) => 'hf_FAKE' + 'abcdefghijklmnopqrstuvwxyz' + (1000 + i)).join('\n') + '\nh' + 'f_abcdefghijklmnopqrstuvwxyzABCDEFGH').some(x => x.level === 'block'));
const LOG = n => Array.from({ length: n }, (_, i) => 'user=u' + i + ' password=guess' + i).join('\n'), lg = App.scrubText(LOG(2100)).filter(x => x.level === 'block');
ok('a log of 2100 such lines: 100 rows and one that counts the others, with a button', lg.length === 101 && lg[100].more === 2000 && App.passId(lg[100]) !== '');
LOOK2.forEach(t => ok('looks at (second list): ' + t.slice(0, 90), (l => l.some(x => x.level === 'warn') && l.every(x => x.level !== 'block'))(App.scrubDeep(t))));
HONEST.forEach(t => { const l = App.scrubDeep(t); ok('honest line does not block: ' + t, l.every(x => x.level !== 'block')); ok('Replace does not mangle it: ' + t, l.every(x => x.fix === null || /^(DB_)?pass|^Bearer|^mysql|^api_key=lab|^REPORTS|^curl|^https/i.test(x.match)) && !WRONG_FIX.test(replaceAll(t)) && (!/[()]/.test(t) || replaceAll(t) === t) && (t.match(/`/g) || []).length === (replaceAll(t).match(/`/g) || []).length); });
LOOK.forEach(([t, kind, gone]) => {
  const l = App.scrubDeep(t), x = l.filter(y => y.kind.indexOf(kind) === 0);
  ok('looks at: ' + t, x.length > 0 && l.every(y => y.level !== 'block') && x[0].level === 'warn');
  if (gone) ok('Replace leaves no part: ' + t, !gone.test(replaceAll(t))); else ok('no Replace where the end of the name is not known: ' + t, x.every(y => y.fix === null));
});
SILENT.forEach(t => { const n = names(App.scrubDeep(t)); ok('stays silent: ' + t + (n.length ? '   FOUND ' + n.join() : ''), n.length === 0); });
ok('Replace changes only what the rule found', replaceAll('/home/jo/x and /home/john') === '/home/[you]/x and /home/[you]' && replaceAll('see 8.8.8.8 and version 8.8.8.8.1') === 'see 203.0.113.10 and version 8.8.8.8.1');
ok('the same text twice is one finding with a count', (l => l.length === 1 && l[0].times === 2)(App.scrubText('/home/jsmith and /home/jsmith')));
ok('many harmless finds never hide a password', App.scrubText(Array.from({ length: 5000 }, (_, i) => '81.2.' + (i >> 8) + '.' + (i & 255)).join(' ') + ' password=hunter22').some(x => x.level === 'block'));

// own words
const W = 'Jane Doe\nNordwerk GmbH\nLi\nMüller\nC++ (x\n\na';
const own = t => App.scrubText(t, W).filter(x => /^A word on your own list/.test(x.kind)).length;
ok('own words are found in every spelling and stop the export', ['Jane Doe', 'JANE  DOE', 'jane.doe', 'jane_doe', 'janedoe2', 'at nordwerk gmbh.', 'by Li.', 'MÜLLER', 'C++ (x'].every(t => own(t) === 1) && App.scrubText('Jane Doe', W)[0].level === 'block');
ok('a short word counts only alone, and one letter not at all', ['Linux', 'online', 'a b'].every(t => own(t) === 0));
ok('Replace removes an own word', replaceAll('I, Jane Doe, and jane.doe', W) === 'I, [REMOVED], and [REMOVED]');
ok('own words are found with letters in two parts and with invisible signs', App.scrubDeep('by Mu\u0308ller', W).some(x => x.level === 'block') && App.scrubDeep('by M\u00fcller', 'Mu\u0308ller').some(x => x.level === 'block') && App.scrubDeep('Jane\u200b Do\u00ade', W).some(x => x.level === 'block'));
ok('the list has a key that no export reads', App.OWN_WORDS_KEY.indexOf('northstar') < 0 && !App.oldProgressDump({ length: 1, key: () => App.OWN_WORDS_KEY, getItem: () => W }, 'x').count && !/ownWords|own-words/.test(JSON.stringify(App.exportProgress(E))));
ok('the page says where the list is and what Clear progress does', (h => /Leave your name off the list if it is meant to be public/.test(h) &&  /stays in this browser only/.test(h) && /not in your progress file and not in the course folder/.test(h) && /Clear progress does not remove it/.test(h) && /names of people, companies, schools or servers/.test(h))(
  App.renderRoute({ idx: idx, A: ctx.__A, progress: App.setWriteupReady(E, '3', '2027-01-01'), ui: { ownWords: W } }, '#portfolio/export').html));

// ------------------------------------------------------------------ 3. the course's own output, and time
const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : /\.md$/.test(e.name) ? [path.join(d, e.name)] : []);
const count = { text: [0, 0], code: [0, 0] }, kinds = {};
for (const f of walk(path.join(root, 'Lessons')))
  for (const m of fs.readFileSync(f, 'utf8').replace(/\r\n/g, '\n').matchAll(/^( *)```(\w*)[^\n]*\n([\s\S]*?)^\1```/gm)) {
    const c = count[m[2] === 'text' || !m[2] ? 'text' : 'code'], l = App.scrubDeep(m[3]);
    c[0]++; if (l.some(x => x.level === 'block')) c[1]++;
    if (c === count.text) new Set(l.map(x => x.level + ' ' + x.kind.split(':')[0])).forEach(k => { kinds[k] = (kinds[k] || 0) + 1; });
  }
console.log('NOTE of ' + count.text[0] + ' blocks of lab output, ' + count.text[1] + ' meet "Must fix"; of ' + count.code[0] + ' code blocks, ' + count.code[1]);
Object.keys(kinds).sort().forEach(k => console.log('NOTE   ' + kinds[k] + ' blocks: ' + k));
ok('lab output rarely meets "Must fix" (at most 1 block in 150), code neither (1 in 100)', count.text[0] > 1000 && count.text[1] <= count.text[0] / 150 && count.code[1] <= count.code[0] / 100);
// whole files as a learner quotes them: every Mission, Capstone and lab kit file, and the lessons' own text
const every = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? every(path.join(d, e.name)) : [path.join(d, e.name)]), stops = f => App.scrubDeep(fs.readFileSync(f, 'utf8')).filter(x => x.level === 'block');
const lessons = walk(path.join(root, 'Lessons')), honest = lessons.filter(f => /99_Mission\.md$/.test(f)).concat(['Capstones', 'Lab_Toolkit'].filter(d => fs.existsSync(path.join(root, d))).flatMap(d => every(path.join(root, d)).filter(f => /\.(md|py|sh|ps1|txt|ya?ml|json|tf|conf|csv|html|js)$/.test(f))));
const stopped = honest.filter(f => stops(f).length); ok('no Mission, Capstone or lab kit file stops the export (' + honest.length + ' files)' + (stopped.length ? '   FOUND ' + stopped.map(f => path.relative(root, f) + ' ' + stops(f)[0].match).join(' | ') : ''), honest.length > 30 && stopped.length === 0);
const les = lessons.filter(f => !/99_Mission/.test(f) && stops(f).length); console.log('NOTE ' + les.length + ' of ' + (lessons.length - lessons.filter(f => /99_Mission/.test(f)).length) + ' lessons hold a "Must fix": ' + les.map(f => path.basename(f).slice(0, 5)).join(' '));
ok('at most 1 lesson in 20 holds a "Must fix"', les.length <= lessons.length / 20);
let worst = 0, at = '';
for (const s of ['a', 'a.', 'ab ', 'password', '_', 'mysql ', 'curl -u ', 'net user ', 'a://', 'a:', 'a@', 'a@b.', '1.', 'aa:', '2001:', '+1 ', '$1$', '/home/', 'C:\\Users\\', '\\"', 'Bearer ', 'ConvertTo-SecureString ', 'a@b:/', 'DESKTOP-', 'password="', 'USER a WITH ', '[a@b c', 'Jane ', '=']) {
  const t0 = Date.now(); App.scrubDeep(s.repeat(Math.ceil(1e6 / s.length)), 'Jane Doe'); const d = Date.now() - t0;
  if (d > worst) { worst = d; at = s; }
}
console.log('NOTE one line of 1 MB: at most ' + worst + ' ms (' + at + ')');
ok('one line of 1 MB is checked in under 5 seconds, whatever it holds', worst < 5000);

// ------------------------------------------------------------------ 4. write-ups
const subjects = idx.modules.filter(m => m.mission.doc).concat(idx.capstones), flat = t => t.replace(/\s+/g, ' ').trim();
const all = subjects.reduce((p, m) => App.setWriteupReady(p, m.number, '2026-12-11'), E);
const startOf = m => App.writeupKeys(idx, m).map(k => [k, App.oldStartingText(idx, m, k)]).filter(x => x[1]);
// every old starting text, also line by line (the skills and the limits became bullets)
const old = new Set(); subjects.forEach(m => startOf(m).forEach(x => x[1].split('\n').concat(x[1]).forEach(l => old.add(flat(l)))));
const claims = t => [...old].filter(l => l.length > 12 && flat(t.split('\n').filter(x => x[0] !== '#' && x[0] !== '|').join('\n')).indexOf(l) >= 0).concat(/not written yet|myself|my own|I built|I investigated/.exec(t) || []);
const stored = (p0, p) => subjects.reduce((q, m) => startOf(m).reduce((r, x) => App.setWriteupField(r, m.number, x[0], x[1]), q), p0 || p);
ok('an untouched write-up has 0 parts, and every part is a gap', subjects.every(m => App.writeupGaps(idx, all, m).length >= 8 && /\b0 of \d+ parts filled/.test(App.renderRoute({ idx: idx, A: ctx.__A, progress: E, ui: {} }, '#writeup/' + m.number).html)));
ok('a stored text equal to the old starting text counts as untouched and stays stored', subjects.every(m => App.writeupGaps(idx, stored(all), m).length === App.writeupGaps(idx, all, m).length) &&
  App.writeupOf(stored(all), '3').f.summary === App.oldStartingText(idx, idx.byModule['3'], 'summary'));
for (const [name, p] of [['untouched', all], ['stored starting texts', stored(all)]]) {
  const out = subjects.map(m => App.writeupMarkdown(idx, p, m) + (m.cap ? '' : App.notesMarkdown(idx, p, m))).concat(App.portfolioMarkdown(idx, p)).join('\n');
  ok('no exported text holds a claim the learner did not write: ' + name + (claims(out).length ? '   FOUND ' + claims(out).slice(0, 3).join(' | ') : ''), claims(out).length === 0);
}
const typed = App.writeupKeys(idx, idx.byModule['3']).reduce((p, k) => App.setWriteupField(p, '3', k, 'MINE-' + k), all), tmd = App.writeupMarkdown(idx, typed, idx.byModule['3']) + App.notesMarkdown(idx, typed, idx.byModule['3']);
ok('every text typed in Release 13 is still shown and exported', App.writeupKeys(idx, idx.byModule['3']).every(k => tmd.indexOf('MINE-' + k) >= 0) && App.writeupGaps(idx, typed, idx.byModule['3']).length === 0);
const edited = App.setWriteupField(all, '3', 'notshow', 'Work in a lab I set up myself, not on a production system\nNo real users');
ok('a starting text the learner edited stays, and is named at the export', App.writeupMarkdown(idx, edited, idx.byModule['3']).indexOf('- No real users') > 0 && App.exportFindings(idx, edited).some(x => x.level === 'warn' && /the course wrote for you/.test(x.kind)));
const ideas = App.skillIdeas(idx, idx.byModule['3']), picked = App.setWriteupField(all, '3', 'skills', ideas.map(t => '- ' + t).join('\n'));
ok('skills are offered, and even all of them picked count as picked', ideas.length > 3 && App.writeupMine(idx, picked, idx.byModule['3'], 'skills') !== null && App.portfolioMarkdown(idx, picked).indexOf('## Skills') > 0 && App.portfolioMarkdown(idx, all).indexOf('## Skills') < 0);
// text typed in this version that equals the old starting text: kept, and carried along by saving, importing and the textarea
const typedOld = subjects.every(m => startOf(m).every(x => { const p = App.typeWriteupField(idx, all, m, x[0], x[1]), v = App.writeupMine(idx, p, m, x[0]); return v !== null && flat(v) === flat(x[1]) && App.typeWriteupField(idx, p, m, x[0], v).modules !== undefined; }));
ok('typed text equal to the old starting text stays, in every field of every write-up', typedOld);
ok('two skills of a capstone without dashes stay', idx.capstones.every(m => { const t = App.skillIdeas(idx, m).join('\n'); return !t || App.writeupMine(idx, App.typeWriteupField(idx, all, m, 'skills', t), m, 'skills') !== null; }));
const back = App.importProgress(App.exportProgress(App.typeWriteupField(idx, all, idx.byModule['3'], 'skills', ideas.join('\n'))), idx);
ok('the mark of typed text survives the progress file', App.writeupMine(idx, back.progress || back, idx.byModule['3'], 'skills') !== null);
ok('other typed text is stored as typed', App.writeupOf(App.typeWriteupField(idx, all, idx.byModule['3'], 'summary', 'mine '), '3').f.summary === 'mine ');
const skillWarn = t => App.exportFindings(idx, App.setWriteupField(all, '3', 'skills', t)).filter(x => /still lesson titles/.test(x.kind)).length;
ok('the old skills list, edited in one line, is named; one title or a picked list is not', skillWarn(ideas.slice(1).concat('My own skill').join('\n')) === 1 && skillWarn(ideas.slice(0, 2).join('\n')) === 1 && skillWarn(ideas[0] + '\nMy own skill') === 0 && skillWarn(ideas.map(t => '- ' + t).join('\n')) === 0);
const hand = App.setHandin(all, '3', 0, 'my finding');
ok('the learner\'s own hand-in counts as evidence', App.writeupGaps(idx, hand, idx.byModule['3']).indexOf('Evidence') < 0 && App.writeupMarkdown(idx, hand, idx.byModule['3']).indexOf('my finding') > 0);
ok('the export page names the gaps of write-ups marked ready before', (h => /id="export-gaps"/.test(h) && /without the parts named above/.test(h))(App.renderRoute({ idx: idx, A: ctx.__A, progress: all, ui: {} }, '#portfolio/export').html));
ok('Mark ready asks and names the gaps', (h => /id="ready-ask"/.test(h) && App.writeupGaps(idx, E, idx.byModule['3']).every(g => h.indexOf('<li>' + g + '</li>') > 0) && /data-sure="/.test(h))(App.renderRoute({ idx: idx, A: ctx.__A, progress: E, ui: { askReady: '3' } }, '#writeup/3').html));

// ------------------------------------------------------------------ 5. files. A folder in memory; a file is a text, a Buffer or 'locked'
function dir(name, entries) {
  const d = { kind: 'directory', name: name, e: entries || {} };
  const fh = n => ({ kind: 'file', name: n,
    getFile: async () => { const v = d.e[n]; if (v === LOCKED) throw new Error('NotReadableError'); const b = Buffer.from(v), mk = x => ({ size: x.length, text: async () => x.toString('utf8'), arrayBuffer: async () => new Uint8Array(x).buffer, slice: (i, j) => mk(x.subarray(i, j)) }); return mk(b); },
    createWritable: async () => { let t = ''; return { write: async x => { t += x; }, close: async () => { d.e[n] = t; }, abort: async () => {} }; } });
  const isDir = v => v && v.kind === 'directory', no = () => { const e = new Error('no'); e.name = 'NotFoundError'; return e; };
  d.getFileHandle = async (n, o) => { if (!(n in d.e) || isDir(d.e[n])) { if (!(o && o.create)) throw no(); d.e[n] = ''; } return fh(n); };
  d.getDirectoryHandle = async (n, o) => { if (!isDir(d.e[n])) { if (!(o && o.create)) throw no(); d.e[n] = dir(n); } return d.e[n]; };
  d.values = async function* () { for (const n of Object.keys(d.e)) yield isDir(d.e[n]) ? d.e[n] : fh(n); };
  return d;
}
const LOCKED = { locked: true }, MARK = '<!-- northstar-export: written by the app -->', KEY = '-----BEGIN RSA PRIVATE KEY-----\nMIIEabcdefghijklmnop\n-----END RSA PRIVATE KEY-----\n';
const CERT = '-----BEGIN CERTIFICATE-----\nMIIDabcdefghijklmnop\n-----END CERTIFICATE-----\n', u16 = t => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(t, 'utf16le')]);
const ready3 = App.setWriteupReady(E, '3', '2026-12-11');
const run = async (entries, words, p, passed) => { const d = dir('pf', entries), before = JSON.stringify(Object.keys(d.e)); const r = await App.exportPortfolio(d, idx, p || ready3, words, passed); r.d = d; r.untouched = before === JSON.stringify(Object.keys(d.e)); return r; };
const inFiles = (n, v) => ({ 'module-03': dir('module-03', { files: dir('files', { [n]: v }) }) });
const P = 'module-03/files/';
const state = (r, p) => r.findings.some(x => x.level === 'block' && x.where === p) ? 'blocked' : r.unread.some(x => x.path === p && x.why) ? 'unread' : r.checked.indexOf(p) >= 0 ? 'checked' : 'NOT NAMED';
(async function () {
  const der = Buffer.concat([Buffer.from([0x30, 0x82, 4, 0xbd, 2, 1, 0, 0x30, 0x0d]), noise(1200)]), cert = Buffer.concat([Buffer.from([0x30, 0x82, 4, 0xbd, 0x30, 0x82, 3, 0xa5]), noise(1200)]), pfx = Buffer.concat([Buffer.from([0x30, 0x82, 9, 0, 2, 1, 3, 0x30, 0x82]), noise(1200)]);
  const kdbx = Buffer.concat([Buffer.from([3, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5]), noise(400)]), zip = Buffer.concat([Buffer.from('PK\x03\x04'), noise(900)]), png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10]), noise(900)]);
  const cases = [
    // the nine files of MF-124
    ['server.pem', KEY, 'blocked'], ['vault.key', KEY, 'blocked'], ['putty.ppk', 'PuTTY-User-Key-File-3: ssh-ed25519\n', 'blocked'], ['report.docx', zip, 'unread'], ['scan.pdf', Buffer.concat([Buffer.from('%PDF-1.7\n'), noise(900)]), 'unread'],
    ['traffic.pcap', Buffer.concat([Buffer.from([0xd4, 0xc3, 0xb2, 0xa1]), noise(900)]), 'unread'], ['.env', 'DB_PASSWORD=Winter2026x\n', 'blocked'], ['notes.txt', 'nothing here\n', 'checked'], ['shot.png', png, 'unread'],
    // what a careless learner does
    ['server.crt', CERT, 'checked'], ['ca.pem', CERT, 'checked'], ['id_ed25519', '-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n', 'blocked'], ['id_ed25519.pub', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc lab\n', 'checked'],
    ['key.txt', KEY, 'blocked'], ['KEY.PEM', KEY, 'blocked'], ['Vault.KDBX', 'x', 'blocked'], ['export.P12', 'x', 'blocked'], ['cert.pfx', pfx, 'blocked'], ['backup.bin', pfx, 'blocked'], ['key.der', der, 'blocked'], ['cert.der', cert, 'unread'],
    ['passwords.dat', kdbx, 'blocked'], ['holiday.jpg', KEY, 'blocked'], ['out.txt', u16('DB_PASSWORD=Winter2026x\r\n'), 'blocked'], ['out-be.txt', u16('DB_PASSWORD=Winter2026x\r\n').swap16(), 'blocked'], ['nomark.txt', Buffer.from('DB_PASSWORD=Winter2026x\r\n', 'utf16le'), 'blocked'],
    ['mixed.txt', Buffer.concat([Buffer.from('plain line\r\n'), Buffer.from('DB_PASSWORD=Winter2026x\r\n', 'utf16le')]), 'blocked'], ['mixed2.txt', Buffer.concat([u16('a line\r\n'), Buffer.from('DB_PASSWORD=Winter2026x\r\n')]), 'blocked'], ['clean16.txt', u16('Grüße, all clean\r\n'), 'checked'],
    ['key16.txt', u16(KEY), 'blocked'], ['app.json', JSON.stringify({ key: KEY }), 'blocked'], ['lab.ipynb', JSON.stringify({ cells: [{ source: ['password = "Winter2026x"\n'] }] }), 'blocked'], ['odd.unknownext', 'password=hunter22', 'blocked'], ['Makefile', 'all:\n', 'checked'],
    ['ssh.tar', Buffer.concat([Buffer.alloc(300), noise(300), Buffer.from(KEY.replace(/\n/g, '\nMIIEabcdefghijklmnopqrstuvwxyz')), noise(300), Buffer.alloc(300)]), 'blocked'], ['files.zip', zip, 'unread'], ['locked.txt', LOCKED, 'unread'], ['empty.txt', '', 'checked'],
    ['big.log', 'line\n'.repeat(2100000), 'unread'], ['big-key.log', KEY + 'line\n'.repeat(2100000), 'blocked'], ['color.log', '\x1b[32mok\x1b[0m\n'.repeat(50), 'checked'], ['ansi.txt', Buffer.from('Gr\xfc\xdfe\n', 'latin1'), 'checked']];
  for (const [n, v, want] of cases) { const r = await run(inFiles(n, v)), got = state(r, P + n); ok('file ' + n + ' is ' + want + (got === want ? '' : ', got ' + got), got === want && r.blocked === (want === 'blocked') && (!r.blocked || r.untouched)); }
  let r = await run({ 'README.md': 'my page\npassword: hunter22\n' }); ok('a secret in a hand-written README.md at the top stops the export', state(r, 'README.md') === 'blocked' && r.untouched);
  r = await run({ 'todo.txt': KEY }); ok('a key at the top level stops the export', state(r, 'todo.txt') === 'blocked');
  const SEAL = t => App.sealFile(t + App.EXPORT_MARK + '\n');
  r = await run({ 'README.md': SEAL('password: hunter22\n'), 'module-03': dir('module-03', { 'README.md': SEAL(KEY), 'NOTES.md': SEAL(KEY) }) });
  ok('marked files that this export writes again do not block, and lose the secret', !r.blocked && !/hunter22/.test(r.d.e['README.md']) && !/PRIVATE/.test(r.d.e['module-03'].e['README.md'] + r.d.e['module-03'].e['NOTES.md']));
  r = await run({ 'module-05': dir('module-05', { 'README.md': MARK + '\npassword: hunter22\n' }) }); ok('a marked README.md of a draft with a secret blocks', state(r, 'module-05/README.md') === 'blocked');
  r = await run({ 'module-05': dir('module-05', { 'README.md': MARK + '\nfine\n' }) }); ok('a page left from an earlier export is named', !r.blocked && r.earlier.join() === 'module-05/README.md');
  r = await run({ 'module-03': dir('module-03', { 'NOTES.md': 'mine\npassword: hunter22\n' }) }); ok('a hand-written NOTES.md is read', state(r, 'module-03/NOTES.md') === 'blocked');
  r = await run({ 'module-03': dir('module-03', { 'CAPSTONE.md': KEY }) }); ok('a hand-written CAPSTONE.md is read', state(r, 'module-03/CAPSTONE.md') === 'blocked');
  const deep = (n, v) => { let d = dir('f' + n, v); for (let i = n - 1; i > 0; i--) d = dir('f' + i, { [d.name]: d }); return { f1: d }; };
  r = await run(deep(5, { 'x.txt': KEY })); ok('a file five folders deep is read', state(r, 'f1/f2/f3/f4/f5/x.txt') === 'blocked');
  r = await run(deep(20, { 'x.txt': KEY })); ok('a folder too deep is named', !r.blocked && r.unread.some(x => /^f1\/.*f13\/$/.test(x.path) && /deep/.test(x.why)));
  r = await run({ '.git': dir('.git', { config: KEY }), '.github': dir('.github', { 'a.yml': 'on: push\n' }) }); ok('.git is never read, .github is', !r.blocked && !JSON.stringify([r.checked, r.unread]).includes('.git/') && state(r, '.github/a.yml') === 'checked');
  const many = {}; for (let i = 0; i < 5100; i++) many['f' + i] = 'x'; r = await run({ a: dir('a', many) }); ok('too many files are named', r.checked.length === 5000 && r.unread.some(x => /more than 5000/.test(x.why)));
  const broken = dir('bad'); broken.values = async function* () { throw new Error('denied'); }; r = await run({ bad: broken }); ok('a folder that cannot be opened is named', r.unread.some(x => x.path === 'bad/'));
  r = await run(inFiles('jane-doe-cv.txt', 'x'), 'Jane Doe'); ok('an own word in a file name stops the export', r.blocked && /in the file name/.test(r.findings[0].kind));
  r = await run(inFiles('a.txt', u16('made by JANE DOE')), 'Jane Doe'); ok('an own word in a file stops the export', r.blocked);
  r = await run({}, 'Jane Doe', App.setPortfolio(ready3, 'name', 'Jane Doe')); ok('the name the learner chose for the title is only worth a look', !r.blocked && r.findings.some(x => x.level === 'warn'));
  // January 1, 2027, second list: whole files
  const ed = require('crypto').generateKeyPairSync('ed25519').privateKey, der8 = ed.export({ type: 'pkcs8', format: 'der' }), enc = ed.export({ type: 'pkcs8', format: 'der', cipher: 'aes-256-cbc', passphrase: 'made-up' });
  const spki = require('crypto').generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' });
  for (const [n, v, want] of [['ed.der', der8, 'blocked'], ['enc.der', enc, 'blocked'], ['pub.der', spki, 'unread'], ['config', 'users:\n- user:\n    client-key-data: ' + PEM64 + '\n', 'blocked'], ['.netrc', 'machine x login jdoe password hunter22\n', 'blocked'],
    ['.pgpass', 'db01:5432:app:jdoe:hunter22\n', 'blocked'], ['wifi.xml', '<keyMaterial>MyHomeWifi77</keyMaterial>', 'blocked'], ['.docker-config.json', '{"auths":{"x":{"auth":"' + b64('jdoe:' + W26) + '"}}}', 'blocked'], ['cookies.txt', LOOK2[3] + '\n', 'checked'],
    ['workflow.yml', 'permissions:\n  id-token: write\n  contents: read\n', 'checked'], ['app.py', 'token = r.json()["access_token"]\npassword = f.read().strip()\n', 'checked'], ['password=' + W26 + '.txt', 'x', 'blocked'], ['h' + 'f_abcdefghijklmnopqrstuvwxyzABCDEFGH.txt', 'x', 'blocked']]) {
    const r = await run(inFiles(n, v)), got = state(r, P + n); ok('file ' + n + ' is ' + want + (got === want ? '' : ', got ' + got), got === want && r.blocked === (want === 'blocked'));
  }
  for (const [n, kind] of [['jane.doe@gmail.com.txt', 'Email address'], ['notes-DESKTOP-4F2K9QX.txt', 'Your computer name'], ['+49 170 1234567.txt', 'Looks like a phone number']]) { r = await run(inFiles(n, 'x')); ok('a file name is looked at: ' + n, r.findings.some(x => x.level === 'warn' && x.kind.indexOf(kind) === 0 && /in the file name/.test(x.kind))); }
  r = await run({ 'Jane Doe': dir('Jane Doe', { 'a.txt': 'x', 'b.txt': 'x' }) }, 'Jane Doe'); ok('a folder name stops the export, and is listed once', r.blocked && r.findings.filter(x => /in a folder name/.test(x.kind) && x.where === 'Jane Doe/').length === 1);
  const cut = Buffer.concat([Buffer.from('a'.repeat(9999999 - 14) + '\nby M\u00fcller \u00fc'), Buffer.from('x'.repeat(50))]);
  for (const [n, v] of [['bad.log', Buffer.concat([Buffer.from('by M\u00fcller\n'), Buffer.from([0xff, 10])])], ['cut.log', cut], ['nfd.txt', 'by Mu\u0308ller'], ['zero.txt', 'by M\u00fc\u200bller'], ['Mu\u0308ller.txt', 'x']]) { r = await run(inFiles(n, v), 'M\u00fcller'); ok('the own word is found in ' + n, r.blocked); }
  // the log of 2100 lines: one button opens it, and only it
  r = await run({ 'a.log': LOG(2100) }); const all1 = App.withPass(null, r.findings.filter(x => x.more)[0]);
  r = await run({ 'a.log': LOG(2100), 'b.log': LOG(2100) }, '', null, all1); ok('the button for the whole log opens that file and no other', state(r, 'a.log') === 'checked' && state(r, 'b.log') === 'blocked');
  r = await run({ 'a.log': LOG(2100) + '\npassword=Another1' }, '', null, all1); ok('when the log changes, the button must be pressed again', r.blocked);
  // what the learner typed in an exported file is theirs
  const p1 = App.typeWriteupField(idx, ready3, idx.byModule['3'], 'summary', 'I built a lab.'), p2 = App.typeWriteupField(idx, ready3, idx.byModule['3'], 'summary', 'I built a better lab.'), go2 = async (d, p, rpl) => { const q = await App.exportPortfolio(d, idx, p, '', null, rpl); q.d = d; return q; };
  r = await run({}, '', p1); const pf = r.d, mod = pf.e['module-03'], RM = 'module-03/README.md';
  ok('the first export writes the check into each marker line', [pf.e['README.md'], mod.e['README.md'], mod.e['NOTES.md']].every(t => (t.match(/northstar-export:[^\n]*\[check [0-9a-f]{16}\] -->/g) || []).length === 1));
  const was = mod.e['README.md']; r = await go2(pf, p1); ok('the same again changes nothing', r.written.length === 0 && r.same.length === 3 && mod.e['README.md'] === was);
  for (const k of ['README.md', 'NOTES.md']) mod.e[k] = mod.e[k].replace(/\n/g, '\r\n'); pf.e['README.md'] = pf.e['README.md'].replace(/\n/g, '\r\n');
  r = await go2(pf, p1); ok('line ends changed by Git on Windows are no edit', r.written.length === 0 && r.edited.length === 0);
  r = await go2(pf, p2); ok('with them, a new text still replaces the old one, and the report names the file', r.replaced.indexOf(RM) >= 0 && /better lab/.test(mod.e['README.md']) && r.edited.length === 0);
  const mineNow = mod.e['README.md'].replace('better lab.', 'better lab.\n\nTHREE HOURS OF MY OWN'); mod.e['README.md'] = mineNow; mod.e['NOTES.md'] += '- my own line\n'; pf.e['README.md'] = pf.e['README.md'].replace('# ', '# MINE ');
  r = await go2(pf, p1); ok('a file the learner edited is never overwritten, and is named', mod.e['README.md'] === mineNow && /my own line/.test(mod.e['NOTES.md']) && /MINE/.test(pf.e['README.md']) && r.edited.map(x => x.path).sort().join() === 'README.md,module-03/NOTES.md,' + RM && r.replaced.length === 0);
  const ePage = App.renderRoute({ idx: idx, A: ctx.__A, progress: p1, ui: { exportResult: r } }, '#portfolio/export').html; ok('the report offers to replace each', (ePage.match(/>Replace my edited file<\/button>/g) || []).length === 3 && ePage.indexOf('aria-label="Replace my edited file: ' + RM + '"') > 0);
  { const mark = { [r.edited.filter(x => x.path === RM)[0].id]: true }; mod.e['bad.txt'] = 'password: hunter22\n'; const q = await go2(pf, p1, mark), html = App.renderRoute({ idx: idx, A: ctx.__A, progress: p1, ui: { exportResult: q, replace: mark } }, '#portfolio/export').html;
    ok('a file marked for replacement stays in the list after a blocked export, with the way back', q.blocked && q.edited.length === 3 && /THREE HOURS/.test(mod.e['README.md']) && html.indexOf('aria-label="Keep my edited file: ' + RM + '"') > 0); delete mod.e['bad.txt']; }
  const yes = { [r.edited.filter(x => x.path === RM)[0].id]: true }; r = await go2(pf, p1, yes); ok('with the button it is replaced, the others stay', !/THREE HOURS/.test(mod.e['README.md']) && /my own line/.test(mod.e['NOTES.md']) && r.replaced.join() === RM && r.edited.length === 2);
  mod.e['README.md'] = mineNow + 'one more line\n'; r = await go2(pf, p1, yes); ok('the button held for that text only', /one more line/.test(mod.e['README.md']));
  mod.e['README.md'] = mineNow + 'password: hunter22\n'; r = await go2(pf, p1); ok('an edited file stays, so a secret in it stops the export, and the button is there', state(r, RM) === 'blocked' && r.edited.some(x => x.path === RM) && r.earlier.length === 0);
  const plainOld = t => t.replace(', unless you edited it [check', ' [check').replace(/ \[check [0-9a-f]{16}\]/, ''); mod.e['README.md'] = plainOld(App.sealFile(App.writeupMarkdown(idx, p1, idx.byModule['3']))); delete mod.e['NOTES.md']; delete pf.e['README.md'];
  r = await go2(pf, p1); ok('a file of an older version with the same text gets the check', r.edited.length === 0 && /\[check /.test(mod.e['README.md']));
  mod.e['README.md'] = plainOld(App.sealFile(App.writeupMarkdown(idx, p2, idx.byModule['3']))); r = await go2(pf, p1); ok('a file of an older version with another text may be edited: kept and named', r.edited.length === 1 && r.edited[0].old && /better/.test(mod.e['README.md']));
  // "I checked this, it is not a secret"
  const two = { 'a.txt': 'password: hunter22\nfine\n', 'b.txt': 'password: hunter22\n' }, passAll = l => l.reduce((o, x) => App.passId(x) ? App.withPass(o, x) : o, {});
  r = await run(two); const okA = passAll(r.findings.filter(x => x.where === 'a.txt'));
  ok('the report names the line', r.findings.every(x => x.row === 1));
  r = await run(two, '', null, okA); ok('a line waved through does not open another file', r.blocked && state(r, 'a.txt') === 'checked' && state(r, 'b.txt') === 'blocked' && r.findings.some(x => x.where === 'a.txt' && x.passed));
  r = await run({ 'a.txt': 'password: hunter22 \n' }, '', null, okA); ok('a changed line is asked about again', r.blocked);
  r = await run({ 'a.txt': 'fine\npassword: hunter22\n' }, '', null, okA); ok('the same line further down stays waved through', !r.blocked);
  r = await run({ 'k.txt': KEY, 'server.pem': KEY, 'n.txt': 'by Jane Doe' }, 'Jane Doe', null, passAll((await run({ 'k.txt': KEY, 'server.pem': KEY, 'n.txt': 'by Jane Doe' }, 'Jane Doe')).findings)); ok('keys, key files and own words cannot be waved through', ['k.txt', 'server.pem', 'n.txt'].every(f => state(r, f) === 'blocked'));
  const page = u => App.renderRoute({ idx: idx, A: ctx.__A, progress: ready3, ui: u }, '#portfolio/export').html, btn = /data-action="find-pass"/g;
  r = await run({ 'a.txt': 'password: hunter22\n', 'server.pem': KEY }); ok('the button stands next to the guess and not next to the key', (page({ exportResult: r }).match(btn) || []).length === 1 && /it is not a secret<\/button>/.test(page({ exportResult: r })));
  ok('a waved line is never saved', !/passed|hunter22/.test(JSON.stringify(App.exportProgress(ready3))));
  // the report shows all of it
  r = await run({ 'module-03': dir('module-03', { files: dir('files', { 'server.pem': KEY, 'scan.pdf': Buffer.from('%PDF-1.7'), 'shot.png': png, 'ok.txt': 'x' }) }) });
  const html = App.renderRoute({ idx: idx, A: ctx.__A, progress: ready3, ui: { exportResult: r } }, '#portfolio/export').html;
  ok('the report names the key, the files not read with the reason, and how many were read', /Not exported/.test(html) && html.indexOf('module-03/files/server.pem') > 0 && /PDF: <code>module-03\/files\/scan.pdf/.test(html) && /picture: look at it yourself: <code>module-03\/files\/shot.png/.test(html) && /1 file in the folder read without a "Must fix"/.test(html) && /a help, not a proof/.test(html) && !/with nothing that must go/.test(html) && /Gitleaks/.test(html));
  const passed = results.filter(Boolean).length;
  console.log(passed + ' of ' + results.length + ' pass');
  process.exit(passed === results.length ? 0 : 1);
})().catch(e => { console.log('FAIL the script stopped: ' + e.stack); process.exit(1); });
