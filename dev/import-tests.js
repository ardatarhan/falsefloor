// In-browser test-suite for extension/src/importers.js (dev only, never shipped).
import { decodeImportBytes, parseCsv, parseImportFile } from '/extension/src/importers.js';

const results = [];
function check(name, cond, detail = '') {
  results.push({ name, ok: Boolean(cond), detail });
}
function run(name, fn) {
  try {
    fn();
  } catch (e) {
    results.push({ name: `${name} (exception)`, ok: false, detail: e?.message || String(e) });
  }
}

const BW_JSON = JSON.stringify({
  encrypted: false,
  folders: [{ id: 'f1', name: 'Work' }],
  items: [
    {
      id: 'a', folderId: 'f1', type: 1, name: 'GitHub', notes: 'personal',
      fields: [{ name: 'PIN', value: '4321', type: 1 }],
      login: {
        uris: [{ uri: 'https://github.com/login' }, { uri: 'https://gist.github.com' }],
        username: 'alice', password: 'p@ss"w,ord',
        totp: 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
        fido2Credentials: [{ credentialId: 'x' }],
      },
    },
    { id: 'b', folderId: null, type: 1, name: 'Proton', login: { uris: [], username: 'w', password: 'z', totp: 'GEZD GNBV GY3T QOJQ' } },
    { id: 'c', type: 2, name: 'Recovery', notes: 'abcd-efgh', secureNote: { type: 0 } },
    { id: 'd', type: 3, name: 'Visa', card: { cardholderName: 'Alice', brand: 'Visa', number: '4111111111111111', expMonth: '7', expYear: '2029', code: '123' } },
    { id: 'e', type: 4, name: 'Identity', identity: { firstName: 'Alice', lastName: 'E', email: 'a@example.com', city: 'New York' } },
    { id: 'f', type: 1, name: 'Steam', login: { uris: [], username: 's', password: 'x', totp: 'steam://ABCDEF' } },
  ],
});

run('Bitwarden JSON', () => {
  const r = parseImportFile(BW_JSON, 'bitwarden_export.json');
  check('BW JSON format', r.format === 'bitwarden-json', r.format);
  check('BW JSON 3 logins', r.passwords.length === 3, String(r.passwords.length));
  const gh = r.passwords.find((p) => p.title === 'GitHub');
  check('BW JSON first uri', gh && gh.url === 'https://github.com/login', gh && gh.url);
  check('BW JSON password special chars', gh && gh.password === 'p@ss"w,ord');
  check('BW JSON folder name', gh && gh.folder === 'Work', gh && gh.folder);
  check('BW JSON custom field in notes', gh && gh.notes.includes('PIN: 4321'));
  check('BW JSON extra uri in notes', gh && gh.notes.includes('gist.github.com'));
  check('BW JSON 2 totp (steam skipped)', r.totp.length === 2, String(r.totp.length));
  check('BW JSON totp issuer from uri', r.totp[0].issuer === 'GitHub', r.totp[0].issuer);
  check('BW JSON raw secret issuer = item name', r.totp[1].issuer === 'Proton', r.totp[1].issuer);
  check('BW JSON raw secret cleaned', r.totp[1].secret === 'GEZDGNBVGY3TQOJQ', r.totp[1].secret);
  check('BW JSON 3 notes (note+card+identity)', r.notes.length === 3, String(r.notes.length));
  const card = r.notes.find((n) => n.title === 'Visa');
  check('BW JSON card content', card && card.content.includes('Number: 4111111111111111') && card.content.includes('07/2029'), card && card.content);
  check('BW JSON passkey warning', r.warnings.some((w) => w.includes('passkey')), r.warnings.join(' | '));
  check('BW JSON steam warning', r.warnings.some((w) => w.includes('2FA')), r.warnings.join(' | '));
});

run('Bitwarden encrypted JSON', () => {
  let msg = '';
  try {
    parseImportFile(JSON.stringify({ encrypted: true, passwordProtected: true, data: 'x' }), 'a.json');
  } catch (e) {
    msg = e.message;
  }
  check('BW encrypted rejected with guidance', msg.includes('password-protected'), msg);
});

run('Bitwarden CSV', () => {
  const csv =
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n' +
    'Social,,login,Discord,"line1\nline2","Backup: 123",0,https://discord.com,alice@example.com,"pa""ss",JBSWY3DPEHPK3PXP\n' +
    ',,note,Secret,"note body",,0,,,,\n';
  const r = parseImportFile(csv, 'bitwarden.csv');
  check('BW CSV format', r.format === 'bitwarden-csv', r.format);
  check('BW CSV 1 login', r.passwords.length === 1);
  check('BW CSV escaped quote', r.passwords[0].password === 'pa"ss', r.passwords[0].password);
  check('BW CSV multiline notes', r.passwords[0].notes.startsWith('line1\nline2'), JSON.stringify(r.passwords[0].notes));
  check('BW CSV fields appended', r.passwords[0].notes.includes('Backup: 123'));
  check('BW CSV note row', r.notes.length === 1 && r.notes[0].content === 'note body');
  check('BW CSV totp', r.totp.length === 1 && r.totp[0].issuer === 'Discord');
});

run('Chrome CSV', () => {
  const csv = 'name,url,username,password,note\naccounts.spotify.com,https://accounts.spotify.com/,v@g.com,abc,\n';
  const r = parseImportFile(csv, 'Chrome Passwords.csv');
  check('Chrome format', r.format === 'chromium', r.format);
  check('Chrome entry', r.passwords.length === 1 && r.passwords[0].username === 'v@g.com');
});

run('Firefox CSV', () => {
  const csv =
    '"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\r\n' +
    '"https://www.hepsiburada.com","a@h.com","pw1",,"https://www.hepsiburada.com","{1}","1","1","1"\r\n' +
    '"chrome://FirefoxAccounts","x","y",,,"{2}","1","1","1"\r\n';
  const r = parseImportFile(csv, 'logins.csv');
  check('Firefox format', r.format === 'firefox', r.format);
  check('Firefox title from host', r.passwords.length === 1 && r.passwords[0].title === 'hepsiburada.com', r.passwords[0] && r.passwords[0].title);
  check('Firefox internal row skipped', r.skipped === 1, String(r.skipped));
});

run('1Password CSV', () => {
  const csv =
    'Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n' +
    'Binance,binance.com,alice,pw,otpauth://totp/Binance:alice?secret=JBSWY3DPEHPK3PXP,false,false,,\n';
  const r = parseImportFile(csv, '1PasswordExport.csv');
  check('1P format', r.format === '1password', r.format);
  check('1P url normalized', r.passwords[0].url === 'https://binance.com', r.passwords[0].url);
  check('1P totp', r.totp.length === 1 && r.totp[0].issuer === 'Binance');
});

run('LastPass CSV', () => {
  const csv =
    'url,username,password,totp,extra,name,grouping,fav\n' +
    'https://x.com,alice,pw,,,X,Social,0\n' +
    'http://sn,,,,"NoteType:Generic\nSecret line",Bank note,Finance,0\n';
  const r = parseImportFile(csv, 'lastpass_export.csv');
  check('LP format', r.format === 'lastpass', r.format);
  check('LP login + note', r.passwords.length === 1 && r.notes.length === 1);
  check('LP note content', r.notes[0].title === 'Bank note' && r.notes[0].content.includes('Secret line'));
  check('LP folder', r.passwords[0].folder === 'Social');
});

run('KeePassXC CSV', () => {
  const csv =
    '"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"\n' +
    '"Root/Internet","GitLab","al","pw","https://gitlab.com","","otpauth://totp/GitLab:al?secret=JBSWY3DPEHPK3PXP&issuer=GitLab","0","",""\n' +
    '"Root/Recycle Bin","Old","o","p","","","","0","",""\n';
  const r = parseImportFile(csv, 'keepass.csv');
  check('KP format', r.format === 'keepass', r.format);
  check('KP recycle bin skipped', r.passwords.length === 1 && r.skipped === 1);
  check('KP totp', r.totp.length === 1);
});

run('Proton Pass CSV', () => {
  const csv =
    'type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n' +
    'login,Reddit,https://reddit.com,me@proton.me,,pw,,,1,1,Personal\n' +
    'alias,Alias 1,,a@pm.me,,,,,1,1,Personal\n';
  const r = parseImportFile(csv, 'Proton Pass_export.csv');
  check('Proton format', r.format === 'proton', r.format);
  check('Proton email as username', r.passwords[0].username === 'me@proton.me', r.passwords[0].username);
  check('Proton alias -> note', r.notes.length === 1 && r.notes[0].title === 'Alias 1');
});

run('Dashlane CSV', () => {
  const csv =
    'username,username2,username3,title,password,note,url,category,otpSecret\n' +
    'alice,alt,,Netflix,pw,,netflix.com,Media,JBSWY3DPEHPK3PXP\n';
  const r = parseImportFile(csv, 'credentials.csv');
  check('Dashlane format', r.format === 'dashlane', r.format);
  check('Dashlane title', r.passwords[0].title === 'Netflix');
  check('Dashlane alt usernames', r.passwords[0].notes.includes('alt'));
  check('Dashlane totp', r.totp.length === 1);
});

run('Semicolon CSV', () => {
  const rows = parseCsv('name;url;username;password\nA;https://a.com;u;"p;w"\n');
  check('Semicolon delimiter', rows.length === 2 && rows[1][3] === 'p;w', JSON.stringify(rows));
});

run('Windows-1254 decode', () => {
  // "Şifre" in windows-1254: Ş=0xDE ifre
  const bytes = new Uint8Array([0xde, 0x69, 0x66, 0x72, 0x65]);
  const txt = decodeImportBytes(bytes.buffer);
  check('cp1254 fallback', txt === 'Şifre', txt);
});

run('Unknown file', () => {
  let msg = '';
  try {
    parseImportFile('foo,bar\n1,2\n', 'x.csv');
  } catch (e) {
    msg = e.message;
  }
  check('Unknown CSV rejected', msg.includes('Unrecognized'), msg);
});

// Render
const out = document.getElementById('out');
const passed = results.filter((r) => r.ok).length;
const summary = document.createElement('h1');
summary.id = 'summary';
summary.textContent = `${passed}/${results.length} PASSED`;
summary.style.color = passed === results.length ? '#3fb950' : '#f85149';
out.appendChild(summary);
for (const r of results) {
  const line = document.createElement('div');
  line.textContent = `${r.ok ? 'PASS' : 'FAIL'}  ${r.name}${r.ok ? '' : `  ->  ${r.detail}`}`;
  line.style.color = r.ok ? '#8b949e' : '#f85149';
  out.appendChild(line);
}
fetch('/dev/results?name=import', { method: 'POST', body: out.innerText }).catch(() => {});
