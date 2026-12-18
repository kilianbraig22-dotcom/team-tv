// Befehle (node build.mjs <befehl> ...):
//   live <content.json>            TEAM_PW=<einfaches Passwort>, optional LIVE_ID=<id>  -> index.html (verschluesselt) + live.json
//   archive <content.json> <id>    haengt die Sitzung (id = JJJJ-MM-TT-HHMM) verschluesselt ans Archiv: archiv/<id>.json + archiv/list.json
//                                  (Public-Key-Verschluesselung, braucht KEIN Archiv-Passwort)
//   clear                          index.html = Platzhalter "Keine aktuelle Sitzung" (ohne Passwort) + live.json leeren
//   init-archive                   einmalig: ARCHIV_PW=<starkes Passwort> -> archiv/key.json, archiv/pub.json, archiv/index.html
// content.json und Passwoerter werden nie committed.
import fs from 'fs';
import crypto from 'crypto';

const here = p => new URL(p, import.meta.url);
const cmd = ['live', 'archive', 'clear', 'init-archive'].includes(process.argv[2]) ? process.argv[2] : 'live';
const args = process.argv.slice(['live', 'archive', 'clear', 'init-archive'].includes(process.argv[2]) ? 3 : 2);
const die = m => { console.error(m); process.exit(1); };
const viewer = payload => fs.readFileSync(here('./viewer.html'), 'utf8').replace('__PAYLOAD__', () => JSON.stringify(payload));
const readDeck = f => {
  const content = fs.readFileSync(f || '/tmp/content.json', 'utf8');
  const deck = JSON.parse(content);
  if (!Array.isArray(deck.slides) || !deck.slides.length) die('content.json braucht "slides"');
  return content;
};
const b64 = b => b.toString('base64');

if (cmd === 'live') {
  const pw = process.env.TEAM_PW;
  if (!pw || pw.length < 6) die('TEAM_PW fehlt oder ist kuerzer als 6 Zeichen');
  const content = readDeck(args[0]);
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12), iter = 310000;
  const key = crypto.pbkdf2Sync(pw, salt, iter, 32, 'sha256');
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(content, 'utf8'), c.final(), c.getAuthTag()]);
  fs.writeFileSync(here('./index.html'), viewer({ s: b64(salt), v: b64(iv), i: iter, c: b64(ct) }));
  fs.writeFileSync(here('./live.json'), JSON.stringify({ id: process.env.LIVE_ID || String(Date.now()) }) + '\n');
  console.log('index.html geschrieben,', JSON.parse(content).slides.length, 'Folien');
} else if (cmd === 'archive') {
  const content = readDeck(args[0]);
  const id = args[1];
  if (!/^\d{4}-\d{2}-\d{2}-\d{4}$/.test(id || '')) die('id muss JJJJ-MM-TT-HHMM sein');
  const pub = crypto.createPublicKey({ key: Buffer.from(JSON.parse(fs.readFileSync(here('./archiv/pub.json'), 'utf8')).spki, 'base64'), format: 'der', type: 'spki' });
  const aes = crypto.randomBytes(32), iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', aes, iv);
  const ct = Buffer.concat([c.update(content, 'utf8'), c.final(), c.getAuthTag()]);
  const k = crypto.publicEncrypt({ key: pub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, aes);
  fs.writeFileSync(here(`./archiv/${id}.json`), JSON.stringify({ k: b64(k), v: b64(iv), c: b64(ct) }));
  const lf = here('./archiv/list.json');
  const list = fs.existsSync(lf) ? JSON.parse(fs.readFileSync(lf, 'utf8')) : [];
  if (!list.includes(id)) list.push(id);
  fs.writeFileSync(lf, JSON.stringify(list.sort()) + '\n');
  console.log('archiviert:', id);
} else if (cmd === 'clear') {
  const deck = { title: 'Team', slides: [{ type: 'statement', kicker: 'Teamsitzung', text: 'Keine aktuelle Sitzung', sub: 'Frühere Sitzungen liegen im Archiv.' }] };
  fs.writeFileSync(here('./index.html'), viewer({ plain: deck }));
  fs.writeFileSync(here('./live.json'), JSON.stringify({ id: '' }) + '\n');
  console.log('index.html geleert');
} else if (cmd === 'init-archive') {
  const pw = process.env.ARCHIV_PW;
  if (!pw || pw.length < 16) die('ARCHIV_PW fehlt oder ist kuerzer als 16 Zeichen');
  fs.mkdirSync(here('./archiv/'), { recursive: true });
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' });
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12), iter = 600000;
  const key = crypto.pbkdf2Sync(pw, salt, iter, 32, 'sha256');
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(pkcs8), c.final(), c.getAuthTag()]);
  fs.writeFileSync(here('./archiv/key.json'), JSON.stringify({ s: b64(salt), v: b64(iv), i: iter, c: b64(ct) }));
  fs.writeFileSync(here('./archiv/pub.json'), JSON.stringify({ spki: b64(publicKey.export({ type: 'spki', format: 'der' })) }));
  if (!fs.existsSync(here('./archiv/list.json'))) fs.writeFileSync(here('./archiv/list.json'), '[]\n');
  fs.writeFileSync(here('./archiv/index.html'), viewer({ archive: true }));
  console.log('Archiv eingerichtet');
}
