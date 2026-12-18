// Nutzung: TEAM_PW=<passwort> node build.mjs /tmp/content.json
// Verschluesselt den Inhalt (AES-256-GCM, PBKDF2) und schreibt index.html. content.json wird nie committed.
import fs from 'fs';
import crypto from 'crypto';

const pw = process.env.TEAM_PW;
if (!pw || pw.length < 8) { console.error('TEAM_PW fehlt oder ist kuerzer als 8 Zeichen'); process.exit(1); }
const content = fs.readFileSync(process.argv[2] || '/tmp/content.json', 'utf8');
const deck = JSON.parse(content);
if (!Array.isArray(deck.slides) || !deck.slides.length) { console.error('content.json braucht "slides"'); process.exit(1); }

const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12), iter = 310000;
const key = crypto.pbkdf2Sync(pw, salt, iter, 32, 'sha256');
const c = crypto.createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([c.update(content, 'utf8'), c.final(), c.getAuthTag()]);
const payload = JSON.stringify({ s: salt.toString('base64'), v: iv.toString('base64'), i: iter, c: ct.toString('base64') });
const html = fs.readFileSync(new URL('./viewer.html', import.meta.url), 'utf8').replace('__PAYLOAD__', () => payload);
fs.writeFileSync(new URL('./index.html', import.meta.url), html);
console.log('index.html geschrieben,', deck.slides.length, 'Folien');
