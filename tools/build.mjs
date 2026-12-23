// 用法：node build.mjs <page.html> <data.json> <輸出資料夾>
// data.json：{at, items, log, notes, evidence, brief, recs, insights, airules, sorting, entries, acks, calendar}，每個都是資料列陣列（含 id）
// 第一次先建立金鑰：MEANING_PW=<密碼> node build.mjs --keys <輸出資料夾>。之後更新只需要 pub.json，不需要密碼。
import {webcrypto as c} from 'node:crypto'; import fs from 'node:fs'; import path from 'node:path';
const s = c.subtle, b64 = (x) => Buffer.from(x).toString('base64'), here = path.dirname(new URL(import.meta.url).pathname);
const RSA = {name: 'RSA-OAEP', hash: 'SHA-256'};
if (process.argv[2] === '--keys') {
  const out = process.argv[3], pw = process.env.MEANING_PW; if (!pw) throw new Error('缺 MEANING_PW');
  if (fs.existsSync(path.join(out, 'key.json'))) throw new Error('key.json 已存在，不覆蓋');
  const kp = await s.generateKey({...RSA, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1])}, true, ['encrypt', 'decrypt']);
  const salt = c.getRandomValues(new Uint8Array(16)), iv = c.getRandomValues(new Uint8Array(12)), iterations = 600000;
  const base = await s.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  const aes = await s.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt, iterations}, base, {name: 'AES-GCM', length: 256}, false, ['encrypt']);
  const key = await s.encrypt({name: 'AES-GCM', iv}, aes, await s.exportKey('pkcs8', kp.privateKey));
  fs.writeFileSync(path.join(out, 'key.json'), JSON.stringify({salt: b64(salt), iv: b64(iv), iterations, key: b64(key)}));
  fs.writeFileSync(path.join(out, 'pub.json'), JSON.stringify({spki: b64(await s.exportKey('spki', kp.publicKey))}));
} else {
  const [, , page, dataFile, out] = process.argv, {at, ...data} = JSON.parse(fs.readFileSync(dataFile, 'utf8'));
  for (const k of ['items', 'log', 'notes', 'evidence', 'brief', 'recs', 'insights', 'airules', 'sorting', 'entries', 'acks', 'calendar']) if (!Array.isArray(data[k])) throw new Error('缺資料：' + k);
  if (!at || !data.items.length) throw new Error('缺 at 或 items');
  let html = fs.readFileSync(page, 'utf8');
  const swap = (a, b) => { if (!html.includes(a)) throw new Error('頁面找不到：' + a); html = html.replace(a, b); };
  swap('已記下，AI 會在每月 3 日分格並對照避險題。', '已複製。貼到專案聊天，Claude 就會記下。');
  swap('沒有存成功，文字還在，請再按一次。', '沒有複製成功，請再按一次。');
  swap('type="submit">記下<', 'type="submit">複製紀錄<');
  const {spki} = JSON.parse(fs.readFileSync(path.join(out, 'pub.json'), 'utf8')), raw = c.getRandomValues(new Uint8Array(32)), iv = c.getRandomValues(new Uint8Array(12));
  const wrapped = new Uint8Array(await s.encrypt({name: 'RSA-OAEP'}, await s.importKey('spki', Buffer.from(spki, 'base64'), RSA, false, ['encrypt']), raw));
  const ct = new Uint8Array(await s.encrypt({name: 'AES-GCM', iv}, await s.importKey('raw', raw, 'AES-GCM', false, ['encrypt']), new TextEncoder().encode(JSON.stringify({html, data, at}))));
  fs.writeFileSync(path.join(out, 'd.bin'), Buffer.concat([Buffer.from([wrapped.length >> 8, wrapped.length & 255]), wrapped, iv, ct]));
  fs.copyFileSync(path.join(here, 'shell.html'), path.join(out, 'index.html'));
  fs.writeFileSync(path.join(out, '.nojekyll'), '');
  console.log('ok', at, Object.fromEntries(Object.entries(data).map(([k, v]) => [k, v.length])));
}
