'use strict';
// TOTP حسب RFC 6238 (HMAC-SHA1، 6 أرقام، 30 ثانية) — متوافق مع Google و Microsoft Authenticator
const crypto = require('node:crypto');
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEP = 30;

function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  let bits = 0, value = 0;
  const out = [];
  for (const ch of str.replace(/=+$/, '').toUpperCase()) {
    const i = ALPHABET.indexOf(ch);
    if (i < 0) throw new Error('bad base32');
    value = ((value << 5) | i) & 0xffff;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function hotp(key, counter, digits = 6) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', key).update(msg).digest();
  const off = h[h.length - 1] & 0x0f;
  return String((h.readUInt32BE(off) & 0x7fffffff) % 10 ** digits).padStart(digits, '0');
}
const stepAt = (ms = Date.now()) => Math.floor(ms / 1000 / STEP);
const newSecret = () => base32Encode(crypto.randomBytes(20));

// يعيد رقم النافذة الزمنية المطابقة (مع هامش ±1 لفرق ساعة الجوال) أو null
function match(secret, code, ms = Date.now()) {
  if (!/^\d{6}$/.test(code)) return null;
  const key = base32Decode(secret), now = stepAt(ms);
  for (const d of [0, -1, 1]) {
    if (crypto.timingSafeEqual(Buffer.from(hotp(key, now + d)), Buffer.from(code))) return now + d;
  }
  return null;
}
const uri = (secret, user) =>
  `otpauth://totp/${encodeURIComponent('Jazan-2FA:' + user)}?secret=${secret}&issuer=Jazan-2FA&algorithm=SHA1&digits=6&period=30`;

module.exports = { base32Encode, base32Decode, hotp, stepAt, newSecret, match, uri, STEP };
