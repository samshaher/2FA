'use strict';
// كل العمليات التشفيرية في الخادم، ولا يصل أي مفتاح إلى المتصفح.
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const pbkdf2 = promisify(crypto.pbkdf2);

const ITERATIONS = 600000; // توصية OWASP لـ PBKDF2-HMAC-SHA256

function masterKey() {
  const hex = process.env.APP_KEY;
  if (hex && /^[0-9a-fA-F]{64}$/.test(hex)) return Buffer.from(hex, 'hex');
  // على Vercel نرفض العمل دون مفتاح صحيح بدل استخدام مفتاح افتراضي
  if (process.env.VERCEL) throw new Error('APP_KEY is missing or not 64 hex characters');
  global.__devKey = global.__devKey || crypto.randomBytes(32);
  return global.__devKey;
}
// مفتاح مستقل لكل غرض (HKDF)
const subKey = (label) =>
  Buffer.from(crypto.hkdfSync('sha256', masterKey(), Buffer.alloc(0), label, 32));

async function hashPassword(password, saltHex, iterations = ITERATIONS) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const hash = await pbkdf2(password, salt, iterations, 32, 'sha256');
  return { salt: salt.toString('hex'), hash: hash.toString('hex'), iterations };
}

const safeEqual = (a, b) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

// AES-256-GCM: يربط النص المشفّر بصاحبه عبر AAD فلا يمكن نقله لحساب آخر
function encrypt(plain, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', subKey('totp-secret'), iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return { iv: iv.toString('hex'), ciphertext: ct.toString('hex'), tag: c.getAuthTag().toString('hex') };
}
function decrypt(box, aad) {
  const d = crypto.createDecipheriv('aes-256-gcm', subKey('totp-secret'), Buffer.from(box.iv, 'hex'), { authTagLength: 16 });
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(Buffer.from(box.tag, 'hex'));
  return Buffer.concat([d.update(Buffer.from(box.ciphertext, 'hex')), d.final()]).toString('utf8');
}

const backupHash = (code, uid) =>
  crypto.createHmac('sha256', subKey('backup-codes')).update(uid + ':' + code).digest('hex');

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const token = () => crypto.randomBytes(32).toString('base64url');

module.exports = { ITERATIONS, hashPassword, safeEqual, encrypt, decrypt, backupHash, sha256, token };
