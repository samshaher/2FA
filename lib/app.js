'use strict';
const crypto = require('node:crypto');
const db = require('./store');
const C = require('./crypto');
const T = require('./totp');

const MAX_TRIES = 3;
const LOCKS = [30, 300, 3600];          // قفل متصاعد بالثواني
const DEMO_TTL = 2 * 3600;              // عمر الحساب التجريبي
const SESSION_TTL = { pending: 300, setup: 900, full: 1800 };

const COMMON = new Set(['password', '12345678', '123456789', '1234567890', 'qwerty123', 'password1', 'password123', '11111111', 'iloveyou', 'admin123']);

class Fail extends Error {
  constructor(status, message, extra) { super(message); this.status = status; this.extra = extra; }
}

// ---------- المستخدمون وسجل التدقيق ----------
const userKey = (u) => 'user:' + u;
const loadUser = async (u) => { const s = await db('GET', userKey(u)); return s ? JSON.parse(s) : null; };
async function saveUser(user) {
  await db('SET', userKey(user.username), JSON.stringify(user), ...(user.demo ? ['EX', ttlLeft(user)] : []));
}
const ttlLeft = (user) => Math.max(1, Math.ceil((user.expiresAt - Date.now()) / 1000));
async function audit(user, event, level = 'info') {
  const key = 'audit:' + user.id;
  await db('LPUSH', key, JSON.stringify({ at: Date.now(), event, level }));
  await db('LTRIM', key, 0, 99);
  if (user.demo) await db('EXPIRE', key, ttlLeft(user));
}

// ---------- منع التخمين ----------
// العدّاد يُزاد "قبل" التحقق (عملية ذرّية) فلا تتجاوزه الطلبات المتزامنة
async function guard(scope, user, verify) {
  const lockKey = 'lock:' + scope, failKey = 'fail:' + scope, levelKey = 'level:' + scope;
  const locked = (s) => new Fail(429, 'تم قفل المحاولات مؤقتاً لحماية الحساب', { retryAfter: s });
  const ttl = await db('TTL', lockKey);
  if (ttl > 0) throw locked(ttl);
  const n = await db('INCR', failKey);
  if (n === 1) await db('EXPIRE', failKey, 86400);
  if (n > MAX_TRIES) throw locked(Math.max(1, await db('TTL', lockKey)));

  let result;
  try { result = await verify(); }
  catch (e) { await db('DECR', failKey); throw e; }   // إعادة استخدام رمز أو خطأ داخلي لا يُحسب تخميناً
  if (result) { await db('DEL', failKey); return result; }

  if (user) await audit(user, 'محاولة تحقق فاشلة', 'warn');
  if (n < MAX_TRIES) throw new Fail(401, 'البيانات غير صحيحة', { remaining: MAX_TRIES - n });
  const level = await db('INCR', levelKey);
  await db('EXPIRE', levelKey, 86400);
  const seconds = LOCKS[Math.min(level, LOCKS.length) - 1];
  await db('SET', lockKey, '1', 'EX', seconds);
  await db('EXPIRE', failKey, seconds);
  if (user) await audit(user, `قفل مؤقت (Rate Limiting) لمدة ${seconds} ثانية`, 'danger');
  throw locked(seconds);
}

// التحقق من رمز TOTP مع منع إعادة الاستخدام
async function checkTotp(user, secret, code) {
  const step = T.match(secret, code);
  if (step === null) return false;
  const lastKey = 'laststep:' + user.id;
  const last = Number(await db('GET', lastKey) || 0);
  const fresh = step > last && await db('SET', `used:${user.id}:${step}`, '1', 'NX', 'EX', 120);
  if (!fresh) {
    await audit(user, 'حظر إعادة استخدام رمز (Anti-Replay)', 'danger');
    throw new Fail(409, 'هذا الرمز استُخدم من قبل. انتظر الرمز التالي في تطبيق المصادقة.');
  }
  await db('SET', lastKey, step, 'EX', 120);
  return true;
}

// ---------- الجلسات ----------
const readCookie = (req) => /(?:^|;\s*)sid=([\w-]+)/.exec(req.headers.cookie || '')?.[1];
function setCookie(res, value, maxAge) {
  const secure = process.env.VERCEL ? '; Secure' : '';
  res.setHeader('Set-Cookie', `sid=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure}`);
}
async function endSession(req) {
  const t = readCookie(req);
  if (t) await db('DEL', 'sess:' + C.sha256(t));
}
// رمز جلسة جديد عند كل ترقية صلاحية (منع Session Fixation)
async function startSession(req, res, user, stage) {
  await endSession(req);
  const t = C.token();
  const session = { username: user.username, uid: user.id, stage, createdAt: Date.now() };
  await db('SET', 'sess:' + C.sha256(t), JSON.stringify(session), 'EX', SESSION_TTL[stage]);
  setCookie(res, t, SESSION_TTL[stage]);
  return session;
}
async function getSession(req) {
  const t = readCookie(req);
  if (!t) return null;
  const s = await db('GET', 'sess:' + C.sha256(t));
  if (!s) return null;
  const session = JSON.parse(s), user = await loadUser(session.username);
  return user && user.id === session.uid ? { session, user } : null;
}
async function need(req, ...stages) {
  const ctx = await getSession(req);
  if (!ctx || !stages.includes(ctx.session.stage)) throw new Fail(401, 'انتهت الجلسة، سجّل الدخول من جديد');
  return ctx;
}

// ---------- أدوات ----------
async function limitIp(req, name, max, seconds) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim();
  const key = `ip:${name}:${C.sha256(ip).slice(0, 16)}`;
  const n = await db('INCR', key);
  if (n === 1) await db('EXPIRE', key, seconds);
  if (n > max) throw new Fail(429, 'طلبات كثيرة من جهازك، حاول لاحقاً', { retryAfter: Math.max(1, await db('TTL', key)) });
}
function credentials(body) {
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!/^[a-z0-9_.-]{3,32}$/.test(username)) throw new Fail(400, 'اسم المستخدم: 3–32 حرفاً إنجليزياً أو رقماً');
  if (password.length < 8 || password.length > 128) throw new Fail(400, 'كلمة المرور: من 8 إلى 128 خانة');
  return { username, password };
}
async function createUser(username, password, demo) {
  const p = await C.hashPassword(password);
  const user = {
    id: crypto.randomUUID(), username, demo, expiresAt: demo ? Date.now() + DEMO_TTL * 1000 : null,
    createdAt: Date.now(), password: p, enabled: false, secret: null,
  };
  const ok = await db('SET', userKey(username), JSON.stringify(user), 'NX', ...(demo ? ['EX', DEMO_TTL] : []));
  if (!ok) throw new Fail(409, 'اسم المستخدم مستخدم من قبل');
  await audit(user, 'إنشاء حساب', 'success');
  return user;
}
async function newBackupCodes(user) {
  const A = 'ABCDEFGHJKMNPQRSTVWXYZ23456789';
  const codes = Array.from({ length: 6 }, () => {
    const s = Array.from({ length: 10 }, () => A[crypto.randomInt(A.length)]).join('');
    return s.slice(0, 5) + '-' + s.slice(5);
  });
  const key = 'backup:' + user.id;
  await db('DEL', key);
  await db('SADD', key, ...codes.map((c) => C.backupHash(c.replace('-', ''), user.id)));
  if (user.demo) await db('EXPIRE', key, ttlLeft(user));
  return codes;
}
const view = async (user, session) => ({
  username: user.username, stage: session.stage, enabled: user.enabled, demo: user.demo,
  createdAt: user.createdAt, loginAt: session.createdAt,
  sessionEndsAt: session.createdAt + SESSION_TTL[session.stage] * 1000,
  backupRemaining: (await db('SMEMBERS', 'backup:' + user.id)).length,
});
// إعادة تأكيد الهوية قبل العمليات الحساسة
async function reauth(user, body) {
  await guard('pw:' + user.username, user, async () => {
    const h = await C.hashPassword(String(body.password || '').slice(0, 128), user.password.salt, user.password.iterations);
    return C.safeEqual(h.hash, user.password.hash);
  });
  await guard('otp:' + user.username, user, () =>
    checkTotp(user, C.decrypt(user.secret, user.id), String(body.code || '')));
}

// ---------- نقاط الواجهة البرمجية ----------
const actions = {
  async register(req, res, body) {
    await limitIp(req, 'register', 20, 3600);
    const { username, password } = credentials(body);
    if (COMMON.has(password.toLowerCase())) throw new Fail(400, 'كلمة المرور شائعة جداً، اختر غيرها');
    if (username.startsWith('demo_')) throw new Fail(400, 'البادئة demo_ محجوزة للحسابات التجريبية');
    const user = await createUser(username, password, false);
    return view(user, await startSession(req, res, user, 'setup'));
  },

  async demo(req, res) {
    await limitIp(req, 'demo', 30, 3600);
    const username = 'demo_' + crypto.randomBytes(3).toString('hex');
    const password = 'Demo-' + crypto.randomBytes(6).toString('base64url');
    await createUser(username, password, true);
    return { username, password };
  },

  async login(req, res, body) {
    await limitIp(req, 'login', 100, 600);
    const { username, password } = credentials(body);
    const user = await loadUser(username);
    await guard('pw:' + username, user, async () => {
      // نحسب التجزئة حتى لو لم يوجد المستخدم، كي لا يكشف زمن الرد وجود الحساب
      const p = user?.password || { salt: '00'.repeat(16), iterations: C.ITERATIONS, hash: '' };
      const h = await C.hashPassword(password, p.salt, p.iterations);
      return !!user && C.safeEqual(h.hash, p.hash);
    });
    await audit(user, 'كلمة مرور صحيحة', 'info');
    const stage = user.enabled ? 'pending' : 'setup';
    return view(user, await startSession(req, res, user, stage));
  },

  async setup(req) {
    const { user } = await need(req, 'setup');
    if (user.enabled) throw new Fail(409, 'المصادقة الثنائية مفعّلة');
    if (!user.secret) { user.secret = C.encrypt(T.newSecret(), user.id); await saveUser(user); }
    const secret = C.decrypt(user.secret, user.id);
    return { secret, uri: T.uri(secret, user.username) };
  },

  async enable(req, res, body) {
    const { user } = await need(req, 'setup');
    if (user.enabled || !user.secret) throw new Fail(409, 'ابدأ الإعداد من جديد');
    await guard('otp:' + user.username, user, () =>
      checkTotp(user, C.decrypt(user.secret, user.id), String(body.code || '')));
    user.enabled = true;
    await saveUser(user);
    const codes = await newBackupCodes(user);
    await audit(user, 'تفعيل المصادقة الثنائية 2FA', 'success');
    return { ...await view(user, await startSession(req, res, user, 'full')), codes };
  },

  async verify(req, res, body) {
    const { user } = await need(req, 'pending');
    const backup = body.backup === true;
    await guard('otp:' + user.username, user, async () => {
      if (!backup) return checkTotp(user, C.decrypt(user.secret, user.id), String(body.code || ''));
      const code = String(body.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 20);
      // SREM ذرّية: لا يمكن استخدام الرمز الاحتياطي مرتين
      return (await db('SREM', 'backup:' + user.id, C.backupHash(code, user.id))) === 1;
    });
    await db('DEL', 'level:otp:' + user.username);
    await audit(user, backup ? 'دخول باستخدام رمز احتياطي' : 'تسجيل دخول ناجح', 'success');
    return view(user, await startSession(req, res, user, 'full'));
  },

  async me(req) {
    const ctx = await getSession(req);
    return ctx ? view(ctx.user, ctx.session) : { stage: 'none' };
  },

  async audit(req) {
    const { user } = await need(req, 'full');
    return { entries: (await db('LRANGE', 'audit:' + user.id, 0, 99)).map((s) => JSON.parse(s)) };
  },

  async inspect(req) {
    const { user } = await need(req, 'full');
    return {
      'كلمة المرور': { algorithm: 'PBKDF2-HMAC-SHA256', ...user.password },
      'المفتاح السري': { algorithm: 'AES-256-GCM', ...user.secret },
      'رموز الاسترداد المتبقية': { algorithm: 'HMAC-SHA-256', hashes: await db('SMEMBERS', 'backup:' + user.id) },
    };
  },

  async regenerate(req, res, body) {
    const { user } = await need(req, 'full');
    await reauth(user, body);
    const codes = await newBackupCodes(user);
    await audit(user, 'توليد رموز استرداد جديدة', 'info');
    return { codes };
  },

  async disable(req, res, body) {
    const { user } = await need(req, 'full');
    await reauth(user, body);
    Object.assign(user, { enabled: false, secret: null });
    await saveUser(user);
    await db('DEL', 'backup:' + user.id);
    await audit(user, 'تعطيل المصادقة الثنائية', 'warn');
    return view(user, await startSession(req, res, user, 'setup'));
  },

  async logout(req, res) {
    const ctx = await getSession(req);
    if (ctx) await audit(ctx.user, 'تسجيل خروج');
    await endSession(req);
    setCookie(res, '', 0);
    return { stage: 'none' };
  },

  // إعادة التهيئة: تحذف الحساب التجريبي الحالي فقط، ولا تمس حسابات الآخرين
  async reset(req, res) {
    const ctx = await getSession(req);
    if (ctx?.user.demo) {
      const { id, username } = ctx.user;
      await db('DEL', userKey(username), 'audit:' + id, 'backup:' + id, 'laststep:' + id,
        ...['pw:', 'otp:'].flatMap((s) => ['lock:', 'fail:', 'level:'].map((p) => p + s + username)));
    }
    await endSession(req);
    setCookie(res, '', 0);
    return { stage: 'none' };
  },
};
const GET = new Set(['me', 'audit', 'inspect']);

async function handler(req, res) {
  const send = (status, data) => {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.end(JSON.stringify({ ...data, serverTime: Date.now() }));
  };
  try {
    const name = new URL(req.url, 'http://x').searchParams.get('action');
    if (!Object.hasOwn(actions, name)) throw new Fail(404, 'غير موجود');
    if (req.method !== (GET.has(name) ? 'GET' : 'POST')) throw new Fail(405, 'طريقة غير مسموحة');
    let body = {};
    if (req.method === 'POST') {
      // حماية CSRF: نوع المحتوى JSON + مطابقة المصدر (مع SameSite=Strict)
      if (!String(req.headers['content-type']).startsWith('application/json')) throw new Fail(415, 'JSON فقط');
      const origin = req.headers.origin;
      if (origin && new URL(origin).host !== req.headers.host) throw new Fail(403, 'مصدر غير مسموح');
      body = req.body ?? await readBody(req);
      if (typeof body !== 'object' || body === null) throw new Fail(400, 'طلب غير صالح');
    }
    send(200, await actions[name](req, res, body));
  } catch (e) {
    if (e instanceof Fail) return send(e.status, { error: e.message, ...e.extra });
    console.error(e.message);
    send(500, { error: 'خطأ في الخادم. راجع إعداد APP_KEY وقاعدة Redis.' });
  }
}
async function readBody(req) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 4096) throw new Fail(413, 'الطلب كبير');
  }
  try { return JSON.parse(raw || '{}'); } catch { throw new Fail(400, 'طلب غير صالح'); }
}
module.exports = handler;
