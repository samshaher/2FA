'use strict';
// الواجهة فقط: كل قرار أمني يُتخذ في الخادم
const $ = (s) => document.querySelector(s);
const SECTIONS = ['login', 'setup', 'codes', 'verify', 'dash'];
let registering = false, useBackup = false, clockOffset = 0, lockUntil = 0, codes = [];

async function api(action, body, method = body ? 'POST' : 'GET') {
  const r = await fetch('/api?action=' + action, {
    method, credentials: 'same-origin',
    headers: method === 'POST' ? { 'Content-Type': 'application/json' } : {},
    body: method === 'POST' ? JSON.stringify(body || {}) : undefined,
  });
  const data = await r.json().catch(() => ({ error: 'تعذر الاتصال بالخادم' }));
  if (data.serverTime) clockOffset = data.serverTime - Date.now();
  if (!r.ok) throw Object.assign(new Error(data.error), data, { status: r.status });
  return data;
}

function notify(text, ok = false) {
  const a = $('#alert');
  a.textContent = text || '';
  a.hidden = !text;
  a.classList.toggle('ok', ok);
}
function fail(e) {
  if (e.retryAfter) { lockUntil = Date.now() + e.retryAfter * 1000; return tick(); }
  notify(e.message + (e.remaining ? ` — المحاولات المتبقية: ${e.remaining}` : ''));
  if (e.status === 401 && e.remaining === undefined) show('login');
}
// يلتقط الأخطاء ويمنع الإرسال المزدوج
const run = (fn) => async (event) => {
  event?.preventDefault();
  const button = event?.submitter || event?.currentTarget?.querySelector?.('button') || event?.currentTarget;
  if (button) button.disabled = true;
  notify('');
  try { await fn(event); } catch (e) { fail(e); }
  if (button) button.disabled = lockUntil > Date.now() && !!button.closest('form');
};

function show(name) {
  SECTIONS.forEach((s) => { $('#s-' + s).hidden = s !== name; });
  const step = { login: 0, setup: 1, codes: 1, verify: 2, dash: 3 }[name];
  [...$('#stepper').children].forEach((li, i) => { li.className = i === step ? 'on' : i < step ? 'done' : ''; });
  document.querySelectorAll('#p-demo form').forEach((f) => f.reset());
}

async function route(me) {
  if (me.stage === 'setup') {
    const { secret, uri } = await api('setup', {});
    $('#secret').textContent = secret.match(/.{1,4}/g).join(' ');
    drawQr(uri);
    show('setup');
  } else if (me.stage === 'pending') {
    setBackup(false);
    show('verify');
  } else if (me.stage === 'full') {
    showDashboard(me);
  } else show('login');
}

// رسم QR محلياً: المفتاح السري لا يُرسل لأي خدمة خارجية
function drawQr(text) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount(), cell = 8, quiet = 2, c = $('#qr');
  c.width = c.height = (n + quiet * 2) * cell;
  const g = c.getContext('2d');
  g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height);
  g.fillStyle = '#000';
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++)
    if (qr.isDark(y, x)) g.fillRect((x + quiet) * cell, (y + quiet) * cell, cell, cell);
}

const fmt = (t) => new Date(t).toLocaleString('ar-SA-u-ca-gregory-nu-latn', { dateStyle: 'medium', timeStyle: 'medium' });
function el(tag, text) { const e = document.createElement(tag); e.textContent = text; return e; }

function showDashboard(me) {
  const rows = [['المستخدم', me.username], ['نوع الحساب', me.demo ? 'تجريبي مؤقت' : 'دائم'],
    ['تاريخ الإنشاء', fmt(me.createdAt)], ['بداية الجلسة', fmt(me.loginAt)],
    ['انتهاء الجلسة', fmt(me.sessionEndsAt)], ['رموز الاسترداد المتبقية', String(me.backupRemaining)]];
  $('#info').replaceChildren(...rows.flatMap(([k, v]) => [el('dt', k), el('dd', v)]));
  show('dash');
  tab('overview');
}

async function tab(name) {
  ['overview', 'audit', 'inspect'].forEach((t) => { $('#t-' + t).hidden = t !== name; });
  document.querySelectorAll('.tabs button').forEach((b) => b.classList.toggle('on', b.dataset.tab === name));
  if (name === 'audit') {
    const { entries } = await api('audit');
    $('#audit').replaceChildren(...entries.map((x) => {
      const tr = el('tr', '');
      tr.className = x.level;
      tr.append(el('td', fmt(x.at)), el('td', x.event));
      return tr;
    }));
  }
  if (name === 'inspect') {
    const { serverTime, ...data } = await api('inspect');
    $('#inspect').textContent = JSON.stringify(data, null, 2);
  }
}

function showCodes(list) {
  codes = list;
  $('#codes').replaceChildren(...list.map((c) => el('li', c)));
  show('codes');
}

function setBackup(on) {
  useBackup = on;
  const input = $('#verify-form input');
  input.value = '';
  input.inputMode = on ? 'text' : 'numeric';
  input.maxLength = on ? 11 : 6;
  input.placeholder = on ? 'XXXXX-XXXXX' : '000000';
  input.style.letterSpacing = on ? '.1em' : '';
  $('#verify-label').textContent = on ? 'أدخل أحد رموز الاسترداد' : 'أدخل الرمز من تطبيق المصادقة';
  $('#use-backup span').textContent = on ? 'العودة إلى رمز التطبيق' : 'فقدت الهاتف؟ استخدم رمز استرداد';
  $('#timer').hidden = on;
}

let wasLocked = false;
function tick() {
  const left = 30 - Math.floor(((Date.now() + clockOffset) / 1000) % 30);
  $('#bar').value = left;
  $('#left').textContent = left;
  const wait = Math.ceil((lockUntil - Date.now()) / 1000);
  const locked = wait > 0;
  if (locked) notify(`🔒 قفل أمني مؤقت (Rate Limiting): حاول بعد ${wait} ثانية`);
  else if (wasLocked) notify('انتهى القفل، يمكنك المحاولة الآن', true);
  if (locked !== wasLocked) document.querySelectorAll('#p-demo form button').forEach((b) => { b.disabled = locked; });
  wasLocked = locked;
}
setInterval(tick, 500);
tick();

$('#login-form').addEventListener('submit', run(async (e) => {
  const me = await api(registering ? 'register' : 'login', Object.fromEntries(new FormData(e.target)));
  await route(me);
}));
// مقياس تقديري لقوة كلمة المرور (للتوعية، والقرار في الخادم)
function strength() {
  const p = $('#login-form [name=password]').value;
  const pool = [[/[a-z]/, 26], [/[A-Z]/, 26], [/\d/, 10], [/[^a-zA-Z\d]/, 32]].reduce((n, [r, s]) => n + (r.test(p) ? s : 0), 0);
  const bits = p ? Math.round(p.length * Math.log2(pool || 1)) : 0;
  $('#strength-bar').value = Math.min(100, bits);
  $('#strength-text').textContent = !p ? '' : bits < 45 ? 'ضعيفة' : bits < 70 ? 'متوسطة' : 'قوية';
}
$('#login-form [name=password]').addEventListener('input', strength);
function setRegister(on) {
  registering = on;
  $('#login-title').textContent = on ? 'إنشاء حساب جديد' : 'الخطوة 1: تسجيل الدخول';
  $('#login-btn span').textContent = on ? 'إنشاء الحساب' : 'دخول';
  $('#mode').textContent = on ? 'لدي حساب — تسجيل الدخول' : 'إنشاء حساب جديد';
  $('#strength').hidden = !on;
  strength();
}
$('#mode').addEventListener('click', () => { notify(''); setRegister(!registering); });

function demoHint(d) {
  $('#demo-hint').hidden = !d;
  if (!d) return;
  $('#demo-user').textContent = d.username;
  $('#demo-pass').textContent = d.password;
}
$('#demo').addEventListener('click', run(async () => {
  const { username, password } = await api('demo', {});
  setRegister(false);
  demoHint({ username, password });
  try { sessionStorage.setItem('demo', JSON.stringify({ username, password })); } catch {}
  $('#login-form').username.value = username;
  $('#login-form').password.value = password;
}));

$('#enable-form').addEventListener('submit', run(async (e) => {
  const data = await api('enable', { code: e.target.code.value });
  showCodes(data.codes);
}));
$('#verify-form').addEventListener('submit', run(async (e) => {
  await route(await api('verify', { code: e.target.code.value, backup: useBackup }));
}));
$('#use-backup').addEventListener('click', () => setBackup(!useBackup));
$('#manage-form').addEventListener('submit', run(async (e) => {
  const op = e.submitter.value;
  if (op === 'disable' && !confirm('تعطيل المصادقة الثنائية؟')) return;
  const data = await api(op, { password: e.target.password.value, code: e.target.code.value });
  if (op === 'regenerate') showCodes(data.codes); else await route(data);
}));

$('#copy').addEventListener('click', run(async () => {
  await navigator.clipboard.writeText(codes.join('\n'));
  notify('تم نسخ الرموز', true);
}));
$('#print').addEventListener('click', () => window.print());
$('#codes-done').addEventListener('click', run(async () => {
  codes = [];
  $('#codes').replaceChildren();
  await route(await api('me'));
}));
document.querySelectorAll('.tabs button').forEach((b) => b.addEventListener('click', run(() => tab(b.dataset.tab))));
$('#logout').addEventListener('click', run(async () => route(await api('logout', {}))));
$('#reset').addEventListener('click', run(async () => {
  if (!confirm('إعادة تهيئة التجربة؟ يُحذف الحساب التجريبي الحالي وينتهي تسجيل الدخول.')) return;
  await api('reset', {});
  try { sessionStorage.removeItem('demo'); } catch {}
  demoHint(null);
  setRegister(false);
  lockUntil = 0;
  show('login');
  notify('تمت إعادة التهيئة', true);
}));
$('#theme').addEventListener('click', () => {
  const dark = document.documentElement.dataset.theme !== 'dark';
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  const t = $('#theme'), label = dark ? 'تفعيل الوضع الفاتح' : 'تفعيل الوضع الداكن';
  t.setAttribute('aria-label', label); t.title = label;
  t.querySelector('i').className = 'ic hgi-stroke ' + (dark ? 'hgi-sun-03' : 'hgi-moon-02');
});

(async () => {
  try { demoHint(JSON.parse(sessionStorage.getItem('demo'))); } catch {}
  try { await route(await api('me')); } catch (e) { show('login'); fail(e); }
})();
