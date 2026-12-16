'use strict';
// صفحة الإعدادات: تفضيلات المظهر (تُحفظ في المتصفح فقط) وملخص أمان الحساب من الخادم
(() => {
const q = (s) => document.querySelector(s);
const root = document.documentElement;
const KEY = 'haris-prefs';
const DEFAULTS = { theme: 'light', size: 'normal', motion: 'full' };

function load() {
  try { return { ...DEFAULTS, ...JSON.parse(localStorage.getItem(KEY)) }; } catch { return { ...DEFAULTS }; }
}
function save(p) { try { localStorage.setItem(KEY, JSON.stringify(p)); } catch {} }
let prefs = load();

// زر الوضع في الهيدر يملك أيقونته ونصه، فنستخدمه للتبديل حتى يبقى الاثنان متزامنين
function applyTheme(theme) { if ((root.dataset.theme === 'dark') !== (theme === 'dark')) q('#theme').click(); }
function apply() {
  applyTheme(prefs.theme);
  root.dataset.size = prefs.size;
  root.dataset.motion = prefs.motion;
  q('#set-dark').checked = prefs.theme === 'dark';
  q('#set-motion').checked = prefs.motion === 'reduce';
  document.querySelectorAll('.seg [data-size]').forEach((b) => b.setAttribute('aria-checked', String(b.dataset.size === prefs.size)));
}
apply();

// أي تبديل من زر الهيدر يُحفظ فوراً (مستمع app.js سُجّل قبل هذا فيعمل أولاً)
q('#theme').addEventListener('click', () => {
  prefs.theme = root.dataset.theme === 'dark' ? 'dark' : 'light';
  q('#set-dark').checked = prefs.theme === 'dark';
  save(prefs);
});

q('#set-dark').addEventListener('change', (e) => { applyTheme(e.target.checked ? 'dark' : 'light'); });
q('#set-motion').addEventListener('change', (e) => { prefs.motion = e.target.checked ? 'reduce' : 'full'; save(prefs); apply(); });
document.querySelectorAll('.seg [data-size]').forEach((b) => b.addEventListener('click', () => { prefs.size = b.dataset.size; save(prefs); apply(); }));
q('#set-clear').addEventListener('click', () => { prefs = { ...DEFAULTS }; save(prefs); apply(); });

// ---------- أمان الحساب ----------
const time = (t) => new Date(t).toLocaleString('ar-SA-u-nu-latn', { hour: '2-digit', minute: '2-digit', day: 'numeric', month: 'short' });
async function account() {
  let me = { stage: 'none' };
  try { me = await api('me'); } catch {}
  const full = me.stage === 'full';
  q('#set-guest').hidden = full;
  q('#set-account').hidden = !full;
  if (!full) return;
  q('#set-user').textContent = me.username;
  q('#set-2fa').textContent = me.enabled ? 'مفعّل' : 'غير مفعّل';
  q('#set-2fa').className = 'tag ' + (me.enabled ? 'ok' : 'no');
  q('#set-backup').textContent = `${me.backupRemaining} من 6`;
  q('#set-session').textContent = time(me.sessionEndsAt);
}
function onRoute() { if (location.hash === '#settings') account(); }
addEventListener('hashchange', onRoute);
onRoute();

// الانتقال إلى تبويب محدد في لوحة التحكم
document.querySelectorAll('[data-open-tab]').forEach((a) => a.addEventListener('click', () => {
  setTimeout(() => q(`.tabs [data-tab="${a.dataset.openTab}"]`)?.click(), 50);
}));
})();
