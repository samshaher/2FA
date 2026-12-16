'use strict';
// التنقل بين التبويبات، مختبر TOTP، حاسبة التخمين، والاختبار القصير
(() => {
const q = (s) => document.querySelector(s);
const views = [...document.querySelectorAll('.view')];

function route() {
  const name = views.some((v) => v.id === 'p-' + location.hash.slice(1)) ? location.hash.slice(1) : 'home';
  views.forEach((v) => { v.hidden = v.id !== 'p-' + name; });
  document.querySelectorAll('.side nav a').forEach((a) => a.classList.toggle('on', a.dataset.page === name));
  q('#side').classList.remove('open');
  window.scrollTo(0, 0);
}
addEventListener('hashchange', route);
route();
q('#menu').addEventListener('click', (e) => { e.stopPropagation(); q('#side').classList.toggle('open'); });
// إغلاق القائمة على الجوال عند النقر خارجها أو الضغط على Esc
document.addEventListener('click', (e) => { if (!q('#side').contains(e.target)) q('#side').classList.remove('open'); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') q('#side').classList.remove('open'); });

// ---------- مختبر TOTP (Web Crypto) ----------
const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
let key, lastStep;
async function newSecret() {
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  const text = [...bytes].map((b) => b.toString(2).padStart(8, '0')).join('').match(/.{5}/g).map((g) => A[parseInt(g, 2)]).join('');
  key = await crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  q('#lab-secret').textContent = text.match(/.{4}/g).join(' ');
  const qr = qrcode(0, 'M');
  qr.addData(`otpauth://totp/Lab?secret=${text}&issuer=Haris-Lab`);
  qr.make();
  const n = qr.getModuleCount(), c = q('#lab-qr');
  c.width = c.height = (n + 4) * 6;
  const g = c.getContext('2d');
  g.fillStyle = '#fff'; g.fillRect(0, 0, c.width, c.height);
  g.fillStyle = '#000';
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (qr.isDark(y, x)) g.fillRect((x + 2) * 6, (y + 2) * 6, 6, 6);
  lastStep = null;
}
async function lab() {
  if (!key || q('#p-lab').hidden) return;
  const now = Date.now() / 1000, step = Math.floor(now / 30);
  q('#lab-bar').value = 30 - Math.floor(now % 30);
  if (step === lastStep) return;
  lastStep = step;
  const msg = new DataView(new ArrayBuffer(8));
  msg.setBigUint64(0, BigInt(step));
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg.buffer));
  const off = h[19] & 15;
  const bin = new DataView(h.buffer).getUint32(off) & 0x7fffffff;
  q('#lab-counter').textContent = step;
  q('#lab-hmac').textContent = [...h].map((b) => b.toString(16).padStart(2, '0')).join('');
  q('#lab-offset').textContent = off;
  q('#lab-bin').textContent = bin;
  q('#lab-code').textContent = String(bin % 1e6).padStart(6, '0');
}
if (window.crypto?.subtle) {
  newSecret().then(lab);
  q('#lab-new').addEventListener('click', () => newSecret().then(lab));
  setInterval(lab, 500);
}

})();
