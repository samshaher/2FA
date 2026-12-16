'use strict';
// طبقة التخزين: Upstash Redis على Vercel، وذاكرة مؤقتة عند التجربة محلياً.
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

function memory() {
  const db = (global.__mem = global.__mem || new Map()); // key -> {v, exp}
  const get = (k) => {
    const e = db.get(k);
    if (e && e.exp && e.exp <= Date.now()) { db.delete(k); return undefined; }
    return e;
  };
  const put = (k, v, exp = 0) => db.set(k, { v, exp });
  return async ([cmd, k, ...a]) => {
    const e = get(k);
    switch (cmd) {
      case 'GET': return e ? e.v : null;
      case 'SET': {
        const nx = a.includes('NX'), ex = a.indexOf('EX');
        if (nx && e) return null;
        put(k, String(a[0]), ex > 0 ? Date.now() + a[ex + 1] * 1000 : 0);
        return 'OK';
      }
      case 'DEL': return [k, ...a].filter((x) => get(x) && db.delete(x)).length;
      case 'INCR': case 'DECR': {
        const n = Number(e ? e.v : 0) + (cmd === 'INCR' ? 1 : -1);
        put(k, String(n), e ? e.exp : 0);
        return n;
      }
      case 'EXPIRE': if (e) e.exp = Date.now() + a[0] * 1000; return e ? 1 : 0;
      case 'TTL': return !e ? -2 : !e.exp ? -1 : Math.ceil((e.exp - Date.now()) / 1000);
      case 'SADD': { const s = e ? e.v : new Set(); a.forEach((x) => s.add(x)); put(k, s, e ? e.exp : 0); return a.length; }
      case 'SREM': return e && e.v.delete(a[0]) ? 1 : 0;
      case 'SMEMBERS': return e ? [...e.v] : [];
      case 'LPUSH': { const l = e ? e.v : []; l.unshift(a[0]); put(k, l, e ? e.exp : 0); return l.length; }
      case 'LTRIM': if (e) e.v = e.v.slice(a[0], a[1] + 1); return 'OK';
      case 'LRANGE': return e ? e.v.slice(a[0], a[1] + 1) : [];
      default: throw new Error('unsupported ' + cmd);
    }
  };
}

function upstash() {
  return async (command) => {
    const r = await fetch(URL_, {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(command),
    });
    const j = await r.json();
    if (!r.ok || j.error) throw new Error('redis: ' + (j.error || r.status));
    return j.result;
  };
}

let cmd;
module.exports = (...command) => {
  if (!cmd) {
    if (URL_ && TOKEN) cmd = upstash();
    else if (process.env.VERCEL) throw new Error('Redis is not configured');
    else cmd = memory();
  }
  return cmd(command);
};
