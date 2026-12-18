// Tablet Time server: guardian alerts (Telegram) + background reminders (Web Push) + missed-dose detection.
// Secrets: BOT_TOKEN, SECRET, VAPID_PRIVATE, VAPID_PUBLIC, CONTACT (your email). D1 binding name: DB. Cron: * * * * *
const last = new Map();
const OK_HOST = /(\.googleapis\.com|\.mozilla\.com|\.push\.apple\.com|\.notify\.windows\.com)$/;
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const enc = new TextEncoder();
const tg = (env, m, b) => fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${m}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) });
const sign = async (env, id) => {
  const key = await crypto.subtle.importKey('raw', enc.encode(env.SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return [...new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(id)))].map(x => x.toString(16).padStart(2, '0')).join('').slice(0, 24);
};
async function guardian(env, code, text) {
  const [id, sig] = String(code).trim().split('.');
  if (!/^-?\d+$/.test(id) || sig !== await sign(env, id)) return false;
  return (await tg(env, 'sendMessage', { chat_id: id, text: 'Tablet Time: ' + String(text).slice(0, 300) })).ok;
}
async function push(env, ep) {
  const head = b64u(enc.encode('{"typ":"JWT","alg":"ES256"}'));
  const body = b64u(enc.encode(JSON.stringify({ aud: new URL(ep).origin, exp: Math.floor(Date.now() / 1000) + 43200, sub: 'mailto:' + env.CONTACT })));
  const key = await crypto.subtle.importKey('jwk', JSON.parse(env.VAPID_PRIVATE), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = b64u(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head + '.' + body)));
  return (await fetch(ep, { method: 'POST', headers: { Authorization: `vapid t=${head}.${body}.${sig}, k=${env.VAPID_PUBLIC}`, TTL: '3600', Urgency: 'high' } })).status;
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const reply = (t, status = 200) => new Response(t, { status, headers: { 'Access-Control-Allow-Origin': '*' } });
    if (!env.BOT_TOKEN || !env.SECRET) return reply('Set BOT_TOKEN and SECRET', 500);
    try {
      if (url.searchParams.get('key') === env.SECRET) {
        if (url.pathname === '/setup') return reply(await (await tg(env, 'setWebhook', { url: url.origin + '/tg', secret_token: env.SECRET })).text());
        if (url.pathname === '/keys') {
          const p = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
          return reply(JSON.stringify({ VAPID_PUBLIC: b64u(await crypto.subtle.exportKey('raw', p.publicKey)), VAPID_PRIVATE: JSON.stringify(await crypto.subtle.exportKey('jwk', p.privateKey)) }, null, 1));
        }
        if (url.pathname === '/dbsetup') {
          await env.DB.batch(['CREATE TABLE IF NOT EXISTS sub(ep TEXT PRIMARY KEY,name TEXT,tg TEXT,upd INTEGER)', 'CREATE TABLE IF NOT EXISTS dose(ep TEXT,id TEXT,hm INTEGER,med TEXT,PRIMARY KEY(ep,id))', 'CREATE INDEX IF NOT EXISTS dm ON dose(hm)', 'CREATE TABLE IF NOT EXISTS log(ep TEXT,id TEXT,med TEXT,state TEXT,at INTEGER,PRIMARY KEY(ep,id))', 'CREATE INDEX IF NOT EXISTS ls ON log(state)'].map(q => env.DB.prepare(q)));
          return reply('database ready');
        }
      }
      if (url.pathname === '/due') {
        const r = await env.DB.prepare("SELECT med FROM log WHERE ep=? AND state='sent' AND at>?").bind(url.searchParams.get('ep') || '', Date.now() - 1800000).all();
        return reply(r.results.map(x => x.med).join(', '));
      }
      if (req.method !== 'POST') return reply('ok');
      if (url.pathname === '/tg') {
        if (req.headers.get('x-telegram-bot-api-secret-token') !== env.SECRET) return reply('no', 403);
        const id = (await req.json()).message?.chat?.id;
        if (id) await tg(env, 'sendMessage', { chat_id: id, text: `Your Tablet Time guardian code:\n${id}.${await sign(env, String(id))}` });
        return reply('ok');
      }
      const raw = await req.text();
      if (raw.length > 20000) return reply('too large', 413);
      const d = JSON.parse(raw);
      if (url.pathname === '/alert') {
        const id = String(d.code).split('.')[0];
        if (Date.now() - (last.get(id) || 0) < 10000) return reply('slow down', 429);
        last.set(id, Date.now());
        return (await guardian(env, d.code, d.text)) ? reply('sent') : reply('failed', 403);
      }
      if (url.pathname === '/done') {
        await env.DB.prepare("UPDATE log SET state='done' WHERE ep=? AND id=? AND state='sent'").bind(String(d.ep), String(d.id)).run();
        return reply('ok');
      }
      if (url.pathname === '/sync') {
        const ep = String(d.sub?.endpoint || ''), u = new URL(ep);
        if (u.protocol !== 'https:' || !OK_HOST.test(u.hostname)) return reply('bad endpoint', 400);
        const tz = Math.max(-840, Math.min(840, +d.tz || 0));
        const doses = (Array.isArray(d.doses) ? d.doses : []).slice(0, 50).filter(x => /^([01]\d|2[0-3]):[0-5]\d$/.test(x.t));
        await env.DB.batch([
          env.DB.prepare('DELETE FROM dose WHERE ep=?').bind(ep),
          env.DB.prepare('INSERT OR REPLACE INTO sub VALUES(?,?,?,?)').bind(ep, String(d.name).slice(0, 40), String(d.tg || '').slice(0, 60), Date.now()),
          ...doses.map(x => env.DB.prepare('INSERT INTO dose VALUES(?,?,?,?)').bind(ep, String(x.id).slice(0, 20), (((+x.t.slice(0, 2)) * 60 + (+x.t.slice(3)) + tz) % 1440 + 1440) % 1440, String(x.med).slice(0, 60)))
        ]);
        return reply('ok');
      }
      return reply('not found', 404);
    } catch (e) { return reply('bad request', 400); }
  },
  async scheduled(ev, env) {
    const now = Date.now(), hm = Math.floor(now / 60000) % 1440;
    const due = (await env.DB.prepare('SELECT d.ep,d.id,d.med FROM dose d JOIN sub s ON s.ep=d.ep WHERE d.hm=?').bind(hm).all()).results;
    for (const x of due) {
      await env.DB.prepare("INSERT OR REPLACE INTO log VALUES(?,?,?,'sent',?)").bind(x.ep, x.id, x.med, now).run();
      const st = await push(env, x.ep).catch(() => 0);
      if (st === 404 || st === 410) await env.DB.batch([env.DB.prepare('DELETE FROM sub WHERE ep=?').bind(x.ep), env.DB.prepare('DELETE FROM dose WHERE ep=?').bind(x.ep)]);
    }
    const miss = (await env.DB.prepare("SELECT l.ep,l.id,l.med,s.name,s.tg FROM log l JOIN sub s ON s.ep=l.ep WHERE l.state='sent' AND l.at<?").bind(now - 720000).all()).results;
    for (const m of miss) {
      await env.DB.prepare("UPDATE log SET state='missed' WHERE ep=? AND id=?").bind(m.ep, m.id).run();
      if (m.tg) await guardian(env, m.tg, `${m.name} has not confirmed ${m.med}. Please call and check.`).catch(() => 0);
    }
    if (hm === 0) await env.DB.batch([env.DB.prepare('DELETE FROM log WHERE at<?').bind(now - 172800000), env.DB.prepare('DELETE FROM sub WHERE upd<?').bind(now - 5184000000)]);
  }
};
