// ============================================================
//  Socks5 Hunter — شکارچی پروکسی SOCKS5 سالم با تست از مسیر ایران
// ============================================================
//  چطور کار می‌کند؟
//  ۱) از لیست‌های عمومی، پروکسی‌های کاندید جمع می‌کند.
//  ۲) اول پروکسی‌های ایرانی را پیدا و تأیید می‌کند (آی‌پی خروجی باید ایران باشد)
//     و چندتای سریع‌تر را به‌عنوان «واسط ایرانی» نگه می‌دارد.
//  ۳) بقیه‌ی پروکسی‌ها را زنجیره‌ای تست می‌کند:
//     ورکر ← واسط ایرانی ← پروکسی مقصد ← سایت تست
//     یعنی اتصال به پروکسی مقصد واقعاً از یک آی‌پی ایرانی انجام می‌شود.
//     اگر واسط ایرانی زنده نباشد، تست مستقیم انجام می‌شود و نتیجه با
//     برچسب «تست مستقیم» مشخص می‌شود تا با تست از ایران قاطی نشود.
//  ۴) سالم‌ها در KV ذخیره و موارد تازه به بات تلگرام فرستاده می‌شوند.
//
//  تنظیمات لازم در داشبورد کلادفلر:
//  - بایندینگ KV با نام دقیق: PROXIES
//  - متغیرها و سکرت‌ها (Settings → Variables and Secrets):
//      BOT_TOKEN  (از نوع Secret)  توکن بات تلگرام
//      CHAT_ID    (از نوع Text)    آی‌دی چتی که نتایج خودکار آنجا می‌رود
//                                  (بات به دستورهای هر چتی جواب می‌دهد؛ قفل آیدی ندارد)
//      ADMIN_KEY  (از نوع Secret)  یک رمز دلخواه برای مسیر /run
//  - کرون (Settings → Triggers → Cron):  */15 * * * *
// ============================================================

import { connect } from 'cloudflare:sockets';

// ---------- منابع لیست پروکسی (قابل ویرایش) ----------
const SOURCES_ALL = [
  'https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5',
  'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt',
  'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt',
  'https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=text&protocol=socks5',
];
const SOURCES_IR = [
  'https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5&country=IR',
  'https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=text&protocol=socks5&country=IR',
];

const TEST_HOST = 'ip-api.com'; // سرویس تشخیص آی‌پی و کشور خروجی
const TEST_PATH = '/json/?fields=status,country,countryCode,query';
const MAX_HEALTHY = 100;
const HEALTHY_TTL_MS = 2 * 60 * 60 * 1000; // سالم‌ها حداکثر ۲ ساعت در لیست می‌مانند

// ---------- ابزارهای کمکی ----------
function withTimeout(promise, ms) {
  return Promise.race([
    promise,
    new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), ms)),
  ]);
}

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let i = 0;
  async function worker() {
    while (i < items.length) {
      const idx = i++;
      try { results[idx] = await fn(items[idx], idx); }
      catch { results[idx] = null; }
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length || 1) }, worker));
  return results;
}

async function getJSON(env, key, fallback) {
  // خطای خواندن از KV نباید مثل «لیست خالی» دیده شود؛ وگرنه چرخه‌ی بعدی
  // لیست سالم‌ها را خالی ذخیره می‌کند. خطا را بالا می‌فرستیم تا آن چرخه متوقف شود.
  const v = await env.PROXIES.get(key);
  if (v == null) return fallback;
  try { return JSON.parse(v); } catch { return fallback; }
}

function flag(cc) {
  if (!cc || cc.length !== 2) return '🏳️';
  return String.fromCodePoint(...[...cc.toUpperCase()].map(c => 127397 + c.charCodeAt(0)));
}

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// ---------- لایه‌ی سوکت برای پروتکل SOCKS5 ----------
class Sock {
  constructor(socket) {
    this.socket = socket;
    this.writer = socket.writable.getWriter();
    this.reader = socket.readable.getReader();
    this.buf = new Uint8Array(0);
  }
  async write(bytes) { await this.writer.write(bytes); }
  async fill(min) {
    while (this.buf.length < min) {
      const { value, done } = await this.reader.read();
      if (done) throw new Error('socket closed');
      const nb = new Uint8Array(this.buf.length + value.length);
      nb.set(this.buf); nb.set(value, this.buf.length);
      this.buf = nb;
    }
  }
  async readExact(n) {
    await this.fill(n);
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }
  async readSome() {
    if (this.buf.length) { const b = this.buf; this.buf = new Uint8Array(0); return b; }
    const { value, done } = await this.reader.read();
    return done ? null : value;
  }
  close() { try { this.socket.close(); } catch {} }
}

async function socksHandshake(sock) {
  await sock.write(new Uint8Array([5, 1, 0])); // نسخه ۵، یک روش، بدون احراز هویت
  const res = await sock.readExact(2);
  if (res[0] !== 5 || res[1] !== 0) throw new Error('socks auth rejected');
}

async function socksConnect(sock, host, port) {
  const ipParts = host.split('.').map(Number);
  const isIP = ipParts.length === 4 && ipParts.every(n => Number.isInteger(n) && n >= 0 && n <= 255);
  let req;
  if (isIP) {
    req = new Uint8Array([5, 1, 0, 1, ...ipParts, (port >> 8) & 255, port & 255]);
  } else {
    const enc = new TextEncoder().encode(host);
    req = new Uint8Array(5 + enc.length + 2);
    req.set([5, 1, 0, 3, enc.length], 0);
    req.set(enc, 5);
    req.set([(port >> 8) & 255, port & 255], 5 + enc.length);
  }
  await sock.write(req);
  const head = await sock.readExact(4);
  if (head[1] !== 0) throw new Error('socks connect failed: ' + head[1]);
  const atyp = head[3];
  if (atyp === 1) await sock.readExact(6);
  else if (atyp === 3) { const l = (await sock.readExact(1))[0]; await sock.readExact(l + 2); }
  else if (atyp === 4) await sock.readExact(18);
}

async function httpGetJson(sock, host, path) {
  const req = `GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n`;
  await sock.write(new TextEncoder().encode(req));
  let data = new Uint8Array(0);
  while (data.length < 16384) {
    const chunk = await sock.readSome();
    if (!chunk) break;
    const nb = new Uint8Array(data.length + chunk.length);
    nb.set(data); nb.set(chunk, data.length);
    data = nb;
    const text = new TextDecoder().decode(data);
    const start = text.indexOf('{');
    if (start >= 0 && text.slice(start).includes('}')) break;
  }
  const text = new TextDecoder().decode(data);
  const start = text.indexOf('{');
  if (start < 0) throw new Error('no json in response');
  return JSON.parse(text.slice(start));
}

// تست مستقیم یک پروکسی: ورکر ← پروکسی ← سایت تست
async function testDirect(ip, port, timeoutMs = 9000) {
  const t0 = Date.now();
  let sock;
  try {
    const raw = connect({ hostname: ip, port });
    sock = new Sock(raw);
    await withTimeout((async () => {
      await socksHandshake(sock);
      await socksConnect(sock, TEST_HOST, 80);
      const j = await httpGetJson(sock, TEST_HOST, TEST_PATH);
      if (j.status !== 'success') throw new Error('ip-api failed');
      return j;
    })(), timeoutMs).then(j => { sock._result = j; });
    const j = sock._result;
    return { ok: true, country: j.country, countryCode: j.countryCode, exitIp: j.query, latency: Date.now() - t0 };
  } catch {
    return { ok: false };
  } finally {
    if (sock) sock.close();
  }
}

// تست زنجیره‌ای: ورکر ← واسط ایرانی ← پروکسی مقصد ← سایت تست
async function testChained(relay, ip, port, timeoutMs = 14000) {
  const t0 = Date.now();
  let sock;
  try {
    const raw = connect({ hostname: relay.ip, port: relay.port });
    sock = new Sock(raw);
    await withTimeout((async () => {
      await socksHandshake(sock);                    // دست‌دادن با واسط ایرانی
      await socksConnect(sock, ip, port);             // تونل تا پروکسی مقصد
      await socksHandshake(sock);                     // دست‌دادن با پروکسی مقصد
      await socksConnect(sock, TEST_HOST, 80);        // تونل تا سایت تست
      const j = await httpGetJson(sock, TEST_HOST, TEST_PATH);
      if (j.status !== 'success') throw new Error('ip-api failed');
      return j;
    })(), timeoutMs).then(j => { sock._result = j; });
    const j = sock._result;
    return { ok: true, country: j.country, countryCode: j.countryCode, exitIp: j.query, latency: Date.now() - t0 };
  } catch {
    return { ok: false };
  } finally {
    if (sock) sock.close();
  }
}

// ---------- جمع‌آوری لیست‌های کاندید ----------
function extractProxies(text, out) {
  const re = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{2,5})/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const oct = [m[1], m[2], m[3], m[4]].map(Number);
    const port = Number(m[5]);
    if (oct.every(n => n <= 255) && port > 0 && port <= 65535) {
      out.set(oct.join('.') + ':' + port, { ip: oct.join('.'), port });
    }
  }
}

async function fetchSource(url, out) {
  try {
    const r = await fetch(url, { headers: { 'User-Agent': 'Mozilla/5.0' } });
    if (!r.ok) return;
    const text = await r.text();
    if (url.includes('geonode')) {
      try {
        const j = JSON.parse(text);
        for (const d of j.data || []) {
          const port = parseInt(d.port, 10);
          if (d.ip && port > 0) {
            const ccRaw = d.countryCode || (d.country && d.country.length === 2 ? d.country : '');
            const item = { ip: d.ip, port };
            if (ccRaw) item.cc = String(ccRaw).toUpperCase();
            out.set(d.ip + ':' + port, item);
          }
        }
        return;
      } catch { /* اگر JSON نبود، مثل متن معمولی استخراج کن */ }
    }
    extractProxies(text, out);
  } catch { /* منبع در دسترس نبود؛ بقیه‌ی منابع کافی‌اند */ }
}

async function refreshCandidates(env) {
  const all = new Map(), ir = new Map();
  await mapLimit(SOURCES_ALL, 4, u => fetchSource(u, all));
  await mapLimit(SOURCES_IR, 2, u => fetchSource(u, ir));
  await env.PROXIES.put('cand_all', JSON.stringify([...all.values()].slice(0, 600)));
  await env.PROXIES.put('cand_ir', JSON.stringify([...ir.values()].slice(0, 150)));
  await env.PROXIES.put('cand_ts', String(Date.now()));
}

// ---------- امتیازدهی پروکسی (از ۱۰۰) ----------
// سرعت تا ۵۰ + پایداری (هر بار زنده ماندن در بازبینی) تا ۳۰ + تست از ایران ۲۰ / مستقیم ۵
function scoreOf(latency, hits, via) {
  const lat = Math.max(0, 50 * (1 - latency / 3000));
  const stab = Math.min(30, Math.max(1, hits || 1) * 5);
  const v = via === 'IR' ? 20 : 5;
  return Math.round(lat + stab + v);
}

function subnetOf(ip) { return ip.split('.').slice(0, 3).join('.'); }

// تست یک کاندید با بهترین مسیر موجود (زنجیره‌ای از ایران، وگرنه مستقیم)
async function testOne(c, relays) {
  if (relays.length) {
    let r = await testChained(relays[0], c.ip, c.port);
    if (!r.ok && relays[1]) r = await testChained(relays[1], c.ip, c.port); // شانس دوم با واسط دیگر
    return { r, via: 'IR' };
  }
  return { r: await testDirect(c.ip, c.port, 9000), via: 'direct' };
}

// ---------- چرخه‌ی اصلی تست ----------
async function runCycle(env) {
  const now = Date.now();
  const ts = parseInt((await env.PROXIES.get('cand_ts')) || '0', 10);
  if (now - ts > 30 * 60 * 1000) await refreshCandidates(env);

  const candAll = await getJSON(env, 'cand_all', []);
  const candIr = await getJSON(env, 'cand_ir', []);
  const stats = await getJSON(env, 'stats', {}); // آمار موفقیت کشورها: { CC: {t, a} }

  // --- مرحله ۱: ساخت و نگهداری استخر واسط‌های ایرانی ---
  const oldRelays = await getJSON(env, 'relays', []);
  const relaySet = new Map();
  for (const r of oldRelays) relaySet.set(r.ip + ':' + r.port, { ip: r.ip, port: r.port });
  for (const c of candIr.slice(0, 12)) relaySet.set(c.ip + ':' + c.port, c);
  const relayTests = await mapLimit([...relaySet.values()].slice(0, 12), 6, async c => {
    const r = await testDirect(c.ip, c.port, 9000);
    return r.ok && r.countryCode === 'IR'
      ? { ip: c.ip, port: c.port, exitIp: r.exitIp, latency: r.latency, checkedAt: now }
      : null;
  });
  const relays = relayTests.filter(Boolean).sort((a, b) => a.latency - b.latency).slice(0, 5);
  await env.PROXIES.put('relays', JSON.stringify(relays));
  const relayKeys = new Set(relays.map(r => r.ip + ':' + r.port));

  const healthy = await getJSON(env, 'healthy', []);
  const healthyMap = new Map(healthy.map(h => [h.ip + ':' + h.port, h]));
  const newOnes = [];

  // --- مرحله ۲: بازبینی سالم‌های قبلی (پایداری + حذف فوری مرده‌ها) ---
  const toRecheck = [...healthyMap.values()].sort((a, b) => a.checkedAt - b.checkedAt).slice(0, 10);
  await mapLimit(toRecheck, 6, async h => {
    const { r, via } = await testOne(h, relays);
    const key = h.ip + ':' + h.port;
    if (r && r.ok) {
      const hits = (h.hits || 1) + 1;
      healthyMap.set(key, { ...h, country: r.country, countryCode: r.countryCode, latency: r.latency, via, hits, score: scoreOf(r.latency, hits, via), checkedAt: now });
    } else {
      healthyMap.delete(key); // مرده؛ فوری از لیست می‌پرد
    }
  });

  // --- مرحله ۳: انتخاب دسته — بخشی متمرکز (رنج و کشور موفق)، بقیه چرخشی ---
  const hotSubnets = new Set([...healthyMap.values()].map(h => subnetOf(h.ip)));
  const topCountries = new Set(
    Object.entries(stats)
      .filter(([, s]) => s.t >= 10)
      .sort((a, b) => (b[1].a / b[1].t) - (a[1].a / a[1].t))
      .slice(0, 3)
      .map(([cc]) => cc)
  );
  const inBatch = new Set();
  const batch = [];
  const pushCand = c => {
    const key = c.ip + ':' + c.port;
    if (relayKeys.has(key) || healthyMap.has(key) || inBatch.has(key)) return;
    inBatch.add(key);
    batch.push(c);
  };

  // سهم متمرکز: تا ۱۲ تا از رنج‌های داغ یا کشورهای موفق، با نشانگر چرخشی جدا
  const focusedPool = candAll.filter(c => hotSubnets.has(subnetOf(c.ip)) || (c.cc && topCountries.has(c.cc)));
  let fcursor = parseInt((await env.PROXIES.get('fcursor')) || '0', 10);
  for (let k = 0; k < focusedPool.length && batch.length < 12; k++) {
    pushCand(focusedPool[(fcursor + k) % focusedPool.length]);
  }
  if (focusedPool.length) {
    fcursor = (fcursor + batch.length) % focusedPool.length;
    await env.PROXIES.put('fcursor', String(fcursor));
  }

  // سهم چرخشی: ادامه‌ی لیست از نشانگر اصلی تا سقف ۳۰
  let cursor = parseInt((await env.PROXIES.get('cursor')) || '0', 10);
  let scanned = 0;
  for (let k = 0; k < candAll.length && batch.length < 30; k++) {
    scanned++;
    pushCand(candAll[(cursor + k) % candAll.length]);
  }
  if (candAll.length) {
    cursor = (cursor + scanned) % candAll.length;
    await env.PROXIES.put('cursor', String(cursor));
  }

  // --- مرحله ۴: تست دسته و ثبت آمار و امتیاز ---
  const results = await mapLimit(batch, 6, async c => {
    const { r, via } = await testOne(c, relays);
    return { c, r, via };
  });

  for (const { c, r, via } of results) {
    if (c.cc) { const s = stats[c.cc] || (stats[c.cc] = { t: 0, a: 0 }); s.t++; if (r && r.ok) s.a++; }
    if (r && r.ok) {
      const s = stats[r.countryCode] || (stats[r.countryCode] = { t: 0, a: 0 });
      if (!c.cc || c.cc !== r.countryCode) { s.t++; s.a++; }
      const key = c.ip + ':' + c.port;
      const prev = healthyMap.get(key);
      const hits = prev ? (prev.hits || 1) + 1 : 1;
      const entry = { ip: c.ip, port: c.port, country: r.country, countryCode: r.countryCode, latency: r.latency, via, hits, score: scoreOf(r.latency, hits, via), firstSeen: prev?.firstSeen || now, checkedAt: now };
      if (!prev) newOnes.push(entry);
      healthyMap.set(key, entry);
    }
  }
  await env.PROXIES.put('stats', JSON.stringify(stats));

  const pruned = [...healthyMap.values()]
    .filter(h => now - h.checkedAt < HEALTHY_TTL_MS)
    .sort((a, b) => (b.score || 0) - (a.score || 0) || a.latency - b.latency)
    .slice(0, MAX_HEALTHY);
  await env.PROXIES.put('healthy', JSON.stringify(pruned));

  // --- مرحله ۵: ارسال تازه‌ها به تلگرام ---
  if (newOnes.length) {
    newOnes.sort((a, b) => (b.score || 0) - (a.score || 0));
    await sendTelegram(env, formatList(newOnes, '🟢 پروکسی‌های سالم تازه پیدا شد'));
  }
  return { relays: relays.length, tested: batch.length, newFound: newOnes.length, healthy: pruned.length };
}

// ---------- تلگرام ----------
function formatList(list, title) {
  const lines = [title + ' (' + list.length + ' تا)', ''];
  list.forEach((p, i) => {
    const via = p.via === 'IR' ? '✅ تست از ایران' : '⚪ تست مستقیم';
    lines.push(`${i + 1}. <code>${p.ip}:${p.port}</code>  📲 <a href="tg://socks?server=${p.ip}&port=${p.port}">اتصال</a>`);
    lines.push(`   ${flag(p.countryCode)} ${esc(p.country)} • ${p.latency}ms • ${via} • ⭐ ${p.score ?? '—'}`);
  });
  lines.push('', 'SOCKS5 • روی «اتصال» بزن تا تلگرام خودش پروکسی رو فعال کنه؛ برای کپی روی آی‌پی:پورت بزن');
  return lines.join('\n');
}

async function sendTelegram(env, text, chatId) {
  const chunks = [];
  let cur = '';
  for (const line of text.split('\n')) {
    if ((cur + line + '\n').length > 3800) { chunks.push(cur); cur = ''; }
    cur += line + '\n';
  }
  if (cur) chunks.push(cur);
  for (const ch of chunks) {
    await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/sendMessage`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId ?? env.CHAT_ID, text: ch, parse_mode: 'HTML', disable_web_page_preview: true }),
    });
  }
}

async function handleTelegramUpdate(env, update, ctx) {
  const msg = update.message;
  if (!msg || !msg.text) return;
  const chatId = msg.chat.id; // به هر چتی که دستور بفرستد، همان‌جا جواب بده
  const text = msg.text.trim();

  if (text.startsWith('/start')) {
    await sendTelegram(env,
      '🤖 شکارچی پروکسی SOCKS5\n\n' +
      '/list — لیست فعلی سالم‌ها\n' +
      '/best — بهترین‌ها بر اساس امتیاز\n' +
      '/relays — وضعیت واسط‌های ایرانی\n' +
      '/run — اجرای فوری یک دور تست\n\n' +
      'پروکسی‌های تازه هم به‌صورت خودکار همین‌جا فرستاده می‌شن.', chatId);
  } else if (text.startsWith('/list')) {
    const healthy = await getJSON(env, 'healthy', []);
    if (!healthy.length) await sendTelegram(env, 'فعلاً پروکسی سالمی توی لیست نیست؛ یه کم صبر کن یا /run بزن.', chatId);
    else await sendTelegram(env, formatList(healthy.slice(0, 40), '📋 لیست پروکسی‌های سالم فعلی'), chatId);
  } else if (text.startsWith('/best')) {
    const healthy = await getJSON(env, 'healthy', []);
    if (!healthy.length) await sendTelegram(env, 'فعلاً پروکسی سالمی توی لیست نیست؛ یه کم صبر کن یا /run بزن.', chatId);
    else {
      const top = [...healthy].sort((a, b) => (b.score || 0) - (a.score || 0) || a.latency - b.latency).slice(0, 10);
      await sendTelegram(env, formatList(top, '🏆 بهترین پروکسی‌ها بر اساس امتیاز'), chatId);
    }
  } else if (text.startsWith('/relays')) {
    const relays = await getJSON(env, 'relays', []);
    if (!relays.length) await sendTelegram(env, '⚠️ الان هیچ واسط ایرانی زنده‌ای نیست؛ تست‌ها موقتاً مستقیم انجام می‌شن.', chatId);
    else {
      const lines = relays.map((r, i) => `${i + 1}. <code>${r.ip}:${r.port}</code> • ${r.latency}ms`);
      await sendTelegram(env, '🇮🇷 واسط‌های ایرانی فعال:\n\n' + lines.join('\n'), chatId);
    }
  } else if (text.startsWith('/run')) {
    await sendTelegram(env, '⏳ یه دور تست شروع شد…', chatId);
    ctx.waitUntil(runCycle(env)
      .then(s => sendTelegram(env, `✅ دور تست تموم شد.\nواسط ایرانی فعال: ${s.relays}\nتست‌شده این دور: ${s.tested}\nتازه پیدا شده: ${s.newFound}\nمجموع سالم‌ها: ${s.healthy}`, chatId))
      .catch(() => sendTelegram(env, '❌ دور تست با خطا مواجه شد.', chatId)));
  }
}

// ---------- نقطه‌های ورود ورکر ----------
export default {
  // وب‌هوک تلگرام و مسیرهای HTTP
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (request.method === 'POST') {
      try {
        const update = await request.json();
        ctx.waitUntil(handleTelegramUpdate(env, update, ctx));
      } catch { /* بدنه‌ی نامعتبر؛ نادیده بگیر */ }
      return new Response('ok');
    }

    if (url.pathname === '/run') {
      if (!env.ADMIN_KEY || url.searchParams.get('key') !== env.ADMIN_KEY) {
        return new Response('forbidden', { status: 403 });
      }
      ctx.waitUntil(runCycle(env));
      return new Response('test cycle started');
    }

    // صفحه‌ی وضعیت ساده
    const healthy = await getJSON(env, 'healthy', []);
    const relays = await getJSON(env, 'relays', []);
    return new Response(
      `<!doctype html><meta charset="utf-8"><title>Socks5 Hunter</title>` +
      `<body style="font-family:sans-serif;padding:2rem">` +
      `<h1>🕵️ Socks5 Hunter</h1>` +
      `<p>واسط‌های ایرانی فعال: <b>${relays.length}</b></p>` +
      `<p>پروکسی‌های سالم فعلی: <b>${healthy.length}</b></p>` +
      `<p>نتایج کامل در بات تلگرام ارسال می‌شود.</p></body>`,
      { headers: { 'content-type': 'text/html; charset=utf-8' } }
    );
  },

  // کرون: هر بار یک چرخه‌ی تست
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runCycle(env));
  },
};
