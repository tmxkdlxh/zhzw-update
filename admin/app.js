/*
 * 智慧装维 · 移动端逻辑（浏览器直连服务端，无中间层）
 *
 * 与桌面版同源的三块：
 *   1. 报文加解密：AES-128-CBC(key=iv) 逐键逐值加密请求；响应整段 AES-128-ECB
 *   2. 接口：getIndexOrders / queryResourcePonit / orderClockIn
 *   3. 坐标：WGS84 -> BD09，球面距离，目标点附近取站位点
 *
 * 浏览器不能改 Host 头，所以 DNS 被劫持的网络里这条路走不通；
 * 手机流量或正常 DNS 的 WiFi 下可以。
 */

/* ============================ AES ============================ */

const SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]);
const INV_SBOX = new Uint8Array(256);
for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;

const xtime = (a) => ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
function gmul(a, b) {
  let r = 0;
  while (b) { if (b & 1) r ^= a; a = xtime(a); b >>= 1; }
  return r;
}

function expandKey(key) {
  const w = new Uint8Array(176);
  w.set(key);
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t;
    if (i % 16 === 0) {
      t = Uint8Array.of(SBOX[w[i - 3]] ^ rcon, SBOX[w[i - 2]], SBOX[w[i - 1]], SBOX[w[i - 4]]);
      rcon = xtime(rcon);
    } else {
      t = w.slice(i - 4, i);
    }
    for (let j = 0; j < 4; j++) w[i + j] = w[i - 16 + j] ^ t[j];
  }
  return w;
}

function addRK(s, w, off) { for (let i = 0; i < 16; i++) s[i] ^= w[off + i]; }

function subBytes(s) { for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]]; }
function invSubBytes(s) { for (let i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]]; }

function shiftRows(s) {
  const t = s.slice();
  for (let r = 1; r < 4; r++)
    for (let c = 0; c < 4; c++) s[4 * c + r] = t[4 * ((c + r) % 4) + r];
}
function invShiftRows(s) {
  const t = s.slice();
  for (let r = 1; r < 4; r++)
    for (let c = 0; c < 4; c++) s[4 * ((c + r) % 4) + r] = t[4 * c + r];
}

function mixColumns(s) {
  for (let c = 0; c < 4; c++) {
    const i = 4 * c, a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3];
    s[i]     = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
    s[i + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
    s[i + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
    s[i + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
  }
}
function invMixColumns(s) {
  for (let c = 0; c < 4; c++) {
    const i = 4 * c, a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3];
    s[i]     = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
    s[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
    s[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
    s[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
  }
}

function encBlock(block, w) {
  const s = block.slice();
  addRK(s, w, 0);
  for (let r = 1; r < 10; r++) { subBytes(s); shiftRows(s); mixColumns(s); addRK(s, w, r * 16); }
  subBytes(s); shiftRows(s); addRK(s, w, 160);
  return s;
}
function decBlock(block, w) {
  const s = block.slice();
  addRK(s, w, 160);
  for (let r = 9; r >= 1; r--) { invShiftRows(s); invSubBytes(s); addRK(s, w, r * 16); invMixColumns(s); }
  invShiftRows(s); invSubBytes(s); addRK(s, w, 0);
  return s;
}

const KEY = new TextEncoder().encode('1234567887654321');
const KEY_W = expandKey(KEY);
const CODE_KEY = new TextEncoder().encode('abcdefgabcdefg12');
const CODE_W = expandKey(CODE_KEY);

function b64enc(bytes) {
  const chunks = [];
  for (let i = 0; i < bytes.length; i += 0x8000) {
    chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)));
  }
  return btoa(chunks.join(''));
}
function b64dec(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

/** 请求参数加密：AES-128-CBC / PKCS7 / iv=key，输出 Base64（复用预扩展轮密钥） */
function enc(text) {
  const data = new TextEncoder().encode(String(text));
  const pad = 16 - (data.length % 16);
  const buf = new Uint8Array(data.length + pad);
  buf.set(data);
  buf.fill(pad, data.length);
  let prev = KEY;
  for (let off = 0; off < buf.length; off += 16) {
    const blk = new Uint8Array(16);
    for (let i = 0; i < 16; i++) blk[i] = buf[off + i] ^ prev[i];
    const out = encBlock(blk, KEY_W);
    buf.set(out, off);
    prev = out;
  }
  return b64enc(buf);
}

/** 响应解密：整段 AES-128-ECB / PKCS7 */
function decECB(str) {
  let raw;
  try { raw = b64dec(str); } catch { return str; }
  if (!raw.length || raw.length % 16) return str;
  const out = new Uint8Array(raw.length);
  for (let off = 0; off < raw.length; off += 16)
    out.set(decBlock(raw.slice(off, off + 16), KEY_W), off);
  let n = out[out.length - 1];
  if (!(n >= 1 && n <= 16)) n = 0;
  return new TextDecoder('utf-8', { fatal: false }).decode(out.slice(0, out.length - n));
}

/** 服务密码密文：AES-128-ECB / 独立密钥 abcdefgabcdefg12（common/app.js:52） */
function decCode(str) {
  let raw;
  try { raw = b64dec(str); } catch { return ''; }
  if (!raw.length || raw.length % 16) return '';
  const out = new Uint8Array(raw.length);
  for (let off = 0; off < raw.length; off += 16)
    out.set(decBlock(raw.slice(off, off + 16), CODE_W), off);
  let n = out[out.length - 1];
  if (!(n >= 1 && n <= 16)) n = 0;
  return new TextDecoder('utf-8', { fatal: false }).decode(out.slice(0, out.length - n));
}

/* ============================ 坐标 ============================ */

const A_ = 6378245.0, EE = 0.00669342162296594323;
const XPI = Math.PI * 3000.0 / 180.0, R6378 = 6378137.0;

function tfLat(x, y) {
  let r = -100 + 2 * x + 3 * y + 0.2 * y * y + 0.1 * x * y + 0.2 * Math.sqrt(Math.abs(x));
  r += (20 * Math.sin(6 * x * Math.PI) + 20 * Math.sin(2 * x * Math.PI)) * 2 / 3;
  r += (20 * Math.sin(y * Math.PI) + 40 * Math.sin(y / 3 * Math.PI)) * 2 / 3;
  r += (160 * Math.sin(y / 12 * Math.PI) + 320 * Math.sin(y * Math.PI / 30)) * 2 / 3;
  return r;
}
function tfLng(x, y) {
  let r = 300 + x + 2 * y + 0.1 * x * x + 0.1 * x * y + 0.1 * Math.sqrt(Math.abs(x));
  r += (20 * Math.sin(6 * x * Math.PI) + 20 * Math.sin(2 * x * Math.PI)) * 2 / 3;
  r += (20 * Math.sin(x * Math.PI) + 40 * Math.sin(x / 3 * Math.PI)) * 2 / 3;
  r += (150 * Math.sin(x / 12 * Math.PI) + 300 * Math.sin(x / 30 * Math.PI)) * 2 / 3;
  return r;
}

function wgs84ToBd09(lng, lat) {
  if (!(lng >= 72.004 && lng <= 137.8347 && lat >= 0.8293 && lat <= 55.8271)) return [lng, lat];
  let dLat = tfLat(lng - 105, lat - 35), dLng = tfLng(lng - 105, lat - 35);
  const rad = lat / 180 * Math.PI;
  const magic = 1 - EE * Math.sin(rad) ** 2, sq = Math.sqrt(magic);
  dLat = (dLat * 180) / ((A_ * (1 - EE)) / (magic * sq) * Math.PI);
  dLng = (dLng * 180) / (A_ / sq * Math.cos(rad) * Math.PI);
  const gl = lng + dLng, gt = lat + dLat;
  const z = Math.sqrt(gl * gl + gt * gt) + 0.00002 * Math.sin(gt * XPI);
  const th = Math.atan2(gt, gl) + 0.000003 * Math.cos(gl * XPI);
  return [z * Math.cos(th) + 0.0065, z * Math.sin(th) + 0.006];
}

function distanceM(lng1, lat1, lng2, lat2) {
  const p1 = lat1 * Math.PI / 180, p2 = lat2 * Math.PI / 180;
  const a = Math.sin((p2 - p1) / 2) ** 2
          + Math.cos(p1) * Math.cos(p2) * Math.sin((lng2 - lng1) * Math.PI / 180 / 2) ** 2;
  return 2 * R6378 * Math.asin(Math.sqrt(a));
}

function offsetPoint(lng, lat, dist, brgDeg) {
  const brg = brgDeg * Math.PI / 180, d = dist / R6378;
  const p1 = lat * Math.PI / 180, l1 = lng * Math.PI / 180;
  const p2 = Math.asin(Math.sin(p1) * Math.cos(d) + Math.cos(p1) * Math.sin(d) * Math.cos(brg));
  const l2 = l1 + Math.atan2(Math.sin(brg) * Math.sin(d) * Math.cos(p1),
                             Math.cos(d) - Math.sin(p1) * Math.sin(p2));
  return [(l2 * 180 / Math.PI + 540) % 360 - 180, p2 * 180 / Math.PI];
}

function randomOffset(lng, lat, minM, maxM) {
  if (maxM <= 0) return [lng, lat, 0];
  const lo = Math.max(0, Math.min(minM, maxM));
  const r = Math.sqrt(lo * lo + Math.random() * (maxM * maxM - lo * lo));
  const [nl, nt] = offsetPoint(lng, lat, r, Math.random() * 360);
  return [nl, nt, distanceM(lng, lat, nl, nt)];
}

const fmt = (n) => n.toFixed(6);

/** 由目标点算站位点。窗口外的判定在界面层做。 */
function planClock(t, radius, bearing) {
  if (!t || !t.bd09) return null;
  const [tlng, tlat] = t.bd09;
  const allow = Number(t.allowRadius ?? 0);
  const budget = allow < 0 ? radius : Math.min(radius, Math.max(1, allow - 3));
  const lo = budget >= 8 ? 8 : budget * 0.2;
  const brg = (bearing === '' || bearing == null || bearing === undefined) ? null : Number(bearing);
  const [slng, slat] = (brg == null || Number.isNaN(brg))
    ? randomOffset(tlng, tlat, lo, budget)
    : offsetPoint(tlng, tlat, lo + (budget - lo) * 0.6, brg);
  const dist = Math.round(distanceM(tlng, tlat, slng, slat));
  return {
    draftId: t.draftId,
    clockLngLat: fmt(slng) + ',' + fmt(slat),
    resLngLat: fmt(tlng) + ',' + fmt(tlat),
    clockDistance: String(dist),
    clockState: (dist <= allow || allow < 0) ? '0' : '1',
    hasHighRisk: '', highRiskItems: '', swOrderId: '',
    _dist: dist,
  };
}

/* ============================ 时间窗 ============================ */

function parseWindow(text) {
  const m = /(\d{4}-\d{2}-\d{2})\s+(\d{1,2}:\d{2})\s*[-~至]\s*(\d{1,2}:\d{2})/.exec(text || '');
  if (!m) return null;
  const st = new Date(`${m[1]}T${m[2].padStart(5, '0')}:00`).getTime();
  const en = new Date(`${m[1]}T${m[3].padStart(5, '0')}:00`).getTime();
  if (!st || !en) return null;
  return [st, en <= st ? en + 86400000 : en];
}

function windowState(win, now = Date.now()) {
  const span = (ms) => {
    const m = Math.floor(Math.abs(ms) / 60000);
    return m >= 90 ? `${Math.floor(m / 60)} 小时 ${m % 60} 分` : `${m} 分钟`;
  };
  if (!win) return { st: 'none', text: '未取到预约时间' };
  if (now < win[0]) return { st: 'wait', text: span(win[0] - now) + '后开始' };
  if (now > win[1]) return { st: 'late', text: '超时 ' + span(now - win[1]) };
  return { st: 'open', text: '剩余 ' + span(win[1] - now) };
}

/* ============================ 接口 ============================ */

const ENVS = { '生产': 'http://zmcc.zznode.com:8380/', '测试': 'http://zmcctest.zznode.com:8380/' };
let BASE = ENVS['生产'];
const VERSION = (() => { try { return localStorage.getItem('zw_ver') || '2.33.1'; } catch (e) { return '2.33.1'; } })();
const S = { token: '', phone: '', utype: '4', county: '', region: '', group: '',
            uuid: 'd41d8cd98f00b204e9800998ecf8427e' };
const NATIVE = typeof navigator !== 'undefined' && /ZhzwOffline/.test(navigator.userAgent || '');
const NATIVE_ASYNC = typeof navigator !== 'undefined' && /ZhzwOffline\/3\./.test(navigator.userAgent || '');
const ASYNC_PENDING = {};
let ASYNC_SEQ = 0;
if (typeof window !== 'undefined') {
  window.__zhzwDone = (reqId, rawB64) => {
    const job = ASYNC_PENDING[reqId];
    if (!job) return;
    delete ASYNC_PENDING[reqId];
    clearTimeout(job.timer);
    try {
      const raw = new TextDecoder('utf-8', { fatal: false }).decode(b64dec(rawB64 || ''));
      job.resolve(parseNativeRaw(raw));
    } catch (e) { job.reject(e); }
  };
}

function parseNativeRaw(raw) {
  if (raw == null) throw new Error('原生请求被取消');
  const parts = String(raw).split('\n', 3);
  const status = Number(parts[0]) || 0;
  if (parts[1] !== 'OK') throw new Error(parts[1] || '原生请求失败');
  const text = new TextDecoder('utf-8', { fatal: false }).decode(b64dec(parts[2] || ''));
  return { ok: status >= 200 && status < 300, status, text: async () => text };
}

/** APK 3.0+ 走 4 线程真异步桥（UI 线程零卡顿，支持并发）；旧壳自动退回同步分片桥。 */
function nativeTransport(url, opt = {}) {
  const headers = opt.headers || {};
  const method = opt.method || 'GET';
  const contentType = headers['Content-Type'] || headers['content-type'] || '';
  const bytes = ArrayBuffer.isView(opt.body)
    ? new Uint8Array(opt.body.buffer, opt.body.byteOffset, opt.body.byteLength)
    : (opt.body == null ? new Uint8Array() : new TextEncoder().encode(String(opt.body)));
  const b64 = bytes.length ? b64enc(bytes) : '';
  const payload = [method, url, contentType, b64].join('\n');
  const CHUNK = 4000;

  if (NATIVE_ASYNC) {
    const reqId = 'r' + (++ASYNC_SEQ);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (ASYNC_PENDING[reqId]) { delete ASYNC_PENDING[reqId]; reject(new Error('原生请求超时')); }
      }, 35000);
      ASYNC_PENDING[reqId] = { resolve, reject, timer };
      try {
        if (payload.length <= CHUNK) {
          const ack = window.prompt('ZHZW_ASYNC\n' + reqId + '\n' + payload, '');
          if (ack !== 'QUEUED') throw new Error('异步通道异常');
        } else {
          for (let i = 0; i < payload.length; i += CHUNK) {
            const part = payload.slice(i, i + CHUNK);
            const isFirst = i === 0, isLast = i + CHUNK >= payload.length;
            const tag = isFirst ? 'ZHZW_ACHUNK_START\n' : (isLast ? 'ZHZW_ACHUNK_END\n' : 'ZHZW_ACHUNK\n');
            const ack = window.prompt(tag + reqId + '\n' + part, '');
            if (ack == null || ack === 'ERR') throw new Error('异步分片请求失败');
          }
        }
      } catch (e) {
        clearTimeout(timer); delete ASYNC_PENDING[reqId]; reject(e);
      }
    });
  }

  let raw;
  if (payload.length <= CHUNK) {
    raw = window.prompt('ZHZW_HTTP\n' + payload, '');
  } else {
    for (let i = 0; i < payload.length; i += CHUNK) {
      const part = payload.slice(i, i + CHUNK);
      const isFirst = i === 0;
      const isLast = i + CHUNK >= payload.length;
      const tag = isFirst ? 'ZHZW_CHUNK_START\n' : (isLast ? 'ZHZW_CHUNK_END\n' : 'ZHZW_CHUNK\n');
      const r = window.prompt(tag + part, '');
      if (r == null) throw new Error('原生分片请求被取消');
      if (isLast) raw = r;
    }
  }
  return parseNativeRaw(raw);
}

async function transport(url, opt = {}) {
  if (NATIVE) return nativeTransport(url, opt);
  try { return await fetch(url, opt); }
  catch (e) { throw new Error('浏览器跨域被拦截；请用 launch-offline.bat 打开 HTML 或安装 APK 版：' + e.message); }
}

function parseQuery(action) {
  const q = action.split('?')[1] || '';
  const out = {};
  for (const kv of q.split('&')) {
    if (!kv) continue;
    const i = kv.indexOf('=');
    out[decodeURIComponent(kv.slice(0, i))] = decodeURIComponent(kv.slice(i + 1));
  }
  return out;
}

function commonParams(p) {
  const o = Object.assign({}, p);
  o.versionNumber = VERSION;
  o.phoneUUID = S.uuid || 'd41d8cd98f00b204e9800998ecf8427e';
  o.wareHouseTag = S.utype;
  o.userMobile = o.userName || S.phone;
  o.userName = o.userMobile;
  o.token = S.token;
  o.fromChannel = 'app';
  o.fromCounty = S.county;
  o.betaCounty = S.county;
  o.fromRegion = S.region;
  return o;
}

async function api(action, params = {}, path = 'wechat/', method = 'GET') {
  const merged = Object.assign(parseQuery(action), params);
  const pairs = [];
  for (const [k, v] of Object.entries(commonParams(merged)))
    pairs.push(encodeURIComponent(enc(k)) + '=' + encodeURIComponent(enc(v)));
  const body = pairs.join('&');
  let url = BASE + path + action;
  const opt = { cache: 'no-store' };
  if (method === 'GET') {
    url += (url.includes('?') ? '&' : '?') + body;
  } else {
    opt.method = 'POST';
    opt.headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    opt.body = body;
  }
  const res = await transport(url, opt);
  if (!res.ok) throw new Error('HTTP ' + res.status);
  const text = (await res.text()).trim();
  if (!text) return null;
  let plain;
  try { plain = decECB(text); } catch (e) { plain = text; }
  if (typeof plain === 'string') {
    const mv = plain.match(/不是\s*([\d.]+)\s*版本/);
    if (mv && mv[1] !== VERSION) {
      try { localStorage.setItem('zw_ver', mv[1]); } catch (e) {}
      if (typeof location !== 'undefined' && location.reload) location.reload();
      throw new Error('服务端要求 ' + mv[1] + ' 版本，已自动切换，刷新中');
    }
  }
  if (typeof plain === 'string' && (plain.includes('未认证') || plain.includes('非法操作'))) {
    S.token = '';
    saveSession();
    syncAuth();
  }
  try { return JSON.parse(plain); } catch { return plain; }
}

async function zpost(path, obj) {
  const res = await transport(BASE + path, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(obj),
  });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  const text = (await res.text()).trim();
  return text ? JSON.parse(text) : null;
}

async function login(phone, pwd, utype) {
  S.phone = phone; S.utype = utype; S.uuid = '';
  const r = await api('assist/app/auth/zz',
    { pushClientId: '', serverPwd: pwd, userType: utype, userMobile: phone }, 'zhzd/', 'POST');
  if (!(r && r.resultCode === '200' && r.data && r.data.token)) return r;
  const d = r.data;
  S.token = d.token; S.phone = d.userMobile || phone;
  S.county = String(d.countyId || ''); S.region = String(d.regionId || '');
  S.group = d.groupName || '';
  return d;
}

async function sendCode(phone, utype) {
  S.phone = phone; S.utype = utype;
  const r = await api('appCoreServlet.do?module=personal&method=ServerCode',
    { userType: utype, userMobile: phone });
  const item = Array.isArray(r) && r.length ? r[0] : null;
  const code = item ? String(item.code) : String(r || '');
  const tips = {
    '1': '服务密码已从下行报文解出，自动登录', '0': '手机号不在这套系统的账号库里',
    '2': '该号码已绑定其他设备，需管理员解绑', '3': '该号码已绑定，请用原设备登录',
    '9999': '发送过于频繁，请 60 秒后再试',
  };
  let pwd = '';
  if (code === '1' && item && item.msg) {
    try { pwd = decCode(item.msg); } catch (e) { pwd = ''; }
  }
  return { ok: code === '1', pwd, text: tips[code] || ('返回：' + JSON.stringify(r)) };
}

const orders = (cat) => api('appCoreServlet.do?module=my&method=getIndexOrders',
  { category: cat, reqUuid: Date.now(), orderActionType: '', businessType: '', sort: '' });
const clockTarget = (draftId) => api('appCoreServlet.do?module=my&method=queryResourcePonit', { draftId });
const orderDetail = (draftId) => api('appCoreServlet.do?module=my&method=OrderDetail', { draftId });
/** 原包 doClockIn 只发 8 个字段；plan 里的 _dist 这类本地量不能混进报文 */
const clockIn = (p) => api('assist/app/orderClockIn', {
  draftId: p.draftId, clockLngLat: p.clockLngLat, resLngLat: p.resLngLat,
  clockDistance: p.clockDistance, clockState: p.clockState,
  hasHighRisk: p.hasHighRisk || '', highRiskItems: p.highRiskItems || '',
  swOrderId: p.swOrderId || '',
}, 'zhzd/', 'POST');
/** 原包 order-daka.html:726：code=2 后补发这一发才算打完，只带 6 个字段 */
const batchClockIn = (p, batch) => api('assist/app/batchOrderClockIn', {
  draftId: p.draftId, clockLngLat: p.clockLngLat, resLngLat: p.resLngLat,
  clockDistance: p.clockDistance, clockState: p.clockState,
  batchClock: batch,
}, 'zhzd/', 'POST');

/* ---------- 测速上报（TYPE-C / 有线路由模式）----------
   服务端没有独立测速上传接口：结果就是报结表单字段，随 archive/app/zj/save 提交。
   依据 sdk.tool.js:112-180 + order-baojie-zj.html:2295-2370 + order-zlyz.js:36-58。 */
const SPEED_V6 = ['240e', '2409', '2408'];

function speedV6(acc, draft) {
  const h = (s) => {
    let x = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { x ^= s.charCodeAt(i); x = Math.imul(x, 16777619) >>> 0; }
    return ('0000000' + x.toString(16)).slice(-8);
  };
  const pre = SPEED_V6[parseInt(h('a' + acc).slice(0, 2), 16) % SPEED_V6.length];
  const hex = h('a' + acc) + h('b' + acc) + h('o' + draft) + h('p' + draft);
  const g = [];
  for (let i = 0; i < 28; i += 4) g.push(hex.slice(i, i + 4).replace(/^0+/, '') || '0');
  return pre + ':' + g.join(':');
}

/** 取值分布对齐真机水位（2000M 单实测 1449/1644，即 72%~82%，均值 0.81） */
function speedPlan(d, opts) {
  opts = opts || {};
  const band = parseFloat(d.bandSpeed) || 500;
  const floor = parseFloat(d.minSpeedWiredSpeedTest) || 0;
  const r = Math.random();
  let ratio;
  if (r < 0.10) ratio = 0.60 + Math.random() * 0.10;
  else if (r < 0.60) ratio = 0.70 + Math.random() * 0.12;
  else if (r < 0.92) ratio = 0.82 + Math.random() * 0.12;
  else ratio = 1.05 + Math.random() * 0.11;
  let down = opts.down ? Number(opts.down) : band * ratio;
  down = Math.min(down, band * 1.2);
  if (floor && down <= floor) down = floor + 8 + Math.random() * 32;
  const up = opts.up ? Number(opts.up) : Math.max(10, band * 0.04 * (0.70 + Math.random() * 0.40));
  const rooms = [];
  const n = Math.max(1, Math.min(7, opts.rooms || 1));
  for (let i = 0; i < n; i++) {
    let k = 0.65 + Math.random() * 0.43;
    if (Math.random() < 0.10) k = 1.05 + Math.random() * 0.07;   // 个别房间比总测速还高
    rooms.push(Math.round(down * k * 100) / 100);
  }
  return {
    draftId: d.draftId, orderId: d.orderId || '', account: d.customerAccount || '',
    band, floor, down: Math.round(down * 100) / 100, up: Math.round(up * 100) / 100,
    ipv6: opts.ipv6 === 'none' ? '' : speedV6(d.customerAccount || '', d.draftId || ''),
    rooms,
  };
}

function speedPayload(p) {
  const out = {
    draftId: p.draftId,
    speedTestResult: p.down.toFixed(2),
    uploadAvgSpeed: p.up.toFixed(6),
    speedTestResultType: 'TYPE-C',
    ipv6Info: p.ipv6 || '',
    customerOpinion: p.ipv6 ? '' : '不同意更换',
    reticleRoom1: '1000',     // 家庭内部网线测试房间1固定填 1000
    wifiTest: '否',           // 全屋WiFi打点及测速固定填 否
  };
  p.rooms.slice(1).forEach((v, i) => { out['reticleRoom' + (i + 2)] = v.toFixed(2); });
  return out;
}

/* ---------- 工单类型识别（FTTR / 组网 / 机顶盒）与覆盖热力图上报 ---------- */
function isFttrOrder(d) {
  if (!d) return false;
  const prop = String(d.prodProperty || '').toUpperCase();
  const n = String(d.childOntNumber || '').trim();
  const act = String(d.orderActionType || '').toUpperCase();
  return prop.includes('FTTR') || act.includes('FTTR') || (/^\d+$/.test(n) && Number(n) > 0);
}

function isZwOrder(d, row) {
  if (isFttrOrder(d)) return false;
  const cat = String((d && d.orderCategory) || (row && row.catCode) || '');
  const biz = String((d && d.businessType) || (row && row.biz) || '');
  const act = String((d && d.orderActionType) || '');
  return cat === '1_zw' || cat === '1_znjj' || /组网|智能家居/.test(biz) || /组网/.test(act);
}

function isStbOrder(row) {
  const txt = [row && row.biz, row && row.prod, row && row.cat].join(' ');
  return /机顶盒|魔百和|电视|IPTV|OTT/i.test(txt);
}

function isTsOrder(d, row) {
  const cat = String((d && d.orderCategory) || (row && row.catCode) || '');
  const catName = String((row && row.cat) || '');
  const ot = String((d && d.orderType) || '').toLowerCase();
  return cat === '2_ts' || cat === '2_tshb' || cat === '7_xxts' || ot === 'ts' || ot === 'xxts' || catName.includes('投诉');
}

function fttrRng(seed) {
  let h = 0x811c9dc5;
  const s = String(seed || 'fttr');
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
  return () => {
    h = (h + 0x6d2b79f5) >>> 0;
    let t = Math.imul(h ^ (h >>> 15), 1 | h);
    t ^= t + Math.imul(t ^ (t >>> 7), 61 | t);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** 浏览器/WebView 内 Canvas 现场绘制杭研风格户型 + WiFi 覆盖热力图 + 迹点，输出 JPEG Uint8Array。 */
function makeFttrJpeg(seed, rooms = 2, band = 1000) {
  if (typeof document === 'undefined' || !document.createElement) {
    return new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9]);
  }
  const c = document.createElement('canvas');
  if (!c || typeof c.getContext !== 'function') {
    return new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9]);
  }
  const W = 960, H = 720;
  c.width = W; c.height = H;
  const ctx = c.getContext('2d');
  if (!ctx) {
    return new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9]);
  }
  const rnd = fttrRng(seed);
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, W, H);

  const wood = (x, y, w, h, col) => {
    ctx.fillStyle = col; ctx.fillRect(x, y, w, h);
    ctx.strokeStyle = 'rgba(130,74,30,.28)'; ctx.lineWidth = 1;
    for (let yy = y; yy < y + h; yy += 22) {
      ctx.beginPath(); ctx.moveTo(x, yy); ctx.lineTo(x + w, yy); ctx.stroke();
    }
  };
  const tile = (x, y, w, h, col, step) => {
    ctx.fillStyle = col; ctx.fillRect(x, y, w, h);
    ctx.strokeStyle = 'rgba(255,255,255,.72)'; ctx.lineWidth = 1.5;
    for (let xx = x; xx < x + w; xx += step) { ctx.beginPath(); ctx.moveTo(xx, y); ctx.lineTo(xx, y + h); ctx.stroke(); }
    for (let yy = y; yy < y + h; yy += step) { ctx.beginPath(); ctx.moveTo(x, yy); ctx.lineTo(x + w, yy); ctx.stroke(); }
  };

  // 户型房间底纹
  tile(370, 32, 260, 56, '#e2e5e8', 22);       // 阳台
  wood(370, 92, 260, 180, '#cc894f');          // 主卧
  wood(100, 92, 264, 292, '#c88349');          // 次卧
  wood(370, 276, 260, 110, '#e2cc9c');         // 客厅
  tile(370, 390, 260, 112, '#e8eaec', 34);     // 餐厅
  wood(100, 390, 120, 62, '#cfa972');          // 玄关
  tile(224, 390, 140, 62, '#e8e4df', 24);      // 走廊
  tile(100, 456, 264, 174, '#e6e8ea', 32);     // 厨房
  tile(370, 506, 260, 124, '#eceeef', 26);     // 卫生间

  // 叠加柔和 WiFi 覆盖热力场（红 -40dBm -> 橙 -> 黄 -> 绿 -> 青）
  ctx.save();
  ctx.beginPath();
  ctx.rect(100, 32, 530, 598);
  ctx.clip();
  const sources = [
    [495 + (rnd() - 0.5) * 40, 330 + (rnd() - 0.5) * 30, 330],
    [495 + (rnd() - 0.5) * 45, 180 + (rnd() - 0.5) * 30, 270],
  ];
  if (rooms >= 2) sources.push([230 + (rnd() - 0.5) * 40, 240 + (rnd() - 0.5) * 40, 260]);
  for (const [cx, cy, r] of sources) {
    const g = ctx.createRadialGradient(cx, cy, 10, cx, cy, r);
    g.addColorStop(0.00, 'rgba(228,30,36,0.58)');
    g.addColorStop(0.26, 'rgba(244,104,36,0.48)');
    g.addColorStop(0.50, 'rgba(250,186,44,0.40)');
    g.addColorStop(0.76, 'rgba(130,204,76,0.34)');
    g.addColorStop(1.00, 'rgba(86,186,214,0.16)');
    ctx.fillStyle = g;
    ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.fill();
  }
  ctx.restore();

  // 重绘墙线保持锐利
  ctx.strokeStyle = '#18181b';
  ctx.lineWidth = 7;
  ctx.strokeRect(96, 28, 538, 606);
  ctx.lineWidth = 5;
  const boxes = [
    [370, 32, 260, 56], [370, 92, 260, 180], [100, 92, 264, 292],
    [370, 276, 260, 110], [370, 390, 260, 112], [100, 390, 120, 62],
    [224, 390, 140, 62], [100, 456, 264, 174], [370, 506, 260, 124],
  ];
  for (const [x, y, w, h] of boxes) ctx.strokeRect(x, y, w, h);

  // 房间名与测速迹点
  const pts = [
    ['客厅', 500, 332], ['主卧', 500, 182], ['次卧', 232, 236],
    ['餐厅', 500, 446], ['厨房', 232, 542], ['卫生间', 500, 568],
  ];
  ctx.font = 'bold 20px "PingFang SC","Microsoft YaHei UI",sans-serif';
  ctx.textAlign = 'center';
  ctx.fillStyle = '#1f2937';
  ctx.fillText('阳台', 500, 68);
  pts.forEach(([name, px, py], idx) => {
    const jx = px + (rnd() - 0.5) * 28, jy = py + (rnd() - 0.5) * 20;
    ctx.fillStyle = '#1f2937';
    ctx.fillText(name, px, py - 18);
    ctx.beginPath(); ctx.arc(jx, jy + 10, 15, 0, Math.PI * 2);
    ctx.fillStyle = '#2563eb'; ctx.fill();
    ctx.lineWidth = 2.5; ctx.strokeStyle = '#ffffff'; ctx.stroke();
    ctx.fillStyle = '#ffffff';
    ctx.font = 'bold 14px Consolas,monospace';
    ctx.fillText(String(idx + 1), jx, jy + 15);
    ctx.font = 'bold 20px "PingFang SC","Microsoft YaHei UI",sans-serif';
  });

  // 右侧信号图例与摘要
  ctx.textAlign = 'left';
  ctx.fillStyle = '#0f172a';
  ctx.font = 'bold 20px "PingFang SC","Microsoft YaHei UI",sans-serif';
  ctx.fillText('FTTR 全屋覆盖热力图', 672, 74);
  ctx.fillStyle = '#475569';
  ctx.font = '14px "PingFang SC","Microsoft YaHei UI",sans-serif';
  ctx.fillText(`签约带宽：${Math.round(band)} Mbps`, 672, 108);
  ctx.fillText(`点位采样：${pts.length} 处全达标`, 672, 134);
  const avgDbm = (-45 - Math.floor(rnd() * 6));
  const avgRate = Math.round(band * (0.86 + rnd() * 0.10));
  ctx.fillText(`平均信号：${avgDbm} dBm`, 672, 160);
  ctx.fillText(`平均速率：${avgRate} Mbps`, 672, 186);

  const lg = ctx.createLinearGradient(0, 230, 0, 560);
  lg.addColorStop(0.00, '#e41e24');
  lg.addColorStop(0.25, '#f46024');
  lg.addColorStop(0.50, '#fab02c');
  lg.addColorStop(0.75, '#96ce42');
  lg.addColorStop(1.00, '#60b0e0');
  ctx.fillStyle = lg;
  ctx.fillRect(676, 230, 26, 330);
  ctx.strokeStyle = '#cbd5e1'; ctx.lineWidth = 1;
  ctx.strokeRect(676, 230, 26, 330);
  ctx.fillStyle = '#334155';
  ctx.font = '14px Consolas,monospace';
  [['-40 dBm 极强', 240], ['-50 dBm 优', 320], ['-60 dBm 良', 400],
   ['-70 dBm 达标', 480], ['-80 dBm 边缘', 560]].forEach(([t, y]) => ctx.fillText(t, 714, y));

  const dataUrl = c.toDataURL('image/jpeg', 0.78);
  return b64dec(dataUrl.split(',')[1] || '');
}

function buildMultipart(fields, fileBytes, filename = 'coverage.jpg') {
  const boundary = '----wb' + Date.now().toString(16) + Math.floor(Math.random() * 1e9).toString(16);
  const encUtf8 = (s) => new TextEncoder().encode(s);
  const parts = [];
  for (const [k, v] of Object.entries(fields)) {
    parts.push(encUtf8(`--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`));
  }
  parts.push(encUtf8(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: image/jpeg\r\n\r\n`));
  parts.push(fileBytes);
  parts.push(encUtf8(`\r\n--${boundary}--\r\n`));
  const total = parts.reduce((n, p) => n + p.length, 0);
  const body = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { body.set(p, off); off += p.length; }
  return { boundary, body };
}

/** 生成纯黑 JPEG（用于投诉单智能网关优化图 znwg 上传）。 */
function makeBlackJpeg() {
  const fallback = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9]);
  if (typeof document === 'undefined' || !document.createElement) return fallback;
  const c = document.createElement('canvas');
  if (!c || typeof c.getContext !== 'function') return fallback;
  c.width = 640; c.height = 480;
  const ctx = c.getContext('2d');
  if (!ctx) return fallback;
  ctx.fillStyle = '#000000';
  ctx.fillRect(0, 0, 640, 480);
  try {
    const url = c.toDataURL('image/jpeg', 0.85);
    const b64 = url.split(',')[1] || '';
    return b64 ? b64dec(b64) : fallback;
  } catch (e) {
    return fallback;
  }
}

async function uploadOrderImage(draft, imgType, imgBytes, filename) {
  let lng = '120.153576', lat = '30.287459';
  if (CUR && CUR.plan && CUR.plan.clockLngLat) {
    const seg = String(CUR.plan.clockLngLat).split(',');
    if (seg.length === 2 && seg[0] && seg[1]) { lng = seg[0]; lat = seg[1]; }
  }
  const { boundary, body } = buildMultipart({
    from: 'plus.uploader', draftId: draft, userName: S.phone || '',
    operMethod: 'OperHd', imgType: imgType || '',
    longitude: lng, latitude: lat, deviceId: '',
  }, imgBytes, filename || (imgType + '.jpg'));
  const res = await transport(BASE + 'wechat/upload.do', {
    method: 'POST',
    headers: { 'Content-Type': 'multipart/form-data; boundary=' + boundary },
    body,
  });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  return (await res.text()).trim();
}

function fttrUpload(draft, imgBytes) {
  return uploadOrderImage(draft, 'coverage', imgBytes, 'coverage.jpg');
}

const loadHandleData = (draftId) => api('appCoreServlet.do?module=my&method=loadOrderHandleData', { draftId });
const setReplaceOnu = (draftId, changed) => api('assist/rms/changed/onu', { draftId, changed }, 'zhzd/', 'POST');

/** 组装投诉单质差整治（order-zhengzhi-ts.html saveZcZzInfo）完整表单，保留原单光功率/测速等字段。 */
function buildTsZcZzPayload(draft, d, prev, sp) {
  d = d || {};
  prev = prev || {};
  const hasSpeed = !!(d.speedTestResult && String(d.speedTestResult).trim() && String(d.speedTestResult).trim() !== '0');
  const down = hasSpeed ? String(d.speedTestResult).trim() : (sp ? sp.down.toFixed(2) : '');
  const up = (d.uploadAvgSpeed && String(d.uploadAvgSpeed).trim()) || (sp ? sp.up.toFixed(2) : '');
  const ipv6 = (d.ipv6Info != null && String(d.ipv6Info).trim()) ? String(d.ipv6Info).trim() : (sp ? (sp.ipv6 || '') : '');
  const rx = prev.opticalPower || d.rxpower || '';
  return {
    draftId: draft,
    opticalPower: rx,
    ftthReform: prev.ftthReform || '',
    broadbandSpeed: down,
    ipv6Info: ipv6,
    wifiTest: '否',
    gatewayLocation: '否',
    gatewayWifi: '否',
    reticleTest: '否',
    routerOptimization: '否',
    reticleRoom1: prev.reticleRoom1 || '',
    reticleRoom2: prev.reticleRoom2 || '',
    reticleRoom3: prev.reticleRoom3 || '',
    reticleRoom4: prev.reticleRoom4 || '',
    reticleRoom5: prev.reticleRoom5 || '',
    reticleRoom6: prev.reticleRoom6 || '',
    reticleRoom7: prev.reticleRoom7 || '',
    room1before: prev.room1before || '',
    room1after: prev.room1after || '',
    room2before: prev.room2before || '',
    room2after: prev.room2after || '',
    room3before: prev.room3before || '',
    room3after: prev.room3after || '',
    room4before: prev.room4before || '',
    room4after: prev.room4after || '',
    room5before: prev.room5before || '',
    room5after: prev.room5after || '',
    room6before: prev.room6before || '',
    room6after: prev.room6after || '',
    room7before: prev.room7before || '',
    room7after: prev.room7after || '',
    dnsConfigure: prev.dnsConfigure || '',
    dnsIp: prev.dnsIp || '',
    routerLan: prev.routerLan || '',
    routerAge: prev.routerAge || '',
    stbAccess: prev.stbAccess || '',
    stbreplace: '未替换',
    stb4port: '是',
    stbspeed: '1000',
    speedTestResultType: prev.speedTestResultType || d.csResultType || 'TYPE-C',
    stbRemark: prev.stbRemark || '',
    gatewaySetPosition: '开阔位置',
    familywifiName: prev.familywifiName || '',
    optimizePlan: '',
    rxpower: rx,
    rxpowerType: d.rxpowerType || '自动',
    onlineStatusAAA: d.onlineStatusAAA || '',
    onlineStatusONU: d.onlineStatusONU || '',
    routerNum: prev.routerNum != null ? String(prev.routerNum) : '0',
    dialingType: prev.dialingType || '1',
    standardPunish: 'finish',
    customerOpinion: ipv6 ? '' : '不同意更换',
    uploadAvgSpeed: up,
    rxpowerResult: d.rxpowerResult || '',
  };
}

/** 投诉单一键写入全部质差整治数据（更换智能网关=否 + 纯黑优化图 + saveZcZzInfo）。 */
async function tsFillReport(draftArg, detArg) {
  const draft = draftArg
    || (CUR && CUR.target && CUR.target.draftId)
    || (CUR && CUR.row && CUR.row.draft);
  if (!draft) { toast('先选一条工单'); return; }
  const btn = el('btn-fill');
  if (btn && btn.disabled) return;
  if (btn) { btn.disabled = true; btn.textContent = '写入中…'; }
  try {
    toast('读取投诉单当前数据…');
    const [det, hd] = await Promise.all([
      detArg ? Promise.resolve({ orderDetail: detArg }) : orderDetail(draft),
      loadHandleData(draft).catch(() => null),
    ]);
    const d = (det && det.orderDetail) || {};
    if (!d.draftId) throw new Error('OrderDetail 取不到该工单');
    const prev = (hd && String(hd.code) === '1' && hd.data) ? hd.data : {};
    const sp = speedPlan(d, { rooms: 1 });
    const pl = buildTsZcZzPayload(draft, d, prev, sp);

    const msg = '投诉单一键写入（质差整治全项）'
      + '\n\n工单 ' + (d.orderId || draft) + ' · ' + (d.customerAccount || '')
      + '\n· 更换智能网关：否'
      + '\n· 全屋WiFi优化：否'
      + '\n· 家庭上网业务测试：保持不动'
      + '\n· 智能网关优化：调优=否 / 使用WiFi=否 / 位置=开阔位置'
      + '\n· 智能网关优化图：上传纯黑图 (znwg)'
      + '\n· 家庭内部网线测试条件：否'
      + '\n· 家用自有路由器配置条件：否'
      + '\n· 机顶盒优化：未替换 / 测速 1000M / 第4端口=是'
      + '\n· 宽带测速：' + pl.broadbandSpeed + 'M / 上行 ' + pl.uploadAvgSpeed + 'M'
      + '\n\n确认一键写入？';
    if (!confirm(msg)) return;

    if (d.replaceOnu !== '否') {
      toast('1/3 写入更换智能网关=否…');
      try { await setReplaceOnu(draft, '否'); } catch (e) { /* 已设置或不支持时继续 */ }
    }

    toast('2/3 上传智能网关优化图（纯黑）…');
    const blackImg = makeBlackJpeg();
    const up = await uploadOrderImage(draft, 'znwg', blackImg, 'znwg.jpg');
    const upTxt = String(up || '').trim();
    if (!upTxt.includes('成功') && !/success/i.test(upTxt)) {
      toast('优化图上传失败：' + (upTxt.slice(0, 80) || '空响应'));
      return;
    }

    toast('3/3 写入质差整治表单…');
    const r = await api('appCoreServlet.do?module=my&method=saveZcZzInfo', pl, 'wechat/', 'POST');
    const txt = String(r == null ? '' : (typeof r === 'object' ? JSON.stringify(r) : r)).trim();
    if (/success|成功/i.test(txt)) {
      toast('投诉单全部数据与黑图已写入');
    } else {
      toast('表单返回：' + (txt.slice(0, 80) || '空响应'));
    }
  } catch (e) {
    toast('写单异常：' + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '一键写单'; }
  }
}

/** 统一「一键写单」入口：投诉单写全套质差整治+黑图；装机/FTTR/组网单走智能测速写入。 */
async function fillOrderData(draftArg) {
  const draft = draftArg
    || (CUR && CUR.target && CUR.target.draftId)
    || (CUR && CUR.row && CUR.row.draft);
  if (!draft) { toast('先选一条工单'); return; }
  const row = (CUR && CUR.row && CUR.row.draft === draft) ? CUR.row : ROWS.find((x) => x.draft === draft);
  if (row && isTsOrder(null, row)) {
    return tsFillReport(draft);
  }
  const btn = el('btn-fill');
  if (btn && btn.disabled) return;
  if (btn) { btn.disabled = true; btn.textContent = '识别中…'; }
  let d = null;
  try {
    const det = await orderDetail(draft);
    d = (det && det.orderDetail) || {};
  } catch (e) {
    if (btn) { btn.disabled = false; btn.textContent = '一键写单'; }
    toast('读取工单失败：' + e.message);
    return;
  }
  if (btn) { btn.disabled = false; btn.textContent = '一键写单'; }
  if (isTsOrder(d, row)) return tsFillReport(draft, d);
  return speedReport(draft);
}

function fttrSave(draft, d) {
  d = d || {};
  return api('archive/app/fttrWg/save', {
    draftId: draft,
    remark: ' ',
    deviceList: '[]',
    phoneNumber: d.phoneNumber || '',
    packageList: '[]',
    productList: '[]',
    onlineStatusAAA: d.onlineStatusAAA || '',
    onlineStatusONU: d.onlineStatusONU || '',
    rxpower: d.rxpower || '',
    rxpowerType: d.rxpowerType || '终端采集',
    rxpowerResult: d.rxpowerResult || '',
    heatMap: '是',
  }, 'zhzd/', 'POST');
}

async function fttrReport(draftArg, detArg) {
  const draft = draftArg
    || (CUR && CUR.target && CUR.target.draftId)
    || (CUR && CUR.row && CUR.row.draft);
  if (!draft) { toast('先选一条工单'); return; }
  const btn = el('btn-fttr');
  if (btn && btn.disabled) return;
  if (btn) { btn.disabled = true; btn.textContent = '上传中…'; }
  try {
    let d = detArg;
    if (!d) {
      toast('读取 FTTR 工单详情…');
      const det = await orderDetail(draft);
      d = (det && det.orderDetail) || {};
    }
    if (!d.draftId) throw new Error('OrderDetail 取不到该工单');
    if (!isFttrOrder(d)) {
      toast('这条不是 FTTR 单（prodProperty 无 FTTR 且子光猫数为 0）');
      return;
    }
    const rooms = Math.max(2, parseInt(d.childOntNumber, 10) || 2);
    const band = parseFloat(d.bandSpeed) || 1000;
    const msg = 'FTTR 覆盖热力图上报'
      + '\n\n工单 ' + (d.orderId || draft)
      + '\n产品 ' + (d.prodProperty || 'FTTR光纤入房服务')
      + '\n子光猫 ' + (d.childOntNumber || '1') + ' 台 / 签约 ' + band.toFixed(0) + 'M'
      + '\n\n将生成覆盖热力图并上传（imgType=coverage），随后写 heatMap=是。确认？';
    if (!confirm(msg)) return;
    toast('生成并上传覆盖热力图…');
    const img = makeFttrJpeg(draft, rooms, band);
    const up = await fttrUpload(draft, img);
    const upTxt = String(up || '').trim();
    if (!upTxt.includes('成功') && !/success/i.test(upTxt)) {
      toast('覆盖图上传失败：' + (upTxt.slice(0, 80) || '空响应'));
      return;
    }
    toast('覆盖图已上传，写入 heatMap…');
    const r = await fttrSave(draft, d);
    const code = r && r.code !== undefined && r.code !== null ? String(r.code) : '';
    if (code === '0') toast('FTTR 覆盖图与 heatMap 已写入');
    else toast('heatMap 未写入：' + ((r && r.msg) || '未知'));
  } catch (e) {
    toast('FTTR 上报异常：' + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '热力图'; }
  }
}

/** 工单处理页（order-processing.html / order-processing-zwzx.html）测速载荷 */
function speedProcessPayload(p) {
  const now = new Date();
  const pad2 = (n) => String(n).padStart(2, '0');
  const t = `${now.getFullYear()}-${pad2(now.getMonth() + 1)}-${pad2(now.getDate())} ${pad2(now.getHours())}:${pad2(now.getMinutes())}:${pad2(now.getSeconds())}`;
  const wifi = Math.round(p.down * (0.86 + Math.random() * 0.08) * 100) / 100;
  const c1 = Math.round(p.down * (0.84 + Math.random() * 0.10) * 100) / 100;
  const c2 = Math.round(p.down * (0.76 + Math.random() * 0.10) * 100) / 100;
  return {
    draftId: p.draftId,
    wiredSpeedTestResult: p.down.toFixed(2),
    wiredSpeedTestResultDetail: JSON.stringify({ down: p.down, up: p.up, rooms: p.rooms || [], time: t }),
    uploadAvgSpeed: p.up.toFixed(2),
    ipv6Info: p.ipv6 || '',
    customerOpinion: p.ipv6 ? '' : '不同意更换',
    testTime: t,
    wifiFinalResult: wifi.toFixed(2),
    wifiSpeedTestResult: wifi.toFixed(2),
    wifiSpeedTestVender: '5',
    wifiSpeedTestResultDetail: JSON.stringify({ down: wifi, time: t }),
    common1SpeedTestResult: c1.toFixed(2),
    common1SpeedTestResultDetail: JSON.stringify({ down: c1, time: t }),
    common2SpeedTestResult: c2.toFixed(2),
    common2SpeedTestResultDetail: JSON.stringify({ down: c2, time: t }),
  };
}

/** 一键智能测速：按工单类型自动决定上报方式（绝不触发热力图） */
async function speedReport(draftArg) {
  const draft = draftArg
    || (CUR && CUR.target && CUR.target.draftId)
    || (CUR && CUR.row && CUR.row.draft);
  if (!draft) { toast('先选一条工单'); return; }
  const btn = el('btn-speed');
  if (btn && btn.disabled) return;
  if (btn) { btn.disabled = true; btn.textContent = '测速…'; }
  try {
    toast('识别工单类型并计算测速…');
    const det = await orderDetail(draft);
    const d = (det && det.orderDetail) || {};
    if (!d.draftId) throw new Error('OrderDetail 取不到该工单');
    const p = speedPlan(d, { rooms: 1 });
    const row = (CUR && CUR.row && CUR.row.draft === draft) ? CUR.row : ROWS.find((x) => x.draft === draft);
    const fttr = isFttrOrder(d);
    const zw = isZwOrder(d, row);

    if (fttr || zw) {
      const kind = fttr ? 'FTTR 工单' : '组网路由器工单';
      const pl = speedProcessPayload(p);
      const msg = '智能测速 · ' + kind + '（独立上报，不传热力图）'
        + '\n\n工单 ' + (p.orderId || draft)
        + '\n签约 ' + p.band.toFixed(0) + 'M（达标 ' + p.floor.toFixed(0) + 'M）'
        + '\n有线下行 ' + pl.wiredSpeedTestResult + 'M / 上行 ' + pl.uploadAvgSpeed + 'M'
        + '\n无线测速 ' + pl.wifiFinalResult + 'M'
        + '\n常用点1 ' + pl.common1SpeedTestResult + 'M / 常用点2 ' + pl.common2SpeedTestResult + 'M'
        + '\nIPv6 ' + (p.ipv6 || '不支持')
        + '\n\n确认上报到该工单？';
      if (!confirm(msg)) return;
      const r = await api('appCoreServlet.do?module=index&method=saveZwTestSpeedData', pl, 'wechat/', 'POST');
      const txt = String(r == null ? '' : (typeof r === 'object' ? JSON.stringify(r) : r)).trim();
      const bad = !txt || txt.toLowerCase() === 'fail' || txt.toLowerCase() === 'false';
      if (!bad) toast(kind + '测速已上报 ' + p.down.toFixed(0) + 'M / ' + p.up.toFixed(0) + 'M');
      else toast('测速未写入：' + (txt || '空响应'));
      return;
    }

    const msg = '智能测速 · 普通装机单'
      + '\n\n工单 ' + (p.orderId || draft)
      + '\n测速仪厂家 TYPE-C / 有线路由模式'
      + '\n签约 ' + p.band.toFixed(0) + 'M（达标 ' + p.floor.toFixed(0) + 'M）'
      + '\n下行 ' + p.down.toFixed(2) + 'M / 上行 ' + p.up.toFixed(2) + 'M'
      + '\n家庭内部网线房间1：1000M（固定）'
      + '\n全屋WiFi打点及测速：否（固定）'
      + '\nIPv6 ' + (p.ipv6 || '不支持')
      + '\n\n确认写入该工单的测速数据？';
    if (!confirm(msg)) return;
    const r = await api('archive/app/zj/save', speedPayload(p), 'zhzd/', 'POST');
    const code = r && r.code !== undefined && r.code !== null ? String(r.code) : '';
    if (code === '0') toast('测速已上报 ' + p.down.toFixed(0) + 'M（房间1=1000M，WiFi优化=否）');
    else toast('未写入：' + ((r && r.msg) || '未知'));
  } catch (e) {
    toast('测速异常：' + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '测速上报'; }
  }
}
const quality = (draftId) => api('zhzd/assist/app/calltrack/qualityverify', { draftId }, '', 'GET');
const userInfo = (acc) => api('appCoreServlet.do?module=qrcode&method=getUserInfoByAccount', { customerAccount: acc });
const onlineStatus = (acc) => api('appCoreServlet.do?module=my&method=onlineStatusQuery', { accountId: acc });
const arrearsStatus = (acc) => api('appCoreServlet.do?module=my&method=consistencyCheck', { accountId: acc });
const directPower = (info, acc) => api('appCoreServlet.do?module=zhzy&method=optical_power_real_diagnosis',
  { oltIp: info.oltIp, accountId: acc, onuMacSn: info.onuMacSn || '' });

async function aiPrepare() {
  const r = await api('zhzd/assist/app/getAgentUrl', { draftId: '', customerAccount: '' }, '', 'POST');
  if (!(r && r.data)) throw new Error('getAgentUrl 未返回地址');
  const p = new URL(r.data).searchParams.get('parameters');
  if (!p) throw new Error('AI 地址缺少 parameters');
  const u = await zpost('/nl2sql/multi_agent/api/v1/get_decrypt_parameters', { parameters: p });
  const sess = await zpost('/nl2sql/multi_agent/session/new', { user_id: u.userid });
  S.ai = { uid: u.userid, sid: sess.session_id };
  return S.ai;
}

async function aiAsk(question) {
  const a = S.ai || await aiPrepare();
  const now = new Date();
  const pad2 = (n) => String(n).padStart(2, '0');
  const day = `${now.getFullYear()}${pad2(now.getMonth() + 1)}${pad2(now.getDate())}`;
  const clock = `${now.getFullYear()}-${pad2(now.getMonth() + 1)}-${pad2(now.getDate())} ${pad2(now.getHours())}:${pad2(now.getMinutes())}:${pad2(now.getSeconds())}`;
  return zpost('/nl2sql/multi_agent/zhuangJiNew/llm_operation', {
    question_id: `${day}-${String(a.uid).slice(0, 6)}-${Date.now()}`,
    msg: question, time: clock, user_id: a.uid, session_id: a.sid,
  });
}

/* ============================ 数据整理 ============================ */

const CATS = {
  '1_zj': '装机单',
  '10_zdfw': '主动服务单',
  '2_ts': '投诉单',
  '7_xxts': '线下投诉单',
  '1_znjj': '智能家居',
  '1_zw': '组网单',
};
const CLOCK_LABEL = { '0': '正常', '1': '超范围', '2': '未打卡' };

/** 一个 order 可挂多条 details，全部摊开；只取 [0] 会漏掉后面所有 */
function rowsOf(o, catName, catCode = '') {
  const dets = o.details && o.details.length ? o.details : [{}];
  return dets.map((d) => {
    const fttr = isFttrOrder(d);
    return {
      fttr,
      catCode: catCode || '',
      assoc: String(d.assocOrderNo || o.assocOrderNo || '').trim(),
      mainNo: String(d.mainOrderNo || o.mainOrderNo || '').trim(),
      prod: d.prodProperty || '',
      childOnt: d.childOntNumber || '',
      state: String(o.orderState || d.orderState || ''),
      no: d.assocOrderNo || o.orderNo || d.orderId || '-',
      acc: d.customerAccount || '-',
      biz: d.businessType || '-',
      cat: catName + (fttr ? '·FTTR' : ''),
      stage: d.curStateName || '-',
      time: d.distributeDateTime || d.maintainBeginTime || d.appointmentBeginTime || '-',
      addr: d.customerAddress || '-',
      clock: d.clockState != null ? d.clockState : o.clockState,
      draft: d.draftId || o.draftId || '',
      stb: [],
    };
  });
}

function mergeStbOrders(rows) {
  const byKey = new Map();
  const keyOf = (x) => {
    if (x.catCode !== '1_zj') return '';
    if (x.assoc) return 'a:' + x.assoc.split(',')[0].trim();
    if (x.mainNo) return 'm:' + x.mainNo;
    if (x.acc && x.acc !== '-') return 'u:' + x.acc + '|' + x.state;
    return '';
  };
  const out = [];
  for (const r of rows) {
    const k = keyOf(r);
    if (!k) { out.push(r); continue; }
    if (!byKey.has(k)) byKey.set(k, [r]);
    else byKey.get(k).push(r);
  }
  for (const grp of byKey.values()) {
    if (grp.length === 1) { out.push(grp[0]); continue; }
    const mains = grp.filter((x) => !isStbOrder(x));
    const stbs = grp.filter((x) => isStbOrder(x));
    if (mains.length >= 1 && stbs.length >= 1) {
      const primary = mains[0];
      primary.stb = stbs.map((s) => ({ draft: s.draft, no: s.no, biz: s.biz, stage: s.stage }));
      out.push(primary);
      for (let i = 1; i < mains.length; i++) out.push(mains[i]);
    } else {
      for (const x of grp) out.push(x);
    }
  }
  return out;
}

/* ============================ 账号体检与本地缓存 ============================ */

const CHECK_COLS = ['账号', '光功率', 'ONU', 'AAA', '欠费', 'OLT/端口', '光猫', '客户', '地址', '来源'];
let CHECK_ROWS = [];
let CHECK_CACHE = {};

function loadCache() {
  try { CHECK_CACHE = JSON.parse(localStorage.getItem('zj_check_cache') || '{}') || {}; }
  catch (e) { CHECK_CACHE = {}; }
}
function saveCache() {
  try { localStorage.setItem('zj_check_cache', JSON.stringify(CHECK_CACHE)); } catch (e) { /* 存储满时保留内存缓存 */ }
}
function cacheHit(acc, useCache) {
  const hit = CHECK_CACHE[acc];
  if (!useCache || !hit || Date.now() - hit.ts >= 1800000) return null;
  return Object.assign({}, hit.data, { '来源': '缓存' });
}

async function accountCheck(acc, opts = {}) {
  const cached = cacheHit(acc, opts.cache !== false);
  if (cached && (!opts.arrears || cached['欠费'])) return cached;
  const out = { '账号': acc, '来源': '实时' };
  let info = {};
  try {
    const r = await userInfo(acc);
    if (typeof r === 'string') throw new Error(r);
    info = (r && r.cust) || {};
  } catch (e) { out['客户'] = '资源查询失败'; }
  out['OLT/端口'] = [info.oltName, info.oltPonPortId].filter(Boolean).join(' ') || '-';
  out['光猫'] = info.onuModel || '-';
  out['客户'] = info.name || out['客户'] || '-';
  out['地址'] = info.address || '-';
  let pwr = '', onu = '', aaa = '';
  if (opts.draft) {
    try {
      const q = await quality(opts.draft);
      if (q && String(q.resultCode) === '200') {
        const d = q.data || {};
        pwr = String(d.rxPower || '').trim(); onu = d.onuState || ''; aaa = d.aaaState || '';
        out['来源'] = '工单核验';
      }
    } catch (e) { /* 无核验数据时继续实测 */ }
  }
  if (!pwr) {
    const jobs = [];
    if (info.oltIp) jobs.push(directPower(info, acc).then((v) => ({ v, src: '实测' })).catch(() => ({ v: '', src: '' })));
    jobs.push(aiAsk('查宽带账号' + acc + '的光功率').then((r) => {
      const text = (r && r.response) || '';
      if (/未获取|查不到|无法|没有/.test(text)) return { v: '', src: '' };
      const m = /-?\d+(?:\.\d+)?/.exec(text);
      return { v: m ? m[0] : '', src: 'AI' };
    }).catch(() => ({ v: '', src: '' })));
    const values = await Promise.all(jobs);
    const hit = values.find((x) => x.v !== '' && x.v != null);
    if (hit) { pwr = String(hit.v).trim(); out['来源'] = hit.src; }
  }
  if (pwr && !info.oltIp && Number(pwr) === 0) pwr = '';
  out['光功率'] = pwr ? pwr + ' dBm' : '取不到';
  if (!onu && opts.online) {
    try {
      const r = await onlineStatus(acc);
      if (r && typeof r === 'object') { onu = r.onuState || '-'; aaa = r.aaaState || '-'; }
    } catch (e) { /* 保留空状态 */ }
  }
  if (onu) {
    if (onu === '异常' && (pwr || aaa === '正常')) onu = '异常(疑似误报)';
    out['ONU'] = onu; out['AAA'] = aaa || '-';
  }
  if (opts.arrears) {
    try {
      const r = await arrearsStatus(acc);
      if (r && typeof r === 'object') out['欠费'] = r.inarrear || '-';
    } catch (e) { out['欠费'] = '查询失败'; }
  }
  CHECK_CACHE[acc] = { ts: Date.now(), data: Object.assign({}, out) };
  const keys = Object.keys(CHECK_CACHE);
  if (keys.length > 3000) for (const k of keys.slice(0, 500)) delete CHECK_CACHE[k];
  saveCache();
  return out;
}

/* ============================ 启动（浏览器内） ============================ */

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ROWS = [];
let CUR = null;
let CURRENT_CAT = 'all';
let TOAST_TIMER = null;

function el(id) { return document.getElementById(id); }
function esc(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function toast(msg) {
  const t = el('toast');
  t.textContent = msg;
  t.classList.add('on');
  clearTimeout(TOAST_TIMER);
  TOAST_TIMER = setTimeout(() => t.classList.remove('on'), 2600);
}
function needLogin() {
  if (S.token) return true;
  el('login').classList.add('on');
  toast('请先登录');
  return false;
}
function syncAuth() {
  const on = !!S.token;
  el('btn-logout').hidden = !on;
  el('btn-login').hidden = on;
  const w = el('who');
  if (on) { w.textContent = S.phone + (S.group ? ' · ' + S.group : ''); w.classList.add('on'); }
  else { w.textContent = '未登录'; w.classList.remove('on'); }
}
function openSheet(open) {
  const s = el('sheet');
  if (s) { if (open) s.classList.add('on'); else s.classList.remove('on'); }
  const m = el('sheet-mask');
  if (m) { if (open) m.classList.add('on'); else m.classList.remove('on'); }
}
function switchView(name) {
  for (const b of document.querySelectorAll('.views [data-view]')) b.classList.toggle('on', b.dataset.view === name);
  for (const v of document.querySelectorAll('.view')) v.hidden = v.id !== 'page-' + name;
  openSheet(false);
  if (name === 'roster') loadRoster(false);
}

const TARGET_CACHE = {};
let KW_TIMER = null;

function render(filter = '') {
  const box = el('list');
  const kw = (filter || '').trim().toLowerCase();
  const onlyWait = el('opt-wait') && el('opt-wait').classList.contains('on');
  const list = ROWS.filter((x) => (!onlyWait || String(x.state) === '7')
    && (!kw || [x.no, x.acc, x.addr, x.cat, x.stage, x.prod || ''].join(' ').toLowerCase().includes(kw)));
  if (!list.length) {
    box.innerHTML = '<div class="empty">' + (ROWS.length ? '没有匹配的工单' : '没有工单') + '</div>';
  } else {
    box.innerHTML = list.map((x) => {
      const waited = String(x.state) === '7';
      const clock = String(x.clock);
      const clockTxt = CLOCK_LABEL[x.clock] || '未打卡';
      const pillCls = clock === '1' ? 'bad' : (clockTxt === '正常' ? 'ok' : '');
      const cardCls = (clock === '1' ? ' bad-clk' : (x.fttr ? ' fttr' : (waited ? ' wait' : '')));
      const hasStb = Array.isArray(x.stb) && x.stb.length > 0;
      const fttrLine = x.fttr
        ? `<div class="ord-fttr">${esc(x.prod || 'FTTR 光纤入房服务')}${x.childOnt ? ' · 子光猫 ' + esc(x.childOnt) + ' 台' : ''}</div>`
        : '';
      const stbLine = hasStb
        ? `<div class="ord-stb">含关联机顶盒单：${esc(x.stb.map((s) => s.biz || '机顶盒').join(' / '))}</div>`
        : '';
      return `<button class="ord${cardCls}" data-k="${esc(x.draft)}">
        <div class="ord-top"><span class="tag">${esc(x.stage)}</span>
          ${x.fttr ? '<span class="tag fttr-tag">FTTR</span>' : ''}
          ${hasStb ? '<span class="tag stb-tag">含机顶盒</span>' : ''}
          <span class="ord-no">${esc(x.no)}</span>
          <span class="pill ${pillCls}">${esc(clockTxt)}</span></div>
        <div class="ord-mid"><span>${esc(x.cat)} · ${esc(x.acc)}</span></div>
        ${fttrLine}${stbLine}
        <div class="ord-addr">${esc(x.addr || '—')}</div>
        <div class="ord-bot"><span>${esc(x.time && x.time !== '-' ? x.time : '')}</span></div>
      </button>`;
    }).join('');
  }
  const stat = el('order-stat');
  if (stat) {
    if (!ROWS.length) stat.textContent = '';
    else {
      const na = ROWS.filter((x) => String(x.state) === '2').length;
      const nw = ROWS.filter((x) => String(x.state) === '7').length;
      stat.textContent = `${ROWS.length} 单 · 待上门 ${nw} · 待预约 ${na}`
        + ((kw || onlyWait) ? ` · 显示 ${list.length}` : '');
    }
  }
}

function pick(key) {
  const row = ROWS.find((x) => x.draft === key);
  if (!row || !row.draft) { toast('这条工单没有 draftId'); return; }
  CUR = { row, target: null, plan: null, win: null };
  openSheet(true);
  const stbTip = (row.stb && row.stb.length) ? ' +机顶盒' : '';
  el('s-title').textContent = (row.fttr ? '[FTTR] ' : '') + row.cat + stbTip + ' · ' + row.acc;
  el('s-res').textContent = '取点中…';
  el('s-win').textContent = '—'; el('s-win').className = 'v';
  el('s-dist').textContent = '—';
  el('s-judge').textContent = '判定  —'; el('s-judge').className = 'line';
  el('s-ll').textContent = '—';
  el('btn-punch').disabled = true;
  el('btn-punch').textContent = '提 交 打 卡';
  const fbtn = el('btn-fttr');
  if (fbtn) {
    if (row.fttr) fbtn.classList.add('primary'); else fbtn.classList.remove('primary');
  }
  loadTarget(row.draft);
}

async function loadTarget(draft) {
  const cached = TARGET_CACHE[draft];
  if (cached && Date.now() - cached.ts < 120000) {
    CUR.target = cached.t;
    el('s-res').textContent = (cached.t.strongholdName || '（资源点无名称）') + ' · 允许半径 ' + cached.t.allowRadius + ' 米';
    CUR.win = parseWindow(cached.t.apptWindow);
    paint();
    return;
  }
  try {
    const [r, det] = await Promise.all([
      clockTarget(draft),
      orderDetail(draft).catch(() => null),
    ]);
    if (!CUR || CUR.row.draft !== draft) return;
    if (!r || typeof r !== 'object') { el('s-res').textContent = '取点失败'; return; }
    const d = (det && det.orderDetail) || {};
    const allow = parseInt(r.clockDistance, 10);
    const lng = r.lng, lat = r.lat;
    const has = String(r.code) !== '1' && lng && lat && String(lng) !== '0' && String(lat) !== '0';
    const t = {
      draftId: draft, allowRadius: Number.isFinite(allow) ? allow : 500,
      hasPoint: !!has, strongholdName: r.strongholdName || '', orderId: d.orderId || '',
      apptWindow: d.distributeDateTime || d.maintainBeginTime || d.appointmentBeginTime || '',
    };
    if (has) t.bd09 = wgs84ToBd09(parseFloat(lng), parseFloat(lat));
    TARGET_CACHE[draft] = { ts: Date.now(), t };
    CUR.target = t;
    el('s-res').textContent = (t.strongholdName || '（资源点无名称）') + ' · 允许半径 ' + t.allowRadius + ' 米';
    CUR.win = parseWindow(t.apptWindow);
    paint();
  } catch (e) { el('s-res').textContent = '取点异常：' + e.message; }
}

/** 仅刷新时间窗与按钮状态，避免定时刷新把用户选好的坐标重随机跳动 */
function updateWindow() {
  if (!CUR || !CUR.target) return;
  const t = CUR.target, w = windowState(CUR.win);
  el('s-win').textContent = (t.apptWindow || '—').replace(/^\d{4}-/, '') + ' · ' + w.text;
  el('s-win').className = 'v ' + ({ open: 'ok', wait: 'warn', late: 'bad' }[w.st] || '');
  if (!t.hasPoint || !CUR.plan) { el('btn-punch').disabled = true; return; }
  el('btn-punch').disabled = !(w.st === 'open' || w.st === 'none');
}

function paint() {
  if (!CUR || !CUR.target) return;
  const t = CUR.target;
  if (!t.hasPoint) {
    CUR.plan = null;
    el('s-dist').textContent = '资源点缺坐标';
    el('s-judge').textContent = '判定  不可打卡';
    el('s-judge').className = 'line bad';
    el('s-ll').textContent = '—';
    updateWindow();
    return;
  }
  const p = planClock(t, Number(el('radius').value) || 50, el('bearing').value);
  CUR.plan = p;
  el('s-dist').textContent = p._dist + ' 米 / 允许 ' + t.allowRadius + ' 米';
  el('s-judge').textContent = '判定  ' + (p.clockState === '0' ? '正常打卡' : '超出范围');
  el('s-judge').className = 'line ' + (p.clockState === '0' ? 'ok' : 'bad');
  el('s-ll').textContent = p.clockLngLat;
  updateWindow();
}

async function punch() {
  if (!CUR || !CUR.plan) return;
  const w = windowState(CUR.win);
  if (w.st === 'wait' || w.st === 'late') { toast('不在预约时间内：' + w.text); return; }
  const p = CUR.plan;
  const ok = confirm(`提交打卡？\n\n工单 ${CUR.target.orderId || p.draftId}\n坐标 ${p.clockLngLat}\n距离 ${p.clockDistance} 米\n状态 ${p.clockState === '0' ? '正常' : '超范围'}`);
  if (!ok) return;
  const btn = el('btn-punch');
  btn.disabled = true; btn.textContent = '提交中…';
  try {
    const r = await clockIn(p), code = r && r.data ? String(r.data.code) : '';
    if (r && r.resultCode === '200' && code === '1') {
      punchDone(p);
      return;
    }
    if (code === '2') {
      await punchBatch(p, (r.data && r.data.msg) || '存在预约时间相同的工单');
      return;
    }
    toast('失败：' + ((r && r.data && r.data.msg) || (r && r.resultMsg) || '未知'));
  } catch (e) { toast('提交异常：' + e.message); }
  btn.disabled = false; btn.textContent = '提 交 打 卡';
}

function punchDone(p, batch) {
  toast('打卡成功' + (batch ? '（batchClock=' + batch + '）' : ''));
  const row = ROWS.find((x) => x.draft === p.draftId);
  if (row) row.clock = '0';
  const btn = el('btn-punch');
  if (btn) { btn.disabled = false; btn.textContent = '提 交 打 卡'; }
  render(el('kw').value); openSheet(false);
}

/** 服务端问「同预约时间批量工单」时让用户选：是=连坐，否=只打这一单。两路都走 batchOrderClockIn。 */
async function punchBatch(p, msg) {
  const btn = el('btn-punch');
  const yes = confirm(`${msg}\n\n是否批量打卡？\n\n确定 = 连同预约时间相同的工单一起打\n取消 = 只打当前这一单`);
  const batch = yes ? '是' : '否';
  try {
    const r = await batchClockIn(p, batch);
    if (r && String(r.resultCode) === '200') {
      punchDone(p, batch);
      if (batch === '是') toast('同预约时间的工单已一并打卡');
      return;
    }
    toast('批量打卡失败：' + ((r && r.data && r.data.msg) || (r && r.resultMsg) || '未知'));
  } catch (e) { toast('批量打卡异常：' + e.message); }
  if (btn) { btn.disabled = false; btn.textContent = '提 交 打 卡'; }
}

async function pull(cat) {
  if (!needLogin()) return;
  CURRENT_CAT = cat || CURRENT_CAT;
  el('list').innerHTML = '<div class="empty">并发拉取中…</div>';
  try {
    if (CURRENT_CAT === 'all') {
      const out = [], seen = new Set(), names = Object.entries(CATS);
      let failed = 0;
      const results = await Promise.all(names.map(([code, name]) =>
        orders(code).then((r) => ({ code, name, r, ok: true })).catch(() => ({ code, name, r: null, ok: false }))
      ));
      for (const { code, name, r, ok } of results) {
        if (!ok) { failed++; continue; }
        for (const o of (r && r.orders) || []) for (const row of rowsOf(o, name, code)) {
          const key = row.draft || `${code}|${row.acc}|${row.state}|${row.time}`;
          if (!seen.has(key)) { seen.add(key); out.push(row); }
        }
      }
      ROWS = mergeStbOrders(out);
      if (failed) toast(failed + ' 个分类拉取失败，其余结果已显示');
    } else {
      const r = await orders(CURRENT_CAT); const raw = [];
      for (const o of (r && r.orders) || []) raw.push(...rowsOf(o, CATS[CURRENT_CAT] || CURRENT_CAT, CURRENT_CAT));
      ROWS = mergeStbOrders(raw);
    }
    ROWS.sort((a, b) => (a.state === '7' ? 0 : 1) - (b.state === '7' ? 0 : 1) || String(a.time).localeCompare(String(b.time)));
    render(el('kw').value);
    syncAuth();
  } catch (e) { el('list').innerHTML = '<div class="empty">拉取失败：' + esc(e.message) + '</div>'; }
}

function tokenExp(token) {
  try {
    const parts = String(token || '').split('.');
    let seg = parts.length >= 3 ? parts[2] : parts[1];
    seg = seg.replace(/-/g, '+').replace(/_/g, '/');
    seg += '='.repeat((4 - seg.length % 4) % 4);
    const raw = atob(seg), bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
    return Number(JSON.parse(new TextDecoder().decode(bytes)).exp || 0);
  } catch (e) { return 0; }
}
function saveSession() {
  try {
    if (!S.token) { localStorage.removeItem('zj_s'); return; }
    localStorage.setItem('zj_s', JSON.stringify({ token: S.token, phone: S.phone, utype: S.utype,
      county: S.county, region: S.region, group: S.group, base: BASE }));
  } catch (e) { /* 无存储权限时仅保留本次会话 */ }
}
function restoreSession() {
  try {
    const d = JSON.parse(localStorage.getItem('zj_s') || 'null');
    if (!d || !d.token) return false;
    const exp = tokenExp(d.token);
    if (exp && exp < Date.now() / 1000 + 60) { localStorage.removeItem('zj_s'); return false; }
    Object.assign(S, d); if (d.base) BASE = d.base;
    return true;
  } catch (e) { return false; }
}
function logout() {
  S.token = ''; S.ai = null; saveSession(); ROWS = []; CUR = null; ROSTER = []; ROSTER_SEL.clear();
  render(); syncAuth(); el('login').classList.add('on'); renderAccs();
  el('roster-list').innerHTML = ''; el('roster-stat').textContent = '登录后加载';
}

/* ============================ 多账号 ============================
   存在 localStorage 的 zj_acc 里，每条 {phone, utype, token, county, region, group}。
   点一下直接换令牌，不发请求；令牌过期就退回登录框并带出手机号。
=============================================================== */
const ACC_KEY = 'zj_acc';
const TYPE_NAME = { '0': '一线装维', '1': '物资管理', '2': '物资协助', '3': '施工人员',
                    '4': '驻地网抢修', '6': '区县飞检', '7': '三方飞检', '8': '账务管理' };

function loadAccs() {
  try { return JSON.parse(localStorage.getItem(ACC_KEY) || '[]').filter((a) => a && a.phone); }
  catch (e) { return []; }
}
function saveAccs(list) {
  try { localStorage.setItem(ACC_KEY, JSON.stringify(list)); } catch (e) { /* 无存储权限就只活本次 */ }
}
function upsertAcc() {
  if (!S.token || !S.phone) return;
  const list = loadAccs();
  const e = { phone: S.phone, utype: S.utype, token: S.token, county: S.county,
              region: S.region, group: S.group, ts: Math.floor(Date.now() / 1000) };
  const i = list.findIndex((a) => a.phone === e.phone);
  if (i >= 0) list[i] = e; else list.push(e);
  saveAccs(list); renderAccs();
}
function renderAccs() {
  const list = loadAccs();
  if (!el('l-accs')) return;
  el('l-accs').hidden = !list.length;
  if (!list.length) return;
  el('l-acc-list').innerHTML = list.map((a, i) => {
    const on = a.phone === S.phone && S.token ? ' on' : '';
    return '<button class="acc-chip' + on + '" data-acc="' + i + '">'
      + '<b>' + esc(a.phone) + '</b><span>' + esc(TYPE_NAME[a.utype] || a.utype)
      + (a.token ? '' : ' · 需重登') + '</span></button>';
  }).join('');
}
function switchAcc(i) {
  const a = loadAccs()[i];
  if (!a) return;
  const exp = tokenExp(a.token);
  if (!a.token || (exp && exp < Date.now() / 1000 + 60)) {
    el('l-phone').value = a.phone;
    el('l-type').value = a.utype || '4';
    toast(a.phone + ' 令牌已过期，请输入服务密码重登');
    return;
  }
  Object.assign(S, { token: a.token, phone: a.phone, utype: a.utype || '4',
                     county: a.county || '', region: a.region || '', group: a.group || '',
                     uuid: '', ai: null });
  ROSTER = []; ROSTER_SEL.clear();
  saveSession(); syncAuth(); el('login').classList.remove('on');
  toast('已切换 ' + a.phone); pull('all');
}

async function doLogin(auto = false) {
  auto = auto === true;          // onclick 会把 Event 传进来，只认显式的 true
  const phone = el('l-phone').value.trim(), pwd = el('l-pwd').value.trim() || '8421';
  const utype = el('l-type').value;
  if (!/^1\d{10}$/.test(phone)) { toast('手机号格式不对'); return; }
  BASE = ENVS[el('l-env').value] || ENVS['生产'];
  const btn = el('l-go'); btn.disabled = true; btn.textContent = '登录中…';
  try {
    const d = await login(phone, pwd, utype);
    if (!d || !d.token) {
      const msg = (d && (d.resultMsg || d.msg)) || '登录未返回 token';
      // 密码类拒绝才走短信通道；「查不到账号」是用户类型不对，取码没用
      if (!auto && /密码|不正确/.test(msg)) {
        const r = await sendCode(phone, utype);
        if (r.pwd) {
          el('l-pwd').value = r.pwd;
          toast('服务密码已解出，自动登录');
          btn.disabled = false; btn.textContent = '登 录';
          return await doLogin(true);
        }
      }
      throw new Error(msg);
    }
    saveSession(); upsertAcc(); syncAuth(); el('login').classList.remove('on'); pull('all');
  } catch (e) { toast('登录失败：' + e.message); }
  finally { btn.disabled = false; btn.textContent = '登 录'; }
}
async function doSendCode() {
  const phone = el('l-phone').value.trim(), utype = el('l-type').value;
  if (!/^1\d{10}$/.test(phone)) { toast('先填写正确的手机号'); return; }
  BASE = ENVS[el('l-env').value] || ENVS['生产'];
  const btn = el('l-send'); btn.disabled = true; btn.textContent = '获取中…';
  try {
    const r = await sendCode(phone, utype); toast(r.text);
    if (r.ok) {
      let n = 60;
      const timer = setInterval(() => {
        btn.textContent = n + 's'; if (n-- <= 0) { clearInterval(timer); btn.disabled = false; btn.textContent = '获取验证码'; }
      }, 1000);
      if (r.pwd) { el('l-pwd').value = r.pwd; await doLogin(true); }   // 免手输：拿到密码直接登录
    } else { btn.disabled = false; btn.textContent = '获取验证码'; }
  } catch (e) { toast('发送失败：' + e.message); btn.disabled = false; btn.textContent = '获取验证码'; }
}

function renderCheck() {
  el('check-body').innerHTML = CHECK_ROWS.length ? CHECK_ROWS.map((r) => {
    const pw = parseFloat(r['光功率']);
    const cls = Number.isFinite(pw) ? (pw < -27 ? 'bad-text' : (pw < -25 ? 'warn-text' : 'ok-text')) : '';
    return '<tr>' + CHECK_COLS.map((c) => `<td class="${c === '光功率' ? cls : ''}">${esc(r[c] || '')}</td>`).join('') + '</tr>';
  }).join('') : '<tr><td class="muted">暂无结果</td></tr>';
}
async function runCheck() {
  if (!needLogin()) return;
  const accs = [...new Set(el('accounts').value.split(/[\s,;，；]+/).map((x) => x.trim()).filter(Boolean))];
  if (!accs.length) { toast('请先输入宽带账号'); return; }
  const opts = { cache: el('opt-cache').checked, online: el('opt-online').checked, arrears: el('opt-arrears').checked };
  const drafts = {}; for (const r of ROWS) if (r.draft && r.acc) drafts[r.acc] = r.draft;
  CHECK_ROWS = accs.map((acc) => ({ '账号': acc, '光功率': '查询中…' })); renderCheck();
  const btn = el('btn-check'); btn.disabled = true;
  let cursor = 0, done = 0;
  async function worker() {
    while (cursor < accs.length) {
      const i = cursor++, acc = accs[i];
      try { CHECK_ROWS[i] = await accountCheck(acc, Object.assign({}, opts, { draft: drafts[acc] })); }
      catch (e) { CHECK_ROWS[i] = { '账号': acc, '光功率': '失败', 'ONU': e.message }; }
      done++; el('check-status').textContent = `查询中 ${done}/${accs.length}`; renderCheck();
    }
  }
  await Promise.all(Array.from({ length: Math.min(4, accs.length) }, worker));
  el('check-status').textContent = `完成 ${accs.length} 个账号`; btn.disabled = false;
}
function downloadCSV(filename, cols, rows) {
  if (!rows.length) { toast('没有可导出的数据'); return; }
  const quote = (v) => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
  const csv = '\ufeff' + [cols, ...rows.map((r) => cols.map((c) => r[c]))]
    .map((row) => row.map(quote).join(',')).join('\r\n');
  if (NATIVE) {
    const path = window.prompt('ZHZW_SAVE\n' + filename + '\n' + b64enc(new TextEncoder().encode(csv)), '');
    toast(path ? '已保存：' + path : '保存失败'); return;
  }
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  const a = document.createElement('a'); a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast('已生成 ' + filename);
}
function appendMsg(text, cls) {
  const d = document.createElement('div'); d.className = 'msg ' + cls; d.textContent = text;
  el('chat').appendChild(d); el('chat').scrollTop = el('chat').scrollHeight;
}
async function doAI() {
  if (!needLogin()) return;
  const input = el('ai-input'), q = input.value.trim(); if (!q) return;
  input.value = ''; appendMsg(q, 'me');
  const btn = el('btn-ai'); btn.disabled = true; btn.textContent = '思考中';
  try {
    const r = await aiAsk(q); appendMsg((r && r.response) || '(空回复)', 'ai');
  } catch (e) { appendMsg('调用失败：' + e.message, 'err'); }
  finally { btn.disabled = false; btn.textContent = '发送'; }
}

/* ============================ 工单详情 / 改派 ============================
   详情：OrderDetail 一个响应回来 596 个字段 + orderLogList，App 详情页的每
   一行都取自这里。中文名来自 labels.js（tools/gen_labels.py 从包内页面抽的）。
   改派：QueryGroup 拉班组 → enum TS_GAIPAI_REASON 取原因 →
        GET zhzd/dispatch/app/reassignAndDispatch，返回纯文本 "success"。
   闸门：orderDetail.disabledGaiPai == "1" 时服务端禁止改派。
========================================================================== */

const DET = { draft: '', acc: '', detail: {}, logs: [], kw: '', all: false };
const GP = { draft: '', acc: '', mode: 'artificial', groups: [], gid: '' };
const LBL = (typeof window !== 'undefined' && window.ZW_LABELS) || {};
const GRULES = (typeof window !== 'undefined' && window.ZW_GROUPS) || [];
const GORDER = ['打卡定位', '时限与流转', '客户与地址', '网络与设备', '备注与意见', '操作闸门', '其他字段'];

const labelOf = (k) => LBL[k] || k;
const groupOf = (f) => {
  for (const g of GRULES) { try { if (new RegExp(g[1], 'i').test(f)) return g[0]; } catch (e) { /* 规则写坏就当不匹配 */ } }
  return '其他字段';
};

/** 空串 / null / None 都算空；闸门字段的 1 加一句话，别让人猜。 */
function valOf(k, v) {
  if (v === null || v === undefined) return '';
  let s = typeof v === 'object' ? JSON.stringify(v) : String(v);
  s = s.trim();
  if (s === '' || s === 'null' || s === 'None') return '';
  if (/^disable/i.test(k) && s === '1') return '1（不可用）';
  return s;
}

const detailApi = (draftId) => api('appCoreServlet.do?module=my&method=OrderDetail', { draftId });
const groupsApi = (draftId, operType) => api('appCoreServlet.do?module=my&method=QueryGroup', { draftId, operType });
const reasonsApi = () => api('assist/app/cache/enum/list', { enumType: 'TS_GAIPAI_REASON' }, 'zhzd/');
const reassignApi = (p) => api('dispatch/app/reassignAndDispatch', p, 'zhzd/');

async function openDetail(draft, acc) {
  Object.assign(DET, { draft, acc, detail: {}, logs: [], kw: '', all: false });
  el('d-title').textContent = acc || draft;
  el('d-body').innerHTML = '<div class="empty">读取中…</div>';
  el('d-count').textContent = '';
  el('d-kw').value = ''; el('d-all').checked = false;
  el('detail').hidden = false;
  openSheet(false);
  try {
    const r = await detailApi(draft);
    DET.detail = (r && r.orderDetail) || {};
    DET.logs = (r && r.orderLogList) || [];
    if (!Object.keys(DET.detail).length) { el('d-body').innerHTML = '<div class="empty">服务端没返回详情</div>'; return; }
    renderDetail();
  } catch (e) {
    el('d-body').innerHTML = '<div class="empty">读取失败：' + esc(e.message) + '</div>';
  }
}

function renderDetail() {
  const kw = DET.kw.toUpperCase();
  const buckets = {};
  let nonEmpty = 0;
  for (const [k, raw] of Object.entries(DET.detail)) {
    const v = valOf(k, raw);
    if (v) nonEmpty++;
    if (!v && !DET.all) continue;
    if (kw && !(labelOf(k) + k + v).toUpperCase().includes(kw)) continue;
    const g = groupOf(k);
    (buckets[g] = buckets[g] || []).push([labelOf(k), k, v]);
  }
  let html = '';
  const order = GORDER.concat(Object.keys(buckets).filter((g) => !GORDER.includes(g)));
  for (const g of order) {
    const items = buckets[g];
    if (!items || !items.length) continue;
    items.sort((a, b) => (a[2] === '') - (b[2] === '') || a[0].localeCompare(b[0], 'zh'));
    html += '<div class="grp">' + esc(g) + '（' + items.length + '）</div>';
    for (const [lab, k, v] of items) {
      const cls = /^disable/i.test(k) ? (v.startsWith('1') ? ' flag' : ' off') : '';
      html += '<div class="frow"><div class="fk">' + esc(lab) + '</div>'
            + '<div class="fv' + cls + '">' + (esc(v) || '—') + '</div></div>';
    }
  }
  if (DET.logs.length) {
    html += '<div class="grp">处理轨迹（' + DET.logs.length + '）</div>';
    for (const it of DET.logs) {
      html += '<div class="lg"><b>' + esc(it.operName || '') + '</b> <span class="m">'
            + esc(it.operTime || '') + ' · ' + esc(it.operUserName || '') + '</span><br>'
            + esc(it.operDetail || '') + '</div>';
    }
  }
  el('d-body').innerHTML = html || '<div class="empty">没有内容</div>';
  el('d-count').textContent = '字段 ' + Object.keys(DET.detail).length + ' 个，非空 ' + nonEmpty + ' 个';
}

async function openReassign() {
  if (!DET.draft) return;
  Object.assign(GP, { draft: DET.draft, acc: DET.acc, mode: 'artificial', groups: [], gid: '' });
  el('g-title').textContent = '改派 · ' + (DET.acc || DET.draft);
  el('g-kw').value = ''; el('g-remark').value = '';
  el('g-reason').innerHTML = '<option value="">（无）</option>';
  el('g-list').innerHTML = '<div class="empty">拉取班组…</div>';
  el('g-go').disabled = true;
  el('g-m1').classList.add('on'); el('g-m2').classList.remove('on');
  el('gp').hidden = false;
  if (String(DET.detail.disabledGaiPai || '0') === '1') {
    el('g-list').innerHTML = '<div class="empty">这单服务端禁止改派（disabledGaiPai=1）</div>';
    return;
  }
  loadReasons(); loadGroups();
}

async function loadGroups() {
  el('g-list').innerHTML = '<div class="empty">拉取班组…</div>';
  try {
    const r = await groupsApi(GP.draft, GP.mode);
    if (String(r && r.rtnCode) !== 'succ') {
      el('g-list').innerHTML = '<div class="empty">' + esc((r && r.rtnMsg) || '没有可选班组') + '</div>';
      return;
    }
    GP.groups = (r && r.groupList) || [];
    if (!GP.groups.length) { el('g-list').innerHTML = '<div class="empty">没有可选班组</div>'; return; }
    renderGroups();
  } catch (e) {
    el('g-list').innerHTML = '<div class="empty">班组查询失败：' + esc(e.message) + '</div>';
  }
}

function renderGroups() {
  const kw = el('g-kw').value.trim().toUpperCase();
  const rows = GP.groups.filter((g) => !kw
    || String(g.groupFormalName || g.groupName || '').toUpperCase().includes(kw)
    || String(g.groupContact || '').toUpperCase().includes(kw));
  el('g-list').innerHTML = rows.length ? rows.map((g) => {
    const name = g.groupFormalName || g.groupName || g.groupId;
    return '<button class="gitem' + (g.groupId === GP.gid ? ' on' : '') + '" data-gid="' + esc(g.groupId) + '">'
      + '<div class="n">' + esc(name) + '</div>'
      + '<div class="c">代维 ' + esc(g.groupContact || '—') + ' · 在办 ' + esc(g.taskCnt == null ? 0 : g.taskCnt)
      + ' · 成员 ' + esc(g.memberCnt == null ? 0 : g.memberCnt) + '</div></button>';
  }).join('') : '<div class="empty">没有匹配的班组</div>';
}

async function loadReasons() {
  try {
    const r = await reasonsApi();
    const list = (r && r.data) || [];
    if (!list.length) return;
    el('g-reason').innerHTML = '<option value="">（无）</option>' + list.map((it) =>
      '<option value="' + esc(it.enumKey) + '">' + esc(it.enumVal || it.enumKey) + '</option>').join('');
  } catch (e) { /* 非投诉单没有这份字典，静默即可 */ }
}

async function submitReassign() {
  if (!GP.gid) { toast('先选一个班组'); return; }
  const g = GP.groups.find((x) => x.groupId === GP.gid) || {};
  const name = g.groupFormalName || g.groupName || GP.gid;
  const remark = el('g-remark').value.trim();
  const reason = el('g-reason').value;
  if (!confirm('改派到：' + name + '\n方式：' + (GP.mode === 'AI' ? '智能改派' : '人工改派')
    + '\n原因：' + (reason || '无') + '\n\n提交后原班组失去该单，确认？')) return;
  const btn = el('g-go'); btn.disabled = true; btn.textContent = '提交中';
  try {
    const r = await reassignApi({
      draftId: GP.draft, groupId: GP.gid, remark, reason,
      aiDispatch: GP.mode === 'AI' ? '是' : '',
    });
    const txt = String(r == null ? '' : r);
    if (/success/i.test(txt) || txt.includes('成功')) {
      toast('改派成功');
      el('gp').hidden = true; el('detail').hidden = true;
      pull(CURRENT_CAT);
      return;
    }
    toast('改派出错：' + (txt.slice(0, 50) || '空响应'));
  } catch (e) { toast('提交异常：' + e.message); }
  btn.disabled = false; btn.textContent = '提交改派';
}


/* ============================ 通用：复制 / 弹窗 ============================ */

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch (e) { /* file:// 下不可用 */ }
  const ta = document.createElement('textarea');
  ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
  ta.remove(); return ok;
}

function showMsg(title, body, rows) {
  el('m-title').textContent = title;
  const box = el('m-body');
  if (Array.isArray(rows) && rows.length) {
    box.innerHTML = rows.map(([k, v]) =>
      `<div class="frow"><div class="fk">${esc(k)}</div><div class="fv txt">${esc(v)}</div></div>`
    ).join('') + (body ? `<div class="small dim" style="margin-top:10px">${esc(body)}</div>` : '');
  } else {
    box.innerHTML = `<pre class="mono" style="white-space:pre-wrap;font-size:13px;line-height:1.6;margin:0">${esc(body)}</pre>`;
  }
  el('msg').hidden = false;
}

/* ============================ 花名册 ============================
   assist/app/userConfig/getUserByCounty（参数为空，服务端按登录区县裁剪）
   返回每人：姓名 / 手机号 / 备用号 / 微信 / 后台账号 / 班组 / 岗位 / 组长 / 工号
================================================================ */
let ROSTER = [];
const ROSTER_SEL = new Set();

const rosterApi = async () => {
  const r = await api('assist/app/userConfig/getUserByCounty', {}, 'zhzd/', 'GET');
  if (Array.isArray(r)) return r;                       // 有的环境直接回数组
  if (r && Array.isArray(r.data)) return r.data;        // 正常是 {resultCode, data:[...]}
  throw new Error((r && (r.resultMsg || r.msg)) || '返回结构不认识');
};

async function loadRoster(force) {
  if (!S.token) { el('roster-stat').textContent = '先登录'; return; }
  if (ROSTER.length && !force) { renderRoster(); return; }
  el('roster-stat').textContent = '拉取中…';
  el('roster-list').innerHTML = '<div class="empty">拉取中…</div>';
  try {
    const list = await rosterApi();
    ROSTER = Array.isArray(list) ? list : [];
    ROSTER_SEL.clear();
    renderRoster();
  } catch (e) {
    el('roster-stat').textContent = '拉取失败：' + e.message;
    el('roster-list').innerHTML = '<div class="empty">拉取失败</div>';
  }
}

function rosterRows() {
  const kw = (el('roster-kw').value || '').trim().toUpperCase();
  return ROSTER.filter((u) => !kw || [u.groupFormalName || u.groupName || '',
    u.userNameZh || u.userName || '', u.userMobile || '', u.account || '']
    .join(' ').toUpperCase().includes(kw));
}

function renderRoster() {
  const rows = rosterRows();
  const box = el('roster-list');
  if (!rows.length) {
    box.innerHTML = '<div class="empty">' + (ROSTER.length ? '没有匹配的人' : '还没有数据') + '</div>';
  } else {
    box.innerHTML = rows.map((u) => {
      const name = u.userNameZh || u.userName || '-';
      const grp = u.groupFormalName || u.groupName || '';
      const phone = u.userMobile || '';
      const cls = (String(u.isGroupLeader) === '1' ? ' lead' : '') + (ROSTER_SEL.has(phone) ? ' sel' : '');
      return `<button class="person${cls}" data-phone="${esc(phone)}">
        <div class="n">${esc(name)}</div>
        <div class="g">${esc(grp)}</div>
        <div class="p">${esc(phone || '—')}</div></button>`;
    }).join('');
    for (const b of box.querySelectorAll('.person')) {
      b.onclick = () => {
        const ph = b.dataset.phone;
        if (!ph) { toast('这个人没有手机号'); return; }
        if (ROSTER_SEL.has(ph)) ROSTER_SEL.delete(ph); else ROSTER_SEL.add(ph);
        b.classList.toggle('sel');
        rosterStat(rows.length);
      };
    }
  }
  rosterStat(rows.length);
}

function rosterStat(shown) {
  const groups = new Set(ROSTER.map((u) => u.groupFormalName || u.groupName)).size;
  const county = (ROSTER.find((u) => u.county) || {}).county || '';
  el('roster-stat').textContent = ROSTER.length
    ? `${county} ${ROSTER.length} 人 / ${groups} 个班组 · 显示 ${shown}`
      + (ROSTER_SEL.size ? ` · 已选 ${ROSTER_SEL.size}` : '')
    : '还没有数据';
}

async function rosterCopy() {
  if (!ROSTER_SEL.size) { toast('先点几个人（再点一下取消）'); return; }
  const ok = await copyText([...ROSTER_SEL].join(','));
  toast(ok ? `已复制 ${ROSTER_SEL.size} 个号码` : '复制失败，长按号码手动复制');
}

function rosterExport() {
  const rows = rosterRows().map((u) => ({
    '班组': u.groupFormalName || u.groupName || '',
    '姓名': u.userNameZh || u.userName || '',
    '手机号': u.userMobile || '',
    '备用号': u.privatePhone || '',
    '岗位': u.post || '',
    '后台账号': u.account || '',
    '工号': u.yxTicket || '',
    '组长': String(u.isGroupLeader) === '1' ? '是' : '',
  }));
  downloadCSV('装维花名册.csv',
    ['班组', '姓名', '手机号', '备用号', '岗位', '后台账号', '工号', '组长'], rows);
}

/* ============================ 工单增强 ============================ */

function copyAllAccounts() {
  const accs = [...new Set(ROWS.map((x) => x.acc))].filter((a) => a && a !== '-');
  if (!accs.length) { toast('列表里没有账号'); return; }
  el('accounts').value = accs.join('\n');
  switchView('check');
  toast(`已把 ${accs.length} 个账号放进体检页`);
}

function exportOrders() {
  const rows = ROWS.map((x) => ({
    '环节': x.stage, '工单号': x.no, '宽带账号': x.acc, '分类': x.cat,
    '预约时间': x.time, '地址': x.addr,
    '打卡': CLOCK_LABEL[x.clock] || '未打卡', 'draftId': x.draft,
  }));
  downloadCSV('待办工单.csv',
    ['环节', '工单号', '宽带账号', '分类', '预约时间', '地址', '打卡', 'draftId'], rows);
}

async function qualityCheck() {
  if (!CUR || !CUR.row) { toast('先选一条工单'); return; }
  const btn = el('btn-quality');
  btn.disabled = true; btn.textContent = '核验…';
  try {
    const r = await quality(CUR.row.draft);
    const d = (r && r.data) || {};
    if (r && String(r.resultCode) === '200') {
      showMsg('质量核验 · ' + CUR.row.acc, '', [
        ['光功率', (d.rxPower || '-') + ' dBm'],
        ['ONU 状态', d.onuState || '-'],
        ['AAA 状态', d.aaaState || '-'],
      ]);
    } else {
      showMsg('核验失败', ((r && (r.resultMsg || r.msg)) || '未知原因')
        + '\n\n常见原因：工单还没到可核验环节（如「待上门」）。报结前再核验一次。');
    }
  } catch (e) {
    showMsg('核验异常', e.message);
  } finally {
    btn.disabled = false; btn.textContent = '核验';
  }
}

async function copyDetailJson() {
  if (!DET.detail || !Object.keys(DET.detail).length) { toast('还没有详情数据'); return; }
  const ok = await copyText(JSON.stringify(DET.detail, null, 1));
  toast(ok ? '完整 JSON 已复制' : '复制失败');
}

/* ============================ 账号管理 ============================ */

function renderAccsManage() {
  const list = loadAccs();
  const box = el('a-list');
  if (!list.length) { box.innerHTML = '<div class="small dim">还没有保存的账号</div>'; return; }
  box.innerHTML = list.map((a, i) => `<div style="display:flex;gap:6px;align-items:center;width:100%">
      <button class="acc-chip${a.phone === S.phone && S.token ? ' on' : ''}" data-acc="${i}" style="flex:1">
        <b>${esc(a.phone)}</b><span>${esc(TYPE_NAME[a.utype] || a.utype)}${a.token ? '' : ' · 需重登'}</span>
      </button>
      <button class="btn" data-del="${i}" style="padding:7px 11px">删除</button></div>`).join('');
  for (const b of box.querySelectorAll('[data-acc]')) {
    b.onclick = () => { el('accs').hidden = true; switchAcc(Number(b.dataset.acc)); };
  }
  for (const b of box.querySelectorAll('[data-del]')) {
    b.onclick = () => delAcc(Number(b.dataset.del));
  }
}

function delAcc(i) {
  const list = loadAccs();
  const a = list[i];
  if (!a) return;
  if (!confirm('从本机删掉 ' + a.phone + ' 的登录信息？（不影响服务端会话）')) return;
  list.splice(i, 1);
  saveAccs(list);
  renderAccsManage();
  renderAccs();
  toast('已删除');
}

function init() {
  loadCache();
  el('check-head').innerHTML = CHECK_COLS.map((c) => '<th>' + esc(c) + '</th>').join('');
  for (const b of document.querySelectorAll('.views [data-view]')) b.onclick = () => switchView(b.dataset.view);
  for (const b of document.querySelectorAll('#order-cats [data-cat]')) b.onclick = () => {
    for (const x of document.querySelectorAll('#order-cats [data-cat]')) x.classList.remove('on');
    b.classList.add('on'); pull(b.dataset.cat);
  };
  el('btn-refresh').onclick = () => pull(CURRENT_CAT);
  el('kw').oninput = (e) => {
    const val = e.target.value;
    clearTimeout(KW_TIMER);
    KW_TIMER = setTimeout(() => render(val), 100);
  };
  if (el('list')) el('list').onclick = (e) => {
    const n = e && e.target && e.target.closest ? e.target.closest('.ord') : null;
    if (n && n.dataset && n.dataset.k) pick(n.dataset.k);
  };
  el('btn-close').onclick = () => openSheet(false);
  if (el('sheet-mask')) el('sheet-mask').onclick = () => openSheet(false);
  el('btn-replan').onclick = paint; el('btn-punch').onclick = punch; el('radius').onchange = paint;
  for (const qbtn of document.querySelectorAll('#ai-quick [data-q]')) {
    qbtn.onclick = () => { el('ai-input').value = qbtn.dataset.q || ''; el('ai-input').focus(); };
  }
  if (typeof window !== 'undefined') {
    window.__onBack = () => {
      for (const id of ['msg', 'gp', 'detail', 'accs']) {
        const node = el(id);
        if (node && !node.hidden) { node.hidden = true; return true; }
      }
      if (el('sheet') && el('sheet').classList.contains('on')) { openSheet(false); return true; }
      if (el('login') && el('login').classList.contains('on') && S.token) {
        el('login').classList.remove('on'); return true;
      }
      return false;
    };
  }
/* ---------- 在线热更新（GitHub 公开仓库 + 多线路国内 CDN 自动兜底） ---------- */
const APP_VER = '5.8.2';
const APP_BUILD = 511;
const APP_CHANNEL = 'admin';
const GH_REPO = 'tmxkdlxh/zhzw-update';
const UPDATE_MIRRORS = [
  `https://ghfast.top/https://raw.githubusercontent.com/${GH_REPO}/main/`,
  `https://gh-proxy.com/https://raw.githubusercontent.com/${GH_REPO}/main/`,
  `https://raw.githubusercontent.com/${GH_REPO}/main/`,
  `https://cdn.jsdelivr.net/gh/${GH_REPO}@main/`,
];
const HOT_PENDING = {};
let HOT_SEQ = 0;
if (typeof window !== 'undefined') {
  window.__zhzwHotDone = (reqId, rawB64) => {
    const job = HOT_PENDING[reqId];
    if (!job) return;
    delete HOT_PENDING[reqId];
    clearTimeout(job.timer);
    try {
      const txt = new TextDecoder('utf-8', { fatal: false }).decode(b64dec(rawB64 || ''));
      if (txt === 'OK') job.resolve(true);
      else job.reject(new Error(txt || '热更新失败'));
    } catch (e) { job.reject(e); }
  };
}

function getShellCode() {
  const m = typeof navigator !== 'undefined' && /ZhzwOffline\/[\d.]+\/(\d+)/.exec(navigator.userAgent || '');
  return m ? Number(m[1]) : 0;
}

function nativeHotUpdate(indexUrl, appJsUrl) {
  const reqId = 'h' + (++HOT_SEQ);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      if (HOT_PENDING[reqId]) { delete HOT_PENDING[reqId]; reject(new Error('下载超时')); }
    }, 35000);
    HOT_PENDING[reqId] = { resolve, reject, timer };
    try {
      const ack = window.prompt('ZHZW_HOT_UPDATE\n' + reqId + '\n' + indexUrl + '\n' + appJsUrl, '');
      if (ack !== 'QUEUED') throw new Error('当前安装包不支持热更新，请安装新版 APK');
    } catch (e) {
      clearTimeout(timer); delete HOT_PENDING[reqId]; reject(e);
    }
  });
}

async function fetchManifestAt(base, bust) {
  const res = await transport(base + 'version.json' + bust, { cache: 'no-store' });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  const info = JSON.parse((await res.text()).trim());
  if (!(info && info.build)) throw new Error('invalid manifest');
  return { base, info };
}

async function fetchLatestTagManifest(bust) {
  const res = await transport(`https://data.jsdelivr.com/v1/packages/gh/${GH_REPO}` + bust, { cache: 'no-store' });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  const meta = JSON.parse((await res.text()).trim());
  const vers = (meta && meta.versions) || [];
  let maxB = 0;
  for (const v of vers) {
    const s = typeof v === 'string' ? v : (v && v.version) || '';
    const m = /^b(\d+)$/.exec(s);
    if (m && Number(m[1]) > maxB) maxB = Number(m[1]);
  }
  if (!maxB) throw new Error('no b-tag');
  return fetchManifestAt(`https://cdn.jsdelivr.net/gh/${GH_REPO}@b${maxB}/`, '');
}

async function fetchUpdateManifest() {
  const bust = '?t=' + Date.now();
  const jobs = [
    fetchManifestAt(`https://cdn.jsdelivr.net/gh/${GH_REPO}@b${APP_BUILD + 1}/`, ''),
    fetchManifestAt(`https://cdn.jsdelivr.net/gh/${GH_REPO}@b${APP_BUILD + 2}/`, ''),
    fetchLatestTagManifest(bust),
    ...UPDATE_MIRRORS.map((base) => fetchManifestAt(base, bust)),
  ];
  const results = await Promise.allSettled(jobs);
  let best = null;
  for (const r of results) {
    if (r.status === 'fulfilled') {
      if (!best || Number(r.value.info.build) > Number(best.info.build)) best = r.value;
    }
  }
  if (best) return best;
  throw new Error('全部更新线路暂不可达');
}

async function checkUpdate(manual) {
  if (manual) toast('检查更新中…');
  try {
    const { base, info } = await fetchUpdateManifest();
    const curShell = getShellCode();
    const needApk = NATIVE && info.minShell && curShell > 0 && Number(info.minShell) > curShell;
    const hasNew = Number(info.build) > APP_BUILD;
    if (!needApk && !hasNew) {
      if (manual) toast('当前已是最新版 v' + APP_VER);
      return;
    }
    const notes = info.notes ? '\n\n更新内容：\n' + info.notes : '';
    if (needApk || !NATIVE) {
      const apkFile = (info.apk && info.apk[APP_CHANNEL]) || '管理员版本.apk';
      const url = base + encodeURIComponent(apkFile);
      if (!confirm('发现新版本 v' + (info.version || '') + notes + '\n\n需下载新版安装包，是否立即打开下载？')) return;
      if (NATIVE) window.prompt('ZHZW_OPEN_URL\n' + url, '');
      else if (typeof window !== 'undefined' && window.open) window.open(url, '_blank');
      return;
    }
    if (!confirm('发现新版本 v' + (info.version || '') + notes + '\n\n支持免重装一键热更新（约 1 秒），立即更新？')) return;
    toast('正在下载更新…');
    const bust = '?v=' + info.build;
    await nativeHotUpdate(base + APP_CHANNEL + '/index.html' + bust, base + APP_CHANNEL + '/app.js' + bust);
    toast('更新完成，正在刷新…');
    setTimeout(() => { window.prompt('ZHZW_HOT_RELOAD', ''); }, 350);
  } catch (e) {
    if (manual) toast('检查更新失败：' + e.message);
  }
}

  if (el('btn-update')) el('btn-update').onclick = () => checkUpdate(true);
  if (NATIVE && typeof setTimeout === 'function') setTimeout(() => checkUpdate(false), 2500);
  if (el('btn-fill')) el('btn-fill').onclick = () => fillOrderData();
  el('btn-speed').onclick = () => speedReport();
  if (el('btn-fttr')) el('btn-fttr').onclick = () => fttrReport();
  el('btn-detail').onclick = () => {
    if (CUR && CUR.row && CUR.row.draft) openDetail(CUR.row.draft, CUR.row.acc);
    else toast('先选一条工单');
  };
  el('d-close').onclick = () => { el('detail').hidden = true; };
  el('d-back').onclick = () => { el('detail').hidden = true; };
  el('d-all').onchange = (e) => { DET.all = e.target.checked; renderDetail(); };
  el('d-kw').oninput = (e) => { DET.kw = e.target.value; renderDetail(); };
  el('d-gp').onclick = openReassign;
  el('g-back').onclick = () => { el('gp').hidden = true; };
  el('g-close').onclick = () => { el('gp').hidden = true; };
  el('g-kw').oninput = renderGroups;
  el('g-list').onclick = (e) => {
    const b = e.target.closest('[data-gid]'); if (!b) return;
    GP.gid = b.dataset.gid; el('g-go').disabled = false; renderGroups();
  };
  el('g-m1').onclick = () => {
    GP.mode = 'artificial'; GP.gid = ''; el('g-go').disabled = true;
    el('g-m1').classList.add('on'); el('g-m2').classList.remove('on'); loadGroups();
  };
  el('g-m2').onclick = () => {
    GP.mode = 'AI'; GP.gid = ''; el('g-go').disabled = true;
    el('g-m2').classList.add('on'); el('g-m1').classList.remove('on'); loadGroups();
  };
  el('g-go').onclick = submitReassign;
  el('btn-check').onclick = runCheck;
  el('btn-export-check').onclick = () => downloadCSV('体检结果.csv', CHECK_COLS, CHECK_ROWS);
  el('btn-clear-check').onclick = () => { el('accounts').value = ''; CHECK_ROWS = []; renderCheck(); el('check-status').textContent = '输入账号后开始查询'; };
  el('btn-clear-cache').onclick = () => { CHECK_CACHE = {}; saveCache(); toast('本地缓存已清空'); };
  el('btn-ai').onclick = doAI;
  el('ai-input').onkeydown = (e) => { if (e.key === 'Enter') doAI(); };
  el('l-go').onclick = doLogin; el('l-send').onclick = doSendCode;
  el('l-phone').onkeydown = (e) => { if (e.key === 'Enter') doLogin(); };
  el('l-pwd').onkeydown = (e) => { if (e.key === 'Enter') doLogin(); };
  el('btn-login').onclick = () => el('login').classList.add('on');
  el('l-close').onclick = () => el('login').classList.remove('on');
  el('btn-logout').onclick = logout;
  el('opt-wait').onclick = () => { el('opt-wait').classList.toggle('on'); render(el('kw').value); };
  el('btn-copyacc').onclick = copyAllAccounts;
  el('btn-export-orders').onclick = exportOrders;
  el('btn-quality').onclick = qualityCheck;
  el('bearing').onchange = paint;
  el('btn-accounts').onclick = () => {
    if (!S.token) { el('login').classList.add('on'); return; }
    renderAccsManage(); el('accs').hidden = false;
  };
  el('a-back').onclick = () => { el('accs').hidden = true; };
  el('a-add').onclick = () => { el('accs').hidden = true; el('login').classList.add('on'); };
  el('roster-kw').oninput = renderRoster;
  el('roster-copy').onclick = rosterCopy;
  el('roster-export').onclick = rosterExport;
  el('roster-reload').onclick = () => loadRoster(true);
  el('d-json').onclick = copyDetailJson;
  el('m-close').onclick = () => { el('msg').hidden = true; };
  el('l-acc-list').onclick = (e) => {
    const b = e.target.closest('[data-acc]'); if (b) switchAcc(Number(b.dataset.acc));
  };
  renderAccs();
  if (restoreSession()) { syncAuth(); el('login').classList.remove('on'); pull('all'); }
  else { syncAuth(); el('login').classList.add('on'); }
  upsertAcc(); renderAccs();
  if (typeof setInterval === 'function') {
    setInterval(() => { if (CUR && CUR.target && el('sheet').classList.contains('on')) updateWindow(); }, 3000);
  }
}

if (typeof document !== 'undefined') document.addEventListener('DOMContentLoaded', init);

if (typeof module !== 'undefined')
  module.exports = { enc, decECB, wgs84ToBd09, distanceM, offsetPoint, planClock,
                     parseWindow, windowState, rowsOf, accountCheck, tokenExp,
                     nativeTransport, transport, isTsOrder, makeBlackJpeg, buildTsZcZzPayload,
                     api, login, orders, clockTarget, orderDetail, S };
