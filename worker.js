// Ortak Not bildirim servisi (Cloudflare Worker).
// Elle anahtar girilmez: VAPID anahtari ilk acilista uretilir ve yalnizca bu hesabin KV deposunda (SUBS) durur.
const PROJE = 'ortak-not';
const SITE = 'https://yurekliseda.github.io';
const ILETISIM = SITE + '/ortak-not/';

const JWKS_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
let jwksCache = { keys: [], exp: 0 };

const MESSAGES = {
  plan: 'Yeni plan eklendi.',
  list: 'Ortak listeye yeni madde eklendi.',
  wish: 'İstekler güncellendi.',
  answer: 'Günün sorusuna yeni cevap var.',
  test: 'Bildirimler açık. Bundan sonra buradan haber vereceğim.'
};

const corsHeaders = (env) => ({
  'Access-Control-Allow-Origin': SITE,
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Max-Age': '86400'
});

const json = (env, data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(env) }
  });

const b64uToBytes = (s) => {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
};
const bytesToB64u = (b) =>
  btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const enc = new TextEncoder();

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function getJwks() {
  const now = Date.now();
  if (jwksCache.keys.length && now < jwksCache.exp) return jwksCache.keys;
  const res = await fetch(JWKS_URL);
  if (!res.ok) throw new Error('jwks_unavailable');
  const cc = res.headers.get('Cache-Control') || '';
  const m = cc.match(/max-age=(\d+)/i);
  const ttl = m ? Math.min(Number(m[1]), 86400) : 3600;
  const data = await res.json();
  jwksCache = { keys: data.keys || [], exp: now + ttl * 1000 };
  return jwksCache.keys;
}

async function verifyFirebaseToken(authHeader, env) {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return { uid: null, err: 'unauthorized' };
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 3) return { uid: null, err: 'unauthorized' };

  let header, payload, sigBytes;
  try {
    header = JSON.parse(new TextDecoder().decode(b64uToBytes(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(b64uToBytes(parts[1])));
    sigBytes = b64uToBytes(parts[2]);
  } catch {
    return { uid: null, err: 'unauthorized' };
  }

  if (header.alg !== 'RS256' || !header.kid) return { uid: null, err: 'unauthorized' };
  const nowSec = Math.floor(Date.now() / 1000);
  const expectedIss = `https://securetoken.google.com/${PROJE}`;
  if (payload.iss !== expectedIss || payload.aud !== PROJE) return { uid: null, err: 'unauthorized' };
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) return { uid: null, err: 'unauthorized' };
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 60) return { uid: null, err: 'unauthorized' };
  if (typeof payload.sub !== 'string' || !/^[\w-]{1,128}$/.test(payload.sub)) return { uid: null, err: 'unauthorized' };

  let keys;
  try {
    keys = await getJwks();
  } catch {
    return { uid: null, err: 'jwks_unavailable' };
  }

  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) return { uid: null, err: 'unauthorized' };

  try {
    const pubKey = await crypto.subtle.importKey(
      'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']
    );
    const valid = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5', pubKey, sigBytes, enc.encode(`${parts[0]}.${parts[1]}`)
    );
    if (!valid) return { uid: null, err: 'unauthorized' };
    // Izinli iki kisiden biri mi? Kararı Firestore kurallari verir: izinsiz hesap 403 alir.
    const izin = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJE}/databases/(default)/documents/members/${payload.sub}`, { headers: { Authorization: `Bearer ${token}` } });
    if (izin.status !== 200 && izin.status !== 404) return { uid: null, err: 'unauthorized' };
    return { uid: payload.sub, err: null };
  } catch {
    return { uid: null, err: 'unauthorized' };
  }
}

async function anahtar(env, uret) {
  const v = await env.SUBS.get('vapid');
  if (v) return JSON.parse(v);
  if (!uret) return null;
  const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const y = { pub: bytesToB64u(await crypto.subtle.exportKey('raw', k.publicKey)), priv: await crypto.subtle.exportKey('jwk', k.privateKey) };
  await env.SUBS.put('vapid', JSON.stringify(y));
  return y;
}

async function createVapidAuth(endpoint, vapid) {
  const aud = new URL(endpoint).origin;
  const nowSec = Math.floor(Date.now() / 1000);
  const h = bytesToB64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const p = bytesToB64u(enc.encode(JSON.stringify({
    aud,
    exp: nowSec + 12 * 3600,
    sub: ILETISIM
  })));
  const key = await crypto.subtle.importKey(
    'jwk', vapid.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']
  );
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(`${h}.${p}`)
  );
  const jwt = `${h}.${p}.${bytesToB64u(sig)}`;
  return `vapid t=${jwt}, k=${vapid.pub}`;
}

async function encryptPayloadAes128Gcm(plaintext, p256dhB64u, authB64u) {
  // RFC 8291 (aes128gcm) Web Crypto şifrelemesi
  const uaPub = b64uToBytes(p256dhB64u);
  const authSecret = b64uToBytes(authB64u);
  const localKeys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const localPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', localKeys.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const ecdhSecret = await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, localKeys.privateKey, 256);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  // RFC 8291: IKM = ecdhSecret, salt = authSecret
  const prkKey = await crypto.subtle.importKey('raw', ecdhSecret, 'HKDF', false, ['deriveBits']);
  const infoKey = new Uint8Array([...enc.encode('WebPush: info\0'), ...uaPub, ...localPubRaw]);
  const ikm = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: authSecret, info: infoKey }, prkKey, 256
  ));
  const cekPrk = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const cekBits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('Content-Encoding: aes128gcm\0') }, cekPrk, 128
  );
  const nonceBits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('Content-Encoding: nonce\0') }, cekPrk, 96
  );
  const cek = await crypto.subtle.importKey('raw', cekBits, 'AES-GCM', false, ['encrypt']);
  const padded = new Uint8Array([...enc.encode(plaintext), 0x02]);
  const cipher = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: new Uint8Array(nonceBits) }, cek, padded
  ));

  const rs = new Uint8Array(4);
  new DataView(rs.buffer).setUint32(0, 4096, false);
  const idlen = new Uint8Array([localPubRaw.length]);
  return new Uint8Array([...salt, ...rs, ...idlen, ...localPubRaw, ...cipher]);
}

export default {
  async fetch(req, env) {
    try {
      if (req.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: corsHeaders(env) });
      }
      const url = new URL(req.url);
      if (req.method === 'GET' && url.pathname === '/') {
        await anahtar(env, true);
        return new Response('<!DOCTYPE html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Hazır</title><body style="margin:0;min-height:100vh;display:grid;place-content:center;text-align:center;background:#121a1e;color:#eee7d7;font:20px system-ui;padding:20px"><h1>Bildirim servisi hazır</h1><p>Bu sayfanın adresini kopyala, Ortak Not uygulamasında Ayarlar bölümüne yapıştır.</p>', { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      }
      if (req.method === 'GET' && url.pathname === '/key') {
        const v = await anahtar(env, false);
        return v ? json(env, { key: v.pub }) : json(env, { error: 'not_ready' }, 503);
      }
      if (req.method !== 'POST') return json(env, { error: 'method_not_allowed' }, 405);

      const auth = await verifyFirebaseToken(req.headers.get('Authorization'), env);
      if (auth.err === 'jwks_unavailable') return json(env, { error: 'jwks_unavailable' }, 503);
      if (!auth.uid) return json(env, { error: 'unauthorized' }, 401);
      const uid = auth.uid;

      let body = {};
      try { body = await req.json(); } catch { return json(env, { error: 'invalid_json' }, 400); }

      if (url.pathname === '/subscribe') {
        const sub = body.subscription;
        if (typeof sub?.endpoint !== 'string' || !/^https:\/\/[\w.-]+\.(push\.apple\.com|googleapis\.com|push\.services\.mozilla\.com|notify\.windows\.com)\//.test(sub.endpoint) || !sub?.keys?.p256dh || !sub?.keys?.auth) {
          return json(env, { error: 'invalid_subscription' }, 400);
        }
        const hash = (await sha256Hex(sub.endpoint)).slice(0, 16);
        await env.SUBS.put(`sub:${uid}:${hash}`, JSON.stringify({
          endpoint: sub.endpoint,
          keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth },
          updatedAt: Date.now()
        }));
        return json(env, { ok: true });
      }

      if (url.pathname === '/unsubscribe') {
        if (!body?.endpoint || typeof body.endpoint !== 'string') {
          return json(env, { error: 'invalid_endpoint' }, 400);
        }
        const hash = (await sha256Hex(body.endpoint)).slice(0, 16);
        await env.SUBS.delete(`sub:${uid}:${hash}`);
        return json(env, { ok: true });
      }

      if (url.pathname === '/notify') {
        const kind = body.kind;
        if (!Object.prototype.hasOwnProperty.call(MESSAGES, kind)) {
          return json(env, { error: 'invalid_kind' }, 400);
        }
        const tKey = `throttle:${uid}:list`;
        const vapid = await anahtar(env, false);
        if (!vapid) return json(env, { error: 'not_ready' }, 503);

        if (kind === 'list') {
          if (await env.SUBS.get(tKey)) return json(env, { ok: true, throttled: true, sent: 0, failed: 0 });
        }

        // test bildirimi gonderene, digerleri diger kisiye gider
        const tum = await env.SUBS.list({ prefix: 'sub:' });
        const listed = { keys: tum.keys.filter(({ name }) => name.startsWith(`sub:${uid}:`) === (kind === 'test')) };
        const payload = JSON.stringify({ title: 'Ortak Not', body: MESSAGES[kind], kind });
        let sent = 0;
        let failed = 0;

        await Promise.all(listed.keys.map(async ({ name }) => {
          const raw = await env.SUBS.get(name);
          if (!raw) return;
          const sub = JSON.parse(raw);
          try {
            const vapidAuth = await createVapidAuth(sub.endpoint, vapid);
            const encrypted = await encryptPayloadAes128Gcm(payload, sub.keys.p256dh, sub.keys.auth);
            const res = await fetch(sub.endpoint, {
              method: 'POST',
              headers: {
                'Authorization': vapidAuth,
                'Content-Encoding': 'aes128gcm',
                'Content-Type': 'application/octet-stream',
                'TTL': '86400'
              },
              body: encrypted
            });
            if (res.ok) {
              sent++;
            } else {
              failed++;
              let reason = '';
              try { reason = (await res.text()).slice(0, 200); } catch {}
              console.error('push_failed', res.status, reason);
              if (res.status === 404 || res.status === 410) {
                await env.SUBS.delete(name);
              }
            }
          } catch (e) {
            failed++;
            console.error('push_error', e?.name || 'Error', e?.message || '');
          }
        }));

        if (kind === 'list' && sent > 0) {
          await env.SUBS.put(tKey, '1', { expirationTtl: 180 });
        }

        return json(env, { ok: sent > 0 || listed.keys.length === 0, sent, failed });
      }

      return json(env, { error: 'not_found' }, 404);
    } catch (e) {
      console.error('worker_error', e?.name || 'Error', e?.message || '');
      return json(env, { error: 'internal_error' }, 500);
    }
  }
};
