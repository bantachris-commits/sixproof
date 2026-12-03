// ---- Sixproof core (protocol v1): TOTP + ML-KEM-1024 remote setup -------------------------------
// Every random byte comes from crypto.getRandomValues, passed in explicitly below.
// ML-KEM-1024 runs in mlkem-native v2.0.0 compiled to WebAssembly. The module imports
// nothing: it cannot reach the network, the page or a random source. Bytes in, bytes out.

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TE = new TextEncoder();
const KEM_LEN = 1568;                        // encapsulation key and ciphertext are both 1568 bytes
const SK_LEN = 3168;
const CODE_CHARS = Math.ceil((KEM_LEN + 4) * 4 / 3);  // payload + 4-byte checksum, base64url
const KAT = '2872b635025ff7012eb3fc7dccfd9c2638554fb9ced8d9514f84113256b4626b';
let W = null;

function hexOf(bytes) { return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(''); }
function wv(ptr, n) { return new Uint8Array(W.memory.buffer, ptr, n); }

// Load the module, then run a known-answer test before allowing Remote setup.
async function loadKem(b64) {
  const bin = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  W = (await WebAssembly.instantiate(bin, {})).instance.exports;
  const { publicKey } = KEM.keygen(Uint8Array.from({ length: 64 }, (_, i) => i));
  const { cipherText, sharedSecret } = KEM.encapsulate(publicKey, Uint8Array.from({ length: 32 }, (_, i) => 255 - i));
  if (hexOf(await sha256(publicKey, cipherText, sharedSecret)) !== KAT) { W = null; throw new Error('ML-KEM self-test failed'); }
}

const KEM = {
  keygen(seed) {
    wv(W.sp_coins(), 64).set(seed);
    if (W.sp_keypair() !== 0) { W.sp_wipe(); throw new Error('keygen failed'); }
    const out = { publicKey: wv(W.sp_pk(), KEM_LEN).slice(), secretKey: wv(W.sp_sk(), SK_LEN).slice() };
    W.sp_wipe();
    return out;
  },
  encapsulate(pk, m) {
    wv(W.sp_pk(), KEM_LEN).set(pk);
    wv(W.sp_coins(), 32).set(m);
    if (W.sp_enc() !== 0) { W.sp_wipe(); throw new Error('invalid public key'); }   // FIPS 203 7.2 check
    const out = { cipherText: wv(W.sp_ct(), KEM_LEN).slice(), sharedSecret: wv(W.sp_ss(), 32).slice() };
    W.sp_wipe();
    return out;
  },
  decapsulate(ct, sk) {
    wv(W.sp_ct(), KEM_LEN).set(ct);
    wv(W.sp_sk(), SK_LEN).set(sk);
    const rc = W.sp_dec();
    const ss = wv(W.sp_ss(), 32).slice();
    W.sp_wipe();
    if (rc !== 0) throw new Error('decapsulation failed');
    return ss;
  }
};

function b32(bytes) {
  let bits = 0, val = 0, out = '';
  for (const b of bytes) {
    val = ((val << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}

function cleanName(s) {
  return String(s).replace(/[\u0000-\u001f:]/g, '').replace(/\s+/g, ' ').trim().slice(0, 24);
}

function otpUri(secret, label, issuer) {
  return 'otpauth://totp/' + encodeURIComponent(issuer) + ':' + encodeURIComponent(label) +
    '?secret=' + secret + '&issuer=' + encodeURIComponent(issuer) +
    '&algorithm=SHA1&digits=6&period=30';
}

function importKey(bytes) {
  return crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
}

async function totp(ck, ms) {
  const ctr = Math.floor(ms / 30000);
  const msg = new ArrayBuffer(8), dv = new DataView(msg);
  dv.setUint32(0, Math.floor(ctr / 4294967296));
  dv.setUint32(4, ctr >>> 0);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', ck, msg));
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1000000).padStart(6, '0');
}

function cat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) { out.set(p, i); i += p.length; }
  return out;
}

function same(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

function b64u(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64u(str) {
  const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - str.length % 4) % 4));
  return Uint8Array.from(s, c => c.charCodeAt(0));
}

async function sha256(...parts) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', cat(...parts)));
}

// 4-byte checksum: catches copy-paste damage before it looks like an attack.
async function packCode(kind, body) {
  const sum = (await sha256(TE.encode('sixproof-v1 code ' + kind), body)).slice(0, 4);
  return 'SP1' + kind + '-' + b64u(cat(body, sum));
}

async function parseCode(text) {
  const t = String(text).replace(/\s+/g, '');
  if (/CS[12][IR]-/.test(t) && !/SP1[IR]-/.test(t)) return { err: 'old' };
  const m = t.match(new RegExp('SP1([IR])-([A-Za-z0-9_-]{' + CODE_CHARS + '})'));
  if (!m) return { err: /SP1/i.test(t) ? 'cut' : 'none' };
  let raw;
  try { raw = unb64u(m[2]); } catch (e) { return { err: 'bad' }; }
  if (raw.length !== KEM_LEN + 4) return { err: 'bad' };
  const body = raw.slice(0, KEM_LEN);
  const sum = (await sha256(TE.encode('sixproof-v1 code ' + m[1]), body)).slice(0, 4);
  if (!same(sum, raw.slice(KEM_LEN))) return { err: 'bad' };
  return { kind: m[1], raw: body };
}

// Both sides: shared secret + transcript (invite key, reply ciphertext) -> TOTP secret and check number.
async function finish(shared, ek, ct) {
  const salt = await sha256(TE.encode('sixproof-v1 salt'), ek, ct);
  const hk = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
  const secret = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: TE.encode('sixproof-v1 totp') }, hk, 160));
  const h = await sha256(TE.encode('sixproof-v1 check'), ek, ct);
  let n = 0n;
  for (let i = 0; i < 12; i++) n = (n << 8n) | BigInt(h[i]);
  return { secret, sas: (n % (10n ** 20n)).toString().padStart(20, '0').match(/.{5}/g) };
}

// Starter: make a key pair. The invite code is the public encapsulation key.
async function makeInvite() {
  const seed = crypto.getRandomValues(new Uint8Array(64));
  const { publicKey, secretKey } = KEM.keygen(seed);
  seed.fill(0);
  return { role: 'I', ek: publicKey, dk: secretKey, ct: null, code: await packCode('I', publicKey), pending: null, born: Date.now() };
}

// Joiner: only possible once the invite exists. The reply code is the ciphertext.
async function makeReply(ek) {
  const m = crypto.getRandomValues(new Uint8Array(32));
  const { cipherText, sharedSecret } = KEM.encapsulate(ek, m);   // throws on a malformed key (FIPS 203 7.2)
  m.fill(0);
  const pending = await finish(sharedSecret, ek, cipherText);
  sharedSecret.fill(0);
  return { role: 'R', ek, dk: null, ct: cipherText, code: await packCode('R', cipherText), pending, born: Date.now() };
}

// Starter: open the reply with the private key.
async function openReply(x, ct) {
  const shared = KEM.decapsulate(ct, x.dk);
  const r = await finish(shared, x.ek, ct);
  shared.fill(0);
  return r;
}
