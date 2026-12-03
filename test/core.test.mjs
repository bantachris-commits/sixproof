import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const ctx = { crypto: globalThis.crypto, TextEncoder, btoa, atob, BigInt, Uint8Array, ArrayBuffer, DataView, Math, String, RegExp, Date, console, WebAssembly, Error };
vm.createContext(ctx);
vm.runInContext(readFileSync(new URL('../src/core.js', import.meta.url), 'utf8') +
  ';this.api={b32,totp,importKey,otpUri,cleanName,makeInvite,makeReply,openReply,parseCode,packCode,b64u,unb64u,KEM_LEN,CODE_CHARS,loadKem};', ctx);
const { b32, totp, importKey, otpUri, cleanName, makeInvite, makeReply, openReply, parseCode, b64u, unb64u, CODE_CHARS, loadKem } = ctx.api;
await loadKem(readFileSync(new URL('../wasm/mlkem1024.wasm', import.meta.url)).toString('base64'));
console.log('ok   WASM loaded and known-answer self-test passed');

let fail = 0;
const eq = (a, b, msg) => { if (a !== b) { fail++; console.log('FAIL', msg, a, '!=', b); } else console.log('ok  ', msg, String(a).slice(0, 60)); };

// RFC 4648 / RFC 6238
const enc = s => b32(new TextEncoder().encode(s));
eq(enc('foobar'), 'MZXW6YTBOI', 'b32 foobar');
eq(enc('12345678901234567890'), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'b32 RFC6238 seed');
const ck = await importKey(new TextEncoder().encode('12345678901234567890'));
for (const [t, want] of [[59, '287082'], [1111111109, '081804'], [1234567890, '005924'], [2000000000, '279037'], [20000000000, '353130']])
  eq(await totp(ck, t * 1000), want, 'totp T=' + t);
eq(cleanName('  Dana:Smith\n '), 'DanaSmith', 'cleanName');
eq(otpUri('ABC', 'Chris + Dana, Dec 2026', 'Sixproof'), 'otpauth://totp/Sixproof:Chris%20%2B%20Dana%2C%20Dec%202026?secret=ABC&issuer=Sixproof&algorithm=SHA1&digits=6&period=30', 'uri');

// Honest exchange
const A = await makeInvite();
eq(A.code.length, 5 + CODE_CHARS, 'invite code length (' + A.code.length + ' chars)');
const pi = await parseCode('Chris sent:\n' + A.code.match(/.{1,76}/g).join('\n') + '\n\nThanks');
eq(pi.kind, 'I', 'parse invite through 76-col email wrap + surrounding text');
const B = await makeReply(pi.raw);
const pr = await parseCode(B.code);
eq(pr.kind, 'R', 'parse reply');
const ra = await openReply(A, pr.raw);
eq(b32(ra.secret), b32(B.pending.secret), 'both sides derive the same TOTP secret');
eq(ra.secret.length, 20, 'secret is 160 bits');
eq(ra.sas.join(' '), B.pending.sas.join(' '), 'both sides get the same check number');

// Capturing both codes after the fact: no private key -> nothing (structural: secret needs A.dk)
const replay = await makeReply(pi.raw);
eq(b32(replay.pending.secret) === b32(ra.secret), false, 'a second reply to a captured invite yields an unrelated secret');

// MITM swaps both codes
const M = await makeInvite();
const Bm = await makeReply(M.ek);                 // Dana encapsulates to the attacker's key
const Am = await makeReply(A.ek);                 // attacker encapsulates to Chris's key
const aSide = await openReply(A, Am.ct);
eq(aSide.sas.join('') === Bm.pending.sas.join(''), false, 'MITM -> check numbers differ');

// Damage and misuse
eq((await parseCode('hello')).err, 'none', 'not a code');
eq((await parseCode(A.code.slice(0, 900))).err, 'cut', 'truncated');
const flipped = A.code.slice(0, 600) + (A.code[600] === 'A' ? 'B' : 'A') + A.code.slice(601);
eq((await parseCode(flipped)).err, 'bad', 'one changed character -> checksum catches it');
eq((await parseCode(A.code.replace('SP1I-', 'SP1R-'))).err, 'bad', 'relabeled invite as reply -> rejected');
eq((await parseCode('CS2I-' + 'A'.repeat(2096))).err, 'old', 'pre-release code -> told to reload');
eq((await parseCode('CS1I-BKNH5ztRhzbC1RAgtJoNJRpvRGC3ku1y7vJ9weWkNz')).err, 'old', 'pre-release v1 code -> told to reload');
eq(A.code.slice(0, 5), 'SP1I-', 'invite prefix');
const badEk = A.ek.slice(); badEk[0] = 0xff; badEk[1] |= 0x0f;
let threw = false; try { await makeReply(badEk); } catch (e) { threw = true; }
eq(threw, true, 'malformed invite key rejected (FIPS 203 modulus check)');

console.log('\nsample check number:', ra.sas.join(' '));
process.exit(fail ? 1 : 0);
