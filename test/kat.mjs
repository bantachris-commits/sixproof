// Emit fresh ML-KEM-1024 cases from wasm/mlkem1024.wasm as JSON, for test/kat_crosscheck.py.
import { readFileSync } from 'node:fs';
const { instance } = await WebAssembly.instantiate(readFileSync(new URL('../wasm/mlkem1024.wasm', import.meta.url)), {});
const w = instance.exports, v = (p, n) => new Uint8Array(w.memory.buffer, p, n), hex = b => Buffer.from(b).toString('hex');
const n = Number(process.argv[2] || 50), out = [];
for (let i = 0; i < n; i++) {
  const s = crypto.getRandomValues(new Uint8Array(64)), m = crypto.getRandomValues(new Uint8Array(32));
  v(w.sp_coins(), 64).set(s);
  if (w.sp_keypair() !== 0) throw new Error('keypair failed');
  const ek = hex(v(w.sp_pk(), 1568)), dk = hex(v(w.sp_sk(), 3168));
  v(w.sp_coins(), 32).set(m);
  if (w.sp_enc() !== 0) throw new Error('enc failed');
  const ct = hex(v(w.sp_ct(), 1568)), K = hex(v(w.sp_ss(), 32));
  v(w.sp_ss(), 32).fill(0);
  if (w.sp_dec() !== 0 || hex(v(w.sp_ss(), 32)) !== K) throw new Error('decaps roundtrip failed');
  out.push({ d: hex(s.slice(0, 32)), z: hex(s.slice(32)), m: hex(m), ek, dk, ct, K });
}
process.stdout.write(JSON.stringify(out));
