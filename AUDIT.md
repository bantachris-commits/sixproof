# Audit guide

Everything that runs is in `src/` plus one compiled module in `wasm/`. This page tells you where to look.

## Files

| Path | What it is |
|---|---|
| `src/core.js` | All cryptography and protocol logic, about 170 lines |
| `src/index.template.html` | Page structure, styles, UI state |
| `src/vendor/qrcode-generator-1.4.4.js` | QR encoder, byte-identical to the npm package (`sha512-HM7yY8O2ilqhmULxGMpcHSF1EhJJ9yBj8gvDEuZ6M+KGJ0YY2hKpnXvRD+hZPLrDVck3ExIGhmPtSdcjC+guuw==` for the tarball) |
| `wasm/glue.c` | 22 lines: fixed buffers and calls into mlkem-native's derandomized API |
| `wasm/build.sh` | Reproducible build of `wasm/mlkem1024.wasm` |
| `build.py` | Pastes the pieces into one file and computes the CSP hashes |

## Randomness

Only `crypto.getRandomValues`, in three places:

| Where | Bytes | Used for |
|---|---|---|
| `startRoom` in the page | 20 | Same-room TOTP secret |
| `makeInvite` in `core.js` | 64 | ML-KEM key generation seed, d ‖ z |
| `makeReply` in `core.js` | 32 | ML-KEM encapsulation seed, m |

The WebAssembly module has no random source. It only uses the seeds it is handed. `Math.random` is not used anywhere.

## Browser APIs

`crypto.getRandomValues`; `crypto.subtle` for HMAC-SHA-1, SHA-256 and HKDF; `WebAssembly.instantiate` on inline bytes with an empty import object; `navigator.clipboard.writeText` for setup codes only, which are public. No fetch, XHR, WebSocket, beacons, storage, cookies or workers. To check:

```sh
grep -nE "fetch|XMLHttpRequest|WebSocket|sendBeacon|EventSource|localStorage|sessionStorage|indexedDB|document\.cookie|Math\.random|new Image|window\.open|location *=" src/core.js src/index.template.html
```

Expected output: nothing. The built page also carries a CSP with `connect-src 'none'`, so the browser itself blocks network calls.

## Protocol v1

`‖` is byte concatenation. Labels are ASCII strings.

### What the authenticator stores

```
otpauth://totp/Sixproof:{you} + {them}, {Mon YYYY}?secret={base32}&issuer=Sixproof&algorithm=SHA1&digits=6&period=30
```

A 160-bit secret; RFC 6238 with SHA-1, 6 digits and 30-second steps, which every authenticator reads.

### Same room

`secret = getRandomValues(20)`, shown as a QR code. It never leaves the page.

### Remote (ML-KEM-1024, FIPS 203)

1. **Starter.** `(ek, dk) = ML-KEM.KeyGen_internal(d, z)` with `d ‖ z` random. Invite code: `"SP1I-" ‖ base64url(ek ‖ c)` where `c = SHA-256("sixproof-v1 code I" ‖ ek)[0..4)`.
2. **Joiner**, only once a valid invite exists. `(K, ct) = ML-KEM.Encaps_internal(ek, m)` with `m` random; this rejects any `ek` that fails the FIPS 203 §7.2 modulus check. Reply code: `"SP1R-" ‖ base64url(ct ‖ SHA-256("sixproof-v1 code R" ‖ ct)[0..4))`.
3. **Starter.** `K = ML-KEM.Decaps(dk, ct)`, with implicit rejection.
4. **Both.** `salt = SHA-256("sixproof-v1 salt" ‖ ek ‖ ct)`, then `secret = HKDF-SHA-256(ikm = K, salt, info = "sixproof-v1 totp", L = 20)`.
5. **Both.** `check = int(SHA-256("sixproof-v1 check" ‖ ek ‖ ct)[0..12)) mod 10^20`, shown as four groups of five digits, about 66.4 bits.

Each code is 2,101 characters. Whitespace is ignored on paste, so codes survive email line-wrapping. The 4-byte checksum catches copy damage before it can look like an attack; it is not a security control.

### Why the check number works

A man in the middle has to hand the joiner an `ek_M` of his own before the joiner creates `ct_B`. He then needs a `ct_M` with `check(ek_A, ct_M) = check(ek_M, ct_B)`: a second-preimage search over about 2^66, inside the one-hour lifetime of the setup codes. Each person checks the number on a call they placed, so a spoofed incoming call can't stand in for the real person.

### Lifetimes

The remote private key lives only in memory and is wiped on confirm, cancel or erase, with a 60-minute limit. The displayed secret has a 10-minute limit. Nothing is written to storage.

## The WebAssembly module

- **Source:** [mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.0.0, commit `d1b2fe782888bdb761a50336012923180be7f502`, built as ML-KEM-1024 with only the derandomized API (`MLK_CONFIG_NO_RANDOMIZED_API`).
- **Interface:** exports `memory`, the buffer pointers `sp_pk`, `sp_sk`, `sp_ct`, `sp_ss`, `sp_coins`, and the functions `sp_keypair`, `sp_enc`, `sp_dec`, `sp_wipe`. Imports: none. Check it yourself:

  ```sh
  node -e "WebAssembly.compile(require('fs').readFileSync('wasm/mlkem1024.wasm')).then(m => console.log(WebAssembly.Module.imports(m)))"
  ```

- **Self-test on load:** key generation with `d ‖ z = 00..3f` and encapsulation with `m = ff..e0`; `SHA-256(ek ‖ ct ‖ K)` must equal `2872b635025ff7012eb3fc7dccfd9c2638554fb9ced8d9514f84113256b4626b`. That value was also produced independently with kyber-py. If it fails, Remote stays off.
- **Rebuild:** `wasm/build.sh` with clang 18.1.3 must reproduce the SHA-256 in `wasm/mlkem1024.wasm.sha256`. CI does this on every push.
- **Verification scope:** mlkem-native's C code is proved memory-safe and free of integer overflow with CBMC. Its assembly proofs don't apply here, because this is a portable C build. The proofs cover C semantics, not the clang-to-WebAssembly compiler.

## Tests

| Test | What it checks |
|---|---|
| `test/core.test.mjs` | RFC 4648 and RFC 6238 vectors, the self-test, an honest exchange, a man-in-the-middle swap, damaged and relabeled codes, the modulus check |
| `test/kat.mjs` + `test/kat_crosscheck.py` | Fresh random cases checked byte for byte against kyber-py |
| `test/e2e.py` | Two browsers under the strict CSP: QR decoding, independent TOTP check, no network requests, no CSP violations, layout at 400 and 720 px |

## Gaps

No independent third-party audit yet. No constant-time guarantee in the browser; see [SECURITY.md](SECURITY.md).
