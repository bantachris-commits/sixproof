# Sixproof

A countersign for phone calls.

Your boss calls: the wire has to go out before 3. Is it your boss, or a cloned voice on a spoofed number? Sixproof gives the two of you a six-digit code that only your two phones can produce. Whoever is asking reads theirs, and you check it against yours.

It's a single HTML file. The codes live in the authenticator app you already use: Google Authenticator, Microsoft Authenticator, or any TOTP app. There's no server, no account, and nothing to install.

**Use it:** https://sixproof.com

## Setup

**Same room.** Both of you scan one QR code from the page. That's it.

**Remote.** One of you starts and sends an invite code. The other pastes it and sends back a reply. The codes aren't secret, so email or chat is fine. Both pages then work out the same secret using ML-KEM-1024, a post-quantum key exchange, and the secret itself never travels. To prove nobody swapped a code on the way, each of you calls the other from the company directory and checks a 20-digit number.

## On the call

- **The caller reads, you check.** Whoever placed the call and wants something reads their code.
- **Read yours only on a call you placed.** If someone calls you and asks for your code, hang up. They're relaying it to someone else.
- **One retry, then call back.** Codes change every 30 seconds, so one miss can be bad timing. Two misses: hang up.
- **Call back from the directory.** Not a number from the call, the email, the text or a signature.

## Verify what you're running

The page is built from this repo with no minification and nothing fetched at build or run time, so anyone can rebuild it byte for byte.

```sh
# Download the live page and check it came from this repo's CI
curl -so index.html https://sixproof.com/
sha256sum index.html                                   # compare with the release notes
gh attestation verify index.html --repo bantachris-commits/sixproof
```

Rebuild it yourself:

```sh
sudo apt install clang-18 lld-18    # Ubuntu 24.04 ships clang 18.1.3
wasm/build.sh                       # rebuilds ML-KEM from mlkem-native v2.0.0 and compares the hash
python3 build.py                    # writes dist/index.html, dist/404.html and dist/SHA256SUMS
```

## Run it offline

Download `sixproof-<version>.html` and `SHA256SUMS` from [Releases](../../releases), then check them:

```sh
sha256sum -c SHA256SUMS
gh attestation verify sixproof-<version>.html --repo bantachris-commits/sixproof
```

Open the file in any current browser. It works with networking turned off.

## What's inside

| Part | Comes from |
|---|---|
| TOTP (RFC 6238), HKDF, SHA-256, randomness | The browser's Web Crypto API |
| ML-KEM-1024 (FIPS 203) | [mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.0.0, compiled to a 26 KB WebAssembly module that imports nothing |
| QR encoding | [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) 1.4.4, verbatim npm source |
| Font | Space Grotesk, embedded |

[AUDIT.md](AUDIT.md) walks through the code and the protocol. [SECURITY.md](SECURITY.md) covers the threat model, known limits, and how to report a vulnerability.

## Development

```sh
node test/core.test.mjs                                  # unit tests
node test/kat.mjs 100 | python3 test/kat_crosscheck.py   # ML-KEM vs kyber-py (pip install kyber-py==1.2.0)
python3 build.py && python3 test/e2e.py                  # two-browser end-to-end test
```

CI runs all of these on every push. When CI passes on `main`, the site deploys to GitHub Pages with a build attestation; pushing a `v*` tag, or running **Actions → Release → Run workflow**, publishes a release.

## License

MIT. Third-party licenses are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

QR Code is a registered trademark of DENSO WAVE INCORPORATED.
