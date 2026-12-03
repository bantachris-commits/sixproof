#!/usr/bin/env python3
"""Build dist/index.html: one self-contained file, byte-for-byte reproducible.
Also builds dist/404.html, a static not-found page with no scripts.

    python3 build.py            strict Content-Security-Policy (for GitHub Pages / self-hosting)
    python3 build.py --no-csp   no CSP meta tag (for hosts that inject their own scripts)

Nothing is minified or fetched. The output is the template with these pieces pasted in:
src/core.js, src/vendor/qrcode-generator-1.4.4.js (verbatim npm source),
the Space Grotesk font, and wasm/mlkem1024.wasm (checked against its committed SHA-256).
"""
import base64, hashlib, os, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = os.environ.get("SIXPROOF_REPO", "https://github.com/bantachris-commits/sixproof")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def hashes(html: str, tag: str) -> str:
    bodies = re.findall(rf"<{tag}>(.*?)</{tag}>", html, flags=re.S)
    return " ".join("'sha256-" + base64.b64encode(hashlib.sha256(b.encode()).digest()).decode() + "'" for b in bodies)


def main() -> None:
    csp = "--no-csp" not in sys.argv[1:]
    wasm = (ROOT / "wasm/mlkem1024.wasm").read_bytes()
    want = (ROOT / "wasm/mlkem1024.wasm.sha256").read_text().split()[0]
    if sha256(wasm) != want:
        sys.exit("wasm/mlkem1024.wasm does not match wasm/mlkem1024.wasm.sha256")

    parts = {
        "/*@QRLIB@*/": (ROOT / "src/vendor/qrcode-generator-1.4.4.js").read_text(),
        "/*@WASM@*/": base64.b64encode(wasm).decode(),
        "/*@WASMSHA@*/": want,
        "/*@CORE@*/": (ROOT / "src/core.js").read_text().strip(),
        "/*@FONT@*/": base64.b64encode((ROOT / "src/vendor/space-grotesk-latin-500.woff2").read_bytes()).decode(),
        "/*@REPO@*/": REPO,
        "/*@REPOTEXT@*/": REPO.removeprefix("https://"),
    }
    html = (ROOT / "src/index.template.html").read_text()
    for key, value in parts.items():
        if "</script" in value.lower():
            sys.exit(f"{key} contains </script")
        if key not in html:
            sys.exit(f"template is missing {key}")
        html = html.replace(key, value)

    meta = ""
    if csp:
        policy = ("default-src 'none'; "
                  f"script-src {hashes(html, 'script')} 'wasm-unsafe-eval'; "
                  f"style-src {hashes(html, 'style')}; "
                  "font-src data:; img-src data:; connect-src 'none'; "
                  "form-action 'none'; base-uri 'none'")
        meta = f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
    html = html.replace("<!--@CSP@-->", meta)

    out = ROOT / "dist"
    out.mkdir(exist_ok=True)
    data = html.encode()
    (out / "index.html").write_bytes(data)
    (out / "SHA256SUMS").write_text(f"{sha256(data)}  index.html\n")
    print(f"dist/index.html  {len(data)} bytes  sha256 {sha256(data)}  csp={'on' if csp else 'off'}")

    page = (ROOT / "src/404.template.html").read_text().replace("/*@FONT@*/", parts["/*@FONT@*/"])
    meta = ""
    if csp:
        meta = ('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
                f"style-src {hashes(page, 'style')}; font-src data:; img-src data:; form-action 'none'; base-uri 'none'\">")
    page = page.replace("<!--@CSP@-->", meta).encode()
    (out / "404.html").write_bytes(page)
    print(f"dist/404.html    {len(page)} bytes  sha256 {sha256(page)}")


if __name__ == "__main__":
    main()
