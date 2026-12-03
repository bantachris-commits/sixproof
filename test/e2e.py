#!/usr/bin/env python3
"""Browser end-to-end test of dist/index.html (run `python3 build.py` first).

Checks: same-room QR decodes and its live code matches an independent TOTP; the countdown
ring agrees with the seconds shown; erasing after setup shows the done message; remote setup
between two browsers gives the same check number, QR secret and live code; a swapped code
gives a different check number; damaged codes are caught; no console errors, no CSP
violations, no network requests beyond the page itself; no sideways scroll at 400/720 px;
404.html renders under its own CSP.

    pip install playwright==1.63.0 opencv-python-headless==5.0.0.93 numpy==2.5.3
    CHROME=/usr/bin/google-chrome python3 test/e2e.py
"""
import base64, functools, hashlib, hmac, http.server, os, struct, sys, threading, time, urllib.parse
from pathlib import Path

import cv2
from playwright.sync_api import sync_playwright

DIST = Path(__file__).resolve().parent.parent / "dist"
failures = []


def check(cond, msg):
    print(("ok    " if cond else "FAIL  ") + msg)
    if not cond:
        failures.append(msg)


def totp(secret_b32, t):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    h = hmac.new(key, struct.pack(">Q", int(t) // 30), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def qr(page, path):
    data = ""
    # OpenCV's default detector misses some perfectly clean codes (it depends on the random secret),
    # so fall back to its ArUco-based detector, and retake the screenshot in case it caught a redraw.
    for attempt in range(3):
        page.locator("#qr").screenshot(path=path)
        img = cv2.imread(path)
        for detector in (cv2.QRCodeDetector(), cv2.QRCodeDetectorAruco()):
            for scale in (1, 2, 3):  # small on-screen QR codes decode more reliably when upscaled
                big = cv2.resize(img, None, fx=scale, fy=scale, interpolation=cv2.INTER_NEAREST) if scale > 1 else img
                data = detector.detectAndDecode(big)[0]
                if data:
                    break
            if data:
                break
        if data:
            break
        page.wait_for_timeout(300)
    if not data:
        state = page.evaluate("""() => ({lbl: document.getElementById('lbl').textContent,
            qrClass: document.getElementById('qr').className, cap: document.getElementById('qrcap').textContent,
            box: (r => [r.width, r.height].map(Math.round))(document.getElementById('qr').getBoundingClientRect()),
            okHidden: document.getElementById('ok').hidden, hint: document.getElementById('hint').textContent})""")
        raise AssertionError(f"could not decode QR code from {path} ({img.shape[1]}x{img.shape[0]} px): {state}")
    u = urllib.parse.urlparse(data)
    return urllib.parse.unquote(u.path), urllib.parse.parse_qs(u.query)["secret"][0]


def code_now(page, secret):
    shown = page.inner_text("#code").replace(" ", "")
    now = time.time()
    return shown in (totp(secret, now), totp(secret, now - 2))


def main():
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass
    handler = functools.partial(Quiet, directory=str(DIST))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/index.html"
    errors, requests, tmp = [], set(), Path(os.environ.get("TMPDIR", "/tmp"))

    with sync_playwright() as p:
        exe = os.environ.get("CHROME")
        browser = p.chromium.launch(executable_path=exe) if exe else p.chromium.launch()

        def page(w=1280, h=900, scheme="light"):
            pg = browser.new_page(viewport={"width": w, "height": h}, color_scheme=scheme, device_scale_factor=2)
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.on("console", lambda m: m.type in ("error", "warning") and "favicon" not in m.text and errors.append(m.text))
            pg.on("request", lambda r: requests.add(r.url.split("?")[0]))
            pg.goto(url)
            pg.wait_for_function("!document.getElementById('mRemote').disabled", timeout=5000)
            return pg

        a, b = page(), page()

        # Same room
        a.fill("#me", "Chris"); a.fill("#them", "Dana"); a.wait_for_timeout(300)
        label, secret = qr(a, str(tmp / "sp_room.png"))
        check(label.startswith("/Sixproof:Chris + Dana, "), f"same-room QR label {label!r}")
        check(code_now(a, secret), "same-room page code matches independent TOTP")
        check(a.evaluate("['S','X','el','b32','makeInvite','KEM','W'].filter(k => k in window)") == [], "nothing leaks to window")
        secs, tick, off = a.evaluate("""() => [document.getElementById('secs').textContent, document.getElementById('tick').textContent,
            parseFloat(document.getElementById('fill').style.strokeDashoffset)]""")
        check(secs.isdigit() and 1 <= int(secs) <= 30 and tick == f"New number in {secs} s" and 0 <= off < 100,
              f"countdown ring agrees with the seconds shown ({secs}, {tick!r}, offset {off})")

        # Remote: Chris starts, Dana joins
        a.click("#mRemote"); a.click("#startBtn"); a.wait_for_timeout(300)
        invite = a.input_value("#out")
        check(invite.startswith("SP1I-") and len(invite) == 2101, "invite code format")
        b.fill("#me", "Dana"); b.fill("#them", "Chris"); b.click("#mRemote"); b.click("#joinBtn")
        b.fill("#inp", "From Chris:\n\n" + "\n".join(invite[i:i + 76] for i in range(0, len(invite), 76)) + "\n\n-- \nChris")
        b.wait_for_timeout(400)
        reply, sas_b = b.input_value("#out"), b.inner_text("#code").split()
        check(reply.startswith("SP1R-"), "reply code format (invite survived email wrapping)")

        for name, value, want in [("own code", invite, "your own code"),
                                  ("truncated", reply[:1200], "cut off"),
                                  ("one char changed", reply[:900] + ("x" if reply[900] != "x" else "y") + reply[901:], "changed or damaged")]:
            a.fill("#inp", value); a.wait_for_timeout(250)
            check(want in a.inner_text("#err"), f"starter pastes {name}: caught")

        a.fill("#inp", reply); a.wait_for_timeout(400)
        sas_a = a.inner_text("#code").split()
        check(len(sas_a) == 4 and sas_a == sas_b, f"both sides show the same check number {' '.join(sas_a)}")

        m = page(); m.click("#mRemote"); m.click("#startBtn"); m.wait_for_timeout(300)
        d = page(); d.click("#mRemote"); d.click("#joinBtn"); d.fill("#inp", m.input_value("#out")); d.wait_for_timeout(400)
        check(d.inner_text("#code").split() != sas_a, "swapped invite gives a different check number")

        a.click("#ok"); b.click("#ok")
        for pg in (a, b):
            pg.wait_for_selector('#qr svg path[fill="#000"]', timeout=5000)
            pg.wait_for_timeout(300)
        _, sa = qr(a, str(tmp / "sp_a.png")); _, sb = qr(b, str(tmp / "sp_b.png"))
        check(sa == sb, "both QR codes carry the same secret")
        check(code_now(a, sa) and code_now(b, sb), "both live codes match independent TOTP")
        a.click("#done"); a.wait_for_timeout(200)
        check(a.inner_text("#big") == "You’ve got each other’s six." and a.inner_text("#lbl") == "Erased"
              and not a.is_visible("#qrwrap"), "erasing after setup shows the done message and no QR")

        # Layout
        for w, scheme in [(400, "dark"), (720, "light")]:
            n = page(w, 900, scheme)
            check(n.evaluate("document.documentElement.scrollWidth") <= w, f"no sideways scroll at {w}px {scheme}")

        # Not-found page: its own CSP, no scripts
        nf = browser.new_page()
        nf.on("console", lambda m: m.type in ("error", "warning") and "favicon" not in m.text and errors.append("404: " + m.text))
        nf.goto(url.replace("index.html", "404.html"))
        check(nf.inner_text("h1") == "Nothing at your six." and nf.get_attribute("a.btn", "href") == "/", "404 page renders")
        check(nf.evaluate("document.fonts.check('500 20px \"Space Grotesk\"')"), "404 page font loads under its CSP")

        browser.close()

        # Plain http on a real hostname is not a secure context: the page must say so and make nothing.
        port = srv.server_address[1]
        args = ["--host-resolver-rules=MAP sixproof.test 127.0.0.1"]
        insecure = p.chromium.launch(executable_path=exe, args=args) if exe else p.chromium.launch(args=args)
        ip = insecure.new_page()
        ip.on("pageerror", lambda e: errors.append(str(e)))
        ip.goto(f"http://sixproof.test:{port}/index.html")
        ip.wait_for_timeout(300)
        check(ip.evaluate("window.isSecureContext") is False, "http on a real hostname is an insecure context")
        check(ip.is_visible("#insecure") and not ip.is_visible("#qrwrap"), "insecure context shows the https notice and no QR")
        check(ip.get_attribute("#secureLink", "href") == f"https://sixproof.test:{port}/index.html", "notice links to the https address")
        check(ip.is_disabled("#mRemote") and ip.is_disabled("#mRoom"), "mode buttons are off in an insecure context")
        insecure.close()
    srv.shutdown()

    check(not errors, f"no console errors or CSP violations {errors[:3]}")
    check(requests == {url}, f"only request is the page itself {sorted(requests - {url})}")
    print("\n" + ("PASS" if not failures else f"{len(failures)} FAILED"))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
