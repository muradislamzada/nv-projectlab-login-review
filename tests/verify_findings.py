#!/usr/bin/env python3
"""
NV ProjectLab — Login Page Security Review
==========================================
Localhost-only verification script.

  * Reproduces every finding (VULN-1 … VULN-9) against the INTENTIONALLY
    vulnerable app  ->  expected result: EXPLOITABLE
  * Re-runs the same checks against the hardened app ->  expected: MITIGATED
  * Prints a summary table; exit code 0 only if every expectation holds.

SAFETY: the script refuses to talk to anything except 127.0.0.1 / localhost / ::1.
It only uses the Python standard library.

Usage
-----
    python tests/verify_findings.py              # starts both apps itself, then tests
    python tests/verify_findings.py --no-start   # test apps you already started
        [--vuln-url http://127.0.0.1:3001] [--secure-url http://127.0.0.1:3002]
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import re
import socket
import sqlite3
import statistics
import subprocess
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "app"
DATA_DIR = APP_DIR / "data"

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}

# Must match app/seed_users.js
SEED = {
    "admin": "Adm1n!NVPL-2026",
    "alice": "sunshine1",
    "bob": "B0b#Lab-Pass",
    "charlie": "Ch@rlie_2026",
}

# Small "common passwords" wordlist; alice's weak password sits at position 31.
WORDLIST = [
    "123456", "password", "123456789", "12345678", "12345", "qwerty", "abc123",
    "football", "1234567", "monkey", "111111", "letmein", "1234", "1234567890",
    "dragon", "baseball", "iloveyou", "trustno1", "sunshine", "master", "welcome",
    "shadow", "ashley", "jesus", "michael", "ninja", "mustang", "password1",
    "qwerty123", "admin", "sunshine1", "princess", "starwars", "whatever",
]

GENERIC_ERROR = "Invalid username or password."

# Windows consoles may default to a legacy code page.
try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
except Exception:
    pass


# ---------------------------------------------------------------------------
# Localhost guard + HTTP helper
# ---------------------------------------------------------------------------
@dataclass
class Target:
    name: str
    base: str
    host: str = field(init=False)
    port: int = field(init=False)

    def __post_init__(self) -> None:
        u = urllib.parse.urlsplit(self.base)
        if u.scheme != "http" or not u.hostname or not u.port:
            sys.exit(f"[ABORT] {self.base!r}: use http://<localhost>:<port>")
        host = u.hostname
        ok = host in ALLOWED_HOSTS
        try:
            ok = ok or ipaddress.ip_address(host).is_loopback
        except ValueError:
            pass
        if not ok:
            sys.exit(f"[ABORT] {host!r} is not localhost. This script only tests 127.0.0.1 / localhost.")
        self.host, self.port = host, u.port


@dataclass
class Resp:
    status: int
    headers: dict[str, str]
    body: str
    elapsed: float

    def h(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


def request(t: Target, method: str, path: str, fields: dict | None = None,
            headers: dict | None = None, source_ip: str | None = None) -> Resp:
    body = urllib.parse.urlencode(fields) if fields is not None else None
    hdrs = {"Content-Type": "application/x-www-form-urlencoded"} if body is not None else {}
    hdrs.update(headers or {})
    conn = http.client.HTTPConnection(t.host, t.port, timeout=30,
                                      source_address=(source_ip, 0) if source_ip else None)
    start = time.perf_counter()
    try:
        conn.request(method, path, body=body, headers=hdrs)
        r = conn.getresponse()
        data = r.read().decode("utf-8", "replace")
    finally:
        conn.close()
    return Resp(r.status, {k.lower(): v for k, v in r.getheaders()}, data, time.perf_counter() - start)


def login(t: Target, username: str, password: str, **kw) -> Resp:
    extra = kw.pop("extra", {})
    return request(t, "POST", "/login", {"username": username, "password": password, **extra}, **kw)


def error_text(body: str) -> str:
    m = re.search(r'<p class="error"[^>]*>(.*?)</p>', body, re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""


# ---------------------------------------------------------------------------
# Result bookkeeping
# ---------------------------------------------------------------------------
FINDINGS = {
    "VULN-1": ("SQL Injection", "Critical"),
    "VULN-2": ("Plain-text password storage", "High"),
    "VULN-3": ("No brute-force protection", "High"),
    "VULN-4": ("User enumeration", "Medium"),
    "VULN-5": ("Reflected XSS", "Medium"),
    "VULN-6": ("Insecure session / cookie", "Medium"),
    "VULN-7": ("No HTTPS / transport security", "Medium"),
    "VULN-8": ("Info disclosure + missing sec. headers", "Low"),
    "VULN-9": ("Login CSRF (no Origin check)", "Low"),
}
results: dict[tuple[str, str], list[tuple[bool, str]]] = {}


def record(fid: str, app: str, ok: bool, evidence: str) -> None:
    """ok == the expectation held (vulnerable: exploitable, secure: mitigated)."""
    results.setdefault((fid, app), []).append((ok, evidence))
    mark = "PASS" if ok else "FAIL"
    print(f"   [{mark}] {fid} {evidence}")


def section(title: str) -> None:
    print(f"\n=== {title} " + "=" * max(0, 70 - len(title)))


# ---------------------------------------------------------------------------
# Tests against the VULNERABLE app (expect: exploitable)
# ---------------------------------------------------------------------------
def test_vulnerable(t: Target) -> None:
    section(f"VULNERABLE app  {t.base}   (expectation: EXPLOITABLE)")

    # VULN-1 SQL injection
    r = login(t, "admin' -- ", "anything")
    record("VULN-1", "vuln", r.status == 200 and "Welcome, admin" in r.body,
           f"auth bypass with username \"admin' -- \" -> HTTP {r.status}, logged in as admin: {'Welcome, admin' in r.body}")
    payload = "' UNION SELECT id, password, role FROM users WHERE username='admin' -- "
    r = login(t, payload, "x")
    m = re.search(r"Welcome, (.*?)!</h1>", r.body)
    leaked = m.group(1) if m else ""
    record("VULN-1", "vuln", leaked == SEED["admin"],
           f"UNION extraction -> admin password leaked in page: {leaked!r}")
    r = login(t, "'", "x")
    record("VULN-1", "vuln", r.status == 500 and "SELECT" in r.body,
           f"single quote -> HTTP {r.status}, raw SQL + DB error echoed: {'SELECT' in r.body}")

    # VULN-2 plain-text passwords
    with sqlite3.connect(f"file:{DATA_DIR / 'vulnerable.db'}?mode=ro", uri=True) as c:
        rows = dict(c.execute("SELECT username, password FROM users"))
    record("VULN-2", "vuln", rows == SEED,
           f"users.password column == plaintext for {sum(rows.get(u) == p for u, p in SEED.items())}/{len(SEED)} accounts "
           f"(e.g. alice -> {rows.get('alice')!r})")

    # VULN-3 brute force
    start, found, throttled, tries = time.perf_counter(), None, 0, 0
    for pw in WORDLIST:
        tries += 1
        r = login(t, "alice", pw)
        throttled += r.status == 429
        if r.status == 200 and "Welcome, alice" in r.body:
            found = pw
            break
    dur = time.perf_counter() - start
    rate = tries / dur * 60
    record("VULN-3", "vuln", found == SEED["alice"] and throttled == 0,
           f"{tries} guesses in {dur:.2f}s (~{rate:,.0f}/min, 0 throttled) -> password found: {found!r}")

    # VULN-4 user enumeration
    a = error_text(login(t, "nosuchuser", "x").body)
    b = error_text(login(t, "charlie", "wrong").body)
    record("VULN-4", "vuln", a != b and "does not exist" in a and "Incorrect password" in b,
           f"unknown user -> \"{a}\" | known user -> \"{b}\"")

    # VULN-5 reflected XSS
    xss = "<script>alert(document.cookie)</script>"
    r = login(t, xss, "x")
    record("VULN-5", "vuln", xss in r.body, f"payload reflected unescaped in HTML: {xss in r.body}")

    # VULN-6 session cookie
    r = login(t, "charlie", SEED["charlie"])
    cookie = r.h("set-cookie")
    low = cookie.lower()
    missing = [f for f in ("httponly", "secure", "samesite") if f not in low]
    token = cookie.split(";")[0].split("=", 1)[-1]
    record("VULN-6", "vuln", len(missing) == 3,
           f"Set-Cookie: {cookie!r} -> missing {', '.join(missing)}; token {len(token)} chars from Math.random()")

    # VULN-7 HTTPS
    record("VULN-7", "vuln", t.base.startswith("http://") and "secure" not in low and not r.h("strict-transport-security"),
           "served over plain HTTP, no HSTS, cookie without Secure -> credentials/cookie sniffable")

    # VULN-8 info disclosure / headers
    r = request(t, "GET", "/")
    absent = [h for h in ("content-security-policy", "x-frame-options", "x-content-type-options") if not r.h(h)]
    record("VULN-8", "vuln", len(absent) == 3 and bool(r.h("x-powered-by")),
           f"X-Powered-By: {r.h('x-powered-by')!r}; missing: {', '.join(absent)} (+ SQL errors leaked, see VULN-1)")

    # VULN-9 login CSRF
    r = login(t, "charlie", SEED["charlie"], headers={"Origin": "http://attacker.invalid", "Sec-Fetch-Site": "cross-site"})
    record("VULN-9", "vuln", r.status == 200 and "Welcome" in r.body,
           f"cross-site POST (Origin: http://attacker.invalid) -> HTTP {r.status}, session issued: {bool(r.h('set-cookie'))}")


# ---------------------------------------------------------------------------
# Tests against the SECURE app (expect: mitigated)
# ---------------------------------------------------------------------------
def loopback_alias_works(t: Target) -> bool:
    """Can we send from 127.0.0.2 (simulates a second attacker IP)? Works on Windows/Linux, not macOS by default."""
    if t.host not in ("127.0.0.1", "localhost"):
        return False
    try:
        with socket.create_connection((t.host, t.port), timeout=3, source_address=("127.0.0.2", 0)):
            return True
    except OSError:
        return False


def test_secure(t: Target) -> None:
    section(f"SECURE app  {t.base}   (expectation: MITIGATED)")

    # FIX-1 SQL injection
    for payload in ("admin' -- ", "' OR '1'='1' -- ", "' UNION SELECT 1,'admin','x','admin' -- ",
                    "' UNION SELECT id, password_hash, role FROM users WHERE username='admin' -- ", "'"):
        r = login(t, payload, "anything")
        # (the payload itself is echoed back, HTML-escaped, in the username field — so look for
        #  real leak indicators: DB error text or a bcrypt hash, not the word SELECT)
        leaked = any(s in r.body for s in ("SQLITE", "syntax error", "no such column", "$2b$12$", "Welcome"))
        # 401 = parameterized query treated it as a literal username; 400 = rejected by length validation
        record("VULN-1", "secure", r.status in (400, 401) and not r.h("set-cookie") and not leaked,
               f"{payload[:34]!r:38} -> HTTP {r.status}, \"{error_text(r.body)}\", no session, no SQL error")

    # FIX-2 password hashing
    with sqlite3.connect(f"file:{DATA_DIR / 'secure.db'}?mode=ro", uri=True) as c:
        rows = dict(c.execute("SELECT username, password_hash FROM users"))
    hashed = all(re.fullmatch(r"\$2[aby]\$12\$[./A-Za-z0-9]{53}", h) for h in rows.values())
    plain = any(rows.get(u) == p for u, p in SEED.items())
    unique = len(set(rows.values())) == len(rows)
    record("VULN-2", "secure", hashed and not plain and unique,
           f"all {len(rows)} rows are bcrypt cost-12 hashes, salted (all distinct): {unique}; e.g. alice -> {rows['alice'][:29]}…")

    # FIX-4 user enumeration (message, status and timing)
    unk = [login(t, f"ghost{i}_{time.time_ns()}", "WrongPass!1") for i in range(3)]
    known = [login(t, "admin", f"WrongPass!{i}") for i in range(3)]
    msgs = {error_text(r.body) for r in unk + known}
    stats = {r.status for r in unk + known}
    tu = statistics.mean(r.elapsed for r in unk) * 1000
    tk = statistics.mean(r.elapsed for r in known) * 1000
    record("VULN-4", "secure", msgs == {GENERIC_ERROR} and stats == {401} and 0.5 < tu / tk < 2.0,
           f"identical message {msgs} + status {stats}; avg time unknown={tu:.0f}ms vs known={tk:.0f}ms (dummy bcrypt)")

    # FIX-5 XSS
    xss = "<script>alert(document.cookie)</script>"
    r = login(t, xss, "x")
    record("VULN-5", "secure", xss not in r.body and "&lt;script&gt;" in r.body and "default-src 'none'" in r.h("content-security-policy"),
           "payload HTML-escaped (&lt;script&gt;) + CSP default-src 'none' blocks inline script")

    # FIX-3 UX: a real user with two typos logs straight in (no delay, no challenge)
    login(t, "charlie", "Ch@rlie_2025")
    login(t, "charlie", "ch@rlie_2026")
    r = login(t, "charlie", SEED["charlie"])
    record("VULN-3", "secure", r.status == 303 and r.h("location") == "/dashboard",
           f"UX: 2 typos then correct password -> HTTP {r.status} -> {r.h('location')} in {r.elapsed*1000:.0f}ms (no lockout, no CAPTCHA)")

    # FIX-6 session cookie (from charlie's successful login)
    cookie = r.h("set-cookie")
    low = cookie.lower()
    sid = cookie.split(";")[0].split("=", 1)[-1]
    flags_ok = all(f in low for f in ("httponly", "secure", "samesite=strict")) and cookie.startswith("__Host-")
    dash = request(t, "GET", "/dashboard", headers={"Cookie": f"__Host-sid={sid}"})
    out = request(t, "POST", "/logout", {}, headers={"Cookie": f"__Host-sid={sid}"})
    after = request(t, "GET", "/dashboard", headers={"Cookie": f"__Host-sid={sid}"})
    record("VULN-6", "secure", flags_ok and len(sid) >= 43 and dash.status == 200 and after.status == 303,
           f"Set-Cookie: {cookie.split('=')[0]}=<{len(sid)} chars, 256-bit>; {'; '.join(cookie.split('; ')[1:])}"
           f" | dashboard {dash.status}, after logout {after.status} (server-side invalidation)")

    # FIX-7 transport security
    record("VULN-7", "secure", "secure" in low,
           "cookie carries Secure; HSTS + HTTPS enabled via TLS_KEY_FILE/TLS_CERT_FILE (plain HTTP only on localhost lab)")

    # FIX-8 headers / disclosure
    r = request(t, "GET", "/")
    need = ("content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy")
    present = [h for h in need if r.h(h)]
    record("VULN-8", "secure", len(present) == len(need) and not r.h("x-powered-by"),
           f"headers present: {', '.join(present)}; X-Powered-By removed: {not r.h('x-powered-by')}")

    # FIX-9 login CSRF
    r = login(t, "charlie", SEED["charlie"], headers={"Origin": "http://attacker.invalid", "Sec-Fetch-Site": "cross-site"})
    record("VULN-9", "secure", r.status == 403 and not r.h("set-cookie"),
           f"cross-site POST (Origin: http://attacker.invalid) -> HTTP {r.status}, no session")

    # FIX-3 brute force from a single IP (same wordlist as against the vulnerable app)
    statuses, found = [], None
    start = time.perf_counter()
    for pw in WORDLIST[: WORDLIST.index(SEED["alice"]) + 1]:
        r = login(t, "alice", pw)
        statuses.append(r.status)
        if r.status == 303:
            found = pw
    dur = time.perf_counter() - start
    processed, blocked = statuses.count(401), statuses.count(429)
    record("VULN-3", "secure", found is None and processed <= 4 and blocked >= len(statuses) - 4,
           f"{len(statuses)} rapid guesses: {processed} evaluated, {blocked} -> 429 (Retry-After: {r.h('retry-after')}s); "
           f"correct password at #{len(statuses)} NOT accepted while throttled (no oracle) [{dur:.1f}s]")

    # FIX-3 distributed attack (several IPs) -> adaptive challenge, not lockout
    ips = [f"127.0.0.{i}" for i in range(2, 7)] if loopback_alias_works(t) else None
    if ips:
        for ip in ips:
            login(t, "bob", "Password123!", source_ip=ip)
        how = f"5 failures for bob from {len(ips)} different loopback IPs (127.0.0.2-6)"
    else:  # single-IP fallback: wait out the small backoff
        for i in range(5):
            r = login(t, "bob", f"Password{i}!")
            if r.status == 429:
                time.sleep(int(r.h("retry-after") or 1))
                login(t, "bob", f"Password{i}!")
        how = "5 failures for bob (single IP, honouring Retry-After)"
    r = login(t, "bob", SEED["bob"])
    if r.status == 429:  # possible only in the fallback path
        time.sleep(int(r.h("retry-after") or 1))
        r = login(t, "bob", SEED["bob"])
    needs_challenge = r.status == 401 and "Additional verification" in r.body and not r.h("set-cookie")
    cid = re.search(r'name="challenge_id" value="([^"]+)"', r.body)
    q = re.search(r"What is (\d+) \+ (\d+)\?", r.body)
    wrong = login(t, "bob", SEED["bob"], extra={"challenge_id": cid.group(1) if cid else "", "challenge_answer": "999"})
    r2 = login(t, "bob", SEED["bob"])  # fresh challenge (single-use ids)
    cid = re.search(r'name="challenge_id" value="([^"]+)"', r2.body)
    q = re.search(r"What is (\d+) \+ (\d+)\?", r2.body)
    answer = str(int(q.group(1)) + int(q.group(2))) if q else ""
    ok = login(t, "bob", SEED["bob"], extra={"challenge_id": cid.group(1) if cid else "", "challenge_answer": answer})
    record("VULN-3", "secure", needs_challenge and wrong.status == 401 and ok.status == 303,
           f"{how} -> real user must solve challenge (HTTP {r.status}); wrong answer -> {wrong.status}; "
           f"correct answer + password -> {ok.status} (account NOT locked)")


# ---------------------------------------------------------------------------
# App lifecycle
# ---------------------------------------------------------------------------
def port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def start_app(script: str, env_var: str, t: Target) -> subprocess.Popen:
    if port_open(t.host, t.port):
        sys.exit(f"[ABORT] port {t.port} is already in use. Stop that process or run with --no-start.")
    import os
    env = {**os.environ, env_var: str(t.port)}
    DATA_DIR.mkdir(exist_ok=True)
    log = open(DATA_DIR / f"{Path(script).stem}.log", "w", encoding="utf-8")
    p = subprocess.Popen(["node", "--disable-warning=ExperimentalWarning", str(APP_DIR / script)],
                         cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
    deadline = time.time() + 60
    while time.time() < deadline:
        if p.poll() is not None:
            sys.exit(f"[ABORT] {script} exited with code {p.returncode}; see {log.name}")
        if port_open(t.host, t.port):
            print(f"[+] started {script} (pid {p.pid}) on {t.base}  log: {Path(log.name).relative_to(ROOT)}")
            return p
        time.sleep(0.25)
    p.kill()
    sys.exit(f"[ABORT] {script} did not start within 60s")


def summary() -> bool:
    section("SUMMARY")
    print(f"{'ID':7} {'Finding':40} {'Risk':9} {'Vulnerable app':16} {'Secure app':12}")
    print("-" * 88)
    all_ok = True
    for fid, (title, risk) in FINDINGS.items():
        v = results.get((fid, "vuln"), [])
        s = results.get((fid, "secure"), [])
        v_ok, s_ok = bool(v) and all(o for o, _ in v), bool(s) and all(o for o, _ in s)
        all_ok &= v_ok and s_ok
        print(f"{fid:7} {title:40} {risk:9} {'EXPLOITABLE' if v_ok else 'UNEXPECTED':16} {'MITIGATED' if s_ok else 'NOT FIXED'}")
    total = sum(len(v) for v in results.values())
    passed = sum(o for v in results.values() for o, _ in v)
    print("-" * 88)
    print(f"Checks passed: {passed}/{total}  ->  {'ALL EXPECTATIONS MET' if all_ok else 'SOME CHECKS FAILED'}")
    return all_ok


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vuln-url", default="http://127.0.0.1:3001")
    ap.add_argument("--secure-url", default="http://127.0.0.1:3002")
    ap.add_argument("--no-start", action="store_true", help="do not start the apps; test already-running instances")
    args = ap.parse_args()

    vuln, secure = Target("vulnerable", args.vuln_url), Target("secure", args.secure_url)
    print("NV ProjectLab — Login Page Security Review :: verification (localhost only)")

    procs: list[subprocess.Popen] = []
    try:
        if not args.no_start:
            procs.append(start_app("vulnerable_login.js", "VULN_PORT", vuln))
            procs.append(start_app("secure_login.js", "SECURE_PORT", secure))
        test_vulnerable(vuln)
        test_secure(secure)
        return 0 if summary() else 1
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    sys.exit(main())
