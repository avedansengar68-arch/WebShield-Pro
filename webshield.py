#!/usr/bin/env python3
"""WebShield Pro: authorized web assessment dashboard (Kali Linux and Windows).

Run:  python3 webshield.py   (Windows: py webshield.py)
The first run installs what it needs into a .venv folder next to this file.
Optional ZAP spider: set ZAP_URL (e.g. http://127.0.0.1:8080) and ZAP_API_KEY.

Scan only systems you own or have written permission to test.
"""
import io, os, secrets, socket, ssl, re, shutil, subprocess, sys, tempfile, threading, time, uuid, venv, webbrowser
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
from xml.sax.saxutils import escape

def setup():
    """First run only: install packages into a private .venv, then restart inside it."""
    folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".venv")
    python = os.path.join(folder, *(("Scripts", "python.exe") if os.name == "nt" else ("bin", "python")))
    if os.path.abspath(sys.prefix) == folder:
        raise SystemExit("Setup is incomplete. Delete the .venv folder and run again.")
    print("Setting up WebShield Pro (first run needs internet)...")
    try:
        venv.create(folder, with_pip=True, clear=True)
        subprocess.check_call([python, "-m", "pip", "install", "-q", "flask", "requests", "reportlab"])
    except (subprocess.CalledProcessError, OSError):
        raise SystemExit("Setup failed. Check your internet connection. On Kali you may need: sudo apt install python3-venv")
    sys.exit(subprocess.call([python, os.path.abspath(__file__)]))

try:
    import requests
    from flask import Flask, abort, render_template_string, request, send_file
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
except ImportError:
    if __name__ != "__main__":
        raise
    setup()

app = Flask(__name__)
app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]
TOKEN = secrets.token_hex(16)          # blocks other websites from starting scans
REPORTS = {}                           # kept in memory until the app stops
REPORT_DIR = Path(__file__).resolve().parent / "reports"   # raw tool output, one folder per scan
SEV_RANK = {"bad": 0, "warn": 1, "info": 2, "ok": 3}
NUCLEI_SEV = {"critical": "bad", "high": "bad", "medium": "warn", "low": "info", "info": "info", "unknown": "info"}
UA = {"User-Agent": "WebShield-Pro/1.0 (authorized assessment)"}
PATHS = ["robots.txt", "sitemap.xml", ".well-known/security.txt", ".git/HEAD", ".env",
         "admin/", "login", "phpinfo.php", "server-status", "backup.zip"]
HEADERS = {
    "Content-Security-Policy": "Add a CSP to limit where scripts can load from.",
    "Strict-Transport-Security": "Send HSTS on HTTPS responses.",
    "X-Content-Type-Options": "Set it to nosniff.",
    "X-Frame-Options": "Set DENY or SAMEORIGIN, or use CSP frame-ancestors.",
    "Referrer-Policy": "Use strict-origin-when-cross-origin.",
    "Permissions-Policy": "Turn off browser features you don't use.",
}

def get(url):
    # Redirects are not followed, so the scan never leaves the target you entered.
    return requests.get(url, headers=UA, timeout=8, allow_redirects=False,
                        verify=False, stream=True)

def check_tls(host, port):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                end = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
                days = int((end - time.time()) // 86400)
                return f"Valid certificate, {tls.version()}, expires in {days} days", days < 30
    except (OSError, ssl.SSLError) as exc:
        return f"Certificate check failed: {exc}", True

def zap_spider(url, findings):
    base = os.environ.get("ZAP_URL")
    if not base:
        findings.append(("info", "ZAP spider skipped", "Set ZAP_URL to enable it."))
        return
    def call(path, **params):
        params["apikey"] = os.environ.get("ZAP_API_KEY", "")
        r = requests.get(urljoin(base, path), params=params, timeout=15)
        r.raise_for_status()
        return r.json()
    try:
        scan = call("/JSON/spider/action/scan/", url=url, maxChildren=10, subtreeOnly="true")["scan"]
        for _ in range(60):
            if call("/JSON/spider/view/status/", scanId=scan)["status"] == "100":
                break
            time.sleep(2)
        else:
            call("/JSON/spider/action/stop/", scanId=scan)
        for a in call("/JSON/core/view/alerts/", baseurl=url, count=50)["alerts"]:
            level = {"High": "bad", "Medium": "warn"}.get(a.get("risk"), "info")
            findings.append((level, "ZAP: " + a.get("alert", ""), a.get("url", "")))
    except (requests.RequestException, KeyError, ValueError) as exc:
        findings.append(("warn", "ZAP spider failed", type(exc).__name__))

WORDLIST = "/usr/share/wordlists/dirb/common.txt"
OWASP = [  # (id, name, keywords in our findings, what to verify)
    ("A01", "Broken Access Control", ["path responded"], "Test as two users: change IDs, open admin pages."),
    ("A02", "Security Misconfiguration", ["missing content", "missing x-", "missing referrer", "missing permissions", "technology"], "Review Nmap, Nikto and Nuclei output; check default accounts."),
    ("A03", "Software Supply Chain Failures", [], "Check versions from WhatWeb and Nmap against advisories; audit dependencies."),
    ("A04", "Cryptographic Failures", ["ssl", "https", "strict-transport"], "Check TLS settings and how sensitive data is stored."),
    ("A05", "Injection", ["sql", "xss", "cross site scripting", "injection"], "Test inputs by hand or with an authorized ZAP active scan."),
    ("A06", "Insecure Design", [], "Manual: review business logic and abuse cases."),
    ("A07", "Authentication Failures", ["cookie"], "Test login, lockout, password reset and session expiry."),
    ("A08", "Software or Data Integrity Failures", ["integrity"], "Check update, upload and deserialization handling."),
    ("A09", "Security Logging and Alerting Failures", [], "Manual: confirm your tests were logged and raised alerts."),
    ("A10", "Mishandling of Exceptional Conditions", ["error"], "Send unexpected input; look for stack traces or failing open."),
]

def coverage(findings):
    rows = []
    for code_, name, words, todo in OWASP:
        hits = [t for lv, t, _ in findings if lv in ("warn", "bad") and any(w in t.lower() for w in words)]
        status = f"{len(hits)} item(s) to review" if hits else "Not verified"
        rows.append((code_, name, status, todo))
    return rows

NUCLEI_LINE = re.compile(r"^\[(?P<id>[^\]]+)\]\s*\[(?P<proto>[^\]]+)\]\s*\[(?P<sev>[^\]]+)\]\s*(?P<target>.+)$")

def save_raw(report_dir, phase, name, text):
    if not report_dir:
        return
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", f"{phase}_{name}").strip("_")
    try:
        (report_dir / f"{safe}.txt").write_text(text, encoding="utf-8")
    except OSError:
        pass

def run_tool(phase, name, args, findings, report_dir=None, limit=600):
    title = f"{phase}: {name}"
    if not shutil.which(args[0]):
        findings.append(("info", title, "Skipped: tool is not installed."))
        return
    with tempfile.TemporaryFile() as out:
        note = ""
        try:
            done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, timeout=limit)
            if done.returncode:
                note = f"(exit code {done.returncode})\n"
        except subprocess.TimeoutExpired:
            note = "(stopped at time limit, partial output)\n"
        out.seek(0)
        text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]|\r", "", out.read().decode(errors="replace"))
    save_raw(report_dir, phase, name, note + text)
    if name.startswith("Nuclei"):
        lines = [NUCLEI_LINE.match(ln) for ln in text.splitlines() if ln.strip()]
        hits = [m for m in lines if m]
        if not hits:
            findings.append(("info", title, note + ("No matching templates found." if not note else "")))
            return
        for m in hits:
            sev = m["sev"].strip().lower()
            findings.append((NUCLEI_SEV.get(sev, "info"), f"{title}: {m['id']} ({sev})", m["target"]))
        return
    findings.append(("info", title, note + (text.strip()[-6000:] or "No output.")))

def curl_headers(url, findings, report_dir=None):
    run_tool("1 Recon", "curl (headers)", ["curl", "-s", "-D", "-", "-o", "/dev/null", "-A", UA["User-Agent"], "--max-time", "15", url], findings, report_dir, 20)

def deep_scan(url, host, findings, report_dir=None):
    if not re.fullmatch(r"[A-Za-z0-9:][A-Za-z0-9.:-]*", host):
        findings.append(("warn", "Tools skipped", "Unsupported characters in host name."))
        return
    is_domain = re.search("[a-z]", host, re.I) and "." in host and ":" not in host
    # --- 1. Recon: who/what is behind the target ---
    run_tool("1 Recon", "WhatWeb", ["whatweb", "--color=never", "--follow-redirect=never", "-a", "1", url], findings, report_dir, 120)
    curl_headers(url, findings, report_dir)
    if shutil.which("dig"):
        run_tool("1 Recon", "dig", ["dig", "+nocmd", host, "any", "+multiline", "+noall", "+answer"], findings, report_dir, 20)
    if is_domain:
        bare = host.removeprefix("www.")
        run_tool("1 Recon", "Subfinder (listed only, not scanned)", ["subfinder", "-silent", "-d", bare], findings, report_dir, 180)
        run_tool("1 Recon", "theHarvester (OSINT, passive)", ["theHarvester", "-d", bare, "-b", "crtsh,otx"], findings, report_dir, 180)
    # --- 2. Enumeration: open ports, live hosts, crawlable URLs ---
    run_tool("2 Enumeration", "Nmap", ["nmap", "-Pn", "-sV", "--top-ports", "1000"] + (["-6"] if ":" in host else []) + [host], findings, report_dir)
    if shutil.which("httpx"):
        run_tool("2 Enumeration", "httpx (tech + status)", ["httpx", "-silent", "-u", url, "-title", "-status-code", "-tech-detect", "-follow-redirects"], findings, report_dir, 60)
    if shutil.which("katana"):
        run_tool("2 Enumeration", "Katana (crawl, same host only)", ["katana", "-u", url, "-silent", "-jc", "-d", "2", "-fs", "fqdn", "-rl", "20"], findings, report_dir, 300)
    if os.path.exists(WORDLIST):
        run_tool("2 Enumeration", "ffuf (directories)", ["ffuf", "-s", "-u", url.split("?")[0].rstrip("/") + "/FUZZ", "-w", WORDLIST, "-rate", "20"], findings, report_dir)
    # --- 3. Scanning: known weaknesses and misconfigurations ---
    run_tool("3 Scanning", "Nikto", ["nikto", "-h", url, "-ask", "no", "-nointeractive", "-maxtime", "300s"], findings, report_dir)
    run_tool("3 Scanning", "Nuclei", ["nuclei", "-u", url, "-silent", "-nc", "-rl", "20", "-etags", "dos,fuzz,intrusive"], findings, report_dir, 900)
    burp = os.environ.get("BURP_API_URL")
    if burp:
        try:
            r = requests.post(urljoin(burp, "/v0.1/scan"), json={"urls": [url]},
                               headers={"Authorization": os.environ.get("BURP_API_KEY", "")}, timeout=15)
            findings.append(("info", "3 Scanning: Burp Suite Pro", f"Scan queued via API, status {r.status_code}. Check results in Burp."))
        except requests.RequestException as exc:
            findings.append(("info", "3 Scanning: Burp Suite Pro", f"Could not reach BURP_API_URL: {type(exc).__name__}"))
    else:
        findings.append(("info", "3 Scanning: Burp Suite Pro", "Skipped: set BURP_API_URL (and BURP_API_KEY) to a running Burp Pro REST API instance to include it."))

def scan(url, use_zap, deep=False, report_dir=None):
    parts = urlparse(url)
    res = get(url)
    findings = []
    add = lambda level, title, detail: findings.append((level, title, detail))
    add("info", "HTTP status", str(res.status_code))
    if res.is_redirect:
        add("info", "Redirect not followed", res.headers.get("Location", "") +
            " (scan that address if it is in scope; header results apply to this redirect)")
    for name in ("Server", "X-Powered-By"):
        if res.headers.get(name):
            add("warn", f"Technology disclosed: {name}", res.headers[name])
    present = [h for h in HEADERS if h in res.headers]
    for name, fix in HEADERS.items():
        if name not in present:
            add("warn", f"Missing {name}", fix)
    for c in res.raw.headers.getlist("Set-Cookie"):
        flags = [p.strip().split("=")[0].lower() for p in c.split(";")[1:]]
        missing = [f for f in ("secure", "httponly", "samesite") if f not in flags]
        if missing:
            add("warn", f"Cookie {c.split('=')[0]}", "Missing: " + ", ".join(missing))
    if parts.scheme == "https":
        text, problem = check_tls(parts.hostname, parts.port or 443)
        add("bad" if problem else "ok", "SSL/TLS", text)
    else:
        add("bad", "No HTTPS", "Traffic to this address is not encrypted.")
    root = f"{parts.scheme}://{parts.netloc}/"
    for path in PATHS:
        try:
            r = get(root + path)
            if r.status_code in (200, 401, 403):
                add("info", f"Path responded: /{path}",
                    f"HTTP {r.status_code}. Confirm by hand; some sites answer 200 for anything.")
            r.close()
        except requests.RequestException:
            add("info", f"Path not checked: /{path}", "Request failed.")
    if deep:
        deep_scan(url, parts.hostname, findings, report_dir)
    if use_zap:
        zap_spider(url, findings)
    findings.sort(key=lambda f: SEV_RANK.get(f[0], 2))
    return {"url": url, "score": round(100 * len(present) / len(HEADERS)), "findings": findings,
            "when": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}

PAGE = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>WebShield Pro</title>
<style>
:root{color-scheme:dark;--bg:#070b14;--panel:#0f172a;--line:#1f2a44;--text:#e5eefc;--muted:#94a3b8;--accent:#38bdf8}
*{box-sizing:border-box} body{margin:0;display:grid;grid-template-columns:220px 1fr;min-height:100vh;font:15px/1.5 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}
nav{background:var(--panel);border-right:1px solid var(--line);padding:1.25rem} nav a{display:block;padding:.6rem 0}
a{color:var(--accent);text-decoration:none} main{padding:1.5rem;min-width:0} h1,h2{margin:0 0 .5rem} .muted{color:var(--muted)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:1rem;margin:1rem 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem;margin-bottom:1rem;overflow-x:auto}
.stats .card{margin:0} .stats b{display:block;font-size:1.8rem}
input[type=url]{width:100%;padding:.7rem;background:var(--bg);color:var(--text);border:1px solid var(--line);border-radius:8px}
label{display:block;margin:.6rem 0} button{background:#2563eb;color:#fff;border:0;border-radius:8px;padding:.7rem 1.2rem;font-weight:600;cursor:pointer}
table{width:100%;border-collapse:collapse} th,td{text-align:left;padding:.5rem;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
.bad{color:#fca5a5} .warn{color:#fcd34d} .ok{color:#86efac} .info{color:#7dd3fc}
@media(max-width:700px){body{display:block} nav a{display:inline-block;margin-right:1rem}}
</style>
<nav><h2>WebShield Pro</h2><a href="/">Dashboard</a><a href="/#new">New scan</a><a href="/#history">Scan history</a></nav>
<main><h1>Dashboard</h1><p class="muted">Scan only systems you own or have written permission to test.</p>
<div class="stats">
<div class="card">Scans<b>{{reports|length}}</b></div>
<div class="card">Headers score<b>{{ r.score ~ "/100" if r else "None yet" }}</b></div>
<div class="card">Warnings<b class="warn">{{ r.findings|selectattr(0,"equalto","warn")|list|length if r else 0 }}</b></div>
<div class="card">Serious issues<b class="bad">{{ r.findings|selectattr(0,"equalto","bad")|list|length if r else 0 }}</b></div>
<div class="card">Needs review<b class="warn">{{ r.findings|selectattr(0,"equalto","warn")|list|length if r else 0 }}</b></div></div>
<form class="card" id="new" method="post" action="/"><h2>New scan</h2>
<input type="hidden" name="token" value="{{token}}">
<label>Target URL<input type="url" name="url" required placeholder="http://127.0.0.1:3000"></label>
<label><input type="checkbox" name="ok" required> I am authorized to test this target</label>
<label><input type="checkbox" name="deep"> Deep scan: recon, enumeration and scanning tools (can take 30+ minutes, keep this tab open)</label>
<label><input type="checkbox" name="zap"> Also run the OWASP ZAP spider</label>
<button>Start scan</button></form>
{% if error %}<p class="bad" role="alert">{{error}}</p>{% endif %}
{% if r %}<div class="card"><h2>Results for {{r.url}}</h2><p class="muted">Sorted by severity: serious issues first, then items to review.</p>
<p><a href="/report/{{rid}}">Download PDF report</a>{% if has_raw %} · <a href="/report/{{rid}}/raw">Download raw tool output (.zip)</a>{% endif %}</p>
<table><tr><th>Level</th><th>Finding</th><th>Detail</th></tr>
{% for level,title,detail in r.findings %}<tr><td class="{{level}}">{{level}}</td><td>{{title}}</td><td style="white-space:pre-wrap">{{detail}}</td></tr>{% endfor %}</table></div>{% endif %}
{% if r %}<div class="card"><h2>OWASP Top 10:2025 coverage</h2><p class="muted">"Not verified" does not mean safe.</p>
<table><tr><th>Category</th><th>Status</th><th>Verify</th></tr>
{% for c,n,st,todo in coverage(r.findings) %}<tr><td>{{c}} {{n}}</td><td>{{st}}</td><td>{{todo}}</td></tr>{% endfor %}</table></div>{% endif %}
<div class="card" id="history"><h2>Scan history</h2>
{% if reports %}<table><tr><th>Target</th><th>Time</th><th>Score</th></tr>
{% for key,item in reports.items()|reverse %}<tr><td><a href="/?id={{key}}">{{item.url}}</a></td><td>{{item.when}}</td><td>{{item.score}}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No scans yet. Enter a target above to start.</p>{% endif %}</div></main>
"""

@app.route("/", methods=["GET", "POST"])
def index():
    rid = request.args.get("id") or next(reversed(REPORTS), None)
    ctx = {"token": TOKEN, "coverage": coverage, "reports": REPORTS, "rid": rid, "r": REPORTS.get(rid)}
    ctx["has_raw"] = bool(rid) and (REPORT_DIR / str(rid)).is_dir()
    if request.method == "POST":
        if request.form.get("token") != TOKEN:
            abort(403)
        url = request.form.get("url", "").strip()
        parts = urlparse(url)
        if not request.form.get("ok"):
            ctx["error"] = "Confirm that you are authorized before scanning."
        elif parts.scheme not in ("http", "https") or not parts.hostname:
            ctx["error"] = "Enter a full URL starting with http:// or https://."
        else:
            new_rid = uuid.uuid4().hex
            report_dir = REPORT_DIR / new_rid
            if request.form.get("deep"):
                report_dir.mkdir(parents=True, exist_ok=True)
            try:
                ctx["r"] = scan(url, bool(request.form.get("zap")), bool(request.form.get("deep")), report_dir)
                ctx["rid"] = new_rid
                ctx["has_raw"] = report_dir.is_dir()
                REPORTS[new_rid] = ctx["r"]
            except (requests.RequestException, ValueError) as exc:
                ctx["error"] = f"Could not reach the target ({type(exc).__name__}). Check the URL and that it is running."
    return render_template_string(PAGE, **ctx)

@app.route("/report/<rid>")
def report(rid):
    r = REPORTS.get(rid) or abort(404)
    style, buf = getSampleStyleSheet(), io.BytesIO()
    story = [Paragraph("WebShield Pro report", style["Title"]),
             Paragraph(escape(f"{r['url']} | {r['when']} | headers score {r['score']}/100"), style["Normal"]),
             Spacer(1, 12)]
    for level, title, detail in r["findings"]:
        story += [Paragraph(escape(f"[{level.upper()}] {title}"), style["Heading3"]),
                  Paragraph(escape(detail).replace("\n", "<br/>"), style["Normal"])]
    story.append(Paragraph("OWASP Top 10:2025 (not verified does not mean safe)", style["Heading2"]))
    story += [Paragraph(escape(f"{c} {n}: {st}. {todo}"), style["Normal"]) for c, n, st, todo in coverage(r["findings"])]
    SimpleDocTemplate(buf).build(story)
    buf.seek(0)
    return send_file(buf, mimetype="application/pdf", as_attachment=True, download_name="webshield-report.pdf")

@app.route("/report/<rid>/raw")
def report_raw(rid):
    REPORTS.get(rid) or abort(404)
    folder = REPORT_DIR / rid
    if not folder.is_dir():
        abort(404)
    buf = io.BytesIO()
    with tempfile.TemporaryDirectory() as tmp:
        archive = shutil.make_archive(os.path.join(tmp, "raw"), "zip", folder)
        with open(archive, "rb") as f:
            buf.write(f.read())
    buf.seek(0)
    return send_file(buf, mimetype="application/zip", as_attachment=True, download_name=f"webshield-raw-{rid[:8]}.zip")

if __name__ == "__main__":
    requests.packages.urllib3.disable_warnings()   # certificates are checked in check_tls
    print("Dashboard: http://127.0.0.1:5000  (Ctrl+C to stop)")
    threading.Timer(1, webbrowser.open, ["http://127.0.0.1:5000"]).start()
    app.run(host="127.0.0.1", port=5000)
