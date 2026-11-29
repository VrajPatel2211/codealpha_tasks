# Secure Coding Review – Findings Report

**Target:** `target_app/app_vulnerable.py` – a small Python/Flask "notes" app (register, login, search, ping, download, restore) written as a deliberately insecure audit target.
**Language / framework:** Python 3 / Flask 3
**Methods:** (1) static analysis with **Bandit 1.9.4**, (2) **manual code inspection**, (3) **proof-of-concept exploits** as automated tests (`tests/test_findings.py`).
**Result:** 8 vulnerability classes found (3 Critical, 4 High, 1 Medium). All remediated in `target_app/app_fixed.py`; every exploit that works on the original is blocked on the fixed version by the test-suite.

## Summary

| # | Finding | CWE | Severity | Location (vulnerable app) | Found by |
|---|---|---|---|---|---|
| F1 | SQL injection (login bypass, data theft) | CWE-89 | **Critical** | `register`, `login`, `search` | Bandit B608 + manual |
| F2 | Weak, unsalted password hashing (MD5) | CWE-328 / CWE-916 | **High** | `register`, `login` | Bandit B324 |
| F3 | Reflected XSS and server-side template injection | CWE-79 / CWE-1336 | **Critical** | `search` | **Manual only** (Bandit missed it) |
| F4 | OS command injection | CWE-78 | **Critical** | `ping` | Bandit B602 |
| F5 | Path traversal / arbitrary file read | CWE-22 | **High** | `download` | **Manual only** |
| F6 | Insecure deserialisation (pickle) | CWE-502 | **High** | `restore` | Bandit B301/B403 |
| F7 | Hard-coded secret key | CWE-798 | **High** | `app.secret_key` | Bandit B105 |
| F8 | Debug mode on, bound to all interfaces | CWE-489 / CWE-668 | **Medium** (High if internet-facing) | `app.run(...)` | Bandit B201/B104 |

> Takeaway: Bandit reported 12 issues but **missed 2 of the 8 classes (XSS/SSTI and path traversal)**. Static tools are a starting point, not a substitute for manual review.

## Detailed findings

### F1 – SQL injection (Critical)
**Problem:** user input is formatted straight into SQL (`"... WHERE name = '%s'" % name`, f-strings).
**Exploit:** logging in with name `alice' --` turns the query into `WHERE name = 'alice' --' AND pw = ...`, so the password check is commented out and the attacker is logged in as alice. `search?q=` can be abused to dump other tables with `UNION`.
**Fix (FIX-3):** parameterised queries – `execute("... WHERE name = ?", (name,))`. The database treats input strictly as data.
**Test:** `test_sqli_login_bypass_*`

### F2 – Weak password hashing (High)
**Problem:** `hashlib.md5(password)` – fast, unsalted. Identical passwords give identical hashes and a leaked database is cracked with rainbow tables in seconds (`hunter2` → `2ab96390…` is in every table).
**Fix (FIX-2):** `werkzeug.security.generate_password_hash` / `check_password_hash` (salted scrypt). Alternatives: bcrypt, Argon2.
**Test:** `test_password_hash_strength`

### F3 – Reflected XSS and template injection (Critical)
**Problem:** `render_template_string("<h1>Results for " + q + ...)` puts user input *inside the template source*. Besides XSS (`<script>` runs in the victim's browser), Jinja evaluates expressions: `?q={{7*7}}` returns `49`, and with Jinja gadgets this escalates to remote code execution.
**Fix (FIX-4):** never build templates from user input; escape output (`markupsafe.escape`) or use real templates with auto-escaping and pass data as variables.
**Test:** `test_ssti_xss_*`

### F4 – OS command injection (Critical)
**Problem:** `subprocess.check_output("ping -c 1 " + host, shell=True)`. `host=127.0.0.1;cat /etc/passwd` runs any command.
**Fix (FIX-5):** no shell, argument list, strict allow-list regex for the host, reject values starting with `-` (option injection), timeout.
**Test:** `test_command_injection_*`

### F5 – Path traversal (High)
**Problem:** `open(os.path.join(UPLOAD_DIR, name))`. `file=../secret.txt` (or `../../etc/passwd`) escapes the upload folder.
**Fix (FIX-6):** resolve the final path and require it to be inside `UPLOAD_DIR`; otherwise 404. (Flask's `send_from_directory` does this safely too.)
**Test:** `test_path_traversal_*`

### F6 – Insecure deserialisation (High)
**Problem:** `pickle.loads(base64.b64decode(user_input))`. Unpickling runs attacker-chosen callables – effectively remote code execution. The test uses a harmless payload (`os.getpid`) to prove an arbitrary function is called.
**Fix (FIX-7):** accept JSON (`json.loads`) – data only, no code. If you must sign state, use `itsdangerous`/HMAC and still avoid pickle.
**Test:** `test_pickle_rce_*`

### F7 – Hard-coded secret (High)
**Problem:** `app.secret_key = "supersecret123"` is in source control, so anyone with the repo can forge session cookies.
**Fix (FIX-1):** read from the environment / secrets manager (`SECRET_KEY`), long random value, rotate if exposed.

### F8 – Debug mode and bind-all (Medium)
**Problem:** `app.run(host="0.0.0.0", debug=True)` exposes the Werkzeug interactive debugger (code execution) on every interface.
**Fix (FIX-8):** `debug=False`, bind to `127.0.0.1`, and serve with gunicorn/uwsgi behind a reverse proxy with TLS in production.

## Re-scan after remediation

| | High | Medium | Low | Total |
|---|---|---|---|---|
| `app_vulnerable.py` | 4 | 5 | 3 | **12** |
| `app_fixed.py` | 0 | 0 | 3 | **3** |

The 3 remaining Low items (B404 import of `subprocess`, B603/B607 for the `ping` call) are informational and **accepted**: the call uses an argument list, no shell, and a validated host. Using an absolute path (`/bin/ping`) would silence B607. Raw reports: `reports/`.

## Not fixed (out of scope of this sample, but would be next)
- No real session/authentication after login, and no authorisation on notes (broken access control).
- No CSRF protection on POST routes (add Flask-WTF / SameSite cookies).
- No rate-limiting or lockout on `/login` (brute force).
- No HTTPS, security headers (CSP, HSTS, X-Content-Type-Options) or logging/monitoring.
- Dependency scanning (`pip-audit`) and secret scanning in CI.

## Secure coding checklist (lessons)
1. Treat all input as hostile: validate with allow-lists, encode on output.
2. Separate code from data: parameterised SQL, argument-list subprocess, no template/pickle from user data.
3. Use vetted crypto: slow salted password hashes, secrets from the environment.
4. Least privilege and safe defaults: debug off, bind to localhost, deny by default.
5. Automate (Bandit, pip-audit, tests in CI) but always review manually.
