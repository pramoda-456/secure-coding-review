# Task 3: Secure Coding Review

## Application Audited
**Language:** Python 3
**Framework:** Flask
**Application:** A simple user registration & login web service (`vulnerable_app.py`)
**Review Method:** Manual code inspection + static analysis (Bandit)

---

## 1. Methodology

The review combined two approaches, as recommended for secure code review:

1. **Manual inspection** — reading the source line by line, tracing how
   user input (`request.form` data) flows through the application into
   the database and back into responses.
2. **Static analysis** — running [Bandit](https://bandit.readthedocs.io/)
   (a Python security linter) against the file to catch common
   anti-patterns automatically.

To run Bandit yourself:
```bash
pip install bandit
bandit -r vulnerable_app.py
```

---

## 2. Findings Summary

| # | Vulnerability | Severity | CWE Reference |
|---|---|---|---|
| 1 | Hardcoded secret key in source code | High | CWE-798 |
| 2 | Passwords stored in plain text | Critical | CWE-256 |
| 3 | SQL Injection via string formatting | Critical | CWE-89 |
| 4 | Unsanitized data reflected in response | Medium | CWE-79 |
| 5 | Debug endpoint leaks internal config | High | CWE-215 |
| 6 | Flask debug mode enabled + bound to 0.0.0.0 | Critical | CWE-489 |
| 7 | No input validation on username/password | Medium | CWE-20 |

---

## 3. Detailed Findings & Remediation

### 3.1 Hardcoded Secret Key (High)
**Where:** `app.secret_key = "super_secret_key_123"`

**Issue:** Secret keys committed to source code are exposed to anyone
with repo access (and permanently in git history, even if removed
later). Flask uses this key to sign session cookies — if it leaks, an
attacker can forge valid sessions.

**Fix:** Load the key from an environment variable or a secrets
manager, never from source code:
```python
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(24))
```

---

### 3.2 Plaintext Password Storage (Critical)
**Where:** `register()` — password inserted directly into the database.

**Issue:** If the database is ever breached, every user's real password
is exposed immediately, and since many people reuse passwords, this
puts their other accounts at risk too.

**Fix:** Hash passwords with a strong, salted algorithm before storing
them, and verify against the hash at login time — never store or
compare plain text:
```python
password_hash = generate_password_hash(password)
...
check_password_hash(user["password_hash"], password)
```
(Using Werkzeug's built-in helpers, which use PBKDF2 with a random salt.)

---

### 3.3 SQL Injection (Critical)
**Where:** Both `register()` and `login()` build SQL queries using
Python string formatting (`%`) with raw user input.

**Issue:** An attacker can manipulate the query logic itself. For
example, logging in with:
```
username = admin' --
password = anything
```
turns the query into `SELECT * FROM users WHERE username = 'admin' --...`,
commenting out the password check and logging in as `admin` with no
valid password at all.

**Fix:** Always use parameterized queries — let the database driver
handle escaping, never build SQL with string concatenation/formatting:
```python
conn.execute("SELECT * FROM users WHERE username = ?", (username,))
```

---

### 3.4 Reflected Input Without Escaping (Medium)
**Where:** `return "Login successful! Welcome %s" % username`

**Issue:** If this value were ever rendered as HTML (e.g. via
`render_template_string`), an attacker-supplied username containing
`<script>` tags could execute in another user's browser — a
Cross-Site Scripting (XSS) vector. Even as plain text here, this is
flagged because response-building patterns like this are the root
cause of most real-world XSS bugs once templates are introduced.

**Fix:** Return structured JSON responses instead of interpolating
raw user input into free-text strings, and if HTML rendering is ever
needed, rely on a templating engine with auto-escaping enabled
(Jinja2, which Flask uses by default, escapes automatically —
just avoid `render_template_string` with raw input and avoid
`|safe` filters on user data).

---

### 3.5 Debug Endpoint Leaking Internal State (High)
**Where:** `/debug` route returns `db_path` and `secret_key`.

**Issue:** Any unauthenticated visitor could hit this endpoint and
retrieve the app's secret key directly — completely defeating the
purpose of having one.

**Fix:** Remove debug/introspection endpoints entirely before
deployment, or at minimum protect them behind strong authentication
and disable them outside a local development environment.

---

### 3.6 Debug Mode Enabled + Open Network Binding (Critical)
**Where:** `app.run(debug=True, host="0.0.0.0")`

**Issue:** Flask's debug mode enables the Werkzeug interactive
debugger. If an unhandled exception occurs, it presents a web console
that can execute arbitrary Python code — if this is reachable by an
attacker (made worse here since it's bound to `0.0.0.0`, all network
interfaces), it's a direct path to full remote code execution.

**Fix:** Never enable `debug=True` outside local development, and
control it through an environment variable rather than a hardcoded
literal. Bind to `127.0.0.1` unless the app genuinely needs to be
reachable externally (and if so, put it behind a proper reverse proxy):
```python
debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
app.run(debug=debug_mode, host="127.0.0.1")
```

---

### 3.7 Missing Input Validation (Medium)
**Where:** `register()` accepts any username/password with no checks.

**Issue:** No length or format constraints allow empty usernames,
extremely long inputs (potential DoS on storage), or weak passwords
like `"1"`.

**Fix:** Validate input shape and length server-side before
processing, and enforce a minimum password length:
```python
if not is_valid_username(username):
    return jsonify({"error": "Invalid username format"}), 400
if len(password) < 8:
    return jsonify({"error": "Password must be at least 8 characters"}), 400
```

---

## 4. General Secure Coding Best Practices (Recommendations)

Beyond the specific fixes above, the following practices are
recommended for this codebase and future development:

1. **Never trust client input.** Validate and sanitize everything
   coming from `request.form`, `request.args`, headers, or cookies.
2. **Use parameterized queries / ORM** (e.g. SQLAlchemy) for all
   database access — never build SQL with string interpolation.
3. **Hash, never encrypt, passwords** — hashing is one-way and
   appropriate for passwords; encryption is reversible and is not.
4. **Keep secrets out of source control** — use environment variables,
   `.env` files (git-ignored), or a secrets manager.
5. **Principle of least privilege** — the app's DB user should only
   have the permissions it actually needs (no `DROP`/`ALTER` rights
   for a login service, for example).
6. **Disable debug/verbose error output in production** — detailed
   stack traces and debug consoles are for developers, not the public
   internet.
7. **Rate-limit authentication endpoints** to slow down brute-force
   login attempts (e.g. Flask-Limiter).
8. **Use HTTPS everywhere** in production so credentials aren't sent
   in plaintext over the network.
9. **Run static analysis regularly** (Bandit, Semgrep, or similar) as
   part of CI, so these classes of bugs get caught automatically
   before merge, not after a manual review.
10. **Keep dependencies updated** — many real-world breaches exploit
    known vulnerabilities in outdated libraries, not custom code.

---

## 5. Files in This Submission

| File | Purpose |
|---|---|
| `vulnerable_app.py` | The original "before" code containing intentional vulnerabilities, annotated inline |
| `secure_app.py` | The "after" code with every finding remediated, annotated inline |
| `SECURITY_REVIEW.md` | This document — full findings, severity, and remediation steps |

---

## 6. Conclusion

The original application contained multiple critical vulnerabilities,
most notably SQL Injection and plaintext password storage, either of
which alone could lead to a full account/database compromise. All
identified issues have been remediated in `secure_app.py` using
parameterized queries, password hashing, environment-based secrets,
input validation, and safer default configuration. This review
demonstrates the value of combining manual code inspection with
automated static analysis to catch both logic-level and pattern-level
security flaws.
