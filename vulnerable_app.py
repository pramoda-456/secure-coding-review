"""
CodeAlpha Cybersecurity Internship - Task 3
Secure Coding Review

------------------------------------------------------------------
FILE: vulnerable_app.py
------------------------------------------------------------------
This is the "BEFORE" version of a small Flask login/registration app.
It is written INTENTIONALLY with common real-world security flaws so
they can be audited and documented in SECURITY_REVIEW.md, then fixed
in secure_app.py.

DO NOT deploy this file anywhere. It exists purely as an educational
example for the code review exercise.
"""

from flask import Flask, request, g
import sqlite3

app = Flask(__name__)

# --- VULNERABILITY 1: Hardcoded secret key committed to source code ---
app.secret_key = "super_secret_key_123"

DB_PATH = "users.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                password TEXT
            )"""
    )
    conn.commit()
    conn.close()


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]

    conn = get_db()
    # --- VULNERABILITY 2: Storing passwords in plain text ---
    conn.execute(
        "INSERT INTO users (username, password) VALUES ('%s', '%s')" % (username, password)
    )
    # --- VULNERABILITY 3: SQL Injection via string formatting ---
    # An attacker-controlled username/password is concatenated directly
    # into the SQL query instead of using parameterized queries.
    conn.commit()
    conn.close()
    return "User registered!"


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]

    conn = get_db()
    # --- VULNERABILITY 3 (again): SQL Injection ---
    # e.g. username = "admin' --" would bypass the password check entirely.
    query = "SELECT * FROM users WHERE username = '%s' AND password = '%s'" % (
        username,
        password,
    )
    cursor = conn.execute(query)
    user = cursor.fetchone()
    conn.close()

    if user:
        return "Login successful! Welcome %s" % username
        # --- VULNERABILITY 4: Reflected input returned without escaping ---
        # If this were rendered in HTML (render_template_string, etc.)
        # this would be a Cross-Site Scripting (XSS) vector.
    else:
        return "Invalid credentials"


@app.route("/debug")
def debug():
    # --- VULNERABILITY 5: Debug endpoint leaks internal information ---
    return {
        "db_path": DB_PATH,
        "secret_key": app.secret_key,
    }


if __name__ == "__main__":
    init_db()
    # --- VULNERABILITY 6: Debug mode enabled in "production" ---
    # debug=True exposes the Werkzeug interactive debugger, which can
    # allow arbitrary remote code execution if reachable by an attacker.
    app.run(debug=True, host="0.0.0.0")
