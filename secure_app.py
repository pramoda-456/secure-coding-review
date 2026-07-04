"""
CodeAlpha Cybersecurity Internship - Task 3
Secure Coding Review

------------------------------------------------------------------
FILE: secure_app.py
------------------------------------------------------------------
This is the "AFTER" version of vulnerable_app.py, with all identified
vulnerabilities fixed according to secure coding best practices.
See SECURITY_REVIEW.md for the full list of findings and the
reasoning behind each fix.
"""

import os
import sqlite3
from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# --- FIX 1: Secret key loaded from environment variable, not hardcoded ---
# Set this in your environment before running, e.g.:
#   export FLASK_SECRET_KEY="a-long-random-value"
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(24))

DB_PATH = "users_secure.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )"""
    )
    conn.commit()
    conn.close()


def is_valid_username(username):
    """Basic input validation: alphanumeric + underscore, 3-30 chars."""
    return bool(username) and username.replace("_", "").isalnum() and 3 <= len(username) <= 30


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    # --- FIX: Input validation ---
    if not is_valid_username(username):
        return jsonify({"error": "Invalid username format"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    # --- FIX 2: Passwords are hashed (never stored in plain text) ---
    password_hash = generate_password_hash(password)

    conn = get_db()
    try:
        # --- FIX 3: Parameterized query prevents SQL Injection ---
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists"}), 409
    finally:
        conn.close()

    return jsonify({"message": "User registered successfully"}), 201


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    conn = get_db()
    # --- FIX 3 (again): Parameterized query, no string concatenation ---
    cursor = conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    )
    user = cursor.fetchone()
    conn.close()

    # --- FIX 2 (again): Verify against the stored hash, not plain text ---
    if user and check_password_hash(user["password_hash"], password):
        # --- FIX 4: Generic response, username not blindly reflected ---
        # (In a real app you would also set a proper session/JWT here)
        return jsonify({"message": "Login successful"}), 200
    else:
        # --- FIX: Same generic error whether user doesn't exist or
        # password is wrong, to avoid leaking which usernames are valid ---
        return jsonify({"error": "Invalid username or password"}), 401


# --- FIX 5: Debug/info-leaking endpoint removed entirely ---
# (No /debug route exposing secret_key, db path, etc.)


if __name__ == "__main__":
    init_db()
    # --- FIX 6: Debug mode disabled; bind to localhost by default ---
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug_mode, host="127.0.0.1", port=5000)
