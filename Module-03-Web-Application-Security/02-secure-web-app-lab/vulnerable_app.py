#!/usr/bin/env python3
"""
vulnerable_app.py: INTENTIONALLY VULNERABLE Flask sandbox (Module 03)
=====================================================================

Codomax Digital Solutions | Cybersecurity & Ethical Hacking Virtual Internship

!!!  WARNING: THIS APPLICATION IS INSECURE ON PURPOSE  !!!
---------------------------------------------------------
* Training use only, inside a local sandbox you control.
* Binds ONLY to 127.0.0.1 (loopback). Do NOT change the host, deploy it,
  port-forward it, or expose it to any network.
* All accounts and data are fake, live in an in-memory SQLite database,
  and disappear when the process stops.

Intentional flaws (each marked with a `# VULN-xx` comment):
  VULN-01  SQL Injection in POST /login               (OWASP A03 Injection)
  VULN-02  SQL Injection in GET  /search              (OWASP A03 Injection)
  VULN-03  Reflected XSS in GET  /search feedback     (OWASP A03 Injection / XSS)
  VULN-04  IDOR on GET /api/profile/<user_id>         (OWASP A01 Broken Access Control)
  VULN-05  Plaintext passwords + leaked in API output (OWASP A02 Cryptographic Failures)
  VULN-06  Verbose SQL errors, hard-coded secret key,
           session cookie readable by JavaScript      (OWASP A05 Security Misconfiguration)

Run:
    python vulnerable_app.py          ->  http://127.0.0.1:5000
The hardened version is patched_app.py (port 5001).
"""

import sqlite3
import threading

from flask import Flask, jsonify, redirect, request, session

HOST = "127.0.0.1"  # loopback only; never change this for the vulnerable app
PORT = 5000

app = Flask(__name__)
app.config.update(
    SECRET_KEY="dev-secret-key",     # VULN-06: hard-coded, guessable signing key
    SESSION_COOKIE_HTTPONLY=False,   # VULN-06: document.cookie can read the session
    # No SameSite and no Secure flag either.
)

# --------------------------------------------------------------------------
# In-memory database (one shared connection, so the data survives requests)
# --------------------------------------------------------------------------
_db_lock = threading.Lock()


def init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE users (
            id           INTEGER PRIMARY KEY,
            username     TEXT UNIQUE NOT NULL,
            password     TEXT NOT NULL,          -- VULN-05: stored in plaintext
            email        TEXT NOT NULL,
            role         TEXT NOT NULL,
            private_note TEXT
        );
        CREATE TABLE products (
            id    INTEGER PRIMARY KEY,
            name  TEXT NOT NULL,
            price REAL NOT NULL
        );
        INSERT INTO users VALUES
            (1, 'admin', 'Adm1n!LabOnly', 'admin@lab.local', 'admin', 'Lab DB master key: LAB-KEY-0001'),
            (2, 'alice', 'alice123',      'alice@lab.local', 'user',  'Payroll ref: LAB-PAY-2201'),
            (3, 'bob',   'bob123',        'bob@lab.local',   'user',  'MFA recovery code: 7741-LAB');
        INSERT INTO products (name, price) VALUES
            ('Security Key (FIDO2)',        45.00),
            ('Lab Network Tap',             89.00),
            ('Lock Pick Practice Set',      25.50),
            ('Secure Coding Handbook',      39.99);
        """
    )
    return conn


DB = init_db()


def run_query(sql: str):
    """Executes a raw SQL string. That is the whole problem."""
    with _db_lock:
        return DB.execute(sql).fetchall()


# --------------------------------------------------------------------------
# HTML helpers: f-strings with NO escaping (root cause of VULN-03)
# --------------------------------------------------------------------------
def page(title: str, body: str) -> str:
    user = session.get("username")
    nav = (
        f"Logged in as <b>{user}</b> (id={session.get('user_id')}) | "
        f"<a href='/api/profile/{session.get('user_id')}'>My profile (JSON)</a> | "
        f"<a href='/logout'>Logout</a>"
        if user
        else "Not logged in"
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{title} | VULNERABLE Lab</title>
<style>
 body{{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem}}
 .banner{{background:#b00020;color:#fff;padding:.6rem 1rem;border-radius:6px}}
 form{{margin:1rem 0}} input{{padding:.35rem;margin:.2rem}} pre{{background:#f4f4f4;padding:.6rem;white-space:pre-wrap}}
 table{{border-collapse:collapse}} td,th{{border:1px solid #ccc;padding:.3rem .6rem}}
</style></head>
<body>
<div class="banner">INTENTIONALLY VULNERABLE TRAINING APP: localhost only</div>
<p>{nav}</p>
<h1>{title}</h1>
{body}
</body></html>"""


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------
@app.get("/")
def index():
    body = """
    <h2>Login</h2>
    <form method="post" action="/login">
      <input name="username" placeholder="username">
      <input name="password" type="password" placeholder="password">
      <button>Login</button>
    </form>
    <h2>Product search</h2>
    <form method="get" action="/search">
      <input name="q" placeholder="e.g. key">
      <button>Search</button>
    </form>
    <p><small>Test accounts: alice / alice123, bob / bob123</small></p>
    """
    return page("Codomax Lab Store", body)


@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # VULN-01: user input concatenated straight into SQL.
    sql = (
        "SELECT id, username, role FROM users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )
    try:
        rows = run_query(sql)
    except sqlite3.Error as exc:
        # VULN-06: verbose error leaks the query structure to the attacker.
        return page("Login error", f"<pre>Database error: {exc}\nQuery: {sql}</pre>"), 500

    if rows:
        user = rows[0]
        # No session regeneration either (session fixation risk).
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        return redirect("/")
    return page("Login failed", f"<p>Invalid credentials for user <b>{username}</b>.</p>"), 401


@app.get("/search")
def search():
    q = request.args.get("q", "")

    # VULN-02: SQL injection via string formatting in a LIKE clause.
    sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'"
    try:
        rows = run_query(sql)
    except sqlite3.Error as exc:
        return page("Search error", f"<pre>Database error: {exc}\nQuery: {sql}</pre>"), 500

    table_rows = "".join(
        f"<tr><td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td></tr>" for r in rows
    )
    # VULN-03: the raw query string is reflected into HTML without encoding.
    body = f"""
    <p>You searched for: {q}</p>
    <p>{len(rows)} result(s)</p>
    <table><tr><th>ID</th><th>Name</th><th>Price</th></tr>{table_rows}</table>
    <p><a href="/">Back</a></p>
    """
    return page("Search results", body)


@app.get("/api/profile/<int:user_id>")
def api_profile(user_id: int):
    # Authentication check only: "are you logged in?"
    if "user_id" not in session:
        return jsonify(error="login required"), 401

    # VULN-04: no authorisation check. Any logged-in user can read ANY profile
    # by changing the number in the URL (Insecure Direct Object Reference).
    rows = run_query(f"SELECT * FROM users WHERE id = {user_id}")
    if not rows:
        return jsonify(error="not found"), 404

    # VULN-05: returns every column, including the plaintext password.
    return jsonify(dict(rows[0]))


@app.get("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    print("=" * 70)
    print(" INTENTIONALLY VULNERABLE APP: for local, authorised training only")
    print(f" Listening on http://{HOST}:{PORT}  (loopback only)")
    print("=" * 70)
    # debug stays OFF: the Werkzeug debugger would add remote code execution.
    app.run(host=HOST, port=PORT, debug=False)
