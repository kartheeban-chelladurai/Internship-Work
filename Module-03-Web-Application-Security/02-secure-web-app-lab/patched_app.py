#!/usr/bin/env python3
"""
patched_app.py: HARDENED version of the Module 03 Flask sandbox
===============================================================

Codomax Digital Solutions | Cybersecurity & Ethical Hacking Virtual Internship

Same features as vulnerable_app.py, with every flaw fixed (see `# FIX-xx`):
  FIX-01/02  Parameterised SQL queries everywhere          (A03 Injection)
  FIX-03     Jinja2 templates with auto-escaping + CSP     (A03 / XSS)
  FIX-04     Server-side ownership/role check on profiles  (A01 Broken Access Control)
  FIX-05     Salted password hashes, minimal API output    (A02 Cryptographic Failures)
  FIX-06     Random secret key, HttpOnly + SameSite=Lax
             cookies, generic errors, security headers     (A05 Security Misconfiguration)
  EXTRA      CSRF tokens on state-changing forms, session
             regeneration on login, login throttling       (A07 / CSRF)

Still a training app: it binds to 127.0.0.1 only and uses fake data.

Run:
    python patched_app.py             ->  http://127.0.0.1:5001
"""

import os
import secrets
import sqlite3
import threading
import time
from datetime import timedelta
from functools import wraps

from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from jinja2 import DictLoader
from werkzeug.security import check_password_hash, generate_password_hash

HOST = "127.0.0.1"
PORT = 5001

app = Flask(__name__)
app.config.update(
    # FIX-06: secret from the environment, otherwise a random per-process key.
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,      # JavaScript cannot read the session cookie
    SESSION_COOKIE_SAMESITE="Lax",     # not sent on cross-site POSTs (CSRF defence in depth)
    # Secure=True requires HTTPS. Enable it in any real deployment:
    #   LAB_COOKIE_SECURE=1 python patched_app.py   (behind TLS)
    SESSION_COOKIE_SECURE=os.environ.get("LAB_COOKIE_SECURE") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=16 * 1024,      # reject oversized request bodies
)

# --------------------------------------------------------------------------
# Database: same data, but passwords are stored as salted hashes (FIX-05)
# --------------------------------------------------------------------------
_db_lock = threading.Lock()

SEED_USERS = [
    (1, "admin", "Adm1n!LabOnly", "admin@lab.local", "admin", "Lab DB master key: LAB-KEY-0001"),
    (2, "alice", "alice123", "alice@lab.local", "user", "Payroll ref: LAB-PAY-2201"),
    (3, "bob", "bob123", "bob@lab.local", "user", "MFA recovery code: 7741-LAB"),
]


def init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE users (
            id            INTEGER PRIMARY KEY,
            username      TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email         TEXT NOT NULL,
            role          TEXT NOT NULL CHECK (role IN ('user', 'admin')),
            private_note  TEXT
        );
        CREATE TABLE products (
            id    INTEGER PRIMARY KEY,
            name  TEXT NOT NULL,
            price REAL NOT NULL
        );
        INSERT INTO products (name, price) VALUES
            ('Security Key (FIDO2)',        45.00),
            ('Lab Network Tap',             89.00),
            ('Lock Pick Practice Set',      25.50),
            ('Secure Coding Handbook',      39.99);
        """
    )
    conn.executemany(
        "INSERT INTO users (id, username, password_hash, email, role, private_note) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        [
            (uid, name, generate_password_hash(pw), email, role, note)
            for uid, name, pw, email, role, note in SEED_USERS
        ],
    )
    conn.commit()
    return conn


DB = init_db()


def query(sql: str, params: tuple = ()):
    """FIX-01/02: the SQL text is constant; user data travels only as bound parameters."""
    with _db_lock:
        return DB.execute(sql, params).fetchall()


# Dummy hash so failed logins for unknown users take as long as for real ones
# (stops username enumeration through response timing).
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))

# --------------------------------------------------------------------------
# Simple in-memory login throttling (A07)
# --------------------------------------------------------------------------
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300
_failed_logins: dict[str, list[float]] = {}


def too_many_failures(key: str) -> bool:
    now = time.monotonic()
    recent = [t for t in _failed_logins.get(key, []) if now - t < LOCKOUT_SECONDS]
    _failed_logins[key] = recent
    return len(recent) >= MAX_FAILED_LOGINS


def record_failure(key: str) -> None:
    _failed_logins.setdefault(key, []).append(time.monotonic())


# --------------------------------------------------------------------------
# Templates: names end in .html, so Jinja2 auto-escaping is ON (FIX-03)
# --------------------------------------------------------------------------
TEMPLATES = {
    "base.html": """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{{ title }} | Patched Lab</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem}
 .banner{background:#1b5e20;color:#fff;padding:.6rem 1rem;border-radius:6px}
 form{margin:1rem 0} input{padding:.35rem;margin:.2rem}
 table{border-collapse:collapse} td,th{border:1px solid #ccc;padding:.3rem .6rem}
 .err{color:#b00020}
</style></head>
<body>
<div class="banner">PATCHED TRAINING APP: localhost only</div>
<p>
{% if session.username %}
  Logged in as <b>{{ session.username }}</b> (id={{ session.user_id }}) |
  <a href="{{ url_for('api_profile', user_id=session.user_id) }}">My profile (JSON)</a> |
  <form method="post" action="{{ url_for('logout') }}" style="display:inline">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <button>Logout</button>
  </form>
{% else %}Not logged in{% endif %}
</p>
<h1>{{ title }}</h1>
{% block content %}{% endblock %}
</body></html>""",
    "index.html": """{% extends "base.html" %}{% block content %}
<h2>Login</h2>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<form method="post" action="{{ url_for('login') }}">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  <input name="username" placeholder="username" maxlength="64" autocomplete="username">
  <input name="password" type="password" placeholder="password" maxlength="128" autocomplete="current-password">
  <button>Login</button>
</form>
<h2>Product search</h2>
<form method="get" action="{{ url_for('search') }}">
  <input name="q" placeholder="e.g. key" maxlength="100">
  <button>Search</button>
</form>
<p><small>Test accounts: alice / alice123, bob / bob123</small></p>
{% endblock %}""",
    "search.html": """{% extends "base.html" %}{% block content %}
<p>You searched for: {{ q }}</p>
<p>{{ rows|length }} result(s)</p>
<table><tr><th>ID</th><th>Name</th><th>Price</th></tr>
{% for r in rows %}<tr><td>{{ r.id }}</td><td>{{ r.name }}</td><td>{{ '%.2f'|format(r.price) }}</td></tr>{% endfor %}
</table>
<p><a href="{{ url_for('index') }}">Back</a></p>
{% endblock %}""",
    "error.html": """{% extends "base.html" %}{% block content %}
<p>{{ message }}</p><p><a href="{{ url_for('index') }}">Back</a></p>
{% endblock %}""",
}
app.jinja_loader = DictLoader(TEMPLATES)


# --------------------------------------------------------------------------
# CSRF protection (synchroniser token pattern)
# --------------------------------------------------------------------------
def csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def verify_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, description="Invalid or missing CSRF token.")


# --------------------------------------------------------------------------
# Security headers (FIX-06)
# --------------------------------------------------------------------------
@app.after_request
def set_security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    # Only meaningful over HTTPS; harmless on localhost.
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


# --------------------------------------------------------------------------
# Generic error handlers: no stack traces or SQL in responses (FIX-06)
# --------------------------------------------------------------------------
@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(500)
def handle_error(err):
    code = getattr(err, "code", 500)
    messages = {400: "Bad request.", 404: "Not found.", 500: "Something went wrong."}
    if request.path.startswith("/api/"):
        return jsonify(error=messages.get(code, "Error")), code
    return render_template("error.html", title="Error", message=messages.get(code, "Error")), code


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify(error="login required"), 401
        return view(*args, **kwargs)

    return wrapper


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------
@app.get("/")
def index():
    return render_template("index.html", title="Codomax Lab Store", error=None)


@app.post("/login")
def login():
    username = request.form.get("username", "")[:64]
    password = request.form.get("password", "")[:128]
    throttle_key = f"{request.remote_addr}:{username.lower()}"

    if too_many_failures(throttle_key):
        return render_template(
            "index.html", title="Codomax Lab Store",
            error="Too many failed attempts. Try again in a few minutes.",
        ), 429

    # FIX-01: parameterised query. A payload like "admin' --" is just a literal
    # username that matches nothing.
    rows = query(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username,),
    )
    stored_hash = rows[0]["password_hash"] if rows else _DUMMY_HASH

    if rows and check_password_hash(stored_hash, password):
        user = rows[0]
        session.clear()                 # regenerate session: stops fixation
        session.permanent = True
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        _failed_logins.pop(throttle_key, None)
        return redirect(url_for("index"))

    if not rows:
        check_password_hash(stored_hash, password)  # equalise timing
    record_failure(throttle_key)
    # Generic message: doesn't reveal whether the username exists.
    return render_template(
        "index.html", title="Codomax Lab Store", error="Invalid username or password."
    ), 401


@app.get("/search")
def search():
    q = request.args.get("q", "")[:100]
    # FIX-02: wildcard added to the bound value, not to the SQL text.
    rows = query(
        "SELECT id, name, price FROM products WHERE name LIKE ? ESCAPE '\\'",
        ("%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%",),
    )
    # FIX-03: {{ q }} is HTML-escaped by Jinja2 (<script> -> &lt;script&gt;).
    return render_template("search.html", title="Search results", q=q, rows=rows)


@app.get("/api/profile/<int:user_id>")
@login_required
def api_profile(user_id: int):
    # FIX-04: server-side authorisation. Owner or admin only; IDs in the URL
    # are never trusted on their own.
    if session["user_id"] != user_id and session.get("role") != "admin":
        return jsonify(error="forbidden"), 403

    rows = query(
        # FIX-05: explicit column list. The password hash is never selected.
        "SELECT id, username, email, role, private_note FROM users WHERE id = ?",
        (user_id,),
    )
    if not rows:
        return jsonify(error="not found"), 404
    return jsonify(dict(rows[0]))


@app.post("/logout")
def logout():
    # Logout is a POST with a CSRF token, so other sites can't log users out.
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    print("=" * 70)
    print(" PATCHED training app: local sandbox only")
    print(f" Listening on http://{HOST}:{PORT}  (loopback only)")
    print("=" * 70)
    app.run(host=HOST, port=PORT, debug=False)
