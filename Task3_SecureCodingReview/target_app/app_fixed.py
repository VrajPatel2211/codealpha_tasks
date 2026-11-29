"""Remediated version of app_vulnerable.py. Each fix is labelled FIX-n and mapped
to a finding in FINDINGS.md."""
import json
import os
import re
import secrets
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, abort, jsonify, request
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
# FIX-1: secret comes from the environment, never from source control
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.environ.get("NOTES_DB", "notes.db")
UPLOAD_DIR = Path(os.environ.get("UPLOAD_DIR", "uploads")).resolve()
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def db():
    return sqlite3.connect(DB)


def init_db():
    c = db()
    c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE, pw TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, owner TEXT, body TEXT)")
    c.commit()


@app.route("/register", methods=["POST"])
def register():
    # FIX-2: salted, slow password hash (scrypt via werkzeug) instead of MD5
    pw_hash = generate_password_hash(request.form["password"])
    c = db()
    # FIX-3: parameterised query
    c.execute("INSERT INTO users(name, pw) VALUES (?, ?)", (request.form["name"], pw_hash))
    c.commit()
    return "registered"


@app.route("/login", methods=["POST"])
def login():
    row = db().execute("SELECT pw FROM users WHERE name = ?", (request.form["name"],)).fetchone()
    return "welcome" if row and check_password_hash(row[0], request.form["password"]) else "denied"


@app.route("/search")
def search():
    q = request.args.get("q", "")
    rows = db().execute("SELECT body FROM notes WHERE body LIKE ?", (f"%{q}%",)).fetchall()
    # FIX-4: escape all user-controlled output (no template-string concatenation)
    return "<h1>Results for " + str(escape(q)) + "</h1>" + "<br>".join(str(escape(r[0])) for r in rows)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    if not HOST_RE.match(host) or host.startswith("-"):
        abort(400, "invalid host")
    # FIX-5: argument list, no shell, validated input
    out = subprocess.run(["ping", "-c", "1", host], capture_output=True, timeout=5, check=False)
    return out.stdout


@app.route("/download")
def download():
    # FIX-6: resolve the path and make sure it stays inside UPLOAD_DIR
    target = (UPLOAD_DIR / request.args["file"]).resolve()
    if UPLOAD_DIR not in target.parents or not target.is_file():
        abort(404)
    return target.read_bytes()


@app.route("/restore", methods=["POST"])
def restore():
    # FIX-7: JSON instead of pickle - data cannot execute code
    try:
        return jsonify(json.loads(request.form["state"]))
    except ValueError:
        abort(400, "invalid state")


if __name__ == "__main__":
    init_db()
    # FIX-8: debug off, bind to localhost; use a real WSGI server (gunicorn) in production
    app.run(host="127.0.0.1", debug=False)
