"""Sample 'user notes' Flask app that is DELIBERATELY INSECURE.
It is the audit target for the CodeAlpha secure-coding review. Never deploy it."""
import hashlib
import os
import pickle
import sqlite3
import subprocess
import base64

from flask import Flask, request, render_template_string

app = Flask(__name__)
app.secret_key = "supersecret123"                      # hard-coded secret
DB = "notes.db"
UPLOAD_DIR = "uploads"


def db():
    return sqlite3.connect(DB)


def init_db():
    c = db()
    c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, pw TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, owner TEXT, body TEXT)")
    c.commit()


@app.route("/register", methods=["POST"])
def register():
    pw_hash = hashlib.md5(request.form["password"].encode()).hexdigest()   # weak hash, no salt
    c = db()
    c.execute("INSERT INTO users(name, pw) VALUES ('%s', '%s')" % (request.form["name"], pw_hash))
    c.commit()
    return "registered"


@app.route("/login", methods=["POST"])
def login():
    name, pw = request.form["name"], request.form["password"]
    pw_hash = hashlib.md5(pw.encode()).hexdigest()
    row = db().execute(
        f"SELECT id FROM users WHERE name = '{name}' AND pw = '{pw_hash}'"   # SQL injection
    ).fetchone()
    return "welcome" if row else "denied"


@app.route("/search")
def search():
    q = request.args.get("q", "")
    rows = db().execute(f"SELECT body FROM notes WHERE body LIKE '%{q}%'").fetchall()  # SQL injection
    # reflected XSS: user input is concatenated into a template string
    return render_template_string("<h1>Results for " + q + "</h1>" + "<br>".join(r[0] for r in rows))


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.check_output("ping -c 1 " + host, shell=True)          # command injection


@app.route("/download")
def download():
    name = request.args["file"]
    with open(os.path.join(UPLOAD_DIR, name), "rb") as f:                    # path traversal
        return f.read()


@app.route("/restore", methods=["POST"])
def restore():
    data = base64.b64decode(request.form["state"])
    return str(pickle.loads(data))                                            # insecure deserialization


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", debug=True)                                       # debugger exposed on all interfaces
