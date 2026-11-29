"""Each test attacks the vulnerable app (exploit succeeds) and the fixed app (exploit blocked)."""
import base64, os, pickle, sqlite3, sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "target_app"))
import app_vulnerable, app_fixed  # noqa: E402


@pytest.fixture
def vuln(tmp_path, monkeypatch):
    monkeypatch.setattr(app_vulnerable, "DB", str(tmp_path / "v.db"))
    (tmp_path / "uploads").mkdir(exist_ok=True)
    (tmp_path / "uploads" / "public.txt").write_text("public")
    (tmp_path / "secret.txt").write_text("TOP-SECRET")
    monkeypatch.setattr(app_vulnerable, "UPLOAD_DIR", str(tmp_path / "uploads"))
    app_vulnerable.init_db()
    return app_vulnerable.app.test_client(), tmp_path


@pytest.fixture
def fixed(tmp_path, monkeypatch):
    monkeypatch.setattr(app_fixed, "DB", str(tmp_path / "f.db"))
    (tmp_path / "uploads").mkdir(exist_ok=True)
    (tmp_path / "uploads" / "public.txt").write_text("public")
    (tmp_path / "secret.txt").write_text("TOP-SECRET")
    monkeypatch.setattr(app_fixed, "UPLOAD_DIR", (tmp_path / "uploads").resolve())
    app_fixed.init_db()
    return app_fixed.app.test_client(), tmp_path


def body(r):
    return r.get_data(as_text=True)


# F1 SQL injection -----------------------------------------------------------
def test_sqli_login_bypass_vulnerable(vuln):
    c, _ = vuln
    c.post("/register", data={"name": "alice", "password": "correct horse"})
    r = c.post("/login", data={"name": "alice' --", "password": "wrong"})
    assert body(r) == "welcome"            # logged in as alice without her password


def test_sqli_login_bypass_fixed(fixed):
    c, _ = fixed
    c.post("/register", data={"name": "alice", "password": "correct horse"})
    assert body(c.post("/login", data={"name": "alice' --", "password": "wrong"})) == "denied"
    assert body(c.post("/login", data={"name": "alice", "password": "correct horse"})) == "welcome"


# F2 weak password hashing ---------------------------------------------------
def test_password_hash_strength(vuln, fixed):
    cv, tv = vuln
    cf, tf = fixed
    cv.post("/register", data={"name": "bob", "password": "hunter2"})
    cf.post("/register", data={"name": "bob", "password": "hunter2"})
    v = sqlite3.connect(tv / "v.db").execute("select pw from users").fetchone()[0]
    f = sqlite3.connect(tf / "f.db").execute("select pw from users").fetchone()[0]
    assert v == "2ab96390c7dbe3439de74d0c9b0b1767"      # unsalted MD5 of "hunter2": crackable instantly
    assert f != v and f.startswith(("scrypt:", "pbkdf2:"))


# F3 XSS / template injection ------------------------------------------------
def test_ssti_xss_vulnerable(vuln):
    c, _ = vuln
    assert "49" in body(c.get("/search?q={{7*7}}"))                          # server-side template injection
    assert "<script>alert(1)</script>" in body(c.get("/search?q=<script>alert(1)</script>"))


def test_ssti_xss_fixed(fixed):
    c, _ = fixed
    out = body(c.get("/search?q={{7*7}}"))
    assert "{{7*7}}" in out and "49" not in out
    assert "<script>" not in body(c.get("/search?q=<script>alert(1)</script>"))


# F4 OS command injection ----------------------------------------------------
def test_command_injection_vulnerable(vuln):
    c, _ = vuln
    assert "INJECTED" in body(c.get("/ping?host=127.0.0.1;echo+INJECTED"))


def test_command_injection_fixed(fixed):
    c, _ = fixed
    r = c.get("/ping?host=127.0.0.1;echo+INJECTED")
    assert r.status_code == 400 and "INJECTED" not in body(r)
    assert c.get("/ping?host=-f").status_code == 400                         # option injection too


# F5 path traversal ----------------------------------------------------------
def test_path_traversal_vulnerable(vuln):
    c, _ = vuln
    assert body(c.get("/download?file=../secret.txt")) == "TOP-SECRET"


def test_path_traversal_fixed(fixed):
    c, _ = fixed
    assert c.get("/download?file=../secret.txt").status_code == 404
    assert body(c.get("/download?file=public.txt")) == "public"


# F6 insecure deserialisation ------------------------------------------------
class _Evil:
    def __reduce__(self):                    # attacker-chosen callable runs during loads()
        return (os.getpid, ())


def test_pickle_rce_vulnerable(vuln):
    c, _ = vuln
    payload = base64.b64encode(pickle.dumps(_Evil())).decode()
    assert body(c.post("/restore", data={"state": payload})) == str(os.getpid())


def test_pickle_rce_fixed(fixed):
    c, _ = fixed
    payload = base64.b64encode(pickle.dumps(_Evil())).decode()
    assert c.post("/restore", data={"state": payload}).status_code == 400
    assert c.post("/restore", data={"state": '{"theme": "dark"}'}).get_json() == {"theme": "dark"}


# F7 / F8 configuration ------------------------------------------------------
def test_no_hardcoded_secret_or_debug_in_fixed():
    src = Path(app_fixed.__file__).read_text()
    assert "supersecret" not in src and "debug=True" not in src and "0.0.0.0" not in src
    assert "supersecret123" == app_vulnerable.app.secret_key
