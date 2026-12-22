# pytest tests for MediMind. Run them with:  pytest -q
# Every test gets its own empty database, so tests never affect each other.

import re
import sqlite3

import pytest
from werkzeug.security import generate_password_hash

from app import app, box, init_db, limiter

PASSWORD = "green-tiger-lake-2026"     # invented test password (15+ characters)


@pytest.fixture
def client(tmp_path, monkeypatch):
    # tests make their own accounts, so hide the demo passwords that .env gives
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("DEMO_PASSWORD", raising=False)
    app.config["DATABASE"] = str(tmp_path / "test.db")   # a fresh database file
    app.config["WTF_CSRF_ENABLED"] = True                 # all defences ON by default
    app.config["RBAC_ON"] = True
    limiter.enabled = True
    limiter.reset()                                       # forget earlier login tries
    init_db()
    db = sqlite3.connect(app.config["DATABASE"])
    for username, role in [("sara", "user"), ("ali", "user"), ("admin", "admin")]:
        db.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                   (username, generate_password_hash(PASSWORD), role))
    db.commit()
    db.close()
    return app.test_client()


# ---------- small helpers ----------
def token_from(client, url):
    # read the hidden csrf_token from a form page, like a real browser would
    page = client.get(url).data.decode()
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


def login(client, username, password=PASSWORD):
    token = token_from(client, "/login")
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": token})


def add_reminder(client, note="1 tablet after breakfast", time="08:00",
                 day="2030-01-15", medicine="Vitamin D 1000", daily=False):
    token = token_from(client, "/reminders/add")
    form = {"medicine": medicine, "remind_date": day, "remind_time": time,
            "dose_note": note, "csrf_token": token}
    if daily:
        form["repeat_daily"] = "on"                   # a ticked checkbox sends "on"
    return client.post("/reminders/add", data=form)


def taken_on(reminder_id):
    db = sqlite3.connect(app.config["DATABASE"])
    value = db.execute("SELECT taken_on FROM reminders WHERE id = ?", (reminder_id,)).fetchone()[0]
    db.close()
    return value


def reminder_count():
    db = sqlite3.connect(app.config["DATABASE"])
    count = db.execute("SELECT COUNT(*) FROM reminders").fetchone()[0]
    db.close()
    return count


# ---------- controls from our weeks ----------
def test_register_then_login_works(client):
    token = token_from(client, "/register")
    r = client.post("/register", data={"username": "hiwa", "password": PASSWORD,
                                       "csrf_token": token})
    assert r.status_code == 302                      # sent on to the login page
    r = login(client, "hiwa")
    assert r.status_code == 302
    assert client.get("/dashboard").status_code == 200


def test_password_is_stored_as_salted_slow_hash(client):
    token = token_from(client, "/register")         # register through the real route
    client.post("/register", data={"username": "rawa", "password": PASSWORD,
                                   "csrf_token": token})
    db = sqlite3.connect(app.config["DATABASE"])
    stored = db.execute("SELECT password_hash FROM users WHERE username = 'rawa'").fetchone()[0]
    db.close()
    assert stored.startswith("scrypt:")              # Week 6: scrypt, salted
    assert PASSWORD not in stored


def test_short_password_is_refused(client):
    token = token_from(client, "/register")
    r = client.post("/register", data={"username": "dana", "password": "short",
                                       "csrf_token": token})
    assert r.status_code == 400


def test_wrong_password_is_refused_with_one_message(client):
    r = login(client, "sara", "wrong-password-123456")
    assert r.status_code == 401
    assert b"Wrong username or password." in r.data
    r = login(client, "nobody", PASSWORD)           # unknown user: the SAME message
    assert b"Wrong username or password." in r.data


def test_sql_injection_in_login_does_not_work(client):
    r = login(client, "admin' --", "anything")
    assert r.status_code == 401                      # allowlist + ? placeholders


def test_dose_note_is_encrypted_in_the_database(client):
    login(client, "sara")
    add_reminder(client, note="2 tablets after lunch")
    db = sqlite3.connect(app.config["DATABASE"])
    stored = db.execute("SELECT dose_note FROM reminders").fetchone()[0]
    db.close()
    assert b"2 tablets" not in stored                # unreadable on disk
    assert box.decrypt(stored) == b"2 tablets after lunch"
    assert b"2 tablets after lunch" in client.get("/dashboard").data   # readable for the owner


def test_user_sees_only_their_own_reminders(client):
    login(client, "ali")
    add_reminder(client, note="ali secret dose")
    client.post("/logout", data={"csrf_token": token_from(client, "/dashboard")})
    login(client, "sara")
    assert b"ali secret dose" not in client.get("/dashboard").data


def test_user_cannot_edit_or_delete_someone_elses_reminder(client):
    login(client, "ali")
    add_reminder(client, note="ali secret dose")     # reminder 1 belongs to ali
    client.post("/logout", data={"csrf_token": token_from(client, "/dashboard")})
    login(client, "sara")
    r = client.get("/reminders/1/edit")
    assert r.status_code == 403
    assert b"ali secret dose" not in r.data
    token = token_from(client, "/dashboard")
    r = client.post("/reminders/1/delete", data={"csrf_token": token})
    assert r.status_code == 403
    assert reminder_count() == 1                     # still there


def test_bad_time_and_bad_note_are_refused(client):
    login(client, "sara")
    assert add_reminder(client, time="25:99").status_code == 400
    assert add_reminder(client, note="<script>alert(1)</script>").status_code == 400
    assert reminder_count() == 0


def test_bad_date_and_bad_medicine_are_refused(client):
    login(client, "sara")
    assert add_reminder(client, day="2030-02-31").status_code == 400   # no 31 February
    assert add_reminder(client, day="tomorrow").status_code == 400
    assert add_reminder(client, medicine="<script>x</script>").status_code == 400
    assert reminder_count() == 0


def test_user_can_type_their_own_medicine(client):
    login(client, "sara")
    r = add_reminder(client, medicine="Melatonin 3")       # not on the suggestion list
    assert r.status_code == 302
    page = client.get("/dashboard").data
    assert b"Melatonin 3" in page
    assert b"Tuesday 15 January 2030" in page              # the date is shown too


def test_mark_as_taken_and_undo(client):
    login(client, "sara")
    add_reminder(client)
    token = token_from(client, "/dashboard")
    assert client.post("/reminders/1/taken", data={"csrf_token": token}).status_code == 302
    assert taken_on(1) is not None                   # taken
    client.post("/reminders/1/taken", data={"csrf_token": token})
    assert taken_on(1) is None                       # clicked again: undone


def test_user_cannot_mark_someone_elses_reminder(client):
    login(client, "ali")
    add_reminder(client)                             # reminder 1 belongs to ali
    client.post("/logout", data={"csrf_token": token_from(client, "/dashboard")})
    login(client, "sara")
    token = token_from(client, "/dashboard")
    assert client.post("/reminders/1/taken", data={"csrf_token": token}).status_code == 403
    assert taken_on(1) is None


def test_daily_reminder_is_shown_today(client):
    login(client, "sara")
    add_reminder(client, day="2020-01-01", time="23:59", daily=True)   # started long ago
    page = client.get("/dashboard").data.decode()
    assert "Every day" in page
    assert "Today" in page and "Earlier" not in page    # repeats, so never "earlier"


def test_search_finds_only_matching_reminders(client):
    login(client, "sara")
    add_reminder(client, note="2 tablets after lunch")
    add_reminder(client, note="1 tablet before sleep")
    page = client.get("/dashboard?q=lunch").data       # notes are decrypted, then searched
    assert b"after lunch" in page
    assert b"before sleep" not in page


def test_change_password_needs_the_current_password(client):
    login(client, "sara")
    token = token_from(client, "/account/password")
    r = client.post("/account/password", data={"current_password": "wrong-password-123456",
                                               "new_password": "blue-river-stone-2027",
                                               "confirm_password": "blue-river-stone-2027",
                                               "csrf_token": token})
    assert r.status_code == 400
    client.post("/logout", data={"csrf_token": token_from(client, "/dashboard")})
    assert login(client, "sara").status_code == 302      # the old password still works


def test_change_password_works(client):
    login(client, "sara")
    token = token_from(client, "/account/password")
    r = client.post("/account/password", data={"current_password": PASSWORD,
                                               "new_password": "blue-river-stone-2027",
                                               "confirm_password": "blue-river-stone-2027",
                                               "csrf_token": token})
    assert r.status_code == 200
    client.post("/logout", data={"csrf_token": token_from(client, "/dashboard")})
    assert login(client, "sara").status_code == 401                          # old one: refused
    assert login(client, "sara", "blue-river-stone-2027").status_code == 302  # new one works


def test_pages_need_login(client):
    r = client.get("/dashboard")
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


def test_logout_ends_the_session(client):
    login(client, "sara")
    client.post("/logout", data={"csrf_token": token_from(client, "/dashboard")})
    assert client.get("/dashboard").status_code == 302


def test_session_cookie_is_protected(client):
    r = login(client, "sara")
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


def test_error_page_shows_no_details(client):
    assert app.debug is False                        # Week 4: debug off
    r = client.get("/no-such-page")
    assert r.status_code == 404
    assert b"Page not found." in r.data
    assert b"Traceback" not in r.data


# ---------- new concept 1: CSRF protection ----------
def test_csrf_off_forged_delete_works(client):
    login(client, "sara")
    add_reminder(client)
    app.config["WTF_CSRF_ENABLED"] = False           # defence OFF
    r = client.post("/reminders/1/delete")           # no token, like the attacker's page
    assert r.status_code == 302
    assert reminder_count() == 0                     # the attack worked


def test_csrf_on_forged_delete_is_blocked(client):
    login(client, "sara")
    add_reminder(client)
    r = client.post("/reminders/1/delete")           # defence ON, no token
    assert r.status_code == 400
    assert reminder_count() == 1                     # the attack was blocked


# ---------- new concept 2: rate limiting on login ----------
def test_rate_limit_off_allows_unlimited_guesses(client):
    limiter.enabled = False                          # defence OFF
    for i in range(10):
        assert login(client, "sara", f"guess-number-{i}-xyz").status_code == 401
    assert login(client, "sara").status_code == 302  # 11th try: guessed, logged in


def test_rate_limit_on_blocks_the_sixth_try(client):
    for i in range(5):
        assert login(client, "sara", f"guess-number-{i}-xyz").status_code == 401
    r = login(client, "sara")                        # 6th try, even with the RIGHT password
    assert r.status_code == 429
    assert b"Too many tries" in r.data


# ---------- new concept 3: role-based access control ----------
def test_rbac_off_normal_user_reaches_admin_page(client):
    app.config["RBAC_ON"] = False                    # defence OFF
    login(client, "sara")
    assert client.get("/admin/medicines").status_code == 200


def test_rbac_on_normal_user_is_refused(client):
    login(client, "sara")
    r = client.get("/admin/medicines")
    assert r.status_code == 403
    token = token_from(client, "/dashboard")
    r = client.post("/admin/medicines", data={"name": "Fake Pill", "csrf_token": token})
    assert r.status_code == 403


def test_rbac_on_admin_can_manage_medicines(client):
    login(client, "admin")
    assert client.get("/admin/medicines").status_code == 200
    token = token_from(client, "/admin/medicines")
    r = client.post("/admin/medicines", data={"name": "Vitamin E 400", "csrf_token": token})
    assert r.status_code == 302
    assert b"Vitamin E 400" in client.get("/admin/medicines").data


# Control 2 demo: this test fails on purpose, so GitHub must block the merge
def test_fails_on_purpose():
    assert 1 == 2
