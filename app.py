# MediMind: keep track of your own medicines, reminder times and dosage notes.
# Secure Software Development mini project - Omar Mohammed Fawzi & Zheen Maghdid (UKH)

import logging
import os
import re
import sqlite3
from datetime import date, datetime, timedelta
from functools import wraps

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# Week 5: secrets live in .env, never in the code
# ---------------------------------------------------------------------------
load_dotenv()
SECRET_KEY = os.environ.get("SECRET_KEY")   # signs the session cookie
DATA_KEY = os.environ.get("DATA_KEY")       # Fernet key for the dosage notes
if not SECRET_KEY or not DATA_KEY:
    raise SystemExit("Missing secrets: check your .env file")
box = Fernet(DATA_KEY)

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.logger.setLevel(logging.INFO)            # Week 4: show INFO lines too
app.config["DATABASE"] = os.environ.get("DATABASE", "medimind.db")

# ---------------------------------------------------------------------------
# Week 6: a secure session cookie
# ---------------------------------------------------------------------------
app.config["SESSION_COOKIE_HTTPONLY"] = True    # JavaScript cannot read the cookie
app.config["SESSION_COOKIE_SECURE"] = True      # only sent over HTTPS (or to localhost)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"   # not sent with most requests from other sites
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)  # short-lived


# ---------------------------------------------------------------------------
# The three NEW concepts. Each one has an ON/OFF switch in .env, for the demo:
# 0 = defence OFF (only to show the attack working), anything else = ON
# ---------------------------------------------------------------------------
def switch_is_on(name):
    # only an explicit 0 turns a defence off, so a typo keeps it ON
    return os.environ.get(name, "1") != "0"


# New concept 1: CSRF protection on every form (Flask-WTF)
app.config["WTF_CSRF_ENABLED"] = switch_is_on("CSRF_ON")
csrf = CSRFProtect(app)

# New concept 2: rate limiting on login (Flask-Limiter)
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")
limiter.enabled = switch_is_on("RATE_LIMIT_ON")

# New concept 3: role-based access control (admin vs user)
app.config["RBAC_ON"] = switch_is_on("RBAC_ON")

# ---------------------------------------------------------------------------
# Week 3: server-side allowlists. fullmatch = the WHOLE value must match.
# ---------------------------------------------------------------------------
USERNAME_RULE = r"[a-z0-9_]{3,20}"                 # small letters, digits, _
TIME_RULE = r"([01][0-9]|2[0-3]):[0-5][0-9]"        # HH:MM, 00:00 to 23:59
DATE_RULE = r"20[0-9]{2}-[0-9]{2}-[0-9]{2}"         # YYYY-MM-DD, e.g. 2026-12-20
NOTE_RULE = r"[A-Za-z0-9 .,()/-]{1,100}"            # short plain text
MEDICINE_RULE = r"[A-Za-z0-9 -]{2,40}"              # e.g. Vitamin D 1000


def is_real_date(text):
    # the rule checks the SHAPE, strptime checks the day really exists (no 2026-02-31)
    if not re.fullmatch(DATE_RULE, text):
        return False
    try:
        datetime.strptime(text, "%Y-%m-%d")
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Database (SQLite). Week 3: every query uses ? placeholders, never f-strings.
# ---------------------------------------------------------------------------
def get_db():
    # one connection per request, kept in g (Flask's per-request storage)
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row   # rows work like dictionaries: row["name"]
        g.db.execute("PRAGMA foreign_keys = ON")   # SQLite checks REFERENCES only when asked
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(app.config["DATABASE"])
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
        );
        CREATE TABLE IF NOT EXISTS medicines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL
        );
        CREATE TABLE IF NOT EXISTS reminders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            medicine TEXT NOT NULL,
            remind_date TEXT NOT NULL,
            remind_time TEXT NOT NULL,
            dose_note BLOB NOT NULL,
            repeat_daily INTEGER NOT NULL DEFAULT 0,
            taken_on TEXT
        );
    """)
    # a database made by an older version of the app gets the newer columns added
    columns = [column[1] for column in db.execute("PRAGMA table_info(reminders)")]
    if "repeat_daily" not in columns:
        db.execute("ALTER TABLE reminders ADD COLUMN repeat_daily INTEGER NOT NULL DEFAULT 0")
    if "taken_on" not in columns:
        db.execute("ALTER TABLE reminders ADD COLUMN taken_on TEXT")
    # The shared list of medicine SUGGESTIONS (users may also type their own)
    if db.execute("SELECT COUNT(*) FROM medicines").fetchone()[0] == 0:
        for name in ["Paracetamol 500", "Ibuprofen 200", "Ibuprofen 400", "Aspirin 75",
                     "Amoxicillin 250", "Amoxicillin 500", "Azithromycin 250", "Omeprazole 20",
                     "Metformin 500", "Atorvastatin 20", "Amlodipine 5", "Cetirizine 10",
                     "Loratadine 10", "Salbutamol inhaler", "Vitamin D 1000", "Vitamin C 500",
                     "Vitamin B12", "Folic Acid 400", "Iron 65", "Calcium 600",
                     "Magnesium 250", "Omega-3 1000"]:
            db.execute("INSERT INTO medicines (name) VALUES (?)", (name,))
    # Invented demo accounts, added only once and only if the demo passwords are in .env
    admin_password = os.environ.get("ADMIN_PASSWORD")
    demo_password = os.environ.get("DEMO_PASSWORD")
    empty = db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    if empty and admin_password and demo_password:
        users = [("admin", admin_password, "admin"),
                 ("sara", demo_password, "user"),
                 ("ali", demo_password, "user")]
        omar_password = os.environ.get("OMAR_PASSWORD")   # our own demo account
        if omar_password:
            users.append(("omar", omar_password, "user"))
        for username, password, role in users:
            db.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                       (username, generate_password_hash(password), role))
        today = date.today().isoformat()
        tomorrow = (date.today() + timedelta(days=1)).isoformat()
        demo_reminders = [(2, "Vitamin D 1000", today, "08:00", "1 tablet after breakfast", 1),
                          (2, "Paracetamol 500", today, "20:30", "2 tablets if headache, max 4 a day", 0),
                          (3, "Amoxicillin 250", tomorrow, "09:00", "1 capsule with water, 7 days", 1)]
        for user_id, medicine, remind_date, remind_time, note, daily in demo_reminders:
            db.execute("INSERT INTO reminders"
                       " (user_id, medicine, remind_date, remind_time, dose_note, repeat_daily)"
                       " VALUES (?, ?, ?, ?, ?, ?)",
                       (user_id, medicine, remind_date, remind_time,
                        box.encrypt(note.encode()), daily))
    db.commit()
    db.close()


# ---------------------------------------------------------------------------
# Who is logged in? (Week 6: the session only holds the user's id)
# ---------------------------------------------------------------------------
def current_user():
    user_id = session.get("user_id")
    if user_id is None:
        return None
    return get_db().execute("SELECT id, username, role FROM users WHERE id = ?",
                            (user_id,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            return redirect(url_for("login"))
        # New concept 3: only the admin role may open admin pages
        if app.config["RBAC_ON"] and user["role"] != "admin":
            app.logger.warning("DENIED: user %s tried to open an admin page", user["id"])
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@app.context_processor
def add_user_to_templates():
    # every template can use {{ user }} for the menu
    try:
        return {"user": current_user()}
    except sqlite3.Error:
        return {"user": None}   # the error page still works if the database is broken


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def home():
    if current_user():
        return redirect(url_for("dashboard"))
    return render_template("home.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if not re.fullmatch(USERNAME_RULE, username):
            return render_template("register.html",
                                   error="Username: 3-20 small letters, digits or _."), 400
        # Week 6 (NIST 2025): password is the only factor, so at least 15 characters
        if not 15 <= len(password) <= 64:
            return render_template("register.html",
                                   error="Password: 15 to 64 characters."), 400
        try:
            get_db().execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                             (username, generate_password_hash(password)))  # salted scrypt
            get_db().commit()
        except sqlite3.IntegrityError:
            return render_template("register.html", error="That username is taken."), 400
        app.logger.info("New user registered: %s", username)   # validated, safe to log
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])   # New concept 2: 5 tries a minute
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user = None
        if re.fullmatch(USERNAME_RULE, username):
            user = get_db().execute("SELECT id, password_hash FROM users WHERE username = ?",
                                    (username,)).fetchone()
        if user is None or not check_password_hash(user["password_hash"], password):
            app.logger.warning("LOGIN FAILED")   # the event, not what was typed
            # the same message for both cases: no hint which usernames exist
            return render_template("login.html", error="Wrong username or password."), 401
        session.clear()               # Week 6: a fresh session at every login
        session.permanent = True      # use the 30-minute lifetime
        session["user_id"] = user["id"]
        app.logger.info("LOGIN OK: user %s", user["id"])
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()                   # Week 6: cleared at logout
    return redirect(url_for("login"))


def day_label(day):
    # "Today", "Tomorrow", "Yesterday" or a full date like "Monday 21 December 2026"
    difference = (day - date.today()).days
    if difference == 0:
        return "Today"
    if difference == 1:
        return "Tomorrow"
    if difference == -1:
        return "Yesterday"
    return day.strftime("%A %d %B %Y")


def greeting():
    hour = datetime.now().hour
    if hour < 12:
        return "Good morning"
    if hour < 18:
        return "Good afternoon"
    return "Good evening"


def reminder_details(row, now):
    # turns one database row into what the dashboard shows
    start = datetime.strptime(row["remind_date"] + " " + row["remind_time"], "%Y-%m-%d %H:%M")
    daily = row["repeat_daily"] == 1
    if daily:
        # a daily reminder is shown on today (or on its first day, if that is later)
        when = datetime.combine(max(start.date(), now.date()), start.time())
        taken = row["taken_on"] == when.date().isoformat()     # taken THIS day?
        next_due = when if when >= now and not taken else when + timedelta(days=1)
    else:
        when = start
        taken = row["taken_on"] is not None
        next_due = when if when >= now and not taken else None
    return {"id": row["id"],
            "medicine": row["medicine"],
            "time": row["remind_time"],
            "when": when,
            "day": day_label(when.date()),
            "daily": daily,
            "taken": taken,
            "late": when < now and not taken,
            "next_due": next_due,
            "note": box.decrypt(row["dose_note"]).decode()}   # Week 5: decrypt for the owner


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    # Week 2/7 idea: each user sees ONLY their own rows (WHERE user_id = ?)
    rows = get_db().execute(
        "SELECT id, medicine, remind_date, remind_time, dose_note, repeat_daily, taken_on"
        " FROM reminders WHERE user_id = ?", (user["id"],)).fetchall()
    now = datetime.now()
    reminders = sorted((reminder_details(row, now) for row in rows), key=lambda r: r["when"])

    # search: the notes are encrypted in the database, so we search after decrypting them
    search = request.args.get("q", "").strip()[:40]
    if search:
        word = search.lower()
        reminders = [r for r in reminders
                     if word in r["medicine"].lower() or word in r["note"].lower()]

    # today and later are grouped by day; older one-time reminders go to "Earlier"
    days, earlier = [], []
    for r in reminders:
        if r["when"].date() < now.date():
            earlier.append(r)
        elif days and days[-1]["label"] == r["day"]:
            days[-1]["reminders"].append(r)
        else:
            days.append({"label": r["day"], "reminders": [r]})

    coming = [r for r in reminders if r["next_due"] is not None]
    next_dose = min(coming, key=lambda r: r["next_due"]) if coming else None
    return render_template("dashboard.html", days=days, earlier=earlier, search=search,
                           next_dose=next_dose,
                           next_day=day_label(next_dose["next_due"].date()) if next_dose else "",
                           left_today=sum(1 for r in reminders
                                          if r["day"] == "Today" and not r["taken"]),
                           total=len(rows), shown=len(reminders), greeting=greeting(),
                           today=date.today().strftime("%A %d %B %Y"))


def all_medicines():
    return get_db().execute("SELECT id, name FROM medicines ORDER BY name").fetchall()


def typed_values():
    # what the user typed, so a refused form is shown again with their values
    return {"medicine": request.form.get("medicine", ""),
            "date": request.form.get("remind_date", ""),
            "time": request.form.get("remind_time", ""),
            "note": request.form.get("dose_note", ""),
            "daily": request.form.get("repeat_daily") == "on"}


def check_reminder_form():
    # returns (values, None) when the form is valid, or (None, error message)
    medicine = request.form.get("medicine", "").strip()
    remind_date = request.form.get("remind_date", "")
    remind_time = request.form.get("remind_time", "")
    note = request.form.get("dose_note", "")
    # the list only SUGGESTS medicines, so whatever is typed is checked here
    if not re.fullmatch(MEDICINE_RULE, medicine):
        return None, "Medicine: 2-40 letters, digits, spaces or - only."
    if not is_real_date(remind_date):
        return None, "Choose a real date, like 2026-12-20."
    if not re.fullmatch(TIME_RULE, remind_time):
        return None, "Time must look like 08:30."
    if not re.fullmatch(NOTE_RULE, note):
        return None, "Dosage note: 1-100 letters, digits, spaces and . , ( ) / - only."
    daily = 1 if request.form.get("repeat_daily") == "on" else 0   # a checkbox: on or missing
    return (medicine, remind_date, remind_time, note, daily), None


def show_form(title, current=None, error=None):
    status = 400 if error else 200
    return render_template("reminder_form.html", medicines=all_medicines(), title=title,
                           current=current, error=error,
                           today=date.today().isoformat()), status


def get_own_reminder(reminder_id):
    # Authorization: does this reminder belong to the logged-in user?
    user = current_user()
    row = get_db().execute("SELECT * FROM reminders WHERE id = ?", (reminder_id,)).fetchone()
    if row is None:
        abort(404)
    if row["user_id"] != user["id"]:
        app.logger.warning("DENIED: user %s asked for reminder %s", user["id"], reminder_id)
        abort(403)
    return row


@app.route("/reminders/add", methods=["GET", "POST"])
@login_required
def add_reminder():
    if request.method == "POST":
        values, error = check_reminder_form()
        if error:
            return show_form("Add a reminder", typed_values(), error)
        medicine, remind_date, remind_time, note, daily = values
        get_db().execute("INSERT INTO reminders"
                         " (user_id, medicine, remind_date, remind_time, dose_note, repeat_daily)"
                         " VALUES (?, ?, ?, ?, ?, ?)",
                         (current_user()["id"], medicine, remind_date, remind_time,
                          box.encrypt(note.encode()), daily))   # Week 5: encrypted at rest
        get_db().commit()
        app.logger.info("Reminder added by user %s", current_user()["id"])
        return redirect(url_for("dashboard"))
    return show_form("Add a reminder")


@app.route("/reminders/<int(min=1, max=999999):reminder_id>/edit", methods=["GET", "POST"])
@login_required
def edit_reminder(reminder_id):
    row = get_own_reminder(reminder_id)
    if request.method == "POST":
        values, error = check_reminder_form()
        if error:
            return show_form("Edit reminder", typed_values(), error)
        medicine, remind_date, remind_time, note, daily = values
        get_db().execute("UPDATE reminders SET medicine = ?, remind_date = ?, remind_time = ?,"
                         " dose_note = ?, repeat_daily = ? WHERE id = ? AND user_id = ?",
                         (medicine, remind_date, remind_time, box.encrypt(note.encode()),
                          daily, reminder_id, current_user()["id"]))
        get_db().commit()
        app.logger.info("Reminder %s edited", reminder_id)
        return redirect(url_for("dashboard"))
    current = {"medicine": row["medicine"],
               "date": row["remind_date"],
               "time": row["remind_time"],
               "note": box.decrypt(row["dose_note"]).decode(),
               "daily": row["repeat_daily"] == 1}
    return show_form("Edit reminder", current)


@app.route("/reminders/<int(min=1, max=999999):reminder_id>/delete", methods=["POST"])
@login_required
def delete_reminder(reminder_id):
    get_own_reminder(reminder_id)
    get_db().execute("DELETE FROM reminders WHERE id = ? AND user_id = ?",
                     (reminder_id, current_user()["id"]))
    get_db().commit()
    app.logger.info("Reminder %s deleted", reminder_id)
    return redirect(url_for("dashboard"))


@app.route("/reminders/<int(min=1, max=999999):reminder_id>/taken", methods=["POST"])
@login_required
def toggle_taken(reminder_id):
    row = get_own_reminder(reminder_id)          # the same ownership check as edit/delete
    today = date.today().isoformat()
    if row["repeat_daily"] == 1:
        already_taken = row["taken_on"] == today  # daily: taken today?
    else:
        already_taken = row["taken_on"] is not None
    # click once: taken today. Click again: undo.
    get_db().execute("UPDATE reminders SET taken_on = ? WHERE id = ? AND user_id = ?",
                     (None if already_taken else today, reminder_id, current_user()["id"]))
    get_db().commit()
    return redirect(url_for("dashboard"))


@app.route("/account/password", methods=["GET", "POST"])
@login_required
@limiter.limit("5 per minute", methods=["POST"])   # guessing the current password is limited too
def change_password():
    if request.method == "POST":
        user = current_user()
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        stored = get_db().execute("SELECT password_hash FROM users WHERE id = ?",
                                  (user["id"],)).fetchone()["password_hash"]
        error = None
        if not check_password_hash(stored, current_password):
            error = "Your current password is wrong."
        elif not 15 <= len(new_password) <= 64:
            error = "New password: 15 to 64 characters."
        elif new_password != request.form.get("confirm_password", ""):
            error = "The two new passwords are not the same."
        if error:
            app.logger.warning("PASSWORD CHANGE FAILED: user %s", user["id"])
            return render_template("password.html", error=error), 400
        get_db().execute("UPDATE users SET password_hash = ? WHERE id = ?",
                         (generate_password_hash(new_password), user["id"]))
        get_db().commit()
        session.clear()                    # Week 6: a fresh session after a password change
        session.permanent = True
        session["user_id"] = user["id"]
        app.logger.info("PASSWORD CHANGED: user %s", user["id"])
        return render_template("password.html", done=True)
    return render_template("password.html")


@app.route("/admin/medicines", methods=["GET", "POST"])
@admin_required
def admin_medicines():
    error = None
    if request.method == "POST":
        name = request.form.get("name", "")
        if not re.fullmatch(MEDICINE_RULE, name):
            error = "Name: 2-40 letters, digits, spaces or -."
        else:
            try:
                get_db().execute("INSERT INTO medicines (name) VALUES (?)", (name,))
                get_db().commit()
                app.logger.info("ADMIN: user %s added a medicine", current_user()["id"])
                return redirect(url_for("admin_medicines"))
            except sqlite3.IntegrityError:
                error = "That medicine is already on the list."
    status = 400 if error else 200
    return render_template("admin.html", medicines=all_medicines(), error=error), status


@app.route("/admin/medicines/<int(min=1, max=999999):medicine_id>/delete", methods=["POST"])
@admin_required
def admin_delete_medicine(medicine_id):
    # the list only holds suggestions, so deleting one never changes anyone's reminders
    get_db().execute("DELETE FROM medicines WHERE id = ?", (medicine_id,))
    get_db().commit()
    app.logger.info("ADMIN: user %s deleted medicine %s", current_user()["id"], medicine_id)
    return redirect(url_for("admin_medicines"))


# ---------------------------------------------------------------------------
# Week 4: ONE error page for everything. Never show str(e) or a traceback.
# ---------------------------------------------------------------------------
ERROR_MESSAGES = {
    400: "Your request was not valid.",
    403: "You are not allowed to see this page.",
    404: "Page not found.",
    405: "That action is not allowed here.",
    413: "What you sent is too large.",
    429: "Too many tries. Please wait a minute and try again.",
    500: "Something went wrong.",
}


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(429)
@app.errorhandler(500)
def show_error(e):
    code = getattr(e, "code", 500)
    return render_template("error.html", code=code, message=ERROR_MESSAGES[code]), code


@app.errorhandler(CSRFError)
def csrf_failed(e):
    app.logger.warning("CSRF token missing or wrong on %s", request.path)
    return render_template("error.html", code=400,
                           message="This form is not valid. Go back, reload and try again."), 400


if __name__ == "__main__":
    init_db()
    # Week 4: debug is OFF, written out so nothing can switch it on by accident.
    # HOST is 127.0.0.1 on a laptop; the Dockerfile sets it to 0.0.0.0.
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=5000, debug=False)
