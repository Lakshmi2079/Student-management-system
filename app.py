"""Student Management System - Flask + SQLite."""
import os
import secrets
import sqlite3

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = secrets.token_hex(32)
app.config["DATABASE"] = os.path.join(os.path.dirname(os.path.abspath(__file__)), "students.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS students (
    id INTEGER PRIMARY KEY,
    roll_no TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    branch TEXT NOT NULL,
    marks INTEGER NOT NULL CHECK (marks BETWEEN 0 AND 100)
);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.executescript(SCHEMA)
    return g.db


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db:
        db.close()


def has_admin():
    return get_db().execute("SELECT 1 FROM users").fetchone() is not None


@app.before_request
def protect():
    # Every form must send back the token stored in the session (CSRF protection)
    if request.method == "POST":
        token = session.get("token")
        if not token or request.form.get("token") != token:
            abort(400)
    session.setdefault("token", secrets.token_hex(16))
    if request.endpoint in ("login", "setup", "static"):
        return None
    if "user" not in session:
        return redirect(url_for("login"))
    return None


@app.route("/setup", methods=["GET", "POST"])
def setup():
    """First run only: create the admin account."""
    if has_admin():
        return redirect(url_for("login"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or len(password) < 6:
            flash("Enter a username and a password of at least 6 characters.")
        else:
            db = get_db()
            db.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                       (username, generate_password_hash(password)))
            db.commit()
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
    return render_template("login.html", title="Create admin account", button="Create")


@app.route("/login", methods=["GET", "POST"])
def login():
    if not has_admin():
        return redirect(url_for("setup"))
    if request.method == "POST":
        user = get_db().execute("SELECT * FROM users WHERE username = ?",
                                (request.form.get("username", "").strip(),)).fetchone()
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            session.clear()
            session["user"] = user["username"]
            return redirect(url_for("index"))
        flash("Wrong username or password.")
    return render_template("login.html", title="Login", button="Login")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def index():
    q = request.args.get("q", "").strip()
    like = f"%{q}%"
    students = get_db().execute(
        "SELECT * FROM students WHERE name LIKE ? OR roll_no LIKE ? ORDER BY roll_no",
        (like, like)).fetchall()
    return render_template("index.html", students=students, q=q)


def save_student(student_id=None):
    """Validate the form and insert or update. Returns True on success."""
    roll_no = request.form.get("roll_no", "").strip()
    name = request.form.get("name", "").strip()
    branch = request.form.get("branch", "").strip()
    try:
        marks = int(request.form.get("marks", ""))
    except ValueError:
        marks = -1
    if not (roll_no and name and branch and 0 <= marks <= 100):
        flash("Fill all fields. Marks must be a number from 0 to 100.")
        return False
    db = get_db()
    try:
        if student_id is None:
            db.execute("INSERT INTO students (roll_no, name, branch, marks) VALUES (?, ?, ?, ?)",
                       (roll_no, name, branch, marks))
        else:
            db.execute("UPDATE students SET roll_no = ?, name = ?, branch = ?, marks = ? WHERE id = ?",
                       (roll_no, name, branch, marks, student_id))
        db.commit()
    except sqlite3.IntegrityError:
        flash("This roll number already exists.")
        return False
    flash("Saved.")
    return True


@app.route("/add", methods=["GET", "POST"])
def add():
    if request.method == "POST" and save_student():
        return redirect(url_for("index"))
    return render_template("form.html", title="Add student", student=request.form)


@app.route("/edit/<int:student_id>", methods=["GET", "POST"])
def edit(student_id):
    student = get_db().execute("SELECT * FROM students WHERE id = ?", (student_id,)).fetchone()
    if student is None:
        abort(404)
    if request.method == "POST":
        if save_student(student_id):
            return redirect(url_for("index"))
        student = request.form
    return render_template("form.html", title="Edit student", student=student)


@app.route("/delete/<int:student_id>", methods=["POST"])
def delete(student_id):
    db = get_db()
    db.execute("DELETE FROM students WHERE id = ?", (student_id,))
    db.commit()
    flash("Deleted.")
    return redirect(url_for("index"))


@app.route("/report")
def report():
    db = get_db()
    summary = db.execute(
        "SELECT COUNT(*) AS total, ROUND(AVG(marks), 2) AS average, MAX(marks) AS highest, "
        "SUM(marks >= 35) AS passed FROM students").fetchone()
    branches = db.execute(
        "SELECT branch, COUNT(*) AS total, ROUND(AVG(marks), 2) AS average "
        "FROM students GROUP BY branch ORDER BY branch").fetchall()
    return render_template("report.html", summary=summary, branches=branches)


if __name__ == "__main__":
    app.run()
