from flask import Flask, render_template, request, redirect, url_for, session
import re
import secrets
import sqlite3
import bcrypt

app = Flask(__name__)

# Generate a random secret key for session management
# It's used to sign session cookies to prevent tampering
app.secret_key = secrets.token_hex(32)

def get_client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        # Use the first IP in the list
        return xff.split(",")[0].strip()
    return request.remote_addr or "Unknown"

def parse_ua(ua_string: str):
    """Parse User-Agent string into guessed OS and browser."""
    ua = ua_string or "Unknown"
    # Browser guess
    if "Edg/" in ua:
        browser = "Microsoft Edge"
    elif "OPR/" in ua or "Opera" in ua:
        browser = "Opera"
    elif "Chrome/" in ua and "Safari/" in ua:
        browser = "Google Chrome"
    elif "Safari/" in ua and "Chrome/" not in ua:
        browser = "Safari"
    elif "Firefox/" in ua:
        browser = "Firefox"
    else:
        browser = "Unknown"

    # OS guess
    if re.search(r"Windows NT 10\.0", ua):
        os = "Windows 10/11"
    elif "Windows" in ua:
        os = "Windows"
    elif "Mac OS X" in ua or "Macintosh" in ua:
        os = "macOS"
    elif "Android" in ua:
        os = "Android"
    elif "iPhone" in ua or "iPad" in ua or "iOS" in ua:
        os = "iOS/iPadOS"
    elif "Linux" in ua:
        os = "Linux"
    else:
        os = "Unknown"

    return os, browser

def verify_user(username, password):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    # A question marks protects from a SQL injection LMFAOOOOOO
    # In SQLite a ? is a parameterized query, meaning it treats the input as data, not code
    cursor.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()

    if row is None:
        return False

    stored_hash = row[0]
    return bcrypt.checkpw(password.encode("utf-8"), stored_hash)

@app.before_request
def ensure_attempts_counter():
    # Initialize attempts counter in session
    session.setdefault("login_attempts", 0)

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    show_passwordless = session.get("login_attempts", 0) >= 3

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if verify_user(username, password):
            session["user"] = username
            session["login_attempts"] = 0
            return redirect(url_for("dashboard"))
        else:
            session["login_attempts"] = session.get("login_attempts", 0) + 1
            error = "Invalid credentials."
            show_passwordless = session["login_attempts"] >= 3

    return render_template("login.html", error=error, show_passwordless=show_passwordless)

@app.route("/passwordless")
def passwordless():
    ip = get_client_ip()
    ua_string = request.headers.get("User-Agent", "Unknown")
    os, browser = parse_ua(ua_string)

    interesting_headers = {
        k: v for k, v in request.headers.items()
        if k in {"User-Agent", "Accept", "Accept-Language", "Accept-Encoding",
                 "Referer", "Origin", "X-Forwarded-For", "X-Real-IP", "Host"}
    }

    return render_template(
        "passwordless.html",
        ip=ip,
        ua=ua_string,
        os=os,
        browser=browser,
        headers=interesting_headers
    )

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=session["user"])

@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)
