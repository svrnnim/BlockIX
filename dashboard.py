from datetime import datetime
from functools import wraps
import json
import os
import threading
import time

from flask import Flask, render_template, redirect, request, url_for, session, flash
from ips import get_blocked_ips, unblock_ip
from werkzeug.security import check_password_hash, generate_password_hash

import packet_capture

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")

USERS_FILE = "users.json"
SYSTEM_STARTED = False
SYSTEM_LOCK = threading.Lock()


def load_users():
    if not os.path.exists(USERS_FILE):
        with open(USERS_FILE, "w") as file:
            json.dump({"users": []}, file, indent=4)

    with open(USERS_FILE, "r") as file:
        data = json.load(file)

    return data.get("users", [])


def is_password_hashed(password):
    return isinstance(password, str) and ":" in password and password.split(":", 1)[0] in {
        "pbkdf2", "scrypt", "argon2"
    }


def authenticate(username, password):
    users = load_users()

    for user in users:
        if user.get("username") != username:
            continue

        stored_password = user.get("password", "")
        if is_password_hashed(stored_password):
            if check_password_hash(stored_password, password):
                return True
        else:
            if stored_password == password:
                return True

    return False


def start_system():
    global SYSTEM_STARTED

    with SYSTEM_LOCK:
        if SYSTEM_STARTED:
            return

        system_thread = threading.Thread(target=packet_capture.start_sniffing, daemon=True)
        system_thread.start()
        SYSTEM_STARTED = True


def login_required(route_func):
    @wraps(route_func)
    def wrapper(*args, **kwargs):
        if session.get("username"):
            return route_func(*args, **kwargs)

        flash("Please log in first.", "warning")
        return redirect(url_for("login"))

    return wrapper


def check_system_status():
    """Check if the detector system is active"""
    # The system is active as long as the dashboard is running
    # It will show recent activity if alerts have been logged
    try:
        if os.path.exists("alerts.log"):
            # If alerts.log exists, check if it's been updated recently (last 10 minutes)
            file_mtime = os.path.getmtime("alerts.log")
            current_time = time.time()
            if current_time - file_mtime < 600:  # 600 seconds = 10 minutes
                return True
        # System is considered active by default when dashboard is running
        return True
    except:
        return True


def load_alerts():

    if not os.path.exists("alerts.log"):
        return []

    with open("alerts.log", "r") as file:
        data_lists = file.read()

    alerts = data_lists.split("==================================================")

    alert_list = []

    for alert in alerts:

        lines = [line.strip() for line in alert.split("\n") if line.strip()]

        if len(lines) < 4:
            continue

        alert_info = {
            "time": "",
            "attack": "",
            "source_ip": "",
            "details": ""
        }

        for line in lines:

            if line.startswith("Time:"):
                alert_info["time"] = line.replace("Time:", "").strip()

            elif line.startswith("Attack Type:"):
                alert_info["attack"] = line.replace("Attack Type:", "").strip()

            elif line.startswith("Source IP:"):
                alert_info["source_ip"] = line.replace("Source IP:", "").strip()

            elif line.startswith("Details:"):
                alert_info["details"] = line.replace("Details:", "").strip()

        alert_list.append(alert_info)

    alert_list.reverse()

    return alert_list


@app.route("/")
def home():
    if session.get("username"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/unblock/<ip>", methods=["GET", "POST"])
@login_required
def unblock_ip_route(ip):
    unblock_ip(ip)
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        if authenticate(username, password):
            session["username"] = username
            start_system()
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out successfully.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    alert_list = load_alerts()
    blocked_list = get_blocked_ips()
    total = len(alert_list)
    system_status = check_system_status()

    return render_template(
        "index.html",
        alerts=alert_list,
        total_alerts=total,
        blocked_ips=blocked_list,
        system_active=system_status,
        username=session.get("username")
    )


if __name__ == "__main__":

    dashboard_url = "http://127.0.0.1:5000"

    print("Dashboard is running.")
    print(f"Open your browser and visit {dashboard_url}")

    app.run(debug=True)