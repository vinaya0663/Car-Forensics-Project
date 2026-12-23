"""Authentication routes."""
from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for

from app.crypto.password_intel import PasswordIntelligence
from app.services.security_monitor import SecurityMonitor
from app.utils.auth_helpers import authenticate_user, get_client_ip, register_user, setup_session

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard.index"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please enter username and password.", "danger")
            return render_template("auth/login.html")

        success, result = authenticate_user(username, password)
        if success:
            setup_session(result["user"], result["enc_key"])
            flash(f"Welcome back, {username}!", "success")
            return redirect(url_for("dashboard.index"))

        flash(result, "danger")

    return render_template("auth/login.html")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not all([username, email, password, confirm]):
            flash("All fields are required.", "danger")
            return render_template("auth/register.html")

        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("auth/register.html")

        analysis = PasswordIntelligence.analyze(password)
        if analysis["score"] < 40:
            flash("Password is too weak. Please choose a stronger password.", "danger")
            return render_template("auth/register.html", password_analysis=analysis)

        success, result = register_user(username, email, password)
        if success:
            flash("Registration successful! Please login.", "success")
            return redirect(url_for("auth.login"))

        flash(result, "danger")

    return render_template("auth/register.html")


@auth_bp.route("/api/analyze-password", methods=["POST"])
def public_analyze_password():
    """Public endpoint for password strength during registration."""
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    return jsonify(PasswordIntelligence.analyze(password))


@auth_bp.route("/logout")
def logout():
    user_id = session.get("user_id")
    if user_id:
        SecurityMonitor.log_activity(user_id, "LOGOUT", "User logged out", get_client_ip())
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for("auth.login"))
