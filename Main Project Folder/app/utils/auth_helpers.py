"""Authentication and session helpers."""
from __future__ import annotations

from datetime import datetime
from functools import wraps

from flask import redirect, request, session, url_for

from app.config import Config
from app.crypto.aes_engine import AESEngine
from app.crypto.key_manager import KeyManager
from app.crypto.rsa_engine import RSAEngine
from app.models.database import (
    AdminRepository,
    UserRepository,
)
from app.services.security_monitor import SecurityMonitor


def get_client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1")


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("auth.login"))
        if not AdminRepository.is_admin(session["user_id"]):
            return redirect(url_for("dashboard.index"))
        return f(*args, **kwargs)
    return decorated


def get_encryption_key() -> bytes | None:
    import base64
    key_b64 = session.get("enc_key")
    if not key_b64:
        return None
    return base64.b64decode(key_b64)


def register_user(username, email, password):
    if UserRepository.get_by_username(username):
        return False, "Username already exists"
    if UserRepository.get_by_email(email):
        return False, "Email already registered"

    salt = KeyManager.generate_salt()
    encryption_salt = KeyManager.generate_salt()
    password_hash = KeyManager.hash_password(password, salt)

    private_pem, public_pem = RSAEngine.generate_key_pair(Config.RSA_KEY_SIZE)
    enc_key = KeyManager.derive_encryption_key(password, encryption_salt)
    rsa_enc = AESEngine.encrypt(private_pem.decode("utf-8"), enc_key)

    user_id = UserRepository.create(
        username, email, password_hash,
        salt, encryption_salt,
        public_pem, rsa_enc["ciphertext"], rsa_enc["nonce"],
    )

    SecurityMonitor.log_activity(user_id, "REGISTER", f"New account: {username}", get_client_ip())
    return True, user_id


def authenticate_user(username, password):
    user = UserRepository.get_by_username(username)
    ip = get_client_ip()

    if not user:
        SecurityMonitor.log_security_event(None, "FAILED_LOGIN", "medium", f"Login attempt for unknown user: {username}", ip)
        return False, "Invalid username or password"

    if user.get("locked_until"):
        locked_until = datetime.fromisoformat(user["locked_until"])
        if datetime.utcnow() < locked_until:
            return False, f"Account locked. Try again after {locked_until.strftime('%H:%M UTC')}"

    salt = __import__("base64").b64decode(user["salt"])
    if not KeyManager.verify_password(password, salt, user["password_hash"]):
        attempts = UserRepository.increment_failed_attempts(user["id"])
        SecurityMonitor.handle_failed_login(
            user["id"], username, ip, attempts,
            Config.MAX_LOGIN_ATTEMPTS, Config.LOCKOUT_MINUTES,
        )
        if attempts >= Config.MAX_LOGIN_ATTEMPTS:
            UserRepository.lock_account(user["id"], Config.LOCKOUT_MINUTES)
            return False, "Account locked due to too many failed attempts"
        return False, "Invalid username or password"

    encryption_salt = __import__("base64").b64decode(user["encryption_salt"])
    enc_key = KeyManager.derive_encryption_key(password, encryption_salt)

    UserRepository.update_login(user["id"])
    SecurityMonitor.log_activity(user["id"], "LOGIN", "Successful login", ip, request.user_agent.string)

    return True, {"user": user, "enc_key": enc_key}


def setup_session(user, enc_key):
    import base64
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["enc_key"] = base64.b64encode(enc_key).decode("utf-8")
    session["is_admin"] = AdminRepository.is_admin(user["id"])
