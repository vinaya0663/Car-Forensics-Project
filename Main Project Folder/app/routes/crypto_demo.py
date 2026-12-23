"""Cryptography demonstration and tools routes."""
import base64

from flask import Blueprint, jsonify, render_template, request, session

from app.crypto.aes_engine import AESEngine
from app.crypto.hash_engine import HashEngine
from app.crypto.password_intel import PasswordIntelligence
from app.crypto.rsa_engine import RSAEngine
from app.models.database import UserRepository
from app.utils.auth_helpers import get_encryption_key, login_required

crypto_bp = Blueprint("crypto", __name__, url_prefix="/crypto")


@crypto_bp.route("/")
@login_required
def index():
    return render_template("crypto/index.html")


@crypto_bp.route("/aes", methods=["GET", "POST"])
@login_required
def aes_demo():
    result = None
    if request.method == "POST":
        action = request.form.get("action")
        text = request.form.get("text", "")
        key_b64 = request.form.get("key", "")

        if action == "generate_key":
            key = AESEngine.generate_key()
            result = {"key": base64.b64encode(key).decode(), "action": "generate"}
        elif action == "encrypt" and text:
            key = base64.b64decode(key_b64) if key_b64 else AESEngine.generate_key()
            encrypted = AESEngine.encrypt(text, key)
            result = {
                "action": "encrypt",
                "plaintext": text,
                "ciphertext": encrypted["ciphertext"],
                "nonce": encrypted["nonce"],
                "key": base64.b64encode(key).decode(),
                "algorithm": "AES-256-GCM",
            }
        elif action == "decrypt":
            ciphertext = request.form.get("ciphertext", "")
            nonce = request.form.get("nonce", "")
            key = base64.b64decode(key_b64)
            try:
                plaintext = AESEngine.decrypt(ciphertext, nonce, key)
                result = {"action": "decrypt", "plaintext": plaintext, "success": True}
            except Exception as e:
                result = {"action": "decrypt", "error": str(e), "success": False}

    return render_template("crypto/aes.html", result=result)


@crypto_bp.route("/rsa", methods=["GET", "POST"])
@login_required
def rsa_demo():
    result = None
    user = UserRepository.get_by_id(session["user_id"])

    if request.method == "POST":
        action = request.form.get("action")
        if action == "generate":
            private_pem, public_pem = RSAEngine.generate_key_pair()
            result = {
                "action": "generate",
                "public_key": public_pem.decode(),
                "private_key": private_pem.decode(),
            }
        elif action == "hybrid":
            text = request.form.get("text", "")
            public_pem = user["rsa_public_key"].encode()
            encrypted = RSAEngine.hybrid_encrypt(text, public_pem)
            enc_key = get_encryption_key()
            private_enc = AESEngine.decrypt(user["rsa_private_key_enc"], user["rsa_key_nonce"], enc_key)
            decrypted = RSAEngine.hybrid_decrypt(encrypted, private_enc.encode())
            result = {
                "action": "hybrid",
                "plaintext": text,
                "encrypted": encrypted,
                "decrypted": decrypted,
                "verified": text == decrypted,
            }

    return render_template("crypto/rsa.html", result=result, has_keys=bool(user.get("rsa_public_key")))


@crypto_bp.route("/hash", methods=["GET", "POST"])
@login_required
def hash_demo():
    result = None
    if request.method == "POST":
        action = request.form.get("action")
        text = request.form.get("text", "")

        if action == "generate" and text:
            hash_value = HashEngine.sha256(text)
            result = {"action": "generate", "text": text, "hash": hash_value, "algorithm": "SHA-256"}
        elif action == "verify":
            original = request.form.get("original", "")
            stored_hash = request.form.get("hash", "")
            current_hash = HashEngine.sha256(original)
            valid = HashEngine.verify_integrity(original, stored_hash)
            result = {
                "action": "verify",
                "valid": valid,
                "original": original,
                "stored_hash": stored_hash,
                "computed_hash": current_hash,
                "tampered": not valid,
            }

    return render_template("crypto/hash.html", result=result)


@crypto_bp.route("/password-intel", methods=["GET", "POST"])
@login_required
def password_intel():
    analysis = None
    suggestion = None
    if request.method == "POST":
        action = request.form.get("action")
        if action == "analyze":
            password = request.form.get("password", "")
            analysis = PasswordIntelligence.analyze(password)
        elif action == "suggest":
            length = int(request.form.get("length", 16))
            suggestion = PasswordIntelligence.suggest_password(min(max(length, 12), 32))

    return render_template("crypto/password_intel.html", analysis=analysis, suggestion=suggestion)


@crypto_bp.route("/api/analyze-password", methods=["POST"])
@login_required
def api_analyze_password():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    return jsonify(PasswordIntelligence.analyze(password))
