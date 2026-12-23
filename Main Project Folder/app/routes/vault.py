"""Credential vault routes."""
from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from app.models.database import CredentialRepository
from app.services.security_monitor import SecurityMonitor
from app.utils.auth_helpers import get_client_ip, get_encryption_key, login_required
from app.utils.vault_helpers import decrypt_credential, encrypt_credential

vault_bp = Blueprint("vault", __name__, url_prefix="/vault")

CATEGORIES = ["General", "Social Media", "Banking", "Email", "Work", "Shopping", "Development", "Other"]


@vault_bp.route("/")
@login_required
def index():
    search = request.args.get("search", "")
    category = request.args.get("category", "")
    enc_key = get_encryption_key()
    raw_creds = CredentialRepository.get_by_user(session["user_id"], search, category)
    credentials = []
    for cred in raw_creds:
        decrypted = decrypt_credential(cred, enc_key)
        credentials.append(decrypted)
    return render_template(
        "vault/index.html",
        credentials=credentials,
        categories=CATEGORIES,
        search=search,
        selected_category=category,
    )


@vault_bp.route("/add", methods=["GET", "POST"])
@login_required
def add():
    if request.method == "POST":
        enc_key = get_encryption_key()
        title = request.form.get("title", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        url = request.form.get("url", "").strip()
        category = request.form.get("category", "General")
        notes = request.form.get("notes", "").strip()

        if not title or not password:
            flash("Title and password are required.", "danger")
            return render_template("vault/add.html", categories=CATEGORIES)

        encrypted = encrypt_credential(title, username, password, url, category, notes, enc_key)
        CredentialRepository.create(
            session["user_id"],
            encrypted["title"],
            encrypted["username_enc"],
            encrypted["password_enc"],
            encrypted["url"],
            encrypted["category"],
            encrypted["notes_enc"],
            encrypted["nonce"],
            encrypted["integrity_hash"],
        )
        SecurityMonitor.log_activity(session["user_id"], "CREDENTIAL_ADD", f"Added: {title}", get_client_ip())
        flash("Credential encrypted and stored securely.", "success")
        return redirect(url_for("vault.index"))

    return render_template("vault/add.html", categories=CATEGORIES)


@vault_bp.route("/edit/<int:cred_id>", methods=["GET", "POST"])
@login_required
def edit(cred_id):
    enc_key = get_encryption_key()
    cred = CredentialRepository.get_by_id(cred_id, session["user_id"])
    if not cred:
        flash("Credential not found.", "danger")
        return redirect(url_for("vault.index"))

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        url = request.form.get("url", "").strip()
        category = request.form.get("category", "General")
        notes = request.form.get("notes", "").strip()

        if not title or not password:
            flash("Title and password are required.", "danger")
            return render_template("vault/edit.html", credential=decrypt_credential(cred, enc_key), categories=CATEGORIES)

        encrypted = encrypt_credential(title, username, password, url, category, notes, enc_key)
        CredentialRepository.update(
            cred_id, session["user_id"],
            encrypted["title"], encrypted["username_enc"], encrypted["password_enc"],
            encrypted["url"], encrypted["category"], encrypted["notes_enc"],
            encrypted["nonce"], encrypted["integrity_hash"],
        )
        SecurityMonitor.log_activity(session["user_id"], "CREDENTIAL_EDIT", f"Updated: {title}", get_client_ip())
        flash("Credential updated successfully.", "success")
        return redirect(url_for("vault.index"))

    return render_template("vault/edit.html", credential=decrypt_credential(cred, enc_key), categories=CATEGORIES)


@vault_bp.route("/delete/<int:cred_id>", methods=["POST"])
@login_required
def delete(cred_id):
    cred = CredentialRepository.get_by_id(cred_id, session["user_id"])
    if cred:
        CredentialRepository.delete(cred_id, session["user_id"])
        SecurityMonitor.log_activity(session["user_id"], "CREDENTIAL_DELETE", f"Deleted: {cred['title']}", get_client_ip())
        flash("Credential deleted.", "info")
    return redirect(url_for("vault.index"))


@vault_bp.route("/view/<int:cred_id>")
@login_required
def view(cred_id):
    enc_key = get_encryption_key()
    cred = CredentialRepository.get_by_id(cred_id, session["user_id"])
    if not cred:
        flash("Credential not found.", "danger")
        return redirect(url_for("vault.index"))
    SecurityMonitor.log_activity(session["user_id"], "CREDENTIAL_VIEW", f"Viewed: {cred['title']}", get_client_ip())
    return render_template("vault/view.html", credential=decrypt_credential(cred, enc_key))
