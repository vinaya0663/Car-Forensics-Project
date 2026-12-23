"""Backup and recovery routes."""
import json

from flask import Blueprint, flash, redirect, render_template, request, session, url_for, Response

from app.models.database import BackupRepository
from app.services.backup_service import BackupService
from app.services.security_monitor import SecurityMonitor
from app.utils.auth_helpers import get_client_ip, get_encryption_key, login_required

backup_bp = Blueprint("backup", __name__, url_prefix="/backup")


@backup_bp.route("/")
@login_required
def index():
    backups = BackupRepository.get_by_user(session["user_id"])
    return render_template("backup/index.html", backups=backups)


@backup_bp.route("/create", methods=["POST"])
@login_required
def create():
    enc_key = get_encryption_key()
    result = BackupService.create_backup(session["user_id"], enc_key)
    SecurityMonitor.log_activity(
        session["user_id"], "BACKUP_CREATE",
        f"Created backup: {result['filename']} ({result['record_count']} records)",
        get_client_ip(),
    )
    flash(f"Encrypted backup created: {result['filename']} ({result['record_count']} credentials)", "success")
    return redirect(url_for("backup.index"))


@backup_bp.route("/export/<int:backup_id>")
@login_required
def export(backup_id):
    enc_key = get_encryption_key()
    data = BackupService.export_backup(backup_id, session["user_id"], enc_key)
    if not data:
        flash("Backup not found.", "danger")
        return redirect(url_for("backup.index"))

    SecurityMonitor.log_activity(session["user_id"], "BACKUP_EXPORT", f"Exported: {data['filename']}", get_client_ip())
    export_json = json.dumps(data, indent=2)
    return Response(
        export_json,
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={data['filename']}.json"},
    )


@backup_bp.route("/restore", methods=["GET", "POST"])
@login_required
def restore():
    if request.method == "POST":
        enc_key = get_encryption_key()
        ciphertext = request.form.get("ciphertext", "")
        nonce = request.form.get("nonce", "")

        if not ciphertext or not nonce:
            flash("Ciphertext and nonce are required.", "danger")
            return render_template("backup/restore.html")

        try:
            result = BackupService.restore_backup(session["user_id"], ciphertext, nonce, enc_key)
            SecurityMonitor.log_activity(
                session["user_id"], "BACKUP_RESTORE",
                f"Restored {result['restored']} credentials",
                get_client_ip(),
            )
            flash(f"Successfully restored {result['restored']} credentials.", "success")
            return redirect(url_for("vault.index"))
        except Exception as e:
            flash(f"Restore failed: {str(e)}", "danger")

    return render_template("backup/restore.html")


@backup_bp.route("/delete/<int:backup_id>", methods=["POST"])
@login_required
def delete(backup_id):
    BackupRepository.delete(backup_id, session["user_id"])
    flash("Backup deleted.", "info")
    return redirect(url_for("backup.index"))
