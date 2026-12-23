"""Administrative control center routes."""
from flask import Blueprint, render_template, request, session

from app.models.database import (
    ActivityRepository,
    AdminRepository,
    SecurityEventRepository,
    UserRepository,
)
from app.services.security_monitor import SecurityMonitor
from app.utils.auth_helpers import admin_required

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/")
@admin_required
def index():
    users = UserRepository.get_all()
    security_events = SecurityEventRepository.get_all(limit=50)
    recent_activity = ActivityRepository.get_recent(limit=50)
    unresolved = SecurityEventRepository.count_unresolved()
    admins = AdminRepository.get_all()

    stats = {
        "total_users": UserRepository.count(),
        "unresolved_events": unresolved,
        "total_admins": len(admins),
        "recent_logins": sum(1 for u in users if u.get("last_login")),
    }

    return render_template(
        "admin/index.html",
        users=users,
        security_events=security_events,
        recent_activity=recent_activity,
        admins=admins,
        stats=stats,
    )


@admin_bp.route("/resolve/<int:event_id>", methods=["POST"])
@admin_required
def resolve_event(event_id):
    SecurityEventRepository.resolve(event_id)
    SecurityMonitor.log_activity(session["user_id"], "ADMIN_RESOLVE", f"Resolved event #{event_id}")
    return {"success": True}


@admin_bp.route("/reports")
@admin_required
def reports():
    users = UserRepository.get_all()
    events = SecurityEventRepository.get_all(limit=200)
    activity = ActivityRepository.get_recent(limit=200)

    event_types = {}
    for e in events:
        event_types[e["event_type"]] = event_types.get(e["event_type"], 0) + 1

    return render_template(
        "admin/reports.html",
        users=users,
        events=events,
        activity=activity,
        event_types=event_types,
    )
