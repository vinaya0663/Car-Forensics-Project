"""Dashboard routes."""
from flask import Blueprint, render_template, session

from app.services.security_monitor import SecurityMonitor
from app.utils.auth_helpers import login_required

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/dashboard")


@dashboard_bp.route("/")
@login_required
def index():
    stats = SecurityMonitor.get_dashboard_stats(session["user_id"])
    return render_template("dashboard/index.html", stats=stats)
