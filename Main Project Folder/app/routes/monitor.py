"""Security monitoring routes."""
from flask import Blueprint, render_template, session

from app.models.database import ActivityRepository, SecurityEventRepository
from app.utils.auth_helpers import login_required

monitor_bp = Blueprint("monitor", __name__, url_prefix="/monitor")


@monitor_bp.route("/")
@login_required
def index():
    activity = ActivityRepository.get_by_user(session["user_id"], limit=50)
    events = SecurityEventRepository.get_by_user(session["user_id"], limit=30)
    return render_template("monitor/index.html", activity=activity, events=events)
