"""Security monitoring and audit trail services."""
from datetime import datetime

from app.models.database import ActivityRepository, SecurityEventRepository


class SecurityMonitor:
    """Failed login detection, activity logging, and security alerts."""

    @staticmethod
    def log_activity(user_id, action, details="", ip_address="", user_agent=""):
        ActivityRepository.log(user_id, action, details, ip_address, user_agent)

    @staticmethod
    def log_security_event(user_id, event_type, severity, description, ip_address=""):
        SecurityEventRepository.create(user_id, event_type, severity, description, ip_address)

    @staticmethod
    def handle_failed_login(user_id, username, ip_address, attempts, max_attempts, lockout_minutes):
        SecurityMonitor.log_security_event(
            user_id,
            "FAILED_LOGIN",
            "high" if attempts >= max_attempts else "medium",
            f"Failed login attempt for user '{username}' (attempt {attempts}/{max_attempts})",
            ip_address,
        )
        SecurityMonitor.log_activity(
            user_id,
            "FAILED_LOGIN",
            f"Attempt {attempts} of {max_attempts}",
            ip_address,
        )
        if attempts >= max_attempts:
            SecurityMonitor.log_security_event(
                user_id,
                "ACCOUNT_LOCKED",
                "critical",
                f"Account locked after {max_attempts} failed login attempts",
                ip_address,
            )

    @staticmethod
    def calculate_security_score(user_id: int, cred_count: int, activity_count: int) -> dict:
        score = 50
        factors = []

        if cred_count > 0:
            score += min(20, cred_count * 2)
            factors.append({"name": "Vault Usage", "points": min(20, cred_count * 2), "status": "good"})
        else:
            factors.append({"name": "Vault Usage", "points": 0, "status": "warning", "message": "No credentials stored"})

        events = SecurityEventRepository.get_by_user(user_id, limit=10)
        unresolved = sum(1 for e in events if not e.get("resolved"))
        if unresolved == 0:
            score += 15
            factors.append({"name": "Security Events", "points": 15, "status": "good"})
        else:
            penalty = min(15, unresolved * 5)
            score -= penalty
            factors.append({"name": "Security Events", "points": -penalty, "status": "danger", "message": f"{unresolved} unresolved events"})

        if activity_count > 5:
            score += 10
            factors.append({"name": "Activity Monitoring", "points": 10, "status": "good"})
        else:
            factors.append({"name": "Activity Monitoring", "points": 5, "status": "neutral"})

        score += 15
        factors.append({"name": "Encryption Enabled", "points": 15, "status": "good", "message": "AES-256 active"})

        score = max(0, min(100, score))

        if score >= 80:
            grade = "A"
            label = "Excellent"
        elif score >= 60:
            grade = "B"
            label = "Good"
        elif score >= 40:
            grade = "C"
            label = "Fair"
        else:
            grade = "D"
            label = "Needs Improvement"

        return {
            "score": score,
            "grade": grade,
            "label": label,
            "factors": factors,
        }

    @staticmethod
    def get_dashboard_stats(user_id: int) -> dict:
        from app.models.database import CredentialRepository

        cred_count = CredentialRepository.count_by_user(user_id)
        activity_count = ActivityRepository.count_by_user(user_id)
        recent_activity = ActivityRepository.get_by_user(user_id, limit=10)
        security_events = SecurityEventRepository.get_by_user(user_id, limit=5)
        categories = CredentialRepository.categories_by_user(user_id)
        security = SecurityMonitor.calculate_security_score(user_id, cred_count, activity_count)

        return {
            "credential_count": cred_count,
            "activity_count": activity_count,
            "recent_activity": recent_activity,
            "security_events": security_events,
            "categories": categories,
            "security_score": security,
        }
