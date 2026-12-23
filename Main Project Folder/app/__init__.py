"""Flask application factory."""
import base64

from flask import Flask, session

from app.config import Config
from app.crypto.aes_engine import AESEngine
from app.crypto.key_manager import KeyManager
from app.crypto.rsa_engine import RSAEngine
from app.models.database import AdminRepository, UserRepository, init_db
from app.routes.admin import admin_bp
from app.routes.auth import auth_bp
from app.routes.backup import backup_bp
from app.routes.crypto_demo import crypto_bp
from app.routes.dashboard import dashboard_bp
from app.routes.monitor import monitor_bp
from app.routes.vault import vault_bp


def create_app(config_class=Config):
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.from_object(config_class)

    init_db()
    _seed_admin(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(vault_bp)
    app.register_blueprint(crypto_bp)
    app.register_blueprint(backup_bp)
    app.register_blueprint(monitor_bp)
    app.register_blueprint(admin_bp)

    @app.context_processor
    def inject_globals():
        return {
            "current_user": session.get("username"),
            "is_admin": session.get("is_admin", False),
        }

    @app.template_filter("datetime_format")
    def datetime_format(value):
        if not value:
            return "N/A"
        try:
            from datetime import datetime
            dt = datetime.fromisoformat(value)
            return dt.strftime("%d %b %Y, %H:%M")
        except (ValueError, TypeError):
            return value

    return app


def _seed_admin(app):
    """Create default admin account if no users exist."""
    with app.app_context():
        if UserRepository.count() == 0:
            salt = KeyManager.generate_salt()
            encryption_salt = KeyManager.generate_salt()
            password = "Admin@123"
            password_hash = KeyManager.hash_password(password, salt)
            private_pem, public_pem = RSAEngine.generate_key_pair(Config.RSA_KEY_SIZE)
            enc_key = KeyManager.derive_encryption_key(password, encryption_salt)
            rsa_enc = AESEngine.encrypt(private_pem.decode("utf-8"), enc_key)

            user_id = UserRepository.create(
                "admin", "admin@cryptovault.ai", password_hash,
                salt, encryption_salt,
                public_pem, rsa_enc["ciphertext"], rsa_enc["nonce"],
            )
            AdminRepository.create(user_id, "superadmin")
            app.logger.info("Default admin created: admin / Admin@123")
