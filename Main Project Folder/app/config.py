"""Application configuration."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "cryptovault-ai-dev-secret-change-in-production")
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = 3600
    MAX_LOGIN_ATTEMPTS = 5
    LOCKOUT_MINUTES = 15
    PBKDF2_ITERATIONS = 600000
    AES_KEY_SIZE = 32
    RSA_KEY_SIZE = 2048

    @staticmethod
    def database_path() -> str:
        return os.environ.get("DATABASE_PATH", str(BASE_DIR / "data" / "cryptovault.db"))
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = 3600
    MAX_LOGIN_ATTEMPTS = 5
    LOCKOUT_MINUTES = 15
    PBKDF2_ITERATIONS = 600000
    AES_KEY_SIZE = 32
    RSA_KEY_SIZE = 2048
