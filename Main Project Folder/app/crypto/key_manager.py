"""Key derivation and secure key management using PBKDF2."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os

from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

from app.config import Config


class KeyManager:
    """PBKDF2 key derivation and password hashing."""

    @staticmethod
    def generate_salt(length: int = 32) -> bytes:
        return os.urandom(length)

    @staticmethod
    def hash_password(password: str, salt: bytes) -> str:
        key = PBKDF2(
            password.encode("utf-8"),
            salt,
            dkLen=32,
            count=Config.PBKDF2_ITERATIONS,
            hmac_hash_module=SHA256,
        )
        return base64.b64encode(key).decode("utf-8")

    @staticmethod
    def verify_password(password: str, salt: bytes, stored_hash: str) -> bool:
        computed = KeyManager.hash_password(password, salt)
        return hmac.compare_digest(computed, stored_hash)

    @staticmethod
    def derive_encryption_key(password: str, salt: bytes) -> bytes:
        return PBKDF2(
            password.encode("utf-8"),
            salt,
            dkLen=Config.AES_KEY_SIZE,
            count=Config.PBKDF2_ITERATIONS,
            hmac_hash_module=SHA256,
        )

    @staticmethod
    def generate_secure_token(length: int = 32) -> str:
        return base64.urlsafe_b64encode(os.urandom(length)).decode("utf-8").rstrip("=")
