"""Test suite for CryptoVault AI cryptographic modules."""
import base64
import json
import os
import tempfile

import pytest

from app import create_app
from app.crypto.aes_engine import AESEngine
from app.crypto.hash_engine import HashEngine
from app.crypto.key_manager import KeyManager
from app.crypto.password_intel import PasswordIntelligence
from app.crypto.rsa_engine import RSAEngine
from app.models.database import init_db


@pytest.fixture
def app():
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)
    os.environ["DATABASE_PATH"] = db_path

    application = create_app()
    application.config.update({"TESTING": True, "SECRET_KEY": "test-secret"})
    init_db()

    yield application
    os.unlink(db_path)


@pytest.fixture
def client(app):
    return app.test_client()


class TestAESEngine:
    def test_encrypt_decrypt_roundtrip(self):
        key = AESEngine.generate_key()
        plaintext = "Secret credential data"
        encrypted = AESEngine.encrypt(plaintext, key)
        decrypted = AESEngine.decrypt(encrypted["ciphertext"], encrypted["nonce"], key)
        assert decrypted == plaintext

    def test_different_nonces(self):
        key = AESEngine.generate_key()
        e1 = AESEngine.encrypt("same text", key)
        e2 = AESEngine.encrypt("same text", key)
        assert e1["nonce"] != e2["nonce"]
        assert e1["ciphertext"] != e2["ciphertext"]


class TestRSAEngine:
    def test_key_generation(self):
        private_pem, public_pem = RSAEngine.generate_key_pair()
        assert b"BEGIN PRIVATE KEY" in private_pem
        assert b"BEGIN PUBLIC KEY" in public_pem

    def test_hybrid_encryption(self):
        private_pem, public_pem = RSAEngine.generate_key_pair()
        message = "Hybrid encryption test message"
        encrypted = RSAEngine.hybrid_encrypt(message, public_pem)
        decrypted = RSAEngine.hybrid_decrypt(encrypted, private_pem)
        assert decrypted == message


class TestHashEngine:
    def test_sha256_deterministic(self):
        h1 = HashEngine.sha256("test data")
        h2 = HashEngine.sha256("test data")
        assert h1 == h2
        assert len(h1) == 64

    def test_integrity_verification(self):
        data = "integrity check"
        hash_val = HashEngine.sha256(data)
        assert HashEngine.verify_integrity(data, hash_val) is True
        assert HashEngine.verify_integrity("tampered", hash_val) is False


class TestKeyManager:
    def test_password_hash_verify(self):
        salt = KeyManager.generate_salt()
        password = "SecureP@ss123"
        stored = KeyManager.hash_password(password, salt)
        assert KeyManager.verify_password(password, salt, stored) is True
        assert KeyManager.verify_password("wrong", salt, stored) is False

    def test_encryption_key_derivation(self):
        salt = KeyManager.generate_salt()
        key1 = KeyManager.derive_encryption_key("password", salt)
        key2 = KeyManager.derive_encryption_key("password", salt)
        assert key1 == key2
        assert len(key1) == 32


class TestPasswordIntelligence:
    def test_weak_password(self):
        result = PasswordIntelligence.analyze("123456")
        assert result["is_weak"] is True
        assert result["score"] < 40

    def test_strong_password(self):
        result = PasswordIntelligence.analyze("Tr0ub4dor&3Xtra!")
        assert result["score"] >= 60

    def test_suggestion_length(self):
        pw = PasswordIntelligence.suggest_password(20)
        assert len(pw) == 20


class TestAuthFlow:
    def test_register_and_login(self, client):
        client.post("/register", data={
            "username": "testuser",
            "email": "test@example.com",
            "password": "Test@Secure123",
            "confirm_password": "Test@Secure123",
        }, follow_redirects=True)

        response = client.post("/login", data={
            "username": "testuser",
            "password": "Test@Secure123",
        }, follow_redirects=True)
        assert b"Dashboard" in response.data or b"Security Dashboard" in response.data

    def test_vault_crud(self, client):
        client.post("/register", data={
            "username": "vaultuser",
            "email": "vault@example.com",
            "password": "Vault@Secure123",
            "confirm_password": "Vault@Secure123",
        })
        client.post("/login", data={"username": "vaultuser", "password": "Vault@Secure123"})

        client.post("/vault/add", data={
            "title": "Test Site",
            "username": "user@test.com",
            "password": "sitepassword",
            "url": "https://test.com",
            "category": "General",
            "notes": "Test note",
        }, follow_redirects=True)

        response = client.get("/vault/")
        assert b"Test Site" in response.data
