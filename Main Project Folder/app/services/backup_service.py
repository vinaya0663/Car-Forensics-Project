"""Encrypted backup and recovery service."""
from __future__ import annotations

import json
from datetime import datetime

from app.crypto.aes_engine import AESEngine
from app.crypto.hash_engine import HashEngine
from app.models.database import BackupRepository, CredentialRepository


class BackupService:
    """Secure backup creation, export, and restoration."""

    @staticmethod
    def create_backup(user_id: int, enc_key: bytes) -> dict:
        credentials = CredentialRepository.get_all_encrypted(user_id)
        backup_payload = {
            "version": "1.0",
            "created_at": datetime.utcnow().isoformat(),
            "record_count": len(credentials),
            "credentials": [
                {
                    "title": c["title"],
                    "username_enc": c["username_enc"],
                    "password_enc": c["password_enc"],
                    "url": c["url"],
                    "category": c["category"],
                    "notes_enc": c["notes_enc"],
                    "nonce": c["nonce"],
                    "integrity_hash": c["integrity_hash"],
                }
                for c in credentials
            ],
        }
        plaintext = json.dumps(backup_payload)
        encrypted = AESEngine.encrypt(plaintext, enc_key)
        filename = f"cryptovault_backup_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.cvb"

        backup_id = BackupRepository.create(
            user_id,
            filename,
            encrypted["ciphertext"],
            encrypted["nonce"],
            len(credentials),
        )

        return {
            "id": backup_id,
            "filename": filename,
            "record_count": len(credentials),
            "integrity_hash": HashEngine.sha256(plaintext),
        }

    @staticmethod
    def export_backup(backup_id: int, user_id: int, enc_key: bytes) -> dict | None:
        backup = BackupRepository.get_by_id(backup_id, user_id)
        if not backup:
            return None
        return {
            "filename": backup["filename"],
            "data": {
                "ciphertext": backup["backup_data_enc"],
                "nonce": backup["nonce"],
                "record_count": backup["record_count"],
            },
        }

    @staticmethod
    def restore_backup(user_id: int, ciphertext_b64: str, nonce_b64: str, enc_key: bytes) -> dict:
        plaintext = AESEngine.decrypt(ciphertext_b64, nonce_b64, enc_key)
        payload = json.loads(plaintext)
        restored = 0
        for cred in payload.get("credentials", []):
            CredentialRepository.create(
                user_id,
                cred["title"],
                cred.get("username_enc"),
                cred["password_enc"],
                cred.get("url", ""),
                cred.get("category", "General"),
                cred.get("notes_enc"),
                cred["nonce"],
                cred.get("integrity_hash"),
            )
            restored += 1
        return {"restored": restored, "version": payload.get("version", "unknown")}
