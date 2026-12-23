"""Vault credential encryption helpers."""
from __future__ import annotations

import json

from app.crypto.aes_engine import AESEngine
from app.crypto.hash_engine import HashEngine


def encrypt_credential(title, username, password, url, category, notes, key):
    payload = json.dumps({
        "username": username or "",
        "password": password,
        "notes": notes or "",
    })
    encrypted = AESEngine.encrypt(payload, key)
    integrity_data = f"{title}|{username}|{password}|{url}|{category}|{notes}"
    integrity_hash = HashEngine.sha256(integrity_data)

    return {
        "title": title,
        "username_enc": encrypted["ciphertext"],
        "password_enc": encrypted["ciphertext"],
        "url": url,
        "category": category,
        "notes_enc": encrypted["ciphertext"],
        "nonce": encrypted["nonce"],
        "integrity_hash": integrity_hash,
    }


def decrypt_credential(cred: dict, key: bytes) -> dict:
    ciphertext = cred.get("password_enc") or cred.get("username_enc")
    nonce = cred.get("nonce")
    payload = json.loads(AESEngine.decrypt(ciphertext, nonce, key))

    username = payload.get("username", "")
    password = payload.get("password", "")
    notes = payload.get("notes", "")

    integrity_data = f"{cred['title']}|{username}|{password}|{cred.get('url', '')}|{cred.get('category', '')}|{notes}"
    integrity_valid = HashEngine.verify_integrity(integrity_data, cred.get("integrity_hash", ""))

    return {
        "id": cred["id"],
        "title": cred["title"],
        "username": username,
        "password": password,
        "url": cred.get("url", ""),
        "category": cred.get("category", "General"),
        "notes": notes,
        "created_at": cred.get("created_at"),
        "updated_at": cred.get("updated_at"),
        "integrity_valid": integrity_valid,
    }
