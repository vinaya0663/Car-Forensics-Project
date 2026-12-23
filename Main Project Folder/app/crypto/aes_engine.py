"""AES-256 encryption engine using GCM mode."""
from __future__ import annotations

import base64
import os

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


class AESEngine:
    """AES-256-GCM encryption and decryption."""

    NONCE_SIZE = 12

    @staticmethod
    def generate_key() -> bytes:
        return get_random_bytes(32)

    @staticmethod
    def encrypt(plaintext: str, key: bytes) -> dict:
        nonce = get_random_bytes(AESEngine.NONCE_SIZE)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
        combined = ciphertext + tag
        return {
            "ciphertext": base64.b64encode(combined).decode("utf-8"),
            "nonce": base64.b64encode(nonce).decode("utf-8"),
        }

    @staticmethod
    def decrypt(ciphertext_b64: str, nonce_b64: str, key: bytes) -> str:
        combined = base64.b64decode(ciphertext_b64)
        nonce = base64.b64decode(nonce_b64)
        ciphertext, tag = combined[:-16], combined[-16:]
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        return plaintext.decode("utf-8")

    @staticmethod
    def encrypt_bytes(data: bytes, key: bytes) -> tuple[bytes, bytes]:
        nonce = get_random_bytes(AESEngine.NONCE_SIZE)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        return ciphertext + tag, nonce

    @staticmethod
    def decrypt_bytes(ciphertext: bytes, nonce: bytes, key: bytes) -> bytes:
        data, tag = ciphertext[:-16], ciphertext[-16:]
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(data, tag)
