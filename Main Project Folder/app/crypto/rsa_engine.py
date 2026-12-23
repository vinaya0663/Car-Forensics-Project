"""RSA-2048 public key cryptography engine."""
from __future__ import annotations

import base64

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256


class RSAEngine:
    """RSA-2048 key generation, encryption, and hybrid encryption."""

    @staticmethod
    def generate_key_pair(key_size: int = 2048) -> tuple[bytes, bytes]:
        key = RSA.generate(key_size)
        private_pem = key.export_key(format="PEM", pkcs=8)
        public_pem = key.publickey().export_key(format="PEM")
        return private_pem, public_pem

    @staticmethod
    def encrypt_with_public_key(data: bytes, public_pem: bytes) -> bytes:
        public_key = RSA.import_key(public_pem)
        cipher = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)
        return cipher.encrypt(data)

    @staticmethod
    def decrypt_with_private_key(ciphertext: bytes, private_pem: bytes) -> bytes:
        private_key = RSA.import_key(private_pem)
        cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
        return cipher.decrypt(ciphertext)

    @staticmethod
    def hybrid_encrypt(plaintext: str, public_pem: bytes) -> dict:
        """Encrypt data with AES-256, protect AES key with RSA-2048."""
        aes_key = get_random_bytes(32)
        nonce = get_random_bytes(12)
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
        encrypted_aes_key = RSAEngine.encrypt_with_public_key(aes_key, public_pem)

        return {
            "encrypted_data": base64.b64encode(ciphertext + tag).decode("utf-8"),
            "encrypted_aes_key": base64.b64encode(encrypted_aes_key).decode("utf-8"),
            "nonce": base64.b64encode(nonce).decode("utf-8"),
            "algorithm": "RSA-2048 + AES-256-GCM (Hybrid)",
        }

    @staticmethod
    def hybrid_decrypt(payload: dict, private_pem: bytes) -> str:
        encrypted_aes_key = base64.b64decode(payload["encrypted_aes_key"])
        aes_key = RSAEngine.decrypt_with_private_key(encrypted_aes_key, private_pem)
        combined = base64.b64decode(payload["encrypted_data"])
        ciphertext, tag = combined[:-16], combined[-16:]
        nonce = base64.b64decode(payload["nonce"])
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        return plaintext.decode("utf-8")
