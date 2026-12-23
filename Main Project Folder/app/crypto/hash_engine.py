"""SHA-256 hashing and integrity verification."""
import hashlib
import hmac


class HashEngine:
    """SHA-256 hash generation and tamper detection."""

    @staticmethod
    def sha256(data: str) -> str:
        return hashlib.sha256(data.encode("utf-8")).hexdigest()

    @staticmethod
    def sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def verify_integrity(data: str, expected_hash: str) -> bool:
        computed = HashEngine.sha256(data)
        return hmac.compare_digest(computed, expected_hash.lower())

    @staticmethod
    def generate_file_hash(content: bytes) -> str:
        return hashlib.sha256(content).hexdigest()
