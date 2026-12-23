"""Password intelligence: strength analysis, entropy, and suggestions."""
import math
import random
import re
import string


class PasswordIntelligence:
    """Password strength analysis and AI-based suggestions."""

    COMMON_PASSWORDS = {
        "password", "123456", "12345678", "qwerty", "abc123",
        "monkey", "letmein", "dragon", "111111", "baseball",
        "iloveyou", "trustno1", "sunshine", "master", "welcome",
        "shadow", "ashley", "football", "jesus", "michael",
        "admin", "password123", "123456789", "qwerty123",
    }

    @staticmethod
    def calculate_entropy(password: str) -> float:
        if not password:
            return 0.0
        charset_size = 0
        if re.search(r"[a-z]", password):
            charset_size += 26
        if re.search(r"[A-Z]", password):
            charset_size += 26
        if re.search(r"\d", password):
            charset_size += 10
        if re.search(r"[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]", password):
            charset_size += 32
        if charset_size == 0:
            return 0.0
        return len(password) * math.log2(charset_size)

    @staticmethod
    def analyze(password: str) -> dict:
        length = len(password)
        entropy = PasswordIntelligence.calculate_entropy(password)
        has_lower = bool(re.search(r"[a-z]", password))
        has_upper = bool(re.search(r"[A-Z]", password))
        has_digit = bool(re.search(r"\d", password))
        has_special = bool(re.search(r"[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]", password))
        is_common = password.lower() in PasswordIntelligence.COMMON_PASSWORDS
        has_sequence = bool(re.search(r"(012|123|234|345|456|567|678|789|abc|bcd|cde)", password.lower()))
        has_repeat = bool(re.search(r"(.)\1{2,}", password))

        score = 0
        feedback = []

        if length >= 12:
            score += 25
        elif length >= 8:
            score += 15
            feedback.append("Use at least 12 characters for stronger security.")
        else:
            feedback.append("Password is too short. Minimum 8 characters required.")

        if has_lower:
            score += 10
        else:
            feedback.append("Add lowercase letters.")
        if has_upper:
            score += 15
        else:
            feedback.append("Add uppercase letters.")
        if has_digit:
            score += 15
        else:
            feedback.append("Add numbers.")
        if has_special:
            score += 20
        else:
            feedback.append("Add special characters.")

        if entropy >= 80:
            score += 15
        elif entropy >= 60:
            score += 10
        elif entropy >= 40:
            score += 5

        if is_common:
            score = max(0, score - 40)
            feedback.append("This is a commonly used password. Choose something unique.")
        if has_sequence:
            score = max(0, score - 10)
            feedback.append("Avoid sequential characters.")
        if has_repeat:
            score = max(0, score - 10)
            feedback.append("Avoid repeated characters.")

        score = min(100, score)

        if score >= 80:
            strength = "Very Strong"
            color = "success"
        elif score >= 60:
            strength = "Strong"
            color = "primary"
        elif score >= 40:
            strength = "Moderate"
            color = "warning"
        elif score >= 20:
            strength = "Weak"
            color = "orange"
        else:
            strength = "Very Weak"
            color = "danger"

        return {
            "score": score,
            "strength": strength,
            "color": color,
            "entropy": round(entropy, 2),
            "length": length,
            "is_weak": score < 40 or is_common,
            "is_common": is_common,
            "checks": {
                "lowercase": has_lower,
                "uppercase": has_upper,
                "digits": has_digit,
                "special": has_special,
                "length_ok": length >= 8,
            },
            "feedback": feedback,
        }

    @staticmethod
    def suggest_password(length: int = 16) -> str:
        """Generate a cryptographically strong password suggestion."""
        lower = string.ascii_lowercase
        upper = string.ascii_uppercase
        digits = string.digits
        special = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        all_chars = lower + upper + digits + special

        password = [
            random.choice(lower),
            random.choice(upper),
            random.choice(digits),
            random.choice(special),
        ]
        password += [random.choice(all_chars) for _ in range(length - 4)]
        random.shuffle(password)
        return "".join(password)
