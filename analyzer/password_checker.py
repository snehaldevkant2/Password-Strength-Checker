import re
import hashlib
import hmac
from pathlib import Path


COMMON_PASSWORDS_FILE = Path(__file__).resolve().parent.parent / "data" / "common_passwords.txt"


def load_common_passwords():
    if not COMMON_PASSWORDS_FILE.exists():
        return set()

    with COMMON_PASSWORDS_FILE.open("r", encoding="utf-8") as common_file:
        return {
            line.strip().lower()
            for line in common_file
            if line.strip()
        }


COMMON_PASSWORDS = load_common_passwords()


def find_patterns(password):
    lowered = password.lower()
    patterns = []

    if len(password) >= 4:
        for start in range(len(lowered) - 2):
            part = lowered[start:start + 3]
            if re.fullmatch(r"[a-z]{3}|[0-9]{3}", part):
                first = ord(part[0])
                second = ord(part[1])
                third = ord(part[2])
                if second - first == third - second in (-1, 1):
                    patterns.append(part)

    if re.search(r"(.)\1{2,}", lowered):
        patterns.append("Repeated characters")

    keyboard_rows = ("qwerty", "asdf", "zxcv", "1234", "9876")
    if any(row in lowered for row in keyboard_rows):
        patterns.append("Keyboard sequence")

    return list(dict.fromkeys(patterns))


def analyze_password(password, previous_password_hashes=None):
    length = len(password)
    has_uppercase = bool(re.search(r"[A-Z]", password))
    has_lowercase = bool(re.search(r"[a-z]", password))
    has_number = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^A-Za-z0-9\s]", password))
    has_space = " " in password
    normalized = password.strip().lower()
    is_common = normalized in COMMON_PASSWORDS
    patterns = find_patterns(password)
    password_hash = hashlib.sha256(password.encode("utf-8")).hexdigest()
    was_previously_used = any(
        hmac.compare_digest(password_hash, previous_hash)
        for previous_hash in (previous_password_hashes or [])
        if isinstance(previous_hash, str)
    )

    score = 0
    score += min(length * 2, 30)

    character_types = sum((has_uppercase, has_lowercase, has_number, has_special))
    score += character_types * 8

    if length >= 12:
        score += 10
    if length >= 16:
        score += 10
    if is_common:
        score -= 35
    if patterns:
        score -= min(25, len(patterns) * 8)
    if has_space:
        score -= 5

    score = max(0, min(100, score))

    if is_common or length < 8 or score < 40:
        strength = "Weak"
        strength_class = "weak"
    elif score < 65:
        strength = "Medium"
        strength_class = "medium"
    else:
        strength = "Strong"
        strength_class = "strong"

    suggestions = []
    if was_previously_used:
        suggestions.insert(0, "This password is already used. Please choose another password.")
    if length < 12:
        suggestions.append("Use at least 12 characters or a longer passphrase.")
    if not has_uppercase:
        suggestions.append("Add an uppercase letter.")
    if not has_lowercase:
        suggestions.append("Add a lowercase letter.")
    if not has_number:
        suggestions.append("Add a number.")
    if not has_special:
        suggestions.append("Add a symbol such as !, @, #, or %.")
    if is_common:
        suggestions.append("Avoid common passwords and predictable phrases.")
    if patterns:
        suggestions.append("Avoid keyboard sequences, repeated characters, or sequential numbers.")
    if has_space:
        suggestions.append("A passphrase is safer and easier to remember; avoid accidental leading or trailing spaces.")
    if not suggestions:
        suggestions.append("This password is relatively strong. Use a unique password for every account.")

    return {
        "length": length,
        "has_uppercase": has_uppercase,
        "has_lowercase": has_lowercase,
        "has_number": has_number,
        "has_special_character": has_special,
        "has_space": has_space,
        "is_common": is_common,
        "was_previously_used": was_previously_used,
        "patterns": patterns,
        "score": score,
        "strength": strength,
        "strength_class": strength_class,
        "suggestions": suggestions,
    }
