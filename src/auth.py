"""Secrets-backed authentication helpers for the Streamlit research workbench."""
import base64
import hashlib
import hmac
import os
import re

ROLES = {"admin", "analyst", "viewer"}
HASH_PATTERN = re.compile(r"^pbkdf2_sha256\$[A-Za-z0-9_-]{16,}\$[A-Za-z0-9_-]{40,}$")
PBKDF2_ITERATIONS = 310_000


def hash_password(password: str, salt: str | None = None) -> str:
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("Password must contain at least 12 characters.")
    salt_value = salt or base64.urlsafe_b64encode(os.urandom(16)).decode().rstrip("=")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt_value.encode(), PBKDF2_ITERATIONS)
    encoded = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return "pbkdf2_sha256$" + salt_value + "$" + encoded


def hash_password_with_salt(password: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PBKDF2_ITERATIONS)
    encoded = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return "pbkdf2_sha256$" + salt + "$" + encoded


def verify_password(password: str, encoded: str) -> bool:
    try:
        if not isinstance(password, str) or not isinstance(encoded, str):
            return False
        algorithm, salt, expected = encoded.split("$", 2)
        if algorithm != "pbkdf2_sha256" or not salt or not expected:
            return False
        actual = hash_password_with_salt(password, salt).split("$", 2)[2]
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, AttributeError):
        return False


def validate_users(users) -> tuple[list[dict], list[str]]:
    """Validate Streamlit [[USERS]] configuration without exposing password hashes."""
    if not isinstance(users, (list, tuple)) or not users:
        return [], ["Add at least one [[USERS]] account in Streamlit Secrets."]
    valid, errors, seen = [], [], set()
    for index, user in enumerate(users, start=1):
        if not isinstance(user, dict):
            errors.append(f"USERS entry {index} must be a TOML table.")
            continue
        username = str(user.get("username", "")).strip()
        role = str(user.get("role", "")).strip().lower()
        password_hash = user.get("password_hash", "")
        key = username.casefold()
        if not username:
            errors.append(f"USERS entry {index} is missing username.")
        elif key in seen:
            errors.append(f"Duplicate username configured: {username}.")
            continue
        else:
            seen.add(key)
        if role not in ROLES:
            errors.append(f"USERS entry {index} has an invalid role; use admin, analyst, or viewer.")
        if not isinstance(password_hash, str) or not HASH_PATTERN.fullmatch(password_hash):
            errors.append(f"USERS entry {index} has an invalid password_hash; generate it with the project script.")
        if username and role in ROLES and isinstance(password_hash, str) and HASH_PATTERN.fullmatch(password_hash):
            valid.append({"username": username, "role": role, "password_hash": password_hash})
    return valid, errors


def authenticate(username: str, password: str, users) -> dict | None:
    if not isinstance(users, (list, tuple)):
        return None
    normalized = str(username or "").strip().casefold()
    candidate = None
    for user in users:
        if not isinstance(user, dict):
            continue
        if str(user.get("username", "")).casefold() == normalized:
            candidate = user
            break
    if not candidate:
        hash_password_with_salt(str(password or ""), "security-ai-dummy-salt")
        return None
    role = str(candidate.get("role", "")).lower()
    if role not in ROLES:
        return None
    if verify_password(password or "", str(candidate.get("password_hash", ""))):
        return {"username": str(candidate["username"]), "role": role}
    return None
