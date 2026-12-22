"""Secrets-backed authentication for the Streamlit research workbench."""
import base64
import hashlib
import hmac
import os

ROLES = {"admin", "analyst", "viewer"}


def hash_password(password: str, salt: str | None = None) -> str:
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("Password must contain at least 12 characters.")
    salt_value = salt or base64.urlsafe_b64encode(os.urandom(16)).decode().rstrip("=")
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt_value.encode(), 310_000)
    encoded = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return "pbkdf2_sha256$" + salt_value + "$" + encoded


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, salt, expected = encoded.split("$", 2)
        if algorithm != "pbkdf2_sha256":
            return False
        actual = hash_password_with_salt(password, salt).split("$", 2)[2]
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, AttributeError):
        return False


def hash_password_with_salt(password: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 310_000)
    encoded = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return "pbkdf2_sha256$" + salt + "$" + encoded


def authenticate(username: str, password: str, users) -> dict | None:
    if not isinstance(users, (list, tuple)):
        return None
    candidate = None
    for user in users:
        if str(user.get("username", "")).casefold() == str(username).strip().casefold():
            candidate = user
            break
    if not candidate:
        hash_password_with_salt(password or "", "security-ai-dummy-salt")
        return None
    role = str(candidate.get("role", "")).lower()
    if role not in ROLES:
        return None
    if verify_password(password or "", str(candidate.get("password_hash", ""))):
        return {"username": str(candidate["username"]), "role": role}
    return None
