"""Generate a PBKDF2 password hash for Streamlit secrets.

Run locally: python scripts/generate_password_hash.py
The password is read without echo and is never saved to disk.
"""
from getpass import getpass
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.auth import hash_password

password = getpass("New password (minimum 12 characters): ")
confirm = getpass("Confirm password: ")
if password != confirm:
    raise SystemExit("Passwords do not match.")
try:
    print("\nPassword hash (copy into Streamlit secrets):")
    print(hash_password(password))
except ValueError as exc:
    raise SystemExit(str(exc))
