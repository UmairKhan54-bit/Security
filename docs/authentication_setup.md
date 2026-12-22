# Authentication and roles setup

The app fails closed: it does not expose the dashboard until at least one valid user is configured.

## 1. Generate a password hash locally

Clone/download the repository and run:

```bash
python -m pip install -r requirements.txt
python scripts/generate_password_hash.py
```

Use a unique password with at least 12 characters. The script prompts privately and prints a PBKDF2-SHA256 hash. Do not put the plaintext password in GitHub or chat.

## 2. Configure Streamlit Community Cloud

Open the deployed app's **Settings → Secrets** and add the following TOML, replacing the sample username and hash:

```toml
[[USERS]]
username = "admin"
password_hash = "PASTE_GENERATED_HASH_HERE"
role = "admin"

[[USERS]]
username = "analyst"
password_hash = "PASTE_A_DIFFERENT_GENERATED_HASH_HERE"
role = "analyst"

[[USERS]]
username = "auditor"
password_hash = "PASTE_A_DIFFERENT_GENERATED_HASH_HERE"
role = "viewer"
```

Generate a different hash for each account. Keep secrets out of the repository. Restart the app and sign in.

## Roles

- `admin`: all current workspaces and analyst write actions.
- `analyst`: traffic triage, saving flagged records, and incident updates.
- `viewer`: read-only dashboard, model, benchmark, incident and health views.

## Security limitations

This is a basic single-app authentication gate using Streamlit secrets and PBKDF2 password hashes. It is not enterprise identity management. It does not yet provide MFA, password reset, account lockout/rate limiting, central identity provider integration, fine-grained database row permissions, or a tamper-evident audit trail. Anyone with access to Streamlit app secrets or repository administration can change configured users. Do not expose sensitive production data until a security review and stronger identity controls are in place.
