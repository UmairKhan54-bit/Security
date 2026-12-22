# Authentication and roles setup

The app fails closed: it does not expose the dashboard until at least one valid account is configured.

## 1. Generate password hashes on your own computer

From the repository folder, run:

```bash
python -m pip install -r requirements.txt
python scripts/generate_password_hash.py
```

Use a unique password with at least 12 characters. The script prompts privately and prints a PBKDF2-SHA256 hash. Generate a separate hash for every account. Never paste plaintext passwords into GitHub, source files, screenshots, or this chat.

## 2. Add accounts privately in Streamlit Community Cloud

1. Open https://share.streamlit.io/ and select your deployed **Security** app.
2. Open the app menu and choose **Settings**.
3. Open **Secrets**.
4. Paste TOML in this format, replacing every sample value with your own username and generated hash:

```toml
[[USERS]]
username = "admin"
password_hash = "PASTE_YOUR_ADMIN_HASH_HERE"
role = "admin"

[[USERS]]
username = "analyst"
password_hash = "PASTE_A_DIFFERENT_ANALYST_HASH_HERE"
role = "analyst"

[[USERS]]
username = "auditor"
password_hash = "PASTE_A_DIFFERENT_VIEWER_HASH_HERE"
role = "viewer"
```

5. Save the Secrets settings. Streamlit will restart the app. Open the app URL and sign in with the matching username and original password.

The app validates usernames, roles, and PBKDF2 hash format at startup. It will show configuration errors without printing hashes. At least one valid admin account is strongly recommended. The project cannot create or recover your private password; only you should know it.

## Roles

- `admin`: all current workspaces and analyst write actions.
- `analyst`: traffic triage, saving flagged records, and incident updates.
- `viewer`: read-only dashboard, model, benchmark, incident and health views.

## Session protections

- Passwords are stored as PBKDF2-SHA256 hashes (310,000 iterations), not plaintext.
- Login attempts are limited per app session; repeated failures trigger a temporary cooldown.
- Inactive sessions expire after 30 minutes on the next app interaction.
- Signing out clears the authenticated user from the Streamlit session.
- Usernames are matched case-insensitively; duplicate usernames and malformed account entries are rejected.

## Database setup for hosted use

For incident records that must survive app restarts, provision a managed PostgreSQL database and add its connection string as a separate Streamlit secret:

```toml
DATABASE_URL = "postgresql+psycopg://USER:PASSWORD@HOST:5432/DATABASE"
```

Use the provider's SSL-required connection string and keep it private. SQLite is for local development and is ephemeral on Streamlit Community Cloud. Never commit database credentials.

## Security limitations

This is a basic application-level login gate, not enterprise identity management. It does not provide MFA, password reset, central identity-provider integration, distributed rate limiting, or database-enforced row-level permissions. The per-session cooldown is not a substitute for an edge/WAF rate limiter. Streamlit session state is not a hardened identity provider. Do not expose sensitive production data until a security review and stronger identity controls are in place.
