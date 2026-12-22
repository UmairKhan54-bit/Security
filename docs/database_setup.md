# Hosted database setup

The Incident Register uses SQLAlchemy.

## Local development

If `DATABASE_URL` is not configured, the application creates `security_ai.db` in the working directory. This is for local development and testing.

## Streamlit Community Cloud

The Streamlit app's local filesystem is not durable storage. For records that must survive restarts and redeployments:

1. Provision a managed PostgreSQL database with a trusted provider.
2. Restrict network access to the application where the provider supports it.
3. Create a dedicated database user with only the required privileges.
4. In Streamlit Community Cloud, open the app's **Settings → Secrets**.
5. Add a secret named `DATABASE_URL` containing the provider's SQLAlchemy PostgreSQL connection URL. Use the provider's TLS/SSL connection option when required.
6. Restart the app and open **System Health**. Confirm the incident database reports Connected and Managed PostgreSQL.
7. Create a test incident from Traffic Triage, update its status, restart the app, and confirm the record remains.

Do not commit credentials or paste database passwords into source files, issues, or chat. Rotate a credential immediately if it is exposed.

## Limitations

The current schema is a minimal incident register, not a complete SOC case-management database. It does not yet include user identities, tenant boundaries, immutable audit history, evidence attachments, retention jobs, migrations, backup automation, or access-control enforcement. Do not store sensitive production telemetry until those controls are designed and independently reviewed.
