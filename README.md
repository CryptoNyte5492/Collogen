# Collogen

A collection manager built with Flask and SQLAlchemy. Create an account,
organize collections, and track items with their company/producer, value,
tag, and notes.

## Run locally

```bash
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
python website.py
```

Then open http://127.0.0.1:5000 and sign up.

## Configuration

| Environment variable   | Purpose                                                        |
| ---------------------- | -------------------------------------------------------------- |
| `SECRET_KEY`           | Signs session cookies. **Required in production** — set it to a long random value. Without it, a random key is generated at startup and sessions reset on restart. |
| `DATABASE_URL`         | SQLAlchemy database URL. Defaults to a local SQLite file.     |
| `SESSION_COOKIE_SECURE`| Set to `1` when serving over HTTPS.                            |
| `FLASK_DEBUG`          | Set to `1` for local debugging only. Never enable in production. |

## Security notes

- Passwords are stored as Werkzeug hashes, never in plaintext. Accounts
  created before hashing are upgraded automatically on their next login.
- All state-changing routes require login, verify that the collection or
  item belongs to the signed-in user, and are POST-only with CSRF tokens.
- The local SQLite database (`instance/`) is git-ignored and must never be
  committed.
