"""One-off script: re-hash plain-text passwords so bcrypt login works.

Run from the project root:  python fix_password.py
"""
from app.auth import hash_password
from app.database import SessionLocal
from app.models import User

# Password used for every account whose stored password is NOT a bcrypt hash.
# Change this before running.
NEW_PASSWORD = "123456"


def main() -> None:
    db = SessionLocal()
    try:
        users = db.query(User).all()
        if not users:
            print("No users found in this database.")
            return
        for u in users:
            if not (u.password or "").startswith("$2"):
                u.password = hash_password(NEW_PASSWORD)
                print(f"fixed: id={u.id} email={u.email} phone={u.phone}")
            else:
                print(f"ok (already hashed): id={u.id} email={u.email}")
        db.commit()
    finally:
        db.close()


if __name__ == "__main__":
    main()