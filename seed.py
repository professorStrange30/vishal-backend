"""Seed script creating one admin user and one test user."""
import os

from app.auth import hash_password, norm_phone
from app.database import Base, SessionLocal, engine
from app.models import User


def main() -> None:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        admin_email = os.getenv("ADMIN_EMAIL", "admin@devicehub.io").strip().lower()
        admin_name = os.getenv("ADMIN_NAME", "Admin Singh").strip()
        admin_pw = os.getenv("ADMIN_PASSWORD", "Admin@123")

        admin = db.query(User).filter(User.email == admin_email).first()
        if not admin:
            admin = User(
                name=admin_name,
                email=admin_email,
                password=hash_password(admin_pw),
                role="admin",
            )
            db.add(admin)
            print(f"Created admin user: {admin_email}")
        else:
            print(f"Admin already exists: {admin_email}")

        user_email = os.getenv("USER_EMAIL", "user@devicehub.io").strip().lower()
        user_phone = norm_phone(os.getenv("USER_PHONE", "+919820011234"))
        user_name = os.getenv("USER_NAME", "Test User").strip()
        user_pw = os.getenv("USER_PASSWORD", "User@123")

        user = db.query(User).filter(User.email == user_email).first()
        if not user:
            user = User(
                name=user_name,
                email=user_email,
                phone=user_phone,
                password=hash_password(user_pw),
                role="user",
            )
            db.add(user)
            print(f"Created test user: {user_email} / {user_phone}")
        else:
            print(f"Test user already exists: {user_email}")

        db.commit()
    finally:
        db.close()


if __name__ == "__main__":
    main()
