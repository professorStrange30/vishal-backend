import io
import os
import sys
import tempfile
import unittest

from fastapi.testclient import TestClient


class RecordingUploadAndStreamTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        db_url = f"sqlite:///{os.path.join(cls._tmp.name, 'test_recordings.db')}"
        upload_dir = os.path.join(cls._tmp.name, "uploads")
        os.environ["DATABASE_URL"] = db_url
        os.environ["UPLOAD_DIR"] = upload_dir
        os.environ["SECRET_KEY"] = "test-secret-key-for-recordings-32b"

        if "app.database" in sys.modules:
            from pathlib import Path
            from sqlalchemy import create_engine
            from sqlalchemy.orm import sessionmaker
            import app.config as cfg
            import app.database as db_mod
            import app.main as main_mod

            cfg.UPLOAD_DIR = Path(upload_dir)
            cfg.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            main_mod.UPLOAD_DIR = cfg.UPLOAD_DIR
            db_mod.engine = create_engine(db_url, connect_args={"check_same_thread": False})
            db_mod.SessionLocal = sessionmaker(bind=db_mod.engine, autoflush=False, autocommit=False)
            main_mod.engine = db_mod.engine
            main_mod.SessionLocal = db_mod.SessionLocal

        from app.auth import hash_password
        from app.database import SessionLocal, ensure_schema
        from app.main import app
        from app.models import User

        ensure_schema()
        db = SessionLocal()
        try:
            admin = User(name="Admin", email="admin_rec@test.io", password=hash_password("pass1234"), role="admin")
            user = User(name="User", email="user_rec@test.io", password=hash_password("pass1234"), role="user")
            db.add_all([admin, user])
            db.commit()
        finally:
            db.close()

        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls) -> None:
        from app.database import engine

        engine.dispose()
        cls._tmp.cleanup()

    def _login(self, identifier: str, password: str = "pass1234") -> str:
        res = self.client.post("/api/auth/login", json={"identifier": identifier, "password": password})
        self.assertEqual(res.status_code, 200, res.text)
        return res.json()["token"]

    def test_upload_octet_stream_resolves_audio_mime_and_streams_range(self) -> None:
        user_tok = self._login("user_rec@test.io")
        admin_tok = self._login("admin_rec@test.io")
        h_user = {"Authorization": f"Bearer {user_tok}"}
        h_admin = {"Authorization": f"Bearer {admin_tok}"}

        consent_res = self.client.post(
            "/api/consent",
            headers=h_user,
            json={"granted": True, "recording_enabled": True},
        )
        self.assertEqual(consent_res.status_code, 200, consent_res.text)

        payload = b"ftypM4A " + os.urandom(128)
        up_res = self.client.post(
            "/api/recordings",
            headers=h_user,
            data={
                "client_uuid": "rec-uuid-1",
                "name": "Call +15550100",
                "date": "2026-12-15T10:00:00Z",
                "duration": "5",
            },
            files={"file": ("call_1.m4a", io.BytesIO(payload), "application/octet-stream")},
        )
        self.assertEqual(up_res.status_code, 200, up_res.text)
        rec_id = up_res.json()["id"]

        # Stream full audio via query token (used by web admin portal)
        full_res = self.client.get(f"/api/recordings/{rec_id}/audio?token={admin_tok}")
        self.assertEqual(full_res.status_code, 200, full_res.text)
        self.assertEqual(full_res.headers.get("content-type"), "audio/mp4")
        self.assertEqual(full_res.content, payload)

        # Stream partial HTTP Range
        range_res = self.client.get(
            f"/api/recordings/{rec_id}/audio",
            headers={**h_admin, "Range": "bytes=10-49"},
        )
        self.assertEqual(range_res.status_code, 206, range_res.text)
        self.assertEqual(range_res.headers.get("content-range"), f"bytes 10-49/{len(payload)}")
        self.assertEqual(range_res.content, payload[10:50])


if __name__ == "__main__":
    unittest.main()
