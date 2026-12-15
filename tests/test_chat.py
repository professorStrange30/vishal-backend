import os
import tempfile
import unittest

from fastapi.testclient import TestClient


class TwoPersonChatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        os.environ["DATABASE_URL"] = f"sqlite:///{os.path.join(cls._tmp.name, 'test_chat.db')}"
        os.environ["UPLOAD_DIR"] = os.path.join(cls._tmp.name, "uploads")
        os.environ["SECRET_KEY"] = "test-secret-key-for-chat"

        from app.auth import hash_password
        from app.database import SessionLocal, ensure_schema
        from app.main import app
        from app.models import User

        ensure_schema()
        db = SessionLocal()
        try:
            admin = User(name="Admin", email="admin@test.io", password=hash_password("pass1234"), role="admin")
            alice = User(name="Alice", email="alice@test.io", password=hash_password("pass1234"), role="user")
            bob = User(name="Bob", email="bob@test.io", password=hash_password("pass1234"), role="user")
            db.add_all([admin, alice, bob])
            db.commit()
        finally:
            db.close()

        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls) -> None:
        from app.database import engine

        engine.dispose()
        cls._tmp.cleanup()

    def _login(self, identifier: str, password: str = "pass1234") -> dict:
        res = self.client.post("/api/auth/login", json={"identifier": identifier, "password": password})
        self.assertEqual(res.status_code, 200, res.text)
        data = res.json()
        return {"token": data["token"], "user": data["user"]}

    def test_two_person_chat_flow_and_privacy(self) -> None:
        admin = self._login("admin@test.io")
        alice = self._login("alice@test.io")
        bob = self._login("bob@test.io")

        h_admin = {"Authorization": f"Bearer {admin['token']}"}
        h_alice = {"Authorization": f"Bearer {alice['token']}"}
        h_bob = {"Authorization": f"Bearer {bob['token']}"}

        # Alice lists contacts (sees Admin first)
        contacts_res = self.client.get("/api/chat/contacts", headers=h_alice)
        self.assertEqual(contacts_res.status_code, 200)
        contacts = contacts_res.json()
        self.assertEqual(contacts[0]["id"], admin["user"]["id"])

        # Alice cannot start a chat with herself
        self_res = self.client.post(f"/api/chat/threads/with/{alice['user']['id']}", headers=h_alice)
        self.assertEqual(self_res.status_code, 422)

        # Alice creates/opens 1-on-1 thread with Admin
        t_res = self.client.post(f"/api/chat/threads/with/{admin['user']['id']}", headers=h_alice)
        self.assertEqual(t_res.status_code, 200)
        thread_id = t_res.json()["id"]

        # Opening from Admin side returns the exact same thread
        t_res2 = self.client.post(f"/api/chat/threads/with/{alice['user']['id']}", headers=h_admin)
        self.assertEqual(t_res2.status_code, 200)
        self.assertEqual(t_res2.json()["id"], thread_id)

        # Alice sends a message to Admin
        send_res = self.client.post(
            f"/api/chat/threads/{thread_id}/messages",
            headers=h_alice,
            json={"body": "Hello Admin"},
        )
        self.assertEqual(send_res.status_code, 200)
        msg1 = send_res.json()
        self.assertEqual(msg1["sender_id"], alice["user"]["id"])
        self.assertEqual(msg1["recipient_id"], admin["user"]["id"])
        self.assertEqual(msg1["body"], "Hello Admin")

        # Empty message rejected
        empty_res = self.client.post(
            f"/api/chat/threads/{thread_id}/messages",
            headers=h_alice,
            json={"body": "   "},
        )
        self.assertEqual(empty_res.status_code, 422)

        # Bob (3rd person) cannot read or post in Alice-Admin thread
        bob_read = self.client.get(f"/api/chat/threads/{thread_id}/messages", headers=h_bob)
        self.assertEqual(bob_read.status_code, 403)
        bob_send = self.client.post(
            f"/api/chat/threads/{thread_id}/messages",
            headers=h_bob,
            json={"body": "Intruder"},
        )
        self.assertEqual(bob_send.status_code, 403)

        # Admin unread count is 1
        unread_admin = self.client.get("/api/chat/unread-count", headers=h_admin).json()
        self.assertEqual(unread_admin["unread_count"], 1)

        # Admin fetches messages -> marks read
        msgs_res = self.client.get(f"/api/chat/threads/{thread_id}/messages", headers=h_admin)
        self.assertEqual(msgs_res.status_code, 200)
        self.assertEqual(len(msgs_res.json()["messages"]), 1)

        unread_admin_after = self.client.get("/api/chat/unread-count", headers=h_admin).json()
        self.assertEqual(unread_admin_after["unread_count"], 0)

        # Admin replies -> Alice fetches incrementally via after_id
        reply_res = self.client.post(
            f"/api/chat/threads/{thread_id}/messages",
            headers=h_admin,
            json={"body": "Hi Alice!"},
        )
        self.assertEqual(reply_res.status_code, 200)

        inc_res = self.client.get(
            f"/api/chat/threads/{thread_id}/messages",
            params={"after_id": msg1["id"]},
            headers=h_alice,
        )
        self.assertEqual(inc_res.status_code, 200)
        inc_msgs = inc_res.json()["messages"]
        self.assertEqual(len(inc_msgs), 1)
        self.assertEqual(inc_msgs[0]["body"], "Hi Alice!")

    def test_websocket_realtime_chat(self) -> None:
        admin = self._login("admin@test.io")
        alice = self._login("alice@test.io")
        h_admin = {"Authorization": f"Bearer {admin['token']}"}

        t_res = self.client.post(f"/api/chat/threads/with/{alice['user']['id']}", headers=h_admin)
        self.assertEqual(t_res.status_code, 200)
        thread_id = t_res.json()["id"]

        with (
            self.client.websocket_connect(f"/ws/chat?token={admin['token']}") as ws_admin,
            self.client.websocket_connect(f"/ws/chat?token={alice['token']}") as ws_alice,
        ):
            self.assertEqual(ws_admin.receive_json()["type"], "connected")
            self.assertEqual(ws_alice.receive_json()["type"], "connected")

            ws_admin.send_json({
                "type": "send",
                "thread_id": thread_id,
                "body": "Instant WS hello",
                "client_msg_id": -1,
            })

            alice_ev = ws_alice.receive_json()
            admin_ev = ws_admin.receive_json()
            self.assertEqual(alice_ev["type"], "message")
            self.assertEqual(alice_ev["message"]["body"], "Instant WS hello")
            self.assertEqual(admin_ev["type"], "message")
            self.assertEqual(admin_ev["client_msg_id"], -1)

            ws_alice.send_json({"type": "mark_read", "thread_id": thread_id})
            read_ev = ws_admin.receive_json()
            self.assertEqual(read_ev["type"], "read")
            self.assertEqual(read_ev["thread_id"], thread_id)
            self.assertIn(alice_ev["message"]["id"], read_ev["message_ids"])


if __name__ == "__main__":
    unittest.main()
