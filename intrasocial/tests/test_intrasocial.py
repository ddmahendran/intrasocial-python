"""Automated tests covering OOP models, decorators, generators, E2EE, asyncio, and REST API."""

from __future__ import annotations

import asyncio
import importlib.util
import tempfile
import unittest
from pathlib import Path

from intrasocial.config import Settings
from intrasocial.models.domain import Comment, Message, Post, User, UserRole
from intrasocial.security.crypto import hash_password, issue_access_token, verify_access_token, verify_password
from intrasocial.security.decorators import (
    AuthenticationError,
    AuthorizationError,
    auth_session,
    require_login,
    require_role,
)
from intrasocial.services.feed_generator import iter_feed_posts, iter_paginated_feed
from intrasocial.storage.database import DatabaseManager

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None
HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None and importlib.util.find_spec("httpx") is not None


class TestDomainDecoratorsAndGenerators(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmpdir.name) / "test.db")
        self.db = DatabaseManager(self.db_path)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_oop_domain_validation(self) -> None:
        user = User(username="Alice.Dev", display_name="Alice", role=UserRole.ADMIN, bio="Platform")
        self.assertEqual(user.username, "alice.dev")
        self.assertTrue(user.can_moderate())

        with self.assertRaises(ValueError):
            User(username="x")

        post = Post(author_id=1, title="Launch", content="Hello LAN team!", channel="engineering")
        self.assertEqual(post.channel, "engineering")
        self.assertEqual(post.summary(10), "Hello LAN…")

        with self.assertRaises(ValueError):
            Post(author_id=1, title="Bad", content="x", channel="invalid")

        comment = Comment(post_id=1, author_id=1, content="Looks solid")
        self.assertEqual(comment.content, "Looks solid")

        msg = Message(sender_id=1, recipient_id=2, ciphertext_b64="abc", nonce_b64="def", sender_public_key_b64="ghi")
        self.assertTrue(msg.is_encrypted())

    def test_scrypt_password_and_hmac_tokens(self) -> None:
        pw_hash = hash_password("lan-secret-123")
        self.assertTrue(verify_password("lan-secret-123", pw_hash))
        self.assertFalse(verify_password("wrong-password", pw_hash))

        token = issue_access_token(7, "alice", "admin", secret="test-signing-key", ttl_seconds=60)
        claims = verify_access_token(token, secret="test-signing-key")
        self.assertIsNotNone(claims)
        assert claims is not None
        self.assertEqual(claims["sub"], 7)
        self.assertIsNone(verify_access_token(token, secret="wrong-key"))

    def test_decorators_enforce_login_and_role(self) -> None:
        @require_login
        def protected_action(current_user: User | None = None) -> str:
            assert current_user is not None
            return f"ok:{current_user.username}"

        @require_role(UserRole.ADMIN)
        def admin_only_action(current_user: User | None = None) -> str:
            assert current_user is not None
            return f"admin:{current_user.username}"

        with self.assertRaises(AuthenticationError):
            protected_action()

        member = User(id=1, username="bob", role=UserRole.MEMBER)
        admin = User(id=2, username="alice", role=UserRole.ADMIN)

        with auth_session(member):
            self.assertEqual(protected_action(), "ok:bob")
            with self.assertRaises(AuthorizationError):
                admin_only_action()

        self.assertEqual(admin_only_action(current_user=admin), "admin:alice")

    def test_generator_paginated_feed_loader(self) -> None:
        u = self.db.create_user(
            User(
                username="alice",
                display_name="Alice",
                role=UserRole.ADMIN,
                password_hash="h",
                public_key_b64="pk",
                encrypted_private_key="ek",
            )
        )
        assert u.id is not None
        for idx in range(1, 8):
            self.db.create_post(
                Post(
                    author_id=u.id,
                    title=f"Post {idx}",
                    content=f"Body {idx}",
                    channel="general",
                )
            )

        pages = list(iter_paginated_feed(self.db, page_size=3))
        self.assertEqual(len(pages), 3)
        self.assertEqual([len(p.items) for p in pages], [3, 3, 1])
        self.assertTrue(pages[0].has_more)
        self.assertFalse(pages[2].has_more)

        streamed_titles = [p.title for p in iter_feed_posts(self.db, page_size=2)]
        self.assertEqual(streamed_titles, [f"Post {i}" for i in range(7, 0, -1)])

    def test_rss_parser_ssrf_and_async_webhooks(self) -> None:
        from intrasocial.services.integrations import (
            IntegrationService,
            parse_rss_xml,
            validate_public_http_url,
        )

        xml_doc = (
            "<rss><channel>"
            "<item><title>LAN Release</title><link>https://example.org/1</link></item>"
            "</channel></rss>"
        )
        items = parse_rss_xml(xml_doc, limit=5)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["title"], "LAN Release")

        with self.assertRaises(ValueError):
            validate_public_http_url("http://127.0.0.1:8000/secret")
        with self.assertRaises(ValueError):
            validate_public_http_url("file:///etc/passwd")

        svc = IntegrationService(
            self.db,
            Settings(
                db_path=self.db_path,
                auth_secret="s",
                webhook_secret="",
                api_url="http://127.0.0.1:8000",
                weather_lat=0.0,
                weather_lon=0.0,
                rss_url="https://example.org/rss.xml",
            ),
        )
        svc.ingest_webhook("ci", "deploy", {"ok": True})
        events = asyncio.run(svc.fetch_recent_webhooks_async(limit=5))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["source"], "ci")


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography package not installed in container")
class TestEndToEndEncryption(unittest.TestCase):
    def test_x25519_aes_gcm_roundtrip_and_tamper_detection(self) -> None:
        from cryptography.exceptions import InvalidTag

        from intrasocial.security.crypto import (
            decrypt_message_text,
            decrypt_private_key_from_storage,
            encrypt_message_text,
            encrypt_private_key_for_storage,
            generate_x25519_keypair,
        )

        alice_pub, alice_priv = generate_x25519_keypair()
        bob_pub, bob_priv = generate_x25519_keypair()

        wrapped = encrypt_private_key_for_storage(alice_priv, "alice-pass-99")
        self.assertEqual(decrypt_private_key_from_storage(wrapped, "alice-pass-99"), alice_priv)

        ct_b64, nonce_b64 = encrypt_message_text("Meet in Room 4B at 15:00", alice_priv, bob_pub)
        decrypted = decrypt_message_text(ct_b64, nonce_b64, bob_priv, alice_pub)
        self.assertEqual(decrypted, "Meet in Room 4B at 15:00")

        # Tampering ciphertext must fail GCM authentication tag verification
        tampered = ("A" if ct_b64[0] != "A" else "B") + ct_b64[1:]
        with self.assertRaises(InvalidTag):
            decrypt_message_text(tampered, nonce_b64, bob_priv, alice_pub)


@unittest.skipUnless(HAS_FASTAPI and HAS_CRYPTOGRAPHY, "fastapi/httpx/cryptography not installed in container")
class TestFastAPIEndToEnd(unittest.TestCase):
    def test_api_flow_and_async_integrations(self) -> None:
        from fastapi.testclient import TestClient

        from intrasocial.api.main import create_app

        with tempfile.TemporaryDirectory() as tmpdir:
            settings = Settings(
                db_path=str(Path(tmpdir) / "api.db"),
                auth_secret="unit-test-secret",
                webhook_secret="",
                api_url="http://127.0.0.1:8000",
                weather_lat=37.77,
                weather_lon=-122.41,
                rss_url="https://hnrss.org/newest?count=3",
            )
            client = TestClient(create_app(settings))

            r1 = client.post(
                "/auth/register",
                json={"username": "alice", "password": "password123", "display_name": "Alice"},
            )
            self.assertEqual(r1.status_code, 201)
            alice = r1.json()
            self.assertEqual(alice["user"]["role"], "admin")

            r2 = client.post(
                "/auth/register",
                json={"username": "bob", "password": "password456", "display_name": "Bob"},
            )
            self.assertEqual(r2.status_code, 201)
            bob = r2.json()
            self.assertEqual(bob["user"]["role"], "member")

            alice_headers = {"Authorization": f"Bearer {alice['access_token']}"}
            bob_headers = {"Authorization": f"Bearer {bob['access_token']}"}

            # Post + comment + paginated feed
            p = client.post(
                "/posts",
                headers=alice_headers,
                json={"title": "LAN Kickoff", "content": "Welcome aboard", "channel": "announcements"},
            )
            self.assertEqual(p.status_code, 201)
            post_id = p.json()["id"]

            feed = client.get("/posts?limit=5", headers=bob_headers)
            self.assertEqual(feed.status_code, 200)
            self.assertEqual(len(feed.json()["items"]), 1)

            # Webhook ingestion + concurrent asyncio digest
            wh = client.post(
                "/integrations/webhooks",
                json={"source": "git", "event_type": "push", "payload": {"branch": "main"}},
            )
            self.assertEqual(wh.status_code, 201)

            digest = client.get("/integrations/digest", headers=alice_headers)
            self.assertEqual(digest.status_code, 200)
            self.assertIn("weather", digest.json())
            self.assertEqual(len(digest.json()["webhooks"]), 1)

            # RBAC check: Bob cannot promote users
            forbidden = client.patch(
                f"/users/{bob['user']['id']}/role",
                headers=bob_headers,
                json={"role": "admin"},
            )
            self.assertEqual(forbidden.status_code, 403)

@unittest.skipUnless(HAS_FASTAPI and HAS_CRYPTOGRAPHY, "fastapi/httpx/cryptography not installed in container")
class TestRateLimiting(unittest.TestCase):
    def setUp(self) -> None:
        from intrasocial.api.main import _rate_attempts

        _rate_attempts.clear()

    def _make_settings(self, tmpdir: str) -> Settings:
        return Settings(
            db_path=str(Path(tmpdir) / "ratelimit.db"),
            auth_secret="unit-test-secret",
            webhook_secret="",
            api_url="http://127.0.0.1:8000",
            weather_lat=37.77,
            weather_lon=-122.41,
            rss_url="https://hnrss.org/newest?count=3",
        )

    def test_register_rate_limit_429(self) -> None:
        from fastapi.testclient import TestClient

        from intrasocial.api.main import create_app

        with tempfile.TemporaryDirectory() as tmpdir:
            client = TestClient(create_app(self._make_settings(tmpdir)))
            for i in range(5):
                resp = client.post(
                    "/auth/register",
                    json={"username": f"rateregister{i}", "password": "password123"},
                )
                self.assertNotEqual(resp.status_code, 429)
            resp = client.post(
                "/auth/register",
                json={"username": "rateregisterblocked", "password": "password123"},
            )
            self.assertEqual(resp.status_code, 429)

    def test_login_rate_limit_429(self) -> None:
        from fastapi.testclient import TestClient

        from intrasocial.api.main import create_app

        with tempfile.TemporaryDirectory() as tmpdir:
            client = TestClient(create_app(self._make_settings(tmpdir)))
            for _ in range(5):
                resp = client.post(
                    "/auth/login",
                    json={"username": "nobody", "password": "wrong"},
                )
                self.assertNotEqual(resp.status_code, 429)
            resp = client.post(
                "/auth/login",
                json={"username": "nobody", "password": "wrong"},
            )
            self.assertEqual(resp.status_code, 429)

    def test_rate_limit_window_reset(self) -> None:
        from fastapi.testclient import TestClient

        from intrasocial.api.main import create_app
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmpdir:
            client = TestClient(create_app(self._make_settings(tmpdir)))
            with patch("intrasocial.api.main.time.time") as mock_time:
                mock_time.return_value = 1000.0
                for _ in range(5):
                    resp = client.post(
                        "/auth/login",
                        json={"username": "nobody", "password": "wrong"},
                    )
                    self.assertNotEqual(resp.status_code, 429)
                resp = client.post(
                    "/auth/login",
                    json={"username": "nobody", "password": "wrong"},
                )
                self.assertEqual(resp.status_code, 429)

                mock_time.return_value = 1000.0 + 61
                resp = client.post(
                    "/auth/login",
                    json={"username": "nobody", "password": "wrong"},
                )
                self.assertNotEqual(resp.status_code, 429)


if __name__ == "__main__":
    unittest.main()
