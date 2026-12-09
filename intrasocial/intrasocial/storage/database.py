"""Parameterized SQLite storage layer for IntraSocial."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator

from intrasocial.models.domain import (
    Comment,
    Message,
    Post,
    User,
    UserRole,
    WebhookEvent,
)


class DatabaseManager:
    """Thread-safe parameterized SQLite persistence manager with WAL mode."""

    def __init__(self, db_path: str = "intrasocial.db") -> None:
        self.db_path = db_path
        self.init_schema()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'member',
                    bio TEXT NOT NULL DEFAULT '',
                    password_hash TEXT NOT NULL,
                    public_key_b64 TEXT NOT NULL,
                    encrypted_private_key TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS posts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    channel TEXT NOT NULL DEFAULT 'general',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS comments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
                    author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    ciphertext_b64 TEXT NOT NULL,
                    nonce_b64 TEXT NOT NULL,
                    sender_public_key_b64 TEXT NOT NULL,
                    recipient_public_key_b64 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webhook_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_posts_channel_id ON posts(channel, id DESC);
                CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, id ASC);
                CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_id, recipient_id, id ASC);
                """
            )

    # --- Users ---
    def count_users(self) -> int:
        with self.connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"]) if row else 0

    def create_user(self, user: User) -> User:
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO users (
                    username, display_name, role, bio, password_hash,
                    public_key_b64, encrypted_private_key, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user.username,
                    user.display_name,
                    user.role.value,
                    user.bio,
                    user.password_hash,
                    user.public_key_b64,
                    user.encrypted_private_key,
                    user.created_at,
                ),
            )
            user.id = int(cur.lastrowid)
        return user

    def _row_to_user(self, row: sqlite3.Row) -> User:
        return User(
            id=int(row["id"]),
            username=row["username"],
            display_name=row["display_name"],
            role=UserRole(row["role"]),
            bio=row["bio"],
            password_hash=row["password_hash"],
            public_key_b64=row["public_key_b64"],
            encrypted_private_key=row["encrypted_private_key"],
            created_at=row["created_at"],
        )

    def get_user_by_id(self, user_id: int) -> User | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._row_to_user(row) if row else None

    def get_user_by_username(self, username: str) -> User | None:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username.strip().lower(),)
            ).fetchone()
            return self._row_to_user(row) if row else None

    def list_users(self) -> list[User]:
        with self.connection() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY username ASC").fetchall()
            return [self._row_to_user(r) for r in rows]

    def update_user_profile(self, user: User) -> User:
        with self.connection() as conn:
            conn.execute(
                "UPDATE users SET display_name = ?, bio = ?, role = ? WHERE id = ?",
                (user.display_name, user.bio, user.role.value, user.id),
            )
        return user

    # --- Posts & Comments ---
    def create_post(self, post: Post) -> Post:
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO posts (author_id, title, content, channel, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (post.author_id, post.title, post.content, post.channel, post.created_at),
            )
            post.id = int(cur.lastrowid)
        return post

    def _row_to_post(self, row: sqlite3.Row) -> Post:
        return Post(
            id=int(row["id"]),
            author_id=int(row["author_id"]),
            author_username=row["author_username"],
            author_display_name=row["author_display_name"],
            author_role=row["author_role"],
            title=row["title"],
            content=row["content"],
            channel=row["channel"],
            comment_count=int(row["comment_count"]),
            created_at=row["created_at"],
        )

    def get_post_by_id(self, post_id: int) -> Post | None:
        with self.connection() as conn:
            row = conn.execute(
                """
                SELECT p.*, u.username AS author_username, u.display_name AS author_display_name,
                       u.role AS author_role,
                       (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
                FROM posts p
                JOIN users u ON u.id = p.author_id
                WHERE p.id = ?
                """,
                (post_id,),
            ).fetchone()
            return self._row_to_post(row) if row else None

    def fetch_posts_slice(
        self,
        *,
        limit: int = 10,
        cursor: int | None = None,
        channel: str | None = None,
    ) -> list[Post]:
        clauses: list[str] = []
        params: list[object] = []
        if cursor is not None:
            clauses.append("p.id < ?")
            params.append(cursor)
        if channel and channel != "all":
            clauses.append("p.channel = ?")
            params.append(channel.strip().lower())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        sql = f"""
            SELECT p.*, u.username AS author_username, u.display_name AS author_display_name,
                   u.role AS author_role,
                   (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
            FROM posts p
            JOIN users u ON u.id = p.author_id
            {where_sql}
            ORDER BY p.id DESC
            LIMIT ?
        """
        with self.connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [self._row_to_post(r) for r in rows]

    def delete_post(self, post_id: int) -> bool:
        with self.connection() as conn:
            cur = conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
            return cur.rowcount > 0

    def create_comment(self, comment: Comment) -> Comment:
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO comments (post_id, author_id, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (comment.post_id, comment.author_id, comment.content, comment.created_at),
            )
            comment.id = int(cur.lastrowid)
        return comment

    def list_comments(self, post_id: int) -> list[Comment]:
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT c.*, u.username AS author_username, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.id = c.author_id
                WHERE c.post_id = ?
                ORDER BY c.id ASC
                """,
                (post_id,),
            ).fetchall()
            return [
                Comment(
                    id=int(r["id"]),
                    post_id=int(r["post_id"]),
                    author_id=int(r["author_id"]),
                    author_username=r["author_username"],
                    author_display_name=r["author_display_name"],
                    content=r["content"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    # --- Encrypted Direct Messages ---
    def create_message(self, message: Message) -> Message:
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO messages (
                    sender_id, recipient_id, ciphertext_b64, nonce_b64,
                    sender_public_key_b64, recipient_public_key_b64, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message.sender_id,
                    message.recipient_id,
                    message.ciphertext_b64,
                    message.nonce_b64,
                    message.sender_public_key_b64,
                    message.recipient_public_key_b64,
                    message.created_at,
                ),
            )
            message.id = int(cur.lastrowid)
        return message

    def list_conversation(self, user_a: int, user_b: int, limit: int = 50) -> list[Message]:
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM messages
                WHERE (sender_id = ? AND recipient_id = ?)
                   OR (sender_id = ? AND recipient_id = ?)
                ORDER BY id ASC
                LIMIT ?
                """,
                (user_a, user_b, user_b, user_a, limit),
            ).fetchall()
            return [
                Message(
                    id=int(r["id"]),
                    sender_id=int(r["sender_id"]),
                    recipient_id=int(r["recipient_id"]),
                    ciphertext_b64=r["ciphertext_b64"],
                    nonce_b64=r["nonce_b64"],
                    sender_public_key_b64=r["sender_public_key_b64"],
                    recipient_public_key_b64=r["recipient_public_key_b64"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    # --- Webhook Events ---
    def record_webhook_event(self, event: WebhookEvent) -> WebhookEvent:
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO webhook_events (source, event_type, payload_json, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (event.source, event.event_type, event.payload_json, event.created_at),
            )
            event.id = int(cur.lastrowid)
        return event

    def list_webhook_events(self, limit: int = 10) -> list[WebhookEvent]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM webhook_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [
                WebhookEvent(
                    id=int(r["id"]),
                    source=r["source"],
                    event_type=r["event_type"],
                    payload_json=r["payload_json"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]
