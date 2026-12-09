"""Object-oriented domain models for IntraSocial."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
VALID_CHANNELS = ("general", "engineering", "announcements")


class UserRole(str, Enum):
    MEMBER = "member"
    ADMIN = "admin"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(slots=True)
class BaseEntity:
    """Shared entity metadata with deterministic timestamp defaults."""

    id: int | None = None
    created_at: str = field(default_factory=utc_now_iso)


@dataclass(slots=True)
class User(BaseEntity):
    """Represents a registered team member on the LAN."""

    username: str = ""
    display_name: str = ""
    role: UserRole = UserRole.MEMBER
    bio: str = ""
    password_hash: str = ""
    public_key_b64: str = ""
    encrypted_private_key: str = ""

    def __post_init__(self) -> None:
        self.username = self.username.strip().lower()
        if not _USERNAME_RE.match(self.username):
            raise ValueError(
                "Username must be 3-32 characters (letters, digits, '.', '_', or '-')."
            )
        self.display_name = self.display_name.strip() or self.username
        if isinstance(self.role, str):
            self.role = UserRole(self.role.lower())
        self.bio = self.bio.strip()[:280]

    def can_moderate(self) -> bool:
        return self.role == UserRole.ADMIN

    def update_profile(self, *, display_name: str | None = None, bio: str | None = None) -> None:
        if display_name is not None:
            cleaned = display_name.strip()
            if not cleaned:
                raise ValueError("Display name cannot be empty.")
            self.display_name = cleaned[:64]
        if bio is not None:
            self.bio = bio.strip()[:280]

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "role": self.role.value,
            "bio": self.bio,
            "public_key_b64": self.public_key_b64,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class Post(BaseEntity):
    """Represents an internal feed post."""

    author_id: int = 0
    author_username: str = ""
    author_display_name: str = ""
    author_role: str = UserRole.MEMBER.value
    title: str = ""
    content: str = ""
    channel: str = "general"
    comment_count: int = 0

    def __post_init__(self) -> None:
        self.title = self.title.strip()
        self.content = self.content.strip()
        self.channel = self.channel.strip().lower() or "general"
        self.validate()

    def validate(self) -> None:
        if not self.title or len(self.title) > 140:
            raise ValueError("Post title must be between 1 and 140 characters.")
        if not self.content or len(self.content) > 4000:
            raise ValueError("Post content must be between 1 and 4000 characters.")
        if self.channel not in VALID_CHANNELS:
            raise ValueError(f"Channel must be one of: {', '.join(VALID_CHANNELS)}.")

    def summary(self, max_chars: int = 120) -> str:
        if len(self.content) <= max_chars:
            return self.content
        return f"{self.content[: max_chars - 1].rstrip()}…"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name,
            "author_role": self.author_role,
            "title": self.title,
            "content": self.content,
            "channel": self.channel,
            "comment_count": self.comment_count,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class Comment(BaseEntity):
    """Represents a threaded reply on a feed post."""

    post_id: int = 0
    author_id: int = 0
    author_username: str = ""
    author_display_name: str = ""
    content: str = ""

    def __post_init__(self) -> None:
        self.content = self.content.strip()
        if not self.content or len(self.content) > 1000:
            raise ValueError("Comment must be between 1 and 1000 characters.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "post_id": self.post_id,
            "author_id": self.author_id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name,
            "content": self.content,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class Message(BaseEntity):
    """Represents an end-to-end encrypted direct message (ciphertext only at rest)."""

    sender_id: int = 0
    recipient_id: int = 0
    ciphertext_b64: str = ""
    nonce_b64: str = ""
    sender_public_key_b64: str = ""
    recipient_public_key_b64: str = ""

    def __post_init__(self) -> None:
        if self.sender_id <= 0 or self.recipient_id <= 0:
            raise ValueError("Both sender_id and recipient_id must be positive integers.")
        if not self.ciphertext_b64 or not self.nonce_b64:
            raise ValueError("Encrypted messages require ciphertext_b64 and nonce_b64.")

    def is_encrypted(self) -> bool:
        return bool(self.ciphertext_b64 and self.nonce_b64 and self.sender_public_key_b64)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "ciphertext_b64": self.ciphertext_b64,
            "nonce_b64": self.nonce_b64,
            "sender_public_key_b64": self.sender_public_key_b64,
            "recipient_public_key_b64": self.recipient_public_key_b64,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class WebhookEvent(BaseEntity):
    """Represents an incoming LAN webhook payload."""

    source: str = ""
    event_type: str = ""
    payload_json: str = "{}"

    def __post_init__(self) -> None:
        self.source = self.source.strip()[:64] or "lan-webhook"
        self.event_type = self.event_type.strip()[:64] or "notification"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "event_type": self.event_type,
            "payload_json": self.payload_json,
            "created_at": self.created_at,
        }
