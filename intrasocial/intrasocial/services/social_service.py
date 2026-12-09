"""High-level OOP business service orchestrating auth, posts, comments, and E2EE messages."""

from __future__ import annotations

from intrasocial.config import Settings
from intrasocial.models.domain import Comment, Message, Post, User, UserRole
from intrasocial.security.crypto import (
    decrypt_private_key_from_storage,
    encrypt_private_key_for_storage,
    generate_x25519_keypair,
    hash_password,
    issue_access_token,
    verify_access_token,
    verify_password,
)
from intrasocial.security.decorators import (
    AuthenticationError,
    AuthorizationError,
    require_login,
    require_role,
)
from intrasocial.services.feed_generator import FeedPage, iter_paginated_feed
from intrasocial.storage.database import DatabaseManager


class SocialService:
    """Core IntraSocial service coordinating persistence, RBAC decorators, and E2EE keys."""

    def __init__(self, db: DatabaseManager, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    # --- Registration & Login ---
    def register_user(
        self,
        *,
        username: str,
        password: str,
        display_name: str = "",
        bio: str = "",
        role: UserRole | str = UserRole.MEMBER,
    ) -> tuple[User, str, str]:
        """Register a user, generate an X25519 keypair, and return (user, token, private_key_b64)."""
        existing = self.db.get_user_by_username(username)
        if existing is not None:
            raise ValueError(f"Username '{username.strip().lower()}' is already registered.")

        # First registered user becomes admin automatically unless explicitly overridden;
        # subsequent self-registrations default to member unless promoted by an admin.
        resolved_role = role if isinstance(role, UserRole) else UserRole(str(role).lower())
        if self.db.count_users() == 0:
            resolved_role = UserRole.ADMIN
        elif resolved_role == UserRole.ADMIN:
            resolved_role = UserRole.MEMBER

        pub_b64, priv_b64 = generate_x25519_keypair()
        pw_hash = hash_password(password)
        wrapped_priv = encrypt_private_key_for_storage(priv_b64, password)

        user = User(
            username=username,
            display_name=display_name or username,
            role=resolved_role,
            bio=bio,
            password_hash=pw_hash,
            public_key_b64=pub_b64,
            encrypted_private_key=wrapped_priv,
        )
        saved = self.db.create_user(user)
        assert saved.id is not None
        token = issue_access_token(
            saved.id,
            saved.username,
            saved.role.value,
            self.settings.auth_secret,
            self.settings.token_ttl_seconds,
        )
        return saved, token, priv_b64

    def login_user(self, *, username: str, password: str) -> tuple[User, str, str]:
        """Authenticate user credentials and unlock their X25519 private key."""
        user = self.db.get_user_by_username(username)
        if user is None or not verify_password(password, user.password_hash):
            raise AuthenticationError("Invalid username or password.")
        assert user.id is not None
        priv_b64 = decrypt_private_key_from_storage(user.encrypted_private_key, password)
        token = issue_access_token(
            user.id,
            user.username,
            user.role.value,
            self.settings.auth_secret,
            self.settings.token_ttl_seconds,
        )
        return user, token, priv_b64

    def authenticate_token(self, token: str) -> User:
        claims = verify_access_token(token, self.settings.auth_secret)
        if not claims:
            raise AuthenticationError("Invalid or expired session token.")
        user = self.db.get_user_by_id(int(claims["sub"]))
        if user is None:
            raise AuthenticationError("Authenticated user no longer exists.")
        return user

    # --- User Profiles & RBAC ---
    @require_login
    def list_directory(self, *, current_user: User | None = None) -> list[User]:
        return self.db.list_users()

    @require_login
    def update_own_profile(
        self,
        *,
        display_name: str | None = None,
        bio: str | None = None,
        current_user: User | None = None,
    ) -> User:
        assert current_user is not None
        current_user.update_profile(display_name=display_name, bio=bio)
        return self.db.update_user_profile(current_user)

    @require_role(UserRole.ADMIN)
    def set_user_role(
        self,
        *,
        target_user_id: int,
        new_role: UserRole | str,
        current_user: User | None = None,
    ) -> User:
        target = self.db.get_user_by_id(target_user_id)
        if target is None:
            raise LookupError("Target user not found.")
        target.role = new_role if isinstance(new_role, UserRole) else UserRole(str(new_role).lower())
        return self.db.update_user_profile(target)

    # --- Posts & Generator Feed ---
    @require_login
    def get_feed_page(
        self,
        *,
        page_size: int = 10,
        cursor: int | None = None,
        channel: str | None = None,
        current_user: User | None = None,
    ) -> FeedPage:
        gen = iter_paginated_feed(
            self.db,
            page_size=page_size,
            channel=channel,
            start_cursor=cursor,
        )
        first_page = next(gen, None)
        if first_page is None:
            return FeedPage(items=[], page_number=1, next_cursor=None, has_more=False)
        return first_page

    @require_login
    def create_post(
        self,
        *,
        title: str,
        content: str,
        channel: str = "general",
        current_user: User | None = None,
    ) -> Post:
        assert current_user is not None and current_user.id is not None
        post = Post(
            author_id=current_user.id,
            author_username=current_user.username,
            author_display_name=current_user.display_name,
            author_role=current_user.role.value,
            title=title,
            content=content,
            channel=channel,
        )
        return self.db.create_post(post)

    @require_login
    def delete_post(self, *, post_id: int, current_user: User | None = None) -> bool:
        assert current_user is not None and current_user.id is not None
        post = self.db.get_post_by_id(post_id)
        if post is None:
            raise LookupError("Post not found.")
        if post.author_id != current_user.id and not current_user.can_moderate():
            raise AuthorizationError("Only the post author or an admin can delete this post.")
        return self.db.delete_post(post_id)

    @require_login
    def add_comment(
        self,
        *,
        post_id: int,
        content: str,
        current_user: User | None = None,
    ) -> Comment:
        assert current_user is not None and current_user.id is not None
        if self.db.get_post_by_id(post_id) is None:
            raise LookupError("Post not found.")
        comment = Comment(
            post_id=post_id,
            author_id=current_user.id,
            author_username=current_user.username,
            author_display_name=current_user.display_name,
            content=content,
        )
        return self.db.create_comment(comment)

    @require_login
    def get_comments(self, *, post_id: int, current_user: User | None = None) -> list[Comment]:
        if self.db.get_post_by_id(post_id) is None:
            raise LookupError("Post not found.")
        return self.db.list_comments(post_id)

    # --- End-to-End Encrypted Direct Messages ---
    @require_login
    def store_encrypted_message(
        self,
        *,
        recipient_id: int,
        ciphertext_b64: str,
        nonce_b64: str,
        current_user: User | None = None,
    ) -> Message:
        assert current_user is not None and current_user.id is not None
        recipient = self.db.get_user_by_id(recipient_id)
        if recipient is None:
            raise LookupError("Recipient user not found.")
        msg = Message(
            sender_id=current_user.id,
            recipient_id=recipient_id,
            ciphertext_b64=ciphertext_b64,
            nonce_b64=nonce_b64,
            sender_public_key_b64=current_user.public_key_b64,
            recipient_public_key_b64=recipient.public_key_b64,
        )
        return self.db.create_message(msg)

    @require_login
    def get_encrypted_conversation(
        self,
        *,
        peer_id: int,
        limit: int = 50,
        current_user: User | None = None,
    ) -> list[Message]:
        assert current_user is not None and current_user.id is not None
        if self.db.get_user_by_id(peer_id) is None:
            raise LookupError("Peer user not found.")
        return self.db.list_conversation(current_user.id, peer_id, limit=limit)
