"""FastAPI REST API for IntraSocial LAN internal social platform."""

from __future__ import annotations

import hmac
import threading
import time
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from intrasocial.config import Settings, get_settings
from intrasocial.models.domain import User, UserRole
from intrasocial.security.decorators import AuthenticationError, AuthorizationError
from intrasocial.services.integrations import IntegrationService
from intrasocial.services.social_service import SocialService
from intrasocial.storage.database import DatabaseManager


# --- Pydantic Request Schemas ---
class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=6, max_length=128)
    display_name: str = Field(default="", max_length=64)
    bio: str = Field(default="", max_length=280)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=1, max_length=128)


class ProfileUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=64)
    bio: str | None = Field(default=None, max_length=280)


class RoleUpdateRequest(BaseModel):
    role: UserRole


class PostCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=4000)
    channel: str = Field(default="general")


class CommentCreateRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=1000)


class EncryptedMessageCreateRequest(BaseModel):
    recipient_id: int = Field(..., gt=0)
    ciphertext_b64: str = Field(..., min_length=1)
    nonce_b64: str = Field(..., min_length=1)


class WebhookIngestRequest(BaseModel):
    source: str = Field(default="lan-webhook", max_length=64)
    event_type: str = Field(default="notification", max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)


_RATE_WINDOW_SECONDS = 60
_RATE_MAX_ATTEMPTS = 5
_rate_attempts: dict[str, list[float]] = {}
_rate_lock = threading.Lock()


def _enforce_rate_limit(key: str) -> None:
    now = time.time()
    cutoff = now - _RATE_WINDOW_SECONDS
    with _rate_lock:
        window = [t for t in _rate_attempts.get(key, []) if t > cutoff]
        if len(window) >= _RATE_MAX_ATTEMPTS:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests. Try again later.",
            )
        window.append(now)
        _rate_attempts[key] = window


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    settings = custom_settings or get_settings()
    db = DatabaseManager(settings.db_path)
    social = SocialService(db, settings)
    integrations = IntegrationService(db, settings)

    api = FastAPI(
        title="IntraSocial LAN API",
        version="1.0.0",
        description="Self-hosted LAN social network REST API with E2EE messaging and asyncio integrations.",
    )
    api.state.db = db
    api.state.social = social
    api.state.integrations = integrations
    api.state.settings = settings

    def get_current_user(authorization: str | None = Header(default=None)) -> User:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Bearer authorization token.",
            )
        token = authorization.removeprefix("Bearer ").strip()
        try:
            return social.authenticate_token(token)
        except AuthenticationError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    def _map_domain_error(exc: Exception) -> HTTPException:
        if isinstance(exc, AuthenticationError):
            return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))
        if isinstance(exc, AuthorizationError):
            return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
        if isinstance(exc, LookupError):
            return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
        if isinstance(exc, ValueError):
            return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
        return HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Unexpected error.")

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "intrasocial"}

    # --- Auth ---
    @api.post("/auth/register", status_code=status.HTTP_201_CREATED)
    def register(
        request: Request,
        body: RegisterRequest,
    ) -> dict[str, Any]:
        client_ip = request.client.host if request.client else "unknown"
        _enforce_rate_limit(f"register:{client_ip}")
        try:
            user, token, priv_key = social.register_user(
                username=body.username,
                password=body.password,
                display_name=body.display_name,
                bio=body.bio,
            )
            return {
                "user": user.to_public_dict(),
                "access_token": token,
                "token_type": "bearer",
                "private_key_b64": priv_key,
            }
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @api.post("/auth/login")
    def login(
        request: Request,
        body: LoginRequest,
    ) -> dict[str, Any]:
        client_ip = request.client.host if request.client else "unknown"
        _enforce_rate_limit(f"login:{client_ip}")
        try:
            user, token, priv_key = social.login_user(
                username=body.username,
                password=body.password,
            )
            return {
                "user": user.to_public_dict(),
                "access_token": token,
                "token_type": "bearer",
                "private_key_b64": priv_key,
            }
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    # --- User Profiles ---
    @api.get("/users/me")
    def read_my_profile(current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        return current_user.to_public_dict()

    @api.put("/users/me")
    def update_my_profile(
        body: ProfileUpdateRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        try:
            updated = social.update_own_profile(
                display_name=body.display_name,
                bio=body.bio,
                current_user=current_user,
            )
            return updated.to_public_dict()
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @api.get("/users")
    def list_users(current_user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
        return [u.to_public_dict() for u in social.list_directory(current_user=current_user)]

    @api.get("/users/{username}")
    def get_user(username: str, current_user: User = Depends(get_current_user)) -> dict[str, Any]:
        user = db.get_user_by_username(username)
        if user is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
        return user.to_public_dict()

    @api.patch("/users/{user_id}/role")
    def update_user_role(
        user_id: int,
        body: RoleUpdateRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        try:
            updated = social.set_user_role(
                target_user_id=user_id,
                new_role=body.role,
                current_user=current_user,
            )
            return updated.to_public_dict()
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    # --- Generator-Paginated Posts & Comments ---
    @api.get("/posts")
    def list_posts(
        cursor: int | None = Query(default=None, gt=0),
        limit: int = Query(default=10, ge=1, le=50),
        channel: str | None = Query(default=None),
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        try:
            page = social.get_feed_page(
                page_size=limit,
                cursor=cursor,
                channel=channel,
                current_user=current_user,
            )
            return {
                "items": [p.to_dict() for p in page.items],
                "next_cursor": page.next_cursor,
                "has_more": page.has_more,
            }
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @api.post("/posts", status_code=status.HTTP_201_CREATED)
    def create_post(
        body: PostCreateRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        try:
            post = social.create_post(
                title=body.title,
                content=body.content,
                channel=body.channel,
                current_user=current_user,
            )
            return post.to_dict()
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @api.delete("/posts/{post_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_post(post_id: int, current_user: User = Depends(get_current_user)) -> None:
        try:
            social.delete_post(post_id=post_id, current_user=current_user)
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @api.get("/posts/{post_id}/comments")
    def list_comments(post_id: int, current_user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
        try:
            comments = social.get_comments(post_id=post_id, current_user=current_user)
            return [c.to_dict() for c in comments]
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @api.post("/posts/{post_id}/comments", status_code=status.HTTP_201_CREATED)
    def add_comment(
        post_id: int,
        body: CommentCreateRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        try:
            comment = social.add_comment(
                post_id=post_id,
                content=body.content,
                current_user=current_user,
            )
            return comment.to_dict()
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    # --- E2EE Direct Messages ---
    @api.get("/messages/{peer_id}")
    def get_messages(
        peer_id: int,
        limit: int = Query(default=50, ge=1, le=200),
        current_user: User = Depends(get_current_user),
    ) -> list[dict[str, Any]]:
        try:
            msgs = social.get_encrypted_conversation(
                peer_id=peer_id,
                limit=limit,
                current_user=current_user,
            )
            return [m.to_dict() for m in msgs]
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @api.post("/messages", status_code=status.HTTP_201_CREATED)
    def send_message(
        body: EncryptedMessageCreateRequest,
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        try:
            msg = social.store_encrypted_message(
                recipient_id=body.recipient_id,
                ciphertext_b64=body.ciphertext_b64,
                nonce_b64=body.nonce_b64,
                current_user=current_user,
            )
            return msg.to_dict()
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    # --- Asyncio External Integrations ---
    @api.get("/integrations/digest")
    async def get_integrations_digest(
        rss_url: str | None = Query(default=None),
        current_user: User = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await integrations.fetch_all_signals_concurrently(rss_url=rss_url)

    @api.post("/integrations/webhooks", status_code=status.HTTP_201_CREATED)
    def receive_webhook(
        body: WebhookIngestRequest,
        x_intrasocial_webhook_secret: str | None = Header(default=None),
    ) -> dict[str, Any]:
        if settings.webhook_secret:
            if not x_intrasocial_webhook_secret or not hmac.compare_digest(
                x_intrasocial_webhook_secret, settings.webhook_secret
            ):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Invalid webhook secret header.",
                )
        event = integrations.ingest_webhook(body.source, body.event_type, body.payload)
        return event.to_dict()

    return api


app = create_app()
