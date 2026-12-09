"""Authentication and role-based access control decorators."""

from __future__ import annotations

import functools
import inspect
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Callable, Iterator, TypeVar

from intrasocial.models.domain import User, UserRole

F = TypeVar("F", bound=Callable[..., Any])

_CURRENT_USER: ContextVar[User | None] = ContextVar("intrasocial_current_user", default=None)


class AuthenticationError(PermissionError):
    """Raised when an unauthenticated caller attempts to access a protected action."""


class AuthorizationError(PermissionError):
    """Raised when an authenticated user lacks the required role or ownership."""


def get_current_user() -> User | None:
    """Return the authenticated User bound to the active execution context."""
    return _CURRENT_USER.get()


@contextmanager
def auth_session(user: User | None) -> Iterator[User | None]:
    """Bind a User to the current sync/async execution context cleanly."""
    token = _CURRENT_USER.set(user)
    try:
        yield user
    finally:
        _CURRENT_USER.reset(token)


def _resolve_user(args: tuple[Any, ...], kwargs: dict[str, Any]) -> User | None:
    user = kwargs.get("current_user")
    if isinstance(user, User):
        return user
    ctx_user = _CURRENT_USER.get()
    if isinstance(ctx_user, User):
        return ctx_user
    for arg in args:
        if isinstance(arg, User):
            return arg
    return None


def _inject_user_kwarg(func: Callable[..., Any], user: User, kwargs: dict[str, Any]) -> dict[str, Any]:
    if kwargs.get("current_user") is None and "current_user" in inspect.signature(func).parameters:
        updated = dict(kwargs)
        updated["current_user"] = user
        return updated
    return kwargs


def require_login(func: F) -> F:
    """Decorator enforcing that a valid authenticated User is present in context or kwargs."""

    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _resolve_user(args, kwargs)
            if user is None or user.id is None:
                raise AuthenticationError("Authentication required: please sign in first.")
            with auth_session(user):
                return await func(*args, **_inject_user_kwarg(func, user, kwargs))

        return async_wrapper  # type: ignore[return-value]

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        user = _resolve_user(args, kwargs)
        if user is None or user.id is None:
            raise AuthenticationError("Authentication required: please sign in first.")
        with auth_session(user):
            return func(*args, **_inject_user_kwarg(func, user, kwargs))

    return sync_wrapper  # type: ignore[return-value]


def require_role(*allowed_roles: UserRole | str) -> Callable[[F], F]:
    """Decorator enforcing both authentication and membership in allowed_roles."""
    normalized = {
        role if isinstance(role, UserRole) else UserRole(str(role).lower())
        for role in allowed_roles
    }

    def decorator(func: F) -> F:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _resolve_user(args, kwargs)
                if user is None or user.id is None:
                    raise AuthenticationError("Authentication required: please sign in first.")
                if user.role not in normalized:
                    allowed_str = ", ".join(sorted(r.value for r in normalized))
                    raise AuthorizationError(
                        f"Access denied: requires role ({allowed_str}), got '{user.role.value}'."
                    )
                with auth_session(user):
                    return await func(*args, **_inject_user_kwarg(func, user, kwargs))

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _resolve_user(args, kwargs)
            if user is None or user.id is None:
                raise AuthenticationError("Authentication required: please sign in first.")
            if user.role not in normalized:
                allowed_str = ", ".join(sorted(r.value for r in normalized))
                raise AuthorizationError(
                    f"Access denied: requires role ({allowed_str}), got '{user.role.value}'."
                )
            with auth_session(user):
                return func(*args, **_inject_user_kwarg(func, user, kwargs))

        return sync_wrapper  # type: ignore[return-value]

    return decorator


def require_owner_or_admin(owner_id_getter: Callable[..., int]) -> Callable[[F], F]:
    """Decorator enforcing that the caller owns the target resource or holds ADMIN role."""

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _resolve_user(args, kwargs)
            if user is None or user.id is None:
                raise AuthenticationError("Authentication required: please sign in first.")
            owner_id = owner_id_getter(*args, **kwargs)
            if user.id != owner_id and not user.can_moderate():
                raise AuthorizationError("Access denied: only the owner or an admin can perform this action.")
            with auth_session(user):
                return func(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator
