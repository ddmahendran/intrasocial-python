"""Python generators for lazy, cursor-based paginated feed loading."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator

from intrasocial.models.domain import Post
from intrasocial.storage.database import DatabaseManager


@dataclass(frozen=True, slots=True)
class FeedPage:
    """Single bounded slice returned by the paginated feed generator."""

    items: list[Post]
    page_number: int
    next_cursor: int | None
    has_more: bool


def iter_paginated_feed(
    db: DatabaseManager,
    *,
    page_size: int = 10,
    channel: str | None = None,
    start_cursor: int | None = None,
) -> Iterator[FeedPage]:
    """Lazily yield FeedPage slices using keyset cursor pagination.

    Fetches `page_size + 1` rows per database query so `has_more` is known
    accurately without performing an extra `COUNT(*)` scan or loading full
    post history into memory.
    """
    if page_size < 1 or page_size > 100:
        raise ValueError("page_size must be between 1 and 100.")

    cursor = start_cursor
    page_number = 1

    while True:
        batch = db.fetch_posts_slice(limit=page_size + 1, cursor=cursor, channel=channel)
        if not batch:
            return

        has_more = len(batch) > page_size
        items = batch[:page_size]
        next_cursor = items[-1].id if has_more and items else None

        yield FeedPage(
            items=items,
            page_number=page_number,
            next_cursor=next_cursor,
            has_more=has_more,
        )

        if not has_more or next_cursor is None:
            return

        cursor = next_cursor
        page_number += 1


def iter_feed_posts(
    db: DatabaseManager,
    *,
    page_size: int = 10,
    channel: str | None = None,
    start_cursor: int | None = None,
) -> Iterator[Post]:
    """Stream individual Post objects lazily across paginated database slices."""
    for page in iter_paginated_feed(
        db,
        page_size=page_size,
        channel=channel,
        start_cursor=start_cursor,
    ):
        yield from page.items
