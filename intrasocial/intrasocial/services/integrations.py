"""Asyncio concurrent external data fetching for Weather, RSS feeds, and LAN Webhooks."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import time
import xml.etree.ElementTree as ET
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from intrasocial.config import Settings
from intrasocial.models.domain import WebhookEvent
from intrasocial.storage.database import DatabaseManager

if TYPE_CHECKING:
    import httpx


def validate_public_http_url(raw_url: str) -> str:
    """Validate that an external URL uses http/https and does not target local/private ranges."""
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must use http or https with a valid hostname.")

    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local"):
        raise ValueError("Loopback and .local hostnames are blocked for external feed fetches.")

    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            raise ValueError("Private or link-local IP addresses are not permitted.")
    except ValueError as err:
        # Hostname is a domain name; resolve and verify none of its A/AAAA records are private.
        if "Private" in str(err) or "Loopback" in str(err):
            raise
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr = ipaddress.ip_address(info[4][0])
                if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                    raise ValueError("Resolved IP falls in a restricted network range.")
        except socket.gaierror:
            # Offline LANs may fail DNS resolution; caller handles network failure gracefully.
            pass
    return raw_url.strip()


def parse_rss_xml(xml_text: str, limit: int = 5) -> list[dict[str, str]]:
    """Parse RSS 2.0 or Atom XML securely via stdlib ElementTree."""
    root = ET.fromstring(xml_text)
    entries: list[dict[str, str]] = []

    # RSS 2.0 <item>
    for item in root.findall(".//item")[:limit]:
        title = (item.findtext("title") or "Untitled").strip()
        link = (item.findtext("link") or "").strip()
        published = (item.findtext("pubDate") or "").strip()
        entries.append({"title": title, "link": link, "published": published})

    if entries:
        return entries

    # Atom <entry>
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    for entry in root.findall(".//atom:entry", ns)[:limit]:
        title = (entry.findtext("atom:title", default="Untitled", namespaces=ns)).strip()
        link_el = entry.find("atom:link", ns)
        link = (link_el.attrib.get("href", "") if link_el is not None else "").strip()
        published = (entry.findtext("atom:updated", default="", namespaces=ns)).strip()
        entries.append({"title": title, "link": link, "published": published})

    return entries


class IntegrationService:
    """Fetches Weather, RSS news, and LAN Webhook digests concurrently via asyncio.gather."""

    def __init__(self, db: DatabaseManager, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    async def fetch_weather_async(
        self, client: httpx.AsyncClient, lat: float | None = None, lon: float | None = None
    ) -> dict[str, Any]:
        target_lat = self.settings.weather_lat if lat is None else lat
        target_lon = self.settings.weather_lon if lon is None else lon
        url = (
            "https://api.open-meteo.com/v1/forecast"
            f"?latitude={target_lat:.4f}&longitude={target_lon:.4f}&current_weather=true"
        )
        try:
            resp = await client.get(url, timeout=4.0)
            resp.raise_for_status()
            data = resp.json()
            cw = data.get("current_weather", {})
            return {
                "source": "open-meteo",
                "status": "live",
                "temperature_c": cw.get("temperature"),
                "windspeed_kmh": cw.get("windspeed"),
                "weathercode": cw.get("weathercode"),
                "observed_at": cw.get("time"),
            }
        except Exception as exc:
            return {
                "source": "lan-fallback",
                "status": "offline-fallback",
                "temperature_c": 21.0,
                "windspeed_kmh": 9.5,
                "weathercode": 1,
                "note": f"Offline LAN fallback active ({type(exc).__name__})",
            }

    async def fetch_rss_feed_async(
        self, client: httpx.AsyncClient, feed_url: str | None = None, limit: int = 5
    ) -> dict[str, Any]:
        target_url = feed_url or self.settings.rss_url
        try:
            safe_url = validate_public_http_url(target_url)
            resp = await client.get(safe_url, timeout=4.0)
            resp.raise_for_status()
            items = parse_rss_xml(resp.text, limit=limit)
            return {"source": safe_url, "status": "live", "items": items}
        except Exception as exc:
            return {
                "source": target_url,
                "status": "offline-fallback",
                "items": [
                    {
                        "title": "LAN Mode: External RSS feed unreachable — displaying local bulletin",
                        "link": "",
                        "published": "",
                    }
                ],
                "note": f"Fallback active ({type(exc).__name__})",
            }

    async def fetch_recent_webhooks_async(self, limit: int = 10) -> list[dict[str, Any]]:
        events = await asyncio.to_thread(self.db.list_webhook_events, limit)
        return [
            {
                "id": ev.id,
                "source": ev.source,
                "event_type": ev.event_type,
                "payload": json.loads(ev.payload_json),
                "created_at": ev.created_at,
            }
            for ev in events
        ]

    async def fetch_all_signals_concurrently(
        self,
        *,
        rss_url: str | None = None,
        lat: float | None = None,
        lon: float | None = None,
    ) -> dict[str, Any]:
        """Run Weather, RSS, and Webhook fetches concurrently using asyncio.gather."""
        import httpx

        started = time.perf_counter()
        async with httpx.AsyncClient(follow_redirects=False) as client:
            weather_res, rss_res, webhooks_res = await asyncio.gather(
                self.fetch_weather_async(client, lat=lat, lon=lon),
                self.fetch_rss_feed_async(client, feed_url=rss_url),
                self.fetch_recent_webhooks_async(),
                return_exceptions=True,
            )

        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return {
            "elapsed_ms": elapsed_ms,
            "weather": weather_res if not isinstance(weather_res, Exception) else {"status": "error"},
            "rss": rss_res if not isinstance(rss_res, Exception) else {"status": "error", "items": []},
            "webhooks": webhooks_res if not isinstance(webhooks_res, Exception) else [],
        }

    def ingest_webhook(self, source: str, event_type: str, payload: dict[str, Any]) -> WebhookEvent:
        event = WebhookEvent(
            source=source,
            event_type=event_type,
            payload_json=json.dumps(payload, separators=(",", ":")),
        )
        return self.db.record_webhook_event(event)
