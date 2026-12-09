# IntraSocial — LAN Internal Social Media Platform

IntraSocial is a self-hosted, local-area-network (LAN) social platform built in Python.

## Features

- **OOP Domain Models**: `User`, `Post`, `Comment`, `Message`, and `WebhookEvent` with validation and serialization.
- **Decorator Auth & RBAC**: `@require_login`, `@require_role`, and `@require_owner_or_admin` protecting services and FastAPI handlers.
- **Generator Paginated Feed**: Cursor-based Python generators (`iter_paginated_feed`, `iter_feed_posts`) yielding bounded slices from SQLite.
- **Asyncio External Integrations**: Concurrent `asyncio.gather` fetching for Weather, RSS/Atom news feeds, and incoming LAN Webhooks with offline fallbacks.
- **End-to-End Encrypted Messaging**: Per-user X25519 key exchange, HKDF-SHA256 key derivation, and AES-256-GCM authenticated encryption.
- **FastAPI REST API & Mobile-Friendly Streamlit UI**: Light Slate & Indigo interface tuned for both desktop and mobile browsers on your LAN.

## Project Structure

```text
intrasocial/
├── intrasocial/
│   ├── config.py
│   ├── models/domain.py          # User, Post, Comment, Message, WebhookEvent
│   ├── security/crypto.py        # X25519 + HKDF-SHA256 + AES-256-GCM, scrypt, HMAC tokens
│   ├── security/decorators.py    # @require_login, @require_role, @require_owner_or_admin
│   ├── storage/database.py       # Parameterized SQLite repository (WAL mode)
│   ├── services/
│   │   ├── feed_generator.py     # Generator-based cursor feed pagination
│   │   ├── integrations.py       # asyncio.gather external Weather, RSS & Webhooks
│   │   └── social_service.py     # Business logic orchestrator
│   ├── api/main.py               # FastAPI REST API
│   └── ui/app.py                 # Mobile-friendly Streamlit web UI
├── tests/test_intrasocial.py     # Automated pytest & unittest suite
├── requirements.txt
├── pyproject.toml
├── run_lan.sh
└── run_lan.bat
```

## Quick Start (LAN)

```bash
python3 -m venv .venv
source .venv/bin/activate   # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Start the FastAPI backend and Streamlit UI in two terminals (or use `./run_lan.sh`):

```bash
# Terminal 1: FastAPI REST API (accessible across LAN on port 8000)
uvicorn intrasocial.api.main:app --host 0.0.0.0 --port 8000

# Terminal 2: Streamlit Web UI (accessible across LAN on port 8501)
streamlit run intrasocial/ui/app.py --server.address 0.0.0.0 --server.port 8501
```

Run tests:

```bash
pytest
```
