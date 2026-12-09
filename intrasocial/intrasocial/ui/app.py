"""Mobile-friendly Streamlit web UI for IntraSocial (Light Slate & Indigo theme)."""


from __future__ import annotations

import os
from typing import Any

import httpx
import streamlit as st

from intrasocial.security.crypto import (
    decrypt_message_text,
    encrypt_message_text,
    key_fingerprint,
)

API_BASE_URL = os.getenv("INTRASOCIAL_API_URL", "http://127.0.0.1:8000").rstrip("/")

st.set_page_config(
    page_title="IntraSocial — LAN Team Network",
    page_icon="IS",
    layout="centered",
    initial_sidebar_state="collapsed",
)

# Modern, professional colour palette with consistent typography and spacing.
# Palette: Slate-50 background, Slate-900 primary text, Indigo-600 primary brand,
# white cards, subtle borders, accessible contrast throughout.
st.markdown(
    """
    <style>
      :root {
        --intra-bg: #F8FAFC;
        --intra-surface: #FFFFFF;
        --intra-border: #E2E8F0;
        --intra-border-hover: #CBD5E1;
        --intra-text: #0F172A;
        --intra-text-secondary: #475569;
        --intra-text-muted: #64748B;
        --intra-primary: #4F46E5;
        --intra-primary-hover: #4338CA;
        --intra-primary-active: #3730A3;
        --intra-primary-light: #EEF2FF;
        --intra-success: #10B981;
        --intra-success-bg: #ECFDF5;
        --intra-error: #EF4444;
        --intra-error-bg: #FEF2F2;
        --intra-warning: #F59E0B;
        --intra-warning-bg: #FFFBEB;
        --intra-radius: 12px;
        --intra-shadow: 0 1px 3px 0 rgb(0 0 0 / 0.08), 0 1px 2px -1px rgb(0 0 0 / 0.04);
        --intra-shadow-hover: 0 4px 6px -1px rgb(0 0 0 / 0.08), 0 2px 4px -2px rgb(0 0 0 / 0.04);
        --intra-focus-ring: 0 0 0 3px rgb(79 70 229 / 0.25);
      }

      .stApp {
        background-color: var(--intra-bg);
        color: var(--intra-text);
        font-family: 'DM Sans', -apple-system, BlinkMacSystemFont, sans-serif;
      }

      .block-container {
        max-width: 800px;
        padding-top: 1.5rem;
        padding-bottom: 4rem;
        padding-left: 1rem;
        padding-right: 1rem;
      }

      h1, h2, h3, h4 {
        font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
        color: var(--intra-text);
        letter-spacing: -0.02em;
        margin-top: 0;
      }

      h1 { font-size: 1.875rem; font-weight: 700; }
      h2 { font-size: 1.5rem; font-weight: 700; margin-bottom: 0.75rem; }
      h3 { font-size: 1.25rem; font-weight: 600; margin-bottom: 0.5rem; }

      p, .stMarkdown, .stCaption {
        color: var(--intra-text-secondary);
        line-height: 1.6;
      }

      .intra-card {
        background: var(--intra-surface);
        border: 1px solid var(--intra-border);
        border-radius: var(--intra-radius);
        padding: 1.25rem 1.35rem;
        margin-bottom: 0.85rem;
        box-shadow: var(--intra-shadow);
      }

      .intra-card:hover {
        box-shadow: var(--intra-shadow-hover);
        border-color: var(--intra-border-hover);
      }

      .intra-meta {
        font-size: 0.8125rem;
        color: var(--intra-text-muted);
        margin-bottom: 0.4rem;
      }

      .intra-title {
        font-size: 1.05rem;
        font-weight: 600;
        color: var(--intra-text);
        margin: 0.15rem 0 0.45rem 0;
      }

      .intra-body {
        font-size: 0.95rem;
        line-height: 1.55;
        color: var(--intra-text);
      }

      .intra-mono {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.8rem;
        color: var(--intra-text-muted);
      }

      .intra-badge {
        display: inline-flex;
        align-items: center;
        gap: 0.35rem;
        padding: 0.2rem 0.6rem;
        border-radius: 999px;
        font-size: 0.75rem;
        font-weight: 600;
      }

      .intra-badge-success {
        background: var(--intra-success-bg);
        color: #065F46;
      }

      .intra-badge-error {
        background: var(--intra-error-bg);
        color: #991B1B;
      }

      .intra-badge-info {
        background: var(--intra-primary-light);
        color: #3730A3;
      }

      .intra-alert {
        border-radius: var(--intra-radius);
        padding: 0.85rem 1rem;
        margin: 0.75rem 0;
        font-size: 0.9rem;
        line-height: 1.5;
        border: 1px solid;
      }

      .intra-alert-success {
        background: var(--intra-success-bg);
        border-color: #A7F3D0;
        color: #065F46;
      }

      .intra-alert-error {
        background: var(--intra-error-bg);
        border-color: #FECACA;
        color: #991B1B;
      }

      .intra-alert-info {
        background: var(--intra-primary-light);
        border-color: #C7BDFE;
        color: #3730A3;
      }

      div.stButton > button, div.stFormSubmitButton > button {
        min-height: 44px;
        border-radius: 8px;
        font-weight: 600;
        border: 1px solid transparent;
        transition: all 0.15s ease;
        font-size: 0.95rem;
      }

      div.stButton > button[kind="primary"], div.stFormSubmitButton > button[kind="primary"] {
        background-color: var(--intra-primary);
        border-color: var(--intra-primary);
        color: #FFFFFF;
      }

      div.stButton > button[kind="primary"]:hover, div.stFormSubmitButton > button[kind="primary"]:hover {
        background-color: var(--intra-primary-hover);
        border-color: var(--intra-primary-hover);
        box-shadow: var(--intra-shadow-hover);
      }

      div.stButton > button[kind="primary"]:active, div.stFormSubmitButton > button[kind="primary"]:active {
        background-color: var(--intra-primary-active);
        transform: translateY(0.5px);
      }

      div.stButton > button:not([kind="primary"]), div.stFormSubmitButton > button:not([kind="primary"]) {
        background-color: var(--intra-surface);
        border-color: var(--intra-border);
        color: var(--intra-text);
      }

      div.stButton > button:not([kind="primary"]):hover, div.stFormSubmitButton > button:not([kind="primary"]):hover {
        background-color: #F1F5F9;
        border-color: var(--intra-border-hover);
      }

      /* Input fields: dark readable text on light backgrounds */
      .stTextInput > div > div > input,
      .stTextArea > div > div > textarea,
      .stSelectbox > div > div > div,
      .stNumberInput > div > div > input {
        background-color: #FFFFFF !important;
        color: var(--intra-text) !important;
        border: 1px solid var(--intra-border) !important;
        border-radius: 8px !important;
        font-size: 0.95rem !important;
      }

      .stTextInput > div > div > input:focus,
      .stTextArea > div > div > textarea:focus,
      .stSelectbox > div > div > div:focus-within {
        border-color: var(--intra-primary) !important;
        box-shadow: var(--intra-focus-ring) !important;
        outline: none !important;
      }

      .stTextInput > label, .stTextArea > label, .stSelectbox > label, .stNumberInput > label {
        color: var(--intra-text-secondary) !important;
        font-weight: 500;
        font-size: 0.9rem;
      }

      /* Radio group styling */
      div[data-baseweb="radio"] > div {
        gap: 1rem;
      }

      div[data-baseweb="radio"] label {
        color: var(--intra-text-secondary) !important;
        font-weight: 500;
      }

      /* Expander styling */
      .streamlit-expanderHeader {
        background: var(--intra-surface);
        border: 1px solid var(--intra-border);
        border-radius: var(--intra-radius);
        color: var(--intra-text);
        font-weight: 600;
      }

      /* Tab styling */
      .stTabs [data-baseweb="tab-list"] {
        gap: 0.5rem;
      }

      .stTabs [data-baseweb="tab"] {
        background: transparent;
        border-radius: 8px 8px 0 0;
        color: var(--intra-text-secondary);
        font-weight: 500;
        padding: 0.6rem 1rem;
      }

      .stTabs [aria-selected="true"] {
        background: var(--intra-surface);
        border-bottom: 2px solid var(--intra-primary);
        color: var(--intra-primary);
        box-shadow: var(--intra-shadow);
      }

      @media (max-width: 640px) {
        .block-container {
          padding-left: 0.85rem;
          padding-right: 0.85rem;
        }
        h1 { font-size: 1.5rem; }
        h2 { font-size: 1.25rem; }
        .intra-card {
          padding: 1rem 1.1rem;
        }
      }
    </style>
    """,
    unsafe_allow_html=True,
)


def _headers() -> dict[str, str]:
    token = st.session_state.get("access_token", "")
    return {"Authorization": f"Bearer {token}"} if token else {}


def api_request(
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
) -> tuple[bool, Any]:
    url = f"{API_BASE_URL}{path}"
    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.request(
                method,
                url,
                headers=_headers(),
                json=json_body,
                params=params,
            )
        if resp.status_code == 204:
            return True, None
        data = resp.json() if resp.content else {}
        if resp.is_success:
            return True, data
        return False, data.get("detail", f"Request failed ({resp.status_code})")
    except Exception as exc:
        return False, f"Cannot reach IntraSocial API at {API_BASE_URL} ({exc})"


def init_state() -> None:
    defaults = {
        "access_token": None,
        "current_user": None,
        "private_key_b64": None,
        "feed_items": [],
        "feed_cursor": None,
        "feed_has_more": False,
        "feed_channel": "all",
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def sign_out() -> None:
    for key in ("access_token", "current_user", "private_key_b64", "feed_items", "feed_cursor"):
        st.session_state[key] = None if key != "feed_items" else []
    st.session_state["feed_has_more"] = False


def render_auth_view() -> None:
    st.title("IntraSocial")
    st.caption("Private LAN workspace for team updates, encrypted messaging, and local signals.")

    mode = st.radio(
        "Account Access",
        options=["Sign In", "Create Account"],
        horizontal=True,
        label_visibility="collapsed",
    )

    with st.form("auth_form", clear_on_submit=False):
        username = st.text_input("Username", placeholder="e.g. alex.chen")
        password = st.text_input("Password", type="password", placeholder="Minimum 6 characters")
        display_name = ""
        bio = ""
        if mode == "Create Account":
            display_name = st.text_input("Display Name", placeholder="Alex Chen")
            bio = st.text_input("Team / Bio", placeholder="Systems Engineering")
        submitted = st.form_submit_button(mode, type="primary", use_container_width=True)

    if submitted:
        if mode == "Sign In":
            ok, res = api_request(
                "POST",
                "/auth/login",
                json_body={"username": username, "password": password},
            )
        else:
            ok, res = api_request(
                "POST",
                "/auth/register",
                json_body={
                    "username": username,
                    "password": password,
                    "display_name": display_name,
                    "bio": bio,
                },
            )
        if ok:
            st.session_state["access_token"] = res["access_token"]
            st.session_state["current_user"] = res["user"]
            st.session_state["private_key_b64"] = res["private_key_b64"]
            st.session_state["feed_items"] = []
            st.session_state["feed_cursor"] = None
            st.rerun()
        else:
            st.error(str(res))

def load_feed_page(*, reset: bool = False) -> None:
    if reset:
        st.session_state["feed_items"] = []
        st.session_state["feed_cursor"] = None
    params: dict[str, Any] = {"limit": 5}
    if st.session_state["feed_cursor"] is not None:
        params["cursor"] = st.session_state["feed_cursor"]
    if st.session_state["feed_channel"] != "all":
        params["channel"] = st.session_state["feed_channel"]

    ok, res = api_request("GET", "/posts", params=params)
    if not ok:
        st.error(str(res))
        return
    existing_ids = {p["id"] for p in st.session_state["feed_items"]}
    for item in res["items"]:
        if item["id"] not in existing_ids:
            st.session_state["feed_items"].append(item)
    st.session_state["feed_cursor"] = res["next_cursor"]
    st.session_state["feed_has_more"] = res["has_more"]


def render_feed_tab(user: dict[str, Any]) -> None:
    col_filter, col_refresh = st.columns([3, 1])
    with col_filter:
        selected_channel = st.selectbox(
            "Channel",
            options=["all", "general", "engineering", "announcements"],
            index=["all", "general", "engineering", "announcements"].index(
                st.session_state["feed_channel"]
            ),
            label_visibility="collapsed",
        )
        if selected_channel != st.session_state["feed_channel"]:
            st.session_state["feed_channel"] = selected_channel
            load_feed_page(reset=True)
            st.rerun()
    with col_refresh:
        if st.button("Refresh", use_container_width=True):
            load_feed_page(reset=True)
            st.rerun()

    with st.expander("Write a new post", expanded=False):
        with st.form("new_post_form", clear_on_submit=True):
            title = st.text_input("Title", placeholder="Short update headline")
            channel = st.selectbox("Channel", ["general", "engineering", "announcements"])
            content = st.text_area("Message", placeholder="Share updates with the LAN team...")
            post_submit = st.form_submit_button("Publish Post", type="primary", use_container_width=True)
        if post_submit:
            ok, res = api_request(
                "POST",
                "/posts",
                json_body={"title": title, "content": content, "channel": channel},
            )
            if ok:
                load_feed_page(reset=True)
                st.success("Post published.")
                st.rerun()
            else:
                st.error(str(res))

    if not st.session_state["feed_items"]:
        load_feed_page(reset=True)

    items = st.session_state["feed_items"]
    if not items:
        st.info("No posts in this channel yet. Publish the first update above.")
        return

    for post in items:
        st.markdown(
            f"""
            <div class="intra-card">
              <div class="intra-meta">
                <strong>{post['author_display_name']}</strong>
                <span> · @{post['author_username']} · {post['channel']} · {post['created_at']}</span>
              </div>
              <div class="intra-title">{post['title']}</div>
              <div class="intra-body">{post['content']}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        c_col, d_col = st.columns([4, 1])
        with c_col:
            with st.expander(f"Comments ({post['comment_count']})"):
                ok_c, comments = api_request("GET", f"/posts/{post['id']}/comments")
                if ok_c and comments:
                    for c in comments:
                        st.markdown(
                            f"**{c['author_display_name']}** · {c['created_at']}  \n{c['content']}"
                        )
                        st.divider()
                elif ok_c:
                    st.caption("No comments yet.")
                with st.form(f"comment_form_{post['id']}", clear_on_submit=True):
                    c_text = st.text_input("Add a comment", label_visibility="collapsed", placeholder="Write a reply...")
                    c_send = st.form_submit_button("Reply", use_container_width=True)
                if c_send:
                    ok_add, res_add = api_request(
                        "POST",
                        f"/posts/{post['id']}/comments",
                        json_body={"content": c_text},
                    )
                    if ok_add:
                        load_feed_page(reset=True)
                        st.rerun()
                    else:
                        st.error(str(res_add))
        with d_col:
            if post["author_id"] == user["id"] or user["role"] == "admin":
                if st.button("Delete", key=f"del_{post['id']}", use_container_width=True):
                    ok_d, res_d = api_request("DELETE", f"/posts/{post['id']}")
                    if ok_d:
                        load_feed_page(reset=True)
                        st.rerun()
                    else:
                        st.error(str(res_d))

    if st.session_state["feed_has_more"]:
        if st.button("Load Older Posts", type="primary", use_container_width=True):
            load_feed_page(reset=False)
            st.rerun()


def render_messages_tab(user: dict[str, Any]) -> None:
    ok, users = api_request("GET", "/users")
    if not ok:
        st.error(str(users))
        return

    peers = [u for u in users if u["id"] != user["id"]]
    if not peers:
        st.info("No other team members registered yet. Invite a teammate on your LAN to start encrypted messaging.")
        return

    peer_labels = {
        f"{p['display_name']} (@{p['username']}) — {key_fingerprint(p['public_key_b64'])}": p
        for p in peers
    }
    selected_label = st.selectbox("Select Teammate", options=list(peer_labels.keys()))
    peer = peer_labels[selected_label]

    my_priv = st.session_state["private_key_b64"]
    st.caption(
        f"End-to-end encrypted with X25519 + AES-256-GCM · Peer key fingerprint: {key_fingerprint(peer['public_key_b64'])}"
    )

    ok_m, messages = api_request("GET", f"/messages/{peer['id']}")
    if not ok_m:
        st.error(str(messages))
        return

    if not messages:
        st.info(f"No encrypted messages with {peer['display_name']} yet.")
    else:
        for msg in messages:
            is_mine = msg["sender_id"] == user["id"]
            sender_label = "You" if is_mine else peer["display_name"]
            try:
                plaintext = decrypt_message_text(
                    msg["ciphertext_b64"],
                    msg["nonce_b64"],
                    my_priv,
                    peer["public_key_b64"],
                )
            except Exception:
                plaintext = "[Unable to decrypt with current session key]"

            st.markdown(
                f"""
                <div class="intra-card">
                  <div class="intra-meta"><strong>{sender_label}</strong> · {msg['created_at']} · Verified AES-GCM</div>
                  <div class="intra-body">{plaintext}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with st.form("dm_form", clear_on_submit=True):
        body = st.text_input("Encrypted Message", placeholder=f"Message {peer['display_name']} privately...")
        send = st.form_submit_button("Encrypt & Send", type="primary", use_container_width=True)

    if send:
        try:
            ct_b64, nonce_b64 = encrypt_message_text(body, my_priv, peer["public_key_b64"])
        except ValueError as err:
            st.error(str(err))
            return
        ok_s, res_s = api_request(
            "POST",
            "/messages",
            json_body={
                "recipient_id": peer["id"],
                "ciphertext_b64": ct_b64,
                "nonce_b64": nonce_b64,
            },
        )
        if ok_s:
            st.rerun()
        else:
            st.error(str(res_s))


def render_signals_tab() -> None:
    if st.button("Refresh Concurrent Signals", type="primary", use_container_width=True):
        st.rerun()

    ok, digest = api_request("GET", "/integrations/digest")
    if not ok:
        st.error(str(digest))
        return

    st.caption(f"Fetched concurrently via asyncio.gather in {digest.get('elapsed_ms', 0)} ms")

    weather = digest.get("weather", {})
    st.markdown(
        f"""
        <div class="intra-card">
          <div class="intra-meta">Weather · {weather.get('source', 'n/a')} · {weather.get('status', 'unknown')}</div>
          <div class="intra-title">{weather.get('temperature_c', '--')} °C</div>
          <div class="intra-body">Wind speed: {weather.get('windspeed_kmh', '--')} km/h</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    rss = digest.get("rss", {})
    st.subheader("RSS Headlines")
    for entry in rss.get("items", []):
        link_text = f" ({entry['link']})" if entry.get("link") else ""
        st.markdown(f"- **{entry['title']}**{link_text}")

    st.subheader("LAN Webhooks")
    webhooks = digest.get("webhooks", [])
    if not webhooks:
        st.caption("No webhook events recorded yet.")
    else:
        for ev in webhooks:
            st.markdown(
                f"""
                <div class="intra-card">
                  <div class="intra-meta">{ev['source']} · {ev['event_type']} · {ev['created_at']}</div>
                  <div class="intra-mono">{ev['payload']}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with st.expander("Trigger Test LAN Webhook"):
        with st.form("webhook_test_form", clear_on_submit=True):
            source = st.text_input("Source", value="ci-runner")
            event_type = st.text_input("Event Type", value="build.passed")
            summary = st.text_input("Summary", value="Main branch checks green")
            trigger = st.form_submit_button("Send Webhook", use_container_width=True)
        if trigger:
            ok_w, res_w = api_request(
                "POST",
                "/integrations/webhooks",
                json_body={
                    "source": source,
                    "event_type": event_type,
                    "payload": {"summary": summary},
                },
            )
            if ok_w:
                st.success("Webhook ingested.")
                st.rerun()
            else:
                st.error(str(res_w))


def render_profile_tab(user: dict[str, Any]) -> None:
    st.markdown(
        f"""
        <div class="intra-card">
          <div class="intra-meta">@{user['username']} · Role: {user['role']}</div>
          <div class="intra-title">{user['display_name']}</div>
          <div class="intra-body">{user['bio'] or 'No bio set yet.'}</div>
          <div class="intra-mono" style="margin-top:0.65rem;">Key Fingerprint: {key_fingerprint(user['public_key_b64'])}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.form("profile_update_form"):
        display_name = st.text_input("Display Name", value=user["display_name"])
        bio = st.text_area("Bio", value=user["bio"])
        save = st.form_submit_button("Save Profile", type="primary", use_container_width=True)
    if save:
        ok, res = api_request(
            "PUT",
            "/users/me",
            json_body={"display_name": display_name, "bio": bio},
        )
        if ok:
            st.session_state["current_user"] = res
            st.success("Profile updated.")
            st.rerun()
        else:
            st.error(str(res))

    if user["role"] == "admin":
        st.subheader("Team Role Management")
        ok_u, all_users = api_request("GET", "/users")
        if ok_u:
            for member in all_users:
                if member["id"] == user["id"]:
                    continue
                c1, c2 = st.columns([3, 1])
                with c1:
                    st.write(f"**{member['display_name']}** (@{member['username']}) — {member['role']}")
                with c2:
                    next_role = "admin" if member["role"] == "member" else "member"
                    btn_label = "Make Admin" if next_role == "admin" else "Set Member"
                    if st.button(btn_label, key=f"role_{member['id']}", use_container_width=True):
                        ok_r, res_r = api_request(
                            "PATCH",
                            f"/users/{member['id']}/role",
                            json_body={"role": next_role},
                        )
                        if ok_r:
                            st.rerun()
                        else:
                            st.error(str(res_r))


def main() -> None:
    init_state()
    user = st.session_state.get("current_user")
    if not user or not st.session_state.get("access_token"):
        render_auth_view()
        return

    top_left, top_right = st.columns([4, 1])
    with top_left:
        st.markdown(f"### IntraSocial\nSigned in as **{user['display_name']}** · {user['role']}")
    with top_right:
        if st.button("Sign Out", use_container_width=True):
            sign_out()
            st.rerun()

    tab_feed, tab_dms, tab_signals, tab_profile = st.tabs(
        ["Feed", "Messages", "Signals", "Profile"]
    )
    with tab_feed:
        render_feed_tab(user)
    with tab_dms:
        render_messages_tab(user)
    with tab_signals:
        render_signals_tab()
    with tab_profile:
        render_profile_tab(user)


if __name__ == "__main__":
    main()
