#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Bartosz Rodziewicz
"""Microsoft 365 / Outlook Calendar MCP Server for Linux via Microsoft Identity Broker.

Authenticates silently in-memory through the local Microsoft Identity Broker
D-Bus service (`com.microsoft.identity.broker1` — installed by `intune-portal`
and used by `siemens/linux-entra-sso`) and calls Microsoft Graph API v1.0.

Key properties:
- Zero external PyPI packages required (uses Python 3.10+ stdlib plus system
  `pydbus` or `dbus-python` installed with desktop Linux / `linux-entra-sso`).
- Zero browser automation, zero Entra ID app registration, zero admin consent.
- Zero tokens written to disk (short-lived access tokens stay in process RAM).
- Built-in two-step `confirmation_token` guardrail whenever an operation would
  send invitations, updates, cancellations, or RSVP emails to other people.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from html.parser import HTMLParser
from typing import Any
from xml.etree import ElementTree as ET
from zoneinfo import ZoneInfo

__version__ = "1.0.0"

# Ensure session D-Bus is discoverable even when spawned from a minimal GUI env.
_UID = os.getuid()
os.environ.setdefault("XDG_RUNTIME_DIR", f"/run/user/{_UID}")
_DEFAULT_BUS_SOCKET = f"/run/user/{_UID}/bus"
if "DBUS_SESSION_BUS_ADDRESS" not in os.environ and os.path.exists(_DEFAULT_BUS_SOCKET):
    os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={_DEFAULT_BUS_SOCKET}"

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
BROKER_BUS_NAME = "com.microsoft.identity.broker1"
BROKER_OBJECT_PATH = "/com/microsoft/identity/broker1"
BROKER_INTERFACE = "com.microsoft.identity.Broker1"

# Static D-Bus introspection XML (brokers > 2.0.1 omit runtime introspection).
BROKER_DBUS_SPEC = """<!DOCTYPE node PUBLIC
"-//freedesktop//DTD D-Bus Object Introspection 1.0//EN"
"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd">
<node name="/com/microsoft/identity/broker1">
 <interface name="com.microsoft.identity.Broker1">
  <method name="acquireTokenSilently">
   <arg type="s" direction="in"/>
   <arg type="s" direction="in"/>
   <arg type="s" direction="in"/>
   <arg type="s" direction="out"/>
  </method>
  <method name="getAccounts">
   <arg type="s" direction="in"/>
   <arg type="s" direction="in"/>
   <arg type="s" direction="in"/>
   <arg type="s" direction="out"/>
  </method>
 </interface>
</node>"""

# Pre-authorized Microsoft first-party native clients recognized by the broker.
EDGE_CLIENT_ID = "d7b530a4-7680-4c23-a8bf-c52c121d2e87"
NATIVE_REDIRECT_URI = "https://login.microsoftonline.com/common/oauth2/nativeclient"
TOKEN_CLIENTS = [
    ("1fec8e78-bce4-4aaf-ab1b-5451cc387264", NATIVE_REDIRECT_URI),
    ("d3590ed6-52b3-4102-aeff-aad2292ab01c", NATIVE_REDIRECT_URI),
]

WINDOWS_TO_IANA_TZ = {
    "UTC": "UTC",
    "GMT Standard Time": "Europe/London",
    "Greenwich Standard Time": "Atlantic/Reykjavik",
    "W. Europe Standard Time": "Europe/Berlin",
    "Central European Standard Time": "Europe/Warsaw",
    "Romance Standard Time": "Europe/Paris",
    "Central Europe Standard Time": "Europe/Budapest",
    "FLE Standard Time": "Europe/Helsinki",
    "GTB Standard Time": "Europe/Athens",
    "E. Europe Standard Time": "Europe/Chisinau",
    "Turkey Standard Time": "Europe/Istanbul",
    "Israel Standard Time": "Asia/Jerusalem",
    "Arabian Standard Time": "Asia/Dubai",
    "South Africa Standard Time": "Africa/Johannesburg",
    "India Standard Time": "Asia/Kolkata",
    "SE Asia Standard Time": "Asia/Bangkok",
    "China Standard Time": "Asia/Shanghai",
    "Singapore Standard Time": "Asia/Singapore",
    "Taipei Standard Time": "Asia/Taipei",
    "Korea Standard Time": "Asia/Seoul",
    "Tokyo Standard Time": "Asia/Tokyo",
    "AUS Eastern Standard Time": "Australia/Sydney",
    "New Zealand Standard Time": "Pacific/Auckland",
    "Eastern Standard Time": "America/New_York",
    "Central Standard Time": "America/Chicago",
    "Mountain Standard Time": "America/Denver",
    "US Mountain Standard Time": "America/Phoenix",
    "Pacific Standard Time": "America/Los_Angeles",
    "Atlantic Standard Time": "America/Halifax",
    "E. South America Standard Time": "America/Sao_Paulo",
}

SUPPORTED_MCP_PROTOCOLS = {
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
}


def is_read_only_mode() -> bool:
    return os.environ.get("OUTLOOK_MCP_READ_ONLY", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def attendee_guardrail_mode() -> str:
    """Return 'confirm' (default), 'block', or 'off'."""
    raw = os.environ.get("OUTLOOK_MCP_CONFIRM_ATTENDEES", "true").strip().lower()
    if raw in ("0", "false", "no", "off"):
        return "off"
    if raw == "block":
        return "block"
    return "confirm"


def detect_system_iana_tz() -> str:
    env_tz = os.environ.get("OUTLOOK_MCP_DEFAULT_TIMEZONE", "").strip()
    if env_tz:
        return env_tz
    try:
        if os.path.exists("/etc/timezone"):
            with open("/etc/timezone", "r", encoding="utf-8") as fh:
                val = fh.read().strip()
                if val:
                    return val
        if os.path.islink("/etc/localtime"):
            real = os.path.realpath("/etc/localtime")
            marker = "/zoneinfo/"
            if marker in real:
                return real.split(marker, 1)[1]
    except OSError:
        pass
    return "UTC"


class BrokerAuthError(RuntimeError):
    """Raised when the local Microsoft Identity Broker cannot provide a token."""


class GraphAPIError(RuntimeError):
    """Raised when Microsoft Graph returns an HTTP error."""


class _HTMLTextExtractor(HTMLParser):
    """Lightweight HTML-to-readable-text converter for Outlook event bodies."""

    def __init__(self) -> None:
        super().__init__()
        self._chunks: list[str] = []
        self._skip_depth = 0
        self._current_href: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in ("style", "script", "head"):
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if t == "br":
            self._chunks.append("\n")
        elif t in ("p", "div", "tr", "h1", "h2", "h3", "h4"):
            self._chunks.append("\n")
        elif t == "li":
            self._chunks.append("\n- ")
        elif t == "a":
            href = dict(attrs).get("href")
            if href and href.startswith(("http://", "https://")):
                self._current_href = href

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("style", "script", "head") and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if t == "a" and self._current_href:
            self._chunks.append(f" ({self._current_href})")
            self._current_href = None
        elif t in ("p", "div", "ul", "ol", "table"):
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip_depth:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks).replace("\xa0", " ")
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
        cleaned = "\n".join(lines)
        return re.sub(r"\n{3,}", "\n\n", cleaned).strip()


def html_to_text(content: str, content_type: str = "html") -> str:
    if not content:
        return ""
    if content_type.lower() == "text":
        return content.strip()
    parser = _HTMLTextExtractor()
    try:
        parser.feed(content)
        return parser.get_text()
    except Exception:
        return re.sub(r"<[^>]+>", " ", html.unescape(content)).strip()


def format_html_body(text: str) -> dict[str, str]:
    """Format plain text or HTML snippets into an Outlook-friendly HTML body."""
    if re.search(
        r"<(p|br|div|ul|ol|li|table|a|b|strong|em|i|span)\b", text, re.IGNORECASE
    ):
        html_body = text
    else:
        escaped = html.escape(text)
        html_body = escaped.replace("\r\n", "\n").replace("\n", "<br>\n")
    return {"contentType": "HTML", "content": html_body}


class _BrokerProxy:
    """Calls com.microsoft.identity.broker1 via pydbus or dbus-python."""

    def __init__(self) -> None:
        try:
            from pydbus import SessionBus
            from pydbus.proxy import CompositeInterface

            bus = SessionBus()
            self._impl = CompositeInterface(ET.fromstring(BROKER_DBUS_SPEC))(
                bus, BROKER_BUS_NAME, BROKER_OBJECT_PATH
            )
            return
        except ImportError:
            pass
        except Exception as exc:
            raise BrokerAuthError(
                f"Cannot reach {BROKER_BUS_NAME} over D-Bus: {exc}"
            ) from exc

        try:
            import dbus  # type: ignore[import-not-found]

            bus = dbus.SessionBus()
            obj = bus.get_object(BROKER_BUS_NAME, BROKER_OBJECT_PATH, introspect=False)
            self._impl = dbus.Interface(obj, dbus_interface=BROKER_INTERFACE)
            return
        except ImportError as exc:
            raise BrokerAuthError(
                "Neither 'pydbus' nor 'dbus-python' is installed in this Python interpreter. "
                "Install python3-pydbus or python3-dbus, and run with system /usr/bin/python3."
            ) from exc
        except Exception as exc:
            raise BrokerAuthError(
                f"Cannot reach {BROKER_BUS_NAME} over D-Bus: {exc}"
            ) from exc

    def get_accounts(self, session_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        raw = self._impl.getAccounts("0.0", session_id, json.dumps(payload))
        return json.loads(str(raw))

    def acquire_token_silently(
        self, session_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        raw = self._impl.acquireTokenSilently("0.0", session_id, json.dumps(payload))
        return json.loads(str(raw))


class GraphClient:
    """In-memory Microsoft Graph client backed by com.microsoft.identity.broker1."""

    def __init__(self) -> None:
        self._access_token: str | None = None
        self._token_exp: float = 0.0
        self._self_emails: set[str] = set()
        self._mailbox_tz: str | None = None
        self._working_hours: dict[str, Any] | None = None

    @staticmethod
    def _decode_jwt_claims(token: str) -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) < 2:
            return {}
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        try:
            return json.loads(base64.urlsafe_b64decode(padded))
        except Exception:
            return {}

    @staticmethod
    def _select_account(accounts: list[dict[str, Any]]) -> dict[str, Any]:
        selector = os.environ.get("OUTLOOK_MCP_ACCOUNT", "").strip()
        if not selector:
            return accounts[0]
        if selector.isdigit():
            idx = int(selector)
            if 0 <= idx < len(accounts):
                return accounts[idx]
            raise BrokerAuthError(
                f"OUTLOOK_MCP_ACCOUNT index {idx} out of range (found {len(accounts)} account(s))."
            )
        lowered = selector.lower()
        for acct in accounts:
            uname = (acct.get("username") or "").lower()
            if lowered == uname or lowered in uname:
                return acct
        raise BrokerAuthError(
            f"No broker account matching OUTLOOK_MCP_ACCOUNT={selector!r}."
        )

    def get_token(self, force_refresh: bool = False) -> str:
        now = time.time()
        if not force_refresh and self._access_token and now < (self._token_exp - 120):
            return self._access_token

        broker = _BrokerProxy()
        session_id = str(uuid.uuid4())
        accts_resp = broker.get_accounts(
            session_id, {"clientId": EDGE_CLIENT_ID, "redirectUri": session_id}
        )
        accounts = accts_resp.get("accounts", [])
        if not accounts:
            raise BrokerAuthError(
                "No Microsoft account registered in Microsoft Identity Broker. "
                "Sign in via Intune Portal (intune-portal) or Microsoft Edge first."
            )

        acct = self._select_account(accounts)
        username = (acct.get("username") or "").strip().lower()
        if username:
            self._self_emails.add(username)

        last_err = "unknown broker error"
        for client_id, redirect_uri in TOKEN_CLIENTS:
            req = {
                "authParameters": {
                    "account": acct,
                    "additionalQueryParametersForAuthorization": {},
                    "authority": "https://login.microsoftonline.com/common",
                    "authorizationType": 1,
                    "clientId": client_id,
                    "redirectUri": redirect_uri,
                    "requestedScopes": [
                        "https://graph.microsoft.com/Calendars.ReadWrite"
                    ],
                    "username": acct.get("username", ""),
                    "uxContextHandle": -1,
                }
            }
            resp = broker.acquire_token_silently(session_id, req)
            tok_resp = resp.get("brokerTokenResponse", {})
            token = tok_resp.get("accessToken")
            if token:
                claims = self._decode_jwt_claims(token)
                exp = float(claims.get("exp") or (now + 1800))
                for claim_key in ("upn", "unique_name", "email", "preferred_username"):
                    val = (claims.get(claim_key) or "").strip().lower()
                    if "@" in val:
                        self._self_emails.add(val)
                self._access_token = token
                self._token_exp = exp
                return token
            last_err = str(
                tok_resp.get("oauthErrorCode")
                or resp.get("error")
                or "silent token acquisition returned no accessToken"
            )

        raise BrokerAuthError(
            f"Microsoft Identity Broker could not mint a Calendars.ReadWrite token ({last_err}). "
            "Open Intune Portal or sign in to Microsoft 365 once to refresh your SSO session."
        )

    def request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, str] | None = None,
        body: Any | None = None,
        timezone_prefer: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        url = path if path.startswith("https://") else f"{GRAPH_BASE}{path}"
        if query:
            qs = urllib.parse.urlencode(query)
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{qs}"

        payload_bytes = (
            json.dumps(body).encode("utf-8") if body is not None else None
        )

        for attempt in range(2):
            token = self.get_token(force_refresh=(attempt == 1))
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            }
            if payload_bytes is not None:
                headers["Content-Type"] = "application/json"
            if timezone_prefer:
                headers["Prefer"] = f'outlook.timezone="{timezone_prefer}"'
            if extra_headers:
                headers.update(extra_headers)

            req = urllib.request.Request(
                url, data=payload_bytes, headers=headers, method=method.upper()
            )
            try:
                with urllib.request.urlopen(req, timeout=25) as resp:
                    raw = resp.read()
                    if not raw:
                        return {}
                    return json.loads(raw.decode("utf-8"))
            except urllib.error.HTTPError as exc:
                err_body = exc.read().decode("utf-8", errors="replace")
                if exc.code == 401 and attempt == 0:
                    continue
                try:
                    parsed = json.loads(err_body)
                    err_info = parsed.get("error", {})
                    code = err_info.get("code", f"HTTP_{exc.code}")
                    msg = err_info.get("message", err_body)
                except Exception:
                    code = f"HTTP_{exc.code}"
                    msg = err_body[:500]
                raise GraphAPIError(f"Graph API {exc.code} ({code}): {msg}") from exc
            except urllib.error.URLError as exc:
                raise GraphAPIError(
                    f"Network error calling Microsoft Graph: {exc}"
                ) from exc

        raise GraphAPIError("Authentication retry exhausted.")

    def ensure_profile_loaded(self) -> tuple[str, set[str]]:
        if self._mailbox_tz is None:
            self.get_token()
            try:
                me = self.request(
                    "GET", "/me", query={"$select": "mail,userPrincipalName"}
                )
                for field in ("mail", "userPrincipalName"):
                    val = (me.get(field) or "").strip().lower()
                    if "@" in val:
                        self._self_emails.add(val)
            except Exception:
                pass
            env_tz = os.environ.get("OUTLOOK_MCP_DEFAULT_TIMEZONE", "").strip()
            if env_tz:
                self._mailbox_tz = env_tz
            else:
                try:
                    mb = self.request(
                        "GET",
                        "/me/mailboxSettings",
                        query={"$select": "timeZone,workingHours"},
                    )
                    self._mailbox_tz = mb.get("timeZone") or detect_system_iana_tz()
                    self._working_hours = mb.get("workingHours")
                except Exception:
                    self._mailbox_tz = detect_system_iana_tz()
        return self._mailbox_tz, self._self_emails

    def get_iana_zone(self, tz_name: str | None = None) -> ZoneInfo:
        tz_str = tz_name or self.ensure_profile_loaded()[0]
        iana = WINDOWS_TO_IANA_TZ.get(tz_str, tz_str)
        try:
            return ZoneInfo(iana)
        except Exception:
            try:
                return ZoneInfo(detect_system_iana_tz())
            except Exception:
                return ZoneInfo("UTC")

    def is_self_email(self, email: str | None) -> bool:
        if not email:
            return False
        _, self_emails = self.ensure_profile_loaded()
        return email.strip().lower() in self_emails

    def self_domains(self) -> set[str]:
        _, self_emails = self.ensure_profile_loaded()
        return {
            e.split("@", 1)[1].lower()
            for e in self_emails
            if "@" in e and e.split("@", 1)[1]
        }


CLIENT = GraphClient()


# ---------------------------------------------------------------------------
# Confirmation Token Guardrail (Stateless HMAC per machine + UTC day)
# ---------------------------------------------------------------------------


def _machine_daily_key() -> bytes:
    seed = "outlook-broker-mcp"
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    seed = fh.read().strip()
                break
            except OSError:
                pass
    day = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    return f"{seed}:{_UID}:{day}".encode("utf-8")


def compute_confirmation_token(action: str, fingerprint: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"action": action, "data": fingerprint}, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    digest = hmac.new(_machine_daily_key(), canonical, hashlib.sha256).hexdigest()[:10]
    return f"confirm-{digest}"


def check_attendee_guardrail(
    action_key: str,
    action_title: str,
    fingerprint: dict[str, Any],
    summary_lines: list[str],
    notified_emails: list[str],
    provided_token: str | None,
) -> str | None:
    """Return a preview prompt (or raise in 'block' mode) if unconfirmed; else None."""
    if not notified_emails:
        return None
    mode = attendee_guardrail_mode()
    if mode == "off":
        return None
    if mode == "block":
        raise ValueError(
            f"Action blocked by OUTLOOK_MCP_CONFIRM_ATTENDEES=block because it would "
            f"notify other people ({', '.join(notified_emails)})."
        )

    expected = compute_confirmation_token(action_key, fingerprint)
    if (provided_token or "").strip() == expected:
        return None

    own_domains = CLIENT.self_domains()
    external = [
        e
        for e in notified_emails
        if "@" in e and own_domains and e.split("@", 1)[1].lower() not in own_domains
    ]
    lines = [
        f"CONFIRMATION REQUIRED: {action_title}",
        "",
        "This action will send Microsoft 365 / Outlook notifications to other people.",
        "Do NOT retry automatically. Present the preview below to the user and wait",
        "for their explicit confirmation before calling again with confirmation_token.",
        "",
        "Preview:",
    ]
    lines.extend(f"  {line}" for line in summary_lines)
    lines.append(f"  Notified people: {', '.join(notified_emails)}")
    if external:
        org_hint = ", ".join(f"@{d}" for d in sorted(own_domains))
        lines.append(
            f"  WARNING - External recipients (outside {org_hint}): {', '.join(external)}"
        )
    lines.extend(["", f"confirmation_token: {expected}"])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Date/Time & Event Helpers
# ---------------------------------------------------------------------------


def parse_window_bound(
    value: str | None, *, is_end: bool, default_tz: ZoneInfo
) -> str:
    """Convert YYYY-MM-DD or ISO datetime into an offset-aware ISO 8601 string."""
    now = dt.datetime.now(default_tz)
    if not value:
        if not is_end:
            base = now.replace(hour=0, minute=0, second=0, microsecond=0)
        else:
            base = (now + dt.timedelta(days=7)).replace(
                hour=23, minute=59, second=59, microsecond=0
            )
        return base.isoformat()

    s = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        d = dt.date.fromisoformat(s)
        t = dt.time(23, 59, 59) if is_end else dt.time(0, 0, 0)
        return dt.datetime.combine(d, t, tzinfo=default_tz).isoformat()

    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(s)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=default_tz)
    return parsed.isoformat()


def normalize_event_datetimes(
    start_str: str,
    end_str: str | None,
    *,
    is_all_day: bool,
    tz_name: str,
    iana_tz: ZoneInfo,
) -> tuple[dict[str, str], dict[str, str]]:
    """Build Graph start/end dateTimeTimeZone dicts, handling all-day midnight rules."""
    s = start_str.strip()
    if is_all_day:
        start_date = dt.date.fromisoformat(s[:10])
        if end_str:
            end_raw = end_str.strip()
            end_date = dt.date.fromisoformat(end_raw[:10])
            if end_date <= start_date or (
                len(end_raw) == 10 and "T00:00" not in end_raw and end_date == start_date
            ):
                end_date = start_date + dt.timedelta(days=1)
        else:
            end_date = start_date + dt.timedelta(days=1)
        return (
            {"dateTime": f"{start_date.isoformat()}T00:00:00", "timeZone": tz_name},
            {"dateTime": f"{end_date.isoformat()}T00:00:00", "timeZone": tz_name},
        )

    def _norm_single(val: str) -> dict[str, str]:
        v = val.strip()
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
            v = f"{v}T09:00:00"
        elif re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", v):
            v = f"{v}:00"
        if v.endswith("Z"):
            dt_utc = dt.datetime.fromisoformat(v[:-1] + "+00:00")
            local_dt = dt_utc.astimezone(iana_tz).replace(tzinfo=None)
            return {
                "dateTime": local_dt.strftime("%Y-%m-%dT%H:%M:%S"),
                "timeZone": tz_name,
            }
        parsed = dt.datetime.fromisoformat(v)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(iana_tz).replace(tzinfo=None)
        return {"dateTime": parsed.strftime("%Y-%m-%dT%H:%M:%S"), "timeZone": tz_name}

    start_obj = _norm_single(s)
    if end_str:
        end_obj = _norm_single(end_str)
    else:
        st_dt = dt.datetime.fromisoformat(start_obj["dateTime"])
        en_dt = st_dt + dt.timedelta(minutes=30)
        end_obj = {"dateTime": en_dt.strftime("%Y-%m-%dT%H:%M:%S"), "timeZone": tz_name}
    return start_obj, end_obj


def normalize_attendees_input(raw_attendees: list[Any] | None) -> list[dict[str, Any]]:
    if not raw_attendees:
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_attendees:
        if isinstance(item, str):
            email = item.strip()
            name = None
            att_type = "required"
        elif isinstance(item, dict):
            email = (item.get("email") or "").strip()
            name = (item.get("name") or "").strip() or None
            att_type = (
                "optional" if item.get("optional") else (item.get("type") or "required")
            )
        else:
            continue
        if not email or email.lower() in seen:
            continue
        seen.add(email.lower())
        addr: dict[str, str] = {"address": email}
        if name:
            addr["name"] = name
        out.append({"emailAddress": addr, "type": att_type})
    return out


def other_attendee_emails_from_graph(event_or_list: Any) -> list[str]:
    """Return sorted unique lowercased emails of non-self attendees."""
    attendees = (
        event_or_list.get("attendees", [])
        if isinstance(event_or_list, dict)
        else (event_or_list or [])
    )
    others: set[str] = set()
    for att in attendees:
        addr = ((att.get("emailAddress") or {}).get("address") or "").strip().lower()
        if addr and not CLIENT.is_self_email(addr):
            others.add(addr)
    return sorted(others)


def build_graph_recurrence(
    rec: dict[str, Any], start_date_iso: str, tz_name: str
) -> dict[str, Any]:
    """Translate compact recurrence input into Microsoft Graph patternedRecurrence."""
    freq = (rec.get("frequency") or rec.get("type") or "weekly").lower()
    interval = int(rec.get("interval") or 1)
    pattern: dict[str, Any] = {"interval": interval}

    if freq == "daily":
        pattern["type"] = "daily"
    elif freq == "weekly":
        pattern["type"] = "weekly"
        days = rec.get("days_of_week") or rec.get("daysOfWeek")
        if not days:
            weekday_name = (
                dt.date.fromisoformat(start_date_iso[:10]).strftime("%A").lower()
            )
            days = [weekday_name]
        pattern["daysOfWeek"] = [d.strip().lower() for d in days]
        pattern["firstDayOfWeek"] = "monday"
    elif freq in ("monthly", "absolutemonthly"):
        pattern["type"] = "absoluteMonthly"
        pattern["dayOfMonth"] = int(
            rec.get("day_of_month") or dt.date.fromisoformat(start_date_iso[:10]).day
        )
    elif freq in ("relativemonthly", "relative_monthly"):
        pattern["type"] = "relativeMonthly"
        pattern["daysOfWeek"] = [
            d.strip().lower() for d in (rec.get("days_of_week") or ["monday"])
        ]
        pattern["index"] = rec.get("index") or "first"
    elif freq in ("yearly", "absoluteyearly"):
        d = dt.date.fromisoformat(start_date_iso[:10])
        pattern["type"] = "absoluteYearly"
        pattern["month"] = int(rec.get("month") or d.month)
        pattern["dayOfMonth"] = int(rec.get("day_of_month") or d.day)
    else:
        raise ValueError(
            f"Unsupported recurrence frequency '{freq}'. "
            "Use daily, weekly, monthly, relative_monthly, or yearly."
        )

    r_start = (rec.get("start_date") or start_date_iso[:10])[:10]
    r_range: dict[str, Any] = {
        "startDate": r_start,
        "recurrenceTimeZone": tz_name,
    }
    if rec.get("end_date"):
        r_range["type"] = "endDate"
        r_range["endDate"] = str(rec["end_date"])[:10]
    elif rec.get("occurrences") or rec.get("count"):
        r_range["type"] = "numbered"
        r_range["numberOfOccurrences"] = int(rec.get("occurrences") or rec.get("count"))
    else:
        r_range["type"] = "noEnd"

    return {"pattern": pattern, "range": r_range}


def format_dt_short(dt_obj: dict[str, Any] | None, is_all_day: bool = False) -> str:
    if not dt_obj:
        return "?"
    raw = (dt_obj.get("dateTime") or "").split(".")[0]
    if is_all_day and len(raw) >= 10:
        return f"{raw[:10]} (all-day)"
    if len(raw) >= 16:
        try:
            d = dt.datetime.fromisoformat(raw[:19])
            return d.strftime("%Y-%m-%d %a %H:%M")
        except ValueError:
            return raw[:16]
    return raw


def format_event_summary(ev: dict[str, Any]) -> str:
    is_all_day = bool(ev.get("isAllDay"))
    start_s = format_dt_short(ev.get("start"), is_all_day)
    end_s = format_dt_short(ev.get("end"), is_all_day)
    subj = ev.get("subject") or "(No title)"
    status_flags: list[str] = []
    if ev.get("isCancelled"):
        status_flags.append("CANCELLED")
    show_as = ev.get("showAs")
    if show_as and show_as != "busy":
        status_flags.append(f"showAs={show_as}")
    resp = (ev.get("responseStatus") or {}).get("response")
    if resp and resp not in ("none", "organizer"):
        status_flags.append(f"rsvp={resp}")
    elif ev.get("isOrganizer"):
        status_flags.append("organizer")
    if ev.get("type") in ("occurrence", "exception") or ev.get("seriesMasterId"):
        status_flags.append("recurring")

    header = f"- {start_s} -> {end_s} | {subj}"
    if status_flags:
        header += f" [{', '.join(status_flags)}]"

    details = [f"  id: {ev.get('id')}"]
    if ev.get("seriesMasterId"):
        details.append(f"  seriesMasterId: {ev.get('seriesMasterId')}")
    loc = ((ev.get("location") or {}).get("displayName") or "").strip()
    if loc:
        details.append(f"  location: {loc}")
    if ev.get("isOnlineMeeting"):
        join_url = ((ev.get("onlineMeeting") or {}).get("joinUrl") or "").strip()
        if join_url:
            details.append(f"  teamsLink: {join_url}")
    if not ev.get("isOrganizer"):
        org = (ev.get("organizer") or {}).get("emailAddress") or {}
        if org.get("address") or org.get("name"):
            details.append(
                f"  organizer: {org.get('name') or ''} <{org.get('address') or ''}>".strip()
            )
    attendees = ev.get("attendees") or []
    others = other_attendee_emails_from_graph(attendees)
    if others:
        shown = ", ".join(others[:6])
        if len(others) > 6:
            shown += f" (+{len(others) - 6} more)"
        details.append(f"  attendees ({len(others)}): {shown}")
    return "\n".join([header] + details)


def format_event_full(ev: dict[str, Any]) -> str:
    is_all_day = bool(ev.get("isAllDay"))
    tz = (ev.get("start") or {}).get("timeZone") or ""
    lines = [
        f"Subject: {ev.get('subject') or '(No title)'}",
        f"Event ID: {ev.get('id')}",
    ]
    if ev.get("seriesMasterId"):
        lines.append(
            f"Series Master ID: {ev.get('seriesMasterId')} (event type: {ev.get('type')})"
        )
    lines.append(
        f"When: {format_dt_short(ev.get('start'), is_all_day)} -> "
        f"{format_dt_short(ev.get('end'), is_all_day)} ({tz})"
    )
    lines.append(
        f"Status: showAs={ev.get('showAs')}, isCancelled={ev.get('isCancelled')}, "
        f"sensitivity={ev.get('sensitivity')}"
    )
    org = (ev.get("organizer") or {}).get("emailAddress") or {}
    lines.append(
        f"Organizer: {org.get('name') or ''} <{org.get('address') or ''}> "
        f"(isOrganizer={ev.get('isOrganizer')})"
    )
    resp = ev.get("responseStatus") or {}
    if resp.get("response"):
        lines.append(f"Your RSVP: {resp.get('response')}")
    loc = ((ev.get("location") or {}).get("displayName") or "").strip()
    if loc:
        lines.append(f"Location: {loc}")
    if ev.get("isOnlineMeeting"):
        join_url = ((ev.get("onlineMeeting") or {}).get("joinUrl") or "").strip()
        lines.append(f"Online Meeting: Yes ({join_url or 'Teams'})")
    if ev.get("isReminderOn"):
        lines.append(f"Reminder: {ev.get('reminderMinutesBeforeStart')} min before start")
    if ev.get("categories"):
        lines.append(f"Categories: {', '.join(ev['categories'])}")
    if ev.get("recurrence"):
        lines.append(f"Recurrence: {json.dumps(ev['recurrence'])}")

    attendees = ev.get("attendees") or []
    if attendees:
        lines.append(f"Attendees ({len(attendees)}):")
        for att in attendees:
            ea = att.get("emailAddress") or {}
            st = (att.get("status") or {}).get("response") or "none"
            lines.append(
                f"  - {ea.get('name') or ''} <{ea.get('address') or ''}> "
                f"[{att.get('type', 'required')}, {st}]"
            )

    body_obj = ev.get("body") or {}
    body_txt = html_to_text(
        body_obj.get("content") or ev.get("bodyPreview") or "",
        body_obj.get("contentType") or "text",
    )
    if body_txt:
        lines.extend(["", "Description:", body_txt])
    if ev.get("webLink"):
        lines.extend(["", f"Web Link: {ev['webLink']}"])
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Tool Implementations
# ---------------------------------------------------------------------------


def _assert_writable() -> None:
    if is_read_only_mode():
        raise PermissionError(
            "Write operation disabled because OUTLOOK_MCP_READ_ONLY is enabled."
        )


def tool_list_calendars(_args: dict[str, Any]) -> str:
    mb_tz, self_emails = CLIENT.ensure_profile_loaded()
    data = CLIENT.request(
        "GET",
        "/me/calendars",
        query={"$select": "id,name,canEdit,isDefaultCalendar,owner,color"},
    )
    lines = [
        f"Signed-in account: {', '.join(sorted(self_emails))}",
        f"Mailbox timezone: {mb_tz}",
    ]
    if CLIENT._working_hours:
        wh = CLIENT._working_hours
        lines.append(
            f"Working hours: {(wh.get('startTime') or '')[:5]}-{(wh.get('endTime') or '')[:5]} "
            f"({', '.join(wh.get('daysOfWeek') or [])})"
        )
    lines.append("")
    lines.append("Calendars:")
    for cal in data.get("value", []):
        flags = []
        if cal.get("isDefaultCalendar"):
            flags.append("default")
        flags.append("writable" if cal.get("canEdit") else "read-only")
        lines.append(f"- {cal.get('name')} [{', '.join(flags)}]\n  id: {cal.get('id')}")
    return "\n".join(lines)


def tool_list_events(args: dict[str, Any]) -> str:
    mb_tz, _ = CLIENT.ensure_profile_loaded()
    tz_pref = args.get("timezone") or mb_tz
    iana_tz = CLIENT.get_iana_zone(tz_pref)

    start_iso = parse_window_bound(
        args.get("start_datetime"), is_end=False, default_tz=iana_tz
    )
    end_iso = parse_window_bound(
        args.get("end_datetime"), is_end=True, default_tz=iana_tz
    )
    include_cancelled = bool(args.get("include_cancelled", False))
    max_results = max(1, min(int(args.get("max_results") or 50), 200))
    search_term = (args.get("search") or "").strip().lower()
    calendar_id = (args.get("calendar_id") or "").strip()

    base_path = (
        f"/me/calendars/{urllib.parse.quote(calendar_id, safe='')}/calendarView"
        if calendar_id
        else "/me/calendarView"
    )
    select_fields = (
        "id,seriesMasterId,type,subject,start,end,isAllDay,isCancelled,isOrganizer,"
        "showAs,location,isOnlineMeeting,onlineMeeting,organizer,attendees,responseStatus,categories"
    )
    query = {
        "startDateTime": start_iso,
        "endDateTime": end_iso,
        "$select": select_fields,
        "$orderby": "start/dateTime",
        "$top": str(min(max_results, 100)),
    }

    events: list[dict[str, Any]] = []
    next_url: str | None = base_path
    first = True
    while next_url and len(events) < max_results:
        resp = CLIENT.request(
            "GET",
            next_url,
            query=query if first else None,
            timezone_prefer=tz_pref,
        )
        first = False
        for ev in resp.get("value", []):
            if not include_cancelled and ev.get("isCancelled"):
                continue
            if search_term:
                haystack = " ".join(
                    [
                        ev.get("subject") or "",
                        ((ev.get("location") or {}).get("displayName") or ""),
                        (
                            ((ev.get("organizer") or {}).get("emailAddress") or {}).get(
                                "name"
                            )
                            or ""
                        ),
                        (
                            ((ev.get("organizer") or {}).get("emailAddress") or {}).get(
                                "address"
                            )
                            or ""
                        ),
                        " ".join(other_attendee_emails_from_graph(ev)),
                    ]
                ).lower()
                if search_term not in haystack:
                    continue
            events.append(ev)
            if len(events) >= max_results:
                break
        next_url = resp.get("@odata.nextLink")

    header = (
        f"Events from {start_iso[:19]} to {end_iso[:19]} "
        f"(timezone: {tz_pref}) — {len(events)} found:"
    )
    if not events:
        return f"{header}\n(No matching events)"
    return header + "\n\n" + "\n\n".join(format_event_summary(e) for e in events)


def tool_get_event(args: dict[str, Any]) -> str:
    event_id = (args.get("event_id") or "").strip()
    if not event_id:
        raise ValueError("event_id is required.")
    mb_tz, _ = CLIENT.ensure_profile_loaded()
    tz_pref = args.get("timezone") or mb_tz
    ev = CLIENT.request(
        "GET",
        f"/me/events/{urllib.parse.quote(event_id, safe='')}",
        timezone_prefer=tz_pref,
    )
    return format_event_full(ev)


def tool_create_event(args: dict[str, Any]) -> str:
    _assert_writable()
    subject = (args.get("subject") or "").strip()
    if not subject:
        raise ValueError("subject is required.")
    start_raw = (args.get("start_datetime") or "").strip()
    if not start_raw:
        raise ValueError("start_datetime is required.")

    mb_tz, _ = CLIENT.ensure_profile_loaded()
    tz_name = (args.get("timezone") or mb_tz).strip()
    iana_tz = CLIENT.get_iana_zone(tz_name)
    is_all_day = bool(args.get("is_all_day", False))

    start_obj, end_obj = normalize_event_datetimes(
        start_raw,
        args.get("end_datetime"),
        is_all_day=is_all_day,
        tz_name=tz_name,
        iana_tz=iana_tz,
    )

    attendees = normalize_attendees_input(args.get("attendees"))
    other_emails = other_attendee_emails_from_graph(attendees)

    payload: dict[str, Any] = {
        "subject": subject,
        "start": start_obj,
        "end": end_obj,
        "isAllDay": is_all_day,
        "showAs": args.get("show_as") or ("free" if is_all_day else "busy"),
    }
    if args.get("body") is not None:
        payload["body"] = format_html_body(str(args["body"]))
    if args.get("location"):
        payload["location"] = {"displayName": str(args["location"]).strip()}
    if attendees:
        payload["attendees"] = attendees
    if args.get("is_online_meeting"):
        payload["isOnlineMeeting"] = True
        payload["onlineMeetingProvider"] = "teamsForBusiness"
    if args.get("reminder_minutes") is not None:
        rem = int(args["reminder_minutes"])
        if rem < 0:
            payload["isReminderOn"] = False
        else:
            payload["isReminderOn"] = True
            payload["reminderMinutesBeforeStart"] = rem
    if args.get("sensitivity"):
        payload["sensitivity"] = args["sensitivity"]
    if args.get("categories"):
        payload["categories"] = list(args["categories"])
    if args.get("recurrence"):
        payload["recurrence"] = build_graph_recurrence(
            args["recurrence"], start_obj["dateTime"], tz_name
        )

    summary = [
        f"Subject: {subject}",
        f"When: {start_obj['dateTime']} -> {end_obj['dateTime']} ({tz_name})",
        f"Online Teams Meeting: {'Yes' if args.get('is_online_meeting') else 'No'}",
    ]
    if args.get("location"):
        summary.append(f"Location: {args['location']}")
    if args.get("body"):
        summary.append(f"Body: {str(args['body'])[:200]}")

    prompt = check_attendee_guardrail(
        action_key="create_event",
        action_title="CREATE MEETING WITH ATTENDEES",
        fingerprint={
            "subject": subject,
            "start": start_obj["dateTime"],
            "end": end_obj["dateTime"],
            "tz": tz_name,
            "attendees": other_emails,
            "online": bool(args.get("is_online_meeting")),
        },
        summary_lines=summary,
        notified_emails=other_emails,
        provided_token=args.get("confirmation_token"),
    )
    if prompt is not None:
        return prompt

    calendar_id = (args.get("calendar_id") or "").strip()
    path = (
        f"/me/calendars/{urllib.parse.quote(calendar_id, safe='')}/events"
        if calendar_id
        else "/me/events"
    )
    created = CLIENT.request("POST", path, body=payload, timezone_prefer=tz_name)
    return "Event created successfully:\n\n" + format_event_full(created)


def tool_update_event(args: dict[str, Any]) -> str:
    _assert_writable()
    event_id = (args.get("event_id") or "").strip()
    if not event_id:
        raise ValueError("event_id is required.")

    mb_tz, _ = CLIENT.ensure_profile_loaded()
    tz_name = (args.get("timezone") or mb_tz).strip()
    iana_tz = CLIENT.get_iana_zone(tz_name)
    encoded_id = urllib.parse.quote(event_id, safe="")

    existing = CLIENT.request("GET", f"/me/events/{encoded_id}", timezone_prefer=tz_name)
    existing_others = other_attendee_emails_from_graph(existing)

    if not existing.get("isOrganizer", True) and any(
        k in args
        for k in (
            "subject",
            "start_datetime",
            "end_datetime",
            "attendees",
            "add_attendees",
            "remove_attendees",
            "location",
            "recurrence",
        )
    ):
        raise ValueError(
            "You are not the organizer of this meeting, so Exchange does not allow changing "
            "its schedule, title, location, or attendee list. Use outlook_respond_to_event to RSVP, "
            "or update personal fields like show_as, reminder_minutes, sensitivity, or categories."
        )

    patch: dict[str, Any] = {}
    changes_preview: list[str] = []

    if "subject" in args and args["subject"] is not None:
        patch["subject"] = str(args["subject"]).strip()
        changes_preview.append(
            f"Subject: '{existing.get('subject')}' -> '{patch['subject']}'"
        )

    is_all_day = bool(args.get("is_all_day", existing.get("isAllDay", False)))
    if "is_all_day" in args:
        patch["isAllDay"] = is_all_day

    if "start_datetime" in args or "end_datetime" in args or "is_all_day" in args:
        cur_start = (existing.get("start") or {}).get("dateTime") or ""
        cur_end = (existing.get("end") or {}).get("dateTime") or ""
        new_start_raw = args.get("start_datetime") or cur_start
        new_end_raw = args.get("end_datetime") or cur_end
        start_obj, end_obj = normalize_event_datetimes(
            new_start_raw,
            new_end_raw,
            is_all_day=is_all_day,
            tz_name=tz_name,
            iana_tz=iana_tz,
        )
        patch["start"] = start_obj
        patch["end"] = end_obj
        changes_preview.append(
            f"When: {cur_start[:16]}..{cur_end[:16]} -> "
            f"{start_obj['dateTime']}..{end_obj['dateTime']} ({tz_name})"
        )

    if "body" in args and args["body"] is not None:
        patch["body"] = format_html_body(str(args["body"]))
        changes_preview.append("Description body updated")

    if "location" in args and args["location"] is not None:
        patch["location"] = {"displayName": str(args["location"]).strip()}
        changes_preview.append(f"Location -> '{args['location']}'")

    if "is_online_meeting" in args and args["is_online_meeting"] is not None:
        patch["isOnlineMeeting"] = bool(args["is_online_meeting"])
        if patch["isOnlineMeeting"]:
            patch["onlineMeetingProvider"] = "teamsForBusiness"
        changes_preview.append(f"Online meeting -> {patch['isOnlineMeeting']}")

    if "show_as" in args and args["show_as"] is not None:
        patch["showAs"] = args["show_as"]
        changes_preview.append(f"showAs -> {patch['showAs']}")

    if "reminder_minutes" in args and args["reminder_minutes"] is not None:
        rem = int(args["reminder_minutes"])
        if rem < 0:
            patch["isReminderOn"] = False
            changes_preview.append("Reminder -> off")
        else:
            patch["isReminderOn"] = True
            patch["reminderMinutesBeforeStart"] = rem
            changes_preview.append(f"Reminder -> {rem} min")

    if "sensitivity" in args and args["sensitivity"] is not None:
        patch["sensitivity"] = args["sensitivity"]
        changes_preview.append(f"Sensitivity -> {patch['sensitivity']}")

    if "categories" in args and args["categories"] is not None:
        patch["categories"] = list(args["categories"])
        changes_preview.append(f"Categories -> {patch['categories']}")

    if "recurrence" in args:
        if args["recurrence"] is None:
            patch["recurrence"] = None
            changes_preview.append("Recurrence removed")
        else:
            ref_start = (
                (patch.get("start") or existing.get("start") or {}).get("dateTime") or ""
            )
            patch["recurrence"] = build_graph_recurrence(
                args["recurrence"], ref_start, tz_name
            )
            changes_preview.append("Recurrence updated")

    if "attendees" in args and args["attendees"] is not None:
        patch["attendees"] = normalize_attendees_input(args["attendees"])
        changes_preview.append("Attendee list replaced")
    elif args.get("add_attendees") or args.get("remove_attendees"):
        remove_set = {
            e.strip().lower()
            for e in (args.get("remove_attendees") or [])
            if isinstance(e, str)
        }
        merged: list[dict[str, Any]] = []
        seen_emails: set[str] = set()
        for att in existing.get("attendees") or []:
            addr = ((att.get("emailAddress") or {}).get("address") or "").strip()
            if addr and addr.lower() not in remove_set:
                merged.append(
                    {
                        "emailAddress": att["emailAddress"],
                        "type": att.get("type") or "required",
                    }
                )
                seen_emails.add(addr.lower())
        for extra in normalize_attendees_input(args.get("add_attendees")):
            addr = extra["emailAddress"]["address"].lower()
            if addr not in seen_emails and addr not in remove_set:
                merged.append(extra)
                seen_emails.add(addr)
        patch["attendees"] = merged
        changes_preview.append("Attendee list updated")

    if not patch:
        raise ValueError("No fields provided to update.")

    new_others = (
        other_attendee_emails_from_graph(patch["attendees"])
        if "attendees" in patch
        else existing_others
    )
    all_affected_others = sorted(set(existing_others) | set(new_others))

    personal_only_keys = {
        "showAs",
        "isReminderOn",
        "reminderMinutesBeforeStart",
        "categories",
        "sensitivity",
    }
    notifies_others = bool(all_affected_others) and not set(patch.keys()).issubset(
        personal_only_keys
    )

    if notifies_others:
        prompt = check_attendee_guardrail(
            action_key="update_event",
            action_title="UPDATE MEETING WITH ATTENDEES",
            fingerprint={
                "event_id": event_id,
                "patch_keys": sorted(patch.keys()),
                "subject": patch.get("subject", existing.get("subject")),
                "start": (patch.get("start") or existing.get("start") or {}).get(
                    "dateTime", ""
                )[:19],
                "end": (patch.get("end") or existing.get("end") or {}).get(
                    "dateTime", ""
                )[:19],
                "attendees": all_affected_others,
            },
            summary_lines=[f"Meeting: {existing.get('subject')} (id: {event_id})"]
            + changes_preview,
            notified_emails=all_affected_others,
            provided_token=args.get("confirmation_token"),
        )
        if prompt is not None:
            return prompt

    updated = CLIENT.request(
        "PATCH", f"/me/events/{encoded_id}", body=patch, timezone_prefer=tz_name
    )
    return "Event updated successfully:\n\n" + format_event_full(updated)


def tool_delete_event(args: dict[str, Any]) -> str:
    _assert_writable()
    event_id = (args.get("event_id") or "").strip()
    if not event_id:
        raise ValueError("event_id is required.")

    mb_tz, _ = CLIENT.ensure_profile_loaded()
    encoded_id = urllib.parse.quote(event_id, safe="")
    existing = CLIENT.request("GET", f"/me/events/{encoded_id}", timezone_prefer=mb_tz)

    others = other_attendee_emails_from_graph(existing)
    is_organizer = bool(existing.get("isOrganizer", True))
    is_cancelled = bool(existing.get("isCancelled", False))
    cancel_comment = (args.get("cancel_comment") or "").strip()

    org_addr = (
        (((existing.get("organizer") or {}).get("emailAddress") or {}).get("address") or "")
        .strip()
        .lower()
    )
    notifies_people: list[str] = []
    if is_organizer and others and not is_cancelled:
        notifies_people = others
    elif (
        not is_organizer
        and not is_cancelled
        and org_addr
        and not CLIENT.is_self_email(org_addr)
    ):
        notifies_people = [org_addr]

    if notifies_people:
        action_label = (
            "CANCEL ORGANIZED MEETING"
            if is_organizer
            else "DELETE INVITE FROM YOUR CALENDAR"
        )
        summary = [
            f"Subject: {existing.get('subject')}",
            f"When: {format_dt_short(existing.get('start'), bool(existing.get('isAllDay')))} -> "
            f"{format_dt_short(existing.get('end'), bool(existing.get('isAllDay')))}",
        ]
        if cancel_comment:
            summary.append(f"Cancellation message: {cancel_comment}")
        prompt = check_attendee_guardrail(
            action_key="delete_event",
            action_title=action_label,
            fingerprint={
                "event_id": event_id,
                "is_organizer": is_organizer,
                "cancel_comment": cancel_comment,
            },
            summary_lines=summary,
            notified_emails=notifies_people,
            provided_token=args.get("confirmation_token"),
        )
        if prompt is not None:
            return prompt

    if is_organizer and others and not is_cancelled:
        cancel_body: dict[str, Any] = {}
        if cancel_comment:
            cancel_body["Comment"] = cancel_comment
        CLIENT.request("POST", f"/me/events/{encoded_id}/cancel", body=cancel_body)
        return (
            f"Meeting cancelled and attendees notified: '{existing.get('subject')}' "
            f"({format_dt_short(existing.get('start'), bool(existing.get('isAllDay')))})"
        )

    CLIENT.request("DELETE", f"/me/events/{encoded_id}")
    return (
        f"Event deleted: '{existing.get('subject')}' "
        f"({format_dt_short(existing.get('start'), bool(existing.get('isAllDay')))})"
    )


def tool_respond_to_event(args: dict[str, Any]) -> str:
    _assert_writable()
    event_id = (args.get("event_id") or "").strip()
    response = (args.get("response") or "").strip()
    if not event_id or response not in ("accept", "tentativelyAccept", "decline"):
        raise ValueError(
            "event_id and response ('accept', 'tentativelyAccept', 'decline') are required."
        )

    send_response = bool(args.get("send_response", True))
    comment = (args.get("comment") or "").strip()
    if comment and not send_response:
        raise ValueError(
            "Graph API requires send_response=true when a comment is included."
        )

    mb_tz, _ = CLIENT.ensure_profile_loaded()
    encoded_id = urllib.parse.quote(event_id, safe="")
    existing = CLIENT.request("GET", f"/me/events/{encoded_id}", timezone_prefer=mb_tz)
    org_addr = (
        (((existing.get("organizer") or {}).get("emailAddress") or {}).get("address") or "")
        .strip()
        .lower()
    )

    if send_response and org_addr and not CLIENT.is_self_email(org_addr):
        summary = [
            f"Meeting: {existing.get('subject')}",
            f"When: {format_dt_short(existing.get('start'), bool(existing.get('isAllDay')))}",
            f"RSVP response: {response}",
        ]
        if comment:
            summary.append(f"Comment to organizer: {comment}")
        prompt = check_attendee_guardrail(
            action_key="respond_event",
            action_title="SEND MEETING RSVP",
            fingerprint={
                "event_id": event_id,
                "response": response,
                "comment": comment,
            },
            summary_lines=summary,
            notified_emails=[org_addr],
            provided_token=args.get("confirmation_token"),
        )
        if prompt is not None:
            return prompt

    body: dict[str, Any] = {"sendResponse": send_response}
    if comment:
        body["comment"] = comment
    CLIENT.request("POST", f"/me/events/{encoded_id}/{response}", body=body)
    return (
        f"RSVP '{response}' recorded for '{existing.get('subject')}' "
        f"(send_response={send_response})."
    )


def tool_get_schedule(args: dict[str, Any]) -> str:
    mb_tz, self_emails = CLIENT.ensure_profile_loaded()
    tz_name = (args.get("timezone") or mb_tz).strip()
    iana_tz = CLIENT.get_iana_zone(tz_name)

    emails = [
        e.strip()
        for e in (args.get("schedules") or [])
        if isinstance(e, str) and e.strip()
    ]
    if not emails:
        emails = [sorted(self_emails)[0]]

    start_raw = args.get("start_datetime") or dt.datetime.now(iana_tz).strftime(
        "%Y-%m-%dT08:00:00"
    )
    end_raw = args.get("end_datetime") or dt.datetime.now(iana_tz).strftime(
        "%Y-%m-%dT18:00:00"
    )
    start_obj, end_obj = normalize_event_datetimes(
        start_raw, end_raw, is_all_day=False, tz_name=tz_name, iana_tz=iana_tz
    )
    interval = max(5, min(int(args.get("availability_view_interval") or 30), 1440))

    payload = {
        "schedules": emails,
        "startTime": start_obj,
        "endTime": end_obj,
        "availabilityViewInterval": interval,
    }
    resp = CLIENT.request(
        "POST", "/me/calendar/getSchedule", body=payload, timezone_prefer=tz_name
    )

    lines = [
        f"Free/Busy Schedule ({start_obj['dateTime']} -> {end_obj['dateTime']}, {tz_name}):"
    ]
    for item in resp.get("value", []):
        sched_id = item.get("scheduleId")
        if item.get("error"):
            lines.append(f"\n- {sched_id}: ERROR ({item['error'].get('message')})")
            continue
        busy_items = item.get("scheduleItems") or []
        wh = item.get("workingHours") or {}
        wh_str = ""
        if wh.get("startTime") and wh.get("endTime"):
            wh_str = f" (working hours {wh['startTime'][:5]}-{wh['endTime'][:5]})"
        lines.append(f"\n- {sched_id}{wh_str}:")
        if not busy_items:
            lines.append("    Completely free in this window")
        for bi in busy_items:
            st = format_dt_short(bi.get("start"))
            en = format_dt_short(bi.get("end"))
            status = bi.get("status") or "busy"
            subj = bi.get("subject") or ""
            label = f" — {subj}" if subj else ""
            lines.append(f"    {st} -> {en} [{status}]{label}")
    return "\n".join(lines)


def tool_search_people(args: dict[str, Any]) -> str:
    query_str = (args.get("query") or "").strip()
    if not query_str:
        raise ValueError("query is required.")
    max_results = max(1, min(int(args.get("max_results") or 10), 25))

    results: list[str] = []
    seen: set[str] = set()
    try:
        resp = CLIENT.request(
            "GET",
            "/me/people",
            query={
                "$search": f'"{query_str}"',
                "$top": str(max_results),
                "$select": "displayName,scoredEmailAddresses,jobTitle,department",
            },
        )
        for p in resp.get("value", []):
            addrs = p.get("scoredEmailAddresses") or []
            email = (addrs[0].get("address") if addrs else "") or ""
            if not email or email.lower() in seen:
                continue
            seen.add(email.lower())
            meta = " | ".join(x for x in (p.get("jobTitle"), p.get("department")) if x)
            suffix = f" ({meta})" if meta else ""
            results.append(f"- {p.get('displayName') or email} <{email}>{suffix}")
    except Exception:
        pass

    if len(results) < max_results:
        try:
            resp = CLIENT.request(
                "GET",
                "/users",
                query={
                    "$search": f'"displayName:{query_str}" OR "mail:{query_str}"',
                    "$top": str(max_results),
                    "$select": "displayName,mail,userPrincipalName,jobTitle,department",
                },
                extra_headers={"ConsistencyLevel": "eventual"},
            )
            for u in resp.get("value", []):
                email = (u.get("mail") or u.get("userPrincipalName") or "").strip()
                if not email or email.lower() in seen:
                    continue
                seen.add(email.lower())
                meta = " | ".join(
                    x for x in (u.get("jobTitle"), u.get("department")) if x
                )
                suffix = f" ({meta})" if meta else ""
                results.append(f"- {u.get('displayName') or email} <{email}>{suffix}")
                if len(results) >= max_results:
                    break
        except Exception:
            pass

    if not results:
        return f"No people found matching '{query_str}'."
    return f"People matching '{query_str}':\n" + "\n".join(results)


# ---------------------------------------------------------------------------
# MCP Tool Registry & Schemas
# ---------------------------------------------------------------------------


ALL_TOOLS: list[dict[str, Any]] = [
    {
        "name": "outlook_list_calendars",
        "description": "List the user's Microsoft 365 / Outlook calendars, signed-in account, mailbox timezone, and working hours.",
        "annotations": {
            "title": "List Outlook Calendars",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "outlook_list_events",
        "description": (
            "List Outlook calendar events over a date/time range (expands recurring series into occurrences). "
            "Accepts YYYY-MM-DD dates or ISO 8601 datetimes in the user's mailbox timezone."
        ),
        "annotations": {
            "title": "List Calendar Events",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "start_datetime": {
                    "type": "string",
                    "description": "Window start as YYYY-MM-DD (00:00 local) or YYYY-MM-DDTHH:MM:SS. Defaults to today 00:00.",
                },
                "end_datetime": {
                    "type": "string",
                    "description": "Window end as YYYY-MM-DD (23:59:59 local) or YYYY-MM-DDTHH:MM:SS. Defaults to +7 days.",
                },
                "search": {
                    "type": "string",
                    "description": "Optional case-insensitive filter matched against subject, location, organizer, and attendees.",
                },
                "calendar_id": {
                    "type": "string",
                    "description": "Optional specific calendar ID from outlook_list_calendars (defaults to primary calendar).",
                },
                "include_cancelled": {
                    "type": "boolean",
                    "description": "Include cancelled meetings (default false).",
                },
                "max_results": {
                    "type": "integer",
                    "description": "Maximum events to return (1-200, default 50).",
                },
                "timezone": {
                    "type": "string",
                    "description": "Optional Windows or IANA timezone override (defaults to user's Outlook mailbox timezone).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "outlook_get_event",
        "description": "Get full details of a single Outlook calendar event by ID, including description text, Teams link, recurrence, and attendee RSVP statuses.",
        "annotations": {
            "title": "Get Calendar Event",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "event_id": {
                    "type": "string",
                    "description": "Event ID (or seriesMasterId for the recurring series definition).",
                },
                "timezone": {
                    "type": "string",
                    "description": "Optional timezone override.",
                },
            },
            "required": ["event_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "outlook_create_event",
        "description": (
            "Create a new event or meeting on the user's Outlook calendar. "
            "Personal appointments (no other attendees) are created immediately. "
            "If attendees include other people, omit confirmation_token on the first call to receive a preview and confirmation_token, "
            "ask the user for explicit confirmation, and then re-call with confirmation_token."
        ),
        "annotations": {
            "title": "Create Calendar Event",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "subject": {
                    "type": "string",
                    "description": "Event title / subject.",
                },
                "start_datetime": {
                    "type": "string",
                    "description": "Start as YYYY-MM-DDTHH:MM(:SS) in mailbox timezone (or YYYY-MM-DD when is_all_day=true).",
                },
                "end_datetime": {
                    "type": "string",
                    "description": "End as YYYY-MM-DDTHH:MM(:SS) (defaults to +30m, or +1 day when is_all_day=true).",
                },
                "is_all_day": {
                    "type": "boolean",
                    "description": "True for an all-day event (default false).",
                },
                "timezone": {
                    "type": "string",
                    "description": "Optional timezone (defaults to user's Outlook mailbox timezone).",
                },
                "body": {
                    "type": "string",
                    "description": "Event description / agenda (plain text or HTML).",
                },
                "location": {
                    "type": "string",
                    "description": "Room or location display name.",
                },
                "attendees": {
                    "type": "array",
                    "description": "List of attendee email strings or {email, name, optional} objects.",
                    "items": {
                        "anyOf": [
                            {"type": "string"},
                            {
                                "type": "object",
                                "properties": {
                                    "email": {"type": "string"},
                                    "name": {"type": "string"},
                                    "optional": {"type": "boolean"},
                                },
                                "required": ["email"],
                            },
                        ]
                    },
                },
                "is_online_meeting": {
                    "type": "boolean",
                    "description": "Set true to attach a Microsoft Teams meeting link (default false).",
                },
                "show_as": {
                    "type": "string",
                    "enum": ["busy", "free", "tentative", "oof", "workingElsewhere"],
                    "description": "Availability status shown on calendar.",
                },
                "reminder_minutes": {
                    "type": "integer",
                    "description": "Minutes before start for reminder (pass -1 to disable reminder).",
                },
                "sensitivity": {
                    "type": "string",
                    "enum": ["normal", "personal", "private", "confidential"],
                },
                "categories": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Outlook category names.",
                },
                "recurrence": {
                    "type": "object",
                    "description": "Optional recurrence rule: {frequency: 'daily'|'weekly'|'monthly'|'relative_monthly'|'yearly', interval?: 1, days_of_week?: ['monday',...], day_of_month?: 15, index?: 'first'|'last', end_date?: 'YYYY-MM-DD', occurrences?: 10}.",
                },
                "calendar_id": {
                    "type": "string",
                    "description": "Optional target calendar ID (defaults to primary calendar).",
                },
                "confirmation_token": {
                    "type": "string",
                    "description": "Token returned by the preview step after the user explicitly confirms inviting attendees.",
                },
            },
            "required": ["subject", "start_datetime"],
            "additionalProperties": False,
        },
    },
    {
        "name": "outlook_update_event",
        "description": (
            "Edit or reschedule an existing Outlook calendar event. Pass an occurrence's id to edit only that instance, "
            "or pass seriesMasterId to edit the entire recurring series. "
            "Personal events update immediately; meetings with other attendees return a preview + confirmation_token first."
        ),
        "annotations": {
            "title": "Update Calendar Event",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "event_id": {
                    "type": "string",
                    "description": "Event ID (or seriesMasterId) to update.",
                },
                "subject": {"type": "string"},
                "start_datetime": {"type": "string"},
                "end_datetime": {"type": "string"},
                "is_all_day": {"type": "boolean"},
                "timezone": {"type": "string"},
                "body": {"type": "string"},
                "location": {"type": "string"},
                "is_online_meeting": {"type": "boolean"},
                "show_as": {
                    "type": "string",
                    "enum": ["busy", "free", "tentative", "oof", "workingElsewhere"],
                },
                "reminder_minutes": {
                    "type": "integer",
                    "description": "Minutes before start (-1 disables reminder).",
                },
                "sensitivity": {
                    "type": "string",
                    "enum": ["normal", "personal", "private", "confidential"],
                },
                "categories": {"type": "array", "items": {"type": "string"}},
                "attendees": {
                    "type": "array",
                    "description": "Full replacement attendee list (prefer add_attendees / remove_attendees for incremental edits).",
                    "items": {
                        "anyOf": [
                            {"type": "string"},
                            {
                                "type": "object",
                                "properties": {
                                    "email": {"type": "string"},
                                    "name": {"type": "string"},
                                    "optional": {"type": "boolean"},
                                },
                                "required": ["email"],
                            },
                        ]
                    },
                },
                "add_attendees": {
                    "type": "array",
                    "description": "Attendees to add while keeping existing attendees.",
                    "items": {"type": "string"},
                },
                "remove_attendees": {
                    "type": "array",
                    "description": "Attendee email addresses to remove.",
                    "items": {"type": "string"},
                },
                "recurrence": {
                    "type": ["object", "null"],
                    "description": "Updated recurrence object, or null to convert a series to a single event.",
                },
                "confirmation_token": {
                    "type": "string",
                    "description": "Token from preview response after explicit user confirmation.",
                },
            },
            "required": ["event_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "outlook_delete_event",
        "description": (
            "Delete a personal calendar event, or cancel an organized meeting. "
            "Personal events delete immediately; meetings that notify attendees or organizers require confirmation_token after preview."
        ),
        "annotations": {
            "title": "Delete or Cancel Event",
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "event_id": {
                    "type": "string",
                    "description": "Event ID (or seriesMasterId) to delete/cancel.",
                },
                "cancel_comment": {
                    "type": "string",
                    "description": "Optional cancellation message sent to attendees when cancelling an organized meeting.",
                },
                "confirmation_token": {
                    "type": "string",
                    "description": "Token from preview response after explicit user confirmation.",
                },
            },
            "required": ["event_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "outlook_respond_to_event",
        "description": "Accept, tentatively accept, or decline a meeting invite. Sending a response to the organizer requires confirmation_token after preview.",
        "annotations": {
            "title": "Respond to Meeting Invite",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "event_id": {"type": "string"},
                "response": {
                    "type": "string",
                    "enum": ["accept", "tentativelyAccept", "decline"],
                },
                "send_response": {
                    "type": "boolean",
                    "description": "Send RSVP email to organizer (default true; set false to update calendar silently).",
                },
                "comment": {
                    "type": "string",
                    "description": "Optional note sent to organizer (requires send_response=true).",
                },
                "confirmation_token": {"type": "string"},
            },
            "required": ["event_id", "response"],
            "additionalProperties": False,
        },
    },
    {
        "name": "outlook_get_schedule",
        "description": "Check free/busy availability and working hours for the user and/or colleagues over a time window.",
        "annotations": {
            "title": "Check Free/Busy Schedule",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "schedules": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Email addresses to check (defaults to the signed-in user).",
                },
                "start_datetime": {
                    "type": "string",
                    "description": "Start as YYYY-MM-DDTHH:MM(:SS) (defaults to today 08:00).",
                },
                "end_datetime": {
                    "type": "string",
                    "description": "End as YYYY-MM-DDTHH:MM(:SS) (defaults to today 18:00).",
                },
                "availability_view_interval": {
                    "type": "integer",
                    "description": "Slot granularity in minutes (default 30).",
                },
                "timezone": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "outlook_search_people",
        "description": "Look up colleagues in the Microsoft 365 organization directory by name or email to find exact addresses before scheduling.",
        "annotations": {
            "title": "Search Directory People",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Name or email substring to search.",
                },
                "max_results": {
                    "type": "integer",
                    "description": "Max matches (default 10, max 25).",
                },
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
]

TOOL_HANDLERS = {
    "outlook_list_calendars": tool_list_calendars,
    "outlook_list_events": tool_list_events,
    "outlook_get_event": tool_get_event,
    "outlook_create_event": tool_create_event,
    "outlook_update_event": tool_update_event,
    "outlook_delete_event": tool_delete_event,
    "outlook_respond_to_event": tool_respond_to_event,
    "outlook_get_schedule": tool_get_schedule,
    "outlook_search_people": tool_search_people,
}


def active_tools() -> list[dict[str, Any]]:
    if is_read_only_mode():
        return [
            t for t in ALL_TOOLS if t.get("annotations", {}).get("readOnlyHint")
        ]
    return ALL_TOOLS


# ---------------------------------------------------------------------------
# MCP JSON-RPC 2.0 Stdio Server
# ---------------------------------------------------------------------------


def _write_jsonrpc(msg: dict[str, Any]) -> None:
    line = json.dumps(msg, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if req_id is None:
        return None

    if method == "initialize":
        client_proto = str(params.get("protocolVersion") or "2025-06-18")
        negotiated = (
            client_proto if client_proto in SUPPORTED_MCP_PROTOCOLS else "2025-06-18"
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "outlook-calendar",
                    "version": __version__,
                },
                "instructions": (
                    "Manage the user's Microsoft 365 / Outlook calendar via Microsoft Graph. "
                    "Personal calendar entries execute in one step. Whenever other attendees "
                    "would receive an email or Teams notification, tools return a CONFIRMATION "
                    "REQUIRED preview and confirmation_token: present the preview to the user "
                    "and wait for explicit confirmation before re-calling with confirmation_token."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": active_tools()}}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": []}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments") or {}
        allowed_names = {t["name"] for t in active_tools()}
        handler = TOOL_HANDLERS.get(tool_name) if tool_name in allowed_names else None
        if not handler:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
            }
        try:
            text_result = handler(tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": text_result}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_mcp_stdio() -> None:
    while True:
        raw_line = sys.stdin.buffer.readline()
        if not raw_line:
            break
        stripped = raw_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = sys.stdin.buffer.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = sys.stdin.buffer.read(length)
            payload_str = body.decode("utf-8")
        else:
            payload_str = stripped.decode("utf-8")

        try:
            parsed = json.loads(payload_str)
        except json.JSONDecodeError as exc:
            _write_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            )
            continue

        if isinstance(parsed, list):
            responses = [
                r for item in parsed if (r := _handle_rpc_message(item)) is not None
            ]
            if responses:
                sys.stdout.write(json.dumps(responses, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        elif isinstance(parsed, dict):
            resp = _handle_rpc_message(parsed)
            if resp is not None:
                _write_jsonrpc(resp)


# ---------------------------------------------------------------------------
# Optional CLI Mode (for diagnostics and script usage)
# ---------------------------------------------------------------------------


def run_cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Linux Entra / Microsoft Identity Broker Outlook Calendar MCP server"
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Verify local D-Bus broker auth and list Outlook calendars",
    )
    parser.add_argument(
        "--call",
        metavar="TOOL_NAME",
        help="Invoke an MCP tool directly from the CLI, passing JSON in --args",
    )
    parser.add_argument(
        "--args",
        default="{}",
        help="JSON object of tool arguments when using --call",
    )
    ns = parser.parse_args(argv)

    if ns.self_test:
        print(tool_list_calendars({}))
        return 0

    if ns.call:
        allowed_names = {t["name"] for t in active_tools()}
        handler = TOOL_HANDLERS.get(ns.call) if ns.call in allowed_names else None
        if not handler:
            print(
                f"Unknown or disabled tool '{ns.call}'. Available: {', '.join(sorted(allowed_names))}",
                file=sys.stderr,
            )
            return 2
        print(handler(json.loads(ns.args)))
        return 0

    run_mcp_stdio()
    return 0


if __name__ == "__main__":
    sys.exit(run_cli(sys.argv[1:]))
