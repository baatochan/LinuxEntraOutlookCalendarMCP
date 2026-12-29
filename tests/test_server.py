import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server  # noqa: E402


class ServerOfflineTests(unittest.TestCase):
    def setUp(self) -> None:
        server.CLIENT._mailbox_tz = "Central European Standard Time"
        server.CLIENT._self_emails = {"alice@contoso.com"}
        server.CLIENT._working_hours = None

    def test_all_day_single_and_multi_day_normalization(self) -> None:
        tz = ZoneInfo("Europe/Warsaw")
        s1, e1 = server.normalize_event_datetimes(
            "2026-12-24",
            "2026-12-24",
            is_all_day=True,
            tz_name="Central European Standard Time",
            iana_tz=tz,
        )
        self.assertEqual(s1["dateTime"], "2026-12-24T00:00:00")
        self.assertEqual(e1["dateTime"], "2026-12-25T00:00:00")

        s2, e2 = server.normalize_event_datetimes(
            "2026-12-25",
            "2026-12-27",
            is_all_day=True,
            tz_name="Central European Standard Time",
            iana_tz=tz,
        )
        self.assertEqual(s2["dateTime"], "2026-12-25T00:00:00")
        self.assertEqual(e2["dateTime"], "2026-12-27T00:00:00")

    def test_html_to_text_extracts_links_and_lists(self) -> None:
        raw = "<html><head><style>body{}</style></head><body><p>Hello</p><ul><li>One</li><li><a href='https://example.com'>Link</a></li></ul></body></html>"
        txt = server.html_to_text(raw, "html")
        self.assertIn("Hello", txt)
        self.assertIn("- One", txt)
        self.assertIn("Link (https://example.com)", txt)

    def test_create_personal_event_skips_guardrail(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_req(method: str, path: str, **kwargs):
            calls.append((method, path))
            return {
                "id": "evt-1",
                "subject": kwargs["body"]["subject"],
                "start": kwargs["body"]["start"],
                "end": kwargs["body"]["end"],
                "isAllDay": kwargs["body"]["isAllDay"],
                "showAs": kwargs["body"]["showAs"],
                "isOrganizer": True,
            }

        with patch.object(server.CLIENT, "request", side_effect=fake_req):
            out = server.tool_create_event(
                {"subject": "Focus Time", "start_datetime": "2026-12-30T10:00:00"}
            )
        self.assertEqual(calls, [("POST", "/me/events")])
        self.assertIn("Event created successfully", out)

    def test_attendee_guardrail_two_step_and_external_warning(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_req(method: str, path: str, **kwargs):
            calls.append((method, path))
            return {
                "id": "evt-2",
                "subject": kwargs["body"]["subject"],
                "start": kwargs["body"]["start"],
                "end": kwargs["body"]["end"],
                "isAllDay": False,
                "showAs": "busy",
                "isOrganizer": True,
            }

        args = {
            "subject": "Sync",
            "start_datetime": "2026-12-30T14:00:00",
            "end_datetime": "2026-12-30T14:30:00",
            "attendees": ["bob@contoso.com", "ext@partner.org"],
        }
        with patch.object(server.CLIENT, "request", side_effect=fake_req):
            preview = server.tool_create_event(args)
            self.assertEqual(calls, [])
            self.assertIn("CONFIRMATION REQUIRED: CREATE MEETING WITH ATTENDEES", preview)
            self.assertIn("WARNING - External recipients (outside @contoso.com): ext@partner.org", preview)

            m = re.search(r"confirmation_token:\s*(confirm-[0-9a-f]+)", preview)
            self.assertIsNotNone(m)
            confirmed_out = server.tool_create_event(
                {**args, "confirmation_token": m.group(1)}
            )
            self.assertEqual(calls, [("POST", "/me/events")])
            self.assertIn("Event created successfully", confirmed_out)

    def test_block_mode_rejects_other_attendees(self) -> None:
        with patch.dict(os.environ, {"OUTLOOK_MCP_CONFIRM_ATTENDEES": "block"}):
            with self.assertRaises(ValueError):
                server.tool_create_event(
                    {
                        "subject": "Blocked Invite",
                        "start_datetime": "2026-12-30T14:00:00",
                        "attendees": ["bob@contoso.com"],
                    }
                )

    def test_mcp_rpc_initialize_and_read_only_mode(self) -> None:
        init_resp = server._handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18"},
            }
        )
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-06-18")
        self.assertIsNone(
            server._handle_rpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )

        with patch.dict(os.environ, {"OUTLOOK_MCP_READ_ONLY": "true"}):
            tools_resp = server._handle_rpc_message(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
            )
            names = {t["name"] for t in tools_resp["result"]["tools"]}
            self.assertIn("outlook_list_events", names)
            self.assertNotIn("outlook_create_event", names)

            blocked_call = server._handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "outlook_create_event", "arguments": {}},
                }
            )
            self.assertEqual(blocked_call["error"]["code"], -32602)


if __name__ == "__main__":
    unittest.main()
