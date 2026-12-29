# Linux Entra Outlook Calendar MCP

Zero-dependency **Model Context Protocol (MCP)** server for **Microsoft 365 / Outlook Calendar** on Linux, powered by the local **Microsoft Identity Broker** (`com.microsoft.identity.broker1`) over D-Bus.

- **No browser or UI scraping** — talks directly to Microsoft Graph REST API v1.0.
- **No Entra ID app registration or admin consent** — reuses the device's existing Intune / Entra SSO session.
- **No tokens written to disk** — short-lived Graph tokens are requested on demand over local D-Bus and kept only in process memory.
- **Single auditable Python file** — Python 3.10+ standard library plus system `pydbus` (or `dbus-python`).

## Why this exists

On corporate Linux workstations enrolled with Microsoft Intune (`intune-portal`) and [`siemens/linux-entra-sso`](https://github.com/siemens/linux-entra-sso), existing Outlook MCP servers typically run into one of two blockers:

1. **Standard Graph OAuth MCP servers** fail because corporate Entra ID tenants block unapproved third-party OAuth client IDs (`Need admin approval`), and device-code tokens lack Primary Refresh Token (PRT) device-compliance claims required by Conditional Access.
2. **Cloud-relayed marketplace plugins** are frequently disabled by enterprise AI/IDE administrators so mailbox and calendar tokens never transit third-party servers.
3. **Browser-automation / `localStorage` scrapers** pull in heavy Node/Playwright dependencies, persist scraped tokens to disk, or drive brittle web UI DOMs.

Because `intune-portal` already runs Microsoft's official `microsoft-identity-broker` daemon (`com.microsoft.identity.broker1`) on your local D-Bus session bus, a local Python process can request short-lived `Calendars.ReadWrite` tokens directly from the broker — satisfying Conditional Access device compliance natively with zero disk persistence.

## Prerequisites

- **Linux** with Microsoft Identity Broker (`intune-portal` / `microsoft-identity-device-broker`) signed in to your work Microsoft 365 account (the same broker used by [`siemens/linux-entra-sso`](https://github.com/siemens/linux-entra-sso)).
- **Python 3.10+** (`/usr/bin/python3` so system D-Bus bindings are visible).
- **`python3-pydbus`** (installed automatically if you already use `linux-entra-sso`) or **`python3-dbus`**:
  ```bash
  # Debian / Ubuntu
  sudo apt install python3-pydbus python3-gi
  ```

## Quick Start

1. Clone the repository:
   ```bash
   git clone https://github.com/baatochan/LinuxEntraOutlookCalendarMCP.git
   cd LinuxEntraOutlookCalendarMCP
   ```

2. Verify local D-Bus broker authentication and Microsoft Graph connectivity:
   ```bash
   /usr/bin/python3 server.py --self-test
   ```

3. Register in your MCP client using `/usr/bin/python3` (not an isolated virtualenv without system D-Bus packages):

   **Cursor** (`~/.cursor/mcp.json`) or **Claude Desktop**:
   ```json
   {
     "mcpServers": {
       "outlook-calendar": {
         "command": "/usr/bin/python3",
         "args": ["/absolute/path/to/LinuxEntraOutlookCalendarMCP/server.py"]
       }
     }
   }
   ```

   **Claude Code**:
   ```bash
   claude mcp add outlook-calendar -- /usr/bin/python3 /absolute/path/to/LinuxEntraOutlookCalendarMCP/server.py
   ```

## Exposed MCP Tools

- **Read-only**
  - `outlook_list_calendars` — List calendars, signed-in UPN, mailbox timezone, and working hours.
  - `outlook_list_events` — List events in a date/time window (`calendarView`, expanding recurring series into occurrences).
  - `outlook_get_event` — Fetch full event details, plain-text description, Teams join URL, recurrence, and attendee RSVP statuses.
  - `outlook_get_schedule` — Query free/busy blocks and working hours for yourself and/or colleagues.
  - `outlook_search_people` — Search the Microsoft 365 directory by name or email.
- **Create / Edit / Delete / RSVP**
  - `outlook_create_event` — Create appointments, all-day OOO/holiday blocks, recurring events, or Microsoft Teams meetings (`is_online_meeting: true`).
  - `outlook_update_event` — Edit or reschedule a single occurrence (`id`) or an entire recurring series (`seriesMasterId`).
  - `outlook_delete_event` — Delete personal events (`DELETE`) or cancel organized meetings (`POST /cancel`).
  - `outlook_respond_to_event` — `accept`, `tentativelyAccept`, or `decline` meeting invitations.

## Attendee Notification Guardrail

Personal calendar entries (events with no other attendees) are created, updated, and deleted in a single tool call.

Whenever an operation would send emails or Teams notifications to other people (creating/updating/cancelling a meeting with attendees, or sending an RSVP response to an organizer), the server **refuses to write on the first call** and instead returns a `CONFIRMATION REQUIRED` preview plus a daily HMAC `confirmation_token` (highlighting any external recipients outside your organization's email domain). The AI assistant must show you the preview and receive your explicit confirmation before re-calling with `confirmation_token`.

## Configuration (Optional Environment Variables)

Pass any of the following in the `"env"` block of your MCP server config if needed:

- `OUTLOOK_MCP_CONFIRM_ATTENDEES` — `"true"` (default: require two-step `confirmation_token` when other people are notified), `"block"` (hard-block any operation affecting other people), or `"false"` (allow single-step writes).
- `OUTLOOK_MCP_READ_ONLY` — Set to `"true"` to expose only the 5 read-only tools and disable all calendar writes.
- `OUTLOOK_MCP_ACCOUNT` — Account index (`"0"`, `"1"`) or UPN/email substring when multiple Microsoft accounts are registered in the broker.
- `OUTLOOK_MCP_DEFAULT_TIMEZONE` — Override the mailbox timezone (Windows or IANA name, e.g. `"Europe/Warsaw"`).

## Running Tests

Offline unit tests cover JSON-RPC framing, read-only mode, date/all-day normalization, HTML body extraction, and the two-step attendee confirmation guardrail without contacting D-Bus or Microsoft Graph:

```bash
python3 -m unittest discover -s tests -v
```

## Notes & Disclaimer

- Like [`siemens/linux-entra-sso`](https://github.com/siemens/linux-entra-sso), this tool communicates with `com.microsoft.identity.broker1`'s undocumented D-Bus interface and requests Graph tokens using pre-authorized Microsoft first-party native client IDs. Broker updates by Microsoft may change this behavior at any time.
- Provided **as-is** without warranty. Always follow your organization's IT and acceptable-use policies before connecting automation tools to a corporate account.
- Not affiliated with or endorsed by Microsoft.
