# email-mcp

**Zero-dependency Email MCP Server for AI Assistants**

Connect any email account to any MCP-compatible AI — Claude Desktop, GPT, Codex, Cursor, Windsurf, or anything that speaks MCP. One file. No pip install. No npm. Just Python.

---

## Why This Exists

Most AI email integrations only work with Gmail or Microsoft 365. If you use Namecheap, Zoho, self-hosted, or any other email provider — you're out of luck.

**email-mcp** works with any email provider that supports IMAP. One setup command, and your AI assistant can read, search, and manage your email.

## Features

- **Any email provider** — Gmail, Outlook, Yahoo, Zoho, Namecheap, iCloud, self-hosted, anything with IMAP
- **Any MCP client** — Claude Desktop, GPT, Codex, Cursor, Windsurf, Claude Code
- **Zero dependencies** — Python standard library only. Nothing installed, nothing that can be compromised
- **Interactive setup** — one command, answers a few questions, auto-configures everything
- **Three permission levels** — Read Only, Read + Draft, Read + Draft + Send. You choose
- **Multiple accounts** — add work, personal, client emails. Each stays separate
- **Token efficient** — strips signatures, quoted replies, legal disclaimers, and formatting noise. Uses compact responses. Your AI uses fewer tokens per email interaction
- **Thread view** — see full email conversations, not just individual messages
- **Save to Drafts** — AI writes a reply, saves it to your Drafts folder. Open your email app, review, hit Send
- **Mark read/unread/starred** — manage your inbox through AI
- **Secure credentials** — macOS Keychain, Linux GNOME Keyring, or encrypted local file with master password. Never plain text
- **Single file** — the entire server is `server.py`. That's it

## Requirements

- Python 3.6+ (pre-installed on macOS and most Linux)
- An email account with IMAP enabled
- An MCP client (Claude Desktop, Cursor, etc.)

## Quick Start

```bash
# Clone or download
git clone https://github.com/MShoaib67/email-mcp.git
cd email-mcp

# Setup (interactive — asks everything it needs)
python3 server.py --setup

# Restart your MCP client. Done.
```

The setup wizard:
1. Asks your email address
2. Auto-detects server settings for major providers (or manual entry)
3. Asks what permissions to grant (read / draft / send)
4. Stores your password securely
5. Tests the connection
6. Auto-adds to Claude Desktop config (if installed)

## What You Can Do

### Read (always available)

| Tool | What it does |
|---|---|
| `email_unread_count` | Quick unread count — no listing needed |
| `email_list_inbox` | Recent emails with sender, subject, date, unread status |
| `email_read` | Full email content with automatic noise stripping |
| `email_search` | Search by sender, subject, keyword, date, unread status |
| `email_thread` | Full conversation thread with quoted chains removed |
| `email_list_folders` | All available email folders |
| `email_mark` | Mark as read, unread, starred, or unstarred |

### Draft (Read + Draft mode)

| Tool | What it does |
|---|---|
| `email_save_draft` | Save a composed email to your Drafts folder |

Your AI writes the reply → saves it as a draft → you open your email client → it's there → review → send. No copy-pasting.

### Send (Read + Draft + Send mode)

| Tool | What it does |
|---|---|
| `email_send` | Send an email immediately |

## Token Efficiency

email-mcp is designed to minimize token usage:

- **Signature stripping** — removes email signatures, legal disclaimers, confidentiality notices
- **Quote removal** — strips "On Apr 15, John wrote:" reply chains
- **Compact dates** — "10:30am" instead of "Thu, 16 Apr 2026 10:30:45 +0500"
- **Compact addresses** — "John Smith" instead of "John Smith <john.smith@company.com>"
- **Minimal JSON** — no pretty-printing, no whitespace padding
- **Smart defaults** — 10 emails per listing instead of 20
- **Thread deduplication** — each reply shows only new content, not the re-quoted chain

Pass `full_body: true` to `email_read` if you need the complete unstripped email.

## Multiple Accounts

```bash
python3 server.py --setup    # "work" — you@work.com
python3 server.py --setup    # "personal" — you@gmail.com
python3 server.py --setup    # "client" — you@client.com
```

Each account gets its own MCP server entry. Your AI can access all of them.

## Commands

```bash
python3 server.py --setup              # Add new account
python3 server.py --list-accounts      # Show all accounts
python3 server.py --test NAME          # Test connection
python3 server.py --remove NAME        # Remove account + credentials
python3 server.py --account NAME       # Run server (MCP client does this)
```

## Security

**Credential storage (three tiers, auto-selected):**
1. **macOS Keychain** — Apple's secure credential store. Used automatically on Mac
2. **Linux GNOME Keyring** — via `secret-tool`. Used automatically on Linux with GNOME
3. **Encrypted local file** — PBKDF2 (100,000 iterations) + HMAC verification. You set a master password. Cross-platform fallback
4. **Environment variable** — last resort, for headless servers

**Other security measures:**
- Read-only by default. Write/send only when explicitly enabled
- No external dependencies. Zero supply chain attack surface
- No telemetry, no analytics, no network calls except your IMAP/SMTP server
- Config files are chmod 600 (owner-only access)
- Password never stored in plain text under any circumstance

## Provider Notes

### Gmail
Requires an App Password (not your regular Google password):
1. Enable 2FA at [myaccount.google.com/security](https://myaccount.google.com/security)
2. Generate App Password at [myaccount.google.com/apppasswords](https://myaccount.google.com/apppasswords)
3. Enable IMAP in Gmail Settings → Forwarding and POP/IMAP

### Outlook.com / Hotmail
Settings are auto-detected. Use your regular Microsoft password.

### Corporate / Self-hosted
Enter your IMAP and SMTP server details manually during setup. Check with your IT department if IMAP is enabled.

## Using With Other MCP Clients

email-mcp works with any client that supports MCP stdio transport.

**Claude Code:**
```json
// .claude/settings.json
{
  "mcpServers": {
    "email": {
      "command": "python3",
      "args": ["/path/to/server.py", "--account", "work"]
    }
  }
}
```

**Cursor / Windsurf / Others:**
Add the same config to your MCP settings. Command: `python3`, args: `["/path/to/server.py", "--account", "NAME"]`.

## Troubleshooting

**No password found** — Run `python3 server.py --test NAME`. If credentials are missing, run `--setup` again.

**Connection failed** — Check IMAP is enabled in your email provider. For Gmail, make sure you're using an App Password.

**Claude doesn't see email tools** — Restart Claude Desktop after setup. Check config: `cat ~/Library/Application\ Support/Claude/claude_desktop_config.json`

**Permission denied on macOS** — Don't put `server.py` in Downloads. Copy it to a regular folder like `~/email-mcp/`.

**Encrypted file: "Wrong master password"** — Set `EMAIL_MCP_MASTER_PASSWORD` environment variable for non-interactive use (headless servers).

## How It Works

```
Your AI (Claude/GPT/etc)
    ↕ MCP (JSON-RPC over stdio)
email-mcp (server.py)
    ↕ IMAP/SMTP (SSL/TLS)
Your Email Server
```

The server runs as a subprocess of your MCP client. Starts when the client launches, stops when it quits. No background processes, no daemons.

## Contributing

PRs welcome. One rule: **zero external dependencies.** If it's not in Python's standard library, it doesn't belong here.

## License

MIT
