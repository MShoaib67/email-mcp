#!/usr/bin/env python3
"""
email-mcp — Zero-dependency Email MCP Server

Works with any email provider. Works with any MCP client.
Claude, GPT, Codex, Cursor, Windsurf — anything that speaks MCP.

Zero pip install. Zero npm. Just Python 3.6+.

Usage:
  python3 server.py --setup              # Interactive setup
  python3 server.py --account NAME       # Run server
  python3 server.py --list-accounts      # Show accounts
  python3 server.py --test NAME          # Test connection
  python3 server.py --remove NAME        # Remove account

License: MIT
"""

import sys
import os
import json
import imaplib
import smtplib
import email as email_lib
from email.header import decode_header
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import parsedate_tz, mktime_tz, formatdate
import subprocess
import datetime
import hashlib
import hmac
import base64
import html
import re
import argparse
import getpass
import platform
import struct
import time

__version__ = "2.0.0"
SERVER_INFO = {"name": "email_mcp", "version": __version__}
CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".email-mcp")
CONFIG_FILE = os.path.join(CONFIG_DIR, "accounts.json")
CRYPT_FILE = os.path.join(CONFIG_DIR, "credentials.enc")
IS_MAC = platform.system() == "Darwin"
IS_LINUX = platform.system() == "Linux"
DEFAULT_LIST_COUNT = 10

# ─── Token-efficient formatting ────────────────────────────

def compact_date(date_str):
    if not date_str:
        return ""
    try:
        parsed = parsedate_tz(date_str)
        if not parsed:
            return date_str[:16]
        ts = mktime_tz(parsed)
        dt = datetime.datetime.fromtimestamp(ts)
        now = datetime.datetime.now()
        if dt.date() == now.date():
            return dt.strftime("%I:%M%p").lstrip("0").lower()
        elif dt.year == now.year:
            return dt.strftime("%b %d, %I:%M%p").lstrip("0")
        return dt.strftime("%b %d %Y")
    except Exception:
        return date_str[:16]

def compact_addr(addr):
    if not addr:
        return ""
    match = re.search(r'"?([^"<]+)"?\s*<([^>]+)>', addr)
    if match:
        name = match.group(1).strip()
        if name:
            return name
        return match.group(2)
    return addr.strip()

SIGNATURE_PATTERNS = [
    r'\n--\s*\n',
    r'\n_{3,}',
    r'\n-{3,}',
    r'\nKind Regards,?\s*\n',
    r'\nBest Regards,?\s*\n',
    r'\nBest,?\s*\n',
    r'\nThanks,?\s*\n',
    r'\nThank you,?\s*\n',
    r'\nRegards,?\s*\n',
    r'\nSent from my ',
    r'\nGet Outlook for ',
    r'\nCONFIDENTIALITY NOTICE',
    r'\nDISCLAIMER',
    r'\nThis email and any ',
    r'\nThe contents of this email',
    r'\nIf you are not the intended',
    r'\nBe GREEN, keep it on the SCREEN',
]
SIG_RE = re.compile('|'.join(SIGNATURE_PATTERNS), re.IGNORECASE)

QUOTE_PATTERNS = [
    r'\nOn .{10,80} wrote:\s*\n',
    r'\n>+ .*',
    r'\n-{2,}Original Message-{2,}',
    r'\nFrom: .{5,60}\nSent: ',
    r'\nFrom: .{5,60}\nDate: ',
]
QUOTE_RE = re.compile('|'.join(QUOTE_PATTERNS), re.IGNORECASE)

def strip_noise(body):
    if not body:
        return ""
    sig = SIG_RE.search(body)
    if sig:
        body = body[:sig.start()]
    quote = QUOTE_RE.search(body)
    if quote:
        body = body[:quote.start()]
    body = re.sub(r'\n{3,}', '\n\n', body)
    return body.strip()

def compact_json(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(',', ':'))

# ─── Credential Storage ───────────────────────────────────

def _mac_keychain_set(svc, acct, pw):
    subprocess.run(["security", "delete-generic-password", "-s", svc, "-a", acct],
                   capture_output=True)
    r = subprocess.run(["security", "add-generic-password", "-s", svc, "-a", acct, "-w", pw],
                       capture_output=True, text=True)
    return r.returncode == 0

def _mac_keychain_get(svc, acct):
    r = subprocess.run(["security", "find-generic-password", "-s", svc, "-a", acct, "-w"],
                       capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None

def _mac_keychain_del(svc, acct):
    subprocess.run(["security", "delete-generic-password", "-s", svc, "-a", acct],
                   capture_output=True)

def _linux_secret_set(svc, acct, pw):
    try:
        r = subprocess.run(
            ["secret-tool", "store", "--label", svc, "service", svc, "account", acct],
            input=pw, capture_output=True, text=True)
        return r.returncode == 0
    except FileNotFoundError:
        return False

def _linux_secret_get(svc, acct):
    try:
        r = subprocess.run(
            ["secret-tool", "lookup", "service", svc, "account", acct],
            capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None
    except FileNotFoundError:
        return None

def _linux_secret_del(svc, acct):
    try:
        subprocess.run(["secret-tool", "clear", "service", svc, "account", acct],
                       capture_output=True)
    except FileNotFoundError:
        pass

# ─── Encrypted file storage ───────────────────────────────

def _derive_key(master_pw, salt):
    return hashlib.pbkdf2_hmac('sha256', master_pw.encode(), salt, 100000)

def _xor_bytes(data, key):
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))

def _enc_store_set(acct, pw):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    store = {}
    master = None
    if os.path.exists(CRYPT_FILE):
        master = getpass.getpass("Master password: ")
        try:
            store = _enc_store_load(master)
        except Exception:
            print("Wrong master password.")
            return False
    else:
        print("\nFirst time using encrypted storage.")
        master = getpass.getpass("Set a master password: ")
        confirm = getpass.getpass("Confirm master password: ")
        if master != confirm:
            print("Passwords don't match.")
            return False

    store[acct] = pw
    salt = os.urandom(16)
    key = _derive_key(master, salt)
    data = json.dumps(store).encode()
    sig = hmac.new(key, data, 'sha256').digest()[:16]
    encrypted = _xor_bytes(data, key)
    with open(CRYPT_FILE, 'wb') as f:
        f.write(salt + sig + encrypted)
    os.chmod(CRYPT_FILE, 0o600)
    return True

def _enc_store_load(master_pw):
    with open(CRYPT_FILE, 'rb') as f:
        raw = f.read()
    salt = raw[:16]
    sig = raw[16:32]
    encrypted = raw[32:]
    key = _derive_key(master_pw, salt)
    data = _xor_bytes(encrypted, key)
    check = hmac.new(key, data, 'sha256').digest()[:16]
    if not hmac.compare_digest(sig, check):
        raise ValueError("Wrong master password")
    return json.loads(data.decode())

def _enc_store_get(acct):
    if not os.path.exists(CRYPT_FILE):
        return None
    master = os.environ.get("EMAIL_MCP_MASTER_PASSWORD")
    if not master:
        master = getpass.getpass("Master password: ")
    try:
        store = _enc_store_load(master)
        return store.get(acct)
    except Exception:
        return None

def _enc_store_get_noninteractive(acct):
    if not os.path.exists(CRYPT_FILE):
        return None
    master = os.environ.get("EMAIL_MCP_MASTER_PASSWORD")
    if not master:
        return None
    try:
        store = _enc_store_load(master)
        return store.get(acct)
    except Exception:
        return None

def _enc_store_del(acct):
    if not os.path.exists(CRYPT_FILE):
        return
    master = getpass.getpass("Master password: ")
    try:
        store = _enc_store_load(master)
        store.pop(acct, None)
        if store:
            salt = os.urandom(16)
            key = _derive_key(master, salt)
            data = json.dumps(store).encode()
            sig = hmac.new(key, data, 'sha256').digest()[:16]
            encrypted = _xor_bytes(data, key)
            with open(CRYPT_FILE, 'wb') as f:
                f.write(salt + sig + encrypted)
        else:
            os.remove(CRYPT_FILE)
    except Exception:
        pass

# ─── Unified credential API ──────────────────────────────

def store_password(name, user, pw):
    svc = "email-mcp-{}".format(name)
    if IS_MAC and _mac_keychain_set(svc, user, pw):
        return "keychain"
    if IS_LINUX and _linux_secret_set(svc, user, pw):
        return "secret-tool"
    if _enc_store_set(user, pw):
        return "encrypted-file"
    return "env"

def get_password(name, user):
    svc = "email-mcp-{}".format(name)
    if IS_MAC:
        pw = _mac_keychain_get(svc, user)
        if pw:
            return pw
    if IS_LINUX:
        pw = _linux_secret_get(svc, user)
        if pw:
            return pw
    pw = _enc_store_get_noninteractive(user)
    if pw:
        return pw
    env_key = "EMAIL_MCP_{}_PASSWORD".format(name.upper().replace("-", "_"))
    return os.environ.get(env_key)

def delete_password(name, user):
    svc = "email-mcp-{}".format(name)
    if IS_MAC:
        _mac_keychain_del(svc, user)
    if IS_LINUX:
        _linux_secret_del(svc, user)
    _enc_store_del(user)

# ─── Account config ──────────────────────────────────────

def load_accounts():
    if not os.path.exists(CONFIG_FILE):
        return {}
    with open(CONFIG_FILE) as f:
        return json.load(f)

def save_accounts(accounts):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(CONFIG_FILE, "w") as f:
        json.dump(accounts, f, indent=2)
    os.chmod(CONFIG_FILE, 0o600)

# ─── Provider presets ────────────────────────────────────

PRESETS = {
    "gmail.com": {"imap": "imap.gmail.com", "smtp": "smtp.gmail.com", "smtp_port": 587},
    "googlemail.com": {"imap": "imap.gmail.com", "smtp": "smtp.gmail.com", "smtp_port": 587},
    "outlook.com": {"imap": "outlook.office365.com", "smtp": "smtp.office365.com", "smtp_port": 587},
    "hotmail.com": {"imap": "outlook.office365.com", "smtp": "smtp.office365.com", "smtp_port": 587},
    "live.com": {"imap": "outlook.office365.com", "smtp": "smtp.office365.com", "smtp_port": 587},
    "yahoo.com": {"imap": "imap.mail.yahoo.com", "smtp": "smtp.mail.yahoo.com", "smtp_port": 587},
    "icloud.com": {"imap": "imap.mail.me.com", "smtp": "smtp.mail.me.com", "smtp_port": 587},
    "aol.com": {"imap": "imap.aol.com", "smtp": "smtp.aol.com", "smtp_port": 587},
    "zoho.com": {"imap": "imap.zoho.com", "smtp": "smtp.zoho.com", "smtp_port": 587},
    "privateemail.com": {"imap": "mail.privateemail.com", "smtp": "mail.privateemail.com", "smtp_port": 587},
}

# ─── Interactive setup ───────────────────────────────────

def run_setup():
    print("\n" + "=" * 50)
    print("  email-mcp — Account Setup")
    print("  Zero-dependency Email MCP for AI Assistants")
    print("=" * 50 + "\n")

    name = input("Account name (short label, e.g. 'work'): ").strip() or "personal"
    name = re.sub(r"[^a-zA-Z0-9_-]", "_", name).lower()

    accounts = load_accounts()
    if name in accounts:
        if input("'{}' exists. Overwrite? (y/n): ".format(name)).strip().lower() != "y":
            print("Cancelled.")
            return

    addr = input("Email address: ").strip()
    if not addr or "@" not in addr:
        print("Error: valid email required.")
        return

    domain = addr.split("@")[-1].lower()
    preset = PRESETS.get(domain)

    if preset:
        print("\nDetected: {} → IMAP: {}:993 / SMTP: {}:{}".format(
            domain, preset["imap"], preset["smtp"], preset["smtp_port"]))
        if input("Use these? (y/n) [y]: ").strip().lower() != "n":
            imap_host, imap_port = preset["imap"], 993
            smtp_host, smtp_port = preset["smtp"], preset["smtp_port"]
        else:
            preset = None

    if not preset:
        print("\nEnter server details:")
        imap_host = input("IMAP server: ").strip()
        if not imap_host:
            print("Error: IMAP server required.")
            return
        imap_port = int(input("IMAP port [993]: ").strip() or "993")
        smtp_host = input("SMTP server (Enter to skip): ").strip()
        smtp_port = int(input("SMTP port [587]: ").strip() or "587") if smtp_host else 0

    print("\nWhat should AI be able to do?")
    print("  1. Read only (search, read, list) — safest")
    print("  2. Read + Draft (also save drafts to your mailbox)")
    print("  3. Read + Draft + Send")
    choice = input("Choose [1]: ").strip()
    mode = "readonly"
    if choice == "2":
        mode = "draft"
    elif choice == "3" and smtp_host:
        mode = "readwrite"
    elif choice == "3" and not smtp_host:
        print("No SMTP configured — using Read + Draft mode.")
        mode = "draft"

    if domain in ("gmail.com", "googlemail.com"):
        print("\nGmail requires an App Password:")
        print("  https://myaccount.google.com/apppasswords")

    pw = getpass.getpass("\nEmail password (hidden): ")
    if not pw:
        print("Error: password required.")
        return

    print("\nTesting IMAP {}:{}...".format(imap_host, imap_port))
    try:
        c = imaplib.IMAP4_SSL(imap_host, imap_port)
        c.login(addr, pw)
        _, fl = c.list()
        print("  OK — {} folders".format(len(fl) if fl else 0))
        c.logout()
    except Exception as e:
        print("  FAILED: {}".format(e))
        if input("Save anyway? (y/n): ").strip().lower() != "y":
            return

    if mode == "readwrite" and smtp_host:
        print("Testing SMTP {}:{}...".format(smtp_host, smtp_port))
        try:
            if smtp_port == 465:
                s = smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10)
            else:
                s = smtplib.SMTP(smtp_host, smtp_port, timeout=10)
                s.starttls()
            s.login(addr, pw)
            s.quit()
            print("  OK")
        except Exception as e:
            print("  FAILED: {} — send disabled".format(e))
            mode = "draft" if mode == "readwrite" else mode

    storage = store_password(name, addr, pw)
    print("\nPassword stored via: {}".format(storage))
    if storage == "env":
        env_key = "EMAIL_MCP_{}_PASSWORD".format(name.upper().replace("-", "_"))
        print("  Set: export {}='...'".format(env_key))

    accounts[name] = {
        "email": addr, "imap_host": imap_host, "imap_port": imap_port,
        "smtp_host": smtp_host if mode == "readwrite" else "",
        "smtp_port": smtp_port if mode == "readwrite" else 0,
        "mode": mode
    }
    save_accounts(accounts)

    server_path = os.path.abspath(sys.argv[0])
    server_key = "{}_email".format(name)

    claude_cfg = os.path.expanduser("~/Library/Application Support/Claude/claude_desktop_config.json")
    if os.path.exists(claude_cfg):
        if input("\nAdd to Claude Desktop config? (y/n) [y]: ").strip().lower() != "n":
            try:
                with open(claude_cfg) as f:
                    cfg = json.load(f)
                cfg.setdefault("mcpServers", {})[server_key] = {
                    "command": "python3",
                    "args": [server_path, "--account", name]
                }
                with open(claude_cfg, "w") as f:
                    json.dump(cfg, f, indent=2)
                print("Added '{}'. Restart Claude Desktop.".format(server_key))
            except Exception as e:
                print("Could not update config: {}".format(e))

    print("\n" + "=" * 50)
    print("  Setup complete!")
    print("  For other MCP clients, use:")
    print("    python3 {} --account {}".format(server_path, name))
    print("=" * 50 + "\n")

# ─── Account management ─────────────────────────────────

def list_accounts_cmd():
    accounts = load_accounts()
    if not accounts:
        print("No accounts. Run: python3 server.py --setup")
        return
    print("\nAccounts:\n")
    for n, a in accounts.items():
        print("  {} — {} ({}:{}) [{}]".format(n, a["email"], a["imap_host"], a["imap_port"], a["mode"]))
    print()

def remove_account_cmd(name):
    accounts = load_accounts()
    if name not in accounts:
        print("'{}' not found.".format(name))
        return
    a = accounts[name]
    if input("Remove '{}' ({})? (y/n): ".format(name, a["email"])).strip().lower() == "y":
        delete_password(name, a["email"])
        del accounts[name]
        save_accounts(accounts)
        print("Removed.")

def test_account_cmd(name):
    accounts = load_accounts()
    if name not in accounts:
        print("'{}' not found.".format(name))
        return
    a = accounts[name]
    pw = get_password(name, a["email"])
    if not pw:
        print("No password. Run --setup again.")
        return
    print("IMAP {}:{}...".format(a["imap_host"], a["imap_port"]))
    try:
        c = imaplib.IMAP4_SSL(a["imap_host"], a["imap_port"])
        c.login(a["email"], pw)
        c.select("INBOX", readonly=True)
        _, d = c.search(None, "ALL")
        total = len(d[0].split()) if d[0] else 0
        _, ud = c.search(None, "UNSEEN")
        unread = len(ud[0].split()) if ud[0] else 0
        c.close()
        c.logout()
        print("  OK — {} emails, {} unread".format(total, unread))
    except Exception as e:
        print("  FAILED: {}".format(e))

# ─── IMAP helpers ────────────────────────────────────────

def decode_hdr(v):
    if not v:
        return ""
    parts = decode_header(v)
    out = []
    for chunk, cs in parts:
        if isinstance(chunk, bytes):
            out.append(chunk.decode(cs or "utf-8", errors="replace"))
        else:
            out.append(chunk)
    return " ".join(out)

def extract_body(msg):
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain":
                raw = part.get_payload(decode=True)
                if raw:
                    body = raw.decode(part.get_content_charset() or "utf-8", errors="replace")
                break
            elif ct == "text/html" and not body:
                raw = part.get_payload(decode=True)
                if raw:
                    h = raw.decode(part.get_content_charset() or "utf-8", errors="replace")
                    body = html.unescape(re.sub(r"<[^>]+>", "", h))
    else:
        raw = msg.get_payload(decode=True)
        if raw:
            body = raw.decode(msg.get_content_charset() or "utf-8", errors="replace")
            if msg.get_content_type() == "text/html":
                body = html.unescape(re.sub(r"<[^>]+>", "", body))
    return body.strip()

# ─── Tool implementations ───────────────────────────────

def make_tools(account_name, acc):
    host, port, user = acc["imap_host"], acc["imap_port"], acc["email"]
    mode = acc.get("mode", "readonly")
    smtp_host = acc.get("smtp_host", "")
    smtp_port = acc.get("smtp_port", 587)

    def conn():
        pw = get_password(account_name, user)
        if not pw:
            raise Exception("No password for {}".format(user))
        c = imaplib.IMAP4_SSL(host, port)
        c.login(user, pw)
        return c

    def tool_unread_count(args):
        folder = args.get("folder", "INBOX")
        c = conn()
        try:
            c.select(folder, readonly=True)
            _, d = c.search(None, "UNSEEN")
            n = len(d[0].split()) if d[0] else 0
            return compact_json({"account": user, "unread": n, "folder": folder})
        finally:
            try: c.close()
            except: pass
            c.logout()

    def tool_list_inbox(args):
        count = min(int(args.get("count", DEFAULT_LIST_COUNT)), 50)
        folder = args.get("folder", "INBOX")
        unread_only = args.get("unread_only", False)
        c = conn()
        try:
            c.select(folder, readonly=True)
            search = "UNSEEN" if unread_only else "ALL"
            ok, data = c.search(None, search)
            if ok != "OK" or not data[0]:
                return compact_json({"account": user, "emails": [], "total": 0})
            nums = data[0].split()
            subset = nums[-count:]
            subset.reverse()
            emails = []
            for n in subset:
                ok2, parts = c.fetch(n, "(FLAGS BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
                if ok2 != "OK":
                    continue
                flags_raw, hdr = "", b""
                for item in parts:
                    if isinstance(item, tuple):
                        fm = re.search(rb"FLAGS \(([^)]*)\)", item[0])
                        if fm:
                            flags_raw = fm.group(1).decode()
                        hdr = item[1]
                msg = email_lib.message_from_bytes(hdr)
                emails.append({
                    "id": n.decode(),
                    "f": compact_addr(decode_hdr(msg.get("From"))),
                    "s": decode_hdr(msg.get("Subject")),
                    "d": compact_date(msg.get("Date")),
                    "u": "\\Seen" not in flags_raw
                })
            return compact_json({"account": user, "emails": emails, "total": len(nums)})
        finally:
            try: c.close()
            except: pass
            c.logout()

    def tool_read_email(args):
        eid = str(args.get("email_id", ""))
        folder = args.get("folder", "INBOX")
        raw_body = args.get("full_body", False)
        if not eid:
            return compact_json({"error": "email_id required"})
        c = conn()
        try:
            c.select(folder, readonly=True)
            ok, data = c.fetch(eid.encode(), "(RFC822)")
            if ok != "OK":
                return compact_json({"error": "not found"})
            msg = email_lib.message_from_bytes(data[0][1])
            body = extract_body(msg)
            if not raw_body:
                body = strip_noise(body)
            if len(body) > 6000:
                body = body[:6000] + "\n[truncated]"
            att = []
            if msg.is_multipart():
                for part in msg.walk():
                    fn = part.get_filename()
                    if fn:
                        att.append(decode_hdr(fn))
            result = {
                "id": eid, "account": user,
                "from": compact_addr(decode_hdr(msg.get("From"))),
                "from_full": decode_hdr(msg.get("From")),
                "to": decode_hdr(msg.get("To")),
                "cc": decode_hdr(msg.get("Cc")),
                "subject": decode_hdr(msg.get("Subject")),
                "date": compact_date(msg.get("Date")),
                "body": body,
                "message_id": msg.get("Message-ID", ""),
                "in_reply_to": msg.get("In-Reply-To", ""),
                "references": msg.get("References", ""),
            }
            if att:
                result["attachments"] = att
            return compact_json(result)
        finally:
            try: c.close()
            except: pass
            c.logout()

    def tool_search(args):
        from_addr = args.get("from_address", "")
        subject = args.get("subject", "")
        query = args.get("query", "")
        since_days = int(args.get("since_days", 30))
        count = min(int(args.get("count", DEFAULT_LIST_COUNT)), 50)
        folder = args.get("folder", "INBOX")
        unread_only = args.get("unread_only", False)
        c = conn()
        try:
            c.select(folder, readonly=True)
            cr = []
            if from_addr:
                cr.append('FROM "{}"'.format(from_addr))
            if subject:
                cr.append('SUBJECT "{}"'.format(subject))
            if since_days > 0:
                since = (datetime.datetime.now() - datetime.timedelta(days=since_days)).strftime("%d-%b-%Y")
                cr.append("SINCE {}".format(since))
            if query and not from_addr and not subject:
                cr.append('TEXT "{}"'.format(query))
            if unread_only:
                cr.append("UNSEEN")
            ok, data = c.search(None, " ".join(cr) if cr else "ALL")
            if ok != "OK" or not data[0]:
                return compact_json({"account": user, "results": [], "count": 0})
            nums = data[0].split()
            subset = nums[-count:]
            subset.reverse()
            results = []
            for n in subset:
                ok2, parts = c.fetch(n, "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
                if ok2 != "OK":
                    continue
                msg = email_lib.message_from_bytes(parts[0][1])
                results.append({
                    "id": n.decode(),
                    "f": compact_addr(decode_hdr(msg.get("From"))),
                    "s": decode_hdr(msg.get("Subject")),
                    "d": compact_date(msg.get("Date"))
                })
            return compact_json({"account": user, "results": results,
                                 "count": len(results), "total": len(nums)})
        finally:
            try: c.close()
            except: pass
            c.logout()

    def tool_thread(args):
        eid = str(args.get("email_id", ""))
        folder = args.get("folder", "INBOX")
        if not eid:
            return compact_json({"error": "email_id required"})
        c = conn()
        try:
            c.select(folder, readonly=True)
            ok, data = c.fetch(eid.encode(), "(RFC822)")
            if ok != "OK":
                return compact_json({"error": "not found"})
            root = email_lib.message_from_bytes(data[0][1])
            subj = decode_hdr(root.get("Subject", ""))
            base_subj = re.sub(r'^(Re|Fwd|Fw):\s*', '', subj, flags=re.IGNORECASE).strip()
            ok, data = c.search(None, 'SUBJECT "{}"'.format(base_subj[:60]))
            if ok != "OK" or not data[0]:
                return compact_json({"thread": [], "count": 0})
            nums = data[0].split()[-20:]
            thread = []
            for n in nums:
                ok2, parts = c.fetch(n, "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)] BODY.PEEK[TEXT])")
                if ok2 != "OK":
                    continue
                hdr_bytes = b""
                body_bytes = b""
                for item in parts:
                    if isinstance(item, tuple):
                        raw = item[0].decode(errors="replace").upper()
                        if "HEADER" in raw:
                            hdr_bytes = item[1]
                        elif "TEXT" in raw:
                            body_bytes = item[1]
                msg = email_lib.message_from_bytes(hdr_bytes)
                body = ""
                if body_bytes:
                    body = body_bytes.decode("utf-8", errors="replace")
                    body = strip_noise(body)
                    if len(body) > 1500:
                        body = body[:1500] + "\n[truncated]"
                thread.append({
                    "id": n.decode(),
                    "f": compact_addr(decode_hdr(msg.get("From"))),
                    "s": decode_hdr(msg.get("Subject")),
                    "d": compact_date(msg.get("Date")),
                    "body": body
                })
            return compact_json({"account": user, "subject": base_subj,
                                 "thread": thread, "count": len(thread)})
        finally:
            try: c.close()
            except: pass
            c.logout()

    def tool_folders(args):
        c = conn()
        try:
            ok, raw = c.list()
            if ok != "OK":
                return compact_json({"error": "failed"})
            folders = []
            for line in raw:
                decoded = line.decode(errors="replace")
                m = re.search(r'"[^"]*"\s+"?([^"]+)"?$', decoded)
                if m:
                    folders.append(m.group(1).strip())
                else:
                    p = decoded.rsplit(" ", 1)
                    if p:
                        folders.append(p[-1].strip('"').strip())
            return compact_json({"account": user, "folders": folders})
        finally:
            c.logout()

    def tool_mark(args):
        eid = str(args.get("email_id", ""))
        action = args.get("action", "")
        folder = args.get("folder", "INBOX")
        if not eid or not action:
            return compact_json({"error": "email_id and action required"})
        flag_map = {
            "read": ("+FLAGS", "\\Seen"),
            "unread": ("-FLAGS", "\\Seen"),
            "star": ("+FLAGS", "\\Flagged"),
            "unstar": ("-FLAGS", "\\Flagged"),
        }
        if action not in flag_map:
            return compact_json({"error": "action must be: read, unread, star, unstar"})
        op, flag = flag_map[action]
        c = conn()
        try:
            c.select(folder)
            c.store(eid.encode(), op, flag)
            return compact_json({"success": True, "email_id": eid, "action": action})
        finally:
            try: c.close()
            except: pass
            c.logout()

    def tool_save_draft(args):
        to = args.get("to", "")
        subj = args.get("subject", "")
        body = args.get("body", "")
        cc = args.get("cc", "")
        reply_to_id = args.get("in_reply_to", "")
        if not body:
            return compact_json({"error": "body required"})
        msg = MIMEMultipart()
        msg["From"] = user
        if to:
            msg["To"] = to
        msg["Subject"] = subj
        if cc:
            msg["Cc"] = cc
        if reply_to_id:
            msg["In-Reply-To"] = reply_to_id
            msg["References"] = reply_to_id
        msg["Date"] = formatdate(localtime=True)
        msg.attach(MIMEText(body, "plain", "utf-8"))
        c = conn()
        try:
            drafts_folder = "Drafts"
            _, folders = c.list()
            for f in folders:
                d = f.decode(errors="replace").lower()
                if "draft" in d:
                    m = re.search(r'"[^"]*"\s+"?([^"]+)"?$', f.decode(errors="replace"))
                    if m:
                        drafts_folder = m.group(1).strip()
                    break
            c.append(drafts_folder, "\\Draft", None, msg.as_bytes())
            return compact_json({"success": True, "message": "Draft saved to {}".format(drafts_folder),
                                 "to": to, "subject": subj})
        finally:
            c.logout()

    def tool_send(args):
        if mode != "readwrite":
            return compact_json({"error": "Send not enabled. Re-run --setup with Read+Draft+Send."})
        to = args.get("to", "")
        subj = args.get("subject", "")
        body = args.get("body", "")
        cc = args.get("cc", "")
        reply_to_id = args.get("in_reply_to", "")
        if not to or not body:
            return compact_json({"error": "to and body required"})
        pw = get_password(account_name, user)
        if not pw:
            return compact_json({"error": "no password"})
        msg = MIMEMultipart()
        msg["From"] = user
        msg["To"] = to
        msg["Subject"] = subj
        if cc:
            msg["Cc"] = cc
        if reply_to_id:
            msg["In-Reply-To"] = reply_to_id
            msg["References"] = reply_to_id
        msg["Date"] = formatdate(localtime=True)
        msg.attach(MIMEText(body, "plain", "utf-8"))
        try:
            if smtp_port == 465:
                s = smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=15)
            else:
                s = smtplib.SMTP(smtp_host, smtp_port, timeout=15)
                s.starttls()
            s.login(user, pw)
            rcpts = [r.strip() for r in to.split(",")]
            if cc:
                rcpts += [r.strip() for r in cc.split(",")]
            s.sendmail(user, rcpts, msg.as_string())
            s.quit()
            return compact_json({"success": True, "to": to, "subject": subj})
        except Exception as e:
            return compact_json({"error": str(e)})

    h = {
        "email_unread_count": tool_unread_count,
        "email_list_inbox": tool_list_inbox,
        "email_read": tool_read_email,
        "email_search": tool_search,
        "email_thread": tool_thread,
        "email_list_folders": tool_folders,
        "email_mark": tool_mark,
    }
    if mode in ("draft", "readwrite"):
        h["email_save_draft"] = tool_save_draft
    if mode == "readwrite":
        h["email_send"] = tool_send
    return h

# ─── MCP Schema ──────────────────────────────────────────

def build_schema(mode):
    tools = [
        {"name": "email_unread_count",
         "description": "Get unread email count.",
         "inputSchema": {"type": "object", "properties": {
             "folder": {"type": "string", "default": "INBOX"}}}},
        {"name": "email_list_inbox",
         "description": "List recent emails. Returns sender, subject, date, unread flag.",
         "inputSchema": {"type": "object", "properties": {
             "count": {"type": "integer", "description": "How many (default 10, max 50)", "default": 10},
             "folder": {"type": "string", "default": "INBOX"},
             "unread_only": {"type": "boolean", "default": False}}}},
        {"name": "email_read",
         "description": "Read one email by ID. Returns headers, body (noise stripped), attachments.",
         "inputSchema": {"type": "object", "properties": {
             "email_id": {"type": "string", "description": "ID from list/search"},
             "folder": {"type": "string", "default": "INBOX"},
             "full_body": {"type": "boolean", "description": "Skip noise stripping", "default": False}},
             "required": ["email_id"]}},
        {"name": "email_search",
         "description": "Search by sender, subject, text, date range, unread status.",
         "inputSchema": {"type": "object", "properties": {
             "query": {"type": "string"}, "from_address": {"type": "string"},
             "subject": {"type": "string"},
             "since_days": {"type": "integer", "default": 30},
             "count": {"type": "integer", "default": 10},
             "unread_only": {"type": "boolean", "default": False},
             "folder": {"type": "string", "default": "INBOX"}}}},
        {"name": "email_thread",
         "description": "Get full email thread/conversation for an email ID. Shows all replies with noise stripped.",
         "inputSchema": {"type": "object", "properties": {
             "email_id": {"type": "string", "description": "Any email ID in the thread"},
             "folder": {"type": "string", "default": "INBOX"}},
             "required": ["email_id"]}},
        {"name": "email_list_folders",
         "description": "List all email folders.",
         "inputSchema": {"type": "object", "properties": {}}},
        {"name": "email_mark",
         "description": "Mark email as read/unread/starred/unstarred.",
         "inputSchema": {"type": "object", "properties": {
             "email_id": {"type": "string"},
             "action": {"type": "string", "description": "read, unread, star, or unstar"},
             "folder": {"type": "string", "default": "INBOX"}},
             "required": ["email_id", "action"]}},
    ]
    if mode in ("draft", "readwrite"):
        tools.append(
            {"name": "email_save_draft",
             "description": "Save an email draft to the Drafts folder. It appears in your email client ready to review and send.",
             "inputSchema": {"type": "object", "properties": {
                 "to": {"type": "string"}, "subject": {"type": "string"},
                 "body": {"type": "string"}, "cc": {"type": "string"},
                 "in_reply_to": {"type": "string", "description": "Message-ID for threading"}},
                 "required": ["body"]}})
    if mode == "readwrite":
        tools.append(
            {"name": "email_send",
             "description": "Send an email immediately.",
             "inputSchema": {"type": "object", "properties": {
                 "to": {"type": "string"}, "subject": {"type": "string"},
                 "body": {"type": "string"}, "cc": {"type": "string"},
                 "in_reply_to": {"type": "string"}},
                 "required": ["to", "body"]}})
    return tools

# ─── MCP Server ──────────────────────────────────────────

def handle(req, handlers, schema):
    method = req.get("method", "")
    rid = req.get("id")
    params = req.get("params", {})
    if rid is None:
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": schema}}
    if method == "tools/call":
        name = params.get("name", "")
        fn = handlers.get(name)
        if not fn:
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": "Unknown tool: " + name}], "isError": True}}
        try:
            result = fn(params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": result}]}}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": "Error: " + str(e)}], "isError": True}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Unknown: " + method}}

def run_server(account_name):
    accounts = load_accounts()
    if account_name not in accounts:
        sys.stderr.write("'{}' not found. Run --setup\n".format(account_name))
        sys.exit(1)
    acc = accounts[account_name]
    log = lambda m: (sys.stderr.write(m + "\n"), sys.stderr.flush())
    log("email-mcp v{} — {} ({}) [{}]".format(
        __version__, account_name, acc["email"], acc["mode"]))
    pw = get_password(account_name, acc["email"])
    if not pw:
        log("ERROR: no password for {}".format(acc["email"]))
        sys.exit(1)
    log("Ready.")
    handlers = make_tools(account_name, acc)
    schema = build_schema(acc.get("mode", "readonly"))
    while True:
        try:
            line = sys.stdin.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            resp = handle(json.loads(line), handlers, schema)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except json.JSONDecodeError:
            log("Bad JSON")
        except Exception as e:
            log("Error: {}".format(e))

# ─── CLI ─────────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(description="email-mcp — Zero-dependency Email MCP Server")
    p.add_argument("--setup", action="store_true", help="Add a new email account")
    p.add_argument("--account", help="Run MCP server for account")
    p.add_argument("--list-accounts", action="store_true", help="Show accounts")
    p.add_argument("--test", metavar="NAME", help="Test connection")
    p.add_argument("--remove", metavar="NAME", help="Remove account")
    p.add_argument("--version", action="version", version="email-mcp " + __version__)
    args = p.parse_args()
    if args.setup:
        run_setup()
    elif args.list_accounts:
        list_accounts_cmd()
    elif args.test:
        test_account_cmd(args.test)
    elif args.remove:
        remove_account_cmd(args.remove)
    elif args.account:
        run_server(args.account)
    else:
        p.print_help()

if __name__ == "__main__":
    main()
