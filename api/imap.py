import datetime
import email
from email.header import decode_header
from email.utils import parseaddr, parsedate_to_datetime
import hashlib
import imaplib
import logging
import os
import socket
import ssl
from flask import Flask, jsonify, request, send_from_directory

# Keep console noise minimal: suppress Werkzeug access logs and keep logger at ERROR only
logging.getLogger("werkzeug").setLevel(logging.ERROR)
logger = logging.getLogger("imap_worker")
logger.setLevel(logging.ERROR)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
app = Flask(__name__)

IMAP_HOSTS = {
    "gmail.com": ("imap.gmail.com", 993),
    "googlemail.com": ("imap.gmail.com", 993),
    "yahoo.com": ("imap.mail.yahoo.com", 993),
    "ymail.com": ("imap.mail.yahoo.com", 993),
    "aol.com": ("imap.aol.com", 993),
    "outlook.com": ("outlook.office365.com", 993),
    "hotmail.com": ("outlook.office365.com", 993),
    "live.com": ("outlook.office365.com", 993),
    "icloud.com": ("imap.mail.me.com", 993),
    "me.com": ("imap.mail.me.com", 993),
    "comcast.net": ("imap.comcast.net", 993),
    "zoho.com": ("imap.zoho.com", 993),
}

MONTH_ABBR = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
]


def resolve_imap_server(email_addr: str):
    domain = email_addr.split("@")[-1].lower().strip()
    if domain in IMAP_HOSTS:
        return IMAP_HOSTS[domain]
    return (f"imap.{domain}", 993)


def parse_ddmmyy(date_str: str):
    if not date_str or not isinstance(date_str, str):
        return None
    parts = date_str.strip().split("/")
    if len(parts) != 3:
        return None
    try:
        day, month, year = int(parts[0]), int(parts[1]), int(parts[2])
        if year < 100:
            year += 2000
        return datetime.date(year, month, day)
    except ValueError:
        return None


def format_imap_date(d: datetime.date) -> str:
    return f"{d.day:02d}-{MONTH_ABBR[d.month - 1]}-{d.year}"


def decode_mime_str(value: str) -> str:
    if not value:
        return ""
    decoded_chunks = []
    for chunk, charset in decode_header(value):
        if isinstance(chunk, bytes):
            enc = charset or "utf-8"
            try:
                decoded_chunks.append(chunk.decode(enc, errors="replace"))
            except LookupError:
                decoded_chunks.append(chunk.decode("utf-8", errors="replace"))
        else:
            decoded_chunks.append(str(chunk))
    return "".join(decoded_chunks).strip()


def detect_esp_source(msg, return_path: str, message_id: str) -> str:
    headers_blob = " ".join([
        return_path or "",
        message_id or "",
        msg.get("Received", "") or "",
        msg.get("X-Mailer", "") or "",
        msg.get("List-Unsubscribe", "") or "",
        msg.get("DKIM-Signature", "") or "",
    ]).lower()

    esp_signatures = [
        ("sendgrid", "SendGrid"),
        ("amazonses", "Amazon SES"),
        ("mailchimp", "Mailchimp"),
        ("mcsv.net", "Mailchimp"),
        ("klaviyo", "Klaviyo"),
        ("hubspot", "HubSpot"),
        ("brevo", "Brevo"),
        ("sendinblue", "Brevo"),
        ("sparkpost", "SparkPost"),
        ("mailgun", "Mailgun"),
        ("postmark", "Postmark"),
        ("constantcontact", "Constant Contact"),
        ("salesforce", "Salesforce"),
        ("exacttarget", "Salesforce MC"),
        ("campaignmonitor", "Campaign Monitor"),
        ("createsend", "Campaign Monitor"),
        ("activecampaign", "ActiveCampaign"),
        ("convertkit", "Kit / ConvertKit"),
        ("beehiiv", "Beehiiv"),
        ("substack", "Substack"),
        ("zoho", "Zoho"),
    ]
    for needle, label in esp_signatures:
        if needle in headers_blob:
            return label
    return "Direct Mail"


def detect_category(msg) -> str:
    if msg.get("List-Unsubscribe") or msg.get("List-ID") or msg.get("Precedence", "").lower() in ("bulk", "list"):
        return "Promotions"
    return "Primary"


def extract_body(msg) -> str:
    html_part = None
    text_part = None

    if msg.is_multipart():
        for part in msg.walk():
            content_disp = str(part.get("Content-Disposition", "")).lower()
            if "attachment" in content_disp:
                continue
            ctype = part.get_content_type()
            payload = part.get_payload(decode=True)
            if not payload:
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except LookupError:
                decoded = payload.decode("utf-8", errors="replace")

            if ctype == "text/html" and html_part is None:
                html_part = decoded
            elif ctype == "text/plain" and text_part is None:
                text_part = decoded
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except LookupError:
                decoded = payload.decode("utf-8", errors="replace")
            if msg.get_content_type() == "text/html":
                html_part = decoded
            else:
                text_part = decoded

    if html_part:
        return html_part
    if text_part:
        safe_text = (
            text_part.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\n", "<br>")
        )
        return f"<pre style='font-family:sans-serif;white-space:pre-wrap;padding:16px;'>{safe_text}</pre>"
    return "<p style='font-family:sans-serif;padding:16px;'>Empty message body</p>"


@app.route("/", methods=["GET"])
def index_route():
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/api/imap", methods=["POST"])
def sync_imap():
    data = request.get_json(silent=True) or {}
    email_addr = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", "")).strip()
    start_str = str(data.get("startDate", "")).strip()
    end_str = str(data.get("endDate", "")).strip()

    try:
        offset = max(0, int(data.get("offset", 0)))
        limit = min(25, max(1, int(data.get("limit", 15))))
    except (ValueError, TypeError):
        offset, limit = 0, 15

    if not email_addr or "@" not in email_addr or len(email_addr) > 254 or not password or len(password) > 512:
        return jsonify({"ok": False, "invalidAccount": True, "error": "Invalid account format"}), 200

    start_date = parse_ddmmyy(start_str)
    end_date = parse_ddmmyy(end_str)

    host, port = resolve_imap_server(email_addr)
    ssl_ctx = ssl.create_default_context()
    conn = None

    try:
        conn = imaplib.IMAP4_SSL(host, port, ssl_context=ssl_ctx, timeout=10)
        conn.login(email_addr, password)
    except (imaplib.IMAP4.error, socket.timeout, socket.gaierror, ssl.SSLError, OSError):
        if conn:
            try:
                conn.logout()
            except Exception:
                pass
        return jsonify({
            "ok": False,
            "invalidAccount": True,
            "error": "Invalid account credentials or IMAP disabled"
        }), 200
    except Exception as exc:
        logger.error("IMAP login error: %s", type(exc).__name__)
        return jsonify({"ok": False, "invalidAccount": True, "error": "Unable to connect to mail server"}), 200

    try:
        status, _ = conn.select("INBOX", readonly=True)
        if status != "OK":
            try:
                conn.logout()
            except Exception:
                pass
            return jsonify({"ok": False, "invalidAccount": True, "error": "INBOX unavailable"}), 200

        criteria = []
        if start_date:
            criteria.extend(["SINCE", format_imap_date(start_date)])
        if end_date:
            # IMAP BEFORE is exclusive, so add 1 day to include end_date
            next_day = end_date + datetime.timedelta(days=1)
            criteria.extend(["BEFORE", format_imap_date(next_day)])

        if not criteria:
            criteria = ["ALL"]

        search_status, msg_nums = conn.search(None, *criteria)
        if search_status != "OK" or not msg_nums or not msg_nums[0]:
            try:
                conn.logout()
            except Exception:
                pass
            return jsonify({"ok": True, "mails": [], "nextOffset": offset, "totalMatched": 0}), 200

        uid_list = msg_nums[0].split()
        uid_list.reverse()
        total_matched = len(uid_list)
        batch_ids = uid_list[offset: offset + limit]

        mails = []
        for num in batch_ids:
            fetch_status, msg_data = conn.fetch(num, "(BODY.PEEK[])")
            if fetch_status != "OK" or not msg_data:
                continue

            raw_bytes = None
            for part in msg_data:
                if isinstance(part, tuple) and len(part) >= 2:
                    raw_bytes = part[1]
                    break
            if not raw_bytes:
                continue

            msg = email.message_from_bytes(raw_bytes)
            raw_from = decode_mime_str(msg.get("From", ""))
            from_name, from_email = parseaddr(raw_from)
            from_name = from_name or from_email or "Sender"
            from_email = from_email or raw_from

            subject = decode_mime_str(msg.get("Subject", "")) or "(No Subject)"
            return_path = (msg.get("Return-Path") or "N/A").strip()
            message_id = (msg.get("Message-ID") or "N/A").strip()

            date_header = msg.get("Date", "")
            dt = None
            if date_header:
                try:
                    dt = parsedate_to_datetime(date_header)
                except Exception:
                    dt = None
            if dt is None:
                dt = datetime.datetime.now(datetime.timezone.utc)
            elif dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)

            ts_ms = int(dt.timestamp() * 1000)
            msg_date = dt.date()
            if start_date and msg_date < start_date:
                continue
            if end_date and msg_date > end_date:
                continue

            unique_seed = f"{email_addr}|{message_id}|{num.decode('utf-8', errors='ignore')}|{ts_ms}"
            mail_id = hashlib.sha256(unique_seed.encode("utf-8")).hexdigest()[:24]

            mails.append({
                "id": mail_id,
                "fromName": from_name,
                "fromEmail": from_email,
                "subject": subject,
                "returnPath": return_path,
                "messageId": message_id,
                "espSource": detect_esp_source(msg, return_path, message_id),
                "category": detect_category(msg),
                "dateTime": dt.isoformat(),
                "timestamp": ts_ms,
                "account": email_addr,
                "contentCode": extract_body(msg),
            })

        try:
            conn.logout()
        except Exception:
            pass

        return jsonify({
            "ok": True,
            "mails": mails,
            "nextOffset": offset + len(batch_ids),
            "totalMatched": total_matched
        }), 200

    except Exception as exc:
        logger.error("IMAP fetch error: %s", type(exc).__name__)
        try:
            conn.logout()
        except Exception:
            pass
        return jsonify({
            "ok": False,
            "invalidAccount": False,
            "error": "Temporary sync interruption"
        }), 200


@app.route("/<path:subpath>", methods=["GET"])
def local_spa_fallback(subpath: str):
    if subpath.startswith("api/"):
        return jsonify({"ok": False, "error": "Not found"}), 404
    candidate = os.path.abspath(os.path.join(BASE_DIR, subpath))
    if candidate.startswith(BASE_DIR) and os.path.isfile(candidate):
        return send_from_directory(BASE_DIR, subpath)
    return send_from_directory(BASE_DIR, "index.html")
