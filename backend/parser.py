from __future__ import annotations

import email
import imaplib
from email import policy
from email.message import EmailMessage, Message
from typing import Any


def parse_eml_bytes(data: bytes) -> dict[str, Any]:
    message = email.message_from_bytes(data, policy=policy.default)
    return message_to_dict(message)


def parse_raw_email(raw_text: str) -> dict[str, Any]:
    message = email.message_from_string(raw_text, policy=policy.default)
    return message_to_dict(message)


def fetch_imap_email(
    host: str,
    username: str,
    password: str,
    mailbox: str = "INBOX",
    message_id: str = "1",
    use_ssl: bool = True,
) -> dict[str, Any]:
    client_cls = imaplib.IMAP4_SSL if use_ssl else imaplib.IMAP4
    with client_cls(host) as client:
        client.login(username, password)
        client.select(mailbox)
        status, data = client.fetch(message_id, "(RFC822)")
        if status != "OK" or not data or not isinstance(data[0], tuple):
            raise ValueError("Unable to fetch email from IMAP server")
        return parse_eml_bytes(data[0][1])


def message_to_dict(message: Message | EmailMessage) -> dict[str, Any]:
    body_parts: list[str] = []
    attachments: list[dict[str, str]] = []

    if message.is_multipart():
        for part in message.walk():
            disposition = (part.get_content_disposition() or "").lower()
            content_type = part.get_content_type()
            filename = part.get_filename() or ""
            if disposition == "attachment":
                attachments.append(
                    {
                        "filename": filename,
                        "content_type": content_type,
                    }
                )
                continue
            if content_type in {"text/plain", "text/html"}:
                body_parts.append(_payload_to_text(part))
    else:
        body_parts.append(_payload_to_text(message))

    headers = {key.lower(): value for key, value in message.items()}
    return {
        "headers": headers,
        "subject": message.get("subject", ""),
        "from": message.get("from", ""),
        "reply_to": message.get("reply-to", ""),
        "to": message.get("to", ""),
        "body": "\n".join(part for part in body_parts if part).strip(),
        "attachments": attachments,
    }


def _payload_to_text(part: Message | EmailMessage) -> str:
    try:
        content = part.get_content()
        return content if isinstance(content, str) else str(content)
    except Exception:
        payload = part.get_payload(decode=True)
        if not payload:
            return ""
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="replace")
