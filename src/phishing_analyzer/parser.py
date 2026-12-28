"""Parse authorized local email into structured, inert analysis data."""

from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path

MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_MIME_PARTS = 100
HEADER_NAMES = (
    "From", "Reply-To", "To", "Subject", "Date", "Message-ID",
    "Received", "Authentication-Results",
)


class EmailInputError(ValueError):
    """A safe, user-facing error for unusable email input."""


@dataclass(frozen=True)
class AttachmentInfo:
    """Declared metadata only; attachment payloads are never decoded."""

    filename: str | None
    content_type: str
    declared_size: int | None = None


@dataclass(frozen=True)
class ParsedEmail:
    """The separate parts of an email, with no claim of authenticity."""

    headers: dict[str, tuple[str, ...]] = field(repr=False)
    plain_text: str = field(repr=False)
    html_text: str = field(repr=False)
    raw_html_parts: tuple[str, ...] = field(repr=False)
    attachments: tuple[AttachmentInfo, ...]
    warnings: tuple[str, ...]
    inspected_parts: int

    def header(self, name: str) -> str | None:
        """Return the first stored value of a header, or None."""
        for key, values in self.headers.items():
            if key.casefold() == name.casefold():
                return values[0] if values else None
        return None

    @property
    def body_text(self) -> str:
        """Prefer plain text; use text extracted from HTML if needed."""
        return self.plain_text if self.plain_text.strip() else self.html_text


class _InertHTMLText(HTMLParser):
    """Collect visible text without rendering HTML or loading resources."""

    _HIDDEN = {"head", "script", "style", "template"}
    _BREAKS = {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "section"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._hidden: list[str] = []
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self._HIDDEN:
            self._hidden.append(tag)
        elif not self._hidden and tag in self._BREAKS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if self._hidden:
            if tag == self._hidden[-1]:
                self._hidden.pop()
        elif tag in self._BREAKS:
            self._chunks.append("\n")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if not self._hidden and tag in self._BREAKS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._hidden:
            self._chunks.append(data)

    def text(self) -> str:
        lines = (" ".join(line.split()) for line in "".join(self._chunks).splitlines())
        return "\n".join(line for line in lines if line)


def _html_to_text(source: str) -> str:
    reader = _InertHTMLText()
    reader.feed(source)
    reader.close()
    return reader.text()


def _normalize_input(raw: bytes | str) -> bytes:
    if isinstance(raw, str):
        # A character-count check prevents encoding unexpectedly huge text.
        if len(raw) > MAX_INPUT_BYTES:
            raise EmailInputError("Email exceeds the 2 MiB input limit.")
        try:
            data = raw.encode("utf-8")
        except UnicodeError:
            raise EmailInputError("Email text could not be encoded.") from None
    elif isinstance(raw, bytes):
        data = raw
    else:
        raise EmailInputError("Provide email bytes or raw email text.")

    if len(data) > MAX_INPUT_BYTES:
        raise EmailInputError("Email exceeds the 2 MiB input limit.")
    if not data.strip():
        raise EmailInputError("Email is empty.")
    return data


def _collect_headers(message: EmailMessage, warnings: list[str]) -> dict[str, tuple[str, ...]]:
    headers: dict[str, tuple[str, ...]] = {}
    for name in HEADER_NAMES:
        try:
            values = tuple(str(value) for value in message.get_all(name, []))
        except (ValueError, TypeError, UnicodeError, LookupError):
            warnings.append(f"Could not interpret the {name} header.")
            continue
        if values:
            headers[name] = values
    for name in ("From", "Subject"):
        if not any(value.strip() for value in headers.get(name, ())):
            warnings.append(f"Missing or empty {name} header.")
    for name in ("From", "Reply-To", "Subject"):
        if len(headers.get(name, ())) > 1:
            warnings.append(f"Multiple {name} headers; review all values.")
    return headers


def _attachment_metadata(part: EmailMessage) -> AttachmentInfo:
    size = part.get_param("size", header="Content-Disposition")
    # This is declared metadata, not a verified payload size.
    declared_size = None
    if isinstance(size, str) and len(size) <= 19 and size.isascii() and size.isdecimal():
        declared_size = int(size)
    return AttachmentInfo(
        filename=part.get_filename(),
        content_type=part.get_content_type(),
        declared_size=declared_size,
    )


def _decode_text(part: EmailMessage, warnings: list[str]) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
    except (ValueError, TypeError, UnicodeError, LookupError):
        pass
    # Only decode a body text part, never an attachment.
    warnings.append("A text part could not be decoded normally; used a replacement decoder.")
    try:
        payload = part.get_payload(decode=True)
        return payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else ""
    except (ValueError, TypeError, UnicodeError, LookupError):
        warnings.append("A text part could not be read.")
        return ""


def parse_email(raw: bytes | str) -> ParsedEmail:
    """Parse email bytes or text locally, never rendering HTML or opening attachments."""
    data = _normalize_input(raw)
    try:
        message = BytesParser(policy=policy.default).parsebytes(data)
    except (ValueError, TypeError, UnicodeError, RecursionError, LookupError):
        raise EmailInputError("Email could not be safely parsed.") from None

    warnings: list[str] = []
    headers = _collect_headers(message, warnings)
    plain_parts: list[str] = []
    html_parts: list[str] = []
    html_text_parts: list[str] = []
    attachments: list[AttachmentInfo] = []
    stack = [message]
    inspected_parts = 0

    # An iterative walk avoids recursing into attachments and caps processed parts.
    while stack and inspected_parts < MAX_MIME_PARTS:
        part = stack.pop()
        inspected_parts += 1
        for defect in part.defects:
            warnings.append(f"Email format issue: {type(defect).__name__}.")

        try:
            disposition = part.get_content_disposition()
            filename = part.get_filename()
            content_type = part.get_content_type()
            if disposition == "attachment" or filename is not None or content_type == "message/rfc822":
                attachments.append(_attachment_metadata(part))
                continue  # Never inspect an attached message or attachment payload.
            if part.is_multipart():
                stack.extend(reversed(list(part.iter_parts())))
                continue
            if content_type == "text/plain":
                plain_parts.append(_decode_text(part, warnings))
            elif content_type == "text/html":
                html = _decode_text(part, warnings)
                html_parts.append(html)  # Keep as inert data for later URL analysis.
                try:
                    html_text_parts.append(_html_to_text(html))
                except (ValueError, TypeError, RecursionError):
                    warnings.append("An HTML part could not be converted to readable text.")
            elif disposition == "inline" or content_type.startswith(("image/", "audio/", "video/", "application/")):
                attachments.append(_attachment_metadata(part))
        except (ValueError, TypeError, UnicodeError, LookupError, RecursionError):
            warnings.append("A MIME part could not be interpreted; it was skipped.")

    if stack:
        warnings.append(f"MIME inspection stopped after {MAX_MIME_PARTS} parts.")
    if not any(part.strip() for part in plain_parts + html_text_parts):
        warnings.append("No readable message body was found.")

    return ParsedEmail(
        headers=headers,
        plain_text="\n\n".join(plain_parts).strip(),
        html_text="\n\n".join(html_text_parts).strip(),
        raw_html_parts=tuple(html_parts),
        attachments=tuple(attachments),
        warnings=tuple(dict.fromkeys(warnings)),
        inspected_parts=inspected_parts,
    )


def parse_email_file(path: str | Path) -> ParsedEmail:
    """Read at most the allowed number of bytes from a local file."""
    try:
        with Path(path).open("rb") as source:
            return parse_email(source.read(MAX_INPUT_BYTES + 1))
    except OSError:
        raise EmailInputError("The email file could not be read.") from None
