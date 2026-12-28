"""Offline detection of observable indicators. Never opens or visits links."""

from dataclasses import dataclass, field
from email.utils import getaddresses
from html.parser import HTMLParser
from ipaddress import ip_address
from pathlib import PurePath
import re
from urllib.parse import urlsplit

from .parser import ParsedEmail
from .rule_config import (
    ELEVATED_THRESHOLD, MAX_LINKS, MAX_SCORE, MAX_URL_LENGTH,
    REVIEW_THRESHOLD, RISKY_EXTENSIONS, RULES, RULE_VERSION,
)

# Recognize literal web addresses, not arbitrary text or brand names.
_URL_PATTERN = re.compile(r"(?i)(?<![\w@])(?:https?://|www\.)[^\s<>'\"\x00-\x1f\x7f]+")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CONTENT_RULES = {
    "urgent wording": re.compile(r"\b(?:urgent|immediately|act now|as soon as possible|within \d+ (?:minutes?|hours?))\b", re.I),
    "credential-related request": re.compile(r"\b(?:enter|provide|confirm|verify|share|reset)\b[^.!?\n]{0,40}\b(?:password|passcode|login credentials|security code)\b", re.I),
    "payment-details request": re.compile(r"\b(?:change|update|replace|new)\b[^.!?\n]{0,40}\b(?:bank(?:ing)? details|payment instructions|account details|routing number)\b", re.I),
}


@dataclass(frozen=True)
class LinkInfo:
    raw_url: str = field(repr=False)
    source: str
    scheme: str
    hostname: str | None
    visible_hostname: str | None
    ambiguous_reasons: tuple[str, ...]
    is_ip: bool
    is_web: bool

    @property
    def display_url(self) -> str:
        """Inert text for a future dashboard; never render as clickable HTML."""
        value = _CONTROL.sub("?", self.raw_url)
        value = re.sub(r"(?i)^https:", "hxxps[:]", value)
        value = re.sub(r"(?i)^http:", "hxxp[:]", value)
        value = re.sub(r"(?i)^([a-z][a-z0-9+.-]*):", r"\1[:]", value)
        if value.startswith("//"):
            value = "[/][/]" + value[2:]
        return value.replace(".", "[.]").replace("@", "[@]")[:240]


@dataclass(frozen=True)
class HeaderSummary:
    sender_domains: tuple[str, ...]
    reply_to_domains: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    weight: int
    evidence: tuple[str, ...] = field(repr=False)
    limitation: str


@dataclass(frozen=True)
class AnalysisResult:
    score: int | None
    label: str
    rule_version: str
    headers: HeaderSummary
    links: tuple[LinkInfo, ...] = field(repr=False)
    findings: tuple[Finding, ...]
    warnings: tuple[str, ...]
    inspection_limited: bool


def _normalize_domain(value: str) -> str | None:
    text = value.strip().rstrip(".").casefold()
    if not text or _CONTROL.search(text) or any(c.isspace() for c in text):
        return None
    try:
        # Accept normalized IP literals and ordinary ASCII/IDNA host labels.
        return ip_address(text.strip("[]")).compressed
    except ValueError:
        pass
    try:
        result = text.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = result.split(".")
    if len(result) > 253 or any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        or re.fullmatch(r"[a-z0-9-]+", label) is None
        for label in labels
    ):
        return None
    return result


def _domains(message: ParsedEmail, name: str) -> tuple[str, ...]:
    found: list[str] = []
    try:
        pairs = getaddresses(list(message.headers.get(name, ())))
    except (ValueError, TypeError, IndexError, UnicodeError):
        return ()
    for _, address in pairs:
        if "@" in address:
            normalized = _normalize_domain(address.rsplit("@", 1)[-1])
            if normalized and normalized not in found:
                found.append(normalized)
    return tuple(found)


def _trim_url(value: str) -> str:
    value = value.rstrip(".,;!?")
    pairs = {")": "(", "]": "[", "}": "{"}
    while value and value[-1] in pairs and value.count(value[-1]) > value.count(pairs[value[-1]]):
        value = value[:-1]
    return value


def _inspect_url(raw: str, source: str, visible: str = "") -> LinkInfo:
    value = raw.strip()
    reasons: list[str] = []
    if _CONTROL.search(value):
        reasons.append("Control characters")
    web = value.lower().startswith(("http://", "https://", "//")) or (
        source != "html-link" and value.lower().startswith("www.")
    )
    # A malformed explicit http(s) URL is also worth inspecting without fetching.
    if value.lower().startswith(("http:", "https:")):
        web = True
    scheme = ""
    hostname = None
    is_ip = False

    if len(value) > MAX_URL_LENGTH:
        if web:
            reasons.append("URL exceeds inspection length")
    else:
        parse_value = "//" + value if source != "html-link" and value.lower().startswith("www.") else value
        try:
            parsed = urlsplit(parse_value)
            scheme = parsed.scheme.lower()
            raw_host = parsed.hostname
            if web:
                hostname = _normalize_domain(raw_host or "")
                if not hostname:
                    reasons.append("Missing or malformed host")
                else:
                    try:
                        ip_address(hostname)
                        is_ip = True
                    except ValueError:
                        pass
                    if raw_host and (not raw_host.isascii() or any(
                        label.startswith("xn--") for label in hostname.split(".")
                    )):
                        reasons.append("Internationalized or encoded host")
                if "%" in parsed.netloc or "\\" in value:
                    reasons.append("Encoded or ambiguous authority")
                if parsed.username is not None:
                    reasons.append("User information embedded in authority")
                try:
                    _ = parsed.port
                except ValueError:
                    reasons.append("Invalid port")
        except (ValueError, UnicodeError):
            if web:
                reasons.append("Malformed web address")

    visible_hostname = None
    # Compare only a visible literal web address, never a plain brand label.
    literal = _URL_PATTERN.fullmatch(_trim_url(visible.strip()))
    if literal:
        displayed = _inspect_url(literal.group(), "visible-text")
        visible_hostname = displayed.hostname

    return LinkInfo(
        raw_url=value, source=source, scheme=scheme, hostname=hostname,
        visible_hostname=visible_hostname,
        ambiguous_reasons=tuple(dict.fromkeys(reasons)),
        is_ip=is_ip, is_web=web,
    )


class _AnchorReader(HTMLParser):
    """Read href and anchor text as strings; no rendering or network calls."""

    def __init__(self, limit: int) -> None:
        super().__init__(convert_charrefs=True)
        self.limit = limit
        self.anchors: list[tuple[str, str]] = []
        self.limited = False
        self._href: str | None = None
        self._text: list[str] = []
        self._hidden: list[str] = []
        self.unlinked_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "head", "template"}:
            self._hidden.append(tag)
            return
        if self._hidden:
            return
        if tag == "a":
            self._finish()
            self._href = next((v for k, v in attrs if k == "href" and v), None)

    def handle_endtag(self, tag):
        if self._hidden:
            if tag == self._hidden[-1]:
                self._hidden.pop()
            return
        if tag == "a":
            self._finish()

    def handle_data(self, data):
        if self._hidden:
            return
        if self._href is not None:
            self._text.append(data)
        else:
            self.unlinked_text.append(data)

    def _finish(self):
        if self._href is not None:
            if len(self.anchors) < self.limit:
                self.anchors.append((self._href, "".join(self._text)))
            else:
                self.limited = True
        self._href = None
        self._text.clear()

    def close(self):
        super().close()
        self._finish()


def _collect_links(message: ParsedEmail) -> tuple[tuple[LinkInfo, ...], tuple[str, ...]]:
    links: list[LinkInfo] = []
    seen: set[tuple[str, str, str | None]] = set()
    warnings: list[str] = []

    def add(raw: str, source: str, visible: str = "") -> bool:
        result = _inspect_url(raw, source, visible)
        key = (result.raw_url, result.source, result.visible_hostname)
        if key in seen:
            return True
        if len(links) >= MAX_LINKS:
            return False
        seen.add(key)
        links.append(result)
        return True

    # Prefer explicit anchor destinations: visible text alone is not the target.
    unlinked_html: list[str] = []
    for raw_html in message.raw_html_parts:
        reader = _AnchorReader(MAX_LINKS + 1)
        try:
            reader.feed(raw_html)
            reader.close()
        except (ValueError, TypeError, RecursionError):
            warnings.append("An HTML link section could not be inspected completely.")
        unlinked_html.append(" ".join(reader.unlinked_text))
        for href, visible in reader.anchors:
            if not add(href, "html-link", visible):
                warnings.append(f"URL inspection stopped after {MAX_LINKS} links.")
                return tuple(links), tuple(warnings)
        if reader.limited:
            warnings.append(f"URL inspection stopped after {MAX_LINKS} links.")
            return tuple(links), tuple(warnings)

    for source, body in (("plain-text", message.plain_text), ("html-text", "\n".join(unlinked_html))):
        for match in _URL_PATTERN.finditer(body):
            if not add(_trim_url(match.group()), source):
                warnings.append(f"URL inspection stopped after {MAX_LINKS} links.")
                return tuple(links), tuple(warnings)
    return tuple(links), tuple(warnings)


def label_for_score(score: int | None) -> str:
    if score is None:
        return "Insufficient information"
    if not 0 <= score <= MAX_SCORE:
        raise ValueError("Score must be between 0 and 100.")
    if score >= ELEVATED_THRESHOLD:
        return "Elevated review priority"
    if score >= REVIEW_THRESHOLD:
        return "Review recommended"
    return "Few observed indicators"


def _finding(rule_id: str, evidence: list[str]) -> Finding:
    rule = RULES[rule_id]
    return Finding(rule_id, rule.title, rule.weight, tuple(dict.fromkeys(evidence)), rule.limitation)


def _inert_host(host: str | None) -> str:
    return (host or "unavailable").replace(".", "[.]")


def analyze_email(message: ParsedEmail) -> AnalysisResult:
    """Return one finding per rule, an explainable score and explicit coverage warnings."""
    header_summary = HeaderSummary(_domains(message, "From"), _domains(message, "Reply-To"))
    links, link_warnings = _collect_links(message)
    findings: list[Finding] = []
    warnings = list(message.warnings) + list(link_warnings)

    if not header_summary.sender_domains:
        warnings.append("No interpretable sender domain was available.")
    if message.headers.get("Reply-To") and not header_summary.reply_to_domains:
        warnings.append("Reply-To was present but no interpretable domain was available.")
    if (header_summary.sender_domains and header_summary.reply_to_domains
            and set(header_summary.sender_domains) != set(header_summary.reply_to_domains)):
        findings.append(_finding("domain_mismatch", [
            "From: " + ", ".join(_inert_host(h) for h in header_summary.sender_domains),
            "Reply-To: " + ", ".join(_inert_host(h) for h in header_summary.reply_to_domains),
        ]))

    mismatches = [
        f"Displayed {_inert_host(link.visible_hostname)}; target {_inert_host(link.hostname)}"
        for link in links
        if link.is_web and link.hostname and link.visible_hostname
        and link.hostname != link.visible_hostname
    ]
    if mismatches:
        findings.append(_finding("link_mismatch", mismatches[:10]))

    unusual_hosts = []
    for link in links:
        if link.is_web and (link.is_ip or link.ambiguous_reasons):
            reasons = (("IP-literal host",) if link.is_ip else ()) + link.ambiguous_reasons
            unusual_hosts.append(f"{_inert_host(link.hostname)}: {', '.join(reasons)}")
    if unusual_hosts:
        findings.append(_finding("unusual_host", unusual_hosts[:10]))

    http_links = [f"Explicit HTTP: {_inert_host(link.hostname)}" for link in links
                  if link.is_web and link.scheme == "http"]
    if http_links:
        findings.append(_finding("http_link", http_links[:10]))

    # Inspect subject plus both readable text forms, never hidden HTML code.
    texts = [message.header("Subject") or "", message.plain_text, message.html_text]
    categories = [name for name, pattern in _CONTENT_RULES.items()
                  if any(pattern.search(text) for text in texts)]
    if categories:
        findings.append(_finding("unusual_request", categories))

    extensions = []
    for attachment in message.attachments:
        if attachment.filename:
            extension = PurePath(attachment.filename).suffix.lower()
            if extension in RISKY_EXTENSIONS:
                extensions.append(f"Declared filename extension: {extension}")
    if extensions:
        findings.append(_finding("attachment_type", extensions))

    # A header-only message can still show a real mismatch. Arbitrary body text
    # without email context must not receive a reassuring low score.
    has_context = bool(header_summary.sender_domains or (message.header("Subject") or "").strip())
    has_material = bool(message.body_text.strip() or links or message.attachments or findings)
    score = min(MAX_SCORE, sum(finding.weight for finding in findings)) if has_context and has_material else None
    limited = bool(link_warnings) or any(
        "inspection stopped" in warning.lower() or "could not" in warning.lower()
        or "skipped" in warning.lower() for warning in warnings
    )
    if limited:
        warnings.append("Inspection was incomplete; observed score may understate warning signs.")
    if score is None:
        warnings.append("Not enough email information for a meaningful score.")
    return AnalysisResult(score, label_for_score(score), RULE_VERSION, header_summary,
                          links, tuple(findings), tuple(dict.fromkeys(warnings)), limited)
