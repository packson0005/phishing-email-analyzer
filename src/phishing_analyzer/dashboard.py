"""Build a bounded, inert dashboard view from the offline analysis.

This module deliberately has no Streamlit dependency. The UI stores the
display-ready view in session memory, not the ParsedEmail/raw HTML object.
"""

from dataclasses import dataclass
import unicodedata

from .detection import analyze_email
from .parser import HEADER_NAMES, parse_email

BODY_PREVIEW_LIMIT = 8000
HEADER_VALUE_LIMIT = 1200
HEADER_VALUES_PER_NAME = 12


def safe_text(value: str, limit: int = 500) -> str:
    """Expose invisible controls and bound text intended for local display."""
    truncated = len(value) > limit
    visible = []
    for char in value[:limit]:
        if char not in "\n\t" and unicodedata.category(char) in {"Cc", "Cf", "Cs"}:
            visible.append(f"\\u{ord(char):04x}")
        else:
            visible.append(char)
    return "".join(visible) + (" … [truncated]" if truncated else "")


def _inert_host(value: str | None) -> str:
    return safe_text(value.replace(".", "[.]")) if value else "—"


@dataclass(frozen=True)
class FindingView:
    rule_id: str
    title: str
    weight: int
    evidence: tuple[str, ...]
    limitation: str


@dataclass(frozen=True)
class HeaderView:
    name: str
    value: str


@dataclass(frozen=True)
class LinkView:
    destination: str
    source: str
    host: str
    visible_host: str
    indicators: str


@dataclass(frozen=True)
class AttachmentView:
    filename: str
    content_type: str
    declared_size: str


@dataclass(frozen=True)
class DashboardView:
    score: int | None
    label: str
    rule_version: str
    sender_domains: tuple[str, ...]
    reply_to_domains: tuple[str, ...]
    findings: tuple[FindingView, ...]
    headers: tuple[HeaderView, ...]
    links: tuple[LinkView, ...]
    attachments: tuple[AttachmentView, ...]
    warnings: tuple[str, ...]
    body_preview: str
    body_truncated: bool
    inspection_limited: bool
    inspected_parts: int


def build_dashboard_view(raw: bytes | str) -> DashboardView:
    """Analyze locally; return only bounded presentation fields, not raw HTML."""
    parsed = parse_email(raw)
    analysis = analyze_email(parsed)
    warnings = list(analysis.warnings)
    header_rows = []
    for name in HEADER_NAMES:
        values = parsed.headers.get(name, ())
        header_rows.extend(
            HeaderView(name, safe_text(value, HEADER_VALUE_LIMIT))
            for value in values[:HEADER_VALUES_PER_NAME]
        )
        if len(values) > HEADER_VALUES_PER_NAME:
            warnings.append(f"Dashboard shows the first {HEADER_VALUES_PER_NAME} {name} values.")
        if any(len(value) > HEADER_VALUE_LIMIT for value in values):
            warnings.append(f"Long {name} values were shortened for display.")

    finding_rows = tuple(
        FindingView(
            finding.rule_id, finding.title, finding.weight,
            tuple(safe_text(item, 600) for item in finding.evidence),
            finding.limitation,
        )
        for finding in analysis.findings
    )
    link_rows = []
    for link in analysis.links:
        indicators = list(link.ambiguous_reasons)
        if link.is_ip:
            indicators.append("IP-literal host")
        if link.is_web and link.scheme == "http":
            indicators.append("HTTP")
        if link.is_web and link.hostname and link.visible_hostname and link.hostname != link.visible_hostname:
            indicators.append("Visible destination mismatch")
        link_rows.append(LinkView(
            safe_text(link.display_url, 240), link.source,
            _inert_host(link.hostname), _inert_host(link.visible_hostname),
            ", ".join(dict.fromkeys(indicators)) or "None observed",
        ))

    attachments = tuple(
        AttachmentView(
            safe_text(attachment.filename or "(no declared filename)", 240),
            safe_text(attachment.content_type, 160),
            str(attachment.declared_size) + " bytes" if attachment.declared_size is not None else "Not declared",
        )
        for attachment in parsed.attachments
    )
    body = parsed.body_text
    return DashboardView(
        analysis.score, analysis.label, analysis.rule_version,
        tuple(_inert_host(domain) for domain in analysis.headers.sender_domains),
        tuple(_inert_host(domain) for domain in analysis.headers.reply_to_domains),
        finding_rows, tuple(header_rows), tuple(link_rows), attachments,
        tuple(dict.fromkeys(safe_text(warning, 500) for warning in warnings)),
        safe_text(body, BODY_PREVIEW_LIMIT), len(body) > BODY_PREVIEW_LIMIT,
        analysis.inspection_limited, parsed.inspected_parts,
    )
