"""Generate deterministic, allowlisted reports without copying email evidence.

The dashboard may contain private strings. Only canonical rule definitions,
validated numeric values, booleans and fixed application text enter this export.
No raw or defanged URLs, header values, filenames, warning text or body text
are serialized. Reports are returned in memory; no file is written automatically.
"""

from dataclasses import asdict, dataclass
import json

from .dashboard import DashboardView
from .detection import label_for_score
from .rule_config import ELEVATED_THRESHOLD, MAX_SCORE, RULES, RULE_VERSION

REPORT_SCHEMA_VERSION = "1.0"
MARKDOWN_FILENAME = "phishing-investigation.md"
JSON_FILENAME = "phishing-investigation.json"

# These summaries are developer-authored descriptions of rule categories.
# They are deliberately not copied from the finding's email-derived evidence.
OBSERVATIONS = {
    "domain_mismatch": "At least one claimed sender and reply-to domain differed.",
    "link_mismatch": "At least one comparable visible link domain differed from its destination.",
    "unusual_host": "At least one web link had an IP-literal or ambiguous host representation.",
    "http_link": "At least one extracted web link explicitly used HTTP.",
    "unusual_request": "At least one configured content-pattern category matched.",
    "attachment_type": "At least one declared attachment filename had a configured extension.",
}

LIMITATIONS = (
    "The score is a heuristic review priority, not a phishing probability or safety verdict.",
    "A low score does not establish safety; legitimate emails may also trigger rules.",
    "Sender authentication and domain ownership were not independently verified.",
    "No extracted link was opened, resolved or fetched; no attachment payload was inspected or executed.",
    "Counts describe observed material, not guaranteed complete coverage.",
)
OMISSIONS = (
    "All header values, email addresses, domains and message identifiers",
    "Subject, message body, HTML, and raw evidence or warning text",
    "Full or defanged URLs, host values, link paths and query parameters",
    "Attachment filenames, declared types, payloads and original file names",
)
BASE_ACTIONS = (
    "Do not click suspicious links or open unexpected attachments.",
    "Verify the sender and any unusual request through a known independent channel.",
    "Follow your organization's approved reporting and escalation procedure.",
)


@dataclass(frozen=True)
class ReportFinding:
    rule_id: str
    title: str
    points: int
    observation: str
    limitation: str


@dataclass(frozen=True)
class SanitizedReport:
    schema_version: str
    rule_version: str
    score: int | None
    review_priority: str
    indicator_points_total: int
    indicator_count: int
    link_count: int
    attachment_count: int
    inspected_mime_parts: int
    warning_count: int
    inspection_limited: bool
    findings: tuple[ReportFinding, ...]
    limitations: tuple[str, ...]
    recommended_actions: tuple[str, ...]
    omitted_fields: tuple[str, ...]


@dataclass(frozen=True)
class ReportFiles:
    markdown: str
    json: str


def build_sanitized_report(view: DashboardView) -> SanitizedReport:
    """Construct a report from an explicit allowlist, never from asdict(view)."""
    if view.rule_version != RULE_VERSION:
        raise ValueError("Analyze again with the current rule version before exporting.")
    # Refuse unknown or repeated identifiers rather than export arbitrary text.
    ids = tuple(finding.rule_id for finding in view.findings)
    if len(set(ids)) != len(ids) or any(rule_id not in RULES for rule_id in ids):
        raise ValueError("The report contains unsupported or duplicate rule identifiers.")
    # Get all text and points from our trusted configuration, not the view.
    findings = tuple(
        ReportFinding(rule_id, RULES[rule_id].title, RULES[rule_id].weight,
                      OBSERVATIONS[rule_id], RULES[rule_id].limitation)
        for rule_id in RULES if rule_id in ids
    )
    points = sum(finding.points for finding in findings)
    if view.score is not None and (type(view.score) is not int or view.score != min(MAX_SCORE, points)):
        raise ValueError("The analysis score does not match the current rules.")
    if type(view.inspected_parts) is not int or view.inspected_parts < 0:
        raise ValueError("The inspection count is invalid.")
    if type(view.inspection_limited) is not bool:
        raise ValueError("The inspection status is invalid.")
    actions = list(BASE_ACTIONS)
    if view.score is None:
        actions.append("Obtain more authorized email context before assigning a review priority.")
    if view.inspection_limited:
        actions.append("Review the local coverage warnings; incomplete inspection may understate warning signs.")
    if view.score is not None and view.score >= ELEVATED_THRESHOLD:
        actions.append("Prioritize manual review and escalate using the approved security process.")
    return SanitizedReport(
        REPORT_SCHEMA_VERSION, RULE_VERSION, view.score, label_for_score(view.score),
        points, len(findings), len(view.links), len(view.attachments),
        view.inspected_parts, len(view.warnings), view.inspection_limited,
        findings, LIMITATIONS, tuple(actions), OMISSIONS,
    )


def _markdown(report: SanitizedReport) -> str:
    score = "Not scored — insufficient information" if report.score is None else f"{report.score}/{MAX_SCORE}"
    coverage = "Limited; review local coverage warnings." if report.inspection_limited else "No configured inspection-limit warning was reported."
    lines = [
        "# Sanitized phishing email investigation",
        "",
        "This summary intentionally omits email-specific values. Review locally before sharing.",
        "",
        "## Triage summary",
        "",
        "| Field | Result |",
        "| --- | --- |",
        f"| Observed risk score | {score} |",
        f"| Review priority | {report.review_priority} |",
        f"| Indicator points total | {report.indicator_points_total} |",
        f"| Indicators observed | {report.indicator_count} |",
        f"| Link records observed | {report.link_count} |",
        f"| Attachment records observed | {report.attachment_count} |",
        f"| MIME parts inspected | {report.inspected_mime_parts} |",
        f"| Warning count | {report.warning_count} |",
        f"| Inspection coverage | {coverage} |",
        f"| Rule version | {report.rule_version} |",
        f"| Report schema | {report.schema_version} |",
        "",
        "## Findings",
        "",
    ]
    if report.findings:
        for finding in report.findings:
            lines.extend((
                f"### {finding.title} (+{finding.points} points)",
                "",
                f"- Rule: `{finding.rule_id}`",
                f"- Observation: {finding.observation}",
                f"- Limitation: {finding.limitation}",
                "",
            ))
    else:
        lines.extend(("No configured indicators were observed. This does not establish email safety.", ""))
    for title, items in (
        ("Recommended next steps", report.recommended_actions),
        ("Limitations", report.limitations),
        ("Intentionally omitted", report.omitted_fields),
    ):
        lines.extend((f"## {title}", "", *(f"- {item}" for item in items), ""))
    lines.extend(("This export is not a complete incident record, proof of maliciousness, or a guarantee of anonymity.", ""))
    return "\n".join(lines)


def generate_report_files(view: DashboardView) -> ReportFiles:
    """Build both formats from the same sanitized schema; no disk or network I/O."""
    report = build_sanitized_report(view)
    return ReportFiles(
        markdown=_markdown(report),
        json=json.dumps(asdict(report), indent=2, ensure_ascii=False) + "\n",
    )
