"""Versioned, educational scoring configuration; not a trained classifier."""

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleDefinition:
    title: str
    weight: int
    limitation: str


RULE_VERSION = "1.0"
RULES = {
    "domain_mismatch": RuleDefinition(
        "Sender and reply-to domains differ", 15,
        "Legitimate mailing services may use different domains.",
    ),
    "link_mismatch": RuleDefinition(
        "Visible link domain differs from the actual destination", 30,
        "Different domains can be legitimate; branding and ownership are not verified.",
    ),
    "unusual_host": RuleDefinition(
        "IP address, encoded or ambiguous web host", 20,
        "Unusual host representations are not proof of malicious activity.",
    ),
    "http_link": RuleDefinition(
        "Explicit HTTP link", 5,
        "Some legitimate links use HTTP; HTTPS alone does not prove safety.",
    ),
    "unusual_request": RuleDefinition(
        "Potentially urgent or unusual request", 10,
        "Ordinary legitimate messages may contain the same language.",
    ),
    "attachment_type": RuleDefinition(
        "Selected potentially risky attachment extension", 20,
        "The filename is declared metadata, not a verified file type or malware verdict.",
    ),
}

MAX_SCORE = 100
REVIEW_THRESHOLD = 25
ELEVATED_THRESHOLD = 50
MAX_LINKS = 500
MAX_URL_LENGTH = 4096

RISKY_EXTENSIONS = frozenset({
    ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jar", ".lnk", ".hta", ".docm", ".xlsm", ".pptm", ".iso",
})
