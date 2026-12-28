"""Offline phishing email analysis package."""

from .parser import AttachmentInfo, EmailInputError, ParsedEmail, parse_email, parse_email_file
from .detection import AnalysisResult, Finding, LinkInfo, analyze_email, label_for_score

__all__ = [
    "AttachmentInfo", "EmailInputError", "ParsedEmail", "parse_email", "parse_email_file",
    "AnalysisResult", "Finding", "LinkInfo", "analyze_email", "label_for_score",
]
