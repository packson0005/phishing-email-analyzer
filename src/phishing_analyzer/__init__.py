"""Offline phishing email analysis package."""

from .parser import AttachmentInfo, EmailInputError, ParsedEmail, parse_email, parse_email_file

__all__ = ["AttachmentInfo", "EmailInputError", "ParsedEmail", "parse_email", "parse_email_file"]
