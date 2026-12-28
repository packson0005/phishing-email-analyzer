"""Phase 2: local, offline unit tests using synthetic email input."""

import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

from phishing_analyzer.parser import (
    MAX_INPUT_BYTES,
    MAX_MIME_PARTS,
    EmailInputError,
    parse_email,
    parse_email_file,
)

ROOT = Path(__file__).resolve().parents[1]


class ParserTests(unittest.TestCase):
    def test_normal_sample(self):
        result = parse_email_file(ROOT / "samples" / "normal_example.eml")
        self.assertIn("training@example.com", result.header("from"))
        self.assertEqual(result.header("Subject"), "Project meeting reminder")
        self.assertIn("fictional reminder", result.body_text)
        self.assertEqual(result.warnings, ())

    def test_review_sample_preserves_domains_without_judgment(self):
        result = parse_email_file(ROOT / "samples" / "review_example.eml")
        self.assertIn("team@example.com", result.header("From"))
        self.assertEqual(result.header("Reply-To"), "review@example.net")

    def test_repeated_received_headers(self):
        raw = "Received: from first.example.com\nReceived: from next.example.net\nFrom: a@example.com\nSubject: Example\n\nHello"
        result = parse_email(raw)
        self.assertEqual(len(result.headers["Received"]), 2)

    def test_missing_headers_and_body(self):
        result = parse_email("Received: from example.com\n\n")
        self.assertIn("Missing or empty From header.", result.warnings)
        self.assertIn("Missing or empty Subject header.", result.warnings)
        self.assertIn("No readable message body was found.", result.warnings)

    def test_blank_and_wrong_type_rejected(self):
        for raw in (b"", "   \n", None, 123):
            with self.subTest(raw=raw):
                with self.assertRaises(EmailInputError):
                    parse_email(raw)

    def test_oversized_bytes_rejected(self):
        with self.assertRaises(EmailInputError):
            parse_email(b"x" * (MAX_INPUT_BYTES + 1))

    def test_oversized_unicode_rejected_after_encoding(self):
        with self.assertRaises(EmailInputError):
            parse_email("é" * (MAX_INPUT_BYTES // 2 + 1))

    def test_html_body_is_inert_and_scripts_are_excluded_from_text(self):
        raw = """From: training@example.com
Subject: HTML training
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<html><head><title>Hidden</title></head><body>
<p>Training &amp; example</p>
<script>not readable content</script>
<a href="https://example.net/">Example link</a>
<img src="https://example.com/training.png">
</body></html>"""
        result = parse_email(raw)
        self.assertIn("Training & example", result.body_text)
        self.assertIn("Example link", result.body_text)
        self.assertNotIn("not readable content", result.body_text)
        self.assertNotIn("Hidden", result.body_text)
        self.assertIn("https://example.net/", result.raw_html_parts[0])

    def test_plain_text_preferred_in_multipart_alternative(self):
        msg = EmailMessage()
        msg["From"] = "training@example.com"
        msg["Subject"] = "Alternative"
        msg.set_content("Plain version")
        msg.add_alternative("<p>HTML version</p>", subtype="html")
        result = parse_email(msg.as_bytes())
        self.assertEqual(result.body_text, "Plain version")
        self.assertEqual(result.html_text, "HTML version")

    def test_attachment_metadata_only(self):
        msg = EmailMessage()
        msg["From"] = "training@example.com"
        msg["Subject"] = "Attachment inventory"
        msg.set_content("Training body")
        msg.add_attachment(b"synthetic payload must not appear", maintype="application", subtype="octet-stream", filename="sample.bin")
        result = parse_email(msg.as_bytes())
        self.assertEqual(len(result.attachments), 1)
        self.assertEqual(result.attachments[0].filename, "sample.bin")
        self.assertEqual(result.attachments[0].content_type, "application/octet-stream")
        self.assertIsNone(result.attachments[0].declared_size)
        self.assertNotIn("synthetic payload", result.body_text)

    def test_declared_attachment_size_unverified(self):
        raw = """From: training@example.com
Subject: Metadata
Content-Type: multipart/mixed; boundary="sample"

--sample
Content-Type: text/plain

Body
--sample
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="demo.bin"; size=42

fictional data
--sample--"""
        result = parse_email(raw)
        self.assertEqual(result.attachments[0].declared_size, 42)

    def test_attached_message_not_treated_as_body(self):
        msg = EmailMessage()
        msg["From"] = "training@example.com"
        msg["Subject"] = "Parent"
        msg.set_content("Parent message")
        attached = EmailMessage()
        attached["Subject"] = "Child"
        attached.set_content("Child message must not be inspected")
        msg.add_attachment(attached)
        result = parse_email(msg.as_bytes())
        self.assertEqual(result.body_text, "Parent message")
        self.assertEqual(result.attachments[0].content_type, "message/rfc822")

    def test_mime_part_cap(self):
        msg = EmailMessage()
        msg["From"] = "training@example.com"
        msg["Subject"] = "Many parts"
        msg.set_content("Main body")
        for index in range(MAX_MIME_PARTS + 5):
            msg.add_attachment(b"test", maintype="application", subtype="octet-stream", filename=f"sample-{index}.bin")
        result = parse_email(msg.as_bytes())
        self.assertEqual(result.inspected_parts, MAX_MIME_PARTS)
        self.assertIn(f"MIME inspection stopped after {MAX_MIME_PARTS} parts.", result.warnings)

    def test_malformed_input_returns_warnings(self):
        result = parse_email(b"not a proper header\n\nFictional content\xff")
        self.assertTrue(result.warnings)

    def test_unknown_charset_does_not_crash(self):
        raw = b"From: training@example.com\nSubject: Test\nContent-Type: text/plain; charset=no-such-charset\n\nHello"
        result = parse_email(raw)
        self.assertIn("Hello", result.body_text)
        self.assertTrue(any("decode" in warning for warning in result.warnings))

    def test_file_input_size_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "oversize.eml"
            path.write_bytes(b"x" * (MAX_INPUT_BYTES + 5))
            with self.assertRaises(EmailInputError):
                parse_email_file(path)

    def test_missing_file_safe_error(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(EmailInputError, "could not be read"):
                parse_email_file(Path(folder) / "missing.eml")

    def test_duplicate_sender_header_is_preserved_and_warned(self):
        raw = "From: first@example.com\nFrom: second@example.net\nSubject: Test\n\nSample"
        result = parse_email(raw)
        self.assertEqual(len(result.headers["From"]), 2)
        self.assertIn("Multiple From headers; review all values.", result.warnings)


if __name__ == "__main__":
    unittest.main()
