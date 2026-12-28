"""Offline tests for the dashboard's safe presentation adapter."""
from email.message import EmailMessage
from pathlib import Path
import unittest

from phishing_analyzer.dashboard import (
    BODY_PREVIEW_LIMIT, HEADER_VALUE_LIMIT, HEADER_VALUES_PER_NAME,
    build_dashboard_view, safe_text,
)
from phishing_analyzer.parser import EmailInputError, MAX_INPUT_BYTES

ROOT = Path(__file__).resolve().parents[1]


class DashboardViewTests(unittest.TestCase):
    def test_fictional_sample_scores_and_point_totals(self):
        for name, score, findings in (
            ("normal_example.eml", 0, 0),
            ("review_example.eml", 15, 1),
            ("combined_example.eml", 100, 6),
        ):
            with self.subTest(name=name):
                view = build_dashboard_view((ROOT / "samples" / name).read_bytes())
                self.assertEqual(view.score, score)
                self.assertEqual(len(view.findings), findings)
                self.assertEqual(min(100, sum(item.weight for item in view.findings)), score)

    def test_defanged_links_and_attachment_metadata(self):
        view = build_dashboard_view((ROOT / "samples/combined_example.eml").read_bytes())
        self.assertEqual(view.sender_domains, ("example[.]com",))
        self.assertEqual(view.reply_to_domains, ("example[.]net",))
        self.assertEqual(view.links[0].destination, "hxxp[:]//192[.]0[.]2[.]10/")
        self.assertEqual(view.links[0].visible_host, "example[.]com")
        self.assertIn("Visible destination mismatch", view.links[0].indicators)
        self.assertEqual(view.attachments[0].filename, "training.ps1")
        self.assertFalse(hasattr(view, "raw_html_parts"))

    def test_inert_html_and_body_preview(self):
        message = EmailMessage()
        message["From"] = "training@example.com"
        message.set_content('<p>Visible text</p><script>doNotRun()</script><img src="https://example.net/">', subtype="html")
        view = build_dashboard_view(message.as_bytes())
        self.assertIn("Visible text", view.body_preview)
        self.assertNotIn("<script>", view.body_preview)
        self.assertNotIn("doNotRun", view.body_preview)
        self.assertNotIn("img src", view.body_preview)

    def test_body_preview_is_bounded(self):
        message = EmailMessage()
        message["From"] = "training@example.com"
        message.set_content("a" * (BODY_PREVIEW_LIMIT + 100))
        view = build_dashboard_view(message.as_bytes())
        self.assertTrue(view.body_truncated)
        self.assertEqual(view.body_preview, "a" * BODY_PREVIEW_LIMIT + " … [truncated]")

    def test_display_controls_are_visible(self):
        self.assertEqual(safe_text("abc\u202edef\x00"), "abc\\u202edef\\u0000")
        self.assertEqual(safe_text("abcdef", 3), "abc … [truncated]")

    def test_header_value_and_duplicate_limits(self):
        raw = ("From: training@example.com\nSubject: " + "x" * (HEADER_VALUE_LIMIT + 100)
               + "\n" + "Received: fictional hop\n" * (HEADER_VALUES_PER_NAME + 2)
               + "\nExample.")
        view = build_dashboard_view(raw)
        subject = next(row.value for row in view.headers if row.name == "Subject")
        self.assertTrue(subject.endswith("[truncated]"))
        self.assertEqual(len([row for row in view.headers if row.name == "Received"]), HEADER_VALUES_PER_NAME)
        self.assertTrue(any("shortened" in warning for warning in view.warnings))

    def test_invalid_or_oversized_input(self):
        for raw in (b"", "  ", b"x" * (MAX_INPUT_BYTES + 1)):
            with self.subTest(length=len(raw)), self.assertRaises(EmailInputError):
                build_dashboard_view(raw)
