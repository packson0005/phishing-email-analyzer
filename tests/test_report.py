"""Privacy and schema regression checks for sanitized investigation exports."""
from dataclasses import replace
from email.message import EmailMessage
import json
from pathlib import Path
import unittest

from phishing_analyzer.dashboard import build_dashboard_view
from phishing_analyzer.parser import EmailInputError, MAX_INPUT_BYTES
from phishing_analyzer.report import build_sanitized_report, generate_report_files
from phishing_analyzer.rule_config import MAX_LINKS, RULES, RULE_VERSION

ROOT = Path(__file__).resolve().parents[1]


def sample(name="combined"):
    filenames = {"combined": "combined_example.eml", "normal": "normal_example.eml",
                 "review": "review_example.eml"}
    return build_dashboard_view((ROOT / "samples" / filenames[name]).read_bytes())


class SanitizedReportTests(unittest.TestCase):
    def test_all_sample_scores_match_dashboard(self):
        for name, score, count in (("normal", 0, 0), ("review", 15, 1), ("combined", 100, 6)):
            with self.subTest(name=name):
                view = sample(name)
                report = build_sanitized_report(view)
                payload = json.loads(generate_report_files(view).json)
                self.assertEqual(report.score, score)
                self.assertEqual(payload["score"], score)
                self.assertEqual(report.indicator_count, count)
                self.assertEqual(report.review_priority, view.label)
                self.assertEqual(report.rule_version, RULE_VERSION)
                self.assertEqual(report.link_count, len(view.links))
                self.assertEqual(report.attachment_count, len(view.attachments))
                self.assertEqual(report.inspected_mime_parts, view.inspected_parts)

    def test_combined_canonical_rule_ids_weights_and_observations(self):
        report = build_sanitized_report(sample())
        self.assertEqual(tuple(f.rule_id for f in report.findings), tuple(RULES))
        self.assertEqual(report.indicator_points_total, 100)
        for finding in report.findings:
            self.assertEqual(finding.points, RULES[finding.rule_id].weight)
            self.assertEqual(finding.title, RULES[finding.rule_id].title)
            self.assertTrue(finding.observation)
            self.assertTrue(finding.limitation)

    def test_strict_schema_and_no_email_derived_strings(self):
        message = EmailMessage()
        message["From"] = "PrivateSenderSentinel <privateuser@sender-private.example>"
        message["Reply-To"] = "reply-private@reply-private.example"
        message["To"] = "recipient-private@recipient-private.example"
        message["Subject"] = "SubjectSecretSentinel urgent"
        message["Message-ID"] = "<MessageIdPrivateSentinel@example.com>"
        message["Authentication-Results"] = "AuthPrivateSentinel; dkim=pass"
        message["Received"] = "ReceivedPrivateSentinel by internal-private.example"
        message.set_content("BodyPrivateSentinel urgent http://192.0.2.10/PathPrivateSentinel?key=QueryPrivateSentinel")
        message.add_alternative('<a href="https://destination-private.example/HtmlPrivateSentinel">https://visible-private.example/</a>', subtype="html")
        message.add_attachment(b"PayloadSecretSentinel", maintype="application",
                               subtype="private-sentinel", filename="FilenamePrivateSentinel.ps1")
        view = build_dashboard_view(message.as_bytes())
        self.assertTrue(view.findings)
        self.assertIn("BodyPrivateSentinel", view.body_preview)
        self.assertTrue(any("sender-private" in evidence for f in view.findings for evidence in f.evidence))
        # Even unusually worded diagnostics do not become report text.
        view = replace(view, warnings=view.warnings + ("WarningSecretSentinel",))
        files = generate_report_files(view)
        for output in (files.markdown, files.json):
            for token in (
                "PrivateSenderSentinel", "privateuser", "sender-private", "reply-private",
                "recipient-private", "SubjectSecretSentinel", "MessageIdPrivateSentinel",
                "AuthPrivateSentinel", "ReceivedPrivateSentinel", "internal-private",
                "BodyPrivateSentinel", "PathPrivateSentinel", "QueryPrivateSentinel",
                "HtmlPrivateSentinel", "destination-private", "visible-private",
                "FilenamePrivateSentinel", "PayloadSecretSentinel", "private-sentinel",
                "WarningSecretSentinel", "192.0.2.10", "192[.]0[.]2[.]10",
                "http://", "https://", "hxxp[:]//", "hxxps[:]//",
            ):
                self.assertNotIn(token.casefold(), output.casefold(), token)
        payload = json.loads(files.json)
        self.assertEqual(set(payload), {
            "schema_version", "rule_version", "score", "review_priority",
            "indicator_points_total", "indicator_count", "link_count", "attachment_count",
            "inspected_mime_parts", "warning_count", "inspection_limited",
            "findings", "limitations", "recommended_actions", "omitted_fields",
        })
        for finding in payload["findings"]:
            self.assertEqual(set(finding), {"rule_id", "title", "points", "observation", "limitation"})

    def test_invariant_to_replaced_untrusted_display_text(self):
        view = sample()
        modified = replace(view, label="UntrustedLabelSentinel",
            findings=tuple(replace(f, title="TitlePrivateSentinel", weight=999,
                evidence=("EvidencePrivateSentinel",), limitation="LimitationPrivateSentinel")
                for f in view.findings))
        self.assertEqual(generate_report_files(modified), generate_report_files(view))

    def test_report_deterministic(self):
        first = generate_report_files(sample())
        self.assertEqual(first, generate_report_files(sample()))
        self.assertTrue(first.markdown.endswith("\n"))
        self.assertTrue(first.json.endswith("\n"))

    def test_insufficient_information_not_zero(self):
        view = build_dashboard_view("Just text, with no email context.")
        report = build_sanitized_report(view)
        self.assertIsNone(report.score)
        self.assertEqual(report.review_priority, "Insufficient information")
        files = generate_report_files(view)
        self.assertIsNone(json.loads(files.json)["score"])
        self.assertIn("Not scored", files.markdown)
        self.assertIn("Obtain more authorized email context", files.markdown)

    def test_inspection_limits_are_preserved_without_warning_text(self):
        raw = "From: training@example.com\nSubject: Test\n\n" + "\n".join(
            f"https://example.com/{i}" for i in range(MAX_LINKS + 1))
        view = build_dashboard_view(raw)
        self.assertTrue(view.inspection_limited)
        report = build_sanitized_report(view)
        self.assertTrue(report.inspection_limited)
        self.assertEqual(report.link_count, MAX_LINKS)
        self.assertGreater(report.warning_count, 0)
        self.assertIn("Limited; review local coverage warnings", generate_report_files(view).markdown)
        self.assertTrue(any("incomplete inspection" in a for a in report.recommended_actions))

    def test_unknown_duplicate_rules_and_inconsistent_scores_fail_closed(self):
        view = sample()
        candidates = (
            replace(view, findings=(replace(view.findings[0], rule_id="unknown-PrivateSentinel"),)),
            replace(view, findings=view.findings + (view.findings[0],)),
            replace(view, score=1),
            replace(view, score=True),
            replace(view, rule_version="unrecognized"),
            replace(view, inspected_parts=-1),
        )
        for candidate in candidates:
            with self.subTest(candidate=candidate.score), self.assertRaises(ValueError):
                generate_report_files(candidate)

    def test_invalid_email_never_produces_report(self):
        for raw in (b"", "  ", b"x" * (MAX_INPUT_BYTES + 1)):
            with self.subTest(length=len(raw)), self.assertRaises(EmailInputError):
                generate_report_files(build_dashboard_view(raw))

    def test_example_artifacts_match_current_engine(self):
        files = generate_report_files(sample())
        self.assertEqual((ROOT / "reports/sanitized-example.md").read_text(), files.markdown)
        self.assertEqual((ROOT / "reports/sanitized-example.json").read_text(), files.json)
