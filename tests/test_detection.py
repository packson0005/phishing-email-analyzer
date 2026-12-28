"""Deterministic rule tests using only fictional data and reserved domains."""

from email.message import EmailMessage
from pathlib import Path
import unittest

from phishing_analyzer import analyze_email, label_for_score, parse_email, parse_email_file
from phishing_analyzer.rule_config import MAX_LINKS, RULES

ROOT = Path(__file__).resolve().parents[1]


def message(body="Fictional educational example.", sender="training@example.com", reply_to=None):
    msg = EmailMessage()
    msg["From"] = sender
    msg["Subject"] = "Training example"
    if reply_to:
        msg["Reply-To"] = reply_to
    if body is not None:
        msg.set_content(body)
    return msg


def run(msg):
    return analyze_email(parse_email(msg.as_bytes()))


def ids(result):
    return {finding.rule_id for finding in result.findings}


class DetectionTests(unittest.TestCase):
    def test_original_normal_sample(self):
        result = analyze_email(parse_email_file(ROOT / "samples/normal_example.eml"))
        self.assertEqual(result.score, 0)
        self.assertEqual(result.label, "Few observed indicators")
        self.assertEqual(result.findings, ())

    def test_original_review_sample(self):
        result = analyze_email(parse_email_file(ROOT / "samples/review_example.eml"))
        self.assertEqual(result.score, 15)
        self.assertEqual(ids(result), {"domain_mismatch"})

    def test_combined_sample_fixture(self):
        result = analyze_email(parse_email_file(ROOT / "samples/combined_example.eml"))
        self.assertEqual(result.score, 100)
        self.assertEqual(ids(result), set(RULES))

    def test_case_insensitive_domain_and_same_domain_different_mailbox(self):
        result = run(message(sender="Training <person@EXAMPLE.COM>", reply_to="other@example.com"))
        self.assertEqual(result.score, 0)
        self.assertEqual(result.headers.sender_domains, ("example.com",))

    def test_no_reply_to_is_not_a_mismatch(self):
        self.assertNotIn("domain_mismatch", ids(run(message())))

    def test_invalid_reply_to_is_warned_not_mismatch(self):
        msg = message()
        msg["Reply-To"] = "invalid"
        result = run(msg)
        self.assertNotIn("domain_mismatch", ids(result))
        self.assertTrue(any("no interpretable domain" in w.lower() for w in result.warnings))

    def test_plain_https_link_is_not_automatically_flagged(self):
        result = run(message("Fictional URL: https://example.com/path."))
        self.assertEqual(result.score, 0)
        self.assertEqual(result.links[0].hostname, "example.com")
        self.assertEqual(result.links[0].display_url, "hxxps[:]//example[.]com/path")

    def test_http_link_points_once_despite_repetition(self):
        result = run(message("http://example.com http://example.net http://example.com"))
        self.assertEqual(result.score, 5)
        self.assertEqual(ids(result), {"http_link"})
        self.assertEqual(len(result.links), 2)

    def test_www_literal_has_unknown_scheme(self):
        result = run(message("Reference: www.example.com"))
        self.assertEqual(result.links[0].hostname, "www.example.com")
        self.assertEqual(result.score, 0)

    def test_ip_literal_url(self):
        result = run(message("Example network address: https://192.0.2.10/path"))
        self.assertEqual(result.score, 20)
        self.assertTrue(result.links[0].is_ip)

    def test_ipv6_literal_url(self):
        result = run(message("Reference: https://[2001:db8::1]"))
        self.assertEqual(result.score, 20)
        self.assertTrue(result.links[0].is_ip)

    def test_ambiguous_authority(self):
        result = run(message("Synthetic URL: https://example.com@example.net/"))
        self.assertEqual(result.score, 20)
        self.assertEqual(result.links[0].hostname, "example.net")

    def test_malformed_web_url(self):
        result = run(message("Reference: https://[bad-address/path"))
        self.assertEqual(result.score, 20)
        self.assertTrue(result.links[0].ambiguous_reasons)

    def test_punycode_host_is_explainable_indicator(self):
        result = run(message("Reference: https://xn--bcher-kva.example/"))
        self.assertEqual(result.score, 20)
        self.assertIn("Internationalized or encoded host", result.links[0].ambiguous_reasons)

    def test_html_visible_literal_mismatch(self):
        msg = message()
        msg.add_alternative('<a href="https://example.net/page">https://example.com/</a>', subtype="html")
        result = run(msg)
        self.assertEqual(result.score, 30)
        self.assertEqual(ids(result), {"link_mismatch"})
        self.assertEqual(result.links[0].visible_hostname, "example.com")

    def test_anchor_display_http_does_not_create_http_destination(self):
        msg = message()
        msg.add_alternative('<a href="https://example.net/">http://example.com/</a>', subtype="html")
        result = run(msg)
        self.assertEqual(result.score, 30)
        self.assertNotIn("http_link", ids(result))

    def test_html_bare_url_outside_anchor(self):
        msg = message()
        msg.add_alternative("<p>http://example.com</p>", subtype="html")
        result = run(msg)
        self.assertEqual(result.score, 5)

    def test_brand_label_not_compared_as_domain(self):
        msg = message()
        msg.add_alternative('<a href="https://example.net">Training Portal</a>', subtype="html")
        self.assertEqual(run(msg).score, 0)

    def test_relative_and_non_web_links_inert(self):
        msg = message()
        msg.add_alternative('<a href="/relative">Local path</a><a href="mailto:training@example.com">Contact</a>', subtype="html")
        result = run(msg)
        self.assertEqual(result.score, 0)
        self.assertEqual(len(result.links), 2)
        self.assertIn("mailto[:]", result.links[1].display_url)

    def test_hidden_script_urls_not_inspected(self):
        msg = message()
        msg.add_alternative('<script>var url="http://192.0.2.10";</script><p>Training</p>', subtype="html")
        result = run(msg)
        self.assertEqual(result.score, 0)
        self.assertEqual(result.links, ())

    def test_urgency_multiple_categories_once(self):
        result = run(message("This training note discusses urgent wording and the phrase provide password."))
        self.assertEqual(result.score, 10)
        self.assertEqual(ids(result), {"unusual_request"})
        self.assertGreaterEqual(len(result.findings[0].evidence), 2)

    def test_risky_extension_only_uses_declared_name_once(self):
        msg = message()
        for filename in ("sample.PS1", "example.exe"):
            msg.add_attachment(b"fictional metadata test; not executable", maintype="application", subtype="octet-stream", filename=filename)
        result = run(msg)
        self.assertEqual(result.score, 20)
        self.assertEqual(ids(result), {"attachment_type"})

    def test_normal_attachment_no_points(self):
        msg = message()
        msg.add_attachment(b"fictional document", maintype="application", subtype="pdf", filename="example.pdf")
        self.assertEqual(run(msg).score, 0)

    def test_combined_rules_reach_100(self):
        msg = message("Fictional lesson about urgent wording.", reply_to="review@example.net")
        msg.add_alternative('<a href="http://192.0.2.10/">https://example.com/</a>', subtype="html")
        msg.add_attachment(b"fictional metadata only", maintype="application", subtype="octet-stream", filename="training.ps1")
        result = run(msg)
        self.assertEqual(result.score, 100)
        self.assertEqual(ids(result), set(RULES))
        self.assertEqual(result.label, "Elevated review priority")
        self.assertEqual(sum(f.weight for f in result.findings), 100)

    def test_empty_context_insufficient(self):
        result = analyze_email(parse_email("This is arbitrary text containing urgent."))
        self.assertIsNone(result.score)
        self.assertEqual(result.label, "Insufficient information")

    def test_header_only_without_observable_content_insufficient(self):
        result = analyze_email(parse_email("From: training@example.com\nSubject: Missing body\n\n"))
        self.assertIsNone(result.score)

    def test_header_only_mismatch_is_observable(self):
        result = analyze_email(parse_email("From: training@example.com\nReply-To: testing@example.net\nSubject: No body\n\n"))
        self.assertEqual(result.score, 15)

    def test_link_limit_warns(self):
        urls = " ".join(f"https://example.com/{n}" for n in range(MAX_LINKS + 1))
        result = run(message(urls))
        self.assertEqual(len(result.links), MAX_LINKS)
        self.assertTrue(result.inspection_limited)
        self.assertTrue(any("stopped after" in w for w in result.warnings))

    def test_scoring_boundaries(self):
        for score, expected in ((None, "Insufficient information"), (0, "Few observed indicators"),
                                (24, "Few observed indicators"), (25, "Review recommended"),
                                (49, "Review recommended"), (50, "Elevated review priority"),
                                (100, "Elevated review priority")):
            with self.subTest(score=score):
                self.assertEqual(label_for_score(score), expected)
        with self.assertRaises(ValueError):
            label_for_score(101)

    def test_repeatable_and_versioned(self):
        msg = message("Reference: http://example.com").as_bytes()
        first = analyze_email(parse_email(msg))
        second = analyze_email(parse_email(msg))
        self.assertEqual(first, second)
        self.assertEqual(first.rule_version, "1.0")


if __name__ == "__main__":
    unittest.main()
