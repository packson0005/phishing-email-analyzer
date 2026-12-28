"""Streamlit app regression tests; require the optional dashboard dependency."""
from pathlib import Path
import unittest

try:
    from streamlit.testing.v1 import AppTest
except ImportError:
    AppTest = None

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(AppTest is not None, "Install requirements.txt to test the dashboard UI.")
class DashboardUITests(unittest.TestCase):
    def setUp(self):
        self.app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=15).run()
        self.assertFalse(self.app.exception)

    def click(self, label):
        next(button for button in self.app.button if button.label == label).click().run()
        self.assertFalse(self.app.exception)

    def score(self):
        return next(metric.value for metric in self.app.metric if metric.label == "Observed risk score")

    def test_all_three_training_samples(self):
        for label, score, indicators in (
            ("Routine email", "0/100", "0"),
            ("Sender mismatch", "15/100", "1"),
            ("Combined warning signs", "100/100", "6"),
        ):
            with self.subTest(label=label):
                self.app.selectbox[0].set_value(label)
                self.click("Analyze email")
                self.assertEqual(self.score(), score)
                self.assertEqual(next(m.value for m in self.app.metric if m.label == "Indicators"), indicators)
        self.assertEqual([tab.label for tab in self.app.tabs], ["Indicators", "Headers", "Links", "Attachments", "Readable text"])
        self.assertEqual(len(self.app.dataframe), 3)

    def test_paste_and_failed_input_clears_result(self):
        self.app.radio[0].set_value("Paste raw email").run()
        self.app.text_area[0].set_value("From: training@example.com\nReply-To: training@example.net\nSubject: Test\n\nFictional example.")
        self.click("Analyze email")
        self.assertEqual(self.score(), "15/100")
        self.app.text_area[0].set_value("")
        self.click("Analyze email")
        self.assertEqual(self.score(), "—")
        self.assertTrue(self.app.error)

    def test_clear_removes_result_and_input(self):
        self.app.radio[0].set_value("Paste raw email").run()
        self.app.text_area[0].set_value("From: training@example.com\n\nExample.")
        self.click("Analyze email")
        self.assertEqual(self.score(), "0/100")
        self.click("Clear analysis and input")
        self.assertEqual(self.score(), "—")
        self.assertEqual(self.app.text_area[0].value, "")
        self.assertFalse(self.app.tabs)

    def test_mode_switch_removes_old_score(self):
        self.click("Analyze email")
        self.assertEqual(self.score(), "0/100")
        self.app.radio[0].set_value("Upload .eml").run()
        self.assertFalse(self.app.exception)
        self.assertEqual(self.score(), "—")
        self.click("Analyze email")
        self.assertTrue(any("Choose an .eml file" in element.value for element in self.app.error))

    def test_upload_fictional_email(self):
        self.app.radio[0].set_value("Upload .eml").run()
        raw = (ROOT / "samples/combined_example.eml").read_bytes()
        self.app.get("file_uploader")[0].upload("combined_example.eml", raw, "message/rfc822")
        self.click("Analyze email")
        self.assertEqual(self.score(), "100/100")
        self.click("Clear analysis and input")
        self.assertEqual(self.score(), "—")

    def test_body_preview_is_opt_in(self):
        self.click("Analyze email")
        self.assertFalse(self.app.checkbox[0].value)
        self.app.checkbox[0].check().run()
        self.assertFalse(self.app.exception)
        self.assertTrue(self.app.code)
        self.app.selectbox[0].set_value("Sender mismatch")
        self.click("Analyze email")
        self.assertFalse(self.app.checkbox[0].value)
