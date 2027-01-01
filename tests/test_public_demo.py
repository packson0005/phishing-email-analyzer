"""Verify the cloud entrypoint never exposes arbitrary message inputs."""
from pathlib import Path
import unittest

try:
    from streamlit.testing.v1 import AppTest
except ImportError:
    AppTest = None

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(AppTest is not None, "Install requirements.txt to test the dashboard UI.")
class PublicDemoTests(unittest.TestCase):
    def setUp(self):
        self.app = AppTest.from_file(str(ROOT / "demo/streamlit_app.py"), default_timeout=15).run()
        self.assertFalse(self.app.exception)

    def test_public_input_is_fictional_only(self):
        self.assertEqual(self.app.selectbox[0].options, ["Routine email", "Sender mismatch", "Combined warning signs"])
        self.assertFalse(self.app.radio)
        self.assertFalse(self.app.get("file_uploader"))
        self.assertFalse(self.app.text_area)
        self.assertTrue(any("Real email uploads" in item.value for item in self.app.info))

    def test_all_samples_score_and_can_export(self):
        for label, expected in (("Routine email", "0/100"), ("Sender mismatch", "15/100"), ("Combined warning signs", "100/100")):
            with self.subTest(label=label):
                self.app.selectbox[0].set_value(label)
                next(b for b in self.app.button if b.label == "Analyze email").click().run()
                self.assertFalse(self.app.exception)
                self.assertEqual(next(m.value for m in self.app.metric if m.label == "Observed risk score"), expected)
                self.assertEqual(len(self.app.get("download_button")), 2)
                self.assertFalse(self.app.get("file_uploader"))
                self.assertFalse(self.app.text_area)
        next(b for b in self.app.button if b.label == "Clear analysis and input").click().run()
        self.assertFalse(self.app.get("download_button"))
        self.assertFalse(self.app.exception)
