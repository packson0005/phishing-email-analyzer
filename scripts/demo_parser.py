"""Demonstrate the Phase 2 parser with the project's synthetic fixtures."""

from pathlib import Path

from phishing_analyzer import parse_email_file

SAMPLES = Path(__file__).resolve().parents[1] / "samples"

for name in ("normal_example.eml", "review_example.eml"):
    result = parse_email_file(SAMPLES / name)
    print(f"\n--- {name} ---")
    print("From:", result.header("From"))
    print("Reply-To:", result.header("Reply-To"))
    print("Subject:", result.header("Subject"))
    print("Readable body:", result.body_text)
    print("Attachments:", len(result.attachments))
    print("MIME parts inspected:", result.inspected_parts)
    print("Format warnings:", len(result.warnings))
