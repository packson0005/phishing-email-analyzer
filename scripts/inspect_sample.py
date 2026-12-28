"""Learning exercise: inspect one synthetic email using Python's standard library."""

from email import policy
from email.parser import BytesParser
from pathlib import Path

sample_path = Path(__file__).resolve().parents[1] / "samples" / "normal_example.eml"

# Parse the structured email from bytes, without sending or opening anything.
with sample_path.open("rb") as email_file:
    message = BytesParser(policy=policy.default).parse(email_file)

print("From:", message["From"])
print("To:", message["To"])
print("Reply-To:", message["Reply-To"])
print("Subject:", message["Subject"])

# The first sample contains only a plain-text body.
print("\nBody:")
print(message.get_content())
