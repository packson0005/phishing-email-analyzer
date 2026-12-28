# Phase 2: Build the email parser

**Status:** Complete — 18 automated tests passed with Python 3.14.4.

## 1. What is a parser?

Think of a puzzle box filled with different pieces. A parser opens the box
and organizes the pieces into separate piles.

Our parser organizes an email into:

- Headers — who it claims sent the message, the reply address, the subject, etc.
- Body — what the message says.
- HTML text — readable words pulled out of formatted email without displaying or executing HTML.
- Attachments — only a list of names, declared types and declared sizes when available.
- Warnings — missing information, format problems or analysis limits.

It does **not** decide whether the email is phishing yet. That is Phase 3.

## 2. Where the code lives

```text
src/phishing_analyzer/parser.py   # reusable parser
src/phishing_analyzer/__init__.py # makes its functions easy to import
tests/test_parser.py             # automated checks
scripts/demo_parser.py           # demonstration with our two fictional emails
```

## 3. Our first building block: a data class

A regular email is a big bundle of information. A data class is a labeled
container that stores the separate pieces.

For example, our `AttachmentInfo` container has:

```python
@dataclass(frozen=True)
class AttachmentInfo:
    filename: str | None
    content_type: str
    declared_size: int | None = None
```

- `@dataclass` gives Python the instructions for making a simple data container.
- `frozen=True` prevents its normal fields from being reassigned after creation.
- `str` means text.
- `int` means a whole number.
- `None` means we do not have that information.
- The type and size come from the message's declarations; they are not verified
  claims about the attachment itself.

## 4. How the parser reads an email

```python
message = BytesParser(policy=policy.default).parsebytes(data)
```

This asks Python's built-in email tool to turn the saved bytes into an email
object rather than one giant string. We can then ask for particular headers,
walk its MIME sections, and read text body parts.

### Headers: the envelope

We look up From, Reply-To, To, Subject, Date, Message-ID, Received and
Authentication-Results where present. We preserve repeated header values.
Missing or repeated important headers generate format warnings.

**Important:** the From field is what the email claims. Authentication-Results
and Received headers from an untrusted message are not independently verified.

### MIME: compartments inside the box

MIME is a way to organize an email into parts. An email can have a plain-text
part, a styled HTML part, pictures or attachments. The parser walks through
these compartments and sorts them.

We prefer the plain-text body when there is one. For HTML-only messages, Python
collects text without turning the HTML into a live web page. We keep any raw
HTML as inert internal data for the next phase's link analysis.

### Attachments: labels, not contents

The parser lists the filename and declared content type. If a size is
declared, we record it separately as unverified metadata. It never reads the
decoded contents of an attachment or inspects an attached email's body.

## 5. Safety limits

Imagine someone hands our detective a very large box. Rather than trying to
inspect unlimited material, we set limits:

- A maximum raw email size of 2 MiB (2,097,152 bytes).
- At most 100 MIME parts processed by our inspection walk.
- Controlled input errors for empty, oversized or unreadable files.
- Warnings if parts cannot be decoded normally or if inspection is truncated.

These are application-level limits, not a proof that arbitrary hostile email
is risk-free. Python parses the bounded message before our part walk. The
app will need more validation before production use.

No links are opened, attachments written to disk, messages sent, or external
services called during analysis.

## 6. Run the demo yourself

From the project directory, activate the same toolbox (virtual environment):

```bash
source .venv/bin/activate
PYTHONPATH=src python scripts/demo_parser.py
```

`PYTHONPATH=src` tells Python to look inside the src folder for our own code.

You should see both sample emails with their From, Reply-To, Subject and
body text. The review sample has a From address at example.com and a Reply-To
address at example.net. We have not assigned a risk score yet.

## 7. Testing: check our work

A test is a small question we ask the computer with a known right answer.

```python
result = parse_email_file(ROOT / "samples" / "normal_example.eml")
self.assertEqual(result.header("Subject"), "Project meeting reminder")
```

Python compares what our parser gave us with what we expected. If they are
different, the test fails. We can fix the problem before moving forward.

Run the tests:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

We used the built-in unittest library rather than installing pytest because we do not need third-party dependencies for this phase. This keeps
the project functional offline. A later phase can use pytest once compatible
dependencies have been verified.

Verified result: **18 tests passed**, covering the two synthetic samples,
headers, malformed and oversized inputs, plain and HTML bodies, attachment
metadata, nested messages and MIME limits.

## 8. Phase 2 practice question

If an email has an attachment called sample.bin, should our parser open or
run it to find out what it does?

Answer after thinking about it: No. The parser should collect metadata and
show it for further review. Executing an unknown attachment is outside this
project's safety scope.

## Next: Phase 3

Now that our detective can organize the clues, we will teach it to recognize
specific warning signs and explain how the risk score is calculated.
