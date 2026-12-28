# Phase 3: Detection engine and risk scoring

**Status:** Complete — all 48 automated tests passed, including the earlier parser tests.

## 1. What did we teach the analyzer?

Imagine our little email detective has six boxes on a checklist. If it sees
a clue, it checks a box and adds some points. It does not call a message
dangerous just because one box is checked.

The Phase 2 parser separates the email into pieces. The Phase 3 detection
engine looks at those pieces. The scoring engine adds the points.

## 2. Our six rules

| Clue | Points | Simple explanation |
| --- | ---: | --- |
| Sender and reply-to domains differ | 15 | The return address is different from the claimed sender's domain. |
| Visible link conflicts with destination | 30 | The written address shows one host, but the actual link points to another. |
| IP address, encoded or ambiguous web host | 20 | The address has an unusual or unclear host representation. |
| Explicit HTTP link | 5 | The link specifies HTTP instead of HTTPS. |
| Potentially urgent or unusual request | 10 | We recognized a small set of language patterns. |
| Selected attachment extension | 20 | The filename ends in an extension that deserves additional review. |

We count each rule **once**, even if the same clue occurs many times. The
weights are the educational defaults from our PRD, not measured accuracy.
We test them with synthetic examples and document their limitations.

## 3. How the code works

### Rule configuration

`src/phishing_analyzer/rule_config.py` is the detective's checklist. It
contains the rule names, weights, explanations, thresholds and rule version.

```python
RULE_VERSION = "1.0"
REVIEW_THRESHOLD = 25
ELEVATED_THRESHOLD = 50
```

These are named numbers. It is easier to change a rule in one place than to
hunt through our whole program for scattered numbers.

### Detection engine

`src/phishing_analyzer/detection.py` inspects the structured `ParsedEmail`
object from the parser. It uses Python's built-in email-address, URL,
IP-address and HTML parsing tools. It matches a few small text patterns with
regular expressions. A regular expression is a search rule for words or
patterns, just like looking for a certain shape in a puzzle.

For example, we check whether the From and Reply-To domain sets differ.
We compare **domains**, not the full email address. Two mailboxes at the same
domain can be different legitimately. Even a different domain is not proof
of phishing.

We examine URLs only as text. HTML anchors are read as strings; no website
is opened, DNS request made, attachment executed or external API contacted.
An HTML link is compared with its literal visible address only when the
visible text itself looks like an address. URLs are defanged for display,
for example hxxps[:]//example[.]com.

### Scoring engine

```python
score = min(100, sum(finding.weight for finding in findings))
```

- `finding.weight` is the points for one clue.
- `sum(...)` adds all of the points.
- `min(100, ...)` prevents the total from exceeding 100.

If we cannot meaningfully inspect the message, we show **Insufficient
information** instead of giving a misleading low score.

| Score | Label |
| --- | --- |
| 0–24 | Few observed indicators |
| 25–49 | Review recommended |
| 50–100 | Elevated review priority |

These numbers are priorities for human review, **not probabilities of
phishing**. An email with 0 points is not necessarily safe.

## 4. Try the demo

From the project folder:

```bash
source .venv/bin/activate
PYTHONPATH=src python scripts/demo_detection.py
```

`PYTHONPATH=src` helps Python find the code we wrote.

Expected results from the three synthetic samples:

| Sample | Score | Interpretation |
| --- | ---: | --- |
| normal_example.eml | 0 | Few observed indicators |
| review_example.eml | 15 | Sender and reply-to mismatch |
| combined_example.eml | 100 | All six educational rules flagged |

The last example is deliberately constructed for local testing. It is not
real email and contains no real login request, executable attachment or live
malicious destination.

## 5. Testing our code

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

The 48 tests check the original parser, domain normalization, URL parsing,
HTML mismatches, duplicate clues, score boundaries, insufficient data and the
500-link inspection cap.

We used only Python's built-in libraries. No new dependencies were installed.

## 6. Important limitations

- These are simple, deterministic rules. Legitimate emails may trigger them
  and dangerous messages may avoid them.
- No domain registration, DNS, reputation or sender authentication is
  independently verified.
- HTML text and literal URL parsing are approximate. An HTML anchor's
  text is distinct from its actual target.
- Analysis is capped at 500 extracted link records and the parser's existing
  size/MIME limits. Incomplete inspection is explicitly warned about.
- Raw email content and link values remain sensitive local data; future
  dashboard and report code must not render unsafe HTML or publish raw email.

## 7. Beginner practice question

An email triggers sender/reply-to mismatch (15) and uses explicit HTTP (5).
What is its score?

Answer after trying: 20/100, with few observed indicators. It still requires
judgment; the score does not demonstrate safety.

## Next: Phase 4 — dashboard

We will turn our parser and detection engine into a visual analyst dashboard
using Streamlit. First we will check whether a compatible version can be
installed in our virtual environment.
