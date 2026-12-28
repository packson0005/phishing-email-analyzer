# Phase 4 — Your first interactive phishing analyzer

**Completed:** December 28, 2026

## What we built

In Phase 2, Python learned how to open an email and separate its parts. In
Phase 3, it learned to identify warning signs and count points. Phase 4 gives
that same engine a screen and buttons. Think of the dashboard as the front desk
of a security team. It accepts the email, sends it to an investigator (our
Python code), and shows you the findings.

```text
Select a fictional email, upload .eml, or paste raw text
                         |
                         v
              Parser (separates the email)
                         |
                         v
             Detection engine (six rules)
                         |
                         v
              Dashboard (shows the clues)
```

Streamlit is a Python library that turns Python code into a local web interface.
The new dashboard does not change the actual scoring rules.

## Try the live demo

If the server is still running, open http://127.0.0.1:8506/ in your browser.
This address refers to your own computer, not a public website.

1. Select **Fictional sample** as the input source.
2. Pick **Routine email**. Click **Analyze email**. Expected: 0/100,
   no observed indicators. This does NOT prove an email is safe.
3. Pick **Sender mismatch**. Click **Analyze email**. Expected: 15/100,
   with one rule triggered. Look at the From and Reply-To domains under Headers.
4. Pick **Combined warning signs**. Click **Analyze email**. Expected:
   100/100, six indicators, one link and one attachment.
5. Open the Indicators tab. Every rule shows its points and limitations.
6. Open the Links tab. The visible domain and actual destination differ.
   The destination is displayed in deliberately inert form; never click
   or manually convert a suspicious link to a live link.
7. Open Attachments to see only declared metadata; the sample contains no
   executable payload. Under Readable text, select the checkbox to see the
   message's text. Clear when finished.

All three samples are fictional and use reserved example domains/addresses.

### What the 100 score means

| Observed warning sign | Points |
| --- | ---: |
| Sender and reply-to domains differ | 15 |
| Visible link domain differs from actual destination | 30 |
| IP-literal or ambiguous web host | 20 |
| Explicit HTTP link | 5 |
| Potentially urgent or unusual request | 10 |
| Selected potentially risky attachment extension | 20 |
| **Total (capped at 100)** | **100** |

Example: the message claims to come from example.com, but its reply address
uses example.net. This difference alone is just a clue. A message with all six
clues deserves a more careful review. The score is review priority, NOT a
probability, confirmed phishing classification, or malware verdict.

## Try a small exercise yourself

Select **Paste raw email**, paste the following fictional training content, and
click Analyze:

```text
From: Training Team <training@example.com>
Reply-To: Training Team <training@example.net>
Subject: Fictional classroom exercise

This is an educational test.
```

Expected score: 15/100. Change only the Reply-To domain to example.com and
analyze again. The score should return to 0. This demonstrates why the engine
flagged the original email. To test uploading, select **Upload .eml** and
choose a fictional file in the project's samples folder.

## How the implementation works

- `app.py` displays the dashboard, input widgets, result cards and evidence tabs.
- `src/phishing_analyzer/dashboard.py` passes the email to the parser and
  detection engine and turns their output into bounded display fields.
- `src/phishing_analyzer/parser.py` reads the email's headers, body, MIME and
  attachment metadata.
- `src/phishing_analyzer/detection.py` applies the rules. `rule_config.py`
  holds the rule weights and scoring thresholds.
- `requirements.txt` pins the dashboard dependency.
- `.streamlit/config.toml` restricts the server to localhost, sets the
  upload cap to 2 MiB, enables standard CORS/XSRF protection and disables
  Streamlit usage telemetry.
- `tests/test_dashboard.py` and `tests/test_dashboard_ui.py` verify the
  adapter and interactive application.

## Run again later

In Terminal, navigate to the project directory. If you need to set up a fresh
copy, execute these commands (package installation requires internet access):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
PYTHONPATH=src python -m streamlit run app.py --server.port 8506
```

Open http://127.0.0.1:8506/ and leave Terminal running. Press Ctrl+C in that
Terminal to stop the server.

During development on this computer, external package installation was
unavailable. Streamlit 1.58.0 was already installed in the sibling FraudWatch
project's virtual environment. The live demo and full tests used its
interpreter read-only; that project/environment was not changed. Until the
analyzer's own environment has Streamlit, the equivalent command from this
project's directory on this computer is:

```bash
PYTHONPATH=src ../fraudwatch/.venv/bin/python -m streamlit run app.py --server.port 8506
```

A different computer should install its own dependencies using the first
set of commands.

## Verification

Live browser demo: routine training email scored 0/100; combined-warning
email scored 100/100 with six indicators, one link and one attachment;
Indicators and Links tabs were inspected. The full automated suite passed
61 tests: 48 existing parser/detection tests, 7 new adapter tests and
6 new Streamlit interaction tests (including all three sample scores,
upload, paste, error handling, clearing, and opt-in body display).

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Use an interpreter with Streamlit installed for all 61 tests. Without it,
the six UI tests are skipped, but the offline engine tests still run.

## Safe handling and limitations

- Use authorized emails only. Do not post real messages, credentials,
  private records or real attachment data to GitHub or shared reports.
- The app does not fetch links, load external email resources, render
  original HTML, execute attachments or send mail. Link displays are
  defanged; header and body content are inert text.
- Input and results can remain in browser and server session memory; clear
  them on completion. This is not a guarantee of secure erasure. The app
  is a local prototype, not a hardened production or multi-user service.
  The native table interface may allow manual copying/download; this is
  not a sanitized report, so do not share private email tables.
- Rules have false positives and false negatives. Authentication headers
  are claims, not independently verified authentication. Attachment
  filenames do not establish file type or maliciousness.

## Next phase

Phase 5: add a deliberately sanitized investigation report and expand
validation before making a portfolio-ready case study. Practice the demo
and explain why the sender mismatch changes the score before proceeding.
