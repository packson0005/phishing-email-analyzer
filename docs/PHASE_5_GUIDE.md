# Phase 5 — Sanitized investigation reports and validation

**Completed:** December 28, 2026

## 1. What did we build?

Think of a cybersecurity analyst as a detective. In Phase 4 our detective
could look at an email and find clues. Now the detective can write a short
report that explains the clues without copying private information from the
email.

```text
Authorized email
       |
       v
Parser -> Detection rules -> Dashboard
                                 |
                                 v
                        Sanitized report builder
                              /       \
                        Markdown       JSON
```

A Markdown file is a simple document for people to read. A JSON file is
organized data other programs can read. Both come from the same safe summary.

## 2. Try it in the live dashboard

1. Start or restart the dashboard on port 8506 if needed. Open
   http://127.0.0.1:8506/.
2. Choose **Fictional sample** then **Combined warning signs**.
3. Click **Analyze email**. Expected: 100/100, six indicators, one observed
   link record, one observed attachment record.
4. Scroll to **Sanitized investigation report**, below the triage summary.
5. Click **Preview sanitized report**. Inspect the score, findings,
   limitations and recommended steps.
6. Click **Download Markdown report** or **Download JSON report**.
   Open the downloaded file in your editor. The file names are fixed:
   phishing-investigation.md and phishing-investigation.json.
7. Compare with the Indicators, Links and Headers tabs. Those local
   investigation tabs may show message-specific values; the reports
   deliberately omit them. Use the report buttons rather than copying the
   local evidence tables when preparing a portfolio.
8. Select **Routine email** and analyze again. The new report should show
   0/100 and zero observed indicators. This does not prove safety.
9. Click **Clear analysis and input**. The report buttons disappear.

### Restart after updating the project

A running Python application may retain old imported modules in memory.
If the Phase 5 report section is absent or says the report is unavailable,
go to the Terminal running the dashboard, press Control+C, then run the
startup command again. Refresh the browser.

On this Mac, Streamlit is installed in the existing FraudWatch environment.
The following command uses that interpreter without modifying its project:

```bash
cd "$HOME/Documents/New project/phishing-email-analyzer"
PYTHONPATH=src ../fraudwatch/.venv/bin/python -m streamlit run app.py --server.port 8506
```

Leave Terminal open while using the dashboard. For a portable installation,
create/activate a project virtual environment, install requirements.txt, and
run PYTHONPATH=src python -m streamlit run app.py --server.port 8506.

## 3. Example investigation

The combined-warning sample uses only fictional identities and reserved
training addresses. Its report has the following summary:

| Field | Result |
| --- | --- |
| Observed risk score | 100/100 |
| Review priority | Elevated review priority |
| Indicators | 6 |
| Link records | 1 |
| Attachment records | 1 |
| MIME parts inspected | 5 |
| Warnings | 0 |
| Rule version | 1.0 |
| Report schema | 1.0 |

| Observed clue | Points |
| --- | ---: |
| Sender and reply-to domains differ | 15 |
| Visible link domain differs from its destination | 30 |
| IP-literal or ambiguous web host | 20 |
| Explicit HTTP link | 5 |
| Potentially urgent or unusual request | 10 |
| Declared attachment extension matched a rule | 20 |
| **Total** | **100** |

The recommendation is to prioritize manual review, verify unexpected
requests through a known independent channel, avoid suspicious links and
attachments, and follow an approved reporting process.

A high score is not a confirmed phishing verdict. A score of zero is not
proof of safety.

## 4. How the code works

- `src/phishing_analyzer/dashboard.py`: preserves each detection rule's
  stable identifier along with the original display data.
- `src/phishing_analyzer/report.py`: constructs an explicitly allowlisted
  summary. It never serializes the dashboard wholesale.
- `app.py`: shows the report preview and the two user-triggered download
  buttons only when a current result exists.
- `scripts/demo_report.py`: prints a report for a built-in fictional sample
  without requiring Streamlit.
- `reports/sanitized-example.md` and `reports/sanitized-example.json`:
  generated synthetic examples checked into source control.
- `tests/test_report.py` and `tests/test_dashboard_ui.py`: verify the
  exporter, privacy boundaries, errors, and button behavior.

### What's an allowlist?

Imagine a school form that asks only for a grade and the number of questions
answered correctly. It does not ask for your home address or password.
Similarly, our report lists exactly which fields can leave the dashboard:

| Included | Omitted |
| --- | --- |
| Score and canonical review priority | Subject, email addresses and all header values |
| Rule identifiers, titles and configured points | Message body, HTML and message-specific evidence |
| General rule observations and limitations | Domains, complete or defanged URLs and link paths |
| Counts and an incomplete-inspection flag | Attachment filenames, declared types and payloads |
| Fixed recommended analyst steps | Uploaded filename and raw warning text |

The exporter derives report descriptions from the trusted rule configuration.
It does not copy a finding's potentially private evidence. Unknown or
duplicate rules and inconsistent scores are rejected. Reports are created
in memory; no file is automatically written to the project directory. The
user triggers a browser download.

Both formats are deterministic for the same analysis and rule version.
No timestamp or unique email fingerprint is added automatically.

## 5. Validate the results

Use the project's standard-library Python environment to run the core suite:

```bash
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v
```

To run all the Streamlit UI tests on this Mac:

```bash
PYTHONPATH=src ../fraudwatch/.venv/bin/python -m unittest discover -s tests -v
```

Verification on December 28, 2026:

- Full suite: **73 passed** (61 prior tests plus 10 report tests and 2 UI tests).
- Without Streamlit: 65 passed, 8 UI tests skipped.
- The synthetic routine, sender mismatch and combined cases retained their
  exact scores (0, 15, 100).
- Synthetic private-value sentinels in header text, addresses, obscured
  link values, subject/body, HTML, attachment names and warnings were absent
  from both report formats.
- Incomplete inspection kept its coverage flag. Insufficient information
  remained unscored (JSON null), not zero. Invalid input did not export.
- A real browser demonstration used a fresh local server, generated the
  combined-warning report, displayed its preview, and downloaded both
  formats. The downloaded files were byte-for-byte identical to the
  synthetic examples generated by the command-line script.
- A small local benchmark ran 100 parser/detector/report iterations per
  fictional file. Median times were approximately 0.56 ms (430-byte routine),
  0.72 ms (497-byte mismatch), and 1.62 ms (991-byte combined). All observed
  iterations were below 5 ms during that run. These are measurements of
  tiny synthetic inputs on this machine, not browser latency or a general
  performance guarantee.

## 6. Check the requirements

The original PRD remains the historical plan. FR-11 (sanitized report export)
is now implemented. FR-01 through FR-10 and FR-12 were implemented in earlier
phases and covered by the core and UI tests; the tool's stated limits still
apply. A production security audit and real-world detection-accuracy
validation are outside this portfolio MVP.

## 7. Your practice exercise

Analyze the Sender mismatch sample, download the Markdown report, and read
the observation and limitation. Find the actual sender and reply-to domains
in the dashboard's Headers tab, then confirm that neither domain appears
in the downloaded report. Explain why it is useful to share the rule
category instead of the private email addresses.

## 8. Limitations and next phase

A sanitized report still reveals counts, flags, and review priority, so it
is not a guarantee of anonymity or approval to share. Never publish real
email samples or private reports in the portfolio; use fictional cases only.
The tool does not independently verify authentication, browse links, inspect
attachment payloads, run malware or deliver incident reports. The local
table interface may offer unsanitized manual copying/download; use care.

Phase 6 will focus on portfolio packaging: a clear project case study,
demo screenshots, the technical walkthrough, and interviewer-facing
documentation.
