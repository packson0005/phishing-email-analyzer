# Phishing Email Analyzer

**Local, explainable email triage with Python and Streamlit.**

A defensive cybersecurity portfolio project that helps a learner or analyst inspect authorized email without visiting suspicious destinations, rendering message HTML, or opening attachment payloads. The application displays evidence, calculates a transparent review-priority score, and exports a sanitized investigation summary.

**MVP complete — Phase 6.** Six rules, three fictional demonstration emails, a local dashboard, Markdown/JSON reports, and 75 automated regression tests (73 at Phase 6 plus two public-demo tests). This is an educational decision-support prototype, not a production phishing detector.

## See it work

**[Open the live portfolio demo](https://phishing-email-analyzer-demo.streamlit.app/)** — fictional samples only.

Choose a fictional email, select **Analyze email**, and compare the review priority and evidence.

| Fictional sample | Observed score | Indicators | Interpretation |
| --- | ---: | ---: | --- |
| Routine email | 0/100 | 0 | Few observed indicators; not proof of safety |
| Sender mismatch | 15/100 | 1 | Different claimed From and Reply-To domains; verify independently |
| Combined warning signs | 100/100 | 6 | Elevated review priority; manually investigate |

![Actual combined-warning sample triage: 100/100, six indicators, one link, one attachment](docs/screenshots/combined-triage.jpg)

More actual dashboard captures: [routine email](docs/screenshots/routine-triage.jpg) and [sanitized report preview](docs/screenshots/sanitized-report.jpg). All use fabricated examples.

## Run locally

In a terminal, from the repository folder:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
PYTHONPATH=src python -m streamlit run app.py --server.port 8506
```

Open **http://127.0.0.1:8506/**. Keep the terminal running. Select **Fictional sample**, choose one of the three examples and click **Analyze email**. The dashboard also accepts authorized raw email text or an .eml file up to 2 MiB. Stop the server with Ctrl+C in its terminal. Restart it after code updates; refresh the browser. If the port is occupied, select another free local port and open the printed URL.

The repository pins Streamlit 1.58.0. Initial dependency installation requires package access; analysis itself uses no external lookup. The parser and rule engine use Python standard-library modules. Streamlit is needed only for the dashboard and ten UI tests. Tested in the development environment using Python 3.14.4; project metadata declares Python 3.11+.

## Hosting

- **Public portfolio demo:** [Live on Streamlit Community Cloud](https://phishing-email-analyzer-demo.streamlit.app/) using `demo/streamlit_app.py` (fictional samples only; no uploaded or pasted messages).
- **Personal analyzer:** use `app.py` on localhost or over authenticated private network access. Do not expose it publicly.
- [Hosting guide](docs/HOSTING_GUIDE.md) — deployment instructions, private access plan, and verification checklist.

## How it works

```mermaid
flowchart LR
    A[Authorized email or fictional fixture] --> B[Validate and parse MIME]
    B --> C[Extract headers, text, links and attachment metadata]
    C --> D[Six deterministic rules]
    D --> E[Score, evidence and limitations]
    E --> F[Local Streamlit dashboard]
    F --> G[Allowlisted Markdown or JSON report]
```

| Rule | Points |
| --- | ---: |
| Claimed From and Reply-To domains differ | 15 |
| Visible link domain differs from actual destination | 30 |
| IP-literal or ambiguous web host | 20 |
| Explicit HTTP link | 5 |
| Potentially urgent or unusual request | 10 |
| Selected potentially risky attachment extension | 20 |

Each rule scores at most once per message. Sum observed weights; cap at 100. Scores 0–24 mean few observed indicators, 25–49 recommend review, and 50–100 indicate elevated review priority. Insufficient information or configured inspection limitations are surfaced instead of implying full coverage. A score is neither a probability nor a malware verdict.

## Investigation workflow and privacy

Inspect **Indicators**, **Headers**, **Links**, **Attachments**, and **Readable text**. A local evidence view can contain private values, so do not publish screenshots of real messages. Headers are claims, not independently verified authentication. Extracted URLs are displayed as inert/defanged text; no DNS lookup or link retrieval is performed. Attachment inventory is declared metadata only. The configured limits include 2 MiB input, 100 inspected MIME parts, 500 link records, and bounded display fields.

Select **Sanitized investigation report** to preview or download Markdown for a human reviewer or JSON for structured processing. The exporter includes approved rule IDs, canonical descriptions, counts, scores, coverage and fixed next steps. It omits raw or defanged URLs, domains, addresses, body, subject, file details, raw evidence/warnings, dates and unique identifiers. Counts and patterns can still be identifying: review before sharing. Only inspect authorized material; clear the local session when finished.

- [Example Markdown report](reports/sanitized-example.md)
- [Example JSON report](reports/sanitized-example.json)

## Verification

```bash
PYTHONPATH=src python scripts/demo_detection.py
PYTHONPATH=src python scripts/demo_report.py --sample combined --format markdown
PYTHONPATH=src python scripts/demo_report.py --sample combined --format json
PYTHONPATH=src python -m unittest discover -s tests -v
```

The 75-test suite covers parsing, rules, thresholds, edge cases, dashboard integration and privacy-preserving export. With Streamlit absent, ten UI tests skip. Phase 5 browser downloads matched the generated example reports byte for byte. Three synthetic samples establish expected behavior, not real-world precision, recall or accuracy. No independent delivery authentication, reputation lookup, attachment malware analysis, real mailbox access or machine learning is implemented.

## Repository map

```text
phishing-email-analyzer/
├── app.py                  # Streamlit dashboard
├── requirements.txt        # pinned dashboard dependency
├── pyproject.toml          # project metadata
├── .streamlit/config.toml  # local-only, telemetry disabled
├── src/phishing_analyzer/
│   ├── parser.py           # MIME, headers, body and attachment metadata
│   ├── detection.py        # links, indicators and scoring
│   ├── rule_config.py      # rule IDs, weights, versions and limits
│   ├── dashboard.py        # bounded display-ready result
│   └── report.py           # sanitized, allowlisted exports
├── samples/                # fictional .eml fixtures
├── scripts/                # repeatable command-line demonstrations
├── tests/                  # automated regression tests
├── reports/                # fictional sanitized exports
└── docs/                   # PRD, roadmap, learning guides and screenshots
```

## Portfolio documentation

- [Technical case study](docs/TECHNICAL_CASE_STUDY.md) — architecture, requirements, trade-offs and validation.
- [Phase 6 guided demonstration](docs/PHASE_6_GUIDE.md) — step-by-step learner walkthrough.
- [Portfolio and interview guide](docs/PORTFOLIO_INTERVIEW_GUIDE.md) — résumé wording and interview practice.
- [Original PRD](docs/PRD.md) — preserved project requirements and proposed scope.
- [Implementation roadmap](docs/ROADMAP.md) — milestones and session history.
- Learning guides: [1 — Environment](docs/PHASE_1_GUIDE.md), [2 — Parser](docs/PHASE_2_GUIDE.md), [3 — Rules](docs/PHASE_3_GUIDE.md), [4 — Dashboard](docs/PHASE_4_GUIDE.md), [5 — Reports](docs/PHASE_5_GUIDE.md), [6 — Portfolio](docs/PHASE_6_GUIDE.md).

This project was built as a guided learning exercise. The technical portfolio is ready for review; the learner should independently rehearse the demo and explanations before presenting it.
