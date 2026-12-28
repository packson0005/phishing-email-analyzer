# Phishing Email Analyzer

A local, defensive cybersecurity project for analyzing suspicious emails using Python and an explainable rule engine.

## Project status

Phase 5 complete: offline parser, six explainable detection rules, local dashboard, sanitized Markdown and JSON reports, and 73 passing automated tests. Portfolio packaging comes next.

- [Product Requirements Document](docs/PRD.md)
- [Guided Implementation Roadmap](docs/ROADMAP.md)
- [Phase 1 beginner learning guide](docs/PHASE_1_GUIDE.md)
- [Phase 2 beginner learning guide](docs/PHASE_2_GUIDE.md)
- [Phase 3 beginner learning guide](docs/PHASE_3_GUIDE.md)
- [Phase 4 interactive demo and beginner learning guide](docs/PHASE_4_GUIDE.md)
- [Phase 5 sanitized reporting and validation guide](docs/PHASE_5_GUIDE.md)

## Folder structure

```text
phishing-email-analyzer/
├── README.md
├── .gitignore
├── pyproject.toml
├── requirements.txt       # pinned dashboard dependency
├── app.py                 # interactive Streamlit dashboard
├── .streamlit/config.toml # local configuration
├── .venv/                  # local Python environment; ignored by Git
├── docs/
│   ├── PRD.md
│   ├── ROADMAP.md
│   ├── PHASE_1_GUIDE.md
│   ├── PHASE_2_GUIDE.md
│   ├── PHASE_3_GUIDE.md
│   ├── PHASE_4_GUIDE.md
│   └── PHASE_5_GUIDE.md
├── src/
│   └── phishing_analyzer/   # parser, rules, dashboard adapter and report exporter
├── tests/                  # parser, detector, dashboard and privacy tests
├── scripts/                # parser, detection and report demos
├── samples/                # synthetic .eml fixtures only
└── reports/                # sanitized fictional Markdown/JSON examples
```

## Current milestone

Milestone 5 is complete. Next: Milestone 6 — portfolio packaging and technical case study.

## Safety

Only inspect messages you are authorized to review. The analyzer does not visit URLs, execute attachments, send messages, or upload content to external services. Treat results as triage indicators rather than definitive phishing classifications.

## Run locally

From the project directory, create an environment if needed, then run the
synthetic demonstration and offline tests:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
PYTHONPATH=src python -m streamlit run app.py --server.port 8506
```

Open **http://127.0.0.1:8506/**. Choose a fictional sample, click **Analyze email**, and inspect the score and evidence tabs. Try Routine email (0), Sender mismatch (15), and Combined warning signs (100). You may also paste raw email or upload an authorized .eml file up to 2 MiB.

The service is local-only by default. After an update, restart the local server and refresh the browser. See the [Phase 4 guide](docs/PHASE_4_GUIDE.md) for setup and [Phase 5 guide](docs/PHASE_5_GUIDE.md) for the reporting walkthrough.

To run the console demo and tests:

```bash
PYTHONPATH=src python scripts/demo_detection.py
PYTHONPATH=src python scripts/demo_report.py --sample combined --format markdown
PYTHONPATH=src python -m unittest discover -s tests -v
```

The parser and rules use only Python's standard library; install Streamlit to run all 73 tests (otherwise the eight UI tests are skipped). The tool is not a phishing verdict or production security sandbox.

## Example triage results

The three fictional samples score 0, 15 and 100 using six transparent rules. The score is a heuristic review priority, not a probability or a definitive phishing verdict. No URL is opened or fetched during analysis.

## Sanitized report exports

After analysis, scroll to **Sanitized investigation report**, preview the
report, and download Markdown (human-readable) or JSON (structured data).

The exporter explicitly allowlists rule IDs, canonical descriptions, score,
observed counts, coverage and fixed recommendations. It does not copy raw
or defanged URLs, domains, addresses, subjects, body text, filenames, raw
warnings or evidence. It deliberately omits timestamps and unique email
fingerprints. The exported summary is not guaranteed anonymous; review
before sharing and use fictional examples in the portfolio.

Examples generated from the combined-warning fixture:
- [sanitized-example.md](reports/sanitized-example.md)
- [sanitized-example.json](reports/sanitized-example.json)

Live download verification: both formats matched the CLI-generated examples
byte for byte. See the Phase 5 guide for the validation scope and limitations.
