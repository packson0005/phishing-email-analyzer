# Phishing Email Analyzer

A proposed local, defensive cybersecurity project for analyzing suspicious emails using Python and an explainable rule engine.

## Project status

Phase 3 complete: offline email parser, six explainable detection rules, URL inspection, and 48 passing regression tests. Dashboard and reporting come next.

- [Product Requirements Document](docs/PRD.md)
- [Guided Implementation Roadmap](docs/ROADMAP.md)
- [Phase 1 beginner learning guide](docs/PHASE_1_GUIDE.md)
- [Phase 2 beginner learning guide](docs/PHASE_2_GUIDE.md)
- [Phase 3 beginner learning guide](docs/PHASE_3_GUIDE.md)

## Initial folder structure

```text
phishing-email-analyzer/
├── README.md
├── .gitignore
├── pyproject.toml
├── .venv/                  # local Python environment; ignored by Git
├── docs/
│   ├── PRD.md
│   ├── ROADMAP.md
│   ├── PHASE_1_GUIDE.md
│   ├── PHASE_2_GUIDE.md
│   └── PHASE_3_GUIDE.md
├── src/
│   └── phishing_analyzer/   # parser, rule configuration and detection engine
├── tests/                  # parser and detection regression tests
├── scripts/                # parser and detection demos
├── samples/                # synthetic .eml fixtures only
└── reports/                # sanitized sample investigations (planned)
```

Planned additions include app.py (Streamlit) and a sanitized report exporter.

## Current milestone

Milestone 3 is complete. Next: Milestone 4 — create a local analyst dashboard.

## Safety

Only inspect messages you are authorized to review. The planned analyzer will not visit URLs, execute attachments, send messages, or upload content to external services. Treat results as triage indicators rather than definitive phishing classifications.

## Run locally

From the project directory, create an environment if needed, then run the
synthetic demonstration and offline tests:

```bash
python3 -m venv .venv
source .venv/bin/activate
PYTHONPATH=src python scripts/demo_detection.py
PYTHONPATH=src python -m unittest discover -s tests -v
```

No third-party dependencies are needed through Phase 3. The current parser
accepts raw bytes, raw email text, or a local file through its explicit API.
It is not a phishing verdict or a production security sandbox.

## Example triage results

The three fictional samples score 0, 15 and 100 using six transparent rules. The score is a heuristic review priority, not a probability or a definitive phishing verdict. No URL is opened or fetched during analysis.
