# Phishing Email Analyzer

A proposed local, defensive cybersecurity project for analyzing suspicious emails using Python and an explainable rule engine.

## Project status

Phase 2 complete: reusable offline email parser with safety limits and 18 passing regression tests. Detection rules, scoring, dashboard and reporting are planned next.

- [Product Requirements Document](docs/PRD.md)
- [Guided Implementation Roadmap](docs/ROADMAP.md)
- [Phase 1 beginner learning guide](docs/PHASE_1_GUIDE.md)
- [Phase 2 beginner learning guide](docs/PHASE_2_GUIDE.md)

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
│   └── PHASE_2_GUIDE.md
├── src/
│   └── phishing_analyzer/   # parser implemented; rules and scoring planned
├── tests/                  # parser regression tests
├── scripts/                # introductory and parser demos
├── samples/                # synthetic .eml fixtures only
└── reports/                # sanitized sample investigations (planned)
```

Planned additions include app.py (Streamlit), dependency versions for later phases, and separate parser, indicator, scoring and report modules.

## Current milestone

Milestone 2 is complete. Next: Milestone 3 — implement the detection rules and explainable risk scoring.

## Safety

Only inspect messages you are authorized to review. The planned analyzer will not visit URLs, execute attachments, send messages, or upload content to external services. Treat results as triage indicators rather than definitive phishing classifications.

## Run locally

From the project directory, create an environment if needed, then run the
synthetic demonstration and offline tests:

```bash
python3 -m venv .venv
source .venv/bin/activate
PYTHONPATH=src python scripts/demo_parser.py
PYTHONPATH=src python -m unittest discover -s tests -v
```

No third-party dependencies are needed through Phase 2. The current parser
accepts raw bytes, raw email text, or a local file through its explicit API.
It is not a phishing verdict or a production security sandbox.
