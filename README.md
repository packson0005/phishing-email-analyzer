# Phishing Email Analyzer

A local, defensive cybersecurity project for analyzing suspicious emails using Python and an explainable rule engine.

## Project status

Phase 4 complete: offline email parser, six explainable detection rules, interactive local dashboard, and 61 passing automated tests. Sanitized reporting comes next.

- [Product Requirements Document](docs/PRD.md)
- [Guided Implementation Roadmap](docs/ROADMAP.md)
- [Phase 1 beginner learning guide](docs/PHASE_1_GUIDE.md)
- [Phase 2 beginner learning guide](docs/PHASE_2_GUIDE.md)
- [Phase 3 beginner learning guide](docs/PHASE_3_GUIDE.md)
- [Phase 4 interactive demo and beginner learning guide](docs/PHASE_4_GUIDE.md)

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
│   └── PHASE_4_GUIDE.md
├── src/
│   └── phishing_analyzer/   # parser, rule configuration and detection engine
├── tests/                  # parser, detector and dashboard tests
├── scripts/                # parser and detection demos
├── samples/                # synthetic .eml fixtures only
└── reports/                # sanitized sample investigations (planned)
```

Planned addition: a sanitized report exporter.

## Current milestone

Milestone 4 is complete. Next: Milestone 5 — sanitized reports and validation.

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

The service is local-only by default. See the [Phase 4 guide](docs/PHASE_4_GUIDE.md) for a guided demonstration, setup details, and safety limits.

To run the console demo and tests:

```bash
PYTHONPATH=src python scripts/demo_detection.py
PYTHONPATH=src python -m unittest discover -s tests -v
```

The parser and rules use only Python's standard library; install Streamlit to run all 61 tests (otherwise the six UI tests are skipped). The tool is not a phishing verdict or production security sandbox.

## Example triage results

The three fictional samples score 0, 15 and 100 using six transparent rules. The score is a heuristic review priority, not a probability or a definitive phishing verdict. No URL is opened or fetched during analysis.
