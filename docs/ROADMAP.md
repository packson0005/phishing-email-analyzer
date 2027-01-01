# Guided implementation roadmap

Work one milestone at a time: explain the concept, show the small change, let the learner try it, verify the result, and record what was learned. Do not move forward automatically if a foundation is not understood or tests fail.

| Milestone | Build work | Learning outcome | Completion check |
| --- | --- | --- | --- |
| 0 — Requirements | Review PRD, scope, architecture and safety | Understand what problem the analyzer solves and what it cannot prove | User approves or revises the MVP |
| 1 — Environment and sample inputs | Check Python, create isolated virtual environment, create project metadata and short synthetic .eml fixtures | Understand Python environments and basic email structure | Project imports cleanly; sample messages available |
| 2 — Email parser | Implement a parser with structured result, input limits and tests | Understand RFC-style headers, MIME and body extraction | Tests extract expected headers and handle malformed input |
| 3 — Detection and scoring | Implement header, URL, content and metadata rules; combine into a deterministic score | Understand indicator-based triage, false positives and scoring | Rule tests pass; score explanation matches fixture evidence |
| 4 — Local dashboard | Connect parser and rules to Streamlit; display results safely | Understand UI-to-engine integration and analyst workflow | Synthetic messages can be analyzed locally without activating content |
| 5 — Reports and validation | Add sanitized export, run integration tests, test edge cases | Understand incident documentation and safe data handling | Sanitized report and repeatable tests pass |
| 6 — Portfolio packaging | README, screenshots, technical case study, limitations, demonstration | Explain the project to a technical interviewer | Portfolio review checklist complete |

## Session log

- Session 1: PRD, roadmap, directory structure created. No application code implemented.
- Session 2: Environment setup complete. Created and verified .venv (Python 3.14.4), pyproject.toml, package skeleton, two synthetic fixtures and the beginner example reader. No third-party dependencies installed. See [Phase 1 learning guide](PHASE_1_GUIDE.md).
- Session 3: Phase 2 reusable parser completed; 18 offline tests passed. Added [Phase 2 beginner learning guide](PHASE_2_GUIDE.md) and a synthetic sample demo.
- Session 4: Phase 3 detection and scoring complete; 48 offline tests passed. Added [Phase 3 beginner learning guide](PHASE_3_GUIDE.md), rule configuration, and detection demo.
- Session 5: Phase 4 local dashboard completed and demonstrated live with the fictional routine and combined-warning samples. 61 automated tests passed. Added [Phase 4 interactive demo and beginner guide](PHASE_4_GUIDE.md).
- Session 6: Phase 5 sanitized Markdown/JSON reporting completed. Both live browser downloads matched the generated synthetic reports byte for byte; 73 automated tests passed, including privacy and incomplete-coverage checks. See the [Phase 5 reporting guide](PHASE_5_GUIDE.md).
- Session 7: Phase 6 portfolio package completed: recruiter-facing README, technical case study, actual fictional dashboard screenshots, sanitized example reports, Phase 6 learning guide and interview practice guide. Reran 73 automated tests.
- Build milestone: MVP complete. Remaining learner task: independently reproduce the demo and explain the parser, rules, score and limitations. See [Phase 6 guide](PHASE_6_GUIDE.md) and [interview guide](PORTFOLIO_INTERVIEW_GUIDE.md).

## Hosting extension

- January 1, 2027: added a separate fictional-only public demo entrypoint and two regression tests. Full-input analysis remains local or intended for protected private-network access. 75 automated tests pass in the development environment. See [hosting guide](HOSTING_GUIDE.md). Public cloud deployment completed January 1, 2027: [live fictional-only demo](https://phishing-email-analyzer-demo.streamlit.app/). All three expected scores and the combined report preview were verified in the live browser. Private remote access is still pending.

## Milestone 1 preparation

Before installing anything, check Python locally:

```bash
python3 --version
```

We will then explain what a virtual environment is, create one inside this repository, and build our first synthetic email. No real mailbox access is required.
