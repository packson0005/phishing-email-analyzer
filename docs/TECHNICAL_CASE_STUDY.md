# Technical case study: Phishing Email Analyzer

- **Project type:** Defensive security / SOC triage portfolio
- **Milestone:** Phase 6, December 31, 2026
- **Data:** Synthetic, fictional email fixtures only
- **Stack:** Python standard library, Streamlit 1.58.0, unittest, Git

## 1. Problem and objective

An analyst reviewing suspicious email needs to inspect claimed sender information, links, requests and attachments without interacting with potentially unsafe content. This prototype turns raw email into structured observations, provides an explainable review-priority score, and produces a privacy-conscious summary for manual investigation. It intentionally does not classify or block mail automatically.

The original [PRD](PRD.md) established twelve functional requirements and a local/offline-first scope. The MVP uses unittest instead of the originally proposed pytest; the core does not require third-party packages.

## 2. Architecture and trust boundary

| Component | Responsibility |
| --- | --- |
| `app.py` | Streamlit input, session, triage summary, detail tabs and export controls |
| `src/phishing_analyzer/parser.py` | Standard-library MIME parsing, selected headers, readable text, declared attachment metadata, bounded inspection |
| `src/phishing_analyzer/detection.py` | Local URL extraction, host interpretation, rule matching and deterministic scoring |
| `src/phishing_analyzer/rule_config.py` | Versioned rule definitions, thresholds and limits |
| `src/phishing_analyzer/dashboard.py` | Bounded display-ready view, visible control characters and inert link presentation |
| `src/phishing_analyzer/report.py` | Explicit allowlist for structured Markdown/JSON reporting |
| `tests/` | Parser, detection, dashboard, UI and report regression tests |

```mermaid
flowchart TD
    A[Untrusted raw email] --> B[Local input validation and MIME parser]
    B --> C[Structured data]
    C --> D[Rule engine v1.0]
    D --> E[Bounded local dashboard view]
    E --> F[Private local evidence]
    E --> G[Allowlisted summary export]
```

Treat every input, header, link, filename and message body as untrusted. The raw message is parsed as data. HTML is processed without rendering; attachment payloads are not decoded, opened or executed. No extracted URL is visited or resolved. The dashboard can show private context within the local session; the exported report uses a separate allowlist rather than copying evidence. This reduces exposure, but the output is not guaranteed anonymous. Use only synthetic material in public-facing evidence.

## 3. Decision logic

Rule version 1.0 uses six independent, once-per-message indicators:

| Rule | Weight | Rationale / caveat |
| --- | ---: | --- |
| domain_mismatch | 15 | Claimed sender and reply destination differ; mailing services can do this legitimately |
| link_mismatch | 30 | Comparable visible and actual domains differ; domain ownership is not verified |
| unusual_host | 20 | IP-literal or ambiguous host; unusual does not establish maliciousness |
| http_link | 5 | Explicit HTTP; legitimate HTTP exists and HTTPS is not proof of safety |
| unusual_request | 10 | Configured content-pattern category; legitimate messages can be urgent |
| attachment_type | 20 | Declared filename extension matches selected list; cannot establish file type or malware |

The total is capped at 100. 0–24 = few observed indicators; 25–49 = review recommended; 50–100 = elevated review priority. Unusable information receives an insufficient-information status where applicable, and coverage limitations are explicit. Weights are educational defaults, not calibrated probabilities. A rule contributes only once, even when several instances match.

## 4. Demonstration results

| Synthetic scenario | Score | Observed results |
| --- | ---: | --- |
| Routine email | 0 | No configured rule triggered |
| Sender mismatch | 15 | One rule triggered |
| Combined warning signs | 100 | Six rules, one link record, one attachment record, five MIME parts inspected |

For the combined example, 15 + 30 + 20 + 5 + 10 + 20 = 100. The analyst should examine the indicators, verify claims via an independent known channel, and use approved escalation procedures. The tool does not establish that any of the fictional entities are malicious.

![Actual combined-warning dashboard summary](screenshots/combined-triage.jpg)

![Actual sanitized report preview](screenshots/sanitized-report.jpg)

[Routine screenshot](screenshots/routine-triage.jpg) · [Markdown export](../reports/sanitized-example.md) · [JSON export](../reports/sanitized-example.json)

## 5. Requirements and verification scope

| PRD IDs | Implementation evidence |
| --- | --- |
| FR-01, FR-02, FR-03 | Bounded inputs, selected headers, MIME traversal, plain/HTML-derived readable text, malformed-input tests |
| FR-04, FR-05, FR-06 | Header/domain and local URL records; mismatch, unusual host and HTTP rules; inert evidence display |
| FR-07, FR-08 | Configured content pattern and declared attachment extension rules; attachment inventory |
| FR-09 | Once-per-rule weighted score, thresholds, insufficient information and coverage tests |
| FR-10 | Local Streamlit dashboard and eight UI tests; manual fictional demo |
| FR-11 | Allowlisted report builder; Markdown/JSON examples and privacy regression tests |
| FR-12 | Clearly labeled fictional scenarios, per-rule evidence and explanation; guides |

The current implementation meets the MVP feature scope above, not every possible adversarial input. Configured limits include 2 MiB message size, up to 100 inspected MIME parts, 500 extracted link records, maximum URL length 4,096 and bounded presentation. The MIME parser still parses the bounded message before inspection; these are not guarantees against all resource-exhaustion attacks. Declared size/type are not verified payload facts.

Regression command, from the repository root after installing requirements:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Phase 6 rerun: 73 tests, all passing, including eight UI tests. Phase 5 live Markdown and JSON downloads matched CLI-generated examples byte for byte; Phase 6 independently repeats the CLI comparisons and captures the dashboard evidence. See the [reporting guide](PHASE_5_GUIDE.md) for earlier tests. No real-world accuracy benchmark or independent security audit is claimed. Real-mail validation would need authorization, suitable labeled data, privacy review, and a clear evaluation methodology.

## 6. Design trade-offs and future work

- **Explainability over automation:** rules can be understood and tested, but legitimate messages can trigger them and malicious messages can avoid them.
- **Privacy over external reputation:** no network lookup or sender authentication verification. Authentication-Results and Received are untrusted claims from the input.
- **Bounded local analysis:** safer handling and predictable limits, but partial inspection may miss indicators. Never treat a low score as a safe verdict.
- **Sanitized exports over full incident records:** standard rule descriptions and counts are useful for a portable summary; they do not constitute full forensic evidence.
- **Future possibilities:** controlled test corpus and precision/recall evaluation, additional independently verified indicators, CI regression checks, threat modeling and a formal security review. Mailbox integration or active URLs/attachments would be separate, carefully authorized projects.

## 7. Outcome

The MVP is a reproducible educational analyst workflow, with source, preserved requirements, evidence, tests and guided documentation. The remaining learner milestone is to independently explain the parser, score and limitations and reproduce the demo. The [interview guide](PORTFOLIO_INTERVIEW_GUIDE.md) provides exercises.
