# Product Requirements Document (PRD)
## Phishing Email Analyzer

| Field | Value |
| --- | --- |
| Version | 0.1 — proposed MVP |
| Status | Draft for review; implementation not started |
| Project type | Cybersecurity portfolio / defensive security |
| Target environment | Local computer (offline-first) |
| Proposed stack | Python 3.11+, Streamlit, pytest |
| Estimated scope | Six guided milestones; duration depends on setup and pace |

## 1. Problem statement

Suspicious email can contain misleading sender information, deceptive links, unexpected attachments, or unusual requests. Manually inspecting raw email headers and message content is time-consuming. A small analysis tool can help a learner or analyst identify and understand observable warning signs without opening a link, executing an attachment, or sending email content to a third-party service.

## 2. Product goal

Build a local, explainable phishing-triage application that accepts an email, extracts useful information, highlights potential warning signs, and presents a risk assessment with evidence and recommended next steps. It is a decision-support tool, not a definitive phishing detector.

## 3. Intended users

- Primary: cybersecurity students and junior SOC analysts practicing email triage.
- Secondary: anyone reviewing an email they are authorized to inspect.
- Demonstration audience: technical recruiters and portfolio reviewers using synthetic data.

## 4. User stories

- As an analyst, I want to upload an email in .eml format so I can inspect its headers and MIME structure.
- As a learner, I want to paste raw email text so I can practice without needing a real inbox.
- As an analyst, I want suspicious indicators and their supporting evidence so I can understand why a message was flagged.
- As a reviewer, I want to inspect links as inert text, without visiting them.
- As a learner, I want a sanitized report so I can document the investigation without exposing private content.

## 5. MVP scope and functional requirements

| ID | Requirement | MVP acceptance criterion |
| --- | --- | --- |
| FR-01 | Email input | Accept one .eml file or pasted raw message; reject empty and oversized inputs with a clear message. |
| FR-02 | Email parsing | Extract From, Reply-To, To, Subject, Date, Message-ID, Received and Authentication-Results if present; tolerate missing and malformed fields. |
| FR-03 | Message body | Extract readable plain text and HTML-derived text without rendering HTML, loading remote resources or executing embedded content. |
| FR-04 | Header inspection | Display normalized sender and reply-to domains and flag observable mismatches or missing information with context. |
| FR-05 | URL extraction | Identify links in plain-text and HTML bodies; display inert, locally parsed URLs and host information without requesting them over the network. |
| FR-06 | URL indicators | Flag features such as IP-literal hosts, suspicious-looking encoded/ambiguous hosts, HTTP (not HTTPS), or visible-link text that differs from the actual destination where comparable. Each flag includes evidence and a limitation. |
| FR-07 | Content indicators | Match a small, documented set of potentially urgent or unusual requests (credentials, payment changes, immediate action). Do not interpret wording alone as proof of phishing. |
| FR-08 | Attachment inventory | List attachment filename, declared MIME type and size when available. Flag selected potentially risky file extensions; do not open, extract or execute attachments. |
| FR-09 | Risk classification | Generate a deterministic 0–100 heuristic score, label and indicator breakdown. Use an "insufficient information" status when the message cannot be meaningfully inspected. |
| FR-10 | Dashboard | Provide an input area, summary, header details, indicator list, link table and attachment inventory. Include readable errors and limitations. |
| FR-11 | Report export | Offer a user-triggered sanitized Markdown or JSON report containing findings, score version, limitations and summary; omit message body, recipient addresses and full URLs by default. |
| FR-12 | Learning mode | Provide clearly labeled synthetic examples and explain how each rule contributes to the assessment. |

## 6. Risk scoring (proposed, not validated)

The score is a transparent triage heuristic, not a measured probability that an email is phishing. Weights and thresholds will be recorded in a dedicated rule configuration and tested against synthetic examples before release.

| Observable indicator | Example proposed weight |
| --- | ---: |
| From and Reply-To domains differ | 15 |
| Visible link destination conflicts with actual URL destination | 30 |
| URL uses an IP-literal host or ambiguous host representation | 20 |
| Link uses HTTP rather than HTTPS | 5 |
| Unusual request or urgent wording matches a rule | 10 |
| Attachment has a selected potentially high-risk extension | 20 |

Count each rule at most once per message for the initial version. Cap the total at 100. Do not assign a negative score for absent warning signs or for unverifiable authentication.

- 0–24: Few observed indicators.
- 25–49: Review recommended.
- 50–100: Elevated review priority.
- Insufficient information: Missing or unusable message content prevents a useful assessment.

A low score does not establish safety. Legitimate email may trigger rules; malicious email can evade them. Authentication-Results and Received headers are displayed as information, not independent verification, because an untrusted raw message can contain misleading headers.

## 7. Nonfunctional requirements and safety

- Privacy: analyze locally, no telemetry or third-party API calls in the MVP; never log raw message content or persist uploads automatically.
- Safe input: enforce a proposed 2 MiB input cap, limit processed MIME parts to 100 and extracted URLs to 500, and surface truncation warnings. These are starting limits to evaluate during implementation.
- Safe display: never treat email HTML as trusted UI; render untrusted text as inert text and avoid clickable extracted link destinations.
- Safe attachments: inspect metadata only; never write attachment payloads to disk or execute them.
- Reliability: malformed input must produce controlled errors, not crashes or a misleading clean result.
- Reproducibility: the same input and rule version produce the same score.
- Performance: aim to process normal-sized synthetic emails within two seconds locally; benchmark rather than claim this target is achieved.
- Accessibility: present readable labels, textual risk levels (not color alone), and clear explanations.
- Testability: separate parsing, rules, scoring and UI; build unit tests and integration tests.
- Portfolio hygiene: use only fabricated examples with reserved example domains; do not commit real emails, credentials, sensitive URLs, or personal records.

## 8. Proposed architecture

1. Input validation: enforce size and input-type limits.
2. Parser: Python standard-library email parsing extracts headers, text and attachment metadata.
3. Indicator engine: separate header, URL, body and attachment rules; operates entirely locally.
4. Scoring engine: deterministic weighting, caps, labels and explanation.
5. Presentation: Streamlit views structured findings; no network fetch or unsafe HTML rendering.
6. Exporter: build sanitized, user-triggered reports.

The application passes structured data from the parser to detection rules and returns a normalized analysis result to the dashboard. Parsing and scoring must remain usable independently of Streamlit.

## 9. Technology choices

| Technology | Purpose |
| --- | --- |
| Python | Core parsing, feature extraction, rules and scoring |
| email, html.parser, urllib.parse | Standard-library MIME, HTML text/link extraction and URL parsing |
| ipaddress | Offline IP address recognition |
| Streamlit | Local analyst dashboard |
| pytest | Automated regression tests |
| Git | Version control and portfolio history |

Exact dependency versions will be selected and pinned after we verify the development environment. No paid API or cloud account is needed for the MVP.

## 10. Out of scope for the MVP

- Sending messages or generating phishing campaigns.
- Clicking, fetching, resolving or probing extracted links.
- Live mailbox integration, bulk ingestion, and automatic email deletion.
- Opening attachments or executing scripts/macros.
- External reputation APIs, DNS lookups, active SPF/DKIM/DMARC validation, and real-time threat intelligence.
- Machine-learning classification or claims of production detection accuracy.
- Public deployment or storage of real emails.

## 11. Test and validation plan

Use a synthetic fixture set containing ordinary email, emails with observable warning signs, malformed email, HTML email with visible/actual link differences, and an attachment-metadata example. All email identities and URLs will use fictional or reserved example values. Test the following:

- Expected header fields and multipart messages parse correctly.
- Empty, oversized, malformed and truncated inputs are handled gracefully.
- A header mismatch or link mismatch produces the documented indicator and evidence.
- Repeated indicators do not inflate the rule score.
- Boundary scores map to the correct labels; insufficient data is not treated as clean.
- HTML and URLs remain inert and attachment payloads are untouched.
- Export redacts the default sensitive fields and produces a reproducible result.
- Streamlit works locally with synthetic examples.

The fixture set can demonstrate behavior and catch regressions, not establish real-world phishing detection accuracy.

## 12. Definition of done

- Requirements FR-01 through FR-12 implemented or explicitly documented as deferred.
- Tests cover parsing, each implemented rule, scoring and safe failure cases.
- Manual UI checks complete with synthetic messages.
- No unrequested external network requests during analysis.
- README documents installation, usage, safety, rule logic and limitations.
- Demo screenshots and a sanitized sample investigation report are ready for a portfolio.
- User can independently explain how the parser, detection engine and score work.

## 13. Proposed next decisions

- Confirm the local Python + Streamlit approach and whether the user prefers terminal-first or a GUI-first learning pace.
- Confirm the MVP scope; optional APIs and machine learning can be considered as separate later phases.
- Approve the draft risk weights as educational defaults, with revision after testing.

No analyzer implementation or dependency installation is included in this PRD stage.
