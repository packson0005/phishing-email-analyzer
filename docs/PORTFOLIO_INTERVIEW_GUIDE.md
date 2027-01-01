# Portfolio and interview practice

## Project description

A Python-based local phishing email triage application that parses authorized email, displays explainable indicators and a heuristic review-priority score, and generates sanitized investigation reports in a Streamlit dashboard. Demonstrated with fictional emails and 73 passing automated regression tests.

## Résumé-ready bullets

Use these as starting points only after you can explain the work and your own contribution. This was a guided project; do not represent it as independent professional incident response or production software.

- Developed a guided Python/Streamlit cybersecurity portfolio prototype that parses .eml and raw email inputs, extracts headers, links and attachment metadata, and explains six weighted phishing-triage indicators.
- Implemented a deterministic 0–100 review-priority score and sanitized Markdown/JSON report workflow; demonstrated three synthetic scenarios scoring 0, 15 and 100.
- Validated parsing, rule logic, dashboard behavior, edge cases and export privacy with 73 automated regression tests; documented limitations and reproduced the fictional investigation workflow.

Avoid claiming that the project detected a percentage of real phishing emails, prevented attacks, independently verified domains, or analyzed malware. Those outcomes were not measured.

## 45-second explanation (rehearse in your own words)

"I worked on a guided defensive cybersecurity project that analyzes suspicious email locally. It takes a raw email or .eml file, parses its headers and MIME structure, then checks six possible warning signs, such as a sender/reply-to mismatch or a misleading link. Each rule has a fixed weight and contributes at most once, producing a score from zero to one hundred. The Streamlit dashboard shows the evidence behind the score, and it can export a sanitized report. The three fictional scenarios score zero, fifteen and one hundred, and the project has 73 automated tests. The score prioritizes investigation: it is not a phishing probability or proof of safety."

## Two-minute demo

| Time | Action | What to explain |
| --- | --- | --- |
| 0:00–0:20 | Open local dashboard, choose Routine email | We use fictional inputs instead of real mail |
| 0:20–0:40 | Analyze and show zero | No observed configured clues, not guaranteed safe |
| 0:40–1:05 | Choose Combined warning signs and analyze | Six rules add to 100; high review priority |
| 1:05–1:30 | Show indicator evidence and Links/Attachments tabs | No active links or attachment execution; data only |
| 1:30–1:50 | Preview sanitized report | Structured summary without message-specific values |
| 1:50–2:00 | Explain tests and one limitation | Synthetic unit/UI tests, no measured real-world accuracy |

Practice the timing; actual app interaction may vary.

## Interview questions

| Question | Answer you should understand |
| --- | --- |
| What does the parser do? | It takes email bytes or text, validates size, and extracts structured headers, text and declared attachment metadata from MIME parts. It avoids rendering HTML. |
| What is MIME? | Email can contain multiple parts: text, HTML and attachments. MIME describes how those parts are organized; the parser inspects bounded parts. |
| Why compare From and Reply-To? | The sender claim and reply destination may differ. This can be suspicious but legitimate mailing services also do it. |
| Why inspect URL text without visiting it? | Comparing a displayed domain against the actual destination can reveal a discrepancy without interacting with potentially unsafe infrastructure. |
| How is risk calculated? | Add each triggered rule's fixed weight once, cap at 100 and map to a review label. These hand-chosen weights are not trained or calibrated probabilities. |
| What are false positives and false negatives? | A legitimate email may trigger a warning; a malicious email may evade all rules. Both are why human verification is needed. |
| How do you handle private data? | Analyze locally; keep local evidence in session; display bounded/inert values; export only approved canonical descriptions, scores and counts. Review exports before sharing. |
| How did you test it? | Use fictional fixture inputs, test each rule and threshold, malformed inputs, UI behavior and report omissions. 73 tests passed; no real-world accuracy study was completed. |
| What would you improve? | Use a permitted labeled evaluation corpus and measure false positives/negatives; consider independent authentication evidence and CI tests after threat modeling. |

## Before adding it to your résumé or sharing

- Reproduce the demo and explain each scoring rule without reading this sheet.
- Share only fictional screenshots or sanitized examples that have been reviewed.
- Explain honestly how guidance was used and what you personally learned or implemented.
- If using a private GitHub repository, a recruiter cannot access it unless appropriately authorized. Do not make it public without checking contents and explicitly deciding to do so.
