# Phase 6 — Make the project ready to demonstrate

## The simple idea

Imagine an email is a sealed package. We look at the label, read the note, and notice suspicious clues without clicking a link or opening an attachment. Each clue earns points. The points tell us how urgently to ask a person to investigate. They do not tell us whether the package is definitely dangerous.

We have built the tool in the preceding five phases. Phase 6 puts the evidence, explanations and demonstration instructions together so you can show what the project actually does.

## Step 1 — Open your dashboard

Open Terminal on your Mac. Navigate to the project directory (use the actual folder on your computer), then:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
PYTHONPATH=src python -m streamlit run app.py --server.port 8506
```

If the virtual environment does not exist, create it with `python3 -m venv .venv` first. Open http://127.0.0.1:8506/ while the terminal process is running. Localhost means "this computer": internet access alone does not start the dashboard. If the port is already in use, stop the old server with Ctrl+C in its own terminal or select a free port. Restart after code updates. Do not close the running terminal before the demo.

## Step 2 — Try three examples yourself

Choose **Fictional sample**, select **Routine email**, then **Analyze email**.

- Score: 0/100; no indicators.
- Meaning: the six rules did not detect clues. It does not prove this email is safe.

[Actual routine result](screenshots/routine-triage.jpg)

Choose **Sender mismatch** and analyze again.

- Score: 15/100; a claimed sender and reply destination differ.
- Meaning: check why the reply would be directed elsewhere; legitimate messages can have this pattern.

Choose **Combined warning signs** and analyze.

- Score: 100/100; six indicators, one link and one attachment record.
- Meaning: this is a high-priority manual review, not a confirmed malicious verdict.

![Actual combined result](screenshots/combined-triage.jpg)

## Step 3 — Trace the score

Open the **Indicators** tab. Add the numbers beside the six clues:

`15 + 30 + 20 + 5 + 10 + 20 = 100`

Use the Headers and Links tabs to identify what the tool actually observed. Inspect the Attachments tab for declared file metadata only. The parser uses the information as data without rendering HTML or opening attachments.

Your practice question: Why should a 0/100 score not be called safe? Answer: a message can be malicious and use patterns the six rules do not cover.

## Step 4 — Produce an investigation report

Scroll to **Sanitized investigation report**, expand **Preview sanitized report**, and download Markdown or JSON. The report contains the rule labels, scores, counts, explanation and next steps but omits actual addresses, links, filenames and raw content. This is a deliberately limited summary, not an anonymous or complete incident record.

![Actual report preview](screenshots/sanitized-report.jpg)

Markdown is convenient for people; JSON is convenient for another program. Open the [fictional Markdown example](../reports/sanitized-example.md) and [fictional JSON example](../reports/sanitized-example.json).

## Step 5 — Verify the project

In a separate terminal, with the environment activated and from the project folder:

```bash
PYTHONPATH=src python scripts/demo_detection.py
PYTHONPATH=src python -m unittest discover -s tests -v
```

Expect 0, 15 and 100 for the three examples, and 73 passing tests in the tested environment with Streamlit installed. Tests are like a checklist a computer repeats to make sure the program behaves as we expect. If a test fails, investigate before claiming a successful run.

## Step 6 — Practice without the guide

- [ ] Launch the dashboard without help.
- [ ] Explain what parsing means: taking the email apart into structured fields.
- [ ] Demonstrate at least two fictional samples.
- [ ] Explain why the scores differ and why neither proves whether a message is safe.
- [ ] Explain how a report removes private values.
- [ ] Run the tests and explain why passing synthetic tests does not establish real-world accuracy.

These boxes are for you to complete personally. The build, technical verification and evidence are complete; your independent demonstration has not been verified. See the [technical case study](TECHNICAL_CASE_STUDY.md) and [interview guide](PORTFOLIO_INTERVIEW_GUIDE.md). The original PRD remains unchanged.
