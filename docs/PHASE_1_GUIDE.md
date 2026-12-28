# Phase 1: Environment setup and your first email

**Status:** Complete — verified locally.

## 1. What are we building?

Imagine a security detective who checks letters for warning signs. The detective looks at who says they sent the letter, where replies go, what the letter says, and whether anything looks unusual.

Our application will help check emails in a similar way. It will explain what it finds. It will not automatically declare an email safe or dangerous.

## 2. Python — our toolbox

Python is the programming language we will use to tell the computer what to do.

**Verified on this computer:** Python 3.14.4.

Command to check the version:

```bash
python3 --version
```

## 3. Virtual environment — a separate toolbox

A virtual environment is a separate place for this project's Python interpreter and packages. It prevents our analyzer's future packages from getting mixed up with the packages used by other projects.

We created a virtual environment named .venv:

```bash
python3 -m venv .venv
```

This setup is already complete. You do not need to create it again unless it is missing.

To enter the project and activate the environment in your own terminal (replace /path/to with the actual parent folder):

```bash
cd /path/to/phishing-email-analyzer
source .venv/bin/activate
```

Check that you are using the project's Python:

```bash
python --version
which python
```

To leave the environment later, run `deactivate`.

We verified the environment uses Python 3.14.4 and has pip 26.0.1. No third-party libraries were installed. We will choose compatible versions of pytest and Streamlit when needed.

## 4. What is an .eml file?

An .eml file is a stored email message. Think of it like a letter:

- Header: information written on the envelope and at the top of the message.
- Body: the message itself.
- Attachment: a file included with the message, if present.

Here are the headers of our first training email:

```text
From: Training Coordinator <training@example.com>
To: Learner <learner@example.com>
Reply-To: training@example.com
Subject: Project meeting reminder
```

- **From:** who the message claims it came from.
- **To:** the stated recipient.
- **Reply-To:** where an email client is instructed to send a reply.
- **Subject:** the title of the message.

A blank line separates the message headers from its body. The headers can be misleading, which is why we examine them instead of trusting a single detail.

We created two fabricated examples:

| File | Example feature |
| --- | --- |
| normal_example.eml | Matching sender and reply-to domains |
| review_example.eml | Different sender and reply-to domains |

Both are synthetic, use example domains and request no real activity. Different domains can be legitimate; this is only a possible warning sign.

## 5. Our first little program

Python already has a built-in email library. We do not need to install it.

Open `scripts/inspect_sample.py`. This program reads a synthetic .eml file, interprets it as an email, and shows a few headers plus the plain-text body.

```python
from email import policy
from email.parser import BytesParser
from pathlib import Path
```

- `import` is how we borrow a tool Python already has.
- `Path` helps us find the email file.
- `BytesParser` reads the stored email and separates its parts.
- `policy.default` selects Python's normal modern email parsing behavior.

```python
with sample_path.open("rb") as email_file:
    message = BytesParser(policy=policy.default).parse(email_file)
```

- `open("rb")` opens the file for reading its original bytes.
- `with` closes the file when the reading is finished.
- `parse` turns the email into a structured object.
- `message["From"]` asks that object to give us the From header.

This is a learning example only; it isn't yet the complete analyzer. It opens a fixed synthetic local file and does not send mail, visit links, or open attachments.

## 6. Run the example yourself

If you have not activated the environment, run:

```bash
cd /path/to/phishing-email-analyzer
source .venv/bin/activate
```

Then run:

```bash
python scripts/inspect_sample.py
```

Verified output:

```text
From: Training Coordinator <training@example.com>
To: Learner <learner@example.com>
Reply-To: training@example.com
Subject: Project meeting reminder

Body:
Hello,

This is a fictional reminder for our cybersecurity study session.
Please bring your notes to the meeting.

Thank you,
Training Coordinator
```

## 7. What did we check?

- Python runs from inside the virtual environment.
- The package skeleton imports successfully using the local src directory.
- Both synthetic fixtures parse successfully.
- The sample reader prints the expected headers and body.
- Git ignores .venv and ordinary .eml files outside the synthetic samples directory.

## 8. Your first practice exercise

Look at the two files inside samples. Find the From, Reply-To and Subject fields.

Question: If an email says it is from team@example.com, but its Reply-To is review@example.net, what should you do?

Answer to check after trying: mark it for further review. A difference is not proof of phishing; inspect additional evidence before deciding what the email means.

## Next: Phase 2 — the email parser

We will build our actual parser in the src/phishing_analyzer directory so it can accept different messages and return the important pieces in a structured way. We will add safety limits and automated tests.
