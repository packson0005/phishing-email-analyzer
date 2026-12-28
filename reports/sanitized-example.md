# Sanitized phishing email investigation

This summary intentionally omits email-specific values. Review locally before sharing.

## Triage summary

| Field | Result |
| --- | --- |
| Observed risk score | 100/100 |
| Review priority | Elevated review priority |
| Indicator points total | 100 |
| Indicators observed | 6 |
| Link records observed | 1 |
| Attachment records observed | 1 |
| MIME parts inspected | 5 |
| Warning count | 0 |
| Inspection coverage | No configured inspection-limit warning was reported. |
| Rule version | 1.0 |
| Report schema | 1.0 |

## Findings

### Sender and reply-to domains differ (+15 points)

- Rule: `domain_mismatch`
- Observation: At least one claimed sender and reply-to domain differed.
- Limitation: Legitimate mailing services may use different domains.

### Visible link domain differs from the actual destination (+30 points)

- Rule: `link_mismatch`
- Observation: At least one comparable visible link domain differed from its destination.
- Limitation: Different domains can be legitimate; branding and ownership are not verified.

### IP address, encoded or ambiguous web host (+20 points)

- Rule: `unusual_host`
- Observation: At least one web link had an IP-literal or ambiguous host representation.
- Limitation: Unusual host representations are not proof of malicious activity.

### Explicit HTTP link (+5 points)

- Rule: `http_link`
- Observation: At least one extracted web link explicitly used HTTP.
- Limitation: Some legitimate links use HTTP; HTTPS alone does not prove safety.

### Potentially urgent or unusual request (+10 points)

- Rule: `unusual_request`
- Observation: At least one configured content-pattern category matched.
- Limitation: Ordinary legitimate messages may contain the same language.

### Selected potentially risky attachment extension (+20 points)

- Rule: `attachment_type`
- Observation: At least one declared attachment filename had a configured extension.
- Limitation: The filename is declared metadata, not a verified file type or malware verdict.

## Recommended next steps

- Do not click suspicious links or open unexpected attachments.
- Verify the sender and any unusual request through a known independent channel.
- Follow your organization's approved reporting and escalation procedure.
- Prioritize manual review and escalate using the approved security process.

## Limitations

- The score is a heuristic review priority, not a phishing probability or safety verdict.
- A low score does not establish safety; legitimate emails may also trigger rules.
- Sender authentication and domain ownership were not independently verified.
- No extracted link was opened, resolved or fetched; no attachment payload was inspected or executed.
- Counts describe observed material, not guaranteed complete coverage.

## Intentionally omitted

- All header values, email addresses, domains and message identifiers
- Subject, message body, HTML, and raw evidence or warning text
- Full or defanged URLs, host values, link paths and query parameters
- Attachment filenames, declared types, payloads and original file names

This export is not a complete incident record, proof of maliciousness, or a guarantee of anonymity.
