"""Explain risk scores for our three fictional training emails."""

from pathlib import Path

from phishing_analyzer import analyze_email, parse_email_file

samples = Path(__file__).resolve().parents[1] / "samples"

for name in ("normal_example.eml", "review_example.eml", "combined_example.eml"):
    result = analyze_email(parse_email_file(samples / name))
    print(f"\n--- {name} ---")
    print("Score:", f"{result.score}/100" if result.score is not None else "Not scored")
    print("Label:", result.label)
    for finding in result.findings:
        print(f"  +{finding.weight:2}  {finding.title}")
        for item in finding.evidence:
            print("      Evidence:", item)
        print("      Limitation:", finding.limitation)
    for warning in result.warnings:
        print("  Warning:", warning)
    print("Heuristic only: not a probability or a verdict.")
