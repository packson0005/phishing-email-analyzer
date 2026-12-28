"""Print a sanitized report for one of the built-in fictional messages."""
import argparse
from pathlib import Path

from phishing_analyzer.dashboard import build_dashboard_view
from phishing_analyzer.report import generate_report_files

SAMPLES = {
    "normal": "normal_example.eml",
    "review": "review_example.eml",
    "combined": "combined_example.eml",
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", choices=SAMPLES, default="combined")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    view = build_dashboard_view((root / "samples" / SAMPLES[args.sample]).read_bytes())
    files = generate_report_files(view)
    print(files.markdown if args.format == "markdown" else files.json, end="")


if __name__ == "__main__":
    main()
