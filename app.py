"""Local Streamlit analyst dashboard.

Launch from the repository root: PYTHONPATH=src python -m streamlit run app.py
"""

from pathlib import Path

import streamlit as st

from phishing_analyzer.dashboard import DashboardView, build_dashboard_view
from phishing_analyzer.parser import EmailInputError, MAX_INPUT_BYTES
from phishing_analyzer.report import JSON_FILENAME, MARKDOWN_FILENAME, generate_report_files

st.set_page_config(
    page_title="Phishing Email Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

SAMPLES = {
    "Routine email": "normal_example.eml",
    "Sender mismatch": "review_example.eml",
    "Combined warning signs": "combined_example.eml",
}
SAMPLE_FOLDER = Path(__file__).resolve().parent / "samples"
PUBLIC_DEMO = globals().get("PUBLIC_DEMO", False) is True
UI_SESSION_VERSION = 3 if PUBLIC_DEMO else 2
SOURCE_MODES = ("Fictional sample", "Upload .eml", "Paste raw email")


def clear_current() -> None:
    """Drop previous results and force a new set of input widgets."""
    previous = st.session_state.get("input_generation", 0)
    for prefix in ("sample", "upload", "raw_email", "body_preview"):
        st.session_state.pop(f"{prefix}_{previous}", None)
    st.session_state["input_generation"] = previous + 1
    st.session_state.pop("analysis_view", None)
    st.session_state.pop("analysis_source", None)
    st.session_state.pop("analysis_error", None)


def text_table(rows: list[dict[str, str]], *, height: int | str = "auto") -> None:
    """Explicit text columns: no LinkColumn, unsafe HTML or rendered Markdown."""
    columns = {
        name: st.column_config.TextColumn(name)
        for name in rows[0]
    }
    st.dataframe(
        rows, hide_index=True, width="stretch", height=height,
        column_config=columns,
    )


def render_summary(view: DashboardView) -> None:
    score_text = "Not scored" if view.score is None else f"{view.score}/100"
    st.metric("Observed risk score", score_text)
    if view.score is None:
        st.info(view.label)
    elif view.score >= 50:
        st.error(view.label)
        st.progress(view.score / 100)
    elif view.score >= 25:
        st.warning(view.label)
        st.progress(view.score / 100)
    else:
        st.info(view.label)
        st.progress(view.score / 100)
    st.caption("Review priority, not a probability of phishing or a safety verdict.")
    results = st.columns(3, gap="small")
    results[0].metric("Indicators", len(view.findings))
    results[1].metric("Links", len(view.links))
    results[2].metric("Attachments", len(view.attachments))
    st.caption(f"Rule version: {view.rule_version} · {view.inspected_parts} MIME parts inspected")
    if view.inspection_limited:
        st.warning("Inspection was incomplete. Review the coverage warnings below.")



def render_report(view: DashboardView, generation: int) -> None:
    """Offer the user only privacy-conscious summary files, not raw evidence."""
    try:
        files = generate_report_files(view)
    except (ValueError, AttributeError):
        st.warning("The report is unavailable. Analyze the email again; if the dashboard was updated, restart its local server first.")
        return
    with st.container(border=True):
        st.subheader("Sanitized investigation report")
        st.caption("Share the observed rules, score, counts and next steps without message-specific values. "
                   "Review before sharing; the report is not guaranteed anonymous.")
        left, right = st.columns(2, gap="small")
        left.download_button(
            "Download Markdown report", data=files.markdown, file_name=MARKDOWN_FILENAME,
            mime="text/markdown", type="primary", width="stretch", on_click="ignore",
            key=f"download_markdown_{generation}",
        )
        right.download_button(
            "Download JSON report", data=files.json, file_name=JSON_FILENAME,
            mime="application/json", width="stretch", on_click="ignore",
            key=f"download_json_{generation}",
        )
        with st.expander("Preview sanitized report"):
            st.markdown(files.markdown)
        st.caption("Raw headers, addresses, message body, domains, URLs, evidence text and attachment file details are excluded. "
                   "Only the report downloads use this sanitization; local evidence tables may contain private data.")


def render_results(view: DashboardView, generation: int) -> None:
    if view.warnings:
        with st.expander(f"Analysis warnings ({len(view.warnings)})", expanded=view.inspection_limited):
            for warning in view.warnings:
                st.text(warning, width="stretch")

    findings_tab, headers_tab, links_tab, attachments_tab, body_tab = st.tabs(
        ["Indicators", "Headers", "Links", "Attachments", "Readable text"]
    )

    with findings_tab:
        if not view.findings:
            st.info("No configured indicators were observed. This does not establish email safety.")
        for finding in view.findings:
            with st.container(border=True):
                content, points = st.columns([5, 1], vertical_alignment="top")
                with content:
                    st.subheader(finding.title)
                    if finding.evidence:
                        st.caption("Observed evidence")
                        st.code("\n".join(finding.evidence), language=None, wrap_lines=True)
                    st.caption(finding.limitation)
                points.metric("Points", f"+{finding.weight}")

    with headers_tab:
        left, right = st.columns(2)
        with left:
            st.caption("Claimed sender domains")
            st.text(", ".join(view.sender_domains) or "Not available", width="stretch")
        with right:
            st.caption("Reply-To domains")
            st.text(", ".join(view.reply_to_domains) or "Not available", width="stretch")
        st.caption("Headers are claims supplied with the message, not independently verified authentication.")
        if view.headers:
            text_table([{"Header": row.name, "Observed value": row.value} for row in view.headers])
        else:
            st.info("No supported header fields were available.")

    with links_tab:
        st.caption("Destinations are defanged for review. No link was opened, resolved or fetched.")
        if view.links:
            text_table([
                {"Inert destination": row.destination, "Source": row.source,
                 "Host": row.host, "Visible host": row.visible_host,
                 "Observed indicators": row.indicators}
                for row in view.links
            ], height=340 if len(view.links) > 7 else "auto")
        else:
            st.info("No supported link records were extracted.")

    with attachments_tab:
        st.caption("Declared metadata only. No attachment was decoded, opened, saved or executed.")
        if view.attachments:
            text_table([
                {"Filename": row.filename, "Declared type": row.content_type,
                 "Declared size": row.declared_size}
                for row in view.attachments
            ])
        else:
            st.info("No attachment metadata was observed.")

    with body_tab:
        st.caption("Readable text only. Original HTML is never rendered. This may contain private information.")
        if st.checkbox("Show readable message text", key=f"body_preview_{generation}"):
            if view.body_preview:
                st.code(view.body_preview, language=None, wrap_lines=True)
                if view.body_truncated:
                    st.caption("Only the beginning of the message is shown.")
            else:
                st.info("No readable message text was available.")


st.title("Phishing Email Analyzer")
if PUBLIC_DEMO:
    st.caption("Public portfolio demo · Fictional email samples only · Explainable indicators")
else:
    st.caption("Local email triage · Explainable indicators · No external web requests during analysis")
st.divider()

if "input_generation" not in st.session_state:
    st.session_state["input_generation"] = 0
if st.session_state.get("ui_session_version") != UI_SESSION_VERSION:
    if "analysis_view" in st.session_state:
        clear_current()
    st.session_state["ui_session_version"] = UI_SESSION_VERSION

input_column, summary_column = st.columns([1.15, 1], gap="large", vertical_alignment="top")

with input_column:
    with st.container(border=True):
        st.subheader("Analyze an email")
        if PUBLIC_DEMO:
            # Never render or accept arbitrary email input in the public entrypoint.
            mode = "Fictional sample"
            st.info("Training examples only. Real email uploads and pasted messages are disabled in this public demo.")
        else:
            mode = st.radio("Input source", SOURCE_MODES, horizontal=True, key="source_mode", on_change=clear_current)
        generation = st.session_state["input_generation"]
        with st.form(f"analysis_form_{generation}", border=False, enter_to_submit=False):
            if mode == "Fictional sample":
                sample = st.selectbox("Training email", tuple(SAMPLES), key=f"sample_{generation}")
                st.caption("All samples use fabricated identities and reserved example addresses.")
            elif mode == "Upload .eml":
                upload = st.file_uploader(
                    "Select an email file", type=["eml"], accept_multiple_files=False,
                    max_upload_size=2, key=f"upload_{generation}",
                    help="Only authorized .eml files, up to 2 MiB. Analysis does not visit links or save the upload.",
                )
            else:
                raw = st.text_area(
                    "Raw email", height=190, max_chars=MAX_INPUT_BYTES,
                    key=f"raw_email_{generation}",
                    placeholder="From: training@example.com\nSubject: Example email\n\nMessage text",
                )
                st.caption("Paste an email message with headers followed by a blank line and the body.")
            submitted = st.form_submit_button("Analyze email", type="primary", width="stretch")

        if submitted:
            # A failed submission must never leave an old score on display.
            st.session_state.pop("analysis_view", None)
            st.session_state.pop("analysis_error", None)
            st.session_state.pop("analysis_source", None)
            st.session_state.pop(f"body_preview_{generation}", None)
            try:
                if PUBLIC_DEMO or mode == "Fictional sample":
                    with (SAMPLE_FOLDER / SAMPLES[sample]).open("rb") as handle:
                        supplied = handle.read(MAX_INPUT_BYTES + 1)
                    description = sample + " (fictional sample)"
                elif mode == "Upload .eml":
                    if upload is None:
                        raise EmailInputError("Choose an .eml file before analyzing.")
                    if upload.size > MAX_INPUT_BYTES:
                        raise EmailInputError("Email exceeds the 2 MiB input limit.")
                    supplied = upload.getvalue()
                    description = "Authorized local upload"
                else:
                    supplied = raw
                    description = "Pasted raw email"

                st.session_state["analysis_view"] = build_dashboard_view(supplied)
                st.session_state["analysis_source"] = description
            except EmailInputError as error:
                st.session_state["analysis_error"] = str(error)
            except OSError:
                st.session_state["analysis_error"] = "The local email sample could not be read."
            except Exception:
                # Do not display a traceback or raw email if unexpected input fails.
                st.session_state["analysis_error"] = "The email could not be analyzed. Try another authorized message."

        if "analysis_error" in st.session_state:
            st.error(st.session_state["analysis_error"])
        st.button("Clear analysis and input", key="clear_analysis", type="secondary", on_click=clear_current, width="stretch")
        if PUBLIC_DEMO:
            st.caption("Only built-in fictional samples are analyzed. Results are held in the demo session.")
        else:
            st.caption("Input and results are held in the local browser/server session. Clear them when finished.")

with summary_column:
    with st.container(border=True):
        st.subheader("Triage summary")
        view = st.session_state.get("analysis_view")
        if view is None:
            st.metric("Observed risk score", "—")
            st.info("Analyze an email to see its review priority and evidence.")
        else:
            st.caption(st.session_state["analysis_source"])
            render_summary(view)

if view is not None:
    st.divider()
    render_report(view, generation)
    st.divider()
    st.subheader("Investigation details")
    render_results(view, generation)

st.caption("Educational tool. A low score does not establish safety; investigate additional evidence before deciding.")
