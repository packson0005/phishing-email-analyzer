# Hosting the Phishing Email Analyzer

Two separate entrypoints share the same parser, rules and report code.

| Use | Entrypoint | Inputs | Network boundary |
| --- | --- | --- | --- |
| Personal analyst tool | `app.py` | Built-in examples, authorized `.eml` uploads, raw message paste | Localhost; optionally a personally controlled private network |
| Public portfolio demonstration | `demo/streamlit_app.py` | Three built-in fictional examples only | May be deployed to a public Streamlit host |

## Public portfolio demo (Streamlit Community Cloud)

**Live:** [https://phishing-email-analyzer-demo.streamlit.app/](https://phishing-email-analyzer-demo.streamlit.app/) — deployed January 1, 2027; public sharing is enabled.

Test from the repository root with dependencies installed:

```sh
python -m streamlit run demo/streamlit_app.py --server.port 8507
```

Open `http://127.0.0.1:8507/`. Verify that the interface has **only** the fictional training sample selector, and cannot accept pasted text or uploaded `.eml` files. Verify that each sample scores 0, 15, and 100 and that the combined sample can export both report formats.

At [Streamlit Community Cloud](https://share.streamlit.io/), connect your GitHub account. Deploy from `packson0005/phishing-email-analyzer`, branch `main`, entrypoint `demo/streamlit_app.py` (not `app.py`). The app's dependency file is `requirements.txt`; choose a supported Python version that satisfies `pyproject.toml` (3.11+). Set the demo's visibility to public if you want recruiters to open it without signing in. Use the actual URL assigned after deployment.

The public wrapper passes a fixed demo-only flag, installs the existing source directory on the import path, and uses the same analysis code. The public interface selects only allowlisted bundled fixture names. It never provides an arbitrary email input path. The root Streamlit config remains loopback-only for the full app; the demo has a separate cloud configuration. The public app is not a production service or a detection accuracy claim.

Official instructions: [deployment](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy), [file layout](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/file-organization), and [privacy settings](https://docs.streamlit.io/deploy/streamlit-community-cloud/share-your-app).

## Full private analyzer (personal devices)

Keep `app.py` local, bound to `127.0.0.1`. Run:

```sh
PYTHONPATH=src python -m streamlit run app.py --server.port 8506
```

For remote access from your own devices, install Tailscale from its official site, sign in on the host and client devices, and configure a private tailnet with access restricted to approved devices/users. Enable HTTPS according to the provider's instructions. With the app running, use Tailscale **Serve** (not Funnel) to forward the loopback port over HTTPS. The documented command is:

```sh
tailscale serve 8506
```

Copy the actual HTTPS URL that Tailscale produces, and test both from an approved connected device and from a device outside the tailnet. The latter must not be able to access it. The host computer and Streamlit server must remain running and connected. See [Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) and its access controls. No router port forwarding, public tunnel, or public deployment of `app.py` should be used. Do not upload real emails unless authorized; private network access is not a production security audit.

If you need a permanently available private server, use a dedicated host you control, with authenticated access, HTTPS, appropriate security updates and review of data retention. Do not allow unrestricted real-email submission on the public demo or simply switch the full analyzer to a public bind address.

## Verification and status

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

The local regression suite contains 75 tests, including two specifically checking the public demo. The older Phase 6 case study records its original 73-test milestone. The public deployment was verified in the live browser on January 1, 2027, with the three fictional samples producing 0, 15, and 100. The combined case showed six indicators and a sanitized report preview; Markdown and JSON download controls were present. Upload and paste controls were absent. Streamlit startup logs showed nonblocking ASGI static-response errors, but the dashboard and test interactions succeeded. Private remote access has not yet been configured or tested; the full app remains local-only.
