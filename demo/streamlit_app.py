"""Public portfolio entrypoint; never accepts real email inputs.

Streamlit Community Cloud: deploy this file, not the private app.py.
"""
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parents[1]
# Community Cloud runs from the repository root without our local PYTHONPATH.
src = str(ROOT / "src")
if src not in sys.path:
    sys.path.insert(0, src)
runpy.run_path(str(ROOT / "app.py"), init_globals={"PUBLIC_DEMO": True}, run_name="__main__")
