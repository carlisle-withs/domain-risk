from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
APPS_DIR = ROOT / "drf_admin" / "apps"
if str(APPS_DIR) not in sys.path:
    sys.path.insert(0, str(APPS_DIR))

from dnslab.services import load_state, regenerate_artifacts  # noqa: E402


if __name__ == "__main__":
    state = load_state()
    regenerate_artifacts(state["scale"], state=state)
