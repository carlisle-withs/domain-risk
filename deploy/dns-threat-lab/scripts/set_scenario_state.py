from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
APPS_DIR = ROOT / "drf_admin" / "apps"
if str(APPS_DIR) not in sys.path:
    sys.path.insert(0, str(APPS_DIR))

from dnslab.services import set_dynamic_scenario  # noqa: E402


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: set_scenario_state.py <scenario> <activate|restore>")
    set_dynamic_scenario(sys.argv[1], active=sys.argv[2] == "activate")
