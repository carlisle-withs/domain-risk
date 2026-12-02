import logging
import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "drf_admin.settings.mqtt_bridge")

import django

django.setup()

from .runtime import ProbeAgentRuntime


logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s][%(levelname)s][probe-agent] %(message)s",
)


def main():
    runtime = ProbeAgentRuntime()
    runtime.run_forever()


if __name__ == "__main__":
    main()
