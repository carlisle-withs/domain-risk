from .test_sqlite import *  # noqa


def _env_flag(name, default):
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.path.join(BASE_DIR, "demo_db.sqlite3"),
    }
}

CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "drf-admin-default",
    },
    "session": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "drf-admin-session",
    },
    "user_info": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "drf-admin-user-info",
    },
    "online_user": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "drf-admin-online-user",
    },
}

SESSION_ENGINE = "django.contrib.sessions.backends.cache"
SESSION_CACHE_ALIAS = "session"

ALLOW_LOCAL_CACHE_REDIS_FALLBACK = True
ENABLE_APSCHEDULER = _env_flag("ENABLE_APSCHEDULER", False)
CELERY_TASK_ALWAYS_EAGER = _env_flag("CELERY_TASK_ALWAYS_EAGER", True)
CELERY_TASK_EAGER_PROPAGATES = _env_flag("CELERY_TASK_EAGER_PROPAGATES", True)
PROBE_ALLOW_INSECURE_LOCAL_REGISTER = _env_flag("PROBE_ALLOW_INSECURE_LOCAL_REGISTER", True)
PROBE_MQTT_WSS_URL = os.getenv("PROBE_MQTT_WSS_URL", "ws://127.0.0.1:8083/mqtt")
PROBE_MQTT_PUBLIC_WSS_URL = os.getenv("PROBE_MQTT_PUBLIC_WSS_URL", "ws://host.docker.internal:8083/mqtt")
PROBE_MQTT_USERNAME = os.getenv("PROBE_MQTT_USERNAME", "")
PROBE_MQTT_PASSWORD = os.getenv("PROBE_MQTT_PASSWORD", "")

ALLOWED_HOSTS = [
    item.strip()
    for item in os.getenv("ALLOWED_HOSTS", "127.0.0.1,localhost,testserver,host.docker.internal").split(",")
    if item.strip()
]
