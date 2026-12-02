import os
import sys

USING_PYMYSQL = False

try:
    import MySQLdb  # noqa: F401
except ImportError:
    import pymysql

    pymysql.install_as_MySQLdb()
    USING_PYMYSQL = True

if USING_PYMYSQL:
    from django.db.backends.mysql.operations import DatabaseOperations

    _orig_last_executed_query = DatabaseOperations.last_executed_query

    def _pymysql_last_executed_query(self, cursor, sql, params):
        query = getattr(cursor, "_executed", None)
        if isinstance(query, str):
            return query
        return _orig_last_executed_query(self, cursor, sql, params)

    DatabaseOperations.last_executed_query = _pymysql_last_executed_query

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE_DIR, "apps"))

SECRET_KEY = os.getenv("SECRET_KEY", "")  # 容器里由 compose 的 env_file 提供，模板见 deploy/mqtt-probe/.env.example
DEBUG = os.getenv("DEBUG", "false").lower() == "true"
ALLOWED_HOSTS = [item.strip() for item in os.getenv("ALLOWED_HOSTS", "*").split(",") if item.strip()]

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "rest_framework",
    "django_celery_beat",
    "oauth",
    "system.bridge_apps.BridgeSystemConfig",
    "netprobe",
    "dnsrisk",
]

MIDDLEWARE = []
ROOT_URLCONF = "drf_admin.settings.mqtt_bridge_urls"
TEMPLATES = []
WSGI_APPLICATION = "drf_admin.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.mysql",
        "NAME": os.getenv("MYSQL_DATABASE", "dns"),
        "USER": os.getenv("MYSQL_USER", "dns"),
        "PASSWORD": os.getenv("MYSQL_PASSWORD", ""),
        "HOST": os.getenv("MYSQL_HOST", "127.0.0.1"),
        "PORT": os.getenv("MYSQL_PORT", "3306"),
        "OPTIONS": {
            "charset": "utf8mb4",
        },
    }
}

LANGUAGE_CODE = "zh-hans"
TIME_ZONE = os.getenv("TIME_ZONE", "Asia/Shanghai")
USE_I18N = True
USE_L10N = True
USE_TZ = False

STATIC_URL = "/static/"
MEDIA_URL = "/media/"
MEDIA_ROOT = os.path.join(BASE_DIR, "media")

AUTH_USER_MODEL = "oauth.Users"

REST_FRAMEWORK = {}
AUTHENTICATION_BACKENDS = [
    "oauth.utils.UsernameMobileAuthBackend",
]

PROBE_MQTT_WSS_URL = os.getenv("PROBE_MQTT_WSS_URL", "ws://emqx:8083/mqtt")
PROBE_MQTT_PUBLIC_WSS_URL = os.getenv("PROBE_MQTT_PUBLIC_WSS_URL", "")
PROBE_MQTT_HOST = os.getenv("PROBE_MQTT_HOST", "")
PROBE_MQTT_PORT = int(os.getenv("PROBE_MQTT_PORT", "8083"))
PROBE_MQTT_PATH = os.getenv("PROBE_MQTT_PATH", "/mqtt")
PROBE_MQTT_TOPIC_PREFIX = os.getenv("PROBE_MQTT_TOPIC_PREFIX", "probe")
PROBE_MQTT_QOS = int(os.getenv("PROBE_MQTT_QOS", "1"))
PROBE_MQTT_KEEPALIVE = int(os.getenv("PROBE_MQTT_KEEPALIVE", "60"))
PROBE_MQTT_BRIDGE_CLIENT_ID = os.getenv("PROBE_MQTT_BRIDGE_CLIENT_ID", "netprobe-bridge")
PROBE_MQTT_USERNAME = os.getenv("PROBE_MQTT_USERNAME", "")
PROBE_MQTT_PASSWORD = os.getenv("PROBE_MQTT_PASSWORD", "")
PROBE_MQTT_CA_CERT = os.getenv("PROBE_MQTT_CA_CERT", "")
PROBE_MQTT_CLIENT_CERT = os.getenv("PROBE_MQTT_CLIENT_CERT", "")
PROBE_MQTT_CLIENT_KEY = os.getenv("PROBE_MQTT_CLIENT_KEY", "")
PROBE_REGISTER_SHARED_TOKEN = os.getenv("PROBE_REGISTER_SHARED_TOKEN", "change-this-token")
PROBE_HEARTBEAT_INTERVAL_SECONDS = int(os.getenv("PROBE_HEARTBEAT_INTERVAL_SECONDS", "30"))
PROBE_JOB_CHUNK_SIZE = int(os.getenv("PROBE_JOB_CHUNK_SIZE", "100"))
PROBE_JOB_LEASE_SECONDS = int(os.getenv("PROBE_JOB_LEASE_SECONDS", "900"))
PROBE_EXECUTION_DEADLINE_SECONDS = int(os.getenv("PROBE_EXECUTION_DEADLINE_SECONDS", "600"))
PROBE_AGENT_MAX_INFLIGHT_JOBS = int(os.getenv("PROBE_AGENT_MAX_INFLIGHT_JOBS", "8"))
PROBE_AGENT_JOB_WORKERS = int(os.getenv("PROBE_AGENT_JOB_WORKERS", "2"))
PROBE_AGENT_STEP_WORKERS = int(os.getenv("PROBE_AGENT_STEP_WORKERS", "32"))
PROBE_AGENT_JOB_QUEUE_SIZE = int(os.getenv("PROBE_AGENT_JOB_QUEUE_SIZE", "32"))
PROBE_MQTT_PUBLISH_BATCH_SIZE = int(os.getenv("PROBE_MQTT_PUBLISH_BATCH_SIZE", "32"))
PROBE_MQTT_PUBLISH_POLL_INTERVAL_SECONDS = float(os.getenv("PROBE_MQTT_PUBLISH_POLL_INTERVAL_SECONDS", "0.5"))
PROBE_ALLOW_INSECURE_LOCAL_REGISTER = os.getenv("PROBE_ALLOW_INSECURE_LOCAL_REGISTER", "false").lower() == "true"

DJANGO_CELERY_BEAT_TZ_AWARE = False

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "standard": {
            "format": "[%(asctime)s][%(levelname)s][%(name)s:%(lineno)d] %(message)s",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "standard",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": os.getenv("LOG_LEVEL", "INFO"),
    },
}
