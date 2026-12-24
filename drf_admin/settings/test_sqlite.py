from .dev import *  # noqa

INSTALLED_APPS = [item for item in INSTALLED_APPS if item != "easyaudit"]
MIDDLEWARE = [item for item in MIDDLEWARE if "easyaudit" not in item]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.path.join(BASE_DIR, "test_db.sqlite3"),
    }
}

PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.MD5PasswordHasher",
]

CHANNEL_LAYERS = {
    "default": {
        "BACKEND": "channels.layers.InMemoryChannelLayer",
    }
}

CELERY_TASK_ALWAYS_EAGER = True
CELERY_TASK_EAGER_PROPAGATES = True

# 测试默认走 MQTT 下发路径（与 test_probe_control 预期一致）；需要验证 Celery 直发的用例
# 自行通过 override_settings(NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND="celery") 覆盖。
NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND = "mqtt"

ALLOWED_HOSTS = ["testserver", "localhost", "127.0.0.1"]
