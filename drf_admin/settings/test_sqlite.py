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

ALLOWED_HOSTS = ["testserver", "localhost", "127.0.0.1"]
