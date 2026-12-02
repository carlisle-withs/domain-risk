try:
    from django.utils import encoding as django_encoding
    from django.utils import translation as django_translation

    if not hasattr(django_encoding, "smart_text"):
        django_encoding.smart_text = django_encoding.smart_str
    if not hasattr(django_encoding, "force_text"):
        django_encoding.force_text = django_encoding.force_str
    if not hasattr(django_translation, "ugettext"):
        django_translation.ugettext = django_translation.gettext
    if not hasattr(django_translation, "ugettext_lazy"):
        django_translation.ugettext_lazy = django_translation.gettext_lazy
except Exception:
    pass

from celery_tasks.main import app as celery_app

__all__ = ("celery_app",)
