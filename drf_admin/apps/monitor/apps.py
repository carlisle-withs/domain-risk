import os

from django.apps import AppConfig


class MonitorConfig(AppConfig):
    name = 'monitor'

    def ready(self):
        import monitor.signals
        if os.getenv('ENABLE_MONITOR_NOTIFICATION') == '1':
            import monitor.notification
