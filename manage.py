#!/usr/bin/env python
"""Django's command-line utility for administrative tasks."""
import os
import sys



def start_celery_worker():
    ip_address = get_node_ip()
    hostname = f"{ip_address}@%h"
    queue = f"node_{ip_address}"
    # 启动 Celery worker
    os.system(f"celery -A celery_tasks.main worker --loglevel=INFO --hostname={hostname} -Q {queue} --concurrency=4")

def main():
    
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'drf_admin.settings.dev')
    try:
        from django.core.management import execute_from_command_line
    except ImportError as exc:
        raise ImportError(
            "Couldn't import Django. Are you sure it's installed and "
            "available on your PYTHONPATH environment variable? Did you "
            "forget to activate a virtual environment?"
        ) from exc
    execute_from_command_line(sys.argv)


if __name__ == '__main__':
    main()
    
