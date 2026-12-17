import os

from celery import Celery
from kombu import Queue, Exchange
# 为celery程序设置Django配置
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'drf_admin.settings.dev')


# 创建celery应用
app = Celery('admin')

app.conf.timezone = 'Asia/Shanghai'
app.conf.enable_utc = False
if os.name == 'nt':
    # Celery's default prefork pool is unreliable on Windows and can leave
    # tasks stuck in "received" without executing. Use solo locally.
    app.conf.worker_pool = 'solo'
    app.conf.worker_concurrency = 1
# 导入celery配置

app.conf.beat_scheduler = 'django_celery_beat.schedulers:DatabaseScheduler'
from celery.schedules import crontab

app.conf.beat_schedule = {
    'check_node_health_every_3_minutes': {
        'task': 'celery_tasks.resolve.tasks.check_node_health',
        'schedule': crontab(minute='*/3'),  # 每 3 分钟执行一次
    },
    'netprobe_heartbeat_default_node': {
        'task': 'netprobe.tasks.heartbeat_node',
        'schedule': crontab(minute='*/5'),
    },
    'netprobe_aggregate_daily_metrics': {
        'task': 'netprobe.tasks.aggregate_daily_metrics',
        'schedule': crontab(minute='10', hour='0'),
    },
    'netprobe_requeue_probe_jobs': {
        'task': 'netprobe.tasks.requeue_probe_jobs',
        'schedule': crontab(minute='*/1'),
    },
    'dnsrisk_run_due_monitor_profiles': {
        'task': 'dnsrisk.tasks.run_due_monitor_profiles',
        'schedule': crontab(minute='*/1'),
    },
}
app.config_from_object('celery_tasks.config')
# app.autodiscover_tasks()
# 加载celery任务模块
app.autodiscover_tasks()
# celery_tasks 不在 INSTALLED_APPS 里，autodiscover 扫不到；显式注册解析/运维任务模块，
# 否则 worker 收到 resolve / check_node_health 时会报 unregistered task。
app.conf.imports = ('celery_tasks.resolve.tasks',)
app.conf.task_queues = [
    Queue('netprobe_default', Exchange('netprobe_default'), routing_key='netprobe_default'),
    Queue('node_1', Exchange('node_1'), routing_key='node_1'),
    Queue('node_2', Exchange('node_2'), routing_key='node_2'),
]

def route_task_by_location(name, args, kwargs, options, task=None, **extra):
    """
    动态路由函数，根据任务的 `location` 参数决定队列。
    - `name`: 任务名称（如 'celery_tasks.resolve.tasks.resolution_loop'）
    - `args`: 任务的参数列表（以位置传递）
    - `kwargs`: 任务的参数字典（以关键字传递）
    - `options`: 任务的调度选项（如队列、优先级等）
    - `task`: 任务类型（可选）
    """
    if name.startswith('netprobe.tasks') or name.startswith('dnslab.tasks') or name.startswith('dnsrisk.tasks'):
        return {'queue': 'netprobe_default', 'routing_key': 'netprobe_default'}

    # 检查任务的参数 `location`，假设它是 args[4]
    if len(args) >= 5:
        location = args[4]
        if location == 'node_2':
            return {'queue': 'node_2', 'routing_key': 'node_2'}
        elif location == 'node_1':
            return {'queue': 'node_1', 'routing_key': 'node_1'}
    # 默认路由
    return {'queue': 'node_1'}


app.conf.task_routes = (route_task_by_location,)
