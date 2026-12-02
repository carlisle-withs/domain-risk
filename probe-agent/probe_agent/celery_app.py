import socket

from celery import Celery
from kombu import Queue

from .config import AgentConfig


config = AgentConfig()

# broker 和结果后端都在远端，连接可能被中间链路静默丢弃成"半开"状态：进程还在，却永远阻塞在无超时的
# 读写上（探针 09-17 就是在 broker 断线后卡死在重连过程里，详见 celery_tasks/config.py 的说明）。
# broker 连接：keepalive 管空闲阻塞，socket 超时管等回包/未被确认/重连过程中的连接，缺一不可。
_SOCKET_OPTS = {
    "socket_timeout": 30,
    "socket_connect_timeout": 10,
}
if hasattr(socket, "TCP_KEEPIDLE"):  # 本地在 Windows 上调试时没有这几个选项，只保留超时
    _SOCKET_OPTS.update(
        {
            "socket_keepalive": True,
            "socket_keepalive_options": {
                socket.TCP_KEEPIDLE: 60,
                socket.TCP_KEEPINTVL: 10,
                socket.TCP_KEEPCNT: 3,
            },
        }
    )

app = Celery("probe_agent")
app.conf.update(
    broker_url=config.celery_broker_url,
    broker_transport_options=dict(_SOCKET_OPTS),
    result_backend=config.celery_result_backend,
    # celery 的 redis 结果后端只读 app.conf 里 redis_socket_* 这组键，prefork 子进程各有一条连接同样需要超时
    redis_socket_timeout=_SOCKET_OPTS["socket_timeout"],
    redis_socket_connect_timeout=_SOCKET_OPTS["socket_connect_timeout"],
    redis_socket_keepalive=bool(_SOCKET_OPTS.get("socket_keepalive")),
    redis_retry_on_timeout=True,
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    enable_utc=True,
    timezone="UTC",
    broker_connection_retry_on_startup=True,
    worker_prefetch_multiplier=max(config.celery_prefetch_multiplier, 1),
    task_default_queue=config.celery_queue,
    task_default_routing_key=config.celery_queue,
    task_queues=[Queue(config.celery_queue, routing_key=config.celery_queue)],
    task_ignore_result=False,
)
app.autodiscover_tasks(["probe_agent"])
