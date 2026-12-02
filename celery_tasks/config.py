
import os
import socket


broker_url = os.getenv("CELERY_BROKER_URL", "redis://127.0.0.1:6379/2")  # 真实 broker（含口令）在 .env 里配置
result_backend = os.getenv("CELERY_RESULT_BACKEND", "django-db")
# result_backend = 'redis://:<REDIS_PWD>@127.0.0.1:6677/3'  # 默认不开启,后端用于存储任务结果（逻辑删除）
result_expires = int(os.getenv("CELERY_RESULT_EXPIRES", "3600"))
# 允许的内容类型
accept_content = ["json"]
broker_connection_retry_on_startup = os.getenv("CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP", "true").lower() == "true"
# 任务序列化格式
task_serializer = "json"
# Worker 并发数（可选）
worker_concurrency = int(os.getenv("CELERY_WORKER_CONCURRENCY", "4"))

# broker 在远端。链路被中间设备静默丢弃时连接会变成"半开"：本机看仍是 ESTAB，服务端早已没有这条连接，
# 进程会永远阻塞在无超时的读写上，不报错也不退出（worker/beat/探针假死的根因）。
# TCP keepalive 管空闲阻塞的连接（消费者阻塞在 BRPOP 上），socket 超时管等回包/未被确认/重连过程中的连接，缺一不可。
# 排障时可用 CELERY_BROKER_SOCKET_KEEPALIVE=false 整体关闭。
broker_transport_options = {}
if os.getenv("CELERY_BROKER_SOCKET_KEEPALIVE", "true").lower() == "true":
    broker_transport_options = {
        "socket_timeout": 30,
        "socket_connect_timeout": 10,
    }
    if hasattr(socket, "TCP_KEEPIDLE"):  # Windows 没有这几个选项，只保留超时
        broker_transport_options.update(
            {
                "socket_keepalive": True,
                "socket_keepalive_options": {
                    socket.TCP_KEEPIDLE: 60,
                    socket.TCP_KEEPINTVL: 10,
                    socket.TCP_KEEPCNT: 3,
                },
            }
        )
