
def get_node_ip():
    services = [
        'https://checkip.amazonaws.com',
        'https://ipinfo.io/ip',
        'https://icanhazip.com'
    ]

    for url in services:
        try:
            response = requests.get(url, timeout=3)
            public_ip = response.text.strip()
            return public_ip
            break
        except:
            continue
    else:
        return None



import os
import subprocess
import time
import sys
from django.apps import AppConfig
from django.utils import timezone
from django.apps import apps  # 延迟加载模型
import requests
class MyAppConfig(AppConfig):
    name = 'node'

    def ready(self):
        # 默认禁止在 Django 启动阶段自动拉起 worker。
        # 显式设置 NODE_AUTOSTART_CELERY=1 时才保留旧行为，便于兼容现有部署。
        if os.getenv('NODE_AUTOSTART_CELERY') != '1':
            return

        # 只在 runserver 命令时执行，不在 migrate 时执行
        if 'runserver' not in sys.argv:
            return

        # 延迟导入 Node 模型
        Node = apps.get_model('domaininfo', 'Node')  # 'domaininfo' 是包含 Node 模型的 app 名称

        # 定义 PID 文件路径
        pid_file = '/tmp/celery_worker.pid'

        # 检查是否存在旧的 PID 文件
        if os.path.exists(pid_file):
            with open(pid_file, 'r') as f:
                pid = f.read().strip()
                if pid:
                    try:
                        # 检查进程是否仍在运行
                        subprocess.run(['kill', pid])
                        time.sleep(2)  # 等待进程完全终止
                        # 确认进程已终止
                        while True:
                            result = subprocess.run(['ps', '-p', pid], capture_output=True, text=True)
                            if result.returncode != 0:
                                break  # 进程已终止
                            time.sleep(1)

                        print(f"已杀死旧的 Celery 进程，PID: {pid}")
                    except Exception as e:
                        print(f"杀死 Celery 进程失败: {e}")
            # 删除旧的 PID 文件
            os.remove(pid_file)

        # 获取节点的 IP 地址
        ip = get_node_ip()
        queue_name = f"node_{ip}"  # 创建队列名称

        # 创建或更新 Node 表中的节点信息
        node, created = Node.objects.update_or_create(
            ip_address=ip,
            defaults={
                'ip_address':ip,
                'name': f"node_{ip}",
                'is_alive': True,
                'checked_at': timezone.now(),
                'updated_at': timezone.now(),
            }
        )

        if created:
            print(f"新节点 {ip} 已创建")
        else:
            print(f"节点 {ip} 已更新")

        # 启动新的 Celery worker 并记录 PID
        celery_command = (
            f"celery -A celery_tasks.main worker --loglevel=INFO "
            f"--hostname={ip}@%h -Q {queue_name} --concurrency=4 "
            f"--pidfile={pid_file}"
        )

        subprocess.Popen(celery_command, shell=True)
        print("新的 Celery worker 已启动")
