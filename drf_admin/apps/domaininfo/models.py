from django.db import models
import json

class TaskResult(models.Model):
    task_group_id = models.CharField(max_length=64, help_text="任务组唯一ID")  # 任务组ID
    # task_id=models.CharField(max_length=64, help_text="子任务ID")
    total_tasks = models.IntegerField(help_text="任务总数")                  # 总任务数量
    location = models.CharField(max_length=64, help_text="节点位置")         # 节点位置
    resolution_data = models.TextField(help_text="解析结果")                 # 使用 TextField 存储 JSON 数据
    created_at = models.DateTimeField(auto_now_add=True, help_text="创建时间") # 记录创建时间

    def set_resolution_data(self, data):
        """将 Python 对象转为 JSON 字符串存储"""
        self.resolution_data = json.dumps(data)

    def get_resolution_data(self):
        """将 JSON 字符串解析为 Python 对象"""
        return json.loads(self.resolution_data)

    def __str__(self):
        return f"TaskGroup: {self.task_group_id} | Location: {self.location} | Created: {self.created_at}"


import uuid
from django.core.serializers.json import DjangoJSONEncoder

class ResolveTaskGroup(models.Model):
    """
    用于存储一组解析任务（task_group_id）及对应的所有 Celery 任务 ID。
    """

    # 将 task_group_id 作为主键，使用 CharField 或 UUIDField 均可
    # 如果使用 CharField，需要自己生成 UUID；使用 UUIDField 可自动生成。
    task_group_id = models.CharField(
        max_length=36,  # UUID 长度36
        help_text="唯一标识这一组解析任务的UUID"
    )
    # 存储 Celery 任务 ID 列表，比如 ["88c984be-xxx", "99d52709-xxx", ...]
    # 可以用 TextField + json.dumps，或 Django 3.1+ 的 JSONField
    task_ids = models.TextField(
        help_text="所有 Celery 任务的 ID 列表，以 JSON 格式存储",
        blank=True
    )
    # 记录任务组的状态，示例：PENDING / RUNNING / SUCCESS / FAILURE 等
    status = models.CharField(
        max_length=20,
        default="PENDING",
        help_text="任务组的状态"
    )
    created_at = models.DateTimeField(auto_now_add=True, help_text="创建时间")
    updated_at = models.DateTimeField(auto_now=True, help_text="更新时间")

    def set_task_ids(self, task_ids_list):
        """
        将 Python 列表序列化为 JSON 字符串，写入 task_ids
        """
        self.task_ids = json.dumps(task_ids_list, cls=DjangoJSONEncoder)

    def get_task_ids(self):
        """
        将 task_ids 反序列化为 Python 列表
        """
        try:
            return json.loads(self.task_ids)
        except (ValueError, TypeError):
            return []

    def __str__(self):
        return f"TaskGroup {self.task_group_id} - Status: {self.status}"
# models.py

import json
import uuid
from django.db import models
from django_celery_beat.models import PeriodicTask




class PeriodicResolveTask(models.Model):
    """
    新增的模型: 用来存储用户通过前端创建的"周期性"任务信息
    """
    task_group_id = models.CharField(max_length=36, default=uuid.uuid4, editable=False)
    period_task_id = models.CharField(max_length=36, default=uuid.uuid4, editable=False)
    status = models.CharField(max_length=20, default="PENDING")  # 任务的状态
    task_ids = models.TextField(default='[]')  # 使用 TextField 存储 JSON 数据，默认值为空列表
    created_at = models.DateTimeField(auto_now_add=True)  # 任务创建时间
    updated_at = models.DateTimeField(auto_now=True)  # 最后更新时间

    def set_task_ids(self, task_ids):
        """
        将任务 ID 列表转换为 JSON 格式字符串并保存。
        """
        self.task_ids = json.dumps(task_ids)  # 将列表转换为 JSON 字符串
        self.save()

    def get_task_ids(self):
        """
        将存储的 JSON 字符串转换为 Python 列表。
        """
        return json.loads(self.task_ids)  # 将 JSON 字符串解析为列表

    def __str__(self):
        return f"Task Group: {self.task_group_id} | Status: {self.status}"



class Node(models.Model):
    name = models.CharField(max_length=255, unique=True)       # 节点名称
    ip_address = models.GenericIPAddressField()                # IP 地址
    is_alive = models.BooleanField(default=False)              # 是否存活
    checked_at = models.DateTimeField(null=True, blank=True)   # 最后检查时间
    created_at = models.DateTimeField(auto_now_add=True)       # 创建时间
    updated_at = models.DateTimeField(auto_now=True)           # 更新时间