from django.conf import settings
from django.shortcuts import render
from django.http import HttpResponse
import asyncio
import os
import re
from django.utils.timezone import now
from dns import resolver
from dns.asyncresolver import Resolver
import dns.exception
import asyncio
import random
import tldextract
import datetime
import itertools
import async_timeout
import time
import base64
from collections import defaultdict
from django.http import JsonResponse
from rest_framework.response import Response
from rest_framework.views import APIView
from drf_yasg.utils import swagger_auto_schema
from drf_yasg import openapi
from celery_tasks.resolve.tasks import resolution_loop,resolve_domains_periodically
locations = ["node_1", "node_2"]
# 探测节点地址从环境变量读取（.env 的 PROBE_NODE_1_IP / PROBE_NODE_2_IP），代码里不写死
node2ip={
    "node_1": os.getenv("PROBE_NODE_1_IP", "127.0.0.1"),
    "node_2": os.getenv("PROBE_NODE_2_IP", "127.0.0.1"),
}
class resolveListAPIView(APIView):
    @swagger_auto_schema(
        operation_description="域名解析接口",
        manual_parameters=[
            openapi.Parameter('domain', openapi.IN_QUERY, description="待解析的域名", type=openapi.TYPE_STRING,
                              required=True),
        ],
    )
    def get(self, request):
    # 从前端获取 domain 参数，如 ?domain=baidu.com,qq.com
        domain = request.GET.get('domain', '')
        if not domain:
            return JsonResponse({'error': '请检查输入数据：缺少 domain 参数'}, status=400)

        # 按逗号拆分多个域名，剔除掉空字符串
        domain_list = [d.strip() for d in domain.split(',') if d.strip()]
        if not domain_list:
            return JsonResponse({'error': '请检查输入数据：domain 为空'}, status=400)

        # 你要解析的 DNS 服务器列表
        dns_list = ['8.8.8.8']
        
        # 解析类型字典（假设调用任务时需要）
        type_list = {
            'A': '1',
            'AAAA': '0',
            'CNAME': '0',
            'NS': '0'
        }

        if not dns_list or not type_list:
            return JsonResponse({'error': '请检查输入数据：dns_list 或 type_list 为空'}, status=400)

        # 用于收集多个任务的任务 ID
        task_ids = []
        total_tasks = len(domain_list)
        task_group_id = str(uuid.uuid4())
        # 对每个域名分别调用一次 resolution_loop.delay
        for single_domain in domain_list:
            # 每次随机打乱一下 DNS 列表，这里仅作为示例，看具体业务场景是否需要
            random.shuffle(dns_list)

            # 生成 (domain, dns) 的组合列表
            domain_dns_list = list(itertools.product([single_domain], dns_list))

            # 调用异步任务
            for location in locations:
                # 为每个节点发布一份任务
                async_result = resolution_loop.delay(domain_dns_list, type_list,task_group_id,total_tasks,location)
                # 收集任务ID
                task_ids.append(async_result.id)
        resolve_task_group = ResolveTaskGroup(
            task_group_id=task_group_id,
            status="PENDING"
        )
        # 通过 set_task_ids 方法把列表序列化到 task_ids 字段
        resolve_task_group.set_task_ids(task_ids)
        resolve_task_group.save()
        # 返回所有任务 ID
        return Response({
            "task_group_id": task_group_id,
            "status": "PENDING"  # 新创建任务时默认为 PENDING
        }, status=200)
from rest_framework.parsers import MultiPartParser, FormParser
import uuid
class ResolveFileListAPIView(APIView):

    # 配置支持文件上传
    parser_classes = (MultiPartParser, FormParser)

    @swagger_auto_schema(
        operation_description="域名文件解析接口",
        manual_parameters=[
            # 如果需要在接口文档中展示文件上传参数，可这样声明
            openapi.Parameter(
                name="file",
                in_=openapi.IN_FORM,
                type=openapi.TYPE_FILE,
                description="包含域名的文件（每行一个域名）",
                required=True
            )
        ],
    )
    def post(self, request, *args, **kwargs):
        """
        前端以 POST 方式上传一个包含域名的文件（参数名为 file），
        文件中每行一个域名，然后解析出域名后依次调用 resolution_loop.delay 。
        """
        # 获取上传的文件对象
        domain_file = request.FILES.get('file')
        if not domain_file:
            return JsonResponse({'error': '请上传包含域名的文件'}, status=400)

        # 读取文件内容，逐行解析出域名
        domain_list = []
        for line in domain_file:
            domain = line.decode('utf-8').strip()  # 根据文件编码灵活调整
            if domain:
                domain_list.append(domain)

        if not domain_list:
            return JsonResponse({'error': '文件中未检测到有效域名'}, status=400)
        task_group_id = str(uuid.uuid4())
        # 你要解析的 DNS 服务器列表
        dns_list = ['8.8.8.8']
        
        # 解析类型字典
        type_list = {
            'A': '1',
            'AAAA': '0',
            'CNAME': '0',
            'NS': '0'
        }

        if not dns_list or not type_list:
            return JsonResponse({'error': '请检查输入数据：dns_list 或 type_list 为空'}, status=400)

        # 用于收集多个任务的任务 ID
        task_ids = []
        total_tasks = len(domain_list)
        # 对每个域名分别调用一次 resolution_loop.delay
        for single_domain in domain_list:
            # 每次随机打乱一下 DNS 列表，这里仅作为示例
            random.shuffle(dns_list)

            # 生成 (domain, dns) 的组合列表
            domain_dns_list = list(itertools.product([single_domain], dns_list))

            for location in locations:
                # 为每个节点发布一份任务
                async_result = resolution_loop.delay(domain_dns_list, type_list,task_group_id,total_tasks,location)
                # 收集任务ID
                task_ids.append(async_result.id)

        resolve_task_group = ResolveTaskGroup(
            task_group_id=task_group_id,
            status="PENDING"
        )
        # 通过 set_task_ids 方法把列表序列化到 task_ids 字段
        resolve_task_group.set_task_ids(task_ids)
        resolve_task_group.save()
        # 返回所有任务 ID
        return Response({
            "task_group_id":task_group_id,
            "status": "PENDING"  # 新创建任务时默认为 PENDING
        }, status=200)


from rest_framework import status
from celery.result import AsyncResult
import os
import json
from domaininfo.models import TaskResult,ResolveTaskGroup

from datetime import datetime
import pytz


class CheckTaskStatusWithGroupIDAPIView(APIView):
    """
    通过 task_group_id 查询任务状态、结果和完成度
    """

    @swagger_auto_schema(
        operation_description="查询任务状态、结果和完成度接口",
        manual_parameters=[
            openapi.Parameter(
                'task_group_id',
                openapi.IN_QUERY,
                description="任务组 ID",
                type=openapi.TYPE_STRING,
                required=True
            ),
        ],
    )
    def get(self, request, *args, **kwargs):
        # 1. 获取 task_group_id 参数
        task_group_id = request.GET.get('task_group_id', '')
        if not task_group_id:
            return JsonResponse({"error": "请提供 task_group_id 参数"}, status=400)

        # 2. 查询所有与 task_group_id 相关的 TaskResult 记录
        tasks = TaskResult.objects.filter(task_group_id=task_group_id)

        if not tasks.exists():
            return JsonResponse({"error": f"未找到与 task_group_id: {task_group_id} 相关的任务"}, status=404)

        # 3. 统计信息
        tasks_data = []
        # 对于总任务数，这里假设每条 TaskResult 的 total_tasks 相同（即同一个 task_group_id 下的记录应该是同一次任务组）
        # 如果它们可能不同，你需要自己定义如何取。
        total_tasks = tasks.first().total_tasks*2
        
        # 假设所有查询到的 TaskResult 都表示"已完成"的记录
        completed_tasks = tasks.count()  

        # 4. 拼装每条记录数据
        for task in tasks:
            # 解析解析结果（resolution_data）为 Python 对象
            resolution_info = task.get_resolution_data()  # => json.loads(...)
            ip=resolution_info[0][2]
            ip=str(ip).split(",")[0]
            locate = iplocation(ip)
            tasks_data.append({
                "location": task.location,
                "created_at":task.created_at,
                "resolution_data": resolution_info,
                "latitude": locate['latitude'],
                "longitude": locate['longitude'],
            })

        # 5. 计算完成度
        if total_tasks <= 0:
            completion_percentage = 100.0
        else:
            completion_percentage = (completed_tasks / total_tasks) * 100
        
        # 6. 返回任务组的状态、结果和完成度
        return Response({
            "task_group_id": task_group_id,
            "total_tasks": total_tasks,
            "completed_tasks": completed_tasks,
            "completion_percentage": f"{completion_percentage:.2f}%",
            "tasks": tasks_data
        }, status=200)
class DeleteTasksByGroupIDAPIView(APIView):
    """
    删除与 task_group_id 相关的任务数据
    """

    @swagger_auto_schema(
        operation_description="根据任务组 ID 删除与其相关的任务数据",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                'task_group_id': openapi.Schema(
                    type=openapi.TYPE_ARRAY,
                    items=openapi.Schema(type=openapi.TYPE_STRING),
                    description="任务组 ID 列表或单个任务组 ID（字符串）",
                ),
            },
            required=['task_group_id'],  # task_group_id 是必填项
        ),
    )
    def post(self, request, *args, **kwargs):
        try:
            # 1. 解析请求 JSON
            data = json.loads(request.body)
            task_group_ids = data.get('task_group_id', [])

            # 2. 如果是字符串，转成列表
            if isinstance(task_group_ids, str):
                task_group_ids = [task_group_ids]

            # 3. 验证
            if not isinstance(task_group_ids, list) or not task_group_ids:
                return JsonResponse({"error": "请提供有效的 task_group_id 列表"}, status=400)

            # 4. 遍历要删除的任务组 ID
            deleted_count = 0
            for task_group_id in task_group_ids:
                # 根据模型字段 task_group_id 来匹配
                tasks = TaskResult.objects.filter(task_group_id=task_group_id)
                deleted_count += tasks.count()
                tasks.delete()
                task2=ResolveTaskGroup.objects.filter(task_group_id=task_group_id)
                task2.delete()

            return JsonResponse({"message": f"成功删除 {deleted_count} 条任务数据"}, status=200)

        except json.JSONDecodeError:
            return JsonResponse({"error": "请求体必须是有效的 JSON 格式"}, status=400)
        except Exception as e:
            return JsonResponse({"error": str(e)}, status=500)

from io import BytesIO
from django.http import HttpResponse, JsonResponse
from openpyxl import Workbook

class ExportProbeResultXLSXView(APIView):
    """
    根据 task_group_id 导出探测结果为 XLSX 文件
    GET /export_result?task_group_id=<uuid>
    """

    @swagger_auto_schema(
        operation_description="根据 task_group_id 导出探测结果为 Excel 文件 (使用 io.BytesIO)",
        manual_parameters=[
            openapi.Parameter(
                name='task_group_id',
                in_=openapi.IN_QUERY,
                description="任务组 ID",
                type=openapi.TYPE_STRING,
                required=True
            )
        ],
    )
    def get(self, request, *args, **kwargs):
        task_group_id = request.GET.get('task_group_id', '')
        if not task_group_id:
            return JsonResponse({"error": "缺少 task_group_id 参数"}, status=400)

        # 1) 查询数据库中符合该 task_group_id 的记录
        queryset = TaskResult.objects.filter(task_group_id=task_group_id)
        if not queryset.exists():
            return JsonResponse({"error": f"未找到 task_group_id={task_group_id} 的记录"}, status=404)

        # 2) 创建 Excel 工作簿
        wb = Workbook()
        ws = wb.active
        ws.title = "Probe Results"

        # 3) 写表头
        headers = [
            "location",
            "created_at",
            "domain",
            "dns_server",
            "ip",
            "cname",
            "field5",
            "field6",
            "status",
            "query_time",
        ]
        ws.append(headers)

        # 4) 遍历查询结果，写入数据
        for record in queryset:
            location = record.location
            created_at = record.created_at.isoformat()

            # 解析 resolution_data (JSON)
            try:
                resolution_data = json.loads(record.resolution_data)
            except (ValueError, TypeError):
                resolution_data = []

            # 每条 resolution_data 通常是二维数组
            # 例如:
            # [
            #   ["com.yiche.com", "local_dns", "203.0.113.102", "yz1.ycgslb.com", null, null, "NOERROR", "0.010959625244140625"],
            #   ...
            # ]
            for row_item in resolution_data:
                domain_val     = row_item[0] if len(row_item) > 0 else ""
                dns_server_val = row_item[1] if len(row_item) > 1 else ""
                ip_val         = row_item[2] if len(row_item) > 2 else ""
                cname_val      = row_item[3] if len(row_item) > 3 else ""
                field5_val     = row_item[4] if len(row_item) > 4 else ""
                field6_val     = row_item[5] if len(row_item) > 5 else ""
                status_val     = row_item[6] if len(row_item) > 6 else ""
                query_time_val = row_item[7] if len(row_item) > 7 else ""

                ws.append([
                    location,
                    created_at,
                    domain_val,
                    dns_server_val,
                    ip_val,
                    cname_val,
                    field5_val,
                    field6_val,
                    status_val,
                    query_time_val,
                ])

        # 5) 使用 BytesIO 保存 Excel 到内存
        output = BytesIO()
        wb.save(output)
        output.seek(0)  # 将文件指针移到起始位置

        # 6) 以文件下载形式返回
        filename = f"probe_result_{task_group_id}.xlsx"
        response = HttpResponse(
            content=output.getvalue(),
            content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        )
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response

class ListTaskGroupIDsAPIView(APIView):
    """
    返回数据库中全部的 task_group_id
    """

    @swagger_auto_schema(
        operation_description="获取数据库中所有 task_group_id",
    )
    def get(self, request, *args, **kwargs):
        # 查询数据库中的所有 task_group_id
        task_groups = ResolveTaskGroup.objects.all().order_by('created_at')
        task_group_ids = list(task_groups.values_list('task_group_id', flat=True))
        task_times=list(task_groups.values_list('created_at', flat=True))
        # 返回结果
        return Response({
            "task_group_ids": task_group_ids,
            "task_times": task_times,
            "total_count": len(task_group_ids),
        }, status=200)



import requests
from requests.auth import HTTPBasicAuth



class CeleryNodeInfoAPIView(APIView):
    """
    返回运维关键参数
    """
    @swagger_auto_schema(
        operation_description="获取 Celery 节点的运维关键参数",
    )
    def get(self, request, *args, **kwargs):
        try:
            # Flower API 地址与凭据从环境变量读取，不在代码里保存口令
            flower_api_url = os.getenv("FLOWER_API_URL", "").strip() or getattr(settings, "FLOWER_API_URL", "")
            flower_user = os.getenv("FLOWER_AUTH_USER", "").strip() or getattr(settings, "FLOWER_AUTH_USER", "")
            flower_password = os.getenv("FLOWER_AUTH_PASSWORD", "").strip() or getattr(settings, "FLOWER_AUTH_PASSWORD", "")
            if not flower_api_url:
                return Response({"error": "未配置 FLOWER_API_URL，无法获取 Flower 节点状态"}, status=503)
            auth = HTTPBasicAuth(flower_user, flower_password) if flower_user else None

            # 调用 Flower API
            response = requests.get(flower_api_url, auth=auth, timeout=10)
            response.raise_for_status()

            # Flower 返回的完整数据
            flower_data = response.json()

            # 提取运维关键参数
            ops_info = {}
            for node_name, node_data in flower_data.items():
                ops_info[node_name] = {
                    "queues": [queue["name"] for queue in node_data.get("active_queues", [])],
                    "status": node_data.get("status", "ONLINE" if node_data else "OFFLINE"),
                    "total_tasks": sum(node_data.get("stats", {}).get("total", {}).values()),
                    "uptime_seconds": node_data.get("stats", {}).get("uptime"),
                    "max_concurrency": node_data.get("stats", {}).get("pool", {}).get("max-concurrency"),
                    "processes": node_data.get("stats", {}).get("pool", {}).get("processes", []),
                }

            return Response(ops_info, status=200)

        except requests.RequestException as e:
            return Response({"error": f"无法获取 Flower 节点状态: {str(e)}"}, status=500)
from celery_tasks.main import app
import IP2Location
def iplocation(ip):
    
    current_dir = os.path.dirname(os.path.abspath(__file__))
    # 构造数据库文件的绝对路径
    database_path = os.path.join(current_dir, 'IP2LOCATION-LITE-DB5.IPV6.BIN')
    print(database_path)
    ip2location = IP2Location.IP2Location(database_path)
    response = ip2location.get_all(ip)
    location = {
        "country": response.country_long,
        "region": response.region,
        "city": response.city,
        "latitude": response.latitude,
        "longitude": response.longitude
    }
    return location
class FlowerNodesStatusAPIView(APIView):
    def get(self, request, *args, **kwargs):
        try:
            inspector = app.control.inspect()

            ping_result = inspector.ping() or {}
            active_result = inspector.active() or {}
            registered_result = inspector.registered_tasks() or {}
            
            # 通过 active_result 的 keys 获取已知节点列表
            node_names = list(active_result.keys())

            # 同时获取 stats() 用于统计任务成功 / 失败 / 总数 等信息
            stats_result = inspector.stats() or {}

            node_status = {}
            for node_name in node_names:
                is_online = node_name in ping_result

                # 为了提取 IP，先获取不带 @hostname 的短节点名
                ip_address = node_name.split('@')[0]
                locate = iplocation(ip_address)

                # 从 stats() 中尝试拿到统计信息
                # （注意：有些 Celery 版本并不包含 'failed' 之类字段，请根据实际情况处理）
                node_stats = stats_result.get(node_name, {})
                total_tasks_dict = node_stats.get("total", {})

                # total_tasks_dict 里一般是 { "tasks.add": 10, "tasks.mul": 3, ... }
                # 如果有 "failed" 这样的指标（有些场景下 key 会是 "failed"），可以直接拿
                failed_count = total_tasks_dict.get("failed", 0)

                # 计算所有任务名称的执行总和，作为“已执行任务总数”
                total_executed = sum(total_tasks_dict.values())

                # 简单假设：成功数 = 已执行总数 - 失败数（可能不完全准确，仅供演示）
                succeeded_count = total_executed - failed_count

                node_status[node_name] = {
                    "status": "ONLINE" if is_online else "OFFLINE",
                    "ip": ip_address,
                    "latitude": locate['latitude'],
                    "longitude": locate['longitude'],
                    "active_tasks": len(active_result.get(node_name, [])),
                    "registered_tasks": registered_result.get(node_name, []),
                    "total_executed_tasks": total_executed,
                    "failed_tasks": failed_count,
                    "succeeded_tasks": succeeded_count
                }

            return Response(node_status, status=200)

        except Exception as e:
            return Response({
                "error": f"无法获取 Celery 实时状态: {str(e)}"
            }, status=500)

from django.db import connections
class DnsUpdatesAPIView(APIView):
    """
    获取 `dns_data.updates` 表中全部记录并以 JSON 返回。
    """

    def get(self, request, *args, **kwargs):
        try:
            # 使用 `connections` 获取 `dns-data` 数据库连接
            with connections['dns_data'].cursor() as cursor:
                # SQL 查询
                query = """
                    SELECT 
                        id, 
                        domain_name, 
                        changed_field, 
                        old_value, 
                        new_value, 
                        alert_level, 
                        alert_type, 
                        resolved_status, 
                        change_time
                    FROM updates
                """
                cursor.execute(query)
                # 获取查询结果
                columns = [col[0] for col in cursor.description]
                rows = cursor.fetchall()
                data = [dict(zip(columns, row)) for row in rows]

            return Response({"data": data}, status=200)

        except Exception as e:
            # 捕获异常并返回详细的错误信息，包括堆栈
            error_detail = traceback.format_exc()
            return Response({
                "msg": "请求失败",
                "errors": str(e),
                "trace": error_detail,
                "code": 1,
                "data": {}
            }, status=500)





#定时任务
from django_celery_beat.models import PeriodicTask, CrontabSchedule
from domaininfo.models import PeriodicResolveTask
class PeriodicResolveAPIView(APIView):
    """
    创建周期性域名解析任务接口，周期性任务将由 Celery Beat 调度。
    """
    parser_classes = (MultiPartParser, FormParser)

    @swagger_auto_schema(
        operation_description="创建周期性域名解析任务接口",
        manual_parameters=[
            openapi.Parameter(
                name="file",
                in_=openapi.IN_FORM,
                type=openapi.TYPE_FILE,
                description="包含域名的文件（每行一个域名）",
                required=True
            ),
            openapi.Parameter(
                name="task_name",
                in_=openapi.IN_FORM,
                type=openapi.TYPE_STRING,
                description="周期任务名称(请确保唯一)",
                required=True
            ),
            openapi.Parameter(
                name="cron_minute",
                in_=openapi.IN_FORM,
                type=openapi.TYPE_STRING,
                description="Crontab - 分钟，默认为 *",
                required=False
            ),
            openapi.Parameter(
                name="cron_hour",
                in_=openapi.IN_FORM,
                type=openapi.TYPE_STRING,
                description="Crontab - 小时，默认为 *",
                required=False
            ),
            openapi.Parameter(
                name="cron_day_of_week",
                in_=openapi.IN_FORM,
                type=openapi.TYPE_STRING,
                description="Crontab - 星期几, 默认为 *",
                required=False
            ),
            openapi.Parameter(
                name="cron_day_of_month",
                in_=openapi.IN_FORM,
                type=openapi.TYPE_STRING,
                description="Crontab - 日期, 默认为 *",
                required=False
            ),
            openapi.Parameter(
                name="cron_month_of_year",
                in_=openapi.IN_FORM,
                type=openapi.TYPE_STRING,
                description="Crontab - 月份, 默认为 *",
                required=False
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        """
        上传域名文件 + cron 参数，创建一个周期任务(PeriodicTask)。
        
        后续 Celery Beat 会在指定 cron 触发 resolution_loop(...)，实现周期性解析任务。
        """
        # 1. 获取上传的文件对象
        domain_file = request.FILES.get('file')
        if not domain_file:
            return JsonResponse({'error': '请上传包含域名的文件'}, status=400)

        # 2. 读取文件内容，逐行解析出域名
        domain_list = []
        for line in domain_file:
            domain = line.decode('utf-8').strip()
            if domain:
                domain_list.append(domain)

        if not domain_list:
            return JsonResponse({'error': '文件中未检测到有效域名'}, status=400)

        # 3. 获取前端传来的周期任务名称
        task_name = request.POST.get('task_name')
        if not task_name:
            return JsonResponse({'error': '请提供周期任务名称(task_name)'}, status=400)

        # 检查是否存在同名任务
        if PeriodicTask.objects.filter(name=task_name).exists():
            return JsonResponse({'error': f'已存在同名周期任务: {task_name}'}, status=400)

        # 4. 解析 cron 参数(若为空则使用 '*')
        cron_minute = request.POST.get('cron_minute', '*').strip()
        cron_hour = request.POST.get('cron_hour', '*').strip()
        cron_day_of_week = request.POST.get('cron_day_of_week', '*').strip()
        cron_day_of_month = request.POST.get('cron_day_of_month', '*').strip()
        cron_month_of_year = request.POST.get('cron_month_of_year', '*').strip()

        # 5. 构造 DNS 列表、解析类型列表 (可固定，也可改为前端传参)
        dns_list = ['8.8.8.8']
        type_list = {
            'A': '1',
            'AAAA': '0',
            'CNAME': '0',
            'NS': '0'
        }

        # 6. 创建/获取 CrontabSchedule
        schedule, created = CrontabSchedule.objects.get_or_create(
            minute=cron_minute,
            hour=cron_hour,
            day_of_week=cron_day_of_week,
            day_of_month=cron_day_of_month,
            month_of_year=cron_month_of_year,
            timezone='UTC',  # 你可以根据需求设置为特定时区
        )

        # 7. 创建 PeriodicTask
        task_group_id = str(uuid.uuid4())

        domain_dns_list = []
        for single_domain in domain_list:
            random.shuffle(dns_list)
            domain_dns_list += list(itertools.product([single_domain], dns_list))
        total_tasks=len(domain_list)
        resolution_args = [
            domain_list,  # 第1个参数
            dns_list,
            type_list,        # 第2个参数
            task_group_id,    # 第3个参数
            total_tasks, # 第4个参数
        ]

        periodic_task = PeriodicTask.objects.create(
            crontab=schedule,
            name=task_name,  # 必须唯一
            task='celery_tasks.resolve.tasks.resolve_domains_periodically',  # 修改为实际任务路径
            args=json.dumps(resolution_args),
            enabled=True
        )

        # 8. 保存周期任务信息到数据库
        resolve_task_group = PeriodicResolveTask(
            period_task_id=task_group_id,
            status="PENDING"
        )
        # resolve_task_group.set_task_ids([periodic_task.id])
        resolve_task_group.save()

        
        # 9. 返回给前端
        return Response({
            "message": "周期性任务创建成功",
            "task_name": task_name,
            "cron": {
                "minute": cron_minute,
                "hour": cron_hour,
                "day_of_week": cron_day_of_week,
                "day_of_month": cron_day_of_month,
                "month_of_year": cron_month_of_year
            },
            "task_group_id": task_group_id
        }, status=status.HTTP_200_OK)

from domaininfo.serializers import PeriodicTaskSerializer
#展示定时任务
class PeriodicTaskListView(APIView):
    @swagger_auto_schema(
        operation_description="获取历史周期任务",
    )
    def get(self, request):
       # 获取所有PeriodicTask对象
        periodic_tasks = PeriodicTask.objects.all()

        # 构建任务信息列表
        tasks_data = []
        for periodic_task in periodic_tasks:
            # 获取crontab_id字段，并根据crontab_id查询CrontabSchedule
            crontab_schedule = None
            if periodic_task.crontab:
                crontab_schedule = CrontabSchedule.objects.filter(id=periodic_task.crontab.id).first()

            task_info = {
                'id':periodic_task.id,
                'name': periodic_task.name,
                'args': periodic_task.args,
                'date_changed': periodic_task.date_changed,
                'crontab_id': periodic_task.crontab.id if periodic_task.crontab else None,
                'crontab_schedule': {
                    'minute': crontab_schedule.minute if crontab_schedule else None,
                    'hour': crontab_schedule.hour if crontab_schedule else None,
                    'day_of_week': crontab_schedule.day_of_week if crontab_schedule else None,
                    'day_of_month': crontab_schedule.day_of_month if crontab_schedule else None,
                    'month_of_year': crontab_schedule.month_of_year if crontab_schedule else None,
                } if crontab_schedule else None
            }

            tasks_data.append(task_info)

        # 返回所有任务信息的JsonResponse
        return JsonResponse({'tasks': tasks_data})

# 删除周期任务
class DeletePeriodicTaskListView(APIView):
    @swagger_auto_schema(
        operation_description="删除周期任务",
         manual_parameters=[
            openapi.Parameter(
                name='id',
                in_=openapi.IN_QUERY,
                description="周期ID",
                type=openapi.TYPE_STRING,
                required=True
            )
         ]
    )
    def get(self, request):
        id = request.GET.get('id', '')
        try:
            # 获取周期性任务
            periodic_task = PeriodicTask.objects.get(id=id)

            # 获取关联的 CrontabSchedule 对象
            crontab_schedule = CrontabSchedule.objects.filter(id=periodic_task.crontab.id).first()
            # 删除周期性任务
            periodic_task.delete()

            # 如果 CrontabSchedule 没有其他任务关联，删除 CrontabSchedule
            if crontab_schedule and not CrontabSchedule.objects.filter(id=crontab_schedule.id).exists():
                crontab_schedule.delete()

            return JsonResponse({"message": "Periodic task and associated crontab schedule deleted successfully."}, status=200)

        except PeriodicTask.DoesNotExist:
            return JsonResponse({"error": "PeriodicTask with the given id does not exist."}, status=404)
        except Exception as e:
            return JsonResponse({"error": str(e)}, status=500)





class CheckPeriodicTaskStatusWithPeridodIDAPIView(APIView):
    """
    通过 period_task_id 查询周期任务状态、结果和完成度
    """

    @swagger_auto_schema(
        operation_description="查询周期任务状态、结果和完成度接口",
        manual_parameters=[
            openapi.Parameter(
                'period_task_id',
                openapi.IN_QUERY,
                description="周期任务 ID",
                type=openapi.TYPE_STRING,
                required=True
            ),
        ],
    )
    def get(self, request, *args, **kwargs):
        # 1. 获取 period_task_id 参数
        period_task_id = request.query_params.get('period_task_id')

        if not period_task_id:
            return JsonResponse({"error": "Missing period_task_id parameter"}, status=status.HTTP_400_BAD_REQUEST)

        # 2. 根据 period_task_id 获取所有对应的任务
        tasks = PeriodicResolveTask.objects.filter(period_task_id=period_task_id)

        if not tasks.exists():
            # 3. 如果没有找到任何任务，返回 404 错误
            return JsonResponse({"error": "No tasks found for the given period_task_id"}, status=status.HTTP_404_NOT_FOUND)

        # 4. 构建返回的数据，返回所有匹配的 task_group_id 和 updated_at
        data = []
        for task in tasks:
            task_data = {
                "task_group_id": task.task_group_id,
                "updated_at": task.updated_at.isoformat()  # 返回 ISO 格式的时间字符串
            }
            data.append(task_data)

        # 5. 返回 JSON 响应
        return JsonResponse({"tasks": data})


from django_celery_results.models import TaskResult as CeleryTaskResult


class CheckPeriodicTaskStatusAPIView(APIView):
    """
    通过 task_group_id 查询 周期任务状态、结果和完成度
    """

    @swagger_auto_schema(
        operation_description="查询周期任务状态、结果和完成度接口",
        manual_parameters=[
            openapi.Parameter(
                'task_group_id',
                openapi.IN_QUERY,
                description="任务组 ID",
                type=openapi.TYPE_STRING,
                required=True
            ),
        ],
    )
    def get(self, request, *args, **kwargs):
            # 1. 获取 task_group_id 参数
            task_group_id = request.GET.get('task_group_id', '')
            if not task_group_id:
                return JsonResponse({"error": "请提供 task_group_id 参数"}, status=400)

            # 2. 获取与 task_group_id 相关的 PeriodicResolveTask 记录
            period_task = PeriodicResolveTask.objects.filter(task_group_id=task_group_id).first()

            if not period_task:
                return JsonResponse({"error": f"未找到与 task_group_id: {task_group_id} 相关的周期性任务"}, status=404)

            # 获取 periodicresolvetask 中的 task_ids 列表
            # If task_ids is stored as a JSON string, deserialize it first
            task_ids = period_task.task_ids

            if isinstance(task_ids, str):  # If task_ids is a JSON string
                task_ids = json.loads(task_ids)  # Deserialize it to a Python list

            if not isinstance(task_ids, list):
                return JsonResponse({"error": "task_ids 格式不正确"}, status=400)

            # 3. 查询所有与 task_ids 相关的 CeleryTaskResult 记录
            tasks = CeleryTaskResult.objects.filter(task_id__in=task_ids)  # Filter using task_ids list

            if not tasks.exists():
                return JsonResponse({"error": f"未找到与 task_group_id: {task_group_id} 相关的任务"}, status=404)

            # 4. 统计信息
            tasks_data = []
            


            # 5. 拼装每条记录数据
            for task in tasks:
                resolution_info = task.result  # => json.loads(...)

                # ip = resolution_info[0][2]
                # ip = str(ip).split(",")[0]
                # locate = iplocation(ip)
                tasks_data.append({
                    # "location": task.location,
                    # "created_at": task.created_at,
                    "date_done":task.date_done,
                    "resolution_data": resolution_info,
                    # "latitude": locate['latitude'],
                    # "longitude": locate['longitude'],
                })

            # 6. 计算完成度
            # if total_tasks <= 0:
            #     completion_percentage = 100.0
            # else:
            #     completion_percentage = (completed_tasks / total_tasks) * 100
            
            # 7. 返回任务组的状态、结果和完成度
            return Response({
                "task_group_id": task_group_id,
                "tasks": tasks_data
            }, status=200)


class digAPIView(APIView):
    @swagger_auto_schema(
        operation_description="域名解析接口",
        manual_parameters=[
            openapi.Parameter('domain', openapi.IN_QUERY, description="待解析的域名", type=openapi.TYPE_STRING,
                              required=True),
        ],
    )
    def get(self, request):
        # 从前端获取 domain 参数，如 ?domain=baidu.com,qq.com
        domain = request.GET.get('domain', '')
        if not domain:
            return JsonResponse({'error': '请检查输入数据：缺少 domain 参数'}, status=400)

        # 按逗号拆分多个域名，剔除掉空字符串
        domain_list = [d.strip() for d in domain.split(',') if d.strip()]
        if not domain_list:
            return JsonResponse({'error': '请检查输入数据：domain 为空'}, status=400)

        # 你要解析的 DNS 服务器列表
        # dns_list = ['8.8.8.8', '114.114.114.114', 'local_dns']
        dns_list = ['8.8.8.8', '114.114.114.114']

        # 解析类型字典（假设调用任务时需要）
        type_list = {
            'A': '1',
            'AAAA': '0',
            'CNAME': '0',
            'NS': '0'
        }

        if not dns_list or not type_list:
            return JsonResponse({'error': '请检查输入数据：dns_list 或 type_list 为空'}, status=400)

        # 用于收集多个任务的任务 ID
        task_ids = []
        total_tasks = len(domain_list)
        task_group_id = str(uuid.uuid4())

        # 获取实时在线节点列表
        active_nodes = self.get_active_nodes()

        if not active_nodes:
            return JsonResponse({'error': '没有在线节点可用'}, status=400)

        # 对每个域名分别调用一次 resolution_loop.delay
        for single_domain in domain_list:
            # 每次随机打乱一下 DNS 列表，这里仅作为示例，看具体业务场景是否需要
            random.shuffle(dns_list)

            # 生成 (domain, dns) 的组合列表
            domain_dns_list = list(itertools.product([single_domain], dns_list))

            # 通过动态获取的在线节点发布任务
            for location in active_nodes:
                print(f"Sending task with args: {domain_dns_list}, {type_list}, {task_group_id}, {total_tasks}, {location}")
                # 通过 send_task 方法发送任务，使用节点名作为队列名
                # async_result = app.send_task('resolve',
                #                              args=[domain_dns_list, type_list, task_group_id, total_tasks, location],
                #                              queue=location)  # 使用 location 作为队列名
                async_result = app.send_task('dig',
                                             args=[domain_list, dns_list ,type_list, task_group_id],
                                             queue=location)  # 使用 location 作为队列名

                print(f"Task ID for {location}: {async_result.id}")
                task_ids.append(async_result.id)

        resolve_task_group = ResolveTaskGroup(
            task_group_id=task_group_id,
            status="PENDING"
        )
        resolve_task_group.set_task_ids(task_ids)
        resolve_task_group.save()

        return Response({
            "task_group_id": task_group_id,
            "status": "PENDING"  # 新创建任务时默认为 PENDING
        }, status=200)

    def get_active_nodes(self):
        # 调用 FlowerNodesStatusAPIView 获取当前在线节点列表
        try:
            inspector = app.control.inspect()
            ping_result = inspector.ping()  # 获取在线节点的 ping 响应
            active_result = inspector.active()  # 获取正在执行的任务

            node_names = []
            if active_result:
                node_names = list(active_result.keys())  # 例如 ['node_1@hostname', 'node_2@hostname']

            active_nodes = []
            for node_name in node_names:
                is_online = node_name in ping_result
                if is_online:
                    nodename = node_name.split('@')[0]  # 获取节点名
                    active_nodes.append(nodename)

            return active_nodes

        except Exception as e:
            return []  # 如果获取节点列表失败，返回空列表

