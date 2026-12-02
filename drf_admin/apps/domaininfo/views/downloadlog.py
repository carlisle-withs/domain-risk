import os
from django.conf import settings
from django.http import HttpResponse, FileResponse
from rest_framework.views import APIView
from drf_yasg.utils import swagger_auto_schema
from drf_yasg import openapi
from datetime import datetime

# 假设 PCAP 文件存储的目录为 MEDIA_ROOT/dns_traffic/
PCAP_DIRECTORY = os.path.join(settings.MEDIA_ROOT, "dns_traffic")

def download_pcap(date_str):
    # 获取用户输入的日期（格式：YYYY-MM-DD）
    if not date_str:
        return HttpResponse("日期参数缺失", status=400)
    
    # 验证日期格式
    try:
        date_obj = datetime.strptime(date_str, "%Y-%m-%d")
    except ValueError:
        return HttpResponse("日期格式无效，应该是 YYYY-MM-DD", status=400)

    # 根据日期构建文件名（例如: dns_traffic_2024-11-30_120000.pcap）
    file_prefix = date_obj.strftime("%Y%m%d")  # 获取 YYYYMMDD 格式的日期
    file_name = f"dns_traffic_{file_prefix}*.pcap"  # 用通配符来匹配当天的文件
    
    # 查找匹配的文件
    matching_files = [f for f in os.listdir(PCAP_DIRECTORY) if f.startswith(f"dns_traffic_{file_prefix}") and f.endswith(".pcap")]

    if not matching_files:
        return HttpResponse(f"没有找到 {date_str} 的抓包文件", status=404)

    # 假设当天的文件中有一个符合条件，返回第一个匹配的文件
    file_path = os.path.join(PCAP_DIRECTORY, matching_files[0])

    # 返回文件给客户端
    response = FileResponse(open(file_path, 'rb'))
    response['Content-Type'] = 'application/octet-stream'
    response['Content-Disposition'] = f'attachment; filename="{matching_files[0]}"'
    return response

class querylogListAPIView(APIView):
    @swagger_auto_schema(
        operation_description="日志下载接口",
        manual_parameters=[
            openapi.Parameter('time', openapi.IN_QUERY, description="要获取的日志时间", type=openapi.TYPE_STRING, required=True),
        ],
    )
    def get(self, request):
        # 获取请求参数 'time'
        date_str = request.GET.get('time')
        
        # 调用 download_pcap 函数并返回文件下载响应
        return download_pcap(date_str)
