


from showsql.models import DigData, PingData, WhoisData
from showsql.serializers import DigDataSerializer, PingDataSerializer, WhoisDataSerializer

from drf_yasg import openapi
from drf_yasg.utils import swagger_auto_schema
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status

class DNSDataView(APIView):
    @swagger_auto_schema(
        operation_description="获取 DNS 数据，包括 dig、ping、whois 信息",
        manual_parameters=[
            openapi.Parameter(
                name="data_type",
                in_=openapi.IN_PATH,
                description="数据类型，可选值为 'dig', 'ping', 'whois'",
                type=openapi.TYPE_STRING,
                required=True
            ),
            openapi.Parameter(
                name="page",
                in_=openapi.IN_QUERY,
                description="分页页码，默认为 1",
                type=openapi.TYPE_INTEGER,
                required=False
            ),
            openapi.Parameter(
                name="size",
                in_=openapi.IN_QUERY,
                description="每页大小，默认为 10",
                type=openapi.TYPE_INTEGER,
                required=False
            ),
            openapi.Parameter(
                name="search",
                in_=openapi.IN_QUERY,
                description="搜索关键词，按域名模糊搜索",
                type=openapi.TYPE_STRING,
                required=False
            ),
        ],
    )
    def get(self, request, *args, **kwargs):
        try:
            data_type = kwargs.get('data_type', None)
            page = int(request.query_params.get('page', 1))
            size = int(request.query_params.get('size', 10))
            search = request.query_params.get('search', '').strip()

            if page <= 0 or size <= 0:
                return Response({"error": "Pagination parameters 'page' and 'size' must be positive integers."},
                                status=status.HTTP_400_BAD_REQUEST)

            if data_type == 'dig':
                model = DigData
                serializer_class = DigDataSerializer
            elif data_type == 'ping':
                model = PingData
                serializer_class = PingDataSerializer
            elif data_type == 'whois':
                model = WhoisData
                serializer_class = WhoisDataSerializer
            else:
                return Response({"error": f"Invalid 'type' parameter: '{data_type}'. Must be one of 'dig', 'ping', or 'whois'."},
                                status=status.HTTP_400_BAD_REQUEST)

            # 使用指定数据库
            queryset = model.objects.using('dns_data').all()

            if search:
                queryset = queryset.filter(domain_name__icontains=search)

            queryset = queryset.order_by('-query_time')
            total_records = queryset.count()

            start = (page - 1) * size
            end = start + size
            paginated_queryset = queryset[start:end]

            serializer = serializer_class(paginated_queryset, many=True)
            data = serializer.data

            return Response({
                "data": data,
                "total": total_records
            })

        except ValueError:
            return Response({"error": "Invalid pagination parameters. 'page' and 'size' must be integers."},
                            status=status.HTTP_400_BAD_REQUEST)
        except Exception as e:
            return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

from django.http import JsonResponse
class DNSMapDataView(APIView):
    @swagger_auto_schema(
        operation_description="返回前端所需的 heatmapData / flowData / scatterFlowData 三部分数据",
    )
    def get(self, request):
        data = {
                "heatmapData": [
                    {"name": "北京", "value": [116.46, 39.92, 63]},
                    {"name": "上海", "value": [121.48, 31.22, 11]},
                    {"name": "广州", "value": [113.23, 23.16, 56]},
                    {"name": "深圳", "value": [114.07, 22.62, 25]},
                    {"name": "西安", "value": [108.95, 34.27, 25]},
                    {"name": "成都", "value": [104.06, 30.67, 42]},
                    {"name": "杭州", "value": [120.19, 30.26, 49]},
                    {"name": "武汉", "value": [114.31, 30.52, 30]},
                    {"name": "南京", "value": [118.78, 32.04, 36]},
                    {"name": "重庆", "value": [106.54, 29.59, 18]},
                    {"name": "沈阳", "value": [123.38, 41.8, 36]},
                    {"name": "天津", "value": [117.2, 39.13, 58]},
                    {"name": "苏州", "value": [120.62, 31.32, 67]},
                    {"name": "青岛", "value": [120.33, 36.07, 33]},
                    {"name": "大连", "value": [121.62, 38.92, 67]},
                    {"name": "厦门", "value": [118.1, 24.46, 32]},
                    {"name": "福州", "value": [119.3, 26.08, 57]},
                    {"name": "郑州", "value": [113.65, 34.76, 46]},
                    {"name": "长沙", "value": [113.0, 28.21, 47]},
                    {"name": "哈尔滨", "value": [126.63, 45.75, 12]},
                    {"name": "长春", "value": [125.35, 43.88, 59]},
                    {"name": "合肥", "value": [117.27, 31.86, 35]},
                    {"name": "南昌", "value": [115.89, 28.68, 47]},
                    {"name": "昆明", "value": [102.73, 25.04, 16]},
                    {"name": "贵阳", "value": [106.71, 26.57, 19]},
                    {"name": "兰州", "value": [103.84, 36.06, 56]},
                    {"name": "海口", "value": [110.35, 20.02, 20]},
                    {"name": "乌鲁木齐", "value": [87.62, 43.82, 17]},
                    {"name": "南宁", "value": [108.33, 22.84, 28]},
                    {"name": "香港", "value": [114.17, 22.28, 65]},
                ],
                "flowData": [
                    {
                        "name": "解析线路",
                        "coords": [[116.46, 39.92], [121.48, 31.22]]
                    }
                ],
                "scatterFlowData": [
                    {"name": "北京", "value": [116.46, 39.92]},
                    {"name": "上海", "value": [121.48, 31.22]}
                ]
            }
        return JsonResponse(data)
       



import datetime
import random

class LineDataView(APIView):
    @swagger_auto_schema(
        operation_description="获取线性图数据，包括 xAxis 和 yAxis",
        manual_parameters=[
            openapi.Parameter(
                name="exception_type",
                in_=openapi.IN_QUERY,
                description="异常类型，可选值为 'all', 'resolve_fail', 'timeout'",
                type=openapi.TYPE_STRING,
                required=False,
                default="all"
            ),
            openapi.Parameter(
                name="region",
                in_=openapi.IN_QUERY,
                description="地区，可选值为 'all', 'beijing', 'shanghai', 'guangdong'",
                type=openapi.TYPE_STRING,
                required=False,
                default="all"
            ),
        ],
        responses={
            200: openapi.Response(
                description="成功返回 xAxis 和 yAxis 数据",
                examples={
                    "application/json": {
                        "xAxis": ["2025-01-07", "2025-01-08", "2025-01-09", "2025-01-10", "2025-01-11", "2025-01-12", "2025-01-13"],
                        "yAxis": [15, 18, 22, 19, 20, 24, 25]
                    }
                }
            ),
            400: "请求参数错误",
            500: "服务器内部错误"
        }
    )
    def get(self, request):
        try:
            # 获取前端的 query params
            exception_type = request.GET.get('exception_type', 'all')
            region = request.GET.get('region', 'all')

            # ============ B) 后端直接生成假数据以供前端演示 ============
            days = 7
            today = datetime.date.today()
            xAxis = []
            yAxis = []

            base_value = 10
            # 根据前端参数做一些简单差异
            if exception_type == 'resolve_fail':
                base_value += 5
            elif exception_type == 'timeout':
                base_value += 10

            if region == 'beijing':
                base_value += 3
            elif region == 'shanghai':
                base_value += 6
            elif region == 'guangdong':
                base_value += 8

            for i in range(days):
                date_obj = today - datetime.timedelta(days=(days - 1 - i))
                xAxis.append(date_obj.strftime('%Y-%m-%d'))
                # 叠加随机波动
                rand_val = base_value + random.randint(0, 20)
                yAxis.append(rand_val)

            return JsonResponse({
                'xAxis': xAxis,
                'yAxis': yAxis,
            })

        except Exception as e:
            return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)