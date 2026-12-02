import json
import re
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
import os
"""递归域名解析程序,包括指定DNS和系统默认DNS解析"""
from django.http import JsonResponse
from rest_framework.views import APIView
from drf_yasg.utils import swagger_auto_schema
from drf_yasg import openapi
from rest_framework.views import APIView
import requests
def iplocation(ip):
    import IP2Location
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
class resolveListAPIView(APIView):
    @swagger_auto_schema(
        operation_description="域名地址获取接口",
        manual_parameters=[
            openapi.Parameter('domain', openapi.IN_QUERY, description="待获取的域名地址", type=openapi.TYPE_STRING,
                              required=True),
        ],
        # responses={200: openapi.Response('解析结果', openapi.Schema(type=openapi.TYPE_ARRAY,
        #                                                             items=openapi.Items(type=openapi.TYPE_OBJECT)))}
    )
    def get(self, request):
        i = request.GET.get('domain')
        import IP2Location
        current_dir = os.path.dirname(os.path.abspath(__file__))

        # 构造数据库文件的绝对路径
        database_path = os.path.join(current_dir, 'IP2LOCATION-LITE-DB5.IPV6.BIN')
        print(database_path)
        ip2location = IP2Location.IP2Location(database_path)
        response = ip2location.get_all(i)
        location = {
            "country": response.country_long,
            "region": response.region,
            "city": response.city,
            "latitude": response.latitude,
            "longitude": response.longitude
        }
        print(location)

        return JsonResponse(location, safe=False)