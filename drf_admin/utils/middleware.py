# -*- coding: utf-8 -*-
""" 
@author   : Wang Meng
@github   : https://github.com/tianpangji 
@software : PyCharm 
@file     : middleware.py
@create   : 2020/8/21 21:46
"""
import json
import logging
import time
from collections.abc import Mapping, Sequence

from django.utils.deprecation import MiddlewareMixin
from rest_framework import status
from rest_framework.response import Response

from drf_admin.common.cache_compat import get_cache_connection
from monitor.models import OnlineUsers
from oauth.utils import get_request_browser, get_request_os, get_request_ip


class OperationLogMiddleware:
    """
    操作日志Log记录
    """

    _MAX_STRING_LENGTH = 400
    _MAX_LIST_PREVIEW = 3
    _MAX_DICT_ITEMS = 25
    _MAX_DEPTH = 3
    _MASKED_KEYS = {"token", "access", "refresh", "password", "secret", "authorization"}

    def __init__(self, get_response):
        self.get_response = get_response
        self.operation_logger = logging.getLogger('operation')  # 记录非GET操作日志
        self.query_logger = logging.getLogger('query')  # 记录GET查询操作日志

    def _build_response_body(self, response):
        try:
            response_body = response.data
        except Exception:
            return dict()
        return self._summarize_for_log(response_body)

    def _summarize_for_log(self, value, depth=0, key_name=""):
        if key_name.lower() in self._MASKED_KEYS:
            return "******"
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            if len(value) <= self._MAX_STRING_LENGTH:
                return value
            return {
                "__truncated__": True,
                "type": "str",
                "length": len(value),
                "preview": value[: self._MAX_STRING_LENGTH],
            }
        if depth >= self._MAX_DEPTH:
            return self._summarize_leaf(value)
        if isinstance(value, Mapping):
            summary = {}
            total = 0
            for total, (child_key, child_value) in enumerate(value.items(), start=1):
                if total > self._MAX_DICT_ITEMS:
                    break
                summary[child_key] = self._summarize_for_log(child_value, depth + 1, str(child_key))
            if len(value) > self._MAX_DICT_ITEMS:
                summary["__truncated_keys__"] = len(value) - self._MAX_DICT_ITEMS
            return summary
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
            value_length = len(value)
            preview = [
                self._summarize_for_log(item, depth + 1)
                for item in list(value[: self._MAX_LIST_PREVIEW])
            ]
            return {
                "__type__": "list",
                "length": value_length,
                "preview": preview,
            }
        return self._summarize_leaf(value)

    def _summarize_leaf(self, value):
        if isinstance(value, Mapping):
            return {"__type__": "dict", "keys": list(value.keys())[: self._MAX_DICT_ITEMS], "length": len(value)}
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
            return {"__type__": "list", "length": len(value)}
        try:
            text = json.dumps(value, ensure_ascii=False, default=str)
        except Exception:
            text = str(value)
        if len(text) <= self._MAX_STRING_LENGTH:
            return text
        return {
            "__truncated__": True,
            "type": type(value).__name__,
            "length": len(text),
            "preview": text[: self._MAX_STRING_LENGTH],
        }

    def __call__(self, request):
        try:
            request_body = json.loads(request.body)
        except Exception:
            request_body = dict()
        if request.method == "GET":
            request_body.update(dict(request.GET))
            logger = self.query_logger
        else:
            request_body.update(dict(request.POST))
            logger = self.operation_logger
        # 处理密码, log中密码已******替代真实密码
        for key in request_body:
            if 'password' in key:
                request_body[key] = '******'
        response = self.get_response(request)
        response_body = self._build_response_body(response)

        request_ip = get_request_ip(request)
        log_info = f'[{request.user}@{request_ip} [Request: {request.method} {request.path} {request_body}] ' \
                   f'[Response: {response.status_code} {response.reason_phrase} {response_body}]]'
        if response.status_code >= 500:
            logger.error(log_info)
        elif response.status_code >= 400:
            logger.warning(log_info)
        else:
            logger.info(log_info)
        return response


class ResponseMiddleware(MiddlewareMixin):
    """
    自定义响应数据格式
    """

    def process_request(self, request):
        pass

    def process_view(self, request, view_func, view_args, view_kwargs):
        pass

    def process_exception(self, request, exception):
        pass

    def process_response(self, request, response):
        content_type = str(response.get('content-type') or '').split(';')[0].strip().lower()
        if isinstance(response, Response) and content_type == 'application/json':
            if response.status_code >= 400:
                msg = '请求失败'
                detail = response.data.get('detail')
                code = 1
                data = {}
            elif response.status_code == 200 or response.status_code == 201:
                msg = '成功'
                detail = ''
                code = 200
                data = response.data
            else:
                return response
            response.data = {'msg': msg, 'errors': detail, 'code': code, 'data': data}
            response.content = response.rendered_content
        return response


class OnlineUsersMiddleware(MiddlewareMixin):
    """
    在线用户监测, (采用类心跳机制,10分钟内无任何操作则认为该用户已下线)
    """

    def process_response(self, request, response):
        if request.user.is_authenticated:
            conn = get_cache_connection('online_user')
            last_time = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(time.time()))
            request_ip = get_request_ip(request)
            # redis + django orm 实现在线用户监测
            if conn.exists(f'online_user_{request.user.id}_{request_ip}'):
                conn.hset(f'online_user_{request.user.id}_{request_ip}', 'last_time', last_time)
            else:
                online_info = {'ip': request_ip, 'browser': get_request_browser(request),
                               'os': get_request_os(request), 'last_time': last_time}
                conn.hmset(f'online_user_{request.user.id}_{request_ip}', online_info)
                if not OnlineUsers.objects.filter(user=request.user, ip=request_ip).exists():
                    OnlineUsers.objects.create(**{'user': request.user, 'ip': request_ip})
            # key过期后, 使用redis空间通知, 使用户下线
            conn.expire(f'online_user_{request.user.id}_{request_ip}', 10 * 60)
        return response


class IpBlackListMiddleware(MiddlewareMixin):
    """
    IP黑名单校验中间件
    """

    def process_request(self, request):
        request_ip = get_request_ip(request)
        # 在redis中判断IP是否在IP黑名单中/
        conn = get_cache_connection('user_info')
        if conn.sismember('ip_black_list', request_ip):
            from django.http import HttpResponse
            return HttpResponse('IP已被拉入黑名单, 请联系管理员', status=status.HTTP_400_BAD_REQUEST)
