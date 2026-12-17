""" 
@author   : Wang Meng
@github   : https://github.com/tianpangji 
@software : PyCharm 
@file     : utils.py 
@create   : 2020/7/11 14:11 
"""
import json
import re

import requests
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend

Users = get_user_model()


class UsernameMobileAuthBackend(ModelBackend):
    """"重写Django原有的验证方法"""

    def authenticate(self, request, username=None, password=None, **kwargs):
        # 增加手机号登录
        try:
            if re.match(r'^1[3-9]\d{9}$', username):
                # 判断是手机号
                user = Users.objects.get(mobile=username)
            else:
                user = Users.objects.get(username=username)
        except Users.DoesNotExist:
            user = None

        # 校验密码
        if user is not None and user.check_password(password):
            return user


def get_request_ip(request):
    """
    获取请求用户IP。

    只有当直接对端 REMOTE_ADDR 在 ``TRUSTED_PROXY_IPS`` 中时才采信 X-Forwarded-For，
    并且取最右侧（代理最后追加）的合法地址，避免客户端伪造首段绕过 IP 黑名单。
    """
    remote_addr = (request.META.get('REMOTE_ADDR') or '').strip()
    forwarded = (request.META.get('HTTP_X_FORWARDED_FOR') or '').strip()
    if not forwarded:
        return remote_addr
    raw_trusted = getattr(settings, 'TRUSTED_PROXY_IPS', []) or []
    if isinstance(raw_trusted, str):
        raw_trusted = raw_trusted.split(',')
    trusted = {str(item).strip() for item in raw_trusted if str(item).strip()}
    if not trusted or remote_addr not in trusted:
        return remote_addr
    candidates = [item.strip() for item in forwarded.split(',') if item.strip()]
    for candidate in reversed(candidates):
        if candidate:
            return candidate
    return remote_addr


def get_ip_address(ip):
    """
    获取IP所在地理位置 (耗时操作暂未使用, 后续可能考虑celery)
    :param ip: ip地址
    :return: address位置信息
    """
    res = requests.request('get', f'http://ip-api.com/json/{ip}')
    if res.status_code == 200:
        dict_data = json.loads(res.text)
        country = dict_data.get('country')
        region_name = dict_data.get('regionName')
        city = dict_data.get('city')
        address = country + ' ' + region_name + ' ' + city
    else:
        address = '未知'
    return address


def get_request_browser(request):
    """
    获取请求用户浏览器信息
    :param request: request请求对象
    :return: 浏览器信息
    """
    family = request.user_agent.browser.family
    version_string = request.user_agent.browser.version_string
    return family + ' ' + version_string


def get_request_os(request):
    """
    获取请求用户系统信息
    :param request: request请求对象
    :return: 系统信息
    """
    family = request.user_agent.os.family
    version_string = request.user_agent.os.version_string
    return family + ' ' + version_string
