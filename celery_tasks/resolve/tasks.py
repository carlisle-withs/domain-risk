from django.shortcuts import render
from celery_tasks.main import app
# Create your views here.
from django.http import HttpResponse
import asyncio
from django.http import JsonResponse
# encoding:utf-8

import json
import re
from dns import resolver
from dns.asyncresolver import Resolver
import dns.exception
import asyncio
import random
import tldextract

TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
import datetime
import itertools
import async_timeout
import time
import base64
from collections import defaultdict
import os
import json
from domaininfo.models import TaskResult
from domaininfo.models import PeriodicResolveTask,ResolveTaskGroup
"""递归域名解析程序,包括指定DNS和系统默认DNS解析"""
from django.http import JsonResponse

async def resolve_domain_record(domain, types, where, rdclass=dns.rdataclass.IN, timeout=3, default_dns = False):
    ipv4, cname, ipv6, ns,  response_time, status = [], [], [], [], 0, None

    # 设置网络超时二次请求
    for i in range(3):
        t1 = time.time()
        try:
            async with async_timeout.timeout(2 * 2 * 2) as cm:
                if default_dns:
                    default_resolver = Resolver(configure=True)
                    default_resolver.timeout = timeout  # 超时时间
                    t1 = time.time()
                    result = await default_resolver.resolve(domain, types, raise_on_no_answer=True)
                    response = result.response

                else:
                    ques = dns.message.make_query(qname=domain, rdtype=types, rdclass=rdclass)
                    result = await dns.asyncquery.udp_with_fallback(q=ques, where=where, timeout=timeout,
                                                                    ignore_unexpected=True)
                    response = result[0]

                # 取出响应中flag状态码
                rcode = response.rcode()
                rcode = dns.rcode.to_text(rcode)
                status = rcode
                #取出响应时延
                response_time = response.time

                if rcode == 'NOERROR':
                    if types == dns.rdatatype.A:
                        for r in response.answer:
                            r = str(r.to_text())
                            for i in r.split('\n'):  # 注意
                                i = i.split()
                                rc_type, rc_data, rc_ttl = i[3], i[4], i[1]
                                if rc_type == 'A':
                                    if rc_data.strip():
                                        ipv4.append(rc_data)
                                elif rc_type == 'CNAME':
                                    if rc_data.strip():
                                        cname.append(rc_data[:-1])
                        if ipv4 or cname:
                            break

                    elif types == dns.rdatatype.AAAA:
                        for r in response.answer:
                            r = str(r.to_text())
                            for i in r.split('\n'):
                                i = i.split()
                                rc_type, rc_data, rc_ttl = i[3], i[4], i[1]
                                if rc_type == 'AAAA':
                                    if rc_data.strip():
                                        ipv6.append(rc_data)
                                elif rc_type == 'CNAME':
                                    if rc_data.strip():
                                        cname.append(rc_data[:-1])
                        if ipv6 or cname:
                            break
                    elif types == dns.rdatatype.NS:
                        for r in response.answer:
                            r = str(r.to_text())
                            for i in r.split('\n'):
                                i = i.split()
                                rc_domain, rc_type, rc_data, rc_ttl = i[0], i[3], i[4][:-1], i[1]
                                if rc_type == 'NS' and rc_domain.rstrip('.') == domain:
                                    if rc_data.strip():
                                        ns.append(rc_data)

                        for r in response.authority:
                            r = str(r.to_text())
                            for i in r.split('\n'):  # 注意
                                i = i.split()
                                rc_domain, rc_ttl, rc_type, rc_data = i[0], i[1], i[3], i[4][:-1].lower()
                                if rc_type == 'NS' and rc_domain.rstrip('.') == domain:
                                    ns.append(rc_data)

                        # NS域名对应的A或AAAA记录
                        # for r in response.additional:
                        #     r = str(r.to_text())
                        #     for i in r.split('\n'):
                        #         i = i.split()
                        #         rc_domain, rc_ttl, rc_type, rc_data = i[0][:-1].lower(), i[1], i[3], i[4][:-1].lower()
                        #         if rc_domain in ns:
                        #             ns_ip[rc_domain].append(rc_data)
                        if ns:
                            break
                else:
                    continue

        except resolver.NoAnswer:
            response_time = time.time() - t1
            status = 'NoAnswer'
            break
        except asyncio.TimeoutError:
            response_time = time.time() - t1
            status = 'Timeout'
            continue
        except resolver.Timeout:
            response_time = time.time() - t1
            status = 'Timeout'
            continue
        except resolver.NoNameservers:
            response_time = time.time() - t1
            status = 'NoNameservers'
            break
        except resolver.NXDOMAIN:
            response_time = time.time() - t1
            status = 'NXDOMAIN'
            break
        except dns.exception.Timeout:
            response_time = time.time() - t1
            status = 'Timeout'
            continue
        except dns.exception.FormError:
            response_time = time.time() - t1
            status = 'FormError'
            break
        except Exception as e:
            response_time = time.time() - t1
            status = 'OtherError:' + str(e)
            break

    return ipv4, cname, ipv6, ns, status, str(response_time)

# 获取各类型记录
async def get_records(domain_ip, type_list):
    domain, dns_ip = domain_ip
    ext = TLD_EXTRACTOR(domain)
    register_domain = ext.registered_domain.strip()

    ipv4, cname, ipv6, ns, response_time, status = None, None, None, None, None, None
    default_dns = False
    if dns_ip == 'local_dns':
        default_dns = True

    if type_list['A'] == '1' or type_list['CNAME'] == '1':
        ipv4, cname, _, _, status, response_time = await resolve_domain_record(domain, types=dns.rdatatype.A, where=dns_ip, default_dns=default_dns)
        ipv4 = ','.join(ipv4) if ipv4 else 'None'
        cname = ','.join(cname) if cname else 'None'
    if type_list['AAAA'] == '1':
        _, cname2, ipv6, _, status, response_time = await resolve_domain_record(domain, types=dns.rdatatype.AAAA, where=dns_ip, default_dns=default_dns)
        ipv6 = ','.join(ipv6) if ipv6 else 'None'
    if type_list['NS'] == '1':
        _, _, _, ns, status, response_time = await resolve_domain_record(register_domain, types=dns.rdatatype.NS, where=dns_ip, default_dns=default_dns)
        ns = ','.join(ns) if ns else 'None'

    return domain, dns_ip, ipv4, cname, ipv6, ns, status, response_time



async def domain_resolution(domain_ip, semaphore, all_resolution_data, type_list):
    async with semaphore:
       rd = await get_records(domain_ip, type_list)
       all_resolution_data.append(rd)

def _run_resolution_batch(domain_dns_list, type_list):
    """并发执行一批 (domain, dns) 解析，返回解析结果列表。Python 3.10+ 下 Semaphore 不再接受 loop 参数。"""
    all_resolution_data = []

    async def _runner():
        semaphore = asyncio.Semaphore(200)
        await asyncio.gather(
            *[domain_resolution(item, semaphore, all_resolution_data, type_list) for item in domain_dns_list]
        )

    loop = asyncio.new_event_loop()
    try:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(_runner())
    finally:
        loop.close()
    return all_resolution_data


@app.task(name='resolve')
def resolution_loop(domain_dns_list, type_list, task_group_id,total_tasks,location):
    """
    域名解析任务，将解析结果与 task_group_id 关联存储
    """
    try:
        all_resolution_data = _run_resolution_batch(domain_dns_list, type_list)
    except Exception as e:
        print(str(e))
        return

    # 将数据存储到 MySQL 中
    TaskResult.objects.create(
        task_group_id=task_group_id,
        total_tasks=total_tasks,
        location=location,
        resolution_data=json.dumps(all_resolution_data),  # 将解析数据序列化为 JSON 字符串
    )
    # 返回解析结果（可以用作后续查询）


@app.task(bind=True, name='dig')
def dig_domains(self, domain_list, dns_list, type_list, task_group_id):
    """dig 接口的解析任务：与 resolution_loop 相同的解析与落库，参数顺序由 domaininfo.views.resolve.digAPIView 决定。"""
    delivery_info = getattr(self.request, 'delivery_info', None) or {}
    location = str(delivery_info.get('routing_key') or 'node_1')
    domain_dns_list = list(itertools.product(domain_list or [], dns_list or []))
    try:
        all_resolution_data = _run_resolution_batch(domain_dns_list, type_list or {})
    except Exception as e:
        print(str(e))
        return
    TaskResult.objects.create(
        task_group_id=task_group_id,
        total_tasks=len(domain_list or []),
        location=location,
        resolution_data=json.dumps(all_resolution_data),
    )
    return {
        "task_group_id": task_group_id,
        "total_tasks":total_tasks,
        "location":location,
        "resolution_data": all_resolution_data
    }





pattern_domain = re.compile(
   r"^(?!:\/\/)(?:(?!-)(?:[a-zA-Z0-9-]{0,62}[a-zA-Z0-9]\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9\-]{2,59}))$"
)

pattern_dns = re.compile(
    r'^(?<![\.\d])(([1-9]?\d|1\d\d|2[0-4]\d|25[0-5])\.)'
    r'{3}([1-9]?\d|1\d\d|2[0-4]\d|25[0-5])(?![\.\d])$'
)

def get_dns_domain_list():
    dns_list, domain_list, type_list = [], [], {}

    try:
        with open('./domain_dns_input/dns_list.txt', 'r', encoding='utf-8') as fp:
            dns_list = [i.strip() for i in fp.readlines()]
            # DNS校验
            if dns_list:
                for d in dns_list[:]:
                    if not pattern_dns.match(d):
                        print('%s无效IP！' % d)
                        dns_list.remove(d)  # 删除无效dns

        with open('./domain_dns_input/domain_list.txt', 'r', encoding='utf-8') as fp:
            domain_list = [i.strip() for i in fp.readlines()]
            # 域名校验
            if domain_list:
                for d in domain_list[:]:
                    if not pattern_domain.match(d.rstrip('.')): #baidu.com
                        print('%s是无效域名！' % d)
                        domain_list.remove(d)  # 删除无效域名

        with open('./domain_dns_input/resolution_type_config.txt', 'r', encoding='utf-8') as fp:
            type_list = {
                'A': '0',
                'AAAA': '0',
                'CNAME': '0',
                'NS': '0'
            }
            for i in fp.readlines():
                k,v = i.strip().split(':')
                type_list[k] = v

    except FileNotFoundError as e:
        print('文件不存在，检查域名列表和dns列表以及类型配置文件是否都已配置！')
    except Exception as e:
        print(str(e))

    return dns_list, domain_list, type_list

# celery_tasks/tasks.py
from celery import shared_task


@shared_task
def resolve_domains_periodically(domain_list,dns_list,type_list, task_group_id, total_tasks):
    """
    这是周期性任务，每次调度时执行域名解析任务
    """
    task_ids = [] 
    location = 'node_1'
    # 确保 dns_list 是列表类型，如果它是字典，则转换为列表（例如取值或键）
    # if isinstance(dns_list, dict):
    #     dns_list = list(dns_list.values())  # 取字典的值，如果需要取键可以用 dns_list.keys()
    # 对每个域名进行解析
    for single_domain in domain_list:
        # 随机打乱 DNS 列表
        random.shuffle(dns_list)

        # 创建域名和 DNS 服务器的组合
        domain_dns_list = list(itertools.product([single_domain], dns_list))
        async_result = resolution_loop.delay(domain_dns_list, type_list, task_group_id,total_tasks,location)
        task_ids.append(async_result.id)

    # 将所有任务 ID 保存到数据库，用于后续追踪
    resolve_task_group = PeriodicResolveTask(
        period_task_id=task_group_id,
        status="PENDING"
    )
    resolve_task_group.set_task_ids(task_ids)  # 假设 set_task_ids 会将任务 ID 保存在数据库字段中
    resolve_task_group.save()

    resolve_group = ResolveTaskGroup(
            task_group_id=task_group_id,
            status="PENDING"
        )
        # 通过 set_task_ids 方法把列表序列化到 task_ids 字段
    resolve_group.set_task_ids(task_ids)
    resolve_group.save()
    return task_ids  # 返回任务 ID 列表

# celery_tasks/tasks.py
import requests
from requests.auth import HTTPBasicAuth
from celery import shared_task
from django.utils import timezone
from domaininfo.models import Node

@shared_task
def check_node_health():
    """
    定期检查 Node 数据库中的所有节点的存活情况。
    如果节点掉线，更新 is_alive 为 False 并修改 checked_at 字段。
    """
    # Flower API 地址与凭据全部从环境变量读取（FLOWER_API_URL / FLOWER_AUTH_USER / FLOWER_AUTH_PASSWORD）
    flower_api_url = os.getenv('FLOWER_API_URL', '').strip()
    flower_user = os.getenv('FLOWER_AUTH_USER', '').strip()
    flower_password = os.getenv('FLOWER_AUTH_PASSWORD', '').strip()
    if not flower_api_url:
        return
    auth = HTTPBasicAuth(flower_user, flower_password) if flower_user else None
    try:
        response = requests.get(flower_api_url, auth=auth, timeout=10)
        if response.status_code == 200:
            workers = response.json()
            # 获取所有 Celery worker 的信息
            for worker_name, worker_info in workers['workers'].items():
                ip_address = worker_info.get('hostname')
                if ip_address:
                    # 查找对应的 Node 节点
                    node = Node.objects.filter(ip_address=ip_address).first()
                    if node:
                        # 如果 worker 在线，更新 is_alive 为 True，否则为 False
                        if worker_info.get('status') == 'online':
                            node.is_alive = True
                        else:
                            node.is_alive = False
                        
                        # 更新 checked_at 字段
                        node.checked_at = timezone.now()
                        node.save()
                        print(f"节点 {ip_address} 存活状态: {'存活' if node.is_alive else '掉线'}")
        else:
            print("无法访问 Flower API")
    except Exception as e:
        print(f"获取 Flower API 数据失败: {e}")
