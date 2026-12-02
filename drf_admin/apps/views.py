from django.shortcuts import render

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
import datetime
import itertools
import async_timeout
import time
import base64
from collections import defaultdict

"""递归域名解析程序,包括指定DNS和系统默认DNS解析"""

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
    ext = tldextract.extract(domain)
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


def resolution_loop(domain_dns_list, type_list):
    all_resolution_data = []
    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop = asyncio.get_event_loop()
        semaphore = asyncio.Semaphore(200, loop=loop)

        futures = [asyncio.ensure_future(domain_resolution(k, semaphore, all_resolution_data, type_list)) for k in domain_dns_list]
        loop.run_until_complete(asyncio.gather(*futures))
        semaphore.release()
        loop.close()
    except Exception as e:
        print(str(e))
        return

    #所有解析数据写入文件
    now_time = datetime.datetime.strftime(datetime.datetime.now(), '%Y%m%d%H%M%S')
    #domain, dns_ip, ipv4, cname, ipv6, ns, response_time, status
    title_flag = [1]*8
    if type_list['A'] == '0':
        title_flag[2] = 0
    if type_list['AAAA'] == '0':
        title_flag[4] = 0
    if type_list['CNAME'] == '0':
        title_flag[3] = 0
    if type_list['NS'] == '0':
        title_flag[5] = 0

    tmp_title = ['Domain', 'DNS_IP', 'IPv4', 'CNAME', 'IPv6', 'NS', 'Status', 'Response_Time']
    title = [d for i, d in enumerate(tmp_title) if title_flag[i]]
    # print(title)
    return  all_resolution_data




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

def resolve(request):
    #获取域名和DNS列表数据,以及解析类型
    domain_list=[]
    domain = request.GET.get('domain')
    dns_list=['8.8.8.8','114.114.114.114']
    domain_list.append(domain)
    type_list = {
        'A': '1',
        'AAAA': '0',
        'CNAME': '0',
        'NS': '0'
    }
    dns_list.append('local_dns') #添加上系统默认DNS解析
    random.shuffle(dns_list)
    random.shuffle(domain_list)

    if not dns_list or not domain_list or not type_list:
        print('请检查域名列表和DNS列表以及类型配置文件是否都已包含数据！')
        return

    #生成待探测数据
    domain_dns_list = []
    for d in domain_list:
        domain_server = list(itertools.product([d], dns_list))
        domain_dns_list.extend(domain_server)
    print(domain_dns_list)
    #域名解析
    all_resolution_data=resolution_loop(domain_dns_list, type_list)
    return JsonResponse(all_resolution_data, safe=False)
    print('整体解析完成！')



