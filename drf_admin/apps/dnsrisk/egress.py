# -*- coding: utf-8 -*-
"""DNS 探测出口版本标记。

不同出口网络（校园网 / WireGuard 云服务器 / 独立探针节点）看到的
递归结果、Anycast 地址、路由和延迟都可能不同。基线/证据必须和采集时的
出口版本绑定，换出口后旧版本数据不再参与同类比较，避免误报反弹。
"""
from django.conf import settings


def get_dnsrisk_egress_version():
    value = str(getattr(settings, "DNSRISK_EGRESS_VERSION", "") or "").strip()
    return value[:64]
