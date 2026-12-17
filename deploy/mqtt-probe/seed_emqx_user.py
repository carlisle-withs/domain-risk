#!/usr/bin/env python3
"""在 EMQX 中创建内置认证用户并生成 ACL 规则文件。

用法（作为一次性容器运行）：
    python seed_emqx_user.py

依赖环境变量：
    EMQX_API_HOST / EMQX_API_PORT   EMQX 管理 API 地址（默认 emqx:8084）
    EMQX_DASHBOARD_USERNAME         控制台账号（默认 admin）
    EMQX_DASHBOARD_PASSWORD         控制台口令
    PROBE_MQTT_USERNAME             要创建的 MQTT 用户名
    PROBE_MQTT_PASSWORD             该用户的口令
    EMQX_ACL_PATH                   ACL 规则文件输出路径（默认 /opt/emqx/etc/auth/acl.conf）

EMQX 5 的内置数据库用户只能通过管理 API 创建，这里做幂等创建（已存在则更新口令）。
"""

import os
import sys
import time

import requests

API_HOST = os.getenv("EMQX_API_HOST", "emqx")
API_PORTS = [int(item) for item in os.getenv("EMQX_API_PORTS", "8084,18083").split(",") if item.strip()]
API_BASE_PATH = "/api/v5"
DASHBOARD_USERNAME = os.getenv("EMQX_DASHBOARD_USERNAME", "admin")
DASHBOARD_PASSWORD = os.getenv("EMQX_DASHBOARD_PASSWORD", "")
MQTT_USERNAME = os.getenv("PROBE_MQTT_USERNAME", "").strip()
MQTT_PASSWORD = os.getenv("PROBE_MQTT_PASSWORD", "").strip()
ACL_PATH = os.getenv("EMQX_ACL_PATH", "/opt/emqx/etc/auth/acl.conf")
TOPIC_PREFIX = os.getenv("PROBE_MQTT_TOPIC_PREFIX", "probe").strip("/") or "probe"


def api_base(port):
    return "http://%s:%s%s" % (API_HOST, port, API_BASE_PATH)


def wait_for_api(timeout_seconds=120):
    deadline = time.time() + timeout_seconds
    last_error = ""
    while time.time() < deadline:
        for port in API_PORTS:
            try:
                response = requests.get(
                    "%s/authentication" % api_base(port),
                    auth=(DASHBOARD_USERNAME, DASHBOARD_PASSWORD),
                    timeout=5,
                )
                if response.status_code < 500:
                    return port
                last_error = "HTTP %s" % response.status_code
            except requests.RequestException as exc:
                last_error = str(exc)
        time.sleep(3)
    raise RuntimeError("EMQX 管理 API 不可达: %s" % (last_error or "unknown"))


def upsert_user(port):
    url = "%s/authentication/password_based:built_in_database/users" % api_base(port)
    payload = {"user_id": MQTT_USERNAME, "password": MQTT_PASSWORD, "is_superuser": False}
    response = requests.post(
        url, json=payload, auth=(DASHBOARD_USERNAME, DASHBOARD_PASSWORD), timeout=10
    )
    if response.status_code in (200, 201):
        return "created"
    if response.status_code == 409:
        put_url = "%s/authentication/password_based:built_in_database/users/%s" % (
            api_base(port),
            MQTT_USERNAME,
        )
        put_response = requests.put(
            put_url, json=payload, auth=(DASHBOARD_USERNAME, DASHBOARD_PASSWORD), timeout=10
        )
        if put_response.status_code in (200, 204):
            return "updated"
        raise RuntimeError("更新用户失败: HTTP %s %s" % (put_response.status_code, put_response.text[:200]))
    raise RuntimeError("创建用户失败: HTTP %s %s" % (response.status_code, response.text[:200]))


def write_acl(path):
    """生成 ACL：MQTT 用户只能访问 probe/# 主题，其余一律拒绝。"""
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
    content = "\n".join(
        [
            "# 由 seed_emqx_user.py 生成，请勿手工编辑",
            '{allow, {user, "%s"}, publish, ["%s/#"]}.' % (MQTT_USERNAME, TOPIC_PREFIX),
            '{allow, {user, "%s"}, subscribe, ["%s/#"]}.' % (MQTT_USERNAME, TOPIC_PREFIX),
            "{deny, all}.",
            "",
        ]
    )
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)


def main():
    if not MQTT_USERNAME or not MQTT_PASSWORD:
        print("缺少 PROBE_MQTT_USERNAME / PROBE_MQTT_PASSWORD，无法创建认证用户", file=sys.stderr)
        return 2
    if not DASHBOARD_PASSWORD:
        print("缺少 EMQX_DASHBOARD_PASSWORD，无法调用管理 API", file=sys.stderr)
        return 2

    port = wait_for_api()
    result = upsert_user(port)
    write_acl(ACL_PATH)
    print("EMQX 用户 %s %s，ACL 已写入 %s" % (MQTT_USERNAME, result, ACL_PATH))
    return 0


if __name__ == "__main__":
    sys.exit(main())
