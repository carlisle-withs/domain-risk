#!/usr/bin/env python
"""域名检测批量接口分阶段压测脚本。

用法（用项目 venv 跑，依赖 requests）：
    python tools/loadtest_domain.py \
        --stages 100,1000,10000 \
        --resolver 127.0.0.1:8053 --suffix test \
        --username admin --password '<登录密码>'

要点：
- resolver 指向本地靶场解析器(127.0.0.1:8053)时，--suffix 用 test，
  生成的 xxx.test 域名全部由本地解析器秒回 NXDOMAIN，不产生公网流量。
- 千万级测试请勿指向 223.5.5.5 / 8.8.8.8 等公共解析器（滥用且会被限速）。
- 单任务上限：上传文件 2MB（约 10 万域名），超过请分片。
"""
import argparse
import json
import sys
import time

import requests

try:
    requests.packages.urllib3.disable_warnings()
except Exception:
    pass


def login(base, username, password):
    r = requests.post(base + "/api/oauth/login/", json={"username": username, "password": password}, timeout=15)
    data = r.json().get("data") or {}
    token = data.get("token")
    if not token:
        print("登录失败:", r.text[:300]); sys.exit(1)
    return token


def gen_targets(n, prefix, suffix):
    return ["%s-%06d.%s" % (prefix, i, suffix) for i in range(1, n + 1)]


def create_batch(base, headers, targets, resolver, region):
    text = "\n".join(targets)
    options = json.dumps({"resolver": resolver, "record_type": "A", "server_mode": "resolver", "timeout": 2})
    if len(text.encode()) > 1500 * 1024:  # 接近 2MB 限制走文件模式
        files = {"file": ("loadtest.txt", text.encode("utf-8"), "text/plain")}
        resp = requests.post(
            base + "/api/netprobe/batch/tasks", headers=headers, files=files,
            data={"protocol": "dns", "input_mode": "file", "regions": region, "mode": "once", "options": options},
            timeout=120,
        )
    else:
        resp = requests.post(
            base + "/api/netprobe/batch/tasks", headers=headers,
            data={"protocol": "dns", "input_mode": "text", "targets_text": text,
                  "regions": region, "mode": "once", "options": options},
            timeout=120,
        )
    body = resp.json()
    if body.get("code") != 200:
        print("创建失败:", json.dumps(body, ensure_ascii=False)[:300]); return None
    return body["data"]["taskId"], body["data"]["executionId"]


def poll_execution(base, headers, execution_id, timeout_s, interval=2.0):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout_s:
        r = requests.get(base + "/api/netprobe/batch/executions/%s" % execution_id, headers=headers, timeout=30)
        ov = (r.json().get("data") or {}).get("overview") or {}
        status = ov.get("status")
        if status != last:
            print("    [%4ds] status=%s progress=%s done=%s/%s" % (
                time.time() - t0, status, ov.get("progressPercent"),
                ov.get("completedCheckCount"), ov.get("expectedCheckCount")))
            last = status
        if status in ("success", "failed", "partial", "cancelled"):
            return ov, time.time() - t0
        time.sleep(interval)
    return None, time.time() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8000")
    ap.add_argument("--username", default="admin")
    ap.add_argument("--password", default="", help="登录密码，建议从环境变量 DEFAULT_PWD 传入")
    ap.add_argument("--stages", default="100,1000")
    ap.add_argument("--resolver", default="127.0.0.1:8053")
    ap.add_argument("--suffix", default="test", help="生成域名后缀；test=走本地靶场")
    ap.add_argument("--prefix", default="lt")
    ap.add_argument("--region", default="global")
    ap.add_argument("--timeout", type=int, default=1800, help="单阶段轮询上限秒数")
    args = ap.parse_args()

    token = login(args.base, args.username, args.password)
    headers = {"Authorization": "Bearer " + token}
    rows = []
    print("== 域名检测批量压测  resolver=%s region=%s ==" % (args.resolver, args.region))
    for n in [int(x) for x in args.stages.split(",") if x.strip()]:
        targets = gen_targets(n, args.prefix, args.suffix)
        t0 = time.time()
        created = create_batch(args.base, headers, targets, args.resolver, args.region)
        create_ms = (time.time() - t0) * 1000
        if not created:
            rows.append((n, create_ms, None, None, None, None)); continue
        task_id, exec_id = created
        print("  stage=%d taskId=%s executionId=%s 创建耗时=%.0fms" % (n, task_id, exec_id, create_ms))
        ov, wall = poll_execution(args.base, headers, exec_id, args.timeout)
        if ov is None:
            print("    !! 超时未完成")
            rows.append((n, create_ms, wall, None, None, None)); continue
        dur = 0
        try:
            from datetime import datetime
            fmt = "%Y-%m-%dT%H:%M:%S.%f"
            dur = (datetime.strptime(ov["finishedAt"][:26], fmt) - datetime.strptime(ov["startedAt"][:26], fmt)).total_seconds()
        except Exception:
            dur = wall
        ok, fail = ov.get("successCount", 0), ov.get("failedCount", 0)
        rate = n / dur if dur > 0 else 0
        rows.append((n, create_ms, wall, dur, rate, ov.get("avgLatencyMs")))
        print("    服务端耗时=%.1fs 墙钟=%.1fs 吞吐=%.1f 域名/s 成功=%s 失败=%s 平均延迟=%sms" % (
            dur, wall, rate, ok, fail, ov.get("avgLatencyMs")))

    print("\n== 汇总 ==")
    print("%-10s %12s %12s %12s %14s %10s" % ("域名数", "创建(ms)", "墙钟(s)", "服务端(s)", "吞吐(个/s)", "均延迟(ms)"))
    for r in rows:
        print("%-10s %12s %12s %12s %14s %10s" % (
            r[0], "%.0f" % r[1] if r[1] else "-",
            "%.1f" % r[2] if r[2] else "-",
            "%.1f" % r[3] if r[3] else "-",
            "%.1f" % r[4] if r[4] else "-",
            r[5] if r[5] is not None else "-"))
    good = [r[4] for r in rows if r[4]]
    if good:
        best = max(good)
        print("\n按最佳吞吐 %.0f 个/s 外推：100万 ≈ %.1f 小时，1000万 ≈ %.1f 小时（单节点）" % (
            best, 1e6 / best / 3600, 1e7 / best / 3600))


if __name__ == "__main__":
    main()
