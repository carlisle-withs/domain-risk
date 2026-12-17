"""硬件探测卡接口。

该协议面向外部探测卡（RSA 加密登录 + AES 会话加密），安全要求：
- 默认**关闭**（``CARD_TASK_API_ENABLED=false``），密钥缺失时返回 503 而不是用弱密钥兜底。
- **不再自动创建卡片**：未知 card_id 直接拒绝，避免任何人都能自助注册设备。
- 卡片密钥比较使用常量时间比较；时间戳同时校验上下界（防未来时间戳）。
- 不再向日志/响应里打印明文口令、密钥或密文。
"""

import hmac
import json
import time

from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt

from .crypto_related import (
    AES_base64decode_then_decrypt,
    AES_encrypt_then_base64encode,
    CardTaskNotConfigured,
    RSAdecrypt_with_private_key,
    checkSignature,
    createSignature,
)
from .models import Card

# 模拟的任务数据
task_example = {
    'taskCount': 1,
    'taskArray': [
        {
            'taskid': 1,
            'detectionTime': 10,
            'urgent': True,
            'interval': 5,
            'DNSType': 28,  # 示例 DNS 类型
            'question': 'www.baidu.com'
        }
    ]
}

# 时间戳容忍度（秒）
TIMESTAMP_TOLERANCE_SECONDS = 120


def _disabled_response():
    return JsonResponse(
        {"status": -1, "message": "card_task interface is disabled or not configured"},
        status=503,
    )


def _invalid_response():
    return JsonResponse({"status": -1, "message": "Invalid Credentials"}, status=401)


# 查找卡片
def find_card_by_id(target_card_id):
    try:
        return Card.objects.get(card_id=target_card_id)
    except Card.DoesNotExist:
        return None


def _secrets_equal(left, right):
    if left is None or right is None:
        return False
    return hmac.compare_digest(str(left).encode('utf-8'), str(right).encode('utf-8'))


# 构造 AES 加密响应数据
def constructResponseJsonAES(data, key, status):
    data['timeStamp'] = int(time.time())
    plain_string = json.dumps(data, separators=(',', ':'))
    sig = createSignature(plain_string)
    plain_dict = {"plainText": data, "hash": sig}
    plain_string = json.dumps(plain_dict, separators=(',', ':'))
    cipher = AES_encrypt_then_base64encode(plain_string, key)
    return {"status": status, "data": cipher}


# 登录接口
@csrf_exempt
def login(request):
    if request.method != 'POST':
        return JsonResponse({"status": -1, "message": "Method Not Allowed"}, status=405)
    try:
        data = json.loads(request.body)
    except (TypeError, ValueError):
        return JsonResponse({"status": -1, "message": "Invalid Payload"}, status=400)

    cipher = data.get("data")
    if not cipher:
        return JsonResponse({"status": -1, "message": "Missing Payload"}, status=400)

    plain_data = RSAdecrypt_with_private_key(cipher)
    if not plain_data:
        # 密钥未配置或解密失败：不区分原因，避免给攻击者反馈
        return _disabled_response()

    try:
        decrypted_json = json.loads(plain_data)
    except (TypeError, ValueError):
        return _invalid_response()

    plain_text = decrypted_json.get('plainText')
    hashed_value = decrypted_json.get('hash')
    if plain_text is None or hashed_value is None:
        return JsonResponse({"error": "Missing plainText or hash"}, status=400)

    plain_string = json.dumps(plain_text, separators=(',', ':'))
    if not checkSignature(plain_string, hashed_value):
        return _invalid_response()

    card_id = plain_text.get('card_id')
    card_secret = plain_text.get('card_secret')
    session_key = plain_text.get('SessionKey')
    timestamp = plain_text.get('timeStamp')

    card_instance = find_card_by_id(card_id)
    if card_instance is None:
        # 不再自动建卡：设备必须先由管理侧注册
        return _invalid_response()

    try:
        timestamp = int(timestamp)
    except (TypeError, ValueError):
        return _invalid_response()

    # 时间戳同时校验上下界，防止用未来时间戳绕过过期校验
    if abs(int(time.time()) - timestamp) > TIMESTAMP_TOLERANCE_SECONDS:
        return _invalid_response()

    if not _secrets_equal(card_instance.card_secret, card_secret):
        return _invalid_response()

    if not session_key:
        return _invalid_response()

    card_instance.session_key = session_key
    card_instance.save(update_fields=["session_key"])

    response_data = {"message": "Login successful", "keyid": card_instance.id}
    response_json = constructResponseJsonAES(response_data, session_key, 1)
    return JsonResponse(response_json, status=200)


# 查询任务接口
@csrf_exempt
def check_task(request):
    if request.method != 'POST':
        return JsonResponse({"status": -1, "message": "Method Not Allowed"}, status=405)
    try:
        data = json.loads(request.body)
    except (TypeError, ValueError):
        return JsonResponse({"status": -1, "message": "Invalid Payload"}, status=400)

    cipher = data.get("data")
    try:
        session_key_id = int(data.get("keyId"))
    except (TypeError, ValueError):
        return _invalid_response()

    card_instance = Card.objects.filter(id=session_key_id).first()
    if card_instance is None or not card_instance.session_key:
        return _invalid_response()

    plain_data = AES_base64decode_then_decrypt(cipher, card_instance.session_key)
    if not plain_data:
        return _invalid_response()

    try:
        decrypted_json = json.loads(plain_data)
    except (TypeError, ValueError):
        return _invalid_response()

    plain_text = decrypted_json.get('plainText')
    hashed_value = decrypted_json.get('hash')
    plain_string = json.dumps(plain_text, separators=(',', ':'))
    if checkSignature(plain_string, hashed_value):
        response_json = constructResponseJsonAES(task_example, card_instance.session_key, 1)
        return JsonResponse(response_json, status=200)
    return _invalid_response()


# 上传任务结果接口
@csrf_exempt
def upload_task(request):
    if request.method != 'POST':
        return JsonResponse({"status": -1, "message": "Method Not Allowed"}, status=405)
    try:
        data = json.loads(request.body)
    except (TypeError, ValueError):
        return JsonResponse({"status": -1, "message": "Invalid Payload"}, status=400)

    cipher = data.get("data")
    try:
        session_key_id = int(data.get("keyId"))
    except (TypeError, ValueError):
        return _invalid_response()

    card_instance = Card.objects.filter(id=session_key_id).first()
    if card_instance is None or not card_instance.session_key:
        return _invalid_response()

    plain_data = AES_base64decode_then_decrypt(cipher, card_instance.session_key)
    if not plain_data:
        return JsonResponse({"status": -1, "message": "Failed to decrypt the cipher"}, status=400)

    try:
        decrypted_json = json.loads(plain_data)
    except (TypeError, ValueError):
        return _invalid_response()

    plain_text = decrypted_json.get('plainText')
    hashed_value = decrypted_json.get('hash')
    plain_string = json.dumps(plain_text, separators=(',', ':'))

    if checkSignature(plain_string, hashed_value):
        return JsonResponse({"status": 1, "message": "Task result received"}, status=200)
    return _invalid_response()
