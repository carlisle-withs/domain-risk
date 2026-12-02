import json
import time
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from .models import Card
from .crypto_related import RSAdecrypt_with_private_key, checkSignature, createSignature, AES_encrypt_then_base64encode, AES_base64decode_then_decrypt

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

# 查找卡片
def find_card_by_id(target_card_id):
    try:
        return Card.objects.get(card_id=target_card_id)
    except Card.DoesNotExist:
        return None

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
    if request.method == 'POST':
        try:
            # 获取请求数据
            data = json.loads(request.body)
            cipher = data.get("data")

            # 调试：打印接收到的加密数据
            print("Received cipher:", cipher)

            # 解密数据
            plain_data = RSAdecrypt_with_private_key(cipher)
            decrypted_json = json.loads(plain_data)
            plain_text = decrypted_json.get('plainText')
            hashed_value = decrypted_json.get('hash')

            # 调试：打印解密后的数据
            print("Decrypted plain_text:", plain_text)
            print("Received hash:", hashed_value)

            if plain_text is None or hashed_value is None:
                return JsonResponse({"error": "Missing plainText or hash"}, status=400)

            # 校验签名
            plain_string = json.dumps(plain_text, separators=(',', ':'))
            if checkSignature(plain_string, hashed_value):
                card_id = plain_text.get('card_id')
                card_secret = plain_text.get('card_secret')
                session_key = plain_text.get('SessionKey')
                timestamp = plain_text.get('timeStamp')

                # 查找卡片
                card_instance = find_card_by_id(card_id)

                # 调试：查看卡片实例
                print("card_instance:", card_instance)

                # 如果没有找到卡片，自动创建新的卡片
                if card_instance is None:
                    # 自动创建新卡片
                    print("Card not found, creating new card.")
                    card_instance = Card(card_id=card_id, card_secret=card_secret)
                    card_instance.save()#保存到数据库中

                # 校验卡片信息和时间戳
                print("Current time:", int(time.time()))  # 打印服务器当前时间
                print("Received timestamp:", timestamp)  # 打印客户端发送的时间戳
                print("Time difference:", int(time.time()) - timestamp)  # 打印时间差

                # 增加时间戳容忍度至 120 秒
                if str(card_instance.card_secret) == str(card_secret) and ((int(time.time()) - timestamp) < 120):
                    card_instance.session_key = session_key
                    card_instance.save()

                    # 重新查询数据库，确保 session_key 已保存
                    card_instance = Card.objects.get(id=card_instance.id)

                    # 调试：打印保存后的 session_key
                    print("Session key saved:", card_instance.session_key)

                    # 调试：打印返回给卡片的响应数据
                    response_data = {"message": "Login successful", "keyid": card_instance.id}
                    print("Response data sent to card:", response_data)

                    response_json = constructResponseJsonAES(response_data, session_key, 1)

                    # 调试：查看最终返回的加密数据
                    print("Final encrypted response data:", response_json)

                    return JsonResponse(response_json, status=200)
                else:
                    # 卡片信息无效或时间戳过期
                    print("Invalid credentials or expired timestamp")
                    return JsonResponse({"status": -1, "message": "Invalid Credentials"}, status=401)
            else:
                # 签名验证失败
                print("Invalid signature")
                return JsonResponse({"status": -1, "message": "Invalid Signature"}, status=401)
        except Exception as e:
            # 捕获并打印错误
            print("Error in login view:", e)
            return JsonResponse({"status": -1, "message": "Internal Server Error"}, status=500)


# 查询任务接口
@csrf_exempt
def check_task(request):
    if request.method == 'POST':
        data = json.loads(request.body)
        cipher = data.get("data")
        session_key_id = int(data.get("keyId"))
        card_instance = Card.objects.get(id=session_key_id)
        session_key = card_instance.session_key
        plain_data = AES_base64decode_then_decrypt(cipher, session_key)

        if plain_data:
            decrypted_json = json.loads(plain_data)
            plain_text = decrypted_json.get('plainText')
            hashed_value = decrypted_json.get('hash')
            plain_string = json.dumps(plain_text, separators=(',', ':'))
            #构建响应任务数据包，向客户端推送任务
            if checkSignature(plain_string, hashed_value):
                response_json = constructResponseJsonAES(task_example, session_key, 1)
                return JsonResponse(response_json, status=200)

        return JsonResponse({"status": -1, "message": "Invalid Credentials"}, status=401)

# 上传任务结果接口
@csrf_exempt
def upload_task(request):
    if request.method == 'POST':
        # 获取请求中的数据
        data = json.loads(request.body)
        cipher = data.get("data")  # 加密的任务结果数据
        session_key_id = int(data.get("keyId"))  # 获取卡片的ID
        card_instance = Card.objects.get(id=session_key_id)  # 根据ID查找卡片。从数据库中获取card实例
        session_key = card_instance.session_key  # 获取卡片的session_key

        # 打印收到的加密数据
        print("Received cipher:", cipher)

        # 解密任务结果
        plain_data = AES_base64decode_then_decrypt(cipher, session_key)

        if plain_data:
            decrypted_json = json.loads(plain_data)  # 解密后的数据
            plain_text = decrypted_json.get('plainText')  # 明文数据
            hashed_value = decrypted_json.get('hash')  # 签名

            # 打印解密后的数据
            print("Decrypted plain_text:", plain_text)
            print("Received hash:", hashed_value)

            # 使用明文数据和签名进行验证
            plain_string = json.dumps(plain_text, separators=(',', ':'))

            '''
            对收到的结果进行处理
            '''

            if checkSignature(plain_string, hashed_value):
                # 如果签名验证通过，打印成功接收到任务结果的消息
                print("Signature is valid, task result received successfully.")
                return JsonResponse({"status": 1, "message": "Task result received"}, status=200)
            else:
                # 如果签名验证失败，打印错误信息
                print("Invalid signature")
                return JsonResponse({"status": -1, "message": "Invalid Signature"}, status=401)
        else:
            # 如果解密失败，打印错误信息
            print("Failed to decrypt the cipher")
            return JsonResponse({"status": -1, "message": "Failed to decrypt the cipher"}, status=400)

        # 如果签名验证失败或解密失败，返回无效凭证的响应
        return JsonResponse({"status": -1, "message": "Invalid Credentials"}, status=401)

