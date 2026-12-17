"""硬件探测卡通信用的加解密与签名工具。

安全约定（重要）：
- **仓库内不再保存任何私钥/盐值**。RSA 私钥与签名盐必须由环境变量注入
  （``CARD_TASK_RSA_PRIVATE_KEY`` / ``CARD_TASK_SIGN_SALT``），未配置时整个卡片接口
  视为"未启用"，直接返回 503，而不是退回到内置的弱密钥。
- 签名比较使用 ``hmac.compare_digest``，避免计时侧信道。
"""

import binascii
import hmac
import os
from base64 import b64decode, b64encode

from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
from django.conf import settings


class CardTaskNotConfigured(RuntimeError):
    """卡片接口所需的密钥未配置（或该功能被关闭）。"""


def _setting(name, default=""):
    value = getattr(settings, name, default)
    if value is None:
        return ""
    return str(value).strip()


def card_task_enabled():
    return bool(_setting("CARD_TASK_API_ENABLED", "false").lower() in {"1", "true", "yes", "on"})


def get_private_key_material():
    """返回配置的 RSA 私钥（base64 PEM 主体），未配置时抛 :class:`CardTaskNotConfigured`。"""
    if not card_task_enabled():
        raise CardTaskNotConfigured("card_task 接口未启用（CARD_TASK_API_ENABLED=false）")
    material = _setting("CARD_TASK_RSA_PRIVATE_KEY", "")
    if not material:
        raise CardTaskNotConfigured("未配置 CARD_TASK_RSA_PRIVATE_KEY，卡片接口不可用")
    return material


def get_sign_salt():
    salt = _setting("CARD_TASK_SIGN_SALT", "")
    if not salt:
        raise CardTaskNotConfigured("未配置 CARD_TASK_SIGN_SALT，卡片接口不可用")
    return salt


def load_private_key_from_string(private_key_str):
    """载入 base64 编码的 PKCS#1/PKCS#8 私钥。"""
    private_key_bytes = b64decode(private_key_str)
    return RSA_import_key(private_key_bytes)


def RSA_import_key(private_key_bytes):
    from Crypto.PublicKey import RSA

    return RSA.import_key(private_key_bytes)


def RSAdecrypt_with_private_key(encrypted_data_base64):
    """RSA 解密：失败返回 None（不抛异常，避免把内部错误信息泄漏给调用方）。"""
    try:
        encrypted_data = b64decode(encrypted_data_base64)
        private_key = load_private_key_from_string(get_private_key_material())
        cipher = PKCS1_v1_5.new(private_key)
        sentinel = get_random_bytes(16)
        decrypted_data = cipher.decrypt(encrypted_data, sentinel)
        if decrypted_data is None:
            return None
        return decrypted_data.decode("utf-8")
    except (CardTaskNotConfigured, ValueError, TypeError, binascii.Error):
        return None
    except Exception:  # pragma: no cover - 防御性：任何解析异常都不应冒泡到接口层
        return None


def _signature_digest(ptext, salt):
    hash_object = SHA256.new()
    origin = str(ptext + salt).encode("utf-8")
    hash_object.update(origin)
    return hash_object.hexdigest()


def checkSignature(ptext, signature):
    """校验签名，使用常量时间比较。"""
    try:
        salt = get_sign_salt()
    except CardTaskNotConfigured:
        return False
    if not signature:
        return False
    return hmac.compare_digest(_signature_digest(ptext, salt), str(signature))


def createSignature(ptext):
    """生成签名。"""
    salt = get_sign_salt()
    return _signature_digest(ptext, salt)


def AES_encrypt_then_base64encode(plain_text, key_hex):
    """AES-ECB 加密 + base64。key_hex 为 16/24/32 字节的十六进制串。"""
    key = binascii.unhexlify(key_hex)
    cipher = AES.new(key, AES.MODE_ECB)
    padded_data = pad(plain_text.encode("utf-8"), AES.block_size)
    encrypted_data = cipher.encrypt(padded_data)
    return b64encode(encrypted_data).decode("utf-8")


def AES_base64decode_then_decrypt(encrypted_base64, key_hex):
    """AES 解密；失败返回 None。"""
    try:
        key = binascii.unhexlify(key_hex)
        encrypted_data = b64decode(encrypted_base64)
        cipher = AES.new(key, AES.MODE_ECB)
        decrypted_data = cipher.decrypt(encrypted_data)
        decrypted_data = unpad(decrypted_data, AES.block_size)
        return decrypted_data.decode("utf-8")
    except Exception:
        return None
