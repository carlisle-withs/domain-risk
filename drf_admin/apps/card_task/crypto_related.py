from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
from base64 import b64decode, b64encode
import binascii

SHA256_SALT = "THISISASALTEXAMPLE"

ServerRSA_PrivateKey = """
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDE04ztCRANLrPt
jjQOhOpEKdOlahfk51EiRb+Vpv3+LsG9c9CiwiA0+hLQJTEkh1/bcqmBoEmBAZct
KFGYjmmxUVTvvLKfYu4yLF8JVF74khNZYnIaLE2vX3G4tJEt3dNK4nnhQxmMDMiF
W1bRJ/OaaSSa6RtXeScgVE7IoBUHP5Fj67eD3Vg2ClT01J4GgyU7Z109yG9oj/mC
LKhNHtS3SXn04KdgAnh/Bzn+DLWUrI9F4KEAUEJRh5iH+P9RD6JpCKpI1UR0MtaI
YHLkt0LJSA5wmGti4kC6jYskHwExRUNhkG2I6NiSOL5XxuPvPpYI5rwD5ti1NN7b
TIUsY3pRAgMBAAECggEAbPAt8s/uS22K9rObSmH0i4+e7dHfsbj55f82v6yyrenR
H3ungT3yt3+lxAChx3cJ7hrziKRfqoBn3P2Q0+AWzaaXXS1Sq/cEoU5/t1k0S14G
SZW8U5Ir2SH5fmKqa/l3xd292Zja3fIBVhYs4gy7vr3tHbRhhrOunS0sgcxgdyaW
JTnTupSjiiHu1HsUZxw8NQfxKKZnhyXY5zCFr7vbLm+UQjvcThW3zTVASssmL5DG
ql8sZBh+1heLiP09HVW5d+ZUTC4VZBLanBRk4nRrwMFbnU8gg03O6jEwmriYuHep
GCei0tGx4eMp6+l8mV+1s2y4FzPldB7DiSrB0bLEAQKBgQDqy7IoNT9Wau4xKlgE
igTTB9em0AMeJKvy1bpQsiBiU2jwcCI/AOpKynYFJ0SZxI/QjzmCpyHp9xFYkJCF
mYib42EPntB8VQtEK4fuqpHY3Os0hzw+ojhnF1pBCryRab2/KfhzNuwgT5KPdhem
tIlvOvKyJEbNYeikrzfVcVdYQQKBgQDWmggiw/mtXXPqUzw4lZCHBo3XTILs6M9T
Z0saVjFVKaAcT4knhQdh3Iiyz0MhMV28mFzeB9fVarLgkLGKvimnqeWYvaoRBLjg
KoECe0ARnhJyjjS+zKGBq/N2R8IvEWJligOdAGejJ29MLyVQ7ZSArMeWErjjrsp0
ZdaLYX8eEQKBgQDOTndXbxodI83xc2RtcJy2lNB/KY1jwhM4R2Xzm+BqpSGzCsR8
maBEYUt8UbmsZxN6zS5aR+K7wrUCHdxvF636U7uoTwKgDNXea2WAZ23JoKwmtqFP
45gttU4/kmCIYOIyA33kNqEZ7vE3jytO9plAHAq+TrPLqTkS40brDDEUQQKBgHEe
NiWlKYmhlgUxJLAq3kjeQov3L5gTS52J+AOE5XIfg98IaaJkM7T42zFtoNPxQpiz
s1fxyGodWPaYLo2UmT5ghr6RUwCvfYfjv6cAMpBWwyCRJupf0M4aRjXVs1y+DCC7
tBXg7cAJfFgrDb9vy/RbnsTTT5PsQZlDSOilVq0RAoGAKNOuk7mS1FVk0RTMWOMF
NwHi6xdskbYjM7P4iAgISWliJSkD4Jye8U58tIj4bUk2IV/6E2CFUpD9a+fi93j1
9evx5bD1H8IoR2XAOo+aZw8wfKGNJt46JAJuZ9iktNfA2Gbon8LyErktY25VSBAM
HdGuldxUM3BYca+vtV6T4r8=
"""

# 载入 PEM 格式的私钥字符串（去掉了 BEGIN 和 END 标志）
def load_private_key_from_string(private_key_str):
    private_key_bytes = b64decode(private_key_str)
    return RSA.import_key(private_key_bytes)
# 使用 RSA 私钥解密 base64 编码的数据
def RSAdecrypt_with_private_key(encrypted_data_base64):
    # 解码 base64 编码的密文
    encrypted_data = b64decode(encrypted_data_base64)
    private_key = load_private_key_from_string(ServerRSA_PrivateKey)
    # 使用 PKCS1_v1_5 解密
    cipher = PKCS1_v1_5.new(private_key)
    sentinel = get_random_bytes(16)  # 用于避免攻击
    decrypted_data = cipher.decrypt(encrypted_data, sentinel).decode()
    return decrypted_data

def checkSignature(ptext, signature):
    hash_object = SHA256.new()
    origin = str(ptext + SHA256_SALT).encode('utf-8')
    hash_object.update(origin)
    hash_value = hash_object.hexdigest()
    if hash_value == signature:
        return True
    else:
        return False

def createSignature(ptext):
    hash_object = SHA256.new()
    origin = str(ptext + SHA256_SALT).encode('utf-8')
    hash_object.update(origin)
    hash_value = hash_object.hexdigest()
    return hash_value

def AES_encrypt_then_base64encode(plain_text, key_hex):
    key = binascii.unhexlify(key_hex)  # 将16进制密钥解码为字节
    cipher = AES.new(key, AES.MODE_ECB)  # 使用ECB模式创建AES加密器
    # 将明文填充到块大小的倍数，使用PKCS7填充
    padded_data = pad(plain_text.encode('utf-8'), AES.block_size)
    encrypted_data = cipher.encrypt(padded_data)  # 加密明文
    encrypted_base64 = b64encode(encrypted_data).decode('utf-8')  # Base64编码加密数据并返回
    return encrypted_base64


def AES_base64decode_then_decrypt(encrypted_base64, key_hex):
    key = binascii.unhexlify(key_hex)
    encrypted_data = b64decode(encrypted_base64)
    cipher = AES.new(key, AES.MODE_ECB)
    decrypted_data = cipher.decrypt(encrypted_data)
    # 使用PKCS7填充标准去除填充
    try:
        decrypted_data = unpad(decrypted_data, AES.block_size)
    except ValueError:
        print("解密时填充错误")
        return None
    return decrypted_data.decode('utf-8')