"""加载仓库根目录的 .env（本地配置与凭据，已被 .gitignore 忽略）。

只做 setdefault：已存在的环境变量优先于 .env；文件不存在（例如镜像里被 .dockerignore 排除）时什么都不做。
"""
import os

ENV_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), ".env")


def load_env_file(path=ENV_FILE):
    if not os.path.isfile(path):
        return
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            os.environ.setdefault(key, value)


load_env_file()
