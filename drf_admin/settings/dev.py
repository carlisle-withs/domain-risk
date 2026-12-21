import datetime
import os
import sys

USING_PYMYSQL = False

try:
    import psutil
except ImportError:
    psutil = None

try:
    import MySQLdb  # noqa: F401
except ImportError:
    import pymysql

    pymysql.install_as_MySQLdb()
    USING_PYMYSQL = True

if USING_PYMYSQL:
    from django.db.backends.mysql.operations import DatabaseOperations

    _orig_last_executed_query = DatabaseOperations.last_executed_query

    def _pymysql_last_executed_query(self, cursor, sql, params):
        query = getattr(cursor, "_executed", None)
        if isinstance(query, str):
            return query
        return _orig_last_executed_query(self, cursor, sql, params)

    DatabaseOperations.last_executed_query = _pymysql_last_executed_query

# Build paths inside the project like this: os.path.join(BASE_DIR, ...)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

sys.path.insert(0, os.path.join(BASE_DIR, 'apps'))

# Quick-start development settings - unsuitable for production
# See https://docs.djangoproject.com/en/2.2/howto/deployment/checklist/

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = os.getenv('SECRET_KEY', '')  # 从 .env / 环境变量读取，模板见仓库根目录 .env.example

# SECURITY WARNING: don't run with debug turned on in production!
# 由 .env 的 DEBUG 控制，默认关闭：公网环境下开着 DEBUG，任何 500 页面都会带出堆栈和 SECRET_KEY。
# 关闭后静态文件需先执行 manage.py collectstatic（urls.py 直接从 STATIC_ROOT 提供 /static/）。
DEBUG = os.getenv('DEBUG', 'false').strip().lower() == 'true'

ALLOWED_HOSTS = [h.strip() for h in os.getenv('ALLOWED_HOSTS', 'localhost,127.0.0.1,host.docker.internal').split(',') if h.strip()]  # 对外地址在 .env 里配置

# 云端 nginx 做 HTTPS 终止时开启，信任 X-Forwarded-Proto / X-Forwarded-Host（见 deploy/cloud/README.md）
if os.getenv('TRUST_X_FORWARDED_PROTO', 'false').strip().lower() in {'1', 'true', 'yes', 'on'}:
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
    USE_X_FORWARDED_HOST = True

# Application definition

INSTALLED_APPS = [
    'simpleui',
    'django_celery_results',
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'rest_framework',
    "django_celery_beat",
    # 解决跨域问题
    'corsheaders',
    # model过滤
    'django_filters',
    # swagger
    'drf_yasg',
    # WebSocket
    'channels',
    # django_user_agents
    'django_user_agents',
    # 定时任务
    'django_apscheduler',
    # crud变更记录
    'easyaudit',
    # 注册apps
    'oauth',
    'cmdb',
    'monitor',
    'system',
    'domaininfo',
    'showsql',
    'card_task',
    'netprobe',
    'dnslab',
    'dnsrisk',
    'node.apps.MyAppConfig',
]
MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    # django_user_agents
    'django_user_agents.middleware.UserAgentMiddleware',
    # IP黑名单校验
    'drf_admin.utils.middleware.IpBlackListMiddleware',
    # 在线用户监控
    'drf_admin.utils.middleware.OnlineUsersMiddleware',
    # crud变更记录中间件
    'easyaudit.middleware.easyaudit.EasyAuditMiddleware',
    # 下面两个中间件放置在最后位置, 且两者保证顺序
    'drf_admin.utils.middleware.OperationLogMiddleware',
    'drf_admin.utils.middleware.ResponseMiddleware',
]

# CORS跨域设置(3.0版本后需增加http)
CORS_ORIGIN_WHITELIST = (
    'http://127.0.0.1:5666',
    'http://127.0.0.1:5667',
    'http://localhost:5666',
    'http://localhost:5667',
    'http://127.0.0.1:5173',
    'http://localhost:5173',
)

# 对外访问地址（.env 的 PUBLIC_HOST）也要允许跨域
PUBLIC_HOST = os.getenv('PUBLIC_HOST', '')
if PUBLIC_HOST:
    CORS_ORIGIN_WHITELIST += (
        'http://%s' % PUBLIC_HOST,
        'http://%s:5173' % PUBLIC_HOST,
        'https://%s' % PUBLIC_HOST,
        'https://%s:5173' % PUBLIC_HOST,
    )

# 允许携带cookie
CORS_ALLOW_CREDENTIALS = True

ROOT_URLCONF = 'drf_admin.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'drf_admin.wsgi.application'


DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.mysql',
        'NAME': os.getenv('DB_NAME', 'dns'),
        'USER': os.getenv('DB_USER', 'dns'),
        'PASSWORD': os.getenv('DB_PASSWORD', ''),  # 口令在 .env 里配置，见仓库根目录 .env.example
        'HOST': os.getenv('DB_HOST', '127.0.0.1'),
        'PORT': os.getenv('DB_PORT', '3306'),
        'OPTIONS': {
            'charset': 'utf8mb4',
        },
    },
}

# 历史遗留的第三库别名：showsql / domaininfo 的历史接口按 dns_data 取数。
# 默认复用主库（表都在主库里），需要独立库时用 DNS_DATA_DB_* 覆盖。
DATABASES['dns_data'] = {
    'ENGINE': 'django.db.backends.mysql',
    'NAME': os.getenv('DNS_DATA_DB_NAME', DATABASES['default']['NAME']),
    'USER': os.getenv('DNS_DATA_DB_USER', DATABASES['default']['USER']),
    'PASSWORD': os.getenv('DNS_DATA_DB_PASSWORD', DATABASES['default']['PASSWORD']),
    'HOST': os.getenv('DNS_DATA_DB_HOST', DATABASES['default']['HOST']),
    'PORT': os.getenv('DNS_DATA_DB_PORT', DATABASES['default']['PORT']),
    'OPTIONS': {
        'charset': 'utf8mb4',
    },
}

PASSIVE_ALERTS_DB_NAME = os.getenv('PASSIVE_ALERTS_DB_NAME', 'dns_app_proxy')
PASSIVE_ALERTS_DB_USER = os.getenv('PASSIVE_ALERTS_DB_USER', 'dns_app_proxy')
PASSIVE_ALERTS_DB_PASSWORD = os.getenv('PASSIVE_ALERTS_DB_PASSWORD', '')
PASSIVE_ALERTS_DB_HOST = os.getenv('PASSIVE_ALERTS_DB_HOST', '127.0.0.1')
PASSIVE_ALERTS_DB_PORT = os.getenv('PASSIVE_ALERTS_DB_PORT', '3306')

if PASSIVE_ALERTS_DB_USER and PASSIVE_ALERTS_DB_PASSWORD:
    DATABASES['passive_alerts'] = {
        'ENGINE': 'django.db.backends.mysql',
        'NAME': PASSIVE_ALERTS_DB_NAME,
        'USER': PASSIVE_ALERTS_DB_USER,
        'PASSWORD': PASSIVE_ALERTS_DB_PASSWORD,
        'HOST': PASSIVE_ALERTS_DB_HOST,
        'PORT': PASSIVE_ALERTS_DB_PORT,
        'OPTIONS': {
            'charset': 'utf8mb4',
        },
    }

# Redis
REDIS_PWD = os.getenv('REDIS_PWD', '')
REDIS_HOST = os.getenv('REDIS_HOST', '203.0.113.101')
REDIS_PORT = os.getenv('REDIS_PORT', '6379')
if REDIS_PWD:
    REDIS_STR = f':{REDIS_PWD}@'
else:
    REDIS_STR = ''
CACHES = {
    'default': {
        'BACKEND': 'django_redis.cache.RedisCache',
        'LOCATION': f'redis://{REDIS_STR}{REDIS_HOST}:{REDIS_PORT}/0',
        'OPTIONS': {
            'CLIENT_CLASS': 'django_redis.client.DefaultClient',
            # Redis 在远端，连接可能被中间链路静默丢弃；不设超时的话请求会永远挂在缓存读写上，
            # 只能靠 guard 重启后端恢复
            'SOCKET_TIMEOUT': 5,
            'SOCKET_CONNECT_TIMEOUT': 3,
        }
    },
    # session
    'session': {
        'BACKEND': 'django_redis.cache.RedisCache',
        'LOCATION': f'redis://{REDIS_STR}{REDIS_HOST}:{REDIS_PORT}/1',
        'OPTIONS': {
            'CLIENT_CLASS': 'django_redis.client.DefaultClient',
            # Redis 在远端，连接可能被中间链路静默丢弃；不设超时的话请求会永远挂在缓存读写上，
            # 只能靠 guard 重启后端恢复
            'SOCKET_TIMEOUT': 5,
            'SOCKET_CONNECT_TIMEOUT': 3,
        }
    },
    # 用户信息/ip黑名单
    'user_info': {
        'BACKEND': 'django_redis.cache.RedisCache',
        'LOCATION': f'redis://{REDIS_STR}{REDIS_HOST}:{REDIS_PORT}/2',
        'OPTIONS': {
            'CLIENT_CLASS': 'django_redis.client.DefaultClient',
            # Redis 在远端，连接可能被中间链路静默丢弃；不设超时的话请求会永远挂在缓存读写上，
            # 只能靠 guard 重启后端恢复
            'SOCKET_TIMEOUT': 5,
            'SOCKET_CONNECT_TIMEOUT': 3,
        }
    },
    # 在线用户监测
    'online_user': {
        'BACKEND': 'django_redis.cache.RedisCache',
        'LOCATION': f'redis://{REDIS_STR}{REDIS_HOST}:{REDIS_PORT}/3',
        'OPTIONS': {
            'CLIENT_CLASS': 'django_redis.client.DefaultClient',
            # Redis 在远端，连接可能被中间链路静默丢弃；不设超时的话请求会永远挂在缓存读写上，
            # 只能靠 guard 重启后端恢复
            'SOCKET_TIMEOUT': 5,
            'SOCKET_CONNECT_TIMEOUT': 3,
        }
    },
}
# 设置Django session使用redis作为后端存储
SESSION_ENGINE = 'django.contrib.sessions.backends.cache'
SESSION_CACHE_ALIAS = 'session'

# Password validation
# https://docs.djangoproject.com/en/2.2/ref/settings/#auth-password-validators

AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]

# Internationalization
# https://docs.djangoproject.com/en/2.2/topics/i18n/

LANGUAGE_CODE = 'zh-hans'
TIME_ZONE = 'Asia/Shanghai'  # 设置为你本地的时区
USE_TZ = False              # 启用时区支持


# Static files (CSS, JavaScript, Images)
# https://docs.djangoproject.com/en/2.2/howto/static-files/

STATIC_URL = '/static/'
STATIC_ROOT = os.path.join(os.path.dirname(BASE_DIR), 'staticfiles')

MEDIA_URL = '/media/'
MEDIA_ROOT = os.path.join(BASE_DIR, 'media')

# 指定自定义的用户模型
AUTH_USER_MODEL = 'oauth.Users'

# DRF配置
REST_FRAMEWORK = {
    # 异常处理
    'EXCEPTION_HANDLER': 'drf_admin.utils.exceptions.exception_handler',
    # 全局分页
    'DEFAULT_PAGINATION_CLASS': 'drf_admin.utils.pagination.GlobalPagination',
    # 默认要求登录：未显式声明权限的视图（domaininfo / showsql / card_task 等平台遗留接口）
    # 不再默认对外匿名开放。需要公开的端点必须显式声明 AllowAny。
    'DEFAULT_PERMISSION_CLASSES':
        (
            'rest_framework.permissions.IsAuthenticated',  # 登录验证
            # 'drf_admin.utils.permissions.RbacPermission',  # 自定义权限认证
        ),
    'DEFAULT_AUTHENTICATION_CLASSES':
        (
            'rest_framework_jwt.authentication.JSONWebTokenAuthentication',  # DRF-JWT认证
        ),
    # DRF-API文档
    'DEFAULT_SCHEMA_CLASS': 'rest_framework.schemas.coreapi.AutoSchema',
    'DEFAULT_THROTTLE_RATES': {'anon': '10/min', }
}

JWT_AUTH = {
    'JWT_EXPIRATION_DELTA': datetime.timedelta(days=1),  # Token有效时间
    'JWT_REFRESH_EXPIRATION_DELTA': datetime.timedelta(days=7),  # Token刷新有效时间
    'JWT_ALLOW_REFRESH': True,  # 允许刷新Token
    'JWT_AUTH_HEADER_PREFIX': 'Bearer',  # 定义Token携带头信息, Authorization: Bearer ...
}

AUTHENTICATION_BACKENDS = [
    'oauth.utils.UsernameMobileAuthBackend',  # 自定义用户认证方法
]

DEFAULT_PWD = os.getenv('DEFAULT_PWD', '')  # 创建用户默认密码，在 .env 里配置
BASE_API = 'api/'  # 项目BASE API, 如设置时必须以/结尾
WHITE_LIST = [f'/{BASE_API}oauth/login/', f'/{BASE_API}oauth/refresh/']  # 权限认证白名单（Swagger 不再匿名开放）
REGEX_URL = '^{url}$'  # 权限匹配时,严格正则url
if psutil is not None:
    PROJECT_START_TIME = psutil.Process().create_time()
else:
    PROJECT_START_TIME = datetime.datetime.now().timestamp()

# Probe control plane
PROBE_MQTT_WSS_URL = os.getenv('PROBE_MQTT_WSS_URL', 'ws://127.0.0.1:8083/mqtt')
# Dockerized probe agents must connect back through the host-exposed broker port.
PROBE_MQTT_PUBLIC_WSS_URL = os.getenv('PROBE_MQTT_PUBLIC_WSS_URL', 'ws://host.docker.internal:8083/mqtt')
PROBE_MQTT_HOST = os.getenv('PROBE_MQTT_HOST', '')
PROBE_MQTT_PORT = int(os.getenv('PROBE_MQTT_PORT', '8083'))
PROBE_MQTT_PATH = os.getenv('PROBE_MQTT_PATH', '/mqtt')
PROBE_MQTT_TOPIC_PREFIX = os.getenv('PROBE_MQTT_TOPIC_PREFIX', 'probe')
PROBE_MQTT_QOS = int(os.getenv('PROBE_MQTT_QOS', '1'))
PROBE_MQTT_KEEPALIVE = int(os.getenv('PROBE_MQTT_KEEPALIVE', '60'))
PROBE_MQTT_BRIDGE_CLIENT_ID = os.getenv('PROBE_MQTT_BRIDGE_CLIENT_ID', 'netprobe-bridge')
PROBE_MQTT_USERNAME = os.getenv('PROBE_MQTT_USERNAME', 'probe_user')
PROBE_MQTT_PASSWORD = os.getenv('PROBE_MQTT_PASSWORD', 'probe_pass')
PROBE_MQTT_CA_CERT = os.getenv('PROBE_MQTT_CA_CERT', '')
PROBE_MQTT_CLIENT_CERT = os.getenv('PROBE_MQTT_CLIENT_CERT', '')
PROBE_MQTT_CLIENT_KEY = os.getenv('PROBE_MQTT_CLIENT_KEY', '')
# 探针注册共享令牌：不再提供内置默认值，必须在 .env 里显式配置；
# 留空表示禁用"共享令牌"这一注册通道（只剩 mTLS / 回环白名单）。
PROBE_REGISTER_SHARED_TOKEN = os.getenv('PROBE_REGISTER_SHARED_TOKEN', '').strip()
PROBE_HEARTBEAT_INTERVAL_SECONDS = int(os.getenv('PROBE_HEARTBEAT_INTERVAL_SECONDS', '30'))
PROBE_JOB_CHUNK_SIZE = int(os.getenv('PROBE_JOB_CHUNK_SIZE', '128'))
PROBE_JOB_LEASE_SECONDS = int(os.getenv('PROBE_JOB_LEASE_SECONDS', '900'))
PROBE_EXECUTION_DEADLINE_SECONDS = int(os.getenv('PROBE_EXECUTION_DEADLINE_SECONDS', '600'))
# 探针侧单次 Celery 执行超时：与后端执行截止时间对齐（旧默认 60s 会让批量任务整批失败）
PROBE_CELERY_TASK_TIMEOUT_SECONDS = int(os.getenv('PROBE_CELERY_TASK_TIMEOUT_SECONDS', '600'))
PROBE_AGENT_MAX_INFLIGHT_JOBS = int(os.getenv('PROBE_AGENT_MAX_INFLIGHT_JOBS', '128'))
PROBE_AGENT_JOB_WORKERS = int(os.getenv('PROBE_AGENT_JOB_WORKERS', '32'))
PROBE_AGENT_STEP_WORKERS = int(os.getenv('PROBE_AGENT_STEP_WORKERS', '8'))
PROBE_AGENT_JOB_QUEUE_SIZE = int(os.getenv('PROBE_AGENT_JOB_QUEUE_SIZE', '256'))
PROBE_MQTT_PUBLISH_BATCH_SIZE = int(os.getenv('PROBE_MQTT_PUBLISH_BATCH_SIZE', '128'))
PROBE_MQTT_PUBLISH_POLL_INTERVAL_SECONDS = float(os.getenv('PROBE_MQTT_PUBLISH_POLL_INTERVAL_SECONDS', '0.02'))
PROBE_MQTT_RESULT_WORKERS = int(os.getenv('PROBE_MQTT_RESULT_WORKERS', '8'))
PROBE_MQTT_RESULT_QUEUE_SIZE = int(os.getenv('PROBE_MQTT_RESULT_QUEUE_SIZE', '4096'))
NETPROBE_BATCH_EXECUTION_MODE = os.getenv('NETPROBE_BATCH_EXECUTION_MODE', 'mixed').strip().lower() or 'mixed'
NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND = os.getenv('NETPROBE_BATCH_REMOTE_DISPATCH_BACKEND', 'celery').strip().lower() or 'celery'
NETPROBE_BATCH_LOCAL_MAX_WORKERS = int(os.getenv('NETPROBE_BATCH_LOCAL_MAX_WORKERS', '20'))
NETPROBE_BATCH_RESULT_FLUSH_SIZE = int(os.getenv('NETPROBE_BATCH_RESULT_FLUSH_SIZE', '500'))
NETPROBE_SINGLE_EXECUTION_MODE = os.getenv('NETPROBE_SINGLE_EXECUTION_MODE', 'auto').strip().lower() or 'auto'
NETPROBE_BATCH_REMOTE_NODE_WEIGHT = int(os.getenv('NETPROBE_BATCH_REMOTE_NODE_WEIGHT', '64'))
NETPROBE_BATCH_LOCAL_NODE_WEIGHT = int(os.getenv('NETPROBE_BATCH_LOCAL_NODE_WEIGHT', '64'))
DNSRISK_EXECUTION_MODE = os.getenv('DNSRISK_EXECUTION_MODE', NETPROBE_BATCH_EXECUTION_MODE).strip().lower() or NETPROBE_BATCH_EXECUTION_MODE
DNSRISK_LOCAL_NODE_WEIGHT = int(os.getenv('DNSRISK_LOCAL_NODE_WEIGHT', str(NETPROBE_BATCH_LOCAL_NODE_WEIGHT)))
DNSRISK_REMOTE_NODE_WEIGHT = int(os.getenv('DNSRISK_REMOTE_NODE_WEIGHT', str(NETPROBE_BATCH_REMOTE_NODE_WEIGHT)))
DNSRISK_LOCAL_MAX_WORKERS = int(os.getenv('DNSRISK_LOCAL_MAX_WORKERS', '64'))
DNSRISK_REMOTE_CHUNK_SIZE = int(os.getenv('DNSRISK_REMOTE_CHUNK_SIZE', '64'))
DNSRISK_PROBE_TASK_TIMEOUT_SECONDS = int(os.getenv('DNSRISK_PROBE_TASK_TIMEOUT_SECONDS', '180'))
# 解析路径追踪 / 权威延迟采样的 DNS 传输方式：udp（默认）或 tcp
# 若所在网络对 UDP/53 做了透明劫持（返回递归答案而非根/TLD referral），改 tcp 可拿到真实解析路径
DNSRISK_TRACE_TRANSPORT = os.getenv('DNSRISK_TRACE_TRANSPORT', 'udp').strip().lower() or 'udp'
DNSRISK_LATENCY_TRANSPORT = os.getenv('DNSRISK_LATENCY_TRANSPORT', DNSRISK_TRACE_TRANSPORT).strip().lower() or DNSRISK_TRACE_TRANSPORT
# 跨解析器一致性检查的传输方式与默认解析器池（UDP/53 被劫持时改 tcp，并只保留 TCP 可达解析器）
DNSRISK_RESOLVER_TRANSPORT = os.getenv('DNSRISK_RESOLVER_TRANSPORT', 'udp').strip().lower() or 'udp'
# 扫描主查询计划 / 发现计划的 DNS 传输方式：udp（默认）或 tcp
DNSRISK_QUERY_TRANSPORT = os.getenv('DNSRISK_QUERY_TRANSPORT', 'udp').strip().lower() or 'udp'
# 探测出口版本：换出口/换探针网络后更新该值，旧版本基线/方法证据不再参与比较
DNSRISK_EGRESS_VERSION = os.getenv('DNSRISK_EGRESS_VERSION', '').strip()[:64]
# 判定规则版本：规则逻辑/阈值调整时更新，结论会记录该版本用于追溯
DNSRISK_RULE_VERSION = os.getenv('DNSRISK_RULE_VERSION', '2026.12.18-rules-v4').strip()[:64]
DNSRISK_DEFAULT_RESOLVER_POOL = [
    item.strip()
    for item in os.getenv('DNSRISK_DEFAULT_RESOLVER_POOL', '223.5.5.5,119.29.29.29,180.76.76.76').split(',')
    if item.strip()
]
DNSRISK_DISPATCH_MAX_WORKERS = int(os.getenv('DNSRISK_DISPATCH_MAX_WORKERS', '32'))
# 根区 TLD 全量基线同步：并发探测 TLD 数与 IANA 列表地址
DNSRISK_TLD_SYNC_MAX_WORKERS = int(os.getenv('DNSRISK_TLD_SYNC_MAX_WORKERS', '8'))
DNSRISK_IANA_TLD_LIST_URL = os.getenv('DNSRISK_IANA_TLD_LIST_URL', 'https://data.iana.org/TLD/tlds-alpha-by-domain.txt').strip()
DNSRISK_IANA_ROOT_ZONE_URL = os.getenv('DNSRISK_IANA_ROOT_ZONE_URL', 'https://www.internic.net/domain/root.zone').strip()
# SQLite（local_demo/测试）下本地扫描线程上限：探测线程只做网络探测、不写库，不需要强制单线程
DNSRISK_SQLITE_MAX_WORKERS = int(os.getenv('DNSRISK_SQLITE_MAX_WORKERS', '32'))
DNSRISK_TRUST_BUILD_MAX_WORKERS = int(os.getenv('DNSRISK_TRUST_BUILD_MAX_WORKERS', '2'))
DNSRISK_TRUST_BUILD_EFFECTIVE_CHUNK_SIZE = int(os.getenv('DNSRISK_TRUST_BUILD_EFFECTIVE_CHUNK_SIZE', '100'))
DNSRISK_TRUST_REVIEW_BATCH_SIZE = int(os.getenv('DNSRISK_TRUST_REVIEW_BATCH_SIZE', '100'))
# PDF 报告渲染依赖（dnsrisk/reporting.py）：DEBUG 关闭时不再回退到默认的 node / 脚本路径，必须显式配置
DNSRISK_REPORT_NODE_BIN = os.getenv('DNSRISK_REPORT_NODE_BIN', '').strip()
DNSRISK_REPORT_PLAYWRIGHT_SCRIPT = os.getenv('DNSRISK_REPORT_PLAYWRIGHT_SCRIPT', '').strip()
DNSRISK_REPORT_NODE_MODULES = os.getenv('DNSRISK_REPORT_NODE_MODULES', '').strip()
# 回环免证注册：默认关闭（容器网络里 REMOTE_ADDR 可能不是回环地址），需要时显式开启
PROBE_ALLOW_INSECURE_LOCAL_REGISTER = os.getenv('PROBE_ALLOW_INSECURE_LOCAL_REGISTER', 'false').lower() == 'true'

# ---------------------------------------------------------------------------
# 安全相关开关
# ---------------------------------------------------------------------------
# 可信反向代理 IP 列表（逗号分隔）。只有请求来自这些地址时，才采信 X-Forwarded-For；
# 留空表示不采信任何代理头，客户端 IP 一律取 REMOTE_ADDR。
TRUSTED_PROXY_IPS = [
    item.strip() for item in os.getenv('TRUSTED_PROXY_IPS', '').split(',') if item.strip()
]

# 硬件探测卡接口：默认关闭；启用时必须同时提供 RSA 私钥与签名盐
CARD_TASK_API_ENABLED = os.getenv('CARD_TASK_API_ENABLED', 'false').strip().lower() in {'1', 'true', 'yes', 'on'}
CARD_TASK_RSA_PRIVATE_KEY = os.getenv('CARD_TASK_RSA_PRIVATE_KEY', '').strip()
CARD_TASK_SIGN_SALT = os.getenv('CARD_TASK_SIGN_SALT', '').strip()

# 公开演示接口（/dns_threat/ 前缀）：演示页面需要匿名访问，但可随时关闭并限流
DNSLAB_PUBLIC_API_ENABLED = os.getenv('DNSLAB_PUBLIC_API_ENABLED', 'true').strip().lower() in {'1', 'true', 'yes', 'on'}
DNSLAB_PUBLIC_API_THROTTLE_RATE = os.getenv('DNSLAB_PUBLIC_API_THROTTLE_RATE', '30/min')

# API 文档（Swagger / ReDoc）：默认需要登录；可通过 ?token=<JWT> 在浏览器中打开
SWAGGER_REQUIRE_AUTH = os.getenv('SWAGGER_REQUIRE_AUTH', 'true').strip().lower() in {'1', 'true', 'yes', 'on'}

# Swagger配置 https://github.com/axnsan12/drf-yasg/issues/58
SWAGGER_SETTINGS = {
    'USE_SESSION_AUTH': False,
    'SECURITY_DEFINITIONS': {
        'api_key': {
            'type': 'apiKey',
            'in': 'header',
            'name': 'Authorization'
        }
    },
}
# myproject/settings.py

# Celery 配置
# CELERY_BROKER_URL = 'redis://:<REDIS_PWD>@127.0.0.1:6677/2'
# CELERY_RESULT_BACKEND = 'redis://:<REDIS_PWD>@127.0.0.1:6677/2'
DJANGO_CELERY_BEAT_TZ_AWARE = False

# 是否开启任务开始/结束跟踪
# CELERY_TASK_TRACK_STARTED = True
# # 任务硬性超时时间（可按需设置）
# CELERY_TASK_TIME_LIMIT = 30 * 60  # 30分钟

# channels配置(配置ASGI, 用于实现WebSocket)
ASGI_APPLICATION = 'drf_admin.routing.application'

# django-channels配置
CHANNEL_LAYERS = {
    'default': {
        'BACKEND': "channels_redis.core.RedisChannelLayer",
        'CONFIG': {
            'hosts': [f'redis://{REDIS_STR}{REDIS_HOST}:{REDIS_PORT}/4'],
            'symmetric_encryption_keys': [SECRET_KEY],
            'capacity': 1500,
            'expiry': 10
        },
    },
}

# simpleui配置项
SIMPLEUI_HOME_INFO = False  # 设置admin站点不显示simpleui的git页

# django-easy-audit配置
DJANGO_EASY_AUDIT_WATCH_AUTH_EVENTS = False
DJANGO_EASY_AUDIT_WATCH_REQUEST_EVENTS = False

# 日志配置
LOGS_DIR = os.path.join(os.path.dirname(BASE_DIR), 'logs')
if not os.path.exists(LOGS_DIR):
    os.makedirs(LOGS_DIR)
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,  # 是否禁用已经存在的日志器
    'formatters': {  # 日志信息显示的格式
        'standard': {
            'format': '[%(asctime)s][%(levelname)s][%(filename)s:%(lineno)d]==>[%(message)s]'
        },
        'simple': {
            'format': '[%(asctime)s][%(levelname)s]==>[%(message)s]'
        },
    },
    'filters': {  # 对日志进行过滤
        'require_debug_true': {  # django在debug模式下才输出日志
            '()': 'django.utils.log.RequireDebugTrue',
        },
    },
    'handlers': {
        'default': {
            'level': 'INFO',
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': os.path.join(LOGS_DIR, 'admin_info.log'),
            'maxBytes': 1024 * 1024 * 50,
            'backupCount': 5,
            'formatter': 'standard',
            'encoding': 'utf-8',
        },
        # 向终端中输出日志
        'console': {
            'level': 'DEBUG',
            'filters': ['require_debug_true'],
            'class': 'logging.StreamHandler',
            'formatter': 'standard'
        },
        'operation': {
            'level': 'INFO',
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': os.path.join(LOGS_DIR, 'admin_operation.log'),
            'maxBytes': 1024 * 1024 * 50,  # 50 MB
            'backupCount': 5,
            'formatter': 'simple',
            'encoding': 'utf-8',
        },
        'query': {
            'level': 'INFO',
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': os.path.join(LOGS_DIR, 'admin_query.log'),
            'maxBytes': 1024 * 1024 * 50,  # 50 MB
            'backupCount': 5,
            'formatter': 'simple',
            'encoding': 'utf-8',
        },
        'error': {
            'level': 'ERROR',
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': os.path.join(LOGS_DIR, 'admin_error.log'),
            'maxBytes': 1024 * 1024 * 50,  # 50 MB
            'backupCount': 5,
            'formatter': 'standard',
            'encoding': 'utf-8',
        },

    },
    'loggers': {
        # 记录视图中手动info日志
        'info': {
            'handlers': ['default', 'console'],
            'level': 'INFO',
            'propagate': True,
        },
        # 非GET方法操作日志
        'operation': {
            'handlers': ['operation'],
            'level': 'INFO',
            'propagate': False,
        },
        # GET方法查询日志
        'query': {
            'handlers': ['query'],
            'level': 'INFO',
            'propagate': False,
        },
        # 记录视图异常日志
        'error': {
            'handlers': ['error', 'console'],
            'level': 'ERROR',
            'propagate': True,
        }
    }
}


# ===== 开放情报接口(Open Intel API) =====
# 第三方情报平台以请求头 X-Intel-Key 认证; 环境变量逗号分隔多个 key, 未设置时回退读取 INTEL_OPEN_API_KEY_FILE
INTEL_OPEN_API_KEYS = [key.strip() for key in os.getenv('INTEL_OPEN_API_KEYS', '').split(',') if key.strip()]
INTEL_OPEN_API_KEY_FILE = os.path.join(os.path.dirname(BASE_DIR), 'run_logs', 'intel_open_api_key')
INTEL_EXPORT_DIR = os.path.join(MEDIA_ROOT, 'intel_exports')
