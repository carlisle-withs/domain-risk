from django.conf import settings
from django.conf.urls.static import static
from django.contrib import admin
from django.http import HttpResponseRedirect
from django.urls import path, include, re_path
from django.views.decorators.clickjacking import xframe_options_exempt
from django.views.static import serve
import os
from drf_yasg import openapi
from drf_yasg.views import get_schema_view
from rest_framework import permissions
from netprobe.views import ProbeAgentRegisterAPIView
from dnslab.urls import case_urlpatterns as dns_threat_case_urlpatterns

# Swagger配置 https://github.com/axnsanbr/drf-yasg
if getattr(settings, 'SWAGGER_REQUIRE_AUTH', True):
    # API 文档默认需要登录：文档本身就是完整的接口地图，不应匿名可见。
    # 浏览器打开时可用 ?token=<JWT> 携带令牌。
    from drf_admin.utils.jwt_query_authentication import JWTQueryParamAuthentication

    schema_permission_classes = (permissions.IsAuthenticated,)
    schema_authentication_classes = (JWTQueryParamAuthentication,)
else:
    schema_permission_classes = (permissions.AllowAny,)
    schema_authentication_classes = ()

schema_view = get_schema_view(
    openapi.Info(
        title="DRF Admin API",
        default_version='v1.0.0',
        description="Test Description",
    ),
    public=False,
    permission_classes=schema_permission_classes,
    authentication_classes=schema_authentication_classes,
)

base_api = settings.BASE_API

STATIC_ROOT = settings.STATIC_ROOT


def redirect_frontend(request, path=""):
    host = (request.get_host() or "127.0.0.1").split(":")[0]
    return HttpResponseRedirect("http://%s:5173%s" % (host, request.get_full_path()))


urlpatterns = [
    # admin管理页面
    # path('admin/', admin.site.urls),

    # 项目模块
    path(f'{base_api}oauth/', include('oauth.urls')),  # 用户鉴权模块
    # path(f'{base_api}system/', include('system.urls')),  # 系统管理模块
    # path(f'{base_api}monitor/', include('monitor.urls')),  # 系统监控模块
    # path(f'{base_api}cmdb/', include('cmdb.urls')),  # 资产管理模块
    # path(f'{base_api}information/', include('information.urls')),  # 个人中心模块
    path(f'{base_api}domaininfo/', include('domaininfo.urls')),
    path(f'{base_api}sql/', include('showsql.urls')),
    path(f'{base_api}card_task/', include('card_task.urls')),
    path(f'{base_api}netprobe/dns-trust/', include('dnsrisk.urls')),
    path(f'{base_api}netprobe/', include('netprobe.urls')),
    path(f'{base_api}dns-lab/', include('dnslab.urls')),
    path(f'{base_api}dns_threat/', include((dns_threat_case_urlpatterns, 'dns_threat_case'))),
    path('dns_threat/', include((dns_threat_case_urlpatterns, 'dns_threat_case_public_prefix'))),
    path(f'{base_api}probe-agents/register', ProbeAgentRegisterAPIView.as_view()),
    # swagger(API文档)
    re_path(rf'^{base_api}swagger(?P<format>\.json|\.yaml)$',
            xframe_options_exempt(schema_view.without_ui(cache_timeout=0)), name='schema-json'),
    path(f'{base_api}swagger/',
         xframe_options_exempt(schema_view.with_ui('swagger', cache_timeout=0)), name='schema-swagger-ui'),
    path(f'{base_api}redoc/',
         xframe_options_exempt(schema_view.with_ui('redoc', cache_timeout=0)), name='schema-redoc'),
]

# Media files
urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
if not settings.DEBUG:
    # 非 DEBUG 时上面的 static() 不会挂载 /media/。头像需要能直接访问，这里单独挂载；
    # 情报导出、流量包等其余上传文件不走静态路径，只能经接口下载。
    urlpatterns += [
        re_path(r'^media/avatar/(?P<path>.*)$', serve,
                {'document_root': os.path.join(settings.MEDIA_ROOT, 'avatar')}),
    ]

# Static files - serve directly from STATIC_ROOT
urlpatterns += [
    re_path(r'^static/(?P<path>.*)$', serve, {'document_root': STATIC_ROOT}),
    re_path(r'^assets/(?P<path>.*)$', redirect_frontend),
    re_path(r'^(?:network-probe(?:/.*)?|login)?$', redirect_frontend),
]
