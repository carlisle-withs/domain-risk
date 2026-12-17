"""支持 ``?token=<JWT>`` 的 DRF-JWT 认证类。

用于 API 文档（Swagger / ReDoc）这类"浏览器直接打开页面"的场景：页面请求无法带
``Authorization`` 头，允许用查询参数携带 JWT。查询参数会出现在访问日志里，因此
只用于文档页，不要在其他敏感接口上启用。
"""

from rest_framework_jwt.authentication import JSONWebTokenAuthentication


class JWTQueryParamAuthentication(JSONWebTokenAuthentication):
    """先读 Authorization 头，读不到再读 ``?token=``。"""

    query_param = 'token'

    def get_query_param(self, request):
        try:
            return request.query_params.get(self.query_param, None)
        except AttributeError:  # pragma: no cover - 兼容非 DRF request
            return request.GET.get(self.query_param, None)

    def authenticate(self, request):
        result = super().authenticate(request)
        if result is not None:
            return result
        raw_token = self.get_query_param(request)
        if not raw_token:
            return None
        return self.authenticate_credentials(raw_token)
