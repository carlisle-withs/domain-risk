"""支持 ``?token=<JWT>`` 的 DRF-JWT 认证类。

用于 API 文档（Swagger / ReDoc）这类"浏览器直接打开页面"的场景：页面请求无法带
``Authorization`` 头，允许用查询参数携带 JWT。查询参数会出现在访问日志里，因此
只用于文档页，不要在其他敏感接口上启用。
"""

from rest_framework_jwt.authentication import JSONWebTokenAuthentication


class JWTQueryParamAuthentication(JSONWebTokenAuthentication):
    """先按标准读 Authorization 头，读不到再回退到 ``?token=``。"""

    query_param = 'token'

    def get_query_param(self, request):
        try:
            return request.query_params.get(self.query_param, None)
        except AttributeError:  # pragma: no cover - 兼容非 DRF request
            return request.GET.get(self.query_param, None)

    def get_jwt_value(self, request):
        """父类 authenticate() 会负责解码、校验与取用户；这里只负责找到 token 字符串。"""
        jwt_value = super().get_jwt_value(request)
        if jwt_value is not None:
            return jwt_value
        return self.get_query_param(request)
