from django.urls import path, include
from django.conf.urls import url
from . import views
from showsql.views import showsql




urlpatterns = [
    path('dns-data/<str:data_type>/', showsql.DNSDataView.as_view(), name='dns_data'),
    path('getdnsmapdata', showsql.DNSMapDataView.as_view(), name='getdnsmapdata'),
    path('getlinedata', showsql.LineDataView.as_view(), name='get_line_data'),
    
]