from django.urls import path, include
from django.conf.urls import url
from . import views
from domaininfo.views import resolve
from domaininfo.views import ipgeolocation
from domaininfo.views import downloadlog



urlpatterns = [
    path('resolve/',resolve.resolveListAPIView.as_view(),name='resolve'),
    path('iplocation/',ipgeolocation.resolveListAPIView.as_view(),name='iplocation'),
    path('downloadlog/',downloadlog.querylogListAPIView.as_view(),name='downloadlog'),
    path('resolvefile/',resolve.ResolveFileListAPIView.as_view(),name='resolvefile'),
    path('checkresolve/',resolve.CheckTaskStatusWithGroupIDAPIView.as_view(),name='checkresolvefile'),
    path('deleteresolve/',resolve.DeleteTasksByGroupIDAPIView.as_view(),name='deleteresolvefile'),
    path('exportresolve/',resolve.ExportProbeResultXLSXView.as_view(),name='exportresolvefile'),
    path('listtaskgroup/',resolve.ListTaskGroupIDsAPIView.as_view(),name='listtaskgroup'),
    # path('nodestatus/',resolve.CeleryNodeInfoAPIView.as_view(),name='nodestatus'),
    path('nodestatus/',resolve.FlowerNodesStatusAPIView.as_view(),name='nodestatus'),
    path('timeresolve/',resolve.PeriodicResolveAPIView.as_view(),name='timeresolve'),
    path('dnsupdate/',resolve.DnsUpdatesAPIView.as_view(),name='dnsupdate'),
    path('periodictasklist/',resolve.PeriodicTaskListView.as_view(),name='periodictasklist'),
    path('deleteperiodictask/',resolve.DeletePeriodicTaskListView.as_view(),name='deleteperiodictask'),
    path('getperiodictask/',resolve.CheckPeriodicTaskStatusWithPeridodIDAPIView.as_view(),name='getperiodictask'),
    path('checkperiodictask/',resolve.CheckPeriodicTaskStatusAPIView.as_view(),name='checkperiodictask'),
    path('dig/',resolve.digAPIView.as_view(),name='dig'),
   
    
    
    
    
   
    
    

]